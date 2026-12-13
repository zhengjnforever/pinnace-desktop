//! The control loop: keeping the map session up, applying netmaps and advertising our endpoints.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

use super::control::{ControlSession, EndpointType, NetMapSnapshot};
use super::derp::DerpRegion;
use super::peer::PeerSlot;
use super::{Error, PROBE_COOLDOWN, Problem, TailnetNode, TailnetStatus, peers_from_overlay};

impl TailnetNode {
    pub(super) async fn run_control_loop(self: Arc<Self>) {
        let mut closed = self.closed.subscribe();
        let mut backoff = Duration::from_secs(1);

        while !*closed.borrow() {
            let session_res = self.run_single_control_session(&mut closed).await;
            if *closed.borrow() {
                return;
            }
            if let Err(err) = session_res {
                log::warn!("Tailnet control session ended: {err}");
                self.status_tx.send_modify(|s| {
                    s.connected = false;
                    s.problem = Some(Problem::from(&err));
                });
                if matches!(err, Error::Auth(_)) {
                    return;
                }
            }
            tokio::select! {
                () = tokio::time::sleep(backoff) => {}
                _ = closed.changed() => if *closed.borrow() { return },
            }
            backoff = (backoff * 2).min(Duration::from_secs(15));
        }
    }

    async fn run_single_control_session(
        self: &Arc<Self>,
        closed: &mut watch::Receiver<bool>,
    ) -> Result<(), Error> {
        let (persisted, machine_key, node_pub, disco_pub) = {
            let st = self.lock_overlay();
            (
                st.persisted.clone(),
                st.persisted.machine_key()?,
                self.node_key.public_bytes(),
                self.disco_key.public_bytes(),
            )
        };

        let control = ControlSession::connect(&persisted.control_url, &machine_key).await?;
        let mut stream = control.open_map_stream(&persisted, &node_pub, &disco_pub).await?;
        let mut netmap = NetMapSnapshot::default();
        let mut first = true;

        loop {
            tokio::select! {
                _ = closed.changed() => if *closed.borrow() { return Ok(()) },
                () = self.map_update_notify.notified(), if !first => self.advertise(&control).await,
                next_msg = stream.next() => {
                    let msg = next_msg?;
                    if msg.node.as_ref().is_some_and(|n| n.expired) {
                        return Err(Error::Auth(Problem::KeyExpired));
                    }
                    let is_keep_alive = msg.keep_alive;
                    netmap.apply(msg);
                    if is_keep_alive && !first {
                        continue;
                    }
                    let need_update = self.apply_netmap_snapshot(&netmap);
                    if first || need_update {
                        first = false;
                        self.netcheck_notify.notify_one();
                        self.advertise(&control).await;
                        self.netmap_ready.notify_waiters();
                    }
                }
            }
        }
    }

    /// Tells the control server our disco key, endpoints and home DERP region.
    async fn advertise(&self, control: &ControlSession) {
        let (state, endpoints, home_derp) = {
            let st = self.lock_overlay();
            (st.persisted.clone(), st.advertised(), st.preferred_derp)
        };
        let local = endpoints.iter().filter(|(_, kind)| *kind == EndpointType::Local).count();
        log::info!("Tailnet: advertising {local} local and {} mapped endpoints", endpoints.len() - local);
        let (node_pub, disco_pub) = (self.node_key.public_bytes(), self.disco_key.public_bytes());
        let _ = control.send_map_update(&state, &node_pub, &disco_pub, &endpoints, home_derp).await;
    }

    pub(super) fn apply_netmap_snapshot(&self, snap: &NetMapSnapshot) -> bool {
        let pref = snap.pick_preferred_derp();
        let relay_candidates = snap.candidate_relay_keys();
        let mut st = self.lock_overlay();
        let prev_pref = st.preferred_derp;
        let prev_peers = peers_from_overlay(&st);
        if snap.self_user_id != 0 {
            st.self_user_id = snap.self_user_id;
        }
        let state_changed = st.persisted.absorb(snap);
        let derp_map_changed = !snap.derp_map.regions.is_empty() && st.derp_map != snap.derp_map;
        if derp_map_changed {
            st.derp_map = snap.derp_map.clone();
        }
        // The home `netcheck` measured stays while the map lets us home there; the map's pick stands in until then.
        if pref != 0 && pref != prev_pref && !st.derp_map.regions.get(&prev_pref).is_some_and(DerpRegion::homeable) {
            log::info!("Tailnet home DERP: {pref}, from the map until the regions are measured");
            st.preferred_derp = pref;
        }
        st.relay_candidates = relay_candidates;

        // Sync peers preserving active WireGuard sessions & verified Disco/Relay UDP paths.
        let mut active_keys = std::collections::HashSet::with_capacity(snap.peers.len());
        st.by_disco.clear();
        st.by_ip.clear();

        for info in snap.peers.values() {
            active_keys.insert(info.node_key);
            if info.disco_key != [0u8; 32] {
                st.by_disco.insert(info.disco_key, info.node_key);
            }
            if let Some(v4) = info.ipv4 {
                st.by_ip.insert(IpAddr::V4(v4), info.node_key);
            }
            if let Some(v6) = info.ipv6 {
                st.by_ip.insert(IpAddr::V6(v6), info.node_key);
            }
            // The control server's list is the peer's endpoints; what its CallMeMaybe gave is kept apart in
            // `call_endpoints`.
            if let Some(existing) = st.peers.get_mut(&info.node_key) {
                if info.endpoints != existing.info.endpoints || info.home_derp != existing.info.home_derp {
                    existing.probe_gap = PROBE_COOLDOWN;
                }
                existing.info = info.clone();
            } else {
                st.peers
                    .insert(info.node_key, PeerSlot::new(self.node_key.clone(), info.clone()));
            }
        }
        st.peers.retain(|k, _| active_keys.contains(k));

        let peers_changed = peers_from_overlay(&st) != prev_peers;
        let status = TailnetStatus {
            connected: true,
            account: st.persisted.account_display(),
            ipv4: st.persisted.ipv4.map_or_else(String::new, |ip| ip.to_string()),
            peer_count: st.peers.len() as u32,
            problem: None,
        };
        let home_derp = st.preferred_derp;
        drop(st);

        self.status_tx.send_if_modified(|cur| {
            let changed = state_changed || peers_changed || *cur != status;
            *cur = status;
            changed
        });
        if home_derp != 0 {
            let _ = self.derp_client(home_derp, true);
        }
        home_derp != prev_pref || derp_map_changed
    }
}
