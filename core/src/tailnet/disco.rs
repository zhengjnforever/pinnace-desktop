//! Disco: probing peers for direct paths, and binding and using peer relays over Geneve.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rand::RngCore;

use super::control::RELAY_CAPABLE_VERSION;
use super::peer::{InboundPath, PendingRelayBind, remember_mapping};
use super::probe::{
    self, GENEVE_PROTO_DISCO, GENEVE_PROTO_WG, GenevePacket, ProbeMessage, RelayBindCommon, RelayEndpoint,
    source_probe_key, wrap_geneve,
};
use super::{MAX_PEER_ENDPOINTS, PROBE_BACKOFF_MAX, PROBE_COOLDOWN, TailnetNode};

const RELAY_ALLOC_COOLDOWN: Duration = Duration::from_secs(5);
const MAX_RELAY_CANDIDATES_PER_PROBE: usize = 2;

impl TailnetNode {
    /// Pings the peer's endpoints, asks it through DERP to ping ours, and asks peer relays for an allocation when
    /// neither path is up. `urgent`, as for a dial, starts over from the shortest gap between rounds.
    pub(super) fn trigger_probe(&self, peer_node_key: [u8; 32], urgent: bool) {
        let our_nk = self.node_key.public_bytes();
        let (disco_pub, endpoints, home_derp, advertised, active_relay, alloc_round) = {
            let mut st = self.lock_overlay();
            let (disco_pub, endpoints, home_derp, active_relay, should_alloc, now) = {
                let Some(slot) = st.peers.get_mut(&peer_node_key) else { return };
                if urgent {
                    slot.probe_gap = PROBE_COOLDOWN;
                }
                if slot.info.disco_key == [0u8; 32] || slot.last_probe.is_some_and(|t| t.elapsed() < slot.probe_gap) {
                    return;
                }
                let now = Instant::now();
                slot.last_probe = Some(now);
                let active_relay = slot.active_relay();
                if slot.active_direct_addr().is_none() && active_relay.is_none() {
                    slot.probe_gap = (slot.probe_gap * 2).min(PROBE_BACKOFF_MAX);
                }
                let should_alloc = slot.active_direct_addr().is_none()
                    && active_relay.is_none()
                    && slot.info.cap >= RELAY_CAPABLE_VERSION
                    && slot.last_relay_alloc.is_none_or(|t| t.elapsed() >= RELAY_ALLOC_COOLDOWN);
                (
                    slot.info.disco_key,
                    slot.ping_targets(),
                    slot.info.home_derp,
                    active_relay,
                    should_alloc,
                    now,
                )
            };

            let alloc_round = if should_alloc {
                let targets: Vec<(u16, [u8; 32], [u8; 32])> = st
                    .relay_candidates
                    .iter()
                    .copied()
                    .filter(|&rk| rk != peer_node_key && rk != our_nk)
                    .filter_map(|rk| {
                        let rs = st.peers.get(&rk)?;
                        (rs.info.cap >= RELAY_CAPABLE_VERSION
                            && rs.info.disco_key != [0u8; 32]
                            && rs.info.home_derp != 0
                            && rs.info.online != Some(false))
                            .then_some((rs.info.home_derp, rk, rs.info.disco_key))
                    })
                    .take(MAX_RELAY_CANDIDATES_PER_PROBE)
                    .collect();
                if targets.is_empty() {
                    None
                } else {
                    let s = st.peers.get_mut(&peer_node_key).expect("peer exists");
                    s.last_relay_alloc = Some(now);
                    s.alloc_gen = s.alloc_gen.wrapping_add(1).max(1);
                    Some((s.alloc_gen, targets))
                }
            } else {
                None
            };
            let advertised = st.advertised().into_iter().map(|(ep, _)| ep).collect();
            (disco_pub, endpoints, home_derp, advertised, active_relay, alloc_round)
        };

        if let Some(ping) = self.seal(&disco_pub, &self.ping()) {
            for ep in endpoints {
                self.send_udp_nowait(ep, ping.clone());
            }
        }
        if let Some(call) = self.seal(&disco_pub, &ProbeMessage::Call { endpoints: advertised }) {
            self.send_via_derp(home_derp, peer_node_key, call);
        }
        if let Some(relay) = active_relay {
            self.send_relayed_disco_ping(relay.addr, relay.vni, disco_pub);
        }
        if let Some((generation, targets)) = alloc_round {
            let req = ProbeMessage::AllocRelayReq {
                client_disco: [self.disco_key.public_bytes(), disco_pub],
                generation,
            };
            for (relay_derp, relay_nk, relay_disco) in targets {
                if let Some(wire) = self.seal(&relay_disco, &req) {
                    self.send_via_derp(relay_derp, relay_nk, wire);
                }
            }
        }
    }

    fn begin_relay_bind(&self, peer_nk: [u8; 32], peer_disco: [u8; 32], endpoint: RelayEndpoint) {
        if endpoint.vni == 0
            || endpoint.bind_lifetime_ns == 0
            || endpoint.steady_lifetime_ns == 0
            || endpoint.addr_ports.is_empty()
        {
            return;
        }
        let (generation, server_disco, vni, addr_ports, already_bound) = {
            let mut st = self.lock_overlay();
            let Some(slot) = st.peers.get_mut(&peer_nk) else { return };
            if let Some(cur) = slot.active_relay()
                && cur.server_disco == endpoint.server_disco
                && cur.vni == endpoint.vni
            {
                (0, cur.server_disco, cur.vni, Vec::new(), Some(cur.addr))
            } else {
                slot.pending_binds.retain(PendingRelayBind::is_fresh);
                if let Some(existing) = slot
                    .pending_binds
                    .iter_mut()
                    .find(|b| b.endpoint.server_disco == endpoint.server_disco && b.endpoint.vni == endpoint.vni)
                {
                    for addr in &endpoint.addr_ports {
                        if !existing.endpoint.addr_ports.contains(addr) {
                            existing.endpoint.addr_ports.push(*addr);
                        }
                    }
                    (
                        existing.generation,
                        existing.endpoint.server_disco,
                        existing.endpoint.vni,
                        existing.endpoint.addr_ports.clone(),
                        existing.bound_addr,
                    )
                } else {
                    let generation = rand::rng().next_u32().max(1);
                    let server_disco = endpoint.server_disco;
                    let vni = endpoint.vni;
                    let addr_ports = endpoint.addr_ports.clone();
                    if slot.pending_binds.len() >= 4 {
                        slot.pending_binds.remove(0);
                    }
                    slot.pending_binds.push(PendingRelayBind {
                        endpoint,
                        generation,
                        started_at: Instant::now(),
                        bound_addr: None,
                    });
                    (generation, server_disco, vni, addr_ports, None)
                }
            }
        };

        if let Some(bound_addr) = already_bound {
            self.send_relayed_disco_ping(bound_addr, vni, peer_disco);
            return;
        }

        let bind_msg = ProbeMessage::BindRelay(RelayBindCommon {
            vni,
            generation,
            remote_key: peer_disco,
            challenge: [0u8; 32],
        });
        if let Some(wire) = self.seal_relayed(true, vni, &server_disco, &bind_msg) {
            for addr in addr_ports {
                self.send_udp_nowait(addr, wire.clone());
            }
        }
    }

    fn send_relayed_disco_ping(&self, relay_addr: SocketAddr, vni: u32, peer_disco: [u8; 32]) {
        if let Some(wire) = self.seal_relayed(false, vni, &peer_disco, &self.ping()) {
            self.send_udp_nowait(relay_addr, wire);
        }
    }

    /// A disco ping with a new transaction, carrying our node key.
    fn ping(&self) -> ProbeMessage {
        let mut tx_id = [0u8; 12];
        rand::rng().fill_bytes(&mut tx_id);
        ProbeMessage::Ping { tx_id, node_key: self.node_key.public_bytes() }
    }

    /// `msg` sealed for the peer whose disco key is `peer_disco`.
    pub(super) fn seal(&self, peer_disco: &[u8; 32], msg: &ProbeMessage) -> Option<Bytes> {
        probe::seal(&self.disco_key, peer_disco, msg).ok().map(Bytes::from)
    }

    /// `seal`, framed in Geneve for the peer relay session `vni`: to the relay itself when `control`, else through it.
    fn seal_relayed(&self, control: bool, vni: u32, peer_disco: &[u8; 32], msg: &ProbeMessage) -> Option<Bytes> {
        let inner = probe::seal(&self.disco_key, peer_disco, msg).ok()?;
        Some(Bytes::from(wrap_geneve(control, GENEVE_PROTO_DISCO, vni, &inner)))
    }

    pub(super) fn handle_inbound_geneve(self: &Arc<Self>, gp: GenevePacket<'_>, relay_addr: SocketAddr) {
        match gp.protocol {
            GENEVE_PROTO_DISCO => {
                let Some(sender_disco) = source_probe_key(gp.payload) else { return };
                let Ok(msg) = probe::open(&self.disco_key, &sender_disco, gp.payload) else { return };
                if gp.control {
                    let ProbeMessage::BindRelayChallenge(common) = msg else { return };
                    if common.vni != gp.vni {
                        return;
                    }
                    let peer_nk = {
                        let mut st = self.lock_overlay();
                        let Some(&peer_nk) = st.by_disco.get(&common.remote_key) else { return };
                        let Some(slot) = st.peers.get_mut(&peer_nk) else { return };
                        slot.pending_binds.retain(PendingRelayBind::is_fresh);
                        let Some(bind) = slot.pending_binds.iter_mut().find(|b| {
                            b.endpoint.server_disco == sender_disco
                                && b.endpoint.vni == gp.vni
                                && b.generation == common.generation
                        }) else {
                            return;
                        };
                        bind.bound_addr = Some(relay_addr);
                        peer_nk
                    };
                    let answer = ProbeMessage::BindRelayAnswer(common.clone());
                    if let Some(wire) = self.seal_relayed(true, gp.vni, &sender_disco, &answer) {
                        self.send_udp_nowait(relay_addr, wire);
                    }
                    self.send_relayed_disco_ping(relay_addr, gp.vni, common.remote_key);
                    let node = Arc::clone(self);
                    let vni = gp.vni;
                    let peer_disco = common.remote_key;
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        if *node.closed.borrow() {
                            return;
                        }
                        let needs_ping = {
                            let st = node.lock_overlay();
                            st.peers
                                .get(&peer_nk)
                                .is_some_and(|s| s.active_direct_addr().is_none() && s.active_relay().is_none())
                        };
                        if needs_ping {
                            node.send_relayed_disco_ping(relay_addr, vni, peer_disco);
                        }
                    });
                } else {
                    let peer_nk = {
                        let st = self.lock_overlay();
                        st.by_disco.get(&sender_disco).copied().or_else(|| match &msg {
                            ProbeMessage::Ping { node_key, .. } if *node_key != [0u8; 32] => Some(*node_key),
                            _ => None,
                        })
                    };
                    let Some(nk) = peer_nk else { return };
                    match msg {
                        ProbeMessage::Ping { tx_id, .. } => {
                            if let Some(slot) = self.lock_overlay().learn_disco(sender_disco, nk) {
                                slot.activate_relay(relay_addr, gp.vni);
                            }
                            let pong = ProbeMessage::Pong { tx_id, src: relay_addr };
                            if let Some(wire) = self.seal_relayed(false, gp.vni, &sender_disco, &pong) {
                                self.send_udp_nowait(relay_addr, wire);
                            }
                        }
                        ProbeMessage::Pong { .. } => {
                            let mut st = self.lock_overlay();
                            if let Some(slot) = st.peers.get_mut(&nk) {
                                slot.activate_relay(relay_addr, gp.vni);
                            }
                        }
                        _ => {}
                    }
                }
            }
            GENEVE_PROTO_WG if !gp.control => {
                self.handle_inbound_wireguard(gp.payload, InboundPath::RelayUdp { addr: relay_addr, vni: gp.vni });
            }
            _ => {}
        }
    }

    pub(super) fn handle_inbound_probe(
        &self,
        sender_disco: [u8; 32],
        pkt: &[u8],
        udp_src: Option<SocketAddr>,
        derp_src: Option<(u16, [u8; 32])>,
    ) {
        let Ok(msg) = probe::open(&self.disco_key, &sender_disco, pkt) else { return };
        let peer_nk = {
            let st = self.lock_overlay();
            derp_src
                .map(|(_, nk)| nk)
                .or_else(|| st.by_disco.get(&sender_disco).copied())
                .or_else(|| match &msg {
                    ProbeMessage::Ping { node_key, .. } if *node_key != [0u8; 32] => Some(*node_key),
                    _ => None,
                })
        };
        let Some(nk) = peer_nk else { return };

        match msg {
            ProbeMessage::Ping { tx_id, .. } => {
                if let Some(remote_addr) = udp_src {
                    if let Some(slot) = self.lock_overlay().learn_disco(sender_disco, nk) {
                        slot.set_direct_addr(remote_addr);
                    }
                    if let Some(wire) = self.seal(&sender_disco, &ProbeMessage::Pong { tx_id, src: remote_addr }) {
                        self.send_udp_nowait(remote_addr, wire);
                    }
                } else if let Some((region_id, _)) = derp_src {
                    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
                    if let Some(wire) = self.seal(&sender_disco, &ProbeMessage::Pong { tx_id, src }) {
                        self.send_via_derp(region_id, nk, wire);
                    }
                }
            }
            ProbeMessage::Pong { src, .. } => {
                if let Some(remote_addr) = udp_src {
                    let mut st = self.lock_overlay();
                    if let Some(slot) = st.peers.get_mut(&nk) {
                        slot.set_direct_addr(remote_addr);
                    }
                    if !src.ip().is_unspecified() && remember_mapping(&mut st.mapped, src) {
                        self.map_update_notify.notify_one();
                    }
                }
            }
            ProbeMessage::Call { endpoints } => {
                let targets = {
                    let mut st = self.lock_overlay();
                    let Some(slot) = st.learn_disco(sender_disco, nk) else { return };
                    slot.call_endpoints = endpoints.into_iter().take(MAX_PEER_ENDPOINTS).collect();
                    slot.ping_targets()
                };
                if let Some(ping) = self.seal(&sender_disco, &self.ping()) {
                    for ep in targets {
                        self.send_udp_nowait(ep, ping.clone());
                    }
                }
            }
            ProbeMessage::AllocRelayResp { generation, endpoint } => {
                if derp_src.is_none() || endpoint.server_disco != sender_disco {
                    return;
                }
                let our_disco = self.disco_key.public_bytes();
                let Some(peer_disco) = endpoint.peer_disco_for(&our_disco) else { return };
                let target = {
                    let st = self.lock_overlay();
                    let Some(&target_nk) = st.by_disco.get(&peer_disco) else { return };
                    let Some(slot) = st.peers.get(&target_nk) else { return };
                    (slot.alloc_gen == generation).then_some((target_nk, slot.info.home_derp))
                };
                let Some((target_nk, target_derp)) = target else { return };
                if let Some(wire) = self.seal(&peer_disco, &ProbeMessage::CallVia(endpoint.clone())) {
                    self.send_via_derp(target_derp, target_nk, wire);
                }
                self.begin_relay_bind(target_nk, peer_disco, endpoint);
            }
            ProbeMessage::CallVia(endpoint) => {
                if derp_src.is_none() || !endpoint.has_clients(&self.disco_key.public_bytes(), &sender_disco) {
                    return;
                }
                let known = {
                    let mut st = self.lock_overlay();
                    st.peers.contains_key(&nk) && st.learn_disco(sender_disco, nk).is_some()
                };
                if known {
                    self.begin_relay_bind(nk, sender_disco, endpoint);
                }
            }
            ProbeMessage::AllocRelayReq { .. }
            | ProbeMessage::BindRelay(_)
            | ProbeMessage::BindRelayChallenge(_)
            | ProbeMessage::BindRelayAnswer(_) => {}
        }
    }
}
