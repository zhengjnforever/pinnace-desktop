//! The Tailnet between a client and a host: a peer as one of a client's ways to the host, picking that peer, and the
//! node as a way back from a host's port to its clients.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU8, AtomicU16, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::task::JoinHandle;

use crate::transport::{Connection, PORT, PathKind, PathUpdater, Paths, Reply, Sink, Way};

use super::{CLIENT_PORT, TailnetNode, is_pinnace_peer, may_host};

const NETMAP_READY_WAIT: Duration = Duration::from_secs(6);

impl TailnetNode {
    /// Adds the host to `paths` as a way over the Tailnet, named `label`, and says whether the host answered over it.
    /// The host is the peer at `ip` when one is given, or the peer `host_key` was last found at. Failing both, every
    /// peer that may be a host is tried. The peer that answers is remembered for the host's key. The way ranks by what
    /// the Tailnet carries it over at the time: a direct path, a peer relay, DERP.
    pub async fn join(self: &Arc<Self>, paths: &Paths, host_key: Option<&str>, ip: Option<IpAddr>, label: &str) -> bool {
        self.wait_for_netmap().await;
        let cached = host_key.and_then(|key| self.lock_overlay().persisted.host_peers.get(key).copied());
        let known: Vec<IpAddr> = ip.into_iter().chain(cached.filter(|cached| Some(*cached) != ip)).collect();
        let found = match self.join_first(paths, &known, label).await {
            Some(found) => Some(found),
            None if host_key.is_some() => self.join_first(paths, &self.candidate_host_ips(ip, cached), label).await,
            None => None,
        };
        // Remembered under the key the host answered with. Paths may accept more keys than `host_key`, and be
        // answered by another host than the one asked for: that one is not remembered as it.
        let answered = paths.key().filter(|key| host_key.is_none_or(|asked| asked == key));
        let changed = {
            let mut st = self.lock_overlay();
            match (found, answered, host_key) {
                (Some(found), Some(key), _) => st.persisted.host_peers.insert(key, found) != Some(found),
                (None, _, Some(asked)) => st.persisted.host_peers.remove(asked).is_some(),
                _ => false,
            }
        };
        if changed {
            self.status_tx.send_modify(|_| {});
        }
        found.is_some()
    }

    /// Adds each peer in `ips` to `paths`, and gives the first the host answers at. The ways it doesn't answer over
    /// leave `paths` by themselves.
    async fn join_first(self: &Arc<Self>, paths: &Paths, ips: &[IpAddr], label: &str) -> Option<IpAddr> {
        let ways: Vec<(u16, IpAddr)> = ips.iter().filter_map(|ip| Some((self.add_way(paths, *ip, label)?, *ip))).collect();
        let ids: Vec<u16> = ways.iter().map(|(id, _)| *id).collect();
        let confirmed = paths.first_confirmed(&ids).await?;
        ways.into_iter().find(|(id, _)| *id == confirmed).map(|(_, ip)| ip)
    }

    /// Adds the peer at `ip` to `paths` as a way; none when the Tailnet has no such peer, or this node no address of
    /// the peer's kind.
    fn add_way(self: &Arc<Self>, paths: &Paths, ip: IpAddr, label: &str) -> Option<u16> {
        let key = format!("tailnet {ip}");
        if let Some(id) = paths.again(&key) {
            return Some(id);
        }
        let (peer, own, kind) = {
            let mut st = self.lock_overlay();
            let own: IpAddr = match ip {
                IpAddr::V4(_) => st.persisted.ipv4?.into(),
                IpAddr::V6(_) => st.persisted.ipv6?.into(),
            };
            let peer = *st.by_ip.get(&ip)?;
            let slot = st.peers.get_mut(&peer)?;
            let path = slot.current_path_kind();
            slot.cached_path = path;
            slot.path_watchers.retain(|watcher| watcher.set(path));
            let kind = Arc::new(AtomicU8::new(path as u8));
            slot.path_watchers.push(PathUpdater::new(&kind));
            (peer, own, kind)
        };
        self.trigger_probe(peer, true);
        let way = Arc::new(PeerWay { node: Arc::clone(self), own, port: AtomicU16::new(0), to: SocketAddr::new(ip, PORT), kind });
        Some(paths.add(key, label.to_owned(), way, false))
    }

    async fn wait_for_netmap(&self) {
        if self.status_tx.borrow().connected {
            return;
        }
        let notified = self.netmap_ready.notified();
        if self.status_tx.borrow().connected {
            return;
        }
        let _ = tokio::time::timeout(NETMAP_READY_WAIT, notified).await;
    }

    fn candidate_host_ips(&self, skip_a: Option<IpAddr>, skip_b: Option<IpAddr>) -> Vec<IpAddr> {
        let st = self.lock_overlay();
        let mut peers: Vec<(bool, bool, bool, IpAddr)> = st
            .peers
            .values()
            .filter(|slot| may_host(&slot.info))
            .filter_map(|slot| {
                let ip = slot.info.primary_ip()?;
                if Some(ip) == skip_a || Some(ip) == skip_b {
                    return None;
                }
                let is_pinnace = is_pinnace_peer(&slot.info);
                let is_macos = slot.info.os.eq_ignore_ascii_case("macos");
                let is_online = slot.info.online == Some(true);
                Some((!is_pinnace, !is_macos, !is_online, ip))
            })
            .collect();
        peers.sort();
        peers.truncate(12);
        peers.into_iter().map(|(_, _, _, ip)| ip).collect()
    }

    /// Marks a host's connection whose handshake came over the Tailnet: what the Tailnet carries the peer over, kept
    /// current, and whether the peer is this host's own Tailnet user.
    fn bind_connection(&self, conn: &mut Connection) {
        let peer_ip = conn.address().ip();
        let mut st = self.lock_overlay();
        let self_uid = st.self_user_id;
        let Some(&nk) = st.by_ip.get(&peer_ip) else {
            conn.set_path_kind(PathKind::Relayed);
            return;
        };
        let Some(slot) = st.peers.get_mut(&nk) else {
            conn.set_path_kind(PathKind::Relayed);
            return;
        };
        let kind = slot.current_path_kind();
        slot.cached_path = kind;
        slot.path_watchers.retain(|w| w.set(kind));
        slot.path_watchers.push(conn.path_updater());
        conn.set_path_kind(kind);
        conn.set_same_tailnet_user(self_uid != 0 && slot.info.user_id == self_uid);
    }
}

/// A Tailnet peer as a client's way to the host: datagrams between an overlay port of its own and the peer's port
/// 5988. The peer's `PeerSlot` keeps `kind` current.
struct PeerWay {
    node: Arc<TailnetNode>,
    own: IpAddr,
    /// The overlay port its datagrams leave from and come back to, once it receives.
    port: AtomicU16,
    to: SocketAddr,
    kind: Arc<AtomicU8>,
}

impl Way for PeerWay {
    /// Takes an overlay port no other way has, so two paths to one host each get their own datagrams back.
    fn receive(self: Arc<Self>, sink: Sink) -> Option<JoinHandle<()>> {
        let mut st = self.node.lock_overlay();
        let port = (CLIENT_PORT..=u16::MAX).find(|port| !st.ways.contains_key(port))?;
        st.ways.insert(port, (self.to.ip(), sink));
        self.port.store(port, Ordering::Relaxed);
        None
    }

    fn send(&self, datagram: &[u8]) {
        let from = SocketAddr::new(self.own, self.port.load(Ordering::Relaxed));
        let _ = self.node.send_overlay_udp(from, self.to, datagram);
    }

    fn kind(&self) -> PathKind {
        PathKind::from_u8(self.kind.load(Ordering::Relaxed))
    }

    fn remote(&self) -> IpAddr {
        self.to.ip()
    }
}

impl Drop for PeerWay {
    fn drop(&mut self) {
        self.node.lock_overlay().ways.remove(&self.port.load(Ordering::Relaxed));
    }
}

/// The node as a host's way back to the clients whose datagrams came over the Tailnet.
pub(super) struct HostWay(pub(super) Weak<TailnetNode>);

impl Reply for HostWay {
    fn reply(&self, to: SocketAddr, datagram: &[u8]) {
        let Some(node) = self.0.upgrade() else { return };
        let to = SocketAddr::new(to.ip().to_canonical(), to.port());
        let own: Option<IpAddr> = {
            let st = node.lock_overlay();
            if to.is_ipv4() { st.persisted.ipv4.map(Into::into) } else { st.persisted.ipv6.map(Into::into) }
        };
        if let Some(own) = own {
            let _ = node.send_overlay_udp(SocketAddr::new(own, PORT), to, datagram);
        }
    }

    fn accepted(&self, connection: &mut Connection) {
        if let Some(node) = self.0.upgrade() {
            node.bind_connection(connection);
        }
    }
}
