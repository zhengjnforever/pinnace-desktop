//! Embedded pure-Rust userspace Tailscale subset (`ts2021` + `DERP` v2 + `Disco` + `WireGuard` + thin IP/UDP).
//!
//! Runs completely inside the app process without `NEPacketTunnelProvider`, TUN devices, root privileges, or Go FFI,
//! while remaining wire-compatible with both embedded Pinnace peers and official `tailscaled` installations.

mod control;
mod derp;
mod dial;
mod disco;
mod ip_udp;
mod keys;
mod login;
mod netcheck;
mod netmap;
mod noise;
mod overlay;
mod peer;
mod probe;
#[cfg(test)]
mod tests;
mod tls_http;
mod wireguard;

use std::collections::HashMap;
use std::fmt::Debug;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;

use crate::transport::{self, Answerer, Port, Reply, Sink};

use control::{ControlSession, EndpointType, PeerInfo};
use derp::{DerpEvent, DerpHandle, DerpMap};
pub use keys::generate_machine_key;
use keys::{PrivateKey, TailnetState};
pub use login::{LoginSession, login_with_auth_key};
use peer::PeerSlot;

/// The least time between two probe rounds to one peer. While a peer is reached only through DERP, the gap doubles
/// after each round up to `PROBE_BACKOFF_MAX`, and falls back to this once its path changes or a dial asks for it: a
/// whole stream over DERP used to ping every endpoint and send a CallMeMaybe every 1.2 s on both ends.
const PROBE_COOLDOWN: Duration = Duration::from_millis(1200);
const PROBE_BACKOFF_MAX: Duration = Duration::from_secs(15);
/// At most this many public mappings of ours are kept, newest first, so those from earlier networks fall away.
const MAX_MAPPINGS: usize = 8;
/// At most this many of a peer's endpoints are pinged.
const MAX_PEER_ENDPOINTS: usize = 12;
/// The first overlay port a client's way to a host sends from; each way open takes the next one free.
const CLIENT_PORT: u16 = 41_588;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("Tailscale protocol error: {0}")]
    Protocol(String),
    #[error("Tailscale crypto error: {0}")]
    Crypto(String),
    #[error("Tailscale won't have this node: {0:?}")]
    Auth(Problem),
    #[error("Tailscale state error: {0}")]
    State(String),
    #[error(transparent)]
    Transport(#[from] transport::Error),
    #[error("closed")]
    Closed,
}

impl From<rustls::Error> for Error {
    fn from(err: rustls::Error) -> Self {
        Self::Tls(err.to_string())
    }
}

/// Why a node isn't on the tailnet, for the apps to word in their own language. Tailscale's own words, and those of
/// an error the apps can't do anything about, come as they are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// The node was removed in the admin console; signing in again makes a new one.
    NodeRemoved,
    /// The node's key expired; signing in again renews it.
    KeyExpired,
    /// The control server gave no link to sign in at.
    NoLoginLink,
    /// Nobody signed in at the link in time.
    LoginTimedOut,
    /// The sign-in was already finished or cancelled.
    LoginEnded,
    /// The saved node can't be read: it is signed out.
    BadState { detail: String },
    /// The control server refused, in its own words.
    Refused { message: String },
    /// Anything else, as the error says it.
    Other { detail: String },
}

impl From<&Error> for Problem {
    fn from(error: &Error) -> Self {
        match error {
            Error::Auth(problem) => problem.clone(),
            Error::State(detail) => Problem::BadState { detail: detail.clone() },
            other => Problem::Other { detail: other.to_string() },
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TailnetStatus {
    pub connected: bool,
    pub account: String,
    pub ipv4: String,
    pub peer_count: u32,
    /// Why the node isn't connected, after it was.
    pub problem: Option<Problem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailnetPeer {
    pub ip: String,
    pub name: String,
    pub os: String,
    pub same_user: bool,
    pub online: bool,
    pub is_pinnace: bool,
}

struct OverlayState {
    persisted: TailnetState,
    self_user_id: i64,
    preferred_derp: u16,
    derp_map: DerpMap,
    /// Our addresses on the physical networks, at the ports of our sockets.
    lan: Vec<SocketAddr>,
    /// The public addresses others saw us at, newest first.
    mapped: Vec<SocketAddr>,
    relay_candidates: Vec<[u8; 32]>,
    peers: HashMap<[u8; 32], PeerSlot>,
    by_disco: HashMap<[u8; 32], [u8; 32]>,
    by_ip: HashMap<IpAddr, [u8; 32]>,
    derp_clients: HashMap<u16, DerpHandle>,
    /// The clients' ways open, by the overlay port each sends from: the peer it goes to, and where the peer's
    /// datagrams go.
    ways: HashMap<u16, (IpAddr, Sink)>,
    /// A host's port, and this node as the way back to the clients whose datagrams it hands to it.
    host: Option<(Weak<Port>, Arc<dyn Reply>)>,
}

impl OverlayState {
    /// Records that the peer `node_key` speaks disco as `disco`, and gives its slot if it has one.
    fn learn_disco(&mut self, disco: [u8; 32], node_key: [u8; 32]) -> Option<&mut PeerSlot> {
        self.by_disco.insert(disco, node_key);
        let slot = self.peers.get_mut(&node_key)?;
        slot.info.disco_key = disco;
        Some(slot)
    }

    /// Takes `fresh` as our LAN endpoints; whether they changed. The mappings seen from the network we left go too.
    fn set_lan(&mut self, fresh: Vec<SocketAddr>) -> bool {
        if self.lan == fresh {
            return false;
        }
        self.lan = fresh;
        self.mapped.clear();
        true
    }

    /// Our endpoints as they are advertised: the LAN ones, then the mappings that aren't among them.
    fn advertised(&self) -> Vec<(SocketAddr, EndpointType)> {
        let lan = self.lan.iter().map(|ep| (*ep, EndpointType::Local));
        let mapped = self.mapped.iter().filter(|ep| !self.lan.contains(ep)).map(|ep| (*ep, EndpointType::Stun));
        lan.chain(mapped).collect()
    }
}

/// Live embedded Tailnet node: a way into a host's listener, and from a client's paths to its hosts.
pub struct TailnetNode {
    node_key: PrivateKey,
    disco_key: PrivateKey,
    udp4: RwLock<Option<Arc<UdpSocket>>>,
    udp6: RwLock<Option<Arc<UdpSocket>>>,
    overlay: Mutex<OverlayState>,
    derp_ev_tx: mpsc::Sender<DerpEvent>,
    map_update_notify: Notify,
    netmap_ready: Notify,
    /// Asks for the DERP regions to be measured again, as the netmap or the network changed.
    netcheck_notify: Notify,
    /// STUN answers the data plane received, for the measuring round that sent the requests.
    stun_tx: mpsc::Sender<netcheck::StunAnswer>,
    status_tx: watch::Sender<TailnetStatus>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    closed: watch::Sender<bool>,
}

impl TailnetNode {
    pub async fn resume(state_json: &str) -> Result<Arc<Self>, Error> {
        let persisted = TailnetState::from_json(state_json)?;
        persisted.node_key()?;
        persisted.machine_key()?;
        persisted.nl_public()?;
        let node = Self::new(persisted, overlay::bind_udp(false).await, overlay::bind_udp(true).await)?;
        node.refresh_lan();
        let control = Arc::clone(&node);
        node.lock_tasks().push(tokio::spawn(async move { control.run_control_loop().await }));
        Ok(node)
    }

    /// A node of `persisted` on the given sockets, with its data plane running. Its control loop is the caller's to
    /// start.
    fn new(
        persisted: TailnetState,
        udp4: Option<Arc<UdpSocket>>,
        udp6: Option<Arc<UdpSocket>>,
    ) -> Result<Arc<Self>, Error> {
        let status = TailnetStatus {
            connected: false,
            account: persisted.account_display(),
            ipv4: persisted.ipv4.map_or_else(String::new, |ip| ip.to_string()),
            peer_count: 0,
            problem: None,
        };
        let (derp_ev_tx, derp_ev_rx) = mpsc::channel(256);
        let (stun_tx, stun_rx) = mpsc::channel(64);
        let node = Arc::new(Self {
            node_key: persisted.node_key()?,
            disco_key: PrivateKey::generate(),
            udp4: RwLock::new(udp4),
            udp6: RwLock::new(udp6),
            overlay: Mutex::new(OverlayState {
                persisted,
                self_user_id: 0,
                preferred_derp: 0,
                derp_map: DerpMap::default(),
                lan: Vec::new(),
                mapped: Vec::new(),
                relay_candidates: Vec::new(),
                peers: HashMap::new(),
                by_disco: HashMap::new(),
                by_ip: HashMap::new(),
                derp_clients: HashMap::new(),
                ways: HashMap::new(),
                host: None,
            }),
            derp_ev_tx,
            map_update_notify: Notify::new(),
            netmap_ready: Notify::new(),
            netcheck_notify: Notify::new(),
            stun_tx,
            status_tx: watch::Sender::new(status),
            tasks: Mutex::new(Vec::new()),
            closed: watch::Sender::new(false),
        });
        let dataplane = Arc::clone(&node);
        let netcheck = Arc::clone(&node);
        node.lock_tasks().extend([
            tokio::spawn(async move { dataplane.run_dataplane_loop(derp_ev_rx).await }),
            tokio::spawn(async move { netcheck.run_netcheck_loop(stun_rx).await }),
        ]);
        Ok(node)
    }

    pub fn status(&self) -> TailnetStatus {
        self.status_tx.borrow().clone()
    }

    pub fn subscribe_status(&self) -> watch::Receiver<TailnetStatus> {
        self.status_tx.subscribe()
    }

    pub fn subscribe_closed(&self) -> watch::Receiver<bool> {
        self.closed.subscribe()
    }

    pub fn state_json(&self) -> String {
        self.lock_overlay().persisted.to_json().unwrap_or_default()
    }

    /// Candidate desktop peers currently online in the Tailnet (excluding mobile clients).
    pub fn peers(&self) -> Vec<TailnetPeer> {
        let st = self.lock_overlay();
        peers_from_overlay(&st)
    }

    /// Whether `ip` belongs to a known peer in the current Tailnet NetMap.
    pub fn has_peer_ip(&self, ip: &str) -> bool {
        ip.trim()
            .parse::<IpAddr>()
            .is_ok_and(|addr| self.lock_overlay().by_ip.contains_key(&addr))
    }

    /// Opens this node as a way into a host's listener: what a Tailnet peer sends to `<this-mac-tailscale-ip>:5988`
    /// is decrypted in userspace and reaches the listener's port like any other datagram, so the peer's connections
    /// come out of `Listener::accept()`, and move to and from the Tailnet as the client finds better ways.
    pub fn attach_listener(self: &Arc<Self>, answerer: &Answerer) {
        let way: Arc<dyn Reply> = Arc::new(dial::HostWay(Arc::downgrade(self)));
        self.lock_overlay().host = Some((Arc::downgrade(answerer.port()), way));
    }

    pub async fn logout(&self) {
        let (persisted, node_pub) = {
            let st = self.lock_overlay();
            (st.persisted.clone(), self.node_key.public_bytes())
        };
        self.close();
        if let Ok(machine_key) = persisted.machine_key()
            && let Ok(Ok(ctrl)) =
                tokio::time::timeout(Duration::from_secs(5), ControlSession::connect(&persisted.control_url, &machine_key))
                    .await
        {
            let _ = tokio::time::timeout(
                Duration::from_secs(5),
                ctrl.register(&persisted, &node_pub, None, "", true),
            )
            .await;
        }
    }

    pub fn close(&self) {
        self.closed.send_replace(true);
        self.set_udp_socket(false, None);
        self.set_udp_socket(true, None);
        for handle in self.lock_tasks().drain(..) {
            handle.abort();
        }
        let mut st = self.lock_overlay();
        st.derp_clients.clear();
        st.ways.clear();
        st.host = None;
    }

    pub(super) fn udp_socket(&self, v6: bool) -> Option<Arc<UdpSocket>> {
        let slot = if v6 { &self.udp6 } else { &self.udp4 };
        slot.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub(super) fn set_udp_socket(&self, v6: bool, sock: Option<Arc<UdpSocket>>) {
        let slot = if v6 { &self.udp6 } else { &self.udp4 };
        *slot.write().unwrap_or_else(PoisonError::into_inner) = sock;
    }

    fn lock_overlay(&self) -> std::sync::MutexGuard<'_, OverlayState> {
        self.overlay.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_tasks(&self) -> std::sync::MutexGuard<'_, Vec<JoinHandle<()>>> {
        self.tasks.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for TailnetNode {
    fn drop(&mut self) {
        self.close();
    }
}

fn peers_from_overlay(st: &OverlayState) -> Vec<TailnetPeer> {
    let mut list: Vec<TailnetPeer> = st
        .peers
        .values()
        .filter(|slot| may_host(&slot.info))
        .filter_map(|slot| {
            let ip = slot.info.primary_ip()?.to_string();
            let raw = if !slot.info.hostname.is_empty() {
                slot.info.hostname.as_str()
            } else {
                slot.info.name.as_str()
            };
            let name = raw.strip_suffix("-pinnace").unwrap_or(raw).to_owned();
            let same_user = st.self_user_id != 0 && slot.info.user_id == st.self_user_id;
            let online = slot.info.online == Some(true);
            let is_pinnace = is_pinnace_peer(&slot.info);
            Some(TailnetPeer { ip, name, os: slot.info.os.clone(), same_user, online, is_pinnace })
        })
        .collect();
    list.sort_by_cached_key(|peer| {
        (!peer.is_pinnace, !peer.online, !peer.same_user, !peer.os.eq_ignore_ascii_case("macos"), peer.ip.clone())
    });
    list
}

/// Whether a peer could be a host: not known to be offline, and not a phone.
fn may_host(info: &PeerInfo) -> bool {
    info.online != Some(false) && !info.os.eq_ignore_ascii_case("ios") && !info.os.eq_ignore_ascii_case("android")
}

fn is_pinnace_peer(info: &PeerInfo) -> bool {
    let name = info.name.trim_end_matches('.');
    info.hostname.ends_with("-pinnace")
        || name.ends_with("-pinnace")
        || name.split('.').next().is_some_and(|first| first.ends_with("-pinnace"))
}
