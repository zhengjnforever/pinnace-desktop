//! Section 2: a client's ways to one host, and the one QUIC endpoint that runs over all of them. A way is a saved
//! address, an ICE pair or a Tailnet peer. Each is confirmed by a handshake of its own, with the host's pinned key, so
//! an address another host answers at is never used. The first way confirmed carries the first connection. From then
//! on every datagram of every connection goes over the best confirmed way: one confirmed later that ranks better takes
//! over with the next datagram, and the host follows, as QUIC migrates a connection whose datagrams come from a new
//! address. The connections see none of it: to quinn the host is at one made-up address.

use std::collections::BTreeSet;
use std::fmt::{self, Debug, Formatter};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};

use super::{
    Connection, Error, HANDSHAKE_TIMEOUT, Inbound, InboundQueue, PORT, PathKind, PathUpdater, QUIC_HEAD_START,
    UpdateStream, Writable, endpoint_config, quic, stream,
};

/// A confirmed way the client went on sending over for this long without a datagram back is taken for broken: the
/// next best carries the connections, and the way is confirmed anew. In a session the host answers within a quarter
/// second, as every report is acknowledged.
const STALE: Duration = Duration::from_secs(3);
/// How long a way's handshake may take: a Tailnet peer behind DERP starts with a WireGuard handshake of its own.
const PROBE_TIMEOUT: Duration = Duration::from_secs(8);
/// Ways that cost traffic while open close once no connection has run over the paths for this long: an ICE pair's
/// consent checks go out every 2 s, which would keep a phone's cellular radio from ever idling.
const IDLE: Duration = Duration::from_secs(120);
const IDLE_CHECK: Duration = Duration::from_secs(15);
const INBOUND: usize = 256;
/// Larger than any datagram, so none is cut short.
const DATAGRAM: usize = 65_536;

/// One way a client's datagrams reach the host.
pub(crate) trait Way: Send + Sync + 'static {
    /// Starts handing the way's incoming datagrams to `sink`. A task it gives stops with the way.
    fn receive(self: Arc<Self>, sink: Sink) -> Option<JoinHandle<()>>;
    /// Sends one datagram toward the host, without waiting.
    fn send(&self, datagram: &[u8]);
    /// What the datagrams travel over now, which ranks the way: the lower, the better.
    fn kind(&self) -> PathKind;
    /// The address the datagrams go to.
    fn remote(&self) -> IpAddr;
    /// Whether the way costs traffic while it is open, and so closes with `IDLE`.
    fn upkeep(&self) -> bool {
        false
    }
}

/// The way that carries the connections now, for the person to see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Active {
    pub kind: PathKind,
    /// The name the way was added under: a saved address's host, or the channel that found it.
    pub label: String,
    pub ip: IpAddr,
}

/// Hands a way's incoming datagrams to the paths it belongs to.
#[derive(Clone)]
pub(crate) struct Sink {
    mux: Weak<Mux>,
    id: u16,
}

impl Sink {
    /// False once the paths are gone.
    pub(crate) async fn deliver(&self, datagram: Bytes) -> bool {
        let Some(mux) = self.mux.upgrade() else { return false };
        if let Some(inbound) = mux.inbound(self.id, datagram) {
            let _ = mux.queue.send(inbound).await;
        }
        true
    }

    /// `deliver` for a caller that can't wait: a datagram the queue has no room for is dropped, as a full socket
    /// buffer drops one.
    pub(crate) fn deliver_now(&self, datagram: Bytes) {
        let Some(mux) = self.mux.upgrade() else { return };
        if let Some(inbound) = mux.inbound(self.id, datagram) {
            let _ = mux.queue.try_send(inbound);
        }
    }

    /// Takes the way out of its paths, as when it failed.
    pub(crate) fn remove(&self) {
        if let Some(mux) = self.mux.upgrade() {
            mux.remove(self.id);
        }
    }
}

/// A client's ways to one host. Every session, check and feed to the host connects over the same one.
pub struct Paths(Arc<Shared>);

struct Shared {
    endpoint: quinn::Endpoint,
    mux: Arc<Mux>,
    config: Arc<rustls::ClientConfig>,
}

impl Paths {
    /// Paths with no way yet, to the host `config` accepts. Must be called inside a tokio runtime.
    pub fn new(config: Arc<rustls::ClientConfig>) -> Result<Self, Error> {
        let runtime = quinn::default_runtime().ok_or_else(|| Error::QuicConfig("no async runtime".into()))?;
        let (queue, inbound) = mpsc::channel(INBOUND);
        let (stale, mut went_stale) = mpsc::unbounded_channel();
        let mux = Arc::new(Mux {
            state: Mutex::new(State::new()),
            inbound: InboundQueue::new(inbound),
            queue,
            stale,
            changed: watch::Sender::new(0),
        });
        let endpoint = quinn::Endpoint::new_with_abstract_socket(endpoint_config(), None, mux.clone(), runtime)?;
        let shared = Arc::new(Shared { endpoint, mux, config });
        let confirming = Arc::downgrade(&shared);
        tokio::spawn(async move {
            while let Some(id) = went_stale.recv().await {
                let Some(shared) = confirming.upgrade() else { return };
                shared.probe(id);
            }
        });
        tokio::spawn(close_when_idle(Arc::downgrade(&shared)));
        Ok(Paths(shared))
    }

    /// Adds a saved address, which `connect` also tries over TCP. It stays when the host doesn't answer at it, to be
    /// confirmed again later. Added again, it is confirmed anew unless it is.
    pub async fn add_address(&self, remote: SocketAddr, label: String) -> Result<(), Error> {
        {
            let mut st = self.0.mux.lock();
            if !st.addresses.iter().any(|(address, host)| *address == remote && *host == label) {
                st.addresses.push((remote, label.clone()));
            }
        }
        self.add_udp(remote, label, PathKind::Direct, true).await?;
        Ok(())
    }

    /// Takes out the saved addresses whose host and port, as they were added, are none of `kept`, as when the person
    /// edited or deleted one: the host isn't looked for there again, over UDP or TCP. An address two saved hosts
    /// lead to stays while one of them does.
    pub fn keep_addresses(&self, kept: &[(String, u16)]) {
        let gone: Vec<u16> = {
            let mut st = self.0.mux.lock();
            st.addresses.retain(|(address, host)| kept.iter().any(|(kept, port)| kept == host && *port == address.port()));
            let remaining: Vec<String> = st.addresses.iter().map(|(address, _)| address.to_string()).collect();
            st.legs.iter().filter(|leg| leg.saved && !remaining.contains(&leg.key)).map(|leg| leg.id).collect()
        };
        gone.into_iter().for_each(|id| self.0.mux.remove(id));
    }

    /// Adds a UDP address as a way of `kind`.
    pub(crate) async fn add_udp(&self, remote: SocketAddr, label: String, kind: PathKind, saved: bool) -> Result<u16, Error> {
        let key = remote.to_string();
        if let Some(id) = self.again(&key) {
            return Ok(id);
        }
        let socket = bind(remote).await.inspect_err(|error| log::warn!("no socket toward {label}: {error}"))?;
        let way = Arc::new(Udp { remote, kind, socket: RwLock::new(Arc::new(socket)) });
        Ok(self.add(key, label, way, saved))
    }

    /// Adds a way and starts confirming it. `key` tells the way from every other, so `again` finds it. A way that
    /// isn't `saved` was found for now, as an ICE pair is: it is taken out again when the host doesn't answer over it.
    pub(crate) fn add(&self, key: String, label: String, way: Arc<dyn Way>, saved: bool) -> u16 {
        let mux = &self.0.mux;
        let (id, address) = mux.lock().issue();
        // Outside the lock: a way may take a lock of its own to start receiving.
        let receiving = Arc::clone(&way).receive(Sink { mux: Arc::downgrade(mux), id });
        let now = Instant::now();
        mux.lock().legs.push(Leg {
            id,
            key,
            label,
            way,
            saved,
            address,
            probing: false,
            confirmed: false,
            refused: false,
            last_sent: now,
            unanswered_since: now,
            receiving: receiving.map(|task| task.abort_handle()),
        });
        self.0.probe(id);
        id
    }

    /// The way added under `key`, if it is still there, confirmed anew unless the host is known to answer over it.
    pub(crate) fn again(&self, key: &str) -> Option<u16> {
        let id = self.0.mux.lock().legs.iter().find(|leg| leg.key == key)?.id;
        self.0.recheck("added again", |leg| leg.id == id && !leg.answers());
        Some(id)
    }

    /// The first of the ways `ids` the host answers over, once one has; none when every one is gone or was not
    /// answered.
    pub(crate) async fn first_confirmed(&self, ids: &[u16]) -> Option<u16> {
        let mut changed = self.0.mux.changed.subscribe();
        loop {
            {
                let st = self.0.mux.lock();
                let mut asked = st.legs.iter().filter(|leg| ids.contains(&leg.id));
                if let Some(confirmed) = asked.clone().find(|leg| leg.confirmed) {
                    return Some(confirmed.id);
                }
                if !asked.any(|leg| leg.probing) {
                    return None;
                }
            }
            let _ = changed.changed().await;
        }
    }

    /// Whether the host answered over way `id`, once its handshake has ended either way.
    pub(crate) async fn probed(&self, id: u16) -> bool {
        self.first_confirmed(&[id]).await.is_some()
    }

    /// Returns once a way is confirmed.
    pub async fn confirmed(&self) {
        let mut changed = self.0.mux.changed.subscribe();
        while !self.0.mux.lock().legs.iter().any(|leg| leg.confirmed) {
            let _ = changed.changed().await;
        }
    }

    /// Returns once no way is being confirmed.
    pub async fn settled(&self) {
        let mut changed = self.0.mux.changed.subscribe();
        while self.0.mux.lock().legs.iter().any(|leg| leg.probing) {
            let _ = changed.changed().await;
        }
    }

    /// Confirms anew every way the host isn't known to answer over, as before a connection that begins after a pause:
    /// the client may have left a way behind with the network it was on, and one the host didn't answer over may be in
    /// reach now.
    pub fn refresh(&self) {
        self.0.recheck("refreshed", |leg| !leg.answers());
    }

    /// Confirms every way anew, as when the client's network changed: where it is now, none is known to be in reach.
    /// The connections stay on the way they go by until one is confirmed.
    pub fn renew(&self) {
        self.0.recheck("the network changed", |_| true);
    }

    /// The best kind among the confirmed ways.
    pub fn best(&self) -> Option<PathKind> {
        self.0.mux.lock().legs.iter().filter(|leg| leg.confirmed).map(|leg| leg.way.kind()).min_by_key(|kind| *kind as u8)
    }

    /// The way that carries the connections now; none before the first is confirmed.
    pub fn active(&self) -> Option<Active> {
        let st = self.0.mux.lock();
        let leg = st.legs.iter().find(|leg| Some(leg.id) == st.current)?;
        Some(Active { kind: leg.way.kind(), label: leg.label.clone(), ip: leg.way.remote() })
    }

    /// The key of the host the confirmed ways lead to.
    pub(crate) fn key(&self) -> Option<String> {
        self.0.mux.lock().key.clone()
    }

    /// Whether a host answered at a saved address with a key the paths don't accept.
    pub fn refused_key(&self) -> bool {
        self.0.mux.lock().legs.iter().any(|leg| leg.refused)
    }

    /// A connection to the host over the best confirmed way, waiting for the first to be confirmed. Once QUIC's handshake
    /// hasn't finished `QUIC_HEAD_START` in, the saved addresses are tried over TCP as well, whichever finishes first
    /// carrying the connection: a network that drops UDP. Not before, or every connection would cost the host a TLS
    /// handshake it throws away. A connection over TCP stays on TCP.
    pub async fn connect(&self) -> Result<Connection, Error> {
        let tcp = async {
            tokio::time::sleep(QUIC_HEAD_START).await;
            self.tcp_handshake().await
        };
        let handshake = tokio::select! {
            biased;
            handshake = self.quic_handshake() => handshake?,
            handshake = tcp => {
                log::info!("connecting over TCP: QUIC's handshake took longer than {QUIC_HEAD_START:?}");
                return handshake.finish().await;
            }
        };
        let mut connection = handshake.finish().await?;
        connection.keep(self.0.clone());
        let mut st = self.0.mux.lock();
        connection.set_path_kind(st.kind);
        st.watchers.push(connection.path_updater());
        Ok(connection)
    }

    /// Opens a `version = 0` bootstrap update stream over the best confirmed way (or TCP fallback).
    pub async fn update(&self) -> Result<UpdateStream, Error> {
        let tcp = async {
            tokio::time::sleep(QUIC_HEAD_START).await;
            self.tcp_handshake().await
        };
        let mut stream = tokio::select! {
            biased;
            handshake = self.quic_handshake() => handshake?.finish_update().await?,
            handshake = tcp => handshake.finish_update().await?,
        };
        stream.keep(self.0.clone());
        Ok(stream)
    }

    async fn quic_handshake(&self) -> Result<quic::Handshake, Error> {
        let mux = &self.0.mux;
        let mut changed = mux.changed.subscribe();
        loop {
            // The first handshake is asked whether it is open, and dropped when not, with the lock let go: both take its
            // connection's lock, which quinn holds while it sends, and sending takes this one.
            let (first, home) = {
                let mut st = mux.lock();
                (st.first.take(), st.home.filter(|_| st.legs.iter().any(|leg| leg.confirmed)))
            };
            // The handshake that confirmed the first way is the first connection's, while the host still holds it.
            if let Some(first) = first.filter(quic::Handshake::is_open) {
                return Ok(first);
            }
            let Some(home) = home else {
                let _ = changed.changed().await;
                continue;
            };
            let handshake = quic::handshake(self.0.endpoint.clone(), home, self.0.config.clone());
            return tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake)
                .await
                .map_err(|_| Error::HandshakeTimeout(HANDSHAKE_TIMEOUT))?;
        }
    }

    /// The first TCP handshake to finish at a saved address; never, when none does.
    async fn tcp_handshake(&self) -> stream::Handshake<TcpStream> {
        let addresses: BTreeSet<SocketAddr> = self.0.mux.lock().addresses.iter().map(|(address, _)| *address).collect();
        let mut attempts = JoinSet::new();
        for address in addresses {
            attempts.spawn(stream::tcp_handshake(address, self.0.config.clone()));
        }
        while let Some(attempt) = attempts.join_next().await {
            if let Ok(Ok(handshake)) = attempt {
                return handshake;
            }
        }
        std::future::pending().await
    }
}

impl Shared {
    /// Takes each way `which` picks for unconfirmed and confirms it anew, `why` saying what for in the log.
    fn recheck(self: &Arc<Self>, why: &str, which: impl Fn(&Leg) -> bool) {
        let picked: Vec<u16> = {
            let mut st = self.mux.lock();
            let legs = st.legs.iter_mut().filter(|leg| !leg.probing && which(leg));
            legs.map(|leg| {
                leg.confirmed = false;
                leg.id
            })
            .collect()
        };
        if !picked.is_empty() {
            log::info!("confirming {} ways anew: {why}", picked.len());
        }
        picked.into_iter().for_each(|id| self.probe(id));
    }

    /// Confirms way `id` by a handshake over it alone, at an address made up for the attempt. The first way ever
    /// confirmed keeps its handshake for the first connection; any other handshake has done its work and closes.
    fn probe(self: &Arc<Self>, id: u16) {
        let address = {
            let mut st = self.mux.lock();
            let (_, address) = st.issue();
            let Some(leg) = st.legs.iter_mut().find(|leg| leg.id == id && !leg.probing) else { return };
            leg.probing = true;
            leg.address = address;
            address
        };
        self.mux.changed.send_modify(|count| *count += 1);
        let shared = Arc::clone(self);
        let began = Instant::now();
        tokio::spawn(async move {
            let handshake = quic::handshake(shared.endpoint.clone(), address, shared.config.clone());
            let mut outcome = tokio::time::timeout(PROBE_TIMEOUT, handshake).await.ok();
            let failed = {
                let mut st = shared.mux.lock();
                let now = Instant::now();
                let refused = matches!(&outcome, Some(Err(error)) if quic::refused_key(error));
                // Every confirmed way leads to one host. Paths that accept several keys, as a person's own Macs',
                // may be answered by another of them at an address that changed hands: a connection sent there
                // would end. The host is whichever answered first while no way was confirmed.
                if !st.legs.iter().any(|leg| leg.confirmed) {
                    st.key = None;
                }
                let confirmed = match &outcome {
                    Some(Ok(handshake)) => st.key.get_or_insert_with(|| handshake.key().to_owned()) == handshake.key(),
                    _ => false,
                };
                let found = st.legs.iter_mut().find(|leg| leg.id == id).map(|leg| {
                    (leg.probing, leg.confirmed, leg.refused) = (false, confirmed, refused);
                    (leg.last_sent, leg.unanswered_since) = (now, now);
                    (leg.way.kind(), leg.saved, leg.label.clone())
                });
                if let Some((kind, _, label)) = &found {
                    let took = began.elapsed().as_millis();
                    match &outcome {
                        Some(Ok(_)) if confirmed => log::info!("the way by {label}, {kind:?}, answers: {took} ms"),
                        Some(Ok(_)) => log::info!("the way by {label}, {kind:?}, leads to another host: {took} ms"),
                        Some(Err(error)) => log::info!("the way by {label}, {kind:?}, failed in {took} ms: {error}"),
                        None => log::info!("the way by {label}, {kind:?}, didn't answer in {took} ms"),
                    }
                }
                if let Some((kind, _, _)) = found
                    && confirmed
                    && st.home.is_none()
                {
                    log::info!("the first way to the host is {kind:?}");
                    (st.home, st.current, st.kind) = (Some(address), Some(id), kind);
                    st.first = outcome.take().and_then(Result::ok);
                }
                found.is_some_and(|(_, saved, _)| !confirmed && !saved)
            };
            if failed {
                shared.mux.remove(id);
            }
            shared.mux.changed.send_modify(|count| *count += 1);
        });
    }
}

/// Closes the ways that cost traffic once no connection has run over the paths for `IDLE`. Handshakes are counted as
/// well as open connections, since a status check opens and closes one between two looks.
async fn close_when_idle(shared: Weak<Shared>) {
    let mut seen = 0;
    let mut idle_since = Instant::now();
    loop {
        tokio::time::sleep(IDLE_CHECK).await;
        let Some(shared) = shared.upgrade() else { return };
        let handshakes = shared.endpoint.stats().outgoing_handshakes;
        if shared.endpoint.open_connections() > 0 || handshakes != seen {
            seen = handshakes;
            idle_since = Instant::now();
            continue;
        }
        if idle_since.elapsed() < IDLE {
            continue;
        }
        let costly: Vec<u16> = shared.mux.lock().legs.iter().filter(|leg| leg.way.upkeep()).map(|leg| leg.id).collect();
        costly.into_iter().for_each(|id| shared.mux.remove(id));
    }
}

/// One way and how it stands.
struct Leg {
    id: u16,
    key: String,
    label: String,
    way: Arc<dyn Way>,
    saved: bool,
    /// The address the handshake that confirms it goes to; the first way's is the address every connection goes to.
    address: SocketAddr,
    probing: bool,
    confirmed: bool,
    /// Whether a host answered its last handshake with a key the paths don't accept.
    refused: bool,
    last_sent: Instant,
    /// When the host was last heard over it, or the client began sending after a pause since.
    unanswered_since: Instant,
    receiving: Option<AbortHandle>,
}

impl Leg {
    /// Whether the host is known to answer over the way: it was confirmed, and heard over within `STALE`. A way that
    /// carried nothing since may have been left behind.
    fn answers(&self) -> bool {
        self.confirmed && self.unanswered_since.elapsed() < STALE
    }
}

impl Drop for Leg {
    fn drop(&mut self) {
        if let Some(receiving) = &self.receiving {
            receiving.abort();
        }
    }
}

struct State {
    issued: u16,
    /// The address every connection goes to, once a way is confirmed: datagrams to it take the best confirmed way.
    home: Option<SocketAddr>,
    legs: Vec<Leg>,
    /// The way the connections' datagrams took last.
    current: Option<u16>,
    kind: PathKind,
    /// The way a connection's handshake takes and when it last did: the host drops a handshake's datagrams from any
    /// other address, so one under way when a better way is confirmed stays where it began. Sessions, checks and feeds
    /// all connect the moment the first way is confirmed, which is just when a second one tends to be.
    handshaking: Option<(u16, Instant)>,
    first: Option<quic::Handshake>,
    /// The key of the host the confirmed ways lead to.
    key: Option<String>,
    watchers: Vec<PathUpdater>,
    /// The saved addresses, for TCP, each with the host it was added under.
    addresses: Vec<(SocketAddr, String)>,
}

impl State {
    fn new() -> Self {
        State {
            issued: 0,
            home: None,
            legs: Vec::new(),
            current: None,
            kind: PathKind::Unknown,
            handshaking: None,
            first: None,
            key: None,
            watchers: Vec::new(),
            addresses: Vec::new(),
        }
    }

    /// A number no way or attempt had, and the address made up for it.
    fn issue(&mut self) -> (u16, SocketAddr) {
        self.issued += 1;
        (self.issued, SocketAddr::new(Ipv6Addr::new(0xfd50, 0x494e, 0, 0, 0, 0, 0, self.issued).into(), PORT))
    }

    /// The way a datagram to `home` takes: the best confirmed one, the one in use among equals, or the one in use
    /// while none is confirmed. A way in use that stopped answering is confirmed anew.
    fn route(&mut self, handshake: bool, stale: &mpsc::UnboundedSender<u16>) -> Option<Arc<dyn Way>> {
        let now = Instant::now();
        let current = self.current;
        if let Some(leg) = self.legs.iter_mut().find(|leg| Some(leg.id) == current && leg.confirmed) {
            if now.duration_since(leg.last_sent) >= STALE {
                leg.unanswered_since = now;
            } else if now.duration_since(leg.unanswered_since) >= STALE {
                log::info!("the way by {} stopped answering", leg.label);
                leg.confirmed = false;
                let _ = stale.send(leg.id);
            }
        }
        let best = (0..self.legs.len())
            .filter(|&at| self.legs[at].confirmed)
            .min_by_key(|&at| (self.legs[at].way.kind() as u8, Some(self.legs[at].id) != current))
            .or_else(|| self.legs.iter().position(|leg| Some(leg.id) == current))?;
        let kind = self.legs[best].way.kind();
        if Some(self.legs[best].id) != current {
            log::info!("connections go by {} now, {kind:?}", self.legs[best].label);
            self.current = Some(self.legs[best].id);
        }
        if kind != self.kind {
            self.kind = kind;
            self.watchers.retain(|watcher| watcher.set(kind));
        }
        let pinned = self.handshaking.filter(|(_, at)| handshake && now.duration_since(*at) < STALE).map(|(id, _)| id);
        let at = self.legs.iter().position(|leg| Some(leg.id) == pinned && leg.confirmed).unwrap_or(best);
        if handshake {
            self.handshaking = Some((self.legs[at].id, now));
        }
        self.legs[at].last_sent = now;
        Some(Arc::clone(&self.legs[at].way))
    }
}

/// The socket the paths' QUIC endpoint runs on.
struct Mux {
    state: Mutex<State>,
    inbound: InboundQueue,
    queue: mpsc::Sender<Inbound>,
    /// The ways that stopped answering, to be confirmed anew.
    stale: mpsc::UnboundedSender<u16>,
    /// Counts the ways that came, went, or began or ended a handshake.
    changed: watch::Sender<u64>,
}

impl Mux {
    fn lock(&self) -> MutexGuard<'_, State> {
        let asked = Instant::now();
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        // Every datagram takes the lock, so a holder that keeps it stalls every connection over the paths.
        if asked.elapsed() >= Duration::from_millis(50) {
            log::warn!("waited {} ms for the paths' lock", asked.elapsed().as_millis());
        }
        st
    }

    /// A datagram that came by way `id`, as quinn is to see it. A way being confirmed gets its handshake's datagrams
    /// at its own address; everything else is the connections', at `home`. None for a way that is gone.
    fn inbound(&self, id: u16, payload: Bytes) -> Option<Inbound> {
        let mut st = self.lock();
        let home = st.home;
        let leg = st.legs.iter_mut().find(|leg| leg.id == id)?;
        let from = if leg.probing && is_handshake(&payload) {
            leg.address
        } else {
            leg.unanswered_since = Instant::now();
            home.unwrap_or(leg.address)
        };
        Some(Inbound { payload, from, to: None })
    }

    fn remove(&self, id: u16) {
        let removed = {
            let mut st = self.lock();
            let at = st.legs.iter().position(|leg| leg.id == id);
            at.map(|at| st.legs.remove(at))
        };
        if let Some(leg) = &removed {
            log::info!("took out the way by {}, {:?}", leg.label, leg.way.kind());
        }
        // Outside the lock: a way may close sockets and agents as it goes.
        drop(removed);
        self.changed.send_modify(|count| *count += 1);
    }
}

/// Whether a QUIC datagram begins with a long header, as only a handshake's do (RFC 9000 section 17.2).
fn is_handshake(datagram: &[u8]) -> bool {
    datagram.first().is_some_and(|first| first & 0x80 != 0)
}

impl Debug for Mux {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("Paths").finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for Mux {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable)
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let way = {
            let mut st = self.lock();
            if Some(transmit.destination) == st.home {
                st.route(is_handshake(transmit.contents), &self.stale)
            } else {
                st.legs.iter().find(|leg| leg.address == transmit.destination).map(|leg| Arc::clone(&leg.way))
            }
        };
        if let Some(way) = way {
            way.send(transmit.contents);
        }
        Ok(())
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        self.inbound.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0))
    }
}

/// A UDP address as a way: a socket of its own, so the host tells the ways apart by where their datagrams come from.
struct Udp {
    remote: SocketAddr,
    kind: PathKind,
    socket: RwLock<Arc<UdpSocket>>,
}

async fn bind(remote: SocketAddr) -> io::Result<UdpSocket> {
    let local: IpAddr = if remote.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    UdpSocket::bind((local, 0)).await
}

impl Udp {
    fn socket(&self) -> Arc<UdpSocket> {
        Arc::clone(&self.socket.read().unwrap_or_else(PoisonError::into_inner))
    }
}

impl Way for Udp {
    fn receive(self: Arc<Self>, sink: Sink) -> Option<JoinHandle<()>> {
        Some(tokio::spawn(async move {
            let mut buffer = vec![0; DATAGRAM];
            loop {
                match self.socket().recv_from(&mut buffer).await {
                    Ok((length, from)) if (from.ip(), from.port()) == (self.remote.ip(), self.remote.port()) => {
                        if !sink.deliver(Bytes::copy_from_slice(&buffer[..length])).await {
                            return;
                        }
                    }
                    Ok(_) => {}
                    // iOS takes a socket away when the network under it goes: a new one takes its place.
                    Err(error) => {
                        log::warn!("the socket to {} failed ({error}); replacing it", self.remote);
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        if let Ok(fresh) = bind(self.remote).await {
                            *self.socket.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(fresh);
                        }
                    }
                }
            }
        }))
    }

    fn send(&self, datagram: &[u8]) {
        let socket = self.socket();
        // A socket is not writable before its first turn in the runtime, which the first datagram comes ahead of;
        // dropped, a handshake's would go out again a second later.
        if socket.try_send_to(datagram, self.remote).is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock) {
            let (datagram, remote) = (Bytes::copy_from_slice(datagram), self.remote);
            tokio::spawn(async move {
                let _ = socket.send_to(&datagram, remote).await;
            });
        }
    }

    fn kind(&self) -> PathKind {
        self.kind
    }

    fn remote(&self) -> IpAddr {
        self.remote.ip()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use crate::tls::{AcceptedKeys, client_config};

    #[tokio::test]
    async fn an_address_no_longer_saved_is_taken_out() {
        let (host, client) = (Identity::generate().unwrap(), Identity::generate().unwrap());
        let paths = Paths::new(client_config(&client, AcceptedKeys::only([host.key()])).unwrap()).unwrap();
        let (a, b): (SocketAddr, SocketAddr) = ("127.0.0.1:9".parse().unwrap(), "127.0.0.1:10".parse().unwrap());
        paths.add_address(a, "mac.local".into()).await.unwrap();
        paths.add_address(a, "10.0.0.2".into()).await.unwrap();
        paths.add_address(b, "mac.local".into()).await.unwrap();

        // Both hosts lead to `a`: it stays while one of them does.
        paths.keep_addresses(&[("10.0.0.2".into(), 9)]);
        let saved = |paths: &Paths| {
            let st = paths.0.mux.lock();
            (st.addresses.clone(), st.legs.iter().filter(|leg| leg.saved).map(|leg| leg.key.clone()).collect::<Vec<_>>())
        };
        assert_eq!(saved(&paths), (vec![(a, "10.0.0.2".to_owned())], vec![a.to_string()]));

        paths.keep_addresses(&[]);
        assert_eq!(saved(&paths), (vec![], vec![]));
    }
}
