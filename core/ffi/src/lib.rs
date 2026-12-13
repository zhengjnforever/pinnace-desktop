//! The UniFFI face of `pinnace-core`, for the Swift and Kotlin apps: device identities, the host's `Listener`, a
//! client's `PathGroup`, and `Connection`s that send and receive frames. Frame payloads cross as bytes, and `codec` reads
//! and writes what is in them, so every app speaks the protocol through the same code.

uniffi::setup_scaffolding!();

pub mod codec;

use std::future::poll_fn;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::pin;
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::{Duration, Instant};

use pinnace_core::tailnet::{self, LoginSession, Problem as TailnetProblem, TailnetNode, TailnetPeer, TailnetStatus};
use pinnace_core::tls::{self, AcceptedKeys};
use pinnace_core::transport::{self, Carrier, IceServer, Mapping, PathKind};
use pinnace_core::wire::{self, Channel, UpdateStage};
use pinnace_core::identity;
use tokio::runtime::Runtime;
use tokio::sync::{Mutex, oneshot, watch};

/// Where the core's sockets, timers and tasks live. The apps poll this crate's futures on their own executors' threads,
/// which tokio knows nothing of, so `on_runtime` enters it around every poll.
static RUNTIME: LazyLock<Runtime> = LazyLock::new(|| {
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    // The phone runs one stream, which two threads keep up with; one per core would be six, competing with decoding
    // and the interface for the performance cores.
    #[cfg(target_os = "ios")]
    builder.worker_threads(2);
    // The Mac's sessions are a few streams too; one thread per core would be as many as it has, for no more throughput.
    #[cfg(target_os = "macos")]
    builder.worker_threads(4);
    builder.enable_all().thread_name("pinnace-core").build().expect("a tokio runtime")
});

async fn on_runtime<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    poll_fn(|context| {
        let _entered = RUNTIME.enter();
        future.as_mut().poll(context)
    })
    .await
}

/// What went wrong, by kind. `detail` is for logs, in English; the apps word the kinds people see themselves.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum PinnaceError {
    /// The peer speaks another protocol version than `own`.
    #[error("peer speaks protocol version {peer}, this end speaks {own}")]
    VersionMismatch { peer: u8, own: u8 },
    /// The peer broke the protocol.
    #[error("{detail}")]
    Protocol { detail: String },
    /// Nothing came from the peer for longer than its phase allows.
    #[error("{detail}")]
    Dead { detail: String },
    /// The connection or listener is closed, by either end.
    #[error("closed")]
    Closed,
    /// The way to the peer: resolving, sockets, TLS, QUIC.
    #[error("{detail}")]
    Network { detail: String },
    /// A device key or certificate that can't be used.
    #[error("{detail}")]
    Identity { detail: String },
    /// Tailscale won't have this node, or its saved state can't be read.
    #[error("{problem:?}")]
    Tailnet { problem: TailnetProblem },
}

impl From<transport::Error> for PinnaceError {
    fn from(error: transport::Error) -> Self {
        match &error {
            transport::Error::Closed => PinnaceError::Closed,
            transport::Error::Dead(_) => PinnaceError::Dead { detail: error.to_string() },
            transport::Error::Wire(wire::Error::UnsupportedVersion(peer)) => {
                PinnaceError::VersionMismatch { peer: *peer, own: wire::VERSION }
            }
            _ if error.is_protocol_error() => PinnaceError::Protocol { detail: error.to_string() },
            _ => PinnaceError::Network { detail: error.to_string() },
        }
    }
}

impl From<identity::Error> for PinnaceError {
    fn from(error: identity::Error) -> Self {
        PinnaceError::Identity { detail: error.to_string() }
    }
}

impl From<tailnet::Error> for PinnaceError {
    fn from(error: tailnet::Error) -> Self {
        match error {
            tailnet::Error::Closed => PinnaceError::Closed,
            tailnet::Error::Transport(inner) => inner.into(),
            tailnet::Error::Auth(problem) => PinnaceError::Tailnet { problem },
            tailnet::Error::State(detail) => PinnaceError::Tailnet { problem: TailnetProblem::BadState { detail } },
            other => PinnaceError::Network { detail: other.to_string() },
        }
    }
}

#[uniffi::remote(Enum)]
pub enum Channel {
    Control,
    Video,
    Audio,
    Input,
    Blob,
    Ping,
    Pong,
    Report,
    VideoPart,
    Tunnel,
    Bottle,
}

#[uniffi::remote(Enum)]
pub enum Carrier {
    Stream,
    Quic,
}

/// What a connection's packets travel over: direct, LAN/punched P2P, Tailnet Peer Relay, or TURN/DERP relay.
#[uniffi::remote(Enum)]
pub enum PathKind {
    Direct,
    Lan,
    Punched,
    PeerRelay,
    Relayed,
    Unknown,
}

#[uniffi::remote(Enum)]
pub enum UpdateStage {
    Checking,
    Installing,
    Restarting,
    UpToDate,
    Refused,
    Failed,
    Busy,
}

/// A frame as `Connection` hands it over: inflated, and a video packet sent in parts already joined.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Frame {
    pub channel: Channel,
    pub payload: Vec<u8>,
    /// For a video packet received, the microseconds from its first byte to its last: how long the path took to carry
    /// it, which with its size gives the path's capacity. Zero otherwise, and ignored by `send`.
    #[uniffi(default = 0)]
    pub took_us: u32,
}

/// This device's key pair and certificate. The app keeps `certificate` and `private_key` and gives them back to
/// `from_der` on the next launch.
#[derive(uniffi::Object)]
pub struct Identity(identity::Identity);

#[uniffi::export]
impl Identity {
    #[uniffi::constructor]
    pub fn generate() -> Result<Arc<Self>, PinnaceError> {
        Ok(Arc::new(Identity(identity::Identity::generate()?)))
    }

    /// The certificate and the PKCS #8 private key, both DER.
    #[uniffi::constructor]
    pub fn from_der(certificate: Vec<u8>, private_key: Vec<u8>) -> Result<Arc<Self>, PinnaceError> {
        Ok(Arc::new(Identity(identity::Identity::from_der(certificate, private_key)?)))
    }

    /// The key other devices know this one by (section 1).
    pub fn key(&self) -> String {
        self.0.key().to_string()
    }

    pub fn certificate(&self) -> Vec<u8> {
        self.0.certificate().to_vec()
    }

    pub fn private_key(&self) -> Vec<u8> {
        self.0.private_key_der().to_vec()
    }
}

/// One session with a peer. One task may wait in `recv` while others `send`. `close`, or letting go of it, ends it.
#[derive(uniffi::Object)]
pub struct Connection {
    carrier: Carrier,
    same_tailnet_user: bool,
    peer_key: String,
    peer_ip: String,
    sender: transport::Sender,
    connection: Mutex<Option<transport::Connection>>,
    closed: watch::Sender<bool>,
}

impl Connection {
    fn new(connection: transport::Connection) -> Arc<Self> {
        Arc::new(Connection {
            carrier: connection.carrier(),
            same_tailnet_user: connection.is_same_tailnet_user(),
            peer_key: connection.peer_key().to_string(),
            peer_ip: connection.address().ip().to_string(),
            sender: connection.sender(),
            connection: Mutex::new(Some(connection)),
            closed: watch::Sender::new(false),
        })
    }
}

#[uniffi::export]
impl Connection {
    pub fn carrier(&self) -> Carrier {
        self.carrier
    }

    /// Live transport path classification, backed by a lock-free atomic in `Link`.
    pub fn path_kind(&self) -> PathKind {
        self.sender.path_kind()
    }

    /// Whether the connection arrived over an authenticated WireGuard session of this host's own Tailnet user.
    pub fn is_same_tailnet_user(&self) -> bool {
        self.same_tailnet_user
    }

    /// QUIC's current round-trip estimate in milliseconds; 0 on the stream carrier, which has none.
    pub fn rtt_ms(&self) -> u32 {
        self.sender.rtt().map_or(0, |rtt| u32::try_from(rtt.as_millis()).unwrap_or(u32::MAX))
    }

    /// The key the peer's certificate holds. A host decides admission by it.
    pub fn peer_key(&self) -> String {
        self.peer_key.clone()
    }

    /// The address the peer's packets came from, without a port. A host counts unadmitted clients by it.
    pub fn peer_ip(&self) -> String {
        self.peer_ip.clone()
    }

    /// Sends `frame` the way its channel goes on this carrier.
    pub async fn send(&self, frame: Frame) -> Result<(), PinnaceError> {
        let frame = wire::Frame::new(frame.channel, frame.payload).map_err(transport::Error::from)?;
        on_runtime(self.sender.send(frame)).await?;
        Ok(())
    }

    /// The next frame from the peer. Pings are answered and not returned. After an error the connection is done.
    pub async fn recv(&self) -> Result<Frame, PinnaceError> {
        on_runtime(async {
            let mut closed = self.closed.subscribe();
            let mut connection = self.connection.lock().await;
            let Some(open) = connection.as_mut() else { return Err(PinnaceError::Closed) };
            let received = tokio::select! {
                received = open.recv_timed() => received,
                _ = closed.wait_for(|closed| *closed) => Err(transport::Error::Closed),
            };
            if *self.closed.borrow() {
                *connection = None;
            }
            let (frame, took) = received?;
            Ok(Frame {
                channel: frame.channel,
                payload: frame.payload.into(),
                took_us: u32::try_from(took.as_micros()).unwrap_or(u32::MAX),
            })
        })
        .await
    }

    /// A host calls this as it lets the client in, before it sends `hello`.
    pub fn admit(&self) {
        self.sender.admit();
    }

    /// Either end calls this as the `session` phase begins, with `sessionReady`.
    pub fn enter_session(&self) {
        self.sender.enter_session();
    }

    /// The bytes of video handed to `send` that haven't gone out yet. An encoder skips pictures while this is large.
    pub fn video_backlog(&self) -> u64 {
        self.sender.video_backlog() as u64
    }

    /// Ends the connection. A `recv` waiting returns `Closed`.
    pub fn close(&self) {
        self.closed.send_replace(true);
        if let Ok(mut connection) = self.connection.try_lock() {
            // Its ICE agent closes on the runtime, and the app's thread that calls this is not one.
            let _entered = RUNTIME.enter();
            *connection = None;
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        let _entered = RUNTIME.enter();
        drop(self.connection.get_mut().take());
    }
}

/// A STUN or TURN server from an `iceServers` entry (section 11). Empty `username` and `credential` mean none.
#[uniffi::remote(Record)]
pub struct IceServer {
    pub url: String,
    pub username: String,
    pub credential: String,
}

/// How a side's NAT maps its sockets, from what the STUN servers saw (section 11). It goes in the signal beside the
/// candidates.
#[uniffi::remote(Enum)]
pub enum Mapping {
    Independent,
    Dependent,
    Unknown,
}

/// Where the ICE and TURN libraries' log records go, for the app to write them to its own log.
#[uniffi::export(with_foreign)]
pub trait LogSink: Send + Sync {
    fn record(&self, level: String, target: String, message: String);
}

static SINK: OnceLock<Arc<dyn LogSink>> = OnceLock::new();

struct Bridge;

impl log::Log for Bridge {
    /// Forwards ICE, TURN, STUN and core transport milestones at `Info` and above (`Warn`, `Error`), keeping NAT
    /// classification, punching, state transitions and errors while dropping per-packet `Debug`/`Trace` traffic.
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        let target = metadata.target();
        metadata.level() <= log::Level::Info
            && ["webrtc_ice", "turn", "stun", "pinnace_core", "pinnace_ffi"].iter().any(|prefix| target.starts_with(prefix))
    }

    fn log(&self, record: &log::Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        if let Some(sink) = SINK.get() {
            sink.record(record.level().to_string(), record.target().to_owned(), record.args().to_string());
        }
    }

    fn flush(&self) {}
}

/// Sends the core's log records to `sink` from now on, with the runtime's health. Only the first call takes effect.
#[uniffi::export]
pub fn set_log_sink(sink: Arc<dyn LogSink>) {
    if SINK.set(sink).is_err() {
        return;
    }
    if log::set_logger(&Bridge).is_ok() {
        log::set_max_level(log::LevelFilter::Info);
    }
    let _ = std::thread::Builder::new().name("pinnace-core-watch".into()).spawn(watch_runtime);
}

/// Hands the runtime a task twice a second, from a thread of its own, and tells when it ran late: with every worker held
/// up, no socket is read, so no video arrives and no connection is made, on any of the paths. A wait that goes on is told
/// again each time it doubles. Every 10 s it tells how many tasks are alive and queued, where a leak would show.
fn watch_runtime() {
    let metrics = RUNTIME.metrics();
    let counts = || format!("{} tasks alive, {} queued", metrics.num_alive_tasks(), metrics.global_queue_depth());
    let mut beats = 0u32;
    loop {
        std::thread::sleep(Duration::from_millis(500));
        let (ran, running) = std::sync::mpsc::sync_channel(1);
        let asked = Instant::now();
        RUNTIME.spawn(async move {
            let _ = ran.send(());
        });
        let mut wait = Duration::from_secs(1);
        while running.recv_timeout(wait.saturating_sub(asked.elapsed())).is_err() {
            log::warn!("the core has run no task for {} ms; {}", asked.elapsed().as_millis(), counts());
            wait *= 2;
        }
        if asked.elapsed() >= Duration::from_millis(250) {
            log::warn!("the core ran a task {} ms late; {}", asked.elapsed().as_millis(), counts());
        }
        beats += 1;
        if beats.is_multiple_of(20) {
            log::info!("the core: {}", counts());
        }
    }
}

/// The `ufrag` and `pwd` that identify one side's ICE agent (section 11).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct IceCredentials {
    pub ufrag: String,
    pub pwd: String,
}

/// How an answered attempt ends: `wait` gives the pair ICE selected, which the client's datagrams reach the listener
/// over from then on, or the error that ended the attempt.
#[derive(uniffi::Object)]
pub struct AnswerOutcome {
    outcome: Mutex<Option<oneshot::Receiver<Result<String, transport::Error>>>>,
}

#[uniffi::export]
impl AnswerOutcome {
    /// Waits for the attempt to finish: the selected pair as `type address:port to type address:port`, or the error.
    /// Call once.
    pub async fn wait(&self) -> Result<String, PinnaceError> {
        on_runtime(async {
            let outcome = self
                .outcome
                .lock()
                .await
                .take()
                .ok_or_else(|| PinnaceError::Network { detail: "the answer was already awaited".into() })?;
            let pair = outcome.await.map_err(|_| PinnaceError::Closed)??;
            Ok(pair)
        })
        .await
    }
}

/// One side's ICE agent for one attempt: gather, exchange candidates and credentials, then `join` a `PathGroup` or hand
/// it to a `Listener`'s `answer`. Either takes the agent; any call after that fails.
#[derive(uniffi::Object)]
pub struct IceAgent {
    agent: Mutex<Option<transport::IceAgent>>,
    /// Set by `cancel`: a `join` under way gives up at once, and the agent closes.
    cancelled: watch::Sender<bool>,
}

fn used_agent() -> PinnaceError {
    PinnaceError::Network { detail: "the ICE agent was already used".into() }
}

#[uniffi::export]
impl IceAgent {
    /// Starts gathering host and relay candidates, and maps the NAT with the STUN servers in `servers`.
    #[uniffi::constructor]
    pub async fn gather(servers: Vec<IceServer>) -> Result<Arc<Self>, PinnaceError> {
        let agent = on_runtime(transport::IceAgent::gather(&servers, false)).await?;
        Ok(Arc::new(IceAgent { agent: Mutex::new(Some(agent)), cancelled: watch::Sender::new(false) }))
    }

    /// The candidates gathered, in section 11's SDP form, once gathering finishes or its timeout passes.
    pub async fn candidates(&self) -> Result<Vec<String>, PinnaceError> {
        on_runtime(async {
            let mut agent = self.agent.lock().await;
            Ok(agent.as_mut().ok_or_else(used_agent)?.candidates().await)
        })
        .await
    }

    pub async fn credentials(&self) -> Result<IceCredentials, PinnaceError> {
        on_runtime(async {
            let agent = self.agent.lock().await;
            let (ufrag, pwd) = agent.as_ref().ok_or_else(used_agent)?.credentials().await;
            Ok(IceCredentials { ufrag, pwd })
        })
        .await
    }

    /// This side's NAT mapping, for the signal.
    pub async fn mapping(&self) -> Result<Mapping, PinnaceError> {
        let agent = self.agent.lock().await;
        Ok(agent.as_ref().ok_or_else(used_agent)?.mapping())
    }

    /// Adds the other side's candidates, as `candidates` returned them, and its mapping, as `mapping` did.
    pub async fn add_remote(&self, candidates: Vec<String>, mapping: Mapping) -> Result<(), PinnaceError> {
        on_runtime(async {
            let agent = self.agent.lock().await;
            Ok(agent.as_ref().ok_or_else(used_agent)?.add_remote(&candidates, mapping).await?)
        })
        .await
    }

    /// The phone's side: checks until a pair is selected, then adds it to `group` as a way to the host, named `label`.
    /// Whether the host answered over it: a pair that reaches no host is let go of.
    pub async fn join(
        &self,
        group: Arc<PathGroup>,
        label: String,
        remote_ufrag: String,
        remote_pwd: String,
    ) -> Result<bool, PinnaceError> {
        on_runtime(async {
            let agent = self.agent.lock().await.take().ok_or_else(used_agent)?;
            let mut cancelled = self.cancelled.subscribe();
            tokio::select! {
                joined = agent.join(&group.paths, label, remote_ufrag, remote_pwd) => Ok(joined?),
                _ = cancelled.wait_for(|cancelled| *cancelled) => Err(PinnaceError::Closed),
            }
        })
        .await
    }

    /// Gives the attempt up: a `join` under way ends with `Closed`, and the agent closes, its checks, probes and
    /// sprayed sockets with it. For the app to call when the task that joins is cancelled.
    pub fn cancel(&self) {
        self.cancelled.send_replace(true);
        let _entered = RUNTIME.enter();
        if let Ok(mut agent) = self.agent.try_lock() {
            drop(agent.take());
        }
    }
}

impl Drop for IceAgent {
    fn drop(&mut self) {
        // The agent closes its checks on the runtime it runs on, and the app's thread that lets go of it is not one.
        let _entered = RUNTIME.enter();
        drop(self.agent.get_mut().take());
    }
}

/// An incoming `version = 0` update request accepted on a `Listener`.
#[derive(uniffi::Object)]
pub struct UpdateRequest {
    request: transport::UpdateRequest,
}

#[uniffi::export]
impl UpdateRequest {
    pub fn peer_key(&self) -> String {
        self.request.peer_key().to_owned()
    }

    pub async fn send(&self, stage: UpdateStage) -> Result<(), PinnaceError> {
        on_runtime(self.request.send(stage)).await?;
        Ok(())
    }
}

/// A client's `version = 0` update stream reading `UpdateStage` progress from a host.
#[derive(uniffi::Object)]
pub struct UpdateStream {
    peer_key: String,
    stream: Mutex<Option<transport::UpdateStream>>,
    closed: watch::Sender<bool>,
}

impl UpdateStream {
    fn new(stream: transport::UpdateStream) -> Arc<Self> {
        Arc::new(UpdateStream {
            peer_key: stream.peer_key().to_string(),
            stream: Mutex::new(Some(stream)),
            closed: watch::Sender::new(false),
        })
    }
}

#[uniffi::export]
impl UpdateStream {
    pub fn peer_key(&self) -> String {
        self.peer_key.clone()
    }

    pub async fn next(&self) -> Result<Option<UpdateStage>, PinnaceError> {
        on_runtime(async {
            let mut closed = self.closed.subscribe();
            let mut stream = self.stream.lock().await;
            let Some(open) = stream.as_mut() else { return Ok(None) };
            let received = tokio::select! {
                received = open.next() => received,
                _ = closed.wait_for(|closed| *closed) => Ok(None),
            };
            if *self.closed.borrow() {
                *stream = None;
            }
            Ok(received?)
        })
        .await
    }

    pub fn close(&self) {
        self.closed.send_replace(true);
        if let Ok(mut stream) = self.stream.try_lock() {
            let _entered = RUNTIME.enter();
            *stream = None;
        }
    }
}

impl Drop for UpdateStream {
    fn drop(&mut self) {
        let _entered = RUNTIME.enter();
        drop(self.stream.get_mut().take());
    }
}

/// A host's port: TCP and UDP, every address, both handed to the same admission.
#[derive(uniffi::Object)]
pub struct Listener {
    port: u16,
    answerer: transport::Answerer,
    listener: Mutex<Option<transport::Listener>>,
    updates: Mutex<Option<tokio::sync::mpsc::Receiver<transport::UpdateRequest>>>,
    closed: watch::Sender<bool>,
}

#[uniffi::export]
impl Listener {
    /// Listens on `port`, or on one the system picks if it is 0, as `identity`. Every client key gets through the
    /// handshake; the host decides on it after (section 6).
    #[uniffi::constructor]
    pub async fn bind(identity: Arc<Identity>, port: u16) -> Result<Arc<Self>, PinnaceError> {
        let config = tls::server_config(&identity.0, AcceptedKeys::Any)
            .map_err(|error| PinnaceError::Identity { detail: error.to_string() })?;
        let address = SocketAddr::from((Ipv6Addr::UNSPECIFIED, port));
        let mut listener = on_runtime(transport::Listener::bind(address, Arc::new(config))).await?;
        let updates = listener.take_updates();
        Ok(Arc::new(Listener {
            port: listener.local_addr().port(),
            answerer: listener.answerer(),
            listener: Mutex::new(Some(listener)),
            updates: Mutex::new(updates),
            closed: watch::Sender::new(false),
        }))
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Drops UDP datagrams and TCP connections that reach this host at `addresses` from now on, in place of the ones
    /// before. ICE and the Tailnet are not affected.
    pub fn ignore(&self, addresses: Vec<String>) {
        self.answerer.ignore(addresses.iter().filter_map(|address| address.parse().ok()).collect());
    }

    /// The host's side of ICE: checks the path with the client that sent `remote_ufrag` and `remote_pwd`, then the
    /// client's datagrams over it reach this listener like any others, and its connections come out of `accept` past
    /// the same admission. The attempt runs in the background; `wait` on the outcome says how it ended.
    pub async fn answer(
        &self,
        agent: Arc<IceAgent>,
        remote_ufrag: String,
        remote_pwd: String,
    ) -> Result<Arc<AnswerOutcome>, PinnaceError> {
        on_runtime(async {
            let agent = agent.agent.lock().await.take().ok_or_else(used_agent)?;
            let outcome = self.answerer.answer(agent, remote_ufrag, remote_pwd);
            Ok(Arc::new(AnswerOutcome { outcome: Mutex::new(Some(outcome)) }))
        })
        .await
    }

    /// The next client past TLS and the preamble, by either carrier. `Closed` once the listener is.
    pub async fn accept(&self) -> Result<Arc<Connection>, PinnaceError> {
        on_runtime(async {
            let mut closed = self.closed.subscribe();
            let mut listener = self.listener.lock().await;
            let Some(open) = listener.as_mut() else { return Err(PinnaceError::Closed) };
            let connection = tokio::select! {
                connection = open.accept() => connection,
                _ = closed.wait_for(|closed| *closed) => None,
            };
            if *self.closed.borrow() {
                *listener = None;
            }
            connection.map(Connection::new).ok_or(PinnaceError::Closed)
        })
        .await
    }

    /// The next `version = 0` update request from a TLS-verified peer. `Closed` once the listener is.
    pub async fn next_update(&self) -> Result<Arc<UpdateRequest>, PinnaceError> {
        on_runtime(async {
            let mut closed = self.closed.subscribe();
            let mut updates = self.updates.lock().await;
            let Some(rx) = updates.as_mut() else { return Err(PinnaceError::Closed) };
            let request = tokio::select! {
                request = rx.recv() => request,
                _ = closed.wait_for(|closed| *closed) => None,
            };
            if *self.closed.borrow() {
                *updates = None;
            }
            let request = request.ok_or(PinnaceError::Closed)?;
            Ok(Arc::new(UpdateRequest { request }))
        })
        .await
    }

    /// Stops listening. An `accept` waiting returns `Closed`; connections already accepted go on.
    pub fn close(&self) {
        self.closed.send_replace(true);
        if let Ok(mut listener) = self.listener.try_lock() {
            *listener = None;
        }
        if let Ok(mut updates) = self.updates.try_lock() {
            *updates = None;
        }
    }
}

/// The way a `PathGroup` sends by now.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ActivePath {
    pub kind: PathKind,
    /// The name the way was added under: a saved address's host, or what the channel that found it was called.
    pub label: String,
    /// The address its datagrams go to, without a port.
    pub ip: String,
}

/// A saved address as `PathGroup::add_address` takes it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SavedAddress {
    /// A name or an address.
    pub host: String,
    pub port: u16,
}

/// A client's ways to one host: its saved addresses, the pairs ICE finds, a Tailnet peer. Each way is confirmed by a
/// handshake with the host. Every connection made by `connect` runs over the best way confirmed and moves, without
/// ending, to a better one confirmed later, or to the next best when the one in use stops answering. The app keeps
/// one group for each host, for its sessions, checks and feeds alike.
#[derive(uniffi::Object)]
pub struct PathGroup {
    paths: transport::Paths,
}

#[uniffi::export]
impl PathGroup {
    /// A group with no way yet, as `identity`, to a host whose key is one of `host_keys`; to any host when nil, as
    /// while pairing. All its ways lead to one host: the first that answers.
    #[uniffi::constructor]
    pub fn new(identity: Arc<Identity>, host_keys: Option<Vec<String>>) -> Result<Arc<Self>, PinnaceError> {
        let accepted = host_keys.map_or(AcceptedKeys::Any, AcceptedKeys::only);
        let config = tls::client_config(&identity.0, accepted)
            .map_err(|error| PinnaceError::Identity { detail: error.to_string() })?;
        let _entered = RUNTIME.enter();
        Ok(Arc::new(PathGroup { paths: transport::Paths::new(config)? }))
    }

    /// Adds the saved address `host` (a name or an address) and `port`, every address a name has. It stays in the
    /// group when the host doesn't answer there, and is tried again by `network_changed` or by adding it again.
    pub async fn add_address(&self, host: String, port: u16) -> Result<(), PinnaceError> {
        on_runtime(async {
            let resolved = tokio::net::lookup_host((host.as_str(), port)).await.map_err(|error| {
                log::warn!("can't resolve {host}: {error}");
                PinnaceError::Network { detail: format!("{host}: {error}") }
            })?;
            for address in resolved {
                self.paths.add_address(address, host.clone()).await?;
            }
            Ok(())
        })
        .await
    }

    /// Takes out the saved addresses that are none of `kept`, as added by `add_address`, so an address the person
    /// edited or deleted is no longer tried.
    pub fn keep_addresses(&self, kept: Vec<SavedAddress>) {
        let kept: Vec<(String, u16)> = kept.into_iter().map(|address| (address.host, address.port)).collect();
        self.paths.keep_addresses(&kept);
    }

    /// Whether a way is confirmed, waiting up to `within_ms` for the first. A wait can't be given up from the app, so
    /// it asks in short turns and stops asking when its task is cancelled.
    pub async fn confirmed(&self, within_ms: u32) -> bool {
        let within = Duration::from_millis(within_ms.into());
        // The timer has to be made on the runtime.
        on_runtime(async { tokio::time::timeout(within, self.paths.confirmed()).await.is_ok() }).await
    }

    /// A connection over the best way confirmed, once there is one; it waits for as long as there is none, so the app
    /// calls it once `confirmed`. Over TCP to a saved address instead, where the network drops UDP.
    pub async fn connect(&self) -> Result<Arc<Connection>, PinnaceError> {
        Ok(Connection::new(on_runtime(self.paths.connect()).await?))
    }

    /// Opens a `version = 0` bootstrap update stream over the best way confirmed (or TCP fallback).
    pub async fn update(&self) -> Result<Arc<UpdateStream>, PinnaceError> {
        Ok(UpdateStream::new(on_runtime(self.paths.update()).await?))
    }

    /// Returns once no way is being confirmed: if `best` is nil then, the host answered over none.
    pub async fn settled(&self) {
        on_runtime(self.paths.settled()).await;
    }

    /// Confirms anew every way the host isn't known to answer over: one it didn't answer over, and one that carried
    /// nothing lately, which the phone may have left behind. For the app to call before it looks for the host.
    pub fn refresh(&self) {
        let _entered = RUNTIME.enter();
        self.paths.refresh();
    }

    /// Confirms every way anew, as when the phone's network changed. The connections stay on the way they go by until
    /// one is confirmed.
    pub fn network_changed(&self) {
        let _entered = RUNTIME.enter();
        self.paths.renew();
    }

    /// The best kind among the ways confirmed.
    pub fn best(&self) -> Option<PathKind> {
        self.paths.best()
    }

    /// The way the connections go by now; nil before the first is confirmed.
    pub fn active(&self) -> Option<ActivePath> {
        let active = self.paths.active()?;
        Some(ActivePath { kind: active.kind, label: active.label, ip: active.ip.to_string() })
    }

    /// Whether a host answered at a saved address with a key that is none of the group's.
    pub fn refused_key(&self) -> bool {
        self.paths.refused_key()
    }
}

#[uniffi::remote(Record)]
pub struct TailnetStatus {
    pub connected: bool,
    pub account: String,
    pub ipv4: String,
    pub peer_count: u32,
    pub problem: Option<TailnetProblem>,
}

/// Why a node isn't on the tailnet; the apps word it.
#[uniffi::remote(Enum)]
pub enum TailnetProblem {
    NodeRemoved,
    KeyExpired,
    NoLoginLink,
    LoginTimedOut,
    LoginEnded,
    BadState { detail: String },
    Refused { message: String },
    Other { detail: String },
}

#[uniffi::remote(Record)]
pub struct TailnetPeer {
    pub ip: String,
    pub name: String,
    pub os: String,
    pub same_user: bool,
    pub online: bool,
    pub is_pinnace: bool,
}

/// Generates a persistent 32-byte hex `MachineKey` stored once per device in Keychain across Tailscale sign-outs.
#[uniffi::export]
pub fn tailnet_generate_machine_key() -> String {
    tailnet::generate_machine_key()
}

/// One interactive Tailscale / Headscale browser sign-in flow: `start` registers an unauthenticated node and gives
/// `auth_url`; `wait_authorized` awaits browser approval and returns the persistent `state_json`.
#[derive(uniffi::Object)]
pub struct TailnetLogin {
    auth_url: String,
    cancelled: watch::Sender<bool>,
    session: Mutex<Option<LoginSession>>,
}

#[uniffi::export]
impl TailnetLogin {
    #[uniffi::constructor]
    pub async fn start(
        control_url: Option<String>,
        hostname: String,
        machine_key: String,
    ) -> Result<Arc<Self>, PinnaceError> {
        let session = on_runtime(LoginSession::start(control_url.as_deref(), &hostname, &machine_key)).await?;
        let auth_url = session.auth_url().to_owned();
        let (cancelled, _) = watch::channel(false);
        Ok(Arc::new(TailnetLogin {
            auth_url,
            cancelled,
            session: Mutex::new(Some(session)),
        }))
    }

    pub fn auth_url(&self) -> String {
        self.auth_url.clone()
    }

    pub fn cancel(&self) {
        self.cancelled.send_replace(true);
    }

    pub async fn wait_authorized(&self) -> Result<String, PinnaceError> {
        let mut cancel_rx = self.cancelled.subscribe();
        on_runtime(async move {
            let session = self
                .session
                .lock()
                .await
                .take()
                .ok_or(PinnaceError::Tailnet { problem: TailnetProblem::LoginEnded })?;
            tokio::select! {
                res = session.wait_authorized() => Ok(res?),
                _ = cancel_rx.wait_for(|c| *c) => Err(PinnaceError::Closed),
            }
        })
        .await
    }
}

/// Registers a Tailnet node headlessly with an Auth Key (`tskey-auth-...`) and returns the persistent `state_json`.
#[uniffi::export]
pub async fn tailnet_login_with_auth_key(
    control_url: Option<String>,
    hostname: String,
    auth_key: String,
    machine_key: String,
) -> Result<String, PinnaceError> {
    on_runtime(tailnet::login_with_auth_key(control_url.as_deref(), &hostname, &auth_key, &machine_key))
        .await
        .map_err(Into::into)
}

/// Embedded userspace Tailnet node: connects to control + DERP + Disco + WireGuard without occupying the system VPN.
#[derive(uniffi::Object)]
pub struct Tailnet {
    node: Arc<TailnetNode>,
    status_rx: Mutex<watch::Receiver<TailnetStatus>>,
}

#[uniffi::export]
impl Tailnet {
    #[uniffi::constructor]
    pub async fn resume(state_json: String) -> Result<Arc<Self>, PinnaceError> {
        let node = on_runtime(TailnetNode::resume(&state_json)).await?;
        let status_rx = Mutex::new(node.subscribe_status());
        Ok(Arc::new(Tailnet { node, status_rx }))
    }

    pub fn status(&self) -> TailnetStatus {
        self.node.status()
    }

    /// Awaits the next status or persisted-state change; returns `None` once the node closes.
    pub async fn next_status(&self) -> Option<TailnetStatus> {
        let mut closed = self.node.subscribe_closed();
        if *closed.borrow() {
            return None;
        }
        on_runtime(async {
            let mut rx = self.status_rx.lock().await;
            tokio::select! {
                res = rx.changed() => res.ok().map(|()| rx.borrow_and_update().clone()),
                _ = closed.wait_for(|c| *c) => None,
            }
        })
        .await
    }

    pub fn state_json(&self) -> String {
        self.node.state_json()
    }

    pub fn peers(&self) -> Vec<TailnetPeer> {
        self.node.peers()
    }

    pub fn has_peer_ip(&self, ip: String) -> bool {
        self.node.has_peer_ip(&ip)
    }

    /// Opens the Tailnet as a way into `listener`: what a peer sends to this node's port 5988 reaches it like any
    /// other datagram.
    pub fn attach_listener(&self, listener: Arc<Listener>) {
        self.node.attach_listener(&listener.answerer);
    }

    /// Adds the host to `group` as a way over the Tailnet, named `label`: the peer at `ip` when given, else the peer
    /// `host_key` was last found at, else whichever peer answers as the host. Whether the host answered.
    pub async fn join(&self, group: Arc<PathGroup>, host_key: Option<String>, ip: Option<String>, label: String) -> bool {
        let ip = ip.and_then(|ip| ip.trim().parse::<IpAddr>().ok());
        on_runtime(self.node.join(&group.paths, host_key.as_deref(), ip, &label)).await
    }

    pub async fn logout(&self) {
        let node = Arc::clone(&self.node);
        on_runtime(async move { node.logout().await }).await;
    }

    pub fn close(&self) {
        let _entered = RUNTIME.enter();
        self.node.close();
    }
}

impl Drop for Tailnet {
    fn drop(&mut self) {
        let _entered = RUNTIME.enter();
        self.node.close();
    }
}
