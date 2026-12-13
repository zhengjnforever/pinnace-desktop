//! Section 2: the carriers. Either carrier gives the same `Connection`: send frames by channel, receive frames. The
//! connection answers pings itself, sends one after 15 idle seconds, and reports the peer dead after 45 seconds
//! without anything from it; in the `session` phase the times are 2 and 6 seconds.

mod ice;
pub(crate) mod link;
mod paths;
mod port;
mod quic;
mod stream;
#[cfg(test)]
mod tests;

use std::io::{self, IoSlice, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, PoisonError, Weak};
use std::task::{Context, Poll};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use quinn::UdpPoller;
use quinn::udp::RecvMeta;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::wire::{
    self, BOTTLE, Channel, DEAD_AFTER, Frame, FrameDecoder, PING_AFTER, PREAMBLE, Peer, SESSION_DEAD_AFTER,
    SESSION_PING_AFTER, UPDATE_PREAMBLE, UpdateStage,
};

pub use ice::{IceAgent, IceServer, Mapping};
pub(crate) use ice::binding_response;
pub use paths::{Active, Paths};
pub(crate) use paths::{Sink, Way};
pub(crate) use port::{Port, Reply};

pub const PORT: u16 = 5988;
/// How long a client waits for QUIC before it settles for the stream carrier.
pub const QUIC_HEAD_START: Duration = Duration::from_millis(300);
/// How long a `Listener` gives a client's TLS handshake and preamble (section 6, limits).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const QUEUE: usize = 64;
/// A frame from the peer with how long it took to arrive, from its first byte to its last; zero but for video.
type Received = Result<(Frame, Duration), Error>;
/// The room a reader keeps in its buffer for each read.
const READ_AHEAD: usize = 64 * 1024;
/// The largest QUIC datagram either end takes. A connection may move to a way through the Tailnet at any time, where
/// WireGuard, Geneve and the inner IP and UDP headers go around it, and the outer packet must stay below a 1492-byte
/// PPPoE or cellular MTU: a size found on a LAN would vanish there until QUIC noticed.
const MAX_UDP_PAYLOAD: u16 = 1340;
/// How long a host waits for the client to acknowledge an update stream's last stage before closing the connection.
const UPDATE_LINGER: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Wire(#[from] wire::Error),
    #[error(transparent)]
    Tls(#[from] rustls::Error),
    #[error(transparent)]
    QuicConnect(#[from] quinn::ConnectError),
    #[error(transparent)]
    QuicConnection(#[from] quinn::ConnectionError),
    #[error(transparent)]
    QuicWrite(#[from] quinn::WriteError),
    #[error(transparent)]
    QuicDatagram(#[from] quinn::SendDatagramError),
    #[error("QUIC configuration: {0}")]
    QuicConfig(String),
    #[error(transparent)]
    Ice(#[from] webrtc_ice::Error),
    #[error(transparent)]
    Util(#[from] webrtc_util::Error),
    #[error("no ICE path in {} seconds", .0.as_secs())]
    IceTimeout(Duration),
    #[error("no handshake in {} seconds", .0.as_secs())]
    HandshakeTimeout(Duration),
    #[error("a {0}-byte datagram is over the limit")]
    DatagramTooLarge(usize),
    #[error("nothing from the peer for {} seconds", .0.as_secs())]
    Dead(Duration),
    #[error("the connection is closed")]
    Closed,
}

impl Error {
    /// Whether the peer broke the protocol, as opposed to the path or the connection going away.
    pub fn is_protocol_error(&self) -> bool {
        matches!(self, Error::Wire(_))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carrier {
    Stream,
    Quic,
}

/// What a connection's packets travel over, for the person to see.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    /// An address dialed or listened on, without ICE.
    Direct = 0,
    /// An ICE pair of two host candidates, or a private LAN endpoint.
    Lan = 1,
    /// An ICE pair with a server- or peer-reflexive candidate: a hole punched through NAT.
    Punched = 2,
    /// An authenticated Tailnet Peer Relay (Geneve over UDP).
    PeerRelay = 3,
    /// A TURN or DERP relay.
    Relayed = 4,
    Unknown = 5,
}

impl PathKind {
    pub(crate) const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Direct,
            1 => Self::Lan,
            2 => Self::Punched,
            3 => Self::PeerRelay,
            4 => Self::Relayed,
            _ => Self::Unknown,
        }
    }
}

/// Where a path kind is kept for whoever shows it, a connection or a way, for the one that knows the path to write
/// to as it changes. False once nobody reads it any more.
#[derive(Clone)]
pub(crate) struct PathUpdater(Weak<AtomicU8>);

impl PathUpdater {
    pub(crate) fn new(kind: &Arc<AtomicU8>) -> Self {
        PathUpdater(Arc::downgrade(kind))
    }

    pub(crate) fn set(&self, kind: PathKind) -> bool {
        let Some(path) = self.0.upgrade() else { return false };
        path.store(kind as u8, Ordering::Relaxed);
        true
    }
}

/// One session with a peer, over either carrier. Dropping it closes the connection.
pub struct Connection {
    carrier: Carrier,
    same_tailnet_user: bool,
    peer_key: String,
    address: SocketAddr,
    sender: Sender,
    frames: mpsc::Receiver<Received>,
    link: Arc<Link>,
    _tasks: Tasks,
    /// A client's paths, which carry the connection for as long as it runs.
    _paths: Option<Arc<dyn Send + Sync>>,
}

impl Connection {
    pub fn carrier(&self) -> Carrier {
        self.carrier
    }

    /// What the connection's packets travel over now. A client's follows the way its paths send by; a host's is the
    /// way the client's handshake came by.
    pub fn path_kind(&self) -> PathKind {
        self.sender.path_kind()
    }

    /// Whether the connection arrived over an authenticated WireGuard session belonging to this host's own Tailnet user.
    pub fn is_same_tailnet_user(&self) -> bool {
        self.same_tailnet_user
    }

    pub(crate) fn set_path_kind(&self, path: PathKind) {
        self.link.path.store(path as u8, Ordering::Relaxed);
    }

    pub(crate) fn set_same_tailnet_user(&mut self, same: bool) {
        self.same_tailnet_user = same;
    }

    pub(crate) fn keep(&mut self, paths: Arc<dyn Send + Sync>) {
        self._paths = Some(paths);
    }

    pub(crate) fn path_updater(&self) -> PathUpdater {
        PathUpdater::new(&self.link.path)
    }

    /// QUIC's current estimate of the round trip; None on the stream carrier, which has none.
    pub fn rtt(&self) -> Option<Duration> {
        self.sender.rtt()
    }

    /// The key the peer's certificate holds (section 1). A host decides admission by it.
    pub fn peer_key(&self) -> &str {
        &self.peer_key
    }

    /// The address the peer's packets came from. Its port is the one the carrier used, not one that listens.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// A handle other tasks can send with while this one receives.
    pub fn sender(&self) -> Sender {
        self.sender.clone()
    }

    pub async fn send(&self, frame: Frame) -> Result<(), Error> {
        self.sender.send(frame).await
    }

    /// A host calls this as it lets the client in, before it sends `hello`: the client's control messages may be
    /// `wire::MAX_CLIENT_CONTROL` long from here on, where before they were held to `wire::MAX_ADMISSION_CONTROL`.
    /// Changes nothing on a client's connection.
    pub fn admit(&self) {
        self.sender.admit();
    }

    /// Either end calls this as the `session` phase begins, with `sessionReady`: pings go out after
    /// `wire::SESSION_PING_AFTER` and the peer is dead after `wire::SESSION_DEAD_AFTER`, counted from now.
    pub fn enter_session(&self) {
        self.sender.enter_session();
    }

    /// The next frame from the peer, whichever stream or datagram it came by. Pings are answered and not returned;
    /// pongs are. A video packet sent in parts comes joined, and on QUIC video comes in `sequence` order. After an
    /// error the connection is done.
    pub async fn recv(&mut self) -> Result<Frame, Error> {
        self.recv_timed().await.map(|(frame, _)| frame)
    }

    /// `recv`, with how long a video packet took from its first byte to its last: the peer's sending time taken out
    /// of its delay, and the link's speed.
    pub async fn recv_timed(&mut self) -> Received {
        loop {
            let dead_after = self.link.dead_after();
            let deadline = self.link.received.last() + dead_after;
            tokio::select! {
                frame = self.frames.recv() => return frame.unwrap_or(Err(Error::Closed)),
                () = tokio::time::sleep_until(deadline.into()) => {
                    if self.link.received.last().elapsed() >= dead_after {
                        return Err(Error::Dead(dead_after));
                    }
                }
            }
        }
    }
}

#[derive(Clone)]
pub struct Sender {
    inner: Arc<SenderInner>,
}

struct SenderInner {
    route: Route,
    link: Arc<Link>,
}

enum Route {
    Stream(stream::Queues),
    Quic(quic::Route),
}

impl Sender {
    fn new(route: Route, link: Arc<Link>) -> Self {
        Sender { inner: Arc::new(SenderInner { route, link }) }
    }

    /// Sends `frame` the way its channel goes on this carrier. On the stream carrier a long video packet goes out in
    /// parts, with other channels' frames between them. On QUIC, video takes a stream of its own, audio a datagram,
    /// and a scroll's change or a pointer event that holds the buttons of the one before it a datagram.
    pub async fn send(&self, frame: Frame) -> Result<(), Error> {
        self.inner.link.sent.touch();
        match &self.inner.route {
            Route::Stream(queues) => queues.send(frame).await,
            Route::Quic(route) => route.send(frame).await,
        }
    }

    /// The bytes of video handed to `send` that haven't gone out yet. An encoder skips pictures while this is large,
    /// rather than queue them: what the client sees stays current.
    pub fn video_backlog(&self) -> usize {
        self.inner.link.video_backlog.load(Ordering::Relaxed)
    }

    /// `Connection::path_kind`, lock-free for callers while another task waits in `recv`.
    pub fn path_kind(&self) -> PathKind {
        PathKind::from_u8(self.inner.link.path.load(Ordering::Relaxed))
    }

    /// `Connection::rtt`, for a task that sends while another waits in `recv`.
    pub fn rtt(&self) -> Option<Duration> {
        match &self.inner.route {
            Route::Stream(_) => None,
            Route::Quic(route) => Some(route.rtt()),
        }
    }

    /// `Connection::admit`, for a task that sends while another waits in `recv`.
    pub fn admit(&self) {
        self.inner.link.admitted.store(true, Ordering::Relaxed);
    }

    /// `Connection::enter_session`, for a task that sends while another waits in `recv`.
    pub fn enter_session(&self) {
        let link = &self.inner.link;
        link.in_session.store(true, Ordering::Relaxed);
        link.received.touch();
        link.phase_changed.notify_one();
    }

    /// Answers `ping`. A pong still waiting to go out gives way to this one, so a peer that pings without reading
    /// never has more than one waiting.
    fn pong(&self, ping: &Frame) {
        self.inner.link.sent.touch();
        match &self.inner.route {
            Route::Stream(queues) => queues.pong(Frame::pong(ping)),
            Route::Quic(route) => route.pong(Frame::pong(ping)),
        }
    }
}

/// What a connection's handles and tasks share.
struct Link {
    /// The other end.
    peer: Peer,
    path: Arc<AtomicU8>,
    sent: Stamp,
    /// When bytes last came from the peer, so a long frame still arriving is not silence.
    received: Stamp,
    admitted: AtomicBool,
    in_session: AtomicBool,
    /// Wakes the keepalive when the session begins, since how long it waits changes.
    phase_changed: Notify,
    video_backlog: AtomicUsize,
}

impl Link {
    fn new(peer: Peer) -> Arc<Self> {
        Arc::new(Link {
            peer,
            path: Arc::new(AtomicU8::new(PathKind::Direct as u8)),
            sent: Stamp::new(),
            received: Stamp::new(),
            admitted: AtomicBool::new(false),
            in_session: AtomicBool::new(false),
            phase_changed: Notify::new(),
            video_backlog: AtomicUsize::new(0),
        })
    }

    fn ping_after(&self) -> Duration {
        if self.in_session.load(Ordering::Relaxed) { SESSION_PING_AFTER } else { PING_AFTER }
    }

    fn dead_after(&self) -> Duration {
        if self.in_session.load(Ordering::Relaxed) { SESSION_DEAD_AFTER } else { DEAD_AFTER }
    }
}

/// When something last happened, readable from any task.
struct Stamp {
    base: Instant,
    millis: AtomicU64,
}

impl Stamp {
    fn new() -> Self {
        Stamp { base: Instant::now(), millis: AtomicU64::new(0) }
    }

    fn touch(&self) {
        self.millis.store(self.base.elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    fn last(&self) -> Instant {
        self.base + Duration::from_millis(self.millis.load(Ordering::Relaxed))
    }
}

/// The tasks behind a connection or listener, stopped when it is dropped.
struct Tasks {
    handles: Vec<JoinHandle<()>>,
    quic: Option<quinn::Connection>,
}

impl Drop for Tasks {
    fn drop(&mut self) {
        for handle in &self.handles {
            handle.abort();
        }
        if let Some(connection) = &self.quic {
            connection.close(quinn::VarInt::from_u32(0), b"");
        }
    }
}

fn connection(
    carrier: Carrier,
    peer_key: String,
    address: SocketAddr,
    sender: Sender,
    frames: mpsc::Receiver<Received>,
    mut tasks: Tasks,
) -> Connection {
    tasks.handles.push(tokio::spawn(keepalive(sender.clone())));
    let link = sender.inner.link.clone();
    Connection {
        carrier,
        same_tailnet_user: false,
        peer_key,
        address,
        sender,
        frames,
        link,
        _tasks: tasks,
        _paths: None,
    }
}

async fn keepalive(sender: Sender) {
    let link = &sender.inner.link;
    let mut count = 0u64;
    loop {
        let after = link.ping_after();
        tokio::select! {
            () = tokio::time::sleep_until((link.sent.last() + after).into()) => {}
            () = link.phase_changed.notified() => continue,
        }
        if link.sent.last().elapsed() < after {
            continue;
        }
        count += 1;
        if sender.send(Frame::ping(count.to_be_bytes())).await.is_err() {
            return;
        }
    }
}

/// Reads the peer's frames off a control stream until it fails, answering pings. Returns why it stopped.
async fn read_frames<R: AsyncRead + Unpin>(mut reader: R, sender: &Sender, frames: &mpsc::Sender<Received>) -> Error {
    let link = &sender.inner.link;
    let mut decoder = FrameDecoder::new(link.peer);
    // When the first bytes came of the frame at the head of the buffer, and of the video packet being joined.
    let mut head_began = Instant::now();
    let mut video_began = head_began;
    loop {
        let was_empty = decoder.pending() == 0;
        match reader.read_buf(decoder.read_buffer(READ_AHEAD)).await {
            Ok(0) => return Error::Closed,
            Ok(_) => link.received.touch(),
            Err(error) => return Error::Io(error),
        }
        let read_at = Instant::now();
        if was_empty {
            head_began = read_at;
        }
        loop {
            if link.admitted.load(Ordering::Relaxed) {
                decoder.admit();
            }
            let began = if decoder.joining_video() { video_began } else { head_began };
            let frame = match decoder.next_frame() {
                Ok(Some(frame)) => frame,
                Ok(None) => {
                    if decoder.joining_video() {
                        video_began = began;
                    }
                    break;
                }
                Err(error) => return Error::Wire(error),
            };
            head_began = read_at;
            if frame.channel == Channel::Ping {
                sender.pong(&frame);
                continue;
            }
            let took = if frame.channel == Channel::Video { read_at - began } else { Duration::ZERO };
            if frames.send(Ok((frame, took))).await.is_err() {
                return Error::Closed;
            }
        }
    }
}

/// Writes `frame`'s header and payload without joining them first; a writer that takes both at once gets both.
async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, frame: &Frame) -> io::Result<()> {
    let (header, payload) = frame.wire();
    let mut slices = [IoSlice::new(&header), IoSlice::new(&payload)];
    let mut left = &mut slices[..];
    while !left.is_empty() {
        let written = writer.write_vectored(left).await?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        IoSlice::advance_slices(&mut left, written);
    }
    Ok(())
}

pub(super) enum Preamble {
    Session,
    Update,
}

pub(super) enum Accepted {
    Session(Connection),
    Update(UpdateRequest),
}

#[derive(Clone)]
pub(super) struct Handoff {
    sessions: mpsc::Sender<Connection>,
    updates: mpsc::Sender<UpdateRequest>,
}

impl Handoff {
    pub(super) async fn closed(&self) {
        self.sessions.closed().await;
    }

    async fn send(&self, accepted: Accepted) -> Result<(), Error> {
        match accepted {
            Accepted::Session(connection) => self.sessions.send(connection).await.map_err(|_| Error::Closed),
            Accepted::Update(request) => self.updates.send(request).await.map_err(|_| Error::Closed),
        }
    }
}

/// An incoming `version = 0` update request from a TLS-verified peer. Its stages are written by a task that outlives
/// it, so dropping the request right after `send` still delivers that stage; the stream ends after a terminal stage, or
/// once the request is dropped.
pub struct UpdateRequest {
    peer_key: String,
    stages: mpsc::Sender<UpdateStage>,
}

impl UpdateRequest {
    pub(super) fn from_stream<R, W>(peer_key: String, reader: R, mut writer: W) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (stages, rx) = mpsc::channel(8);
        tokio::spawn(async move {
            let _reader = reader;
            write_update_stages(&mut writer, rx).await;
            let _ = writer.shutdown().await;
        });
        UpdateRequest { peer_key, stages }
    }

    pub(super) fn from_quic(
        connection: quinn::Connection,
        peer_key: String,
        mut send: quinn::SendStream,
        recv: quinn::RecvStream,
    ) -> Self {
        let (stages, rx) = mpsc::channel(8);
        tokio::spawn(async move {
            let _recv = recv;
            write_update_stages(&mut send, rx).await;
            // Closing the connection discards stream data the client hasn't acknowledged, the last stage among it.
            let _ = send.finish();
            let _ = tokio::time::timeout(UPDATE_LINGER, send.stopped()).await;
            connection.close(quinn::VarInt::from_u32(0), b"");
        });
        UpdateRequest { peer_key, stages }
    }

    pub fn peer_key(&self) -> &str {
        &self.peer_key
    }

    pub async fn send(&self, stage: UpdateStage) -> Result<(), Error> {
        self.stages.send(stage).await.map_err(|_| Error::Closed)
    }
}

/// Writes each stage as it comes, repeating the current one every `PING_AFTER`, until a terminal stage, the request is
/// dropped, or a write fails.
async fn write_update_stages<W: AsyncWrite + Unpin>(writer: &mut W, mut rx: mpsc::Receiver<UpdateStage>) {
    let mut current = None;
    loop {
        let next = match current {
            Some(stage) => tokio::select! {
                next = rx.recv() => next,
                () = tokio::time::sleep(PING_AFTER) => Some(stage),
            },
            None => rx.recv().await,
        };
        let Some(stage) = next else { return };
        if writer.write_all(&[stage as u8]).await.is_err() || writer.flush().await.is_err() || stage.is_terminal() {
            return;
        }
        current = Some(stage);
    }
}

/// A client's `version = 0` update stream reading single-byte `UpdateStage` transitions from the host.
pub struct UpdateStream {
    peer_key: String,
    reader: Box<dyn AsyncRead + Unpin + Send>,
    last: Option<UpdateStage>,
    _writer: Box<dyn Send>,
    _tasks: Tasks,
    _paths: Option<Arc<dyn Send + Sync>>,
}

impl UpdateStream {
    /// Over QUIC, `connection` is closed with the stream.
    pub(super) fn new<R, W>(peer_key: String, reader: R, writer: W, connection: Option<quinn::Connection>) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        UpdateStream {
            peer_key,
            reader: Box::new(reader),
            last: None,
            _writer: Box::new(writer),
            _tasks: Tasks { handles: Vec::new(), quic: connection },
            _paths: None,
        }
    }

    pub(crate) fn keep(&mut self, paths: Arc<dyn Send + Sync>) {
        self._paths = Some(paths);
    }

    pub fn peer_key(&self) -> &str {
        &self.peer_key
    }

    pub async fn next(&mut self) -> Result<Option<UpdateStage>, Error> {
        if self.last.is_some_and(UpdateStage::is_terminal) {
            return Ok(None);
        }
        loop {
            let mut byte = [0u8; 1];
            let read = tokio::time::timeout(DEAD_AFTER, self.reader.read(&mut byte))
                .await
                .map_err(|_| Error::Dead(DEAD_AFTER))??;
            if read == 0 {
                return Ok(None);
            }
            let stage = UpdateStage::try_from(byte[0])?;
            if Some(stage) == self.last {
                continue;
            }
            self.last = Some(stage);
            return Ok(Some(stage));
        }
    }
}

/// The client's side of section 3: it speaks first.
async fn client_preamble<R, W>(reader: &mut R, writer: &mut W) -> Result<(), Error>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    writer.write_all(&PREAMBLE).await?;
    writer.flush().await?;
    let mut peer = [0u8; 4];
    reader.read_exact(&mut peer).await?;
    wire::check_preamble(peer)?;
    Ok(())
}

/// Exchanges `UPDATE_PREAMBLE` (`42 4E 00 00`); the host echoes it.
async fn client_update_preamble<R, W>(reader: &mut R, writer: &mut W) -> Result<(), Error>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    writer.write_all(&UPDATE_PREAMBLE).await?;
    writer.flush().await?;
    let mut peer = [0u8; 4];
    reader.read_exact(&mut peer).await?;
    if peer != UPDATE_PREAMBLE {
        return Err(Error::Wire(wire::Error::BadPreamble(peer)));
    }
    Ok(())
}

/// The host's side of section 3, the same for both carriers: `version = 0` branches to the evergreen update stream;
/// a client of another version gets the host's preamble so it can tell its user which end needs updating, then the
/// connection closes. A client of this version gets the preamble and the host's bottle.
async fn host_preamble<R, W>(reader: &mut R, writer: &mut W) -> Result<Preamble, Error>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut peer = [0u8; 4];
    reader.read_exact(&mut peer).await?;
    if peer == UPDATE_PREAMBLE {
        writer.write_all(&UPDATE_PREAMBLE).await?;
        writer.flush().await?;
        return Ok(Preamble::Update);
    }
    let checked = wire::check_preamble(peer);
    if let Err(wire::Error::UnsupportedVersion(_)) = checked {
        writer.write_all(&PREAMBLE).await?;
        writer.shutdown().await?;
    }
    checked?;
    writer.write_all(&PREAMBLE).await?;
    writer.write_all(&Frame::bottle(BOTTLE)?.encode()).await?;
    writer.flush().await?;
    Ok(Preamble::Session)
}

/// A datagram for quinn on a socket made of channels, an ICE pair's or a Tailnet port's: who sent it, and to which of
/// the socket's addresses when it has several.
pub(crate) struct Inbound {
    pub(crate) payload: Bytes,
    pub(crate) from: SocketAddr,
    pub(crate) to: Option<IpAddr>,
}

/// The receiving half of a socket made of channels.
pub(crate) struct InboundQueue(std::sync::Mutex<mpsc::Receiver<Inbound>>);

impl InboundQueue {
    pub(crate) fn new(receiver: mpsc::Receiver<Inbound>) -> Self {
        InboundQueue(std::sync::Mutex::new(receiver))
    }

    /// `AsyncUdpSocket::poll_recv`, a datagram at a time.
    pub(crate) fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        let mut inbound = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match inbound.poll_recv(cx) {
            Poll::Ready(Some(datagram)) => {
                let length = datagram.payload.len().min(bufs[0].len());
                bufs[0][..length].copy_from_slice(&datagram.payload[..length]);
                meta[0] = RecvMeta { addr: datagram.from, len: length, stride: length, ecn: None, dst_ip: datagram.to };
                Poll::Ready(Ok(1))
            }
            Poll::Ready(None) | Poll::Pending => Poll::Pending,
        }
    }
}

/// A socket made of channels never waits to send: a send goes to an unbounded queue, or out at once.
#[derive(Debug)]
pub(crate) struct Writable;

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// What every QUIC endpoint runs with, a client's paths and a host's port alike.
fn endpoint_config() -> quinn::EndpointConfig {
    let mut config = quinn::EndpointConfig::default();
    let _ = config.max_udp_payload_size(MAX_UDP_PAYLOAD);
    config
}

/// A host's port: TCP and UDP on the same port number, both handed to the same admission. One QUIC endpoint takes
/// every client, whichever way its datagrams come: the UDP port, an ICE pair, the Tailnet (see `Port`).
pub struct Listener {
    address: SocketAddr,
    connections: mpsc::Receiver<Connection>,
    updates: Option<mpsc::Receiver<UpdateRequest>>,
    port: Arc<Port>,
    handoff: mpsc::Sender<Connection>,
    _tasks: Tasks,
}

impl Listener {
    /// Binds TCP to `address`, then UDP to the same address and port (the one TCP got, if `address` asked for 0).
    pub async fn bind(address: SocketAddr, config: Arc<rustls::ServerConfig>) -> Result<Self, Error> {
        loop {
            let tcp = TcpListener::bind(address).await?;
            let bound = tcp.local_addr()?;
            match std::net::UdpSocket::bind(bound) {
                // Asked for any port, TCP got one some UDP socket already has: another may be free for both.
                Err(error) if address.port() == 0 && error.kind() == io::ErrorKind::AddrInUse => continue,
                udp => return Self::over(bound, Some(udp?), Some(tcp), config),
            }
        }
    }

    /// A listener no socket reaches, for clients that come by other ways alone.
    #[cfg(test)]
    pub(crate) fn virtual_only(config: Arc<rustls::ServerConfig>) -> Result<Self, Error> {
        Self::over(SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, PORT)), None, None, config)
    }

    fn over(
        address: SocketAddr,
        udp: Option<std::net::UdpSocket>,
        tcp: Option<TcpListener>,
        config: Arc<rustls::ServerConfig>,
    ) -> Result<Self, Error> {
        let runtime = quinn::default_runtime().ok_or_else(|| Error::QuicConfig("no async runtime".into()))?;
        let port = Port::new(udp.map(|udp| runtime.wrap_udp_socket(udp)).transpose()?);
        let server = quic::server_config(config.clone())?;
        let endpoint = quinn::Endpoint::new_with_abstract_socket(endpoint_config(), Some(server), port.clone(), runtime)?;
        let (sessions_tx, connections) = mpsc::channel(QUEUE);
        let (updates_tx, updates) = mpsc::channel(QUEUE);
        let handoff = Handoff { sessions: sessions_tx.clone(), updates: updates_tx };
        let mut handles = vec![tokio::spawn(quic::serve(endpoint, handoff.clone(), port.clone()))];
        handles.extend(tcp.map(|tcp| tokio::spawn(stream::serve(tcp, config, handoff, port.clone()))));
        Ok(Listener {
            address,
            connections,
            updates: Some(updates),
            port,
            handoff: sessions_tx,
            _tasks: Tasks { handles, quic: None },
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// Answers ICE from clients of this listener, without holding the listener itself: `accept` takes `&mut self` and
    /// may wait a long time.
    pub fn answerer(&self) -> Answerer {
        Answerer { port: self.port.clone(), listening: self.handoff.clone() }
    }

    /// The next client past TLS and the preamble, by either carrier. Clients that fail either, or take longer than
    /// `HANDSHAKE_TIMEOUT`, are dropped.
    pub async fn accept(&mut self) -> Option<Connection> {
        self.connections.recv().await
    }

    /// Splits off the `version = 0` update receiver so a caller can await updates concurrently with `accept`.
    pub fn take_updates(&mut self) -> Option<mpsc::Receiver<UpdateRequest>> {
        self.updates.take()
    }
}

/// Opens other ways into a `Listener`'s port. Must be called inside a tokio runtime.
#[derive(Clone)]
pub struct Answerer {
    port: Arc<Port>,
    /// Closed once the listener is gone.
    listening: mpsc::Sender<Connection>,
}

impl Answerer {
    /// Answers a client that reached this host through ICE, in the background: the path is checked as the controlled
    /// side, then the client's datagrams over it reach the listener's port like any others, and its connections come
    /// out of `accept` past the same admission. The receiver gets the selected pair, or the error that ended the
    /// attempt.
    pub fn answer(&self, agent: IceAgent, remote_ufrag: String, remote_pwd: String) -> oneshot::Receiver<Result<String, Error>> {
        let (port, listening) = (self.port.clone(), self.listening.clone());
        let (reporter, outcome) = oneshot::channel();
        tokio::spawn(async move {
            let _ = reporter.send(agent.answer(remote_ufrag, remote_pwd, port, listening).await);
        });
        outcome
    }

    /// Drops UDP datagrams and TCP connections that reach this host at `addresses` from now on, in place of the ones
    /// before. Other ways in, ICE and the Tailnet, are not affected.
    pub fn ignore(&self, addresses: Vec<IpAddr>) {
        self.port.ignore(addresses);
    }

    /// The listener's port, for the Tailnet to hand its clients' datagrams to.
    pub(crate) fn port(&self) -> &Arc<Port> {
        &self.port
    }
}

/// Runs a host's handshake for one client, giving up after `HANDSHAKE_TIMEOUT`, and hands the connection on. The
/// other limits of section 6 are the session layer's, which knows whom it let in: at most 32 connections not yet let
/// in, 4 from one address, and 5 minutes to be let in.
async fn take_in<F>(handshake: F, handoff: Handoff) -> Result<(), Error>
where
    F: Future<Output = Result<Accepted, Error>>,
{
    let accepted = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake)
        .await
        .map_err(|_| Error::HandshakeTimeout(HANDSHAKE_TIMEOUT))??;
    handoff.send(accepted).await
}
