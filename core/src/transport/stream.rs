//! The stream carrier: TLS over TCP or any tunnel's byte stream, the preamble, then frames, all on one stream.

use std::net::SocketAddr;
use std::sync::Arc;

use std::sync::atomic::Ordering;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio_rustls::{TlsAcceptor, TlsConnector, client};

use super::{
    Accepted, Carrier, Connection, Error, Handoff, Link, Port, Preamble, QUEUE, Received, Route, Sender, Tasks,
    UpdateRequest, UpdateStream, client_preamble, client_update_preamble, connection, host_preamble, read_frames,
    take_in, write_frame,
};
use crate::tls::{SERVER_NAME, check_alpn, peer_key};
use crate::wire::{Channel, Frame, Parts, Peer};

/// The send queues, most urgent first. A host sends control, blob, pong and bottle frames before audio, and audio
/// before video, so a reply or a picture never waits behind the video backlog.
pub(super) struct Queues {
    link: Arc<Link>,
    /// The one pong waiting to go out, ahead of everything else.
    pong: watch::Sender<Option<Frame>>,
    urgent: mpsc::Sender<Frame>,
    audio: mpsc::Sender<Frame>,
    bulk: mpsc::Sender<Frame>,
}

impl Queues {
    pub(super) async fn send(&self, frame: Frame) -> Result<(), Error> {
        let queue = match frame.channel {
            Channel::Audio => &self.audio,
            Channel::Video => {
                self.link.video_backlog.fetch_add(frame.payload.len(), Ordering::Relaxed);
                &self.bulk
            }
            _ => &self.urgent,
        };
        queue.send(frame).await.map_err(|_| Error::Closed)
    }

    pub(super) fn pong(&self, pong: Frame) {
        self.pong.send_replace(Some(pong));
    }
}

struct QueueReceivers {
    pong: watch::Receiver<Option<Frame>>,
    urgent: mpsc::Receiver<Frame>,
    audio: mpsc::Receiver<Frame>,
    bulk: mpsc::Receiver<Frame>,
}

/// Takes a client in over `io`, any byte stream from it, which came from `address`. How long the handshake may take is
/// the caller's to limit (`HANDSHAKE_TIMEOUT`, as a `Listener` does).
pub(super) async fn accept_stream<S>(io: S, address: SocketAddr, config: Arc<rustls::ServerConfig>) -> Result<Accepted, Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let tls = TlsAcceptor::from(config).accept(io).await?;
    let (_, session) = tls.get_ref();
    check_alpn(session.alpn_protocol())?;
    let key = peer_key(session.peer_certificates())?;
    let (mut reader, mut writer) = tokio::io::split(tls);
    match host_preamble(&mut reader, &mut writer).await? {
        Preamble::Session => Ok(Accepted::Session(start(reader, writer, key, address, Peer::Client))),
        Preamble::Update => Ok(Accepted::Update(UpdateRequest::from_stream(key, reader, writer))),
    }
}

/// A client's TLS session that has finished its handshake but not yet exchanged preambles.
pub(super) struct Handshake<S> {
    tls: client::TlsStream<S>,
    key: String,
    address: SocketAddr,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> Handshake<S> {
    pub(super) async fn finish(self) -> Result<Connection, Error> {
        let (mut reader, mut writer) = tokio::io::split(self.tls);
        client_preamble(&mut reader, &mut writer).await?;
        Ok(start(reader, writer, self.key, self.address, Peer::Host))
    }

    pub(super) async fn finish_update(self) -> Result<UpdateStream, Error> {
        let (mut reader, mut writer) = tokio::io::split(self.tls);
        client_update_preamble(&mut reader, &mut writer).await?;
        Ok(UpdateStream::new(self.key, reader, writer, None))
    }
}

pub(super) async fn tcp_handshake(
    address: SocketAddr,
    config: Arc<rustls::ClientConfig>,
) -> Result<Handshake<TcpStream>, Error> {
    let tcp = TcpStream::connect(address).await?;
    tcp.set_nodelay(true)?;
    tls_handshake(tcp, address, config).await
}

pub(super) async fn tls_handshake<S>(io: S, address: SocketAddr, config: Arc<rustls::ClientConfig>) -> Result<Handshake<S>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let name = ServerName::try_from(SERVER_NAME).map_err(|error| rustls::Error::General(error.to_string()))?;
    let tls = TlsConnector::from(config).connect(name, io).await?;
    let (_, session) = tls.get_ref();
    check_alpn(session.alpn_protocol())?;
    let key = peer_key(session.peer_certificates())?;
    Ok(Handshake { tls, key, address })
}

/// Serves TCP clients until the socket fails, closing on those that reached an address `port` ignores.
pub(super) async fn serve(listener: TcpListener, config: Arc<rustls::ServerConfig>, handoff: Handoff, port: Arc<Port>) {
    loop {
        let Ok((tcp, address)) = listener.accept().await else {
            continue;
        };
        if tcp.local_addr().is_ok_and(|local| port.ignores(local.ip())) || tcp.set_nodelay(true).is_err() {
            continue;
        }
        tokio::spawn(take_in(accept_stream(tcp, address, config.clone()), handoff.clone()));
    }
}

fn start<S>(
    reader: ReadHalf<S>,
    writer: WriteHalf<S>,
    key: String,
    address: SocketAddr,
    peer: Peer,
) -> Connection
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let link = Link::new(peer);
    let (pong, pong_receiver) = watch::channel(None);
    let (urgent, urgent_receiver) = mpsc::channel(QUEUE);
    let (audio, audio_receiver) = mpsc::channel(QUEUE);
    let (bulk, bulk_receiver) = mpsc::channel(QUEUE);
    let sender = Sender::new(Route::Stream(Queues { link: link.clone(), pong, urgent, audio, bulk }), link.clone());
    let queues =
        QueueReceivers { pong: pong_receiver, urgent: urgent_receiver, audio: audio_receiver, bulk: bulk_receiver };
    let (frames, frames_receiver) = mpsc::channel(QUEUE);
    let task = tokio::spawn(run(reader, writer, queues, sender.clone(), frames, link));
    connection(Carrier::Stream, key, address, sender, frames_receiver, Tasks { handles: vec![task], quic: None })
}

/// Reads and writes in one task, so that when either side fails both halves drop and the stream closes.
async fn run<S>(
    reader: ReadHalf<S>,
    writer: WriteHalf<S>,
    queues: QueueReceivers,
    sender: Sender,
    frames: mpsc::Sender<Received>,
    link: Arc<Link>,
) where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let error = tokio::select! {
        error = read_frames(reader, &sender, &frames) => error,
        error = write_frames(writer, queues, &link) => error,
    };
    let _ = frames.send(Err(error)).await;
}

/// Writes the queues out, most urgent first. A video packet goes out a part at a time (section 4), and the queues
/// ahead of it are looked at again before each part, so a reply or sound waits behind one part at most.
async fn write_frames<W: AsyncWrite + Unpin>(mut writer: W, mut queues: QueueReceivers, link: &Link) -> Error {
    let mut video = Parts::default();
    loop {
        let frame = tokio::select! {
            biased;
            Ok(()) = queues.pong.changed() => match queues.pong.borrow_and_update().clone() {
                Some(pong) => pong,
                None => continue,
            },
            Some(frame) = queues.urgent.recv() => frame,
            Some(frame) = queues.audio.recv() => frame,
            Some(part) = next_part(&mut video, &mut queues.bulk) => part,
            else => return Error::Closed,
        };
        if let Err(error) = write_frame(&mut writer, &frame).await {
            return Error::Io(error);
        }
        if matches!(frame.channel, Channel::Video | Channel::VideoPart) {
            link.video_backlog.fetch_sub(frame.payload.len(), Ordering::Relaxed);
        }
        let idle = video.is_empty()
            && !queues.pong.has_changed().unwrap_or(false)
            && queues.urgent.is_empty()
            && queues.audio.is_empty()
            && queues.bulk.is_empty();
        if idle && let Err(error) = writer.flush().await {
            return Error::Io(error);
        }
    }
}

/// The next part of the video packet going out, or the first of the next packet once that one is done.
async fn next_part(video: &mut Parts, bulk: &mut mpsc::Receiver<Frame>) -> Option<Frame> {
    if let Some(part) = video.next() {
        return Some(part);
    }
    *video = bulk.recv().await?.into_parts();
    video.next()
}
