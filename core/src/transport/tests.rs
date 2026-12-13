//! Both carriers over loopback sockets, with real TLS 1.3 and pinned keys.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;

use super::stream::accept_stream;
use super::{Accepted, Carrier, Connection, Error, Listener, PathKind, Paths, UpdateStream, stream};
use crate::identity::Identity;
use crate::tls::{AcceptedKeys, client_config, server_config};
use crate::wire::{self, BOTTLE, Channel, Frame, MAX_ADMISSION_CONTROL, Peer, SESSION_PING_AFTER, UpdateStage, VIDEO_PART};

/// Connects to a host over QUIC only, with its UDP address as the one way to it.
async fn connect_quic(address: SocketAddr, config: Arc<rustls::ClientConfig>) -> Result<Connection, Error> {
    let paths = Paths::new(config)?;
    paths.add_udp(address, "address".into(), PathKind::Direct, false).await?;
    paths.connect().await
}

/// A relay on loopback, until its task is aborted: what a client sends to its address goes on to `host` from a
/// socket of the relay's, and what `host` answers there goes back to the client.
async fn relay(host: SocketAddr) -> (SocketAddr, JoinHandle<()>) {
    let (to_client, to_host) = (UdpSocket::bind(loopback()).await.unwrap(), UdpSocket::bind(loopback()).await.unwrap());
    let address = to_client.local_addr().unwrap();
    let relaying = tokio::spawn(async move {
        let mut client = None;
        let (mut going, mut coming) = (vec![0; 2048], vec![0; 2048]);
        loop {
            tokio::select! {
                Ok((length, from)) = to_client.recv_from(&mut going) => {
                    client = Some(from);
                    let _ = to_host.send_to(&going[..length], host).await;
                }
                Ok((length, _)) = to_host.recv_from(&mut coming) => {
                    if let Some(client) = client {
                        let _ = to_client.send_to(&coming[..length], client).await;
                    }
                }
            }
        }
    });
    (address, relaying)
}

/// Connects to a host over TCP only.
async fn connect_tcp(address: SocketAddr, config: Arc<rustls::ClientConfig>) -> Result<Connection, Error> {
    stream::tcp_handshake(address, config).await?.finish().await
}

/// Connects to a host over `io`, any byte stream to it.
async fn connect_stream<S>(io: S, address: SocketAddr, config: Arc<rustls::ClientConfig>) -> Result<Connection, Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    stream::tls_handshake(io, address, config).await?.finish().await
}

async fn connect_update_stream<S>(io: S, address: SocketAddr, config: Arc<rustls::ClientConfig>) -> Result<UpdateStream, Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    stream::tls_handshake(io, address, config).await?.finish_update().await
}

fn expect_session(accepted: Accepted) -> Connection {
    match accepted {
        Accepted::Session(connection) => connection,
        Accepted::Update(_) => panic!("expected a session connection"),
    }
}

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn host_and_client() -> (Identity, Identity) {
    (Identity::generate().unwrap(), Identity::generate().unwrap())
}

fn host_config(host: &Identity, accepts: AcceptedKeys) -> Arc<rustls::ServerConfig> {
    Arc::new(server_config(host, accepts).unwrap())
}

fn client_side(client: &Identity, host: &Identity) -> Arc<rustls::ClientConfig> {
    client_config(client, AcceptedKeys::only([host.key()])).unwrap()
}

fn control(payload: &[u8]) -> Frame {
    Frame::new(Channel::Control, payload.to_vec()).unwrap()
}

/// A video packet (section 7): flags, sequence, send time, then one NAL unit after its length.
fn picture(keyframe: bool, sequence: u32, length: usize) -> Frame {
    let mut payload = vec![u8::from(keyframe)];
    payload.extend_from_slice(&sequence.to_be_bytes());
    payload.extend_from_slice(&42u64.to_be_bytes());
    payload.extend_from_slice(&(length as u32).to_be_bytes());
    payload.extend((0..length).map(|index| (index as u32).wrapping_mul(2_654_435_761).to_be_bytes()[0]));
    Frame::new(Channel::Video, payload).unwrap()
}

/// A video packet's sequence.
fn sequence(frame: &Frame) -> u32 {
    u32::from_be_bytes(frame.payload[1..5].try_into().unwrap())
}

/// An input event (section 8): a key, or a pointer as kind, x, y and buttons.
fn key(keysym: u32, down: bool) -> Vec<u8> {
    [&[0x04][..], &keysym.to_be_bytes(), &[u8::from(down)]].concat()
}

fn pointer(x: f32, y: f32, buttons: u8) -> Vec<u8> {
    [&[0x01][..], &x.to_be_bytes(), &y.to_be_bytes(), &[buttons]].concat()
}

/// A host's connection and a client's, over a byte stream that holds `buffer` bytes each way.
async fn stream_pair(buffer: usize) -> (Connection, Connection) {
    let (host, client) = host_and_client();
    let (host_io, client_io) = tokio::io::duplex(buffer);
    let (accepted, connected) = tokio::join!(
        accept_stream(host_io, loopback(), host_config(&host, AcceptedKeys::only([client.key()]))),
        connect_stream(client_io, loopback(), client_side(&client, &host))
    );
    (expect_session(accepted.unwrap()), connected.unwrap())
}

/// A host's connection and a client's, over QUIC on loopback. The listener has to outlive them.
async fn quic_pair() -> (Listener, Connection, Connection) {
    let (host, client) = host_and_client();
    let mut listener = Listener::bind(loopback(), host_config(&host, AcceptedKeys::only([client.key()]))).await.unwrap();
    let address = listener.local_addr();
    let (accepted, connected) = tokio::join!(listener.accept(), connect_quic(address, client_side(&client, &host)));
    (listener, accepted.unwrap(), connected.unwrap())
}

/// The client's next frame after the bottle a host sends first.
async fn after_bottle(connected: &mut Connection) -> Frame {
    loop {
        let frame = connected.recv().await.unwrap();
        if frame.channel != Channel::Bottle {
            return frame;
        }
    }
}

#[tokio::test]
async fn stream_carrier_pins_both_keys_and_exchanges_frames() {
    let (host, client) = host_and_client();
    let mut listener = Listener::bind(loopback(), host_config(&host, AcceptedKeys::only([client.key()]))).await.unwrap();
    let address = listener.local_addr();

    let (accepted, connected) = tokio::join!(listener.accept(), connect_tcp(address, client_side(&client, &host)));
    let (mut accepted, mut connected) = (accepted.unwrap(), connected.unwrap());

    assert_eq!(accepted.carrier(), Carrier::Stream);
    assert_eq!((accepted.path_kind(), accepted.rtt()), (PathKind::Direct, None));
    assert_eq!(accepted.peer_key(), client.key());
    assert_eq!(connected.peer_key(), host.key());
    assert_eq!(accepted.link.peer, Peer::Client);
    assert_eq!(connected.link.peer, Peer::Host);

    let bottle = connected.recv().await.unwrap();
    assert_eq!(bottle.channel, Channel::Bottle);
    assert_eq!(bottle.bottle_text(), Some(BOTTLE));

    connected.send(control(b"from client")).await.unwrap();
    assert_eq!(accepted.recv().await.unwrap(), control(b"from client"));

    accepted.send(control(b"from host")).await.unwrap();
    assert_eq!(connected.recv().await.unwrap(), control(b"from host"));
}

#[tokio::test]
async fn host_turns_away_a_client_by_key_and_admits_the_next() {
    let (host, client) = host_and_client();
    let stranger = Identity::generate().unwrap();
    let mut listener = Listener::bind(loopback(), host_config(&host, AcceptedKeys::only([stranger.key()]))).await.unwrap();
    let address = listener.local_addr();

    let rejected = connect_tcp(address, client_side(&client, &host)).await;
    assert!(rejected.is_err());

    let (accepted, connected) = tokio::join!(listener.accept(), connect_tcp(address, client_side(&stranger, &host)));
    assert!(connected.is_ok());
    assert_eq!(accepted.unwrap().peer_key(), stranger.key());
}

#[tokio::test]
async fn host_drops_what_reaches_an_address_it_ignores() {
    let (host, client) = host_and_client();
    let any = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));
    let mut listener = Listener::bind(any, host_config(&host, AcceptedKeys::only([client.key()]))).await.unwrap();
    let port = listener.local_addr().port();
    // The dual-stack socket sees 127.0.0.1 as ::ffff:127.0.0.1.
    listener.answerer().ignore(vec![Ipv4Addr::LOCALHOST.into()]);
    let ignored = SocketAddr::from((Ipv4Addr::LOCALHOST, port));

    assert!(connect_tcp(ignored, client_side(&client, &host)).await.is_err());
    let quic = tokio::time::timeout(Duration::from_secs(1), connect_quic(ignored, client_side(&client, &host))).await;
    assert!(matches!(quic, Err(_) | Ok(Err(_))));

    let allowed = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    let (accepted, connected) = tokio::join!(listener.accept(), connect_quic(allowed, client_side(&client, &host)));
    assert!(connected.is_ok());
    assert_eq!(accepted.unwrap().carrier(), Carrier::Quic);
}

#[tokio::test]
async fn stream_carrier_runs_over_any_byte_stream() {
    let (host, client) = host_and_client();
    let (host_io, client_io) = tokio::io::duplex(64 * 1024);
    let server = host_config(&host, AcceptedKeys::only([client.key()]));

    let (accepted, connected) = tokio::join!(
        accept_stream(host_io, loopback(), server),
        connect_stream(client_io, loopback(), client_side(&client, &host))
    );
    let (mut accepted, connected) = (expect_session(accepted.unwrap()), connected.unwrap());
    connected.send(control(b"tunnel")).await.unwrap();
    assert_eq!(accepted.recv().await.unwrap(), control(b"tunnel"));
}

#[tokio::test]
async fn stream_carrier_sends_video_in_parts_with_replies_between_them() {
    // A stream that holds less than a part, so the writer is still inside the picture when the reply is sent.
    let (accepted, mut connected) = stream_pair(VIDEO_PART / 2).await;
    let video = picture(true, 0, VIDEO_PART * 40 + 123);
    let sender = accepted.sender();

    sender.send(video.clone()).await.unwrap();
    assert_eq!(sender.video_backlog(), video.payload.len());
    // Lets the writer start on the picture.
    tokio::task::yield_now().await;
    accepted.send(control(b"reply")).await.unwrap();

    // Sent after the picture, the reply arrives before it: it waited behind a part, not behind the picture.
    assert_eq!(after_bottle(&mut connected).await, control(b"reply"));
    assert_eq!(connected.recv().await.unwrap(), video);

    // Every part is out once the client has the picture, give or take the writer's last step.
    for _ in 0..100 {
        if sender.video_backlog() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(sender.video_backlog(), 0);
}

#[tokio::test]
async fn stream_carrier_takes_the_client_s_camera_video_in_parts() {
    let (mut accepted, connected) = stream_pair(64 * 1024).await;
    accepted.admit();
    let long = picture(true, 0, 200_000);
    connected.send(long.clone()).await.unwrap();
    assert_eq!(accepted.recv().await.unwrap(), long);
}

#[tokio::test]
async fn a_client_is_held_to_short_control_messages_until_it_is_let_in() {
    let long = control(&vec![7u8; MAX_ADMISSION_CONTROL + 1]);

    let (mut accepted, connected) = stream_pair(64 * 1024).await;
    connected.send(long.clone()).await.unwrap();
    let refused = accepted.recv().await.unwrap_err();
    assert!(refused.is_protocol_error(), "{refused}");
    assert!(matches!(refused, Error::Wire(wire::Error::Oversize { channel: Channel::Control, .. })), "{refused}");

    let (mut accepted, connected) = stream_pair(64 * 1024).await;
    accepted.admit();
    connected.send(long.clone()).await.unwrap();
    assert_eq!(accepted.recv().await.unwrap(), long);

    // What a host may send is longer from the start.
    let (accepted, mut connected) = stream_pair(64 * 1024).await;
    accepted.send(long.clone()).await.unwrap();
    assert_eq!(after_bottle(&mut connected).await, long);
}

#[tokio::test]
async fn a_frame_on_a_channel_its_sender_never_uses_ends_the_connection() {
    let (mut accepted, connected) = stream_pair(64 * 1024).await;
    connected.send(Frame::new(Channel::Audio, vec![7u8; 32]).unwrap()).await.unwrap();
    let refused = accepted.recv().await.unwrap_err();
    assert!(matches!(refused, Error::Wire(wire::Error::UnexpectedChannel(Channel::Audio))), "{refused}");

    let (accepted, mut connected) = stream_pair(64 * 1024).await;
    let key = key(0xFF0D, true);
    accepted.send(Frame::new(Channel::Input, key).unwrap()).await.unwrap();
    let refused = loop {
        match connected.recv().await {
            Ok(_) => continue,
            Err(error) => break error,
        }
    };
    assert!(matches!(refused, Error::Wire(wire::Error::UnexpectedChannel(Channel::Input))), "{refused}");
}

#[tokio::test]
async fn pings_are_answered_on_both_carriers() {
    let (_accepted, mut connected) = stream_pair(64 * 1024).await;
    connected.send(Frame::ping(*b"stream!!")).await.unwrap();
    let pong = after_bottle(&mut connected).await;
    assert_eq!((pong.channel, &pong.payload[..]), (Channel::Pong, &b"stream!!"[..]));

    let (_listener, _accepted, mut connected) = quic_pair().await;
    connected.send(Frame::ping(*b"quic!!!!")).await.unwrap();
    let pong = after_bottle(&mut connected).await;
    assert_eq!((pong.channel, &pong.payload[..]), (Channel::Pong, &b"quic!!!!"[..]));
}

#[tokio::test]
async fn a_session_pings_after_two_idle_seconds() {
    let (accepted, mut connected) = stream_pair(64 * 1024).await;
    accepted.enter_session();
    connected.enter_session();
    let entered = Instant::now();
    // Neither end sends anything, so each pings. A pong counts as sending, so when the host's ping arrives first the
    // client's own ping waits a full period more: its pong can take up to two periods.
    let pong = tokio::time::timeout(SESSION_PING_AFTER * 3, after_bottle(&mut connected)).await.expect("a pong in time");
    assert_eq!(pong.channel, Channel::Pong);
    assert!(entered.elapsed() >= SESSION_PING_AFTER - Duration::from_millis(100), "{:?}", entered.elapsed());
}

#[tokio::test]
async fn quic_carrier_moves_control_video_audio_and_pointer_events() {
    let (_listener, mut accepted, mut connected) = quic_pair().await;
    assert_eq!(connected.carrier(), Carrier::Quic);
    assert_eq!(accepted.carrier(), Carrier::Quic);
    assert_eq!((accepted.path_kind(), connected.path_kind()), (PathKind::Direct, PathKind::Direct));
    assert!(connected.rtt().is_some());
    assert_eq!((accepted.link.peer, connected.link.peer), (Peer::Client, Peer::Host));

    let pointer = Frame::new(Channel::Input, pointer(0.5, 0.25, 0)).unwrap();
    // The client's video is its camera's.
    let from_client = [control(b"quic control"), pointer.clone(), pointer.clone(), picture(true, 0, 3000)];
    for frame in &from_client {
        connected.send(frame.clone()).await.unwrap();
    }
    let mut received = Vec::new();
    for _ in &from_client {
        received.push(accepted.recv().await.unwrap());
    }
    assert_eq!(received.iter().filter(|frame| **frame == pointer).count(), 2);
    assert!(received.contains(&from_client[0]));
    assert!(received.contains(&from_client[3]));

    let from_host = [picture(true, 0, 3000), Frame::new(Channel::Audio, vec![7u8; 32]).unwrap(), control(b"reply")];
    for frame in &from_host {
        accepted.send(frame.clone()).await.unwrap();
    }
    let mut received = Vec::new();
    for _ in &from_host {
        received.push(after_bottle(&mut connected).await);
    }
    for frame in &from_host {
        assert!(received.contains(frame), "missing a {:?} frame", frame.channel);
    }
}

#[tokio::test]
async fn quic_carrier_hands_video_on_in_sequence_order() {
    let (_listener, accepted, mut connected) = quic_pair().await;
    // A long keyframe, then short pictures whose streams finish before its own does.
    let pictures = [picture(true, 0, 3 << 20), picture(false, 1, 200), picture(false, 2, 200), picture(false, 3, 200)];
    for frame in &pictures {
        accepted.send(frame.clone()).await.unwrap();
    }
    for expected in &pictures {
        let frame = after_bottle(&mut connected).await;
        assert_eq!(sequence(&frame), sequence(expected));
        assert_eq!(&frame, expected);
    }
    let sender = accepted.sender();
    for _ in 0..100 {
        if sender.video_backlog() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(sender.video_backlog(), 0);
}

#[tokio::test]
async fn quic_carrier_takes_each_end_s_datagrams_only() {
    // Audio is the host's to send: from a client it ends the connection.
    let (_listener, mut accepted, connected) = quic_pair().await;
    connected.send(Frame::new(Channel::Audio, vec![7u8; 32]).unwrap()).await.unwrap();
    let refused = accepted.recv().await.unwrap_err();
    assert!(refused.is_protocol_error(), "{refused}");
    assert!(matches!(refused, Error::Wire(wire::Error::UnexpectedChannel(Channel::Audio))), "{refused}");
}

#[tokio::test]
async fn connect_prefers_quic_when_both_carriers_answer() {
    let (host, client) = host_and_client();
    let mut listener = Listener::bind(loopback(), host_config(&host, AcceptedKeys::only([client.key()]))).await.unwrap();
    let paths = Paths::new(client_side(&client, &host)).unwrap();
    paths.add_address(listener.local_addr(), "saved".into()).await.unwrap();

    let (accepted, connected) = tokio::join!(listener.accept(), paths.connect());
    assert_eq!(connected.unwrap().carrier(), Carrier::Quic);
    assert!(accepted.is_some());
}

#[tokio::test]
async fn connect_falls_back_to_the_stream_carrier_when_only_tcp_answers() {
    let (host, client) = host_and_client();
    let server = host_config(&host, AcceptedKeys::only([client.key()]));
    let raw = TcpListener::bind(loopback()).await.unwrap();
    let address = raw.local_addr().unwrap();
    let paths = Paths::new(client_side(&client, &host)).unwrap();
    paths.add_address(address, "saved".into()).await.unwrap();

    let serve = async {
        let (tcp, peer) = raw.accept().await.unwrap();
        accept_stream(tcp, peer, server).await
    };
    let (accepted, connected) = tokio::join!(serve, paths.connect());
    let connected = connected.unwrap();
    assert_eq!(connected.carrier(), Carrier::Stream);
    assert_eq!(connected.address(), address);
    assert_eq!(expect_session(accepted.unwrap()).peer_key(), client.key());
}

/// The reason for `Paths`: a session that began over a relay goes on over a direct way found after it, without
/// reconnecting, and the host answers over the new way.
#[tokio::test]
async fn a_better_way_confirmed_later_takes_the_connection_over() {
    let (host, client) = host_and_client();
    let mut listener = Listener::bind(loopback(), host_config(&host, AcceptedKeys::only([client.key()]))).await.unwrap();
    let address = listener.local_addr();
    let (relayed, relaying) = relay(address).await;
    let paths = Paths::new(client_side(&client, &host)).unwrap();
    paths.add_udp(relayed, "relay".into(), PathKind::Relayed, false).await.unwrap();

    let (accepted, connected) = tokio::join!(listener.accept(), paths.connect());
    let (mut accepted, mut connected) = (accepted.unwrap(), connected.unwrap());
    assert_eq!(connected.path_kind(), PathKind::Relayed);
    assert_eq!(paths.active().unwrap().label, "relay");
    connected.send(control(b"relayed")).await.unwrap();
    assert_eq!(accepted.recv().await.unwrap(), control(b"relayed"));

    let direct = paths.add_udp(address, "direct".into(), PathKind::Direct, false).await.unwrap();
    assert!(paths.probed(direct).await);
    connected.send(control(b"direct")).await.unwrap();
    assert_eq!(accepted.recv().await.unwrap(), control(b"direct"));
    assert_eq!(connected.path_kind(), PathKind::Direct);
    assert_eq!(paths.active().unwrap().label, "direct");

    // The host followed: with the relay gone, frames still go both ways.
    relaying.abort();
    accepted.send(control(b"back")).await.unwrap();
    assert_eq!(after_bottle(&mut connected).await, control(b"back"));
    connected.send(control(b"again")).await.unwrap();
    assert_eq!(accepted.recv().await.unwrap(), control(b"again"));
}

#[tokio::test]
async fn a_way_that_stops_answering_gives_way_to_the_next_best() {
    let (host, client) = host_and_client();
    let mut listener = Listener::bind(loopback(), host_config(&host, AcceptedKeys::only([client.key()]))).await.unwrap();
    let address = listener.local_addr();
    // Both through relays, so the better one can be cut.
    let (near, nearing) = relay(address).await;
    let (far, _faring) = relay(address).await;
    let paths = Paths::new(client_side(&client, &host)).unwrap();
    let near = paths.add_udp(near, "near".into(), PathKind::Direct, true).await.unwrap();
    let far = paths.add_udp(far, "far".into(), PathKind::Relayed, false).await.unwrap();

    let (accepted, connected) = tokio::join!(listener.accept(), paths.connect());
    let (mut accepted, mut connected) = (accepted.unwrap(), connected.unwrap());
    assert!(paths.probed(near).await && paths.probed(far).await);
    connected.send(control(b"near")).await.unwrap();
    assert_eq!(accepted.recv().await.unwrap(), control(b"near"));
    assert_eq!(paths.active().unwrap().label, "near");

    // QUIC sends the frame again and again over the way that was cut, until the paths give that way up.
    nearing.abort();
    connected.send(control(b"cut")).await.unwrap();
    let received = tokio::time::timeout(Duration::from_secs(10), accepted.recv()).await.expect("the frame, over the far way");
    assert_eq!(received.unwrap(), control(b"cut"));
    assert_eq!(paths.active().unwrap().label, "far");
    assert_eq!(connected.path_kind(), PathKind::Relayed);
    accepted.send(control(b"back")).await.unwrap();
    assert_eq!(after_bottle(&mut connected).await, control(b"back"));
}

#[tokio::test]
async fn a_way_left_behind_is_confirmed_anew_before_a_connection_goes_by_it() {
    let (host, client) = host_and_client();
    let mut listener = Listener::bind(loopback(), host_config(&host, AcceptedKeys::only([client.key()]))).await.unwrap();
    let address = listener.local_addr();
    let (near, nearing) = relay(address).await;
    let paths = Paths::new(client_side(&client, &host)).unwrap();
    paths.add_udp(near, "near".into(), PathKind::Direct, true).await.unwrap();
    let (accepted, connected) = tokio::join!(listener.accept(), paths.connect());
    let (mut accepted, connected) = (accepted.unwrap(), connected.unwrap());
    connected.send(control(b"near")).await.unwrap();
    assert_eq!(accepted.recv().await.unwrap(), control(b"near"));
    drop((accepted, connected));

    // The client moves to a network the way can't be reached from, with no connection open to notice.
    nearing.abort();
    tokio::time::sleep(Duration::from_millis(3200)).await;
    assert_eq!(paths.best(), Some(PathKind::Direct));
    paths.refresh();
    assert_eq!(paths.best(), None);

    paths.add_udp(address, "far".into(), PathKind::Relayed, false).await.unwrap();
    let (accepted, connected) = tokio::join!(listener.accept(), paths.connect());
    let (mut accepted, connected) = (accepted.unwrap(), connected.unwrap());
    assert_eq!(paths.active().unwrap().label, "far");
    connected.send(control(b"far")).await.unwrap();
    assert_eq!(accepted.recv().await.unwrap(), control(b"far"));

    // A change of network takes every way for unconfirmed, the one in use too, which goes on carrying the session.
    paths.renew();
    assert_eq!(paths.best(), None);
    connected.send(control(b"still")).await.unwrap();
    assert_eq!(accepted.recv().await.unwrap(), control(b"still"));
}

#[tokio::test]
async fn sessions_to_one_host_share_its_ways_and_move_together() {
    let (host, client) = host_and_client();
    let mut listener = Listener::bind(loopback(), host_config(&host, AcceptedKeys::only([client.key()]))).await.unwrap();
    let address = listener.local_addr();
    let (relayed, _relaying) = relay(address).await;
    let paths = Paths::new(client_side(&client, &host)).unwrap();
    paths.add_udp(relayed, "relay".into(), PathKind::Relayed, false).await.unwrap();

    let (accepted, stream) = tokio::join!(listener.accept(), paths.connect());
    let (mut accepted, stream) = (accepted.unwrap(), stream.unwrap());
    let (also_accepted, feed) = tokio::join!(listener.accept(), paths.connect());
    let (mut also_accepted, feed) = (also_accepted.unwrap(), feed.unwrap());
    assert_eq!((stream.path_kind(), feed.path_kind()), (PathKind::Relayed, PathKind::Relayed));

    let direct = paths.add_udp(address, "direct".into(), PathKind::Direct, false).await.unwrap();
    assert!(paths.probed(direct).await);
    stream.send(control(b"stream")).await.unwrap();
    feed.send(control(b"feed")).await.unwrap();
    assert_eq!(accepted.recv().await.unwrap(), control(b"stream"));
    assert_eq!(also_accepted.recv().await.unwrap(), control(b"feed"));
    assert_eq!((stream.path_kind(), feed.path_kind()), (PathKind::Direct, PathKind::Direct));
}

#[tokio::test]
async fn an_address_another_host_answers_at_is_refused_and_never_used() {
    let (host, client) = host_and_client();
    let other = Identity::generate().unwrap();
    let mut listener = Listener::bind(loopback(), host_config(&host, AcceptedKeys::Any)).await.unwrap();
    let elsewhere = Listener::bind(loopback(), host_config(&other, AcceptedKeys::Any)).await.unwrap();
    let paths = Paths::new(client_side(&client, &host)).unwrap();

    paths.add_address(elsewhere.local_addr(), "stale".into()).await.unwrap();
    paths.settled().await;
    assert!(paths.refused_key());
    assert_eq!(paths.best(), None);

    paths.add_address(listener.local_addr(), "home".into()).await.unwrap();
    let (accepted, connected) = tokio::join!(listener.accept(), paths.connect());
    assert_eq!(connected.unwrap().peer_key(), host.key());
    assert_eq!(accepted.unwrap().peer_key(), client.key());
    assert_eq!(paths.active().unwrap().label, "home");
}

#[tokio::test]
async fn stream_carrier_negotiates_x25519_mlkem768_end_to_end() {
    let host_id = Identity::generate().unwrap();
    let client_id = Identity::generate().unwrap();
    let server_cfg = Arc::new(server_config(&host_id, AcceptedKeys::Any).unwrap());
    let client_cfg = client_config(&client_id, AcceptedKeys::only([host_id.key()])).unwrap();
    assert!(Arc::ptr_eq(&client_cfg, &client_config(&client_id, AcceptedKeys::only([host_id.key()])).unwrap()));
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 5988));
    let (c_io, s_io) = tokio::io::duplex(64 * 1024);

    let (c_res, s_res) = tokio::join!(connect_stream(c_io, addr, client_cfg), accept_stream(s_io, addr, server_cfg));
    // Both ends offer only X25519MLKEM768, so a handshake that finishes negotiated it.
    c_res.unwrap();
    expect_session(s_res.unwrap());
}

#[tokio::test]
async fn update_stream_exchanges_stages_and_deduplicates_keepalives() {
    let (host, client) = host_and_client();
    let (host_io, client_io) = tokio::io::duplex(64 * 1024);
    let (accepted, stream) = tokio::join!(
        accept_stream(host_io, loopback(), host_config(&host, AcceptedKeys::Any)),
        connect_update_stream(client_io, loopback(), client_side(&client, &host))
    );
    let Accepted::Update(request) = accepted.unwrap() else { panic!("expected an update request") };
    let mut stream = stream.unwrap();
    assert_eq!(request.peer_key(), client.key());
    assert_eq!(stream.peer_key(), host.key());

    request.send(UpdateStage::Checking).await.unwrap();
    request.send(UpdateStage::Checking).await.unwrap();
    request.send(UpdateStage::Installing).await.unwrap();
    request.send(UpdateStage::Restarting).await.unwrap();
    // A host drops the request as soon as it has sent the last stage; that stage still arrives.
    drop(request);

    assert_eq!(stream.next().await.unwrap(), Some(UpdateStage::Checking));
    assert_eq!(stream.next().await.unwrap(), Some(UpdateStage::Installing));
    assert_eq!(stream.next().await.unwrap(), Some(UpdateStage::Restarting));
    assert_eq!(stream.next().await.unwrap(), None);
}

#[tokio::test]
async fn quic_update_stream_delivers_the_last_stage_after_the_host_drops_the_request() {
    let (host, client) = host_and_client();
    let mut listener = Listener::bind(loopback(), host_config(&host, AcceptedKeys::Any)).await.unwrap();
    let paths = Paths::new(client_side(&client, &host)).unwrap();
    paths.add_udp(listener.local_addr(), "address".into(), PathKind::Direct, false).await.unwrap();
    let mut updates = listener.take_updates().unwrap();
    let (request, stream) = tokio::join!(updates.recv(), paths.update());
    let (request, mut stream) = (request.unwrap(), stream.unwrap());
    assert_eq!(request.peer_key(), client.key());

    request.send(UpdateStage::Checking).await.unwrap();
    request.send(UpdateStage::Refused).await.unwrap();
    drop(request);

    assert_eq!(stream.next().await.unwrap(), Some(UpdateStage::Checking));
    assert_eq!(stream.next().await.unwrap(), Some(UpdateStage::Refused));
    assert_eq!(stream.next().await.unwrap(), None);
}
