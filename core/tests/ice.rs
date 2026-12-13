//! ICE between two agents on loopback, then QUIC over the pair they select, as one of a client's ways to the host.

use std::sync::Arc;

use pinnace_core::identity::Identity;
use pinnace_core::tls::{AcceptedKeys, client_config, server_config};
use pinnace_core::transport::{Carrier, Connection, IceAgent, IceServer, Listener, Mapping, PathKind, Paths};
use pinnace_core::wire::{Channel, Frame};
use stun::message::{BINDING_SUCCESS, Message};
use stun::xoraddr::XorMappedAddress;
use tokio::net::UdpSocket;

fn control(payload: &[u8]) -> Frame {
    Frame::new(Channel::Control, payload.to_vec()).unwrap()
}

/// A host and a client, each with a gathered agent over loopback, the candidates exchanged both ways. The host is told
/// the client's mapping is `client_mapping` when given, its own otherwise.
async fn gathered_pair(
    servers: &[IceServer],
    client_mapping: Option<Mapping>,
) -> (Identity, Identity, IceAgent, IceAgent, (String, String), (String, String)) {
    let (host, client) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    let mut host_agent = IceAgent::gather(servers, true).await.unwrap();
    let mut client_agent = IceAgent::gather(servers, true).await.unwrap();
    let host_candidates = host_agent.candidates().await;
    let client_candidates = client_agent.candidates().await;
    assert!(!host_candidates.is_empty() && !client_candidates.is_empty());
    let client_mapping = client_mapping.unwrap_or(client_agent.mapping());
    host_agent.add_remote(&client_candidates, client_mapping).await.unwrap();
    client_agent.add_remote(&host_candidates, host_agent.mapping()).await.unwrap();
    let host_credentials = host_agent.credentials().await;
    let client_credentials = client_agent.credentials().await;
    (host, client, host_agent, client_agent, host_credentials, client_credentials)
}

#[tokio::test]
async fn ice_selects_a_loopback_pair_and_quic_runs_over_it() {
    let (host, client, host_agent, client_agent, host_credentials, client_credentials) = gathered_pair(&[], None).await;
    let mut listener = Listener::bind(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(server_config(&host, AcceptedKeys::only([client.key()])).unwrap()),
    )
    .await
    .unwrap();
    let paths = Paths::new(client_config(&client, AcceptedKeys::only([host.key()])).unwrap()).unwrap();

    let answered = listener.answerer().answer(host_agent, client_credentials.0, client_credentials.1);
    assert!(client_agent.join(&paths, "ice".into(), host_credentials.0, host_credentials.1).await.unwrap());
    assert!(answered.await.unwrap().unwrap().contains("host"));
    let (accepted, connected) = tokio::join!(listener.accept(), paths.connect());
    let (mut accepted, mut connected) = (accepted.unwrap(), connected.unwrap());

    assert_eq!((accepted.carrier(), connected.carrier()), (Carrier::Quic, Carrier::Quic));
    assert_eq!((accepted.path_kind(), connected.path_kind()), (PathKind::Lan, PathKind::Lan));
    assert!(accepted.rtt().is_some() && connected.rtt().is_some());
    assert_eq!(accepted.peer_key(), client.key());
    assert_eq!(connected.peer_key(), host.key());

    connected.send(control(b"over ice")).await.unwrap();
    assert_eq!(accepted.recv().await.unwrap(), control(b"over ice"));
    accepted.send(control(b"back")).await.unwrap();
    assert_eq!(after_bottle(&mut connected).await, control(b"back"));

    drop(connected);
    drop(accepted);

    // The pair stays with the paths: the next connection runs over it without another attempt.
    let (reaccepted, reconnected) = tokio::join!(listener.accept(), paths.connect());
    let mut reaccepted = reaccepted.unwrap();
    let mut reconnected = reconnected.unwrap();
    assert_eq!(reconnected.path_kind(), PathKind::Lan);
    reconnected.send(control(b"reused")).await.unwrap();
    assert_eq!(reaccepted.recv().await.unwrap(), control(b"reused"));
    reaccepted.send(control(b"instant")).await.unwrap();
    assert_eq!(after_bottle(&mut reconnected).await, control(b"instant"));
}

/// A session that began over the pair ICE found goes on over the host's address once that answers. The host's one
/// endpoint serves both ways, so the connection moves instead of ending, and a second session joins it there.
#[tokio::test]
async fn a_session_over_ice_moves_to_the_hosts_address_once_it_answers() {
    let (host, client, host_agent, client_agent, host_credentials, client_credentials) = gathered_pair(&[], None).await;
    let mut listener = Listener::bind(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(server_config(&host, AcceptedKeys::only([client.key()])).unwrap()),
    )
    .await
    .unwrap();
    let paths = Paths::new(client_config(&client, AcceptedKeys::only([host.key()])).unwrap()).unwrap();

    listener.answerer().answer(host_agent, client_credentials.0, client_credentials.1);
    assert!(client_agent.join(&paths, "ice".into(), host_credentials.0, host_credentials.1).await.unwrap());
    let (accepted, connected) = tokio::join!(listener.accept(), paths.connect());
    let (mut accepted, mut connected) = (accepted.unwrap(), connected.unwrap());
    assert_eq!(paths.active().unwrap().label, "ice");
    connected.send(control(b"over ice")).await.unwrap();
    assert_eq!(accepted.recv().await.unwrap(), control(b"over ice"));

    paths.add_address(listener.local_addr(), "address".into()).await.unwrap();
    paths.settled().await;
    connected.send(control(b"direct")).await.unwrap();
    assert_eq!(accepted.recv().await.unwrap(), control(b"direct"));
    assert_eq!(connected.path_kind(), PathKind::Direct);
    assert_eq!(paths.active().unwrap().label, "address");
    accepted.send(control(b"both ways")).await.unwrap();
    assert_eq!(after_bottle(&mut connected).await, control(b"both ways"));

    // A second session connects over the address at once, the first still running.
    let (also_accepted, also_connected) = tokio::join!(listener.accept(), paths.connect());
    let (mut also_accepted, also_connected) = (also_accepted.unwrap(), also_connected.unwrap());
    assert_eq!(also_connected.path_kind(), PathKind::Direct);
    also_connected.send(control(b"second")).await.unwrap();
    assert_eq!(also_accepted.recv().await.unwrap(), control(b"second"));
    connected.send(control(b"first")).await.unwrap();
    assert_eq!(accepted.recv().await.unwrap(), control(b"first"));
}

/// Two STUN servers on loopback see the same mapping, so each side's NAT is independent and has a server-reflexive
/// candidate. Told the client's NAT is dependent, the host probes it, and a pair is still selected.
#[tokio::test]
async fn stun_maps_the_nat_and_probing_still_selects_a_pair() {
    let servers = [stun_server().await, stun_server().await];
    let (host, client, host_agent, client_agent, host_credentials, client_credentials) =
        gathered_pair(&servers, Some(Mapping::Dependent)).await;
    assert_eq!((host_agent.mapping(), client_agent.mapping()), (Mapping::Independent, Mapping::Independent));
    let mut listener = Listener::bind(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(server_config(&host, AcceptedKeys::only([client.key()])).unwrap()),
    )
    .await
    .unwrap();
    let paths = Paths::new(client_config(&client, AcceptedKeys::only([host.key()])).unwrap()).unwrap();

    listener.answerer().answer(host_agent, client_credentials.0, client_credentials.1);
    assert!(client_agent.join(&paths, "ice".into(), host_credentials.0, host_credentials.1).await.unwrap());
    let (accepted, connected) = tokio::join!(listener.accept(), paths.connect());
    let (mut accepted, connected) = (accepted.unwrap(), connected.unwrap());
    connected.send(control(b"probed")).await.unwrap();
    assert_eq!(accepted.recv().await.unwrap(), control(b"probed"));
}

/// A STUN server on loopback that answers every binding request with the address it came from.
async fn stun_server() -> IceServer {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let url = format!("stun:{}", socket.local_addr().unwrap());
    tokio::spawn(async move {
        let mut buffer = vec![0; 1500];
        while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
            let mut request = Message::new();
            if request.unmarshal_binary(&buffer[..length]).is_err() {
                continue;
            }
            let mut reply = Message::new();
            reply
                .build(&[
                    Box::new(BINDING_SUCCESS),
                    Box::new(request.transaction_id),
                    Box::new(XorMappedAddress { ip: from.ip(), port: from.port() }),
                ])
                .unwrap();
            let _ = socket.send_to(&reply.raw, from).await;
        }
    });
    IceServer { url, username: String::new(), credential: String::new() }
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
