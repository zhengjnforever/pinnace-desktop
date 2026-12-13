//! End-to-end tests of two nodes over mock DERP, WireGuard and a peer relay.

use std::net::Ipv4Addr;
use std::time::Instant;

use bytes::{Buf, Bytes, BytesMut};
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;

use super::control::NetMapSnapshot;
use super::keys::nacl_box_open;
use super::probe::{
    GENEVE_PROTO_DISCO, GENEVE_PROTO_WG, ProbeMessage, RelayBindCommon, RelayEndpoint, decode_geneve, source_probe_key,
    wrap_geneve,
};
use super::*;
use crate::identity::Identity;
use crate::tls::{self, AcceptedKeys};
use crate::transport::{PathKind, Paths};
use crate::wire::{Channel, Frame};

/// A node whose netmap has come, homed on DERP region 900, with its data plane and no control loop.
fn synthetic_node(state_json: &str, udp4: Option<Arc<UdpSocket>>) -> Arc<TailnetNode> {
    let node = TailnetNode::new(TailnetState::from_json(state_json).unwrap(), udp4, None).unwrap();
    node.status_tx.send_modify(|status| status.connected = true);
    node.lock_overlay().preferred_derp = 900;
    node
}

async fn attach_mock_derp_pair(node_a: &Arc<TailnetNode>, node_b: &Arc<TailnetNode>) {
    let derp_server_key = PrivateKey::generate();
    let (ca, mut sa) = tokio::io::duplex(128 * 1024);
    let (cb, mut sb) = tokio::io::duplex(128 * 1024);

    let srv_key = derp_server_key.clone();
    let pub_a = node_a.node_key.public_bytes();
    let pub_b = node_b.node_key.public_bytes();

    tokio::spawn(async move {
        async fn greet(s: &mut tokio::io::DuplexStream, srv: &PrivateKey, expected_client: &[u8; 32]) {
            let mut g = Vec::with_capacity(45);
            g.push(0x01);
            g.extend_from_slice(&40u32.to_be_bytes());
            g.extend_from_slice(b"DERP\xf0\x9f\x94\x91");
            g.extend_from_slice(&srv.public_bytes());
            s.write_all(&g).await.unwrap();
            let mut hdr = [0u8; 5];
            s.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], 0x02);
            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            let mut ci = vec![0u8; len];
            s.read_exact(&mut ci).await.unwrap();
            assert_eq!(&ci[0..32], expected_client);
            let nonce: [u8; 24] = ci[32..56].try_into().unwrap();
            let _ = nacl_box_open(srv, expected_client, &nonce, &ci[56..]).unwrap();
            s.write_all(&[0x03, 0, 0, 0, 0]).await.unwrap();
            s.flush().await.unwrap();
        }
        greet(&mut sa, &srv_key, &pub_a).await;
        greet(&mut sb, &srv_key, &pub_b).await;

        let (mut ra, mut wa) = tokio::io::split(sa);
        let (mut rb, mut wb) = tokio::io::split(sb);
        let fwd_ab = tokio::spawn(async move {
            let mut buf = BytesMut::new();
            loop {
                while buf.len() < 5 {
                    if ra.read_buf(&mut buf).await.unwrap_or(0) == 0 { return; }
                }
                let ft = buf[0];
                let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
                buf.advance(5);
                while buf.len() < len {
                    if ra.read_buf(&mut buf).await.unwrap_or(0) == 0 { return; }
                }
                let payload = buf.split_to(len);
                if ft == 0x04 && payload.len() >= 32 && payload[0..32] == pub_b {
                    let pkt = &payload[32..];
                    let rlen = (32 + pkt.len()) as u32;
                    let _ = wb.write_all(&[0x05]).await;
                    let _ = wb.write_all(&rlen.to_be_bytes()).await;
                    let _ = wb.write_all(&pub_a).await;
                    let _ = wb.write_all(pkt).await;
                    let _ = wb.flush().await;
                }
            }
        });
        let fwd_ba = tokio::spawn(async move {
            let mut buf = BytesMut::new();
            loop {
                while buf.len() < 5 {
                    if rb.read_buf(&mut buf).await.unwrap_or(0) == 0 { return; }
                }
                let ft = buf[0];
                let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
                buf.advance(5);
                while buf.len() < len {
                    if rb.read_buf(&mut buf).await.unwrap_or(0) == 0 { return; }
                }
                let payload = buf.split_to(len);
                if ft == 0x04 && payload.len() >= 32 && payload[0..32] == pub_a {
                    let pkt = &payload[32..];
                    let rlen = (32 + pkt.len()) as u32;
                    let _ = wa.write_all(&[0x05]).await;
                    let _ = wa.write_all(&rlen.to_be_bytes()).await;
                    let _ = wa.write_all(&pub_b).await;
                    let _ = wa.write_all(pkt).await;
                    let _ = wa.flush().await;
                }
            }
        });
        let _ = tokio::join!(fwd_ab, fwd_ba);
    });

    let ha = derp::handshake_and_spawn(ca, Vec::new(), 900, &node_a.node_key, true, node_a.derp_ev_tx.clone())
        .await
        .unwrap();
    let hb = derp::handshake_and_spawn(cb, Vec::new(), 900, &node_b.node_key, true, node_b.derp_ev_tx.clone())
        .await
        .unwrap();
    node_a.lock_overlay().derp_clients.insert(900, ha);
    node_b.lock_overlay().derp_clients.insert(900, hb);
}

#[tokio::test]
async fn quic_session_runs_over_tailnet_derp_and_wireguard_and_finds_the_host_again_by_endpoint() {
    let mut mac_state = TailnetState::new(None, "mac-host", "");
    mac_state.ipv4 = Some(Ipv4Addr::new(100, 64, 0, 10));
    let mut phone_state = TailnetState::new(None, "iphone-client", "");
    phone_state.ipv4 = Some(Ipv4Addr::new(100, 64, 0, 20));

    let mac_node = synthetic_node(&mac_state.to_json().unwrap(), None);
    let phone_node = synthetic_node(&phone_state.to_json().unwrap(), None);
    attach_mock_derp_pair(&mac_node, &phone_node).await;

    let mut mac_snap = NetMapSnapshot {
        self_user_id: 7,
        ipv4: mac_state.ipv4,
        home_derp: 900,
        ..Default::default()
    };
    mac_snap.peers.insert(
        2,
        PeerInfo {
            id: 2,
            user_id: 7,
            cap: control::CAPABILITY_VERSION,
            name: "iphone-client-pinnace.ts.net.".into(),
            hostname: "iphone-client-pinnace".into(),
            os: "iOS".into(),
            node_key: phone_node.node_key.public_bytes(),
            disco_key: phone_node.disco_key.public_bytes(),
            ipv4: phone_state.ipv4,
            ipv6: None,
            endpoints: Vec::new(),
            home_derp: 900,
            online: Some(true),
        },
    );
    mac_node.apply_netmap_snapshot(&mac_snap);
    assert!(mac_node.peers().is_empty());

    let mut phone_snap = NetMapSnapshot {
        self_user_id: 7,
        ipv4: phone_state.ipv4,
        home_derp: 900,
        ..Default::default()
    };
    phone_snap.peers.insert(
        1,
        PeerInfo {
            id: 1,
            user_id: 7,
            cap: control::CAPABILITY_VERSION,
            name: "mac-host-pinnace.ts.net.".into(),
            hostname: "mac-host-pinnace".into(),
            os: "macOS".into(),
            node_key: mac_node.node_key.public_bytes(),
            disco_key: mac_node.disco_key.public_bytes(),
            ipv4: mac_state.ipv4,
            ipv6: None,
            endpoints: Vec::new(),
            home_derp: 900,
            online: Some(true),
        },
    );
    phone_node.apply_netmap_snapshot(&phone_snap);
    assert_eq!(
        phone_node.peers(),
        vec![TailnetPeer {
            ip: "100.64.0.10".into(),
            name: "mac-host".into(),
            os: "macOS".into(),
            same_user: true,
            online: true,
            is_pinnace: true,
        }]
    );
    assert!(phone_node.has_peer_ip("100.64.0.10"));
    assert!(!phone_node.has_peer_ip("192.168.1.20"));

    let host_identity = Identity::generate().unwrap();
    let client_identity = Identity::generate().unwrap();
    let host_key = host_identity.key().to_owned();
    let client_key = client_identity.key().to_owned();

    let server_cfg = tls::server_config(&host_identity, AcceptedKeys::Any).unwrap();
    let mut listener = transport::Listener::virtual_only(Arc::new(server_cfg)).unwrap();
    mac_node.attach_listener(&listener.answerer());

    let ck = client_key.clone();
    let accept_task = tokio::spawn(async move {
        let mut held = Vec::new();
        for round in 0..2 {
            let mut incoming = listener.accept().await.unwrap();
            assert_eq!(incoming.peer_key(), ck, "round {round}");
            assert_eq!(incoming.address().ip(), IpAddr::V4(Ipv4Addr::new(100, 64, 0, 20)));
            assert_eq!(incoming.path_kind(), PathKind::Relayed);
            assert!(incoming.is_same_tailnet_user());
            incoming.admit();
            let req = incoming.recv().await.unwrap();
            assert_eq!(req.channel, Channel::Control);
            assert_eq!(&req.payload[..], b"hello-over-tailnet");
            incoming.send(Frame::new(Channel::Control, b"welcome-from-mac".to_vec()).unwrap()).await.unwrap();
            held.push(incoming);
        }
        (listener, held)
    });

    let status_rx = phone_node.subscribe_status();
    // Round 1: joining by IP (`host_key == None`) learns `host_peers[host_key] = 100.64.0.10`.
    let mac_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10));
    let paths = Paths::new(tls::client_config(&client_identity, AcceptedKeys::Any).unwrap()).unwrap();
    assert!(phone_node.join(&paths, None, Some(mac_ip), "tailnet").await, "the host should answer over DERP");
    let mut client_conn = paths.connect().await.unwrap();
    assert_eq!(paths.active().unwrap().ip, mac_ip);
    assert_eq!(
        phone_node.lock_overlay().persisted.host_peers.get(&host_key).copied(),
        Some(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10)))
    );
    assert!(status_rx.has_changed().unwrap());
    assert_eq!(client_conn.peer_key(), host_key);
    assert_eq!(client_conn.path_kind(), PathKind::Relayed);

    let bottle = client_conn.recv().await.unwrap();
    assert_eq!(bottle.channel, Channel::Bottle);
    client_conn
        .send(Frame::new(Channel::Control, b"hello-over-tailnet".to_vec()).unwrap())
        .await
        .unwrap();
    let reply = client_conn.recv().await.unwrap();
    assert_eq!(&reply.payload[..], b"welcome-from-mac");
    drop(client_conn);
    drop(paths);

    // Round 2: other paths to the host, by `host_key` alone, find it at the address remembered.
    let paths = Paths::new(tls::client_config(&client_identity, AcceptedKeys::only([host_key.as_str()])).unwrap()).unwrap();
    assert!(phone_node.join(&paths, Some(&host_key), None, "tailnet").await, "the remembered address should answer");
    let mut reused_conn = paths.connect().await.unwrap();
    assert_eq!(reused_conn.peer_key(), host_key);
    let bottle2 = reused_conn.recv().await.unwrap();
    assert_eq!(bottle2.channel, Channel::Bottle);
    reused_conn
        .send(Frame::new(Channel::Control, b"hello-over-tailnet".to_vec()).unwrap())
        .await
        .unwrap();
    let reply2 = reused_conn.recv().await.unwrap();
    assert_eq!(&reply2.payload[..], b"welcome-from-mac");
    drop(reused_conn);

    let _held = accept_task.await.unwrap();
    mac_node.close();
    phone_node.close();
}

#[tokio::test]
async fn quic_session_auto_discovers_and_switches_to_vps_peer_relay() {
    use crate::tailnet::control::WireMapResponse;
    use crate::tailnet::keys::format_prefixed_key;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    async fn synthetic_udp_node(state_json: &str) -> Arc<TailnetNode> {
        let udp4 = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        synthetic_node(state_json, Some(udp4))
    }

    let mut mac_state = TailnetState::new(None, "mac-host", "");
    mac_state.ipv4 = Some(Ipv4Addr::new(100, 64, 0, 10));
    let mut phone_state = TailnetState::new(None, "iphone-client", "");
    phone_state.ipv4 = Some(Ipv4Addr::new(100, 64, 0, 20));

    let mac_node = synthetic_udp_node(&mac_state.to_json().unwrap()).await;
    let phone_node = synthetic_udp_node(&phone_state.to_json().unwrap()).await;
    let vps_node_key = PrivateKey::generate();
    let vps_disco_key = PrivateKey::generate();
    let vps_udp = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    let vps_addr = vps_udp.local_addr().unwrap();

    // 3-way mock DERP hub (mac <-> phone <-> vps) with an atomic kill-switch to sever DERP mid-session.
    let derp_enabled = Arc::new(AtomicBool::new(true));
    let (vps_derp_ev_tx, mut vps_derp_ev_rx) = mpsc::channel(128);
    let derp_srv_key = PrivateKey::generate();
    let mut client_ios = Vec::new();
    let mut server_ios = Vec::new();
    let participant_pubs = [
        mac_node.node_key.public_bytes(),
        phone_node.node_key.public_bytes(),
        vps_node_key.public_bytes(),
    ];
    for pub_k in participant_pubs {
        let (c_io, s_io) = tokio::io::duplex(256 * 1024);
        client_ios.push(c_io);
        server_ios.push((pub_k, s_io));
    }

    let derp_flag = Arc::clone(&derp_enabled);
    let hub_task = tokio::spawn(async move {
        let mut writers = HashMap::new();
        let mut readers = Vec::new();
        for (expected_pub, mut s) in server_ios {
            let mut g = Vec::with_capacity(45);
            g.push(0x01);
            g.extend_from_slice(&40u32.to_be_bytes());
            g.extend_from_slice(b"DERP\xf0\x9f\x94\x91");
            g.extend_from_slice(&derp_srv_key.public_bytes());
            s.write_all(&g).await.unwrap();
            let mut hdr = [0u8; 5];
            s.read_exact(&mut hdr).await.unwrap();
            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            let mut ci = vec![0u8; len];
            s.read_exact(&mut ci).await.unwrap();
            let nonce: [u8; 24] = ci[32..56].try_into().unwrap();
            let _ = nacl_box_open(&derp_srv_key, &expected_pub, &nonce, &ci[56..]).unwrap();
            s.write_all(&[0x03, 0, 0, 0, 0]).await.unwrap();
            s.flush().await.unwrap();
            let (r, w) = tokio::io::split(s);
            let (w_tx, mut w_rx) = mpsc::unbounded_channel::<Vec<u8>>();
            tokio::spawn(async move {
                let mut w = w;
                while let Some(frame) = w_rx.recv().await {
                    if w.write_all(&frame).await.is_err() || w.flush().await.is_err() {
                        break;
                    }
                }
            });
            writers.insert(expected_pub, w_tx);
            readers.push((expected_pub, r));
        }
        let writers = Arc::new(writers);
        let mut tasks = JoinSet::new();
        for (src_pub, mut r) in readers {
            let writers = Arc::clone(&writers);
            let flag = Arc::clone(&derp_flag);
            tasks.spawn(async move {
                let mut buf = BytesMut::new();
                loop {
                    while buf.len() < 5 {
                        if r.read_buf(&mut buf).await.unwrap_or(0) == 0 {
                            return;
                        }
                    }
                    let ft = buf[0];
                    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
                    buf.advance(5);
                    while buf.len() < len {
                        if r.read_buf(&mut buf).await.unwrap_or(0) == 0 {
                            return;
                        }
                    }
                    let payload = buf.split_to(len);
                    if ft == 0x04
                        && payload.len() >= 32
                        && flag.load(Ordering::SeqCst)
                    {
                        let dst_pub: [u8; 32] = payload[0..32].try_into().unwrap();
                        if let Some(tx) = writers.get(&dst_pub) {
                            let pkt = &payload[32..];
                            let rlen = (32 + pkt.len()) as u32;
                            let mut frame = Vec::with_capacity(5 + 32 + pkt.len());
                            frame.push(0x05);
                            frame.extend_from_slice(&rlen.to_be_bytes());
                            frame.extend_from_slice(&src_pub);
                            frame.extend_from_slice(pkt);
                            let _ = tx.send(frame);
                        }
                    }
                }
            });
        }
        while tasks.join_next().await.is_some() {}
    });

    let mut c_iter = client_ios.into_iter();
    let h_mac = derp::handshake_and_spawn(
        c_iter.next().unwrap(),
        Vec::new(),
        900,
        &mac_node.node_key,
        true,
        mac_node.derp_ev_tx.clone(),
    )
    .await
    .unwrap();
    let h_phone = derp::handshake_and_spawn(
        c_iter.next().unwrap(),
        Vec::new(),
        900,
        &phone_node.node_key,
        true,
        phone_node.derp_ev_tx.clone(),
    )
    .await
    .unwrap();
    let h_vps = derp::handshake_and_spawn(
        c_iter.next().unwrap(),
        Vec::new(),
        900,
        &vps_node_key,
        true,
        vps_derp_ev_tx,
    )
    .await
    .unwrap();
    mac_node.lock_overlay().derp_clients.insert(900, h_mac);
    phone_node.lock_overlay().derp_clients.insert(900, h_phone);

    // Mock VPS `tailscaled` udprelay Server: handles DERP 0x08/0x09 + Geneve 0x04/0x05/0x06 + raw VNI forwarding.
    let relayed_wg_pkts = Arc::new(AtomicUsize::new(0));
    let max_udp_datagram = Arc::new(AtomicUsize::new(0));
    let wg_counter = Arc::clone(&relayed_wg_pkts);
    let max_len_tracker = Arc::clone(&max_udp_datagram);
    let vps_disco_for_task = vps_disco_key.clone();
    let vps_udp_for_task = Arc::clone(&vps_udp);
    let vps_task = tokio::spawn(async move {
        const RELAY_VNI: u32 = 619;
        let mut allocated_pair: Option<[[u8; 32]; 2]> = None;
        let mut challenges: HashMap<[u8; 32], (u32, SocketAddr, [u8; 32])> = HashMap::new();
        let mut bound: HashMap<[u8; 32], SocketAddr> = HashMap::new();
        let mut buf = vec![0u8; 65_536];

        loop {
            tokio::select! {
                Some(ev) = vps_derp_ev_rx.recv() => {
                    if let DerpEvent::Packet { src_key, data, .. } = ev
                        && let Some(sender_disco) = source_probe_key(&data)
                        && let Ok(ProbeMessage::AllocRelayReq { client_disco, generation }) =
                            probe::open(&vps_disco_for_task, &sender_disco, &data)
                    {
                        let pair = *allocated_pair.get_or_insert(client_disco);
                        let ep = RelayEndpoint {
                            server_disco: vps_disco_for_task.public_bytes(),
                            client_disco: pair,
                            lamport_id: 1,
                            vni: RELAY_VNI,
                            bind_lifetime_ns: 10_000_000_000,
                            steady_lifetime_ns: 30_000_000_000,
                            addr_ports: vec![vps_addr],
                        };
                        let resp = ProbeMessage::AllocRelayResp { generation, endpoint: ep };
                        let wire = probe::seal(&vps_disco_for_task, &sender_disco, &resp).unwrap();
                        let _ = h_vps.try_send_packet(src_key, Bytes::from(wire));
                    }
                }
                Ok((len, client_addr)) = vps_udp_for_task.recv_from(&mut buf) => {
                    max_len_tracker.fetch_max(len, Ordering::Relaxed);
                    let Some(gp) = decode_geneve(&buf[..len]) else { continue };
                    if gp.vni != RELAY_VNI {
                        continue;
                    }
                    if gp.control && gp.protocol == GENEVE_PROTO_DISCO {
                        let Some(sender_disco) = source_probe_key(gp.payload) else { continue };
                        let Ok(msg) = probe::open(&vps_disco_for_task, &sender_disco, gp.payload) else { continue };
                        let Some(pair) = allocated_pair else { continue };
                        let expected_remote = if pair[0] == sender_disco {
                            pair[1]
                        } else if pair[1] == sender_disco {
                            pair[0]
                        } else {
                            continue;
                        };
                        match msg {
                            ProbeMessage::BindRelay(c) if c.vni == RELAY_VNI && c.remote_key == expected_remote => {
                                let mut ch = [0u8; 32];
                                rand::rng().fill_bytes(&mut ch);
                                challenges.insert(sender_disco, (c.generation, client_addr, ch));
                                let reply = ProbeMessage::BindRelayChallenge(RelayBindCommon {
                                    vni: RELAY_VNI,
                                    generation: c.generation,
                                    remote_key: c.remote_key,
                                    challenge: ch,
                                });
                                let inner = probe::seal(&vps_disco_for_task, &sender_disco, &reply).unwrap();
                                let framed = wrap_geneve(true, GENEVE_PROTO_DISCO, RELAY_VNI, &inner);
                                let _ = vps_udp_for_task.send_to(&framed, client_addr).await;
                            }
                            ProbeMessage::BindRelayAnswer(c) => {
                                if let Some(&(gen_expected, addr_expected, ch_expected)) = challenges.get(&sender_disco)
                                    && c.vni == RELAY_VNI
                                    && c.generation == gen_expected
                                    && client_addr == addr_expected
                                    && c.challenge == ch_expected
                                {
                                    bound.insert(sender_disco, client_addr);
                                }
                            }
                            _ => {}
                        }
                    } else if let Some(pair) = allocated_pair
                        && let (Some(&addr0), Some(&addr1)) = (bound.get(&pair[0]), bound.get(&pair[1]))
                    {
                        let dst = if client_addr == addr0 {
                            addr1
                        } else if client_addr == addr1 {
                            addr0
                        } else {
                            continue;
                        };
                        if gp.protocol == GENEVE_PROTO_WG {
                            wg_counter.fetch_add(1, Ordering::Relaxed);
                        }
                        let _ = vps_udp_for_task.send_to(&buf[..len], dst).await;
                    }
                }
            }
        }
    });

    // Feed realistic MapResponse JSON (including PacketFilter `/cap/relay-target` grant) into both peers.
    let vps_peer_json = serde_json::json!({
        "ID": 99,
        "User": 7,
        "Cap": 121,
        "Name": "vps-relay",
        "Key": format_prefixed_key("nodekey", &vps_node_key.public_bytes()),
        "DiscoKey": format_prefixed_key("discokey", &vps_disco_key.public_bytes()),
        "Addresses": ["100.64.0.99/32"],
        "HomeDERP": 900,
        "Online": true,
        "Hostinfo": { "Hostname": "vps-relay", "OS": "linux" }
    });
    let filter_json = serde_json::json!([{
        "SrcIPs": ["100.64.0.99/32"],
        "CapGrant": [{
            "Dsts": ["*"],
            "CapMap": { "peer/cap/relay-target": [] }
        }]
    }]);

    let mac_map_wire: WireMapResponse = serde_json::from_value(serde_json::json!({
        "Node": { "ID": 1, "User": 7, "Addresses": ["100.64.0.10/32"], "HomeDERP": 900 },
        "Peers": [
            {
                "ID": 2,
                "User": 7,
                "Cap": 121,
                "Name": "iphone-client-pinnace",
                "Key": format_prefixed_key("nodekey", &phone_node.node_key.public_bytes()),
                "DiscoKey": format_prefixed_key("discokey", &phone_node.disco_key.public_bytes()),
                "Addresses": ["100.64.0.20/32"],
                "HomeDERP": 900,
                "Online": true,
                "Hostinfo": { "Hostname": "iphone-client-pinnace", "OS": "iOS" }
            },
            vps_peer_json.clone()
        ],
        "PacketFilter": filter_json.clone()
    }))
    .unwrap();
    let mut mac_snap = NetMapSnapshot::default();
    mac_snap.apply(mac_map_wire);
    mac_node.apply_netmap_snapshot(&mac_snap);
    assert_eq!(mac_node.lock_overlay().relay_candidates, vec![vps_node_key.public_bytes()]);

    let phone_map_wire: WireMapResponse = serde_json::from_value(serde_json::json!({
        "Node": { "ID": 2, "User": 7, "Addresses": ["100.64.0.20/32"], "HomeDERP": 900 },
        "Peers": [
            {
                "ID": 1,
                "User": 7,
                "Cap": 121,
                "Name": "mac-host-pinnace",
                "Key": format_prefixed_key("nodekey", &mac_node.node_key.public_bytes()),
                "DiscoKey": format_prefixed_key("discokey", &mac_node.disco_key.public_bytes()),
                "Addresses": ["100.64.0.10/32"],
                "HomeDERP": 900,
                "Online": true,
                "Hostinfo": { "Hostname": "mac-host-pinnace", "OS": "macOS" }
            },
            vps_peer_json
        ],
        "PacketFilter": filter_json
    }))
    .unwrap();
    let mut phone_snap = NetMapSnapshot::default();
    phone_snap.apply(phone_map_wire);
    phone_node.apply_netmap_snapshot(&phone_snap);
    assert_eq!(phone_node.lock_overlay().relay_candidates, vec![vps_node_key.public_bytes()]);

    let host_identity = Identity::generate().unwrap();
    let client_identity = Identity::generate().unwrap();
    let host_key = host_identity.key().to_owned();
    let client_key = client_identity.key().to_owned();

    let server_cfg = tls::server_config(&host_identity, AcceptedKeys::Any).unwrap();
    let mut listener = transport::Listener::virtual_only(Arc::new(server_cfg)).unwrap();
    mac_node.attach_listener(&listener.answerer());

    // Random, so deflate (control payloads of `wire::DEFLATE_THRESHOLD` and more) can't shrink them to a few packets.
    let mut large_req = vec![0u8; 32 * 1024];
    let mut large_resp = vec![0u8; 32 * 1024];
    rand::rng().fill_bytes(&mut large_req);
    rand::rng().fill_bytes(&mut large_resp);
    let expected_req = large_req.clone();
    let send_resp = large_resp.clone();

    let accept_task = tokio::spawn(async move {
        let mut held = Vec::new();
        for _ in 0..2 {
            let mut incoming = listener.accept().await.unwrap();
            assert_eq!(incoming.peer_key(), client_key);
            incoming.admit();
            let req = incoming.recv().await.unwrap();
            assert_eq!(incoming.path_kind(), PathKind::PeerRelay);
            assert_eq!(req.channel, Channel::Control);
            assert_eq!(&req.payload[..], expected_req.as_slice());
            incoming.send(Frame::new(Channel::Control, send_resp.clone()).unwrap()).await.unwrap();
            held.push(incoming);
        }
        (listener, held)
    });

    let paths = Paths::new(tls::client_config(&client_identity, AcceptedKeys::Any).unwrap()).unwrap();
    assert!(phone_node.join(&paths, None, Some(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10))), "tailnet").await);
    let mut conn = paths.connect().await.unwrap();
    let _ = conn.recv().await.unwrap();

    // Wait until both endpoints finish the 3-way Geneve challenge-response & end-to-end Disco Ping/Pong.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let phone_ready = phone_node
            .lock_overlay()
            .peers
            .get(&mac_node.node_key.public_bytes())
            .and_then(PeerSlot::active_relay)
            .is_some();
        let mac_ready = mac_node
            .lock_overlay()
            .peers
            .get(&phone_node.node_key.public_bytes())
            .and_then(PeerSlot::active_relay)
            .is_some();
        if phone_ready && mac_ready {
            break;
        }
        assert!(Instant::now() < deadline, "timed out waiting for Peer Relay activation");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // The way ranks as a peer relay at once, and the connection shows it with its next datagram, without reconnecting.
    assert_eq!(paths.active().unwrap().kind, PathKind::PeerRelay);

    // Sever DERP completely: all subsequent 32 KiB transfers and reconnects must run 100% over VPS Peer Relay UDP.
    derp_enabled.store(false, Ordering::SeqCst);
    relayed_wg_pkts.store(0, Ordering::SeqCst);

    conn.send(Frame::new(Channel::Control, large_req.clone()).unwrap()).await.unwrap();
    let reply = conn.recv().await.unwrap();
    assert_eq!(&reply.payload[..], large_resp.as_slice());
    assert_eq!(conn.path_kind(), PathKind::PeerRelay);
    drop(conn);
    drop(paths);

    // Second QUIC session with DERP completely severed.
    let paths = Paths::new(tls::client_config(&client_identity, AcceptedKeys::only([host_key.as_str()])).unwrap()).unwrap();
    assert!(phone_node.join(&paths, Some(&host_key), None, "tailnet").await, "the peer relay should carry the host's answer");
    let mut conn2 = paths.connect().await.unwrap();
    assert_eq!(conn2.path_kind(), PathKind::PeerRelay);
    let _ = conn2.recv().await.unwrap();
    conn2.send(Frame::new(Channel::Control, large_req).unwrap()).await.unwrap();
    let reply2 = conn2.recv().await.unwrap();
    assert_eq!(&reply2.payload[..], large_resp.as_slice());
    drop(conn2);

    let _held = accept_task.await.unwrap();

    let relayed_count = relayed_wg_pkts.load(Ordering::SeqCst);
    let max_dgram = max_udp_datagram.load(Ordering::SeqCst);
    assert!(relayed_count >= 40, "expected >= 40 relayed WG packets, got {relayed_count}");
    // 1340 QUIC + 28 IPv4/UDP -> 1376 padded + 32 WG + 8 Geneve = 1416 bytes max UDP payload.
    assert!((1200..=1416).contains(&max_dgram), "unexpected relayed UDP size {max_dgram}");

    // Verify relayed traffic never polluted direct UDP paths or self endpoints.
    {
        let st_phone = phone_node.lock_overlay();
        assert!(st_phone.mapped.is_empty());
        let slot = st_phone.peers.get(&mac_node.node_key.public_bytes()).unwrap();
        assert!(slot.best_udp.is_none());
        assert_eq!(slot.active_relay().unwrap().addr, vps_addr);
        assert_eq!(slot.active_relay().unwrap().vni, 619);
    }
    {
        let st_mac = mac_node.lock_overlay();
        assert!(st_mac.mapped.is_empty());
        let slot = st_mac.peers.get(&phone_node.node_key.public_bytes()).unwrap();
        assert!(slot.best_udp.is_none());
        assert_eq!(slot.active_relay().unwrap().addr, vps_addr);
        assert_eq!(slot.active_relay().unwrap().vni, 619);
    }

    mac_node.close();
    phone_node.close();
    vps_task.abort();
    hub_task.abort();
}

#[tokio::test]
async fn udp_lane_replaces_defunct_socket_and_backs_off_repeated_failures() {
    use super::overlay::UdpLane;

    let state = TailnetState::new(None, "iphone-client", "");
    let initial_udp = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    let initial_port = initial_udp.local_addr().unwrap().port();
    let node = synthetic_node(&state.to_json().unwrap(), Some(initial_udp));

    let mut lane = UdpLane::new(false, node.udp_socket(false));
    assert!(lane.sock.is_some());
    assert!(lane.rebind_at.is_none());

    // First `ENOTCONN` (iOS NECP socket invalidation after resume/network switch) immediately binds a fresh socket.
    lane.handle_err(&node, io::Error::from(io::ErrorKind::NotConnected)).await;
    let rebound = lane.sock.as_ref().expect("first error should immediately rebind");
    assert!(lane.rebind_at.is_none());
    assert_ne!(rebound.local_addr().unwrap().port(), initial_port);
    assert!(node.udp_socket(false).is_some());

    // Immediate second failure within the cooldown drops the dead fd and parks on exponential backoff instead of spinning.
    lane.handle_err(&node, io::Error::from(io::ErrorKind::NotConnected)).await;
    assert!(lane.sock.is_none());
    assert!(node.udp_socket(false).is_none());
    assert!(lane.rebind_at.is_some());

    // Scheduled retry brings the socket back online once interfaces recover.
    lane.retry_rebind(&node).await;
    assert!(lane.sock.is_some());
    assert!(lane.rebind_at.is_none());
    assert!(node.udp_socket(false).is_some());

    node.close();
    assert!(node.udp_socket(false).is_none());
}

