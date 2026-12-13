//! Tailscale DERP v2 client (`tailscale.com/derp`).
//!
//! Connects to official or custom user DERP regions (including IP-only self-signed `sha256-raw:` nodes),
//! performs the NaCl box greeting, answers server pings, and relays encrypted WireGuard + Disco packets.

use std::collections::BTreeMap;
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use rand::RngCore;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use super::Error;
use super::keys::{PrivateKey, nacl_box_open, nacl_box_seal};
use super::tls_http::{CertVerify, dial_stream, http1_upgrade};

const DERP_MAGIC: &[u8; 8] = b"DERP\xf0\x9f\x94\x91";
const FRAME_SERVER_KEY: u8 = 0x01;
const FRAME_CLIENT_INFO: u8 = 0x02;
const FRAME_SERVER_INFO: u8 = 0x03;
const FRAME_SEND_PACKET: u8 = 0x04;
const FRAME_RECV_PACKET: u8 = 0x05;
const FRAME_NOTE_PREFERRED: u8 = 0x07;
const FRAME_PING: u8 = 0x12;
const FRAME_PONG: u8 = 0x13;

const MAX_FRAME_SIZE: usize = 256 * 1024;
const CLIENT_INFO_JSON: &[u8] = br#"{"version":2,"CanAckPings":true}"#;
const READ_IDLE_TIMEOUT: Duration = Duration::from_secs(130);

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct DerpMap {
    #[serde(rename = "Regions", default)]
    pub regions: BTreeMap<u16, DerpRegion>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct DerpRegion {
    #[serde(rename = "RegionID", default)]
    pub region_id: u16,
    /// A short name such as `tok`, for the logs.
    #[serde(rename = "RegionCode", default)]
    pub region_code: String,
    #[serde(rename = "Avoid", default)]
    pub avoid: bool,
    #[serde(rename = "Nodes", default)]
    pub nodes: Vec<DerpNode>,
}

impl DerpRegion {
    /// Whether a node may make this region its home: the map doesn't say to avoid it, and it has a node relaying.
    pub fn homeable(&self) -> bool {
        !self.avoid && self.nodes.iter().any(|n| !n.stun_only)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct DerpNode {
    #[serde(rename = "HostName", default)]
    pub host_name: String,
    #[serde(rename = "CertName", default)]
    pub cert_name: String,
    #[serde(rename = "IPv4", default)]
    pub ipv4: String,
    #[serde(rename = "IPv6", default)]
    pub ipv6: String,
    #[serde(rename = "STUNPort", default)]
    pub stun_port: i32,
    #[serde(rename = "STUNOnly", default)]
    pub stun_only: bool,
    #[serde(rename = "DERPPort", default)]
    pub derp_port: u16,
    #[serde(rename = "InsecureForTests", default)]
    pub insecure_for_tests: bool,
}

#[derive(Debug)]
pub enum DerpEvent {
    Packet { region_id: u16, src_key: [u8; 32], data: Bytes },
    Disconnected { region_id: u16 },
}

enum OutboundCmd {
    SendPacket { dst_key: [u8; 32], data: Bytes },
    Pong([u8; 8]),
    Preferred(bool),
}

#[derive(Clone)]
pub struct DerpHandle {
    tx: mpsc::Sender<OutboundCmd>,
}

impl DerpHandle {
    pub fn try_send_packet(&self, dst_key: [u8; 32], data: Bytes) -> bool {
        self.tx.try_send(OutboundCmd::SendPacket { dst_key, data }).is_ok()
    }

    #[cfg(test)]
    pub async fn send_packet(&self, dst_key: [u8; 32], data: Bytes) -> Result<(), Error> {
        self.tx
            .send(OutboundCmd::SendPacket { dst_key, data })
            .await
            .map_err(|_| Error::Closed)
    }

    pub fn set_preferred(&self, preferred: bool) {
        let _ = self.tx.try_send(OutboundCmd::Preferred(preferred));
    }

    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}

/// Immediately creates a queued `DerpHandle` for `region` and connects + pumps frames in the background.
pub fn spawn_region(
    region: DerpRegion,
    node_key: PrivateKey,
    preferred: bool,
    events: mpsc::Sender<DerpEvent>,
) -> DerpHandle {
    let (tx, rx) = mpsc::channel(256);
    let pong_tx = tx.clone();
    tokio::spawn(async move {
        let region_id = region.region_id;
        for node in region.nodes.iter().filter(|n| !n.stun_only) {
            if let Ok((stream, preread)) = dial_node(node).await
                && let Ok((stream, rx_buf)) = handshake(stream, preread, &node_key, preferred).await
            {
                run_io(stream, rx_buf, region_id, rx, pong_tx, events).await;
                return;
            }
        }
        drop(rx);
        let _ = events.send(DerpEvent::Disconnected { region_id }).await;
    });
    DerpHandle { tx }
}

async fn dial_node(node: &DerpNode) -> Result<(super::tls_http::BoxStream, Vec<u8>), Error> {
    let connect_host = if !node.ipv4.is_empty() && node.ipv4 != "none" {
        node.ipv4.as_str()
    } else if !node.ipv6.is_empty() && node.ipv6 != "none" {
        node.ipv6.as_str()
    } else {
        node.host_name.as_str()
    };
    if connect_host.is_empty() {
        return Err(Error::Protocol("DERP node has no host or IP".into()));
    }
    let port = if node.derp_port != 0 { node.derp_port } else { 443 };
    let use_tls = !(port == 80 && node.insecure_for_tests);
    let sni = if node.cert_name.is_empty() || node.cert_name.starts_with("sha256-raw:") {
        node.host_name.as_str()
    } else {
        node.cert_name.as_str()
    };
    let sni = if sni.is_empty() { connect_host } else { sni };
    let verify = CertVerify::from_derp_node(&node.cert_name, node.insecure_for_tests)?;

    let stream = dial_stream(connect_host, port, use_tls.then_some(sni), verify).await?;
    let host_hdr = if node.host_name.is_empty() { connect_host } else { node.host_name.as_str() };
    http1_upgrade(stream, "GET", "/derp", host_hdr, "DERP", &[]).await
}

async fn handshake<S>(
    mut stream: S,
    preread: Vec<u8>,
    node_key: &PrivateKey,
    preferred: bool,
) -> Result<(S, BytesMut), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut rx_buf = BytesMut::from(preread.as_slice());

    let (ft, server_key_frame) = read_frame(&mut stream, &mut rx_buf).await?;
    if ft != FRAME_SERVER_KEY || server_key_frame.len() < 40 || &server_key_frame[0..8] != DERP_MAGIC {
        return Err(Error::Protocol("invalid DERP ServerKey greeting".into()));
    }
    let server_pub: [u8; 32] = server_key_frame[8..40].try_into().expect("32-byte slice");

    let mut nonce = [0u8; 24];
    rand::rng().fill_bytes(&mut nonce);
    let boxed = nacl_box_seal(node_key, &server_pub, &nonce, CLIENT_INFO_JSON)?;
    let mut client_info = Vec::with_capacity(32 + 24 + boxed.len());
    client_info.extend_from_slice(&node_key.public_bytes());
    client_info.extend_from_slice(&nonce);
    client_info.extend_from_slice(&boxed);
    write_frame(&mut stream, FRAME_CLIENT_INFO, &client_info).await?;

    let (ft, server_info_frame) = read_frame(&mut stream, &mut rx_buf).await?;
    if ft != FRAME_SERVER_INFO {
        return Err(Error::Protocol(format!("expected DERP ServerInfo (0x03), got 0x{ft:02x}")));
    }
    if server_info_frame.len() >= 24 + 16 {
        let srv_nonce: [u8; 24] = server_info_frame[0..24].try_into().expect("24-byte nonce");
        let _ = nacl_box_open(node_key, &server_pub, &srv_nonce, &server_info_frame[24..])?;
    }

    if preferred {
        write_frame(&mut stream, FRAME_NOTE_PREFERRED, &[0x01]).await?;
    }
    stream.flush().await?;
    Ok((stream, rx_buf))
}

async fn run_io<S>(
    stream: S,
    mut rx_buf: BytesMut,
    region_id: u16,
    mut rx: mpsc::Receiver<OutboundCmd>,
    pong_tx: mpsc::Sender<OutboundCmd>,
    events: mpsc::Sender<DerpEvent>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let writer = tokio::spawn(async move {
        let mut frame_buf = Vec::with_capacity(2048);
        while let Some(cmd) = rx.recv().await {
            frame_buf.clear();
            let res = match cmd {
                OutboundCmd::SendPacket { dst_key, data } => {
                    let len = 32 + data.len();
                    frame_buf.push(FRAME_SEND_PACKET);
                    frame_buf.extend_from_slice(&(len as u32).to_be_bytes());
                    frame_buf.extend_from_slice(&dst_key);
                    frame_buf.extend_from_slice(&data);
                    wr.write_all(&frame_buf).await
                }
                OutboundCmd::Pong(payload) => write_frame(&mut wr, FRAME_PONG, &payload).await,
                OutboundCmd::Preferred(is_pref) => {
                    write_frame(&mut wr, FRAME_NOTE_PREFERRED, &[u8::from(is_pref)]).await
                }
            };
            if res.is_err() || wr.flush().await.is_err() {
                break;
            }
        }
    });

    loop {
        let next = tokio::time::timeout(READ_IDLE_TIMEOUT, read_frame(&mut rd, &mut rx_buf)).await;
        let Ok(Ok((ft, payload))) = next else { break };
        match ft {
            FRAME_RECV_PACKET if payload.len() >= 32 => {
                let mut src_key = [0u8; 32];
                src_key.copy_from_slice(&payload[0..32]);
                let data = payload.freeze().slice(32..);
                if events.send(DerpEvent::Packet { region_id, src_key, data }).await.is_err() {
                    break;
                }
            }
            FRAME_PING if payload.len() == 8 => {
                let mut data = [0u8; 8];
                data.copy_from_slice(&payload);
                let _ = pong_tx.try_send(OutboundCmd::Pong(data));
            }
            _ => {}
        }
    }
    writer.abort();
    let _ = events.send(DerpEvent::Disconnected { region_id }).await;
}

#[cfg(test)]
pub(crate) async fn handshake_and_spawn<S>(
    stream: S,
    preread: Vec<u8>,
    region_id: u16,
    node_key: &PrivateKey,
    preferred: bool,
    events: mpsc::Sender<DerpEvent>,
) -> Result<DerpHandle, Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (stream, rx_buf) = handshake(stream, preread, node_key, preferred).await?;
    let (tx, rx) = mpsc::channel(256);
    let pong_tx = tx.clone();
    tokio::spawn(run_io(stream, rx_buf, region_id, rx, pong_tx, events));
    Ok(DerpHandle { tx })
}

async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R, buf: &mut BytesMut) -> Result<(u8, BytesMut), Error> {
    while buf.len() < 5 {
        if reader.read_buf(buf).await? == 0 {
            return Err(Error::Closed);
        }
    }
    let ft = buf[0];
    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if len > MAX_FRAME_SIZE {
        return Err(Error::Protocol(format!("DERP frame size {len} exceeds limit")));
    }
    buf.advance(5);
    while buf.len() < len {
        if reader.read_buf(buf).await? == 0 {
            return Err(Error::Closed);
        }
    }
    Ok((ft, buf.split_to(len)))
}

async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, ft: u8, payload: &[u8]) -> std::io::Result<()> {
    let mut hdr = [0u8; 5];
    hdr[0] = ft;
    hdr[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    writer.write_all(&hdr).await?;
    writer.write_all(payload).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn derp_v2_handshake_ping_and_relay_roundtrip() {
        let server_key = PrivateKey::generate();
        let client_key = PrivateKey::generate();
        let peer_key = PrivateKey::generate();
        let (a, mut b) = tokio::io::duplex(64 * 1024);

        let srv_key_clone = server_key.clone();
        let peer_pub = peer_key.public_bytes();
        let client_pub = client_key.public_bytes();

        let server_task = tokio::spawn(async move {
            let mut rx_buf = BytesMut::new();
            let mut greet = Vec::with_capacity(40);
            greet.extend_from_slice(DERP_MAGIC);
            greet.extend_from_slice(&srv_key_clone.public_bytes());
            write_frame(&mut b, FRAME_SERVER_KEY, &greet).await.unwrap();
            b.flush().await.unwrap();

            let (ft, ci) = read_frame(&mut b, &mut rx_buf).await.unwrap();
            assert_eq!(ft, FRAME_CLIENT_INFO);
            assert_eq!(&ci[0..32], &client_pub);
            let nonce: [u8; 24] = ci[32..56].try_into().unwrap();
            let plain = nacl_box_open(&srv_key_clone, &client_pub, &nonce, &ci[56..]).unwrap();
            assert_eq!(plain, CLIENT_INFO_JSON);

            let s_nonce = [7u8; 24];
            let s_box = nacl_box_seal(&srv_key_clone, &client_pub, &s_nonce, br#"{"version":2}"#).unwrap();
            let mut s_info = Vec::new();
            s_info.extend_from_slice(&s_nonce);
            s_info.extend_from_slice(&s_box);
            write_frame(&mut b, FRAME_SERVER_INFO, &s_info).await.unwrap();
            b.flush().await.unwrap();

            let (ft, pref) = read_frame(&mut b, &mut rx_buf).await.unwrap();
            assert_eq!(ft, FRAME_NOTE_PREFERRED);
            assert_eq!(&pref[..], &[0x01]);

            write_frame(&mut b, FRAME_PING, &[1, 2, 3, 4, 5, 6, 7, 8]).await.unwrap();
            b.flush().await.unwrap();
            let mut saw_pong = false;
            let mut saw_sent = false;
            for _ in 0..2 {
                let (ft, body) = read_frame(&mut b, &mut rx_buf).await.unwrap();
                match ft {
                    FRAME_PONG => {
                        assert_eq!(&body[..], &[1, 2, 3, 4, 5, 6, 7, 8]);
                        saw_pong = true;
                    }
                    FRAME_SEND_PACKET => {
                        assert_eq!(&body[0..32], &peer_pub);
                        assert_eq!(&body[32..], b"hello-derp");
                        saw_sent = true;
                    }
                    other => panic!("unexpected frame 0x{other:02x}"),
                }
            }
            assert!(saw_pong && saw_sent);

            let mut recv_pkt = Vec::new();
            recv_pkt.extend_from_slice(&peer_pub);
            recv_pkt.extend_from_slice(b"reply-derp");
            write_frame(&mut b, FRAME_RECV_PACKET, &recv_pkt).await.unwrap();
            b.flush().await.unwrap();
        });

        let (ev_tx, mut ev_rx) = mpsc::channel(16);
        let handle = handshake_and_spawn(a, Vec::new(), 900, &client_key, true, ev_tx).await.unwrap();
        handle.send_packet(peer_key.public_bytes(), Bytes::from_static(b"hello-derp")).await.unwrap();

        let ev = ev_rx.recv().await.unwrap();
        match ev {
            DerpEvent::Packet { region_id, src_key, data } => {
                assert_eq!(region_id, 900);
                assert_eq!(src_key, peer_key.public_bytes());
                assert_eq!(&data[..], b"reply-derp");
            }
            other => panic!("unexpected event: {other:?}"),
        }
        server_task.await.unwrap();
    }
}
