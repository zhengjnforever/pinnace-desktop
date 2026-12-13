//! Standard pure-Rust WireGuard peer session (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`, whitepaper §5.4).
//!
//! End-to-end post-quantum security is enforced by Pinnace's inner `pinnace/1` TLS 1.3 handshake (`X25519MLKEM768`),
//! so the outer WireGuard layer stays strictly standard (`Type 1` / `Type 2` / `Type 4`) and zero-overhead compatible
//! with both embedded `TailnetNode` peers and official `tailscaled` nodes.

use std::collections::VecDeque;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use rand::Rng;

use super::Error;
use super::keys::{AeadKey, PrivateKey, aead_open, aead_seal, hash_blake2s, hkdf1, hkdf2, hkdf3, mac_blake2s_128};

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";

pub const MSG_INITIATION: u8 = 1;
pub const MSG_RESPONSE: u8 = 2;
pub const MSG_DATA: u8 = 4;

pub const INITIATION_LEN: usize = 148;
pub const RESPONSE_LEN: usize = 92;
const DATA_HEADER_LEN: usize = 16;
const AEAD_TAG_LEN: usize = 16;

const HANDSHAKE_RETRY: Duration = Duration::from_secs(5);
const REKEY_AFTER: Duration = Duration::from_secs(120);
const MAX_QUEUED_PACKETS: usize = 64;

struct PendingInitiation {
    local_idx: u32,
    ephemeral: PrivateKey,
    ck: [u8; 32],
    h: [u8; 32],
    sent_at: Instant,
}

struct TransportKeys {
    local_idx: u32,
    peer_idx: u32,
    tx_cipher: AeadKey,
    rx_cipher: AeadKey,
    tx_counter: u64,
    rx_window: ReplayWindow,
    confirmed: bool,
    established_at: Instant,
}

#[derive(Default)]
struct ReplayWindow {
    top: u64,
    bitmap: u128,
}

impl ReplayWindow {
    fn is_valid(&self, counter: u64) -> bool {
        if counter > self.top {
            return true;
        }
        let diff = self.top - counter;
        diff < 128 && (self.bitmap & (1u128 << diff)) == 0
    }

    fn record(&mut self, counter: u64) {
        if counter > self.top {
            let shift = counter - self.top;
            self.bitmap = if shift >= 128 { 1 } else { (self.bitmap << shift) | 1 };
            self.top = counter;
        } else {
            let diff = self.top - counter;
            self.bitmap |= 1u128 << diff;
        }
    }
}

/// Stack-allocated outbound WireGuard datagram batch (`0..=2` packets: data + optional 120s rekey initiation).
#[derive(Default)]
pub struct WgOutbound {
    first: Option<Bytes>,
    second: Option<Bytes>,
}

impl WgOutbound {
    fn push(&mut self, pkt: Bytes) {
        if self.first.is_none() {
            self.first = Some(pkt);
        } else {
            self.second = Some(pkt);
        }
    }
}

impl IntoIterator for WgOutbound {
    type Item = Bytes;
    type IntoIter = std::iter::Flatten<std::array::IntoIter<Option<Bytes>, 2>>;

    fn into_iter(self) -> Self::IntoIter {
        [self.first, self.second].into_iter().flatten()
    }
}

pub enum WgInputOutcome {
    /// Decrypted inner IP packet (empty `Bytes` indicates a WireGuard keepalive).
    IpPacket { packet: Bytes, to_send: Vec<Bytes> },
    /// Handshake message processed; send `to_send` wire packets back to the peer.
    Control { to_send: Vec<Bytes> },
}

pub struct WgPeerSession {
    our_static: PrivateKey,
    peer_static: [u8; 32],
    our_mac1_key: [u8; 32],
    peer_mac1_key: [u8; 32],
    last_peer_tai64n: [u8; 12],
    last_local_tai64n: [u8; 12],
    pending: Option<PendingInitiation>,
    current: Option<TransportKeys>,
    previous: Option<TransportKeys>,
    queued_ip: VecDeque<Vec<u8>>,
}

impl WgPeerSession {
    pub fn new(our_static: PrivateKey, peer_static: [u8; 32]) -> Self {
        let our_mac1_key = hash_blake2s(&[LABEL_MAC1, &our_static.public_bytes()]);
        let peer_mac1_key = hash_blake2s(&[LABEL_MAC1, &peer_static]);
        Self {
            our_static,
            peer_static,
            our_mac1_key,
            peer_mac1_key,
            last_peer_tai64n: [0u8; 12],
            last_local_tai64n: [0u8; 12],
            pending: None,
            current: None,
            previous: None,
            queued_ip: VecDeque::new(),
        }
    }

    #[cfg(test)]
    fn has_confirmed_session(&self) -> bool {
        self.current.as_ref().is_some_and(|s| s.confirmed)
    }

    pub fn owns_local_index(&self, local_idx: u32) -> bool {
        self.pending.as_ref().is_some_and(|p| p.local_idx == local_idx)
            || self.current.as_ref().is_some_and(|c| c.local_idx == local_idx)
            || self.previous.as_ref().is_some_and(|p| p.local_idx == local_idx)
    }

    /// Single-allocation hot path: writes optional outer underlay framing (`prefix`, e.g. 8-byte Geneve header)
    /// directly ahead of the 16-byte WireGuard Type 4 header, pads to 16 bytes, and seals `ChaCha20-Poly1305` in place.
    pub fn encapsulate_with(
        &mut self,
        prefix: &[u8],
        ip_len: usize,
        write_ip: impl FnOnce(&mut Vec<u8>),
    ) -> Result<WgOutbound, Error> {
        let mut out = WgOutbound::default();
        let needs_rekey = self
            .current
            .as_ref()
            .is_some_and(|s| s.confirmed && s.established_at.elapsed() >= REKEY_AFTER);

        if let Some(sess) = self.current.as_mut().filter(|s| s.confirmed) {
            out.push(encrypt_data_with(sess, prefix, ip_len, write_ip)?);
            if needs_rekey && self.should_initiate() {
                out.push(self.build_initiation(prefix)?);
            }
            return Ok(out);
        }

        let mut ip_pkt = Vec::with_capacity(ip_len);
        write_ip(&mut ip_pkt);
        if self.queued_ip.len() >= MAX_QUEUED_PACKETS {
            self.queued_ip.pop_front();
        }
        self.queued_ip.push_back(ip_pkt);

        if self.should_initiate() {
            out.push(self.build_initiation(prefix)?);
        }
        Ok(out)
    }

    pub fn encapsulate(&mut self, ip_pkt: &[u8]) -> Result<WgOutbound, Error> {
        self.encapsulate_with(&[], ip_pkt.len(), |buf| buf.extend_from_slice(ip_pkt))
    }

    /// Processes an incoming WireGuard UDP/DERP packet (Type 1, Type 2, or Type 4).
    pub fn decapsulate(&mut self, pkt: &[u8]) -> Result<WgInputOutcome, Error> {
        if pkt.len() < 4 {
            return Err(Error::Protocol("short WireGuard packet".into()));
        }
        match pkt[0] {
            MSG_INITIATION => {
                let resp = self.handle_initiation(pkt)?;
                Ok(WgInputOutcome::Control { to_send: vec![resp] })
            }
            MSG_RESPONSE => {
                let to_send = self.handle_response(pkt)?;
                Ok(WgInputOutcome::Control { to_send })
            }
            MSG_DATA => self.handle_data(pkt),
            other => Err(Error::Protocol(format!("unsupported WireGuard packet type {other}"))),
        }
    }

    fn should_initiate(&self) -> bool {
        self.pending
            .as_ref()
            .is_none_or(|p| p.sent_at.elapsed() >= HANDSHAKE_RETRY)
    }

    fn install_transport(&mut self, local_idx: u32, peer_idx: u32, tx_key: [u8; 32], rx_key: [u8; 32], confirmed: bool) {
        if let Some(prev) = self.current.take() {
            self.previous = Some(prev);
        }
        self.current = Some(TransportKeys {
            local_idx,
            peer_idx,
            tx_cipher: AeadKey::new(&tx_key),
            rx_cipher: AeadKey::new(&rx_key),
            tx_counter: 0,
            rx_window: ReplayWindow::default(),
            confirmed,
            established_at: Instant::now(),
        });
    }

    fn next_tai64n(&mut self) -> [u8; 12] {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let secs = 0x4000_0000_0000_000au64.saturating_add(now.as_secs());
        let nanos = now.subsec_nanos() & 0xffff_ff00;
        let mut ts = [0u8; 12];
        ts[0..8].copy_from_slice(&secs.to_be_bytes());
        ts[8..12].copy_from_slice(&nanos.to_be_bytes());
        if ts <= self.last_local_tai64n {
            let prev_ns = u32::from_be_bytes(self.last_local_tai64n[8..12].try_into().expect("4B"));
            if prev_ns < 999_999_000 {
                ts = self.last_local_tai64n;
                ts[8..12].copy_from_slice(&(prev_ns + 256).to_be_bytes());
            } else {
                let prev_s = u64::from_be_bytes(self.last_local_tai64n[0..8].try_into().expect("8B"));
                ts[0..8].copy_from_slice(&(prev_s + 1).to_be_bytes());
                ts[8..12].copy_from_slice(&0u32.to_be_bytes());
            }
        }
        self.last_local_tai64n = ts;
        ts
    }

    fn build_initiation(&mut self, prefix: &[u8]) -> Result<Bytes, Error> {
        let (mut ck, mut h) = init_transcript(&self.peer_static);

        let e_i = PrivateKey::generate();
        let e_pub = e_i.public_bytes();
        h = hash_blake2s(&[&h, &e_pub]);
        ck = hkdf1(&ck, &e_pub);

        let dh_es = e_i.diffie_hellman(&self.peer_static)?;
        let (ck_next, k_es) = hkdf2(&ck, &dh_es);
        ck = ck_next;
        let enc_static = aead_seal(&k_es, [0u8; 12], &h, &self.our_static.public_bytes())?;
        h = hash_blake2s(&[&h, &enc_static]);

        let dh_ss = self.our_static.diffie_hellman(&self.peer_static)?;
        let (ck_next, k_ss) = hkdf2(&ck, &dh_ss);
        ck = ck_next;

        let ts = self.next_tai64n();
        let enc_ts = aead_seal(&k_ss, [0u8; 12], &h, &ts)?;
        h = hash_blake2s(&[&h, &enc_ts]);

        let local_idx = random_index();
        let mut msg = Vec::with_capacity(prefix.len() + INITIATION_LEN);
        msg.extend_from_slice(prefix);
        let wg_start = msg.len();
        msg.extend_from_slice(&[MSG_INITIATION, 0, 0, 0]);
        msg.extend_from_slice(&local_idx.to_le_bytes());
        msg.extend_from_slice(&e_pub);
        msg.extend_from_slice(&enc_static);
        msg.extend_from_slice(&enc_ts);
        let mac1 = mac_blake2s_128(&self.peer_mac1_key, &msg[wg_start..]);
        msg.extend_from_slice(&mac1);
        msg.extend_from_slice(&[0u8; 16]);

        self.pending = Some(PendingInitiation {
            local_idx,
            ephemeral: e_i,
            ck,
            h,
            sent_at: Instant::now(),
        });
        Ok(Bytes::from(msg))
    }

    fn handle_initiation(&mut self, pkt: &[u8]) -> Result<Bytes, Error> {
        verify_handshake_mac1(&self.our_mac1_key, pkt, INITIATION_LEN)?;

        let peer_idx = u32::from_le_bytes(pkt[4..8].try_into().expect("4B"));
        let e_i_pub: [u8; 32] = pkt[8..40].try_into().expect("32B");

        let (mut ck, mut h) = init_transcript(&self.our_static.public_bytes());
        h = hash_blake2s(&[&h, &e_i_pub]);
        ck = hkdf1(&ck, &e_i_pub);

        let dh_es = self.our_static.diffie_hellman(&e_i_pub)?;
        let (ck_next, k_es) = hkdf2(&ck, &dh_es);
        ck = ck_next;

        let enc_static = &pkt[40..88];
        let s_i_pub = aead_open(&k_es, [0u8; 12], &h, enc_static)?;
        if s_i_pub.as_slice() != self.peer_static {
            return Err(Error::Crypto("WireGuard initiation static key mismatch".into()));
        }
        h = hash_blake2s(&[&h, enc_static]);

        let dh_ss = self.our_static.diffie_hellman(&self.peer_static)?;
        let (ck_next, k_ss) = hkdf2(&ck, &dh_ss);
        ck = ck_next;

        let enc_ts = &pkt[88..116];
        let ts_vec = aead_open(&k_ss, [0u8; 12], &h, enc_ts)?;
        let ts: [u8; 12] = ts_vec.try_into().map_err(|_| Error::Protocol("bad TAI64N length".into()))?;
        if ts <= self.last_peer_tai64n {
            return Err(Error::Protocol("replayed WireGuard initiation timestamp".into()));
        }
        self.last_peer_tai64n = ts;
        h = hash_blake2s(&[&h, enc_ts]);

        let e_r = PrivateKey::generate();
        let e_r_pub = e_r.public_bytes();
        h = hash_blake2s(&[&h, &e_r_pub]);
        ck = hkdf1(&ck, &e_r_pub);
        ck = hkdf1(&ck, &e_r.diffie_hellman(&e_i_pub)?);
        ck = hkdf1(&ck, &e_r.diffie_hellman(&self.peer_static)?);

        let (ck_next, tau, k_psk) = hkdf3(&ck, &[0u8; 32]);
        ck = ck_next;
        h = hash_blake2s(&[&h, &tau]);

        let enc_empty = aead_seal(&k_psk, [0u8; 12], &h, &[])?;
        let (rx_key, tx_key) = hkdf2(&ck, &[]);
        let local_idx = random_index();

        let mut resp = Vec::with_capacity(RESPONSE_LEN);
        resp.extend_from_slice(&[MSG_RESPONSE, 0, 0, 0]);
        resp.extend_from_slice(&local_idx.to_le_bytes());
        resp.extend_from_slice(&peer_idx.to_le_bytes());
        resp.extend_from_slice(&e_r_pub);
        resp.extend_from_slice(&enc_empty);
        append_macs(&self.peer_mac1_key, &mut resp);

        self.install_transport(local_idx, peer_idx, tx_key, rx_key, false);
        Ok(Bytes::from(resp))
    }

    fn handle_response(&mut self, pkt: &[u8]) -> Result<Vec<Bytes>, Error> {
        verify_handshake_mac1(&self.our_mac1_key, pkt, RESPONSE_LEN)?;

        let peer_idx = u32::from_le_bytes(pkt[4..8].try_into().expect("4B"));
        let receiver_idx = u32::from_le_bytes(pkt[8..12].try_into().expect("4B"));
        let pending = self
            .pending
            .as_ref()
            .filter(|p| p.local_idx == receiver_idx)
            .ok_or_else(|| Error::Protocol("WireGuard response receiver index unknown".into()))?;

        let e_r_pub: [u8; 32] = pkt[12..44].try_into().expect("32B");
        let mut h = hash_blake2s(&[&pending.h, &e_r_pub]);
        let mut ck = hkdf1(&pending.ck, &e_r_pub);
        ck = hkdf1(&ck, &pending.ephemeral.diffie_hellman(&e_r_pub)?);
        ck = hkdf1(&ck, &self.our_static.diffie_hellman(&e_r_pub)?);

        let (ck_next, tau, k_psk) = hkdf3(&ck, &[0u8; 32]);
        ck = ck_next;
        h = hash_blake2s(&[&h, &tau]);

        let _ = aead_open(&k_psk, [0u8; 12], &h, &pkt[44..60])?;
        let (tx_key, rx_key) = hkdf2(&ck, &[]);
        let local_idx = pending.local_idx;
        self.pending = None;

        self.install_transport(local_idx, peer_idx, tx_key, rx_key, true);

        let mut to_send = Vec::with_capacity(self.queued_ip.len().max(1));
        let sess = self.current.as_mut().expect("just set");
        if self.queued_ip.is_empty() {
            to_send.push(encrypt_data(sess, &[])?);
        } else {
            while let Some(ip_pkt) = self.queued_ip.pop_front() {
                to_send.push(encrypt_data(sess, &ip_pkt)?);
            }
        }
        Ok(to_send)
    }

    fn handle_data(&mut self, pkt: &[u8]) -> Result<WgInputOutcome, Error> {
        if pkt.len() < DATA_HEADER_LEN + AEAD_TAG_LEN || pkt[1..4] != [0, 0, 0] {
            return Err(Error::Protocol("malformed WireGuard data packet".into()));
        }
        let receiver_idx = u32::from_le_bytes(pkt[4..8].try_into().expect("4B"));
        let counter = u64::from_le_bytes(pkt[8..16].try_into().expect("8B"));

        let (plain, became_confirmed) = if let Some(cur) = self.current.as_mut().filter(|s| s.local_idx == receiver_idx)
        {
            let pt = decrypt_data(cur, counter, &pkt[DATA_HEADER_LEN..])?;
            let was_unconfirmed = !std::mem::replace(&mut cur.confirmed, true);
            (pt, was_unconfirmed)
        } else if let Some(prev) = self.previous.as_mut().filter(|s| s.local_idx == receiver_idx && s.confirmed) {
            (decrypt_data(prev, counter, &pkt[DATA_HEADER_LEN..])?, false)
        } else {
            return Err(Error::Protocol("unknown WireGuard receiver index".into()));
        };

        let mut to_send = Vec::new();
        if became_confirmed
            && let Some(cur) = self.current.as_mut()
        {
            while let Some(ip_pkt) = self.queued_ip.pop_front() {
                to_send.push(encrypt_data(cur, &ip_pkt)?);
            }
        }

        Ok(WgInputOutcome::IpPacket { packet: Bytes::from(plain), to_send })
    }
}

fn init_transcript(responder_static: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let ck = hash_blake2s(&[CONSTRUCTION]);
    let h0 = hash_blake2s(&[&ck, IDENTIFIER]);
    let h = hash_blake2s(&[&h0, responder_static]);
    (ck, h)
}

fn append_macs(mac1_key: &[u8; 32], msg: &mut Vec<u8>) {
    let mac1 = mac_blake2s_128(mac1_key, msg);
    msg.extend_from_slice(&mac1);
    msg.extend_from_slice(&[0u8; 16]);
}

fn verify_handshake_mac1(our_mac1_key: &[u8; 32], pkt: &[u8], expected_len: usize) -> Result<(), Error> {
    if pkt.len() != expected_len || pkt[1..4] != [0, 0, 0] {
        return Err(Error::Protocol("malformed WireGuard handshake packet".into()));
    }
    let mac1_off = expected_len - 32;
    if pkt[mac1_off..mac1_off + 16] != mac_blake2s_128(our_mac1_key, &pkt[0..mac1_off]) {
        return Err(Error::Crypto("WireGuard MAC1 mismatch".into()));
    }
    Ok(())
}

fn data_nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    nonce
}

fn decrypt_data(sess: &mut TransportKeys, counter: u64, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
    if !sess.rx_window.is_valid(counter) {
        return Err(Error::Protocol("replayed WireGuard data packet".into()));
    }
    let pt = sess.rx_cipher.open(data_nonce(counter), &[], ciphertext)?;
    sess.rx_window.record(counter);
    Ok(pt)
}

fn encrypt_data(sess: &mut TransportKeys, ip_pkt: &[u8]) -> Result<Bytes, Error> {
    encrypt_data_with(sess, &[], ip_pkt.len(), |buf| buf.extend_from_slice(ip_pkt))
}

fn encrypt_data_with(
    sess: &mut TransportKeys,
    prefix: &[u8],
    ip_len: usize,
    write_ip: impl FnOnce(&mut Vec<u8>),
) -> Result<Bytes, Error> {
    let counter = sess.tx_counter;
    sess.tx_counter = sess
        .tx_counter
        .checked_add(1)
        .ok_or_else(|| Error::Crypto("WireGuard tx counter exhausted".into()))?;

    let padded_len = if ip_len == 0 { 0 } else { (ip_len + 15) & !15 };
    let mut out = Vec::with_capacity(prefix.len() + DATA_HEADER_LEN + padded_len + AEAD_TAG_LEN);
    out.extend_from_slice(prefix);
    let wg_base = out.len();
    out.extend_from_slice(&[MSG_DATA, 0, 0, 0]);
    out.extend_from_slice(&sess.peer_idx.to_le_bytes());
    out.extend_from_slice(&counter.to_le_bytes());
    write_ip(&mut out);
    debug_assert_eq!(out.len(), wg_base + DATA_HEADER_LEN + ip_len);
    out.resize(wg_base + DATA_HEADER_LEN + padded_len, 0);
    sess.tx_cipher.seal_in_place(data_nonce(counter), &[], &mut out, wg_base + DATA_HEADER_LEN)?;
    Ok(Bytes::from(out))
}

fn random_index() -> u32 {
    loop {
        let idx: u32 = rand::rng().random();
        if idx != 0 {
            return idx;
        }
    }
}

/// Inspects a raw WireGuard packet and returns its target `receiver_index` (for Type 2 & Type 4) if present.
pub fn receiver_index_of_packet(pkt: &[u8]) -> Option<u32> {
    match *pkt.first()? {
        MSG_RESPONSE if pkt.len() == RESPONSE_LEN => Some(u32::from_le_bytes(pkt[8..12].try_into().ok()?)),
        MSG_DATA if pkt.len() >= DATA_HEADER_LEN + AEAD_TAG_LEN => Some(u32::from_le_bytes(pkt[4..8].try_into().ok()?)),
        _ => None,
    }
}

/// Verifies MAC1 on a Type 1 (`148B`) Handshake Initiation addressed to `our_static`
/// and decrypts the initiator's 32-byte static WireGuard public key (`node_key`) in a single X25519 operation.
pub fn initiation_sender_key(our_static: &PrivateKey, pkt: &[u8]) -> Option<[u8; 32]> {
    if *pkt.first()? != MSG_INITIATION {
        return None;
    }
    let our_pub = our_static.public_bytes();
    let our_mac1_key = hash_blake2s(&[LABEL_MAC1, &our_pub]);
    verify_handshake_mac1(&our_mac1_key, pkt, INITIATION_LEN).ok()?;

    let e_i_pub: [u8; 32] = pkt[8..40].try_into().ok()?;
    let (mut ck, mut h) = init_transcript(&our_pub);
    h = hash_blake2s(&[&h, &e_i_pub]);
    ck = hkdf1(&ck, &e_i_pub);
    let dh_es = our_static.diffie_hellman(&e_i_pub).ok()?;
    let (_, k_es) = hkdf2(&ck, &dh_es);
    let plain = aead_open(&k_es, [0u8; 12], &h, &pkt[40..88]).ok()?;
    plain.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wireguard_initiator_responder_roundtrip() {
        let k_a = PrivateKey::generate();
        let k_b = PrivateKey::generate();
        let mut peer_a = WgPeerSession::new(k_a.clone(), k_b.public_bytes());
        let mut peer_b = WgPeerSession::new(k_b.clone(), k_a.public_bytes());

        let init_pkts: Vec<Bytes> = peer_a.encapsulate(b"ip-packet-1").unwrap().into_iter().collect();
        assert_eq!(init_pkts.len(), 1);
        assert_eq!(init_pkts[0].len(), INITIATION_LEN);
        assert_eq!(initiation_sender_key(&k_b, &init_pkts[0]), Some(k_a.public_bytes()));

        let resp_pkt = match peer_b.decapsulate(&init_pkts[0]).unwrap() {
            WgInputOutcome::Control { mut to_send } => to_send.pop().unwrap(),
            _ => panic!("expected control"),
        };
        assert_eq!(resp_pkt.len(), RESPONSE_LEN);

        let flushed = match peer_a.decapsulate(&resp_pkt).unwrap() {
            WgInputOutcome::Control { to_send } => to_send,
            _ => panic!("expected flushed packets"),
        };
        assert_eq!(flushed.len(), 1);
        assert!(peer_a.has_confirmed_session());

        match peer_b.decapsulate(&flushed[0]).unwrap() {
            WgInputOutcome::IpPacket { packet, .. } => {
                assert_eq!(&packet[..11], b"ip-packet-1");
            }
            _ => panic!("expected IP packet"),
        }
        assert!(peer_b.has_confirmed_session());
        assert!(peer_b.decapsulate(&flushed[0]).is_err());

        for expected in [b"ip-packet-2".as_slice(), b"ip-packet-3".as_slice()] {
            let reply_pkts: Vec<Bytes> = peer_b.encapsulate(expected).unwrap().into_iter().collect();
            assert_eq!(reply_pkts.len(), 1);
            match peer_a.decapsulate(&reply_pkts[0]).unwrap() {
                WgInputOutcome::IpPacket { packet, .. } => {
                    assert_eq!(&packet[..expected.len()], expected);
                }
                _ => panic!("expected IP packet"),
            }
        }
    }
}
