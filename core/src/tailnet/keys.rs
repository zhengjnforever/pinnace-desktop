//! Cryptographic keys, primitives (BLAKE2s, HMAC-BLAKE2s, HKDF, ChaCha20-Poly1305, NaCl box) and persistent node state.

use std::collections::HashMap;
use std::fmt::{self, Formatter};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use blake2::digest::consts::U16;
use blake2::digest::{FixedOutput, KeyInit, Update};
use blake2::{Blake2s256, Blake2sMac, Digest};
use poly1305::Poly1305;
use rand::RngCore;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use super::Error;
use super::control::NetMapSnapshot;

/// A 32-byte X25519 private key used for Machine, Node, or Disco identities.
#[derive(Clone)]
pub struct PrivateKey {
    secret: StaticSecret,
    public: [u8; 32],
}

impl PrivateKey {
    pub fn generate() -> Self {
        let mut raw = [0u8; 32];
        rand::rng().fill_bytes(&mut raw);
        let secret = StaticSecret::from(raw);
        raw.zeroize();
        let public = PublicKey::from(&secret).to_bytes();
        Self { secret, public }
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from(&secret).to_bytes();
        Self { secret, public }
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.secret.to_bytes()
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.public
    }

    /// Computes X25519(self, peer_pub), rejecting non-contributory low-order points.
    pub fn diffie_hellman(&self, peer_pub: &[u8; 32]) -> Result<[u8; 32], Error> {
        let shared = self.secret.diffie_hellman(&PublicKey::from(*peer_pub));
        if !shared.was_contributory() {
            return Err(Error::Crypto("non-contributory X25519 shared secret".into()));
        }
        Ok(shared.to_bytes())
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "PrivateKey(pub={}..)", hex::encode(&self.public[..4]))
    }
}

pub fn format_prefixed_key(prefix: &str, bytes: &[u8; 32]) -> String {
    if bytes == &[0u8; 32] {
        return String::new();
    }
    format!("{prefix}:{}", hex::encode(bytes))
}

pub fn parse_prefixed_key(s: &str, expected_prefix: &str) -> Result<[u8; 32], Error> {
    if s.is_empty() {
        return Ok([0u8; 32]);
    }
    let hex_part = s
        .strip_prefix(expected_prefix)
        .and_then(|rest| rest.strip_prefix(':'))
        .ok_or_else(|| Error::Protocol(format!("expected {expected_prefix}: prefix")))?;
    let decoded = hex::decode(hex_part).map_err(|e| Error::Protocol(format!("invalid key hex: {e}")))?;
    decoded
        .try_into()
        .map_err(|_| Error::Protocol(format!("expected 32-byte key for {expected_prefix}")))
}

fn generate_nl_pub() -> [u8; 32] {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("Ed25519 keygen");
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("Ed25519 PKCS#8");
    pair.public_key().as_ref().try_into().expect("32B Ed25519 pubkey")
}

pub fn hash_blake2s(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Blake2s256::new();
    for part in parts {
        Digest::update(&mut hasher, part);
    }
    hasher.finalize().into()
}

/// Keyed BLAKE2s-128 MAC used for WireGuard `mac1` / `mac2`.
pub fn mac_blake2s_128(key: &[u8; 32], data: &[u8]) -> [u8; 16] {
    let mut mac = <Blake2sMac<U16> as KeyInit>::new_from_slice(key).expect("32-byte BLAKE2s MAC key");
    Update::update(&mut mac, data);
    mac.finalize_fixed().into()
}

/// RFC 2104 HMAC-BLAKE2s-256 (block size 64 bytes, output 32 bytes).
pub fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut k_block = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        k_block[..32].copy_from_slice(&hash_blake2s(&[key]));
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK_LEN];
    let mut opad = [0x5cu8; BLOCK_LEN];
    for i in 0..BLOCK_LEN {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let inner = hash_blake2s(&[&ipad, data]);
    let out = hash_blake2s(&[&opad, &inner]);
    k_block.zeroize();
    out
}

fn hkdf_next(prk: &[u8; 32], prev: &[u8; 32], idx: u8) -> [u8; 32] {
    let mut buf = [0u8; 33];
    buf[..32].copy_from_slice(prev);
    buf[32] = idx;
    hmac_blake2s(prk, &buf)
}

pub fn hkdf1(chaining_key: &[u8; 32], ikm: &[u8]) -> [u8; 32] {
    let mut prk = hmac_blake2s(chaining_key, ikm);
    let t1 = hmac_blake2s(&prk, &[0x01]);
    prk.zeroize();
    t1
}

pub fn hkdf2(chaining_key: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut prk = hmac_blake2s(chaining_key, ikm);
    let t1 = hmac_blake2s(&prk, &[0x01]);
    let t2 = hkdf_next(&prk, &t1, 0x02);
    prk.zeroize();
    (t1, t2)
}

pub fn hkdf3(chaining_key: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut prk = hmac_blake2s(chaining_key, ikm);
    let t1 = hmac_blake2s(&prk, &[0x01]);
    let t2 = hkdf_next(&prk, &t1, 0x02);
    let t3 = hkdf_next(&prk, &t2, 0x03);
    prk.zeroize();
    (t1, t2, t3)
}

/// Pre-initialized `ChaCha20-Poly1305` transport cipher avoiding per-packet key schedule setup and extra allocations.
pub struct AeadKey(LessSafeKey);

impl AeadKey {
    pub fn new(key: &[u8; 32]) -> Self {
        Self(LessSafeKey::new(
            UnboundKey::new(&CHACHA20_POLY1305, key).expect("32-byte ChaCha20-Poly1305 key"),
        ))
    }

    /// Encrypts `buf[plain_offset..]` in place and appends the 16-byte Poly1305 authentication tag to `buf`.
    pub fn seal_in_place(
        &self,
        nonce: [u8; 12],
        aad: &[u8],
        buf: &mut Vec<u8>,
        plain_offset: usize,
    ) -> Result<(), Error> {
        let tag = self
            .0
            .seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), &mut buf[plain_offset..])
            .map_err(|_| Error::Crypto("AEAD seal failed".into()))?;
        buf.extend_from_slice(tag.as_ref());
        Ok(())
    }

    pub fn open(&self, nonce: [u8; 12], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        if ciphertext.len() < 16 {
            return Err(Error::Crypto("ciphertext shorter than Poly1305 tag".into()));
        }
        let mut buf = ciphertext.to_vec();
        let plain_len = self
            .0
            .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(aad), &mut buf)
            .map_err(|_| Error::Crypto("AEAD authentication failed".into()))?
            .len();
        buf.truncate(plain_len);
        Ok(buf)
    }
}

pub fn aead_seal(key: &[u8; 32], nonce: [u8; 12], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, Error> {
    let mut buf = Vec::with_capacity(plain.len() + 16);
    buf.extend_from_slice(plain);
    AeadKey::new(key).seal_in_place(nonce, aad, &mut buf, 0)?;
    Ok(buf)
}

pub fn aead_open(key: &[u8; 32], nonce: [u8; 12], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
    AeadKey::new(key).open(nonce, aad, ciphertext)
}

struct NaclBoxKey {
    subkey: [u8; 32],
    short_nonce: [u8; 8],
    block0: [u8; 64],
}

fn nacl_box_setup(our_priv: &PrivateKey, peer_pub: &[u8; 32], nonce: &[u8; 24]) -> Result<NaclBoxKey, Error> {
    let shared = our_priv.diffie_hellman(peer_pub)?;
    let beforenm = hsalsa20(&shared, &[0u8; 16]);
    let subkey = hsalsa20(&beforenm, nonce[0..16].try_into().expect("16B"));
    let short_nonce: [u8; 8] = nonce[16..24].try_into().expect("8B");
    let block0 = salsa20_block(&subkey, &short_nonce, 0);
    Ok(NaclBoxKey { subkey, short_nonce, block0 })
}

/// NaCl `crypto_box_curve25519xsalsa20poly1305` seal (`16B Poly1305 tag || ciphertext`), wire-compatible with
/// Go's `golang.org/x/crypto/nacl/box.Seal` used by Tailscale DERP and Disco.
pub fn nacl_box_seal(
    our_priv: &PrivateKey,
    peer_pub: &[u8; 32],
    nonce: &[u8; 24],
    plain: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut k = nacl_box_setup(our_priv, peer_pub, nonce)?;
    let mut ct = vec![0u8; plain.len()];
    salsa20_xor(&k.subkey, &k.short_nonce, &k.block0[32..64], plain, &mut ct);
    let tag = Poly1305::new(k.block0[0..32].into()).compute_unpadded(&ct);
    k.block0.zeroize();

    let mut out = Vec::with_capacity(16 + ct.len());
    out.extend_from_slice(tag.as_slice());
    out.extend_from_slice(&ct);
    Ok(out)
}

/// NaCl `crypto_box_curve25519xsalsa20poly1305` open (`16B Poly1305 tag || ciphertext`).
pub fn nacl_box_open(
    our_priv: &PrivateKey,
    peer_pub: &[u8; 32],
    nonce: &[u8; 24],
    boxed: &[u8],
) -> Result<Vec<u8>, Error> {
    if boxed.len() < 16 {
        return Err(Error::Crypto("NaCl box shorter than 16-byte tag".into()));
    }
    let mut k = nacl_box_setup(our_priv, peer_pub, nonce)?;
    let (got_tag, ct) = boxed.split_at(16);
    let expected_tag = Poly1305::new(k.block0[0..32].into()).compute_unpadded(ct);
    if !bool::from(got_tag.ct_eq(expected_tag.as_slice())) {
        k.block0.zeroize();
        return Err(Error::Crypto("NaCl box Poly1305 authentication failed".into()));
    }
    let mut plain = vec![0u8; ct.len()];
    salsa20_xor(&k.subkey, &k.short_nonce, &k.block0[32..64], ct, &mut plain);
    k.block0.zeroize();
    Ok(plain)
}

const SALSA_SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

fn salsa20_rounds(x: &mut [u32; 16]) {
    for _ in 0..10 {
        x[4] ^= x[0].wrapping_add(x[12]).rotate_left(7);
        x[8] ^= x[4].wrapping_add(x[0]).rotate_left(9);
        x[12] ^= x[8].wrapping_add(x[4]).rotate_left(13);
        x[0] ^= x[12].wrapping_add(x[8]).rotate_left(18);

        x[9] ^= x[5].wrapping_add(x[1]).rotate_left(7);
        x[13] ^= x[9].wrapping_add(x[5]).rotate_left(9);
        x[1] ^= x[13].wrapping_add(x[9]).rotate_left(13);
        x[5] ^= x[1].wrapping_add(x[13]).rotate_left(18);

        x[14] ^= x[10].wrapping_add(x[6]).rotate_left(7);
        x[2] ^= x[14].wrapping_add(x[10]).rotate_left(9);
        x[6] ^= x[2].wrapping_add(x[14]).rotate_left(13);
        x[10] ^= x[6].wrapping_add(x[2]).rotate_left(18);

        x[3] ^= x[15].wrapping_add(x[11]).rotate_left(7);
        x[7] ^= x[3].wrapping_add(x[15]).rotate_left(9);
        x[11] ^= x[7].wrapping_add(x[3]).rotate_left(13);
        x[15] ^= x[11].wrapping_add(x[7]).rotate_left(18);

        x[1] ^= x[0].wrapping_add(x[3]).rotate_left(7);
        x[2] ^= x[1].wrapping_add(x[0]).rotate_left(9);
        x[3] ^= x[2].wrapping_add(x[1]).rotate_left(13);
        x[0] ^= x[3].wrapping_add(x[2]).rotate_left(18);

        x[6] ^= x[5].wrapping_add(x[4]).rotate_left(7);
        x[7] ^= x[6].wrapping_add(x[5]).rotate_left(9);
        x[4] ^= x[7].wrapping_add(x[6]).rotate_left(13);
        x[5] ^= x[4].wrapping_add(x[7]).rotate_left(18);

        x[11] ^= x[10].wrapping_add(x[9]).rotate_left(7);
        x[8] ^= x[11].wrapping_add(x[10]).rotate_left(9);
        x[9] ^= x[8].wrapping_add(x[11]).rotate_left(13);
        x[10] ^= x[9].wrapping_add(x[8]).rotate_left(18);

        x[12] ^= x[15].wrapping_add(x[14]).rotate_left(7);
        x[13] ^= x[12].wrapping_add(x[15]).rotate_left(9);
        x[14] ^= x[13].wrapping_add(x[12]).rotate_left(13);
        x[15] ^= x[14].wrapping_add(x[13]).rotate_left(18);
    }
}

fn hsalsa20(key: &[u8; 32], input: &[u8; 16]) -> [u8; 32] {
    let u32_le = |s: &[u8]| u32::from_le_bytes(s.try_into().expect("4B"));
    let mut x = [
        SALSA_SIGMA[0],
        u32_le(&key[0..4]),
        u32_le(&key[4..8]),
        u32_le(&key[8..12]),
        u32_le(&key[12..16]),
        SALSA_SIGMA[1],
        u32_le(&input[0..4]),
        u32_le(&input[4..8]),
        u32_le(&input[8..12]),
        u32_le(&input[12..16]),
        SALSA_SIGMA[2],
        u32_le(&key[16..20]),
        u32_le(&key[20..24]),
        u32_le(&key[24..28]),
        u32_le(&key[28..32]),
        SALSA_SIGMA[3],
    ];
    salsa20_rounds(&mut x);
    let mut out = [0u8; 32];
    for (idx, word) in [x[0], x[5], x[10], x[15], x[6], x[7], x[8], x[9]].into_iter().enumerate() {
        out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    x.zeroize();
    out
}

fn salsa20_block(key: &[u8; 32], nonce: &[u8; 8], counter: u64) -> [u8; 64] {
    let u32_le = |s: &[u8]| u32::from_le_bytes(s.try_into().expect("4B"));
    let init = [
        SALSA_SIGMA[0],
        u32_le(&key[0..4]),
        u32_le(&key[4..8]),
        u32_le(&key[8..12]),
        u32_le(&key[12..16]),
        SALSA_SIGMA[1],
        u32_le(&nonce[0..4]),
        u32_le(&nonce[4..8]),
        counter as u32,
        (counter >> 32) as u32,
        SALSA_SIGMA[2],
        u32_le(&key[16..20]),
        u32_le(&key[20..24]),
        u32_le(&key[24..28]),
        u32_le(&key[28..32]),
        SALSA_SIGMA[3],
    ];
    let mut x = init;
    salsa20_rounds(&mut x);
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..i * 4 + 4].copy_from_slice(&x[i].wrapping_add(init[i]).to_le_bytes());
    }
    out
}

fn salsa20_xor(key: &[u8; 32], nonce: &[u8; 8], first_half: &[u8], src: &[u8], dst: &mut [u8]) {
    let head = src.len().min(32);
    for i in 0..head {
        dst[i] = src[i] ^ first_half[i];
    }
    let mut offset = head;
    let mut counter = 1u64;
    while offset < src.len() {
        let block = salsa20_block(key, nonce, counter);
        let chunk = (src.len() - offset).min(64);
        for i in 0..chunk {
            dst[offset + i] = src[offset + i] ^ block[i];
        }
        offset += chunk;
        counter += 1;
    }
}

pub const DEFAULT_CONTROL_URL: &str = "https://controlplane.tailscale.com";

pub fn generate_machine_key() -> String {
    hex::encode(PrivateKey::generate().to_bytes())
}

/// Persistent session state saved by the host/client app in Keychain while signed in.
#[derive(Clone, Serialize, Deserialize)]
pub struct TailnetState {
    pub control_url: String,
    pub hostname: String,
    pub machine_key_hex: String,
    pub node_key_hex: String,
    pub nl_pub_hex: String,
    pub backend_log_id: String,
    pub login_name: String,
    pub tailnet_name: String,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    /// Remembers which Tailnet VIP belongs to each Pinnace `host_key` so subsequent connects dial directly.
    pub host_peers: HashMap<String, IpAddr>,
}

impl TailnetState {
    /// Creates fresh per-session `NodeKey` and `NLKey` bound to the persistent per-device `MachineKey` in
    /// `machine_key_hex`, or to a new one when that is empty or not a key.
    pub fn new(control_url: Option<&str>, hostname: &str, machine_key_hex: &str) -> Self {
        let control_url = control_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_CONTROL_URL)
            .trim_end_matches('/')
            .to_owned();
        let machine = decode_hex_32(machine_key_hex.trim(), "machine_key")
            .map_or_else(|_| PrivateKey::generate(), PrivateKey::from_bytes);
        let node = PrivateKey::generate();
        let log_id = hash_blake2s(&[b"pinnace-tailnet-log-id", &machine.public_bytes()]);

        Self {
            control_url,
            hostname: pinnace_hostname(hostname),
            machine_key_hex: hex::encode(machine.to_bytes()),
            node_key_hex: hex::encode(node.to_bytes()),
            nl_pub_hex: hex::encode(generate_nl_pub()),
            backend_log_id: hex::encode(log_id),
            login_name: String::new(),
            tailnet_name: String::new(),
            ipv4: None,
            ipv6: None,
            host_peers: HashMap::new(),
        }
    }

    pub fn from_json(json: &str) -> Result<Self, Error> {
        serde_json::from_str(json).map_err(|e| Error::State(format!("invalid tailnet state JSON: {e}")))
    }

    pub fn to_json(&self) -> Result<String, Error> {
        serde_json::to_string(self).map_err(|e| Error::State(e.to_string()))
    }

    pub fn machine_key(&self) -> Result<PrivateKey, Error> {
        decode_hex_32(&self.machine_key_hex, "machine_key").map(PrivateKey::from_bytes)
    }

    pub fn node_key(&self) -> Result<PrivateKey, Error> {
        decode_hex_32(&self.node_key_hex, "node_key").map(PrivateKey::from_bytes)
    }

    pub fn nl_public(&self) -> Result<[u8; 32], Error> {
        decode_hex_32(&self.nl_pub_hex, "nl_pub")
    }

    /// Keeps `login_name` when the control server gave one.
    pub fn set_login_name(&mut self, login_name: String) {
        if !login_name.is_empty() {
            self.login_name = login_name;
        }
    }

    /// Takes the addresses, login and tailnet a map response gave for this node, keeping what it left out. True when
    /// anything changed.
    pub fn absorb(&mut self, snap: &NetMapSnapshot) -> bool {
        let before = (self.ipv4, self.ipv6, self.login_name.clone(), self.tailnet_name.clone());
        self.ipv4 = snap.ipv4.or(self.ipv4);
        self.ipv6 = snap.ipv6.or(self.ipv6);
        self.set_login_name(snap.login_name.clone());
        if !snap.domain.is_empty() {
            self.tailnet_name = snap.domain.clone();
        }
        before != (self.ipv4, self.ipv6, self.login_name.clone(), self.tailnet_name.clone())
    }

    pub fn account_display(&self) -> String {
        if !self.login_name.is_empty() {
            self.login_name.clone()
        } else {
            self.tailnet_name.clone()
        }
    }
}

fn decode_hex_32(hex_str: &str, name: &str) -> Result<[u8; 32], Error> {
    hex::decode(hex_str)
        .map_err(|e| Error::State(format!("{name}: {e}")))?
        .try_into()
        .map_err(|_| Error::State(format!("{name}: expected 32 bytes")))
}

const fn default_device_stem() -> &'static str {
    if cfg!(target_os = "ios") {
        "ios"
    } else if cfg!(target_os = "macos") {
        "mac"
    } else {
        "device"
    }
}

/// Normalizes any device/computer name into `<stem>-pinnace` (RFC 1035 DNS label `<= 63` chars).
pub fn pinnace_hostname(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    let body = lower
        .strip_suffix(".local")
        .or_else(|| lower.strip_suffix(".lan"))
        .unwrap_or(&lower);

    let mut slug = String::with_capacity(body.len());
    for ch in body.chars() {
        if matches!(ch, '\'' | '\u{2018}' | '\u{2019}') {
            continue;
        }
        if ch.is_ascii_alphanumeric() {
            slug.push(ch);
        } else if !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
    }
    let trimmed = slug.trim_matches('-');
    let stem = trimmed.strip_suffix("-pinnace").unwrap_or(trimmed).trim_matches('-');
    let stem = if matches!(stem, "" | "pinnace" | "localhost") {
        default_device_stem()
    } else {
        stem
    };
    let capped = &stem[..stem.len().min(55)];
    format!("{}-pinnace", capped.trim_end_matches('-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixed_keys_roundtrip() {
        let k = PrivateKey::generate();
        let encoded = format_prefixed_key("nodekey", &k.public_bytes());
        assert!(encoded.starts_with("nodekey:"));
        let parsed = parse_prefixed_key(&encoded, "nodekey").unwrap();
        assert_eq!(parsed, k.public_bytes());
        assert_eq!(format_prefixed_key("nodekey", &[0u8; 32]), "");
        assert_eq!(parse_prefixed_key("", "nodekey").unwrap(), [0u8; 32]);
    }

    #[test]
    fn state_json_roundtrip_and_relogin_reuses_machine_identity() {
        let mk = generate_machine_key();
        let first = TailnetState::new(None, "Outtime's MacBook Pro.local", &mk);
        assert_eq!(first.hostname, "outtimes-macbook-pro-pinnace");
        assert_eq!(pinnace_hostname("outtimes-macbook-pro-pinnace"), "outtimes-macbook-pro-pinnace");
        let first_node_pub = first.node_key().unwrap().public_bytes();

        let relogin = TailnetState::new(None, "Outtime's MacBook Pro", &mk);
        assert_eq!(relogin.machine_key_hex, mk);
        assert_eq!(relogin.backend_log_id, first.backend_log_id);
        assert_ne!(relogin.node_key().unwrap().public_bytes(), first_node_pub);

        let restored = TailnetState::from_json(&relogin.to_json().unwrap()).unwrap();
        assert_eq!(restored.machine_key_hex, mk);
        assert_eq!(restored.nl_public().unwrap().len(), 32);
    }

    #[test]
    fn nacl_crypto_box_matches_official_djb_vector() {
        let alice_sk: [u8; 32] =
            hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .unwrap()
                .try_into()
                .unwrap();
        let bob_sk: [u8; 32] =
            hex::decode("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
                .unwrap()
                .try_into()
                .unwrap();
        let alice = PrivateKey::from_bytes(alice_sk);
        let bob = PrivateKey::from_bytes(bob_sk);
        assert_eq!(
            hex::encode(bob.public_bytes()),
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        );
        let nonce: [u8; 24] = hex::decode("69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37")
            .unwrap()
            .try_into()
            .unwrap();
        let msg = hex::decode(
            "be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b66849b64244ffc\
             e5ecbaaf33bd751a1ac728d45e6c61296cdc3c01233561f41db66cce314adb31\
             0e3be8250c46f06dceea3a7fa1348057e2f6556ad6b1318a024a838f21af1fde\
             048977eb48f59ffd4924ca1c60902e52f0a089bc76897040e082f93776384864\
             5e0705",
        )
        .unwrap();
        let expected = hex::decode(
            "f3ffc7703f9400e52a7dfb4b3d3305d98e993b9f48681273c29650ba32fc76ce\
             48332ea7164d96a4476fb8c531a1186ac0dfc17c98dce87b4da7f011ec48c972\
             71d2c20f9b928fe2270d6fb863d51738b48eeee314a7cc8ab932164548e526ae\
             90224368517acfeabd6bb3732bc0e9da99832b61ca01b6de56244a9e88d5f9b3\
             7973f622a43d14a6599b1f654cb45a74e355a5",
        )
        .unwrap();

        let sealed = nacl_box_seal(&alice, &bob.public_bytes(), &nonce, &msg).unwrap();
        assert_eq!(sealed, expected);
        let opened = nacl_box_open(&bob, &alice.public_bytes(), &nonce, &sealed).unwrap();
        assert_eq!(opened, msg);
    }
}
