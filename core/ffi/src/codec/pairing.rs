//! Section 6: the pairing code a host shows and the passkey rounds that check it, as Bluetooth LE Secure Connections
//! passkey entry does, with SHA-256 commitments over both TLS keys in place of its AES-CMAC over both public keys.

use ring::digest::{SHA256, digest};
use ring::hmac;
use unicode_segmentation::UnicodeSegmentation;

/// The code's bits, one round each, lowest first.
pub const ROUNDS: u8 = 20;
pub const NONCE_LEN: usize = 16;
pub const COMMITMENT_LEN: usize = 32;
/// The most bytes of UTF-8 a device's name takes in a message.
pub const MAX_DEVICE_NAME: usize = 48;

/// Which end committed. The number goes into the commitment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, uniffi::Enum)]
#[repr(u8)]
pub enum PasskeyRole {
    Phone = 1,
    Host = 2,
}

/// `tag`, then each part after its u32 big-endian length.
pub fn framed(tag: &str, parts: &[&[u8]]) -> Vec<u8> {
    let mut input = tag.as_bytes().to_vec();
    for part in parts {
        input.extend_from_slice(&(part.len() as u32).to_be_bytes());
        input.extend_from_slice(part);
    }
    input
}

/// The six digits a host shows for the `index`th code from `secret`: the first 8 bytes of HMAC-SHA256 over the framed
/// index, as a big-endian number, mod 1,000,000.
#[uniffi::export]
pub fn pairing_code(secret: Vec<u8>, index: u64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, &secret);
    let tag = hmac::sign(&key, &framed("pinnace-code-v1", &[&index.to_be_bytes()]));
    let value = u64::from_be_bytes(tag.as_ref()[..8].try_into().unwrap()) % 1_000_000;
    format!("{value:06}")
}

/// Bit `round` of `code`, lowest first; absent for anything but six ASCII digits, or a round past the last.
#[uniffi::export]
pub fn passkey_bit(round: u8, code: String) -> Option<u8> {
    if code.len() != 6 || !code.bytes().all(|byte| byte.is_ascii_digit()) || round >= ROUNDS {
        return None;
    }
    let value: u32 = code.parse().ok()?;
    Some(((value >> round) & 1) as u8)
}

/// One end's commitment to its bit for `round`, with `own_key` and `peer_key` as that end sees them.
#[uniffi::export]
pub fn passkey_commitment(
    role: PasskeyRole,
    own_key: String,
    peer_key: String,
    round: u8,
    nonce: Vec<u8>,
    bit: u8,
) -> Vec<u8> {
    commitment(role, &own_key, &peer_key, round, &nonce, bit).to_vec()
}

fn commitment(role: PasskeyRole, own_key: &str, peer_key: &str, round: u8, nonce: &[u8], bit: u8) -> [u8; 32] {
    let input =
        framed("pinnace-passkey-v1", &[&[role as u8], own_key.as_bytes(), peer_key.as_bytes(), &[round, bit], nonce]);
    digest(&SHA256, &input).as_ref().try_into().unwrap()
}

/// Whether the other end's `nonce` opens its `commitment` to `bit`. `own_key` and `peer_key` are as this end sees them,
/// and `by` is the other end's role. A commitment or a nonce of another length than theirs opens nothing.
#[uniffi::export]
pub fn passkey_opens(
    commitment: Vec<u8>,
    by: PasskeyRole,
    own_key: String,
    peer_key: String,
    round: u8,
    nonce: Vec<u8>,
    bit: u8,
) -> bool {
    if commitment.len() != COMMITMENT_LEN || nonce.len() != NONCE_LEN {
        return false;
    }
    // The committer's own key is this end's peer.
    let expected = self::commitment(by, &peer_key, &own_key, round, &nonce, bit);
    expected.iter().zip(&commitment).fold(0u8, |difference, (a, b)| difference | (a ^ b)) == 0
}

/// A device's name as it goes in a message: without control characters, and cut to 48 bytes of UTF-8 between
/// characters as a person sees them.
#[uniffi::export]
pub fn device_name(name: String) -> String {
    let plain: String = name.chars().filter(|character| !character.is_control()).collect();
    let mut shortened = String::new();
    // By whole characters as a person sees them, so a family emoji isn't left half a family.
    for character in plain.graphemes(true) {
        if shortened.len() + character.len() > MAX_DEVICE_NAME {
            break;
        }
        shortened.push_str(character);
    }
    shortened
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing() {
        assert_eq!(framed("t", &[b"ab", b""]), vec![b't', 0, 0, 0, 2, b'a', b'b', 0, 0, 0, 0]);
    }

    #[test]
    fn code_matches_hmac_definition() {
        let secret = [7u8; 32];
        let input = [&b"pinnace-code-v1"[..], &[0, 0, 0, 8], &3u64.to_be_bytes()].concat();
        let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &secret), &input);
        let value = tag.as_ref()[..8].iter().fold(0u64, |value, byte| value << 8 | u64::from(*byte)) % 1_000_000;
        assert_eq!(pairing_code(secret.to_vec(), 3), format!("{value:06}"));
        assert_ne!(pairing_code(secret.to_vec(), 0), pairing_code(secret.to_vec(), 1));
    }

    #[test]
    fn bits_lowest_first() {
        let code = || "000005".to_owned();
        assert_eq!(passkey_bit(0, code()), Some(1));
        assert_eq!(passkey_bit(1, code()), Some(0));
        assert_eq!(passkey_bit(2, code()), Some(1));
        assert_eq!(passkey_bit(19, "999999".into()), Some(1));
        assert_eq!(passkey_bit(20, code()), None);
        assert_eq!(passkey_bit(0, "12345".into()), None);
        assert_eq!(passkey_bit(0, "12345a".into()), None);
        assert_eq!(passkey_bit(0, "+12345".into()), None);
        assert_eq!(passkey_bit(0, "１２３４５６".into()), None);
    }

    #[test]
    fn commitments_open_only_with_their_bit_and_nonce() {
        let (phone, host) = ("aa".repeat(32), "bb".repeat(32));
        let nonce = vec![9u8; NONCE_LEN];
        let committed = passkey_commitment(PasskeyRole::Phone, phone.clone(), host.clone(), 4, nonce.clone(), 1);
        let opens = |commitment: &[u8], by, round, nonce: &[u8], bit| {
            passkey_opens(commitment.to_vec(), by, host.clone(), phone.clone(), round, nonce.to_vec(), bit)
        };
        assert!(opens(&committed, PasskeyRole::Phone, 4, &nonce, 1));
        assert!(!opens(&committed, PasskeyRole::Phone, 4, &nonce, 0));
        assert!(!opens(&committed, PasskeyRole::Host, 4, &nonce, 1));
        assert!(!opens(&committed, PasskeyRole::Phone, 5, &nonce, 1));
        assert!(!opens(&committed, PasskeyRole::Phone, 4, &[8u8; NONCE_LEN], 1));
        assert!(!opens(&committed[..31], PasskeyRole::Phone, 4, &nonce, 1));
        for length in [0, 15, 17, 32] {
            let nonce = vec![9u8; length];
            let committed = passkey_commitment(PasskeyRole::Phone, phone.clone(), host.clone(), 4, nonce.clone(), 1);
            assert!(!opens(&committed, PasskeyRole::Phone, 4, &nonce, 1), "a {length}-byte nonce");
        }
    }

    #[test]
    fn commitment_matches_framing() {
        let input = framed("pinnace-passkey-v1", &[&[2], b"own", b"peer", &[7, 1], b"nonce"]);
        assert_eq!(
            passkey_commitment(PasskeyRole::Host, "own".into(), "peer".into(), 7, b"nonce".to_vec(), 1),
            digest(&SHA256, &input).as_ref()
        );
    }

    #[test]
    fn device_names_fit_48_bytes_without_control_characters() {
        assert_eq!(device_name("iPhone".into()), "iPhone");
        assert_eq!(device_name("a\u{0}b\nc\u{7f}\u{85}d".into()), "abcd");
        // Sixteen three-byte characters fit; the seventeenth doesn't, and isn't cut in half.
        assert_eq!(device_name("时".repeat(20)), "时".repeat(16));
        assert_eq!(device_name(format!("ab{}", "时".repeat(20))), format!("ab{}", "时".repeat(15)));
        assert_eq!(device_name("a".repeat(60)).len(), MAX_DEVICE_NAME);
        // A character of several scalars goes whole or not at all.
        assert_eq!(device_name(format!("{}👨‍👩‍👧", "a".repeat(40))), "a".repeat(40));
        assert_eq!(device_name(format!("{}e\u{301}", "a".repeat(47))), "a".repeat(47));
    }
}
