//! Checks the codec against the shared vectors in `Protocol/vectors/v1.json`: every message, input event, blob and
//! video packet there decodes and encodes back to its bytes, and the pairing arithmetic gives the vectors' codes and
//! commitments. The frames around them are `pinnace-core`'s, checked by its own vectors test. The file is required: a
//! missing file fails the test rather than skipping it.

use pinnace_core::wire::{Channel, Frame, Peer};
use pinnace_ffi::codec::*;
use serde_json::Value;

const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Protocol/vectors/v1.json");

fn load() -> Value {
    let text = std::fs::read_to_string(VECTORS)
        .unwrap_or_else(|error| panic!("vectors file {VECTORS} is required: {error}"));
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("vectors file is not JSON: {error}"))
}

fn field<'a>(value: &'a Value, name: &str) -> &'a Value {
    value.get(name).unwrap_or_else(|| panic!("vectors: missing field `{name}`"))
}

fn entries<'a>(value: &'a Value, name: &str) -> &'a [Value] {
    field(value, name).as_array().unwrap_or_else(|| panic!("vectors: `{name}` is not an array"))
}

fn text<'a>(value: &'a Value, name: &str) -> &'a str {
    field(value, name).as_str().unwrap_or_else(|| panic!("vectors: `{name}` is not a string"))
}

fn hex_field(value: &Value, name: &str) -> Vec<u8> {
    hex::decode(text(value, name)).unwrap_or_else(|error| panic!("vectors: `{name}` is not hex: {error}"))
}

fn number(value: &Value, name: &str) -> u64 {
    field(value, name).as_u64().unwrap_or_else(|| panic!("vectors: `{name}` is not an unsigned integer"))
}

#[test]
fn messages_decode_and_encode_to_their_bytes() {
    let vectors = load();
    let mut seen = (0, 0);
    for entry in entries(&vectors, "messages") {
        let cbor = hex_field(entry, "cbor");
        let encoded = match text(entry, "direction") {
            "request" => {
                seen.0 += 1;
                let request = decode_request(cbor.clone())
                    .unwrap_or_else(|| panic!("vectors: request {} does not decode", text(entry, "cbor")));
                request.encode()
            }
            "response" => {
                seen.1 += 1;
                let response = decode_response(cbor.clone())
                    .unwrap_or_else(|| panic!("vectors: response {} does not decode", text(entry, "cbor")));
                response.encode()
            }
            other => panic!("vectors: unknown direction `{other}`"),
        };
        assert_eq!(hex::encode(encoded), text(entry, "cbor"), "vectors: message re-encodes differently");
    }
    assert!(seen.0 > 0 && seen.1 > 0, "vectors: requests and responses");
}

#[test]
fn inputs_round_trip() {
    let vectors = load();
    for entry in entries(&vectors, "inputs") {
        let payload = hex_field(entry, "payload");
        let event = decode_input(payload.clone()).unwrap_or_else(|| panic!("vectors: input {payload:02x?}"));
        assert_eq!(event.encode(), payload, "vectors: input {event:?} re-encodes differently");
    }
}

#[test]
fn blobs_round_trip() {
    let vectors = load();
    for entry in entries(&vectors, "blobs") {
        let payload = hex_field(entry, "payload");
        let blob = decode_blob(payload.clone()).unwrap_or_else(|| panic!("vectors: blob {}", text(entry, "payload")));
        assert_eq!(blob.encode(), payload, "vectors: blob re-encodes differently");
    }
}

#[test]
fn video_packets_round_trip() {
    let vectors = load();
    for entry in entries(&vectors, "videoPackets") {
        let payload = hex_field(entry, "payload");
        let bytes = &payload[..VIDEO_HEADER_LEN];
        let header = decode_video_header(bytes.to_vec()).expect("vectors: video header decodes");
        assert_eq!(header.encode(), bytes, "vectors: video header re-encodes differently");
    }
}

#[test]
fn report_frames_decode_to_their_fields() {
    let vectors = load();
    let entry = entries(&vectors, "frames")
        .iter()
        .find(|entry| text(entry, "channel") == "report")
        .expect("vectors: a report frame");
    let frame = Frame::decode_exact(&hex_field(entry, "frame"), Peer::Client).expect("vectors: report frame decodes");
    assert_eq!(
        decode_receiver_report(frame.payload.to_vec()),
        Some(ReceiverReport {
            bytes: Integer(120_000),
            milliseconds: Integer(250),
            queue_delay: Integer(4),
            capacity: Some(Integer(180_000_000)),
        })
    );
}

#[test]
fn deflated_payloads_are_responses() {
    let vectors = load();
    for entry in entries(&vectors, "deflated") {
        let frame = Frame::decode_exact(&hex_field(entry, "frame"), Peer::Host).expect("vectors: deflated frame");
        assert_eq!(frame.channel, Channel::Control);
        assert!(decode_response(frame.payload.to_vec()).is_some(), "vectors: deflated payload is a response");
    }
}

#[test]
fn pairing_codes_match() {
    let vectors = load();
    let pairing = field(&vectors, "pairing");
    let secret = hex_field(pairing, "secret");
    for entry in entries(pairing, "codes") {
        let index = number(entry, "index");
        assert_eq!(pairing_code(secret.clone(), index), text(entry, "code"), "vectors: code at index {index}");
    }
}

#[test]
fn pairing_commitments_match() {
    let vectors = load();
    for entry in entries(field(&vectors, "pairing"), "commitments") {
        let role = match number(entry, "role") {
            1 => PasskeyRole::Phone,
            2 => PasskeyRole::Host,
            other => panic!("vectors: unknown role {other}"),
        };
        let round = u8::try_from(number(entry, "round")).expect("vectors: `round` fits a u8");
        let bit = u8::try_from(number(entry, "bit")).expect("vectors: `bit` fits a u8");
        let digest = passkey_commitment(
            role,
            text(entry, "ownKey").into(),
            text(entry, "peerKey").into(),
            round,
            hex_field(entry, "nonce"),
            bit,
        );
        assert_eq!(hex::encode(digest), text(entry, "commitment"), "vectors: commitment for round {round} bit {bit}");
    }
}
