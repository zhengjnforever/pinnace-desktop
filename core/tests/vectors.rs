//! Checks this crate's part of the protocol, the frames and device keys, against the shared vectors in
//! `Protocol/vectors/v1.json`. Messages, input, blobs, video packets and pairing are the apps' to encode, and their
//! Swift tests check them against the same file. The file is required: a missing file fails the test rather than
//! skipping it.

use pinnace_core::identity::key_for_point;
use pinnace_core::wire::{self, Channel, Frame, FrameDecoder, Peer};
use serde_json::Value;

const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../Protocol/vectors/v1.json");

fn load() -> Value {
    let text = std::fs::read_to_string(VECTORS)
        .unwrap_or_else(|error| panic!("vectors file {VECTORS} is required: {error}"));
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("vectors file is not JSON: {error}"))
}

fn field<'a>(value: &'a Value, name: &str) -> &'a Value {
    value.get(name).unwrap_or_else(|| panic!("vectors: missing field `{name}`"))
}

fn entries<'a>(value: &'a Value, name: &str) -> &'a [Value] {
    field(value, name)
        .as_array()
        .unwrap_or_else(|| panic!("vectors: `{name}` is not an array"))
}

fn text<'a>(value: &'a Value, name: &str) -> &'a str {
    field(value, name)
        .as_str()
        .unwrap_or_else(|| panic!("vectors: `{name}` is not a string"))
}

fn hex_field(value: &Value, name: &str) -> Vec<u8> {
    hex::decode(text(value, name)).unwrap_or_else(|error| panic!("vectors: `{name}` is not hex: {error}"))
}

fn number(value: &Value, name: &str) -> u64 {
    field(value, name)
        .as_u64()
        .unwrap_or_else(|| panic!("vectors: `{name}` is not an unsigned integer"))
}

fn channel(name: &str) -> Channel {
    match name {
        "control" => Channel::Control,
        "video" => Channel::Video,
        "audio" => Channel::Audio,
        "input" => Channel::Input,
        "blob" => Channel::Blob,
        "ping" => Channel::Ping,
        "pong" => Channel::Pong,
        "report" => Channel::Report,
        "videoPart" => Channel::VideoPart,
        "bottle" => Channel::Bottle,
        other => panic!("vectors: unknown channel `{other}`"),
    }
}

/// The end that sends on `channel`, the host where both do: what a frame may be depends on who sent it.
fn sender(channel: Channel) -> Peer {
    if channel.sent_by(Peer::Host) { Peer::Host } else { Peer::Client }
}

#[test]
fn preamble_and_version() {
    let vectors = load();
    assert_eq!(hex_field(&vectors, "preamble"), wire::PREAMBLE.to_vec(), "vectors: `preamble` differs");
    assert_eq!(number(&vectors, "version"), u64::from(wire::VERSION), "vectors: `version` differs");
    let preamble: [u8; 4] = hex_field(&vectors, "preamble").try_into().expect("vectors: `preamble` is 4 bytes");
    wire::check_preamble(preamble).expect("vectors: `preamble` is accepted");
}

#[test]
fn frames_decode_and_encode_to_their_wire_bytes() {
    let vectors = load();
    for entry in entries(&vectors, "frames") {
        let wire_bytes = hex_field(entry, "frame");
        let named = channel(text(entry, "channel"));
        let frame = Frame::decode_exact(&wire_bytes, sender(named))
            .unwrap_or_else(|error| panic!("vectors: frame on `{}` does not decode: {error}", text(entry, "channel")));
        assert_eq!(frame.channel, named, "vectors: channel of {}", text(entry, "channel"));
        assert_eq!(frame.encode(), wire_bytes, "vectors: frame on `{}` re-encodes differently", text(entry, "channel"));
        // The end that never sends on a channel is refused there.
        if !named.sent_by(Peer::Client) {
            assert_eq!(Frame::decode_exact(&wire_bytes, Peer::Client), Err(wire::Error::UnexpectedChannel(named)));
        }
        if !named.sent_by(Peer::Host) {
            assert_eq!(Frame::decode_exact(&wire_bytes, Peer::Host), Err(wire::Error::UnexpectedChannel(named)));
        }
    }
}

/// A part is a frame of its own on the wire, and no frame to a reader until the `video` frame that ends its packet.
#[test]
fn video_parts_join_the_video_frame_after_them() {
    let vectors = load();
    let frame_of = |name: &str| {
        let entry = entries(&vectors, "frames")
            .iter()
            .find(|entry| text(entry, "channel") == name)
            .unwrap_or_else(|| panic!("vectors: a `{name}` frame"));
        hex_field(entry, "frame")
    };
    let (part, last) = (frame_of("videoPart"), frame_of("video"));
    let mut decoder = FrameDecoder::new(Peer::Host);
    decoder.push(&part);
    assert_eq!(decoder.next_frame(), Ok(None), "vectors: a part alone is no frame yet");
    decoder.push(&last);
    let joined = decoder.next_frame().expect("vectors: the parts join").expect("vectors: the packet is complete");
    assert_eq!(joined.channel, Channel::Video);
    assert_eq!(joined.payload, [&part[wire::HEADER_LEN..], &last[wire::HEADER_LEN..]].concat());
}

/// Deflate output differs between implementations, so a deflated frame is checked by what it inflates to.
#[test]
fn deflated_frames_inflate_to_their_payloads() {
    let vectors = load();
    for entry in entries(&vectors, "deflated") {
        let wire_bytes = hex_field(entry, "frame");
        let payload = hex_field(entry, "payload");
        assert_eq!(wire_bytes[0], Channel::Control as u8 | wire::DEFLATE_FLAG, "vectors: deflated frame is flagged");
        let frame = Frame::decode_exact(&wire_bytes, Peer::Host)
            .unwrap_or_else(|error| panic!("vectors: deflated frame does not decode: {error}"));
        assert_eq!(frame.payload.as_ref(), payload.as_slice(), "vectors: deflated frame inflates differently");
        assert_eq!(Frame::decode_exact(&frame.encode(), Peer::Host).unwrap(), frame, "vectors: deflated frame round-trips");
    }
}

#[test]
fn identities_derive_their_keys() {
    let vectors = load();
    for entry in entries(&vectors, "identities") {
        let point = hex_field(entry, "point");
        let key = key_for_point(&point).unwrap_or_else(|error| panic!("vectors: identity point: {error}"));
        assert_eq!(key, text(entry, "key"), "vectors: key of point");
    }
}
