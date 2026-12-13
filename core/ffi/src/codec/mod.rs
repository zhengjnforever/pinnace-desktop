//! The wire format of the apps' messages, from `Host/Protocol/v1.md`: CBOR control messages, binary input events,
//! attachments, video packets and receiver reports, and the pairing code's arithmetic. The core frames payloads and
//! carries them; this reads and writes what is inside, the same way for every app, which calls it through UniFFI.
//! Each message writes itself with its `encode`; the functions here read them, answering `None` for a payload that
//! isn't exactly what the spec allows, which is a protocol error.

pub mod cbor;
pub mod messages;
pub mod pairing;
pub mod payloads;

pub use messages::*;
pub use pairing::*;
pub use payloads::*;

/// A client's control message, or `None` for one the spec doesn't have, or with a field it doesn't.
#[uniffi::export]
pub fn decode_request(payload: Vec<u8>) -> Option<ControlRequest> {
    cbor::from_slice(&payload).ok()
}

#[uniffi::export]
pub fn decode_response(payload: Vec<u8>) -> Option<ControlResponse> {
    cbor::from_slice(&payload).ok()
}

#[uniffi::export]
pub fn decode_input(payload: Vec<u8>) -> Option<InputEvent> {
    InputEvent::decode(&payload)
}

#[uniffi::export]
pub fn decode_blob(payload: Vec<u8>) -> Option<Blob> {
    Blob::decode(&payload)
}

/// The header of a video packet, the first `video_header_len()` bytes of its payload.
#[uniffi::export]
pub fn decode_video_header(header: Vec<u8>) -> Option<VideoHeader> {
    VideoHeader::decode(&header)
}

#[uniffi::export]
pub fn decode_receiver_report(payload: Vec<u8>) -> Option<ReceiverReport> {
    ReceiverReport::decode(&payload)
}

#[uniffi::export]
pub fn decode_tunnel(payload: Vec<u8>) -> Option<TunnelMessage> {
    TunnelMessage::decode(&payload)
}

#[uniffi::export]
pub fn video_header_len() -> u32 {
    VIDEO_HEADER_LEN as u32
}

/// The most bytes one `TunnelMessage.data` carries.
#[uniffi::export]
pub fn max_tunnel_data() -> u32 {
    pinnace_core::wire::MAX_TUNNEL_DATA as u32
}
