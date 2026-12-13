//! Sections 3 and 4: the preamble, frames and their channels, video in parts, and the datagram layout of section 9.

use std::io::{Read, Write};
use std::ops::RangeInclusive;
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};

pub const VERSION: u8 = 1;
pub const PREAMBLE: [u8; 4] = [0x42, 0x4E, VERSION, 0x00];
/// Version-independent bootstrap update preamble (`version = 0`).
pub const UPDATE_PREAMBLE: [u8; 4] = [0x42, 0x4E, 0x00, 0x00];
pub const HEADER_LEN: usize = 5;
/// The most a video packet or a blob may be; a video packet sent in parts is this long at most once joined.
pub const MAX_PAYLOAD: usize = 16 << 20;
/// The most a control payload from a host may be, on the wire and inflated.
pub const MAX_HOST_CONTROL: usize = 1 << 20;
/// The most a control payload from a client the host let in (`hello`) may be.
pub const MAX_CLIENT_CONTROL: usize = 256 << 10;
/// The most a control payload from a client may be before `hello`.
pub const MAX_ADMISSION_CONTROL: usize = 4 << 10;
pub const MAX_VIDEO_PART: usize = 64 << 10;
pub const MAX_AUDIO: usize = 64 << 10;
/// The longest input event, a scroll.
pub const MAX_INPUT: usize = 18;
pub const MAX_BOTTLE: usize = 256;
/// A tunnel payload's stream and op, before its body.
pub const TUNNEL_HEADER_LEN: usize = 5;
/// The most bytes one tunnel `data` carries, as small as a video part so no other frame waits long behind one.
pub const MAX_TUNNEL_DATA: usize = 16 << 10;
/// On the stream carrier a video packet longer than this goes out in parts this long, so no other frame waits behind
/// more than one of them.
pub const VIDEO_PART: usize = 16 << 10;
/// Set on a frame's channel byte when its payload is raw deflate. The length counts the bytes on the wire. Only
/// control frames carry it.
pub const DEFLATE_FLAG: u8 = 0x80;
/// A control payload this long or longer is deflated when that makes it smaller.
pub const DEFLATE_THRESHOLD: usize = 256;
pub const BOTTLE: &str = "BN · fair winds — Bitnil";
pub const PING_LEN: usize = 8;
/// A report's payload, exactly: `ReceiverReport` in `messages.rs`.
pub const REPORT_LEN: usize = 24;
/// An end that has sent nothing for this long sends a ping.
pub const PING_AFTER: Duration = Duration::from_secs(15);
/// An end that has received no frame for this long may take the connection for dead.
pub const DEAD_AFTER: Duration = Duration::from_secs(45);
/// `PING_AFTER` and `DEAD_AFTER` in the `session` phase, where a lost connection shows as a frozen picture.
pub const SESSION_PING_AFTER: Duration = Duration::from_secs(2);
pub const SESSION_DEAD_AFTER: Duration = Duration::from_secs(6);
pub const DATAGRAM_HEADER_LEN: usize = 5;
/// The whole datagram, header included.
pub const MAX_DATAGRAM: usize = 1200;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("bad preamble {0:02x?}")]
    BadPreamble([u8; 4]),
    #[error("the peer speaks protocol version {0}")]
    UnsupportedVersion(u8),
    #[error("unknown channel {0:#04x}")]
    UnknownChannel(u8),
    #[error("a {0:?} frame from an end that sends none, or where none may come")]
    UnexpectedChannel(Channel),
    #[error("malformed {0:?} payload")]
    Malformed(Channel),
    #[error("{length} bytes is too long for a {channel:?} payload")]
    Oversize { channel: Channel, length: usize },
    #[error("truncated frame")]
    Truncated,
    #[error("bytes after the frame")]
    TrailingBytes,
    #[error("unknown update stage {0:#04x}")]
    UnknownUpdateStage(u8),
}

/// Which end a reader hears from. What a frame may be depends on who sent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Peer {
    Client,
    Host,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Channel {
    Control = 0x01,
    Video = 0x02,
    Audio = 0x03,
    Input = 0x04,
    Blob = 0x05,
    Ping = 0x06,
    Pong = 0x07,
    Report = 0x08,
    /// A part of a video packet that isn't its last, on the stream carrier only.
    VideoPart = 0x09,
    /// Bytes of a TCP connection the host relays to a port of the client's own device (section 8).
    Tunnel = 0x0A,
    Bottle = 0x42,
}

impl Channel {
    /// Whether `end` ever sends on this channel.
    pub fn sent_by(self, end: Peer) -> bool {
        match self {
            Channel::Audio | Channel::Blob => end == Peer::Host,
            Channel::Input | Channel::Report => end == Peer::Client,
            // A client's video is its camera.
            Channel::Video
            | Channel::VideoPart
            | Channel::Control
            | Channel::Ping
            | Channel::Pong
            | Channel::Tunnel
            | Channel::Bottle => true,
        }
    }

    /// The lengths a payload on this channel may have, with `control` the most a control payload may be.
    fn lengths(self, control: usize) -> RangeInclusive<usize> {
        match self {
            Channel::Control => 0..=control,
            Channel::Video | Channel::Blob => 0..=MAX_PAYLOAD,
            Channel::VideoPart => 0..=MAX_VIDEO_PART,
            Channel::Audio => 0..=MAX_AUDIO,
            Channel::Input => 0..=MAX_INPUT,
            Channel::Ping | Channel::Pong => PING_LEN..=PING_LEN,
            Channel::Report => REPORT_LEN..=REPORT_LEN,
            Channel::Tunnel => TUNNEL_HEADER_LEN..=TUNNEL_HEADER_LEN + MAX_TUNNEL_DATA,
            Channel::Bottle => 0..=MAX_BOTTLE,
        }
    }
}

impl TryFrom<u8> for Channel {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self, Error> {
        match value {
            0x01 => Ok(Channel::Control),
            0x02 => Ok(Channel::Video),
            0x03 => Ok(Channel::Audio),
            0x04 => Ok(Channel::Input),
            0x05 => Ok(Channel::Blob),
            0x06 => Ok(Channel::Ping),
            0x07 => Ok(Channel::Pong),
            0x08 => Ok(Channel::Report),
            0x09 => Ok(Channel::VideoPart),
            0x0A => Ok(Channel::Tunnel),
            0x42 => Ok(Channel::Bottle),
            other => Err(Error::UnknownChannel(other)),
        }
    }
}

/// Single-byte progress codes streamed from host to client on a `version = 0` update connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum UpdateStage {
    Checking = 0x01,
    Installing = 0x02,
    Restarting = 0x03,
    UpToDate = 0x04,
    Refused = 0x05,
    Failed = 0x06,
    /// Another device is using the host, so it won't restart now.
    Busy = 0x07,
}

impl TryFrom<u8> for UpdateStage {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self, Error> {
        match value {
            0x01 => Ok(Self::Checking),
            0x02 => Ok(Self::Installing),
            0x03 => Ok(Self::Restarting),
            0x04 => Ok(Self::UpToDate),
            0x05 => Ok(Self::Refused),
            0x06 => Ok(Self::Failed),
            0x07 => Ok(Self::Busy),
            other => Err(Error::UnknownUpdateStage(other)),
        }
    }
}

impl UpdateStage {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Restarting | Self::UpToDate | Self::Refused | Self::Failed | Self::Busy)
    }
}

/// Checks the four bytes an end read first. A good magic with another version is `UnsupportedVersion`, whatever its
/// flags, since flags belong to the version.
pub fn check_preamble(bytes: [u8; 4]) -> Result<(), Error> {
    if bytes[0..2] != PREAMBLE[0..2] {
        return Err(Error::BadPreamble(bytes));
    }
    if bytes[2] != VERSION {
        return Err(Error::UnsupportedVersion(bytes[2]));
    }
    if bytes[3] != 0 {
        return Err(Error::BadPreamble(bytes));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub channel: Channel,
    pub payload: Bytes,
}

impl Frame {
    /// Checks the payload against the most any end may send on `channel`. A reader holds a client to less
    /// (`FrameDecoder`).
    pub fn new(channel: Channel, payload: impl Into<Bytes>) -> Result<Self, Error> {
        let payload = payload.into();
        check_length(channel, payload.len(), MAX_HOST_CONTROL)?;
        Ok(Frame { channel, payload })
    }

    pub fn ping(data: [u8; PING_LEN]) -> Self {
        Frame { channel: Channel::Ping, payload: Bytes::copy_from_slice(&data) }
    }

    /// The pong that answers `ping`, carrying its bytes back.
    pub fn pong(ping: &Frame) -> Self {
        Frame { channel: Channel::Pong, payload: ping.payload.clone() }
    }

    pub fn bottle(text: &str) -> Result<Self, Error> {
        Frame::new(Channel::Bottle, Bytes::copy_from_slice(text.as_bytes()))
    }

    /// The bottle's text, if it is UTF-8.
    pub fn bottle_text(&self) -> Option<&str> {
        if self.channel != Channel::Bottle {
            return None;
        }
        std::str::from_utf8(&self.payload).ok()
    }

    /// The frame as it goes out: its five header bytes, and the payload to write after them, which shares the
    /// frame's bytes unless it was deflated. Control payloads of `DEFLATE_THRESHOLD` bytes or more go out deflated
    /// when that is smaller.
    pub fn wire(&self) -> ([u8; HEADER_LEN], Bytes) {
        let deflated = (self.channel == Channel::Control && self.payload.len() >= DEFLATE_THRESHOLD)
            .then(|| deflate(&self.payload))
            .filter(|wire| wire.len() < self.payload.len());
        let (flag, wire) = match deflated {
            Some(wire) => (DEFLATE_FLAG, Bytes::from(wire)),
            None => (0, self.payload.clone()),
        };
        let mut header = [self.channel as u8 | flag, 0, 0, 0, 0];
        // `Frame::new` and the decoder keep payloads within 16 MiB, so the length fits a u32.
        header[1..].copy_from_slice(&(wire.len() as u32).to_be_bytes());
        (header, wire)
    }

    /// `wire()` in one buffer.
    pub fn encode(&self) -> Vec<u8> {
        let (header, wire) = self.wire();
        [&header[..], &wire].concat()
    }

    /// The frames this one goes out as on the stream carrier (section 4, video in parts): a video packet longer than
    /// `VIDEO_PART` as `videoPart` frames of that length, then a `video` frame with what is left. Any other frame is
    /// its only part.
    pub fn into_parts(self) -> Parts {
        Parts { rest: Some(self) }
    }

    /// Decodes a buffer that holds exactly one frame from `from`, admitted, as the vectors record frames. The frame is
    /// as it is on the wire: a `videoPart` is not joined to anything.
    pub fn decode_exact(bytes: &[u8], from: Peer) -> Result<Self, Error> {
        let mut decoder = FrameDecoder::new(from);
        decoder.admit();
        decoder.push(bytes);
        decoder.only_frame()
    }
}

/// The frames of `Frame::into_parts`, in the order they go out. The parts share the frame's bytes. The default has
/// none.
#[derive(Debug, Default)]
pub struct Parts {
    rest: Option<Frame>,
}

impl Parts {
    pub fn is_empty(&self) -> bool {
        self.rest.is_none()
    }
}

impl Iterator for Parts {
    type Item = Frame;

    fn next(&mut self) -> Option<Frame> {
        let mut frame = self.rest.take()?;
        if frame.channel != Channel::Video || frame.payload.len() <= VIDEO_PART {
            return Some(frame);
        }
        let part = Frame { channel: Channel::VideoPart, payload: frame.payload.split_to(VIDEO_PART) };
        self.rest = Some(frame);
        Some(part)
    }
}

/// A payload longer than its channel takes is `Oversize`; a ping, pong or report shorter than it must be is
/// `Malformed`.
fn check_length(channel: Channel, length: usize, control: usize) -> Result<(), Error> {
    let lengths = channel.lengths(control);
    if length > *lengths.end() {
        return Err(Error::Oversize { channel, length });
    }
    if length < *lengths.start() {
        return Err(Error::Malformed(channel));
    }
    Ok(())
}

fn deflate(payload: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(payload).expect("writing to a Vec doesn't fail");
    encoder.finish().expect("writing to a Vec doesn't fail")
}

/// Inflates a deflated control payload. Output past `limit` is refused while it is being produced, so a small wire
/// payload cannot expand without bound.
fn inflate(wire: &[u8], limit: usize) -> Result<Bytes, Error> {
    let mut payload = Vec::new();
    flate2::read::DeflateDecoder::new(wire)
        .take(limit as u64 + 1)
        .read_to_end(&mut payload)
        .map_err(|_| Error::Malformed(Channel::Control))?;
    check_length(Channel::Control, payload.len(), limit)?;
    Ok(Bytes::from(payload))
}

/// A streaming frame parser for what one end sends: push bytes as they arrive, take frames as they complete. A
/// channel that end never sends on, a deflate bit off the control channel, or a length past the channel's is reported
/// as soon as the header is in, without waiting for the payload.
#[derive(Debug)]
pub struct FrameDecoder {
    from: Peer,
    /// The most a control payload may be now, on the wire and inflated.
    control_limit: usize,
    buffer: BytesMut,
    /// The payloads of the `videoPart` frames since the last `video` frame.
    parts: BytesMut,
}

impl FrameDecoder {
    /// A decoder for what `from` sends. A client is held to `MAX_ADMISSION_CONTROL` until `admit`.
    pub fn new(from: Peer) -> Self {
        let control_limit = match from {
            Peer::Client => MAX_ADMISSION_CONTROL,
            Peer::Host => MAX_HOST_CONTROL,
        };
        FrameDecoder { from, control_limit, buffer: BytesMut::new(), parts: BytesMut::new() }
    }

    /// The host let the client in (`hello`): its control payloads may be `MAX_CLIENT_CONTROL` from here on. Changes
    /// nothing for a host's.
    pub fn admit(&mut self) {
        if self.from == Peer::Client {
            self.control_limit = MAX_CLIENT_CONTROL;
        }
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.buffer.extend_from_slice(bytes);
    }

    /// The buffer to read into, with room for `room` more bytes, so a reader fills it without a copy of its own.
    pub fn read_buffer(&mut self, room: usize) -> &mut BytesMut {
        self.buffer.reserve(room);
        &mut self.buffer
    }

    /// Bytes that have arrived but do not make a complete frame yet.
    pub fn pending(&self) -> usize {
        self.buffer.len()
    }

    /// Whether the parts of a video packet have begun to come, and its last hasn't yet.
    pub fn joining_video(&self) -> bool {
        !self.parts.is_empty()
    }

    /// The next frame, with a video packet sent in parts joined into one `video` frame.
    pub fn next_frame(&mut self) -> Result<Option<Frame>, Error> {
        loop {
            let Some(frame) = self.next_wire_frame()? else {
                return Ok(None);
            };
            match frame.channel {
                // The header check kept the joined length within `MAX_PAYLOAD`.
                Channel::VideoPart => self.parts.extend_from_slice(&frame.payload),
                Channel::Video if !self.parts.is_empty() => {
                    self.parts.extend_from_slice(&frame.payload);
                    return Ok(Some(Frame { channel: Channel::Video, payload: self.parts.split().freeze() }));
                }
                _ => return Ok(Some(frame)),
            }
        }
    }

    /// The frame everything pushed makes up, as it is on the wire: `Truncated` if it is less than a frame,
    /// `TrailingBytes` if it is more.
    pub fn only_frame(&mut self) -> Result<Frame, Error> {
        let frame = self.next_wire_frame()?.ok_or(Error::Truncated)?;
        if !self.buffer.is_empty() {
            return Err(Error::TrailingBytes);
        }
        Ok(frame)
    }

    /// The next frame as it is on the wire, a `videoPart` by itself.
    pub fn next_wire_frame(&mut self) -> Result<Option<Frame>, Error> {
        if self.buffer.len() < HEADER_LEN {
            return Ok(None);
        }
        let raw = self.buffer[0];
        let deflated = raw & DEFLATE_FLAG != 0;
        let channel = Channel::try_from(raw & !DEFLATE_FLAG).map_err(|_| Error::UnknownChannel(raw))?;
        if deflated && channel != Channel::Control {
            return Err(Error::UnknownChannel(raw));
        }
        if !channel.sent_by(self.from) {
            return Err(Error::UnexpectedChannel(channel));
        }
        let length = u32::from_be_bytes([self.buffer[1], self.buffer[2], self.buffer[3], self.buffer[4]]) as usize;
        check_length(channel, length, self.control_limit)?;
        if matches!(channel, Channel::Video | Channel::VideoPart) && self.parts.len() + length > MAX_PAYLOAD {
            return Err(Error::Oversize { channel: Channel::Video, length: self.parts.len() + length });
        }
        if self.buffer.len() < HEADER_LEN + length {
            return Ok(None);
        }
        self.buffer.advance(HEADER_LEN);
        let wire = self.buffer.split_to(length).freeze();
        let payload = if deflated { inflate(&wire, self.control_limit)? } else { wire };
        Ok(Some(Frame { channel, payload }))
    }
}

/// A QUIC datagram: a channel, its sequence number, and a payload as in a frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    pub channel: Channel,
    pub sequence: u32,
    pub payload: Bytes,
}

impl Datagram {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(DATAGRAM_HEADER_LEN + self.payload.len());
        bytes.push(self.channel as u8);
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        bytes.extend_from_slice(&self.payload);
        bytes
    }

    /// Only audio and input go as datagrams (section 9); any other channel is `UnexpectedChannel`. Which of the two a
    /// reader takes depends on its end, which the carrier checks.
    pub fn decode(mut bytes: Bytes) -> Result<Self, Error> {
        if bytes.len() < DATAGRAM_HEADER_LEN {
            return Err(Error::Truncated);
        }
        let length = bytes.len();
        let channel = Channel::try_from(bytes.get_u8())?;
        if !matches!(channel, Channel::Audio | Channel::Input) {
            return Err(Error::UnexpectedChannel(channel));
        }
        if length > MAX_DATAGRAM {
            return Err(Error::Oversize { channel, length });
        }
        let sequence = bytes.get_u32();
        check_length(channel, bytes.len(), 0)?;
        Ok(Datagram { channel, sequence, payload: bytes })
    }

    pub fn into_frame(self) -> Frame {
        Frame { channel: self.channel, payload: self.payload }
    }
}

/// Whether `sequence` is newer than `last`, counting across the u32 wrap.
pub fn is_newer(sequence: u32, last: u32) -> bool {
    (sequence.wrapping_sub(last) as i32) > 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> FrameDecoder {
        FrameDecoder::new(Peer::Client)
    }

    fn host() -> FrameDecoder {
        FrameDecoder::new(Peer::Host)
    }

    fn header(channel: u8, length: usize) -> [u8; HEADER_LEN] {
        let length = (length as u32).to_be_bytes();
        [channel, length[0], length[1], length[2], length[3]]
    }

    /// What a decoder for `from` says once it has only the header of a `length`-byte frame on `channel`.
    fn at_header(from: Peer, channel: u8, length: usize) -> Result<Option<Frame>, Error> {
        let mut decoder = FrameDecoder::new(from);
        decoder.push(&header(channel, length));
        decoder.next_frame()
    }

    #[test]
    fn preamble_accepts_version_one() {
        assert_eq!(check_preamble(PREAMBLE), Ok(()));
        assert_eq!(PREAMBLE, [0x42, 0x4E, 0x01, 0x00]);
    }

    #[test]
    fn preamble_rejects_wrong_magic() {
        assert_eq!(check_preamble([0x42, 0x4F, 1, 0]), Err(Error::BadPreamble([0x42, 0x4F, 1, 0])));
        assert_eq!(check_preamble(*b"GET "), Err(Error::BadPreamble(*b"GET ")));
    }

    #[test]
    fn preamble_rejects_nonzero_flags() {
        assert_eq!(check_preamble([0x42, 0x4E, 1, 1]), Err(Error::BadPreamble([0x42, 0x4E, 1, 1])));
    }

    #[test]
    fn preamble_reports_other_versions() {
        assert_eq!(check_preamble([0x42, 0x4E, 2, 0]), Err(Error::UnsupportedVersion(2)));
        assert_eq!(check_preamble([0x42, 0x4E, 2, 7]), Err(Error::UnsupportedVersion(2)));
        assert_eq!(check_preamble([0x42, 0x4E, 0, 0]), Err(Error::UnsupportedVersion(0)));
        assert_eq!(UPDATE_PREAMBLE, [0x42, 0x4E, 0x00, 0x00]);
    }

    #[test]
    fn update_stages_round_trip_and_classify_terminal() {
        let cases = [
            (0x01, UpdateStage::Checking, false),
            (0x02, UpdateStage::Installing, false),
            (0x03, UpdateStage::Restarting, true),
            (0x04, UpdateStage::UpToDate, true),
            (0x05, UpdateStage::Refused, true),
            (0x06, UpdateStage::Failed, true),
            (0x07, UpdateStage::Busy, true),
        ];
        for (byte, stage, terminal) in cases {
            assert_eq!(stage as u8, byte);
            assert_eq!(UpdateStage::try_from(byte), Ok(stage));
            assert_eq!(stage.is_terminal(), terminal);
        }
        assert_eq!(UpdateStage::try_from(0x00), Err(Error::UnknownUpdateStage(0x00)));
        assert_eq!(UpdateStage::try_from(0x08), Err(Error::UnknownUpdateStage(0x08)));
    }

    #[test]
    fn frame_encodes_channel_length_payload() {
        let frame = Frame::new(Channel::Control, &[0xA1, 0x07, 0xA0][..]).unwrap();
        assert_eq!(frame.encode(), vec![0x01, 0, 0, 0, 3, 0xA1, 0x07, 0xA0]);
        assert_eq!(Frame::decode_exact(&frame.encode(), Peer::Client).unwrap(), frame);
        let (header, wire) = frame.wire();
        assert_eq!(header, [0x01, 0, 0, 0, 3]);
        assert_eq!(wire, frame.payload);
    }

    #[test]
    fn decoder_handles_fragmented_input() {
        let frames = [
            Frame::new(Channel::Control, &[0xA1, 0x07, 0xA0][..]).unwrap(),
            Frame::new(Channel::Control, vec![b'a'; 300]).unwrap(),
            Frame::ping([1, 2, 3, 4, 5, 6, 7, 8]),
            Frame::new(Channel::Video, vec![9u8; 3000]).unwrap(),
            Frame::new(Channel::Audio, Bytes::new()).unwrap(),
        ];
        let wire: Vec<u8> = frames.iter().flat_map(Frame::encode).collect();
        for chunk_size in [1, 2, 3, 5, 7, 64, 4096] {
            let mut decoder = host();
            let mut decoded = Vec::new();
            for chunk in wire.chunks(chunk_size) {
                decoder.push(chunk);
                while let Some(frame) = decoder.next_frame().unwrap() {
                    decoded.push(frame);
                }
            }
            assert_eq!(decoded, frames, "chunk size {chunk_size}");
        }
    }

    #[test]
    fn decoder_rejects_unknown_channel_at_once() {
        assert_eq!(at_header(Peer::Host, 0x0B, 1), Err(Error::UnknownChannel(0x0B)));
        assert_eq!(at_header(Peer::Host, 0x00, 0), Err(Error::UnknownChannel(0x00)));
    }

    #[test]
    fn decoder_rejects_oversize_before_payload() {
        assert_eq!(
            at_header(Peer::Host, 0x02, MAX_PAYLOAD + 1),
            Err(Error::Oversize { channel: Channel::Video, length: MAX_PAYLOAD + 1 })
        );
        assert_eq!(at_header(Peer::Host, 0x02, MAX_PAYLOAD), Ok(None));
    }

    #[test]
    fn each_channel_has_its_own_limit() {
        let over = |from, channel: Channel, most: usize| {
            assert_eq!(at_header(from, channel as u8, most), Ok(None), "{channel:?} takes {most} bytes");
            assert_eq!(
                at_header(from, channel as u8, most + 1),
                Err(Error::Oversize { channel, length: most + 1 }),
                "{channel:?} takes no more than {most} bytes"
            );
        };
        over(Peer::Host, Channel::Control, MAX_HOST_CONTROL);
        over(Peer::Host, Channel::Blob, MAX_PAYLOAD);
        over(Peer::Host, Channel::VideoPart, MAX_VIDEO_PART);
        over(Peer::Host, Channel::Audio, MAX_AUDIO);
        over(Peer::Host, Channel::Bottle, MAX_BOTTLE);
        over(Peer::Client, Channel::Input, MAX_INPUT);
        over(Peer::Client, Channel::Ping, PING_LEN);
        over(Peer::Client, Channel::Pong, PING_LEN);
        over(Peer::Client, Channel::Report, REPORT_LEN);
    }

    #[test]
    fn pings_pongs_and_reports_have_one_length() {
        assert_eq!(at_header(Peer::Client, 0x06, 7), Err(Error::Malformed(Channel::Ping)));
        assert_eq!(at_header(Peer::Host, 0x07, 0), Err(Error::Malformed(Channel::Pong)));
        assert_eq!(at_header(Peer::Client, 0x08, 23), Err(Error::Malformed(Channel::Report)));
        assert_eq!(Frame::new(Channel::Ping, vec![0u8; 9]), Err(Error::Oversize { channel: Channel::Ping, length: 9 }));
        assert_eq!(Frame::new(Channel::Report, vec![0u8; 8]), Err(Error::Malformed(Channel::Report)));
    }

    #[test]
    fn a_client_is_held_to_less_until_it_is_let_in() {
        let mut decoder = client();
        decoder.push(&header(0x01, MAX_ADMISSION_CONTROL + 1));
        assert_eq!(
            decoder.next_frame(),
            Err(Error::Oversize { channel: Channel::Control, length: MAX_ADMISSION_CONTROL + 1 })
        );
        let mut decoder = client();
        decoder.admit();
        decoder.push(&header(0x01, MAX_CLIENT_CONTROL));
        assert_eq!(decoder.next_frame(), Ok(None));
        let mut decoder = client();
        decoder.admit();
        decoder.push(&header(0x01, MAX_CLIENT_CONTROL + 1));
        assert_eq!(
            decoder.next_frame(),
            Err(Error::Oversize { channel: Channel::Control, length: MAX_CLIENT_CONTROL + 1 })
        );
        // Letting in changes nothing for what a host may send.
        let mut decoder = host();
        decoder.admit();
        decoder.push(&header(0x01, MAX_HOST_CONTROL));
        assert_eq!(decoder.next_frame(), Ok(None));
    }

    #[test]
    fn each_end_sends_only_its_channels() {
        for channel in [Channel::Audio, Channel::Blob] {
            assert_eq!(at_header(Peer::Client, channel as u8, 1), Err(Error::UnexpectedChannel(channel)));
            assert_eq!(at_header(Peer::Host, channel as u8, 1), Ok(None));
        }
        assert_eq!(at_header(Peer::Host, 0x04, 10), Err(Error::UnexpectedChannel(Channel::Input)));
        assert_eq!(at_header(Peer::Host, 0x08, REPORT_LEN), Err(Error::UnexpectedChannel(Channel::Report)));
        assert_eq!(at_header(Peer::Client, 0x04, 10), Ok(None));
        assert_eq!(at_header(Peer::Client, 0x08, REPORT_LEN), Ok(None));
        for channel in [Channel::Control, Channel::Video, Channel::VideoPart, Channel::Bottle] {
            assert_eq!(at_header(Peer::Client, channel as u8, 1), Ok(None));
            assert_eq!(at_header(Peer::Host, channel as u8, 1), Ok(None));
        }
        assert_eq!(at_header(Peer::Client, 0x0A, TUNNEL_HEADER_LEN), Ok(None));
        assert_eq!(at_header(Peer::Host, 0x0A, TUNNEL_HEADER_LEN), Ok(None));
    }

    #[test]
    fn tunnel_holds_a_header_and_at_most_16_kib() {
        assert_eq!(at_header(Peer::Host, 0x0A, TUNNEL_HEADER_LEN - 1), Err(Error::Malformed(Channel::Tunnel)));
        assert_eq!(at_header(Peer::Host, 0x0A, TUNNEL_HEADER_LEN + MAX_TUNNEL_DATA), Ok(None));
        assert_eq!(
            at_header(Peer::Client, 0x0A, TUNNEL_HEADER_LEN + MAX_TUNNEL_DATA + 1),
            Err(Error::Oversize { channel: Channel::Tunnel, length: TUNNEL_HEADER_LEN + MAX_TUNNEL_DATA + 1 })
        );
    }

    #[test]
    fn bottle_is_limited_to_256_bytes() {
        let frame = Frame::bottle(BOTTLE).unwrap();
        assert_eq!(frame.bottle_text(), Some(BOTTLE));
        assert!(Frame::bottle(&"a".repeat(256)).is_ok());
        assert!(matches!(Frame::bottle(&"a".repeat(257)), Err(Error::Oversize { .. })));
        assert!(matches!(at_header(Peer::Host, 0x42, 257), Err(Error::Oversize { .. })));
    }

    #[test]
    fn pong_echoes_ping() {
        let ping = Frame::ping(*b"abcdefgh");
        assert_eq!(ping.encode(), [&[0x06, 0, 0, 0, 8][..], b"abcdefgh"].concat());
        let pong = Frame::pong(&ping);
        assert_eq!(pong.channel, Channel::Pong);
        assert_eq!(pong.payload, ping.payload);
    }

    #[test]
    fn decode_exact_rejects_short_and_long() {
        assert_eq!(Frame::decode_exact(&[0x02, 0, 0, 0, 2, 1], Peer::Host), Err(Error::Truncated));
        assert_eq!(Frame::decode_exact(&[0x02, 0, 0, 0, 1, 1, 2], Peer::Host), Err(Error::TrailingBytes));
        assert_eq!(Frame::decode_exact(&[0x03, 0, 0, 0, 1, 1], Peer::Client), Err(Error::UnexpectedChannel(Channel::Audio)));
    }

    #[test]
    fn short_video_packets_go_out_whole() {
        let frame = Frame::new(Channel::Video, vec![7u8; VIDEO_PART]).unwrap();
        assert_eq!(frame.clone().into_parts().collect::<Vec<_>>(), vec![frame]);
        let control = Frame::new(Channel::Control, vec![7u8; VIDEO_PART * 3]).unwrap();
        assert_eq!(control.clone().into_parts().collect::<Vec<_>>(), vec![control]);
    }

    #[test]
    fn long_video_packets_go_out_in_parts() {
        let payload: Vec<u8> = (0..VIDEO_PART * 2 + 100).map(|index| index as u8).collect();
        let parts: Vec<Frame> = Frame::new(Channel::Video, payload.clone()).unwrap().into_parts().collect();
        assert_eq!(
            parts.iter().map(|part| (part.channel, part.payload.len())).collect::<Vec<_>>(),
            vec![(Channel::VideoPart, VIDEO_PART), (Channel::VideoPart, VIDEO_PART), (Channel::Video, 100)]
        );
        assert_eq!(parts.iter().flat_map(|part| part.payload.to_vec()).collect::<Vec<_>>(), payload);
        // A whole number of parts still ends in a `video` frame that isn't empty.
        let even: Vec<Frame> = Frame::new(Channel::Video, vec![1u8; VIDEO_PART * 2]).unwrap().into_parts().collect();
        assert_eq!(
            even.iter().map(|part| (part.channel, part.payload.len())).collect::<Vec<_>>(),
            vec![(Channel::VideoPart, VIDEO_PART), (Channel::Video, VIDEO_PART)]
        );
    }

    #[test]
    fn decoder_joins_parts_around_other_frames() {
        let first = Frame::new(Channel::Video, (0..VIDEO_PART * 3 + 5).map(|index| index as u8).collect::<Vec<_>>()).unwrap();
        let second = Frame::new(Channel::Video, vec![2u8; 40]).unwrap();
        let audio = Frame::new(Channel::Audio, vec![3u8; 12]).unwrap();
        let reply = Frame::new(Channel::Control, &[0xA1, 0x12, 0xA0][..]).unwrap();
        let mut wire = Vec::new();
        for (index, part) in first.clone().into_parts().enumerate() {
            wire.extend(part.encode());
            // Other channels' frames come between the parts.
            wire.extend(if index % 2 == 0 { audio.encode() } else { reply.encode() });
        }
        wire.extend(second.encode());
        let mut decoder = host();
        let mut decoded = Vec::new();
        for chunk in wire.chunks(1000) {
            decoder.push(chunk);
            while let Some(frame) = decoder.next_frame().unwrap() {
                decoded.push(frame);
            }
        }
        let videos: Vec<&Frame> = decoded.iter().filter(|frame| frame.channel == Channel::Video).collect();
        assert_eq!(videos, vec![&first, &second]);
        assert_eq!(decoded.iter().filter(|frame| **frame == audio).count(), 2);
        assert_eq!(decoded.iter().filter(|frame| **frame == reply).count(), 2);
        assert!(decoded.iter().all(|frame| frame.channel != Channel::VideoPart));
    }

    #[test]
    fn wire_frames_come_unjoined() {
        let frame = Frame::new(Channel::Video, vec![5u8; VIDEO_PART + 1]).unwrap();
        let mut decoder = host();
        frame.clone().into_parts().for_each(|part| decoder.push(&part.encode()));
        assert_eq!(decoder.next_wire_frame().unwrap().map(|part| part.channel), Some(Channel::VideoPart));
        assert_eq!(decoder.next_wire_frame().unwrap().map(|part| part.payload.len()), Some(1));
        let part = Frame::new(Channel::VideoPart, vec![5u8; 10]).unwrap();
        assert_eq!(Frame::decode_exact(&part.encode(), Peer::Host).unwrap(), part);
    }

    #[test]
    fn joined_parts_stop_at_the_packet_limit() {
        let mut decoder = host();
        let part = Frame::new(Channel::VideoPart, vec![0u8; MAX_VIDEO_PART]).unwrap().encode();
        for _ in 0..MAX_PAYLOAD / MAX_VIDEO_PART {
            decoder.push(&part);
            assert_eq!(decoder.next_frame(), Ok(None));
        }
        // The packet is full: one more byte is refused at the header.
        decoder.push(&header(0x02, 1));
        assert_eq!(decoder.next_frame(), Err(Error::Oversize { channel: Channel::Video, length: MAX_PAYLOAD + 1 }));
    }

    #[test]
    fn datagram_round_trips() {
        let datagram = Datagram { channel: Channel::Audio, sequence: 0x0102_0304, payload: Bytes::from_static(b"op") };
        let bytes = datagram.encode();
        assert_eq!(bytes, vec![0x03, 1, 2, 3, 4, b'o', b'p']);
        assert_eq!(Datagram::decode(Bytes::from(bytes)).unwrap(), datagram);
        assert_eq!(Datagram::decode(Bytes::from_static(&[3, 0, 0])), Err(Error::Truncated));
        assert_eq!(Datagram::decode(Bytes::from_static(&[0x0B, 0, 0, 0, 0])), Err(Error::UnknownChannel(0x0B)));
    }

    #[test]
    fn datagrams_carry_only_audio_and_input() {
        assert!(Datagram::decode(Bytes::from_static(&[0x04, 0, 0, 0, 0, 1])).is_ok());
        for channel in [Channel::Control, Channel::Video, Channel::Blob, Channel::Ping, Channel::Report, Channel::VideoPart, Channel::Tunnel] {
            let bytes = Bytes::from(vec![channel as u8, 0, 0, 0, 0]);
            assert_eq!(Datagram::decode(bytes), Err(Error::UnexpectedChannel(channel)));
        }
        let long = [&[0x04, 0, 0, 0, 0][..], &[0u8; MAX_INPUT + 1]].concat();
        assert_eq!(
            Datagram::decode(Bytes::from(long)),
            Err(Error::Oversize { channel: Channel::Input, length: MAX_INPUT + 1 })
        );
    }

    #[test]
    fn sequence_order_wraps() {
        assert!(is_newer(2, 1));
        assert!(!is_newer(1, 1));
        assert!(!is_newer(1, 2));
        assert!(is_newer(0, u32::MAX));
    }

    #[test]
    fn large_compressible_control_frames_are_deflated() {
        let frame = Frame::new(Channel::Control, vec![b'a'; 300]).unwrap();
        let wire = frame.encode();
        assert_eq!(wire[0], 0x01 | DEFLATE_FLAG);
        assert!(wire.len() < HEADER_LEN + 300);
        assert_eq!(Frame::decode_exact(&wire, Peer::Client).unwrap(), frame);
    }

    #[test]
    fn small_incompressible_and_other_frames_stay_plain() {
        assert_eq!(Frame::new(Channel::Control, vec![b'a'; 255]).unwrap().encode()[0], 0x01);
        let mut state = 0x9E37_79B9u32;
        let noise: Vec<u8> = (0..300)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();
        assert_eq!(Frame::new(Channel::Control, noise).unwrap().encode()[0], 0x01);
        assert_eq!(Frame::new(Channel::Video, vec![0u8; 1000]).unwrap().encode()[0], 0x02);
    }

    #[test]
    fn deflated_payloads_must_inflate() {
        let mut decoder = client();
        decoder.push(&[0x81, 0, 0, 0, 3, 0xFF, 0xFF, 0xFF]);
        assert_eq!(decoder.next_frame(), Err(Error::Malformed(Channel::Control)));
    }

    #[test]
    fn only_control_frames_carry_the_deflate_flag() {
        for channel in [Channel::Video, Channel::VideoPart, Channel::Audio, Channel::Blob, Channel::Ping, Channel::Bottle] {
            let raw = channel as u8 | DEFLATE_FLAG;
            assert_eq!(at_header(Peer::Host, raw, 8), Err(Error::UnknownChannel(raw)));
        }
        assert_eq!(at_header(Peer::Client, 0x84, 10), Err(Error::UnknownChannel(0x84)));
        // A deflated video frame that would inflate is refused all the same.
        let wire = deflate(&[0u8; 1000]);
        let bytes = [&header(0x82, wire.len())[..], &wire].concat();
        assert_eq!(Frame::decode_exact(&bytes, Peer::Host), Err(Error::UnknownChannel(0x82)));
    }

    #[test]
    fn inflated_payloads_stop_at_the_control_limit() {
        let bomb = |length: usize| {
            let wire = deflate(&vec![0u8; length]);
            [&header(0x01 | DEFLATE_FLAG, wire.len())[..], &wire].concat()
        };
        let mut decoder = client();
        decoder.push(&bomb(MAX_ADMISSION_CONTROL + 1));
        assert_eq!(
            decoder.next_frame(),
            Err(Error::Oversize { channel: Channel::Control, length: MAX_ADMISSION_CONTROL + 1 })
        );
        let mut decoder = client();
        decoder.push(&bomb(MAX_ADMISSION_CONTROL));
        assert_eq!(decoder.next_frame().unwrap().map(|frame| frame.payload.len()), Some(MAX_ADMISSION_CONTROL));
        // However far it would go on, no more than a byte past the limit is produced.
        let mut decoder = host();
        decoder.push(&bomb(MAX_PAYLOAD));
        assert_eq!(
            decoder.next_frame(),
            Err(Error::Oversize { channel: Channel::Control, length: MAX_HOST_CONTROL + 1 })
        );
    }

    #[test]
    fn datagrams_never_carry_the_deflate_flag() {
        assert_eq!(Datagram::decode(Bytes::from_static(&[0x81, 0, 0, 0, 0])), Err(Error::UnknownChannel(0x81)));
    }
}
