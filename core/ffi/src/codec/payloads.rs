//! The binary payloads: input events (section 8), attachments (section 8), video packets (section 7) and receiver
//! reports (section 5.3). Each has one encoding, and decoding refuses anything else.

use pinnace_core::wire::{MAX_TUNNEL_DATA, REPORT_LEN};

/// Where a scroll falls in a trackpad-style gesture. Apps scroll smoothly and rubber-band only with phased events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, uniffi::Enum)]
#[repr(u8)]
pub enum ScrollGesturePhase {
    Began = 0,
    Changed = 1,
    Ended = 2,
    /// The glide after a flick. The phone sends only `MomentumBegan`, with the velocity, and `MomentumEnded` when a
    /// touch catches the glide; the host runs it in between, keeping 0.998 of the velocity every millisecond as
    /// UIScrollView does, and ends it once it slows to a stop.
    MomentumBegan = 3,
    Momentum = 4,
    MomentumEnded = 5,
}

impl ScrollGesturePhase {
    fn from_byte(byte: u8) -> Option<Self> {
        use ScrollGesturePhase::*;
        [Began, Changed, Ended, MomentumBegan, Momentum, MomentumEnded].into_iter().find(|phase| *phase as u8 == byte)
    }
}

/// Where a magnify falls in a pinch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, uniffi::Enum)]
#[repr(u8)]
pub enum MagnifyPhase {
    Began = 0,
    Changed = 1,
    Ended = 2,
}

impl MagnifyPhase {
    fn from_byte(byte: u8) -> Option<Self> {
        use MagnifyPhase::*;
        [Began, Changed, Ended].into_iter().find(|phase| *phase as u8 == byte)
    }
}

const POINTER: u8 = 0x01;
const SCROLL: u8 = 0x02;
const MAGNIFY: u8 = 0x03;
const KEY: u8 = 0x04;

/// One input event, client to host: `[kind: u8]` and its fields, floats as big-endian single precision. Places are
/// fractions of the session's display, 0 at its top-left to 1 at its bottom-right.
#[derive(Debug, Clone, Copy, PartialEq, uniffi::Enum)]
pub enum InputEvent {
    /// `buttons`: bit 0 left, bit 1 right, bit 2 middle.
    Pointer { x: f64, y: f64, buttons: u8 },
    Scroll { x: f64, y: f64, dx: f64, dy: f64, phase: ScrollGesturePhase },
    Magnify { x: f64, y: f64, amount: f64, phase: MagnifyPhase },
    /// `keysym` is an X11 keysym.
    Key { keysym: u32, down: bool },
}

#[uniffi::export]
impl InputEvent {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(18);
        let floats = |kind: u8, values: &[f64], bytes: &mut Vec<u8>| {
            bytes.push(kind);
            values.iter().for_each(|value| bytes.extend_from_slice(&(*value as f32).to_be_bytes()));
        };
        match *self {
            InputEvent::Pointer { x, y, buttons } => {
                floats(POINTER, &[x, y], &mut bytes);
                bytes.push(buttons);
            }
            InputEvent::Scroll { x, y, dx, dy, phase } => {
                floats(SCROLL, &[x, y, dx, dy], &mut bytes);
                bytes.push(phase as u8);
            }
            InputEvent::Magnify { x, y, amount, phase } => {
                floats(MAGNIFY, &[x, y, amount], &mut bytes);
                bytes.push(phase as u8);
            }
            InputEvent::Key { keysym, down } => {
                bytes.push(KEY);
                bytes.extend_from_slice(&keysym.to_be_bytes());
                bytes.push(u8::from(down));
            }
        }
        bytes
    }
}

impl InputEvent {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (&kind, body) = bytes.split_first()?;
        let float = |offset: usize| f64::from(f32::from_be_bytes(body[offset..offset + 4].try_into().unwrap()));
        match (kind, body.len()) {
            (POINTER, 9) if body[8] & !0b111 == 0 => Some(InputEvent::Pointer { x: float(0), y: float(4), buttons: body[8] }),
            (SCROLL, 17) => Some(InputEvent::Scroll {
                x: float(0),
                y: float(4),
                dx: float(8),
                dy: float(12),
                phase: ScrollGesturePhase::from_byte(body[16])?,
            }),
            (MAGNIFY, 13) => Some(InputEvent::Magnify {
                x: float(0),
                y: float(4),
                amount: float(8),
                phase: MagnifyPhase::from_byte(body[12])?,
            }),
            (KEY, 5) if body[4] <= 1 => {
                Some(InputEvent::Key { keysym: u32::from_be_bytes(body[0..4].try_into().unwrap()), down: body[4] == 1 })
            }
            _ => None,
        }
    }
}

/// An attachment, on the blob channel as `[kind: u8][key: u16 length, UTF-8][data]`. Large and sent once, so they
/// stay off the control channel.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum Blob {
    /// An app's icon as PNG, keyed by its bundle path.
    AppIcon { path: String, png: Vec<u8> },
    /// A window's contents as JPEG, keyed by its window ID in decimal.
    WindowThumbnail { id: u32, jpeg: Vec<u8> },
    /// The host's main display as JPEG, empty when it can't be captured; its key is empty.
    Preview { jpeg: Vec<u8> },
    /// A tab of a Touch Bar tab scrubber as JPEG, keyed by its title.
    TouchBarPreview { title: String, jpeg: Vec<u8> },
    /// An image of an agent thread's item, as the file holds it (PNG or JPEG), keyed by the path
    /// `ThreadAction.fetchImage` asked for.
    AgentImage { path: String, data: Vec<u8> },
}

#[uniffi::export]
impl Blob {
    /// A key longer than a u16 counts is cut at the last character that fits.
    pub fn encode(&self) -> Vec<u8> {
        let id;
        let (kind, key, data): (u8, &str, &[u8]) = match self {
            Blob::AppIcon { path, png } => (1, path, png),
            Blob::WindowThumbnail { id: window, jpeg } => {
                id = window.to_string();
                (2, &id, jpeg)
            }
            Blob::Preview { jpeg } => (3, "", jpeg),
            Blob::TouchBarPreview { title, jpeg } => (4, title, jpeg),
            Blob::AgentImage { path, data } => (5, path, data),
        };
        let mut end = key.len().min(usize::from(u16::MAX));
        while !key.is_char_boundary(end) {
            end -= 1;
        }
        let mut bytes = Vec::with_capacity(3 + end + data.len());
        bytes.push(kind);
        bytes.extend_from_slice(&(end as u16).to_be_bytes());
        bytes.extend_from_slice(&key.as_bytes()[..end]);
        bytes.extend_from_slice(data);
        bytes
    }
}

impl Blob {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let [kind, high, low, rest @ ..] = bytes else { return None };
        let key_len = usize::from(u16::from_be_bytes([*high, *low]));
        if rest.len() < key_len {
            return None;
        }
        let (key, data) = rest.split_at(key_len);
        let key = std::str::from_utf8(key).ok()?.to_owned();
        let data = data.to_vec();
        match kind {
            1 => Some(Blob::AppIcon { path: key, png: data }),
            // One form only: "+5" and "007" parse too.
            2 => key
                .parse::<u32>()
                .ok()
                .filter(|id| id.to_string() == key)
                .map(|id| Blob::WindowThumbnail { id, jpeg: data }),
            3 if key.is_empty() => Some(Blob::Preview { jpeg: data }),
            4 => Some(Blob::TouchBarPreview { title: key, jpeg: data }),
            5 => Some(Blob::AgentImage { path: key, data }),
            _ => None,
        }
    }
}

/// How long a video packet's header is: flags, sequence, send time.
pub const VIDEO_HEADER_LEN: usize = 13;

/// What comes before one encoded picture's NAL units: `[flags: u8][sequence: u32][sent_at: u64]`, big-endian. The
/// units follow, each after its u32 length, a keyframe's parameter sets before its picture. Only the header is read
/// and written here: a picture's bytes would be copied one at a time on their way across to the core and back, so
/// the app checks the units where they are.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VideoHeader {
    pub keyframe: bool,
    /// 0 for the first packet a sender sends and one more for each after it, wrapping; the camera starts again at 0 at
    /// each `CaptureWanted` that asks for it. Over QUIC, where each packet takes its own stream, it is how the receiver
    /// puts them back in order.
    pub sequence: u32,
    /// The sender's clock when the picture left the encoder, in microseconds; the two ends' clocks need not agree.
    pub sent_at: u64,
}

#[uniffi::export]
impl VideoHeader {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(VIDEO_HEADER_LEN);
        bytes.push(u8::from(self.keyframe));
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        bytes.extend_from_slice(&self.sent_at.to_be_bytes());
        bytes
    }
}

impl VideoHeader {
    /// Fails unless `bytes` are a header exactly, its flags 0 or 1.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; VIDEO_HEADER_LEN] = bytes.try_into().ok()?;
        (bytes[0] <= 1).then(|| VideoHeader {
            keyframe: bytes[0] == 1,
            sequence: u32::from_be_bytes(bytes[1..5].try_into().unwrap()),
            sent_at: u64::from_be_bytes(bytes[5..13].try_into().unwrap()),
        })
    }
}

/// How video arrived over one reporting interval, client to host once the session is ready:
/// `[bytes: u64][milliseconds: u32][queue_delay: u32][capacity: u64]`, big-endian. Telemetry rather than a request, so
/// it is binary on its own channel, not CBOR.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ReceiverReport {
    pub bytes: super::Integer,
    pub milliseconds: super::Integer,
    /// How much later than the quickest recent frame the quickest frame of the interval arrived, in milliseconds: the
    /// network's delay beyond the quickest it has been. A frame late on its own, held up by Wi-Fi or by the frame before
    /// it, is jitter that the next one makes up; a queue makes every frame late.
    pub queue_delay: super::Integer,
    /// The link's speed seen in the interval's largest frame, in bits per second: its bytes over the time they took to
    /// arrive once they had started. Absent without a frame large enough to tell, 0 on the wire.
    pub capacity: Option<super::Integer>,
}

#[uniffi::export]
impl ReceiverReport {
    /// Each value is clamped to its field: a negative one is 0.
    pub fn encode(&self) -> Vec<u8> {
        let wide = |value: super::Integer| u64::try_from(value.0).unwrap_or(0);
        let narrow = |value: super::Integer| u32::try_from(value.0.max(0)).unwrap_or(u32::MAX);
        let mut bytes = Vec::with_capacity(REPORT_LEN);
        bytes.extend_from_slice(&wide(self.bytes).to_be_bytes());
        bytes.extend_from_slice(&narrow(self.milliseconds).to_be_bytes());
        bytes.extend_from_slice(&narrow(self.queue_delay).to_be_bytes());
        bytes.extend_from_slice(&self.capacity.map_or(0, wide).to_be_bytes());
        bytes
    }
}

impl ReceiverReport {
    /// Values past what an `Integer` holds are clamped to its largest.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; REPORT_LEN] = bytes.try_into().ok()?;
        let wide = |range: std::ops::Range<usize>| {
            super::Integer(i64::try_from(u64::from_be_bytes(bytes[range].try_into().unwrap())).unwrap_or(i64::MAX))
        };
        let narrow = |range: std::ops::Range<usize>| {
            super::Integer(i64::from(u32::from_be_bytes(bytes[range].try_into().unwrap())))
        };
        let capacity = wide(16..24);
        Some(ReceiverReport {
            bytes: wide(0..8),
            milliseconds: narrow(8..12),
            queue_delay: narrow(12..16),
            capacity: (capacity.0 != 0).then_some(capacity),
        })
    }
}

/// One step of a relayed TCP connection on the tunnel channel (section 8): `[stream: u32][op: u8][body]`. The host
/// numbers the streams and opens them; either end sends data and closes.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum TunnelMessage {
    /// Host to client: dial `port` of the client's own device for `stream`. Body `[port: u16]`.
    Open { stream: u32, port: u16 },
    /// Bytes of `stream`, 1 to `MAX_TUNNEL_DATA` of them.
    Data { stream: u32, bytes: Vec<u8> },
    /// `stream` ended at the sender, both ways. Empty body.
    Close { stream: u32 },
}

#[uniffi::export]
impl TunnelMessage {
    pub fn encode(&self) -> Vec<u8> {
        let (stream, op, body): (u32, u8, &[u8]) = match self {
            TunnelMessage::Open { stream, port } => (*stream, 1, &port.to_be_bytes()),
            TunnelMessage::Data { stream, bytes } => (*stream, 2, bytes),
            TunnelMessage::Close { stream } => (*stream, 3, &[]),
        };
        [&stream.to_be_bytes()[..], &[op], body].concat()
    }
}

impl TunnelMessage {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let [a, b, c, d, op, body @ ..] = bytes else { return None };
        let stream = u32::from_be_bytes([*a, *b, *c, *d]);
        match (op, body) {
            (1, [high, low]) => Some(TunnelMessage::Open { stream, port: u16::from_be_bytes([*high, *low]) }),
            (2, body) if (1..=MAX_TUNNEL_DATA).contains(&body.len()) => {
                Some(TunnelMessage::Data { stream, bytes: body.to_vec() })
            }
            (3, []) => Some(TunnelMessage::Close { stream }),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointer_layout() {
        let event = InputEvent::Pointer { x: 0.5, y: 1.0, buttons: 0b101 };
        let bytes = event.encode();
        assert_eq!(bytes, vec![0x01, 0x3F, 0x00, 0x00, 0x00, 0x3F, 0x80, 0x00, 0x00, 0x05]);
        assert_eq!(InputEvent::decode(&bytes), Some(event));
    }

    #[test]
    fn every_kind_round_trips() {
        let events = [
            InputEvent::Pointer { x: 0.25, y: 0.75, buttons: 1 },
            InputEvent::Scroll { x: 0.125, y: 0.25, dx: -3.5, dy: 12.0, phase: ScrollGesturePhase::MomentumEnded },
            InputEvent::Scroll { x: 0.0, y: 0.0, dx: 0.0, dy: 0.0, phase: ScrollGesturePhase::Began },
            InputEvent::Magnify { x: 0.5, y: 0.5, amount: 0.0625, phase: MagnifyPhase::Changed },
            InputEvent::Key { keysym: 0xFF0D, down: true },
            InputEvent::Key { keysym: 0x61, down: false },
        ];
        for event in events {
            assert_eq!(InputEvent::decode(&event.encode()), Some(event));
        }
    }

    #[test]
    fn input_refuses_bad_payloads() {
        assert_eq!(InputEvent::Key { keysym: 0xFF0D, down: true }.encode(), vec![0x04, 0, 0, 0xFF, 0x0D, 1]);
        assert_eq!(InputEvent::decode(&[0x04, 0, 0, 0, 0x61, 2]), None);
        assert_eq!(InputEvent::decode(&[]), None);
        assert_eq!(InputEvent::decode(&[0x05, 0]), None);
        assert_eq!(InputEvent::decode(&[0x01, 0, 0]), None);
        assert_eq!(InputEvent::decode(&[0x04, 0, 0, 0, 0, 0, 0]), None);
        assert_eq!(InputEvent::decode(&[0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0b1000]), None);
        let mut magnify = InputEvent::Magnify { x: 0.0, y: 0.0, amount: 1.0, phase: MagnifyPhase::Ended }.encode();
        magnify[13] = 3;
        assert_eq!(InputEvent::decode(&magnify), None);
        let mut scroll =
            InputEvent::Scroll { x: 0.0, y: 0.0, dx: 0.0, dy: 0.0, phase: ScrollGesturePhase::Ended }.encode();
        scroll[17] = 6;
        assert_eq!(InputEvent::decode(&scroll), None);
    }

    #[test]
    fn blob_layout() {
        let blob = Blob::AppIcon { path: "/A.app".into(), png: vec![0x89, 0x50] };
        let bytes = blob.encode();
        assert_eq!(bytes, [&[0x01, 0x00, 0x06][..], b"/A.app", &[0x89, 0x50]].concat());
        assert_eq!(Blob::decode(&bytes), Some(blob));
        for blob in [
            Blob::AppIcon { path: "/System/Applications/备忘录.app".into(), png: b"png".to_vec() },
            Blob::WindowThumbnail { id: 4242, jpeg: b"jpeg".to_vec() },
            Blob::Preview { jpeg: Vec::new() },
            Blob::TouchBarPreview { title: "Tab".into(), jpeg: b"jpeg".to_vec() },
            Blob::AgentImage { path: "/tmp/a.png".into(), data: b"png".to_vec() },
        ] {
            assert_eq!(Blob::decode(&blob.encode()), Some(blob));
        }
    }

    #[test]
    fn blob_refuses_bad_payloads() {
        assert_eq!(Blob::decode(&[0x01, 0x00]), None);
        assert_eq!(Blob::decode(&[0x01, 0x00, 0x05, b'a']), None);
        assert_eq!(Blob::decode(&[0x06, 0x00, 0x00]), None);
        assert_eq!(Blob::decode(&[0x02, 0x00, 0x01, 0xFF]), None);
        let with_key = |kind: u8, key: &[u8]| Blob::decode(&[&[kind, 0, key.len() as u8][..], key].concat());
        assert_eq!(with_key(0x02, b"007"), None);
        assert_eq!(with_key(0x02, b"+5"), None);
        assert_eq!(with_key(0x03, b"a"), None);
        let long = Blob::AppIcon { path: format!("{}é", "a".repeat(65534)), png: Vec::new() };
        assert_eq!(&long.encode()[..3], &[0x01, 0xFF, 0xFE]);
    }

    #[test]
    fn video_header_round_trips_and_refuses_bad_flags_and_lengths() {
        let header = VideoHeader { keyframe: true, sequence: 7, sent_at: 99 };
        let bytes = header.encode();
        assert_eq!(bytes, [1, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 99]);
        assert_eq!(VideoHeader::decode(&bytes), Some(header));
        assert_eq!(VideoHeader::decode(&bytes[..12]), None);
        assert_eq!(VideoHeader::decode(&[&bytes[..], &[0]].concat()), None);
        let mut flagged = bytes.clone();
        flagged[0] = 0x81;
        assert_eq!(VideoHeader::decode(&flagged), None);
    }

    #[test]
    fn report_round_trips_and_clamps() {
        use super::super::Integer;
        let report = ReceiverReport {
            bytes: Integer(120_000),
            milliseconds: Integer(250),
            queue_delay: Integer(4),
            capacity: Some(Integer(180_000_000)),
        };
        assert_eq!(
            report.encode(),
            [0, 0, 0, 0, 0, 1, 0xD4, 0xC0, 0, 0, 0, 0xFA, 0, 0, 0, 4, 0, 0, 0, 0, 0x0A, 0xBA, 0x95, 0x00]
        );
        assert_eq!(ReceiverReport::decode(&report.encode()), Some(report));
        let report =
            ReceiverReport { bytes: Integer(1_000), milliseconds: Integer(500), queue_delay: Integer(3), capacity: None };
        assert_eq!(report.encode()[16..], [0; 8]);
        assert_eq!(ReceiverReport::decode(&report.encode()), Some(report));
        let clamped = ReceiverReport {
            bytes: Integer(-5),
            milliseconds: Integer(i64::MAX),
            queue_delay: Integer(0),
            capacity: Some(Integer(8)),
        };
        assert_eq!(
            ReceiverReport::decode(&clamped.encode()),
            Some(ReceiverReport {
                bytes: Integer(0),
                milliseconds: Integer(i64::from(u32::MAX)),
                queue_delay: Integer(0),
                capacity: Some(Integer(8))
            })
        );
        assert_eq!(ReceiverReport::decode(&[0; 23]), None);
        assert_eq!(ReceiverReport::decode(&[0; 25]), None);
    }

    #[test]
    fn tunnel_layout() {
        let open = TunnelMessage::Open { stream: 0x0102_0304, port: 49152 };
        assert_eq!(open.encode(), vec![1, 2, 3, 4, 1, 0xC0, 0x00]);
        let data = TunnelMessage::Data { stream: 7, bytes: b"pair".to_vec() };
        assert_eq!(data.encode(), vec![0, 0, 0, 7, 2, b'p', b'a', b'i', b'r']);
        let close = TunnelMessage::Close { stream: 7 };
        assert_eq!(close.encode(), vec![0, 0, 0, 7, 3]);
        for message in [open, data, close] {
            assert_eq!(TunnelMessage::decode(&message.encode()), Some(message));
        }
    }

    #[test]
    fn tunnel_refuses_bad_payloads() {
        assert_eq!(TunnelMessage::decode(&[0, 0, 0, 1]), None);
        assert_eq!(TunnelMessage::decode(&[0, 0, 0, 1, 1, 0xC0]), None);
        assert_eq!(TunnelMessage::decode(&[0, 0, 0, 1, 2]), None);
        assert_eq!(TunnelMessage::decode(&[0, 0, 0, 1, 3, 0]), None);
        assert_eq!(TunnelMessage::decode(&[0, 0, 0, 1, 4]), None);
        let oversize = [&[0, 0, 0, 1, 2][..], &vec![0; MAX_TUNNEL_DATA + 1]].concat();
        assert_eq!(TunnelMessage::decode(&oversize), None);
    }
}
