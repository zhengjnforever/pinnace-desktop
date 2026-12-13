use std::collections::VecDeque;
use std::ffi::c_int;
use std::ptr;
use std::slice;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow, bail};
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use pinnace_ffi::codec::{VIDEO_HEADER_LEN, VideoHeader};

#[repr(C)]
struct PinnaceVideoDecoder {
    _private: [u8; 0],
}

#[repr(C)]
struct PinnaceAudioDecoder {
    _private: [u8; 0],
}

unsafe extern "C" {
    fn pinnace_video_decoder_new(prefer_hw: c_int) -> *mut PinnaceVideoDecoder;
    fn pinnace_video_decoder_is_hw(dec: *const PinnaceVideoDecoder) -> c_int;
    fn pinnace_video_decoder_decode(
        dec: *mut PinnaceVideoDecoder,
        annexb_data: *const u8,
        len: usize,
        out_rgba: *mut *const u8,
        out_w: *mut c_int,
        out_h: *mut c_int,
        out_rgba_len: *mut usize,
    ) -> c_int;
    fn pinnace_video_decoder_free(dec: *mut PinnaceVideoDecoder);

    fn pinnace_audio_decoder_new() -> *mut PinnaceAudioDecoder;
    fn pinnace_audio_decoder_sample_rate(dec: *const PinnaceAudioDecoder) -> c_int;
    fn pinnace_audio_decoder_frame_size(dec: *const PinnaceAudioDecoder) -> c_int;
    fn pinnace_audio_decoder_channels(dec: *const PinnaceAudioDecoder) -> c_int;
    fn pinnace_audio_decoder_reset(dec: *mut PinnaceAudioDecoder);
    fn pinnace_audio_decoder_decode(
        dec: *mut PinnaceAudioDecoder,
        data: *const u8,
        len: usize,
        out_pcm: *mut *const f32,
        out_samples: *mut usize,
    ) -> c_int;
    fn pinnace_audio_decoder_free(dec: *mut PinnaceAudioDecoder);
}

#[derive(Debug, Clone)]
pub struct DecodedFrame {
    pub rgba: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub sequence: u32,
}

#[derive(Debug, Clone)]
pub struct ParsedVideoPacket {
    pub header: VideoHeader,
    pub annexb: Vec<u8>,
}

/// Parses a Pinnace video frame payload (`13-byte header + u32-length-prefixed NAL units`)
/// and converts the NAL units into Annex-B (`00 00 00 01` start codes) for FFmpeg HEVC decoding.
pub fn parse_video_packet(payload: &[u8]) -> Result<ParsedVideoPacket> {
    if payload.len() <= VIDEO_HEADER_LEN {
        bail!("video packet too short ({} bytes)", payload.len());
    }
    let header = VideoHeader::decode(&payload[..VIDEO_HEADER_LEN])
        .ok_or_else(|| anyhow!("invalid video packet header"))?;

    let units = &payload[VIDEO_HEADER_LEN..];
    let mut offset = 0usize;
    let mut annexb = Vec::with_capacity(units.len());
    let mut count = 0usize;

    while offset < units.len() {
        if units.len() - offset < 4 {
            bail!("truncated NAL unit length at offset {offset}");
        }
        let nal_len = u32::from_be_bytes([
            units[offset],
            units[offset + 1],
            units[offset + 2],
            units[offset + 3],
        ]) as usize;
        offset += 4;
        if nal_len == 0 || units.len() - offset < nal_len {
            bail!("invalid NAL unit length {nal_len} at offset {offset}");
        }
        annexb.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        annexb.extend_from_slice(&units[offset..offset + nal_len]);
        offset += nal_len;
        count += 1;
    }

    if count == 0 {
        bail!("video packet contains no NAL units");
    }

    Ok(ParsedVideoPacket { header, annexb })
}

pub struct VideoDecoder {
    raw: *mut PinnaceVideoDecoder,
}

// SAFETY: PinnaceVideoDecoder is only mutated via &mut self and never shared across threads concurrently.
unsafe impl Send for VideoDecoder {}

impl VideoDecoder {
    pub fn new(prefer_hw: bool) -> Result<Self> {
        let raw = unsafe { pinnace_video_decoder_new(c_int::from(prefer_hw)) };
        if raw.is_null() {
            bail!("failed to initialize FFmpeg HEVC decoder");
        }
        Ok(Self { raw })
    }

    pub fn is_hw(&self) -> bool {
        unsafe { pinnace_video_decoder_is_hw(self.raw) != 0 }
    }

    pub fn decode(&mut self, annexb: &[u8], sequence: u32) -> Result<Option<DecodedFrame>> {
        if annexb.is_empty() {
            return Ok(None);
        }
        let mut out_ptr: *const u8 = ptr::null();
        let mut out_w: c_int = 0;
        let mut out_h: c_int = 0;
        let mut out_len: usize = 0;

        let ret = unsafe {
            pinnace_video_decoder_decode(
                self.raw,
                annexb.as_ptr(),
                annexb.len(),
                &mut out_ptr,
                &mut out_w,
                &mut out_h,
                &mut out_len,
            )
        };

        if ret < 0 {
            bail!("HEVC decode error: {ret}");
        }
        if ret == 0 || out_ptr.is_null() || out_w <= 0 || out_h <= 0 || out_len == 0 {
            return Ok(None);
        }

        let rgba = unsafe { slice::from_raw_parts(out_ptr, out_len) }.to_vec();
        Ok(Some(DecodedFrame {
            rgba,
            width: out_w as u32,
            height: out_h as u32,
            sequence,
        }))
    }
}

impl Drop for VideoDecoder {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { pinnace_video_decoder_free(self.raw) };
            self.raw = ptr::null_mut();
        }
    }
}

pub struct AudioDecoder {
    raw: *mut PinnaceAudioDecoder,
}

// SAFETY: PinnaceAudioDecoder is only mutated via &mut self.
unsafe impl Send for AudioDecoder {}

impl AudioDecoder {
    pub fn new() -> Result<Self> {
        let raw = unsafe { pinnace_audio_decoder_new() };
        if raw.is_null() {
            bail!("failed to initialize FFmpeg AAC-ELD audio decoder");
        }
        Ok(Self { raw })
    }

    pub fn sample_rate(&self) -> i32 {
        unsafe { pinnace_audio_decoder_sample_rate(self.raw) }
    }

    pub fn frame_size(&self) -> i32 {
        unsafe { pinnace_audio_decoder_frame_size(self.raw) }
    }

    pub fn channels(&self) -> i32 {
        unsafe { pinnace_audio_decoder_channels(self.raw) }
    }

    pub fn reset(&mut self) {
        unsafe { pinnace_audio_decoder_reset(self.raw) };
    }

    pub fn decode(&mut self, data: &[u8]) -> Result<Option<Vec<f32>>> {
        if data.is_empty() {
            self.reset();
            return Ok(None);
        }
        let mut out_ptr: *const f32 = ptr::null();
        let mut out_samples: usize = 0;
        let ret = unsafe {
            pinnace_audio_decoder_decode(self.raw, data.as_ptr(), data.len(), &mut out_ptr, &mut out_samples)
        };
        if ret < 0 {
            bail!("AAC-ELD decode error: {ret}");
        }
        if ret == 0 || out_ptr.is_null() || out_samples == 0 {
            return Ok(None);
        }
        let pcm = unsafe { slice::from_raw_parts(out_ptr, out_samples) }.to_vec();
        Ok(Some(pcm))
    }
}

impl Drop for AudioDecoder {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { pinnace_audio_decoder_free(self.raw) };
            self.raw = ptr::null_mut();
        }
    }
}

/// Low-latency 48kHz stereo f32 audio player backed by `cpal`.
pub struct AudioPlayer {
    queue: Arc<Mutex<VecDeque<f32>>>,
    _stream: Option<cpal::Stream>,
}

// Keep at most ~100ms of stereo 48kHz audio queued to prevent latency buildup.
const MAX_QUEUED_SAMPLES: usize = 48_000 * 2 / 10;

impl AudioPlayer {
    pub fn new() -> Self {
        let queue = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_QUEUED_SAMPLES)));
        let stream = Self::open_stream(Arc::clone(&queue))
            .map_err(|e| tracing::warn!("audio output unavailable: {e}"))
            .ok();
        Self { queue, _stream: stream }
    }

    fn open_stream(queue: Arc<Mutex<VecDeque<f32>>>) -> Result<cpal::Stream> {
        let host = cpal::default_host();
        let device = host.default_output_device().context("no default output audio device")?;
        let supported = device.default_output_config().context("failed to query default output config")?;
        let channels = supported.channels() as usize;
        let dev_rate = supported.sample_rate().0;
        let config: cpal::StreamConfig = supported.into();

        let err_fn = |err| tracing::warn!("cpal output stream error: {err}");

        let stream = device.build_output_stream(
            &config,
            move |data: &mut [f32], _: &cpal::OutputCallbackInfo| {
                let Ok(mut q) = queue.lock() else {
                    data.fill(0.0);
                    return;
                };
                if dev_rate == 48_000 && channels == 2 {
                    for sample in data.iter_mut() {
                        *sample = q.pop_front().unwrap_or(0.0);
                    }
                } else {
                    // Simple nearest/linear playback fallback for non-48kHz or non-stereo devices.
                    let frames = data.len() / channels.max(1);
                    let ratio = 48_000.0 / (dev_rate.max(1) as f64);
                    let mut acc = 0.0f64;
                    let mut last_l = 0.0f32;
                    let mut last_r = 0.0f32;
                    for f in 0..frames {
                        acc += ratio;
                        while acc >= 1.0 {
                            acc -= 1.0;
                            last_l = q.pop_front().unwrap_or(0.0);
                            last_r = q.pop_front().unwrap_or(0.0);
                        }
                        let base = f * channels;
                        if channels == 1 {
                            data[base] = (last_l + last_r) * 0.5;
                        } else {
                            data[base] = last_l;
                            data[base + 1] = last_r;
                            for c in 2..channels {
                                data[base + c] = 0.0;
                            }
                        }
                    }
                }
            },
            err_fn,
            None,
        )?;
        stream.play()?;
        Ok(stream)
    }

    pub fn push(&self, samples: &[f32]) {
        if let Ok(mut q) = self.queue.lock() {
            q.extend(samples.iter().copied());
            if q.len() > MAX_QUEUED_SAMPLES {
                let drop_count = q.len() - MAX_QUEUED_SAMPLES;
                // Keep stereo alignment
                let aligned = drop_count - (drop_count % 2);
                q.drain(..aligned);
            }
        }
    }

    pub fn clear(&self) {
        if let Ok(mut q) = self.queue.lock() {
            q.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hevc_decoder_initializes() {
        let dec = VideoDecoder::new(true).expect("HEVC decoder should initialize");
        let _hw = dec.is_hw();
    }

    #[test]
    fn aac_eld_decoder_initializes_48k_stereo() {
        let dec = AudioDecoder::new().expect("AAC-ELD decoder should initialize");
        assert_eq!(dec.sample_rate(), 48_000);
        assert_eq!(dec.channels(), 2);
        // FFmpeg reports 480 when ASC frameLengthFlag=1 is parsed
        let fs = dec.frame_size();
        assert!(fs == 480 || fs == 0, "unexpected AAC-ELD frame_size: {fs}");
    }

    #[test]
    fn parse_video_packet_converts_avcc_to_annexb() {
        let header = VideoHeader { keyframe: true, sequence: 42, sent_at: 123_456 };
        let mut payload = header.encode();
        payload.extend_from_slice(&3u32.to_be_bytes());
        payload.extend_from_slice(&[0x40, 0x01, 0xAA]);
        payload.extend_from_slice(&2u32.to_be_bytes());
        payload.extend_from_slice(&[0x42, 0x01]);

        let parsed = parse_video_packet(&payload).expect("valid video packet");
        assert_eq!(parsed.header, header);
        assert_eq!(parsed.annexb, vec![0, 0, 0, 1, 0x40, 0x01, 0xAA, 0, 0, 0, 1, 0x42, 0x01]);
    }

    #[test]
    fn parse_video_packet_rejects_malformed() {
        let header = VideoHeader { keyframe: false, sequence: 1, sent_at: 0 };
        let mut payload = header.encode();
        // Truncated length
        payload.extend_from_slice(&[0x00, 0x00]);
        assert!(parse_video_packet(&payload).is_err());

        // Zero-length NAL
        let mut payload2 = header.encode();
        payload2.extend_from_slice(&0u32.to_be_bytes());
        assert!(parse_video_packet(&payload2).is_err());
    }
}
