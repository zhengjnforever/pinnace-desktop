//! Tailscale `ts2021` `controlbase` transport (`Noise_IK_25519_ChaChaPoly_BLAKE2s` + framed records).
//!
//! Matches `tailscale.com/control/controlbase`:
//! - Prologue: `"Tailscale Control Protocol v<version>"`
//! - Client initiation: 5-byte header `[version_be_u16, 0x01, 0x00, 0x60]` + 96-byte payload (101 bytes total)
//! - Server response: 3-byte header `[0x02, 0x00, 0x30]` + 48-byte payload (51 bytes total)
//! - Data records: 3-byte header `[0x04, ciphertext_len_be_u16]` + ciphertext (`maxPlaintext = 4077`),
//!   AEAD nonce `[0, 0, 0, 0, counter_be_u64]`, empty AAD.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use super::Error;
use super::keys::{PrivateKey, aead_open, aead_seal, hash_blake2s, hkdf2};

const PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
const MSG_TYPE_INITIATION: u8 = 0x01;
const MSG_TYPE_RESPONSE: u8 = 0x02;
const MSG_TYPE_ERROR: u8 = 0x03;
const MSG_TYPE_RECORD: u8 = 0x04;

const INIT_PAYLOAD_LEN: usize = 32 + 48 + 16;
pub const INIT_LEN: usize = 5 + INIT_PAYLOAD_LEN;
const RESP_PAYLOAD_LEN: usize = 32 + 16;
const RECORD_HEADER_LEN: usize = 3;
const MAX_FRAME_LEN: usize = 4096;
const TAG_LEN: usize = 16;
const MAX_PLAINTEXT_LEN: usize = MAX_FRAME_LEN - RECORD_HEADER_LEN - TAG_LEN;

struct SymmetricState {
    h: [u8; 32],
    ck: [u8; 32],
}

impl SymmetricState {
    fn new() -> Self {
        let h = hash_blake2s(&[PROTOCOL_NAME]);
        Self { h, ck: h }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.h = hash_blake2s(&[&self.h, data]);
    }

    fn mix_dh(&mut self, priv_key: &PrivateKey, pub_key: &[u8; 32]) -> Result<[u8; 32], Error> {
        let shared = priv_key.diffie_hellman(pub_key)?;
        let (ck, k) = hkdf2(&self.ck, &shared);
        self.ck = ck;
        Ok(k)
    }

    fn encrypt_and_hash(&mut self, key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let ct = aead_seal(key, [0u8; 12], &self.h, plaintext)?;
        self.mix_hash(&ct);
        Ok(ct)
    }

    fn decrypt_and_hash(&mut self, key: &[u8; 32], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        let pt = aead_open(key, [0u8; 12], &self.h, ciphertext)?;
        self.mix_hash(ciphertext);
        Ok(pt)
    }

    fn split(self) -> ([u8; 32], [u8; 32]) {
        hkdf2(&self.ck, &[])
    }
}

pub struct ClientHandshake {
    state: SymmetricState,
    machine_key: PrivateKey,
    ephemeral_key: PrivateKey,
}

impl ClientHandshake {
    /// Produces the 101-byte initiation message (sent in `X-Tailscale-Handshake`) and the continuation state.
    pub fn initiate(
        machine_key: &PrivateKey,
        control_pub: &[u8; 32],
        protocol_version: u16,
    ) -> Result<([u8; INIT_LEN], Self), Error> {
        let mut state = SymmetricState::new();
        let prologue = format!("Tailscale Control Protocol v{protocol_version}");
        state.mix_hash(prologue.as_bytes());
        state.mix_hash(control_pub);

        let ephemeral = PrivateKey::generate();
        let e_pub = ephemeral.public_bytes();
        state.mix_hash(&e_pub);

        let k_es = state.mix_dh(&ephemeral, control_pub)?;
        let enc_machine_pub = state.encrypt_and_hash(&k_es, &machine_key.public_bytes())?;

        let k_ss = state.mix_dh(machine_key, control_pub)?;
        let tag = state.encrypt_and_hash(&k_ss, &[])?;

        let mut init = [0u8; INIT_LEN];
        init[0..2].copy_from_slice(&protocol_version.to_be_bytes());
        init[2] = MSG_TYPE_INITIATION;
        init[3..5].copy_from_slice(&(INIT_PAYLOAD_LEN as u16).to_be_bytes());
        init[5..37].copy_from_slice(&e_pub);
        init[37..85].copy_from_slice(&enc_machine_pub);
        init[85..101].copy_from_slice(&tag);

        Ok((init, Self { state, machine_key: machine_key.clone(), ephemeral_key: ephemeral }))
    }

    /// Reads the server's 51-byte response (consuming any `preread` bytes left after HTTP 101 headers first)
    /// and transitions into an encrypted `NoiseStream`.
    pub async fn finish<S>(mut self, mut stream: S, preread: Vec<u8>) -> Result<NoiseStream<S>, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut rx_raw = BytesMut::from(preread.as_slice());
        while rx_raw.len() < 3 {
            if stream.read_buf(&mut rx_raw).await? == 0 {
                return Err(Error::Protocol("EOF reading Noise handshake header".into()));
            }
        }
        let msg_type = rx_raw[0];
        let payload_len = u16::from_be_bytes([rx_raw[1], rx_raw[2]]) as usize;
        rx_raw.advance(3);

        while rx_raw.len() < payload_len {
            if stream.read_buf(&mut rx_raw).await? == 0 {
                return Err(Error::Protocol("EOF reading Noise handshake payload".into()));
            }
        }
        let payload = rx_raw.split_to(payload_len);

        if msg_type == MSG_TYPE_ERROR {
            let reason = String::from_utf8_lossy(&payload).into_owned();
            return Err(Error::Protocol(format!("control server refused handshake: {reason}")));
        }
        if msg_type != MSG_TYPE_RESPONSE || payload.len() != RESP_PAYLOAD_LEN {
            return Err(Error::Protocol(format!(
                "unexpected Noise handshake response type={msg_type} len={}",
                payload.len()
            )));
        }

        let re_pub: [u8; 32] = payload[0..32].try_into().expect("32-byte slice");
        let tag = &payload[32..48];

        self.state.mix_hash(&re_pub);
        let _ = self.state.mix_dh(&self.ephemeral_key, &re_pub)?;
        let k_se = self.state.mix_dh(&self.machine_key, &re_pub)?;
        let _ = self.state.decrypt_and_hash(&k_se, tag)?;

        let (tx_key, rx_key) = self.state.split();
        Ok(NoiseStream::new(stream, tx_key, rx_key, rx_raw))
    }
}

fn record_nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_be_bytes());
    nonce
}

/// Encrypted `AsyncRead + AsyncWrite` transport carrying cleartext HTTP/2 for `ts2021`.
/// Also transparently consumes the optional `ts2021` `EarlyNoise` preface (`\xff\xff\xffTS` + 4B BE length + JSON)
/// sent by `controlplane.tailscale.com` at `CapabilityVersion >= 49` prior to the first HTTP/2 `SETTINGS` frame.
pub struct NoiseStream<S> {
    inner: S,
    tx_key: [u8; 32],
    tx_nonce: u64,
    tx_buf: BytesMut,
    rx_key: [u8; 32],
    rx_nonce: u64,
    rx_raw: BytesMut,
    rx_plain: BytesMut,
    checked_early_header: bool,
}

const EARLY_PAYLOAD_MAGIC: &[u8; 5] = b"\xff\xff\xffTS";

impl<S> NoiseStream<S> {
    fn new(inner: S, tx_key: [u8; 32], rx_key: [u8; 32], rx_raw: BytesMut) -> Self {
        Self {
            inner,
            tx_key,
            tx_nonce: 0,
            tx_buf: BytesMut::with_capacity(MAX_FRAME_LEN),
            rx_key,
            rx_nonce: 0,
            rx_raw,
            rx_plain: BytesMut::with_capacity(MAX_PLAINTEXT_LEN),
            checked_early_header: false,
        }
    }

    fn flush_tx_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while !self.tx_buf.is_empty() {
            let written = match Pin::new(&mut self.inner).poll_write(cx, &self.tx_buf) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            self.tx_buf.advance(written);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for NoiseStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.checked_early_header && this.rx_plain.len() >= 9 {
                if &this.rx_plain[0..5] == EARLY_PAYLOAD_MAGIC {
                    let ep_len =
                        u32::from_be_bytes([this.rx_plain[5], this.rx_plain[6], this.rx_plain[7], this.rx_plain[8]])
                            as usize;
                    if ep_len > 1024 * 1024 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "ts2021 EarlyNoise payload too large",
                        )));
                    }
                    if this.rx_plain.len() >= 9 + ep_len {
                        this.rx_plain.advance(9 + ep_len);
                        this.checked_early_header = true;
                    }
                } else {
                    this.checked_early_header = true;
                }
            }

            if this.checked_early_header && !this.rx_plain.is_empty() {
                let n = buf.remaining().min(this.rx_plain.len());
                buf.put_slice(&this.rx_plain.split_to(n));
                return Poll::Ready(Ok(()));
            }

            if this.rx_raw.len() >= RECORD_HEADER_LEN {
                let rec_type = this.rx_raw[0];
                let ct_len = u16::from_be_bytes([this.rx_raw[1], this.rx_raw[2]]) as usize;
                if rec_type != MSG_TYPE_RECORD {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected Noise record type {rec_type}"),
                    )));
                }
                if !(TAG_LEN..=MAX_FRAME_LEN - RECORD_HEADER_LEN).contains(&ct_len) {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid Noise record length {ct_len}"),
                    )));
                }
                if this.rx_raw.len() >= RECORD_HEADER_LEN + ct_len {
                    this.rx_raw.advance(RECORD_HEADER_LEN);
                    let ct = this.rx_raw.split_to(ct_len);
                    let nonce = record_nonce(this.rx_nonce);
                    this.rx_nonce = this
                        .rx_nonce
                        .checked_add(1)
                        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Noise rx nonce overflow"))?;
                    let pt = aead_open(&this.rx_key, nonce, &[], &ct)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    this.rx_plain.extend_from_slice(&pt);
                    continue;
                }
            }

            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        if this.rx_raw.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF mid-Noise record",
                        )));
                    }
                    this.rx_raw.extend_from_slice(filled);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for NoiseStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.flush_tx_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }

        let chunk_len = buf.len().min(MAX_PLAINTEXT_LEN);
        let nonce = record_nonce(self.tx_nonce);
        let next_nonce = self
            .tx_nonce
            .checked_add(1)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Noise tx nonce overflow"))?;
        let ct = aead_seal(&self.tx_key, nonce, &[], &buf[..chunk_len])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        self.tx_nonce = next_nonce;

        self.tx_buf.reserve(RECORD_HEADER_LEN + ct.len());
        self.tx_buf.extend_from_slice(&[MSG_TYPE_RECORD]);
        self.tx_buf.extend_from_slice(&(ct.len() as u16).to_be_bytes());
        self.tx_buf.extend_from_slice(&ct);

        // Drive as much of the frame onto the underlying socket right away without failing if it blocks partway.
        let _ = self.flush_tx_buf(cx);
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_tx_buf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_tx_buf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    async fn mock_server<S: AsyncRead + AsyncWrite + Unpin>(
        mut stream: S,
        control_key: &PrivateKey,
        init: &[u8; INIT_LEN],
    ) -> NoiseStream<S> {
        let version = u16::from_be_bytes([init[0], init[1]]);
        assert_eq!(init[2], MSG_TYPE_INITIATION);
        assert_eq!(u16::from_be_bytes([init[3], init[4]]) as usize, INIT_PAYLOAD_LEN);

        let mut state = SymmetricState::new();
        state.mix_hash(format!("Tailscale Control Protocol v{version}").as_bytes());
        state.mix_hash(&control_key.public_bytes());

        let e_pub: [u8; 32] = init[5..37].try_into().unwrap();
        state.mix_hash(&e_pub);
        let k_es = state.mix_dh(control_key, &e_pub).unwrap();
        let m_pub_vec = state.decrypt_and_hash(&k_es, &init[37..85]).unwrap();
        let m_pub: [u8; 32] = m_pub_vec.try_into().unwrap();
        let k_ss = state.mix_dh(control_key, &m_pub).unwrap();
        state.decrypt_and_hash(&k_ss, &init[85..101]).unwrap();

        let re = PrivateKey::generate();
        let re_pub = re.public_bytes();
        state.mix_hash(&re_pub);
        let _ = state.mix_dh(&re, &e_pub).unwrap();
        let k_se = state.mix_dh(&re, &m_pub).unwrap();
        let tag = state.encrypt_and_hash(&k_se, &[]).unwrap();
        let (c1, c2) = state.split();

        let mut resp = [0u8; 3 + RESP_PAYLOAD_LEN];
        resp[0] = MSG_TYPE_RESPONSE;
        resp[1..3].copy_from_slice(&(RESP_PAYLOAD_LEN as u16).to_be_bytes());
        resp[3..35].copy_from_slice(&re_pub);
        resp[35..51].copy_from_slice(&tag);
        stream.write_all(&resp).await.unwrap();
        stream.flush().await.unwrap();

        // Server writes with c2, reads with c1.
        NoiseStream::new(stream, c2, c1, BytesMut::new())
    }

    #[tokio::test]
    async fn noise_handshake_and_large_records_roundtrip() {
        let client_machine = PrivateKey::generate();
        let server_control = PrivateKey::generate();
        let (init, client_hs) = ClientHandshake::initiate(&client_machine, &server_control.public_bytes(), 115).unwrap();

        let (a, b) = tokio::io::duplex(64 * 1024);
        let server_key = server_control.clone();
        let server_task = tokio::spawn(async move {
            let mut server = mock_server(b, &server_key, &init).await;
            let mut received = vec![0u8; 10_000];
            server.read_exact(&mut received).await.unwrap();
            server.write_all(&received).await.unwrap();
            server.flush().await.unwrap();
        });

        let mut client = client_hs.finish(a, Vec::new()).await.unwrap();
        let payload: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8).collect();
        client.write_all(&payload).await.unwrap();
        client.flush().await.unwrap();

        let mut echoed = vec![0u8; payload.len()];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
        server_task.await.unwrap();
    }
}
