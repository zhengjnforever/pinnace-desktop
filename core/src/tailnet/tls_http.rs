//! Minimal HTTP/1.1 + rustls transport for Tailscale `/key`, `/ts2021` Upgrade, and `/derp` Upgrade.
//! Supports standard WebPKI roots as well as Tailscale custom DERP `CertName: "sha256-raw:<hex>"` self-signed pins.

use std::io;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use bytes::{Buf, BytesMut};
use ring::digest::{SHA256, digest};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

use super::Error;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_HTTP_HEADER_LEN: usize = 16 * 1024;
const MAX_HTTP_BODY_LEN: usize = 1024 * 1024;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}
pub type BoxStream = Box<dyn AsyncStream>;

static WEBPKI_TLS_CONFIG: LazyLock<Arc<ClientConfig>> = LazyLock::new(|| {
    let provider = crate::tls::webpki_provider();
    let roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("ring TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
});

#[derive(Debug, Clone)]
pub enum CertVerify {
    WebPki,
    Sha256Raw([u8; 32]),
    Insecure,
}

impl CertVerify {
    pub fn from_derp_node(cert_name: &str, insecure_for_tests: bool) -> Result<Self, Error> {
        if insecure_for_tests {
            return Ok(Self::Insecure);
        }
        if let Some(hex_hash) = cert_name.strip_prefix("sha256-raw:") {
            let raw: [u8; 32] = hex::decode(hex_hash)
                .map_err(|e| Error::Protocol(format!("invalid sha256-raw CertName: {e}")))?
                .try_into()
                .map_err(|_| Error::Protocol("sha256-raw CertName must be 32 bytes".into()))?;
            return Ok(Self::Sha256Raw(raw));
        }
        Ok(Self::WebPki)
    }
}

fn build_tls_config(verify: CertVerify) -> Result<Arc<ClientConfig>, Error> {
    let expected_sha256 = match verify {
        CertVerify::WebPki => return Ok(Arc::clone(&WEBPKI_TLS_CONFIG)),
        CertVerify::Sha256Raw(expected) => Some(expected),
        CertVerify::Insecure => None,
    };
    let provider = crate::tls::webpki_provider();
    let algorithms = provider.signature_verification_algorithms;
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CustomVerifier { expected_sha256, algorithms }))
        .with_no_client_auth();
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct CustomVerifier {
    expected_sha256: Option<[u8; 32]>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for CustomVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Some(expected) = &self.expected_sha256
            && digest(&SHA256, end_entity.as_ref()).as_ref() != expected
        {
            return Err(rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

pub async fn dial_stream(
    connect_host: &str,
    port: u16,
    tls_server_name: Option<&str>,
    verify: CertVerify,
) -> Result<BoxStream, Error> {
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((connect_host, port)))
        .await
        .map_err(|_| Error::Io(io::Error::new(io::ErrorKind::TimedOut, format!("connect {connect_host}:{port} timed out"))))??;
    let _ = tcp.set_nodelay(true);

    let Some(sni) = tls_server_name else {
        return Ok(Box::new(tcp));
    };
    let server_name = ServerName::try_from(sni.to_owned())
        .map_err(|_| Error::Tls(format!("invalid TLS server name: {sni}")))?;
    let connector = TlsConnector::from(build_tls_config(verify)?);
    let tls = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| Error::Io(io::Error::new(io::ErrorKind::TimedOut, format!("TLS {sni}:{port} timed out"))))??;
    Ok(Box::new(tls))
}

/// Performs a one-shot HTTP/1.1 `GET` or `HEAD` request (e.g. `/key?v=115`).
pub async fn http1_request(method: &str, url: &Url) -> Result<(u16, Vec<u8>), Error> {
    let host = url.host_str().ok_or_else(|| Error::Protocol("URL missing host".into()))?;
    let is_https = url.scheme() == "https";
    let port = url.port_or_known_default().unwrap_or(if is_https { 443 } else { 80 });
    let mut path = url.path().to_owned();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(q) = url.query() {
        path.push('?');
        path.push_str(q);
    }

    let mut stream = dial_stream(host, port, is_https.then_some(host), CertVerify::WebPki).await?;
    let host_hdr = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_owned(),
    };
    let req = format!("{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\nUser-Agent: pinnace\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let (status, headers, mut body_buf) = read_http_headers(&mut stream).await?;
    if method == "HEAD" {
        return Ok((status, Vec::new()));
    }

    let is_chunked = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked"));
    let content_len = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok());

    if let Some(len) = content_len {
        let cap = len.min(MAX_HTTP_BODY_LEN);
        while body_buf.len() < cap && stream.read_buf(&mut body_buf).await? > 0 {}
        body_buf.truncate(cap);
        return Ok((status, body_buf.to_vec()));
    }
    while body_buf.len() < MAX_HTTP_BODY_LEN && stream.read_buf(&mut body_buf).await? > 0 {}
    if is_chunked {
        Ok((status, decode_chunked(&body_buf)?))
    } else {
        Ok((status, body_buf.to_vec()))
    }
}

/// Sends an HTTP/1.1 `Upgrade` request and returns the underlying stream plus any bytes received past `\r\n\r\n`.
pub async fn http1_upgrade<S>(
    mut stream: S,
    method: &str,
    path: &str,
    host: &str,
    upgrade_proto: &str,
    extra_headers: &[(&str, &str)],
) -> Result<(S, Vec<u8>), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: {upgrade_proto}\r\nConnection: Upgrade\r\nContent-Length: 0\r\n"
    );
    for (k, v) in extra_headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let (status, headers, leftover) = read_http_headers(&mut stream).await?;
    if status != 101 {
        let preview = String::from_utf8_lossy(&leftover);
        return Err(Error::Protocol(format!("HTTP Upgrade to {upgrade_proto} failed with status {status}: {preview}")));
    }
    if let Some((_, proto)) = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("upgrade"))
        && !proto.eq_ignore_ascii_case(upgrade_proto)
    {
        return Err(Error::Protocol(format!("unexpected Upgrade protocol: {proto}")));
    }
    Ok((stream, leftover.to_vec()))
}

async fn read_http_headers<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(u16, Vec<(String, String)>, BytesMut), Error> {
    let mut buf = BytesMut::with_capacity(2048);
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head_bytes = buf.split_to(end + 4);
            let head_str = std::str::from_utf8(&head_bytes[..end])
                .map_err(|_| Error::Protocol("non-UTF8 HTTP response headers".into()))?;
            let mut lines = head_str.split("\r\n");
            let status_line = lines.next().ok_or_else(|| Error::Protocol("empty HTTP response".into()))?;
            let status = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or_else(|| Error::Protocol(format!("malformed HTTP status line: {status_line}")))?;
            let headers = lines
                .filter_map(|line| line.split_once(':').map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned())))
                .collect();
            return Ok((status, headers, buf));
        }
        if buf.len() >= MAX_HTTP_HEADER_LEN {
            return Err(Error::Protocol("HTTP headers exceeded 16 KiB".into()));
        }
        if stream.read_buf(&mut buf).await? == 0 {
            return Err(Error::Protocol("EOF before HTTP response headers completed".into()));
        }
    }
}

fn decode_chunked(mut raw: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    while !raw.is_empty() {
        let Some(line_end) = raw.windows(2).position(|w| w == b"\r\n") else { break };
        let len_str = std::str::from_utf8(&raw[..line_end])
            .map_err(|_| Error::Protocol("invalid chunk header".into()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(len_str, 16)
            .map_err(|_| Error::Protocol(format!("invalid chunk size: {len_str}")))?;
        raw.advance(line_end + 2);
        if chunk_len == 0 {
            break;
        }
        if raw.len() < chunk_len + 2 {
            return Err(Error::Protocol("truncated chunked HTTP body".into()));
        }
        out.extend_from_slice(&raw[..chunk_len]);
        raw.advance(chunk_len + 2);
    }
    Ok(out)
}
