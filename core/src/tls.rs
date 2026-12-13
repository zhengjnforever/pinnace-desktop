//! Section 1: TLS 1.3 with ALPN `pinnace/1`, both ends presenting a self-signed certificate, each accepting the other
//! by its key alone. Names, dates and chains are never looked at; the handshake signatures are checked by the ring
//! provider, and key exchange uses post-quantum hybrid `X25519MLKEM768` (`0x11ec`).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
    WebPkiSupportedAlgorithms, verify_tls13_signature,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, NamedGroup, PeerIncompatible,
    PeerMisbehaved, ProtocolVersion, SignatureScheme,
};
use zeroize::Zeroize;

use crate::identity::{self, Identity};
use crate::mlkem768::{self, CT_LEN, DecapsulationKey, EK_LEN, SS_LEN};

pub const ALPN: &[u8] = b"pinnace/1";
/// The name a client puts in its hello. Nobody checks it.
pub const SERVER_NAME: &str = "pinnace";

const X25519_LEN: usize = 32;
const CLIENT_SHARE_LEN: usize = EK_LEN + X25519_LEN; // 1216 bytes: mlkem768_ek (1184) || x25519_pub (32)
const SERVER_SHARE_LEN: usize = CT_LEN + X25519_LEN; // 1120 bytes: mlkem768_ct (1088) || x25519_pub (32)
const COMBINED_SECRET_LEN: usize = SS_LEN + X25519_LEN; // 64 bytes: mlkem768_ss (32) || x25519_ss (32)

fn combine_secrets(mut pq_ss: [u8; SS_LEN], classical_ss: &[u8]) -> SharedSecret {
    let mut combined = [0u8; COMBINED_SECRET_LEN];
    combined[..SS_LEN].copy_from_slice(&pq_ss);
    combined[SS_LEN..].copy_from_slice(classical_ss);
    pq_ss.zeroize();
    let secret = SharedSecret::from(&combined[..]);
    combined.zeroize();
    secret
}

/// IETF `X25519MLKEM768` (`0x11ec`, `draft-ietf-tls-ecdhe-mlkem`, `post_quantum_first = true`).
#[derive(Debug)]
pub struct X25519MlKem768;

pub static X25519_MLKEM768: X25519MlKem768 = X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let x25519 = rustls::crypto::ring::kx_group::X25519.start()?;
        let pq_dk = Box::new(DecapsulationKey::generate());
        let mut combined_pub = Vec::with_capacity(CLIENT_SHARE_LEN);
        combined_pub.extend_from_slice(pq_dk.encapsulation_key());
        combined_pub.extend_from_slice(x25519.pub_key());
        Ok(Box::new(ActiveHybrid { x25519, pq_dk, combined_pub }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, rustls::Error> {
        if client_share.len() != CLIENT_SHARE_LEN {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let ek: &[u8; EK_LEN] = client_share[..EK_LEN].try_into().expect("checked EK_LEN");
        let (ct, pq_ss) = mlkem768::encapsulate(ek).ok_or(PeerMisbehaved::InvalidKeyShare)?;
        let classical = rustls::crypto::ring::kx_group::X25519.start_and_complete(&client_share[EK_LEN..])?;

        let mut server_share = Vec::with_capacity(SERVER_SHARE_LEN);
        server_share.extend_from_slice(&ct);
        server_share.extend_from_slice(&classical.pub_key);

        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: server_share,
            secret: combine_secrets(pq_ss, classical.secret.secret_bytes()),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveHybrid {
    x25519: Box<dyn ActiveKeyExchange>,
    pq_dk: Box<DecapsulationKey>,
    combined_pub: Vec<u8>,
}

impl ActiveKeyExchange for ActiveHybrid {
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, rustls::Error> {
        if server_share.len() != SERVER_SHARE_LEN {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let ct: &[u8; CT_LEN] = server_share[..CT_LEN].try_into().expect("checked CT_LEN");
        let classical_ss = self.x25519.complete(&server_share[CT_LEN..])?;
        let pq_ss = self.pq_dk.decapsulate(ct);
        Ok(combine_secrets(pq_ss, classical_ss.secret_bytes()))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.x25519.group(), self.x25519.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, rustls::Error> {
        self.x25519.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// Which peer keys a handshake lets through. A host accepts every client key and decides after the handshake
/// (section 6), so that it can tell a client why it is turned away; a client accepts the key of the host it paired
/// with, or any key while it pairs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcceptedKeys {
    Any,
    Only(HashSet<String>),
}

impl AcceptedKeys {
    pub fn only<I: IntoIterator<Item = S>, S: Into<String>>(keys: I) -> Self {
        AcceptedKeys::Only(keys.into_iter().map(Into::into).collect())
    }

    fn accepts(&self, key: &str) -> bool {
        match self {
            AcceptedKeys::Any => true,
            AcceptedKeys::Only(keys) => keys.contains(key),
        }
    }
}

static PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
    let mut base = rustls::crypto::ring::default_provider();
    base.kx_groups = vec![&X25519_MLKEM768];
    Arc::new(base)
});

static WEBPKI_PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
    let mut base = rustls::crypto::ring::default_provider();
    let mut kx_groups: Vec<&'static dyn SupportedKxGroup> = Vec::with_capacity(1 + base.kx_groups.len());
    kx_groups.push(&X25519_MLKEM768);
    kx_groups.extend(base.kx_groups);
    base.kx_groups = kx_groups;
    Arc::new(base)
});

/// Client configs by `(client_key, host_key)`; see `client_config`.
type ClientConfigs = HashMap<(String, String), Arc<rustls::ClientConfig>>;

static CLIENT_CONFIGS: LazyLock<Mutex<ClientConfigs>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// `pinnace/1` end-to-end provider: mandates post-quantum hybrid `X25519MLKEM768` with no classical downgrade path.
pub fn provider() -> Arc<CryptoProvider> {
    Arc::clone(&PROVIDER)
}

/// Public HTTPS provider (Tailscale control plane, Headscale, DERP): prefers `X25519MLKEM768` first and retains
/// classical ECDHE groups (`X25519`, `SECP256R1`, `SECP384R1`) via `hybrid_component` for 1-RTT fallback.
pub fn webpki_provider() -> Arc<CryptoProvider> {
    Arc::clone(&WEBPKI_PROVIDER)
}

pub fn server_config(identity: &Identity, accepted: AcceptedKeys) -> Result<rustls::ServerConfig, rustls::Error> {
    let provider = provider();
    let verifier = Arc::new(PinnedKeys::new(accepted, &provider));
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![identity.certificate().clone()], identity.rustls_key())?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    Ok(config)
}

/// Builds or reuses a `rustls::ClientConfig`. Single-host pinned configs are cached per `(client_key, host_key)` so
/// repeated checks and reconnects reuse TLS 1.3 session tickets and skip reparsing PKCS#8 keys without mixing hosts.
pub fn client_config(
    identity: &Identity,
    accepted: AcceptedKeys,
) -> Result<Arc<rustls::ClientConfig>, rustls::Error> {
    let single_host = match &accepted {
        AcceptedKeys::Only(keys) if keys.len() == 1 => keys.iter().next().cloned(),
        _ => None,
    };
    if let Some(ref host_key) = single_host
        && let Some(cached) = CLIENT_CONFIGS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(identity.key().to_owned(), host_key.clone()))
            .cloned()
    {
        return Ok(cached);
    }

    let provider = provider();
    let verifier = Arc::new(PinnedKeys::new(accepted, &provider));
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![identity.certificate().clone()], identity.rustls_key())?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    let arc = Arc::new(config);

    if let Some(host_key) = single_host {
        let mut cache = CLIENT_CONFIGS.lock().unwrap_or_else(PoisonError::into_inner);
        if cache.len() >= 32 {
            cache.clear();
        }
        cache.insert((identity.key().to_owned(), host_key), Arc::clone(&arc));
    }
    Ok(arc)
}

/// The peer's key from the certificates its handshake presented, leaf first.
pub fn peer_key(certificates: Option<&[CertificateDer<'_>]>) -> Result<String, rustls::Error> {
    let leaf = certificates.and_then(<[_]>::first).ok_or(rustls::Error::NoCertificatesPresented)?;
    identity::key_for_certificate(leaf).map_err(certificate_error)
}

/// Fails unless the handshake agreed on `pinnace/1`.
pub fn check_alpn(protocol: Option<&[u8]>) -> Result<(), rustls::Error> {
    if protocol != Some(ALPN) {
        return Err(rustls::Error::NoApplicationProtocol);
    }
    Ok(())
}

#[derive(Debug)]
struct PinnedKeys {
    accepted: AcceptedKeys,
    algorithms: WebPkiSupportedAlgorithms,
}

impl PinnedKeys {
    fn new(accepted: AcceptedKeys, provider: &CryptoProvider) -> Self {
        PinnedKeys { accepted, algorithms: provider.signature_verification_algorithms }
    }

    fn verify(&self, end_entity: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        let key = identity::key_for_certificate(end_entity).map_err(certificate_error)?;
        if !self.accepted.accepts(&key) {
            return Err(rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure));
        }
        Ok(())
    }
}

fn certificate_error(_error: identity::Error) -> rustls::Error {
    rustls::Error::InvalidCertificate(CertificateError::BadEncoding)
}

/// Only TLS 1.3 is enabled, so no TLS 1.2 signature ever reaches the verifiers.
fn no_tls12() -> Result<HandshakeSignatureValid, rustls::Error> {
    Err(rustls::Error::PeerIncompatible(PeerIncompatible::Tls12NotOffered))
}

impl ServerCertVerifier for PinnedKeys {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.verify(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        no_tls12()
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

impl ClientCertVerifier for PinnedKeys {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.verify(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        no_tls12()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepted_keys() {
        assert!(AcceptedKeys::Any.accepts("anything"));
        let only = AcceptedKeys::only(["a"]);
        assert!(only.accepts("a"));
        assert!(!only.accepts("b"));
    }

    #[test]
    fn verifier_pins_by_key() {
        let identity = Identity::generate().unwrap();
        let provider = provider();
        let pinned = PinnedKeys::new(AcceptedKeys::only([identity.key()]), &provider);
        assert!(pinned.verify(identity.certificate()).is_ok());
        let other = Identity::generate().unwrap();
        assert_eq!(
            pinned.verify(other.certificate()),
            Err(rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure))
        );
        let garbage = CertificateDer::from(vec![1, 2, 3]);
        assert_eq!(pinned.verify(&garbage), Err(rustls::Error::InvalidCertificate(CertificateError::BadEncoding)));
    }

    /// Whether `provider` negotiates post-quantum `X25519MLKEM768` and nothing else, so every handshake that succeeds
    /// is post-quantum.
    fn is_pq_only(provider: &CryptoProvider) -> bool {
        !provider.kx_groups.is_empty()
            && provider.kx_groups.iter().all(|kx| kx.name() == NamedGroup::X25519MLKEM768)
    }

    #[test]
    fn configs_build_for_tls13_with_alpn_and_pq_only() {
        let identity = Identity::generate().unwrap();
        let server = server_config(&identity, AcceptedKeys::Any).unwrap();
        assert_eq!(server.alpn_protocols, vec![ALPN.to_vec()]);
        assert!(is_pq_only(server.crypto_provider()));
        let client = client_config(&identity, AcceptedKeys::Any).unwrap();
        assert_eq!(client.alpn_protocols, vec![ALPN.to_vec()]);
        assert!(is_pq_only(client.crypto_provider()));
    }

    #[test]
    fn hybrid_kx_group_roundtrip_and_classical_component() {
        let client_kx = X25519_MLKEM768.start().unwrap();
        assert_eq!(client_kx.pub_key().len(), CLIENT_SHARE_LEN);
        assert_eq!(client_kx.group(), NamedGroup::X25519MLKEM768);

        let server_done = X25519_MLKEM768.start_and_complete(client_kx.pub_key()).unwrap();
        assert_eq!(server_done.pub_key.len(), SERVER_SHARE_LEN);
        let client_secret = client_kx.complete(&server_done.pub_key).unwrap();
        assert_eq!(client_secret.secret_bytes(), server_done.secret.secret_bytes());
        assert_eq!(client_secret.secret_bytes().len(), COMBINED_SECRET_LEN);

        let client_kx2 = X25519_MLKEM768.start().unwrap();
        let (classic_group, classic_pub) = client_kx2.hybrid_component().unwrap();
        assert_eq!(classic_group, NamedGroup::X25519);
        let server_classic = rustls::crypto::ring::kx_group::X25519.start_and_complete(classic_pub).unwrap();
        let client_classic_ss = client_kx2.complete_hybrid_component(&server_classic.pub_key).unwrap();
        assert_eq!(client_classic_ss.secret_bytes(), server_classic.secret.secret_bytes());
    }

    #[test]
    fn alpn_check() {
        assert!(check_alpn(Some(b"pinnace/1")).is_ok());
        assert!(check_alpn(Some(b"h2")).is_err());
        assert!(check_alpn(None).is_err());
    }

    #[test]
    fn peer_key_needs_a_certificate() {
        assert_eq!(peer_key(None), Err(rustls::Error::NoCertificatesPresented));
        assert_eq!(peer_key(Some(&[])), Err(rustls::Error::NoCertificatesPresented));
        let identity = Identity::generate().unwrap();
        assert_eq!(peer_key(Some(&[identity.certificate().clone()])).unwrap(), identity.key());
    }
}
