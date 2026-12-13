//! Tailscale coordination control plane (`ts2021` Noise + HTTP/2 `/machine/register` & `/machine/map`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use bytes::{Buf, Bytes, BytesMut};
use h2::RecvStream;
use h2::client::SendRequest;
use http::Request;
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;
use url::Url;

use super::{Error, Problem};
use super::derp::{DerpMap, DerpRegion};
use super::keys::{PrivateKey, TailnetState, format_prefixed_key, parse_prefixed_key};
use super::noise::ClientHandshake;
use super::tls_http::{CertVerify, dial_stream, http1_request, http1_upgrade};

/// Advertises modern `HomeDERP` (`>= 111`), compact `AllowedIPs` (`>= 112`), and Peer Relay client/alloc (`>= 121`).
pub const CAPABILITY_VERSION: u16 = 121;
pub const RELAY_CAPABLE_VERSION: u16 = 121;
const RELAY_TARGET_SUFFIX: &str = "/cap/relay-target";
const MAP_WATCHDOG: Duration = Duration::from_secs(120);
const MAX_MAP_MSG_LEN: usize = 32 * 1024 * 1024;
const H2_CHUNK_LEN: usize = 16 * 1024;

#[derive(Deserialize)]
struct ServerPubKeyResp {
    #[serde(rename = "publicKey", default)]
    public_key: String,
}

#[derive(Serialize)]
struct HostinfoReq<'a> {
    #[serde(rename = "BackendLogID")]
    backend_log_id: &'a str,
    #[serde(rename = "Hostname")]
    hostname: &'a str,
    #[serde(rename = "OS")]
    os: &'static str,
    #[serde(rename = "App")]
    app: &'static str,
    #[serde(rename = "Package")]
    package: &'static str,
    #[serde(rename = "Userspace")]
    userspace: bool,
    #[serde(rename = "NoLogsNoSupport")]
    no_logs_no_support: bool,
    #[serde(rename = "NetInfo", skip_serializing_if = "Option::is_none")]
    net_info: Option<NetInfoReq>,
}

fn build_hostinfo(state: &TailnetState, net_info: Option<NetInfoReq>) -> HostinfoReq<'_> {
    HostinfoReq {
        backend_log_id: &state.backend_log_id,
        hostname: &state.hostname,
        os: os_name(),
        app: "pinnace",
        package: "tsnet",
        userspace: true,
        no_logs_no_support: true,
        net_info,
    }
}

#[derive(Serialize)]
struct NetInfoReq {
    #[serde(rename = "WorkingUDP")]
    working_udp: bool,
    #[serde(rename = "PreferredDERP", skip_serializing_if = "is_zero_u16")]
    preferred_derp: u16,
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

#[derive(Serialize)]
struct RegisterAuthReq<'a> {
    #[serde(rename = "AuthKey")]
    auth_key: &'a str,
}

#[derive(Serialize)]
struct RegisterReq<'a> {
    #[serde(rename = "Version")]
    version: u16,
    #[serde(rename = "NodeKey")]
    node_key: String,
    #[serde(rename = "NLKey")]
    nl_key: String,
    #[serde(rename = "Auth", skip_serializing_if = "Option::is_none")]
    auth: Option<RegisterAuthReq<'a>>,
    #[serde(rename = "Expiry")]
    expiry: &'static str,
    #[serde(rename = "Followup", skip_serializing_if = "str::is_empty")]
    followup: &'a str,
    #[serde(rename = "Hostinfo")]
    hostinfo: HostinfoReq<'a>,
}

#[derive(Debug, Default, Deserialize)]
pub struct RegisterResp {
    #[serde(rename = "AuthURL", default)]
    pub auth_url: String,
    #[serde(rename = "MachineAuthorized", default)]
    pub machine_authorized: bool,
    #[serde(rename = "Error", default)]
    pub error: String,
    #[serde(rename = "Login", default)]
    pub login: LoginResp,
}

#[derive(Debug, Default, Deserialize)]
pub struct LoginResp {
    #[serde(rename = "LoginName", default)]
    pub login_name: String,
}

/// How a node learned one of its endpoints, as `EndpointTypes` in a map request names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EndpointType {
    /// An address on one of the node's own interfaces.
    Local = 1,
    /// The address a STUN server or a peer saw the node at.
    Stun = 2,
}

#[derive(Serialize)]
struct MapReq<'a> {
    #[serde(rename = "Version")]
    version: u16,
    #[serde(rename = "Compress")]
    compress: &'static str,
    #[serde(rename = "KeepAlive")]
    keep_alive: bool,
    #[serde(rename = "NodeKey")]
    node_key: String,
    #[serde(rename = "DiscoKey")]
    disco_key: String,
    #[serde(rename = "Stream")]
    stream: bool,
    #[serde(rename = "OmitPeers")]
    omit_peers: bool,
    #[serde(rename = "ReadOnly", skip_serializing_if = "std::ops::Not::not")]
    read_only: bool,
    #[serde(rename = "Hostinfo")]
    hostinfo: HostinfoReq<'a>,
    #[serde(rename = "Endpoints", skip_serializing_if = "Vec::is_empty")]
    endpoints: Vec<String>,
    #[serde(rename = "EndpointTypes", skip_serializing_if = "Vec::is_empty")]
    endpoint_types: Vec<i32>,
}

#[derive(Debug, Default, Deserialize)]
pub struct WireMapResponse {
    #[serde(rename = "KeepAlive", default)]
    pub keep_alive: bool,
    #[serde(rename = "PingRequest", default)]
    pub ping_request: Option<WirePingRequest>,
    #[serde(rename = "Node", default)]
    pub node: Option<WireNode>,
    #[serde(rename = "DERPMap", default)]
    pub derp_map: Option<DerpMap>,
    #[serde(rename = "Peers", default)]
    pub peers: Option<Vec<WireNode>>,
    #[serde(rename = "PeersChanged", default)]
    pub peers_changed: Vec<WireNode>,
    #[serde(rename = "PeersRemoved", default)]
    pub peers_removed: Vec<i64>,
    #[serde(rename = "PeersChangedPatch", default)]
    pub peers_changed_patch: Vec<WirePeerChange>,
    #[serde(rename = "OnlineChange", default)]
    pub online_change: BTreeMap<i64, bool>,
    #[serde(rename = "PacketFilter", default)]
    pub packet_filter: Option<Vec<WireFilterRule>>,
    #[serde(rename = "Domain", default)]
    pub domain: String,
    #[serde(rename = "UserProfiles", default)]
    pub user_profiles: Vec<WireUserProfile>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct WireFilterRule {
    #[serde(rename = "SrcIPs", default)]
    pub src_ips: Vec<String>,
    #[serde(rename = "CapGrant", default)]
    pub cap_grant: Vec<WireCapGrant>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct WireCapGrant {
    #[serde(rename = "Dsts", default)]
    pub dsts: Vec<String>,
    #[serde(rename = "CapMap", default)]
    pub cap_map: BTreeMap<String, serde_json::Value>,
}

impl WireCapGrant {
    fn grants_relay_target(&self) -> bool {
        self.cap_map.keys().any(|k| k.ends_with(RELAY_TARGET_SUFFIX))
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct WirePingRequest {
    #[serde(rename = "URL", default)]
    pub url: String,
    #[serde(rename = "Types", default)]
    pub types: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct WireUserProfile {
    #[serde(rename = "ID", default)]
    pub id: i64,
    #[serde(rename = "LoginName", default)]
    pub login_name: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct WireNode {
    #[serde(rename = "ID", default)]
    pub id: i64,
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "User", default)]
    pub user: i64,
    #[serde(rename = "Cap", default)]
    pub cap: u16,
    #[serde(rename = "Key", default)]
    pub key: String,
    #[serde(rename = "DiscoKey", default)]
    pub disco_key: String,
    #[serde(rename = "Addresses", default)]
    pub addresses: Vec<String>,
    #[serde(rename = "Endpoints", default)]
    pub endpoints: Vec<String>,
    #[serde(rename = "HomeDERP", default)]
    pub home_derp: u16,
    #[serde(rename = "Online", default)]
    pub online: Option<bool>,
    #[serde(rename = "Expired", default)]
    pub expired: bool,
    #[serde(rename = "MachineAuthorized", default)]
    pub machine_authorized: Option<bool>,
    #[serde(rename = "Hostinfo", default)]
    pub hostinfo: WireNodeHostinfo,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct WireNodeHostinfo {
    #[serde(rename = "Hostname", default)]
    pub hostname: String,
    #[serde(rename = "OS", default)]
    pub os: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct WirePeerChange {
    #[serde(rename = "NodeID", default)]
    pub node_id: i64,
    #[serde(rename = "Cap", default)]
    pub cap: Option<u16>,
    #[serde(rename = "DERPRegion", default)]
    pub derp_region: u16,
    #[serde(rename = "Endpoints", default)]
    pub endpoints: Option<Vec<String>>,
    #[serde(rename = "Key", default)]
    pub key: Option<String>,
    #[serde(rename = "DiscoKey", default)]
    pub disco_key: Option<String>,
    #[serde(rename = "Online", default)]
    pub online: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct PeerInfo {
    pub id: i64,
    pub user_id: i64,
    pub cap: u16,
    pub name: String,
    pub hostname: String,
    pub os: String,
    pub node_key: [u8; 32],
    pub disco_key: [u8; 32],
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub endpoints: Vec<SocketAddr>,
    pub home_derp: u16,
    pub online: Option<bool>,
}

impl PeerInfo {
    fn from_wire(w: &WireNode) -> Option<Self> {
        if w.expired {
            return None;
        }
        let node_key = parse_prefixed_key(&w.key, "nodekey").ok()?;
        if node_key == [0u8; 32] {
            return None;
        }
        let disco_key = parse_prefixed_key(&w.disco_key, "discokey").unwrap_or([0u8; 32]);
        let (ipv4, ipv6) = parse_node_ips(&w.addresses);
        let endpoints = w.endpoints.iter().filter_map(|s| s.parse::<SocketAddr>().ok()).collect();
        let home_derp = w.home_derp;
        let short_name = w
            .name
            .trim_end_matches('.')
            .split('.')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(&w.hostinfo.hostname)
            .to_owned();
        Some(Self {
            id: w.id,
            user_id: w.user,
            cap: w.cap,
            name: short_name,
            hostname: w.hostinfo.hostname.clone(),
            os: w.hostinfo.os.clone(),
            node_key,
            disco_key,
            ipv4,
            ipv6,
            endpoints,
            home_derp,
            online: w.online,
        })
    }

    pub fn primary_ip(&self) -> Option<IpAddr> {
        self.ipv4.map(IpAddr::V4).or_else(|| self.ipv6.map(IpAddr::V6))
    }
}

#[derive(Debug, Clone, Default)]
pub struct NetMapSnapshot {
    pub self_user_id: i64,
    pub login_name: String,
    pub domain: String,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub home_derp: u16,
    pub derp_map: DerpMap,
    pub peers: BTreeMap<i64, PeerInfo>,
    pub packet_filter: Vec<WireFilterRule>,
    pub user_logins: BTreeMap<i64, String>,
}

impl NetMapSnapshot {
    pub fn apply(&mut self, resp: WireMapResponse) {
        if let Some(url) = resp.ping_request.filter(|p| p.types.is_empty() && !p.url.is_empty()).map(|p| p.url) {
            tokio::spawn(async move {
                if let Ok(parsed) = Url::parse(&url) {
                    let _ = http1_request("HEAD", &parsed).await;
                }
            });
        }
        if resp.keep_alive {
            return;
        }
        if !resp.domain.is_empty() {
            self.domain = resp.domain;
        }
        for profile in resp.user_profiles {
            if !profile.login_name.is_empty() {
                self.user_logins.insert(profile.id, profile.login_name);
            }
        }
        if let Some(self_node) = resp.node {
            self.self_user_id = self_node.user;
            let (v4, v6) = parse_node_ips(&self_node.addresses);
            if v4.is_some() {
                self.ipv4 = v4;
            }
            if v6.is_some() {
                self.ipv6 = v6;
            }
            if self_node.home_derp != 0 {
                self.home_derp = self_node.home_derp;
            }
        }
        if let Some(login) = self.user_logins.get(&self.self_user_id) {
            self.login_name = login.clone();
        }
        if let Some(dm) = resp.derp_map
            && !dm.regions.is_empty()
        {
            self.derp_map = dm;
        }
        if let Some(pf) = resp.packet_filter {
            self.packet_filter = pf;
        }
        if let Some(full_peers) = resp.peers {
            self.peers.clear();
            for p in &full_peers {
                if let Some(info) = PeerInfo::from_wire(p) {
                    self.peers.insert(info.id, info);
                }
            }
        } else {
            for removed in resp.peers_removed {
                self.peers.remove(&removed);
            }
            for changed in &resp.peers_changed {
                if let Some(info) = PeerInfo::from_wire(changed) {
                    self.peers.insert(info.id, info);
                } else {
                    self.peers.remove(&changed.id);
                }
            }
        }
        for patch in resp.peers_changed_patch {
            if let Some(peer) = self.peers.get_mut(&patch.node_id) {
                if let Some(cap) = patch.cap {
                    peer.cap = cap;
                }
                if patch.derp_region != 0 {
                    peer.home_derp = patch.derp_region;
                }
                if let Some(eps) = patch.endpoints {
                    peer.endpoints = eps.iter().filter_map(|s| s.parse::<SocketAddr>().ok()).collect();
                }
                if let Some(k) = patch.key
                    && let Ok(nk) = parse_prefixed_key(&k, "nodekey")
                {
                    peer.node_key = nk;
                }
                if let Some(dk) = patch.disco_key
                    && let Ok(d) = parse_prefixed_key(&dk, "discokey")
                {
                    peer.disco_key = d;
                }
                if let Some(online) = patch.online {
                    peer.online = Some(online);
                }
            }
        }
        for (id, online) in resp.online_change {
            if let Some(peer) = self.peers.get_mut(&id) {
                peer.online = Some(online);
            }
        }
    }

    pub fn candidate_relay_keys(&self) -> Vec<[u8; 32]> {
        if self.packet_filter.is_empty() {
            return Vec::new();
        }
        let self_ips: Vec<IpAddr> = [self.ipv4.map(IpAddr::V4), self.ipv6.map(IpAddr::V6)]
            .into_iter()
            .flatten()
            .collect();
        if self_ips.is_empty() {
            return Vec::new();
        }
        let pref_derp = self.pick_preferred_derp();
        let mut candidates: Vec<(bool, bool, i64, [u8; 32])> = self
            .peers
            .values()
            .filter(|p| {
                p.cap >= RELAY_CAPABLE_VERSION
                    && p.disco_key != [0u8; 32]
                    && p.home_derp != 0
                    && p.online != Some(false)
                    && self.peer_is_relay_target(p, &self_ips)
            })
            .map(|p| (p.home_derp != pref_derp, p.online != Some(true), p.id, p.node_key))
            .collect();
        candidates.sort_unstable();
        candidates.into_iter().map(|(_, _, _, nk)| nk).collect()
    }

    fn peer_is_relay_target(&self, peer: &PeerInfo, self_ips: &[IpAddr]) -> bool {
        let peer_ips: [Option<IpAddr>; 2] = [peer.ipv4.map(IpAddr::V4), peer.ipv6.map(IpAddr::V6)];
        self.packet_filter.iter().any(|rule| {
            let src_ok = peer_ips
                .into_iter()
                .flatten()
                .any(|ip| rule.src_ips.iter().any(|spec| ip_matches_spec(ip, spec)));
            src_ok
                && rule.cap_grant.iter().any(|g| {
                    g.grants_relay_target()
                        && (g.dsts.is_empty()
                            || self_ips
                                .iter()
                                .any(|&ip| g.dsts.iter().any(|spec| ip_matches_spec(ip, spec))))
                })
        })
    }

    /// The home region before this node has measured them (`netcheck`): the one the control server has for it, which
    /// is the one it last advertised, while the map still lets it home there; else a custom region, then the lowest id.
    pub fn pick_preferred_derp(&self) -> u16 {
        if self.derp_map.regions.get(&self.home_derp).is_some_and(DerpRegion::homeable) {
            return self.home_derp;
        }
        self.derp_map
            .regions
            .values()
            .filter(|r| r.homeable())
            .min_by_key(|r| (r.region_id < 900, r.region_id))
            .map_or(0, |r| r.region_id)
    }
}

fn ip_matches_spec(ip: IpAddr, spec: &str) -> bool {
    let spec = spec.trim();
    if spec == "*" {
        return true;
    }
    if let Some((net_str, prefix_str)) = spec.split_once('/') {
        let (Ok(net), Ok(prefix)) = (net_str.parse::<IpAddr>(), prefix_str.parse::<u8>()) else {
            return false;
        };
        return match (ip, net) {
            (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
                prefix == 0 || (u32::from(a) & (u32::MAX << (32 - prefix))) == (u32::from(b) & (u32::MAX << (32 - prefix)))
            }
            (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
                prefix == 0
                    || (u128::from(a) & (u128::MAX << (128 - prefix))) == (u128::from(b) & (u128::MAX << (128 - prefix)))
            }
            _ => false,
        };
    }
    if let Some((lo_str, hi_str)) = spec.split_once('-') {
        return match (ip, lo_str.parse::<IpAddr>(), hi_str.parse::<IpAddr>()) {
            (IpAddr::V4(a), Ok(IpAddr::V4(lo)), Ok(IpAddr::V4(hi))) => (u32::from(lo)..=u32::from(hi)).contains(&u32::from(a)),
            (IpAddr::V6(a), Ok(IpAddr::V6(lo)), Ok(IpAddr::V6(hi))) => {
                (u128::from(lo)..=u128::from(hi)).contains(&u128::from(a))
            }
            _ => false,
        };
    }
    spec.parse::<IpAddr>().is_ok_and(|target| target == ip)
}

fn parse_node_ips(prefixes: &[String]) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
    let mut v4 = None;
    let mut v6 = None;
    for p in prefixes {
        let addr_part = p.split('/').next().unwrap_or(p);
        if let Ok(ip) = addr_part.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(a) if v4.is_none() => v4 = Some(a),
                IpAddr::V6(a) if v6.is_none() => v6 = Some(a),
                _ => {}
            }
        }
    }
    (v4, v6)
}

const fn os_name() -> &'static str {
    if cfg!(target_os = "ios") {
        "iOS"
    } else if cfg!(target_os = "macos") {
        "macOS"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    }
}

pub struct ControlSession {
    authority: String,
    h2_tx: SendRequest<Bytes>,
    driver: JoinHandle<()>,
}

impl Drop for ControlSession {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl ControlSession {
    pub async fn connect(control_url: &str, machine_key: &PrivateKey) -> Result<Self, Error> {
        let base = Url::parse(control_url).map_err(|e| Error::Protocol(format!("invalid Control URL: {e}")))?;
        let host = base
            .host_str()
            .ok_or_else(|| Error::Protocol("Control URL has no host".into()))?
            .to_owned();
        let is_https = base.scheme() == "https";
        let port = base.port_or_known_default().unwrap_or(if is_https { 443 } else { 80 });

        let mut key_url = base.clone();
        let clean_path = base.path().trim_end_matches('/');
        key_url.set_path(&format!("{clean_path}/key"));
        key_url.set_query(Some(&format!("v={CAPABILITY_VERSION}")));

        let (status, key_body) = http1_request("GET", &key_url).await?;
        if status != 200 {
            return Err(Error::Protocol(format!(
                "GET {key_url} failed with HTTP {status}: {}",
                String::from_utf8_lossy(&key_body)
            )));
        }
        let parsed_keys: ServerPubKeyResp =
            serde_json::from_slice(&key_body).map_err(|e| Error::Protocol(format!("invalid /key JSON: {e}")))?;
        let control_pub = parse_prefixed_key(&parsed_keys.public_key, "mkey")?;
        if control_pub == [0u8; 32] {
            return Err(Error::Protocol("control server returned empty ts2021 Noise key".into()));
        }

        let (init, hs) = ClientHandshake::initiate(machine_key, &control_pub, CAPABILITY_VERSION)?;
        let init_b64 = BASE64_STD.encode(init);
        let upgrade_path = if clean_path.is_empty() {
            "/ts2021".to_owned()
        } else {
            format!("{clean_path}/ts2021")
        };

        let stream = dial_stream(&host, port, is_https.then_some(host.as_str()), CertVerify::WebPki).await?;
        let host_hdr = match base.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.clone(),
        };
        let (stream, preread) = http1_upgrade(
            stream,
            "POST",
            &upgrade_path,
            &host_hdr,
            "tailscale-control-protocol",
            &[("X-Tailscale-Handshake", init_b64.as_str())],
        )
        .await?;

        let noise = hs.finish(stream, preread).await?;
        Self::from_h2_io(host_hdr, noise).await
    }

    pub(crate) async fn from_h2_io<S>(authority: String, io: S) -> Result<Self, Error>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (h2_tx, h2_conn) = h2::client::Builder::new()
            .initial_window_size(2 * 1024 * 1024)
            .initial_connection_window_size(4 * 1024 * 1024)
            .handshake(io)
            .await
            .map_err(|e| Error::Protocol(format!("ts2021 HTTP/2 handshake failed: {e}")))?;
        let driver = tokio::spawn(async move {
            let _ = h2_conn.await;
        });
        Ok(Self { authority, h2_tx, driver })
    }

    async fn post_raw(&self, path: &str, lb_key: &str, body: Vec<u8>) -> Result<(u16, RecvStream), Error> {
        let mut ready = self
            .h2_tx
            .clone()
            .ready()
            .await
            .map_err(|e| Error::Protocol(format!("ts2021 H2 connection closed: {e}")))?;
        let mut builder = Request::builder()
            .method("POST")
            .uri(format!("https://{}{path}", self.authority))
            .header("content-type", "application/json");
        if !lb_key.is_empty() {
            builder = builder.header("ts-lb", lb_key);
        }
        let req = builder.body(()).map_err(|e| Error::Protocol(e.to_string()))?;
        let (resp_fut, mut send_body) = ready
            .send_request(req, body.is_empty())
            .map_err(|e| Error::Protocol(format!("ts2021 H2 send_request: {e}")))?;
        let mut offset = 0;
        while offset < body.len() {
            let end = (offset + H2_CHUNK_LEN).min(body.len());
            send_body
                .send_data(Bytes::copy_from_slice(&body[offset..end]), end == body.len())
                .map_err(|e| Error::Protocol(format!("ts2021 H2 send_data: {e}")))?;
            offset = end;
        }
        let resp = resp_fut
            .await
            .map_err(|e| Error::Protocol(format!("ts2021 H2 response failed: {e}")))?;
        Ok((resp.status().as_u16(), resp.into_body()))
    }

    async fn post_json_once(&self, path: &str, lb_key: &str, body: Vec<u8>) -> Result<Vec<u8>, Error> {
        let (status, rx) = self.post_raw(path, lb_key, body).await?;
        let buf = read_h2_body(rx, 2 * 1024 * 1024, true).await?;
        if status != 200 {
            return Err(Error::Protocol(format!(
                "{path} HTTP {status}: {}",
                String::from_utf8_lossy(&buf).trim()
            )));
        }
        Ok(buf)
    }

    async fn post_map(&self, state: &TailnetState, node_pub: &[u8; 32], disco_pub: &[u8; 32], req: MapParams) -> Result<(u16, RecvStream), Error> {
        let node_key = format_prefixed_key("nodekey", node_pub);
        let disco_key = format_prefixed_key("discokey", disco_pub);
        let (endpoints, endpoint_types) = req.endpoints.into_iter().map(|(ep, kind)| (ep, kind as i32)).unzip();
        let map_req = MapReq {
            version: CAPABILITY_VERSION,
            compress: "",
            keep_alive: req.keep_alive,
            node_key: node_key.clone(),
            disco_key,
            stream: req.stream,
            omit_peers: req.omit_peers,
            read_only: req.read_only,
            hostinfo: build_hostinfo(state, req.net_info),
            endpoints,
            endpoint_types,
        };
        let body = serde_json::to_vec(&map_req).map_err(|e| Error::Protocol(e.to_string()))?;
        self.post_raw("/machine/map", &node_key, body).await
    }

    pub async fn register(
        &self,
        state: &TailnetState,
        node_pub: &[u8; 32],
        auth_key: Option<&str>,
        followup: &str,
        logout: bool,
    ) -> Result<RegisterResp, Error> {
        let node_key_str = format_prefixed_key("nodekey", node_pub);
        let nl_key_str = format_prefixed_key("nlpub", &state.nl_public()?);
        let req = RegisterReq {
            version: CAPABILITY_VERSION,
            node_key: node_key_str.clone(),
            nl_key: nl_key_str,
            auth: auth_key.filter(|s| !s.is_empty()).map(|k| RegisterAuthReq { auth_key: k }),
            expiry: if logout { "1970-01-01T00:02:03Z" } else { "0001-01-01T00:00:00Z" },
            followup,
            hostinfo: build_hostinfo(state, None),
        };
        let body = serde_json::to_vec(&req).map_err(|e| Error::Protocol(e.to_string()))?;
        let resp_bytes = self.post_json_once("/machine/register", &node_key_str, body).await?;
        let resp: RegisterResp = serde_json::from_slice(&resp_bytes)
            .map_err(|e| Error::Protocol(format!("invalid RegisterResponse: {e}")))?;
        if !resp.error.is_empty() {
            return Err(Error::Auth(Problem::Refused { message: resp.error }));
        }
        Ok(resp)
    }

    /// Sends a non-streaming (`Stream: false, OmitPeers: true`) state update to advertise `DiscoKey`, `Endpoints` with
    /// their `EndpointTypes`, and `PreferredDERP` (required for `CapabilityVersion >= 68`).
    pub async fn send_map_update(
        &self,
        state: &TailnetState,
        node_pub: &[u8; 32],
        disco_pub: &[u8; 32],
        endpoints: &[(SocketAddr, EndpointType)],
        preferred_derp: u16,
    ) -> Result<(), Error> {
        let (status, rx) = self
            .post_map(
                state,
                node_pub,
                disco_pub,
                MapParams {
                    keep_alive: false,
                    stream: false,
                    omit_peers: true,
                    read_only: false,
                    net_info: Some(NetInfoReq { working_udp: true, preferred_derp }),
                    endpoints: endpoints.iter().map(|(ep, kind)| (ep.to_string(), *kind)).collect(),
                },
            )
            .await?;
        let buf = read_h2_body(rx, 64 * 1024, false).await?;
        if status != 200 {
            return Err(Error::Protocol(format!(
                "/machine/map HTTP {status}: {}",
                String::from_utf8_lossy(&buf).trim()
            )));
        }
        Ok(())
    }

    /// Read-only `/machine/map` check (`Stream: false, OmitPeers: true, ReadOnly: true`) used while waiting
    /// for interactive browser OAuth approval. Returns `Ok(None)` until `NodeKey` is bound and authorized.
    pub async fn probe_authorized(
        &self,
        state: &TailnetState,
        node_pub: &[u8; 32],
        disco_pub: &[u8; 32],
    ) -> Result<Option<NetMapSnapshot>, Error> {
        let (status, rx) = self
            .post_map(
                state,
                node_pub,
                disco_pub,
                MapParams {
                    keep_alive: false,
                    stream: false,
                    omit_peers: true,
                    read_only: true,
                    net_info: None,
                    endpoints: Vec::new(),
                },
            )
            .await?;
        if status != 200 {
            let _ = read_h2_body(rx, 4096, false).await;
            if matches!(status, 400 | 401 | 403 | 404 | 410 | 429) {
                return Ok(None);
            }
            return Err(Error::Protocol(format!("/machine/map probe HTTP {status}")));
        }
        let mut stream = MapStream { rx, buf: BytesMut::with_capacity(16 * 1024) };
        let wire = loop {
            let msg = stream.next().await?;
            if !msg.keep_alive {
                break msg;
            }
        };
        let Some(ref self_node) = wire.node else {
            return Ok(None);
        };
        if self_node.expired || self_node.machine_authorized == Some(false) || self_node.addresses.is_empty() {
            return Ok(None);
        }
        let mut snap = NetMapSnapshot::default();
        snap.apply(wire);
        Ok(Some(snap))
    }

    pub async fn open_map_stream(
        &self,
        state: &TailnetState,
        node_pub: &[u8; 32],
        disco_pub: &[u8; 32],
    ) -> Result<MapStream, Error> {
        let (status, rx) = self
            .post_map(
                state,
                node_pub,
                disco_pub,
                MapParams {
                    keep_alive: true,
                    stream: true,
                    omit_peers: false,
                    read_only: false,
                    net_info: None,
                    endpoints: Vec::new(),
                },
            )
            .await?;
        if status != 200 {
            let err_buf = read_h2_body(rx, 4096, false).await.unwrap_or_default();
            if status == 404 {
                return Err(Error::Auth(Problem::NodeRemoved));
            }
            return Err(Error::Protocol(format!(
                "/machine/map HTTP {status}: {}",
                String::from_utf8_lossy(&err_buf).trim()
            )));
        }
        Ok(MapStream { rx, buf: BytesMut::with_capacity(16 * 1024) })
    }
}

struct MapParams {
    keep_alive: bool,
    stream: bool,
    omit_peers: bool,
    read_only: bool,
    net_info: Option<NetInfoReq>,
    endpoints: Vec<(String, EndpointType)>,
}

async fn read_h2_body(mut rx: RecvStream, limit: usize, fail_on_overflow: bool) -> Result<Vec<u8>, Error> {
    let mut buf = Vec::new();
    while let Some(chunk) = rx.data().await {
        let chunk = chunk.map_err(|e| Error::Protocol(format!("ts2021 body read: {e}")))?;
        let _ = rx.flow_control().release_capacity(chunk.len());
        if buf.len() + chunk.len() > limit {
            if fail_on_overflow {
                return Err(Error::Protocol("control response exceeded size limit".into()));
            }
            let take = limit.saturating_sub(buf.len());
            buf.extend_from_slice(&chunk[..take]);
            break;
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

pub struct MapStream {
    rx: RecvStream,
    buf: BytesMut,
}

impl MapStream {
    pub async fn next(&mut self) -> Result<WireMapResponse, Error> {
        tokio::time::timeout(MAP_WATCHDOG, self.read_one())
            .await
            .map_err(|_| Error::Protocol("Tailscale map stream watchdog timed out".into()))?
    }

    async fn read_one(&mut self) -> Result<WireMapResponse, Error> {
        while self.buf.len() < 4 {
            self.fill().await?;
        }
        let msg_len = u32::from_le_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
        if msg_len > MAX_MAP_MSG_LEN {
            return Err(Error::Protocol(format!("MapResponse length {msg_len} exceeds max")));
        }
        self.buf.advance(4);
        while self.buf.len() < msg_len {
            self.fill().await?;
        }
        let raw = self.buf.split_to(msg_len);
        serde_json::from_slice(&raw).map_err(|e| Error::Protocol(format!("MapResponse JSON decode failed: {e}")))
    }

    async fn fill(&mut self) -> Result<(), Error> {
        let chunk = self
            .rx
            .data()
            .await
            .ok_or(Error::Closed)?
            .map_err(|e| Error::Protocol(format!("map stream read: {e}")))?;
        let _ = self.rx.flow_control().release_capacity(chunk.len());
        self.buf.extend_from_slice(&chunk);
        Ok(())
    }
}
