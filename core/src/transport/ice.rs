//! Section 11: the pair ICE finds, as one more way between a client and a host. Physical interfaces are gathered here
//! and scoped to their own links, STUN maps the NAT straight over the physical uplink even when a local `utun` proxy
//! claims the default route or answers DNS with Fake-IPs, and webrtc-ice checks the pairs; the selected pair joins the
//! client's `Paths` and the host's `Port`, so the QUIC connections that run between them take it when it is the best
//! way there is, and leave it for a better one.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use stun::agent::TransactionId;
use stun::message::{BINDING_REQUEST, Getter, Message, is_message};
use stun::xoraddr::XorMappedAddress;
use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;
use webrtc_ice::agent::Agent;
use webrtc_ice::agent::agent_config::AgentConfig;
use webrtc_ice::candidate::candidate_base::{CandidateBaseConfig, unmarshal_candidate};
use webrtc_ice::candidate::candidate_host::CandidateHostConfig;
use webrtc_ice::candidate::candidate_peer_reflexive::CandidatePeerReflexiveConfig;
use webrtc_ice::candidate::candidate_server_reflexive::CandidateServerReflexiveConfig;
use webrtc_ice::candidate::{Candidate, CandidateType};
use webrtc_ice::mdns::MulticastDnsMode;
use webrtc_ice::network_type::NetworkType;
use webrtc_ice::state::ConnectionState;
use webrtc_ice::url::Url;
use webrtc_util::Conn;

use super::link::{bind_interface, bypass_interface, is_fake_ip, is_usable_ip, physical_addresses};
use super::{Connection, Error, Inbound, PathKind, Paths, Port, Reply, Sink, Way};

/// How long the client checks pairs once it has the answer, when both ends have relay candidates.
const ICE_TIMEOUT: Duration = Duration::from_secs(30);
/// Without relay pairs: all STUN checks and the 7 birthday-probe rounds (~7.8 s) fit, with room for a late pair.
const PUNCH_TIMEOUT: Duration = Duration::from_secs(12);
/// The host starts checking when it sends its answer, the client only once the answer reached it through a mailbox,
/// so the host waits this much longer than the client would before it gives up on the attempt.
const ANSWER_SLACK: Duration = Duration::from_secs(5);
const GATHER_TIMEOUT: Duration = Duration::from_millis(1500);
/// Binding requests to a STUN server that hasn't answered go out again at these offsets from the first.
const STUN_RESENDS: [Duration; 3] = [Duration::ZERO, Duration::from_millis(250), Duration::from_millis(600)];
/// Two answers classify the NAT at once; with one answer, wait at most `STUN_SETTLE` for a second.
const STUN_SETTLE: Duration = Duration::from_millis(400);
const STUN_DEADLINE: Duration = Duration::from_millis(1200);
/// Public resolvers queried over the physical link when the system resolver hands back a Fake-IP (`198.18.0.0/15`).
const DIRECT_DNS: [SocketAddr; 2] = [
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(223, 5, 5, 5), 53)),
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53)),
];
const DNS_TIMEOUT: Duration = Duration::from_millis(800);
/// The sockets sprayed toward a peer's server-reflexive candidate: one file descriptor each. Against M = 96 mapped
/// ports among N = 64512, a round of K = 448 random probes hits with 1 - e^(-MK/N), about 49%; four rounds about
/// 93%, and all seven rounds over 99%.
const SPRAY_SOCKETS: usize = 96;
/// Probes from a server-reflexive candidate: rounds of distinct random ports, `PROBE_BATCH` every `PROBE_INTERVAL`, so
/// a round takes ~1.12 s (~400 pkt/s, all 7 rounds in ~7.8 s), paced below gateways' flood protection.
const PROBE_ROUND: usize = 448;
const PROBE_ROUNDS: usize = 7;
const PROBE_BATCH: usize = 4;
const PROBE_INTERVAL: Duration = Duration::from_millis(10);
/// Every unprivileged port: a carrier NAT that allocates port blocks may map a subscriber anywhere. 4500 (IPsec NAT
/// traversal) is left out.
const PROBE_PORTS: std::ops::RangeInclusive<u16> = 1024..=65_535;
/// The RTP component: QUIC runs over the one component ICE checks here.
const COMPONENT: u16 = 1;
/// Larger than any datagram, so none is cut short on its way from the agent.
const DATAGRAM: usize = 65_536;

/// A STUN or TURN server from an `iceServers` list, one URL each. Empty `username` and `credential` mean none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IceServer {
    pub url: String,
    pub username: String,
    pub credential: String,
}

/// How a side's NAT maps its sockets, from the mappings STUN servers saw: `Independent` when they all saw the same one,
/// `Dependent` when they saw different ones, `Unknown` with fewer than two answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mapping {
    Independent,
    Dependent,
    Unknown,
}

/// One side's agent for one attempt: gather candidates, exchange them and the credentials, then `join` or answer.
pub struct IceAgent {
    agent: Closing,
    /// The server-reflexive candidate and physical-interface host candidates, ready before `candidates()` is called.
    initial: Vec<String>,
    /// Relay candidates arriving from TURN allocations, only when `has_local_relay`.
    gathered: Option<mpsc::UnboundedReceiver<Option<String>>>,
    mapping: Mapping,
    /// Physical IPv4 interface index to bind unbound sockets to when a `utun` tunnel claims the default route.
    bypass: Option<u32>,
    has_local_relay: bool,
    /// Set once both ends have relay candidates (`add_pair` pairs relay only with relay).
    can_relay: AtomicBool,
}

impl IceAgent {
    /// Gathers physical-interface host candidates, starts TURN allocations if any, and maps the NAT with the STUN
    /// servers: the socket that asked them becomes this side's server-reflexive candidate. Loopback addresses are
    /// candidates only for tests.
    pub async fn gather(servers: &[IceServer], include_loopback: bool) -> Result<Self, Error> {
        let (stun, turn): (Vec<&IceServer>, Vec<&IceServer>) = servers.iter().partition(|server| server.url.starts_with("stun:"));
        let urls = turn.into_iter().map(server_url).collect::<Result<Vec<_>, _>>()?;
        let has_local_relay = !urls.is_empty();
        // Host candidates are bound and scoped to physical links below; webrtc-ice gathers TURN allocations alone.
        let candidate_types = if has_local_relay { vec![CandidateType::Relay] } else { vec![CandidateType::Host] };
        let agent = Closing::new(
            Agent::new(AgentConfig {
                urls,
                candidate_types,
                network_types: vec![NetworkType::Udp4, NetworkType::Udp6],
                multicast_dns_mode: MulticastDnsMode::Disabled,
                include_loopback,
                check_interval: Duration::from_millis(150),
                srflx_acceptance_min_wait: Some(Duration::from_millis(100)),
                prflx_acceptance_min_wait: Some(Duration::from_millis(200)),
                ..Default::default()
            })
            .await?,
        );
        let gathered = if has_local_relay {
            let (sender, receiver) = mpsc::unbounded_channel();
            agent.agent.on_candidate(Box::new(move |candidate| {
                if candidate.as_ref().is_none_or(|candidate| candidate.candidate_type() == CandidateType::Relay) {
                    let _ = sender.send(candidate.map(|candidate| format!("candidate:{}", candidate.marshal())));
                }
                Box::pin(std::future::ready(()))
            }));
            agent.agent.gather_candidates()?;
            Some(receiver)
        } else {
            None
        };
        let interfaces = physical_addresses(include_loopback);
        let tunnel = if include_loopback { None } else { bypass_interface(false) };
        if let Some(index) = tunnel {
            log::info!("default route runs through a tunnel; binding STUN and punch sockets to interface #{index}");
        }
        let hosts = gather_hosts(&agent.agent, &interfaces).await?;
        let (mapping, reflexive, bypass) = map_nat(&agent.agent, &stun, include_loopback, tunnel).await?;
        let mut initial: Vec<String> = reflexive.into_iter().collect();
        initial.extend(hosts);
        Ok(IceAgent {
            agent,
            initial,
            gathered,
            mapping,
            bypass,
            has_local_relay,
            can_relay: AtomicBool::new(false),
        })
    }

    /// The candidates gathered, each once, waiting up to `GATHER_TIMEOUT` only when TURN allocations are in flight.
    /// Lines are in the SDP form of section 11, `candidate:` included.
    pub async fn candidates(&mut self) -> Vec<String> {
        if let Some(mut gathered) = self.gathered.take() {
            let _ = tokio::time::timeout(GATHER_TIMEOUT, async {
                while let Some(Some(candidate)) = gathered.recv().await {
                    self.initial.push(candidate);
                }
            })
            .await;
        }
        self.initial.clone()
    }

    pub fn mapping(&self) -> Mapping {
        self.mapping
    }

    pub async fn credentials(&self) -> (String, String) {
        self.agent.agent.get_local_user_credentials().await
    }

    /// Adds the other side's candidates and mapping. Where one side's NAT is symmetric and the other's is not, they
    /// punch by birthday collision: the symmetric side sprays sockets toward the other's server-reflexive candidate,
    /// and the other side probes random ports (see `spray` and `probe_peer`). An attempt punches or relays, never
    /// both: the pair an agent selects is final, and it would settle for a relayed one while the probes still run.
    pub async fn add_remote(&self, candidates: &[String], peer: Mapping) -> Result<(), Error> {
        let remotes = candidates
            .iter()
            .map(|candidate| {
                let raw = candidate.strip_prefix("candidate:").unwrap_or(candidate);
                Ok::<_, Error>(Arc::new(unmarshal_candidate(raw)?) as Arc<dyn Candidate + Send + Sync>)
            })
            .collect::<Result<Vec<_>, _>>()?;
        // An attempt relays or punches (see above), whatever the other side sent: an agent with relay candidates pairs
        // with relay candidates alone, one without them with the rest alone.
        let remotes: Vec<_> =
            remotes.into_iter().filter(|remote| (remote.candidate_type() == CandidateType::Relay) == self.has_local_relay).collect();
        if self.has_local_relay && !remotes.is_empty() {
            self.can_relay.store(true, Ordering::Relaxed);
        }
        remotes.iter().try_for_each(|remote| self.agent.agent.add_remote_candidate(remote))?;
        match (self.mapping, peer) {
            (Mapping::Dependent, Mapping::Independent) => self.spray().await?,
            (Mapping::Independent, Mapping::Dependent) => self.probe_peer(&remotes),
            (ours, theirs) => log::info!("NAT {ours:?} with {theirs:?}: no birthday punching"),
        }
        Ok(())
    }

    /// How long checks may run before the attempt is given up: longer with relay pairs, whose TURN permissions take
    /// a while.
    fn check_timeout(&self) -> Duration {
        if self.can_relay.load(Ordering::Relaxed) { ICE_TIMEOUT } else { PUNCH_TIMEOUT }
    }

    /// The controlling side: checks until a pair is selected, then adds it to `paths` as a way to the host, named
    /// `label`. Whether the host answered over it: a pair that reaches no host, or another one, is taken out again.
    pub async fn join(self, paths: &Paths, label: String, remote_ufrag: String, remote_pwd: String) -> Result<bool, Error> {
        let timeout = self.check_timeout();
        let (_cancel, cancel) = mpsc::channel(1);
        let conn: Arc<dyn Conn + Send + Sync> =
            tokio::time::timeout(timeout, self.agent.agent.dial(cancel, remote_ufrag, remote_pwd))
                .await
                .map_err(|_| Error::IceTimeout(timeout))??;
        let selected = Selected::new(&self.agent.agent, &conn)?;
        let way = Arc::new(PairWay {
            kind: selected.kind,
            remote: selected.remote.ip(),
            outbound: outbound(Arc::clone(&conn)),
            conn,
            agent: self.agent,
        });
        let id = paths.add(format!("ice {}", selected.pair), label, way, false);
        Ok(paths.probed(id).await)
    }

    /// The controlled side: waits for the pair the controlling side selects, then answers the client's datagrams over
    /// it through `port`, until ICE fails or closes, or the listener that `listening` feeds does. A client lets go of
    /// a pair it has no use for, and ICE on this side then fails. Gives the selected pair.
    pub(super) async fn answer(
        self,
        remote_ufrag: String,
        remote_pwd: String,
        port: Arc<Port>,
        listening: mpsc::Sender<Connection>,
    ) -> Result<String, Error> {
        let timeout = self.check_timeout() + ANSWER_SLACK;
        let (_cancel, cancel) = mpsc::channel(1);
        let conn: Arc<dyn Conn + Send + Sync> =
            tokio::time::timeout(timeout, self.agent.agent.accept(cancel, remote_ufrag, remote_pwd))
                .await
                .map_err(|_| Error::IceTimeout(timeout))??;
        let selected = Selected::new(&self.agent.agent, &conn)?;
        let ended = Arc::new(Notify::new());
        let on_state = Arc::clone(&ended);
        self.agent.agent.on_connection_state_change(Box::new(move |state| {
            if matches!(state, ConnectionState::Failed | ConnectionState::Closed) {
                on_state.notify_one();
            }
            Box::pin(std::future::ready(()))
        }));
        let way: Arc<dyn Reply> = Arc::new(PairReply { kind: selected.kind, outbound: outbound(Arc::clone(&conn)) });
        let (agent, remote) = (self.agent, selected.remote);
        tokio::spawn(async move {
            let mut buffer = vec![0; DATAGRAM];
            loop {
                let length = tokio::select! {
                    received = conn.recv(&mut buffer) => match received {
                        Ok(length) => length,
                        Err(_) => break,
                    },
                    () = ended.notified() => break,
                    () = listening.closed() => break,
                };
                port.deliver(&way, Inbound { payload: Bytes::copy_from_slice(&buffer[..length]), from: remote, to: None }).await;
            }
            port.close(remote);
            drop(agent);
        });
        Ok(selected.pair)
    }

    /// Opens a socket per port the symmetric NAT may map: each is a local peer-reflexive candidate, whose checks toward
    /// the peer's server-reflexive candidate open this NAT's mappings toward it. The peer's probes then reach one.
    async fn spray(&self) -> Result<(), Error> {
        raise_open_files();
        for _ in 0..SPRAY_SOCKETS {
            let socket = UdpSocket::bind("0.0.0.0:0").await?;
            if let Some(index) = self.bypass {
                let _ = bind_interface(&socket, index, false);
            }
            let port = socket.local_addr()?.port();
            let candidate: Arc<dyn Candidate + Send + Sync> = Arc::new(
                CandidatePeerReflexiveConfig {
                    base_config: CandidateBaseConfig {
                        candidate_id: String::new(),
                        network: "udp".to_owned(),
                        address: "0.0.0.0".to_owned(),
                        port,
                        component: COMPONENT,
                        priority: 0,
                        foundation: String::new(),
                        conn: Some(Arc::new(socket)),
                        initialized_ch: None,
                    },
                    rel_addr: "0.0.0.0".to_owned(),
                    rel_port: 0,
                }
                .new_candidate_peer_reflexive()?,
            );
            self.agent.agent.add_local_candidate(&candidate).await?;
        }
        log::info!("sprayed {SPRAY_SOCKETS} sockets toward the peer's server-reflexive candidate");
        Ok(())
    }

    /// Probes the symmetric peer's ports from this side's server-reflexive candidate, once the checks start.
    fn probe_peer(&self, remotes: &[Arc<dyn Candidate + Send + Sync>]) {
        let peer = remotes
            .iter()
            .find(|candidate| candidate.candidate_type() == CandidateType::ServerReflexive)
            .and_then(|candidate| candidate.address().parse::<IpAddr>().ok());
        let Some(ip) = peer else {
            log::info!("NAT Independent with Dependent: the peer has no server-reflexive candidate to probe");
            return;
        };
        log::info!("probing {PROBE_ROUNDS} rounds of {PROBE_ROUND} random ports at {ip}");
        self.agent.agent.probe(probe_targets(ip), PROBE_BATCH, PROBE_INTERVAL);
    }
}

fn server_url(server: &IceServer) -> Result<Url, webrtc_ice::Error> {
    let mut url = Url::parse_url(&server.url)?;
    url.username = server.username.clone();
    url.password = server.credential.clone();
    Ok(url)
}

/// Binds one UDP socket per `(interface, ip)` and scopes non-loopback sockets to their own interface, so checks from a
/// physical host candidate leave on that physical wire even when a tunnel claims `0.0.0.0/1`.
async fn gather_hosts(agent: &Agent, interfaces: &[(String, IpAddr)]) -> Result<Vec<String>, Error> {
    let mut hosts = Vec::with_capacity(interfaces.len());
    for (name, ip) in interfaces {
        let Ok(socket) = UdpSocket::bind(SocketAddr::new(*ip, 0)).await else { continue };
        #[cfg(unix)]
        if !ip.is_loopback()
            && let Ok(index) = nix::net::if_::if_nametoindex(name.as_str())
        {
            let _ = bind_interface(&socket, index, ip.is_ipv6());
        }
        #[cfg(not(unix))]
        let _ = name;
        let port = socket.local_addr()?.port();
        let candidate: Arc<dyn Candidate + Send + Sync> = Arc::new(
            CandidateHostConfig {
                base_config: CandidateBaseConfig {
                    candidate_id: String::new(),
                    network: "udp".to_owned(),
                    address: ip.to_string(),
                    port,
                    component: COMPONENT,
                    priority: 0,
                    foundation: String::new(),
                    conn: Some(Arc::new(socket)),
                    initialized_ch: None,
                },
                ..Default::default()
            }
            .new_candidate_host()?,
        );
        agent.add_local_candidate(&candidate).await?;
        hosts.push(format!("candidate:{}", candidate.marshal()));
    }
    Ok(hosts)
}

/// Maps the NAT with `servers`, and makes the socket that asked them this side's server-reflexive candidate on the first
/// answer's mapping. Nil when none answered: then there is no candidate, and nothing to punch with. Asks over the
/// physical link `tunnel` names first; when nothing answers there (a full-tunnel VPN may be the only way out), asks
/// along the default route instead. Also returns the link the mapping was found on, for the punch sockets.
async fn map_nat(
    agent: &Agent,
    servers: &[&IceServer],
    include_loopback: bool,
    tunnel: Option<u32>,
) -> Result<(Mapping, Option<String>, Option<u32>), Error> {
    let addresses = stun_addresses(servers, include_loopback, tunnel).await;
    let bound = map_ports(&addresses, tunnel).await?;
    let (bypass, (socket, mapped)) = if tunnel.is_some() && bound.1.is_empty() && !addresses.is_empty() {
        log::info!("no STUN server answered over the physical link; asking through the tunnel");
        (None, map_ports(&addresses, None).await?)
    } else {
        (tunnel, bound)
    };
    let mapping = classify(&mapped);
    log::info!("NAT {mapping:?}: {mapped:?} from {} of {} STUN servers", mapped.len(), addresses.len());
    let Some((socket, first)) = socket.zip(mapped.first().copied()) else {
        return Ok((mapping, None, bypass));
    };
    let local = socket.local_addr()?;
    let conn: Arc<dyn Conn + Send + Sync> = Arc::new(socket);
    let candidate: Arc<dyn Candidate + Send + Sync> = Arc::new(
        CandidateServerReflexiveConfig {
            base_config: CandidateBaseConfig {
                candidate_id: String::new(),
                network: "udp".to_owned(),
                address: first.ip().to_string(),
                port: first.port(),
                component: COMPONENT,
                priority: 0,
                foundation: String::new(),
                conn: Some(conn),
                initialized_ch: None,
            },
            rel_addr: local.ip().to_string(),
            rel_port: local.port(),
        }
        .new_candidate_server_reflexive()?,
    );
    agent.add_local_candidate(&candidate).await?;
    Ok((mapping, Some(format!("candidate:{}", candidate.marshal())), bypass))
}

/// Distinct `SocketAddr`s of one address family (IPv4 preferred, IPv6 on IPv6-only links) across `servers`, resolved
/// concurrently; duplicates and Fake-IP answers are dropped. A name the system resolved to Fake-IPs only is asked of
/// `DIRECT_DNS` over the physical link; any other name the system couldn't resolve is left unresolved.
async fn stun_addresses(servers: &[&IceServer], include_loopback: bool, bypass: Option<u32>) -> Vec<SocketAddr> {
    let allowed = move |ip: IpAddr| (include_loopback && ip.is_loopback()) || is_usable_ip(ip);
    let mut lookups = JoinSet::new();
    for (index, server) in servers.iter().enumerate() {
        let Ok(url) = Url::parse_url(&server.url) else { continue };
        lookups.spawn(async move {
            if let Ok(ip) = url.host.parse::<IpAddr>() {
                if !allowed(ip) {
                    return (index, None, None);
                }
                let addr = SocketAddr::new(ip, url.port);
                return if ip.is_ipv4() { (index, Some(addr), None) } else { (index, None, Some(addr)) };
            }
            let mut v4 = None;
            let mut v6 = None;
            let mut fake = false;
            if let Ok(addrs) = tokio::net::lookup_host((url.host.as_str(), url.port)).await {
                for addr in addrs {
                    fake |= matches!(addr.ip(), IpAddr::V4(v4) if is_fake_ip(v4));
                    match addr {
                        SocketAddr::V4(_) if v4.is_none() && allowed(addr.ip()) => v4 = Some(addr),
                        SocketAddr::V6(_) if v6.is_none() && allowed(addr.ip()) => v6 = Some(addr),
                        _ => {}
                    }
                }
            }
            if v4.is_none() && fake {
                v4 = resolve_a_direct(&url.host, bypass).await.map(|ip| SocketAddr::new(IpAddr::V4(ip), url.port));
            }
            (index, v4, v6)
        });
    }
    let mut resolved = Vec::new();
    while let Some(Ok(item)) = lookups.join_next().await {
        resolved.push(item);
    }
    resolved.sort_unstable_by_key(|(index, _, _)| *index);
    let dedup = |family: Vec<SocketAddr>| {
        let mut seen = HashSet::new();
        family.into_iter().filter(|addr| seen.insert(*addr)).collect::<Vec<_>>()
    };
    let v4 = dedup(resolved.iter().filter_map(|(_, v4, _)| *v4).collect());
    if !v4.is_empty() {
        return v4;
    }
    dedup(resolved.into_iter().filter_map(|(_, _, v6)| v6).collect())
}

/// Queries `DIRECT_DNS` straight over the physical link when `mDNSResponder` is poisoned by a local Fake-IP resolver.
async fn resolve_a_direct(host: &str, bypass: Option<u32>) -> Option<Ipv4Addr> {
    let id: u16 = rand::random();
    let query = build_dns_a_query(host, id)?;
    let socket = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    if let Some(index) = bypass {
        bind_interface(&socket, index, false).ok()?;
    }
    let mut sent = false;
    for resolver in DIRECT_DNS {
        sent |= socket.send_to(&query, resolver).await.is_ok();
    }
    if !sent {
        return None;
    }
    let mut buffer = [0u8; 512];
    tokio::time::timeout(DNS_TIMEOUT, async {
        loop {
            let (len, from) = socket.recv_from(&mut buffer).await.ok()?;
            if DIRECT_DNS.contains(&from)
                && let Some(ip) = parse_dns_a_response(&buffer[..len], id)
            {
                return Some(ip);
            }
        }
    })
    .await
    .ok()
    .flatten()
}

fn build_dns_a_query(host: &str, id: u16) -> Option<Vec<u8>> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() {
        return None;
    }
    let [hi, lo] = id.to_be_bytes();
    let mut packet = vec![hi, lo, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return None;
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
    (packet.len() <= 512).then_some(packet)
}

fn skip_dns_name(packet: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        let &len = packet.get(offset)?;
        match len & 0xC0 {
            0x00 if len == 0 => return Some(offset + 1),
            0x00 => offset = offset.checked_add(1 + usize::from(len))?,
            0xC0 => return (offset + 2 <= packet.len()).then_some(offset + 2),
            _ => return None,
        }
    }
}

fn parse_dns_a_response(packet: &[u8], expected_id: u16) -> Option<Ipv4Addr> {
    if packet.len() < 12
        || u16::from_be_bytes([packet[0], packet[1]]) != expected_id
        || packet[2] & 0x80 == 0
        || packet[3] & 0x0F != 0
    {
        return None;
    }
    let questions = u16::from_be_bytes([packet[4], packet[5]]);
    let answers = u16::from_be_bytes([packet[6], packet[7]]);
    let mut offset = 12;
    for _ in 0..questions {
        offset = skip_dns_name(packet, offset)?.checked_add(4)?;
    }
    for _ in 0..answers {
        offset = skip_dns_name(packet, offset)?;
        let header = packet.get(offset..offset + 10)?;
        let rr_type = u16::from_be_bytes([header[0], header[1]]);
        let rr_class = u16::from_be_bytes([header[2], header[3]]);
        let rdlen = usize::from(u16::from_be_bytes([header[8], header[9]]));
        offset += 10;
        let rdata = packet.get(offset..offset + rdlen)?;
        offset += rdlen;
        if rr_type == 1
            && rr_class == 1
            && let Ok(octets) = <[u8; 4]>::try_from(rdata)
        {
            let ip = Ipv4Addr::from(octets);
            if is_usable_ip(IpAddr::V4(ip)) {
                return Some(ip);
            }
        }
    }
    None
}

/// One socket sends a binding request to each address and reads the mapping each answer saw, in the order of the
/// addresses. Stops as soon as two servers have answered, enough to classify the NAT.
async fn map_ports(addresses: &[SocketAddr], bypass: Option<u32>) -> Result<(Option<UdpSocket>, Vec<SocketAddr>), Error> {
    let Some(first) = addresses.first() else {
        return Ok((None, Vec::new()));
    };
    let ipv6 = first.is_ipv6();
    let socket = UdpSocket::bind(if ipv6 { "[::]:0" } else { "0.0.0.0:0" }).await?;
    if !ipv6
        && let Some(index) = bypass
    {
        let _ = bind_interface(&socket, index, false);
    }
    let requests =
        addresses.iter().map(|_| binding_request()).collect::<Result<Vec<_>, _>>().map_err(webrtc_ice::Error::from)?;
    let mut mapped: Vec<Option<SocketAddr>> = vec![None; addresses.len()];
    let enough = 2.min(addresses.len());
    let start = Instant::now();
    let mut round = 0;
    let mut first_answer: Option<Instant> = None;
    let mut buffer = vec![0; 1500];
    loop {
        let now = Instant::now();
        let deadline = first_answer.map_or(start + STUN_DEADLINE, |at| (at + STUN_SETTLE).min(start + STUN_DEADLINE));
        if now >= deadline || mapped.iter().filter(|a| a.is_some()).count() >= enough {
            break;
        }
        if STUN_RESENDS.get(round).is_some_and(|offset| now >= start + *offset) {
            for ((address, (_, raw)), _) in addresses.iter().zip(&requests).zip(&mapped).filter(|(_, answer)| answer.is_none()) {
                let _ = socket.send_to(raw, address).await;
            }
            round += 1;
            continue;
        }
        let next = STUN_RESENDS.get(round).map_or(deadline, |offset| (start + *offset).min(deadline));
        let received = tokio::select! {
            received = socket.recv_from(&mut buffer) => received,
            () = tokio::time::sleep_until(next) => continue,
        };
        let Ok((length, _)) = received else { break };
        let Some((id, address)) = binding_response(&buffer[..length]) else { continue };
        if address.is_ipv6() != ipv6 {
            continue;
        }
        let Some(index) = requests.iter().position(|(request, _)| *request == id) else { continue };
        mapped[index] = Some(address);
        first_answer.get_or_insert_with(Instant::now);
    }
    let found: Vec<SocketAddr> = mapped.into_iter().flatten().collect();
    let socket = (!found.is_empty()).then_some(socket);
    Ok((socket, found))
}

/// A STUN binding request, with its transaction.
pub(crate) fn binding_request() -> Result<(TransactionId, Vec<u8>), stun::Error> {
    let mut message = Message::new();
    message.build(&[Box::new(BINDING_REQUEST), Box::new(TransactionId::new())])?;
    Ok((message.transaction_id, message.raw))
}

/// The transaction of a STUN response and the mapping it saw; `None` for anything else, which a packet without STUN's
/// magic cookie is found to be without decoding it.
pub(crate) fn binding_response(packet: &[u8]) -> Option<(TransactionId, SocketAddr)> {
    if !is_message(packet) {
        return None;
    }
    let mut reply = Message::new();
    reply.unmarshal_binary(packet).ok()?;
    let mut xor = XorMappedAddress::default();
    xor.get_from(&reply).ok()?;
    Some((reply.transaction_id, SocketAddr::new(xor.ip, xor.port)))
}

/// Independent when every answer saw the same mapping, dependent when they differ; unknown with fewer than two answers.
fn classify(mapped: &[SocketAddr]) -> Mapping {
    let [first, rest @ ..] = mapped else { return Mapping::Unknown };
    if rest.is_empty() {
        return Mapping::Unknown;
    }
    if rest.iter().all(|address| address == first) { Mapping::Independent } else { Mapping::Dependent }
}

/// Rounds of distinct random ports in `PROBE_PORTS`, `PROBE_ROUND` each. Sequential prediction is not tried: NATs
/// randomize (RFC 6056), and a carrier's is shared by many subscribers whose mappings interleave.
fn probe_targets(ip: IpAddr) -> Vec<SocketAddr> {
    let span = usize::from(PROBE_PORTS.end() - PROBE_PORTS.start()) + 1;
    (0..PROBE_ROUNDS)
        .flat_map(|_| rand::seq::index::sample(&mut rand::rng(), span, PROBE_ROUND).into_iter())
        .map(|offset| PROBE_PORTS.start() + offset as u16)
        .filter(|port| *port != 4500)
        .map(|port| SocketAddr::new(ip, port))
        .collect()
}

/// Raises the soft open-file limit to the hard one, up to 4096: a spray is a socket per port. Apple's start at 256.
fn raise_open_files() {
    #[cfg(unix)]
    {
        use nix::sys::resource::{Resource, getrlimit, setrlimit};
        let Ok((soft, hard)) = getrlimit(Resource::RLIMIT_NOFILE) else { return };
        let wanted = hard.min(4096);
        if wanted > soft {
            let _ = setrlimit(Resource::RLIMIT_NOFILE, wanted, hard);
        }
    }
}

/// Closes the agent on the runtime it was created on when its owner lets go, even if dropped from an app thread
/// (such as UniFFI freeing a cancelled `join` future on Swift's executor).
struct Closing {
    agent: Arc<Agent>,
    runtime: tokio::runtime::Handle,
}

impl Closing {
    fn new(agent: Agent) -> Self {
        Closing { agent: Arc::new(agent), runtime: tokio::runtime::Handle::current() }
    }
}

impl Drop for Closing {
    fn drop(&mut self) {
        let agent = Arc::clone(&self.agent);
        self.runtime.spawn(async move {
            let _ = agent.close().await;
        });
    }
}

/// The pair an agent selected: what it runs over, and where its datagrams come from.
struct Selected {
    kind: PathKind,
    remote: SocketAddr,
    /// `type address:port to type address:port`, for logs.
    pair: String,
}

impl Selected {
    fn new(agent: &Agent, conn: &Arc<dyn Conn + Send + Sync>) -> Result<Self, Error> {
        let remote = conn.remote_addr().ok_or(Error::Closed)?;
        // The agent stores the pair before `dial` or `accept` returns, and the controlling side nominates only once.
        let pair = agent.get_selected_candidate_pair().ok_or(Error::Closed)?;
        let kind = path_kind(pair.local.candidate_type(), pair.remote.candidate_type());
        let pair = format!(
            "{} {}:{} to {} {}:{}",
            pair.local.candidate_type(),
            pair.local.address(),
            pair.local.port(),
            pair.remote.candidate_type(),
            pair.remote.address(),
            pair.remote.port()
        );
        log::info!("selected ICE pair: {pair}");
        Ok(Selected { kind, remote, pair })
    }
}

/// Queues datagrams for a selected pair, whose send waits: a task hands them over, until the queue is let go of.
fn outbound(conn: Arc<dyn Conn + Send + Sync>) -> mpsc::UnboundedSender<Bytes> {
    let (queue, mut queued) = mpsc::unbounded_channel::<Bytes>();
    tokio::spawn(async move {
        while let Some(datagram) = queued.recv().await {
            let _ = conn.send(&datagram).await;
        }
    });
    queue
}

/// A selected pair as a client's way to the host. The agent closes with it.
struct PairWay {
    kind: PathKind,
    remote: IpAddr,
    outbound: mpsc::UnboundedSender<Bytes>,
    conn: Arc<dyn Conn + Send + Sync>,
    agent: Closing,
}

impl Way for PairWay {
    /// The way goes when ICE fails or closes.
    fn receive(self: Arc<Self>, sink: Sink) -> Option<JoinHandle<()>> {
        let failed = sink.clone();
        self.agent.agent.on_connection_state_change(Box::new(move |state| {
            if matches!(state, ConnectionState::Failed | ConnectionState::Closed) {
                failed.remove();
            }
            Box::pin(std::future::ready(()))
        }));
        let conn = Arc::clone(&self.conn);
        Some(tokio::spawn(async move {
            let mut buffer = vec![0; DATAGRAM];
            while let Ok(length) = conn.recv(&mut buffer).await {
                if !sink.deliver(Bytes::copy_from_slice(&buffer[..length])).await {
                    return;
                }
            }
            sink.remove();
        }))
    }

    fn send(&self, datagram: &[u8]) {
        let _ = self.outbound.send(Bytes::copy_from_slice(datagram));
    }

    fn kind(&self) -> PathKind {
        self.kind
    }

    fn remote(&self) -> IpAddr {
        self.remote
    }

    /// The agent's consent checks go out every 2 s for as long as the pair is open.
    fn upkeep(&self) -> bool {
        true
    }
}

/// A selected pair as a host's way back to the client.
struct PairReply {
    kind: PathKind,
    outbound: mpsc::UnboundedSender<Bytes>,
}

impl Reply for PairReply {
    fn reply(&self, _: SocketAddr, datagram: &[u8]) {
        let _ = self.outbound.send(Bytes::copy_from_slice(datagram));
    }

    fn accepted(&self, connection: &mut Connection) {
        connection.set_path_kind(self.kind);
    }
}

fn path_kind(local: CandidateType, remote: CandidateType) -> PathKind {
    use CandidateType::{Host, PeerReflexive, Relay, ServerReflexive};
    match (local, remote) {
        (Relay, _) | (_, Relay) => PathKind::Relayed,
        (ServerReflexive | PeerReflexive, _) | (_, ServerReflexive | PeerReflexive) => PathKind::Punched,
        (Host, Host) => PathKind::Lan,
        _ => PathKind::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_mappings() {
        let (a, b) = ("1.2.3.4:5000".parse().unwrap(), "1.2.3.4:5004".parse().unwrap());
        assert_eq!(classify(&[]), Mapping::Unknown);
        assert_eq!(classify(&[a]), Mapping::Unknown);
        assert_eq!(classify(&[a, a]), Mapping::Independent);
        assert_eq!(classify(&[a, b]), Mapping::Dependent);
    }

    #[test]
    fn probes_rounds_of_distinct_unprivileged_ports() {
        let ip = "1.2.3.4".parse().unwrap();
        let targets = probe_targets(ip);
        assert!(targets.len() >= (PROBE_ROUND - 1) * PROBE_ROUNDS);
        assert!(targets.iter().all(|target| target.ip() == ip && target.port() >= 1024 && target.port() != 4500));
        let mut round: Vec<u16> = targets[..PROBE_ROUND - 1].iter().map(SocketAddr::port).collect();
        round.sort_unstable();
        round.dedup();
        assert_eq!(round.len(), PROBE_ROUND - 1);
    }

    #[test]
    fn encodes_and_parses_direct_dns_a_answers() {
        let query = build_dns_a_query("stun.hitv.com.", 0x4242).unwrap();
        assert!(build_dns_a_query("", 1).is_none());

        // Response carrying a Fake-IP A record, a CNAME with pointer compression, and then a real public A record.
        let mut reply = query.clone();
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply[6..8].copy_from_slice(&3u16.to_be_bytes());
        // Answer 1: Fake-IP 198.18.0.12 (must be skipped).
        reply.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 198, 18, 0, 12]);
        // Answer 2: CNAME -> alias (type 5, compressed target).
        reply.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x02, 0xC0, 0x0C]);
        // Answer 3: Real A record 36.155.132.3.
        reply.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 36, 155, 132, 3]);

        assert_eq!(parse_dns_a_response(&reply, 0x9999), None);
        assert_eq!(parse_dns_a_response(&reply, 0x4242), Some(Ipv4Addr::new(36, 155, 132, 3)));
    }

    #[test]
    fn dropping_agent_off_runtime_closes_underlying_ice_agent() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (closed_tx, mut closed_rx) = tokio::sync::oneshot::channel();
        let ice_agent = runtime.block_on(async {
            let gathered = IceAgent::gather(&[], true).await.unwrap();
            let tx = std::sync::Mutex::new(Some(closed_tx));
            gathered.agent.agent.on_connection_state_change(Box::new(move |state| {
                if state == ConnectionState::Closed
                    && let Some(tx) = tx.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take()
                {
                    let _ = tx.send(());
                }
                Box::pin(std::future::ready(()))
            }));
            gathered
        });

        std::thread::spawn(move || {
            assert!(tokio::runtime::Handle::try_current().is_err());
            drop(ice_agent);
        })
        .join()
        .unwrap();

        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(2), &mut closed_rx)
                .await
                .expect("Closing::drop should close the underlying Agent even off the Tokio runtime")
                .unwrap();
        });
    }

    /// The agent's state callback reaches the way's paths, which hold the way, which holds the agent: a pair that ends
    /// must still let its agent go.
    #[tokio::test]
    async fn an_ended_pair_leaves_its_paths_and_releases_its_agent() {
        use webrtc_util::vnet::net::{Net, NetConfig};
        let net = Net::new(Some(NetConfig { static_ips: vec!["127.0.0.1".to_owned()], ..Default::default() }));
        let conn = net.bind("127.0.0.1:50000".parse().unwrap()).await.unwrap();
        conn.connect("127.0.0.1:50001".parse().unwrap()).await.unwrap();
        let (host, client) = (crate::identity::Identity::generate().unwrap(), crate::identity::Identity::generate().unwrap());
        let paths = Paths::new(
            crate::tls::client_config(&client, crate::tls::AcceptedKeys::only([host.key()])).unwrap(),
        )
        .unwrap();

        let gathered = IceAgent::gather(&[], true).await.unwrap();
        let agent = Arc::downgrade(&gathered.agent.agent);
        let way = PairWay {
            kind: PathKind::Lan,
            remote: "127.0.0.1".parse().unwrap(),
            outbound: outbound(Arc::clone(&conn)),
            conn,
            agent: gathered.agent,
        };
        paths.add("ice".into(), "ice".into(), Arc::new(way), false);

        let _ = agent.upgrade().unwrap().close().await;
        for _ in 0..100 {
            if agent.upgrade().is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(agent.upgrade().is_none(), "the ended pair kept its agent");
    }
}
