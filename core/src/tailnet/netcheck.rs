//! Homing on the DERP region with the shortest round trip, measured by STUN as Tailscale's netcheck does.
//!
//! Every region gets latency alone to decide: a custom one (id 900 and up) wins only by answering faster. A tailnet
//! that must relay through its own servers alone leaves Tailscale's out of the map (`OmitDefaultRegions`).

use std::collections::{BTreeMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use stun::agent::TransactionId;
use stun::attributes::ATTR_SOFTWARE;
use stun::fingerprint::FINGERPRINT;
use stun::message::{BINDING_REQUEST, Message};
use stun::textattrs::Software;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::Instant;

use super::derp::{DerpMap, DerpNode};
use super::peer::remember_mapping;
use super::probe::local_lan_endpoints;
use super::TailnetNode;

/// Every region is measured this often, besides when the network changes or the map does.
const ROUND_INTERVAL: Duration = Duration::from_secs(180);
/// The LAN addresses are looked at this often, to notice a new network the sockets went on working through.
const NETWORK_POLL: Duration = Duration::from_secs(30);
/// A region that takes longer to answer is too far to home on.
const ROUND_TIMEOUT: Duration = Duration::from_millis(1500);
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
/// A region's round trip is its best over this many rounds, so one lost answer doesn't move the home.
const HISTORY_ROUNDS: usize = 3;
const DEFAULT_STUN_PORT: u16 = 3478;

/// A STUN answer the data plane received, for the round that asked.
pub(super) struct StunAnswer {
    tx: TransactionId,
    mapped: SocketAddr,
    at: Instant,
}

impl TailnetNode {
    /// Hands a STUN answer to the round waiting for it; one that comes with no round waiting is dropped with it.
    pub(super) fn stun_answered(&self, tx: TransactionId, mapped: SocketAddr) {
        let _ = self.stun_tx.try_send(StunAnswer { tx, mapped, at: Instant::now() });
    }

    /// Measures the regions when asked (`netcheck_notify`), when the network changes and every `ROUND_INTERVAL`, and
    /// moves the home to the fastest when it is clearly faster.
    pub(super) async fn run_netcheck_loop(self: Arc<Self>, mut answers: mpsc::Receiver<StunAnswer>) {
        let mut closed = self.closed.subscribe();
        let mut history = VecDeque::with_capacity(HISTORY_ROUNDS);
        let mut next_round = Instant::now() + ROUND_INTERVAL;
        loop {
            let asked = tokio::select! {
                _ = closed.changed() => {
                    if *closed.borrow() {
                        return;
                    }
                    false
                }
                () = self.netcheck_notify.notified() => true,
                () = tokio::time::sleep(NETWORK_POLL) => false,
            };
            let moved = self.refresh_lan();
            if moved {
                log::info!("Tailnet: the network changed; measuring the DERP regions again");
                history.clear();
                self.map_update_notify.notify_one();
            }
            if !asked && !moved && Instant::now() < next_round {
                continue;
            }
            next_round = Instant::now() + ROUND_INTERVAL;
            let Some(report) = self.stun_round(&mut answers).await else { continue };
            if report.is_empty() {
                log::warn!("Tailnet: no DERP region answered STUN; the home stays where it is");
                continue;
            }
            log::info!("Tailnet DERP round trips: {}", self.describe(&report));
            history.push_front(report);
            history.truncate(HISTORY_ROUNDS);
            self.rehome(&best_recent(&history));
        }
    }

    /// Takes our LAN endpoints from the interfaces, at the ports of our sockets; whether they changed.
    pub(super) fn refresh_lan(&self) -> bool {
        let port = |v6| Some(self.udp_socket(v6)?.local_addr().ok()?.port());
        let fresh = local_lan_endpoints(port(false), port(true));
        self.lock_overlay().set_lan(fresh)
    }

    /// STUNs one node of every region we could home on, all at once from the data plane's socket, and gives the round
    /// trip of each that answered in time. The first answer's mapping is our public endpoint, as Tailscale takes it.
    async fn stun_round(&self, answers: &mut mpsc::Receiver<StunAnswer>) -> Option<BTreeMap<u16, Duration>> {
        let targets = self.stun_targets().await;
        let udp4 = self.udp_socket(false)?;
        if targets.is_empty() {
            return None;
        }
        while answers.try_recv().is_ok() {}
        let mut sent = Vec::with_capacity(targets.len());
        for (region, addr) in targets {
            let Ok((tx, request)) = tailnode_binding_request() else { continue };
            let at = Instant::now();
            if udp4.send_to(&request, addr).await.is_ok() {
                sent.push((tx, region, at));
            }
        }
        let deadline = Instant::now() + ROUND_TIMEOUT;
        let mut rtts = BTreeMap::new();
        while rtts.len() < sent.len()
            && let Ok(Some(answer)) = tokio::time::timeout_at(deadline, answers.recv()).await
        {
            let Some(&(_, region, at)) = sent.iter().find(|(tx, ..)| *tx == answer.tx) else { continue };
            if rtts.is_empty() && remember_mapping(&mut self.lock_overlay().mapped, answer.mapped) {
                self.map_update_notify.notify_one();
            }
            rtts.entry(region).or_insert_with(|| answer.at.saturating_duration_since(at));
        }
        Some(rtts)
    }

    /// One STUN address for each region we could home on that has a node answering STUN.
    async fn stun_targets(&self) -> Vec<(u16, SocketAddr)> {
        let nodes: Vec<(u16, DerpNode)> = self
            .lock_overlay()
            .derp_map
            .regions
            .values()
            .filter(|r| r.homeable())
            .filter_map(|r| Some((r.region_id, r.nodes.iter().find(|n| n.stun_port >= 0 && n.ipv4 != "none")?.clone())))
            .collect();
        let mut lookups = JoinSet::new();
        for (region, node) in nodes {
            lookups.spawn(async move { Some((region, stun_address(&node).await?)) });
        }
        lookups.join_all().await.into_iter().flatten().collect()
    }

    /// Homes on the fastest region of `latencies` when `choose_home` says to: connects its DERP, tells the old home's
    /// DERP it is no longer preferred, and advertises the new home.
    fn rehome(&self, latencies: &BTreeMap<u16, Duration>) {
        let (home, change) = {
            let mut st = self.lock_overlay();
            let old = st.preferred_derp;
            let home = choose_home(old, latencies);
            if home == old || !st.derp_map.regions.contains_key(&home) {
                return;
            }
            st.preferred_derp = home;
            if let Some(client) = st.derp_clients.get(&old) {
                client.set_preferred(false);
            }
            let change = format!(
                "{} → {}",
                label(&st.derp_map, old, latencies.get(&old)),
                label(&st.derp_map, home, latencies.get(&home))
            );
            (home, change)
        };
        log::info!("Tailnet home DERP: {change}");
        let _ = self.derp_client(home, true);
        self.map_update_notify.notify_one();
    }

    fn describe(&self, report: &BTreeMap<u16, Duration>) -> String {
        let st = self.lock_overlay();
        let mut fastest_first: Vec<_> = report.iter().collect();
        fastest_first.sort_by_key(|(region, rtt)| (**rtt, **region));
        fastest_first.into_iter().map(|(region, rtt)| label(&st.derp_map, *region, Some(rtt))).collect::<Vec<_>>().join(", ")
    }
}

/// A binding request as Tailscale's nodes send it. Its DERP servers answer no other: `derper` drops a request that
/// doesn't name its software `tailnode` and end in a fingerprint.
fn tailnode_binding_request() -> Result<(TransactionId, Vec<u8>), stun::Error> {
    let mut message = Message::new();
    message.build(&[
        Box::new(BINDING_REQUEST),
        Box::new(TransactionId::new()),
        Box::new(Software::new(ATTR_SOFTWARE, "tailnode".to_owned())),
        Box::new(FINGERPRINT),
    ])?;
    Ok((message.transaction_id, message.raw))
}

/// Where a node answers STUN over IPv4: its address, or its name looked up.
async fn stun_address(node: &DerpNode) -> Option<SocketAddr> {
    let port = match node.stun_port {
        0 => DEFAULT_STUN_PORT,
        port => u16::try_from(port).ok()?,
    };
    if let Ok(ip) = node.ipv4.parse::<Ipv4Addr>() {
        return Some(SocketAddr::from((ip, port)));
    }
    if node.host_name.is_empty() {
        return None;
    }
    tokio::time::timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host((node.host_name.as_str(), port)))
        .await
        .ok()?
        .ok()?
        .find(SocketAddr::is_ipv4)
}

/// Each region's best round trip over the rounds of `history`.
fn best_recent(history: &VecDeque<BTreeMap<u16, Duration>>) -> BTreeMap<u16, Duration> {
    history.iter().flatten().fold(BTreeMap::new(), |mut best, (&region, &rtt)| {
        best.entry(region).and_modify(|b: &mut Duration| *b = (*b).min(rtt)).or_insert(rtt);
        best
    })
}

/// The fastest region of `latencies`; but `current` while it answers and the fastest isn't a third faster, so the home
/// doesn't flap between regions about as far. `current` too when none answered.
fn choose_home(current: u16, latencies: &BTreeMap<u16, Duration>) -> u16 {
    let Some((&fastest, &best)) = latencies.iter().min_by_key(|(region, rtt)| (**rtt, **region)) else {
        return current;
    };
    match latencies.get(&current) {
        Some(&now) if best * 3 > now * 2 => current,
        _ => fastest,
    }
}

/// A region as its code and id, and its round trip when it answered.
fn label(map: &DerpMap, region: u16, rtt: Option<&Duration>) -> String {
    let code = map.regions.get(&region).map_or("", |r| r.region_code.as_str());
    let name = if code.is_empty() { region.to_string() } else { format!("{code}({region})") };
    match rtt {
        Some(rtt) => format!("{name} {}ms", rtt.as_millis()),
        None => format!("{name} unmeasured"),
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddrV4;

    use stun::attributes::ATTR_FINGERPRINT;
    use stun::message::{BINDING_SUCCESS, Message};
    use stun::xoraddr::XorMappedAddress;
    use tokio::net::UdpSocket;

    use super::super::control::EndpointType;
    use super::super::keys::TailnetState;
    use super::*;

    /// The mapping the loopback STUN servers say they saw.
    const MAPPED: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 4242));

    fn ms(pairs: &[(u16, u64)]) -> BTreeMap<u16, Duration> {
        pairs.iter().map(|&(region, millis)| (region, Duration::from_millis(millis))).collect()
    }

    #[test]
    fn home_moves_only_to_a_region_a_third_faster() {
        // New York from China, against Tokyo and Hong Kong.
        assert_eq!(choose_home(1, &ms(&[(1, 310), (7, 62), (20, 58)])), 20);
        // About as fast: the home stays.
        assert_eq!(choose_home(7, &ms(&[(7, 62), (20, 58)])), 7);
        assert_eq!(choose_home(7, &ms(&[(7, 60), (20, 41)])), 7);
        // A third faster, or more: it moves.
        assert_eq!(choose_home(7, &ms(&[(7, 60), (20, 40)])), 20);
        // The home didn't answer: the fastest that did.
        assert_eq!(choose_home(7, &ms(&[(3, 90), (20, 58)])), 20);
        // No home yet, and ties go to the lower id.
        assert_eq!(choose_home(0, &ms(&[(20, 58), (7, 58)])), 7);
        // Nothing answered: the home stays.
        assert_eq!(choose_home(7, &BTreeMap::new()), 7);
        // A custom region gets no head start: it wins by being faster.
        assert_eq!(choose_home(0, &ms(&[(900, 70), (20, 58)])), 20);
        assert_eq!(choose_home(0, &ms(&[(900, 12), (20, 58)])), 900);
    }

    /// Laid out as Tailscale's `stun.Request`, which its servers' `ParseBindingRequest` takes apart: `SOFTWARE` of
    /// `tailnode`, then `FINGERPRINT` last.
    #[test]
    fn stun_requests_are_ones_tailscales_servers_answer() {
        let (tx, raw) = tailnode_binding_request().unwrap();
        assert_eq!(raw.len(), 40);
        assert_eq!(raw[..4], [0x00, 0x01, 0x00, 20]);
        assert_eq!(raw[8..20], tx.0);
        assert_eq!(raw[20..32], *b"\x80\x22\x00\x08tailnode");
        assert_eq!(raw[32..36], [0x80, 0x28, 0x00, 0x04]);
        let mut message = Message::new();
        message.unmarshal_binary(&raw).unwrap();
        FINGERPRINT.check(&message).unwrap();
    }

    /// Tailscale's servers answer a request in their format and no other, so a plain binding request gets no reply.
    #[tokio::test]
    async fn stun_servers_answer_only_tailscales_format() {
        let server = SocketAddr::from((Ipv4Addr::LOCALHOST, stun_server(Duration::ZERO).await));
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut plain = Message::new();
        plain.build(&[Box::new(BINDING_REQUEST), Box::new(TransactionId::new())]).unwrap();
        socket.send_to(&plain.raw, server).await.unwrap();
        let mut buffer = vec![0; 1500];
        assert!(tokio::time::timeout(Duration::from_millis(300), socket.recv_from(&mut buffer)).await.is_err());

        let (tx, raw) = tailnode_binding_request().unwrap();
        socket.send_to(&raw, server).await.unwrap();
        let (length, _) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buffer))
            .await
            .expect("a request in Tailscale's format is answered")
            .unwrap();
        let mut reply = Message::new();
        reply.unmarshal_binary(&buffer[..length]).unwrap();
        assert_eq!((reply.typ, reply.transaction_id), (BINDING_SUCCESS, tx));
    }

    #[test]
    fn a_region_counts_its_best_recent_round_trip() {
        let history: VecDeque<_> = [ms(&[(7, 240), (20, 60)]), ms(&[(20, 300)]), ms(&[(7, 55), (20, 70)])].into();
        assert_eq!(best_recent(&history), ms(&[(7, 55), (20, 60)]));
    }

    #[tokio::test]
    async fn stun_targets_take_one_usable_node_of_each_region_we_could_home_on() {
        let map: DerpMap = serde_json::from_value(serde_json::json!({ "Regions": {
            "1": { "RegionID": 1, "Nodes": [{ "HostName": "a", "IPv4": "192.0.2.1" }] },
            "2": { "RegionID": 2, "Avoid": true, "Nodes": [{ "IPv4": "192.0.2.2" }] },
            "3": { "RegionID": 3, "Nodes": [{ "IPv4": "192.0.2.3", "STUNOnly": true }] },
            "4": { "RegionID": 4, "Nodes": [
                { "IPv4": "192.0.2.4", "STUNPort": -1 },
                { "IPv4": "none", "HostName": "localhost" },
                { "IPv4": "192.0.2.5", "STUNPort": 3479 }
            ] },
            "5": { "RegionID": 5, "Nodes": [{ "HostName": "", "IPv4": "" }] }
        }}))
        .unwrap();
        let node = TailnetNode::new(TailnetState::new(None, "netcheck", ""), None, None).unwrap();
        node.lock_overlay().derp_map = map;
        let mut targets = node.stun_targets().await;
        targets.sort_unstable();
        assert_eq!(targets, vec![(1, "192.0.2.1:3478".parse().unwrap()), (4, "192.0.2.5:3479".parse().unwrap())]);
        node.close();
    }

    /// Homed on a region that answers slowly, a round moves the home to one that answers at once, and the first
    /// answer's mapping becomes an endpoint we advertise.
    #[tokio::test]
    async fn a_round_moves_the_home_to_the_region_answering_first() {
        let (slow, fast) = (stun_server(Duration::from_millis(400)).await, stun_server(Duration::ZERO).await);
        // Nothing listens at DERP port 9 on loopback: the new home's DERP fails to connect, which the round ignores.
        let map = serde_json::from_value(serde_json::json!({ "Regions": {
            "1": { "RegionID": 1, "Nodes": [{ "IPv4": "127.0.0.1", "STUNPort": slow, "DERPPort": 9 }] },
            "7": { "RegionID": 7, "RegionCode": "tok", "Nodes": [{ "IPv4": "127.0.0.1", "STUNPort": fast, "DERPPort": 9 }] }
        }}))
        .unwrap();
        let udp4 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let node = TailnetNode::new(TailnetState::new(None, "netcheck", ""), Some(udp4), None).unwrap();
        {
            let mut st = node.lock_overlay();
            st.derp_map = map;
            st.preferred_derp = 1;
        }
        node.netcheck_notify.notify_one();
        tokio::time::timeout(Duration::from_secs(5), async {
            while node.lock_overlay().preferred_derp != 7 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the home moved to region 7");
        assert_eq!(node.lock_overlay().mapped, vec![MAPPED]);
        node.close();
    }

    /// Leaving a network takes its LAN endpoints and the mappings seen from it. The advertised list has the LAN
    /// endpoints first, and a mapping that is one of them is listed once.
    #[tokio::test]
    async fn a_network_change_forgets_the_mappings_seen_on_the_old_one() {
        let node = TailnetNode::new(TailnetState::new(None, "netcheck", ""), None, None).unwrap();
        let v6: SocketAddr = "[2408:8352:611:3fd1::ce2]:2222".parse().unwrap();
        {
            let mut st = node.lock_overlay();
            assert!(st.set_lan(vec![v6]));
            st.mapped = vec![v6, MAPPED];
            assert_eq!(st.advertised(), vec![(v6, EndpointType::Local), (MAPPED, EndpointType::Stun)]);
            assert!(!st.set_lan(vec![v6]));
            assert_eq!(st.mapped, vec![v6, MAPPED]);
            assert!(st.set_lan(Vec::new()));
            assert!(st.mapped.is_empty() && st.advertised().is_empty());
        }
        node.close();
    }

    /// A STUN server on loopback that answers every binding request after `delay`, saying it saw `MAPPED`; its port.
    /// As Tailscale's DERP servers do, it answers only a request that names its software `tailnode` and ends with a
    /// fingerprint.
    async fn stun_server(delay: Duration) -> u16 {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buffer = vec![0; 1500];
            while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
                let mut request = Message::new();
                if request.unmarshal_binary(&buffer[..length]).is_err() {
                    continue;
                }
                let named =
                    request.attributes.0.iter().any(|attr| attr.typ == ATTR_SOFTWARE && attr.value == b"tailnode");
                let fingerprinted = request.attributes.0.last().is_some_and(|attr| attr.typ == ATTR_FINGERPRINT);
                if !named || !fingerprinted || FINGERPRINT.check(&request).is_err() {
                    continue;
                }
                let mut reply = Message::new();
                reply
                    .build(&[
                        Box::new(BINDING_SUCCESS),
                        Box::new(request.transaction_id),
                        Box::new(XorMappedAddress { ip: MAPPED.ip(), port: MAPPED.port() }),
                    ])
                    .unwrap();
                tokio::time::sleep(delay).await;
                let _ = socket.send_to(&reply.raw, from).await;
            }
        });
        port
    }
}
