//! The data plane: packets over DERP and UDP, WireGuard, and the overlay datagrams QUIC runs on.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::transport::link::{bind_interface, bound_interface, bypass_interface};
use crate::transport::{Inbound, PORT, Port, Reply, Sink, binding_response};

use super::derp::{self, DerpEvent, DerpHandle};
use super::ip_udp::{DecodedIpPacket, decode_ip_packet, udp_packet_len, write_udp_packet};
use super::TailnetNode;
use super::peer::{InboundPath, OutboundPath};
use super::probe::{GENEVE_PROTO_WG, decode_geneve, encode_geneve_header, source_probe_key, wrap_geneve};
use super::wireguard::{self, WgInputOutcome, initiation_sender_key, receiver_index_of_packet};

/// Probes refresh a direct path this often, and a peer relay path this often, while traffic flows over them.
const DIRECT_REFRESH: Duration = Duration::from_secs(25);
const RELAY_REFRESH: Duration = Duration::from_secs(10);
const UDP_REBIND_COOLDOWN: Duration = Duration::from_secs(2);
const UDP_REBIND_BACKOFF_MAX: Duration = Duration::from_secs(15);
/// A tunnel taking or giving back the default route changes no LAN address, so the route is looked at this often.
const ROUTE_POLL: Duration = Duration::from_secs(10);

impl TailnetNode {
    pub(super) fn derp_client(&self, region_id: u16, preferred: bool) -> Option<DerpHandle> {
        let mut st = self.lock_overlay();
        let target = if region_id != 0 { region_id } else { st.preferred_derp };
        if target == 0 {
            return None;
        }
        if let Some(existing) = st.derp_clients.get(&target) {
            if !existing.is_closed() {
                if preferred {
                    existing.set_preferred(true);
                }
                return Some(existing.clone());
            }
            st.derp_clients.remove(&target);
        }
        let region = st.derp_map.regions.get(&target)?.clone();
        let is_pref = preferred || st.preferred_derp == target;
        let handle = derp::spawn_region(region, self.node_key.clone(), is_pref, self.derp_ev_tx.clone());
        st.derp_clients.insert(target, handle.clone());
        Some(handle)
    }

    pub(super) fn send_via_derp(&self, region_id: u16, dst_key: [u8; 32], data: Bytes) {
        if let Some(handle) = self.derp_client(region_id, false) {
            let _ = handle.try_send_packet(dst_key, data);
        }
    }

    pub(super) fn send_udp_nowait(&self, dst: SocketAddr, bytes: Bytes) {
        let Some(sock) = self.udp_socket(dst.is_ipv6()) else { return };
        match sock.try_send_to(&bytes, dst) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                tokio::spawn(async move {
                    let _ = sock.send_to(&bytes, dst).await;
                });
            }
            Err(_) => {}
        }
    }

    pub(super) fn send_overlay_udp(&self, src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let ip_len = udp_packet_len(src, dst, payload.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "IP family mismatch or packet too large"))?;

        let (peer_nk, outbound, wg_pkts, refresh_probe) = {
            let mut st = self.lock_overlay();
            let Some(&nk) = st.by_ip.get(&dst.ip()) else {
                return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, "unknown Tailnet peer IP"));
            };
            let Some(slot) = st.peers.get_mut(&nk) else {
                return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, "missing Tailnet peer slot"));
            };
            let outbound = slot.outbound_path(None);
            let relay_hdr;
            let prefix: &[u8] = match outbound {
                OutboundPath::Relay { vni, .. } => {
                    relay_hdr = encode_geneve_header(false, GENEVE_PROTO_WG, vni);
                    &relay_hdr
                }
                OutboundPath::Direct(_) | OutboundPath::Derp(_) => &[],
            };
            let wg_pkts = slot
                .wg
                .encapsulate_with(prefix, ip_len, |buf| write_udp_packet(buf, src, dst, payload))
                .map_err(|e| io::Error::other(e.to_string()))?;
            let refresh = match outbound {
                OutboundPath::Direct(_) => slot.last_probe.is_none_or(|t| t.elapsed() >= DIRECT_REFRESH),
                OutboundPath::Relay { .. } => slot.last_probe.is_none_or(|t| t.elapsed() >= RELAY_REFRESH),
                // As `trigger_probe` would decide, without it locking the overlay again for every packet on DERP.
                OutboundPath::Derp(_) => slot.last_probe.is_none_or(|t| t.elapsed() >= slot.probe_gap),
            };
            (nk, outbound, wg_pkts, refresh)
        };

        for pkt in wg_pkts {
            match outbound {
                OutboundPath::Direct(addr) | OutboundPath::Relay { addr, .. } => self.send_udp_nowait(addr, pkt),
                OutboundPath::Derp(home_derp) => self.send_via_derp(home_derp, peer_nk, pkt),
            }
        }
        if refresh_probe {
            self.trigger_probe(peer_nk, false);
        }
        Ok(())
    }

    /// Binds a replacement UDP socket after iOS NECP (`ENOTCONN`), interface invalidation, or a tunnel taking or giving
    /// back the default route. The netcheck loop then takes the LAN endpoints of the new socket and measures the DERP
    /// regions again, which refreshes the STUN mapping, so direct Disco paths self-heal without spinning.
    pub(super) async fn rebind_udp(&self, v6: bool) -> Option<Arc<UdpSocket>> {
        if *self.closed.borrow() {
            return None;
        }
        let sock = bind_udp(v6).await?;
        self.set_udp_socket(v6, Some(Arc::clone(&sock)));
        self.netcheck_notify.notify_one();
        Some(sock)
    }

    pub(super) async fn run_dataplane_loop(self: Arc<Self>, mut derp_ev_rx: mpsc::Receiver<DerpEvent>) {
        let mut closed = self.closed.subscribe();
        let mut lane4 = UdpLane::new(false, self.udp_socket(false));
        let mut lane6 = UdpLane::new(true, self.udp_socket(true));
        let mut buf4 = vec![0u8; 65_536];
        let mut buf6 = vec![0u8; 65_536];
        let mut route_poll = tokio::time::interval_at(tokio::time::Instant::now() + ROUTE_POLL, ROUTE_POLL);

        loop {
            tokio::select! {
                _ = closed.changed() => if *closed.borrow() { return },
                res4 = recv_optional(&lane4.sock, &mut buf4), if lane4.sock.is_some() => {
                    match res4 {
                        Ok((len, src)) => {
                            lane4.note_ok();
                            self.handle_inbound_raw(&buf4[..len], Some(src), None);
                        }
                        Err(err) => lane4.handle_err(&self, err).await,
                    }
                }
                res6 = recv_optional(&lane6.sock, &mut buf6), if lane6.sock.is_some() => {
                    match res6 {
                        Ok((len, src)) => {
                            lane6.note_ok();
                            self.handle_inbound_raw(&buf6[..len], Some(src), None);
                        }
                        Err(err) => lane6.handle_err(&self, err).await,
                    }
                }
                () = sleep_optional(lane4.rebind_at), if lane4.rebind_at.is_some() => {
                    lane4.retry_rebind(&self).await;
                }
                () = sleep_optional(lane6.rebind_at), if lane6.rebind_at.is_some() => {
                    lane6.retry_rebind(&self).await;
                }
                _ = route_poll.tick() => {
                    lane4.rescope(&self).await;
                    lane6.rescope(&self).await;
                }
                Some(ev) = derp_ev_rx.recv() => {
                    match ev {
                        DerpEvent::Packet { region_id, src_key, data } => {
                            self.handle_inbound_raw(&data, None, Some((region_id, src_key)));
                        }
                        DerpEvent::Disconnected { region_id } => {
                            let reconnect_home = {
                                let mut st = self.lock_overlay();
                                if st.derp_clients.get(&region_id).is_some_and(DerpHandle::is_closed) {
                                    st.derp_clients.remove(&region_id);
                                }
                                st.preferred_derp == region_id && !st.derp_clients.contains_key(&region_id)
                            };
                            if reconnect_home {
                                let node = Arc::clone(&self);
                                tokio::spawn(async move {
                                    tokio::time::sleep(Duration::from_secs(2)).await;
                                    let _ = node.derp_client(region_id, true);
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    fn handle_inbound_raw(
        self: &Arc<Self>,
        pkt: &[u8],
        udp_src: Option<SocketAddr>,
        derp_src: Option<(u16, [u8; 32])>,
    ) {
        if let Some(src_addr) = udp_src {
            if let Some((tx, mapped)) = binding_response(pkt) {
                self.stun_answered(tx, mapped);
                return;
            }
            if let Some(gp) = decode_geneve(pkt) {
                self.handle_inbound_geneve(gp, src_addr);
                return;
            }
        }

        if let Some(sender_disco) = source_probe_key(pkt) {
            self.handle_inbound_probe(sender_disco, pkt, udp_src, derp_src);
            return;
        }

        let path = match (udp_src, derp_src) {
            (Some(addr), _) => InboundPath::DirectUdp(addr),
            (None, Some((region_id, src_key))) => InboundPath::Derp { region_id, src_key },
            (None, None) => return,
        };
        self.handle_inbound_wireguard(pkt, path);
    }

    pub(super) fn handle_inbound_wireguard(&self, pkt: &[u8], path: InboundPath) {
        let peer_nk = match path {
            InboundPath::Derp { src_key, .. } => Some(src_key),
            InboundPath::DirectUdp(_) | InboundPath::RelayUdp { .. } => {
                if let Some(local_idx) = receiver_index_of_packet(pkt) {
                    let st = self.lock_overlay();
                    st.peers
                        .iter()
                        .find(|(_, slot)| slot.wg.owns_local_index(local_idx))
                        .map(|(nk, _)| *nk)
                } else {
                    initiation_sender_key(&self.node_key, pkt)
                }
            }
        };
        let Some(nk) = peer_nk else { return };

        let (outcome, outbound, route_target) = {
            let mut st = self.lock_overlay();
            let Some(slot) = st.peers.get_mut(&nk) else { return };
            let Ok(outcome) = slot.wg.decapsulate(pkt) else { return };
            let derp_override = match path {
                InboundPath::DirectUdp(addr) => {
                    slot.set_direct_addr(addr);
                    None
                }
                InboundPath::RelayUdp { addr, vni } => {
                    slot.activate_relay(addr, vni);
                    None
                }
                InboundPath::Derp { region_id, .. } => Some(region_id),
            };
            let outbound = slot.outbound_path(derp_override);

            let mut extra_replies = wireguard::WgOutbound::default();
            let mut delivery = None;
            if let WgInputOutcome::IpPacket { ref packet, .. } = outcome
                && !packet.is_empty()
            {
                match decode_ip_packet(packet) {
                    DecodedIpPacket::ReplyPacket(icmp_reply) => {
                        if let Ok(enc) = slot.wg.encapsulate(&icmp_reply) {
                            extra_replies = enc;
                        }
                    }
                    DecodedIpPacket::Udp { src, dst, payload } => {
                        let valid_src = match src.ip() {
                            IpAddr::V4(v4) => slot.info.ipv4 == Some(v4),
                            IpAddr::V6(v6) => slot.info.ipv6 == Some(v6),
                        };
                        // To port 5988 it is a client's, for the host's port; to a way's port, the host's answer.
                        if valid_src && dst.port() == PORT {
                            let host = st.host.as_ref().and_then(|(port, way)| Some((port.upgrade()?, Arc::clone(way))));
                            delivery = host.map(|(port, way)| Delivery::Host(port, way, Inbound { payload, from: src, to: None }));
                        } else if valid_src && src.port() == PORT {
                            let way = st.ways.get(&dst.port()).filter(|(peer, _)| *peer == src.ip());
                            delivery = way.map(|(_, sink)| Delivery::Client(sink.clone(), payload));
                        }
                    }
                    DecodedIpPacket::Ignored => {}
                }
            }
            let mut sends = match outcome {
                WgInputOutcome::IpPacket { to_send, .. } | WgInputOutcome::Control { to_send } => to_send,
            };
            sends.extend(extra_replies);
            (sends, outbound, delivery)
        };

        for wire_pkt in outcome {
            match outbound {
                OutboundPath::Direct(addr) => self.send_udp_nowait(addr, wire_pkt),
                OutboundPath::Relay { addr, vni } => {
                    let wrapped = Bytes::from(wrap_geneve(false, GENEVE_PROTO_WG, vni, &wire_pkt));
                    self.send_udp_nowait(addr, wrapped);
                }
                OutboundPath::Derp(region) => self.send_via_derp(region, nk, wire_pkt),
            }
        }
        match route_target {
            Some(Delivery::Host(port, way, datagram)) => port.deliver_now(&way, datagram),
            Some(Delivery::Client(sink, datagram)) => sink.deliver_now(datagram),
            None => {}
        }
    }
}

/// An unspecified socket of one family, scoped to the physical link while a tunnel holds the default route, so STUN
/// learns a mapping peers can reach and Disco punches through.
pub(super) async fn bind_udp(v6: bool) -> Option<Arc<UdpSocket>> {
    let ip = if v6 { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) };
    let sock = UdpSocket::bind((ip, 0)).await.ok()?;
    if let Some(index) = bypass_interface(v6) {
        bind_interface(&sock, index, v6).ok()?;
        let family = if v6 { 6 } else { 4 };
        log::info!("Tailnet UDPv{family}: a tunnel holds the default route; bound to interface #{index}");
    }
    Some(Arc::new(sock))
}

async fn recv_optional(sock: &Option<Arc<UdpSocket>>, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    match sock {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

async fn sleep_optional(until: Option<tokio::time::Instant>) {
    match until {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

/// Per-family UDP receive state with cooldown-guarded rebinding so iOS NECP `ENOTCONN` invalidations drop the dead
/// file descriptor immediately and never spin the Tokio worker thread.
pub(super) struct UdpLane {
    v6: bool,
    pub(super) sock: Option<Arc<UdpSocket>>,
    backoff: Duration,
    last_bind: Option<Instant>,
    pub(super) rebind_at: Option<tokio::time::Instant>,
}

impl UdpLane {
    pub(super) fn new(v6: bool, sock: Option<Arc<UdpSocket>>) -> Self {
        Self {
            v6,
            sock,
            backoff: Duration::from_secs(1),
            last_bind: None,
            rebind_at: None,
        }
    }

    pub(super) fn note_ok(&mut self) {
        self.backoff = Duration::from_secs(1);
    }

    pub(super) async fn handle_err(&mut self, node: &TailnetNode, err: io::Error) {
        let family = if self.v6 { 6 } else { 4 };
        log::warn!("Tailnet UDPv{family} recv failed ({err}); replacing socket");
        self.sock = None;
        node.set_udp_socket(self.v6, None);
        if self.last_bind.is_some_and(|t| t.elapsed() < UDP_REBIND_COOLDOWN) || !self.rebind(node).await {
            self.schedule_backoff();
        }
    }

    /// Binds afresh when a tunnel took or gave back the default route since the socket was bound.
    pub(super) async fn rescope(&mut self, node: &TailnetNode) {
        let Some(sock) = &self.sock else { return };
        if bound_interface(sock, self.v6) != bypass_interface(self.v6) {
            self.rebind(node).await;
        }
    }

    pub(super) async fn retry_rebind(&mut self, node: &TailnetNode) {
        if !self.rebind(node).await {
            self.schedule_backoff();
        }
    }

    /// Puts a fresh socket on the lane; false when none could be bound. The backoff stays until a datagram arrives
    /// (`note_ok`), so a socket that binds but fails at once keeps backing off.
    async fn rebind(&mut self, node: &TailnetNode) -> bool {
        let Some(fresh) = node.rebind_udp(self.v6).await else { return false };
        self.sock = Some(fresh);
        self.last_bind = Some(Instant::now());
        self.rebind_at = None;
        true
    }

    fn schedule_backoff(&mut self) {
        self.rebind_at = Some(tokio::time::Instant::now() + self.backoff);
        self.backoff = (self.backoff * 2).min(UDP_REBIND_BACKOFF_MAX);
    }
}

/// Where a datagram a peer sent through the overlay goes: a host's port, or a client's way to that peer.
enum Delivery {
    Host(Arc<Port>, Arc<dyn Reply>, Inbound),
    Client(Sink, Bytes),
}
