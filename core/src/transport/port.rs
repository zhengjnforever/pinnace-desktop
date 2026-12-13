//! The socket a host's one QUIC endpoint runs on: UDP port 5988, and every other way a client's datagrams come by, an
//! ICE pair or the Tailnet. A datagram goes back the way the last one from its address came. With one endpoint under
//! them all, a connection whose client moves to a better way migrates (RFC 9000 section 9) instead of ending.

use std::collections::HashMap;
use std::fmt::{self, Debug, Formatter};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::sync::mpsc;

use super::{Connection, Inbound, InboundQueue, PORT, Writable};

const INBOUND: usize = 256;
/// A way back nothing came by for this long is forgotten: every connection over it has ended by then, as a connection
/// hears from its peer every 15 seconds and ends after 45 without.
const FORGET: Duration = Duration::from_secs(120);

/// A way back to clients other than the UDP socket.
pub(crate) trait Reply: Send + Sync + 'static {
    /// Sends one datagram back to the client at `to`, the address its datagrams were delivered from, without waiting.
    fn reply(&self, to: SocketAddr, datagram: &[u8]);
    /// Marks a connection whose handshake came this way, before it is handed on.
    fn accepted(&self, _connection: &mut Connection) {}
}

pub(crate) struct Port {
    /// None in tests that run over the Tailnet alone.
    udp: Option<Arc<dyn AsyncUdpSocket>>,
    ways: RwLock<HashMap<SocketAddr, Known>>,
    inbound: InboundQueue,
    queue: mpsc::Sender<Inbound>,
    /// What `Known::heard` counts from.
    started: Instant,
    /// This host's addresses whose UDP datagrams and TCP connections are dropped.
    ignored: RwLock<Vec<IpAddr>>,
}

/// The way a client's datagrams came by last, and when, in milliseconds since `Port::started`.
struct Known {
    way: Arc<dyn Reply>,
    heard: AtomicU64,
}

impl Port {
    pub(super) fn new(udp: Option<Arc<dyn AsyncUdpSocket>>) -> Arc<Self> {
        let (queue, inbound) = mpsc::channel(INBOUND);
        Arc::new(Port {
            udp,
            ways: RwLock::new(HashMap::new()),
            inbound: InboundQueue::new(inbound),
            queue,
            started: Instant::now(),
            ignored: RwLock::new(Vec::new()),
        })
    }

    pub(super) fn ignore(&self, addresses: Vec<IpAddr>) {
        *self.ignored.write().unwrap_or_else(PoisonError::into_inner) = addresses;
    }

    /// Whether `address`, one of this host's that something arrived at, is ignored. A dual-stack socket sees IPv4 as
    /// mapped IPv6.
    pub(super) fn ignores(&self, address: IpAddr) -> bool {
        self.ignored.read().unwrap_or_else(PoisonError::into_inner).contains(&address.to_canonical())
    }

    /// Forgets the way to `remote`, as when it failed.
    pub(crate) fn close(&self, remote: SocketAddr) {
        self.ways.write().unwrap_or_else(PoisonError::into_inner).remove(&remote);
    }

    /// Hands quinn a datagram that came by `way`, which its sender is answered by from now on.
    pub(crate) async fn deliver(&self, way: &Arc<dyn Reply>, datagram: Inbound) {
        self.learn(way, datagram.from);
        let _ = self.queue.send(datagram).await;
    }

    /// `deliver` for a caller that can't wait: a datagram the queue has no room for is dropped, as a full socket
    /// buffer drops one.
    pub(crate) fn deliver_now(&self, way: &Arc<dyn Reply>, datagram: Inbound) {
        self.learn(way, datagram.from);
        let _ = self.queue.try_send(datagram);
    }

    fn learn(&self, way: &Arc<dyn Reply>, remote: SocketAddr) {
        let now = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        if let Some(known) = self.ways.read().unwrap_or_else(PoisonError::into_inner).get(&remote)
            && std::ptr::addr_eq(Arc::as_ptr(&known.way), Arc::as_ptr(way))
        {
            known.heard.store(now, Ordering::Relaxed);
            return;
        }
        let mut ways = self.ways.write().unwrap_or_else(PoisonError::into_inner);
        // A way that is new clears away the ones nothing came by lately, so they don't pile up for as long as the
        // host runs.
        let forget = u64::try_from(FORGET.as_millis()).unwrap_or(u64::MAX);
        ways.retain(|_, known| now.saturating_sub(known.heard.load(Ordering::Relaxed)) < forget);
        ways.insert(remote, Known { way: Arc::clone(way), heard: AtomicU64::new(now) });
    }

    pub(super) fn way(&self, remote: SocketAddr) -> Option<Arc<dyn Reply>> {
        self.ways.read().unwrap_or_else(PoisonError::into_inner).get(&remote).map(|known| Arc::clone(&known.way))
    }
}

impl Debug for Port {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("Port").finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for Port {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        match &self.udp {
            Some(udp) => Arc::clone(udp).create_io_poller(),
            None => Box::pin(Writable),
        }
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let Some(way) = self.way(transmit.destination) else {
            return self.udp.as_ref().map_or(Ok(()), |udp| udp.try_send(transmit));
        };
        // The UDP socket may take several datagrams in one send, so quinn may hand over several.
        let size = transmit.segment_size.unwrap_or(transmit.contents.len()).max(1);
        transmit.contents.chunks(size).for_each(|datagram| way.reply(transmit.destination, datagram));
        Ok(())
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        if let Poll::Ready(received) = self.inbound.poll_recv(cx, bufs, meta) {
            return Poll::Ready(received);
        }
        let Some(udp) = &self.udp else {
            return Poll::Pending;
        };
        let received = ready!(udp.poll_recv(cx, bufs, meta))?;
        // quinn skips a datagram of no length, so one sent to an ignored address is dropped where it lies.
        meta[..received]
            .iter_mut()
            .filter(|meta| meta.dst_ip.is_some_and(|address| self.ignores(address)))
            .for_each(|meta| meta.len = 0);
        Poll::Ready(Ok(received))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.as_ref().map_or(Ok(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), PORT)), |udp| udp.local_addr())
    }

    fn max_transmit_segments(&self) -> usize {
        self.udp.as_ref().map_or(1, |udp| udp.max_transmit_segments())
    }

    fn max_receive_segments(&self) -> usize {
        self.udp.as_ref().map_or(1, |udp| udp.max_receive_segments())
    }

    fn may_fragment(&self) -> bool {
        self.udp.as_ref().is_none_or(|udp| udp.may_fragment())
    }
}
