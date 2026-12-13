//! This device's own physical links, and keeping a socket on one while a tunnel (a Clash or Surge `utun`) holds the
//! default route: through the tunnel, its userspace NAT sends each flow from a port of its own, so a STUN mapping
//! learned or a hole punched from there leads nowhere a peer can reach.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

/// Tunnels, overlays (Tailscale has its own way), VM bridges, and Apple peer-to-peer links (`awdl`, `llw`, `anpi`):
/// none carries general LAN or WAN hole-punch traffic, and a `utun` proxy's userspace NAT isolates inbound punches.
const VIRTUAL_INTERFACES: &[&str] = &[
    "utun", "tun", "tap", "tailscale", "wg", "ipsec", "ppp", "gif", "stf", "bridge", "vmenet", "awdl", "llw", "anpi",
];
/// AliDNS per family: where the kernel routes an unbound socket toward it shows which link holds the default route.
/// Nothing is sent.
const ROUTE_PROBE_V4: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(223, 5, 5, 5), 53));
const ROUTE_PROBE_V6: SocketAddr =
    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::new(0x2400, 0x3200, 0, 0, 0, 0, 0, 1), 53, 0, 0));

/// Every up and running physical interface with a usable unicast IP (plus loopback when `include_loopback`), each IP
/// once.
#[cfg(unix)]
pub(crate) fn physical_addresses(include_loopback: bool) -> Vec<(String, IpAddr)> {
    use nix::net::if_::InterfaceFlags;
    let Ok(interfaces) = nix::ifaddrs::getifaddrs() else { return Vec::new() };
    physical(
        interfaces
            .filter(|ifa| ifa.flags.contains(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING))
            .filter_map(|ifa| Some((ifa.interface_name, ifa.address.as_ref().and_then(sockaddr_ip)?))),
        include_loopback,
    )
}

#[cfg(not(unix))]
pub(crate) fn physical_addresses(include_loopback: bool) -> Vec<(String, IpAddr)> {
    if include_loopback {
        vec![("lo".to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST))]
    } else {
        Vec::new()
    }
}

/// The physical link sockets of one family must be scoped to while a tunnel holds that family's default route: the
/// kernel routes an unbound socket from an address no physical link has, yet a physical link of the family is up
/// (`en*` preferred). `None` leaves routing to the OS: no tunnel, or no route at all.
#[cfg(unix)]
pub(crate) fn bypass_interface(v6: bool) -> Option<u32> {
    let (unspecified, probe) = if v6 {
        (IpAddr::V6(Ipv6Addr::UNSPECIFIED), ROUTE_PROBE_V6)
    } else {
        (IpAddr::V4(Ipv4Addr::UNSPECIFIED), ROUTE_PROBE_V4)
    };
    let routed = std::net::UdpSocket::bind((unspecified, 0))
        .and_then(|socket| {
            socket.connect(probe)?;
            socket.local_addr()
        })
        .ok()?
        .ip();
    let interfaces = physical_addresses(false);
    if interfaces.iter().any(|(_, ip)| *ip == routed) {
        return None;
    }
    let (name, _) = interfaces
        .iter()
        .filter(|(_, ip)| ip.is_ipv6() == v6)
        .min_by_key(|(name, _)| (!name.starts_with("en"), name.as_str()))?;
    nix::net::if_::if_nametoindex(name.as_str()).ok()
}

#[cfg(not(unix))]
pub(crate) fn bypass_interface(_v6: bool) -> Option<u32> {
    None
}

/// Scopes `socket` to one link with `IP_BOUND_IF` / `IPV6_BOUND_IF`, so it ignores system-wide `0.0.0.0/1` or `::/1`
/// utun routes.
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(crate) fn bind_interface(socket: &impl std::os::fd::AsFd, index: u32, ipv6: bool) -> std::io::Result<()> {
    let socket = socket2::SockRef::from(socket);
    let index = std::num::NonZeroU32::new(index);
    if ipv6 { socket.bind_device_by_index_v6(index) } else { socket.bind_device_by_index_v4(index) }
}

#[cfg(not(any(target_os = "macos", target_os = "ios")))]
pub(crate) fn bind_interface<T>(_: &T, _: u32, _: bool) -> std::io::Result<()> {
    Ok(())
}

/// The link `bind_interface` scoped `socket` to, if any.
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(crate) fn bound_interface(socket: &impl std::os::fd::AsFd, ipv6: bool) -> Option<u32> {
    let socket = socket2::SockRef::from(socket);
    let index = if ipv6 { socket.device_index_v6() } else { socket.device_index_v4() };
    index.ok().flatten().map(std::num::NonZeroU32::get)
}

#[cfg(not(any(target_os = "macos", target_os = "ios")))]
pub(crate) fn bound_interface<T>(_: &T, _: bool) -> Option<u32> {
    None
}

/// Unicast addresses a peer or STUN server can live at: leaves out link-local, loopback, broadcast, multicast, and
/// `198.18.0.0/15` (RFC 2544 benchmarking space, repurposed by TUN proxies such as Mihomo for Fake-IP).
pub(crate) fn is_usable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && !is_fake_ip(v4)
        }
        IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_loopback() && !v6.is_multicast() && !v6.is_unicast_link_local(),
    }
}

pub(crate) fn is_fake_ip(v4: Ipv4Addr) -> bool {
    matches!(v4.octets(), [198, 18 | 19, ..])
}

/// The physical ones among `addresses` (plus loopback when `include_loopback`), each IP once.
fn physical(addresses: impl IntoIterator<Item = (String, IpAddr)>, include_loopback: bool) -> Vec<(String, IpAddr)> {
    let mut seen = HashSet::new();
    addresses
        .into_iter()
        .filter(|(name, ip)| (include_loopback && ip.is_loopback()) || (is_physical_interface(name) && is_usable_ip(*ip)))
        .filter(|(_, ip)| seen.insert(*ip))
        .collect()
}

fn is_physical_interface(name: &str) -> bool {
    !name.starts_with("lo") && !VIRTUAL_INTERFACES.iter().any(|prefix| name.starts_with(prefix))
}

#[cfg(unix)]
fn sockaddr_ip(address: &nix::sys::socket::SockaddrStorage) -> Option<IpAddr> {
    address
        .as_sockaddr_in()
        .map(|v4| IpAddr::V4(Ipv4Addr::from(v4.ip())))
        .or_else(|| address.as_sockaddr_in6().map(|v6| IpAddr::V6(v6.ip())))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The interfaces of a Mac on a home router, with a VPN, a Parallels network and a link-local address per family.
    fn interfaces_of_a_mac() -> Vec<(String, IpAddr)> {
        [
            ("en0", "192.168.31.254"),
            ("en0", "2408:8352:611:3fd1::ce2"),
            ("en0", "fe80::871:5fd5:e235:ceef"),
            ("en0", "169.254.7.1"),
            ("en1", "192.168.31.103"),
            ("utun8", "198.18.0.1"),
            ("utun8", "2001:2:0:6152::1"),
            ("utun8", "fe80::d211:e5ff:fe1b:2f2e"),
            ("tailscale0", "100.100.1.2"),
            ("bridge101", "10.211.55.2"),
            ("bridge101", "fdb2:2c26:f4e4::1"),
            ("vmenet0", "192.168.64.1"),
            ("lo0", "127.0.0.1"),
            ("lo0", "::1"),
            ("en2", "0.0.0.0"),
        ]
        .into_iter()
        .map(|(name, ip)| (name.to_owned(), ip.parse::<IpAddr>().unwrap()))
        .collect()
    }

    #[test]
    fn keeps_the_physical_addresses_of_a_mac() {
        let ips = |include_loopback| {
            physical(interfaces_of_a_mac(), include_loopback).into_iter().map(|(_, ip)| ip.to_string()).collect::<Vec<_>>()
        };
        assert_eq!(ips(false), ["192.168.31.254", "2408:8352:611:3fd1::ce2", "192.168.31.103"]);
        assert_eq!(ips(true), ["192.168.31.254", "2408:8352:611:3fd1::ce2", "192.168.31.103", "127.0.0.1", "::1"]);
    }

    #[test]
    fn filters_virtual_interfaces_and_unusable_addresses() {
        for physical in ["en0", "en1", "pdp_ip0", "eth0", "wlan0"] {
            assert!(is_physical_interface(physical), "{physical} should be kept");
        }
        for virtual_if in ["lo0", "utun4", "tun0", "tailscale0", "wg0", "awdl0", "llw0", "bridge0", "vmenet0", "anpi0"] {
            assert!(!is_physical_interface(virtual_if), "{virtual_if} should be filtered");
        }
        for usable in ["192.168.1.5", "10.0.0.8", "100.64.1.2", "1.1.1.1", "240e:928:1400::1", "fd00::1"] {
            assert!(is_usable_ip(usable.parse().unwrap()), "{usable} should be usable");
        }
        for rejected in ["0.0.0.0", "127.0.0.1", "169.254.10.20", "198.18.0.1", "198.19.255.254", "::", "::1", "fe80::1"] {
            assert!(!is_usable_ip(rejected.parse().unwrap()), "{rejected} should be rejected");
        }
    }

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    #[test]
    fn reads_back_the_link_a_socket_is_scoped_to() {
        let lo0 = nix::net::if_::if_nametoindex("lo0").unwrap();
        for (unspecified, v6) in [(IpAddr::V4(Ipv4Addr::UNSPECIFIED), false), (IpAddr::V6(Ipv6Addr::UNSPECIFIED), true)] {
            let socket = std::net::UdpSocket::bind((unspecified, 0)).unwrap();
            assert_eq!(bound_interface(&socket, v6), None);
            bind_interface(&socket, lo0, v6).unwrap();
            assert_eq!(bound_interface(&socket, v6), Some(lo0));
        }
    }
}
