//! PRX-04: addresses that a name must not lead to.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

/// Whether this is an address of the public internet. Everything that is
/// special in some way is not: the lists of RFC 6890 and its successors.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => v4(ip),
        IpAddr::V6(ip) => v6(ip),
    }
}

fn v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, d] = ip.octets();
    !matches!(
        (a, b, c, d),
        // This network, private networks, the machine itself.
        (0 | 10 | 127, ..)
            | (172, 16..=31, ..)
            | (192, 168, ..)
            // Providers' networks (CGNAT), and link-local: cloud metadata.
            | (100, 64..=127, ..)
            | (169, 254, ..)
            // Protocols, documentation, benchmarks, old relays.
            | (192, 0, 0 | 2, _)
            | (192, 88, 99, _)
            | (198, 18 | 19, ..)
            | (198, 51, 100, _)
            | (203, 0, 113, _)
            // Azure's services for a virtual machine.
            | (168, 63, 129, 16)
            // Multicast, reserved, broadcast.
            | (224..=255, ..)
    )
}

fn v6(ip: Ipv6Addr) -> bool {
    if let Some(inner) = ip.to_ipv4_mapped() {
        return v4(inner);
    }
    let [a, b, c, d, e, f, g, h] = ip.segments();
    // Networks with IPv6 only reach the rest of the internet through these.
    if (a, b, c, d, e, f) == (0x64, 0xff9b, 0, 0, 0, 0) {
        let ([g1, g2], [h1, h2]) = (g.to_be_bytes(), h.to_be_bytes());
        return v4(Ipv4Addr::new(g1, g2, h1, h2));
    }
    // Only this part is given out. It has special parts too: protocols such as
    // Teredo, documentation, and 6to4.
    (0x2000..=0x3fff).contains(&a)
        && !matches!(
            (a, b),
            (0x2001, 0..=0x1ff | 0xdb8) | (0x2002, _) | (0x3fff, 0..=0xfff)
        )
}

/// Whether `to` is this machine, by one of its public addresses. Services that
/// listen on all addresses would be reachable. `None`: there is no way there.
/// Sends nothing.
pub fn is_own(to: SocketAddr) -> Option<bool> {
    let any: IpAddr = match to {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind((any, 0)).ok()?;
    socket.connect(to).ok()?;
    // To itself, a machine uses the same address on both ends.
    Some(socket.local_addr().ok()?.ip() == to.ip())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prx04_only_public_addresses() {
        for bad in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "127.0.0.1",
            "127.255.255.255",
            "100.64.0.1",
            "100.127.255.255",
            "100.100.100.200",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.192",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.7",
            "203.0.113.9",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "168.63.129.16",
            "192.88.99.1",
            "::",
            "::1",
            "::7f00:1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::7f00:1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::1",
            "fe80::1",
            "fec0::1",
            "fc00::1",
            "fd00:ec2::254",
            "ff02::1",
            "2001::1",
            "2001:db8::1",
            "2002:7f00:1::",
            "3fff::1",
            "100::1",
            "4000::1",
        ] {
            assert!(!is_public(bad.parse().unwrap()), "{bad}");
        }
        for good in [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.0.1",
            "172.32.0.1",
            "192.167.1.1",
            "192.0.1.1",
            "169.253.1.1",
            "223.255.255.255",
            "168.63.129.15",
            "::ffff:1.1.1.1",
            "64:ff9b::101:101",
            "2606:4700::1",
            "2a00:1450::1",
            "2001:4860:4860::8888",
            "3ffe::1",
        ] {
            assert!(is_public(good.parse().unwrap()), "{good}");
        }
    }

    #[test]
    fn prx04_this_machine_is_recognized() {
        assert_eq!(is_own("127.0.0.1:80".parse().unwrap()), Some(true));
        // Listening somewhere is not needed for that.
        assert_eq!(is_own("127.0.0.77:1".parse().unwrap()), Some(false));
    }
}
