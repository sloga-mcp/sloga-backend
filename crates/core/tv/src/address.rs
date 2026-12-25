//! Public addresses, names and ports of home servers

use std::net::Ipv4Addr;

use rand::{rngs::OsRng, Rng};
use revolt_database::TvServer;

/// Range Sloga picks a server's third port from, both ends included. The ports
/// above it are the ones computers pick for their own connections.
const HIGH_PORTS: std::ops::RangeInclusive<i32> = 20000..=49151;

/// Every block that is not a public unicast address: first address, prefix
/// length
const REFUSED: [(Ipv4Addr, u32); 15] = [
    // "This network"
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    // Private
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    // Carrier-grade NAT
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    // Loopback
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    // Link-local
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    // Private
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    // IETF protocol assignments
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    // Documentation
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    // Reserved (former 6to4 relays)
    (Ipv4Addr::new(192, 88, 99, 0), 24),
    // Private
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    // Benchmarks
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    // Documentation
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    // Multicast
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    // Reserved, broadcast included
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];

/// Read an address, `None` unless it is a public IPv4 address
///
/// Takes the four-number form only: no port, no leading zeros, no IPv6 and no
/// IPv4 address written as IPv6.
pub fn public_ipv4(address: &str) -> Option<Ipv4Addr> {
    let ip: Ipv4Addr = address.parse().ok()?;
    let bits = u32::from(ip);

    let refused = REFUSED
        .iter()
        .any(|(first, prefix)| (bits ^ u32::from(*first)) >> (32 - prefix) == 0);

    (!refused).then_some(ip)
}

/// The ports a server may be reached on, in the order they are tried
pub fn allowed_ports(server: &TvServer) -> [u16; 3] {
    // A stored value outside the range is never used
    let high = Some(server.high_port)
        .filter(|port| is_high_port(*port))
        .and_then(|port| u16::try_from(port).ok())
        .unwrap_or(443);

    [443, 8443, high]
}

/// Whether a stored third port is one that Sloga picks and uses
pub fn is_high_port(port: i32) -> bool {
    HIGH_PORTS.contains(&port)
}

/// Pick the third port of a new server
pub fn new_high_port() -> i32 {
    OsRng.gen_range(HIGH_PORTS)
}

/// The full name of a server: its label under `features.tv.domain`
pub fn server_host(label: &str, domain: &str) -> String {
    format!("{label}.{domain}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fails if: the first or last address of a block that is not public is
    /// accepted, or a public address right next to one is refused.
    #[test]
    fn blocks_end_exactly_where_they_should() {
        // First and last refused, then the public neighbour on each side
        // (none where the next block starts at once)
        let blocks = [
            ("0.0.0.0", "0.255.255.255", None, Some("1.0.0.0")),
            (
                "10.0.0.0",
                "10.255.255.255",
                Some("9.255.255.255"),
                Some("11.0.0.0"),
            ),
            (
                "100.64.0.0",
                "100.127.255.255",
                Some("100.63.255.255"),
                Some("100.128.0.0"),
            ),
            (
                "127.0.0.0",
                "127.255.255.255",
                Some("126.255.255.255"),
                Some("128.0.0.0"),
            ),
            (
                "169.254.0.0",
                "169.254.255.255",
                Some("169.253.255.255"),
                Some("169.255.0.0"),
            ),
            (
                "172.16.0.0",
                "172.31.255.255",
                Some("172.15.255.255"),
                Some("172.32.0.0"),
            ),
            (
                "192.0.0.0",
                "192.0.0.255",
                Some("191.255.255.255"),
                Some("192.0.1.0"),
            ),
            (
                "192.0.2.0",
                "192.0.2.255",
                Some("192.0.1.255"),
                Some("192.0.3.0"),
            ),
            (
                "192.88.99.0",
                "192.88.99.255",
                Some("192.88.98.255"),
                Some("192.88.100.0"),
            ),
            (
                "192.168.0.0",
                "192.168.255.255",
                Some("192.167.255.255"),
                Some("192.169.0.0"),
            ),
            (
                "198.18.0.0",
                "198.19.255.255",
                Some("198.17.255.255"),
                Some("198.20.0.0"),
            ),
            (
                "198.51.100.0",
                "198.51.100.255",
                Some("198.51.99.255"),
                Some("198.51.101.0"),
            ),
            (
                "203.0.113.0",
                "203.0.113.255",
                Some("203.0.112.255"),
                Some("203.0.114.0"),
            ),
            (
                "224.0.0.0",
                "239.255.255.255",
                Some("223.255.255.255"),
                None,
            ),
            ("240.0.0.0", "255.255.255.255", None, None),
        ];
        assert_eq!(blocks.len(), REFUSED.len());

        for (first, last, before, after) in blocks {
            assert_eq!(public_ipv4(first), None, "{first}");
            assert_eq!(public_ipv4(last), None, "{last}");
            for neighbour in [before, after].into_iter().flatten() {
                assert_eq!(
                    public_ipv4(neighbour).map(|ip| ip.to_string()).as_deref(),
                    Some(neighbour)
                );
            }
        }
    }

    /// Fails if: any text other than four plain numbers is read as an
    /// address.
    #[test]
    fn only_plain_ipv4_text_is_read() {
        assert!(public_ipv4("9.8.7.6").is_some(), "the control");
        for text in [
            "",
            "9.8.7",
            "9.8.7.6.5",
            "9.8.7.6:443",
            "9.8.7.06",
            "9.8.7.256",
            " 9.8.7.6",
            "9.8.7.6\n",
            "0x9.8.7.6",
            "151521030",
            "::ffff:9.8.7.6",
            "2001:4860:4860::8888",
            "localhost",
        ] {
            assert_eq!(public_ipv4(text), None, "{text:?}");
        }
    }

    /// Fails if: the ports a server is reached on are not 443, 8443 and its
    /// own high port, or a port outside the range is used or picked.
    #[test]
    fn ports_are_the_fixed_two_and_the_stored_one() {
        for port in [20000, 34567, 49151] {
            assert_eq!(
                allowed_ports(&server(port)),
                [443, 8443, u16::try_from(port).unwrap()]
            );
        }
        for port in [-1, 0, 22, 19999, 49152, 59999, 65536 + 25000] {
            assert_eq!(allowed_ports(&server(port)), [443, 8443, 443], "{port}");
        }
        for _ in 0..1000 {
            let port = new_high_port();
            assert!((20000..=49151).contains(&port), "{port}");
        }
    }

    fn server(high_port: i32) -> TvServer {
        TvServer {
            high_port,
            ..crate::testing::server("01SERVER", "01OWNER")
        }
    }

    /// Fails if: a server's name is not its label under the domain.
    #[test]
    fn a_host_is_the_label_under_the_domain() {
        assert_eq!(server_host("abc", "sloga.tv"), "abc.sloga.tv");
    }
}
