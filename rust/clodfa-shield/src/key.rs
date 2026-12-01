//! Client grouping keys: an IPv4 address, or an IPv6 /64 prefix.
//!
//! An attacker can rotate addresses inside a /64 on every packet, so IPv6 clients are grouped
//! by prefix. IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`) are treated as the IPv4 address.

use std::fmt;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientKey {
    V4(u32),
    /// Upper 64 bits of an IPv6 address.
    V6Prefix(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidAddress;

impl ClientKey {
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => ClientKey::V4(u32::from(v4)),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => ClientKey::V4(u32::from(v4)),
                None => ClientKey::V6Prefix((u128::from(v6) >> 64) as u64),
            },
        }
    }

    /// The group this client belongs to at a coarser prefix length, as a plain integer
    /// (the address bits above the prefix, right-aligned).
    ///
    /// IPv4: `prefix` in 1..=31 (the key itself is the /32 level). IPv6: `prefix` in 1..=63
    /// (the key itself is the /64 level). Returns `None` for any other prefix length, so a
    /// bad configuration can never silently collapse every client into one group.
    pub fn group(&self, prefix: u8) -> Option<u64> {
        match *self {
            ClientKey::V4(v) if (1..=31).contains(&prefix) => Some(u64::from(v >> (32 - prefix))),
            ClientKey::V6Prefix(p) if (1..=63).contains(&prefix) => Some(p >> (64 - prefix)),
            _ => None,
        }
    }

    /// Parse a bare address string. Ports, brackets and spaces are rejected: callers normalise.
    /// An IPv6 zone id (`fe80::1%eth0`) is accepted and ignored, like the Python reference
    /// does: the zone says which interface, not which client. Only a short, plain name or
    /// number is accepted as a zone.
    pub fn parse(addr: &str) -> Result<Self, InvalidAddress> {
        let addr = match addr.split_once('%') {
            Some((ip, zone))
                if !zone.is_empty()
                    && zone.len() <= 32
                    && zone.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.'
                    })
                    && ip.parse::<std::net::Ipv6Addr>().is_ok() =>
            {
                ip
            }
            _ => addr,
        };
        addr.parse::<IpAddr>()
            .map(Self::from_ip)
            .map_err(|_| InvalidAddress)
    }
}

impl fmt::Display for ClientKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientKey::V4(v) => write!(f, "{}", std::net::Ipv4Addr::from(*v)),
            ClientKey::V6Prefix(p) => {
                let full = std::net::Ipv6Addr::from((*p as u128) << 64);
                write!(f, "{}/64", full)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_grouped_by_64() {
        let a = ClientKey::parse("2001:db8:1:2:aaaa::1").unwrap();
        let b = ClientKey::parse("2001:db8:1:2:ffff::9").unwrap();
        let c = ClientKey::parse("2001:db8:1:3::1").unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.to_string(), "2001:db8:1:2::/64");
    }

    #[test]
    fn zone_ids_are_stripped_like_python() {
        let plain = ClientKey::parse("fe80::1").unwrap();
        assert_eq!(ClientKey::parse("fe80::1%eth0").unwrap(), plain);
        assert_eq!(ClientKey::parse("fe80::1%2").unwrap(), plain);
        assert_eq!(
            ClientKey::parse("fe80::1%eth0").unwrap().to_string(),
            "fe80::/64"
        );
    }

    #[test]
    fn ipv4_mapped() {
        assert_eq!(
            ClientKey::parse("::ffff:192.0.2.7").unwrap(),
            ClientKey::parse("192.0.2.7").unwrap()
        );
    }

    #[test]
    fn groups_at_coarser_prefixes() {
        let a = ClientKey::parse("2001:db8:1:2::1").unwrap();
        let b = ClientKey::parse("2001:db8:1:1ff::1").unwrap();
        let c = ClientKey::parse("2001:db8:2:2::1").unwrap();
        assert_eq!(a.group(48), b.group(48));
        assert_ne!(a.group(48), c.group(48));
        assert_eq!(
            a.group(56),
            ClientKey::parse("2001:db8:1:0::9").unwrap().group(56)
        );
        assert_ne!(a.group(56), b.group(56));
        let v = ClientKey::parse("192.0.2.9").unwrap();
        assert_eq!(
            v.group(24),
            ClientKey::parse("192.0.2.200").unwrap().group(24)
        );
        assert_ne!(
            v.group(24),
            ClientKey::parse("192.0.3.9").unwrap().group(24)
        );
        assert_eq!(v.group(0), None);
        assert_eq!(v.group(32), None);
        assert_eq!(a.group(64), None);
    }

    #[test]
    fn invalid_rejected() {
        for bad in [
            "",
            "1.2.3.4:80",
            "[::1]",
            "not-an-ip",
            " 1.2.3.4",
            "1.2.3.4%eth0",
            "fe80::1%",
            "fe80::1%a b",
            "fe80::1%eth0%1",
            "%eth0",
        ] {
            assert!(ClientKey::parse(bad).is_err(), "{bad}");
        }
    }
}
