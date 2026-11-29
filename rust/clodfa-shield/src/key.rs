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

    /// Parse a bare address string. Ports, brackets and spaces are rejected: callers normalise.
    pub fn parse(addr: &str) -> Result<Self, InvalidAddress> {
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
    fn ipv4_mapped() {
        assert_eq!(
            ClientKey::parse("::ffff:192.0.2.7").unwrap(),
            ClientKey::parse("192.0.2.7").unwrap()
        );
    }

    #[test]
    fn invalid_rejected() {
        for bad in ["", "1.2.3.4:80", "[::1]", "not-an-ip", " 1.2.3.4"] {
            assert!(ClientKey::parse(bad).is_err(), "{bad}");
        }
    }
}
