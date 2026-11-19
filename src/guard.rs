//! Which addresses tidegate may reach.
//!
//! A page, a redirect or an agent told what to open by a page could point at
//! this machine, the local network or a cloud metadata service. Those are
//! refused unless the person allows private targets; metadata and link-local
//! addresses are refused always.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::Url;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    /// Public internet only.
    PublicOnly,
    /// Public internet plus loopback and private ranges.
    AllowPrivate,
}

/// Why an address or URL was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(pub String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

fn v4_always_blocked(ip: Ipv4Addr) -> bool {
    // 169.254.0.0/16: link-local and most cloud metadata services.
    // 100.100.100.200: Alibaba Cloud metadata. 168.63.129.16: Azure WireServer.
    ip.is_link_local() || ip == Ipv4Addr::new(100, 100, 100, 200) || ip == Ipv4Addr::new(168, 63, 129, 16)
}

fn v4_private(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 shared address space
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15
        || o[0] >= 240
        || o[0] == 0
}

/// The IPv4 address inside an IPv6 one (mapped, NAT64, or compatible).
fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return Some(v4);
    }
    let s = ip.segments();
    let nat64 = s[0] == 0x64 && s[1] == 0xff9b && s[2..6].iter().all(|x| *x == 0);
    let compat = s[..6].iter().all(|x| *x == 0) && (s[6] != 0 || s[7] > 1);
    if nat64 || compat {
        return Some(Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8));
    }
    None
}

fn v6_always_blocked(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80 // link-local
        || ip == Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254) // AWS metadata
}

fn v6_private(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00 // unique local
        || (s[0] & 0xffc0) == 0xfec0 // site-local
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
}

/// Check one resolved address against the policy.
pub fn check_ip(ip: IpAddr, policy: Policy) -> Result<(), Refused> {
    let (always, private) = match ip {
        IpAddr::V4(v4) => (v4_always_blocked(v4), v4_private(v4)),
        IpAddr::V6(v6) => match embedded_v4(v6) {
            Some(v4) => (v4_always_blocked(v4), v4_private(v4)),
            None => (v6_always_blocked(v6), v6_private(v6)),
        },
    };
    if always {
        return Err(Refused(format!("{ip} is a link-local or cloud metadata address, which is never reachable")));
    }
    if private && policy == Policy::PublicOnly {
        return Err(Refused(format!("{ip} is a private address; private targets are off")));
    }
    Ok(())
}

/// Check a URL before anything is sent: http(s) only, no credentials in it,
/// and a literal IP host checked at once. Hostnames are checked again after
/// DNS resolution by the fetcher's resolver.
pub fn check_url(url: &Url, policy: Policy) -> Result<(), Refused> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(Refused(format!("unsupported URL scheme '{}': only http and https are allowed", url.scheme())));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(Refused("URLs with embedded credentials are refused".into()));
    }
    match url.host() {
        None => Err(Refused("the URL has no host".into())),
        Some(url::Host::Ipv4(ip)) => check_ip(IpAddr::V4(ip), policy),
        Some(url::Host::Ipv6(ip)) => check_ip(IpAddr::V6(ip), policy),
        Some(url::Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            let local = d == "localhost" || d.ends_with(".localhost") || d.ends_with(".local") || d.ends_with(".internal");
            if local && policy == Policy::PublicOnly {
                Err(Refused(format!("{d} is a local hostname; private targets are off")))
            } else {
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn metadata_is_blocked_in_every_mode() {
        for s in ["169.254.169.254", "100.100.100.200", "168.63.129.16", "fd00:ec2::254", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe"] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(check_ip(ip, Policy::AllowPrivate).is_err(), "{s}");
            assert!(check_ip(ip, Policy::PublicOnly).is_err(), "{s}");
        }
    }

    #[test]
    fn private_only_when_allowed() {
        for s in ["127.0.0.1", "10.0.0.5", "192.168.1.1", "::1", "fc00::1", "::ffff:10.0.0.1"] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(check_ip(ip, Policy::PublicOnly).is_err(), "{s}");
            assert!(check_ip(ip, Policy::AllowPrivate).is_ok(), "{s}");
        }
        assert!(check_ip("93.184.216.34".parse().unwrap(), Policy::PublicOnly).is_ok());
    }

    #[test]
    fn urls() {
        assert!(check_url(&u("https://example.com/a"), Policy::PublicOnly).is_ok());
        assert!(check_url(&u("file:///etc/passwd"), Policy::AllowPrivate).is_err());
        assert!(check_url(&u("https://user:pw@example.com"), Policy::PublicOnly).is_err());
        assert!(check_url(&u("http://localhost:3000"), Policy::PublicOnly).is_err());
        assert!(check_url(&u("http://localhost:3000"), Policy::AllowPrivate).is_ok());
        assert!(check_url(&u("http://[::1]/"), Policy::PublicOnly).is_err());
    }
}
