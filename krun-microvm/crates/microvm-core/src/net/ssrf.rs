// Copyright 2026, libkrun-sdk authors.
// SPDX-License-Identifier: Apache-2.0

use super::policy::EgressPolicy;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    DnsFailed(String),
    EmptyAddresses(String),
    BlockedRestrictedIp(IpAddr),
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DnsFailed(msg) => write!(f, "DNS resolution failed: {}", msg),
            Self::EmptyAddresses(host) => write!(f, "No IP addresses found for {}", host),
            Self::BlockedRestrictedIp(ip) => {
                write!(f, "Restricted/SSRF IP address blocked: {}", ip)
            }
        }
    }
}

impl std::error::Error for ResolveError {}

pub fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub fn is_localhost_name(host: &str) -> bool {
    let norm = normalize_host(host);
    norm == "localhost" || norm.ends_with(".localhost")
}

/// Parses standard IP literals as well as non-canonical IPv4 decimal/hex/octal notations
/// (`2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`, etc.).
pub fn parse_non_canonical_ip(host: &str) -> Option<IpAddr> {
    let clean = host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.');
    if clean.is_empty() {
        return None;
    }

    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Some(ip);
    }

    let parts: Vec<&str> = clean.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }

    let mut nums = Vec::with_capacity(parts.len());
    for part in &parts {
        let val = parse_inet_aton_component(part)?;
        nums.push(val);
    }

    let v4 = match nums.as_slice() {
        [a] => {
            if *a > 0xffff_ffff {
                return None;
            }
            Ipv4Addr::from(*a as u32)
        }
        [a, b] => {
            if *a > 0xff || *b > 0xff_ffff {
                return None;
            }
            Ipv4Addr::from(((*a as u32) << 24) | (*b as u32))
        }
        [a, b, c] => {
            if *a > 0xff || *b > 0xff || *c > 0xffff {
                return None;
            }
            Ipv4Addr::from(((*a as u32) << 24) | ((*b as u32) << 16) | (*c as u32))
        }
        [a, b, c, d] => {
            if *a > 0xff || *b > 0xff || *c > 0xff || *d > 0xff {
                return None;
            }
            Ipv4Addr::new(*a as u8, *b as u8, *c as u8, *d as u8)
        }
        _ => return None,
    };

    Some(IpAddr::V4(v4))
}

fn parse_inet_aton_component(part: &str) -> Option<u64> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        return u64::from_str_radix(hex, 16).ok();
    }
    if part.starts_with('0') && part.len() > 1 {
        if !part.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            return None;
        }
        return u64::from_str_radix(part, 8).ok();
    }
    if !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse::<u64>().ok()
}

/// Matches an IP address against a CIDR prefix string (e.g. `10.0.0.0/8` or `fd00::/8`).
pub fn ip_in_cidr(ip: &IpAddr, cidr_str: &str) -> bool {
    let (net_str, prefix_str) = match cidr_str.split_once('/') {
        Some(parts) => parts,
        None => return false,
    };
    let prefix_len: u32 = match prefix_str.parse() {
        Ok(p) => p,
        Err(_) => return false,
    };
    match (ip, net_str.parse::<IpAddr>()) {
        (IpAddr::V4(target_v4), Ok(IpAddr::V4(net_v4))) => {
            if prefix_len > 32 {
                return false;
            }
            if prefix_len == 0 {
                return true;
            }
            let mask = !((1u32 << (32 - prefix_len)) - 1);
            let target_u32 = u32::from(*target_v4);
            let net_u32 = u32::from(net_v4);
            (target_u32 & mask) == (net_u32 & mask)
        }
        (IpAddr::V6(target_v6), Ok(IpAddr::V6(net_v6))) => {
            if prefix_len > 128 {
                return false;
            }
            if prefix_len == 0 {
                return true;
            }
            let mask = !((1u128 << (128 - prefix_len)) - 1);
            let target_u128 = u128::from(*target_v6);
            let net_u128 = u128::from(net_v6);
            (target_u128 & mask) == (net_u128 & mask)
        }
        _ => false,
    }
}

fn unwrap_embedded_v4(v6: &Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
        return Some(v4);
    }
    let s = v6.segments();
    // NAT64 well-known 64:ff9b::/96 or local-use 64:ff9b:1::/48 -> IPv4 in last 32 bits
    if (s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0])
        || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001)
    {
        return Some(Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        ));
    }
    // 6to4 prefix 2002::/16 -> IPv4 in segments[1..=2]
    if s[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            (s[1] >> 8) as u8,
            (s[1] & 0xff) as u8,
            (s[2] >> 8) as u8,
            (s[2] & 0xff) as u8,
        ));
    }
    // IPv4-translated prefix ::ffff:0:0:0/96 (RFC 2765 / SIIT)
    if s[..4] == [0, 0, 0, 0] && s[4] == 0xffff && s[5] == 0 {
        return Some(Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        ));
    }
    None
}

/// Detects cloud instance metadata endpoints across AWS, Azure, GCP, Alibaba, OpenStack, and Oracle.
pub fn is_cloud_metadata(target_host: &str) -> bool {
    let host_lower = normalize_host(target_host);

    if host_lower == "metadata.google.internal"
        || host_lower.ends_with(".metadata.google.internal")
        || host_lower == "instance-data"
        || host_lower.ends_with(".instance-data")
    {
        return true;
    }

    if let Some(ip) = parse_non_canonical_ip(target_host) {
        return is_cloud_metadata_ip(&ip);
    }

    false
}

/// Verifies whether an IP address belongs to cloud metadata or link-local address spaces.
pub fn is_cloud_metadata_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            (octets[0] == 169 && octets[1] == 254) || octets == [100, 100, 100, 200]
        }
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            if (segments[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            if segments == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
                return true;
            }
            if let Some(v4) = unwrap_embedded_v4(v6) {
                return is_cloud_metadata_ip(&IpAddr::V4(v4));
            }
            false
        }
    }
}

/// Returns true if `ip` is a restricted SSRF target (cloud metadata, loopback, unspecified,
/// RFC1918 private networks, CGNAT 100.64.0.0/10, or IPv6 ULA fc00::/7).
pub fn is_restricted_ip(ip: &IpAddr) -> bool {
    if is_cloud_metadata_ip(ip) {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || o[0] == 0 // 0.0.0.0/8 ("this host on this network")
                || v4.is_private()
                || v4.is_link_local()
                || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT 100.64.0.0/10
                || v4.is_broadcast()
                || v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return true;
            }
            let segments = v6.segments();
            // fc00::/7 Unique Local Address (ULA)
            if (segments[0] & 0xfe00) == 0xfc00 {
                return true;
            }
            // fe80::/10 link-local and fec0::/10 deprecated site-local
            if (segments[0] & 0xffc0) == 0xfe80 || (segments[0] & 0xffc0) == 0xfec0 {
                return true;
            }
            // 64:ff9b::/96 & 64:ff9b:1::/48 NAT64
            if segments[0] == 0x0064
                && segments[1] == 0xff9b
                && (segments[2..6] == [0, 0, 0, 0] || segments[2] == 0x0001)
            {
                return true;
            }
            // 2001:0000::/32 Teredo, 2001:0002::/48 Benchmarking, 2001:0db8::/32 Documentation
            if segments[0] == 0x2001
                && (segments[1] == 0x0000
                    || (segments[1] == 0x0002 && segments[2] == 0x0000)
                    || segments[1] == 0x0db8)
            {
                return true;
            }
            // 0100::/64 Discard-Only
            if segments[..4] == [0x0100, 0, 0, 0] {
                return true;
            }
            if let Some(v4) = unwrap_embedded_v4(v6) {
                return is_restricted_ip(&IpAddr::V4(v4));
            }
            false
        }
    }
}

pub fn is_restricted_host(target_host: &str) -> bool {
    if is_cloud_metadata(target_host) || is_localhost_name(target_host) {
        return true;
    }
    if let Some(ip) = parse_non_canonical_ip(target_host) {
        return is_restricted_ip(&ip);
    }
    false
}

/// Resolves `(host, port)` and verifies that no returned IP triggers SSRF protections
/// unless explicitly allowlisted by `policy`.
pub async fn resolve_and_verify(
    policy: &EgressPolicy,
    host: &str,
    port: u16,
) -> Result<Vec<SocketAddr>, ResolveError> {
    let addrs = if let Some(ip) = parse_non_canonical_ip(host) {
        vec![SocketAddr::new(ip, port)]
    } else {
        let lookup_host = normalize_host(host);
        let iter = tokio::net::lookup_host((lookup_host.as_str(), port))
            .await
            .map_err(|e| ResolveError::DnsFailed(e.to_string()))?;
        iter.collect::<Vec<_>>()
    };

    if addrs.is_empty() {
        return Err(ResolveError::EmptyAddresses(host.to_string()));
    }

    for addr in &addrs {
        let ip = addr.ip();
        if is_restricted_ip(&ip) && !policy.is_resolved_ip_allowed(host, ip, port) {
            return Err(ResolveError::BlockedRestrictedIp(ip));
        }
    }

    Ok(addrs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_restricted_ip_blocks_embedded_v4_and_special_v6_ranges() {
        for addr_str in [
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::1",
            "2002:a9fe:a9fe::1",
            "2001::1",
            "fec0::1",
            "2001:db8::1",
            "2001:2::1",
            "100::1",
            "::ffff:0:169.254.169.254",
        ] {
            let ip: IpAddr = addr_str.parse().unwrap();
            assert!(
                is_restricted_ip(&ip),
                "expected IPv6 SSRF address '{}' to be classified restricted",
                addr_str
            );
        }
    }
}
