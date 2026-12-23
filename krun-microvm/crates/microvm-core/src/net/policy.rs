// Copyright 2026, libkrun-sdk authors.
// SPDX-License-Identifier: Apache-2.0

use super::http_parse::parse_host_port;
use super::ssrf::{
    ip_in_cidr, is_cloud_metadata, is_cloud_metadata_ip, is_localhost_name, is_restricted_host,
    normalize_host, parse_non_canonical_ip,
};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Egress policy defining permitted outbound network destinations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressPolicy {
    /// Permitted destinations in `host:port`, `host`, `CIDR` (e.g. `10.0.0.0/8`),
    /// or wildcard formats (e.g. `["api.openai.com:443", "*.github.com:443", "*:443", "192.168.1.0/24"]`).
    pub allow_hosts: Vec<String>,
    /// When `default_deny` is enabled, outbound network access is strictly blocked by default.
    /// If `allow_hosts` is empty and `default_deny` is true, zero external egress is permitted.
    #[serde(default)]
    pub default_deny: bool,
}

impl EgressPolicy {
    pub fn new(allow_hosts: Vec<String>) -> Self {
        Self {
            allow_hosts,
            default_deny: false,
        }
    }

    /// Creates an explicit default-deny policy where all external traffic is blocked unless explicitly allowlisted.
    pub fn default_deny() -> Self {
        Self {
            allow_hosts: Vec::new(),
            default_deny: true,
        }
    }

    pub fn with_default_deny(mut self, default_deny: bool) -> Self {
        self.default_deny = default_deny;
        self
    }

    /// Determines whether an outbound request to `(target_host, target_port)` is permitted.
    ///
    /// Rules:
    /// 1. Restricted SSRF destinations (cloud metadata, loopback, unspecified, RFC1918, CGNAT,
    ///    IPv6 ULA, `localhost`, and non-canonical numeric IP notations) are strictly denied by
    ///    default unless explicitly matched by a specific non-wildcard rule.
    /// 2. If `default_deny` is enabled and `allow_hosts` is empty, egress is 100% blocked.
    /// 3. If `allow_hosts` is empty and `default_deny` is false, non-restricted egress is allowed.
    /// 4. If `allow_hosts` is non-empty, all unlisted destinations are denied.
    pub fn is_allowed(&self, target_host: &str, target_port: u16) -> bool {
        if is_restricted_host(target_host) {
            return self.matches_restricted_target(target_host, target_port);
        }

        if self.allow_hosts.is_empty() {
            return !self.default_deny;
        }

        self.matches_any(target_host, target_port)
    }

    fn matches_restricted_target(&self, target_host: &str, target_port: u16) -> bool {
        if let Some(ip) = parse_non_canonical_ip(target_host) {
            return self.is_ip_explicitly_allowed(ip, target_port);
        }
        if is_localhost_name(target_host) && !is_cloud_metadata(target_host) {
            return self.matches_localhost_rule(target_host, target_port);
        }
        self.matches_explicit_non_wildcard(target_host, target_port)
    }

    /// Checks if a resolved IP address was explicitly permitted by a non-wildcard rule.
    pub fn is_ip_explicitly_allowed(&self, ip: IpAddr, port: u16) -> bool {
        if self.matches_explicit_ip_or_cidr(&ip, port) {
            return true;
        }
        if ip.is_loopback() && !is_cloud_metadata_ip(&ip) {
            return self.matches_localhost_rule("localhost", port);
        }
        false
    }

    /// Context-aware DNS-rebinding check for a resolved `(request_host, resolved_ip, port)`:
    /// `"localhost"` allowlist rules ONLY authorize loopback IPs when `request_host` is
    /// literally `"localhost"` or `"*.localhost"`, preventing `evil.com -> 127.0.0.1`.
    pub fn is_resolved_ip_allowed(&self, request_host: &str, ip: IpAddr, port: u16) -> bool {
        if self.matches_explicit_ip_or_cidr(&ip, port) {
            return true;
        }
        if ip.is_loopback() && !is_cloud_metadata_ip(&ip) && is_localhost_name(request_host) {
            return self.matches_localhost_rule(request_host, port);
        }
        false
    }

    fn matches_explicit_ip_or_cidr(&self, ip: &IpAddr, port: u16) -> bool {
        let mut candidates = vec![*ip];
        if let IpAddr::V6(v6) = ip {
            if let Some(v4) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
                candidates.push(IpAddr::V4(v4));
            }
        }
        for candidate in candidates {
            let ip_str = candidate.to_string();
            if self.matches_explicit_non_wildcard(&ip_str, port) {
                return true;
            }
        }
        false
    }

    fn matches_localhost_rule(&self, target_host: &str, port: u16) -> bool {
        let target_norm = normalize_host(target_host);
        for rule in &self.allow_hosts {
            let (rule_host, rule_port) = split_rule_host_port(rule);
            let rule_norm = normalize_host(&rule_host);
            if rule_norm == "*" || !is_localhost_rule_pattern(&rule_norm) {
                continue;
            }
            if let Some(rp) = rule_port {
                if rp != port {
                    continue;
                }
            }
            if Self::host_matches(&rule_norm, &target_norm) {
                return true;
            }
        }
        false
    }

    fn matches_explicit_non_wildcard(&self, target_host: &str, target_port: u16) -> bool {
        self.matches_with_options(target_host, target_port, false)
    }

    pub fn matches_any(&self, target_host: &str, target_port: u16) -> bool {
        self.matches_with_options(target_host, target_port, true)
    }

    fn matches_with_options(
        &self,
        target_host: &str,
        target_port: u16,
        allow_global_wildcards: bool,
    ) -> bool {
        let target_clean = normalize_host(target_host);
        let target_ip_opt = parse_non_canonical_ip(target_host);

        for rule in &self.allow_hosts {
            let rule = rule.trim();
            if rule == "*" || rule == "*:*" {
                if allow_global_wildcards {
                    return true;
                }
                continue;
            }

            // CIDR rule: e.g. 10.0.0.0/8, 10.0.0.0/8:8080, fd00::/8, or [fd00::/8]:8080
            if rule.contains('/') {
                let (cidr_part, rule_port) = split_cidr_and_port(rule);
                // Reject /0 prefix catchalls unless global wildcards are permitted.
                if !allow_global_wildcards
                    && cidr_part
                        .split_once('/')
                        .is_some_and(|(_, prefix)| prefix.trim() == "0")
                {
                    continue;
                }

                if let Some(ref target_ip) = target_ip_opt {
                    if ip_in_cidr(target_ip, cidr_part) {
                        if let Some(p) = rule_port {
                            if p == target_port {
                                return true;
                            }
                        } else {
                            return true;
                        }
                    }
                }
                continue;
            }

            let (rule_host, rule_port) = split_rule_host_port(rule);
            if !allow_global_wildcards && rule_host.trim() == "*" {
                continue;
            }
            if let Some(rp) = rule_port {
                if rp == target_port && Self::host_matches(&rule_host, &target_clean) {
                    return true;
                }
            } else if Self::host_matches(&rule_host, &target_clean) {
                return true;
            }
        }
        false
    }

    pub fn host_matches(pattern: &str, host: &str) -> bool {
        crate::net::host_matcher::host_pattern_matches_strict_subdomain(pattern, host)
    }
}

fn split_cidr_and_port(rule: &str) -> (&str, Option<u16>) {
    let trimmed = rule.trim();
    if let Some(after_open) = trimmed.strip_prefix('[') {
        if let Some((inner, rest)) = after_open.split_once(']') {
            if let Some(port_str) = rest.strip_prefix(':') {
                if let Ok(p) = port_str.parse::<u16>() {
                    if p != 0 {
                        return (inner, Some(p));
                    }
                }
            }
            return (inner, None);
        }
    }
    // Only treat trailing `:port` as a port delimiter if there is a single colon (IPv4 CIDR).
    if trimmed.matches(':').count() == 1 {
        if let Some((c, p_str)) = trimmed.split_once(':') {
            if let Ok(p) = p_str.parse::<u16>() {
                if p != 0 {
                    return (c, Some(p));
                }
            } else if p_str == "*" {
                return (c, None);
            }
        }
    }
    (trimmed, None)
}

fn is_localhost_rule_pattern(rule_norm: &str) -> bool {
    rule_norm == "localhost" || rule_norm == "*.localhost" || rule_norm.ends_with(".localhost")
}

fn split_rule_host_port(rule: &str) -> (String, Option<u16>) {
    let trimmed = rule.trim();
    if let Ok((host, port)) = parse_host_port(trimmed, 0) {
        if port != 0 {
            return (host, Some(port));
        }
        return (host, None);
    }
    if let Some((h, p_str)) = trimmed.rsplit_once(':') {
        if let Ok(p) = p_str.parse::<u16>() {
            if p != 0 {
                return (
                    h.trim_matches(|c| c == '[' || c == ']').to_string(),
                    Some(p),
                );
            }
        }
    }
    (trimmed.to_string(), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bracketed_ipv6_cidr_and_zero_prefix_ssrf_guard() {
        let v6_policy = EgressPolicy::new(vec!["[fd00::/8]:8080".to_string()]);
        assert!(v6_policy.is_allowed("fd00::1", 8080));
        assert!(!v6_policy.is_allowed("fd00::1", 9090));

        let bare_v6 = EgressPolicy::new(vec!["fd00::/8".to_string()]);
        assert!(bare_v6.is_allowed("fd00::42", 443));

        let catchall = EgressPolicy::new(vec!["0.0.0.0/0".to_string(), "::/0".to_string()]);
        assert!(!catchall.is_resolved_ip_allowed("evil.test", "127.0.0.1".parse().unwrap(), 80));
        assert!(!catchall.is_resolved_ip_allowed(
            "evil.test",
            "169.254.169.254".parse().unwrap(),
            80
        ));
        assert!(!catchall.is_resolved_ip_allowed("evil.test", "::1".parse().unwrap(), 80));
    }
}
