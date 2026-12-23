// Copyright 2026, libkrun-sdk authors.
// SPDX-License-Identifier: Apache-2.0

use super::reference::ImageReference;
use crate::net::ssrf::{
    is_cloud_metadata, is_restricted_ip, normalize_host, parse_non_canonical_ip,
};
use anyhow::{bail, Context, Result};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, LOCATION};
use serde::Deserialize;
use std::net::SocketAddr;
use std::time::Duration;

const MAX_OCI_REDIRECTS: usize = 5;

#[derive(Debug, Deserialize)]
pub(crate) struct DockerTokenResponse {
    pub token: Option<String>,
    pub access_token: Option<String>,
}

/// Parses RFC 7235 `Www-Authenticate: Bearer realm="...",service="...",scope="..."` safely
/// without breaking on commas inside quoted parameter values.
pub fn parse_www_authenticate(auth_hdr: &str) -> Option<(String, Option<String>, Option<String>)> {
    let trimmed = auth_hdr.trim();
    if trimmed.len() < 7 || !trimmed[..7].eq_ignore_ascii_case("bearer ") {
        return None;
    }
    let params_part = &trimmed[7..];
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escape = false;

    for ch in params_part.chars() {
        if escape {
            current.push(ch);
            escape = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escape = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            current.push(ch);
            continue;
        }
        if ch == ',' && !in_quotes {
            parts.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
    }
    if !current.trim().is_empty() {
        parts.push(current);
    }

    let mut realm = None;
    let mut service = None;
    let mut scope = None;

    for part in parts {
        if let Some((k, v)) = part.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"');
            match key {
                "realm" => realm = Some(val.to_string()),
                "service" => service = Some(val.to_string()),
                "scope" => scope = Some(val.to_string()),
                _ => {}
            }
        }
    }

    realm.map(|r| (r, service, scope))
}

fn is_explicit_loopback_literal(host: &str) -> bool {
    let norm = normalize_host(host);
    norm == "localhost" || norm == "127.0.0.1" || norm == "::1"
}

/// Validates an OCI `Www-Authenticate` token `realm` URL:
/// - Requires `https://`, except allowing `http://` exclusively for `localhost` / `127.0.0.1` / `[::1]`.
/// - Rejects URI userinfo and cloud metadata / private / restricted IP addresses.
pub fn validate_realm_url(realm_url: &str) -> Result<reqwest::Url> {
    validate_oci_url_static(realm_url, "Www-Authenticate realm")
}

pub(crate) fn validate_oci_url_static(url_str: &str, label: &str) -> Result<reqwest::Url> {
    let url =
        reqwest::Url::parse(url_str).with_context(|| format!("Invalid {label} URL '{url_str}'"))?;

    if url.cannot_be_a_base() {
        bail!("{label} URL '{url_str}' is not a valid base URL");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("{label} URL must not contain userinfo");
    }

    let host = url
        .host_str()
        .with_context(|| format!("{label} URL missing host"))?;

    let is_loopback_name = is_explicit_loopback_literal(host);
    match url.scheme() {
        "https" => {}
        "http" if is_loopback_name => {}
        "http" => bail!("Insecure non-HTTPS {label} URL '{url_str}' rejected"),
        other => bail!("Unsupported scheme '{other}' in {label} URL"),
    }

    if is_cloud_metadata(host) {
        bail!("Cloud metadata {label} URL '{url_str}' rejected");
    }

    if !is_loopback_name {
        if let Some(ip) = parse_non_canonical_ip(host) {
            if is_restricted_ip(&ip) {
                bail!("Restricted IP '{ip}' in {label} URL rejected");
            }
        }
    }

    Ok(url)
}

async fn validate_and_resolve_url(
    url: &reqwest::Url,
    label: &str,
) -> Result<(String, Vec<SocketAddr>)> {
    let host = url
        .host_str()
        .with_context(|| format!("{label} URL missing host"))?;
    let port = url.port_or_known_default().unwrap_or(443);
    let norm_host = normalize_host(host);

    if is_explicit_loopback_literal(host) {
        if let Ok(ip) = norm_host.parse::<std::net::IpAddr>() {
            return Ok((norm_host, vec![SocketAddr::new(ip, port)]));
        }
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((norm_host.as_str(), port))
            .await
            .with_context(|| format!("Failed to resolve {label} host '{host}'"))?
            .collect();
        if addrs.is_empty() {
            bail!("{label} host '{host}' resolved to zero addresses");
        }
        return Ok((norm_host, addrs));
    }

    if let Some(ip) = parse_non_canonical_ip(host) {
        if is_restricted_ip(&ip) {
            bail!("Restricted IP '{ip}' in {label} URL rejected");
        }
        return Ok((norm_host, vec![SocketAddr::new(ip, port)]));
    }

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((norm_host.as_str(), port))
        .await
        .with_context(|| format!("Failed to resolve {label} host '{host}'"))?
        .collect();
    if addrs.is_empty() {
        bail!("{label} host '{host}' resolved to zero addresses");
    }
    for addr in &addrs {
        if is_restricted_ip(&addr.ip()) {
            bail!(
                "{label} host '{host}' resolved to restricted IP '{}'",
                addr.ip()
            );
        }
    }
    Ok((norm_host, addrs))
}

fn build_pinned_client(
    host: &str,
    verified_addrs: &[SocketAddr],
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .user_agent("krun-microvm/0.1.0")
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(connect_timeout)
        .timeout(request_timeout);

    if !host.is_empty() && host.parse::<std::net::IpAddr>().is_err() && !verified_addrs.is_empty() {
        builder = builder.resolve_to_addrs(host, verified_addrs);
    }

    builder
        .build()
        .context("Failed to build SSRF-pinned OCI HTTP client")
}

/// Performs an HTTP GET with SSRF verification, DNS IP pinning, and manually validated
/// redirect following (blocking SSRF redirects, HTTPS->HTTP downgrades, and cross-origin Authorization leakage).
pub(crate) async fn pinned_get_with_redirects(
    initial_url: reqwest::Url,
    headers: &HeaderMap,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<reqwest::Response> {
    let mut current_url = initial_url;
    let initial_origin = (
        current_url.scheme().to_string(),
        current_url.host_str().unwrap_or("").to_ascii_lowercase(),
        current_url.port_or_known_default(),
    );

    for _hop in 0..=MAX_OCI_REDIRECTS {
        validate_oci_url_static(current_url.as_str(), "OCI request")?;
        let (host, addrs) = validate_and_resolve_url(&current_url, "OCI request").await?;
        let client = build_pinned_client(&host, &addrs, connect_timeout, request_timeout)?;

        let current_origin = (
            current_url.scheme().to_string(),
            current_url.host_str().unwrap_or("").to_ascii_lowercase(),
            current_url.port_or_known_default(),
        );
        let mut hop_headers = headers.clone();
        if current_origin != initial_origin {
            hop_headers.remove(AUTHORIZATION);
        }

        let resp = client
            .get(current_url.clone())
            .headers(hop_headers)
            .send()
            .await?;

        if !resp.status().is_redirection() {
            return Ok(resp);
        }

        let Some(loc_hdr) = resp.headers().get(LOCATION) else {
            return Ok(resp);
        };
        let loc_str = loc_hdr
            .to_str()
            .context("Redirect Location header contains invalid UTF-8")?;
        let next_url = current_url
            .join(loc_str)
            .with_context(|| format!("Invalid redirect Location '{loc_str}'"))?;

        validate_oci_url_static(next_url.as_str(), "OCI redirect target")?;
        let next_host = next_url.host_str().unwrap_or("");
        if current_url.scheme() == "https"
            && next_url.scheme() == "http"
            && !is_explicit_loopback_literal(next_host)
        {
            bail!(
                "Refusing HTTPS-to-HTTP redirect downgrade to '{}'",
                next_url
            );
        }

        current_url = next_url;
    }

    bail!("Exceeded maximum OCI HTTP redirects ({MAX_OCI_REDIRECTS})")
}

/// Builds an HTTP Authorization header map cleanly without panicking on invalid token bytes.
pub fn build_auth_headers(token: Option<&str>) -> Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    if let Some(t) = token {
        let header_val = HeaderValue::from_str(&format!("Bearer {t}"))
            .context("Invalid characters in bearer token for Authorization header")?;
        headers.insert(AUTHORIZATION, header_val);
    }
    Ok(headers)
}

pub(crate) async fn fetch_token_from_www_authenticate(
    auth_hdr: &str,
    reference: &ImageReference,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<Option<String>> {
    let Some((realm_url, service, scope)) = parse_www_authenticate(auth_hdr) else {
        return Ok(None);
    };

    let mut url = validate_realm_url(&realm_url)?;
    validate_and_resolve_url(&url, "Www-Authenticate realm").await?;

    {
        let mut qp = url.query_pairs_mut();
        if let Some(s) = service {
            qp.append_pair("service", &s);
        }
        let final_scope =
            scope.unwrap_or_else(|| format!("repository:{}:pull", reference.repository));
        qp.append_pair("scope", &final_scope);
    }

    let resp =
        pinned_get_with_redirects(url, &HeaderMap::new(), connect_timeout, request_timeout).await?;
    if resp.status().is_success() {
        let bytes = resp.bytes().await?;
        if bytes.len() > 1024 * 1024 {
            bail!("OCI bearer token response exceeds 1 MiB limit");
        }
        let body: DockerTokenResponse = serde_json::from_slice(&bytes)?;
        return Ok(body.token.or(body.access_token));
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_www_authenticate_header() {
        let hdr = r#"Bearer realm="https://quay.io/v2/auth",service="quay.io""#;
        let (realm, service, scope) = parse_www_authenticate(hdr).unwrap();
        assert_eq!(realm, "https://quay.io/v2/auth");
        assert_eq!(service.as_deref(), Some("quay.io"));
        assert!(scope.is_none());
    }

    #[test]
    fn test_validate_realm_url_enforces_https_and_ssrf() {
        assert!(validate_realm_url("https://auth.docker.io/token").is_ok());
        assert!(validate_realm_url("http://127.0.0.1:5000/token").is_ok());
        assert!(validate_realm_url("http://localhost:5000/token").is_ok());

        for bad in [
            "http://auth.docker.io/token",
            "https://169.254.169.254/latest/meta-data",
            "http://169.254.169.254/latest/meta-data",
            "https://10.0.0.1/token",
            "https://192.168.1.50/token",
            "https://user:pass@auth.docker.io/token",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_realm_url(bad).is_err(),
                "expected validate_realm_url to reject '{bad}'"
            );
        }
    }

    #[test]
    fn test_build_auth_headers_rejects_control_chars_without_panicking() {
        assert!(build_auth_headers(Some("valid-jwt-token")).is_ok());
        assert!(build_auth_headers(Some("bad\ntoken")).is_err());
        assert!(build_auth_headers(Some("bad\rtoken")).is_err());
    }

    #[test]
    fn test_parse_www_authenticate_handles_quoted_commas_in_scope() {
        let hdr = r#"Bearer realm="https://auth.example.com/token",service="registry.example.com",scope="repository:org/app:pull,push""#;
        let (realm, service, scope) = parse_www_authenticate(hdr).unwrap();
        assert_eq!(realm, "https://auth.example.com/token");
        assert_eq!(service.as_deref(), Some("registry.example.com"));
        assert_eq!(scope.as_deref(), Some("repository:org/app:pull,push"));
    }
}
