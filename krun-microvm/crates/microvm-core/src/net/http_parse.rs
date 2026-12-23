// Copyright 2026, libkrun-sdk authors.
// SPDX-License-Identifier: Apache-2.0

use anyhow::{bail, Context, Result};
use std::net::IpAddr;

pub const MAX_HEADER_BYTES: usize = 64 * 1024;
pub const MAX_REQUEST_BODY_BYTES: usize = 32 * 1024 * 1024;

fn has_control_or_whitespace(s: &str) -> bool {
    s.bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
}

fn normalize_host_for_compare(host: &str) -> String {
    host.trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        Some((pos, pos + 4))
    } else {
        buf.windows(2)
            .position(|w| w == b"\n\n")
            .map(|pos| (pos, pos + 2))
    }
}

pub fn parse_content_length(headers: &str) -> Option<usize> {
    for line in headers.lines() {
        if line.to_ascii_lowercase().starts_with("content-length:") {
            if let Some((_, val)) = line.split_once(':') {
                return val.trim().parse::<usize>().ok();
            }
        }
    }
    None
}

pub fn extract_host_header(headers: &str) -> Option<String> {
    headers.lines().skip(1).find_map(|line| {
        let (name, val) = line.split_once(':')?;
        if name.eq_ignore_ascii_case("host") {
            Some(val.trim().to_string())
        } else {
            None
        }
    })
}

/// Rejects ambiguous HTTP framing and control-character smuggling before authorization.
pub fn validate_request_framing(headers: &str) -> Result<Option<usize>> {
    if headers.contains('\0') {
        bail!("NUL byte in HTTP headers");
    }

    let mut lines = headers.lines();
    let request_line = lines.next().context("Empty HTTP request")?;
    if request_line
        .bytes()
        .any(|b| b == b'\r' || b == 0 || (b.is_ascii_control() && b != b'\t'))
    {
        bail!("Control character in HTTP request line");
    }
    let req_parts: Vec<&str> = request_line.split_whitespace().collect();
    if req_parts.len() < 2
        || !req_parts[0]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
    {
        bail!("Malformed HTTP request line");
    }

    let mut length = None;
    let mut seen_host = false;
    for line in lines {
        if line
            .bytes()
            .any(|b| b == b'\r' || b == 0 || (b.is_ascii_control() && b != b'\t'))
        {
            bail!("Invalid control character in HTTP header");
        }
        let (name, value) = line.split_once(':').context("Malformed HTTP header")?;
        if name.trim() != name
            || name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            bail!("Invalid HTTP header name");
        }
        if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            bail!("Invalid control character in HTTP header value");
        }
        if name.eq_ignore_ascii_case("transfer-encoding") || name.eq_ignore_ascii_case("upgrade") {
            bail!("Unsupported HTTP transfer encoding or upgrade");
        }
        if name.eq_ignore_ascii_case("host") {
            if seen_host {
                bail!("Duplicate Host header");
            }
            seen_host = true;
        }
        if name.eq_ignore_ascii_case("content-length") {
            let value = value.trim();
            if length.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                bail!("Invalid or duplicate Content-Length");
            }
            let parsed = value.parse::<usize>().context("Invalid Content-Length")?;
            if parsed > MAX_REQUEST_BODY_BYTES {
                bail!("Request body exceeds maximum allowed size (32 MiB)");
            }
            length = Some(parsed);
        }
    }
    Ok(length)
}

pub fn adjust_content_length(headers: &str, new_body_len: usize) -> String {
    let mut updated_lines = Vec::new();
    let mut found_cl = false;
    for line in headers.lines() {
        if line.to_ascii_lowercase().starts_with("content-length:") {
            updated_lines.push(format!("Content-Length: {new_body_len}"));
            found_cl = true;
        } else {
            updated_lines.push(line.to_string());
        }
    }
    if !found_cl && new_body_len > 0 {
        updated_lines.push(format!("Content-Length: {new_body_len}"));
    }
    updated_lines.join("\r\n") + "\r\n\r\n"
}

/// Sanitizes outbound forward proxy request headers:
/// 1. Rewrites request line from absolute URI (GET http://host/path) to origin-form (GET /path HTTP/1.1)
/// 2. Injects Connection: close to avoid socket hanging on upstream keep-alive
/// 3. Normalizes Host header
/// 4. Strips proxy-only headers (Proxy-Connection, Proxy-Authorization)
/// 5. Applies extra header injections and adjusts Content-Length
pub fn sanitize_and_rewrite_request(
    headers_raw: &[u8],
    method: &str,
    path: &str,
    target_host: &str,
    target_port: u16,
    new_body_len: Option<usize>,
) -> Vec<u8> {
    sanitize_and_rewrite_request_with_headers(
        headers_raw,
        method,
        path,
        target_host,
        target_port,
        new_body_len,
        &[],
    )
}

pub fn sanitize_and_rewrite_request_with_headers(
    headers_raw: &[u8],
    method: &str,
    path: &str,
    target_host: &str,
    target_port: u16,
    new_body_len: Option<usize>,
    injected_headers: &[(String, String)],
) -> Vec<u8> {
    let headers_str = String::from_utf8_lossy(headers_raw);
    let mut lines = headers_str.lines();
    let _first_line = lines.next();

    let host_val = if target_port == 80 || target_port == 443 {
        if target_host.contains(':') && !target_host.starts_with('[') {
            format!("[{}]", target_host)
        } else {
            target_host.to_string()
        }
    } else if target_host.contains(':') && !target_host.starts_with('[') {
        format!("[{}]:{}", target_host, target_port)
    } else {
        format!("{}:{}", target_host, target_port)
    };

    let mut updated_lines = Vec::new();
    let origin_path = if path.is_empty() { "/" } else { path };
    updated_lines.push(format!("{} {} HTTP/1.1", method, origin_path));

    let mut has_host = false;
    let mut has_conn = false;

    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();

        if lower.starts_with("proxy-connection:") || lower.starts_with("proxy-authorization:") {
            continue;
        }

        if let Some((hdr_name, _)) = trimmed.split_once(':') {
            if injected_headers
                .iter()
                .any(|(inj_name, _)| inj_name.eq_ignore_ascii_case(hdr_name.trim()))
            {
                continue;
            }
        }

        if lower.starts_with("host:") {
            updated_lines.push(format!("Host: {}", host_val));
            has_host = true;
            continue;
        }

        if lower.starts_with("content-length:") {
            if let Some(new_len) = new_body_len {
                updated_lines.push(format!("Content-Length: {}", new_len));
            } else {
                updated_lines.push(line.to_string());
            }
            continue;
        }

        if lower.starts_with("connection:") {
            updated_lines.push("Connection: close".to_string());
            has_conn = true;
            continue;
        }

        updated_lines.push(line.to_string());
    }

    if !has_host {
        updated_lines.push(format!("Host: {}", host_val));
    }
    if !has_conn {
        updated_lines.push("Connection: close".to_string());
    }
    for (name, val) in injected_headers {
        updated_lines.push(format!("{}: {}", name, val));
    }
    if let Some(new_len) = new_body_len {
        if !updated_lines
            .iter()
            .any(|l| l.to_ascii_lowercase().starts_with("content-length:"))
        {
            updated_lines.push(format!("Content-Length: {}", new_len));
        }
    }

    let mut out = updated_lines.join("\r\n");
    out.push_str("\r\n\r\n");
    out.into_bytes()
}

pub fn parse_host_port(target: &str, default_port: u16) -> Result<(String, u16)> {
    let target = target.trim();
    if target.is_empty() {
        bail!("Empty target host:port");
    }
    if has_control_or_whitespace(target)
        || target.contains('@')
        || target.contains('/')
        || target.contains('\\')
        || target.contains('?')
        || target.contains('#')
    {
        bail!("Invalid characters in target host:port: '{}'", target);
    }

    if let Some(rest) = target.strip_prefix('[') {
        let close_bracket = rest
            .find(']')
            .context("Unclosed '[' in bracketed host:port")?;
        let host = &rest[..close_bracket];
        if host.is_empty() {
            bail!("Empty host inside brackets");
        }
        let remainder = &rest[close_bracket + 1..];
        let port = if remainder.is_empty() {
            default_port
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            parse_explicit_port(port_str)?
        } else {
            bail!("Invalid suffix after bracketed IPv6 host: '{}'", remainder);
        };
        return Ok((host.to_string(), port));
    }

    let colon_count = target.chars().filter(|c| *c == ':').count();
    if colon_count > 1 {
        target
            .parse::<IpAddr>()
            .with_context(|| format!("Invalid unbracketed IPv6 literal: '{}'", target))?;
        return Ok((target.to_string(), default_port));
    }

    if let Some((host, port_str)) = target.split_once(':') {
        if host.is_empty() {
            bail!("Empty host before ':port'");
        }
        let port = parse_explicit_port(port_str)?;
        Ok((host.to_string(), port))
    } else {
        Ok((target.to_string(), default_port))
    }
}

fn parse_explicit_port(port_str: &str) -> Result<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        bail!("Invalid port number: '{}'", port_str);
    }
    let port = port_str
        .parse::<u16>()
        .with_context(|| format!("Port out of range: '{}'", port_str))?;
    if port == 0 {
        bail!("Port 0 is invalid");
    }
    Ok(port)
}

pub fn parse_http_target(target: &str, host_header: Option<&str>) -> Result<(String, u16, String)> {
    if target.is_empty() || has_control_or_whitespace(target) {
        bail!("Invalid HTTP request target");
    }
    if let Some(h) = host_header {
        if has_control_or_whitespace(h.trim()) {
            bail!("Invalid characters in HTTP Host header");
        }
    }

    let lower = target.to_ascii_lowercase();
    let absolute = if lower.starts_with("http://") {
        Some((&target[7..], 80u16))
    } else if lower.starts_with("https://") {
        Some((&target[8..], 443u16))
    } else {
        None
    };

    if let Some((rest, default_port)) = absolute {
        let (host_part, path) = match rest.find(['/', '?', '#']) {
            Some(idx) => {
                let suffix = &rest[idx..];
                let path = if suffix.starts_with('/') {
                    suffix.to_string()
                } else {
                    format!("/{}", suffix)
                };
                (&rest[..idx], path)
            }
            None => (rest, "/".to_string()),
        };

        if host_part.contains('@') {
            bail!("URI userinfo is not allowed in proxy target");
        }

        let (host, port) = parse_host_port(host_part, default_port)?;
        if let Some(hdr) = host_header {
            let (hdr_host, hdr_port) = parse_host_port(hdr, port)?;
            if normalize_host_for_compare(&hdr_host) != normalize_host_for_compare(&host)
                || hdr_port != port
            {
                bail!(
                    "HTTP Host header '{}' does not match request target '{}:{}'",
                    hdr,
                    host,
                    port
                );
            }
        }
        Ok((host, port, path))
    } else if target.starts_with('/') {
        let host_str = host_header
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .context("Missing Host header for origin-form HTTP request")?;
        let (host, port) = parse_host_port(host_str, 80)?;
        Ok((host, port, target.to_string()))
    } else {
        let (host, port) = parse_host_port(target, 80)?;
        Ok((host, port, "/".to_string()))
    }
}
