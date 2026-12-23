// Copyright 2026, libkrun-sdk authors.
// SPDX-License-Identifier: Apache-2.0

//! Local domain ingress HTTP reverse router.
//!
//! Maps `*.cro.local` (and `*.localhost`) to running microVM instances and Compose services
//! via port heuristics and dynamic instance discovery.

use anyhow::{Context, Result};
use std::net::{IpAddr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;
use tracing::{debug, error, info, warn};

use super::discovery::{list_active_domains, resolve_domain};
use super::html::{generate_404_html, generate_error_html};
use crate::net::http_parse::find_header_end;

/// Largest HTTP request header buffer size before routing (64 KB).
pub const MAX_HEAD_SIZE: usize = 64 * 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TUNNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Configuration options for the local domain ingress router.
#[derive(Debug, Clone)]
pub struct DomainRouterConfig {
    /// Listening TCP port on host (default: 8080, or 80 if permitted).
    pub bind_port: u16,
    /// Optional custom host bind address (defaults to `127.0.0.1`).
    pub bind_addr: Option<String>,
    /// Base data directory for state lookup.
    pub data_dir: PathBuf,
    /// Port for the embedded Micro-DNS server (default: 5354).
    pub dns_port: u16,
    /// Whether to launch the embedded Micro-DNS server (default: true).
    pub enable_dns: bool,
}

impl Default for DomainRouterConfig {
    fn default() -> Self {
        Self {
            bind_port: 8080,
            bind_addr: Some("127.0.0.1".to_string()),
            data_dir: PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".to_string()))
                .join(".cache/krun-microvm"),
            dns_port: super::dns::DEFAULT_DNS_PORT,
            enable_dns: true,
        }
    }
}

/// Returns true if the configured bind address restricts listening to loopback.
pub fn is_loopback_bind_addr(addr: &str) -> bool {
    let trimmed = addr.trim().trim_start_matches('[').trim_end_matches(']');
    trimmed.eq_ignore_ascii_case("localhost")
        || trimmed
            .parse::<IpAddr>()
            .map(is_loopback_ip)
            .unwrap_or(false)
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    ip.is_loopback()
        || matches!(
            ip,
            IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        )
}

/// Validates and extracts a single canonical `Host` header value from raw HTTP request headers.
pub(crate) fn parse_and_validate_host_header(
    head_text: &str,
) -> std::result::Result<String, &'static str> {
    let mut lines = head_text.lines();
    let request_line = lines.next().unwrap_or("");
    if request_line.split_whitespace().count() < 2 {
        return Err("malformed HTTP request line");
    }

    let mut host_value: Option<String> = None;
    let mut content_length: Option<&str> = None;
    let mut has_transfer_encoding = false;

    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err("malformed HTTP header line");
        };
        if name.is_empty() || name.chars().any(char::is_whitespace) {
            return Err("invalid whitespace in HTTP header name");
        }
        let header_name = name;
        let header_val = value.trim();

        if header_name.eq_ignore_ascii_case("host") {
            if host_value.is_some() {
                return Err("duplicate Host header");
            }
            host_value = Some(header_val.to_string());
        } else if header_name.eq_ignore_ascii_case("content-length") {
            if header_val.parse::<usize>().is_err() {
                return Err("invalid numeric Content-Length header");
            }
            if let Some(prev) = content_length {
                if prev != header_val {
                    return Err("conflicting Content-Length headers");
                }
            } else {
                content_length = Some(header_val);
            }
        } else if header_name.eq_ignore_ascii_case("transfer-encoding") {
            has_transfer_encoding = true;
        }
    }

    if content_length.is_some() && has_transfer_encoding {
        return Err("ambiguous Content-Length and Transfer-Encoding headers");
    }

    let host = host_value.ok_or("missing Host header")?;
    validate_host_authority(&host)?;
    Ok(host)
}

fn validate_host_authority(host: &str) -> std::result::Result<(), &'static str> {
    if host.is_empty() || host.len() > 260 {
        return Err("empty or oversized Host header");
    }
    if host
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '@' | '/' | '\\' | '?' | '#'))
    {
        return Err("invalid character in Host header");
    }

    if let Some(after_open) = host.strip_prefix('[') {
        let Some((ip_part, rest)) = after_open.split_once(']') else {
            return Err("unclosed IPv6 literal in Host header");
        };
        if ip_part.parse::<Ipv6Addr>().is_err() {
            return Err("invalid IPv6 literal in Host header");
        }
        if let Some(port_str) = rest.strip_prefix(':') {
            let port: u16 = port_str
                .parse()
                .map_err(|_| "invalid port in Host header")?;
            if port == 0 {
                return Err("zero port in Host header");
            }
        } else if !rest.is_empty() {
            return Err("invalid suffix after IPv6 literal in Host header");
        }
        return Ok(());
    }

    let hostname = if let Some((h, p)) = host.split_once(':') {
        if p.contains(':') {
            return Err("unexpected colon in Host header");
        }
        let port: u16 = p.parse().map_err(|_| "invalid port in Host header")?;
        if port == 0 {
            return Err("zero port in Host header");
        }
        h
    } else {
        host
    };

    if hostname.is_empty()
        || hostname.len() > 253
        || hostname.starts_with('.')
        || hostname.ends_with('.')
        || hostname.starts_with('-')
        || hostname.ends_with('-')
        || !hostname
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
    {
        return Err("malformed hostname in Host header");
    }

    Ok(())
}

async fn write_http_error(
    client: &mut TcpStream,
    status: &str,
    title: &str,
    heading: &str,
    detail: &str,
) {
    let body = generate_error_html(title, heading, detail);
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        body.len(),
        body
    );
    let _ = client.write_all(resp.as_bytes()).await;
}

/// Forces `Connection: close` on standard (non-Upgrade) HTTP/1.1 requests so upstream microVMs
/// close sockets promptly after responding instead of stalling until `TUNNEL_IDLE_TIMEOUT`.
fn rewrite_request_head_for_proxy(head: &[u8], header_end: usize) -> Vec<u8> {
    let hdr_text = String::from_utf8_lossy(&head[..header_end]);
    let trailing_body = &head[header_end..];
    let has_upgrade = hdr_text.lines().skip(1).any(|l| {
        l.split_once(':')
            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("upgrade"))
    });
    if has_upgrade {
        return head.to_vec();
    }

    let mut out = String::with_capacity(header_end + 32);
    let mut lines = hdr_text.lines();
    if let Some(req_line) = lines.next() {
        out.push_str(req_line);
        out.push_str("\r\n");
    }
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, _)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("connection") || k.eq_ignore_ascii_case("proxy-connection") {
                continue;
            }
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\n\r\n");
    let mut result = out.into_bytes();
    result.extend_from_slice(trailing_body);
    result
}

async fn copy_half_with_activity<R, W>(
    mut reader: R,
    mut writer: W,
    start: Instant,
    last_activity_ms: Arc<AtomicU64>,
) -> std::io::Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            let _ = writer.shutdown().await;
            return Ok(());
        }
        last_activity_ms.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
        writer.write_all(&buf[..n]).await?;
    }
}

async fn relay_bidirectional_with_idle_timeout(
    client: TcpStream,
    upstream: TcpStream,
    idle_timeout: Duration,
) -> Result<()> {
    let (client_r, client_w) = tokio::io::split(client);
    let (upstream_r, upstream_w) = tokio::io::split(upstream);

    let start = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));

    let c2u = copy_half_with_activity(client_r, upstream_w, start, Arc::clone(&last_activity_ms));
    let u2c = copy_half_with_activity(upstream_r, client_w, start, Arc::clone(&last_activity_ms));

    let watchdog = async {
        let timeout_ms = idle_timeout.as_millis() as u64;
        loop {
            let last_ms = last_activity_ms.load(Ordering::Relaxed);
            let now_ms = start.elapsed().as_millis() as u64;
            let elapsed_idle = now_ms.saturating_sub(last_ms);
            if elapsed_idle >= timeout_ms {
                return;
            }
            let remaining = Duration::from_millis((timeout_ms - elapsed_idle).max(1));
            tokio::time::sleep(remaining).await;
        }
    };

    tokio::select! {
        (r1, r2) = async { tokio::join!(c2u, u2c) } => {
            if let Err(e) = r1 {
                debug!("Domain router client->upstream closed with error: {}", e);
            }
            if let Err(e) = r2 {
                debug!("Domain router upstream->client closed with error: {}", e);
            }
        }
        _ = watchdog => {
            debug!("Domain router closed idle tunnel after {:?}", idle_timeout);
        }
    }

    Ok(())
}

/// Processes an individual client connection: parses `Host:` header and proxies to target microVM.
async fn handle_connection(client: TcpStream, data_dir: PathBuf, bind_port: u16) -> Result<()> {
    handle_connection_with_timeouts(
        client,
        data_dir,
        bind_port,
        UPSTREAM_CONNECT_TIMEOUT,
        TUNNEL_IDLE_TIMEOUT,
    )
    .await
}

async fn handle_connection_with_timeouts(
    mut client: TcpStream,
    data_dir: PathBuf,
    bind_port: u16,
    connect_timeout: Duration,
    idle_timeout: Duration,
) -> Result<()> {
    // Security: Only accept connections originating from loopback
    match client.peer_addr() {
        Ok(peer) if is_loopback_ip(peer.ip()) => {}
        Ok(peer) => {
            warn!(
                "Security: rejected non-loopback connection to domain router from {}",
                peer
            );
            return Ok(());
        }
        Err(e) => {
            warn!(
                "Security: rejected connection without valid peer_addr: {}",
                e
            );
            return Ok(());
        }
    }

    let _ = client.set_nodelay(true);

    let header_read_fut = async {
        let mut head = Vec::with_capacity(2048);
        let mut buf = [0u8; 4096];

        let header_end = loop {
            let n = client
                .read(&mut buf)
                .await
                .context("Failed reading from client socket")?;
            if n == 0 {
                return Ok::<_, anyhow::Error>(None);
            }
            head.extend_from_slice(&buf[..n]);
            if let Some((_body_off, total_hdr_len)) = find_header_end(&head) {
                break total_hdr_len;
            }
            if head.len() > MAX_HEAD_SIZE {
                let resp = "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
                let _ = client.write_all(resp.as_bytes()).await;
                return Ok::<_, anyhow::Error>(None);
            }
        };

        Ok::<_, anyhow::Error>(Some((head, header_end)))
    };

    // Protect against Slowloris DoS attacks by capping header read time to 30 seconds
    let read_result = tokio::time::timeout(HEADER_READ_TIMEOUT, header_read_fut).await;
    let (head, header_end) = match read_result {
        Ok(Ok(Some((h, end)))) => (h, end),
        _ => return Ok(()),
    };

    let text = String::from_utf8_lossy(&head[..header_end]);
    let host = match parse_and_validate_host_header(&text) {
        Ok(h) => h,
        Err(reason) => {
            write_http_error(
                &mut client,
                "400 Bad Request",
                "400 Bad Request",
                "Bad Request",
                &format!("Invalid HTTP request headers: {}", reason),
            )
            .await;
            return Ok(());
        }
    };

    let target = resolve_domain(&data_dir, &host);

    match target {
        Some(mapping) => {
            let dest_addr = format!("127.0.0.1:{}", mapping.target_host_port);
            match tokio::time::timeout(connect_timeout, TcpStream::connect(&dest_addr)).await {
                Ok(Ok(mut upstream)) => {
                    let _ = upstream.set_nodelay(true);
                    let outbound_head = rewrite_request_head_for_proxy(&head, header_end);
                    // Send the rewritten request head (plus any pipelined/initial body bytes)
                    upstream
                        .write_all(&outbound_head)
                        .await
                        .context("Failed writing head to upstream microVM")?;

                    relay_bidirectional_with_idle_timeout(client, upstream, idle_timeout).await?;
                }
                Ok(Err(err)) => {
                    warn!("Failed connecting to upstream {}: {}", dest_addr, err);
                    write_http_error(
                        &mut client,
                        "502 Bad Gateway",
                        "502 Bad Gateway",
                        "Bad Gateway",
                        &format!(
                            "Could not connect to microVM target on {}: {}",
                            dest_addr, err
                        ),
                    )
                    .await;
                }
                Err(_) => {
                    warn!(
                        "Timed out connecting to upstream {} after {:?}",
                        dest_addr, connect_timeout
                    );
                    write_http_error(
                        &mut client,
                        "504 Gateway Timeout",
                        "504 Gateway Timeout",
                        "Gateway Timeout",
                        &format!("Timed out connecting to microVM target on {}", dest_addr),
                    )
                    .await;
                }
            }
        }
        None => {
            let active = list_active_domains(&data_dir);
            let body = generate_404_html(&host, &active, bind_port);
            let resp = format!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = client.write_all(resp.as_bytes()).await;
        }
    }

    Ok(())
}

/// Runs the local domain ingress server on the configured port.
pub async fn run_domain_router(
    config: DomainRouterConfig,
    mut shutdown_rx: tokio::sync::broadcast::Receiver<()>,
) -> Result<()> {
    let port = config.bind_port;
    let bind_addr = config
        .bind_addr
        .clone()
        .unwrap_or_else(|| "127.0.0.1".to_string());
    if !is_loopback_bind_addr(&bind_addr) {
        warn!(
            "Security warning: domain router bound to non-loopback address '{}' (only loopback peer requests are accepted)",
            bind_addr
        );
    }
    let listen_target = format!("{}:{}", bind_addr, port);

    let listener = TcpListener::bind(&listen_target)
        .await
        .with_context(|| format!("Failed to bind domain router on {}", listen_target))?;

    info!("cro domain ingress router listening on {}", listen_target);

    let dns_handle = if config.enable_dns {
        match super::dns::MicroDnsServer::start("127.0.0.1", config.dns_port).await {
            Ok(h) => {
                info!(
                    "cro micro-DNS server listening on 127.0.0.1:{} (*.cro.local -> 127.0.0.1)",
                    config.dns_port
                );
                Some(h)
            }
            Err(e) => {
                warn!(
                    "Could not start embedded Micro-DNS server on port {}: {}",
                    config.dns_port, e
                );
                None
            }
        }
    } else {
        None
    };

    let data_dir = Arc::new(config.data_dir);
    let conn_semaphore = Arc::new(tokio::sync::Semaphore::new(512));

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((socket, _peer)) => {
                        let permit = match conn_semaphore.clone().try_acquire_owned() {
                            Ok(p) => p,
                            Err(_) => {
                                warn!("Domain router connection limit reached (512 concurrent connections)");
                                continue;
                            }
                        };
                        let data_dir = Arc::clone(&data_dir);
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_connection(socket, (*data_dir).clone(), port).await {
                                debug!("Connection handler terminated: {}", e);
                            }
                        });
                    }
                    Err(e) => {
                        error!("Error accepting TCP connection: {}", e);
                    }
                }
            }
            _ = shutdown_rx.recv() => {
                info!("Domain router shutdown signal received.");
                if let Some(ref h) = dns_handle {
                    h.shutdown();
                }
                break;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::discovery::{extract_routing_keys, sanitize_domain_label, DomainMapping};
    use super::*;
    use crate::compose::state::ComposeProjectState;
    use crate::state::{StateManager, VmStatus};
    use crate::types::PortForward;
    use std::path::Path;
    use tempfile::tempdir;

    #[test]
    fn test_sanitize_domain_label() {
        assert_eq!(sanitize_domain_label("nginx:alpine"), "nginx");
        assert_eq!(
            sanitize_domain_label("ghcr.io/org/llama-3.2-1b:latest"),
            "llama-3-2-1b"
        );
        assert_eq!(sanitize_domain_label("my_service_name"), "my-service-name");
    }

    #[test]
    fn test_extract_routing_keys() {
        let keys = extract_routing_keys("llama.cro.local:8080");
        assert_eq!(keys, vec!["llama.cro.local", "llama"]);

        let keys_sub = extract_routing_keys("web.myproject.cro.local");
        assert_eq!(keys_sub, vec!["web.myproject.cro.local", "web.myproject"]);

        let keys_localhost = extract_routing_keys("test.localhost");
        assert_eq!(keys_localhost, vec!["test.localhost", "test"]);
    }

    #[test]
    fn test_list_and_resolve_domain() {
        let temp = tempdir().unwrap();
        let data_dir = temp.path();

        let state_mgr = StateManager::new(data_dir);
        let vm = crate::state::VmState {
            id: "vm-a1b2c3d4e5f6".to_string(),
            pid: std::process::id(),
            image: "nginx:alpine".to_string(),
            created_at: 1000,
            port_forwards: vec![PortForward::new(8080, 80)],
            instance_dir: data_dir.join("instances/vm-a1b2c3d4e5f6"),
            status: VmStatus::Running,
            vcpus: Some(2),
            memory_mib: Some(512),
        };
        state_mgr.save_state(&vm).unwrap();

        let mappings = list_active_domains(data_dir);
        assert!(!mappings.is_empty());
        assert!(mappings
            .iter()
            .any(|m| m.domain == "vm-a1b2c3d4e5.cro.local" || m.domain.starts_with("vm-a1b2c3")));
        assert!(mappings.iter().any(|m| m.domain == "nginx.cro.local"));

        let resolved = resolve_domain(data_dir, "nginx.cro.local:8080");
        assert!(resolved.is_some());
        assert_eq!(resolved.unwrap().target_host_port, 8080);

        let resolved_prefix = resolve_domain(data_dir, "nginx");
        assert!(resolved_prefix.is_some());

        let not_found = resolve_domain(data_dir, "unknown.cro.local");
        assert!(not_found.is_none());
    }

    #[test]
    fn test_generate_404_html() {
        let mappings = vec![DomainMapping {
            domain: "app.cro.local".to_string(),
            target_host_port: 3000,
            instance_id: "vm-1234".to_string(),
            image_or_service: "node-app".to_string(),
            status: "running".to_string(),
        }];

        let html = generate_404_html("missing.cro.local", &mappings, 8080);
        assert!(html.contains("cro: Domain Not Found"));
        assert!(html.contains("missing.cro.local"));
        assert!(html.contains("app.cro.local"));
        assert!(html.contains("127.0.0.1:3000"));
    }

    #[test]
    fn test_domain_router_config_defaults_to_loopback() {
        let cfg = DomainRouterConfig::default();
        assert_eq!(cfg.bind_addr.as_deref(), Some("127.0.0.1"));
        assert!(is_loopback_bind_addr("127.0.0.1"));
        assert!(is_loopback_bind_addr("::1"));
        assert!(!is_loopback_bind_addr("0.0.0.0"));
    }

    #[test]
    fn test_list_active_domains_discovers_redb_compose_projects() {
        let temp = tempdir().unwrap();
        let data_dir = temp.path();

        let mut services = std::collections::BTreeMap::new();
        services.insert(
            "web".to_string(),
            crate::compose::state::ComposeServiceState {
                service_name: "web".to_string(),
                instance_id: "vm-compose-web-1".to_string(),
                pid: Some(std::process::id()),
                image: "nginx:alpine".to_string(),
                status: "running".to_string(),
                ports: vec!["9095:80".to_string()],
            },
        );
        let proj = ComposeProjectState {
            name: "myproj".to_string(),
            compose_file: data_dir.join("docker-compose.yml"),
            working_dir: data_dir.to_path_buf(),
            created_at: 1234,
            services,
        };

        let store = StateManager::store(data_dir).unwrap();
        store.save_compose_project("myproj", &proj).unwrap();
        drop(store);

        let mappings = list_active_domains(data_dir);
        assert!(
            mappings
                .iter()
                .any(|m| m.domain == "web.myproj.cro.local" && m.target_host_port == 9095),
            "expected redb compose mapping in {:?}",
            mappings
        );

        let resolved = resolve_domain(data_dir, "web.myproj.cro.local:8080").unwrap();
        assert_eq!(resolved.target_host_port, 9095);
    }

    #[tokio::test]
    async fn test_handle_connection_validates_host_and_proxies_post_with_idle_timeout() {
        let temp = tempdir().unwrap();
        let data_dir = temp.path().to_path_buf();

        // Spawn mock upstream HTTP server
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = upstream_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    if let Ok(n) = sock.read(&mut buf).await {
                        let req = String::from_utf8_lossy(&buf[..n]);
                        if req.contains("GET /check-close") {
                            let ok = req.contains("Connection: close")
                                && !req.to_ascii_lowercase().contains("keep-alive");
                            let resp = if ok {
                                "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nclosed"
                            } else {
                                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nkept"
                            };
                            let _ = sock.write_all(resp.as_bytes()).await;
                        } else if req.contains("hello-body") {
                            let _ = sock
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                                .await;
                        } else if req.contains("GET /hang") {
                            // Keep connection open silently to exercise idle timeout
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                    }
                });
            }
        });

        let state_mgr = StateManager::new(&data_dir);
        let vm = crate::state::VmState {
            id: "vm-router-test1".to_string(),
            pid: std::process::id(),
            image: "api-svc:latest".to_string(),
            created_at: 1000,
            port_forwards: vec![PortForward::new(upstream_port, 8080)],
            instance_dir: data_dir.join("instances/vm-router-test1"),
            status: VmStatus::Running,
            vcpus: Some(1),
            memory_mib: Some(256),
        };
        state_mgr.save_state(&vm).unwrap();

        async fn send_raw(data_dir: &Path, raw: &[u8]) -> String {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            let dir_clone = data_dir.to_path_buf();
            let server_task = tokio::spawn(async move {
                let (sock, _) = l.accept().await.unwrap();
                let _ = handle_connection_with_timeouts(
                    sock,
                    dir_clone,
                    8080,
                    Duration::from_secs(2),
                    Duration::from_millis(80),
                )
                .await;
            });
            let mut client = TcpStream::connect(addr).await.unwrap();
            client.write_all(raw).await.unwrap();
            let mut resp = Vec::new();
            let _ = client.read_to_end(&mut resp).await;
            let _ = server_task.await;
            String::from_utf8_lossy(&resp).to_string()
        }

        // 1. Missing Host header must return 400 Bad Request
        let missing_resp = send_raw(&data_dir, b"GET / HTTP/1.1\r\n\r\n").await;
        assert!(
            missing_resp.starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400 for missing Host, got: {}",
            missing_resp
        );

        // 2. Duplicate Host headers must return 400 Bad Request
        let dup_resp = send_raw(
            &data_dir,
            b"GET / HTTP/1.1\r\nHost: api-svc.cro.local\r\nHost: evil.cro.local\r\n\r\n",
        )
        .await;
        assert!(
            dup_resp.starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400 for duplicate Host, got: {}",
            dup_resp
        );

        // 3. Malformed Host header with path/userinfo must return 400 Bad Request
        let bad_host_resp = send_raw(
            &data_dir,
            b"GET / HTTP/1.1\r\nHost: api-svc.cro.local/evil\r\n\r\n",
        )
        .await;
        assert!(
            bad_host_resp.starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400 for malformed Host, got: {}",
            bad_host_resp
        );

        // 4. Valid POST body arriving with headers is forwarded to upstream
        let ok_resp = send_raw(
            &data_dir,
            b"POST /items HTTP/1.1\r\nHost: api-svc.cro.local\r\nContent-Length: 10\r\n\r\nhello-body",
        )
        .await;
        assert!(
            ok_resp.starts_with("HTTP/1.1 200 OK") && ok_resp.ends_with("ok"),
            "expected proxied 200 OK, got: {}",
            ok_resp
        );

        // 5. Silent hung upstream is closed promptly once idle timeout expires
        let started = Instant::now();
        let hang_resp = send_raw(
            &data_dir,
            b"GET /hang HTTP/1.1\r\nHost: api-svc.cro.local\r\n\r\n",
        )
        .await;
        assert!(hang_resp.is_empty());
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "expected idle timeout well below 5s upstream sleep, took {:?}",
            started.elapsed()
        );

        // 6. RFC-invalid space before colon or non-numeric Content-Length must return 400
        let space_hdr = send_raw(
            &data_dir,
            b"GET / HTTP/1.1\r\nHost : api-svc.cro.local\r\n\r\n",
        )
        .await;
        assert!(
            space_hdr.starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400 for space before colon, got: {}",
            space_hdr
        );
        let bad_cl = send_raw(
            &data_dir,
            b"POST /items HTTP/1.1\r\nHost: api-svc.cro.local\r\nContent-Length: abc\r\n\r\nhi",
        )
        .await;
        assert!(
            bad_cl.starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400 for non-numeric Content-Length, got: {}",
            bad_cl
        );

        // 7. Standard HTTP/1.1 keep-alive requests rewrite Connection: close to avoid 300s stalls
        let close_rewritten = send_raw(
            &data_dir,
            b"GET /check-close HTTP/1.1\r\nHost: api-svc.cro.local\r\nConnection: keep-alive\r\n\r\n",
        )
        .await;
        assert!(
            close_rewritten.starts_with("HTTP/1.1 200 OK") && close_rewritten.ends_with("closed"),
            "expected Connection: close rewrite, got: {}",
            close_rewritten
        );
    }
}
