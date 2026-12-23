// Copyright 2026, libkrun-sdk authors.
// SPDX-License-Identifier: Apache-2.0

use super::approval::{ApprovalPolicy, ApprovalStore};
use super::injection::HeaderInjectionEngine;
use anyhow::{bail, Context, Result};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Semaphore};

pub use super::filter::{append_query_params, EgressFilterEngine, FilterRejection};
pub use super::http_parse::{
    adjust_content_length, find_header_end, parse_content_length, parse_host_port,
    parse_http_target, sanitize_and_rewrite_request, sanitize_and_rewrite_request_with_headers,
    MAX_HEADER_BYTES, MAX_REQUEST_BODY_BYTES,
};
pub use super::policy::EgressPolicy;
pub use super::secrets_sub::SecretSubstitution;
pub use super::ssrf::{ip_in_cidr, is_cloud_metadata, is_cloud_metadata_ip, is_restricted_ip};
pub use super::token_budget::LlmTokenBudget;

use super::http_parse::{extract_host_header, validate_request_framing};

const MAX_CONCURRENT_CONNECTIONS: usize = 512;

/// Full configuration for `EgressProxyServer::start_with_config`.
pub struct EgressProxyConfig {
    pub policy: EgressPolicy,
    pub secrets: SecretSubstitution,
    pub budget: LlmTokenBudget,
    pub injection: HeaderInjectionEngine,
    pub approval_policy: ApprovalPolicy,
    pub approval_store: Option<Arc<ApprovalStore>>,
    pub vm_id: String,
    pub header_read_timeout: Duration,
    pub io_timeout: Duration,
    pub tunnel_idle_timeout: Duration,
}

impl Default for EgressProxyConfig {
    fn default() -> Self {
        Self {
            policy: EgressPolicy::default(),
            secrets: SecretSubstitution::default(),
            budget: LlmTokenBudget::default(),
            injection: HeaderInjectionEngine::default(),
            approval_policy: ApprovalPolicy::default(),
            approval_store: None,
            vm_id: "default-vm".to_string(),
            header_read_timeout: Duration::from_secs(30),
            io_timeout: Duration::from_secs(60),
            tunnel_idle_timeout: Duration::from_secs(300),
        }
    }
}

impl EgressProxyConfig {
    pub fn new(policy: EgressPolicy, secrets: SecretSubstitution, budget: LlmTokenBudget) -> Self {
        Self {
            policy,
            secrets,
            budget,
            ..Default::default()
        }
    }

    pub fn with_injection(mut self, injection: HeaderInjectionEngine) -> Self {
        self.injection = injection;
        self
    }

    pub fn with_approval(
        mut self,
        approval_policy: ApprovalPolicy,
        approval_store: Option<Arc<ApprovalStore>>,
    ) -> Self {
        self.approval_policy = approval_policy;
        self.approval_store = approval_store;
        self
    }

    pub fn with_vm_id(mut self, vm_id: impl Into<String>) -> Self {
        self.vm_id = vm_id.into();
        self
    }

    pub fn with_timeouts(
        mut self,
        header_read_timeout: Duration,
        io_timeout: Duration,
        tunnel_idle_timeout: Duration,
    ) -> Self {
        self.header_read_timeout = header_read_timeout;
        self.io_timeout = io_timeout;
        self.tunnel_idle_timeout = tunnel_idle_timeout;
        self
    }
}

#[derive(Clone, Copy)]
struct ProxyTimeouts {
    header_read: Duration,
    io: Duration,
    tunnel_idle: Duration,
}

/// Embedded host-side egress HTTP/CONNECT proxy server.
pub struct EgressProxyServer {
    local_addr: SocketAddr,
    filter: Arc<EgressFilterEngine>,
    blocked_requests: Arc<AtomicU64>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl EgressProxyServer {
    /// Binds to an ephemeral localhost address (`127.0.0.1:0`) and starts the proxy loop.
    pub async fn start(
        policy: EgressPolicy,
        secrets: SecretSubstitution,
        budget: LlmTokenBudget,
    ) -> Result<Self> {
        Self::start_with_config(EgressProxyConfig::new(policy, secrets, budget)).await
    }

    /// Starts the proxy loop with full zero-trust injection, HITL, and timeout configuration.
    pub async fn start_with_config(config: EgressProxyConfig) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .context("Failed to bind egress proxy server")?;
        let local_addr = listener.local_addr()?;

        let filter = Arc::new(EgressFilterEngine::new(
            Arc::new(config.policy),
            Arc::new(config.secrets),
            Arc::new(config.budget),
            Arc::new(config.injection),
            Arc::new(config.approval_policy),
            config.approval_store,
            config.vm_id,
        ));
        let blocked_requests = Arc::new(AtomicU64::new(0));
        let timeouts = ProxyTimeouts {
            header_read: config.header_read_timeout,
            io: config.io_timeout,
            tunnel_idle: config.tunnel_idle_timeout,
        };
        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let f_clone = filter.clone();
        let bl_clone = blocked_requests.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((client, peer)) => {
                                let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                                    tracing::warn!("Egress proxy connection cap ({MAX_CONCURRENT_CONNECTIONS}) reached; dropping {peer}");
                                    drop(client);
                                    continue;
                                };
                                let f = f_clone.clone();
                                let blk = bl_clone.clone();
                                let peer_str = peer.to_string();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    if let Err(e) = handle_client(client, peer_str, f, blk, timeouts).await {
                                        tracing::debug!("Egress proxy connection closed: {e}");
                                    }
                                });
                            }
                            Err(e) => {
                                tracing::warn!("Egress proxy accept error: {e}");
                            }
                        }
                    }
                    _ = &mut shutdown_rx => {
                        tracing::info!("Egress proxy server shutting down");
                        break;
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            filter,
            blocked_requests,
            shutdown_tx: Some(shutdown_tx),
        })
    }

    pub fn port(&self) -> u16 {
        self.local_addr.port()
    }

    pub fn proxy_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port())
    }

    pub fn policy(&self) -> &EgressPolicy {
        &self.filter.policy
    }

    pub fn secrets(&self) -> &SecretSubstitution {
        &self.filter.secrets
    }

    pub fn blocked_count(&self) -> u64 {
        self.blocked_requests.load(Ordering::Relaxed)
    }

    pub fn tokens_consumed(&self) -> u64 {
        self.filter.budget.total_consumed()
    }

    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for EgressProxyServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn send_rejection(
    client: &mut TcpStream,
    blocked_requests: &AtomicU64,
    rej: FilterRejection,
    io_timeout: Duration,
) -> Result<()> {
    blocked_requests.fetch_add(1, Ordering::Relaxed);
    let _ = tokio::time::timeout(io_timeout, client.write_all(&rej.to_http_response())).await;
    let _ = client.shutdown().await;
    Ok(())
}

async fn handle_client(
    mut client: TcpStream,
    peer_addr: String,
    filter: Arc<EgressFilterEngine>,
    blocked_requests: Arc<AtomicU64>,
    timeouts: ProxyTimeouts,
) -> Result<()> {
    let mut buf = Vec::with_capacity(8192);
    let mut temp = [0u8; 8192];

    let header_res = tokio::time::timeout(timeouts.header_read, async {
        loop {
            let n = client.read(&mut temp).await?;
            if n == 0 {
                return Ok::<Option<(usize, usize)>, anyhow::Error>(None);
            }
            buf.extend_from_slice(&temp[..n]);
            if let Some(pos) = find_header_end(&buf) {
                if pos.0 > MAX_HEADER_BYTES {
                    bail!("HTTP headers exceed maximum size");
                }
                return Ok(Some(pos));
            }
            if buf.len() > MAX_HEADER_BYTES {
                bail!("HTTP request headers exceed maximum size (64 KiB)");
            }
        }
    })
    .await;

    let (header_end, body_start) = match header_res {
        Ok(Ok(Some(pos))) => pos,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            let _ = tokio::time::timeout(
                timeouts.io,
                client.write_all(
                    b"HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                ),
            )
            .await;
            let _ = client.shutdown().await;
            bail!("HTTP header read timeout exceeded");
        }
    };

    let request_head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let content_len = match validate_request_framing(&request_head) {
        Ok(length) => length,
        Err(error) => {
            let _ = tokio::time::timeout(
                timeouts.io,
                client.write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                ),
            )
            .await;
            return Err(error);
        }
    };

    let first_line = request_head.lines().next().unwrap_or_default();
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 2 {
        bail!("Malformed HTTP request from client");
    }

    let method = parts[0].to_string();
    let target = parts[1].to_string();
    let host_header = extract_host_header(&request_head);

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = match parse_host_port(&target, 443) {
            Ok(hp) => hp,
            Err(e) => {
                let _ = tokio::time::timeout(
                    timeouts.io,
                    client.write_all(
                        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    ),
                )
                .await;
                return Err(e);
            }
        };

        if filter.requires_l7_for_connect(&host) {
            return send_rejection(
                &mut client,
                &blocked_requests,
                FilterRejection::Forbidden(
                    "CONNECT denied: configured content/HITL policies require inspectable HTTP"
                        .to_string(),
                ),
                timeouts.io,
            )
            .await;
        }

        let addrs = match filter.authorize_destination(&host, port).await {
            Ok(a) => a,
            Err(rej) => {
                return send_rejection(&mut client, &blocked_requests, rej, timeouts.io).await;
            }
        };

        if let Err(rej) = filter
            .enforce_hitl_if_required(&peer_addr, "CONNECT", &host, port, "/", &[])
            .await
        {
            return send_rejection(&mut client, &blocked_requests, rej, timeouts.io).await;
        }

        tracing::debug!(
            "Establishing opaque CONNECT tunnel to {}:{} (L7 HTTP inspection unavailable on TLS tunnel)",
            host,
            port
        );

        let mut upstream = match tokio::time::timeout(
            timeouts.io,
            TcpStream::connect(addrs.as_slice()),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                let resp = b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 26\r\n\r\nUpstream connection failed\r\n";
                let _ = tokio::time::timeout(timeouts.io, client.write_all(resp)).await;
                bail!("Failed to connect to target {}:{}: {}", host, port, e);
            }
            Err(_) => {
                let resp = b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 26\r\n\r\nUpstream connection failed\r\n";
                let _ = tokio::time::timeout(timeouts.io, client.write_all(resp)).await;
                bail!("Upstream connect timeout for {}:{}", host, port);
            }
        };

        tokio::time::timeout(
            timeouts.io,
            client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n"),
        )
        .await
        .map_err(|_| anyhow::anyhow!("Timed out sending 200 Connection Established"))??;

        if buf.len() > body_start {
            tokio::time::timeout(timeouts.io, upstream.write_all(&buf[body_start..]))
                .await
                .map_err(|_| anyhow::anyhow!("Timed out flushing initial tunnel bytes"))??;
        }

        relay_with_idle_timeout(
            &mut client,
            &mut upstream,
            timeouts.tunnel_idle,
            timeouts.io,
        )
        .await?;
    } else {
        let (host, port, path) = match parse_http_target(&target, host_header.as_deref()) {
            Ok(parsed) => parsed,
            Err(e) => {
                let _ = tokio::time::timeout(
                    timeouts.io,
                    client.write_all(
                        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    ),
                )
                .await;
                return Err(e);
            }
        };

        let addrs = match filter.authorize_destination(&host, port).await {
            Ok(a) => a,
            Err(rej) => {
                return send_rejection(&mut client, &blocked_requests, rej, timeouts.io).await;
            }
        };

        if let Some(expected_len) = content_len {
            if expected_len > MAX_REQUEST_BODY_BYTES {
                bail!("Request body exceeds maximum allowed size (32 MiB)");
            }
            let body_res = tokio::time::timeout(timeouts.io, async {
                while buf.len() < body_start + expected_len {
                    let n = client.read(&mut temp).await?;
                    if n == 0 {
                        bail!("Incomplete HTTP request body");
                    }
                    buf.extend_from_slice(&temp[..n]);
                }
                Ok::<(), anyhow::Error>(())
            })
            .await;

            match body_res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    let _ = tokio::time::timeout(
                        timeouts.io,
                        client.write_all(
                            b"HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        ),
                    )
                    .await;
                    bail!("HTTP request body read timeout exceeded");
                }
            }
        }

        let headers_raw = &buf[..header_end];
        let body_raw = &buf[body_start..body_start + content_len.unwrap_or(0)];

        let injections = match filter.authorize_secrets_and_injections(
            &method,
            &host,
            &path,
            &[headers_raw, body_raw],
        ) {
            Ok(res) => res,
            Err(rej) => {
                return send_rejection(&mut client, &blocked_requests, rej, timeouts.io).await;
            }
        };

        let effective_path = append_query_params(&path, &injections.query_params);

        if let Err(rej) = filter
            .enforce_hitl_if_required(&peer_addr, &method, &host, port, &effective_path, body_raw)
            .await
        {
            return send_rejection(&mut client, &blocked_requests, rej, timeouts.io).await;
        }

        let substituted_headers = filter.secrets.substitute(headers_raw);
        let substituted_path_bytes = filter.secrets.substitute(effective_path.as_bytes());
        let substituted_path = String::from_utf8_lossy(&substituted_path_bytes).into_owned();
        let substituted_body = filter.secrets.substitute(body_raw);

        let rewritten_headers = sanitize_and_rewrite_request_with_headers(
            &substituted_headers,
            &method,
            &substituted_path,
            &host,
            port,
            if content_len.is_some() {
                Some(substituted_body.len())
            } else {
                None
            },
            &injections.headers,
        );

        let mut final_req = rewritten_headers;
        final_req.extend_from_slice(&substituted_body);

        let mut upstream = match tokio::time::timeout(
            timeouts.io,
            TcpStream::connect(addrs.as_slice()),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                let resp = b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 26\r\n\r\nUpstream connection failed\r\n";
                let _ = tokio::time::timeout(timeouts.io, client.write_all(resp)).await;
                bail!("Failed to connect to HTTP target {}:{}: {}", host, port, e);
            }
            Err(_) => {
                let resp = b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 26\r\n\r\nUpstream connection failed\r\n";
                let _ = tokio::time::timeout(timeouts.io, client.write_all(resp)).await;
                bail!("HTTP upstream connect timeout for {}:{}", host, port);
            }
        };

        tokio::time::timeout(timeouts.io, upstream.write_all(&final_req))
            .await
            .map_err(|_| anyhow::anyhow!("Upstream write timeout"))??;

        let mut resp_buf = [0u8; 8192];
        loop {
            let r = tokio::time::timeout(timeouts.io, upstream.read(&mut resp_buf))
                .await
                .map_err(|_| anyhow::anyhow!("Upstream response read timeout"))??;
            if r == 0 {
                break;
            }
            filter.budget.inspect_chunk(&resp_buf[..r]);
            tokio::time::timeout(timeouts.io, client.write_all(&resp_buf[..r]))
                .await
                .map_err(|_| anyhow::anyhow!("Client response write timeout"))??;
        }
    }

    Ok(())
}

async fn relay_with_idle_timeout(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    idle_timeout: Duration,
    io_timeout: Duration,
) -> Result<()> {
    let mut c_done = false;
    let mut u_done = false;
    let mut c_buf = [0u8; 8192];
    let mut u_buf = [0u8; 8192];

    let sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(sleep);

    while !c_done || !u_done {
        tokio::select! {
            res = client.read(&mut c_buf), if !c_done => {
                match res {
                    Ok(0) => {
                        c_done = true;
                        let _ = upstream.shutdown().await;
                    }
                    Ok(n) => {
                        sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                        tokio::time::timeout(io_timeout, upstream.write_all(&c_buf[..n]))
                            .await
                            .map_err(|_| anyhow::anyhow!("Tunnel upstream write timeout"))??;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            res = upstream.read(&mut u_buf), if !u_done => {
                match res {
                    Ok(0) => {
                        u_done = true;
                        let _ = client.shutdown().await;
                    }
                    Ok(n) => {
                        sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                        tokio::time::timeout(io_timeout, client.write_all(&u_buf[..n]))
                            .await
                            .map_err(|_| anyhow::anyhow!("Tunnel client write timeout"))??;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            _ = &mut sleep => {
                bail!("CONNECT tunnel idle timeout exceeded");
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::approval::ApprovalTrigger;
    use crate::secrets::{CredentialScope, ScopeAuthorizer};

    #[test]
    fn test_egress_policy_allow_and_deny() {
        let policy = EgressPolicy::new(vec![
            "api.openai.com:443".to_string(),
            "pypi.org:443".to_string(),
            "files.pythonhosted.org:443".to_string(),
        ]);

        assert!(policy.is_allowed("api.openai.com", 443));
        assert!(policy.is_allowed("pypi.org", 443));
        assert!(policy.is_allowed("files.pythonhosted.org", 443));

        assert!(!policy.is_allowed("api.openai.com", 80));
        assert!(!policy.is_allowed("malicious.site", 443));
        assert!(!policy.is_allowed("evil.com", 80));
    }

    #[test]
    fn test_egress_policy_wildcard_matching() {
        let policy = EgressPolicy::new(vec!["*.github.com:443".to_string()]);

        assert!(policy.is_allowed("api.github.com", 443));
        assert!(policy.is_allowed("raw.github.com", 443));
        assert!(policy.is_allowed("codeload.github.com", 443));

        assert!(!policy.is_allowed("notgithub.com", 443));
        assert!(!policy.is_allowed("github.com", 443));
    }

    #[test]
    fn test_egress_policy_blocks_metadata() {
        let open_policy = EgressPolicy::default();
        assert!(!open_policy.is_allowed("169.254.169.254", 80));
        assert!(!open_policy.is_allowed("169.254.1.1", 80));
        assert!(!open_policy.is_allowed("metadata.google.internal", 80));
        assert!(!open_policy.is_allowed("fd00:ec2::254", 80));
        assert!(!open_policy.is_allowed("[fd00:ec2::254]", 80));
        assert!(!open_policy.is_allowed("100.100.100.200", 80));
        assert!(!open_policy.is_allowed("2852039166", 80));

        let explicit_policy = EgressPolicy::new(vec!["169.254.169.254:80".to_string()]);
        assert!(explicit_policy.is_allowed("169.254.169.254", 80));
    }

    #[test]
    fn test_egress_policy_explicit_default_deny() {
        let deny_all_policy = EgressPolicy::default_deny();
        assert!(deny_all_policy.default_deny);
        assert!(!deny_all_policy.is_allowed("api.openai.com", 443));
        assert!(!deny_all_policy.is_allowed("example.com", 80));
        assert!(!deny_all_policy.is_allowed("1.1.1.1", 53));
        assert!(!deny_all_policy.is_allowed("169.254.169.254", 80));

        let mut scoped_policy = EgressPolicy::default_deny().with_default_deny(true);
        scoped_policy
            .allow_hosts
            .push("api.github.com:443".to_string());
        assert!(scoped_policy.is_allowed("api.github.com", 443));
        assert!(!scoped_policy.is_allowed("api.openai.com", 443));
    }

    #[test]
    fn test_egress_policy_cidr_matching() {
        let policy = EgressPolicy::new(vec![
            "10.0.0.0/8:8080".to_string(),
            "192.168.1.0/24".to_string(),
        ]);

        assert!(policy.is_allowed("10.1.2.3", 8080));
        assert!(!policy.is_allowed("10.1.2.3", 80));
        assert!(policy.is_allowed("192.168.1.50", 443));
        assert!(policy.is_allowed("192.168.1.1", 80));
        assert!(!policy.is_allowed("192.168.2.1", 80));
    }

    #[test]
    fn test_secret_substitution_header_and_body() {
        let secrets = vec![
            (
                "OPENAI_API_KEY".to_string(),
                "sk-proj-supersecret123".to_string(),
            ),
            ("GH_TOKEN".to_string(), "ghp_realtoken456".to_string()),
        ];
        let engine = SecretSubstitution::new(&secrets);

        let input = b"GET /v1/chat HTTP/1.1\r\nAuthorization: Bearer krun-secret:OPENAI_API_KEY\r\nX-Hub: krun-secret:GH_TOKEN\r\n\r\n";
        let substituted = engine.substitute(input);
        let out = String::from_utf8(substituted).unwrap();

        assert!(!out.contains("krun-secret:OPENAI_API_KEY"));
        assert!(!out.contains("krun-secret:GH_TOKEN"));
        assert!(out.contains("Authorization: Bearer sk-proj-supersecret123"));
        assert!(out.contains("X-Hub: ghp_realtoken456"));
    }

    #[test]
    fn test_secret_substitution_url_encoded() {
        let secrets = vec![("API_KEY".to_string(), "my-real-secret-999".to_string())];
        let engine = SecretSubstitution::new(&secrets);

        let url_query = b"GET /v1/models?token=krun-secret%3AAPI_KEY&other=krun-secret%3aAPI_KEY HTTP/1.1\r\n\r\n";
        let out = engine.substitute(url_query);
        let out_str = String::from_utf8(out).unwrap();
        assert!(out_str.contains("token=my-real-secret-999"));
        assert!(out_str.contains("other=my-real-secret-999"));
        assert!(!out_str.contains("krun-secret"));
    }

    #[test]
    fn test_secret_substitution_with_credential_scope() {
        let secrets = vec![(
            "STRIPE_KEY".to_string(),
            "mock_stripe_key_1234567890".to_string(),
        )];
        let scope = CredentialScope::new("STRIPE_KEY")
            .with_host("api.stripe.com")
            .with_method("GET")
            .with_path("/v1/customers");

        let engine = SecretSubstitution::new(&secrets).with_scope(scope);

        let input =
            b"GET /v1/customers HTTP/1.1\r\nAuthorization: Bearer krun-secret:STRIPE_KEY\r\n\r\n";

        let res_auth =
            engine.substitute_authorized(input, "GET", "api.stripe.com", "/v1/customers");
        assert!(res_auth.is_ok());
        assert!(String::from_utf8(res_auth.unwrap())
            .unwrap()
            .contains("mock_stripe_key_1234567890"));

        assert!(engine
            .substitute_authorized(input, "POST", "api.stripe.com", "/v1/customers")
            .unwrap_err()
            .to_string()
            .contains("Credential scope violation"));

        assert!(engine
            .substitute_authorized(input, "GET", "evil.attacker.com", "/v1/customers")
            .unwrap_err()
            .to_string()
            .contains("cannot be transmitted to host"));

        assert!(engine
            .substitute_authorized(input, "GET", "api.stripe.com", "/v1/refunds")
            .unwrap_err()
            .to_string()
            .contains("cannot be used with path"));
    }

    #[test]
    fn test_llm_token_budget_enforcement() {
        let budget = LlmTokenBudget::new(Some(100));
        assert!(!budget.is_exceeded());

        let chunk1 = br#"{"id":"chat1","usage":{"prompt_tokens":30,"completion_tokens":20,"total_tokens":50}}"#;
        budget.inspect_chunk(chunk1);
        assert_eq!(budget.total_consumed(), 50);
        assert!(!budget.is_exceeded());

        let chunk2 = b"data: {\"usage\":{\"total_tokens\":60}}\n\n";
        budget.inspect_chunk(chunk2);
        assert_eq!(budget.total_consumed(), 110);
        assert!(budget.is_exceeded());
    }

    #[test]
    fn test_multi_provider_llm_token_budget() {
        let anthropic_budget = LlmTokenBudget::new(None);
        anthropic_budget
            .inspect_chunk(br#"{"type":"message","usage":{"input_tokens":40,"output_tokens":60}}"#);
        assert_eq!(anthropic_budget.total_consumed(), 100);

        let gemini_budget = LlmTokenBudget::new(None);
        gemini_budget.inspect_chunk(br#"{"candidates":[{"content":"hi"}],"usageMetadata":{"promptTokenCount":15,"candidatesTokenCount":35,"totalTokenCount":50}}"#);
        assert_eq!(gemini_budget.total_consumed(), 50);

        let ollama_budget = LlmTokenBudget::new(None);
        ollama_budget
            .inspect_chunk(br#"{"model":"llama3","prompt_eval_count":12,"eval_count":28}"#);
        assert_eq!(ollama_budget.total_consumed(), 40);
    }

    #[test]
    fn test_parse_host_port_ipv4_and_ipv6() {
        let (h, p) = parse_host_port("api.openai.com:443", 80).unwrap();
        assert_eq!(h, "api.openai.com");
        assert_eq!(p, 443);

        let (h, p) = parse_host_port("api.openai.com", 443).unwrap();
        assert_eq!(h, "api.openai.com");
        assert_eq!(p, 443);

        let (h, p) = parse_host_port("[2001:db8::1]:8080", 80).unwrap();
        assert_eq!(h, "2001:db8::1");
        assert_eq!(p, 8080);

        let (h, p) = parse_host_port("[fe80::1]", 443).unwrap();
        assert_eq!(h, "fe80::1");
        assert_eq!(p, 443);

        let (h, p) = parse_host_port("2001:db8::1", 443).unwrap();
        assert_eq!(h, "2001:db8::1");
        assert_eq!(p, 443);
    }

    #[test]
    fn test_parse_http_target() {
        let (h, p, path) = parse_http_target("http://api.openai.com:8080/v1/models", None).unwrap();
        assert_eq!(h, "api.openai.com");
        assert_eq!(p, 8080);
        assert_eq!(path, "/v1/models");

        let (h, p, path) = parse_http_target("/v1/chat", Some("api.anthropic.com:443")).unwrap();
        assert_eq!(h, "api.anthropic.com");
        assert_eq!(p, 443);
        assert_eq!(path, "/v1/chat");
    }

    #[tokio::test]
    async fn test_egress_proxy_connect_denied() {
        let policy = EgressPolicy::new(vec!["api.openai.com:443".to_string()]);
        let proxy = EgressProxyServer::start(
            policy,
            SecretSubstitution::default(),
            LlmTokenBudget::default(),
        )
        .await
        .unwrap();

        let mut client = TcpStream::connect(format!("127.0.0.1:{}", proxy.port()))
            .await
            .unwrap();
        client
            .write_all(b"CONNECT forbidden.com:443 HTTP/1.1\r\nHost: forbidden.com:443\r\n\r\n")
            .await
            .unwrap();

        let mut resp = [0u8; 128];
        let n = client.read(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp[..n]);

        assert!(resp_str.contains("403 Forbidden"));
        assert_eq!(proxy.blocked_count(), 1);
    }

    #[test]
    fn test_adjust_content_length() {
        let headers = "POST /v1/chat HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: 10";
        let adjusted = adjust_content_length(headers, 42);
        assert!(adjusted.contains("Content-Length: 42"));
        assert!(!adjusted.contains("Content-Length: 10"));
        assert!(adjusted.ends_with("\r\n\r\n"));
    }

    #[tokio::test]
    async fn test_dynamic_buffering_and_secret_content_length() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut temp = [0u8; 1024];
            let (h_end, b_start) = loop {
                let n = stream.read(&mut temp).await.unwrap();
                buf.extend_from_slice(&temp[..n]);
                if let Some(pos) = find_header_end(&buf) {
                    break pos;
                }
            };
            let headers = String::from_utf8_lossy(&buf[..h_end]);
            let cl = parse_content_length(&headers).unwrap();
            while buf.len() < b_start + cl {
                let n = stream.read(&mut temp).await.unwrap();
                buf.extend_from_slice(&temp[..n]);
            }
            let body = &buf[b_start..];
            assert_eq!(body.len(), cl);
            assert!(String::from_utf8_lossy(body).contains("sk-proj-actual-long-key-999"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .await
                .unwrap();
        });

        let policy = EgressPolicy::new(vec![format!("127.0.0.1:{}", upstream_addr.port())]);
        let secrets = SecretSubstitution::new(&[(
            "API_KEY".to_string(),
            "sk-proj-actual-long-key-999".to_string(),
        )]);

        let proxy = EgressProxyServer::start(policy, secrets, LlmTokenBudget::default())
            .await
            .unwrap();

        let mut client = TcpStream::connect(format!("127.0.0.1:{}", proxy.port()))
            .await
            .unwrap();
        let initial_body = format!("prefix_{}_krun-secret:API_KEY", "A".repeat(5000));
        let req = format!(
            "POST http://127.0.0.1:{}/test HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {}\r\n\r\n{}",
            upstream_addr.port(),
            upstream_addr.port(),
            initial_body.len(),
            initial_body
        );

        client.write_all(req.as_bytes()).await.unwrap();

        let mut resp = [0u8; 256];
        let n = client.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).contains("200 OK"));
    }

    #[test]
    fn ambiguous_http_framing_is_rejected() {
        for header in [
            "Content-Length: 1\r\nContent-Length: 2",
            "Content-Length: -1",
            "Transfer-Encoding: chunked",
            "Host: a\r\nHost: b",
            "Content-Length : 1",
            "Upgrade: websocket",
        ] {
            assert!(validate_request_framing(&format!("GET / HTTP/1.1\r\n{header}")).is_err());
        }
        assert_eq!(
            validate_request_framing("POST / HTTP/1.1\r\nContent-Length: 12").unwrap(),
            Some(12)
        );
    }

    #[test]
    fn token_accounting_cannot_wrap_around() {
        let budget = LlmTokenBudget::new(Some(100));
        budget.record_tokens(u64::MAX);
        budget.record_tokens(1);
        assert!(budget.is_exceeded());
        assert_eq!(budget.total_consumed(), u64::MAX);
    }

    #[tokio::test]
    async fn opaque_tunnels_cannot_bypass_content_policies() {
        for (secrets, budget) in [
            (
                SecretSubstitution::default(),
                LlmTokenBudget::new(Some(100)),
            ),
            (
                SecretSubstitution::new(&[("KEY".into(), "secret".into())]),
                LlmTokenBudget::default(),
            ),
        ] {
            let proxy = EgressProxyServer::start(
                EgressPolicy::new(vec!["example.com:443".into()]),
                secrets,
                budget,
            )
            .await
            .unwrap();
            let mut client = TcpStream::connect(("127.0.0.1", proxy.port()))
                .await
                .unwrap();
            client
                .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
                .await
                .unwrap();
            let mut response = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut response))
                .await
                .unwrap()
                .unwrap();
            assert!(String::from_utf8_lossy(&response).contains("403 Forbidden"));
            assert_eq!(proxy.blocked_count(), 1);
        }
    }

    #[tokio::test]
    async fn pipelined_requests_are_not_forwarded_under_first_request_scope() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        let receiver = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut received = Vec::new();
            let mut chunk = [0; 8192];
            loop {
                match tokio::time::timeout(Duration::from_millis(100), stream.read(&mut chunk))
                    .await
                {
                    Ok(Ok(0)) | Err(_) => break,
                    Ok(Ok(n)) => received.extend_from_slice(&chunk[..n]),
                    Ok(Err(e)) => panic!("{e}"),
                }
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .await
                .unwrap();
            received
        });
        let proxy = EgressProxyServer::start(
            EgressPolicy::new(vec![upstream.to_string()]),
            SecretSubstitution::new(&[("KEY".into(), "HOST_SECRET".into())]),
            LlmTokenBudget::default(),
        )
        .await
        .unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", proxy.port()))
            .await
            .unwrap();
        let request = format!("GET http://{upstream}/safe HTTP/1.1\r\nHost: {upstream}\r\n\r\nPOST /unauthorized HTTP/1.1\r\nAuthorization: krun-secret:KEY\r\nContent-Length: 0\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&response).contains("200 OK"));
        let received = String::from_utf8(receiver.await.unwrap()).unwrap();
        assert!(!received.contains("POST"));
        assert!(!received.contains("HOST_SECRET"));
    }

    #[test]
    fn test_parse_host_port_rejects_invalid_and_zero_port() {
        assert!(parse_host_port("example.com:notaport", 443).is_err());
        assert!(parse_host_port("example.com:0", 443).is_err());
        assert!(parse_host_port("[::1]:notaport", 443).is_err());
        assert!(parse_host_port("bad host:80", 80).is_err());
    }

    #[test]
    fn test_parse_http_target_rejects_host_mismatch_and_crlf() {
        assert!(parse_http_target("http://evil.com/v1/chat", Some("api.openai.com")).is_err());
        assert!(parse_http_target("/v1/chat HTTP/1.1\r\nEvil: 1", Some("api.openai.com")).is_err());
    }

    #[test]
    fn test_egress_policy_blocks_loopback_private_and_noncanonical_ips() {
        let open_policy = EgressPolicy::default();
        for blocked in [
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "fc00::1",
            "2130706433",
            "0x7f000001",
            "0177.0.0.1",
            "::ffff:127.0.0.1",
        ] {
            assert!(
                !open_policy.is_allowed(blocked, 80),
                "expected open default policy to block restricted host {blocked}"
            );
        }

        let wildcard_policy = EgressPolicy::new(vec!["*".to_string()]);
        assert!(!wildcard_policy.is_ip_explicitly_allowed("127.0.0.1".parse().unwrap(), 80));
        assert!(!wildcard_policy.is_ip_explicitly_allowed("169.254.169.254".parse().unwrap(), 80));

        let localhost_policy = EgressPolicy::new(vec!["localhost:8080".to_string()]);
        assert!(localhost_policy.is_ip_explicitly_allowed("127.0.0.1".parse().unwrap(), 8080));
        assert!(
            !localhost_policy.is_ip_explicitly_allowed("169.254.169.254".parse().unwrap(), 8080)
        );
        assert!(!localhost_policy.is_resolved_ip_allowed(
            "evil.example.com",
            "127.0.0.1".parse().unwrap(),
            8080
        ));
    }

    #[tokio::test]
    async fn test_egress_proxy_blocks_loopback_under_open_default_policy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let proxy = EgressProxyServer::start(
            EgressPolicy::default(),
            SecretSubstitution::default(),
            LlmTokenBudget::default(),
        )
        .await
        .unwrap();

        let mut client = TcpStream::connect(("127.0.0.1", proxy.port()))
            .await
            .unwrap();
        let req = format!("GET http://{addr}/secret HTTP/1.1\r\nHost: {addr}\r\n\r\n");
        client.write_all(req.as_bytes()).await.unwrap();

        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();

        assert!(String::from_utf8_lossy(&resp).contains("403 Forbidden"));
    }

    #[tokio::test]
    async fn test_egress_proxy_wires_header_injection_and_scope_authorization() {
        use crate::net::injection::{CredentialInjectionRule, InjectionAction};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.contains("x-injected-key: top-secret-val"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .await
                .unwrap();
        });

        let mut inj = HeaderInjectionEngine::new();
        inj.add_scoped_rule(
            CredentialInjectionRule {
                host_pattern: "127.0.0.1".to_string(),
                path_prefix: None,
                action: InjectionAction::SetApiKey {
                    header_name: "x-injected-key".to_string(),
                    key: "top-secret-val".to_string(),
                },
            },
            "MY_API_KEY",
        );

        let scope = CredentialScope::new("MY_API_KEY")
            .with_host("127.0.0.1")
            .with_method("GET")
            .with_path("/allowed");
        let auth = ScopeAuthorizer::new().with_scope(scope);
        let secrets = SecretSubstitution::default().with_authorizer(auth);

        let cfg = EgressProxyConfig::new(
            EgressPolicy::new(vec![upstream.to_string()]),
            secrets,
            LlmTokenBudget::default(),
        )
        .with_injection(inj);

        let proxy = EgressProxyServer::start_with_config(cfg).await.unwrap();

        // Blocked on disallowed method POST
        let mut c1 = TcpStream::connect(("127.0.0.1", proxy.port()))
            .await
            .unwrap();
        c1.write_all(
            format!("POST http://{upstream}/allowed HTTP/1.1\r\nHost: {upstream}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let mut r1 = Vec::new();
        c1.read_to_end(&mut r1).await.unwrap();
        assert!(String::from_utf8_lossy(&r1).contains("403 Forbidden"));

        // Allowed on GET /allowed and header injected
        let mut c2 = TcpStream::connect(("127.0.0.1", proxy.port()))
            .await
            .unwrap();
        c2.write_all(
            format!("GET http://{upstream}/allowed HTTP/1.1\r\nHost: {upstream}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut r2 = Vec::new();
        c2.read_to_end(&mut r2).await.unwrap();
        assert!(String::from_utf8_lossy(&r2).contains("200 OK"));
    }

    #[tokio::test]
    async fn test_egress_proxy_hitl_and_connect_exempt() {
        let dir = tempfile::tempdir().unwrap();
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = upstream_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = upstream_listener.accept().await.unwrap();
            let mut b = [0u8; 1024];
            let _ = s.read(&mut b).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .await;
        });

        let store = Arc::new(ApprovalStore::new().with_storage_dir(dir.path()));
        let approval_policy = ApprovalPolicy::new()
            .with_trigger(ApprovalTrigger::AllMutating)
            .with_timeout(5);

        let cfg = EgressProxyConfig::new(
            EgressPolicy::new(vec![upstream.to_string()]),
            SecretSubstitution::default(),
            LlmTokenBudget::default(),
        )
        .with_approval(approval_policy, Some(store.clone()));

        let proxy = EgressProxyServer::start_with_config(cfg).await.unwrap();

        let dir_path = dir.path().to_path_buf();
        tokio::spawn(async move {
            for _ in 0..200 {
                if let Ok(pending) = ApprovalStore::cli_list_pending(&dir_path) {
                    if let Some(item) = pending.first() {
                        assert_eq!(item.method, "CONNECT");
                        ApprovalStore::cli_decide(&dir_path, &item.id, false).unwrap();
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        });

        let mut client = TcpStream::connect(("127.0.0.1", proxy.port()))
            .await
            .unwrap();
        client
            .write_all(
                format!("CONNECT {upstream} HTTP/1.1\r\nHost: {upstream}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(6), client.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&resp).contains("403 Forbidden"));
    }

    #[tokio::test]
    async fn test_egress_proxy_slowloris_header_timeout() {
        let cfg = EgressProxyConfig::default().with_timeouts(
            Duration::from_millis(120),
            Duration::from_secs(1),
            Duration::from_secs(1),
        );
        let proxy = EgressProxyServer::start_with_config(cfg).await.unwrap();

        let mut client = TcpStream::connect(("127.0.0.1", proxy.port()))
            .await
            .unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n")
            .await
            .unwrap();

        let mut resp = [0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).contains("408 Request Timeout"));
    }

    #[tokio::test]
    async fn test_egress_proxy_blocks_connect_for_header_injection_or_l7_triggers() {
        use crate::net::{CredentialInjectionRule, InjectionAction};
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ApprovalStore::new().with_storage_dir(dir.path()));

        // Case 1: Non-secret HeaderInjectionEngine rule must reject CONNECT
        let mut inj = HeaderInjectionEngine::new();
        inj.add_rule(CredentialInjectionRule {
            host_pattern: "127.0.0.1".to_string(),
            path_prefix: None,
            action: InjectionAction::SetHeader {
                name: "X-Trace-Id".to_string(),
                value: "trace-123".to_string(),
            },
        });
        let cfg1 = EgressProxyConfig::new(
            EgressPolicy::new(vec!["127.0.0.1:443".to_string()]),
            SecretSubstitution::default(),
            LlmTokenBudget::default(),
        )
        .with_injection(inj);
        let p1 = EgressProxyServer::start_with_config(cfg1).await.unwrap();
        let mut c1 = TcpStream::connect(("127.0.0.1", p1.port())).await.unwrap();
        c1.write_all(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
            .await
            .unwrap();
        let mut r1 = Vec::new();
        c1.read_to_end(&mut r1).await.unwrap();
        assert!(
            String::from_utf8_lossy(&r1).contains("403 Forbidden"),
            "CONNECT must be denied when header injection rules exist: {}",
            String::from_utf8_lossy(&r1)
        );

        // Case 2: Path-scoped HITL ExplicitRule must reject blind TLS CONNECT tunnel
        let policy2 = ApprovalPolicy::new().with_trigger(ApprovalTrigger::ExplicitRule {
            host_pattern: "127.0.0.1".to_string(),
            path_prefix: Some("/v1/refunds".to_string()),
            method: Some("POST".to_string()),
        });
        let cfg2 = EgressProxyConfig::new(
            EgressPolicy::new(vec!["127.0.0.1:443".to_string()]),
            SecretSubstitution::default(),
            LlmTokenBudget::default(),
        )
        .with_approval(policy2, Some(store));
        let p2 = EgressProxyServer::start_with_config(cfg2).await.unwrap();
        let mut c2 = TcpStream::connect(("127.0.0.1", p2.port())).await.unwrap();
        c2.write_all(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
            .await
            .unwrap();
        let mut r2 = Vec::new();
        c2.read_to_end(&mut r2).await.unwrap();
        assert!(
            String::from_utf8_lossy(&r2).contains("403 Forbidden"),
            "CONNECT must be denied when L7 path HITL triggers apply: {}",
            String::from_utf8_lossy(&r2)
        );
    }

    #[tokio::test]
    async fn test_egress_proxy_substitutes_secret_in_query_string() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = upstream_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = upstream_listener.accept().await.unwrap();
            let mut b = [0u8; 2048];
            let n = s.read(&mut b).await.unwrap();
            let req = String::from_utf8_lossy(&b[..n]).to_string();
            let status = if req.contains("GET /search?api_key=real-q-secret") {
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
            } else {
                "HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\nConnection: close\r\n\r\nBAD"
            };
            let _ = s.write_all(status.as_bytes()).await;
        });

        let cfg = EgressProxyConfig::new(
            EgressPolicy::new(vec![upstream.to_string()]),
            SecretSubstitution::new(&[("Q_KEY".to_string(), "real-q-secret".to_string())]),
            LlmTokenBudget::default(),
        );
        let proxy = EgressProxyServer::start_with_config(cfg).await.unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", proxy.port()))
            .await
            .unwrap();
        client
            .write_all(
                format!(
                    "GET http://{upstream}/search?api_key=krun-secret:Q_KEY HTTP/1.1\r\nHost: {upstream}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert!(
            String::from_utf8_lossy(&resp).contains("200 OK"),
            "expected secret in URL query to be substituted, got: {}",
            String::from_utf8_lossy(&resp)
        );
    }
}
