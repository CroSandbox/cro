// Copyright 2026, libkrun-sdk authors.
// SPDX-License-Identifier: Apache-2.0

//! Cloudflare Pingora integration for high-performance L4/L7 Ingress, Reverse Proxying,
//! and Zero-Trust Egress filtering in `libkrun-sdk`.

use crate::net::egress::{
    append_query_params, parse_host_port, EgressFilterEngine, EgressPolicy, LlmTokenBudget,
    SecretSubstitution,
};
use crate::net::filter::AuthorizedInjections;
use crate::net::gateway::{ApprovalPolicy, ApprovalStore, HeaderInjectionEngine};
use crate::net::ssrf::normalize_host;
use crate::secrets::ScopeAuthorizer;
use anyhow::Result;
use async_trait::async_trait;
use bytes::Bytes;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::proxy::{http_proxy_service, HttpProxy, ProxyHttp, Session};
use pingora::server::configuration::ServerConf;
use pingora::server::Server;
use pingora::services::listening::Service;
use pingora::upstreams::peer::HttpPeer;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

pub const MAX_PINGORA_INSPECT_BYTES: usize = 1024 * 1024;

/// Session context tracked for each in-flight request through Pingora.
#[derive(Default, Debug, Clone)]
pub struct PingoraRequestContext {
    pub method: String,
    pub path: String,
    pub effective_path: String,
    pub target_host: String,
    pub target_port: u16,
    pub client_addr: String,
    pub verified_peer: Option<SocketAddr>,
    pub has_body: bool,
    pub hitl_checked: bool,
    pub body_inspected: bool,
    pub body_buffer: Vec<u8>,
    pub substituted_body: Option<Vec<u8>>,
    pub is_tls: bool,
    pub blocked: bool,
    pub budget_exceeded: bool,
    pub budget_error_sent: bool,
}

/// Zero-Trust Egress Proxy implemented as a Cloudflare Pingora HTTP/HTTPS proxy.
pub struct PingoraEgressProxy {
    pub policy: Arc<EgressPolicy>,
    pub secret_substitution: Arc<SecretSubstitution>,
    pub token_budget: Arc<LlmTokenBudget>,
    pub injection_engine: Arc<HeaderInjectionEngine>,
    pub approval_policy: Arc<ApprovalPolicy>,
    pub approval_store: Option<Arc<ApprovalStore>>,
    pub vm_id: String,
}

impl PingoraEgressProxy {
    pub fn new(
        policy: EgressPolicy,
        secrets: &[(String, String)],
        max_tokens: Option<u64>,
    ) -> Self {
        let mut injection = HeaderInjectionEngine::new();
        injection.auto_configure_from_secrets(secrets);

        Self {
            policy: Arc::new(policy),
            secret_substitution: Arc::new(SecretSubstitution::new(secrets)),
            token_budget: Arc::new(LlmTokenBudget::new(max_tokens)),
            injection_engine: Arc::new(injection),
            approval_policy: Arc::new(ApprovalPolicy::default()),
            approval_store: None,
            vm_id: "cro-microvm".to_string(),
        }
    }

    pub fn with_approvals(
        mut self,
        policy: ApprovalPolicy,
        store: Arc<ApprovalStore>,
        vm_id: impl Into<String>,
    ) -> Self {
        self.approval_policy = Arc::new(policy);
        self.approval_store = Some(store);
        self.vm_id = vm_id.into();
        self
    }

    pub fn with_injection_engine(mut self, engine: HeaderInjectionEngine) -> Self {
        self.injection_engine = Arc::new(engine);
        self
    }

    pub fn with_scope_authorizer(mut self, authorizer: ScopeAuthorizer) -> Self {
        let updated = (*self.secret_substitution)
            .clone()
            .with_authorizer(authorizer);
        self.secret_substitution = Arc::new(updated);
        self
    }

    pub fn with_secret_substitution(mut self, substitution: SecretSubstitution) -> Self {
        self.secret_substitution = Arc::new(substitution);
        self
    }

    pub fn tokens_consumed(&self) -> u64 {
        self.token_budget.total_consumed()
    }

    fn filter_engine(&self) -> EgressFilterEngine {
        EgressFilterEngine::new(
            Arc::clone(&self.policy),
            Arc::clone(&self.secret_substitution),
            Arc::clone(&self.token_budget),
            Arc::clone(&self.injection_engine),
            Arc::clone(&self.approval_policy),
            self.approval_store.clone(),
            self.vm_id.clone(),
        )
    }
}

fn validate_pingora_framing(req_header: &RequestHeader) -> std::result::Result<(), &'static str> {
    if req_header.headers.get_all("host").iter().count() > 1 {
        return Err("Duplicate HTTP Host headers rejected");
    }

    let has_te = req_header.headers.contains_key("transfer-encoding");
    let mut seen_cl: Option<&str> = None;
    for val in req_header.headers.get_all("content-length") {
        let s = val
            .to_str()
            .map_err(|_| "Non-ASCII Content-Length header")?
            .trim();
        if s.parse::<usize>().is_err() {
            return Err("Invalid numeric Content-Length header");
        }
        if let Some(prev) = seen_cl {
            if prev != s {
                return Err("Conflicting Content-Length headers rejected");
            }
        } else {
            seen_cl = Some(s);
        }
    }

    if has_te && seen_cl.is_some() {
        return Err("Ambiguous Transfer-Encoding and Content-Length headers rejected");
    }

    Ok(())
}

async fn write_pingora_json_error(
    session: &mut Session,
    status: u16,
    code: &str,
    message: &str,
) -> pingora::Result<()> {
    let mut resp = ResponseHeader::build(status, None)?;
    resp.append_header("Content-Type", "application/json")?;
    resp.append_header("X-Proxy-Engine", "Cloudflare-Pingora-libkrun")?;
    let body = serde_json::json!({
        "error": code,
        "message": message,
    })
    .to_string();
    session.write_response_header(Box::new(resp), false).await?;
    session
        .write_response_body(Some(Bytes::from(body)), true)
        .await?;
    Ok(())
}

fn collect_header_buffers(req_header: &RequestHeader) -> Vec<Vec<u8>> {
    let mut bufs = vec![req_header.uri.to_string().into_bytes()];
    for (name, val) in req_header.headers.iter() {
        let mut line = name.as_str().as_bytes().to_vec();
        line.extend_from_slice(b": ");
        line.extend_from_slice(val.as_bytes());
        bufs.push(line);
    }
    bufs
}

async fn forward_inspected_large_body_request(
    proxy: &PingoraEgressProxy,
    session: &mut Session,
    ctx: &mut PingoraRequestContext,
    injections: &AuthorizedInjections,
) -> pingora::Result<()> {
    let Some(verified_addr) = ctx.verified_peer else {
        return Err(pingora::Error::explain(
            pingora::ErrorType::InternalError,
            "Missing verified upstream peer address",
        ));
    };

    let scheme = if ctx.is_tls { "https" } else { "http" };
    let subst_path_bytes = proxy
        .secret_substitution
        .substitute(ctx.effective_path.as_bytes());
    let subst_path = String::from_utf8_lossy(&subst_path_bytes);
    let url = format!(
        "{scheme}://{}:{}{}",
        ctx.target_host, ctx.target_port, subst_path
    );

    let mut client_builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(60));
    if ctx.target_host.parse::<std::net::IpAddr>().is_err() {
        client_builder = client_builder.resolve_to_addrs(&ctx.target_host, &[verified_addr]);
    }
    let client = client_builder
        .build()
        .map_err(|e| pingora::Error::explain(pingora::ErrorType::InternalError, e.to_string()))?;

    let method = reqwest::Method::from_bytes(ctx.method.as_bytes())
        .map_err(|e| pingora::Error::explain(pingora::ErrorType::HTTPStatus(400), e.to_string()))?;
    let mut req = client.request(method, &url);

    for (name, value) in session.req_header().headers.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "content-length" | "transfer-encoding" | "connection" | "proxy-connection"
        ) {
            continue;
        }
        if let Ok(val_str) = value.to_str() {
            let sub_val = proxy.secret_substitution.substitute(val_str.as_bytes());
            if let Ok(sub_str) = std::str::from_utf8(&sub_val) {
                req = req.header(name.as_str(), sub_str);
            }
        }
    }
    for (name, val) in &injections.headers {
        let sub_val = proxy.secret_substitution.substitute(val.as_bytes());
        if let Ok(sub_str) = std::str::from_utf8(&sub_val) {
            req = req.header(name.as_str(), sub_str);
        }
    }

    let body_bytes = ctx.substituted_body.take().unwrap_or_default();
    let resp =
        req.body(body_bytes).send().await.map_err(|e| {
            pingora::Error::explain(pingora::ErrorType::ConnectError, e.to_string())
        })?;

    let status = resp.status().as_u16();
    let mut ping_resp = ResponseHeader::build(status, None)?;
    for (name, val) in resp.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(lower.as_str(), "transfer-encoding" | "connection") {
            continue;
        }
        if let Ok(v) = val.to_str() {
            let _ = ping_resp.append_header(name.as_str().to_string(), v);
        }
    }

    let resp_bytes = resp
        .bytes()
        .await
        .map_err(|e| pingora::Error::explain(pingora::ErrorType::ReadError, e.to_string()))?;
    if proxy.token_budget.has_limit() && !resp_bytes.is_empty() {
        let before = proxy.token_budget.total_consumed();
        proxy.token_budget.inspect_chunk(&resp_bytes);
        if proxy.token_budget.total_consumed() == before {
            proxy
                .token_budget
                .record_tokens((resp_bytes.len() as u64).div_ceil(4));
        }
        if proxy.token_budget.is_exceeded() {
            ping_resp.remove_header("content-length");
            session
                .write_response_header(Box::new(ping_resp), false)
                .await?;
            session
                .write_response_body(
                    Some(Bytes::from_static(
                        b"\n[ERROR: KRUN_LLM_TOKEN_BUDGET_EXCEEDED]\n",
                    )),
                    true,
                )
                .await?;
            return Ok(());
        }
    }

    session
        .write_response_header(Box::new(ping_resp), false)
        .await?;
    session.write_response_body(Some(resp_bytes), true).await?;
    Ok(())
}

#[async_trait]
impl ProxyHttp for PingoraEgressProxy {
    type CTX = PingoraRequestContext;

    fn new_ctx(&self) -> Self::CTX {
        PingoraRequestContext::default()
    }

    /// Fast-path early request inspection, SSRF validation, scope check, and header-only HITL.
    async fn request_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<bool> {
        let req_header = session.req_header();
        let method = req_header.method.as_str().to_string();

        if req_header.method == http::Method::CONNECT {
            ctx.blocked = true;
            write_pingora_json_error(
                session,
                405,
                "ConnectNotSupported",
                "CONNECT tunneling is disabled on Pingora L7 egress proxy",
            )
            .await?;
            return Ok(true);
        }

        if let Err(reason) = validate_pingora_framing(req_header) {
            ctx.blocked = true;
            write_pingora_json_error(session, 400, "InvalidRequestFraming", reason).await?;
            return Ok(true);
        }

        let filter = self.filter_engine();
        if let Err(rej) = filter.check_budget() {
            ctx.blocked = true;
            write_pingora_json_error(
                session,
                rej.status_code(),
                "TokenBudgetExceeded",
                rej.message(),
            )
            .await?;
            return Ok(true);
        }

        let is_https = req_header.uri.scheme_str() == Some("https");
        let default_port = if is_https { 443 } else { 80 };
        let uri_host_opt = req_header.uri.host().map(str::to_string);
        let uri_port_opt = req_header.uri.port_u16();
        let host_hdr_opt = req_header
            .headers
            .get("host")
            .and_then(|h| h.to_str().ok())
            .map(str::to_string);

        let (target_host, target_port) = if let Some(ref u_host) = uri_host_opt {
            let u_port = uri_port_opt.unwrap_or(default_port);
            if let Some(ref h_hdr) = host_hdr_opt {
                match parse_host_port(h_hdr, u_port) {
                    Ok((h_host, h_port))
                        if normalize_host(&h_host) == normalize_host(u_host)
                            && h_port == u_port => {}
                    _ => {
                        ctx.blocked = true;
                        write_pingora_json_error(
                            session,
                            400,
                            "HostMismatch",
                            "HTTP Host header does not match request URI authority",
                        )
                        .await?;
                        return Ok(true);
                    }
                }
            }
            (normalize_host(u_host), u_port)
        } else if let Some(ref h_hdr) = host_hdr_opt {
            match parse_host_port(h_hdr, default_port) {
                Ok((h, p)) => (normalize_host(&h), p),
                Err(e) => {
                    ctx.blocked = true;
                    write_pingora_json_error(session, 400, "InvalidHost", &e.to_string()).await?;
                    return Ok(true);
                }
            }
        } else {
            ctx.blocked = true;
            write_pingora_json_error(
                session,
                400,
                "MissingHost",
                "Missing Host header and URI authority",
            )
            .await?;
            return Ok(true);
        };

        let path = req_header
            .uri
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());
        let client_addr = session
            .client_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|| "guest-microvm".to_string());

        let has_transfer_encoding = req_header.headers.contains_key("transfer-encoding");
        let content_len = req_header
            .headers
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok());
        let has_body = has_transfer_encoding || content_len.is_some_and(|n| n > 0);

        let needs_hitl_raw = self
            .approval_policy
            .requires_approval(&method, &target_host, &path);
        let needs_body_inspection = self.secret_substitution.has_secrets()
            || self.injection_engine.has_secret_rules()
            || needs_hitl_raw;

        if needs_body_inspection && content_len.is_some_and(|n| n > MAX_PINGORA_INSPECT_BYTES) {
            ctx.blocked = true;
            write_pingora_json_error(
                session,
                413,
                "PayloadTooLarge",
                "Request body exceeds 1 MiB inspection limit",
            )
            .await?;
            return Ok(true);
        }

        let addrs = match filter
            .authorize_destination(&target_host, target_port)
            .await
        {
            Ok(a) => a,
            Err(rej) => {
                ctx.blocked = true;
                write_pingora_json_error(
                    session,
                    rej.status_code(),
                    "EgressBlocked",
                    rej.message(),
                )
                .await?;
                return Ok(true);
            }
        };

        let header_bufs = collect_header_buffers(req_header);
        let header_refs: Vec<&[u8]> = header_bufs.iter().map(Vec::as_slice).collect();
        let injections = match filter.authorize_secrets_and_injections(
            &method,
            &target_host,
            &path,
            &header_refs,
        ) {
            Ok(res) => res,
            Err(rej) => {
                ctx.blocked = true;
                write_pingora_json_error(
                    session,
                    rej.status_code(),
                    "CredentialScopeDenied",
                    rej.message(),
                )
                .await?;
                return Ok(true);
            }
        };

        let effective_path = append_query_params(&path, &injections.query_params);
        let needs_hitl = needs_hitl_raw
            || self
                .approval_policy
                .requires_approval(&method, &target_host, &effective_path);

        ctx.method = method.clone();
        ctx.path = path.clone();
        ctx.effective_path = effective_path.clone();
        ctx.target_host = target_host.clone();
        ctx.target_port = target_port;
        ctx.client_addr = client_addr.clone();
        ctx.verified_peer = addrs.into_iter().next();
        ctx.has_body = has_body;
        ctx.is_tls = target_port == 443 || is_https;

        // Always verify body secret scopes AND HITL BEFORE upstream_request_filter injects credentials.
        if has_body
            && (needs_hitl
                || self.secret_substitution.has_secrets()
                || self.injection_engine.has_secret_rules())
        {
            session.as_mut().enable_retry_buffering();
            let mut body_buf = Vec::new();
            while let Some(chunk) = session.read_request_body().await? {
                if body_buf.len() + chunk.len() > MAX_PINGORA_INSPECT_BYTES {
                    ctx.blocked = true;
                    write_pingora_json_error(
                        session,
                        413,
                        "PayloadTooLarge",
                        "Request body exceeds 1 MiB inspection limit",
                    )
                    .await?;
                    return Ok(true);
                }
                body_buf.extend_from_slice(&chunk);
            }
            ctx.body_buffer = body_buf;

            if let Err(rej) = filter.authorize_secrets_and_injections(
                &method,
                &target_host,
                &path,
                &[&ctx.body_buffer],
            ) {
                ctx.blocked = true;
                write_pingora_json_error(
                    session,
                    rej.status_code(),
                    "CredentialScopeDenied",
                    rej.message(),
                )
                .await?;
                return Ok(true);
            }

            if needs_hitl {
                if let Err(rej) = filter
                    .enforce_hitl_if_required(
                        &client_addr,
                        &method,
                        &target_host,
                        target_port,
                        &effective_path,
                        &ctx.body_buffer,
                    )
                    .await
                {
                    ctx.blocked = true;
                    write_pingora_json_error(
                        session,
                        rej.status_code(),
                        "HumanApprovalDenied",
                        rej.message(),
                    )
                    .await?;
                    return Ok(true);
                }
                ctx.hitl_checked = true;
            }

            let substituted = self.secret_substitution.substitute(&ctx.body_buffer);
            ctx.substituted_body = Some(substituted);
            ctx.body_inspected = true;

            // Bodies > Pingora's 64 KiB retry buffer are forwarded cleanly with pinned DNS here
            // rather than re-streaming or exceeding Pingora's replay limit.
            if session.as_ref().retry_buffer_truncated() {
                forward_inspected_large_body_request(self, session, ctx, &injections).await?;
                return Ok(true);
            }
        } else if !has_body && needs_hitl {
            if let Err(rej) = filter
                .enforce_hitl_if_required(
                    &client_addr,
                    &method,
                    &target_host,
                    target_port,
                    &effective_path,
                    &[],
                )
                .await
            {
                ctx.blocked = true;
                write_pingora_json_error(
                    session,
                    rej.status_code(),
                    "HumanApprovalDenied",
                    rej.message(),
                )
                .await?;
                return Ok(true);
            }
            ctx.hitl_checked = true;
        }

        Ok(false)
    }

    /// Resolves the upstream peer connection using the SSRF-verified pinned address.
    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<Box<HttpPeer>> {
        let Some(verified_addr) = ctx.verified_peer else {
            return Err(pingora::Error::explain(
                pingora::ErrorType::InternalError,
                "Missing verified upstream peer address",
            ));
        };

        let mut peer = Box::new(HttpPeer::new(
            verified_addr,
            ctx.is_tls,
            ctx.target_host.clone(),
        ));

        peer.options.connection_timeout = Some(Duration::from_secs(5));
        peer.options.read_timeout = Some(Duration::from_secs(60));
        peer.options.idle_timeout = Some(Duration::from_secs(60));

        Ok(peer)
    }

    /// Rewrites outbound request headers and URI query after credential scope verification.
    async fn upstream_request_filter(
        &self,
        _session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<()> {
        let filter = self.filter_engine();
        let method = upstream_request.method.as_str().to_string();
        let path = upstream_request
            .uri
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());

        let header_bufs = collect_header_buffers(upstream_request);
        let header_refs: Vec<&[u8]> = header_bufs.iter().map(Vec::as_slice).collect();
        let injections = filter
            .authorize_secrets_and_injections(&method, &ctx.target_host, &path, &header_refs)
            .map_err(|rej| {
                pingora::Error::explain(
                    pingora::ErrorType::HTTPStatus(rej.status_code()),
                    rej.message().to_string(),
                )
            })?;

        for (name, val) in injections.headers {
            let _ = upstream_request.insert_header(name, val);
        }

        let current_uri = upstream_request.uri.to_string();
        let with_query = append_query_params(&current_uri, &injections.query_params);
        let substituted_uri = self.secret_substitution.substitute(with_query.as_bytes());
        if let Ok(new_uri_str) = std::str::from_utf8(&substituted_uri) {
            if let Ok(new_uri) = new_uri_str.parse::<http::Uri>() {
                upstream_request.set_uri(new_uri);
            }
        }

        let mut updates = Vec::new();
        for (name, value) in upstream_request.headers.iter() {
            if let Ok(val_str) = value.to_str() {
                if val_str.contains("krun-secret:")
                    || val_str.contains("krun-secret%3A")
                    || val_str.contains("krun-secret%3a")
                {
                    let substituted = self.secret_substitution.substitute(val_str.as_bytes());
                    if let Ok(new_val) = std::str::from_utf8(&substituted) {
                        updates.push((name.clone(), new_val.to_string()));
                    }
                }
            }
        }
        for (name, new_val) in updates {
            let _ = upstream_request.insert_header(name, new_val);
        }

        // Use exact Content-Length when body was already inspected/substituted in request_filter.
        if let Some(ref substituted) = ctx.substituted_body {
            upstream_request.remove_header("transfer-encoding");
            let _ = upstream_request.insert_header("content-length", substituted.len().to_string());
        } else if ctx.has_body
            && self.secret_substitution.has_secrets()
            && !upstream_request.headers.contains_key("transfer-encoding")
        {
            upstream_request.remove_header("content-length");
            let _ = upstream_request.insert_header("transfer-encoding", "chunked");
        }

        Ok(())
    }

    /// Buffers request body up to 1 MiB when secrets or HITL apply, enforcing scope + payload digest.
    async fn request_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<()> {
        if ctx.body_inspected {
            if !end_of_stream {
                *body = Some(Bytes::new());
                return Ok(());
            }
            if let Some(substituted) = ctx.substituted_body.take() {
                *body = Some(Bytes::from(substituted));
            }
            return Ok(());
        }

        let needs_hitl = !ctx.hitl_checked
            && (self
                .approval_policy
                .requires_approval(&ctx.method, &ctx.target_host, &ctx.path)
                || self.approval_policy.requires_approval(
                    &ctx.method,
                    &ctx.target_host,
                    &ctx.effective_path,
                ));
        let needs_secrets =
            self.secret_substitution.has_secrets() || self.injection_engine.has_secret_rules();

        if !needs_hitl && !needs_secrets {
            return Ok(());
        }

        if let Some(chunk) = body.take() {
            if ctx.body_buffer.len() + chunk.len() > MAX_PINGORA_INSPECT_BYTES {
                return Err(pingora::Error::explain(
                    pingora::ErrorType::HTTPStatus(413),
                    "Request body exceeds 1 MiB inspection limit",
                ));
            }
            ctx.body_buffer.extend_from_slice(&chunk);
        }

        if !end_of_stream {
            *body = Some(Bytes::new());
            return Ok(());
        }

        let filter = self.filter_engine();
        filter
            .authorize_secrets_and_injections(
                &ctx.method,
                &ctx.target_host,
                &ctx.path,
                &[&ctx.body_buffer],
            )
            .map_err(|rej| {
                pingora::Error::explain(
                    pingora::ErrorType::HTTPStatus(rej.status_code()),
                    rej.message().to_string(),
                )
            })?;

        if needs_hitl {
            filter
                .enforce_hitl_if_required(
                    &ctx.client_addr,
                    &ctx.method,
                    &ctx.target_host,
                    ctx.target_port,
                    &ctx.effective_path,
                    &ctx.body_buffer,
                )
                .await
                .map_err(|rej| {
                    pingora::Error::explain(
                        pingora::ErrorType::HTTPStatus(rej.status_code()),
                        rej.message().to_string(),
                    )
                })?;
            ctx.hitl_checked = true;
        }

        let substituted = self.secret_substitution.substitute(&ctx.body_buffer);
        *body = Some(Bytes::from(substituted));
        Ok(())
    }

    async fn upstream_response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut ResponseHeader,
        _ctx: &mut Self::CTX,
    ) -> pingora::Result<()> {
        if self.token_budget.has_limit()
            && upstream_response.status != http::StatusCode::NO_CONTENT
            && upstream_response.status != http::StatusCode::NOT_MODIFIED
            && upstream_response.headers.contains_key("content-length")
            && !upstream_response.headers.contains_key("transfer-encoding")
        {
            upstream_response.remove_header("content-length");
            let _ = upstream_response.insert_header("transfer-encoding", "chunked");
        }
        Ok(())
    }

    /// Response body streaming filter to track LLM token expenditure.
    fn response_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        _end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<Option<Duration>> {
        if ctx.budget_exceeded {
            *body = Some(Bytes::new());
            return Ok(None);
        }

        if !self.token_budget.has_limit() {
            return Ok(None);
        }

        if let Some(ref chunk) = body {
            if chunk.is_empty() {
                return Ok(None);
            }
            let before = self.token_budget.total_consumed();
            self.token_budget.inspect_chunk(chunk);
            if self.token_budget.total_consumed() == before {
                self.token_budget
                    .record_tokens((chunk.len() as u64).div_ceil(4));
            }
            if self.token_budget.is_exceeded() {
                ctx.budget_exceeded = true;
                tracing::error!(
                    "[PingoraEgress] Hard LLM token ceiling exceeded ({}). Truncating stream.",
                    self.token_budget.total_consumed()
                );
                if !ctx.budget_error_sent {
                    ctx.budget_error_sent = true;
                    *body = Some(Bytes::from_static(
                        b"\n[ERROR: KRUN_LLM_TOKEN_BUDGET_EXCEEDED]\n",
                    ));
                } else {
                    *body = Some(Bytes::new());
                }
            }
        }
        Ok(None)
    }
}

/// Upstream destination for MicroVM service routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MicroVmServiceBackend {
    pub service_name: String,
    pub target_addr: SocketAddr,
    pub path_prefix: String,
    pub strip_prefix: bool,
}

impl MicroVmServiceBackend {
    pub fn new(
        service_name: impl Into<String>,
        target_addr: SocketAddr,
        path_prefix: impl Into<String>,
    ) -> Self {
        Self {
            service_name: service_name.into(),
            target_addr,
            path_prefix: path_prefix.into(),
            strip_prefix: false,
        }
    }

    pub fn with_strip_prefix(mut self, strip: bool) -> Self {
        self.strip_prefix = strip;
        self
    }
}

/// Dynamic Ingress and Reverse Proxy Gateway for MicroVMs and Compose Services.
pub struct PingoraMicroVmGateway {
    pub routes: Arc<HashMap<String, MicroVmServiceBackend>>,
}

impl PingoraMicroVmGateway {
    pub fn new(routes: HashMap<String, MicroVmServiceBackend>) -> Self {
        Self {
            routes: Arc::new(routes),
        }
    }
}

#[async_trait]
impl ProxyHttp for PingoraMicroVmGateway {
    type CTX = Option<MicroVmServiceBackend>;

    fn new_ctx(&self) -> Self::CTX {
        None
    }

    async fn request_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<bool> {
        let path = session.req_header().uri.path();

        // Built-in Health check endpoint for ingress gateway
        if path == "/healthz" || path == "/_health" || path == "/_gateway/health" {
            let mut resp = ResponseHeader::build(200, None)?;
            resp.append_header("Content-Type", "application/json")?;
            resp.append_header("X-Gateway", "Pingora-libkrun-microvm")?;
            let body = format!(
                r#"{{"status":"ok","engine":"Cloudflare-Pingora","routes_count":{}}}"#,
                self.routes.len()
            );
            session.write_response_header(Box::new(resp), false).await?;
            session
                .write_response_body(Some(Bytes::from(body)), true)
                .await?;
            return Ok(true);
        }

        // Route matching by longest prefix
        let mut matched: Option<&MicroVmServiceBackend> = None;
        for (prefix, backend) in self.routes.iter() {
            let normalized_prefix = prefix.trim_end_matches('/');
            if (path == normalized_prefix
                || path.starts_with(&format!("{}/", normalized_prefix))
                || path.starts_with(prefix))
                && (matched.is_none() || prefix.len() > matched.unwrap().path_prefix.len())
            {
                matched = Some(backend);
            }
        }

        if let Some(backend) = matched {
            *ctx = Some(backend.clone());
            Ok(false)
        } else {
            // No matching route
            let mut resp = ResponseHeader::build(404, None)?;
            resp.append_header("Content-Type", "application/json")?;
            resp.append_header("X-Gateway", "Pingora-libkrun-microvm")?;
            let body =
                r#"{"error":"NotFound","message":"No microVM service route matched request path"}"#;
            session.write_response_header(Box::new(resp), false).await?;
            session
                .write_response_body(Some(Bytes::from(body)), true)
                .await?;
            Ok(true)
        }
    }

    async fn upstream_request_filter(
        &self,
        _session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<()> {
        if let Some(backend) = ctx.as_ref() {
            if backend.strip_prefix {
                let current_path = upstream_request.uri.path();
                let new_path =
                    if let Some(stripped) = current_path.strip_prefix(&backend.path_prefix) {
                        if stripped.is_empty() {
                            "/".to_string()
                        } else if !stripped.starts_with('/') {
                            format!("/{}", stripped)
                        } else {
                            stripped.to_string()
                        }
                    } else {
                        current_path.to_string()
                    };

                let query_str = upstream_request
                    .uri
                    .query()
                    .map(|q| format!("?{}", q))
                    .unwrap_or_default();
                let full_uri = format!("{}{}", new_path, query_str);
                if let Ok(uri) = full_uri.parse::<http::Uri>() {
                    upstream_request.set_uri(uri);
                }
            }
        }
        Ok(())
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<Box<HttpPeer>> {
        let backend = ctx.as_ref().ok_or_else(|| {
            pingora::Error::explain(pingora::ErrorType::HTTPStatus(404), "No upstream route")
        })?;

        let peer = Box::new(HttpPeer::new(
            backend.target_addr,
            false,
            backend.service_name.clone(),
        ));
        Ok(peer)
    }
}

/// Helper to create a ready-to-run Pingora Service from an explicit `PingoraEgressProxy` configuration.
pub fn create_pingora_egress_service_with_proxy(
    listen_addr: &str,
    proxy: PingoraEgressProxy,
) -> Result<Service<HttpProxy<PingoraEgressProxy>>> {
    let conf = Arc::new(ServerConf::default());
    let mut service = http_proxy_service(&conf, proxy);
    service.add_tcp(listen_addr);
    Ok(service)
}

/// Helper to create a ready-to-run Pingora Service on a given listening address.
pub fn create_pingora_egress_service(
    listen_addr: &str,
    policy: EgressPolicy,
    secrets: &[(String, String)],
    max_tokens: Option<u64>,
) -> Result<Service<HttpProxy<PingoraEgressProxy>>> {
    create_pingora_egress_service_with_proxy(
        listen_addr,
        PingoraEgressProxy::new(policy, secrets, max_tokens),
    )
}

/// Helper to create a ready-to-run Pingora Ingress Gateway Service.
pub fn create_pingora_gateway_service(
    listen_addr: &str,
    routes: HashMap<String, MicroVmServiceBackend>,
) -> Result<Service<HttpProxy<PingoraMicroVmGateway>>> {
    let app = PingoraMicroVmGateway::new(routes);
    let conf = Arc::new(ServerConf::default());
    let mut service = http_proxy_service(&conf, app);
    service.add_tcp(listen_addr);
    Ok(service)
}

/// Runs the Pingora egress proxy server synchronously (blocks current thread).
pub fn run_pingora_egress_server(
    listen_addr: &str,
    policy: EgressPolicy,
    secrets: &[(String, String)],
    max_tokens: Option<u64>,
) -> Result<()> {
    let service = create_pingora_egress_service(listen_addr, policy, secrets, max_tokens)?;
    let mut server = Server::new(None)
        .map_err(|e| anyhow::anyhow!("Failed to initialize Pingora server: {}", e))?;
    server.bootstrap();
    server.add_service(service);
    server.run_forever();
}

/// Runs the Pingora ingress gateway server synchronously (blocks current thread).
pub fn run_pingora_gateway_server(
    listen_addr: &str,
    routes: HashMap<String, MicroVmServiceBackend>,
) -> Result<()> {
    let service = create_pingora_gateway_service(listen_addr, routes)?;
    let mut server = Server::new(None)
        .map_err(|e| anyhow::anyhow!("Failed to initialize Pingora server: {}", e))?;
    server.bootstrap();
    server.add_service(service);
    server.run_forever();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pingora_egress_proxy_initialization() {
        let policy = EgressPolicy::new(vec!["api.openai.com:443".to_string()]);
        let secrets = vec![("OPENAI_API_KEY".to_string(), "sk-real-secret".to_string())];
        let proxy = PingoraEgressProxy::new(policy, &secrets, Some(1000));

        assert_eq!(proxy.tokens_consumed(), 0);
        assert!(proxy.policy.is_allowed("api.openai.com", 443));
        assert!(!proxy.policy.is_allowed("evil.com", 80));
    }

    #[test]
    fn test_pingora_gateway_routing_match() {
        let mut routes = HashMap::new();
        routes.insert(
            "/api".to_string(),
            MicroVmServiceBackend {
                service_name: "api-service".to_string(),
                target_addr: "127.0.0.1:8080".parse().unwrap(),
                path_prefix: "/api".to_string(),
                strip_prefix: false,
            },
        );
        routes.insert(
            "/web".to_string(),
            MicroVmServiceBackend::new("web-service", "127.0.0.1:3000".parse().unwrap(), "/web")
                .with_strip_prefix(true),
        );

        let gateway = PingoraMicroVmGateway::new(routes);
        assert_eq!(gateway.routes.len(), 2);
    }

    #[tokio::test]
    async fn test_pingora_egress_body_secret_substitution() {
        let policy = EgressPolicy::new(vec!["api.openai.com:443".to_string()]);
        let secrets = vec![("OPENAI_API_KEY".to_string(), "sk-prod-12345".to_string())];
        let proxy = PingoraEgressProxy::new(policy, &secrets, None);

        let input_body = Bytes::from(r#"{"api_key":"krun-secret:OPENAI_API_KEY","prompt":"hi"}"#);
        let mut body_opt = Some(input_body);

        if let Some(ref chunk) = body_opt {
            let substituted = proxy.secret_substitution.substitute(chunk);
            body_opt = Some(Bytes::from(substituted));
        }

        let result_str = String::from_utf8(body_opt.unwrap().to_vec()).unwrap();
        assert!(result_str.contains("sk-prod-12345"));
        assert!(!result_str.contains("krun-secret:OPENAI_API_KEY"));
    }

    #[derive(Debug)]
    struct TestDuplex(tokio::io::DuplexStream);

    impl tokio::io::AsyncRead for TestDuplex {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for TestDuplex {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    #[async_trait]
    impl pingora::protocols::Shutdown for TestDuplex {
        async fn shutdown(&mut self) {}
    }
    impl pingora::protocols::UniqueID for TestDuplex {
        fn id(&self) -> pingora::protocols::UniqueIDType {
            0
        }
    }
    impl pingora::protocols::Ssl for TestDuplex {}
    impl pingora::protocols::GetTimingDigest for TestDuplex {
        fn get_timing_digest(&self) -> Vec<Option<pingora::protocols::TimingDigest>> {
            vec![]
        }
    }
    impl pingora::protocols::GetProxyDigest for TestDuplex {
        fn get_proxy_digest(&self) -> Option<Arc<pingora::protocols::raw_connect::ProxyDigest>> {
            None
        }
    }
    impl pingora::protocols::GetSocketDigest for TestDuplex {
        fn get_socket_digest(&self) -> Option<Arc<pingora::protocols::SocketDigest>> {
            None
        }
    }
    impl pingora::protocols::Peek for TestDuplex {}

    async fn make_pingora_session(raw_req: &[u8]) -> (Session, tokio::io::DuplexStream) {
        use tokio::io::AsyncWriteExt;
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        client.write_all(raw_req).await.unwrap();
        let mut session = Session::new_h1(Box::new(TestDuplex(server)));
        session.read_request().await.unwrap();
        (session, client)
    }

    #[tokio::test]
    async fn test_pingora_rejects_mismatched_host_and_connect() {
        let policy = EgressPolicy::new(vec!["api.openai.com:80".to_string()]);
        let proxy = PingoraEgressProxy::new(policy, &[], None);

        // Mismatched URI vs Host header (simulated HTTP/2 :authority / absolute-URI mismatch)
        let (mut s1, _c1) =
            make_pingora_session(b"GET /v1/chat HTTP/1.1\r\nHost: api.openai.com\r\n\r\n").await;
        s1.req_header_mut()
            .set_uri("http://evil.com/v1/chat".parse().unwrap());
        let mut ctx1 = proxy.new_ctx();
        let handled1 = proxy.request_filter(&mut s1, &mut ctx1).await.unwrap();
        assert!(handled1, "mismatched URI/Host request must be rejected");

        // CONNECT rejected cleanly
        let (mut s2, _c2) = make_pingora_session(
            b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n",
        )
        .await;
        let mut ctx2 = proxy.new_ctx();
        let handled2 = proxy.request_filter(&mut s2, &mut ctx2).await.unwrap();
        assert!(
            handled2,
            "CONNECT tunnel must be rejected by L7 Pingora proxy"
        );
    }

    #[tokio::test]
    async fn test_pingora_upstream_peer_requires_verified_addr() {
        let proxy = PingoraEgressProxy::new(EgressPolicy::default(), &[], None);
        let (mut s, _c) =
            make_pingora_session(b"GET /ok HTTP/1.1\r\nHost: 127.0.0.1:80\r\n\r\n").await;
        let mut ctx = proxy.new_ctx();
        // Calling upstream_peer without request_filter verification must fail closed.
        assert!(proxy.upstream_peer(&mut s, &mut ctx).await.is_err());

        // When allowed and filtered, upstream_peer binds to pinned SocketAddr.
        let allowed_proxy =
            PingoraEgressProxy::new(EgressPolicy::new(vec!["127.0.0.1:8080".into()]), &[], None);
        let (mut s2, _c2) =
            make_pingora_session(b"GET /ok HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n").await;
        let mut ctx2 = allowed_proxy.new_ctx();
        assert!(!allowed_proxy
            .request_filter(&mut s2, &mut ctx2)
            .await
            .unwrap());
        let peer = allowed_proxy
            .upstream_peer(&mut s2, &mut ctx2)
            .await
            .unwrap();
        assert_eq!(peer._address.to_string(), "127.0.0.1:8080");
    }

    #[tokio::test]
    async fn test_pingora_blocks_ssrf_loopback_peer() {
        let proxy = PingoraEgressProxy::new(EgressPolicy::default(), &[], None);
        let (mut s, _c) =
            make_pingora_session(b"GET /secret HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n").await;
        let mut ctx = proxy.new_ctx();
        let handled = proxy.request_filter(&mut s, &mut ctx).await.unwrap();
        assert!(
            handled,
            "open default policy must still block loopback SSRF in Pingora"
        );
    }

    #[tokio::test]
    async fn test_pingora_blocks_unauthorized_secret_scope_in_header_and_body() {
        use crate::secrets::CredentialScope;
        let policy = EgressPolicy::new(vec!["127.0.0.1:80".to_string()]);
        let secrets = vec![("STRIPE_KEY".to_string(), "sk_live_top_secret".to_string())];
        let scope = CredentialScope::new("STRIPE_KEY")
            .with_host("127.0.0.1")
            .with_method("GET")
            .with_path("/v1/customers");
        let mut proxy = PingoraEgressProxy::new(policy, &secrets, None);
        proxy.secret_substitution = Arc::new(SecretSubstitution::new(&secrets).with_scope(scope));

        // 1. Disallowed method in header
        let (mut s1, _c1) = make_pingora_session(
            b"POST /v1/customers HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer krun-secret:STRIPE_KEY\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        let mut ctx1 = proxy.new_ctx();
        let handled1 = proxy.request_filter(&mut s1, &mut ctx1).await;
        let mut hdr1 = s1.req_header().clone();
        let up_res1 = proxy
            .upstream_request_filter(&mut s1, &mut hdr1, &mut ctx1)
            .await;
        assert!(
            matches!(handled1, Ok(true)) || up_res1.is_err(),
            "unauthorized secret in POST header must be rejected before substitution"
        );

        // 2. Disallowed path in body (rejected upfront in request_filter before upstream headers)
        let (mut s2, _c2) = make_pingora_session(
            b"GET /v1/refunds HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 28\r\n\r\ntoken=krun-secret:STRIPE_KEY",
        )
        .await;
        let mut ctx2 = proxy.new_ctx();
        let handled2 = proxy.request_filter(&mut s2, &mut ctx2).await.unwrap();
        assert!(
            handled2 && ctx2.blocked,
            "unauthorized secret placeholder in body must fail authorization inside request_filter"
        );
    }

    #[tokio::test]
    async fn test_pingora_hitl_binds_real_payload_digest() {
        use crate::net::approval::{compute_payload_digest, ApprovalTrigger};

        let policy = EgressPolicy::new(vec!["127.0.0.1:80".to_string()]);
        let approval_policy = ApprovalPolicy::new()
            .with_trigger(ApprovalTrigger::AllMutating)
            .with_timeout(5);
        let store = Arc::new(ApprovalStore::new());
        let proxy = PingoraEgressProxy::new(policy, &[], None).with_approvals(
            approval_policy,
            store.clone(),
            "vm-test",
        );

        let body = b"{\"amount\":500}";
        let raw = format!(
            "POST /v1/refunds HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            std::str::from_utf8(body).unwrap()
        );
        let (mut s, _c) = make_pingora_session(raw.as_bytes()).await;
        let mut ctx = proxy.new_ctx();

        let store_decider = store.clone();
        let expected_digest = compute_payload_digest("POST", "127.0.0.1", "/v1/refunds", body);
        let decider = tokio::spawn(async move {
            for _ in 0..80 {
                let pending = store_decider.list_pending().await;
                if let Some(item) = pending.first() {
                    let recorded_digest = item.payload_sha256.clone();
                    store_decider.decide(&item.id, true).await.unwrap();
                    return recorded_digest;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            String::new()
        });

        let handled = proxy.request_filter(&mut s, &mut ctx).await.unwrap();
        assert!(!handled);
        assert!(ctx.hitl_checked);
        let mut body_opt = Some(Bytes::from_static(body));
        proxy
            .request_body_filter(&mut s, &mut body_opt, true, &mut ctx)
            .await
            .unwrap();

        let recorded_digest = decider.await.unwrap();
        assert_eq!(recorded_digest, expected_digest);
    }

    #[tokio::test]
    async fn test_pingora_blocks_denied_hitl_and_body_secret_in_request_filter_before_upstream_headers(
    ) {
        use crate::net::approval::ApprovalTrigger;
        use crate::secrets::CredentialScope;

        // Case 1: POST body with denied HITL must be rejected in request_filter (never reaching upstream_request_filter)
        let policy = EgressPolicy::new(vec!["127.0.0.1:80".to_string()]);
        let approval_policy = ApprovalPolicy::new()
            .with_trigger(ApprovalTrigger::AllMutating)
            .with_timeout(5);
        let store = Arc::new(ApprovalStore::new());
        let proxy = PingoraEgressProxy::new(
            policy,
            &[("API_KEY".to_string(), "sk-secret-value".to_string())],
            Some(50),
        )
        .with_approvals(approval_policy, store.clone(), "vm-pre-upstream");

        let body = b"{\"action\":\"refund\"}";
        let raw = format!(
            "POST /v1/refunds HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            std::str::from_utf8(body).unwrap()
        );
        let (mut s, _c) = make_pingora_session(raw.as_bytes()).await;
        let mut ctx = proxy.new_ctx();

        let store_denier = store.clone();
        tokio::spawn(async move {
            for _ in 0..80 {
                let pending = store_denier.list_pending().await;
                if let Some(item) = pending.first() {
                    store_denier.decide(&item.id, false).await.unwrap();
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });

        let handled = proxy.request_filter(&mut s, &mut ctx).await.unwrap();
        assert!(
            handled && ctx.blocked,
            "denied HITL on POST body must block in request_filter BEFORE upstream headers/secrets are injected"
        );

        // Case 2: Token budget tracked in shared LlmTokenBudget across filter_engine & response_body_filter
        let proxy_b = PingoraEgressProxy::new(
            EgressPolicy::new(vec!["127.0.0.1:80".to_string()]),
            &[],
            Some(10),
        );
        let (mut sb, _cb) =
            make_pingora_session(b"GET /chat HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
        let mut ctxb = proxy_b.new_ctx();
        let mut resp1 = Some(Bytes::from_static(br#"{"usage":{"total_tokens":12}}"#));
        proxy_b
            .response_body_filter(&mut sb, &mut resp1, false, &mut ctxb)
            .unwrap();
        // Subsequent chunk after overflow must be dropped (empty) rather than streamed
        let mut resp2 = Some(Bytes::from_static(b"extra-unmetered-tokens"));
        proxy_b
            .response_body_filter(&mut sb, &mut resp2, true, &mut ctxb)
            .unwrap();
        assert!(
            resp2.as_ref().is_some_and(|b| b.is_empty()),
            "chunks after budget overflow must be suppressed, got {:?}",
            resp2
        );
        // filter_engine() must also observe consumed tokens from shared budget
        assert!(
            proxy_b.filter_engine().check_budget().is_err(),
            "filter_engine() must share live token_budget state"
        );

        // Case 3: Unauthorized secret in body blocked in request_filter with scope authorizer
        let scope = CredentialScope::new("STRIPE_KEY")
            .with_host("127.0.0.1")
            .with_method("GET")
            .with_path("/v1/customers");
        let proxy_c = PingoraEgressProxy::new(
            EgressPolicy::new(vec!["127.0.0.1:80".to_string()]),
            &[("STRIPE_KEY".to_string(), "sk_live_test".to_string())],
            None,
        )
        .with_scope_authorizer(crate::secrets::ScopeAuthorizer::new().with_scope(scope));
        let (mut sc, _cc) = make_pingora_session(
            b"GET /v1/refunds HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 28\r\n\r\ntoken=krun-secret:STRIPE_KEY",
        )
        .await;
        let mut ctxc = proxy_c.new_ctx();
        let handled_c = proxy_c.request_filter(&mut sc, &mut ctxc).await.unwrap();
        assert!(
            handled_c && ctxc.blocked,
            "unauthorized secret in body must reject inside request_filter before upstream"
        );
    }

    #[tokio::test]
    async fn test_pingora_rejects_conflicting_framing_headers() {
        let proxy = PingoraEgressProxy::new(
            EgressPolicy::new(vec!["api.openai.com:80".to_string()]),
            &[],
            None,
        );

        let (mut s_dup_host, _c1) =
            make_pingora_session(b"GET /v1/models HTTP/1.1\r\nHost: api.openai.com\r\n\r\n").await;
        s_dup_host
            .req_header_mut()
            .append_header("Host", "evil.com")
            .unwrap();
        let mut ctx1 = proxy.new_ctx();
        let h1 = proxy
            .request_filter(&mut s_dup_host, &mut ctx1)
            .await
            .unwrap();
        assert!(
            h1 && ctx1.blocked,
            "duplicate Host headers must be rejected"
        );

        let (mut s_te_cl, _c2) = make_pingora_session(
            b"POST /v1/chat HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: 5\r\n\r\nhello",
        )
        .await;
        s_te_cl
            .req_header_mut()
            .append_header("Transfer-Encoding", "chunked")
            .unwrap();
        let mut ctx2 = proxy.new_ctx();
        let h2 = proxy.request_filter(&mut s_te_cl, &mut ctx2).await.unwrap();
        assert!(
            h2 && ctx2.blocked,
            "Transfer-Encoding + Content-Length must be rejected"
        );
    }

    #[tokio::test]
    async fn test_pingora_large_body_over_retry_buffer_is_inspected_and_forwarded() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let recv_task = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut req_bytes = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                let n = sock.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                req_bytes.extend_from_slice(&buf[..n]);
                if req_bytes.len() > 70_000 {
                    break;
                }
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                .await;
            String::from_utf8_lossy(&req_bytes).into_owned()
        });

        let proxy = PingoraEgressProxy::new(
            EgressPolicy::new(vec![upstream_addr.to_string()]),
            &[("LARGE_KEY".to_string(), "sk-large-9999".to_string())],
            None,
        );

        let payload = format!("{}krun-secret:LARGE_KEY", "x".repeat(70 * 1024));
        let raw_req = format!(
            "POST /v1/upload HTTP/1.1\r\nHost: {upstream_addr}\r\nContent-Length: {}\r\n\r\n{}",
            payload.len(),
            payload
        );
        let (client_end, server_end) = tokio::io::duplex(128 * 1024);
        let (mut cr, mut cw) = tokio::io::split(client_end);
        cw.write_all(raw_req.as_bytes()).await.unwrap();
        cw.shutdown().await.unwrap();
        let read_resp_task = tokio::spawn(async move {
            let mut out = Vec::new();
            let _ = cr.read_to_end(&mut out).await;
            String::from_utf8_lossy(&out).into_owned()
        });
        let mut session = Session::new_h1(Box::new(TestDuplex(server_end)));
        session.read_request().await.unwrap();
        let mut ctx = proxy.new_ctx();

        let handled = proxy.request_filter(&mut session, &mut ctx).await.unwrap();
        assert!(handled, ">64 KiB body must be forwarded via request_filter");
        drop(session);
        let client_got = read_resp_task.await.unwrap();
        assert!(
            client_got.contains("200 OK"),
            "client should receive 200 OK: {client_got}"
        );
        let received = recv_task.await.unwrap();
        assert!(received.contains("sk-large-9999"));
        assert!(!received.contains("krun-secret:LARGE_KEY"));
    }
}
