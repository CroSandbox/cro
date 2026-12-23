// Copyright 2026, libkrun-sdk authors.
// SPDX-License-Identifier: Apache-2.0

use super::approval::{ApprovalPolicy, ApprovalStore};
use super::injection::{HeaderInjectionEngine, InjectionAction};
use super::policy::EgressPolicy;
use super::secrets_sub::SecretSubstitution;
use super::ssrf::{resolve_and_verify, ResolveError};
use super::token_budget::LlmTokenBudget;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone)]
pub enum FilterRejection {
    BadRequest(String),
    TooManyRequests(String),
    Forbidden(String),
    BadGateway(String),
}

impl FilterRejection {
    pub fn status_code(&self) -> u16 {
        match self {
            Self::BadRequest(_) => 400,
            Self::TooManyRequests(_) => 429,
            Self::Forbidden(_) => 403,
            Self::BadGateway(_) => 502,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::BadRequest(m)
            | Self::TooManyRequests(m)
            | Self::Forbidden(m)
            | Self::BadGateway(m) => m,
        }
    }

    pub fn to_http_response(&self) -> Vec<u8> {
        let status = match self {
            Self::BadRequest(_) => "400 Bad Request",
            Self::TooManyRequests(_) => "429 Too Many Requests",
            Self::Forbidden(_) => "403 Forbidden",
            Self::BadGateway(_) => "502 Bad Gateway",
        };
        let body = self.message();
        format!(
            "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            status,
            body.len(),
            body
        )
        .into_bytes()
    }
}

#[derive(Debug, Clone, Default)]
pub struct AuthorizedInjections {
    pub headers: Vec<(String, String)>,
    pub query_params: Vec<(String, String)>,
}

/// Unified zero-trust egress policy, SSRF defense, credential scoping,
/// header injection, and HITL evaluation engine shared across `EgressProxyServer`
/// and `PingoraEgressProxy`.
#[derive(Clone)]
pub struct EgressFilterEngine {
    pub policy: Arc<EgressPolicy>,
    pub secrets: Arc<SecretSubstitution>,
    pub budget: Arc<LlmTokenBudget>,
    pub injection: Arc<HeaderInjectionEngine>,
    pub approval_policy: Arc<ApprovalPolicy>,
    pub approval_store: Option<Arc<ApprovalStore>>,
    pub vm_id: String,
}

impl EgressFilterEngine {
    pub fn new(
        policy: Arc<EgressPolicy>,
        secrets: Arc<SecretSubstitution>,
        budget: Arc<LlmTokenBudget>,
        injection: Arc<HeaderInjectionEngine>,
        approval_policy: Arc<ApprovalPolicy>,
        approval_store: Option<Arc<ApprovalStore>>,
        vm_id: impl Into<String>,
    ) -> Self {
        Self {
            policy,
            secrets,
            budget,
            injection,
            approval_policy,
            approval_store,
            vm_id: vm_id.into(),
        }
    }

    /// True when content policies require L7 HTTP inspection rather than opaque CONNECT tunneling.
    pub fn requires_l7_inspection(&self) -> bool {
        self.budget.has_limit() || self.secrets.has_secrets() || self.injection.has_rules()
    }

    /// True when a `CONNECT host` request must be rejected because L7 HTTP inspection
    /// is needed to enforce content, injection, or path/method HITL policies.
    pub fn requires_l7_for_connect(&self, host: &str) -> bool {
        self.requires_l7_inspection()
            || (self.approval_policy.enabled
                && !self.approval_policy.is_connect_exempt(host)
                && self.approval_policy.triggers_require_l7_for_host(host))
    }

    pub fn check_budget(&self) -> Result<(), FilterRejection> {
        if self.budget.is_exceeded() {
            Err(FilterRejection::TooManyRequests(
                "LLM token budget limit exceeded".to_string(),
            ))
        } else {
            Ok(())
        }
    }

    pub async fn authorize_destination(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, FilterRejection> {
        self.check_budget()?;

        if !self.policy.is_allowed(host, port) {
            tracing::warn!("Egress DENIED by policy: {}:{}", host, port);
            return Err(FilterRejection::Forbidden(
                "Blocked by krun-microvm default-deny policy".to_string(),
            ));
        }

        match resolve_and_verify(&self.policy, host, port).await {
            Ok(addrs) => Ok(addrs),
            Err(ResolveError::DnsFailed(e)) => Err(FilterRejection::BadGateway(format!(
                "DNS resolution failed: {e}"
            ))),
            Err(ResolveError::EmptyAddresses(_)) => Err(FilterRejection::BadGateway(
                "No IP address found".to_string(),
            )),
            Err(ResolveError::BlockedRestrictedIp(ip)) => {
                tracing::warn!(
                    "DNS rebinding / SSRF attempt to restricted IP {ip} BLOCKED for {host}:{port}"
                );
                Err(FilterRejection::Forbidden(
                    "SSRF restricted IP defense triggered".to_string(),
                ))
            }
        }
    }

    pub async fn enforce_hitl_if_required(
        &self,
        client_addr: &str,
        method: &str,
        host: &str,
        port: u16,
        path: &str,
        payload: &[u8],
    ) -> Result<(), FilterRejection> {
        if !self.approval_policy.requires_approval(method, host, path) {
            return Ok(());
        }

        let Some(ref store) = self.approval_store else {
            return Err(FilterRejection::Forbidden(
                "HITL approval required but ApprovalStore is not configured".to_string(),
            ));
        };

        let (approval_id, rx) = store
            .submit_with_payload(&self.vm_id, client_addr, method, host, port, path, payload)
            .await;

        tracing::info!(
            "Proxy HITL SUSPENDED [{}] {} https://{}:{}{} — awaiting human approval",
            approval_id,
            method,
            host,
            port,
            path
        );

        let timeout_dur = Duration::from_secs(self.approval_policy.default_timeout_secs);
        match tokio::time::timeout(timeout_dur, rx).await {
            Ok(Ok(true)) => {
                match store
                    .verify_payload(&approval_id, method, host, path, payload)
                    .await
                {
                    Ok(()) => Ok(()),
                    Err(e) => {
                        tracing::error!(
                            "SECURITY ALERT: HITL payload verification failed for [{}]: {}",
                            approval_id,
                            e
                        );
                        Err(FilterRejection::Forbidden(format!(
                            "HITL payload integrity check failed: {e}"
                        )))
                    }
                }
            }
            Ok(Ok(false)) => Err(FilterRejection::Forbidden(
                "Action denied by human operator via HITL gateway".to_string(),
            )),
            Ok(Err(_)) => Err(FilterRejection::Forbidden(
                "HITL approval channel closed unexpectedly".to_string(),
            )),
            Err(_) => {
                store.mark_timeout(&approval_id).await;
                Err(FilterRejection::Forbidden(
                    "HITL approval request timed out".to_string(),
                ))
            }
        }
    }

    pub fn authorize_secrets_and_injections(
        &self,
        method: &str,
        host: &str,
        path: &str,
        buffers: &[&[u8]],
    ) -> Result<AuthorizedInjections, FilterRejection> {
        for buf in buffers {
            if let Err(e) = self
                .secrets
                .check_action_authorized(buf, method, host, path)
            {
                return Err(FilterRejection::Forbidden(format!(
                    "Credential scope authorization denied: {e}"
                )));
            }
        }

        let actions = self
            .injection
            .find_authorized_injections(host, path, method, self.secrets.scope_authorizer())
            .map_err(|e| {
                FilterRejection::Forbidden(format!("Credential injection scope denied: {e}"))
            })?;

        let mut headers = Vec::new();
        let mut query_params = Vec::new();
        for action in actions {
            match action {
                InjectionAction::SetHeader { name, value } => {
                    headers.push((name, value));
                }
                InjectionAction::SetBearerToken(token) => {
                    headers.push(("Authorization".to_string(), format!("Bearer {token}")));
                }
                InjectionAction::SetApiKey { header_name, key } => {
                    headers.push((header_name, key));
                }
                InjectionAction::SetQueryParam { name, value } => {
                    query_params.push((name, value));
                }
            }
        }

        Ok(AuthorizedInjections {
            headers,
            query_params,
        })
    }
}

pub fn append_query_params(path: &str, params: &[(String, String)]) -> String {
    if params.is_empty() {
        return if path.is_empty() {
            "/".to_string()
        } else {
            path.to_string()
        };
    }

    let (base, frag) = match path.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (path, None),
    };
    let base = if base.is_empty() { "/" } else { base };
    let mut out = String::from(base);
    let mut has_query = base.contains('?');
    for (k, v) in params {
        out.push(if has_query { '&' } else { '?' });
        has_query = true;
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    out
}
