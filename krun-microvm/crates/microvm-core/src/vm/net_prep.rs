// Copyright 2026, libkrun-sdk authors.
// SPDX-License-Identifier: Apache-2.0

use super::builder::MicroVmBuilder;
use anyhow::Result;
use std::path::Path;
use std::sync::Arc;

impl MicroVmBuilder {
    /// Configures guest network files and starts the host egress proxy server if filtering is active.
    pub(crate) async fn configure_networking(
        &self,
        instance_id: &str,
        instance_dir: &Path,
        instance_rootfs: &Path,
    ) -> Result<(
        String,
        Option<crate::net::EgressProxyServer>,
        Option<u16>,
        Option<String>,
    )> {
        let effective_no_network = self.no_network
            || self
                .capability_policy
                .as_ref()
                .is_some_and(|cap| cap.authorize_network().is_err());

        let guest_hostname = self
            .hostname
            .clone()
            .unwrap_or_else(|| instance_id.to_string());
        if !effective_no_network {
            let nameservers = crate::net::DnsConfig::resolve_nameservers(&self.dns_servers);
            tracing::info!(
                "Configuring guest network files (hostname: {}, DNS: {:?})...",
                guest_hostname,
                nameservers
            );
            crate::net::DnsConfig::write_network_files_with_aliases(
                instance_rootfs,
                &guest_hostname,
                &nameservers,
                &self.extra_hosts,
            )?;
        } else {
            if !self.no_network {
                tracing::warn!(
                    "CapabilityPolicy disallows networking; forcing guest no_network mode"
                );
            }
            crate::net::DnsConfig::write_network_files_with_aliases(
                instance_rootfs,
                &guest_hostname,
                &[],
                &[],
            )?;
            return Ok((guest_hostname, None, None, None));
        }

        let mut injection = self.header_injection.clone().unwrap_or_default();
        injection.auto_configure_from_secrets(&self.secrets);

        let mut scope_authorizer = self.scope_authorizer.clone().unwrap_or_default();
        for scope in &self.credential_scopes {
            scope_authorizer.add_scope(scope.clone());
        }

        let approval_policy = self.approval_policy.clone().unwrap_or_default();
        let approval_store = if approval_policy.enabled {
            Some(self.approval_store.clone().unwrap_or_else(|| {
                Arc::new(
                    crate::net::ApprovalStore::new()
                        .with_storage_dir(instance_dir.join("approvals")),
                )
            }))
        } else {
            self.approval_store.clone()
        };

        let (egress_proxy, proxy_port) = if !self.allow_hosts.is_empty()
            || self.default_deny
            || !self.secrets.is_empty()
            || self.max_tokens.is_some()
            || approval_policy.enabled
            || injection.has_rules()
        {
            let policy = crate::net::EgressPolicy::new(self.allow_hosts.clone())
                .with_default_deny(self.default_deny);
            let secrets = crate::net::SecretSubstitution::new(&self.secrets)
                .with_authorizer(scope_authorizer);
            let budget = crate::net::LlmTokenBudget::new(self.max_tokens);
            let cfg = crate::net::EgressProxyConfig::new(policy, secrets, budget)
                .with_injection(injection)
                .with_approval(approval_policy, approval_store)
                .with_vm_id(instance_id);
            let proxy_server = crate::net::EgressProxyServer::start_with_config(cfg).await?;
            let port = proxy_server.port();
            let url = proxy_server.proxy_url();
            crate::net::DnsConfig::inject_proxy_environment(instance_rootfs, &url)?;
            tracing::info!("Egress proxy active on port {port} for microVM {instance_id}");
            (Some(proxy_server), Some(port))
        } else {
            (None, None)
        };

        let final_net_sock_path = if self.network_mode.is_gvproxy() {
            let gvproxy_sock = instance_dir.join("gvproxy.sock");
            Some(gvproxy_sock.to_string_lossy().to_string())
        } else if let Some(p) = self.network_mode.unix_socket_path() {
            Some(p.to_string_lossy().to_string())
        } else {
            self.net_sock_path.clone()
        };

        Ok((
            guest_hostname,
            egress_proxy,
            proxy_port,
            final_net_sock_path,
        ))
    }
}
