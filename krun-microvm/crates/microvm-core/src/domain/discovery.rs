// Copyright 2026, libkrun-sdk authors.
// SPDX-License-Identifier: Apache-2.0

//! Domain discovery for active microVMs and Compose services.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;
use tracing::warn;

use super::heuristics::select_best_forward_host_port;
use crate::compose::state::ComposeProjectState;
use crate::state::{StateManager, VmStatus};

/// Active domain-to-microVM mapping descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainMapping {
    /// Domain name (e.g. `llama.cro.local`, `web.cro.local`).
    pub domain: String,
    /// Destination port on host loopback (127.0.0.1).
    pub target_host_port: u16,
    /// Target microVM or compose service instance ID.
    pub instance_id: String,
    /// Name of the container image or compose service.
    pub image_or_service: String,
    /// Current execution status.
    pub status: String,
}

/// Helper to sanitize container image or service name into a valid domain label.
pub fn sanitize_domain_label(name: &str) -> String {
    let base = name
        .rsplit('/')
        .next()
        .unwrap_or(name)
        .split(':')
        .next()
        .unwrap_or(name);

    let mut sanitized = String::new();
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() {
            sanitized.push(ch.to_ascii_lowercase());
        } else if (ch == '-' || ch == '_' || ch == '.')
            && !sanitized.ends_with('-')
            && !sanitized.is_empty()
        {
            sanitized.push('-');
        }
    }
    sanitized.trim_matches('-').to_string()
}

/// Appends domain mappings for all running services in a Compose project.
fn append_compose_project_mappings(proj: &ComposeProjectState, mappings: &mut Vec<DomainMapping>) {
    let proj_label = sanitize_domain_label(&proj.name);
    for (svc_name, svc) in &proj.services {
        if svc.status != "running" {
            continue;
        }

        // Extract best port from svc.ports e.g. "8080:80" or "8000"
        let mut best_port: Option<u16> = None;
        for p_str in &svc.ports {
            let parts: Vec<&str> = p_str.split(':').collect();
            let host_port_candidate = match parts.len() {
                1 => parts[0].parse::<u16>().ok(),
                2 => parts[0].parse::<u16>().ok(),
                3 => parts[1].parse::<u16>().ok(),
                _ => None,
            };
            if let Some(hp) = host_port_candidate {
                best_port = Some(hp);
                break;
            }
        }

        if let Some(hp) = best_port {
            let svc_label = sanitize_domain_label(svc_name);
            let svc_domain_label = if svc_label.is_empty() {
                svc_name.as_str()
            } else {
                svc_label.as_str()
            };
            let proj_domain_label = if proj_label.is_empty() {
                proj.name.as_str()
            } else {
                proj_label.as_str()
            };

            // Map <svc>.<proj>.cro.local
            let full_domain = format!("{}.{}.cro.local", svc_domain_label, proj_domain_label);
            if !mappings.iter().any(|m| m.domain == full_domain) {
                mappings.push(DomainMapping {
                    domain: full_domain,
                    target_host_port: hp,
                    instance_id: svc.instance_id.clone(),
                    image_or_service: format!("{}/{}", proj.name, svc_name),
                    status: "running".to_string(),
                });
            }

            // Map <svc>.cro.local if unique
            let short_domain = format!("{}.cro.local", svc_domain_label);
            if !mappings.iter().any(|m| m.domain == short_domain) {
                mappings.push(DomainMapping {
                    domain: short_domain,
                    target_host_port: hp,
                    instance_id: svc.instance_id.clone(),
                    image_or_service: format!("{}/{}", proj.name, svc_name),
                    status: "running".to_string(),
                });
            }
        }
    }
}

/// Inspects active microVMs and Compose services to produce the list of active domain mappings.
pub fn list_active_domains(data_dir: &Path) -> Vec<DomainMapping> {
    let mut mappings = Vec::new();
    let state_mgr = StateManager::new(data_dir);

    // 1. Query standalone microVM instances
    if let Ok(states) = state_mgr.list_states() {
        for vm in states {
            if vm.status != VmStatus::Running && !vm.is_process_alive() {
                continue;
            }

            if let Some(host_port) = select_best_forward_host_port(&vm.port_forwards) {
                // Generate primary domain from short ID
                let short_id = if vm.id.len() > 12 {
                    &vm.id[..12]
                } else {
                    &vm.id
                };

                mappings.push(DomainMapping {
                    domain: format!("{}.cro.local", short_id),
                    target_host_port: host_port,
                    instance_id: vm.id.clone(),
                    image_or_service: vm.image.clone(),
                    status: "running".to_string(),
                });

                // Generate domain from image name if clean and distinct
                let image_label = sanitize_domain_label(&vm.image);
                if !image_label.is_empty() && image_label != short_id {
                    let image_domain = format!("{}.cro.local", image_label);
                    if !mappings.iter().any(|m| m.domain == image_domain) {
                        mappings.push(DomainMapping {
                            domain: image_domain,
                            target_host_port: host_port,
                            instance_id: vm.id.clone(),
                            image_or_service: vm.image.clone(),
                            status: "running".to_string(),
                        });
                    }
                }
            }
        }
    }

    // 2. Query Compose projects canonically from redb (also migrates compose/*/project_state.json)
    let mut seen_projects = HashSet::new();
    if data_dir.exists() {
        match StateManager::store(data_dir) {
            Ok(store) => match store.list_compose_projects() {
                Ok(projects) => {
                    for proj in projects {
                        seen_projects.insert(proj.name.clone());
                        append_compose_project_mappings(&proj, &mut mappings);
                    }
                }
                Err(e) => warn!("Failed reading Compose projects from redb: {}", e),
            },
            Err(e) => warn!(
                "Failed opening redb state store for domain discovery: {}",
                e
            ),
        }
    }

    // 3. Fallback for legacy flat compose/*.json files not yet migrated
    let compose_dir = data_dir.join("compose");
    if compose_dir.is_dir() {
        if let Ok(entries) = std::fs::read_dir(&compose_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) == Some("json") {
                    if let Ok(content) = std::fs::read_to_string(&path) {
                        if let Ok(proj) = serde_json::from_str::<ComposeProjectState>(&content) {
                            if seen_projects.insert(proj.name.clone()) {
                                append_compose_project_mappings(&proj, &mut mappings);
                            }
                        }
                    }
                }
            }
        }
    }

    mappings
}

/// Strips standard domain suffixes and host port to isolate routing identifiers.
pub fn extract_routing_keys(raw_host: &str) -> Vec<String> {
    // 1. Strip port if present (e.g. `llama.cro.local:8080` -> `llama.cro.local`)
    let host = raw_host.split(':').next().unwrap_or(raw_host).trim();
    let lower = host.to_ascii_lowercase();

    let mut keys = Vec::new();
    keys.push(lower.clone());

    for suffix in &[
        ".cro.local",
        ".kiri.local",
        ".krun.local",
        ".cro.localhost",
        ".localhost",
        ".local",
    ] {
        if let Some(prefix) = lower.strip_suffix(suffix) {
            keys.push(prefix.to_string());
            break;
        }
    }

    keys
}

/// Resolves an incoming HTTP `Host:` header to an active `DomainMapping`.
pub fn resolve_domain(data_dir: &Path, raw_host: &str) -> Option<DomainMapping> {
    let mappings = list_active_domains(data_dir);
    let keys = extract_routing_keys(raw_host);

    for mapping in &mappings {
        // Direct match on full domain (e.g. `llama.cro.local`)
        for key in &keys {
            if mapping.domain.eq_ignore_ascii_case(key) {
                return Some(mapping.clone());
            }

            // Match prefix before `.cro.local`
            if let Some(prefix) = mapping.domain.strip_suffix(".cro.local") {
                if prefix.eq_ignore_ascii_case(key) {
                    return Some(mapping.clone());
                }
            }

            // Match by instance ID or short ID prefix
            if mapping.instance_id.eq_ignore_ascii_case(key)
                || (key.len() >= 6 && mapping.instance_id.starts_with(key))
            {
                return Some(mapping.clone());
            }
        }
    }

    None
}
