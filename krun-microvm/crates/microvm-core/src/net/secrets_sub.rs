// Copyright 2026, libkrun-sdk authors.
// SPDX-License-Identifier: Apache-2.0

use anyhow::Result;

/// Zero-trust secret substitution engine with fine-grained credential scoping.
///
/// Replaces placeholder tokens (e.g. `krun-secret:OPENAI_API_KEY` and URL-encoded `krun-secret%3A...`)
/// with real credentials in-flight during outbound proxy requests, strictly enforcing API action scopes.
#[derive(Debug, Clone, Default)]
pub struct SecretSubstitution {
    mapping: Vec<(Vec<u8>, Vec<u8>)>,
    raw_keys: Vec<String>,
    scopes: crate::secrets::ScopeAuthorizer,
}

impl SecretSubstitution {
    pub fn new(secrets: &[(String, String)]) -> Self {
        let mut mapping = Vec::new();
        let mut raw_keys = Vec::new();
        for (key, val) in secrets {
            raw_keys.push(key.clone());
            let raw_ph = format!("krun-secret:{}", key);
            mapping.push((raw_ph.into_bytes(), val.as_bytes().to_vec()));

            let url_ph_upper = format!("krun-secret%3A{}", key);
            mapping.push((url_ph_upper.into_bytes(), val.as_bytes().to_vec()));

            let url_ph_lower = format!("krun-secret%3a{}", key);
            mapping.push((url_ph_lower.into_bytes(), val.as_bytes().to_vec()));
        }
        Self {
            mapping,
            raw_keys,
            scopes: crate::secrets::ScopeAuthorizer::default(),
        }
    }

    pub fn with_authorizer(mut self, scopes: crate::secrets::ScopeAuthorizer) -> Self {
        self.scopes = scopes;
        self
    }

    pub fn with_scope(mut self, scope: crate::secrets::CredentialScope) -> Self {
        self.scopes.add_scope(scope);
        self
    }

    pub fn scope_authorizer(&self) -> &crate::secrets::ScopeAuthorizer {
        &self.scopes
    }

    /// Verifies whether secrets referenced in `buffer` are authorized for the specified
    /// HTTP method, host, and path.
    pub fn check_action_authorized(
        &self,
        buffer: &[u8],
        method: &str,
        host: &str,
        path: &str,
    ) -> Result<()> {
        for key in &self.raw_keys {
            let raw_ph = format!("krun-secret:{}", key);
            let url_upper = format!("krun-secret%3A{}", key);
            let url_lower = format!("krun-secret%3a{}", key);

            let raw_b = raw_ph.as_bytes();
            let upper_b = url_upper.as_bytes();
            let lower_b = url_lower.as_bytes();

            let found = (buffer.len() >= raw_b.len()
                && buffer.windows(raw_b.len()).any(|w| w == raw_b))
                || (buffer.len() >= upper_b.len()
                    && buffer.windows(upper_b.len()).any(|w| w == upper_b))
                || (buffer.len() >= lower_b.len()
                    && buffer.windows(lower_b.len()).any(|w| w == lower_b));

            if found {
                self.scopes.authorize(key, method, host, path)?;
            }
        }
        Ok(())
    }

    /// Replaces placeholder occurrences inside an HTTP request buffer after verifying action scope.
    pub fn substitute_authorized(
        &self,
        buffer: &[u8],
        method: &str,
        host: &str,
        path: &str,
    ) -> Result<Vec<u8>> {
        self.check_action_authorized(buffer, method, host, path)?;
        Ok(self.substitute(buffer))
    }

    /// Replaces placeholder occurrences inside an HTTP request buffer.
    /// Binary-safe: does not fail or abort on non-UTF-8 payload chunks.
    pub fn substitute(&self, buffer: &[u8]) -> Vec<u8> {
        if self.mapping.is_empty() || buffer.is_empty() {
            return buffer.to_vec();
        }

        let mut current = buffer.to_vec();
        for (needle, replacement) in &self.mapping {
            if needle.is_empty() {
                continue;
            }
            current = replace_bytes(&current, needle, replacement);
        }
        current
    }

    /// Replaces placeholder occurrences in a text string.
    pub fn substitute_str(&self, text: &str) -> String {
        let sub = self.substitute(text.as_bytes());
        String::from_utf8_lossy(&sub).to_string()
    }

    pub fn has_secrets(&self) -> bool {
        !self.mapping.is_empty()
    }

    pub fn keys(&self) -> &[String] {
        &self.raw_keys
    }
}

fn replace_bytes(src: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() || src.len() < needle.len() {
        return src.to_vec();
    }
    let mut result = Vec::with_capacity(src.len());
    let mut i = 0;
    while i < src.len() {
        if src[i..].starts_with(needle) {
            result.extend_from_slice(replacement);
            i += needle.len();
        } else {
            result.push(src[i]);
            i += 1;
        }
    }
    result
}
