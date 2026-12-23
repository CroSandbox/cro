// Copyright 2026, libkrun-sdk authors.
// SPDX-License-Identifier: Apache-2.0

use std::sync::atomic::{AtomicU64, Ordering};

/// LLM Token Metering and Hard Budget Enforcer.
/// Supports OpenAI, Anthropic, Google Gemini/Vertex, Mistral, Ollama, Groq, and Cohere.
#[derive(Debug, Default)]
pub struct LlmTokenBudget {
    max_tokens: Option<u64>,
    consumed_tokens: AtomicU64,
}

impl LlmTokenBudget {
    pub fn new(max_tokens: Option<u64>) -> Self {
        Self {
            max_tokens,
            consumed_tokens: AtomicU64::new(0),
        }
    }

    pub fn has_limit(&self) -> bool {
        self.max_tokens.is_some()
    }

    pub fn is_exceeded(&self) -> bool {
        if let Some(max) = self.max_tokens {
            self.consumed_tokens.load(Ordering::Relaxed) >= max
        } else {
            false
        }
    }

    pub fn record_tokens(&self, count: u64) {
        let mut current = self.consumed_tokens.load(Ordering::Relaxed);
        loop {
            match self.consumed_tokens.compare_exchange_weak(
                current,
                current.saturating_add(count),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
    }

    pub fn total_consumed(&self) -> u64 {
        self.consumed_tokens.load(Ordering::Relaxed)
    }

    /// Inspects HTTP response payloads (both standard JSON bodies and SSE stream lines)
    /// to extract and count token usage across all major providers.
    pub fn inspect_chunk(&self, chunk: &[u8]) {
        let text = match std::str::from_utf8(chunk) {
            Ok(t) => t,
            Err(_) => return,
        };

        for line in text.lines() {
            let trimmed = line.trim();
            let json_candidate = if let Some(rest) = trimmed.strip_prefix("data: ") {
                rest.trim()
            } else if trimmed.starts_with('{') {
                trimmed
            } else {
                continue;
            };

            if let Ok(val) = serde_json::from_str::<serde_json::Value>(json_candidate) {
                self.extract_tokens_from_value(&val);
            }
        }
    }

    fn extract_tokens_from_value(&self, val: &serde_json::Value) {
        if let Some(usage) = val.get("usage") {
            if let Some(total) = usage.get("total_tokens").and_then(|t| t.as_u64()) {
                self.record_tokens(total);
                return;
            }
            let input = usage
                .get("input_tokens")
                .and_then(|t| t.as_u64())
                .unwrap_or(0);
            let output = usage
                .get("output_tokens")
                .and_then(|t| t.as_u64())
                .unwrap_or(0);
            if input + output > 0 {
                self.record_tokens(input + output);
                return;
            }
            let prompt = usage
                .get("prompt_tokens")
                .and_then(|t| t.as_u64())
                .unwrap_or(0);
            let comp = usage
                .get("completion_tokens")
                .and_then(|t| t.as_u64())
                .unwrap_or(0);
            if prompt + comp > 0 {
                self.record_tokens(prompt + comp);
                return;
            }
        }

        if let Some(usage) = val.get("usageMetadata") {
            if let Some(total) = usage.get("totalTokenCount").and_then(|t| t.as_u64()) {
                self.record_tokens(total);
                return;
            }
            let prompt = usage
                .get("promptTokenCount")
                .and_then(|t| t.as_u64())
                .unwrap_or(0);
            let candidates = usage
                .get("candidatesTokenCount")
                .and_then(|t| t.as_u64())
                .unwrap_or(0);
            if prompt + candidates > 0 {
                self.record_tokens(prompt + candidates);
                return;
            }
        }

        let prompt_eval = val
            .get("prompt_eval_count")
            .and_then(|t| t.as_u64())
            .unwrap_or(0);
        let eval = val.get("eval_count").and_then(|t| t.as_u64()).unwrap_or(0);
        if prompt_eval + eval > 0 {
            self.record_tokens(prompt_eval + eval);
            return;
        }

        if let Some(meta) = val.get("meta") {
            if let Some(tokens) = meta.get("tokens") {
                let input = tokens
                    .get("input_tokens")
                    .and_then(|t| t.as_u64())
                    .unwrap_or(0);
                let output = tokens
                    .get("output_tokens")
                    .and_then(|t| t.as_u64())
                    .unwrap_or(0);
                if input + output > 0 {
                    self.record_tokens(input + output);
                    return;
                }
            }
        }

        if let Some(total) = val.get("total_tokens").and_then(|t| t.as_u64()) {
            self.record_tokens(total);
        }
    }
}
