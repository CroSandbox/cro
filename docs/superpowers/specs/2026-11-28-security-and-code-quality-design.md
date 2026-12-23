# Design Document: Comprehensive Security Hardening & Code Quality Refactor

**Status**: Approved (Approach 2 — Unified Zero-Trust Pipeline & Modular Core Refactor)  
**Date**: 2026-12-06 (updated from 2026-11-28 against `origin/main` `d2e5307`)  
**Target Components**: `krun-microvm` (`microvm-core`, `microvm-runner`, `microvm-cli`, `containerd-shim-krun`), `webui`

---

## 1. Intent & Why

PRs #3–#6 on `origin/main` (`d2e5307`) hardened OCI digest verification & transactional staging, tar/whiteout/snapshot extraction, isolated `Dockerfile RUN` via `microvm-runner --build-step`, Python/Elixir SDK surfaces, and `EgressProxyServer` framing validation. Two systemic issues still remain across `cro`:

1. **Key zero-trust controls remain disconnected or bypassable at runtime.** `CapabilityPolicy`, `HeaderInjectionEngine`, `ScopeAuthorizer`, and `ApprovalStore` HITL pause/resume exist in `microvm-core` yet are not wired into `MicroVmBuilder::run()`; `microvm-runner` fails open on Linux Landlock/`PR_SET_NO_NEW_PRIVS` and is a no-op on macOS; `runner_config.json` persists plaintext secret values; `PingoraEgressProxy` skips `check_action_authorized`, payload-bound HITL, URI-vs-Host consistency, and verified-IP pinning; SSRF checks still permit loopback/private ranges by default; `containerd-shim-krun` falls back to unsandboxed host execution via `exec_in_guest_rootfs`; and input/shell/XSS gaps remain in `vm/lifecycle.rs`, `commands/sandbox.rs`, `commands/network.rs`, `oci/client.rs`, `domain/router.rs`, `compose/project.rs`, and `webui/app.js`.
2. **Core modules suffer from size and dual-state drift.** `net/egress.rs`, `vm/lifecycle.rs`, `builder/executor.rs`, `oci/client.rs`, and `domain/router.rs` bundle disparate responsibilities, duplicate HTTP/host/IP logic, and split VM/Compose persistence between legacy JSON files and `redb`.

The goal of this work is to wire security controls into a single enforced runtime pipeline, close all remaining host/guest/companion security bypasses, and decompose the oversized core subsystems cleanly.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- **Unified Zero-Trust Egress & HITL Pipeline:** Converge `EgressProxyServer` and `PingoraEgressProxy` onto a shared HTTP-parsing, SSRF/DNS-rebinding, credential-scoping, header-injection, and HITL evaluation core, and wire it live into `MicroVmBuilder::run()`.
- **Cross-Process HITL & Tamper Binding:** Give `ApprovalStore` collision-free, validated IDs and cross-process `decisions/<id>.json` wakeup so `cro approval approve|deny` reliably unblocks suspended requests with full payload hash verification.
- **Fail-Closed Host & Guest Containment:** Enforce `CapabilityPolicy` at runtime (lexical path normalization + command/FS/network/state-mutation enforcement), strip plaintext secrets from `runner_config.json`, fail closed in `containerd-shim-krun` when no guest agent is present, harden `exec_in_guest_rootfs`, harden Linux `microvm-runner` (`PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0`, least-privilege Landlock, pure-Rust Seccomp BPF), and enforce macOS `sandbox_init` Seatbelt + `RLIMIT_CORE=0`.
- **Close Remaining Core, State, OCI, & WebUI Gaps:** Fix `file_mounts` traversal & `shm_size` injection in `vm/lifecycle.rs`, git option/shell injection in `commands/sandbox.rs`, `commands/network.rs` `Test` target injection, `oci/client.rs` `realm` HTTPS/SSRF/panic/timeout gaps, `domain/router.rs` loopback bind + timeouts + Compose `redb` lookup, `compose/project.rs` `VaultResolver` & path/network validation, and `webui/app.js` DOM XSS + inline handler removal.
- **Modular Codebase & Canonical `redb` State:** Split oversized modules into focused submodules while preserving public re-exports, and unify VM + Compose state in `redb`.
- **Verification:** Keep `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, the entire Rust workspace test suite, and companion SDK/WebUI checks green.

### Non-Goals
- Modifying upstream `libkrun`, `libkrunfw`, or `gvproxy-bridge` Go/C codebases.
- Implementing TLS MITM interception inside opaque `CONNECT` tunnels.
- Rewriting already-hardened PR #4/#5/#6 subsystems (`oci/cache.rs`, `rootfs/extract.rs`, `builder/run.rs`, `sdks/python`, `sdks/elixir`).

### Anti-Goals
- **Fail-open fallbacks:** Warning on sandbox/authorization/containment failures and continuing anyway.
- **Diverging policy logic:** Duplicate SSRF, framing, host-matching, or scope checks in `EgressProxyServer` vs `PingoraEgressProxy`.

---

## 3. Architectural Decisions (Locked)

1. **Branch & Compatibility:** Build directly on `origin/main` (`d2e5307`). Preserve existing public symbols (`microvm_core::*`, `microvm_core::net::*`), CLI flags, and backward deserialization of older `RunnerConfig` / `VmState` JSON (`#[serde(default)]`).
2. **`CONNECT` Tunnel Semantics (`EgressProxyServer` vs `PingoraEgressProxy`):**
   - `EgressProxyServer` preserves PR #4's `CONNECT` rejection (`403`) whenever `budget.max_tokens.is_some()` or `!secrets.mapping.is_empty()` / active header injection secrets exist.
   - When `ApprovalPolicy::enabled` and `CONNECT` is not already blocked by token/secret constraints, hold `CONNECT <host>:<port>` via `ApprovalStore` (using `"CONNECT"` / `"/"`) unless exempted by explicit `ApprovalPolicy` tunnel exemption/rule, while enforcing tunnel socket/idle timeouts (`30s` header read, `300s` tunnel idle) and restricted-IP checks.
   - `PingoraEgressProxy` stays L7 HTTP/HTTPS (`create_pingora_egress_service` signature preserved) and rejects `CONNECT` with `405`/`403` cleanly.
3. **SSRF & DNS-Rebinding Policy:**
   - Normalize hostnames (whitespace, brackets, trailing dot) and parse non-canonical IP literals (decimal `u32`, hex, octal, IPv4-mapped/compatible IPv6).
   - Restrict cloud metadata (`169.254.0.0/16`, `100.100.100.200`, `fe80::/10`, `fd00:ec2::254`), loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0/8`, `::`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64/10`), and ULA (`fc00::/7`) **by default** — even if `default_deny == false` and `allow_hosts` is empty.
   - Only an explicit IP/CIDR entry in `allow_hosts` (excluding wildcards `"*"`/`"*:*"`) may permit restricted IPs, except `"localhost"` / `"*.localhost"` explicitly allows loopback (`127.0.0.0/8`, `::1`); cloud metadata IPs always require an exact IP/CIDR allow rule.
   - `resolve_and_verify(&policy, host, port)` returns pinned `SocketAddr`s connected directly by both proxies to eliminate TOCTOU DNS rebinding.
4. **`exec_in_guest_rootfs` & `containerd-shim-krun`:**
   - `exec_in_guest_rootfs(rootfs_path, req)` validates lexical containment inside `rootfs_path`, clears host environment (`env_clear()`), applies only `req.env` + minimal safe `PATH`, and defaults to rejecting host `PATH` fallback unless explicitly opted in on `ExecRequest` (`allow_host_path: bool`, `#[serde(default)]`).
   - `containerd-shim-krun/src/service.rs` fails closed when neither `vsock-exec.sock` nor `agent.port` is available instead of silently calling `exec_in_guest_rootfs` on the host.
5. **`CapabilityPolicy` Lifecycle & Wiring:**
   - `CapabilityPolicy::authorize_fs` performs lexical path normalization (`..`/`.`) before `starts_with` matching.
   - `StateManager::delete` (`cro rm`) stays permitted even when `allow_state_mutation == false` (host teardown != guest persistent mutation), while `resize` / overlay mutations respect `authorize_state_mutation`.
   - `authorize_exec` inspects unwrapped guest commands *before* `/krun-init.sh` or `/bin/sh -c` wrapping, plus `exec_in_microvm` reads `runner_config.json` from `socket_path`'s parent directory when present.
   - `cro sandbox` / `cro run` gain opt-in `--capability-policy <PATH>` (`cro sandbox` defaults to `CapabilityPolicy::hardened_agent_sandbox()` when sandboxed).

---

## 4. Detailed Component Changes

### 4.1. `microvm-core::net` Split & Hardening
- Split `net/egress.rs` into `net/http_parse.rs`, `net/ssrf.rs`, `net/policy.rs`, `net/token_budget.rs`, `net/secrets_sub.rs`, `net/filter.rs` (`EgressFilterEngine`), and thin `net/egress.rs` (re-exporting all public types from `net/mod.rs` and `lib.rs`).
- Strict `parse_host_port` (no `.unwrap_or(default_port)`), `parse_http_target` (reject conflicting absolute-URI vs `Host`, CR/LF/NUL injection), and `MAX_REQUEST_BODY_BYTES` enforcement.
- `EgressProxyServer::start_with_config(EgressProxyConfig)` wires `policy`, `secrets`, `budget`, `injection`, `approval_policy`, `approval_store`, and `vm_id`, with `Semaphore(512)` and socket timeouts (`30s` header, `60s` upstream I/O, `300s` tunnel idle); keep `EgressProxyServer::start(...)` delegating cleanly.
- `PingoraEgressProxy` uses `EgressFilterEngine`: prefers `req_header.uri.host()` (checking `Host` consistency), connects via `resolve_and_verify` pinned IP in `upstream_peer`, buffers up to `1 MiB` when scoping/HITL is active so `check_action_authorized` and `submit_with_payload`/`verify_payload` validate the real payload before `substitute()`.
- `ApprovalStore`: generate `appr_<ts_hex>_<pid_hex>_<seq_hex>` IDs, validate IDs via shared `validate_identifier`, watch `decisions/<id>.json` (`100ms` poll) in `submit_with_payload` for cross-process unblocking, and use `0o700`/`0o600` atomic writes.

### 4.2. VM Wiring, Secret Hygiene, Runner Sandboxing & CLI
- `types.rs` / `vm/lifecycle.rs` -> `vm/{rootfs_prep,net_prep,runner_exec}.rs`:
  - Replace serialized secret values in `RunnerConfig` with `secret_keys: Vec<String>` (`#[serde(default)]`) and keep `#[serde(default, skip_serializing)] pub secrets: Vec<(String, String)>` for legacy read compatibility only.
  - Validate `instance_id` (`validate_identifier`), `file_mounts` destination (`sanitize_tar_path` + symlink-free parents), and `shm_size` (`parse_size_to_bytes`).
  - Wire `HeaderInjectionEngine`, `ScopeAuthorizer`, `ApprovalPolicy`/`ApprovalStore`, and `CapabilityPolicy` into `MicroVmBuilder::configure_networking()` and startup command authorization.
- `microvm-runner/src/sandbox.rs`:
  - Set `RLIMIT_CORE = 0` when `cfg.sandbox == true`.
  - Linux: fail closed on `PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0`, least-privilege RO vs RW Landlock (`ABI >= 1`), and pure-Rust Seccomp BPF filter (`x86_64` & `aarch64`) blocking host-escape syscalls.
  - macOS: bind `sandbox_init` / `sandbox_free_error` FFI and enforce a `(version 1) (deny default)` SBPL Seatbelt profile scoped to `RunnerConfig` paths and network flag (verifying `Hypervisor.framework` compatibility empirically and testing Seatbelt denial in a forked child).
- `microvm-cli`:
  - `commands/sandbox.rs`: validate `--repo` / `--cherry-pick` against empty/control/leading-`-`, pass via env (`CRO_GIT_REPO`, `CRO_CHERRY_PICK`), quote cleanly, stop setting global `safe.directory '*'`, resolve API keys via `VaultResolver`, default `default_deny(true)` and `hardened_agent_sandbox()`.
  - `commands/network.rs`: validate `Test` target characters strictly before invoking command.

### 4.3. OCI, State Unification, Compose, Domain Router & WebUI
- `oci/auth.rs` + `oci/client.rs`: extract auth/token helpers, require `https://` on `realm` (except localhost) + SSRF IP check, remove `.unwrap()` in `auth_headers`, add HTTP timeouts (`30s` connect / `300s` request).
- `state/store.rs` + `state/mod.rs` + `compose/project.rs`: add `COMPOSE_TABLE` to `RedbStore` with legacy migration, make `redb` canonical (remove JSON dual-write and fix `StateManager::prune` to query `redb`), validate identifiers, resolve Compose secrets via `VaultResolver`, validate relative volume paths & `network_mode`.
- `domain/router.rs` -> `domain/{discovery,html,router}.rs`: default `bind_addr` to `"127.0.0.1"` in router and CLI, read Compose state from `RedbStore`, add connect/idle timeouts (`10s` / `300s`).
- `webui/app.js`: escape `'`, `&`, `<`, `>`, `"` in `escapeHtml`, escape all fields in `renderApprovals()` and `renderHistory()`, and replace inline `onclick` HTML handlers with `data-approval-id` delegated event listeners.
