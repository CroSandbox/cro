# Implementation Plan: Security Hardening & Modular Refactor (`cro`)

> **Execution Style:** Strict TDD (`test-driven-development`) per slice — write failing test first, verify failure, implement minimal fix, verify green, refactor cleanly. After every subsystem, run `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings`.

**Baseline Branch:** `improve/security-and-code-quality` (branched from `origin/main` `d2e5307`).

---

## Phase 1: Shared Identifiers & `microvm-core::net` Modular Security Pipeline

1. **Shared identifier & path utilities (`microvm-core/src/security.rs` or `rootfs/tar_security.rs`)**
   - Add `validate_identifier(s: &str, max_len: usize) -> Result<()>` (only `[A-Za-z0-9_.-]`, no `..`, no leading/trailing `.` or `-`).
   - Add `parse_size_to_bytes(s: &str) -> Result<u64>` (`k/m/g/t` + bytes, bounds checked) and lexical path normalization helper.
   - TDD unit tests for valid IDs, `../`, `\0`, shell metacharacters, empty strings, oversize lengths, and invalid sizes.

2. **Split `net/egress.rs` into focused submodules & harden parsing/SSRF**
   - `net/http_parse.rs`: `parse_host_port`, `parse_http_target` (reject URI-vs-Host mismatch, CR/LF/NUL), `validate_request_framing`, `MAX_REQUEST_BODY_BYTES`.
   - `net/ssrf.rs`: host normalization, non-canonical IP parsing (decimal, hex, octal, IPv4-mapped/compatible), `is_restricted_ip`, `resolve_and_verify(&EgressPolicy, host, port)` returning verified `SocketAddr`s (blocking restricted ranges unless explicitly allowed by IP/CIDR rule, or `"localhost"`/`"*.localhost"` for loopback).
   - `net/policy.rs`, `net/token_budget.rs`, `net/secrets_sub.rs`: cleanly separated with `SecretSubstitution::with_scopes` and `HeaderInjectionEngine` scope enforcement.
   - `net/filter.rs`: `EgressFilterEngine` unifying budget check (`429`), policy + DNS-rebinding (`403`/`502`), action authorization (`403`), HITL payload approval (`403`), and header/body secret injection/substitution.
   - Keep `net/egress.rs` focused on `EgressProxyConfig`, `EgressProxyServer::start_with_config`, `EgressProxyServer::start` (delegating), socket timeouts (`30s` header, `60s` upstream, `300s` tunnel idle), `Semaphore(512)`, and `CONNECT` HITL support (preserving PR #4 block when token budget or secrets active).
   - TDD tests: invalid port errors (`unwrap_or` removal), URI-vs-Host mismatch, hex/decimal/IPv6-mapped loopback & RFC1918 blocking when `allow_hosts` is empty, `"localhost"` explicit allowance vs cloud metadata rejection, `CONNECT` HITL hold & approval/denial, socket timeout behavior.

3. **Cross-process HITL `ApprovalStore` & `PingoraEgressProxy` convergence**
   - `net/approval.rs`: unique `appr_<ts>_<pid>_<seq>` IDs, `validate_identifier` enforcement in `cli_decide`/`decide`/`verify_payload`, `0o700`/`0o600` atomic writes, `decisions/<id>.json` watcher (`100ms`) in `submit_with_payload`.
   - `net/pingora.rs`: converge on `EgressFilterEngine`; prefer `uri.host()` + enforce `Host` consistency; return verified `SocketAddr` from `resolve_and_verify` to `upstream_peer`; enforce `check_action_authorized` across URI/headers/body; buffer body up to `1 MiB` for `submit_with_payload` / `verify_payload` tamper protection before releasing request; cleanly reject `CONNECT` (`405`/`403`).
   - TDD tests: cross-process `cli_decide` wakeup unblocking `submit_with_payload`, traversal ID rejection, unique ID across instances, Pingora host mismatch rejection, Pingora SSRF loopback peer rejection, Pingora unauthorized action rejection & HITL payload digest mismatch rejection.

---

## Phase 2: VM Containment, `CapabilityPolicy`, Runner Sandboxing & CLI

4. **Plaintext secret removal & `RunnerConfig` schema (`types.rs`, `net/mod.rs`)**
   - Add `#[serde(default)] pub secret_keys: Vec<String>` and `#[serde(default)] pub capability_policy: Option<CapabilityPolicy>` to `RunnerConfig`.
   - Keep `#[serde(default, skip_serializing)] pub secrets: Vec<(String, String)>` for legacy deserialization compatibility; populate `secret_keys` only on write.
   - Update `inspect_microvm_network` (`net/mod.rs`) and `StateManager::snapshot` (`state/snapshot.rs`).
   - TDD test: serialized `runner_config.json` never contains plaintext secret values while preserving secret key names and legacy JSON deserialization.

5. **Wire security pipeline into `MicroVmBuilder` & split `vm/lifecycle.rs`**
   - Split `vm/lifecycle.rs` into `vm/rootfs_prep.rs`, `vm/net_prep.rs`, `vm/runner_exec.rs` + thin `vm/lifecycle.rs` coordinator.
   - Add builder methods `.credential_scope`, `.scope_authorizer`, `.header_injection`, `.capability_policy`.
   - Wire `HeaderInjectionEngine`, `ScopeAuthorizer`, `ApprovalPolicy`, `ApprovalStore` into `EgressProxyServer::start_with_config`.
   - Enforce `validate_identifier` on `instance_id`, `sanitize_tar_path` + `ensure_no_symlink_parents` on `file_mounts`, and `parse_size_to_bytes` on `shm_size`.
   - TDD tests: `file_mounts` `../` & symlink traversal rejection, invalid `shm_size` rejection, invalid `instance_id` rejection, live wired proxy blocking unauthorized secret mutation and holding HITL requests.

6. **Enforce `CapabilityPolicy`, harden `exec_in_guest_rootfs`, & fail-closed `containerd-shim-krun`**
   - `capability/mod.rs`: lexical path normalization in `authorize_fs` so `/workspace/../etc/shadow` is caught by denied paths.
   - `vm/` + `exec.rs` + `state/mod.rs`: enforce `authorize_network` (forcing `no_network`), `authorize_exec` on unwrapped commands + `exec_in_microvm`, `authorize_fs` on host file injections (`file_mounts`, `copy_into`, `copy_from`), `authorize_state_mutation` on `resize` / `snapshot` (while keeping `delete` / `cro rm` permitted).
   - `exec.rs`: add `#[serde(default)] pub allow_host_path: bool` to `ExecRequest`, contain `program`/`workdir` inside `rootfs_path`, call `env_clear()`.
   - `containerd-shim-krun/src/service.rs`: return explicit `Err` when neither `vsock-exec.sock` nor `agent.port` exists instead of running on host.
   - TDD tests for lexical `..` bypass failure, `CapabilityPolicy` runtime denials, `exec_in_guest_rootfs` env clearing & host path opt-in gate, and shim fail-closed behavior.

7. **`microvm-runner` fail-closed Linux & macOS OS sandboxing (`microvm-runner/src/sandbox.rs`)**
   - Common (`cfg.sandbox`): canonicalize/verify root, virtiofs, disks, boot paths; set `RLIMIT_CORE = 0`.
   - Linux: fail closed (`return Err`) on `PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0`, separated RO/RW Landlock rules (`ABI >= 1`), and pure-Rust Seccomp BPF filter (`x86_64` / `aarch64`) for dangerous syscalls.
   - macOS: FFI `sandbox_init` + `sandbox_free_error`, build strict `(version 1) (deny default)` Seatbelt SBPL profile from `RunnerConfig` paths & network setting, verify `Hypervisor.framework` compatibility empirically, and test Seatbelt denial in a forked child process.

8. **CLI hardening (`microvm-cli`)**
   - `commands/sandbox.rs`: validate `--repo` / `--cherry-pick`, quote via env vars with `--`, drop global `safe.directory '*'`, wire `VaultResolver`, `default_deny(true)`, `hardened_agent_sandbox()`, `--capability-policy`.
   - `commands/network.rs`: validate `Test` target strictly.
   - `commands/run.rs` / `commands/domain.rs`: add `--capability-policy` on `run`, default `domain` bind to `127.0.0.1` with explicit warning on `0.0.0.0`.
   - TDD tests for git flag/shell injection rejection and network test target rejection.

---

## Phase 3: OCI, State Unification, Compose, Domain Router & WebUI

9. **OCI Client Auth & Timeouts (`oci/auth.rs`, `oci/client.rs`)**
   - Extract `oci/auth.rs`; require `https://` for `Www-Authenticate` `realm` (except `localhost` / `127.0.0.1`) + SSRF IP rejection; replace `.unwrap()` in `auth_headers` with error handling; set `30s` connect & `300s` request timeouts on `reqwest::Client`.
   - Verify multi-arch child manifest SHA-256 against `chosen_digest` if not already covered cleanly.
   - TDD tests using local mock HTTP server / helper unit tests.

10. **State Unification & Compose Hardening (`state/store.rs`, `state/mod.rs`, `compose/project.rs`)**
    - Add `COMPOSE_TABLE` to `RedbStore` + one-time migration from `compose/*/project_state.json`.
    - Make `StateManager` `redb`-canonical (no split-brain dual writes; `prune` queries `redb` rather than checking `.json` absence; clean legacy JSON after migration).
    - `compose/project.rs`: resolve secrets with `VaultResolver`, validate relative volume paths & VirtioFS tags, reject unknown `network_mode`, persist via `RedbStore`.
    - TDD tests for `COMPOSE_TABLE` roundtrip/migration, `prune` preserving active `redb` instances, Compose path escape & invalid network rejection.

11. **Domain Router Hardening & Split (`domain/discovery.rs`, `domain/html.rs`, `domain/router.rs`)**
    - Split discovery (reading `RedbStore` + legacy fallback) and HTML dashboard rendering into `discovery.rs` and `html.rs`.
    - Default `bind_addr` to `"127.0.0.1"`, validate `Host` header, add `10s` connect and `300s` idle timeouts.
    - TDD tests for default loopback bind, `redb` Compose discovery, invalid `Host` rejection, and buffered POST forwarding.

12. **WebUI XSS & Event Delegation (`webui/app.js`)**
    - Escape `&`, `<`, `>`, `"`, `'` in `escapeHtml`; apply to all dynamic fields in `renderApprovals()` and `renderHistory()`; replace inline `onclick` with `data-approval-id` delegated click listeners.
    - Verify via Node script testing DOM string escaping and JS syntax (`node --check`).

---

## Phase 4: Verification & Whole-Branch Review

13. Run full workspace & SDK verification:
    - `cargo fmt --all --check`
    - `cargo clippy --workspace --all-targets -- -D warnings`
    - `cargo test --workspace`
    - `sdks/elixir` (`mix test`), `sdks/python`, `sdks/go`, `sdks/typescript`, `webui/app.js` check.
14. Dispatch fresh reviewer subagent on full `origin/main..HEAD` diff, fix any findings with TDD, re-verify everything green, and summarize for the user.
