# Documentation

This directory holds architecture, security, and design documentation for **cro**.

## Architecture & Security Guides

- [CACHE-ARCHITECTURE.md](CACHE-ARCHITECTURE.md) — OCI image caching, publication lifecycle, and manifest layout.
- [ISOLATED-BUILDS.md](ISOLATED-BUILDS.md) — Native microVM isolation for build `RUN` steps and filesystem output hashing.
- [SECURITY-HARDENING.md](SECURITY-HARDENING.md) — Sandboxing, egress filtering, SSRF defenses, and host containment controls.

## Repository Layout

```text
.
├── install.sh              # Symlink to krun-microvm/install.sh
├── Makefile                # Top-level build, test, install, uninstall, and submodule targets
├── docs/                   # Architecture & security documentation (this directory)
├── examples/               # Top-level YAML compose & Kubernetes examples
├── tests/                  # Isolated installer and build-VM integration tests
├── webui/                  # Browser UI assets
├── krun-microvm/           # Rust workspace
│   ├── crates/
│   │   ├── krun-sys/             # Safe Rust bindings, compat fallbacks, and stub for libkrun
│   │   ├── libgvproxy-sys/       # CGO FFI bridge to gvisor-tap-vsock (gvproxy)
│   │   ├── microvm-core/         # OCI, CoW rootfs, networking, egress proxy, builder, serve, state
│   │   ├── microvm-runner/       # Sandboxed hypervisor supervisor process
│   │   ├── microvm-cli/          # `cro` / `microvm` CLI and ratatui cockpit UI
│   │   ├── containerd-shim-krun/ # containerd v2 runtime shim
│   │   └── krun-operator/        # Kubernetes operator (kube-rs)
│   ├── sdks/               # Elixir, Go, Python, and TypeScript SDKs
│   ├── k8s/                # Kubernetes manifests & setup guide
│   ├── examples/           # Rust, Python, and YAML examples
│   └── install.sh          # Cross-platform installer & uninstaller
├── libkrun/                # Git submodule: libkrun hypervisor library
└── libkrunfw/              # Git submodule: minimal Linux kernel firmware payload
```

## Subdirectories

- `adr/` — Reserved for Architecture Decision Records.
- `superpowers/` — Design specs and implementation plans.
