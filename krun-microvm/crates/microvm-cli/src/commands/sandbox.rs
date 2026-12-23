// Copyright 2026, libkrun-sdk authors.
// SPDX-License-Identifier: Apache-2.0

//! CLI handlers for AI agent sandboxing, cherry-picking, applying manifests, and unikernels.

use anyhow::{bail, Context, Result};
use microvm_core::compose::ComposeProject;
use microvm_core::{MicroVmBuilder, StateManager};
use std::path::PathBuf;

use crate::commands::compose::handle_compose_up;
use crate::utils::{
    cherry_pick_sandbox_to_host, default_data_dir, get_git_commits_between, get_git_head,
    parse_disk_arg, parse_secret_arg,
};

/// Validates a git repository URL or reference against empty values, control characters,
/// whitespace, shell metacharacters, and leading `-` git option injection.
pub fn validate_git_input(value: &str, field_name: &str) -> Result<()> {
    if value.is_empty() || value.len() > 1024 {
        anyhow::bail!("Invalid --{field_name} value: cannot be empty or exceed 1024 chars");
    }
    if value.starts_with('-') {
        anyhow::bail!(
            "Invalid --{field_name} value '{}': leading '-' is forbidden (git option injection defense)",
            value
        );
    }
    if value.bytes().any(|b| {
        b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(
                b,
                b';' | b'&' | b'|' | b'$' | b'`' | b'>' | b'<' | b'(' | b')' | b'\'' | b'"' | b'\\'
            )
    }) {
        anyhow::bail!(
            "Invalid --{field_name} value '{}': contains unsafe whitespace or shell characters",
            value
        );
    }
    Ok(())
}

/// Builds the sandbox startup git bootstrap script referencing validated inputs solely
/// through quoted environment variables (`$CRO_GIT_REPO`, `$CRO_CHERRY_PICK`).
pub fn build_sandbox_startup_script(
    has_repo: bool,
    has_cherry_pick: bool,
    cmd: &[String],
) -> String {
    let mut script_parts = Vec::new();
    script_parts.push(
        r#"if command -v git >/dev/null 2>&1; then
    [ -n "$GIT_AUTHOR_NAME" ] && git config --global user.name "$GIT_AUTHOR_NAME" 2>/dev/null || true
    [ -n "$GIT_AUTHOR_EMAIL" ] && git config --global user.email "$GIT_AUTHOR_EMAIL" 2>/dev/null || true
fi"#
        .to_string(),
    );

    if has_repo {
        script_parts.push(
            r#"if [ ! -d .git ]; then
    echo "📦 Cloning repository into workspace..."
    git clone -- "$CRO_GIT_REPO" .
fi"#
            .to_string(),
        );
    }

    if has_cherry_pick {
        script_parts.push(
            r#"if command -v git >/dev/null 2>&1 && [ -d .git ]; then
    echo "🍒 Cherry-picking commit in isolated sandbox..."
    if git -c safe.directory=/workspace cherry-pick -- "$CRO_CHERRY_PICK"; then
        echo "✅ Successfully cherry-picked commit in sandbox!"
    else
        echo "⚠️  git cherry-pick encountered conflicts. The sandbox is ready for inspection/resolution."
    fi
else
    echo "⚠️  Cannot cherry-pick: git is not installed or workspace is not a git repository."
fi"#
            .to_string(),
        );
    }

    if !cmd.is_empty() {
        let joined_cmd = cmd
            .iter()
            .map(|s| format!("'{}'", s.replace('\'', "'\\''")))
            .collect::<Vec<_>>()
            .join(" ");
        script_parts.push(format!("exec {joined_cmd}"));
    } else {
        script_parts.push("exec /bin/sh".to_string());
    }

    script_parts.join("\n")
}

/// Resolves the sandbox command: runs `cmd` directly with workdir `/workspace` when no git setup
/// is requested so `CapabilityPolicy::allowed_executables` does not require `/bin/sh`, falling back
/// to `/bin/sh -c` only when cloning/cherry-picking or launching a default interactive shell.
pub(crate) fn resolve_sandbox_cmd(
    has_repo: bool,
    has_cherry_pick: bool,
    cmd: &[String],
) -> Vec<String> {
    if !has_repo && !has_cherry_pick && !cmd.is_empty() {
        return cmd.to_vec();
    }
    let startup_script = build_sandbox_startup_script(has_repo, has_cherry_pick, cmd);
    vec!["/bin/sh".to_string(), "-c".to_string(), startup_script]
}

fn bind_agent_secret(
    builder: MicroVmBuilder,
    cli_secrets: &[String],
    env_key: &str,
) -> MicroVmBuilder {
    if let Ok(key) = std::env::var(env_key) {
        return builder.secret(env_key, &key);
    }
    let eq_prefix = format!("{env_key}=");
    if !cli_secrets
        .iter()
        .any(|s| s == env_key || s.starts_with(&eq_prefix))
    {
        eprintln!(
            "⚠️  {} not found in host environment. Agent may fail to authenticate.",
            env_key
        );
    }
    builder
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_sandbox(
    agent: String,
    workspace: PathBuf,
    repo: Option<String>,
    cherry_pick: Option<String>,
    apply_to_host: bool,
    image: String,
    cpus: u8,
    memory: u32,
    secrets: Vec<String>,
    allow_hosts: Vec<String>,
    default_deny: bool,
    max_tokens: Option<u64>,
    hitl: bool,
    gpu: bool,
    gpu_shm_size: Option<String>,
    shm_size: Option<String>,
    capability_policy: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    cmd: Vec<String>,
) -> Result<()> {
    let abs_ws = std::fs::canonicalize(&workspace).unwrap_or(workspace);
    println!(
        "🛡️  Initializing microVM Sandbox for AI Agent '{}'...",
        agent
    );
    println!("📁 Isolated Workspace: {}", abs_ws.display());

    let mut builder = MicroVmBuilder::new(&image)
        .cpus(cpus)
        .memory_mb(memory)
        .interactive(true)
        .tty(true)
        .workspace_cow(&abs_ws, "workspace")
        .workdir("/workspace");

    let effective_data_dir = data_dir.clone().unwrap_or_else(default_data_dir);
    if hitl {
        let approval_dir = effective_data_dir.join("approvals");
        let store = std::sync::Arc::new(
            microvm_core::net::ApprovalStore::new().with_storage_dir(&approval_dir),
        );
        builder = builder.hitl(true).approval_store(store);
        println!(
            "🔒 Human-in-the-Loop (HITL) Interception: ENABLED (review via 'cro approval list')"
        );
    }

    if let Some(ref dd) = data_dir {
        builder = builder.data_dir(dd.clone());
    }

    // Inject host git credentials so git operations (cherry-pick, commit) succeed
    let host_git_name = std::process::Command::new("git")
        .args(["config", "user.name"])
        .current_dir(&abs_ws)
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Sandbox Developer".to_string());

    let host_git_email = std::process::Command::new("git")
        .args(["config", "user.email"])
        .current_dir(&abs_ws)
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "developer@libkrun.local".to_string());

    builder = builder
        .env("GIT_AUTHOR_NAME", &host_git_name)
        .env("GIT_AUTHOR_EMAIL", &host_git_email)
        .env("GIT_COMMITTER_NAME", &host_git_name)
        .env("GIT_COMMITTER_EMAIL", &host_git_email);

    // Inject any explicit secrets passed via --secret
    for s in &secrets {
        let (k, v) = parse_secret_arg(s)?;
        builder = builder.secret(k, v);
    }

    // Configure AI Agent specific egress rules and environment
    match agent.to_lowercase().as_str() {
        "claude" => {
            builder = builder
                .allow_host("api.anthropic.com:443")
                .allow_host("cdn.anthropic.com:443")
                .allow_host("github.com:443")
                .allow_host("api.github.com:443")
                .allow_host("registry.npmjs.org:443");
            builder = bind_agent_secret(builder, &secrets, "ANTHROPIC_API_KEY");
        }
        "gemini" => {
            builder = builder
                .allow_host("generativelanguage.googleapis.com:443")
                .allow_host("github.com:443")
                .allow_host("api.github.com:443");
            builder = bind_agent_secret(builder, &secrets, "GEMINI_API_KEY");
        }
        "codex" | "openai" => {
            builder = builder
                .allow_host("api.openai.com:443")
                .allow_host("github.com:443")
                .allow_host("api.github.com:443");
            builder = bind_agent_secret(builder, &secrets, "OPENAI_API_KEY");
        }
        "deepseek" => {
            builder = builder
                .allow_host("api.deepseek.com:443")
                .allow_host("github.com:443")
                .allow_host("api.github.com:443");
            builder = bind_agent_secret(builder, &secrets, "DEEPSEEK_API_KEY");
        }
        "openrouter" => {
            builder = builder
                .allow_host("openrouter.ai:443")
                .allow_host("github.com:443")
                .allow_host("api.github.com:443");
            builder = bind_agent_secret(builder, &secrets, "OPENROUTER_API_KEY");
        }
        "groq" => {
            builder = builder
                .allow_host("api.groq.com:443")
                .allow_host("github.com:443")
                .allow_host("api.github.com:443");
            builder = bind_agent_secret(builder, &secrets, "GROQ_API_KEY");
        }
        "mistral" => {
            builder = builder
                .allow_host("api.mistral.ai:443")
                .allow_host("github.com:443")
                .allow_host("api.github.com:443");
            builder = bind_agent_secret(builder, &secrets, "MISTRAL_API_KEY");
        }
        _ => {
            builder = builder
                .allow_host("github.com:443")
                .allow_host("api.github.com:443");
        }
    }

    for host in &allow_hosts {
        builder = builder.allow_host(host);
    }

    // Agent sandboxes always run with an allowlist profile, so enable default-deny consistently.
    if default_deny || !allow_hosts.is_empty() || !agent.is_empty() {
        builder = builder.default_deny(true);
    }

    let resolved_cap_policy = if let Some(ref cap_path) = capability_policy {
        let cap_data = std::fs::read_to_string(cap_path).with_context(|| {
            format!(
                "Failed to read capability policy file '{}'",
                cap_path.display()
            )
        })?;
        serde_json::from_str::<microvm_core::CapabilityPolicy>(&cap_data).with_context(|| {
            format!(
                "Invalid JSON in capability policy file '{}'",
                cap_path.display()
            )
        })?
    } else {
        microvm_core::CapabilityPolicy::hardened_agent_sandbox()
    };
    let resolved_cmd = resolve_sandbox_cmd(repo.is_some(), cherry_pick.is_some(), &cmd);
    resolved_cap_policy.authorize_exec(&resolved_cmd)?;
    builder = builder.capability_policy(resolved_cap_policy);
    builder = builder.workdir("/workspace");

    if let Some(tokens) = max_tokens {
        builder = builder.max_tokens(tokens);
    }

    if gpu {
        builder = builder.gpu(true);
        if let Some(ref shm) = gpu_shm_size {
            let bytes = microvm_core::parse_size_to_bytes(shm)
                .context("Invalid --gpu-shm-size format (e.g. 2G, 512M)")?;
            builder = builder.gpu_shm_size(bytes);
        }
    }

    if let Some(ref shm) = shm_size {
        builder = builder.shm_size(shm);
    }

    if let Some(ref git_repo) = repo {
        validate_git_input(git_repo, "repo")?;
        builder = builder.env("CRO_GIT_REPO", git_repo);
    }

    if let Some(ref cp_ref) = cherry_pick {
        validate_git_input(cp_ref, "cherry-pick")?;
        builder = builder.env("CRO_CHERRY_PICK", cp_ref);
    }

    builder = builder.cmd(resolved_cmd);

    let mut vm = builder.run().await.context("Failed to start sandbox")?;
    let status = vm.wait().await?;
    println!("🛑 Sandbox session closed with status: {}", status);

    let base_dir = data_dir.unwrap_or_else(default_data_dir);
    let cow_ws = base_dir
        .join("instances")
        .join(vm.id())
        .join("workspaces")
        .join("workspace");

    if abs_ws.join(".git").exists() && cow_ws.join(".git").exists() {
        let host_head = get_git_head(&abs_ws);
        let sandbox_head = get_git_head(&cow_ws);

        if let (Some(ref h_head), Some(ref s_head)) = (&host_head, &sandbox_head) {
            if h_head != s_head {
                let commits = get_git_commits_between(&cow_ws, h_head, s_head);
                if !commits.is_empty() {
                    println!("\n📦 Sandbox produced {} new git commit(s):", commits.len());
                    for c in &commits {
                        println!("   • {c}");
                    }

                    if apply_to_host {
                        println!("🚀 Cherry-picking sandbox commit(s) to host workspace...");
                        match cherry_pick_sandbox_to_host(&cow_ws, &abs_ws, h_head, s_head) {
                            Ok(_) => {
                                println!(
                                    "✅ Successfully cherry-picked sandbox changes to host branch!"
                                )
                            }
                            Err(e) => eprintln!("⚠️ Failed to cherry-pick to host: {e}"),
                        }
                    } else {
                        println!("\n💡 Tip: To apply these commits to your host branch, run:");
                        println!("   microvm cherry-pick {}", vm.id());
                    }
                }
            }
        }
    }

    if status.code().unwrap_or(0) != 0 {
        std::process::exit(status.code().unwrap_or(0));
    }
    Ok(())
}

pub async fn handle_cherry_pick(
    id: String,
    workspace: PathBuf,
    data_dir: Option<PathBuf>,
) -> Result<()> {
    let base = data_dir.unwrap_or_else(default_data_dir);
    let abs_host_ws = std::fs::canonicalize(&workspace).unwrap_or(workspace);

    let vm = match StateManager::find(&base, &id)? {
        Some(v) => v,
        None => bail!("MicroVM instance '{}' not found in state", id),
    };

    let cow_ws = vm.instance_dir.join("workspaces").join("workspace");
    if !cow_ws.exists() {
        bail!(
            "No Copy-on-Write workspace found for microVM '{}' at {}",
            id,
            cow_ws.display()
        );
    }

    let host_head = get_git_head(&abs_host_ws)
        .context("Host workspace is not a valid git repository (no HEAD found)")?;
    let sandbox_head =
        get_git_head(&cow_ws).context("Sandbox workspace is not a valid git repository")?;

    if host_head == sandbox_head {
        println!(
            "No new commits in sandbox '{}' compared to host HEAD ({})",
            id,
            &host_head[..8.min(host_head.len())]
        );
        return Ok(());
    }

    let commits = get_git_commits_between(&cow_ws, &host_head, &sandbox_head);
    println!(
        "🍒 Cherry-picking {} commit(s) from sandbox '{}' to host:",
        commits.len(),
        id
    );
    for c in &commits {
        println!("   • {c}");
    }

    cherry_pick_sandbox_to_host(&cow_ws, &abs_host_ws, &host_head, &sandbox_head)?;
    println!("✅ Successfully cherry-picked sandbox commits to host workspace!");
    Ok(())
}

pub async fn handle_apply(file: PathBuf, detach: bool, data_dir: Option<PathBuf>) -> Result<()> {
    let base_data_dir = data_dir.unwrap_or_else(default_data_dir);
    if !file.exists() {
        bail!("Manifest file '{}' does not exist", file.display());
    }
    let project = ComposeProject::load(&file, Some(base_data_dir.clone()))?;
    handle_compose_up(&project, &file, &base_data_dir, detach, &[]).await?;
    Ok(())
}

pub async fn handle_unikernel(
    kernel: PathBuf,
    cpus: u8,
    memory: u32,
    cmdline: Option<String>,
    disks: Vec<String>,
    data_dir: Option<PathBuf>,
) -> Result<()> {
    let mut builder = MicroVmBuilder::new("")
        .cpus(cpus)
        .memory_mb(memory)
        .unikernel(kernel, cmdline)
        .interactive(true)
        .tty(true);

    if let Some(dd) = data_dir {
        builder = builder.data_dir(dd);
    }

    for (i, d) in disks.iter().enumerate() {
        let (id, path, ro) = parse_disk_arg(d, i);
        builder = builder.disk(id, path, ro);
    }

    println!(
        "🚀 Launching unikernel in microVM ({} vCPUs, {} MiB RAM)...",
        cpus, memory
    );
    let mut vm = builder.run().await.context("Failed to boot unikernel")?;
    let status = vm.wait().await?;
    println!("🛑 Unikernel exited with status: {}", status);
    if status.code().unwrap_or(0) != 0 {
        std::process::exit(status.code().unwrap_or(0));
    }
    Ok(())
}
