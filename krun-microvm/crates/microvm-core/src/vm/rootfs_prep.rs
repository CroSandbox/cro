// Copyright 2026, libkrun-sdk authors.
// SPDX-License-Identifier: Apache-2.0

use super::builder::MicroVmBuilder;
use crate::config::KrunConfig;
use crate::oci::{ImageReference, OciClient};
use crate::rootfs::clone_rootfs;
use crate::types::VirtioFsMount;
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

fn parse_validated_shm_bytes(raw_opt: Option<&str>) -> Result<u64> {
    let Some(raw_size) = raw_opt else {
        return Ok(64 * 1024 * 1024);
    };
    let trimmed = raw_size.trim();
    if trimmed.is_empty()
        || !trimmed.chars().next().is_some_and(|c| c.is_ascii_digit())
        || !trimmed.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        bail!(
            "Invalid shm_size '{}': expected positive integer with optional unit (e.g. '64m', '1g')",
            raw_size
        );
    }
    let bytes = crate::config::parse_size_to_bytes(trimmed)?;
    if bytes == 0 {
        bail!("shm_size must be greater than 0");
    }
    Ok(bytes)
}

impl MicroVmBuilder {
    /// Resolves rootfs layers, performs CoW cloning, injects single-file mounts, and writes krun config.
    pub(crate) async fn prepare_rootfs(
        &self,
        instance_id: &str,
        instance_rootfs: &Path,
        data_dir: &Path,
        is_direct_boot: bool,
    ) -> Result<()> {
        if let Some(ref cap) = self.capability_policy {
            if let Some(ref cmd_ov) = self.cmd_override {
                if !cmd_ov.is_empty() {
                    cap.authorize_exec(cmd_ov)?;
                }
            }
        }
        if is_direct_boot {
            let _ = fs::create_dir_all(instance_rootfs);
            return Ok(());
        }

        // Resolve rootfs (from bundle, local OCI layout, or OCI client pull)
        let (cached_rootfs, oci_config) = if let Some(ref custom_rootfs) = self.rootfs_override {
            let empty_cfg = crate::config::OciConfig {
                entrypoint: Vec::new(),
                cmd: Vec::new(),
                env: Vec::new(),
                working_dir: None,
                user: None,
            };
            (custom_rootfs.clone(), empty_cfg)
        } else {
            let reference = ImageReference::parse(&self.image)?;
            if reference.is_local_layout {
                let layout_path = reference
                    .layout_path
                    .as_ref()
                    .context("Local OCI layout path missing in ImageReference")?;
                tracing::info!(
                    "Loading image from local OCI layout at {} (tag: {})...",
                    layout_path.display(),
                    reference.tag
                );
                crate::oci::OciLayout::load(layout_path, Some(&reference.tag), data_dir)?
            } else {
                let oci_client = OciClient::new();
                tracing::info!(
                    "Ensuring image '{}' is ready...",
                    reference.canonical_name()
                );
                oci_client.pull_and_unpack(&reference, data_dir).await?
            }
        };

        if !instance_rootfs.exists() {
            tracing::info!("Cloning rootfs to instance {} (CoW)...", instance_id);
            clone_rootfs(&cached_rootfs, instance_rootfs)
                .context("Failed to perform CoW clone of rootfs")?;
        } else {
            tracing::info!("Reusing existing rootfs for instance {}...", instance_id);
        }

        // Inject single-file mounts with traversal, symlink, and CapabilityPolicy checks
        for (src, dest) in &self.file_mounts {
            if let Some(ref cap) = self.capability_policy {
                cap.authorize_fs(dest, crate::capability::FsAccessMode::Write)?;
            }
            let target_path =
                crate::rootfs::tar_security::sanitize_tar_path(instance_rootfs, dest)?;
            crate::rootfs::tar_security::ensure_no_symlink_parents(instance_rootfs, &target_path)?;
            if target_path.is_symlink() {
                bail!(
                    "Security violation: file_mount destination '{}' is a symlink",
                    dest.display()
                );
            }
            if let Some(parent) = target_path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(src, &target_path).with_context(|| {
                format!(
                    "Failed to copy file mount from {} to {}",
                    src.display(),
                    target_path.display()
                )
            })?;
            tracing::debug!(
                "Injected file mount {} -> {}",
                src.display(),
                target_path.display()
            );
        }

        let mut final_cmd = oci_config.resolve_cmd(self.cmd_override.clone());
        if let Some(first) = final_cmd.first_mut() {
            if !first.starts_with('/') {
                let search_paths = [
                    "/usr/local/sbin",
                    "/usr/local/bin",
                    "/usr/sbin",
                    "/usr/bin",
                    "/sbin",
                    "/bin",
                ];
                for sp in search_paths {
                    let rel = sp.trim_start_matches('/');
                    let candidate = instance_rootfs.join(rel).join(&first);
                    if candidate.exists() {
                        *first = format!("{sp}/{first}");
                        break;
                    }
                }
            }
        }

        if !final_cmd.is_empty() {
            if let Some(ref cap) = self.capability_policy {
                cap.authorize_exec(&final_cmd)?;
            }
        }

        // Guarantee /tmp & /var/tmp sticky permissions (0o1777)
        for tmp_rel in &["tmp", "var/tmp"] {
            let p = instance_rootfs.join(tmp_rel);
            let _ = fs::create_dir_all(&p);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o1777));
            }
        }

        if !final_cmd.is_empty() {
            let shm_bytes = parse_validated_shm_bytes(self.shm_size.as_deref())?;
            let mut init_lines = Vec::new();
            init_lines.push("#!/bin/sh".to_string());
            init_lines.push(
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
                    .to_string(),
            );
            init_lines.push("chmod 1777 /tmp /var/tmp 2>/dev/null || true".to_string());
            init_lines.push("mkdir -p /dev/shm 2>/dev/null || true".to_string());
            init_lines.push(format!(
                "mount -t tmpfs -o rw,nosuid,nodev,mode=1777,size={shm_bytes} tmpfs /dev/shm 2>/dev/null || true"
            ));

            if self.network_mode.is_gvproxy() {
                init_lines.push("ip link set eth0 up 2>/dev/null || true".to_string());
                init_lines.push("(udhcpc -i eth0 -q -n -t 2 || (ip addr add 192.168.127.2/24 dev eth0 && ip route add default via 192.168.127.1)) 2>/dev/null || true".to_string());
            }

            init_lines.push("exec \"$@\"".to_string());
            init_lines.push("".to_string());

            let init_script = init_lines.join("\n");
            let script_path = instance_rootfs.join("krun-init.sh");
            let _ = fs::write(&script_path, init_script);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755));
            }
            final_cmd.insert(0, "/krun-init.sh".to_string());
        }

        let mut final_env = oci_config.env;
        final_env.extend(self.env_vars.clone());
        if self.network_mode.is_gvproxy() {
            final_env.push("KRUN_DHCP=1".to_string());
        }
        for (k, _) in &self.secrets {
            final_env.push(format!("{k}=krun-secret:{k}"));
        }
        let final_workdir = self.workdir.clone().or(oci_config.working_dir);

        let krun_cfg = KrunConfig::new(final_cmd, final_env, final_workdir);
        krun_cfg.write_to(instance_rootfs)?;
        Ok(())
    }

    /// Sets up VirtioFS mounts including OCI artifacts, CoW workspaces, and Nydus chunk cache.
    pub async fn prepare_virtiofs_mounts(
        &self,
        instance_dir: &Path,
        instance_rootfs: &Path,
        data_dir: &Path,
    ) -> Result<Vec<VirtioFsMount>> {
        let mut final_virtiofs_mounts = self.virtiofs_mounts.clone();

        if !self.artifacts.is_empty() {
            let oci_client = OciClient::new();
            for art in &self.artifacts {
                let art_ref = ImageReference::parse(&art.reference)?;
                tracing::info!(
                    "Ensuring OCI artifact '{}' is ready...",
                    art_ref.canonical_name()
                );
                let art_path = oci_client.pull_artifact(&art_ref, data_dir).await?;
                final_virtiofs_mounts.push(VirtioFsMount::new(
                    art.tag.clone(),
                    art_path,
                    art.read_only,
                ));
            }
        }

        if !self.models.is_empty() {
            let oci_client = OciClient::new();
            for (idx, m) in self.models.iter().enumerate() {
                let (host_model_dir, meta) = if Path::new(&m.reference).exists() {
                    let path = PathBuf::from(&m.reference);
                    let meta = crate::modelpack::ModelEngine::inspect_local_path(&path)?;
                    (path, meta)
                } else {
                    let model_ref = ImageReference::parse(&m.reference)?;
                    let model_path =
                        match crate::modelpack::ModelEngine::find_cached(&m.reference, data_dir)? {
                            Some(cached) => cached.path,
                            None => {
                                tracing::info!(
                                    "ModelPack '{}' not found in cache; pulling from registry...",
                                    model_ref.canonical_name()
                                );
                                oci_client.pull_model(&model_ref, data_dir).await?
                            }
                        };
                    let meta = crate::modelpack::ModelEngine::inspect_local_path(&model_path)?;
                    (model_path, meta)
                };

                let safe_name: String = meta
                    .name
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '_' {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect();
                let tag = format!("model_{safe_name}_{idx}");
                let guest_mount = m
                    .mount_path
                    .clone()
                    .unwrap_or_else(|| format!("/models/{}", meta.name));

                let dax_window = self.dax_window_size.unwrap_or_else(|| {
                    if meta.format == crate::modelpack::ModelFormat::Gguf
                        || meta.format == crate::modelpack::ModelFormat::Safetensors
                    {
                        let chunk = 256 * 1024 * 1024;
                        if meta.total_size > 0 {
                            (meta.total_size.div_ceil(chunk) * chunk).max(512 * 1024 * 1024)
                        } else {
                            2 * 1024 * 1024 * 1024
                        }
                    } else {
                        0
                    }
                });

                let mut virtio_mount = VirtioFsMount::new(tag.clone(), host_model_dir, true);
                if dax_window > 0 {
                    virtio_mount = virtio_mount.with_dax(dax_window);
                }
                final_virtiofs_mounts.push(virtio_mount);

                let tag_dir = instance_rootfs.join(&tag);
                let _ = fs::create_dir_all(&tag_dir);

                let clean_mount = guest_mount.trim_start_matches('/');
                let target_link = instance_rootfs.join(clean_mount);
                if let Some(parent) = target_link.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                #[cfg(unix)]
                {
                    if !target_link.exists() {
                        let _ = std::os::unix::fs::symlink(format!("/{}", tag), &target_link);
                    }
                }

                let krun_cfg_path = instance_rootfs.join(KrunConfig::FILE_NAME);
                if krun_cfg_path.exists() {
                    if let Ok(content) = fs::read(&krun_cfg_path) {
                        if let Ok(mut krun_cfg) = serde_json::from_slice::<KrunConfig>(&content) {
                            krun_cfg.env.push(format!("MODEL_NAME={}", meta.name));
                            krun_cfg.env.push(format!("MODEL_PATH={}", guest_mount));
                            krun_cfg.env.push(format!("MODEL_FORMAT={}", meta.format));
                            if let Some(ref arch) = meta.architecture {
                                krun_cfg.env.push(format!("MODEL_ARCHITECTURE={}", arch));
                            }
                            if let Some(ref prec) = meta.precision {
                                krun_cfg.env.push(format!("MODEL_PRECISION={}", prec));
                            }
                            let _ = krun_cfg.write_to(instance_rootfs);
                        }
                    }
                }
            }
        }

        for ws in &self.cow_workspaces {
            crate::security::validate_identifier(&ws.tag, 64)?;
            let cow_dir = instance_dir.join("workspaces").join(&ws.tag);
            tracing::info!(
                "Creating CoW workspace snapshot for '{}' at {}...",
                ws.tag,
                cow_dir.display()
            );
            clone_rootfs(&ws.host_path, &cow_dir).with_context(|| {
                format!(
                    "Failed to create CoW workspace snapshot for '{}'",
                    ws.host_path.display()
                )
            })?;
            final_virtiofs_mounts.push(VirtioFsMount::new(ws.tag.clone(), cow_dir, false));
        }

        if let Some(ref acc) = self.image_acceleration {
            if acc.lazy_load {
                let cache_dir = acc
                    .chunk_cache_dir
                    .clone()
                    .unwrap_or_else(|| data_dir.join("nydus-cache"));
                let _ = fs::create_dir_all(&cache_dir);
                tracing::info!(
                    "Configuring accelerated chunk cache at {} (format: {:?})...",
                    cache_dir.display(),
                    acc.format
                );
                let mut chunk_mount = VirtioFsMount::new("nydus-blobs", &cache_dir, true);
                if let Some(dax_bytes) = self.dax_window_size {
                    chunk_mount = chunk_mount.with_dax(dax_bytes);
                }
                final_virtiofs_mounts.push(chunk_mount);
            }
        }

        let rosetta_requested = self.rosetta
            || self
                .platform
                .as_deref()
                .map(|p| p.contains("amd64") || p.contains("x86_64"))
                .unwrap_or(false);

        if rosetta_requested {
            if let Some(rosetta_dir) = super::kernel::find_rosetta_path() {
                tracing::info!(
                    "Attaching Rosetta for Linux runtime from {}...",
                    rosetta_dir.display()
                );
                final_virtiofs_mounts.push(VirtioFsMount::new("rosetta", rosetta_dir, true));
            } else if self.rosetta {
                bail!("Rosetta for Linux is not installed on this host. On macOS, install with: softwareupdate --install-rosetta");
            }
        }

        for m in &final_virtiofs_mounts {
            if m.tag.is_empty()
                || !m
                    .tag
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                bail!(
                    "Invalid VirtioFS mount tag '{}'. Tags must be non-empty and alphanumeric",
                    m.tag
                );
            }
            let _ = fs::create_dir_all(instance_rootfs.join(&m.tag));
        }

        let script_path = instance_rootfs.join("krun-init.sh");
        if script_path.exists() {
            if let Ok(content) = fs::read_to_string(&script_path) {
                let mut mount_cmds = Vec::new();
                for m in &final_virtiofs_mounts {
                    let ro_flag = if m.read_only { "-o ro " } else { "" };
                    mount_cmds.push(format!("mkdir -p /{} 2>/dev/null || true", m.tag));
                    mount_cmds.push(format!(
                        "mount -t virtiofs {ro_flag}{} /{} 2>/dev/null || true",
                        m.tag, m.tag
                    ));
                }

                if final_virtiofs_mounts.iter().any(|m| m.tag == "rosetta") {
                    mount_cmds.push("if [ -f /rosetta/rosetta ]; then".to_string());
                    mount_cmds.push(
                        "  mkdir -p /proc/sys/fs/binfmt_misc 2>/dev/null || true".to_string(),
                    );
                    mount_cmds.push("  mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc 2>/dev/null || true".to_string());
                    mount_cmds
                        .push("  if [ -f /proc/sys/fs/binfmt_misc/register ]; then".to_string());
                    mount_cmds.push("    echo ':rosetta:M::\\x7fELF\\x02\\x01\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x02\\x00\\x3e\\x00:\\xff\\xff\\xff\\xff\\xff\\xfe\\xfe\\x00\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xfe\\xff\\xff\\xff:/rosetta/rosetta:CF' > /proc/sys/fs/binfmt_misc/register 2>/dev/null || true".to_string());
                    mount_cmds.push("  fi".to_string());
                    mount_cmds.push("fi".to_string());
                }

                if !mount_cmds.is_empty() {
                    let mount_block = mount_cmds.join("\n");
                    let updated = if content.contains("exec \"$@\"") {
                        content.replace("exec \"$@\"", &format!("{}\nexec \"$@\"", mount_block))
                    } else {
                        format!("{}\n{}", content, mount_block)
                    };
                    let _ = fs::write(&script_path, updated);
                }
            }
        }

        Ok(final_virtiofs_mounts)
    }
}
