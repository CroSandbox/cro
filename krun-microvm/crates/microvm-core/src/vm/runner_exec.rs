// Copyright 2026, libkrun-sdk authors.
// SPDX-License-Identifier: Apache-2.0

use super::builder::MicroVmBuilder;
use super::runtime::{ensure_runner_signed, find_runner_binary, MicroVm};
use crate::state::{StateManager, VmState, VmStatus};
use crate::tty::RawModeGuard;
use crate::types::{BootPayload, RunnerConfig, VirtioFsMount};
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::process::{Child, Command};

impl MicroVmBuilder {
    /// Prepares kernel payload transparently compressing raw AArch64 payloads on macOS Apple Silicon.
    pub(crate) fn prepare_boot_payload(
        &self,
        #[cfg_attr(
            not(all(target_os = "macos", target_arch = "aarch64")),
            allow(unused_variables)
        )]
        instance_dir: &Path,
    ) -> Option<BootPayload> {
        #[cfg_attr(
            not(all(target_os = "macos", target_arch = "aarch64")),
            allow(unused_mut)
        )]
        let mut final_boot_payload = self.boot_payload.clone();
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        if let Some(BootPayload::Kernel(ref mut k)) = final_boot_payload {
            let is_gz = if let Ok(mut f) = std::fs::File::open(&k.kernel_path) {
                use std::io::Read;
                let mut magic = [0u8; 2];
                f.read_exact(&mut magic).is_ok() && magic == [0x1f, 0x8b]
            } else {
                false
            };

            if !is_gz {
                let compressed_path = instance_dir.join("kernel_payload.gz");
                if let Ok(mut src) = std::fs::File::open(&k.kernel_path) {
                    if let Ok(dst) = std::fs::File::create(&compressed_path) {
                        use flate2::write::GzEncoder;
                        use flate2::Compression;
                        let mut enc = GzEncoder::new(dst, Compression::fast());
                        if std::io::copy(&mut src, &mut enc).is_ok() && enc.finish().is_ok() {
                            k.kernel_path = compressed_path;
                            k.kernel_format = krun_sys::kernel_formats::KRUN_KERNEL_FORMAT_PE_GZ;
                        }
                    }
                }
            } else {
                k.kernel_format = krun_sys::kernel_formats::KRUN_KERNEL_FORMAT_PE_GZ;
            }
        }
        final_boot_payload
    }

    /// Generates runner configuration JSON and locates the signed runner binary.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_runner_config(
        &self,
        instance_dir: &Path,
        instance_rootfs: &Path,
        final_boot_payload: Option<BootPayload>,
        final_net_sock_path: Option<String>,
        final_virtiofs_mounts: Vec<VirtioFsMount>,
        final_console_log: Option<PathBuf>,
        proxy_port: Option<u16>,
        guest_hostname: String,
    ) -> Result<(PathBuf, PathBuf, PathBuf)> {
        let runner_binary = match &self.runner_path {
            Some(p) => {
                ensure_runner_signed(p)?;
                p.clone()
            }
            None => find_runner_binary()?,
        };

        let supervisor_sock = instance_dir.join("supervisor.sock");
        let runner_cfg = RunnerConfig {
            root_path: instance_rootfs.to_path_buf(),
            num_vcpus: self.vcpus,
            ram_mib: self.ram_mib,
            boot_payload: final_boot_payload,
            disks: self.disks.clone(),
            port_forwards: self.port_forwards.clone(),
            net_sock_path: final_net_sock_path,
            virtiofs_mounts: final_virtiofs_mounts,
            vsock_ports: self.vsock_ports.clone(),
            console_log_path: final_console_log,
            log_level: self.log_level,
            interactive: self.interactive,
            tty: self.tty,
            no_network: self.no_network
                || self
                    .capability_policy
                    .as_ref()
                    .is_some_and(|cap| cap.authorize_network().is_err()),
            gvproxy: self.network_mode.is_gvproxy(),
            netns: self.network_mode.netns_path().map(|p| p.to_path_buf()),
            rlimits: self.rlimits.clone(),
            detach: self.detach,
            dax_window_size_bytes: self.dax_window_size,
            image_acceleration: self.image_acceleration.clone(),
            gpu: self.gpu,
            gpu_shm_size_bytes: self.gpu_shm_size,
            gpu_flags: self.gpu_flags,
            sandbox: self.sandbox,
            allow_hosts: self.allow_hosts.clone(),
            secrets: Vec::new(),
            secret_keys: self.secrets.iter().map(|(k, _)| k.clone()).collect(),
            capability_policy: self.capability_policy.clone(),
            max_tokens: self.max_tokens,
            proxy_port,
            mac_address: self.mac_address.clone(),
            mtu: self.mtu,
            dns_servers: self.dns_servers.clone(),
            hostname: Some(guest_hostname),
            supervisor_sock_path: Some(supervisor_sock.clone()),
            fs_overlays: self.fs_overlays.clone(),
            smbios_oem_strings: self.smbios_oem_strings.clone(),
            balloon_reporting_mode: self.balloon_reporting_mode,
            tee_config_file: self.tee_config_file.clone(),
        };

        let runner_cfg_path = instance_dir.join("runner_config.json");
        let cfg_json = serde_json::to_string_pretty(&runner_cfg)?;
        crate::security::atomic_write_private(&runner_cfg_path, cfg_json.as_bytes())?;

        Ok((runner_binary, runner_cfg_path, supervisor_sock))
    }

    /// Spawns the microVM runner child process with configured I/O and process credentials.
    pub(crate) fn spawn_runner_process(
        &self,
        runner_binary: &Path,
        runner_cfg_path: &Path,
        final_console_log: Option<&Path>,
    ) -> Result<(Child, Option<RawModeGuard>)> {
        tracing::info!("Spawning microvm runner (PID isolated)...");

        let mut cmd = Command::new(runner_binary);
        cmd.arg("--config").arg(runner_cfg_path);

        if self.detach {
            cmd.stdin(std::process::Stdio::null());
            if let Some(log_path) = final_console_log {
                if let Some(parent) = log_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let file = std::fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(log_path)?;
                let err_file = file.try_clone()?;
                cmd.stdout(file);
                cmd.stderr(err_file);
            } else {
                cmd.stdout(std::process::Stdio::null());
                cmd.stderr(std::process::Stdio::null());
            }

            #[cfg(unix)]
            unsafe {
                cmd.pre_exec(|| {
                    libc::setsid();
                    Ok(())
                });
            }
        } else {
            cmd.kill_on_drop(true);
            if self.interactive || self.tty {
                cmd.stdin(std::process::Stdio::inherit());
            } else {
                cmd.stdin(std::process::Stdio::null());
            }
            cmd.stdout(std::process::Stdio::inherit());
            cmd.stderr(std::process::Stdio::inherit());
        }

        let raw_guard = if self.tty && !self.detach {
            Some(RawModeGuard::new()?)
        } else {
            None
        };

        let child = cmd.spawn().with_context(|| {
            format!("Failed to spawn runner binary {}", runner_binary.display())
        })?;

        Ok((child, raw_guard))
    }

    /// Performs supervisor socket readiness handshake, registers VM instance state, and returns the running `MicroVm`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn wait_supervisor_ready(
        &self,
        mut child: Child,
        supervisor_sock: &Path,
        instance_id: &str,
        instance_dir: &Path,
        data_dir: &Path,
        raw_guard: Option<RawModeGuard>,
        egress_proxy: Option<crate::net::EgressProxyServer>,
    ) -> Result<MicroVm> {
        let connect_timeout = Duration::from_secs(3);
        let start_time = std::time::Instant::now();
        let mut supervisor_ready = false;
        while start_time.elapsed() < connect_timeout {
            if supervisor_sock.exists() {
                if let Ok(mut stream) = tokio::net::UnixStream::connect(supervisor_sock).await {
                    if let Ok(Ok(msg)) = tokio::time::timeout(
                        Duration::from_millis(500),
                        crate::protocol::read_frame_async(&mut stream),
                    )
                    .await
                    {
                        if matches!(msg.payload, crate::protocol::MessagePayload::Ready { .. }) {
                            supervisor_ready = true;
                            break;
                        }
                    }
                }
            }
            if let Ok(Some(status)) = child.try_wait() {
                if status.success() {
                    return self.finalize_vm(
                        child,
                        instance_id,
                        instance_dir,
                        data_dir,
                        supervisor_sock,
                        raw_guard,
                        egress_proxy,
                        VmStatus::Stopped,
                    );
                } else {
                    bail!("microvm-runner exited with error status: {status}");
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if !supervisor_ready {
            tracing::debug!(
                "Supervisor socket did not signal Ready within timeout; proceeding in fallback mode"
            );
        }

        self.finalize_vm(
            child,
            instance_id,
            instance_dir,
            data_dir,
            supervisor_sock,
            raw_guard,
            egress_proxy,
            VmStatus::Running,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_vm(
        &self,
        child: Child,
        instance_id: &str,
        instance_dir: &Path,
        data_dir: &Path,
        supervisor_sock: &Path,
        raw_guard: Option<RawModeGuard>,
        egress_proxy: Option<crate::net::EgressProxyServer>,
        status: VmStatus,
    ) -> Result<MicroVm> {
        let pid = child.id().unwrap_or(0);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let vm_state = VmState {
            id: instance_id.to_string(),
            pid,
            image: self.image.clone(),
            created_at: now,
            port_forwards: self.port_forwards.clone(),
            instance_dir: instance_dir.to_path_buf(),
            status,
            vcpus: Some(self.vcpus),
            memory_mib: Some(self.ram_mib),
        };
        if let Err(e) = StateManager::save(data_dir, &vm_state) {
            tracing::warn!(instance_id = %instance_id, error = %e, "Failed to persist VM state to state manager");
        }

        Ok(MicroVm {
            id: instance_id.to_string(),
            child,
            instance_dir: instance_dir.to_path_buf(),
            data_dir: data_dir.to_path_buf(),
            is_detached: self.detach,
            supervisor_sock: supervisor_sock.to_path_buf(),
            _raw_guard: raw_guard,
            _proxy: egress_proxy,
            _gvproxy: None,
        })
    }
}
