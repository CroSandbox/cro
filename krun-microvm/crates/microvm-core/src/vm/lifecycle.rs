// Copyright 2026, libkrun-sdk authors.
// SPDX-License-Identifier: Apache-2.0

use super::builder::MicroVmBuilder;
use super::runtime::MicroVm;
use crate::preflight::Preflight;
use crate::types::BootPayload;
use anyhow::{bail, Result};
use std::path::{Path, PathBuf};

pub(crate) static INSTANCE_COUNTER: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

impl MicroVmBuilder {
    /// Resolves the effective base data directory for the microVM.
    pub(crate) fn resolve_data_dir(&self) -> PathBuf {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        self.data_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from(home).join(".cache/krun-microvm"))
    }

    /// Runs host virtualization and system preflight checks if enabled.
    pub(crate) fn run_preflight(&self, data_dir: &Path) -> Result<()> {
        let host_ports: Vec<u16> = self.port_forwards.iter().map(|p| p.host).collect();
        let reports = Preflight::run_all(&host_ports, data_dir);
        for r in &reports {
            if !r.passed {
                bail!("Preflight check '{}' failed: {}", r.name, r.message);
            }
        }
        Ok(())
    }

    /// Generates a globally unique instance ID and resolves instance directories.
    pub(crate) fn generate_instance(&self, data_dir: &Path) -> Result<(String, PathBuf, PathBuf)> {
        let instance_id = if let Some(ref custom_id) = self.instance_id {
            crate::security::validate_identifier(custom_id, 64)?;
            custom_id.clone()
        } else {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
            let millis = now.as_millis();
            let nanos = now.subsec_nanos();
            let counter = INSTANCE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            format!("vm-{millis}-{nanos:06}-{counter:03}")
        };
        let instance_dir = data_dir.join("instances").join(&instance_id);
        let instance_rootfs = instance_dir.join("rootfs");
        Ok((instance_id, instance_dir, instance_rootfs))
    }

    /// Pulls the image (if not cached), creates a CoW rootfs snapshot, prepares `.krun_config.json`,
    /// and spawns the microVM runner subprocess.
    pub async fn run(self) -> Result<MicroVm> {
        let data_dir = self.resolve_data_dir();
        if self.perform_preflight {
            self.run_preflight(&data_dir)?;
        }

        let is_direct_boot = matches!(
            self.boot_payload,
            Some(BootPayload::Kernel(_))
                | Some(BootPayload::Firmware(_))
                | Some(BootPayload::Unikernel(_))
        );

        let (instance_id, instance_dir, instance_rootfs) = self.generate_instance(&data_dir)?;
        self.prepare_rootfs(&instance_id, &instance_rootfs, &data_dir, is_direct_boot)
            .await?;

        let final_virtiofs_mounts = self
            .prepare_virtiofs_mounts(&instance_dir, &instance_rootfs, &data_dir)
            .await?;

        let (guest_hostname, egress_proxy, proxy_port, final_net_sock_path) = self
            .configure_networking(&instance_id, &instance_dir, &instance_rootfs)
            .await?;

        let final_boot_payload = self.prepare_boot_payload(&instance_dir);

        let final_console_log = if self.detach {
            Some(
                self.console_log_path
                    .clone()
                    .unwrap_or_else(|| instance_dir.join("console.log")),
            )
        } else {
            self.console_log_path.clone()
        };

        let (runner_binary, runner_cfg_path, supervisor_sock) = self.prepare_runner_config(
            &instance_dir,
            &instance_rootfs,
            final_boot_payload,
            final_net_sock_path,
            final_virtiofs_mounts,
            final_console_log.clone(),
            proxy_port,
            guest_hostname,
        )?;

        let (child, raw_guard) = self.spawn_runner_process(
            &runner_binary,
            &runner_cfg_path,
            final_console_log.as_deref(),
        )?;

        self.wait_supervisor_ready(
            child,
            &supervisor_sock,
            &instance_id,
            &instance_dir,
            &data_dir,
            raw_guard,
            egress_proxy,
        )
        .await
    }
}
