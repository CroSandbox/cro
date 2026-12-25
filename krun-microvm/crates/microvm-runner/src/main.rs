use anyhow::{bail, Context, Result};
use krun_sys::KrunContext;
use microvm_core::types::RunnerConfig;
use std::process::ExitCode;

mod sandbox;
mod seccomp;
mod supervisor;
mod watchdog;

/// Ensures stdin (FD 0) is pollable by kqueue/epoll.
///
/// When stdin is not a TTY (daemon mode, redirected input, /dev/null), libkrun's
/// event loop will abort with an assertion failure on non-pollable descriptors.
/// We substitute stdin with the read-end of an internal pipe.
/// The write-end is intentionally kept open to prevent spurious EOF/READ_HANG_UP loops.
fn ensure_pollable_stdin() -> Result<()> {
    if unsafe { libc::isatty(0) } == 1 {
        return Ok(());
    }

    let mut fds = [0i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        bail!(
            "Failed to create non-pollable stdin fallback pipe: {}",
            std::io::Error::last_os_error()
        );
    }

    unsafe {
        if libc::dup2(fds[0], 0) < 0 {
            bail!(
                "Failed to redirect stdin to fallback pipe: {}",
                std::io::Error::last_os_error()
            );
        }
        libc::close(fds[0]);
    }

    // Keep write-end open in static atomic so kqueue never fires continuous EV_EOF/READ_HANG_UP
    static DUMMY_WRITE_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);
    DUMMY_WRITE_FD.store(fds[1], std::sync::atomic::Ordering::Relaxed);

    Ok(())
}

fn validate_config(cfg: &RunnerConfig) -> Result<()> {
    match cfg.boot_payload.as_ref() {
        Some(microvm_core::types::BootPayload::Kernel(k)) => {
            if !k.kernel_path.exists() {
                bail!("Kernel path does not exist: {}", k.kernel_path.display());
            }
        }
        Some(microvm_core::types::BootPayload::Firmware(f)) => {
            if !f.firmware_path.exists() {
                bail!(
                    "Firmware path does not exist: {}",
                    f.firmware_path.display()
                );
            }
        }
        Some(microvm_core::types::BootPayload::Unikernel(u)) => {
            if !u.kernel_path.exists() {
                bail!("Unikernel path does not exist: {}", u.kernel_path.display());
            }
        }
        Some(microvm_core::types::BootPayload::Oci) | None => {
            if !cfg.root_path.exists() {
                bail!("Root path does not exist: {}", cfg.root_path.display());
            }
            if !cfg.root_path.is_dir() {
                bail!("Root path is not a directory: {}", cfg.root_path.display());
            }
        }
    }
    if cfg.num_vcpus == 0 {
        bail!("num_vcpus must be > 0");
    }
    if cfg.ram_mib == 0 {
        bail!("ram_mib must be > 0");
    }
    for m in &cfg.virtiofs_mounts {
        if !m.path.exists() {
            bail!("VirtioFS host path does not exist: {}", m.path.display());
        }
    }
    for d in &cfg.disks {
        if !d.path.exists() {
            bail!("Block disk path does not exist: {}", d.path.display());
        }
    }
    Ok(())
}

fn run_vm(
    cfg: RunnerConfig,
    build_command: Option<microvm_core::config::KrunConfig>,
) -> Result<()> {
    validate_config(&cfg)?;
    if let Some(command) = build_command.as_ref() {
        validate_build_step(&cfg, command)?;
    }

    if let Some(level) = cfg.log_level {
        let _ = krun_sys::set_log_level(level);
    }

    let mut ctx = KrunContext::create().context("Failed to create libkrun context")?;

    let shutdown_efd = ctx.get_shutdown_eventfd().ok();
    let supervisor = match cfg.supervisor_sock_path.as_ref() {
        Some(p) => Some(supervisor::SupervisorServer::start(p, shutdown_efd)?),
        None => None,
    };

    // On Linux, if a CNI network namespace is specified, join it via setns prior to VM initialization
    #[cfg(target_os = "linux")]
    if let Some(ref netns_path) = cfg.netns {
        if netns_path.exists() {
            match std::fs::File::open(netns_path) {
                Ok(file) => {
                    use std::os::unix::io::AsRawFd;
                    unsafe {
                        if libc::setns(file.as_raw_fd(), libc::CLONE_NEWNET) != 0 {
                            eprintln!(
                                "[microvm-runner] Warning: setns to CNI netns {} failed: {}",
                                netns_path.display(),
                                std::io::Error::last_os_error()
                            );
                        } else {
                            eprintln!(
                                "[microvm-runner] Successfully joined CNI network namespace {}",
                                netns_path.display()
                            );
                        }
                    }
                }
                Err(e) => {
                    eprintln!(
                        "[microvm-runner] Warning: Failed to open CNI netns {}: {}",
                        netns_path.display(),
                        e
                    );
                }
            }
        }
    }

    ctx.set_vm_config(cfg.num_vcpus, cfg.ram_mib)
        .context("Failed to set VM resources")?;

    // Attach any configured block disk devices with multi-format and sync mode support
    for disk in &cfg.disks {
        let format = disk.format as u32;
        let sync_mode = disk.sync_mode as u32;
        if disk.parallel_reads || disk.read_pool_size.is_some() {
            ctx.add_disk4(
                &disk.id,
                &disk.path,
                format,
                disk.read_only,
                disk.direct_io,
                sync_mode,
                disk.parallel_reads,
                disk.read_pool_size.unwrap_or(0),
            )
            .with_context(|| {
                format!(
                    "Failed to add block disk '{}' with parallel reads (format: {:?}, sync: {:?}, pool: {:?})",
                    disk.id, disk.format, disk.sync_mode, disk.read_pool_size
                )
            })?;
        } else {
            ctx.add_disk3(
                &disk.id,
                &disk.path,
                format,
                disk.read_only,
                disk.direct_io,
                sync_mode,
            )
            .with_context(|| {
                format!(
                    "Failed to add block disk '{}' (format: {:?}, sync: {:?})",
                    disk.id, disk.format, disk.sync_mode
                )
            })?;
        }
    }

    // Configure boot payload: OCI Rootfs, Direct Kernel, UEFI Firmware, or Unikernel
    match cfg.boot_payload.as_ref() {
        Some(microvm_core::types::BootPayload::Kernel(k)) => {
            let cmdline = k.cmdline.as_deref().unwrap_or("console=ttyS0");
            ctx.set_kernel(
                &k.kernel_path,
                k.kernel_format,
                k.initramfs.as_deref(),
                Some(cmdline),
            )
            .context("Failed to configure direct kernel payload")?;
        }
        Some(microvm_core::types::BootPayload::Firmware(f)) => {
            ctx.set_firmware(&f.firmware_path)
                .context("Failed to configure UEFI firmware payload")?;
        }
        Some(microvm_core::types::BootPayload::Unikernel(u)) => {
            let cmdline = u.cmdline.as_deref();
            ctx.set_kernel(
                &u.kernel_path,
                krun_sys::kernel_formats::KRUN_KERNEL_FORMAT_ELF,
                None,
                cmdline,
            )
            .context("Failed to configure unikernel payload")?;
        }
        Some(microvm_core::types::BootPayload::Oci) | None => {
            ctx.set_root(&cfg.root_path)
                .context("Failed to set VM rootfs")?;
        }
    }

    if let Some(command) = build_command.as_ref() {
        // JSON init config preserves argv/env exactly; the legacy libkrun
        // kernel-command-line transport does not escape embedded quotes.
        command
            .write_to(&cfg.root_path)
            .context("Writing build VM init configuration")?;
        ctx.set_env(&[])
            .context("Clearing inherited guest environment")?;
    }

    // Configure optional resource limits (rlimits)
    if let Some(ref rlimits) = cfg.rlimits {
        ctx.set_rlimits(rlimits)
            .context("Failed to configure guest resource limits (rlimits)")?;
    }

    // Configure networking
    let _gvproxy = if cfg.no_network {
        // Air-gapped isolation: instruct libkrun to expose zero ports and disable network
        let empty_map: Vec<String> = Vec::new();
        ctx.set_port_map(&empty_map)
            .context("Failed to configure air-gapped port map")?;
        None
    } else if cfg.gvproxy {
        let sock_path = cfg
            .net_sock_path
            .clone()
            .unwrap_or_else(|| "/tmp/gvproxy.sock".to_string());
        eprintln!("[microvm-runner] Spawning in-runner gvproxy user-space network on {sock_path}");
        let mut gvproxy_cfg = microvm_core::net::GvproxyConfig::new(&sock_path);
        if let Some(ref mac) = cfg.mac_address {
            gvproxy_cfg.guest_mac = mac.clone();
        }
        if let Some(mtu) = cfg.mtu {
            gvproxy_cfg.mtu = mtu;
        }
        for pf in &cfg.port_forwards {
            gvproxy_cfg = gvproxy_cfg.add_forward(pf.host, pf.guest);
        }
        for host in &cfg.allow_hosts {
            gvproxy_cfg = gvproxy_cfg.allow_net(host);
        }
        if !cfg.dns_servers.is_empty() {
            gvproxy_cfg = gvproxy_cfg.dns_search_domains(cfg.dns_servers.clone());
        }
        let inst = gvproxy_cfg
            .start()
            .context("Failed to start gvproxy network in runner")?;
        let mac_bytes = cfg
            .mac_address
            .as_deref()
            .and_then(|m| microvm_core::net::parse_mac_address(m).ok());
        ctx.add_net_unixstream_with_mac(Some(&sock_path), None, mac_bytes)
            .context("Failed to add virtio-net unixstream for gvproxy")?;
        Some(inst)
    } else if let Some(ref sock_path) = cfg.net_sock_path {
        let mac_bytes = cfg
            .mac_address
            .as_deref()
            .and_then(|m| microvm_core::net::parse_mac_address(m).ok());
        ctx.add_net_unixstream_with_mac(Some(sock_path), None, mac_bytes)
            .context("Failed to add virtio-net unixstream")?;
        None
    } else if !cfg.port_forwards.is_empty() {
        // Use libkrun's built-in TSI with port mapping
        let mappings: Vec<String> = cfg
            .port_forwards
            .iter()
            .map(|pf| format!("{}:{}", pf.host, pf.guest))
            .collect();
        ctx.set_port_map(&mappings)
            .context("Failed to configure TSI port map")?;
        None
    } else {
        None
    };

    if let Some(ref acc) = cfg.image_acceleration {
        eprintln!(
            "[microvm-runner] Image Acceleration active: format={:?}, lazy_load={}, chunk_size={} KB",
            acc.format,
            acc.lazy_load,
            acc.chunk_size_bytes.unwrap_or(4 * 1024 * 1024) / 1024
        );
    }

    // Configure optional virtio-gpu (Metal on Apple Silicon, Venus/DRM on Linux)
    if cfg.gpu {
        use krun_sys::virgl_flags::*;
        let flags = cfg.gpu_flags.unwrap_or(
            VIRGLRENDERER_USE_EGL
                | VIRGLRENDERER_THREAD_SYNC
                | VIRGLRENDERER_USE_SURFACELESS
                | VIRGLRENDERER_VENUS
                | VIRGLRENDERER_DRM,
        );
        let shm_mb = cfg.gpu_shm_size_bytes.unwrap_or(0) / (1024 * 1024);
        eprintln!(
            "[microvm-runner] Enabling hardware-accelerated virtio-gpu (vRAM shm: {} MB, flags: 0x{:x})",
            shm_mb, flags
        );
        ctx.set_gpu_options(flags, cfg.gpu_shm_size_bytes)
            .context("Failed to configure virtio-gpu options")?;
    }

    // Configure virtio-fs directory shares with DAX support
    for mount in &cfg.virtiofs_mounts {
        let dax = mount
            .dax_window_size_bytes
            .or(cfg.dax_window_size_bytes)
            .unwrap_or(0);
        if dax > 0 {
            eprintln!(
                "[microvm-runner] Enabled VirtioFS DAX window for '{}' ({} MB)",
                mount.tag,
                dax / (1024 * 1024)
            );
        }
        if mount.cache_policy.is_some() || mount.permission_semantics.is_some() {
            let cache_policy = mount.cache_policy.unwrap_or_default().to_krun_sys();
            let perm = mount.permission_semantics.unwrap_or_default().to_krun_sys();
            ctx.add_virtiofs4(
                &mount.tag,
                &mount.path,
                dax,
                mount.read_only,
                cache_policy,
                perm,
            )
            .with_context(|| {
                format!(
                    "Failed to add virtiofs mount '{}' (cache: {:?}, permissions: {:?})",
                    mount.tag, mount.cache_policy, mount.permission_semantics
                )
            })?;
        } else {
            ctx.add_virtiofs3(&mount.tag, &mount.path, dax, mount.read_only)
                .with_context(|| format!("Failed to add virtiofs mount '{}'", mount.tag))?;
        }
    }

    // Configure balloon free page reporting mode if specified
    if let Some(mode) = cfg.balloon_reporting_mode {
        ctx.set_balloon_free_page_reporting_mode(mode.to_krun_sys())
            .with_context(|| {
                format!(
                    "Failed to set balloon free page reporting mode to {:?}",
                    mode
                )
            })?;
    }

    // Configure Trusted Execution Environment (TEE) if specified (fail-closed)
    if let Some(ref tee_path) = cfg.tee_config_file {
        ctx.set_tee_config_file(tee_path).with_context(|| {
            format!(
                "Failed to configure TEE from '{}' (ensure libkrun is built with TEE support)",
                tee_path.display()
            )
        })?;
    }

    // Configure in-memory virtual filesystem overlays
    for overlay in &cfg.fs_overlays {
        ctx.add_fs_overlay_file(
            &overlay.fs_tag,
            &overlay.path,
            &overlay.data,
            overlay.mode,
            overlay.one_shot,
        )
        .with_context(|| format!("Failed to add fs overlay file '{}'", overlay.path))?;
    }

    // Configure SMBIOS OEM strings if provided
    if !cfg.smbios_oem_strings.is_empty() {
        ctx.set_smbios_oem_strings(&cfg.smbios_oem_strings)
            .context("Failed to configure SMBIOS OEM strings")?;
    }

    // Configure optional console output logging
    if let Some(ref log_path) = cfg.console_log_path {
        ctx.set_console_output(log_path)
            .context("Failed to configure console output")?;
    }

    // Configure vsock ports
    for vp in &cfg.vsock_ports {
        ctx.add_vsock_port(vp.port, &vp.socket_path)
            .with_context(|| format!("Failed to add vsock port {}", vp.port))?;
    }

    // Ensure stdin is pollable on macOS/Linux to prevent kqueue/epoll assertion aborts
    ensure_pollable_stdin()?;

    // Install watchdog for hypervisor resilience (macOS SMP PSCI CPU_OFF panic)
    #[cfg(target_os = "macos")]
    if build_command.is_none() {
        watchdog::install();
    }

    // 7. Enforce zero-trust host sandboxing before entering hypervisor
    sandbox::apply_sandbox(&cfg)?;

    // Launch the VM.
    // The calling process becomes the VM supervisor until the guest halts.
    if let Some(ref s) = supervisor {
        s.emit_booted();
    }

    let res = ctx.start_enter().context("libkrun VM execution failed");
    if let Some(ref s) = supervisor {
        match &res {
            Ok(()) => s.emit_exited(0, "clean guest exit"),
            Err(e) => s.emit_failed(&format!("{e:#}"), "execution"),
        }
    }
    res?;

    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--build-step") {
        return run_build_step(&args);
    }
    if args.len() < 2 {
        eprintln!("Usage: microvm-runner --config <path-to-runner-config.json>");
        eprintln!("   or: microvm-runner <config-json>");
        eprintln!("\nHelper supervisor binary for krun-microvm.");
        eprintln!("This is spawned by microvm-core and should not be run directly.");
        return ExitCode::from(125);
    }

    let config_content = if (args[1] == "--config" || args[1] == "-c") && args.len() > 2 {
        match std::fs::read_to_string(&args[2]) {
            Ok(content) => content,
            Err(e) => {
                eprintln!(
                    "Error: Failed to read runner config file '{}': {e}",
                    args[2]
                );
                return ExitCode::from(125);
            }
        }
    } else if std::path::Path::new(&args[1]).exists() {
        match std::fs::read_to_string(&args[1]) {
            Ok(content) => content,
            Err(e) => {
                eprintln!(
                    "Error: Failed to read runner config file '{}': {e}",
                    args[1]
                );
                return ExitCode::from(125);
            }
        }
    } else {
        args[1].clone()
    };

    let config: RunnerConfig = match serde_json::from_str(&config_content) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: Failed to parse runner config JSON: {e}");
            return ExitCode::from(125);
        }
    };

    if let Err(e) = run_vm(config, None) {
        eprintln!("Error: {e:?}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

fn validate_build_step(
    cfg: &RunnerConfig,
    command: &microvm_core::config::KrunConfig,
) -> Result<()> {
    if krun_sys::USING_TEST_STUB {
        bail!("Isolated builds require native libkrun; the test stub cannot execute RUN");
    }
    if command.cmd.is_empty() || command.cmd[0].is_empty() {
        bail!("Empty build command");
    }
    if cfg.num_vcpus != 1
        || cfg.detach
        || !cfg.sandbox
        || cfg.gvproxy
        || cfg.boot_payload.is_some()
        || cfg.net_sock_path.is_some()
        || cfg.netns.is_some()
        || cfg.console_log_path.is_some()
        || cfg.supervisor_sock_path.is_some()
        || !cfg.virtiofs_mounts.is_empty()
        || !cfg.disks.is_empty()
        || !cfg.vsock_ports.is_empty()
        || !cfg.port_forwards.is_empty()
        || !cfg.fs_overlays.is_empty()
    {
        bail!("Build VM configuration cannot expose host mounts/devices/networking or detach");
    }
    Ok(())
}

fn run_build_step(args: &[String]) -> ExitCode {
    let result = (|| -> Result<()> {
        if args.len() != 3 {
            bail!("Usage: microvm-runner --build-step <request.json>");
        }
        let request: microvm_core::builder::BuildStepConfig =
            serde_json::from_slice(&std::fs::read(&args[2])?)
                .context("Parsing build VM request")?;
        run_vm(request.vm, Some(request.command))
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Isolated build VM failed: {error:#}");
            ExitCode::from(125)
        }
    }
}

#[cfg(test)]
mod build_tests {
    use super::*;
    use microvm_core::config::KrunConfig;

    fn config() -> RunnerConfig {
        serde_json::from_value(serde_json::json!({
            "root_path": "/tmp/build-root", "num_vcpus": 1, "ram_mib": 512,
        }))
        .unwrap()
    }

    #[test]
    fn test_stub_cannot_report_successful_build_execution() {
        let result = validate_build_step(
            &config(),
            &KrunConfig::new(vec!["/bin/true".into()], vec![], None),
        );
        assert_eq!(result.is_err(), krun_sys::USING_TEST_STUB);
    }

    #[test]
    fn build_mode_rejects_detach_and_unsandboxed_execution() {
        let command = KrunConfig::new(vec!["/bin/true".into()], vec![], None);
        let mut detached = config();
        detached.detach = true;
        assert!(validate_build_step(&detached, &command).is_err());
        let mut unsandboxed = config();
        unsandboxed.sandbox = false;
        assert!(validate_build_step(&unsandboxed, &command).is_err());
    }

    #[test]
    fn build_mode_rejects_additional_host_mounts() {
        let command = KrunConfig::new(vec!["/bin/true".into()], vec![], None);
        let mut config = config();
        config
            .virtiofs_mounts
            .push(microvm_core::types::VirtioFsMount::new("host", "/", false));
        assert!(validate_build_step(&config, &command).is_err());

        let mut net_cfg = config.clone();
        net_cfg.virtiofs_mounts.clear();
        net_cfg.gvproxy = true;
        assert!(validate_build_step(&net_cfg, &command).is_err());

        let mut sock_cfg = config;
        sock_cfg.virtiofs_mounts.clear();
        sock_cfg.net_sock_path = Some("/tmp/net.sock".into());
        assert!(validate_build_step(&sock_cfg, &command).is_err());
    }
}

#[cfg(test)]
mod sandbox_tests {
    use super::*;
    use microvm_core::capability::CapabilityPolicy;

    #[test]
    fn test_sandbox_rejects_network_enabled_when_capability_policy_denies() {
        let base = std::env::temp_dir().join(format!("cro_cap_net_test_{}", std::process::id()));
        let rootfs = base.join("rootfs");
        std::fs::create_dir_all(&rootfs).unwrap();

        let mut cap = CapabilityPolicy::hardened_agent_sandbox();
        cap.allow_network = false;

        let mut cfg: RunnerConfig = serde_json::from_value(serde_json::json!({
            "root_path": rootfs,
            "num_vcpus": 1,
            "ram_mib": 256,
            "sandbox": true,
            "no_network": false,
        }))
        .unwrap();
        cfg.capability_policy = Some(cap);

        let res = sandbox::apply_sandbox(&cfg);
        let _ = std::fs::remove_dir_all(&base);
        assert!(
            res.is_err(),
            "apply_sandbox must fail closed when CapabilityPolicy denies network but no_network=false"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_macos_seatbelt_denies_unauthorized_host_path_and_sets_rlimit_core() {
        let base = std::env::temp_dir().join(format!("cro_sb_fork_test_{}", std::process::id()));
        let rootfs = base.join("rootfs");
        let outside_dir = base.join("outside");
        std::fs::create_dir_all(&rootfs).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();
        let outside_secret = outside_dir.join("host_secret.txt");
        std::fs::write(&outside_secret, b"TOP_SECRET_CREDENTIAL").unwrap();

        let cfg: RunnerConfig = serde_json::from_value(serde_json::json!({
            "root_path": rootfs,
            "num_vcpus": 1,
            "ram_mib": 256,
            "sandbox": true,
            "no_network": true,
        }))
        .unwrap();

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            if sandbox::apply_sandbox(&cfg).is_err() {
                unsafe { libc::_exit(1) };
            }
            let mut rl = libc::rlimit {
                rlim_cur: 1,
                rlim_max: 1,
            };
            if unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut rl) } != 0 || rl.rlim_cur != 0 {
                unsafe { libc::_exit(2) };
            }
            if std::fs::read(&outside_secret).is_ok() {
                unsafe { libc::_exit(3) };
            }
            if std::fs::write(cfg.root_path.join("inside_ok.txt"), b"ok").is_err() {
                unsafe { libc::_exit(4) };
            }
            if !krun_sys::USING_TEST_STUB && KrunContext::create().is_err() {
                unsafe { libc::_exit(5) };
            }
            unsafe { libc::_exit(0) };
        }

        let mut status: libc::c_int = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(waited, pid);
        assert!(
            libc::WIFEXITED(status),
            "child did not exit normally: status={status}"
        );
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "child exited with code {} (1=apply_sandbox err, 2=rlimit, 3=outside secret leaked, 4=rootfs write blocked, 5=KrunContext failed)",
            libc::WEXITSTATUS(status)
        );
    }
}
