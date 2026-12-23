use anyhow::Result;
use microvm_core::types::{BootPayload, RunnerConfig};
use std::path::Path;

/// Applies zero-trust host sandboxing to the microvm-runner supervisor process
/// before it invokes `krun_start_enter()`.
pub fn apply_sandbox(cfg: &RunnerConfig) -> Result<()> {
    if let Some(ref cap) = cfg.capability_policy {
        if !cfg.no_network {
            cap.authorize_network()?;
        }
    }

    if !cfg.sandbox {
        eprintln!("[microvm-runner] Zero-trust host sandboxing explicitly disabled via config");
        return Ok(());
    }

    validate_common_sandbox_paths(cfg)?;
    disable_core_dumps()?;

    #[cfg(target_os = "linux")]
    {
        apply_linux_sandbox(cfg)?;
        crate::seccomp::install_seccomp_filter()?;
    }

    #[cfg(target_os = "macos")]
    {
        apply_macos_sandbox(cfg)?;
    }

    Ok(())
}

fn validate_common_sandbox_paths(cfg: &RunnerConfig) -> Result<()> {
    if !cfg.root_path.exists() {
        anyhow::bail!(
            "Root path does not exist for sandbox: {}",
            cfg.root_path.display()
        );
    }
    let _ = cfg.root_path.canonicalize().map_err(|e| {
        anyhow::anyhow!(
            "Failed to canonicalize root_path '{}': {}",
            cfg.root_path.display(),
            e
        )
    })?;
    for m in &cfg.virtiofs_mounts {
        if !m.path.exists() {
            anyhow::bail!(
                "Mount path does not exist for sandbox: {}",
                m.path.display()
            );
        }
    }
    for d in &cfg.disks {
        if !d.path.exists() {
            anyhow::bail!("Disk path does not exist for sandbox: {}", d.path.display());
        }
    }
    if let Some(ref tee_path) = cfg.tee_config_file {
        if !tee_path.exists() {
            anyhow::bail!(
                "TEE config file does not exist for sandbox: {}",
                tee_path.display()
            );
        }
    }
    Ok(())
}

fn disable_core_dumps() -> Result<()> {
    let rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &rl) };
    if ret != 0 {
        anyhow::bail!(
            "Failed to disable core dumps (RLIMIT_CORE=0): {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[cfg(target_os = "linux")]
fn apply_linux_sandbox(cfg: &RunnerConfig) -> Result<()> {
    // 1. Prevent gaining new privileges and block ptrace/proc-mem inspection (PR_SET_DUMPABLE=0)
    unsafe {
        if libc::prctl(
            libc::PR_SET_NO_NEW_PRIVS,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        ) != 0
        {
            let err = std::io::Error::last_os_error();
            anyhow::bail!("Failed to set PR_SET_NO_NEW_PRIVS: {err}");
        }
        if libc::prctl(
            libc::PR_SET_DUMPABLE,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        ) != 0
        {
            let err = std::io::Error::last_os_error();
            anyhow::bail!("Failed to set PR_SET_DUMPABLE=0: {err}");
        }
    }

    // 2. Least-Privilege Landlock LSM sandbox (Linux >= 5.13)
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

    // ABI v1 rights:
    // bit 0: EXECUTE, bit 1: WRITE_FILE, bit 2: READ_FILE, bit 3: READ_DIR,
    // bits 4..=12: REMOVE/MAKE_*
    const LL_EXECUTE: u64 = 1 << 0;
    const LL_WRITE_FILE: u64 = 1 << 1;
    const LL_READ_FILE: u64 = 1 << 2;
    const LL_READ_DIR: u64 = 1 << 3;
    const LL_ALL_V1: u64 = (1 << 13) - 1;
    const LL_RO_DIR: u64 = LL_EXECUTE | LL_READ_FILE | LL_READ_DIR;
    const LL_RO_FILE: u64 = LL_EXECUTE | LL_READ_FILE;
    const LL_RW_FILE: u64 = LL_EXECUTE | LL_READ_FILE | LL_WRITE_FILE;

    let probe = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };

    if probe >= 1 {
        let attr = LandlockRulesetAttr {
            handled_access_fs: LL_ALL_V1,
        };

        let ruleset_fd = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const _ as *const libc::c_void,
                std::mem::size_of::<LandlockRulesetAttr>(),
                0u32,
            )
        };
        if ruleset_fd < 0 {
            let err = std::io::Error::last_os_error();
            anyhow::bail!("Landlock create_ruleset failed (ABI v{probe}): {err}");
        }
        let r_fd = ruleset_fd as i32;

        let add_path_rule = |p: &Path, dir_rights: u64, file_rights: u64| -> Result<()> {
            if !p.exists() {
                return Ok(());
            }
            let c_path = std::ffi::CString::new(p.to_string_lossy().as_bytes())?;
            let is_dir = p.is_dir();
            let flags = if is_dir {
                libc::O_PATH | libc::O_CLOEXEC | libc::O_DIRECTORY
            } else {
                libc::O_PATH | libc::O_CLOEXEC
            };
            let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
            if fd < 0 {
                let err = std::io::Error::last_os_error();
                anyhow::bail!("Landlock open failed for '{}': {err}", p.display());
            }
            let beneath = LandlockPathBeneathAttr {
                allowed_access: if is_dir { dir_rights } else { file_rights },
                parent_fd: fd,
            };
            let rc = unsafe {
                libc::syscall(
                    SYS_LANDLOCK_ADD_RULE,
                    r_fd,
                    LANDLOCK_RULE_PATH_BENEATH,
                    &beneath as *const _ as *const libc::c_void,
                    0u32,
                )
            };
            unsafe { libc::close(fd) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                anyhow::bail!("Landlock add_rule failed for '{}': {err}", p.display());
            }
            Ok(())
        };

        // Guest rootfs (RW)
        add_path_rule(&cfg.root_path, LL_ALL_V1, LL_RW_FILE)?;

        // VirtioFS shares (strict RO vs RW)
        for m in &cfg.virtiofs_mounts {
            let (dr, fr) = if m.read_only {
                (LL_RO_DIR, LL_RO_FILE)
            } else {
                (LL_ALL_V1, LL_RW_FILE)
            };
            add_path_rule(&m.path, dr, fr)?;
        }

        // Disk images (strict RO vs RW)
        for d in &cfg.disks {
            let (dr, fr) = if d.read_only {
                (LL_RO_DIR, LL_RO_FILE)
            } else {
                (LL_ALL_V1, LL_RW_FILE)
            };
            add_path_rule(&d.path, dr, fr)?;
        }

        // Boot payload (RO)
        for bp in boot_payload_paths(cfg) {
            add_path_rule(bp, LL_RO_DIR, LL_RO_FILE)?;
        }

        // Console log, supervisor sock, net sock parent dirs (RW only inside dedicated runtime dirs,
        // never exposing shared temp/system directories like `/tmp`)
        for p in [&cfg.console_log_path, &cfg.supervisor_sock_path]
            .into_iter()
            .flatten()
        {
            if p.exists() {
                add_path_rule(p, LL_ALL_V1, LL_RW_FILE)?;
            }
            if let Some(parent) = p.parent() {
                if is_dedicated_runtime_dir(parent) {
                    add_path_rule(parent, LL_ALL_V1, LL_RW_FILE)?;
                }
            }
        }
        if let Some(ref sock) = cfg.net_sock_path {
            let sp = Path::new(sock);
            if sp.exists() {
                add_path_rule(sp, LL_ALL_V1, LL_RW_FILE)?;
            }
            if let Some(parent) = sp.parent() {
                if is_dedicated_runtime_dir(parent) {
                    add_path_rule(parent, LL_ALL_V1, LL_RW_FILE)?;
                }
            }
        }

        // Minimal system runtime libraries and hypervisor devices
        for ro_sys in [
            "/usr",
            "/lib",
            "/lib64",
            "/etc/ld.so.cache",
            "/etc/ld.so.conf",
            "/etc/ld.so.conf.d",
            "/etc/nsswitch.conf",
            "/etc/resolv.conf",
            "/etc/hosts",
            "/proc/self",
        ] {
            add_path_rule(Path::new(ro_sys), LL_RO_DIR, LL_RO_FILE)?;
        }
        for dev_rw in [
            "/dev/kvm",
            "/dev/null",
            "/dev/zero",
            "/dev/urandom",
            "/dev/random",
            "/dev/vhost-vsock",
            "/dev/net/tun",
        ] {
            add_path_rule(Path::new(dev_rw), LL_ALL_V1, LL_RW_FILE)?;
        }

        let ret = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, r_fd, 0u32) };
        unsafe { libc::close(r_fd) };
        if ret != 0 {
            let err = std::io::Error::last_os_error();
            anyhow::bail!("Landlock restrict_self failed (ABI v{probe}): {err}");
        }
        eprintln!("[microvm-runner] Landlock LSM ruleset enforced (ABI v{probe})");
    } else {
        let err = std::io::Error::last_os_error();
        let raw = err.raw_os_error();
        if raw != Some(libc::ENOSYS) && raw != Some(libc::EOPNOTSUPP) {
            anyhow::bail!("Unexpected Landlock probe failure: {err}");
        }
        eprintln!(
            "[microvm-runner] Landlock unavailable on this kernel; PR_SET_NO_NEW_PRIVS + Seccomp enforced"
        );
    }

    Ok(())
}

fn boot_payload_paths(cfg: &RunnerConfig) -> Vec<&Path> {
    let mut paths = match &cfg.boot_payload {
        Some(BootPayload::Kernel(k)) => {
            let mut v = vec![k.kernel_path.as_path()];
            if let Some(ref initrd) = k.initramfs {
                v.push(initrd.as_path());
            }
            v
        }
        Some(BootPayload::Firmware(f)) => vec![f.firmware_path.as_path()],
        Some(BootPayload::Unikernel(u)) => vec![u.kernel_path.as_path()],
        Some(BootPayload::Oci) | None => Vec::new(),
    };
    if let Some(ref tee_path) = cfg.tee_config_file {
        paths.push(tee_path.as_path());
    }
    paths
}

fn is_dedicated_runtime_dir(parent: &Path) -> bool {
    let canon = parent
        .canonicalize()
        .unwrap_or_else(|_| parent.to_path_buf());
    let temp = std::env::temp_dir();
    let temp_canon = temp.canonicalize().unwrap_or_else(|_| temp.clone());
    let forbidden: &[&Path] = &[
        Path::new("/"),
        Path::new("/tmp"),
        Path::new("/private/tmp"),
        Path::new("/var"),
        Path::new("/private/var"),
        Path::new("/var/tmp"),
        Path::new("/private/var/tmp"),
        Path::new("/Users"),
        Path::new("/home"),
        temp.as_path(),
        temp_canon.as_path(),
    ];
    !forbidden.iter().any(|f| parent == *f || canon == *f)
}

#[cfg(target_os = "macos")]
fn escape_sbpl_str(s: &str) -> Result<String> {
    if s.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        anyhow::bail!("Unsafe control character in sandbox path: {s:?}");
    }
    Ok(s.replace('\\', "\\\\").replace('"', "\\\""))
}

#[cfg(target_os = "macos")]
fn build_macos_sbpl_profile(cfg: &RunnerConfig) -> Result<String> {
    let mut rules = vec![
        "(version 1)".to_string(),
        "(deny default)".to_string(),
        "(allow signal (target self))".to_string(),
        "(allow process-info*)".to_string(),
        "(allow sysctl-read)".to_string(),
        "(allow mach-lookup)".to_string(),
        "(allow iokit-open-user-client (iokit-user-client-class \"AppleHVClient\"))".to_string(),
        "(allow iokit-open)".to_string(),
        "(allow file-read-metadata)".to_string(),
        "(allow file-read* file-map-executable (subpath \"/usr/lib\") (subpath \"/System/Library\") (subpath \"/Library/Apple\") (subpath \"/opt/homebrew\") (subpath \"/usr/local\"))".to_string(),
        "(allow file-read* file-write* (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/random\") (literal \"/dev/urandom\") (literal \"/dev/dtracehelper\"))".to_string(),
    ];

    if cfg.tty || cfg.interactive {
        rules.push("(allow pseudo-tty)".to_string());
        rules.push(
            "(allow file-read* file-write* (regex #\"^/dev/tty\") (regex #\"^/dev/ptmx\"))"
                .to_string(),
        );
    }

    let root_canon = cfg.root_path.canonicalize()?;
    for p in [&cfg.root_path, &root_canon] {
        let esc = escape_sbpl_str(&p.to_string_lossy())?;
        rules.push(format!(
            "(allow file-read* file-write* (subpath \"{esc}\"))"
        ));
    }

    for m in &cfg.virtiofs_mounts {
        let canon = m.path.canonicalize().unwrap_or_else(|_| m.path.clone());
        let op = if m.read_only {
            "file-read*"
        } else {
            "file-read* file-write*"
        };
        for p in [&m.path, &canon] {
            let esc = escape_sbpl_str(&p.to_string_lossy())?;
            rules.push(format!("(allow {op} (subpath \"{esc}\"))"));
        }
    }

    for d in &cfg.disks {
        let canon = d.path.canonicalize().unwrap_or_else(|_| d.path.clone());
        let op = if d.read_only {
            "file-read*"
        } else {
            "file-read* file-write*"
        };
        for p in [&d.path, &canon] {
            let esc = escape_sbpl_str(&p.to_string_lossy())?;
            rules.push(format!("(allow {op} (literal \"{esc}\"))"));
        }
    }

    for bp in boot_payload_paths(cfg) {
        if bp.exists() {
            let canon = bp.canonicalize().unwrap_or_else(|_| bp.to_path_buf());
            for item in [bp, canon.as_path()] {
                let esc = escape_sbpl_str(&item.to_string_lossy())?;
                rules.push(format!("(allow file-read* (literal \"{esc}\"))"));
            }
        }
    }

    for p in [&cfg.console_log_path, &cfg.supervisor_sock_path]
        .into_iter()
        .flatten()
    {
        let esc = escape_sbpl_str(&p.to_string_lossy())?;
        rules.push(format!(
            "(allow file-read* file-write* (literal \"{esc}\"))"
        ));
        if let Some(parent) = p.parent() {
            if is_dedicated_runtime_dir(parent) {
                if let Ok(canon_parent) = parent.canonicalize() {
                    let cesc = escape_sbpl_str(&canon_parent.to_string_lossy())?;
                    rules.push(format!(
                        "(allow file-read* file-write* (subpath \"{cesc}\"))"
                    ));
                }
            }
        }
    }
    if let Some(ref sock) = cfg.net_sock_path {
        let sp = Path::new(sock);
        let esc = escape_sbpl_str(sock)?;
        rules.push(format!(
            "(allow file-read* file-write* (literal \"{esc}\"))"
        ));
        if let Some(parent) = sp.parent() {
            if is_dedicated_runtime_dir(parent) {
                if let Ok(canon_parent) = parent.canonicalize() {
                    let cesc = escape_sbpl_str(&canon_parent.to_string_lossy())?;
                    rules.push(format!(
                        "(allow file-read* file-write* (subpath \"{cesc}\"))"
                    ));
                }
            }
        }
    }

    if cfg.no_network {
        rules.push("(allow network* (local unix))".to_string());
    } else {
        rules.push("(allow network*)".to_string());
    }

    Ok(rules.join("\n"))
}

#[cfg(target_os = "macos")]
fn apply_macos_sandbox(cfg: &RunnerConfig) -> Result<()> {
    use std::ffi::{CStr, CString};

    let profile = build_macos_sbpl_profile(cfg)?;
    let c_profile = CString::new(profile)
        .map_err(|e| anyhow::anyhow!("Invalid NUL byte in macOS Seatbelt profile: {e}"))?;

    extern "C" {
        fn sandbox_init(
            profile: *const libc::c_char,
            flags: u64,
            errorbuf: *mut *mut libc::c_char,
        ) -> libc::c_int;
        fn sandbox_free_error(errorbuf: *mut libc::c_char);
    }

    let mut errorbuf: *mut libc::c_char = std::ptr::null_mut();
    let rc = unsafe { sandbox_init(c_profile.as_ptr(), 0, &mut errorbuf) };
    if rc != 0 {
        let msg = if !errorbuf.is_null() {
            let err_str = unsafe { CStr::from_ptr(errorbuf) }
                .to_string_lossy()
                .into_owned();
            unsafe { sandbox_free_error(errorbuf) };
            err_str
        } else {
            std::io::Error::last_os_error().to_string()
        };
        anyhow::bail!("macOS Seatbelt sandbox_init failed: {msg}");
    }

    eprintln!(
        "[microvm-runner] Zero-trust host sandbox active (macOS Seatbelt + RLIMIT_CORE=0 enforced)"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_sandbox_disabled() {
        let cfg = RunnerConfig {
            root_path: PathBuf::from("/tmp"),
            num_vcpus: 1,
            ram_mib: 128,
            boot_payload: None,
            disks: vec![],
            port_forwards: vec![],
            net_sock_path: None,
            virtiofs_mounts: vec![],
            vsock_ports: vec![],
            console_log_path: None,
            log_level: None,
            interactive: false,
            tty: false,
            no_network: false,
            gvproxy: false,
            netns: None,
            rlimits: None,
            detach: false,
            dax_window_size_bytes: None,
            image_acceleration: None,
            gpu: false,
            gpu_shm_size_bytes: None,
            gpu_flags: None,
            sandbox: false,
            allow_hosts: vec![],
            secrets: vec![],
            secret_keys: vec![],
            capability_policy: None,
            max_tokens: None,
            proxy_port: None,
            mac_address: None,
            mtu: None,
            dns_servers: vec![],
            hostname: None,
            supervisor_sock_path: None,
            fs_overlays: vec![],
            smbios_oem_strings: vec![],
            balloon_reporting_mode: None,
            tee_config_file: None,
        };

        assert!(apply_sandbox(&cfg).is_ok());
    }

    #[test]
    fn test_sandbox_enabled_valid_paths() {
        let dir = std::env::temp_dir().join(format!("cro_sb_valid_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = RunnerConfig {
            root_path: dir.clone(),
            num_vcpus: 1,
            ram_mib: 128,
            boot_payload: None,
            disks: vec![],
            port_forwards: vec![],
            net_sock_path: None,
            virtiofs_mounts: vec![],
            vsock_ports: vec![],
            console_log_path: None,
            log_level: None,
            interactive: false,
            tty: false,
            no_network: false,
            gvproxy: false,
            netns: None,
            rlimits: None,
            detach: false,
            dax_window_size_bytes: None,
            image_acceleration: None,
            gpu: false,
            gpu_shm_size_bytes: None,
            gpu_flags: None,
            sandbox: true,
            allow_hosts: vec![],
            secrets: vec![],
            secret_keys: vec![],
            capability_policy: None,
            max_tokens: None,
            proxy_port: None,
            mac_address: None,
            mtu: None,
            dns_servers: vec![],
            hostname: None,
            supervisor_sock_path: None,
            fs_overlays: vec![],
            smbios_oem_strings: vec![],
            balloon_reporting_mode: None,
            tee_config_file: None,
        };

        // Run kernel-enforced sandbox inside forked child so parent test process remains unsandboxed
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let code = if apply_sandbox(&cfg).is_ok() { 0 } else { 1 };
            unsafe { libc::_exit(code) };
        }
        let mut status: libc::c_int = 0;
        unsafe { libc::waitpid(pid, &mut status, 0) };
        let _ = std::fs::remove_dir_all(&dir);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_macos_sbpl_never_exposes_shared_tmp_parent() {
        let dir = std::env::temp_dir().join(format!("cro_sb_tmp_guard_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg: RunnerConfig = serde_json::from_value(serde_json::json!({
            "root_path": dir,
            "num_vcpus": 1,
            "ram_mib": 128,
            "sandbox": true,
            "console_log_path": "/tmp/cro_shared_console.log",
            "supervisor_sock_path": "/tmp/cro_shared_sup.sock",
        }))
        .unwrap();
        let sbpl = build_macos_sbpl_profile(&cfg).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            !sbpl.contains("(subpath \"/tmp\")") && !sbpl.contains("(subpath \"/private/tmp\")"),
            "SBPL profile must not expose shared /tmp parent dir: {sbpl}"
        );
    }
}
