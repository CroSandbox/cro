// Copyright 2026, libkrun-sdk authors.
// SPDX-License-Identifier: Apache-2.0

use super::builder::MicroVmBuilder;
use super::kernel::{detect_kernel_format, parse_kernel_format};
use super::lifecycle::INSTANCE_COUNTER;
use super::runtime::MicroVm;
use nix::sys::signal;
use nix::unistd::Pid;
use std::path::PathBuf;
use std::time::Duration;
use tempfile::tempdir;

#[test]
fn test_microvm_builder_from_bundle() {
    let dir = tempdir().unwrap();
    let rootfs = dir.path().join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();

    let host_file = dir.path().join("app.yaml");
    std::fs::write(&host_file, "env: production\n").unwrap();

    let config_json = format!(
        r#"{{
        "ociVersion": "1.0.2",
        "root": {{
            "path": "rootfs"
        }},
        "process": {{
            "user": {{
                "uid": 0,
                "gid": 0
            }},
            "cwd": "/",
            "args": ["/bin/sh", "-c", "echo ready"],
            "env": ["PORT=8080"]
        }},
        "linux": {{
            "resources": {{
                "memory": {{
                    "limit": 1073741824
                }},
                "cpu": {{
                    "quota": 200000,
                    "period": 100000
                }}
            }}
        }},
        "mounts": [
            {{
                "source": "{}",
                "destination": "/etc/config/app.yaml"
            }}
        ]
    }}"#,
        host_file.display()
    );

    std::fs::write(dir.path().join("config.json"), config_json).unwrap();

    let builder = MicroVmBuilder::from_bundle(dir.path()).unwrap();
    assert_eq!(builder.get_vcpus(), 2);
    assert_eq!(builder.get_ram_mib(), 1024);
    assert_eq!(builder.get_file_mounts().len(), 1);
    assert_eq!(
        builder.get_file_mounts()[0],
        (host_file, PathBuf::from("/etc/config/app.yaml"))
    );
}

#[test]
fn test_builder_image_acceleration() {
    let builder = MicroVmBuilder::new("alpine:latest")
        .lazy_load(true)
        .chunk_size_str("64M")
        .unwrap()
        .chunk_cache_dir("/var/cache/nydus");

    let acc = builder
        .get_image_acceleration()
        .expect("Expected image acceleration");
    assert!(acc.lazy_load);
    assert_eq!(acc.chunk_size_bytes, Some(64 * 1024 * 1024));
    assert_eq!(acc.chunk_cache_dir, Some(PathBuf::from("/var/cache/nydus")));
}

#[test]
fn test_builder_lazy_load_with_bootstrap() {
    let bootstrap_path = PathBuf::from("/tmp/nydus-bootstrap.rafs");
    let builder = MicroVmBuilder::new("my-image:latest")
        .nydus_bootstrap(&bootstrap_path)
        .dax_window_size_str("4G")
        .unwrap();

    let acc = builder.get_image_acceleration().unwrap();
    assert!(acc.lazy_load);
    assert_eq!(acc.bootstrap_path, Some(bootstrap_path));
    assert_eq!(builder.dax_window_size, Some(4 * 1024 * 1024 * 1024));
}

#[test]
fn test_builder_gpu_config() {
    let builder = MicroVmBuilder::new("pytorch/pytorch:latest")
        .gpu(true)
        .gpu_shm_size(8 * 1024 * 1024 * 1024)
        .gpu_flags(0x40);

    assert!(builder.get_gpu());
    assert_eq!(builder.get_gpu_shm_size(), Some(8 * 1024 * 1024 * 1024));
    assert_eq!(builder.gpu_flags, Some(0x40));
}

#[test]
fn test_builder_egress_and_secret_config() {
    let builder = MicroVmBuilder::new("alpine:latest")
        .allow_host("api.openai.com:443")
        .allow_host("pypi.org:443")
        .secret("OPENAI_KEY", "sk-proj-test123")
        .max_tokens(500_000);

    assert_eq!(
        builder.allow_hosts,
        vec!["api.openai.com:443", "pypi.org:443"]
    );
    assert_eq!(
        builder.secrets,
        vec![("OPENAI_KEY".to_string(), "sk-proj-test123".to_string())]
    );
    assert_eq!(builder.max_tokens, Some(500_000));
}

#[test]
fn test_builder_multi_boot_config() {
    let kernel_vm = MicroVmBuilder::new("")
        .kernel(
            "/boot/vmlinuz",
            Some(PathBuf::from("/boot/initrd")),
            Some("console=ttyS0".to_string()),
        )
        .disk("disk0", "/dev/vda.raw", false);

    match kernel_vm.boot_payload.as_ref().unwrap() {
        crate::types::BootPayload::Kernel(k) => {
            assert_eq!(k.kernel_path, PathBuf::from("/boot/vmlinuz"));
            assert_eq!(k.initramfs, Some(PathBuf::from("/boot/initrd")));
            assert_eq!(k.cmdline, Some("console=ttyS0".to_string()));
        }
        _ => panic!("Expected BootPayload::Kernel"),
    }
    assert_eq!(kernel_vm.disks.len(), 1);
    assert_eq!(kernel_vm.disks[0].id, "disk0");

    let fw_vm = MicroVmBuilder::new("").firmware("/opt/homebrew/share/libkrun/KRUN_EFI.fd");
    match fw_vm.boot_payload.as_ref().unwrap() {
        crate::types::BootPayload::Firmware(f) => {
            assert_eq!(
                f.firmware_path,
                PathBuf::from("/opt/homebrew/share/libkrun/KRUN_EFI.fd")
            );
        }
        _ => panic!("Expected BootPayload::Firmware"),
    }

    let unikernel_vm =
        MicroVmBuilder::new("").unikernel("app.unikraft", Some("ip=192.168.1.5".to_string()));
    match unikernel_vm.boot_payload.as_ref().unwrap() {
        crate::types::BootPayload::Unikernel(u) => {
            assert_eq!(u.kernel_path, PathBuf::from("app.unikraft"));
            assert_eq!(u.cmdline, Some("ip=192.168.1.5".to_string()));
        }
        _ => panic!("Expected BootPayload::Unikernel"),
    }
}

#[test]
fn test_concurrent_instance_id_uniqueness() {
    use std::collections::HashSet;
    use std::sync::{Arc, Mutex};
    use std::thread;

    let ids = Arc::new(Mutex::new(HashSet::new()));
    let mut handles = Vec::new();

    for _ in 0..50 {
        let ids_clone = Arc::clone(&ids);
        handles.push(thread::spawn(move || {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap();
            let millis = now.as_millis();
            let nanos = now.subsec_nanos();
            let counter = INSTANCE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let id = format!("vm-{millis}-{nanos:06}-{counter:03}");
            let mut set = ids_clone.lock().unwrap();
            assert!(!set.contains(&id), "Duplicate instance ID generated: {id}");
            set.insert(id);
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(ids.lock().unwrap().len(), 50);
}

#[test]
fn test_parse_kernel_format() {
    use krun_sys::kernel_formats::*;
    #[cfg(target_arch = "aarch64")]
    {
        assert_eq!(parse_kernel_format("raw"), Some(KRUN_KERNEL_FORMAT_PE_GZ));
        assert_eq!(parse_kernel_format("m1n1"), Some(KRUN_KERNEL_FORMAT_PE_GZ));
        assert_eq!(parse_kernel_format("bin"), Some(KRUN_KERNEL_FORMAT_PE_GZ));
        assert_eq!(parse_kernel_format("gz"), Some(KRUN_KERNEL_FORMAT_PE_GZ));
        assert_eq!(
            parse_kernel_format("image.gz"),
            Some(KRUN_KERNEL_FORMAT_PE_GZ)
        );
        assert_eq!(
            parse_kernel_format("vmlinuz"),
            Some(KRUN_KERNEL_FORMAT_PE_GZ)
        );
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        assert_eq!(parse_kernel_format("raw"), Some(KRUN_KERNEL_FORMAT_RAW));
        assert_eq!(parse_kernel_format("m1n1"), Some(KRUN_KERNEL_FORMAT_RAW));
        assert_eq!(parse_kernel_format("bin"), Some(KRUN_KERNEL_FORMAT_RAW));
        assert_eq!(parse_kernel_format("gz"), Some(KRUN_KERNEL_FORMAT_IMAGE_GZ));
        assert_eq!(
            parse_kernel_format("image.gz"),
            Some(KRUN_KERNEL_FORMAT_IMAGE_GZ)
        );
        assert_eq!(
            parse_kernel_format("vmlinuz"),
            Some(KRUN_KERNEL_FORMAT_IMAGE_GZ)
        );
    }
    assert_eq!(parse_kernel_format("elf"), Some(KRUN_KERNEL_FORMAT_ELF));
    assert_eq!(parse_kernel_format("vmlinux"), Some(KRUN_KERNEL_FORMAT_ELF));
    assert_eq!(
        parse_kernel_format("bz2"),
        Some(KRUN_KERNEL_FORMAT_IMAGE_BZ2)
    );
    assert_eq!(
        parse_kernel_format("zstd"),
        Some(KRUN_KERNEL_FORMAT_IMAGE_ZSTD)
    );
    assert_eq!(parse_kernel_format("pe"), Some(KRUN_KERNEL_FORMAT_PE_GZ));
    assert_eq!(parse_kernel_format("unknown_format"), None);
}

#[test]
fn test_detect_kernel_format_from_magic_and_extension() {
    use krun_sys::kernel_formats::*;
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();

    // 1. Gzip magic (Asahi Linux Image.gz / vmlinuz-asahi)
    let gz_path = dir.path().join("kernel-asahi");
    let mut gz_file = std::fs::File::create(&gz_path).unwrap();
    gz_file.write_all(&[0x1f, 0x8b, 0x08, 0x00]).unwrap();
    drop(gz_file);
    #[cfg(target_arch = "aarch64")]
    assert_eq!(detect_kernel_format(&gz_path), KRUN_KERNEL_FORMAT_PE_GZ);
    #[cfg(not(target_arch = "aarch64"))]
    assert_eq!(detect_kernel_format(&gz_path), KRUN_KERNEL_FORMAT_IMAGE_GZ);

    // 2. ELF magic
    let elf_path = dir.path().join("kernel-elf");
    let mut elf_file = std::fs::File::create(&elf_path).unwrap();
    elf_file.write_all(&[0x7f, b'E', b'L', b'F']).unwrap();
    drop(elf_file);
    assert_eq!(detect_kernel_format(&elf_path), KRUN_KERNEL_FORMAT_ELF);

    // 3. Zstd magic
    let zstd_path = dir.path().join("kernel-zstd");
    let mut zstd_file = std::fs::File::create(&zstd_path).unwrap();
    zstd_file.write_all(&[0x28, 0xb5, 0x2f, 0xfd]).unwrap();
    drop(zstd_file);
    assert_eq!(
        detect_kernel_format(&zstd_path),
        KRUN_KERNEL_FORMAT_IMAGE_ZSTD
    );

    // 4. Filename extension fallback for m1n1.bin
    let m1n1_path = dir.path().join("m1n1.bin");
    std::fs::File::create(&m1n1_path).unwrap();
    #[cfg(target_arch = "aarch64")]
    assert_eq!(detect_kernel_format(&m1n1_path), KRUN_KERNEL_FORMAT_PE_GZ);
    #[cfg(not(target_arch = "aarch64"))]
    assert_eq!(detect_kernel_format(&m1n1_path), KRUN_KERNEL_FORMAT_RAW);

    // 5. Filename extension fallback for vmlinuz
    let vmlinuz_path = dir.path().join("vmlinuz-6.8.0-asahi");
    std::fs::File::create(&vmlinuz_path).unwrap();
    #[cfg(target_arch = "aarch64")]
    assert_eq!(
        detect_kernel_format(&vmlinuz_path),
        KRUN_KERNEL_FORMAT_PE_GZ
    );
    #[cfg(not(target_arch = "aarch64"))]
    assert_eq!(
        detect_kernel_format(&vmlinuz_path),
        KRUN_KERNEL_FORMAT_IMAGE_GZ
    );
}

#[tokio::test]
async fn test_microvm_drop_cleanup_non_detached() {
    let dir = tempfile::tempdir().unwrap();
    let instance_dir = dir.path().join("instances/test-vm-drop");
    std::fs::create_dir_all(&instance_dir).unwrap();
    let test_file = instance_dir.join("marker.txt");
    std::fs::write(&test_file, "data").unwrap();

    let child = tokio::process::Command::new("sleep")
        .arg("10")
        .spawn()
        .unwrap();
    let pid = child.id().unwrap();

    let vm = MicroVm {
        id: "test-vm-drop".to_string(),
        child,
        instance_dir: instance_dir.clone(),
        data_dir: dir.path().to_path_buf(),
        is_detached: false,
        supervisor_sock: instance_dir.join("supervisor.sock"),
        _raw_guard: None,
        _proxy: None,
        _gvproxy: None,
    };

    // When vm is dropped, it should terminate the process and cleanup instance_dir
    drop(vm);

    // Instance directory should be removed
    assert!(!instance_dir.exists());

    // Process should be terminated
    tokio::time::sleep(Duration::from_millis(50)).await;
    let nix_pid = Pid::from_raw(pid as i32);
    let alive = signal::kill(nix_pid, None).is_ok();
    assert!(!alive);
}

#[test]
fn test_builder_shm_size_config() {
    let builder = MicroVmBuilder::new("alpine:latest").shm_size("2g");
    assert_eq!(builder.shm_size.as_deref(), Some("2g"));
}

#[tokio::test]
async fn test_builder_model_attachment_and_auto_dax() {
    let temp = tempfile::tempdir().unwrap();
    let model_dir = temp.path().join("llama-model");
    std::fs::create_dir_all(&model_dir).unwrap();
    std::fs::write(
        model_dir.join("tiny.Q4_K_M.gguf"),
        b"MOCK_GGUF_WEIGHTS_4096",
    )
    .unwrap();
    std::fs::write(
        model_dir.join("config.json"),
        b"{\"architectures\":[\"LlamaForCausalLM\"]}",
    )
    .unwrap();

    let builder = MicroVmBuilder::new("alpine:latest")
        .model(model_dir.to_str().unwrap(), Some("/custom/llm".to_string()));

    assert_eq!(builder.models.len(), 1);
    assert_eq!(builder.models[0].mount_path.as_deref(), Some("/custom/llm"));

    let instance_dir = temp.path().join("instance");
    let instance_rootfs = temp.path().join("rootfs");
    let data_dir = temp.path().join("data");
    std::fs::create_dir_all(&instance_dir).unwrap();
    std::fs::create_dir_all(&instance_rootfs).unwrap();

    // Write initial krun config
    let initial_cfg = crate::config::KrunConfig::new(vec!["/bin/sh".to_string()], vec![], None);
    initial_cfg.write_to(&instance_rootfs).unwrap();

    let virtio_mounts = builder
        .prepare_virtiofs_mounts(&instance_dir, &instance_rootfs, &data_dir)
        .await
        .unwrap();

    assert_eq!(virtio_mounts.len(), 1);
    // VirtioFS DAX window should be automatically configured for GGUF weights
    assert!(virtio_mounts[0].dax_window_size_bytes.unwrap_or(0) >= 512 * 1024 * 1024);

    // Environment variables should be injected into krun config
    let krun_cfg_path = instance_rootfs.join(crate::config::KrunConfig::FILE_NAME);
    let content = std::fs::read_to_string(&krun_cfg_path).unwrap();
    assert!(content.contains("MODEL_NAME=llama-model"));
    assert!(content.contains("MODEL_PATH=/custom/llm"));
    assert!(content.contains("MODEL_FORMAT=gguf"));
}

#[tokio::test]
async fn test_builder_rosetta_and_platform() {
    let temp = tempdir().unwrap();
    let rosetta_dir = temp.path().join("mock_rosetta");
    std::fs::create_dir_all(&rosetta_dir).unwrap();
    std::fs::write(rosetta_dir.join("rosetta"), b"mock-rosetta-bin").unwrap();

    std::env::set_var("ROSETTA_PATH", &rosetta_dir);

    let builder = MicroVmBuilder::new("ubuntu:latest")
        .rosetta(true)
        .platform("linux/amd64");

    assert!(builder.get_rosetta());
    assert_eq!(builder.get_platform(), Some("linux/amd64"));

    let instance_dir = temp.path().join("instance");
    let instance_rootfs = temp.path().join("rootfs");
    let data_dir = temp.path().join("data");
    std::fs::create_dir_all(&instance_dir).unwrap();
    std::fs::create_dir_all(&instance_rootfs).unwrap();

    let initial_cfg = crate::config::KrunConfig::new(vec!["/bin/sh".to_string()], vec![], None);
    initial_cfg.write_to(&instance_rootfs).unwrap();

    let init_script = instance_rootfs.join("krun-init.sh");
    std::fs::write(&init_script, "#!/bin/sh\nexec \"$@\"\n").unwrap();

    let virtio_mounts = builder
        .prepare_virtiofs_mounts(&instance_dir, &instance_rootfs, &data_dir)
        .await
        .unwrap();

    assert!(virtio_mounts.iter().any(|m| m.tag == "rosetta"));

    let script_content = std::fs::read_to_string(&init_script).unwrap();
    assert!(script_content.contains("binfmt_misc"));
    assert!(script_content.contains(":rosetta:M:"));

    std::env::remove_var("ROSETTA_PATH");
}

#[test]
fn test_generate_instance_rejects_invalid_instance_id() {
    let data = tempdir().unwrap();
    for bad in ["../escape", "bad;id", "", ".hidden", "-lead"] {
        let builder = MicroVmBuilder::new("alpine:latest").instance_id(bad);
        assert!(
            builder.generate_instance(data.path()).is_err(),
            "expected invalid instance_id '{bad}' to be rejected"
        );
    }
}

fn make_bundle_dir(base: &std::path::Path, cmd: &[&str]) -> (PathBuf, PathBuf) {
    let bundle_dir = base.join("bundle");
    let rootfs = bundle_dir.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();
    let args_json = serde_json::to_string(cmd).unwrap();
    let config_json = format!(
        r#"{{
        "ociVersion": "1.0.2",
        "root": {{ "path": "rootfs" }},
        "process": {{ "user": {{ "uid": 0, "gid": 0 }}, "cwd": "/", "args": {args_json} }}
    }}"#
    );
    std::fs::write(bundle_dir.join("config.json"), config_json).unwrap();
    (bundle_dir, rootfs)
}

#[tokio::test]
async fn test_prepare_rootfs_rejects_file_mount_traversal_and_symlink_parents() {
    let tmp = tempdir().unwrap();
    let (bundle_dir, _) = make_bundle_dir(tmp.path(), &["/bin/true"]);
    let instance_rootfs = tmp.path().join("inst_rootfs");
    let data = tmp.path().join("data");
    std::fs::create_dir_all(&instance_rootfs).unwrap();
    std::fs::create_dir_all(&data).unwrap();

    let src = tmp.path().join("host.txt");
    std::fs::write(&src, b"secret").unwrap();

    let traversal = MicroVmBuilder::from_bundle(&bundle_dir)
        .unwrap()
        .file_mount(&src, "../escaped.txt");
    assert!(
        traversal
            .prepare_rootfs("vm-sec-1", &instance_rootfs, &data, false)
            .await
            .is_err(),
        "file_mount with '..' traversal must fail prepare_rootfs"
    );
    assert!(!tmp.path().join("escaped.txt").exists());

    // Symlink intermediate directory escape
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, instance_rootfs.join("symdir")).unwrap();
    let sym_escape = MicroVmBuilder::from_bundle(&bundle_dir)
        .unwrap()
        .file_mount(&src, "symdir/pwn.txt");
    assert!(
        sym_escape
            .prepare_rootfs("vm-sec-2", &instance_rootfs, &data, false)
            .await
            .is_err(),
        "file_mount traversing symlink directory inside rootfs must fail"
    );
    assert!(!outside.join("pwn.txt").exists());
}

#[tokio::test]
async fn test_prepare_rootfs_rejects_shm_size_injection() {
    let tmp = tempdir().unwrap();
    let (bundle_dir, _) = make_bundle_dir(tmp.path(), &["/bin/true"]);
    let instance_rootfs = tmp.path().join("inst_rootfs");
    let data = tmp.path().join("data");
    std::fs::create_dir_all(&instance_rootfs).unwrap();
    std::fs::create_dir_all(&data).unwrap();

    let bad = MicroVmBuilder::from_bundle(&bundle_dir)
        .unwrap()
        .shm_size("64m; id > /tmp/pwn");
    assert!(
        bad.prepare_rootfs("vm-shm-1", &instance_rootfs, &data, false)
            .await
            .is_err(),
        "shm_size with shell injection characters must fail prepare_rootfs"
    );

    let instance_rootfs_ok = tmp.path().join("inst_rootfs_ok");
    std::fs::create_dir_all(&instance_rootfs_ok).unwrap();
    let valid = MicroVmBuilder::from_bundle(&bundle_dir)
        .unwrap()
        .shm_size("128M");
    valid
        .prepare_rootfs("vm-shm-2", &instance_rootfs_ok, &data, false)
        .await
        .unwrap();
    let init_sh = std::fs::read_to_string(instance_rootfs_ok.join("krun-init.sh")).unwrap();
    assert!(init_sh.contains("size=134217728"));
}

#[tokio::test]
async fn test_configure_networking_wires_hitl_approval_live() {
    use crate::net::approval::{ApprovalPolicy, ApprovalStore, ApprovalTrigger};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tmp = tempdir().unwrap();
    let instance_dir = tmp.path().join("inst");
    let instance_rootfs = tmp.path().join("rootfs");
    std::fs::create_dir_all(&instance_dir).unwrap();
    std::fs::create_dir_all(&instance_rootfs).unwrap();

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = upstream.accept().await {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .await;
        }
    });

    let store = std::sync::Arc::new(ApprovalStore::new());
    let policy = ApprovalPolicy::new()
        .with_trigger(ApprovalTrigger::AllMutating)
        .with_timeout(3);

    let builder = MicroVmBuilder::new("alpine:latest")
        .allow_host(upstream_addr.to_string())
        .default_deny(true)
        .approval_policy(policy)
        .approval_store(store.clone());

    let (_gateway, proxy_opt, _proxy_port, _sock) = builder
        .configure_networking("vm-hitl-wire", &instance_dir, &instance_rootfs)
        .await
        .unwrap();

    let proxy = proxy_opt.expect("proxy must be started when egress rules active");
    let store_decider = store.clone();
    tokio::spawn(async move {
        for _ in 0..80 {
            let pending = store_decider.list_pending().await;
            if let Some(item) = pending.first() {
                store_decider.decide(&item.id, false).await.unwrap();
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    });

    let mut client = tokio::net::TcpStream::connect(("127.0.0.1", proxy.port()))
        .await
        .unwrap();
    let req = format!(
        "POST http://{upstream_addr}/mutate HTTP/1.1\r\nHost: {upstream_addr}\r\nContent-Length: 4\r\n\r\ntest"
    );
    client.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut resp))
        .await
        .unwrap()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&resp).contains("403 Forbidden"),
        "HITL denial must block POST through MicroVmBuilder-configured proxy, got: {}",
        String::from_utf8_lossy(&resp)
    );
}

#[tokio::test]
async fn test_capability_policy_and_scoped_header_injection_wired_on_builder() {
    use crate::capability::CapabilityPolicy;
    use crate::net::injection::{CredentialInjectionRule, InjectionAction};
    use crate::secrets::CredentialScope;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tmp = tempdir().unwrap();
    let (bundle_dir, _) = make_bundle_dir(tmp.path(), &["gdb", "-p", "1"]);
    let rootfs = tmp.path().join("inst_cap_rootfs");
    let data = tmp.path().join("data");
    std::fs::create_dir_all(&rootfs).unwrap();
    std::fs::create_dir_all(&data).unwrap();

    // 1. Denied executable rejected BEFORE krun-init.sh wrapping
    let exec_denied = MicroVmBuilder::from_bundle(&bundle_dir)
        .unwrap()
        .capability_policy(CapabilityPolicy::hardened_agent_sandbox());
    assert!(exec_denied
        .prepare_rootfs("vm-cap-1", &rootfs, &data, false)
        .await
        .is_err());

    // 2. Denied file_mount rejected by CapabilityPolicy
    let (ok_bundle, _) = make_bundle_dir(tmp.path(), &["/bin/true"]);
    let src_file = tmp.path().join("key.txt");
    std::fs::write(&src_file, b"k").unwrap();
    let fs_denied = MicroVmBuilder::from_bundle(&ok_bundle)
        .unwrap()
        .file_mount(&src_file, "/etc/shadow")
        .capability_policy(CapabilityPolicy::hardened_agent_sandbox());
    assert!(fs_denied
        .prepare_rootfs("vm-cap-2", &rootfs, &data, false)
        .await
        .is_err());

    // 3. allow_network = false forces offline even if builder did not call .no_network(true)
    let mut no_net_policy = CapabilityPolicy::hardened_agent_sandbox();
    no_net_policy.allow_network = false;
    let offline_builder = MicroVmBuilder::new("alpine:latest")
        .allow_host("127.0.0.1:8080")
        .capability_policy(no_net_policy);
    let inst_dir = tmp.path().join("inst_offline");
    let off_rootfs = tmp.path().join("off_rootfs");
    std::fs::create_dir_all(&inst_dir).unwrap();
    std::fs::create_dir_all(&off_rootfs).unwrap();
    let (_host, proxy_opt, port_opt, sock_opt) = offline_builder
        .configure_networking("vm-cap-off", &inst_dir, &off_rootfs)
        .await
        .unwrap();
    assert!(proxy_opt.is_none());
    assert!(port_opt.is_none());
    assert!(sock_opt.is_none());

    // 4. header_injection + credential_scope enforced live
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = upstream.accept().await {
            let mut b = [0u8; 4096];
            let n = s.read(&mut b).await.unwrap();
            let req = String::from_utf8_lossy(&b[..n]);
            assert!(req.contains("x-api-token: secret_xyz"));
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .await;
        }
    });

    let mut inj = crate::net::HeaderInjectionEngine::new();
    inj.add_scoped_rule(
        CredentialInjectionRule {
            host_pattern: "127.0.0.1".to_string(),
            path_prefix: None,
            action: InjectionAction::SetApiKey {
                header_name: "x-api-token".to_string(),
                key: "secret_xyz".to_string(),
            },
        },
        "SCOPED_KEY",
    );
    let scope = CredentialScope::new("SCOPED_KEY")
        .with_host("127.0.0.1")
        .with_method("GET")
        .with_path("/v1/ok");

    let builder = MicroVmBuilder::new("alpine:latest")
        .allow_host(upstream_addr.to_string())
        .default_deny(true)
        .header_injection(inj)
        .credential_scope(scope);

    let inst_wire = tmp.path().join("inst_wire");
    let wire_rootfs = tmp.path().join("wire_rootfs");
    std::fs::create_dir_all(&inst_wire).unwrap();
    std::fs::create_dir_all(&wire_rootfs).unwrap();

    let (_h, proxy_opt, _p, _s) = builder
        .configure_networking("vm-wire", &inst_wire, &wire_rootfs)
        .await
        .unwrap();
    let proxy = proxy_opt.unwrap();

    let mut c1 = tokio::net::TcpStream::connect(("127.0.0.1", proxy.port()))
        .await
        .unwrap();
    c1.write_all(
        format!("POST http://{upstream_addr}/v1/ok HTTP/1.1\r\nHost: {upstream_addr}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut r1 = Vec::new();
    c1.read_to_end(&mut r1).await.unwrap();
    assert!(String::from_utf8_lossy(&r1).contains("403 Forbidden"));

    let mut c2 = tokio::net::TcpStream::connect(("127.0.0.1", proxy.port()))
        .await
        .unwrap();
    c2.write_all(
        format!("GET http://{upstream_addr}/v1/ok HTTP/1.1\r\nHost: {upstream_addr}\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut r2 = Vec::new();
    c2.read_to_end(&mut r2).await.unwrap();
    assert!(String::from_utf8_lossy(&r2).contains("200 OK"));
}
