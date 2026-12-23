// Copyright 2026, libkrun-sdk authors.
// SPDX-License-Identifier: Apache-2.0

use microvm_core::capability::{CapabilityPolicy, FsAccessMode};
use microvm_core::compose::{ComposeProject, ComposeProjectState, ComposeSpec, ServiceSpec};
use microvm_core::exec::{exec_in_guest_rootfs, ExecRequest};
use microvm_core::state::{StateManager, VmState, VmStatus};
use microvm_core::types::RunnerConfig;
use std::collections::BTreeMap;
use std::path::Path;
use tempfile::tempdir;

#[test]
fn test_capability_policy_blocks_lexical_parent_traversal() {
    let policy = CapabilityPolicy::hardened_agent_sandbox();
    assert!(
        policy
            .authorize_fs(Path::new("/workspace/../etc/shadow"), FsAccessMode::Read)
            .is_err(),
        "CapabilityPolicy must normalize '..' before path matching"
    );
    assert!(
        policy
            .authorize_fs(Path::new("/tmp/../../etc/shadow"), FsAccessMode::Write)
            .is_err(),
        "CapabilityPolicy must block '..' escape from writable /tmp to /etc/shadow"
    );
    assert!(
        policy
            .authorize_fs(
                Path::new("/workspace/project/../notes.txt"),
                FsAccessMode::Write
            )
            .is_ok(),
        "Lexically normalized path still within /workspace must remain permitted"
    );
}

#[test]
fn test_runner_config_never_serializes_plaintext_secret_values() {
    let legacy_json = r#"{
        "root_path": "/tmp/root",
        "num_vcpus": 1,
        "ram_mib": 512,
        "secrets": [["OPENAI_API_KEY", "sk-super-secret-value-12345"]]
    }"#;
    let cfg: RunnerConfig = serde_json::from_str(legacy_json).expect("legacy JSON deserializes");
    let serialized = serde_json::to_string(&cfg).expect("serialize");
    assert!(
        !serialized.contains("sk-super-secret-value-12345"),
        "RunnerConfig must NEVER serialize plaintext secret values"
    );
}

#[tokio::test]
async fn test_exec_in_guest_rootfs_blocks_escape_and_clears_host_env() {
    let rootfs = tempdir().unwrap();
    let bin_dir = rootfs.path().join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let script = bin_dir.join("dump-env");
    std::fs::write(&script, "#!/bin/sh\necho HOME_VAL=${HOME:-unset}\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    // 1. Escape in workdir rejected
    let escape_wd = ExecRequest::new(vec!["/bin/dump-env".into()]).with_workdir("/../../etc");
    assert!(
        exec_in_guest_rootfs(rootfs.path(), &escape_wd)
            .await
            .is_err(),
        "workdir traversal outside rootfs must be rejected"
    );

    // 2. Host PATH binary fallback disallowed by default
    let host_bin = ExecRequest::new(vec!["echo".into(), "hi".into()]);
    assert!(
        exec_in_guest_rootfs(rootfs.path(), &host_bin)
            .await
            .is_err(),
        "host PATH fallback must be rejected unless explicitly enabled"
    );

    // 3. Contained binary must NOT inherit host environment variables like HOME
    let contained = ExecRequest::new(vec!["/bin/dump-env".into()]);
    let resp = exec_in_guest_rootfs(rootfs.path(), &contained)
        .await
        .unwrap();
    let contains_home = resp.stdout.contains("HOME_VAL=unset");
    assert!(
        contains_home,
        "host environment variables leaked into exec_in_guest_rootfs: {}",
        resp.stdout
    );
}

#[test]
fn test_state_manager_enforces_capability_policy_on_resize_and_copy() {
    let data = tempdir().unwrap();
    let inst_dir = data.path().join("instances").join("vm-cap-state");
    let rootfs = inst_dir.join("rootfs");
    std::fs::create_dir_all(rootfs.join("workspace")).unwrap();
    std::fs::create_dir_all(rootfs.join("etc")).unwrap();
    std::fs::write(rootfs.join("etc/shadow"), b"root:*:0:0").unwrap();

    let runner_cfg = serde_json::json!({
        "root_path": rootfs,
        "num_vcpus": 1,
        "ram_mib": 256,
        "capability_policy": CapabilityPolicy::hardened_agent_sandbox(),
    });
    std::fs::write(
        inst_dir.join("runner_config.json"),
        serde_json::to_vec_pretty(&runner_cfg).unwrap(),
    )
    .unwrap();

    let mut child = std::process::Command::new("sleep")
        .arg("10")
        .spawn()
        .unwrap();
    let pid = child.id();

    let vm = VmState {
        id: "vm-cap-state".to_string(),
        pid,
        image: "alpine:latest".to_string(),
        created_at: 1,
        port_forwards: vec![],
        instance_dir: inst_dir.clone(),
        status: VmStatus::Running,
        vcpus: Some(1),
        memory_mib: Some(256),
    };
    StateManager::save(data.path(), &vm).unwrap();

    // 1. copy_into to /etc/shadow denied
    let src = data.path().join("pwn.txt");
    std::fs::write(&src, b"x").unwrap();
    let copy_into_err = StateManager::copy_into(data.path(), "vm-cap-state", &src, "/etc/shadow");
    // 2. copy_from /etc/shadow denied
    let dst = data.path().join("out.txt");
    let copy_from_err = StateManager::copy_from(data.path(), "vm-cap-state", "etc/shadow", &dst);
    // 3. resize denied (allow_state_mutation == false)
    let resize_err = StateManager::resize(data.path(), "vm-cap-state", Some(512), Some(2));

    let _ = child.kill();
    let _ = child.wait();

    assert!(
        copy_into_err.is_err(),
        "copy_into /etc/shadow must be denied"
    );
    assert!(
        copy_from_err.is_err(),
        "copy_from /etc/shadow must be denied"
    );
    assert!(
        resize_err.is_err(),
        "resize with allow_state_mutation=false must be denied"
    );

    // 4. Host teardown (delete / cro rm) MUST remain allowed
    assert!(StateManager::delete(data.path(), "vm-cap-state", true).is_ok());
}

#[test]
fn test_redb_canonical_state_and_prune_preserves_redb_instances() {
    let data = tempdir().unwrap();
    let inst_dir = data.path().join("instances").join("vm-redb-live");
    std::fs::create_dir_all(&inst_dir).unwrap();

    let mut child = std::process::Command::new("sleep")
        .arg("10")
        .spawn()
        .unwrap();
    let pid = child.id();

    let vm = VmState {
        id: "vm-redb-live".to_string(),
        pid,
        image: "alpine:latest".to_string(),
        created_at: 1,
        port_forwards: vec![],
        instance_dir: inst_dir.clone(),
        status: VmStatus::Running,
        vcpus: Some(1),
        memory_mib: Some(256),
    };
    StateManager::save(data.path(), &vm).unwrap();

    // Canonical redb must not dual-write loose state/<id>.json files
    assert!(
        !data.path().join("state").join("vm-redb-live.json").exists(),
        "StateManager::save must use redb canonically without writing legacy JSON"
    );

    // Pruning while process is alive must NOT delete live redb-tracked instance directory
    StateManager::prune(data.path()).unwrap();
    let still_exists = inst_dir.exists();
    let still_listed = StateManager::find(data.path(), "vm-redb-live")
        .unwrap()
        .is_some();

    let _ = child.kill();
    let _ = child.wait();

    assert!(
        still_exists,
        "prune must not delete active redb-backed instance dir"
    );
    assert!(
        still_listed,
        "active redb VM must remain queryable after prune"
    );

    // Traversal/invalid VM IDs rejected
    let mut bad_vm = vm;
    bad_vm.id = "../escape".to_string();
    assert!(StateManager::save(data.path(), &bad_vm).is_err());
}

#[test]
fn test_compose_project_hardening_and_redb_persistence() {
    let tmp = tempdir().unwrap();
    let base_dir = tmp.path().join("proj");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&base_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    // 1. Escaping relative volume rejected
    let mut svcs1 = BTreeMap::new();
    svcs1.insert(
        "app".to_string(),
        ServiceSpec {
            image: "alpine:latest".to_string(),
            volumes: vec!["../../outside:/mnt".to_string()],
            ..Default::default()
        },
    );
    let spec1 = ComposeSpec {
        version: "krun/v1".to_string(),
        name: Some("p1".to_string()),
        services: svcs1,
        volumes: BTreeMap::new(),
        networks: BTreeMap::new(),
    };
    let p1 = ComposeProject::new("p1", spec1, &base_dir, &data_dir);
    assert!(
        p1.build_service_vm("app").is_err(),
        "Compose must reject escaping relative volume paths"
    );

    // 2. Unknown network_mode rejected
    let mut svcs2 = BTreeMap::new();
    svcs2.insert(
        "app".to_string(),
        ServiceSpec {
            image: "alpine:latest".to_string(),
            network_mode: Some("bridge_unknown".to_string()),
            ..Default::default()
        },
    );
    let spec2 = ComposeSpec {
        version: "krun/v1".to_string(),
        name: Some("p2".to_string()),
        services: svcs2,
        volumes: BTreeMap::new(),
        networks: BTreeMap::new(),
    };
    let p2 = ComposeProject::new("p2", spec2, &base_dir, &data_dir);
    assert!(
        p2.build_service_vm("app").is_err(),
        "Compose must reject unknown network_mode strings"
    );

    // 3. VaultResolver secret failure propagates cleanly
    let mut svcs3 = BTreeMap::new();
    svcs3.insert(
        "app".to_string(),
        ServiceSpec {
            image: "alpine:latest".to_string(),
            secrets: vec!["SECRET_KEY=env:NONEXISTENT_COMPOSE_SECRET_XYZ".to_string()],
            ..Default::default()
        },
    );
    let spec3 = ComposeSpec {
        version: "krun/v1".to_string(),
        name: Some("p3".to_string()),
        services: svcs3,
        volumes: BTreeMap::new(),
        networks: BTreeMap::new(),
    };
    let p3 = ComposeProject::new("p3", spec3, &base_dir, &data_dir);
    assert!(
        p3.build_service_vm("app").is_err(),
        "Compose must resolve secrets via VaultResolver and fail on missing env secret"
    );

    // 4. Canonical redb persistence for ComposeProjectState
    let state = ComposeProjectState {
        name: "p4".to_string(),
        compose_file: base_dir.join("compose.yaml"),
        working_dir: base_dir.clone(),
        created_at: 123,
        services: BTreeMap::new(),
    };
    let spec4 = ComposeSpec {
        version: "krun/v1".to_string(),
        name: Some("p4".to_string()),
        services: BTreeMap::new(),
        volumes: BTreeMap::new(),
        networks: BTreeMap::new(),
    };
    let p4 = ComposeProject::new("p4", spec4, &base_dir, &data_dir);
    p4.save_state(&state).unwrap();
    assert!(
        !p4.state_file_path().exists(),
        "ComposeProject::save_state must persist to redb canonically without creating project_state.json"
    );
    let loaded = p4.load_state().unwrap().unwrap();
    assert_eq!(loaded.name, "p4");
}

#[test]
#[cfg(unix)]
fn test_copy_from_symlink_policy_bypass_and_corrupt_config_fail_closed() {
    use microvm_core::capability::CapabilityPolicy;
    use microvm_core::state::{StateManager, VmState, VmStatus};
    use microvm_core::types::RunnerConfig;
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempdir().unwrap();
    let data = tmp.path().join("data");
    let inst_dir = data.join("instances/vm-sym-copy");
    let rootfs = inst_dir.join("rootfs");
    std::fs::create_dir_all(rootfs.join("workspace")).unwrap();
    std::fs::create_dir_all(rootfs.join("etc")).unwrap();
    std::fs::write(rootfs.join("etc/shadow"), b"root:secret-hash").unwrap();

    // Symlink inside allowed /workspace pointing to denied /etc/shadow
    std::os::unix::fs::symlink("/etc/shadow", rootfs.join("workspace/leak")).unwrap();

    let cap = CapabilityPolicy::hardened_agent_sandbox()
        .allow_fs_read("/workspace")
        .deny_fs_path("/etc");
    let runner_cfg: RunnerConfig = serde_json::from_value(serde_json::json!({
        "root_path": rootfs,
        "num_vcpus": 2,
        "ram_mib": 768,
        "no_network": true,
        "capability_policy": cap,
    }))
    .unwrap();
    std::fs::write(
        inst_dir.join("runner_config.json"),
        serde_json::to_string_pretty(&runner_cfg).unwrap(),
    )
    .unwrap();

    let vm = VmState {
        id: "vm-sym-copy".to_string(),
        pid: std::process::id(),
        image: "alpine:latest".to_string(),
        created_at: 1,
        port_forwards: vec![],
        instance_dir: inst_dir.clone(),
        status: VmStatus::Running,
        vcpus: None,
        memory_mib: None,
    };
    StateManager::save(&data, &vm).unwrap();

    // StateManager::find must populate vcpus/memory_mib fallback just like list()
    let found = StateManager::find(&data, "vm-sym-copy").unwrap().unwrap();
    assert_eq!(found.vcpus, Some(2));
    assert_eq!(found.memory_mib, Some(768));

    // copy_from must fail when symlink resolves into denied /etc/shadow
    let dst = tmp.path().join("copied_leak");
    assert!(
        StateManager::copy_from(&data, "vm-sym-copy", "/workspace/leak", &dst).is_err(),
        "copy_from must re-authorize resolved symlink target against CapabilityPolicy"
    );

    // Snapshot + restore must write runner_config.json privately (0o600)
    let snap_dir = tmp.path().join("snap");
    StateManager::snapshot(&data, "vm-sym-copy", &snap_dir).unwrap();
    let restored = StateManager::restore(&data, &snap_dir, Some("vm-restored-priv")).unwrap();
    let mode = std::fs::metadata(restored.instance_dir.join("runner_config.json"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "restored runner_config.json must be 0o600");

    // Corrupt runner_config.json must fail closed instead of skipping CapabilityPolicy
    std::fs::write(inst_dir.join("runner_config.json"), b"{corrupt").unwrap();
    assert!(
        StateManager::resize(&data, "vm-sym-copy", Some(1024), None).is_err(),
        "corrupt runner_config.json must fail closed on resize"
    );
}
