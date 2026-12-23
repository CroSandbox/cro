// Copyright 2026, libkrun-sdk authors.
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust Seccomp BPF filter builder and installer for Linux `microvm-runner`.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

#[cfg(target_os = "linux")]
use anyhow::{bail, Result};

// Classic BPF opcodes (<linux/bpf_common.h>)
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

// Seccomp return actions (<linux/seccomp.h>)
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

// EPERM = 1 on Linux x86_64 and aarch64
const LINUX_EPERM: u32 = 1;

// Offsets inside `struct seccomp_data` (<linux/seccomp.h>):
// - nr:   c_int  @ offset 0
// - arch: __u32  @ offset 4
const SECCOMP_DATA_NR_OFFSET: u32 = 0;
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;

// Audit architectures (<linux/audit.h>)
pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
pub const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;

/// Mirrors `struct sock_filter` from `<linux/filter.h>`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const fn bpf_stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// Builds a Seccomp BPF denylist program:
/// 1. Kills the process if `seccomp_data.arch != expected_audit_arch` (prevents compat-ABI bypasses).
/// 2. Returns `EPERM` for any syscall in `denied_syscalls`.
/// 3. Allows all remaining syscalls needed by libkrun/KVM.
pub fn build_seccomp_denylist_bpf(
    expected_audit_arch: u32,
    denied_syscalls: &[i64],
) -> Vec<SockFilter> {
    let mut prog = Vec::with_capacity(denied_syscalls.len() + 6);

    // Load arch, keep if matches expected_audit_arch, else jump 0 -> KILL
    prog.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_ARCH_OFFSET));
    prog.push(bpf_jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        expected_audit_arch,
        1,
        0,
    ));
    prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));

    // Load syscall nr
    prog.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_NR_OFFSET));

    // For each denied syscall N remaining: if match, jump to EPERM (remaining_checks away)
    let total = denied_syscalls.len();
    for (idx, &nr) in denied_syscalls.iter().enumerate() {
        let jumps_to_deny = (total - 1 - idx + 1) as u8; // skip remaining JEQs + ALLOW stmt
        prog.push(bpf_jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            nr as u32,
            jumps_to_deny,
            0,
        ));
    }

    // Default allow, followed by shared EPERM return target
    prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | LINUX_EPERM));
    prog
}

#[cfg(target_os = "linux")]
pub fn install_seccomp_filter() -> Result<()> {
    #[cfg(target_arch = "x86_64")]
    let audit_arch = AUDIT_ARCH_X86_64;
    #[cfg(target_arch = "aarch64")]
    let audit_arch = AUDIT_ARCH_AARCH64;
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    bail!("Unsupported Linux architecture for strict seccomp filter");

    let denied_syscalls: &[i64] = &[
        libc::SYS_ptrace,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_reboot,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_pivot_root,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_acct,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
    ];

    let bpf = build_seccomp_denylist_bpf(audit_arch, denied_syscalls);
    let len =
        u16::try_from(bpf.len()).map_err(|_| anyhow::anyhow!("Seccomp BPF program too large"))?;
    let prog = SockFprog {
        len,
        filter: bpf.as_ptr(),
    };

    let ret = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER as libc::c_ulong,
            &prog as *const SockFprog as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if ret != 0 {
        let err = std::io::Error::last_os_error();
        bail!("Failed to install Seccomp BPF filter (PR_SET_SECCOMP): {err}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_seccomp_bpf_program_layout_and_jumps() {
        let denied = [101i64, 321i64, 165i64];
        let bpf = build_seccomp_denylist_bpf(AUDIT_ARCH_X86_64, &denied);
        let bpf_arm = build_seccomp_denylist_bpf(AUDIT_ARCH_AARCH64, &denied);
        assert_eq!(bpf.len(), bpf_arm.len());
        assert_ne!(bpf[1].k, bpf_arm[1].k);
        // Header (3) + nr load (1) + 3 JEQ + ALLOW + ERRNO = 9 instructions
        assert_eq!(bpf.len(), 9);
        assert_eq!(bpf[0].k, SECCOMP_DATA_ARCH_OFFSET);
        assert_eq!(bpf[2].k, SECCOMP_RET_KILL_PROCESS);
        assert_eq!(bpf[3].k, SECCOMP_DATA_NR_OFFSET);

        // Verify each JEQ true-jump lands exactly on last instruction (EPERM)
        for (i, insn) in bpf[4..7].iter().enumerate() {
            let target_idx = (4 + i) + 1 + (insn.jt as usize);
            assert_eq!(target_idx, bpf.len() - 1);
        }
        assert_eq!(bpf[7].k, SECCOMP_RET_ALLOW);
        assert_eq!(bpf[8].k, SECCOMP_RET_ERRNO | LINUX_EPERM);
    }
}
