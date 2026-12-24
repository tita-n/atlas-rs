//! Seccomp-bpf syscall restrictions modeled on Codex CLI's Linux sandbox.

use std::collections::BTreeMap;

use seccompiler::{
    apply_filter, BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition,
    SeccompFilter, SeccompRule, TargetArch,
};

use crate::SandboxError;

/// Network policy enforced by the seccomp layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompMode {
    /// Denies network sockets other than `AF_UNIX`, plus baseline dangerous
    /// syscalls (`ptrace`, `process_vm_*`, `request_key`, `io_uring_*`).
    NetworkRestricted,
    /// Allows network sockets while still denying the baseline dangerous
    /// syscalls.
    NetworkAllowed,
}

impl SeccompMode {
    /// Maps a sandbox network setting to the matching seccomp mode.
    pub fn from_network_enabled(enabled: bool) -> Self {
        if enabled {
            Self::NetworkAllowed
        } else {
            Self::NetworkRestricted
        }
    }

    /// Whether this mode allows non-UNIX network sockets.
    pub fn network_allowed(self) -> bool {
        matches!(self, Self::NetworkAllowed)
    }
}

const X32_SYSCALL_BIT: i64 = 0x4000_0000;

/// Builds and installs the seccomp filter on the calling thread.
///
/// Only invoke this in a process dedicated to a single sandboxed command (the
/// helper binary): the filter is inherited across `exec` and cannot be removed.
pub fn apply(mode: SeccompMode) -> Result<(), SandboxError> {
    let program = build_filter(mode)?;
    apply_filter(&program).map_err(|error| SandboxError::SeccompUnavailable {
        reason: error.to_string(),
    })
}

fn build_filter(mode: SeccompMode) -> Result<BpfProgram, SandboxError> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();

    // Baseline denials in every mode: these kernel entry points can bypass
    // namespace/network policy or reach host services.
    for syscall in [
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_request_key,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
    ] {
        add_syscall_rules(&mut rules, syscall, Vec::new());
    }

    if mode == SeccompMode::NetworkRestricted {
        // `socket` and `socketpair` are allowed only for AF_UNIX; any other
        // address family returns EPERM. Non-UNIX sockets therefore cannot be
        // created, while AF_UNIX IPC (including `sendto`, which glibc/Python
        // use to implement `send`) remains fully usable. `io_uring_*` above
        // blocks the kernel interface that could create sockets otherwise.
        let non_unix_socket = SeccompRule::new(vec![SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Ne,
            libc::AF_UNIX as u64,
        )
        .map_err(seccomp_error)?])
        .map_err(seccomp_error)?;
        add_syscall_rules(&mut rules, libc::SYS_socket, vec![non_unix_socket.clone()]);
        add_syscall_rules(&mut rules, libc::SYS_socketpair, vec![non_unix_socket]);
    }

    let target_arch = TargetArch::try_from(std::env::consts::ARCH).map_err(seccomp_error)?;
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        target_arch,
    )
    .map_err(seccomp_error)?;
    filter.try_into().map_err(seccomp_error)
}

fn add_syscall_rules(
    rules: &mut BTreeMap<i64, Vec<SeccompRule>>,
    syscall: i64,
    syscall_rules: Vec<SeccompRule>,
) {
    rules.insert(syscall, syscall_rules.clone());

    #[cfg(target_arch = "x86_64")]
    {
        // x32 shares AUDIT_ARCH_X86_64, so the architecture check alone does
        // not stop x32 syscall numbers from matching a filter on x86_64.
        rules.insert(syscall | X32_SYSCALL_BIT, syscall_rules.clone());

        // These restricted calls have separate x32 syscall numbers. On kernels
        // before 5.4 both the unflagged and flagged forms could reach them.
        let x32_syscall = match syscall {
            libc::SYS_ptrace => Some(521),
            libc::SYS_recvmmsg => Some(537),
            libc::SYS_sendmmsg => Some(538),
            libc::SYS_process_vm_readv => Some(539),
            libc::SYS_process_vm_writev => Some(540),
            libc::SYS_setsockopt => Some(541),
            libc::SYS_getsockopt => Some(542),
            _ => None,
        };
        if let Some(x32_syscall) = x32_syscall {
            rules.insert(x32_syscall | X32_SYSCALL_BIT, syscall_rules.clone());
            rules.insert(x32_syscall, syscall_rules);
        }
    }
}

fn seccomp_error(error: impl std::fmt::Display) -> SandboxError {
    SandboxError::SeccompUnavailable {
        reason: error.to_string(),
    }
}
