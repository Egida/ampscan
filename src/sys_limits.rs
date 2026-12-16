//! System resource limits management
//!
//! Handles Unix file descriptor limits (ulimit) automatically for high concurrency scanning.

use anyhow::Result;
#[cfg(unix)]
use libc::{getrlimit, rlimit, setrlimit, RLIMIT_NOFILE};

/// Ensure the process is running with root privileges (`euid == 0`).
#[cfg(unix)]
pub fn ensure_root_privileges() -> Result<()> {
    // SAFETY: `libc::geteuid()` is always safe to call and has no memory safety preconditions.
    if unsafe { libc::geteuid() } != 0 {
        anyhow::bail!(
            "AmpScan requires root privileges (euid 0) for ICMP reachability checks and high-concurrency scanning. Please run with 'sudo' or as root."
        );
    }
    Ok(())
}

/// No-op fallback for non-Unix operating systems.
#[cfg(not(unix))]
pub fn ensure_root_privileges() -> Result<()> {
    Ok(())
}

/// Pure limit computation helper: returns `(raise_soft_to, exceeds_hard_limit)`.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn evaluate_fd_limits(
    rlim_cur: u64,
    rlim_max: u64,
    required_concurrency: usize,
) -> (Option<u64>, bool) {
    let needed = (required_concurrency as u64).saturating_add(64);
    let target = needed.min(rlim_max);
    let raise_to = (rlim_cur < target).then_some(target);
    let exceeds_hard = needed > rlim_max;
    (raise_to, exceeds_hard)
}

/// Attempt to raise the process file descriptor limit (ulimit -n) to match
/// the requested concurrency (plus some safety overhead).
#[cfg(unix)]
pub fn try_raise_fd_limit(required_concurrency: usize) -> Result<()> {
    try_raise_fd_limit_inner(required_concurrency, false)
}

/// Same as `try_raise_fd_limit`, without printing to stderr (safe when TUI raw mode is active).
#[cfg(unix)]
pub fn try_raise_fd_limit_quiet(required_concurrency: usize) -> Result<()> {
    try_raise_fd_limit_inner(required_concurrency, true)
}

#[cfg(unix)]
fn try_raise_fd_limit_inner(required_concurrency: usize, quiet: bool) -> Result<()> {
    let mut limits = rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limits` is a valid, stack-allocated `libc::rlimit` struct.
    if unsafe { getrlimit(RLIMIT_NOFILE, &mut limits) } != 0 {
        return Err(anyhow::anyhow!(
            "Failed to retrieve file descriptor limits (getrlimit)"
        ));
    }

    #[allow(clippy::unnecessary_cast)]
    let rlim_cur = limits.rlim_cur as u64;
    #[allow(clippy::unnecessary_cast)]
    let rlim_max = limits.rlim_max as u64;

    let (raise_to, exceeds_hard) = evaluate_fd_limits(rlim_cur, rlim_max, required_concurrency);
    let needed = (required_concurrency as u64).saturating_add(64);

    if let Some(target_limit) = raise_to {
        let new_limits = rlimit {
            rlim_cur: target_limit as _,
            rlim_max: limits.rlim_max,
        };

        // SAFETY: `new_limits` is a valid `libc::rlimit` with `rlim_cur <= rlim_max`.
        if unsafe { setrlimit(RLIMIT_NOFILE, &new_limits) } != 0 {
            if !quiet {
                eprintln!(
                    "⚠️  Warning: Failed to automatically raise file descriptor limit to {}.\n\
                     Current soft limit: {}, Hard limit: {}.\n\
                     You may hit 'Too many open files' error under high concurrency.\n\
                     Consider running 'ulimit -n 65536' in your shell.",
                    needed, rlim_cur, rlim_max
                );
            }
        } else if !quiet {
            eprintln!(
                "🔧 Automatically raised file descriptor limit: {} -> {}",
                rlim_cur, target_limit
            );
        }
    }

    if exceeds_hard && !quiet {
        eprintln!(
            "⚠️  Warning: Requested concurrency ({}) requires around {} file descriptors, \
             but the system hard limit is {}.\n\
             You may hit resource exhaustion errors. Consider adjusting system limits.",
            required_concurrency, needed, rlim_max
        );
    }

    Ok(())
}

/// No-op fallback for non-Unix operating systems.
#[cfg(not(unix))]
pub fn try_raise_fd_limit(_required_concurrency: usize) -> Result<()> {
    Ok(())
}

/// No-op fallback for non-Unix operating systems.
#[cfg(not(unix))]
pub fn try_raise_fd_limit_quiet(_required_concurrency: usize) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_raise_limits_success() {
        // Try requesting a small concurrency that should easily succeed
        let res = try_raise_fd_limit(10);
        assert!(res.is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn test_ensure_root_privileges_matches_euid() {
        let is_root = unsafe { libc::geteuid() } == 0;
        assert_eq!(ensure_root_privileges().is_ok(), is_root);
    }

    #[test]
    fn test_evaluate_fd_limits_warns_when_needed_exceeds_hard_limit() {
        // When soft < hard < needed, both raise_to (capped at hard) and exceeds_hard must trigger
        assert_eq!(evaluate_fd_limits(1024, 4096, 10_000), (Some(4096), true));
        // When soft == hard < needed, raise_to is None and exceeds_hard is still true
        assert_eq!(evaluate_fd_limits(4096, 4096, 10_000), (None, true));
        // When needed fits within hard limit
        assert_eq!(evaluate_fd_limits(1024, 65536, 2000), (Some(2064), false));
        assert_eq!(evaluate_fd_limits(4096, 65536, 2000), (None, false));
    }
}
