use crate::proc_info::{read_ancestor_chain, AncestorInfo};
use ag_mem_types::{AppError, AppResult, ErrorCode};
use rusqlite::functions::FunctionFlags;
use rusqlite::Connection;
use std::cell::Cell;

thread_local! {
    static HUMAN_PIN_ADMIN_DEPTH: Cell<usize> = const { Cell::new(0) };
}

/// Register `ag_pin_admin_ok()` UDF on every Vault connection.
/// MUST use `SQLITE_UTF8 | SQLITE_INNOCUOUS` and NEVER `SQLITE_DETERMINISTIC`
/// so triggers work cleanly under `PRAGMA trusted_schema = OFF` without caching stale auth state.
pub fn register_pin_udf(conn: &Connection) -> AppResult<()> {
    let flags = FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_INNOCUOUS;
    conn.create_scalar_function("ag_pin_admin_ok", 0, flags, |_ctx| {
        let allowed = HUMAN_PIN_ADMIN_DEPTH.with(|d| d.get() > 0);
        Ok(if allowed { 1i64 } else { 0i64 })
    })
    .map_err(|e| {
        AppError::coded(
            ErrorCode::DbBusy,
            format!("failed to register ag_pin_admin_ok UDF: {e}"),
        )
    })
}

fn base_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn is_forbidden_ancestor(info: &AncestorInfo) -> bool {
    let comm_l = info.comm.to_ascii_lowercase();
    let path_l = info.path.to_ascii_lowercase();
    let exe_l = base_name(&path_l);

    // Explicit agent runtimes & PTY scripting wrappers
    const FORBIDDEN_EXACT: &[&str] = &[
        "language_server",
        "agentapi",
        "claude",
        "codex",
        "ag-memory",
        "expect",
        "script",
        "socat",
        "ruby",
        "perl",
    ];
    if FORBIDDEN_EXACT.iter().any(|&f| comm_l == f || exe_l == f) {
        return true;
    }
    if comm_l.starts_with("language_server")
        || exe_l.starts_with("language_server")
        || comm_l.starts_with("python")
        || exe_l.starts_with("python")
    {
        return true;
    }
    // Standalone `node` script wrapper is rejected; IDE/Electron Helper ptyHost is allowed.
    if (comm_l == "node" || exe_l == "node")
        && !path_l.contains("helper")
        && !path_l.contains(".app/contents/frameworks/")
    {
        return true;
    }
    false
}

fn is_shell_proc(info: &AncestorInfo) -> bool {
    let comm_l = info.comm.trim_start_matches('-').to_ascii_lowercase();
    let exe_l = base_name(&info.path).to_ascii_lowercase();
    matches!(
        comm_l.as_str(),
        "zsh" | "bash" | "fish" | "sh" | "nu" | "ksh" | "tcsh"
    ) || matches!(
        exe_l.as_str(),
        "zsh" | "bash" | "fish" | "sh" | "nu" | "ksh" | "tcsh"
    )
}

fn is_terminal_host(info: &AncestorInfo) -> bool {
    let comm_l = info.comm.to_ascii_lowercase();
    let path_l = info.path.to_ascii_lowercase();
    let exe_l = base_name(&path_l);

    if matches!(
        exe_l,
        "login" | "sshd" | "sshd-session" | "terminal" | "iterm2" | "itermserver" | "tmux"
            | "screen" | "zellij" | "byobu" | "wezterm-gui" | "wezterm" | "alacritty" | "kitty"
            | "ghostty" | "warp" | "gnome-terminal-server" | "konsole" | "xfce4-terminal"
            | "xterm" | "foot" | "ptyxis" | "kgx" | "tilix" | "terminator" | "code" | "cursor"
            | "electron" | "antigravity"
    ) || matches!(
        comm_l.as_str(),
        "login" | "sshd" | "sshd-session" | "terminal" | "iterm2" | "tmux" | "screen"
            | "zellij" | "byobu" | "wezterm" | "alacritty" | "kitty" | "ghostty" | "warp"
            | "gnome-terminal-server" | "konsole" | "xfce4-terminal" | "xterm" | "foot"
            | "ptyxis" | "kgx" | "tilix" | "terminator" | "code" | "cursor" | "electron"
            | "antigravity"
    ) {
        return true;
    }
    // IDE Electron Helper ptyHost running inside an IDE app bundle
    path_l.contains("helper")
        && (path_l.contains("/code")
            || path_l.contains("/cursor")
            || path_l.contains("/antigravity"))
}

/// Pure, unit-testable ancestor process chain audit.
/// Blocks Agent runtimes, `pty.fork()` scripting wrappers, and double-forked PID-1 orphans.
pub fn audit_ancestor_chain(chain: &[AncestorInfo]) -> Result<(), &'static str> {
    let Some(parent) = chain.first() else {
        return Err("unable to inspect parent process chain");
    };
    if parent.pid == 1 {
        return Err("orphan double-forked process (ppid=1) rejected");
    }
    let mut saw_shell = false;
    let mut saw_host = false;
    for info in chain {
        if is_forbidden_ancestor(info) {
            return Err("agent runtime or script PTY wrapper detected in ancestor chain");
        }
        if is_shell_proc(info) {
            saw_shell = true;
        }
        if is_terminal_host(info) {
            saw_host = true;
        }
    }
    if !saw_shell {
        return Err("no interactive shell found in ancestor chain");
    }
    if !saw_host {
        return Err("no verified terminal or session host found in ancestor chain");
    }
    Ok(())
}

/// 4-layer verification for interactive human terminal CLI:
/// 1) Reject ALL `ANTIGRAVITY_*` env vars and agent/CI markers.
/// 2) Require foreground same-device TTY (`isatty(0) && isatty(2)`, equal `st_rdev`, `tcgetpgrp(0) == getpgrp()`).
/// 3) Audit ancestor process chain via `sysctl` + `proc_pidpath` (blocks `pty.fork()` & unset env bypass).
/// 4) Combine with RAII `HumanPinGuard` + SQLite `ag_pin_admin_ok()` UDF (`SQLITE_INNOCUOUS`, no `DETERMINISTIC`).
pub fn is_human_tty_cli() -> bool {
    for (k, v) in std::env::vars() {
        let trimmed = v.trim();
        if trimmed.is_empty() || trimmed == "0" {
            continue;
        }
        if k.starts_with("ANTIGRAVITY_")
            || matches!(
                k.as_str(),
                "AGENT_API"
                    | "ANTIGRAVITY_HOOK"
                    | "CI"
                    | "GITHUB_ACTIONS"
                    | "CODEX_CI"
                    | "CLAUDECODE"
                    | "CLAUDE_CODE"
                    | "MCP_SERVER"
                    | "AG_MEMORY_MCP_MODE"
                    | "AG_MEMORY_HOOK_MODE"
                    | "AG_MEMORY_AGENT_MODE"
            )
        {
            return false;
        }
    }

    let stdin_tty = unsafe { libc::isatty(libc::STDIN_FILENO) } != 0;
    let stderr_tty = unsafe { libc::isatty(libc::STDERR_FILENO) } != 0;
    if !stdin_tty || !stderr_tty {
        return false;
    }

    // Require stdin & stderr to reference the same non-zero tty device.
    let (rdev0, rdev2) = unsafe {
        let mut s0: libc::stat = std::mem::zeroed();
        let mut s2: libc::stat = std::mem::zeroed();
        if libc::fstat(libc::STDIN_FILENO, &mut s0) != 0
            || libc::fstat(libc::STDERR_FILENO, &mut s2) != 0
        {
            return false;
        }
        (s0.st_rdev as u64, s2.st_rdev as u64)
    };
    if rdev0 == 0 || rdev0 != rdev2 {
        return false;
    }
    let fg_pgrp = unsafe { libc::tcgetpgrp(libc::STDIN_FILENO) };
    let my_pgrp = unsafe { libc::getpgrp() };
    if fg_pgrp <= 0 || fg_pgrp != my_pgrp {
        return false;
    }

    let chain = read_ancestor_chain(32);
    audit_ancestor_chain(&chain).is_ok()
}

/// RAII guard unlocking `ag_pin_admin_ok() == 1` ONLY for the current thread on verified human CLI.
/// Zero `DROP TRIGGER` needed anywhere in the entire codebase!
pub struct HumanPinGuard {
    _private: (),
}

impl HumanPinGuard {
    /// Acquire pin admin privilege after verifying all 4 layers of human TTY CLI checks.
    pub fn acquire_verified_human() -> AppResult<Self> {
        if !is_human_tty_cli() {
            return Err(AppError::coded(
                ErrorCode::PinnedImmutable,
                "pinned memory mutations require a verified foreground human terminal CLI (not an agent/MCP/PTY wrapper)",
            ));
        }
        Ok(Self::enter())
    }

    /// Test-only helper; compiled ONLY under `test` or `feature = "test-utils"` so production binaries
    /// cannot even reference it.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn acquire_for_test() -> Self {
        Self::enter()
    }

    fn enter() -> Self {
        HUMAN_PIN_ADMIN_DEPTH.with(|d| d.set(d.get().saturating_add(1)));
        Self { _private: () }
    }
}

impl Drop for HumanPinGuard {
    fn drop(&mut self) {
        HUMAN_PIN_ADMIN_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }
}

pub fn is_pin_admin_active() -> bool {
    HUMAN_PIN_ADMIN_DEPTH.with(|d| d.get() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_proc(pid: i32, comm: &str, path: &str) -> AncestorInfo {
        AncestorInfo {
            pid,
            ppid: pid.saturating_sub(100),
            comm: comm.to_string(),
            path: path.to_string(),
        }
    }

    #[test]
    fn audit_ancestor_chain_accepts_linux_terminals_and_blocks_script_wrappers() {
        for term in [
            ("gnome-terminal-server", "/usr/libexec/gnome-terminal-server"),
            ("konsole", "/usr/bin/konsole"),
            ("foot", "/usr/bin/foot"),
            ("zellij", "/usr/bin/zellij"),
            ("sshd-session", "/usr/lib/openssh/sshd-session"),
        ] {
            let chain = vec![
                mk_proc(200, "bash", "/usr/bin/bash"),
                mk_proc(100, term.0, term.1),
            ];
            assert!(
                audit_ancestor_chain(&chain).is_ok(),
                "expected {} to be accepted",
                term.0
            );
        }

        let py_chain = vec![
            mk_proc(300, "bash", "/usr/bin/bash"),
            mk_proc(200, "python3", "/usr/bin/python3"),
            mk_proc(100, "konsole", "/usr/bin/konsole"),
        ];
        assert!(audit_ancestor_chain(&py_chain).is_err());

        let bare_node_chain = vec![
            mk_proc(300, "bash", "/usr/bin/bash"),
            mk_proc(200, "node", "/usr/bin/node"),
            mk_proc(100, "konsole", "/usr/bin/konsole"),
        ];
        assert!(audit_ancestor_chain(&bare_node_chain).is_err());
    }
}
