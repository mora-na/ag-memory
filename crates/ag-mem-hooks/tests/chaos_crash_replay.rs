use ag_mem_hooks::capture_hooks::{
    flush_user_why_crash_ordered, handle_post_tool_use, handle_stop,
    reconcile_pending_cmds_crash_ordered,
};
use ag_mem_hooks::stdin_io::read_fd_bounded;
use ag_mem_hooks::transcript::scan_transcript_incremental;
use ag_mem_store::{ensure_data_layout, resolve_workspace, RuntimeStore, VaultStore};
use ag_mem_types::{conv_hash, now_ts, Config, DataLayout, HookPayload, HookToolCall};
use std::io::Write;

fn setup_repo_and_layout() -> (tempfile::TempDir, DataLayout, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();
    let repo = dir.path().join("myrepo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join(".ag-memory-root"), "").unwrap();
    std::fs::write(repo.join("src/main.rs"), "fn main() {}\n").unwrap();
    (dir, layout, repo)
}

struct RootSessionEnvGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
    saved: Vec<(String, String)>,
}

impl RootSessionEnvGuard {
    fn acquire() -> Self {
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut saved = Vec::new();
        for (k, v) in std::env::vars() {
            if k.starts_with("ANTIGRAVITY_") || k == "AGENT_API" {
                saved.push((k.clone(), v));
                std::env::remove_var(&k);
            }
        }
        Self { _lock: lock, saved }
    }
}

impl Drop for RootSessionEnvGuard {
    fn drop(&mut self) {
        for (k, v) in self.saved.drain(..) {
            std::env::set_var(k, v);
        }
    }
}

#[test]
fn chaos_1_user_why_crash_before_ack_replays_idempotently() {
    let (_dir, layout, repo) = setup_repo_and_layout();
    let ctx = resolve_workspace(repo.to_str().unwrap(), None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let proj = rt.upsert_project(&ctx, now_ts()).unwrap();
    let vault = VaultStore::open_rw(&layout.vaults_dir().join(&proj.vault_file)).unwrap();

    let conv_id = "conv-chaos-why-1";
    let chash = conv_hash(conv_id);
    let now = now_ts();

    rt.record_session_user_why(
        &chash,
        "Fix SQLite busy lock contention during concurrent hook writes",
        now,
    )
    .unwrap();

    let did1 = flush_user_why_crash_ordered(
        &rt,
        &vault,
        &chash,
        &ctx,
        conv_id,
        "edit_file",
        &["src/main.rs".to_string()],
        14,
        now,
        true,
    )
    .unwrap();
    assert!(did1);
    assert!(rt
        .peek_pending_user_why_for_project(&chash, &ctx.project_id)
        .unwrap()
        .is_some());

    let did2 = flush_user_why_crash_ordered(
        &rt,
        &vault,
        &chash,
        &ctx,
        conv_id,
        "edit_file",
        &["src/main.rs".to_string()],
        14,
        now + 1,
        false,
    )
    .unwrap();
    assert!(did2);
    assert!(rt
        .peek_pending_user_why_for_project(&chash, &ctx.project_id)
        .unwrap()
        .is_none());

    let cnt: i64 = vault
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM wal_events WHERE conversation_id = ?1 AND event_type = 'user_why'",
            [conv_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(cnt, 1);
}

#[test]
fn chaos_2_pending_cmds_crash_before_ack_unconditionally_acks_on_replay() {
    let (dir, layout, repo) = setup_repo_and_layout();
    let cfg = Config::default();
    let ctx = resolve_workspace(repo.to_str().unwrap(), None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let proj = rt.upsert_project(&ctx, now_ts()).unwrap();
    let vault = VaultStore::open_rw(&layout.vaults_dir().join(&proj.vault_file)).unwrap();

    let conv_id = "conv-chaos-cmd-2";
    let chash = conv_hash(conv_id);
    let now = now_ts();
    let tf = dir.path().join("tr2.jsonl");
    std::fs::write(&tf, "{\"stepIdx\":7,\"exitCode\":101}\n").unwrap();

    rt.insert_pending_cmd(
        &format!("{chash}:7"),
        &chash,
        conv_id,
        &ctx.project_id,
        "*",
        7,
        "test",
        "cargo test",
        now,
    )
    .unwrap();

    let r1 = reconcile_pending_cmds_crash_ordered(
        &layout,
        &rt,
        conv_id,
        &chash,
        tf.to_str().unwrap(),
        &cfg,
        now,
        true,
    )
    .unwrap();
    assert_eq!(r1, 1);

    let r2 = reconcile_pending_cmds_crash_ordered(
        &layout,
        &rt,
        conv_id,
        &chash,
        tf.to_str().unwrap(),
        &cfg,
        now + 1,
        false,
    )
    .unwrap();
    assert_eq!(r2, 1);
    assert!(rt.list_pending_cmds(&chash).unwrap().is_empty());

    let fail_cnt: i64 = vault
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM wal_events WHERE conversation_id = ?1 AND event_type = 'cmd_fail'",
            [conv_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(fail_cnt, 1);
}

#[test]
fn incremental_transcript_parser_and_nonblocking_poll_stdin() {
    let dir = tempfile::tempdir().unwrap();
    let tf = dir.path().join("t.jsonl");
    std::fs::write(&tf, "{\"stepIdx\":1,\"exitCode\":0}\n{\"stepIdx\":2,\"exit").unwrap();

    let s1 = scan_transcript_incremental(tf.to_str().unwrap(), 0, 0).unwrap();
    assert_eq!(s1.cmd_exits.get(&1).map(|c| c.exit_code), Some(0));
    assert!(!s1.cmd_exits.contains_key(&2));

    let mut f = std::fs::OpenOptions::new().append(true).open(&tf).unwrap();
    writeln!(f, "Code\":1}}").unwrap();
    drop(f);
    let s2 = scan_transcript_incremental(tf.to_str().unwrap(), s1.inode, s1.eof_offset).unwrap();
    assert!(!s2.cmd_exits.contains_key(&1));
    assert_eq!(s2.cmd_exits.get(&2).map(|c| c.exit_code), Some(1));

    let mut fds = [-1i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let t0 = std::time::Instant::now();
    assert!(read_fd_bounded(fds[0], 60, 1024).unwrap().is_none());
    assert!(t0.elapsed().as_millis() < 250);
    unsafe {
        libc::close(fds[0]);
        libc::close(fds[1]);
    }
}

#[test]
fn cmd_fail_then_cmd_fix_and_stdin_byte_cap() {
    let (dir, layout, repo) = setup_repo_and_layout();
    let cfg = Config::default();
    let ctx = resolve_workspace(repo.to_str().unwrap(), None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let proj = rt.upsert_project(&ctx, now_ts()).unwrap();
    let vault = VaultStore::open_rw(&layout.vaults_dir().join(&proj.vault_file)).unwrap();

    let conv_id = "conv-fail-fix";
    let chash = conv_hash(conv_id);
    let now = now_ts();
    let tf = dir.path().join("tr.jsonl");

    rt.insert_pending_cmd(
        &format!("{chash}:10"),
        &chash,
        conv_id,
        &ctx.project_id,
        "*",
        10,
        "test",
        "cargo test",
        now,
    )
    .unwrap();
    std::fs::write(&tf, "{\"stepIdx\":10,\"exitCode\":101}\n").unwrap();
    reconcile_pending_cmds_crash_ordered(
        &layout,
        &rt,
        conv_id,
        &chash,
        tf.to_str().unwrap(),
        &cfg,
        now,
        false,
    )
    .unwrap();

    rt.insert_pending_cmd(
        &format!("{chash}:12"),
        &chash,
        conv_id,
        &ctx.project_id,
        "*",
        12,
        "test",
        "cargo test",
        now + 5,
    )
    .unwrap();
    let mut f = std::fs::OpenOptions::new().append(true).open(&tf).unwrap();
    writeln!(f, "{{\"stepIdx\":12,\"exitCode\":0}}").unwrap();
    drop(f);
    reconcile_pending_cmds_crash_ordered(
        &layout,
        &rt,
        conv_id,
        &chash,
        tf.to_str().unwrap(),
        &cfg,
        now + 6,
        false,
    )
    .unwrap();

    let events = vault
        .get_wal_events_for_conv(&ctx.project_id, conv_id, 10)
        .unwrap();
    let types: Vec<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
    assert_eq!(types, vec!["cmd_fail", "cmd_fix"]);

    let mut fds = [-1i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let big = vec![b'a'; 2048];
    unsafe {
        let _ = libc::write(fds[1], big.as_ptr().cast::<libc::c_void>(), big.len());
        libc::close(fds[1]);
    }
    assert_eq!(
        read_fd_bounded(fds[0], 200, 1024).unwrap_err().code(),
        ag_mem_types::ErrorCode::InvalidArgument
    );
    unsafe { libc::close(fds[0]) };
}

#[test]
fn chaos_5_stop_turn_stop_idempotent_replay_fully_idle_and_conclusion() {
    let _env_guard = RootSessionEnvGuard::acquire();
    let (dir, layout, repo) = setup_repo_and_layout();
    let cfg = Config::default();
    let ctx = resolve_workspace(repo.to_str().unwrap(), None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let proj = rt.upsert_project(&ctx, now_ts()).unwrap();
    let vault = VaultStore::open_rw(&layout.vaults_dir().join(&proj.vault_file)).unwrap();

    let conv_id = "conv-stop-chaos-5";
    let tf = dir.path().join("stop_transcript.jsonl");
    std::fs::write(
        &tf,
        "{\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\"content\":\"fix bug\"}\n{\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"content\":\"Fixed lock contention using BEGIN IMMEDIATE.\"}\n",
    )
    .unwrap();

    let ptu = handle_post_tool_use(
        &HookPayload {
            conversation_id: Some(conv_id.to_string()),
            workspace_paths: Some(vec![repo.to_string_lossy().to_string()]),
            tool_call: Some(HookToolCall {
                name: "edit_file".to_string(),
                args: serde_json::json!({ "Path": repo.join("src/main.rs").to_string_lossy() }),
            }),
            ..HookPayload::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(ptu.outcome, "wal_appended");

    let skip_idle = handle_stop(
        &HookPayload {
            conversation_id: Some(conv_id.to_string()),
            workspace_paths: Some(vec![repo.to_string_lossy().to_string()]),
            transcript_path: Some(tf.to_string_lossy().to_string()),
            fully_idle: Some(false),
            ..HookPayload::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(skip_idle.outcome, "skipped_termination");

    let s1 = handle_stop(
        &HookPayload {
            conversation_id: Some(conv_id.to_string()),
            workspace_paths: Some(vec![repo.to_string_lossy().to_string()]),
            transcript_path: Some(tf.to_string_lossy().to_string()),
            fully_idle: Some(true),
            ..HookPayload::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(s1.outcome, "checkpointed");

    let s2 = handle_stop(
        &HookPayload {
            conversation_id: Some(conv_id.to_string()),
            workspace_paths: Some(vec![repo.to_string_lossy().to_string()]),
            transcript_path: Some(tf.to_string_lossy().to_string()),
            fully_idle: Some(true),
            ..HookPayload::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(s2.outcome, "noop");

    let stop_payloads: Vec<String> = vault
        .conn()
        .prepare("SELECT payload_json FROM wal_events WHERE conversation_id = ?1 AND event_type = 'turn_stop'")
        .unwrap()
        .query_map([conv_id], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(stop_payloads.len(), 1);
    assert!(stop_payloads[0].contains("BEGIN IMMEDIATE"));
}

#[test]
fn same_turn_post_tool_use_run_command_preserves_branch_and_error_tail() {
    let _env_guard = RootSessionEnvGuard::acquire();
    let (dir, layout, repo) = setup_repo_and_layout();
    let cfg = Config::default();

    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(&repo)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {:?} failed: {:?}", args, out);
    };
    run_git(&["init", "-b", "main"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "init"]);
    run_git(&["checkout", "-b", "feat/hook-check"]);

    let conv_id = "conv-same-turn-cmd";
    let tf = dir.path().join("same_turn_tr.jsonl");
    std::fs::write(
        &tf,
        serde_json::json!({
            "step_index": 42,
            "result": {
                "exit_code": 101,
                "stderr": "error[E0308]: mismatched types in src/main.rs"
            }
        })
        .to_string()
            + "\n",
    )
    .unwrap();

    let ptu = handle_post_tool_use(
        &HookPayload {
            conversation_id: Some(conv_id.to_string()),
            workspace_paths: Some(vec![repo.to_string_lossy().to_string()]),
            transcript_path: Some(tf.to_string_lossy().to_string()),
            step_index: Some(42),
            tool_call: Some(HookToolCall {
                name: "run_command".to_string(),
                args: serde_json::json!({ "CommandLine": "cargo test" }),
            }),
            ..HookPayload::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(ptu.outcome, "cmd_reconciled_same_turn");

    let rt = RuntimeStore::open_ro(&layout.runtime_db()).unwrap().unwrap();
    let proj = rt.get_project_by_id(&ptu.project_id).unwrap().unwrap();
    let vault = VaultStore::open_ro(&layout.vaults_dir().join(&proj.vault_file))
        .unwrap()
        .unwrap();
    let row: (String, String, String) = vault
        .conn()
        .query_row(
            "SELECT event_type, scope_branch, payload_json FROM wal_events WHERE conversation_id = ?1",
            [conv_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(row.0, "cmd_fail");
    assert_eq!(row.1, "feat/hook-check");
    assert!(row.2.contains("error[E0308]"));
}
