use ag_mem_engine::{op_propose_pin, op_record, RecordRequest};
use ag_mem_hooks::capture_hooks::{
    flush_user_why_crash_ordered, handle_post_tool_use, handle_stop,
    reconcile_pending_cmds_crash_ordered, record_implicit_adopt_crash_ordered,
};
use ag_mem_hooks::recall_hooks::{handle_pre_invocation, handle_session_start};
use ag_mem_hooks::stdin_io::read_fd_bounded;
use ag_mem_hooks::transcript::scan_transcript_incremental;
use ag_mem_store::{ensure_data_layout, resolve_workspace, RuntimeStore, VaultStore};
use ag_mem_types::{
    conv_hash, now_ts, Config, DataLayout, HookPayload, HookToolCall, MemoryKind, MemoryLayer,
    MemoryOrigin, MemoryStatus, Scope,
};
use std::io::Write;

fn setup_repo_and_layout() -> (tempfile::TempDir, DataLayout, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();
    let repo = dir.path().join("myrepo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("src/main.rs"), "fn main() {}\n").unwrap();
    (dir, layout, repo)
}

/// Strip inherited `ANTIGRAVITY_*` env vars under a process-wide mutex so tests behave
/// identically whether run in a root session or inside a subagent runner.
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

    rt.upsert_session_recall(
        &chash,
        &ctx.project_id,
        &[],
        false,
        "Fix SQLite busy lock contention during concurrent hook writes",
        "qhash1",
        &["sqlite".to_string(), "lock".to_string()],
        0,
        false,
        now,
    )
    .unwrap();

    // Crash right AFTER Vault write, BEFORE Runtime Ack!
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
        true, // simulate crash before Step 3 Ack!
    )
    .unwrap();
    assert!(did1);

    // Runtime still sees unacknowledged user_why
    assert!(rt.peek_pending_user_why(&chash).unwrap().is_some());

    // Replay without crash -> Vault idempotency deduplicates AND Step 3 monotonically Acks!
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
    assert!(
        rt.peek_pending_user_why(&chash).unwrap().is_none(),
        "must be acked after replay"
    );

    let wal_cnt: i64 = vault
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM wal_events WHERE event_type = 'user_why'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        wal_cnt, 1,
        "crash-replay must produce EXACTLY 1 user_why WAL row"
    );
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
    let transcript = dir.path().join("transcript.jsonl");
    std::fs::write(
        &transcript,
        r#"{"stepIdx":7,"exitCode":101,"tool":"run_command"}"#.to_string() + "\n",
    )
    .unwrap();

    let cmd_key = format!("{chash}:7");
    rt.insert_pending_cmd(
        &cmd_key,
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

    // Pass 1: Crash right AFTER Vault write (Step 4) BEFORE Step 5 Runtime Ack!
    let n1 = reconcile_pending_cmds_crash_ordered(
        &layout,
        &rt,
        conv_id,
        &chash,
        transcript.to_str().unwrap(),
        &cfg,
        now,
        true,
    )
    .unwrap();
    assert_eq!(n1, 1);
    assert_eq!(
        rt.list_pending_cmds(&chash).unwrap().len(),
        1,
        "still unacked after simulated crash"
    );

    // Pass 2: Replay WITHOUT resetting transcript_cursor!
    // Because Pass 1 crashed before Step 5 Ack, transcript_cursor MUST NOT have advanced past step 7,
    // and Pass 2 MUST unconditionally Ack pending_cmds even though Vault changes()==0!
    let n2 = reconcile_pending_cmds_crash_ordered(
        &layout,
        &rt,
        conv_id,
        &chash,
        transcript.to_str().unwrap(),
        &cfg,
        now + 1,
        false,
    )
    .unwrap();
    assert_eq!(n2, 1);
    assert!(
        rt.list_pending_cmds(&chash).unwrap().is_empty(),
        "Step 5 unconditional Ack must clear pending_cmds even when Vault changes()==0"
    );
    // And after successful Ack, cursor MUST advance to EOF so a 3rd pass is a fast no-op
    let cursor_after = rt.get_session_seen(&chash).unwrap().unwrap();
    assert!(cursor_after.transcript_offset > 0);

    let fail_cnt: i64 = vault
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM wal_events WHERE event_type = 'cmd_fail'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(fail_cnt, 1, "must have exactly 1 cmd_fail row after replay");
}

#[test]
fn chaos_3_implicit_adopt_crash_replay_and_independent_last_surfaced_window() {
    let (_dir, layout, repo) = setup_repo_and_layout();
    let cfg = Config::default();
    let ctx = resolve_workspace(repo.to_str().unwrap(), None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let proj = rt.upsert_project(&ctx, now_ts()).unwrap();
    let vault = VaultStore::open_rw(&layout.vaults_dir().join(&proj.vault_file)).unwrap();

    let rec = op_record(
        &vault,
        &ctx.project_id,
        &ctx.root_path,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
            origin: MemoryOrigin::CliHuman,
            title: "Main entrypoint must validate config".to_string(),
            summary: "Check config before starting server".to_string(),
            why_context: "Startup guard".to_string(),
            body: String::new(),
            search_aliases: "启动校验 config main".to_string(),
            paths: vec!["src/main.rs".to_string()],
            symbols: vec![],
            tags: vec![],
            importance: 4,
            confidence: 0.9,
            supersedes_id: None,
            scope_branch: Some("*".to_string()),
        },
        &cfg,
    )
    .unwrap();

    let chash = conv_hash("conv-adopt-3");
    let t_surf = 1_700_000_000i64;
    rt.upsert_session_recall(
        &chash,
        &ctx.project_id,
        std::slice::from_ref(&rec.memory_id),
        true,
        "fix main",
        "qh",
        &["main".to_string()],
        0,
        true,
        t_surf,
    )
    .unwrap();

    // Crash before runtime adopted_ids_json ack!
    let a1 = record_implicit_adopt_crash_ordered(
        &rt,
        &vault,
        &chash,
        &ctx.project_id,
        "src/main.rs",
        &cfg,
        t_surf + 120,
        true,
    )
    .unwrap();
    assert_eq!(a1, 1);

    // Replay -> must NOT double-increment implicit_adopt_count!
    let _a2 = record_implicit_adopt_crash_ordered(
        &rt,
        &vault,
        &chash,
        &ctx.project_id,
        "src/main.rs",
        &cfg,
        t_surf + 130,
        false,
    )
    .unwrap();
    let mem = vault.get_memory(&rec.memory_id).unwrap().unwrap();
    assert_eq!(
        mem.state.implicit_adopt_count, 1,
        "crash-replay must never double-count implicit_adopt"
    );

    // Independent last_surfaced_at > 600s test (even if session_seen.updated_at was bumped recently!)
    let chash2 = conv_hash("conv-adopt-expired");
    rt.upsert_session_recall(
        &chash2,
        &ctx.project_id,
        std::slice::from_ref(&rec.memory_id),
        true,
        "fix main",
        "qh1",
        &["main".to_string()],
        0,
        true,
        t_surf,
    )
    .unwrap();
    // Bump updated_at at t_surf + 700 WITHOUT surfacing new IDs (did_surface_now = false)
    rt.upsert_session_recall(
        &chash2,
        &ctx.project_id,
        &[],
        false,
        "",
        "qh2",
        &[],
        1,
        false,
        t_surf + 700,
    )
    .unwrap();
    let expired_adopt = record_implicit_adopt_crash_ordered(
        &rt,
        &vault,
        &chash2,
        &ctx.project_id,
        "src/main.rs",
        &cfg,
        t_surf + 705,
        false,
    )
    .unwrap();
    assert_eq!(
        expired_adopt, 0,
        "expired last_surfaced_at (>600s) must NOT adopt even if updated_at is fresh"
    );
}

#[test]
fn chaos_4_multi_turn_empty_tokens_preserves_last_topic_tokens() {
    let _env_guard = RootSessionEnvGuard::acquire();
    let (_dir, layout, repo) = setup_repo_and_layout();
    let cfg = Config::default();
    let ctx = resolve_workspace(repo.to_str().unwrap(), None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let proj = rt.upsert_project(&ctx, now_ts()).unwrap();
    let vault = VaultStore::open_rw(&layout.vaults_dir().join(&proj.vault_file)).unwrap();

    let rec = op_record(
        &vault,
        &ctx.project_id,
        &ctx.root_path,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
            origin: MemoryOrigin::CliHuman,
            title: "SQLite WAL deadlock fix".to_string(),
            summary: "Always use BEGIN IMMEDIATE".to_string(),
            why_context: "Lock fix".to_string(),
            body: String::new(),
            search_aliases: "sqlite wal 死锁 锁冲突".to_string(),
            paths: vec!["src/main.rs".to_string()],
            symbols: vec![],
            tags: vec![],
            importance: 4,
            confidence: 0.9,
            supersedes_id: None,
            scope_branch: Some("*".to_string()),
        },
        &cfg,
    )
    .unwrap();
    op_propose_pin(&vault, &ctx.project_id, &rec.memory_id, "critical rule").unwrap();

    // SessionStart emits nested systemMessage.metadata.user_markdown when root session confirmed
    let root_tf = _dir.path().join("root_mt4.jsonl");
    std::fs::write(&root_tf, "{\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\"content\":\"hi\"}\n").unwrap();
    let ss = handle_session_start(
        &HookPayload {
            conversation_id: Some("conv-mt-4".to_string()),
            workspace_paths: Some(vec![repo.to_string_lossy().to_string()]),
            transcript_path: Some(root_tf.to_string_lossy().to_string()),
            ..HookPayload::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(ss.outcome, "notice_only");
    assert!(
        ss.output
            .inject_steps
            .as_ref()
            .and_then(|s| s.first())
            .and_then(|s| s.system_message.metadata.as_ref())
            .and_then(|m| m.user_markdown.as_ref())
            .map(|s| s.contains("review-pins"))
            .unwrap_or(false),
        "expected human-only nested metadata.user_markdown notice"
    );

    // Turn 0: recalls SQLite WAL deadlock memory and stores last_topic_tokens
    let t0 = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some("conv-mt-4".to_string()),
            workspace_paths: Some(vec![repo.to_string_lossy().to_string()]),
            last_user_input: Some("排查 SQLite WAL 死锁问题".to_string()),
            invocation_num: Some(0),
            ..HookPayload::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(t0.outcome, "recalled");
    let chash = conv_hash("conv-mt-4");
    let tokens_after_t0 = rt
        .get_session_seen(&chash)
        .unwrap()
        .unwrap()
        .last_topic_tokens;
    assert!(!tokens_after_t0.is_empty());

    // Turn 1: user says "继续" (empty cur_tokens) -> MUST NOT clear last_topic_tokens!
    let t1 = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some("conv-mt-4".to_string()),
            workspace_paths: Some(vec![repo.to_string_lossy().to_string()]),
            last_user_input: Some("继续".to_string()),
            invocation_num: Some(1),
            ..HookPayload::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(t1.outcome, "skipped_empty_tokens");
    let tokens_after_t1 = rt
        .get_session_seen(&chash)
        .unwrap()
        .unwrap()
        .last_topic_tokens;
    assert_eq!(
        tokens_after_t1, tokens_after_t0,
        "empty cur_tokens ('继续') MUST NOT clear last_topic_tokens!"
    );

    // PostToolUse edit_file + Stop checkpoint lifecycle
    let ptu = handle_post_tool_use(
        &HookPayload {
            conversation_id: Some("conv-mt-4".to_string()),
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

    let stop = handle_stop(
        &HookPayload {
            conversation_id: Some("conv-mt-4".to_string()),
            workspace_paths: Some(vec![repo.to_string_lossy().to_string()]),
            ..HookPayload::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(stop.outcome, "checkpointed");
    assert_eq!(stop.output.decision.as_deref(), Some("allow"));
}

#[test]
fn incremental_transcript_parser_and_nonblocking_poll_stdin() {
    let dir = tempfile::tempdir().unwrap();
    let tf = dir.path().join("t.jsonl");
    std::fs::write(&tf, "{\"stepIdx\":1,\"exitCode\":0}\n{\"stepIdx\":2,\"exit").unwrap();

    // First scan reads complete line 1 and holds offset before incomplete line 2!
    let s1 = scan_transcript_incremental(tf.to_str().unwrap(), 0, 0).unwrap();
    assert_eq!(s1.cmd_exits.get(&1).map(|c| c.exit_code), Some(0));
    assert!(!s1.cmd_exits.contains_key(&2));

    // Append rest of line 2 -> incremental seek reads ONLY line 2!
    let mut f = std::fs::OpenOptions::new().append(true).open(&tf).unwrap();
    writeln!(f, "Code\":1}}").unwrap();
    drop(f);
    let s2 = scan_transcript_incremental(tf.to_str().unwrap(), s1.inode, s1.eof_offset).unwrap();
    assert!(
        !s2.cmd_exits.contains_key(&1),
        "should not re-read already scanned line 1"
    );
    assert_eq!(s2.cmd_exits.get(&2).map(|c| c.exit_code), Some(1));

    // Non-blocking poll(2) stdin reader returns promptly on timeout without hanging
    let mut fds = [-1i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let t0 = std::time::Instant::now();
    let res = read_fd_bounded(fds[0], 60, 1024).unwrap();
    assert!(res.is_none());
    assert!(t0.elapsed().as_millis() < 250);
    unsafe {
        libc::close(fds[0]);
        libc::close(fds[1]);
    }

    // Stalled pipe sending partial bytes WITHOUT EOF MUST return Ok(None) (clean fail-open),
    // never truncated bytes!
    let mut partial_fds = [-1i32; 2];
    assert_eq!(unsafe { libc::pipe(partial_fds.as_mut_ptr()) }, 0);
    let partial_json = b"{\"conversationId\":\"stalled-partial";
    unsafe {
        let written = libc::write(
            partial_fds[1],
            partial_json.as_ptr().cast::<libc::c_void>(),
            partial_json.len(),
        );
        assert_eq!(written as usize, partial_json.len());
    }
    let t1 = std::time::Instant::now();
    let partial_res = read_fd_bounded(partial_fds[0], 60, 1024).unwrap();
    assert!(
        partial_res.is_none(),
        "partial-read timeout must fail-open with Ok(None), got {partial_res:?}"
    );
    assert!(t1.elapsed().as_millis() < 250);
    unsafe {
        libc::close(partial_fds[0]);
        libc::close(partial_fds[1]);
    }

    // Closed/invalid FD must fail-open cleanly with Ok(None) (never hang or return truncated bytes)
    let bad_fd_res = read_fd_bounded(partial_fds[0], 60, 1024).unwrap();
    assert!(bad_fd_res.is_none());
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

    // Step 1: test command fails (exit 101)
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

    // Step 2: test command succeeds (exit 0) -> emits cmd_fix!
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

    // Verify stdin byte cap triggers InvalidArgument cleanly
    let mut fds = [-1i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let big = vec![b'a'; 2048];
    unsafe {
        let _ = libc::write(fds[1], big.as_ptr().cast::<libc::c_void>(), big.len());
        libc::close(fds[1]);
    }
    let cap_err = read_fd_bounded(fds[0], 200, 1024).unwrap_err();
    assert_eq!(cap_err.code(), ag_mem_types::ErrorCode::InvalidArgument);
    unsafe { libc::close(fds[0]) };
}

#[test]
fn session_start_is_pure_ro_with_global_pins_and_user_markdown_notices() {
    let _env_guard = RootSessionEnvGuard::acquire();
    let (_dir, layout, repo) = setup_repo_and_layout();
    let cfg = Config::default();
    let ctx = resolve_workspace(repo.to_str().unwrap(), None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let proj = rt.upsert_project(&ctx, now_ts()).unwrap();
    let vault = VaultStore::open_rw(&layout.vaults_dir().join(&proj.vault_file)).unwrap();

    // Seed a global pinned redline in __global__.db (using HumanPinGuard test helper)
    let gv = VaultStore::open_rw(&layout.global_vault_db()).unwrap();
    {
        let _g = ag_mem_store::HumanPinGuard::acquire_for_test();
        op_record(
            &gv,
            ag_mem_types::GLOBAL_PROJECT_ID,
            "",
            "*",
            &RecordRequest {
                scope: Scope::Global,
                kind: MemoryKind::Convention,
                layer: MemoryLayer::L2Semantic,
                status: MemoryStatus::Active,
                pinned: true,
                origin: MemoryOrigin::CliHuman,
                title: "Never use rm directly; always use safe-trash".to_string(),
                summary: "Global safety redline".to_string(),
                why_context: "Data protection".to_string(),
                body: String::new(),
                search_aliases: "删文件 废纸篓 safe-trash".to_string(),
                paths: vec![],
                symbols: vec![],
                tags: vec![],
                importance: 5,
                confidence: 1.0,
                supersedes_id: None,
                scope_branch: Some("*".to_string()),
            },
            &cfg,
        )
        .unwrap();
    }

    let rec = op_record(
        &vault,
        &ctx.project_id,
        &ctx.root_path,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
            origin: MemoryOrigin::CliHuman,
            title: "Track main.rs drift".to_string(),
            summary: "File bound memory".to_string(),
            why_context: "Verify SessionStart is pure RO".to_string(),
            body: String::new(),
            search_aliases: "drift ro test".to_string(),
            paths: vec!["src/main.rs".to_string()],
            symbols: vec![],
            tags: vec![],
            importance: 3,
            confidence: 0.9,
            supersedes_id: None,
            scope_branch: Some("*".to_string()),
        },
        &cfg,
    )
    .unwrap();
    op_propose_pin(&vault, &ctx.project_id, &rec.memory_id, "critical project rule").unwrap();

    // Mutate file BEFORE SessionStart — pure RO SessionStart must NOT run sweep or mutate drift_status!
    std::fs::write(
        repo.join("src/main.rs"),
        "fn main() { println!(\"changed\"); }\n",
    )
    .unwrap();
    // Write a malformed synonyms.toml so SessionStart surfaces error in nested metadata.user_markdown
    std::fs::write(layout.synonyms_path(), "[global\nbad toml = ").unwrap();

    let root_tf = _dir.path().join("root_ss_ro.jsonl");
    std::fs::write(&root_tf, "{\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\"content\":\"start\"}\n").unwrap();
    let ss = ag_mem_hooks::recall_hooks::handle_session_start_with_issue(
        &HookPayload {
            conversation_id: Some("conv-ss-ro-1".to_string()),
            workspace_paths: Some(vec![repo.to_string_lossy().to_string()]),
            transcript_path: Some(root_tf.to_string_lossy().to_string()),
            ..HookPayload::default()
        },
        &layout,
        &cfg,
        Some("config.toml parse error: bad key"),
    )
    .unwrap();

    assert_eq!(ss.outcome, "injected");
    let sys_msg = ss
        .output
        .inject_steps
        .as_ref()
        .and_then(|s| s.first())
        .map(|s| s.system_message.system_message.as_str())
        .unwrap_or("");
    assert!(
        sys_msg.contains("GLOBAL-PIN") && sys_msg.contains("safe-trash"),
        "SessionStart must surface __global__.db pinned redlines, got: {sys_msg}"
    );
    let um = ss
        .output
        .inject_steps
        .as_ref()
        .and_then(|s| s.first())
        .and_then(|s| s.system_message.metadata.as_ref())
        .and_then(|m| m.user_markdown.as_deref())
        .unwrap_or("");
    assert!(um.contains("review-pins"), "missing pin proposal notice: {um}");
    assert!(um.contains("synonyms.toml"), "missing synonyms error notice: {um}");
    assert!(um.contains("config.toml"), "missing config warning notice: {um}");

    // Verify pure RO: no session_sweep row in gc_state and drift_status untouched
    let sweep_key = format!("session_sweep:{}", ctx.project_id);
    let st1 = rt.get_gc_state(&sweep_key).unwrap();
    assert_eq!(st1.updated_at, 0, "SessionStart must NOT write sweep state");
    let mem = vault.get_memory(&rec.memory_id).unwrap().unwrap();
    assert_eq!(
        mem.state.drift_status,
        ag_mem_types::DriftStatus::Ok,
        "pure RO SessionStart must NOT run tier0_sweep"
    );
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

    // Emit a meaningful file edit first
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

    // 1. Stop with fullyIdle=false MUST skip turn_stop!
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
    assert_eq!(skip_idle.output.decision.as_deref(), Some("allow"));

    // 2. Real Stop extracts tail assistant conclusion and writes turn_stop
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

    // 3. Replayed Stop with no new edits MUST be a no-op (exact 1 turn_stop row)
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
    assert!(
        stop_payloads[0].contains("BEGIN IMMEDIATE"),
        "expected tail assistant conclusion in turn_stop payload, got: {}",
        stop_payloads[0]
    );
}

#[test]
fn chaos_6_pre_invocation_monotonic_turn_ignores_inv_zero_reset() {
    let _env_guard = RootSessionEnvGuard::acquire();
    let (_dir, layout, repo) = setup_repo_and_layout();
    let cfg = Config::default();
    let ctx = resolve_workspace(repo.to_str().unwrap(), None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let proj = rt.upsert_project(&ctx, now_ts()).unwrap();
    let vault = VaultStore::open_rw(&layout.vaults_dir().join(&proj.vault_file)).unwrap();

    op_record(
        &vault,
        &ctx.project_id,
        &ctx.root_path,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
            origin: MemoryOrigin::CliHuman,
            title: "SQLite WAL busy timeout rule".to_string(),
            summary: "Set busy_timeout to avoid lock errors".to_string(),
            why_context: "Hook concurrency".to_string(),
            body: String::new(),
            search_aliases: "sqlite wal 忙等待 超时 锁冲突".to_string(),
            paths: vec!["src/main.rs".to_string()],
            symbols: vec![],
            tags: vec![],
            importance: 4,
            confidence: 0.9,
            supersedes_id: None,
            scope_branch: Some("*".to_string()),
        },
        &cfg,
    )
    .unwrap();

    let conv_id = "conv-inv-zero-6";
    let chash = conv_hash(conv_id);
    // Turn A: host sends invocation_num=0
    let t0 = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(conv_id.to_string()),
            workspace_paths: Some(vec![repo.to_string_lossy().to_string()]),
            last_user_input: Some("排查 SQLite WAL 超时问题".to_string()),
            invocation_num: Some(0),
            ..HookPayload::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(t0.outcome, "recalled");

    // Turn B: host resets invocation_num=0 with SAME query -> MUST still skip as followup!
    let t1 = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(conv_id.to_string()),
            workspace_paths: Some(vec![repo.to_string_lossy().to_string()]),
            last_user_input: Some("排查 SQLite WAL 超时问题".to_string()),
            invocation_num: Some(0),
            ..HookPayload::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(t1.outcome, "skipped_same_query");

    // Turn C: host resets invocation_num=0 with different topic INSIDE cooldown -> skipped_cooldown!
    let t2_cool = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(conv_id.to_string()),
            workspace_paths: Some(vec![repo.to_string_lossy().to_string()]),
            last_user_input: Some("kubernetes ingress tls certificate rotation".to_string()),
            invocation_num: Some(0),
            ..HookPayload::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(t2_cool.outcome, "skipped_cooldown");

    let tokens_before = rt
        .get_session_seen(&chash)
        .unwrap()
        .unwrap()
        .last_topic_tokens;
    assert!(!tokens_before.is_empty());

    // Turn D: host resets invocation_num=0 with empty-token ack -> preserves topic tokens!
    let t3_empty = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(conv_id.to_string()),
            workspace_paths: Some(vec![repo.to_string_lossy().to_string()]),
            last_user_input: Some("好的继续".to_string()),
            invocation_num: Some(0),
            ..HookPayload::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(t3_empty.outcome, "skipped_empty_tokens");
    assert_eq!(
        rt.get_session_seen(&chash)
            .unwrap()
            .unwrap()
            .last_topic_tokens,
        tokens_before
    );

    // Turn E: after cooldown (last_inject_inv = -10), 0-hit topic STILL updates last_topic_tokens!
    rt.conn()
        .execute(
            "UPDATE session_seen SET last_inject_inv = -10 WHERE conv_hash = ?1",
            [&chash],
        )
        .unwrap();
    let t4 = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(conv_id.to_string()),
            workspace_paths: Some(vec![repo.to_string_lossy().to_string()]),
            last_user_input: Some("kubernetes ingress tls certificate rotation".to_string()),
            invocation_num: Some(0),
            ..HookPayload::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(t4.outcome, "no_match");
    let tokens_after = rt
        .get_session_seen(&chash)
        .unwrap()
        .unwrap()
        .last_topic_tokens;
    assert!(
        tokens_after
            .iter()
            .any(|t| t.contains("kubernetes") || t.contains("ingress")),
        "0-hit recall must still update last_topic_tokens, got: {tokens_after:?}"
    );
}

#[test]
fn same_turn_post_tool_use_run_command_preserves_branch_and_error_tail() {
    let _env_guard = RootSessionEnvGuard::acquire();
    let (dir, layout, repo) = setup_repo_and_layout();
    let cfg = Config::default();

    // Initialize a real git repo on a feature branch to verify branch preservation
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
    assert_eq!(row.1, "feat/hook-check", "must preserve feature scope_branch");
    assert!(
        row.2.contains("error[E0308]"),
        "expected error_tail preserved in cmd_fail payload, got: {}",
        row.2
    );
}

#[test]
fn v7_ac3_ac4_ac5_ac6_ac7_contracts() {
    let _env_guard = RootSessionEnvGuard::acquire();
    let (dir, layout, repo) = setup_repo_and_layout();
    let cfg = Config::default();

    // AC-3: HookOutput strict protojson (no top-level metadata, nested user_markdown, empty systemMessage)
    let notice = ag_mem_types::HookOutput::user_notice_only("hello user".to_string());
    let nj = serde_json::to_value(&notice).unwrap();
    assert!(nj.get("metadata").is_none(), "no top-level metadata allowed: {nj}");
    assert_eq!(nj["injectSteps"][0]["systemMessage"]["systemMessage"], "");
    assert_eq!(nj["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"], "hello user");
    let stop_j = serde_json::to_value(ag_mem_types::HookOutput::allow_stop()).unwrap();
    assert_eq!(stop_j, serde_json::json!({ "decision": "allow" }));

    // AC-4: 3-state isolation FSM + PIN backfill when runtime.db absent
    let empty_layout = DataLayout::new(dir.path().join("fresh_data"));
    ensure_data_layout(&empty_layout).unwrap();
    {
        let gv = VaultStore::open_rw(&empty_layout.global_vault_db()).unwrap();
        let _pg = ag_mem_store::HumanPinGuard::acquire_for_test();
        op_record(
            &gv,
            ag_mem_types::GLOBAL_PROJECT_ID,
            "",
            "*",
            &RecordRequest {
                scope: Scope::Global,
                kind: MemoryKind::Convention,
                layer: MemoryLayer::L2Semantic,
                status: MemoryStatus::Active,
                pinned: true,
                origin: MemoryOrigin::CliHuman,
                title: "Global safety rule".to_string(),
                summary: "Use safe-trash only".to_string(),
                why_context: String::new(),
                body: String::new(),
                search_aliases: "safe-trash".to_string(),
                paths: vec![],
                symbols: vec![],
                tags: vec![],
                importance: 5,
                confidence: 1.0,
                supersedes_id: None,
                scope_branch: Some("*".to_string()),
            },
            &cfg,
        )
        .unwrap();
    }
    let sdk_tf = dir.path().join("sdk_only.jsonl");
    std::fs::write(&sdk_tf, "{\"source\":\"SYSTEM_SDK\",\"type\":\"SYSTEM_MESSAGE\",\"content\":\"boot\"}\n").unwrap();
    let ss_unk = handle_session_start(
        &HookPayload {
            conversation_id: Some("conv-unk-1".to_string()),
            workspace_paths: Some(vec![repo.to_string_lossy().to_string()]),
            transcript_path: Some(sdk_tf.to_string_lossy().to_string()),
            ..HookPayload::default()
        },
        &empty_layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(ss_unk.outcome, "deferred_unknown");

    // PreInvocation without runtime.db still backfills global PIN on RootConfirmed!
    let user_tf = dir.path().join("user_root.jsonl");
    std::fs::write(&user_tf, "{\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\"content\":\"ok\"}\n").unwrap();
    let pi_bf = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some("conv-unk-1".to_string()),
            workspace_paths: Some(vec![repo.to_string_lossy().to_string()]),
            transcript_path: Some(user_tf.to_string_lossy().to_string()),
            last_user_input: Some("ok".to_string()),
            ..HookPayload::default()
        },
        &empty_layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(pi_bf.outcome, "pin_backfilled");
    let inj = pi_bf.output.inject_steps.unwrap();
    assert!(inj[0].system_message.system_message.contains("GLOBAL-PIN"));

    // transcript_has_injected_pin ignores non-SYSTEM_SDK mentions
    let fake_pin_tf = dir.path().join("fake_pin.jsonl");
    std::fs::write(&fake_pin_tf, "{\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\"content\":\"<ag-memory-pin fake>\"}\n").unwrap();
    assert!(!ag_mem_hooks::transcript::transcript_has_injected_pin(fake_pin_tf.to_str().unwrap()));
    let real_pin_tf = dir.path().join("real_pin.jsonl");
    std::fs::write(&real_pin_tf, "{\"source\":\"SYSTEM_SDK\",\"type\":\"SYSTEM_MESSAGE\",\"content\":\"<ag-memory-pin project=\\\"x\\\">\"}\n").unwrap();
    assert!(ag_mem_hooks::transcript::transcript_has_injected_pin(real_pin_tf.to_str().unwrap()));

    // AC-5: Backgrounded run_command 4-state reconciliation + truncated preview + oversized >512KB line skip
    let ctx = resolve_workspace(repo.to_str().unwrap(), None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    rt.upsert_project(&ctx, now_ts()).unwrap();
    let conv_id = "conv-bg-v7";
    let chash = conv_hash(conv_id);
    rt.insert_pending_cmd(
        &format!("{chash}:15"),
        &chash,
        conv_id,
        &ctx.project_id,
        "*",
        15,
        "test",
        "cargo test",
        now_ts(),
    )
    .unwrap();
    let bg_tf = dir.path().join("bg.jsonl");
    let big_line = format!("{{\"type\":\"NOISE\",\"pad\":\"{}\"}}\n", "x".repeat(600 * 1024));
    let launch = "{\"step_index\":15,\"source\":\"MODEL\",\"type\":\"GENERIC\",\"status\":\"RUNNING\",\"content\":\"Tool is running as a background task. task id: conv-bg-v7/task-15\"}\n";
    std::fs::write(&bg_tf, format!("{big_line}{launch}")).unwrap();
    let _ = reconcile_pending_cmds_crash_ordered(&layout, &rt, conv_id, &chash, bg_tf.to_str().unwrap(), &cfg, now_ts(), false).unwrap();
    let list = rt.list_pending_cmds(&chash).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].status, "backgrounded");
    assert_eq!(list[0].task_id, "conv-bg-v7/task-15");

    // Append truncated-preview completion line
    let mut f = std::fs::OpenOptions::new().append(true).open(&bg_tf).unwrap();
    writeln!(f, "{{\"source\":\"SYSTEM\",\"type\":\"SYSTEM_MESSAGE\",\"content\":\"Task id \\\"conv-bg-v7/task-15\\\" finished with result: The tool's output was truncated. Command exited with code 101. Command output: boom\"}}").unwrap();
    drop(f);
    let rec = reconcile_pending_cmds_crash_ordered(&layout, &rt, conv_id, &chash, bg_tf.to_str().unwrap(), &cfg, now_ts(), false).unwrap();
    assert_eq!(rec, 1);
    assert!(rt.list_pending_cmds(&chash).unwrap().is_empty());

    // AC-6: PLANNER_RESPONSE-only conclusion extraction (ignores GENERIC tool output)
    let conc_tf = dir.path().join("conc.jsonl");
    std::fs::write(
        &conc_tf,
        "{\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"content\":\"Root cause fixed in auth.rs\"}\n{\"source\":\"MODEL\",\"type\":\"GENERIC\",\"content\":\"noisy tool stdout\"}\n",
    )
    .unwrap();
    let conc = ag_mem_hooks::transcript::extract_tail_assistant_conclusion(conc_tf.to_str().unwrap(), 200);
    assert_eq!(conc, "Root cause fixed in auth.rs");

    // AC-6: edit_file Edits[*].Replacement support
    let ptu = handle_post_tool_use(
        &HookPayload {
            conversation_id: Some("conv-edits-arr".to_string()),
            workspace_paths: Some(vec![repo.to_string_lossy().to_string()]),
            tool_call: Some(HookToolCall {
                name: "edit_file".to_string(),
                args: serde_json::json!({
                    "Path": repo.join("src/main.rs").to_string_lossy(),
                    "Edits": [{ "Target": "fn main() {}", "Replacement": "fn main() { ok(); }" }],
                }),
            }),
            ..HookPayload::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(ptu.outcome, "wal_appended");

    // AC-7: read_fd_bounded preserves O_NONBLOCK flag unchanged and drains bytes before POLLHUP
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let flags_before = unsafe { libc::fcntl(fds[0], libc::F_GETFL) };
    let msg = b"hello-pollhup";
    unsafe {
        libc::write(fds[1], msg.as_ptr().cast::<libc::c_void>(), msg.len());
        libc::close(fds[1]);
    }
    let got = read_fd_bounded(fds[0], 200, 1024).unwrap().unwrap();
    let flags_after = unsafe { libc::fcntl(fds[0], libc::F_GETFL) };
    unsafe { libc::close(fds[0]) };
    assert_eq!(got, "hello-pollhup");
    assert_eq!(flags_before & libc::O_NONBLOCK, flags_after & libc::O_NONBLOCK);
}

#[test]
fn v7_ac22_gc_transcript_isolation_readonly_subagent_skip_and_user_why_hygiene() {
    use ag_mem_hooks::transcript::{classify_transcript_isolation, IsolationState};

    let (_dir, layout, repo) = setup_repo_and_layout();
    let cfg = Config::default();
    let dir = tempfile::tempdir().unwrap();

    // 1. Transcript starting with USER_INPUT containing [AG-MEMORY-GC] MUST be SubagentConfirmed
    let gc_tf = dir.path().join("gc_transcript.jsonl");
    std::fs::write(
        &gc_tf,
        "{\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\"content\":\"<USER_REQUEST>\\n[AG-MEMORY-GC] Run unattended distillation\\n</USER_REQUEST>\"}\n",
    )
    .unwrap();
    assert_eq!(
        classify_transcript_isolation(gc_tf.to_str().unwrap(), true),
        IsolationState::SubagentConfirmed
    );

    // 2. Read-only subagent (has_file_edits=0) short-circuits with skip_log=true and zero RW rows
    let sub_conv = "subagent-readonly-v7";
    let sub_ptu = handle_post_tool_use(
        &HookPayload {
            conversation_id: Some(sub_conv.to_string()),
            parent_conversation_id: Some("root-parent".to_string()),
            workspace_paths: Some(vec![repo.to_string_lossy().to_string()]),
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
    assert_eq!(sub_ptu.outcome, "subagent_readonly_skip");
    assert!(sub_ptu.skip_log);

    let sub_stop = handle_stop(
        &HookPayload {
            conversation_id: Some(sub_conv.to_string()),
            parent_conversation_id: Some("root-parent".to_string()),
            workspace_paths: Some(vec![repo.to_string_lossy().to_string()]),
            fully_idle: Some(true),
            ..HookPayload::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(sub_stop.outcome, "subagent_readonly_skip");
    assert!(sub_stop.skip_log);

    // 3. Approval / slash command noise must NOT overwrite user_why & isolation_state becomes 'root'
    let _env_guard = RootSessionEnvGuard::acquire();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let ctx = resolve_workspace(repo.to_str().unwrap(), None).unwrap();
    rt.upsert_project(&ctx, now_ts()).unwrap();
    let c_main = "conv-why-hygiene-v7";
    let h_main = conv_hash(c_main);
    let _ = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(c_main.to_string()),
            workspace_paths: Some(vec![repo.to_string_lossy().to_string()]),
            last_user_input: Some("/boost Fix SQLite deadlocks in runtime store".to_string()),
            invocation_num: Some(0),
            ..HookPayload::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    let s1 = rt.get_session_seen(&h_main).unwrap().unwrap();
    assert_eq!(s1.isolation_state, "root");
    assert!(s1.user_why.starts_with("Fix SQLite deadlocks"));
    let orig_why = s1.user_why.clone();

    let _ = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(c_main.to_string()),
            workspace_paths: Some(vec![repo.to_string_lossy().to_string()]),
            last_user_input: Some("/boost 批准".to_string()),
            invocation_num: Some(1),
            ..HookPayload::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    let s2 = rt.get_session_seen(&h_main).unwrap().unwrap();
    assert_eq!(s2.user_why, orig_why, "approval filler must NOT overwrite user_why");
}
