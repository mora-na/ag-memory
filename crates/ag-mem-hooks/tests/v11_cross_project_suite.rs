use ag_mem_engine::{op_record, RecordRequest};
use ag_mem_hooks::capture_hooks::{handle_post_tool_use, handle_stop};
use ag_mem_hooks::recall_hooks::{handle_pre_invocation, handle_session_start};
use ag_mem_store::{
    ensure_data_layout, migrate_all_to_v11, resolve_paths_to_projects, resolve_workspace,
    RuntimeStore, TelemetryStore, VaultStore, WorkspacePolicy,
};
use ag_mem_text::{analyze_command, extract_explicit_paths_from_text, TechStack};
use ag_mem_types::{
    conv_hash, now_ts, Config, DataLayout, HookPayload, HookToolCall, MemoryKind, Scope,
    SCHEMA_VERSION,
};
use rusqlite::Connection;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct EnvGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
    prev_sub: Option<String>,
    prev_allow: Option<String>,
    prev_conv_id: Option<String>,
    prev_root_conv_id: Option<String>,
}

impl EnvGuard {
    fn acquire(allowlist: Option<&str>) -> Self {
        let lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev_sub = std::env::var("AG_MEMORY_SUBAGENT").ok();
        let prev_allow = std::env::var("AG_MEMORY_ALLOWED_WORKSPACES").ok();
        let prev_conv_id = std::env::var("ANTIGRAVITY_CONVERSATION_ID").ok();
        let prev_root_conv_id = std::env::var("ANTIGRAVITY_ROOT_CONVERSATION_ID").ok();
        std::env::remove_var("AG_MEMORY_SUBAGENT");
        std::env::remove_var("ANTIGRAVITY_CONVERSATION_ID");
        std::env::remove_var("ANTIGRAVITY_ROOT_CONVERSATION_ID");
        match allowlist {
            Some(v) => std::env::set_var("AG_MEMORY_ALLOWED_WORKSPACES", v),
            None => std::env::remove_var("AG_MEMORY_ALLOWED_WORKSPACES"),
        }
        Self {
            _lock: lock,
            prev_sub,
            prev_allow,
            prev_conv_id,
            prev_root_conv_id,
        }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (k, v) in [
            ("AG_MEMORY_SUBAGENT", &self.prev_sub),
            ("AG_MEMORY_ALLOWED_WORKSPACES", &self.prev_allow),
            ("ANTIGRAVITY_CONVERSATION_ID", &self.prev_conv_id),
            ("ANTIGRAVITY_ROOT_CONVERSATION_ID", &self.prev_root_conv_id),
        ] {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }
}

fn setup_two_repos() -> (tempfile::TempDir, DataLayout, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();

    let repo_a = dir.path().join("bdcgl_new");
    std::fs::create_dir_all(repo_a.join("src/main/java")).unwrap();
    std::fs::write(repo_a.join("pom.xml"), "<project></project>\n").unwrap();
    std::fs::write(repo_a.join("src/main/java/App.java"), "class App {}\n").unwrap();

    let repo_b = dir.path().join("ag-memory");
    std::fs::create_dir_all(repo_b.join("crates/core/src")).unwrap();
    std::fs::write(repo_b.join("Cargo.toml"), "[package]\nname=\"ag-memory\"\n").unwrap();
    std::fs::write(repo_b.join("crates/core/src/lib.rs"), "pub fn run() {}\n").unwrap();

    (dir, layout, repo_a, repo_b)
}

fn append_jsonl(path: &std::path::Path, val: &serde_json::Value) {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    writeln!(f, "{}", val).unwrap();
}

#[test]
fn cmd_analyzer_tracks_wrapper_runner_and_mutating_cwd_hints() {
    let a1 = analyze_command("env -C /tmp/rust-repo cargo test --workspace").unwrap();
    assert_eq!(a1.classification.category, "test");
    assert_eq!(a1.effective_cwd_hints, vec!["/tmp/rust-repo"]);
    assert_eq!(a1.tech_stacks, vec![TechStack::Rust]);

    let a2 = analyze_command("uv --directory /tmp/py-repo run pytest -q").unwrap();
    assert_eq!(a2.classification.category, "test");
    assert_eq!(a2.effective_cwd_hints, vec!["/tmp/py-repo"]);
    assert!(a2.tech_stacks.contains(&TechStack::Python));

    let a3 = analyze_command("cd /tmp/java-repo && mvn -o test -Dtest=Foo").unwrap();
    assert_eq!(a3.classification.category, "test");
    assert_eq!(a3.effective_cwd_hints, vec!["/tmp/java-repo"]);
    assert_eq!(a3.tech_stacks, vec![TechStack::Java]);

    // Bare python3 script carries no strong ecosystem tech stack
    let a4 = analyze_command("python3 -c 'print(1)'").unwrap();
    assert!(a4.tech_stacks.is_empty());

    // Non-mutating cd + ls is read-only -> None
    assert!(analyze_command("cd /tmp/other && ls -la").is_none());
}

#[test]
fn path_extractor_and_nonexistent_planned_file_attribution() {
    let _env = EnvGuard::acquire(None);
    let (_dir, layout, _repo_a, repo_b) = setup_two_repos();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let ctx_b = resolve_workspace(&repo_b.to_string_lossy(), None).unwrap();
    rt.upsert_project(&ctx_b, now_ts()).unwrap();

    // Planned non-existent file inside repo_b MUST still resolve to repo_b (never fallback to A)
    let planned = repo_b.join("crates/new_mod/src/planned.rs");
    let text = format!(
        "Create {} and update {}",
        planned.display(),
        repo_b.join("Cargo.toml").display()
    );
    let extracted = extract_explicit_paths_from_text(&text);
    assert_eq!(extracted.len(), 2);

    let res = resolve_paths_to_projects(&extracted, Some(&rt), &WorkspacePolicy::from_paths(vec![]));
    assert_eq!(res.unique_project().unwrap().project_id, ctx_b.project_id);
}

#[test]
fn replay_conv_f84cfd86_routes_all_wal_to_b_and_zero_to_a() {
    let _env = EnvGuard::acquire(None);
    let (dir, layout, repo_a, repo_b) = setup_two_repos();
    let cfg = Config::default();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let ctx_a = resolve_workspace(&repo_a.to_string_lossy(), None).unwrap();
    let ctx_b = resolve_workspace(&repo_b.to_string_lossy(), None).unwrap();
    rt.upsert_project(&ctx_a, now_ts()).unwrap();
    rt.upsert_project(&ctx_b, now_ts()).unwrap();

    // Put a Zone-3 gotcha in B so we verify 0 false blind edit before B index is injected
    let vb = VaultStore::open_rw(&layout.vaults_dir().join(&ctx_b.vault_file)).unwrap();
    for i in 0..12 {
        op_record(
            &vb,
            &ctx_b.project_id,
            &ctx_b.root_path,
            "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: if i == 0 {
                    MemoryKind::Gotcha
                } else {
                    MemoryKind::Convention
                },
                title: format!("Rule {i}"),
                summary: format!("Detail rule {i}"),
                search_aliases: format!("rule detail {i}"),
                paths: vec![if i == 0 {
                    "crates/core/src/lib.rs".into()
                } else {
                    format!("crates/hot-{i}/src/lib.rs")
                }],
                importance: if i == 0 { 2 } else { 5 },
                ..RecordRequest::default()
            },
            &cfg,
        )
        .unwrap();
    }

    let tp = dir.path().join("f84.jsonl");
    append_jsonl(
        &tp,
        &serde_json::json!({"source":"USER","type":"USER_INPUT","content":"fix ag-memory core"}),
    );
    let conv_id = "f84cfd86-test";
    let root_a = repo_a.to_string_lossy().into_owned();
    let target_b_file = repo_b.join("crates/core/src/lib.rs").to_string_lossy().into_owned();

    // SessionStart in container A
    handle_session_start(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![root_a.clone()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            initial_num_steps: Some(1),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();

    // PreInvocation user prompt explicitly pointing at repo_b -> Dynamic Pivot injects B!
    let pre = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![root_a.clone()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            last_user_input: Some(format!("Fix attribution bug in {target_b_file}")),
            invocation_num: Some(0),
            initial_num_steps: Some(2),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(pre.project_id, ctx_b.project_id);
    assert_eq!(pre.outcome, "backfill");

    // exit_plan_mode mentioning repo_b (and negating repo_a) -> ONLY B receives plan_why + user_why
    handle_post_tool_use(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![root_a.clone()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            last_user_input: Some(format!("Fix bug in {target_b_file}")),
            tool_call: Some(HookToolCall {
                name: "exit_plan_mode".into(),
                args: serde_json::json!({
                    "plan": format!("Edit {target_b_file} (do NOT touch {})", repo_a.display())
                }),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();

    // Edit file in repo_b
    handle_post_tool_use(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![root_a.clone()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            tool_call: Some(HookToolCall {
                name: "edit_file".into(),
                args: serde_json::json!({ "Path": target_b_file, "Replacement": "pub fn run() { let x = 1; }" }),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();

    // Run cargo test (fail then fix) with container A cwd -> L3 affinity + Rust tech stack routes to B!
    append_jsonl(
        &tp,
        &serde_json::json!({"step_index":10,"exit_code":101,"stderr":"test failed"}),
    );
    handle_post_tool_use(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![root_a.clone()]),
            cwd: Some(root_a.clone()),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            step_idx: Some(10),
            tool_call: Some(HookToolCall {
                name: "run_command".into(),
                args: serde_json::json!({ "CommandLine": "cargo test --workspace" }),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    append_jsonl(
        &tp,
        &serde_json::json!({"step_index":11,"exit_code":0,"stdout":"ok"}),
    );
    handle_post_tool_use(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![root_a.clone()]),
            cwd: Some(root_a.clone()),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            step_idx: Some(11),
            tool_call: Some(HookToolCall {
                name: "run_command".into(),
                args: serde_json::json!({ "CommandLine": "cargo test --workspace" }),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();

    // Stop hook with conclusion
    append_jsonl(
        &tp,
        &serde_json::json!({"source":"MODEL","type":"PLANNER_RESPONSE","content":"Fixed root cause in `crates/core/src/lib.rs` and verified all Rust tests pass."}),
    );
    handle_stop(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![root_a]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            termination_reason: Some("NO_TOOL_CALL".into()),
            fully_idle: Some(true),
            continuation_active: Some(false),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();

    // Verify A has ZERO WAL rows (vault file may not even exist)
    let a_cnt: i64 = match VaultStore::open_ro(&layout.vaults_dir().join(&ctx_a.vault_file)).unwrap() {
        Some(va) => va
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM wal_events WHERE conversation_id = ?1",
                [conv_id],
                |r| r.get(0),
            )
            .unwrap(),
        None => 0,
    };
    assert_eq!(a_cnt, 0, "container A must have 0 WAL rows for B session");

    // Verify B has full context and synced stop seq
    let b_types: Vec<String> = vb
        .conn()
        .prepare("SELECT event_type FROM wal_events WHERE conversation_id = ?1 ORDER BY id ASC")
        .unwrap()
        .query_map([conv_id], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for required in ["user_why", "plan_why", "file_edit", "cmd_fail", "cmd_fix", "turn_stop"] {
        assert!(
            b_types.iter().any(|t| t == required),
            "missing {required} in B WAL: {b_types:?}"
        );
    }
    let (edit_seq, stop_seq): (i64, i64) = vb
        .conn()
        .query_row(
            "SELECT edit_seq, last_stop_edit_seq FROM wal_episodes WHERE project_id = ?1 AND conversation_id = ?2",
            [&ctx_b.project_id, conv_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(edit_seq, stop_seq);

    // Verify 0 false zone3_blind_edit metrics were emitted for the B edit
    let blind_cnt: i64 = match TelemetryStore::open_ro(&layout.telemetry_db()).unwrap() {
        Some(tel) => tel
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM tool_metrics WHERE metric_type = 'zone3_blind_edit'",
                [],
                |r| r.get(0),
            )
            .unwrap(),
        None => 0,
    };
    assert_eq!(blind_cnt, 0, "expected 0 false zone3_blind_edit metrics in B replay");
}

#[test]
fn multi_project_ebc3a6c4_isolates_failed_cats_and_fans_out_stop() {
    let _env = EnvGuard::acquire(None);
    let (dir, layout, repo_a, repo_b) = setup_two_repos();
    let cfg = Config::default();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let ctx_a = resolve_workspace(&repo_a.to_string_lossy(), None).unwrap();
    let ctx_b = resolve_workspace(&repo_b.to_string_lossy(), None).unwrap();
    rt.upsert_project(&ctx_a, now_ts()).unwrap();
    rt.upsert_project(&ctx_b, now_ts()).unwrap();

    let tp = dir.path().join("ebc.jsonl");
    let conv_id = "ebc3a6c4-test";
    let ch = conv_hash(conv_id);
    rt.record_session_user_why(&ch, "sync both repos cleanly", now_ts())
        .unwrap();

    // Edit both A and B
    for p in [
        repo_a.join("src/main/java/App.java"),
        repo_b.join("crates/core/src/lib.rs"),
    ] {
        handle_post_tool_use(
            &HookPayload {
                conversation_id: Some(conv_id.into()),
                workspace_paths: Some(vec![repo_a.to_string_lossy().into_owned()]),
                transcript_path: Some(tp.to_string_lossy().into_owned()),
                tool_call: Some(HookToolCall {
                    name: "edit_file".into(),
                    args: serde_json::json!({ "Path": p.to_string_lossy(), "Replacement": "changed" }),
                }),
                ..Default::default()
            },
            &layout,
            &cfg,
        )
        .unwrap();
    }

    // Fail `mvn test` in A, then PASS `cargo test` in B -> B must NOT emit a false cmd_fix!
    append_jsonl(&tp, &serde_json::json!({"step_index":20,"exit_code":1,"stderr":"mvn fail"}));
    handle_post_tool_use(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![repo_a.to_string_lossy().into_owned()]),
            cwd: Some(repo_a.to_string_lossy().into_owned()),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            step_idx: Some(20),
            tool_call: Some(HookToolCall {
                name: "run_command".into(),
                args: serde_json::json!({ "CommandLine": format!("mvn -f {} test", repo_a.join("pom.xml").display()) }),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();

    append_jsonl(&tp, &serde_json::json!({"step_index":21,"exit_code":0,"stdout":"cargo ok"}));
    handle_post_tool_use(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![repo_a.to_string_lossy().into_owned()]),
            cwd: Some(repo_a.to_string_lossy().into_owned()),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            step_idx: Some(21),
            tool_call: Some(HookToolCall {
                name: "run_command".into(),
                args: serde_json::json!({ "CommandLine": format!("cargo test --manifest-path {}", repo_b.join("Cargo.toml").display()) }),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();

    append_jsonl(
        &tp,
        &serde_json::json!({"source":"MODEL","type":"PLANNER_RESPONSE","content":"Updated both projects."}),
    );
    handle_stop(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![repo_a.to_string_lossy().into_owned()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            termination_reason: Some("NO_TOOL_CALL".into()),
            fully_idle: Some(true),
            continuation_active: Some(false),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();

    let sp_dbg = rt.list_session_projects(&ch).unwrap();
    assert_eq!(
        sp_dbg.iter().filter(|s| s.edit_count > 0).count(),
        2,
        "expected 2 edited projects, got {sp_dbg:?} (a={}, b={})",
        ctx_a.project_id,
        ctx_b.project_id
    );
    let va = VaultStore::open_ro(&layout.vaults_dir().join(&ctx_a.vault_file))
        .unwrap()
        .unwrap();
    let vb = VaultStore::open_ro(&layout.vaults_dir().join(&ctx_b.vault_file))
        .unwrap()
        .unwrap();
    for (label, v) in [("A", &va), ("B", &vb)] {
        let types: Vec<String> = v
            .conn()
            .prepare("SELECT event_type FROM wal_events WHERE conversation_id = ?1")
            .unwrap()
            .query_map([conv_id], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert!(types.iter().any(|t| t == "user_why"), "{label} missing user_why: {types:?}");
        assert!(types.iter().any(|t| t == "turn_stop"), "{label} missing turn_stop: {types:?}");
        let mp: String = v
            .conn()
            .query_row(
                "SELECT payload_json FROM wal_events WHERE conversation_id = ?1 AND event_type = 'turn_stop' LIMIT 1",
                [conv_id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(mp.contains("\"multi_project\":true"), "{label} turn_stop missing multi_project flag: {mp}");
    }
    let b_fix: i64 = vb
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM wal_events WHERE conversation_id = ?1 AND event_type = 'cmd_fix'",
            [conv_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(b_fix, 0, "B must NOT emit false cmd_fix from A's cmd_fail");
}

#[test]
fn mid_turn_pivot_suppresses_notices_research_conclusion_routes_and_policy_blocks() {
    let (dir, layout, repo_a, repo_b) = setup_two_repos();
    let cfg = Config::default();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let ctx_a = resolve_workspace(&repo_a.to_string_lossy(), None).unwrap();
    let ctx_b = resolve_workspace(&repo_b.to_string_lossy(), None).unwrap();
    rt.upsert_project(&ctx_a, now_ts()).unwrap();
    rt.upsert_project(&ctx_b, now_ts()).unwrap();

    // Seed B with a memory so pivot injects non-empty XML
    let vb = VaultStore::open_rw(&layout.vaults_dir().join(&ctx_b.vault_file)).unwrap();
    op_record(
        &vb,
        &ctx_b.project_id,
        &ctx_b.root_path,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Decision,
            title: "Pivot seed decision".into(),
            summary: "Always preserve cursor invariants".into(),
            search_aliases: "pivot cursor invariant".into(),
            paths: vec!["crates/core/src/lib.rs".into()],
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();

    let tp = dir.path().join("pivot.jsonl");
    append_jsonl(
        &tp,
        &serde_json::json!({"source":"USER","type":"USER_INPUT","content":"inspect repo"}),
    );

    // 1. Mid-turn pivot (inv_num > 0) after editing B injects once with no user notice, then fast_noop
    {
        let _env = EnvGuard::acquire(None);
        handle_post_tool_use(
            &HookPayload {
                conversation_id: Some("conv-piv".into()),
                workspace_paths: Some(vec![repo_a.to_string_lossy().into_owned()]),
                transcript_path: Some(tp.to_string_lossy().into_owned()),
                tool_call: Some(HookToolCall {
                    name: "edit_file".into(),
                    args: serde_json::json!({ "Path": repo_b.join("crates/core/src/lib.rs").to_string_lossy() }),
                }),
                ..Default::default()
            },
            &layout,
            &cfg,
        )
        .unwrap();
        let p1 = handle_pre_invocation(
            &HookPayload {
                conversation_id: Some("conv-piv".into()),
                workspace_paths: Some(vec![repo_a.to_string_lossy().into_owned()]),
                transcript_path: Some(tp.to_string_lossy().into_owned()),
                invocation_num: Some(1),
                ..Default::default()
            },
            &layout,
            &cfg,
        )
        .unwrap();
        let p1_sp = rt.list_session_projects(&conv_hash("conv-piv")).unwrap();
        let b_mem_cnt: i64 = vb
            .conn()
            .query_row("SELECT COUNT(*) FROM memories WHERE status='active'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            p1.outcome, "dynamic_pivot_backfill",
            "p1={p1:?}, sp={p1_sp:?}, b_mem_cnt={b_mem_cnt}, ctx_a={}, ctx_b={}",
            ctx_a.project_id, ctx_b.project_id
        );
        assert_eq!(p1.project_id, ctx_b.project_id);
        let p2 = handle_pre_invocation(
            &HookPayload {
                conversation_id: Some("conv-piv".into()),
                workspace_paths: Some(vec![repo_a.to_string_lossy().into_owned()]),
                transcript_path: Some(tp.to_string_lossy().into_owned()),
                invocation_num: Some(2),
                ..Default::default()
            },
            &layout,
            &cfg,
        )
        .unwrap();
        assert_eq!(p2.outcome, "fast_noop");

        // 2. research_conclusion routes outside turn_stop loop to L1 target B
        let tp_rc = dir.path().join("rc.jsonl");
        append_jsonl(
            &tp_rc,
            &serde_json::json!({
                "source": "USER",
                "type": "USER_INPUT",
                "content": format!("请排查 {} 的并发竞态根因", repo_b.join("crates/core/src/lib.rs").display())
            }),
        );
        append_jsonl(
            &tp_rc,
            &serde_json::json!({
                "source":"MODEL",
                "type":"PLANNER_RESPONSE",
                "content": format!("根因定位：在 `{}` 中需要保持锁顺序一致并先获取目标键再执行写入操作，避免并发竞态。", repo_b.join("crates/core/src/lib.rs").display())
            }),
        );
        let rc = handle_stop(
            &HookPayload {
                conversation_id: Some("conv-rc".into()),
                workspace_paths: Some(vec![repo_a.to_string_lossy().into_owned()]),
                transcript_path: Some(tp_rc.to_string_lossy().into_owned()),
                termination_reason: Some("NO_TOOL_CALL".into()),
                fully_idle: Some(true),
                continuation_active: Some(false),
                ..Default::default()
            },
            &layout,
            &cfg,
        )
        .unwrap();
        assert_eq!(rc.outcome, "checkpointed");
        assert_eq!(rc.project_id, ctx_b.project_id);
    }

    // 3. WorkspacePolicy Allowlist([A]) blocks hook writes into B
    {
        let allow_a = repo_a.to_string_lossy().into_owned();
        let _env = EnvGuard::acquire(Some(&allow_a));
        let blocked = handle_post_tool_use(
            &HookPayload {
                conversation_id: Some("conv-pol".into()),
                workspace_paths: Some(vec![allow_a]),
                tool_call: Some(HookToolCall {
                    name: "edit_file".into(),
                    args: serde_json::json!({ "Path": repo_b.join("crates/core/src/lib.rs").to_string_lossy() }),
                }),
                ..Default::default()
            },
            &layout,
            &cfg,
        )
        .unwrap();
        assert_eq!(blocked.outcome, "forbidden_workspace");
        let _ = TelemetryStore::open_ro(&layout.telemetry_db());
    }
}

#[test]
fn migrate_v10_to_v11_backfills_session_projects_and_slims_session_seen() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    std::fs::create_dir_all(layout.vaults_dir()).unwrap();

    // Synthesize a minimal v10 runtime.db
    {
        let c = Connection::open(layout.runtime_db()).unwrap();
        c.execute_batch(
            "CREATE TABLE runtime_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
             INSERT INTO runtime_meta VALUES ('schema_version', '10');
             CREATE TABLE projects (
                 project_id TEXT PRIMARY KEY, slug TEXT NOT NULL, root_path TEXT NOT NULL,
                 remote_hash TEXT NOT NULL DEFAULT '', canonical_remote_hash TEXT NOT NULL DEFAULT '',
                 default_branch TEXT NOT NULL DEFAULT 'main', vault_file TEXT NOT NULL,
                 pending_wal_count INTEGER NOT NULL DEFAULT 0, oldest_pending_ts INTEGER NOT NULL DEFAULT 0,
                 last_seen_at INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
             ) STRICT;
             CREATE TABLE session_seen (
                 conv_hash TEXT PRIMARY KEY, project_id TEXT NOT NULL DEFAULT '',
                 is_isolated_gate INTEGER NOT NULL DEFAULT 0, isolation_state TEXT NOT NULL DEFAULT 'unknown',
                 has_file_edits INTEGER NOT NULL DEFAULT 0, user_why TEXT NOT NULL DEFAULT '',
                 user_why_seq INTEGER NOT NULL DEFAULT 0, flushed_why_seq INTEGER NOT NULL DEFAULT 0,
                 last_failed_cats_json TEXT NOT NULL DEFAULT '[]',
                 transcript_inode INTEGER NOT NULL DEFAULT 0, transcript_offset INTEGER NOT NULL DEFAULT 0,
                 compact_inode INTEGER NOT NULL DEFAULT 0, compact_offset INTEGER NOT NULL DEFAULT 0,
                 session_turn_seq INTEGER NOT NULL DEFAULT 0, last_user_input_hash TEXT NOT NULL DEFAULT '',
                 last_index_epoch INTEGER NOT NULL DEFAULT 0, last_critical_epoch INTEGER NOT NULL DEFAULT 0,
                 last_index_hash TEXT NOT NULL DEFAULT '', last_index_turn INTEGER NOT NULL DEFAULT 0,
                 last_index_step INTEGER NOT NULL DEFAULT 0, last_index_ts INTEGER NOT NULL DEFAULT 0,
                 last_initial_steps INTEGER NOT NULL DEFAULT 0, queried_paths_json TEXT NOT NULL DEFAULT '[]',
                 last_conclusion_hash TEXT NOT NULL DEFAULT '', conclusion_emit_count INTEGER NOT NULL DEFAULT 0,
                 updated_at INTEGER NOT NULL
             ) STRICT;
             INSERT INTO session_seen VALUES (
                 'ch1', 'proj-x', 0, 'root', 1, 'why-text', 3, 2, '[\"test\"]',
                 11, 22, 33, 44, 5, 'ih', 7, 1, 'idxhash', 4, 9, 1700000000,
                 9, '[\"mod:core\"]', 'chash', 1, 1700000100
             );",
        )
        .unwrap();
    }

    let mig = migrate_all_to_v11(&layout).unwrap();
    assert!(mig.contains(&"runtime.db".to_string()));
    // Idempotent second call
    assert!(migrate_all_to_v11(&layout).unwrap().is_empty());

    let rt = RuntimeStore::open_ro(&layout.runtime_db()).unwrap().unwrap();
    assert_eq!(
        rt.get_meta("schema_version").unwrap().as_deref(),
        Some(SCHEMA_VERSION.to_string().as_str())
    );
    let ss = rt.get_session_seen("ch1").unwrap().unwrap();
    assert_eq!(ss.user_why, "why-text");
    assert_eq!(ss.user_why_seq, 3);
    assert_eq!(ss.transcript_inode, 11);

    let sp = rt.get_session_project("ch1", "proj-x").unwrap().unwrap();
    assert_eq!(sp.edit_count, 1);
    assert_eq!(sp.flushed_why_seq, 2);
    assert_eq!(sp.last_failed_cats, vec!["test"]);
    assert_eq!(sp.queried_paths, vec!["mod:core"]);
    assert_eq!(sp.last_index_hash, "idxhash");
}
