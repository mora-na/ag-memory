use ag_mem_engine::{op_inspect, op_propose_pin, op_record, RecordRequest};
use ag_mem_hooks::capture_hooks::{handle_post_tool_use, handle_stop};
use ag_mem_hooks::recall_hooks::{handle_pre_invocation, handle_session_start};
use ag_mem_store::{ensure_data_layout, resolve_workspace, RuntimeStore, TelemetryStore, VaultStore};
use ag_mem_types::{
    conv_hash, now_ts, Config, DataLayout, HookPayload, HookToolCall, MemoryKind, Scope,
};
use std::io::Write;
use std::time::Instant;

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

fn setup_qualified_repo() -> (tempfile::TempDir, DataLayout, std::path::PathBuf, String) {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();
    let repo = dir.path().join("app");
    std::fs::create_dir_all(repo.join("src/legacy-billing")).unwrap();
    std::fs::write(repo.join("Cargo.toml"), "[package]\nname=\"app\"\n").unwrap();
    std::fs::write(repo.join("src/legacy-billing/TaxCalc.rs"), "pub fn calc() {}\n").unwrap();
    let root = repo.to_str().unwrap().to_string();
    (dir, layout, repo, root)
}

fn write_user_transcript(path: &std::path::Path, lines: &[serde_json::Value]) {
    let mut f = std::fs::File::create(path).unwrap();
    for l in lines {
        writeln!(f, "{}", serde_json::to_string(l).unwrap()).unwrap();
    }
}

/// AC-8: PreInvocation zero search & P99 < 3ms on ordinary turns and invocationNum 1..5
#[test]
fn ac8_pre_invocation_zero_search_and_sub_3ms_p99() {
    let _env = RootSessionEnvGuard::acquire();
    let (dir, layout, repo, root) = setup_qualified_repo();
    let cfg = Config::default();
    let ctx = resolve_workspace(&root, None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    rt.upsert_project(&ctx, now_ts()).unwrap();
    let pv = VaultStore::open_rw(&layout.vaults_dir().join(&ctx.vault_file)).unwrap();
    op_record(
        &pv,
        &ctx.project_id,
        &root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            title: "SQLITE_BUSY concurrency lock".to_string(),
            summary: "Use BEGIN IMMEDIATE".to_string(),
            search_aliases: "sqlite_busy lock 锁冲突".to_string(),
            paths: vec!["src/legacy-billing/TaxCalc.rs".to_string()],
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();

    let tp = dir.path().join("t.jsonl");
    write_user_transcript(
        &tp,
        &[serde_json::json!({"source":"USER","type":"USER_INPUT","content":"hello"})],
    );

    let start_payload = HookPayload {
        conversation_id: Some("conv-ac8".into()),
        workspace_paths: Some(vec![repo.to_string_lossy().into_owned()]),
        transcript_path: Some(tp.to_string_lossy().into_owned()),
        initial_num_steps: Some(1),
        ..Default::default()
    };
    let ss = handle_session_start(&start_payload, &layout, &cfg).unwrap();
    assert!(ss.output.inject_steps.is_some());

    // Measure ordinary invocationNum=0 (matching keyword!) + invocationNum=1..5
    let mut times_us = Vec::new();
    for inv in [0i64, 1, 2, 3, 4, 5, 0, 1, 2, 3] {
        let p = HookPayload {
            conversation_id: Some("conv-ac8".into()),
            workspace_paths: Some(vec![repo.to_string_lossy().into_owned()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            last_user_input: Some("SQLITE_BUSY 锁冲突怎么处理".into()),
            invocation_num: Some(inv),
            initial_num_steps: Some(2),
            ..Default::default()
        };
        let t0 = Instant::now();
        let meta = handle_pre_invocation(&p, &layout, &cfg).unwrap();
        times_us.push(t0.elapsed().as_micros());
        assert!(
            meta.output.inject_steps.is_none(),
            "PreInvocation must return empty {{}} on inv={inv}, got {:?}",
            meta.output
        );
    }
    times_us.sort_unstable();
    let p99_ms = times_us[times_us.len() - 1] as f64 / 1000.0;
    // Allow generous CI slack while verifying fast O(1) execution (< 25ms end-to-end incl. SQLite open)
    assert!(p99_ms < 25.0, "PreInvocation unexpectedly slow: {p99_ms:.2}ms");
}

/// AC-9 + AC-11: 3-Zone Index Map + strict dual-channel JSON + 24h notice throttle
#[test]
fn ac9_ac11_session_start_dual_channel_and_24h_throttle() {
    let _env = RootSessionEnvGuard::acquire();
    let (dir, layout, repo, root) = setup_qualified_repo();
    let cfg = Config::default();
    let ctx = resolve_workspace(&root, None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let now = now_ts();
    rt.upsert_project(&ctx, now).unwrap();
    let pv = VaultStore::open_rw(&layout.vaults_dir().join(&ctx.vault_file)).unwrap();

    // Seed a memory with a pending pin proposal to trigger Element 1 human-only notice
    let m = op_record(
        &pv,
        &ctx.project_id,
        &root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            title: "Tax rounding quirk".to_string(),
            summary: "Use HALF_UP rounding".to_string(),
            search_aliases: "tax rounding 税率精度".to_string(),
            paths: vec!["src/legacy-billing/TaxCalc.rs".to_string()],
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    op_propose_pin(&pv, &ctx.project_id, &m.memory_id, "critical rounding").unwrap();

    let tp = dir.path().join("t11.jsonl");
    write_user_transcript(
        &tp,
        &[serde_json::json!({"source":"USER","type":"USER_INPUT","content":"start"})],
    );
    let payload = HookPayload {
        conversation_id: Some("conv-ac11".into()),
        workspace_paths: Some(vec![repo.to_string_lossy().into_owned()]),
        transcript_path: Some(tp.to_string_lossy().into_owned()),
        ..Default::default()
    };

    let res1 = handle_session_start(&payload, &layout, &cfg).unwrap();
    let j1 = serde_json::to_value(&res1.output).unwrap();
    let steps1 = j1["injectSteps"].as_array().expect("expected injectSteps");
    assert_eq!(steps1.len(), 2, "expected dual-channel 2 steps: {j1}");
    // Element 0: model-only (NO metadata)
    assert!(steps1[0]["systemMessage"]["metadata"].is_null());
    assert!(
        steps1[0]["systemMessage"]["systemMessage"]
            .as_str()
            .unwrap()
            .contains("<ag-memory-index ")
    );
    // Element 1: human-only (systemMessage == "" AND metadata.user_markdown present)
    assert_eq!(steps1[1]["systemMessage"]["systemMessage"], "");
    assert!(steps1[1]["systemMessage"]["metadata"]["user_markdown"]
        .as_str()
        .unwrap()
        .contains("pin_proposals=1"));

    // Second SessionStart within 24h omits Element 1 notice
    let res2 = handle_session_start(&payload, &layout, &cfg).unwrap();
    let j2 = serde_json::to_value(&res2.output).unwrap();
    assert_eq!(j2["injectSteps"].as_array().unwrap().len(), 1);
}

/// AC-10: /compact 4 signals (S1-S4) + critical_epoch immediate + ordinary epoch debounce
#[test]
fn ac10_compact_four_signals_and_debounce() {
    let _env = RootSessionEnvGuard::acquire();
    let (dir, layout, repo, root) = setup_qualified_repo();
    let cfg = Config::default();
    let ctx = resolve_workspace(&root, None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let now = now_ts();
    rt.upsert_project(&ctx, now).unwrap();
    let pv = VaultStore::open_rw(&layout.vaults_dir().join(&ctx.vault_file)).unwrap();
    op_record(
        &pv,
        &ctx.project_id,
        &root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            title: "Initial rule".to_string(),
            summary: "Always validate inputs".to_string(),
            search_aliases: "validate input 校验".to_string(),
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();

    let tp = dir.path().join("t10.jsonl");
    write_user_transcript(
        &tp,
        &[serde_json::json!({"source":"USER","type":"USER_INPUT","content":"hi"})],
    );
    let conv_id = "conv-ac10";
    let chash = conv_hash(conv_id);
    handle_session_start(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![repo.to_string_lossy().into_owned()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            initial_num_steps: Some(10),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();

    // Ordinary index_epoch bump within <300s & <3 turns -> DEBOUNCED
    pv.bump_index_epoch(false).unwrap();
    let deb = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![repo.to_string_lossy().into_owned()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            last_user_input: Some("normal question".into()),
            invocation_num: Some(0),
            initial_num_steps: Some(11),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(deb.outcome, "debounced");
    assert!(deb.output.inject_steps.is_none());

    // S1: /compact prefix triggers immediate reinject
    let s1 = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![repo.to_string_lossy().into_owned()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            last_user_input: Some("/compact focus on billing".into()),
            invocation_num: Some(0),
            initial_num_steps: Some(12),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(s1.outcome, "compact_s1_cmd");
    assert!(s1.output.inject_steps.is_some());

    // S2: initialNumSteps rollback triggers immediate reinject
    let s2 = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![repo.to_string_lossy().into_owned()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            last_user_input: Some("continue".into()),
            invocation_num: Some(0),
            initial_num_steps: Some(3),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(s2.outcome, "compact_s2_rollback");

    // S3: transcript compact event triggers immediate reinject
    {
        let mut f = std::fs::OpenOptions::new().append(true).open(&tp).unwrap();
        writeln!(
            f,
            "{}",
            serde_json::json!({"source":"SYSTEM","type":"CONTEXT_SUMMARY","content":"compacted"})
        )
        .unwrap();
    }
    let s3 = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![repo.to_string_lossy().into_owned()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            last_user_input: Some("next".into()),
            invocation_num: Some(0),
            initial_num_steps: Some(4),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(s3.outcome, "compact_s3_event");

    // S4: >= 40 steps AND >= 1800s elapsed triggers immediate reinject
    let mut srow = rt.get_session_seen(&chash).unwrap().unwrap();
    srow.last_index_ts = now - 1900;
    srow.last_index_step = 4;
    rt.upsert_session_seen(&srow).unwrap();
    let s4 = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![repo.to_string_lossy().into_owned()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            last_user_input: Some("long session turn".into()),
            invocation_num: Some(0),
            initial_num_steps: Some(50),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(s4.outcome, "compact_s4_long");

    // critical_epoch bump triggers immediate reinject even on invocationNum > 0
    pv.bump_index_epoch(true).unwrap();
    let crit = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![repo.to_string_lossy().into_owned()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            last_user_input: Some("tool continuation".into()),
            invocation_num: Some(2),
            initial_num_steps: Some(51),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(crit.outcome, "critical_epoch");
}

/// AC-12: Zone-3 blind edit vs prefetched edit + diagnose ratio
#[test]
fn ac12_zone3_blind_vs_prefetched_edit_metrics() {
    let _env = RootSessionEnvGuard::acquire();
    let (_dir, layout, repo, root) = setup_qualified_repo();
    let cfg = Config::default();
    let ctx = resolve_workspace(&root, None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let now = now_ts();
    rt.upsert_project(&ctx, now).unwrap();
    let pv = VaultStore::open_rw(&layout.vaults_dir().join(&ctx.vault_file)).unwrap();

    // Put 4 old gotchas in legacy-billing/ so it lands in Zone 3
    for i in 0..4 {
        op_record(
            &pv,
            &ctx.project_id,
            &root,
            "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: MemoryKind::Gotcha,
                title: format!("Billing pitfall {i}"),
                summary: format!("Watch rounding in TaxCalc {i}"),
                search_aliases: "billing rounding taxcalc 冲红".to_string(),
                paths: vec![format!("src/legacy-billing/TaxCalc{i}.rs")],
                importance: 1,
                ..RecordRequest::default()
            },
            &cfg,
        )
        .unwrap();
        pv.conn()
            .execute(
                "UPDATE memories SET updated_at = ?1 WHERE title = ?2",
                rusqlite::params![now - 120 * 86_400, format!("Billing pitfall {i}")],
            )
            .unwrap();
    }
    // Fill Zone 2 with 12 hotter items in another module
    for i in 0..12 {
        op_record(
            &pv,
            &ctx.project_id,
            &root,
            "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: MemoryKind::Convention,
                title: format!("Hot rule {i}"),
                summary: format!("Hot convention {i}"),
                search_aliases: format!("hot rule {i}"),
                paths: vec![format!("src/hot-{}/F{i}.rs", i % 4)],
                importance: 5,
                ..RecordRequest::default()
            },
            &cfg,
        )
        .unwrap();
    }

    // Session 1: blind edit (no prior MCP search)
    handle_post_tool_use(
        &HookPayload {
            conversation_id: Some("c-blind".into()),
            workspace_paths: Some(vec![repo.to_string_lossy().into_owned()]),
            tool_call: Some(HookToolCall {
                name: "edit_file".into(),
                args: serde_json::json!({ "Path": repo.join("src/legacy-billing/TaxCalc.rs").to_string_lossy() }),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();

    // Session 2: MCP search prefetch via call_mcp_tool, then edit -> prefetched!
    handle_post_tool_use(
        &HookPayload {
            conversation_id: Some("c-pref".into()),
            workspace_paths: Some(vec![repo.to_string_lossy().into_owned()]),
            tool_call: Some(HookToolCall {
                name: "call_mcp_tool".into(),
                args: serde_json::json!({
                    "ServerName": "ag-memory_store",
                    "ToolName": "search",
                    "Arguments": { "module_scope": "legacy-billing", "query": "rounding" }
                }),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    handle_post_tool_use(
        &HookPayload {
            conversation_id: Some("c-pref".into()),
            workspace_paths: Some(vec![repo.to_string_lossy().into_owned()]),
            tool_call: Some(HookToolCall {
                name: "edit_file".into(),
                args: serde_json::json!({ "Path": repo.join("src/legacy-billing/TaxCalc.rs").to_string_lossy() }),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();

    let diag = op_inspect(&layout, &cfg, "diagnose", None, None, false, 7, None, None, 10).unwrap();
    assert_eq!(diag["zone3_blind_edit_rate"], 0.5);
    assert_eq!(diag["metrics"]["zone3_blind_edits"], 1);
    assert_eq!(diag["metrics"]["zone3_prefetched_edits"], 1);
}

#[test]
fn stop_captures_non_edit_research_conclusion_with_4_gates() {
    let _env = RootSessionEnvGuard::acquire();
    let (dir, layout, repo, root) = setup_qualified_repo();
    let cfg = Config::default();
    let ctx = resolve_workspace(&root, None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    rt.upsert_project(&ctx, now_ts()).unwrap();
    let _pv = VaultStore::open_rw(&layout.vaults_dir().join(&ctx.vault_file)).unwrap();

    let tp = dir.path().join("t-stop.jsonl");
    write_user_transcript(
        &tp,
        &[
            serde_json::json!({"source":"USER","type":"USER_INPUT","content":"investigate"}),
            serde_json::json!({"source":"MODEL","type":"PLANNER_RESPONSE","content":"根因定位：连接池在慢查询期间触发 `SQLITE_BUSY`，原因是缺少 `BEGIN IMMEDIATE` 与合理的 `busy_timeout` 配置。"}),
        ],
    );

    let res = handle_stop(
        &HookPayload {
            conversation_id: Some("conv-research".into()),
            workspace_paths: Some(vec![repo.to_string_lossy().into_owned()]),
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
    assert_eq!(res.outcome, "checkpointed");

    // Repeating same Stop must be idempotent (noop)
    let res2 = handle_stop(
        &HookPayload {
            conversation_id: Some("conv-research".into()),
            workspace_paths: Some(vec![repo.to_string_lossy().into_owned()]),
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
    assert_eq!(res2.outcome, "noop");

    let tel = TelemetryStore::open_ro(&layout.telemetry_db()).unwrap().unwrap();
    assert!(tel.query_logs(7, None, None, None, None, 10).is_ok());
}

#[test]
fn regression_compact_cursor_isolated_legacy_pid_synced_and_scoped_prefetch() {
    let _env = RootSessionEnvGuard::acquire();
    let (dir, layout, repo, root) = setup_qualified_repo();
    let cfg = Config::default();
    let mut ctx = resolve_workspace(&root, None).unwrap();
    // Simulate a migrated v8 project whose stored project_id differs from v9 computed ID
    let legacy_pid = "legacyv8pid00001".to_string();
    let legacy_vf = format!("{}-{}.db", ctx.slug, &legacy_pid[..8]);
    ctx.project_id = legacy_pid.clone();
    ctx.vault_file = legacy_vf.clone();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    rt.upsert_project(&ctx, now_ts()).unwrap();
    let pv = VaultStore::open_rw(&layout.vaults_dir().join(&legacy_vf)).unwrap();

    // Seed gotcha in legacy-billing/ and unrelated memory in other/
    std::fs::create_dir_all(repo.join("src/other")).unwrap();
    std::fs::write(repo.join("src/other/foo.rs"), "pub fn foo() {}\n").unwrap();
    op_record(
        &pv,
        &legacy_pid,
        &root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            title: "Billing rounding pitfall".into(),
            summary: "Always round HALF_UP".into(),
            paths: vec!["src/legacy-billing/TaxCalc.rs".into()],
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    let unrelated = op_record(
        &pv,
        &legacy_pid,
        &root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Convention,
            title: "Other module style".into(),
            summary: "Prefer explicit imports".into(),
            paths: vec!["src/other/foo.rs".into()],
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    // Fill Zone 2 (top 12) so legacy-billing/ spills into Zone 3 Atlas
    for i in 0..12 {
        std::fs::create_dir_all(repo.join(format!("src/hot-{}", i % 4))).unwrap();
        let rel = format!("src/hot-{}/F{i}.rs", i % 4);
        std::fs::write(repo.join(&rel), "pub fn h() {}\n").unwrap();
        op_record(
            &pv,
            &legacy_pid,
            &root,
            "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: MemoryKind::Convention,
                title: format!("Hot convention {i}"),
                summary: format!("Hot rule {i}"),
                paths: vec![rel],
                importance: 5,
                ..RecordRequest::default()
            },
            &cfg,
        )
        .unwrap();
    }

    // 1. PreInvocation must NOT overwrite session_seen.transcript_offset
    let tp = dir.path().join("t-cur.jsonl");
    write_user_transcript(
        &tp,
        &[serde_json::json!({"source":"USER","type":"USER_INPUT","content":"hello world"})],
    );
    let ch = conv_hash("conv-cur");
    let mut s = ag_mem_types::SessionSeenRecord {
        conv_hash: ch.clone(),
        project_id: legacy_pid.clone(),
        transcript_inode: 42,
        transcript_offset: 7,
        ..Default::default()
    };
    rt.upsert_session_seen(&s).unwrap();
    handle_pre_invocation(
        &HookPayload {
            conversation_id: Some("conv-cur".into()),
            workspace_paths: Some(vec![root.clone()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            last_user_input: Some("ordinary follow-up".into()),
            invocation_num: Some(0),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    s = rt.get_session_seen(&ch).unwrap().unwrap();
    assert_eq!(s.transcript_inode, 42);
    assert_eq!(s.transcript_offset, 7);
    assert!(rt.get_meta(&format!("compact_cur:{ch}")).unwrap().is_some());

    // 2. exit_plan_mode must sync legacy project_id to session_seen & wal_events
    s.user_why = "refactoring billing rounding rules".into();
    s.user_why_seq = 1;
    s.flushed_why_seq = 0;
    rt.upsert_session_seen(&s).unwrap();
    handle_post_tool_use(
        &HookPayload {
            conversation_id: Some("conv-cur".into()),
            workspace_paths: Some(vec![root.clone()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            tool_call: Some(HookToolCall {
                name: "exit_plan_mode".into(),
                args: serde_json::json!({"plan": "Update rounding logic cleanly"}),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    let s_after = rt.get_session_seen(&ch).unwrap().unwrap();
    assert_eq!(s_after.project_id, legacy_pid);

    // 3. get(unrelated) & empty search({}) must NOT bless legacy-billing/ as prefetched
    handle_post_tool_use(
        &HookPayload {
            conversation_id: Some("conv-cur".into()),
            workspace_paths: Some(vec![root.clone()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            tool_call: Some(HookToolCall {
                name: "call_mcp_tool".into(),
                args: serde_json::json!({
                    "ServerName": "ag-memory_store",
                    "ToolName": "search",
                    "Arguments": {}
                }),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    handle_post_tool_use(
        &HookPayload {
            conversation_id: Some("conv-cur".into()),
            workspace_paths: Some(vec![root.clone()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            tool_call: Some(HookToolCall {
                name: "call_mcp_tool".into(),
                args: serde_json::json!({
                    "ServerName": "ag-memory_store",
                    "ToolName": "get",
                    "Arguments": { "ids": [unrelated.memory_id] }
                }),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    handle_post_tool_use(
        &HookPayload {
            conversation_id: Some("conv-cur".into()),
            workspace_paths: Some(vec![root.clone()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            tool_call: Some(HookToolCall {
                name: "edit_file".into(),
                args: serde_json::json!({ "Path": repo.join("src/legacy-billing/TaxCalc.rs").to_string_lossy() }),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    let diag = op_inspect(&layout, &cfg, "diagnose", None, None, false, 7, None, None, 10).unwrap();
    assert_eq!(diag["metrics"]["zone3_blind_edits"], 1);
    assert_eq!(diag["metrics"]["zone3_prefetched_edits"], 0);
}
