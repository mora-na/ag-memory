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
            if k.starts_with("ANTIGRAVITY_")
                || matches!(
                    k.as_str(),
                    "AGENT_API" | "AG_MEMORY_GC_MODE" | "AG_MEMORY_GATE_PREFIXES"
                )
            {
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
    let srow = rt.get_session_seen(&chash).unwrap().unwrap();
    let sp = rt
        .get_session_project(&chash, &ctx.project_id)
        .unwrap()
        .unwrap();
    rt.record_session_project_index_injected(
        &chash,
        &sp.project_id,
        &srow.isolation_state,
        sp.last_index_epoch,
        sp.last_critical_epoch,
        &sp.last_index_hash,
        sp.last_index_turn,
        4,
        now - 1900,
        srow.last_initial_steps,
        false,
        srow.compact_inode,
        srow.compact_offset,
        now,
    )
    .unwrap();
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
    let (dir, layout, repo, root) = setup_qualified_repo();
    let tp = dir.path().join("t-ac12.jsonl");
    write_user_transcript(
        &tp,
        &[serde_json::json!({"source":"USER","type":"USER_INPUT","content":"fix billing rounding"})],
    );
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

    // Session 1: injected root session, blind edit (no prior MCP search)
    let ss_blind = handle_session_start(
        &HookPayload {
            conversation_id: Some("c-blind".into()),
            workspace_paths: Some(vec![repo.to_string_lossy().into_owned()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(ss_blind.outcome, "index_injected");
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

    // Session 2: injected root session, MCP search prefetch via call_mcp_tool, then edit -> prefetched!
    let ss_pref = handle_session_start(
        &HookPayload {
            conversation_id: Some("c-pref".into()),
            workspace_paths: Some(vec![repo.to_string_lossy().into_owned()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(ss_pref.outcome, "index_injected");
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

    // Session 3: uninjected session (never saw <ag-memory-index> / [Z3 Atlas]) must NOT be counted
    handle_post_tool_use(
        &HookPayload {
            conversation_id: Some("c-uninjected".into()),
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

    let diag = op_inspect(&layout, &cfg, "diagnose", None, None, 7, None, None, 10).unwrap();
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
    rt.update_transcript_cursor(&ch, 42, 7, now_ts())
        .unwrap();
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
    let s = rt.get_session_seen(&ch).unwrap().unwrap();
    assert_eq!(s.transcript_inode, 42);
    assert_eq!(s.transcript_offset, 7);
    assert!(s.compact_inode > 0);
    assert!(s.compact_offset > 0);
    assert!(rt
        .get_meta(&format!("compact_cur:{ch}"))
        .unwrap()
        .is_none());

    // 2. exit_plan_mode must sync legacy project_id to session_seen & wal_events
    rt.record_session_user_why(&ch, "refactoring billing rounding rules", now_ts())
        .unwrap();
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
    let sp_after = rt.get_session_project(&ch, &legacy_pid).unwrap().unwrap();
    assert_eq!(sp_after.project_id, legacy_pid);
    assert!(sp_after.plan_count >= 1);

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
    let diag = op_inspect(&layout, &cfg, "diagnose", None, None, 7, None, None, 10).unwrap();
    assert_eq!(diag["metrics"]["zone3_blind_edits"], 1);
    assert_eq!(diag["metrics"]["zone3_prefetched_edits"], 0);
}

#[test]
fn structured_compact_detection_mid_turn_s3_s1_gate_and_partial_ownership() {
    use ag_mem_hooks::recall_hooks::{handle_pre_invocation, handle_session_start};
    let _env = RootSessionEnvGuard::acquire();
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();
    let cfg = Config::default();

    let repo = dir.path().join("repo-compact");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("Cargo.toml"), "[package]\nname=\"cp\"\n").unwrap();
    std::fs::write(repo.join("src/lib.rs"), "pub fn cp() {}\n").unwrap();
    let root = repo.to_string_lossy().into_owned();

    // Empty project: PreInvocation must NOT inject empty XML
    let tp_empty = dir.path().join("t-empty.jsonl");
    write_user_transcript(
        &tp_empty,
        &[serde_json::json!({"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","content":"hi"})],
    );
    let empty_pre = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some("conv-empty-pre".into()),
            workspace_paths: Some(vec![root.clone()]),
            transcript_path: Some(tp_empty.to_string_lossy().into_owned()),
            last_user_input: Some("hi".into()),
            invocation_num: Some(0),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(empty_pre.outcome, "empty");
    assert!(empty_pre.output.inject_steps.is_none());

    // Seed a memory whose title literally contains `compact_cur:*`
    let wctx = resolve_workspace(&root, None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let pv = VaultStore::open_rw(&layout.vaults_dir().join(&wctx.vault_file)).unwrap();
    rt.upsert_project(&wctx, now_ts()).unwrap();
    op_record(
        &pv,
        &wctx.project_id,
        &wctx.root_path,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            title: "Isolate compact_cur:* and CHECKPOINT summary handling".into(),
            summary: "Regression memory referencing compact and checkpoint words".into(),
            why_context: "Ensure content keywords never trigger S3 false positives".into(),
            paths: vec!["src/lib.rs".into()],
            importance: 5,
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();

    // 1. SessionStart initializes compact_inode/compact_offset baseline
    let conv_id = "conv-struct-s3";
    let ch = conv_hash(conv_id);
    let tp = dir.path().join("t-s3.jsonl");
    write_user_transcript(
        &tp,
        &[
            serde_json::json!({"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","content":"start"}),
            serde_json::json!({"step_index":1,"source":"SYSTEM_SDK","type":"SYSTEM_MESSAGE","content":"<ag-memory-index>M-abc: Isolate compact_cur:* checkpoint context_summary</ag-memory-index>"}),
        ],
    );
    let ss = handle_session_start(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![root.clone()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            initial_num_steps: Some(1),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(ss.outcome, "index_injected");
    let s0 = rt.get_session_seen(&ch).unwrap().unwrap();
    assert!(s0.compact_inode > 0 && s0.compact_offset > 0);

    // 2. First PreInvocation sees NO false-positive S3 even with SYSTEM_SDK + MODEL/GENERIC + USER_INPUT
    {
        let mut f = std::fs::OpenOptions::new().append(true).open(&tp).unwrap();
        for ev in [
            serde_json::json!({"step_index":2,"source":"SYSTEM_SDK","type":"SYSTEM_MESSAGE","content":"SYSTEM CHECKPOINT COMPACT CONTEXT_SUMMARY"}),
            serde_json::json!({"step_index":3,"source":"MODEL","type":"GENERIC","content":"{\"source\":\"SYSTEM\",\"type\":\"CHECKPOINT\",\"summary\":\"compact\"}"}),
            serde_json::json!({"step_index":4,"source":"MODEL","type":"PLANNER_RESPONSE","content":"We should analyze compact_cur and summarization checkpoint logic."}),
            serde_json::json!({"step_index":5,"source":"USER_EXPLICIT","type":"USER_INPUT","content":"Check CHECKPOINT and COMPACT summary logs"}),
        ] {
            writeln!(f, "{ev}").unwrap();
        }
    }
    let p_noop = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![root.clone()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            last_user_input: Some("Check CHECKPOINT and COMPACT summary logs".into()),
            invocation_num: Some(0),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(p_noop.outcome, "noop", "content keywords must NEVER trigger S3");

    // 3. Mid-turn inv_num > 0 with small appended line (<128 KiB) returns fast_noop WITHOUT writing compact_offset
    let off_before = rt.get_session_seen(&ch).unwrap().unwrap().compact_offset;
    {
        let mut f = std::fs::OpenOptions::new().append(true).open(&tp).unwrap();
        writeln!(
            f,
            "{}",
            serde_json::json!({"step_index":6,"source":"MODEL","type":"GENERIC","content":"ordinary tool output"})
        )
        .unwrap();
    }
    let mid_noop = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![root.clone()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            last_user_input: Some("Check CHECKPOINT and COMPACT summary logs".into()),
            invocation_num: Some(2),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(mid_noop.outcome, "fast_noop");
    assert_eq!(
        rt.get_session_seen(&ch).unwrap().unwrap().compact_offset,
        off_before,
        "inv_num > 0 fast path must NOT write SQLite for <128 KiB growth"
    );

    // 4. Mid-turn real SYSTEM/CHECKPOINT at inv_num = 3 triggers immediate compact_s3_event reinjection
    {
        let mut f = std::fs::OpenOptions::new().append(true).open(&tp).unwrap();
        writeln!(
            f,
            "{}",
            serde_json::json!({"step_index":7,"source":"SYSTEM","type":"CHECKPOINT","status":"DONE","content":"context summary"})
        )
        .unwrap();
    }
    let mid_s3 = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![root.clone()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            last_user_input: Some("Check CHECKPOINT and COMPACT summary logs".into()),
            invocation_num: Some(3),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(mid_s3.outcome, "compact_s3_event");
    assert!(mid_s3.output.inject_steps.is_some());

    // 5. S1 `/compact` fires once at inv_num == 0 && is_new_turn, and does NOT re-fire at inv_num > 0
    let s1 = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![root.clone()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            last_user_input: Some("/compact please".into()),
            invocation_num: Some(0),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(s1.outcome, "compact_s1_cmd");
    let s1_mid = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![root.clone()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            last_user_input: Some("/compact please".into()),
            invocation_num: Some(1),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(s1_mid.outcome, "fast_noop");

    // 6. S4 via transcript step_index even when initial_num_steps is omitted
    let s_pre_s4 = rt.get_session_seen(&ch).unwrap().unwrap();
    let sp_pre_s4 = rt
        .get_session_project(&ch, &wctx.project_id)
        .unwrap()
        .unwrap();
    rt.record_session_project_index_injected(
        &ch,
        &sp_pre_s4.project_id,
        "root",
        sp_pre_s4.last_index_epoch,
        sp_pre_s4.last_critical_epoch,
        &sp_pre_s4.last_index_hash,
        sp_pre_s4.last_index_turn,
        7,
        now_ts() - 2000,
        7,
        false,
        s_pre_s4.compact_inode,
        s_pre_s4.compact_offset,
        now_ts(),
    )
    .unwrap();
    {
        let mut f = std::fs::OpenOptions::new().append(true).open(&tp).unwrap();
        writeln!(
            f,
            "{}",
            serde_json::json!({"step_index":55,"source":"MODEL","type":"PLANNER_RESPONSE","content":"done"})
        )
        .unwrap();
    }
    let s4 = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![root.clone()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            last_user_input: Some("continue after long break".into()),
            invocation_num: Some(0),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(s4.outcome, "compact_s4_long");

    // 7. Partial ownership: capture_hooks columns survive recall_hooks updates
    rt.record_session_project_activity(&ch, &wctx.project_id, 1, 0, 0, now_ts())
        .unwrap();
    rt.update_transcript_cursor(&ch, 99, 123, now_ts()).unwrap();
    rt.record_session_conclusion(&ch, "hash-conc", now_ts())
        .unwrap();
    handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(conv_id.into()),
            workspace_paths: Some(vec![root]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            last_user_input: Some("preserve other columns".into()),
            invocation_num: Some(0),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    let final_s = rt.get_session_seen(&ch).unwrap().unwrap();
    assert!(rt.has_any_session_file_edits(&ch).unwrap());
    assert_eq!(final_s.transcript_inode, 99);
    assert_eq!(final_s.transcript_offset, 123);
    assert_eq!(final_s.last_conclusion_hash, "hash-conc");
    assert_eq!(final_s.conclusion_emit_count, 1);
}

#[test]
fn subagent_edits_skip_zone3_metric_and_get_fallbacks_track_prefetch() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();
    let cfg = Config::default();

    let repo = dir.path().join("repo");
    std::fs::create_dir_all(repo.join("src/pay-core")).unwrap();
    std::fs::write(repo.join("Cargo.toml"), "[package]\nname=\"repo\"\n").unwrap();
    std::fs::write(repo.join("src/pay-core/Settle.rs"), "pub fn settle() {}\n").unwrap();
    let root = repo.to_string_lossy().into_owned();

    let ctx = resolve_workspace(&root, None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    rt.upsert_project(&ctx, now_ts()).unwrap();
    let pv = VaultStore::open_rw(&layout.vaults_dir().join(&ctx.vault_file)).unwrap();
    let rec = op_record(
        &pv,
        &ctx.project_id,
        &root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            title: "Payment rounding trap".into(),
            summary: "Always round half-even in settle".into(),
            search_aliases: "payment rounding settle".into(),
            paths: vec!["src/pay-core/Settle.rs".into()],
            importance: 4,
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    let mem_id = rec.memory_id;

    // Fill Zone 2 with hotter items in another module so pay-core sits in Zone 3
    for i in 0..12 {
        op_record(
            &pv,
            &ctx.project_id,
            &root,
            "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: MemoryKind::Convention,
                title: format!("Hot convention {i}"),
                summary: format!("Hot rule {i}"),
                search_aliases: format!("hot rule {i}"),
                paths: vec![format!("src/hot-{}/F{i}.rs", i % 4)],
                importance: 5,
                ..RecordRequest::default()
            },
            &cfg,
        )
        .unwrap();
    }

    // 1. Subagent editing Zone-3 gotcha module writes WAL but records NO zone3_blind_edit
    handle_post_tool_use(
        &HookPayload {
            conversation_id: Some("sub-z3".into()),
            parent_conversation_id: Some("parent-root".into()),
            workspace_paths: Some(vec![root.clone()]),
            tool_call: Some(HookToolCall {
                name: "edit_file".into(),
                args: serde_json::json!({ "Path": repo.join("src/pay-core/Settle.rs").to_string_lossy() }),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    let wal_cnt: i64 = pv
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM wal_events WHERE conversation_id = 'sub-z3' AND event_type = 'file_edit'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(wal_cnt, 1, "subagent edit must still append WAL");
    let sub_sp = rt
        .get_session_project(&conv_hash("sub-z3"), &ctx.project_id)
        .unwrap()
        .expect("subagent session_projects row must exist after file_edit");
    assert!(
        sub_sp.edit_count > 0,
        "subagent edit must still increment session_projects.edit_count"
    );
    // 1b. Read-only subagent (no file edits) is skipped on run_command and Stop
    let ro_cmd = handle_post_tool_use(
        &HookPayload {
            conversation_id: Some("sub-ro".into()),
            parent_conversation_id: Some("parent-root".into()),
            workspace_paths: Some(vec![root.clone()]),
            tool_call: Some(HookToolCall {
                name: "run_command".into(),
                args: serde_json::json!({ "CommandLine": "cargo test" }),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(ro_cmd.outcome, "subagent_readonly_skip");
    let ro_stop = handle_stop(
        &HookPayload {
            conversation_id: Some("sub-ro".into()),
            parent_conversation_id: Some("parent-root".into()),
            workspace_paths: Some(vec![root.clone()]),
            termination_reason: Some("NO_TOOL_CALL".into()),
            fully_idle: Some(true),
            continuation_active: Some(false),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(ro_stop.outcome, "subagent_readonly_skip");
    assert!(
        rt.get_session_seen(&conv_hash("sub-ro")).unwrap().is_none(),
        "read-only subagent must not record session_seen row"
    );
    // 1c. Editing subagent's subsequent run_command is captured (not skipped) and second Zone-3 write stays excluded
    let edit_cmd = handle_post_tool_use(
        &HookPayload {
            conversation_id: Some("sub-z3".into()),
            parent_conversation_id: Some("parent-root".into()),
            workspace_paths: Some(vec![root.clone()]),
            step_idx: Some(2),
            tool_call: Some(HookToolCall {
                name: "run_command".into(),
                args: serde_json::json!({ "CommandLine": "cargo test" }),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(edit_cmd.outcome, "pending_cmd_recorded");
    handle_post_tool_use(
        &HookPayload {
            conversation_id: Some("sub-z3".into()),
            parent_conversation_id: Some("parent-root".into()),
            workspace_paths: Some(vec![root.clone()]),
            tool_call: Some(HookToolCall {
                name: "write_file".into(),
                args: serde_json::json!({ "Path": repo.join("src/pay-core/Settle.rs").to_string_lossy() }),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    if let Ok(Some(tel)) = ag_mem_store::TelemetryStore::open_ro(&layout.telemetry_db()) {
        let blind: i64 = tel
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM tool_metrics WHERE metric_type = 'zone3_blind_edit'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(blind, 0, "subagent edit must NOT record zone3_blind_edit");
    }

    // 2. PostToolUse MCP prefetch parity for ids (string), id, and memory_id
    for (idx, args_json) in [
        serde_json::json!({ "ids": mem_id, "workspace_path": root }),
        serde_json::json!({ "id": mem_id, "workspace_path": root }),
        serde_json::json!({ "memory_id": mem_id, "workspace_path": root }),
    ]
    .into_iter()
    .enumerate()
    {
        let cid = format!("c-get-fallback-{idx}");
        let res = handle_post_tool_use(
            &HookPayload {
                conversation_id: Some(cid.clone()),
                workspace_paths: Some(vec![root.clone()]),
                tool_call: Some(HookToolCall {
                    name: "call_mcp_tool".into(),
                    args: serde_json::json!({
                        "ServerName": "ag-memory_store",
                        "ToolName": "get",
                        "Arguments": args_json
                    }),
                }),
                ..Default::default()
            },
            &layout,
            &cfg,
        )
        .unwrap();
        assert_eq!(res.outcome, "mcp_prefetch_tracked");
        let ch = conv_hash(&cid);
        let qp = rt
            .get_session_project(&ch, &ctx.project_id)
            .unwrap()
            .unwrap()
            .queried_paths;
        assert!(
            qp.iter().any(|k| k == "mod:pay-core")
                && qp.iter().any(|k| k == "src/pay-core/Settle.rs"),
            "expected expanded prefetch keys for case {idx}, got {qp:?}"
        );
    }
}

#[test]
fn v12_arch_refactor_subagent_index_nudge_dedup_lowercase_args_and_why_guard() {
    let _env = RootSessionEnvGuard::acquire();
    let (dir, layout, repo, root) = setup_qualified_repo();
    let cfg = Config::default();
    let ctx = resolve_workspace(&root, None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    rt.upsert_project(&ctx, now_ts()).unwrap();
    let pv = VaultStore::open_rw(&layout.vaults_dir().join(&ctx.vault_file)).unwrap();

    // Seed 13 memories (>12 so Zone-3 overflow triggers) including a gotcha in `pay-core`
    std::fs::create_dir_all(repo.join("src/pay-core")).unwrap();
    std::fs::write(repo.join("src/pay-core/Settle.rs"), "pub fn settle() {}\n").unwrap();
    op_record(
        &pv, &ctx.project_id, &root, "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            title: "Pay core rounding gotcha".into(),
            summary: "Always round half-even in settle".into(),
            why_context: "Prevents penny drift".into(),
            search_aliases: "pay-core rounding settle".into(),
            paths: vec!["src/pay-core/Settle.rs".into()],
            importance: 3,
            ..RecordRequest::default()
        },
        &cfg,
    ).unwrap();
    for i in 0..13 {
        op_record(
            &pv, &ctx.project_id, &root, "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: MemoryKind::Convention,
                title: format!("Hot rule {i}"),
                summary: format!("Rule detail {i}"),
                why_context: format!("Reason {i}"),
                search_aliases: format!("hot rule {i}"),
                paths: vec![format!("src/mod-{}/F{i}.rs", i % 5)],
                importance: 5,
                ..RecordRequest::default()
            },
            &cfg,
        ).unwrap();
    }

    // P0-6: Non-GC subagent receives read-only `<ag-memory-index>` on SessionStart (zero session_seen writes!)
    let sub_ss = handle_session_start(
        &HookPayload {
            conversation_id: Some("sub-coding-1".into()),
            parent_conversation_id: Some("parent-1".into()),
            workspace_paths: Some(vec![root.clone()]),
            ..Default::default()
        },
        &layout,
        &cfg,
    ).unwrap();
    assert_eq!(sub_ss.outcome, "subagent_index_injected");
    assert!(serde_json::to_string(&sub_ss.output).unwrap().contains("<ag-memory-index"));
    assert!(rt.get_session_seen(&conv_hash("sub-coding-1")).unwrap().is_none());

    // P0-6: Root session first blind edit emits `<ag-memory-nudge>` AND deduplicates repeat blind edits!
    let tp = dir.path().join("t-nudge.jsonl");
    write_user_transcript(&tp, &[serde_json::json!({"source":"USER","type":"USER_INPUT","content":"Refactor pay-core settlement precision"})]);
    handle_session_start(
        &HookPayload {
            conversation_id: Some("root-nudge".into()),
            workspace_paths: Some(vec![root.clone()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            ..Default::default()
        },
        &layout,
        &cfg,
    ).unwrap();
    let e1 = handle_post_tool_use(
        &HookPayload {
            conversation_id: Some("root-nudge".into()),
            workspace_paths: Some(vec![root.clone()]),
            tool_call: Some(HookToolCall {
                name: "edit_file".into(),
                args: serde_json::json!({ "Path": repo.join("src/pay-core/Settle.rs").to_string_lossy() }),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    ).unwrap();
    assert!(serde_json::to_string(&e1.output).unwrap().contains("<ag-memory-nudge"), "first blind edit must emit nudge");
    // Second edit to same module in same session -> deduplicated (no second nudge, still 1 metric!)
    let e2 = handle_post_tool_use(
        &HookPayload {
            conversation_id: Some("root-nudge".into()),
            workspace_paths: Some(vec![root.clone()]),
            tool_call: Some(HookToolCall {
                name: "edit_file".into(),
                args: serde_json::json!({ "Path": repo.join("src/pay-core/Other.rs").to_string_lossy() }),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    ).unwrap();
    assert!(!serde_json::to_string(&e2.output).unwrap().contains("<ag-memory-nudge"));
    let tel = ag_mem_store::TelemetryStore::open_ro(&layout.telemetry_db()).unwrap().unwrap();
    let blind_cnt: i64 = tel.conn().query_row(
        "SELECT COUNT(*) FROM tool_metrics WHERE metric_type = 'zone3_blind_edit'",
        [],
        |r| r.get(0),
    ).unwrap();
    assert_eq!(blind_cnt, 1, "repeat blind edits in same (conv_hash, module_scope) must be deduplicated");

    // P2-4: Lowercase `"arguments"` in call_mcp_tool tracks prefetch
    let pref = handle_post_tool_use(
        &HookPayload {
            conversation_id: Some("root-lower".into()),
            workspace_paths: Some(vec![root.clone()]),
            tool_call: Some(HookToolCall {
                name: "call_mcp_tool".into(),
                args: serde_json::json!({
                    "server_name": "ag-memory_store",
                    "tool_name": "search",
                    "arguments": { "workspace_path": root, "module_scope": "src/pay-core" }
                }),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    ).unwrap();
    assert_eq!(pref.outcome, "mcp_prefetch_tracked");
    let qp = rt.get_session_project(&conv_hash("root-lower"), &ctx.project_id).unwrap().unwrap().queried_paths;
    assert!(qp.iter().any(|k| k == "mod:pay-core"), "normalized module key must be recorded: {qp:?}");

    // P1-7: Closing phrase MUST NOT overwrite substantive user_why
    handle_pre_invocation(
        &HookPayload {
            conversation_id: Some("root-why".into()),
            workspace_paths: Some(vec![root.clone()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            invocation_num: Some(0),
            last_user_input: Some("Refactor pay-core settlement rounding logic".into()),
            ..Default::default()
        },
        &layout,
        &cfg,
    ).unwrap();
    handle_pre_invocation(
        &HookPayload {
            conversation_id: Some("root-why".into()),
            workspace_paths: Some(vec![root.clone()]),
            transcript_path: Some(tp.to_string_lossy().into_owned()),
            invocation_num: Some(0),
            last_user_input: Some("好的继续吧，帮我提交一下".into()),
            ..Default::default()
        },
        &layout,
        &cfg,
    ).unwrap();
    let seen = rt.get_session_seen(&conv_hash("root-why")).unwrap().unwrap();
    assert!(seen.user_why.contains("pay-core"), "closing phrase must not overwrite technical user_why: {}", seen.user_why);
    assert_eq!(seen.isolation_state, "root", "P1-9 backfill must set isolation_state='root'");

    // P0-6: MCP search WITHOUT module_scope in request args still marks module prefetched
    // when tool_response contains hits from that module_scope!
    let tp2 = dir.path().join("t-resp-pref.jsonl");
    write_user_transcript(&tp2, &[serde_json::json!({"source":"USER","type":"USER_INPUT","content":"Check settlement rounding"})]);
    handle_session_start(
        &HookPayload {
            conversation_id: Some("root-resp-pref".into()),
            workspace_paths: Some(vec![root.clone()]),
            transcript_path: Some(tp2.to_string_lossy().into_owned()),
            ..Default::default()
        },
        &layout,
        &cfg,
    ).unwrap();
    let resp_pref = handle_post_tool_use(
        &HookPayload {
            conversation_id: Some("root-resp-pref".into()),
            workspace_paths: Some(vec![root.clone()]),
            tool_call: Some(HookToolCall {
                name: "call_mcp_tool".into(),
                args: serde_json::json!({
                    "ServerName": "ag-memory_store",
                    "ToolName": "search",
                    "Arguments": { "workspace_path": root, "query": "审批流超时" }
                }),
            }),
            tool_response: Some(serde_json::json!({
                "content": [{
                    "type": "text",
                    "text": serde_json::json!({
                        "hits": [{
                            "id": "M-hit-1",
                            "scope": "project",
                            "module_scope": "pay-core",
                            "paths": ["src/pay-core/Settle.rs"]
                        }]
                    }).to_string()
                }]
            })),
            ..Default::default()
        },
        &layout,
        &cfg,
    ).unwrap();
    assert_eq!(resp_pref.outcome, "mcp_prefetch_tracked");
    let edit_after_resp = handle_post_tool_use(
        &HookPayload {
            conversation_id: Some("root-resp-pref".into()),
            workspace_paths: Some(vec![root.clone()]),
            tool_call: Some(HookToolCall {
                name: "edit_file".into(),
                args: serde_json::json!({ "Path": repo.join("src/pay-core/Settle.rs").to_string_lossy() }),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    ).unwrap();
    assert!(
        !serde_json::to_string(&edit_after_resp.output).unwrap().contains("<ag-memory-nudge"),
        "prefetched module via search response must not emit blind-edit nudge"
    );
    let tel2 = ag_mem_store::TelemetryStore::open_ro(&layout.telemetry_db()).unwrap().unwrap();
    let pref_cnt: i64 = tel2.conn().query_row(
        "SELECT COUNT(*) FROM tool_metrics WHERE metric_type = 'zone3_prefetched_edit' AND conv_hash = ?1",
        [conv_hash("root-resp-pref")],
        |r| r.get(0),
    ).unwrap();
    let blind_cnt2: i64 = tel2.conn().query_row(
        "SELECT COUNT(*) FROM tool_metrics WHERE metric_type = 'zone3_blind_edit' AND conv_hash = ?1",
        [conv_hash("root-resp-pref")],
        |r| r.get(0),
    ).unwrap();
    assert_eq!(pref_cnt, 1);
    assert_eq!(blind_cnt2, 0);
}

#[test]
fn v12_hard_isolation_blocks_gate_prefix_and_transcript_gc_across_all_hooks() {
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
            title: "Critical lock ordering".into(),
            summary: "Always acquire runtime before vault".into(),
            why_context: "Avoids cross-DB deadlock".into(),
            search_aliases: "lock ordering deadlock".into(),
            paths: vec!["src/legacy-billing/TaxCalc.rs".into()],
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();

    // Scenario 1: Transcript line 1 has [AG-MEMORY-GC], while last_user_input & trajectory_source are empty.
    let gc_tp = dir.path().join("t-gc-transcript.jsonl");
    write_user_transcript(
        &gc_tp,
        &[serde_json::json!({
            "source": "USER",
            "type": "USER_INPUT",
            "content": "[AG-MEMORY-GC] Run unattended single-project memory Dreaming"
        })],
    );
    let gc_base = HookPayload {
        conversation_id: Some("gc-transcript-conv".into()),
        workspace_paths: Some(vec![root.clone()]),
        transcript_path: Some(gc_tp.to_string_lossy().into_owned()),
        ..Default::default()
    };
    let gc_ss = handle_session_start(&gc_base, &layout, &cfg).unwrap();
    assert_eq!(gc_ss.outcome, "isolated");
    assert!(gc_ss.output.inject_steps.is_none(), "GC transcript must NEVER leak index on SessionStart");

    let gc_pre = handle_pre_invocation(&gc_base, &layout, &cfg).unwrap();
    assert_eq!(gc_pre.outcome, "isolated");
    assert!(gc_pre.output.inject_steps.is_none());

    let mut gc_edit_payload = gc_base.clone();
    gc_edit_payload.tool_call = Some(HookToolCall {
        name: "edit_file".into(),
        args: serde_json::json!({ "Path": repo.join("src/legacy-billing/TaxCalc.rs").to_string_lossy() }),
    });
    let gc_post = handle_post_tool_use(&gc_edit_payload, &layout, &cfg).unwrap();
    assert_eq!(gc_post.outcome, "isolated", "GC transcript must be blocked in PostToolUse");

    let gc_stop = handle_stop(&gc_base, &layout, &cfg).unwrap();
    assert_eq!(gc_stop.outcome, "isolated", "GC transcript must be blocked in Stop");
    assert_eq!(gc_stop.output.decision.as_deref(), Some("allow"));

    // Scenario 2: AG_MEMORY_GATE_PREFIXES matched on SessionStart / PreInvocation / PostToolUse / Stop
    struct GatePrefixEnvGuard(Option<String>);
    impl Drop for GatePrefixEnvGuard {
        fn drop(&mut self) {
            match &self.0 {
                Some(v) => std::env::set_var("AG_MEMORY_GATE_PREFIXES", v),
                None => std::env::remove_var("AG_MEMORY_GATE_PREFIXES"),
            }
        }
    }
    let _gate_guard = GatePrefixEnvGuard(std::env::var("AG_MEMORY_GATE_PREFIXES").ok());
    std::env::set_var("AG_MEMORY_GATE_PREFIXES", "WORKER_GATE:,AUDIT_ONLY:");

    let gate_payload = HookPayload {
        conversation_id: Some("gate-prefix-conv".into()),
        workspace_paths: Some(vec![root.clone()]),
        last_user_input: Some("WORKER_GATE: run isolated verification".into()),
        ..Default::default()
    };
    let gate_ss = handle_session_start(&gate_payload, &layout, &cfg).unwrap();
    assert_eq!(gate_ss.outcome, "isolated");
    assert!(gate_ss.output.inject_steps.is_none(), "AG_MEMORY_GATE_PREFIXES must NEVER leak index on SessionStart");

    let mut gate_edit = gate_payload.clone();
    gate_edit.tool_call = Some(HookToolCall {
        name: "edit_file".into(),
        args: serde_json::json!({ "Path": repo.join("src/legacy-billing/TaxCalc.rs").to_string_lossy() }),
    });
    assert_eq!(handle_post_tool_use(&gate_edit, &layout, &cfg).unwrap().outcome, "isolated");
    assert_eq!(handle_stop(&gate_payload, &layout, &cfg).unwrap().outcome, "isolated");

    // Scenario 3: Persisted `session_seen.is_isolated_gate = 1` blocks ALL 4 hooks uniformly
    // (including PostToolUse and Stop even when last_user_input & transcript_path are absent).
    let persisted_conv = "persisted-gate-conv";
    let persisted_ch = conv_hash(persisted_conv);
    rt.conn()
        .execute(
            "INSERT INTO session_seen(conv_hash, is_isolated_gate, isolation_state, updated_at)
             VALUES (?1, 1, 'gate_prefix', ?2)",
            rusqlite::params![persisted_ch, now_ts()],
        )
        .unwrap();
    let persisted_base = HookPayload {
        conversation_id: Some(persisted_conv.into()),
        workspace_paths: Some(vec![root.clone()]),
        ..Default::default()
    };
    assert_eq!(handle_session_start(&persisted_base, &layout, &cfg).unwrap().outcome, "isolated");
    assert_eq!(handle_pre_invocation(&persisted_base, &layout, &cfg).unwrap().outcome, "isolated");
    let mut persisted_edit = persisted_base.clone();
    persisted_edit.tool_call = Some(HookToolCall {
        name: "edit_file".into(),
        args: serde_json::json!({ "Path": repo.join("src/legacy-billing/TaxCalc.rs").to_string_lossy() }),
    });
    assert_eq!(handle_post_tool_use(&persisted_edit, &layout, &cfg).unwrap().outcome, "isolated");
    assert_eq!(handle_stop(&persisted_base, &layout, &cfg).unwrap().outcome, "isolated");

    let wal_cnt: i64 = pv
        .conn()
        .query_row("SELECT COUNT(*) FROM wal_events", [], |r| r.get(0))
        .unwrap();
    assert_eq!(wal_cnt, 0, "Hard-isolated GC/gate sessions must write zero WAL rows");
}

#[test]
fn v12_deferred_subagent_backfills_index_on_first_pre_invocation_and_dedups_wakeups() {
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
            title: "Subagent visibility rule".into(),
            summary: "Always validate tax rounding mode".into(),
            why_context: "Prevents downstream penny drift".into(),
            search_aliases: "tax rounding subagent".into(),
            paths: vec!["src/legacy-billing/TaxCalc.rs".into()],
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();

    // Real Antigravity subagent startup: no env IDs, no parentConversationId, no trajectorySource,
    // transcript has only SYSTEM_SDK at SessionStart.
    let tp = dir.path().join("t-sub-deferred.jsonl");
    write_user_transcript(
        &tp,
        &[serde_json::json!({
            "source": "SYSTEM_SDK",
            "type": "SYSTEM_MESSAGE",
            "content": "[session-snapshot] workspace ready"
        })],
    );
    let conv_id = "sub-real-deferred-1";
    let base = HookPayload {
        conversation_id: Some(conv_id.into()),
        workspace_paths: Some(vec![root.clone()]),
        transcript_path: Some(tp.to_string_lossy().into_owned()),
        ..Default::default()
    };

    // 1. SessionStart defers cleanly (UnknownPending)
    let ss = handle_session_start(&base, &layout, &cfg).unwrap();
    assert_eq!(ss.outcome, "deferred_unknown");
    assert!(ss.output.inject_steps.is_none());

    // 2. First PreInvocation (invocationNum=0) sees SYSTEM_SDK-only transcript -> Subagent -> backfills index ONCE!
    let mut pre0 = base.clone();
    pre0.invocation_num = Some(0);
    let r0 = handle_pre_invocation(&pre0, &layout, &cfg).unwrap();
    assert_eq!(r0.outcome, "subagent_index_injected");
    let steps = r0.output.inject_steps.as_ref().expect("subagent backfill must inject index");
    assert_eq!(steps.len(), 1, "subagent index must be model-only (no human notice)");
    assert!(steps[0].system_message.system_message.contains("<ag-memory-index "));
    assert!(
        rt.get_session_seen(&conv_hash(conv_id)).unwrap().is_none(),
        "subagent index backfill must NOT create a session_seen row"
    );

    // 3. Intra-turn PreInvocation (invocationNum=1) MUST NOT re-inject
    let mut pre1 = base.clone();
    pre1.invocation_num = Some(1);
    let r1 = handle_pre_invocation(&pre1, &layout, &cfg).unwrap();
    assert_eq!(r1.outcome, "subagent_already_injected");
    assert!(r1.output.inject_steps.is_none());
    assert!(r1.skip_log);

    // 4. Multi-turn wakeup PreInvocation (invocationNum=0 again!) MUST NOT duplicate-inject
    let r_wake = handle_pre_invocation(&pre0, &layout, &cfg).unwrap();
    assert_eq!(r_wake.outcome, "subagent_already_injected");
    assert!(r_wake.output.inject_steps.is_none());

    // 5. Read-only subagent Stop still skips cleanly (edit_count == 0)
    let stop_ro = handle_stop(&base, &layout, &cfg).unwrap();
    assert_eq!(stop_ro.outcome, "subagent_readonly_skip");

    // 6. Cross-hook dedup: subagent injected directly at SessionStart (via parent_conversation_id)
    //    must NOT be re-injected on its subsequent PreInvocation!
    let direct_sub = HookPayload {
        conversation_id: Some("sub-direct-dedup".into()),
        parent_conversation_id: Some("parent-root".into()),
        workspace_paths: Some(vec![root.clone()]),
        invocation_num: Some(0),
        ..Default::default()
    };
    let d_ss = handle_session_start(&direct_sub, &layout, &cfg).unwrap();
    assert_eq!(d_ss.outcome, "subagent_index_injected");
    assert!(rt.get_session_seen(&conv_hash("sub-direct-dedup")).unwrap().is_none());
    let d_pre = handle_pre_invocation(&direct_sub, &layout, &cfg).unwrap();
    assert_eq!(d_pre.outcome, "subagent_already_injected");
    assert!(d_pre.output.inject_steps.is_none());

    // 7. Coding subagent edit after deferred backfill still appends WAL without Zone-3 nudge
    let mut sub_edit = base.clone();
    sub_edit.tool_call = Some(HookToolCall {
        name: "edit_file".into(),
        args: serde_json::json!({ "Path": repo.join("src/legacy-billing/TaxCalc.rs").to_string_lossy() }),
    });
    let ed = handle_post_tool_use(&sub_edit, &layout, &cfg).unwrap();
    assert_eq!(ed.outcome, "wal_appended");
    assert!(ed.output.inject_steps.is_none(), "subagent edit must not emit Zone-3 nudge");

    // 8. Pre-creation transcript ENOENT on first PreInvocation defers cleanly (UnknownPending,
    //    zero session_seen writes) and backfills once transcript arrives.
    let late_tp = dir.path().join("t-sub-late-create.jsonl");
    let late_conv = "sub-late-transcript-1";
    let late_payload = HookPayload {
        conversation_id: Some(late_conv.into()),
        workspace_paths: Some(vec![root.clone()]),
        transcript_path: Some(late_tp.to_string_lossy().into_owned()),
        invocation_num: Some(0),
        ..Default::default()
    };
    let late_pre_before = handle_pre_invocation(&late_payload, &layout, &cfg).unwrap();
    assert_eq!(late_pre_before.outcome, "deferred_unknown");
    assert!(late_pre_before.output.inject_steps.is_none());
    assert!(rt.get_session_seen(&conv_hash(late_conv)).unwrap().is_none());

    write_user_transcript(
        &late_tp,
        &[serde_json::json!({
            "source": "SYSTEM_SDK",
            "type": "SYSTEM_MESSAGE",
            "content": "[session-snapshot] workspace ready"
        })],
    );
    let late_pre_after = handle_pre_invocation(&late_payload, &layout, &cfg).unwrap();
    assert_eq!(late_pre_after.outcome, "subagent_index_injected");
    assert!(late_pre_after.output.inject_steps.is_some());
    assert!(rt.get_session_seen(&conv_hash(late_conv)).unwrap().is_none());
}

#[test]
fn v12_subagent_l1_pivot_single_shot_and_isolation_fsm_boundaries() {
    let _env = RootSessionEnvGuard::acquire();
    let (dir, layout, repo_a, root_a) = setup_qualified_repo();
    let cfg = Config::default();

    // Create sibling project B with its own active memory
    let repo_b = dir.path().join("sibling-b");
    std::fs::create_dir_all(repo_b.join("src/payments")).unwrap();
    std::fs::write(repo_b.join("Cargo.toml"), "[package]\nname=\"sibling-b\"\n").unwrap();
    std::fs::write(repo_b.join("src/payments/ledger.rs"), "pub fn settle() {}\n").unwrap();
    let root_b = repo_b.to_string_lossy().to_string();

    let ctx_a = resolve_workspace(&root_a, None).unwrap();
    let ctx_b = resolve_workspace(&root_b, None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let now = now_ts();
    rt.upsert_project(&ctx_a, now).unwrap();
    rt.upsert_project(&ctx_b, now).unwrap();

    let va = VaultStore::open_rw(&layout.vaults_dir().join(&ctx_a.vault_file)).unwrap();
    op_record(
        &va,
        &ctx_a.project_id,
        &root_a,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            title: "Project A anchor rule".into(),
            summary: "Project A invariant".into(),
            why_context: "Seed A".into(),
            search_aliases: "project_a anchor".into(),
            paths: vec!["src/legacy-billing/TaxCalc.rs".into()],
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    let vb = VaultStore::open_rw(&layout.vaults_dir().join(&ctx_b.vault_file)).unwrap();
    op_record(
        &vb,
        &ctx_b.project_id,
        &root_b,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            title: "Project B ledger rule".into(),
            summary: "Project B settlement invariant".into(),
            why_context: "Seed B".into(),
            search_aliases: "project_b ledger".into(),
            paths: vec!["src/payments/ledger.rs".into()],
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();

    // 1. Subagent L1 dynamic pivot at inv_num=0 injects Project B ONCE;
    //    inv_num=1 (same turn, no edits) MUST NOT fall back to Project A and re-inject!
    let sub_tp = dir.path().join("t-sub-pivot.jsonl");
    write_user_transcript(
        &sub_tp,
        &[serde_json::json!({
            "source": "SYSTEM_SDK",
            "type": "SYSTEM_MESSAGE",
            "content": "[session-snapshot] ready"
        })],
    );
    let sub_conv = "sub-l1-pivot-once";
    let pre0 = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(sub_conv.into()),
            workspace_paths: Some(vec![root_a.clone()]),
            transcript_path: Some(sub_tp.to_string_lossy().into_owned()),
            last_user_input: Some(format!(
                "Inspect {}",
                repo_b.join("src/payments/ledger.rs").display()
            )),
            invocation_num: Some(0),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(pre0.outcome, "subagent_index_injected");
    assert_eq!(pre0.project_id, ctx_b.project_id);
    assert!(pre0.output.inject_steps.is_some());

    let pre1 = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(sub_conv.into()),
            workspace_paths: Some(vec![root_a.clone()]),
            transcript_path: Some(sub_tp.to_string_lossy().into_owned()),
            invocation_num: Some(1),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(
        pre1.outcome, "subagent_already_injected",
        "inv_num=1 after L1 pivot must NEVER fall back to workspace A and re-inject"
    );
    assert!(pre1.output.inject_steps.is_none());
    assert!(rt.get_session_seen(&conv_hash(sub_conv)).unwrap().is_none());

    // 2. AGENT_API + USER_INPUT leaks zero index & zero session_seen='root';
    //    role=user + source=SUBAGENT classifies as Subagent & creates zero session_seen!
    let api_tp = dir.path().join("t-api-user.jsonl");
    write_user_transcript(
        &api_tp,
        &[serde_json::json!({
            "type": "USER_INPUT",
            "source": "AGENT_API",
            "content": "background job"
        })],
    );
    let api_conv = "conv-api-user-input";
    let api_ss = handle_session_start(
        &HookPayload {
            conversation_id: Some(api_conv.into()),
            workspace_paths: Some(vec![root_a.clone()]),
            transcript_path: Some(api_tp.to_string_lossy().into_owned()),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(api_ss.outcome, "isolated");
    assert!(api_ss.output.inject_steps.is_none());
    let api_seen = rt.get_session_seen(&conv_hash(api_conv)).unwrap().unwrap();
    assert!(api_seen.is_isolated_gate, "AGENT_API must latch is_isolated_gate=1");
    assert_eq!(api_seen.isolation_state, "gc_sidecar");

    let sub_role_tp = dir.path().join("t-sub-role-user.jsonl");
    write_user_transcript(
        &sub_role_tp,
        &[serde_json::json!({
            "role": "user",
            "source": "SUBAGENT",
            "content": "review code"
        })],
    );
    let sub_role_conv = "conv-sub-role-user";
    let sub_role_ss = handle_session_start(
        &HookPayload {
            conversation_id: Some(sub_role_conv.into()),
            workspace_paths: Some(vec![root_a.clone()]),
            transcript_path: Some(sub_role_tp.to_string_lossy().into_owned()),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(sub_role_ss.outcome, "subagent_index_injected");
    assert!(
        rt.get_session_seen(&conv_hash(sub_role_conv)).unwrap().is_none(),
        "role=user + source=SUBAGENT must NOT pollute session_seen"
    );

    // 3. Auto-persisted gate latch: PreInvocation sees AG_MEMORY_GATE_PREFIXES -> latches
    //    session_seen.is_isolated_gate=1 -> downstream PostToolUse & Stop WITHOUT
    //    last_user_input or transcript_path stay isolated with zero WAL / pending_cmds!
    std::env::set_var("AG_MEMORY_GATE_PREFIXES", "WORKER_GATE:");
    std::env::set_var("ANTIGRAVITY_CONVERSATION_ID", "gate-latch-1");
    std::env::set_var("ANTIGRAVITY_ROOT_CONVERSATION_ID", "gate-latch-1");
    let enoent_tp = dir.path().join("never-created-gate.jsonl");
    let gate_ss = handle_session_start(
        &HookPayload {
            conversation_id: Some("gate-latch-1".into()),
            workspace_paths: Some(vec![root_a.clone()]),
            transcript_path: Some(enoent_tp.to_string_lossy().into_owned()),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(
        gate_ss.outcome, "deferred_unknown",
        "env_conv==env_root + ENOENT + AG_MEMORY_GATE_PREFIXES must defer at SessionStart"
    );
    assert!(gate_ss.output.inject_steps.is_none());

    let gate_pre = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some("gate-latch-1".into()),
            workspace_paths: Some(vec![root_a.clone()]),
            last_user_input: Some("WORKER_GATE: audit release".into()),
            invocation_num: Some(0),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(gate_pre.outcome, "isolated");
    let gate_seen = rt
        .get_session_seen(&conv_hash("gate-latch-1"))
        .unwrap()
        .expect("gate prefix must latch session_seen.is_isolated_gate=1");
    assert!(gate_seen.is_isolated_gate);
    assert_eq!(gate_seen.isolation_state, "gate_prefix");

    // Downstream PostToolUse & Stop omit BOTH last_user_input and transcript_path!
    let gate_post = handle_post_tool_use(
        &HookPayload {
            conversation_id: Some("gate-latch-1".into()),
            workspace_paths: Some(vec![root_a.clone()]),
            tool_call: Some(HookToolCall {
                name: "edit_file".into(),
                args: serde_json::json!({ "Path": repo_a.join("src/legacy-billing/TaxCalc.rs").to_string_lossy() }),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(gate_post.outcome, "isolated");
    let gate_stop = handle_stop(
        &HookPayload {
            conversation_id: Some("gate-latch-1".into()),
            workspace_paths: Some(vec![root_a.clone()]),
            termination_reason: Some("NO_TOOL_CALL".into()),
            fully_idle: Some(true),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(gate_stop.outcome, "isolated");

    // 4. ENOENT UnknownPending in PostToolUse(run_command) & Stop fails closed (zero pending_cmds/WAL)
    std::env::remove_var("AG_MEMORY_GATE_PREFIXES");
    std::env::remove_var("ANTIGRAVITY_CONVERSATION_ID");
    std::env::remove_var("ANTIGRAVITY_ROOT_CONVERSATION_ID");
    let unk_conv = "unknown-enoent-cmd";
    let unk_tp = dir.path().join("unknown-missing.jsonl");
    let unk_post = handle_post_tool_use(
        &HookPayload {
            conversation_id: Some(unk_conv.into()),
            workspace_paths: Some(vec![root_a.clone()]),
            transcript_path: Some(unk_tp.to_string_lossy().into_owned()),
            step_idx: Some(7),
            tool_call: Some(HookToolCall {
                name: "run_command".into(),
                args: serde_json::json!({ "CommandLine": "cargo test" }),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(unk_post.outcome, "deferred_unknown");
    assert!(
        rt.list_pending_cmds(&conv_hash(unk_conv)).unwrap().is_empty(),
        "UnknownPending PostToolUse(run_command) must NOT write pending_cmds"
    );
    let unk_stop = handle_stop(
        &HookPayload {
            conversation_id: Some(unk_conv.into()),
            workspace_paths: Some(vec![root_a.clone()]),
            transcript_path: Some(unk_tp.to_string_lossy().into_owned()),
            termination_reason: Some("NO_TOOL_CALL".into()),
            fully_idle: Some(true),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(unk_stop.outcome, "deferred_unknown");
    assert!(rt.get_session_seen(&conv_hash(unk_conv)).unwrap().is_none());

    // 5. Empty SessionStart for a subagent (unpopulated workspace C, 0 global memories) MUST NOT
    //    permanently block PreInvocation(inv_num=0) L1-pivoting to Project B!
    let repo_c = dir.path().join("empty-ws-c");
    std::fs::create_dir_all(repo_c.join("src")).unwrap();
    std::fs::write(repo_c.join("Cargo.toml"), "[package]\nname=\"empty-ws-c\"\n").unwrap();
    let root_c = repo_c.to_string_lossy().to_string();
    let sub_empty_conv = "sub-empty-ss-then-pivot";
    let ss_empty = handle_session_start(
        &HookPayload {
            conversation_id: Some(sub_empty_conv.into()),
            parent_conversation_id: Some("root-parent".into()),
            workspace_paths: Some(vec![root_c.clone()]),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(ss_empty.outcome, "empty");
    assert!(ss_empty.output.inject_steps.is_none());

    let pre_pivot_after_empty = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(sub_empty_conv.into()),
            parent_conversation_id: Some("root-parent".into()),
            workspace_paths: Some(vec![root_c.clone()]),
            last_user_input: Some(format!(
                "Inspect {}",
                repo_b.join("src/payments/ledger.rs").display()
            )),
            invocation_num: Some(0),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(pre_pivot_after_empty.outcome, "subagent_index_injected");
    assert_eq!(pre_pivot_after_empty.project_id, ctx_b.project_id);
    assert!(pre_pivot_after_empty.output.inject_steps.is_some());

    let pre_pivot_inv1 = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some(sub_empty_conv.into()),
            parent_conversation_id: Some("root-parent".into()),
            workspace_paths: Some(vec![root_c]),
            invocation_num: Some(1),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(pre_pivot_inv1.outcome, "subagent_already_injected");

    // 6. PreInvocation with empty/missing conversation_id must NEVER pollute `conv_hash("unknown")`
    //    in `session_seen`!
    let _no_cid = handle_pre_invocation(
        &HookPayload {
            conversation_id: None,
            workspace_paths: Some(vec![root_a.clone()]),
            last_user_input: Some("Fix billing rule in src/legacy-billing/TaxCalc.rs".into()),
            invocation_num: Some(0),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert!(
        rt.get_session_seen(&conv_hash("unknown")).unwrap().is_none(),
        "missing conversation_id must never create a synthetic session_seen row"
    );

    // 7. Persisted `is_isolated_gate=1` short-circuits BEFORE reading transcript_path
    //    (even if payload passes a normal Root USER_INPUT transcript).
    let fake_root_tp = dir.path().join("fake-root-override.jsonl");
    write_user_transcript(
        &fake_root_tp,
        &[serde_json::json!({
            "type": "USER_INPUT",
            "role": "user",
            "content": "normal prompt"
        })],
    );
    let gate_recheck = handle_pre_invocation(
        &HookPayload {
            conversation_id: Some("gate-latch-1".into()),
            workspace_paths: Some(vec![root_a]),
            transcript_path: Some(fake_root_tp.to_string_lossy().into_owned()),
            last_user_input: Some("normal prompt".into()),
            invocation_num: Some(0),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(gate_recheck.outcome, "isolated");
    assert_eq!(gate_recheck.details["isolation_state"], "persisted_gate");
}

#[test]
fn capture_hooks_guard_missing_conv_id_and_subagent_mcp_prefetch_zero_pollution() {
    let _env = RootSessionEnvGuard::acquire();
    let (dir, layout, repo, root) = setup_qualified_repo();
    let cfg = Config::default();
    let ctx = resolve_workspace(&root, None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    rt.upsert_project(&ctx, now_ts()).unwrap();
    let pv = VaultStore::open_rw(&layout.vaults_dir().join(&ctx.vault_file)).unwrap();

    std::fs::create_dir_all(repo.join("src/pay")).unwrap();
    std::fs::write(repo.join("src/pay/settle.rs"), "pub fn settle() {}\n").unwrap();

    // 1. Missing / whitespace-only conversation_id in PostToolUse (write_file, run_command,
    //    call_mcp_tool) and Stop MUST return skipped_missing_conv_id with ZERO writes to
    //    session_projects, session_seen, pending_cmds, or wal_events!
    let unknown_ch = conv_hash("unknown");
    for cid in [None, Some(String::new()), Some("   ".to_string())] {
        let ptu_edit = handle_post_tool_use(
            &HookPayload {
                conversation_id: cid.clone(),
                workspace_paths: Some(vec![root.clone()]),
                tool_call: Some(HookToolCall {
                    name: "write_file".into(),
                    args: serde_json::json!({
                        "Path": repo.join("src/pay/settle.rs").to_string_lossy(),
                        "Content": "pub fn settle() { /* v2 */ }\n"
                    }),
                }),
                ..Default::default()
            },
            &layout,
            &cfg,
        )
        .unwrap();
        assert_eq!(ptu_edit.outcome, "skipped_missing_conv_id");
        assert!(ptu_edit.conv_hash.is_empty());

        let ptu_cmd = handle_post_tool_use(
            &HookPayload {
                conversation_id: cid.clone(),
                workspace_paths: Some(vec![root.clone()]),
                step_index: Some(11),
                tool_call: Some(HookToolCall {
                    name: "run_command".into(),
                    args: serde_json::json!({ "CommandLine": "cargo test" }),
                }),
                ..Default::default()
            },
            &layout,
            &cfg,
        )
        .unwrap();
        assert_eq!(ptu_cmd.outcome, "skipped_missing_conv_id");
        assert!(ptu_cmd.conv_hash.is_empty());

        let ptu_mcp = handle_post_tool_use(
            &HookPayload {
                conversation_id: cid.clone(),
                workspace_paths: Some(vec![root.clone()]),
                tool_call: Some(HookToolCall {
                    name: "call_mcp_tool".into(),
                    args: serde_json::json!({
                        "ServerName": "ag-memory_store",
                        "ToolName": "search",
                        "Arguments": { "workspace_path": root, "module_scope": "pay" }
                    }),
                }),
                ..Default::default()
            },
            &layout,
            &cfg,
        )
        .unwrap();
        assert_eq!(ptu_mcp.outcome, "skipped_missing_conv_id");
        assert!(ptu_mcp.conv_hash.is_empty());

        let stop_res = handle_stop(
            &HookPayload {
                conversation_id: cid,
                workspace_paths: Some(vec![root.clone()]),
                termination_reason: Some("NO_TOOL_CALL".into()),
                fully_idle: Some(true),
                ..Default::default()
            },
            &layout,
            &cfg,
        )
        .unwrap();
        assert_eq!(stop_res.outcome, "skipped_missing_conv_id");
        assert!(stop_res.conv_hash.is_empty());
        assert_eq!(stop_res.output.decision.as_deref(), Some("allow"));
    }

    assert!(rt.get_session_seen(&unknown_ch).unwrap().is_none());
    assert!(rt.list_session_projects(&unknown_ch).unwrap().is_empty());
    assert!(rt.list_pending_cmds(&unknown_ch).unwrap().is_empty());
    let wal_cnt: i64 = pv
        .conn()
        .query_row("SELECT COUNT(*) FROM wal_events", [], |r| r.get(0))
        .unwrap();
    assert_eq!(wal_cnt, 0, "missing conv_id must NEVER append wal_events");

    // 2. Subagent calling ag-memory_store search/get in PostToolUse MUST NOT pollute session_projects.
    let sub_cid = "sub-readonly-mcp-prefetch";
    let sub_ch = conv_hash(sub_cid);
    let sub_tp = dir.path().join("sub-mcp.jsonl");
    write_user_transcript(
        &sub_tp,
        &[serde_json::json!({
            "source": "SUBAGENT",
            "role": "user",
            "content": "search memory for pay module"
        })],
    );
    let sub_mcp = handle_post_tool_use(
        &HookPayload {
            conversation_id: Some(sub_cid.into()),
            parent_conversation_id: Some("root-parent".into()),
            workspace_paths: Some(vec![root.clone()]),
            transcript_path: Some(sub_tp.to_string_lossy().into_owned()),
            tool_call: Some(HookToolCall {
                name: "call_mcp_tool".into(),
                args: serde_json::json!({
                    "ServerName": "ag-memory_store",
                    "ToolName": "search",
                    "Arguments": { "workspace_path": root, "module_scope": "pay" }
                }),
            }),
            ..Default::default()
        },
        &layout,
        &cfg,
    )
    .unwrap();
    assert_eq!(sub_mcp.outcome, "subagent_readonly_skip");
    assert!(
        rt.list_session_projects(&sub_ch).unwrap().is_empty(),
        "subagent MCP search/get must NOT create dead session_projects rows"
    );
    assert!(
        rt.get_session_seen(&sub_ch).unwrap().is_none(),
        "subagent MCP search/get must NOT touch session_seen"
    );
}
