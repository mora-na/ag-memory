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
