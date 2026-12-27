use ag_mem_engine::{op_record, RecordRequest};
use ag_mem_mcp::dispatch::{
    dispatch_tool_with_meta, handle_resource_read, CancelToken, McpContext, VaultRoPool,
};
use ag_mem_store::{ensure_data_layout, resolve_workspace, OpenProfile, RuntimeStore, TelemetryStore, VaultStore};
use ag_mem_types::{
    conv_hash, now_ts, Config, DataLayout, LearnedVocabEntry, MemoryKind, MemoryLayer,
    MemoryOrigin, MemoryStatus, PreGateCandidate, RecallTraceRecord, Scope, GLOBAL_PROJECT_ID,
};
use serde_json::json;

fn setup_mcp_fixture() -> (tempfile::TempDir, DataLayout, std::path::PathBuf, McpContext) {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();
    let repo = dir.path().join("mcp_repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("src/lib.rs"), "pub fn run() {}\n").unwrap();
    let allowed = vec![std::fs::canonicalize(&repo).unwrap()];
    let ctx = McpContext::new(layout.clone(), allowed);
    (dir, layout, repo, ctx)
}

#[test]
fn two_tier_attribution_click_global_rescue_and_multitab_guard() {
    let (_dir, layout, repo, ctx) = setup_mcp_fixture();
    let wctx = resolve_workspace(repo.to_str().unwrap(), None).unwrap();
    let rt = RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::McpRw).unwrap();
    let proj = rt.upsert_project(&wctx, now_ts()).unwrap();
    let cfg = Config::default();

    let pv = VaultStore::open_with_profile_rw(
        &layout.vaults_dir().join(&proj.vault_file),
        OpenProfile::McpRw,
    )
    .unwrap();
    let gv = VaultStore::open_with_profile_rw(&layout.global_vault_db(), OpenProfile::McpRw).unwrap();

    let m_proj = op_record(
        &pv,
        &wctx.project_id,
        &wctx.root_path,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
            origin: MemoryOrigin::CliHuman,
            title: "Project cache invalidation gotcha".to_string(),
            summary: "Clear redis tag before committing batch".to_string(),
            why_context: "Stale read fix".to_string(),
            body: "Use atomic pipeline.".to_string(),
            search_aliases: "cache redis invalidation".to_string(),
            paths: vec!["src/lib.rs".to_string()],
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

    let m_filt = op_record(
        &pv,
        &wctx.project_id,
        &wctx.root_path,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
            origin: MemoryOrigin::CliHuman,
            title: "Filtered gate retry backoff".to_string(),
            summary: "Cap retry backoff at 30 seconds".to_string(),
            why_context: "Avoid retry storm".to_string(),
            body: "Exponential backoff with jitter.".to_string(),
            search_aliases: "retrybackoff30s jitter".to_string(),
            paths: vec!["src/lib.rs".to_string()],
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

    let m_gap = op_record(
        &pv,
        &wctx.project_id,
        &wctx.root_path,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
            origin: MemoryOrigin::CliHuman,
            title: "Lexicalgap token refresh".to_string(),
            summary: "Rotate OAuth token atomically".to_string(),
            why_context: "Token race".to_string(),
            body: "Acquire lock before refresh.".to_string(),
            search_aliases: "lexicalgap oauth rotate".to_string(),
            paths: vec!["src/lib.rs".to_string()],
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

    let m_glob = op_record(
        &gv,
        GLOBAL_PROJECT_ID,
        "",
        "*",
        &RecordRequest {
            scope: Scope::Global,
            kind: MemoryKind::Convention,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
            origin: MemoryOrigin::CliHuman,
            title: "Global safe-trash rule".to_string(),
            summary: "Use safe-trash instead of rm".to_string(),
            why_context: "Safety".to_string(),
            body: "Never delete directly.".to_string(),
            search_aliases: "safe-trash rm delete".to_string(),
            paths: vec![],
            symbols: vec![],
            tags: vec![],
            importance: 5,
            confidence: 0.95,
            supersedes_id: None,
            scope_branch: Some("*".to_string()),
        },
        &cfg,
    )
    .unwrap();

    let now = now_ts();
    let ch1 = conv_hash("tab-1");
    let ch2 = conv_hash("tab-2");
    let tel_rw = TelemetryStore::open_rw(&layout.telemetry_db(), 2000).unwrap();
    let pre_gate = vec![PreGateCandidate {
        id: m_filt.memory_id.clone(),
        scope: "project".to_string(),
        raw_undampened: 0.39,
        score: 0.39,
        coverage: 0.5,
        domain_weight: 1.0,
        hit_count: 0,
        surfaced_count: 0,
        useful_count: 0,
        implicit_adopt_count: 0,
        pinned: false,
        prev_surfaced: false,
        blocked_by: "min_score".to_string(),
    }];
    let m_new = op_record(
        &pv,
        &wctx.project_id,
        &wctx.root_path,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
            origin: MemoryOrigin::CliHuman,
            title: "Brandnewposttrace rule".to_string(),
            summary: "Created after PreInvocation trace ran".to_string(),
            why_context: "Verify corpus_missing_or_stale CHECK persistence".to_string(),
            body: "Fresh memory recorded after hook.".to_string(),
            search_aliases: "brandnewposttrace stale".to_string(),
            paths: vec!["src/lib.rs".to_string()],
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
    pv.conn()
        .execute(
            "UPDATE memories SET created_at = ?1 WHERE id = ?2",
            rusqlite::params![now + 5, m_new.memory_id],
        )
        .unwrap();

    assert!(tel_rw.append_recall_trace(&RecallTraceRecord {
        trace_id: "T-tab1".to_string(),
        ts: now,
        source: "hook_pre_invocation".to_string(),
        project_id: wctx.project_id.clone(),
        slug: wctx.slug.clone(),
        conv_hash: ch1.clone(),
        gate_outcome: "recalled".to_string(),
        injected_ids_json: serde_json::to_string(&vec![
            m_proj.memory_id.clone(),
            m_glob.memory_id.clone(),
        ])
        .unwrap(),
        pre_gate_top_json: serde_json::to_string(&pre_gate).unwrap(),
        arm: "control".to_string(),
        ..RecallTraceRecord::default()
    }));

    let cancel = CancelToken::default();
    let ws = repo.to_string_lossy().into_owned();

    // 1. Project mcp_get_click
    dispatch_tool_with_meta(
        &ctx,
        "get",
        &json!({ "ids": [m_proj.memory_id], "workspace_path": ws }),
        &cancel,
    )
    .unwrap();

    // 2. Global mcp_get_click (cross-project lookup)
    dispatch_tool_with_meta(
        &ctx,
        "get",
        &json!({ "ids": [m_glob.memory_id], "scope": "global" }),
        &cancel,
    )
    .unwrap();

    // 3. Rescue search: gate_filtered
    dispatch_tool_with_meta(
        &ctx,
        "search",
        &json!({ "query": "retrybackoff30s", "workspace_path": ws }),
        &cancel,
    )
    .unwrap();
    dispatch_tool_with_meta(
        &ctx,
        "get",
        &json!({ "ids": [m_filt.memory_id], "workspace_path": ws }),
        &cancel,
    )
    .unwrap();

    // 4. Rescue search: lexical_or_vocab_gap
    dispatch_tool_with_meta(
        &ctx,
        "search",
        &json!({ "query": "lexicalgap", "workspace_path": ws }),
        &cancel,
    )
    .unwrap();
    dispatch_tool_with_meta(
        &ctx,
        "get",
        &json!({ "ids": [m_gap.memory_id], "workspace_path": ws }),
        &cancel,
    )
    .unwrap();

    // 4b. Rescue search: corpus_missing_or_stale (memory created AFTER T-tab1)
    dispatch_tool_with_meta(
        &ctx,
        "search",
        &json!({ "query": "brandnewposttrace", "workspace_path": ws }),
        &cancel,
    )
    .unwrap();
    dispatch_tool_with_meta(
        &ctx,
        "get",
        &json!({ "ids": [m_new.memory_id], "workspace_path": ws }),
        &cancel,
    )
    .unwrap();

    // 5. Feedback outcome attribution
    dispatch_tool_with_meta(
        &ctx,
        "mutate",
        &json!({
            "action": "feedback",
            "memory_id": m_proj.memory_id,
            "verdict": "useful",
            "workspace_path": ws
        }),
        &cancel,
    )
    .unwrap();

    // 6. Add second concurrent session trace -> multi-tab guard MUST clear trace_id & set weight=0
    assert!(tel_rw.append_recall_trace(&RecallTraceRecord {
        trace_id: "T-tab2".to_string(),
        ts: now - 5,
        source: "hook_pre_invocation".to_string(),
        project_id: wctx.project_id.clone(),
        slug: wctx.slug.clone(),
        conv_hash: ch2,
        gate_outcome: "recalled".to_string(),
        injected_ids_json: serde_json::to_string(&vec![m_proj.memory_id.clone()]).unwrap(),
        pre_gate_top_json: "[]".to_string(),
        arm: "control".to_string(),
        ..RecallTraceRecord::default()
    }));
    dispatch_tool_with_meta(
        &ctx,
        "get",
        &json!({ "ids": [m_proj.memory_id], "workspace_path": ws }),
        &cancel,
    )
    .unwrap();
    dispatch_tool_with_meta(
        &ctx,
        "get",
        &json!({ "ids": [m_gap.memory_id], "workspace_path": ws }),
        &cancel,
    )
    .unwrap();

    // Flush async telemetry writer
    drop(ctx);

    let tel_ro = TelemetryStore::open_ro(&layout.telemetry_db()).unwrap().unwrap();
    let outcomes = tel_ro
        .query_recall_outcomes_window(Some(&wctx.project_id), now - 600, 100)
        .unwrap();

    assert!(outcomes.iter().any(|o| o.outcome_type == "mcp_get_click"
        && o.memory_id == m_proj.memory_id
        && o.trace_id == "T-tab1"
        && (o.weight - 1.0).abs() < 1e-6));
    assert!(outcomes.iter().any(|o| o.outcome_type == "mcp_get_click"
        && o.memory_id == m_glob.memory_id
        && o.trace_id == "T-tab1"));
    assert!(outcomes.iter().any(|o| o.outcome_type == "rescue_search"
        && o.memory_id == m_filt.memory_id
        && o.root_cause == "gate_filtered"
        && o.trace_id == "T-tab1"));
    assert!(outcomes.iter().any(|o| o.outcome_type == "rescue_search"
        && o.memory_id == m_gap.memory_id
        && o.root_cause == "lexical_or_vocab_gap"
        && o.trace_id == "T-tab1"));
    assert!(outcomes.iter().any(|o| o.outcome_type == "rescue_search"
        && o.memory_id == m_new.memory_id
        && o.root_cause == "corpus_missing_or_stale"
        && o.trace_id == "T-tab1"));
    assert!(outcomes.iter().any(|o| o.outcome_type == "feedback_useful"
        && o.memory_id == m_proj.memory_id
        && o.trace_id == "T-tab1"));
    assert!(outcomes.iter().any(|o| o.outcome_type == "mcp_get_click"
        && o.memory_id == m_proj.memory_id
        && o.trace_id.is_empty()
        && o.weight == 0.0));
    assert!(outcomes.iter().any(|o| o.outcome_type == "rescue_search"
        && o.memory_id == m_gap.memory_id
        && o.trace_id.is_empty()
        && o.weight == 0.0));
}

#[test]
fn vault_ro_pool_refreshes_learned_vocab_on_data_version_change() {
    let (_dir, layout, repo, _ctx) = setup_mcp_fixture();
    let wctx = resolve_workspace(repo.to_str().unwrap(), None).unwrap();
    let vp = layout.project_vault_db(&wctx.slug, &wctx.project_id);
    let rw = VaultStore::open_with_profile_rw(&vp, OpenProfile::McpRw).unwrap();

    let pool = VaultRoPool::new();
    {
        let pv = pool.checkout(&vp).unwrap().unwrap();
        assert!(pv.learned_vocab().cjk_compounds.is_empty());
    }

    let now = now_ts();
    rw.upsert_learned_vocab(&LearnedVocabEntry {
        term: "清分对账".to_string(),
        kind: "cjk_compound".to_string(),
        fts_atoms_json: r#"["清分","分对","对账"]"#.to_string(),
        target_clauses_json: "[]".to_string(),
        support_count: 5,
        positive_hits: 3,
        negative_hits: 0,
        precision_ema: 0.9,
        source: "corpus_pmi".to_string(),
        status: "active".to_string(),
        created_at: now,
        updated_at: now,
    })
    .unwrap();

    let pv2 = pool.checkout(&vp).unwrap().unwrap();
    assert!(
        pv2.learned_vocab().cjk_compounds.contains_key("清分对账"),
        "VaultRoPool must refresh learned_vocab automatically on PRAGMA data_version change"
    );
}

#[test]
fn inspect_v8_actions_and_diagnose_resource_logged() {
    let (_dir, layout, repo, ctx) = setup_mcp_fixture();
    let wctx = resolve_workspace(repo.to_str().unwrap(), None).unwrap();
    let rt = RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::McpRw).unwrap();
    let proj = rt.upsert_project(&wctx, now_ts()).unwrap();
    let _pv = VaultStore::open_with_profile_rw(
        &layout.vaults_dir().join(&proj.vault_file),
        OpenProfile::McpRw,
    )
    .unwrap();
    let cancel = CancelToken::default();
    let ws = repo.to_string_lossy().into_owned();

    let mut diag_res = None;
    for action in ["diagnose", "metrics", "gc_runs", "tuning"] {
        let res = dispatch_tool_with_meta(
            &ctx,
            "inspect",
            &json!({ "action": action, "workspace_path": ws, "days": 7 }),
            &cancel,
        );
        assert!(res.is_ok(), "inspect action={action} failed: {:?}", res.err());
        if action == "diagnose" {
            diag_res = res.ok();
        }
    }

    let diag = diag_res.expect("diagnose result");
    let vaults = diag.payload["vaults"].as_array().expect("vaults array");
    assert!(
        vaults.iter().any(|v| v["project_id"].as_str() == Some(wctx.project_id.as_str())),
        "diagnose with workspace_path must include target project_id: {vaults:?}"
    );
    assert!(
        !vaults.iter().any(|v| v["project_id"].as_str() == Some(GLOBAL_PROJECT_ID)),
        "diagnose with workspace_path must NOT include __global__: {vaults:?}"
    );

    let uri = format!("memory://project/{}/diagnose", wctx.project_id);
    let rval = handle_resource_read(&ctx, &uri, &cancel).unwrap();
    assert!(
        rval.get("contents").is_some(),
        "diagnose resource must return contents array"
    );
}
