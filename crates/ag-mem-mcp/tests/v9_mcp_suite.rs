use ag_mem_engine::{op_record, RecordRequest};
use ag_mem_mcp::dispatch::{
    dispatch_tool, dispatch_tool_with_meta, handle_resource_read, resource_definitions,
    tool_definitions, CancelToken, McpContext,
};
use ag_mem_store::{ensure_data_layout, resolve_workspace, HumanPinGuard, RuntimeStore, VaultStore};
use ag_mem_types::{
    now_ts, Config, DataLayout, ErrorCode, MemoryKind, MemoryOrigin, MemoryStatus, Scope,
};
use serde_json::json;

#[test]
fn mcp_exposes_exact_6_tools_and_3_resources() {
    let tools = tool_definitions();
    let names: Vec<&str> = tools
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec!["search", "get", "record", "inspect", "mutate", "gc_ops"]
    );

    let rdefs = resource_definitions();
    assert_eq!(rdefs["resources"].as_array().unwrap().len(), 1);
    assert_eq!(rdefs["resources"][0]["uri"], "memory://projects");
    let tpls: Vec<&str> = rdefs["resourceTemplates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["uriTemplate"].as_str().unwrap())
        .collect();
    assert_eq!(
        tpls,
        vec![
            "memory://project/{id}/index",
            "memory://project/{id}/diagnose"
        ]
    );
}

#[test]
fn mcp_v9_qualification_restore_dream_and_pin_immutable() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();

    let empty_dir = dir.path().join("empty");
    std::fs::create_dir_all(&empty_dir).unwrap();

    let repo = dir.path().join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("Cargo.toml"), "[package]\nname=\"repo\"\n").unwrap();
    std::fs::write(repo.join("src/lib.rs"), "pub fn alpha() { let v = 42; }\n").unwrap();
    let root = repo.to_str().unwrap();

    let ctx = McpContext::new(layout.clone(), vec![]);
    let cancel = CancelToken::new();

    // AC-2: Unqualified empty dir rejected with NON_PROJECT_WORKSPACE
    let err = dispatch_tool(
        &ctx,
        "record",
        &json!({
            "workspace_path": empty_dir.to_string_lossy(),
            "kind": "gotcha",
            "title": "Should fail",
            "summary": "Unqualified dir",
            "why_context": "test"
        }),
        &cancel,
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::NonProjectWorkspace);

    // Record valid memory
    let rec_res = dispatch_tool(
        &ctx,
        "record",
        &json!({
            "workspace_path": root,
            "kind": "gotcha",
            "title": "Alpha constant quirk",
            "summary": "alpha returns 42",
            "why_context": "Legacy ABI constraint",
            "body": "Keep `v = 42` for ABI compat.",
            "search_aliases": "alpha 42 abi 常量",
            "paths": ["src/lib.rs"],
            "symbols": ["alpha"]
        }),
        &cancel,
    )
    .unwrap();
    let mem_id = rec_res["memory_id"].as_str().unwrap().to_string();

    let wctx = resolve_workspace(root, None).unwrap();
    let rt = RuntimeStore::open_ro(&layout.runtime_db()).unwrap().unwrap();
    let proj = rt.get_project_by_root(&wctx.root_path).unwrap().unwrap();
    let pv = VaultStore::open_rw(&layout.vaults_dir().join(&proj.vault_file)).unwrap();

    // Read memory://project/{id}/index and memory://project/{id}/diagnose
    let idx_res =
        handle_resource_read(&ctx, &format!("memory://project/{}/index", proj.project_id), &cancel)
            .unwrap();
    assert!(idx_res["contents"][0]["text"]
        .as_str()
        .unwrap()
        .contains("<ag-memory-index "));

    let diag_res = handle_resource_read(
        &ctx,
        &format!("memory://project/{}/diagnose", proj.project_id),
        &cancel,
    )
    .unwrap();
    assert!(diag_res["contents"][0]["text"]
        .as_str()
        .unwrap()
        .contains("zone3_blind_edit_rate"));

    // Simulate cold_archived -> verify search/restore via MCP (AC-14)
    pv.conn()
        .execute(
            "UPDATE memories SET status = 'cold_archived' WHERE id = ?1",
            [&mem_id],
        )
        .unwrap();
    let def_search = dispatch_tool(
        &ctx,
        "search",
        &json!({ "workspace_path": root, "query": "alpha 42" }),
        &cancel,
    )
    .unwrap();
    assert!(def_search["hits"].as_array().unwrap().is_empty());

    let cold_search = dispatch_tool(
        &ctx,
        "search",
        &json!({ "workspace_path": root, "query": "alpha 42", "include_cold": true }),
        &cancel,
    )
    .unwrap();
    assert_eq!(cold_search["hits"].as_array().unwrap().len(), 1);

    let restored = dispatch_tool(
        &ctx,
        "mutate",
        &json!({ "workspace_path": root, "action": "restore", "memory_id": mem_id }),
        &cancel,
    )
    .unwrap();
    assert_eq!(restored["status"], "active");

    // AC-17: PINNED_IMMUTABLE across record(supersede), mutate(update/archive), gc_ops
    let pin_id = {
        let _g = HumanPinGuard::acquire_for_test();
        op_record(
            &pv,
            &proj.project_id,
            root,
            "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: MemoryKind::Convention,
                status: MemoryStatus::Active,
                pinned: true,
                origin: MemoryOrigin::CliHuman,
                title: "Pinned rule".to_string(),
                summary: "Never bypass auth".to_string(),
                search_aliases: "pinned auth 红线".to_string(),
                ..RecordRequest::default()
            },
            &Config::default(),
        )
        .unwrap()
        .memory_id
    };

    assert_eq!(
        dispatch_tool(
            &ctx,
            "mutate",
            &json!({ "workspace_path": root, "action": "update", "memory_id": pin_id, "patch": { "title": "hacked" } }),
            &cancel,
        )
        .unwrap_err()
        .code(),
        ErrorCode::PinnedImmutable
    );
    assert_eq!(
        dispatch_tool(
            &ctx,
            "mutate",
            &json!({ "workspace_path": root, "action": "archive", "memory_id": pin_id }),
            &cancel,
        )
        .unwrap_err()
        .code(),
        ErrorCode::PinnedImmutable
    );
    assert_eq!(
        dispatch_tool(
            &ctx,
            "record",
            &json!({
                "workspace_path": root,
                "kind": "convention",
                "title": "Override pin",
                "summary": "Replace pinned rule",
                "why_context": "test",
                "reconcile_mode": "supersede",
                "target_id": pin_id
            }),
            &cancel,
        )
        .unwrap_err()
        .code(),
        ErrorCode::PinnedImmutable
    );

    // Seed WAL + test prepare_dream / read_code_slice / commit_dream
    pv.append_wal_idempotent(
        Some("wal-dream-1"),
        &proj.project_id,
        "conv-d1",
        "main",
        "plan_why",
        "exit_plan_mode",
        &["src/lib.rs".to_string()],
        r#"{"why":"ABI compat","summary":"keep alpha returning 42"}"#,
        true,
        false,
        now_ts() - 1200,
        14,
    )
    .unwrap();
    let prep = dispatch_tool(
        &ctx,
        "gc_ops",
        &json!({ "workspace_path": root, "action": "prepare_dream" }),
        &cancel,
    )
    .unwrap();
    let lid = prep["lease_id"].as_str().unwrap().to_string();
    let slice = dispatch_tool(
        &ctx,
        "gc_ops",
        &json!({
            "workspace_path": root,
            "action": "read_code_slice",
            "lease_id": lid,
            "rel_path": "src/lib.rs",
            "start_line": 1,
            "max_lines": 10
        }),
        &cancel,
    )
    .unwrap();
    assert!(slice["content"].as_str().unwrap().contains("pub fn alpha"));
    assert_eq!(
        dispatch_tool(
            &ctx,
            "gc_ops",
            &json!({
                "workspace_path": root,
                "action": "commit_dream",
                "lease_id": lid,
                "archive_ids": [pin_id]
            }),
            &cancel,
        )
        .unwrap_err()
        .code(),
        ErrorCode::PinnedImmutable
    );

    // Regression: record(project_id="__global__") persists scope="global",
    // search(project_id="__global__") does not duplicate hits, and gc_ops honors scope="global".
    let grec = dispatch_tool(
        &ctx,
        "record",
        &json!({
            "project_id": "__global__",
            "kind": "convention",
            "title": "Global scope parity rule",
            "summary": "Verify project_id=__global__ resolves scope to global",
            "why_context": "Regression check",
            "search_aliases": "global_parity_token"
        }),
        &cancel,
    )
    .unwrap();
    let gid = grec["memory_id"].as_str().unwrap().to_string();
    let gget = dispatch_tool(
        &ctx,
        "get",
        &json!({ "ids": [gid], "scope": "global" }),
        &cancel,
    )
    .unwrap();
    assert_eq!(gget["memories"][0]["scope"], "global");

    let gsearch = dispatch_tool(
        &ctx,
        "search",
        &json!({ "project_id": "__global__", "query": "global_parity_token" }),
        &cancel,
    )
    .unwrap();
    let hits = gsearch["hits"].as_array().unwrap();
    let dup_cnt = hits.iter().filter(|h| h["id"] == gid.as_str()).count();
    assert_eq!(dup_cnt, 1, "global hit must not be duplicated: {gsearch}");

    let gsweep = dispatch_tool(
        &ctx,
        "gc_ops",
        &json!({ "action": "tier0_sweep", "scope": "global" }),
        &cancel,
    )
    .unwrap();
    assert!(gsweep.get("checked").is_some());
    let gprune = dispatch_tool(
        &ctx,
        "gc_ops",
        &json!({ "action": "gc_prune", "scope": "global" }),
        &cancel,
    )
    .unwrap();
    assert!(gprune.get("pruned_idempotency").is_some());
}

#[test]
fn mcp_gc_ops_model_tier_defaults_to_gc_model_and_commit_reports_remaining_wal() {
    // 1. Tool schema allows pinned model IDs (no legacy 3-value enum on model_tier)
    let tools = tool_definitions();
    let gc_ops_tool = tools
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "gc_ops")
        .expect("gc_ops tool");
    let mt_schema = &gc_ops_tool["inputSchema"]["properties"]["model_tier"];
    assert_eq!(mt_schema["type"], "string");
    assert!(
        mt_schema.get("enum").is_none(),
        "model_tier schema must not restrict to legacy 3-value enum: {mt_schema}"
    );

    // 2. Omitting model_tier defaults to config gc.model (gemini-helium-low by default)
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();

    let repo = dir.path().join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("Cargo.toml"), "[package]\nname=\"m\"\n").unwrap();
    std::fs::write(repo.join("src/lib.rs"), "pub fn f() -> u32 { 1 }\n").unwrap();
    let root = repo.to_str().unwrap();

    let ctx = McpContext::new(layout.clone(), vec![]);
    let cancel = CancelToken::new();
    let _ = dispatch_tool(
        &ctx,
        "record",
        &json!({
            "workspace_path": root,
            "kind": "convention",
            "title": "Seed memory",
            "summary": "Seed summary",
            "why_context": "Ensure project vault exists",
            "search_aliases": "seed memory 种子记忆"
        }),
        &cancel,
    )
    .unwrap();

    let wctx = resolve_workspace(root, None).unwrap();
    let rt = RuntimeStore::open_ro(&layout.runtime_db())
        .unwrap()
        .unwrap();
    let proj = rt.get_project_by_root(&wctx.root_path).unwrap().unwrap();
    let pv = VaultStore::open_rw(&layout.vaults_dir().join(&proj.vault_file)).unwrap();

    // Seed 4 completed sessions so Batch 1 takes 3 sessions and leaves 1 session pending
    for i in 0..4 {
        pv.append_wal_idempotent(
            Some(&format!("wal-mt-{i}")),
            &proj.project_id,
            &format!("conv-mt-{i}"),
            "main",
            "plan_why",
            "exit_plan_mode",
            &["src/lib.rs".to_string()],
            r#"{"why":"test","summary":"session event"}"#,
            true,
            false,
            now_ts() - 1200 + i * 10,
            14,
        )
        .unwrap();
    }

    let prep1 = dispatch_tool(
        &ctx,
        "gc_ops",
        &json!({ "workspace_path": root, "action": "prepare_dream", "limit": 200 }),
        &cancel,
    )
    .unwrap();
    let lid1 = prep1["lease_id"].as_str().unwrap().to_string();
    let recorded_mt1: String = pv
        .conn()
        .query_row(
            "SELECT model_tier FROM gc_leases WHERE lease_id = ?1",
            [&lid1],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(recorded_mt1, "gemini-helium-low");

    let commit1 = dispatch_tool(
        &ctx,
        "gc_ops",
        &json!({ "workspace_path": root, "action": "commit_dream", "lease_id": lid1, "upserts": [] }),
        &cancel,
    )
    .unwrap();
    assert_eq!(commit1["pending_wal_remaining"], 1);

    // 3. Updating config.toml gc.model updates default recorded model_tier on next prepare_dream
    std::fs::write(
        layout.config_path(),
        "config_version = 4\n[gc]\nmodel = \"gemini-helium-medium\"\n",
    )
    .unwrap();
    let prep2 = dispatch_tool(
        &ctx,
        "gc_ops",
        &json!({ "workspace_path": root, "action": "prepare_dream", "limit": 200 }),
        &cancel,
    )
    .unwrap();
    let lid2 = prep2["lease_id"].as_str().unwrap().to_string();
    let recorded_mt2: String = pv
        .conn()
        .query_row(
            "SELECT model_tier FROM gc_leases WHERE lease_id = ?1",
            [&lid2],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(recorded_mt2, "gemini-helium-medium");

    let commit2 = dispatch_tool(
        &ctx,
        "gc_ops",
        &json!({ "workspace_path": root, "action": "commit_dream", "lease_id": lid2, "upserts": [] }),
        &cancel,
    )
    .unwrap();
    assert_eq!(commit2["pending_wal_remaining"], 0);

    // 4. Invalid explicit model_tier values are rejected consistently with gc.model validation
    for bad in ["--model=flash", "bad/slash", "has space", &"a".repeat(65)] {
        let err = dispatch_tool(
            &ctx,
            "gc_ops",
            &json!({
                "workspace_path": root,
                "action": "prepare_dream",
                "model_tier": bad,
                "limit": 200
            }),
            &cancel,
        )
        .expect_err("invalid model_tier must be rejected");
        assert!(
            err.to_string().contains("model_tier"),
            "unexpected error for {bad:?}: {err}"
        );
    }
}

#[test]
fn mcp_gc_ops_contract_aliases_array_hot_wal_early_stop_and_compact_budget() {
    // 1. Verify schema removes legacy prepare_batch/commit_batch and defines full upserts.items
    let tools = tool_definitions();
    let gc_ops_tool = tools
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "gc_ops")
        .expect("gc_ops tool");
    let actions: Vec<&str> = gc_ops_tool["inputSchema"]["properties"]["action"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(!actions.contains(&"prepare_batch"));
    assert!(!actions.contains(&"commit_batch"));
    let upsert_props = &gc_ops_tool["inputSchema"]["properties"]["upserts"]["items"]["properties"];
    for field in [
        "kind",
        "title",
        "summary",
        "why_context",
        "body",
        "search_aliases",
        "paths",
        "symbols",
    ] {
        assert!(
            upsert_props.get(field).is_some(),
            "upserts.items.properties missing {field}"
        );
    }

    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("Cargo.toml"), "[package]\nname=\"b\"\n").unwrap();
    std::fs::write(repo.join("src/lib.rs"), "pub fn b() -> u32 { 1 }\n").unwrap();
    let root = repo.to_str().unwrap();

    let ctx = McpContext::new(layout.clone(), vec![]);
    let cancel = CancelToken::new();

    // Legacy action names must be rejected
    for legacy in ["prepare_batch", "commit_batch"] {
        assert!(dispatch_tool(
            &ctx,
            "gc_ops",
            &json!({ "workspace_path": root, "action": legacy }),
            &cancel
        )
        .is_err());
    }

    // Seed 16 memories with verbose summaries + drifted anchors
    for i in 0..16 {
        let rel = format!("src/m_{i}.rs");
        std::fs::write(
            repo.join(&rel),
            format!("pub fn fn_{i}() -> usize {{ {} }}\n", i + 1),
        )
        .unwrap();
        let _ = dispatch_tool(
            &ctx,
            "record",
            &json!({
                "workspace_path": root,
                "kind": "convention",
                "title": format!("Rule {i} for subsystem module"),
                "summary": format!("Summary {i}: {}", "verbose detail ".repeat(18)),
                "why_context": format!("Because subsystem {i} requires strict invariants across boundaries"),
                "search_aliases": format!("rule{i} 规则{i} module{i}"),
                "paths": [rel],
                "symbols": [format!("fn_{i}")]
            }),
            &cancel,
        )
        .unwrap();
    }

    let wctx = resolve_workspace(root, None).unwrap();
    let rt = RuntimeStore::open_ro(&layout.runtime_db())
        .unwrap()
        .unwrap();
    let proj = rt.get_project_by_root(&wctx.root_path).unwrap().unwrap();
    let pv = VaultStore::open_rw(&layout.vaults_dir().join(&proj.vault_file)).unwrap();

    // Force 10 memories into symbol_modified so code_evidence is exercised heavily
    pv.conn()
        .execute(
            "UPDATE memory_state SET drift_status = 'symbol_modified' WHERE memory_id IN (SELECT id FROM memories LIMIT 10)",
            [],
        )
        .unwrap();

    // Seed 1 completed eligible session + 1 hot-in-flight session (age = 10s)
    let now = now_ts();
    for i in 0..5 {
        pv.append_wal_idempotent(
            Some(&format!("wal-heavy-{i}")),
            &proj.project_id,
            "conv-eligible-1",
            "main",
            "plan_why",
            "exit_plan_mode",
            &["src/lib.rs".to_string()],
            &format!(r#"{{"why":"heavy","summary":"{}"}}"#, "x".repeat(1200)),
            i == 4,
            false,
            now - 1200 + i * 5,
            14,
        )
        .unwrap();
    }
    pv.append_wal_idempotent(
        Some("wal-hot-1"),
        &proj.project_id,
        "conv-hot-in-flight",
        "main",
        "file_edit",
        "edit_file",
        &["src/lib.rs".to_string()],
        r#"{"edit_summary":"recent edit"}"#,
        false,
        false,
        now - 10,
        14,
    )
    .unwrap();

    let prep = dispatch_tool(
        &ctx,
        "gc_ops",
        &json!({ "workspace_path": root, "action": "prepare_dream", "limit": 200 }),
        &cancel,
    )
    .unwrap();
    let compact_len = serde_json::to_string(&prep).unwrap().len();
    assert!(
        compact_len <= 24 * 1024,
        "prepare_dream compact JSON exceeded 24KB budget: {compact_len} bytes"
    );
    assert!(prep["related_memories"].as_array().unwrap().len() <= 12);
    assert!(
        prep["related_memories"][0].get("body_preview").is_none(),
        "body_preview must be omitted from related_memories"
    );
    let lid = prep["lease_id"].as_str().unwrap().to_string();

    // Commit accepts search_aliases as an array of strings AND reports has_more_batches=false while hot WAL remains
    let commit = dispatch_tool(
        &ctx,
        "gc_ops",
        &json!({
            "workspace_path": root,
            "action": "commit_dream",
            "lease_id": lid,
            "upserts": [{
                "kind": "decision",
                "title": "Array aliases acceptance decision",
                "summary": "Verify commit_dream accepts array search_aliases cleanly",
                "why_context": "Prevents wasted retry turns from LLM sequence outputs",
                "search_aliases": ["array aliases", "数组别名", "dreaming"],
                "paths": ["src/lib.rs"],
                "symbols": ["b"]
            }]
        }),
        &cancel,
    )
    .unwrap();
    assert_eq!(commit["written_ids"].as_array().unwrap().len(), 1);
    assert_eq!(commit["pending_wal_remaining"], 1);
    assert_eq!(commit["eligible_pending_wal_remaining"], 0);
    assert_eq!(commit["eligible_sessions_remaining"], 0);
    assert_eq!(commit["has_more_batches"], false);
}

#[test]
fn v10_mcp_prepare_dream_verifications_multibatch_and_run_settlement() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();
    let repo = dir.path().join("repo_v10_mcp");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("Cargo.toml"), "[package]\nname=\"v10_mcp\"\n").unwrap();
    let mut src = String::new();
    for i in 0..4 {
        src.push_str(&format!("pub fn sym_{i}() -> i32 {{\n    {i}\n}}\n\n"));
    }
    std::fs::write(repo.join("src/lib.rs"), &src).unwrap();
    let root = repo.to_str().unwrap();

    let ctx = McpContext::new(layout.clone(), vec![]);
    let cancel = CancelToken::new();

    // Schema exposes verifications, dispatch_run_id, final_batch, upserts[].status and omits mark_gc_complete
    let tools = tool_definitions();
    let gc_ops_tool = tools
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "gc_ops")
        .unwrap();
    let props = &gc_ops_tool["inputSchema"]["properties"];
    assert!(props.get("verifications").is_some());
    assert!(props.get("dispatch_run_id").is_some());
    assert!(props.get("final_batch").is_some());
    assert!(props.get("mark_gc_complete").is_none());
    assert!(props["upserts"]["items"]["properties"].get("status").is_some());

    let mut mids = Vec::new();
    for i in 0..4 {
        let r = dispatch_tool(
            &ctx,
            "record",
            &json!({
                "workspace_path": root,
                "kind": "decision",
                "title": format!("MCP sym_{i} invariant"),
                "summary": format!("sym_{i}() contract check"),
                "why_context": format!("Ensures sym_{i} stability"),
                "search_aliases": format!("sym{i} invariant{i} 稳定{i}"),
                "paths": ["src/lib.rs"],
                "symbols": [format!("sym_{i}")]
            }),
            &cancel,
        )
        .unwrap();
        mids.push(r["memory_id"].as_str().unwrap().to_string());
    }

    // Mutate all 4 symbols and run tier0_sweep via MCP
    let mut src2 = String::new();
    for i in 0..4 {
        src2.push_str(&format!("pub fn sym_{i}() -> i32 {{\n    {}\n}}\n\n", i + 50));
    }
    std::fs::write(repo.join("src/lib.rs"), &src2).unwrap();
    let _ = dispatch_tool(
        &ctx,
        "gc_ops",
        &json!({ "workspace_path": root, "action": "tier0_sweep" }),
        &cancel,
    )
    .unwrap();

    // Prepare Envelope v4 via MCP with dispatch_run_id
    let wctx = resolve_workspace(root, None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let proj = rt.get_project_by_root(&wctx.root_path).unwrap().unwrap();
    let mut st = rt.get_gc_state(&proj.project_id).unwrap();
    st.dispatch_state = "dispatched".to_string();
    st.dispatch_run_id = "G-mcp-run-1".to_string();
    st.dispatch_reason = "drift_due".to_string();
    st.dispatched_at = now_ts();
    st.updated_at = now_ts();
    rt.save_gc_state(&st).unwrap();
    drop(rt);

    let prep = dispatch_tool(
        &ctx,
        "gc_ops",
        &json!({
            "project_id": proj.project_id,
            "action": "prepare_dream",
            "dispatch_run_id": "G-mcp-run-1",
            "limit": 100
        }),
        &cancel,
    )
    .unwrap();
    assert_eq!(prep["envelope_version"], 5);
    assert_eq!(prep["dispatch_run_id"], "G-mcp-run-1");
    let lid = prep["lease_id"].as_str().unwrap().to_string();

    // Commit with 2 valid verifications + 1 mismatched revision -> drops symbol_modified from 4 -> 2 (<3)
    // so has_more_batches=false and settles dispatch_state='idle'!
    let commit = dispatch_tool(
        &ctx,
        "gc_ops",
        &json!({
            "project_id": proj.project_id,
            "action": "commit_dream",
            "lease_id": lid,
            "verifications": [
                { "memory_id": mids[0], "expected_revision": 1, "reason": "code matches" },
                { "memory_id": mids[1], "expected_revision": 1, "reason": "code matches" },
                { "memory_id": mids[2], "expected_revision": 77, "reason": "bad rev" }
            ],
            "final_batch": true
        }),
        &cancel,
    )
    .unwrap();
    assert_eq!(commit["verified_ids"].as_array().unwrap().len(), 2);
    assert_eq!(commit["verification_rejected"].as_array().unwrap().len(), 1);
    assert_eq!(commit["has_more_batches"], false);
    assert_eq!(commit["settle_outcome"], "settled_idle");

    let rt_chk = RuntimeStore::open_ro(&layout.runtime_db()).unwrap().unwrap();
    let st_after = rt_chk.get_gc_state(&proj.project_id).unwrap();
    assert_eq!(st_after.dispatch_state, "idle");
    assert!(st_after.dispatch_run_id.is_empty());
}

#[test]
fn mcp_get_id_fallbacks_and_tool_metric_slugs_are_complete() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();

    let repo = dir.path().join("acme-svc");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("Cargo.toml"), "[package]\nname=\"acme-svc\"\n").unwrap();
    std::fs::write(repo.join("src/lib.rs"), "pub fn run() {}\n").unwrap();
    let root = repo.to_str().unwrap();

    let ctx = McpContext::new(layout.clone(), vec![]);
    let cancel = CancelToken::new();

    // Record a project memory
    let rec_proj = dispatch_tool(
        &ctx,
        "record",
        &json!({
            "workspace_path": root,
            "kind": "decision",
            "title": "Use explicit slug in telemetry",
            "summary": "Emit slug across search, get, and record metrics",
            "why_context": "Prevents empty or placeholder project slugs in diagnostics",
            "search_aliases": "telemetry slug metric",
            "paths": ["src/lib.rs"]
        }),
        &cancel,
    )
    .unwrap();
    let proj_mid = rec_proj["memory_id"].as_str().unwrap().to_string();

    // Record a global memory
    let rec_glob = dispatch_tool(
        &ctx,
        "record",
        &json!({
            "scope": "global",
            "kind": "convention",
            "title": "Global toolchain baseline",
            "summary": "Keep Rust edition aligned",
            "why_context": "Avoids cross-project compiler mismatches",
            "search_aliases": "global rust toolchain"
        }),
        &cancel,
    )
    .unwrap();
    let glob_mid = rec_glob["memory_id"].as_str().unwrap().to_string();

    // 1. Trigger scope_mismatch (project write referencing host path without repo-relative path)
    let sm = dispatch_tool(
        &ctx,
        "record",
        &json!({
            "workspace_path": root,
            "kind": "convention",
            "title": "Homebrew cargo config",
            "summary": "Install cargo via /opt/homebrew/bin/brew and check ~/.gemini/config",
            "why_context": "Local workstation toolchain setup note for macos brew",
            "search_aliases": "homebrew cargo gemini"
        }),
        &cancel,
    )
    .unwrap();
    assert!(
        sm["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").starts_with("SCOPE_MISMATCH_SUGGEST_GLOBAL")),
        "expected SCOPE_MISMATCH_SUGGEST_GLOBAL warning: {sm}"
    );

    // 2. tool_search with project_id="__global__" must emit slug="__global__", never "project"
    let _ = dispatch_tool(
        &ctx,
        "search",
        &json!({ "project_id": "__global__", "query": "toolchain" }),
        &cancel,
    )
    .unwrap();

    // 4. tool_get accepts ids[], ids (string), id (string), memory_id (string)
    for args in [
        json!({ "workspace_path": root, "ids": [proj_mid] }),
        json!({ "workspace_path": root, "ids": proj_mid }),
        json!({ "workspace_path": root, "id": proj_mid }),
        json!({ "workspace_path": root, "memory_id": proj_mid }),
    ] {
        let out = dispatch_tool(&ctx, "get", &args, &cancel).unwrap();
        assert_eq!(
            out["memories"].as_array().unwrap().len(),
            1,
            "expected hit for {args}: {out}"
        );
    }
    let glob_get = dispatch_tool(
        &ctx,
        "get",
        &json!({ "project_id": "__global__", "id": glob_mid }),
        &cancel,
    )
    .unwrap();
    assert_eq!(glob_get["memories"].as_array().unwrap().len(), 1);

    // 5. Explicit empty ids[] and missing ids must still be rejected
    let empty_err = dispatch_tool(&ctx, "get", &json!({ "ids": [], "id": proj_mid }), &cancel)
        .expect_err("explicit empty ids[] must NOT fall back to id");
    assert_eq!(empty_err.code(), ErrorCode::InvalidArgument);
    let missing_err = dispatch_tool(&ctx, "get", &json!({ "workspace_path": root }), &cancel)
        .expect_err("missing ids must fail");
    assert_eq!(missing_err.code(), ErrorCode::InvalidArgument);
    assert!(
        missing_err.to_string().contains("ids array is required"),
        "unexpected error msg: {missing_err}"
    );

    // 6. Verify all tool_metrics slugs are non-empty and never "project"
    let tel = ag_mem_store::TelemetryStore::open_ro(&layout.telemetry_db())
        .unwrap()
        .expect("telemetry.db created");
    let rows: Vec<(String, String, String)> = tel
        .conn()
        .prepare("SELECT metric_type, project_id, slug FROM tool_metrics")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(
        rows.iter().all(|(_, _, slug)| !slug.is_empty() && slug != "project"),
        "found empty or placeholder slug in tool_metrics: {rows:?}"
    );
    assert!(
        rows.iter()
            .any(|(mt, pid, slug)| mt == "mcp_search" && pid == "__global__" && slug == "__global__"),
        "missing mcp_search __global__ slug: {rows:?}"
    );
    assert!(
        rows.iter()
            .any(|(mt, _, slug)| mt == "mcp_get" && slug == "acme-svc"),
        "missing mcp_get project slug: {rows:?}"
    );
    assert!(
        rows.iter()
            .any(|(mt, pid, slug)| mt == "mcp_get" && pid == "__global__" && slug == "__global__"),
        "missing mcp_get __global__ slug: {rows:?}"
    );
    assert!(
        rows.iter()
            .any(|(mt, _, slug)| mt == "scope_mismatch" && slug == "acme-svc"),
        "missing scope_mismatch slug: {rows:?}"
    );
}

#[test]
fn commit_dream_rejected_items_log_quality_gate_and_scope_mismatch_slugs() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();

    let repo = dir.path().join("acme-svc");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("Cargo.toml"), "[package]\nname=\"acme-svc\"\n").unwrap();
    std::fs::write(repo.join("src/lib.rs"), "pub fn run() {}\n").unwrap();
    let root = repo.to_str().unwrap();

    let proj = ag_mem_store::resolve_workspace(root, None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    rt.upsert_project(&proj, now_ts()).unwrap();
    let pv = VaultStore::open_rw(&layout.vaults_dir().join(&proj.vault_file)).unwrap();
    pv.append_wal_idempotent(
        Some("wal-dream-rej-1"),
        &proj.project_id,
        "conv-dr1",
        "main",
        "plan_why",
        "exit_plan_mode",
        &["src/lib.rs".to_string()],
        r#"{"why":"tighten timeout","summary":"enforce socket read timeout"}"#,
        true,
        false,
        now_ts() - 1200,
        14,
    )
    .unwrap();

    let ctx = McpContext::new(layout.clone(), vec![]);
    let cancel = CancelToken::new();

    let prep = dispatch_tool_with_meta(
        &ctx,
        "gc_ops",
        &json!({ "workspace_path": root, "action": "prepare_dream" }),
        &cancel,
    );
    assert_eq!(prep.meta.project_id, proj.project_id);
    assert_eq!(prep.meta.slug, "acme-svc");
    let prep_payload = prep.result.unwrap();
    let lid = prep_payload["lease_id"].as_str().unwrap().to_string();

    // Lease-only commit_dream (no workspace_path/project_id) exercises find_vault_for_lease + slug resolution
    let commit = dispatch_tool_with_meta(
        &ctx,
        "gc_ops",
        &json!({
            "action": "commit_dream",
            "lease_id": lid,
            "final_batch": true,
            "upserts": [
                {
                    "kind": "decision",
                    "title": "Keep timeout strict",
                    "summary": "Always enforce explicit socket read timeout in gateway",
                    "why_context": "Always enforce explicit socket read timeout in gateway",
                    "body": "",
                    "paths": ["src/lib.rs"]
                },
                {
                    "kind": "decision",
                    "title": "Keep pool bounded",
                    "summary": "Bound worker pool size to avoid socket exhaustion",
                    "why_context": "Bound worker pool size to avoid socket exhaustion",
                    "body": "Bound worker pool size to avoid socket exhaustion",
                    "paths": ["src/lib.rs"]
                },
                {
                    "kind": "convention",
                    "title": "Local brew config",
                    "summary": "Install tools via /opt/homebrew/bin/brew and ~/.gemini/config",
                    "why_context": "Workstation macOS setup convention for developer shell",
                    "paths": []
                }
            ]
        }),
        &cancel,
    );
    assert_eq!(commit.meta.project_id, proj.project_id);
    assert_eq!(commit.meta.slug, "acme-svc");
    let commit_payload = commit.result.unwrap();

    let rej_items = commit_payload["rejected_items"]
        .as_array()
        .expect("rejected_items must be an array");
    for expected_code in [
        "REJECTED_TAUTOLOGICAL_WHY",
        "REJECTED_TEMPLATE_PARROT",
        "DROPPED_SCOPE_MISMATCH",
    ] {
        assert!(
            rej_items
                .iter()
                .any(|i| i.get("code").and_then(serde_json::Value::as_str) == Some(expected_code)),
            "missing {expected_code} in {rej_items:?}"
        );
    }

    let tel = ag_mem_store::TelemetryStore::open_ro(&layout.telemetry_db())
        .unwrap()
        .expect("telemetry.db created");
    let rows: Vec<(String, String, String, String)> = tel
        .conn()
        .prepare("SELECT metric_type, project_id, slug, detail_json FROM tool_metrics")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(
        rows.iter().all(|(_, _, slug, _)| !slug.is_empty() && slug != "project"),
        "found empty or placeholder slug in tool_metrics: {rows:?}"
    );
    let qg_rows: Vec<&(String, String, String, String)> = rows
        .iter()
        .filter(|(mt, pid, slug, _)| {
            mt == "quality_gate_reject" && pid == &proj.project_id && slug == "acme-svc"
        })
        .collect();
    assert_eq!(qg_rows.len(), 2, "expected 2 quality_gate_reject rows: {rows:?}");
    assert!(qg_rows.iter().any(|r| r.3.contains("REJECTED_TAUTOLOGICAL_WHY")));
    assert!(qg_rows.iter().any(|r| r.3.contains("REJECTED_TEMPLATE_PARROT")));
    let sm_rows: Vec<&(String, String, String, String)> = rows
        .iter()
        .filter(|(mt, pid, slug, _)| {
            mt == "scope_mismatch" && pid == &proj.project_id && slug == "acme-svc"
        })
        .collect();
    assert_eq!(sm_rows.len(), 1, "expected 1 scope_mismatch row: {rows:?}");
    assert!(sm_rows[0].3.contains("DROPPED_SCOPE_MISMATCH"));

    let diag = dispatch_tool_with_meta(
        &ctx,
        "inspect",
        &json!({ "workspace_path": root, "action": "diagnose" }),
        &cancel,
    );
    assert_eq!(diag.meta.project_id, proj.project_id);
    assert_eq!(diag.meta.slug, "acme-svc");
    let diag_payload = diag.result.unwrap();
    assert!(
        diag_payload["metrics"]["quality_gate_rejects"].as_i64().unwrap() >= 2,
        "diagnose quality_gate_rejects missing: {}",
        diag_payload
    );
    assert!(
        diag_payload["metrics"]["scope_mismatches"].as_i64().unwrap() >= 1,
        "diagnose scope_mismatches missing: {}",
        diag_payload
    );

    // Verify record (project + global) and mutate populate DispatchTelemetryMeta cleanly
    let rec_proj = dispatch_tool_with_meta(
        &ctx,
        "record",
        &json!({
            "workspace_path": root,
            "kind": "convention",
            "title": "Meta check rule",
            "summary": "Verify DispatchTelemetryMeta fields across record and mutate",
            "why_context": "Ensure events table records real project_id and slug",
            "search_aliases": "meta telemetry slug",
            "paths": ["src/lib.rs"]
        }),
        &cancel,
    );
    assert_eq!(rec_proj.meta.project_id, proj.project_id);
    assert_eq!(rec_proj.meta.slug, "acme-svc");
    let rec_proj_payload = rec_proj.result.unwrap();
    let rec_mid = rec_proj_payload["memory_id"].as_str().unwrap().to_string();

    let mut_fb = dispatch_tool_with_meta(
        &ctx,
        "mutate",
        &json!({
            "workspace_path": root,
            "action": "feedback",
            "memory_id": rec_mid,
            "verdict": "useful"
        }),
        &cancel,
    );
    assert_eq!(mut_fb.meta.project_id, proj.project_id);
    assert_eq!(mut_fb.meta.slug, "acme-svc");
    let _ = mut_fb.result.unwrap();

    let rec_glob = dispatch_tool_with_meta(
        &ctx,
        "record",
        &json!({
            "scope": "global",
            "kind": "convention",
            "title": "Global meta check",
            "summary": "Verify global record populates __global__ metadata",
            "why_context": "Prevents empty slug in global events rows",
            "search_aliases": "global meta telemetry"
        }),
        &cancel,
    );
    assert_eq!(rec_glob.meta.project_id, "__global__");
    assert_eq!(rec_glob.meta.slug, "__global__");
    let _ = rec_glob.result.unwrap();
}

#[test]
fn v12_ac11_mcp_error_meta_and_gc_runs_preservation() {
    let dir = tempfile::TempDir::new().unwrap();
    let data = dir.path().join("data");
    let repo = dir.path().join("ac11-repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("Cargo.toml"), "[package]\nname = \"ac11\"\nversion = \"0.1.0\"\n").unwrap();
    std::fs::write(repo.join("src/lib.rs"), "pub fn run() {}\n").unwrap();
    let layout = DataLayout::new(data);
    ensure_data_layout(&layout).unwrap();
    let root = repo.to_str().unwrap();

    let wctx = resolve_workspace(root, None).unwrap();
    let proj = wctx.clone();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    rt.upsert_project(&proj, now_ts()).unwrap();
    let pv = VaultStore::open_with_profile_rw(&layout.vaults_dir().join(&proj.vault_file), ag_mem_store::OpenProfile::McpRw).unwrap();
    pv.conn().execute(
        "INSERT INTO wal_events(project_id, conversation_id, scope_branch, event_type, tool_name, target_paths_json, payload_json, processed_state, created_at)
         VALUES (?1, 'c11', 'main', 'plan_why', '', '[\"src/lib.rs\"]', '{\"why\":\"test telemetry\"}', 'pending', ?2)",
        rusqlite::params![proj.project_id, now_ts() - 1000],
    ).unwrap();
    drop(pv);

    // Pre-insert gc_runs row (simulating gc-gate pre-spawn insert)
    let tel = ag_mem_store::TelemetryStore::open_rw(&layout.telemetry_db(), 100).unwrap();
    let run_id = "G-ac11-sync";
    tel.upsert_gc_run_dispatch(&ag_mem_types::GcRunRecord {
        run_id: run_id.to_string(),
        ts: now_ts(),
        trigger_mode: "cron".to_string(),
        decision: "dispatched".to_string(),
        due_project_id: proj.project_id.clone(),
        due_slug: "ac11-repo".to_string(),
        spawned: false,
        ..ag_mem_types::GcRunRecord::default()
    });
    drop(tel);

    let mut st = rt.get_gc_state(&proj.project_id).unwrap();
    st.dispatch_state = "dispatched".to_string();
    st.dispatch_run_id = run_id.to_string();
    st.dispatch_reason = "wal_due".to_string();
    st.dispatched_at = now_ts();
    st.updated_at = now_ts();
    rt.save_gc_state(&st).unwrap();
    drop(rt);

    let ctx = McpContext::new(layout.clone(), vec![]);
    let cancel = CancelToken::new();

    // Error path MUST preserve sub_action and lease_id even for an unknown lease!
    let bad = dispatch_tool_with_meta(
        &ctx,
        "gc_ops",
        &json!({ "action": "commit_dream", "lease_id": "L-does-not-exist", "final_batch": true }),
        &cancel,
    );
    assert!(bad.result.is_err());
    assert_eq!(bad.meta.sub_action.as_deref(), Some("commit_dream"));
    assert_eq!(bad.meta.lease_id.as_deref(), Some("L-does-not-exist"));
    assert_eq!(bad.meta.final_batch, Some(true));

    // Full prepare -> read_code_slice -> commit updates gc_runs, and post-spawn upsert MUST preserve counters!
    let prep = dispatch_tool_with_meta(
        &ctx,
        "gc_ops",
        &json!({ "project_id": proj.project_id, "action": "prepare_dream", "dispatch_run_id": run_id }),
        &cancel,
    );
    let prep_val = prep.result.unwrap();
    let lid = prep_val["lease_id"].as_str().unwrap().to_string();

    let slice = dispatch_tool_with_meta(
        &ctx,
        "gc_ops",
        &json!({ "action": "read_code_slice", "lease_id": lid, "rel_path": "src/lib.rs", "start_line": 1, "max_lines": 10 }),
        &cancel,
    );
    assert!(slice.result.is_ok());
    assert_eq!(slice.meta.sub_action.as_deref(), Some("read_code_slice"));

    let commit = dispatch_tool_with_meta(
        &ctx,
        "gc_ops",
        &json!({ "action": "commit_dream", "lease_id": lid }),
        &cancel,
    );
    assert!(commit.result.is_ok());
    assert_eq!(commit.meta.settle_outcome.as_deref(), Some("settled_idle"));

    // Simulate gc-gate post-spawn upsert after synchronous worker finished
    let tel2 = ag_mem_store::TelemetryStore::open_rw(&layout.telemetry_db(), 100).unwrap();
    tel2.upsert_gc_run_dispatch(&ag_mem_types::GcRunRecord {
        run_id: run_id.to_string(),
        ts: now_ts(),
        trigger_mode: "cron".to_string(),
        decision: "dispatched".to_string(),
        due_project_id: proj.project_id.clone(),
        due_slug: "ac11-repo".to_string(),
        spawned: true,
        conversation_id: "conv-123".to_string(),
        duration_ms: 42.0,
        ..ag_mem_types::GcRunRecord::default()
    });
    let runs = tel2.query_gc_runs(Some(&proj.project_id), 0, 5).unwrap();
    let r = runs.iter().find(|x| x.run_id == run_id).expect("gc_runs row");
    assert!(r.spawned);
    assert_eq!(r.conversation_id, "conv-123");
    assert_eq!(r.batches_committed, 1);
    assert_eq!(r.read_slices_count, 1);
    assert_eq!(r.distilled_events, 1);
    assert!(r.settled_at > 0);
    assert_eq!(r.settle_outcome, "settled_idle");
}

#[test]
fn hardening_9_mcp_mutate_update_honors_top_level_expected_revision() {
    let dir = tempfile::TempDir::new().unwrap();
    let data = dir.path().join("data");
    let repo = dir.path().join("h9-repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("Cargo.toml"), "[package]\nname = \"h9\"\nversion = \"0.1.0\"\n").unwrap();
    std::fs::write(repo.join("src/lib.rs"), "pub fn h9() {}\n").unwrap();
    let layout = DataLayout::new(data);
    ensure_data_layout(&layout).unwrap();
    let root = repo.to_str().unwrap();

    let ctx = McpContext::new(layout, vec![]);
    let cancel = CancelToken::new();

    let rec = dispatch_tool_with_meta(
        &ctx,
        "record",
        &json!({
            "workspace_path": root,
            "kind": "decision",
            "title": "Top level CAS test",
            "summary": "Verify top-level expected_revision on mutate(update)",
            "why_context": "Closes #9",
            "search_aliases": "cas revision update"
        }),
        &cancel,
    )
    .result
    .unwrap();
    let mid = rec["memory_id"].as_str().unwrap();

    // Wrong top-level expected_revision -> CONFLICT_REVISION_MISMATCH
    let stale = dispatch_tool_with_meta(
        &ctx,
        "mutate",
        &json!({
            "workspace_path": root,
            "action": "update",
            "memory_id": mid,
            "expected_revision": 99,
            "patch": { "summary": "Should fail" }
        }),
        &cancel,
    )
    .result
    .unwrap_err();
    assert_eq!(stale.code(), ag_mem_types::ErrorCode::ConflictRevisionMismatch);

    // Conflicting top-level vs patch.expected_revision -> InvalidArgument
    let conflict = dispatch_tool_with_meta(
        &ctx,
        "mutate",
        &json!({
            "workspace_path": root,
            "action": "update",
            "memory_id": mid,
            "expected_revision": 1,
            "patch": { "expected_revision": 2, "summary": "Should fail" }
        }),
        &cancel,
    )
    .result
    .unwrap_err();
    assert_eq!(conflict.code(), ag_mem_types::ErrorCode::InvalidArgument);

    // Matching top-level expected_revision -> succeeds and bumps revision to 2
    let ok = dispatch_tool_with_meta(
        &ctx,
        "mutate",
        &json!({
            "workspace_path": root,
            "action": "update",
            "memory_id": mid,
            "expected_revision": 1,
            "patch": { "summary": "Updated with top-level CAS" }
        }),
        &cancel,
    )
    .result
    .unwrap();
    assert_eq!(ok["revision"], 2);
}

#[test]
fn v12_arch_refactor_recall_calibration_module_scope_aliases_and_search_hits() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();
    let repo = dir.path().join("repo_recall_cal");
    std::fs::create_dir_all(repo.join("crates/billing/src")).unwrap();
    std::fs::write(repo.join("Cargo.toml"), "[package]\nname=\"recall_cal\"\n").unwrap();
    std::fs::write(repo.join("crates/billing/src/tax.rs"), "pub fn calc() {}\n").unwrap();
    let root = repo.to_str().unwrap();

    let ctx = McpContext::new(layout.clone(), vec![]);
    let cancel = CancelToken::new();

    // Seed global card + project card using ARRAY search_aliases (P2-3)
    let g_rec = dispatch_tool(
        &ctx,
        "record",
        &json!({
            "scope": "global",
            "kind": "convention",
            "title": "Global tax formatting convention",
            "summary": "General formatting notes about billing and tax display",
            "why_context": "Host-wide convention",
            "search_aliases": ["tax", "billing", "全局税率"]
        }),
        &cancel,
    ).unwrap();
    assert_eq!(g_rec["action"], "created");

    let p_rec = dispatch_tool(
        &ctx,
        "record",
        &json!({
            "workspace_path": root,
            "kind": "gotcha",
            "title": "Billing tax rounding precision rule",
            "summary": "Always compute tax rounding in cents inside billing module",
            "why_context": "Prevents invoice mismatch",
            "search_aliases": ["tax rounding", "billing", "税率精度"],
            "paths": ["crates/billing/src/tax.rs"]
        }),
        &cancel,
    ).unwrap();
    let p_id = p_rec["memory_id"].as_str().unwrap().to_string();

    // P2-3: mutate(update) accepts array append_aliases
    let upd = dispatch_tool(
        &ctx,
        "mutate",
        &json!({
            "workspace_path": root,
            "action": "update",
            "memory_id": p_id,
            "patch": { "append_aliases": ["cents", "分位精度"] }
        }),
        &cancel,
    ).unwrap();
    assert_eq!(upd["revision"], 2);

    // P0-5② & P0-5④: module_scope with container prefix `'crates/billing'` matches normalized `'billing'`
    // AND skips `__global__.db` so global memories NEVER leak into module-scoped search!
    let mod_search = dispatch_tool(
        &ctx,
        "search",
        &json!({
            "workspace_path": root,
            "module_scope": "crates/billing",
            "query": "tax"
        }),
        &cancel,
    ).unwrap();
    let mod_hits = mod_search["hits"].as_array().unwrap();
    assert_eq!(mod_hits.len(), 1);
    assert_eq!(mod_hits[0]["id"], p_id);
    assert!(mod_hits.iter().all(|h| h["scope"] == "project"), "module_scope search must not leak global hits");

    // P0-5①: Mixed project+global search ranks project hit Top-1 (calibrated global prior)
    let mix_search = dispatch_tool(
        &ctx,
        "search",
        &json!({
            "workspace_path": root,
            "query": "tax billing",
            "include_global": true
        }),
        &cancel,
    ).unwrap();
    let mix_hits = mix_search["hits"].as_array().unwrap();
    assert_eq!(mix_hits[0]["id"], p_id, "project hit must win Top-1 over small-vault global hit");

    // P0-6: High-confidence search records coalesced hit credit (hit_count -> 1 after flush)
    assert!(ctx.hit_buffer.flush_all() >= 1);
    let rt = RuntimeStore::open_ro(&layout.runtime_db()).unwrap().unwrap();
    let proj = rt.list_projects().unwrap().into_iter().next().unwrap();
    let pv = VaultStore::open_ro(&layout.vaults_dir().join(&proj.vault_file)).unwrap().unwrap();
    assert_eq!(pv.get_memory(&p_id).unwrap().unwrap().state.hit_count, 1);

    // P2-3: tool_definitions schema advertises string-or-array `oneOf` on search_aliases & append_aliases
    let defs = tool_definitions();
    let record_tool = defs.as_array().unwrap().iter().find(|t| t["name"] == "record").unwrap();
    assert!(
        record_tool["inputSchema"]["properties"]["search_aliases"]["oneOf"].is_array(),
        "record.search_aliases schema must advertise oneOf string|array"
    );

    // P1-4: End-to-end `__global__` Dreaming round-trip via MCP prepare_dream + lease-only commit_dream!
    let gv = VaultStore::open_rw(&layout.global_vault_db()).unwrap();
    let g_id = g_rec["memory_id"].as_str().unwrap().to_string();
    let now = now_ts();
    let old_ts = now - 60 * 86_400;
    gv.conn()
        .execute(
            "UPDATE memory_state SET drift_status='unverified_ttl', drifted_since=?1 WHERE memory_id=?2",
            rusqlite::params![old_ts, g_id],
        )
        .unwrap();
    let rt_rw = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let mut gst = rt_rw.get_gc_state(ag_mem_types::GLOBAL_PROJECT_ID).unwrap();
    gst.dispatch_state = "dispatched".to_string();
    gst.dispatch_run_id = "G-global-e2e".to_string();
    gst.dispatched_at = now;
    gst.dispatch_reason = "periodic_audit".to_string();
    rt_rw.save_gc_state(&gst).unwrap();

    let g_prep = dispatch_tool(
        &ctx,
        "gc_ops",
        &json!({
            "action": "prepare_dream",
            "project_id": ag_mem_types::GLOBAL_PROJECT_ID,
            "dispatch_run_id": "G-global-e2e"
        }),
        &cancel,
    )
    .unwrap();
    assert_eq!(g_prep["project_id"], ag_mem_types::GLOBAL_PROJECT_ID);
    assert_eq!(g_prep["slug"], ag_mem_types::GLOBAL_SLUG);
    let g_lid = g_prep["lease_id"].as_str().expect("global prepare_dream must issue lease").to_string();
    // ScopeLockTable lock keys for `__global__.db` MUST unify across record(scope=global),
    // prepare_dream(project_id=__global__ or scope=global), transfer(scope=global),
    // lease-only commit_dream(lease_id=g_lid), and HitBuffer::flush_all.
    assert_eq!(
        ag_mem_mcp::dispatch::ScopeLockTable::canonical_vault_key(&layout.global_vault_db()),
        Some("__global__".to_string())
    );
    assert_eq!(
        ag_mem_mcp::dispatch::write_scope_keys(&ctx, "record", &json!({ "scope": "global" })),
        vec!["__global__".to_string()]
    );
    assert_eq!(
        ag_mem_mcp::dispatch::write_scope_keys(
            &ctx,
            "gc_ops",
            &json!({ "action": "prepare_dream", "project_id": ag_mem_types::GLOBAL_PROJECT_ID })
        ),
        vec!["__global__".to_string()]
    );
    assert_eq!(
        ag_mem_mcp::dispatch::write_scope_keys(
            &ctx,
            "gc_ops",
            &json!({ "action": "prepare_dream", "scope": "global" })
        ),
        vec!["__global__".to_string()]
    );
    assert_eq!(
        ag_mem_mcp::dispatch::write_scope_keys(
            &ctx,
            "gc_ops",
            &json!({ "action": "commit_dream", "lease_id": g_lid })
        ),
        vec!["__global__".to_string()]
    );
    let xfer_keys = ag_mem_mcp::dispatch::write_scope_keys(
        &ctx,
        "mutate",
        &json!({
            "action": "transfer",
            "scope": "global",
            "target_workspace_path": root
        }),
    );
    assert!(
        xfer_keys.contains(&"__global__".to_string()) && xfer_keys.len() == 2,
        "transfer from scope='global' must lock BOTH '__global__' and target vault: {xfer_keys:?}"
    );
    // Verify HitBuffer::flush_all actually serializes on ScopeLockTable("__global__")
    {
        ctx.hit_buffer
            .record(vec![(layout.global_vault_db(), g_id.clone())], now + 1);
        let gmtx = ctx.scope_locks.get("__global__");
        let guard = gmtx.lock().unwrap();
        let hb = ctx.hit_buffer.clone();
        let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fin_bg = finished.clone();
        let handle = std::thread::spawn(move || {
            let n = hb.flush_all();
            fin_bg.store(true, std::sync::atomic::Ordering::SeqCst);
            n
        });
        std::thread::sleep(std::time::Duration::from_millis(60));
        assert!(
            !finished.load(std::sync::atomic::Ordering::SeqCst),
            "HitBuffer::flush_all for __global__.db must block while ScopeLockTable('__global__') is held"
        );
        drop(guard);
        assert_eq!(handle.join().unwrap(), 1);
    }
    // Lease-only commit_dream (no project_id/workspace_path) MUST locate `__global__.db` via find_vault_for_lease!
    let g_commit = dispatch_tool(
        &ctx,
        "gc_ops",
        &json!({
            "action": "commit_dream",
            "lease_id": g_lid,
            "verifications": [{ "memory_id": g_id, "expected_revision": 1, "reason": "global ttl verified" }],
            "final_batch": true
        }),
        &cancel,
    )
    .unwrap();
    assert_eq!(g_commit["verified_ids"].as_array().unwrap().len(), 1);
    assert_eq!(g_commit["settle_outcome"], "settled_idle");
    let gst_after = rt_rw.get_gc_state(ag_mem_types::GLOBAL_PROJECT_ID).unwrap();
    assert_eq!(gst_after.dispatch_state, "idle");
    assert!(gst_after.last_audit_at > 0, "global periodic audit must update last_audit_at");

    // `prepare_dream(scope="global")` (without project_id) MUST target `__global__.db` directly
    // and NOT fall through to `pick_ready_project_for_dream`!
    let mut gst_reset = rt_rw.get_gc_state(ag_mem_types::GLOBAL_PROJECT_ID).unwrap();
    gst_reset.last_audit_at = 0;
    rt_rw.save_gc_state(&gst_reset).unwrap();
    gv.conn()
        .execute(
            "UPDATE memory_state SET drift_status='unverified_ttl', drifted_since=?1 WHERE memory_id=?2",
            rusqlite::params![old_ts, g_id],
        )
        .unwrap();
    let g_prep_scope = dispatch_tool(
        &ctx,
        "gc_ops",
        &json!({ "action": "prepare_dream", "scope": "global" }),
        &cancel,
    )
    .unwrap();
    assert_eq!(g_prep_scope["project_id"], ag_mem_types::GLOBAL_PROJECT_ID);
    assert_eq!(g_prep_scope["slug"], ag_mem_types::GLOBAL_SLUG);
    let g_lid_2 = g_prep_scope["lease_id"]
        .as_str()
        .expect("prepare_dream(scope='global') must issue a global lease");
    let _ = dispatch_tool(
        &ctx,
        "gc_ops",
        &json!({ "action": "release_lease", "lease_id": g_lid_2 }),
        &cancel,
    )
    .unwrap();
}
