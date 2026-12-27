use ag_mem_engine::{op_record, RecordRequest};
use ag_mem_mcp::dispatch::{
    dispatch_tool, handle_resource_read, resource_definitions, tool_definitions, CancelToken,
    McpContext,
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
