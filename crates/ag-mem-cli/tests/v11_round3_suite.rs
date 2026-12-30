use ag_mem_engine::{
    op_diagnose, op_record, op_transfer_memory, run_tier0_sweep_at_with_policy, RecordRequest,
};
use ag_mem_mcp::dispatch::{dispatch_tool, write_scope_keys, CancelToken, McpContext};
use ag_mem_store::{
    ensure_data_layout, resolve_workspace, RuntimeStore, TelemetryStore, VaultStore,
    WorkspacePolicy,
};
use ag_mem_types::{
    now_ts, Config, DataLayout, ErrorCode, MemoryKind, MemoryOrigin, MemoryStatus,
    ToolMetricRecord,
};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

fn setup_two_repos() -> (tempfile::TempDir, DataLayout, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();

    let repo_a = dir.path().join("repo_alpha");
    std::fs::create_dir_all(repo_a.join("src/main/java/com/acme")).unwrap();
    std::fs::write(repo_a.join("pom.xml"), "<project></project>\n").unwrap();
    std::fs::write(
        repo_a.join("src/main/java/com/acme/BillingApp.java"),
        "class BillingApp {}\n",
    )
    .unwrap();

    let repo_b = dir.path().join("ag-memory");
    std::fs::create_dir_all(repo_b.join("crates/core/src")).unwrap();
    std::fs::write(repo_b.join("Cargo.toml"), "[package]\nname=\"ag-memory\"\n").unwrap();
    std::fs::write(
        repo_b.join("crates/core/src/attribution.rs"),
        "pub fn resolve_owner() {}\n",
    )
    .unwrap();

    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let ctx_a = resolve_workspace(&repo_a.to_string_lossy(), None).unwrap();
    let ctx_b = resolve_workspace(&repo_b.to_string_lossy(), None).unwrap();
    let now = now_ts();
    rt.upsert_project(&ctx_a, now).unwrap();
    rt.upsert_project(&ctx_b, now).unwrap();
    let _ = VaultStore::open_rw(&layout.vaults_dir().join(&ctx_a.vault_file)).unwrap();
    let _ = VaultStore::open_rw(&layout.vaults_dir().join(&ctx_b.vault_file)).unwrap();

    (dir, layout, repo_a, repo_b)
}

fn run_cli(data_dir: &Path, args: &[&str]) -> (bool, Value, String) {
    let bin = env!("CARGO_BIN_EXE_ag-memory");
    let out = Command::new(bin)
        .arg("--data-dir")
        .arg(data_dir)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    let json: Value = serde_json::from_str(&stdout).unwrap_or(json!({ "raw": stdout }));
    (out.status.success(), json, stderr)
}

#[test]
fn tier0_sweep_rescues_stale_cross_project_memory_and_respects_policy() {
    let (_dir, layout, repo_a, repo_b) = setup_two_repos();
    let cfg = Config::default();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let ctx_a = resolve_workspace(&repo_a.to_string_lossy(), None).unwrap();
    let ctx_b = resolve_workspace(&repo_b.to_string_lossy(), None).unwrap();
    let va = VaultStore::open_rw(&layout.vaults_dir().join(&ctx_a.vault_file)).unwrap();

    let rec = op_record(
        &va,
        &ctx_a.project_id,
        &ctx_a.root_path,
        &ctx_a.default_branch,
        &RecordRequest {
            kind: MemoryKind::Gotcha,
            title: "Rust attribution resolver edge case".to_string(),
            summary: "resolve_owner handles missing ancestors without container fallback".to_string(),
            why_context: "Prevents cross-project pollution".to_string(),
            body: "Check crates/core/src/attribution.rs before touching fallback_ws.".to_string(),
            search_aliases: "attribution resolver 归属 解析".to_string(),
            paths: vec!["crates/core/src/attribution.rs".to_string()],
            symbols: vec!["resolve_owner".to_string()],
            importance: 3,
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    assert_eq!(rec.action, "created");

    let now = now_ts();
    let old_drift = now - (cfg.drift.stale_drift_auto_archive_days + 5) * 86_400;
    va.conn()
        .execute(
            "UPDATE memory_state SET drift_status = 'path_missing', drifted_since = ?1 WHERE memory_id = ?2",
            rusqlite::params![old_drift, rec.memory_id],
        )
        .unwrap();

    // 1. Unrestricted policy sees sibling B -> defers auto-archive and reports relocate_candidates
    let rep = run_tier0_sweep_at_with_policy(
        &va,
        Some(&rt),
        &ctx_a.project_id,
        &ctx_a.root_path,
        &ctx_a.default_branch,
        &cfg,
        5000,
        now,
        &WorkspacePolicy::Unrestricted,
    )
    .unwrap();
    assert_eq!(rep.archived_stale_drift, 0);
    assert_eq!(rep.relocate_candidates.len(), 1);
    assert_eq!(rep.relocate_candidates[0].memory_id, rec.memory_id);
    assert_eq!(rep.relocate_candidates[0].to_project_id, ctx_b.project_id);
    assert_eq!(
        va.get_memory(&rec.memory_id).unwrap().unwrap().memory.status,
        MemoryStatus::Active
    );

    // 2. Policy excluding sibling B skips B -> stale memory proceeds to auto-archive
    let policy_a_only = WorkspacePolicy::from_paths(vec![repo_a.clone()]);
    let rep_blocked = run_tier0_sweep_at_with_policy(
        &va,
        Some(&rt),
        &ctx_a.project_id,
        &ctx_a.root_path,
        &ctx_a.default_branch,
        &cfg,
        5000,
        now,
        &policy_a_only,
    )
    .unwrap();
    assert!(rep_blocked.relocate_candidates.is_empty());
    assert_eq!(rep_blocked.archived_stale_drift, 1);
    assert_eq!(
        va.get_memory(&rec.memory_id).unwrap().unwrap().memory.status,
        MemoryStatus::Archived
    );
}

#[test]
fn transfer_memory_variants_guards_and_mcp_concurrent_deadlock_free() {
    let (_dir, layout, repo_a, repo_b) = setup_two_repos();
    let cfg = Config::default();
    let ctx_a = resolve_workspace(&repo_a.to_string_lossy(), None).unwrap();
    let ctx_b = resolve_workspace(&repo_b.to_string_lossy(), None).unwrap();
    let va = VaultStore::open_rw(&layout.vaults_dir().join(&ctx_a.vault_file)).unwrap();
    let vb = VaultStore::open_rw(&layout.vaults_dir().join(&ctx_b.vault_file)).unwrap();
    let now = now_ts();

    // Active memory with usage/feedback stats
    let active_rec = op_record(
        &va,
        &ctx_a.project_id,
        &ctx_a.root_path,
        &ctx_a.default_branch,
        &RecordRequest {
            kind: MemoryKind::Architecture,
            title: "Attribution resolver architecture".to_string(),
            summary: "Component-aware longest-prefix matching over project_roots".to_string(),
            why_context: "Keep cross-repo paths isolated".to_string(),
            body: "Walk up ancestors only with fallback_ws=None.".to_string(),
            search_aliases: "prefix ancestor 归属 匹配".to_string(),
            paths: vec!["crates/core/src/attribution.rs".to_string()],
            symbols: vec!["resolve_owner".to_string()],
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    va.conn()
        .execute(
            "UPDATE memory_state
             SET hit_count = 7, useful_count = 3, dismissed_count = 1,
                 last_hit_at = ?1, last_feedback_at = ?2
             WHERE memory_id = ?3",
            rusqlite::params![now - 10, now - 5, active_rec.memory_id],
        )
        .unwrap();

    // Transfer active -> B
    let tr = op_transfer_memory(
        &layout,
        &ctx_a.project_id,
        &ctx_b.project_id,
        &active_rec.memory_id,
        false,
        &WorkspacePolicy::Unrestricted,
        &cfg,
        "",
    )
    .unwrap();
    assert_eq!(tr.action, "transferred");
    let new_id = tr.new_memory_id.unwrap();
    let src_after = va.get_memory(&active_rec.memory_id).unwrap().unwrap();
    assert_eq!(src_after.memory.status, MemoryStatus::Archived);
    assert_eq!(
        src_after.memory.distinct_reason,
        format!("transferred_to:{}:{new_id}", ctx_b.project_id)
    );
    let dst_after = vb.get_memory(&new_id).unwrap().unwrap();
    assert_eq!(dst_after.memory.status, MemoryStatus::Active);
    assert_eq!(
        dst_after.memory.distinct_reason,
        format!("transferred_from:{}:{}", ctx_a.project_id, active_rec.memory_id)
    );
    assert_eq!(dst_after.state.hit_count, 7);
    assert_eq!(dst_after.state.useful_count, 3);
    assert_eq!(dst_after.state.dismissed_count, 1);
    assert_eq!(dst_after.state.last_hit_at, now - 10);
    assert_eq!(dst_after.state.last_feedback_at, now - 5);

    // src == dst rejected
    assert!(op_transfer_memory(
        &layout,
        &ctx_a.project_id,
        &ctx_a.project_id,
        &active_rec.memory_id,
        false,
        &WorkspacePolicy::Unrestricted,
        &cfg,
        "",
    )
    .is_err());

    // GcFlash origin memory transfers cleanly (strict_dream = false)
    let gc_rec = op_record(
        &va,
        &ctx_a.project_id,
        &ctx_a.root_path,
        &ctx_a.default_branch,
        &RecordRequest {
            kind: MemoryKind::Gotcha,
            origin: MemoryOrigin::GcFlash,
            title: "Dreamed Rust pitfall in resolver".to_string(),
            summary: "Note about resolver handling relative paths cleanly".to_string(),
            why_context: "Distilled from WAL session logs".to_string(),
            body: "Avoid matching generic README.md across sibling repos without symbols.".to_string(),
            search_aliases: "generic readme 通用 路径".to_string(),
            paths: vec!["crates/core/src/attribution.rs".to_string()],
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    let tr_gc = op_transfer_memory(
        &layout,
        &ctx_a.project_id,
        &ctx_b.project_id,
        &gc_rec.memory_id,
        false,
        &WorkspacePolicy::Unrestricted,
        &cfg,
        "",
    )
    .unwrap();
    assert_eq!(tr_gc.action, "transferred");

    // ColdArchived memory transfers cleanly and becomes Active in B
    let cold_rec = op_record(
        &va,
        &ctx_a.project_id,
        &ctx_a.root_path,
        &ctx_a.default_branch,
        &RecordRequest {
            kind: MemoryKind::Decision,
            title: "Cold archived Rust module decision".to_string(),
            summary: "Use strict SQLite tables for attribution state".to_string(),
            why_context: "Historical decision moved later".to_string(),
            body: "Store session_projects rows with composite PK (conv_hash, project_id).".to_string(),
            search_aliases: "strict sqlite session_projects".to_string(),
            paths: vec!["crates/core/src/attribution.rs".to_string()],
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    va.conn()
        .execute(
            "UPDATE memories SET status = 'cold_archived' WHERE id = ?1",
            [&cold_rec.memory_id],
        )
        .unwrap();
    let tr_cold = op_transfer_memory(
        &layout,
        &ctx_a.project_id,
        &ctx_b.project_id,
        &cold_rec.memory_id,
        false,
        &WorkspacePolicy::Unrestricted,
        &cfg,
        "",
    )
    .unwrap();
    assert_eq!(tr_cold.action, "transferred");
    let cold_dst = vb.get_memory(&tr_cold.new_memory_id.unwrap()).unwrap().unwrap();
    assert_eq!(cold_dst.memory.status, MemoryStatus::Active);

    // Pinned memory rejected on MCP (keep_pin never exposed)
    let pin_rec = {
        let _pin_guard = ag_mem_store::HumanPinGuard::acquire_for_test();
        op_record(
            &va,
            &ctx_a.project_id,
            &ctx_a.root_path,
            &ctx_a.default_branch,
            &RecordRequest {
                kind: MemoryKind::Convention,
                pinned: true,
                title: "Pinned invariant rule".to_string(),
                summary: "Do not transfer pinned invariants via MCP".to_string(),
                why_context: "Human TTY guard test".to_string(),
                body: "Always require HumanPinGuard for pinned mutations.".to_string(),
                search_aliases: "pinned invariant 锁定 规则".to_string(),
                ..RecordRequest::default()
            },
            &cfg,
        )
        .unwrap()
    };
    let mcp = Arc::new(McpContext::new(layout.clone(), vec![]));
    let cancel = CancelToken::new();
    let pin_err = dispatch_tool(
        &mcp,
        "mutate",
        &json!({
            "action": "transfer",
            "workspace_path": repo_a.to_string_lossy(),
            "target_workspace_path": repo_b.to_string_lossy(),
            "memory_id": pin_rec.memory_id,
            "keep_pin": true,
        }),
        &cancel,
    )
    .unwrap_err();
    assert_eq!(pin_err.code(), ErrorCode::PinnedImmutable);

    // Open conflict child referencing source memory rejects transfer
    let cf_parent = op_record(
        &va,
        &ctx_a.project_id,
        &ctx_a.root_path,
        &ctx_a.default_branch,
        &RecordRequest {
            kind: MemoryKind::Decision,
            title: "Billing timeout policy".to_string(),
            summary: "Billing HTTP client uses 30s timeout".to_string(),
            why_context: "Avoid hanging payment callbacks".to_string(),
            body: "Configured inside BillingApp.java startup.".to_string(),
            search_aliases: "billing timeout 超时 账单".to_string(),
            paths: vec!["src/main/java/com/acme/BillingApp.java".to_string()],
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    let _cf_child = op_record(
        &va,
        &ctx_a.project_id,
        &ctx_a.root_path,
        &ctx_a.default_branch,
        &RecordRequest {
            kind: MemoryKind::Decision,
            status: MemoryStatus::Conflict,
            supersedes_id: Some(cf_parent.memory_id.clone()),
            title: "Billing timeout updated to 15s".to_string(),
            summary: "New SLA demands 15s billing HTTP timeout".to_string(),
            why_context: "Conflict test".to_string(),
            body: "Conflicting policy pending arbitration.".to_string(),
            search_aliases: "billing timeout 15s".to_string(),
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    assert!(op_transfer_memory(
        &layout,
        &ctx_a.project_id,
        &ctx_b.project_id,
        &cf_parent.memory_id,
        false,
        &WorkspacePolicy::Unrestricted,
        &cfg,
        "",
    )
    .is_err());

    // reconcile_required leaves source A completely untouched as Active
    let dup_a = op_record(
        &va,
        &ctx_a.project_id,
        &ctx_a.root_path,
        &ctx_a.default_branch,
        &RecordRequest {
            kind: MemoryKind::Gotcha,
            title: "Duplicate cache eviction pitfall".to_string(),
            summary: "Always invalidate L1 cache after updating billing config on staging".to_string(),
            why_context: "Stale cache reads".to_string(),
            body: "Flush billing cache key whenever threshold changes in db.".to_string(),
            search_aliases: "cache eviction invalidation 缓存 失效".to_string(),
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    let _dup_b = op_record(
        &vb,
        &ctx_b.project_id,
        &ctx_b.root_path,
        &ctx_b.default_branch,
        &RecordRequest {
            kind: MemoryKind::Gotcha,
            title: "Duplicate cache eviction pitfall".to_string(),
            summary: "Always invalidate L1 cache after updating billing config on primary".to_string(),
            why_context: "Stale cache reads".to_string(),
            body: "Flush billing cache key whenever threshold changes in db.".to_string(),
            search_aliases: "cache eviction invalidation 缓存 失效".to_string(),
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    let tr_rec = op_transfer_memory(
        &layout,
        &ctx_a.project_id,
        &ctx_b.project_id,
        &dup_a.memory_id,
        false,
        &WorkspacePolicy::Unrestricted,
        &cfg,
        "",
    )
    .unwrap();
    assert_eq!(tr_rec.action, "reconcile_required");
    assert!(tr_rec.reconcile_token.is_some());
    assert_eq!(
        va.get_memory(&dup_a.memory_id).unwrap().unwrap().memory.status,
        MemoryStatus::Active
    );

    // Concurrent A -> B and B -> A via MCP sorted dual locks complete deadlock-free
    let m_ab = op_record(
        &va,
        &ctx_a.project_id,
        &ctx_a.root_path,
        &ctx_a.default_branch,
        &RecordRequest {
            kind: MemoryKind::Gotcha,
            title: "Quartz scheduler misfire instruction".to_string(),
            summary: "Set ignore misfires on nightly reconciliation cron job".to_string(),
            why_context: "Prevents duplicate invoice batches on restart".to_string(),
            body: "Configure misfire policy inside quartz.properties before deploy.".to_string(),
            search_aliases: "quartz misfire cron 调度".to_string(),
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    let m_ba = op_record(
        &vb,
        &ctx_b.project_id,
        &ctx_b.root_path,
        &ctx_b.default_branch,
        &RecordRequest {
            kind: MemoryKind::Architecture,
            title: "Tokio stdio frame size ceiling".to_string(),
            summary: "Enforce 4 MiB framing cap on MCP stdin reader loop".to_string(),
            why_context: "Prevents unbounded heap growth from malformed frames".to_string(),
            body: "Reject oversized Content-Length headers prior to buffer allocation.".to_string(),
            search_aliases: "tokio stdio framing 帧大小".to_string(),
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    let args_ab = json!({
        "action": "transfer",
        "workspace_path": repo_a.to_string_lossy(),
        "target_workspace_path": repo_b.to_string_lossy(),
        "memory_id": m_ab.memory_id,
    });
    let args_ba = json!({
        "action": "transfer",
        "workspace_path": repo_b.to_string_lossy(),
        "target_workspace_path": repo_a.to_string_lossy(),
        "memory_id": m_ba.memory_id,
    });
    let keys_ab = write_scope_keys(&mcp, "mutate", &args_ab);
    let keys_ba = write_scope_keys(&mcp, "mutate", &args_ba);
    assert_eq!(keys_ab.len(), 2);
    assert_eq!(keys_ab, keys_ba, "lock keys must be deterministically sorted");

    let mcp1 = mcp.clone();
    let mcp2 = mcp.clone();
    let t1 = std::thread::spawn(move || {
        let mutexes = mcp1.scope_locks.acquire_sorted(keys_ab);
        let _guards: Vec<_> = mutexes
            .iter()
            .map(|m| m.lock().unwrap_or_else(|e| e.into_inner()))
            .collect();
        dispatch_tool(&mcp1, "mutate", &args_ab, &CancelToken::new())
    });
    let t2 = std::thread::spawn(move || {
        let mutexes = mcp2.scope_locks.acquire_sorted(keys_ba);
        let _guards: Vec<_> = mutexes
            .iter()
            .map(|m| m.lock().unwrap_or_else(|e| e.into_inner()))
            .collect();
        dispatch_tool(&mcp2, "mutate", &args_ba, &CancelToken::new())
    });
    assert_eq!(t1.join().unwrap().unwrap()["action"], "transferred");
    assert_eq!(t2.join().unwrap().unwrap()["action"], "transferred");
}

#[test]
fn cli_transfer_wal_rehome_doctor_attribution_and_diagnose_metrics() {
    let (_dir, layout, repo_a, repo_b) = setup_two_repos();
    let cfg = Config::default();
    let ctx_a = resolve_workspace(&repo_a.to_string_lossy(), None).unwrap();
    let ctx_b = resolve_workspace(&repo_b.to_string_lossy(), None).unwrap();
    let va = VaultStore::open_rw(&layout.vaults_dir().join(&ctx_a.vault_file)).unwrap();
    let vb = VaultStore::open_rw(&layout.vaults_dir().join(&ctx_b.vault_file)).unwrap();
    let now = now_ts();

    // Seed a cross-project PathMissing formal memory candidate in A
    let mem = op_record(
        &va,
        &ctx_a.project_id,
        &ctx_a.root_path,
        &ctx_a.default_branch,
        &RecordRequest {
            kind: MemoryKind::Gotcha,
            title: "Misfiled Rust attribution memory".to_string(),
            summary: "Belongs in ag-memory crates/core/src/attribution.rs".to_string(),
            why_context: "Doctor attribution check test".to_string(),
            body: "Should be flagged as relocate candidate, never auto-transferred by doctor --fix.".to_string(),
            search_aliases: "misfiled attribution 错位 归属".to_string(),
            paths: vec!["crates/core/src/attribution.rs".to_string()],
            symbols: vec!["resolve_owner".to_string()],
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    va.conn()
        .execute(
            "UPDATE memory_state SET drift_status = 'path_missing', drifted_since = ?1 WHERE memory_id = ?2",
            rusqlite::params![now - 3600, mem.memory_id],
        )
        .unwrap();

    // Seed split-brain pending WAL event in A referencing explicit path inside B
    let b_file = repo_b.join("crates/core/src/attribution.rs");
    va.conn()
        .execute(
            "INSERT INTO wal_events(
                project_id, conversation_id, scope_branch, event_type, tool_name,
                target_paths_json, payload_json, processed_state, created_at
             ) VALUES (?1, 'conv-split-r3', 'main', 'user_why', 'prompt', '[]', ?2, 'pending', ?3)",
            rusqlite::params![
                ctx_a.project_id,
                json!({ "why": format!("Fix bug in {}", b_file.display()) }).to_string(),
                now - 60,
            ],
        )
        .unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    rt.conn()
        .execute(
            "UPDATE projects SET pending_wal_count = 1 WHERE project_id = ?1",
            [&ctx_a.project_id],
        )
        .unwrap();

    // 1. wal rehome --dry-run is read-only
    let (ok, dry, err) = run_cli(
        &layout.root,
        &["wal", "rehome", "--conv", "conv-split-r3", "--dry-run"],
    );
    assert!(ok, "stderr={err}");
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["plans_count"], 1);
    let pending_a_after_dry: i64 = va
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM wal_events WHERE processed_state = 'pending'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pending_a_after_dry, 1);

    // 2. doctor --check-attribution (read-only) detects BOTH split WAL and memory candidate
    let (ok_doc, doc, _) = run_cli(&layout.root, &["doctor", "--check-attribution"]);
    assert!(ok_doc, "doctor CLI should exit 0 with structured ok=false JSON: {doc}");
    assert_eq!(doc["ok"], false);
    let attr = doc["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["check"] == "attribution")
        .unwrap();
    assert_eq!(attr["split_wal_count"], 1);
    assert_eq!(
        attr["cross_project_memory_candidates"].as_array().unwrap().len(),
        1
    );
    let suggested = attr["suggested_commands"][0].as_str().unwrap();
    assert!(suggested.contains("memory transfer"));

    // 3. doctor --check-attribution --fix ONLY rehomes split WAL, NEVER auto-transfers formal memory
    let (ok_fix, doc_fix, err_fix) =
        run_cli(&layout.root, &["doctor", "--check-attribution", "--fix"]);
    assert!(ok_fix, "stderr={err_fix}");
    let attr_fix = doc_fix["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["check"] == "attribution")
        .unwrap();
    assert_eq!(attr_fix["split_wal_count"], 0);
    assert_eq!(
        attr_fix["cross_project_memory_candidates"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        va.get_memory(&mem.memory_id).unwrap().unwrap().memory.status,
        MemoryStatus::Active,
        "doctor --fix must NEVER auto-transfer formal memories"
    );
    let pending_b: i64 = vb
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM wal_events WHERE processed_state = 'pending' AND conversation_id = 'conv-split-r3'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pending_b, 1);

    // 4. Explicit CLI memory transfer completes relocation (accepts workspace paths)
    let (ok_tr, tr_out, err_tr) = run_cli(
        &layout.root,
        &[
            "memory",
            "transfer",
            &mem.memory_id,
            "--from",
            &repo_a.to_string_lossy(),
            "--to",
            &repo_b.to_string_lossy(),
        ],
    );
    assert!(ok_tr, "stderr={err_tr}");
    assert_eq!(tr_out["action"], "transferred");
    assert_eq!(
        va.get_memory(&mem.memory_id).unwrap().unwrap().memory.status,
        MemoryStatus::Archived
    );

    // 5. Log redirect & reject metrics and verify diagnose exposes all 4 cross-project metrics
    let tel = TelemetryStore::open_rw(&layout.telemetry_db(), 1000).unwrap();
    for mtype in ["cross_project_redirect", "cross_project_reject"] {
        tel.append_tool_metric(&ToolMetricRecord {
            ts: now,
            project_id: ctx_b.project_id.clone(),
            slug: ctx_b.slug.clone(),
            metric_type: mtype.to_string(),
            detail_json: "{}".to_string(),
            ..ToolMetricRecord::default()
        });
    }
    let diag = op_diagnose(
        &layout,
        &cfg,
        None,
        &WorkspacePolicy::Unrestricted,
        14,
    )
    .unwrap();
    assert_eq!(diag["schema_version"], ag_mem_types::SCHEMA_VERSION);
    assert_eq!(diag["metrics"]["cross_project_redirects"], 1);
    assert_eq!(diag["metrics"]["cross_project_rejects"], 1);
    assert_eq!(diag["metrics"]["cross_project_rehomed_wal"], 1);
    assert_eq!(diag["metrics"]["cross_project_transfers"], 1);
    assert_eq!(diag["split_wal_conversations"], 0);
    assert_eq!(diag["cross_project_memory_candidates"], 0);
}
