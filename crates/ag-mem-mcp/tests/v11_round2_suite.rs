use ag_mem_engine::{
    check_scope_mismatch, gc_prepare_batch_with_context, reconcile_split_wal_sessions,
};
use ag_mem_mcp::dispatch::{dispatch_tool, write_scope_keys, CancelToken, McpContext};
use ag_mem_store::{
    ensure_data_layout, resolve_workspace, RuntimeStore, TelemetryStore, VaultStore,
    WorkspacePolicy,
};
use ag_mem_types::{now_ts, Config, DataLayout, ErrorCode, Scope};
use serde_json::json;
use std::path::PathBuf;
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

    (dir, layout, repo_a, repo_b)
}

#[test]
fn quality_gate_checks_real_disk_existence_and_respects_unreadable_roots() {
    let (_dir, _layout, repo_a, _repo_b) = setup_two_repos();
    let root_a = repo_a.to_string_lossy();

    // Non-existent relative path inside readable repo A MUST NOT short-circuit host-path mismatch
    let rep_missing = check_scope_mismatch(
        Scope::Project,
        &root_a,
        &["src/nonexistent/Ghost.java".to_string()],
        "Homebrew config",
        "Use /opt/homebrew/bin/brew on macOS",
        "Local workstation environment note",
        "",
        "repo_alpha",
    );
    assert!(
        rep_missing.mismatched,
        "missing relative path must not short-circuit scope check: {rep_missing:?}"
    );

    // Unreadable / offline root MUST NOT trigger false scope mismatch
    let rep_offline = check_scope_mismatch(
        Scope::Project,
        "/nonexistent/offline/repo",
        &["src/main/java/App.java".to_string()],
        "Homebrew config",
        "Use /opt/homebrew/bin/brew on macOS",
        "Local workstation environment note",
        "",
        "repo_alpha",
    );
    assert!(
        !rep_offline.mismatched,
        "offline root must fail conservative (no false mismatch): {rep_offline:?}"
    );
}

#[test]
fn prelock_auto_redirect_concurrent_stress_and_fail_closed_guards() {
    let (_dir, layout, repo_a, repo_b) = setup_two_repos();
    let root_a = repo_a.to_string_lossy().into_owned();
    let root_b = repo_b.to_string_lossy().into_owned();
    let b_abs_file = repo_b
        .join("crates/core/src/attribution.rs")
        .to_string_lossy()
        .into_owned();

    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let ctx_a = resolve_workspace(&root_a, None).unwrap();
    let ctx_b = resolve_workspace(&root_b, None).unwrap();
    rt.upsert_project(&ctx_a, now_ts()).unwrap();
    rt.upsert_project(&ctx_b, now_ts()).unwrap();
    drop(rt);

    let ctx = Arc::new(McpContext::new(layout.clone(), vec![]));

    // 1. write_scope_keys pre-resolves redirected record(ws=A, paths=[B/abs]) to vault B's lock key!
    let k_redir = write_scope_keys(
        &ctx,
        "record",
        &json!({ "workspace_path": root_a, "paths": [b_abs_file] }),
    );
    let k_b = write_scope_keys(&ctx, "record", &json!({ "workspace_path": root_b }));
    assert_eq!(k_redir, k_b, "Pre-Lock must lock destination vault B");

    // 2. Concurrent stress: 4 threads redirecting A->B + 4 threads writing B directly
    let mut handles = Vec::new();
    for i in 0..8 {
        let c = ctx.clone();
        let ra = root_a.clone();
        let rb = root_b.clone();
        let bf = b_abs_file.clone();
        handles.push(std::thread::spawn(move || {
            let args = if i % 2 == 0 {
                json!({
                    "workspace_path": ra,
                    "kind": "decision",
                    "title": format!("Redirected rule {i}"),
                    "summary": format!("Concurrent redirect invariant check {i}"),
                    "why_context": format!("Ensure pre-lock prevents cross-vault race {i}"),
                    "search_aliases": format!("redirect race lock {i}"),
                    "paths": [bf]
                })
            } else {
                json!({
                    "workspace_path": rb,
                    "kind": "convention",
                    "title": format!("Native B rule {i}"),
                    "summary": format!("Concurrent native B write {i}"),
                    "why_context": format!("Verify lock serialization on vault B {i}"),
                    "search_aliases": format!("native lock vault {i}"),
                    "paths": ["crates/core/src/attribution.rs"]
                })
            };
            let keys = write_scope_keys(&c, "record", &args);
            let mtxs = c.scope_locks.acquire_sorted(keys);
            let _guards: Vec<_> = mtxs.iter().map(|m| m.lock().unwrap()).collect();
            let res = dispatch_tool(&c, "record", &args, &CancelToken::new()).unwrap();
            (i, res)
        }));
    }
    for h in handles {
        let (i, res) = h.join().unwrap();
        assert_eq!(res["action"], "created", "thread {i} failed: {res}");
        if i % 2 == 0 {
            assert_eq!(res["resolved_project_id"], ctx_b.project_id);
            assert_eq!(res["redirected_from_project_id"], ctx_a.project_id);
            assert!(res["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|w| w.as_str().unwrap_or("").starts_with("PROJECT_AUTO_REDIRECTED:")));
        }
    }

    // Check redirect telemetry was recorded
    let tel = TelemetryStore::open_ro(&layout.telemetry_db())
        .unwrap()
        .unwrap();
    let redir_cnt: i64 = tel
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM tool_metrics WHERE metric_type = 'cross_project_redirect'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(redir_cnt, 4);

    // 3. Fail-closed CrossProjectMismatch: explicit project_id=A with B path
    let err_pid = dispatch_tool(
        &ctx,
        "record",
        &json!({
            "project_id": ctx_a.project_id,
            "kind": "decision",
            "title": "Explicit pid mismatch",
            "summary": "Should fail closed when project_id is explicitly A",
            "why_context": "Never hijack explicit project_id calls",
            "search_aliases": "explicit mismatch guard",
            "paths": [b_abs_file]
        }),
        &CancelToken::new(),
    )
    .unwrap_err();
    assert_eq!(err_pid.code(), ErrorCode::CrossProjectMismatch);

    // 4. Fail-closed CrossProjectMismatch: supersedes_id in A with B path
    let a_rec = dispatch_tool(
        &ctx,
        "record",
        &json!({
            "workspace_path": root_a,
            "kind": "decision",
            "title": "Native A rule",
            "summary": "Java BillingApp baseline convention",
            "why_context": "Keep Java project memory anchored cleanly",
            "search_aliases": "java billing baseline",
            "paths": ["src/main/java/com/acme/BillingApp.java"]
        }),
        &CancelToken::new(),
    )
    .unwrap();
    let a_mid = a_rec["memory_id"].as_str().unwrap().to_string();
    let err_sup = dispatch_tool(
        &ctx,
        "record",
        &json!({
            "workspace_path": root_a,
            "kind": "decision",
            "title": "Bad supersede",
            "summary": "Attempt to supersede A record with B path",
            "why_context": "Must fail closed to prevent cross-vault supersede",
            "search_aliases": "bad supersede cross",
            "supersedes_id": a_mid,
            "paths": [b_abs_file]
        }),
        &CancelToken::new(),
    )
    .unwrap_err();
    assert_eq!(err_sup.code(), ErrorCode::CrossProjectMismatch);

    // 5. Fail-closed CrossProjectMismatch: mutate(update) on A memory with B path
    let err_upd = dispatch_tool(
        &ctx,
        "mutate",
        &json!({
            "workspace_path": root_a,
            "action": "update",
            "memory_id": a_mid,
            "patch": { "paths": [b_abs_file] }
        }),
        &CancelToken::new(),
    )
    .unwrap_err();
    assert_eq!(err_upd.code(), ErrorCode::CrossProjectMismatch);

    // 6. Search warning when ws=A includes absolute path belonging to B
    let s_out = dispatch_tool(
        &ctx,
        "search",
        &json!({
            "workspace_path": root_a,
            "query": "attribution",
            "paths": [b_abs_file]
        }),
        &CancelToken::new(),
    )
    .unwrap();
    assert!(s_out["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w.as_str().unwrap_or("") == format!("FOREIGN_PATHS_DETECTED:{}", ctx_b.project_id)));

    // 7. Generic-only relative path (`Cargo.toml` alone without symbol) must NOT S2-redirect
    let gen_out = dispatch_tool(
        &ctx,
        "record",
        &json!({
            "workspace_path": root_a,
            "kind": "convention",
            "title": "Generic manifest mention",
            "summary": "Cargo.toml alone is too generic for S2 redirect",
            "why_context": "Avoid false redirects on boilerplate filenames",
            "search_aliases": "generic cargo manifest",
            "paths": ["Cargo.toml"]
        }),
        &CancelToken::new(),
    )
    .unwrap();
    assert!(
        gen_out.get("redirected_from_project_id").is_none(),
        "generic Cargo.toml alone must not auto-redirect: {gen_out}"
    );

    // 8. Policy-blocked B fails closed with CrossProjectMismatch
    let ctx_pol = McpContext::new(layout, vec![repo_a]);
    let err_pol = dispatch_tool(
        &ctx_pol,
        "record",
        &json!({
            "workspace_path": root_a,
            "kind": "decision",
            "title": "Policy blocked redirect",
            "summary": "Cannot auto-redirect to disallowed project B",
            "why_context": "Enforce WorkspacePolicy on ownership redirect",
            "search_aliases": "policy blocked redirect",
            "paths": [b_abs_file]
        }),
        &CancelToken::new(),
    )
    .unwrap_err();
    assert_eq!(err_pol.code(), ErrorCode::CrossProjectMismatch);
}

#[test]
fn commit_dream_rejects_s1_s2_s3_foreign_upserts_pre_tx() {
    let (_dir, layout, repo_a, repo_b) = setup_two_repos();
    let root_a = repo_a.to_string_lossy().into_owned();
    let root_b = repo_b.to_string_lossy().into_owned();
    let b_abs = repo_b
        .join("crates/core/src/attribution.rs")
        .to_string_lossy()
        .into_owned();

    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let ctx_a = resolve_workspace(&root_a, None).unwrap();
    let ctx_b = resolve_workspace(&root_b, None).unwrap();
    rt.upsert_project(&ctx_a, now_ts()).unwrap();
    rt.upsert_project(&ctx_b, now_ts()).unwrap();
    let va = VaultStore::open_rw(&layout.vaults_dir().join(&ctx_a.vault_file)).unwrap();
    va.append_wal_idempotent(
        Some("wal-a-1"),
        &ctx_a.project_id,
        "conv-dream-fp",
        "main",
        "plan_why",
        "exit_plan_mode",
        &[],
        r#"{"why":"test gate","summary":"check foreign upserts"}"#,
        true,
        false,
        now_ts() - 1200,
        14,
    )
    .unwrap();
    drop(va);
    drop(rt);

    let ctx = McpContext::new(layout.clone(), vec![]);
    let prep = dispatch_tool(
        &ctx,
        "gc_ops",
        &json!({ "workspace_path": root_a, "action": "prepare_dream" }),
        &CancelToken::new(),
    )
    .unwrap();
    let lid = prep["lease_id"].as_str().unwrap().to_string();

    let commit = dispatch_tool(
        &ctx,
        "gc_ops",
        &json!({
            "action": "commit_dream",
            "lease_id": lid,
            "final_batch": true,
            "upserts": [
                {
                    "kind": "decision",
                    "title": "S1 foreign abs",
                    "summary": "Rule anchored to foreign absolute path",
                    "why_context": "Must reject before holding vault A write lock",
                    "paths": [b_abs]
                },
                {
                    "kind": "decision",
                    "title": "S2 foreign rel",
                    "summary": "Rule anchored to foreign relative path",
                    "why_context": "File exists uniquely in sibling repo B",
                    "paths": ["crates/core/src/attribution.rs"]
                },
                {
                    "kind": "decision",
                    "title": "S3 foreign text",
                    "summary": format!("Always run cargo test inside {root_b}/crates/core"),
                    "why_context": "Explicit foreign repository referenced in prose",
                    "paths": []
                }
            ]
        }),
        &CancelToken::new(),
    )
    .unwrap();
    let rej = commit["rejected_items"].as_array().unwrap();
    assert_eq!(rej.len(), 3, "expected all 3 foreign upserts rejected: {rej:?}");
    for item in rej {
        assert_eq!(item["code"], "REJECTED_FOREIGN_PROJECT");
        assert_eq!(item["suggested_project_id"], ctx_b.project_id);
    }
    let tel = TelemetryStore::open_ro(&layout.telemetry_db())
        .unwrap()
        .unwrap();
    let rej_cnt: i64 = tel
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM tool_metrics WHERE metric_type = 'cross_project_reject'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rej_cnt, 3);
}

#[test]
fn crash_safe_wal_rehome_preserves_chronology_skips_native_cmd_and_prepare_dream_defers() {
    let (_dir, layout, repo_a, repo_b) = setup_two_repos();
    let cfg = Config::default();
    let policy = WorkspacePolicy::from_paths(vec![]);
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let ctx_a = resolve_workspace(&repo_a.to_string_lossy(), None).unwrap();
    let ctx_b = resolve_workspace(&repo_b.to_string_lossy(), None).unwrap();
    rt.upsert_project(&ctx_a, now_ts()).unwrap();
    rt.upsert_project(&ctx_b, now_ts()).unwrap();

    let va = VaultStore::open_rw(&layout.vaults_dir().join(&ctx_a.vault_file)).unwrap();
    let vb = VaultStore::open_rw(&layout.vaults_dir().join(&ctx_b.vault_file)).unwrap();
    let t0 = now_ts() - 1800;
    let conv_id = "conv-split-rehome";

    // B has the file_edit at t0 + 10
    vb.append_wal_idempotent(
        Some("b-edit-1"),
        &ctx_b.project_id,
        conv_id,
        "main",
        "file_edit",
        "edit_file",
        &["crates/core/src/attribution.rs".to_string()],
        r#"{"path":"crates/core/src/attribution.rs","edit_summary":"fix resolve_owner"}"#,
        true,
        false,
        t0 + 10,
        14,
    )
    .unwrap();
    // A has narrative + turn_stop (for B) + an A-native mvn cmd_fail (MUST stay in A!)
    va.append_wal_idempotent(
        Some("a-why-1"),
        &ctx_a.project_id,
        conv_id,
        "main",
        "user_why",
        "edit_file",
        &[],
        r#"{"why":"fix attribution ordering bug"}"#,
        false,
        false,
        t0,
        14,
    )
    .unwrap();
    va.append_wal_idempotent(
        Some("a-mvn-1"),
        &ctx_a.project_id,
        conv_id,
        "main",
        "cmd_fail",
        "run_command",
        &[],
        r#"{"category":"test","skeleton":"mvn -o test","error_tail":"java fail"}"#,
        true,
        false,
        t0 + 15,
        14,
    )
    .unwrap();
    va.append_wal_idempotent(
        Some("a-stop-1"),
        &ctx_a.project_id,
        conv_id,
        "main",
        "turn_stop",
        "stop",
        &[],
        r#"{"conclusion":"Fixed attribution ordering bug in attribution.rs"}"#,
        false,
        true,
        t0 + 20,
        14,
    )
    .unwrap();
    rt.insert_pending_cmd(
        "ck1",
        "ch1",
        conv_id,
        &ctx_a.project_id,
        "main",
        9,
        "test",
        "cargo test",
        t0 + 12,
    )
    .unwrap();

    // 1. prepare_dream on A MUST filter out un-rehomed split conv BEFORE partitioning / noise pruning
    let prep_a = gc_prepare_batch_with_context(
        &va,
        Some(&rt),
        Some(&layout),
        Some(&policy),
        &ctx_a.project_id,
        &ctx_a.slug,
        &ctx_a.root_path,
        "gemini-helium-low",
        50,
        None,
        &cfg,
    )
    .unwrap();
    assert!(
        prep_a.sessions.is_empty(),
        "prepare_dream must skip un-rehomed split conv: {:?}",
        prep_a.sessions
    );
    let a_still_pending: i64 = va
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM wal_events WHERE conversation_id = ?1 AND processed_state = 'pending'",
            [conv_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(a_still_pending, 3);

    // 2. Phase 1 crash simulation, then idempotent full replay
    let r1 = reconcile_split_wal_sessions(
        &layout,
        &rt,
        &policy,
        &cfg,
        now_ts(),
        false,
        true,
        None,
        None,
        None,
    )
    .unwrap();
    assert!(r1.simulated_crash);
    assert_eq!(r1.events_inserted, 2); // user_why + turn_stop (mvn skipped!)
    assert_eq!(r1.events_pruned, 0);

    let r2 = reconcile_split_wal_sessions(
        &layout,
        &rt,
        &policy,
        &cfg,
        now_ts(),
        false,
        false,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(r2.events_inserted, 0, "replay must be idempotent (0 dupes in B)");
    assert_eq!(r2.events_pruned, 2);
    assert_eq!(r2.pending_cmds_rehomed, 1);

    // Verify B has 3 unique pending events in chronological order + synced stop seq
    let b_rows: Vec<(String, i64)> = vb
        .conn()
        .prepare("SELECT event_type, created_at FROM wal_events WHERE conversation_id = ?1 ORDER BY created_at ASC")
        .unwrap()
        .query_map([conv_id], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        b_rows,
        vec![
            ("user_why".to_string(), t0),
            ("file_edit".to_string(), t0 + 10),
            ("turn_stop".to_string(), t0 + 20),
        ]
    );
    let (edit_seq, stop_seq): (i64, i64) = vb
        .conn()
        .query_row(
            "SELECT edit_seq, last_stop_edit_seq FROM wal_episodes WHERE project_id = ?1 AND conversation_id = ?2",
            [&ctx_b.project_id, conv_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(edit_seq, stop_seq);

    // Verify A kept its native mvn cmd_fail while user_why & turn_stop are pruned
    let a_pending_types: Vec<String> = va
        .conn()
        .prepare("SELECT event_type FROM wal_events WHERE conversation_id = ?1 AND processed_state = 'pending'")
        .unwrap()
        .query_map([conv_id], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(a_pending_types, vec!["cmd_fail"]);
}

#[test]
fn resolve_target_remains_fail_closed_and_default_workspace_is_safe_and_consistent() {
    let (_dir, layout, repo_a, repo_b) = setup_two_repos();
    let root_a = repo_a.to_string_lossy().into_owned();
    let b_file = repo_b
        .join("crates/core/src/attribution.rs")
        .to_string_lossy()
        .into_owned();
    let _ = resolve_workspace(&root_a, None).unwrap();
    let _ = resolve_workspace(&repo_b.to_string_lossy(), None).unwrap();

    // 1. resolve_target MUST still return MissingScope when workspace_path & project_id are omitted
    let err = ag_mem_engine::resolve_target(&layout, None, None, Scope::Project, false)
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::MissingScope);

    // 2. McpContext with opt-in default_workspace == repo_a
    let ctx_def = McpContext::with_policy_and_default(
        layout.clone(),
        WorkspacePolicy::Unrestricted,
        Some(root_a.clone()),
    );
    let cancel = CancelToken::new();

    // write_scope_keys MUST match explicit workspace_path for record / mutate / tier0_sweep
    let lock_def_rec = write_scope_keys(&ctx_def, "record", &json!({ "kind": "gotcha" }));
    let lock_exp_rec = write_scope_keys(
        &ctx_def,
        "record",
        &json!({ "kind": "gotcha", "workspace_path": root_a }),
    );
    assert_eq!(lock_def_rec, lock_exp_rec);

    let lock_def_mut = write_scope_keys(&ctx_def, "mutate", &json!({ "action": "archive" }));
    let lock_exp_mut = write_scope_keys(
        &ctx_def,
        "mutate",
        &json!({ "action": "archive", "workspace_path": root_a }),
    );
    assert_eq!(lock_def_mut, lock_exp_mut);

    let lock_def_swp = write_scope_keys(&ctx_def, "gc_ops", &json!({ "action": "tier0_sweep" }));
    let lock_exp_swp = write_scope_keys(
        &ctx_def,
        "gc_ops",
        &json!({ "action": "tier0_sweep", "workspace_path": root_a }),
    );
    assert_eq!(lock_def_swp, lock_exp_swp);

    // Record project memory using default workspace -> succeeds and sets default_workspace_used=true
    let rec = dispatch_tool(
        &ctx_def,
        "record",
        &json!({
            "kind": "decision",
            "title": "Billing lock timeout",
            "summary": "Use 30s distributed lock TTL for billing updates",
            "why_context": "Prevents deadlock under transient DB hiccups",
            "paths": ["src/main/java/com/acme/BillingApp.java"]
        }),
        &cancel,
    )
    .unwrap();
    assert_eq!(rec["default_workspace_used"], true, "rec: {rec}");
    let mid = rec["memory_id"].as_str().unwrap().to_string();

    // Global record still works cleanly and does NOT claim default_workspace_used
    let grec = dispatch_tool(
        &ctx_def,
        "record",
        &json!({
            "scope": "global",
            "kind": "convention",
            "title": "Shared test rule",
            "summary": "Run focused tests before opening a pull request",
            "why_context": "Keeps CI feedback fast"
        }),
        &cancel,
    )
    .unwrap();
    assert!(grec.get("default_workspace_used").is_none());
    let gid = grec["memory_id"].as_str().unwrap().to_string();

    // Search -> Get finds BOTH project memory and global memory via default workspace
    let sr = dispatch_tool(&ctx_def, "search", &json!({ "query": "billing lock" }), &cancel).unwrap();
    assert_eq!(sr["default_workspace_used"], true);
    assert!(sr["hits"].as_array().unwrap().iter().any(|h| h["id"] == mid));

    let gr = dispatch_tool(&ctx_def, "get", &json!({ "ids": [mid, gid] }), &cancel).unwrap();
    assert_eq!(gr["default_workspace_used"], true);
    assert_eq!(gr["memories"].as_array().unwrap().len(), 2, "get: {gr}");

    // Foreign path under default_workspace MUST fail closed with CROSS_PROJECT_MISMATCH (no silent auto-redirect!)
    let ctx_b_seed = McpContext::with_policy(layout.clone(), WorkspacePolicy::Unrestricted);
    let _ = dispatch_tool(
        &ctx_b_seed,
        "record",
        &json!({
            "workspace_path": repo_b.to_string_lossy(),
            "kind": "architecture",
            "title": "Seed B",
            "summary": "Register repo_b for ownership detection",
            "why_context": "Ensures sibling project exists",
            "paths": ["crates/core/src/attribution.rs"]
        }),
        &cancel,
    )
    .unwrap();

    let foreign_err = dispatch_tool(
        &ctx_def,
        "record",
        &json!({
            "kind": "gotcha",
            "title": "Wrong repo path",
            "summary": "Must fail closed when default_workspace points to repo_a",
            "why_context": "Never silently redirect under implicit default workspace",
            "paths": [b_file]
        }),
        &cancel,
    )
    .unwrap_err();
    assert_eq!(foreign_err.code(), ErrorCode::CrossProjectMismatch);

    // Mutate via default workspace works cleanly
    let mut_out = dispatch_tool(
        &ctx_def,
        "mutate",
        &json!({
            "action": "feedback",
            "memory_id": mid,
            "verdict": "useful"
        }),
        &cancel,
    )
    .unwrap();
    assert_eq!(mut_out["default_workspace_used"], true);
}
