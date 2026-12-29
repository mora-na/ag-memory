use ag_mem_engine::{
    evaluate_project_readiness_with_state, gc_commit_batch_with_opts, gc_prepare_batch,
    gc_prepare_batch_with_run_id, gc_release_lease, op_inspect, op_record, op_resolve_conflict,
    op_restore, op_update, op_verify, plan_project_dream_work, render_index_map,
    run_gc_gate_with_opts, run_tier0_sweep_at, AliasPatch, CommitUpsertItem, DispatchPriorityTier,
    DreamTask, RecordRequest, SettleOutcome, UpdatePatch, VerificationItem, ENVELOPE_VERSION,
};
use ag_mem_store::{
    build_memory_anchors, ensure_data_layout, resolve_workspace, verify_memory_anchors,
    HumanPinGuard, RuntimeStore, TelemetryStore, VaultStore,
};
use ag_mem_types::{
    now_ts, AnchorKind, Config, DataLayout, DriftStatus, GcStateRecord, GcTriggerMode, MemoryKind,
    MemoryOrigin, MemoryStatus, ResolutionAction, Scope,
};

fn init_project(
    layout: &DataLayout,
    dir: &std::path::Path,
    name: &str,
) -> (std::path::PathBuf, String, ag_mem_types::ProjectRecord, VaultStore) {
    let repo = dir.join(name);
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("Cargo.toml"), format!("[package]\nname=\"{name}\"\n")).unwrap();
    std::fs::write(
        repo.join("src/lib.rs"),
        "pub fn alpha() -> i32 {\n    1\n}\n\npub fn beta() -> i32 {\n    2\n}\n\npub fn gamma() -> i32 {\n    3\n}\n",
    )
    .unwrap();
    std::fs::write(repo.join("src/helper.rs"), "pub fn aux() -> i32 { 10 }\n").unwrap();
    let root = repo.to_str().unwrap().to_string();
    let ctx = resolve_workspace(&root, None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let proj = rt.upsert_project(&ctx, now_ts()).unwrap();
    let vp = layout.vaults_dir().join(&proj.vault_file);
    let pv = VaultStore::open_rw(&vp).unwrap();
    (repo, root, proj, pv)
}

#[test]
fn v10_ac1_ac4_plan_isolation_path_exists_and_last_checked_decoupling() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();
    let cfg = Config::default();
    let (repo, root, proj, pv) = init_project(&layout, dir.path(), "proj_a");
    let now = now_ts();

    // 1. Symbol-anchored memory + auxiliary file -> binds SymbolBlock + PathExists
    let m1 = op_record(
        &pv,
        &proj.project_id,
        &root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            title: "Alpha helper invariant".to_string(),
            summary: "alpha() must keep return contract with helper".to_string(),
            why_context: "Prevents downstream mismatch".to_string(),
            search_aliases: "alpha helper 辅助 校验".to_string(),
            paths: vec!["src/lib.rs".to_string(), "src/helper.rs".to_string()],
            symbols: vec!["alpha".to_string()],
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    let anchors = pv.list_memory_anchors(&m1.memory_id).unwrap();
    assert!(anchors
        .iter()
        .any(|a| a.rel_path == "src/lib.rs" && a.anchor_kind == AnchorKind::SymbolBlock));
    assert!(anchors
        .iter()
        .any(|a| a.rel_path == "src/helper.rs" && a.anchor_kind == AnchorKind::PathExists));

    // Modifying auxiliary file MUST NOT produce FileModified noise
    std::fs::write(repo.join("src/helper.rs"), "pub fn aux() -> i32 { 999 }\n").unwrap();
    let vrep = verify_memory_anchors(&root, &anchors);
    assert_eq!(vrep.drift_status, DriftStatus::Ok);

    // 2. Simulate legacy v9 FileStripped auxiliary anchor + modified symbol; tier0_sweep upgrades
    //    auxiliary FileStripped -> PathExists WITHOUT overwriting modified SymbolBlock hash!
    pv.conn()
        .execute(
            "UPDATE memory_anchors SET anchor_kind = 'file_stripped', block_hash = 'old_file_hash'
             WHERE memory_id = ?1 AND rel_path = 'src/helper.rs'",
            [&m1.memory_id],
        )
        .unwrap();
    std::fs::write(
        repo.join("src/lib.rs"),
        "pub fn alpha() -> i32 {\n    42\n}\n\npub fn beta() -> i32 {\n    2\n}\n\npub fn gamma() -> i32 {\n    3\n}\n",
    )
    .unwrap();
    let pre_verified = pv.get_memory(&m1.memory_id).unwrap().unwrap().state.verified_at;
    let sweep_ts = now + 60;
    run_tier0_sweep_at(&pv, None, &proj.project_id, &root, "main", &cfg, 5000, sweep_ts).unwrap();

    let m1_after = pv.get_memory(&m1.memory_id).unwrap().unwrap();
    assert_eq!(m1_after.state.drift_status, DriftStatus::SymbolModified);
    assert_eq!(
        m1_after.state.verified_at, pre_verified,
        "tier0_sweep must NEVER pollute verified_at on drift"
    );
    assert_eq!(m1_after.state.last_checked_at, sweep_ts);
    let anchors_upgraded = pv.list_memory_anchors(&m1.memory_id).unwrap();
    assert!(anchors_upgraded
        .iter()
        .any(|a| a.rel_path == "src/helper.rs" && a.anchor_kind == AnchorKind::PathExists));

    // 3. Hard isolation: pinned drifted memory + open conflict + pin proposal NEVER trigger drift_due!
    let pin_id = {
        let _g = HumanPinGuard::acquire_for_test();
        op_record(
            &pv,
            &proj.project_id,
            &root,
            "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: MemoryKind::Convention,
                pinned: true,
                origin: MemoryOrigin::CliHuman,
                title: "Pinned redline".to_string(),
                summary: "beta() must never panic".to_string(),
                search_aliases: "pinned beta 红线".to_string(),
                paths: vec!["src/lib.rs".to_string()],
                symbols: vec!["beta".to_string()],
                ..RecordRequest::default()
            },
            &cfg,
        )
        .unwrap()
        .memory_id
    };
    // Direct SQL mutation on memory_anchors for pinned memory outside human CLI MUST fail!
    let trig_err = pv
        .conn()
        .execute(
            "DELETE FROM memory_anchors WHERE memory_id = ?1",
            [&pin_id],
        )
        .unwrap_err();
    assert!(trig_err.to_string().contains("PIN_IMMUTABLE"));

    // Remove beta() on disk so pinned memory genuinely drifts (SymbolMissing), stale > 40 days
    std::fs::write(
        repo.join("src/lib.rs"),
        "pub fn alpha() -> i32 {\n    42\n}\n\npub fn gamma() -> i32 {\n    3\n}\n",
    )
    .unwrap();
    pv.conn()
        .execute(
            "UPDATE memory_state SET drift_status = 'symbol_missing', drifted_since = ?1 WHERE memory_id = ?2",
            rusqlite::params![now - 40 * 86_400, pin_id],
        )
        .unwrap();
    op_record(
        &pv,
        &proj.project_id,
        &root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            status: MemoryStatus::Conflict,
            title: "Conflicting alpha rule".to_string(),
            summary: "Alternative alpha rule".to_string(),
            why_context: "Conflict test".to_string(),
            search_aliases: "conflict alpha 冲突".to_string(),
            supersedes_id: Some(m1.memory_id.clone()),
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    pv.conn()
        .execute(
            "UPDATE memory_state SET pin_proposed_at = ?1 WHERE memory_id = ?2",
            rusqlite::params![now, m1.memory_id],
        )
        .unwrap();

    // Only 1 non-pinned symbol_modified (< default 3), 1 pinned drifted, 1 open conflict, 1 pin proposal
    let plan = plan_project_dream_work(&pv, &proj.project_id, &root, &cfg, now, now).unwrap();
    assert!(!plan.drift_due, "pinned/conflicts must NEVER trigger drift_due");
    assert!(plan.triggerable_tasks.is_empty());
    assert_eq!(plan.human_attention.open_conflicts, 1);
    assert_eq!(plan.human_attention.pinned_drifted, 1);
    assert_eq!(plan.human_attention.pin_proposals, 1);

    // Offline root_path safely skips live verification and reports root_readable = false
    let offline_plan = plan_project_dream_work(
        &pv,
        &proj.project_id,
        "/nonexistent/offline/root/path",
        &cfg,
        now,
        now,
    )
    .unwrap();
    assert!(!offline_plan.root_readable);
    assert!(!offline_plan.drift_due);

    // index_map distinguishes actionable_drifted_count vs file_modified_count
    let m_file = op_record(
        &pv,
        &proj.project_id,
        &root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Runbook,
            title: "Helper file runbook".to_string(),
            summary: "Tracks helper.rs without symbols".to_string(),
            why_context: "FileModified separation test".to_string(),
            search_aliases: "helper runbook 文件".to_string(),
            paths: vec!["src/helper.rs".to_string()],
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    pv.conn()
        .execute(
            "UPDATE memory_state SET drift_status = 'file_modified' WHERE memory_id = ?1",
            [&m_file.memory_id],
        )
        .unwrap();
    let idx = render_index_map(Some(&pv), Some(&proj.project_id), "proj_a", None, &cfg, now).unwrap();
    assert_eq!(idx.file_modified_count, 1);
    assert!(idx.actionable_drifted_count >= 1);
}

#[test]
fn v10_ac2_ac5_priority_tiers_cooldown_breakers_and_run_keyed_fsm() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();
    let mut cfg = Config::default();
    cfg.gc.quiescence_sec = 0;
    cfg.gc.completed_session_age_sec = 0;

    let (repo_drift, root_drift, proj_drift, pv_drift) =
        init_project(&layout, dir.path(), "proj_drift");
    let (_repo_wal, _root_wal, proj_wal, pv_wal) = init_project(&layout, dir.path(), "proj_wal");
    let now = now_ts();

    // Seed 3 non-pinned symbol_modified memories in proj_drift
    let mut mod_ids = Vec::new();
    for (sym, title) in [
        ("alpha", "Alpha contract"),
        ("beta", "Beta contract"),
        ("gamma", "Gamma contract"),
    ] {
        let r = op_record(
            &pv_drift,
            &proj_drift.project_id,
            &root_drift,
            "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: MemoryKind::Decision,
                title: title.to_string(),
                summary: format!("Verify {sym}() contract invariants"),
                why_context: format!("Protects {sym} callers"),
                search_aliases: format!("{sym} contract 契约"),
                paths: vec!["src/lib.rs".to_string()],
                symbols: vec![sym.to_string()],
                ..RecordRequest::default()
            },
            &cfg,
        )
        .unwrap();
        mod_ids.push(r.memory_id);
    }

    // Mutate all 3 symbols on disk -> tier0_sweep marks all 3 SymbolModified
    std::fs::write(
        repo_drift.join("src/lib.rs"),
        "pub fn alpha() -> i32 {\n    11\n}\n\npub fn beta() -> i32 {\n    22\n}\n\npub fn gamma() -> i32 {\n    33\n}\n",
    )
    .unwrap();
    run_tier0_sweep_at(
        &pv_drift,
        None,
        &proj_drift.project_id,
        &root_drift,
        "main",
        &cfg,
        5000,
        now,
    )
    .unwrap();

    // Seed eligible WAL in proj_wal -> WalDue MUST beat DriftDue (zero oldest_eligible_ts=0 starvation!)
    pv_wal
        .append_wal_idempotent(
            Some("wal-pri-1"),
            &proj_wal.project_id,
            "conv-wal-1",
            "main",
            "plan_why",
            "exit_plan_mode",
            &["src/lib.rs".to_string()],
            r#"{"why":"Add priority queue"}"#,
            true,
            false,
            now - 600,
            14,
        )
        .unwrap();
    pv_wal
        .append_wal_idempotent(
            Some("wal-pri-2"),
            &proj_wal.project_id,
            "conv-wal-1",
            "main",
            "turn_stop",
            "stop",
            &["src/lib.rs".to_string()],
            r#"{"conclusion":"Implemented priority queue"}"#,
            false,
            true,
            now - 500,
            14,
        )
        .unwrap();

    let gate1 = run_gc_gate_with_opts(&layout, &cfg, &[], GcTriggerMode::Cron, false, None).unwrap();
    assert_eq!(gate1["status"], "work_due_no_spawn");
    assert_eq!(
        gate1["due_project_id"].as_str(),
        Some(proj_wal.project_id.as_str()),
        "WalDue MUST outrank DriftDue even when DriftDue has oldest_eligible_ts=0"
    );

    // Now test proj_drift targeted dispatch -> zero-progress settlement -> governance_cooldown!
    let gate_spawn = run_gc_gate_with_opts(
        &layout,
        &cfg,
        &["/usr/bin/true".to_string(), "{DUE_PROJECT_ID}".to_string(), "{DISPATCH_RUN_ID}".to_string()],
        GcTriggerMode::Cron,
        false,
        Some(&proj_drift.project_id),
    )
    .unwrap();
    assert_eq!(gate_spawn["status"], "dispatched");
    let run_id = gate_spawn["run_id"].as_str().unwrap().to_string();

    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let st_dispatched = rt.get_gc_state(&proj_drift.project_id).unwrap();
    assert_eq!(st_dispatched.dispatch_state, "dispatched");
    assert_eq!(st_dispatched.dispatch_run_id, run_id);
    assert_eq!(st_dispatched.dispatch_reason, "drift_due");
    assert!(!st_dispatched.dispatch_pre_gov_digest.is_empty());

    // Sidecar calls prepare_dream with dispatch_run_id -> Envelope v4 with 3 VerifyModifiedAnchor tasks
    let batch = gc_prepare_batch_with_run_id(
        &pv_drift,
        Some(&rt),
        &proj_drift.project_id,
        &proj_drift.slug,
        &root_drift,
        "gemini-helium-low",
        200,
        Some(&run_id),
        &cfg,
    )
    .unwrap();
    assert_eq!(batch.envelope_version, ENVELOPE_VERSION);
    assert_eq!(batch.dispatch_run_id, run_id);
    assert!(batch.maintenance_tasks.len() <= 5);
    assert!(batch
        .maintenance_tasks
        .iter()
        .any(|t| matches!(t, DreamTask::VerifyModifiedAnchor { .. })));
    assert!(!batch.code_evidence.is_empty());
    let lid = batch.lease_id.clone().expect("expected governance lease");

    // Zero-progress commit_dream -> settles immediately into 24h governance cooldown, has_more_batches=false!
    let commit_noop = gc_commit_batch_with_opts(
        &pv_drift,
        Some(&rt),
        &lid,
        &root_drift,
        "main",
        &[],
        &[],
        &[],
        &[],
        &[],
        true,
        &cfg,
    )
    .unwrap();
    assert_eq!(commit_noop["has_more_batches"], false);
    assert_eq!(commit_noop["settle_outcome"], "settled_cooldown");

    let st_cd = rt.get_gc_state(&proj_drift.project_id).unwrap();
    assert_eq!(st_cd.dispatch_state, "idle");
    assert!(st_cd.dispatch_run_id.is_empty());
    assert_eq!(st_cd.gov_no_progress_count, 1);
    assert!(st_cd.gov_cooldown_until > now + 23 * 3600);
    assert_eq!(st_cd.last_audit_at, 0, "drift_due commit must NOT advance last_audit_at");

    // Next cron gc-gate MUST be suppressed with decision='governance_cooldown' and logged in gc_runs!
    let gate_cd = run_gc_gate_with_opts(
        &layout,
        &cfg,
        &[],
        GcTriggerMode::Cron,
        false,
        Some(&proj_drift.project_id),
    )
    .unwrap();
    assert_eq!(gate_cd["status"], "governance_cooldown");
    let tel = TelemetryStore::open_ro(&layout.telemetry_db()).unwrap().unwrap();
    let runs = tel.query_gc_runs(Some(&proj_drift.project_id), now - 60, 10).unwrap();
    assert!(runs.iter().any(|r| r.decision == "governance_cooldown"));

    // Breaker 1: Manual trigger breaks cooldown immediately
    let gate_manual = run_gc_gate_with_opts(
        &layout,
        &cfg,
        &[],
        GcTriggerMode::Manual,
        false,
        Some(&proj_drift.project_id),
    )
    .unwrap();
    assert_eq!(gate_manual["status"], "work_due_no_spawn");

    // Breaker 2: Code changes again (new live_hash -> new gov_work_digest) breaks Cron cooldown immediately!
    std::fs::write(
        repo_drift.join("src/lib.rs"),
        "pub fn alpha() -> i32 {\n    111\n}\n\npub fn beta() -> i32 {\n    22\n}\n\npub fn gamma() -> i32 {\n    33\n}\n",
    )
    .unwrap();
    let gate_digest_break = run_gc_gate_with_opts(
        &layout,
        &cfg,
        &[],
        GcTriggerMode::Cron,
        false,
        Some(&proj_drift.project_id),
    )
    .unwrap();
    assert_eq!(gate_digest_break["status"], "work_due_no_spawn");

    // Now verify all 3 modified anchors via commit_dream.verifications (with 1 bad revision isolated!)
    let batch2 = gc_prepare_batch(&pv_drift, &proj_drift.project_id, &proj_drift.slug, &root_drift, "gemini-helium-low", 200, &cfg).unwrap();
    let lid2 = batch2.lease_id.unwrap();
    let ver_items: Vec<VerificationItem> = mod_ids
        .iter()
        .enumerate()
        .map(|(i, id)| VerificationItem {
            memory_id: id.clone(),
            expected_revision: if i == 2 { 99 } else { 1 }, // intentionally bad CAS revision on 3rd item
            reason: "verified against live code".to_string(),
        })
        .collect();
    let commit_ver = gc_commit_batch_with_opts(
        &pv_drift,
        Some(&rt),
        &lid2,
        &root_drift,
        "main",
        &[],
        &[],
        &[AliasPatch {
            memory_id: mod_ids[0].clone(),
            append_aliases: "extra_alias 额外别名".to_string(),
        }],
        &[],
        &ver_items,
        false,
        &cfg,
    )
    .unwrap();
    assert_eq!(commit_ver["verified_ids"].as_array().unwrap().len(), 2);
    assert_eq!(commit_ver["verification_rejected"].as_array().unwrap().len(), 1);
    assert_eq!(
        commit_ver["verification_rejected"][0]["code"],
        "CONFLICT_REVISION_MISMATCH"
    );
    // Remaining symbol_modified count is now 1 (< 3), so triggerable_tasks is empty -> has_more_batches=false and cooldown reset!
    assert_eq!(commit_ver["has_more_batches"], false);
    assert_eq!(commit_ver["settle_outcome"], "settled_idle");
    let m0 = pv_drift.get_memory(&mod_ids[0]).unwrap().unwrap();
    assert_eq!(m0.state.drift_status, DriftStatus::Ok);
    assert!(m0.memory.revision >= 2);
}

#[test]
fn v10_ac3_ac6_ac7_zero_blind_wash_near_dup_reject_and_target_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();
    let cfg = Config::default();
    let (repo_a, root_a, proj_a, pv_a) = init_project(&layout, dir.path(), "proj_a");
    let (_repo_b, root_b, proj_b, pv_b) = init_project(&layout, dir.path(), "proj_b");
    let now = now_ts();

    let m = op_record(
        &pv_a,
        &proj_a.project_id,
        &root_a,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            title: "Alpha timeout guard".to_string(),
            summary: "alpha() must enforce 30s timeout".to_string(),
            why_context: "Avoids stuck workers".to_string(),
            search_aliases: "alpha timeout 超时".to_string(),
            paths: vec!["src/lib.rs".to_string()],
            symbols: vec!["alpha".to_string()],
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();

    // Delete file -> verify, mutate(update, verify_ok=true), and DRIFT dismiss MUST ALL reject (zero blind wash)
    std::fs::remove_file(repo_a.join("src/lib.rs")).unwrap();
    assert!(op_verify(&pv_a, &proj_a.project_id, &root_a, &m.memory_id).is_err());
    assert!(op_update(
        &pv_a,
        &proj_a.project_id,
        &root_a,
        &m.memory_id,
        &UpdatePatch {
            verify_ok: true,
            ..UpdatePatch::default()
        },
        &cfg,
    )
    .is_err());
    assert!(op_resolve_conflict(
        &pv_a,
        &proj_a.project_id,
        &root_a,
        "main",
        &format!("DRIFT-{}", m.memory_id),
        ResolutionAction::Dismiss,
        None,
        false,
        &cfg,
    )
    .is_err());

    // Updating paths to a missing file MUST record path_missing (closing op_update blind-wash hole)
    let upd = op_update(
        &pv_a,
        &proj_a.project_id,
        &root_a,
        &m.memory_id,
        &UpdatePatch {
            paths: Some(vec!["src/does_not_exist.rs".to_string()]),
            ..UpdatePatch::default()
        },
        &cfg,
    )
    .unwrap();
    assert_eq!(upd.state.drift_status, DriftStatus::PathMissing);

    // Cold-archive then restore with missing path MUST keep path_missing (closing op_restore blind-wash hole)
    pv_a.conn()
        .execute("UPDATE memories SET status = 'cold_archived' WHERE id = ?1", [&m.memory_id])
        .unwrap();
    let restored = op_restore(&pv_a, &proj_a.project_id, &root_a, &m.memory_id).unwrap();
    assert_eq!(restored.state.drift_status, DriftStatus::PathMissing);

    // Unreadable root_path MUST be rejected by op_verify
    assert!(op_verify(&pv_a, &proj_a.project_id, "/nonexistent/root", &m.memory_id).is_err());

    // REVIEW-M-* is retired (A2)
    assert!(op_resolve_conflict(
        &pv_a,
        &proj_a.project_id,
        &root_a,
        "main",
        &format!("REVIEW-{}", m.memory_id),
        ResolutionAction::Dismiss,
        None,
        false,
        &cfg,
    )
    .is_err());

    // inspect has no pathless_review key (A2)
    let st = op_inspect(&layout, &cfg, "status", Some(&root_a), None, 7, None, None, 20).unwrap();
    assert!(st["projects"][0].get("pathless_review").is_none());

    // strict_dream=true hard-rejects >= 0.90 same-kind non-pinned near-dup with REJECTED_DREAM_NEAR_DUP
    std::fs::write(repo_a.join("src/lib.rs"), "pub fn alpha() -> i32 { 1 }\n").unwrap();
    let orig = op_record(
        &pv_a,
        &proj_a.project_id,
        &root_a,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Convention,
            title: "Strict dream dedup convention rule".to_string(),
            summary: "Always validate lease_id before writing wal_events in dream pipeline".to_string(),
            why_context: "Prevents orphan leases".to_string(),
            body: "Check gc_leases.status == active and expires_at > now.".to_string(),
            search_aliases: "lease_id dream dedup 租约".to_string(),
            paths: vec!["src/lib.rs".to_string()],
            symbols: vec!["alpha".to_string()],
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    pv_a.append_wal_idempotent(
        Some("wal-nd-1"),
        &proj_a.project_id,
        "conv-nd-1",
        "main",
        "plan_why",
        "exit_plan_mode",
        &["src/lib.rs".to_string()],
        r#"{"why":"test near dup"}"#,
        true,
        false,
        now - 1200,
        14,
    )
    .unwrap();
    let b = gc_prepare_batch(&pv_a, &proj_a.project_id, &proj_a.slug, &root_a, "gemini-helium-low", 50, &cfg).unwrap();
    let lid = b.lease_id.unwrap();
    let epoch_before = pv_a.get_vault_meta_i64("index_epoch");
    let commit_nd = gc_commit_batch_with_opts(
        &pv_a,
        None,
        &lid,
        &root_a,
        "main",
        &[CommitUpsertItem {
            kind: MemoryKind::Convention,
            status: MemoryStatus::Active,
            title: "Strict dream dedup convention rule".to_string(),
            summary: "Always validate lease_id before writing wal_events in dream pipeline!".to_string(),
            why_context: "Prevents orphan leases during retries".to_string(),
            body: "Check gc_leases.status == active and expires_at > now (strict).".to_string(),
            search_aliases: "lease_id dream dedup 租约".to_string(),
            paths: vec!["src/lib.rs".to_string()],
            symbols: vec!["alpha".to_string()],
            tags: vec![],
            importance: 3,
            confidence: 0.85,
            supersedes_id: None,
            scope_branch: None,
        }],
        &[],
        &[AliasPatch {
            memory_id: orig.memory_id.clone(),
            append_aliases: "epoch_bump_check".to_string(),
        }],
        &[],
        &[],
        false,
        &cfg,
    )
    .unwrap();
    assert_eq!(commit_nd["rejected_items"].as_array().unwrap().len(), 1);
    assert_eq!(commit_nd["rejected_items"][0]["code"], "REJECTED_DREAM_NEAR_DUP");
    assert_eq!(
        commit_nd["rejected_items"][0]["candidates"][0]["memory_id"],
        orig.memory_id
    );
    assert!(
        pv_a.get_vault_meta_i64("index_epoch") > epoch_before,
        "alias_patches MUST bump index_epoch"
    );

    // AC-7: target_project_id isolation across gc-gate loops (proj_b must NOT be swept when targeting proj_a!)
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let b_before = rt.get_gc_state(&proj_b.project_id).unwrap();
    assert_eq!(b_before.last_sweep_at, 0);
    let _ = run_gc_gate_with_opts(
        &layout,
        &cfg,
        &[],
        GcTriggerMode::Manual,
        false,
        Some(&proj_a.project_id),
    )
    .unwrap();
    let b_after = rt.get_gc_state(&proj_b.project_id).unwrap();
    assert_eq!(
        b_after.last_sweep_at, 0,
        "targeted gc-gate on proj_a MUST NOT sweep proj_b"
    );

    // Ensure pv_b & root_b readiness works with state cleanly
    let (rdy_b, _) = evaluate_project_readiness_with_state(
        &pv_b,
        &proj_b.project_id,
        &proj_b.slug,
        &root_b,
        &cfg,
        GcTriggerMode::Cron,
        false,
        now,
        &GcStateRecord {
            project_id: proj_b.project_id.clone(),
            dispatch_state: "idle".to_string(),
            ..GcStateRecord::default()
        },
    )
    .unwrap();
    assert!(!rdy_b.is_due);
    assert_eq!(rdy_b.priority_tier, None);
    let _ = DispatchPriorityTier::WalDue;
    let _ = SettleOutcome::SettledIdle;
    let _ = build_memory_anchors;
    let _ = gc_release_lease;
}

#[test]
fn v10_ac5_prepare_no_work_settle_timeout_reclaim_and_exponential_backoff() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();
    let mut cfg = Config::default();
    cfg.gc.governance_cooldown_hours = 24;
    cfg.gc.dispatch_timeout_sec = 120;
    let (_repo, root, proj, pv) = init_project(&layout, dir.path(), "proj_fsm");
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let now = now_ts();

    // 1. PrepareNoWork immediately settles dispatched run -> idle and clears transient fields
    let mut st = rt.get_gc_state(&proj.project_id).unwrap();
    st.dispatch_state = "dispatched".to_string();
    st.dispatch_run_id = "G-run-nowork".to_string();
    st.dispatch_conv_id = "conv-123".to_string();
    st.dispatched_at = now - 30;
    st.dispatch_reason = "drift_due".to_string();
    st.dispatch_pre_gov_digest = "deadbeef".to_string();
    st.updated_at = now;
    rt.save_gc_state(&st).unwrap();

    let empty = gc_prepare_batch_with_run_id(
        &pv,
        Some(&rt),
        &proj.project_id,
        &proj.slug,
        &root,
        "gemini-helium-low",
        50,
        Some("G-run-nowork"),
        &cfg,
    )
    .unwrap();
    assert!(empty.lease_id.is_none());
    let st_after = rt.get_gc_state(&proj.project_id).unwrap();
    assert_eq!(st_after.dispatch_state, "idle");
    assert!(st_after.dispatch_run_id.is_empty());
    assert!(st_after.dispatch_reason.is_empty());
    assert!(st_after.dispatch_pre_gov_digest.is_empty());

    // 2. GateReconcile timeout reclamation clears ALL dirty fields & increments fail_count
    let mut st2 = rt.get_gc_state(&proj.project_id).unwrap();
    st2.dispatch_state = "dispatched".to_string();
    st2.dispatch_run_id = "G-run-timeout".to_string();
    st2.dispatch_conv_id = "conv-hung".to_string();
    st2.dispatched_at = now - 600;
    st2.dispatch_reason = "wal_due".to_string();
    st2.dispatch_pre_gov_digest = "abc123".to_string();
    st2.updated_at = now - 600;
    rt.save_gc_state(&st2).unwrap();

    let gate_rec = run_gc_gate_with_opts(
        &layout,
        &cfg,
        &[],
        GcTriggerMode::Cron,
        false,
        Some(&proj.project_id),
    )
    .unwrap();
    assert_eq!(gate_rec["settled_dispatches"], 1);
    let st_reclaimed = rt.get_gc_state(&proj.project_id).unwrap();
    assert_eq!(st_reclaimed.dispatch_state, "timeout_reclaimed");
    assert!(st_reclaimed.dispatch_run_id.is_empty());
    assert!(st_reclaimed.dispatch_conv_id.is_empty());
    assert!(st_reclaimed.dispatch_reason.is_empty());
    assert!(st_reclaimed.dispatch_pre_gov_digest.is_empty());
    assert_eq!(st_reclaimed.dispatched_at, 0);
    assert_eq!(st_reclaimed.fail_count, 1);

    // 3. Exponential backoff curve: 24h -> 72h -> 168h
    assert_eq!(ag_mem_engine::gc::fsm::compute_gov_cooldown_sec(24, 1), 24 * 3600);
    assert_eq!(ag_mem_engine::gc::fsm::compute_gov_cooldown_sec(24, 2), 72 * 3600);
    assert_eq!(ag_mem_engine::gc::fsm::compute_gov_cooldown_sec(24, 3), 168 * 3600);
    assert_eq!(ag_mem_engine::gc::fsm::compute_gov_cooldown_sec(24, 9), 168 * 3600);

    // 4. Periodic audit settles and advances last_audit_at
    for i in 0..5 {
        let r = op_record(
            &pv,
            &proj.project_id,
            &root,
            "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: MemoryKind::Runbook,
                title: format!("TTL item {i} unique procedure"),
                summary: format!("Anchorless operational checklist item number {i}"),
                why_context: format!("Operational check {i}"),
                search_aliases: format!("ttl{i} checklist{i} 核查{i}"),
                ..RecordRequest::default()
            },
            &cfg,
        )
        .unwrap();
        pv.conn()
            .execute(
                "UPDATE memory_state SET drift_status = 'unverified_ttl', drifted_since = ?1 WHERE memory_id = ?2",
                rusqlite::params![now - 10 * 86_400, r.memory_id],
            )
            .unwrap();
    }
    let mut st3 = rt.get_gc_state(&proj.project_id).unwrap();
    st3.dispatch_state = "idle".to_string();
    st3.fail_count = 0;
    st3.next_retry_at = 0;
    st3.last_audit_at = 0;
    st3.updated_at = now;
    rt.save_gc_state(&st3).unwrap();

    let (rdy_ttl, _) = evaluate_project_readiness_with_state(
        &pv,
        &proj.project_id,
        &proj.slug,
        &root,
        &cfg,
        GcTriggerMode::Cron,
        false,
        now,
        &st3,
    )
    .unwrap();
    assert!(rdy_ttl.periodic_audit_due && rdy_ttl.is_due);
    assert_eq!(rdy_ttl.priority_tier, Some(DispatchPriorityTier::PeriodicAuditDue));

    let gate_pa = run_gc_gate_with_opts(
        &layout,
        &cfg,
        &["/usr/bin/true".to_string(), "{DUE_PROJECT_ID}".to_string(), "{DISPATCH_RUN_ID}".to_string()],
        GcTriggerMode::Cron,
        false,
        Some(&proj.project_id),
    )
    .unwrap();
    assert_eq!(gate_pa["status"], "dispatched");
    let pa_run = gate_pa["run_id"].as_str().unwrap().to_string();
    let b_pa = gc_prepare_batch_with_run_id(
        &pv,
        Some(&rt),
        &proj.project_id,
        &proj.slug,
        &root,
        "gemini-helium-low",
        50,
        Some(&pa_run),
        &cfg,
    )
    .unwrap();
    let lid_pa = b_pa.lease_id.unwrap();
    let _ = gc_commit_batch_with_opts(
        &pv,
        Some(&rt),
        &lid_pa,
        &root,
        "main",
        &[],
        &[],
        &[],
        &[],
        &[],
        true,
        &cfg,
    )
    .unwrap();
    let st_pa_done = rt.get_gc_state(&proj.project_id).unwrap();
    assert!(
        st_pa_done.last_audit_at >= now,
        "periodic_audit settlement MUST advance last_audit_at"
    );
}

#[test]
fn v10_regression_cas_double_settle_offline_cooldown_noop_alias_and_multibatch_gating() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();
    let mut cfg = Config::default();
    cfg.gc.symbol_modified_trigger_count = 3;
    let (repo, root, proj, pv) = init_project(&layout, dir.path(), "proj_regress");
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let now = now_ts();

    // Create 6 symbol-anchored memories (f0..f5)
    let mut src = String::new();
    for i in 0..6 {
        src.push_str(&format!("pub fn f{i}() -> i32 {{\n    {i}\n}}\n\n"));
    }
    std::fs::write(repo.join("src/lib.rs"), &src).unwrap();

    let mut ids = Vec::new();
    for i in 0..6 {
        let r = op_record(
            &pv,
            &proj.project_id,
            &root,
            "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: MemoryKind::Decision,
                title: format!("Function f{i} contract"),
                summary: format!("f{i}() must uphold domain invariant {i}"),
                why_context: format!("Critical contract for f{i}"),
                search_aliases: format!("func{i} contract{i} 契约{i}"),
                paths: vec!["src/lib.rs".to_string()],
                symbols: vec![format!("f{i}")],
                ..RecordRequest::default()
            },
            &cfg,
        )
        .unwrap();
        ids.push(r.memory_id);
    }

    // Mutate all 6 symbols on disk and sweep
    let mut src_mod = String::new();
    for i in 0..6 {
        src_mod.push_str(&format!("pub fn f{i}() -> i32 {{\n    {}\n}}\n\n", i + 100));
    }
    std::fs::write(repo.join("src/lib.rs"), &src_mod).unwrap();
    run_tier0_sweep_at(&pv, None, &proj.project_id, &root, "main", &cfg, 5000, now).unwrap();

    // 1. Dispatch run_1; test no-op alias_patch & piggyback-only alias_patch CANNOT bypass cooldown!
    let gate1 = run_gc_gate_with_opts(
        &layout,
        &cfg,
        &["/usr/bin/true".to_string()],
        GcTriggerMode::Cron,
        false,
        Some(&proj.project_id),
    )
    .unwrap();
    assert_eq!(gate1["status"], "dispatched");
    let run1 = gate1["run_id"].as_str().unwrap().to_string();

    // Create an unrelated active memory for piggyback alias patch
    let unrelated = op_record(
        &pv,
        &proj.project_id,
        &root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Runbook,
            title: "Unrelated runbook note".to_string(),
            summary: "Unrelated operational note without code anchors".to_string(),
            why_context: "Test piggyback isolation".to_string(),
            search_aliases: "existing_tok".to_string(),
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();

    let b1 = gc_prepare_batch_with_run_id(
        &pv,
        Some(&rt),
        &proj.project_id,
        &proj.slug,
        &root,
        "gemini-helium-low",
        50,
        Some(&run1),
        &cfg,
    )
    .unwrap();
    let lid1 = b1.lease_id.unwrap();
    let rev_before = pv.get_memory(&unrelated.memory_id).unwrap().unwrap().memory.revision;

    // Emit no-op alias patch ("existing_tok") + real alias on unrelated memory, ZERO verifications
    let c1 = gc_commit_batch_with_opts(
        &pv,
        Some(&rt),
        &lid1,
        &root,
        "main",
        &[],
        &[],
        &[
            AliasPatch {
                memory_id: unrelated.memory_id.clone(),
                append_aliases: "existing_tok".to_string(),
            },
            AliasPatch {
                memory_id: unrelated.memory_id.clone(),
                append_aliases: "brand_new_alias".to_string(),
            },
        ],
        &[],
        &[],
        false,
        &cfg,
    )
    .unwrap();
    // No-op first patch skipped; only 1 real patch applied; triggerable digest UNCHANGED ->
    // has_more_batches MUST be false and settle into cooldown (gov_no_progress_count == 1)!
    assert_eq!(c1["patched_aliases"].as_array().unwrap().len(), 1);
    assert_eq!(
        pv.get_memory(&unrelated.memory_id).unwrap().unwrap().memory.revision,
        rev_before + 1
    );
    assert_eq!(c1["has_more_batches"], false);
    assert_eq!(c1["settle_outcome"], "settled_cooldown");
    let st_cd = rt.get_gc_state(&proj.project_id).unwrap();
    assert_eq!(st_cd.gov_no_progress_count, 1);
    assert!(st_cd.gov_cooldown_until > now + 23 * 3600);

    // 2. Duplicate settlement CAS on the SAME run1 MUST return SkippedCasMismatch and NOT double-increment!
    let dup_settle = ag_mem_engine::settle_dispatch_run(
        &rt,
        &pv,
        &proj.project_id,
        &root,
        &run1,
        ag_mem_engine::SettleTrigger::CommitFinal {
            distilled_events: 0,
            governance_progressed: false,
            ttl_progressed: false,
            verification_rejected_count: 0,
        },
        &cfg,
        now,
    )
    .unwrap();
    assert_eq!(dup_settle, SettleOutcome::SkippedCasMismatch);
    assert_eq!(
        rt.get_gc_state(&proj.project_id).unwrap().gov_no_progress_count,
        1,
        "duplicate CommitFinal on already-settled run_id MUST NOT double-increment gov_no_progress_count"
    );

    // 3. Offline root_path settlement MUST NOT wipe governance cooldown!
    let offline_settle = ag_mem_engine::settle_dispatch_run(
        &rt,
        &pv,
        &proj.project_id,
        "/nonexistent/offline/workspace/path",
        "",
        ag_mem_engine::SettleTrigger::CommitFinal {
            distilled_events: 1,
            governance_progressed: false,
            ttl_progressed: false,
            verification_rejected_count: 0,
        },
        &cfg,
        now + 10,
    )
    .unwrap();
    assert_eq!(offline_settle, SettleOutcome::SettledIdle);
    let st_offline = rt.get_gc_state(&proj.project_id).unwrap();
    assert_eq!(
        st_offline.gov_no_progress_count, 1,
        "offline root_path MUST NOT clear gov_no_progress_count"
    );
    assert!(
        st_offline.gov_cooldown_until > now + 23 * 3600,
        "offline root_path MUST NOT clear gov_cooldown_until"
    );

    // 4. Multi-batch governance progress gating: 6 modified tasks -> Batch 1 verifies 3 (3 left >= 3)
    //    => has_more_batches == true; Batch 2 verifies 0 => has_more_batches == false!
    let gate2 = run_gc_gate_with_opts(
        &layout,
        &cfg,
        &["/usr/bin/true".to_string()],
        GcTriggerMode::Manual,
        false,
        Some(&proj.project_id),
    )
    .unwrap();
    let run2 = gate2["run_id"].as_str().unwrap().to_string();

    // Untagged ad-hoc settlement MUST NOT clobber active run2!
    let clobber = ag_mem_engine::settle_dispatch_run(
        &rt,
        &pv,
        &proj.project_id,
        &root,
        "",
        ag_mem_engine::SettleTrigger::CommitFinal {
            distilled_events: 0,
            governance_progressed: false,
            ttl_progressed: false,
            verification_rejected_count: 0,
        },
        &cfg,
        now + 20,
    )
    .unwrap();
    assert_eq!(clobber, SettleOutcome::SkippedCasMismatch);
    assert_eq!(rt.get_gc_state(&proj.project_id).unwrap().dispatch_state, "dispatched");

    // Batch 1: verify 3 of 6 -> 3 remain (still >= threshold 3) -> has_more_batches == true!
    let bm1 = gc_prepare_batch_with_run_id(
        &pv,
        Some(&rt),
        &proj.project_id,
        &proj.slug,
        &root,
        "gemini-helium-low",
        50,
        Some(&run2),
        &cfg,
    )
    .unwrap();
    assert_eq!(bm1.maintenance_tasks.len(), 6, "empty-WAL governance batch uses max_gov_tasks_per_batch=8");
    let lm1 = bm1.lease_id.unwrap();
    let ver3: Vec<VerificationItem> = ids[0..3]
        .iter()
        .map(|id| VerificationItem {
            memory_id: id.clone(),
            expected_revision: 1,
            reason: "batch 1 verified".to_string(),
        })
        .collect();
    let cm1 = gc_commit_batch_with_opts(
        &pv,
        Some(&rt),
        &lm1,
        &root,
        "main",
        &[],
        &[],
        &[],
        &[],
        &ver3,
        false,
        &cfg,
    )
    .unwrap();
    assert_eq!(cm1["verified_ids"].as_array().unwrap().len(), 3);
    assert_eq!(cm1["has_more_batches"], true);
    assert!(cm1["settle_outcome"].is_null(), "must not settle while has_more_batches==true");

    // Batch 2: zero progress on remaining 3 -> has_more_batches == false and settles immediately!
    let bm2 = gc_prepare_batch_with_run_id(
        &pv,
        Some(&rt),
        &proj.project_id,
        &proj.slug,
        &root,
        "gemini-helium-low",
        50,
        Some(&run2),
        &cfg,
    )
    .unwrap();
    let lm2 = bm2.lease_id.unwrap();
    let cm2 = gc_commit_batch_with_opts(
        &pv,
        Some(&rt),
        &lm2,
        &root,
        "main",
        &[],
        &[],
        &[],
        &[],
        &[],
        false,
        &cfg,
    )
    .unwrap();
    assert_eq!(cm2["has_more_batches"], false);
    assert_eq!(cm2["settle_outcome"], "settled_idle");
    assert_eq!(rt.get_gc_state(&proj.project_id).unwrap().dispatch_state, "idle");
}

#[test]
fn v10_regression_prespawn_state_24kb_envelope_clear_paths_and_pin_trigger_bu() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();
    let mut cfg = Config::default();
    cfg.gc.quiescence_sec = 0;
    cfg.gc.completed_session_age_sec = 0;
    let (_repo, root, proj, pv) = init_project(&layout, dir.path(), "proj_hard");
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let now = now_ts();

    // 1. Clearing paths = [] via op_update MUST delete orphaned memory_anchors
    let m = op_record(
        &pv,
        &proj.project_id,
        &root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            title: "Anchored memory to detach".to_string(),
            summary: "Will detach paths cleanly".to_string(),
            why_context: "Tests anchor cleanup".to_string(),
            search_aliases: "detach anchor 清理".to_string(),
            paths: vec!["src/lib.rs".to_string()],
            symbols: vec!["alpha".to_string()],
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    assert!(!pv.list_memory_anchors(&m.memory_id).unwrap().is_empty());
    let _ = op_update(
        &pv,
        &proj.project_id,
        &root,
        &m.memory_id,
        &UpdatePatch {
            paths: Some(vec![]),
            ..UpdatePatch::default()
        },
        &cfg,
    )
    .unwrap();
    assert!(
        pv.list_memory_anchors(&m.memory_id).unwrap().is_empty(),
        "clearing paths=[] MUST delete orphaned memory_anchors"
    );

    // 2. trg_anchor_pin_bu MUST block reassigning an unpinned anchor row onto a pinned memory
    let m_unpin = op_record(
        &pv,
        &proj.project_id,
        &root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Decision,
            title: "Unpinned anchor holder".to_string(),
            summary: "Holds an anchor on src/lib.rs".to_string(),
            why_context: "Trigger test".to_string(),
            search_aliases: "unpin anchor".to_string(),
            paths: vec!["src/lib.rs".to_string()],
            symbols: vec!["alpha".to_string()],
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    let pin_id = {
        let _g = HumanPinGuard::acquire_for_test();
        op_record(
            &pv,
            &proj.project_id,
            &root,
            "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: MemoryKind::Convention,
                pinned: true,
                origin: MemoryOrigin::CliHuman,
                title: "Pinned target for trigger test".to_string(),
                summary: "Protected by trg_anchor_pin_bu".to_string(),
                search_aliases: "pin target".to_string(),
                paths: vec!["src/helper.rs".to_string()],
                ..RecordRequest::default()
            },
            &cfg,
        )
        .unwrap()
        .memory_id
    };
    let reassign_err = pv
        .conn()
        .execute(
            "UPDATE memory_anchors SET memory_id = ?1 WHERE memory_id = ?2",
            rusqlite::params![pin_id, m_unpin.memory_id],
        )
        .unwrap_err();
    assert!(
        reassign_err.to_string().contains("PIN_IMMUTABLE"),
        "expected PIN_IMMUTABLE on NEW.memory_id hijack, got: {reassign_err}"
    );

    // 3. Hard <= 24 KiB envelope cap even with 3 heavy sessions (20 file_edits + snippets + narrative)
    for s_idx in 0..3 {
        let cid = format!("conv-heavy-{s_idx}");
        for f_idx in 0..20 {
            pv.append_wal_idempotent(
                Some(&format!("hw-{s_idx}-{f_idx}")),
                &proj.project_id,
                &cid,
                "main",
                "file_edit",
                "edit_file",
                &[format!("src/very/long/module/path/file_{s_idx}_{f_idx}.rs")],
                &format!(r#"{{"edit_summary":"{}"}}"#, "detailed diff snippet ".repeat(12)),
                false,
                false,
                now - 1200 + (s_idx * 100 + f_idx) as i64,
                14,
            )
            .unwrap();
        }
        pv.append_wal_idempotent(
            Some(&format!("hw-plan-{s_idx}")),
            &proj.project_id,
            &cid,
            "main",
            "plan_why",
            "exit_plan_mode",
            &["src/lib.rs".to_string()],
            &format!(r#"{{"why":"{}"}}"#, "architectural rationale ".repeat(80)),
            true,
            false,
            now - 1000 + s_idx as i64,
            14,
        )
        .unwrap();
    }
    let heavy_batch = gc_prepare_batch(
        &pv,
        &proj.project_id,
        &proj.slug,
        &root,
        "gemini-helium-low",
        250,
        &cfg,
    )
    .unwrap();
    let heavy_len = serde_json::to_string(&heavy_batch).unwrap().len();
    assert!(
        heavy_len <= 24 * 1024,
        "Envelope v4 exceeded hard 24 KiB budget: {heavy_len} bytes"
    );
    gc_release_lease(&pv, Some(&rt), heavy_batch.lease_id.as_deref().unwrap()).unwrap();

    // 4. Pre-spawn dispatched state persistence: spawned script observes dispatch_state='dispatched'
    //    and non-empty dispatch_run_id BEFORE exiting, and gc-gate does NOT clobber an already-settled run!
    let probe_script = dir.path().join("probe_spawn.sh");
    let rt_db_str = layout.runtime_db().to_string_lossy().to_string();
    std::fs::write(
        &probe_script,
        format!(
            "#!/bin/sh\nset -e\nPID=\"$1\"\nRID=\"$2\"\nSTATE=$(sqlite3 '{rt_db_str}' \"SELECT dispatch_state || '|' || dispatch_run_id FROM gc_state WHERE project_id='$PID';\")\ntest \"$STATE\" = \"dispatched|$RID\"\nsqlite3 '{rt_db_str}' \"UPDATE gc_state SET dispatch_state='idle', dispatch_run_id='', last_outcome='settled_in_spawn' WHERE project_id='$PID' AND dispatch_run_id='$RID';\"\n"
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&probe_script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let gate_sync = run_gc_gate_with_opts(
        &layout,
        &cfg,
        &[
            probe_script.to_string_lossy().to_string(),
            "{DUE_PROJECT_ID}".to_string(),
            "{DISPATCH_RUN_ID}".to_string(),
        ],
        GcTriggerMode::Cron,
        false,
        Some(&proj.project_id),
    )
    .unwrap();
    assert_eq!(gate_sync["status"], "dispatched");
    let st_after_sync = rt.get_gc_state(&proj.project_id).unwrap();
    assert_eq!(
        st_after_sync.dispatch_state, "idle",
        "gc-gate MUST NOT overwrite a run already settled before spawn exit"
    );
    assert_eq!(st_after_sync.last_outcome, "settled_in_spawn");
}
