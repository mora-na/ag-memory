pub mod dedup;
pub mod diagnose;
pub mod drift;
pub mod gc;
pub mod index_map;
pub mod ops;
pub mod ownership;
pub mod quality_gate;
pub mod recall;
pub mod reconcile;
pub mod scoring;

pub use dedup::{
    audit_near_duplicates, audit_near_duplicates_cancellable, evaluate_pair_similarity,
    find_write_near_duplicate, find_write_near_duplicates, AuditDupReport, DuplicatePair,
    NearDupMatch, PairEvalResult,
};
pub use diagnose::{detect_workspace_profile, op_diagnose, op_gc_runs, op_metrics};
pub use drift::{
    evaluate_live_drift, run_tier0_sweep, run_tier0_sweep_at, run_tier0_sweep_at_with_policy,
    run_tier0_sweep_with_policy, scan_cross_project_memory_candidates,
    CrossProjectRelocateCandidate, Tier0SweepReport,
};
pub use gc::{
    build_compact_code_evidence, build_compact_code_evidence_for_tasks, detect_split_wal_plans,
    evaluate_project_readiness, evaluate_project_readiness_with_state, extract_spawn_model,
    gc_commit_batch, gc_commit_batch_with_opts, gc_commit_batch_with_policy,
    gc_commit_batch_with_telemetry, gc_prepare_batch, gc_prepare_batch_with_context,
    gc_prepare_batch_with_run_id, gc_prune_all, gc_release_lease, gc_renew_lease,
    is_in_governance_cooldown, partition_pending_wal_sessions, pick_ready_project_for_dream,
    plan_project_dream_work, plan_project_dream_work_with_options, read_code_slice,
    reclaim_expired_leases, reconcile_split_wal_sessions, run_gc_gate, run_gc_gate_with_opts,
    select_maintenance_tasks, select_maintenance_tasks_with_cap, settle_dispatch_run,
    settle_dispatch_run_with_plan, split_conv_ids_for_project, AliasPatch, CodeEvidenceAnchor,
    CodeEvidenceItem, CommitTelemetry, CommitUpsertItem, DispatchPriorityTier, DreamTask,
    DreamWorkPlan,
    EvidenceLedger, FileEditSummary, HumanAttentionSummary, LowRiskMerge, ModifiedAnchorSummary,
    NarrativeEvent, PartitionedWal, PlanWorkOptions, PreparedBatch, ProjectReadiness,
    SettleOutcome, SettleTrigger, SplitWalEventRef, SplitWalRehomePlan, VerificationItem,
    WalRehomeReport, WalSessionDossier, ENVELOPE_VERSION,
};
pub use index_map::{compute_index_hash, render_index_map, RenderedIndexMap};
pub use ops::{
    check_alias_warnings, clean_paths, merge_alias_strings, op_archive, op_feedback, op_get,
    op_get_cancellable, op_get_ro, op_inspect, op_inspect_filtered, op_propose_pin, op_record,
    op_record_with_options, op_resolve_conflict, op_restore, op_transfer_memory, op_update,
    op_update_with_policy, op_verify, op_verify_or_reanchor_in_tx,
    op_verify_or_reanchor_in_tx_cached, resolve_target, resolve_target_with_mode, CancelToken,
    RecordOutcome, RecordRequest, ResolutionFields, TransferOutcome, UpdatePatch,
    VerifyReanchorOutcome,
};
pub use ownership::{evaluate_project_ownership, OwnershipSignal, OwnershipVerdict};
pub use quality_gate::{
    apply_dream_body_gate, apply_interactive_body_gate, check_scope_mismatch,
    evaluate_body_information_gain, strip_boilerplate, BodyGateVerdict, BodyInfoGainReport,
    ScopeMismatchReport,
};
pub use recall::{
    merge_project_and_global_hits, search_staging, search_staging_scoped,
    search_staging_scoped_with_paths, search_vault, search_vault_with_diagnostics,
    should_skip_global_for_module_scope, sort_merged_search_hits, SearchDiagnostics,
    SearchOptions, SearchOutput,
};
pub use scoring::{effective_bm25, score_candidates, score_staging_hybrid, smoothed_idf};
