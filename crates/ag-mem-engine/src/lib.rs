pub mod dedup;
pub mod diagnose;
pub mod drift;
pub mod gc;
pub mod index_map;
pub mod ops;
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
pub use drift::{evaluate_live_drift, run_tier0_sweep, run_tier0_sweep_at, Tier0SweepReport};
pub use gc::{
    evaluate_project_readiness, extract_spawn_model, gc_commit_batch, gc_prepare_batch,
    gc_prune_all, gc_release_lease, gc_renew_lease, partition_pending_wal_sessions,
    pick_due_project_for_gc, pick_project_for_gc, read_code_slice, reclaim_expired_leases,
    run_gc_gate, run_gc_gate_with_opts, AliasPatch, CommitUpsertItem, FileEditSummary,
    LowRiskMerge, NarrativeEvent, PartitionedWal, PreparedBatch, ProjectReadiness,
    WalSessionDossier, ENVELOPE_VERSION,
};
pub use index_map::{compute_index_hash, render_index_map, RenderedIndexMap};
pub use ops::{
    check_alias_warnings, clean_paths, merge_alias_strings, op_archive, op_feedback, op_get,
    op_get_cancellable, op_get_ro, op_inspect, op_inspect_filtered, op_propose_pin, op_record,
    op_record_with_options, op_resolve_conflict, op_restore, op_update, op_verify, resolve_target,
    resolve_target_with_mode, CancelToken, RecordOutcome, RecordRequest, ResolutionFields,
    UpdatePatch,
};
pub use quality_gate::{
    apply_dream_body_gate, apply_interactive_body_gate, check_scope_mismatch,
    evaluate_body_information_gain, strip_boilerplate, BodyGateVerdict, BodyInfoGainReport,
    ScopeMismatchReport,
};
pub use recall::{
    search_staging, search_staging_scoped, search_staging_scoped_with_paths, search_vault,
    search_vault_with_diagnostics, SearchDiagnostics, SearchOptions, SearchOutput,
};
pub use scoring::{effective_bm25, score_candidates, score_staging_hybrid, smoothed_idf};
