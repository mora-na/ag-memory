pub mod dedup;
pub mod diagnose;
pub mod drift;
pub mod gc;
pub mod ops;
pub mod optimizer;
pub mod recall;
pub mod scoring;
pub mod vocab_learner;

pub use dedup::{
    audit_near_duplicates, audit_near_duplicates_cancellable, evaluate_pair_similarity,
    find_write_near_duplicate, AuditDupReport, DuplicatePair, NearDupMatch, PairEvalResult,
};
pub use diagnose::{detect_workspace_profile, op_diagnose, op_gc_runs, op_metrics, op_tuning};
pub use drift::{evaluate_live_drift, run_tier0_sweep, Tier0SweepReport};
pub use gc::{
    evaluate_project_readiness, flush_all_pending_surfaced, gc_commit_batch, gc_prepare_batch,
    gc_prune_all, gc_release_lease, gc_renew_lease, partition_pending_wal_sessions,
    pick_due_project_for_gc, pick_project_for_gc, reclaim_expired_leases, run_gc_gate,
    run_gc_gate_with_opts, AliasPatch, CommitUpsertItem, FileEditSummary, LowRiskMerge,
    NarrativeEvent, PartitionedWal, PreparedBatch, ProjectReadiness, WalSessionDossier,
    ENVELOPE_VERSION,
};
pub use ops::{
    check_alias_warnings, clean_paths, merge_alias_strings, op_archive, op_feedback, op_get,
    op_get_cancellable, op_get_ro, op_inspect, op_inspect_filtered, op_propose_pin, op_record,
    op_resolve_conflict, op_update, resolve_target, CancelToken, RecordOutcome, RecordRequest,
    ResolutionFields, UpdatePatch,
};
pub use optimizer::{
    effective_config_summary, is_canary_bucket, manual_policy_action, replay_lane_a, replay_lane_b,
    resolve_runtime_config, step_all_projects, step_project_optimizer, OptimizerStepReport,
    ParamEnvelope, ReplayMetrics, TUNABLE_ENVELOPES,
};
pub use recall::{
    search_staging, search_staging_scoped, search_staging_scoped_with_paths, search_vault,
    search_vault_with_trace, PreGateDiagnostics, SearchOptions, SearchTraceOutput,
};
pub use scoring::{
    apply_dampening, effective_bm25, evaluate_recall_gate, score_candidates, score_staging_hybrid,
    smoothed_idf,
};
pub use vocab_learner::{refresh_learned_vocab, VocabLearnReport};
