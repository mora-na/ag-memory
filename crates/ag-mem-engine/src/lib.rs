pub mod dedup;
pub mod drift;
pub mod gc;
pub mod ops;
pub mod recall;

pub use dedup::{
    audit_near_duplicates, audit_near_duplicates_cancellable, evaluate_pair_similarity,
    find_write_near_duplicate, AuditDupReport, DuplicatePair, NearDupMatch, PairEvalResult,
};
pub use drift::{evaluate_live_drift, run_tier0_sweep, Tier0SweepReport};
pub use gc::{
    gc_commit_batch, gc_prepare_batch, gc_prune_all, gc_release_lease, gc_renew_lease,
    pick_due_project_for_gc, pick_project_for_gc, reclaim_expired_leases, run_gc_gate,
    AliasPatch, CommitUpsertItem, FileEditSummary, LowRiskMerge, NarrativeEvent, PreparedBatch,
    WalSessionDossier, ENVELOPE_VERSION,
};
pub use ops::{
    check_alias_warnings, clean_paths, merge_alias_strings, op_archive, op_feedback, op_get,
    op_get_cancellable, op_get_ro, op_inspect, op_inspect_filtered, op_propose_pin, op_record,
    op_resolve_conflict, op_update, resolve_target, CancelToken, RecordOutcome, RecordRequest,
    ResolutionFields, UpdatePatch,
};
pub use recall::{search_staging, search_staging_scoped, search_vault, SearchOptions};
