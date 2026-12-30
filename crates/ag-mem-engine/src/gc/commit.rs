use super::fsm::{settle_dispatch_run_with_plan, SettleOutcome, SettleTrigger};
use super::rehome::split_conv_ids_for_project;
use super::work_plan::{plan_project_dream_work_with_options, PlanWorkOptions};
use super::{
    load_pending_wal_events, partition_pending_wal_sessions, AliasPatch, CommitUpsertItem,
    EvidenceLedger, LowRiskMerge,
};
use crate::dedup::evaluate_audit_pair_similarity;
use crate::ops::{
    merge_alias_strings, op_archive, op_record_with_options, op_verify_or_reanchor_in_tx_cached,
    RecordRequest,
};
use crate::ownership::{evaluate_project_ownership, OwnershipVerdict};
use ag_mem_store::{
    map_sqlite_err, normalize_scope_branch, verify_memory_anchors_cached, AnchorScanCache,
    RuntimeStore, TelemetryStore, VaultStore, WorkspaceContext, WorkspacePolicy,
};
use ag_mem_text::{build_dedup_sig_blob, decode_dedup_sig_blob, RuleCorpus};
use ag_mem_types::{
    now_ts, AppError, AppResult, Config, DataLayout, DriftStatus, ErrorCode, MemoryOrigin,
    MemoryStatus, Scope, TelemetryConfig,
};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct VerificationItem {
    pub memory_id: String,
    pub expected_revision: i64,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Copy)]
pub struct CommitTelemetry<'a> {
    pub db_path: &'a Path,
    pub cfg: &'a TelemetryConfig,
    pub conv_hash: &'a str,
}

/// Commit a Dreaming lease (`commit_dream` / `gc_commit_batch`) with default options.
#[allow(clippy::too_many_arguments)]
pub fn gc_commit_batch(
    vault: &VaultStore,
    runtime: Option<&RuntimeStore>,
    lease_id: &str,
    root_path: &str,
    default_branch: &str,
    upserts: &[CommitUpsertItem],
    archive_ids: &[String],
    alias_patches: &[AliasPatch],
    low_risk_merges: &[LowRiskMerge],
    cfg: &Config,
) -> AppResult<serde_json::Value> {
    gc_commit_batch_with_opts(
        vault,
        runtime,
        lease_id,
        root_path,
        default_branch,
        upserts,
        archive_ids,
        alias_patches,
        low_risk_merges,
        &[],
        false,
        cfg,
    )
}

/// Commit a Dreaming lease with full v10 options (`verifications`, `final_batch`):
/// - Strict quality/scope/near-dup gates on `upserts`.
/// - Single-item savepoint-isolated `verifications` via unified `op_verify_or_reanchor_in_tx` (CAS `expected_revision`).
/// - Bumps `index_epoch` on `alias_patches` mutations.
/// - Progress-gated `has_more_batches` (`eligible_sessions_remaining > 0 || (governance_progressed && !post_plan.triggerable_tasks.is_empty())`).
/// - Immediate CAS settlement via `gc::fsm::settle_dispatch_run` when `final_batch || !has_more_batches`.
#[allow(clippy::too_many_arguments)]
pub fn gc_commit_batch_with_opts(
    vault: &VaultStore,
    runtime: Option<&RuntimeStore>,
    lease_id: &str,
    root_path: &str,
    default_branch: &str,
    upserts: &[CommitUpsertItem],
    archive_ids: &[String],
    alias_patches: &[AliasPatch],
    low_risk_merges: &[LowRiskMerge],
    verifications: &[VerificationItem],
    final_batch: bool,
    cfg: &Config,
) -> AppResult<serde_json::Value> {
    let default_policy = WorkspacePolicy::from_paths(vec![]);
    gc_commit_batch_with_policy(
        vault,
        runtime,
        lease_id,
        root_path,
        default_branch,
        upserts,
        archive_ids,
        alias_patches,
        low_risk_merges,
        verifications,
        final_batch,
        cfg,
        &default_policy,
    )
}

/// Commit a Dreaming lease with pre-TX cross-project ownership enforcement (`policy`).
#[allow(clippy::too_many_arguments)]
pub fn gc_commit_batch_with_policy(
    vault: &VaultStore,
    runtime: Option<&RuntimeStore>,
    lease_id: &str,
    root_path: &str,
    default_branch: &str,
    upserts: &[CommitUpsertItem],
    archive_ids: &[String],
    alias_patches: &[AliasPatch],
    low_risk_merges: &[LowRiskMerge],
    verifications: &[VerificationItem],
    final_batch: bool,
    cfg: &Config,
    policy: &WorkspacePolicy,
) -> AppResult<serde_json::Value> {
    gc_commit_batch_with_telemetry(
        vault,
        runtime,
        lease_id,
        root_path,
        default_branch,
        upserts,
        archive_ids,
        alias_patches,
        low_risk_merges,
        verifications,
        final_batch,
        cfg,
        policy,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn gc_commit_batch_with_telemetry(
    vault: &VaultStore,
    runtime: Option<&RuntimeStore>,
    lease_id: &str,
    root_path: &str,
    default_branch: &str,
    upserts: &[CommitUpsertItem],
    archive_ids: &[String],
    alias_patches: &[AliasPatch],
    low_risk_merges: &[LowRiskMerge],
    verifications: &[VerificationItem],
    final_batch: bool,
    cfg: &Config,
    policy: &WorkspacePolicy,
    telemetry: Option<CommitTelemetry<'_>>,
    layout: Option<&DataLayout>,
) -> AppResult<serde_json::Value> {
    let now = now_ts();
    for aid in archive_ids {
        let t = aid.trim();
        if !t.starts_with("M-") {
            return Err(AppError::coded(
                ErrorCode::InvalidArchiveId,
                format!("archive_ids accepts ONLY formal M-* memory IDs, got '{t}'"),
            ));
        }
    }
    for item in upserts {
        if !matches!(item.status, MemoryStatus::Active | MemoryStatus::Conflict) {
            return Err(AppError::invalid(format!(
                "commit_dream upsert accepts only status='active' or 'conflict', got '{}'",
                item.status.as_str()
            )));
        }
    }

    let slug = Path::new(root_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let rule_corpus = if !root_path.is_empty() {
        Some(RuleCorpus::load_default(Some(Path::new(root_path))))
    } else {
        Some(RuleCorpus::load_default(None))
    };

    struct CommitBatchTxOut {
        project_id: String,
        dispatch_run_id: String,
        batch_index: i64,
        pre_gov_digest: String,
        written_ids: Vec<String>,
        rejected_items: Vec<serde_json::Value>,
        archived: Vec<String>,
        patched_aliases: Vec<String>,
        merged_low_risk: Vec<String>,
        verified_ids: Vec<String>,
        verification_rejected: Vec<serde_json::Value>,
        ttl_progressed: bool,
        warnings: Vec<String>,
        distilled_count: usize,
        secret_blocked_count: i64,
        evidence_rejected_count: i64,
    }

    let pre_lease_pid: Option<String> = vault
        .conn()
        .query_row(
            "SELECT project_id FROM gc_leases WHERE lease_id = ?1",
            [lease_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| map_sqlite_err("commit_pre_lease_sel", e))?;

    // Pre-TX S1/S2/S3 cross-project ownership gate (NEVER probes sibling repos inside write TX!)
    let mut pre_rejected: Vec<(usize, serde_json::Value)> = Vec::new();
    if let Some(pid) = pre_lease_pid.as_deref() {
        if !root_path.is_empty() && pid != ag_mem_types::GLOBAL_PROJECT_ID {
            let target_ctx = WorkspaceContext {
                project_id: pid.to_string(),
                slug: slug.to_string(),
                root_path: root_path.to_string(),
                ..WorkspaceContext::default()
            };
            for (idx, item) in upserts.iter().enumerate() {
                let text = format!("{}\n{}\n{}", item.title, item.summary, item.why_context);
                let verdict = evaluate_project_ownership(
                    &item.paths,
                    &item.symbols,
                    &text,
                    &target_ctx,
                    runtime,
                    policy,
                );
                match verdict {
                    OwnershipVerdict::MatchTarget => {}
                    OwnershipVerdict::UniqueForeign {
                        target,
                        signal,
                        reason,
                    } => {
                        pre_rejected.push((
                            idx,
                            serde_json::json!({
                                "title": item.title,
                                "code": "REJECTED_FOREIGN_PROJECT",
                                "signal": signal.as_str(),
                                "suggested_project_id": target.project_id,
                                "suggested_slug": target.slug,
                                "warnings": [format!("REJECTED_FOREIGN_PROJECT: {reason}")],
                            }),
                        ));
                    }
                    OwnershipVerdict::AmbiguousForeign {
                        candidates,
                        signal,
                        reason,
                    } => {
                        let cids: Vec<String> =
                            candidates.iter().map(|c| c.project_id.clone()).collect();
                        pre_rejected.push((
                            idx,
                            serde_json::json!({
                                "title": item.title,
                                "code": "REJECTED_FOREIGN_PROJECT",
                                "signal": signal.as_str(),
                                "candidates": cids,
                                "warnings": [format!("REJECTED_FOREIGN_PROJECT: {reason}")],
                            }),
                        ));
                    }
                    OwnershipVerdict::BlockedForeign {
                        blocked_paths,
                        reason,
                    } => {
                        pre_rejected.push((
                            idx,
                            serde_json::json!({
                                "title": item.title,
                                "code": "REJECTED_FOREIGN_PROJECT",
                                "blocked_paths": blocked_paths,
                                "warnings": [format!("REJECTED_FOREIGN_PROJECT: {reason}")],
                            }),
                        ));
                    }
                }
            }
        }
    }
    let pre_rejected_idxs: BTreeSet<usize> = pre_rejected.iter().map(|(i, _)| *i).collect();

    let mut scan_cache = AnchorScanCache::new();
    let out = vault.with_write_tx("gc_commit_batch", |v| {
        let lease_row: Option<(String, String, i64, String, i64, String, String)> = v
            .conn()
            .query_row(
                "SELECT project_id, status, expires_at, dispatch_run_id, batch_index, pre_gov_digest, evidence_ledger_json
                 FROM gc_leases WHERE lease_id = ?1",
                [lease_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
            )
            .optional()
            .map_err(|e| map_sqlite_err("commit_lease_sel", e))?;

        let (project_id, status, expires_at, dispatch_run_id, batch_index, pre_gov_digest, evidence_ledger_json) =
            lease_row.ok_or_else(|| {
                AppError::coded(
                    ErrorCode::InvalidLease,
                    format!("unknown lease_id: {lease_id}"),
                )
            })?;
        let ledger = EvidenceLedger::from_json(&evidence_ledger_json);
        if status != "active" {
            return Err(AppError::coded(
                ErrorCode::InvalidLease,
                format!("lease {lease_id} is not active (status={status})"),
            ));
        }
        if expires_at <= now {
            return Err(AppError::coded(
                ErrorCode::InvalidLease,
                format!("lease {lease_id} has expired"),
            ));
        }

        let vault_scope = if project_id == ag_mem_types::GLOBAL_PROJECT_ID {
            Scope::Global
        } else {
            Scope::Project
        };

        let mut cstmt = v
            .conn()
            .prepare(
                "SELECT DISTINCT conversation_id, scope_branch FROM wal_events WHERE lease_id = ?1",
            )
            .map_err(|e| map_sqlite_err("commit_convs_prep", e))?;
        let conv_rows = cstmt
            .query_map([lease_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| map_sqlite_err("commit_convs_q", e))?;
        let mut convs: Vec<(String, String)> = Vec::new();
        let mut distinct_branches: BTreeSet<String> = BTreeSet::new();
        for row in conv_rows {
            let (cid, br) = row.map_err(|e| map_sqlite_err("commit_convs_row", e))?;
            let norm_b = normalize_scope_branch(vault_scope, Some(&br), &br, default_branch);
            distinct_branches.insert(norm_b);
            convs.push((cid, br));
        }
        let inferred_branch = if distinct_branches.len() == 1 {
            distinct_branches
                .into_iter()
                .next()
                .unwrap_or_else(|| "*".to_string())
        } else {
            "*".to_string()
        };

        let mut written_ids = Vec::new();
        let mut rejected_items: Vec<serde_json::Value> =
            pre_rejected.iter().map(|(_, v)| v.clone()).collect();
        let mut warnings = Vec::new();
        let mut secret_blocked_count = 0i64;
        let mut evidence_rejected_count = 0i64;

        for (idx, item) in upserts.iter().enumerate() {
            if pre_rejected_idxs.contains(&idx) {
                continue;
            }
            let effective_branch = normalize_scope_branch(
                vault_scope,
                item.scope_branch.as_deref(),
                &inferred_branch,
                default_branch,
            );
            let req = RecordRequest {
                scope: vault_scope,
                kind: item.kind,
                status: item.status,
                pinned: false,
                origin: MemoryOrigin::GcFlash,
                title: item.title.clone(),
                summary: item.summary.clone(),
                why_context: item.why_context.clone(),
                body: item.body.clone(),
                search_aliases: item.search_aliases.clone(),
                paths: item.paths.clone(),
                symbols: item.symbols.clone(),
                tags: item.tags.clone(),
                importance: item.importance,
                confidence: item.confidence,
                supersedes_id: item.supersedes_id.clone(),
                scope_branch: Some(effective_branch),
                ..RecordRequest::default()
            };
            // Savepoint-isolated per-upsert: business errors roll back ONLY this item!
            let sp_name = format!("upsert_item_{idx}");
            match v.with_write_tx(&sp_name, |tx| {
                op_record_with_options(
                    tx,
                    &project_id,
                    root_path,
                    slug,
                    default_branch,
                    &req,
                    cfg,
                    rule_corpus.as_ref(),
                    true, // strict_dream!
                )
            }) {
                Ok(rec_out) => {
                    if rec_out.action == "rejected" {
                        let code = rec_out
                            .reject_code
                            .unwrap_or_else(|| "REJECTED".to_string());
                        rejected_items.push(serde_json::json!({
                            "item_index": idx,
                            "title": item.title,
                            "code": code,
                            "warnings": rec_out.warnings,
                            "candidates": rec_out.candidates,
                        }));
                        continue;
                    }
                    if !rec_out.memory_id.is_empty() {
                        written_ids.push(rec_out.memory_id.clone());
                        for w in rec_out.warnings {
                            warnings.push(format!("{}: {w}", rec_out.memory_id));
                        }
                    }
                }
                Err(err) => {
                    let code = err.code();
                    let is_business = matches!(
                        code,
                        ErrorCode::SecretBlocked
                            | ErrorCode::InvalidArgument
                            | ErrorCode::ConflictNotFound
                            | ErrorCode::PinnedImmutable
                            | ErrorCode::ConflictRevisionMismatch
                            | ErrorCode::ForbiddenWorkspace
                            | ErrorCode::CrossProjectMismatch
                    );
                    if is_business {
                        if code == ErrorCode::SecretBlocked {
                            secret_blocked_count += 1;
                        }
                        rejected_items.push(serde_json::json!({
                            "item_index": idx,
                            "title": item.title,
                            "code": code.as_str(),
                            "message": err.to_string(),
                        }));
                        continue;
                    }
                    return Err(err);
                }
            }
        }

        // Savepoint-isolated per-item `archive_ids`:
        // - `PinnedImmutable` (and pre-TX malformed non-`M-*` `InvalidArchiveId`) remain hard redlines
        //   that fail the entire batch.
        // - Valid-format `M-*` missing/already-archived/cross-project IDs roll back ONLY that item into `rejected_items`.
        let mut archived = Vec::new();
        for (idx, aid) in archive_ids.iter().enumerate() {
            let clean_aid = aid.trim();
            let sp_name = format!("archive_item_{idx}");
            match v.with_write_tx(&sp_name, |tx| op_archive(tx, &project_id, clean_aid)) {
                Ok(()) => {
                    archived.push(clean_aid.to_string());
                }
                Err(err) => {
                    let code = err.code();
                    if code == ErrorCode::PinnedImmutable {
                        return Err(err);
                    }
                    let is_business = matches!(
                        code,
                        ErrorCode::InvalidArgument
                            | ErrorCode::InvalidArchiveId
                            | ErrorCode::ConflictNotFound
                            | ErrorCode::ForbiddenWorkspace
                            | ErrorCode::CrossProjectMismatch
                    );
                    if is_business {
                        rejected_items.push(serde_json::json!({
                            "item_index": idx,
                            "kind": "archive",
                            "memory_id": clean_aid,
                            "code": code.as_str(),
                            "message": err.to_string(),
                        }));
                        continue;
                    }
                    return Err(err);
                }
            }
        }

        // Run CAS verifications BEFORE alias_patches so a single commit_dream batch can both
        // verify expected_revision (from prepare_dream) and append aliases to the same memory.
        // Enforces Evidence Ledger Gate on `SymbolModified` memories!
        let mut verified_ids = Vec::new();
        let mut verification_rejected = Vec::new();
        let mut ttl_progressed = false;
        for (idx, ver) in verifications.iter().enumerate() {
            let mid = ver.memory_id.trim();
            if mid.is_empty() {
                verification_rejected.push(serde_json::json!({
                    "memory_id": mid,
                    "code": ErrorCode::InvalidArgument.as_str(),
                    "message": "memory_id must be non-empty",
                }));
                continue;
            }
            let sp_name = format!("verify_item_{idx}");
            match v.with_write_tx(&sp_name, |tx| {
                // Live Evidence Ledger Gate: regardless of stale DB `drift_status`, whenever live
                // anchor verification finds modified precise symbols, EVERY modified anchor must be
                // covered by `full_anchors` or >=80% overlapping `read_code_slice` ranges.
                if let Some(mem) = tx.get_memory(mid)? {
                    if mem.memory.project_id == project_id && !root_path.is_empty() {
                        let anchors = tx.list_memory_anchors(mid).unwrap_or_default();
                        if !anchors.is_empty() {
                            let vrep = verify_memory_anchors_cached(root_path, &anchors, &mut scan_cache);
                            let mut missing_anchors: Vec<serde_json::Value> = Vec::new();
                            for me in &vrep.modified_entries {
                                if !me.anchor_kind.is_precise_symbol() {
                                    continue;
                                }
                                let s = me.live_line.max(1);
                                let e = me.end_line.max(s);
                                let cov = ledger.covers_anchor_detailed(
                                    &me.rel_path,
                                    &me.symbol_name,
                                    s,
                                    e,
                                );
                                if !cov.covered {
                                    let suggested_slice = cov.missing_ranges.first().map(|&(ms, me_l)| {
                                        serde_json::json!({
                                            "rel_path": me.rel_path,
                                            "start_line": ms,
                                            "max_lines": (me_l - ms + 1).clamp(20, 100),
                                        })
                                    });
                                    missing_anchors.push(serde_json::json!({
                                        "rel_path": me.rel_path,
                                        "symbol_name": me.symbol_name,
                                        "start_line": s,
                                        "end_line": e,
                                        "covered_lines": cov.covered_lines,
                                        "required_lines": cov.required_lines,
                                        "missing_ranges": cov.missing_ranges,
                                        "suggested_slice": suggested_slice,
                                    }));
                                }
                            }
                            if !missing_anchors.is_empty() {
                                return Err(AppError::coded(
                                    ErrorCode::VerificationEvidenceRequired,
                                    format!(
                                        "verification of {mid} requires full evidence or read_code_slice coverage for missing anchors: {}",
                                        serde_json::to_string(&missing_anchors).unwrap_or_default()
                                    ),
                                ));
                            }
                        }
                    }
                }
                op_verify_or_reanchor_in_tx_cached(
                    tx,
                    &project_id,
                    root_path,
                    mid,
                    Some(ver.expected_revision),
                    now,
                    &mut scan_cache,
                )
            }) {
                Ok(res) => {
                    if res.prev_drift_status == DriftStatus::UnverifiedTtl {
                        ttl_progressed = true;
                    }
                    verified_ids.push(mid.to_string());
                }
                Err(err) => {
                    if err.code() == ErrorCode::VerificationEvidenceRequired {
                        evidence_rejected_count += 1;
                    }
                    verification_rejected.push(serde_json::json!({
                        "memory_id": mid,
                        "code": err.code().as_str(),
                        "message": err.to_string(),
                    }));
                }
            }
        }

        let mut patched_aliases = Vec::new();
        for (idx, ap) in alias_patches.iter().enumerate() {
            let mid = ap.memory_id.trim();
            let add = ap.append_aliases.trim();
            if mid.is_empty() || add.is_empty() {
                continue;
            }
            if cfg.security.scrubbing_enabled {
                let findings = ag_mem_text::detect_secrets(add);
                if let Some(f) = findings.first() {
                    secret_blocked_count += 1;
                    let ctx = f.context_keyword.unwrap_or("none");
                    rejected_items.push(serde_json::json!({
                        "item_index": idx,
                        "kind": "alias_patch",
                        "memory_id": mid,
                        "code": ErrorCode::SecretBlocked.as_str(),
                        "message": format!(
                            "refusing secret in alias_patch for {mid} (tier={}, rule={}, context={ctx}, token_len={})",
                            f.tier, f.rule, f.token_len
                        ),
                    }));
                    continue;
                }
            }
            let Some(m) = v.get_memory(mid)? else {
                warnings.push(format!("ALIAS_PATCH_SKIPPED_MISSING:{mid}"));
                continue;
            };
            if m.memory.project_id != project_id
                || m.memory.pinned
                || m.memory.status != MemoryStatus::Active
            {
                warnings.push(format!("ALIAS_PATCH_REJECTED_GUARD:{mid}"));
                continue;
            }
            let merged = merge_alias_strings(&m.memory.search_aliases, add);
            if merged == m.memory.search_aliases {
                continue;
            }
            v.conn()
                .execute(
                    "UPDATE memories SET search_aliases = ?1, revision = revision + 1, updated_at = ?2 WHERE id = ?3 AND pinned = 0",
                    params![merged, now, mid],
                )
                .map_err(|e| map_sqlite_err("gc_alias_patch", e))?;
            v.upsert_search_index_row(
                m.memory.doc_id,
                &m.memory.id,
                &m.memory.title,
                &m.memory.summary,
                &m.memory.why_context,
                &m.memory.body,
                &merged,
                &m.memory.paths,
                &m.memory.symbols,
                &m.memory.tags,
            )?;
            patched_aliases.push(mid.to_string());
        }
        if !patched_aliases.is_empty() {
            v.bump_index_epoch(false)?;
        }

        let mut merged_low_risk = Vec::new();
        for lm in low_risk_merges {
            let kid = lm.keep_id.trim();
            let aid = lm.archive_id.trim();
            if kid.is_empty() || aid.is_empty() || kid == aid {
                warnings.push(format!("LOW_RISK_MERGE_REJECTED_IDS:{kid}/{aid}"));
                continue;
            }
            let (Some(keep), Some(arch)) = (v.get_memory(kid)?, v.get_memory(aid)?) else {
                warnings.push(format!("LOW_RISK_MERGE_REJECTED_MISSING:{kid}/{aid}"));
                continue;
            };
            if keep.memory.project_id != project_id
                || arch.memory.project_id != project_id
                || keep.memory.status != MemoryStatus::Active
                || arch.memory.status != MemoryStatus::Active
                || keep.memory.pinned
                || arch.memory.pinned
                || keep.memory.kind != arch.memory.kind
                || arch.memory.importance > 4
            {
                warnings.push(format!("LOW_RISK_MERGE_REJECTED_GUARD:{kid}/{aid}"));
                continue;
            }
            let sig_k = decode_dedup_sig_blob(&build_dedup_sig_blob(
                &keep.memory.title,
                &keep.memory.summary,
                &keep.memory.symbols,
                &keep.memory.paths,
            ));
            let sig_a = decode_dedup_sig_blob(&build_dedup_sig_blob(
                &arch.memory.title,
                &arch.memory.summary,
                &arch.memory.symbols,
                &arch.memory.paths,
            ));
            let sim_ok = evaluate_audit_pair_similarity(
                keep.memory.kind,
                &keep.memory.body,
                &keep.memory.paths,
                &keep.memory.module_scope,
                &sig_k,
                arch.memory.kind,
                &arch.memory.body,
                &arch.memory.paths,
                &arch.memory.module_scope,
                &sig_a,
                0.72,
            )
            .is_some();
            if !sim_ok {
                warnings.push(format!("LOW_RISK_MERGE_REJECTED_SIM:{kid}/{aid}"));
                continue;
            }
            if !lm.append_aliases.trim().is_empty() && cfg.security.scrubbing_enabled {
                let findings = ag_mem_text::detect_secrets(&lm.append_aliases);
                if let Some(f) = findings.first() {
                    secret_blocked_count += 1;
                    let ctx = f.context_keyword.unwrap_or("none");
                    rejected_items.push(serde_json::json!({
                        "kind": "low_risk_merge",
                        "keep_id": kid,
                        "archive_id": aid,
                        "code": ErrorCode::SecretBlocked.as_str(),
                        "message": format!(
                            "refusing secret in low_risk_merge aliases for {kid} (tier={}, rule={}, context={ctx}, token_len={})",
                            f.tier, f.rule, f.token_len
                        ),
                    }));
                    continue;
                }
            }
            let merged_aliases = merge_alias_strings(
                &merge_alias_strings(&keep.memory.search_aliases, &arch.memory.search_aliases),
                &lm.append_aliases,
            );
            v.conn()
                .execute(
                    "UPDATE memories SET search_aliases = ?1, revision = revision + 1, updated_at = ?2 WHERE id = ?3 AND pinned = 0",
                    params![merged_aliases, now, kid],
                )
                .map_err(|e| map_sqlite_err("gc_low_risk_keep_upd", e))?;
            v.upsert_search_index_row(
                keep.memory.doc_id,
                &keep.memory.id,
                &keep.memory.title,
                &keep.memory.summary,
                &keep.memory.why_context,
                &keep.memory.body,
                &merged_aliases,
                &keep.memory.paths,
                &keep.memory.symbols,
                &keep.memory.tags,
            )?;
            op_archive(v, &project_id, aid)?;
            merged_low_risk.push(format!("{kid}<-{aid}"));
        }

        let distilled = v
            .conn()
            .execute(
                "UPDATE wal_events SET processed_state = 'distilled' WHERE lease_id = ?1 AND processed_state = 'leased'",
                [lease_id],
            )
            .map_err(|e| map_sqlite_err("commit_wal_upd", e))?;
        v.conn()
            .execute(
                "UPDATE gc_leases SET status = 'committed', committed_at = ?2 WHERE lease_id = ?1",
                params![lease_id, now],
            )
            .map_err(|e| map_sqlite_err("commit_lease_upd", e))?;

        for (cid, br) in convs {
            let _ = v.recompute_wal_episode_in_tx(&project_id, &cid, &br, false, false, now);
        }
        Ok(CommitBatchTxOut {
            project_id,
            dispatch_run_id,
            batch_index,
            pre_gov_digest,
            written_ids,
            rejected_items,
            archived,
            patched_aliases,
            merged_low_risk,
            verified_ids,
            verification_rejected,
            ttl_progressed,
            warnings,
            distilled_count: distilled,
            secret_blocked_count,
            evidence_rejected_count,
        })
    })?;

    let (pending_wal_remaining, oldest_pending) = vault.pending_wal_stats(&out.project_id)?;
    let mut remaining_raw = load_pending_wal_events(vault, &out.project_id, 1000)?;
    if let (Some(lay), Some(rt)) = (layout, runtime) {
        let skip_split = split_conv_ids_for_project(lay, rt, policy, &out.project_id);
        if !skip_split.is_empty() {
            remaining_raw.retain(|e| !skip_split.contains(&e.conversation_id));
        }
    }
    let remaining_part = partition_pending_wal_sessions(remaining_raw, cfg, now, false);
    let eligible_sessions_remaining = remaining_part.eligible.len();
    let eligible_pending_wal_remaining: usize = remaining_part
        .eligible
        .iter()
        .map(|(_, _, evs)| evs.len())
        .sum();

    let last_audit_at = runtime
        .and_then(|rt| rt.get_gc_state(&out.project_id).ok())
        .map(|s| s.last_audit_at)
        .unwrap_or(0);
    let post_plan = plan_project_dream_work_with_options(
        vault,
        &out.project_id,
        root_path,
        cfg,
        last_audit_at,
        now,
        PlanWorkOptions {
            include_piggyback: false,
        },
        &mut scan_cache,
    )?;

    let any_batch_mutation = !out.written_ids.is_empty()
        || !out.archived.is_empty()
        || !out.patched_aliases.is_empty()
        || !out.merged_low_risk.is_empty()
        || !out.verified_ids.is_empty();
    // Batch-level progress requires real mutations AND (when root readable + pre digest exists) digest change!
    let batch_gov_progressed = any_batch_mutation
        && (if !out.pre_gov_digest.is_empty() && post_plan.root_readable {
            post_plan.gov_work_digest != out.pre_gov_digest
        } else {
            true
        });

    let max_batches = cfg.gc.max_batches_per_run.max(1);
    let batch_budget_reached =
        !out.dispatch_run_id.is_empty() && out.batch_index.max(0) as usize >= max_batches;
    let stop_reason = if final_batch {
        "client_final_batch"
    } else if eligible_sessions_remaining == 0 && post_plan.triggerable_tasks.is_empty() {
        "work_exhausted"
    } else if eligible_sessions_remaining == 0 && !batch_gov_progressed && out.distilled_count == 0 {
        "no_progress"
    } else if batch_budget_reached {
        "batch_budget_reached"
    } else {
        "more_work"
    };

    // Single authoritative termination invariant:
    // `should_settle = stop_reason != "more_work"` and `has_more_batches = !should_settle`.
    let should_settle = stop_reason != "more_work";
    let has_more_batches = !should_settle;

    if let Some(tel) = telemetry {
        TelemetryStore::record_gc_run_batch_best_effort(
            tel.db_path,
            tel.cfg,
            &out.dispatch_run_id,
            out.distilled_count as i64,
            out.written_ids.len() as i64,
            out.verified_ids.len() as i64,
            out.rejected_items.len() as i64,
            out.verification_rejected.len() as i64,
            &post_plan.gov_work_digest,
        );
        if out.secret_blocked_count > 0 {
            TelemetryStore::log_tool_metric_best_effort(
                tel.db_path,
                tel.cfg,
                &out.project_id,
                slug,
                tel.conv_hash,
                "secret_blocked",
                &serde_json::json!({
                    "lease_id": lease_id,
                    "dispatch_run_id": out.dispatch_run_id,
                    "count": out.secret_blocked_count,
                }),
            );
        }
        if out.evidence_rejected_count > 0 {
            TelemetryStore::log_tool_metric_best_effort(
                tel.db_path,
                tel.cfg,
                &out.project_id,
                slug,
                tel.conv_hash,
                "verification_evidence_rejected",
                &serde_json::json!({
                    "lease_id": lease_id,
                    "dispatch_run_id": out.dispatch_run_id,
                    "count": out.evidence_rejected_count,
                }),
            );
        }
    }

    let mut settle_outcome: Option<SettleOutcome> = None;
    if let Some(rt) = runtime {
        let _ = rt.update_project_pending_stats(
            &out.project_id,
            pending_wal_remaining,
            oldest_pending,
            now,
        );
        if should_settle {
            if let Ok(so) = settle_dispatch_run_with_plan(
                rt,
                vault,
                &out.project_id,
                root_path,
                &out.dispatch_run_id,
                SettleTrigger::CommitFinal {
                    distilled_events: out.distilled_count,
                    governance_progressed: batch_gov_progressed,
                    ttl_progressed: out.ttl_progressed,
                    verification_rejected_count: out.verification_rejected.len(),
                },
                cfg,
                now,
                Some(&post_plan),
                telemetry.map(|t| (t.db_path, t.cfg)),
            ) {
                settle_outcome = Some(so);
            }
        }
    }
    if should_settle {
        let _ = vault.checkpoint_wal_truncate();
    }

    Ok(serde_json::json!({
        "lease_id": lease_id,
        "dispatch_run_id": out.dispatch_run_id,
        "batch_index": out.batch_index,
        "max_batches": max_batches,
        "stop_reason": stop_reason,
        "distilled_events": out.distilled_count,
        "pending_wal_remaining": pending_wal_remaining,
        "eligible_pending_wal_remaining": eligible_pending_wal_remaining,
        "eligible_sessions_remaining": eligible_sessions_remaining,
        "remaining_triggerable_tasks": post_plan.triggerable_tasks.len(),
        "has_more_batches": has_more_batches,
        "gov_work_digest": post_plan.gov_work_digest,
        "settle_outcome": settle_outcome,
        "written_ids": out.written_ids,
        "rejected_items": out.rejected_items,
        "archived_ids": out.archived,
        "patched_aliases": out.patched_aliases,
        "merged_low_risk": out.merged_low_risk,
        "verified_ids": out.verified_ids,
        "verification_rejected": out.verification_rejected,
        "secret_blocked_count": out.secret_blocked_count,
        "evidence_rejected_count": out.evidence_rejected_count,
        "warnings": out.warnings,
    }))
}
