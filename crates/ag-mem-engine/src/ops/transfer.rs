use super::update::load_owned_memory;
use super::write::op_record_with_options;
use super::RecordRequest;
use ag_mem_store::{map_sqlite_err, OpenProfile, RuntimeStore, TelemetryStore, VaultStore, WorkspacePolicy};
use ag_mem_text::RuleCorpus;
use ag_mem_types::{
    now_ts, AppError, AppResult, Config, DataLayout, ErrorCode, MemoryStatus, Scope,
    GLOBAL_PROJECT_ID,
};
use rusqlite::params;
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct TransferOutcome {
    /// `"transferred" | "reconcile_required" | "rejected"`
    pub action: String,
    pub src_project_id: String,
    pub dst_project_id: String,
    pub old_memory_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_memory_id: Option<String>,
    pub warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reconcile_token: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reject_code: Option<String>,
}

/// Cross-project memory transfer (two-phase: create in destination B first, then archive in source A).
/// Never exposes silent overwrite or unverified pinned transfers:
/// - `pinned = true` memories require `keep_pin == true && ag_mem_store::is_pin_admin_active()`.
/// - `reconcile_required` / `rejected` leave source A completely untouched.
/// - `Active` and `ColdArchived` sources are accepted; `Archived`, `Superseded`, and `Conflict` are rejected.
/// - Callers holding vault locks in concurrent processes (MCP) must acquire both locks in sorted order.
#[allow(clippy::too_many_arguments)]
pub fn op_transfer_memory(
    layout: &DataLayout,
    src_project_id: &str,
    dst_project_id: &str,
    memory_id: &str,
    keep_pin: bool,
    policy: &WorkspacePolicy,
    cfg: &Config,
    conv_hash: &str,
) -> AppResult<TransferOutcome> {
    let src_pid = src_project_id.trim();
    let dst_pid = dst_project_id.trim();
    let mid = memory_id.trim();

    if src_pid.is_empty() || dst_pid.is_empty() || mid.is_empty() {
        return Err(AppError::invalid(
            "src_project_id, dst_project_id, and memory_id must be non-empty",
        ));
    }
    if src_pid == dst_pid {
        return Err(AppError::invalid(format!(
            "source and destination project are identical: '{src_pid}'"
        )));
    }
    if src_pid == GLOBAL_PROJECT_ID || dst_pid == GLOBAL_PROJECT_ID {
        return Err(AppError::invalid(
            "op_transfer_memory does not support transferring to/from __global__",
        ));
    }

    let rt = RuntimeStore::open_with_profile_ro(&layout.runtime_db(), OpenProfile::AdminRo)?
        .ok_or_else(|| AppError::invalid("runtime.db not found"))?;
    let src_proj = rt
        .get_project_by_id(src_pid)?
        .ok_or_else(|| AppError::invalid(format!("source project not found: {src_pid}")))?;
    let dst_proj = rt
        .get_project_by_id(dst_pid)?
        .ok_or_else(|| AppError::invalid(format!("destination project not found: {dst_pid}")))?;

    policy.check_path(&src_proj.root_path)?;
    policy.check_path(&dst_proj.root_path)?;

    let src_vp = layout.vaults_dir().join(&src_proj.vault_file);
    let dst_vp = layout.vaults_dir().join(&dst_proj.vault_file);
    let src_vault = VaultStore::open_with_profile_rw(&src_vp, OpenProfile::McpRw)?;
    let dst_vault = VaultStore::open_with_profile_rw(&dst_vp, OpenProfile::McpRw)?;

    let existing = load_owned_memory(&src_vault, src_pid, mid)?;
    if !matches!(
        existing.memory.status,
        MemoryStatus::Active | MemoryStatus::ColdArchived
    ) {
        return Err(AppError::invalid(format!(
            "only active or cold_archived memories can be transferred; '{mid}' is '{}'",
            existing.memory.status.as_str()
        )));
    }

    let has_open_conflict: bool = src_vault
        .conn()
        .query_row(
            "SELECT 1 FROM memories WHERE project_id = ?1 AND supersedes_id = ?2 AND status = 'conflict' LIMIT 1",
            params![src_pid, mid],
            |_| Ok(1i64),
        )
        .is_ok();
    if has_open_conflict {
        return Err(AppError::invalid(format!(
            "cannot transfer memory '{mid}' while unresolved conflict records reference it"
        )));
    }

    if existing.memory.pinned && !(keep_pin && ag_mem_store::is_pin_admin_active()) {
        return Err(AppError::coded(
            ErrorCode::PinnedImmutable,
            format!(
                "cannot transfer pinned memory '{mid}' without verified human CLI --keep-pin"
            ),
        ));
    }

    let preserve_pin = existing.memory.pinned && keep_pin;
    let corpus = if !dst_proj.root_path.is_empty() {
        Some(RuleCorpus::load_default(Some(Path::new(&dst_proj.root_path))))
    } else {
        Some(RuleCorpus::load_default(None))
    };
    let req = RecordRequest {
        scope: Scope::Project,
        kind: existing.memory.kind,
        status: MemoryStatus::Active,
        pinned: preserve_pin,
        origin: existing.memory.origin,
        title: existing.memory.title.clone(),
        summary: existing.memory.summary.clone(),
        why_context: existing.memory.why_context.clone(),
        body: existing.memory.body.clone(),
        search_aliases: existing.memory.search_aliases.clone(),
        paths: existing.memory.paths.clone(),
        symbols: existing.memory.symbols.clone(),
        tags: existing.memory.tags.clone(),
        importance: existing.memory.importance,
        confidence: existing.memory.confidence,
        supersedes_id: None,
        scope_branch: Some(existing.memory.scope_branch.clone()),
        reconcile_mode: None,
        target_id: None,
        expected_revision: None,
        reconcile_token: None,
        distinct_reason: Some(format!("transferred_from:{src_pid}:{mid}")),
    };

    // Step 1: Create in destination project B (strict_dream = false so Active/GcFlash/ColdArchived work uniformly)
    let out = op_record_with_options(
        &dst_vault,
        dst_pid,
        &dst_proj.root_path,
        &dst_proj.slug,
        &dst_proj.default_branch,
        &req,
        cfg,
        corpus.as_ref(),
        false,
    )?;

    if out.action != "created" {
        let normalized_action = match out.action.as_str() {
            "reconcile_required" | "reconcile_aborted_duplicate_retry" => "reconcile_required",
            "rejected" => "rejected",
            _ => "rejected",
        };
        let reject_code = out.reject_code.or_else(|| {
            (out.action == "duplicate_exact").then(|| "DUPLICATE_EXACT".to_string())
        });
        return Ok(TransferOutcome {
            action: normalized_action.to_string(),
            src_project_id: src_pid.to_string(),
            dst_project_id: dst_pid.to_string(),
            old_memory_id: mid.to_string(),
            new_memory_id: (!out.memory_id.is_empty()).then_some(out.memory_id),
            warnings: out.warnings,
            reconcile_token: out.reconcile_token,
            candidates: out.candidates,
            reject_code,
        });
    }

    let new_id = out.memory_id.clone();

    // Copy usage/feedback counters into destination B
    dst_vault.with_write_tx("transfer_copy_state", |v| {
        v.conn()
            .execute(
                "UPDATE memory_state
                 SET hit_count = ?1, useful_count = ?2, dismissed_count = ?3,
                     last_hit_at = ?4, last_feedback_at = ?5
                 WHERE memory_id = ?6",
                params![
                    existing.state.hit_count,
                    existing.state.useful_count,
                    existing.state.dismissed_count,
                    existing.state.last_hit_at,
                    existing.state.last_feedback_at,
                    new_id,
                ],
            )
            .map_err(|e| map_sqlite_err("transfer_copy_state", e))?;
        v.bump_index_epoch(false)?;
        Ok(())
    })?;

    // Step 2: Archive source memory in project A with provenance marker.
    // On failure, compensate Step 1 by archiving the newly created destination memory so
    // both vaults do not end up with duplicate active copies.
    let now = now_ts();
    let dst_marker = format!("transferred_to:{dst_pid}:{new_id}");
    let step2_res = src_vault.with_write_tx("transfer_archive_src", |v| {
        v.conn()
            .execute(
                "UPDATE memories
                 SET status = 'archived', valid_until = ?1, distinct_reason = ?2,
                     revision = revision + 1, updated_at = ?1
                 WHERE id = ?3 AND project_id = ?4",
                params![now, dst_marker, mid, src_pid],
            )
            .map_err(|e| map_sqlite_err("transfer_archive_src", e))?;
        v.bump_index_epoch(false)?;
        Ok(())
    });
    if let Err(step2_err) = step2_res {
        let comp_reason = format!("transfer_rollback:{src_pid}:{mid}");
        let _ = dst_vault.with_write_tx("transfer_compensate_dst", |v| {
            v.conn()
                .execute(
                    "UPDATE memories
                     SET status = 'archived', valid_until = ?1, distinct_reason = ?2,
                         revision = revision + 1, updated_at = ?1
                     WHERE id = ?3 AND project_id = ?4 AND status = 'active'",
                    params![now, comp_reason, new_id, dst_pid],
                )
                .map_err(|e| map_sqlite_err("transfer_compensate_dst", e))?;
            v.bump_index_epoch(preserve_pin)?;
            Ok(())
        });
        return Err(step2_err);
    }

    TelemetryStore::log_tool_metric_best_effort(
        &layout.telemetry_db(),
        &cfg.telemetry,
        dst_pid,
        &dst_proj.slug,
        conv_hash,
        "memory_transferred",
        &serde_json::json!({
            "src_project_id": src_pid,
            "dst_project_id": dst_pid,
            "old_memory_id": mid,
            "new_memory_id": new_id,
            "dst_action": out.action,
            "kept_pin": preserve_pin,
        }),
    );

    Ok(TransferOutcome {
        action: "transferred".to_string(),
        src_project_id: src_pid.to_string(),
        dst_project_id: dst_pid.to_string(),
        old_memory_id: mid.to_string(),
        new_memory_id: Some(new_id),
        warnings: out.warnings,
        reconcile_token: None,
        candidates: Vec::new(),
        reject_code: None,
    })
}
