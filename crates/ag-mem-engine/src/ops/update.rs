use super::target::{clean_paths, merge_alias_strings, validate_no_secrets};
use super::UpdatePatch;
use ag_mem_store::{compute_verified_binding, map_sqlite_err, VaultStore};
use ag_mem_text::scrub_text;
use ag_mem_types::{
    now_ts, AppError, AppResult, Config, ErrorCode, FeedbackVerdict, MemoryFull, MemoryStatus,
    Scope,
};
use rusqlite::{params, OptionalExtension};

pub(super) fn load_owned_memory(
    vault: &VaultStore,
    project_id: &str,
    memory_id: &str,
) -> AppResult<MemoryFull> {
    let existing = vault.get_memory(memory_id)?.ok_or_else(|| {
        AppError::coded(
            ErrorCode::InvalidArchiveId,
            format!("memory not found: {memory_id}"),
        )
    })?;
    if !project_id.is_empty() && existing.memory.project_id != project_id {
        return Err(AppError::coded(
            ErrorCode::ForbiddenWorkspace,
            format!(
                "memory {memory_id} belongs to project '{}', not '{}'",
                existing.memory.project_id, project_id
            ),
        ));
    }
    Ok(existing)
}

pub(super) fn op_update_in_tx(
    vault: &VaultStore,
    project_id: &str,
    root_path: &str,
    memory_id: &str,
    patch: &UpdatePatch,
    cfg: &Config,
) -> AppResult<MemoryFull> {
    let existing = load_owned_memory(vault, project_id, memory_id)?;
    if existing.memory.pinned && !ag_mem_store::is_pin_admin_active() {
        return Err(AppError::coded(
            ErrorCode::PinnedImmutable,
            format!("cannot update pinned memory {memory_id} outside human CLI"),
        ));
    }

    let new_title = patch
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| ag_mem_text::clip_utf8_safe(s, 140))
        .unwrap_or_else(|| existing.memory.title.clone());
    let new_summary = patch
        .summary
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| ag_mem_text::clip_utf8_safe(s, 360))
        .unwrap_or_else(|| existing.memory.summary.clone());
    let new_why = patch
        .why_context
        .as_deref()
        .map(|s| ag_mem_text::clip_utf8_safe(s.trim(), 1200))
        .unwrap_or_else(|| existing.memory.why_context.clone());

    let mut new_body = patch
        .body
        .as_deref()
        .map(|s| ag_mem_text::clip_utf8_safe(s.trim(), 4000))
        .unwrap_or_else(|| existing.memory.body.clone());
    if let Some(ref extra) = patch.append_body {
        let et = extra.trim();
        if !et.is_empty() {
            new_body = if new_body.is_empty() {
                ag_mem_text::clip_utf8_safe(et, 4000)
            } else {
                ag_mem_text::clip_utf8_safe(&format!("{new_body}\n{et}"), 4000)
            };
        }
    }

    let mut new_aliases = patch
        .search_aliases
        .as_deref()
        .map(|s| ag_mem_text::clip_utf8_safe(s.trim(), 400))
        .unwrap_or_else(|| existing.memory.search_aliases.clone());
    if let Some(ref add_a) = patch.append_aliases {
        if !add_a.trim().is_empty() {
            new_aliases = merge_alias_strings(&new_aliases, add_a);
        }
    }

    validate_no_secrets(
        &[
            ("title", &new_title),
            ("summary", &new_summary),
            ("why_context", &new_why),
            ("body", &new_body),
            ("search_aliases", &new_aliases),
        ],
        cfg.security.scrubbing_enabled,
    )?;

    let new_paths = match &patch.paths {
        Some(ps) => clean_paths(ps, Some(root_path), existing.memory.scope),
        None => existing.memory.paths.clone(),
    };
    let new_syms = patch
        .symbols
        .clone()
        .unwrap_or_else(|| existing.memory.symbols.clone());
    let new_tags = patch
        .tags
        .clone()
        .unwrap_or_else(|| existing.memory.tags.clone());
    let new_imp = patch
        .importance
        .unwrap_or(existing.memory.importance)
        .clamp(1, 5);
    let new_hash =
        VaultStore::compute_content_hash(existing.memory.kind, &new_title, &new_summary, &new_body);
    let now = now_ts();

    if existing.memory.status == MemoryStatus::Active {
        let collision: Option<String> = vault
            .conn()
            .query_row(
                "SELECT id FROM memories
                 WHERE project_id = ?1 AND scope_branch = ?2 AND content_hash = ?3
                   AND status = 'active' AND id != ?4 LIMIT 1",
                params![
                    existing.memory.project_id,
                    existing.memory.scope_branch,
                    new_hash,
                    memory_id
                ],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_err("op_update_hash_check", e))?;
        if let Some(other_id) = collision {
            return Err(AppError::invalid(format!(
                "update would duplicate existing active memory '{other_id}' (same content_hash on branch '{}')",
                existing.memory.scope_branch
            )));
        }
    }

    vault
        .conn()
        .execute(
            "UPDATE memories SET
                title = ?1, summary = ?2, why_context = ?3, body = ?4, search_aliases = ?5,
                paths_json = ?6, symbols_json = ?7, tags_json = ?8, importance = ?9,
                content_hash = ?10, updated_at = ?11
             WHERE id = ?12",
            params![
                new_title,
                new_summary,
                new_why,
                new_body,
                new_aliases,
                serde_json::to_string(&new_paths)?,
                serde_json::to_string(&new_syms)?,
                serde_json::to_string(&new_tags)?,
                new_imp,
                new_hash,
                now,
                memory_id,
            ],
        )
        .map_err(|e| map_sqlite_err("op_update_mem", e))?;

    if patch.verify_ok || patch.paths.is_some() {
        let binding = if existing.memory.scope == Scope::Project && !new_paths.is_empty() {
            compute_verified_binding(root_path, &new_paths)
        } else {
            String::new()
        };
        vault
            .conn()
            .execute(
                "UPDATE memory_state
                 SET drift_status = 'ok', drifted_since = 0, verified_at = ?1, verified_binding = ?2
                 WHERE memory_id = ?3",
                params![now, binding, memory_id],
            )
            .map_err(|e| map_sqlite_err("op_update_state", e))?;
    }

    if existing.memory.status == MemoryStatus::Active {
        vault.upsert_search_index_row(
            existing.memory.doc_id,
            memory_id,
            &new_title,
            &new_summary,
            &new_why,
            &new_body,
            &new_aliases,
            &new_paths,
            &new_syms,
            &new_tags,
        )?;
    }

    vault
        .get_memory(memory_id)?
        .ok_or_else(|| AppError::coded(ErrorCode::IndexIntegrityError, "updated memory vanished"))
}

/// Incremental patch update supporting `append_body`, `append_aliases`, `search_aliases`, `verify_ok`.
pub fn op_update(
    vault: &VaultStore,
    project_id: &str,
    root_path: &str,
    memory_id: &str,
    patch: &UpdatePatch,
    cfg: &Config,
) -> AppResult<MemoryFull> {
    vault.with_write_tx("op_update", |v| {
        op_update_in_tx(v, project_id, root_path, memory_id, patch, cfg)
    })
}

pub fn op_archive(vault: &VaultStore, project_id: &str, memory_id: &str) -> AppResult<()> {
    vault.with_write_tx("op_archive", |v| {
        let existing = load_owned_memory(v, project_id, memory_id)?;
        if existing.memory.pinned && !ag_mem_store::is_pin_admin_active() {
            return Err(AppError::coded(
                ErrorCode::PinnedImmutable,
                format!("cannot archive pinned memory {memory_id}"),
            ));
        }
        let now = now_ts();
        v.conn()
            .execute(
                "UPDATE memories SET status = 'archived', updated_at = ?1 WHERE id = ?2",
                params![now, memory_id],
            )
            .map_err(|e| map_sqlite_err("op_archive", e))?;
        Ok(())
    })
}

pub fn op_propose_pin(
    vault: &VaultStore,
    project_id: &str,
    memory_id: &str,
    reason: &str,
) -> AppResult<()> {
    vault.with_write_tx("op_propose_pin", |v| {
        let existing = load_owned_memory(v, project_id, memory_id)?;
        if existing.memory.pinned {
            return Err(AppError::invalid(format!(
                "memory {memory_id} is already pinned"
            )));
        }
        let now = now_ts();
        let clean_reason = scrub_text(reason, 300);
        v.conn()
            .execute(
                "UPDATE memory_state SET pin_proposed_at = ?1, pin_proposal_reason = ?2 WHERE memory_id = ?3",
                params![now, clean_reason, memory_id],
            )
            .map_err(|e| map_sqlite_err("op_propose_pin", e))?;
        Ok(())
    })
}

pub fn op_feedback(
    vault: &VaultStore,
    project_id: &str,
    memory_id: &str,
    verdict: FeedbackVerdict,
) -> AppResult<()> {
    vault.with_write_tx("op_feedback", |v| {
        let _ = load_owned_memory(v, project_id, memory_id)?;
        let now = now_ts();
        let sql = match verdict {
            FeedbackVerdict::Useful => {
                "UPDATE memory_state SET useful_count = useful_count + 1, last_feedback_at = ?1 WHERE memory_id = ?2"
            }
            FeedbackVerdict::Irrelevant | FeedbackVerdict::Outdated => {
                "UPDATE memory_state SET dismissed_count = dismissed_count + 1, last_feedback_at = ?1 WHERE memory_id = ?2"
            }
        };
        v.conn()
            .execute(sql, params![now, memory_id])
            .map_err(|e| map_sqlite_err("op_feedback", e))?;
        Ok(())
    })
}
