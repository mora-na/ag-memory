use super::target::{clean_paths, merge_alias_strings, validate_no_secrets};
use super::UpdatePatch;
use ag_mem_store::{
    build_memory_anchors, map_sqlite_err, verify_memory_anchors, VaultStore,
};
use ag_mem_text::{assign_module_scopes, clip_utf8_safe, scrub_text};
use ag_mem_types::{
    now_ts, AppError, AppResult, Config, DriftStatus, ErrorCode, FeedbackVerdict, MemoryFull,
    MemoryStatus, Scope,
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
    if let Some(exp_rev) = patch.expected_revision {
        if existing.memory.revision != exp_rev {
            return Err(AppError::coded(
                ErrorCode::ConflictRevisionMismatch,
                format!(
                    "revision mismatch for {memory_id}: expected {exp_rev}, actual {}",
                    existing.memory.revision
                ),
            ));
        }
    }

    let new_title = patch
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| clip_utf8_safe(s, 140))
        .unwrap_or_else(|| existing.memory.title.clone());
    let new_summary = patch
        .summary
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| clip_utf8_safe(s, 360))
        .unwrap_or_else(|| existing.memory.summary.clone());
    let new_why = patch
        .why_context
        .as_deref()
        .map(|s| clip_utf8_safe(s.trim(), 1200))
        .unwrap_or_else(|| existing.memory.why_context.clone());

    let mut new_body = patch
        .body
        .as_deref()
        .map(|s| clip_utf8_safe(s.trim(), 4000))
        .unwrap_or_else(|| existing.memory.body.clone());
    if let Some(ref extra) = patch.append_body {
        let et = extra.trim();
        if !et.is_empty() {
            new_body = if new_body.is_empty() {
                clip_utf8_safe(et, 4000)
            } else {
                clip_utf8_safe(&format!("{new_body}\n{et}"), 4000)
            };
        }
    }

    let mut new_aliases = patch
        .search_aliases
        .as_deref()
        .map(|s| clip_utf8_safe(s.trim(), 400))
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
    let mod_assign = assign_module_scopes(existing.memory.scope == Scope::Global, &new_paths);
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

    let updated_rows = if let Some(exp_rev) = patch.expected_revision {
        vault.conn().execute(
            "UPDATE memories SET
                title = ?1, summary = ?2, why_context = ?3, body = ?4, search_aliases = ?5,
                paths_json = ?6, symbols_json = ?7, tags_json = ?8, importance = ?9,
                module_scope = ?10, content_hash = ?11, revision = revision + 1, updated_at = ?12
             WHERE id = ?13 AND revision = ?14",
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
                mod_assign.primary,
                new_hash,
                now,
                memory_id,
                exp_rev,
            ],
        )
    } else {
        vault.conn().execute(
            "UPDATE memories SET
                title = ?1, summary = ?2, why_context = ?3, body = ?4, search_aliases = ?5,
                paths_json = ?6, symbols_json = ?7, tags_json = ?8, importance = ?9,
                module_scope = ?10, content_hash = ?11, revision = revision + 1, updated_at = ?12
             WHERE id = ?13",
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
                mod_assign.primary,
                new_hash,
                now,
                memory_id,
            ],
        )
    }
    .map_err(|e| map_sqlite_err("op_update_mem", e))?;

    if updated_rows == 0 {
        return Err(AppError::coded(
            ErrorCode::ConflictRevisionMismatch,
            format!("CAS update failed for {memory_id}"),
        ));
    }

    if patch.paths.is_some() {
        vault.replace_memory_scopes(memory_id, &mod_assign.scopes)?;
    }

    // Live anchor check — NEVER blindly wash drift to ok!
    if patch.verify_ok || patch.paths.is_some() || patch.symbols.is_some() {
        if existing.memory.scope == Scope::Project && !new_paths.is_empty() && !root_path.is_empty()
        {
            if patch.paths.is_some() || patch.symbols.is_some() {
                let built = build_memory_anchors(memory_id, root_path, &new_paths, &new_syms);
                vault.replace_memory_anchors(memory_id, &built.anchors)?;
                let report = verify_memory_anchors(root_path, &built.anchors);
                let drifted_since = if report.drift_status == DriftStatus::Ok {
                    0
                } else if existing.state.drifted_since > 0 {
                    existing.state.drifted_since
                } else {
                    now
                };
                vault
                    .conn()
                    .execute(
                        "UPDATE memory_state
                         SET drift_status = ?1, drifted_since = ?2, verified_at = ?3
                         WHERE memory_id = ?4",
                        params![report.drift_status.as_str(), drifted_since, now, memory_id],
                    )
                    .map_err(|e| map_sqlite_err("op_update_state_rebuilt", e))?;
            } else {
                // verify_ok=true without changing paths/symbols: check existing anchors live!
                let anchors = vault.list_memory_anchors(memory_id)?;
                if anchors.is_empty() {
                    let built = build_memory_anchors(memory_id, root_path, &new_paths, &new_syms);
                    vault.replace_memory_anchors(memory_id, &built.anchors)?;
                    let report = verify_memory_anchors(root_path, &built.anchors);
                    let drifted_since = if report.drift_status == DriftStatus::Ok { 0 } else { now };
                    vault.conn().execute(
                        "UPDATE memory_state SET drift_status = ?1, drifted_since = ?2, verified_at = ?3 WHERE memory_id = ?4",
                        params![report.drift_status.as_str(), drifted_since, now, memory_id],
                    ).map_err(|e| map_sqlite_err("op_update_state_verify_new", e))?;
                } else {
                    let report = verify_memory_anchors(root_path, &anchors);
                    if report.drift_status != DriftStatus::Ok {
                        let drifted_since = if existing.state.drifted_since > 0 {
                            existing.state.drifted_since
                        } else {
                            now
                        };
                        vault.conn().execute(
                            "UPDATE memory_state SET drift_status = ?1, drifted_since = ?2, verified_at = ?3 WHERE memory_id = ?4",
                            params![report.drift_status.as_str(), drifted_since, now, memory_id],
                        ).map_err(|e| map_sqlite_err("op_update_state_verify_fail", e))?;
                    } else {
                        vault.conn().execute(
                            "UPDATE memory_state SET drift_status = 'ok', drifted_since = 0, verified_at = ?1 WHERE memory_id = ?2",
                            params![now, memory_id],
                        ).map_err(|e| map_sqlite_err("op_update_state_verify_ok", e))?;
                    }
                }
            }
        } else if patch.verify_ok {
            // Global or pathless memory: explicit verification clears unverified_ttl
            vault
                .conn()
                .execute(
                    "UPDATE memory_state SET drift_status = 'ok', drifted_since = 0, verified_at = ?1 WHERE memory_id = ?2",
                    params![now, memory_id],
                )
                .map_err(|e| map_sqlite_err("op_update_state_global_ok", e))?;
        }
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
        vault.bump_index_epoch(existing.memory.pinned)?;
    }

    vault
        .get_memory(memory_id)?
        .ok_or_else(|| AppError::coded(ErrorCode::IndexIntegrityError, "updated memory vanished"))
}

/// Incremental patch update supporting `append_body`, `append_aliases`, `verify_ok`, and CAS `expected_revision`.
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

/// Verify a memory's anchors (or refresh `verified_at` for global/anchorless memories) without
/// blindly washing broken anchors to `ok`.
pub fn op_verify(
    vault: &VaultStore,
    project_id: &str,
    root_path: &str,
    memory_id: &str,
) -> AppResult<MemoryFull> {
    vault.with_write_tx("op_verify", |v| {
        let existing = load_owned_memory(v, project_id, memory_id)?;
        let now = now_ts();
        let (new_status, new_since) = if existing.memory.scope == Scope::Project
            && !existing.memory.paths.is_empty()
            && !root_path.is_empty()
        {
            let anchors = v.list_memory_anchors(memory_id)?;
            let eff_anchors = if anchors.is_empty() {
                let b = build_memory_anchors(
                    memory_id,
                    root_path,
                    &existing.memory.paths,
                    &existing.memory.symbols,
                );
                v.replace_memory_anchors(memory_id, &b.anchors)?;
                b.anchors
            } else {
                anchors
            };
            let report = verify_memory_anchors(root_path, &eff_anchors);
            let since = if report.drift_status == DriftStatus::Ok {
                0
            } else if existing.state.drifted_since > 0 {
                existing.state.drifted_since
            } else {
                now
            };
            (report.drift_status, since)
        } else {
            (DriftStatus::Ok, 0)
        };

        v.conn()
            .execute(
                "UPDATE memory_state
                 SET drift_status = ?1, drifted_since = ?2, verified_at = ?3
                 WHERE memory_id = ?4",
                params![new_status.as_str(), new_since, now, memory_id],
            )
            .map_err(|e| map_sqlite_err("op_verify_state", e))?;
        if existing.memory.status == MemoryStatus::Active {
            v.bump_index_epoch(false)?;
        }
        v.get_memory(memory_id)?.ok_or_else(|| {
            AppError::coded(ErrorCode::IndexIntegrityError, "verified memory vanished")
        })
    })
}

/// Restore a `cold_archived` memory back to `active`, rebuilding anchors, scopes, and FTS index.
pub fn op_restore(
    vault: &VaultStore,
    project_id: &str,
    root_path: &str,
    memory_id: &str,
) -> AppResult<MemoryFull> {
    vault.with_write_tx("op_restore", |v| {
        let existing = load_owned_memory(v, project_id, memory_id)?;
        if existing.memory.status != MemoryStatus::ColdArchived {
            return Err(AppError::invalid(format!(
                "only cold_archived memories can be restored via unarchive/restore; '{}' is '{}'",
                memory_id,
                existing.memory.status.as_str()
            )));
        }
        let now = now_ts();
        v.conn()
            .execute(
                "UPDATE memories SET status = 'active', revision = revision + 1, updated_at = ?1 WHERE id = ?2",
                params![now, memory_id],
            )
            .map_err(|e| map_sqlite_err("op_restore_mem", e))?;

        let mod_assign =
            assign_module_scopes(existing.memory.scope == Scope::Global, &existing.memory.paths);
        v.replace_memory_scopes(memory_id, &mod_assign.scopes)?;

        let (drift_status, drifted_since) = if existing.memory.scope == Scope::Project
            && !existing.memory.paths.is_empty()
            && !root_path.is_empty()
        {
            let built = build_memory_anchors(
                memory_id,
                root_path,
                &existing.memory.paths,
                &existing.memory.symbols,
            );
            v.replace_memory_anchors(memory_id, &built.anchors)?;
            let rep = verify_memory_anchors(root_path, &built.anchors);
            (
                rep.drift_status,
                if rep.drift_status == DriftStatus::Ok { 0 } else { now },
            )
        } else {
            (DriftStatus::Ok, 0)
        };

        v.conn()
            .execute(
                "UPDATE memory_state
                 SET drift_status = ?1, drifted_since = ?2, verified_at = ?3,
                     cold_archived_at = 0, cold_archive_reason = ''
                 WHERE memory_id = ?4",
                params![drift_status.as_str(), drifted_since, now, memory_id],
            )
            .map_err(|e| map_sqlite_err("op_restore_state", e))?;

        v.upsert_search_index_row(
            existing.memory.doc_id,
            memory_id,
            &existing.memory.title,
            &existing.memory.summary,
            &existing.memory.why_context,
            &existing.memory.body,
            &existing.memory.search_aliases,
            &existing.memory.paths,
            &existing.memory.symbols,
            &existing.memory.tags,
        )?;
        v.bump_index_epoch(existing.memory.pinned)?;

        v.get_memory(memory_id)?.ok_or_else(|| {
            AppError::coded(ErrorCode::IndexIntegrityError, "restored memory vanished")
        })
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
                "UPDATE memories SET status = 'archived', revision = revision + 1, updated_at = ?1 WHERE id = ?2",
                params![now, memory_id],
            )
            .map_err(|e| map_sqlite_err("op_archive", e))?;
        v.bump_index_epoch(existing.memory.pinned)?;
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
