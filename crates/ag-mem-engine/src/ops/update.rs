use super::target::{clean_paths, merge_alias_strings, validate_no_secrets};
use super::UpdatePatch;
use ag_mem_store::{
    build_memory_anchors, build_memory_anchors_cached, map_sqlite_err, resolve_contained_path,
    verify_memory_anchors, verify_memory_anchors_cached, AnchorScanCache, VaultStore,
};
use ag_mem_text::{assign_module_scopes, clip_utf8_safe, scrub_text};
use ag_mem_types::{
    now_ts, AppError, AppResult, Config, DriftStatus, ErrorCode, FeedbackVerdict, MemoryFull,
    MemoryStatus, Scope,
};
use rusqlite::{params, OptionalExtension};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct VerifyReanchorOutcome {
    pub memory: MemoryFull,
    pub prev_drift_status: DriftStatus,
    pub reanchored: bool,
}

fn is_root_readable(root_path: &str) -> bool {
    if root_path.is_empty() {
        return false;
    }
    let p = Path::new(root_path);
    p.is_dir() && std::fs::read_dir(p).is_ok()
}

/// Core strict anchor verification & re-anchoring inside an active Vault transaction.
/// Refuses unreadable `root_path`, `PathMissing`, `SymbolMissing`, `!built.missing_paths.is_empty()`,
/// or non-empty `paths` producing empty `built.anchors` (ZERO blind wash!).
/// Recomputes and double-verifies anchors ONLY when live status is `SymbolModified`/`FileModified`
/// (or when anchored paths have no stored anchors yet).
fn verify_and_reanchor_anchors_in_tx(
    vault: &VaultStore,
    existing: &MemoryFull,
    root_path: &str,
    now: i64,
) -> AppResult<bool> {
    let mut cache = AnchorScanCache::new();
    verify_and_reanchor_anchors_in_tx_cached(vault, existing, root_path, now, &mut cache)
}

fn verify_and_reanchor_anchors_in_tx_cached(
    vault: &VaultStore,
    existing: &MemoryFull,
    root_path: &str,
    now: i64,
    cache: &mut AnchorScanCache,
) -> AppResult<bool> {
    let memory_id = &existing.memory.id;
    if existing.memory.scope == Scope::Global || existing.memory.paths.is_empty() {
        vault
            .conn()
            .execute(
                "UPDATE memory_state
                 SET drift_status = 'ok', drifted_since = 0, verified_at = ?1, last_checked_at = ?1
                 WHERE memory_id = ?2",
                params![now, memory_id],
            )
            .map_err(|e| map_sqlite_err("verify_reanchor_anchorless", e))?;
        return Ok(false);
    }

    if !is_root_readable(root_path) {
        return Err(AppError::invalid(format!(
            "refusing verify/reanchor for {memory_id}: workspace root '{root_path}' is unreadable"
        )));
    }

    // Ensure every declared path exists inside root and is not a symlink
    let root = Path::new(root_path);
    for rel in &existing.memory.paths {
        let Some(full) = resolve_contained_path(root, rel) else {
            return Err(AppError::invalid(format!(
                "refusing verify/reanchor for {memory_id}: path outside workspace '{rel}'"
            )));
        };
        match std::fs::symlink_metadata(&full) {
            Ok(meta) if !meta.file_type().is_symlink() => {}
            _ => {
                return Err(AppError::invalid(format!(
                    "refusing verify/reanchor for {memory_id}: path missing or symlink '{rel}'"
                )));
            }
        }
    }

    let anchors = vault.list_memory_anchors(memory_id)?;
    let mut reanchored = false;

    if !anchors.is_empty() {
        let vrep = verify_memory_anchors_cached(root_path, &anchors, cache);
        match vrep.drift_status {
            DriftStatus::PathMissing | DriftStatus::SymbolMissing => {
                return Err(AppError::invalid(format!(
                    "refusing verify/reanchor for {memory_id}: live anchor check reports '{}' ({})",
                    vrep.drift_status.as_str(),
                    vrep.details.join("; ")
                )));
            }
            DriftStatus::SymbolModified | DriftStatus::FileModified => {
                let built = build_memory_anchors_cached(
                    memory_id,
                    root_path,
                    &existing.memory.paths,
                    &existing.memory.symbols,
                    cache,
                );
                if !built.missing_paths.is_empty() || built.anchors.is_empty() {
                    return Err(AppError::invalid(format!(
                        "refusing reanchor for {memory_id}: missing_paths={:?}, built_anchors={}",
                        built.missing_paths,
                        built.anchors.len()
                    )));
                }
                let vrep2 = verify_memory_anchors_cached(root_path, &built.anchors, cache);
                if vrep2.drift_status != DriftStatus::Ok {
                    return Err(AppError::invalid(format!(
                        "refusing reanchor for {memory_id}: secondary anchor check returned '{}' ({})",
                        vrep2.drift_status.as_str(),
                        vrep2.details.join("; ")
                    )));
                }
                vault.replace_memory_anchors(memory_id, &built.anchors)?;
                reanchored = true;
            }
            DriftStatus::Ok | DriftStatus::UnverifiedTtl => {}
        }
    } else {
        let built = build_memory_anchors_cached(
            memory_id,
            root_path,
            &existing.memory.paths,
            &existing.memory.symbols,
            cache,
        );
        if !built.missing_paths.is_empty() || built.anchors.is_empty() {
            return Err(AppError::invalid(format!(
                "refusing verify/reanchor for {memory_id}: missing_paths={:?}, built_anchors={}",
                built.missing_paths,
                built.anchors.len()
            )));
        }
        let vrep2 = verify_memory_anchors_cached(root_path, &built.anchors, cache);
        if vrep2.drift_status != DriftStatus::Ok {
            return Err(AppError::invalid(format!(
                "refusing verify/reanchor for {memory_id}: secondary anchor check returned '{}' ({})",
                vrep2.drift_status.as_str(),
                vrep2.details.join("; ")
            )));
        }
        vault.replace_memory_anchors(memory_id, &built.anchors)?;
        reanchored = true;
    }

    vault
        .conn()
        .execute(
            "UPDATE memory_state
             SET drift_status = 'ok', drifted_since = 0, verified_at = ?1, last_checked_at = ?1
             WHERE memory_id = ?2",
            params![now, memory_id],
        )
        .map_err(|e| map_sqlite_err("verify_reanchor_state_ok", e))?;
    Ok(reanchored)
}

/// Unified transactional verification / re-anchoring entrypoint shared by:
/// - CLI `ag-memory verify`
/// - MCP `mutate(update, verify_ok=true)`
/// - MCP/CLI `resolve_conflict(DRIFT-M-*, dismiss)`
/// - Dreaming `commit_dream(verifications=[...])`
///
/// Enforces ownership, pinned immutability, optional CAS `expected_revision`, zero blind wash,
/// `revision += 1`, and `bump_index_epoch(false)`.
pub fn op_verify_or_reanchor_in_tx(
    vault: &VaultStore,
    project_id: &str,
    root_path: &str,
    memory_id: &str,
    expected_revision: Option<i64>,
    now: i64,
) -> AppResult<VerifyReanchorOutcome> {
    let mut cache = AnchorScanCache::new();
    op_verify_or_reanchor_in_tx_cached(
        vault,
        project_id,
        root_path,
        memory_id,
        expected_revision,
        now,
        &mut cache,
    )
}

pub fn op_verify_or_reanchor_in_tx_cached(
    vault: &VaultStore,
    project_id: &str,
    root_path: &str,
    memory_id: &str,
    expected_revision: Option<i64>,
    now: i64,
    cache: &mut AnchorScanCache,
) -> AppResult<VerifyReanchorOutcome> {
    let existing = load_owned_memory(vault, project_id, memory_id)?;
    if existing.memory.pinned && !ag_mem_store::is_pin_admin_active() {
        return Err(AppError::coded(
            ErrorCode::PinnedImmutable,
            format!("cannot verify/reanchor pinned memory {memory_id} outside human CLI"),
        ));
    }
    if existing.memory.status != MemoryStatus::Active {
        return Err(AppError::invalid(format!(
            "only active memories can be verified; '{memory_id}' is '{}'",
            existing.memory.status.as_str()
        )));
    }
    if let Some(exp_rev) = expected_revision {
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

    let prev_drift_status = existing.state.drift_status;
    let reanchored =
        verify_and_reanchor_anchors_in_tx_cached(vault, &existing, root_path, now, cache)?;

    let updated_rows = if let Some(exp_rev) = expected_revision {
        vault.conn().execute(
            "UPDATE memories SET revision = revision + 1, updated_at = ?1 WHERE id = ?2 AND revision = ?3",
            params![now, memory_id, exp_rev],
        )
    } else {
        vault.conn().execute(
            "UPDATE memories SET revision = revision + 1, updated_at = ?1 WHERE id = ?2",
            params![now, memory_id],
        )
    }
    .map_err(|e| map_sqlite_err("op_verify_bump_rev", e))?;
    if updated_rows == 0 {
        return Err(AppError::coded(
            ErrorCode::ConflictRevisionMismatch,
            format!("CAS revision mismatch during verify/reanchor for {memory_id}"),
        ));
    }

    vault.bump_index_epoch(false)?;
    let memory = vault.get_memory(memory_id)?.ok_or_else(|| {
        AppError::coded(ErrorCode::IndexIntegrityError, "verified memory vanished")
    })?;
    Ok(VerifyReanchorOutcome {
        memory,
        prev_drift_status,
        reanchored,
    })
}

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
    if patch.paths.is_some() || patch.symbols.is_some() {
        if existing.memory.scope == Scope::Project && !new_paths.is_empty() {
            if !is_root_readable(root_path) {
                if patch.verify_ok {
                    return Err(AppError::invalid(format!(
                        "refusing verify_ok for {memory_id}: workspace root '{root_path}' is unreadable"
                    )));
                }
            } else {
                let mut built = build_memory_anchors(memory_id, root_path, &new_paths, &new_syms);
                if !patch.verify_ok {
                    // Zero Self-Blessing: preserve existing stored anchor hashes/kinds for any
                    // (rel_path, symbol_name) still present after the patch so editing paths/symbols
                    // without verify_ok cannot silently wash SymbolModified/FileModified back to ok.
                    let old_anchors = vault.list_memory_anchors(memory_id).unwrap_or_default();
                    for anc in &mut built.anchors {
                        if let Some(old) = old_anchors.iter().find(|o| {
                            o.rel_path == anc.rel_path
                                && o.symbol_name == anc.symbol_name
                                && o.anchor_kind.is_precise_symbol()
                                    == anc.anchor_kind.is_precise_symbol()
                        }) {
                            anc.anchor_kind = old.anchor_kind;
                            anc.block_hash = old.block_hash.clone();
                            anc.line_hint = old.line_hint;
                            anc.end_line = old.end_line;
                        }
                    }
                }
                let live_status = if !built.missing_paths.is_empty() || built.anchors.is_empty() {
                    DriftStatus::PathMissing
                } else {
                    verify_memory_anchors(root_path, &built.anchors).drift_status
                };
                if patch.verify_ok && live_status != DriftStatus::Ok {
                    return Err(AppError::invalid(format!(
                        "refusing verify_ok for {memory_id}: updated paths/symbols report '{}' (missing_paths={:?})",
                        live_status.as_str(),
                        built.missing_paths
                    )));
                }
                vault.replace_memory_anchors(memory_id, &built.anchors)?;
                let drifted_since = if live_status == DriftStatus::Ok {
                    0
                } else if existing.state.drifted_since > 0 {
                    existing.state.drifted_since
                } else {
                    now
                };
                if live_status == DriftStatus::Ok {
                    vault
                        .conn()
                        .execute(
                            "UPDATE memory_state
                             SET drift_status = 'ok', drifted_since = 0, verified_at = ?1, last_checked_at = ?1
                             WHERE memory_id = ?2",
                            params![now, memory_id],
                        )
                        .map_err(|e| map_sqlite_err("op_update_state_rebuilt_ok", e))?;
                } else {
                    vault
                        .conn()
                        .execute(
                            "UPDATE memory_state
                             SET drift_status = ?1, drifted_since = ?2, last_checked_at = ?3
                             WHERE memory_id = ?4",
                            params![live_status.as_str(), drifted_since, now, memory_id],
                        )
                        .map_err(|e| map_sqlite_err("op_update_state_rebuilt_drift", e))?;
                }
            }
        } else {
            if patch.paths.is_some() && new_paths.is_empty() {
                vault.replace_memory_anchors(memory_id, &[])?;
            }
            if patch.verify_ok {
                vault
                    .conn()
                    .execute(
                        "UPDATE memory_state SET drift_status = 'ok', drifted_since = 0, verified_at = ?1, last_checked_at = ?1 WHERE memory_id = ?2",
                        params![now, memory_id],
                    )
                    .map_err(|e| map_sqlite_err("op_update_state_global_ok", e))?;
            }
        }
    } else if patch.verify_ok {
        let refreshed = vault.get_memory(memory_id)?.ok_or_else(|| {
            AppError::coded(ErrorCode::IndexIntegrityError, "updated memory vanished")
        })?;
        verify_and_reanchor_anchors_in_tx(vault, &refreshed, root_path, now)?;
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
    op_update_with_policy(vault, project_id, root_path, memory_id, patch, cfg, None, None)
}

/// Incremental patch update with optional cross-project ownership enforcement BEFORE `clean_paths`.
#[allow(clippy::too_many_arguments)]
pub fn op_update_with_policy(
    vault: &VaultStore,
    project_id: &str,
    root_path: &str,
    memory_id: &str,
    patch: &UpdatePatch,
    cfg: &Config,
    layout: Option<&ag_mem_types::DataLayout>,
    policy: Option<&ag_mem_store::WorkspacePolicy>,
) -> AppResult<MemoryFull> {
    if let (Some(raw_paths), Some(pol)) = (&patch.paths, policy) {
        if !raw_paths.is_empty() && !root_path.is_empty() && project_id != ag_mem_types::GLOBAL_PROJECT_ID {
            let rt_ro = layout
                .and_then(|l| ag_mem_store::RuntimeStore::open_ro(&l.runtime_db()).ok().flatten());
            let target_ctx = ag_mem_store::WorkspaceContext {
                project_id: project_id.to_string(),
                slug: std::path::Path::new(root_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_string(),
                root_path: root_path.to_string(),
                ..ag_mem_store::WorkspaceContext::default()
            };
            let syms = patch.symbols.as_deref().unwrap_or(&[]);
            let verdict = crate::ownership::evaluate_project_ownership(
                raw_paths,
                syms,
                "",
                &target_ctx,
                rt_ro.as_ref(),
                pol,
            );
            match verdict {
                crate::ownership::OwnershipVerdict::MatchTarget => {}
                crate::ownership::OwnershipVerdict::UniqueForeign { target, signal, reason }
                    if signal != crate::ownership::OwnershipSignal::S3TextHeuristic =>
                {
                    return Err(AppError::coded(
                        ErrorCode::CrossProjectMismatch,
                        format!(
                            "update paths belong to project '{}' ({}): {reason}; use mutate(action='transfer') to relocate this memory",
                            target.slug, target.project_id
                        ),
                    ));
                }
                crate::ownership::OwnershipVerdict::AmbiguousForeign { candidates, signal, reason }
                    if signal != crate::ownership::OwnershipSignal::S3TextHeuristic =>
                {
                    let ids: Vec<&str> = candidates.iter().map(|c| c.project_id.as_str()).collect();
                    return Err(AppError::coded(
                        ErrorCode::CrossProjectMismatch,
                        format!(
                            "update paths span multiple projects ({}): {reason}; use mutate(action='transfer') or split memories",
                            ids.join(", ")
                        ),
                    ));
                }
                crate::ownership::OwnershipVerdict::BlockedForeign { blocked_paths, reason } => {
                    return Err(AppError::coded(
                        ErrorCode::CrossProjectMismatch,
                        format!("update paths blocked ({}): {reason}", blocked_paths.join(", ")),
                    ));
                }
                _ => {}
            }
        }
    }
    vault.with_write_tx("op_update", |v| {
        op_update_in_tx(v, project_id, root_path, memory_id, patch, cfg)
    })
}

/// Verify a memory's anchors (or refresh `verified_at` for global/anchorless memories)
/// using the unified strict `op_verify_or_reanchor_in_tx` path (zero blind wash).
pub fn op_verify(
    vault: &VaultStore,
    project_id: &str,
    root_path: &str,
    memory_id: &str,
) -> AppResult<MemoryFull> {
    let now = now_ts();
    vault.with_write_tx("op_verify", |v| {
        Ok(op_verify_or_reanchor_in_tx(v, project_id, root_path, memory_id, None, now)?.memory)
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
        let dup_active: Option<String> = v
            .conn()
            .query_row(
                "SELECT id FROM memories
                 WHERE project_id = ?1 AND scope_branch = ?2 AND content_hash = ?3
                   AND status = 'active' AND id != ?4
                 LIMIT 1",
                params![
                    existing.memory.project_id,
                    existing.memory.scope_branch,
                    existing.memory.content_hash,
                    memory_id
                ],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_err("op_restore_dup_chk", e))?;
        if let Some(dup_id) = dup_active {
            return Err(AppError::coded(
                ErrorCode::ConflictRevisionMismatch,
                format!(
                    "cannot restore {memory_id}: active memory '{dup_id}' already has the same content_hash on branch '{}'",
                    existing.memory.scope_branch
                ),
            ));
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
        {
            if !is_root_readable(root_path) {
                (
                    existing.state.drift_status,
                    existing.state.drifted_since,
                )
            } else {
                // Zero Self-Blessing: verify existing stored anchors when present instead of
                // unconditionally rebuilding fresh hashes from disk.
                let existing_anchors = v.list_memory_anchors(memory_id).unwrap_or_default();
                let ds = if !existing_anchors.is_empty() {
                    let vrep = verify_memory_anchors(root_path, &existing_anchors);
                    if vrep.drift_status == DriftStatus::Ok && !vrep.shifted_spans.is_empty() {
                        for (aid, ns, ne) in &vrep.shifted_spans {
                            let _ = v.conn().execute(
                                "UPDATE memory_anchors SET line_hint = ?1, end_line = ?2 WHERE anchor_id = ?3",
                                params![ns, ne, aid],
                            );
                        }
                    }
                    vrep.drift_status
                } else {
                    let built = build_memory_anchors(
                        memory_id,
                        root_path,
                        &existing.memory.paths,
                        &existing.memory.symbols,
                    );
                    v.replace_memory_anchors(memory_id, &built.anchors)?;
                    if !built.missing_paths.is_empty() || built.anchors.is_empty() {
                        DriftStatus::PathMissing
                    } else {
                        verify_memory_anchors(root_path, &built.anchors).drift_status
                    }
                };
                let since = if ds == DriftStatus::Ok {
                    0
                } else if existing.state.drifted_since > 0 {
                    existing.state.drifted_since
                } else {
                    now
                };
                (ds, since)
            }
        } else {
            (DriftStatus::Ok, 0)
        };

        let new_verified_at = if drift_status == DriftStatus::Ok {
            now
        } else {
            existing.state.verified_at
        };

        v.conn()
            .execute(
                "UPDATE memory_state
                 SET drift_status = ?1, drifted_since = ?2, verified_at = ?3, last_checked_at = ?4,
                     cold_archived_at = 0, cold_archive_reason = ''
                 WHERE memory_id = ?5",
                params![
                    drift_status.as_str(),
                    drifted_since,
                    new_verified_at,
                    now,
                    memory_id
                ],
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
