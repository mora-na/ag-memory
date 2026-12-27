use super::update::{op_archive, op_update};
use super::write::op_record;
use super::{RecordRequest, ResolutionFields, UpdatePatch};
use ag_mem_store::{build_memory_anchors, map_sqlite_err, verify_memory_anchors, VaultStore};
use ag_mem_types::{
    now_ts, AppError, AppResult, Config, DriftStatus, ErrorCode, MemoryStatus, ResolutionAction,
    Scope,
};
use rusqlite::params;

fn ensure_owned(project_id: &str, mem_project_id: &str, id: &str) -> AppResult<()> {
    if !project_id.is_empty() && mem_project_id != project_id {
        return Err(AppError::coded(
            ErrorCode::ForbiddenWorkspace,
            format!("memory {id} belongs to project '{mem_project_id}', not '{project_id}'"),
        ));
    }
    Ok(())
}

/// Resolve drift (`DRIFT-M-*`), aged pathless review (`REVIEW-M-*`), or explicit conflict (`M-*`).
/// On `DRIFT-M-*` Dismiss, live `verify_memory_anchors()` MUST run first — never blindly wash drift to `ok`!
#[allow(clippy::too_many_arguments)]
pub fn op_resolve_conflict(
    vault: &VaultStore,
    project_id: &str,
    root_path: &str,
    default_branch: &str,
    conflict_id: &str,
    action: ResolutionAction,
    resolution: Option<&ResolutionFields>,
    keep_pin: bool,
    cfg: &Config,
) -> AppResult<serde_json::Value> {
    if keep_pin && !ag_mem_store::is_pin_admin_active() {
        return Err(AppError::coded(
            ErrorCode::PinnedImmutable,
            "keep_pin=true is allowed only inside human CLI",
        ));
    }
    let now = now_ts();

    vault.with_write_tx("op_resolve_conflict", |v| {
        // Case 1: DRIFT-M-*
        if let Some(mid) = conflict_id.strip_prefix("DRIFT-") {
            let target = v.get_memory(mid)?.ok_or_else(|| {
                AppError::coded(
                    ErrorCode::ConflictNotFound,
                    format!("drift memory not found: {mid}"),
                )
            })?;
            ensure_owned(project_id, &target.memory.project_id, mid)?;
            return match action {
                ResolutionAction::Dismiss => {
                    if target.memory.scope == Scope::Project
                        && !target.memory.paths.is_empty()
                        && !root_path.is_empty()
                    {
                        let anchors = v.list_memory_anchors(mid)?;
                        let eff_anchors = if anchors.is_empty() {
                            let b = build_memory_anchors(
                                mid,
                                root_path,
                                &target.memory.paths,
                                &target.memory.symbols,
                            );
                            b.anchors
                        } else {
                            anchors
                        };
                        let rep = verify_memory_anchors(root_path, &eff_anchors);
                        if matches!(
                            rep.drift_status,
                            DriftStatus::PathMissing | DriftStatus::SymbolMissing
                        ) {
                            return Err(AppError::invalid(format!(
                                "refusing blind dismiss for {mid}: live anchor check reports '{}' ({})",
                                rep.drift_status.as_str(),
                                rep.details.join("; ")
                            )));
                        }
                        if rep.drift_status != DriftStatus::Ok {
                            // Keep honest live status instead of falsely blessing it as ok
                            v.conn()
                                .execute(
                                    "UPDATE memory_state SET drift_status = ?1, verified_at = ?2 WHERE memory_id = ?3",
                                    params![rep.drift_status.as_str(), now, mid],
                                )
                                .map_err(|e| map_sqlite_err("drift_dismiss_honest", e))?;
                            return Ok(serde_json::json!({
                                "resolved": conflict_id,
                                "action": "dismiss_reverified",
                                "memory_id": mid,
                                "drift_status": rep.drift_status.as_str(),
                                "details": rep.details,
                            }));
                        }
                    }
                    v.conn()
                        .execute(
                            "UPDATE memory_state
                             SET drift_status = 'ok', drifted_since = 0, verified_at = ?1
                             WHERE memory_id = ?2",
                            params![now, mid],
                        )
                        .map_err(|e| map_sqlite_err("drift_dismiss", e))?;
                    v.bump_index_epoch(false)?;
                    Ok(serde_json::json!({
                        "resolved": conflict_id,
                        "action": "dismiss",
                        "memory_id": mid,
                        "drift_status": "ok",
                    }))
                }
                ResolutionAction::RelocateScope => {
                    let res = resolution.ok_or_else(|| {
                        AppError::invalid("relocate_scope requires resolution.paths or symbols")
                    })?;
                    op_update(
                        v,
                        project_id,
                        root_path,
                        mid,
                        &UpdatePatch {
                            paths: res.paths.clone(),
                            symbols: res.symbols.clone(),
                            verify_ok: true,
                            expected_revision: res.expected_revision,
                            ..UpdatePatch::default()
                        },
                        cfg,
                    )?;
                    Ok(serde_json::json!({
                        "resolved": conflict_id,
                        "action": "relocate_scope",
                        "memory_id": mid,
                    }))
                }
                ResolutionAction::Supersede => {
                    let res = resolution
                        .ok_or_else(|| AppError::invalid("supersede requires resolution fields"))?;
                    if target.memory.pinned && !ag_mem_store::is_pin_admin_active() {
                        return Err(AppError::coded(
                            ErrorCode::PinnedImmutable,
                            format!("cannot supersede pinned memory {mid} outside human CLI"),
                        ));
                    }
                    let req = RecordRequest {
                        scope: target.memory.scope,
                        kind: res.kind.unwrap_or(target.memory.kind),
                        status: MemoryStatus::Active,
                        pinned: keep_pin && target.memory.pinned,
                        origin: target.memory.origin,
                        title: res.title.clone().unwrap_or(target.memory.title.clone()),
                        summary: res.summary.clone().unwrap_or(target.memory.summary.clone()),
                        why_context: res
                            .why_context
                            .clone()
                            .unwrap_or(target.memory.why_context.clone()),
                        body: res.body.clone().unwrap_or(target.memory.body.clone()),
                        search_aliases: res
                            .search_aliases
                            .clone()
                            .unwrap_or(target.memory.search_aliases.clone()),
                        paths: res.paths.clone().unwrap_or(target.memory.paths.clone()),
                        symbols: res.symbols.clone().unwrap_or(target.memory.symbols.clone()),
                        tags: res.tags.clone().unwrap_or(target.memory.tags.clone()),
                        importance: res.importance.unwrap_or(target.memory.importance),
                        confidence: 0.9,
                        supersedes_id: Some(mid.to_string()),
                        scope_branch: res
                            .scope_branch
                            .clone()
                            .or_else(|| Some(target.memory.scope_branch.clone())),
                        reconcile_mode: Some("supersede".to_string()),
                        target_id: Some(mid.to_string()),
                        expected_revision: res.expected_revision,
                        ..RecordRequest::default()
                    };
                    let out = op_record(v, project_id, root_path, default_branch, &req, cfg)?;
                    Ok(serde_json::json!({
                        "resolved": conflict_id,
                        "action": "supersede",
                        "new_memory_id": out.memory_id,
                        "keep_pin": keep_pin && target.memory.pinned,
                    }))
                }
            };
        }

        // Case 2: REVIEW-M-* (aged anchorless/unverified_ttl review)
        if let Some(mid) = conflict_id.strip_prefix("REVIEW-") {
            let target = v.get_memory(mid)?.ok_or_else(|| {
                AppError::coded(
                    ErrorCode::ConflictNotFound,
                    format!("review memory not found: {mid}"),
                )
            })?;
            ensure_owned(project_id, &target.memory.project_id, mid)?;
            return match action {
                ResolutionAction::Dismiss => {
                    v.conn()
                        .execute(
                            "UPDATE memory_state
                             SET drift_status = CASE WHEN drift_status = 'unverified_ttl' THEN 'ok' ELSE drift_status END,
                                 drifted_since = CASE WHEN drift_status = 'unverified_ttl' THEN 0 ELSE drifted_since END,
                                 verified_at = ?1
                             WHERE memory_id = ?2",
                            params![now, mid],
                        )
                        .map_err(|e| map_sqlite_err("review_dismiss", e))?;
                    Ok(serde_json::json!({
                        "resolved": conflict_id,
                        "action": "dismiss",
                        "memory_id": mid,
                    }))
                }
                ResolutionAction::RelocateScope => {
                    let res = resolution.ok_or_else(|| {
                        AppError::invalid("relocate_scope requires resolution.paths")
                    })?;
                    op_update(
                        v,
                        project_id,
                        root_path,
                        mid,
                        &UpdatePatch {
                            paths: res.paths.clone(),
                            symbols: res.symbols.clone(),
                            verify_ok: true,
                            expected_revision: res.expected_revision,
                            ..UpdatePatch::default()
                        },
                        cfg,
                    )?;
                    Ok(serde_json::json!({
                        "resolved": conflict_id,
                        "action": "relocate_scope",
                        "memory_id": mid,
                    }))
                }
                ResolutionAction::Supersede => {
                    op_archive(v, project_id, mid)?;
                    Ok(serde_json::json!({
                        "resolved": conflict_id,
                        "action": "archived",
                        "memory_id": mid,
                    }))
                }
            };
        }

        // Case 3: Explicit conflict M-*
        let cf = v.get_memory(conflict_id)?.ok_or_else(|| {
            AppError::coded(
                ErrorCode::ConflictNotFound,
                format!("conflict memory not found: {conflict_id}"),
            )
        })?;
        ensure_owned(project_id, &cf.memory.project_id, conflict_id)?;
        if cf.memory.status != MemoryStatus::Conflict {
            return Err(AppError::invalid(format!(
                "memory {conflict_id} is not in status='conflict'"
            )));
        }

        match action {
            ResolutionAction::Dismiss => {
                op_archive(v, project_id, conflict_id)?;
                Ok(serde_json::json!({ "resolved": conflict_id, "action": "dismiss" }))
            }
            ResolutionAction::RelocateScope | ResolutionAction::Supersede => {
                let res = resolution.cloned().unwrap_or_default();
                let target_sup = cf.memory.supersedes_id.clone();
                let target_is_pinned = if let Some(ref sup_id) = target_sup {
                    match v.get_memory(sup_id)? {
                        Some(t) => {
                            ensure_owned(project_id, &t.memory.project_id, sup_id)?;
                            t.memory.pinned
                        }
                        None => false,
                    }
                } else {
                    false
                };

                let companion_relocate =
                    target_is_pinned && action == ResolutionAction::RelocateScope;

                if target_is_pinned && !companion_relocate && !ag_mem_store::is_pin_admin_active() {
                    return Err(AppError::coded(
                        ErrorCode::PinnedImmutable,
                        format!(
                            "cannot supersede pinned target '{}' outside human CLI; use action='relocate_scope' for companion record or run `ag-memory resolve-conflict --keep-pin`",
                            target_sup.unwrap_or_default()
                        ),
                    ));
                }

                let eff_sup = if companion_relocate {
                    None
                } else {
                    target_sup.clone()
                };
                let eff_pin = !companion_relocate && target_is_pinned && keep_pin;
                let next_kind = res.kind.unwrap_or(cf.memory.kind);
                let next_title = res.title.unwrap_or(cf.memory.title.clone());
                let next_summary = res.summary.unwrap_or(cf.memory.summary.clone());
                let next_why = res.why_context.unwrap_or(cf.memory.why_context.clone());
                let next_body = res.body.unwrap_or(cf.memory.body.clone());
                let next_paths = res.paths.unwrap_or(cf.memory.paths.clone());
                let next_symbols = res.symbols.unwrap_or(cf.memory.symbols.clone());
                let next_branch = res
                    .scope_branch
                    .or_else(|| Some(cf.memory.scope_branch.clone()));

                if companion_relocate {
                    if let Some(ref sup_id) = target_sup {
                        if let Some(t) = v.get_memory(sup_id)? {
                            let gated_body = match crate::quality_gate::apply_interactive_body_gate(
                                &next_title,
                                &next_summary,
                                &next_why,
                                &next_body,
                                &next_paths,
                                &next_symbols,
                            ) {
                                crate::quality_gate::BodyGateVerdict::Accept { body, .. } => body,
                                crate::quality_gate::BodyGateVerdict::Reject { .. } => {
                                    next_body.clone()
                                }
                            };
                            let new_hash = VaultStore::compute_content_hash(
                                next_kind,
                                &next_title,
                                &next_summary,
                                &gated_body,
                            );
                            let norm_branch = ag_mem_store::normalize_scope_branch(
                                cf.memory.scope,
                                next_branch.as_deref(),
                                &t.memory.scope_branch,
                                default_branch,
                            );
                            if new_hash == t.memory.content_hash
                                && norm_branch == t.memory.scope_branch
                            {
                                return Err(AppError::invalid(
                                    "relocate_scope on a pinned target requires changing scope_branch or content (kind/title/summary/body) to avoid active hash collision",
                                ));
                            }
                        }
                    }
                }

                let req = RecordRequest {
                    scope: cf.memory.scope,
                    kind: next_kind,
                    status: MemoryStatus::Active,
                    pinned: eff_pin,
                    origin: cf.memory.origin,
                    title: next_title,
                    summary: next_summary,
                    why_context: next_why,
                    body: next_body,
                    search_aliases: res
                        .search_aliases
                        .unwrap_or(cf.memory.search_aliases.clone()),
                    paths: next_paths,
                    symbols: next_symbols,
                    tags: res.tags.unwrap_or(cf.memory.tags.clone()),
                    importance: res.importance.unwrap_or(cf.memory.importance),
                    confidence: 0.9,
                    supersedes_id: eff_sup.clone(),
                    scope_branch: next_branch,
                    reconcile_mode: if eff_sup.is_some() {
                        Some("supersede".to_string())
                    } else {
                        Some("keep_both".to_string())
                    },
                    target_id: eff_sup,
                    expected_revision: res.expected_revision,
                    distinct_reason: if companion_relocate {
                        Some("companion relocation for pinned conflict".to_string())
                    } else {
                        None
                    },
                    ..RecordRequest::default()
                };

                let out = op_record(v, project_id, root_path, default_branch, &req, cfg)?;
                op_archive(v, project_id, conflict_id)?;
                Ok(serde_json::json!({
                    "resolved": conflict_id,
                    "action": if companion_relocate { "relocate_companion" } else { "supersede" },
                    "new_memory_id": out.memory_id,
                    "keep_pin": eff_pin,
                }))
            }
        }
    })
}
