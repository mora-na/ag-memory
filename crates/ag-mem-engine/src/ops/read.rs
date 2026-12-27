use super::CancelToken;
use ag_mem_store::{verify_memory_anchors, VaultStore};
use ag_mem_types::{now_ts, AppError, AppResult, DriftStatus, MemoryFull, Scope};
use std::path::PathBuf;

/// Expand `M-*` (with global fallback) or `WAL-*` staging IDs + zero-subprocess live anchor verification.
pub fn op_get(
    project_vault: Option<&VaultStore>,
    global_vault: Option<&VaultStore>,
    root_path: &str,
    ids: &[String],
) -> AppResult<serde_json::Value> {
    op_get_cancellable(project_vault, global_vault, root_path, ids, None)
}

/// Pure read-only `op_get_ro` returning `(json_payload, hit_targets)` where `hit_targets`
/// holds `(vault_path, memory_id)` so callers can batch hit writes asynchronously.
pub fn op_get_ro(
    project_vault: Option<&VaultStore>,
    global_vault: Option<&VaultStore>,
    root_path: &str,
    ids: &[String],
    cancel: Option<&CancelToken>,
) -> AppResult<(serde_json::Value, Vec<(PathBuf, String)>)> {
    op_get_ro_with_branch(project_vault, global_vault, root_path, "", "", ids, cancel)
}

/// Branch-aware pure read-only `op_get_ro_with_branch`.
/// Reports `branch_context` when `current_branch` differs from `default_branch` and NEVER persists drift.
pub fn op_get_ro_with_branch(
    project_vault: Option<&VaultStore>,
    global_vault: Option<&VaultStore>,
    root_path: &str,
    current_branch: &str,
    default_branch: &str,
    ids: &[String],
    cancel: Option<&CancelToken>,
) -> AppResult<(serde_json::Value, Vec<(PathBuf, String)>)> {
    if ids.len() > 10 {
        return Err(AppError::invalid(format!(
            "get accepts at most 10 ids per request, got {}",
            ids.len()
        )));
    }
    if let Some(c) = cancel {
        c.check_cancelled()?;
    }

    let mut memories_out = Vec::new();
    let mut staging_out = Vec::new();
    let mut missing_ids = Vec::new();
    let mut hit_targets: Vec<(PathBuf, String)> = Vec::new();

    let non_default_branch = !current_branch.is_empty()
        && current_branch != "*"
        && !default_branch.is_empty()
        && current_branch != default_branch;

    for raw_id in ids {
        if let Some(c) = cancel {
            c.check_cancelled()?;
        }
        let id = raw_id.trim();
        if id.is_empty() {
            continue;
        }
        if let Some(ep_s) = id.strip_prefix("WAL-") {
            if let Ok(ep_id) = ep_s.parse::<i64>() {
                if let Some(pv) = project_vault {
                    if let Some(ep) = pv.get_wal_episode_by_id(ep_id)? {
                        let events =
                            pv.get_wal_events_for_conv(&ep.project_id, &ep.conversation_id, 20)?;
                        staging_out.push(serde_json::json!({
                            "wal_id": id,
                            "episode": ep,
                            "events": events,
                            "truncated": ep.event_count > 20,
                        }));
                        continue;
                    }
                }
            }
            missing_ids.push(id.to_string());
            continue;
        }

        let mut found: Option<(MemoryFull, bool)> = None;
        if let Some(pv) = project_vault {
            if let Some(m) = pv.get_memory(id)? {
                hit_targets.push((pv.path().to_path_buf(), id.to_string()));
                found = Some((m, false));
            }
        }
        if found.is_none() {
            if let Some(gv) = global_vault {
                if let Some(m) = gv.get_memory(id)? {
                    hit_targets.push((gv.path().to_path_buf(), id.to_string()));
                    found = Some((m, true));
                }
            }
        }

        if let Some((m, is_global)) = found {
            let anchors = if !is_global {
                project_vault
                    .and_then(|pv| pv.list_memory_anchors(id).ok())
                    .unwrap_or_default()
            } else {
                Vec::new()
            };

            let (live_drift, live_ver) = if is_global || m.memory.scope == Scope::Global {
                (
                    m.state.drift_status,
                    serde_json::json!({
                        "status": m.state.drift_status.as_str(),
                        "anchor_count": 0,
                        "details": [],
                    }),
                )
            } else if anchors.is_empty() || root_path.is_empty() {
                (
                    m.state.drift_status,
                    serde_json::json!({
                        "status": m.state.drift_status.as_str(),
                        "anchor_count": anchors.len(),
                        "details": [],
                        "branch_context": if non_default_branch { Some(current_branch) } else { None },
                    }),
                )
            } else {
                let rep = verify_memory_anchors(root_path, &anchors);
                let eff = if m.state.drift_status == DriftStatus::UnverifiedTtl
                    && rep.drift_status == DriftStatus::Ok
                {
                    DriftStatus::UnverifiedTtl
                } else {
                    rep.drift_status
                };
                (
                    eff,
                    serde_json::json!({
                        "status": rep.drift_status.as_str(),
                        "anchor_count": anchors.len(),
                        "missing_paths": rep.missing_paths,
                        "missing_symbols": rep.missing_symbols,
                        "modified_symbols": rep.modified_symbols,
                        "modified_files": rep.modified_files,
                        "details": rep.details,
                        "branch_context": if non_default_branch { Some(current_branch) } else { None },
                    }),
                )
            };

            memories_out.push(serde_json::json!({
                "id": m.memory.id,
                "scope": m.memory.scope.as_str(),
                "project_id": m.memory.project_id,
                "scope_branch": m.memory.scope_branch,
                "module_scope": m.memory.module_scope,
                "revision": m.memory.revision,
                "kind": m.memory.kind.as_str(),
                "status": m.memory.status.as_str(),
                "pinned": m.memory.pinned,
                "title": m.memory.title,
                "summary": m.memory.summary,
                "why_context": m.memory.why_context,
                "body": m.memory.body,
                "search_aliases": m.memory.search_aliases,
                "paths": m.memory.paths,
                "symbols": m.memory.symbols,
                "tags": m.memory.tags,
                "importance": m.memory.importance,
                "confidence": m.memory.confidence,
                "supersedes_id": m.memory.supersedes_id,
                "superseded_by": m.memory.superseded_by,
                "distinct_reason": m.memory.distinct_reason,
                "valid_from": m.memory.valid_from,
                "valid_until": m.memory.valid_until,
                "drift_status": live_drift.as_str(),
                "drifted_since": m.state.drifted_since,
                "verified_at": m.state.verified_at,
                "live_verification": live_ver,
                "hit_count": m.state.hit_count,
                "useful_count": m.state.useful_count,
                "dismissed_count": m.state.dismissed_count,
                "cold_archived_at": m.state.cold_archived_at,
                "cold_archive_reason": m.state.cold_archive_reason,
                "created_at": m.memory.created_at,
                "updated_at": m.memory.updated_at,
            }));
        } else {
            missing_ids.push(id.to_string());
        }
    }

    Ok((
        serde_json::json!({
            "trust": "data-only",
            "memories": memories_out,
            "staging": staging_out,
            "missing_ids": missing_ids,
        }),
        hit_targets,
    ))
}

/// Cancellable variant of `op_get` honoring `CancelToken` between IDs and SQLite interrupts.
pub fn op_get_cancellable(
    project_vault: Option<&VaultStore>,
    global_vault: Option<&VaultStore>,
    root_path: &str,
    ids: &[String],
    cancel: Option<&CancelToken>,
) -> AppResult<serde_json::Value> {
    let (val, targets) = op_get_ro(project_vault, global_vault, root_path, ids, cancel)?;
    let now = now_ts();
    for (vp, mid) in targets {
        if let Some(pv) = project_vault {
            if pv.path() == vp {
                let _ = pv.record_hit(&mid, now);
                continue;
            }
        }
        if let Some(gv) = global_vault {
            if gv.path() == vp {
                let _ = gv.record_hit(&mid, now);
            }
        }
    }
    Ok(val)
}
