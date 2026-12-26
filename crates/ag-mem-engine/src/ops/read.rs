use super::CancelToken;
use crate::drift::evaluate_live_drift;
use ag_mem_store::VaultStore;
use ag_mem_types::{now_ts, AppError, AppResult, DriftStatus, MemoryFull};
use std::path::PathBuf;

/// Expand `M-*` (with global fallback) or `WAL-*` staging IDs + live drift status + `missing_ids`.
pub fn op_get(
    project_vault: Option<&VaultStore>,
    global_vault: Option<&VaultStore>,
    root_path: &str,
    ids: &[String],
) -> AppResult<serde_json::Value> {
    op_get_cancellable(project_vault, global_vault, root_path, ids, None)
}

/// Pure read-only `op_get_ro` returning `(json_payload, hit_targets)` where `hit_targets`
/// holds `(vault_path, memory_id)` so callers (e.g. MCP `HitBuffer`) can batch hit writes asynchronously.
/// Rejects `ids.len() > 10` explicitly with `InvalidArgument`.
pub fn op_get_ro(
    project_vault: Option<&VaultStore>,
    global_vault: Option<&VaultStore>,
    root_path: &str,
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

        // Formal M-* memory lookup: project vault first, then global vault fallback (strictly RO)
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
            let live_drift = if is_global {
                DriftStatus::Ok
            } else {
                evaluate_live_drift(&m, root_path)
            };
            memories_out.push(serde_json::json!({
                "id": m.memory.id,
                "scope": m.memory.scope.as_str(),
                "project_id": m.memory.project_id,
                "scope_branch": m.memory.scope_branch,
                "kind": m.memory.kind.as_str(),
                "layer": m.memory.layer.as_str(),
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
                "drift_status": live_drift.as_str(),
                "drifted_since": m.state.drifted_since,
                "hit_count": m.state.hit_count,
                "surfaced_count": m.state.surfaced_count,
                "useful_count": m.state.useful_count,
                "dismissed_count": m.state.dismissed_count,
                "implicit_adopt_count": m.state.implicit_adopt_count,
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
