use super::target::resolve_target;
use super::CancelToken;
use crate::dedup::audit_near_duplicates_cancellable;
use ag_mem_store::{RuntimeStore, TelemetryStore, VaultStore, WorkspacePolicy};
use ag_mem_text::{tokenize_query, SynonymsStore};
use ag_mem_types::{
    now_ts, AppError, AppResult, Config, DataLayout, DriftStatus, ErrorCode, MemoryLayer,
    MemoryStatus, Scope, GLOBAL_PROJECT_ID, GLOBAL_SLUG,
};
use std::path::PathBuf;

/// Read-only `inspect(action="status"|"audit"|"list_conflicts"|"stats"|"logs")`.
#[allow(clippy::too_many_arguments)]
pub fn op_inspect(
    layout: &DataLayout,
    cfg: &Config,
    action: &str,
    workspace_path: Option<&str>,
    project_id: Option<&str>,
    include_review: bool,
    days: i64,
    level: Option<&str>,
    component: Option<&str>,
    limit: usize,
) -> AppResult<serde_json::Value> {
    op_inspect_filtered(
        layout,
        cfg,
        action,
        workspace_path,
        project_id,
        None,
        &WorkspacePolicy::Unrestricted,
        None,
        include_review,
        days,
        level,
        component,
        limit,
        None,
    )
}

fn allowed_project_ids_for_policy(
    layout: &DataLayout,
    policy: &WorkspacePolicy,
    cancel: Option<&CancelToken>,
) -> AppResult<Option<Vec<String>>> {
    if policy.is_unrestricted() {
        return Ok(None);
    }
    let Some(rt) = RuntimeStore::open_ro(&layout.runtime_db())? else {
        return Ok(Some(vec![GLOBAL_PROJECT_ID.to_string()]));
    };
    if let Some(c) = cancel {
        c.attach_handle(rt.get_interrupt_handle())?;
    }
    let mut allowed = vec![GLOBAL_PROJECT_ID.to_string()];
    for p in rt.list_projects()? {
        if policy.allows_path(&p.root_path) {
            allowed.push(p.project_id);
        }
    }
    Ok(Some(allowed))
}

/// Allowlist-, scope-, and cancellation-aware `inspect` implementation.
/// When `policy` is `Allowlist`, SQL filters unscoped `logs`/`stats` to allowed project IDs only.
#[allow(clippy::too_many_arguments)]
pub fn op_inspect_filtered(
    layout: &DataLayout,
    cfg: &Config,
    action: &str,
    workspace_path: Option<&str>,
    project_id: Option<&str>,
    scope: Option<Scope>,
    policy: &WorkspacePolicy,
    synonyms: Option<&SynonymsStore>,
    include_review: bool,
    days: i64,
    level: Option<&str>,
    component: Option<&str>,
    limit: usize,
    cancel: Option<&CancelToken>,
) -> AppResult<serde_json::Value> {
    if let Some(c) = cancel {
        c.check_cancelled()?;
    }
    let now = now_ts();

    // Enforce WorkspacePolicy for explicit workspace_path and project_id even on logs/stats
    if let Some(ws) = workspace_path.filter(|s| !s.trim().is_empty()) {
        policy.check_path(ws)?;
    }
    if let Some(pid) = project_id.filter(|s| !s.trim().is_empty() && *s != GLOBAL_PROJECT_ID) {
        if !policy.is_unrestricted() {
            let rt = RuntimeStore::open_ro(&layout.runtime_db())?.ok_or_else(|| {
                AppError::coded(
                    ErrorCode::MissingScope,
                    format!("runtime.db not initialized; unknown project_id {pid}"),
                )
            })?;
            if let Some(c) = cancel {
                c.attach_handle(rt.get_interrupt_handle())?;
            }
            let proj = rt.get_project_by_id(pid)?.ok_or_else(|| {
                AppError::coded(
                    ErrorCode::MissingScope,
                    format!("unknown project_id: {pid}"),
                )
            })?;
            policy.check_path(&proj.root_path)?;
        }
    }

    let resolved_pid = if matches!(action, "diagnose" | "metrics" | "gc_runs" | "tuning") {
        if scope == Some(Scope::Global) {
            Some(GLOBAL_PROJECT_ID.to_string())
        } else if workspace_path.is_some() || project_id.is_some() {
            let (_, ctx, _, pid) =
                resolve_target(layout, workspace_path, project_id, Scope::Project, false)?;
            if let Some(ref c) = ctx {
                policy.check_path(&c.root_path)?;
            }
            Some(pid)
        } else {
            None
        }
    } else {
        None
    };

    match action {
        "diagnose" => {
            crate::diagnose::op_diagnose(layout, cfg, resolved_pid.as_deref(), policy, days)
        }
        "metrics" => crate::diagnose::op_metrics(layout, cfg, resolved_pid.as_deref(), days),
        "gc_runs" => {
            crate::diagnose::op_gc_runs(layout, resolved_pid.as_deref(), days, limit)
        }
        "tuning" => crate::diagnose::op_tuning(layout, resolved_pid.as_deref()),
        "logs" => {
            let allowed_pids = allowed_project_ids_for_policy(layout, policy, cancel)?;
            let tel = TelemetryStore::open_ro(&layout.telemetry_db())?;
            let logs = match tel {
                Some(t) => {
                    if let Some(c) = cancel {
                        c.attach_handle(t.get_interrupt_handle())?;
                    }
                    t.query_logs(
                        days,
                        level,
                        component,
                        project_id,
                        allowed_pids.as_deref(),
                        limit,
                    )?
                }
                None => Vec::new(),
            };
            Ok(serde_json::json!({
                "trust": "data-only",
                "action": "logs",
                "count": logs.len(),
                "events": logs,
            }))
        }
        "stats" => {
            let allowed_pids = allowed_project_ids_for_policy(layout, policy, cancel)?;
            let tel = TelemetryStore::open_ro(&layout.telemetry_db())?;
            let stats = match tel {
                Some(t) => {
                    if let Some(c) = cancel {
                        c.attach_handle(t.get_interrupt_handle())?;
                    }
                    t.collect_stats(days, project_id, allowed_pids.as_deref())?
                }
                None => serde_json::json!({ "days": days, "total_events": 0 }),
            };
            Ok(serde_json::json!({
                "trust": "data-only",
                "action": "stats",
                "stats": stats,
            }))
        }
        "status" | "audit" | "list_conflicts" => {
            let rt = RuntimeStore::open_ro(&layout.runtime_db())?;
            if let (Some(c), Some(ref r)) = (cancel, &rt) {
                c.attach_handle(r.get_interrupt_handle())?;
            }
            let mut targets: Vec<(String, String, PathBuf)> = Vec::new();
            if scope == Some(Scope::Global) {
                targets.push((
                    GLOBAL_PROJECT_ID.to_string(),
                    GLOBAL_SLUG.to_string(),
                    layout.global_vault_db(),
                ));
            } else if workspace_path.is_some() || project_id.is_some() {
                let (_, ctx, vp, pid) =
                    resolve_target(layout, workspace_path, project_id, Scope::Project, false)?;
                if let Some(ref c) = ctx {
                    policy.check_path(&c.root_path)?;
                }
                let slug = ctx
                    .as_ref()
                    .map(|c| c.slug.clone())
                    .unwrap_or_else(|| GLOBAL_SLUG.to_string());
                targets.push((pid, slug, vp));
            } else if let Some(ref r) = rt {
                for p in r.list_projects()? {
                    if let Some(c) = cancel {
                        c.check_cancelled()?;
                    }
                    if policy.allows_path(&p.root_path) {
                        targets.push((
                            p.project_id,
                            p.slug,
                            layout.vaults_dir().join(p.vault_file),
                        ));
                    }
                }
            }
            if scope != Some(Scope::Global) && workspace_path.is_none() && project_id.is_none() {
                targets.push((
                    GLOBAL_PROJECT_ID.to_string(),
                    GLOBAL_SLUG.to_string(),
                    layout.global_vault_db(),
                ));
            }

            let stale_cut = now - cfg.drift.auto_archive_days.max(1) * 86_400;
            let pathless_cut = now - cfg.drift.pathless_review_days.max(1) * 86_400;
            let mut project_reports = Vec::new();

            for (pid, slug, vp) in targets {
                if let Some(c) = cancel {
                    c.check_cancelled()?;
                }
                let Some(vault) = VaultStore::open_ro(&vp)? else {
                    continue;
                };
                if let Some(c) = cancel {
                    c.attach_handle(vault.get_interrupt_handle())?;
                }
                let counts = vault.counts_summary(&pid)?;
                let active =
                    vault.list_memories_by_status(Some(&pid), MemoryStatus::Active, 5000)?;
                let conflicts =
                    vault.list_memories_by_status(Some(&pid), MemoryStatus::Conflict, 200)?;

                let mut empty_aliases_count = 0usize;
                let mut sparse_alias_ids = Vec::new();
                let mut empty_body_count = 0usize;
                let mut drifted_memories = Vec::new();
                let mut stale_drift = Vec::new();
                let mut pathless_review = Vec::new();
                let mut pin_proposals = Vec::new();

                for (idx, m) in active.iter().enumerate() {
                    if idx % 32 == 0 {
                        if let Some(c) = cancel {
                            c.check_cancelled()?;
                        }
                    }
                    let alias_toks = tokenize_query(&m.memory.search_aliases, &[]);
                    if m.memory.search_aliases.trim().is_empty() {
                        empty_aliases_count += 1;
                    }
                    if alias_toks.len() < 2 && sparse_alias_ids.len() < 50 {
                        sparse_alias_ids.push(m.memory.id.clone());
                    }
                    if m.memory.layer == MemoryLayer::L2Semantic && m.memory.body.trim().is_empty()
                    {
                        empty_body_count += 1;
                    }
                    if m.state.drift_status != DriftStatus::Ok {
                        drifted_memories.push(serde_json::json!({
                            "conflict_id": format!("DRIFT-{}", m.memory.id),
                            "memory_id": m.memory.id,
                            "title": m.memory.title,
                            "drift_status": m.state.drift_status.as_str(),
                            "drifted_since": m.state.drifted_since,
                            "pinned": m.memory.pinned,
                        }));
                        if matches!(
                            m.state.drift_status,
                            DriftStatus::PathMissing | DriftStatus::SymbolMissing
                        ) && m.state.drifted_since > 0
                            && m.state.drifted_since < stale_cut
                        {
                            stale_drift.push(format!("DRIFT-{}", m.memory.id));
                        }
                    }
                    if m.memory.scope == Scope::Project
                        && !m.memory.pinned
                        && m.memory.layer == MemoryLayer::L2Semantic
                        && m.memory.paths.is_empty()
                        && m.state.verified_at.max(m.memory.updated_at) < pathless_cut
                    {
                        pathless_review.push(serde_json::json!({
                            "conflict_id": format!("REVIEW-{}", m.memory.id),
                            "memory_id": m.memory.id,
                            "title": m.memory.title,
                            "updated_at": m.memory.updated_at,
                        }));
                    }
                    if m.state.pin_proposed_at > 0 && !m.memory.pinned {
                        pin_proposals.push(serde_json::json!({
                            "memory_id": m.memory.id,
                            "title": m.memory.title,
                            "reason": m.state.pin_proposal_reason,
                            "proposed_at": m.state.pin_proposed_at,
                        }));
                    }
                }

                if action == "list_conflicts" {
                    let mut items: Vec<serde_json::Value> = conflicts
                        .iter()
                        .map(|c| {
                            serde_json::json!({
                                "conflict_id": c.memory.id,
                                "type": "explicit_conflict",
                                "supersedes_id": c.memory.supersedes_id,
                                "title": c.memory.title,
                                "summary": c.memory.summary,
                            })
                        })
                        .collect();
                    items.extend(drifted_memories.clone());
                    if include_review {
                        items.extend(pathless_review.clone());
                    }
                    project_reports.push(serde_json::json!({
                        "project_id": pid,
                        "slug": slug,
                        "conflicts": items,
                    }));
                } else {
                    let parity = vault.check_fts_parity()?;
                    let (near_dups, dup_scanned, dup_truncated) = if action == "audit" {
                        let rep = audit_near_duplicates_cancellable(
                            &vault,
                            &pid,
                            cfg.dedup.similarity_threshold,
                            cancel,
                        )?;
                        (rep.pairs, rep.scanned_count, rep.truncated)
                    } else {
                        (Vec::new(), 0, false)
                    };
                    project_reports.push(serde_json::json!({
                        "project_id": pid,
                        "slug": slug,
                        "counts": counts,
                        "fts_parity_ok": parity.fts_parity_ok,
                        "fts_parity": parity,
                        "empty_aliases_count": empty_aliases_count,
                        "sparse_alias_ids": sparse_alias_ids,
                        "empty_body_count": empty_body_count,
                        "drifted_memories": drifted_memories,
                        "stale_drift_count": stale_drift.len(),
                        "pathless_review_count": pathless_review.len(),
                        "pathless_review": pathless_review,
                        "pin_proposals": pin_proposals,
                        "near_duplicates": near_dups,
                        "near_duplicates_scanned": dup_scanned,
                        "near_duplicates_truncated": dup_truncated,
                    }));
                }
            }

            let (_, config_issue) = layout.load_config_checked();
            let synonyms_error = match synonyms {
                Some(s) => s.last_error(),
                None => ag_mem_text::SynonymsStore::new(layout.synonyms_path()).last_error(),
            };

            Ok(serde_json::json!({
                "trust": "data-only",
                "action": action,
                "schema_version": ag_mem_types::SCHEMA_VERSION,
                "config_issue": config_issue,
                "synonyms_error": synonyms_error,
                "projects": project_reports,
            }))
        }
        other => Err(AppError::invalid(format!(
            "unknown inspect action: {other}"
        ))),
    }
}
