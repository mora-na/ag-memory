use super::{check_project_allowed, find_vault_for_lease, json_str_vec, McpContext};
use ag_mem_engine::{
    gc_commit_batch, gc_prepare_batch, gc_prune_all, gc_release_lease, gc_renew_lease, op_archive,
    op_feedback, op_propose_pin, op_record, op_resolve_conflict, op_update,
    pick_due_project_for_gc, resolve_target, run_tier0_sweep, AliasPatch, CommitUpsertItem,
    LowRiskMerge, PreparedBatch, RecordRequest, ResolutionFields, UpdatePatch,
};
use ag_mem_store::{
    normalize_scope_branch, OpenProfile, RuntimeStore, TelemetryStore, VaultStore,
};
use ag_mem_types::{
    now_ts, AppError, AppResult, Config, FeedbackVerdict, MemoryKind, MemoryLayer, MemoryOrigin,
    MemoryStatus, RecallOutcomeRecord, ResolutionAction, Scope,
};
use serde_json::{json, Value};
use std::str::FromStr;

pub(super) fn tool_record(ctx: &McpContext, args: &Value, cfg: &Config) -> AppResult<Value> {
    let scope = Scope::from_str(
        args.get("scope")
            .and_then(Value::as_str)
            .unwrap_or("project"),
    )
    .map_err(AppError::invalid)?;
    let ws = args.get("workspace_path").and_then(Value::as_str);
    let pid_arg = args.get("project_id").and_then(Value::as_str);
    let (_, wctx, vp, pid) = resolve_target(&ctx.layout, ws, pid_arg, scope, true)?;
    check_project_allowed(ctx, wctx.as_ref().map(|c| c.root_path.as_str()))?;

    let kind = MemoryKind::from_str(
        args.get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| AppError::invalid("kind is required"))?,
    )
    .map_err(AppError::invalid)?;
    let layer = MemoryLayer::from_str(
        args.get("layer")
            .and_then(Value::as_str)
            .unwrap_or("L2_SEMANTIC"),
    )
    .map_err(AppError::invalid)?;
    let status = MemoryStatus::from_str(
        args.get("status")
            .and_then(Value::as_str)
            .unwrap_or("active"),
    )
    .map_err(AppError::invalid)?;

    let raw_branch = wctx.as_ref().map(|c| c.branch.as_str()).unwrap_or("*");
    let def_branch = wctx
        .as_ref()
        .map(|c| c.default_branch.as_str())
        .unwrap_or("main");
    let norm_branch = normalize_scope_branch(
        scope,
        args.get("scope_branch").and_then(Value::as_str),
        raw_branch,
        def_branch,
    );

    let req = RecordRequest {
        scope,
        kind,
        layer,
        status,
        pinned: false, // MCP NEVER sets pinned=1!
        origin: MemoryOrigin::McpAgent,
        title: args
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        summary: args
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        why_context: args
            .get("why_context")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        body: args
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        search_aliases: args
            .get("search_aliases")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        paths: json_str_vec(args.get("paths")),
        symbols: json_str_vec(args.get("symbols")),
        tags: json_str_vec(args.get("tags")),
        importance: args.get("importance").and_then(Value::as_i64).unwrap_or(3),
        confidence: args
            .get("confidence")
            .and_then(Value::as_f64)
            .unwrap_or(0.85),
        supersedes_id: args
            .get("supersedes_id")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        scope_branch: Some(norm_branch),
    };

    let vault = VaultStore::open_with_profile_rw(&vp, OpenProfile::McpRw)?;
    let root_path = wctx.as_ref().map(|c| c.root_path.as_str()).unwrap_or("");
    let out = op_record(&vault, &pid, root_path, def_branch, &req, cfg)?;
    Ok(serde_json::to_value(out)?)
}

pub(super) fn tool_mutate(ctx: &McpContext, args: &Value, cfg: &Config) -> AppResult<Value> {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::invalid("action is required"))?;
    let scope = Scope::from_str(
        args.get("scope")
            .and_then(Value::as_str)
            .unwrap_or("project"),
    )
    .map_err(AppError::invalid)?;
    let ws = args.get("workspace_path").and_then(Value::as_str);
    let pid_arg = args.get("project_id").and_then(Value::as_str);
    let (_, wctx, vp, pid) = resolve_target(&ctx.layout, ws, pid_arg, scope, false)?;
    check_project_allowed(ctx, wctx.as_ref().map(|c| c.root_path.as_str()))?;
    let root_path = wctx.as_ref().map(|c| c.root_path.as_str()).unwrap_or("");
    let def_branch = wctx
        .as_ref()
        .map(|c| c.default_branch.as_str())
        .unwrap_or("main");
    let vault = VaultStore::open_with_profile_rw(&vp, OpenProfile::McpRw)?;

    match action {
        "update" => {
            let mid = args
                .get("memory_id")
                .and_then(Value::as_str)
                .ok_or_else(|| AppError::invalid("memory_id is required for update"))?;
            let patch: UpdatePatch = match args.get("patch") {
                Some(v) => serde_json::from_value(v.clone())?,
                None => return Err(AppError::invalid("patch object is required for update")),
            };
            let updated = op_update(&vault, &pid, root_path, mid, &patch, cfg)?;
            Ok(json!({
                "action": "updated",
                "memory_id": updated.memory.id,
                "updated_at": updated.memory.updated_at,
            }))
        }
        "archive" => {
            let mid = args
                .get("memory_id")
                .and_then(Value::as_str)
                .ok_or_else(|| AppError::invalid("memory_id is required for archive"))?;
            op_archive(&vault, &pid, mid)?;
            Ok(json!({ "action": "archived", "memory_id": mid }))
        }
        "propose_pin" => {
            let mid = args
                .get("memory_id")
                .and_then(Value::as_str)
                .ok_or_else(|| AppError::invalid("memory_id is required for propose_pin"))?;
            let reason = args.get("reason").and_then(Value::as_str).unwrap_or("");
            op_propose_pin(&vault, &pid, mid, reason)?;
            Ok(json!({
                "action": "pin_proposed",
                "memory_id": mid,
                "note": "Run `ag-memory review-pins` in terminal to approve.",
            }))
        }
        "feedback" => {
            let mid = args
                .get("memory_id")
                .and_then(Value::as_str)
                .ok_or_else(|| AppError::invalid("memory_id is required for feedback"))?;
            let verdict = FeedbackVerdict::from_str(
                args.get("verdict")
                    .and_then(Value::as_str)
                    .ok_or_else(|| AppError::invalid("verdict is required for feedback"))?,
            )
            .map_err(AppError::invalid)?;
            op_feedback(&vault, &pid, mid, verdict)?;
            let outcome_type = match verdict {
                FeedbackVerdict::Useful => "feedback_useful",
                FeedbackVerdict::Irrelevant => "feedback_irrelevant",
                FeedbackVerdict::Outdated => "feedback_outdated",
            };
            let now = now_ts();
            let trace_id = find_last_trace_for_memory(ctx, &pid, mid, now);
            ctx.telemetry.log_recall_outcome(&RecallOutcomeRecord {
                ts: now,
                trace_id,
                project_id: pid.clone(),
                memory_id: mid.to_string(),
                conv_hash: String::new(),
                outcome_type: outcome_type.to_string(),
                root_cause: "none".to_string(),
                latency_to_outcome_sec: 0,
                weight: 1.0,
                details_json: "{}".to_string(),
                ..RecallOutcomeRecord::default()
            });
            Ok(json!({ "action": "feedback_recorded", "memory_id": mid, "verdict": verdict }))
        }
        "resolve_conflict" => {
            let cid = args
                .get("conflict_id")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    AppError::invalid("conflict_id is required for resolve_conflict")
                })?;
            let ra = ResolutionAction::from_str(
                args.get("resolution_action")
                    .and_then(Value::as_str)
                    .ok_or_else(|| AppError::invalid("resolution_action is required"))?,
            )
            .map_err(AppError::invalid)?;
            let res_fields: Option<ResolutionFields> = match args.get("resolution") {
                Some(v) if !v.is_null() => Some(serde_json::from_value(v.clone())?),
                _ => None,
            };
            op_resolve_conflict(
                &vault,
                &pid,
                root_path,
                def_branch,
                cid,
                ra,
                res_fields.as_ref(),
                false,
                cfg,
            )
        }
        other => Err(AppError::invalid(format!("unknown mutate action: {other}"))),
    }
}

pub(super) fn tool_gc_ops(ctx: &McpContext, args: &Value, cfg: &Config) -> AppResult<Value> {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::invalid("action is required"))?;
    let ws = args.get("workspace_path").and_then(Value::as_str);
    let pid_arg = args.get("project_id").and_then(Value::as_str);

    match action {
        "tier0_sweep" => {
            let (_, wctx, vp, pid) =
                resolve_target(&ctx.layout, ws, pid_arg, Scope::Project, false)?;
            check_project_allowed(ctx, wctx.as_ref().map(|c| c.root_path.as_str()))?;
            let root_path = wctx.as_ref().map(|c| c.root_path.as_str()).unwrap_or("");
            let def_br = wctx
                .as_ref()
                .map(|c| c.default_branch.as_str())
                .unwrap_or("main");
            let mark_complete = args
                .get("mark_gc_complete")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let vault = VaultStore::open_with_profile_rw(&vp, OpenProfile::McpRw)?;
            let rt = RuntimeStore::open_with_profile_rw(
                &ctx.layout.runtime_db(),
                OpenProfile::McpRw,
            )?;
            let rep = run_tier0_sweep(
                &vault,
                Some(&rt),
                &pid,
                root_path,
                def_br,
                cfg,
                cfg.drift.gc_sweep_deadline_sec * 1000,
                mark_complete,
            )?;
            Ok(serde_json::to_value(rep)?)
        }
        "prepare_batch" => {
            let model_tier = args
                .get("model_tier")
                .and_then(Value::as_str)
                .unwrap_or("flash");
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(cfg.gc.batch_limit as u64) as usize;
            let (pid, slug, root_path, vp) = if ws.is_some() || pid_arg.is_some() {
                let (_, wctx, vp, pid) =
                    resolve_target(&ctx.layout, ws, pid_arg, Scope::Project, false)?;
                check_project_allowed(ctx, wctx.as_ref().map(|c| c.root_path.as_str()))?;
                let slug = wctx.as_ref().map(|c| c.slug.clone()).unwrap_or_default();
                let rp = wctx
                    .as_ref()
                    .map(|c| c.root_path.clone())
                    .unwrap_or_default();
                (pid, slug, rp, vp)
            } else {
                let Some(picked) =
                    pick_due_project_for_gc(&ctx.layout, cfg, now_ts(), false, &ctx.policy)?
                else {
                    return Ok(serde_json::to_value(PreparedBatch::empty("", "", "", 0))?);
                };
                let vp = ctx.layout.vaults_dir().join(&picked.vault_file);
                (picked.project_id, picked.slug, picked.root_path, vp)
            };
            if !vp.exists() {
                return Ok(serde_json::to_value(PreparedBatch::empty(&pid, &slug, &root_path, 0))?);
            }
            let vault = VaultStore::open_with_profile_rw(&vp, OpenProfile::McpRw)?;
            let batch = gc_prepare_batch(&vault, &pid, &slug, &root_path, model_tier, limit, cfg)?;
            Ok(serde_json::to_value(batch)?)
        }
        "renew_lease" => {
            let lid = args
                .get("lease_id")
                .and_then(Value::as_str)
                .ok_or_else(|| AppError::invalid("lease_id is required"))?;
            let extend_sec = args
                .get("extend_sec")
                .and_then(Value::as_i64)
                .unwrap_or(600);
            let (vp, _) = find_vault_for_lease(ctx, ws, pid_arg, lid)?;
            let vault = VaultStore::open_with_profile_rw(&vp, OpenProfile::McpRw)?;
            let exp = gc_renew_lease(&vault, lid, extend_sec)?;
            Ok(json!({ "lease_id": lid, "expires_at": exp }))
        }
        "release_lease" => {
            let lid = args
                .get("lease_id")
                .and_then(Value::as_str)
                .ok_or_else(|| AppError::invalid("lease_id is required"))?;
            let (vp, _) = find_vault_for_lease(ctx, ws, pid_arg, lid)?;
            let vault = VaultStore::open_with_profile_rw(&vp, OpenProfile::McpRw)?;
            let rt = RuntimeStore::open_with_profile_rw(
                &ctx.layout.runtime_db(),
                OpenProfile::McpRw,
            )?;
            gc_release_lease(&vault, Some(&rt), lid)?;
            Ok(json!({ "lease_id": lid, "status": "released" }))
        }
        "commit_batch" => {
            let lid = args
                .get("lease_id")
                .and_then(Value::as_str)
                .ok_or_else(|| AppError::invalid("lease_id is required"))?;
            let upserts: Vec<CommitUpsertItem> = match args.get("upserts") {
                Some(v) => serde_json::from_value(v.clone())?,
                None => Vec::new(),
            };
            let archive_ids = json_str_vec(args.get("archive_ids"));
            let alias_patches: Vec<AliasPatch> = match args.get("alias_patches") {
                Some(v) if !v.is_null() => serde_json::from_value(v.clone())?,
                _ => Vec::new(),
            };
            let low_risk_merges: Vec<LowRiskMerge> = match args.get("low_risk_merges") {
                Some(v) if !v.is_null() => serde_json::from_value(v.clone())?,
                _ => Vec::new(),
            };
            let (vp, proj_opt) = find_vault_for_lease(ctx, ws, pid_arg, lid)?;
            let root_path = proj_opt
                .as_ref()
                .map(|p| p.root_path.as_str())
                .unwrap_or("");
            let def_branch = proj_opt
                .as_ref()
                .map(|p| p.default_branch.as_str())
                .unwrap_or("*");
            let vault = VaultStore::open_with_profile_rw(&vp, OpenProfile::McpRw)?;
            let rt = RuntimeStore::open_with_profile_rw(
                &ctx.layout.runtime_db(),
                OpenProfile::McpRw,
            )?;
            gc_commit_batch(
                &vault,
                Some(&rt),
                lid,
                root_path,
                def_branch,
                &upserts,
                &archive_ids,
                &alias_patches,
                &low_risk_merges,
                cfg,
            )
        }
        "gc_prune" => {
            let target_pid = if ws.is_some() || pid_arg.is_some() {
                let (_, wctx, _, pid) =
                    resolve_target(&ctx.layout, ws, pid_arg, Scope::Project, false)?;
                check_project_allowed(ctx, wctx.as_ref().map(|c| c.root_path.as_str()))?;
                Some(pid)
            } else {
                None
            };
            gc_prune_all(&ctx.layout, cfg, target_pid.as_deref(), &ctx.policy)
        }
        other => Err(AppError::invalid(format!("unknown gc_ops action: {other}"))),
    }
}

fn find_last_trace_for_memory(ctx: &McpContext, project_id: &str, memory_id: &str, now: i64) -> String {
    let Ok(Some(tel)) = TelemetryStore::open_ro(&ctx.layout.telemetry_db()) else {
        return String::new();
    };
    let Ok(traces) = tel.query_recent_hook_traces(Some(project_id), now - 1800, 64) else {
        return String::new();
    };
    for tr in traces {
        if let Ok(ids) = serde_json::from_str::<Vec<String>>(&tr.injected_ids_json) {
            if ids.iter().any(|id| id == memory_id) {
                return tr.trace_id;
            }
        }
    }
    String::new()
}
