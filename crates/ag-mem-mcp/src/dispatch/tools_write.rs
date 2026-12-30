use super::{
    check_project_allowed, find_vault_for_lease, json_str_vec, resolve_record_write_target,
    DispatchTelemetryMeta, McpContext,
};
use ag_mem_engine::{
    gc_commit_batch_with_telemetry, gc_prepare_batch_with_context, gc_prune_all, gc_release_lease,
    gc_renew_lease, op_archive, op_feedback, op_propose_pin, op_record, op_resolve_conflict,
    op_restore, op_transfer_memory, op_update_with_policy, pick_ready_project_for_dream,
    read_code_slice, resolve_target, run_tier0_sweep_with_policy, AliasPatch, CommitTelemetry,
    CommitUpsertItem, LowRiskMerge, PreparedBatch, RecordOutcome, RecordRequest, ResolutionFields,
    UpdatePatch, VerificationItem,
};
use ag_mem_store::{normalize_scope_branch, OpenProfile, RuntimeStore, TelemetryStore, VaultStore};
use ag_mem_types::{
    is_valid_gc_model, now_ts, AppError, AppResult, Config, FeedbackVerdict, MemoryKind,
    MemoryOrigin, MemoryStatus, ResolutionAction, Scope, ToolMetricRecord, GLOBAL_PROJECT_ID,
    GLOBAL_SLUG,
};
use serde_json::{json, Value};
use std::str::FromStr;

fn resolved_pid_slug_from_proj(proj: Option<&ag_mem_types::ProjectRecord>) -> (String, String) {
    match proj {
        Some(p) if !p.project_id.is_empty() => (
            p.project_id.clone(),
            if p.slug.is_empty() {
                GLOBAL_SLUG.to_string()
            } else {
                p.slug.clone()
            },
        ),
        _ => (GLOBAL_PROJECT_ID.to_string(), GLOBAL_SLUG.to_string()),
    }
}

fn json_aliases_string(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        _ => String::new(),
    }
}

pub(super) fn tool_record(
    ctx: &McpContext,
    args: &Value,
    cfg: &Config,
    meta: &mut DispatchTelemetryMeta,
) -> AppResult<Value> {
    let plan = resolve_record_write_target(ctx, args, true)?;
    let resolved_scope = plan.scope;
    let wctx = plan.wctx;
    let vp = plan.vault_path;
    let pid = plan.project_id;

    let kind = MemoryKind::from_str(
        args.get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| AppError::invalid("kind is required"))?,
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
        resolved_scope,
        args.get("scope_branch").and_then(Value::as_str),
        raw_branch,
        def_branch,
    );

    let req = RecordRequest {
        scope: resolved_scope,
        kind,
        status,
        pinned: false,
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
        search_aliases: json_aliases_string(args.get("search_aliases")),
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
        reconcile_mode: args
            .get("reconcile_mode")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        target_id: args
            .get("target_id")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        expected_revision: args.get("expected_revision").and_then(Value::as_i64),
        reconcile_token: args
            .get("reconcile_token")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        distinct_reason: args
            .get("distinct_reason")
            .and_then(Value::as_str)
            .map(ToString::to_string),
    };

    let vault = VaultStore::open_with_profile_rw(&vp, OpenProfile::McpRw)?;
    let root_path = wctx.as_ref().map(|c| c.root_path.as_str()).unwrap_or("");
    let mut out = op_record(&vault, &pid, root_path, def_branch, &req, cfg)?;
    let resolved_slug = wctx
        .as_ref()
        .map(|c| c.slug.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| GLOBAL_SLUG.to_string());
    let now = now_ts();
    if let Some(ref from_pid) = plan.redirected_from_project_id {
        out.resolved_project_id = Some(pid.clone());
        out.redirected_from_project_id = Some(from_pid.clone());
        out.warnings
            .push(format!("PROJECT_AUTO_REDIRECTED:{from_pid}->{pid}"));
        ctx.telemetry.log_tool_metric(&ToolMetricRecord {
            ts: now,
            project_id: pid.clone(),
            slug: resolved_slug.clone(),
            conv_hash: meta.conv_hash.clone(),
            metric_type: "cross_project_redirect".to_string(),
            detail_json: json!({
                "from_project_id": from_pid,
                "from_slug": plan.redirected_from_slug,
                "to_project_id": pid,
                "to_slug": resolved_slug,
                "title": req.title,
            })
            .to_string(),
            ..ToolMetricRecord::default()
        });
    }
    meta.project_id = pid.clone();
    meta.slug = resolved_slug.clone();
    emit_record_outcome_metrics(ctx, now, &pid, &resolved_slug, &meta.conv_hash, &req.title, &out);
    let mut val = serde_json::to_value(out)?;
    if plan.used_default_workspace {
        val["default_workspace_used"] = json!(true);
    }
    Ok(val)
}

fn emit_record_outcome_metrics(
    ctx: &McpContext,
    now: i64,
    pid: &str,
    slug: &str,
    conv_hash: &str,
    title: &str,
    out: &RecordOutcome,
) {
    if out
        .warnings
        .iter()
        .any(|w| w.starts_with("SCOPE_MISMATCH_SUGGEST_GLOBAL"))
    {
        ctx.telemetry.log_tool_metric(&ToolMetricRecord {
            ts: now,
            project_id: pid.to_string(),
            slug: slug.to_string(),
            conv_hash: conv_hash.to_string(),
            metric_type: "scope_mismatch".to_string(),
            detail_json: json!({ "title": title }).to_string(),
            ..ToolMetricRecord::default()
        });
    }
    if out.action == "rejected" {
        ctx.telemetry.log_tool_metric(&ToolMetricRecord {
            ts: now,
            project_id: pid.to_string(),
            slug: slug.to_string(),
            conv_hash: conv_hash.to_string(),
            metric_type: "quality_gate_reject".to_string(),
            detail_json: json!({ "code": out.reject_code }).to_string(),
            ..ToolMetricRecord::default()
        });
    }
}

pub(super) fn tool_mutate(
    ctx: &McpContext,
    args: &Value,
    cfg: &Config,
    meta: &mut DispatchTelemetryMeta,
) -> AppResult<Value> {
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
    let (ws, used_default_ws) = ctx.effective_workspace(args);
    let pid_arg = args.get("project_id").and_then(Value::as_str);
    let (_, wctx, vp, pid) = resolve_target(&ctx.layout, ws, pid_arg, scope, false)?;
    check_project_allowed(ctx, wctx.as_ref().map(|c| c.root_path.as_str()))?;
    meta.project_id = pid.clone();
    meta.slug = wctx
        .as_ref()
        .map(|c| c.slug.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| GLOBAL_SLUG.to_string());
    let root_path = wctx.as_ref().map(|c| c.root_path.as_str()).unwrap_or("");
    let def_branch = wctx
        .as_ref()
        .map(|c| c.default_branch.as_str())
        .unwrap_or("main");

    if action == "transfer" {
        let mid = args
            .get("memory_id")
            .and_then(Value::as_str)
            .ok_or_else(|| AppError::invalid("memory_id is required for transfer"))?;
        let dst_ws = args
            .get("target_workspace_path")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty());
        let dst_pid_arg = args
            .get("target_project_id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty());
        if dst_ws.is_none() && dst_pid_arg.is_none() {
            return Err(AppError::invalid(
                "target_workspace_path or target_project_id is required for transfer",
            ));
        }
        let (_, dst_wctx, _, dst_pid) =
            resolve_target(&ctx.layout, dst_ws, dst_pid_arg, Scope::Project, false)?;
        check_project_allowed(ctx, dst_wctx.as_ref().map(|c| c.root_path.as_str()))?;
        // keep_pin is ALWAYS false on MCP; pinned transfers require verified human CLI --keep-pin.
        let outcome = op_transfer_memory(
            &ctx.layout,
            &pid,
            &dst_pid,
            mid,
            false,
            &ctx.policy,
            cfg,
            &meta.conv_hash,
        )?;
        let mut val = serde_json::to_value(outcome)?;
        if used_default_ws {
            val["default_workspace_used"] = json!(true);
        }
        return Ok(val);
    }

    let vault = VaultStore::open_with_profile_rw(&vp, OpenProfile::McpRw)?;

    let mut out_val = match action {
        "update" => {
            let mid = args
                .get("memory_id")
                .and_then(Value::as_str)
                .ok_or_else(|| AppError::invalid("memory_id is required for update"))?;
            let mut patch: UpdatePatch = match args.get("patch") {
                Some(v) => serde_json::from_value(v.clone())?,
                None => return Err(AppError::invalid("patch object is required for update")),
            };
            if let Some(top_rev) = args.get("expected_revision").and_then(Value::as_i64) {
                if let Some(patch_rev) = patch.expected_revision {
                    if patch_rev != top_rev {
                        return Err(AppError::invalid(format!(
                            "conflicting expected_revision: top-level={top_rev}, patch.expected_revision={patch_rev}"
                        )));
                    }
                } else {
                    patch.expected_revision = Some(top_rev);
                }
            }
            let updated = op_update_with_policy(
                &vault,
                &pid,
                root_path,
                mid,
                &patch,
                cfg,
                Some(&ctx.layout),
                Some(&ctx.policy),
            )?;
            Ok(json!({
                "action": "updated",
                "memory_id": updated.memory.id,
                "revision": updated.memory.revision,
                "drift_status": updated.state.drift_status.as_str(),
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
        "restore" => {
            let mid = args
                .get("memory_id")
                .and_then(Value::as_str)
                .ok_or_else(|| AppError::invalid("memory_id is required for restore"))?;
            let restored = op_restore(&vault, &pid, root_path, mid)?;
            Ok(json!({
                "action": "restored",
                "memory_id": restored.memory.id,
                "status": restored.memory.status.as_str(),
                "drift_status": restored.state.drift_status.as_str(),
            }))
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
    }?;
    if used_default_ws {
        out_val["default_workspace_used"] = json!(true);
    }
    Ok(out_val)
}

pub(super) fn tool_gc_ops(
    ctx: &McpContext,
    args: &Value,
    cfg: &Config,
    meta: &mut DispatchTelemetryMeta,
) -> AppResult<Value> {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::invalid("action is required"))?;
    let ws = args.get("workspace_path").and_then(Value::as_str);
    let pid_arg = args.get("project_id").and_then(Value::as_str);
    let sc = args
        .get("scope")
        .and_then(Value::as_str)
        .map(|s| Scope::from_str(s).map_err(AppError::invalid))
        .transpose()?
        .unwrap_or(Scope::Project);

    match action {
        "tier0_sweep" => {
            let (ws_eff, used_default_ws) = ctx.effective_workspace(args);
            let (res_sc, wctx, vp, pid) =
                resolve_target(&ctx.layout, ws_eff, pid_arg, sc, false)?;
            check_project_allowed(ctx, wctx.as_ref().map(|c| c.root_path.as_str()))?;
            meta.project_id = pid.clone();
            meta.slug = wctx
                .as_ref()
                .map(|c| c.slug.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| GLOBAL_SLUG.to_string());
            let root_path = wctx.as_ref().map(|c| c.root_path.as_str()).unwrap_or("");
            let def_br = if res_sc == Scope::Global {
                "*"
            } else {
                wctx.as_ref()
                    .map(|c| c.default_branch.as_str())
                    .unwrap_or("main")
            };
            let vault = VaultStore::open_with_profile_rw(&vp, OpenProfile::McpRw)?;
            let rt_opt = if res_sc == Scope::Global {
                None
            } else {
                Some(RuntimeStore::open_with_profile_rw(
                    &ctx.layout.runtime_db(),
                    OpenProfile::McpRw,
                )?)
            };
            let rep = run_tier0_sweep_with_policy(
                &vault,
                rt_opt.as_ref(),
                &pid,
                root_path,
                def_br,
                cfg,
                cfg.drift.gc_sweep_deadline_sec * 1000,
                &ctx.policy,
            )?;
            let mut val = serde_json::to_value(rep)?;
            if used_default_ws {
                val["default_workspace_used"] = json!(true);
            }
            Ok(val)
        }
        "prepare_dream" => {
            let model_tier = args
                .get("model_tier")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(cfg.gc.model.as_str());
            if !is_valid_gc_model(model_tier) {
                return Err(AppError::invalid(format!(
                    "model_tier must be 1..=64 ASCII chars [A-Za-z0-9._-] starting with alphanumeric, got '{model_tier}'"
                )));
            }
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(cfg.gc.batch_limit as u64) as usize;
            let dispatch_run_id = args
                .get("dispatch_run_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let (pid, slug, root_path, vp) =
                if sc == Scope::Global || ws.is_some() || pid_arg.is_some() {
                    let (res_sc, wctx, vp, pid) =
                        resolve_target(&ctx.layout, ws, pid_arg, sc, false)?;
                    check_project_allowed(ctx, wctx.as_ref().map(|c| c.root_path.as_str()))?;
                    let slug = if res_sc == Scope::Global {
                        GLOBAL_SLUG.to_string()
                    } else {
                        wctx.as_ref().map(|c| c.slug.clone()).unwrap_or_default()
                    };
                    let rp = wctx
                        .as_ref()
                        .map(|c| c.root_path.clone())
                        .unwrap_or_default();
                    (pid, slug, rp, vp)
                } else {
                let Some(picked) =
                    pick_ready_project_for_dream(&ctx.layout, cfg, now_ts(), &ctx.policy)?
                else {
                    return Ok(serde_json::to_value(PreparedBatch::empty("", "", "", 0))?);
                };
                let vp = ctx.layout.vaults_dir().join(&picked.vault_file);
                (picked.project_id, picked.slug, picked.root_path, vp)
            };
            if !vp.exists() {
                return Ok(serde_json::to_value(PreparedBatch::empty(&pid, &slug, &root_path, 0))?);
            }
            meta.project_id = pid.clone();
            meta.slug = if slug.is_empty() {
                GLOBAL_SLUG.to_string()
            } else {
                slug.clone()
            };
            let vault = VaultStore::open_with_profile_rw(&vp, OpenProfile::McpRw)?;
            let rt =
                RuntimeStore::open_with_profile_rw(&ctx.layout.runtime_db(), OpenProfile::McpRw)?;
            let batch = gc_prepare_batch_with_context(
                &vault,
                Some(&rt),
                Some(&ctx.layout),
                Some(&ctx.policy),
                &pid,
                &slug,
                &root_path,
                model_tier,
                limit,
                dispatch_run_id,
                cfg,
            )?;
            meta.lease_id = batch.lease_id.clone();
            meta.dispatch_run_id = if batch.dispatch_run_id.is_empty() {
                None
            } else {
                Some(batch.dispatch_run_id.clone())
            };
            meta.batch_index = Some(batch.batch_index as i64);
            Ok(serde_json::to_value(batch)?)
        }
        "read_code_slice" => {
            let lid = args
                .get("lease_id")
                .and_then(Value::as_str)
                .ok_or_else(|| AppError::invalid("lease_id is required"))?;
            let rel_path = args
                .get("rel_path")
                .and_then(Value::as_str)
                .ok_or_else(|| AppError::invalid("rel_path is required"))?;
            let start_line = args
                .get("start_line")
                .and_then(Value::as_u64)
                .unwrap_or(1) as usize;
            let max_lines = args
                .get("max_lines")
                .and_then(Value::as_u64)
                .unwrap_or(80) as usize;
            let (vp, proj_opt) = find_vault_for_lease(ctx, ws, pid_arg, lid)?;
            (meta.project_id, meta.slug) = resolved_pid_slug_from_proj(proj_opt.as_ref());
            meta.lease_id = Some(lid.to_string());
            meta.rel_path = Some(rel_path.to_string());
            meta.start_line = Some(start_line);
            let root_path = proj_opt
                .as_ref()
                .map(|p| p.root_path.as_str())
                .unwrap_or("");
            // Open McpRw so evidence range is recorded atomically inside `BEGIN IMMEDIATE`.
            let vault = VaultStore::open_with_profile_rw(&vp, OpenProfile::McpRw)?;
            let slice_val = read_code_slice(&vault, lid, root_path, rel_path, start_line, max_lines)?;
            meta.end_line = slice_val
                .get("end_line")
                .and_then(Value::as_u64)
                .map(|n| n as usize);
            if let Some(run_id) = slice_val
                .get("dispatch_run_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                meta.dispatch_run_id = Some(run_id.to_string());
                TelemetryStore::record_gc_run_slice_best_effort(
                    &ctx.layout.telemetry_db(),
                    &cfg.telemetry,
                    run_id,
                );
            }
            Ok(slice_val)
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
            let (vp, proj_opt) = find_vault_for_lease(ctx, ws, pid_arg, lid)?;
            (meta.project_id, meta.slug) = resolved_pid_slug_from_proj(proj_opt.as_ref());
            let vault = VaultStore::open_with_profile_rw(&vp, OpenProfile::McpRw)?;
            let exp = gc_renew_lease(&vault, lid, extend_sec)?;
            Ok(json!({ "lease_id": lid, "expires_at": exp }))
        }
        "release_lease" => {
            let lid = args
                .get("lease_id")
                .and_then(Value::as_str)
                .ok_or_else(|| AppError::invalid("lease_id is required"))?;
            let (vp, proj_opt) = find_vault_for_lease(ctx, ws, pid_arg, lid)?;
            (meta.project_id, meta.slug) = resolved_pid_slug_from_proj(proj_opt.as_ref());
            let vault = VaultStore::open_with_profile_rw(&vp, OpenProfile::McpRw)?;
            let rt =
                RuntimeStore::open_with_profile_rw(&ctx.layout.runtime_db(), OpenProfile::McpRw)?;
            gc_release_lease(&vault, Some(&rt), lid)?;
            Ok(json!({ "lease_id": lid, "status": "released" }))
        }
        "commit_dream" => {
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
            let verifications: Vec<VerificationItem> = match args.get("verifications") {
                Some(v) if !v.is_null() => serde_json::from_value(v.clone())?,
                _ => Vec::new(),
            };
            let final_batch = args
                .get("final_batch")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let (vp, proj_opt) = find_vault_for_lease(ctx, ws, pid_arg, lid)?;
            let root_path = proj_opt
                .as_ref()
                .map(|p| p.root_path.as_str())
                .unwrap_or("");
            let def_branch = proj_opt
                .as_ref()
                .map(|p| p.default_branch.as_str())
                .unwrap_or("*");
            let (pid_log, slug_log) = resolved_pid_slug_from_proj(proj_opt.as_ref());
            meta.project_id = pid_log.clone();
            meta.slug = slug_log.clone();
            let vault = VaultStore::open_with_profile_rw(&vp, OpenProfile::McpRw)?;
            let rt =
                RuntimeStore::open_with_profile_rw(&ctx.layout.runtime_db(), OpenProfile::McpRw)?;
            let res = gc_commit_batch_with_telemetry(
                &vault,
                Some(&rt),
                lid,
                root_path,
                def_branch,
                &upserts,
                &archive_ids,
                &alias_patches,
                &low_risk_merges,
                &verifications,
                final_batch,
                cfg,
                &ctx.policy,
                Some(CommitTelemetry {
                    db_path: &ctx.layout.telemetry_db(),
                    cfg: &cfg.telemetry,
                    conv_hash: &meta.conv_hash,
                }),
                Some(&ctx.layout),
            )?;
            meta.dispatch_run_id = res
                .get("dispatch_run_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            meta.batch_index = res.get("batch_index").and_then(Value::as_i64);
            meta.final_batch = Some(final_batch);
            meta.has_more_batches = res.get("has_more_batches").and_then(Value::as_bool);
            meta.stop_reason = res
                .get("stop_reason")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            meta.settle_outcome = res
                .get("settle_outcome")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            meta.written_count = res
                .get("written_ids")
                .and_then(Value::as_array)
                .map(Vec::len);
            meta.verified_count = res
                .get("verified_ids")
                .and_then(Value::as_array)
                .map(Vec::len);
            meta.rejected_count = res
                .get("rejected_items")
                .and_then(Value::as_array)
                .map(Vec::len);
            meta.verification_rejected_count = res
                .get("verification_rejected")
                .and_then(Value::as_array)
                .map(Vec::len);
            meta.warnings_count = res
                .get("warnings")
                .and_then(Value::as_array)
                .map(Vec::len);
            if let Some(rej) = res.get("rejected_items").and_then(Value::as_array) {
                for item in rej {
                    let metric_type = match item.get("code").and_then(Value::as_str) {
                        Some("DROPPED_SCOPE_MISMATCH") => "scope_mismatch",
                        Some("REJECTED_FOREIGN_PROJECT") => "cross_project_reject",
                        // SECRET_BLOCKED is already logged once inside gc_commit_batch_with_telemetry.
                        Some("SECRET_BLOCKED") => continue,
                        _ => "quality_gate_reject",
                    };
                    ctx.telemetry.log_tool_metric(&ToolMetricRecord {
                        ts: now_ts(),
                        project_id: pid_log.clone(),
                        slug: slug_log.clone(),
                        conv_hash: meta.conv_hash.clone(),
                        metric_type: metric_type.to_string(),
                        detail_json: item.to_string(),
                        ..ToolMetricRecord::default()
                    });
                }
            }
            Ok(res)
        }
        "gc_prune" => {
            let target_pid = if sc == Scope::Global {
                meta.project_id = GLOBAL_PROJECT_ID.to_string();
                meta.slug = GLOBAL_SLUG.to_string();
                Some(GLOBAL_PROJECT_ID.to_string())
            } else if ws.is_some() || pid_arg.is_some() {
                let (_, wctx, _, pid) =
                    resolve_target(&ctx.layout, ws, pid_arg, sc, false)?;
                check_project_allowed(ctx, wctx.as_ref().map(|c| c.root_path.as_str()))?;
                meta.project_id = pid.clone();
                meta.slug = wctx
                    .as_ref()
                    .map(|c| c.slug.clone())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| GLOBAL_SLUG.to_string());
                Some(pid)
            } else {
                None
            };
            gc_prune_all(&ctx.layout, cfg, target_pid.as_deref(), &ctx.policy)
        }
        other => Err(AppError::invalid(format!("unknown gc_ops action: {other}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ag_mem_store::{ensure_data_layout, TelemetryStore};
    use ag_mem_types::DataLayout;

    #[test]
    fn record_outcome_telemetry_emits_quality_gate_reject_with_slug() {
        let dir = tempfile::tempdir().unwrap();
        let layout = DataLayout::new(dir.path().join("data"));
        ensure_data_layout(&layout).unwrap();
        let ctx = McpContext::new(layout.clone(), vec![]);

        let normal = RecordOutcome {
            action: "created".to_string(),
            memory_id: "M-ok".to_string(),
            ..RecordOutcome::default()
        };
        emit_record_outcome_metrics(
            &ctx,
            now_ts(),
            "proj-123",
            "acme-svc",
            "ch-ok",
            "Clean record",
            &normal,
        );

        let mismatch = RecordOutcome {
            action: "created".to_string(),
            memory_id: "M-sm".to_string(),
            warnings: vec!["SCOPE_MISMATCH_SUGGEST_GLOBAL: host path".to_string()],
            ..RecordOutcome::default()
        };
        emit_record_outcome_metrics(
            &ctx,
            now_ts(),
            "proj-123",
            "acme-svc",
            "ch-sm",
            "Host path note",
            &mismatch,
        );

        let rej = RecordOutcome {
            action: "rejected".to_string(),
            warnings: vec!["REJECTED_TAUTOLOGICAL_WHY: test".to_string()],
            reject_code: Some("REJECTED_TAUTOLOGICAL_WHY".to_string()),
            ..RecordOutcome::default()
        };

        emit_record_outcome_metrics(
            &ctx,
            now_ts(),
            "proj-123",
            "acme-svc",
            "ch-rej",
            "Test reject",
            &rej,
        );
        emit_record_outcome_metrics(
            &ctx,
            now_ts(),
            GLOBAL_PROJECT_ID,
            GLOBAL_SLUG,
            "ch-glob",
            "Global reject",
            &rej,
        );

        let tel = TelemetryStore::open_ro(&layout.telemetry_db())
            .unwrap()
            .expect("telemetry.db must exist");
        let rows: Vec<(String, String, String, String, String)> = tel
            .conn()
            .prepare("SELECT metric_type, project_id, slug, conv_hash, detail_json FROM tool_metrics ORDER BY id ASC")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(rows.len(), 3, "unexpected metric rows: {rows:?}");
        assert_eq!(rows[0].0, "scope_mismatch");
        assert_eq!(rows[0].1, "proj-123");
        assert_eq!(rows[0].2, "acme-svc");
        assert_eq!(rows[0].3, "ch-sm");
        assert!(rows[0].4.contains("Host path note"));
        assert_eq!(rows[1].0, "quality_gate_reject");
        assert_eq!(rows[1].1, "proj-123");
        assert_eq!(rows[1].2, "acme-svc");
        assert_eq!(rows[1].3, "ch-rej");
        assert!(rows[1].4.contains("REJECTED_TAUTOLOGICAL_WHY"));
        assert_eq!(rows[2].0, "quality_gate_reject");
        assert_eq!(rows[2].1, GLOBAL_PROJECT_ID);
        assert_eq!(rows[2].2, GLOBAL_SLUG);
        assert_eq!(rows[2].3, "ch-glob");
        assert!(rows[2].4.contains("REJECTED_TAUTOLOGICAL_WHY"));
    }
}
