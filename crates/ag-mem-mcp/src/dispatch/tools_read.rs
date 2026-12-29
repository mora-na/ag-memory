use super::{check_project_allowed, CancelToken, DispatchTelemetryMeta, McpContext};
use ag_mem_engine::{
    merge_project_and_global_hits, op_get_ro, op_inspect_filtered, resolve_target,
    search_staging_scoped_with_paths, search_vault_with_diagnostics,
    should_skip_global_for_module_scope, sort_merged_search_hits, SearchOptions,
};
use ag_mem_types::{
    now_ts, AppError, AppResult, Config, ErrorCode, MemoryKind, MemoryStatus, Scope,
    ToolMetricRecord, GLOBAL_PROJECT_ID, GLOBAL_SLUG,
};
use serde_json::{json, Value};
use std::str::FromStr;

pub(super) fn tool_search(
    ctx: &McpContext,
    args: &Value,
    cfg: &Config,
    cancel: &CancelToken,
    meta: &mut DispatchTelemetryMeta,
) -> AppResult<Value> {
    let scope = Scope::from_str(
        args.get("scope")
            .and_then(Value::as_str)
            .unwrap_or("project"),
    )
    .map_err(AppError::invalid)?;
    let include_global = args
        .get("include_global")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let include_staging = args
        .get("include_staging")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let include_cold = args
        .get("include_cold")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let module_scope = args
        .get("module_scope")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(8)
        .clamp(1, 20) as usize;
    let query = args
        .get("query")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let paths: Vec<String> = args
        .get("paths")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let kinds: Vec<MemoryKind> = args
        .get("kinds")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .filter_map(|s| MemoryKind::from_str(s).ok())
                .collect()
        })
        .unwrap_or_default();
    let now = now_ts();
    let since_ts = args.get("since_ts").and_then(Value::as_i64).or_else(|| {
        args.get("since_days")
            .and_then(Value::as_i64)
            .map(|d| now - d.max(1) * 86_400)
    });
    let before_ts = args.get("before_ts").and_then(Value::as_i64);
    let sort_by = args
        .get("sort_by")
        .and_then(Value::as_str)
        .unwrap_or("relevance")
        .to_string();
    let include_cross_branch = args
        .get("include_cross_branch")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut hits = Vec::new();
    let mut staging = Vec::new();
    let mut search_warnings: Vec<String> = Vec::new();
    let mut resolved_pid = String::new();
    let mut resolved_slug = String::new();
    let mut project_vault_path: Option<std::path::PathBuf> = None;

    let mut resolved_scope_out = scope;
    let mut used_default_ws = false;
    if scope == Scope::Project {
        let (ws, used_def) = ctx.effective_workspace(args);
        used_default_ws = used_def;
        let pid_arg = args.get("project_id").and_then(Value::as_str);
        let (res_sc, wctx, vp, pid) = resolve_target(&ctx.layout, ws, pid_arg, Scope::Project, false)?;
        resolved_scope_out = res_sc;
        project_vault_path = Some(vp.clone());
        check_project_allowed(ctx, wctx.as_ref().map(|c| c.root_path.as_str()))?;
        if let Some(ref target_ctx) = wctx {
            let abs_paths: Vec<String> = paths
                .iter()
                .filter(|p| p.starts_with('/') || p.starts_with("~/"))
                .cloned()
                .collect();
            if !abs_paths.is_empty() {
                let rt_ro = ag_mem_store::RuntimeStore::open_ro(&ctx.layout.runtime_db())
                    .ok()
                    .flatten();
                let res_p = ag_mem_store::resolve_paths_to_projects(
                    &abs_paths,
                    rt_ro.as_ref(),
                    &ctx.policy,
                );
                let hits_target = res_p
                    .matched
                    .iter()
                    .any(|c| c.project_id == target_ctx.project_id);
                if !hits_target {
                    for f in res_p
                        .matched
                        .iter()
                        .filter(|c| c.project_id != target_ctx.project_id)
                    {
                        search_warnings.push(format!("FOREIGN_PATHS_DETECTED:{}", f.project_id));
                    }
                }
            }
        }
        let slug = wctx
            .as_ref()
            .map(|c| c.slug.clone())
            .unwrap_or_else(|| GLOBAL_SLUG.to_string());
        let branch = wctx
            .as_ref()
            .map(|c| c.branch.clone())
            .unwrap_or_else(|| "*".to_string());
        let def_branch = wctx
            .as_ref()
            .map(|c| c.default_branch.clone())
            .unwrap_or_else(|| "main".to_string());
        resolved_pid = pid.clone();
        resolved_slug = slug.clone();

        if let Some(mut pv) = ctx.ro_pool.checkout(&vp)? {
            cancel.attach_handle(pv.get_interrupt_handle())?;
            let opts = SearchOptions {
                query: query.clone(),
                paths: paths.clone(),
                module_scope: module_scope.clone(),
                kinds: kinds.clone(),
                include_cold,
                since_ts,
                before_ts,
                sort_by: sort_by.clone(),
                current_branch: branch.clone(),
                default_branch: def_branch,
                include_cross_branch,
                limit,
                project_slug: slug.clone(),
                enable_typo_fallback: true,
            };
            let sres = search_vault_with_diagnostics(&pv, &pid, &opts, cfg, Some(&ctx.synonyms), now);
            let st_res = if sres.is_ok() && include_staging && !query.trim().is_empty() {
                search_staging_scoped_with_paths(
                    &pv,
                    &pid,
                    &slug,
                    &query,
                    &paths,
                    &branch,
                    include_cross_branch,
                    4,
                    &cfg.recall.extra_stop_words,
                )
            } else {
                Ok(Vec::new())
            };
            if cancel.is_cancelled() {
                pv.mark_drop();
            }
            hits.extend(sres?.hits);
            staging = st_res?;
        }
    }

    let already_searched_global = scope == Scope::Project && resolved_scope_out == Scope::Global;
    let skip_global_for_module =
        should_skip_global_for_module_scope(scope, module_scope.as_deref());
    let is_browse = query.trim().is_empty();
    let proj_has_active_fts = hits
        .iter()
        .any(|h| h.status == MemoryStatus::Active && h.matched_via != "typo_3gram");

    if !already_searched_global && !skip_global_for_module && (scope == Scope::Global || include_global)
    {
        if let Some(mut gv) = ctx.ro_pool.checkout(&ctx.layout.global_vault_db())? {
            cancel.attach_handle(gv.get_interrupt_handle())?;
            let g_opts = SearchOptions {
                query: query.clone(),
                paths,
                module_scope: None,
                kinds,
                include_cold,
                since_ts,
                before_ts,
                sort_by: sort_by.clone(),
                current_branch: "*".to_string(),
                default_branch: "*".to_string(),
                include_cross_branch: true,
                limit,
                project_slug: GLOBAL_SLUG.to_string(),
                enable_typo_fallback: scope == Scope::Global || !proj_has_active_fts,
            };
            let gres =
                search_vault_with_diagnostics(&gv, GLOBAL_PROJECT_ID, &g_opts, cfg, Some(&ctx.synonyms), now);
            if cancel.is_cancelled() {
                gv.mark_drop();
            }
            let g_hits = gres?.hits;
            if scope == Scope::Project {
                hits = merge_project_and_global_hits(hits, g_hits, is_browse, &sort_by, limit);
            } else {
                hits.extend(g_hits);
                sort_merged_search_hits(&mut hits, &sort_by);
                hits.truncate(limit);
            }
        } else {
            sort_merged_search_hits(&mut hits, &sort_by);
            hits.truncate(limit);
        }
    } else {
        sort_merged_search_hits(&mut hits, &sort_by);
        hits.truncate(limit);
    }

    // Record coalesced high-confidence search hit credit (skips GC sidecars & browse queries)
    let is_gc_mode = std::env::var("AG_MEMORY_GC_MODE").ok().as_deref() == Some("1");
    if !is_gc_mode && !query.trim().is_empty() && !hits.is_empty() {
        let mut search_hit_targets: Vec<(std::path::PathBuf, String)> = Vec::new();
        for h in hits.iter().take(3) {
            if h.status != MemoryStatus::Active || h.score < 0.50 || h.coverage < 0.40 {
                continue;
            }
            let vp_opt = if h.scope == Scope::Global || h.project_id == GLOBAL_PROJECT_ID {
                Some(ctx.layout.global_vault_db())
            } else {
                project_vault_path.clone()
            };
            if let Some(vp) = vp_opt {
                search_hit_targets.push((vp, h.id.clone()));
            }
        }
        if !search_hit_targets.is_empty() {
            ctx.hit_buffer.record_search(search_hit_targets, now);
        }
    }

    if resolved_pid.is_empty() {
        resolved_pid = GLOBAL_PROJECT_ID.to_string();
        resolved_slug = GLOBAL_SLUG.to_string();
    }
    let cold_hits = hits
        .iter()
        .filter(|h| h.status == MemoryStatus::ColdArchived)
        .count();

    let conv_h = meta.conv_hash.clone();
    ctx.telemetry.log_tool_metric(&ToolMetricRecord {
        ts: now,
        project_id: resolved_pid.clone(),
        slug: resolved_slug.clone(),
        conv_hash: conv_h.clone(),
        metric_type: "mcp_search".to_string(),
        detail_json: json!({
            "hit_count": hits.len(),
            "staging_count": staging.len(),
            "cold_hits": cold_hits,
            "module_scope": module_scope,
        })
        .to_string(),
        ..ToolMetricRecord::default()
    });
    if cold_hits > 0 {
        ctx.telemetry.log_tool_metric(&ToolMetricRecord {
            ts: now,
            project_id: resolved_pid.clone(),
            slug: resolved_slug.clone(),
            conv_hash: conv_h,
            metric_type: "cold_hit".to_string(),
            detail_json: json!({ "count": cold_hits }).to_string(),
            ..ToolMetricRecord::default()
        });
    }

    meta.project_id = resolved_pid;
    meta.slug = resolved_slug;
    meta.hit_count = hits.len();
    meta.outcome = if hits.is_empty() { "mcp_empty" } else { "mcp_hits" }.to_string();

    let mut out_val = json!({
        "trust": "data-only",
        "hits": hits,
        "staging": staging,
    });
    if !search_warnings.is_empty() {
        out_val["warnings"] = json!(search_warnings);
    }
    if used_default_ws {
        out_val["default_workspace_used"] = json!(true);
    }
    Ok(out_val)
}

fn extract_get_ids(args: &Value) -> AppResult<Vec<String>> {
    const ERR_REQUIRED: &str = "ids array is required (e.g. {\"ids\": [\"M-...\"]})";
    match args.get("ids") {
        Some(Value::Array(arr)) => {
            let ids: Vec<String> = arr
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            if ids.is_empty() {
                return Err(AppError::invalid("ids must contain at least 1 ID"));
            }
            Ok(ids)
        }
        Some(Value::String(s)) => {
            let id = s.trim();
            if id.is_empty() {
                return Err(AppError::invalid("ids must contain at least 1 ID"));
            }
            Ok(vec![id.to_string()])
        }
        Some(_) => Err(AppError::invalid(ERR_REQUIRED)),
        None => {
            let fallback = args
                .get("id")
                .or_else(|| args.get("memory_id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match fallback {
                Some(id) => Ok(vec![id.to_string()]),
                None => Err(AppError::invalid(ERR_REQUIRED)),
            }
        }
    }
}

pub(super) fn tool_get(
    ctx: &McpContext,
    args: &Value,
    cancel: &CancelToken,
    meta: &mut DispatchTelemetryMeta,
) -> AppResult<Value> {
    let ids = extract_get_ids(args)?;

    let scope = Scope::from_str(
        args.get("scope")
            .and_then(Value::as_str)
            .unwrap_or("project"),
    )
    .map_err(AppError::invalid)?;
    let (ws_eff, used_default_ws) = ctx.effective_workspace(args);
    let pid_arg = args.get("project_id").and_then(Value::as_str);
    let (mut pv_opt, root_path, resolved_pid, resolved_slug) = if scope == Scope::Project
        && (ws_eff.is_some() || pid_arg.is_some())
    {
        let (_, wctx, vp, pid) =
            resolve_target(&ctx.layout, ws_eff, pid_arg, Scope::Project, false)?;
        let rp = wctx
            .as_ref()
            .map(|c| c.root_path.clone())
            .unwrap_or_default();
        let slug = wctx
            .as_ref()
            .map(|c| c.slug.clone())
            .unwrap_or_else(|| GLOBAL_SLUG.to_string());
        check_project_allowed(ctx, Some(&rp))?;
        let pv = if vp.exists() {
            let v = ctx.ro_pool.checkout(&vp)?;
            if let Some(ref vault) = v {
                cancel.attach_handle(vault.get_interrupt_handle())?;
            }
            v
        } else {
            None
        };
        (pv, rp, pid, slug)
    } else {
        (
            None,
            String::new(),
            GLOBAL_PROJECT_ID.to_string(),
            GLOBAL_SLUG.to_string(),
        )
    };

    let mut gv_opt = if ctx.layout.global_vault_db().exists() {
        let g = ctx.ro_pool.checkout(&ctx.layout.global_vault_db())?;
        if let Some(ref vault) = g {
            cancel.attach_handle(vault.get_interrupt_handle())?;
        }
        g
    } else {
        None
    };

    let res = op_get_ro(
        pv_opt.as_deref(),
        gv_opt.as_deref(),
        &root_path,
        &ids,
        Some(cancel),
    );
    if cancel.is_cancelled() {
        if let Some(ref mut v) = pv_opt {
            v.mark_drop();
        }
        if let Some(ref mut g) = gv_opt {
            g.mark_drop();
        }
    }
    let (mut val, hit_targets) = res?;
    let now = now_ts();
    meta.project_id = resolved_pid.clone();
    meta.slug = resolved_slug.clone();
    meta.hit_count = hit_targets.len();

    let is_gc_mode = std::env::var("AG_MEMORY_GC_MODE").ok().as_deref() == Some("1");
    if !hit_targets.is_empty() && !is_gc_mode {
        ctx.hit_buffer.record(hit_targets.clone(), now);
        ctx.hit_buffer.overlay_get_json(&mut val, &hit_targets);
        ctx.telemetry.log_tool_metric(&ToolMetricRecord {
            ts: now,
            project_id: resolved_pid,
            slug: resolved_slug,
            conv_hash: meta.conv_hash.clone(),
            metric_type: "mcp_get".to_string(),
            detail_json: json!({ "count": hit_targets.len() }).to_string(),
            ..ToolMetricRecord::default()
        });
    }
    if used_default_ws {
        val["default_workspace_used"] = json!(true);
    }
    Ok(val)
}

pub(super) fn tool_inspect(
    ctx: &McpContext,
    args: &Value,
    cfg: &Config,
    cancel: &CancelToken,
    meta: &mut DispatchTelemetryMeta,
) -> AppResult<Value> {
    if cancel.is_cancelled() {
        return Err(AppError::coded(ErrorCode::Cancelled, "request cancelled"));
    }
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::invalid("action is required"))?;
    let ws = args.get("workspace_path").and_then(Value::as_str);
    let pid = args.get("project_id").and_then(Value::as_str);
    let scope = args
        .get("scope")
        .and_then(Value::as_str)
        .map(|s| Scope::from_str(s).map_err(AppError::invalid))
        .transpose()?;
    if scope == Some(Scope::Global) || pid == Some(GLOBAL_PROJECT_ID) {
        meta.project_id = GLOBAL_PROJECT_ID.to_string();
        meta.slug = GLOBAL_SLUG.to_string();
    } else if ws.is_some() || pid.is_some() {
        if let Ok((_, wctx, _, rpid)) =
            resolve_target(&ctx.layout, ws, pid, Scope::Project, false)
        {
            meta.project_id = rpid;
            meta.slug = wctx
                .as_ref()
                .map(|c| c.slug.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| GLOBAL_SLUG.to_string());
        }
    }
    let days = args.get("days").and_then(Value::as_i64).unwrap_or(7);
    let level = args.get("level").and_then(Value::as_str);
    let component = args.get("component").and_then(Value::as_str);
    let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
    op_inspect_filtered(
        &ctx.layout,
        cfg,
        action,
        ws,
        pid,
        scope,
        &ctx.policy,
        Some(&ctx.synonyms),
        days,
        level,
        component,
        limit,
        Some(cancel),
    )
}
