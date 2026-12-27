use super::{check_project_allowed, CancelToken, DispatchTelemetryMeta, McpContext};
use ag_mem_engine::{
    op_get_ro, op_inspect_filtered, resolve_target, search_staging_scoped_with_paths,
    search_vault_with_trace, SearchOptions,
};
use ag_mem_store::TelemetryStore;
use ag_mem_types::{
    now_ts, sha256_hex, AppError, AppResult, Config, ErrorCode, MemoryKind, MemoryLayer,
    PreGateCandidate, QueryMode, RecallOutcomeRecord, RecallTraceRecord, Scope,
    GLOBAL_PROJECT_ID, GLOBAL_SLUG,
};
use serde_json::{json, Value};
use std::collections::HashSet;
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
    let layer = args
        .get("layer")
        .and_then(Value::as_str)
        .map(|s| MemoryLayer::from_str(s).map_err(AppError::invalid))
        .transpose()?;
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
    let mut resolved_pid = String::new();
    let mut resolved_slug = String::new();

    if scope == Scope::Project {
        let ws = args.get("workspace_path").and_then(Value::as_str);
        let pid_arg = args.get("project_id").and_then(Value::as_str);
        let (_, wctx, vp, pid) = resolve_target(&ctx.layout, ws, pid_arg, Scope::Project, false)?;
        check_project_allowed(ctx, wctx.as_ref().map(|c| c.root_path.as_str()))?;
        let slug = wctx
            .as_ref()
            .map(|c| c.slug.clone())
            .unwrap_or_else(|| "project".to_string());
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
                mode: QueryMode::PrecisionQuery,
                paths: paths.clone(),
                kinds: kinds.clone(),
                layer,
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
            let sres = search_vault_with_trace(
                &pv,
                &pid,
                &opts,
                cfg,
                Some(&ctx.synonyms),
                Some(pv.learned_vocab()),
                now,
            );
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

    if scope == Scope::Global || include_global {
        if let Some(mut gv) = ctx.ro_pool.checkout(&ctx.layout.global_vault_db())? {
            cancel.attach_handle(gv.get_interrupt_handle())?;
            let g_opts = SearchOptions {
                query: query.clone(),
                mode: QueryMode::PrecisionQuery,
                paths,
                kinds,
                layer,
                since_ts,
                before_ts,
                sort_by: sort_by.clone(),
                current_branch: "*".to_string(),
                default_branch: "*".to_string(),
                include_cross_branch: true,
                limit,
                project_slug: GLOBAL_SLUG.to_string(),
                enable_typo_fallback: true,
            };
            let gres = search_vault_with_trace(
                &gv,
                GLOBAL_PROJECT_ID,
                &g_opts,
                cfg,
                Some(&ctx.synonyms),
                Some(gv.learned_vocab()),
                now,
            );
            if cancel.is_cancelled() {
                gv.mark_drop();
            }
            hits.extend(gres?.hits);
        }
    }

    if sort_by == "recent" {
        hits.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| b.score.total_cmp(&a.score))
        });
    } else {
        hits.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| b.updated_at.cmp(&a.updated_at))
        });
    }
    hits.truncate(limit);

    let hit_ids: Vec<String> = hits.iter().map(|h| h.id.clone()).collect();
    if resolved_pid.is_empty() {
        resolved_pid = GLOBAL_PROJECT_ID.to_string();
        resolved_slug = GLOBAL_SLUG.to_string();
    }
    ctx.recent_searches.record(&resolved_pid, now, hit_ids.clone());
    let trace_id = format!("M-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let conv_hash = args
        .get("_meta")
        .and_then(|m| m.get("conversationId"))
        .and_then(Value::as_str)
        .map(ag_mem_types::conv_hash)
        .unwrap_or_default();
    ctx.telemetry.log_recall_trace(&RecallTraceRecord {
        trace_id: trace_id.clone(),
        ts: now,
        source: "mcp_search".to_string(),
        project_id: resolved_pid.clone(),
        slug: resolved_slug.clone(),
        conv_hash,
        query_hash: sha256_hex(query.trim().as_bytes()).chars().take(24).collect(),
        query_len_chars: query.chars().count() as i64,
        candidate_count: hits.len() as i64,
        injected_count: hits.len() as i64,
        staging_injected_count: staging.len() as i64,
        top_score: hits.first().map_or(0.0, |h| h.score),
        top_cov: hits.first().map_or(0.0, |h| h.coverage),
        top_dom_w: hits.first().map_or(0.0, |h| h.domain_weight),
        gate_outcome: if hits.is_empty() && staging.is_empty() {
            "mcp_empty".to_string()
        } else {
            "mcp_hits".to_string()
        },
        injected_ids_json: serde_json::to_string(&hit_ids).unwrap_or_else(|_| "[]".to_string()),
        pre_gate_top_json: "[]".to_string(),
        arm: "control".to_string(),
        ..RecallTraceRecord::default()
    });
    meta.project_id = resolved_pid;
    meta.slug = resolved_slug;
    meta.hit_count = hits.len();
    meta.trace_id = Some(trace_id);
    meta.outcome = if hits.is_empty() { "mcp_empty" } else { "mcp_hits" }.to_string();

    Ok(json!({
        "trust": "data-only",
        "hits": hits,
        "staging": staging,
    }))
}

pub(super) fn tool_get(
    ctx: &McpContext,
    args: &Value,
    cancel: &CancelToken,
    meta: &mut DispatchTelemetryMeta,
) -> AppResult<Value> {
    let ids: Vec<String> = args
        .get("ids")
        .and_then(Value::as_array)
        .ok_or_else(|| AppError::invalid("ids array is required"))?
        .iter()
        .filter_map(Value::as_str)
        .map(ToString::to_string)
        .collect();
    if ids.is_empty() {
        return Err(AppError::invalid("ids must contain at least 1 ID"));
    }

    let scope = Scope::from_str(
        args.get("scope")
            .and_then(Value::as_str)
            .unwrap_or("project"),
    )
    .map_err(AppError::invalid)?;
    let (mut pv_opt, root_path) = if scope == Scope::Project
        && (args.get("workspace_path").is_some() || args.get("project_id").is_some())
    {
        let ws = args.get("workspace_path").and_then(Value::as_str);
        let pid_arg = args.get("project_id").and_then(Value::as_str);
        let (_, wctx, vp, _) = resolve_target(&ctx.layout, ws, pid_arg, Scope::Project, false)?;
        let rp = wctx
            .as_ref()
            .map(|c| c.root_path.clone())
            .unwrap_or_default();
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
        (pv, rp)
    } else {
        (None, String::new())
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
    let resolved_pid = if scope == Scope::Global {
        GLOBAL_PROJECT_ID.to_string()
    } else if let Some(p) = args.get("project_id").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        p.to_string()
    } else if !root_path.is_empty() {
        resolve_target(&ctx.layout, Some(&root_path), None, Scope::Project, false)
            .map(|(_, _, _, pid)| pid)
            .unwrap_or_default()
    } else {
        String::new()
    };
    meta.project_id = resolved_pid.clone();
    meta.hit_count = hit_targets.len();

    if !hit_targets.is_empty() {
        ctx.hit_buffer.record(hit_targets.clone(), now);
        ctx.hit_buffer.overlay_get_json(&mut val, &hit_targets);
        attribute_mcp_get_outcomes(ctx, &resolved_pid, args, &val, &hit_targets, now);
    }
    Ok(val)
}

/// Two-Tier production-ready attribution (zero dependency on `conversation_id`):
/// - Tier 1: explicit `_meta.conversationId` exact match if host supplies it.
/// - Tier 2: 300s `recall_traces` lookup (cross-project for `__global__`) + 120s
///   `RecentMcpSearchCache` + multi-tab ambiguity guard (`>=2` concurrent sessions -> `trace_id=""`).
fn memory_created_after(get_val: &Value, memory_id: &str, ts: i64) -> bool {
    get_val
        .get("memories")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|m| m.get("id").and_then(Value::as_str) == Some(memory_id))
        })
        .and_then(|m| m.get("created_at").and_then(Value::as_i64))
        .is_some_and(|created_at| created_at > ts)
}

fn attribute_mcp_get_outcomes(
    ctx: &McpContext,
    project_id: &str,
    args: &Value,
    get_val: &Value,
    hit_targets: &[(std::path::PathBuf, String)],
    now: i64,
) {
    let explicit_conv = args
        .get("_meta")
        .and_then(|m| m.get("conversationId"))
        .and_then(Value::as_str)
        .map(ag_mem_types::conv_hash);

    let Ok(Some(tel_ro)) = TelemetryStore::open_ro(&ctx.layout.telemetry_db()) else {
        return;
    };
    let since_300 = now - 300;
    let is_global_scope = project_id == GLOBAL_PROJECT_ID || project_id.is_empty();
    let traces = tel_ro
        .query_recent_hook_traces(
            if is_global_scope { None } else { Some(project_id) },
            since_300,
            64,
        )
        .unwrap_or_default();

    for (_, mid) in hit_targets {
        if !mid.starts_with("M-") {
            continue;
        }
        let scoped_traces: Vec<_> = if let Some(ref ch) = explicit_conv {
            traces.iter().filter(|t| &t.conv_hash == ch).collect()
        } else {
            traces.iter().collect()
        };
        let active_convs: HashSet<&str> = scoped_traces
            .iter()
            .filter(|t| !t.conv_hash.is_empty())
            .map(|t| t.conv_hash.as_str())
            .collect();

        // Check unique injected match -> `mcp_get_click`
        let inj_matches: Vec<_> = scoped_traces
            .iter()
            .filter(|t| {
                let inj: Vec<String> =
                    serde_json::from_str(&t.injected_ids_json).unwrap_or_default();
                inj.iter().any(|id| id == mid)
            })
            .collect();

        if !inj_matches.is_empty() {
            let distinct_convs: HashSet<&str> = inj_matches
                .iter()
                .filter(|t| !t.conv_hash.is_empty())
                .map(|t| t.conv_hash.as_str())
                .collect();
            if distinct_convs.len() == 1 || (distinct_convs.is_empty() && inj_matches.len() == 1) {
                let t = inj_matches[0];
                ctx.telemetry.log_recall_outcome(&RecallOutcomeRecord {
                    ts: now,
                    trace_id: t.trace_id.clone(),
                    project_id: t.project_id.clone(),
                    memory_id: mid.clone(),
                    conv_hash: t.conv_hash.clone(),
                    outcome_type: "mcp_get_click".to_string(),
                    root_cause: "none".to_string(),
                    latency_to_outcome_sec: (now - t.ts).max(0),
                    weight: 1.0,
                    details_json: "{}".to_string(),
                    ..RecallOutcomeRecord::default()
                });
            } else if distinct_convs.len() >= 2 {
                ctx.telemetry.log_recall_outcome(&RecallOutcomeRecord {
                    ts: now,
                    trace_id: String::new(),
                    project_id: project_id.to_string(),
                    memory_id: mid.clone(),
                    conv_hash: String::new(),
                    outcome_type: "mcp_get_click".to_string(),
                    root_cause: "none".to_string(),
                    latency_to_outcome_sec: 0,
                    weight: 0.0,
                    details_json: json!({ "ambiguous_concurrent_sessions": distinct_convs.len() })
                        .to_string(),
                    ..RecallOutcomeRecord::default()
                });
            }
            continue;
        }

        // Check rescue_search via 120s RecentMcpSearchCache
        let from_recent_search = ctx.recent_searches.contains_recent(project_id, mid, now)
            || ctx
                .recent_searches
                .contains_recent(GLOBAL_PROJECT_ID, mid, now);
        if from_recent_search {
            if active_convs.len() == 1 {
                if let Some(t) = scoped_traces.first() {
                    let pre_cands: Vec<PreGateCandidate> =
                        serde_json::from_str(&t.pre_gate_top_json).unwrap_or_default();
                    let in_pre_gate = pre_cands.iter().any(|c| &c.id == mid);
                    let root_cause = if in_pre_gate
                        || matches!(
                            t.gate_outcome.as_str(),
                            "skipped_cooldown" | "skipped_same_topic" | "skipped_max_injections"
                        ) {
                        "gate_filtered"
                    } else if memory_created_after(get_val, mid, t.ts) {
                        "corpus_missing_or_stale"
                    } else {
                        "lexical_or_vocab_gap"
                    };
                    ctx.telemetry.log_recall_outcome(&RecallOutcomeRecord {
                        ts: now,
                        trace_id: t.trace_id.clone(),
                        project_id: t.project_id.clone(),
                        memory_id: mid.clone(),
                        conv_hash: t.conv_hash.clone(),
                        outcome_type: "rescue_search".to_string(),
                        root_cause: root_cause.to_string(),
                        latency_to_outcome_sec: (now - t.ts).max(0),
                        weight: 1.0,
                        details_json: "{}".to_string(),
                        ..RecallOutcomeRecord::default()
                    });
                }
            } else if active_convs.len() >= 2 {
                // Multi-tab ambiguity guard: record with EMPTY trace_id so optimizer strictly excludes it
                ctx.telemetry.log_recall_outcome(&RecallOutcomeRecord {
                    ts: now,
                    trace_id: String::new(),
                    project_id: project_id.to_string(),
                    memory_id: mid.clone(),
                    conv_hash: String::new(),
                    outcome_type: "rescue_search".to_string(),
                    root_cause: "none".to_string(),
                    latency_to_outcome_sec: 0,
                    weight: 0.0,
                    details_json: json!({ "ambiguous_concurrent_sessions": active_convs.len() })
                        .to_string(),
                    ..RecallOutcomeRecord::default()
                });
            }
        }
    }
}

pub(super) fn tool_inspect(
    ctx: &McpContext,
    args: &Value,
    cfg: &Config,
    cancel: &CancelToken,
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
    let include_review = args
        .get("include_review")
        .and_then(Value::as_bool)
        .unwrap_or(false);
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
        include_review,
        days,
        level,
        component,
        limit,
        Some(cancel),
    )
}
