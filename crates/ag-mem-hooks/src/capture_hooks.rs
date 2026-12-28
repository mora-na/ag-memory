use crate::recall_hooks::HookRunMeta;
use crate::transcript::{
    classify_isolation, extract_tail_assistant_conclusion, scan_transcript_incremental,
};
use ag_mem_engine::render_index_map;
use ag_mem_store::{
    normalize_rel_path, normalize_scope_branch, resolve_workspace_with_mode, OpenProfile,
    ResolveMode, RuntimeStore, TelemetryStore, VaultStore, WorkspaceContext,
};
use ag_mem_text::{
    classify_command, contains_secret, derive_path_module, is_secret_path, redact_secrets,
    scrub_text,
};
use ag_mem_types::{
    conv_hash, now_ts, sha256_hex, AppResult, Config, DataLayout, HookOutput, HookPayload,
    PendingCmdRecord, Scope,
};
use rusqlite::{params, OptionalExtension};
use std::collections::HashSet;
use std::path::Path;

const PENDING_CMD_TTL_SEC: i64 = 1800;
const BG_CMD_TTL_SEC: i64 = 7200;
const MAX_RESEARCH_CONCLUSIONS_PER_SESSION: i64 = 3;

#[allow(clippy::too_many_arguments)]
pub fn flush_user_why_crash_ordered(
    runtime: &RuntimeStore,
    vault: &VaultStore,
    chash: &str,
    ctx: &WorkspaceContext,
    conv_id: &str,
    tool_name: &str,
    target_paths: &[String],
    idempotency_ttl_days: i64,
    now: i64,
    simulate_crash_before_ack: bool,
) -> AppResult<bool> {
    let Some((why_text, seq)) = runtime.peek_pending_user_why(chash)? else {
        return Ok(false);
    };
    let idem_key = format!("why:{chash}:{seq}");
    let payload_json = serde_json::to_string(&serde_json::json!({ "why": why_text }))?;

    let norm_branch = normalize_scope_branch(Scope::Project, None, &ctx.branch, &ctx.default_branch);
    let _inserted = vault.append_wal_idempotent(
        Some(&idem_key),
        &ctx.project_id,
        conv_id,
        &norm_branch,
        "user_why",
        tool_name,
        target_paths,
        &payload_json,
        false,
        false,
        now,
        idempotency_ttl_days,
    )?;

    if simulate_crash_before_ack {
        return Ok(true);
    }

    runtime.ack_user_why_flushed(chash, seq, &ctx.project_id, now)?;
    Ok(true)
}

enum ReconcileAction {
    SyncExit {
        cmd: PendingCmdRecord,
        exit_code: i32,
        error_tail: String,
        line_end_offset: i64,
    },
    BgCompleted {
        cmd: PendingCmdRecord,
        exit_code: i32,
        error_tail: String,
        line_end_offset: i64,
    },
    BgExpired {
        cmd: PendingCmdRecord,
        line_end_offset: i64,
    },
    BgLaunched {
        cmd: PendingCmdRecord,
        task_id: String,
        line_end_offset: i64,
    },
}

impl ReconcileAction {
    fn sort_key(&self) -> (i64, i64) {
        match self {
            Self::SyncExit {
                cmd,
                line_end_offset,
                ..
            }
            | Self::BgCompleted {
                cmd,
                line_end_offset,
                ..
            }
            | Self::BgExpired {
                cmd,
                line_end_offset,
            }
            | Self::BgLaunched {
                cmd,
                line_end_offset,
                ..
            } => (*line_end_offset, cmd.step_idx),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn reconcile_pending_cmds_crash_ordered(
    layout: &DataLayout,
    runtime: &RuntimeStore,
    conv_id: &str,
    chash: &str,
    transcript_path: &str,
    cfg: &Config,
    now: i64,
    simulate_crash_before_ack: bool,
) -> AppResult<usize> {
    let _ = runtime.expire_stale_pending_cmds(chash, PENDING_CMD_TTL_SEC, BG_CMD_TTL_SEC, now);
    let pending = runtime.list_pending_cmds(chash)?;
    if pending.is_empty() {
        return Ok(0);
    }
    let srow = runtime.get_session_seen(chash)?;
    let (prev_ino, prev_off, mut last_failed_cats) = srow
        .map(|s| (s.transcript_inode, s.transcript_offset, s.last_failed_cats))
        .unwrap_or((0, 0, Vec::new()));

    let Some(scan) = scan_transcript_incremental(transcript_path, prev_ino, prev_off) else {
        return Ok(0);
    };

    let mut actions: Vec<ReconcileAction> = Vec::new();
    let mut unmatched = 0usize;

    for cmd in pending {
        if let Some(exit_info) = scan.cmd_exits.get(&cmd.step_idx) {
            actions.push(ReconcileAction::SyncExit {
                cmd,
                exit_code: exit_info.exit_code,
                error_tail: exit_info.error_tail.clone(),
                line_end_offset: exit_info.line_end_offset,
            });
            continue;
        }
        let known_tid = (!cmd.task_id.is_empty())
            .then(|| cmd.task_id.clone())
            .or_else(|| scan.bg_launched.get(&cmd.step_idx).map(|b| b.task_id.clone()));
        if let Some(tid) = known_tid {
            if let Some(done) = scan.bg_completed.get(&tid) {
                if done.expired {
                    actions.push(ReconcileAction::BgExpired {
                        cmd,
                        line_end_offset: done.line_end_offset,
                    });
                } else if let Some(code) = done.exit_code {
                    actions.push(ReconcileAction::BgCompleted {
                        cmd,
                        exit_code: code,
                        error_tail: done.error_tail.clone(),
                        line_end_offset: done.line_end_offset,
                    });
                } else {
                    unmatched += 1;
                }
                continue;
            }
            if cmd.task_id.is_empty() {
                if let Some(bl) = scan.bg_launched.get(&cmd.step_idx) {
                    actions.push(ReconcileAction::BgLaunched {
                        cmd,
                        task_id: bl.task_id.clone(),
                        line_end_offset: bl.line_end_offset,
                    });
                    unmatched += 1;
                    continue;
                }
            }
        }
        unmatched += 1;
    }

    actions.sort_by_key(ReconcileAction::sort_key);

    let mut reconciled = 0usize;
    let mut max_matched_offset = prev_off;
    let mut saw_unacked_crash = false;

    let emit_cmd_event = |cmd: &PendingCmdRecord,
                          exit_code: i32,
                          error_tail: &str,
                          failed_cats: &mut Vec<String>|
     -> AppResult<()> {
        let Some(proj) = runtime.get_project_by_id(&cmd.project_id)? else {
            return Ok(());
        };
        let vp = layout.vaults_dir().join(&proj.vault_file);
        let vault = VaultStore::open_with_profile_rw(&vp, OpenProfile::HookRw)?;
        let event_type = if exit_code != 0 {
            Some("cmd_fail")
        } else if failed_cats.iter().any(|c| c == &cmd.cmd_cat) {
            Some("cmd_fix")
        } else {
            None
        };
        if let Some(etype) = event_type {
            let idem_key = format!("cmd:{}", cmd.cmd_key);
            let mut payload_val = serde_json::json!({
                "category": cmd.cmd_cat,
                "skeleton": cmd.cmd_skeleton,
                "exit_code": exit_code,
            });
            if !error_tail.is_empty() {
                payload_val["error_tail"] = serde_json::Value::String(error_tail.to_string());
            }
            let payload_json = serde_json::to_string(&payload_val)?;
            let branch = if cmd.scope_branch.trim().is_empty() {
                "*"
            } else {
                cmd.scope_branch.trim()
            };
            let _ = vault.append_wal_idempotent(
                Some(&idem_key),
                &cmd.project_id,
                conv_id,
                branch,
                etype,
                "run_command",
                &[],
                &payload_json,
                true,
                false,
                now,
                cfg.retention.wal_idempotency_days,
            )?;
            let (p_cnt, oldest) = vault.pending_wal_stats(&cmd.project_id)?;
            let _ = runtime.update_project_pending_stats(&cmd.project_id, p_cnt, oldest, now);

            if etype == "cmd_fail" {
                if !failed_cats.iter().any(|c| c == &cmd.cmd_cat) {
                    failed_cats.push(cmd.cmd_cat.clone());
                }
            } else {
                failed_cats.retain(|c| c != &cmd.cmd_cat);
            }
            let _ = runtime.update_last_failed_cats(chash, failed_cats, now);
        }
        Ok(())
    };

    for act in actions {
        match act {
            ReconcileAction::SyncExit {
                cmd,
                exit_code,
                error_tail,
                line_end_offset,
            }
            | ReconcileAction::BgCompleted {
                cmd,
                exit_code,
                error_tail,
                line_end_offset,
            } => {
                if line_end_offset > max_matched_offset {
                    max_matched_offset = line_end_offset;
                }
                emit_cmd_event(&cmd, exit_code, &error_tail, &mut last_failed_cats)?;
                if simulate_crash_before_ack {
                    saw_unacked_crash = true;
                    reconciled += 1;
                    continue;
                }
                runtime.ack_pending_cmd(&cmd.cmd_key, now)?;
                reconciled += 1;
            }
            ReconcileAction::BgExpired {
                cmd,
                line_end_offset,
            } => {
                if line_end_offset > max_matched_offset {
                    max_matched_offset = line_end_offset;
                }
                if !simulate_crash_before_ack {
                    runtime.mark_pending_cmd_expired(&cmd.cmd_key, now)?;
                } else {
                    saw_unacked_crash = true;
                }
                reconciled += 1;
            }
            ReconcileAction::BgLaunched {
                cmd,
                task_id,
                line_end_offset,
            } => {
                if line_end_offset > max_matched_offset {
                    max_matched_offset = line_end_offset;
                }
                if !simulate_crash_before_ack {
                    let _ = runtime.mark_pending_cmd_backgrounded(&cmd.cmd_key, &task_id, now);
                } else {
                    saw_unacked_crash = true;
                }
            }
        }
    }

    if !saw_unacked_crash {
        let next_off = if unmatched == 0 {
            scan.eof_offset.max(prev_off)
        } else {
            max_matched_offset.max(prev_off)
        };
        let _ = runtime.update_transcript_cursor(chash, scan.inode, next_off, now);
    }

    Ok(reconciled)
}

fn subagent_has_file_edits(vault: &VaultStore, project_id: &str, conv_id: &str) -> bool {
    vault
        .conn()
        .query_row(
            "SELECT 1 FROM wal_events WHERE project_id = ?1 AND conversation_id = ?2 AND event_type = 'file_edit' LIMIT 1",
            params![project_id, conv_id],
            |_| Ok(1i64),
        )
        .optional()
        .ok()
        .flatten()
        .is_some()
}

fn extract_edit_summary(args: &serde_json::Value) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for key in ["Replacement", "ReplacementContent", "Content", "content", "new_str"] {
        if let Some(s) = args.get(key).and_then(|v| v.as_str()) {
            if !s.trim().is_empty() {
                parts.push(s);
                break;
            }
        }
    }
    if parts.is_empty() {
        if let Some(edits) = args.get("Edits").and_then(|v| v.as_array()) {
            for e in edits {
                for key in ["Replacement", "ReplacementContent"] {
                    if let Some(s) = e.get(key).and_then(|v| v.as_str()) {
                        if !s.trim().is_empty() {
                            parts.push(s);
                        }
                    }
                }
            }
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        scrub_text(&parts.join("\n"), 300)
    }
}

/// Extract queried paths/modules/ids when `PostToolUse` observes an `ag-memory_store` MCP call
/// (supports both `call_mcp_tool` wrapper and direct `ag-memory_store*` tool names).
fn extract_mcp_prefetch_keys(tool_name: &str, args: &serde_json::Value) -> Vec<String> {
    let (eff_tool, eff_args) = if tool_name == "call_mcp_tool" {
        let srv = args
            .get("ServerName")
            .or_else(|| args.get("server_name"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if srv != "ag-memory_store" {
            return Vec::new();
        }
        let tn = args
            .get("ToolName")
            .or_else(|| args.get("tool_name"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let inner = args
            .get("Arguments")
            .or_else(|| args.get("arguments"))
            .unwrap_or(&serde_json::Value::Null);
        (tn, inner)
    } else if let Some(rest) = tool_name.strip_prefix("ag-memory_store") {
        let tn = rest.trim_start_matches(['_', '.', ':']);
        (tn, args)
    } else {
        return Vec::new();
    };

    if !matches!(eff_tool, "search" | "get") {
        return Vec::new();
    }

    let mut keys = Vec::new();
    if let Some(ms) = eff_args.get("module_scope").and_then(|v| v.as_str()) {
        let t = ms.trim().trim_end_matches('/');
        if !t.is_empty() {
            keys.push(format!("mod:{t}"));
        }
    }
    if let Some(paths) = eff_args.get("paths").and_then(|v| v.as_array()) {
        for p in paths.iter().filter_map(|v| v.as_str()) {
            let t = p.trim();
            if !t.is_empty() {
                keys.push(t.to_string());
                if let Some(m) = derive_path_module(t) {
                    keys.push(format!("mod:{m}"));
                }
            }
        }
    }
    if let Some(q) = eff_args.get("query").and_then(|v| v.as_str()) {
        let qt = q.trim();
        if !qt.is_empty() {
            keys.push(format!("q:{}", qt.to_ascii_lowercase().chars().take(48).collect::<String>()));
        }
    }
    match eff_args.get("ids") {
        Some(serde_json::Value::Array(ids)) => {
            for id in ids.iter().filter_map(|v| v.as_str()) {
                let id = id.trim();
                if id.starts_with("M-") {
                    keys.push(format!("id:{id}"));
                }
            }
        }
        Some(serde_json::Value::String(id)) => {
            let id = id.trim();
            if id.starts_with("M-") {
                keys.push(format!("id:{id}"));
            }
        }
        None => {
            if let Some(id) = eff_args
                .get("id")
                .or_else(|| eff_args.get("memory_id"))
                .and_then(|v| v.as_str())
                .map(str::trim)
            {
                if id.starts_with("M-") {
                    keys.push(format!("id:{id}"));
                }
            }
        }
        _ => {}
    }
    keys
}

/// Resolve `id:M-*` prefetch keys to each memory's actual `module_scope` and `paths`
/// via read-only vault lookup so unrelated `get()` calls never bless all Zone-3 modules.
fn expand_id_prefetch_keys(
    layout: &DataLayout,
    rt: Option<&RuntimeStore>,
    payload: &HookPayload,
    raw_keys: Vec<String>,
) -> Vec<String> {
    let id_keys: Vec<String> = raw_keys
        .iter()
        .filter_map(|k| k.strip_prefix("id:").map(ToString::to_string))
        .collect();
    if id_keys.is_empty() {
        return raw_keys;
    }
    let mut out: Vec<String> = raw_keys
        .into_iter()
        .filter(|k| !k.starts_with("id:"))
        .collect();
    let mut vaults = Vec::new();
    if let Some(ws) = payload.workspace_list().first() {
        if let Ok(Some(ctx)) =
            resolve_workspace_with_mode(ws, Some(ws), ResolveMode::AutoHook)
        {
            let vf = rt
                .and_then(|r| r.find_existing_project_for_ctx(&ctx).ok().flatten())
                .map(|p| p.vault_file)
                .unwrap_or(ctx.vault_file);
            let vp = layout.vaults_dir().join(vf);
            if vp.exists() {
                vaults.push(vp);
            }
        }
    }
    if layout.global_vault_db().exists() {
        vaults.push(layout.global_vault_db());
    }
    for vp in vaults {
        if let Ok(Some(v)) = VaultStore::open_with_profile_ro(&vp, OpenProfile::HookRo) {
            for mid in &id_keys {
                if let Ok(Some(mem)) = v.get_memory(mid) {
                    if !mem.memory.module_scope.is_empty() {
                        out.push(format!("mod:{}", mem.memory.module_scope));
                    }
                    for p in &mem.memory.paths {
                        out.push(p.clone());
                        if let Some(m) = derive_path_module(p) {
                            out.push(format!("mod:{m}"));
                        }
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn sync_ctx_from_project(ctx: &mut WorkspaceContext, proj: &ag_mem_types::ProjectRecord) {
    ctx.project_id = proj.project_id.clone();
    ctx.slug = proj.slug.clone();
    ctx.vault_file = proj.vault_file.clone();
}

#[allow(clippy::too_many_arguments)]
fn check_zone3_edit_metric(
    layout: &DataLayout,
    rt: &RuntimeStore,
    vault: &VaultStore,
    ctx: &WorkspaceContext,
    chash: &str,
    rel_path: &str,
    cfg: &Config,
    now: i64,
) {
    let Some(srow) = rt.get_session_seen(chash).ok().flatten() else {
        return;
    };
    if srow.last_index_epoch <= 0 && srow.last_index_ts <= 0 {
        return;
    }
    let Some(mod_name) = derive_path_module(rel_path) else {
        return;
    };
    let gv = VaultStore::open_with_profile_ro(&layout.global_vault_db(), OpenProfile::HookRo)
        .ok()
        .flatten();
    let Ok(rendered) = render_index_map(
        Some(vault),
        Some(&ctx.project_id),
        &ctx.slug,
        gv.as_ref(),
        cfg,
        now,
    ) else {
        return;
    };
    if !rendered.zone3_gotcha_modules.contains(&mod_name) {
        return;
    }

    let queried = srow.queried_paths;

    let mod_key = format!("mod:{mod_name}");
    let mod_low = mod_name.to_ascii_lowercase();
    let prefetched = queried.iter().any(|k| {
        k == "*"
            || k == &mod_key
            || k == rel_path
            || rel_path.starts_with(&format!("{k}/"))
            || (k.starts_with("q:") && k.contains(&mod_low))
    });

    let metric_type = if prefetched {
        "zone3_prefetched_edit"
    } else {
        "zone3_blind_edit"
    };
    TelemetryStore::log_tool_metric_best_effort(
        &layout.telemetry_db(),
        &cfg.telemetry,
        &ctx.project_id,
        &ctx.slug,
        chash,
        metric_type,
        &serde_json::json!({
            "module_scope": mod_name,
            "path": rel_path,
        }),
    );
}

fn is_substantive_research_conclusion(text: &str) -> bool {
    let t = text.trim();
    if t.chars().count() < 60 {
        return false;
    }
    let has_tech_marker = t.contains("root cause")
        || t.contains("根因")
        || t.contains("结论")
        || t.contains("方案")
        || t.contains("原因")
        || t.contains("约束")
        || t.contains("`")
        || t.contains("::");
    has_tech_marker && !contains_secret(t)
}

pub fn handle_post_tool_use(
    payload: &HookPayload,
    layout: &DataLayout,
    cfg: &Config,
) -> AppResult<HookRunMeta> {
    let conv_id = payload.conversation_id.as_deref().unwrap_or("unknown");
    let chash = conv_hash(conv_id);
    let iso = classify_isolation(payload, false);
    if iso.is_gc {
        return Ok(HookRunMeta {
            output: HookOutput::empty(),
            outcome: "isolated".to_string(),
            project_id: String::new(),
            slug: String::new(),
            conv_hash: chash,
            skip_log: true,
            details: serde_json::json!({}),
        });
    }

    let now = now_ts();
    let transcript_path = payload.transcript_path.as_deref().unwrap_or("");
    let tool_name_peek = payload
        .tool_call
        .as_ref()
        .map(|t| t.name.as_str())
        .unwrap_or("");

    // Handle MCP prefetch tracking (AC-12) before subagent read-only skip
    if tool_name_peek == "call_mcp_tool" || tool_name_peek.starts_with("ag-memory_store") {
        let failed = !payload.error_str().trim().is_empty();
        if !failed {
            if let Some(ref tc) = payload.tool_call {
                let raw_keys = extract_mcp_prefetch_keys(&tc.name, &tc.args);
                if !raw_keys.is_empty() {
                    let rt = RuntimeStore::open_with_profile_rw(
                        &layout.runtime_db(),
                        OpenProfile::HookRw,
                    )?;
                    let keys = expand_id_prefetch_keys(layout, Some(&rt), payload, raw_keys);
                    if !keys.is_empty() {
                        rt.merge_queried_paths(&chash, &keys, now)?;
                        return Ok(HookRunMeta {
                            output: HookOutput::empty(),
                            outcome: "mcp_prefetch_tracked".to_string(),
                            project_id: String::new(),
                            slug: String::new(),
                            conv_hash: chash,
                            skip_log: true,
                            details: serde_json::json!({ "keys": keys.len() }),
                        });
                    }
                }
            }
        }
        return Ok(HookRunMeta {
            output: HookOutput::empty(),
            outcome: if failed { "ignored_mcp_error" } else { "ignored_mcp" }.to_string(),
            project_id: String::new(),
            slug: String::new(),
            conv_hash: chash,
            skip_log: true,
            details: serde_json::json!({}),
        });
    }

    if iso.is_subagent && !matches!(tool_name_peek, "write_file" | "edit_file") {
        let has_edits =
            RuntimeStore::open_with_profile_ro(&layout.runtime_db(), OpenProfile::HookRo)
                .ok()
                .flatten()
                .and_then(|rt_ro| rt_ro.get_session_has_file_edits(&chash).ok())
                .unwrap_or(false);
        if !has_edits {
            return Ok(HookRunMeta {
                output: HookOutput::empty(),
                outcome: "subagent_readonly_skip".to_string(),
                project_id: String::new(),
                slug: String::new(),
                conv_hash: chash,
                skip_log: true,
                details: serde_json::json!({ "tool": tool_name_peek }),
            });
        }
    }

    let rt = RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::HookRw)?;
    let Some(tool_call) = &payload.tool_call else {
        let _ = reconcile_pending_cmds_crash_ordered(
            layout,
            &rt,
            conv_id,
            &chash,
            transcript_path,
            cfg,
            now,
            false,
        );
        return Ok(HookRunMeta {
            output: HookOutput::empty(),
            outcome: "no_tool_call".to_string(),
            project_id: String::new(),
            slug: String::new(),
            conv_hash: chash,
            skip_log: true,
            details: serde_json::json!({}),
        });
    };

    let prior_rec = reconcile_pending_cmds_crash_ordered(
        layout,
        &rt,
        conv_id,
        &chash,
        transcript_path,
        cfg,
        now,
        false,
    )
    .unwrap_or(0);

    let tool_name = tool_call.name.as_str();
    let args = &tool_call.args;
    let err_str = payload.error_str();
    let ws_list = payload.workspace_list();
    let fallback_ws = ws_list.first().map(String::as_str).unwrap_or("");

    match tool_name {
        "exit_plan_mode" => {
            if !err_str.trim().is_empty() {
                return Ok(HookRunMeta {
                    output: HookOutput::empty(),
                    outcome: "skipped_error".to_string(),
                    project_id: String::new(),
                    slug: String::new(),
                    conv_hash: chash,
                    skip_log: true,
                    details: serde_json::json!({ "tool": tool_name }),
                });
            }
            let plan_txt = scrub_text(
                args.get("plan").and_then(|v| v.as_str()).unwrap_or(""),
                1500,
            );
            let goal_txt = scrub_text(payload.last_user_input.as_deref().unwrap_or(""), 350);
            if plan_txt.is_empty() && goal_txt.is_empty() {
                return Ok(HookRunMeta {
                    output: HookOutput::empty(),
                    outcome: "skipped_empty".to_string(),
                    project_id: String::new(),
                    slug: String::new(),
                    conv_hash: chash,
                    skip_log: true,
                    details: serde_json::json!({ "tool": tool_name }),
                });
            }
            let Ok(Some(mut ctx)) =
                resolve_workspace_with_mode(fallback_ws, Some(fallback_ws), ResolveMode::AutoHook)
            else {
                return Ok(HookRunMeta {
                    output: HookOutput::empty(),
                    outcome: "excluded_workspace".to_string(),
                    project_id: String::new(),
                    slug: String::new(),
                    conv_hash: chash,
                    skip_log: true,
                    details: serde_json::json!({ "tool": tool_name }),
                });
            };
            let proj = rt.upsert_project(&ctx, now)?;
            sync_ctx_from_project(&mut ctx, &proj);
            let vault = VaultStore::open_with_profile_rw(
                &layout.vaults_dir().join(&proj.vault_file),
                OpenProfile::HookRw,
            )?;
            if iso.is_subagent && !subagent_has_file_edits(&vault, &proj.project_id, conv_id) {
                return Ok(HookRunMeta {
                    output: HookOutput::empty(),
                    outcome: "skipped_subagent".to_string(),
                    project_id: proj.project_id,
                    slug: proj.slug,
                    conv_hash: chash,
                    skip_log: true,
                    details: serde_json::json!({ "tool": tool_name }),
                });
            }
            let flushed = flush_user_why_crash_ordered(
                &rt,
                &vault,
                &chash,
                &ctx,
                conv_id,
                tool_name,
                &[],
                cfg.retention.wal_idempotency_days,
                now,
                false,
            )?;
            let payload_json = serde_json::to_string(&serde_json::json!({
                "why": goal_txt,
                "summary": plan_txt,
            }))?;
            let norm_branch =
                normalize_scope_branch(Scope::Project, None, &ctx.branch, &ctx.default_branch);
            vault.append_wal_idempotent(
                None,
                &proj.project_id,
                conv_id,
                &norm_branch,
                "plan_why",
                tool_name,
                &[],
                &payload_json,
                true,
                false,
                now,
                cfg.retention.wal_idempotency_days,
            )?;
            let (p_cnt, oldest) = vault.pending_wal_stats(&proj.project_id)?;
            rt.update_project_pending_stats(&proj.project_id, p_cnt, oldest, now)?;

            Ok(HookRunMeta {
                output: HookOutput::empty(),
                outcome: "wal_appended".to_string(),
                project_id: proj.project_id,
                slug: proj.slug,
                conv_hash: chash,
                skip_log: false,
                details: serde_json::json!({ "tool": tool_name, "event_type": "plan_why", "flushed_why": flushed }),
            })
        }
        "write_file" | "edit_file" => {
            if !err_str.is_empty() {
                return Ok(HookRunMeta {
                    output: HookOutput::empty(),
                    outcome: "tool_error".to_string(),
                    project_id: String::new(),
                    slug: String::new(),
                    conv_hash: chash,
                    skip_log: true,
                    details: serde_json::json!({ "tool": tool_name }),
                });
            }
            let raw_path = args
                .get("Path")
                .or_else(|| args.get("TargetFile"))
                .or_else(|| args.get("path"))
                .or_else(|| args.get("file_path"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if raw_path.is_empty() || is_secret_path(raw_path) {
                return Ok(HookRunMeta {
                    output: HookOutput::empty(),
                    outcome: "skipped_secret_or_empty".to_string(),
                    project_id: String::new(),
                    slug: String::new(),
                    conv_hash: chash,
                    skip_log: true,
                    details: serde_json::json!({ "tool": tool_name }),
                });
            }

            let abs_path = if Path::new(raw_path).is_absolute() {
                raw_path.to_string()
            } else if !fallback_ws.is_empty() {
                Path::new(fallback_ws)
                    .join(raw_path)
                    .to_string_lossy()
                    .into_owned()
            } else {
                raw_path.to_string()
            };

            let Ok(Some(mut ctx)) =
                resolve_workspace_with_mode(&abs_path, Some(fallback_ws), ResolveMode::AutoHook)
            else {
                return Ok(HookRunMeta {
                    output: HookOutput::empty(),
                    outcome: "excluded_workspace".to_string(),
                    project_id: String::new(),
                    slug: String::new(),
                    conv_hash: chash,
                    skip_log: true,
                    details: serde_json::json!({ "tool": tool_name }),
                });
            };
            let Some(rel_path) = normalize_rel_path(&abs_path, Some(&ctx.root_path)) else {
                return Ok(HookRunMeta {
                    output: HookOutput::empty(),
                    outcome: "outside_root".to_string(),
                    project_id: ctx.project_id,
                    slug: ctx.slug,
                    conv_hash: chash,
                    skip_log: true,
                    details: serde_json::json!({ "tool": tool_name }),
                });
            };
            if is_secret_path(&rel_path) {
                return Ok(HookRunMeta {
                    output: HookOutput::empty(),
                    outcome: "skipped_secret_path".to_string(),
                    project_id: ctx.project_id,
                    slug: ctx.slug,
                    conv_hash: chash,
                    skip_log: true,
                    details: serde_json::json!({ "tool": tool_name }),
                });
            }

            let proj = rt.upsert_project(&ctx, now)?;
            sync_ctx_from_project(&mut ctx, &proj);
            let vault = VaultStore::open_with_profile_rw(
                &layout.vaults_dir().join(&proj.vault_file),
                OpenProfile::HookRw,
            )?;

            // AC-12: Zone-3 prefetched vs blind edit observability (root sessions only;
            // subagents are isolated from SessionStart/PreInvocation index tracking).
            if !iso.is_subagent {
                check_zone3_edit_metric(layout, &rt, &vault, &ctx, &chash, &rel_path, cfg, now);
            }

            let flushed = flush_user_why_crash_ordered(
                &rt,
                &vault,
                &chash,
                &ctx,
                conv_id,
                tool_name,
                std::slice::from_ref(&rel_path),
                cfg.retention.wal_idempotency_days,
                now,
                false,
            )?;

            let bucket = now / 120;
            let idem_key = format!("edit:{chash}:{rel_path}:{bucket}");
            let edit_summary = extract_edit_summary(args);
            let norm_branch =
                normalize_scope_branch(Scope::Project, None, &ctx.branch, &ctx.default_branch);
            let mut payload_val = serde_json::json!({
                "path": rel_path,
                "tool": tool_name,
            });
            if !edit_summary.is_empty() {
                payload_val["edit_summary"] = serde_json::Value::String(edit_summary);
            }
            let payload_json = serde_json::to_string(&payload_val)?;
            let ins = vault.append_wal_idempotent(
                Some(&idem_key),
                &ctx.project_id,
                conv_id,
                &norm_branch,
                "file_edit",
                tool_name,
                std::slice::from_ref(&rel_path),
                &payload_json,
                true,
                false,
                now,
                cfg.retention.wal_idempotency_days,
            )?;
            if ins.is_some() {
                let _ = rt.mark_session_has_file_edits(&chash, now);
            }
            let (p_cnt, oldest) = vault.pending_wal_stats(&ctx.project_id)?;
            rt.update_project_pending_stats(&ctx.project_id, p_cnt, oldest, now)?;

            Ok(HookRunMeta {
                output: HookOutput::empty(),
                outcome: if ins.is_some() {
                    "wal_appended"
                } else {
                    "edit_deduped"
                }
                .to_string(),
                project_id: ctx.project_id,
                slug: ctx.slug,
                conv_hash: chash,
                skip_log: ins.is_none(),
                details: serde_json::json!({
                    "tool": tool_name,
                    "path": rel_path,
                    "flushed_why": flushed,
                }),
            })
        }
        "run_command" => {
            let cmd = args
                .get("CommandLine")
                .or_else(|| args.get("command"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let Some(classified) = classify_command(cmd) else {
                return Ok(HookRunMeta {
                    output: HookOutput::empty(),
                    outcome: "skipped_readonly".to_string(),
                    project_id: String::new(),
                    slug: String::new(),
                    conv_hash: chash,
                    skip_log: prior_rec == 0,
                    details: serde_json::json!({ "tool": tool_name, "prior_reconciled": prior_rec }),
                });
            };
            let cmd_ws = payload
                .cwd
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(fallback_ws);
            let Ok(Some(mut ctx)) =
                resolve_workspace_with_mode(cmd_ws, Some(fallback_ws), ResolveMode::AutoHook)
            else {
                return Ok(HookRunMeta {
                    output: HookOutput::empty(),
                    outcome: "excluded_workspace".to_string(),
                    project_id: String::new(),
                    slug: String::new(),
                    conv_hash: chash,
                    skip_log: prior_rec == 0,
                    details: serde_json::json!({ "tool": tool_name, "cat": classified.category }),
                });
            };
            let proj = rt.upsert_project(&ctx, now)?;
            sync_ctx_from_project(&mut ctx, &proj);
            let vault = VaultStore::open_with_profile_rw(
                &layout.vaults_dir().join(&proj.vault_file),
                OpenProfile::HookRw,
            )?;
            if iso.is_subagent && !subagent_has_file_edits(&vault, &proj.project_id, conv_id) {
                return Ok(HookRunMeta {
                    output: HookOutput::empty(),
                    outcome: "skipped_subagent".to_string(),
                    project_id: proj.project_id,
                    slug: proj.slug,
                    conv_hash: chash,
                    skip_log: prior_rec == 0,
                    details: serde_json::json!({ "tool": tool_name }),
                });
            }

            if let Some(step_idx) = payload.step_number() {
                let cmd_key = format!("{chash}:{step_idx}");
                let (safe_skel, _) = redact_secrets(&classified.skeleton, 240);
                let norm_branch =
                    normalize_scope_branch(Scope::Project, None, &ctx.branch, &ctx.default_branch);
                rt.insert_pending_cmd(
                    &cmd_key,
                    &chash,
                    conv_id,
                    &proj.project_id,
                    &norm_branch,
                    step_idx,
                    &classified.category,
                    &safe_skel,
                    now,
                )?;
                let rec = reconcile_pending_cmds_crash_ordered(
                    layout,
                    &rt,
                    conv_id,
                    &chash,
                    transcript_path,
                    cfg,
                    now,
                    false,
                )
                .unwrap_or(0);
                return Ok(HookRunMeta {
                    output: HookOutput::empty(),
                    outcome: if rec > 0 {
                        "cmd_reconciled_same_turn"
                    } else {
                        "pending_cmd_recorded"
                    }
                    .to_string(),
                    project_id: proj.project_id,
                    slug: proj.slug,
                    conv_hash: chash,
                    skip_log: false,
                    details: serde_json::json!({
                        "cat": classified.category,
                        "step_idx": step_idx,
                        "reconciled": rec,
                        "prior_reconciled": prior_rec,
                    }),
                });
            }

            Ok(HookRunMeta {
                output: HookOutput::empty(),
                outcome: "skipped_no_step_idx".to_string(),
                project_id: proj.project_id,
                slug: proj.slug,
                conv_hash: chash,
                skip_log: true,
                details: serde_json::json!({ "cat": classified.category }),
            })
        }
        _ => Ok(HookRunMeta {
            output: HookOutput::empty(),
            outcome: "ignored_tool".to_string(),
            project_id: String::new(),
            slug: String::new(),
            conv_hash: chash,
            skip_log: true,
            details: serde_json::json!({ "tool": tool_name }),
        }),
    }
}

pub fn handle_stop(
    payload: &HookPayload,
    layout: &DataLayout,
    cfg: &Config,
) -> AppResult<HookRunMeta> {
    let conv_id = payload.conversation_id.as_deref().unwrap_or("unknown");
    let chash = conv_hash(conv_id);
    let iso = classify_isolation(payload, false);
    if iso.is_gc {
        return Ok(HookRunMeta {
            output: HookOutput::allow_stop(),
            outcome: "isolated".to_string(),
            project_id: String::new(),
            slug: String::new(),
            conv_hash: chash,
            skip_log: true,
            details: serde_json::json!({}),
        });
    }

    let now = now_ts();
    let transcript_path = payload.transcript_path.as_deref().unwrap_or("");

    if iso.is_subagent {
        let has_edits =
            RuntimeStore::open_with_profile_ro(&layout.runtime_db(), OpenProfile::HookRo)
                .ok()
                .flatten()
                .and_then(|rt_ro| rt_ro.get_session_has_file_edits(&chash).ok())
                .unwrap_or(false);
        if !has_edits {
            return Ok(HookRunMeta {
                output: HookOutput::allow_stop(),
                outcome: "subagent_readonly_skip".to_string(),
                project_id: String::new(),
                slug: String::new(),
                conv_hash: chash,
                skip_log: true,
                details: serde_json::json!({}),
            });
        }
    }

    let rt = RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::HookRw)?;
    let last_exp = rt
        .get_meta_i64("maintenance.last_pending_cmd_expire_at")
        .unwrap_or(0);
    if now - last_exp >= 3600 {
        let _ = rt.expire_stale_pending_cmds_all(PENDING_CMD_TTL_SEC, BG_CMD_TTL_SEC, now);
        let _ = rt.set_meta_i64("maintenance.last_pending_cmd_expire_at", now);
    }
    let _ = reconcile_pending_cmds_crash_ordered(
        layout,
        &rt,
        conv_id,
        &chash,
        transcript_path,
        cfg,
        now,
        false,
    );

    let term_reason = payload
        .termination_reason
        .as_deref()
        .unwrap_or("")
        .to_ascii_uppercase();
    if matches!(
        term_reason.as_str(),
        "USER_CANCELED" | "ERROR" | "TERMINAL_CUSTOM_HOOK"
    ) || payload.continuation_active.unwrap_or(false)
        || payload.fully_idle == Some(false)
    {
        return Ok(HookRunMeta {
            output: HookOutput::allow_stop(),
            outcome: "skipped_termination".to_string(),
            project_id: String::new(),
            slug: String::new(),
            conv_hash: chash,
            skip_log: false,
            details: serde_json::json!({ "reason": term_reason, "fully_idle": payload.fully_idle }),
        });
    }

    let conclusion = extract_tail_assistant_conclusion(transcript_path, 600);
    let ws_list = payload.workspace_list();
    let mut seen_pids: HashSet<String> = HashSet::new();
    let mut emitted = 0usize;
    let mut first_pid = String::new();
    let mut emitted_conclusion_hash: Option<String> = None;

    for ws in &ws_list {
        let Ok(Some(mut ctx)) =
            resolve_workspace_with_mode(ws, Some(ws), ResolveMode::AutoHook)
        else {
            continue;
        };
        if let Some(proj) = rt.find_existing_project_for_ctx(&ctx)? {
            ctx.project_id = proj.project_id;
            ctx.slug = proj.slug;
            ctx.vault_file = proj.vault_file;
        }
        if !seen_pids.insert(ctx.project_id.clone()) {
            continue;
        }
        if first_pid.is_empty() {
            first_pid = ctx.project_id.clone();
        }
        let vp = layout.vaults_dir().join(&ctx.vault_file);
        if !vp.exists() {
            continue;
        }
        let vault = VaultStore::open_with_profile_rw(&vp, OpenProfile::HookRw)?;
        let ep_opt: Option<(i64, i64, String, i64)> = vault
            .conn()
            .query_row(
                "SELECT edit_seq, last_stop_edit_seq, paths_json, has_meaningful
                 FROM wal_episodes WHERE project_id = ?1 AND conversation_id = ?2",
                params![ctx.project_id, conv_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| ag_mem_store::map_sqlite_err("stop_ep_sel", e))?;

        if let Some((edit_seq, last_stop_seq, paths_json, has_meaningful)) = ep_opt {
            if edit_seq > last_stop_seq
                && has_meaningful != 0
                && (!iso.is_subagent || subagent_has_file_edits(&vault, &ctx.project_id, conv_id))
            {
                    let touched: Vec<String> = serde_json::from_str(&paths_json).unwrap_or_default();
                    let idem_key = format!("stop:{chash}:{edit_seq}");
                    let mut payload_val = serde_json::json!({
                        "touched_paths": touched.iter().take(24).collect::<Vec<_>>(),
                        "edit_seq": edit_seq,
                    });
                    if !conclusion.is_empty() {
                        payload_val["conclusion"] = serde_json::Value::String(conclusion.clone());
                    }
                    let payload_json = serde_json::to_string(&payload_val)?;
                    let norm_branch =
                        normalize_scope_branch(Scope::Project, None, &ctx.branch, &ctx.default_branch);
                    vault.append_wal_idempotent(
                        Some(&idem_key),
                        &ctx.project_id,
                        conv_id,
                        &norm_branch,
                        "turn_stop",
                        "stop",
                        &touched,
                        &payload_json,
                        false,
                        true,
                        now,
                        cfg.retention.wal_idempotency_days,
                    )?;
                    let (p_cnt, oldest) = vault.pending_wal_stats(&ctx.project_id)?;
                    let _ = rt.update_project_pending_stats(&ctx.project_id, p_cnt, oldest, now);
                    emitted += 1;
                    continue;
            }
        }

        // 4-gate non-edit main-session `research_conclusion` WAL capture (max 3/session, idempotent)
        if !iso.is_subagent && term_reason == "NO_TOOL_CALL" && is_substantive_research_conclusion(&conclusion) {
            let s = rt.get_session_seen(&chash)?.unwrap_or_default();
            if !s.has_file_edits && s.conclusion_emit_count < MAX_RESEARCH_CONCLUSIONS_PER_SESSION {
                let ch: String = sha256_hex(conclusion.as_bytes()).chars().take(16).collect();
                if ch != s.last_conclusion_hash {
                    let idem_key = format!("rc:{chash}:{ch}");
                    let payload_json = serde_json::to_string(&serde_json::json!({
                        "conclusion": conclusion,
                        "conclusion_hash": ch,
                    }))?;
                    let norm_branch = normalize_scope_branch(
                        Scope::Project,
                        None,
                        &ctx.branch,
                        &ctx.default_branch,
                    );
                    vault.append_wal_idempotent(
                        Some(&idem_key),
                        &ctx.project_id,
                        conv_id,
                        &norm_branch,
                        "research_conclusion",
                        "stop",
                        &[],
                        &payload_json,
                        true,
                        false,
                        now,
                        cfg.retention.wal_idempotency_days,
                    )?;
                    let (p_cnt, oldest) = vault.pending_wal_stats(&ctx.project_id)?;
                    let _ = rt.update_project_pending_stats(&ctx.project_id, p_cnt, oldest, now);
                    emitted_conclusion_hash = Some(ch);
                    emitted += 1;
                }
            }
        }
    }

    if let Some(ch) = emitted_conclusion_hash {
        let _ = rt.record_session_conclusion(&chash, &first_pid, &ch, now);
    }

    Ok(HookRunMeta {
        output: HookOutput::allow_stop(),
        outcome: if emitted > 0 { "checkpointed" } else { "noop" }.to_string(),
        project_id: first_pid,
        slug: String::new(),
        conv_hash: chash,
        skip_log: emitted == 0,
        details: serde_json::json!({ "emitted": emitted }),
    })
}
