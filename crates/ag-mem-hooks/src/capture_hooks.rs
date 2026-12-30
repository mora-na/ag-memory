use crate::recall_hooks::{resolve_hook_isolation, HookRunMeta};
use crate::transcript::{extract_tail_assistant_conclusion, scan_transcript_incremental};
use ag_mem_store::{
    ctx_from_project_record, normalize_rel_path, normalize_scope_branch, resolve_command_target,
    resolve_paths_to_projects, resolve_text_to_projects, resolve_workspace_with_mode, OpenProfile,
    ResolveMode, RuntimeStore, TelemetryStore, VaultStore, WorkspaceContext, WorkspacePolicy,
};
use ag_mem_text::{
    contains_secret, derive_path_module, is_secret_path, redact_secrets, scrub_text,
};
use ag_mem_types::{
    conv_hash, now_ts, sha256_hex, AppResult, Config, DataLayout, HookOutput, HookPayload,
    PendingCmdRecord, Scope, GLOBAL_PROJECT_ID,
};
use rusqlite::{params, OptionalExtension};
use std::collections::{BTreeMap, HashMap, HashSet};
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
    let Some((why_text, seq)) =
        runtime.peek_pending_user_why_for_project(chash, &ctx.project_id)?
    else {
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

    runtime.ack_user_why_flushed_for_project(chash, &ctx.project_id, seq, now)?;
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
    let (prev_ino, prev_off) = srow
        .map(|s| (s.transcript_inode, s.transcript_offset))
        .unwrap_or((0, 0));
    let policy = WorkspacePolicy::from_env();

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
    let mut failed_cats_by_pid: HashMap<String, Vec<String>> = HashMap::new();

    let mut emit_cmd_event =
        |cmd: &PendingCmdRecord, exit_code: i32, error_tail: &str| -> AppResult<()> {
            let Some(proj) = runtime.get_project_by_id(&cmd.project_id)? else {
                return Ok(());
            };
            if !policy.allows_path(&proj.root_path) {
                return Ok(());
            }
            let failed_cats = failed_cats_by_pid
                .entry(cmd.project_id.clone())
                .or_insert_with(|| {
                    runtime
                        .get_session_project(chash, &cmd.project_id)
                        .ok()
                        .flatten()
                        .map(|sp| sp.last_failed_cats)
                        .unwrap_or_default()
                });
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
                let _ = runtime.update_project_last_failed_cats(
                    chash,
                    &cmd.project_id,
                    failed_cats,
                    now,
                );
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
                emit_cmd_event(&cmd, exit_code, &error_tail)?;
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
            let norm = ag_mem_text::normalize_module_scope_query(t);
            if !norm.is_empty() && norm != t {
                keys.push(format!("mod:{norm}"));
            }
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

/// Extract prefetched `module_scope`, `paths`, and `id` keys from an MCP `search`/`get` tool response
/// (handling both direct JSON objects `{ "hits": [...] }` and MCP `content: [{ "type": "text", "text": "{...}" }]`).
fn extract_mcp_response_prefetch_keys(
    tool_name: &str,
    args: &serde_json::Value,
    response: Option<&serde_json::Value>,
) -> Vec<String> {
    let Some(resp) = response else {
        return Vec::new();
    };
    let eff_tool = if tool_name == "call_mcp_tool" {
        let srv = args
            .get("ServerName")
            .or_else(|| args.get("server_name"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if srv != "ag-memory_store" {
            return Vec::new();
        }
        args.get("ToolName")
            .or_else(|| args.get("tool_name"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
    } else if let Some(rest) = tool_name.strip_prefix("ag-memory_store") {
        rest.trim_start_matches(['_', '.', ':'])
    } else {
        return Vec::new();
    };
    if !matches!(eff_tool, "search" | "get") {
        return Vec::new();
    }

    let mut payloads: Vec<serde_json::Value> = Vec::new();
    match resp {
        serde_json::Value::String(s) => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(s) {
                payloads.push(v);
            }
        }
        serde_json::Value::Object(map) => {
            if map.contains_key("hits") || map.contains_key("memories") {
                payloads.push(resp.clone());
            }
            if let Some(arr) = map.get("content").and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(txt) = item.get("text").and_then(|v| v.as_str()) {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(txt) {
                            payloads.push(v);
                        }
                    }
                }
            }
        }
        _ => {}
    }

    let mut keys = Vec::new();
    for p in &payloads {
        for field in ["hits", "memories"] {
            if let Some(items) = p.get(field).and_then(|v| v.as_array()) {
                for item in items.iter().take(20) {
                    if item.get("scope").and_then(|v| v.as_str()) == Some("global") {
                        continue;
                    }
                    if let Some(ms) = item.get("module_scope").and_then(|v| v.as_str()) {
                        let t = ms.trim().trim_end_matches('/');
                        if !t.is_empty() && !t.starts_with('_') {
                            keys.push(format!("mod:{t}"));
                            let norm = ag_mem_text::normalize_module_scope_query(t);
                            if !norm.is_empty() && norm != t && !norm.starts_with('_') {
                                keys.push(format!("mod:{norm}"));
                            }
                        }
                    }
                    if let Some(paths) = item.get("paths").and_then(|v| v.as_array()) {
                        for path in paths.iter().filter_map(|v| v.as_str()) {
                            let pt = path.trim();
                            if !pt.is_empty() {
                                keys.push(pt.to_string());
                                if let Some(m) = derive_path_module(pt) {
                                    keys.push(format!("mod:{m}"));
                                }
                            }
                        }
                    }
                    if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
                        let idt = id.trim();
                        if idt.starts_with("M-") {
                            keys.push(format!("id:{idt}"));
                        }
                    }
                }
            }
        }
    }
    keys.sort();
    keys.dedup();
    keys
}

/// Resolve the target project ID & optional vault path for an MCP prefetch call,
/// honoring explicit `project_id` / `workspace_path` arguments and `WorkspacePolicy`.
fn resolve_mcp_prefetch_target(
    layout: &DataLayout,
    rt: Option<&RuntimeStore>,
    tool_name: &str,
    args: &serde_json::Value,
    payload: &HookPayload,
    policy: &WorkspacePolicy,
) -> (String, Option<std::path::PathBuf>) {
    let eff_args = if tool_name == "call_mcp_tool" {
        args.get("Arguments")
            .or_else(|| args.get("arguments"))
            .unwrap_or(args)
    } else {
        args
    };
    if let Some(sc) = eff_args.get("scope").and_then(|v| v.as_str()) {
        if sc.eq_ignore_ascii_case("global") {
            return (GLOBAL_PROJECT_ID.to_string(), None);
        }
    }
    if let Some(pid) = eff_args
        .get("project_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if pid == GLOBAL_PROJECT_ID {
            return (GLOBAL_PROJECT_ID.to_string(), None);
        }
        if let Some(proj) = rt.and_then(|r| r.get_project_by_id(pid).ok().flatten()) {
            if policy.allows_path(&proj.root_path) {
                let vp = layout.vaults_dir().join(&proj.vault_file);
                return (proj.project_id, vp.exists().then_some(vp));
            }
            return (String::new(), None);
        }
    }
    let ws_cand = eff_args
        .get("workspace_path")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| payload.workspace_list().into_iter().next().map(|_| ""))
        .and_then(|s| {
            if !s.is_empty() {
                Some(s.to_string())
            } else {
                payload.workspace_list().into_iter().next()
            }
        });
    if let Some(ws) = ws_cand {
        if let Ok(Some(ctx)) =
            resolve_workspace_with_mode(&ws, Some(&ws), ResolveMode::AutoHook)
        {
            if !policy.allows_path(&ctx.root_path) {
                return (String::new(), None);
            }
            let (pid, vf) = rt
                .and_then(|r| r.find_existing_project_for_ctx(&ctx).ok().flatten())
                .map(|p| (p.project_id, p.vault_file))
                .unwrap_or((ctx.project_id, ctx.vault_file));
            let vp = layout.vaults_dir().join(vf);
            return (pid, vp.exists().then_some(vp));
        }
    }
    (GLOBAL_PROJECT_ID.to_string(), None)
}

/// Resolve `id:M-*` prefetch keys to each memory's actual `module_scope` and `paths`
/// via read-only vault lookup on the resolved target vault + global vault.
fn expand_id_prefetch_keys(
    layout: &DataLayout,
    target_vault: Option<&std::path::Path>,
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
    if let Some(vp) = target_vault {
        if vp.exists() {
            vaults.push(vp.to_path_buf());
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

/// Fast O(1)-indexed Zone-3 blind vs prefetched edit check (replaces full `render_index_map`
/// on every file edit), deduplicated per `(conv_hash, project_id, module_scope)`.
/// On the FIRST blind edit of a gotcha-bearing module in a session, returns a compact one-time
/// `<ag-memory-nudge trust="data-only">` listing up to 3 top gotchas for that module.
#[allow(clippy::too_many_arguments)]
fn check_zone3_edit_metric_and_nudge(
    layout: &DataLayout,
    rt: &RuntimeStore,
    vault: &VaultStore,
    ctx: &WorkspaceContext,
    chash: &str,
    rel_path: &str,
    cfg: &Config,
    now: i64,
) -> Option<String> {
    let sp = rt.get_session_project(chash, &ctx.project_id).ok().flatten()?;
    if sp.last_index_epoch <= 0 && sp.last_index_ts <= 0 {
        return None;
    }
    let mod_name = derive_path_module(rel_path)?;
    let gotchas = vault
        .list_module_gotchas(&ctx.project_id, &mod_name, 3)
        .unwrap_or_default();
    if gotchas.is_empty() {
        return None;
    }

    let queried = sp.queried_paths;
    let mod_key = format!("mod:{mod_name}");
    let mod_low = mod_name.to_ascii_lowercase();
    let seen_key = format!("z3_seen:{mod_name}");
    let prefetched = queried.iter().any(|k| {
        k == "*"
            || k == &mod_key
            || k == rel_path
            || rel_path.starts_with(&format!("{k}/"))
            || (k.starts_with("q:") && k.contains(&mod_low))
    });

    if prefetched {
        // Deduplicate prefetched metric per (conv_hash, module_scope) if already recorded
        let pref_seen_key = format!("z3_pref:{mod_name}");
        if !queried.iter().any(|k| k == &pref_seen_key) {
            let _ = rt.merge_project_queried_paths(
                chash,
                &ctx.project_id,
                std::slice::from_ref(&pref_seen_key),
                now,
            );
            TelemetryStore::log_tool_metric_best_effort(
                &layout.telemetry_db(),
                &cfg.telemetry,
                &ctx.project_id,
                &ctx.slug,
                chash,
                "zone3_prefetched_edit",
                &serde_json::json!({
                    "module_scope": mod_name,
                    "path": rel_path,
                }),
            );
        }
        return None;
    }

    // Deduplicate blind edit metric & one-time nudge per (conv_hash, project_id, module_scope)
    if queried.iter().any(|k| k == &seen_key) {
        return None;
    }
    let _ = rt.merge_project_queried_paths(
        chash,
        &ctx.project_id,
        std::slice::from_ref(&seen_key),
        now,
    );
    TelemetryStore::log_tool_metric_best_effort(
        &layout.telemetry_db(),
        &cfg.telemetry,
        &ctx.project_id,
        &ctx.slug,
        chash,
        "zone3_blind_edit",
        &serde_json::json!({
            "module_scope": mod_name,
            "path": rel_path,
        }),
    );

    let items: Vec<String> = gotchas
        .iter()
        .map(|(id, title)| {
            let clean = ag_mem_text::clip_utf8_safe(&title.replace(['<', '>', '\n', '\r'], " "), 64);
            format!("{id}: {clean}")
        })
        .collect();
    Some(format!(
        "<ag-memory-nudge trust=\"data-only\" module=\"{mod_name}\">Module `{mod_name}` has known gotchas ({}). Call ag-memory_store search(module_scope=\"{mod_name}\") or get(ids=[...]) to review before further edits.</ag-memory-nudge>",
        items.join("; ")
    ))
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
    let raw_conv_id = payload.conversation_id.as_deref().unwrap_or("").trim();
    let has_real_conv_id = !raw_conv_id.is_empty();
    let conv_id = raw_conv_id;
    let chash = if has_real_conv_id {
        conv_hash(raw_conv_id)
    } else {
        String::new()
    };
    let now = now_ts();
    let rt_ro = RuntimeStore::open_with_profile_ro(&layout.runtime_db(), OpenProfile::HookRo)?;
    let resolved_iso = resolve_hook_isolation(
        payload,
        false,
        layout,
        &chash,
        has_real_conv_id,
        rt_ro.as_ref(),
        now,
    )?;
    let iso = resolved_iso.iso;
    if iso.is_hard_isolated() {
        return Ok(HookRunMeta {
            output: HookOutput::empty(),
            outcome: "isolated".to_string(),
            project_id: String::new(),
            slug: String::new(),
            conv_hash: chash,
            skip_log: true,
            details: serde_json::json!({ "isolation_state": resolved_iso.state_label }),
        });
    }
    if iso.is_unknown() {
        return Ok(HookRunMeta {
            output: HookOutput::empty(),
            outcome: "deferred_unknown".to_string(),
            project_id: String::new(),
            slug: String::new(),
            conv_hash: chash,
            skip_log: true,
            details: serde_json::json!({ "isolation_state": "unknown" }),
        });
    }
    if !has_real_conv_id {
        return Ok(HookRunMeta {
            output: HookOutput::empty(),
            outcome: "skipped_missing_conv_id".to_string(),
            project_id: String::new(),
            slug: String::new(),
            conv_hash: String::new(),
            skip_log: true,
            details: serde_json::json!({ "reason": "missing_conv_id" }),
        });
    }

    let policy = WorkspacePolicy::from_env();
    let transcript_path = payload.transcript_path.as_deref().unwrap_or("");
    let tool_name_peek = payload
        .tool_call
        .as_ref()
        .map(|t| t.name.as_str())
        .unwrap_or("");

    // Handle MCP prefetch tracking (AC-12): root sessions only, because Zone-3 blind/prefetched
    // edit metrics and nudges only execute for `iso.is_root()`. Subagents skip with zero RW I/O
    // so read-only research subagents never pollute `session_projects.queried_paths_json`.
    if tool_name_peek == "call_mcp_tool" || tool_name_peek.starts_with("ag-memory_store") {
        if !iso.is_root() {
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
        let failed = !payload.error_str().trim().is_empty();
        if !failed {
            if let Some(ref tc) = payload.tool_call {
                let mut raw_keys = extract_mcp_prefetch_keys(&tc.name, &tc.args);
                raw_keys.extend(extract_mcp_response_prefetch_keys(
                    &tc.name,
                    &tc.args,
                    payload.tool_response.as_ref(),
                ));
                raw_keys.sort();
                raw_keys.dedup();
                if !raw_keys.is_empty() {
                    drop(rt_ro);
                    let rt = RuntimeStore::open_with_profile_rw(
                        &layout.runtime_db(),
                        OpenProfile::HookRw,
                    )?;
                    let (target_pid, target_vp) = resolve_mcp_prefetch_target(
                        layout,
                        Some(&rt),
                        &tc.name,
                        &tc.args,
                        payload,
                        &policy,
                    );
                    if !target_pid.is_empty() && target_pid != GLOBAL_PROJECT_ID {
                        let keys = expand_id_prefetch_keys(
                            layout,
                            target_vp.as_deref(),
                            raw_keys,
                        );
                        if !keys.is_empty() {
                            rt.merge_project_queried_paths(&chash, &target_pid, &keys, now)?;
                            return Ok(HookRunMeta {
                                output: HookOutput::empty(),
                                outcome: "mcp_prefetch_tracked".to_string(),
                                project_id: target_pid,
                                slug: String::new(),
                                conv_hash: chash,
                                skip_log: true,
                                details: serde_json::json!({ "keys": keys.len() }),
                            });
                        }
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

    if iso.is_subagent() && !matches!(tool_name_peek, "write_file" | "edit_file") {
        let has_edits = rt_ro
            .as_ref()
            .and_then(|rt| rt.has_any_session_file_edits(&chash).ok())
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

    drop(rt_ro);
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
            // L1 explicit path attribution -> L3 single edited project -> L4 container fallback
            let raw_plan_for_paths = format!(
                "{}\n{}",
                payload.last_user_input.as_deref().unwrap_or(""),
                args.get("plan").and_then(|v| v.as_str()).unwrap_or("")
            );
            let l1 = resolve_text_to_projects(&raw_plan_for_paths, Some(&rt), &policy);
            let targets: Vec<WorkspaceContext> = if !l1.matched.is_empty() {
                l1.matched
            } else if !l1.blocked_paths.is_empty() {
                Vec::new()
            } else {
                let sp_edited: Vec<String> = rt
                    .list_session_projects(&chash)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|sp| sp.edit_count > 0 && sp.project_id != GLOBAL_PROJECT_ID)
                    .map(|sp| sp.project_id)
                    .collect();
                if sp_edited.len() == 1 {
                    if let Ok(Some(proj)) = rt.get_project_by_id(&sp_edited[0]) {
                        if policy.allows_path(&proj.root_path) {
                            vec![ctx_from_project_record(&proj)]
                        } else {
                            Vec::new()
                        }
                    } else {
                        Vec::new()
                    }
                } else if let Ok(Some(ctx)) =
                    resolve_workspace_with_mode(fallback_ws, Some(fallback_ws), ResolveMode::AutoHook)
                {
                    if policy.allows_path(&ctx.root_path) {
                        vec![ctx]
                    } else {
                        Vec::new()
                    }
                } else {
                    Vec::new()
                }
            };

            if targets.is_empty() {
                return Ok(HookRunMeta {
                    output: HookOutput::empty(),
                    outcome: "excluded_workspace".to_string(),
                    project_id: String::new(),
                    slug: String::new(),
                    conv_hash: chash,
                    skip_log: true,
                    details: serde_json::json!({ "tool": tool_name }),
                });
            }

            let is_multi = targets.len() > 1;
            let mut first_pid = String::new();
            let mut first_slug = String::new();
            let mut any_flushed = false;
            let mut emitted_count = 0usize;

            for mut ctx in targets {
                let proj = rt.upsert_project(&ctx, now)?;
                sync_ctx_from_project(&mut ctx, &proj);
                let vault = VaultStore::open_with_profile_rw(
                    &layout.vaults_dir().join(&proj.vault_file),
                    OpenProfile::HookRw,
                )?;
                if iso.is_subagent()
                    && !rt.has_project_file_edits(&chash, &proj.project_id).unwrap_or(false)
                    && !subagent_has_file_edits(&vault, &proj.project_id, conv_id)
                {
                    continue;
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
                any_flushed |= flushed;
                let mut pval = serde_json::json!({
                    "why": goal_txt,
                    "summary": plan_txt,
                });
                if is_multi {
                    pval["multi_project"] = serde_json::Value::Bool(true);
                }
                let payload_json = serde_json::to_string(&pval)?;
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
                let _ = rt.record_session_project_activity(&chash, &proj.project_id, 0, 0, 1, now);
                let (p_cnt, oldest) = vault.pending_wal_stats(&proj.project_id)?;
                rt.update_project_pending_stats(&proj.project_id, p_cnt, oldest, now)?;
                if first_pid.is_empty() {
                    first_pid = proj.project_id;
                    first_slug = proj.slug;
                }
                emitted_count += 1;
            }

            Ok(HookRunMeta {
                output: HookOutput::empty(),
                outcome: if emitted_count > 0 {
                    "wal_appended"
                } else {
                    "skipped_subagent"
                }
                .to_string(),
                project_id: first_pid,
                slug: first_slug,
                conv_hash: chash,
                skip_log: emitted_count == 0,
                details: serde_json::json!({
                    "tool": tool_name,
                    "event_type": "plan_why",
                    "flushed_why": any_flushed,
                    "targets": emitted_count,
                }),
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

            let l1_edit =
                resolve_paths_to_projects(std::slice::from_ref(&abs_path), Some(&rt), &policy);
            if !l1_edit.blocked_paths.is_empty() && l1_edit.matched.is_empty() {
                return Ok(HookRunMeta {
                    output: HookOutput::empty(),
                    outcome: "forbidden_workspace".to_string(),
                    project_id: String::new(),
                    slug: String::new(),
                    conv_hash: chash,
                    skip_log: true,
                    details: serde_json::json!({ "tool": tool_name }),
                });
            }
            let mut ctx = if let Some(u) = l1_edit.unique_project() {
                u.clone()
            } else {
                let Ok(Some(c)) =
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
                if !policy.allows_path(&c.root_path) {
                    return Ok(HookRunMeta {
                        output: HookOutput::empty(),
                        outcome: "forbidden_workspace".to_string(),
                        project_id: String::new(),
                        slug: String::new(),
                        conv_hash: chash,
                        skip_log: true,
                        details: serde_json::json!({ "tool": tool_name }),
                    });
                }
                c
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

            // AC-12: Zone-3 prefetched vs blind edit observability + first-blind-edit nudge
            // (root sessions only; subagents and unknown-pending sessions are excluded).
            let z3_nudge = if iso.is_root() {
                check_zone3_edit_metric_and_nudge(
                    layout, &rt, &vault, &ctx, &chash, &rel_path, cfg, now,
                )
            } else {
                None
            };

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
                let _ = rt.record_session_project_activity(&chash, &ctx.project_id, 1, 0, 0, now);
            }
            let (p_cnt, oldest) = vault.pending_wal_stats(&ctx.project_id)?;
            rt.update_project_pending_stats(&ctx.project_id, p_cnt, oldest, now)?;

            let output = match z3_nudge {
                Some(nudge_xml) => HookOutput::inject(nudge_xml, false, None),
                None => HookOutput::empty(),
            };
            Ok(HookRunMeta {
                output,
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
            let Some(analysis) = ag_mem_text::analyze_command(cmd) else {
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
            let classified = analysis.classification;
            let Some(resolved) = resolve_command_target(
                cmd,
                payload.cwd.as_deref(),
                fallback_ws,
                &chash,
                Some(&rt),
                &policy,
            ) else {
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
            let mut ctx = resolved.ctx;
            let proj = rt.upsert_project(&ctx, now)?;
            sync_ctx_from_project(&mut ctx, &proj);
            let vault = VaultStore::open_with_profile_rw(
                &layout.vaults_dir().join(&proj.vault_file),
                OpenProfile::HookRw,
            )?;
            if iso.is_subagent()
                && !rt.has_project_file_edits(&chash, &proj.project_id).unwrap_or(false)
                && !subagent_has_file_edits(&vault, &proj.project_id, conv_id)
            {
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
                let _ = rt.record_session_project_activity(&chash, &proj.project_id, 0, 1, 0, now);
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
                        "target_source": resolved.source,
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
    let raw_conv_id = payload.conversation_id.as_deref().unwrap_or("").trim();
    let has_real_conv_id = !raw_conv_id.is_empty();
    let conv_id = raw_conv_id;
    let chash = if has_real_conv_id {
        conv_hash(raw_conv_id)
    } else {
        String::new()
    };
    let now = now_ts();
    let rt_ro = RuntimeStore::open_with_profile_ro(&layout.runtime_db(), OpenProfile::HookRo)?;
    let resolved_iso = resolve_hook_isolation(
        payload,
        false,
        layout,
        &chash,
        has_real_conv_id,
        rt_ro.as_ref(),
        now,
    )?;
    let iso = resolved_iso.iso;
    if iso.is_hard_isolated() {
        return Ok(HookRunMeta {
            output: HookOutput::allow_stop(),
            outcome: "isolated".to_string(),
            project_id: String::new(),
            slug: String::new(),
            conv_hash: chash,
            skip_log: true,
            details: serde_json::json!({ "isolation_state": resolved_iso.state_label }),
        });
    }
    if iso.is_unknown() {
        return Ok(HookRunMeta {
            output: HookOutput::allow_stop(),
            outcome: "deferred_unknown".to_string(),
            project_id: String::new(),
            slug: String::new(),
            conv_hash: chash,
            skip_log: true,
            details: serde_json::json!({ "isolation_state": "unknown" }),
        });
    }
    if !has_real_conv_id {
        return Ok(HookRunMeta {
            output: HookOutput::allow_stop(),
            outcome: "skipped_missing_conv_id".to_string(),
            project_id: String::new(),
            slug: String::new(),
            conv_hash: String::new(),
            skip_log: true,
            details: serde_json::json!({ "reason": "missing_conv_id" }),
        });
    }

    let policy = WorkspacePolicy::from_env();
    let transcript_path = payload.transcript_path.as_deref().unwrap_or("");

    if iso.is_subagent() {
        let has_edits = rt_ro
            .as_ref()
            .and_then(|rt| rt.has_any_session_file_edits(&chash).ok())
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

    drop(rt_ro);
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
    let sp_list = rt.list_session_projects(&chash).unwrap_or_default();
    let edited_pids: HashSet<String> = sp_list
        .iter()
        .filter(|sp| sp.edit_count > 0 && sp.project_id != GLOBAL_PROJECT_ID)
        .map(|sp| sp.project_id.clone())
        .collect();
    let is_multi_project = edited_pids.len() > 1;
    let has_any_file_edits = !edited_pids.is_empty();

    // Candidate projects = session_projects(chash) ∪ workspace_list(), deduped by project_id, policy-checked
    let mut candidates: BTreeMap<String, WorkspaceContext> = BTreeMap::new();
    for sp in &sp_list {
        if sp.project_id == GLOBAL_PROJECT_ID {
            continue;
        }
        if let Ok(Some(proj)) = rt.get_project_by_id(&sp.project_id) {
            if policy.allows_path(&proj.root_path) {
                candidates
                    .entry(proj.project_id.clone())
                    .or_insert_with(|| ctx_from_project_record(&proj));
            }
        }
    }
    for ws in &ws_list {
        let Ok(Some(mut ctx)) =
            resolve_workspace_with_mode(ws, Some(ws), ResolveMode::AutoHook)
        else {
            continue;
        };
        if !policy.allows_path(&ctx.root_path) {
            continue;
        }
        if let Some(proj) = rt.find_existing_project_for_ctx(&ctx)? {
            ctx.project_id = proj.project_id;
            ctx.slug = proj.slug;
            ctx.vault_file = proj.vault_file;
        }
        candidates.entry(ctx.project_id.clone()).or_insert(ctx);
    }

    let mut emitted = 0usize;
    let mut first_pid = String::new();
    let mut emitted_conclusion_hash: Option<String> = None;

    for ctx in candidates.values() {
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
                && (!iso.is_subagent()
                    || rt.has_project_file_edits(&chash, &ctx.project_id).unwrap_or(false)
                    || subagent_has_file_edits(&vault, &ctx.project_id, conv_id))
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
                if is_multi_project {
                    payload_val["multi_project"] = serde_json::Value::Bool(true);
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
                if first_pid.is_empty() {
                    first_pid = ctx.project_id.clone();
                }
                emitted += 1;
            }
        }
    }

    // 4-gate non-edit main-session `research_conclusion` WAL capture OUTSIDE the turn_stop loop
    // (runs once; L1 text target takes priority over container workspace, enforcing WorkspacePolicy).
    if emitted == 0
        && !has_any_file_edits
        && iso.is_root()
        && term_reason == "NO_TOOL_CALL"
        && is_substantive_research_conclusion(&conclusion)
    {
        let s = rt.get_session_seen(&chash)?.unwrap_or_default();
        if s.conclusion_emit_count < MAX_RESEARCH_CONCLUSIONS_PER_SESSION {
            let ch: String = sha256_hex(conclusion.as_bytes()).chars().take(16).collect();
            if ch != s.last_conclusion_hash {
                let l1 = resolve_text_to_projects(&conclusion, Some(&rt), &policy);
                let target_ctx_opt: Option<WorkspaceContext> =
                    if let Some(u) = l1.unique_project() {
                        Some(u.clone())
                    } else if l1.matched.is_empty() && l1.blocked_paths.is_empty() {
                        ws_list.first().and_then(|ws| {
                            let mut ctx =
                                resolve_workspace_with_mode(ws, Some(ws), ResolveMode::AutoHook)
                                    .ok()
                                    .flatten()?;
                            if !policy.allows_path(&ctx.root_path) {
                                return None;
                            }
                            if let Ok(Some(proj)) = rt.find_existing_project_for_ctx(&ctx) {
                                ctx.project_id = proj.project_id;
                                ctx.slug = proj.slug;
                                ctx.vault_file = proj.vault_file;
                            }
                            Some(ctx)
                        })
                    } else {
                        None
                    };

                if let Some(mut target_ctx) = target_ctx_opt {
                    let proj = rt.upsert_project(&target_ctx, now)?;
                    sync_ctx_from_project(&mut target_ctx, &proj);
                    let vp = layout.vaults_dir().join(&proj.vault_file);
                    let vault = VaultStore::open_with_profile_rw(&vp, OpenProfile::HookRw)?;
                    let idem_key = format!("rc:{chash}:{ch}");
                    let payload_json = serde_json::to_string(&serde_json::json!({
                        "conclusion": conclusion,
                        "conclusion_hash": ch,
                    }))?;
                    let norm_branch = normalize_scope_branch(
                        Scope::Project,
                        None,
                        &target_ctx.branch,
                        &target_ctx.default_branch,
                    );
                    vault.append_wal_idempotent(
                        Some(&idem_key),
                        &target_ctx.project_id,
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
                    let (p_cnt, oldest) = vault.pending_wal_stats(&target_ctx.project_id)?;
                    let _ =
                        rt.update_project_pending_stats(&target_ctx.project_id, p_cnt, oldest, now);
                    first_pid = target_ctx.project_id.clone();
                    emitted_conclusion_hash = Some(ch);
                    emitted += 1;
                }
            }
        }
    }

    if let Some(ch) = emitted_conclusion_hash {
        let _ = rt.record_session_conclusion(&chash, &ch, now);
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
