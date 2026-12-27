use crate::recall_hooks::HookRunMeta;
use crate::transcript::{
    classify_isolation, extract_tail_assistant_conclusion, scan_transcript_incremental,
};
use ag_mem_store::{
    normalize_rel_path, normalize_scope_branch, resolve_workspace, OpenProfile, RuntimeStore,
    TelemetryStore, VaultStore, WorkspaceContext,
};
use ag_mem_text::{classify_command, is_secret_path, redact_secrets, scrub_text};
use ag_mem_types::{
    conv_hash, now_ts, AppResult, Config, DataLayout, HookOutput, HookPayload, PendingCmdRecord,
    RecallOutcomeRecord, Scope,
};
use rusqlite::{params, OptionalExtension};
use std::collections::HashSet;
use std::path::Path;

const PENDING_CMD_TTL_SEC: i64 = 1800;
const BG_CMD_TTL_SEC: i64 = 7200;

/// Crash-ordered 3-step `user_why` flush (Read Runtime -> Single Vault Txn w/ wal_idempotency -> Unconditional Monotonic Runtime Ack).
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

/// Crash-ordered 4-state `pending_cmds` reconciliation (`pending -> backgrounded -> acked | expired`):
/// Processes completions strictly in `(line_end_offset ASC, step_idx ASC)` order and advances
/// cursor monotonically only when all unmatched pending commands are preserved.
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
        // Check completion if already backgrounded (by task_id) OR launched+completed in same scan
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

/// Crash-ordered `implicit_adopt` using independent `last_surfaced_at <= 600s` + `wal_idempotency` guard
/// and atomic `merge_adopted_ids`.
#[allow(clippy::too_many_arguments)]
pub fn record_implicit_adopt_crash_ordered(
    runtime: &RuntimeStore,
    vault: &VaultStore,
    chash: &str,
    project_id: &str,
    edited_rel_path: &str,
    cfg: &Config,
    now: i64,
    simulate_crash_before_ack: bool,
) -> AppResult<usize> {
    let (newly_adopted, _fresh, _trace_id, _latency) = record_implicit_adopt_inner(
        runtime,
        vault,
        chash,
        project_id,
        edited_rel_path,
        cfg,
        now,
        simulate_crash_before_ack,
    )?;
    Ok(newly_adopted.len())
}

#[allow(clippy::too_many_arguments)]
fn record_implicit_adopt_inner(
    runtime: &RuntimeStore,
    vault: &VaultStore,
    chash: &str,
    project_id: &str,
    edited_rel_path: &str,
    cfg: &Config,
    now: i64,
    simulate_crash_before_ack: bool,
) -> AppResult<(Vec<String>, Vec<String>, String, i64)> {
    let Some(srow) = runtime.get_session_seen(chash)? else {
        return Ok((Vec::new(), Vec::new(), String::new(), 0));
    };
    if srow.last_surfaced_at <= 0
        || (now - srow.last_surfaced_at) > cfg.recall.implicit_adopt_window_sec
    {
        return Ok((Vec::new(), Vec::new(), String::new(), 0));
    }

    let trace_id = srow.last_recall_trace_id.clone();
    let latency = (now - srow.last_surfaced_at).max(0);
    let adopted_set: HashSet<String> = srow.adopted_ids.iter().cloned().collect();
    let candidates: Vec<String> = srow
        .surfaced_ids
        .iter()
        .filter(|id| id.starts_with("M-") && !adopted_set.contains(*id))
        .cloned()
        .collect();
    if candidates.is_empty() {
        return Ok((Vec::new(), Vec::new(), trace_id, latency));
    }

    let mut newly_adopted = Vec::new();
    let mut fresh_adopted = Vec::new();
    for mid in candidates {
        let Some(mem) = vault.get_memory(&mid)? else {
            continue;
        };
        if mem.memory.project_id != project_id || mem.memory.paths.is_empty() {
            continue;
        }
        let path_match = mem.memory.paths.iter().any(|mp| {
            mp == "."
                || mp == edited_rel_path
                || edited_rel_path.starts_with(&format!("{mp}/"))
                || mp.starts_with(&format!("{edited_rel_path}/"))
        });
        if !path_match {
            continue;
        }

        let idem_key = format!("adopt:{chash}:{mid}");
        let exp = now + cfg.retention.wal_idempotency_days.max(1) * 86_400;
        let mut inserted_fresh = false;
        vault.with_write_tx("implicit_adopt", |v| {
            let ins = v
                .conn()
                .execute(
                    "INSERT INTO wal_idempotency(idempotency_key, event_type, created_at, expires_at)
                     VALUES (?1, 'implicit_adopt', ?2, ?3)
                     ON CONFLICT(idempotency_key) DO NOTHING",
                    params![idem_key, now, exp],
                )
                .map_err(|e| ag_mem_store::map_sqlite_err("adopt_idem", e))?;
            if ins > 0 {
                v.record_implicit_adopt(std::slice::from_ref(&mid), now)?;
                inserted_fresh = true;
            }
            Ok(())
        })?;
        if inserted_fresh {
            fresh_adopted.push(mid.clone());
        }
        newly_adopted.push(mid);
    }

    // Drain pending_surfaced items belonging to this already-open project Vault (zero extra DB opens!)
    let _ = flush_pending_surfaced_for_project(runtime, vault, chash, project_id, cfg, now);

    if newly_adopted.is_empty() {
        return Ok((newly_adopted, fresh_adopted, trace_id, latency));
    }
    if simulate_crash_before_ack {
        return Ok((newly_adopted, fresh_adopted, trace_id, latency));
    }

    runtime.merge_adopted_ids(chash, &newly_adopted, now)?;
    Ok((newly_adopted, fresh_adopted, trace_id, latency))
}

/// Crash-ordered drain of `pending_surfaced_json` entries matching `target_pid` into an already-open Vault.
pub fn flush_pending_surfaced_for_project(
    runtime: &RuntimeStore,
    vault: &VaultStore,
    chash: &str,
    target_pid: &str,
    cfg: &Config,
    now: i64,
) -> AppResult<usize> {
    let Some(srow) = runtime.get_session_seen(chash)? else {
        return Ok(0);
    };
    let batch: Vec<ag_mem_types::PendingSurfacedItem> = srow
        .pending_surfaced
        .into_iter()
        .filter(|it| it.project_id == target_pid)
        .collect();
    if batch.is_empty() {
        return Ok(0);
    }
    let idem_ttl = cfg
        .retention
        .wal_idempotency_days
        .max(cfg.retention.session_seen_days + 1)
        * 86_400;
    let flushed_seqs = vault.flush_surfaced_idempotent(chash, &batch, idem_ttl, now)?;
    let n = flushed_seqs.len();
    runtime.ack_pending_surfaced_seqs(chash, &flushed_seqs, now)?;
    Ok(n)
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

/// Handle `PostToolUse` hook (`write_file`, `edit_file`, `run_command`, `exit_plan_mode`).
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

    // Zero-write-lock fast-path for read-only subagents (`has_file_edits == 0`) on non-edit tools
    if iso.is_subagent {
        let tool_name_peek = payload
            .tool_call
            .as_ref()
            .map(|t| t.name.as_str())
            .unwrap_or("");
        if !matches!(tool_name_peek, "write_file" | "edit_file") {
            let has_edits = RuntimeStore::open_with_profile_ro(
                &layout.runtime_db(),
                OpenProfile::HookRo,
            )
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

    // Always reconcile prior pending commands FIRST (including for run_command, before any early return!)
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
            let Some(ctx) = resolve_workspace(fallback_ws, Some(fallback_ws)) else {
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
            let vault = VaultStore::open_with_profile_rw(
                &layout.vaults_dir().join(&proj.vault_file),
                OpenProfile::HookRw,
            )?;
            if iso.is_subagent && !subagent_has_file_edits(&vault, &ctx.project_id, conv_id) {
                return Ok(HookRunMeta {
                    output: HookOutput::empty(),
                    outcome: "skipped_subagent".to_string(),
                    project_id: ctx.project_id,
                    slug: ctx.slug,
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
                &ctx.project_id,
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
            let (p_cnt, oldest) = vault.pending_wal_stats(&ctx.project_id)?;
            rt.update_project_pending_stats(&ctx.project_id, p_cnt, oldest, now)?;

            Ok(HookRunMeta {
                output: HookOutput::empty(),
                outcome: "wal_appended".to_string(),
                project_id: ctx.project_id,
                slug: ctx.slug,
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

            let Some(ctx) = resolve_workspace(&abs_path, Some(fallback_ws)) else {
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
            let vault = VaultStore::open_with_profile_rw(
                &layout.vaults_dir().join(&proj.vault_file),
                OpenProfile::HookRw,
            )?;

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

            let (adopted_ids, fresh_adopted, trace_id, adopt_latency) =
                record_implicit_adopt_inner(
                    &rt,
                    &vault,
                    &chash,
                    &ctx.project_id,
                    &rel_path,
                    cfg,
                    now,
                    false,
                )?;
            let adopted = adopted_ids.len();
            if !fresh_adopted.is_empty() {
                for mid in &fresh_adopted {
                    TelemetryStore::log_recall_outcome_best_effort(
                        &layout.telemetry_db(),
                        &cfg.telemetry,
                        &RecallOutcomeRecord {
                            ts: now,
                            trace_id: trace_id.clone(),
                            project_id: ctx.project_id.clone(),
                            memory_id: mid.clone(),
                            conv_hash: chash.clone(),
                            outcome_type: "implicit_adopt".to_string(),
                            root_cause: "none".to_string(),
                            latency_to_outcome_sec: adopt_latency,
                            weight: 0.7,
                            details_json: "{}".to_string(),
                            ..RecallOutcomeRecord::default()
                        },
                    );
                }
            }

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
                    "implicit_adopted": adopted,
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
            // Prefer payload.cwd over workspacePaths[0] for accurate multi-root/subdirectory targeting
            let cmd_ws = payload
                .cwd
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(fallback_ws);
            let Some(ctx) = resolve_workspace(cmd_ws, Some(fallback_ws)) else {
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
            let vault = VaultStore::open_with_profile_rw(
                &layout.vaults_dir().join(&proj.vault_file),
                OpenProfile::HookRw,
            )?;
            if iso.is_subagent && !subagent_has_file_edits(&vault, &ctx.project_id, conv_id) {
                return Ok(HookRunMeta {
                    output: HookOutput::empty(),
                    outcome: "skipped_subagent".to_string(),
                    project_id: ctx.project_id,
                    slug: ctx.slug,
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
                    &ctx.project_id,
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
                    project_id: ctx.project_id,
                    slug: ctx.slug,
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
                project_id: ctx.project_id,
                slug: ctx.slug,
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

/// Handle `Stop` hook: skips `turn_stop` only on `USER_CANCELED | ERROR | TERMINAL_CUSTOM_HOOK`.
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

    // Zero-write-lock fast-path for read-only subagents (`has_file_edits == 0`)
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
    // Throttled hourly cleanup of cross-session stale pending_cmds (stored in runtime_meta)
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

    for ws in &ws_list {
        let Some(mut ctx) = resolve_workspace(ws, Some(ws)) else {
            continue;
        };
        if let Some(proj) = rt.get_project_by_root(&ctx.root_path)? {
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
        let _ = flush_pending_surfaced_for_project(&rt, &vault, &chash, &ctx.project_id, cfg, now);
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

        let Some((edit_seq, last_stop_seq, paths_json, has_meaningful)) = ep_opt else {
            continue;
        };
        if edit_seq <= last_stop_seq || has_meaningful == 0 {
            continue;
        }
        if iso.is_subagent && !subagent_has_file_edits(&vault, &ctx.project_id, conv_id) {
            continue;
        }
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
    }

    // Drain any `__global__` pending_surfaced items on Stop ONLY if present in queue
    if let Ok(Some(srow)) = rt.get_session_seen(&chash) {
        if srow
            .pending_surfaced
            .iter()
            .any(|it| it.project_id == ag_mem_types::GLOBAL_PROJECT_ID)
        {
            let gv_path = layout.global_vault_db();
            if gv_path.exists() {
                if let Ok(gv) = VaultStore::open_with_profile_rw(&gv_path, OpenProfile::HookRw) {
                    let _ = flush_pending_surfaced_for_project(
                        &rt,
                        &gv,
                        &chash,
                        ag_mem_types::GLOBAL_PROJECT_ID,
                        cfg,
                        now,
                    );
                }
            }
        }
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
