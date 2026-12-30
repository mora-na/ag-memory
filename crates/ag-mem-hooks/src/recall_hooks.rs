use crate::transcript::{
    classify_isolation, scan_transcript_compact, transcript_eof_cursor, IsolatedReason,
    SessionIsolation,
};
use ag_mem_engine::{compute_index_hash, render_index_map, RenderedIndexMap};
use ag_mem_store::{
    resolve_text_to_projects, resolve_workspace_with_mode, OpenProfile, ResolveMode, RuntimeStore,
    VaultStore, WorkspacePolicy,
};
use ag_mem_text::{contains_secret, scrub_text, SynonymsStore};
use ag_mem_types::{
    conv_hash, now_ts, path_matches_prefix, sha256_hex, AppResult, Config, DataLayout, HookOutput,
    HookPayload, SessionProjectRecord, SessionSeenRecord, GLOBAL_PROJECT_ID,
};
use std::path::Path;

const MID_TURN_CURSOR_FLUSH_BYTES: i64 = 128 * 1024;

#[derive(Debug, Clone)]
pub struct HookRunMeta {
    pub output: HookOutput,
    pub outcome: String,
    pub project_id: String,
    pub slug: String,
    pub conv_hash: String,
    pub skip_log: bool,
    pub details: serde_json::Value,
}

fn is_notice_throttled(rt_ro: Option<&RuntimeStore>, notice_key: &str, now: i64) -> bool {
    let key = format!("notice.last_emitted_at:{notice_key}");
    rt_ro
        .and_then(|rt| rt.get_meta_i64(&key).ok())
        .is_some_and(|ts| ts > 0 && (now - ts) < 86_400)
}

fn mark_notice_emitted(layout: &DataLayout, notice_key: &str, now: i64) {
    let key = format!("notice.last_emitted_at:{notice_key}");
    if let Ok(rt_rw) = RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::HookRw)
    {
        let _ = rt_rw.set_meta_i64(&key, now);
    }
}

fn load_sidecar_read_only_paths_fallback(layout: &DataLayout) -> Vec<String> {
    let Some(home) = std::env::var_os("HOME") else {
        return Vec::new();
    };
    let home_path = Path::new(&home);
    // Only inspect the host sidecar.json when operating on the host's default data directory,
    // so isolated temp DataLayouts in tests never inherit host sandbox configuration.
    let default_root = home_path.join(".local/share/ag-memory");
    if layout.root != default_root {
        return Vec::new();
    }
    let path = home_path.join(".gemini/config/sidecars/ag-memory-gc/sidecar.json");
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return Vec::new();
    };
    val.pointer("/sandbox/read_only_paths")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn is_root_covered_by_sidecar(layout: &DataLayout, root_path: &str, cfg: &Config) -> bool {
    if root_path.is_empty() {
        return true;
    }
    let configured = if cfg.gc.sidecar_read_only_paths.is_empty() {
        load_sidecar_read_only_paths_fallback(layout)
    } else {
        cfg.gc.sidecar_read_only_paths.clone()
    };
    if configured.is_empty() {
        return true;
    }
    let root = Path::new(root_path);
    configured.iter().any(|allowed| {
        let a = allowed.trim();
        !a.is_empty() && (path_matches_prefix(root_path, a) || root.starts_with(a))
    })
}

struct BuiltIndexResult {
    xml: String,
    index_hash: String,
    index_epoch: i64,
    critical_epoch: i64,
    project_id: String,
    slug: String,
    user_notice: Option<String>,
    total_chars: usize,
    zone3_count: usize,
    has_any_entries: bool,
}

fn resolve_primary_project(
    payload: &HookPayload,
    rt_ro: Option<&RuntimeStore>,
    policy: &WorkspacePolicy,
) -> Option<(String, String, String, String)> {
    let ws_list = payload.workspace_list();
    for ws in &ws_list {
        let Ok(Some(ctx)) = resolve_workspace_with_mode(ws, Some(ws), ResolveMode::AutoHook) else {
            continue;
        };
        if !policy.allows_path(&ctx.root_path) {
            continue;
        }
        if let Some(rt) = rt_ro {
            if let Ok(Some(proj)) = rt.find_existing_project_for_ctx(&ctx) {
                return Some((proj.project_id, proj.slug, proj.vault_file, ctx.root_path));
            }
        }
        return Some((ctx.project_id, ctx.slug, ctx.vault_file, ctx.root_path));
    }
    None
}

pub(crate) struct ResolvedHookIsolation {
    pub iso: SessionIsolation,
    pub srow: Option<SessionSeenRecord>,
    pub state_label: &'static str,
}

/// Authoritative SSOT isolation resolver shared across ALL 4 lifecycle hooks
/// (`SessionStart`, `PreInvocation`, `PostToolUse`, `Stop`).
///
/// Enforces a monotonic per-conversation FSM backed by `session_seen`:
/// 1. Persisted `session_seen.is_isolated_gate = 1` is an absorbing hard-isolated state
///    (zero RW I/O on subsequent hooks even if `last_user_input`/`transcript_path` are absent).
/// 2. Live `HardIsolated(reason)` is latched once into `session_seen.is_isolated_gate = 1`
///    (best-effort, only when `has_real_conv_id`) so downstream `PostToolUse`/`Stop` stay isolated.
/// 3. Live `UnknownPending` promotes to `Root` ONLY when this conversation was already verified
///    as `isolation_state = 'root'` (and `is_isolated_gate = 0`); otherwise fails closed as
///    `UnknownPending` with zero DB writes.
/// 4. `Subagent` and `UnknownPending` NEVER create or mutate `session_seen` rows.
pub(crate) fn resolve_hook_isolation(
    payload: &HookPayload,
    is_session_start: bool,
    layout: &DataLayout,
    chash: &str,
    has_real_conv_id: bool,
    rt_ro: Option<&RuntimeStore>,
    now: i64,
) -> AppResult<ResolvedHookIsolation> {
    let srow = if has_real_conv_id {
        match rt_ro {
            Some(rt) => rt.get_session_seen(chash)?,
            None => None,
        }
    } else {
        None
    };

    // Check absorbing persisted gate latch BEFORE any transcript file I/O.
    if let Some(ref s) = srow {
        if s.is_isolated_gate {
            let persisted_reason = if s.isolation_state == "gc_sidecar" {
                IsolatedReason::GcSidecar
            } else {
                IsolatedReason::GatePrefix
            };
            return Ok(ResolvedHookIsolation {
                iso: SessionIsolation::HardIsolated(persisted_reason),
                srow,
                state_label: "persisted_gate",
            });
        }
    }

    let live_iso = classify_isolation(payload, is_session_start);

    if let SessionIsolation::HardIsolated(reason) = live_iso {
        if has_real_conv_id {
            if let Ok(rt_rw) =
                RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::HookRw)
            {
                let _ = rt_rw.record_isolated_gate(chash, reason.as_str(), now);
            }
        }
        return Ok(ResolvedHookIsolation {
            iso: live_iso,
            srow,
            state_label: reason.as_str(),
        });
    }

    if live_iso.is_unknown() {
        if srow.as_ref().is_some_and(|s| {
            !s.is_isolated_gate
                && (s.isolation_state == "root" || s.user_why_seq > 0 || s.session_turn_seq > 0)
        }) {
            return Ok(ResolvedHookIsolation {
                iso: SessionIsolation::Root,
                srow,
                state_label: "persisted_root",
            });
        }
        return Ok(ResolvedHookIsolation {
            iso: SessionIsolation::UnknownPending,
            srow,
            state_label: "unknown",
        });
    }

    Ok(ResolvedHookIsolation {
        iso: live_iso,
        srow,
        state_label: live_iso.as_str(),
    })
}

fn resolve_dynamic_pivot_project(
    payload: &HookPayload,
    chash: &str,
    allow_l1_prompt_pivot: bool,
    rt_ro: Option<&RuntimeStore>,
    policy: &WorkspacePolicy,
) -> Option<(String, String, String, String)> {
    // Explicit L1 path target in prompt wins on new user turns (and one-shot subagent backfill)
    if allow_l1_prompt_pivot {
        let last_in = payload.last_user_input.as_deref().unwrap_or("");
        if !last_in.trim().is_empty() {
            let l1 = resolve_text_to_projects(last_in, rt_ro, policy);
            if let Some(ctx) = l1.unique_project() {
                return Some((
                    ctx.project_id.clone(),
                    ctx.slug.clone(),
                    ctx.vault_file.clone(),
                    ctx.root_path.clone(),
                ));
            }
        }
    }
    // Most recently edited allowed project in session_projects
    if !chash.is_empty() {
        if let Some(rt) = rt_ro {
            if let Ok(Some(sp)) = rt.get_most_recent_edited_session_project(chash) {
                if sp.project_id != GLOBAL_PROJECT_ID {
                    if let Ok(Some(proj)) = rt.get_project_by_id(&sp.project_id) {
                        if policy.allows_path(&proj.root_path) {
                            return Some((
                                proj.project_id,
                                proj.slug,
                                proj.vault_file,
                                proj.root_path,
                            ));
                        }
                    }
                }
            }
        }
    }
    resolve_primary_project(payload, rt_ro, policy)
}

fn read_epochs(
    pv: Option<&VaultStore>,
    gv: Option<&VaultStore>,
) -> (i64, i64) {
    let pe = pv.map(|v| v.get_vault_meta_i64("index_epoch")).unwrap_or(0);
    let ge = gv.map(|v| v.get_vault_meta_i64("index_epoch")).unwrap_or(0);
    let pc = pv.map(|v| v.get_vault_meta_i64("critical_epoch")).unwrap_or(0);
    let gc = gv.map(|v| v.get_vault_meta_i64("critical_epoch")).unwrap_or(0);
    (pe + ge, pc + gc)
}

struct OpenedVaults {
    gv: Option<VaultStore>,
    pv: Option<VaultStore>,
    project_id: String,
    slug: String,
    root_path: String,
}

fn open_hook_vaults(
    primary: Option<(String, String, String, String)>,
    layout: &DataLayout,
) -> AppResult<OpenedVaults> {
    let gv = VaultStore::open_with_profile_ro(&layout.global_vault_db(), OpenProfile::HookRo)?;
    let (pv, project_id, slug, root_path) = if let Some((p_id, p_slug, p_vf, p_root)) = primary {
        let vp = layout.vaults_dir().join(&p_vf);
        let pv = VaultStore::open_with_profile_ro(&vp, OpenProfile::HookRo)?;
        (pv, p_id, p_slug, p_root)
    } else {
        (None, String::new(), "global".to_string(), String::new())
    };
    Ok(OpenedVaults {
        gv,
        pv,
        project_id,
        slug,
        root_path,
    })
}

fn build_index_and_notice(
    vaults: &OpenedVaults,
    layout: &DataLayout,
    cfg: &Config,
    rt_ro: Option<&RuntimeStore>,
    config_issue: Option<&str>,
    include_notices: bool,
    now: i64,
) -> AppResult<BuiltIndexResult> {
    let proj_pid_ref = if vaults.project_id.is_empty() {
        None
    } else {
        Some(vaults.project_id.as_str())
    };
    let rendered: RenderedIndexMap = render_index_map(
        vaults.pv.as_ref(),
        proj_pid_ref,
        &vaults.slug,
        vaults.gv.as_ref(),
        cfg,
        now,
    )?;
    let (index_epoch, critical_epoch) = read_epochs(vaults.pv.as_ref(), vaults.gv.as_ref());
    let index_hash = compute_index_hash(&rendered.xml);

    let mut user_notice = None;
    if include_notices {
        let notice_key = if vaults.project_id.is_empty() {
            GLOBAL_PROJECT_ID
        } else {
            vaults.project_id.as_str()
        };
        if !is_notice_throttled(rt_ro, notice_key, now) {
            let mut lines = Vec::new();
            if let Some(issue) = config_issue {
                lines.push(format!("**ag-memory config warning**: {issue}"));
            }
            let synonyms = SynonymsStore::new(layout.synonyms_path());
            if let Some(syn_err) = synonyms.last_error() {
                lines.push(format!("**ag-memory synonyms.toml error**: {syn_err}"));
            }
            if !vaults.root_path.is_empty()
                && !is_root_covered_by_sidecar(layout, &vaults.root_path, cfg)
            {
                lines.push(format!(
                    "**ag-memory sidecar sandbox**: `{}` not covered; run `ag-memory doctor --sync-sidecar`.",
                    vaults.root_path
                ));
            }
            let mut maint = Vec::new();
            if rendered.conflict_count > 0 {
                maint.push(format!("conflicts={}", rendered.conflict_count));
            }
            if rendered.actionable_drifted_count > 0 {
                maint.push(format!("drifted={}", rendered.actionable_drifted_count));
            }
            if rendered.pin_proposal_count > 0 {
                maint.push(format!("pin_proposals={}", rendered.pin_proposal_count));
            }
            if !maint.is_empty() {
                let hint = if rendered.pin_proposal_count > 0
                    && rendered.conflict_count == 0
                    && rendered.actionable_drifted_count == 0
                {
                    "run `ag-memory review-pins` in terminal"
                } else {
                    "run `inspect(action='audit')`"
                };
                lines.push(format!(
                    "**ag-memory** (`{}`): {} — {hint}.",
                    vaults.slug,
                    maint.join(", ")
                ));
            }
            if !lines.is_empty() {
                mark_notice_emitted(layout, notice_key, now);
                user_notice = Some(lines.join("\n"));
            }
        }
    }

    Ok(BuiltIndexResult {
        xml: rendered.xml,
        index_hash,
        index_epoch,
        critical_epoch,
        project_id: vaults.project_id.clone(),
        slug: vaults.slug.clone(),
        user_notice,
        total_chars: rendered.total_chars,
        zone3_count: rendered.zone3_modules.len(),
        has_any_entries: rendered.project_active_count > 0
            || rendered.global_active_count > 0
            || rendered.conflict_count > 0,
    })
}

pub fn handle_session_start(
    payload: &HookPayload,
    layout: &DataLayout,
    cfg: &Config,
) -> AppResult<HookRunMeta> {
    let (_, cfg_issue) = layout.load_config_checked();
    handle_session_start_with_issue(payload, layout, cfg, cfg_issue.as_deref())
}

fn is_substantive_user_why(raw: &str) -> bool {
    let t = raw.trim();
    let char_cnt = t.chars().count();
    if char_cnt < 6 {
        return false;
    }
    let low = t.to_ascii_lowercase();
    // Skip short conversational acknowledgements / closing commands lacking technical payload
    const CLOSING_PHRASES: &[&str] = &[
        "好的", "好吧", "继续", "可以", "没问题", "收到", "明白", "了解", "谢谢", "辛苦",
        "确认", "批准", "同意", "推进", "开始吧", "执行吧", "提交吧", "帮我提交", "提交一下",
        "推送吧", "就这样", "搞定", "完成", "lgtm", "looks good", "approved", "proceed",
        "continue", "go ahead", "thanks", "thank you", "ok ", "okay",
    ];
    let has_tech_anchor = t.contains('/')
        || t.contains("::")
        || t.contains('.')
        || t.contains('_')
        || t.contains('`')
        || t.contains("M-");
    if char_cnt <= 24 && !has_tech_anchor {
        let stripped = CLOSING_PHRASES.iter().fold(low.clone(), |acc, p| acc.replace(p, ""));
        let rem: String = stripped
            .chars()
            .filter(|c| !c.is_whitespace() && !matches!(c, ',' | '.' | '!' | '?' | '，' | '。' | '！' | '？' | '吧' | '啊' | '呀' | '呢' | '了' | '的'))
            .collect();
        if rem.chars().count() < 4 {
            return false;
        }
    }
    true
}

/// Single-shot read-only `<ag-memory-index>` delivery for non-GC, non-gate subagents.
///
/// Shared SSOT across `SessionStart` and `PreInvocation` so subagents that defer at
/// `SessionStart` (empty/`SYSTEM_SDK`-only transcript) are backfilled on their first
/// `PreInvocation` while multi-turn wakeups and intra-turn continuations remain O(1) no-ops.
/// Persists deduplication state ONLY in `session_projects` (zero `session_seen` writes).
#[allow(clippy::too_many_arguments)]
fn handle_subagent_index_once(
    payload: &HookPayload,
    layout: &DataLayout,
    cfg: &Config,
    rt_ro: Option<&RuntimeStore>,
    policy: &WorkspacePolicy,
    chash: &str,
    has_real_conv_id: bool,
    inv_num: Option<i64>,
    config_issue: Option<&str>,
    now: i64,
) -> AppResult<HookRunMeta> {
    if !has_real_conv_id && inv_num.is_some() {
        return Ok(HookRunMeta {
            output: HookOutput::empty(),
            outcome: "isolated".to_string(),
            project_id: String::new(),
            slug: String::new(),
            conv_hash: chash.to_string(),
            skip_log: true,
            details: serde_json::json!({ "is_subagent": true, "reason": "missing_conv_id" }),
        });
    }

    if has_real_conv_id {
        if let Some(injected_pid) =
            rt_ro.and_then(|rt| rt.has_any_session_index_injected(chash).ok().flatten())
        {
            let pid = if injected_pid == GLOBAL_PROJECT_ID {
                String::new()
            } else {
                injected_pid
            };
            return Ok(HookRunMeta {
                output: HookOutput::empty(),
                outcome: "subagent_already_injected".to_string(),
                project_id: pid,
                slug: String::new(),
                conv_hash: chash.to_string(),
                skip_log: true,
                details: serde_json::json!({ "is_subagent": true }),
            });
        }
    }

    let primary = resolve_dynamic_pivot_project(payload, chash, true, rt_ro, policy);

    let vaults = open_hook_vaults(primary, layout)?;
    let built = build_index_and_notice(&vaults, layout, cfg, rt_ro, config_issue, false, now)?;

    // Only latch deduplication when entries were actually injected, OR on PreInvocation
    // (where the subagent prompt has already been seen). Leaving an empty SessionStart
    // unlatched allows PreInvocation(inv_num=0) to L1-pivot to a target project with memories.
    if has_real_conv_id && (built.has_any_entries || inv_num.is_some()) {
        if let Ok(rt_rw) =
            RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::HookRw)
        {
            let _ = rt_rw.record_subagent_index_injected(
                chash,
                &built.project_id,
                built.index_epoch,
                built.critical_epoch,
                &built.index_hash,
                now,
            );
        }
    }

    let output = if built.has_any_entries {
        HookOutput::inject(built.xml, false, None)
    } else {
        HookOutput::empty()
    };
    Ok(HookRunMeta {
        output,
        outcome: if built.has_any_entries {
            "subagent_index_injected"
        } else {
            "empty"
        }
        .to_string(),
        project_id: built.project_id,
        slug: built.slug,
        conv_hash: chash.to_string(),
        skip_log: !built.has_any_entries,
        details: serde_json::json!({
            "is_subagent": true,
            "via": if inv_num.is_some() { "pre_invocation" } else { "session_start" },
            "chars": built.total_chars,
            "zone3_modules": built.zone3_count,
        }),
    })
}

/// `SessionStart`: emits 3-Zone `<ag-memory-index>` (<= 2400c, global-only for unqualified dirs)
/// with strict protojson dual-channel `injectSteps`.
/// Non-GC, non-gate subagents receive a one-time read-only `<ag-memory-index>` (zero notices,
/// zero `session_seen` writes) so coding subagents are never blind to project memories.
pub fn handle_session_start_with_issue(
    payload: &HookPayload,
    layout: &DataLayout,
    cfg: &Config,
    config_issue: Option<&str>,
) -> AppResult<HookRunMeta> {
    let now = now_ts();
    let raw_conv_id = payload.conversation_id.as_deref().unwrap_or("").trim();
    let has_real_conv_id = !raw_conv_id.is_empty();
    let chash = if has_real_conv_id {
        conv_hash(raw_conv_id)
    } else {
        String::new()
    };
    let rt_ro = RuntimeStore::open_with_profile_ro(&layout.runtime_db(), OpenProfile::HookRo)?;
    let resolved_iso = resolve_hook_isolation(
        payload,
        true,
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
            details: serde_json::json!({
                "isolation_state": resolved_iso.state_label,
                "is_gc": iso.is_gc(),
            }),
        });
    }

    if iso.is_unknown() {
        return Ok(HookRunMeta {
            output: HookOutput::empty(),
            outcome: "deferred_unknown".to_string(),
            project_id: String::new(),
            slug: String::new(),
            conv_hash: chash,
            skip_log: false,
            details: serde_json::json!({ "isolation_state": "unknown" }),
        });
    }

    let policy = WorkspacePolicy::from_env();

    if iso.is_subagent() {
        return handle_subagent_index_once(
            payload,
            layout,
            cfg,
            rt_ro.as_ref(),
            &policy,
            &chash,
            has_real_conv_id,
            None,
            config_issue,
            now,
        );
    }

    let primary = resolve_primary_project(payload, rt_ro.as_ref(), &policy);
    let vaults = open_hook_vaults(primary, layout)?;
    let built = build_index_and_notice(
        &vaults,
        layout,
        cfg,
        rt_ro.as_ref(),
        config_issue,
        true,
        now,
    )?;

    if has_real_conv_id {
        let (c_ino, c_off, c_step) =
            transcript_eof_cursor(payload.transcript_path.as_deref().unwrap_or(""));
        let init_step = payload.initial_num_steps.unwrap_or(0).max(c_step);
        if let Ok(rt_rw) =
            RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::HookRw)
        {
            let _ = rt_rw.record_session_project_index_injected(
                &chash,
                &built.project_id,
                "root",
                built.index_epoch,
                built.critical_epoch,
                &built.index_hash,
                0,
                init_step,
                now,
                init_step,
                false,
                c_ino,
                c_off,
                now,
            );
        }
    }

    let output = if built.has_any_entries {
        HookOutput::inject(built.xml, false, built.user_notice)
    } else if let Some(notice) = built.user_notice {
        HookOutput::user_notice_only(notice)
    } else {
        HookOutput::empty()
    };
    Ok(HookRunMeta {
        output,
        outcome: if built.has_any_entries {
            "index_injected"
        } else {
            "empty"
        }
        .to_string(),
        project_id: built.project_id,
        slug: built.slug,
        conv_hash: chash,
        skip_log: false,
        details: serde_json::json!({
            "chars": built.total_chars,
            "zone3_modules": built.zone3_count,
            "index_epoch": built.index_epoch,
        }),
    })
}

pub fn handle_pre_invocation(
    payload: &HookPayload,
    layout: &DataLayout,
    cfg: &Config,
) -> AppResult<HookRunMeta> {
    let (_, cfg_issue) = layout.load_config_checked();
    handle_pre_invocation_with_issue(payload, layout, cfg, cfg_issue.as_deref())
}

/// ZERO-SEARCH `PreInvocation`:
/// - `invocationNum > 0`: O(1) read-only fast path checking mid-turn `SYSTEM/CHECKPOINT` / rollback
///   and `critical_epoch`; flushes compact cursor only on compaction/rollback or >=128 KiB growth.
/// - `invocationNum == 0`: bumps monotonic `session_turn_seq`, checks 4 `/compact` signals (S1–S4),
///   `critical_epoch` immediate reinject, and `index_hash` debounce (`>= 300s || turn_delta >= 3`).
pub fn handle_pre_invocation_with_issue(
    payload: &HookPayload,
    layout: &DataLayout,
    cfg: &Config,
    config_issue: Option<&str>,
) -> AppResult<HookRunMeta> {
    let inv_num = payload.invocation_num.unwrap_or(0);
    let raw_conv_id = payload.conversation_id.as_deref().unwrap_or("").trim();
    let has_real_conv_id = !raw_conv_id.is_empty();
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
    let srow_opt = resolved_iso.srow;

    if iso.is_hard_isolated() {
        return Ok(HookRunMeta {
            output: HookOutput::empty(),
            outcome: "isolated".to_string(),
            project_id: String::new(),
            slug: String::new(),
            conv_hash: chash,
            skip_log: true,
            details: serde_json::json!({
                "isolated": true,
                "isolation_state": resolved_iso.state_label,
            }),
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

    let policy = WorkspacePolicy::from_env();
    if iso.is_subagent() {
        return handle_subagent_index_once(
            payload,
            layout,
            cfg,
            rt_ro.as_ref(),
            &policy,
            &chash,
            has_real_conv_id,
            Some(inv_num),
            config_issue,
            now,
        );
    }

    let mut s = srow_opt.unwrap_or(SessionSeenRecord {
        conv_hash: chash.clone(),
        ..SessionSeenRecord::default()
    });

    // Dynamic Pivot: prefer L1 prompt target (inv_num == 0) or most recent edited allowed project
    let pivot_primary =
        resolve_dynamic_pivot_project(payload, &chash, inv_num == 0, rt_ro.as_ref(), &policy);
    let vaults = open_hook_vaults(pivot_primary, layout)?;
    let target_pid_key = if vaults.project_id.is_empty() {
        GLOBAL_PROJECT_ID.to_string()
    } else {
        vaults.project_id.clone()
    };
    let sp = if has_real_conv_id {
        rt_ro
            .as_ref()
            .and_then(|rt| rt.get_session_project(&chash, &target_pid_key).ok().flatten())
    } else {
        None
    }
    .unwrap_or(SessionProjectRecord {
        conv_hash: chash.clone(),
        project_id: target_pid_key.clone(),
        ..SessionProjectRecord::default()
    });
    let (cur_epoch, cur_crit) = read_epochs(vaults.pv.as_ref(), vaults.gv.as_ref());

    // Stream new complete transcript lines read-only for S2 (rollback) / S3 (structured CHECKPOINT).
    let transcript_path = payload.transcript_path.as_deref().unwrap_or("");
    let scan = scan_transcript_compact(transcript_path, s.compact_inode, s.compact_offset);
    let cur_steps_payload = payload.initial_num_steps.unwrap_or(0);
    let effective_steps = cur_steps_payload.max(scan.max_step_index);
    let s2_step_rollback =
        cur_steps_payload > 0 && s.last_initial_steps > 0 && cur_steps_payload < s.last_initial_steps;
    let s2_rollback = s2_step_rollback || scan.s2_rollback;
    let backfill = iso.is_root() && sp.last_index_hash.is_empty();
    let s3_compact_event = scan.s3_compact_event;

    // Fast path for intra-turn tool continuation (`invocationNum > 0`):
    // zero disk writes unless compaction/rollback/pivot-backfill fired or unread cursor grew >= 128 KiB.
    if inv_num > 0 {
        let mid_turn_compact = s2_rollback || s3_compact_event;
        if !backfill && !mid_turn_compact && cur_crit <= sp.last_critical_epoch {
            let cursor_grew_far = (scan.inode > 0 && scan.inode != s.compact_inode)
                || scan.offset.saturating_sub(s.compact_offset) >= MID_TURN_CURSOR_FLUSH_BYTES;
            if has_real_conv_id && cursor_grew_far {
                if let Ok(rt_rw) =
                    RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::HookRw)
                {
                    let _ = rt_rw.update_compact_cursor(&chash, scan.inode, scan.offset, now);
                }
            }
            return Ok(HookRunMeta {
                output: HookOutput::empty(),
                outcome: "fast_noop".to_string(),
                project_id: vaults.project_id,
                slug: String::new(),
                conv_hash: chash,
                skip_log: true,
                details: serde_json::json!({ "inv_num": inv_num }),
            });
        }
    }

    let last_in = payload.last_user_input.as_deref().unwrap_or("");
    let trimmed_in = last_in.trim();
    let input_hash: String = if trimmed_in.is_empty() {
        String::new()
    } else {
        sha256_hex(trimmed_in.as_bytes()).chars().take(16).collect()
    };

    // Bump monotonic session_turn_seq on new user turns (`invocationNum == 0`).
    let mut state_dirty = false;
    let mut new_input_hash: Option<&str> = None;
    let is_new_turn = inv_num == 0
        && ((!input_hash.is_empty() && input_hash != s.last_user_input_hash)
            || (effective_steps > 0 && effective_steps > s.last_initial_steps));
    if is_new_turn {
        s.session_turn_seq += 1;
        if !input_hash.is_empty() {
            new_input_hash = Some(input_hash.as_str());
        }
        state_dirty = true;
    }

    // Record substantive non-secret user_why for WAL flush on edit/plan
    // (never let short closing/approval phrases overwrite an existing technical requirement).
    let mut new_user_why: Option<String> = None;
    if inv_num == 0 && is_substantive_user_why(trimmed_in) && !contains_secret(trimmed_in) {
        let why = scrub_text(trimmed_in, 360);
        if !why.is_empty() && why != s.user_why {
            new_user_why = Some(why);
            state_dirty = true;
        }
    }

    // Gate S1 (`/compact`) strictly to the start of a new user turn so mid-turn
    // wake-ups never re-trigger S1 from the same user message.
    let s1_compact_cmd =
        inv_num == 0 && is_new_turn && trimmed_in.to_ascii_lowercase().starts_with("/compact");
    let compact_cursor_dirty = scan.inode != s.compact_inode || scan.offset != s.compact_offset;

    let step_delta = if effective_steps > 0 && sp.last_index_step > 0 {
        effective_steps - sp.last_index_step
    } else {
        0
    };
    let turn_delta = s.session_turn_seq - sp.last_index_turn;
    let time_delta = if sp.last_index_ts > 0 {
        now - sp.last_index_ts
    } else {
        0
    };
    let s4_long_session = (step_delta >= 40 || turn_delta >= 12) && time_delta >= 1800;

    let force_reinject =
        s1_compact_cmd || s2_rollback || s3_compact_event || s4_long_session || backfill;

    let new_initial_steps = if effective_steps > 0 && effective_steps != s.last_initial_steps {
        state_dirty = true;
        Some(effective_steps)
    } else {
        None
    };

    let persist_turn_state = |rt_rw: &RuntimeStore| {
        if has_real_conv_id && (state_dirty || compact_cursor_dirty) {
            let _ = rt_rw.update_pre_invocation_turn_state(
                &chash,
                s.session_turn_seq,
                new_input_hash,
                new_initial_steps,
                new_user_why.as_deref(),
                scan.inode,
                scan.offset,
                now,
            );
        }
    };

    let critical_changed = cur_crit > sp.last_critical_epoch;
    let epoch_changed = cur_epoch != sp.last_index_epoch;

    let should_render = force_reinject || critical_changed || epoch_changed;
    if !should_render {
        if has_real_conv_id && (state_dirty || compact_cursor_dirty) {
            if let Ok(rt_rw) =
                RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::HookRw)
            {
                persist_turn_state(&rt_rw);
            }
        }
        return Ok(HookRunMeta {
            output: HookOutput::empty(),
            outcome: "noop".to_string(),
            project_id: vaults.project_id,
            slug: String::new(),
            conv_hash: chash,
            skip_log: true,
            details: serde_json::json!({ "turn": s.session_turn_seq }),
        });
    }

    // Debounce ordinary index_epoch changes unless >= 300s OR >= 3 turns elapsed.
    if !force_reinject && !critical_changed && epoch_changed && time_delta < 300 && turn_delta < 3 {
        if has_real_conv_id && (state_dirty || compact_cursor_dirty) {
            if let Ok(rt_rw) =
                RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::HookRw)
            {
                persist_turn_state(&rt_rw);
            }
        }
        return Ok(HookRunMeta {
            output: HookOutput::empty(),
            outcome: "debounced".to_string(),
            project_id: vaults.project_id,
            slug: String::new(),
            conv_hash: chash,
            skip_log: false,
            details: serde_json::json!({
                "time_delta": time_delta,
                "turn_delta": turn_delta,
            }),
        });
    }

    let include_notices = backfill && inv_num == 0;
    let built = build_index_and_notice(
        &vaults,
        layout,
        cfg,
        rt_ro.as_ref(),
        config_issue,
        include_notices,
        now,
    )?;

    // Even if epoch changed, skip re-inject when rendered hash is identical and not forced.
    if !force_reinject && !critical_changed && built.index_hash == sp.last_index_hash {
        if has_real_conv_id {
            if let Ok(rt_rw) =
                RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::HookRw)
            {
                persist_turn_state(&rt_rw);
                let _ = rt_rw.update_session_project_index_epoch_and_cursor(
                    &chash,
                    &built.project_id,
                    built.index_epoch,
                    scan.inode,
                    scan.offset,
                    now,
                );
            }
        }
        return Ok(HookRunMeta {
            output: HookOutput::empty(),
            outcome: "hash_unchanged".to_string(),
            project_id: built.project_id,
            slug: built.slug,
            conv_hash: chash,
            skip_log: true,
            details: serde_json::json!({}),
        });
    }

    let reason = if s1_compact_cmd {
        "compact_s1_cmd"
    } else if s2_rollback {
        "compact_s2_rollback"
    } else if s3_compact_event {
        "compact_s3_event"
    } else if s4_long_session {
        "compact_s4_long"
    } else if backfill && inv_num > 0 {
        "dynamic_pivot_backfill"
    } else if backfill {
        "backfill"
    } else if critical_changed {
        "critical_epoch"
    } else {
        "index_epoch_changed"
    };

    if has_real_conv_id {
        if let Ok(rt_rw) =
            RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::HookRw)
        {
            persist_turn_state(&rt_rw);
            let iso_str = if iso.is_root() { "root" } else { "" };
            let _ = rt_rw.record_session_project_index_injected(
                &chash,
                &built.project_id,
                iso_str,
                built.index_epoch,
                built.critical_epoch,
                &built.index_hash,
                s.session_turn_seq,
                effective_steps,
                now,
                effective_steps,
                s2_rollback,
                scan.inode,
                scan.offset,
                now,
            );
        }
    }

    let output = if built.has_any_entries {
        HookOutput::inject(built.xml, false, built.user_notice)
    } else if let Some(notice) = built.user_notice {
        HookOutput::user_notice_only(notice)
    } else {
        HookOutput::empty()
    };
    let outcome = if built.has_any_entries {
        reason
    } else {
        "empty"
    };
    Ok(HookRunMeta {
        output,
        outcome: outcome.to_string(),
        project_id: built.project_id,
        slug: built.slug,
        conv_hash: chash,
        skip_log: !built.has_any_entries,
        details: serde_json::json!({
            "reason": reason,
            "chars": built.total_chars,
            "turn": s.session_turn_seq,
        }),
    })
}
