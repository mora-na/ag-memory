use crate::transcript::{classify_isolation, detect_transcript_compact, IsolationState};
use ag_mem_engine::{compute_index_hash, render_index_map, RenderedIndexMap};
use ag_mem_store::{
    resolve_workspace_with_mode, OpenProfile, ResolveMode, RuntimeStore, VaultStore,
};
use ag_mem_text::{contains_secret, scrub_text, SynonymsStore};
use ag_mem_types::{
    conv_hash, now_ts, path_matches_prefix, sha256_hex, AppResult, Config, DataLayout, HookOutput,
    HookPayload, SessionSeenRecord, GLOBAL_PROJECT_ID,
};
use std::collections::HashSet;
use std::path::Path;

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

fn is_root_covered_by_sidecar(root_path: &str, cfg: &Config) -> bool {
    if root_path.is_empty() || cfg.gc.sidecar_read_only_paths.is_empty() {
        return true;
    }
    let root = Path::new(root_path);
    cfg.gc.sidecar_read_only_paths.iter().any(|allowed| {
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
) -> Option<(String, String, String, String)> {
    let ws_list = payload.workspace_list();
    for ws in &ws_list {
        let Ok(Some(ctx)) = resolve_workspace_with_mode(ws, Some(ws), ResolveMode::AutoHook) else {
            continue;
        };
        if let Some(rt) = rt_ro {
            if let Ok(Some(proj)) = rt.find_existing_project_for_ctx(&ctx) {
                return Some((proj.project_id, proj.slug, proj.vault_file, ctx.root_path));
            }
        }
        return Some((ctx.project_id, ctx.slug, ctx.vault_file, ctx.root_path));
    }
    None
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

fn build_index_and_notice(
    payload: &HookPayload,
    layout: &DataLayout,
    cfg: &Config,
    rt_ro: Option<&RuntimeStore>,
    config_issue: Option<&str>,
    include_notices: bool,
    now: i64,
) -> AppResult<BuiltIndexResult> {
    let gv = VaultStore::open_with_profile_ro(&layout.global_vault_db(), OpenProfile::HookRo)?;
    let primary = resolve_primary_project(payload, rt_ro);

    let (pv_opt, pid, slug, root_path) = if let Some((p_id, p_slug, p_vf, p_root)) = primary {
        let vp = layout.vaults_dir().join(&p_vf);
        let pv = VaultStore::open_with_profile_ro(&vp, OpenProfile::HookRo)?;
        (pv, p_id, p_slug, p_root)
    } else {
        (None, String::new(), "global".to_string(), String::new())
    };

    let proj_pid_ref = if pid.is_empty() { None } else { Some(pid.as_str()) };
    let rendered: RenderedIndexMap = render_index_map(
        pv_opt.as_ref(),
        proj_pid_ref,
        &slug,
        gv.as_ref(),
        cfg,
        now,
    )?;
    let (index_epoch, critical_epoch) = read_epochs(pv_opt.as_ref(), gv.as_ref());
    let index_hash = compute_index_hash(&rendered.xml);

    let mut user_notice = None;
    if include_notices {
        let notice_key = if pid.is_empty() {
            GLOBAL_PROJECT_ID
        } else {
            pid.as_str()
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
            if !root_path.is_empty() && !is_root_covered_by_sidecar(&root_path, cfg) {
                lines.push(format!(
                    "**ag-memory sidecar sandbox**: `{root_path}` not covered; run `ag-memory doctor --sync-sidecar`."
                ));
            }
            let mut maint = Vec::new();
            if rendered.conflict_count > 0 {
                maint.push(format!("conflicts={}", rendered.conflict_count));
            }
            if rendered.drifted_count > 0 {
                maint.push(format!("drifted={}", rendered.drifted_count));
            }
            if rendered.pin_proposal_count > 0 {
                maint.push(format!("pin_proposals={}", rendered.pin_proposal_count));
            }
            if !maint.is_empty() {
                let hint = if rendered.pin_proposal_count > 0
                    && rendered.conflict_count == 0
                    && rendered.drifted_count == 0
                {
                    "run `ag-memory review-pins` in terminal"
                } else {
                    "run `inspect(action='audit')`"
                };
                lines.push(format!(
                    "**ag-memory** (`{slug}`): {} — {hint}.",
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
        project_id: pid,
        slug,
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

/// v9 `SessionStart`: emits 3-Zone `<ag-memory-index>` (<= 2400c, global-only for unqualified dirs)
/// with strict protojson dual-channel `injectSteps`.
pub fn handle_session_start_with_issue(
    payload: &HookPayload,
    layout: &DataLayout,
    cfg: &Config,
    config_issue: Option<&str>,
) -> AppResult<HookRunMeta> {
    let now = now_ts();
    let chash = payload
        .conversation_id
        .as_deref()
        .map(conv_hash)
        .unwrap_or_default();
    let iso = classify_isolation(payload, true);
    if iso.state == IsolationState::UnknownPending {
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
    if iso.is_gc || iso.is_subagent {
        return Ok(HookRunMeta {
            output: HookOutput::empty(),
            outcome: "isolated".to_string(),
            project_id: String::new(),
            slug: String::new(),
            conv_hash: chash,
            skip_log: true,
            details: serde_json::json!({ "is_gc": iso.is_gc, "is_subagent": iso.is_subagent }),
        });
    }

    let rt_ro = RuntimeStore::open_with_profile_ro(&layout.runtime_db(), OpenProfile::HookRo)?;
    let built = build_index_and_notice(
        payload,
        layout,
        cfg,
        rt_ro.as_ref(),
        config_issue,
        true,
        now,
    )?;

    if !chash.is_empty() {
        if let Ok(rt_rw) =
            RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::HookRw)
        {
            let mut s = rt_rw.get_session_seen(&chash)?.unwrap_or(SessionSeenRecord {
                conv_hash: chash.clone(),
                ..SessionSeenRecord::default()
            });
            s.project_id = built.project_id.clone();
            s.isolation_state = "root".to_string();
            s.last_index_epoch = built.index_epoch;
            s.last_critical_epoch = built.critical_epoch;
            s.last_index_hash = built.index_hash.clone();
            s.last_index_turn = s.session_turn_seq;
            s.last_index_step = payload.initial_num_steps.unwrap_or(0);
            s.last_index_ts = now;
            s.last_initial_steps = payload.initial_num_steps.unwrap_or(0);
            s.needs_index_reinject = false;
            s.updated_at = now;
            let _ = rt_rw.upsert_session_seen(&s);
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

/// v9 ZERO-SEARCH `PreInvocation`:
/// - `invocationNum > 0`: O(1) fast return `{}` (`<1ms`), checking only backfill or `critical_epoch`.
/// - `invocationNum == 0`: bumps monotonic `session_turn_seq`, checks 4 `/compact` signals (S1–S4),
///   `critical_epoch` immediate reinject, and `index_hash` debounce (`>= 300s || turn_delta >= 3`).
pub fn handle_pre_invocation_with_issue(
    payload: &HookPayload,
    layout: &DataLayout,
    cfg: &Config,
    config_issue: Option<&str>,
) -> AppResult<HookRunMeta> {
    let inv_num = payload.invocation_num.unwrap_or(0);
    let conv_id = payload.conversation_id.as_deref().unwrap_or("unknown");
    let chash = conv_hash(conv_id);
    let now = now_ts();
    let iso = classify_isolation(payload, false);

    let rt_ro = RuntimeStore::open_with_profile_ro(&layout.runtime_db(), OpenProfile::HookRo)?;
    let srow_opt = match &rt_ro {
        Some(rt) => rt.get_session_seen(&chash)?,
        None => None,
    };

    if iso.is_gc
        || iso.is_subagent
        || srow_opt.as_ref().is_some_and(|s| s.is_isolated_gate)
    {
        return Ok(HookRunMeta {
            output: HookOutput::empty(),
            outcome: "isolated".to_string(),
            project_id: String::new(),
            slug: String::new(),
            conv_hash: chash,
            skip_log: true,
            details: serde_json::json!({ "isolated": true }),
        });
    }

    let mut s = srow_opt.unwrap_or(SessionSeenRecord {
        conv_hash: chash.clone(),
        ..SessionSeenRecord::default()
    });

    // Fast path for intra-turn tool continuation (`invocationNum > 0`)
    if inv_num > 0 {
        let needs_backfill =
            iso.state == IsolationState::RootConfirmed && s.last_index_hash.is_empty();
        if !needs_backfill && !s.needs_index_reinject {
            // Check only lightweight critical_epoch without rendering index
            let gv = VaultStore::open_with_profile_ro(&layout.global_vault_db(), OpenProfile::HookRo)?;
            let primary = resolve_primary_project(payload, rt_ro.as_ref());
            let pv = primary.as_ref().and_then(|(_, _, vf, _)| {
                VaultStore::open_with_profile_ro(&layout.vaults_dir().join(vf), OpenProfile::HookRo)
                    .ok()
                    .flatten()
            });
            let (_, cur_crit) = read_epochs(pv.as_ref(), gv.as_ref());
            if cur_crit <= s.last_critical_epoch {
                return Ok(HookRunMeta {
                    output: HookOutput::empty(),
                    outcome: "fast_noop".to_string(),
                    project_id: s.project_id,
                    slug: String::new(),
                    conv_hash: chash,
                    skip_log: true,
                    details: serde_json::json!({ "inv_num": inv_num }),
                });
            }
        }
    }

    let last_in = payload.last_user_input.as_deref().unwrap_or("");
    let trimmed_in = last_in.trim();
    let input_hash: String = if trimmed_in.is_empty() {
        String::new()
    } else {
        sha256_hex(trimmed_in.as_bytes()).chars().take(16).collect()
    };
    let cur_steps = payload.initial_num_steps.unwrap_or(0);

    // Bump monotonic session_turn_seq on new user turns (invocationNum == 0)
    let mut state_dirty = false;
    let is_new_turn = inv_num == 0
        && ((!input_hash.is_empty() && input_hash != s.last_user_input_hash)
            || (cur_steps > 0 && cur_steps > s.last_initial_steps));
    if is_new_turn {
        s.session_turn_seq += 1;
        if !input_hash.is_empty() {
            s.last_user_input_hash = input_hash;
        }
        state_dirty = true;
    }

    // Record non-secret user_why for WAL flush on edit/plan
    if inv_num == 0 && trimmed_in.chars().count() >= 6 && !contains_secret(trimmed_in) {
        let why = scrub_text(trimmed_in, 360);
        if !why.is_empty() && why != s.user_why {
            s.user_why = why;
            s.user_why_seq += 1;
            state_dirty = true;
        }
    }

    // Evaluate 4 /compact signals (S1–S4) using a dedicated compact cursor in runtime_meta
    // so PreInvocation NEVER clobbers pending_cmds' session_seen.(transcript_inode, transcript_offset).
    let s1_compact_cmd = trimmed_in.to_ascii_lowercase().starts_with("/compact");
    let transcript_path = payload.transcript_path.as_deref().unwrap_or("");
    let compact_key = format!("compact_cur:{chash}");
    let (prev_c_ino, prev_c_off) = rt_ro
        .as_ref()
        .and_then(|rt| rt.get_meta(&compact_key).ok().flatten())
        .and_then(|val| {
            let (a, b) = val.split_once(':')?;
            Some((a.parse::<i64>().ok()?, b.parse::<i64>().ok()?))
        })
        .unwrap_or((0, 0));
    let (new_ino, new_off, s2_transcript_rollback, s3_compact_event) =
        detect_transcript_compact(transcript_path, prev_c_ino, prev_c_off);
    let compact_cursor_dirty = new_ino != prev_c_ino || new_off != prev_c_off;
    let s2_step_rollback = cur_steps > 0 && s.last_initial_steps > 0 && cur_steps < s.last_initial_steps;
    let s2_rollback = s2_step_rollback || s2_transcript_rollback;

    let step_delta = if cur_steps > 0 && s.last_index_step > 0 {
        cur_steps - s.last_index_step
    } else {
        0
    };
    let turn_delta = s.session_turn_seq - s.last_index_turn;
    let time_delta = if s.last_index_ts > 0 {
        now - s.last_index_ts
    } else {
        0
    };
    let s4_long_session = (step_delta >= 40 || turn_delta >= 12) && time_delta >= 1800;

    let backfill = iso.state == IsolationState::RootConfirmed && s.last_index_hash.is_empty();
    let force_reinject =
        s1_compact_cmd || s2_rollback || s3_compact_event || s4_long_session || backfill || s.needs_index_reinject;

    if cur_steps > 0 && cur_steps != s.last_initial_steps {
        s.last_initial_steps = cur_steps;
        state_dirty = true;
    }

    let save_compact_cursor = |rt_rw: &RuntimeStore| {
        if compact_cursor_dirty {
            let _ = rt_rw.set_meta(&compact_key, &format!("{new_ino}:{new_off}"));
        }
    };

    // Fast epoch check before rendering the index map
    let gv_opt = VaultStore::open_with_profile_ro(&layout.global_vault_db(), OpenProfile::HookRo)?;
    let primary = resolve_primary_project(payload, rt_ro.as_ref());
    let pv_opt = primary.as_ref().and_then(|(_, _, vf, _)| {
        VaultStore::open_with_profile_ro(&layout.vaults_dir().join(vf), OpenProfile::HookRo)
            .ok()
            .flatten()
    });
    let (cur_epoch, cur_crit) = read_epochs(pv_opt.as_ref(), gv_opt.as_ref());
    let critical_changed = cur_crit > s.last_critical_epoch;
    let epoch_changed = cur_epoch != s.last_index_epoch;

    let should_render = force_reinject || critical_changed || epoch_changed;
    if !should_render {
        if state_dirty || compact_cursor_dirty {
            if let Ok(rt_rw) =
                RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::HookRw)
            {
                if state_dirty {
                    s.updated_at = now;
                    let _ = rt_rw.upsert_session_seen(&s);
                }
                save_compact_cursor(&rt_rw);
            }
        }
        return Ok(HookRunMeta {
            output: HookOutput::empty(),
            outcome: "noop".to_string(),
            project_id: s.project_id,
            slug: String::new(),
            conv_hash: chash,
            skip_log: true,
            details: serde_json::json!({ "turn": s.session_turn_seq }),
        });
    }

    // Debounce ordinary index_epoch changes unless >= 300s OR >= 3 turns elapsed
    if !force_reinject && !critical_changed && epoch_changed && time_delta < 300 && turn_delta < 3 {
        if state_dirty || compact_cursor_dirty {
            if let Ok(rt_rw) =
                RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::HookRw)
            {
                if state_dirty {
                    s.updated_at = now;
                    let _ = rt_rw.upsert_session_seen(&s);
                }
                save_compact_cursor(&rt_rw);
            }
        }
        return Ok(HookRunMeta {
            output: HookOutput::empty(),
            outcome: "debounced".to_string(),
            project_id: s.project_id,
            slug: String::new(),
            conv_hash: chash,
            skip_log: true,
            details: serde_json::json!({
                "time_delta": time_delta,
                "turn_delta": turn_delta,
            }),
        });
    }

    let built = build_index_and_notice(
        payload,
        layout,
        cfg,
        rt_ro.as_ref(),
        config_issue,
        backfill,
        now,
    )?;

    // Even if epoch changed, skip re-inject when rendered hash is identical and not forced
    if !force_reinject && !critical_changed && built.index_hash == s.last_index_hash {
        s.last_index_epoch = built.index_epoch;
        s.updated_at = now;
        if let Ok(rt_rw) =
            RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::HookRw)
        {
            let _ = rt_rw.upsert_session_seen(&s);
            save_compact_cursor(&rt_rw);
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
    } else if critical_changed {
        "critical_epoch"
    } else if backfill {
        "backfill"
    } else {
        "index_epoch_changed"
    };

    s.project_id = built.project_id.clone();
    s.last_index_epoch = built.index_epoch;
    s.last_critical_epoch = built.critical_epoch;
    s.last_index_hash = built.index_hash;
    s.last_index_turn = s.session_turn_seq;
    s.last_index_step = cur_steps;
    s.last_index_ts = now;
    s.needs_index_reinject = false;
    s.updated_at = now;

    if let Ok(rt_rw) = RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::HookRw)
    {
        let _ = rt_rw.upsert_session_seen(&s);
        save_compact_cursor(&rt_rw);
    }

    let _unused: HashSet<String> = HashSet::new();
    Ok(HookRunMeta {
        output: HookOutput::inject(built.xml, false, built.user_notice),
        outcome: reason.to_string(),
        project_id: built.project_id,
        slug: built.slug,
        conv_hash: chash,
        skip_log: false,
        details: serde_json::json!({
            "reason": reason,
            "chars": built.total_chars,
            "turn": s.session_turn_seq,
        }),
    })
}
