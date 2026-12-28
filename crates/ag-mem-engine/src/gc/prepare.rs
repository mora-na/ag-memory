use super::fsm::{settle_dispatch_run_with_plan, SettleTrigger};
use super::rehome::split_conv_ids_for_project;
use super::work_plan::{
    build_compact_code_evidence_for_tasks, plan_project_dream_work_with_options,
    select_maintenance_tasks_with_cap, DreamTask, PlanWorkOptions,
};
use super::{
    build_session_dossier, load_pending_wal_events, partition_pending_wal_sessions,
    prune_noise_sessions_in_tx, reclaim_expired_leases, EvidenceLedger, PreparedBatch,
    WalSessionDossier, ENVELOPE_VERSION, MAX_ENVELOPE_BYTES, MAX_MAINTENANCE_TASKS,
    MAX_NARRATIVE_BUDGET_BYTES, MAX_RELATED_MEMORIES, MAX_RELATED_MEMORIES_BYTES,
};
use ag_mem_store::{
    map_sqlite_err, proc_start_us, AnchorScanCache, RuntimeStore, VaultStore, WorkspacePolicy,
};
use ag_mem_text::{clip_utf8_safe, tokenize_query};
use ag_mem_types::{
    now_ts, path_matches_prefix, AppError, AppResult, Config, DataLayout, ErrorCode,
    TelemetryConfig, WalEventRecord,
};
use rusqlite::{params, OptionalExtension};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

/// Prepare a Dreaming lease (`prepare_dream` / `gc_prepare_batch`) using default non-run-keyed mode.
pub fn gc_prepare_batch(
    vault: &VaultStore,
    project_id: &str,
    slug: &str,
    root_path: &str,
    model_tier: &str,
    limit: usize,
    cfg: &Config,
) -> AppResult<PreparedBatch> {
    gc_prepare_batch_with_run_id(
        vault,
        None,
        project_id,
        slug,
        root_path,
        model_tier,
        limit,
        None,
        cfg,
    )
}

/// Prepare a Dreaming lease with optional `runtime` and `dispatch_run_id`:
/// - Uses Single Source of Truth `plan_project_dream_work`.
/// - Enforces pure-governance lease concurrency mutex (`event_ids_json = '[]'`).
/// - Immediately settles `gc_state` via `SettleTrigger::PrepareNoWork` when no work exists.
/// - Bounds total compact envelope JSON to `<= 24 KiB` (`code_evidence <= 8 KiB`, `maintenance_tasks <= 5`).
#[allow(clippy::too_many_arguments)]
pub fn gc_prepare_batch_with_run_id(
    vault: &VaultStore,
    runtime: Option<&RuntimeStore>,
    project_id: &str,
    slug: &str,
    root_path: &str,
    model_tier: &str,
    limit: usize,
    dispatch_run_id: Option<&str>,
    cfg: &Config,
) -> AppResult<PreparedBatch> {
    gc_prepare_batch_with_context(
        vault,
        runtime,
        None,
        None,
        project_id,
        slug,
        root_path,
        model_tier,
        limit,
        dispatch_run_id,
        cfg,
    )
}

/// Prepare a Dreaming lease with full cross-vault split-WAL filtering:
/// when `layout` and `policy` are supplied, un-rehomed split conversations are filtered out
/// BEFORE `partition_pending_wal_sessions` / `prune_noise_sessions_in_tx` so their pending rows
/// remain intact for the next `gc-gate` rehome pass.
#[allow(clippy::too_many_arguments)]
pub fn gc_prepare_batch_with_context(
    vault: &VaultStore,
    runtime: Option<&RuntimeStore>,
    layout: Option<&DataLayout>,
    policy: Option<&WorkspacePolicy>,
    project_id: &str,
    slug: &str,
    root_path: &str,
    model_tier: &str,
    limit: usize,
    dispatch_run_id: Option<&str>,
    cfg: &Config,
) -> AppResult<PreparedBatch> {
    let now = now_ts();
    let _ = reclaim_expired_leases(vault, now)?;

    let skip_split_convs: HashSet<String> = match (layout, runtime, policy) {
        (Some(lay), Some(rt), Some(pol)) => split_conv_ids_for_project(lay, rt, pol, project_id),
        _ => HashSet::new(),
    };

    let run_id_clean = dispatch_run_id.unwrap_or("").trim().to_string();
    let telemetry_opt: Option<(std::path::PathBuf, TelemetryConfig)> =
        layout.map(|l| (l.telemetry_db(), cfg.telemetry.clone()));
    let tel_ref: Option<(&Path, &TelemetryConfig)> = telemetry_opt
        .as_ref()
        .map(|(p, c)| (p.as_path(), c));
    let last_audit_at = runtime
        .and_then(|rt| rt.get_gc_state(project_id).ok())
        .map(|s| s.last_audit_at)
        .unwrap_or(0);

    let mut scan_cache = AnchorScanCache::new();
    let plan = plan_project_dream_work_with_options(
        vault,
        project_id,
        root_path,
        cfg,
        last_audit_at,
        now,
        PlanWorkOptions {
            include_piggyback: true,
        },
        &mut scan_cache,
    )?;
    let has_governance_work = !plan.triggerable_tasks.is_empty();
    let total_triggerable_tasks = plan.triggerable_tasks.len();

    let raw_cap = limit
        .clamp(1, cfg.gc.max_raw_events_per_lease.max(40))
        .min(500);
    let lease_id = format!("L-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let expires_at = now + cfg.gc.lease_ttl_sec.max(60);
    let pid = std::process::id() as i64;
    let start_us = proc_start_us(std::process::id() as i32).unwrap_or(0);
    let max_batches = cfg.gc.max_batches_per_run.max(1);

    struct PrepTxOut {
        selected: Vec<WalEventRecord>,
        pruned_count: usize,
        issued_lease: bool,
        blocked_by_gov_mutex: bool,
        budget_exhausted: bool,
        batch_index: usize,
        remaining_eligible_sessions: usize,
        remaining_eligible_wal_events: usize,
    }

    let prep_out = vault.with_write_tx("gc_prepare_batch", |v| {
        let committed_in_run: usize = if !run_id_clean.is_empty() {
            v.conn()
                .query_row(
                    "SELECT COUNT(*) FROM gc_leases
                     WHERE project_id = ?1 AND dispatch_run_id = ?2 AND status = 'committed'",
                    params![project_id, run_id_clean],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap_or(0)
                .max(0) as usize
        } else {
            0
        };
        if !run_id_clean.is_empty() && committed_in_run >= max_batches {
            return Ok(PrepTxOut {
                selected: Vec::new(),
                pruned_count: 0,
                issued_lease: false,
                blocked_by_gov_mutex: false,
                budget_exhausted: true,
                batch_index: committed_in_run,
                remaining_eligible_sessions: 0,
                remaining_eligible_wal_events: 0,
            });
        }

        let fetch_cap = (raw_cap * 4).clamp(raw_cap, 1000) as i64;
        let mut raw_events = load_pending_wal_events(v, project_id, fetch_cap)?;
        if !skip_split_convs.is_empty() {
            raw_events.retain(|e| !skip_split_convs.contains(&e.conversation_id));
        }
        let part = partition_pending_wal_sessions(raw_events, cfg, now, false);
        let pruned_count = prune_noise_sessions_in_tx(v, project_id, &part.trivial_noise, now)?;

        if part.eligible.is_empty() && !has_governance_work {
            return Ok(PrepTxOut {
                selected: Vec::new(),
                pruned_count,
                issued_lease: false,
                blocked_by_gov_mutex: false,
                budget_exhausted: false,
                batch_index: committed_in_run,
                remaining_eligible_sessions: 0,
                remaining_eligible_wal_events: 0,
            });
        }

        let total_elig_sessions = part.eligible.len();
        let total_elig_wal: usize = part.eligible.iter().map(|(_, _, evs)| evs.len()).sum();
        let mut selected: Vec<WalEventRecord> = Vec::new();
        let mut session_count = 0usize;
        let mut truncated_current = false;

        for (idx, (_, _, mut conv_evs)) in part.eligible.into_iter().enumerate() {
            if session_count >= 3 {
                break;
            }
            if selected.is_empty() && idx == 0 {
                if conv_evs.len() > raw_cap {
                    let split_at = conv_evs[..raw_cap]
                        .iter()
                        .rposition(|e| e.event_type == "turn_stop")
                        .map(|p| p + 1)
                        .unwrap_or(raw_cap);
                    conv_evs.truncate(split_at);
                    truncated_current = true;
                }
                selected.extend(conv_evs);
                session_count += 1;
            } else if selected.len() + conv_evs.len() <= raw_cap {
                selected.extend(conv_evs);
                session_count += 1;
            } else {
                break;
            }
        }

        let remaining_eligible_sessions = total_elig_sessions
            .saturating_sub(session_count)
            .saturating_add(usize::from(truncated_current));
        let remaining_eligible_wal_events = total_elig_wal.saturating_sub(selected.len());

        // Pure-governance concurrency mutex: at most 1 active governance-only lease per project
        if selected.is_empty() {
            let active_gov_leases: i64 = v
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM gc_leases
                     WHERE project_id = ?1 AND status = 'active' AND expires_at > ?2 AND event_ids_json = '[]'",
                    params![project_id, now],
                    |r| r.get(0),
                )
                .map_err(|e| map_sqlite_err("prep_gov_mutex_chk", e))?;
            if active_gov_leases > 0 {
                return Ok(PrepTxOut {
                    selected: Vec::new(),
                    pruned_count,
                    issued_lease: false,
                    blocked_by_gov_mutex: true,
                    budget_exhausted: false,
                    batch_index: committed_in_run,
                    remaining_eligible_sessions,
                    remaining_eligible_wal_events,
                });
            }
        }

        let batch_index = committed_in_run + 1;
        let event_ids: Vec<i64> = selected.iter().map(|e| e.id).collect();
        let eids_json = serde_json::to_string(&event_ids)?;
        v.conn()
            .execute(
                "INSERT INTO gc_leases(
                    lease_id, project_id, owner_pid, proc_start_us, model_tier,
                    event_ids_json, dispatch_run_id, batch_index, pre_gov_digest,
                    evidence_ledger_json, committed_at, read_slices_count,
                    status, created_at, expires_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, '{}', 0, 0, 'active', ?10, ?11)",
                params![
                    lease_id,
                    project_id,
                    pid,
                    start_us,
                    model_tier,
                    eids_json,
                    run_id_clean,
                    batch_index as i64,
                    plan.gov_work_digest,
                    now,
                    expires_at
                ],
            )
            .map_err(|e| map_sqlite_err("prep_batch_ins_lease", e))?;

        if !selected.is_empty() {
            let mut upd = v
                .conn()
                .prepare(
                    "UPDATE wal_events SET processed_state = 'leased', lease_id = ?1 WHERE id = ?2",
                )
                .map_err(|e| map_sqlite_err("prep_batch_upd_prep", e))?;
            for ev in &mut selected {
                upd.execute(params![lease_id, ev.id])
                    .map_err(|e| map_sqlite_err("prep_batch_upd_exec", e))?;
                ev.processed_state = "leased".to_string();
                ev.lease_id = Some(lease_id.clone());
            }
        }
        Ok(PrepTxOut {
            selected,
            pruned_count,
            issued_lease: true,
            blocked_by_gov_mutex: false,
            budget_exhausted: false,
            batch_index,
            remaining_eligible_sessions,
            remaining_eligible_wal_events,
        })
    })?;

    if !prep_out.issued_lease {
        if !prep_out.blocked_by_gov_mutex {
            if let (Some(rt), false) = (runtime, run_id_clean.is_empty()) {
                let _ = settle_dispatch_run_with_plan(
                    rt,
                    vault,
                    project_id,
                    root_path,
                    &run_id_clean,
                    SettleTrigger::PrepareNoWork {
                        budget_exhausted: prep_out.budget_exhausted,
                    },
                    cfg,
                    now,
                    Some(&plan),
                    tel_ref,
                );
            }
        }
        let mut empty = PreparedBatch::empty(project_id, slug, root_path, prep_out.pruned_count);
        empty.dispatch_run_id = run_id_clean;
        empty.batch_index = prep_out.batch_index;
        empty.max_batches = max_batches;
        empty.total_triggerable_tasks = total_triggerable_tasks;
        empty.human_attention = plan.human_attention;
        empty.gov_work_digest = plan.gov_work_digest;
        return Ok(empty);
    }

    let leased_events = prep_out.selected;
    let auto_pruned = prep_out.pruned_count;
    let batch_index = prep_out.batch_index;
    let remaining_eligible_sessions = prep_out.remaining_eligible_sessions;
    let remaining_eligible_wal_events = prep_out.remaining_eligible_wal_events;

    let mut by_conv: BTreeMap<String, Vec<WalEventRecord>> = BTreeMap::new();
    let mut batch_paths: HashSet<String> = HashSet::new();
    let mut batch_text = String::new();
    for ev in &leased_events {
        for p in &ev.target_paths {
            let np = p.trim().trim_start_matches("./").trim_end_matches('/');
            if !np.is_empty() {
                batch_paths.insert(np.to_string());
            }
        }
        batch_text.push_str(&ev.payload_json);
        batch_text.push(' ');
        by_conv
            .entry(ev.conversation_id.clone())
            .or_default()
            .push(ev.clone());
    }
    let default_branch = if !root_path.is_empty() {
        ag_mem_store::resolve_workspace(root_path, Some(root_path))
            .map(|c| c.default_branch)
            .unwrap_or_else(|| "main".to_string())
    } else {
        "main".to_string()
    };
    let mut remaining_narrative_budget = MAX_NARRATIVE_BUDGET_BYTES;
    let mut conv_entries: Vec<(i64, String, Vec<WalEventRecord>)> = by_conv
        .into_iter()
        .map(|(cid, evs)| {
            let first = evs.iter().map(|e| e.created_at).min().unwrap_or(0);
            (first, cid, evs)
        })
        .collect();
    conv_entries.sort_by_key(|(first, cid, _)| (*first, cid.clone()));
    let sessions: Vec<WalSessionDossier> = conv_entries
        .into_iter()
        .map(|(_, cid, evs)| {
            build_session_dossier(cid, &evs, &default_branch, &mut remaining_narrative_budget)
        })
        .collect();

    let batch_kw: HashSet<String> = tokenize_query(&batch_text, &[]).into_iter().collect();
    let active_mems = vault.list_active_memories_for_dream(project_id, 300)?;
    let mut scored_mems: Vec<(i32, i64, ag_mem_types::MemoryFull)> = active_mems
        .into_iter()
        .map(|m| {
            let path_hit = !batch_paths.is_empty()
                && m.memory.paths.iter().any(|mp| {
                    batch_paths
                        .iter()
                        .any(|bp| path_matches_prefix(mp, bp) || path_matches_prefix(bp, mp))
                });
            let kw_overlap = tokenize_query(
                &format!("{} {}", m.memory.title, m.memory.search_aliases),
                &[],
            )
            .into_iter()
            .filter(|t| batch_kw.contains(t))
            .count();
            let mut rank = 0i32;
            if path_hit {
                rank += 100;
            }
            if m.memory.pinned {
                rank += 50;
            }
            rank += (kw_overlap.min(10) * 3) as i32;
            (rank, m.memory.updated_at, m)
        })
        .collect();
    scored_mems.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

    let mut related_memories: Vec<serde_json::Value> = Vec::new();
    let mut related_bytes = 0usize;
    for (_, _, m) in scored_mems.into_iter().take(MAX_RELATED_MEMORIES) {
        let entry = serde_json::json!({
            "id": m.memory.id,
            "kind": m.memory.kind.as_str(),
            "module_scope": m.memory.module_scope,
            "revision": m.memory.revision,
            "pinned": m.memory.pinned,
            "importance": m.memory.importance,
            "scope_branch": m.memory.scope_branch,
            "drift_status": m.state.drift_status.as_str(),
            "title": m.memory.title,
            "summary": clip_utf8_safe(&m.memory.summary, 200),
            "search_aliases": clip_utf8_safe(&m.memory.search_aliases, 160),
            "paths": m.memory.paths,
            "symbols": m.memory.symbols,
        });
        let sz = serde_json::to_string(&entry).map(|s| s.len()).unwrap_or(0);
        if !related_memories.is_empty() && related_bytes + sz > MAX_RELATED_MEMORIES_BYTES {
            break;
        }
        related_bytes += sz;
        related_memories.push(entry);
    }

    // Task-first selection: empty-WAL governance batches use `cfg.gc.max_gov_tasks_per_batch` (default 8);
    // mixed WAL batches keep `MAX_MAINTENANCE_TASKS` (5).
    let task_cap = if leased_events.is_empty() {
        cfg.gc.max_gov_tasks_per_batch.clamp(1, 16)
    } else {
        MAX_MAINTENANCE_TASKS
    };
    let mut maintenance_tasks = select_maintenance_tasks_with_cap(&plan, task_cap);
    let code_evidence = build_compact_code_evidence_for_tasks(
        vault,
        project_id,
        root_path,
        &plan,
        &mut maintenance_tasks,
        &batch_paths,
        &mut scan_cache,
    );
    let triggerable_keys: HashSet<String> = plan
        .triggerable_tasks
        .iter()
        .map(DreamTask::digest_key)
        .collect();
    let selected_triggerable_tasks = maintenance_tasks
        .iter()
        .filter(|t| triggerable_keys.contains(&t.digest_key()))
        .count();
    let remaining_trig = total_triggerable_tasks.saturating_sub(selected_triggerable_tasks);
    let gov_batches = if remaining_trig > 0 {
        remaining_trig.div_ceil(cfg.gc.max_gov_tasks_per_batch.max(1))
    } else {
        0
    };
    let wal_batches = if remaining_eligible_sessions > 0 {
        remaining_eligible_sessions.div_ceil(3)
    } else {
        0
    };
    let estimated_remaining_batches = gov_batches.max(wal_batches);

    let task_mem_ids: HashSet<String> = maintenance_tasks
        .iter()
        .map(|t| t.memory_id().to_string())
        .collect();

    let mut batch = PreparedBatch {
        envelope_version: ENVELOPE_VERSION,
        lease_id: Some(lease_id.clone()),
        dispatch_run_id: run_id_clean,
        batch_index,
        max_batches,
        project_id: project_id.to_string(),
        slug: slug.to_string(),
        root_path: root_path.to_string(),
        expires_at,
        leased_event_count: leased_events.len(),
        auto_pruned_noise_events: auto_pruned,
        remaining_eligible_sessions,
        remaining_eligible_wal_events,
        total_triggerable_tasks,
        selected_triggerable_tasks,
        estimated_remaining_batches,
        gov_work_digest: plan.gov_work_digest,
        human_attention: plan.human_attention,
        sessions,
        related_memories,
        code_evidence,
        maintenance_tasks,
    };

    // Enforce hard <= 24 KiB compact envelope budget with LOW-VALUE -> HIGH-VALUE trim order:
    // 1. Clear sample_snippets
    // 2. Trim related_memories NOT referenced by maintenance_tasks (down to 2)
    // 3. Truncate file_edits_summary (20 -> 8 -> 3)
    // 4. Trim extra narrative events (keep >= 1)
    // 5. Trim wal_hit code_evidence
    // 6. Last resort: pop tail maintenance_tasks AND matching code_evidence together.
    while serde_json::to_string(&batch).map(|s| s.len()).unwrap_or(0) > MAX_ENVELOPE_BYTES {
        if let Some(s) = batch
            .sessions
            .iter_mut()
            .rev()
            .find(|s| s.file_edits_summary.iter().any(|fe| !fe.sample_snippets.is_empty()))
        {
            for fe in &mut s.file_edits_summary {
                fe.sample_snippets.clear();
            }
        } else if batch.related_memories.len() > 2 {
            if let Some(rm_idx) = batch.related_memories.iter().rposition(|rm| {
                let id = rm.get("id").and_then(|v| v.as_str()).unwrap_or("");
                !task_mem_ids.contains(id)
            }) {
                batch.related_memories.remove(rm_idx);
            } else {
                batch.related_memories.pop();
            }
        } else if let Some(s) = batch
            .sessions
            .iter_mut()
            .rev()
            .find(|s| s.file_edits_summary.len() > 8)
        {
            s.file_edits_summary.truncate(8);
        } else if let Some(s) = batch
            .sessions
            .iter_mut()
            .rev()
            .find(|s| s.file_edits_summary.len() > 3)
        {
            s.file_edits_summary.truncate(3);
        } else if let Some(s) = batch
            .sessions
            .iter_mut()
            .rev()
            .find(|s| s.narrative.len() > 1)
        {
            s.narrative.pop();
        } else if let Some(wh_idx) = batch
            .code_evidence
            .iter()
            .rposition(|ce| ce.source == "wal_hit")
        {
            batch.code_evidence.remove(wh_idx);
        } else if batch.maintenance_tasks.len() > 1 {
            if let Some(popped) = batch.maintenance_tasks.pop() {
                let mid = popped.memory_id();
                batch.code_evidence.retain(|ce| ce.memory_id != mid);
            }
        } else if !batch.related_memories.is_empty() {
            batch.related_memories.pop();
        } else if !batch.code_evidence.is_empty() {
            batch.code_evidence.pop();
        } else if let Some(s) = batch
            .sessions
            .iter_mut()
            .rev()
            .find(|s| !s.narrative.is_empty())
        {
            s.narrative.pop();
        } else if let Some(s) = batch
            .sessions
            .iter_mut()
            .rev()
            .find(|s| !s.file_edits_summary.is_empty())
        {
            s.file_edits_summary.pop();
        } else {
            break;
        }
    }

    // Recompute selected_triggerable_tasks, estimated_remaining_batches, and persist evidence ledger AFTER trimming!
    let surviving_mems: HashSet<String> = batch
        .maintenance_tasks
        .iter()
        .map(|t| t.memory_id().to_string())
        .collect();
    batch.selected_triggerable_tasks = batch
        .maintenance_tasks
        .iter()
        .filter(|t| triggerable_keys.contains(&t.digest_key()))
        .count();
    let post_remaining_trig = total_triggerable_tasks.saturating_sub(batch.selected_triggerable_tasks);
    let post_gov_batches = if post_remaining_trig > 0 {
        post_remaining_trig.div_ceil(cfg.gc.max_gov_tasks_per_batch.max(1))
    } else {
        0
    };
    let post_wal_batches = if remaining_eligible_sessions > 0 {
        remaining_eligible_sessions.div_ceil(3)
    } else {
        0
    };
    batch.estimated_remaining_batches = post_gov_batches.max(post_wal_batches);

    let mut ledger = EvidenceLedger::default();
    for ce in &batch.code_evidence {
        if ce.source != "task" || !surviving_mems.contains(&ce.memory_id) {
            continue;
        }
        for anc in &ce.anchors {
            if anc.evidence_status == "full" {
                ledger
                    .full_anchors
                    .insert(EvidenceLedger::anchor_key(&anc.rel_path, &anc.symbol_name));
            }
        }
    }
    vault.with_write_tx("write_evidence_ledger", |tx| {
        tx.conn()
            .execute(
                "UPDATE gc_leases SET evidence_ledger_json = ?1 WHERE lease_id = ?2 AND status = 'active'",
                params![ledger.to_json(), lease_id],
            )
            .map_err(|e| map_sqlite_err("prep_ledger_upd", e))?;
        Ok(())
    })?;

    // Keep maintenance_tasks[].modified_anchors[].evidence_status truthful against surviving code_evidence.
    for t in &mut batch.maintenance_tasks {
        if let DreamTask::VerifyModifiedAnchor {
            memory_id,
            modified_anchors,
            ..
        } = t
        {
            let matching = batch.code_evidence.iter().find(|ce| &ce.memory_id == memory_id);
            for sum in modified_anchors.iter_mut() {
                if let Some(ev_anc) = matching.and_then(|ce| {
                    ce.anchors
                        .iter()
                        .find(|a| a.rel_path == sum.rel_path && a.symbol_name == sum.symbol_name)
                }) {
                    sum.evidence_status = ev_anc.evidence_status.clone();
                } else {
                    sum.evidence_status = "omitted".to_string();
                }
            }
        }
    }

    Ok(batch)
}

pub fn gc_renew_lease(vault: &VaultStore, lease_id: &str, extend_sec: i64) -> AppResult<i64> {
    let now = now_ts();
    let new_exp = now + extend_sec.clamp(60, 3600);
    let updated = vault
        .conn()
        .execute(
            "UPDATE gc_leases SET expires_at = ?1 WHERE lease_id = ?2 AND status = 'active' AND expires_at > ?3",
            params![new_exp, lease_id, now],
        )
        .map_err(|e| map_sqlite_err("gc_renew_lease", e))?;
    if updated == 0 {
        return Err(AppError::coded(
            ErrorCode::InvalidLease,
            format!("lease not active or already expired: {lease_id}"),
        ));
    }
    Ok(new_exp)
}

pub fn gc_release_lease(
    vault: &VaultStore,
    runtime: Option<&RuntimeStore>,
    lease_id: &str,
) -> AppResult<()> {
    let now = now_ts();
    let project_id = vault.with_write_tx("gc_release_lease", |v| {
        let pid: Option<String> = v
            .conn()
            .query_row(
                "SELECT project_id FROM gc_leases WHERE lease_id = ?1 AND status = 'active'",
                [lease_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_err("rel_sel", e))?;
        let Some(project_id) = pid else {
            return Err(AppError::coded(
                ErrorCode::InvalidLease,
                format!("lease not active: {lease_id}"),
            ));
        };
        v.conn()
            .execute(
                "UPDATE gc_leases SET status = 'released' WHERE lease_id = ?1 AND status = 'active'",
                [lease_id],
            )
            .map_err(|e| map_sqlite_err("rel_lease", e))?;
        v.conn()
            .execute(
                "UPDATE wal_events SET processed_state = 'pending', lease_id = NULL WHERE lease_id = ?1 AND processed_state = 'leased'",
                [lease_id],
            )
            .map_err(|e| map_sqlite_err("rel_wal", e))?;
        Ok(project_id)
    })?;

    if let Some(rt) = runtime {
        let (pending, oldest) = vault.pending_wal_stats(&project_id)?;
        let _ = rt.update_project_pending_stats(&project_id, pending, oldest, now);
    }
    Ok(())
}
