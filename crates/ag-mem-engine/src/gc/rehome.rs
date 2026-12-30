use ag_mem_store::{
    detect_repo_tech_stacks, map_sqlite_err, resolve_paths_to_projects, resolve_text_to_projects,
    tech_stacks_compatible, OpenProfile, RehomeWalEventInput, RuntimeStore, TelemetryStore,
    VaultStore, WorkspacePolicy,
};
use ag_mem_text::analyze_command;
use ag_mem_types::{AppResult, Config, DataLayout, ProjectRecord};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplitWalEventRef {
    pub id: i64,
    pub event_type: String,
    pub tool_name: String,
    pub scope_branch: String,
    pub target_paths_json: String,
    pub payload_json: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplitWalRehomePlan {
    pub src_project_id: String,
    pub src_slug: String,
    pub src_vault_file: String,
    pub dst_project_id: String,
    pub dst_slug: String,
    pub dst_vault_file: String,
    pub conversation_id: String,
    pub reason: String,
    pub events: Vec<SplitWalEventRef>,
    #[serde(default)]
    pub skipped_native_cmd_ids: Vec<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WalRehomeReport {
    pub dry_run: bool,
    pub skipped_busy: bool,
    pub simulated_crash: bool,
    pub plans_count: usize,
    pub events_inserted: usize,
    pub events_pruned: usize,
    pub pending_cmds_rehomed: usize,
    pub plans: Vec<SplitWalRehomePlan>,
}

struct ConvVaultSummary {
    pending: Vec<SplitWalEventRef>,
    has_pending_file_edit: bool,
    has_leased: bool,
}

fn load_project_pending_and_leased_by_conv(
    vault: &VaultStore,
    project_id: &str,
    filter_conv_id: Option<&str>,
) -> AppResult<BTreeMap<String, ConvVaultSummary>> {
    let mut map: BTreeMap<String, ConvVaultSummary> = BTreeMap::new();
    let mut stmt = vault
        .conn()
        .prepare(
            "SELECT id, conversation_id, scope_branch, event_type, tool_name,
                    target_paths_json, payload_json, processed_state, created_at
             FROM wal_events
             WHERE project_id = ?1 AND processed_state IN ('pending', 'leased')
             ORDER BY created_at ASC, id ASC",
        )
        .map_err(|e| map_sqlite_err("rehome_load_wal_prep", e))?;
    let rows = stmt
        .query_map([project_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, i64>(8)?,
            ))
        })
        .map_err(|e| map_sqlite_err("rehome_load_wal_q", e))?;

    for row in rows {
        let (id, conv_id, scope_branch, event_type, tool_name, target_paths_json, payload_json, state, created_at) =
            row.map_err(|e| map_sqlite_err("rehome_load_wal_r", e))?;
        if let Some(fc) = filter_conv_id {
            if conv_id != fc && !conv_id.starts_with(fc) {
                continue;
            }
        }
        let ent = map.entry(conv_id).or_insert_with(|| ConvVaultSummary {
            pending: Vec::new(),
            has_pending_file_edit: false,
            has_leased: false,
        });
        if state == "leased" {
            ent.has_leased = true;
            continue;
        }
        if event_type == "file_edit" {
            ent.has_pending_file_edit = true;
        }
        ent.pending.push(SplitWalEventRef {
            id,
            event_type,
            tool_name,
            scope_branch,
            target_paths_json,
            payload_json,
            created_at,
        });
    }
    Ok(map)
}

fn is_cmd_native_to_src_conflict_dst(
    ev: &SplitWalEventRef,
    src_root: &str,
    dst_root: &str,
) -> bool {
    if !matches!(ev.event_type.as_str(), "cmd_fail" | "cmd_fix") {
        return false;
    }
    let skel = serde_json::from_str::<serde_json::Value>(&ev.payload_json)
        .ok()
        .and_then(|v| v.get("skeleton").and_then(|x| x.as_str()).map(ToString::to_string))
        .unwrap_or_default();
    if skel.is_empty() {
        return false;
    }
    let Some(analysis) = analyze_command(&skel) else {
        return false;
    };
    if analysis.tech_stacks.is_empty() {
        return false;
    }
    let src_stacks = detect_repo_tech_stacks(src_root);
    let dst_stacks = detect_repo_tech_stacks(dst_root);
    tech_stacks_compatible(&analysis.tech_stacks, &src_stacks)
        && !tech_stacks_compatible(&analysis.tech_stacks, &dst_stacks)
}

fn event_deterministic_target_pid(
    ev: &SplitWalEventRef,
    rt: &RuntimeStore,
    policy: &WorkspacePolicy,
) -> Option<String> {
    if let Ok(paths) = serde_json::from_str::<Vec<String>>(&ev.target_paths_json) {
        let abs: Vec<String> = paths
            .into_iter()
            .filter(|p| p.starts_with('/') || p.starts_with("~/"))
            .collect();
        if !abs.is_empty() {
            let r = resolve_paths_to_projects(&abs, Some(rt), policy);
            return r.unique_project().map(|c| c.project_id.clone());
        }
    }
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&ev.payload_json) {
        let mut texts = Vec::new();
        for k in ["why", "summary", "conclusion", "skeleton"] {
            if let Some(s) = v.get(k).and_then(|x| x.as_str()) {
                if !s.trim().is_empty() {
                    texts.push(s);
                }
            }
        }
        if !texts.is_empty() {
            let joined = texts.join("\n");
            let r = resolve_text_to_projects(&joined, Some(rt), policy);
            if let Some(u) = r.unique_project() {
                return Some(u.project_id.clone());
            }
            if let Some(s) = v.get("skeleton").and_then(|x| x.as_str()) {
                if let Some(an) = analyze_command(s) {
                    if !an.effective_cwd_hints.is_empty() {
                        let r2 =
                            resolve_paths_to_projects(&an.effective_cwd_hints, Some(rt), policy);
                        return r2.unique_project().map(|c| c.project_id.clone());
                    }
                }
            }
        }
    }
    None
}

/// Pure read-only detection of deterministic one-sided split WAL sessions across allowed projects.
/// Skips dispatched projects and any conversation with leased events in source or target.
pub fn detect_split_wal_plans(
    layout: &DataLayout,
    rt: &RuntimeStore,
    policy: &WorkspacePolicy,
    filter_src_pid: Option<&str>,
    filter_conv_id: Option<&str>,
) -> AppResult<Vec<SplitWalRehomePlan>> {
    let projects = rt.list_projects()?;
    let allowed: Vec<ProjectRecord> = projects
        .into_iter()
        .filter(|p| policy.allows_path(&p.root_path))
        .collect();
    if allowed.len() < 2 {
        return Ok(Vec::new());
    }

    let mut by_pid_proj: BTreeMap<String, ProjectRecord> = BTreeMap::new();
    let mut by_pid_dispatched: BTreeMap<String, bool> = BTreeMap::new();
    let mut by_pid_convs: BTreeMap<String, BTreeMap<String, ConvVaultSummary>> = BTreeMap::new();
    // conv_id -> set of project_ids with pending file_edit
    let mut edit_owners: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for p in allowed {
        let st = rt.get_gc_state(&p.project_id)?;
        by_pid_dispatched.insert(p.project_id.clone(), st.dispatch_state == "dispatched");
        let vp = layout.vaults_dir().join(&p.vault_file);
        if let Ok(Some(v)) = VaultStore::open_with_profile_ro(&vp, OpenProfile::AdminRo) {
            let convs = load_project_pending_and_leased_by_conv(&v, &p.project_id, filter_conv_id)?;
            for (cid, sum) in &convs {
                if sum.has_pending_file_edit {
                    edit_owners
                        .entry(cid.clone())
                        .or_default()
                        .insert(p.project_id.clone());
                }
            }
            by_pid_convs.insert(p.project_id.clone(), convs);
        }
        by_pid_proj.insert(p.project_id.clone(), p);
    }

    let mut plans = Vec::new();
    for (src_pid, convs) in &by_pid_convs {
        if let Some(fsrc) = filter_src_pid {
            if src_pid != fsrc {
                continue;
            }
        }
        if by_pid_dispatched.get(src_pid).copied().unwrap_or(false) {
            continue;
        }
        let Some(src_proj) = by_pid_proj.get(src_pid) else {
            continue;
        };

        for (conv_id, src_sum) in convs {
            if src_sum.pending.is_empty() || src_sum.has_leased || src_sum.has_pending_file_edit {
                continue;
            }

            // Case A: unique allowed sibling B has pending file_edit for the same conv_id
            let case_a_dst = edit_owners.get(conv_id).and_then(|owners| {
                if owners.len() == 1 {
                    let only = owners.iter().next().unwrap();
                    (only != src_pid).then(|| only.clone())
                } else {
                    None
                }
            });

            let (dst_pid, reason) = if let Some(dst) = case_a_dst {
                (dst, "sibling_file_edit_owner".to_string())
            } else {
                // Case B: every pending event in src carries deterministic S1/L2 paths for the SAME unique allowed sibling B
                let mut targets: BTreeSet<String> = BTreeSet::new();
                let mut all_resolved = true;
                for ev in &src_sum.pending {
                    match event_deterministic_target_pid(ev, rt, policy) {
                        Some(t) if t != *src_pid && by_pid_proj.contains_key(&t) => {
                            targets.insert(t);
                        }
                        _ => {
                            all_resolved = false;
                            break;
                        }
                    }
                }
                if all_resolved && targets.len() == 1 {
                    (
                        targets.into_iter().next().unwrap(),
                        "all_events_explicit_foreign_paths".to_string(),
                    )
                } else {
                    continue;
                }
            };

            if by_pid_dispatched.get(&dst_pid).copied().unwrap_or(false) {
                continue;
            }
            if by_pid_convs
                .get(&dst_pid)
                .and_then(|m| m.get(conv_id))
                .is_some_and(|s| s.has_leased)
            {
                continue;
            }
            let Some(dst_proj) = by_pid_proj.get(&dst_pid) else {
                continue;
            };

            // Guard: keep A-native cmd_* whose tech stack matches A and conflicts with B
            let mut move_events = Vec::new();
            let mut skipped_native_cmd_ids = Vec::new();
            for ev in &src_sum.pending {
                if is_cmd_native_to_src_conflict_dst(ev, &src_proj.root_path, &dst_proj.root_path) {
                    skipped_native_cmd_ids.push(ev.id);
                } else {
                    move_events.push(ev.clone());
                }
            }
            if move_events.is_empty() {
                continue;
            }

            plans.push(SplitWalRehomePlan {
                src_project_id: src_proj.project_id.clone(),
                src_slug: src_proj.slug.clone(),
                src_vault_file: src_proj.vault_file.clone(),
                dst_project_id: dst_proj.project_id.clone(),
                dst_slug: dst_proj.slug.clone(),
                dst_vault_file: dst_proj.vault_file.clone(),
                conversation_id: conv_id.clone(),
                reason,
                events: move_events,
                skipped_native_cmd_ids,
            });
        }
    }

    Ok(plans)
}

/// Return set of conversation IDs in `project_id` that are part of an un-rehomed split WAL plan
/// (used by MCP `prepare_dream` to skip split convs BEFORE partitioning / noise pruning).
pub fn split_conv_ids_for_project(
    layout: &DataLayout,
    rt: &RuntimeStore,
    policy: &WorkspacePolicy,
    project_id: &str,
) -> HashSet<String> {
    detect_split_wal_plans(layout, rt, policy, Some(project_id), None)
        .unwrap_or_default()
        .into_iter()
        .map(|p| p.conversation_id)
        .collect()
}

/// Two-phase crash-safe split-WAL reconciliation guarded by dedicated non-blocking `coord_leases("wal_rehome")`.
#[allow(clippy::too_many_arguments)]
pub fn reconcile_split_wal_sessions(
    layout: &DataLayout,
    rt: &RuntimeStore,
    policy: &WorkspacePolicy,
    cfg: &Config,
    now: i64,
    dry_run: bool,
    simulate_crash_after_phase1: bool,
    filter_src_pid: Option<&str>,
    filter_dst_pid: Option<&str>,
    filter_conv_id: Option<&str>,
) -> AppResult<WalRehomeReport> {
    let mut plans = detect_split_wal_plans(layout, rt, policy, filter_src_pid, filter_conv_id)?;
    if let Some(fdst) = filter_dst_pid {
        plans.retain(|p| p.dst_project_id == fdst);
    }

    if dry_run || plans.is_empty() {
        return Ok(WalRehomeReport {
            dry_run,
            plans_count: plans.len(),
            plans,
            ..WalRehomeReport::default()
        });
    }

    let Some(_lease_guard) = rt.try_acquire_coord_lease_guard("wal_rehome", 120, now)? else {
        return Ok(WalRehomeReport {
            dry_run: false,
            skipped_busy: true,
            plans_count: plans.len(),
            plans,
            ..WalRehomeReport::default()
        });
    };

    let mut report = WalRehomeReport {
        dry_run: false,
        simulated_crash: simulate_crash_after_phase1,
        plans_count: plans.len(),
        ..WalRehomeReport::default()
    };

    // Group plans by destination vault for single-TX batch Phase 1, then source vault for Phase 2
    let mut dst_batches: BTreeMap<String, Vec<RehomeWalEventInput>> = BTreeMap::new();
    let mut dst_vault_files: BTreeMap<String, String> = BTreeMap::new();
    let mut src_batches: BTreeMap<String, (String, Vec<i64>, Vec<String>)> = BTreeMap::new();

    for plan in &plans {
        dst_vault_files
            .entry(plan.dst_project_id.clone())
            .or_insert_with(|| plan.dst_vault_file.clone());
        let dst_vec = dst_batches
            .entry(plan.dst_project_id.clone())
            .or_default();
        let src_entry = src_batches
            .entry(plan.src_project_id.clone())
            .or_insert_with(|| (plan.src_vault_file.clone(), Vec::new(), Vec::new()));
        if !src_entry.2.contains(&plan.conversation_id) {
            src_entry.2.push(plan.conversation_id.clone());
        }

        for ev in &plan.events {
            let mut pval = serde_json::from_str::<serde_json::Value>(&ev.payload_json)
                .unwrap_or_else(|_| serde_json::json!({}));
            if let Some(obj) = pval.as_object_mut() {
                obj.insert(
                    "_rehomed_from".to_string(),
                    serde_json::json!({
                        "project_id": plan.src_project_id,
                        "event_id": ev.id,
                        "reason": plan.reason,
                    }),
                );
            }
            dst_vec.push(RehomeWalEventInput {
                idempotency_key: format!("rehome:{}:{}", plan.src_project_id, ev.id),
                conversation_id: plan.conversation_id.clone(),
                scope_branch: "*".to_string(),
                event_type: ev.event_type.clone(),
                tool_name: ev.tool_name.clone(),
                target_paths_json: ev.target_paths_json.clone(),
                payload_json: serde_json::to_string(&pval)?,
                original_created_at: ev.created_at,
            });
            src_entry.1.push(ev.id);
        }
    }

    // Phase 1: write into destination vaults (idempotent, preserves original created_at)
    for (dst_pid, events) in &dst_batches {
        let Some(vf) = dst_vault_files.get(dst_pid) else {
            continue;
        };
        let vp = layout.vaults_dir().join(vf);
        let dst_v = VaultStore::open_rw(&vp)?;
        report.events_inserted += dst_v.rehome_wal_events_in_tx(
            dst_pid,
            events,
            now,
            cfg.retention.wal_idempotency_days,
        )?;
        let (pend, old) = dst_v.pending_wal_stats(dst_pid)?;
        let _ = rt.update_project_pending_stats(dst_pid, pend, old, now);
    }

    if simulate_crash_after_phase1 {
        report.plans = plans;
        return Ok(report);
    }

    // Phase 2: mark source pending rows as 'pruned' and recompute source episodes
    for (src_pid, (src_vf, event_ids, conv_ids)) in &src_batches {
        let vp = layout.vaults_dir().join(src_vf);
        let src_v = VaultStore::open_rw(&vp)?;
        report.events_pruned +=
            src_v.mark_wal_events_pruned_and_recompute(src_pid, event_ids, conv_ids, now)?;
        let (pend, old) = src_v.pending_wal_stats(src_pid)?;
        let _ = rt.update_project_pending_stats(src_pid, pend, old, now);
    }

    // Phase 3: rehome matching pending_cmds rows (always preserving src-native conflicting stacks) + emit telemetry
    for plan in &plans {
        let src_stacks = rt
            .get_project_by_id(&plan.src_project_id)?
            .map(|p| detect_repo_tech_stacks(&p.root_path))
            .unwrap_or_default();
        let dst_stacks = rt
            .get_project_by_id(&plan.dst_project_id)?
            .map(|p| detect_repo_tech_stacks(&p.root_path))
            .unwrap_or_default();
        let mut stmt = rt
            .conn()
            .prepare(
                "SELECT cmd_key, cmd_skeleton FROM pending_cmds
                 WHERE project_id = ?1 AND conversation_id = ?2",
            )
            .map_err(|e| map_sqlite_err("rehome_pending_cmds_sel", e))?;
        let rows: Vec<(String, String)> = stmt
            .query_map(params![plan.src_project_id, plan.conversation_id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .map_err(|e| map_sqlite_err("rehome_pending_cmds_q", e))?
            .filter_map(Result::ok)
            .collect();
        drop(stmt);
        let mut updated = 0usize;
        for (cmd_key, cmd_skel) in rows {
            let is_src_native_conflict = analyze_command(&cmd_skel).is_some_and(|ca| {
                !ca.tech_stacks.is_empty()
                    && tech_stacks_compatible(&ca.tech_stacks, &src_stacks)
                    && !tech_stacks_compatible(&ca.tech_stacks, &dst_stacks)
            });
            if !is_src_native_conflict {
                updated += rt
                    .conn()
                    .execute(
                        "UPDATE pending_cmds SET project_id = ?1
                         WHERE project_id = ?2 AND conversation_id = ?3 AND cmd_key = ?4",
                        params![
                            plan.dst_project_id,
                            plan.src_project_id,
                            plan.conversation_id,
                            cmd_key
                        ],
                    )
                    .map_err(|e| map_sqlite_err("rehome_pending_cmds_one", e))?;
            }
        }
        report.pending_cmds_rehomed += updated;

        let rehome_conv_hash = if plan.conversation_id.is_empty() {
            String::new()
        } else {
            ag_mem_types::conv_hash(&plan.conversation_id)
        };
        TelemetryStore::log_tool_metric_best_effort(
            &layout.telemetry_db(),
            &cfg.telemetry,
            &plan.dst_project_id,
            &plan.dst_slug,
            &rehome_conv_hash,
            "wal_rehomed",
            &serde_json::json!({
                "from_project_id": plan.src_project_id,
                "from_slug": plan.src_slug,
                "conversation_id": plan.conversation_id,
                "reason": plan.reason,
                "count": plan.events.len(),
                "skipped_native_cmds": plan.skipped_native_cmd_ids.len(),
            }),
        );
    }

    report.plans = plans;
    Ok(report)
}
