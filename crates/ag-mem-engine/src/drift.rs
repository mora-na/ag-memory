use ag_mem_store::{
    build_memory_anchors_cached, detect_git_renames_batch, git_show_file_at_ref,
    is_branch_merged_3layer, is_root_readable, local_branch_exists, map_sqlite_err,
    probe_sibling_projects_for_rel_paths, resolve_contained_path, verify_memory_anchors,
    verify_memory_anchors_cached, AnchorScanCache, RuntimeStore, VaultStore, WorkspacePolicy,
};
use ag_mem_types::{
    now_ts, AnchorKind, AppResult, Config, DataLayout, DriftStatus, MemoryFull, MemoryStatus,
    Scope, GLOBAL_PROJECT_ID,
};
use rusqlite::params;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CrossProjectRelocateCandidate {
    pub memory_id: String,
    pub from_project_id: String,
    pub to_project_id: String,
    pub to_slug: String,
    pub matched_paths: Vec<String>,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Tier0SweepReport {
    pub checked: usize,
    pub promoted_branches: usize,
    pub healed_drift: usize,
    pub newly_drifted: usize,
    pub unverified_ttl_marked: usize,
    pub cold_archived: usize,
    pub archived_stale_drift: usize,
    pub rename_hints: Vec<(String, String, String)>,
    pub relocate_candidates: Vec<CrossProjectRelocateCandidate>,
    pub timed_out: bool,
    pub skipped_unreadable_root: bool,
}

#[allow(clippy::too_many_arguments)]
fn probe_cross_project_rescue(
    m: &MemoryFull,
    is_global_vault: bool,
    root_readable: bool,
    project_id: &str,
    effective_root: &str,
    runtime: Option<&RuntimeStore>,
    policy: &WorkspacePolicy,
    rename_cache: &mut Option<HashMap<String, (u8, String)>>,
    deadline: Option<Instant>,
) -> Option<CrossProjectRelocateCandidate> {
    if is_global_vault || m.memory.pinned || !root_readable || m.memory.paths.is_empty() {
        return None;
    }
    let root = std::path::Path::new(effective_root);
    let all_missing = m.memory.paths.iter().all(|rel| {
        resolve_contained_path(root, rel)
            .is_some_and(|full| std::fs::symlink_metadata(&full).is_err())
    });
    if !all_missing {
        return None;
    }
    let rmap = rename_cache.get_or_insert_with(|| detect_git_renames_batch(effective_root, 50));
    if m.memory.paths.iter().any(|rel| rmap.contains_key(rel)) {
        return None;
    }
    let probe = probe_sibling_projects_for_rel_paths(
        &m.memory.paths,
        &m.memory.symbols,
        project_id,
        runtime,
        policy,
        deadline,
    );
    probe.unique_match().map(|u| CrossProjectRelocateCandidate {
        memory_id: m.memory.id.clone(),
        from_project_id: project_id.to_string(),
        to_project_id: u.project.project_id.clone(),
        to_slug: u.project.slug.clone(),
        matched_paths: u.matched_paths.clone(),
    })
}

fn push_relocate_candidate_unique(
    list: &mut Vec<CrossProjectRelocateCandidate>,
    cand: CrossProjectRelocateCandidate,
) {
    if !list.iter().any(|c| c.memory_id == cand.memory_id) {
        list.push(cand);
    }
}

/// Read-only scan across registered, readable, policy-allowed projects for `path_missing`
/// non-pinned active memories that uniquely match a sibling project (shared by `diagnose` and `doctor`).
pub fn scan_cross_project_memory_candidates(
    layout: &DataLayout,
    rt: &RuntimeStore,
    policy: &WorkspacePolicy,
    project_id_filter: Option<&str>,
) -> Vec<CrossProjectRelocateCandidate> {
    let mut candidates = Vec::new();
    for p in rt.list_projects().unwrap_or_default() {
        if !policy.allows_path(&p.root_path)
            || project_id_filter.is_some_and(|t| p.project_id != t)
            || !is_root_readable(&p.root_path)
        {
            continue;
        }
        let vp = layout.vaults_dir().join(&p.vault_file);
        let Ok(Some(v)) = VaultStore::open_ro(&vp) else {
            continue;
        };
        let Ok(mems) = v.list_memories_by_status(Some(&p.project_id), MemoryStatus::Active, 1000)
        else {
            continue;
        };
        let root = std::path::Path::new(&p.root_path);
        for m in mems {
            if m.memory.pinned
                || m.memory.paths.is_empty()
                || m.state.drift_status != DriftStatus::PathMissing
            {
                continue;
            }
            let all_missing = m.memory.paths.iter().all(|rel| {
                resolve_contained_path(root, rel)
                    .is_some_and(|full| std::fs::symlink_metadata(&full).is_err())
            });
            if !all_missing {
                continue;
            }
            let probe = probe_sibling_projects_for_rel_paths(
                &m.memory.paths,
                &m.memory.symbols,
                &p.project_id,
                Some(rt),
                policy,
                None,
            );
            if let Some(u) = probe.unique_match() {
                candidates.push(CrossProjectRelocateCandidate {
                    memory_id: m.memory.id,
                    from_project_id: p.project_id.clone(),
                    to_project_id: u.project.project_id.clone(),
                    to_slug: u.project.slug.clone(),
                    matched_paths: u.matched_paths.clone(),
                });
            }
        }
    }
    candidates
}

/// Evaluate live code drift for a memory using pure-Rust lexical `code_anchor` verification.
pub fn evaluate_live_drift(vault: &VaultStore, mem: &MemoryFull, root_path: &str) -> DriftStatus {
    if mem.memory.scope == Scope::Global || root_path.is_empty() || mem.memory.paths.is_empty() {
        return mem.state.drift_status;
    }
    if !is_root_readable(root_path) {
        return mem.state.drift_status;
    }
    let anchors = vault.list_memory_anchors(&mem.memory.id).unwrap_or_default();
    if anchors.is_empty() {
        return mem.state.drift_status;
    }
    verify_memory_anchors(root_path, &anchors).drift_status
}

/// Conservative 7-condition P11 eligibility check for `active -> cold_archived`.
fn is_cold_archive_eligible(
    m: &MemoryFull,
    conflict_targets: &HashSet<String>,
    now: i64,
    cfg: &Config,
) -> Option<&'static str> {
    // 1. Must be active
    if m.memory.status != MemoryStatus::Active {
        return None;
    }
    // 2. NEVER cold-archive pinned memories
    if m.memory.pinned {
        return None;
    }
    // 3. NEVER cold-archive an open conflict target
    if conflict_targets.contains(&m.memory.id) {
        return None;
    }
    // 4. NEVER cold-archive a memory with pending pin proposal
    if m.state.pin_proposed_at > 0 {
        return None;
    }
    // 5a. Stage 2 lifecycle closure: memories already in `unverified_ttl` that remained
    // unverified AND un-hit for a full `cold_archive_days` (even if they had historical hits)
    // transition to `cold_archived` so obsolete global/anchorless cards cannot linger forever.
    let threshold_days = if m.memory.importance >= 4 {
        cfg.retention.cold_archive_high_imp_days.max(1)
    } else {
        cfg.retention.cold_archive_days.max(1)
    };
    let stale_ttl_cutoff = now - cfg.retention.cold_archive_days.max(1) * 86_400;
    if m.state.drift_status == DriftStatus::UnverifiedTtl
        && m.state.useful_count == 0
        && m.state.drifted_since > 0
        && m.state.drifted_since < stale_ttl_cutoff
        && m.state.last_hit_at < stale_ttl_cutoff
        && m.state.last_feedback_at < stale_ttl_cutoff
    {
        return Some("cold_archive_unverified_ttl_stale");
    }
    // 5b. Primary conservative P11: zero hits & zero positive feedback
    if m.state.hit_count > 0 || m.state.useful_count > 0 {
        return None;
    }
    // 6. Zero last_hit_at & zero last_feedback_at
    if m.state.last_hit_at > 0 || m.state.last_feedback_at > 0 {
        return None;
    }
    // 7. Age threshold (higher for imp >= 4)
    let cutoff = now - threshold_days * 86_400;
    if m.memory.updated_at < cutoff {
        if m.memory.importance >= 4 {
            Some("cold_archive_high_imp_unused")
        } else {
            Some("cold_archive_unused")
        }
    } else {
        None
    }
}

/// Tier-0 deterministic sweep (v10):
/// - P4: `review_ttl_days` `unverified_ttl` for `__global__` and anchorless project memories.
/// - P11: 7-condition conservative `active -> cold_archived` (never touches pinned or conflict targets).
/// - Branch-aware cold anchor verification with 3-layer Squash/Rebase merge detection.
/// - Auto-upgrades auxiliary `FileStripped` anchors to `PathExists` for symbol-anchored non-pinned memories.
/// - Decoupled `last_checked_at` round-robin scheduling (NEVER mutates `verified_at` or `gc_state`).
/// - Lazy `git mv -M80%` rename hints on `PathMissing`.
#[allow(clippy::too_many_arguments)]
pub fn run_tier0_sweep(
    vault: &VaultStore,
    runtime: Option<&RuntimeStore>,
    project_id: &str,
    root_path: &str,
    default_branch: &str,
    cfg: &Config,
    deadline_ms: u64,
) -> AppResult<Tier0SweepReport> {
    let now = now_ts();
    run_tier0_sweep_at_with_policy(
        vault,
        runtime,
        project_id,
        root_path,
        default_branch,
        cfg,
        deadline_ms,
        now,
        &WorkspacePolicy::Unrestricted,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_tier0_sweep_with_policy(
    vault: &VaultStore,
    runtime: Option<&RuntimeStore>,
    project_id: &str,
    root_path: &str,
    default_branch: &str,
    cfg: &Config,
    deadline_ms: u64,
    policy: &WorkspacePolicy,
) -> AppResult<Tier0SweepReport> {
    let now = now_ts();
    run_tier0_sweep_at_with_policy(
        vault,
        runtime,
        project_id,
        root_path,
        default_branch,
        cfg,
        deadline_ms,
        now,
        policy,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_tier0_sweep_at(
    vault: &VaultStore,
    runtime: Option<&RuntimeStore>,
    project_id: &str,
    root_path: &str,
    default_branch: &str,
    cfg: &Config,
    deadline_ms: u64,
    now: i64,
) -> AppResult<Tier0SweepReport> {
    run_tier0_sweep_at_with_policy(
        vault,
        runtime,
        project_id,
        root_path,
        default_branch,
        cfg,
        deadline_ms,
        now,
        &WorkspacePolicy::Unrestricted,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_tier0_sweep_at_with_policy(
    vault: &VaultStore,
    runtime: Option<&RuntimeStore>,
    project_id: &str,
    root_path: &str,
    default_branch: &str,
    cfg: &Config,
    deadline_ms: u64,
    now: i64,
    policy: &WorkspacePolicy,
) -> AppResult<Tier0SweepReport> {
    let t0 = Instant::now();
    let deadline = (deadline_ms > 0).then(|| t0 + Duration::from_millis(deadline_ms));
    let mut report = Tier0SweepReport::default();
    let is_global_vault = project_id == GLOBAL_PROJECT_ID;

    let effective_root = if is_global_vault {
        String::new()
    } else if let Some(rt) = runtime {
        rt.resolve_live_root(project_id, now, true)?
            .unwrap_or_else(|| root_path.to_string())
    } else {
        root_path.to_string()
    };

    let root_readable = is_global_vault || (!effective_root.is_empty() && is_root_readable(&effective_root));
    if !is_global_vault && !root_readable {
        report.skipped_unreadable_root = true;
    }

    let current_branch = if !is_global_vault && root_readable {
        ag_mem_store::resolve_workspace(&effective_root, Some(&effective_root))
            .map(|c| c.branch)
            .unwrap_or_else(|| default_branch.to_string())
    } else {
        default_branch.to_string()
    };

    let conflict_targets: HashSet<String> = vault
        .list_conflict_supersede_targets(project_id)
        .unwrap_or_default()
        .into_iter()
        .collect();

    let mut active = vault.list_memories_by_status(Some(project_id), MemoryStatus::Active, 5000)?;
    active.sort_by_key(|m| (m.state.last_checked_at, m.memory.updated_at));

    let ttl_cutoff = now - cfg.drift.review_ttl_days.max(1) * 86_400;
    let stale_drift_cutoff = now - cfg.drift.stale_drift_auto_archive_days.max(1) * 86_400;
    let mut merged_cache: HashMap<String, bool> = HashMap::new();
    let mut rename_cache: Option<HashMap<String, (u8, String)>> = None;
    let mut anchor_cache = AnchorScanCache::new();
    let mut index_changed = false;

    for m in active {
        if deadline_ms > 0 && t0.elapsed().as_millis() as u64 >= deadline_ms {
            report.timed_out = true;
            break;
        }
        report.checked += 1;

        // 1a. P11: Conservative 7-condition active -> cold_archived
        if let Some(reason) = is_cold_archive_eligible(&m, &conflict_targets, now, cfg) {
            let changed = vault.conn().execute(
                "UPDATE memories SET status = 'cold_archived', revision = revision + 1, updated_at = ?1
                 WHERE id = ?2 AND pinned = 0",
                params![now, m.memory.id],
            );
            if changed.unwrap_or(0) > 0 {
                let _ = vault.conn().execute(
                    "UPDATE memory_state SET cold_archived_at = ?1, cold_archive_reason = ?2 WHERE memory_id = ?3",
                    params![now, reason, m.memory.id],
                );
                report.cold_archived += 1;
                index_changed = true;
                continue;
            }
        }

        // 1b. Auto-archive long-missing low/medium-importance non-pinned memories
        // (Rescue check runs BEFORE auto-archive so cross-project memories are deferred, never deleted!)
        if !m.memory.pinned
            && m.memory.importance <= 3
            && !conflict_targets.contains(&m.memory.id)
            && matches!(
                m.state.drift_status,
                DriftStatus::PathMissing | DriftStatus::SymbolMissing
            )
            && m.state.drifted_since > 0
            && m.state.drifted_since < stale_drift_cutoff
        {
            if m.state.drift_status == DriftStatus::PathMissing {
                if let Some(cand) = probe_cross_project_rescue(
                    &m,
                    is_global_vault,
                    root_readable,
                    project_id,
                    &effective_root,
                    runtime,
                    policy,
                    &mut rename_cache,
                    deadline,
                ) {
                    push_relocate_candidate_unique(&mut report.relocate_candidates, cand);
                    let _ = vault.conn().execute(
                        "UPDATE memory_state SET last_checked_at = ?1 WHERE memory_id = ?2",
                        params![now, m.memory.id],
                    );
                    continue;
                }
            }
            let _ = vault.conn().execute(
                "UPDATE memories SET status = 'archived', revision = revision + 1, updated_at = ?1
                 WHERE id = ?2 AND pinned = 0",
                params![now, m.memory.id],
            );
            report.archived_stale_drift += 1;
            index_changed = true;
            continue;
        }

        // 1c. Deterministic alias backfill when sparse
        if !m.memory.pinned
            && ag_mem_text::tokenize_query(&m.memory.search_aliases, &[]).len() < 2
        {
            let seeded = crate::ops::seed_aliases_if_sparse(
                &m.memory.search_aliases,
                &m.memory.title,
                &m.memory.symbols,
            );
            if seeded != m.memory.search_aliases {
                let _ = vault.conn().execute(
                    "UPDATE memories SET search_aliases = ?1 WHERE id = ?2 AND pinned = 0",
                    params![seeded, m.memory.id],
                );
                let _ = vault.upsert_search_index_row(
                    m.memory.doc_id,
                    &m.memory.id,
                    &m.memory.title,
                    &m.memory.summary,
                    &m.memory.why_context,
                    &m.memory.body,
                    &seeded,
                    &m.memory.paths,
                    &m.memory.symbols,
                    &m.memory.tags,
                );
            }
        }

        // 1d. Branch promotion with 3-layer Squash/Rebase merge detection
        if !is_global_vault
            && !m.memory.pinned
            && m.memory.scope == Scope::Project
            && !m.memory.scope_branch.is_empty()
            && m.memory.scope_branch != "*"
        {
            let should_promote = m.memory.scope_branch == default_branch
                || (root_readable
                    && *merged_cache
                        .entry(m.memory.scope_branch.clone())
                        .or_insert_with(|| {
                            is_branch_merged_3layer(
                                &effective_root,
                                &m.memory.scope_branch,
                                default_branch,
                                &m.memory.paths,
                            )
                        }));
            if should_promote {
                let dup_on_star: bool = vault
                    .conn()
                    .query_row(
                        "SELECT 1 FROM memories
                         WHERE project_id = ?1 AND scope_branch = '*' AND content_hash = ?2
                           AND status = 'active' AND id != ?3 LIMIT 1",
                        params![project_id, m.memory.content_hash, m.memory.id],
                        |_| Ok(1i64),
                    )
                    .is_ok();
                if dup_on_star {
                    let _ = vault.conn().execute(
                        "UPDATE memories SET status = 'superseded', revision = revision + 1, updated_at = ?1
                         WHERE id = ?2 AND pinned = 0",
                        params![now, m.memory.id],
                    );
                    report.promoted_branches += 1;
                    index_changed = true;
                    continue;
                }
                if vault
                    .conn()
                    .execute(
                        "UPDATE memories SET scope_branch = '*', updated_at = ?1 WHERE id = ?2 AND pinned = 0",
                        params![now, m.memory.id],
                    )
                    .unwrap_or(0)
                    > 0
                {
                    report.promoted_branches += 1;
                }
            }
        }

        // === Stage 2: P4 TTL for global/anchorless OR code_anchor verification ===
        let anchors = vault.list_memory_anchors(&m.memory.id).unwrap_or_default();
        let is_anchorless = is_global_vault || m.memory.scope == Scope::Global || m.memory.paths.is_empty();

        if is_anchorless {
            let last_verified = m.state.verified_at.max(m.memory.updated_at);
            if !m.memory.pinned && m.state.drift_status == DriftStatus::Ok && last_verified < ttl_cutoff
            {
                let _ = vault.conn().execute(
                    "UPDATE memory_state SET drift_status = 'unverified_ttl', drifted_since = ?1, last_checked_at = ?1
                     WHERE memory_id = ?2",
                    params![now, m.memory.id],
                );
                report.unverified_ttl_marked += 1;
                index_changed = true;
            } else {
                let _ = vault.conn().execute(
                    "UPDATE memory_state SET last_checked_at = ?1 WHERE memory_id = ?2",
                    params![now, m.memory.id],
                );
            }
            continue;
        }

        if !root_readable {
            continue;
        }

        // Branch-aware guard: never falsely mark path_missing from a non-matching branch
        if !m.memory.scope_branch.is_empty()
            && m.memory.scope_branch != "*"
            && m.memory.scope_branch != default_branch
            && m.memory.scope_branch != current_branch
        {
            if local_branch_exists(&effective_root, &m.memory.scope_branch) {
                let any_missing_on_ref = m.memory.paths.iter().any(|rel| {
                    git_show_file_at_ref(&effective_root, &m.memory.scope_branch, rel).is_none()
                });
                if !any_missing_on_ref {
                    continue;
                }
            } else {
                continue;
            }
        }

        let mut forced_missing_paths: Vec<String> = Vec::new();
        let eff_anchors = if anchors.is_empty() {
            let b = build_memory_anchors_cached(
                &m.memory.id,
                &effective_root,
                &m.memory.paths,
                &m.memory.symbols,
                &mut anchor_cache,
            );
            forced_missing_paths = b.missing_paths;
            if !m.memory.pinned && !b.anchors.is_empty() {
                let _ = vault.replace_memory_anchors(&m.memory.id, &b.anchors);
            }
            b.anchors
        } else {
            // Auto-upgrade auxiliary FileStripped anchors to PathExists when memory has >=1 SymbolBlock/ConfigKey,
            // auto-upgrade legacy class-level SymbolBlock / zero-end_line SymbolBlock|TypeSignature anchors,
            // and backfill newly-resolvable declared symbols (e.g. Java static final / Rust enum / Vuex const).
            let mut cur_anchors = anchors;
            if !m.memory.pinned {
                let has_legacy_or_zero_end = cur_anchors.iter().any(|a| {
                    !a.symbol_name.is_empty()
                        && ((a.anchor_kind == AnchorKind::TypeSignature && a.end_line <= 0)
                            || (a.anchor_kind == AnchorKind::SymbolBlock
                                && (a.end_line <= 0 || {
                                    let lang = ag_mem_store::Lang::from_path(&a.rel_path);
                                    matches!(
                                        lang,
                                        ag_mem_store::Lang::Java
                                            | ag_mem_store::Lang::JsTs
                                            | ag_mem_store::Lang::Vue
                                            | ag_mem_store::Lang::Python
                                    )
                                })))
                });
                if has_legacy_or_zero_end {
                    let root_p = std::path::Path::new(&effective_root);
                    for a in &mut cur_anchors {
                        if a.symbol_name.is_empty() {
                            continue;
                        }
                        if a.anchor_kind == AnchorKind::TypeSignature && a.end_line <= 0 {
                            let lang = ag_mem_store::Lang::from_path(&a.rel_path);
                            if let Ok(src) = anchor_cache.read_source(root_p, &a.rel_path) {
                                if let Some(ts_ex) =
                                    ag_mem_store::extract_type_signature(&src, lang, &a.symbol_name)
                                {
                                    if vault
                                        .conn()
                                        .execute(
                                            "UPDATE memory_anchors SET line_hint = ?1, end_line = ?2 WHERE anchor_id = ?3",
                                            params![ts_ex.start_line, ts_ex.end_line, a.anchor_id],
                                        )
                                        .is_ok()
                                    {
                                        a.line_hint = ts_ex.start_line;
                                        a.end_line = ts_ex.end_line;
                                    }
                                }
                            }
                            continue;
                        }
                        if a.anchor_kind != AnchorKind::SymbolBlock {
                            continue;
                        }
                        let lang = ag_mem_store::Lang::from_path(&a.rel_path);
                        let Ok(src) = anchor_cache.read_source(root_p, &a.rel_path) else {
                            continue;
                        };
                        if let Some(ts_ex) =
                            ag_mem_store::extract_type_signature(&src, lang, &a.symbol_name)
                        {
                            // Upgrade legacy class SymbolBlock -> TypeSignature (with real end_line)
                            let upd_ok = vault
                                .conn()
                                .execute(
                                    "UPDATE memory_anchors
                                     SET anchor_kind = 'type_signature',
                                         block_hash = ?1,
                                         line_hint = ?2,
                                         end_line = ?3,
                                         updated_at = ?4
                                     WHERE anchor_id = ?5",
                                    params![
                                        ts_ex.hash,
                                        ts_ex.start_line,
                                        ts_ex.end_line,
                                        now,
                                        a.anchor_id
                                    ],
                                )
                                .is_ok();
                            if upd_ok {
                                a.anchor_kind = AnchorKind::TypeSignature;
                                a.block_hash = ts_ex.hash;
                                a.line_hint = ts_ex.start_line;
                                a.end_line = ts_ex.end_line;
                                a.updated_at = now;
                            }
                        } else if a.end_line <= 0 {
                            // Backfill missing end_line on non-type legacy SymbolBlock without changing hash
                            let rebuilt = build_memory_anchors_cached(
                                &m.memory.id,
                                &effective_root,
                                std::slice::from_ref(&a.rel_path),
                                std::slice::from_ref(&a.symbol_name),
                                &mut anchor_cache,
                            );
                            if let Some(found) = rebuilt
                                .anchors
                                .into_iter()
                                .find(|ra| ra.symbol_name == a.symbol_name && ra.end_line > 0)
                            {
                                let _ = vault.conn().execute(
                                    "UPDATE memory_anchors SET line_hint = ?1, end_line = ?2 WHERE anchor_id = ?3",
                                    params![found.line_hint, found.end_line, a.anchor_id],
                                );
                                a.line_hint = found.line_hint;
                                a.end_line = found.end_line;
                            }
                        }
                    }
                }
                // Backfill newly-resolvable declared symbols missing from existing memory_anchors
                if !m.memory.symbols.is_empty() && !m.memory.paths.is_empty() {
                    let bound_syms: HashSet<String> = cur_anchors
                        .iter()
                        .filter(|a| !a.symbol_name.is_empty())
                        .map(|a| a.symbol_name.clone())
                        .collect();
                    let missing_syms: Vec<String> = m
                        .memory
                        .symbols
                        .iter()
                        .filter(|s| !s.trim().is_empty() && !bound_syms.contains(s.as_str()))
                        .cloned()
                        .collect();
                    if !missing_syms.is_empty() {
                        let probed = build_memory_anchors_cached(
                            &m.memory.id,
                            &effective_root,
                            &m.memory.paths,
                            &missing_syms,
                            &mut anchor_cache,
                        );
                        for na in probed.anchors {
                            if !na.anchor_kind.is_precise_symbol() {
                                continue;
                            }
                            let ins = vault.conn().execute(
                                "INSERT OR IGNORE INTO memory_anchors
                                 (memory_id, rel_path, symbol_name, anchor_kind, block_hash, line_hint, end_line, updated_at)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                                params![
                                    m.memory.id,
                                    na.rel_path,
                                    na.symbol_name,
                                    na.anchor_kind.as_str(),
                                    na.block_hash,
                                    na.line_hint,
                                    na.end_line,
                                    now
                                ],
                            );
                            if ins.unwrap_or(0) > 0 {
                                cur_anchors.push(na);
                            }
                        }
                    }
                }
                if !m.memory.symbols.is_empty()
                    && cur_anchors
                        .iter()
                        .any(|a| a.anchor_kind.is_precise_symbol())
                    && cur_anchors
                        .iter()
                        .any(|a| a.anchor_kind == AnchorKind::FileStripped)
                {
                    for a in &mut cur_anchors {
                        if a.anchor_kind == AnchorKind::FileStripped
                            && vault
                                .conn()
                                .execute(
                                    "UPDATE memory_anchors
                                     SET anchor_kind = 'path_exists', block_hash = 'exists', updated_at = ?1
                                     WHERE anchor_id = ?2",
                                    params![now, a.anchor_id],
                                )
                                .is_ok()
                        {
                            a.anchor_kind = AnchorKind::PathExists;
                            a.block_hash = "exists".to_string();
                            a.updated_at = now;
                        }
                    }
                }
            }
            cur_anchors
        };

        if !forced_missing_paths.is_empty() {
            let rmap = rename_cache
                .get_or_insert_with(|| detect_git_renames_batch(&effective_root, 50));
            for mp in &forced_missing_paths {
                if let Some((_score, new_path)) = rmap.get(mp) {
                    report
                        .rename_hints
                        .push((m.memory.id.clone(), mp.clone(), new_path.clone()));
                }
            }
            if let Some(cand) = probe_cross_project_rescue(
                &m,
                is_global_vault,
                root_readable,
                project_id,
                &effective_root,
                runtime,
                policy,
                &mut rename_cache,
                deadline,
            ) {
                push_relocate_candidate_unique(&mut report.relocate_candidates, cand);
            }
            let new_since = if m.state.drifted_since > 0 {
                m.state.drifted_since
            } else {
                now
            };
            vault
                .conn()
                .execute(
                    "UPDATE memory_state
                     SET drift_status = 'path_missing', drifted_since = ?1, last_checked_at = ?2
                     WHERE memory_id = ?3",
                    params![new_since, now, m.memory.id],
                )
                .map_err(|e| map_sqlite_err("sweep_update_missing_state", e))?;
            if m.state.drift_status == DriftStatus::Ok {
                report.newly_drifted += 1;
                index_changed = true;
            }
            continue;
        }

        if eff_anchors.is_empty() {
            // Still anchorless after attempted build (e.g. non-UTF8/oversized files) -> P4 TTL
            let last_verified = m.state.verified_at.max(m.memory.updated_at);
            if !m.memory.pinned && m.state.drift_status == DriftStatus::Ok && last_verified < ttl_cutoff
            {
                let _ = vault.conn().execute(
                    "UPDATE memory_state SET drift_status = 'unverified_ttl', drifted_since = ?1, last_checked_at = ?1
                     WHERE memory_id = ?2",
                    params![now, m.memory.id],
                );
                report.unverified_ttl_marked += 1;
                index_changed = true;
            } else {
                let _ = vault.conn().execute(
                    "UPDATE memory_state SET last_checked_at = ?1 WHERE memory_id = ?2",
                    params![now, m.memory.id],
                );
            }
            continue;
        }

        let vrep = verify_memory_anchors_cached(&effective_root, &eff_anchors, &mut anchor_cache);
        let mut live = vrep.drift_status;
        // Auto-heal non-pinned memories whose core precise symbol anchors are ALL healthy
        // and only auxiliary `PathExists` paths were deleted: prune those stale auxiliary paths!
        if live == DriftStatus::FileModified
            && !m.memory.pinned
            && !vrep.missing_aux_paths.is_empty()
            && vrep.modified_files.is_empty()
        {
            let aux_set: HashSet<&str> = vrep.missing_aux_paths.iter().map(String::as_str).collect();
            let remaining_paths: Vec<String> = m
                .memory
                .paths
                .iter()
                .filter(|p| !aux_set.contains(p.as_str()))
                .cloned()
                .collect();
            if !remaining_paths.is_empty() && remaining_paths.len() < m.memory.paths.len() {
                if let Ok(paths_json) = serde_json::to_string(&remaining_paths) {
                    let scopes = ag_mem_text::assign_module_scopes(false, &remaining_paths);
                    let healed = vault.with_write_tx("sweep_prune_aux_missing", |tx| {
                        for ap in &vrep.missing_aux_paths {
                            tx.conn()
                                .execute(
                                    "DELETE FROM memory_anchors
                                     WHERE memory_id = ?1 AND rel_path = ?2 AND anchor_kind = 'path_exists'",
                                    params![m.memory.id, ap],
                                )
                                .map_err(|e| map_sqlite_err("sweep_del_aux_anc", e))?;
                        }
                        tx.conn()
                            .execute(
                                "UPDATE memories SET paths_json = ?1, module_scope = ?2 WHERE id = ?3 AND pinned = 0",
                                params![paths_json, scopes.primary, m.memory.id],
                            )
                            .map_err(|e| map_sqlite_err("sweep_upd_aux_paths", e))?;
                        tx.replace_memory_scopes(&m.memory.id, &scopes.scopes)?;
                        tx.upsert_search_index_row(
                            m.memory.doc_id,
                            &m.memory.id,
                            &m.memory.title,
                            &m.memory.summary,
                            &m.memory.why_context,
                            &m.memory.body,
                            &m.memory.search_aliases,
                            &remaining_paths,
                            &m.memory.symbols,
                            &m.memory.tags,
                        )?;
                        Ok(())
                    });
                    if healed.is_ok() {
                        live = DriftStatus::Ok;
                    }
                }
            }
        }
        if live == DriftStatus::Ok && !m.memory.pinned && !vrep.shifted_spans.is_empty() {
            for (anchor_id, new_start, new_end) in &vrep.shifted_spans {
                let _ = vault.conn().execute(
                    "UPDATE memory_anchors SET line_hint = ?1, end_line = ?2 WHERE anchor_id = ?3",
                    params![new_start, new_end, anchor_id],
                );
            }
        }
        if live == DriftStatus::PathMissing && !vrep.missing_paths.is_empty() {
            let rmap = rename_cache
                .get_or_insert_with(|| detect_git_renames_batch(&effective_root, 50));
            for mp in &vrep.missing_paths {
                if let Some((_score, new_path)) = rmap.get(mp) {
                    report
                        .rename_hints
                        .push((m.memory.id.clone(), mp.clone(), new_path.clone()));
                }
            }
            if let Some(cand) = probe_cross_project_rescue(
                &m,
                is_global_vault,
                root_readable,
                project_id,
                &effective_root,
                runtime,
                policy,
                &mut rename_cache,
                deadline,
            ) {
                push_relocate_candidate_unique(&mut report.relocate_candidates, cand);
            }
        }

        let new_since = if live == DriftStatus::Ok {
            0
        } else if m.state.drifted_since > 0 {
            m.state.drifted_since
        } else {
            now
        };
        vault
            .conn()
            .execute(
                "UPDATE memory_state
                 SET drift_status = ?1, drifted_since = ?2, last_checked_at = ?3
                 WHERE memory_id = ?4",
                params![live.as_str(), new_since, now, m.memory.id],
            )
            .map_err(|e| map_sqlite_err("sweep_update_state", e))?;
        if live == DriftStatus::Ok && m.state.drift_status != DriftStatus::Ok {
            report.healed_drift += 1;
            index_changed = true;
        } else if live != DriftStatus::Ok && m.state.drift_status == DriftStatus::Ok {
            report.newly_drifted += 1;
            index_changed = true;
        }
    }

    if index_changed {
        let _ = vault.bump_index_epoch(false);
    }

    Ok(report)
}
