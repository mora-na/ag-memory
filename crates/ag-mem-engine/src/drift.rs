use ag_mem_store::{
    compute_verified_binding, is_branch_merged, map_sqlite_err, resolve_contained_path,
    strip_comments_by_ext, RuntimeStore, VaultStore,
};
use ag_mem_types::{
    now_ts, AppResult, Config, DriftStatus, MemoryFull, MemoryLayer, MemoryStatus, Scope,
};
use rusqlite::params;
use std::path::{Path, PathBuf};
use std::time::Instant;

const MAX_DIR_FILES: usize = 128;
const MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024;
const MAX_SINGLE_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, serde::Serialize)]
pub struct Tier0SweepReport {
    pub checked: usize,
    pub promoted_branches: usize,
    pub healed_drift: usize,
    pub newly_drifted: usize,
    pub archived_stale_l1: usize,
    pub timed_out: bool,
    pub skipped_unreadable_root: bool,
}

fn is_root_readable(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let p = Path::new(path);
    p.is_dir() && std::fs::read_dir(p).is_ok()
}

fn collect_dir_source_files(
    dir: &Path,
    out: &mut Vec<(PathBuf, String)>,
    total_bytes: &mut u64,
    truncated: &mut bool,
) {
    if out.len() >= MAX_DIR_FILES || *total_bytes >= MAX_TOTAL_BYTES {
        *truncated = true;
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        *truncated = true;
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if out.len() >= MAX_DIR_FILES || *total_bytes >= MAX_TOTAL_BYTES {
            *truncated = true;
            break;
        }
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if matches!(name, ".git" | "target" | "node_modules" | "dist" | "build") {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if matches!(
                ext.as_str(),
                "rs" | "java" | "js" | "jsx" | "ts" | "tsx" | "vue" | "py" | "go" | "sql" | "toml"
                    | "yaml" | "yml" | "json" | "md" | "sh"
            ) {
                let len = meta.len();
                if len > MAX_SINGLE_FILE_BYTES {
                    *truncated = true;
                    continue;
                }
                if *total_bytes + len > MAX_TOTAL_BYTES {
                    *truncated = true;
                    break;
                }
                *total_bytes += len;
                out.push((p, ext));
            }
        } else if meta.is_dir() {
            collect_dir_source_files(&p, out, total_bytes, truncated);
        }
    }
}

fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn contains_symbol_bounded(haystack: &str, symbol: &str) -> bool {
    let sym = symbol.trim();
    if sym.is_empty() {
        return true;
    }
    let check_token = |text: &str, tok: &str| -> bool {
        if tok.is_empty() {
            return true;
        }
        let t_first_ident = tok.chars().next().is_some_and(is_ident_char);
        let t_last_ident = tok.chars().last().is_some_and(is_ident_char);
        let mut search_from = 0;
        while let Some(rel_idx) = text[search_from..].find(tok) {
            let start = search_from + rel_idx;
            let end = start + tok.len();
            let before_ok = !t_first_ident
                || text[..start]
                    .chars()
                    .next_back()
                    .is_none_or(|c| !is_ident_char(c));
            let after_ok = !t_last_ident
                || text[end..].chars().next().is_none_or(|c| !is_ident_char(c));
            if before_ok && after_ok {
                return true;
            }
            search_from = start + tok.chars().next().map(char::len_utf8).unwrap_or(1);
        }
        false
    };

    if check_token(haystack, sym) {
        return true;
    }
    // Qualified symbol fallback: e.g. `VaultStore::insert_memory` -> match exact token `insert_memory`
    // if the qualifier itself also appears in the file/bundle.
    for sep in ["::", ".", "#"] {
        if let Some((qual, tail)) = sym.rsplit_once(sep) {
            let qual_leaf = qual
                .rsplit([':', '.', '#'])
                .next()
                .unwrap_or(qual)
                .trim();
            if !tail.trim().is_empty()
                && !qual_leaf.is_empty()
                && check_token(haystack, tail.trim())
                && check_token(haystack, qual_leaf)
            {
                return true;
            }
        }
    }
    false
}

/// Evaluate live code drift for a memory against `root_path`.
/// Uses containment-checked paths, string-aware comment stripping, bounded directory scan
/// (128 files / 2 MiB total / 1 MiB per file, never reporting false `SymbolMissing` on truncation),
/// and word-boundary / qualified symbol matching.
pub fn evaluate_live_drift(mem: &MemoryFull, root_path: &str) -> DriftStatus {
    if mem.memory.scope == Scope::Global || root_path.is_empty() || mem.memory.paths.is_empty() {
        return DriftStatus::Ok;
    }
    let root = Path::new(root_path);
    if !is_root_readable(root_path) {
        return DriftStatus::Ok;
    }

    let mut existing_files: Vec<(PathBuf, String)> = Vec::new();
    let mut total_bytes = 0u64;
    let mut scan_truncated = false;

    for rel in &mem.memory.paths {
        if rel == "." {
            continue;
        }
        let Some(full) = resolve_contained_path(root, rel) else {
            return DriftStatus::PathMissing;
        };
        let Ok(meta) = std::fs::symlink_metadata(&full) else {
            return DriftStatus::PathMissing;
        };
        if meta.file_type().is_symlink() {
            return DriftStatus::PathMissing;
        }
        if meta.is_file() {
            let ext = full
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if meta.len() > MAX_SINGLE_FILE_BYTES || total_bytes + meta.len() > MAX_TOTAL_BYTES {
                scan_truncated = true;
            } else {
                total_bytes += meta.len();
                existing_files.push((full, ext));
            }
        } else if meta.is_dir() {
            collect_dir_source_files(&full, &mut existing_files, &mut total_bytes, &mut scan_truncated);
        }
    }

    if !mem.memory.symbols.is_empty() && !existing_files.is_empty() {
        let mut combined = String::new();
        for (f, ext) in &existing_files {
            if let Ok(content) = std::fs::read_to_string(f) {
                let stripped = strip_comments_by_ext(ext, &content);
                combined.push_str(&stripped);
                combined.push('\n');
            }
        }
        if !scan_truncated {
            for sym in &mem.memory.symbols {
                if !contains_symbol_bounded(&combined, sym) {
                    return DriftStatus::SymbolMissing;
                }
            }
        } else {
            // Even when truncated, still confirm symbols that ARE present; never false-positive missing.
        }
    }

    if !mem.state.verified_binding.is_empty() {
        let live_binding = compute_verified_binding(root_path, &mem.memory.paths);
        if !live_binding.is_empty() && live_binding != mem.state.verified_binding {
            return DriftStatus::FileModified;
        }
    }

    DriftStatus::Ok
}

/// Tier-0 deterministic sweep:
/// - Resolves live readable root via `runtime.resolve_live_root(project_id, now, true)` (zero false-heal).
/// - Processes active memories in `(verified_at ASC, updated_at ASC)` order to prevent starvation.
/// - Refreshes `verified_at = now` on every inspected row (including `Ok -> Ok`).
#[allow(clippy::too_many_arguments)]
pub fn run_tier0_sweep(
    vault: &VaultStore,
    runtime: Option<&RuntimeStore>,
    project_id: &str,
    root_path: &str,
    default_branch: &str,
    cfg: &Config,
    deadline_ms: u64,
    mark_gc_complete: bool,
) -> AppResult<Tier0SweepReport> {
    let t0 = Instant::now();
    let now = now_ts();
    let mut report = Tier0SweepReport {
        checked: 0,
        promoted_branches: 0,
        healed_drift: 0,
        newly_drifted: 0,
        archived_stale_l1: 0,
        timed_out: false,
        skipped_unreadable_root: false,
    };

    let effective_root = if let Some(rt) = runtime {
        rt.resolve_live_root(project_id, now, true)?
            .unwrap_or_else(|| root_path.to_string())
    } else {
        root_path.to_string()
    };

    let root_readable = effective_root.is_empty() || is_root_readable(&effective_root);
    if !root_readable {
        report.skipped_unreadable_root = true;
    }

    let mut active = vault.list_memories_by_status(Some(project_id), MemoryStatus::Active, 5000)?;
    active.sort_by_key(|m| (m.state.verified_at, m.memory.updated_at));

    let l1_cutoff = now - cfg.retention.l1_archive_days.max(1) * 86_400;
    let stale_l2_cutoff = now - cfg.drift.stale_l2_auto_archive_days.max(1) * 86_400;
    let mut merged_cache: std::collections::HashMap<String, bool> =
        std::collections::HashMap::new();

    for m in active {
        if deadline_ms > 0 && t0.elapsed().as_millis() as u64 >= deadline_ms {
            report.timed_out = true;
            break;
        }
        report.checked += 1;

        // === Stage 1: DB-only maintenance (always executes even if root_path is unreadable) ===
        // 1a. Archive aged non-pinned L1_EPISODIC
        if !m.memory.pinned
            && m.memory.layer == MemoryLayer::L1Episodic
            && m.memory.updated_at < l1_cutoff
        {
            let _ = vault.conn().execute(
                "UPDATE memories SET status = 'archived', updated_at = ?1 WHERE id = ?2 AND pinned = 0",
                params![now, m.memory.id],
            );
            report.archived_stale_l1 += 1;
            continue;
        }

        // 1b. Auto-archive long-missing low/medium-importance non-pinned L2_SEMANTIC (> stale_l2_auto_archive_days)
        if !m.memory.pinned
            && m.memory.layer == MemoryLayer::L2Semantic
            && m.memory.importance <= 3
            && m.state.drift_status == DriftStatus::PathMissing
            && m.state.drifted_since > 0
            && m.state.drifted_since < stale_l2_cutoff
        {
            let _ = vault.conn().execute(
                "UPDATE memories SET status = 'archived', updated_at = ?1 WHERE id = ?2 AND pinned = 0",
                params![now, m.memory.id],
            );
            report.archived_stale_l1 += 1;
            continue;
        }

        // 1c. Deterministically backfill sparse aliases for active non-pinned L2 rows
        if !m.memory.pinned
            && m.memory.layer == MemoryLayer::L2Semantic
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

        // 1d. Normalize default_branch -> '*' (DB-only); FS branch-merge check runs only if root_readable
        if !m.memory.pinned
            && m.memory.scope == Scope::Project
            && !m.memory.scope_branch.is_empty()
            && m.memory.scope_branch != "*"
        {
            let should_promote = m.memory.scope_branch == default_branch
                || (root_readable
                    && !effective_root.is_empty()
                    && *merged_cache
                        .entry(m.memory.scope_branch.clone())
                        .or_insert_with(|| {
                            is_branch_merged(
                                &effective_root,
                                &m.memory.scope_branch,
                                default_branch,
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
                        "UPDATE memories SET status = 'superseded', updated_at = ?1 WHERE id = ?2 AND pinned = 0",
                        params![now, m.memory.id],
                    );
                    report.promoted_branches += 1;
                    continue;
                }
                let updated = vault.conn().execute(
                    "UPDATE memories SET scope_branch = '*', updated_at = ?1 WHERE id = ?2 AND pinned = 0",
                    params![now, m.memory.id],
                );
                if updated.unwrap_or(0) > 0 {
                    report.promoted_branches += 1;
                }
            }
        }

        // === Stage 2: FS drift check (only when effective_root is readable) ===
        if !root_readable {
            continue;
        }
        let live = evaluate_live_drift(&m, &effective_root);
        let new_since = if live == DriftStatus::Ok {
            0
        } else if m.state.drifted_since > 0 {
            m.state.drifted_since
        } else {
            now
        };
        let new_binding = if live == DriftStatus::Ok && !m.memory.paths.is_empty() {
            compute_verified_binding(&effective_root, &m.memory.paths)
        } else {
            m.state.verified_binding.clone()
        };
        vault
            .conn()
            .execute(
                "UPDATE memory_state
                 SET drift_status = ?1, drifted_since = ?2, verified_at = ?3, verified_binding = ?4
                 WHERE memory_id = ?5",
                params![live.as_str(), new_since, now, new_binding, m.memory.id],
            )
            .map_err(|e| map_sqlite_err("sweep_update_state", e))?;
        if live == DriftStatus::Ok && m.state.drift_status != DriftStatus::Ok {
            report.healed_drift += 1;
        } else if live != DriftStatus::Ok && m.state.drift_status == DriftStatus::Ok {
            report.newly_drifted += 1;
        }
    }

    if mark_gc_complete {
        if let Some(rt) = runtime {
            // FK guard: skip gc_state writes for `__global__` or unregistered projects
            if project_id != ag_mem_types::GLOBAL_PROJECT_ID
                && rt.get_project_by_id(project_id)?.is_some()
            {
                let mut st = rt.get_gc_state(project_id)?;
                st.last_gc_at = now;
                st.fail_count = 0;
                st.next_retry_at = 0;
                st.dispatch_state = "idle".to_string();
                st.dispatch_conv_id.clear();
                st.dispatched_at = 0;
                st.dispatch_pending_before = 0;
                st.dispatch_committed_before = 0;
                st.last_outcome = if report.timed_out {
                    "partial_timeout".to_string()
                } else if report.skipped_unreadable_root {
                    "ok_skipped_fs".to_string()
                } else {
                    "ok".to_string()
                };
                st.updated_at = now;
                rt.save_gc_state(&st)?;
            }
        }
    }

    // Refresh Zero-Reindex learned vocab from active L2 metadata (best-effort)
    let _ = crate::vocab_learner::refresh_learned_vocab(vault, project_id);

    Ok(report)
}
