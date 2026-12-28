use super::{MAX_CODE_EVIDENCE_BYTES, MAX_MAINTENANCE_TASKS};
use crate::dedup::audit_near_duplicates;
use ag_mem_store::{resolve_contained_path, verify_memory_anchors, ModifiedAnchorInfo, VaultStore};
use ag_mem_text::{clip_utf8_safe, is_secret_path, redact_secrets, tokenize_query};
use ag_mem_types::{
    path_matches_prefix, sha256_hex, AppResult, Config, DriftStatus, MemoryFull, MemoryStatus,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;

const MAX_LIVE_VERIFY_PER_PLAN: usize = 64;
const EVIDENCE_CONTEXT_LINES: usize = 12;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModifiedAnchorSummary {
    pub rel_path: String,
    pub symbol_name: String,
    pub anchor_kind: String,
    pub live_hash: String,
    pub live_line: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DreamTask {
    ResolveMissingAnchor {
        memory_id: String,
        revision: i64,
        title: String,
        drift_status: String,
        drifted_since: i64,
        paths: Vec<String>,
        symbols: Vec<String>,
        importance: i64,
    },
    VerifyModifiedAnchor {
        memory_id: String,
        revision: i64,
        title: String,
        drift_status: String,
        paths: Vec<String>,
        symbols: Vec<String>,
        modified_anchors: Vec<ModifiedAnchorSummary>,
    },
    VerifyUnverifiedTtl {
        memory_id: String,
        revision: i64,
        title: String,
        drifted_since: i64,
        summary: String,
    },
    EnrichAliases {
        memory_id: String,
        revision: i64,
        kind: String,
        title: String,
        summary: String,
        current_aliases: String,
    },
    DedupLowRisk {
        keep_id: String,
        archive_id: String,
        kind: String,
        similarity: f64,
        keep_title: String,
        archive_title: String,
    },
}

impl DreamTask {
    pub fn memory_id(&self) -> &str {
        match self {
            Self::ResolveMissingAnchor { memory_id, .. }
            | Self::VerifyModifiedAnchor { memory_id, .. }
            | Self::VerifyUnverifiedTtl { memory_id, .. }
            | Self::EnrichAliases { memory_id, .. } => memory_id.as_str(),
            Self::DedupLowRisk { archive_id, .. } => archive_id.as_str(),
        }
    }

    fn digest_key(&self) -> String {
        match self {
            Self::ResolveMissingAnchor {
                memory_id,
                revision,
                drift_status,
                ..
            } => format!("missing|{memory_id}|r{revision}|{drift_status}"),
            Self::VerifyModifiedAnchor {
                memory_id,
                revision,
                drift_status,
                modified_anchors,
                ..
            } => {
                let mut hashes: Vec<String> = modified_anchors
                    .iter()
                    .map(|a| format!("{}:{}:{}", a.rel_path, a.symbol_name, a.live_hash))
                    .collect();
                hashes.sort();
                format!(
                    "modified|{memory_id}|r{revision}|{drift_status}|{}",
                    hashes.join(",")
                )
            }
            Self::VerifyUnverifiedTtl {
                memory_id,
                revision,
                ..
            } => format!("ttl|{memory_id}|r{revision}"),
            Self::EnrichAliases {
                memory_id,
                revision,
                ..
            } => format!("alias|{memory_id}|r{revision}"),
            Self::DedupLowRisk {
                keep_id,
                archive_id,
                ..
            } => format!("dedup|{keep_id}|{archive_id}"),
        }
    }
}

/// Hard-isolated human-only attention summary (NEVER enters `triggerable_tasks` or `drift_due`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HumanAttentionSummary {
    pub open_conflicts: usize,
    pub pinned_drifted: usize,
    pub pin_proposals: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeEvidenceItem {
    pub memory_id: String,
    pub revision: i64,
    pub title: String,
    pub drift_status: String,
    pub paths: Vec<String>,
    pub symbols: Vec<String>,
    pub live_line: i64,
    pub snippet: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DreamWorkPlan {
    pub triggerable_tasks: Vec<DreamTask>,
    pub piggyback_tasks: Vec<DreamTask>,
    pub human_attention: HumanAttentionSummary,
    pub drift_due: bool,
    pub periodic_audit_due: bool,
    pub stale_drift_count: usize,
    pub symbol_modified_count: usize,
    pub unverified_ttl_count: usize,
    pub root_readable: bool,
    pub gov_work_digest: String,
    #[serde(skip)]
    pub(crate) live_modified_by_mem: HashMap<String, Vec<ModifiedAnchorInfo>>,
    #[serde(skip)]
    pub(crate) live_status_by_mem: HashMap<String, DriftStatus>,
}

fn is_root_readable(root_path: &str) -> bool {
    if root_path.is_empty() {
        return false;
    }
    let p = Path::new(root_path);
    p.is_dir() && std::fs::read_dir(p).is_ok()
}

/// Single Source of Truth for Dreaming governance work across `gc-gate`, `prepare_dream`,
/// `commit_dream`, and `gc-now --dry-run`.
/// - Strictly filters `pinned == false` from all automated Dreaming tasks.
/// - Hard-isolates `HumanAttentionSummary` (`open_conflicts`, `pinned_drifted`, `pin_proposals`).
/// - Runs bounded live anchor verification ONLY on non-`Ok` drifted active memories when `root_path` is readable.
/// - Safely skips live verification on offline/unreadable `root_path` without clearing cooldown.
pub fn plan_project_dream_work(
    vault: &VaultStore,
    project_id: &str,
    root_path: &str,
    cfg: &Config,
    last_audit_at: i64,
    now: i64,
) -> AppResult<DreamWorkPlan> {
    let root_readable = is_root_readable(root_path);
    let active = vault.list_memories_by_status(Some(project_id), MemoryStatus::Active, 5000)?;
    let conflicts = vault.list_memories_by_status(Some(project_id), MemoryStatus::Conflict, 200)?;
    let conflict_targets: HashSet<String> = vault
        .list_conflict_supersede_targets(project_id)
        .unwrap_or_default()
        .into_iter()
        .collect();

    let stale_cut = now - cfg.drift.stale_drift_task_days.max(1) * 86_400;
    let audit_interval = cfg.gc.periodic_audit_interval_days.max(1) * 86_400;

    let mut human_attention = HumanAttentionSummary {
        open_conflicts: conflicts.len(),
        pinned_drifted: 0,
        pin_proposals: 0,
    };

    let mut resolve_missing: Vec<(i64, String, DreamTask)> = Vec::new();
    let mut verify_modified: Vec<(i64, String, DreamTask)> = Vec::new();
    let mut verify_ttl: Vec<(i64, String, DreamTask)> = Vec::new();
    let mut alias_tasks: Vec<DreamTask> = Vec::new();
    let mut live_modified_by_mem: HashMap<String, Vec<ModifiedAnchorInfo>> = HashMap::new();
    let mut live_status_by_mem: HashMap<String, DriftStatus> = HashMap::new();

    let mut live_verified_count = 0usize;

    for m in &active {
        let mut eff_status = m.state.drift_status;
        let mut mod_entries: Vec<ModifiedAnchorInfo> = Vec::new();

        if eff_status != DriftStatus::Ok
            && eff_status != DriftStatus::UnverifiedTtl
            && root_readable
            && live_verified_count < MAX_LIVE_VERIFY_PER_PLAN
        {
            if let Ok(anchors) = vault.list_memory_anchors(&m.memory.id) {
                if !anchors.is_empty() {
                    let vrep = verify_memory_anchors(root_path, &anchors);
                    live_verified_count += 1;
                    eff_status = vrep.drift_status;
                    mod_entries = vrep.modified_entries;
                }
            }
        }
        live_status_by_mem.insert(m.memory.id.clone(), eff_status);
        if !mod_entries.is_empty() {
            live_modified_by_mem.insert(m.memory.id.clone(), mod_entries.clone());
        }

        // Hard isolation: pinned memories NEVER enter automated Dreaming tasks
        if m.memory.pinned {
            if eff_status != DriftStatus::Ok {
                human_attention.pinned_drifted += 1;
            }
            continue;
        }

        if m.state.pin_proposed_at > 0 {
            human_attention.pin_proposals += 1;
        }

        match eff_status {
            DriftStatus::PathMissing | DriftStatus::SymbolMissing => {
                if !conflict_targets.contains(&m.memory.id)
                    && m.state.drifted_since > 0
                    && m.state.drifted_since < stale_cut
                {
                    resolve_missing.push((
                        m.state.drifted_since,
                        m.memory.id.clone(),
                        DreamTask::ResolveMissingAnchor {
                            memory_id: m.memory.id.clone(),
                            revision: m.memory.revision,
                            title: m.memory.title.clone(),
                            drift_status: eff_status.as_str().to_string(),
                            drifted_since: m.state.drifted_since,
                            paths: m.memory.paths.clone(),
                            symbols: m.memory.symbols.clone(),
                            importance: m.memory.importance,
                        },
                    ));
                }
            }
            DriftStatus::SymbolModified => {
                let mut summaries: Vec<ModifiedAnchorSummary> = mod_entries
                    .iter()
                    .filter(|e| {
                        matches!(
                            e.anchor_kind,
                            ag_mem_types::AnchorKind::SymbolBlock
                                | ag_mem_types::AnchorKind::ConfigKey
                        )
                    })
                    .map(|e| ModifiedAnchorSummary {
                        rel_path: e.rel_path.clone(),
                        symbol_name: e.symbol_name.clone(),
                        anchor_kind: e.anchor_kind.as_str().to_string(),
                        live_hash: e.live_hash.clone(),
                        live_line: e.live_line,
                    })
                    .collect();
                summaries.sort_by(|a, b| {
                    a.rel_path
                        .cmp(&b.rel_path)
                        .then_with(|| a.symbol_name.cmp(&b.symbol_name))
                });
                verify_modified.push((
                    m.state.drifted_since,
                    m.memory.id.clone(),
                    DreamTask::VerifyModifiedAnchor {
                        memory_id: m.memory.id.clone(),
                        revision: m.memory.revision,
                        title: m.memory.title.clone(),
                        drift_status: eff_status.as_str().to_string(),
                        paths: m.memory.paths.clone(),
                        symbols: m.memory.symbols.clone(),
                        modified_anchors: summaries,
                    },
                ));
            }
            DriftStatus::UnverifiedTtl => {
                verify_ttl.push((
                    m.state.drifted_since,
                    m.memory.id.clone(),
                    DreamTask::VerifyUnverifiedTtl {
                        memory_id: m.memory.id.clone(),
                        revision: m.memory.revision,
                        title: m.memory.title.clone(),
                        drifted_since: m.state.drifted_since,
                        summary: clip_utf8_safe(&m.memory.summary, 180),
                    },
                ));
            }
            DriftStatus::Ok | DriftStatus::FileModified => {}
        }

        if alias_tasks.len() < 3 && tokenize_query(&m.memory.search_aliases, &[]).len() < 3 {
            alias_tasks.push(DreamTask::EnrichAliases {
                memory_id: m.memory.id.clone(),
                revision: m.memory.revision,
                kind: m.memory.kind.as_str().to_string(),
                title: m.memory.title.clone(),
                summary: clip_utf8_safe(&m.memory.summary, 180),
                current_aliases: m.memory.search_aliases.clone(),
            });
        }
    }

    resolve_missing.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    verify_modified.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    verify_ttl.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let stale_drift_count = resolve_missing.len();
    let symbol_modified_count = verify_modified.len();
    let unverified_ttl_count = verify_ttl.len();

    let sym_threshold = cfg.gc.symbol_modified_trigger_count.max(1);
    // Offline/empty root cannot verify/reanchor code anchors -> do not trigger code-anchor drift tasks
    let drift_due = if root_readable {
        stale_drift_count >= 1 || symbol_modified_count >= sym_threshold
    } else {
        false
    };
    let periodic_audit_due =
        unverified_ttl_count >= 5 && (now - last_audit_at) >= audit_interval;

    let mut triggerable_tasks: Vec<DreamTask> = Vec::new();
    let mut piggyback_tasks: Vec<DreamTask> = Vec::new();

    if drift_due {
        triggerable_tasks.extend(resolve_missing.into_iter().map(|(_, _, t)| t));
        if symbol_modified_count >= sym_threshold {
            triggerable_tasks.extend(verify_modified.into_iter().map(|(_, _, t)| t));
        } else {
            piggyback_tasks.extend(verify_modified.into_iter().map(|(_, _, t)| t));
        }
    } else {
        piggyback_tasks.extend(verify_modified.into_iter().map(|(_, _, t)| t));
    }

    if periodic_audit_due {
        triggerable_tasks.extend(verify_ttl.into_iter().map(|(_, _, t)| t));
    } else {
        piggyback_tasks.extend(verify_ttl.into_iter().take(2).map(|(_, _, t)| t));
    }

    // Piggyback alias enrichment & low-risk dedup tasks
    piggyback_tasks.extend(alias_tasks);
    if piggyback_tasks.len() < MAX_MAINTENANCE_TASKS {
        if let Ok(rep) = audit_near_duplicates(vault, project_id, 0.85) {
            let mut added_dedup = 0usize;
            for pair in rep.pairs {
                if added_dedup >= 2 {
                    break;
                }
                if pair.cross_kind || pair.similarity < 0.85 {
                    continue;
                }
                let (Ok(Some(a)), Ok(Some(b))) =
                    (vault.get_memory(&pair.id_a), vault.get_memory(&pair.id_b))
                else {
                    continue;
                };
                if a.memory.pinned || b.memory.pinned || a.memory.kind != b.memory.kind {
                    continue;
                }
                let (keep, arch) = if a.memory.importance >= b.memory.importance {
                    (a, b)
                } else {
                    (b, a)
                };
                if arch.memory.importance > 3 {
                    continue;
                }
                piggyback_tasks.push(DreamTask::DedupLowRisk {
                    keep_id: keep.memory.id,
                    archive_id: arch.memory.id,
                    kind: keep.memory.kind.as_str().to_string(),
                    similarity: (pair.similarity * 1000.0).round() / 1000.0,
                    keep_title: keep.memory.title,
                    archive_title: arch.memory.title,
                });
                added_dedup += 1;
            }
        }
    }

    // Content-addressed digest over triggerable tasks (includes live_hash!)
    let gov_work_digest = if triggerable_tasks.is_empty() {
        String::new()
    } else {
        let mut keys: Vec<String> = triggerable_tasks.iter().map(DreamTask::digest_key).collect();
        keys.sort();
        sha256_hex(keys.join("\n").as_bytes())
            .chars()
            .take(16)
            .collect()
    };

    Ok(DreamWorkPlan {
        triggerable_tasks,
        piggyback_tasks,
        human_attention,
        drift_due,
        periodic_audit_due,
        stale_drift_count,
        symbol_modified_count,
        unverified_ttl_count,
        root_readable,
        gov_work_digest,
        live_modified_by_mem,
        live_status_by_mem,
    })
}

/// Select up to `MAX_MAINTENANCE_TASKS` (5) tasks for a Dreaming batch:
/// triggerable tasks first (`ResolveMissingAnchor > VerifyModifiedAnchor > VerifyUnverifiedTtl`),
/// then piggyback tasks (`EnrichAliases`, `DedupLowRisk`, etc.), deduplicated by memory_id.
pub fn select_maintenance_tasks(plan: &DreamWorkPlan) -> Vec<DreamTask> {
    let mut out = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    for t in plan
        .triggerable_tasks
        .iter()
        .chain(plan.piggyback_tasks.iter())
    {
        if out.len() >= MAX_MAINTENANCE_TASKS {
            break;
        }
        let key = format!(
            "{}:{}",
            match t {
                DreamTask::ResolveMissingAnchor { .. } => "missing",
                DreamTask::VerifyModifiedAnchor { .. } => "modified",
                DreamTask::VerifyUnverifiedTtl { .. } => "ttl",
                DreamTask::EnrichAliases { .. } => "alias",
                DreamTask::DedupLowRisk { .. } => "dedup",
            },
            t.memory_id()
        );
        if seen_ids.insert(key) {
            out.push(t.clone());
        }
    }
    out
}

fn read_snippet_around_line(root: &Path, rel_path: &str, center_line: i64) -> Option<(i64, String)> {
    if is_secret_path(rel_path) {
        return None;
    }
    let full = resolve_contained_path(root, rel_path)?;
    let meta = std::fs::symlink_metadata(&full).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    if meta.len() > ag_mem_store::MAX_ANCHOR_FILE_BYTES as u64 {
        return None;
    }
    let content = std::fs::read_to_string(&full).ok()?;
    let target = center_line.max(1) as usize;
    let start_idx = target.saturating_sub(EVIDENCE_CONTEXT_LINES + 1);
    let take_lines = EVIDENCE_CONTEXT_LINES * 2 + 1;
    let lines: Vec<&str> = content.lines().skip(start_idx).take(take_lines).collect();
    if lines.is_empty() {
        return None;
    }
    let raw = lines.join("\n");
    let (safe, _) = redact_secrets(&raw, 700);
    Some((
        target as i64,
        format!("{rel_path}:L{}\n{safe}", start_idx + 1),
    ))
}

/// Build deduplicated compact `code_evidence[]` (`<= 8 KiB`), prioritized as:
/// 1. `ResolveMissingAnchor`
/// 2. `VerifyModifiedAnchor` (using real-time `live_line` ± 12 lines)
/// 3. WAL-hit path drifted memories (ordinary `FileModified` NEVER crowds out higher priorities).
pub fn build_compact_code_evidence(
    vault: &VaultStore,
    project_id: &str,
    root_path: &str,
    plan: &DreamWorkPlan,
    wal_paths: &HashSet<String>,
) -> Vec<CodeEvidenceItem> {
    if !plan.root_readable || root_path.is_empty() {
        return Vec::new();
    }
    let root = Path::new(root_path);
    let mut out: Vec<CodeEvidenceItem> = Vec::new();
    let mut seen_mems: HashSet<String> = HashSet::new();
    let mut used_bytes = 0usize;

    let mut try_push = |m: &MemoryFull, drift_status: DriftStatus, live_hint: Option<(&str, i64)>| {
        if !seen_mems.insert(m.memory.id.clone()) {
            return;
        }
        if used_bytes >= MAX_CODE_EVIDENCE_BYTES {
            return;
        }
        let mut live_line = 1i64;
        let mut snippet = String::new();

        if let Some((rel, line)) = live_hint {
            if let Some((ln, snip)) = read_snippet_around_line(root, rel, line) {
                live_line = ln;
                snippet = snip;
            }
        }
        if snippet.is_empty() {
            if let Ok(anchors) = vault.list_memory_anchors(&m.memory.id) {
                for a in anchors.iter().take(2) {
                    if let Some((ln, snip)) = read_snippet_around_line(root, &a.rel_path, a.line_hint)
                    {
                        live_line = ln;
                        snippet = snip;
                        break;
                    }
                }
            }
        }
        if snippet.is_empty() {
            for rel in m.memory.paths.iter().take(2) {
                if let Some((ln, snip)) = read_snippet_around_line(root, rel, 1) {
                    live_line = ln;
                    snippet = snip;
                    break;
                }
            }
        }

        let item = CodeEvidenceItem {
            memory_id: m.memory.id.clone(),
            revision: m.memory.revision,
            title: m.memory.title.clone(),
            drift_status: drift_status.as_str().to_string(),
            paths: m.memory.paths.clone(),
            symbols: m.memory.symbols.clone(),
            live_line,
            snippet,
        };
        let sz = serde_json::to_string(&item).map(|s| s.len()).unwrap_or(0);
        if used_bytes + sz > MAX_CODE_EVIDENCE_BYTES {
            return;
        }
        used_bytes += sz;
        out.push(item);
    };

    // Priority 1: ResolveMissingAnchor
    for t in plan
        .triggerable_tasks
        .iter()
        .chain(plan.piggyback_tasks.iter())
    {
        if let DreamTask::ResolveMissingAnchor { memory_id, .. } = t {
            if let Ok(Some(m)) = vault.get_memory(memory_id) {
                let ds = plan
                    .live_status_by_mem
                    .get(memory_id)
                    .copied()
                    .unwrap_or(m.state.drift_status);
                try_push(&m, ds, None);
            }
        }
    }

    // Priority 2: VerifyModifiedAnchor (uses real-time live_line!)
    for t in plan
        .triggerable_tasks
        .iter()
        .chain(plan.piggyback_tasks.iter())
    {
        if let DreamTask::VerifyModifiedAnchor {
            memory_id,
            modified_anchors,
            ..
        } = t
        {
            if let Ok(Some(m)) = vault.get_memory(memory_id) {
                let live_hint = modified_anchors
                    .first()
                    .map(|a| (a.rel_path.as_str(), a.live_line))
                    .or_else(|| {
                        plan.live_modified_by_mem
                            .get(memory_id)
                            .and_then(|v| v.first())
                            .map(|a| (a.rel_path.as_str(), a.live_line))
                    });
                try_push(&m, DriftStatus::SymbolModified, live_hint);
            }
        }
    }

    // Priority 3: WAL-hit path drifted memories (actionable drift first, ordinary FileModified last)
    if !wal_paths.is_empty() {
        if let Ok(active) = vault.list_memories_by_status(Some(project_id), MemoryStatus::Active, 300)
        {
            let mut wal_high: Vec<(&MemoryFull, DriftStatus)> = Vec::new();
            let mut wal_file_mod: Vec<&MemoryFull> = Vec::new();
            for m in &active {
                let ds = plan
                    .live_status_by_mem
                    .get(&m.memory.id)
                    .copied()
                    .unwrap_or(m.state.drift_status);
                if ds == DriftStatus::Ok || ds == DriftStatus::UnverifiedTtl {
                    continue;
                }
                let hits_wal = m.memory.paths.iter().any(|mp| {
                    wal_paths
                        .iter()
                        .any(|wp| path_matches_prefix(mp, wp) || path_matches_prefix(wp, mp))
                });
                if !hits_wal {
                    continue;
                }
                if ds == DriftStatus::FileModified {
                    wal_file_mod.push(m);
                } else {
                    wal_high.push((m, ds));
                }
            }
            for (m, ds) in wal_high {
                let live_hint = plan
                    .live_modified_by_mem
                    .get(&m.memory.id)
                    .and_then(|v| v.first())
                    .map(|a| (a.rel_path.as_str(), a.live_line));
                try_push(m, ds, live_hint);
            }
            for m in wal_file_mod {
                try_push(m, DriftStatus::FileModified, None);
            }
        }
    }

    out
}
