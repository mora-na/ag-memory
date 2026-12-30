use super::{MAX_CODE_EVIDENCE_BYTES, MAX_MAINTENANCE_TASKS};
use crate::dedup::audit_near_duplicates;
use ag_mem_store::{
    verify_memory_anchors_cached, AnchorScanCache, ModifiedAnchorInfo, VaultStore,
};
use ag_mem_text::{
    clip_utf8_bytes_safe, clip_utf8_safe, is_secret_path, redact_secrets, redact_secrets_bytes,
    tokenize_query,
};
use ag_mem_types::{
    path_matches_prefix, sha256_hex, AnchorKind, AppResult, Config, DriftStatus, MemoryFull,
    MemoryStatus,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;

const MAX_LIVE_VERIFY_PER_PLAN: usize = 64;
const EVIDENCE_CONTEXT_LINES: usize = 12;
const FULL_BLOCK_MAX_LINES: i64 = 45;
const FULL_SNIPPET_MAX_BYTES: usize = ag_mem_store::COMPACT_SKELETON_MAX_BYTES;

#[derive(Debug, Clone, Copy)]
pub struct PlanWorkOptions {
    pub include_piggyback: bool,
}

impl Default for PlanWorkOptions {
    fn default() -> Self {
        Self {
            include_piggyback: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModifiedAnchorSummary {
    pub rel_path: String,
    pub symbol_name: String,
    pub anchor_kind: String,
    pub live_hash: String,
    pub live_line: i64,
    #[serde(default)]
    pub start_line: i64,
    #[serde(default)]
    pub end_line: i64,
    #[serde(default)]
    pub line_span: i64,
    #[serde(default = "default_omitted")]
    pub evidence_status: String,
}

fn default_omitted() -> String {
    "omitted".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeEvidenceAnchor {
    pub rel_path: String,
    pub symbol_name: String,
    pub anchor_kind: String,
    pub start_line: i64,
    pub end_line: i64,
    pub line_span: i64,
    pub evidence_status: String,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DreamTask {
    ResolveMissingAnchor {
        memory_id: String,
        revision: i64,
        title: String,
        #[serde(default)]
        summary: String,
        #[serde(default)]
        why_context: String,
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
        #[serde(default)]
        summary: String,
        #[serde(default)]
        why_context: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        body: String,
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
        #[serde(default)]
        why_context: String,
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

    pub(crate) fn digest_key(&self) -> String {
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
    #[serde(default = "default_ev_source")]
    pub source: String,
    pub paths: Vec<String>,
    pub symbols: Vec<String>,
    pub live_line: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub snippet: String,
    #[serde(default)]
    pub anchors: Vec<CodeEvidenceAnchor>,
}

fn default_ev_source() -> String {
    "task".to_string()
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
pub fn plan_project_dream_work(
    vault: &VaultStore,
    project_id: &str,
    root_path: &str,
    cfg: &Config,
    last_audit_at: i64,
    now: i64,
) -> AppResult<DreamWorkPlan> {
    let mut cache = AnchorScanCache::new();
    plan_project_dream_work_with_options(
        vault,
        project_id,
        root_path,
        cfg,
        last_audit_at,
        now,
        PlanWorkOptions::default(),
        &mut cache,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn plan_project_dream_work_with_options(
    vault: &VaultStore,
    project_id: &str,
    root_path: &str,
    cfg: &Config,
    last_audit_at: i64,
    now: i64,
    opts: PlanWorkOptions,
    cache: &mut AnchorScanCache,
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
    let mut verify_file_modified: Vec<(i64, String, DreamTask)> = Vec::new();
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
                    let vrep = verify_memory_anchors_cached(root_path, &anchors, cache);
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
                            summary: clip_utf8_safe(&m.memory.summary, 240),
                            why_context: clip_utf8_safe(&m.memory.why_context, 320),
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
                    .filter(|e| e.anchor_kind.is_precise_symbol())
                    .map(|e| {
                        let s_line = e.live_line.max(1);
                        let e_line = e.end_line.max(s_line);
                        ModifiedAnchorSummary {
                            rel_path: e.rel_path.clone(),
                            symbol_name: e.symbol_name.clone(),
                            anchor_kind: e.anchor_kind.as_str().to_string(),
                            live_hash: e.live_hash.clone(),
                            live_line: s_line,
                            start_line: s_line,
                            end_line: e_line,
                            line_span: e_line - s_line + 1,
                            evidence_status: "omitted".to_string(),
                        }
                    })
                    .collect();
                // Skip emitting un-actionable VerifyModifiedAnchor tasks whose live scan was
                // skipped by MAX_LIVE_VERIFY_PER_PLAN (so modified_anchors would be empty).
                if root_readable && summaries.is_empty() {
                    continue;
                }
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
                        summary: clip_utf8_safe(&m.memory.summary, 280),
                        why_context: clip_utf8_safe(&m.memory.why_context, 360),
                        body: clip_utf8_safe(&m.memory.body, 480),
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
                        summary: clip_utf8_safe(&m.memory.summary, 240),
                        why_context: clip_utf8_safe(&m.memory.why_context, 320),
                    },
                ));
            }
            DriftStatus::FileModified => {
                // Give aged FileModified memories a real governance closure path via piggyback review
                // so they do not stay permanently degraded forever.
                if root_readable
                    && !conflict_targets.contains(&m.memory.id)
                    && m.state.drifted_since > 0
                    && m.state.drifted_since < stale_cut
                {
                    verify_file_modified.push((
                        m.state.drifted_since,
                        m.memory.id.clone(),
                        DreamTask::VerifyUnverifiedTtl {
                            memory_id: m.memory.id.clone(),
                            revision: m.memory.revision,
                            title: m.memory.title.clone(),
                            drifted_since: m.state.drifted_since,
                            summary: clip_utf8_safe(&m.memory.summary, 240),
                            why_context: clip_utf8_safe(&m.memory.why_context, 320),
                        },
                    ));
                }
            }
            DriftStatus::Ok => {}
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
    let ttl_threshold = if project_id == ag_mem_types::GLOBAL_PROJECT_ID {
        1
    } else {
        5
    };
    let periodic_audit_due =
        unverified_ttl_count >= ttl_threshold && (now - last_audit_at) >= audit_interval;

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

    if opts.include_piggyback {
        verify_file_modified.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        piggyback_tasks.extend(verify_file_modified.into_iter().take(2).map(|(_, _, t)| t));
        // Piggyback alias enrichment & low-risk dedup tasks
        piggyback_tasks.extend(alias_tasks);
        if piggyback_tasks.len() < MAX_MAINTENANCE_TASKS {
            if let Ok(rep) = audit_near_duplicates(vault, project_id, 0.72) {
                let mut added_dedup = 0usize;
                for pair in rep.pairs {
                    if added_dedup >= 2 {
                        break;
                    }
                    if pair.cross_kind || pair.similarity < 0.72 {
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
                    if arch.memory.importance > 4 {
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

/// Select up to `task_cap` tasks for a Dreaming batch:
/// triggerable tasks first (`ResolveMissingAnchor > VerifyModifiedAnchor > VerifyUnverifiedTtl`),
/// then piggyback tasks (`EnrichAliases`, `DedupLowRisk`, etc.), deduplicated by memory_id.
pub fn select_maintenance_tasks(plan: &DreamWorkPlan) -> Vec<DreamTask> {
    select_maintenance_tasks_with_cap(plan, MAX_MAINTENANCE_TASKS)
}

pub fn select_maintenance_tasks_with_cap(plan: &DreamWorkPlan, task_cap: usize) -> Vec<DreamTask> {
    let cap = task_cap.max(1);
    let mut out = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    for t in plan
        .triggerable_tasks
        .iter()
        .chain(plan.piggyback_tasks.iter())
    {
        if out.len() >= cap {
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

fn read_snippet_around_line(
    cache: &mut AnchorScanCache,
    root: &Path,
    rel_path: &str,
    center_line: i64,
    max_bytes: usize,
) -> Option<(i64, String)> {
    if is_secret_path(rel_path) {
        return None;
    }
    let content = cache.read_source(root, rel_path).ok()?;
    let target = center_line.max(1) as usize;
    let start_idx = target.saturating_sub(EVIDENCE_CONTEXT_LINES + 1);
    let take_lines = EVIDENCE_CONTEXT_LINES * 2 + 1;
    let lines: Vec<&str> = content.lines().skip(start_idx).take(take_lines).collect();
    if lines.is_empty() {
        return None;
    }
    let raw = lines.join("\n");
    let (safe, _) = redact_secrets_bytes(&raw, max_bytes);
    Some((
        target as i64,
        format!("{rel_path}:L{}\n{safe}", start_idx + 1),
    ))
}

fn read_exact_span(
    cache: &mut AnchorScanCache,
    root: &Path,
    rel_path: &str,
    start_line: i64,
    end_line: i64,
    max_bytes: usize,
) -> Option<(String, bool)> {
    if is_secret_path(rel_path) {
        return None;
    }
    let content = cache.read_source(root, rel_path).ok()?;
    let s = start_line.max(1) as usize;
    let e = end_line.max(s as i64) as usize;
    let span_lines = e - s + 1;
    let lines: Vec<&str> = content.lines().skip(s - 1).take(span_lines.min(60)).collect();
    if lines.is_empty() {
        return None;
    }
    let raw = lines.join("\n");
    let header = format!("{rel_path}:L{s}-L{e}\n");
    let body_cap = max_bytes.saturating_sub(header.len());
    if body_cap < 40 {
        return None;
    }
    let (redacted_full, _) = redact_secrets(&raw, 0);
    let is_full = (span_lines as i64) <= FULL_BLOCK_MAX_LINES && redacted_full.len() <= body_cap;
    let safe = clip_utf8_bytes_safe(&redacted_full, body_cap);
    Some((format!("{header}{safe}"), is_full))
}

/// Build deduplicated compact `code_evidence[]` (`<= 8 KiB`), strictly scoped to
/// `selected_tasks` FIRST (no upstream oversampling of unselected tasks!), with all modified
/// anchors exposed and accurate `evidence_status` (`full` | `partial` | `omitted`).
/// Remaining byte budget may opportunistically include `wal_hit` drifted memories.
pub fn build_compact_code_evidence(
    vault: &VaultStore,
    project_id: &str,
    root_path: &str,
    plan: &DreamWorkPlan,
    wal_paths: &HashSet<String>,
) -> Vec<CodeEvidenceItem> {
    let mut cache = AnchorScanCache::new();
    let mut selected = select_maintenance_tasks(plan);
    build_compact_code_evidence_for_tasks(
        vault,
        project_id,
        root_path,
        plan,
        &mut selected,
        wal_paths,
        &mut cache,
    )
}

fn contains_ascii_word_ci(haystack_lower: &str, word_lower: &str) -> bool {
    let bytes = haystack_lower.as_bytes();
    let needle = word_lower.as_bytes();
    if needle.is_empty() || bytes.len() < needle.len() {
        return false;
    }
    let mut from = 0;
    while let Some(rel) = haystack_lower[from..].find(word_lower) {
        let pos = from + rel;
        let left_ok =
            pos == 0 || (!bytes[pos - 1].is_ascii_alphanumeric() && bytes[pos - 1] != b'_');
        let end = pos + needle.len();
        let right_ok =
            end == bytes.len() || (!bytes[end].is_ascii_alphanumeric() && bytes[end] != b'_');
        if left_ok && right_ok {
            return true;
        }
        from = pos + needle.len();
    }
    false
}

/// Returns true when a memory constrains fields, dependency injection, `@Value` config
/// bindings, or any concrete omitted field identifier / `${property}` key that
/// `compact_skeleton_text` summarized out of a large `TypeSignature` skeleton.
fn memory_references_omitted_fields(
    mem: &ag_mem_types::MemoryRecord,
    omitted_field_tokens: &[String],
) -> bool {
    let combined = format!(
        "{}\n{}\n{}\n{}\n{}",
        mem.title, mem.summary, mem.why_context, mem.body, mem.search_aliases
    );
    for cjk in [
        "字段",
        "成员变量",
        "属性注入",
        "依赖注入",
        "注入字段",
        "配置项",
    ] {
        if combined.contains(cjk) {
            return true;
        }
    }
    let lower = combined.to_ascii_lowercase();
    for marker in [
        "@value",
        "@autowired",
        "@resource",
        "@inject",
        "@qualifier",
        "@lazy",
        "${",
    ] {
        if lower.contains(marker) {
            return true;
        }
    }
    if ["field", "fields", "injected", "injection", "autowired"]
        .into_iter()
        .any(|w| contains_ascii_word_ci(&lower, w))
    {
        return true;
    }
    for tok in omitted_field_tokens {
        let tok_lower = tok.to_ascii_lowercase();
        if tok_lower.contains('.') {
            if lower.contains(&tok_lower) {
                return true;
            }
        } else if contains_ascii_word_ci(&lower, &tok_lower) {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
pub fn build_compact_code_evidence_for_tasks(
    vault: &VaultStore,
    project_id: &str,
    root_path: &str,
    plan: &DreamWorkPlan,
    selected_tasks: &mut [DreamTask],
    wal_paths: &HashSet<String>,
    cache: &mut AnchorScanCache,
) -> Vec<CodeEvidenceItem> {
    if !plan.root_readable || root_path.is_empty() {
        return Vec::new();
    }
    let root = Path::new(root_path);
    let mut out: Vec<CodeEvidenceItem> = Vec::new();
    let mut seen_mems: HashSet<String> = HashSet::new();
    let mut used_bytes = 0usize;

    // Priority 1: Selected ResolveMissingAnchor tasks
    for t in selected_tasks.iter() {
        if let DreamTask::ResolveMissingAnchor { memory_id, .. } = t {
            if !seen_mems.insert(memory_id.clone()) || used_bytes >= MAX_CODE_EVIDENCE_BYTES {
                continue;
            }
            let Ok(Some(m)) = vault.get_memory(memory_id) else {
                continue;
            };
            let ds = plan
                .live_status_by_mem
                .get(memory_id)
                .copied()
                .unwrap_or(m.state.drift_status);
            let mut live_line = 1i64;
            let mut snippet = String::new();
            if let Ok(anchors) = vault.list_memory_anchors(&m.memory.id) {
                for a in anchors.iter().take(2) {
                    if let Some((ln, snip)) =
                        read_snippet_around_line(cache, root, &a.rel_path, a.line_hint, 700)
                    {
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
                drift_status: ds.as_str().to_string(),
                source: "task".to_string(),
                paths: m.memory.paths.clone(),
                symbols: m.memory.symbols.clone(),
                live_line,
                snippet,
                anchors: Vec::new(),
            };
            let sz = serde_json::to_string(&item).map(|s| s.len()).unwrap_or(0);
            if used_bytes + sz <= MAX_CODE_EVIDENCE_BYTES {
                used_bytes += sz;
                out.push(item);
            }
        }
    }

    // Priority 2: Selected VerifyModifiedAnchor tasks (ALL modified anchors exposed, not just first!)
    for t in selected_tasks.iter_mut() {
        if let DreamTask::VerifyModifiedAnchor {
            memory_id,
            modified_anchors,
            ..
        } = t
        {
            if !seen_mems.insert(memory_id.clone()) || used_bytes >= MAX_CODE_EVIDENCE_BYTES {
                continue;
            }
            let Ok(Some(m)) = vault.get_memory(memory_id) else {
                continue;
            };
            let live_entries = plan.live_modified_by_mem.get(memory_id);
            let mut ev_anchors: Vec<CodeEvidenceAnchor> = Vec::new();
            let shell = CodeEvidenceItem {
                memory_id: m.memory.id.clone(),
                revision: m.memory.revision,
                title: m.memory.title.clone(),
                drift_status: DriftStatus::SymbolModified.as_str().to_string(),
                source: "task".to_string(),
                paths: m.memory.paths.clone(),
                symbols: m.memory.symbols.clone(),
                live_line: 1,
                snippet: String::new(),
                anchors: Vec::new(),
            };
            let shell_overhead = serde_json::to_string(&shell)
                .map(|s| s.len())
                .unwrap_or(256)
                + 16;
            let remaining = MAX_CODE_EVIDENCE_BYTES
                .saturating_sub(used_bytes)
                .saturating_sub(shell_overhead);

            // Pass 1: Build full-cap candidate snippets and measure EXACT per-anchor JSON metadata
            // and escaped-snippet byte deltas (eliminating magic-number under-reserves and
            // first-anchor greedy starvation).
            struct AnchorCandidate {
                base: CodeEvidenceAnchor,
                raw_snip: String,
                can_be_full: bool,
                meta_sz: usize,
                snip_json_delta: usize,
            }
            let mut candidates: Vec<AnchorCandidate> = Vec::with_capacity(modified_anchors.len());
            for sum in modified_anchors.iter_mut() {
                let s_line = sum.start_line.max(sum.live_line).max(1);
                let e_line = sum.end_line.max(s_line);
                let span = e_line - s_line + 1;
                sum.start_line = s_line;
                sum.end_line = e_line;
                sum.line_span = span;

                let matching_live = live_entries.and_then(|v| {
                    v.iter()
                        .find(|e| e.rel_path == sum.rel_path && e.symbol_name == sum.symbol_name)
                });
                let mut raw_snip = String::new();
                let mut can_be_full = false;

                if sum.anchor_kind == AnchorKind::TypeSignature.as_str() {
                    if let Some(skel) = matching_live.and_then(|e| e.compact_skeleton.as_deref()) {
                        let (redacted_skel, _) = redact_secrets(skel, 0);
                        let header = format!(
                            "{}:L{s_line}-L{e_line} (type_signature)\n",
                            sum.rel_path
                        );
                        let skel_cap = FULL_SNIPPET_MAX_BYTES.saturating_sub(header.len());
                        if skel_cap >= 80 {
                            let safe = clip_utf8_bytes_safe(&redacted_skel, skel_cap);
                            raw_snip = format!("{header}{safe}");
                            let fields_blind_spot = matching_live.is_some_and(|e| {
                                e.skeleton_fields_omitted
                                    && memory_references_omitted_fields(
                                        &m.memory,
                                        &e.omitted_field_tokens,
                                    )
                            });
                            can_be_full = !matching_live.is_some_and(|e| e.skeleton_truncated)
                                && !fields_blind_spot
                                && redacted_skel.len() <= skel_cap
                                && redacted_skel.len() <= FULL_SNIPPET_MAX_BYTES;
                        }
                    }
                }
                if raw_snip.is_empty() {
                    if let Some((block, is_full)) = read_exact_span(
                        cache,
                        root,
                        &sum.rel_path,
                        s_line,
                        e_line,
                        FULL_SNIPPET_MAX_BYTES,
                    ) {
                        raw_snip = block;
                        can_be_full = is_full;
                    }
                }

                let base = CodeEvidenceAnchor {
                    rel_path: sum.rel_path.clone(),
                    symbol_name: sum.symbol_name.clone(),
                    anchor_kind: sum.anchor_kind.clone(),
                    start_line: s_line,
                    end_line: e_line,
                    line_span: span,
                    evidence_status: "omitted".to_string(),
                    snippet: String::new(),
                };
                // `"omitted"` (7 bytes) >= `"partial"` (7 bytes) >= `"full"` (4 bytes), so `meta_sz`
                // is an exact upper bound on the empty-snippet anchor JSON including array comma.
                let meta_sz = serde_json::to_string(&base).map(|s| s.len()).unwrap_or(180) + 1;
                let snip_json_delta = if raw_snip.is_empty() {
                    0
                } else {
                    let probe = CodeEvidenceAnchor {
                        snippet: raw_snip.clone(),
                        ..base.clone()
                    };
                    let full_sz = serde_json::to_string(&probe)
                        .map(|s| s.len())
                        .unwrap_or(meta_sz)
                        + 1;
                    full_sz.saturating_sub(meta_sz)
                };
                candidates.push(AnchorCandidate {
                    base,
                    raw_snip,
                    can_be_full,
                    meta_sz,
                    snip_json_delta,
                });
            }

            // Pass 2: Iterative water-filling + SJF compact-budget degradation over exact
            // serialized JSON bytes.
            let total_meta: usize = candidates.iter().map(|c| c.meta_sz).sum();
            let snip_pool = remaining.saturating_sub(total_meta);
            let needs: Vec<usize> = candidates.iter().map(|c| c.snip_json_delta).collect();
            let alloc = allocate_anchor_snippet_budgets(&needs, snip_pool);

            // Pass 3: Materialize anchors with exact JSON-escaping-safe clipping.
            for ((cand, budget), sum) in candidates
                .into_iter()
                .zip(alloc)
                .zip(modified_anchors.iter_mut())
            {
                let mut anc = cand.base;
                if budget == 0 || cand.raw_snip.is_empty() {
                    anc.evidence_status = "omitted".to_string();
                } else if budget >= cand.snip_json_delta {
                    anc.snippet = cand.raw_snip;
                    anc.evidence_status = if cand.can_be_full {
                        "full".to_string()
                    } else {
                        "partial".to_string()
                    };
                } else {
                    let max_anc_sz = cand.meta_sz + budget;
                    let mut target_raw = cand.raw_snip.len().min(budget);
                    let mut fitted = false;
                    for _ in 0..5 {
                        if target_raw < 64 {
                            break;
                        }
                        anc.snippet = clip_utf8_bytes_safe(&cand.raw_snip, target_raw);
                        anc.evidence_status = "partial".to_string();
                        let asz = serde_json::to_string(&anc).map(|s| s.len()).unwrap_or(0) + 1;
                        if asz <= max_anc_sz {
                            fitted = true;
                            break;
                        }
                        let actual_snip_json = asz.saturating_sub(cand.meta_sz).max(1);
                        let scaled = anc.snippet.len().saturating_mul(budget) / actual_snip_json;
                        target_raw = scaled.min(target_raw.saturating_sub(1)).saturating_sub(4);
                    }
                    if !fitted {
                        anc.snippet.clear();
                        anc.evidence_status = "omitted".to_string();
                    }
                }
                sum.evidence_status = anc.evidence_status.clone();
                ev_anchors.push(anc);
            }

            let first_line = ev_anchors.first().map(|a| a.start_line).unwrap_or(1);
            // Avoid double-serializing `anchors[0].snippet` into outer `CodeEvidenceItem.snippet`
            // (previously doubled payload size and pushed subsequent tasks into `omitted`).
            let item = CodeEvidenceItem {
                memory_id: m.memory.id.clone(),
                revision: m.memory.revision,
                title: m.memory.title.clone(),
                drift_status: DriftStatus::SymbolModified.as_str().to_string(),
                source: "task".to_string(),
                paths: m.memory.paths.clone(),
                symbols: m.memory.symbols.clone(),
                live_line: first_line,
                snippet: String::new(),
                anchors: ev_anchors,
            };
            let sz = serde_json::to_string(&item).map(|s| s.len()).unwrap_or(0);
            if used_bytes + sz <= MAX_CODE_EVIDENCE_BYTES {
                used_bytes += sz;
                out.push(item);
            } else {
                // Did not fit in envelope -> mark all anchors omitted so ledger stays truthful.
                for sum in modified_anchors.iter_mut() {
                    sum.evidence_status = "omitted".to_string();
                }
            }
        }
    }

    // Priority 3: Opportunistic WAL-hit path drifted memories (ordinary FileModified last)
    if !wal_paths.is_empty() && used_bytes < MAX_CODE_EVIDENCE_BYTES {
        if let Ok(active) = vault.list_memories_by_status(Some(project_id), MemoryStatus::Active, 300)
        {
            let mut wal_high: Vec<(&MemoryFull, DriftStatus)> = Vec::new();
            let mut wal_file_mod: Vec<&MemoryFull> = Vec::new();
            for m in &active {
                if seen_mems.contains(&m.memory.id) {
                    continue;
                }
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
            for (m, ds) in wal_high
                .into_iter()
                .chain(wal_file_mod.into_iter().map(|m| (m, DriftStatus::FileModified)))
            {
                if used_bytes >= MAX_CODE_EVIDENCE_BYTES {
                    break;
                }
                if !seen_mems.insert(m.memory.id.clone()) {
                    continue;
                }
                let hint = plan
                    .live_modified_by_mem
                    .get(&m.memory.id)
                    .and_then(|v| v.first())
                    .map(|a| (a.rel_path.as_str(), a.live_line));
                let (live_line, snippet) = match hint {
                    Some((rel, line)) => read_snippet_around_line(cache, root, rel, line, 600)
                        .unwrap_or((line, String::new())),
                    None => (1, String::new()),
                };
                let item = CodeEvidenceItem {
                    memory_id: m.memory.id.clone(),
                    revision: m.memory.revision,
                    title: m.memory.title.clone(),
                    drift_status: ds.as_str().to_string(),
                    source: "wal_hit".to_string(),
                    paths: m.memory.paths.clone(),
                    symbols: m.memory.symbols.clone(),
                    live_line,
                    snippet,
                    anchors: Vec::new(),
                };
                let sz = serde_json::to_string(&item).map(|s| s.len()).unwrap_or(0);
                if used_bytes + sz <= MAX_CODE_EVIDENCE_BYTES {
                    used_bytes += sz;
                    out.push(item);
                }
            }
        }
    }

    out
}

const MIN_PARTIAL_SNIPPET_BYTES: usize = 120;

/// Allocate `snip_pool` bytes across candidate anchor snippet JSON deltas (`needs`):
/// 1. Iterative water-filling when `fair >= MIN_PARTIAL_SNIPPET_BYTES`: anchors with `need <= fair`
///    are satisfied in full so their unused share rolls over to larger anchors.
/// 2. Compact-budget degradation when `fair < MIN_PARTIAL_SNIPPET_BYTES`:
///    - Shortest-Job-First (SJF) full satisfaction: sort unsettled anchors by `(need, idx)` ascending
///      and satisfy every small anchor that fits in full (`need <= snip_pool`), even if `need < 120`
///      (a complete short snippet is `full`, not a truncated partial). If satisfying small anchors
///      lifts `fair >= MIN_PARTIAL_SNIPPET_BYTES` for the remainder, resume water-filling.
///    - Equal partial floor distribution: once no remaining anchor fits in full, distribute
///      `snip_pool` evenly across `k = (snip_pool / MIN_PARTIAL_SNIPPET_BYTES).min(rem)` smallest
///      remaining anchors so one large anchor cannot greedily starve smaller ones.
fn allocate_anchor_snippet_budgets(needs: &[usize], mut snip_pool: usize) -> Vec<usize> {
    let mut alloc = vec![0usize; needs.len()];
    let mut settled: Vec<bool> = needs.iter().map(|&n| n == 0).collect();

    loop {
        let unsettled: Vec<usize> = settled
            .iter()
            .enumerate()
            .filter_map(|(i, &done)| (!done).then_some(i))
            .collect();
        if unsettled.is_empty() || snip_pool == 0 {
            break;
        }
        let fair = snip_pool / unsettled.len();
        if fair < MIN_PARTIAL_SNIPPET_BYTES {
            let mut by_need = unsettled;
            by_need.sort_by_key(|&i| (needs[i], i));

            let mut satisfied_full = false;
            for &i in &by_need {
                let need = needs[i];
                if need <= snip_pool {
                    alloc[i] = need;
                    snip_pool = snip_pool.saturating_sub(need);
                    settled[i] = true;
                    satisfied_full = true;
                } else {
                    break;
                }
            }
            if satisfied_full {
                // Re-evaluate water-filling with the smaller remaining unsettled set.
                continue;
            }

            // No remaining anchor fits in full (`need > snip_pool` for all remaining).
            let max_partial = (snip_pool / MIN_PARTIAL_SNIPPET_BYTES).min(by_need.len());
            if let Some(share) = snip_pool.checked_div(max_partial) {
                let extra = snip_pool % max_partial;
                for (pos, &i) in by_need.iter().take(max_partial).enumerate() {
                    alloc[i] = share + usize::from(pos < extra);
                }
            }
            break;
        }

        let mut satisfied_any = false;
        for &i in &unsettled {
            let need = needs[i];
            if need <= fair {
                alloc[i] = need;
                snip_pool = snip_pool.saturating_sub(need);
                settled[i] = true;
                satisfied_any = true;
            }
        }
        if !satisfied_any {
            let rem_n = unsettled.len();
            let extra = snip_pool % rem_n;
            for (pos, i) in unsettled.into_iter().enumerate() {
                alloc[i] = fair + usize::from(pos < extra);
                settled[i] = true;
            }
            break;
        }
    }

    alloc
}

#[cfg(test)]
mod budget_tests {
    use super::*;

    #[test]
    fn compact_budget_sjf_satisfies_small_full_anchors_before_large_anchor() {
        // Large Anchor 0 (2000B) MUST NOT swallow 300B and starve two 150B full anchors.
        let alloc = allocate_anchor_snippet_budgets(&[2000, 150, 150], 300);
        assert_eq!(alloc, vec![0, 150, 150]);
    }

    #[test]
    fn compact_budget_satisfies_sub_120_complete_anchors_and_resumes_waterfill() {
        // Initially fair = 320 / 3 = 106 < 120; satisfying 40B anchor lifts fair to 280 / 2 = 140 >= 120.
        let alloc = allocate_anchor_snippet_budgets(&[2000, 40, 2000], 320);
        assert_eq!(alloc, vec![140, 40, 140]);
    }

    #[test]
    fn compact_budget_splits_partials_fairly_when_no_anchor_fits_full() {
        // All 3 anchors exceed snip_pool=300; k = 300/120 = 2 anchors each get 150B instead of
        // Anchor 0 greedily taking all 300B and starving Anchor 1 & 2.
        let alloc = allocate_anchor_snippet_budgets(&[2000, 500, 800], 300);
        assert_eq!(alloc, vec![0, 150, 150]);
    }

    #[test]
    fn compact_budget_below_floor_leaves_large_anchors_omitted_but_keeps_tiny_full() {
        assert_eq!(allocate_anchor_snippet_budgets(&[2000, 1500], 119), vec![0, 0]);
        assert_eq!(allocate_anchor_snippet_budgets(&[2000, 80], 119), vec![0, 80]);
    }
}
