use crate::dedup::{audit_near_duplicates, evaluate_pair_similarity};
use crate::drift::run_tier0_sweep;
use crate::ops::{merge_alias_strings, op_archive, op_record_with_options, RecordRequest};
use ag_mem_store::{
    create_backup_v2, evict_old_backups, is_same_live_process, map_sqlite_err,
    normalize_scope_branch, proc_start_us, resolve_contained_path, RuntimeStore, TelemetryStore,
    VaultStore, WorkspacePolicy,
};
use ag_mem_text::{
    build_dedup_sig_blob, clip_utf8_safe, decode_dedup_sig_blob, is_secret_path, redact_secrets,
    scrub_text, tokenize_query, RuleCorpus,
};
use ag_mem_types::{
    now_ts, path_matches_prefix, AppError, AppResult, Config, DataLayout, DriftStatus, ErrorCode,
    GcRunRecord, GcTriggerMode, MemoryKind, MemoryOrigin, MemoryStatus, ProjectRecord, Scope,
    WalEventRecord, GLOBAL_PROJECT_ID, GLOBAL_SLUG,
};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

pub const ENVELOPE_VERSION: u32 = 3;
const MAX_SPAWN_CAPTURE_BYTES: usize = 64 * 1024;
const MAX_NARRATIVE_BUDGET_BYTES: usize = 10 * 1024;
const MAX_NARRATIVE_ITEM_BYTES: usize = 1536;
const MAX_CODE_EVIDENCE_BYTES: usize = 8 * 1024;
const MAX_RELATED_MEMORIES: usize = 12;
const MAX_RELATED_MEMORIES_BYTES: usize = 6 * 1024;
const MAX_SLICE_BYTES: usize = 4 * 1024;
const MAX_SLICE_LINES: usize = 80;
const MAX_SUMMARY_PATHS: usize = 20;
const AUTO_PRUNE_AGE_SEC: i64 = 7200;
const GLOBAL_SWEEP_INTERVAL_SEC: i64 = 6 * 3600;
const PERIODIC_AUDIT_INTERVAL_SEC: i64 = 7 * 86_400;

fn deserialize_aliases_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{SeqAccess, Visitor};
    use std::fmt;

    struct AliasesVisitor;
    impl<'de> Visitor<'de> for AliasesVisitor {
        type Value = String;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("a string or array of strings for search_aliases")
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<String, E> {
            Ok(v.to_string())
        }

        fn visit_string<E: serde::de::Error>(self, v: String) -> Result<String, E> {
            Ok(v)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<String, A::Error> {
            let mut parts: Vec<String> = Vec::new();
            while let Some(item) = seq.next_element::<String>()? {
                let t = item.trim();
                if !t.is_empty() {
                    parts.push(t.to_string());
                }
            }
            Ok(parts.join(", "))
        }

        fn visit_none<E: serde::de::Error>(self) -> Result<String, E> {
            Ok(String::new())
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<String, E> {
            Ok(String::new())
        }
    }

    deserializer.deserialize_any(AliasesVisitor)
}

#[derive(Debug, Clone, Deserialize)]
pub struct CommitUpsertItem {
    pub kind: MemoryKind,
    #[serde(default)]
    pub status: MemoryStatus,
    pub title: String,
    pub summary: String,
    #[serde(default)]
    pub why_context: String,
    #[serde(default)]
    pub body: String,
    #[serde(default, deserialize_with = "deserialize_aliases_string")]
    pub search_aliases: String,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub symbols: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default = "default_imp")]
    pub importance: i64,
    #[serde(default = "default_conf")]
    pub confidence: f64,
    #[serde(default)]
    pub supersedes_id: Option<String>,
    #[serde(default)]
    pub scope_branch: Option<String>,
}

fn default_imp() -> i64 {
    3
}
fn default_conf() -> f64 {
    0.8
}

#[derive(Debug, Clone, Deserialize)]
pub struct AliasPatch {
    pub memory_id: String,
    pub append_aliases: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LowRiskMerge {
    pub keep_id: String,
    pub archive_id: String,
    #[serde(default)]
    pub append_aliases: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileEditSummary {
    pub path: String,
    pub edit_count: usize,
    pub tools: Vec<String>,
    pub first_ts: i64,
    pub last_ts: i64,
    pub sample_snippets: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NarrativeEvent {
    pub id: i64,
    pub event_type: String,
    pub tool_name: String,
    pub target_paths: Vec<String>,
    pub payload_json: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WalSessionDossier {
    pub conversation_id: String,
    pub scope_branch: String,
    pub distill_mode: String,
    pub first_ts: i64,
    pub last_ts: i64,
    pub raw_event_count: usize,
    pub narrative: Vec<NarrativeEvent>,
    pub file_edits_summary: Vec<FileEditSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PreparedBatch {
    pub envelope_version: u32,
    pub lease_id: Option<String>,
    pub project_id: String,
    pub slug: String,
    pub root_path: String,
    pub expires_at: i64,
    pub leased_event_count: usize,
    pub auto_pruned_noise_events: usize,
    pub sessions: Vec<WalSessionDossier>,
    pub related_memories: Vec<serde_json::Value>,
    pub code_evidence: Vec<serde_json::Value>,
    pub maintenance_tasks: Vec<serde_json::Value>,
}

impl PreparedBatch {
    pub fn empty(project_id: &str, slug: &str, root_path: &str, pruned: usize) -> Self {
        Self {
            envelope_version: ENVELOPE_VERSION,
            lease_id: None,
            project_id: project_id.to_string(),
            slug: slug.to_string(),
            root_path: root_path.to_string(),
            expires_at: 0,
            leased_event_count: 0,
            auto_pruned_noise_events: pruned,
            sessions: Vec::new(),
            related_memories: Vec::new(),
            code_evidence: Vec::new(),
            maintenance_tasks: Vec::new(),
        }
    }
}

/// Atomic reclamation of expired OR dead-owner `gc_leases` inside a single vault.
pub fn reclaim_expired_leases(vault: &VaultStore, now: i64) -> AppResult<usize> {
    vault.with_write_tx("reclaim_expired_leases", |v| {
        let mut dead_lease_ids: Vec<String> = Vec::new();
        {
            let mut stmt = v
                .conn()
                .prepare(
                    "SELECT lease_id, owner_pid, proc_start_us FROM gc_leases
                     WHERE status = 'active' AND expires_at > ?1",
                )
                .map_err(|e| map_sqlite_err("reclaim_dead_sel", e))?;
            let rows = stmt
                .query_map([now], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                })
                .map_err(|e| map_sqlite_err("reclaim_dead_q", e))?;
            for row in rows {
                let (lid, owner_pid, start_us) =
                    row.map_err(|e| map_sqlite_err("reclaim_dead_row", e))?;
                if owner_pid > 0 && !is_same_live_process(owner_pid, start_us) {
                    dead_lease_ids.push(lid);
                }
            }
        }

        let mut expired_cnt = v
            .conn()
            .execute(
                "UPDATE gc_leases SET status = 'expired' WHERE status = 'active' AND expires_at <= ?1",
                [now],
            )
            .map_err(|e| map_sqlite_err("reclaim_lease", e))?;

        for lid in dead_lease_ids {
            expired_cnt += v
                .conn()
                .execute(
                    "UPDATE gc_leases SET status = 'expired' WHERE lease_id = ?1 AND status = 'active'",
                    [lid],
                )
                .map_err(|e| map_sqlite_err("reclaim_dead_upd", e))?;
        }

        let released_wal = v
            .conn()
            .execute(
                "UPDATE wal_events SET processed_state = 'pending', lease_id = NULL
                 WHERE processed_state = 'leased'
                   AND (lease_id IS NULL OR lease_id NOT IN (SELECT lease_id FROM gc_leases WHERE status = 'active'))",
                [],
            )
            .map_err(|e| map_sqlite_err("reclaim_wal", e))?;
        Ok(expired_cnt.max(usize::from(released_wal > 0)))
    })
}

fn extract_edit_snippet(ev: &WalEventRecord) -> String {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&ev.payload_json) {
        for key in ["edit_summary", "snippet", "diff", "why"] {
            if let Some(s) = v.get(key).and_then(|x| x.as_str()) {
                let t = s.trim();
                if !t.is_empty() {
                    return clip_utf8_safe(t, 160);
                }
            }
        }
    }
    String::new()
}

fn build_session_dossier(
    conversation_id: String,
    events: &[WalEventRecord],
    default_branch: &str,
    remaining_narrative_budget: &mut usize,
) -> WalSessionDossier {
    let mut first_ts = i64::MAX;
    let mut last_ts = 0i64;
    let mut branches: BTreeSet<String> = BTreeSet::new();
    let mut narrative: Vec<NarrativeEvent> = Vec::new();

    #[derive(Default)]
    struct EditAcc {
        edit_count: usize,
        tools: BTreeSet<String>,
        first_ts: i64,
        last_ts: i64,
        first_snip: String,
        last_snip: String,
    }
    let mut edits: BTreeMap<String, EditAcc> = BTreeMap::new();

    for ev in events {
        first_ts = first_ts.min(ev.created_at);
        last_ts = last_ts.max(ev.created_at);
        branches.insert(normalize_scope_branch(
            Scope::Project,
            Some(&ev.scope_branch),
            &ev.scope_branch,
            default_branch,
        ));
        if ev.event_type == "file_edit" {
            let snip = extract_edit_snippet(ev);
            let paths = if ev.target_paths.is_empty() {
                vec!["(unknown)".to_string()]
            } else {
                ev.target_paths.clone()
            };
            for p in paths {
                let acc = edits.entry(p).or_insert_with(|| EditAcc {
                    first_ts: ev.created_at,
                    ..EditAcc::default()
                });
                acc.edit_count += 1;
                acc.tools.insert(ev.tool_name.clone());
                acc.first_ts = acc.first_ts.min(ev.created_at);
                acc.last_ts = acc.last_ts.max(ev.created_at);
                if !snip.is_empty() {
                    if acc.first_snip.is_empty() {
                        acc.first_snip = snip.clone();
                    } else {
                        acc.last_snip = snip.clone();
                    }
                }
            }
        } else {
            let add_bytes = ev.payload_json.len().min(MAX_NARRATIVE_ITEM_BYTES);
            if add_bytes <= *remaining_narrative_budget || narrative.len() < 2 {
                narrative.push(NarrativeEvent {
                    id: ev.id,
                    event_type: ev.event_type.clone(),
                    tool_name: ev.tool_name.clone(),
                    target_paths: ev.target_paths.clone(),
                    payload_json: clip_utf8_safe(&ev.payload_json, MAX_NARRATIVE_ITEM_BYTES),
                    created_at: ev.created_at,
                });
                *remaining_narrative_budget = remaining_narrative_budget.saturating_sub(add_bytes);
            }
        }
    }

    let mut edit_list: Vec<(String, EditAcc)> = edits.into_iter().collect();
    edit_list.sort_by(|a, b| {
        b.1.edit_count
            .cmp(&a.1.edit_count)
            .then_with(|| b.1.last_ts.cmp(&a.1.last_ts))
    });
    let file_edits_summary: Vec<FileEditSummary> = edit_list
        .into_iter()
        .take(MAX_SUMMARY_PATHS)
        .map(|(path, acc)| {
            let mut sample_snippets = Vec::new();
            if !acc.first_snip.is_empty() {
                sample_snippets.push(acc.first_snip);
            }
            if !acc.last_snip.is_empty() && !sample_snippets.iter().any(|s| s == &acc.last_snip) {
                sample_snippets.push(acc.last_snip);
            }
            FileEditSummary {
                path,
                edit_count: acc.edit_count,
                tools: acc.tools.into_iter().collect(),
                first_ts: acc.first_ts,
                last_ts: acc.last_ts,
                sample_snippets,
            }
        })
        .collect();

    let scope_branch = if branches.len() == 1 {
        branches.into_iter().next().unwrap_or_else(|| "*".to_string())
    } else {
        "*".to_string()
    };
    let distill_mode = if narrative.is_empty() {
        "file_edit_only"
    } else {
        "full"
    }
    .to_string();

    WalSessionDossier {
        conversation_id,
        scope_branch,
        distill_mode,
        first_ts: if first_ts == i64::MAX { 0 } else { first_ts },
        last_ts,
        raw_event_count: events.len(),
        narrative,
        file_edits_summary,
    }
}

fn is_trivial_file_edit_only_noise(events: &[WalEventRecord], now: i64) -> bool {
    if events.is_empty() {
        return false;
    }
    let has_narrative = events.iter().any(|e| e.event_type != "file_edit");
    if has_narrative {
        return false;
    }
    let max_ts = events.iter().map(|e| e.created_at).max().unwrap_or(now);
    if now - max_ts < AUTO_PRUNE_AGE_SEC {
        return false;
    }
    let mut uniq_paths: HashSet<&str> = HashSet::new();
    let mut any_non_empty_snip = false;
    for ev in events {
        for p in &ev.target_paths {
            if !p.trim().is_empty() {
                uniq_paths.insert(p.trim());
            }
        }
        if !extract_edit_snippet(ev).is_empty() {
            any_non_empty_snip = true;
        }
    }
    !any_non_empty_snip || (uniq_paths.len() <= 2 && events.len() <= 3)
}

fn collect_code_evidence(
    vault: &VaultStore,
    project_id: &str,
    root_path: &str,
) -> Vec<serde_json::Value> {
    if root_path.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut used_bytes = 0usize;
    let Ok(active) = vault.list_memories_by_status(Some(project_id), MemoryStatus::Active, 100)
    else {
        return out;
    };
    let root = Path::new(root_path);
    for m in active {
        if !matches!(
            m.state.drift_status,
            DriftStatus::PathMissing
                | DriftStatus::SymbolMissing
                | DriftStatus::SymbolModified
                | DriftStatus::FileModified
        ) {
            continue;
        }
        if used_bytes >= MAX_CODE_EVIDENCE_BYTES {
            break;
        }
        let mut snippet = String::new();
        if let Ok(anchors) = vault.list_memory_anchors(&m.memory.id) {
            for a in anchors.iter().take(2) {
                if is_secret_path(&a.rel_path) {
                    continue;
                }
                if let Some(full) = resolve_contained_path(root, &a.rel_path) {
                    if let Ok(content) = std::fs::read_to_string(&full) {
                        let start = (a.line_hint.max(1) as usize).saturating_sub(3);
                        let lines: Vec<&str> = content.lines().skip(start).take(12).collect();
                        let raw = lines.join("\n");
                        let (safe, _) = redact_secrets(&raw, 600);
                        snippet = format!("{}:L{}\n{}", a.rel_path, start + 1, safe);
                        break;
                    }
                }
            }
        }
        let entry = serde_json::json!({
            "memory_id": m.memory.id,
            "title": m.memory.title,
            "drift_status": m.state.drift_status.as_str(),
            "paths": m.memory.paths,
            "symbols": m.memory.symbols,
            "snippet": snippet,
        });
        let sz = serde_json::to_string(&entry).map(|s| s.len()).unwrap_or(0);
        if used_bytes + sz > MAX_CODE_EVIDENCE_BYTES {
            break;
        }
        used_bytes += sz;
        out.push(entry);
    }
    out
}

fn collect_maintenance_tasks(
    vault: &VaultStore,
    project_id: &str,
    _cfg: &Config,
) -> Vec<serde_json::Value> {
    let mut tasks = Vec::new();
    if let Ok(active) = vault.list_active_memories_for_dream(project_id, 200) {
        for m in active {
            if tasks.len() >= 3 {
                break;
            }
            if m.memory.pinned {
                continue;
            }
            if tokenize_query(&m.memory.search_aliases, &[]).len() < 3 {
                tasks.push(serde_json::json!({
                    "type": "enrich_aliases",
                    "memory_id": m.memory.id,
                    "kind": m.memory.kind.as_str(),
                    "title": m.memory.title,
                    "summary": clip_utf8_safe(&m.memory.summary, 180),
                    "current_aliases": m.memory.search_aliases,
                }));
            }
        }
    }
    if tasks.len() < 3 {
        if let Ok(rep) = audit_near_duplicates(vault, project_id, 0.85) {
            for pair in rep.pairs {
                if tasks.len() >= 3 {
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
                tasks.push(serde_json::json!({
                    "type": "dedup_low_risk",
                    "keep_id": keep.memory.id,
                    "archive_id": arch.memory.id,
                    "kind": keep.memory.kind.as_str(),
                    "similarity": (pair.similarity * 1000.0).round() / 1000.0,
                    "keep_title": keep.memory.title,
                    "archive_title": arch.memory.title,
                }));
            }
        }
    }
    tasks.truncate(3);
    tasks
}

/// Sandboxed read-only code slice reader for Dreaming sub-tasks.
/// Enforces active `lease_id`, containment, non-symlink, secret-path block, `<= 80` lines, `<= 4KB`, and redaction.
pub fn read_code_slice(
    vault: &VaultStore,
    lease_id: &str,
    root_path: &str,
    rel_path: &str,
    start_line: usize,
    max_lines: usize,
) -> AppResult<serde_json::Value> {
    let now = now_ts();
    let active: Option<String> = vault
        .conn()
        .query_row(
            "SELECT project_id FROM gc_leases WHERE lease_id = ?1 AND status = 'active' AND expires_at > ?2",
            params![lease_id, now],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| map_sqlite_err("read_code_slice_lease", e))?;
    if active.is_none() {
        return Err(AppError::coded(
            ErrorCode::InvalidLease,
            format!("read_code_slice requires active unexpired lease_id, got '{lease_id}'"),
        ));
    }

    let clean_rel = rel_path.trim().replace('\\', "/");
    if clean_rel.is_empty() || is_secret_path(&clean_rel) {
        return Err(AppError::coded(
            ErrorCode::SecretBlocked,
            format!("refusing to read restricted or secret path: {clean_rel}"),
        ));
    }
    let root = Path::new(root_path);
    let Some(full) = resolve_contained_path(root, &clean_rel) else {
        return Err(AppError::coded(
            ErrorCode::ForbiddenWorkspace,
            format!("path outside workspace or missing: {clean_rel}"),
        ));
    };
    let meta = std::fs::symlink_metadata(&full)
        .map_err(|e| AppError::invalid(format!("cannot stat {clean_rel}: {e}")))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(AppError::coded(
            ErrorCode::ForbiddenWorkspace,
            format!("refusing symlink or non-regular file: {clean_rel}"),
        ));
    }
    if meta.len() > ag_mem_store::MAX_ANCHOR_FILE_BYTES as u64 {
        return Err(AppError::invalid(format!(
            "file exceeds 1 MiB slice limit: {clean_rel}"
        )));
    }
    let content = std::fs::read_to_string(&full)
        .map_err(|e| AppError::invalid(format!("cannot read {clean_rel}: {e}")))?;

    let sline = start_line.max(1);
    let limit = max_lines.clamp(1, MAX_SLICE_LINES);
    let slice: Vec<&str> = content.lines().skip(sline - 1).take(limit).collect();
    let raw = slice.join("\n");
    let (safe, redacted) = redact_secrets(&raw, MAX_SLICE_BYTES);
    let end_line = sline + slice.len().saturating_sub(1);

    Ok(serde_json::json!({
        "trust": "data-only",
        "rel_path": clean_rel,
        "start_line": sline,
        "end_line": end_line,
        "line_count": slice.len(),
        "redacted": redacted,
        "content": safe,
    }))
}

#[derive(Debug, Clone, Default)]
pub struct PartitionedWal {
    pub trivial_noise: Vec<(String, Vec<WalEventRecord>)>,
    pub hot_in_flight: Vec<(String, Vec<WalEventRecord>)>,
    pub eligible: Vec<(i64, String, Vec<WalEventRecord>)>,
}

pub fn partition_pending_wal_sessions(
    raw_events: Vec<WalEventRecord>,
    cfg: &Config,
    now: i64,
    force_hot: bool,
) -> PartitionedWal {
    let mut groups: BTreeMap<String, Vec<WalEventRecord>> = BTreeMap::new();
    for ev in raw_events {
        groups
            .entry(ev.conversation_id.clone())
            .or_default()
            .push(ev);
    }

    let age_cut = now - cfg.gc.watermark_age_hours.max(1) * 3600;
    let quiesce_cut = now - cfg.gc.quiescence_sec.max(0);
    let mut out = PartitionedWal::default();
    let mut non_noise_pending = 0usize;

    for (cid, evs) in groups {
        if is_trivial_file_edit_only_noise(&evs, now) {
            out.trivial_noise.push((cid, evs));
            continue;
        }
        non_noise_pending += evs.len();
        let min_ts = evs.iter().map(|e| e.created_at).min().unwrap_or(0);
        let max_ts = evs.iter().map(|e| e.created_at).max().unwrap_or(0);
        let has_stop = evs.iter().any(|e| e.event_type == "turn_stop");
        let is_hot = !force_hot
            && cfg.gc.quiescence_sec > 0
            && !has_stop
            && max_ts > quiesce_cut
            && min_ts > age_cut;
        if is_hot {
            out.hot_in_flight.push((cid, evs));
        } else {
            out.eligible.push((min_ts, cid, evs));
        }
    }

    out.eligible.sort_by_key(|(min_ts, _, _)| *min_ts);
    if out.eligible.is_empty()
        && !out.hot_in_flight.is_empty()
        && (force_hot || non_noise_pending >= cfg.gc.watermark_count.saturating_mul(2))
    {
        let drained = std::mem::take(&mut out.hot_in_flight);
        for (cid, evs) in drained {
            let min_ts = evs.iter().map(|e| e.created_at).min().unwrap_or(0);
            out.eligible.push((min_ts, cid, evs));
        }
        out.eligible.sort_by_key(|(min_ts, _, _)| *min_ts);
    }
    out
}

fn compute_session_signal_score(evs: &[WalEventRecord]) -> (f64, bool, i64) {
    let mut score = 0.0f64;
    let mut has_stop = false;
    let mut has_meaningful = false;
    let mut max_ts = 0i64;
    let mut file_edit_pts: HashMap<String, f64> = HashMap::new();

    for ev in evs {
        max_ts = max_ts.max(ev.created_at);
        match ev.event_type.as_str() {
            "plan_why" => {
                score += 6.0;
                has_meaningful = true;
            }
            "cmd_fix" => {
                score += 5.0;
                has_meaningful = true;
            }
            "turn_stop" => {
                score += 4.0;
                has_stop = true;
            }
            "cmd_fail" => {
                score += 3.0;
                has_meaningful = true;
            }
            "user_why" => {
                score += 3.0;
                has_meaningful = true;
            }
            "research_conclusion" => {
                score += 0.6;
                has_meaningful = true;
            }
            "file_edit" => {
                let paths = if ev.target_paths.is_empty() {
                    vec!["(unknown)".to_string()]
                } else {
                    ev.target_paths.clone()
                };
                for p in paths {
                    let cur = file_edit_pts.entry(p).or_insert(0.0);
                    if *cur < 3.0 {
                        *cur += 1.0;
                        score += 1.0;
                    }
                }
            }
            _ => {
                score += 1.0;
            }
        }
    }
    (score, has_stop && has_meaningful, max_ts)
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ProjectReadiness {
    pub project_id: String,
    pub slug: String,
    pub pending_total: usize,
    pub trivial_noise_count: usize,
    pub hot_in_flight_sessions: usize,
    pub eligible_sessions: usize,
    pub eligible_wal_count: usize,
    pub signal_score: f64,
    pub completed_sessions: i64,
    pub oldest_eligible_ts: i64,
    pub oldest_completed_age_sec: i64,
    pub wal_due: bool,
    pub drift_due: bool,
    pub periodic_audit_due: bool,
    pub stale_drift_count: usize,
    pub conflict_count: usize,
    pub symbol_modified_count: usize,
    pub unverified_ttl_count: usize,
    pub is_due: bool,
    pub reason: String,
}

fn load_pending_wal_events(
    vault: &VaultStore,
    project_id: &str,
    limit: i64,
) -> AppResult<Vec<WalEventRecord>> {
    let mut stmt = vault
        .conn()
        .prepare(
            "SELECT id, project_id, conversation_id, scope_branch, event_type, tool_name,
                    target_paths_json, payload_json, processed_state, lease_id, created_at
             FROM wal_events
             WHERE project_id = ?1 AND processed_state = 'pending'
             ORDER BY created_at ASC, id ASC
             LIMIT ?2",
        )
        .map_err(|e| map_sqlite_err("prep_batch_sel", e))?;
    let rows = stmt
        .query_map(params![project_id, limit], |r| {
            let pj: String = r.get(6)?;
            Ok(WalEventRecord {
                id: r.get(0)?,
                project_id: r.get(1)?,
                conversation_id: r.get(2)?,
                scope_branch: r.get(3)?,
                event_type: r.get(4)?,
                tool_name: r.get(5)?,
                target_paths: serde_json::from_str(&pj).unwrap_or_default(),
                payload_json: r.get(7)?,
                processed_state: r.get(8)?,
                lease_id: r.get(9)?,
                created_at: r.get(10)?,
            })
        })
        .map_err(|e| map_sqlite_err("prep_batch_rows", e))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| map_sqlite_err("prep_batch_row", e))?);
    }
    Ok(out)
}

fn count_dream_governance_signals(
    vault: &VaultStore,
    project_id: &str,
    cfg: &Config,
    now: i64,
) -> (usize, usize, usize, usize) {
    let stale_cut = now - cfg.drift.auto_archive_days.max(1) * 86_400;
    let stale_drift: i64 = vault
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM memories m JOIN memory_state s ON s.memory_id = m.id
             WHERE m.project_id = ?1 AND m.status = 'active'
               AND s.drift_status IN ('path_missing', 'symbol_missing')
               AND s.drifted_since > 0 AND s.drifted_since < ?2",
            params![project_id, stale_cut],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let conflicts: i64 = vault
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE project_id = ?1 AND status = 'conflict'",
            [project_id],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let sym_mod: i64 = vault
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM memories m JOIN memory_state s ON s.memory_id = m.id
             WHERE m.project_id = ?1 AND m.status = 'active' AND s.drift_status = 'symbol_modified'",
            [project_id],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let unverified_ttl: i64 = vault
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM memories m JOIN memory_state s ON s.memory_id = m.id
             WHERE m.project_id = ?1 AND m.status = 'active' AND s.drift_status = 'unverified_ttl'",
            [project_id],
            |r| r.get(0),
        )
        .unwrap_or(0);
    (
        stale_drift as usize,
        conflicts as usize,
        sym_mod as usize,
        unverified_ttl as usize,
    )
}

/// 3-way independent Dreaming readiness:
/// `wal_due || drift_due || periodic_audit_due`.
pub fn evaluate_project_readiness(
    vault: &VaultStore,
    project_id: &str,
    slug: &str,
    cfg: &Config,
    trigger_mode: GcTriggerMode,
    force_hot: bool,
    now: i64,
) -> AppResult<(ProjectReadiness, PartitionedWal)> {
    evaluate_project_readiness_with_last_gc(
        vault,
        project_id,
        slug,
        cfg,
        trigger_mode,
        force_hot,
        now,
        0,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_project_readiness_with_last_gc(
    vault: &VaultStore,
    project_id: &str,
    slug: &str,
    cfg: &Config,
    trigger_mode: GcTriggerMode,
    force_hot: bool,
    now: i64,
    last_gc_at: i64,
) -> AppResult<(ProjectReadiness, PartitionedWal)> {
    let raw = load_pending_wal_events(vault, project_id, 1000)?;
    let pending_total = raw.len();
    let part = partition_pending_wal_sessions(raw, cfg, now, force_hot);
    let trivial_noise_count: usize = part.trivial_noise.iter().map(|(_, e)| e.len()).sum();
    let eligible_wal_count: usize = part.eligible.iter().map(|(_, _, e)| e.len()).sum();
    let mut signal_score = 0.0f64;
    let mut completed_sessions = 0i64;
    let mut oldest_eligible_ts = 0i64;
    let mut oldest_completed_ts = 0i64;

    for (min_ts, _, evs) in &part.eligible {
        if oldest_eligible_ts == 0 || *min_ts < oldest_eligible_ts {
            oldest_eligible_ts = *min_ts;
        }
        let (sc, is_completed, sess_max_ts) = compute_session_signal_score(evs);
        signal_score += sc;
        if is_completed {
            completed_sessions += 1;
            if oldest_completed_ts == 0 || sess_max_ts < oldest_completed_ts {
                oldest_completed_ts = sess_max_ts;
            }
        }
    }
    let oldest_completed_age_sec = if oldest_completed_ts > 0 {
        (now - oldest_completed_ts).max(0)
    } else {
        0
    };
    let age_cut = now - cfg.gc.watermark_age_hours.max(1) * 3600;

    let (stale_drift_count, conflict_count, symbol_modified_count, unverified_ttl_count) =
        count_dream_governance_signals(vault, project_id, cfg, now);

    let wal_due = !part.eligible.is_empty()
        && (trigger_mode == GcTriggerMode::Manual
            || signal_score >= cfg.gc.watermark_signal_score
            || (completed_sessions >= 1
                && oldest_completed_age_sec >= cfg.gc.completed_session_age_sec)
            || eligible_wal_count >= cfg.gc.watermark_count
            || (oldest_eligible_ts > 0 && oldest_eligible_ts <= age_cut));
    let drift_due = stale_drift_count >= 1 || conflict_count >= 1 || symbol_modified_count >= 3;
    let periodic_audit_due =
        (now - last_gc_at) >= PERIODIC_AUDIT_INTERVAL_SEC && unverified_ttl_count >= 5;

    let (is_due, reason) = if wal_due {
        if trigger_mode == GcTriggerMode::Manual {
            (true, "manual_trigger".to_string())
        } else if signal_score >= cfg.gc.watermark_signal_score {
            (true, "signal_watermark".to_string())
        } else if completed_sessions >= 1
            && oldest_completed_age_sec >= cfg.gc.completed_session_age_sec
        {
            (true, "completed_session_age".to_string())
        } else if eligible_wal_count >= cfg.gc.watermark_count {
            (true, "count_watermark".to_string())
        } else {
            (true, "age_watermark".to_string())
        }
    } else if drift_due {
        (true, "drift_due".to_string())
    } else if periodic_audit_due {
        (true, "periodic_audit".to_string())
    } else if !part.hot_in_flight.is_empty() {
        (false, "quiescent_deferred".to_string())
    } else if trivial_noise_count > 0 {
        (false, "trivial_noise_only".to_string())
    } else if part.eligible.is_empty() {
        (false, "no_pending_wal".to_string())
    } else {
        (false, "below_watermark".to_string())
    };

    let readiness = ProjectReadiness {
        project_id: project_id.to_string(),
        slug: slug.to_string(),
        pending_total,
        trivial_noise_count,
        hot_in_flight_sessions: part.hot_in_flight.len(),
        eligible_sessions: part.eligible.len(),
        eligible_wal_count,
        signal_score: (signal_score * 100.0).round() / 100.0,
        completed_sessions,
        oldest_eligible_ts,
        oldest_completed_age_sec,
        wal_due,
        drift_due,
        periodic_audit_due,
        stale_drift_count,
        conflict_count,
        symbol_modified_count,
        unverified_ttl_count,
        is_due,
        reason,
    };
    Ok((readiness, part))
}

fn prune_noise_sessions_in_tx(
    v: &VaultStore,
    project_id: &str,
    noise: &[(String, Vec<WalEventRecord>)],
    now: i64,
) -> AppResult<usize> {
    let mut pruned_count = 0usize;
    if noise.is_empty() {
        return Ok(0);
    }
    let mut upd = v
        .conn()
        .prepare("UPDATE wal_events SET processed_state = 'pruned', lease_id = NULL WHERE id = ?1")
        .map_err(|e| map_sqlite_err("prep_prune_prep", e))?;
    for (cid, evs) in noise {
        for ev in evs {
            upd.execute([ev.id])
                .map_err(|e| map_sqlite_err("prep_prune_exec", e))?;
        }
        pruned_count += evs.len();
        let br = evs
            .last()
            .map(|e| e.scope_branch.clone())
            .unwrap_or_else(|| "*".to_string());
        let _ = v.recompute_wal_episode_in_tx(project_id, cid, &br, false, false, now);
    }
    Ok(pruned_count)
}

/// Prepare a Dreaming lease (`prepare_dream` / `gc_prepare_batch`).
/// Returns `PreparedBatch` including inline `code_evidence <= 16 KB`.
pub fn gc_prepare_batch(
    vault: &VaultStore,
    project_id: &str,
    slug: &str,
    root_path: &str,
    model_tier: &str,
    limit: usize,
    cfg: &Config,
) -> AppResult<PreparedBatch> {
    let now = now_ts();
    let _ = reclaim_expired_leases(vault, now)?;

    let raw_cap = limit
        .clamp(1, cfg.gc.max_raw_events_per_lease.max(40))
        .min(500);
    let lease_id = format!("L-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let expires_at = now + cfg.gc.lease_ttl_sec.max(60);
    let pid = std::process::id() as i64;
    let start_us = proc_start_us(std::process::id() as i32).unwrap_or(0);

    let (stale, conflicts, sym_mod, unv_ttl) =
        count_dream_governance_signals(vault, project_id, cfg, now);
    let has_governance_work = stale >= 1 || conflicts >= 1 || sym_mod >= 3 || unv_ttl >= 5;

    let (leased_events, auto_pruned, issued_lease) = vault.with_write_tx("gc_prepare_batch", |v| {
        let fetch_cap = (raw_cap * 4).clamp(raw_cap, 1000) as i64;
        let raw_events = load_pending_wal_events(v, project_id, fetch_cap)?;
        let part = partition_pending_wal_sessions(raw_events, cfg, now, false);
        let pruned_count = prune_noise_sessions_in_tx(v, project_id, &part.trivial_noise, now)?;

        if part.eligible.is_empty() && !has_governance_work {
            return Ok((Vec::new(), pruned_count, false));
        }

        let mut selected: Vec<WalEventRecord> = Vec::new();
        let mut session_count = 0usize;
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

        let event_ids: Vec<i64> = selected.iter().map(|e| e.id).collect();
        let eids_json = serde_json::to_string(&event_ids)?;
        v.conn()
            .execute(
                "INSERT INTO gc_leases(lease_id, project_id, owner_pid, proc_start_us, model_tier, event_ids_json, status, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'active', ?7, ?8)",
                params![lease_id, project_id, pid, start_us, model_tier, eids_json, now, expires_at],
            )
            .map_err(|e| map_sqlite_err("prep_batch_ins_lease", e))?;

        if !selected.is_empty() {
            let mut upd = v
                .conn()
                .prepare("UPDATE wal_events SET processed_state = 'leased', lease_id = ?1 WHERE id = ?2")
                .map_err(|e| map_sqlite_err("prep_batch_upd_prep", e))?;
            for ev in &mut selected {
                upd.execute(params![lease_id, ev.id])
                    .map_err(|e| map_sqlite_err("prep_batch_upd_exec", e))?;
                ev.processed_state = "leased".to_string();
                ev.lease_id = Some(lease_id.clone());
            }
        }
        Ok((selected, pruned_count, true))
    })?;

    if !issued_lease {
        return Ok(PreparedBatch::empty(
            project_id,
            slug,
            root_path,
            auto_pruned,
        ));
    }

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

    let code_evidence = collect_code_evidence(vault, project_id, root_path);
    let maintenance_tasks = collect_maintenance_tasks(vault, project_id, cfg);

    Ok(PreparedBatch {
        envelope_version: ENVELOPE_VERSION,
        lease_id: Some(lease_id),
        project_id: project_id.to_string(),
        slug: slug.to_string(),
        root_path: root_path.to_string(),
        expires_at,
        leased_event_count: leased_events.len(),
        auto_pruned_noise_events: auto_pruned,
        sessions,
        related_memories,
        code_evidence,
        maintenance_tasks,
    })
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

/// Commit a Dreaming lease (`commit_dream` / `gc_commit_batch`) with hard quality & scope gates.
#[allow(clippy::too_many_arguments)]
pub fn gc_commit_batch(
    vault: &VaultStore,
    runtime: Option<&RuntimeStore>,
    lease_id: &str,
    root_path: &str,
    default_branch: &str,
    upserts: &[CommitUpsertItem],
    archive_ids: &[String],
    alias_patches: &[AliasPatch],
    low_risk_merges: &[LowRiskMerge],
    cfg: &Config,
) -> AppResult<serde_json::Value> {
    let now = now_ts();
    for aid in archive_ids {
        let t = aid.trim();
        if !t.starts_with("M-") {
            return Err(AppError::coded(
                ErrorCode::InvalidArchiveId,
                format!(
                    "archive_ids accepts ONLY formal M-* memory IDs, got '{t}'"
                ),
            ));
        }
    }
    for item in upserts {
        if !matches!(item.status, MemoryStatus::Active | MemoryStatus::Conflict) {
            return Err(AppError::invalid(format!(
                "commit_dream upsert accepts only status='active' or 'conflict', got '{}'",
                item.status.as_str()
            )));
        }
    }

    let slug = Path::new(root_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let rule_corpus = if !root_path.is_empty() {
        Some(RuleCorpus::load_default(Some(Path::new(root_path))))
    } else {
        Some(RuleCorpus::load_default(None))
    };

    struct CommitBatchTxOut {
        project_id: String,
        written_ids: Vec<String>,
        rejected_items: Vec<serde_json::Value>,
        archived: Vec<String>,
        patched_aliases: Vec<String>,
        merged_low_risk: Vec<String>,
        warnings: Vec<String>,
        distilled_count: usize,
    }

    let out = vault.with_write_tx("gc_commit_batch", |v| {
        let lease_row: Option<(String, String, i64)> = v
            .conn()
            .query_row(
                "SELECT project_id, status, expires_at FROM gc_leases WHERE lease_id = ?1",
                [lease_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| map_sqlite_err("commit_lease_sel", e))?;

        let (project_id, status, expires_at) = lease_row.ok_or_else(|| {
            AppError::coded(
                ErrorCode::InvalidLease,
                format!("unknown lease_id: {lease_id}"),
            )
        })?;
        if status != "active" {
            return Err(AppError::coded(
                ErrorCode::InvalidLease,
                format!("lease {lease_id} is not active (status={status})"),
            ));
        }
        if expires_at <= now {
            return Err(AppError::coded(
                ErrorCode::InvalidLease,
                format!("lease {lease_id} has expired"),
            ));
        }

        let mut cstmt = v
            .conn()
            .prepare(
                "SELECT DISTINCT conversation_id, scope_branch FROM wal_events WHERE lease_id = ?1",
            )
            .map_err(|e| map_sqlite_err("commit_convs_prep", e))?;
        let conv_rows = cstmt
            .query_map([lease_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| map_sqlite_err("commit_convs_q", e))?;
        let mut convs: Vec<(String, String)> = Vec::new();
        let mut distinct_branches: BTreeSet<String> = BTreeSet::new();
        for row in conv_rows {
            let (cid, br) = row.map_err(|e| map_sqlite_err("commit_convs_row", e))?;
            let norm_b = normalize_scope_branch(Scope::Project, Some(&br), &br, default_branch);
            distinct_branches.insert(norm_b);
            convs.push((cid, br));
        }
        let inferred_branch = if distinct_branches.len() == 1 {
            distinct_branches
                .into_iter()
                .next()
                .unwrap_or_else(|| "*".to_string())
        } else {
            "*".to_string()
        };

        let mut written_ids = Vec::new();
        let mut rejected_items = Vec::new();
        let mut warnings = Vec::new();

        for item in upserts {
            let effective_branch = normalize_scope_branch(
                Scope::Project,
                item.scope_branch.as_deref(),
                &inferred_branch,
                default_branch,
            );
            let req = RecordRequest {
                scope: Scope::Project,
                kind: item.kind,
                status: item.status,
                pinned: false,
                origin: MemoryOrigin::GcFlash,
                title: item.title.clone(),
                summary: item.summary.clone(),
                why_context: item.why_context.clone(),
                body: item.body.clone(),
                search_aliases: item.search_aliases.clone(),
                paths: item.paths.clone(),
                symbols: item.symbols.clone(),
                tags: item.tags.clone(),
                importance: item.importance,
                confidence: item.confidence,
                supersedes_id: item.supersedes_id.clone(),
                scope_branch: Some(effective_branch),
                ..RecordRequest::default()
            };
            let rec_out = op_record_with_options(
                v,
                &project_id,
                root_path,
                slug,
                default_branch,
                &req,
                cfg,
                rule_corpus.as_ref(),
                true, // strict_dream!
            )?;
            if rec_out.action == "rejected" {
                let code = rec_out
                    .reject_code
                    .unwrap_or_else(|| "REJECTED".to_string());
                rejected_items.push(serde_json::json!({
                    "title": item.title,
                    "code": code,
                    "warnings": rec_out.warnings,
                }));
                continue;
            }
            if !rec_out.memory_id.is_empty() {
                written_ids.push(rec_out.memory_id.clone());
                for w in rec_out.warnings {
                    warnings.push(format!("{}: {w}", rec_out.memory_id));
                }
            }
        }

        let mut archived = Vec::new();
        for aid in archive_ids {
            op_archive(v, &project_id, aid.trim())?;
            archived.push(aid.trim().to_string());
        }

        let mut patched_aliases = Vec::new();
        for ap in alias_patches {
            let mid = ap.memory_id.trim();
            let add = ap.append_aliases.trim();
            if mid.is_empty() || add.is_empty() {
                continue;
            }
            if cfg.security.scrubbing_enabled && ag_mem_text::contains_secret(add) {
                return Err(AppError::coded(
                    ErrorCode::SecretBlocked,
                    format!("refusing secret in alias_patch for {mid}"),
                ));
            }
            let Some(m) = v.get_memory(mid)? else {
                warnings.push(format!("ALIAS_PATCH_SKIPPED_MISSING:{mid}"));
                continue;
            };
            if m.memory.project_id != project_id
                || m.memory.pinned
                || m.memory.status != MemoryStatus::Active
            {
                warnings.push(format!("ALIAS_PATCH_REJECTED_GUARD:{mid}"));
                continue;
            }
            let merged = merge_alias_strings(&m.memory.search_aliases, add);
            v.conn()
                .execute(
                    "UPDATE memories SET search_aliases = ?1, revision = revision + 1, updated_at = ?2 WHERE id = ?3 AND pinned = 0",
                    params![merged, now, mid],
                )
                .map_err(|e| map_sqlite_err("gc_alias_patch", e))?;
            v.upsert_search_index_row(
                m.memory.doc_id,
                &m.memory.id,
                &m.memory.title,
                &m.memory.summary,
                &m.memory.why_context,
                &m.memory.body,
                &merged,
                &m.memory.paths,
                &m.memory.symbols,
                &m.memory.tags,
            )?;
            patched_aliases.push(mid.to_string());
        }

        let mut merged_low_risk = Vec::new();
        for lm in low_risk_merges {
            let kid = lm.keep_id.trim();
            let aid = lm.archive_id.trim();
            if kid.is_empty() || aid.is_empty() || kid == aid {
                warnings.push(format!("LOW_RISK_MERGE_REJECTED_IDS:{kid}/{aid}"));
                continue;
            }
            let (Some(keep), Some(arch)) = (v.get_memory(kid)?, v.get_memory(aid)?) else {
                warnings.push(format!("LOW_RISK_MERGE_REJECTED_MISSING:{kid}/{aid}"));
                continue;
            };
            if keep.memory.project_id != project_id
                || arch.memory.project_id != project_id
                || keep.memory.status != MemoryStatus::Active
                || arch.memory.status != MemoryStatus::Active
                || keep.memory.pinned
                || arch.memory.pinned
                || keep.memory.kind != arch.memory.kind
                || arch.memory.importance > 3
            {
                warnings.push(format!("LOW_RISK_MERGE_REJECTED_GUARD:{kid}/{aid}"));
                continue;
            }
            let sig_k = decode_dedup_sig_blob(&build_dedup_sig_blob(
                &keep.memory.title,
                &keep.memory.summary,
                &keep.memory.symbols,
                &keep.memory.paths,
            ));
            let sig_a = decode_dedup_sig_blob(&build_dedup_sig_blob(
                &arch.memory.title,
                &arch.memory.summary,
                &arch.memory.symbols,
                &arch.memory.paths,
            ));
            let sim_ok = evaluate_pair_similarity(
                keep.memory.kind,
                false,
                &keep.memory.body,
                &sig_k,
                arch.memory.kind,
                false,
                &arch.memory.body,
                &sig_a,
                true,
                true,
                0.85,
                0.85,
            )
            .is_some();
            if !sim_ok {
                warnings.push(format!("LOW_RISK_MERGE_REJECTED_SIM:{kid}/{aid}"));
                continue;
            }
            if !lm.append_aliases.trim().is_empty()
                && cfg.security.scrubbing_enabled
                && ag_mem_text::contains_secret(&lm.append_aliases)
            {
                return Err(AppError::coded(
                    ErrorCode::SecretBlocked,
                    format!("refusing secret in low_risk_merge aliases for {kid}"),
                ));
            }
            let merged_aliases = merge_alias_strings(
                &merge_alias_strings(&keep.memory.search_aliases, &arch.memory.search_aliases),
                &lm.append_aliases,
            );
            v.conn()
                .execute(
                    "UPDATE memories SET search_aliases = ?1, revision = revision + 1, updated_at = ?2 WHERE id = ?3 AND pinned = 0",
                    params![merged_aliases, now, kid],
                )
                .map_err(|e| map_sqlite_err("gc_low_risk_keep_upd", e))?;
            v.upsert_search_index_row(
                keep.memory.doc_id,
                &keep.memory.id,
                &keep.memory.title,
                &keep.memory.summary,
                &keep.memory.why_context,
                &keep.memory.body,
                &merged_aliases,
                &keep.memory.paths,
                &keep.memory.symbols,
                &keep.memory.tags,
            )?;
            op_archive(v, &project_id, aid)?;
            merged_low_risk.push(format!("{kid}<-{aid}"));
        }

        let distilled = v
            .conn()
            .execute(
                "UPDATE wal_events SET processed_state = 'distilled' WHERE lease_id = ?1 AND processed_state = 'leased'",
                [lease_id],
            )
            .map_err(|e| map_sqlite_err("commit_wal_upd", e))?;
        v.conn()
            .execute(
                "UPDATE gc_leases SET status = 'committed' WHERE lease_id = ?1",
                [lease_id],
            )
            .map_err(|e| map_sqlite_err("commit_lease_upd", e))?;

        for (cid, br) in convs {
            let _ = v.recompute_wal_episode_in_tx(&project_id, &cid, &br, false, false, now);
        }
        Ok(CommitBatchTxOut {
            project_id,
            written_ids,
            rejected_items,
            archived,
            patched_aliases,
            merged_low_risk,
            warnings,
            distilled_count: distilled,
        })
    })?;

    let (pending_wal_remaining, oldest_pending) = vault.pending_wal_stats(&out.project_id)?;
    let remaining_raw = load_pending_wal_events(vault, &out.project_id, 1000)?;
    let remaining_part = partition_pending_wal_sessions(remaining_raw, cfg, now, false);
    let eligible_sessions_remaining = remaining_part.eligible.len();
    let eligible_pending_wal_remaining: usize = remaining_part
        .eligible
        .iter()
        .map(|(_, _, evs)| evs.len())
        .sum();
    let has_more_batches = eligible_sessions_remaining > 0;
    if let Some(rt) = runtime {
        let _ = rt.update_project_pending_stats(
            &out.project_id,
            pending_wal_remaining,
            oldest_pending,
            now,
        );
    }

    Ok(serde_json::json!({
        "lease_id": lease_id,
        "distilled_events": out.distilled_count,
        "pending_wal_remaining": pending_wal_remaining,
        "eligible_pending_wal_remaining": eligible_pending_wal_remaining,
        "eligible_sessions_remaining": eligible_sessions_remaining,
        "has_more_batches": has_more_batches,
        "written_ids": out.written_ids,
        "rejected_items": out.rejected_items,
        "archived_ids": out.archived,
        "patched_aliases": out.patched_aliases,
        "merged_low_risk": out.merged_low_risk,
        "warnings": out.warnings,
    }))
}

pub fn pick_due_project_for_gc(
    layout: &DataLayout,
    cfg: &Config,
    now: i64,
    require_watermark: bool,
    policy: &WorkspacePolicy,
) -> AppResult<Option<ProjectRecord>> {
    let Some(rt) = RuntimeStore::open_ro(&layout.runtime_db())? else {
        return Ok(None);
    };
    let age_cut = now - cfg.gc.watermark_age_hours.max(1) * 3600;
    let mut candidates: Vec<(i64, i64, i64, ProjectRecord)> = Vec::new();

    for p in rt.list_projects()? {
        if !policy.allows_path(&p.root_path) {
            continue;
        }
        let pst = rt.get_gc_state(&p.project_id)?;
        if pst.next_retry_at > now || pst.dispatch_state == "dispatched" {
            continue;
        }
        if p.pending_wal_count <= 0 {
            continue;
        }
        if require_watermark {
            let due = (p.pending_wal_count as usize) >= cfg.gc.watermark_count
                || (p.oldest_pending_ts > 0 && p.oldest_pending_ts <= age_cut);
            if !due {
                continue;
            }
        }
        candidates.push((p.oldest_pending_ts, pst.last_gc_at, -p.pending_wal_count, p));
    }

    candidates.sort_by_key(|(oldest, last_gc, neg_cnt, _)| (*oldest, *last_gc, *neg_cnt));
    Ok(candidates.into_iter().next().map(|(_, _, _, p)| p))
}

pub fn pick_project_for_gc(layout: &DataLayout) -> AppResult<Option<ProjectRecord>> {
    let cfg = layout.load_config();
    pick_due_project_for_gc(layout, &cfg, now_ts(), false, &WorkspacePolicy::Unrestricted)
}

pub fn gc_prune_all(
    layout: &DataLayout,
    cfg: &Config,
    target_project_id: Option<&str>,
    policy: &WorkspacePolicy,
) -> AppResult<serde_json::Value> {
    let now = now_ts();
    let wal_cutoff = now - cfg.retention.wal_prune_days.max(1) * 86_400;
    let lease_cutoff = now - cfg.retention.wal_idempotency_days.max(1) * 86_400;
    let mut pruned_wal = 0usize;
    let mut pruned_episodes = 0usize;
    let mut pruned_leases = 0usize;
    let mut pruned_idem = 0usize;
    let mut reclaimed_leases = 0usize;

    let rt = RuntimeStore::open_rw(&layout.runtime_db())?;
    let expired_cmds = rt.expire_stale_pending_cmds_all(1800, 7200, now)?;
    let pruned_roots = rt.prune_dead_project_roots(7 * 86_400, now)?;
    let (pruned_sessions, pruned_cmds) =
        rt.prune_old_runtime(cfg.retention.session_seen_days, now)?;

    let prune_single_vault = |v: &VaultStore| -> AppResult<(usize, usize, usize, usize, usize)> {
        let rec = reclaim_expired_leases(v, now)?;
        let idem = v.prune_expired_idempotency(now)?;
        let _ = v.prune_expired_reconcile_tickets(now);
        let pw = v
            .conn()
            .execute(
                "DELETE FROM wal_events WHERE processed_state IN ('distilled', 'pruned') AND created_at < ?1",
                [wal_cutoff],
            )
            .unwrap_or(0);
        let pe = v
            .conn()
            .execute(
                "DELETE FROM wal_episodes WHERE event_count = 0 AND updated_at < ?1",
                [lease_cutoff],
            )
            .unwrap_or(0);
        let pl = v
            .conn()
            .execute(
                "DELETE FROM gc_leases WHERE status IN ('committed', 'released', 'expired') AND expires_at < ?1",
                [lease_cutoff],
            )
            .unwrap_or(0);
        let _ = v.conn().execute_batch("PRAGMA incremental_vacuum(200);");
        Ok((rec, idem, pw, pe, pl))
    };

    if (target_project_id.is_none() || target_project_id == Some(GLOBAL_PROJECT_ID))
        && layout.global_vault_db().exists()
    {
        let gv = VaultStore::open_rw(&layout.global_vault_db())?;
        let (rec, idem, pw, pe, pl) = prune_single_vault(&gv)?;
        reclaimed_leases += rec;
        pruned_idem += idem;
        pruned_wal += pw;
        pruned_episodes += pe;
        pruned_leases += pl;
    }

    let projects = rt.list_projects()?;
    let mut seen_vaults: BTreeSet<String> = BTreeSet::new();
    for p in projects {
        if !policy.allows_path(&p.root_path) {
            continue;
        }
        if let Some(tpid) = target_project_id {
            if p.project_id != tpid {
                continue;
            }
        }
        if !seen_vaults.insert(p.vault_file.clone()) {
            continue;
        }
        let vp = layout.vaults_dir().join(&p.vault_file);
        if !vp.exists() {
            continue;
        }
        let v = VaultStore::open_rw(&vp)?;
        let (rec, idem, pw, pe, pl) = prune_single_vault(&v)?;
        reclaimed_leases += rec;
        pruned_idem += idem;
        pruned_wal += pw;
        pruned_episodes += pe;
        pruned_leases += pl;
        let (pend, old) = v.pending_wal_stats(&p.project_id)?;
        let _ = rt.update_project_pending_stats(&p.project_id, pend, old, now);
    }

    let pruned_telemetry = if layout.telemetry_db().exists() {
        TelemetryStore::open_rw(&layout.telemetry_db(), cfg.telemetry.busy_timeout_ms)?
            .prune_v9(&cfg.retention, now)?
    } else {
        0
    };

    Ok(serde_json::json!({
        "pruned_wal_events": pruned_wal,
        "pruned_empty_episodes": pruned_episodes,
        "pruned_closed_leases": pruned_leases,
        "pruned_idempotency": pruned_idem,
        "reclaimed_leases": reclaimed_leases,
        "expired_pending_cmds": expired_cmds,
        "pruned_project_roots": pruned_roots,
        "pruned_sessions": pruned_sessions,
        "pruned_pending_cmds": pruned_cmds,
        "pruned_telemetry": pruned_telemetry,
    }))
}

struct SpawnOutput {
    ok: bool,
    stdout: String,
    stderr_tail: String,
}

fn read_pipe_bounded<R: Read + Send + 'static>(pipe: Option<R>) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let Some(r) = pipe else {
            return buf;
        };
        let _ = r.take(MAX_SPAWN_CAPTURE_BYTES as u64).read_to_end(&mut buf);
        buf
    })
}

fn extract_conversation_id(stdout: &str, stderr: &str) -> String {
    fn find_in_json(val: &serde_json::Value) -> Option<String> {
        for ptr in [
            "/response/newConversation/conversationId",
            "/conversationId",
            "/conversation_id",
        ] {
            if let Some(s) = val.pointer(ptr).and_then(serde_json::Value::as_str) {
                if !s.trim().is_empty() {
                    return Some(s.trim().to_string());
                }
            }
        }
        None
    }
    for text in [stdout, stderr] {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(id) = find_in_json(&val) {
                return id;
            }
        }
        if let (Some(start), Some(end)) = (trimmed.find('{'), trimmed.rfind('}')) {
            if end > start {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&trimmed[start..=end]) {
                    if let Some(id) = find_in_json(&val) {
                        return id;
                    }
                }
            }
        }
    }
    String::new()
}

fn run_spawn_with_timeout(prog: &str, args: &[String], timeout_sec: u64) -> SpawnOutput {
    let mut child = match std::process::Command::new(prog)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            return SpawnOutput {
                ok: false,
                stdout: String::new(),
                stderr_tail: scrub_text(&e.to_string(), 512),
            };
        }
    };
    let out_h = read_pipe_bounded(child.stdout.take());
    let err_h = read_pipe_bounded(child.stderr.take());
    let deadline = Instant::now() + Duration::from_secs(timeout_sec.max(1));
    let mut ok = false;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                ok = status.success();
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    #[cfg(unix)]
                    unsafe {
                        libc::kill(child.id() as i32, libc::SIGTERM);
                    }
                    let grace = Instant::now() + Duration::from_secs(5);
                    while Instant::now() < grace {
                        if let Ok(Some(_)) = child.try_wait() {
                            ok = false;
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => break,
        }
    }
    let out_bytes = out_h.join().unwrap_or_default();
    let err_bytes = err_h.join().unwrap_or_default();
    let stdout = String::from_utf8_lossy(&out_bytes).into_owned();
    let stderr_raw = String::from_utf8_lossy(&err_bytes);
    let tail_slice = if stderr_raw.len() > 512 {
        let mut s = stderr_raw.len() - 512;
        while s < stderr_raw.len() && !stderr_raw.is_char_boundary(s) {
            s += 1;
        }
        &stderr_raw[s..]
    } else {
        &stderr_raw
    };
    SpawnOutput {
        ok,
        stdout,
        stderr_tail: scrub_text(tail_slice.trim(), 512),
    }
}

fn count_committed_leases_since(layout: &DataLayout, proj: &ProjectRecord, since_ts: i64) -> i64 {
    let vp = layout.vaults_dir().join(&proj.vault_file);
    let Ok(Some(pv)) = VaultStore::open_ro(&vp) else {
        return 0;
    };
    pv.conn()
        .query_row(
            "SELECT COUNT(*) FROM gc_leases WHERE project_id = ?1 AND status = 'committed' AND created_at >= ?2",
            params![proj.project_id, since_ts],
            |r| r.get(0),
        )
        .unwrap_or(0)
}

fn has_active_gc_lease(layout: &DataLayout, proj: &ProjectRecord, now: i64) -> bool {
    let vp = layout.vaults_dir().join(&proj.vault_file);
    let Ok(Some(pv)) = VaultStore::open_ro(&vp) else {
        return false;
    };
    pv.conn()
        .query_row(
            "SELECT COUNT(*) FROM gc_leases WHERE project_id = ?1 AND status = 'active' AND expires_at > ?2",
            params![proj.project_id, now],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        > 0
}

fn settle_dispatched_projects(
    layout: &DataLayout,
    rt: &RuntimeStore,
    cfg: &Config,
    now: i64,
) -> usize {
    let mut settled = 0usize;
    let Ok(dispatched) = rt.list_dispatched_gc_states() else {
        return 0;
    };
    let timeout_sec = cfg.gc.dispatch_timeout_sec.max(60);
    for mut pst in dispatched {
        let Ok(Some(proj)) = rt.get_project_by_id(&pst.project_id) else {
            pst.dispatch_state = "idle".to_string();
            pst.dispatch_conv_id.clear();
            pst.dispatched_at = 0;
            pst.updated_at = now;
            let _ = rt.save_gc_state(&pst);
            settled += 1;
            continue;
        };
        let committed_after = count_committed_leases_since(layout, &proj, pst.dispatched_at);
        let made_progress = pst.last_gc_at >= pst.dispatched_at
            || committed_after > pst.dispatch_committed_before
            || proj.pending_wal_count < pst.dispatch_pending_before;

        if made_progress {
            pst.dispatch_state = "idle".to_string();
            pst.dispatch_conv_id.clear();
            pst.dispatched_at = 0;
            pst.dispatch_pending_before = 0;
            pst.dispatch_committed_before = 0;
            pst.dispatch_reason.clear();
            pst.dispatch_work_digest.clear();
            pst.fail_count = 0;
            pst.next_retry_at = 0;
            pst.last_outcome = "dispatched_completed".to_string();
            pst.updated_at = now;
            let _ = rt.save_gc_state(&pst);
            settled += 1;
        } else if has_active_gc_lease(layout, &proj, now)
            || (now - pst.dispatched_at) < timeout_sec
        {
            continue;
        } else {
            pst.dispatch_state = "timeout_reclaimed".to_string();
            pst.fail_count += 1;
            let idx = ((pst.fail_count - 1) as usize)
                .min(cfg.gc.backoff_minutes.len().saturating_sub(1));
            let mins = cfg.gc.backoff_minutes.get(idx).copied().unwrap_or(60);
            pst.next_retry_at = now + mins * 60;
            pst.last_outcome = "timeout_reclaimed".to_string();
            pst.updated_at = now;
            let _ = rt.save_gc_state(&pst);
            TelemetryStore::log_best_effort(
                &layout.telemetry_db(),
                "gc_gate",
                "settle",
                "warn",
                &pst.project_id,
                &proj.slug,
                "",
                0.0,
                "timeout_reclaimed",
                "dispatched Dreaming session timed out with zero progress",
                &serde_json::json!({
                    "conversation_id": pst.dispatch_conv_id,
                    "dispatched_at": pst.dispatched_at,
                    "fail_count": pst.fail_count,
                }),
            );
            settled += 1;
        }
    }
    settled
}

pub fn extract_spawn_model<S: AsRef<str>>(raw_args: &[S]) -> Option<String> {
    let mut found: Option<String> = None;
    let mut idx = 0usize;
    while idx < raw_args.len() {
        let arg = raw_args[idx].as_ref();
        if arg == "--" {
            break;
        }
        if let Some(m) = arg.strip_prefix("--model=") {
            found = if !m.is_empty() && !m.starts_with('-') {
                Some(m.to_string())
            } else {
                None
            };
        } else if arg == "--model" {
            match raw_args.get(idx + 1).map(AsRef::as_ref) {
                Some("--") => {
                    found = None;
                    break;
                }
                Some(m) if !m.is_empty() && !m.starts_with('-') => {
                    found = Some(m.to_string());
                    idx += 1;
                }
                Some("") => {
                    found = None;
                    idx += 1;
                }
                _ => {
                    found = None;
                }
            }
        }
        idx += 1;
    }
    found
}

pub fn run_gc_gate(
    layout: &DataLayout,
    cfg: &Config,
    spawn_cmd: &[String],
) -> AppResult<serde_json::Value> {
    run_gc_gate_with_opts(layout, cfg, spawn_cmd, GcTriggerMode::Cron, false, None)
}

/// Unified v9 `gc-gate` execution:
/// - Forces `__global__.db` sweep every 6h via `runtime_meta['gc_gate.global_last_sweep_at']`.
/// - 3-way independent Dreaming readiness (`wal_due || drift_due || periodic_audit_due`).
/// - Logs 100% of outcomes to `telemetry.db:gc_runs`.
pub fn run_gc_gate_with_opts(
    layout: &DataLayout,
    cfg: &Config,
    spawn_cmd: &[String],
    trigger_mode: GcTriggerMode,
    force_hot: bool,
    target_project_id: Option<&str>,
) -> AppResult<serde_json::Value> {
    let t0 = Instant::now();
    let now = now_ts();
    let run_id = format!("G-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let rt = RuntimeStore::open_rw(&layout.runtime_db())?;

    let Some(_lease_guard) = rt.try_acquire_coord_lease_guard("gc_gate", 60, now)? else {
        let rec = GcRunRecord {
            run_id: run_id.clone(),
            ts: now,
            trigger_mode: trigger_mode.as_str().to_string(),
            decision: "busy_lease_held".to_string(),
            skip_reason_code: "coord_lease_busy".to_string(),
            duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
            ..GcRunRecord::default()
        };
        TelemetryStore::log_gc_run_best_effort(&layout.telemetry_db(), &cfg.telemetry, &rec);
        eprintln!(
            "{}",
            serde_json::json!({"gc_gate": "busy_lease_held", "run_id": run_id, "trigger": trigger_mode.as_str()})
        );
        return Ok(serde_json::json!({ "status": "busy_lease_held", "run_id": run_id }));
    };

    let policy = WorkspacePolicy::from_env();
    let mut rec = GcRunRecord {
        run_id: run_id.clone(),
        ts: now,
        trigger_mode: trigger_mode.as_str().to_string(),
        decision: "idle".to_string(),
        readiness_json: "[]".to_string(),
        ..GcRunRecord::default()
    };

    let outcome = (|| -> AppResult<serde_json::Value> {
        let mut last_prune_at = rt.get_meta_i64("gc_gate.last_prune_at")?;
        let mut last_backup_at = rt.get_meta_i64("gc_gate.last_backup_at")?;
        let last_global_sweep = rt.get_meta_i64("gc_gate.global_last_sweep_at")?;
        let mut did_prune = false;
        let mut did_backup = false;
        let mut backup_failed = false;
        let mut backup_skipped_hard_cap = false;
        let mut evicted_backups = 0usize;
        let mut swept_projects = 0usize;
        let mut global_swept = false;

        if now - last_prune_at >= 86_400 {
            let _ = gc_prune_all(layout, cfg, None, &policy)?;
            last_prune_at = now;
            rt.set_meta_i64("gc_gate.last_prune_at", last_prune_at)?;
            did_prune = true;
        } else {
            for p in rt.list_projects()? {
                let vp = layout.vaults_dir().join(&p.vault_file);
                if vp.exists() {
                    if let Ok(pv) = VaultStore::open_rw(&vp) {
                        if reclaim_expired_leases(&pv, now).unwrap_or(0) > 0 {
                            if let Ok((pend, old)) = pv.pending_wal_stats(&p.project_id) {
                                let _ =
                                    rt.update_project_pending_stats(&p.project_id, pend, old, now);
                            }
                        }
                    }
                }
            }
        }

        let settled_dispatches = settle_dispatched_projects(layout, &rt, cfg, now);

        let bg_interval = cfg.drift.bg_sweep_interval_sec.max(60);
        let sweep_deadline_ms = cfg.drift.gc_sweep_deadline_sec.max(1) * 1000;

        // Force __global__.db sweep every 6h (AC-13)
        if layout.global_vault_db().exists()
            && (last_global_sweep == 0
                || (now - last_global_sweep) >= GLOBAL_SWEEP_INTERVAL_SEC
                || trigger_mode == GcTriggerMode::Manual)
        {
            if let Ok(gv) = VaultStore::open_rw(&layout.global_vault_db()) {
                if run_tier0_sweep(
                    &gv,
                    None,
                    GLOBAL_PROJECT_ID,
                    "",
                    "*",
                    cfg,
                    sweep_deadline_ms,
                    false,
                )
                .is_ok()
                {
                    let _ = rt.set_meta_i64("gc_gate.global_last_sweep_at", now);
                    global_swept = true;
                    swept_projects += 1;
                }
            }
        }

        for p in rt.list_projects()? {
            let mut st = rt.get_gc_state(&p.project_id)?;
            if st.last_sweep_at == 0
                || (now - st.last_sweep_at) >= bg_interval
                || trigger_mode == GcTriggerMode::Manual
            {
                let vp = layout.vaults_dir().join(&p.vault_file);
                let mut sweep_outcome = "ok".to_string();
                if vp.exists() {
                    if let Ok(pv) = VaultStore::open_rw(&vp) {
                        if let Ok(rep) = run_tier0_sweep(
                            &pv,
                            Some(&rt),
                            &p.project_id,
                            &p.root_path,
                            &p.default_branch,
                            cfg,
                            sweep_deadline_ms,
                            false,
                        ) {
                            swept_projects += 1;
                            if rep.timed_out {
                                sweep_outcome = "partial_timeout".to_string();
                            } else if rep.skipped_unreadable_root {
                                sweep_outcome = "skipped_unreadable_root".to_string();
                                TelemetryStore::log_best_effort(
                                    &layout.telemetry_db(),
                                    "gc_gate",
                                    "sweep",
                                    "warn",
                                    &p.project_id,
                                    &p.slug,
                                    "",
                                    0.0,
                                    "skipped_unreadable_root",
                                    "project root unreadable in sidecar sandbox; run ag-memory doctor --sync-sidecar",
                                    &serde_json::json!({ "root_path": p.root_path }),
                                );
                            }
                        }
                    }
                }
                st.last_sweep_at = now;
                st.last_sweep_outcome = sweep_outcome;
                st.updated_at = now;
                let _ = rt.save_gc_state(&st);
            }
        }

        if now - last_backup_at >= cfg.gc.backup_interval_hours.max(1) * 3600 {
            let evict_rep = evict_old_backups(
                &layout.backups_dir(),
                cfg.gc.backup_retain_count,
                cfg.gc.backup_hard_cap,
            )
            .unwrap_or_default();
            evicted_backups = evict_rep.evicted.len();

            if evict_rep.at_hard_cap {
                backup_skipped_hard_cap = true;
                TelemetryStore::log_best_effort(
                    &layout.telemetry_db(),
                    "gc_gate",
                    "backup",
                    "warn",
                    "",
                    "",
                    "",
                    0.0,
                    "skipped_hard_cap",
                    "auto-* backup directory at hard cap after Trash eviction",
                    &serde_json::json!({
                        "remaining": evict_rep.remaining,
                        "hard_cap": cfg.gc.backup_hard_cap,
                    }),
                );
            } else {
                let bdir = layout.backups_dir().join(format!("auto-{now}"));
                match create_backup_v2(layout, &bdir) {
                    Ok(_) => {
                        last_backup_at = now;
                        rt.set_meta_i64("gc_gate.last_backup_at", last_backup_at)?;
                        did_backup = true;
                    }
                    Err(err) => {
                        backup_failed = true;
                        TelemetryStore::log_best_effort(
                            &layout.telemetry_db(),
                            "gc_gate",
                            "backup",
                            "error",
                            "",
                            "",
                            "",
                            0.0,
                            "backup_failed",
                            &err.to_string(),
                            &serde_json::json!({ "backup_dir": bdir.display().to_string() }),
                        );
                    }
                }
            }
        }

        // 3-way Dreaming readiness across ALL projects (including pending_wal_count == 0!)
        let mut readiness_list: Vec<ProjectReadiness> = Vec::new();
        let mut due_candidates: Vec<(i64, i64, f64, ProjectRecord, ProjectReadiness)> = Vec::new();
        let mut any_quiescent = false;
        let mut any_backoff = false;
        let mut any_dispatched = false;
        let mut any_noise_pruned = false;

        for p in rt.list_projects()? {
            if !policy.allows_path(&p.root_path) {
                continue;
            }
            if let Some(tpid) = target_project_id {
                if p.project_id != tpid {
                    continue;
                }
            }
            let vp = layout.vaults_dir().join(&p.vault_file);
            let Ok(pv) = VaultStore::open_rw(&vp) else {
                continue;
            };
            let pst = rt.get_gc_state(&p.project_id)?;
            let (readiness, part) = evaluate_project_readiness_with_last_gc(
                &pv,
                &p.project_id,
                &p.slug,
                cfg,
                trigger_mode,
                force_hot,
                now,
                pst.last_gc_at,
            )?;

            if !part.trivial_noise.is_empty() {
                if let Ok(n) = pv.with_write_tx("gc_gate_prune_noise", |v| {
                    prune_noise_sessions_in_tx(v, &p.project_id, &part.trivial_noise, now)
                }) {
                    if n > 0 {
                        any_noise_pruned = true;
                        if let Ok((pend, old)) = pv.pending_wal_stats(&p.project_id) {
                            let _ = rt.update_project_pending_stats(&p.project_id, pend, old, now);
                        }
                    }
                }
            }

            if pst.dispatch_state == "dispatched" {
                any_dispatched = true;
                readiness_list.push(readiness);
                continue;
            }
            if pst.next_retry_at > now && trigger_mode == GcTriggerMode::Cron {
                any_backoff = true;
                readiness_list.push(readiness);
                continue;
            }
            if readiness.reason == "quiescent_deferred" {
                any_quiescent = true;
            }
            if readiness.is_due {
                due_candidates.push((
                    readiness.oldest_eligible_ts,
                    pst.last_gc_at,
                    -readiness.signal_score,
                    p,
                    readiness.clone(),
                ));
            }
            readiness_list.push(readiness);
        }

        due_candidates.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.total_cmp(&b.2))
        });

        let selected = due_candidates.into_iter().next();
        let mut spawned = false;
        let mut conversation_id = String::new();
        let mut spawned_model: Option<String> = None;
        let decision: &str;
        let mut skip_reason_code = String::new();
        let mut due_project_id: Option<String> = None;
        let mut due_slug = String::new();
        let mut pending_before = 0i64;
        let mut signal_score = 0.0f64;
        let mut completed_sessions = 0i64;
        let mut err_msg = String::new();

        if let Some((_, _, _, dp, rdy)) = selected {
            due_project_id = Some(dp.project_id.clone());
            due_slug = dp.slug.clone();
            pending_before = rdy.pending_total as i64;
            signal_score = rdy.signal_score;
            completed_sessions = rdy.completed_sessions;
            let mut pst = rt.get_gc_state(&dp.project_id)?;

            if let Some((prog, raw_args)) = spawn_cmd.split_first() {
                let spawn_start = now_ts();
                let committed_before = count_committed_leases_since(layout, &dp, spawn_start);
                spawned_model = extract_spawn_model(raw_args);
                let args: Vec<String> = raw_args
                    .iter()
                    .map(|a| a.replace("{DUE_PROJECT_ID}", &dp.project_id))
                    .collect();
                let out =
                    run_spawn_with_timeout(prog, &args, cfg.gc.spawn_timeout_sec.max(1) as u64);
                conversation_id = extract_conversation_id(&out.stdout, &out.stderr_tail);

                pst.updated_at = now_ts();
                if out.ok {
                    pst.dispatch_state = "dispatched".to_string();
                    pst.dispatch_conv_id = conversation_id.clone();
                    pst.dispatched_at = spawn_start;
                    pst.dispatch_pending_before = pending_before;
                    pst.dispatch_committed_before = committed_before;
                    pst.dispatch_reason = rdy.reason.clone();
                    pst.dispatch_work_digest = format!(
                        "wal={} stale={} conf={} mod={} ttl={}",
                        rdy.eligible_wal_count,
                        rdy.stale_drift_count,
                        rdy.conflict_count,
                        rdy.symbol_modified_count,
                        rdy.unverified_ttl_count
                    );
                    pst.last_outcome = "dispatched".to_string();
                    spawned = true;
                    decision = "dispatched";
                } else {
                    pst.dispatch_state = "spawn_failed".to_string();
                    pst.fail_count += 1;
                    let idx = ((pst.fail_count - 1) as usize)
                        .min(cfg.gc.backoff_minutes.len().saturating_sub(1));
                    let mins = cfg.gc.backoff_minutes.get(idx).copied().unwrap_or(60);
                    pst.next_retry_at = now_ts() + mins * 60;
                    pst.last_outcome = "spawn_failed".to_string();
                    decision = "spawn_failed";
                    err_msg = out.stderr_tail.clone();
                }
                let _ = rt.save_gc_state(&pst);

                TelemetryStore::log_best_effort(
                    &layout.telemetry_db(),
                    "gc_gate",
                    "spawn",
                    if out.ok { "info" } else { "error" },
                    &dp.project_id,
                    &dp.slug,
                    "",
                    0.0,
                    if out.ok { "dispatched" } else { "spawn_failed" },
                    if out.ok { "" } else { &out.stderr_tail },
                    &serde_json::json!({
                        "conversation_id": conversation_id,
                        "model": spawned_model,
                        "pending_before": pending_before,
                        "signal_score": signal_score,
                        "completed_sessions": completed_sessions,
                        "reason": rdy.reason,
                        "trigger_mode": trigger_mode.as_str(),
                        "stderr_tail": out.stderr_tail,
                    }),
                );
            } else {
                decision = "work_due_no_spawn";
                skip_reason_code = "no_spawn_cmd".to_string();
            }
        } else if any_dispatched {
            decision = "already_dispatched";
            skip_reason_code = "dispatch_in_flight".to_string();
        } else if any_backoff {
            decision = "backoff_deferred";
            skip_reason_code = "retry_backoff_active".to_string();
        } else if any_quiescent {
            decision = "quiescent_deferred";
            skip_reason_code = "hot_sessions_only".to_string();
        } else {
            decision = "idle";
            skip_reason_code = if any_noise_pruned {
                "trivial_noise_pruned".to_string()
            } else if readiness_list.is_empty() {
                "no_pending_wal".to_string()
            } else {
                "below_watermark".to_string()
            };
        }

        rt.set_meta_i64("gc_gate.last_run_at", now_ts())?;
        rt.set_meta("gc_gate.last_outcome", decision)?;

        rec.decision = decision.to_string();
        rec.skip_reason_code = skip_reason_code.clone();
        rec.due_project_id = due_project_id.clone().unwrap_or_default();
        rec.due_slug = due_slug;
        rec.pending_before = pending_before;
        rec.signal_score = signal_score;
        rec.completed_sessions = completed_sessions;
        rec.settled_dispatches = settled_dispatches as i64;
        rec.swept_projects = swept_projects as i64;
        rec.did_prune = did_prune;
        rec.did_backup = did_backup;
        rec.spawned = spawned;
        rec.conversation_id = conversation_id.clone();
        rec.readiness_json =
            serde_json::to_string(&readiness_list).unwrap_or_else(|_| "[]".to_string());
        rec.error = err_msg;

        Ok(serde_json::json!({
            "run_id": run_id,
            "trigger_mode": trigger_mode.as_str(),
            "status": decision,
            "skip_reason_code": skip_reason_code,
            "due_project_id": due_project_id,
            "conversation_id": conversation_id,
            "spawned_model": spawned_model,
            "signal_score": signal_score,
            "completed_sessions": completed_sessions,
            "settled_dispatches": settled_dispatches,
            "did_prune": did_prune,
            "did_backup": did_backup,
            "backup_failed": backup_failed,
            "backup_skipped_hard_cap": backup_skipped_hard_cap,
            "evicted_backups": evicted_backups,
            "swept_projects": swept_projects,
            "global_swept": global_swept,
            "global_slug": GLOBAL_SLUG,
            "spawned": spawned,
            "readiness": readiness_list,
        }))
    })();

    rec.duration_ms = t0.elapsed().as_secs_f64() * 1000.0;
    if let Err(ref e) = outcome {
        rec.error = e.to_string();
    }
    TelemetryStore::log_gc_run_best_effort(&layout.telemetry_db(), &cfg.telemetry, &rec);
    eprintln!(
        "{}",
        serde_json::json!({
            "gc_gate": rec.decision,
            "reason": rec.skip_reason_code,
            "run_id": rec.run_id,
            "trigger": rec.trigger_mode,
            "due_project_id": rec.due_project_id,
            "signal_score": rec.signal_score,
            "spawned": rec.spawned,
            "ms": (rec.duration_ms * 100.0).round() / 100.0,
        })
    );
    outcome
}

#[cfg(test)]
mod tests {
    use super::extract_spawn_model;

    #[test]
    fn extract_spawn_model_uses_last_flag_before_separator() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
        assert_eq!(
            extract_spawn_model(&s(&[
                "new-conversation",
                "--model=gemini-helium-low",
                "--title=ag-memory-gc",
                "--",
                "--model=pro"
            ])),
            Some("gemini-helium-low".to_string())
        );
        assert_eq!(
            extract_spawn_model(&s(&[
                "new-conversation",
                "--model=flash",
                "--model",
                "gemini-helium-medium",
                "--",
                "prompt"
            ])),
            Some("gemini-helium-medium".to_string())
        );
        assert_eq!(
            extract_spawn_model(&s(&["new-conversation", "--", "--model=gemini-helium-low"])),
            None
        );
        // Dangling `--model` immediately before `--` must NOT skip `--` into prompt text
        assert_eq!(
            extract_spawn_model(&s(&["new-conversation", "--model", "--", "--model=pro"])),
            None
        );
        // Trailing empty or dangling `--model` invalidates an earlier `--model` flag
        assert_eq!(
            extract_spawn_model(&s(&[
                "new-conversation",
                "--model=gemini-helium-low",
                "--model=",
                "--",
                "prompt"
            ])),
            None
        );
        assert_eq!(
            extract_spawn_model(&s(&[
                "new-conversation",
                "--model=gemini-helium-low",
                "--model",
                "--",
                "prompt"
            ])),
            None
        );
        // `--model` followed by another flag must not treat that flag as the model value
        assert_eq!(
            extract_spawn_model(&s(&[
                "new-conversation",
                "--model",
                "--title=ag-memory-gc",
                "--",
                "prompt"
            ])),
            None
        );
    }
}
