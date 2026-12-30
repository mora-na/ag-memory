pub mod commit;
pub mod fsm;
pub mod gate;
pub mod prepare;
pub mod rehome;
pub mod work_plan;

pub use commit::{
    gc_commit_batch, gc_commit_batch_with_opts, gc_commit_batch_with_policy,
    gc_commit_batch_with_telemetry, CommitTelemetry, VerificationItem,
};
pub use fsm::{
    is_in_governance_cooldown, settle_dispatch_run, settle_dispatch_run_with_plan,
    DispatchPriorityTier, SettleOutcome, SettleTrigger,
};
pub use gate::{
    evaluate_project_readiness, evaluate_project_readiness_with_state, gc_prune_all,
    pick_ready_project_for_dream, run_gc_gate, run_gc_gate_with_opts, ProjectReadiness,
};
pub use prepare::{
    gc_prepare_batch, gc_prepare_batch_with_context, gc_prepare_batch_with_run_id,
    gc_release_lease, gc_renew_lease,
};
pub use rehome::{
    detect_split_wal_plans, reconcile_split_wal_sessions, split_conv_ids_for_project,
    SplitWalEventRef, SplitWalRehomePlan, WalRehomeReport,
};
pub use work_plan::{
    build_compact_code_evidence, build_compact_code_evidence_for_tasks, plan_project_dream_work,
    plan_project_dream_work_with_options, select_maintenance_tasks,
    select_maintenance_tasks_with_cap, CodeEvidenceAnchor, CodeEvidenceItem, DreamTask,
    DreamWorkPlan, HumanAttentionSummary, ModifiedAnchorSummary, PlanWorkOptions,
};

use ag_mem_store::{
    is_same_live_process, map_sqlite_err, normalize_rel_path, normalize_scope_branch,
    resolve_safe_contained_file, VaultStore,
};
use ag_mem_text::{clip_utf8_bytes_safe, clip_utf8_safe, redact_secrets};
use ag_mem_types::{
    deserialize_aliases_string, now_ts, AppError, AppResult, Config, ErrorCode, MemoryKind,
    MemoryStatus, Scope, WalEventRecord,
};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

pub const ENVELOPE_VERSION: u32 = 5;
pub(crate) const MAX_SPAWN_CAPTURE_BYTES: usize = 64 * 1024;
pub(crate) const MAX_NARRATIVE_BUDGET_BYTES: usize = 10 * 1024;
pub(crate) const MAX_NARRATIVE_ITEM_BYTES: usize = 1536;
pub(crate) const MAX_CODE_EVIDENCE_BYTES: usize = 8 * 1024;
pub(crate) const MAX_FILE_EDITS_SUMMARY_BYTES: usize = 3 * 1024;
pub(crate) const MAX_RELATED_MEMORIES: usize = 12;
pub(crate) const MAX_RELATED_MEMORIES_BYTES: usize = 6 * 1024;
pub(crate) const MAX_MAINTENANCE_TASKS: usize = 5;
pub(crate) const MAX_ENVELOPE_BYTES: usize = 24 * 1024;
pub(crate) const MAX_SLICE_BYTES: usize = 8 * 1024;
pub(crate) const MAX_SLICE_LINES: usize = 100;
pub(crate) const MAX_SUMMARY_PATHS: usize = 20;
pub(crate) const AUTO_PRUNE_AGE_SEC: i64 = 7200;

/// Per-lease evidence ledger persisted in `gc_leases.evidence_ledger_json`.
/// Tracks which modified anchors were delivered as `"full"` in `code_evidence[]`
/// (AFTER 24 KiB trimming) plus exact line ranges read via `read_code_slice`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EvidenceLedger {
    /// Keyed as `"{rel_path}|{symbol_name}"` for anchors delivered with `evidence_status == "full"`.
    #[serde(default)]
    pub full_anchors: BTreeSet<String>,
    /// Keyed by normalized `rel_path`, storing inclusive `[start_line, end_line]` ranges read via `read_code_slice`.
    #[serde(default)]
    pub slices: BTreeMap<String, Vec<(i64, i64)>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnchorCoverageDetail {
    pub covered: bool,
    pub covered_lines: i64,
    pub required_lines: i64,
    pub missing_ranges: Vec<(i64, i64)>,
}

impl EvidenceLedger {
    fn norm_path(rel_path: &str) -> String {
        normalize_rel_path(rel_path, None).unwrap_or_else(|| rel_path.trim().replace('\\', "/"))
    }

    pub fn anchor_key(rel_path: &str, symbol_name: &str) -> String {
        let norm = Self::norm_path(rel_path);
        format!("{norm}|{}", symbol_name.trim())
    }

    pub fn from_json(raw: &str) -> Self {
        serde_json::from_str(raw).unwrap_or_default()
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn record_slice(&mut self, rel_path: &str, start_line: i64, end_line: i64) {
        let norm = Self::norm_path(rel_path);
        if norm.is_empty() || end_line < start_line {
            return;
        }
        let ranges = self.slices.entry(norm).or_default();
        ranges.push((start_line.max(1), end_line.max(start_line.max(1))));
        ranges.sort_unstable();
        let mut merged: Vec<(i64, i64)> = Vec::with_capacity(ranges.len());
        for (s, e) in ranges.drain(..) {
            if let Some(last) = merged.last_mut() {
                if s <= last.1 + 1 {
                    last.1 = last.1.max(e);
                    continue;
                }
            }
            merged.push((s, e));
        }
        *ranges = merged;
    }

    pub fn covers_anchor_detailed(
        &self,
        rel_path: &str,
        symbol_name: &str,
        start_line: i64,
        end_line: i64,
    ) -> AnchorCoverageDetail {
        let s = start_line.max(1);
        let e = end_line.max(s);
        let span = e - s + 1;
        let key = Self::anchor_key(rel_path, symbol_name);
        if self.full_anchors.contains(&key) {
            return AnchorCoverageDetail {
                covered: true,
                covered_lines: span,
                required_lines: span,
                missing_ranges: Vec::new(),
            };
        }

        // For normal symbols (span <= 200), require >= 80% of min(span, 80) (achievable in 1 slice).
        // For mega-types/methods (span > 200, e.g. 3,000-line Java classes with truncated skeleton),
        // prevent false verification from reading only a single blind head slice (1..=100 of @Value fields):
        // require >= 100 covered lines AND at least one line read past `s + MAX_SLICE_LINES` (`s + 100`).
        let is_mega = span > 200;
        let required_lines = if is_mega {
            100
        } else {
            let target = span.min(80);
            (target * 4 + 4) / 5
        };

        let norm = Self::norm_path(rel_path);
        let mut covered_lines: i64 = 0;
        let mut read_past_head = false;
        let mut missing_ranges: Vec<(i64, i64)> = Vec::new();
        let mut cursor = s;
        if let Some(ranges) = self.slices.get(&norm) {
            for &(rs, re) in ranges {
                let ov_s = rs.max(s);
                let ov_e = re.min(e);
                if ov_e >= ov_s {
                    covered_lines += ov_e - ov_s + 1;
                    if ov_e > s + MAX_SLICE_LINES as i64 {
                        read_past_head = true;
                    }
                    if ov_s > cursor {
                        missing_ranges.push((cursor, ov_s - 1));
                    }
                    cursor = cursor.max(ov_e + 1);
                }
            }
        }
        if cursor <= e {
            missing_ranges.push((cursor, e));
        }
        // Keep only first 3 missing ranges so diagnostics stay compact
        missing_ranges.truncate(3);

        let covered = if is_mega {
            covered_lines >= required_lines && read_past_head
        } else {
            covered_lines * 5 >= span.min(80) * 4
        };
        AnchorCoverageDetail {
            covered,
            covered_lines,
            required_lines,
            missing_ranges,
        }
    }

    pub fn covers_anchor(
        &self,
        rel_path: &str,
        symbol_name: &str,
        start_line: i64,
        end_line: i64,
    ) -> bool {
        self.covers_anchor_detailed(rel_path, symbol_name, start_line, end_line)
            .covered
    }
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
    #[serde(default, deserialize_with = "deserialize_aliases_string")]
    pub append_aliases: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LowRiskMerge {
    pub keep_id: String,
    pub archive_id: String,
    #[serde(default, deserialize_with = "deserialize_aliases_string")]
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
    pub dispatch_run_id: String,
    pub batch_index: usize,
    pub max_batches: usize,
    pub project_id: String,
    pub slug: String,
    pub root_path: String,
    pub expires_at: i64,
    pub leased_event_count: usize,
    pub auto_pruned_noise_events: usize,
    pub remaining_eligible_sessions: usize,
    pub remaining_eligible_wal_events: usize,
    pub total_triggerable_tasks: usize,
    pub selected_triggerable_tasks: usize,
    pub estimated_remaining_batches: usize,
    pub gov_work_digest: String,
    pub human_attention: HumanAttentionSummary,
    pub sessions: Vec<WalSessionDossier>,
    pub related_memories: Vec<serde_json::Value>,
    pub code_evidence: Vec<CodeEvidenceItem>,
    pub maintenance_tasks: Vec<DreamTask>,
}

impl PreparedBatch {
    pub fn empty(project_id: &str, slug: &str, root_path: &str, pruned: usize) -> Self {
        Self {
            envelope_version: ENVELOPE_VERSION,
            lease_id: None,
            dispatch_run_id: String::new(),
            batch_index: 0,
            max_batches: 0,
            project_id: project_id.to_string(),
            slug: slug.to_string(),
            root_path: root_path.to_string(),
            expires_at: 0,
            leased_event_count: 0,
            auto_pruned_noise_events: pruned,
            remaining_eligible_sessions: 0,
            remaining_eligible_wal_events: 0,
            total_triggerable_tasks: 0,
            selected_triggerable_tasks: 0,
            estimated_remaining_batches: 0,
            gov_work_digest: String::new(),
            human_attention: HumanAttentionSummary::default(),
            sessions: Vec::new(),
            related_memories: Vec::new(),
            code_evidence: Vec::new(),
            maintenance_tasks: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct PartitionedWal {
    pub trivial_noise: Vec<(String, Vec<WalEventRecord>)>,
    pub hot_in_flight: Vec<(String, Vec<WalEventRecord>)>,
    pub eligible: Vec<(i64, String, Vec<WalEventRecord>)>,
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

pub(crate) fn extract_edit_snippet(ev: &WalEventRecord) -> String {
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

pub(crate) fn build_session_dossier(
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
                    payload_json: clip_utf8_bytes_safe(&ev.payload_json, MAX_NARRATIVE_ITEM_BYTES),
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
    let mut file_edits_summary: Vec<FileEditSummary> = Vec::new();
    let mut edits_bytes = 0usize;
    for (path, acc) in edit_list.into_iter().take(MAX_SUMMARY_PATHS) {
        let mut sample_snippets = Vec::new();
        if !acc.first_snip.is_empty() {
            sample_snippets.push(acc.first_snip);
        }
        if !acc.last_snip.is_empty() && !sample_snippets.iter().any(|s| s == &acc.last_snip) {
            sample_snippets.push(acc.last_snip);
        }
        let item = FileEditSummary {
            path,
            edit_count: acc.edit_count,
            tools: acc.tools.into_iter().collect(),
            first_ts: acc.first_ts,
            last_ts: acc.last_ts,
            sample_snippets,
        };
        let sz = serde_json::to_string(&item).map(|s| s.len()).unwrap_or(0);
        if !file_edits_summary.is_empty() && edits_bytes + sz > MAX_FILE_EDITS_SUMMARY_BYTES {
            break;
        }
        edits_bytes += sz;
        file_edits_summary.push(item);
    }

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

    for (cid, mut evs) in groups {
        // Defensive sort so out-of-order inputs respect true turn boundaries.
        evs.sort_by_key(|e| (e.created_at, e.id));
        if is_trivial_file_edit_only_noise(&evs, now) {
            out.trivial_noise.push((cid, evs));
            continue;
        }
        non_noise_pending += evs.len();
        let min_ts = evs.first().map(|e| e.created_at).unwrap_or(0);
        let last_stop_idx = evs.iter().rposition(|e| e.event_type == "turn_stop");
        let has_open_tail = last_stop_idx.map_or(true, |i| i + 1 < evs.len());

        if !has_open_tail || force_hot || cfg.gc.quiescence_sec <= 0 {
            out.eligible.push((min_ts, cid, evs));
            continue;
        }

        let tail_start = last_stop_idx.map_or(0, |i| i + 1);
        let tail_min_ts = evs[tail_start].created_at;
        let tail_max_ts = evs[tail_start..]
            .iter()
            .map(|e| e.created_at)
            .max()
            .unwrap_or(0);

        if tail_max_ts <= quiesce_cut {
            out.eligible.push((min_ts, cid, evs));
        } else if min_ts > age_cut {
            // Historical turn_stop(s) MUST NOT pierce an active in-flight tail turn!
            out.hot_in_flight.push((cid, evs));
        } else if let Some(stop_i) = last_stop_idx {
            if tail_min_ts > age_cut {
                // Split cleanly along the last completed turn boundary.
                let tail = evs.split_off(stop_i + 1);
                let prefix_min = evs.first().map(|e| e.created_at).unwrap_or(min_ts);
                out.eligible.push((prefix_min, cid.clone(), evs));
                out.hot_in_flight.push((cid, tail));
            } else {
                out.eligible.push((min_ts, cid, evs));
            }
        } else {
            out.eligible.push((min_ts, cid, evs));
        }
    }

    out.eligible.sort_by_key(|(min_ts, _, _)| *min_ts);
    if out.eligible.is_empty() && !out.hot_in_flight.is_empty() {
        if force_hot {
            let drained = std::mem::take(&mut out.hot_in_flight);
            for (cid, evs) in drained {
                let min_ts = evs.iter().map(|e| e.created_at).min().unwrap_or(0);
                out.eligible.push((min_ts, cid, evs));
            }
            out.eligible.sort_by_key(|(min_ts, _, _)| *min_ts);
        } else if non_noise_pending >= cfg.gc.watermark_count.saturating_mul(2) {
            // Backpressure drain: first drain ONLY closed prefixes (`..=last_stop_idx`) while keeping open tails hot!
            let mut remaining_hot = Vec::new();
            let mut drained_any_prefix = false;
            for (cid, mut evs) in std::mem::take(&mut out.hot_in_flight) {
                if let Some(stop_i) = evs.iter().rposition(|e| e.event_type == "turn_stop") {
                    if stop_i + 1 < evs.len() {
                        let tail = evs.split_off(stop_i + 1);
                        let pmin = evs.first().map(|e| e.created_at).unwrap_or(0);
                        out.eligible.push((pmin, cid.clone(), evs));
                        remaining_hot.push((cid, tail));
                        drained_any_prefix = true;
                        continue;
                    }
                }
                remaining_hot.push((cid, evs));
            }
            if drained_any_prefix {
                out.hot_in_flight = remaining_hot;
            } else {
                for (cid, evs) in remaining_hot {
                    let min_ts = evs.iter().map(|e| e.created_at).min().unwrap_or(0);
                    out.eligible.push((min_ts, cid, evs));
                }
            }
            out.eligible.sort_by_key(|(min_ts, _, _)| *min_ts);
        }
    }
    out
}

pub(crate) fn compute_session_signal_score(evs: &[WalEventRecord]) -> (f64, bool, i64) {
    let mut score = 0.0f64;
    let mut has_meaningful = false;
    let mut max_ts = 0i64;
    let mut file_edit_pts: HashMap<String, f64> = HashMap::new();

    // Sort indices logically by (created_at, id) without mutating slice
    let mut order: Vec<usize> = (0..evs.len()).collect();
    order.sort_by_key(|&i| (evs[i].created_at, evs[i].id));
    let last_stop_pos = order
        .iter()
        .rposition(|&i| evs[i].event_type == "turn_stop");
    let has_open_tail = last_stop_pos.map_or(true, |p| p + 1 < order.len());
    let completed_ts = last_stop_pos
        .map(|p| evs[order[p]].created_at)
        .unwrap_or(0);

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
    let is_completed = !has_open_tail && last_stop_pos.is_some() && has_meaningful;
    let rep_ts = if is_completed { completed_ts } else { max_ts };
    (score, is_completed, rep_ts)
}

pub(crate) fn load_pending_wal_events(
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

pub(crate) fn prune_noise_sessions_in_tx(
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

/// Sandboxed read-only code slice reader for Dreaming sub-tasks.
/// Enforces active `lease_id`, containment, non-symlink, secret-path block, `<= 100` lines (default 80), `<= 8KB`, and redaction.
/// Atomically records the read `[start_line, end_line]` range into `gc_leases.evidence_ledger_json`
/// and increments `gc_leases.read_slices_count` inside a `BEGIN IMMEDIATE` write transaction.
pub fn read_code_slice(
    vault: &VaultStore,
    lease_id: &str,
    root_path: &str,
    rel_path: &str,
    start_line: usize,
    max_lines: usize,
) -> AppResult<serde_json::Value> {
    let now = now_ts();
    let active: Option<(String, String)> = vault
        .conn()
        .query_row(
            "SELECT project_id, dispatch_run_id FROM gc_leases WHERE lease_id = ?1 AND status = 'active' AND expires_at > ?2",
            params![lease_id, now],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| map_sqlite_err("read_code_slice_lease", e))?;
    let Some((_project_id, dispatch_run_id)) = active else {
        return Err(AppError::coded(
            ErrorCode::InvalidLease,
            format!("read_code_slice requires active unexpired lease_id, got '{lease_id}'"),
        ));
    };

    let root = Path::new(root_path);
    let (full, clean_rel) = match resolve_safe_contained_file(root, rel_path) {
        Ok(pair) => pair,
        Err("secret_path") => {
            return Err(AppError::coded(
                ErrorCode::SecretBlocked,
                format!("refusing to read restricted or secret path: {}", rel_path.trim()),
            ));
        }
        Err("missing") => {
            return Err(AppError::invalid(format!(
                "cannot stat {}: missing",
                rel_path.trim()
            )));
        }
        Err(reason) => {
            return Err(AppError::coded(
                ErrorCode::ForbiddenWorkspace,
                format!("refusing path ({reason}): {}", rel_path.trim()),
            ));
        }
    };
    let meta = std::fs::symlink_metadata(&full)
        .map_err(|e| AppError::invalid(format!("cannot stat {clean_rel}: {e}")))?;
    if meta.len() > ag_mem_store::MAX_ANCHOR_FILE_BYTES as u64 {
        return Err(AppError::invalid(format!(
            "file exceeds 1 MiB slice limit: {clean_rel}"
        )));
    }
    let content = std::fs::read_to_string(&full)
        .map_err(|e| AppError::invalid(format!("cannot read {clean_rel}: {e}")))?;

    let all_lines: Vec<&str> = content.lines().collect();
    let total_lines = all_lines.len();
    let sline = start_line.max(1);
    let limit = max_lines.clamp(1, MAX_SLICE_LINES);
    let slice: Vec<&str> = all_lines.iter().copied().skip(sline - 1).take(limit).collect();
    let requested_available = slice.len();
    let (safe, redacted, returned_lines, truncated_by_bytes) = if requested_available == 0 {
        (String::new(), false, 0usize, false)
    } else {
        let raw = slice.join("\n");
        let (redacted_full, redacted) = redact_secrets(&raw, 0);
        if redacted_full.len() <= MAX_SLICE_BYTES {
            (redacted_full, redacted, requested_available, false)
        } else {
            // Clip cleanly at the last complete line boundary within MAX_SLICE_BYTES so
            // `end_line` / `next_start_line` never skip the truncated tail of a line.
            let mut cut = MAX_SLICE_BYTES;
            while cut > 0 && !redacted_full.is_char_boundary(cut) {
                cut -= 1;
            }
            let prefix = &redacted_full[..cut];
            if redacted_full.as_bytes().get(cut) == Some(&b'\n') {
                // `prefix` already ends right on a complete line boundary.
                let line_cnt = 1 + prefix.as_bytes().iter().filter(|&&b| b == b'\n').count();
                (prefix.to_string(), redacted, line_cnt, true)
            } else if let Some(last_nl) = prefix.rfind('\n') {
                let kept = &prefix[..last_nl];
                let line_cnt = 1 + kept.as_bytes().iter().filter(|&&b| b == b'\n').count();
                (kept.to_string(), redacted, line_cnt, true)
            } else {
                // Single line itself exceeds MAX_SLICE_BYTES: return strictly byte-bounded UTF-8 prefix.
                (clip_utf8_bytes_safe(&redacted_full, MAX_SLICE_BYTES), redacted, 1, true)
            }
        }
    };
    let end_line = if returned_lines == 0 {
        sline.saturating_sub(1)
    } else {
        sline + returned_lines - 1
    };
    let has_more_lines = returned_lines > 0 && end_line < total_lines;
    let truncated = truncated_by_bytes || (requested_available == limit && has_more_lines);
    let next_start_line: Option<usize> = if has_more_lines {
        Some(end_line + 1)
    } else {
        None
    };

    // Record evidence range atomically so concurrent slices never suffer Lost Update.
    if returned_lines > 0 {
        vault.with_write_tx("record_evidence_slice", |tx| {
            let cur_json: Option<String> = tx
                .conn()
                .query_row(
                    "SELECT evidence_ledger_json FROM gc_leases WHERE lease_id = ?1 AND status = 'active'",
                    [lease_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| map_sqlite_err("slice_ledger_sel", e))?;
            if let Some(raw_ledger) = cur_json {
                let mut ledger = EvidenceLedger::from_json(&raw_ledger);
                ledger.record_slice(&clean_rel, sline as i64, end_line as i64);
                tx.conn()
                    .execute(
                        "UPDATE gc_leases
                         SET evidence_ledger_json = ?1, read_slices_count = read_slices_count + 1
                         WHERE lease_id = ?2 AND status = 'active'",
                        params![ledger.to_json(), lease_id],
                    )
                    .map_err(|e| map_sqlite_err("slice_ledger_upd", e))?;
            }
            Ok(())
        })?;
    }

    Ok(serde_json::json!({
        "trust": "data-only",
        "lease_id": lease_id,
        "dispatch_run_id": dispatch_run_id,
        "rel_path": clean_rel,
        "start_line": sline,
        "end_line": end_line,
        "line_count": returned_lines,
        "total_lines": total_lines,
        "truncated": truncated,
        "truncated_by_bytes": truncated_by_bytes,
        "next_start_line": next_start_line,
        "redacted": redacted,
        "content": safe,
    }))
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
        assert_eq!(
            extract_spawn_model(&s(&["new-conversation", "--model", "--", "--model=pro"])),
            None
        );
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
