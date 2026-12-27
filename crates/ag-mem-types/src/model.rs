use serde::{Deserialize, Serialize};
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    #[default]
    Project,
    Global,
}

impl Scope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::Global => "global",
        }
    }
}

impl FromStr for Scope {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "project" | "" => Ok(Self::Project),
            "global" => Ok(Self::Global),
            other => Err(format!("invalid scope: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MemoryKind {
    Decision,
    Gotcha,
    Architecture,
    Convention,
    Runbook,
    Episode,
}

impl MemoryKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Decision => "decision",
            Self::Gotcha => "gotcha",
            Self::Architecture => "architecture",
            Self::Convention => "convention",
            Self::Runbook => "runbook",
            Self::Episode => "episode",
        }
    }
}

impl FromStr for MemoryKind {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "decision" => Ok(Self::Decision),
            "gotcha" => Ok(Self::Gotcha),
            "architecture" => Ok(Self::Architecture),
            "convention" => Ok(Self::Convention),
            "runbook" => Ok(Self::Runbook),
            "episode" => Ok(Self::Episode),
            other => Err(format!("invalid kind: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum MemoryLayer {
    #[serde(rename = "L1_EPISODIC")]
    L1Episodic,
    #[serde(rename = "L2_SEMANTIC")]
    #[default]
    L2Semantic,
}

impl MemoryLayer {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::L1Episodic => "L1_EPISODIC",
            Self::L2Semantic => "L2_SEMANTIC",
        }
    }
}

impl FromStr for MemoryLayer {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "L1_EPISODIC" => Ok(Self::L1Episodic),
            "L2_SEMANTIC" | "" => Ok(Self::L2Semantic),
            other => Err(format!("invalid layer: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum MemoryStatus {
    #[default]
    Active,
    Archived,
    Superseded,
    Conflict,
}

impl MemoryStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Archived => "archived",
            Self::Superseded => "superseded",
            Self::Conflict => "conflict",
        }
    }
}

impl FromStr for MemoryStatus {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "active" | "" => Ok(Self::Active),
            "archived" => Ok(Self::Archived),
            "superseded" => Ok(Self::Superseded),
            "conflict" => Ok(Self::Conflict),
            other => Err(format!("invalid status: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DriftStatus {
    #[default]
    Ok,
    FileModified,
    PathMissing,
    SymbolMissing,
}

impl DriftStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::FileModified => "file_modified",
            Self::PathMissing => "path_missing",
            Self::SymbolMissing => "symbol_missing",
        }
    }
}

impl FromStr for DriftStatus {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ok" | "" => Ok(Self::Ok),
            "file_modified" => Ok(Self::FileModified),
            "path_missing" => Ok(Self::PathMissing),
            "symbol_missing" => Ok(Self::SymbolMissing),
            other => Err(format!("invalid drift_status: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FeedbackVerdict {
    Useful,
    Irrelevant,
    Outdated,
}

impl FromStr for FeedbackVerdict {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "useful" => Ok(Self::Useful),
            "irrelevant" => Ok(Self::Irrelevant),
            "outdated" => Ok(Self::Outdated),
            other => Err(format!("invalid verdict: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionAction {
    Dismiss,
    RelocateScope,
    Supersede,
}

impl FromStr for ResolutionAction {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "dismiss" => Ok(Self::Dismiss),
            "relocate_scope" => Ok(Self::RelocateScope),
            "supersede" => Ok(Self::Supersede),
            other => Err(format!("invalid resolution_action: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MemoryOrigin {
    CliHuman,
    #[default]
    McpAgent,
    GcFlash,
    GcPro,
    Import,
}

impl MemoryOrigin {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CliHuman => "cli_human",
            Self::McpAgent => "mcp_agent",
            Self::GcFlash => "gc_flash",
            Self::GcPro => "gc_pro",
            Self::Import => "import",
        }
    }
}

impl FromStr for MemoryOrigin {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "cli_human" => Ok(Self::CliHuman),
            "mcp_agent" | "" => Ok(Self::McpAgent),
            "gc_flash" => Ok(Self::GcFlash),
            "gc_pro" => Ok(Self::GcPro),
            "import" => Ok(Self::Import),
            other => Err(format!("invalid origin: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum QueryMode {
    #[default]
    PrecisionQuery,
    NaturalPrompt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum GcTriggerMode {
    #[default]
    Cron,
    Manual,
}

impl GcTriggerMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Cron => "cron",
            Self::Manual => "manual",
        }
    }
}

impl FromStr for GcTriggerMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "cron" | "" => Ok(Self::Cron),
            "manual" => Ok(Self::Manual),
            other => Err(format!("invalid trigger_mode: {other}")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingSurfacedItem {
    pub seq: i64,
    pub project_id: String,
    pub memory_id: String,
    pub trace_id: String,
    pub ts: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreGateCandidate {
    pub id: String,
    pub scope: String,
    pub raw_undampened: f64,
    pub score: f64,
    pub coverage: f64,
    pub domain_weight: f64,
    #[serde(default)]
    pub hit_count: i64,
    pub surfaced_count: i64,
    pub useful_count: i64,
    pub implicit_adopt_count: i64,
    pub pinned: bool,
    pub prev_surfaced: bool,
    pub blocked_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryRecord {
    pub doc_id: i64,
    pub id: String,
    pub project_id: String,
    pub scope: Scope,
    pub scope_branch: String,
    pub kind: MemoryKind,
    pub layer: MemoryLayer,
    pub status: MemoryStatus,
    pub pinned: bool,
    #[serde(default)]
    pub origin: MemoryOrigin,
    pub title: String,
    pub summary: String,
    pub why_context: String,
    pub body: String,
    pub search_aliases: String,
    pub paths: Vec<String>,
    pub symbols: Vec<String>,
    pub tags: Vec<String>,
    pub importance: i64,
    pub confidence: f64,
    pub supersedes_id: Option<String>,
    pub content_hash: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MemoryStateRecord {
    pub memory_id: String,
    pub drift_status: DriftStatus,
    pub drifted_since: i64,
    pub verified_at: i64,
    pub verified_binding: String,
    pub hit_count: i64,
    pub surfaced_count: i64,
    pub useful_count: i64,
    pub dismissed_count: i64,
    pub implicit_adopt_count: i64,
    pub last_hit_at: i64,
    pub last_surfaced_at: i64,
    pub last_feedback_at: i64,
    pub pin_proposed_at: i64,
    pub pin_proposal_reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryFull {
    #[serde(flatten)]
    pub memory: MemoryRecord,
    pub state: MemoryStateRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalEventRecord {
    pub id: i64,
    pub project_id: String,
    pub conversation_id: String,
    pub scope_branch: String,
    pub event_type: String,
    pub tool_name: String,
    pub target_paths: Vec<String>,
    pub payload_json: String,
    pub processed_state: String,
    pub lease_id: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalEpisodeRecord {
    pub episode_id: i64,
    pub project_id: String,
    pub conversation_id: String,
    pub scope_branch: String,
    pub title: String,
    pub summary: String,
    pub paths: Vec<String>,
    pub event_count: i64,
    pub edit_seq: i64,
    pub last_stop_edit_seq: i64,
    pub has_meaningful: bool,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectRecord {
    pub project_id: String,
    pub slug: String,
    pub root_path: String,
    pub remote_hash: String,
    pub default_branch: String,
    pub vault_file: String,
    pub pending_wal_count: i64,
    pub oldest_pending_ts: i64,
    pub last_seen_at: i64,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectRootRecord {
    pub root_path: String,
    pub project_id: String,
    pub is_worktree: bool,
    pub last_seen_at: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionSeenRecord {
    pub conv_hash: String,
    pub project_id: String,
    pub is_isolated_gate: bool,
    pub isolation_state: String,
    pub pins_injected: bool,
    #[serde(default)]
    pub pins_checked: bool,
    #[serde(default)]
    pub has_file_edits: bool,
    pub surfaced_ids: Vec<String>,
    pub adopted_ids: Vec<String>,
    pub last_surfaced_at: i64,
    #[serde(default = "default_next_surfaced_seq")]
    pub next_surfaced_seq: i64,
    #[serde(default)]
    pub pending_surfaced: Vec<PendingSurfacedItem>,
    #[serde(default)]
    pub last_recall_trace_id: String,
    pub user_why: String,
    pub user_why_seq: i64,
    pub flushed_why_seq: i64,
    pub last_failed_cats: Vec<String>,
    pub last_query_hash: String,
    pub last_topic_tokens: Vec<String>,
    pub last_search_inv: i64,
    pub last_inject_inv: i64,
    pub recall_inject_count: i64,
    pub transcript_inode: i64,
    pub transcript_offset: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingCmdRecord {
    pub cmd_key: String,
    pub conv_hash: String,
    pub conversation_id: String,
    pub project_id: String,
    pub scope_branch: String,
    pub step_idx: i64,
    pub cmd_cat: String,
    pub cmd_skeleton: String,
    pub status: String,
    pub task_id: String,
    pub created_at: i64,
    pub acked_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GcLeaseRecord {
    pub lease_id: String,
    pub project_id: String,
    pub owner_pid: i64,
    pub proc_start_us: i64,
    pub model_tier: String,
    pub event_ids: Vec<i64>,
    pub status: String,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    pub id: String,
    pub scope: Scope,
    pub project_id: String,
    pub slug: String,
    pub kind: MemoryKind,
    pub layer: MemoryLayer,
    pub scope_branch: String,
    pub pinned: bool,
    pub title: String,
    pub summary: String,
    pub paths: Vec<String>,
    pub symbols: Vec<String>,
    pub importance: i64,
    pub drift_status: DriftStatus,
    pub score: f64,
    pub coverage: f64,
    #[serde(default)]
    pub domain_weight: f64,
    pub updated_at: i64,
    pub matched_via: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagingHit {
    pub wal_id: String,
    pub episode_id: i64,
    pub project_id: String,
    pub slug: String,
    pub scope_branch: String,
    pub title: String,
    pub summary: String,
    pub paths: Vec<String>,
    pub score: f64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryEvent {
    pub id: i64,
    pub ts: i64,
    pub component: String,
    pub action: String,
    pub level: String,
    pub project_id: String,
    pub slug: String,
    pub conv_hash: String,
    pub duration_ms: f64,
    pub outcome: String,
    pub error: String,
    pub details_json: String,
}

fn default_next_surfaced_seq() -> i64 {
    1
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GcStateRecord {
    pub project_id: String,
    pub last_gc_at: i64,
    pub last_sweep_at: i64,
    pub last_sweep_outcome: String,
    pub fail_count: i64,
    pub next_retry_at: i64,
    pub last_outcome: String,
    pub dispatch_state: String,
    pub dispatch_conv_id: String,
    pub dispatched_at: i64,
    pub dispatch_pending_before: i64,
    pub dispatch_committed_before: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LearnedVocabEntry {
    pub term: String,
    pub kind: String,
    pub fts_atoms_json: String,
    pub target_clauses_json: String,
    pub support_count: i64,
    pub positive_hits: i64,
    pub negative_hits: i64,
    pub precision_ema: f64,
    pub source: String,
    pub status: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TuningPolicyRecord {
    pub scope_id: String,
    pub state: String,
    pub active_lane: String,
    pub active_version: i64,
    pub active_params_json: String,
    pub candidate_version: i64,
    pub candidate_key: String,
    pub candidate_params_json: String,
    pub previous_params_json: String,
    pub locked_keys_json: String,
    pub profile_json: String,
    pub canary_traffic_pct: i64,
    pub canary_started_at: i64,
    pub canary_traces: i64,
    pub control_traces: i64,
    pub baseline_objective: f64,
    pub candidate_objective: f64,
    pub cooldown_until: i64,
    pub rollback_count: i64,
    pub consecutive_rollbacks: i64,
    pub last_proposal_reason: String,
    pub last_transition_reason: String,
    pub updated_at: i64,
}

impl TuningPolicyRecord {
    pub fn default_for(scope_id: &str, now: i64) -> Self {
        Self {
            scope_id: scope_id.to_string(),
            state: "observing".to_string(),
            active_lane: "none".to_string(),
            active_version: 0,
            active_params_json: "{}".to_string(),
            candidate_version: 0,
            candidate_key: String::new(),
            candidate_params_json: "{}".to_string(),
            previous_params_json: "{}".to_string(),
            locked_keys_json: "[]".to_string(),
            profile_json: "{}".to_string(),
            canary_traffic_pct: 20,
            canary_started_at: 0,
            canary_traces: 0,
            control_traces: 0,
            baseline_objective: 0.0,
            candidate_objective: 0.0,
            cooldown_until: 0,
            rollback_count: 0,
            consecutive_rollbacks: 0,
            last_proposal_reason: String::new(),
            last_transition_reason: String::new(),
            updated_at: now,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RecallTraceRecord {
    pub trace_id: String,
    pub ts: i64,
    pub source: String,
    pub project_id: String,
    pub slug: String,
    pub conv_hash: String,
    pub turn_num: i64,
    pub turns_since_last_inject: i64,
    pub topic_jaccard_vs_prev: f64,
    pub query_hash: String,
    pub query_len_chars: i64,
    pub cjk_ratio: f64,
    pub slot_count: i64,
    pub domain_weight_total: f64,
    pub unmatched_bigram_ratio: f64,
    pub path_hint_count: i64,
    pub candidate_count: i64,
    pub injected_count: i64,
    pub staging_injected_count: i64,
    pub top_score: f64,
    pub top_cov: f64,
    pub top_dom_w: f64,
    pub gate_outcome: String,
    pub latency_ms: f64,
    pub policy_version: i64,
    pub arm: String,
    pub injected_ids_json: String,
    pub pre_gate_top_json: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RecallOutcomeRecord {
    pub id: i64,
    pub ts: i64,
    pub trace_id: String,
    pub project_id: String,
    pub memory_id: String,
    pub conv_hash: String,
    pub outcome_type: String,
    pub root_cause: String,
    pub latency_to_outcome_sec: i64,
    pub weight: f64,
    pub details_json: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GcRunRecord {
    pub run_id: String,
    pub ts: i64,
    pub trigger_mode: String,
    pub decision: String,
    pub skip_reason_code: String,
    pub due_project_id: String,
    pub due_slug: String,
    pub pending_before: i64,
    pub signal_score: f64,
    pub completed_sessions: i64,
    pub settled_dispatches: i64,
    pub swept_projects: i64,
    pub did_prune: bool,
    pub did_backup: bool,
    pub did_optimize: bool,
    pub spawned: bool,
    pub conversation_id: String,
    pub duration_ms: f64,
    pub readiness_json: String,
    pub error: String,
}
