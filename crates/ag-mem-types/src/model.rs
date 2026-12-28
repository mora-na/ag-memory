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
}

impl MemoryKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Decision => "decision",
            Self::Gotcha => "gotcha",
            Self::Architecture => "architecture",
            Self::Convention => "convention",
            Self::Runbook => "runbook",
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
            other => Err(format!("invalid kind: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MemoryStatus {
    #[default]
    Active,
    ColdArchived,
    Archived,
    Superseded,
    Conflict,
}

impl MemoryStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::ColdArchived => "cold_archived",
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
            "cold_archived" => Ok(Self::ColdArchived),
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
    SymbolModified,
    FileModified,
    PathMissing,
    SymbolMissing,
    UnverifiedTtl,
}

impl DriftStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::SymbolModified => "symbol_modified",
            Self::FileModified => "file_modified",
            Self::PathMissing => "path_missing",
            Self::SymbolMissing => "symbol_missing",
            Self::UnverifiedTtl => "unverified_ttl",
        }
    }

    pub fn severity(&self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::UnverifiedTtl => 1,
            Self::FileModified => 2,
            Self::SymbolModified => 3,
            Self::SymbolMissing => 4,
            Self::PathMissing => 5,
        }
    }
}

impl FromStr for DriftStatus {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ok" | "" => Ok(Self::Ok),
            "symbol_modified" => Ok(Self::SymbolModified),
            "file_modified" => Ok(Self::FileModified),
            "path_missing" => Ok(Self::PathMissing),
            "symbol_missing" => Ok(Self::SymbolMissing),
            "unverified_ttl" => Ok(Self::UnverifiedTtl),
            other => Err(format!("invalid drift_status: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnchorKind {
    SymbolBlock,
    TypeSignature,
    ConfigKey,
    FileStripped,
    DirListing,
    PathExists,
}

impl AnchorKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SymbolBlock => "symbol_block",
            Self::TypeSignature => "type_signature",
            Self::ConfigKey => "config_key",
            Self::FileStripped => "file_stripped",
            Self::DirListing => "dir_listing",
            Self::PathExists => "path_exists",
        }
    }

    /// True for structural/symbol-level anchors (`symbol_block`, `type_signature`, `config_key`).
    pub fn is_precise_symbol(&self) -> bool {
        matches!(
            self,
            Self::SymbolBlock | Self::TypeSignature | Self::ConfigKey
        )
    }
}

impl FromStr for AnchorKind {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "symbol_block" => Ok(Self::SymbolBlock),
            "type_signature" => Ok(Self::TypeSignature),
            "config_key" => Ok(Self::ConfigKey),
            "file_stripped" => Ok(Self::FileStripped),
            "dir_listing" => Ok(Self::DirListing),
            "path_exists" => Ok(Self::PathExists),
            other => Err(format!("invalid anchor_kind: {other}")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryAnchorRecord {
    pub anchor_id: i64,
    pub memory_id: String,
    pub rel_path: String,
    pub symbol_name: String,
    pub anchor_kind: AnchorKind,
    pub block_hash: String,
    pub line_hint: i64,
    #[serde(default)]
    pub end_line: i64,
    pub updated_at: i64,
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
    #[serde(alias = "dream_flash")]
    GcFlash,
    #[serde(alias = "dream_pro")]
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
            "gc_flash" | "dream_flash" => Ok(Self::GcFlash),
            "gc_pro" | "dream_pro" => Ok(Self::GcPro),
            "import" => Ok(Self::Import),
            other => Err(format!("invalid origin: {other}")),
        }
    }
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
pub struct MemoryRecord {
    pub doc_id: i64,
    pub id: String,
    pub project_id: String,
    pub scope: Scope,
    pub scope_branch: String,
    pub kind: MemoryKind,
    pub status: MemoryStatus,
    pub pinned: bool,
    #[serde(default)]
    pub origin: MemoryOrigin,
    #[serde(default = "default_module_scope")]
    pub module_scope: String,
    #[serde(default = "default_revision")]
    pub revision: i64,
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
    #[serde(default)]
    pub superseded_by: Option<String>,
    #[serde(default)]
    pub distinct_reason: String,
    #[serde(default)]
    pub valid_from: i64,
    #[serde(default)]
    pub valid_until: i64,
    pub content_hash: String,
    pub created_at: i64,
    pub updated_at: i64,
}

fn default_module_scope() -> String {
    "_project".to_string()
}

fn default_revision() -> i64 {
    1
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MemoryStateRecord {
    pub memory_id: String,
    pub drift_status: DriftStatus,
    pub drifted_since: i64,
    pub verified_at: i64,
    #[serde(default)]
    pub last_checked_at: i64,
    pub hit_count: i64,
    pub useful_count: i64,
    pub dismissed_count: i64,
    pub last_hit_at: i64,
    pub last_feedback_at: i64,
    pub cold_archived_at: i64,
    pub cold_archive_reason: String,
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
pub struct ReconcileTicketRecord {
    pub token: String,
    pub project_id: String,
    pub content_hash: String,
    pub candidate_ids: Vec<String>,
    pub created_at: i64,
    pub expires_at: i64,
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
    #[serde(default)]
    pub canonical_remote_hash: String,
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

/// Conversation-wide session metadata (normalized; per-project state lives in `SessionProjectRecord`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionSeenRecord {
    pub conv_hash: String,
    pub is_isolated_gate: bool,
    pub isolation_state: String,
    pub user_why: String,
    pub user_why_seq: i64,
    pub transcript_inode: i64,
    pub transcript_offset: i64,
    pub compact_inode: i64,
    pub compact_offset: i64,
    pub session_turn_seq: i64,
    pub last_user_input_hash: String,
    pub last_initial_steps: i64,
    pub last_conclusion_hash: String,
    pub conclusion_emit_count: i64,
    pub updated_at: i64,
}

/// Per-`(conv_hash, project_id)` session activity, recall prefetch, command-failure,
/// and 3-Zone index injection state.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionProjectRecord {
    pub conv_hash: String,
    pub project_id: String,
    pub edit_count: i64,
    pub cmd_count: i64,
    pub plan_count: i64,
    pub flushed_why_seq: i64,
    pub last_failed_cats: Vec<String>,
    pub queried_paths: Vec<String>,
    pub last_index_epoch: i64,
    pub last_critical_epoch: i64,
    pub last_index_hash: String,
    pub last_index_turn: i64,
    pub last_index_step: i64,
    pub last_index_ts: i64,
    pub last_touched_at: i64,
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
    #[serde(default)]
    pub dispatch_run_id: String,
    #[serde(default)]
    pub batch_index: i64,
    #[serde(default)]
    pub pre_gov_digest: String,
    #[serde(default = "default_empty_json_obj")]
    pub evidence_ledger_json: String,
    #[serde(default)]
    pub committed_at: i64,
    #[serde(default)]
    pub read_slices_count: i64,
    pub status: String,
    pub created_at: i64,
    pub expires_at: i64,
}

fn default_empty_json_obj() -> String {
    "{}".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    pub id: String,
    pub scope: Scope,
    pub project_id: String,
    pub slug: String,
    pub kind: MemoryKind,
    #[serde(default)]
    pub status: MemoryStatus,
    pub scope_branch: String,
    #[serde(default = "default_module_scope")]
    pub module_scope: String,
    #[serde(default = "default_revision")]
    pub revision: i64,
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ToolMetricRecord {
    pub id: i64,
    pub ts: i64,
    pub project_id: String,
    pub slug: String,
    pub conv_hash: String,
    pub metric_type: String,
    pub detail_json: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GcStateRecord {
    pub project_id: String,
    pub last_gc_at: i64,
    #[serde(default)]
    pub last_audit_at: i64,
    pub last_sweep_at: i64,
    pub last_sweep_outcome: String,
    pub fail_count: i64,
    pub next_retry_at: i64,
    pub last_outcome: String,
    pub dispatch_state: String,
    #[serde(default)]
    pub dispatch_run_id: String,
    pub dispatch_conv_id: String,
    pub dispatched_at: i64,
    pub dispatch_pending_before: i64,
    pub dispatch_committed_before: i64,
    #[serde(default)]
    pub dispatch_reason: String,
    #[serde(default)]
    pub dispatch_pre_gov_digest: String,
    #[serde(default)]
    pub last_gov_digest: String,
    #[serde(default)]
    pub last_gov_settled_at: i64,
    #[serde(default)]
    pub gov_no_progress_count: i64,
    #[serde(default)]
    pub gov_cooldown_until: i64,
    pub updated_at: i64,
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
    pub spawned: bool,
    pub conversation_id: String,
    pub duration_ms: f64,
    pub readiness_json: String,
    pub error: String,
    #[serde(default)]
    pub settled_at: i64,
    #[serde(default)]
    pub settle_outcome: String,
    #[serde(default)]
    pub batches_committed: i64,
    #[serde(default)]
    pub distilled_events: i64,
    #[serde(default)]
    pub written_count: i64,
    #[serde(default)]
    pub verified_count: i64,
    #[serde(default)]
    pub rejected_count: i64,
    #[serde(default)]
    pub verification_rejected_count: i64,
    #[serde(default)]
    pub read_slices_count: i64,
    #[serde(default)]
    pub post_gov_digest: String,
}
