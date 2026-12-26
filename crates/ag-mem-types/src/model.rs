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
