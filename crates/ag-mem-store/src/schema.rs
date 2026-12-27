use crate::fs_sec::{assert_not_symlink, enforce_file_mode_0600, ensure_dir_secure};
use crate::pin_guard::register_pin_udf;
use crate::vault::map_sqlite_err;
use ag_mem_types::{AppError, AppResult, DataLayout, ErrorCode, SCHEMA_VERSION};
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::{Connection, OpenFlags};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenProfile {
    HookRo,
    HookRw,
    McpRo,
    McpRw,
    AdminRo,
    AdminRw,
    TelemetryRo,
    TelemetryRw(u64),
}

impl OpenProfile {
    pub fn vault_busy_timeout_ms(self) -> u64 {
        match self {
            Self::HookRo => 150,
            Self::HookRw => 300,
            Self::McpRo => 1000,
            Self::McpRw | Self::AdminRw => 3000,
            Self::AdminRo => 2000,
            Self::TelemetryRo => 500,
            Self::TelemetryRw(ms) => ms.clamp(10, 500),
        }
    }

    pub fn runtime_busy_timeout_ms(self) -> u64 {
        match self {
            Self::HookRo => 150,
            Self::HookRw => 200,
            Self::McpRo => 1000,
            Self::McpRw | Self::AdminRw => 2000,
            Self::AdminRo => 1500,
            Self::TelemetryRo => 500,
            Self::TelemetryRw(ms) => ms.clamp(10, 500),
        }
    }

    pub fn cache_size_kib(self) -> i64 {
        match self {
            Self::HookRo | Self::HookRw | Self::AdminRo => -4000,
            Self::McpRo | Self::McpRw | Self::AdminRw => -8000,
            Self::TelemetryRo | Self::TelemetryRw(_) => -1000,
        }
    }

    pub fn runtime_cache_size_kib(self) -> i64 {
        match self {
            Self::TelemetryRo | Self::TelemetryRw(_) => -1000,
            _ => -2000,
        }
    }
}

pub fn install_ro_authorizer(conn: &Connection) {
    conn.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
        AuthAction::Select
        | AuthAction::Read { .. }
        | AuthAction::Function { .. }
        | AuthAction::Recursive => Authorization::Allow,
        AuthAction::Pragma {
            pragma_name: _,
            pragma_value,
        } => {
            if pragma_value.is_none() {
                Authorization::Allow
            } else {
                Authorization::Deny
            }
        }
        AuthAction::Transaction {
            operation: rusqlite::hooks::TransactionOperation::Begin,
        } => Authorization::Allow,
        _ => Authorization::Deny,
    }));
}

pub fn apply_common_pragmas(
    conn: &Connection,
    busy_timeout_ms: u64,
    cache_size_kib: i64,
    read_only: bool,
) -> AppResult<()> {
    let cache_neg = if cache_size_kib < 0 {
        cache_size_kib
    } else {
        -cache_size_kib
    };
    let mut base_sql = format!(
        "PRAGMA busy_timeout = {busy_timeout_ms};\n\
         PRAGMA temp_store = MEMORY;\n\
         PRAGMA cache_size = {cache_neg};\n\
         PRAGMA foreign_keys = ON;\n\
         PRAGMA recursive_triggers = ON;\n\
         PRAGMA trusted_schema = OFF;"
    );
    if read_only {
        base_sql.push_str("\nPRAGMA query_only = ON;");
    }
    conn.execute_batch(&base_sql)
        .map_err(|e| map_sqlite_err("apply_common_pragmas", e))?;

    if !read_only {
        let page_count: i64 = conn
            .query_row("PRAGMA page_count;", [], |r| r.get(0))
            .unwrap_or(1);
        if page_count == 0 {
            let _ = conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;");
        }

        let mut wal_err = None;
        for attempt in 0..25usize {
            let need_wal = conn
                .query_row("PRAGMA journal_mode;", [], |r| r.get::<_, String>(0))
                .map(|m| !m.eq_ignore_ascii_case("wal"))
                .unwrap_or(true);
            let sql = if need_wal {
                "PRAGMA journal_mode = WAL;\n\
                 PRAGMA synchronous = NORMAL;\n\
                 PRAGMA journal_size_limit = 8388608;"
            } else {
                "PRAGMA synchronous = NORMAL;\n\
                 PRAGMA journal_size_limit = 8388608;"
            };
            match conn.execute_batch(sql) {
                Ok(()) => {
                    wal_err = None;
                    break;
                }
                Err(e) => {
                    let transient = matches!(
                        &e,
                        rusqlite::Error::SqliteFailure(f, _)
                            if matches!(
                                f.code,
                                rusqlite::ErrorCode::DatabaseBusy
                                    | rusqlite::ErrorCode::DatabaseLocked
                            )
                    );
                    wal_err = Some(e);
                    if transient && attempt + 1 < 25 {
                        std::thread::sleep(std::time::Duration::from_millis(
                            10 + ((attempt as u64) % 5) * 3,
                        ));
                        continue;
                    }
                    break;
                }
            }
        }
        if let Some(e) = wal_err {
            return Err(map_sqlite_err("apply_wal_pragmas", e));
        }
    }
    Ok(())
}

pub const VAULT_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS vault_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS memories (
    doc_id INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL,
    scope TEXT NOT NULL CHECK (scope IN ('project', 'global')),
    scope_branch TEXT NOT NULL DEFAULT '*',
    kind TEXT NOT NULL CHECK (kind IN ('decision', 'gotcha', 'architecture', 'convention', 'runbook', 'episode')),
    layer TEXT NOT NULL CHECK (layer IN ('L1_EPISODIC', 'L2_SEMANTIC')),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'archived', 'superseded', 'conflict')),
    pinned INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
    origin TEXT NOT NULL DEFAULT 'mcp_agent' CHECK (origin IN ('cli_human', 'mcp_agent', 'gc_flash', 'gc_pro', 'import')),
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    why_context TEXT NOT NULL DEFAULT '',
    body TEXT NOT NULL DEFAULT '',
    search_aliases TEXT NOT NULL DEFAULT '',
    paths_json TEXT NOT NULL DEFAULT '[]',
    symbols_json TEXT NOT NULL DEFAULT '[]',
    tags_json TEXT NOT NULL DEFAULT '[]',
    importance INTEGER NOT NULL DEFAULT 3 CHECK (importance BETWEEN 1 AND 5),
    confidence REAL NOT NULL DEFAULT 0.8,
    supersedes_id TEXT REFERENCES memories(id) ON DELETE RESTRICT,
    content_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_mem_active_hash
    ON memories(project_id, scope_branch, content_hash)
    WHERE status = 'active';

CREATE UNIQUE INDEX IF NOT EXISTS idx_mem_conflict_dedup
    ON memories(project_id, supersedes_id, content_hash)
    WHERE status = 'conflict' AND supersedes_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_mem_proj_status
    ON memories(project_id, status, pinned, updated_at DESC);

CREATE TABLE IF NOT EXISTS memory_state (
    memory_id TEXT PRIMARY KEY REFERENCES memories(id) ON DELETE CASCADE,
    drift_status TEXT NOT NULL DEFAULT 'ok' CHECK (drift_status IN ('ok', 'file_modified', 'path_missing', 'symbol_missing')),
    drifted_since INTEGER NOT NULL DEFAULT 0,
    verified_at INTEGER NOT NULL DEFAULT 0,
    verified_binding TEXT NOT NULL DEFAULT '',
    hit_count INTEGER NOT NULL DEFAULT 0,
    surfaced_count INTEGER NOT NULL DEFAULT 0,
    useful_count INTEGER NOT NULL DEFAULT 0,
    dismissed_count INTEGER NOT NULL DEFAULT 0,
    implicit_adopt_count INTEGER NOT NULL DEFAULT 0,
    last_hit_at INTEGER NOT NULL DEFAULT 0,
    last_surfaced_at INTEGER NOT NULL DEFAULT 0,
    last_feedback_at INTEGER NOT NULL DEFAULT 0,
    pin_proposed_at INTEGER NOT NULL DEFAULT 0,
    pin_proposal_reason TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE TABLE IF NOT EXISTS memory_search_index (
    doc_id INTEGER PRIMARY KEY REFERENCES memories(doc_id) ON DELETE CASCADE,
    memory_id TEXT NOT NULL UNIQUE REFERENCES memories(id) ON DELETE CASCADE,
    idx_core TEXT NOT NULL,
    idx_alias TEXT NOT NULL,
    idx_detail TEXT NOT NULL,
    term_sig_blob BLOB NOT NULL,
    dedup_sig_blob BLOB NOT NULL
) STRICT;

CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
    idx_core,
    idx_alias,
    idx_detail,
    content='memory_search_index',
    content_rowid='doc_id',
    tokenize='unicode61 tokenchars ''_'''
);

CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts_vocab USING fts5vocab(memories_fts, row);

CREATE TRIGGER IF NOT EXISTS trg_mem_no_self_sup_i
BEFORE INSERT ON memories
WHEN NEW.supersedes_id IS NOT NULL AND NEW.supersedes_id = NEW.id
BEGIN
    SELECT RAISE(ABORT, 'SELF_SUPERSEDE: memory cannot supersede itself');
END;

CREATE TRIGGER IF NOT EXISTS trg_mem_no_self_sup_u
BEFORE UPDATE OF supersedes_id ON memories
WHEN NEW.supersedes_id IS NOT NULL AND NEW.supersedes_id = NEW.id
BEGIN
    SELECT RAISE(ABORT, 'SELF_SUPERSEDE: memory cannot supersede itself');
END;

CREATE TRIGGER IF NOT EXISTS trg_msi_guard_active_i
BEFORE INSERT ON memory_search_index
WHEN NOT EXISTS (SELECT 1 FROM memories WHERE doc_id = NEW.doc_id AND status = 'active')
BEGIN
    SELECT RAISE(ABORT, 'INDEX_INTEGRITY_ERROR: non-active memory cannot be indexed');
END;

CREATE TRIGGER IF NOT EXISTS trg_msi_guard_active_u
BEFORE UPDATE ON memory_search_index
WHEN NOT EXISTS (SELECT 1 FROM memories WHERE doc_id = NEW.doc_id AND status = 'active')
BEGIN
    SELECT RAISE(ABORT, 'INDEX_INTEGRITY_ERROR: non-active memory cannot be indexed');
END;

CREATE TRIGGER IF NOT EXISTS trg_mem_pin_bi
BEFORE INSERT ON memories
WHEN NEW.pinned = 1 AND ag_pin_admin_ok() = 0
BEGIN
    SELECT RAISE(ABORT, 'PIN_IMMUTABLE: inserting pinned=1 requires verified human CLI');
END;

CREATE TRIGGER IF NOT EXISTS trg_mem_pin_bu
BEFORE UPDATE ON memories
WHEN (OLD.pinned = 1 OR NEW.pinned = 1) AND ag_pin_admin_ok() = 0
BEGIN
    SELECT RAISE(ABORT, 'PIN_IMMUTABLE: pinned memory is immutable outside human CLI');
END;

CREATE TRIGGER IF NOT EXISTS trg_mem_pin_bd
BEFORE DELETE ON memories
WHEN OLD.pinned = 1 AND ag_pin_admin_ok() = 0
BEGIN
    SELECT RAISE(ABORT, 'PIN_IMMUTABLE: cannot delete pinned memory outside human CLI');
END;

CREATE TRIGGER IF NOT EXISTS trg_mem_state_ai
AFTER INSERT ON memories
BEGIN
    INSERT INTO memory_state(memory_id, verified_at)
    VALUES (NEW.id, NEW.created_at);
END;

CREATE TRIGGER IF NOT EXISTS trg_mem_status_clean_idx
AFTER UPDATE OF status ON memories
WHEN NEW.status != 'active'
BEGIN
    DELETE FROM memory_search_index WHERE doc_id = OLD.doc_id;
END;

CREATE TRIGGER IF NOT EXISTS trg_msi_ai
AFTER INSERT ON memory_search_index
BEGIN
    INSERT INTO memories_fts(rowid, idx_core, idx_alias, idx_detail)
    VALUES (NEW.doc_id, NEW.idx_core, NEW.idx_alias, NEW.idx_detail);
END;

CREATE TRIGGER IF NOT EXISTS trg_msi_ad
AFTER DELETE ON memory_search_index
BEGIN
    INSERT INTO memories_fts(memories_fts, rowid, idx_core, idx_alias, idx_detail)
    VALUES ('delete', OLD.doc_id, OLD.idx_core, OLD.idx_alias, OLD.idx_detail);
END;

CREATE TRIGGER IF NOT EXISTS trg_msi_au
AFTER UPDATE ON memory_search_index
BEGIN
    INSERT INTO memories_fts(memories_fts, rowid, idx_core, idx_alias, idx_detail)
    VALUES ('delete', OLD.doc_id, OLD.idx_core, OLD.idx_alias, OLD.idx_detail);
    INSERT INTO memories_fts(rowid, idx_core, idx_alias, idx_detail)
    VALUES (NEW.doc_id, NEW.idx_core, NEW.idx_alias, NEW.idx_detail);
END;

CREATE TABLE IF NOT EXISTS gc_leases (
    lease_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    owner_pid INTEGER NOT NULL,
    proc_start_us INTEGER NOT NULL DEFAULT 0,
    model_tier TEXT NOT NULL DEFAULT 'flash',
    event_ids_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'committed', 'released', 'expired')),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_gc_leases_status ON gc_leases(status, expires_at);

CREATE TABLE IF NOT EXISTS wal_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL,
    conversation_id TEXT NOT NULL,
    scope_branch TEXT NOT NULL DEFAULT '*',
    event_type TEXT NOT NULL,
    tool_name TEXT NOT NULL DEFAULT '',
    target_paths_json TEXT NOT NULL DEFAULT '[]',
    payload_json TEXT NOT NULL DEFAULT '{}',
    processed_state TEXT NOT NULL DEFAULT 'pending' CHECK (processed_state IN ('pending', 'leased', 'distilled', 'pruned')),
    lease_id TEXT REFERENCES gc_leases(lease_id) ON DELETE SET NULL,
    created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_wal_events_pending
    ON wal_events(project_id, processed_state, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_wal_events_conv
    ON wal_events(project_id, conversation_id, created_at ASC);

CREATE TABLE IF NOT EXISTS wal_episodes (
    episode_id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL,
    conversation_id TEXT NOT NULL,
    scope_branch TEXT NOT NULL DEFAULT '*',
    title TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    idx_text TEXT NOT NULL DEFAULT '',
    paths_json TEXT NOT NULL DEFAULT '[]',
    event_count INTEGER NOT NULL DEFAULT 0,
    edit_seq INTEGER NOT NULL DEFAULT 0,
    last_stop_edit_seq INTEGER NOT NULL DEFAULT 0,
    has_meaningful INTEGER NOT NULL DEFAULT 0 CHECK (has_meaningful IN (0, 1)),
    updated_at INTEGER NOT NULL,
    UNIQUE(project_id, conversation_id)
) STRICT;

CREATE VIRTUAL TABLE IF NOT EXISTS wal_staging_fts USING fts5(
    title,
    summary,
    idx_text,
    content='wal_episodes',
    content_rowid='episode_id',
    tokenize='unicode61 tokenchars ''_'''
);

CREATE TRIGGER IF NOT EXISTS trg_wep_ai
AFTER INSERT ON wal_episodes
BEGIN
    INSERT INTO wal_staging_fts(rowid, title, summary, idx_text)
    VALUES (NEW.episode_id, NEW.title, NEW.summary, NEW.idx_text);
END;

CREATE TRIGGER IF NOT EXISTS trg_wep_ad
AFTER DELETE ON wal_episodes
BEGIN
    INSERT INTO wal_staging_fts(wal_staging_fts, rowid, title, summary, idx_text)
    VALUES ('delete', OLD.episode_id, OLD.title, OLD.summary, OLD.idx_text);
END;

CREATE TRIGGER IF NOT EXISTS trg_wep_au
AFTER UPDATE ON wal_episodes
BEGIN
    INSERT INTO wal_staging_fts(wal_staging_fts, rowid, title, summary, idx_text)
    VALUES ('delete', OLD.episode_id, OLD.title, OLD.summary, OLD.idx_text);
    INSERT INTO wal_staging_fts(rowid, title, summary, idx_text)
    VALUES (NEW.episode_id, NEW.title, NEW.summary, NEW.idx_text);
END;

CREATE TABLE IF NOT EXISTS wal_idempotency (
    idempotency_key TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_wal_idem_exp ON wal_idempotency(expires_at);

CREATE TABLE IF NOT EXISTS vault_learned_vocab (
    term TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('cjk_compound', 'cooccur_alias')),
    fts_atoms_json TEXT NOT NULL DEFAULT '[]',
    target_clauses_json TEXT NOT NULL DEFAULT '[]',
    support_count INTEGER NOT NULL DEFAULT 1 CHECK (support_count >= 1),
    positive_hits INTEGER NOT NULL DEFAULT 0 CHECK (positive_hits >= 0),
    negative_hits INTEGER NOT NULL DEFAULT 0 CHECK (negative_hits >= 0),
    precision_ema REAL NOT NULL DEFAULT 0.70 CHECK (precision_ema >= 0.0 AND precision_ema <= 1.0),
    source TEXT NOT NULL DEFAULT 'corpus_pmi' CHECK (source IN ('corpus_pmi', 'alias_cooccur', 'rescue_click')),
    status TEXT NOT NULL DEFAULT 'candidate' CHECK (status IN ('candidate', 'active', 'demoted')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_vault_learned_vocab_status
    ON vault_learned_vocab(status, precision_ema DESC, support_count DESC);
"#;

pub const RUNTIME_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS runtime_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS projects (
    project_id TEXT PRIMARY KEY,
    slug TEXT NOT NULL,
    root_path TEXT NOT NULL,
    remote_hash TEXT NOT NULL DEFAULT '',
    default_branch TEXT NOT NULL DEFAULT 'main',
    vault_file TEXT NOT NULL,
    pending_wal_count INTEGER NOT NULL DEFAULT 0,
    oldest_pending_ts INTEGER NOT NULL DEFAULT 0,
    last_seen_at INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_projects_root ON projects(root_path);
CREATE INDEX IF NOT EXISTS idx_projects_slug ON projects(slug);

CREATE TABLE IF NOT EXISTS project_roots (
    root_path TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(project_id) ON DELETE CASCADE,
    is_worktree INTEGER NOT NULL DEFAULT 0 CHECK (is_worktree IN (0, 1)),
    last_seen_at INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE INDEX IF NOT EXISTS idx_project_roots_pid
    ON project_roots(project_id, is_worktree, last_seen_at DESC);

CREATE TABLE IF NOT EXISTS session_seen (
    conv_hash TEXT PRIMARY KEY,
    project_id TEXT NOT NULL DEFAULT '',
    is_isolated_gate INTEGER NOT NULL DEFAULT 0 CHECK (is_isolated_gate IN (0, 1)),
    isolation_state TEXT NOT NULL DEFAULT 'unknown',
    pins_injected INTEGER NOT NULL DEFAULT 0 CHECK (pins_injected IN (0, 1)),
    pins_checked INTEGER NOT NULL DEFAULT 0 CHECK (pins_checked IN (0, 1)),
    has_file_edits INTEGER NOT NULL DEFAULT 0 CHECK (has_file_edits IN (0, 1)),
    surfaced_ids_json TEXT NOT NULL DEFAULT '[]',
    adopted_ids_json TEXT NOT NULL DEFAULT '[]',
    last_surfaced_at INTEGER NOT NULL DEFAULT 0,
    next_surfaced_seq INTEGER NOT NULL DEFAULT 1 CHECK (next_surfaced_seq >= 1),
    pending_surfaced_json TEXT NOT NULL DEFAULT '[]',
    last_recall_trace_id TEXT NOT NULL DEFAULT '',
    user_why TEXT NOT NULL DEFAULT '',
    user_why_seq INTEGER NOT NULL DEFAULT 0,
    flushed_why_seq INTEGER NOT NULL DEFAULT 0,
    last_failed_cats_json TEXT NOT NULL DEFAULT '[]',
    last_query_hash TEXT NOT NULL DEFAULT '',
    last_topic_tokens TEXT NOT NULL DEFAULT '[]',
    last_search_inv INTEGER NOT NULL DEFAULT -1,
    last_inject_inv INTEGER NOT NULL DEFAULT -1,
    recall_inject_count INTEGER NOT NULL DEFAULT 0,
    transcript_inode INTEGER NOT NULL DEFAULT 0,
    transcript_offset INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_session_seen_updated ON session_seen(updated_at);

CREATE TABLE IF NOT EXISTS pending_cmds (
    cmd_key TEXT PRIMARY KEY,
    conv_hash TEXT NOT NULL,
    conversation_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    scope_branch TEXT NOT NULL DEFAULT '*',
    step_idx INTEGER NOT NULL,
    cmd_cat TEXT NOT NULL,
    cmd_skeleton TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'backgrounded', 'acked', 'expired')),
    task_id TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    acked_at INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE INDEX IF NOT EXISTS idx_pending_cmds_conv ON pending_cmds(conv_hash, status);

CREATE TABLE IF NOT EXISTS coord_leases (
    lease_name TEXT PRIMARY KEY,
    owner_pid INTEGER NOT NULL,
    proc_start_us INTEGER NOT NULL,
    acquired_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS gc_state (
    project_id TEXT PRIMARY KEY REFERENCES projects(project_id) ON DELETE CASCADE,
    last_gc_at INTEGER NOT NULL DEFAULT 0,
    last_sweep_at INTEGER NOT NULL DEFAULT 0,
    last_sweep_outcome TEXT NOT NULL DEFAULT '',
    fail_count INTEGER NOT NULL DEFAULT 0 CHECK (fail_count >= 0),
    next_retry_at INTEGER NOT NULL DEFAULT 0,
    last_outcome TEXT NOT NULL DEFAULT '',
    dispatch_state TEXT NOT NULL DEFAULT 'idle'
        CHECK (dispatch_state IN ('idle', 'dispatched', 'timeout_reclaimed', 'spawn_failed')),
    dispatch_conv_id TEXT NOT NULL DEFAULT '',
    dispatched_at INTEGER NOT NULL DEFAULT 0,
    dispatch_pending_before INTEGER NOT NULL DEFAULT 0,
    dispatch_committed_before INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_gc_state_dispatch
    ON gc_state(dispatch_state, dispatched_at);

CREATE TABLE IF NOT EXISTS tuning_policies (
    scope_id TEXT PRIMARY KEY,
    state TEXT NOT NULL DEFAULT 'observing'
        CHECK (state IN ('observing', 'proposing', 'replaying', 'canary', 'promoted', 'rolled_back', 'frozen')),
    active_lane TEXT NOT NULL DEFAULT 'none'
        CHECK (active_lane IN ('none', 'recall_canary', 'gc_window')),
    active_version INTEGER NOT NULL DEFAULT 0 CHECK (active_version >= 0),
    active_params_json TEXT NOT NULL DEFAULT '{}',
    candidate_version INTEGER NOT NULL DEFAULT 0 CHECK (candidate_version >= 0),
    candidate_key TEXT NOT NULL DEFAULT '',
    candidate_params_json TEXT NOT NULL DEFAULT '{}',
    previous_params_json TEXT NOT NULL DEFAULT '{}',
    locked_keys_json TEXT NOT NULL DEFAULT '[]',
    profile_json TEXT NOT NULL DEFAULT '{}',
    canary_traffic_pct INTEGER NOT NULL DEFAULT 20 CHECK (canary_traffic_pct BETWEEN 5 AND 50),
    canary_started_at INTEGER NOT NULL DEFAULT 0,
    canary_traces INTEGER NOT NULL DEFAULT 0 CHECK (canary_traces >= 0),
    control_traces INTEGER NOT NULL DEFAULT 0 CHECK (control_traces >= 0),
    baseline_objective REAL NOT NULL DEFAULT 0.0,
    candidate_objective REAL NOT NULL DEFAULT 0.0,
    cooldown_until INTEGER NOT NULL DEFAULT 0,
    rollback_count INTEGER NOT NULL DEFAULT 0 CHECK (rollback_count >= 0),
    consecutive_rollbacks INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_rollbacks >= 0),
    last_proposal_reason TEXT NOT NULL DEFAULT '',
    last_transition_reason TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL
) STRICT;
"#;

pub const TELEMETRY_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS telemetry_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    component TEXT NOT NULL,
    action TEXT NOT NULL,
    level TEXT NOT NULL DEFAULT 'info',
    project_id TEXT NOT NULL DEFAULT '',
    slug TEXT NOT NULL DEFAULT '',
    conv_hash TEXT NOT NULL DEFAULT '',
    duration_ms REAL NOT NULL DEFAULT 0.0,
    outcome TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    details_json TEXT NOT NULL DEFAULT '{}'
) STRICT;

CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_comp ON events(component, ts DESC);

CREATE TABLE IF NOT EXISTS recall_traces (
    trace_id TEXT PRIMARY KEY,
    ts INTEGER NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('hook_pre_invocation', 'mcp_search')),
    project_id TEXT NOT NULL DEFAULT '',
    slug TEXT NOT NULL DEFAULT '',
    conv_hash TEXT NOT NULL DEFAULT '',
    turn_num INTEGER NOT NULL DEFAULT 0,
    turns_since_last_inject INTEGER NOT NULL DEFAULT -1,
    topic_jaccard_vs_prev REAL NOT NULL DEFAULT 0.0 CHECK (topic_jaccard_vs_prev >= 0.0 AND topic_jaccard_vs_prev <= 1.0),
    query_hash TEXT NOT NULL DEFAULT '',
    query_len_chars INTEGER NOT NULL DEFAULT 0 CHECK (query_len_chars >= 0),
    cjk_ratio REAL NOT NULL DEFAULT 0.0 CHECK (cjk_ratio >= 0.0 AND cjk_ratio <= 1.0),
    slot_count INTEGER NOT NULL DEFAULT 0 CHECK (slot_count >= 0),
    domain_weight_total REAL NOT NULL DEFAULT 0.0 CHECK (domain_weight_total >= 0.0),
    unmatched_bigram_ratio REAL NOT NULL DEFAULT 0.0 CHECK (unmatched_bigram_ratio >= 0.0 AND unmatched_bigram_ratio <= 1.0),
    path_hint_count INTEGER NOT NULL DEFAULT 0 CHECK (path_hint_count >= 0),
    candidate_count INTEGER NOT NULL DEFAULT 0 CHECK (candidate_count >= 0),
    injected_count INTEGER NOT NULL DEFAULT 0 CHECK (injected_count >= 0),
    staging_injected_count INTEGER NOT NULL DEFAULT 0 CHECK (staging_injected_count >= 0),
    top_score REAL NOT NULL DEFAULT 0.0,
    top_cov REAL NOT NULL DEFAULT 0.0,
    top_dom_w REAL NOT NULL DEFAULT 0.0,
    gate_outcome TEXT NOT NULL
        CHECK (gate_outcome IN (
            'recalled', 'no_match', 'skipped_cooldown', 'skipped_same_topic',
            'skipped_max_injections', 'skipped_empty_tokens', 'mcp_hits', 'mcp_empty'
        )),
    latency_ms REAL NOT NULL DEFAULT 0.0 CHECK (latency_ms >= 0.0),
    policy_version INTEGER NOT NULL DEFAULT 0,
    arm TEXT NOT NULL DEFAULT 'control' CHECK (arm IN ('control', 'canary')),
    injected_ids_json TEXT NOT NULL DEFAULT '[]',
    pre_gate_top_json TEXT NOT NULL DEFAULT '[]'
) STRICT;

CREATE INDEX IF NOT EXISTS idx_rtraces_proj_ts ON recall_traces(project_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_rtraces_conv_ts ON recall_traces(conv_hash, ts DESC);
CREATE INDEX IF NOT EXISTS idx_rtraces_ts ON recall_traces(ts DESC);

CREATE TABLE IF NOT EXISTS recall_outcomes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    trace_id TEXT NOT NULL DEFAULT '',
    project_id TEXT NOT NULL DEFAULT '',
    memory_id TEXT NOT NULL,
    conv_hash TEXT NOT NULL DEFAULT '',
    outcome_type TEXT NOT NULL
        CHECK (outcome_type IN (
            'mcp_get_click', 'implicit_adopt', 'feedback_useful',
            'feedback_irrelevant', 'feedback_outdated', 'rescue_search'
        )),
    root_cause TEXT NOT NULL DEFAULT 'none'
        CHECK (root_cause IN ('none', 'gate_filtered', 'lexical_or_vocab_gap', 'corpus_missing_or_stale')),
    latency_to_outcome_sec INTEGER NOT NULL DEFAULT 0 CHECK (latency_to_outcome_sec >= 0),
    weight REAL NOT NULL DEFAULT 1.0,
    details_json TEXT NOT NULL DEFAULT '{}'
) STRICT;

CREATE INDEX IF NOT EXISTS idx_routcomes_proj_ts ON recall_outcomes(project_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_routcomes_trace ON recall_outcomes(trace_id);
CREATE INDEX IF NOT EXISTS idx_routcomes_mem_ts ON recall_outcomes(memory_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_routcomes_ts ON recall_outcomes(ts DESC);

CREATE TABLE IF NOT EXISTS gc_runs (
    run_id TEXT PRIMARY KEY,
    ts INTEGER NOT NULL,
    trigger_mode TEXT NOT NULL CHECK (trigger_mode IN ('cron', 'manual')),
    decision TEXT NOT NULL
        CHECK (decision IN (
            'dispatched', 'idle', 'quiescent_deferred', 'backoff_deferred',
            'already_dispatched', 'busy_lease_held', 'spawn_failed', 'work_due_no_spawn'
        )),
    skip_reason_code TEXT NOT NULL DEFAULT '',
    due_project_id TEXT NOT NULL DEFAULT '',
    due_slug TEXT NOT NULL DEFAULT '',
    pending_before INTEGER NOT NULL DEFAULT 0 CHECK (pending_before >= 0),
    signal_score REAL NOT NULL DEFAULT 0.0 CHECK (signal_score >= 0.0),
    completed_sessions INTEGER NOT NULL DEFAULT 0 CHECK (completed_sessions >= 0),
    settled_dispatches INTEGER NOT NULL DEFAULT 0 CHECK (settled_dispatches >= 0),
    swept_projects INTEGER NOT NULL DEFAULT 0 CHECK (swept_projects >= 0),
    did_prune INTEGER NOT NULL DEFAULT 0 CHECK (did_prune IN (0, 1)),
    did_backup INTEGER NOT NULL DEFAULT 0 CHECK (did_backup IN (0, 1)),
    did_optimize INTEGER NOT NULL DEFAULT 0 CHECK (did_optimize IN (0, 1)),
    spawned INTEGER NOT NULL DEFAULT 0 CHECK (spawned IN (0, 1)),
    conversation_id TEXT NOT NULL DEFAULT '',
    duration_ms REAL NOT NULL DEFAULT 0.0 CHECK (duration_ms >= 0.0),
    readiness_json TEXT NOT NULL DEFAULT '[]',
    error TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE INDEX IF NOT EXISTS idx_gc_runs_ts ON gc_runs(ts DESC);
CREATE INDEX IF NOT EXISTS idx_gc_runs_proj_ts ON gc_runs(due_project_id, ts DESC);
"#;

enum SchemaCheck {
    Match,
    Incompatible(u32),
    Uninitialized,
}

fn check_schema_version_once(conn: &Connection, meta_table: &str) -> AppResult<SchemaCheck> {
    let sql = format!("SELECT value FROM {meta_table} WHERE key = 'schema_version'");
    match conn.query_row(&sql, [], |r| r.get::<_, String>(0)) {
        Ok(ver) => {
            let parsed = ver.parse::<u32>().unwrap_or(0);
            if parsed == SCHEMA_VERSION {
                Ok(SchemaCheck::Match)
            } else {
                Ok(SchemaCheck::Incompatible(parsed))
            }
        }
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(SchemaCheck::Uninitialized),
        Err(e) => {
            let msg = e.to_string().to_ascii_lowercase();
            if msg.contains("no such table") {
                Ok(SchemaCheck::Uninitialized)
            } else {
                Err(map_sqlite_err(&format!("check_schema:{meta_table}"), e))
            }
        }
    }
}

pub fn init_vault_schema(conn: &Connection) -> AppResult<()> {
    match check_schema_version_once(conn, "vault_meta")? {
        SchemaCheck::Match => return Ok(()),
        SchemaCheck::Incompatible(v) => {
            return Err(AppError::coded(
                ErrorCode::SchemaMismatch,
                format!(
                    "incompatible schema version {v} in vault_meta (expected {SCHEMA_VERSION}); run `ag-memory install` or `ag-memory doctor --fix` to migrate"
                ),
            ));
        }
        SchemaCheck::Uninitialized => {}
    }
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| map_sqlite_err("init_vault_begin", e))?;
    let res = (|| -> AppResult<()> {
        match check_schema_version_once(conn, "vault_meta")? {
            SchemaCheck::Match => return Ok(()),
            SchemaCheck::Incompatible(v) => {
                return Err(AppError::coded(
                    ErrorCode::SchemaMismatch,
                    format!(
                        "incompatible schema version {v} in vault_meta (expected {SCHEMA_VERSION})"
                    ),
                ));
            }
            SchemaCheck::Uninitialized => {}
        }
        conn.execute_batch(VAULT_DDL)
            .map_err(|e| map_sqlite_err("init_vault_ddl", e))?;
        conn.execute(
            "INSERT INTO vault_meta(key, value) VALUES ('schema_version', ?1)
             ON CONFLICT(key) DO NOTHING",
            [SCHEMA_VERSION.to_string()],
        )
        .map_err(|e| map_sqlite_err("init_vault_ver", e))?;
        Ok(())
    })();
    match res {
        Ok(()) => {
            conn.execute_batch("COMMIT;")
                .map_err(|e| map_sqlite_err("init_vault_commit", e))?;
            verify_schema_version(conn, "vault_meta")
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

pub fn init_runtime_schema(conn: &Connection) -> AppResult<()> {
    match check_schema_version_once(conn, "runtime_meta")? {
        SchemaCheck::Match => return Ok(()),
        SchemaCheck::Incompatible(v) => {
            return Err(AppError::coded(
                ErrorCode::SchemaMismatch,
                format!(
                    "incompatible schema version {v} in runtime_meta (expected {SCHEMA_VERSION}); run `ag-memory install` or `ag-memory doctor --fix` to migrate"
                ),
            ));
        }
        SchemaCheck::Uninitialized => {}
    }
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| map_sqlite_err("init_runtime_begin", e))?;
    let res = (|| -> AppResult<()> {
        match check_schema_version_once(conn, "runtime_meta")? {
            SchemaCheck::Match => return Ok(()),
            SchemaCheck::Incompatible(v) => {
                return Err(AppError::coded(
                    ErrorCode::SchemaMismatch,
                    format!(
                        "incompatible schema version {v} in runtime_meta (expected {SCHEMA_VERSION})"
                    ),
                ));
            }
            SchemaCheck::Uninitialized => {}
        }
        conn.execute_batch(RUNTIME_DDL)
            .map_err(|e| map_sqlite_err("init_runtime_ddl", e))?;
        conn.execute(
            "INSERT INTO runtime_meta(key, value) VALUES ('schema_version', ?1)
             ON CONFLICT(key) DO NOTHING",
            [SCHEMA_VERSION.to_string()],
        )
        .map_err(|e| map_sqlite_err("init_runtime_ver", e))?;
        Ok(())
    })();
    match res {
        Ok(()) => {
            conn.execute_batch("COMMIT;")
                .map_err(|e| map_sqlite_err("init_runtime_commit", e))?;
            verify_schema_version(conn, "runtime_meta")
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

pub fn init_telemetry_schema(conn: &Connection) -> AppResult<()> {
    match check_schema_version_once(conn, "telemetry_meta")? {
        SchemaCheck::Match => return Ok(()),
        SchemaCheck::Incompatible(v) => {
            return Err(AppError::coded(
                ErrorCode::SchemaMismatch,
                format!(
                    "incompatible schema version {v} in telemetry_meta (expected {SCHEMA_VERSION}); run `ag-memory install` or `ag-memory doctor --fix` to migrate"
                ),
            ));
        }
        SchemaCheck::Uninitialized => {}
    }
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| map_sqlite_err("init_telemetry_begin", e))?;
    let res = (|| -> AppResult<()> {
        match check_schema_version_once(conn, "telemetry_meta")? {
            SchemaCheck::Match => return Ok(()),
            SchemaCheck::Incompatible(v) => {
                return Err(AppError::coded(
                    ErrorCode::SchemaMismatch,
                    format!(
                        "incompatible schema version {v} in telemetry_meta (expected {SCHEMA_VERSION})"
                    ),
                ));
            }
            SchemaCheck::Uninitialized => {}
        }
        conn.execute_batch(TELEMETRY_DDL)
            .map_err(|e| map_sqlite_err("init_telemetry_ddl", e))?;
        conn.execute(
            "INSERT INTO telemetry_meta(key, value) VALUES ('schema_version', ?1)
             ON CONFLICT(key) DO NOTHING",
            [SCHEMA_VERSION.to_string()],
        )
        .map_err(|e| map_sqlite_err("init_telemetry_ver", e))?;
        Ok(())
    })();
    match res {
        Ok(()) => {
            conn.execute_batch("COMMIT;")
                .map_err(|e| map_sqlite_err("init_telemetry_commit", e))?;
            verify_schema_version(conn, "telemetry_meta")
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// Strict read-only schema check (max 5 short retries ONLY on concurrent-init `"no such table"`).
/// Properly surfaces `DbBusy`, `IndexIntegrityError`, and `StorageIo` instead of mislabeling as `SchemaMismatch`.
pub fn verify_schema_version(conn: &Connection, meta_table: &str) -> AppResult<()> {
    let sql = format!("SELECT value FROM {meta_table} WHERE key = 'schema_version'");
    for attempt in 0..6usize {
        match conn.query_row(&sql, [], |r| r.get::<_, String>(0)) {
            Ok(ver) => {
                let parsed = ver.parse::<u32>().unwrap_or(0);
                if parsed != SCHEMA_VERSION {
                    return Err(AppError::coded(
                        ErrorCode::SchemaMismatch,
                        format!(
                            "incompatible schema version {parsed} in {meta_table} (expected {SCHEMA_VERSION})"
                        ),
                    ));
                }
                return Ok(());
            }
            Err(rusqlite::Error::QueryReturnedNoRows) => {
                if attempt < 5 {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    continue;
                }
                return Err(AppError::coded(
                    ErrorCode::SchemaMismatch,
                    format!("missing schema_version in {meta_table}"),
                ));
            }
            Err(e) => {
                let msg = e.to_string().to_ascii_lowercase();
                if msg.contains("no such table") {
                    if attempt < 5 {
                        std::thread::sleep(std::time::Duration::from_millis(20));
                        continue;
                    }
                    return Err(AppError::coded(
                        ErrorCode::SchemaMismatch,
                        format!("missing {meta_table} table: {e}"),
                    ));
                }
                return Err(map_sqlite_err(&format!("verify_schema:{meta_table}"), e));
            }
        }
    }
    Err(AppError::coded(
        ErrorCode::SchemaMismatch,
        format!("missing schema_version in {meta_table}"),
    ))
}

fn has_column(conn: &Connection, table: &str, col: &str) -> bool {
    let sql = format!("PRAGMA table_info({table});");
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return false;
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) else {
        return false;
    };
    #[allow(clippy::let_and_return)]
    let found = rows.flatten().any(|c| c == col);
    found
}

/// Idempotent SQLite migration for a Vault DB from Schema v7 -> v8.
/// Adds `memories.origin` and `vault_learned_vocab` STRICT table with ZERO FTS rebuild.
pub fn migrate_vault_v7_to_v8(path: &Path) -> AppResult<bool> {
    if !path.exists() {
        return Ok(false);
    }
    assert_not_symlink(path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn =
        Connection::open_with_flags(path, flags).map_err(|e| map_sqlite_err("mig_vault_open", e))?;
    apply_common_pragmas(&conn, 3000, -8000, false)?;
    register_pin_udf(&conn)?;

    match check_schema_version_once(&conn, "vault_meta")? {
        SchemaCheck::Match => return Ok(false),
        SchemaCheck::Incompatible(7) => {}
        SchemaCheck::Incompatible(other) => {
            return Err(AppError::coded(
                ErrorCode::SchemaMismatch,
                format!(
                    "cannot migrate vault {} from unsupported schema version {other} (expected 7)",
                    path.display()
                ),
            ));
        }
        SchemaCheck::Uninitialized => {
            init_vault_schema(&conn)?;
            return Ok(true);
        }
    }

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| map_sqlite_err("mig_vault_begin", e))?;
    let res = (|| -> AppResult<()> {
        if !has_column(&conn, "memories", "origin") {
            conn.execute_batch(
                "ALTER TABLE memories ADD COLUMN origin TEXT NOT NULL DEFAULT 'mcp_agent'
                 CHECK (origin IN ('cli_human', 'mcp_agent', 'gc_flash', 'gc_pro', 'import'));",
            )
            .map_err(|e| map_sqlite_err("mig_vault_origin_col", e))?;
        }
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS vault_learned_vocab (
                term TEXT PRIMARY KEY,
                kind TEXT NOT NULL CHECK (kind IN ('cjk_compound', 'cooccur_alias')),
                fts_atoms_json TEXT NOT NULL DEFAULT '[]',
                target_clauses_json TEXT NOT NULL DEFAULT '[]',
                support_count INTEGER NOT NULL DEFAULT 1 CHECK (support_count >= 1),
                positive_hits INTEGER NOT NULL DEFAULT 0 CHECK (positive_hits >= 0),
                negative_hits INTEGER NOT NULL DEFAULT 0 CHECK (negative_hits >= 0),
                precision_ema REAL NOT NULL DEFAULT 0.70 CHECK (precision_ema >= 0.0 AND precision_ema <= 1.0),
                source TEXT NOT NULL DEFAULT 'corpus_pmi' CHECK (source IN ('corpus_pmi', 'alias_cooccur', 'rescue_click')),
                status TEXT NOT NULL DEFAULT 'candidate' CHECK (status IN ('candidate', 'active', 'demoted')),
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            ) STRICT;
            CREATE INDEX IF NOT EXISTS idx_vault_learned_vocab_status
                ON vault_learned_vocab(status, precision_ema DESC, support_count DESC);",
        )
        .map_err(|e| map_sqlite_err("mig_vault_vocab_ddl", e))?;

        let fk_violations: i64 = conn
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check;", [], |r| {
                r.get(0)
            })
            .map_err(|e| map_sqlite_err("mig_vault_fk_check", e))?;
        if fk_violations > 0 {
            return Err(AppError::coded(
                ErrorCode::IndexIntegrityError,
                format!("v7->v8 vault migration found {fk_violations} foreign key violation(s)"),
            ));
        }
        conn.execute(
            "INSERT INTO vault_meta(key, value) VALUES ('schema_version', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [SCHEMA_VERSION.to_string()],
        )
        .map_err(|e| map_sqlite_err("mig_vault_ver", e))?;
        Ok(())
    })();

    match res {
        Ok(()) => conn
            .execute_batch("COMMIT;")
            .map_err(|e| map_sqlite_err("mig_vault_commit", e))?,
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            return Err(e);
        }
    }
    enforce_file_mode_0600(path);
    Ok(true)
}

/// Idempotent SQLite migration for `runtime.db` from Schema v7 -> v8.
/// - Adds `next_surfaced_seq`, `pending_surfaced_json`, `last_recall_trace_id` to `session_seen`.
/// - Moves `__global_gate__`, `__pending_cmd_expire__`, and `maint_notice:*` into `runtime_meta`.
/// - Rebuilds `gc_state` with `FOREIGN KEY (project_id) REFERENCES projects(project_id) ON DELETE CASCADE`,
///   absorbing `sweep:<pid>` into `(last_sweep_at, last_sweep_outcome)` and dropping pseudo-keys/orphans.
/// - Creates `tuning_policies` STRICT table.
pub fn migrate_runtime_v7_to_v8(path: &Path) -> AppResult<bool> {
    if !path.exists() {
        return Ok(false);
    }
    assert_not_symlink(path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)
        .map_err(|e| map_sqlite_err("mig_runtime_open", e))?;
    apply_common_pragmas(&conn, 3000, -4000, false)?;

    match check_schema_version_once(&conn, "runtime_meta")? {
        SchemaCheck::Match => return Ok(false),
        SchemaCheck::Incompatible(7) => {}
        SchemaCheck::Incompatible(other) => {
            return Err(AppError::coded(
                ErrorCode::SchemaMismatch,
                format!(
                    "cannot migrate runtime.db from unsupported schema version {other} (expected 7)"
                ),
            ));
        }
        SchemaCheck::Uninitialized => {
            init_runtime_schema(&conn)?;
            return Ok(true);
        }
    }

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| map_sqlite_err("mig_rt_begin", e))?;
    let res = (|| -> AppResult<()> {
        for (col, ddl) in [
            (
                "next_surfaced_seq",
                "ALTER TABLE session_seen ADD COLUMN next_surfaced_seq INTEGER NOT NULL DEFAULT 1 CHECK (next_surfaced_seq >= 1);",
            ),
            (
                "pending_surfaced_json",
                "ALTER TABLE session_seen ADD COLUMN pending_surfaced_json TEXT NOT NULL DEFAULT '[]';",
            ),
            (
                "last_recall_trace_id",
                "ALTER TABLE session_seen ADD COLUMN last_recall_trace_id TEXT NOT NULL DEFAULT '';",
            ),
        ] {
            if !has_column(&conn, "session_seen", col) {
                conn.execute_batch(ddl)
                    .map_err(|e| map_sqlite_err("mig_rt_ss_col", e))?;
            }
        }

        // Move 3 global/notice pseudo-keys from legacy gc_state -> runtime_meta
        let upsert_meta = |k: &str, v: &str| -> AppResult<()> {
            conn.execute(
                "INSERT INTO runtime_meta(key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                rusqlite::params![k, v],
            )
            .map_err(|e| map_sqlite_err("mig_rt_meta_upsert", e))?;
            Ok(())
        };

        let gc_is_v7 = has_column(&conn, "gc_state", "last_backup_at");
        if gc_is_v7 {
            let legacy_rows: Vec<(String, i64, i64, String, i64)> = {
                let mut stmt = conn
                    .prepare(
                        "SELECT project_id, last_backup_at, last_prune_at, last_outcome, updated_at
                         FROM gc_state
                         WHERE project_id IN ('__global_gate__', '__pending_cmd_expire__')
                            OR project_id LIKE 'maint_notice:%'",
                    )
                    .map_err(|e| map_sqlite_err("mig_rt_pseudo_prep", e))?;
                let rows = stmt
                    .query_map([], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, i64>(4)?,
                        ))
                    })
                    .map_err(|e| map_sqlite_err("mig_rt_pseudo_q", e))?;
                rows.flatten().collect()
            };

            for (pid, last_backup, last_prune, last_outcome, updated_at) in legacy_rows {
                if pid == "__global_gate__" {
                    upsert_meta("gc_gate.last_backup_at", &last_backup.to_string())?;
                    upsert_meta("gc_gate.last_prune_at", &last_prune.to_string())?;
                    upsert_meta("gc_gate.last_run_at", &updated_at.to_string())?;
                    upsert_meta("gc_gate.last_outcome", &last_outcome)?;
                } else if pid == "__pending_cmd_expire__" {
                    upsert_meta("maintenance.last_pending_cmd_expire_at", &updated_at.to_string())?;
                } else if let Some(target) = pid.strip_prefix("maint_notice:") {
                    upsert_meta(&format!("notice.last_emitted_at:{target}"), &updated_at.to_string())?;
                }
            }

            // Rebuild gc_state with real FOREIGN KEY to projects, joining sweep:<pid> and dropping orphans/pseudo-keys
            conn.execute_batch(
                "CREATE TABLE gc_state_v8 (
                    project_id TEXT PRIMARY KEY REFERENCES projects(project_id) ON DELETE CASCADE,
                    last_gc_at INTEGER NOT NULL DEFAULT 0,
                    last_sweep_at INTEGER NOT NULL DEFAULT 0,
                    last_sweep_outcome TEXT NOT NULL DEFAULT '',
                    fail_count INTEGER NOT NULL DEFAULT 0 CHECK (fail_count >= 0),
                    next_retry_at INTEGER NOT NULL DEFAULT 0,
                    last_outcome TEXT NOT NULL DEFAULT '',
                    dispatch_state TEXT NOT NULL DEFAULT 'idle'
                        CHECK (dispatch_state IN ('idle', 'dispatched', 'timeout_reclaimed', 'spawn_failed')),
                    dispatch_conv_id TEXT NOT NULL DEFAULT '',
                    dispatched_at INTEGER NOT NULL DEFAULT 0,
                    dispatch_pending_before INTEGER NOT NULL DEFAULT 0,
                    dispatch_committed_before INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL
                ) STRICT;

                INSERT INTO gc_state_v8(
                    project_id, last_gc_at, last_sweep_at, last_sweep_outcome,
                    fail_count, next_retry_at, last_outcome,
                    dispatch_state, dispatch_conv_id, dispatched_at,
                    dispatch_pending_before, dispatch_committed_before, updated_at
                )
                SELECT
                    p.project_id,
                    COALESCE(g.last_gc_at, 0),
                    COALESCE(sw.updated_at, 0),
                    COALESCE(sw.last_outcome, ''),
                    MAX(0, COALESCE(g.fail_count, 0)),
                    COALESCE(g.next_retry_at, 0),
                    COALESCE(g.last_outcome, ''),
                    CASE
                        WHEN g.dispatch_state IN ('idle', 'dispatched', 'timeout_reclaimed', 'spawn_failed')
                        THEN g.dispatch_state ELSE 'idle'
                    END,
                    COALESCE(g.dispatch_conv_id, ''),
                    COALESCE(g.dispatched_at, 0),
                    COALESCE(g.dispatch_pending_before, 0),
                    COALESCE(g.dispatch_committed_before, 0),
                    MAX(COALESCE(g.updated_at, 0), COALESCE(sw.updated_at, 0))
                FROM projects p
                LEFT JOIN gc_state g ON g.project_id = p.project_id
                LEFT JOIN gc_state sw ON sw.project_id = 'sweep:' || p.project_id
                WHERE g.project_id IS NOT NULL OR sw.project_id IS NOT NULL;

                DROP TABLE gc_state;
                ALTER TABLE gc_state_v8 RENAME TO gc_state;",
            )
            .map_err(|e| map_sqlite_err("mig_rt_gc_state_v8", e))?;
        }

        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_gc_state_dispatch
                ON gc_state(dispatch_state, dispatched_at);

            CREATE TABLE IF NOT EXISTS tuning_policies (
                scope_id TEXT PRIMARY KEY,
                state TEXT NOT NULL DEFAULT 'observing'
                    CHECK (state IN ('observing', 'proposing', 'replaying', 'canary', 'promoted', 'rolled_back', 'frozen')),
                active_lane TEXT NOT NULL DEFAULT 'none'
                    CHECK (active_lane IN ('none', 'recall_canary', 'gc_window')),
                active_version INTEGER NOT NULL DEFAULT 0 CHECK (active_version >= 0),
                active_params_json TEXT NOT NULL DEFAULT '{}',
                candidate_version INTEGER NOT NULL DEFAULT 0 CHECK (candidate_version >= 0),
                candidate_key TEXT NOT NULL DEFAULT '',
                candidate_params_json TEXT NOT NULL DEFAULT '{}',
                previous_params_json TEXT NOT NULL DEFAULT '{}',
                locked_keys_json TEXT NOT NULL DEFAULT '[]',
                profile_json TEXT NOT NULL DEFAULT '{}',
                canary_traffic_pct INTEGER NOT NULL DEFAULT 20 CHECK (canary_traffic_pct BETWEEN 5 AND 50),
                canary_started_at INTEGER NOT NULL DEFAULT 0,
                canary_traces INTEGER NOT NULL DEFAULT 0 CHECK (canary_traces >= 0),
                control_traces INTEGER NOT NULL DEFAULT 0 CHECK (control_traces >= 0),
                baseline_objective REAL NOT NULL DEFAULT 0.0,
                candidate_objective REAL NOT NULL DEFAULT 0.0,
                cooldown_until INTEGER NOT NULL DEFAULT 0,
                rollback_count INTEGER NOT NULL DEFAULT 0 CHECK (rollback_count >= 0),
                consecutive_rollbacks INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_rollbacks >= 0),
                last_proposal_reason TEXT NOT NULL DEFAULT '',
                last_transition_reason TEXT NOT NULL DEFAULT '',
                updated_at INTEGER NOT NULL
            ) STRICT;",
        )
        .map_err(|e| map_sqlite_err("mig_rt_gc_rebuild", e))?;

        let fk_violations: i64 = conn
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check;", [], |r| {
                r.get(0)
            })
            .map_err(|e| map_sqlite_err("mig_rt_fk_check", e))?;
        if fk_violations > 0 {
            return Err(AppError::coded(
                ErrorCode::IndexIntegrityError,
                format!("v7->v8 runtime migration left {fk_violations} foreign key violation(s)"),
            ));
        }

        conn.execute(
            "INSERT INTO runtime_meta(key, value) VALUES ('schema_version', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [SCHEMA_VERSION.to_string()],
        )
        .map_err(|e| map_sqlite_err("mig_rt_ver", e))?;
        Ok(())
    })();

    match res {
        Ok(()) => conn
            .execute_batch("COMMIT;")
            .map_err(|e| map_sqlite_err("mig_rt_commit", e))?,
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            return Err(e);
        }
    }
    enforce_file_mode_0600(path);
    Ok(true)
}

pub fn migrate_telemetry_v7_to_v8(path: &Path) -> AppResult<bool> {
    if !path.exists() {
        return Ok(false);
    }
    assert_not_symlink(path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn =
        Connection::open_with_flags(path, flags).map_err(|e| map_sqlite_err("mig_tel_open", e))?;
    apply_common_pragmas(&conn, 2000, -1000, false)?;
    match check_schema_version_once(&conn, "telemetry_meta")? {
        SchemaCheck::Match => return Ok(false),
        SchemaCheck::Incompatible(7) => {
            conn.execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| map_sqlite_err("mig_tel_begin", e))?;
            let res = (|| -> AppResult<()> {
                conn.execute_batch(TELEMETRY_DDL)
                    .map_err(|e| map_sqlite_err("mig_tel_ddl", e))?;
                conn.execute(
                    "INSERT INTO telemetry_meta(key, value) VALUES ('schema_version', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    [SCHEMA_VERSION.to_string()],
                )
                .map_err(|e| map_sqlite_err("mig_tel_ver", e))?;
                Ok(())
            })();
            match res {
                Ok(()) => conn
                    .execute_batch("COMMIT;")
                    .map_err(|e| map_sqlite_err("mig_tel_commit", e))?,
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK;");
                    return Err(e);
                }
            }
        }
        SchemaCheck::Incompatible(other) => {
            return Err(AppError::coded(
                ErrorCode::SchemaMismatch,
                format!(
                    "cannot migrate telemetry.db from unsupported schema version {other} (expected 7)"
                ),
            ));
        }
        SchemaCheck::Uninitialized => {
            init_telemetry_schema(&conn)?;
        }
    }
    enforce_file_mode_0600(path);
    Ok(true)
}

/// Idempotently migrate all databases in `layout` from Schema v7 -> v8.
pub fn migrate_all_v7_to_v8(layout: &DataLayout) -> AppResult<Vec<String>> {
    ensure_dir_secure(&layout.root, 0o700)?;
    ensure_dir_secure(&layout.vaults_dir(), 0o700)?;
    let mut migrated = Vec::new();
    if migrate_runtime_v7_to_v8(&layout.runtime_db())? {
        migrated.push("runtime.db".to_string());
    }
    if migrate_vault_v7_to_v8(&layout.global_vault_db())? {
        migrated.push("vaults/__global__.db".to_string());
    }
    if migrate_telemetry_v7_to_v8(&layout.telemetry_db())? {
        migrated.push("telemetry.db".to_string());
    }
    if let Ok(rd) = std::fs::read_dir(layout.vaults_dir()) {
        for ent in rd.flatten() {
            let p = ent.path();
            let name = ent.file_name().to_string_lossy().to_string();
            if name.ends_with(".db")
                && name != "__global__.db"
                && p.is_file()
                && migrate_vault_v7_to_v8(&p)?
            {
                migrated.push(format!("vaults/{name}"));
            }
        }
    }
    Ok(migrated)
}
