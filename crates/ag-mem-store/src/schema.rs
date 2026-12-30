use crate::code_anchor::build_memory_anchors;
use crate::fs_sec::{assert_not_symlink, enforce_file_mode_0600, ensure_dir_secure};
use crate::git_ctx::read_canonical_remote_hash_for_root;
use crate::pin_guard::register_pin_udf;
use crate::vault::map_sqlite_err;
use ag_mem_text::assign_module_scopes;
use ag_mem_types::{AppError, AppResult, DataLayout, ErrorCode, SCHEMA_VERSION};
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::{params, Connection, OpenFlags};
use std::collections::HashMap;
use std::path::Path;

/// Estimated WAL frame footprint assuming SQLite's default 4 KiB page + 24-byte frame header.
pub const WAL_ESTIMATED_FRAME_BYTES: u64 = 4096 + 24;
/// Auto-checkpoint page threshold (~1.01 MiB at 4 KiB pages) applied to every RW SQLite connection.
pub const WAL_AUTOCHECKPOINT_PAGES: u64 = 250;
/// Steady-state WAL file size limit enforced on checkpoint/close (1.5 MiB).
/// Strictly exceeds `WAL_AUTOCHECKPOINT_PAGES * WAL_ESTIMATED_FRAME_BYTES + 32` so healthy
/// databases inside the pragma envelope never breach this threshold.
pub const WAL_JOURNAL_SIZE_LIMIT_BYTES: u64 = 1_572_864;
/// Hard WAL bloat threshold (3 MiB = 2x `WAL_JOURNAL_SIZE_LIMIT_BYTES`): flags genuine
/// checkpoint starvation regardless of main database size.
pub const WAL_BLOAT_HARD_BYTES: u64 = WAL_JOURNAL_SIZE_LIMIT_BYTES * 2;

const _: () = {
    assert!(32 + WAL_AUTOCHECKPOINT_PAGES * WAL_ESTIMATED_FRAME_BYTES < WAL_JOURNAL_SIZE_LIMIT_BYTES);
    assert!(WAL_JOURNAL_SIZE_LIMIT_BYTES < WAL_BLOAT_HARD_BYTES);
};

/// Single Source of Truth WAL bloat detector shared between SQLite pragmas and `doctor`.
///
/// Guarantees zero false positives for healthy small databases while `wal_bytes` remains within
/// `WAL_JOURNAL_SIZE_LIMIT_BYTES` (above `WAL_AUTOCHECKPOINT_PAGES`), and flags:
/// - `wal_bytes > WAL_BLOAT_HARD_BYTES` (3 MiB), or
/// - `wal_bytes > WAL_JOURNAL_SIZE_LIMIT_BYTES` (1.5 MiB) AND `wal_bytes > 1.5 * db_bytes`.
pub const fn is_wal_file_bloated(wal_bytes: u64, db_bytes: u64) -> bool {
    wal_bytes > WAL_BLOAT_HARD_BYTES
        || (wal_bytes > WAL_JOURNAL_SIZE_LIMIT_BYTES
            && db_bytes > 0
            && wal_bytes.saturating_mul(2) > db_bytes.saturating_mul(3))
}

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
            Self::HookRo | Self::HookRw | Self::AdminRo => -2000,
            Self::McpRo | Self::McpRw | Self::AdminRw => -4000,
            Self::TelemetryRo | Self::TelemetryRw(_) => -1000,
        }
    }
}

pub fn install_ro_authorizer(conn: &Connection) {
    conn.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
        AuthAction::Select
        | AuthAction::Read { .. }
        | AuthAction::Function { .. }
        | AuthAction::Recursive => Authorization::Allow,
        AuthAction::Pragma { pragma_name, .. } => {
            let p = pragma_name.to_ascii_lowercase();
            if matches!(
                p.as_str(),
                "table_info"
                    | "index_list"
                    | "index_info"
                    | "foreign_key_list"
                    | "foreign_key_check"
                    | "integrity_check"
                    | "quick_check"
                    | "journal_mode"
                    | "page_count"
                    | "page_size"
                    | "data_version"
                    | "schema_version"
            ) {
                Authorization::Allow
            } else {
                Authorization::Deny
            }
        }
        _ => Authorization::Deny,
    }));
}

pub fn apply_common_pragmas(
    conn: &Connection,
    busy_timeout_ms: u64,
    cache_size_kib: i64,
    read_only: bool,
) -> AppResult<()> {
    conn.busy_timeout(std::time::Duration::from_millis(busy_timeout_ms))
        .map_err(|e| map_sqlite_err("busy_timeout", e))?;

    let base_sql = if read_only {
        format!(
            "PRAGMA query_only = ON;\n\
             PRAGMA trusted_schema = OFF;\n\
             PRAGMA temp_store = MEMORY;\n\
             PRAGMA cache_size = {cache_size_kib};\n\
             PRAGMA mmap_size = 0;"
        )
    } else {
        format!(
            "PRAGMA foreign_keys = ON;\n\
             PRAGMA recursive_triggers = ON;\n\
             PRAGMA trusted_schema = OFF;\n\
             PRAGMA temp_store = MEMORY;\n\
             PRAGMA cache_size = {cache_size_kib};\n\
             PRAGMA mmap_size = 0;\n\
             PRAGMA auto_vacuum = INCREMENTAL;"
        )
    };
    conn.execute_batch(&base_sql)
        .map_err(|e| map_sqlite_err("apply_base_pragmas", e))?;

    if !read_only {
        let mut wal_err = None;
        for attempt in 0..25 {
            let need_wal = conn
                .query_row("PRAGMA journal_mode;", [], |r| r.get::<_, String>(0))
                .map(|m| !m.eq_ignore_ascii_case("wal"))
                .unwrap_or(true);
            let sql = if need_wal {
                format!(
                    "PRAGMA journal_mode = WAL;\n\
                     PRAGMA synchronous = NORMAL;\n\
                     PRAGMA wal_autocheckpoint = {WAL_AUTOCHECKPOINT_PAGES};\n\
                     PRAGMA journal_size_limit = {WAL_JOURNAL_SIZE_LIMIT_BYTES};"
                )
            } else {
                format!(
                    "PRAGMA synchronous = NORMAL;\n\
                     PRAGMA wal_autocheckpoint = {WAL_AUTOCHECKPOINT_PAGES};\n\
                     PRAGMA journal_size_limit = {WAL_JOURNAL_SIZE_LIMIT_BYTES};"
                )
            };
            match conn.execute_batch(&sql) {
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

const VAULT_MEMORIES_TRIGGERS_DDL: &str = r#"
CREATE UNIQUE INDEX IF NOT EXISTS idx_mem_active_hash
    ON memories(project_id, scope_branch, content_hash)
    WHERE status = 'active';

CREATE UNIQUE INDEX IF NOT EXISTS idx_mem_conflict_dedup
    ON memories(project_id, supersedes_id, content_hash)
    WHERE status = 'conflict' AND supersedes_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_mem_proj_status
    ON memories(project_id, status, pinned, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_mem_proj_module
    ON memories(project_id, status, module_scope);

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

CREATE TRIGGER IF NOT EXISTS trg_mem_pin_no_cold_u
BEFORE UPDATE OF status ON memories
WHEN OLD.pinned = 1 AND NEW.status IN ('cold_archived', 'archived', 'superseded') AND ag_pin_admin_ok() = 0
BEGIN
    SELECT RAISE(ABORT, 'PIN_IMMUTABLE: pinned memory cannot be cold-archived or archived');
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
"#;

const VAULT_ANCHORS_TRIGGERS_DDL: &str = r#"
CREATE TRIGGER IF NOT EXISTS trg_anchor_pin_bi
BEFORE INSERT ON memory_anchors
WHEN EXISTS (SELECT 1 FROM memories WHERE id = NEW.memory_id AND pinned = 1) AND ag_pin_admin_ok() = 0
BEGIN
    SELECT RAISE(ABORT, 'PIN_IMMUTABLE: cannot insert anchor for pinned memory outside human CLI');
END;

CREATE TRIGGER IF NOT EXISTS trg_anchor_pin_bu
BEFORE UPDATE ON memory_anchors
WHEN EXISTS (SELECT 1 FROM memories WHERE id IN (OLD.memory_id, NEW.memory_id) AND pinned = 1) AND ag_pin_admin_ok() = 0
BEGIN
    SELECT RAISE(ABORT, 'PIN_IMMUTABLE: cannot update anchor for pinned memory outside human CLI');
END;

CREATE TRIGGER IF NOT EXISTS trg_anchor_pin_bd
BEFORE DELETE ON memory_anchors
WHEN EXISTS (SELECT 1 FROM memories WHERE id = OLD.memory_id AND pinned = 1) AND ag_pin_admin_ok() = 0
BEGIN
    SELECT RAISE(ABORT, 'PIN_IMMUTABLE: cannot delete anchor for pinned memory outside human CLI');
END;
"#;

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
    kind TEXT NOT NULL CHECK (kind IN ('decision', 'gotcha', 'architecture', 'convention', 'runbook')),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'cold_archived', 'archived', 'superseded', 'conflict')),
    pinned INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
    origin TEXT NOT NULL DEFAULT 'mcp_agent' CHECK (origin IN ('cli_human', 'mcp_agent', 'gc_flash', 'gc_pro', 'import')),
    module_scope TEXT NOT NULL DEFAULT '_project',
    revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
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
    superseded_by TEXT REFERENCES memories(id) ON DELETE SET NULL,
    distinct_reason TEXT NOT NULL DEFAULT '',
    content_hash TEXT NOT NULL,
    valid_from INTEGER NOT NULL DEFAULT 0,
    valid_until INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS memory_state (
    memory_id TEXT PRIMARY KEY REFERENCES memories(id) ON DELETE CASCADE,
    drift_status TEXT NOT NULL DEFAULT 'ok'
        CHECK (drift_status IN ('ok', 'symbol_modified', 'file_modified', 'path_missing', 'symbol_missing', 'unverified_ttl')),
    drifted_since INTEGER NOT NULL DEFAULT 0,
    verified_at INTEGER NOT NULL DEFAULT 0,
    last_checked_at INTEGER NOT NULL DEFAULT 0,
    hit_count INTEGER NOT NULL DEFAULT 0,
    useful_count INTEGER NOT NULL DEFAULT 0,
    dismissed_count INTEGER NOT NULL DEFAULT 0,
    last_hit_at INTEGER NOT NULL DEFAULT 0,
    last_feedback_at INTEGER NOT NULL DEFAULT 0,
    cold_archived_at INTEGER NOT NULL DEFAULT 0,
    cold_archive_reason TEXT NOT NULL DEFAULT '',
    pin_proposed_at INTEGER NOT NULL DEFAULT 0,
    pin_proposal_reason TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE TABLE IF NOT EXISTS memory_anchors (
    anchor_id INTEGER PRIMARY KEY AUTOINCREMENT,
    memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
    rel_path TEXT NOT NULL,
    symbol_name TEXT NOT NULL DEFAULT '',
    anchor_kind TEXT NOT NULL CHECK (anchor_kind IN ('symbol_block', 'type_signature', 'config_key', 'file_stripped', 'dir_listing', 'path_exists')),
    block_hash TEXT NOT NULL,
    line_hint INTEGER NOT NULL DEFAULT 0,
    end_line INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL,
    UNIQUE(memory_id, rel_path, symbol_name, anchor_kind)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_anchors_mem ON memory_anchors(memory_id);
CREATE INDEX IF NOT EXISTS idx_anchors_path ON memory_anchors(rel_path);

CREATE TABLE IF NOT EXISTS memory_scopes (
    memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
    module_scope TEXT NOT NULL,
    is_primary INTEGER NOT NULL DEFAULT 0 CHECK (is_primary IN (0, 1)),
    PRIMARY KEY(memory_id, module_scope)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_mem_scopes_mod ON memory_scopes(module_scope, memory_id);

CREATE TABLE IF NOT EXISTS reconcile_tickets (
    token TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    candidate_ids_json TEXT NOT NULL DEFAULT '[]',
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_reconcile_exp ON reconcile_tickets(expires_at);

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
    model_tier TEXT NOT NULL DEFAULT 'gemini-helium-low',
    event_ids_json TEXT NOT NULL DEFAULT '[]',
    dispatch_run_id TEXT NOT NULL DEFAULT '',
    batch_index INTEGER NOT NULL DEFAULT 0,
    pre_gov_digest TEXT NOT NULL DEFAULT '',
    evidence_ledger_json TEXT NOT NULL DEFAULT '{}',
    committed_at INTEGER NOT NULL DEFAULT 0,
    read_slices_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'committed', 'released', 'expired')),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_gc_leases_status ON gc_leases(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_gc_leases_run ON gc_leases(dispatch_run_id);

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
    canonical_remote_hash TEXT NOT NULL DEFAULT '',
    default_branch TEXT NOT NULL DEFAULT 'main',
    vault_file TEXT NOT NULL,
    pending_wal_count INTEGER NOT NULL DEFAULT 0,
    oldest_pending_ts INTEGER NOT NULL DEFAULT 0,
    last_seen_at INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_projects_root ON projects(root_path);
CREATE INDEX IF NOT EXISTS idx_projects_slug ON projects(slug);
CREATE INDEX IF NOT EXISTS idx_projects_canonical_remote ON projects(canonical_remote_hash);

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
    is_isolated_gate INTEGER NOT NULL DEFAULT 0 CHECK (is_isolated_gate IN (0, 1)),
    isolation_state TEXT NOT NULL DEFAULT 'unknown',
    user_why TEXT NOT NULL DEFAULT '',
    user_why_seq INTEGER NOT NULL DEFAULT 0,
    transcript_inode INTEGER NOT NULL DEFAULT 0,
    transcript_offset INTEGER NOT NULL DEFAULT 0,
    compact_inode INTEGER NOT NULL DEFAULT 0,
    compact_offset INTEGER NOT NULL DEFAULT 0,
    session_turn_seq INTEGER NOT NULL DEFAULT 0,
    last_user_input_hash TEXT NOT NULL DEFAULT '',
    last_initial_steps INTEGER NOT NULL DEFAULT 0,
    last_conclusion_hash TEXT NOT NULL DEFAULT '',
    conclusion_emit_count INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_session_seen_updated ON session_seen(updated_at);

CREATE TABLE IF NOT EXISTS session_projects (
    conv_hash TEXT NOT NULL,
    project_id TEXT NOT NULL,
    edit_count INTEGER NOT NULL DEFAULT 0,
    cmd_count INTEGER NOT NULL DEFAULT 0,
    plan_count INTEGER NOT NULL DEFAULT 0,
    flushed_why_seq INTEGER NOT NULL DEFAULT 0,
    last_failed_cats_json TEXT NOT NULL DEFAULT '[]',
    queried_paths_json TEXT NOT NULL DEFAULT '[]',
    last_index_epoch INTEGER NOT NULL DEFAULT 0,
    last_critical_epoch INTEGER NOT NULL DEFAULT 0,
    last_index_hash TEXT NOT NULL DEFAULT '',
    last_index_turn INTEGER NOT NULL DEFAULT 0,
    last_index_step INTEGER NOT NULL DEFAULT 0,
    last_index_ts INTEGER NOT NULL DEFAULT 0,
    last_touched_at INTEGER NOT NULL,
    PRIMARY KEY (conv_hash, project_id)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_session_projects_touched ON session_projects(last_touched_at);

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
    last_audit_at INTEGER NOT NULL DEFAULT 0,
    last_sweep_at INTEGER NOT NULL DEFAULT 0,
    last_sweep_outcome TEXT NOT NULL DEFAULT '',
    fail_count INTEGER NOT NULL DEFAULT 0 CHECK (fail_count >= 0),
    next_retry_at INTEGER NOT NULL DEFAULT 0,
    last_outcome TEXT NOT NULL DEFAULT '',
    dispatch_state TEXT NOT NULL DEFAULT 'idle'
        CHECK (dispatch_state IN ('idle', 'dispatched', 'timeout_reclaimed', 'spawn_failed')),
    dispatch_run_id TEXT NOT NULL DEFAULT '',
    dispatch_conv_id TEXT NOT NULL DEFAULT '',
    dispatched_at INTEGER NOT NULL DEFAULT 0,
    dispatch_pending_before INTEGER NOT NULL DEFAULT 0,
    dispatch_committed_before INTEGER NOT NULL DEFAULT 0,
    dispatch_reason TEXT NOT NULL DEFAULT '',
    dispatch_pre_gov_digest TEXT NOT NULL DEFAULT '',
    last_gov_digest TEXT NOT NULL DEFAULT '',
    last_gov_settled_at INTEGER NOT NULL DEFAULT 0,
    gov_no_progress_count INTEGER NOT NULL DEFAULT 0 CHECK (gov_no_progress_count >= 0),
    gov_cooldown_until INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_gc_state_dispatch
    ON gc_state(dispatch_state, dispatched_at);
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

CREATE TABLE IF NOT EXISTS tool_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    project_id TEXT NOT NULL DEFAULT '',
    slug TEXT NOT NULL DEFAULT '',
    conv_hash TEXT NOT NULL DEFAULT '',
    metric_type TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}'
) STRICT;

CREATE INDEX IF NOT EXISTS idx_tool_metrics_ts ON tool_metrics(ts DESC);
CREATE INDEX IF NOT EXISTS idx_tool_metrics_proj_type ON tool_metrics(project_id, metric_type, ts DESC);

CREATE TABLE IF NOT EXISTS gc_runs (
    run_id TEXT PRIMARY KEY,
    ts INTEGER NOT NULL,
    trigger_mode TEXT NOT NULL CHECK (trigger_mode IN ('cron', 'manual')),
    decision TEXT NOT NULL
        CHECK (decision IN (
            'dispatched', 'idle', 'quiescent_deferred', 'backoff_deferred',
            'governance_cooldown',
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
    spawned INTEGER NOT NULL DEFAULT 0 CHECK (spawned IN (0, 1)),
    conversation_id TEXT NOT NULL DEFAULT '',
    duration_ms REAL NOT NULL DEFAULT 0.0 CHECK (duration_ms >= 0.0),
    readiness_json TEXT NOT NULL DEFAULT '[]',
    error TEXT NOT NULL DEFAULT '',
    settled_at INTEGER NOT NULL DEFAULT 0,
    settle_outcome TEXT NOT NULL DEFAULT '',
    batches_committed INTEGER NOT NULL DEFAULT 0,
    distilled_events INTEGER NOT NULL DEFAULT 0,
    written_count INTEGER NOT NULL DEFAULT 0,
    verified_count INTEGER NOT NULL DEFAULT 0,
    rejected_count INTEGER NOT NULL DEFAULT 0,
    verification_rejected_count INTEGER NOT NULL DEFAULT 0,
    read_slices_count INTEGER NOT NULL DEFAULT 0,
    post_gov_digest TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE INDEX IF NOT EXISTS idx_gc_runs_ts ON gc_runs(ts DESC);
CREATE INDEX IF NOT EXISTS idx_gc_runs_proj_ts ON gc_runs(due_project_id, ts DESC);
"#;

enum SchemaCheck {
    Match,
    Incompatible(u32),
    Uninitialized,
}

fn read_schema_version_u32(conn: &Connection, meta_table: &str) -> AppResult<Option<u32>> {
    let sql = format!("SELECT value FROM {meta_table} WHERE key = 'schema_version'");
    match conn.query_row(&sql, [], |r| r.get::<_, String>(0)) {
        Ok(ver) => Ok(Some(ver.parse::<u32>().unwrap_or(0))),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => {
            let msg = e.to_string().to_ascii_lowercase();
            if msg.contains("no such table") {
                Ok(None)
            } else {
                Err(map_sqlite_err(&format!("read_schema:{meta_table}"), e))
            }
        }
    }
}

fn check_schema_version_once(conn: &Connection, meta_table: &str) -> AppResult<SchemaCheck> {
    match read_schema_version_u32(conn, meta_table)? {
        Some(parsed) if parsed == SCHEMA_VERSION => Ok(SchemaCheck::Match),
        Some(parsed) => Ok(SchemaCheck::Incompatible(parsed)),
        None => Ok(SchemaCheck::Uninitialized),
    }
}

fn schema_mismatch_error(meta_table: &str, found: u32, with_hint: bool) -> AppError {
    let msg = if found > SCHEMA_VERSION {
        format!(
            "database schema v{found} in {meta_table} is newer than this binary (supports v{SCHEMA_VERSION}); upgrade ag-memory and re-sync your plugin via 'ag-memory install --target ~/.gemini/config/plugins/ag-memory'"
        )
    } else if with_hint {
        format!(
            "incompatible schema version {found} in {meta_table} (expected {SCHEMA_VERSION}); run `ag-memory install` or `ag-memory doctor --fix` to migrate"
        )
    } else {
        format!("incompatible schema version {found} in {meta_table} (expected {SCHEMA_VERSION})")
    };
    AppError::coded(ErrorCode::SchemaMismatch, msg)
}

pub fn init_vault_schema(conn: &Connection) -> AppResult<()> {
    match check_schema_version_once(conn, "vault_meta")? {
        SchemaCheck::Match => return Ok(()),
        SchemaCheck::Incompatible(v) => return Err(schema_mismatch_error("vault_meta", v, true)),
        SchemaCheck::Uninitialized => {}
    }
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| map_sqlite_err("init_vault_begin", e))?;
    let res = (|| -> AppResult<()> {
        match check_schema_version_once(conn, "vault_meta")? {
            SchemaCheck::Match => return Ok(()),
            SchemaCheck::Incompatible(v) => {
                return Err(schema_mismatch_error("vault_meta", v, false));
            }
            SchemaCheck::Uninitialized => {}
        }
        conn.execute_batch(VAULT_DDL)
            .map_err(|e| map_sqlite_err("init_vault_ddl", e))?;
        conn.execute_batch(VAULT_MEMORIES_TRIGGERS_DDL)
            .map_err(|e| map_sqlite_err("init_vault_triggers", e))?;
        conn.execute_batch(VAULT_ANCHORS_TRIGGERS_DDL)
            .map_err(|e| map_sqlite_err("init_vault_anchor_triggers", e))?;
        for (k, v) in [
            ("schema_version", SCHEMA_VERSION.to_string()),
            ("index_epoch", "1".to_string()),
            ("critical_epoch", "1".to_string()),
            ("index_hash", String::new()),
        ] {
            conn.execute(
                "INSERT INTO vault_meta(key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO NOTHING",
                params![k, v],
            )
            .map_err(|e| map_sqlite_err("init_vault_ver", e))?;
        }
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
            return Err(schema_mismatch_error("runtime_meta", v, true));
        }
        SchemaCheck::Uninitialized => {}
    }
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| map_sqlite_err("init_runtime_begin", e))?;
    let res = (|| -> AppResult<()> {
        match check_schema_version_once(conn, "runtime_meta")? {
            SchemaCheck::Match => return Ok(()),
            SchemaCheck::Incompatible(v) => {
                return Err(schema_mismatch_error("runtime_meta", v, false));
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
            return Err(schema_mismatch_error("telemetry_meta", v, true));
        }
        SchemaCheck::Uninitialized => {}
    }
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| map_sqlite_err("init_telemetry_begin", e))?;
    let res = (|| -> AppResult<()> {
        match check_schema_version_once(conn, "telemetry_meta")? {
            SchemaCheck::Match => return Ok(()),
            SchemaCheck::Incompatible(v) => {
                return Err(schema_mismatch_error("telemetry_meta", v, false));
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

pub fn verify_schema_version(conn: &Connection, meta_table: &str) -> AppResult<()> {
    let sql = format!("SELECT value FROM {meta_table} WHERE key = 'schema_version'");
    for attempt in 0..6usize {
        match conn.query_row(&sql, [], |r| r.get::<_, String>(0)) {
            Ok(ver) => {
                let parsed = ver.parse::<u32>().unwrap_or(0);
                if parsed != SCHEMA_VERSION {
                    return Err(schema_mismatch_error(meta_table, parsed, false));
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

/// 12-step safe SQLite migration for a Vault DB from Schema v8 -> v9.
/// - Disables `foreign_keys` & `legacy_alter_table` OUTSIDE transaction.
/// - Rebuilds `memories` & `memory_state` preserving exact `doc_id`.
/// - Converts non-pinned legacy `L1_EPISODIC`/`episode` -> `archived`/`decision` + tag.
/// - Explicitly deletes non-active rows from `memory_search_index` (trigger syncs FTS).
/// - Creates `memory_anchors`, `memory_scopes`, `reconcile_tickets`; drops `vault_learned_vocab`.
/// - Verifies `pragma_foreign_key_check == 0` AND FTS parity inside TX before COMMIT.
/// - Re-enables `PRAGMA foreign_keys = ON` OUTSIDE transaction.
pub fn migrate_vault_v8_to_v9(path: &Path, project_root: Option<&str>) -> AppResult<bool> {
    if !path.exists() {
        return Ok(false);
    }
    assert_not_symlink(path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn =
        Connection::open_with_flags(path, flags).map_err(|e| map_sqlite_err("mig_v9_open", e))?;
    apply_common_pragmas(&conn, 3000, -8000, false)?;
    register_pin_udf(&conn)?;

    match read_schema_version_u32(&conn, "vault_meta")? {
        Some(v) if v >= 9 => return Ok(false),
        Some(8) => {}
        Some(other) => {
            return Err(AppError::coded(
                ErrorCode::SchemaMismatch,
                format!(
                    "cannot migrate vault {} from unsupported schema version {other} (expected 8)",
                    path.display()
                ),
            ));
        }
        None => {
            init_vault_schema(&conn)?;
            return Ok(true);
        }
    }

    // Step 2: OUTSIDE BEGIN IMMEDIATE
    conn.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA legacy_alter_table = OFF;")
        .map_err(|e| map_sqlite_err("mig_v9_fk_off", e))?;

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| map_sqlite_err("mig_v9_begin", e))?;

    let res = (|| -> AppResult<()> {
        // Drop old triggers referencing memories / memory_state before rebuild
        for trg in [
            "trg_mem_no_self_sup_i",
            "trg_mem_no_self_sup_u",
            "trg_msi_guard_active_i",
            "trg_msi_guard_active_u",
            "trg_mem_pin_bi",
            "trg_mem_pin_bu",
            "trg_mem_pin_bd",
            "trg_mem_pin_no_cold_u",
            "trg_mem_state_ai",
            "trg_mem_status_clean_idx",
            "trg_anchor_pin_bi",
            "trg_anchor_pin_bu",
            "trg_anchor_pin_bd",
        ] {
            let _ = conn.execute_batch(&format!("DROP TRIGGER IF EXISTS {trg};"));
        }

        // Rebuild memories (v9) preserving exact doc_id
        conn.execute_batch(
            "CREATE TABLE memories_v9 (
                doc_id INTEGER PRIMARY KEY AUTOINCREMENT,
                id TEXT NOT NULL UNIQUE,
                project_id TEXT NOT NULL,
                scope TEXT NOT NULL CHECK (scope IN ('project', 'global')),
                scope_branch TEXT NOT NULL DEFAULT '*',
                kind TEXT NOT NULL CHECK (kind IN ('decision', 'gotcha', 'architecture', 'convention', 'runbook')),
                status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'cold_archived', 'archived', 'superseded', 'conflict')),
                pinned INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
                origin TEXT NOT NULL DEFAULT 'mcp_agent' CHECK (origin IN ('cli_human', 'mcp_agent', 'gc_flash', 'gc_pro', 'import')),
                module_scope TEXT NOT NULL DEFAULT '_project',
                revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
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
                superseded_by TEXT REFERENCES memories(id) ON DELETE SET NULL,
                distinct_reason TEXT NOT NULL DEFAULT '',
                content_hash TEXT NOT NULL,
                valid_from INTEGER NOT NULL DEFAULT 0,
                valid_until INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            ) STRICT;",
        )
        .map_err(|e| map_sqlite_err("mig_v9_mem_ddl", e))?;

        type LegacyMemRow = (
            i64,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            i64,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            i64,
            f64,
            Option<String>,
            String,
            i64,
            i64,
        );
        let legacy_rows: Vec<LegacyMemRow> = {
            let mut stmt = conn
                .prepare(
                    "SELECT doc_id, id, project_id, scope, scope_branch, kind, layer, status,
                            pinned, origin, title, summary, why_context, body, search_aliases,
                            paths_json, symbols_json, tags_json, importance, confidence,
                            supersedes_id, content_hash, created_at, updated_at
                     FROM memories ORDER BY doc_id ASC",
                )
                .map_err(|e| map_sqlite_err("mig_v9_read_mem_prep", e))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                        r.get(10)?,
                        r.get(11)?,
                        r.get(12)?,
                        r.get(13)?,
                        r.get(14)?,
                        r.get(15)?,
                        r.get(16)?,
                        r.get(17)?,
                        r.get(18)?,
                        r.get(19)?,
                        r.get(20)?,
                        r.get(21)?,
                        r.get(22)?,
                        r.get(23)?,
                    ))
                })
                .map_err(|e| map_sqlite_err("mig_v9_read_mem_q", e))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| map_sqlite_err("mig_v9_read_mem_row", e))?
        };

        let mut scope_backfills: Vec<(String, Vec<(String, bool)>)> = Vec::new();
        let mut anchor_backfills: Vec<(String, Vec<String>, Vec<String>)> = Vec::new();
        // Track superseded_by inverse map
        let mut superseded_by_map: HashMap<String, String> = HashMap::new();
        for row in &legacy_rows {
            if row.7 == "active" {
                if let Some(ref sup) = row.20 {
                    superseded_by_map.insert(sup.clone(), row.1.clone());
                }
            }
        }

        {
            let mut ins = conn
                .prepare(
                    "INSERT INTO memories_v9(
                        doc_id, id, project_id, scope, scope_branch, kind, status, pinned, origin,
                        module_scope, revision, title, summary, why_context, body, search_aliases,
                        paths_json, symbols_json, tags_json, importance, confidence,
                        supersedes_id, superseded_by, distinct_reason,
                        content_hash, valid_from, valid_until, created_at, updated_at
                    ) VALUES (
                        ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9,
                        ?10, 1, ?11, ?12, ?13, ?14, ?15,
                        ?16, ?17, ?18, ?19, ?20,
                        ?21, ?22, '',
                        ?23, ?24, ?25, ?24, ?26
                    )",
                )
                .map_err(|e| map_sqlite_err("mig_v9_ins_prep", e))?;

            for (
                doc_id,
                id,
                project_id,
                scope,
                scope_branch,
                raw_kind,
                raw_layer,
                raw_status,
                pinned,
                origin,
                title,
                summary,
                why_context,
                body,
                search_aliases,
                paths_json,
                symbols_json,
                tags_json,
                importance,
                confidence,
                supersedes_id,
                content_hash,
                created_at,
                updated_at,
            ) in legacy_rows
            {
                let is_legacy_episode = raw_layer == "L1_EPISODIC" || raw_kind == "episode";
                let kind = if raw_kind == "episode" {
                    "decision".to_string()
                } else {
                    raw_kind
                };
                let mut tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
                let status = if is_legacy_episode && pinned == 0 && raw_status == "active" {
                    if !tags.iter().any(|t| t == "migrated_from_legacy_episode") {
                        tags.push("migrated_from_legacy_episode".to_string());
                    }
                    "archived".to_string()
                } else {
                    if is_legacy_episode && !tags.iter().any(|t| t == "migrated_from_legacy_episode")
                    {
                        tags.push("migrated_from_legacy_episode".to_string());
                    }
                    raw_status
                };
                let new_tags_json = serde_json::to_string(&tags)?;
                let paths: Vec<String> = serde_json::from_str(&paths_json).unwrap_or_default();
                let symbols: Vec<String> = serde_json::from_str(&symbols_json).unwrap_or_default();
                let mod_assign = assign_module_scopes(scope == "global", &paths);
                let sup_by = superseded_by_map.get(&id).cloned();
                let valid_until = if status == "superseded" || status == "archived" {
                    updated_at
                } else {
                    0
                };

                scope_backfills.push((id.clone(), mod_assign.scopes));
                if status == "active" && !paths.is_empty() {
                    anchor_backfills.push((id.clone(), paths, symbols));
                }

                ins.execute(params![
                    doc_id,
                    id,
                    project_id,
                    scope,
                    scope_branch,
                    kind,
                    status,
                    pinned,
                    origin,
                    mod_assign.primary,
                    title,
                    summary,
                    why_context,
                    body,
                    search_aliases,
                    paths_json,
                    symbols_json,
                    new_tags_json,
                    importance,
                    confidence,
                    supersedes_id,
                    sup_by,
                    content_hash,
                    created_at,
                    valid_until,
                    updated_at,
                ])
                .map_err(|e| map_sqlite_err("mig_v9_ins_exec", e))?;
            }
        }

        // Rebuild memory_state (v9)
        conn.execute_batch(
            "CREATE TABLE memory_state_v9 (
                memory_id TEXT PRIMARY KEY REFERENCES memories(id) ON DELETE CASCADE,
                drift_status TEXT NOT NULL DEFAULT 'ok'
                    CHECK (drift_status IN ('ok', 'symbol_modified', 'file_modified', 'path_missing', 'symbol_missing', 'unverified_ttl')),
                drifted_since INTEGER NOT NULL DEFAULT 0,
                verified_at INTEGER NOT NULL DEFAULT 0,
                hit_count INTEGER NOT NULL DEFAULT 0,
                useful_count INTEGER NOT NULL DEFAULT 0,
                dismissed_count INTEGER NOT NULL DEFAULT 0,
                last_hit_at INTEGER NOT NULL DEFAULT 0,
                last_feedback_at INTEGER NOT NULL DEFAULT 0,
                cold_archived_at INTEGER NOT NULL DEFAULT 0,
                cold_archive_reason TEXT NOT NULL DEFAULT '',
                pin_proposed_at INTEGER NOT NULL DEFAULT 0,
                pin_proposal_reason TEXT NOT NULL DEFAULT ''
            ) STRICT;

            INSERT INTO memory_state_v9(
                memory_id, drift_status, drifted_since, verified_at,
                hit_count, useful_count, dismissed_count,
                last_hit_at, last_feedback_at,
                cold_archived_at, cold_archive_reason,
                pin_proposed_at, pin_proposal_reason
            )
            SELECT
                s.memory_id,
                CASE
                    WHEN s.drift_status IN ('ok', 'symbol_modified', 'file_modified', 'path_missing', 'symbol_missing', 'unverified_ttl')
                    THEN s.drift_status ELSE 'ok'
                END,
                s.drifted_since,
                s.verified_at,
                s.hit_count,
                s.useful_count,
                s.dismissed_count,
                s.last_hit_at,
                s.last_feedback_at,
                0,
                '',
                s.pin_proposed_at,
                s.pin_proposal_reason
            FROM memory_state s
            WHERE EXISTS (SELECT 1 FROM memories_v9 m WHERE m.id = s.memory_id);

            DROP TABLE memory_state;
            DROP TABLE memories;
            ALTER TABLE memories_v9 RENAME TO memories;
            ALTER TABLE memory_state_v9 RENAME TO memory_state;",
        )
        .map_err(|e| map_sqlite_err("mig_v9_state_rebuild", e))?;

        // Recreate indexes & triggers
        conn.execute_batch(VAULT_MEMORIES_TRIGGERS_DDL)
            .map_err(|e| map_sqlite_err("mig_v9_triggers", e))?;

        // Step 4: Explicitly remove non-active rows from memory_search_index (trigger syncs memories_fts!)
        conn.execute(
            "DELETE FROM memory_search_index
             WHERE doc_id NOT IN (SELECT doc_id FROM memories WHERE status = 'active')",
            [],
        )
        .map_err(|e| map_sqlite_err("mig_v9_clean_msi", e))?;

        // Step 5: Create v9 tables & drop vault_learned_vocab
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS memory_anchors (
                anchor_id INTEGER PRIMARY KEY AUTOINCREMENT,
                memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
                rel_path TEXT NOT NULL,
                symbol_name TEXT NOT NULL DEFAULT '',
                anchor_kind TEXT NOT NULL CHECK (anchor_kind IN ('symbol_block', 'config_key', 'file_stripped', 'dir_listing', 'path_exists')),
                block_hash TEXT NOT NULL,
                line_hint INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL,
                UNIQUE(memory_id, rel_path, symbol_name, anchor_kind)
            ) STRICT;
            CREATE INDEX IF NOT EXISTS idx_anchors_mem ON memory_anchors(memory_id);
            CREATE INDEX IF NOT EXISTS idx_anchors_path ON memory_anchors(rel_path);

            CREATE TABLE IF NOT EXISTS memory_scopes (
                memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
                module_scope TEXT NOT NULL,
                is_primary INTEGER NOT NULL DEFAULT 0 CHECK (is_primary IN (0, 1)),
                PRIMARY KEY(memory_id, module_scope)
            ) STRICT;
            CREATE INDEX IF NOT EXISTS idx_mem_scopes_mod ON memory_scopes(module_scope, memory_id);

            CREATE TABLE IF NOT EXISTS reconcile_tickets (
                token TEXT PRIMARY KEY,
                project_id TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                candidate_ids_json TEXT NOT NULL DEFAULT '[]',
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            ) STRICT;
            CREATE INDEX IF NOT EXISTS idx_reconcile_exp ON reconcile_tickets(expires_at);

            DROP TABLE IF EXISTS vault_learned_vocab;",
        )
        .map_err(|e| map_sqlite_err("mig_v9_new_tables", e))?;

        // Backfill memory_scopes
        {
            let mut ins_sc = conn
                .prepare(
                    "INSERT INTO memory_scopes(memory_id, module_scope, is_primary)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(memory_id, module_scope) DO UPDATE SET
                        is_primary = MAX(memory_scopes.is_primary, excluded.is_primary)",
                )
                .map_err(|e| map_sqlite_err("mig_v9_sc_prep", e))?;
            for (mid, scopes) in scope_backfills {
                for (sc, primary) in scopes {
                    ins_sc
                        .execute(params![mid, sc, i64::from(primary)])
                        .map_err(|e| map_sqlite_err("mig_v9_sc_exec", e))?;
                }
            }
        }

        // Backfill memory_anchors for readable project roots (zero self-blessing: preserve non-ok drift_status!)
        if let Some(root) = project_root {
            if Path::new(root).is_dir() {
                let mut ins_anc = conn
                    .prepare(
                        "INSERT INTO memory_anchors(
                            memory_id, rel_path, symbol_name, anchor_kind, block_hash, line_hint, updated_at
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                         ON CONFLICT(memory_id, rel_path, symbol_name, anchor_kind) DO UPDATE SET
                            block_hash = excluded.block_hash,
                            line_hint = excluded.line_hint,
                            updated_at = excluded.updated_at",
                    )
                    .map_err(|e| map_sqlite_err("mig_v9_anc_prep", e))?;
                for (mid, paths, symbols) in anchor_backfills {
                    let built = build_memory_anchors(&mid, root, &paths, &symbols);
                    for a in built.anchors {
                        ins_anc
                            .execute(params![
                                mid,
                                a.rel_path,
                                a.symbol_name,
                                a.anchor_kind.as_str(),
                                a.block_hash,
                                a.line_hint,
                                a.updated_at,
                            ])
                            .map_err(|e| map_sqlite_err("mig_v9_anc_exec", e))?;
                    }
                }
            }
        }

        // Seed v9 meta keys (chaining to v10 follows in migrate_vault_v9_to_v10)
        for (k, v) in [
            ("schema_version", "9".to_string()),
            ("index_epoch", "1".to_string()),
            ("critical_epoch", "1".to_string()),
            ("index_hash", String::new()),
        ] {
            conn.execute(
                "INSERT INTO vault_meta(key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![k, v],
            )
            .map_err(|e| map_sqlite_err("mig_v9_meta", e))?;
        }

        // Step 6: Verify foreign keys & FTS parity inside TX
        let fk_violations: i64 = conn
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check;", [], |r| {
                r.get(0)
            })
            .map_err(|e| map_sqlite_err("mig_v9_fk_check", e))?;
        if fk_violations > 0 {
            return Err(AppError::coded(
                ErrorCode::IndexIntegrityError,
                format!("v8->v9 vault migration found {fk_violations} foreign key violation(s)"),
            ));
        }

        let active_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM memories WHERE status = 'active'", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err("mig_v9_active_cnt", e))?;
        let msi_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM memory_search_index", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err("mig_v9_msi_cnt", e))?;
        let docsize_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM memories_fts_docsize", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err("mig_v9_docsize_cnt", e))?;
        if active_cnt != msi_cnt || msi_cnt != docsize_cnt {
            return Err(AppError::coded(
                ErrorCode::IndexIntegrityError,
                format!(
                    "v8->v9 FTS parity mismatch: active={active_cnt} msi={msi_cnt} docsize={docsize_cnt}"
                ),
            ));
        }
        Ok(())
    })();

    let commit_res = match res {
        Ok(()) => conn
            .execute_batch("COMMIT;")
            .map_err(|e| map_sqlite_err("mig_v9_commit", e)),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    };
    // Step 7: OUTSIDE TX restore foreign_keys = ON
    let _ = conn.execute_batch("PRAGMA foreign_keys = ON;");
    commit_res?;
    enforce_file_mode_0600(path);
    Ok(true)
}

pub fn migrate_runtime_v8_to_v9(path: &Path) -> AppResult<bool> {
    if !path.exists() {
        return Ok(false);
    }
    assert_not_symlink(path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)
        .map_err(|e| map_sqlite_err("mig_rt_v9_open", e))?;
    apply_common_pragmas(&conn, 3000, -4000, false)?;

    match read_schema_version_u32(&conn, "runtime_meta")? {
        Some(v) if v >= 9 => return Ok(false),
        Some(8) => {}
        Some(other) => {
            return Err(AppError::coded(
                ErrorCode::SchemaMismatch,
                format!(
                    "cannot migrate runtime.db from unsupported schema version {other} (expected 8)"
                ),
            ));
        }
        None => {
            init_runtime_schema(&conn)?;
            return Ok(true);
        }
    }

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| map_sqlite_err("mig_rt_v9_begin", e))?;
    let res = (|| -> AppResult<()> {
        if !has_column(&conn, "projects", "canonical_remote_hash") {
            conn.execute_batch(
                "ALTER TABLE projects ADD COLUMN canonical_remote_hash TEXT NOT NULL DEFAULT '';",
            )
            .map_err(|e| map_sqlite_err("mig_rt_v9_canon_col", e))?;
        }
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_projects_canonical_remote ON projects(canonical_remote_hash);",
        )
        .map_err(|e| map_sqlite_err("mig_rt_v9_canon_idx", e))?;

        // Backfill canonical_remote_hash from existing project roots
        let proj_roots: Vec<(String, String)> = {
            let mut stmt = conn
                .prepare("SELECT project_id, root_path FROM projects")
                .map_err(|e| map_sqlite_err("mig_rt_v9_pr_prep", e))?;
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(|e| map_sqlite_err("mig_rt_v9_pr_q", e))?;
            rows.flatten().collect()
        };
        for (pid, rp) in proj_roots {
            let ch = read_canonical_remote_hash_for_root(&rp);
            if !ch.is_empty() {
                conn.execute(
                    "UPDATE projects SET canonical_remote_hash = ?1 WHERE project_id = ?2",
                    params![ch, pid],
                )
                .map_err(|e| map_sqlite_err("mig_rt_v9_pr_upd", e))?;
            }
        }

        // Rebuild slimmed session_seen
        conn.execute_batch(
            "CREATE TABLE session_seen_v9 (
                conv_hash TEXT PRIMARY KEY,
                project_id TEXT NOT NULL DEFAULT '',
                is_isolated_gate INTEGER NOT NULL DEFAULT 0 CHECK (is_isolated_gate IN (0, 1)),
                isolation_state TEXT NOT NULL DEFAULT 'unknown',
                has_file_edits INTEGER NOT NULL DEFAULT 0 CHECK (has_file_edits IN (0, 1)),
                user_why TEXT NOT NULL DEFAULT '',
                user_why_seq INTEGER NOT NULL DEFAULT 0,
                flushed_why_seq INTEGER NOT NULL DEFAULT 0,
                last_failed_cats_json TEXT NOT NULL DEFAULT '[]',
                transcript_inode INTEGER NOT NULL DEFAULT 0,
                transcript_offset INTEGER NOT NULL DEFAULT 0,
                compact_inode INTEGER NOT NULL DEFAULT 0,
                compact_offset INTEGER NOT NULL DEFAULT 0,
                session_turn_seq INTEGER NOT NULL DEFAULT 0,
                last_user_input_hash TEXT NOT NULL DEFAULT '',
                last_index_epoch INTEGER NOT NULL DEFAULT 0,
                last_critical_epoch INTEGER NOT NULL DEFAULT 0,
                last_index_hash TEXT NOT NULL DEFAULT '',
                last_index_turn INTEGER NOT NULL DEFAULT 0,
                last_index_step INTEGER NOT NULL DEFAULT 0,
                last_index_ts INTEGER NOT NULL DEFAULT 0,
                last_initial_steps INTEGER NOT NULL DEFAULT 0,
                queried_paths_json TEXT NOT NULL DEFAULT '[]',
                last_conclusion_hash TEXT NOT NULL DEFAULT '',
                conclusion_emit_count INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL
            ) STRICT;

            INSERT INTO session_seen_v9(
                conv_hash, project_id, is_isolated_gate, isolation_state, has_file_edits,
                user_why, user_why_seq, flushed_why_seq, last_failed_cats_json,
                transcript_inode, transcript_offset, updated_at
            )
            SELECT
                conv_hash, project_id, is_isolated_gate, isolation_state, has_file_edits,
                user_why, user_why_seq, flushed_why_seq, last_failed_cats_json,
                transcript_inode, transcript_offset, updated_at
            FROM session_seen;

            DROP TABLE session_seen;
            ALTER TABLE session_seen_v9 RENAME TO session_seen;
            CREATE INDEX IF NOT EXISTS idx_session_seen_updated ON session_seen(updated_at);",
        )
        .map_err(|e| map_sqlite_err("mig_rt_v9_ss_rebuild", e))?;

        for (col, ddl) in [
            (
                "dispatch_reason",
                "ALTER TABLE gc_state ADD COLUMN dispatch_reason TEXT NOT NULL DEFAULT '';",
            ),
            (
                "dispatch_work_digest",
                "ALTER TABLE gc_state ADD COLUMN dispatch_work_digest TEXT NOT NULL DEFAULT '';",
            ),
        ] {
            if !has_column(&conn, "gc_state", col) {
                conn.execute_batch(ddl)
                    .map_err(|e| map_sqlite_err("mig_rt_v9_gc_col", e))?;
            }
        }

        conn.execute_batch("DROP TABLE IF EXISTS tuning_policies;")
            .map_err(|e| map_sqlite_err("mig_rt_v9_drop_tuning", e))?;

        conn.execute(
            "INSERT INTO runtime_meta(key, value) VALUES ('schema_version', '9')
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [],
        )
        .map_err(|e| map_sqlite_err("mig_rt_v9_ver", e))?;
        Ok(())
    })();

    match res {
        Ok(()) => conn
            .execute_batch("COMMIT;")
            .map_err(|e| map_sqlite_err("mig_rt_v9_commit", e))?,
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            return Err(e);
        }
    }
    enforce_file_mode_0600(path);
    Ok(true)
}

pub fn migrate_telemetry_v8_to_v9(path: &Path) -> AppResult<bool> {
    if !path.exists() {
        return Ok(false);
    }
    assert_not_symlink(path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)
        .map_err(|e| map_sqlite_err("mig_tel_v9_open", e))?;
    apply_common_pragmas(&conn, 2000, -1000, false)?;
    match read_schema_version_u32(&conn, "telemetry_meta")? {
        Some(v) if v >= 9 => return Ok(false),
        Some(8) => {
            conn.execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| map_sqlite_err("mig_tel_v9_begin", e))?;
            let res = (|| -> AppResult<()> {
                conn.execute_batch(
                    "DROP TABLE IF EXISTS recall_traces;
                     DROP TABLE IF EXISTS recall_outcomes;

                     CREATE TABLE IF NOT EXISTS tool_metrics (
                         id INTEGER PRIMARY KEY AUTOINCREMENT,
                         ts INTEGER NOT NULL,
                         project_id TEXT NOT NULL DEFAULT '',
                         slug TEXT NOT NULL DEFAULT '',
                         conv_hash TEXT NOT NULL DEFAULT '',
                         metric_type TEXT NOT NULL,
                         detail_json TEXT NOT NULL DEFAULT '{}'
                     ) STRICT;
                     CREATE INDEX IF NOT EXISTS idx_tool_metrics_ts ON tool_metrics(ts DESC);
                     CREATE INDEX IF NOT EXISTS idx_tool_metrics_proj_type ON tool_metrics(project_id, metric_type, ts DESC);

                     CREATE TABLE gc_runs_v9 (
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
                         spawned INTEGER NOT NULL DEFAULT 0 CHECK (spawned IN (0, 1)),
                         conversation_id TEXT NOT NULL DEFAULT '',
                         duration_ms REAL NOT NULL DEFAULT 0.0 CHECK (duration_ms >= 0.0),
                         readiness_json TEXT NOT NULL DEFAULT '[]',
                         error TEXT NOT NULL DEFAULT ''
                     ) STRICT;

                     INSERT INTO gc_runs_v9(
                         run_id, ts, trigger_mode, decision, skip_reason_code,
                         due_project_id, due_slug, pending_before, signal_score,
                         completed_sessions, settled_dispatches, swept_projects,
                         did_prune, did_backup, spawned,
                         conversation_id, duration_ms, readiness_json, error
                     )
                     SELECT
                         run_id, ts, trigger_mode, decision, skip_reason_code,
                         due_project_id, due_slug, pending_before, signal_score,
                         completed_sessions, settled_dispatches, swept_projects,
                         did_prune, did_backup, spawned,
                         conversation_id, duration_ms, readiness_json, error
                     FROM gc_runs;

                     DROP TABLE gc_runs;
                     ALTER TABLE gc_runs_v9 RENAME TO gc_runs;
                     CREATE INDEX IF NOT EXISTS idx_gc_runs_ts ON gc_runs(ts DESC);
                     CREATE INDEX IF NOT EXISTS idx_gc_runs_proj_ts ON gc_runs(due_project_id, ts DESC);",
                )
                .map_err(|e| map_sqlite_err("mig_tel_v9_ddl", e))?;
                conn.execute(
                    "INSERT INTO telemetry_meta(key, value) VALUES ('schema_version', '9')
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    [],
                )
                .map_err(|e| map_sqlite_err("mig_tel_v9_ver", e))?;
                Ok(())
            })();
            match res {
                Ok(()) => conn
                    .execute_batch("COMMIT;")
                    .map_err(|e| map_sqlite_err("mig_tel_v9_commit", e))?,
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK;");
                    return Err(e);
                }
            }
        }
        Some(other) => {
            return Err(AppError::coded(
                ErrorCode::SchemaMismatch,
                format!(
                    "cannot migrate telemetry.db from unsupported schema version {other} (expected 8)"
                ),
            ));
        }
        None => {
            init_telemetry_schema(&conn)?;
        }
    }
    enforce_file_mode_0600(path);
    Ok(true)
}

/// Safe 12-step SQLite migration for a Vault DB from Schema v9 -> v10:
/// - Adds `memory_state.last_checked_at` (backfilling from `verified_at`).
/// - Rebuilds `memory_anchors` with `'path_exists'` CHECK constraint & installs `trg_anchor_pin_bi/bu/bd`.
/// - Adds `gc_leases.dispatch_run_id` and `idx_gc_leases_run`.
/// - Verifies `pragma_foreign_key_check == 0` AND FTS parity before COMMIT.
pub fn migrate_vault_v9_to_v10(path: &Path) -> AppResult<bool> {
    if !path.exists() {
        return Ok(false);
    }
    assert_not_symlink(path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn =
        Connection::open_with_flags(path, flags).map_err(|e| map_sqlite_err("mig_v10_open", e))?;
    apply_common_pragmas(&conn, 3000, -8000, false)?;
    register_pin_udf(&conn)?;

    match read_schema_version_u32(&conn, "vault_meta")? {
        Some(v) if v >= 10 => return Ok(false),
        Some(9) => {}
        Some(other) => {
            return Err(AppError::coded(
                ErrorCode::SchemaMismatch,
                format!(
                    "cannot migrate vault {} from schema version {other} to 10 (expected 9)",
                    path.display()
                ),
            ));
        }
        None => {
            init_vault_schema(&conn)?;
            return Ok(true);
        }
    }

    conn.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA legacy_alter_table = OFF;")
        .map_err(|e| map_sqlite_err("mig_v10_fk_off", e))?;

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| map_sqlite_err("mig_v10_begin", e))?;

    let res = (|| -> AppResult<()> {
        if !has_column(&conn, "memory_state", "last_checked_at") {
            conn.execute_batch(
                "ALTER TABLE memory_state ADD COLUMN last_checked_at INTEGER NOT NULL DEFAULT 0;
                 UPDATE memory_state SET last_checked_at = verified_at WHERE last_checked_at = 0 AND verified_at > 0;",
            )
            .map_err(|e| map_sqlite_err("mig_v10_last_checked", e))?;
        }

        // Rebuild memory_anchors to widen anchor_kind CHECK constraint to include 'path_exists'
        for trg in ["trg_anchor_pin_bi", "trg_anchor_pin_bu", "trg_anchor_pin_bd"] {
            let _ = conn.execute_batch(&format!("DROP TRIGGER IF EXISTS {trg};"));
        }
        conn.execute_batch(
            "CREATE TABLE memory_anchors_v10 (
                anchor_id INTEGER PRIMARY KEY AUTOINCREMENT,
                memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
                rel_path TEXT NOT NULL,
                symbol_name TEXT NOT NULL DEFAULT '',
                anchor_kind TEXT NOT NULL CHECK (anchor_kind IN ('symbol_block', 'config_key', 'file_stripped', 'dir_listing', 'path_exists')),
                block_hash TEXT NOT NULL,
                line_hint INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL,
                UNIQUE(memory_id, rel_path, symbol_name, anchor_kind)
            ) STRICT;

            INSERT INTO memory_anchors_v10(
                anchor_id, memory_id, rel_path, symbol_name, anchor_kind, block_hash, line_hint, updated_at
            )
            SELECT anchor_id, memory_id, rel_path, symbol_name, anchor_kind, block_hash, line_hint, updated_at
            FROM memory_anchors;

            DROP TABLE memory_anchors;
            ALTER TABLE memory_anchors_v10 RENAME TO memory_anchors;
            CREATE INDEX IF NOT EXISTS idx_anchors_mem ON memory_anchors(memory_id);
            CREATE INDEX IF NOT EXISTS idx_anchors_path ON memory_anchors(rel_path);",
        )
        .map_err(|e| map_sqlite_err("mig_v10_anchors_rebuild", e))?;

        conn.execute_batch(VAULT_ANCHORS_TRIGGERS_DDL)
            .map_err(|e| map_sqlite_err("mig_v10_anchor_triggers", e))?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS gc_leases (
                lease_id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL,
                owner_pid INTEGER NOT NULL,
                proc_start_us INTEGER NOT NULL DEFAULT 0,
                model_tier TEXT NOT NULL DEFAULT 'gemini-helium-low',
                event_ids_json TEXT NOT NULL DEFAULT '[]',
                dispatch_run_id TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'committed', 'released', 'expired')),
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            ) STRICT;
            CREATE INDEX IF NOT EXISTS idx_gc_leases_status ON gc_leases(status, expires_at);",
        )
        .map_err(|e| map_sqlite_err("mig_v10_leases_ensure", e))?;

        if !has_column(&conn, "gc_leases", "dispatch_run_id") {
            conn.execute_batch(
                "ALTER TABLE gc_leases ADD COLUMN dispatch_run_id TEXT NOT NULL DEFAULT '';",
            )
            .map_err(|e| map_sqlite_err("mig_v10_lease_run_id", e))?;
        }
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_gc_leases_run ON gc_leases(dispatch_run_id);",
        )
        .map_err(|e| map_sqlite_err("mig_v10_lease_run_idx", e))?;

        conn.execute(
            "INSERT INTO vault_meta(key, value) VALUES ('schema_version', '10')
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [],
        )
        .map_err(|e| map_sqlite_err("mig_v10_ver", e))?;

        let fk_violations: i64 = conn
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check;", [], |r| {
                r.get(0)
            })
            .map_err(|e| map_sqlite_err("mig_v10_fk_check", e))?;
        if fk_violations > 0 {
            return Err(AppError::coded(
                ErrorCode::IndexIntegrityError,
                format!("v9->v10 vault migration found {fk_violations} foreign key violation(s)"),
            ));
        }

        let active_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM memories WHERE status = 'active'", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err("mig_v10_active_cnt", e))?;
        let msi_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM memory_search_index", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err("mig_v10_msi_cnt", e))?;
        let docsize_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM memories_fts_docsize", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err("mig_v10_docsize_cnt", e))?;
        if active_cnt != msi_cnt || msi_cnt != docsize_cnt {
            return Err(AppError::coded(
                ErrorCode::IndexIntegrityError,
                format!(
                    "v9->v10 FTS parity mismatch: active={active_cnt} msi={msi_cnt} docsize={docsize_cnt}"
                ),
            ));
        }
        Ok(())
    })();

    let commit_res = match res {
        Ok(()) => conn
            .execute_batch("COMMIT;")
            .map_err(|e| map_sqlite_err("mig_v10_commit", e)),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    };
    let _ = conn.execute_batch("PRAGMA foreign_keys = ON;");
    commit_res?;
    enforce_file_mode_0600(path);
    Ok(true)
}

/// Safe SQLite migration for `runtime.db` from Schema v9 -> v10:
/// - Reconciles any legacy `session_seen` columns (`compact_inode`/`compact_offset`, drops `needs_index_reinject`)
///   and removes legacy `runtime_meta` `compact_cur:*` rows.
/// - Rebuilds `gc_state` with run-keyed dispatch + independent governance cooldown columns.
pub fn migrate_runtime_v9_to_v10(path: &Path) -> AppResult<bool> {
    if !path.exists() {
        return Ok(false);
    }
    assert_not_symlink(path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)
        .map_err(|e| map_sqlite_err("mig_rt_v10_open", e))?;
    apply_common_pragmas(&conn, 3000, -4000, false)?;

    match read_schema_version_u32(&conn, "runtime_meta")? {
        Some(v) if v >= 10 => return Ok(false),
        Some(9) => {}
        Some(other) => {
            return Err(AppError::coded(
                ErrorCode::SchemaMismatch,
                format!(
                    "cannot migrate runtime.db from schema version {other} to 10 (expected 9)"
                ),
            ));
        }
        None => {
            init_runtime_schema(&conn)?;
            return Ok(true);
        }
    }

    conn.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA legacy_alter_table = OFF;")
        .map_err(|e| map_sqlite_err("mig_rt_v10_fk_off", e))?;

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| map_sqlite_err("mig_rt_v10_begin", e))?;

    let res = (|| -> AppResult<()> {
        if !has_column(&conn, "session_seen", "compact_inode") {
            conn.execute_batch(
                "ALTER TABLE session_seen ADD COLUMN compact_inode INTEGER NOT NULL DEFAULT 0;",
            )
            .map_err(|e| map_sqlite_err("mig_rt_v10_ss_ino", e))?;
        }
        if !has_column(&conn, "session_seen", "compact_offset") {
            conn.execute_batch(
                "ALTER TABLE session_seen ADD COLUMN compact_offset INTEGER NOT NULL DEFAULT 0;",
            )
            .map_err(|e| map_sqlite_err("mig_rt_v10_ss_off", e))?;
        }
        if has_column(&conn, "session_seen", "needs_index_reinject") {
            conn.execute_batch("ALTER TABLE session_seen DROP COLUMN needs_index_reinject;")
                .map_err(|e| map_sqlite_err("mig_rt_v10_ss_drop", e))?;
        }
        conn.execute("DELETE FROM runtime_meta WHERE key LIKE 'compact_cur:%'", [])
            .map_err(|e| map_sqlite_err("mig_rt_v10_del_cur", e))?;

        let has_reason = has_column(&conn, "gc_state", "dispatch_reason");
        let reason_expr = if has_reason { "dispatch_reason" } else { "''" };
        let rebuild_sql = format!(
            "CREATE TABLE gc_state_v10 (
                project_id TEXT PRIMARY KEY REFERENCES projects(project_id) ON DELETE CASCADE,
                last_gc_at INTEGER NOT NULL DEFAULT 0,
                last_audit_at INTEGER NOT NULL DEFAULT 0,
                last_sweep_at INTEGER NOT NULL DEFAULT 0,
                last_sweep_outcome TEXT NOT NULL DEFAULT '',
                fail_count INTEGER NOT NULL DEFAULT 0 CHECK (fail_count >= 0),
                next_retry_at INTEGER NOT NULL DEFAULT 0,
                last_outcome TEXT NOT NULL DEFAULT '',
                dispatch_state TEXT NOT NULL DEFAULT 'idle'
                    CHECK (dispatch_state IN ('idle', 'dispatched', 'timeout_reclaimed', 'spawn_failed')),
                dispatch_run_id TEXT NOT NULL DEFAULT '',
                dispatch_conv_id TEXT NOT NULL DEFAULT '',
                dispatched_at INTEGER NOT NULL DEFAULT 0,
                dispatch_pending_before INTEGER NOT NULL DEFAULT 0,
                dispatch_committed_before INTEGER NOT NULL DEFAULT 0,
                dispatch_reason TEXT NOT NULL DEFAULT '',
                dispatch_pre_gov_digest TEXT NOT NULL DEFAULT '',
                last_gov_digest TEXT NOT NULL DEFAULT '',
                last_gov_settled_at INTEGER NOT NULL DEFAULT 0,
                gov_no_progress_count INTEGER NOT NULL DEFAULT 0 CHECK (gov_no_progress_count >= 0),
                gov_cooldown_until INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL
            ) STRICT;

            INSERT INTO gc_state_v10(
                project_id, last_gc_at, last_audit_at, last_sweep_at, last_sweep_outcome,
                fail_count, next_retry_at, last_outcome,
                dispatch_state, dispatch_run_id, dispatch_conv_id, dispatched_at,
                dispatch_pending_before, dispatch_committed_before,
                dispatch_reason, dispatch_pre_gov_digest,
                last_gov_digest, last_gov_settled_at, gov_no_progress_count,
                gov_cooldown_until, updated_at
            )
            SELECT
                g.project_id, g.last_gc_at, g.last_gc_at, g.last_sweep_at, g.last_sweep_outcome,
                g.fail_count, g.next_retry_at, g.last_outcome,
                g.dispatch_state, '', g.dispatch_conv_id, g.dispatched_at,
                g.dispatch_pending_before, g.dispatch_committed_before,
                {reason_expr}, '',
                '', 0, 0,
                0, g.updated_at
            FROM gc_state g
            WHERE EXISTS (SELECT 1 FROM projects p WHERE p.project_id = g.project_id);

            DROP TABLE gc_state;
            ALTER TABLE gc_state_v10 RENAME TO gc_state;
            CREATE INDEX IF NOT EXISTS idx_gc_state_dispatch
                ON gc_state(dispatch_state, dispatched_at);"
        );
        conn.execute_batch(&rebuild_sql)
            .map_err(|e| map_sqlite_err("mig_rt_v10_gc_state", e))?;

        conn.execute(
            "INSERT INTO runtime_meta(key, value) VALUES ('schema_version', '10')
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [],
        )
        .map_err(|e| map_sqlite_err("mig_rt_v10_ver", e))?;

        let fk_violations: i64 = conn
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check;", [], |r| {
                r.get(0)
            })
            .map_err(|e| map_sqlite_err("mig_rt_v10_fk_check", e))?;
        if fk_violations > 0 {
            return Err(AppError::coded(
                ErrorCode::IndexIntegrityError,
                format!("v9->v10 runtime migration found {fk_violations} foreign key violation(s)"),
            ));
        }
        Ok(())
    })();

    let commit_res = match res {
        Ok(()) => conn
            .execute_batch("COMMIT;")
            .map_err(|e| map_sqlite_err("mig_rt_v10_commit", e)),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    };
    let _ = conn.execute_batch("PRAGMA foreign_keys = ON;");
    commit_res?;
    enforce_file_mode_0600(path);
    Ok(true)
}

/// Safe SQLite migration for `telemetry.db` from Schema v9 -> v10:
/// - Widens `gc_runs.decision` CHECK constraint to include `'governance_cooldown'`.
pub fn migrate_telemetry_v9_to_v10(path: &Path) -> AppResult<bool> {
    if !path.exists() {
        return Ok(false);
    }
    assert_not_symlink(path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)
        .map_err(|e| map_sqlite_err("mig_tel_v10_open", e))?;
    apply_common_pragmas(&conn, 2000, -1000, false)?;

    match read_schema_version_u32(&conn, "telemetry_meta")? {
        Some(v) if v >= 10 => return Ok(false),
        Some(9) => {
            conn.execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| map_sqlite_err("mig_tel_v10_begin", e))?;
            let res = (|| -> AppResult<()> {
                conn.execute_batch(
                    "CREATE TABLE gc_runs_v10 (
                        run_id TEXT PRIMARY KEY,
                        ts INTEGER NOT NULL,
                        trigger_mode TEXT NOT NULL CHECK (trigger_mode IN ('cron', 'manual')),
                        decision TEXT NOT NULL
                            CHECK (decision IN (
                                'dispatched', 'idle', 'quiescent_deferred', 'backoff_deferred',
                                'governance_cooldown',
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
                        spawned INTEGER NOT NULL DEFAULT 0 CHECK (spawned IN (0, 1)),
                        conversation_id TEXT NOT NULL DEFAULT '',
                        duration_ms REAL NOT NULL DEFAULT 0.0 CHECK (duration_ms >= 0.0),
                        readiness_json TEXT NOT NULL DEFAULT '[]',
                        error TEXT NOT NULL DEFAULT ''
                    ) STRICT;

                    INSERT INTO gc_runs_v10(
                        run_id, ts, trigger_mode, decision, skip_reason_code,
                        due_project_id, due_slug, pending_before, signal_score,
                        completed_sessions, settled_dispatches, swept_projects,
                        did_prune, did_backup, spawned,
                        conversation_id, duration_ms, readiness_json, error
                    )
                    SELECT
                        run_id, ts, trigger_mode, decision, skip_reason_code,
                        due_project_id, due_slug, pending_before, signal_score,
                        completed_sessions, settled_dispatches, swept_projects,
                        did_prune, did_backup, spawned,
                        conversation_id, duration_ms, readiness_json, error
                    FROM gc_runs;

                    DROP TABLE gc_runs;
                    ALTER TABLE gc_runs_v10 RENAME TO gc_runs;
                    CREATE INDEX IF NOT EXISTS idx_gc_runs_ts ON gc_runs(ts DESC);
                    CREATE INDEX IF NOT EXISTS idx_gc_runs_proj_ts ON gc_runs(due_project_id, ts DESC);",
                )
                .map_err(|e| map_sqlite_err("mig_tel_v10_ddl", e))?;
                conn.execute(
                    "INSERT INTO telemetry_meta(key, value) VALUES ('schema_version', '10')
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    [],
                )
                .map_err(|e| map_sqlite_err("mig_tel_v10_ver", e))?;
                Ok(())
            })();
            match res {
                Ok(()) => conn
                    .execute_batch("COMMIT;")
                    .map_err(|e| map_sqlite_err("mig_tel_v10_commit", e))?,
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK;");
                    return Err(e);
                }
            }
        }
        Some(other) => {
            return Err(AppError::coded(
                ErrorCode::SchemaMismatch,
                format!(
                    "cannot migrate telemetry.db from schema version {other} to 10 (expected 9)"
                ),
            ));
        }
        None => {
            init_telemetry_schema(&conn)?;
        }
    }
    enforce_file_mode_0600(path);
    Ok(true)
}

/// Safe SQLite migration for a Vault DB from Schema v10 -> v11:
/// - Preserves `wal_events` schema & CHECK constraint unchanged (zero full-table rebuild).
/// - Verifies foreign key integrity and FTS parity before bumping `schema_version = '11'`.
pub fn migrate_vault_v10_to_v11(path: &Path) -> AppResult<bool> {
    if !path.exists() {
        return Ok(false);
    }
    assert_not_symlink(path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn =
        Connection::open_with_flags(path, flags).map_err(|e| map_sqlite_err("mig_v11_open", e))?;
    apply_common_pragmas(&conn, 3000, -8000, false)?;
    register_pin_udf(&conn)?;

    match read_schema_version_u32(&conn, "vault_meta")? {
        Some(v) if v >= 11 => return Ok(false),
        Some(10) => {}
        Some(other) => {
            return Err(AppError::coded(
                ErrorCode::SchemaMismatch,
                format!(
                    "cannot migrate vault {} from schema version {other} to 11 (expected 10)",
                    path.display()
                ),
            ));
        }
        None => {
            init_vault_schema(&conn)?;
            return Ok(true);
        }
    }

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| map_sqlite_err("mig_v11_begin", e))?;
    let res = (|| -> AppResult<()> {
        let fk_violations: i64 = conn
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check;", [], |r| {
                r.get(0)
            })
            .map_err(|e| map_sqlite_err("mig_v11_fk_check", e))?;
        if fk_violations > 0 {
            return Err(AppError::coded(
                ErrorCode::IndexIntegrityError,
                format!("v10->v11 vault migration found {fk_violations} foreign key violation(s)"),
            ));
        }
        let active_cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE status = 'active'",
                [],
                |r| r.get(0),
            )
            .map_err(|e| map_sqlite_err("mig_v11_active_cnt", e))?;
        let msi_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM memory_search_index", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err("mig_v11_msi_cnt", e))?;
        let docsize_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM memories_fts_docsize", [], |r| {
                r.get(0)
            })
            .map_err(|e| map_sqlite_err("mig_v11_docsize_cnt", e))?;
        if active_cnt != msi_cnt || msi_cnt != docsize_cnt {
            return Err(AppError::coded(
                ErrorCode::IndexIntegrityError,
                format!(
                    "v10->v11 FTS parity mismatch: active={active_cnt} msi={msi_cnt} docsize={docsize_cnt}"
                ),
            ));
        }
        conn.execute(
            "INSERT INTO vault_meta(key, value) VALUES ('schema_version', '11')
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [],
        )
        .map_err(|e| map_sqlite_err("mig_v11_ver", e))?;
        Ok(())
    })();
    match res {
        Ok(()) => conn
            .execute_batch("COMMIT;")
            .map_err(|e| map_sqlite_err("mig_v11_commit", e))?,
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            return Err(e);
        }
    }
    enforce_file_mode_0600(path);
    Ok(true)
}

/// Safe SQLite migration for `runtime.db` from Schema v10 -> v11:
/// - Creates normalized `session_projects` table (no FK on `project_id`/`conv_hash`).
/// - Backfills per-project state from legacy `session_seen` columns.
/// - Rebuilds `session_seen` with conversation-wide columns only.
pub fn migrate_runtime_v10_to_v11(path: &Path) -> AppResult<bool> {
    if !path.exists() {
        return Ok(false);
    }
    assert_not_symlink(path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)
        .map_err(|e| map_sqlite_err("mig_rt_v11_open", e))?;
    apply_common_pragmas(&conn, 3000, -4000, false)?;

    match read_schema_version_u32(&conn, "runtime_meta")? {
        Some(v) if v >= 11 => return Ok(false),
        Some(10) => {}
        Some(other) => {
            return Err(AppError::coded(
                ErrorCode::SchemaMismatch,
                format!(
                    "cannot migrate runtime.db from schema version {other} to 11 (expected 10)"
                ),
            ));
        }
        None => {
            init_runtime_schema(&conn)?;
            return Ok(true);
        }
    }

    conn.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA legacy_alter_table = OFF;")
        .map_err(|e| map_sqlite_err("mig_rt_v11_fk_off", e))?;
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| map_sqlite_err("mig_rt_v11_begin", e))?;

    let res = (|| -> AppResult<()> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS session_projects (
                conv_hash TEXT NOT NULL,
                project_id TEXT NOT NULL,
                edit_count INTEGER NOT NULL DEFAULT 0,
                cmd_count INTEGER NOT NULL DEFAULT 0,
                plan_count INTEGER NOT NULL DEFAULT 0,
                flushed_why_seq INTEGER NOT NULL DEFAULT 0,
                last_failed_cats_json TEXT NOT NULL DEFAULT '[]',
                queried_paths_json TEXT NOT NULL DEFAULT '[]',
                last_index_epoch INTEGER NOT NULL DEFAULT 0,
                last_critical_epoch INTEGER NOT NULL DEFAULT 0,
                last_index_hash TEXT NOT NULL DEFAULT '',
                last_index_turn INTEGER NOT NULL DEFAULT 0,
                last_index_step INTEGER NOT NULL DEFAULT 0,
                last_index_ts INTEGER NOT NULL DEFAULT 0,
                last_touched_at INTEGER NOT NULL,
                PRIMARY KEY (conv_hash, project_id)
            ) STRICT;
            CREATE INDEX IF NOT EXISTS idx_session_projects_touched ON session_projects(last_touched_at);",
        )
        .map_err(|e| map_sqlite_err("mig_rt_v11_sp_ddl", e))?;

        let legacy_ss = has_column(&conn, "session_seen", "project_id")
            && has_column(&conn, "session_seen", "has_file_edits");
        if legacy_ss {
            conn.execute_batch(
                "INSERT OR IGNORE INTO session_projects(
                    conv_hash, project_id, edit_count, cmd_count, plan_count,
                    flushed_why_seq, last_failed_cats_json, queried_paths_json,
                    last_index_epoch, last_critical_epoch, last_index_hash,
                    last_index_turn, last_index_step, last_index_ts, last_touched_at
                )
                SELECT
                    conv_hash,
                    CASE WHEN project_id != '' THEN project_id ELSE '__global__' END,
                    CASE WHEN has_file_edits != 0 THEN 1 ELSE 0 END,
                    0,
                    0,
                    flushed_why_seq,
                    last_failed_cats_json,
                    queried_paths_json,
                    last_index_epoch,
                    last_critical_epoch,
                    last_index_hash,
                    last_index_turn,
                    last_index_step,
                    last_index_ts,
                    updated_at
                FROM session_seen
                WHERE project_id != ''
                   OR has_file_edits != 0
                   OR flushed_why_seq > 0
                   OR last_failed_cats_json != '[]'
                   OR queried_paths_json != '[]'
                   OR last_index_epoch > 0
                   OR last_critical_epoch > 0
                   OR last_index_hash != ''
                   OR last_index_ts > 0;

                CREATE TABLE session_seen_v11 (
                    conv_hash TEXT PRIMARY KEY,
                    is_isolated_gate INTEGER NOT NULL DEFAULT 0 CHECK (is_isolated_gate IN (0, 1)),
                    isolation_state TEXT NOT NULL DEFAULT 'unknown',
                    user_why TEXT NOT NULL DEFAULT '',
                    user_why_seq INTEGER NOT NULL DEFAULT 0,
                    transcript_inode INTEGER NOT NULL DEFAULT 0,
                    transcript_offset INTEGER NOT NULL DEFAULT 0,
                    compact_inode INTEGER NOT NULL DEFAULT 0,
                    compact_offset INTEGER NOT NULL DEFAULT 0,
                    session_turn_seq INTEGER NOT NULL DEFAULT 0,
                    last_user_input_hash TEXT NOT NULL DEFAULT '',
                    last_initial_steps INTEGER NOT NULL DEFAULT 0,
                    last_conclusion_hash TEXT NOT NULL DEFAULT '',
                    conclusion_emit_count INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL
                ) STRICT;

                INSERT INTO session_seen_v11(
                    conv_hash, is_isolated_gate, isolation_state,
                    user_why, user_why_seq,
                    transcript_inode, transcript_offset, compact_inode, compact_offset,
                    session_turn_seq, last_user_input_hash, last_initial_steps,
                    last_conclusion_hash, conclusion_emit_count, updated_at
                )
                SELECT
                    conv_hash, is_isolated_gate, isolation_state,
                    user_why, user_why_seq,
                    transcript_inode, transcript_offset, compact_inode, compact_offset,
                    session_turn_seq, last_user_input_hash, last_initial_steps,
                    last_conclusion_hash, conclusion_emit_count, updated_at
                FROM session_seen;

                DROP TABLE session_seen;
                ALTER TABLE session_seen_v11 RENAME TO session_seen;
                CREATE INDEX IF NOT EXISTS idx_session_seen_updated ON session_seen(updated_at);",
            )
            .map_err(|e| map_sqlite_err("mig_rt_v11_ss_rebuild", e))?;
        }

        conn.execute(
            "INSERT INTO runtime_meta(key, value) VALUES ('schema_version', '11')
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [],
        )
        .map_err(|e| map_sqlite_err("mig_rt_v11_ver", e))?;

        let fk_violations: i64 = conn
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check;", [], |r| {
                r.get(0)
            })
            .map_err(|e| map_sqlite_err("mig_rt_v11_fk_check", e))?;
        if fk_violations > 0 {
            return Err(AppError::coded(
                ErrorCode::IndexIntegrityError,
                format!("v10->v11 runtime migration found {fk_violations} foreign key violation(s)"),
            ));
        }
        Ok(())
    })();

    let commit_res = match res {
        Ok(()) => conn
            .execute_batch("COMMIT;")
            .map_err(|e| map_sqlite_err("mig_rt_v11_commit", e)),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    };
    let _ = conn.execute_batch("PRAGMA foreign_keys = ON;");
    commit_res?;
    enforce_file_mode_0600(path);
    Ok(true)
}

/// Safe SQLite migration for `telemetry.db` from Schema v10 -> v11.
pub fn migrate_telemetry_v10_to_v11(path: &Path) -> AppResult<bool> {
    if !path.exists() {
        return Ok(false);
    }
    assert_not_symlink(path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)
        .map_err(|e| map_sqlite_err("mig_tel_v11_open", e))?;
    apply_common_pragmas(&conn, 2000, -1000, false)?;

    match read_schema_version_u32(&conn, "telemetry_meta")? {
        Some(v) if v >= 11 => return Ok(false),
        Some(10) => {
            conn.execute(
                "INSERT INTO telemetry_meta(key, value) VALUES ('schema_version', '11')
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [],
            )
            .map_err(|e| map_sqlite_err("mig_tel_v11_ver", e))?;
        }
        Some(other) => {
            return Err(AppError::coded(
                ErrorCode::SchemaMismatch,
                format!(
                    "cannot migrate telemetry.db from schema version {other} to 11 (expected 10)"
                ),
            ));
        }
        None => {
            init_telemetry_schema(&conn)?;
        }
    }
    enforce_file_mode_0600(path);
    Ok(true)
}

/// Idempotently migrate all databases in `layout` to Schema v10 (supports chained `v8 -> v9 -> v10` and `v9 -> v10`).
pub fn migrate_all_to_v10(layout: &DataLayout) -> AppResult<Vec<String>> {
    ensure_dir_secure(&layout.root, 0o700)?;
    ensure_dir_secure(&layout.vaults_dir(), 0o700)?;
    let mut migrated = Vec::new();
    let mut root_by_vault_file: HashMap<String, String> = HashMap::new();

    let rt_v9 = migrate_runtime_v8_to_v9(&layout.runtime_db())?;
    let rt_v10 = migrate_runtime_v9_to_v10(&layout.runtime_db())?;
    if rt_v9 || rt_v10 {
        migrated.push("runtime.db".to_string());
    }
    // Load project vault_file -> root_path mapping for anchor backfill
    if layout.runtime_db().exists() {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        if let Ok(rt) = Connection::open_with_flags(layout.runtime_db(), flags) {
            if let Ok(mut stmt) = rt.prepare("SELECT vault_file, root_path FROM projects") {
                if let Ok(rows) = stmt.query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                }) {
                    for (vf, rp) in rows.flatten() {
                        root_by_vault_file.insert(vf, rp);
                    }
                }
            }
        }
    }

    let gv_v9 = migrate_vault_v8_to_v9(&layout.global_vault_db(), None)?;
    let gv_v10 = migrate_vault_v9_to_v10(&layout.global_vault_db())?;
    if gv_v9 || gv_v10 {
        migrated.push("vaults/__global__.db".to_string());
    }
    let tel_v9 = migrate_telemetry_v8_to_v9(&layout.telemetry_db())?;
    let tel_v10 = migrate_telemetry_v9_to_v10(&layout.telemetry_db())?;
    if tel_v9 || tel_v10 {
        migrated.push("telemetry.db".to_string());
    }
    if let Ok(rd) = std::fs::read_dir(layout.vaults_dir()) {
        for ent in rd.flatten() {
            let p = ent.path();
            let name = ent.file_name().to_string_lossy().to_string();
            if name.ends_with(".db") && name != "__global__.db" && p.is_file() {
                let root = root_by_vault_file.get(&name).map(String::as_str);
                let v9 = migrate_vault_v8_to_v9(&p, root)?;
                let v10 = migrate_vault_v9_to_v10(&p)?;
                if v9 || v10 {
                    migrated.push(format!("vaults/{name}"));
                }
            }
        }
    }
    Ok(migrated)
}

/// Idempotently migrate all databases in `layout` to Schema v11 (chained `v8 -> v9 -> v10 -> v11`).
pub fn migrate_all_to_v11(layout: &DataLayout) -> AppResult<Vec<String>> {
    let mut migrated = migrate_all_to_v10(layout)?;
    if migrate_runtime_v10_to_v11(&layout.runtime_db())? && !migrated.contains(&"runtime.db".to_string()) {
        migrated.push("runtime.db".to_string());
    }
    if migrate_vault_v10_to_v11(&layout.global_vault_db())?
        && !migrated.contains(&"vaults/__global__.db".to_string())
    {
        migrated.push("vaults/__global__.db".to_string());
    }
    if migrate_telemetry_v10_to_v11(&layout.telemetry_db())?
        && !migrated.contains(&"telemetry.db".to_string())
    {
        migrated.push("telemetry.db".to_string());
    }
    if let Ok(rd) = std::fs::read_dir(layout.vaults_dir()) {
        for ent in rd.flatten() {
            let p = ent.path();
            let name = ent.file_name().to_string_lossy().to_string();
            if name.ends_with(".db") && name != "__global__.db" && p.is_file() {
                let key = format!("vaults/{name}");
                if migrate_vault_v10_to_v11(&p)? && !migrated.contains(&key) {
                    migrated.push(key);
                }
            }
        }
    }
    Ok(migrated)
}

/// Safe SQLite migration for a Vault DB from Schema v11 -> v12:
/// - Rebuilds `memory_anchors` via 12-step trigger-safe copy (no `trg_anchor_pin_*` during copy)
///   to expand CHECK constraint with `'type_signature'` and add `end_line`.
/// - Adds 5 run/evidence columns to `gc_leases` idempotently.
/// - Zero Self-Blessing upgrade: ONLY `pinned = 0 AND drift_status = 'ok'` memories with readable
///   `root_path` may upgrade `symbol_block` container classes to `type_signature` / backfill `end_line`.
pub fn migrate_vault_v11_to_v12(path: &Path, root_path: Option<&str>) -> AppResult<bool> {
    if !path.exists() {
        return Ok(false);
    }
    assert_not_symlink(path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn =
        Connection::open_with_flags(path, flags).map_err(|e| map_sqlite_err("mig_v12_open", e))?;
    apply_common_pragmas(&conn, 3000, -8000, false)?;
    register_pin_udf(&conn)?;

    match read_schema_version_u32(&conn, "vault_meta")? {
        Some(v) if v >= 12 => return Ok(false),
        Some(11) => {}
        Some(other) => {
            return Err(AppError::coded(
                ErrorCode::SchemaMismatch,
                format!(
                    "cannot migrate vault {} from schema version {other} to 12 (expected 11)",
                    path.display()
                ),
            ));
        }
        None => {
            init_vault_schema(&conn)?;
            return Ok(true);
        }
    }

    conn.execute_batch("PRAGMA foreign_keys = OFF; BEGIN IMMEDIATE;")
        .map_err(|e| map_sqlite_err("mig_v12_begin", e))?;
    let res = (|| -> AppResult<()> {
        // 1. Rebuild `memory_anchors` without pin triggers so `pinned=1` rows copy cleanly in non-TTY.
        let end_line_expr = if has_column(&conn, "memory_anchors", "end_line") {
            "end_line"
        } else {
            "0"
        };
        conn.execute_batch(
            "CREATE TABLE memory_anchors_v12 (
                anchor_id INTEGER PRIMARY KEY AUTOINCREMENT,
                memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
                rel_path TEXT NOT NULL,
                symbol_name TEXT NOT NULL DEFAULT '',
                anchor_kind TEXT NOT NULL CHECK (anchor_kind IN ('symbol_block', 'type_signature', 'config_key', 'file_stripped', 'dir_listing', 'path_exists')),
                block_hash TEXT NOT NULL,
                line_hint INTEGER NOT NULL DEFAULT 0,
                end_line INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL,
                UNIQUE(memory_id, rel_path, symbol_name, anchor_kind)
            ) STRICT;",
        )
        .map_err(|e| map_sqlite_err("mig_v12_create_anchors", e))?;

        let copy_sql = format!(
            "INSERT INTO memory_anchors_v12(
                anchor_id, memory_id, rel_path, symbol_name, anchor_kind,
                block_hash, line_hint, end_line, updated_at
             )
             SELECT anchor_id, memory_id, rel_path, symbol_name, anchor_kind,
                    block_hash, line_hint, {end_line_expr}, updated_at
             FROM memory_anchors;"
        );
        conn.execute_batch(&copy_sql)
            .map_err(|e| map_sqlite_err("mig_v12_copy_anchors", e))?;
        conn.execute_batch(
            "DROP TABLE memory_anchors;
             ALTER TABLE memory_anchors_v12 RENAME TO memory_anchors;
             CREATE INDEX IF NOT EXISTS idx_anchors_mem ON memory_anchors(memory_id);
             CREATE INDEX IF NOT EXISTS idx_anchors_path ON memory_anchors(rel_path);",
        )
        .map_err(|e| map_sqlite_err("mig_v12_swap_anchors", e))?;
        conn.execute_batch(VAULT_ANCHORS_TRIGGERS_DDL)
            .map_err(|e| map_sqlite_err("mig_v12_anchor_triggers", e))?;

        // 2. Extend `gc_leases` idempotently.
        for (col, ddl) in [
            ("batch_index", "INTEGER NOT NULL DEFAULT 0"),
            ("pre_gov_digest", "TEXT NOT NULL DEFAULT ''"),
            ("evidence_ledger_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("committed_at", "INTEGER NOT NULL DEFAULT 0"),
            ("read_slices_count", "INTEGER NOT NULL DEFAULT 0"),
        ] {
            if !has_column(&conn, "gc_leases", col) {
                conn.execute_batch(&format!("ALTER TABLE gc_leases ADD COLUMN {col} {ddl};"))
                    .map_err(|e| map_sqlite_err(&format!("mig_v12_lease_{col}"), e))?;
            }
        }

        // 3. Zero Self-Blessing upgrade: ONLY `pinned=0 AND drift_status='ok'` rows whose
        //    existing `symbol_block` hash STILL MATCHES disk!
        if let Some(root) = root_path.filter(|s| !s.is_empty() && Path::new(s).is_dir()) {
            let mut cache = crate::code_anchor::AnchorScanCache::new();
            let now = ag_mem_types::now_ts();
            let candidates: Vec<(i64, String, String, String)> = {
                let mut stmt = conn
                    .prepare(
                        "SELECT a.anchor_id, a.rel_path, a.symbol_name, a.block_hash
                         FROM memory_anchors a
                         JOIN memories m ON m.id = a.memory_id
                         JOIN memory_state s ON s.memory_id = a.memory_id
                         WHERE m.pinned = 0 AND m.status = 'active' AND s.drift_status = 'ok'
                           AND a.anchor_kind = 'symbol_block'",
                    )
                    .map_err(|e| map_sqlite_err("mig_v12_cand_prep", e))?;
                let rows = stmt
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                    .map_err(|e| map_sqlite_err("mig_v12_cand_q", e))?;
                rows.filter_map(|r| r.ok()).collect()
            };
            let root_p = Path::new(root);
            for (anchor_id, rel_path, symbol_name, stored_block_hash) in candidates {
                let Ok(src) = cache.read_source(root_p, &rel_path) else {
                    continue;
                };
                let lang = crate::code_anchor::Lang::from_path(&rel_path);
                let Some(old_ex) =
                    crate::code_anchor::extract_symbol_anchor_ext_pub(&src, lang, &symbol_name)
                else {
                    continue;
                };
                // Zero Self-Blessing invariant: NEVER upgrade or refresh a row whose stored
                // symbol_block hash no longer matches the live file on disk.
                if old_ex.hash != stored_block_hash {
                    continue;
                }
                if let Some(ex) =
                    crate::code_anchor::extract_type_signature(&src, lang, &symbol_name)
                {
                    let _ = conn.execute(
                        "UPDATE OR IGNORE memory_anchors
                         SET anchor_kind = 'type_signature',
                             block_hash = ?1,
                             line_hint = ?2,
                             end_line = ?3,
                             updated_at = ?4
                         WHERE anchor_id = ?5",
                        params![ex.hash, ex.start_line, ex.end_line, now, anchor_id],
                    );
                } else {
                    let _ = conn.execute(
                        "UPDATE memory_anchors
                         SET line_hint = ?1, end_line = ?2
                         WHERE anchor_id = ?3 AND (line_hint != ?1 OR end_line != ?2)",
                        params![old_ex.start_line, old_ex.end_line, anchor_id],
                    );
                }
            }
        }

        // 4. Verify FK integrity and FTS parity before bumping schema_version.
        let fk_violations: i64 = conn
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check;", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err("mig_v12_fk_check", e))?;
        if fk_violations > 0 {
            return Err(AppError::coded(
                ErrorCode::IndexIntegrityError,
                format!("v11->v12 vault migration found {fk_violations} foreign key violation(s)"),
            ));
        }
        let active_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM memories WHERE status = 'active'", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err("mig_v12_active_cnt", e))?;
        let msi_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM memory_search_index", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err("mig_v12_msi_cnt", e))?;
        let docsize_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM memories_fts_docsize", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err("mig_v12_docsize_cnt", e))?;
        if active_cnt != msi_cnt || msi_cnt != docsize_cnt {
            return Err(AppError::coded(
                ErrorCode::IndexIntegrityError,
                format!(
                    "v11->v12 FTS parity mismatch: active={active_cnt} msi={msi_cnt} docsize={docsize_cnt}"
                ),
            ));
        }
        conn.execute(
            "INSERT INTO vault_meta(key, value) VALUES ('schema_version', '12')
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [],
        )
        .map_err(|e| map_sqlite_err("mig_v12_ver", e))?;
        Ok(())
    })();
    match res {
        Ok(()) => {
            conn.execute_batch("COMMIT; PRAGMA foreign_keys = ON;")
                .map_err(|e| map_sqlite_err("mig_v12_commit", e))?;
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK; PRAGMA foreign_keys = ON;");
            return Err(e);
        }
    }
    enforce_file_mode_0600(path);
    Ok(true)
}

/// Safe SQLite migration for `runtime.db` from Schema v11 -> v12 (version bump only).
pub fn migrate_runtime_v11_to_v12(path: &Path) -> AppResult<bool> {
    if !path.exists() {
        return Ok(false);
    }
    assert_not_symlink(path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)
        .map_err(|e| map_sqlite_err("mig_rt_v12_open", e))?;
    apply_common_pragmas(&conn, 3000, -4000, false)?;

    match read_schema_version_u32(&conn, "runtime_meta")? {
        Some(v) if v >= 12 => return Ok(false),
        Some(11) => {
            conn.execute(
                "INSERT INTO runtime_meta(key, value) VALUES ('schema_version', '12')
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [],
            )
            .map_err(|e| map_sqlite_err("mig_rt_v12_ver", e))?;
        }
        Some(other) => {
            return Err(AppError::coded(
                ErrorCode::SchemaMismatch,
                format!(
                    "cannot migrate runtime.db from schema version {other} to 12 (expected 11)"
                ),
            ));
        }
        None => {
            init_runtime_schema(&conn)?;
        }
    }
    enforce_file_mode_0600(path);
    Ok(true)
}

/// Safe SQLite migration for `telemetry.db` from Schema v11 -> v12 (extends `gc_runs`).
pub fn migrate_telemetry_v11_to_v12(path: &Path) -> AppResult<bool> {
    if !path.exists() {
        return Ok(false);
    }
    assert_not_symlink(path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)
        .map_err(|e| map_sqlite_err("mig_tel_v12_open", e))?;
    apply_common_pragmas(&conn, 2000, -1000, false)?;

    match read_schema_version_u32(&conn, "telemetry_meta")? {
        Some(v) if v >= 12 => return Ok(false),
        Some(11) => {
            conn.execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| map_sqlite_err("mig_tel_v12_begin", e))?;
            let res = (|| -> AppResult<()> {
                for (col, ddl) in [
                    ("settled_at", "INTEGER NOT NULL DEFAULT 0"),
                    ("settle_outcome", "TEXT NOT NULL DEFAULT ''"),
                    ("batches_committed", "INTEGER NOT NULL DEFAULT 0"),
                    ("distilled_events", "INTEGER NOT NULL DEFAULT 0"),
                    ("written_count", "INTEGER NOT NULL DEFAULT 0"),
                    ("verified_count", "INTEGER NOT NULL DEFAULT 0"),
                    ("rejected_count", "INTEGER NOT NULL DEFAULT 0"),
                    ("verification_rejected_count", "INTEGER NOT NULL DEFAULT 0"),
                    ("read_slices_count", "INTEGER NOT NULL DEFAULT 0"),
                    ("post_gov_digest", "TEXT NOT NULL DEFAULT ''"),
                ] {
                    if !has_column(&conn, "gc_runs", col) {
                        conn.execute_batch(&format!("ALTER TABLE gc_runs ADD COLUMN {col} {ddl};"))
                            .map_err(|e| map_sqlite_err(&format!("mig_tel_v12_{col}"), e))?;
                    }
                }
                conn.execute(
                    "INSERT INTO telemetry_meta(key, value) VALUES ('schema_version', '12')
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    [],
                )
                .map_err(|e| map_sqlite_err("mig_tel_v12_ver", e))?;
                Ok(())
            })();
            match res {
                Ok(()) => conn
                    .execute_batch("COMMIT;")
                    .map_err(|e| map_sqlite_err("mig_tel_v12_commit", e))?,
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK;");
                    return Err(e);
                }
            }
        }
        Some(other) => {
            return Err(AppError::coded(
                ErrorCode::SchemaMismatch,
                format!(
                    "cannot migrate telemetry.db from schema version {other} to 12 (expected 11)"
                ),
            ));
        }
        None => {
            init_telemetry_schema(&conn)?;
        }
    }
    enforce_file_mode_0600(path);
    Ok(true)
}

/// Idempotently migrate all databases in `layout` to Schema v12 (chained `v8 -> v9 -> v10 -> v11 -> v12`).
pub fn migrate_all_to_v12(layout: &DataLayout) -> AppResult<Vec<String>> {
    let mut migrated = migrate_all_to_v11(layout)?;
    let mut root_by_vault_file: HashMap<String, String> = HashMap::new();
    if layout.runtime_db().exists() {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        if let Ok(rt) = Connection::open_with_flags(layout.runtime_db(), flags) {
            if let Ok(mut stmt) = rt.prepare("SELECT vault_file, root_path FROM projects") {
                if let Ok(rows) = stmt.query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                }) {
                    for (vf, rp) in rows.flatten() {
                        root_by_vault_file.insert(vf, rp);
                    }
                }
            }
        }
    }
    if migrate_runtime_v11_to_v12(&layout.runtime_db())? && !migrated.contains(&"runtime.db".to_string()) {
        migrated.push("runtime.db".to_string());
    }
    if migrate_vault_v11_to_v12(&layout.global_vault_db(), None)?
        && !migrated.contains(&"vaults/__global__.db".to_string())
    {
        migrated.push("vaults/__global__.db".to_string());
    }
    if migrate_telemetry_v11_to_v12(&layout.telemetry_db())?
        && !migrated.contains(&"telemetry.db".to_string())
    {
        migrated.push("telemetry.db".to_string());
    }
    if let Ok(rd) = std::fs::read_dir(layout.vaults_dir()) {
        for ent in rd.flatten() {
            let p = ent.path();
            let name = ent.file_name().to_string_lossy().to_string();
            if name.ends_with(".db") && name != "__global__.db" && p.is_file() {
                let key = format!("vaults/{name}");
                let root = root_by_vault_file.get(&name).map(String::as_str);
                if migrate_vault_v11_to_v12(&p, root)? && !migrated.contains(&key) {
                    migrated.push(key);
                }
            }
        }
    }
    Ok(migrated)
}

#[cfg(test)]
mod wal_contract_tests {
    use super::*;

    #[test]
    fn wal_pragma_and_doctor_bloat_thresholds_are_mathematically_aligned() {
        let autocheckpoint_bytes = 32 + WAL_AUTOCHECKPOINT_PAGES * WAL_ESTIMATED_FRAME_BYTES;

        // Healthy small DB (200 KiB): WAL inside pragma envelope (600 KiB, ~1.01 MiB, 1.5 MiB)
        // must NEVER false-positive as bloated.
        let small_db = 200 * 1024;
        assert!(!is_wal_file_bloated(600 * 1024, small_db));
        assert!(!is_wal_file_bloated(autocheckpoint_bytes, small_db));
        assert!(!is_wal_file_bloated(WAL_JOURNAL_SIZE_LIMIT_BYTES, small_db));

        // Checkpoint starvation on small DB (> journal_size_limit AND > 1.5x DB size) MUST flag.
        assert!(is_wal_file_bloated(WAL_JOURNAL_SIZE_LIMIT_BYTES + 1, small_db));

        // Large healthy DB (10 MiB): 2.0 MiB WAL burst is <= 1.5x DB and <= hard cap -> OK;
        // > hard cap (3 MiB) MUST flag.
        let large_db = 10 * 1024 * 1024;
        assert!(!is_wal_file_bloated(2 * 1024 * 1024, large_db));
        assert!(is_wal_file_bloated(WAL_BLOAT_HARD_BYTES + 1, large_db));

        // Verify actual SQLite RW connection applies the exact SSOT pragma values.
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("wal-contract.db");
        let conn = Connection::open(&db).unwrap();
        apply_common_pragmas(&conn, 1000, -2000, false).unwrap();
        let acp: i64 = conn
            .query_row("PRAGMA wal_autocheckpoint;", [], |r| r.get(0))
            .unwrap();
        let jsl: i64 = conn
            .query_row("PRAGMA journal_size_limit;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(acp as u64, WAL_AUTOCHECKPOINT_PAGES);
        assert_eq!(jsl as u64, WAL_JOURNAL_SIZE_LIMIT_BYTES);
    }
}
