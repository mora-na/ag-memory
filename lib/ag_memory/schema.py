"""Single-source-of-truth SQLite DDL definitions and trigger helpers for ag-memory v6."""

from __future__ import annotations

import sqlite3

SCHEMA_MIGRATIONS_DDL = """
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version    INTEGER PRIMARY KEY,
      name       TEXT NOT NULL,
      applied_at INTEGER NOT NULL
    )
"""

PROJECTS_TABLE_DDL = """
    CREATE TABLE IF NOT EXISTS projects (
      project_id        TEXT PRIMARY KEY,
      canonical_key     TEXT NOT NULL UNIQUE,
      slug              TEXT NOT NULL,
      root_path         TEXT NOT NULL,
      git_common_dir    TEXT,
      is_submodule      INTEGER NOT NULL DEFAULT 0 CHECK(is_submodule IN (0, 1)),
      default_branch    TEXT NOT NULL DEFAULT 'main',
      last_sweep_sha    TEXT,
      last_sweep_at     INTEGER NOT NULL DEFAULT 0,
      has_pending_wal   INTEGER NOT NULL DEFAULT 0 CHECK(has_pending_wal IN (0, 1)),
      pending_wal_count INTEGER NOT NULL DEFAULT 0,
      oldest_pending_at INTEGER NOT NULL DEFAULT 0,
      last_gc_at        INTEGER NOT NULL DEFAULT 0,
      created_at        INTEGER NOT NULL,
      last_seen_at      INTEGER NOT NULL
    )
"""

PROJECTS_COMMONDIR_INDEX_DDL = "CREATE INDEX IF NOT EXISTS idx_proj_commondir ON projects(git_common_dir)"
PROJECTS_PENDING_INDEX_DDL = (
    "CREATE INDEX IF NOT EXISTS idx_proj_pending ON projects(has_pending_wal, last_gc_at ASC, oldest_pending_at ASC)"
)

GC_LEASES_TABLE_DDL = """
    CREATE TABLE IF NOT EXISTS gc_leases (
      lease_id       TEXT PRIMARY KEY,
      project_id     TEXT NOT NULL REFERENCES projects(project_id),
      model_tier     TEXT NOT NULL CHECK(model_tier IN ('flash_lite', 'flash', 'pro')),
      max_wal_id     INTEGER NOT NULL,
      event_ids_json TEXT NOT NULL,
      claimed_at     INTEGER NOT NULL DEFAULT 0,
      expires_at     INTEGER NOT NULL,
      committed_at   INTEGER
    )
"""
GC_LEASES_INDEX_DDL = "CREATE INDEX IF NOT EXISTS idx_lease_proj ON gc_leases(project_id, expires_at)"

SESSION_SEEN_TABLE_DDL = """
    CREATE TABLE IF NOT EXISTS session_seen (
      conv_hash           TEXT PRIMARY KEY,
      project_id          TEXT NOT NULL DEFAULT '',
      is_isolated_gate    INTEGER NOT NULL DEFAULT 0 CHECK(is_isolated_gate IN (0, 1)),
      surfaced_ids_json   TEXT NOT NULL DEFAULT '[]',
      user_why            TEXT NOT NULL DEFAULT '',
      user_why_flushed    INTEGER NOT NULL DEFAULT 0 CHECK(user_why_flushed IN (0, 1)),
      last_failed_cat     TEXT NOT NULL DEFAULT '',
      last_query_hash     TEXT NOT NULL DEFAULT '',
      last_query_tokens   TEXT NOT NULL DEFAULT '',
      last_recall_inv     INTEGER NOT NULL DEFAULT -1,
      recall_inject_count INTEGER NOT NULL DEFAULT 0,
      updated_at          INTEGER NOT NULL
    )
"""
SESSION_SEEN_INDEX_DDL = "CREATE INDEX IF NOT EXISTS idx_seen_updated ON session_seen(updated_at)"

REGISTRY_DDL_STATEMENTS: tuple[str, ...] = (
    SCHEMA_MIGRATIONS_DDL,
    PROJECTS_TABLE_DDL,
    PROJECTS_COMMONDIR_INDEX_DDL,
    PROJECTS_PENDING_INDEX_DDL,
    GC_LEASES_TABLE_DDL,
    GC_LEASES_INDEX_DDL,
    SESSION_SEEN_TABLE_DDL,
    SESSION_SEEN_INDEX_DDL,
)

WAL_EVENTS_TABLE_DDL = """
    CREATE TABLE IF NOT EXISTS wal_events (
      id              INTEGER PRIMARY KEY AUTOINCREMENT,
      project_id      TEXT NOT NULL,
      conversation_id TEXT NOT NULL,
      scope_branch    TEXT NOT NULL,
      base_sha        TEXT,
      head_sha        TEXT,
      is_dirty        INTEGER NOT NULL DEFAULT 1,
      event_type      TEXT NOT NULL CHECK(event_type IN ('user_why', 'plan_why', 'file_edit', 'cmd_fail', 'cmd_fix', 'turn_stop')),
      tool_name       TEXT NOT NULL DEFAULT '',
      target_paths    TEXT NOT NULL DEFAULT '[]',
      payload_json    TEXT NOT NULL,
      lease_id        TEXT,
      processed_state TEXT NOT NULL DEFAULT 'pending' CHECK(processed_state IN ('pending', 'leased', 'distilled', 'discarded')),
      created_at      INTEGER NOT NULL
    )
"""
WAL_EVENTS_INDEX_TIME_DDL = "CREATE INDEX IF NOT EXISTS idx_wal_proj_time ON wal_events(project_id, created_at DESC)"
WAL_EVENTS_INDEX_STATE_DDL = (
    "CREATE INDEX IF NOT EXISTS idx_wal_proj_state ON wal_events(project_id, processed_state, created_at ASC)"
)
WAL_EVENTS_INDEX_CONV_DDL = "CREATE INDEX IF NOT EXISTS idx_wal_conv ON wal_events(project_id, conversation_id, id ASC)"
WAL_EVENTS_INDEX_STATE_ID_DDL = (
    "CREATE INDEX IF NOT EXISTS idx_wal_proj_state_id ON wal_events(project_id, processed_state, id ASC)"
)
WAL_EVENTS_INDEX_CONV_STATE_DDL = (
    "CREATE INDEX IF NOT EXISTS idx_wal_conv_state ON wal_events(project_id, conversation_id, processed_state, id ASC)"
)

WAL_EPISODES_TABLE_DDL = """
    CREATE TABLE IF NOT EXISTS wal_episodes (
      ep_seq             INTEGER PRIMARY KEY,
      project_id         TEXT NOT NULL,
      conversation_id    TEXT NOT NULL,
      scope_branch       TEXT NOT NULL DEFAULT '*',
      summary_text       TEXT NOT NULL DEFAULT '',
      paths_json         TEXT NOT NULL DEFAULT '[]',
      fts_tokens         TEXT NOT NULL DEFAULT '',
      first_wal_id       INTEGER NOT NULL DEFAULT 0,
      last_wal_id        INTEGER NOT NULL DEFAULT 0,
      event_count        INTEGER NOT NULL DEFAULT 0,
      edit_seq           INTEGER NOT NULL DEFAULT 0,
      last_stop_edit_seq INTEGER NOT NULL DEFAULT 0,
      has_meaningful     INTEGER NOT NULL DEFAULT 0 CHECK(has_meaningful IN (0, 1)),
      updated_at         INTEGER NOT NULL,
      UNIQUE(project_id, conversation_id)
    )
"""
WAL_EPISODES_INDEX_DDL = (
    "CREATE INDEX IF NOT EXISTS idx_wal_ep_proj_time ON wal_episodes(project_id, has_meaningful, updated_at DESC)"
)

WAL_STAGING_FTS_DDL = """
    CREATE VIRTUAL TABLE IF NOT EXISTS wal_staging_fts USING fts5(
      fts_tokens, summary_text,
      content = 'wal_episodes',
      content_rowid = 'ep_seq',
      tokenize = "unicode61 tokenchars '_'"
    )
"""

WAL_EP_AI_TRIGGER_DDL = """
    CREATE TRIGGER IF NOT EXISTS trg_wal_ep_ai AFTER INSERT ON wal_episodes BEGIN
      INSERT INTO wal_staging_fts(rowid, fts_tokens, summary_text)
      VALUES (NEW.ep_seq, NEW.fts_tokens, NEW.summary_text);
    END
"""
WAL_EP_AD_TRIGGER_DDL = """
    CREATE TRIGGER IF NOT EXISTS trg_wal_ep_ad AFTER DELETE ON wal_episodes BEGIN
      INSERT INTO wal_staging_fts(wal_staging_fts, rowid, fts_tokens, summary_text)
      VALUES ('delete', OLD.ep_seq, OLD.fts_tokens, OLD.summary_text);
    END
"""
WAL_EP_AU_TRIGGER_DDL = """
    CREATE TRIGGER IF NOT EXISTS trg_wal_ep_au AFTER UPDATE OF fts_tokens, summary_text ON wal_episodes BEGIN
      INSERT INTO wal_staging_fts(wal_staging_fts, rowid, fts_tokens, summary_text)
      VALUES ('delete', OLD.ep_seq, OLD.fts_tokens, OLD.summary_text);
      INSERT INTO wal_staging_fts(rowid, fts_tokens, summary_text)
      VALUES (NEW.ep_seq, NEW.fts_tokens, NEW.summary_text);
    END
"""

MEMORIES_TABLE_DDL = """
    CREATE TABLE IF NOT EXISTS memories (
      seq           INTEGER PRIMARY KEY,
      id            TEXT NOT NULL UNIQUE,
      project_id    TEXT NOT NULL,
      scope_branch  TEXT NOT NULL DEFAULT '*',
      layer         TEXT NOT NULL CHECK(layer IN ('L1_EPISODIC', 'L2_SEMANTIC')),
      kind          TEXT NOT NULL CHECK(kind IN ('decision', 'gotcha', 'architecture', 'convention', 'runbook', 'episode')),
      status        TEXT NOT NULL DEFAULT 'active'
                    CHECK(status IN ('active', 'superseded', 'stale', 'conflict', 'archived')),
      pinned        INTEGER NOT NULL DEFAULT 0 CHECK(pinned IN (0, 1)),
      drift_status  TEXT NOT NULL DEFAULT 'ok'
                    CHECK(drift_status IN ('ok', 'file_modified', 'symbol_missing', 'path_missing')),
      drifted_since INTEGER NOT NULL DEFAULT 0,
      importance    INTEGER NOT NULL DEFAULT 3 CHECK(importance BETWEEN 1 AND 5),
      confidence    REAL NOT NULL DEFAULT 0.85 CHECK(confidence BETWEEN 0.0 AND 1.0),
      title         TEXT NOT NULL CHECK(length(title) <= 140),
      summary       TEXT NOT NULL CHECK(length(summary) <= 360),
      why_context   TEXT NOT NULL DEFAULT '' CHECK(length(why_context) <= 1200),
      body          TEXT NOT NULL DEFAULT '' CHECK(length(body) <= 4000),
      paths_json    TEXT NOT NULL DEFAULT '[]',
      symbols_json  TEXT NOT NULL DEFAULT '[]',
      tags_json     TEXT NOT NULL DEFAULT '[]',
      base_sha            TEXT,
      verified_sha        TEXT,
      supersedes_id       TEXT REFERENCES memories(id),
      content_hash        TEXT NOT NULL,
      core_tokens         TEXT NOT NULL DEFAULT '',
      detail_tokens       TEXT NOT NULL DEFAULT '',
      fts_tokens          TEXT NOT NULL,
      search_aliases      TEXT NOT NULL DEFAULT '' CHECK(length(search_aliases) <= 400),
      pin_proposed_at     INTEGER NOT NULL DEFAULT 0,
      pin_proposal_reason TEXT NOT NULL DEFAULT '' CHECK(length(pin_proposal_reason) <= 300),
      created_at          INTEGER NOT NULL,
      updated_at          INTEGER NOT NULL,
      verified_at         INTEGER NOT NULL DEFAULT 0,
      UNIQUE(project_id, scope_branch, content_hash)
    )
"""
MEMORIES_INDEX_TIME_DDL = (
    "CREATE INDEX IF NOT EXISTS idx_mem_proj_time ON memories(project_id, status, updated_at DESC, created_at DESC)"
)
MEMORIES_INDEX_CREATED_DDL = "CREATE INDEX IF NOT EXISTS idx_mem_proj_created ON memories(project_id, created_at DESC)"
MEMORIES_INDEX_BRANCH_DDL = (
    "CREATE INDEX IF NOT EXISTS idx_mem_proj_branch ON memories(project_id, status, scope_branch, updated_at DESC)"
)
MEMORIES_INDEX_PINNED_DDL = (
    "CREATE INDEX IF NOT EXISTS idx_mem_proj_pinned ON memories(project_id, status, pinned DESC, importance DESC)"
)
MEMORIES_CONFLICT_DEDUP_DDL = """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_mem_conflict_dedup
      ON memories(project_id, supersedes_id) WHERE status = 'conflict'
"""

MEMORY_HITS_TABLE_DDL = """
    CREATE TABLE IF NOT EXISTS memory_hits (
      memory_id        TEXT PRIMARY KEY REFERENCES memories(id) ON DELETE CASCADE,
      hit_count        INTEGER NOT NULL DEFAULT 0,
      recall_hit_count INTEGER NOT NULL DEFAULT 0,
      search_hit_count INTEGER NOT NULL DEFAULT 0,
      last_hit_at      INTEGER NOT NULL DEFAULT 0,
      surfaced_count   INTEGER NOT NULL DEFAULT 0,
      last_surfaced_at INTEGER NOT NULL DEFAULT 0
    )
"""

COMMITTED_LEASES_TABLE_DDL = """
    CREATE TABLE IF NOT EXISTS committed_leases (
      lease_id     TEXT PRIMARY KEY,
      committed_at INTEGER NOT NULL
    )
"""
COMMITTED_LEASES_INDEX_DDL = (
    "CREATE INDEX IF NOT EXISTS idx_committed_leases_ts ON committed_leases(committed_at)"
)

MEMORY_VECTORS_TABLE_DDL = """
    CREATE TABLE IF NOT EXISTS memory_vectors (
      memory_id    TEXT PRIMARY KEY REFERENCES memories(id) ON DELETE CASCADE,
      model_id     TEXT NOT NULL,
      dims         INTEGER NOT NULL,
      content_hash TEXT NOT NULL,
      vector_blob  BLOB NOT NULL,
      updated_at   INTEGER NOT NULL
    )
"""

MEMORIES_ACTIVE_VIEW_DDL = """
    CREATE VIEW IF NOT EXISTS memories_active_v AS
      SELECT seq AS rowid, core_tokens, detail_tokens, title, summary FROM memories WHERE status = 'active'
"""

MEMORIES_FTS_DDL = """
    CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
      core_tokens, detail_tokens, title, summary,
      content = 'memories_active_v',
      content_rowid = 'rowid',
      tokenize = "unicode61 tokenchars '_'"
    )
"""

MEM_AI_TRIGGER_DDL = """
    CREATE TRIGGER IF NOT EXISTS trg_mem_ai AFTER INSERT ON memories WHEN NEW.status = 'active' BEGIN
      INSERT INTO memories_fts(rowid, core_tokens, detail_tokens, title, summary)
      VALUES (NEW.seq, NEW.core_tokens, NEW.detail_tokens, NEW.title, NEW.summary);
    END
"""
MEM_AD_TRIGGER_DDL = """
    CREATE TRIGGER IF NOT EXISTS trg_mem_ad AFTER DELETE ON memories WHEN OLD.status = 'active' BEGIN
      INSERT INTO memories_fts(memories_fts, rowid, core_tokens, detail_tokens, title, summary)
      VALUES ('delete', OLD.seq, OLD.core_tokens, OLD.detail_tokens, OLD.title, OLD.summary);
    END
"""
MEM_AU_TRIGGER_DDL = """
    CREATE TRIGGER IF NOT EXISTS trg_mem_au AFTER UPDATE OF status, core_tokens, detail_tokens, title, summary ON memories BEGIN
      INSERT INTO memories_fts(memories_fts, rowid, core_tokens, detail_tokens, title, summary)
      SELECT 'delete', OLD.seq, OLD.core_tokens, OLD.detail_tokens, OLD.title, OLD.summary WHERE OLD.status = 'active';
      INSERT INTO memories_fts(rowid, core_tokens, detail_tokens, title, summary)
      SELECT NEW.seq, NEW.core_tokens, NEW.detail_tokens, NEW.title, NEW.summary WHERE NEW.status = 'active';
    END
"""

PIN_UPDATE_TRIGGER_DDL = """
    CREATE TRIGGER IF NOT EXISTS trg_mem_pin_u BEFORE UPDATE ON memories WHEN OLD.pinned = 1 BEGIN
      SELECT RAISE(ABORT, 'ERR_PINNED_IMMUTABLE: modify via ag_memory_cli.py in user terminal');
    END
"""
PIN_DELETE_TRIGGER_DDL = """
    CREATE TRIGGER IF NOT EXISTS trg_mem_pin_d BEFORE DELETE ON memories WHEN OLD.pinned = 1 BEGIN
      SELECT RAISE(ABORT, 'ERR_PINNED_IMMUTABLE: unpin via ag_memory_cli.py first');
    END
"""

NO_SELF_SUP_INSERT_TRIGGER_DDL = """
    CREATE TRIGGER IF NOT EXISTS trg_mem_no_self_sup_i BEFORE INSERT ON memories
    WHEN NEW.supersedes_id IS NOT NULL AND NEW.supersedes_id = NEW.id BEGIN
      SELECT RAISE(ABORT, 'ERR_SELF_SUPERSEDE: supersedes_id cannot equal id');
    END
"""
NO_SELF_SUP_UPDATE_TRIGGER_DDL = """
    CREATE TRIGGER IF NOT EXISTS trg_mem_no_self_sup_u BEFORE UPDATE OF supersedes_id ON memories
    WHEN NEW.supersedes_id IS NOT NULL AND NEW.supersedes_id = NEW.id BEGIN
      SELECT RAISE(ABORT, 'ERR_SELF_SUPERSEDE: supersedes_id cannot equal id');
    END
"""

V3_FTS_TRIGGER_STATEMENTS: tuple[str, ...] = (
    MEMORIES_ACTIVE_VIEW_DDL,
    MEMORIES_FTS_DDL,
    MEM_AI_TRIGGER_DDL,
    MEM_AD_TRIGGER_DDL,
    MEM_AU_TRIGGER_DDL,
)

V3_STAGING_STATEMENTS: tuple[str, ...] = (
    WAL_EPISODES_TABLE_DDL,
    WAL_EPISODES_INDEX_DDL,
    WAL_STAGING_FTS_DDL,
    WAL_EP_AI_TRIGGER_DDL,
    WAL_EP_AD_TRIGGER_DDL,
    WAL_EP_AU_TRIGGER_DDL,
)

V4_PROJECT_STATEMENTS: tuple[str, ...] = (
    COMMITTED_LEASES_TABLE_DDL,
    COMMITTED_LEASES_INDEX_DDL,
    MEMORY_VECTORS_TABLE_DDL,
    NO_SELF_SUP_INSERT_TRIGGER_DDL,
    NO_SELF_SUP_UPDATE_TRIGGER_DDL,
)

V5_PROJECT_STATEMENTS: tuple[str, ...] = (
    WAL_EVENTS_INDEX_STATE_ID_DDL,
    WAL_EVENTS_INDEX_CONV_STATE_DDL,
)

MEMORY_FEEDBACK_TABLE_DDL = """
    CREATE TABLE IF NOT EXISTS memory_feedback (
      memory_id            TEXT PRIMARY KEY REFERENCES memories(id) ON DELETE CASCADE,
      useful_count         INTEGER NOT NULL DEFAULT 0,
      dismissed_count      INTEGER NOT NULL DEFAULT 0,
      implicit_adopt_count INTEGER NOT NULL DEFAULT 0,
      last_feedback_at     INTEGER NOT NULL DEFAULT 0
    )
"""
MEMORIES_PIN_PROPOSED_INDEX_DDL = (
    "CREATE INDEX IF NOT EXISTS idx_mem_pin_proposed ON memories(project_id, status, pin_proposed_at DESC) WHERE pin_proposed_at > 0"
)

V6_PROJECT_STATEMENTS: tuple[str, ...] = (
    MEMORY_FEEDBACK_TABLE_DDL,
    MEMORIES_PIN_PROPOSED_INDEX_DDL,
)

PROJECT_DDL_STATEMENTS: tuple[str, ...] = (
    SCHEMA_MIGRATIONS_DDL,
    WAL_EVENTS_TABLE_DDL,
    WAL_EVENTS_INDEX_TIME_DDL,
    WAL_EVENTS_INDEX_STATE_DDL,
    WAL_EVENTS_INDEX_CONV_DDL,
    *V3_STAGING_STATEMENTS,
    MEMORIES_TABLE_DDL,
    MEMORIES_INDEX_TIME_DDL,
    MEMORIES_INDEX_CREATED_DDL,
    MEMORIES_INDEX_BRANCH_DDL,
    MEMORIES_INDEX_PINNED_DDL,
    MEMORIES_CONFLICT_DEDUP_DDL,
    MEMORY_HITS_TABLE_DDL,
    *V3_FTS_TRIGGER_STATEMENTS,
    PIN_UPDATE_TRIGGER_DDL,
    PIN_DELETE_TRIGGER_DDL,
    *V4_PROJECT_STATEMENTS,
    *V5_PROJECT_STATEMENTS,
    *V6_PROJECT_STATEMENTS,
)


def try_create_fts5vocab(con: sqlite3.Connection) -> bool:
    """Create memories_fts_vocab virtual table if this SQLite build supports fts5vocab."""
    try:
        con.execute("CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts_vocab USING fts5vocab(memories_fts, row)")
        return True
    except sqlite3.OperationalError:
        return False


def drop_pin_triggers(con: sqlite3.Connection) -> None:
    con.execute("DROP TRIGGER IF EXISTS trg_mem_pin_u;")
    con.execute("DROP TRIGGER IF EXISTS trg_mem_pin_d;")


def restore_pin_triggers(con: sqlite3.Connection) -> None:
    con.execute(PIN_UPDATE_TRIGGER_DDL)
    con.execute(PIN_DELETE_TRIGGER_DDL)


def drop_mem_au_trigger(con: sqlite3.Connection) -> None:
    con.execute("DROP TRIGGER IF EXISTS trg_mem_au;")


def restore_mem_au_trigger(con: sqlite3.Connection) -> None:
    con.execute(MEM_AU_TRIGGER_DDL)


def drop_all_mem_and_wal_triggers(con: sqlite3.Connection) -> None:
    for trig in (
        "trg_mem_pin_u",
        "trg_mem_pin_d",
        "trg_mem_ai",
        "trg_mem_ad",
        "trg_mem_au",
        "trg_mem_no_self_sup_i",
        "trg_mem_no_self_sup_u",
        "trg_wal_ep_ai",
        "trg_wal_ep_ad",
        "trg_wal_ep_au",
    ):
        con.execute(f"DROP TRIGGER IF EXISTS {trig};")


def apply_v3_fts_and_staging_objects(con: sqlite3.Connection) -> None:
    for stmt in V3_FTS_TRIGGER_STATEMENTS:
        con.execute(stmt)
    con.execute("INSERT INTO memories_fts(memories_fts) VALUES('rebuild');")
    try_create_fts5vocab(con)
    for stmt in V3_STAGING_STATEMENTS:
        con.execute(stmt)
    con.execute("INSERT INTO wal_staging_fts(wal_staging_fts) VALUES('rebuild');")


def apply_v4_project_objects(con: sqlite3.Connection) -> None:
    for stmt in V4_PROJECT_STATEMENTS:
        con.execute(stmt)


def apply_v5_project_objects(con: sqlite3.Connection) -> None:
    for stmt in V5_PROJECT_STATEMENTS:
        con.execute(stmt)


def apply_v6_project_objects(con: sqlite3.Connection) -> None:
    for stmt in V6_PROJECT_STATEMENTS:
        con.execute(stmt)
