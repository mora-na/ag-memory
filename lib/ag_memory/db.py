"""Per-project SQLite WAL+FTS5 engine, hardware-locked authorizer, safe RO fallback, and hit buffer."""

from __future__ import annotations

import atexit
import collections
import json
import os
import sqlite3
import time
import uuid
from pathlib import Path

_DEFAULT_PRAGMAS = (
    "PRAGMA journal_mode = WAL;",
    "PRAGMA synchronous = NORMAL;",
    "PRAGMA busy_timeout = 2500;",
    "PRAGMA foreign_keys = ON;",
    "PRAGMA recursive_triggers = ON;",
    "PRAGMA temp_store = MEMORY;",
)

_RO_OK_PRAGMAS = {"data_version", "busy_timeout", "temp_store", "cache_size", "table_info"}
_RW_OK_PRAGMAS = {
    "data_version",
    "busy_timeout",
    "incremental_vacuum",
    "wal_checkpoint",
    "temp_store",
    "cache_size",
    "integrity_check",
    "table_info",
}

_RO_ALLOW_ACTIONS: set[int] = {
    c
    for name in ("SQLITE_SELECT", "SQLITE_READ", "SQLITE_FUNCTION", "SQLITE_RECURSIVE")
    for c in (getattr(sqlite3, name, None),)
    if c is not None
}

_RW_DENY_ACTIONS: set[int] = {
    c
    for name in (
        "SQLITE_CREATE_INDEX",
        "SQLITE_CREATE_TABLE",
        "SQLITE_CREATE_TEMP_INDEX",
        "SQLITE_CREATE_TEMP_TABLE",
        "SQLITE_CREATE_TEMP_TRIGGER",
        "SQLITE_CREATE_TEMP_VIEW",
        "SQLITE_CREATE_TRIGGER",
        "SQLITE_CREATE_VIEW",
        "SQLITE_CREATE_VTABLE",
        "SQLITE_DROP_INDEX",
        "SQLITE_DROP_TABLE",
        "SQLITE_DROP_TEMP_INDEX",
        "SQLITE_DROP_TEMP_TABLE",
        "SQLITE_DROP_TEMP_TRIGGER",
        "SQLITE_DROP_TEMP_VIEW",
        "SQLITE_DROP_TRIGGER",
        "SQLITE_DROP_VIEW",
        "SQLITE_DROP_VTABLE",
        "SQLITE_ALTER_TABLE",
        "SQLITE_ATTACH",
        "SQLITE_DETACH",
        "SQLITE_REINDEX",
    )
    for c in (getattr(sqlite3, name, None),)
    if c is not None
}
_SCHEMA_TABLES = {"sqlite_master", "sqlite_schema", "sqlite_temp_master", "sqlite_temp_schema"}
_WRITE_ACTIONS: set[int] = {
    c
    for name in ("SQLITE_INSERT", "SQLITE_UPDATE", "SQLITE_DELETE")
    for c in (getattr(sqlite3, name, None),)
    if c is not None
}

_REGISTRY_DDL = """
CREATE TABLE IF NOT EXISTS projects (
  project_id      TEXT PRIMARY KEY,
  canonical_key   TEXT NOT NULL UNIQUE,
  slug            TEXT NOT NULL,
  root_path       TEXT NOT NULL,
  git_common_dir  TEXT,
  is_submodule    INTEGER NOT NULL DEFAULT 0 CHECK(is_submodule IN (0, 1)),
  default_branch  TEXT NOT NULL DEFAULT 'main',
  last_sweep_sha  TEXT,
  has_pending_wal INTEGER NOT NULL DEFAULT 0 CHECK(has_pending_wal IN (0, 1)),
  created_at      INTEGER NOT NULL,
  last_seen_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_proj_commondir ON projects(git_common_dir);
CREATE INDEX IF NOT EXISTS idx_proj_pending ON projects(has_pending_wal, last_seen_at DESC);

CREATE TABLE IF NOT EXISTS gc_leases (
  lease_id        TEXT PRIMARY KEY,
  project_id      TEXT NOT NULL REFERENCES projects(project_id),
  model_tier      TEXT NOT NULL CHECK(model_tier IN ('flash_lite', 'flash', 'pro')),
  max_wal_id      INTEGER NOT NULL,
  event_ids_json  TEXT NOT NULL,
  expires_at      INTEGER NOT NULL,
  committed_at    INTEGER
);
CREATE INDEX IF NOT EXISTS idx_lease_proj ON gc_leases(project_id, expires_at);

CREATE TABLE IF NOT EXISTS session_seen (
  conv_hash        TEXT PRIMARY KEY,
  project_id       TEXT NOT NULL DEFAULT '',
  is_isolated_gate INTEGER NOT NULL DEFAULT 0 CHECK(is_isolated_gate IN (0, 1)),
  surfaced_ids_json TEXT NOT NULL DEFAULT '[]',
  user_why         TEXT NOT NULL DEFAULT '',
  user_why_flushed INTEGER NOT NULL DEFAULT 0 CHECK(user_why_flushed IN (0, 1)),
  last_failed_cat  TEXT NOT NULL DEFAULT '',
  updated_at       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_seen_updated ON session_seen(updated_at);
"""

_PROJECT_DDL = """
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
);
CREATE INDEX IF NOT EXISTS idx_wal_proj_time  ON wal_events(project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_wal_proj_state ON wal_events(project_id, processed_state, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_wal_conv       ON wal_events(project_id, conversation_id, id ASC);

CREATE TABLE IF NOT EXISTS memories (
  seq             INTEGER PRIMARY KEY,
  id              TEXT NOT NULL UNIQUE,
  project_id      TEXT NOT NULL,
  scope_branch    TEXT NOT NULL DEFAULT '*',
  layer           TEXT NOT NULL CHECK(layer IN ('L1_EPISODIC', 'L2_SEMANTIC')),
  kind            TEXT NOT NULL CHECK(kind IN ('decision', 'gotcha', 'architecture', 'convention', 'runbook', 'episode')),
  status          TEXT NOT NULL DEFAULT 'active'
                  CHECK(status IN ('active', 'superseded', 'stale', 'conflict', 'archived')),
  pinned          INTEGER NOT NULL DEFAULT 0 CHECK(pinned IN (0, 1)),
  drift_status    TEXT NOT NULL DEFAULT 'ok'
                  CHECK(drift_status IN ('ok', 'file_modified', 'symbol_missing', 'path_missing')),
  importance      INTEGER NOT NULL DEFAULT 3 CHECK(importance BETWEEN 1 AND 5),
  confidence      REAL NOT NULL DEFAULT 0.85 CHECK(confidence BETWEEN 0.0 AND 1.0),
  title           TEXT NOT NULL CHECK(length(title) <= 140),
  summary         TEXT NOT NULL CHECK(length(summary) <= 360),
  why_context     TEXT NOT NULL DEFAULT '' CHECK(length(why_context) <= 1200),
  body            TEXT NOT NULL DEFAULT '' CHECK(length(body) <= 4000),
  paths_json      TEXT NOT NULL DEFAULT '[]',
  symbols_json    TEXT NOT NULL DEFAULT '[]',
  tags_json       TEXT NOT NULL DEFAULT '[]',
  base_sha        TEXT,
  verified_sha    TEXT,
  supersedes_id   TEXT REFERENCES memories(id),
  content_hash    TEXT NOT NULL,
  fts_tokens      TEXT NOT NULL,
  created_at      INTEGER NOT NULL,
  updated_at      INTEGER NOT NULL,
  verified_at     INTEGER NOT NULL DEFAULT 0,
  UNIQUE(project_id, scope_branch, content_hash)
);
CREATE INDEX IF NOT EXISTS idx_mem_proj_time    ON memories(project_id, status, updated_at DESC, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_mem_proj_created ON memories(project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_mem_proj_branch  ON memories(project_id, status, scope_branch, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_mem_proj_pinned  ON memories(project_id, status, pinned DESC, importance DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_mem_conflict_dedup
  ON memories(project_id, supersedes_id) WHERE status = 'conflict';

CREATE TABLE IF NOT EXISTS memory_hits (
  memory_id        TEXT PRIMARY KEY REFERENCES memories(id) ON DELETE CASCADE,
  hit_count        INTEGER NOT NULL DEFAULT 0,
  last_hit_at      INTEGER NOT NULL DEFAULT 0,
  surfaced_count   INTEGER NOT NULL DEFAULT 0,
  last_surfaced_at INTEGER NOT NULL DEFAULT 0
);

CREATE VIEW IF NOT EXISTS memories_active_v AS
  SELECT seq AS rowid, fts_tokens, title, summary FROM memories WHERE status = 'active';

CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
  fts_tokens, title, summary,
  content = 'memories_active_v',
  content_rowid = 'rowid',
  tokenize = "unicode61 tokenchars '_'"
);

CREATE TRIGGER IF NOT EXISTS trg_mem_ai AFTER INSERT ON memories WHEN NEW.status = 'active' BEGIN
  INSERT INTO memories_fts(rowid, fts_tokens, title, summary)
  VALUES (NEW.seq, NEW.fts_tokens, NEW.title, NEW.summary);
END;

CREATE TRIGGER IF NOT EXISTS trg_mem_ad AFTER DELETE ON memories WHEN OLD.status = 'active' BEGIN
  INSERT INTO memories_fts(memories_fts, rowid, fts_tokens, title, summary)
  VALUES ('delete', OLD.seq, OLD.fts_tokens, OLD.title, OLD.summary);
END;

CREATE TRIGGER IF NOT EXISTS trg_mem_au AFTER UPDATE OF status, fts_tokens, title, summary ON memories BEGIN
  INSERT INTO memories_fts(memories_fts, rowid, fts_tokens, title, summary)
  SELECT 'delete', OLD.seq, OLD.fts_tokens, OLD.title, OLD.summary WHERE OLD.status = 'active';
  INSERT INTO memories_fts(rowid, fts_tokens, title, summary)
  SELECT NEW.seq, NEW.fts_tokens, NEW.title, NEW.summary WHERE NEW.status = 'active';
END;

CREATE TRIGGER IF NOT EXISTS trg_mem_pin_u BEFORE UPDATE ON memories WHEN OLD.pinned = 1 BEGIN
  SELECT RAISE(ABORT, 'ERR_PINNED_IMMUTABLE: modify via ag_memory_cli.py in user terminal');
END;

CREATE TRIGGER IF NOT EXISTS trg_mem_pin_d BEFORE DELETE ON memories WHEN OLD.pinned = 1 BEGIN
  SELECT RAISE(ABORT, 'ERR_PINNED_IMMUTABLE: unpin via ag_memory_cli.py first');
END;
"""


def get_data_dir(override: str | None = None) -> str:
    """Resolve persistent external data directory (never inside a project workspace)."""
    cand = override or os.environ.get("AG_MEMORY_DIR") or ""
    if not cand or "${" in cand:
        cand = os.path.expanduser("~/.local/share/ag-memory")
    return os.path.realpath(os.path.expanduser(cand))


def ensure_data_layout(data_dir: str | None = None) -> str:
    """Create 0700 data subdirectories without altering global process state permanently."""
    root = get_data_dir(data_dir)
    old_umask = os.umask(0o077)
    try:
        for sub in ("", "projects", "backups", "bin", "logs"):
            p = os.path.join(root, sub) if sub else root
            os.makedirs(p, mode=0o700, exist_ok=True)
            os.chmod(p, 0o700)
    finally:
        os.umask(old_umask)
    return root


def project_db_path(data_dir: str, slug: str, project_id: str) -> str:
    return os.path.join(data_dir, "projects", f"{slug}-{project_id}.db")


def _ro_authorizer(
    action: int,
    arg1: str | None,
    arg2: str | None,
    dbname: str | None,
    source: str | None,
) -> int:
    if action in _RO_ALLOW_ACTIONS:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_PRAGMA and arg1 and arg1.lower() in _RO_OK_PRAGMAS:
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def _rw_authorizer(
    action: int,
    arg1: str | None,
    arg2: str | None,
    dbname: str | None,
    source: str | None,
) -> int:
    if action in _RW_DENY_ACTIONS:
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_PRAGMA:
        if arg1 and arg1.lower() in _RW_OK_PRAGMAS:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY
    if action in _WRITE_ACTIONS and arg1 and arg1.lower() in _SCHEMA_TABLES:
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


def _connect_secure(db_path: str, timeout_s: float = 2.5) -> tuple[sqlite3.Connection, bool]:
    parent = os.path.dirname(db_path)
    is_new = not os.path.exists(db_path) or os.path.getsize(db_path) == 0
    old_umask = os.umask(0o077)
    try:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        os.chmod(parent, 0o700)
        con = sqlite3.connect(db_path, timeout=timeout_s, isolation_level=None)
    finally:
        os.umask(old_umask)
    con.row_factory = sqlite3.Row
    return con, is_new


def _init_pragmas(con: sqlite3.Connection, is_new: bool) -> None:
    if is_new:
        con.execute("PRAGMA auto_vacuum = INCREMENTAL;")
    for pragma in _DEFAULT_PRAGMAS:
        con.execute(pragma)


def open_registry_rw(data_dir: str | None = None, lock_ddl: bool = True) -> sqlite3.Connection:
    root = ensure_data_layout(data_dir)
    db_path = os.path.join(root, "registry.db")
    con, is_new = _connect_secure(db_path)
    _init_pragmas(con, is_new)
    con.executescript(_REGISTRY_DDL)
    if lock_ddl:
        con.set_authorizer(_rw_authorizer)
    return con


def _open_sqlite_ro(db_path: str) -> sqlite3.Connection | None:
    if not os.path.exists(db_path):
        return None
    uri_base = Path(db_path).resolve().as_uri()
    con: sqlite3.Connection | None = None
    try:
        con = sqlite3.connect(uri_base + "?mode=ro", uri=True, timeout=1.5, isolation_level=None)
        con.row_factory = sqlite3.Row
        con.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
        con.set_authorizer(_ro_authorizer)
        return con
    except sqlite3.OperationalError as exc:
        if con is not None:
            try:
                con.close()
            except sqlite3.Error:
                pass
        msg = str(exc).lower()
        if "locked" in msg or "busy" in msg:
            return None
        # Only fall back to immutable=1 when NO active -wal/-shm files exist and directory/open failed
        if (
            not os.path.exists(db_path + "-wal")
            and not os.path.exists(db_path + "-shm")
            and any(k in msg for k in ("readonly", "unable to open", "permission", "authorization", "attempt to write", "disk i/o"))
        ):
            con2: sqlite3.Connection | None = None
            try:
                con2 = sqlite3.connect(uri_base + "?mode=ro&immutable=1", uri=True, timeout=1.5, isolation_level=None)
                con2.row_factory = sqlite3.Row
                con2.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
                con2.set_authorizer(_ro_authorizer)
                return con2
            except sqlite3.Error:
                if con2 is not None:
                    try:
                        con2.close()
                    except sqlite3.Error:
                        pass
        return None


def open_registry_ro(data_dir: str | None = None) -> sqlite3.Connection | None:
    root = get_data_dir(data_dir)
    return _open_sqlite_ro(os.path.join(root, "registry.db"))


def _ensure_project_migrations(con: sqlite3.Connection) -> None:
    """Apply additive idempotent column migrations BEFORE attaching _rw_authorizer."""
    try:
        cols = {str(r[1]) for r in con.execute("PRAGMA table_info(memory_hits)").fetchall()}
    except sqlite3.Error:
        return
    for col, spec in (
        ("surfaced_count", "INTEGER NOT NULL DEFAULT 0"),
        ("last_surfaced_at", "INTEGER NOT NULL DEFAULT 0"),
    ):
        if col not in cols:
            try:
                con.execute(f"ALTER TABLE memory_hits ADD COLUMN {col} {spec};")
            except sqlite3.OperationalError as exc:
                if "duplicate column name" not in str(exc).lower():
                    raise


def open_proj_rw(db_path: str, lock_ddl: bool = True) -> sqlite3.Connection:
    con, is_new = _connect_secure(db_path)
    _init_pragmas(con, is_new)
    con.executescript(_PROJECT_DDL)
    _ensure_project_migrations(con)
    if lock_ddl:
        con.set_authorizer(_rw_authorizer)
    return con


def open_proj_ro(db_path: str) -> sqlite3.Connection | None:
    return _open_sqlite_ro(db_path)


def find_project_db_by_id(data_dir: str, project_id: str) -> str | None:
    pdir = os.path.join(data_dir, "projects")
    if not os.path.isdir(pdir):
        return None
    suffix = f"-{project_id}.db"
    for name in os.listdir(pdir):
        if name.endswith(suffix):
            return os.path.join(pdir, name)
    return None


def make_memory_id() -> str:
    return "M-" + uuid.uuid4().hex[:12]


class HitBuffer:
    """Non-blocking per-project hit counter flushed opportunistically with busy_timeout=0."""

    def __init__(self) -> None:
        self._counts: dict[str, collections.Counter[str]] = collections.defaultdict(collections.Counter)
        atexit.register(self.flush_all)

    def record_hits(self, db_path: str, mem_ids: list[str]) -> None:
        if not db_path or not mem_ids:
            return
        ctr = self._counts[db_path]
        for mid in mem_ids:
            if mid:
                ctr[mid] += 1
        if sum(ctr.values()) >= 1:
            self.flush_db(db_path)

    def flush_db(self, db_path: str) -> None:
        ctr = self._counts.get(db_path)
        if not ctr or not os.path.exists(db_path):
            return
        snap = dict(ctr)
        now = int(time.time())
        con: sqlite3.Connection | None = None
        try:
            con = sqlite3.connect(db_path, timeout=0.0, isolation_level=None)
            con.execute("PRAGMA busy_timeout = 0;")
            con.execute("PRAGMA foreign_keys = ON;")
            con.execute("BEGIN IMMEDIATE;")
            for mid, delta in snap.items():
                if delta <= 0:
                    continue
                con.execute(
                    """
                    INSERT INTO memory_hits(memory_id, hit_count, last_hit_at)
                    SELECT ?, ?, ? WHERE EXISTS (SELECT 1 FROM memories WHERE id = ?)
                    ON CONFLICT(memory_id) DO UPDATE SET
                        hit_count = memory_hits.hit_count + excluded.hit_count,
                        last_hit_at = excluded.last_hit_at
                    """,
                    (mid, delta, now, mid),
                )
            con.execute("COMMIT;")
            for mid, delta in snap.items():
                ctr[mid] -= delta
                if ctr[mid] <= 0:
                    del ctr[mid]
        except sqlite3.Error:
            if con is not None:
                try:
                    con.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
        finally:
            if con is not None:
                con.close()

    def flush_all(self) -> None:
        for db_path in list(self._counts.keys()):
            self.flush_db(db_path)


HIT_BUFFER = HitBuffer()


def record_surfaced_nonblocking(db_path: str, mem_ids: list[str]) -> bool:
    """Increment memory_hits.surfaced_count with busy_timeout=0; safe on locked or unmigrated DBs."""
    if not db_path or not mem_ids or not os.path.exists(db_path):
        return False
    uniq_ids = list(dict.fromkeys(mid for mid in mem_ids if mid))
    if not uniq_ids:
        return False
    now = int(time.time())
    con: sqlite3.Connection | None = None
    try:
        con = sqlite3.connect(db_path, timeout=0.0, isolation_level=None)
        con.execute("PRAGMA busy_timeout = 0;")
        con.execute("PRAGMA foreign_keys = ON;")
        con.execute("BEGIN IMMEDIATE;")
        for mid in uniq_ids:
            con.execute(
                """
                INSERT INTO memory_hits(memory_id, hit_count, last_hit_at, surfaced_count, last_surfaced_at)
                SELECT ?, 0, 0, 1, ? WHERE EXISTS (SELECT 1 FROM memories WHERE id = ?)
                ON CONFLICT(memory_id) DO UPDATE SET
                    surfaced_count = memory_hits.surfaced_count + 1,
                    last_surfaced_at = excluded.last_surfaced_at
                """,
                (mid, now, mid),
            )
        con.execute("COMMIT;")
        return True
    except sqlite3.Error:
        if con is not None:
            try:
                con.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
        return False
    finally:
        if con is not None:
            con.close()


def cli_set_pinned(db_path: str, mem_id: str, pinned_val: int) -> bool:
    """Human-terminal-only helper to pin/unpin a memory while preserving status on unpin."""
    con = open_proj_rw(db_path, lock_ddl=False)
    try:
        con.execute("BEGIN IMMEDIATE;")
        row = con.execute("SELECT id, status FROM memories WHERE id = ?", (mem_id,)).fetchone()
        if row is None:
            con.execute("ROLLBACK;")
            return False
        con.execute("DROP TRIGGER IF EXISTS trg_mem_pin_u;")
        try:
            now = int(time.time())
            if pinned_val:
                con.execute(
                    "UPDATE memories SET pinned = 1, status = 'active', updated_at = ? WHERE id = ?",
                    (now, mem_id),
                )
            else:
                con.execute(
                    "UPDATE memories SET pinned = 0, updated_at = ? WHERE id = ?",
                    (now, mem_id),
                )
        finally:
            con.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_mem_pin_u BEFORE UPDATE ON memories WHEN OLD.pinned = 1 BEGIN
                  SELECT RAISE(ABORT, 'ERR_PINNED_IMMUTABLE: modify via ag_memory_cli.py in user terminal');
                END;
                """
            )
        con.execute("COMMIT;")
        return True
    except BaseException:
        try:
            con.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        raise
    finally:
        con.close()


def reindex_project_fts(db_path: str, project_id: str) -> int:
    """Recompute fts_tokens (including pinned=1 rows) safely and rebuild FTS5 with integrity-check."""
    from .recall import build_fts_tokens

    if not os.path.exists(db_path):
        return 0
    con = open_proj_rw(db_path, lock_ddl=False)
    updated = 0
    try:
        con.execute("BEGIN IMMEDIATE;")
        con.execute("DROP TRIGGER IF EXISTS trg_mem_pin_u;")
        try:
            rows = con.execute(
                "SELECT id, title, summary, why_context, body, paths_json, symbols_json, tags_json FROM memories WHERE project_id = ?",
                (project_id,),
            ).fetchall()
            for r in rows:
                ps = json.loads(r["paths_json"] or "[]")
                syms = json.loads(r["symbols_json"] or "[]")
                tgs = json.loads(r["tags_json"] or "[]")
                toks = build_fts_tokens(
                    project_id,
                    str(r["title"]),
                    str(r["summary"]),
                    ps,
                    syms,
                    tgs,
                    body=str(r["body"]),
                    why_context=str(r["why_context"]),
                    mem_id=str(r["id"]),
                )
                con.execute("UPDATE memories SET fts_tokens = ? WHERE id = ?", (toks, str(r["id"])))
                updated += 1
        finally:
            con.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_mem_pin_u BEFORE UPDATE ON memories WHEN OLD.pinned = 1 BEGIN
                  SELECT RAISE(ABORT, 'ERR_PINNED_IMMUTABLE: modify via ag_memory_cli.py in user terminal');
                END;
                """
            )
        con.execute("INSERT INTO memories_fts(memories_fts) VALUES('rebuild');")
        con.execute("INSERT INTO memories_fts(memories_fts, rank) VALUES('integrity-check', 1);")
        con.execute("COMMIT;")
        con.execute("PRAGMA wal_checkpoint(TRUNCATE);")
    except BaseException:
        try:
            con.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        raise
    finally:
        con.close()
    return updated
