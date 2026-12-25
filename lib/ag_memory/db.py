"""Dual-scope SQLite WAL+FTS5 v6 engine (per-project + global toolchain), version guards, authorizer, and hit buffer."""

from __future__ import annotations

import atexit
import collections
import json
import os
import sqlite3
import threading
import time
import uuid
from pathlib import Path

from . import SCHEMA_VERSION
from .config import ensure_dir_secure, resolve_data_dir
from .schema import (
    PROJECT_DDL_STATEMENTS,
    REGISTRY_DDL_STATEMENTS,
    drop_pin_triggers,
    restore_pin_triggers,
    try_create_fts5vocab,
)


class IncompatibleSchemaError(RuntimeError):
    """Raised when a DB has PRAGMA user_version > code SCHEMA_VERSION (downgrade guard)."""


class SchemaMigrationRequiredError(RuntimeError):
    """Raised when an existing pre-v4 DB is opened without allow_migrate=True."""


_DEFAULT_PRAGMAS = (
    "PRAGMA journal_mode = WAL;",
    "PRAGMA synchronous = NORMAL;",
    "PRAGMA busy_timeout = 2500;",
    "PRAGMA foreign_keys = ON;",
    "PRAGMA recursive_triggers = ON;",
    "PRAGMA temp_store = MEMORY;",
)

_RO_OK_PRAGMAS = {"data_version", "busy_timeout", "temp_store", "cache_size", "table_info", "user_version"}
_RW_OK_PRAGMAS = {
    "data_version",
    "busy_timeout",
    "incremental_vacuum",
    "wal_checkpoint",
    "temp_store",
    "cache_size",
    "integrity_check",
    "table_info",
    "user_version",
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


def get_data_dir(override: str | None = None) -> str:
    """Resolve persistent external data directory (never inside a project workspace)."""
    return resolve_data_dir(override)


def ensure_data_layout(data_dir: str | None = None) -> str:
    """Create 0700 data subdirectories without altering global process umask."""
    root = get_data_dir(data_dir)
    for sub in ("", "projects", "backups", "bin", "logs", "locks"):
        p = os.path.join(root, sub) if sub else root
        ensure_dir_secure(p, 0o700)
    return root


GLOBAL_PROJECT_ID = "__global__"


def project_db_path(data_dir: str, slug: str, project_id: str) -> str:
    return os.path.join(data_dir, "projects", f"{slug}-{project_id}.db")


def global_db_path(data_dir: str) -> str:
    return os.path.join(get_data_dir(data_dir), "global.db")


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
        if arg1:
            p_name = arg1.lower()
            if p_name == "user_version":
                return sqlite3.SQLITE_OK if arg2 is None else sqlite3.SQLITE_DENY
            if p_name in _RW_OK_PRAGMAS:
                return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY
    if action in _WRITE_ACTIONS and arg1 and arg1.lower() in _SCHEMA_TABLES:
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


def _connect_secure(db_path: str, timeout_s: float = 2.5) -> tuple[sqlite3.Connection, bool]:
    parent = os.path.dirname(db_path)
    is_new = not os.path.exists(db_path) or os.path.getsize(db_path) == 0
    ensure_dir_secure(parent, 0o700)
    con = sqlite3.connect(db_path, timeout=timeout_s, isolation_level=None)
    if is_new and os.path.exists(db_path):
        try:
            os.chmod(db_path, 0o600)
        except OSError:
            pass
    con.row_factory = sqlite3.Row
    return con, is_new


def _init_pragmas(con: sqlite3.Connection, is_new: bool) -> None:
    if is_new:
        con.execute("PRAGMA auto_vacuum = INCREMENTAL;")
    for pragma in _DEFAULT_PRAGMAS:
        con.execute(pragma)


def _inspect_db_state(con: sqlite3.Connection) -> tuple[int, bool]:
    uv_row = con.execute("PRAGMA user_version;").fetchone()
    user_ver = int(uv_row[0]) if uv_row else 0
    has_tables = (
        con.execute("SELECT 1 FROM sqlite_master WHERE type IN ('table', 'view') LIMIT 1").fetchone() is not None
    )
    return user_ver, has_tables


def _init_fresh_registry_schema(con: sqlite3.Connection) -> None:
    now = int(time.time())
    con.execute("BEGIN IMMEDIATE;")
    try:
        uv, has_tables = _inspect_db_state(con)
        if not has_tables and uv == 0:
            for stmt in REGISTRY_DDL_STATEMENTS:
                con.execute(stmt)
            con.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, name, applied_at) VALUES (?, 'init_v6', ?)",
                (SCHEMA_VERSION, now),
            )
            con.execute(f"PRAGMA user_version = {int(SCHEMA_VERSION)};")
        con.execute("COMMIT;")
    except BaseException:
        try:
            con.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        raise


def _init_fresh_project_schema(con: sqlite3.Connection) -> None:
    now = int(time.time())
    con.execute("BEGIN IMMEDIATE;")
    try:
        uv, has_tables = _inspect_db_state(con)
        if not has_tables and uv == 0:
            for stmt in PROJECT_DDL_STATEMENTS:
                con.execute(stmt)
            try_create_fts5vocab(con)
            con.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, name, applied_at) VALUES (?, 'init_v6', ?)",
                (SCHEMA_VERSION, now),
            )
            con.execute(f"PRAGMA user_version = {int(SCHEMA_VERSION)};")
        con.execute("COMMIT;")
    except BaseException:
        try:
            con.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        raise


def open_registry_rw(
    data_dir: str | None = None,
    lock_ddl: bool = True,
    *,
    allow_migrate: bool = False,
) -> sqlite3.Connection:
    root = ensure_data_layout(data_dir)
    db_path = os.path.join(root, "registry.db")
    con, is_new = _connect_secure(db_path)
    try:
        _init_pragmas(con, is_new)
        uv, has_tables = _inspect_db_state(con)
        if uv > SCHEMA_VERSION:
            raise IncompatibleSchemaError(
                f"registry.db schema user_version={uv} is newer than supported SCHEMA_VERSION={SCHEMA_VERSION}"
            )
        if not has_tables and uv == 0:
            _init_fresh_registry_schema(con)
        elif uv < SCHEMA_VERSION:
            if not allow_migrate:
                raise SchemaMigrationRequiredError(
                    f"registry.db requires migration from user_version={uv} to {SCHEMA_VERSION}; run 'ag_memory_cli.py migrate' or 'install.py --migrate'"
                )
            con.close()
            from .migrations import migrate_registry_db

            migrate_registry_db(root, db_path)
            con, _ = _connect_secure(db_path)
            _init_pragmas(con, False)
            uv2, _ = _inspect_db_state(con)
            if uv2 != SCHEMA_VERSION:
                raise IncompatibleSchemaError(f"registry.db migration did not reach v{SCHEMA_VERSION} (got {uv2})")
        if lock_ddl:
            con.set_authorizer(_rw_authorizer)
        return con
    except BaseException:
        try:
            con.close()
        except sqlite3.Error:
            pass
        raise


def _check_ro_schema_version(con: sqlite3.Connection, db_path: str) -> bool:
    uv, has_tables = _inspect_db_state(con)
    if uv > SCHEMA_VERSION:
        raise IncompatibleSchemaError(
            f"{os.path.basename(db_path)} schema user_version={uv} is newer than supported SCHEMA_VERSION={SCHEMA_VERSION}"
        )
    if has_tables and uv < SCHEMA_VERSION:
        raise SchemaMigrationRequiredError(
            f"{os.path.basename(db_path)} requires migration from user_version={uv} to {SCHEMA_VERSION}; run 'ag_memory_cli.py migrate' or 'install.py --migrate'"
        )
    return has_tables


def _open_sqlite_ro(db_path: str, *, raise_on_busy: bool = False) -> sqlite3.Connection | None:
    if not os.path.exists(db_path):
        return None
    uri_base = Path(db_path).resolve().as_uri()
    con: sqlite3.Connection | None = None
    try:
        con = sqlite3.connect(uri_base + "?mode=ro", uri=True, timeout=1.5, isolation_level=None)
        con.row_factory = sqlite3.Row
        con.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
        if not _check_ro_schema_version(con, db_path):
            con.close()
            return None
        con.set_authorizer(_ro_authorizer)
        return con
    except (IncompatibleSchemaError, SchemaMigrationRequiredError):
        if con is not None:
            try:
                con.close()
            except sqlite3.Error:
                pass
        raise
    except sqlite3.OperationalError as exc:
        if con is not None:
            try:
                con.close()
            except sqlite3.Error:
                pass
        msg = str(exc).lower()
        if "locked" in msg or "busy" in msg:
            if raise_on_busy:
                raise
            return None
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
                if not _check_ro_schema_version(con2, db_path):
                    con2.close()
                    return None
                con2.set_authorizer(_ro_authorizer)
                return con2
            except (IncompatibleSchemaError, SchemaMigrationRequiredError):
                if con2 is not None:
                    try:
                        con2.close()
                    except sqlite3.Error:
                        pass
                raise
            except sqlite3.Error:
                if con2 is not None:
                    try:
                        con2.close()
                    except sqlite3.Error:
                        pass
        return None


def open_registry_ro(data_dir: str | None = None, *, raise_on_busy: bool = False) -> sqlite3.Connection | None:
    root = get_data_dir(data_dir)
    return _open_sqlite_ro(os.path.join(root, "registry.db"), raise_on_busy=raise_on_busy)


def open_proj_rw(
    db_path: str,
    lock_ddl: bool = True,
    *,
    allow_migrate: bool = False,
    data_dir: str | None = None,
) -> sqlite3.Connection:
    con, is_new = _connect_secure(db_path)
    try:
        _init_pragmas(con, is_new)
        uv, has_tables = _inspect_db_state(con)
        if uv > SCHEMA_VERSION:
            raise IncompatibleSchemaError(
                f"{os.path.basename(db_path)} schema user_version={uv} is newer than supported SCHEMA_VERSION={SCHEMA_VERSION}"
            )
        if not has_tables and uv == 0:
            _init_fresh_project_schema(con)
        elif uv < SCHEMA_VERSION:
            if not allow_migrate:
                raise SchemaMigrationRequiredError(
                    f"{os.path.basename(db_path)} requires migration from user_version={uv} to {SCHEMA_VERSION}; run 'ag_memory_cli.py migrate' or 'install.py --migrate'"
                )
            con.close()
            root = data_dir or str(Path(db_path).resolve().parent.parent)
            from .migrations import migrate_project_db

            migrate_project_db(root, db_path)
            con, _ = _connect_secure(db_path)
            _init_pragmas(con, False)
            uv2, _ = _inspect_db_state(con)
            if uv2 != SCHEMA_VERSION:
                raise IncompatibleSchemaError(f"{os.path.basename(db_path)} migration did not reach v{SCHEMA_VERSION} (got {uv2})")
        if lock_ddl:
            con.set_authorizer(_rw_authorizer)
        return con
    except BaseException:
        try:
            con.close()
        except sqlite3.Error:
            pass
        raise


def open_proj_ro(db_path: str, *, raise_on_busy: bool = False) -> sqlite3.Connection | None:
    return _open_sqlite_ro(db_path, raise_on_busy=raise_on_busy)


def open_global_rw(
    data_dir: str | None = None,
    lock_ddl: bool = True,
    *,
    allow_migrate: bool = False,
) -> sqlite3.Connection:
    root = ensure_data_layout(data_dir)
    return open_proj_rw(global_db_path(root), lock_ddl=lock_ddl, allow_migrate=allow_migrate, data_dir=root)


def open_global_ro(data_dir: str | None = None, *, raise_on_busy: bool = False) -> sqlite3.Connection | None:
    return _open_sqlite_ro(global_db_path(get_data_dir(data_dir)), raise_on_busy=raise_on_busy)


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


def sync_project_pending_stats(
    data_dir: str,
    proj_con: sqlite3.Connection,
    project_id: str,
    *,
    last_gc_at: int | None = None,
    last_seen_at: int | None = None,
) -> tuple[int, int]:
    """Authoritatively sync (pending_wal_count, oldest_pending_at, has_pending_wal) from project.db into registry.db."""
    row = proj_con.execute(
        "SELECT COUNT(*) AS c, COALESCE(MIN(created_at), 0) AS oldest FROM wal_events WHERE project_id = ? AND processed_state = 'pending'",
        (project_id,),
    ).fetchone()
    pending_cnt = int(row["c"]) if row else 0
    oldest_at = int(row["oldest"]) if row else 0
    has_pending = 1 if pending_cnt > 0 else 0

    reg = open_registry_rw(data_dir)
    try:
        reg.execute("BEGIN IMMEDIATE;")
        sets = ["has_pending_wal = ?", "pending_wal_count = ?", "oldest_pending_at = ?"]
        params: list[int | str] = [has_pending, pending_cnt, oldest_at]
        if last_gc_at is not None:
            sets.append("last_gc_at = ?")
            params.append(int(last_gc_at))
        if last_seen_at is not None:
            sets.append("last_seen_at = ?")
            params.append(int(last_seen_at))
        params.append(project_id)
        reg.execute(f"UPDATE projects SET {', '.join(sets)} WHERE project_id = ?", params)
        reg.execute("COMMIT;")
    except BaseException:
        try:
            reg.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        raise
    finally:
        reg.close()
    return pending_cnt, oldest_at


def _build_episode_text_and_tokens(
    project_id: str,
    rows: list[sqlite3.Row],
) -> tuple[str, str, list[str], str, int, int, int, int, int]:
    from .recall import build_split_fts_tokens

    paths: list[str] = []
    plan_whys: list[str] = []
    user_whys: list[str] = []
    cmds: list[str] = []
    sem_parts: list[str] = []
    scope_branch = "*"
    first_wal_id = int(rows[0]["id"])
    last_wal_id = int(rows[-1]["id"])
    has_meaningful = 0
    updated_at = 0

    def _clean_user_why(raw_val: str) -> str:
        collapsed = " ".join(str(raw_val or "").split())
        # Strip leading slash-command tokens (e.g. "/boost ", "/plan ") so raw commands don't pollute cards
        import re as _re

        stripped = _re.sub(r"^(?:/[A-Za-z0-9_-]+\s+)+", "", collapsed).strip()
        return stripped or collapsed

    for r in rows:
        etype = str(r["event_type"])
        scope_branch = str(r["scope_branch"] or scope_branch)
        updated_at = max(updated_at, int(r["created_at"]))
        try:
            tps = json.loads(str(r["target_paths"] or "[]"))
        except (ValueError, TypeError):
            tps = []
        for tp in tps:
            tps_s = str(tp).strip()
            if tps_s and tps_s not in paths:
                paths.append(tps_s)
                sem_parts.append(tps_s)
        try:
            pdata = json.loads(str(r["payload_json"] or "{}"))
        except (ValueError, TypeError):
            pdata = {}
        if etype in ("user_why", "plan_why", "file_edit", "cmd_fail", "cmd_fix"):
            has_meaningful = 1
        for k in ("why", "file", "cmd", "err"):
            val = str(pdata.get(k) or "").strip()
            if val:
                sem_parts.append(val)
                if k == "why":
                    cleaned_why = _clean_user_why(val)
                    if etype == "plan_why":
                        if cleaned_why and cleaned_why not in plan_whys:
                            plan_whys.append(cleaned_why)
                    elif cleaned_why and cleaned_why not in user_whys:
                        user_whys.append(cleaned_why)
                elif k in ("cmd", "err") and val not in cmds:
                    cmds.append(val)
        summ_val = str(pdata.get("summary") or "").strip()
        if summ_val and not (summ_val.startswith("Session checkpoint on ") and "0 file(s) touched" in summ_val):
            has_meaningful = 1
            sem_parts.append(summ_val)
            if not summ_val.startswith("Session checkpoint on "):
                cleaned_summ = " ".join(summ_val.split())
                if etype == "plan_why":
                    if cleaned_summ and cleaned_summ not in plan_whys:
                        plan_whys.append(cleaned_summ)
                elif cleaned_summ and cleaned_summ not in user_whys:
                    user_whys.append(cleaned_summ)

    whys = [*plan_whys, *user_whys]
    summary_text = ""
    if plan_whys:
        summary_text = plan_whys[0]
    elif user_whys:
        summary_text = user_whys[0]
    elif cmds:
        summary_text = cmds[0]
    elif paths:
        summary_text = f"Edited {', '.join(paths[:3])}"
    else:
        summary_text = f"WAL episode ({len(rows)} events)"
    summary_text = summary_text[:280]

    _, _, fts_toks = build_split_fts_tokens(
        project_id,
        summary_text,
        " ".join(sem_parts[:20]),
        paths[:16],
        [],
        ["wal-staging"],
        body="",
        why_context=" ".join(whys[:3]),
        mem_id=f"WAL-{last_wal_id}",
    )
    return (
        scope_branch,
        summary_text,
        paths[:24],
        fts_toks,
        first_wal_id,
        last_wal_id,
        len(rows),
        has_meaningful,
        updated_at or int(time.time()),
    )


def recompute_wal_episode(
    proj_con: sqlite3.Connection,
    project_id: str,
    conversation_id: str,
    *,
    bump_edit_seq: bool = False,
    mark_stop_synced: bool = False,
) -> dict[str, int] | None:
    """Recompute wal_episodes strictly from remaining pending|leased WAL rows using ON CONFLICT DO UPDATE.

    Caller must manage the enclosing transaction (BEGIN IMMEDIATE ... COMMIT).
    """
    rows = list(
        proj_con.execute(
            """
            SELECT id, scope_branch, event_type, target_paths, payload_json, created_at
            FROM wal_events
            WHERE project_id = ? AND conversation_id = ? AND processed_state IN ('pending', 'leased')
            ORDER BY id ASC
            """,
            (project_id, conversation_id),
        ).fetchall()
    )
    if not rows:
        proj_con.execute(
            "DELETE FROM wal_episodes WHERE project_id = ? AND conversation_id = ?",
            (project_id, conversation_id),
        )
        return None

    (
        scope_branch,
        summary_text,
        paths,
        fts_toks,
        first_wal_id,
        last_wal_id,
        ev_count,
        has_meaningful,
        updated_at,
    ) = _build_episode_text_and_tokens(project_id, rows)
    paths_json = json.dumps(paths, ensure_ascii=False)

    existing = proj_con.execute(
        "SELECT edit_seq, last_stop_edit_seq FROM wal_episodes WHERE project_id = ? AND conversation_id = ?",
        (project_id, conversation_id),
    ).fetchone()
    old_edit = int(existing["edit_seq"]) if existing else 0
    old_stop = int(existing["last_stop_edit_seq"]) if existing else 0
    new_edit = old_edit + (1 if bump_edit_seq else 0)
    if new_edit == 0 and has_meaningful:
        new_edit = 1
    new_stop = new_edit if mark_stop_synced else old_stop

    proj_con.execute(
        """
        INSERT INTO wal_episodes(
            project_id, conversation_id, scope_branch, summary_text, paths_json, fts_tokens,
            first_wal_id, last_wal_id, event_count, edit_seq, last_stop_edit_seq, has_meaningful, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(project_id, conversation_id) DO UPDATE SET
            scope_branch = excluded.scope_branch,
            summary_text = excluded.summary_text,
            paths_json = excluded.paths_json,
            fts_tokens = excluded.fts_tokens,
            first_wal_id = excluded.first_wal_id,
            last_wal_id = excluded.last_wal_id,
            event_count = excluded.event_count,
            edit_seq = excluded.edit_seq,
            last_stop_edit_seq = excluded.last_stop_edit_seq,
            has_meaningful = excluded.has_meaningful,
            updated_at = excluded.updated_at
        """,
        (
            project_id,
            conversation_id,
            scope_branch,
            summary_text,
            paths_json,
            fts_toks,
            first_wal_id,
            last_wal_id,
            ev_count,
            new_edit,
            new_stop,
            has_meaningful,
            updated_at,
        ),
    )
    return {"edit_seq": new_edit, "last_stop_edit_seq": new_stop, "last_wal_id": last_wal_id, "event_count": ev_count}


class HitBuffer:
    """Thread-safe non-blocking per-project hit counter with configurable batch threshold and interval."""

    def __init__(self, flush_threshold: int = 1, flush_interval_sec: float = 30.0) -> None:
        self._lock = threading.Lock()
        self._counts: dict[str, collections.Counter[str]] = collections.defaultdict(collections.Counter)
        self._recall_counts: dict[str, collections.Counter[str]] = collections.defaultdict(collections.Counter)
        self._search_counts: dict[str, collections.Counter[str]] = collections.defaultdict(collections.Counter)
        self._last_flush_at: dict[str, float] = {}
        self._flush_threshold = max(1, int(flush_threshold))
        self._flush_interval_sec = max(1.0, float(flush_interval_sec))
        atexit.register(self.flush_all)

    def configure(self, *, flush_threshold: int = 5, flush_interval_sec: float = 30.0) -> None:
        with self._lock:
            self._flush_threshold = max(1, int(flush_threshold))
            self._flush_interval_sec = max(1.0, float(flush_interval_sec))

    def pending_total(self, db_path: str | None = None) -> int:
        with self._lock:
            if db_path is not None:
                return int(sum(self._counts.get(db_path, {}).values()))
            return int(sum(sum(c.values()) for c in self._counts.values()))

    def record_hits(
        self,
        db_path: str,
        mem_ids: list[str],
        *,
        recall_ids: set[str] | None = None,
    ) -> None:
        if not db_path or not mem_ids:
            return
        should_flush = False
        now_m = time.monotonic()
        with self._lock:
            ctr = self._counts[db_path]
            rctr = self._recall_counts[db_path]
            sctr = self._search_counts[db_path]
            for mid in mem_ids:
                if not mid:
                    continue
                ctr[mid] += 1
                if recall_ids is not None and mid in recall_ids:
                    rctr[mid] += 1
                else:
                    sctr[mid] += 1
            total = sum(ctr.values())
            last_f = self._last_flush_at.get(db_path, 0.0)
            if total >= self._flush_threshold or (last_f > 0.0 and (now_m - last_f) >= self._flush_interval_sec):
                should_flush = True
            elif last_f == 0.0:
                self._last_flush_at[db_path] = now_m
        if should_flush:
            self.flush_db(db_path)

    def flush_db(self, db_path: str, *, timeout_ms: int = 0) -> bool:
        """Atomically drain snapshot under lock so concurrent flushers never double-count; re-add on SQLite error."""
        if not db_path or not os.path.exists(db_path):
            return False
        with self._lock:
            ctr = self._counts.get(db_path)
            if not ctr:
                return True
            snap_total = dict(ctr)
            snap_recall = dict(self._recall_counts.get(db_path, {}))
            snap_search = dict(self._search_counts.get(db_path, {}))
            ctr.clear()
            if db_path in self._recall_counts:
                self._recall_counts[db_path].clear()
            if db_path in self._search_counts:
                self._search_counts[db_path].clear()
            all_ids = set(snap_total.keys()) | set(snap_recall.keys()) | set(snap_search.keys())

        now = int(time.time())
        eff_ms = max(0, int(timeout_ms))
        con: sqlite3.Connection | None = None
        try:
            con = sqlite3.connect(db_path, timeout=eff_ms / 1000.0, isolation_level=None)
            con.execute(f"PRAGMA busy_timeout = {eff_ms};")
            uv_row = con.execute("PRAGMA user_version;").fetchone()
            if uv_row and int(uv_row[0]) > SCHEMA_VERSION:
                return False
            con.execute("PRAGMA foreign_keys = ON;")
            con.execute("BEGIN IMMEDIATE;")
            for mid in all_ids:
                dt = int(snap_total.get(mid, 0))
                dr = int(snap_recall.get(mid, 0))
                ds = int(snap_search.get(mid, 0))
                if dt <= 0 and dr <= 0 and ds <= 0:
                    continue
                con.execute(
                    """
                    INSERT INTO memory_hits(memory_id, hit_count, recall_hit_count, search_hit_count, last_hit_at)
                    SELECT ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM memories WHERE id = ?)
                    ON CONFLICT(memory_id) DO UPDATE SET
                        hit_count = memory_hits.hit_count + excluded.hit_count,
                        recall_hit_count = memory_hits.recall_hit_count + excluded.recall_hit_count,
                        search_hit_count = memory_hits.search_hit_count + excluded.search_hit_count,
                        last_hit_at = excluded.last_hit_at
                    """,
                    (mid, dt, dr, ds, now, mid),
                )
            con.execute("COMMIT;")
            with self._lock:
                self._last_flush_at[db_path] = time.monotonic()
            return True
        except sqlite3.Error:
            if con is not None:
                try:
                    con.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
            # Restore drained counters on contention/failure so zero hits are lost
            with self._lock:
                for map_obj, snap in (
                    (self._counts[db_path], snap_total),
                    (self._recall_counts[db_path], snap_recall),
                    (self._search_counts[db_path], snap_search),
                ):
                    for mid, delta in snap.items():
                        if delta > 0:
                            map_obj[mid] += delta
            return False
        finally:
            if con is not None:
                con.close()

    def flush_due(self, *, timeout_ms: int = 100) -> int:
        """Flush any DB with buffered hits whose flush interval has elapsed."""
        now_m = time.monotonic()
        due_paths: list[str] = []
        with self._lock:
            for db_path, ctr in self._counts.items():
                if not ctr:
                    continue
                last_f = self._last_flush_at.get(db_path, 0.0)
                if last_f == 0.0 or (now_m - last_f) >= self._flush_interval_sec:
                    due_paths.append(db_path)
        flushed = 0
        for db_path in due_paths:
            if self.flush_db(db_path, timeout_ms=timeout_ms):
                flushed += 1
        return flushed

    def flush_all(self, *, timeout_ms: int = 500) -> None:
        with self._lock:
            paths = list(self._counts.keys())
        for db_path in paths:
            self.flush_db(db_path, timeout_ms=timeout_ms)


HIT_BUFFER = HitBuffer(flush_threshold=1, flush_interval_sec=30.0)


def record_surfaced_nonblocking(db_path: str, mem_ids: list[str]) -> bool:
    """Increment memory_hits.surfaced_count with a short 50ms busy_timeout; safe on locked or unmigrated DBs."""
    if not db_path or not mem_ids or not os.path.exists(db_path):
        return False
    uniq_ids = list(dict.fromkeys(mid for mid in mem_ids if mid))
    if not uniq_ids:
        return False
    now = int(time.time())
    con: sqlite3.Connection | None = None
    try:
        con = sqlite3.connect(db_path, timeout=0.05, isolation_level=None)
        con.execute("PRAGMA busy_timeout = 50;")
        uv_row = con.execute("PRAGMA user_version;").fetchone()
        if uv_row and int(uv_row[0]) > SCHEMA_VERSION:
            return False
        con.execute("PRAGMA foreign_keys = ON;")
        con.execute("BEGIN IMMEDIATE;")
        for mid in uniq_ids:
            con.execute(
                """
                INSERT INTO memory_hits(memory_id, hit_count, recall_hit_count, search_hit_count, last_hit_at, surfaced_count, last_surfaced_at)
                SELECT ?, 0, 0, 0, 0, 1, ? WHERE EXISTS (SELECT 1 FROM memories WHERE id = ?)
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


def cli_set_pinned(db_path: str, mem_id: str, pinned_val: int, *, project_id: str | None = None) -> bool:
    """Human-terminal-only helper to pin/unpin a memory while preserving status on unpin."""
    con = open_proj_rw(db_path, lock_ddl=False)
    try:
        con.execute("BEGIN IMMEDIATE;")
        if project_id:
            row = con.execute(
                "SELECT id, status FROM memories WHERE id = ? AND project_id = ?",
                (mem_id, project_id),
            ).fetchone()
        else:
            row = con.execute("SELECT id, status FROM memories WHERE id = ?", (mem_id,)).fetchone()
        if row is None:
            con.execute("ROLLBACK;")
            return False
        if pinned_val and str(row["status"]) == "conflict":
            con.execute("ROLLBACK;")
            raise ValueError(f"Cannot pin conflict alert {mem_id}; resolve it first via resolve_conflict")
        drop_pin_triggers(con)
        try:
            now = int(time.time())
            if pinned_val:
                con.execute(
                    "UPDATE memories SET pinned = 1, status = 'active', pin_proposed_at = 0, pin_proposal_reason = '', updated_at = ? WHERE id = ?",
                    (now, mem_id),
                )
            else:
                con.execute(
                    "UPDATE memories SET pinned = 0, updated_at = ? WHERE id = ?",
                    (now, mem_id),
                )
        finally:
            restore_pin_triggers(con)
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
    """Recompute core_tokens and detail_tokens (clearing redundant memories.fts_tokens) and rebuild both FTS5 indexes."""
    from .recall import build_split_fts_tokens
    from .schema import drop_mem_au_trigger, restore_mem_au_trigger

    if not os.path.exists(db_path):
        return 0
    con = open_proj_rw(db_path, lock_ddl=False)
    updated = 0
    try:
        con.execute("BEGIN IMMEDIATE;")
        drop_pin_triggers(con)
        drop_mem_au_trigger(con)
        try:
            rows = con.execute(
                "SELECT id, title, summary, why_context, body, paths_json, symbols_json, tags_json, search_aliases FROM memories WHERE project_id = ?",
                (project_id,),
            ).fetchall()
            for r in rows:
                ps = json.loads(r["paths_json"] or "[]")
                syms = json.loads(r["symbols_json"] or "[]")
                tgs = json.loads(r["tags_json"] or "[]")
                core_tok, detail_tok, _fts_tok = build_split_fts_tokens(
                    project_id,
                    str(r["title"]),
                    str(r["summary"]),
                    ps,
                    syms,
                    tgs,
                    body=str(r["body"]),
                    why_context=str(r["why_context"]),
                    mem_id=str(r["id"]),
                    search_aliases=str(r["search_aliases"] or ""),
                )
                con.execute(
                    "UPDATE memories SET core_tokens = ?, detail_tokens = ?, fts_tokens = '' WHERE id = ?",
                    (core_tok, detail_tok, str(r["id"])),
                )
                updated += 1
            ep_convs = con.execute(
                "SELECT DISTINCT conversation_id FROM wal_events WHERE project_id = ? AND processed_state IN ('pending', 'leased')",
                (project_id,),
            ).fetchall()
            for ec in ep_convs:
                recompute_wal_episode(
                    con,
                    project_id,
                    str(ec["conversation_id"]),
                    bump_edit_seq=False,
                    mark_stop_synced=False,
                )
        finally:
            restore_mem_au_trigger(con)
            restore_pin_triggers(con)
        con.execute("INSERT INTO memories_fts(memories_fts) VALUES('rebuild');")
        con.execute("INSERT INTO wal_staging_fts(wal_staging_fts) VALUES('rebuild');")
        con.execute("INSERT INTO memories_fts(memories_fts, rank) VALUES('integrity-check', 1);")
        con.execute("INSERT INTO wal_staging_fts(wal_staging_fts, rank) VALUES('integrity-check', 1);")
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
