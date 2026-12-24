"""Transactional PRAGMA user_version schema migration engine with pre-migration backups & integrity checks."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import sqlite3
import time
from collections.abc import Iterator
from typing import Any

from . import SCHEMA_VERSION
from .db import (
    PROJECT_DDL_STATEMENTS,
    REGISTRY_DDL_STATEMENTS,
    IncompatibleSchemaError,
    ensure_data_layout,
    find_project_db_by_id,
    recompute_wal_episode,
    sync_project_pending_stats,
    try_create_fts5vocab,
)


@contextlib.contextmanager
def _migrate_lock(data_dir: str) -> Iterator[None]:
    ensure_data_layout(data_dir)
    lock_path = os.path.join(data_dir, ".migrate.lock")
    old_umask = os.umask(0o077)
    try:
        fh = open(lock_path, "a+", encoding="utf-8")  # noqa: SIM115
    finally:
        os.umask(old_umask)
    with fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def _backup_sqlite_file(src_path: str, dst_path: str) -> None:
    scon: sqlite3.Connection | None = None
    dcon: sqlite3.Connection | None = None
    old_umask = os.umask(0o077)
    try:
        scon = sqlite3.connect(src_path, timeout=5.0)
        dcon = sqlite3.connect(dst_path, timeout=5.0)
        scon.backup(dcon)
        if os.path.exists(dst_path):
            os.chmod(dst_path, 0o600)
    finally:
        os.umask(old_umask)
        if dcon is not None:
            dcon.close()
        if scon is not None:
            scon.close()


def _make_pre_migrate_backup_dir(data_dir: str, label: str = "v3") -> str:
    ts = f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
    bdir = os.path.join(data_dir, "backups", f"pre-migrate-{label}-{ts}")
    old_umask = os.umask(0o077)
    try:
        os.makedirs(bdir, mode=0o700, exist_ok=True)
        os.chmod(bdir, 0o700)
    finally:
        os.umask(old_umask)
    return bdir


def _table_columns(con: sqlite3.Connection, table: str) -> set[str]:
    try:
        return {str(r[1]) for r in con.execute(f"PRAGMA table_info({table});").fetchall()}
    except sqlite3.Error:
        return set()


def _read_user_version(con: sqlite3.Connection) -> int:
    row = con.execute("PRAGMA user_version;").fetchone()
    return int(row[0]) if row else 0


def _open_raw_rw(db_path: str) -> sqlite3.Connection:
    con = sqlite3.connect(db_path, timeout=5.0, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode = WAL;")
    con.execute("PRAGMA synchronous = NORMAL;")
    con.execute("PRAGMA busy_timeout = 5000;")
    con.execute("PRAGMA foreign_keys = ON;")
    con.execute("PRAGMA recursive_triggers = ON;")
    return con


def _migrate_registry_unlocked(data_dir: str, db_path: str, backup_dir: str | None = None) -> dict[str, Any]:
    if not os.path.exists(db_path):
        return {"db": db_path, "from_version": 0, "to_version": SCHEMA_VERSION, "status": "missing"}

    con = _open_raw_rw(db_path)
    try:
        uv_before = _read_user_version(con)
        if uv_before > SCHEMA_VERSION:
            raise IncompatibleSchemaError(
                f"registry.db user_version={uv_before} exceeds supported v{SCHEMA_VERSION}"
            )
        if uv_before == SCHEMA_VERSION:
            return {"db": db_path, "from_version": uv_before, "to_version": uv_before, "status": "already_current"}
        con.close()

        bdir = backup_dir or _make_pre_migrate_backup_dir(data_dir, "v3")
        os.makedirs(bdir, mode=0o700, exist_ok=True)
        bfile = os.path.join(bdir, os.path.basename(db_path))
        if not os.path.exists(bfile):
            _backup_sqlite_file(db_path, bfile)

        con = _open_raw_rw(db_path)
        now = int(time.time())
        con.execute("BEGIN IMMEDIATE;")
        try:
            uv_cur = _read_user_version(con)
            if uv_cur > SCHEMA_VERSION:
                raise IncompatibleSchemaError(f"registry.db user_version={uv_cur} exceeds v{SCHEMA_VERSION}")
            if uv_cur == SCHEMA_VERSION:
                con.execute("COMMIT;")
                return {"db": db_path, "from_version": uv_cur, "to_version": uv_cur, "status": "already_current"}

            has_tables = (
                con.execute("SELECT 1 FROM sqlite_master WHERE type IN ('table', 'view') LIMIT 1").fetchone()
                is not None
            )
            if not has_tables:
                for stmt in REGISTRY_DDL_STATEMENTS:
                    con.execute(stmt)
                mig_name = "init_v3"
            else:
                con.execute(
                    """
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                      version    INTEGER PRIMARY KEY,
                      name       TEXT NOT NULL,
                      applied_at INTEGER NOT NULL
                    )
                    """
                )
                pcols = _table_columns(con, "projects")
                for col, spec in (
                    ("pending_wal_count", "INTEGER NOT NULL DEFAULT 0"),
                    ("oldest_pending_at", "INTEGER NOT NULL DEFAULT 0"),
                    ("last_gc_at", "INTEGER NOT NULL DEFAULT 0"),
                ):
                    if col not in pcols:
                        con.execute(f"ALTER TABLE projects ADD COLUMN {col} {spec};")
                lcols = _table_columns(con, "gc_leases")
                if "claimed_at" not in lcols:
                    con.execute("ALTER TABLE gc_leases ADD COLUMN claimed_at INTEGER NOT NULL DEFAULT 0;")
                con.execute("UPDATE gc_leases SET claimed_at = MAX(0, expires_at - 600) WHERE claimed_at = 0;")
                con.execute("DROP INDEX IF EXISTS idx_proj_pending;")
                con.execute(
                    "CREATE INDEX IF NOT EXISTS idx_proj_pending ON projects(has_pending_wal, last_gc_at ASC, oldest_pending_at ASC);"
                )
                mig_name = "v2_to_v3_registry"

            con.execute(
                "INSERT OR REPLACE INTO schema_migrations(version, name, applied_at) VALUES (?, ?, ?)",
                (SCHEMA_VERSION, mig_name, now),
            )
            con.execute(f"PRAGMA user_version = {int(SCHEMA_VERSION)};")
            con.execute("COMMIT;")
        except BaseException:
            try:
                con.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise

        chk = con.execute("PRAGMA integrity_check;").fetchone()
        if not chk or str(chk[0]).lower() != "ok":
            raise RuntimeError(f"registry.db integrity_check failed: {chk[0] if chk else 'none'}")
        return {
            "db": db_path,
            "from_version": uv_before,
            "to_version": SCHEMA_VERSION,
            "status": "migrated",
            "backup_dir": bdir,
        }
    finally:
        try:
            con.close()
        except sqlite3.Error:
            pass


def _migrate_project_unlocked(data_dir: str, db_path: str, backup_dir: str | None = None) -> dict[str, Any]:
    from .recall import build_split_fts_tokens

    if not os.path.exists(db_path):
        return {"db": db_path, "from_version": 0, "to_version": SCHEMA_VERSION, "status": "missing"}

    con = _open_raw_rw(db_path)
    try:
        uv_before = _read_user_version(con)
        if uv_before > SCHEMA_VERSION:
            raise IncompatibleSchemaError(
                f"{os.path.basename(db_path)} user_version={uv_before} exceeds supported v{SCHEMA_VERSION}"
            )
        if uv_before == SCHEMA_VERSION:
            return {"db": db_path, "from_version": uv_before, "to_version": uv_before, "status": "already_current"}
        con.close()

        bdir = backup_dir or _make_pre_migrate_backup_dir(data_dir, "v3")
        os.makedirs(bdir, mode=0o700, exist_ok=True)
        bfile = os.path.join(bdir, os.path.basename(db_path))
        if not os.path.exists(bfile):
            _backup_sqlite_file(db_path, bfile)

        con = _open_raw_rw(db_path)
        now = int(time.time())
        reindexed = 0
        episodes_built = 0
        con.execute("BEGIN IMMEDIATE;")
        try:
            uv_cur = _read_user_version(con)
            if uv_cur > SCHEMA_VERSION:
                raise IncompatibleSchemaError(f"{os.path.basename(db_path)} user_version={uv_cur} exceeds v{SCHEMA_VERSION}")
            if uv_cur == SCHEMA_VERSION:
                con.execute("COMMIT;")
                return {"db": db_path, "from_version": uv_cur, "to_version": uv_cur, "status": "already_current"}

            has_tables = (
                con.execute("SELECT 1 FROM sqlite_master WHERE type IN ('table', 'view') LIMIT 1").fetchone()
                is not None
            )
            if not has_tables:
                for stmt in PROJECT_DDL_STATEMENTS:
                    con.execute(stmt)
                try_create_fts5vocab(con)
                mig_name = "init_v3"
            else:
                con.execute(
                    """
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                      version    INTEGER PRIMARY KEY,
                      name       TEXT NOT NULL,
                      applied_at INTEGER NOT NULL
                    )
                    """
                )
                # Drop triggers & FTS objects BEFORE modifying memories (incl. pinned=1 rows)
                for trig in (
                    "trg_mem_pin_u",
                    "trg_mem_pin_d",
                    "trg_mem_ai",
                    "trg_mem_ad",
                    "trg_mem_au",
                    "trg_wal_ep_ai",
                    "trg_wal_ep_ad",
                    "trg_wal_ep_au",
                ):
                    con.execute(f"DROP TRIGGER IF EXISTS {trig};")
                con.execute("DROP TABLE IF EXISTS memories_fts_vocab;")
                con.execute("DROP TABLE IF EXISTS memories_fts;")
                con.execute("DROP VIEW IF EXISTS memories_active_v;")
                con.execute("DROP TABLE IF EXISTS wal_staging_fts;")

                hcols = _table_columns(con, "memory_hits")
                if hcols:
                    for col, spec in (
                        ("surfaced_count", "INTEGER NOT NULL DEFAULT 0"),
                        ("last_surfaced_at", "INTEGER NOT NULL DEFAULT 0"),
                    ):
                        if col not in hcols:
                            con.execute(f"ALTER TABLE memory_hits ADD COLUMN {col} {spec};")

                mcols = _table_columns(con, "memories")
                for col, spec in (
                    ("core_tokens", "TEXT NOT NULL DEFAULT ''"),
                    ("detail_tokens", "TEXT NOT NULL DEFAULT ''"),
                ):
                    if col not in mcols:
                        con.execute(f"ALTER TABLE memories ADD COLUMN {col} {spec};")

                rows = con.execute(
                    "SELECT id, project_id, title, summary, why_context, body, paths_json, symbols_json, tags_json FROM memories"
                ).fetchall()
                for r in rows:
                    ps = json.loads(r["paths_json"] or "[]")
                    syms = json.loads(r["symbols_json"] or "[]")
                    tgs = json.loads(r["tags_json"] or "[]")
                    core_tok, detail_tok, fts_tok = build_split_fts_tokens(
                        str(r["project_id"]),
                        str(r["title"]),
                        str(r["summary"]),
                        ps,
                        syms,
                        tgs,
                        body=str(r["body"]),
                        why_context=str(r["why_context"]),
                        mem_id=str(r["id"]),
                    )
                    con.execute(
                        "UPDATE memories SET core_tokens = ?, detail_tokens = ?, fts_tokens = ? WHERE id = ?",
                        (core_tok, detail_tok, fts_tok, str(r["id"])),
                    )
                    reindexed += 1

                # Recreate 4-column memories_fts, view, vocab, and triggers
                con.execute(
                    """
                    CREATE VIEW IF NOT EXISTS memories_active_v AS
                      SELECT seq AS rowid, core_tokens, detail_tokens, title, summary FROM memories WHERE status = 'active'
                    """
                )
                con.execute(
                    """
                    CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
                      core_tokens, detail_tokens, title, summary,
                      content = 'memories_active_v',
                      content_rowid = 'rowid',
                      tokenize = "unicode61 tokenchars '_'"
                    )
                    """
                )
                con.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS trg_mem_ai AFTER INSERT ON memories WHEN NEW.status = 'active' BEGIN
                      INSERT INTO memories_fts(rowid, core_tokens, detail_tokens, title, summary)
                      VALUES (NEW.seq, NEW.core_tokens, NEW.detail_tokens, NEW.title, NEW.summary);
                    END
                    """
                )
                con.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS trg_mem_ad AFTER DELETE ON memories WHEN OLD.status = 'active' BEGIN
                      INSERT INTO memories_fts(memories_fts, rowid, core_tokens, detail_tokens, title, summary)
                      VALUES ('delete', OLD.seq, OLD.core_tokens, OLD.detail_tokens, OLD.title, OLD.summary);
                    END
                    """
                )
                con.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS trg_mem_au AFTER UPDATE OF status, core_tokens, detail_tokens, title, summary ON memories BEGIN
                      INSERT INTO memories_fts(memories_fts, rowid, core_tokens, detail_tokens, title, summary)
                      SELECT 'delete', OLD.seq, OLD.core_tokens, OLD.detail_tokens, OLD.title, OLD.summary WHERE OLD.status = 'active';
                      INSERT INTO memories_fts(rowid, core_tokens, detail_tokens, title, summary)
                      SELECT NEW.seq, NEW.core_tokens, NEW.detail_tokens, NEW.title, NEW.summary WHERE NEW.status = 'active';
                    END
                    """
                )
                con.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS trg_mem_pin_u BEFORE UPDATE ON memories WHEN OLD.pinned = 1 BEGIN
                      SELECT RAISE(ABORT, 'ERR_PINNED_IMMUTABLE: modify via ag_memory_cli.py in user terminal');
                    END
                    """
                )
                con.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS trg_mem_pin_d BEFORE DELETE ON memories WHEN OLD.pinned = 1 BEGIN
                      SELECT RAISE(ABORT, 'ERR_PINNED_IMMUTABLE: unpin via ag_memory_cli.py first');
                    END
                    """
                )
                con.execute("INSERT INTO memories_fts(memories_fts) VALUES('rebuild');")
                try_create_fts5vocab(con)

                # Create wal_episodes + wal_staging_fts and backfill from pending|leased rows
                con.execute(
                    """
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
                )
                con.execute(
                    "CREATE INDEX IF NOT EXISTS idx_wal_ep_proj_time ON wal_episodes(project_id, has_meaningful, updated_at DESC)"
                )
                con.execute(
                    """
                    CREATE VIRTUAL TABLE IF NOT EXISTS wal_staging_fts USING fts5(
                      fts_tokens, summary_text,
                      content = 'wal_episodes',
                      content_rowid = 'ep_seq',
                      tokenize = "unicode61 tokenchars '_'"
                    )
                    """
                )
                con.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS trg_wal_ep_ai AFTER INSERT ON wal_episodes BEGIN
                      INSERT INTO wal_staging_fts(rowid, fts_tokens, summary_text)
                      VALUES (NEW.ep_seq, NEW.fts_tokens, NEW.summary_text);
                    END
                    """
                )
                con.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS trg_wal_ep_ad AFTER DELETE ON wal_episodes BEGIN
                      INSERT INTO wal_staging_fts(wal_staging_fts, rowid, fts_tokens, summary_text)
                      VALUES ('delete', OLD.ep_seq, OLD.fts_tokens, OLD.summary_text);
                    END
                    """
                )
                con.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS trg_wal_ep_au AFTER UPDATE OF fts_tokens, summary_text ON wal_episodes BEGIN
                      INSERT INTO wal_staging_fts(wal_staging_fts, rowid, fts_tokens, summary_text)
                      VALUES ('delete', OLD.ep_seq, OLD.fts_tokens, OLD.summary_text);
                      INSERT INTO wal_staging_fts(rowid, fts_tokens, summary_text)
                      VALUES (NEW.ep_seq, NEW.fts_tokens, NEW.summary_text);
                    END
                    """
                )
                ep_keys = con.execute(
                    "SELECT DISTINCT project_id, conversation_id FROM wal_events WHERE processed_state IN ('pending', 'leased')"
                ).fetchall()
                for ek in ep_keys:
                    res = recompute_wal_episode(
                        con,
                        str(ek["project_id"]),
                        str(ek["conversation_id"]),
                        bump_edit_seq=False,
                        mark_stop_synced=False,
                    )
                    if res is not None:
                        episodes_built += 1
                mig_name = "v2_to_v3_project"

            con.execute(
                "INSERT OR REPLACE INTO schema_migrations(version, name, applied_at) VALUES (?, ?, ?)",
                (SCHEMA_VERSION, mig_name, now),
            )
            con.execute(f"PRAGMA user_version = {int(SCHEMA_VERSION)};")
            con.execute("COMMIT;")
        except BaseException:
            try:
                con.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise

        chk = con.execute("PRAGMA integrity_check;").fetchone()
        if not chk or str(chk[0]).lower() != "ok":
            raise RuntimeError(f"{os.path.basename(db_path)} integrity_check failed: {chk[0] if chk else 'none'}")
        con.execute("INSERT INTO memories_fts(memories_fts, rank) VALUES('integrity-check', 1);")
        con.execute("INSERT INTO wal_staging_fts(wal_staging_fts, rank) VALUES('integrity-check', 1);")
        con.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        return {
            "db": db_path,
            "from_version": uv_before,
            "to_version": SCHEMA_VERSION,
            "status": "migrated",
            "reindexed_memories": reindexed,
            "wal_episodes_built": episodes_built,
            "backup_dir": bdir,
        }
    finally:
        try:
            con.close()
        except sqlite3.Error:
            pass


def migrate_registry_db(data_dir: str, db_path: str, backup_dir: str | None = None) -> dict[str, Any]:
    with _migrate_lock(data_dir):
        return _migrate_registry_unlocked(data_dir, db_path, backup_dir=backup_dir)


def migrate_project_db(data_dir: str, db_path: str, backup_dir: str | None = None) -> dict[str, Any]:
    with _migrate_lock(data_dir):
        return _migrate_project_unlocked(data_dir, db_path, backup_dir=backup_dir)


def _open_sqlite_ro_safe(db_path: str) -> sqlite3.Connection:
    """Open SQLite read-only, falling back to immutable=1 when WAL -shm cannot be created in a read-only dir."""
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
    try:
        con.execute("PRAGMA user_version;").fetchone()
        return con
    except sqlite3.OperationalError:
        con.close()
        return sqlite3.connect(f"file:{db_path}?mode=ro&immutable=1", uri=True, timeout=2.0)


def migrate_all(data_dir: str, *, dry_run: bool = False) -> dict[str, Any]:
    """Migrate registry.db and all registered project DBs safely under exclusive .migrate.lock."""
    if dry_run:
        root = os.path.realpath(os.path.expanduser(data_dir))
        reg_path = os.path.join(root, "registry.db")
        plan: list[dict[str, Any]] = []
        if os.path.exists(reg_path):
            rcon = _open_sqlite_ro_safe(reg_path)
            rcon.row_factory = sqlite3.Row
            try:
                uv = _read_user_version(rcon)
                plan.append(
                    {
                        "db": reg_path,
                        "current_version": uv,
                        "target_version": SCHEMA_VERSION,
                        "action": "migrate" if uv < SCHEMA_VERSION else ("incompatible" if uv > SCHEMA_VERSION else "noop"),
                    }
                )
                pids = [str(r["project_id"]) for r in rcon.execute("SELECT project_id FROM projects").fetchall()]
            finally:
                rcon.close()
            for pid in pids:
                dbp = find_project_db_by_id(root, pid)
                if dbp and os.path.exists(dbp):
                    pcon = _open_sqlite_ro_safe(dbp)
                    try:
                        puv = _read_user_version(pcon)
                        plan.append(
                            {
                                "db": dbp,
                                "project_id": pid,
                                "current_version": puv,
                                "target_version": SCHEMA_VERSION,
                                "action": "migrate" if puv < SCHEMA_VERSION else ("incompatible" if puv > SCHEMA_VERSION else "noop"),
                            }
                        )
                    finally:
                        pcon.close()
        return {"dry_run": True, "target_version": SCHEMA_VERSION, "plan": plan}

    root = ensure_data_layout(data_dir)
    reg_path = os.path.join(root, "registry.db")

    with _migrate_lock(root):
        bdir: str | None = None
        results: list[dict[str, Any]] = []
        if os.path.exists(reg_path):
            rres = _migrate_registry_unlocked(root, reg_path, backup_dir=bdir)
            if rres.get("backup_dir"):
                bdir = str(rres["backup_dir"])
            results.append(rres)

        pids: list[str] = []
        if os.path.exists(reg_path):
            rcon = sqlite3.connect(f"file:{reg_path}?mode=ro", uri=True, timeout=2.0)
            rcon.row_factory = sqlite3.Row
            try:
                pids = [str(r["project_id"]) for r in rcon.execute("SELECT project_id FROM projects").fetchall()]
            finally:
                rcon.close()

        pending_synced = 0
        for pid in pids:
            dbp = find_project_db_by_id(root, pid)
            if not dbp or not os.path.exists(dbp):
                continue
            pres = _migrate_project_unlocked(root, dbp, backup_dir=bdir)
            if pres.get("backup_dir"):
                bdir = str(pres["backup_dir"])
            results.append(pres)
            # Authoritatively backfill pending_wal_count/oldest_pending_at into registry.db
            pcon = _open_raw_rw(dbp)
            try:
                sync_project_pending_stats(root, pcon, pid)
                pending_synced += 1
            finally:
                pcon.close()

        return {
            "dry_run": False,
            "target_version": SCHEMA_VERSION,
            "backup_dir": bdir,
            "results": results,
            "pending_synced": pending_synced,
        }
