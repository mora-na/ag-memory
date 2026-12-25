"""Transactional PRAGMA user_version schema migration engine (v0/v2 -> v3 -> v4 -> v5 -> v6) with backups, rollback & in-txn integrity checks."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import sqlite3
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from . import SCHEMA_VERSION
from .config import ensure_dir_secure, open_file_secure
from .db import (
    IncompatibleSchemaError,
    ensure_data_layout,
    find_project_db_by_id,
    recompute_wal_episode,
    sync_project_pending_stats,
)
from .schema import (
    PROJECT_DDL_STATEMENTS,
    PROJECTS_PENDING_INDEX_DDL,
    REGISTRY_DDL_STATEMENTS,
    SCHEMA_MIGRATIONS_DDL,
    apply_v3_fts_and_staging_objects,
    apply_v4_project_objects,
    apply_v5_project_objects,
    apply_v6_project_objects,
    drop_all_mem_and_wal_triggers,
    drop_mem_au_trigger,
    drop_pin_triggers,
    restore_mem_au_trigger,
    restore_pin_triggers,
    try_create_fts5vocab,
)


def _safe_json_list(raw: Any) -> list[Any]:
    if not raw:
        return []
    try:
        obj = json.loads(str(raw))
        return obj if isinstance(obj, list) else []
    except (ValueError, TypeError):
        return []


@contextlib.contextmanager
def _migrate_lock(data_dir: str) -> Iterator[None]:
    ensure_data_layout(data_dir)
    lock_path = os.path.join(data_dir, ".migrate.lock")
    fd = open_file_secure(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    with os.fdopen(fd, "a+", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def _backup_sqlite_file(src_path: str, dst_path: str) -> None:
    scon: sqlite3.Connection | None = None
    dcon: sqlite3.Connection | None = None
    try:
        scon = sqlite3.connect(src_path, timeout=5.0)
        dcon = sqlite3.connect(dst_path, timeout=5.0)
        scon.backup(dcon)
        if os.path.exists(dst_path):
            os.chmod(dst_path, 0o600)
    finally:
        if dcon is not None:
            dcon.close()
        if scon is not None:
            scon.close()


def _make_pre_migrate_backup_dir(data_dir: str, label: str = "v4") -> str:
    ts = f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
    bdir = os.path.join(data_dir, "backups", f"pre-migrate-{label}-{ts}")
    return ensure_dir_secure(bdir, 0o700)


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


def _open_sqlite_ro_safe(db_path: str) -> sqlite3.Connection:
    """Open SQLite read-only; fall back to immutable=1 only when no -wal/-shm sidecars exist."""
    uri_base = Path(db_path).resolve().as_uri()
    con = sqlite3.connect(uri_base + "?mode=ro", uri=True, timeout=2.0)
    try:
        con.execute("PRAGMA user_version;").fetchone()
        return con
    except sqlite3.OperationalError:
        con.close()
        if os.path.exists(db_path + "-wal") or os.path.exists(db_path + "-shm"):
            raise
        return sqlite3.connect(uri_base + "?mode=ro&immutable=1", uri=True, timeout=2.0)


def _apply_registry_v2_to_v3(con: sqlite3.Connection, now: int) -> None:
    con.execute(SCHEMA_MIGRATIONS_DDL)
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
    con.execute(PROJECTS_PENDING_INDEX_DDL)
    con.execute(
        "INSERT OR REPLACE INTO schema_migrations(version, name, applied_at) VALUES (3, 'v2_to_v3_registry', ?)",
        (now,),
    )


def _apply_registry_v3_to_v4(con: sqlite3.Connection, now: int) -> None:
    con.execute(SCHEMA_MIGRATIONS_DDL)
    pcols = _table_columns(con, "projects")
    if "last_sweep_at" not in pcols:
        con.execute("ALTER TABLE projects ADD COLUMN last_sweep_at INTEGER NOT NULL DEFAULT 0;")
    con.execute(
        "INSERT OR REPLACE INTO schema_migrations(version, name, applied_at) VALUES (4, 'v3_to_v4_registry', ?)",
        (now,),
    )


def _apply_registry_v4_to_v5(con: sqlite3.Connection, now: int) -> None:
    con.execute(SCHEMA_MIGRATIONS_DDL)
    con.execute(
        "INSERT OR REPLACE INTO schema_migrations(version, name, applied_at) VALUES (5, 'v4_to_v5_registry', ?)",
        (now,),
    )


def _apply_registry_v5_to_v6(con: sqlite3.Connection, now: int) -> None:
    con.execute(SCHEMA_MIGRATIONS_DDL)
    scols = _table_columns(con, "session_seen")
    if scols:
        for col, spec in (
            ("last_query_hash", "TEXT NOT NULL DEFAULT ''"),
            ("last_query_tokens", "TEXT NOT NULL DEFAULT ''"),
            ("last_recall_inv", "INTEGER NOT NULL DEFAULT -1"),
            ("recall_inject_count", "INTEGER NOT NULL DEFAULT 0"),
        ):
            if col not in scols:
                con.execute(f"ALTER TABLE session_seen ADD COLUMN {col} {spec};")
    con.execute(
        "INSERT OR REPLACE INTO schema_migrations(version, name, applied_at) VALUES (6, 'v5_to_v6_registry', ?)",
        (now,),
    )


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

        bdir = backup_dir or _make_pre_migrate_backup_dir(data_dir, f"v{SCHEMA_VERSION}")
        ensure_dir_secure(bdir, 0o700)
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
                con.execute(
                    "INSERT OR REPLACE INTO schema_migrations(version, name, applied_at) VALUES (?, 'init_v6', ?)",
                    (SCHEMA_VERSION, now),
                )
            else:
                if uv_cur < 3:
                    _apply_registry_v2_to_v3(con, now)
                if uv_cur < 4:
                    _apply_registry_v3_to_v4(con, now)
                if uv_cur < 5:
                    _apply_registry_v4_to_v5(con, now)
                if uv_cur < 6:
                    _apply_registry_v5_to_v6(con, now)

            chk = con.execute("PRAGMA integrity_check;").fetchone()
            if not chk or str(chk[0]).lower() != "ok":
                raise RuntimeError(f"registry.db integrity_check failed: {chk[0] if chk else 'none'}")
            con.execute(f"PRAGMA user_version = {int(SCHEMA_VERSION)};")
            con.execute("COMMIT;")
        except BaseException:
            try:
                con.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise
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


def _apply_project_v2_to_v3(con: sqlite3.Connection, now: int) -> tuple[int, int]:
    from .recall import build_split_fts_tokens

    reindexed = 0
    episodes_built = 0
    con.execute(SCHEMA_MIGRATIONS_DDL)
    drop_all_mem_and_wal_triggers(con)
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
        ps = _safe_json_list(r["paths_json"])
        syms = _safe_json_list(r["symbols_json"])
        tgs = _safe_json_list(r["tags_json"])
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

    apply_v3_fts_and_staging_objects(con)
    restore_pin_triggers(con)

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

    con.execute(
        "INSERT OR REPLACE INTO schema_migrations(version, name, applied_at) VALUES (3, 'v2_to_v3_project', ?)",
        (now,),
    )
    return reindexed, episodes_built


def _apply_project_v3_to_v4(con: sqlite3.Connection, now: int) -> None:
    con.execute(SCHEMA_MIGRATIONS_DDL)
    drop_pin_triggers(con)
    try:
        # Sanitize any historical self-referencing supersedes_id rows before installing triggers
        con.execute("UPDATE memories SET supersedes_id = NULL WHERE supersedes_id IS NOT NULL AND supersedes_id = id;")

        mcols = _table_columns(con, "memories")
        if "drifted_since" not in mcols:
            con.execute("ALTER TABLE memories ADD COLUMN drifted_since INTEGER NOT NULL DEFAULT 0;")
        # Backfill drifted_since for any pre-existing drifted rows so aging/stale_drift arbitration never stalls
        con.execute(
            """
            UPDATE memories
            SET drifted_since = CASE
                WHEN verified_at > 0 THEN verified_at
                WHEN updated_at > 0 THEN updated_at
                ELSE ?
            END
            WHERE drift_status IN ('path_missing', 'symbol_missing') AND drifted_since = 0
            """,
            (now,),
        )

        hcols = _table_columns(con, "memory_hits")
        if hcols:
            added_split = False
            for col, spec in (
                ("recall_hit_count", "INTEGER NOT NULL DEFAULT 0"),
                ("search_hit_count", "INTEGER NOT NULL DEFAULT 0"),
            ):
                if col not in hcols:
                    con.execute(f"ALTER TABLE memory_hits ADD COLUMN {col} {spec};")
                    added_split = True
            if added_split:
                con.execute(
                    """
                    UPDATE memory_hits
                    SET recall_hit_count = MIN(hit_count, surfaced_count),
                        search_hit_count = MAX(0, hit_count - surfaced_count)
                    WHERE recall_hit_count = 0 AND search_hit_count = 0 AND hit_count > 0
                    """
                )

        apply_v4_project_objects(con)
    finally:
        restore_pin_triggers(con)

    con.execute(
        "INSERT OR REPLACE INTO schema_migrations(version, name, applied_at) VALUES (4, 'v3_to_v4_project', ?)",
        (now,),
    )


def _apply_project_v4_to_v5(con: sqlite3.Connection, now: int) -> tuple[int, int]:
    from .recall import build_split_fts_tokens

    reindexed = 0
    episodes_built = 0
    con.execute(SCHEMA_MIGRATIONS_DDL)
    drop_pin_triggers(con)
    drop_mem_au_trigger(con)
    try:
        apply_v5_project_objects(con)
        rows = con.execute(
            "SELECT id, project_id, title, summary, why_context, body, paths_json, symbols_json, tags_json FROM memories"
        ).fetchall()
        for r in rows:
            ps = _safe_json_list(r["paths_json"])
            syms = _safe_json_list(r["symbols_json"])
            tgs = _safe_json_list(r["tags_json"])
            core_tok, detail_tok, _fts_tok = build_split_fts_tokens(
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
                "UPDATE memories SET core_tokens = ?, detail_tokens = ?, fts_tokens = '' WHERE id = ?",
                (core_tok, detail_tok, str(r["id"])),
            )
            reindexed += 1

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
    finally:
        restore_mem_au_trigger(con)
        restore_pin_triggers(con)

    con.execute("INSERT INTO memories_fts(memories_fts) VALUES('rebuild');")
    con.execute("INSERT INTO wal_staging_fts(wal_staging_fts) VALUES('rebuild');")
    con.execute(
        "INSERT OR REPLACE INTO schema_migrations(version, name, applied_at) VALUES (5, 'v4_to_v5_project', ?)",
        (now,),
    )
    return reindexed, episodes_built


def _apply_project_v5_to_v6(con: sqlite3.Connection, now: int) -> None:
    con.execute(SCHEMA_MIGRATIONS_DDL)
    drop_pin_triggers(con)
    try:
        mcols = _table_columns(con, "memories")
        for col, spec in (
            ("search_aliases", "TEXT NOT NULL DEFAULT '' CHECK(length(search_aliases) <= 400)"),
            ("pin_proposed_at", "INTEGER NOT NULL DEFAULT 0"),
            ("pin_proposal_reason", "TEXT NOT NULL DEFAULT '' CHECK(length(pin_proposal_reason) <= 300)"),
        ):
            if col not in mcols:
                con.execute(f"ALTER TABLE memories ADD COLUMN {col} {spec};")
        apply_v6_project_objects(con)
    finally:
        restore_pin_triggers(con)
    con.execute(
        "INSERT OR REPLACE INTO schema_migrations(version, name, applied_at) VALUES (6, 'v5_to_v6_project', ?)",
        (now,),
    )


def _migrate_project_unlocked(data_dir: str, db_path: str, backup_dir: str | None = None) -> dict[str, Any]:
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

        bdir = backup_dir or _make_pre_migrate_backup_dir(data_dir, f"v{SCHEMA_VERSION}")
        ensure_dir_secure(bdir, 0o700)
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
                con.execute(
                    "INSERT OR REPLACE INTO schema_migrations(version, name, applied_at) VALUES (?, 'init_v6', ?)",
                    (SCHEMA_VERSION, now),
                )
            else:
                if uv_cur < 3:
                    reindexed, episodes_built = _apply_project_v2_to_v3(con, now)
                if uv_cur < 4:
                    _apply_project_v3_to_v4(con, now)
                if uv_cur < 5:
                    ri5, ep5 = _apply_project_v4_to_v5(con, now)
                    reindexed = ri5 or reindexed
                    episodes_built = ep5 or episodes_built
                if uv_cur < 6:
                    _apply_project_v5_to_v6(con, now)

            chk = con.execute("PRAGMA integrity_check;").fetchone()
            if not chk or str(chk[0]).lower() != "ok":
                raise RuntimeError(f"{os.path.basename(db_path)} integrity_check failed: {chk[0] if chk else 'none'}")
            con.execute("INSERT INTO memories_fts(memories_fts, rank) VALUES('integrity-check', 1);")
            con.execute("INSERT INTO wal_staging_fts(wal_staging_fts, rank) VALUES('integrity-check', 1);")
            con.execute(f"PRAGMA user_version = {int(SCHEMA_VERSION)};")
            con.execute("COMMIT;")
        except BaseException:
            try:
                con.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise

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


def _discover_project_dbs(root: str, registered_pids: list[str]) -> list[tuple[str | None, str]]:
    seen: set[str] = set()
    items: list[tuple[str | None, str]] = []
    for pid in registered_pids:
        dbp = find_project_db_by_id(root, pid)
        if dbp and os.path.exists(dbp):
            rp = os.path.realpath(dbp)
            seen.add(rp)
            items.append((pid, dbp))
    pdir = os.path.join(root, "projects")
    if os.path.isdir(pdir):
        for name in sorted(os.listdir(pdir)):
            if name.endswith(".db"):
                dbp = os.path.join(pdir, name)
                rp = os.path.realpath(dbp)
                if rp not in seen and os.path.isfile(dbp):
                    items.append((None, dbp))
                    seen.add(rp)
    return items


def migrate_all(data_dir: str, *, dry_run: bool = False) -> dict[str, Any]:
    """Migrate registry.db and all project DBs (registered + unregistered) under exclusive .migrate.lock."""
    if dry_run:
        root = os.path.realpath(os.path.expanduser(data_dir))
        reg_path = os.path.join(root, "registry.db")
        plan: list[dict[str, Any]] = []
        pids: list[str] = []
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
        for pid, dbp in _discover_project_dbs(root, pids):
            pcon = _open_sqlite_ro_safe(dbp)
            try:
                puv = _read_user_version(pcon)
                entry: dict[str, Any] = {
                    "db": dbp,
                    "current_version": puv,
                    "target_version": SCHEMA_VERSION,
                    "action": "migrate" if puv < SCHEMA_VERSION else ("incompatible" if puv > SCHEMA_VERSION else "noop"),
                }
                if pid is not None:
                    entry["project_id"] = pid
                else:
                    entry["unregistered"] = True
                plan.append(entry)
            finally:
                pcon.close()
        gpath = os.path.join(root, "global.db")
        if os.path.exists(gpath):
            gcon = _open_sqlite_ro_safe(gpath)
            try:
                guv = _read_user_version(gcon)
                plan.append(
                    {
                        "db": gpath,
                        "scope": "global",
                        "current_version": guv,
                        "target_version": SCHEMA_VERSION,
                        "action": "migrate" if guv < SCHEMA_VERSION else ("incompatible" if guv > SCHEMA_VERSION else "noop"),
                    }
                )
            finally:
                gcon.close()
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

        pids = []
        if os.path.exists(reg_path):
            rcon = _open_sqlite_ro_safe(reg_path)
            rcon.row_factory = sqlite3.Row
            try:
                pids = [str(r["project_id"]) for r in rcon.execute("SELECT project_id FROM projects").fetchall()]
            finally:
                rcon.close()

        pending_synced = 0
        for pid, dbp in _discover_project_dbs(root, pids):
            pres = _migrate_project_unlocked(root, dbp, backup_dir=bdir)
            if pres.get("backup_dir"):
                bdir = str(pres["backup_dir"])
            results.append(pres)
            if pid is not None:
                pcon = _open_raw_rw(dbp)
                try:
                    sync_project_pending_stats(root, pcon, pid)
                    pending_synced += 1
                finally:
                    pcon.close()

        gpath = os.path.join(root, "global.db")
        if os.path.exists(gpath):
            gres = _migrate_project_unlocked(root, gpath, backup_dir=bdir)
            if gres.get("backup_dir"):
                bdir = str(gres["backup_dir"])
            gres["scope"] = "global"
            results.append(gres)

        return {
            "dry_run": False,
            "target_version": SCHEMA_VERSION,
            "backup_dir": bdir,
            "results": results,
            "pending_synced": pending_synced,
        }


def rollback_from_backup(data_dir: str, backup_dir: str) -> dict[str, Any]:
    """Losslessly restore registry.db, global.db, and projects/*.db from a pre-migrate backup directory."""
    root = ensure_data_layout(data_dir)
    bdir = os.path.realpath(os.path.expanduser(backup_dir))
    if not os.path.isdir(bdir):
        raise FileNotFoundError(f"Backup directory not found: {bdir}")
    db_files = sorted(fn for fn in os.listdir(bdir) if fn.endswith(".db") and os.path.isfile(os.path.join(bdir, fn)))
    if not db_files:
        raise ValueError(f"No .db files found in backup directory: {bdir}")

    restored: list[dict[str, Any]] = []
    with _migrate_lock(root):
        for fn in db_files:
            src = os.path.join(bdir, fn)
            if fn in ("registry.db", "global.db"):
                dst = os.path.join(root, fn)
            else:
                dst = os.path.join(root, "projects", fn)
            ensure_dir_secure(os.path.dirname(dst), 0o700)
            scon = _open_sqlite_ro_safe(src)
            dcon: sqlite3.Connection | None = None
            try:
                dcon = sqlite3.connect(dst, timeout=5.0, isolation_level=None)
                scon.backup(dcon)
                if os.path.exists(dst):
                    os.chmod(dst, 0o600)
                chk = dcon.execute("PRAGMA integrity_check;").fetchone()
                if not chk or str(chk[0]).lower() != "ok":
                    raise RuntimeError(f"Rollback integrity_check failed for {fn}: {chk[0] if chk else 'none'}")
                dcon.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                uv = _read_user_version(dcon)
                restored.append({"db": dst, "source": src, "restored_version": uv})
            finally:
                if dcon is not None:
                    dcon.close()
                scon.close()
    unrestored: list[str] = []
    if "global.db" not in db_files and os.path.isfile(os.path.join(root, "global.db")):
        unrestored.append("global.db")
    out: dict[str, Any] = {"status": "ok", "backup_dir": bdir, "restored": restored}
    if unrestored:
        out["unrestored_dbs"] = unrestored
    return out
