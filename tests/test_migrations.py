"""Tests for transactional PRAGMA user_version v3.0 migrations, backups, triggers, and rollback."""

from __future__ import annotations

import glob
import importlib.util
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
_LIB_DIR = str(_REPO_ROOT / "lib")
_BIN_DIR = str(_REPO_ROOT / "bin")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from ag_memory import SCHEMA_VERSION
from ag_memory.db import (
    IncompatibleSchemaError,
    SchemaMigrationRequiredError,
    open_proj_ro,
    open_proj_rw,
    open_registry_ro,
    open_registry_rw,
)
from ag_memory.migrations import migrate_all

_LIVE_DATA_DIR = os.path.expanduser("~/.local/share/ag-memory")


def _load_gc_gate_module():
    spec = importlib.util.spec_from_file_location("ag_memory_gc_gate", os.path.join(_BIN_DIR, "ag_memory_gc_gate.py"))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _copy_sqlite_with_sidecars(src_db: str, dst_db: str) -> None:
    os.makedirs(os.path.dirname(dst_db), mode=0o700, exist_ok=True)
    shutil.copy2(src_db, dst_db)
    for suffix in ("-wal", "-shm"):
        sidecar = src_db + suffix
        if os.path.isfile(sidecar):
            shutil.copy2(sidecar, dst_db + suffix)


def _clone_live_data_dir(dst_root: str) -> list[str]:
    os.makedirs(os.path.join(dst_root, "projects"), mode=0o700, exist_ok=True)
    _copy_sqlite_with_sidecars(
        os.path.join(_LIVE_DATA_DIR, "registry.db"),
        os.path.join(dst_root, "registry.db"),
    )
    proj_dbs: list[str] = []
    for src_p in sorted(glob.glob(os.path.join(_LIVE_DATA_DIR, "projects", "*.db"))):
        dst_p = os.path.join(dst_root, "projects", os.path.basename(src_p))
        _copy_sqlite_with_sidecars(src_p, dst_p)
        proj_dbs.append(dst_p)
    return proj_dbs


def _create_synthetic_v2_env(root: str) -> tuple[str, str, str]:
    """Create a realistic v2.5 registry.db and project.db (user_version=0) with pinned=1 and pending WAL."""
    os.makedirs(os.path.join(root, "projects"), mode=0o700, exist_ok=True)
    reg_path = os.path.join(root, "registry.db")
    pid = "git_synthetic0000001"
    slug = "synth-repo"
    proj_path = os.path.join(root, "projects", f"{slug}-{pid}.db")
    now = int(time.time())

    rcon = sqlite3.connect(reg_path)
    try:
        rcon.executescript(
            f"""
            PRAGMA journal_mode = WAL;
            CREATE TABLE projects (
              project_id      TEXT PRIMARY KEY,
              canonical_key   TEXT NOT NULL UNIQUE,
              slug            TEXT NOT NULL,
              root_path       TEXT NOT NULL,
              git_common_dir  TEXT,
              is_submodule    INTEGER NOT NULL DEFAULT 0,
              default_branch  TEXT NOT NULL DEFAULT 'main',
              last_sweep_sha  TEXT,
              has_pending_wal INTEGER NOT NULL DEFAULT 0,
              created_at      INTEGER NOT NULL,
              last_seen_at    INTEGER NOT NULL
            );
            CREATE INDEX idx_proj_pending ON projects(has_pending_wal, last_seen_at);
            CREATE TABLE gc_leases (
              lease_id       TEXT PRIMARY KEY,
              project_id     TEXT NOT NULL REFERENCES projects(project_id),
              model_tier     TEXT NOT NULL,
              max_wal_id     INTEGER NOT NULL,
              event_ids_json TEXT NOT NULL,
              expires_at     INTEGER NOT NULL,
              committed_at   INTEGER
            );
            CREATE TABLE session_seen (
              conv_hash         TEXT PRIMARY KEY,
              project_id        TEXT NOT NULL DEFAULT '',
              is_isolated_gate  INTEGER NOT NULL DEFAULT 0,
              surfaced_ids_json TEXT NOT NULL DEFAULT '[]',
              user_why          TEXT NOT NULL DEFAULT '',
              user_why_flushed  INTEGER NOT NULL DEFAULT 0,
              last_failed_cat   TEXT NOT NULL DEFAULT '',
              updated_at        INTEGER NOT NULL
            );
            INSERT INTO projects(project_id, canonical_key, slug, root_path, git_common_dir, is_submodule, default_branch, has_pending_wal, created_at, last_seen_at)
            VALUES ('{pid}', 'synth://repo', '{slug}', '{root}/repo', NULL, 0, 'main', 1, {now - 3600}, {now});
            INSERT INTO gc_leases(lease_id, project_id, model_tier, max_wal_id, event_ids_json, expires_at, committed_at)
            VALUES ('L-old001', '{pid}', 'flash', 1, '[1]', {now - 100}, {now - 150});
            PRAGMA user_version = 0;
            """
        )
        rcon.commit()
    finally:
        rcon.close()

    pcon = sqlite3.connect(proj_path)
    try:
        pcon.executescript(
            f"""
            PRAGMA journal_mode = WAL;
            CREATE TABLE wal_events (
              id              INTEGER PRIMARY KEY AUTOINCREMENT,
              project_id      TEXT NOT NULL,
              conversation_id TEXT NOT NULL,
              scope_branch    TEXT NOT NULL,
              base_sha        TEXT,
              head_sha        TEXT,
              is_dirty        INTEGER NOT NULL DEFAULT 1,
              event_type      TEXT NOT NULL,
              tool_name       TEXT NOT NULL DEFAULT '',
              target_paths    TEXT NOT NULL DEFAULT '[]',
              payload_json    TEXT NOT NULL,
              lease_id        TEXT,
              processed_state TEXT NOT NULL DEFAULT 'pending',
              created_at      INTEGER NOT NULL
            );
            CREATE TABLE memories (
              seq           INTEGER PRIMARY KEY,
              id            TEXT NOT NULL UNIQUE,
              project_id    TEXT NOT NULL,
              scope_branch  TEXT NOT NULL DEFAULT '*',
              layer         TEXT NOT NULL,
              kind          TEXT NOT NULL,
              status        TEXT NOT NULL DEFAULT 'active',
              pinned        INTEGER NOT NULL DEFAULT 0,
              drift_status  TEXT NOT NULL DEFAULT 'ok',
              importance    INTEGER NOT NULL DEFAULT 3,
              confidence    REAL NOT NULL DEFAULT 0.85,
              title         TEXT NOT NULL,
              summary       TEXT NOT NULL,
              why_context   TEXT NOT NULL DEFAULT '',
              body          TEXT NOT NULL DEFAULT '',
              paths_json    TEXT NOT NULL DEFAULT '[]',
              symbols_json  TEXT NOT NULL DEFAULT '[]',
              tags_json     TEXT NOT NULL DEFAULT '[]',
              base_sha      TEXT,
              verified_sha  TEXT,
              supersedes_id TEXT,
              content_hash  TEXT NOT NULL,
              fts_tokens    TEXT NOT NULL,
              created_at    INTEGER NOT NULL,
              updated_at    INTEGER NOT NULL,
              verified_at   INTEGER NOT NULL DEFAULT 0,
              UNIQUE(project_id, scope_branch, content_hash)
            );
            CREATE TABLE memory_hits (
              memory_id   TEXT PRIMARY KEY REFERENCES memories(id) ON DELETE CASCADE,
              hit_count   INTEGER NOT NULL DEFAULT 0,
              last_hit_at INTEGER NOT NULL DEFAULT 0
            );
            CREATE VIEW memories_active_v AS
              SELECT seq AS rowid, fts_tokens, title, summary FROM memories WHERE status = 'active';
            CREATE VIRTUAL TABLE memories_fts USING fts5(
              fts_tokens, title, summary,
              content = 'memories_active_v',
              content_rowid = 'rowid',
              tokenize = "unicode61 tokenchars '_'"
            );
            CREATE TRIGGER trg_mem_ai AFTER INSERT ON memories WHEN NEW.status = 'active' BEGIN
              INSERT INTO memories_fts(rowid, fts_tokens, title, summary) VALUES (NEW.seq, NEW.fts_tokens, NEW.title, NEW.summary);
            END;
            CREATE TRIGGER trg_mem_ad AFTER DELETE ON memories WHEN OLD.status = 'active' BEGIN
              INSERT INTO memories_fts(memories_fts, rowid, fts_tokens, title, summary) VALUES ('delete', OLD.seq, OLD.fts_tokens, OLD.summary);
            END;
            CREATE TRIGGER trg_mem_au AFTER UPDATE OF status, fts_tokens, title, summary ON memories BEGIN
              INSERT INTO memories_fts(memories_fts, rowid, fts_tokens, title, summary) SELECT 'delete', OLD.seq, OLD.fts_tokens, OLD.summary WHERE OLD.status = 'active';
              INSERT INTO memories_fts(rowid, fts_tokens, title, summary) SELECT NEW.seq, NEW.fts_tokens, NEW.title, NEW.summary WHERE NEW.status = 'active';
            END;
            CREATE TRIGGER trg_mem_pin_u BEFORE UPDATE ON memories WHEN OLD.pinned = 1 BEGIN
              SELECT RAISE(ABORT, 'ERR_PINNED_IMMUTABLE: modify via ag_memory_cli.py in user terminal');
            END;
            CREATE TRIGGER trg_mem_pin_d BEFORE DELETE ON memories WHEN OLD.pinned = 1 BEGIN
              SELECT RAISE(ABORT, 'ERR_PINNED_IMMUTABLE: unpin via ag_memory_cli.py first');
            END;

            INSERT INTO memories(id, project_id, scope_branch, layer, kind, status, pinned, importance, confidence, title, summary, why_context, paths_json, symbols_json, tags_json, content_hash, fts_tokens, created_at, updated_at)
            VALUES
              ('M-pin000000001', '{pid}', '*', 'L2_SEMANTIC', 'decision', 'active', 1, 5, 1.0,
               'Pinned Redline Rule', 'Never execute raw SQL outside transactions', 'Data safety invariant',
               '["src/db.py"]', '["execute_tx"]', '["redline","安全"]', 'hash_pin_1', 'pinned redline', {now - 1000}, {now - 1000}),
              ('M-norm00000002', '{pid}', '*', 'L2_SEMANTIC', 'gotcha', 'active', 0, 4, 0.9,
               'Boot 2.7 Circular Bean', 'Spring Boot 2.7 prohibits circular dependencies by default', 'Upgrade gotcha',
               '["pom.xml"]', '[]', '["spring","circular"]', 'hash_norm_2', 'boot circular', {now - 500}, {now - 500});
            INSERT INTO memory_hits(memory_id, hit_count, last_hit_at) VALUES ('M-pin000000001', 3, {now - 100});
            INSERT INTO wal_events(project_id, conversation_id, scope_branch, event_type, tool_name, target_paths, payload_json, processed_state, created_at)
            VALUES
              ('{pid}', 'conv-mig-1', 'main', 'user_why', 'edit_file', '["src/service.py"]', '{{"why":"Fix timeout retry"}}', 'pending', {now - 200}),
              ('{pid}', 'conv-mig-1', 'main', 'file_edit', 'edit_file', '["src/service.py"]', '{{"file":"src/service.py","edits":2}}', 'pending', {now - 180});
            PRAGMA user_version = 0;
            """
        )
        pcon.commit()
    finally:
        pcon.close()

    return reg_path, proj_path, pid


class TestMigrations(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_allow_tmp = os.environ.get("AG_MEMORY_ALLOW_TMP_WORKSPACE")
        os.environ["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = "1"

    def tearDown(self) -> None:
        if self._orig_allow_tmp is None:
            os.environ.pop("AG_MEMORY_ALLOW_TMP_WORKSPACE", None)
        else:
            os.environ["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = self._orig_allow_tmp

    @unittest.skipUnless(
        os.path.isdir(_LIVE_DATA_DIR) and os.path.isfile(os.path.join(_LIVE_DATA_DIR, "registry.db")),
        "Live ~/.local/share/ag-memory directory not present",
    )
    def test_migrate_cloned_live_dbs(self) -> None:
        gc_gate = _load_gc_gate_module()
        with tempfile.TemporaryDirectory() as tmp:
            proj_dbs = _clone_live_data_dir(tmp)
            reg_path = os.path.join(tmp, "registry.db")

            # Count rows before migration
            rcon = sqlite3.connect(reg_path)
            try:
                pre_projects = rcon.execute("SELECT COUNT(*) FROM projects").fetchone()[0]
            finally:
                rcon.close()
            pre_counts: dict[str, tuple[int, int, int]] = {}
            for dbp in proj_dbs:
                pcon = sqlite3.connect(dbp)
                try:
                    m_cnt = pcon.execute("SELECT COUNT(*) FROM memories").fetchone()[0]
                    w_cnt = pcon.execute("SELECT COUNT(*) FROM wal_events").fetchone()[0]
                    h_cnt = pcon.execute("SELECT COUNT(*) FROM memory_hits").fetchone()[0]
                    pre_counts[dbp] = (m_cnt, w_cnt, h_cnt)
                finally:
                    pcon.close()

            res = migrate_all(tmp)
            self.assertFalse(res["dry_run"])
            self.assertEqual(res["target_version"], SCHEMA_VERSION)
            bdir = res.get("backup_dir")
            if bdir:
                self.assertTrue(os.path.basename(bdir).startswith(f"pre-migrate-v{SCHEMA_VERSION}-"))
                self.assertTrue(os.path.isdir(bdir))
                listed = gc_gate._list_db_backup_dirs(os.path.join(tmp, "backups"))
                self.assertNotIn(bdir, listed)

            # Verify registry post-migration
            rcon2 = sqlite3.connect(reg_path)
            try:
                self.assertEqual(rcon2.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
                self.assertEqual(rcon2.execute("PRAGMA integrity_check").fetchone()[0].lower(), "ok")
                self.assertEqual(rcon2.execute("SELECT COUNT(*) FROM projects").fetchone()[0], pre_projects)
            finally:
                rcon2.close()

            # Verify every project DB post-migration
            for dbp in proj_dbs:
                pcon2 = sqlite3.connect(dbp)
                try:
                    self.assertEqual(pcon2.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
                    self.assertEqual(pcon2.execute("PRAGMA integrity_check").fetchone()[0].lower(), "ok")
                    pcon2.execute("INSERT INTO memories_fts(memories_fts, rank) VALUES('integrity-check', 1)")
                    pcon2.execute("INSERT INTO wal_staging_fts(wal_staging_fts, rank) VALUES('integrity-check', 1)")
                    m_cnt = pcon2.execute("SELECT COUNT(*) FROM memories").fetchone()[0]
                    w_cnt = pcon2.execute("SELECT COUNT(*) FROM wal_events").fetchone()[0]
                    h_cnt = pcon2.execute("SELECT COUNT(*) FROM memory_hits").fetchone()[0]
                    self.assertEqual((m_cnt, w_cnt, h_cnt), pre_counts[dbp])
                finally:
                    pcon2.close()

            # Idempotency check
            res2 = migrate_all(tmp)
            for item in res2["results"]:
                self.assertEqual(item["status"], "already_current")

    def test_migrate_synthetic_v2_with_pinned_and_pending_wal(self) -> None:
        gc_gate = _load_gc_gate_module()
        with tempfile.TemporaryDirectory() as tmp:
            reg_path, proj_path, pid = _create_synthetic_v2_env(tmp)

            # Opening pre-v3 DB without allow_migrate=True must raise SchemaMigrationRequiredError
            with self.assertRaises(SchemaMigrationRequiredError):
                open_registry_ro(tmp)
            with self.assertRaises(SchemaMigrationRequiredError):
                open_proj_ro(proj_path)

            res = migrate_all(tmp)
            bdir = res["backup_dir"]
            self.assertIsNotNone(bdir)
            self.assertTrue(os.path.basename(str(bdir)).startswith(f"pre-migrate-v{SCHEMA_VERSION}-"))
            self.assertNotIn(str(bdir), gc_gate._list_db_backup_dirs(os.path.join(tmp, "backups")))

            rcon = sqlite3.connect(reg_path)
            try:
                self.assertEqual(rcon.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
                prow = rcon.execute(
                    "SELECT pending_wal_count, oldest_pending_at FROM projects WHERE project_id = ?",
                    (pid,),
                ).fetchone()
                self.assertEqual(prow[0], 2)
                self.assertGreater(prow[1], 0)
            finally:
                rcon.close()

            pcon = sqlite3.connect(proj_path)
            pcon.row_factory = sqlite3.Row
            try:
                self.assertEqual(pcon.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
                self.assertEqual(pcon.execute("PRAGMA integrity_check").fetchone()[0].lower(), "ok")
                pcon.execute("INSERT INTO memories_fts(memories_fts, rank) VALUES('integrity-check', 1)")
                pcon.execute("INSERT INTO wal_staging_fts(wal_staging_fts, rank) VALUES('integrity-check', 1)")

                pin_row = pcon.execute("SELECT core_tokens, detail_tokens FROM memories WHERE id = 'M-pin000000001'").fetchone()
                self.assertTrue(bool(pin_row["core_tokens"].strip()))

                ep_cnt = pcon.execute("SELECT COUNT(*) FROM wal_episodes WHERE conversation_id = 'conv-mig-1'").fetchone()[0]
                self.assertEqual(ep_cnt, 1)

                # Trigger must still block UPDATE and DELETE on pinned=1
                with self.assertRaises(sqlite3.DatabaseError) as ctx_u:
                    pcon.execute("UPDATE memories SET title = 'tampered' WHERE id = 'M-pin000000001'")
                self.assertIn("ERR_PINNED_IMMUTABLE", str(ctx_u.exception))

                with self.assertRaises(sqlite3.DatabaseError) as ctx_d:
                    pcon.execute("DELETE FROM memories WHERE id = 'M-pin000000001'")
                self.assertIn("ERR_PINNED_IMMUTABLE", str(ctx_d.exception))
            finally:
                pcon.close()

            # Second run must be idempotent
            res2 = migrate_all(tmp)
            self.assertTrue(all(r["status"] == "already_current" for r in res2["results"]))

    def test_incompatible_schema_version_99_and_hook_fail_open(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reg_con = open_registry_rw(tmp)
            reg_con.close()
            proj_db = os.path.join(tmp, "projects", "demo-git_demo1234.db")
            pcon = open_proj_rw(proj_db)
            pcon.close()

            for dbp in (os.path.join(tmp, "registry.db"), proj_db):
                raw = sqlite3.connect(dbp)
                raw.execute("PRAGMA user_version = 99;")
                raw.commit()
                raw.close()

            with self.assertRaises(IncompatibleSchemaError):
                open_registry_ro(tmp)
            with self.assertRaises(IncompatibleSchemaError):
                open_registry_rw(tmp)
            with self.assertRaises(IncompatibleSchemaError):
                open_proj_ro(proj_db)
            with self.assertRaises(IncompatibleSchemaError):
                open_proj_rw(proj_db)

            # Hook subprocess must fail open with {}
            env = dict(os.environ)
            env["AG_MEMORY_DIR"] = tmp
            env["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = "1"
            repo_dir = os.path.join(tmp, "repo")
            os.makedirs(repo_dir, exist_ok=True)
            for mode in ("session-start", "pre-invocation"):
                payload = json.dumps(
                    {
                        "conversationId": "conv-v99",
                        "invocationNum": 0,
                        "lastUserInput": "hello",
                        "workspacePaths": [repo_dir],
                    }
                )
                proc = subprocess.run(
                    [sys.executable, "-B", os.path.join(_BIN_DIR, "ag_memory_hook.py"), mode],
                    input=payload,
                    text=True,
                    capture_output=True,
                    env=env,
                    timeout=5,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(json.loads(proc.stdout.strip()), {})

    def test_rollback_restores_v2_after_removing_wal_shm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reg_path, proj_path, _ = _create_synthetic_v2_env(tmp)
            res = migrate_all(tmp)
            bdir = str(res["backup_dir"])
            self.assertTrue(os.path.isdir(bdir))

            # Open v3 DB and create uncommitted/active WAL activity
            con = open_proj_rw(proj_path)
            con.execute("BEGIN IMMEDIATE;")
            con.execute("UPDATE memories SET summary = 'v3 updated summary' WHERE id = 'M-norm00000002'")
            con.execute("COMMIT;")
            con.close()

            # Simulate rollback: archive/remove stale -wal and -shm before restoring backup files
            stale_dir = os.path.join(tmp, "stale_wal_archive")
            os.makedirs(stale_dir, exist_ok=True)
            for db_target in (reg_path, proj_path):
                for suffix in ("-wal", "-shm"):
                    sidecar = db_target + suffix
                    if os.path.exists(sidecar):
                        os.replace(sidecar, os.path.join(stale_dir, os.path.basename(sidecar)))

            shutil.copy2(os.path.join(bdir, os.path.basename(reg_path)), reg_path)
            shutil.copy2(os.path.join(bdir, os.path.basename(proj_path)), proj_path)

            for restored in (reg_path, proj_path):
                r = sqlite3.connect(restored)
                try:
                    self.assertEqual(r.execute("PRAGMA user_version").fetchone()[0], 0)
                    self.assertEqual(r.execute("PRAGMA integrity_check").fetchone()[0].lower(), "ok")
                finally:
                    r.close()

    def test_migrate_dry_run_on_readonly_data_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _create_synthetic_v2_env(tmp)
            migrate_all(tmp)
            proj_dir = os.path.join(tmp, "projects")
            os.chmod(proj_dir, 0o500)
            os.chmod(tmp, 0o500)
            try:
                res = migrate_all(tmp, dry_run=True)
                self.assertTrue(res["dry_run"])
                self.assertEqual(res["target_version"], SCHEMA_VERSION)
                self.assertGreaterEqual(len(res["plan"]), 2)
                for item in res["plan"]:
                    self.assertEqual(item["action"], "noop")
            finally:
                os.chmod(tmp, 0o700)
                os.chmod(proj_dir, 0o700)


if __name__ == "__main__":
    unittest.main()
