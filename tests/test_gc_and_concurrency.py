"""Tests for GC flock overlap guard, dual watermark, failure backoff, 4-batch project pinning, and lock-free commit_batch."""

from __future__ import annotations

import fcntl
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parent.parent
_LIB_DIR = str(_REPO_ROOT / "lib")
_BIN_DIR = str(_REPO_ROOT / "bin")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from ag_memory import ops
from ag_memory.config import load_config, save_config
from ag_memory.db import open_proj_rw, open_registry_rw, sync_project_pending_stats


def _init_git_repo(repo_dir: str) -> None:
    os.makedirs(os.path.join(repo_dir, "src"), exist_ok=True)
    with open(os.path.join(repo_dir, "src", "main.py"), "w", encoding="utf-8") as fh:
        fh.write("def run():\n    return 42\n")
    subprocess.run(["git", "init", "-b", "main", repo_dir], check=True, capture_output=True)
    subprocess.run(["git", "-C", repo_dir, "config", "user.email", "test@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", repo_dir, "config", "user.name", "Test"], check=True, capture_output=True)
    subprocess.run(["git", "-C", repo_dir, "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", repo_dir, "commit", "-m", "init"], check=True, capture_output=True)


def _seed_pending_wal(data_dir: str, repo_dir: str, count: int, created_at: int, *, conv_prefix: str = "conv") -> tuple[str, str]:
    ctx, dbp = ops.resolve_project_for_op(data_dir, workspace_path=repo_dir, create=True)
    con = open_proj_rw(dbp)
    try:
        con.execute("BEGIN IMMEDIATE;")
        for idx in range(count):
            con.execute(
                """
                INSERT INTO wal_events(project_id, conversation_id, scope_branch, event_type, tool_name, target_paths, payload_json, processed_state, created_at)
                VALUES (?, ?, ?, 'file_edit', 'edit_file', '["src/main.py"]', ?, 'pending', ?)
                """,
                (
                    ctx.project_id,
                    f"{conv_prefix}-{idx}",
                    ctx.branch,
                    json.dumps({"file": "src/main.py", "edits": idx + 1}),
                    created_at + idx,
                ),
            )
        sync_project_pending_stats(data_dir, con, ctx.project_id)
        con.execute("COMMIT;")
    finally:
        con.close()
    # sync_project_pending_stats opened a separate connection before COMMIT above; sync once more after commit
    con2 = open_proj_rw(dbp)
    try:
        sync_project_pending_stats(data_dir, con2, ctx.project_id)
    finally:
        con2.close()
    return ctx.project_id, dbp


def _run_gc_gate(data_dir: str, worker_cmd: list[str]) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["AG_MEMORY_DIR"] = data_dir
    env["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = "1"
    return subprocess.run(
        [sys.executable, "-B", os.path.join(_BIN_DIR, "ag_memory_gc_gate.py"), *worker_cmd],
        text=True,
        capture_output=True,
        env=env,
        timeout=10,
        check=False,
    )


class TestGcAndConcurrency(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_allow_tmp = os.environ.get("AG_MEMORY_ALLOW_TMP_WORKSPACE")
        os.environ["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = "1"

    def tearDown(self) -> None:
        if self._orig_allow_tmp is None:
            os.environ.pop("AG_MEMORY_ALLOW_TMP_WORKSPACE", None)
        else:
            os.environ["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = self._orig_allow_tmp

    def test_flock_overlap_guard_blocks_concurrent_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            _seed_pending_wal(data_dir, repo_dir, count=30, created_at=int(time.time()) - 100)

            lock_path = os.path.join(data_dir, "gc_gate.lock")
            marker = os.path.join(tmp, "worker_ran.flag")

            with open(lock_path, "a+", encoding="utf-8") as fh:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    proc = _run_gc_gate(
                        data_dir,
                        [sys.executable, "-c", f"open({marker!r}, 'w').write('ran')"],
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertFalse(os.path.exists(marker), "GC worker must not run while gc_gate.lock is held")
                finally:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def test_dual_watermark_triggers_on_count_or_age_and_idles_otherwise(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            now = int(time.time())

            # Case 1: below count (<25) and below age (<6h) -> idle
            d1 = os.path.join(tmp, "d1")
            r1 = os.path.join(tmp, "r1")
            _init_git_repo(r1)
            _seed_pending_wal(d1, r1, count=5, created_at=now - 60)
            m1 = os.path.join(tmp, "m1.flag")
            p1 = _run_gc_gate(d1, [sys.executable, "-c", f"open({m1!r}, 'w').write('ran')"])
            self.assertEqual(p1.returncode, 0, p1.stderr)
            self.assertFalse(os.path.exists(m1), "Gate must stay idle when count < 25 and age < 6h")

            # Case 2: count >= 25 triggers even when fresh
            d2 = os.path.join(tmp, "d2")
            r2 = os.path.join(tmp, "r2")
            _init_git_repo(r2)
            _seed_pending_wal(d2, r2, count=25, created_at=now - 60)
            m2 = os.path.join(tmp, "m2.flag")
            p2 = _run_gc_gate(d2, [sys.executable, "-c", f"open({m2!r}, 'w').write('ran')"])
            self.assertEqual(p2.returncode, 0, p2.stderr)
            self.assertTrue(os.path.exists(m2), "Gate must trigger when pending_wal_count >= 25")

            # Case 3: age >= 6h triggers even with count == 1
            d3 = os.path.join(tmp, "d3")
            r3 = os.path.join(tmp, "r3")
            _init_git_repo(r3)
            _seed_pending_wal(d3, r3, count=1, created_at=now - (6 * 3600 + 30))
            m3 = os.path.join(tmp, "m3.flag")
            p3 = _run_gc_gate(d3, [sys.executable, "-c", f"open({m3!r}, 'w').write('ran')"])
            self.assertEqual(p3.returncode, 0, p3.stderr)
            self.assertTrue(os.path.exists(m3), "Gate must trigger when oldest_pending_at >= 6h")

    def test_failure_backoff_sets_next_retry_at_and_suppresses_immediate_retry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            now = int(time.time())
            _seed_pending_wal(data_dir, repo_dir, count=26, created_at=now - 120)

            cfg = load_config(data_dir)
            cfg["gc"]["spawn_guard_sec"] = 60
            save_config(data_dir, cfg)

            # First run fails (exit 1) -> sets backoff next_retry_at
            p_fail = _run_gc_gate(data_dir, [sys.executable, "-c", "import sys; sys.exit(1)"])
            self.assertNotEqual(p_fail.returncode, 0)

            hb_path = os.path.join(data_dir, "gc_heartbeat.json")
            self.assertTrue(os.path.isfile(hb_path))
            with open(hb_path, "r", encoding="utf-8") as fh:
                hb = json.load(fh)
            self.assertGreater(int(hb.get("next_retry_at") or 0), now)

            # Second immediate run must skip spawning due to backoff
            marker = os.path.join(tmp, "should_not_run.flag")
            p_skip = _run_gc_gate(data_dir, [sys.executable, "-c", f"open({marker!r}, 'w').write('ran')"])
            self.assertEqual(p_skip.returncode, 0, p_skip.stderr)
            self.assertFalse(os.path.exists(marker), "Gate must suppress spawn while inside backoff window")

    def test_4_batch_pinning_and_cross_project_fairness_no_ping_pong(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_a = os.path.join(tmp, "repo_a")
            repo_b = os.path.join(tmp, "repo_b")
            _init_git_repo(repo_a)
            _init_git_repo(repo_b)
            now = int(time.time())

            pid_a, _ = _seed_pending_wal(data_dir, repo_a, count=45, created_at=now - 500, conv_prefix="convA")
            pid_b, _ = _seed_pending_wal(data_dir, repo_b, count=45, created_at=now - 400, conv_prefix="convB")

            reg = open_registry_rw(data_dir)
            try:
                reg.execute("BEGIN IMMEDIATE;")
                reg.execute("UPDATE projects SET last_gc_at = 0 WHERE project_id = ?", (pid_a,))
                reg.execute("UPDATE projects SET last_gc_at = 100 WHERE project_id = ?", (pid_b,))
                reg.execute("COMMIT;")
            finally:
                reg.close()

            # First batch (unpinned) selects Project A (lowest last_gc_at)
            b1 = ops.prepare_batch(data_dir, limit=10)
            self.assertEqual(b1["project_id"], pid_a)
            ops.commit_batch(data_dir, lease_id=b1["lease_id"], upserts=[])

            # Pin remaining batches (up to 4 total) on Project A via project_id
            for _ in range(3):
                bx = ops.prepare_batch(data_dir, project_id=pid_a, limit=10)
                self.assertEqual(bx["project_id"], pid_a)
                ops.commit_batch(data_dir, lease_id=bx["lease_id"], upserts=[])

            # Mark GC complete for Project A (updates last_gc_at = now > 100)
            ops.tier0_sweep(data_dir, repo_a, mark_gc_complete=True)

            # Next unpinned prepare_batch must pick Project B (fairness, no ping-pong back to A)
            b_next = ops.prepare_batch(data_dir, limit=10)
            self.assertEqual(b_next["project_id"], pid_b)

    def test_commit_batch_runs_zero_git_subprocesses_inside_transaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            _seed_pending_wal(data_dir, repo_dir, count=2, created_at=int(time.time()) - 60)

            batch = ops.prepare_batch(data_dir, workspace_path=repo_dir, limit=10)
            lease_id = batch["lease_id"]
            self.assertIsNotNone(lease_id)

            from ag_memory import gc_ops

            opened_cons: list[sqlite3.Connection] = []
            orig_open_proj_rw = gc_ops.open_proj_rw
            orig_subproc_run = subprocess.run
            in_tx_violations: list[list[str]] = []

            def _wrapped_open(*args, **kwargs):
                con = orig_open_proj_rw(*args, **kwargs)
                opened_cons.append(con)
                return con

            def _wrapped_run(cmd, *args, **kwargs):
                for con in opened_cons:
                    try:
                        if con.in_transaction:
                            in_tx_violations.append(list(cmd) if isinstance(cmd, (list, tuple)) else [str(cmd)])
                    except sqlite3.ProgrammingError:
                        pass
                return orig_subproc_run(cmd, *args, **kwargs)

            with mock.patch.object(gc_ops, "open_proj_rw", side_effect=_wrapped_open), mock.patch(
                "subprocess.run", side_effect=_wrapped_run
            ):
                ops.commit_batch(
                    data_dir,
                    lease_id=lease_id,
                    upserts=[
                        {
                            "kind": "episode",
                            "layer": "L1_EPISODIC",
                            "title": "Lock-free commit_batch check",
                            "summary": "Verify git subprocesses never run inside BEGIN IMMEDIATE",
                            "why_context": "Prevent SQLite writer lock contention",
                            "paths": ["src/main.py"],
                            "tags": ["sqlite", "tx"],
                        }
                    ],
                )

            self.assertEqual(in_tx_violations, [], f"Git/subprocess ran inside active SQLite transaction: {in_tx_violations}")

    def test_commit_batch_archive_id_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo)
            now = int(time.time())
            _seed_pending_wal(data_dir, repo, 2, now - 60, conv_prefix="arch")

            pinned_mem = ops.record_memory(
                data_dir=data_dir,
                workspace_path=repo,
                kind="convention",
                title="Pinned convention",
                summary="Must remain pinned and immutable",
                why_context="Guardrail test",
                paths=["src/main.py"],
            )
            _, dbp = ops.resolve_project_for_op(data_dir, workspace_path=repo, create=False)
            pcon = open_proj_rw(dbp)
            try:
                pcon.execute("UPDATE memories SET pinned = 1 WHERE id = ?", (pinned_mem["id"],))
                pcon.commit()
            finally:
                pcon.close()
            unpinned_mem = ops.record_memory(
                data_dir=data_dir,
                workspace_path=repo,
                kind="episode",
                title="Old episode to retire",
                summary="Can be archived by commit_batch",
                why_context="Archive happy path test",
                paths=["src/main.py"],
            )

            batch = ops.prepare_batch(data_dir, workspace_path=repo, limit=10)
            lease_id = batch["lease_id"]
            self.assertIsNotNone(lease_id)

            for bad_id in ("1", "WAL-1"):
                with self.assertRaises(ValueError) as cm:
                    ops.commit_batch(data_dir, lease_id=lease_id, upserts=[], archive_ids=[bad_id])
                msg = str(cm.exception)
                self.assertIn("archive_id invalid or pinned=1", msg)
                self.assertIn("WAL", msg)
                self.assertIn("M-*", msg)

            with self.assertRaises(ValueError) as cm:
                ops.commit_batch(data_dir, lease_id=lease_id, upserts=[], archive_ids=["M-deadbeef0000"])
            msg = str(cm.exception)
            self.assertIn("archive_id invalid or pinned=1", msg)
            self.assertIn("not found in this project", msg)

            with self.assertRaises(ValueError) as cm:
                ops.commit_batch(data_dir, lease_id=lease_id, upserts=[], archive_ids=[pinned_mem["id"]])
            msg = str(cm.exception)
            self.assertIn("archive_id invalid or pinned=1", msg)
            self.assertIn("immutable", msg)
            self.assertIn("conflict", msg)

            res = ops.commit_batch(data_dir, lease_id=lease_id, upserts=[], archive_ids=[unpinned_mem["id"]])
            self.assertEqual(res["archived_count"], 1)
            self.assertGreaterEqual(res["distilled_wal_count"], 2)

    def test_mcp_gc_ops_schema_and_action_diagnostics(self) -> None:
        if _BIN_DIR not in sys.path:
            sys.path.insert(0, _BIN_DIR)
        import ag_memory_mcp

        tool_names = {t["name"] for t in ag_memory_mcp._TOOLS}
        self.assertEqual(tool_names, {"search", "get", "record", "inspect", "mutate", "gc_ops"})
        gc_tool = next(t for t in ag_memory_mcp._TOOLS if t["name"] == "gc_ops")
        schema = gc_tool["inputSchema"]
        self.assertIn("action", schema.get("required", []))
        props = schema["properties"]
        for key in ("action", "lease_id", "upserts", "archive_ids"):
            self.assertTrue(props[key].get("description"), f"missing description for gc_ops.{key}")
        self.assertIn("M-*", props["archive_ids"]["description"])
        self.assertIn("WAL", props["archive_ids"]["description"])

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            with self.assertRaises(ValueError) as cm_empty:
                ag_memory_mcp._tool_gc_ops(data_dir, {})
            self.assertIn("action is required", str(cm_empty.exception))
            self.assertIn("commit_batch", str(cm_empty.exception))

            with self.assertRaises(ValueError) as cm_bad:
                ag_memory_mcp._tool_gc_ops(data_dir, {"action": "bogus"})
            self.assertIn("Unknown gc_ops action", str(cm_bad.exception))
            self.assertIn("commit_batch", str(cm_bad.exception))


if __name__ == "__main__":
    unittest.main()
