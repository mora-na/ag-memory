"""Tests for turn-scoped WAL dedup, atomic user_why flush, transcript step_idx, staging FTS, and split-batch recompute."""

from __future__ import annotations

import concurrent.futures
import importlib.util
import json
import os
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

from ag_memory import ops
from ag_memory.db import (
    find_project_db_by_id,
    open_proj_ro,
    open_proj_rw,
    open_registry_rw,
    recompute_wal_episode,
)
from ag_memory.git_ctx import resolve_workspace
from ag_memory.recall import search_recent_staging


def _load_hook_module():
    spec = importlib.util.spec_from_file_location("ag_memory_hook", os.path.join(_BIN_DIR, "ag_memory_hook.py"))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _init_git_repo(repo_dir: str) -> None:
    os.makedirs(os.path.join(repo_dir, "src"), exist_ok=True)
    with open(os.path.join(repo_dir, "src", "app.py"), "w", encoding="utf-8") as fh:
        fh.write("def main():\n    return 1\n")
    subprocess.run(["git", "init", "-b", "main", repo_dir], check=True, capture_output=True)
    subprocess.run(["git", "-C", repo_dir, "config", "user.email", "test@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", repo_dir, "config", "user.name", "Test"], check=True, capture_output=True)
    subprocess.run(["git", "-C", repo_dir, "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", repo_dir, "commit", "-m", "init"], check=True, capture_output=True)


def _run_hook(data_dir: str, mode: str, payload: dict) -> dict:
    env = dict(os.environ)
    env["AG_MEMORY_DIR"] = data_dir
    env["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = "1"
    proc = subprocess.run(
        [sys.executable, "-B", os.path.join(_BIN_DIR, "ag_memory_hook.py"), mode],
        input=json.dumps(payload, ensure_ascii=False),
        text=True,
        capture_output=True,
        env=env,
        timeout=5,
        check=False,
    )
    assert proc.returncode == 0, f"hook {mode} failed: {proc.stderr}"
    return json.loads(proc.stdout.strip() or "{}")


class TestWalAndStaging(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_allow_tmp = os.environ.get("AG_MEMORY_ALLOW_TMP_WORKSPACE")
        os.environ["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = "1"

    def tearDown(self) -> None:
        if self._orig_allow_tmp is None:
            os.environ.pop("AG_MEMORY_ALLOW_TMP_WORKSPACE", None)
        else:
            os.environ["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = self._orig_allow_tmp

    def test_5_turns_repeated_edits_cmd_fail_turn_stop_reduction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            open_registry_rw(data_dir).close()

            transcript_path = os.path.join(tmp, "transcript.jsonl")
            with open(transcript_path, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"step_index": 10, "exit_code": 1, "content": "Command exited with code 1"}) + "\n")

            conv_id = "conv-dedup-5turns"
            _run_hook(
                data_dir,
                "pre-invocation",
                {
                    "conversationId": conv_id,
                    "invocationNum": 0,
                    "lastUserInput": "Refactor app module and verify unit tests",
                    "workspacePaths": [repo_dir],
                },
            )

            app_file = os.path.join(repo_dir, "src", "app.py")
            for turn in range(5):
                _run_hook(
                    data_dir,
                    "post-tool-use",
                    {
                        "conversationId": conv_id,
                        "workspacePaths": [repo_dir],
                        "toolCall": {"name": "edit_file", "args": {"Path": app_file}},
                    },
                )
                if turn < 3:
                    _run_hook(
                        data_dir,
                        "post-tool-use",
                        {
                            "conversationId": conv_id,
                            "workspacePaths": [repo_dir],
                            "transcriptPath": transcript_path,
                            "stepIdx": 10,
                            "toolCall": {"name": "run_command", "args": {"CommandLine": "python3 -m unittest"}},
                        },
                    )
                _run_hook(
                    data_dir,
                    "stop",
                    {
                        "conversationId": conv_id,
                        "workspacePaths": [repo_dir],
                    },
                )

            ctx = resolve_workspace(repo_dir, repo_dir)
            assert ctx is not None
            dbp = find_project_db_by_id(data_dir, ctx.project_id)
            assert dbp is not None
            con = open_proj_ro(dbp)
            assert con is not None
            try:
                wal_cnt = con.execute("SELECT COUNT(*) FROM wal_events WHERE project_id = ?", (ctx.project_id,)).fetchone()[0]
                # Naive capture = 5 file_edit + 3 cmd_fail + 5 turn_stop + 1 user_why = 14 rows; v3 coalesces to <= 4 rows (>=71% reduction)
                self.assertLessEqual(wal_cnt, 4, f"Expected <= 4 coalesced WAL rows, got {wal_cnt}")
            finally:
                con.close()

    def test_concurrent_user_why_atomic_flush_emits_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            open_registry_rw(data_dir).close()

            conv_id = "conv-atomic-why"
            _run_hook(
                data_dir,
                "pre-invocation",
                {
                    "conversationId": conv_id,
                    "invocationNum": 0,
                    "lastUserInput": "Investigate atomic user_why flush under concurrency",
                    "workspacePaths": [repo_dir],
                },
            )

            f1 = os.path.join(repo_dir, "src", "app.py")
            f2 = os.path.join(repo_dir, "src", "other.py")
            with open(f2, "w", encoding="utf-8") as fh:
                fh.write("x = 1\n")

            def _fire(path: str) -> dict:
                return _run_hook(
                    data_dir,
                    "post-tool-use",
                    {
                        "conversationId": conv_id,
                        "workspacePaths": [repo_dir],
                        "toolCall": {"name": "edit_file", "args": {"Path": path}},
                    },
                )

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                futs = [pool.submit(_fire, f1), pool.submit(_fire, f2)]
                for fut in futs:
                    fut.result()

            ctx = resolve_workspace(repo_dir, repo_dir)
            assert ctx is not None
            dbp = find_project_db_by_id(data_dir, ctx.project_id)
            assert dbp is not None
            con = open_proj_ro(dbp)
            assert con is not None
            try:
                why_cnt = con.execute(
                    "SELECT COUNT(*) FROM wal_events WHERE project_id = ? AND event_type = 'user_why'",
                    (ctx.project_id,),
                ).fetchone()[0]
                self.assertEqual(why_cnt, 1)
            finally:
                con.close()

    def test_read_cmd_exit_from_transcript_step_idx_mismatch(self) -> None:
        hook_mod = _load_hook_module()
        with tempfile.TemporaryDirectory() as tmp:
            tp = os.path.join(tmp, "transcript.jsonl")
            with open(tp, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"step_index": 5, "exit_code": 2, "content": "Command exited with code 2"}) + "\n")

            self.assertEqual(hook_mod._read_cmd_exit_from_transcript(tp, step_idx=5), "Command exited with code 2")
            self.assertIsNone(hook_mod._read_cmd_exit_from_transcript(tp, step_idx=6))

    def test_search_recent_staging_recalls_beyond_120_newer_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            ctx, dbp = ops.resolve_project_for_op(data_dir, workspace_path=repo_dir, create=True)
            con = open_proj_rw(dbp)
            now = int(time.time())
            try:
                con.execute("BEGIN IMMEDIATE;")
                con.execute(
                    """
                    INSERT INTO wal_events(project_id, conversation_id, scope_branch, event_type, tool_name, target_paths, payload_json, processed_state, created_at)
                    VALUES (?, 'conv-early-target', ?, 'user_why', 'edit_file', '["src/kafka.py"]', ?, 'pending', ?)
                    """,
                    (
                        ctx.project_id,
                        ctx.branch,
                        json.dumps({"why": "Fix kafka_consumer_rebalance_gotcha offset commit race"}),
                        now - 7200,
                    ),
                )
                recompute_wal_episode(con, ctx.project_id, "conv-early-target", bump_edit_seq=True)

                for idx in range(125):
                    cid = f"conv-noise-{idx:03d}"
                    con.execute(
                        """
                        INSERT INTO wal_events(project_id, conversation_id, scope_branch, event_type, tool_name, target_paths, payload_json, processed_state, created_at)
                        VALUES (?, ?, ?, 'file_edit', 'edit_file', '["src/other.py"]', ?, 'pending', ?)
                        """,
                        (
                            ctx.project_id,
                            cid,
                            ctx.branch,
                            json.dumps({"file": f"src/mod_{idx}.py", "edits": 1}),
                            now - 100 + idx,
                        ),
                    )
                    recompute_wal_episode(con, ctx.project_id, cid, bump_edit_seq=True)
                con.execute("COMMIT;")
            finally:
                con.close()

            con_ro = open_proj_ro(dbp)
            assert con_ro is not None
            try:
                hits = search_recent_staging(
                    con_ro,
                    ctx.project_id,
                    ctx.branch,
                    query="kafka_consumer_rebalance_gotcha",
                    limit=3,
                )
                self.assertTrue(hits, "Early staging episode must still be recalled beyond 120 newer rows")
                self.assertTrue(any("kafka_consumer_rebalance_gotcha" in (h.get("summary") or "") for h in hits))
            finally:
                con_ro.close()

    def test_get_memories_and_wal_returns_summary_and_siblings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            ctx, dbp = ops.resolve_project_for_op(data_dir, workspace_path=repo_dir, create=True)
            con = open_proj_rw(dbp)
            now = int(time.time())
            try:
                con.execute("BEGIN IMMEDIATE;")
                wal_ids: list[int] = []
                events = [
                    ("user_why", {"why": "Investigate HikariCP connection leak"}),
                    ("file_edit", {"file": "src/pool.py", "edits": 2}),
                    ("cmd_fail", {"cat": "test", "cmd": "pytest", "err": "AssertionError"}),
                    ("turn_stop", {"summary": "Session checkpoint on main: 1 file(s) touched"}),
                ]
                for idx, (etype, payload) in enumerate(events):
                    cur = con.execute(
                        """
                        INSERT INTO wal_events(project_id, conversation_id, scope_branch, event_type, tool_name, target_paths, payload_json, processed_state, created_at)
                        VALUES (?, 'conv-wal-sib', ?, ?, 'edit_file', '["src/pool.py"]', ?, 'pending', ?)
                        """,
                        (ctx.project_id, ctx.branch, etype, json.dumps(payload), now - 50 + idx),
                    )
                    wal_ids.append(int(cur.lastrowid))
                recompute_wal_episode(con, ctx.project_id, "conv-wal-sib", bump_edit_seq=True)
                con.execute("COMMIT;")
            finally:
                con.close()

            target_wal = f"WAL-{wal_ids[-1]}"
            res = ops.get_memories_and_wal(data_dir, workspace_path=repo_dir, ids=[target_wal])
            items = res.get("memories") or []
            self.assertEqual(len(items), 1)
            item = items[0]
            self.assertEqual(item["id"], target_wal)
            self.assertIn("HikariCP", item["summary"])
            siblings = item.get("events") or []
            self.assertGreaterEqual(len(siblings), 1)
            self.assertLessEqual(len(siblings), 8)

    def test_commit_batch_deletes_distilled_and_recomputes_split_episodes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            ctx, dbp = ops.resolve_project_for_op(data_dir, workspace_path=repo_dir, create=True)
            con = open_proj_rw(dbp)
            now = int(time.time())
            try:
                con.execute("BEGIN IMMEDIATE;")
                # Conversation A: 2 events (fully leased & distilled)
                a_ids: list[int] = []
                for idx in range(2):
                    cur = con.execute(
                        """
                        INSERT INTO wal_events(project_id, conversation_id, scope_branch, event_type, tool_name, target_paths, payload_json, processed_state, created_at)
                        VALUES (?, 'conv-A', ?, 'file_edit', 'edit_file', '["src/a.py"]', ?, 'pending', ?)
                        """,
                        (ctx.project_id, ctx.branch, json.dumps({"file": "src/a.py", "edits": idx + 1}), now - 200 + idx),
                    )
                    a_ids.append(int(cur.lastrowid))
                recompute_wal_episode(con, ctx.project_id, "conv-A", bump_edit_seq=True)

                # Conversation B: 3 events (first 2 leased, 3rd remains pending)
                b_ids: list[int] = []
                for idx in range(3):
                    etype = "user_why" if idx == 2 else "file_edit"
                    pl = {"why": "Remaining split tail event"} if idx == 2 else {"file": "src/b.py", "edits": idx + 1}
                    cur = con.execute(
                        """
                        INSERT INTO wal_events(project_id, conversation_id, scope_branch, event_type, tool_name, target_paths, payload_json, processed_state, created_at)
                        VALUES (?, 'conv-B', ?, ?, 'edit_file', '["src/b.py"]', ?, 'pending', ?)
                        """,
                        (ctx.project_id, ctx.branch, etype, json.dumps(pl), now - 100 + idx),
                    )
                    b_ids.append(int(cur.lastrowid))
                recompute_wal_episode(con, ctx.project_id, "conv-B", bump_edit_seq=True)

                # Simulate split lease covering all of conv-A and first 2 rows of conv-B
                leased_ids = a_ids + b_ids[:2]
                lease_id = "L-split-test-001"
                placeholders = ",".join("?" for _ in leased_ids)
                con.execute(
                    f"UPDATE wal_events SET processed_state = 'leased', lease_id = ? WHERE id IN ({placeholders})",
                    [lease_id, *leased_ids],
                )
                con.execute("COMMIT;")
            finally:
                con.close()

            reg = open_registry_rw(data_dir)
            try:
                reg.execute("BEGIN IMMEDIATE;")
                reg.execute(
                    """
                    INSERT INTO gc_leases(lease_id, project_id, model_tier, max_wal_id, event_ids_json, claimed_at, expires_at, committed_at)
                    VALUES (?, ?, 'flash', ?, ?, ?, ?, NULL)
                    """,
                    (lease_id, ctx.project_id, max(leased_ids), json.dumps(leased_ids), now, now + 600),
                )
                reg.execute("COMMIT;")
            finally:
                reg.close()

            ops.commit_batch(
                data_dir,
                lease_id=lease_id,
                upserts=[
                    {
                        "kind": "episode",
                        "layer": "L1_EPISODIC",
                        "title": "Distilled Conv A & Partial Conv B",
                        "summary": "Captured file edits from batch 1",
                        "why_context": "Incremental distillation",
                        "paths": ["src/a.py", "src/b.py"],
                        "tags": ["wal", "distill"],
                    }
                ],
            )

            con_ro = open_proj_ro(dbp)
            assert con_ro is not None
            try:
                ep_a = con_ro.execute(
                    "SELECT * FROM wal_episodes WHERE project_id = ? AND conversation_id = 'conv-A'",
                    (ctx.project_id,),
                ).fetchone()
                self.assertIsNone(ep_a, "Fully distilled conversation episode must be deleted")

                ep_b = con_ro.execute(
                    "SELECT * FROM wal_episodes WHERE project_id = ? AND conversation_id = 'conv-B'",
                    (ctx.project_id,),
                ).fetchone()
                self.assertIsNotNone(ep_b, "Split-batch conversation with remaining pending WAL must be recomputed")
                self.assertEqual(int(ep_b["event_count"]), 1)
                self.assertIn("Remaining split tail event", str(ep_b["summary_text"]))
            finally:
                con_ro.close()


if __name__ == "__main__":
    unittest.main()
