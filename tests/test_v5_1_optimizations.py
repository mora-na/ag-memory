"""Comprehensive acceptance and edge-case tests for ag-memory v5.1.0 optimizations."""

from __future__ import annotations

import importlib.util
import io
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

from ag_memory import __version__
from ag_memory.config import load_config, set_config_value
from ag_memory.db import (
    cli_set_pinned,
    open_proj_ro,
    open_proj_rw,
    open_registry_ro,
    open_registry_rw,
    project_db_path,
    sync_project_pending_stats,
)
from ag_memory.dedup import find_near_duplicates_in_project
from ag_memory.drift import tier0_sweep
from ag_memory.gc_ops import (
    audit_project_memories,
    commit_batch,
    gc_prune,
    list_open_conflicts_with_slices,
    prepare_batch,
    resolve_conflict,
)
from ag_memory.git_ctx import register_or_resolve_project, resolve_workspace
from ag_memory.hook_recall import _handle_session_start
from ag_memory.memory_crud import get_memories_and_wal, get_status, record_memory
from ag_memory.migrations import migrate_all


def _load_script_module(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _init_git_repo(path: str, *, num_files: int = 1) -> None:
    os.makedirs(os.path.join(path, "src"), exist_ok=True)
    for idx in range(num_files):
        with open(os.path.join(path, "src", f"mod_{idx}.py"), "w", encoding="utf-8") as fh:
            fh.write(
                f"class Service{idx}:\n"
                f"    def handle_item_{idx}(self):\n"
                f"        return {idx}\n"
            )
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "t@example.com",
    }
    subprocess.run(["git", "init", "-b", "main"], cwd=path, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=path, check=True, capture_output=True, env=env)


def _git_commit_all(path: str, msg: str) -> None:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "t@example.com",
    }
    subprocess.run(["git", "add", "."], cwd=path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", msg], cwd=path, check=True, capture_output=True, env=env)


class TestV51Optimizations(unittest.TestCase):
    def setUp(self) -> None:
        self._old_allow = os.environ.get("AG_MEMORY_ALLOW_TMP_WORKSPACE")
        os.environ["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = "1"

    def tearDown(self) -> None:
        if self._old_allow is None:
            os.environ.pop("AG_MEMORY_ALLOW_TMP_WORKSPACE", None)
        else:
            os.environ["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = self._old_allow

    def test_drifted_since_zero_healed_by_sweep_gc_prune_and_v3_migration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo)
            rec = record_memory(
                data_dir,
                repo,
                kind="gotcha",
                title="Drifted since zero healing test",
                summary="Simulate legacy path_missing row with drifted_since=0",
                why_context="Regression test for v3->v4 backfill bug",
                paths=["src/nonexistent_deleted.py"],
            )
            mid = str(rec["id"])
            ctx = resolve_workspace(repo, repo)
            assert ctx is not None
            dbp = project_db_path(data_dir, ctx.slug, ctx.project_id)

            # Simulate pre-existing drifted row stuck at drifted_since=0
            con = open_proj_rw(dbp)
            con.execute("UPDATE memories SET drift_status = 'path_missing', drifted_since = 0 WHERE id = ?", (mid,))
            con.close()

            st_before = get_status(data_dir, workspace_path=repo)
            self.assertEqual(st_before["projects"][0]["drifted_since_zero"], 1)

            # tier0_sweep must detect drift_status=='path_missing' with drifted_since==0 and stamp drifted_since > 0
            sw = tier0_sweep(data_dir, repo, force=True)
            self.assertGreaterEqual(sw["drift_flagged"], 1)
            con_ro = open_proj_ro(dbp)
            assert con_ro is not None
            try:
                ds = int(con_ro.execute("SELECT drifted_since FROM memories WHERE id = ?", (mid,)).fetchone()[0])
            finally:
                con_ro.close()
            self.assertGreater(ds, 0)

            # Reset drifted_since=0 again and verify gc_prune also defensively heals it
            con = open_proj_rw(dbp)
            con.execute("UPDATE memories SET drift_status = 'path_missing', drifted_since = 0 WHERE id = ?", (mid,))
            con.close()
            pr = gc_prune(data_dir, project_id=ctx.project_id)
            self.assertEqual(pr["drifted_since_healed"], 1)
            con_ro2 = open_proj_ro(dbp)
            assert con_ro2 is not None
            try:
                row2 = con_ro2.execute("SELECT status, drifted_since FROM memories WHERE id = ?", (mid,)).fetchone()
            finally:
                con_ro2.close()
            self.assertEqual(str(row2["status"]), "active")
            self.assertGreater(int(row2["drifted_since"]), 0)

            # Verify v3->v4 migration backfills drifted_since on pre-existing drifted rows
            mig_dir = os.path.join(tmp, "mig_v3")
            os.makedirs(os.path.join(mig_dir, "projects"), exist_ok=True)
            # Create v5 DBs then downgrade schema to synthetic v3 without drifted_since
            rec_m = record_memory(
                mig_dir,
                repo,
                kind="gotcha",
                title="Synthetic v3 drifted row",
                summary="Already path_missing before v3->v4 upgrade",
                why_context="Migration test",
                paths=["src/mod_0.py"],
            )
            mid_m = str(rec_m["id"])
            reg_p = os.path.join(mig_dir, "registry.db")
            proj_p = project_db_path(mig_dir, ctx.slug, ctx.project_id)
            rcon = sqlite3.connect(reg_p)
            rcon.execute("PRAGMA user_version = 3;")
            rcon.commit()
            rcon.close()
            pcon = sqlite3.connect(proj_p)
            pcon.execute("UPDATE memories SET drift_status = 'path_missing', drifted_since = 0, updated_at = 1700000000, verified_at = 0 WHERE id = ?", (mid_m,))
            pcon.execute("PRAGMA user_version = 3;")
            pcon.commit()
            pcon.close()

            mig_res = migrate_all(mig_dir, dry_run=False)
            self.assertFalse(mig_res["dry_run"])
            pcon_ro = open_proj_ro(proj_p)
            assert pcon_ro is not None
            try:
                ds_mig = int(pcon_ro.execute("SELECT drifted_since FROM memories WHERE id = ?", (mid_m,)).fetchone()[0])
            finally:
                pcon_ro.close()
            self.assertEqual(ds_mig, 1700000000)

    def test_tier0_sweep_cached_performance_50_memories_zero_timeouts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "big_repo")
            _init_git_repo(repo, num_files=25)

            for i in range(50):
                fidx = i % 25
                record_memory(
                    data_dir,
                    repo,
                    kind="decision",
                    title=f"Architecture module {i} service contract",
                    summary=f"Service{fidx}.handle_item_{fidx} owns processing for unique partition {i}.",
                    why_context=f"Scale test item {i}",
                    paths=[f"src/mod_{fidx}.py"],
                    symbols=[f"Service{fidx}", f"Service{fidx}.handle_item_{fidx}"],
                )

            # Modify one file and commit so verified_sha != HEAD for all 50 rows
            with open(os.path.join(repo, "src", "mod_0.py"), "a", encoding="utf-8") as fh:
                fh.write("# extra comment\n")
            _git_commit_all(repo, "touch mod_0")

            # Count git diff invocations & rg invocations during sweep
            orig_git = __import__("ag_memory.drift", fromlist=["run_git_ro"]).run_git_ro
            git_diff_calls = 0

            def _counting_git(root_path: str, args: list[str], timeout: float = 1.5):
                nonlocal git_diff_calls
                if args and args[0] == "diff":
                    git_diff_calls += 1
                return orig_git(root_path, args, timeout=timeout)

            t0 = time.monotonic()
            with mock.patch("ag_memory.drift.run_git_ro", side_effect=_counting_git), mock.patch(
                "ag_memory.git_ctx._rg_bin", return_value=None
            ):
                sw = tier0_sweep(data_dir, repo, force=False)
            elapsed = time.monotonic() - t0

            self.assertEqual(sw["status"], "ok")
            self.assertEqual(sw["checked"], 50)
            self.assertEqual(sw["skipped_timeout"], 0)
            self.assertLess(elapsed, 1.0, f"50-memory sweep took {elapsed:.3f}s")
            # All 50 memories share 1 distinct verified_sha -> at most 1 committed diff call!
            self.assertLessEqual(git_diff_calls, 2)

            # Verify last_sweep_sha was persisted so second sweep is instant cached
            ctx = resolve_workspace(repo, repo)
            assert ctx is not None
            reg = open_registry_ro(data_dir)
            assert reg is not None
            try:
                prow = reg.execute("SELECT last_sweep_sha, last_sweep_at FROM projects WHERE project_id = ?", (ctx.project_id,)).fetchone()
            finally:
                reg.close()
            self.assertEqual(str(prow["last_sweep_sha"]), str(ctx.head_sha))
            self.assertGreater(int(prow["last_sweep_at"]), 0)

            sw2 = tier0_sweep(data_dir, repo, force=False)
            self.assertEqual(sw2["status"], "cached")

    def test_near_duplicate_merge_and_numeric_symbol_pin_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo, num_files=2)

            # 1. Near-duplicate merges safely, preserves existing body, promotes L1->L2, unions paths/tags
            r1 = record_memory(
                data_dir,
                repo,
                kind="gotcha",
                layer="L1_EPISODIC",
                title="SQLite WAL 锁竞争导致写入超时排查 / SQLite WAL lock contention write timeout",
                summary="在并发写入场景下需要使用 BEGIN IMMEDIATE 并设置 busy_timeout 避免 SQLITE_BUSY 写入超时错误。",
                why_context="排查生产日志写入超时根因",
                body="Keep transactions short and run external I/O outside BEGIN IMMEDIATE.",
                paths=["src/mod_0.py"],
                symbols=["Service0"],
                tags=["sqlite", "wal"],
                importance=3,
            )
            r2 = record_memory(
                data_dir,
                repo,
                kind="gotcha",
                layer="L2_SEMANTIC",
                title="SQLite WAL 锁竞争导致写入超时排查 - SQLite WAL lock contention write timeout!",
                summary="并发写入场景下需要使用 BEGIN IMMEDIATE 并设置 busy_timeout，避免 SQLITE_BUSY 写入超时错误",
                why_context="",
                body="",
                paths=["src/mod_1.py"],
                symbols=["Service0", "Service1"],
                tags=["busy_timeout"],
                importance=4,
            )
            self.assertEqual(r1["id"], r2["id"])
            self.assertTrue(r2.get("dedup_merged"))
            self.assertGreaterEqual(float(r2.get("dedup_similarity") or 0.0), 0.78)

            got = get_memories_and_wal(data_dir, workspace_path=repo, ids=[str(r1["id"])])
            mem = got["memories"][0]
            self.assertEqual(mem["layer"], "L2_SEMANTIC")
            self.assertIn("Keep transactions short", mem["body"])
            self.assertIn("排查生产日志写入超时根因", mem["why_context"])
            self.assertEqual(set(mem["paths"]), {"src/mod_0.py", "src/mod_1.py"})
            self.assertEqual(set(mem["tags"]), {"sqlite", "wal", "busy_timeout"})

            # 2. Numeric/version guard: distinct versions (v4.0 vs v5.0) must NOT auto-merge
            rv4 = record_memory(
                data_dir,
                repo,
                kind="architecture",
                title="ag-memory v4.0 架构与迁移引擎设计 / ag-memory v4.0 architecture",
                summary="ag-memory v4.0 引入 schema.py 与 PRAGMA user_version 迁移机制。",
                why_context="v4 design",
            )
            rv5 = record_memory(
                data_dir,
                repo,
                kind="architecture",
                title="ag-memory v5.0 架构与迁移引擎设计 / ag-memory v5.0 architecture",
                summary="ag-memory v5.0 引入 schema.py 与 PRAGMA user_version 迁移机制。",
                why_context="v5 design",
            )
            self.assertNotEqual(rv4["id"], rv5["id"])
            self.assertFalse(rv5.get("dedup_merged", False))

            # Audit surfaces the numeric_diff near-duplicate pair for human/Tier-2 review
            ctx = resolve_workspace(repo, repo)
            assert ctx is not None
            dbp = project_db_path(data_dir, ctx.slug, ctx.project_id)
            con_ro = open_proj_ro(dbp)
            assert con_ro is not None
            try:
                dups = find_near_duplicates_in_project(con_ro, ctx.project_id)
            finally:
                con_ro.close()
            self.assertTrue(any({d["id_a"], d["id_b"]} == {rv4["id"], rv5["id"]} and d["numeric_diff"] for d in dups))

            # 3. Pinned memory is NEVER mutated and NEVER duplicated by near-duplicate write (P0-3 contract)
            cli_set_pinned(dbp, str(r1["id"]), 1, project_id=ctx.project_id)
            con_cnt = open_proj_ro(dbp)
            assert con_cnt is not None
            try:
                cnt_before = int(
                    con_cnt.execute(
                        "SELECT COUNT(*) FROM memories WHERE project_id = ? AND status = 'active'",
                        (ctx.project_id,),
                    ).fetchone()[0]
                )
                pin_before = con_cnt.execute(
                    "SELECT title, summary, body FROM memories WHERE id = ?",
                    (r1["id"],),
                ).fetchone()
            finally:
                con_cnt.close()
            r3 = record_memory(
                data_dir,
                repo,
                kind="gotcha",
                title="SQLite WAL 锁竞争导致写入超时排查 (补充)",
                summary="并发写入场景下需要使用 BEGIN IMMEDIATE 并设置 busy_timeout 避免 SQLITE_BUSY 写入超时错误",
                why_context="New note",
            )
            self.assertEqual(r3["id"], r1["id"])
            self.assertEqual(r3["status"], "pinned_preserved")
            self.assertTrue(r3.get("dedup_pinned_match"))
            con_cnt2 = open_proj_ro(dbp)
            assert con_cnt2 is not None
            try:
                cnt_after = int(
                    con_cnt2.execute(
                        "SELECT COUNT(*) FROM memories WHERE project_id = ? AND status = 'active'",
                        (ctx.project_id,),
                    ).fetchone()[0]
                )
                pin_after = con_cnt2.execute(
                    "SELECT title, summary, body FROM memories WHERE id = ?",
                    (r1["id"],),
                ).fetchone()
            finally:
                con_cnt2.close()
            self.assertEqual(cnt_after, cnt_before)
            self.assertEqual(tuple(pin_after), tuple(pin_before))

            # 4. Disabling dedup in config stops auto-merge
            set_config_value(data_dir, "dedup.enabled", "false")
            r4 = record_memory(
                data_dir,
                repo,
                kind="gotcha",
                title="SQLite WAL 锁竞争导致写入超时排查 (补充)!",
                summary="并发写入场景下需要使用 BEGIN IMMEDIATE 并设置 busy_timeout 避免 SQLITE_BUSY 写入超时错误。",
                why_context="Dedup disabled check",
            )
            self.assertNotEqual(r4["id"], r3["id"])

    def test_pathless_review_audit_resolve_session_start_mcp_cli_and_gc_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo)

            rec = record_memory(
                data_dir,
                repo,
                kind="runbook",
                layer="L2_SEMANTIC",
                title="Pathless GC cron runbook",
                summary="Scheduled GC runs at 17:00 weekdays (outdated fact).",
                why_context="Pathless operational rule",
                paths=[],
            )
            mid = str(rec["id"])
            ctx = resolve_workspace(repo, repo)
            assert ctx is not None
            dbp = project_db_path(data_dir, ctx.slug, ctx.project_id)

            # Fresh pathless memory does NOT trigger SessionStart [MAINT-DUE]
            buf_fresh = io.StringIO()
            with mock.patch("sys.stdout", buf_fresh):
                res_fresh = _handle_session_start({"workspacePaths": [repo]}, data_dir)
            self.assertEqual(res_fresh["outcome"], "empty")
            self.assertEqual(buf_fresh.getvalue().strip(), "{}")

            # Age pathless memory beyond pathless_review_days (30d)
            old_ts = int(time.time()) - 45 * 86400
            con = open_proj_rw(dbp)
            con.execute("UPDATE memories SET updated_at = ?, verified_at = ? WHERE id = ?", (old_ts, old_ts, mid))
            con.close()

            # Default list_open_conflicts_with_slices stays backward compatible; include_review=True surfaces REVIEW-M-*
            self.assertEqual(list_open_conflicts_with_slices(data_dir, ctx.project_id), [])
            with_rev = list_open_conflicts_with_slices(data_dir, ctx.project_id, include_review=True)
            self.assertEqual(len(with_rev), 1)
            self.assertEqual(with_rev[0]["conflict_id"], f"REVIEW-{mid}")
            self.assertEqual(with_rev[0]["kind"], "pathless_review")

            # audit_project_memories reports pathless_review & empty_body_count
            aud = audit_project_memories(data_dir, workspace_path=repo)
            self.assertEqual(aud["projects"][0]["summary"]["pathless_review_count"], 1)
            self.assertEqual(aud["projects"][0]["summary"]["empty_body_count"], 1)

            # SessionStart surfaces [MAINT-DUE|pathless_review=1]
            buf_due = io.StringIO()
            with mock.patch("sys.stdout", buf_due):
                res_due = _handle_session_start({"workspacePaths": [repo]}, data_dir)
            self.assertEqual(res_due["outcome"], "injected")
            self.assertIn("[MAINT-DUE|pathless_review=1]", buf_due.getvalue())

            # MCP inspect(action='audit') & maintain(action='audit') redirect hint
            mcp_mod = _load_script_module("ag_memory_mcp_v51", os.path.join(_BIN_DIR, "ag_memory_mcp.py"))
            r_aud = mcp_mod._handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {"name": "inspect", "arguments": {"action": "audit", "workspace_path": repo}},
                },
                data_dir,
            )
            assert r_aud is not None
            self.assertFalse(r_aud["result"]["isError"])
            aud_payload = json.loads(r_aud["result"]["content"][0]["text"])
            self.assertEqual(aud_payload["projects"][0]["summary"]["pathless_review_count"], 1)

            r_bad = mcp_mod._handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {"name": "maintain", "arguments": {"action": "audit", "workspace_path": repo}},
                },
                data_dir,
            )
            assert r_bad is not None
            self.assertTrue(r_bad["result"]["isError"])
            self.assertIn("inspect(action='audit'", r_bad["result"]["content"][0]["text"])

            # gc_gate 24h cycle writes tier2_backlog into gc_heartbeat.json
            gate_mod = _load_script_module("ag_memory_gc_gate_v51", os.path.join(_BIN_DIR, "ag_memory_gc_gate.py"))
            rc_gate = gate_mod._run_gate(data_dir, child_argv=[])
            self.assertEqual(rc_gate, 0)
            hb = json.loads(Path(data_dir, "gc_heartbeat.json").read_text(encoding="utf-8"))
            self.assertEqual(hb["tier2_backlog"]["pathless_review"], 1)

            # Resolve REVIEW-M-* via dismiss -> refreshes verified_at and clears queue
            res_dis = resolve_conflict(data_dir, repo, f"REVIEW-{mid}", "dismiss")
            self.assertEqual(res_dis["status"], "dismissed")
            self.assertEqual(list_open_conflicts_with_slices(data_dir, ctx.project_id, include_review=True), [])

            # Re-age and resolve REVIEW-M-* via relocate_scope -> attaches real path
            con = open_proj_rw(dbp)
            con.execute("UPDATE memories SET updated_at = ?, verified_at = ? WHERE id = ?", (old_ts, old_ts, mid))
            con.close()
            res_rel = resolve_conflict(data_dir, repo, f"REVIEW-{mid}", "relocate_scope", {"paths": ["src/mod_0.py"]})
            self.assertEqual(res_rel["status"], "relocated")
            got_rel = get_memories_and_wal(data_dir, workspace_path=repo, ids=[mid])
            self.assertEqual(got_rel["memories"][0]["paths"], ["src/mod_0.py"])

            # CLI audit & doctor --fix (normalizes legacy /api/embeddings -> /api/embed)
            set_config_value(data_dir, "recall.semantic.endpoint", "http://127.0.0.1:11434/api/embeddings")
            p_aud = subprocess.run(
                [sys.executable, "-B", os.path.join(_BIN_DIR, "ag_memory_cli.py"), "--data-dir", data_dir, "audit", "--workspace", repo],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(p_aud.returncode, 0, p_aud.stderr)
            self.assertEqual(json.loads(p_aud.stdout)["projects"][0]["summary"]["pathless_count"], 0)

            p_doc = subprocess.run(
                [sys.executable, "-B", os.path.join(_BIN_DIR, "ag_memory_cli.py"), "--data-dir", data_dir, "doctor", "--fix"],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(p_doc.returncode, 0, p_doc.stderr)
            self.assertEqual(load_config(data_dir)["recall"]["semantic"]["endpoint"], "http://127.0.0.1:11434/api/embed")

    def test_prepare_batch_matches_pathless_related_l2_from_wal_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            non_git = os.path.join(tmp, "notes_ws")
            os.makedirs(non_git, exist_ok=True)
            rec = record_memory(
                data_dir,
                non_git,
                kind="runbook",
                layer="L2_SEMANTIC",
                title="Colab OAuth Keychain 503 troubleshooting",
                summary="google-colab-cli requires BypassSandbox for Keychain OAuth token access.",
                why_context="Pathless operational runbook",
                paths=[],
            )
            ctx = resolve_workspace(non_git, non_git)
            assert ctx is not None
            reg = open_registry_rw(data_dir)
            try:
                ctx = register_or_resolve_project(reg, ctx, create=True)
            finally:
                reg.close()
            dbp = project_db_path(data_dir, ctx.slug, ctx.project_id)
            con = open_proj_rw(dbp)
            con.execute("BEGIN IMMEDIATE;")
            con.execute(
                """
                INSERT INTO wal_events(
                    project_id, conversation_id, scope_branch, is_dirty,
                    event_type, tool_name, target_paths, payload_json, processed_state, created_at
                ) VALUES (?, 'conv-1', '*', 0, 'user_why', '', '[]', ?, 'pending', ?)
                """,
                (
                    ctx.project_id,
                    json.dumps({"why": "Check google-colab-cli OAuth Keychain 503 error"}),
                    int(time.time()),
                ),
            )
            con.execute("COMMIT;")
            sync_project_pending_stats(data_dir, con, ctx.project_id)
            con.close()

            batch = prepare_batch(data_dir, workspace_path=non_git, limit=10)
            rel_ids = [m["id"] for m in batch["related_l2"]]
            self.assertIn(rec["id"], rel_ids)

            # Commit with near-duplicate merges instead of creating a duplicate
            com = commit_batch(
                data_dir,
                lease_id=str(batch["lease_id"]),
                upserts=[
                    {
                        "kind": "runbook",
                        "layer": "L2_SEMANTIC",
                        "title": "Colab OAuth Keychain 503 troubleshooting!",
                        "summary": "google-colab-cli requires BypassSandbox for Keychain OAuth token access",
                        "body": "Run colab version outside sandbox.",
                    }
                ],
            )
            self.assertEqual(com["committed_ids"], [rec["id"]])
            self.assertEqual(__version__, "5.2.0")

    def test_v5_1_adversarial_edge_cases(self) -> None:
        """Regression suite for Bugs 1-6 found during independent review."""
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo, num_files=3)

            # Bug 1: tier0_sweep MUST NOT overwrite verified_at on pathless+symbol-less memories
            rec_pl = record_memory(
                data_dir,
                repo,
                kind="runbook",
                layer="L2_SEMANTIC",
                title="Pathless operational runbook aging guard",
                summary="Pathless L2 rules must keep aging into pathless_review even after tier0_sweep runs.",
                why_context="Regression for Bug 1",
                paths=[],
                symbols=[],
            )
            mid_pl = str(rec_pl["id"])
            ctx = resolve_workspace(repo, repo)
            assert ctx is not None
            dbp = project_db_path(data_dir, ctx.slug, ctx.project_id)
            old_ts = int(time.time()) - 45 * 86400
            con = open_proj_rw(dbp)
            con.execute("UPDATE memories SET updated_at = ?, verified_at = ? WHERE id = ?", (old_ts, old_ts, mid_pl))
            con.close()

            # Force a real tier0_sweep AND a new commit sweep — verified_at must stay old_ts!
            sw_pl = tier0_sweep(data_dir, repo, force=True)
            self.assertEqual(sw_pl["status"], "ok")
            con_ro = open_proj_ro(dbp)
            assert con_ro is not None
            try:
                ver_after = int(con_ro.execute("SELECT verified_at FROM memories WHERE id = ?", (mid_pl,)).fetchone()[0])
            finally:
                con_ro.close()
            self.assertEqual(ver_after, old_ts)
            self.assertEqual(len(list_open_conflicts_with_slices(data_dir, ctx.project_id, include_review=True)), 1)

            # Bug 4: tier0_sweep(force=False) on same_sha clean repo STILL heals drifted_since=0
            rec_dz = record_memory(
                data_dir,
                repo,
                kind="gotcha",
                title="Same-SHA drifted_since zero healing test",
                summary="Must heal drifted_since=0 even when last_sweep_sha == HEAD and repo is clean.",
                why_context="Regression for Bug 4",
                paths=["src/deleted_forever.py"],
            )
            mid_dz = str(rec_dz["id"])
            con = open_proj_rw(dbp)
            con.execute("UPDATE memories SET drift_status = 'path_missing', drifted_since = 0 WHERE id = ?", (mid_dz,))
            con.close()
            # Ensure last_sweep_sha == HEAD right now
            sw_same = tier0_sweep(data_dir, repo, force=False)
            self.assertEqual(sw_same["status"], "ok")
            self.assertGreaterEqual(sw_same["drift_flagged"], 1)
            con_ro = open_proj_ro(dbp)
            assert con_ro is not None
            try:
                ds_dz = int(con_ro.execute("SELECT drifted_since FROM memories WHERE id = ?", (mid_dz,)).fetchone()[0])
            finally:
                con_ro.close()
            self.assertGreater(ds_dz, 0)

            # Bug 2: CJK/unit-attached numbers & versions must NOT falsely auto-merge
            cjk1 = record_memory(
                data_dir,
                repo,
                kind="architecture",
                title="ag-memory v4.1版本数据库迁移与索引规范",
                summary="v4.1版本升级迁移引擎时自动备份全部数据库并校验完整性。",
                why_context="v4.1 spec",
            )
            cjk2 = record_memory(
                data_dir,
                repo,
                kind="architecture",
                title="ag-memory v4.2版本数据库迁移与索引规范",
                summary="v4.2版本升级迁移引擎时自动备份全部数据库并校验完整性。",
                why_context="v4.2 spec",
            )
            self.assertNotEqual(cjk1["id"], cjk2["id"])

            ms1 = record_memory(
                data_dir,
                repo,
                kind="gotcha",
                title="SQLite 写入超时500ms配置与排查方案",
                summary="在高并发写入场景下超过500ms未获得锁会触发写入超时错误，需要调整超时阈值。",
                why_context="500ms threshold",
            )
            ms2 = record_memory(
                data_dir,
                repo,
                kind="gotcha",
                title="SQLite 写入超时3000ms配置与排查方案",
                summary="在高并发写入场景下超过3000ms未获得锁会触发写入超时错误，需要调整超时阈值。",
                why_context="3000ms threshold",
            )
            self.assertNotEqual(ms1["id"], ms2["id"])

            # Bug 3: Near-duplicate merging into a drifted memory with fresh paths replaces dead paths (does not union them)
            # and does not retain stale old verified_sha when dirty/paths changed
            dr_old = record_memory(
                data_dir,
                repo,
                kind="decision",
                title="订单状态机幂等校验与锁超时治理方案",
                summary="所有订单回调接口统一通过状态机幂等校验并配合行级锁防止并发重复入账。",
                why_context="Old file path",
                paths=["src/obsolete_order.py"],
                symbols=["OldOrderService"],
            )
            con = open_proj_rw(dbp)
            con.execute(
                "UPDATE memories SET drift_status = 'path_missing', drifted_since = ?, verified_sha = 'deadbeef0000' WHERE id = ?",
                (old_ts, dr_old["id"]),
            )
            con.close()
            # Make mod_1.py dirty so incoming verified_sha is None
            with open(os.path.join(repo, "src", "mod_1.py"), "a", encoding="utf-8") as fh:
                fh.write("# dirty edit\n")
            dr_new = record_memory(
                data_dir,
                repo,
                kind="decision",
                title="订单状态机幂等校验与锁超时治理方案！",
                summary="所有订单回调接口统一通过状态机幂等校验，配合行级锁防止并发重复入账",
                why_context="Refactored file path",
                paths=["src/mod_1.py"],
                symbols=["Service1"],
            )
            self.assertEqual(dr_new["id"], dr_old["id"])
            got_dr = get_memories_and_wal(data_dir, workspace_path=repo, ids=[str(dr_old["id"])])
            self.assertEqual(got_dr["memories"][0]["paths"], ["src/mod_1.py"])
            self.assertEqual(got_dr["memories"][0]["symbols"], ["Service1"])
            self.assertIsNone(got_dr["memories"][0]["verified_sha"])

            # Bug 5: gc_gate preserves tier2_backlog in gc_heartbeat.json across subsequent non-prune 2h runs
            gate_mod = _load_script_module("ag_memory_gc_gate_v51_adv", os.path.join(_BIN_DIR, "ag_memory_gc_gate.py"))
            self.assertEqual(gate_mod._run_gate(data_dir, child_argv=[]), 0)
            hb1 = json.loads(Path(data_dir, "gc_heartbeat.json").read_text(encoding="utf-8"))
            self.assertEqual(hb1["tier2_backlog"]["pathless_review"], 1)
            self.assertGreater(hb1["tier2_backlog_at"], 0)
            # Second run immediately (non-prune path: now - last_prune_at < 86400) must retain tier2_backlog
            self.assertEqual(gate_mod._run_gate(data_dir, child_argv=[]), 0)
            hb2 = json.loads(Path(data_dir, "gc_heartbeat.json").read_text(encoding="utf-8"))
            self.assertEqual(hb2.get("tier2_backlog"), hb1["tier2_backlog"])
            self.assertEqual(hb2.get("tier2_backlog_at"), hb1["tier2_backlog_at"])

            # Bug 6: SessionStart preserves [MAINT-DUE] even when 5 long pinned redlines fill max_pin_chars
            for idx in range(5):
                p_rec = record_memory(
                    data_dir,
                    repo,
                    kind="convention",
                    title=f"Critical pinned redline number {idx}: " + ("X" * 75),
                    summary=f"Mandatory engineering invariant {idx} across all modules.",
                    why_context=f"Pin {idx}",
                    paths=[f"src/mod_{idx % 3}.py"],
                )
                cli_set_pinned(dbp, str(p_rec["id"]), 1, project_id=ctx.project_id)
            buf_pins = io.StringIO()
            with mock.patch("sys.stdout", buf_pins):
                res_pins = _handle_session_start({"workspacePaths": [repo]}, data_dir)
            self.assertEqual(res_pins["outcome"], "injected")
            self.assertIn("[MAINT-DUE|pathless_review=1]", buf_pins.getvalue())


if __name__ == "__main__":
    unittest.main()
