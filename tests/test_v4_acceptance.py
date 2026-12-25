"""Comprehensive v4.0.0 acceptance tests covering AC-1 through AC-17."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Self
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parent.parent
_LIB_DIR = str(_REPO_ROOT / "lib")
_BIN_DIR = str(_REPO_ROOT / "bin")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from ag_memory import SCHEMA_VERSION
from ag_memory.config import (
    load_config,
    resolve_data_dir,
    save_config,
    set_config_value,
)
from ag_memory.db import (
    HitBuffer,
    cli_set_pinned,
    open_proj_ro,
    open_proj_rw,
    open_registry_ro,
    open_registry_rw,
    project_db_path,
    record_surfaced_nonblocking,
    sync_project_pending_stats,
)
from ag_memory.drift import tier0_sweep
from ag_memory.gc_ops import (
    commit_batch,
    gc_prune,
    list_open_conflicts_with_slices,
    prepare_batch,
    reclaim_expired_leases,
)
from ag_memory.git_ctx import register_or_resolve_project, resolve_workspace
from ag_memory.memory_crud import (
    export_memories,
    get_memories_and_wal,
    import_memories,
    record_memory,
)
from ag_memory.migrations import migrate_all
from ag_memory.recall import search_memories, search_recent_staging
from ag_memory.scrub import is_secret_path, redact_with_gitleaks, scrub_text
from ag_memory.semantic import upsert_memory_vector, validate_semantic_endpoint
from ag_memory.telemetry import collect_stats, log_event, query_logs


def _load_script_module(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _init_git_repo(path: str) -> None:
    os.makedirs(os.path.join(path, "src"), exist_ok=True)
    with open(os.path.join(path, "src", "app.py"), "w", encoding="utf-8") as fh:
        fh.write("def target_fn():\n    return 1\n")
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


def _seed_wal(data_dir: str, repo_dir: str, count: int, *, conv_prefix: str = "conv") -> tuple[str, str]:
    ctx = resolve_workspace(repo_dir, repo_dir)
    assert ctx is not None
    reg = open_registry_rw(data_dir)
    try:
        ctx = register_or_resolve_project(reg, ctx, create=True)
    finally:
        reg.close()
    dbp = project_db_path(data_dir, ctx.slug, ctx.project_id)
    now = int(time.time())
    con = open_proj_rw(dbp)
    try:
        con.execute("BEGIN IMMEDIATE;")
        for i in range(count):
            con.execute(
                """
                INSERT INTO wal_events(
                    project_id, conversation_id, scope_branch, is_dirty,
                    event_type, tool_name, target_paths, payload_json, processed_state, created_at
                ) VALUES (?, ?, ?, 1, 'file_edit', 'edit_file', '["src/app.py"]', ?, 'pending', ?)
                """,
                (ctx.project_id, f"{conv_prefix}-{i % 5}", ctx.default_branch, json.dumps({"file": "src/app.py", "i": i}), now - 10 + i),
            )
        con.execute("COMMIT;")
        sync_project_pending_stats(data_dir, con, ctx.project_id)
    finally:
        con.close()
    return ctx.project_id, dbp


class TestV4Acceptance(unittest.TestCase):
    def setUp(self) -> None:
        self._old_allow = os.environ.get("AG_MEMORY_ALLOW_TMP_WORKSPACE")
        os.environ["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = "1"

    def tearDown(self) -> None:
        if self._old_allow is None:
            os.environ.pop("AG_MEMORY_ALLOW_TMP_WORKSPACE", None)
        else:
            os.environ["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = self._old_allow

    def test_ac1_reclaim_vs_prepare_barrier_zero_live_reset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            pid, dbp = _seed_wal(data_dir, repo_dir, 20)

            for _ in range(20):
                barrier = threading.Barrier(2)
                errs: list[BaseException] = []

                def do_prepare(b: threading.Barrier = barrier, e: list[BaseException] = errs) -> None:
                    try:
                        b.wait(timeout=3.0)
                        prepare_batch(data_dir, workspace_path=repo_dir, limit=2)
                    except BaseException as exc:  # noqa: BLE001
                        e.append(exc)

                def do_reclaim(b: threading.Barrier = barrier, e: list[BaseException] = errs) -> None:
                    try:
                        b.wait(timeout=3.0)
                        reclaim_expired_leases(None, data_dir, int(time.time()))
                    except BaseException as exc:  # noqa: BLE001
                        e.append(exc)

                t1 = threading.Thread(target=do_prepare)
                t2 = threading.Thread(target=do_reclaim)
                t1.start()
                t2.start()
                t1.join(timeout=5.0)
                t2.join(timeout=5.0)
                self.assertEqual(errs, [])

            # Every active uncommitted lease must still have its WAL rows leased (not reset)
            reg = open_registry_ro(data_dir)
            con = open_proj_ro(dbp)
            assert reg is not None and con is not None
            try:
                now = int(time.time())
                active_lids = [
                    str(r["lease_id"])
                    for r in reg.execute(
                        "SELECT lease_id FROM gc_leases WHERE project_id = ? AND committed_at IS NULL AND expires_at >= ?",
                        (pid, now),
                    ).fetchall()
                ]
                self.assertGreater(len(active_lids), 0)
                for lid in active_lids:
                    cnt = con.execute("SELECT COUNT(*) FROM wal_events WHERE lease_id = ? AND processed_state = 'leased'", (lid,)).fetchone()[0]
                    self.assertGreater(cnt, 0)
            finally:
                reg.close()
                con.close()

    def test_ac2_split_commit_auto_heals_via_committed_leases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            _seed_wal(data_dir, repo_dir, 5)
            batch = prepare_batch(data_dir, workspace_path=repo_dir, limit=5)
            lid = str(batch["lease_id"])
            commit_batch(
                data_dir,
                lease_id=lid,
                upserts=[{"kind": "episode", "layer": "L1_EPISODIC", "title": "Heal test", "summary": "Committed cleanly"}],
            )
            # Simulate crash between project.db commit and registry.db update + lease expired
            reg = open_registry_rw(data_dir)
            try:
                reg.execute("BEGIN IMMEDIATE;")
                reg.execute("UPDATE gc_leases SET committed_at = NULL, expires_at = ? WHERE lease_id = ?", (int(time.time()) - 10, lid))
                reg.execute("COMMIT;")
            finally:
                reg.close()

            reclaimed = reclaim_expired_leases(None, data_dir, int(time.time()))
            self.assertEqual(reclaimed, 0)
            reg2 = open_registry_ro(data_dir)
            assert reg2 is not None
            try:
                ca = reg2.execute("SELECT committed_at FROM gc_leases WHERE lease_id = ?", (lid,)).fetchone()[0]
                self.assertGreater(int(ca), 0)
            finally:
                reg2.close()

    def test_ac3_two_project_fairness_no_starvation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_a = os.path.join(tmp, "repo_a")
            repo_b = os.path.join(tmp, "repo_b")
            _init_git_repo(repo_a)
            _init_git_repo(repo_b)
            pid_a, _ = _seed_wal(data_dir, repo_a, 80, conv_prefix="a")
            pid_b, _ = _seed_wal(data_dir, repo_b, 30, conv_prefix="b")

            b1 = prepare_batch(data_dir, limit=10)
            first_pid = str(b1["project_id"])
            commit_batch(
                data_dir,
                lease_id=str(b1["lease_id"]),
                upserts=[{"kind": "episode", "layer": "L1_EPISODIC", "title": "Batch 1", "summary": "Still pending"}],
            )
            # Next unpinned prepare_batch MUST switch to the other project (no starvation)
            b2 = prepare_batch(data_dir, limit=10)
            second_pid = str(b2["project_id"])
            self.assertEqual({first_pid, second_pid}, {pid_a, pid_b})

    def test_ac4_async_zero_lease_backoff(self) -> None:
        gc_gate = _load_script_module("gc_gate_v4", os.path.join(_BIN_DIR, "ag_memory_gc_gate.py"))
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            _seed_wal(data_dir, repo_dir, 5)
            reg = open_registry_ro(data_dir)
            assert reg is not None
            try:
                now = int(time.time())
                # Negative: immediate check after rc==0 (allow_zero_lease_failure=False) must NOT backoff
                f1, r1, e1 = gc_gate._evaluate_previous_spawn(
                    reg,
                    now,
                    {"last_spawn_at": now, "last_evaluated_spawn_at": 0, "consecutive_failures": 0, "next_retry_at": 0},
                    [30, 120],
                    600,
                    spawn_guard_sec=300,
                    spawn_timeout_sec=600,
                    allow_zero_lease_failure=False,
                )
                self.assertEqual((f1, r1, e1), (0, 0, 0))

                # Positive: subsequent run past max(guard, timeout) with zero leases MUST backoff
                f2, r2, e2 = gc_gate._evaluate_previous_spawn(
                    reg,
                    now + 700,
                    {"last_spawn_at": now, "last_evaluated_spawn_at": 0, "consecutive_failures": 0, "next_retry_at": 0},
                    [30, 120],
                    600,
                    spawn_guard_sec=300,
                    spawn_timeout_sec=600,
                    allow_zero_lease_failure=True,
                )
                self.assertEqual(f2, 1)
                self.assertGreater(r2, now + 700)
                self.assertEqual(e2, now)
            finally:
                reg.close()

    def test_ac5_self_supersede_blocked_in_service_and_trigger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            r1 = record_memory(
                data_dir=data_dir,
                workspace_path=repo_dir,
                kind="decision",
                title="Same Title",
                summary="Same Summary",
                why_context="Initial",
            )
            mid = str(r1["id"])
            # Same content_hash with supersedes_id == mid must stay active and NOT self-reference
            r2 = record_memory(
                data_dir=data_dir,
                workspace_path=repo_dir,
                kind="decision",
                title="Same Title",
                summary="Same Summary",
                why_context="Updated",
                supersedes_id=mid,
            )
            self.assertEqual(r2["status"], "active")
            ctx = resolve_workspace(repo_dir, repo_dir)
            assert ctx is not None
            dbp = project_db_path(data_dir, ctx.slug, ctx.project_id)
            con = open_proj_rw(dbp)
            try:
                row = con.execute("SELECT status, supersedes_id FROM memories WHERE id = ?", (mid,)).fetchone()
                self.assertEqual(row["status"], "active")
                self.assertIsNone(row["supersedes_id"])
                with self.assertRaises(sqlite3.DatabaseError) as ctx_err:
                    con.execute("UPDATE memories SET supersedes_id = id WHERE id = ?", (mid,))
                self.assertIn("ERR_SELF_SUPERSEDE", str(ctx_err.exception))
            finally:
                con.close()

    def test_ac6_hit_buffer_multithreaded_batching(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            rec = record_memory(
                data_dir=data_dir,
                workspace_path=repo_dir,
                kind="gotcha",
                title="Hit buffer batch",
                summary="Batching threshold test",
                why_context="Reduce synchronous writes",
            )
            mid = str(rec["id"])
            ctx = resolve_workspace(repo_dir, repo_dir)
            assert ctx is not None
            dbp = project_db_path(data_dir, ctx.slug, ctx.project_id)
            hb = HitBuffer(flush_threshold=5, flush_interval_sec=30.0)
            for _ in range(4):
                hb.record_hits(dbp, [mid])
            con = open_proj_ro(dbp)
            assert con is not None
            try:
                self.assertIsNone(con.execute("SELECT hit_count FROM memory_hits WHERE memory_id = ?", (mid,)).fetchone())
            finally:
                con.close()
            # 5th hit triggers atomic flush
            hb.record_hits(dbp, [mid])
            con2 = open_proj_ro(dbp)
            assert con2 is not None
            try:
                row = con2.execute("SELECT hit_count FROM memory_hits WHERE memory_id = ?", (mid,)).fetchone()
                self.assertEqual(int(row["hit_count"]), 5)
            finally:
                con2.close()

    def test_ac7_scrubbing_and_gitleaks_field_redaction(self) -> None:
        self.assertNotIn("abc12345", scrub_text("max_token_secret=abc12345"))
        self.assertTrue(is_secret_path("/repo/.git-credentials"))
        self.assertTrue(is_secret_path("/repo/terraform.tfstate"))
        self.assertTrue(is_secret_path("/repo/.htpasswd"))
        huge = "a" * 120000 + " password=supersecret"
        t0 = time.monotonic()
        scrubbed = scrub_text(huge, max_len=200)
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertEqual(len(scrubbed), 200)
        red_txt, _flagged = redact_with_gitleaks("benign line\nsecret_key=topsecretval\nanother ok line")
        self.assertNotIn("topsecretval", red_txt)
        self.assertIn("benign line", red_txt)

    def test_ac8_transcript_detection_and_post_tool_use_fast_sh(self) -> None:
        hook_mod = _load_script_module("hook_v4", os.path.join(_BIN_DIR, "ag_memory_hook.py"))
        self.assertFalse(hook_mod._transcript_lacks_user_input("/nonexistent/fresh_session.jsonl"))
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as tf:
            empty_path = tf.name
        try:
            self.assertFalse(hook_mod._transcript_lacks_user_input(empty_path))
        finally:
            subprocess.run(["safe-trash", empty_path], check=False, capture_output=True)

        fast_sh = os.path.join(_BIN_DIR, "post_tool_use_fast.sh")
        if shutil.which("jq"):
            # Positive short-circuit: git status / ls -la return {} without errors
            for ro_cmd in ("git status", "ls -la src/"):
                payload = json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": ro_cmd}}})
                p = subprocess.run(["/bin/sh", fast_sh], input=payload, text=True, capture_output=True, check=False)
                self.assertEqual(p.returncode, 0)
                self.assertEqual(p.stdout.strip(), "{}")
            # Verify negative mutating commands pass through to Python (use bogus data_dir -> still fail-open {})
            # Check via direct jq expression matching the exact guard contract
            mut_cmds = ["git branch -D feat", "git diff --output out.patch", "ls > out.txt", "ls $(whoami)"]
            for mc in mut_cmds:
                q_expr = (
                    '(.error // "") == "" and (.stderr // "") == "" and (.toolCall.name // "") == "run_command" '
                    'and ((.toolCall.args.CommandLine) | test("^[[:space:]]*(ls|pwd|cat|head|tail|rg|fd|wc)([[:space:]]+[^|&;<>`$\\n()]+)?[[:space:]]*$") '
                    'or (((.toolCall.args.CommandLine) | test("^[[:space:]]*git[[:space:]]+(status|diff|log|show|rev-parse)([[:space:]]+[^|&;<>`$\\n()]+)?[[:space:]]*$")) '
                    'and ((.toolCall.args.CommandLine) | test("(^|[[:space:]])--output([=[:space:]]|$)") | not)))'
                )
                payload = json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": mc}}})
                p = subprocess.run(["jq", "-e", q_expr], input=payload, text=True, capture_output=True, check=False)
                self.assertNotEqual(p.returncode, 0, f"mutating command wrongly fast-exited: {mc}")

    def test_ac9_cjk_english_staging_branch_and_anchored_wal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            record_memory(
                data_dir=data_dir,
                workspace_path=repo_dir,
                kind="gotcha",
                title="版本问题升级说明",
                summary="Java config error handling during plugin version upgrade",
                why_context="Recall precision regression test",
                paths=["src/app.py"],
                tags=["java", "config", "error", "版本", "升级"],
            )
            pid, dbp = _seed_wal(data_dir, repo_dir, 100, conv_prefix="single")
            # Put all 100 events in one conversation so WAL-80 exceeds old LIMIT 64
            con = open_proj_rw(dbp)
            try:
                con.execute("BEGIN IMMEDIATE;")
                con.execute("UPDATE wal_events SET conversation_id = 'big-conv', scope_branch = 'main'")
                con.execute("INSERT INTO wal_episodes(project_id, conversation_id, scope_branch, summary_text, paths_json, fts_tokens, first_wal_id, last_wal_id, event_count, has_meaningful, updated_at) VALUES (?, 'big-conv', 'main', 'Main branch staging context', '[\"src/app.py\"]', 'main staging context src_app_py', 1, 100, 100, 1, ?)", (pid, int(time.time())))
                con.execute("COMMIT;")
            finally:
                con.close()

            con_ro = open_proj_ro(dbp)
            assert con_ro is not None
            try:
                zh_hits = search_memories(con_ro, pid, "main", "main", query="版本问题升级")
                en_hits = search_memories(con_ro, pid, "main", "main", query="java config error")
                self.assertGreater(len(zh_hits), 0)
                self.assertGreater(len(en_hits), 0)
                # Staging search from feature branch must still find main (default_branch) staging
                stg = search_recent_staging(con_ro, pid, "feat/x", query="staging context", default_branch="main")
                self.assertGreater(len(stg), 0)
            finally:
                con_ro.close()

            got = get_memories_and_wal(data_dir, workspace_path=repo_dir, ids=["WAL-80"])
            self.assertEqual(len(got["memories"]), 1)
            self.assertTrue(any(ev["id"] == 80 for ev in got["memories"][0]["events"]))
            self.assertIn("truncated", got["memories"][0])

    def test_ac10_immutable_install_and_data_dir_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plugin_copy = os.path.join(tmp, "plugin")
            data_dir = os.path.join(tmp, "data")
            for sub in ("bin", "lib", "templates"):
                shutil.copytree(_REPO_ROOT / sub, os.path.join(plugin_copy, sub))
            for fn in ("plugin.json", "hooks.json", "mcp_config.json"):
                shutil.copy2(_REPO_ROOT / fn, os.path.join(plugin_copy, fn))
            before = {
                fn: Path(plugin_copy, fn).read_bytes()
                for fn in ("hooks.json", "mcp_config.json", "bin/pre_invocation_fast.sh")
            }
            p = subprocess.run(
                [sys.executable, "-B", os.path.join(plugin_copy, "bin", "install.py"), "--plugin-dir", plugin_copy, "--data-dir", data_dir],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            for fn, raw in before.items():
                self.assertEqual(Path(plugin_copy, fn).read_bytes(), raw, f"install.py mutated {fn}")

            # resolve_data_dir falls back to PLUGIN_DATA when no legacy/XDG DB exists
            with mock.patch.dict(os.environ, {"AG_MEMORY_DIR": "", "XDG_DATA_HOME": os.path.join(tmp, "empty_xdg"), "PLUGIN_DATA": os.path.join(tmp, "pdata")}, clear=False):
                # Only assert PLUGIN_DATA when ~/.local/share/ag-memory/registry.db doesn't exist in this env
                if not os.path.isfile(os.path.expanduser("~/.local/share/ag-memory/registry.db")):
                    self.assertEqual(resolve_data_dir(), os.path.realpath(os.path.join(tmp, "pdata")))

    def test_ac11_mcp_inspect_resources_and_multiline_lsp(self) -> None:
        mcp_mod = _load_script_module("mcp_v4", os.path.join(_BIN_DIR, "ag_memory_mcp.py"))
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            record_memory(data_dir=data_dir, workspace_path=repo_dir, kind="decision", title="MCP v4 test", summary="Inspect and resources", why_context="AC-11")
            tools = {t["name"]: t for t in mcp_mod._TOOLS}
            self.assertIn("inspect", tools)
            self.assertTrue(tools["inspect"]["annotations"]["readOnlyHint"])
            self.assertFalse(tools["inspect"]["annotations"]["destructiveHint"])
            self.assertIn("properties", tools["maintain"]["inputSchema"]["properties"]["upserts"]["items"])

            # Deprecated read-only actions are now cleanly rejected with actionable redirect hint to inspect
            resp_old = mcp_mod._handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "maintain", "arguments": {"action": "status", "workspace_path": repo_dir}}}, data_dir)
            self.assertTrue(resp_old["result"]["isError"])
            self.assertIn("inspect", resp_old["result"]["content"][0]["text"])

            # Resources list + read
            res_list = mcp_mod._handle_request({"jsonrpc": "2.0", "id": 2, "method": "resources/list"}, data_dir)
            uris = [r["uri"] for r in res_list["result"]["resources"]]
            self.assertIn("memory://projects", uris)
            r_read = mcp_mod._handle_request({"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": "memory://projects"}}, data_dir)
            self.assertIn("data-only", r_read["result"]["contents"][0]["text"])

            # Multi-header LSP Content-Length not on line 1
            body = b'{"jsonrpc":"2.0","id":9,"method":"ping"}'
            buf = bytearray(f"Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: {len(body)}\r\n\r\n".encode("ascii") + body)
            msg, mode, need_more = mcp_mod._try_extract_message(buf)
            self.assertFalse(need_more)
            self.assertEqual(mode, "lsp")
            self.assertEqual(msg["method"], "ping")

    def test_ac12_adoption_rate_bounded_0_to_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            rec = record_memory(data_dir=data_dir, workspace_path=repo_dir, kind="decision", title="Adopt", summary="Test rate", why_context="AC-12")
            mid = str(rec["id"])
            ctx = resolve_workspace(repo_dir, repo_dir)
            assert ctx is not None
            dbp = project_db_path(data_dir, ctx.slug, ctx.project_id)
            record_surfaced_nonblocking(dbp, [mid])
            # 5 search-origin gets (not surfaced) should NOT push adoption_rate > 1.0
            for _ in range(5):
                get_memories_and_wal(data_dir, workspace_path=repo_dir, ids=[mid])
            st = collect_stats(data_dir, workspace_path=repo_dir, days=7)
            mh = st["projects"][0]["memory_hits"]
            self.assertGreaterEqual(mh["adoption_rate"], 0.0)
            self.assertLessEqual(mh["adoption_rate"], 1.0)
            self.assertEqual(mh["search_hit_count"], 5)

    def test_ac13_v3_to_v4_migration_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reg_path = os.path.join(tmp, "registry.db")
            proj_dir = os.path.join(tmp, "projects")
            os.makedirs(proj_dir, exist_ok=True)
            proj_path = os.path.join(proj_dir, "demo-git_deadbeef.db")
            now = int(time.time())
            rcon = sqlite3.connect(reg_path)
            rcon.executescript(
                "CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at INTEGER NOT NULL);"
                "CREATE TABLE projects(project_id TEXT PRIMARY KEY, canonical_key TEXT UNIQUE, slug TEXT, root_path TEXT, git_common_dir TEXT, is_submodule INTEGER DEFAULT 0, default_branch TEXT DEFAULT 'main', last_sweep_sha TEXT, has_pending_wal INTEGER DEFAULT 0, pending_wal_count INTEGER DEFAULT 0, oldest_pending_at INTEGER DEFAULT 0, last_gc_at INTEGER DEFAULT 0, created_at INTEGER, last_seen_at INTEGER);"
                "CREATE TABLE gc_leases(lease_id TEXT PRIMARY KEY, project_id TEXT, model_tier TEXT, max_wal_id INTEGER, event_ids_json TEXT, claimed_at INTEGER DEFAULT 0, expires_at INTEGER, committed_at INTEGER);"
                "CREATE TABLE session_seen(conv_hash TEXT PRIMARY KEY, project_id TEXT, is_isolated_gate INTEGER, surfaced_ids_json TEXT, user_why TEXT, user_why_flushed INTEGER, last_failed_cat TEXT, updated_at INTEGER);"
                "PRAGMA user_version = 3;"
            )
            rcon.execute("INSERT INTO projects VALUES ('git_deadbeef','local:x','demo','/tmp/x','/tmp/x/.git',0,'main',NULL,0,0,0,0,?,?)", (now, now))
            rcon.commit()
            rcon.close()

            pcon = sqlite3.connect(proj_path)
            pcon.executescript(
                "CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at INTEGER NOT NULL);"
                "CREATE TABLE wal_events(id INTEGER PRIMARY KEY AUTOINCREMENT, project_id TEXT, conversation_id TEXT, scope_branch TEXT, base_sha TEXT, head_sha TEXT, is_dirty INTEGER, event_type TEXT, tool_name TEXT, target_paths TEXT, payload_json TEXT, lease_id TEXT, processed_state TEXT, created_at INTEGER);"
                "CREATE TABLE wal_episodes(ep_seq INTEGER PRIMARY KEY, project_id TEXT, conversation_id TEXT, scope_branch TEXT, summary_text TEXT, paths_json TEXT, fts_tokens TEXT, first_wal_id INTEGER, last_wal_id INTEGER, event_count INTEGER, edit_seq INTEGER, last_stop_edit_seq INTEGER, has_meaningful INTEGER, updated_at INTEGER, UNIQUE(project_id, conversation_id));"
                "CREATE VIRTUAL TABLE wal_staging_fts USING fts5(fts_tokens, summary_text, content='wal_episodes', content_rowid='ep_seq');"
                "CREATE TABLE memories(seq INTEGER PRIMARY KEY, id TEXT UNIQUE, project_id TEXT, scope_branch TEXT, layer TEXT, kind TEXT, status TEXT, pinned INTEGER, drift_status TEXT, importance INTEGER, confidence REAL, title TEXT, summary TEXT, why_context TEXT, body TEXT, paths_json TEXT, symbols_json TEXT, tags_json TEXT, base_sha TEXT, verified_sha TEXT, supersedes_id TEXT, content_hash TEXT, core_tokens TEXT, detail_tokens TEXT, fts_tokens TEXT, created_at INTEGER, updated_at INTEGER, verified_at INTEGER);"
                "CREATE TABLE memory_hits(memory_id TEXT PRIMARY KEY, hit_count INTEGER, last_hit_at INTEGER, surfaced_count INTEGER, last_surfaced_at INTEGER);"
                "CREATE VIEW memories_active_v AS SELECT seq AS rowid, core_tokens, detail_tokens, title, summary FROM memories WHERE status='active';"
                "CREATE VIRTUAL TABLE memories_fts USING fts5(core_tokens, detail_tokens, title, summary, content='memories_active_v', content_rowid='rowid');"
                "PRAGMA user_version = 3;"
            )
            # Dirty self-referencing row + hits for backfill check
            pcon.execute("INSERT INTO memories(id,project_id,scope_branch,layer,kind,status,pinned,drift_status,importance,confidence,title,summary,why_context,body,paths_json,symbols_json,tags_json,supersedes_id,content_hash,core_tokens,detail_tokens,fts_tokens,created_at,updated_at,verified_at) VALUES ('M-self','git_deadbeef','*','L2_SEMANTIC','decision','active',0,'ok',3,0.9,'T','S','','','[]','[]','[]','M-self','h1','t','s','t s',?,?,?)", (now, now, now))
            pcon.execute("INSERT INTO memories_fts(memories_fts) VALUES('rebuild');")
            pcon.execute("INSERT INTO memory_hits VALUES ('M-self', 5, ?, 2, ?)", (now, now))
            pcon.commit()
            pcon.close()

            res = migrate_all(tmp)
            self.assertEqual(res["target_version"], SCHEMA_VERSION)
            bdir = str(res["backup_dir"])
            self.assertTrue(os.path.basename(bdir).startswith(f"pre-migrate-v{SCHEMA_VERSION}-"))

            p2 = sqlite3.connect(proj_path)
            p2.row_factory = sqlite3.Row
            try:
                self.assertEqual(p2.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
                m = p2.execute("SELECT supersedes_id, drifted_since FROM memories WHERE id='M-self'").fetchone()
                self.assertIsNone(m["supersedes_id"])
                self.assertEqual(m["drifted_since"], 0)
                h = p2.execute("SELECT recall_hit_count, search_hit_count FROM memory_hits WHERE memory_id='M-self'").fetchone()
                self.assertEqual((h["recall_hit_count"], h["search_hit_count"]), (2, 3))
            finally:
                p2.close()

            # Rollback simulation to v3
            for suffix in ("-wal", "-shm"):
                for p in (reg_path + suffix, proj_path + suffix):
                    if os.path.exists(p):
                        subprocess.run(["safe-trash", p], check=True, capture_output=True)
            shutil.copy2(os.path.join(bdir, "registry.db"), reg_path)
            shutil.copy2(os.path.join(bdir, os.path.basename(proj_path)), proj_path)
            pr = sqlite3.connect(proj_path)
            try:
                self.assertEqual(pr.execute("PRAGMA user_version").fetchone()[0], 3)
                self.assertEqual(pr.execute("PRAGMA integrity_check").fetchone()[0].lower(), "ok")
            finally:
                pr.close()

    def test_ac14_static_single_ddl_no_cycle_no_umask(self) -> None:
        lib_dir = _REPO_ROOT / "lib" / "ag_memory"
        ddl_re = re.compile(r"CREATE\s+(?:TABLE|TRIGGER|VIRTUAL\s+TABLE)\b", re.IGNORECASE)
        for py in lib_dir.glob("*.py"):
            txt = py.read_text(encoding="utf-8")
            if py.name != "schema.py":
                self.assertIsNone(ddl_re.search(txt), f"DDL leaked outside schema.py: {py.name}")
            self.assertNotIn("os.umask(", txt, f"os.umask found in {py.name}")
        git_txt = (lib_dir / "git_ctx.py").read_text(encoding="utf-8")
        self.assertNotIn("from .drift", git_txt)
        self.assertNotIn("import drift", git_txt)

    def test_ac15_semantic_ssrf_guard_and_mock_rerank(self) -> None:
        ok_bad, _ = validate_semantic_endpoint("file:///etc/passwd", allow_remote=True)
        self.assertFalse(ok_bad)
        ok_rem, _ = validate_semantic_endpoint("https://example.com/v1/embeddings", allow_remote=False)
        self.assertFalse(ok_rem)
        ok_loc, _ = validate_semantic_endpoint("http://127.0.0.1:11434/api/embeddings", allow_remote=False)
        self.assertTrue(ok_loc)

        import urllib.error

        class _FakeResp:
            def __init__(self, payload: bytes) -> None:
                self._payload = payload

            def read(self, _n: int = -1) -> bytes:
                return self._payload

            def __enter__(self) -> Self:
                return self

            def __exit__(self, *_exc: object) -> bool:
                return False

        def _fake_open(self_opener, req, timeout=None):
            body = json.loads((req.data or b"{}").decode("utf-8"))
            txt = str(body.get("prompt") or "")
            vec = [1.0, 0.0] if ("JWT" in txt or "登录超时" in txt) else [0.0, 1.0]
            return _FakeResp(json.dumps({"embedding": vec}).encode("utf-8"))

        def _timeout_open(self_opener, req, timeout=None):
            raise TimeoutError("mock timeout")

        def _http500_open(self_opener, req, timeout=None):
            raise urllib.error.HTTPError(req.full_url, 500, "err", None, None)

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            r_sem = record_memory(data_dir=data_dir, workspace_path=repo_dir, kind="gotcha", title="JWT expiration", summary="Token expiry fix", why_context="Auth")
            mid = str(r_sem["id"])
            ctx = resolve_workspace(repo_dir, repo_dir)
            assert ctx is not None
            dbp = project_db_path(data_dir, ctx.slug, ctx.project_id)
            con = open_proj_rw(dbp)
            try:
                upsert_memory_vector(con, mid, "mock", "h", [1.0, 0.0])
            finally:
                con.close()
            con_ro = open_proj_ro(dbp)
            assert con_ro is not None
            try:
                sem_cfg = {"enabled": True, "provider": "ollama", "endpoint": "http://127.0.0.1:11434/api/embeddings", "model": "mock", "timeout_ms": 500, "blend_weight": 0.6}
                with mock.patch("urllib.request.OpenerDirector.open", _fake_open):
                    hits = search_memories(con_ro, ctx.project_id, "main", "main", query="登录超时", semantic_config=sem_cfg)
                    self.assertTrue(any(h["id"] == mid for h in hits))
                # Fail-open on timeout and HTTP 500
                with mock.patch("urllib.request.OpenerDirector.open", _timeout_open):
                    self.assertEqual(search_memories(con_ro, ctx.project_id, "main", "main", query="登录超时", semantic_config=sem_cfg), [])
                with mock.patch("urllib.request.OpenerDirector.open", _http500_open):
                    self.assertEqual(search_memories(con_ro, ctx.project_id, "main", "main", query="登录超时", semantic_config=sem_cfg), [])
            finally:
                con_ro.close()

    def test_ac16_drift_self_healing_l1_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            r_l1 = record_memory(data_dir=data_dir, workspace_path=repo_dir, kind="episode", layer="L1_EPISODIC", title="Gone L1", summary="Old file", why_context="t", paths=["src/gone.py"])
            r_l2 = record_memory(data_dir=data_dir, workspace_path=repo_dir, kind="decision", layer="L2_SEMANTIC", title="Gone L2", summary="Old file", why_context="t", paths=["src/gone.py"])
            r_pin = record_memory(data_dir=data_dir, workspace_path=repo_dir, kind="decision", layer="L1_EPISODIC", title="Gone Pin", summary="Old file", why_context="t", paths=["src/gone.py"])
            ctx = resolve_workspace(repo_dir, repo_dir)
            assert ctx is not None
            dbp = project_db_path(data_dir, ctx.slug, ctx.project_id)
            cli_set_pinned(dbp, str(r_pin["id"]), 1)

            tier0_sweep(data_dir, repo_dir, force=True)
            con = open_proj_rw(dbp)
            old_ts = int(time.time()) - 40 * 86400
            try:
                con.execute("BEGIN IMMEDIATE;")
                for mid in (str(r_l1["id"]), str(r_l2["id"])):
                    row = con.execute("SELECT drifted_since FROM memories WHERE id = ?", (mid,)).fetchone()
                    self.assertGreater(int(row["drifted_since"]), 0)
                    con.execute("UPDATE memories SET drifted_since = ? WHERE id = ?", (old_ts, mid))
                con.execute("COMMIT;")
            finally:
                con.close()

            pr = gc_prune(data_dir, project_id=ctx.project_id)
            self.assertEqual(pr["drift_l1_archived"], 1)
            con2 = open_proj_ro(dbp)
            assert con2 is not None
            try:
                self.assertEqual(con2.execute("SELECT status FROM memories WHERE id = ?", (str(r_l1["id"]),)).fetchone()[0], "archived")
                self.assertEqual(con2.execute("SELECT status FROM memories WHERE id = ?", (str(r_l2["id"]),)).fetchone()[0], "active")
                self.assertEqual(con2.execute("SELECT status FROM memories WHERE id = ?", (str(r_pin["id"]),)).fetchone()[0], "active")
            finally:
                con2.close()
            conflicts = list_open_conflicts_with_slices(data_dir, ctx.project_id)
            self.assertTrue(any(c.get("kind") == "stale_drift" and c.get("target_id") == str(r_l2["id"]) for c in conflicts))

            # Restoring the missing file and re-sweeping must reset drift_status='ok' and drifted_since=0
            with open(os.path.join(repo_dir, "src", "gone.py"), "w", encoding="utf-8") as fh:
                fh.write("# restored\n")
            tier0_sweep(data_dir, repo_dir, force=True)
            con3 = open_proj_ro(dbp)
            assert con3 is not None
            try:
                restored = con3.execute("SELECT drift_status, drifted_since FROM memories WHERE id = ?", (str(r_l2["id"]),)).fetchone()
                self.assertEqual(restored["drift_status"], "ok")
                self.assertEqual(int(restored["drifted_since"]), 0)
            finally:
                con3.close()

    def test_ac17_lossless_export_import_and_log_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            r1 = record_memory(data_dir=data_dir, workspace_path=repo_dir, kind="decision", title="Base", summary="Base rule", why_context="w")
            r2 = record_memory(data_dir=data_dir, workspace_path=repo_dir, kind="decision", title="New", summary="Replaces base", why_context="w", supersedes_id=str(r1["id"]))
            ctx = resolve_workspace(repo_dir, repo_dir)
            assert ctx is not None
            dbp = project_db_path(data_dir, ctx.slug, ctx.project_id)
            cli_set_pinned(dbp, str(r2["id"]), 1)
            record_surfaced_nonblocking(dbp, [str(r2["id"])])
            get_memories_and_wal(data_dir, workspace_path=repo_dir, ids=[str(r2["id"])])

            bundle = export_memories(data_dir, workspace_path=repo_dir, fmt="json")
            assert isinstance(bundle, dict)
            data_dir2 = os.path.join(tmp, "data2")
            import_memories(data_dir2, workspace_path=repo_dir, payload=bundle, restore_pinned=True)
            dbp2 = project_db_path(data_dir2, ctx.slug, ctx.project_id)
            con2 = open_proj_ro(dbp2)
            assert con2 is not None
            try:
                m2 = con2.execute("SELECT pinned, supersedes_id FROM memories WHERE id = ?", (str(r2["id"]),)).fetchone()
                self.assertEqual(int(m2["pinned"]), 1)
                self.assertEqual(str(m2["supersedes_id"]), str(r1["id"]))
                h2 = con2.execute("SELECT hit_count, surfaced_count FROM memory_hits WHERE memory_id = ?", (str(r2["id"]),)).fetchone()
                self.assertEqual((int(h2["hit_count"]), int(h2["surfaced_count"])), (1, 1))
            finally:
                con2.close()

            # Preserve unknown config keys + verify log rotation creates -001.jsonl and query_logs reads both
            cfg = load_config(data_dir2)
            cfg["custom_ext"] = {"foo": "bar"}
            save_config(data_dir2, cfg)
            self.assertEqual(load_config(data_dir2).get("custom_ext"), {"foo": "bar"})
            set_config_value(data_dir2, "telemetry.max_file_bytes", "131072")
            log_event(data_dir2, "test", "rotate_base", outcome="ok")
            mkey = time.strftime("%Y-%m", time.localtime())
            base_log = os.path.join(data_dir2, "logs", f"events-{mkey}.jsonl")
            with open(base_log, "a", encoding="utf-8") as fh:
                fh.write(" " * (131072 + 16) + "\n")
            log_event(data_dir2, "test", "rotate_next", outcome="ok")
            rot_log = os.path.join(data_dir2, "logs", f"events-{mkey}-001.jsonl")
            self.assertTrue(os.path.isfile(rot_log))
            ql = query_logs(data_dir2, days=7, limit=20)
            events_seen = {e.get("event") for e in ql["events"]}
            self.assertIn("rotate_base", events_seen)
            self.assertIn("rotate_next", events_seen)


if __name__ == "__main__":
    unittest.main()
