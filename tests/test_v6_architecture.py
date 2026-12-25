"""Comprehensive v6.0.0 architecture & acceptance tests covering AC-1 through AC-8 plus feedback, dedup & CLI."""

from __future__ import annotations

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
if _BIN_DIR not in sys.path:
    sys.path.insert(0, _BIN_DIR)

from ag_memory import SCHEMA_VERSION, __version__
from ag_memory.config import CONFIG_VERSION, load_config, set_config_value
from ag_memory.db import (
    GLOBAL_PROJECT_ID,
    find_project_db_by_id,
    global_db_path,
    open_global_ro,
    open_proj_ro,
    open_registry_ro,
)
from ag_memory.dedup import find_near_duplicates_in_project, numeric_signature
from ag_memory.hook_capture import _handle_post_tool_use
from ag_memory.hook_recall import _handle_pre_invocation, _handle_session_start
from ag_memory.migrations import migrate_all, rollback_from_backup
from ag_memory.ops import (
    get_memories_and_wal,
    list_pin_proposals,
    propose_pin_memory,
    record_memory,
    record_memory_feedback,
    resolve_project_for_op,
    review_pin_proposal,
    search_global_memories,
    tier0_sweep,
)
from ag_memory.recall import search_memories
from ag_memory.schema import PROJECT_DDL_STATEMENTS, REGISTRY_DDL_STATEMENTS


def _init_git_repo(repo_dir: str, num_files: int = 3) -> None:
    os.makedirs(os.path.join(repo_dir, "src"), exist_ok=True)
    for i in range(num_files):
        Path(repo_dir, "src", f"mod_{i}.py").write_text(f"def func_{i}():\n    return {i}\n", encoding="utf-8")
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    subprocess.run(["git", "init", "-b", "main", repo_dir], check=True, capture_output=True)
    subprocess.run(["git", "-C", repo_dir, "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", repo_dir, "commit", "-m", "init"], check=True, capture_output=True, env=env)


def _capture_hook(fn, payload: dict, data_dir: str) -> tuple[dict, dict]:
    buf = io.StringIO()
    with mock.patch.object(sys, "stdout", buf):
        meta = fn(payload, data_dir)
    raw = buf.getvalue().strip() or "{}"
    return json.loads(raw), meta


class TestV6Architecture(unittest.TestCase):
    def setUp(self) -> None:
        self._old_allow_tmp = os.environ.get("AG_MEMORY_ALLOW_TMP_WORKSPACE")
        os.environ["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = "1"

    def tearDown(self) -> None:
        if self._old_allow_tmp is None:
            os.environ.pop("AG_MEMORY_ALLOW_TMP_WORKSPACE", None)
        else:
            os.environ["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = self._old_allow_tmp

    def test_version_and_config_v3_migration(self) -> None:
        self.assertEqual(__version__, "6.0.0")
        self.assertEqual(SCHEMA_VERSION, 6)
        self.assertEqual(CONFIG_VERSION, 3)
        with tempfile.TemporaryDirectory() as tmp:
            cfg_p = Path(tmp) / "config.json"
            cfg_p.write_text(
                json.dumps(
                    {
                        "config_version": 1,
                        "recall": {"dampen_min_surfaced": 8, "semantic": {"endpoint": "http://127.0.0.1:11434/api/embeddings"}},
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(tmp)
            self.assertEqual(cfg["config_version"], 3)
            self.assertEqual(cfg["recall"]["dampen_min_surfaced"], 15)
            self.assertTrue(cfg["recall"]["semantic"]["endpoint"].endswith("/api/embed"))
            self.assertTrue(cfg["recall"]["multi_turn_enabled"])
            self.assertEqual(cfg["drift"]["session_sweep_mode"], "sync")

    def test_ac1_global_scope_isolation_and_fallback(self) -> None:
        """AC-1: Global toolchain memories live in global.db, reject repo paths, never leak across projects."""
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_a = os.path.join(tmp, "repo_a")
            repo_b = os.path.join(tmp, "repo_b")
            _init_git_repo(repo_a)
            _init_git_repo(repo_b)

            with self.assertRaises(ValueError):
                record_memory(
                    data_dir,
                    workspace_path=None,
                    scope="global",
                    kind="gotcha",
                    title="Invalid global with path",
                    summary="Must fail",
                    paths=["src/mod_0.py"],
                )

            g_rec = record_memory(
                data_dir,
                workspace_path=None,
                scope="global",
                kind="gotcha",
                title="Homebrew Python 3.12 toolchain path",
                summary="Use opt homebrew python3.12 for deterministic sqlite fts5 support",
                why_context="System Python lacks recent FTS5 patches",
                search_aliases="python版本 环境路径 homebrew",
            )
            self.assertEqual(g_rec["scope"], "global")
            self.assertEqual(g_rec["project_id"], GLOBAL_PROJECT_ID)
            self.assertTrue(os.path.isfile(global_db_path(data_dir)))

            rec_a = record_memory(
                data_dir,
                workspace_path=repo_a,
                kind="decision",
                title="Project A secret zeta alpha engine",
                summary="Alpha uses custom retry token alphazetaunique",
                why_context="A-specific",
                paths=["src/mod_0.py"],
            )
            record_memory(
                data_dir,
                workspace_path=repo_b,
                kind="decision",
                title="Project B beta gamma module",
                summary="Beta uses gammabetaunique",
                why_context="B-specific",
                paths=["src/mod_1.py"],
            )

            # Searching from repo_b must never return Project A memory, but search_global_memories finds global
            ghits = search_global_memories(data_dir, query="Homebrew python sqlite")
            self.assertEqual(len(ghits), 1)
            self.assertEqual(ghits[0]["id"], g_rec["id"])
            self.assertEqual(ghits[0]["scope"], "global")

            res_b = resolve_project_for_op(data_dir, workspace_path=repo_b, create=False)
            assert res_b is not None
            ctx_b, dbp_b = res_b
            con_b = open_proj_ro(dbp_b)
            assert con_b is not None
            try:
                leak = search_memories(con_b, ctx_b.project_id, ctx_b.branch, ctx_b.default_branch, query="alphazetaunique")
                self.assertNotIn(rec_a["id"], [x["id"] for x in leak])
                self.assertEqual(leak, [])
            finally:
                con_b.close()

            # get() from repo_b resolves global ID via fallback, never resolves repo_a ID
            fetched = get_memories_and_wal(data_dir, workspace_path=repo_b, ids=[g_rec["id"], rec_a["id"]])
            fetched_ids = [m["id"] for m in fetched["memories"]]
            self.assertIn(g_rec["id"], fetched_ids)
            self.assertNotIn(rec_a["id"], fetched_ids)
            self.assertIn(rec_a["id"], fetched["missing_ids"])
            g_item = next(m for m in fetched["memories"] if m["id"] == g_rec["id"])
            self.assertEqual(g_item["scope"], "global")

            # PreInvocation injects [GLOBAL | M-...] tag
            out, meta = _capture_hook(
                _handle_pre_invocation,
                {
                    "conversationId": "conv-ac1",
                    "invocationNum": 0,
                    "workspacePaths": [repo_b],
                    "lastUserInput": "Homebrew Python sqlite toolchain 版本问题",
                },
                data_dir,
            )
            self.assertEqual(meta["outcome"], "recalled")
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn(f"[GLOBAL | {g_rec['id']}", msg)

    def test_ac2_multi_turn_topic_shift_recall_and_fast_shell(self) -> None:
        """AC-2: Turn 0 injects topic A; turns 1-2 stay silent; turn 4 shifting to topic B injects without re-surfacing A."""
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo)
            m_auth = record_memory(
                data_dir,
                workspace_path=repo,
                kind="gotcha",
                title="OAuth token refresh race condition",
                summary="Serialize oauth refresh mutex before rotating bearer credentials",
                why_context="Avoid 401 storms",
                paths=["src/mod_0.py"],
            )
            m_db = record_memory(
                data_dir,
                workspace_path=repo,
                kind="architecture",
                title="PostgreSQL pgbouncer transaction pooling limits",
                summary="Disable prepared statements when pgbouncer uses transaction mode",
                why_context="Prevent prepared statement errors",
                paths=["src/mod_1.py"],
            )

            # Turn 0: topic A (OAuth)
            out0, meta0 = _capture_hook(
                _handle_pre_invocation,
                {
                    "conversationId": "conv-mt-1",
                    "invocationNum": 0,
                    "workspacePaths": [repo],
                    "lastUserInput": "OAuth token refresh race mutex issue",
                },
                data_dir,
            )
            self.assertEqual(meta0["outcome"], "recalled")
            msg0 = out0["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn(m_auth["id"], msg0)

            # Turn 1: identical prompt -> skipped_followup
            out1, meta1 = _capture_hook(
                _handle_pre_invocation,
                {
                    "conversationId": "conv-mt-1",
                    "invocationNum": 1,
                    "workspacePaths": [repo],
                    "lastUserInput": "OAuth token refresh race mutex issue",
                },
                data_dir,
            )
            self.assertEqual(out1, {})
            self.assertEqual(meta1["outcome"], "skipped_followup")

            # Also verify pre_invocation_fast.sh short-circuits unchanged follow-up via qhash file
            env = {**os.environ, "AG_MEMORY_DIR": data_dir}
            fast_same = subprocess.run(
                [os.path.join(_BIN_DIR, "pre_invocation_fast.sh")],
                input=json.dumps(
                    {
                        "conversationId": "conv-mt-1",
                        "invocationNum": 1,
                        "workspacePaths": [repo],
                        "lastUserInput": "OAuth token refresh race mutex issue",
                    }
                ),
                text=True,
                capture_output=True,
                env=env,
                check=True,
            )
            self.assertEqual(fast_same.stdout.strip(), "{}")

            # Turn 2: same topic (high Jaccard) -> skipped_same_topic
            out2, meta2 = _capture_hook(
                _handle_pre_invocation,
                {
                    "conversationId": "conv-mt-1",
                    "invocationNum": 2,
                    "workspacePaths": [repo],
                    "lastUserInput": "OAuth token refresh mutex credentials check",
                },
                data_dir,
            )
            self.assertEqual(out2, {})
            self.assertEqual(meta2["outcome"], "skipped_same_topic")

            # Turn 4: distinct topic B (PostgreSQL pgbouncer) -> recalls topic B, never re-surfaces topic A
            out4, meta4 = _capture_hook(
                _handle_pre_invocation,
                {
                    "conversationId": "conv-mt-1",
                    "invocationNum": 4,
                    "workspacePaths": [repo],
                    "lastUserInput": "PostgreSQL pgbouncer transaction pooling prepared statements",
                },
                data_dir,
            )
            self.assertEqual(meta4["outcome"], "recalled")
            msg4 = out4["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn(m_db["id"], msg4)
            self.assertNotIn(m_auth["id"], msg4)

    def test_ac3_async_session_start_sweep(self) -> None:
        """AC-3: session_sweep_mode='async' returns rapidly without blocking and updates last_sweep_sha asynchronously."""
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo, num_files=4)
            set_config_value(data_dir, "drift.session_sweep_mode", "async")
            set_config_value(data_dir, "drift.session_sweep_interval_sec", "0")
            m1 = record_memory(
                data_dir,
                workspace_path=repo,
                kind="decision",
                title="Async sweep test entry",
                summary="Verify detached sweep runs in background",
                why_context="Keep frame 0 fast",
                paths=["src/mod_0.py"],
            )
            pid = m1["project_id"]

            t0 = time.monotonic()
            _out, _meta = _capture_hook(
                _handle_session_start,
                {"conversationId": "conv-async", "workspacePaths": [repo]},
                data_dir,
            )
            dur_ms = (time.monotonic() - t0) * 1000.0
            self.assertLess(dur_ms, 500.0)

            deadline = time.monotonic() + 5.0
            last_sha = ""
            while time.monotonic() < deadline:
                reg = open_registry_ro(data_dir)
                if reg is not None:
                    try:
                        row = reg.execute("SELECT last_sweep_sha FROM projects WHERE project_id = ?", (pid,)).fetchone()
                        if row and row["last_sweep_sha"]:
                            last_sha = str(row["last_sweep_sha"])
                            break
                    finally:
                        reg.close()
                time.sleep(0.1)
            self.assertTrue(bool(last_sha), "detached async sweep should populate last_sweep_sha")

    def test_ac4_concurrent_mcp_no_hol_blocking_and_tool_split(self) -> None:
        """AC-4: Concurrent MCP serves fast search while write tool is in flight, with zero corrupted frames."""
        import ag_memory_mcp

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo)
            m1 = record_memory(
                data_dir,
                workspace_path=repo,
                kind="gotcha",
                title="Concurrent MCP framing verification",
                summary="Ensure stdout lock prevents JSON-RPC interleaving",
                why_context="Thread pool safety",
                paths=["src/mod_0.py"],
            )

            # Verify split tools & maintain compat alias
            names = {t["name"] for t in ag_memory_mcp._TOOLS}
            for expected in ("search", "get", "record", "inspect", "mutate", "gc_ops", "maintain"):
                self.assertIn(expected, names)

            # Launch real stdio subprocess and fire multiple concurrent requests
            proc = subprocess.Popen(
                [sys.executable, "-B", os.path.join(_BIN_DIR, "ag_memory_mcp.py"), "--data-dir", data_dir],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                assert proc.stdin is not None and proc.stdout is not None
                reqs = [
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "gc_ops", "arguments": {"action": "tier0_sweep", "workspace_path": repo, "force": True}}},
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "search", "arguments": {"workspace_path": repo, "query": "Concurrent MCP framing"}}},
                    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "mutate", "arguments": {"action": "feedback", "workspace_path": repo, "memory_id": m1["id"], "verdict": "useful"}}},
                    {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "maintain", "arguments": {"action": "feedback", "workspace_path": repo, "memory_id": m1["id"], "verdict": "useful"}}},
                ]
                for r in reqs:
                    proc.stdin.write(json.dumps(r) + "\n")
                proc.stdin.flush()
                proc.stdin.close()

                resps: dict[int, dict] = {}
                for _ in range(len(reqs)):
                    line = proc.stdout.readline()
                    self.assertTrue(bool(line.strip()), "expected response line")
                    obj = json.loads(line)
                    resps[obj["id"]] = obj
                self.assertEqual(resps[1]["result"]["serverInfo"]["version"], "6.0.0")
                self.assertFalse(resps[2]["result"]["isError"])
                self.assertFalse(resps[3]["result"]["isError"])
                self.assertFalse(resps[4]["result"]["isError"])
                self.assertFalse(resps[5]["result"]["isError"])
                fb_payload = json.loads(resps[5]["result"]["content"][0]["text"])
                self.assertEqual(fb_payload["useful_count"], 2)
                proc.wait(timeout=10)
                self.assertEqual(proc.returncode, 0)
            finally:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream is not None:
                        stream.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

            # True concurrency overtaking test: slow tier0_sweep (0.35s) MUST NOT block fast search (id=11 arrives before id=10)
            wrapper_code = (
                "import sys, time; "
                f"sys.path.insert(0, {json.dumps(_LIB_DIR)}); "
                f"sys.path.insert(0, {json.dumps(_BIN_DIR)}); "
                "import ag_memory_mcp; "
                "orig = ag_memory_mcp.tier0_sweep; "
                "ag_memory_mcp.tier0_sweep = lambda *a, **kw: (time.sleep(0.35), orig(*a, **kw))[1]; "
                "raise SystemExit(ag_memory_mcp.main())"
            )
            proc2 = subprocess.Popen(
                [sys.executable, "-B", "-c", wrapper_code, "--data-dir", data_dir],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                assert proc2.stdin is not None and proc2.stdout is not None
                pair_reqs = [
                    {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "gc_ops", "arguments": {"action": "tier0_sweep", "workspace_path": repo, "force": True}}},
                    {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "search", "arguments": {"workspace_path": repo, "query": "Concurrent MCP framing"}}},
                ]
                for r in pair_reqs:
                    proc2.stdin.write(json.dumps(r) + "\n")
                proc2.stdin.flush()
                proc2.stdin.close()

                order: list[int] = []
                for _ in range(2):
                    line = proc2.stdout.readline()
                    obj = json.loads(line)
                    order.append(int(obj["id"]))
                    self.assertFalse(obj["result"]["isError"])
                self.assertEqual(order, [11, 10], f"fast search (11) should overtake slow tier0_sweep (10), got {order}")
                proc2.wait(timeout=10)
                self.assertEqual(proc2.returncode, 0)
            finally:
                for stream in (proc2.stdin, proc2.stdout, proc2.stderr):
                    if stream is not None:
                        stream.close()
                if proc2.poll() is None:
                    proc2.kill()
                    proc2.wait(timeout=5)

    def test_ac5_pin_proposal_immutability_and_review(self) -> None:
        """AC-5: propose_pin never flips pinned=1; only human review_pin_proposal(approve=True) pins it."""
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo)
            m1 = record_memory(
                data_dir,
                workspace_path=repo,
                kind="decision",
                title="Critical zero-trust boundary",
                summary="Validate all external inputs at gateway edge",
                why_context="Security baseline",
                paths=["src/mod_0.py"],
            )
            prop = propose_pin_memory(data_dir, m1["id"], "Repeated security redline", workspace_path=repo)
            self.assertEqual(prop["status"], "proposed")
            self.assertFalse(prop["pinned"])

            props = list_pin_proposals(data_dir, workspace_path=repo)
            self.assertEqual([p["id"] for p in props], [m1["id"]])

            # Verify SessionStart surfaces pin_proposals=1
            out, _ = _capture_hook(
                _handle_session_start,
                {"conversationId": "conv-pinprop", "workspacePaths": [repo]},
                data_dir,
            )
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("pin_proposals=1", msg)

            # Reject clears proposal without pinning
            rej = review_pin_proposal(data_dir, m1["id"], False, workspace_path=repo)
            self.assertEqual(rej["decision"], "rejected")
            self.assertFalse(rej["pinned"])
            self.assertEqual(list_pin_proposals(data_dir, workspace_path=repo), [])

            # Re-propose and approve via human CLI helper
            propose_pin_memory(data_dir, m1["id"], "Approved redline", workspace_path=repo)
            app = review_pin_proposal(data_dir, m1["id"], True, workspace_path=repo)
            self.assertEqual(app["decision"], "approved")
            self.assertTrue(app["pinned"])
            self.assertEqual(list_pin_proposals(data_dir, workspace_path=repo), [])

    def test_ac6_search_aliases_budget_and_invisible_cards(self) -> None:
        """AC-6: Bilingual search_aliases match both zh and en queries while staying hidden from recall cards."""
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo)
            m1 = record_memory(
                data_dir,
                workspace_path=repo,
                kind="gotcha",
                title="数据库连接池耗尽处理",
                summary="限制最大连接数并启用超时回收机制",
                why_context="防止高并发下请求雪崩",
                search_aliases="connection_pool_exhausted pg_timeout hikari_leak",
                paths=["src/mod_0.py"],
            )
            out, meta = _capture_hook(
                _handle_pre_invocation,
                {
                    "conversationId": "conv-alias",
                    "invocationNum": 0,
                    "workspacePaths": [repo],
                    "lastUserInput": "connection_pool_exhausted hikari_leak error",
                },
                data_dir,
            )
            self.assertEqual(meta["outcome"], "recalled")
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn(m1["id"], msg)
            self.assertNotIn("hikari_leak", msg)
            self.assertLessEqual(len(msg), 880)

    def test_ac7_manifest_sync_and_tamper_detection(self) -> None:
        """AC-7: install.py --sync-from creates MANIFEST.sha256; tampering causes doctor to fail plugin_manifest."""
        with tempfile.TemporaryDirectory() as tmp:
            plugin_dir = os.path.join(tmp, "plugin")
            data_dir = os.path.join(tmp, "data")
            inst = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    os.path.join(_BIN_DIR, "install.py"),
                    "--sync-from",
                    str(_REPO_ROOT),
                    "--plugin-dir",
                    plugin_dir,
                    "--data-dir",
                    data_dir,
                ],
                text=True,
                capture_output=True,
                check=True,
            )
            inst_obj = json.loads(inst.stdout)
            self.assertEqual(inst_obj["status"], "ok")
            self.assertTrue(os.path.isfile(os.path.join(plugin_dir, "MANIFEST.sha256")))

            doc1 = subprocess.run(
                [sys.executable, "-B", os.path.join(plugin_dir, "bin", "ag_memory_cli.py"), "--data-dir", data_dir, "doctor"],
                text=True,
                capture_output=True,
                check=True,
            )
            d1 = json.loads(doc1.stdout)
            mf1 = next(c for c in d1["checks"] if c["check"] == "plugin_manifest")
            self.assertEqual(mf1["status"], "ok")

            # Tamper with README.md inside installed copy
            Path(plugin_dir, "README.md").write_text("tampered\n", encoding="utf-8")
            doc2 = subprocess.run(
                [sys.executable, "-B", os.path.join(plugin_dir, "bin", "ag_memory_cli.py"), "--data-dir", data_dir, "doctor"],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(doc2.returncode, 0)
            d2 = json.loads(doc2.stdout)
            mf2 = next(c for c in d2["checks"] if c["check"] == "plugin_manifest")
            self.assertEqual(mf2["status"], "fail")
            self.assertIn("README.md", mf2["detail"])

    def test_ac8_v5_to_v6_migration_and_lossless_rollback(self) -> None:
        """AC-8: Migrate v5 DBs (registry + project + global) to v6 and rollback losslessly to v5."""
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo)
            m1 = record_memory(
                data_dir,
                workspace_path=repo,
                kind="decision",
                title="Pre-migration rule",
                summary="Keep exact rows across v5 to v6 migration and rollback",
                why_context="AC-8",
                paths=["src/mod_0.py"],
            )
            record_memory(
                data_dir,
                workspace_path=None,
                scope="global",
                kind="gotcha",
                title="Global pre-migration note",
                summary="Migrate global.db too",
            )
            pid = m1["project_id"]
            dbp = find_project_db_by_id(data_dir, pid)
            assert dbp is not None
            reg_p = os.path.join(data_dir, "registry.db")
            glob_p = global_db_path(data_dir)

            # Downgrade user_version markers to simulate v5 DBs
            for p in (reg_p, dbp, glob_p):
                c = sqlite3.connect(p)
                c.execute("PRAGMA user_version = 5;")
                c.commit()
                c.close()

            dry = migrate_all(data_dir, dry_run=True)
            self.assertEqual(dry["target_version"], 6)
            self.assertEqual(len(dry["plan"]), 3)

            mig = migrate_all(data_dir, dry_run=False)
            self.assertEqual(mig["target_version"], 6)
            bdir = str(mig["backup_dir"])
            self.assertTrue(os.path.isdir(bdir))

            pcon = open_proj_ro(dbp)
            assert pcon is not None
            try:
                self.assertEqual(pcon.execute("PRAGMA user_version;").fetchone()[0], 6)
                cols = {str(r[1]) for r in pcon.execute("PRAGMA table_info(memories);").fetchall()}
                self.assertTrue({"search_aliases", "pin_proposed_at", "pin_proposal_reason"}.issubset(cols))
            finally:
                pcon.close()

            gcon = open_global_ro(data_dir)
            assert gcon is not None
            try:
                self.assertEqual(gcon.execute("PRAGMA user_version;").fetchone()[0], 6)
            finally:
                gcon.close()

            # Rollback restores v5 byte-cleanly
            rb = rollback_from_backup(data_dir, bdir)
            self.assertEqual(rb["status"], "ok")
            for p in (reg_p, dbp, glob_p):
                c = sqlite3.connect(p)
                try:
                    self.assertEqual(c.execute("PRAGMA user_version;").fetchone()[0], 5)
                    self.assertEqual(c.execute("PRAGMA integrity_check;").fetchone()[0].lower(), "ok")
                finally:
                    c.close()

            # Re-check fresh v6 DDL constants compile cleanly in memory
            mem_reg = sqlite3.connect(":memory:")
            for s in REGISTRY_DDL_STATEMENTS:
                mem_reg.execute(s)
            mem_reg.close()
            mem_proj = sqlite3.connect(":memory:")
            for s in PROJECT_DDL_STATEMENTS:
                mem_proj.execute(s)
            mem_proj.close()

    def test_feedback_implicit_adoption_and_dedup_refinements(self) -> None:
        """Verify explicit feedback scoring, implicit file_edit adoption, refined numeric_signature, cross-kind audit & semantic-setup."""
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo)
            m1 = record_memory(
                data_dir,
                workspace_path=repo,
                kind="gotcha",
                title="Redis sentinel failover timeout",
                summary="Set sentinel timeout to 3000ms to avoid spurious elections",
                why_context="Cluster stability",
                paths=["src/mod_0.py"],
            )
            record_memory(
                data_dir,
                workspace_path=repo,
                kind="decision",
                title="Redis sentinel failover timeout",
                summary="Set sentinel timeout to 3000ms to avoid spurious elections",
                why_context="Cross-kind duplicate for audit",
                paths=["src/mod_0.py"],
            )
            tier0_sweep(data_dir, repo)

            # Surface m1 in PreInvocation, then edit src/mod_0.py -> implicit_adopt_count == 1
            _capture_hook(
                _handle_pre_invocation,
                {"conversationId": "conv-fb", "invocationNum": 0, "workspacePaths": [repo], "lastUserInput": "Redis sentinel failover timeout"},
                data_dir,
            )
            _capture_hook(
                _handle_post_tool_use,
                {
                    "conversationId": "conv-fb",
                    "workspacePaths": [repo],
                    "toolCall": {"name": "edit_file", "args": {"Path": os.path.join(repo, "src", "mod_0.py")}},
                },
                data_dir,
            )
            # Second edit in same session must not double-count implicit adoption
            _capture_hook(
                _handle_post_tool_use,
                {
                    "conversationId": "conv-fb",
                    "workspacePaths": [repo],
                    "toolCall": {"name": "edit_file", "args": {"Path": os.path.join(repo, "src", "mod_0.py")}},
                },
                data_dir,
            )
            dbp = find_project_db_by_id(data_dir, m1["project_id"])
            assert dbp is not None
            con = open_proj_ro(dbp)
            assert con is not None
            try:
                fb = con.execute("SELECT implicit_adopt_count FROM memory_feedback WHERE memory_id = ?", (m1["id"],)).fetchone()
                self.assertEqual(int(fb[0]), 1)
                # Cross-kind audit detects gotcha vs decision duplicate
                pairs = find_near_duplicates_in_project(con, m1["project_id"], cross_kind=True)
                self.assertTrue(any(p.get("cross_kind") for p in pairs))
            finally:
                con.close()

            # Explicit irrelevant verdict dampens score immediately
            con_b = open_proj_ro(dbp)
            assert con_b is not None
            try:
                res_before = search_memories(con_b, m1["project_id"], "main", "main", query="Redis sentinel failover timeout")
                score_before = next(x["score"] for x in res_before if x["id"] == m1["id"])
            finally:
                con_b.close()
            record_memory_feedback(data_dir, m1["id"], "irrelevant", workspace_path=repo)
            record_memory_feedback(data_dir, m1["id"], "irrelevant", workspace_path=repo)
            con2 = open_proj_ro(dbp)
            assert con2 is not None
            try:
                res_after = search_memories(con2, m1["project_id"], "main", "main", query="Redis sentinel failover timeout")
                score_after = next(x["score"] for x in res_after if x["id"] == m1["id"])
                self.assertLess(score_after, score_before)
            finally:
                con2.close()

            # Explicit outdated verdict marks active non-pinned ok memory as file_modified for review loop
            record_memory_feedback(data_dir, m1["id"], "outdated", workspace_path=repo)
            con3 = open_proj_ro(dbp)
            assert con3 is not None
            try:
                dr = con3.execute("SELECT drift_status FROM memories WHERE id = ?", (m1["id"],)).fetchone()
                self.assertEqual(str(dr[0]), "file_modified")
            finally:
                con3.close()

            # Refined numeric_signature ignores ISO dates and parenthetical prose counts, preserves versions/ports/modes
            self.assertEqual(
                numeric_signature("Rule updated 2026-12-24 (12 items) for port 8080"),
                numeric_signature("Rule updated 2026-01-01 (3条) for port 8080"),
            )
            self.assertNotEqual(numeric_signature("Use v4.2 mode 0o600"), numeric_signature("Use v4.3 mode 0o600"))

            # semantic-setup CLI handler with mocked embedding fetch (avoids sandbox loopback socket restrictions)
            import argparse

            import ag_memory_cli

            buf_ss = io.StringIO()
            args_ss = argparse.Namespace(
                data_dir=data_dir,
                provider="ollama",
                model="bge-m3",
                endpoint="http://127.0.0.1:11434/api/embed",
                workspace=repo,
                apply=True,
                backfill=True,
            )
            with (
                mock.patch.object(ag_memory_cli, "fetch_embedding", return_value=[0.1, 0.2, 0.3, 0.4]),
                mock.patch("ag_memory.semantic.fetch_embedding", return_value=[0.1, 0.2, 0.3, 0.4]),
                mock.patch.object(sys, "stdout", buf_ss),
            ):
                rc_ss = ag_memory_cli._cmd_semantic_setup(args_ss)
            self.assertEqual(rc_ss, 0)
            ss_obj = json.loads(buf_ss.getvalue())
            self.assertTrue(ss_obj["ok"])
            self.assertEqual(ss_obj["dims"], 4)
            self.assertTrue(ss_obj["applied"])
            self.assertGreaterEqual(ss_obj["backfill"]["indexed"], 1)

    def test_verifier_findings_regressions(self) -> None:
        """Regression suite for all findings reported by Independent v6.0 Verifier."""
        import ag_memory_mcp
        from ag_memory.ops import resolve_conflict, set_pin_state

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo)

            # 1) [blocking] resolve_conflict(supersede) must preserve/scrub/index resolution.search_aliases
            m_old = record_memory(
                data_dir,
                workspace_path=repo,
                kind="gotcha",
                title="Old timeout config",
                summary="Use 1000ms timeout initially",
                why_context="initial",
                paths=["src/mod_0.py"],
            )
            m_cf = record_memory(
                data_dir,
                workspace_path=repo,
                kind="decision",
                title="New timeout config",
                summary="Use 5000ms timeout under load",
                why_context="conflict test",
                supersedes_id=m_old["id"],
                status="conflict",
                paths=["src/mod_0.py"],
            )
            rc = resolve_conflict(
                data_dir,
                workspace_path=repo,
                conflict_id=m_cf["id"],
                action="supersede",
                resolution={
                    "title": "New timeout config",
                    "summary": "Use 5000ms timeout under load",
                    "search_aliases": "alias_kept_check 超时别名保留",
                    "paths": ["src/mod_0.py"],
                },
            )
            self.assertEqual(rc["status"], "superseded")
            got = get_memories_and_wal(data_dir, workspace_path=repo, ids=[rc["new_id"]])
            self.assertEqual(got["memories"][0]["search_aliases"], "alias_kept_check 超时别名保留")

            # 2) global resource URIs + global outdated feedback must not mark file_modified
            g1 = record_memory(
                data_dir,
                workspace_path=None,
                scope="global",
                kind="runbook",
                title="Global pinned runbook",
                summary="Global note for resource read test",
            )
            set_pin_state(data_dir, None, g1["id"], True, scope="global")
            res_st = json.loads(ag_memory_mcp._read_resource(data_dir, "memory://project/__global__/status")["contents"][0]["text"])
            self.assertEqual(res_st["project"]["pinned_memories"], 1)
            res_pin = json.loads(ag_memory_mcp._read_resource(data_dir, "memory://project/__global__/pinned")["contents"][0]["text"])
            self.assertEqual([p["id"] for p in res_pin["pinned"]], [g1["id"]])

            g2 = record_memory(
                data_dir,
                workspace_path=None,
                scope="global",
                kind="gotcha",
                title="Global unpinned note",
                summary="Should not become file_modified on outdated verdict",
            )
            record_memory_feedback(data_dir, g2["id"], "outdated", scope="global")
            gcon = open_global_ro(data_dir)
            assert gcon is not None
            try:
                ds = gcon.execute("SELECT drift_status FROM memories WHERE id = ?", (g2["id"],)).fetchone()[0]
                self.assertEqual(str(ds), "ok")
            finally:
                gcon.close()

            # 3) Path-filtered search with empty query must not pull pathless global memories
            srch = ag_memory_mcp._tool_search(data_dir, {"workspace_path": repo, "paths": ["src/mod_0.py"], "query": ""})
            self.assertTrue(all(r.get("scope") != "global" for r in srch["results"]))

            # 4) no_match follow-up must preserve prior session_seen.last_query_tokens
            _capture_hook(
                _handle_pre_invocation,
                {"conversationId": "conv-nomatch", "invocationNum": 0, "workspacePaths": [repo], "lastUserInput": "New timeout config 5000ms"},
                data_dir,
            )
            reg1 = open_registry_ro(data_dir)
            assert reg1 is not None
            try:
                toks_before = reg1.execute("SELECT last_query_tokens FROM session_seen WHERE conv_hash = (SELECT conv_hash FROM session_seen ORDER BY updated_at DESC LIMIT 1)").fetchone()[0]
            finally:
                reg1.close()
            _capture_hook(
                _handle_pre_invocation,
                {"conversationId": "conv-nomatch", "invocationNum": 3, "workspacePaths": [repo], "lastUserInput": "ok thanks"},
                data_dir,
            )
            reg2 = open_registry_ro(data_dir)
            assert reg2 is not None
            try:
                toks_after = reg2.execute("SELECT last_query_tokens FROM session_seen WHERE conv_hash = (SELECT conv_hash FROM session_seen ORDER BY updated_at DESC LIMIT 1)").fetchone()[0]
            finally:
                reg2.close()
            self.assertEqual(toks_after, toks_before)


if __name__ == "__main__":
    unittest.main()
