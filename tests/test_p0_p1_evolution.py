"""Comprehensive regression & acceptance tests for P0 fixes and P1 architectural upgrades."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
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

from ag_memory.config import (
    CONFIG_VERSION,
    load_config,
    save_config,
    write_file_atomic_secure,
)
from ag_memory.db import (
    HIT_BUFFER,
    cli_set_pinned,
    open_proj_ro,
    open_proj_rw,
    open_registry_ro,
    open_registry_rw,
    project_db_path,
    sync_project_pending_stats,
)
from ag_memory.dedup import find_best_near_duplicate, find_near_duplicates_in_project
from ag_memory.drift import tier0_sweep
from ag_memory.gc_ops import (
    audit_project_memories,
    commit_batch,
    list_open_conflicts_with_slices,
    prepare_batch,
    release_lease,
    renew_lease,
    resolve_conflict,
)
from ag_memory.git_ctx import register_or_resolve_project, resolve_workspace
from ag_memory.hook_capture import _handle_post_tool_use, _handle_stop
from ag_memory.memory_crud import (
    _upsert_conflict_alert,
    get_memories_and_wal,
    record_memory,
    update_memory,
)
from ag_memory.recall import search_memories
from ag_memory.semantic import _CB_STATE, fetch_embedding, reset_circuit_breaker
from ag_memory.telemetry import collect_stats


def _load_script_module(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _git_env() -> dict[str, str]:
    return {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "t@example.com",
    }


def _init_git_repo(path: str, *, num_files: int = 3) -> None:
    os.makedirs(os.path.join(path, "src"), exist_ok=True)
    for idx in range(num_files):
        with open(os.path.join(path, "src", f"mod_{idx}.py"), "w", encoding="utf-8") as fh:
            fh.write(f"class Service{idx}:\n    def run_{idx}(self):\n        return {idx}\n")
    subprocess.run(["git", "init", "-b", "main"], cwd=path, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=path, check=True, capture_output=True, env=_git_env())


def _git_commit_all(path: str, msg: str) -> None:
    subprocess.run(["git", "add", "-A"], cwd=path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", msg], cwd=path, check=True, capture_output=True, env=_git_env())


def _seed_wal(data_dir: str, repo: str, count: int = 2) -> str:
    ctx = resolve_workspace(repo, repo)
    assert ctx is not None
    reg = open_registry_rw(data_dir)
    try:
        ctx = register_or_resolve_project(reg, ctx, create=True)
    finally:
        reg.close()
    dbp = project_db_path(data_dir, ctx.slug, ctx.project_id)
    con = open_proj_rw(dbp)
    now = int(time.time())
    try:
        con.execute("BEGIN IMMEDIATE;")
        for i in range(count):
            con.execute(
                """
                INSERT INTO wal_events(
                    project_id, conversation_id, scope_branch, is_dirty,
                    event_type, tool_name, target_paths, payload_json, processed_state, created_at
                ) VALUES (?, 'conv-lease', '*', 1, 'file_edit', 'edit_file', '["src/mod_0.py"]', ?, 'pending', ?)
                """,
                (ctx.project_id, json.dumps({"file": "src/mod_0.py", "edits": i + 1}), now - 10 + i),
            )
        con.execute("COMMIT;")
        sync_project_pending_stats(data_dir, con, ctx.project_id)
    finally:
        con.close()
    return ctx.project_id


class TestP0P1Evolution(unittest.TestCase):
    def setUp(self) -> None:
        self._old_allow = os.environ.get("AG_MEMORY_ALLOW_TMP_WORKSPACE")
        os.environ["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = "1"
        reset_circuit_breaker()

    def tearDown(self) -> None:
        reset_circuit_breaker()
        if self._old_allow is None:
            os.environ.pop("AG_MEMORY_ALLOW_TMP_WORKSPACE", None)
        else:
            os.environ["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = self._old_allow

    def test_p0_1_dirty_delete_and_edit_heal_after_git_checkout_on_same_sha(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo, num_files=3)

            rec_del = record_memory(
                data_dir,
                repo,
                kind="gotcha",
                title="Tracked file mod_0 deletion healing",
                summary="Verify dirty delete followed by git checkout heals on same HEAD SHA.",
                why_context="P0-1 regression",
                paths=["src/mod_0.py"],
            )
            rec_mod = record_memory(
                data_dir,
                repo,
                kind="gotcha",
                title="Tracked file mod_1 dirty edit healing",
                summary="Verify dirty edit followed by git checkout heals file_modified on same HEAD SHA.",
                why_context="P0-1 dirty edit regression",
                paths=["src/mod_1.py"],
            )
            ctx = resolve_workspace(repo, repo)
            assert ctx is not None
            dbp = project_db_path(data_dir, ctx.slug, ctx.project_id)

            # Prime last_sweep_sha == HEAD
            sw0 = tier0_sweep(data_dir, repo, force=False)
            self.assertEqual(sw0["status"], "ok")
            self.assertEqual(tier0_sweep(data_dir, repo, force=False)["status"], "cached")

            # Dirty-remove mod_0.py (via rename outside repo) and dirty-edit mod_1.py
            backup_file = os.path.join(tmp, "mod_0.py.bak")
            os.replace(os.path.join(repo, "src", "mod_0.py"), backup_file)
            with open(os.path.join(repo, "src", "mod_1.py"), "a", encoding="utf-8") as fh:
                fh.write("# dirty line\n")

            sw_dirty = tier0_sweep(data_dir, repo, force=False)
            self.assertEqual(sw_dirty["status"], "ok")
            con_ro = open_proj_ro(dbp)
            assert con_ro is not None
            try:
                r_del = con_ro.execute("SELECT drift_status, drifted_since FROM memories WHERE id = ?", (rec_del["id"],)).fetchone()
                r_mod = con_ro.execute("SELECT drift_status FROM memories WHERE id = ?", (rec_mod["id"],)).fetchone()
            finally:
                con_ro.close()
            self.assertEqual(str(r_del["drift_status"]), "path_missing")
            self.assertGreater(int(r_del["drifted_since"]), 0)
            self.assertEqual(str(r_mod["drift_status"]), "file_modified")

            # Partial restore: restore mod_0.py while mod_1.py is STILL dirty -> mod_0 must heal!
            subprocess.run(["git", "checkout", "--", "src/mod_0.py"], cwd=repo, check=True, capture_output=True)
            sw_partial = tier0_sweep(data_dir, repo, force=False)
            self.assertEqual(sw_partial["status"], "ok")
            con_ro = open_proj_ro(dbp)
            assert con_ro is not None
            try:
                r_del2 = con_ro.execute("SELECT drift_status, drifted_since FROM memories WHERE id = ?", (rec_del["id"],)).fetchone()
                r_mod2 = con_ro.execute("SELECT drift_status FROM memories WHERE id = ?", (rec_mod["id"],)).fetchone()
            finally:
                con_ro.close()
            self.assertEqual(str(r_del2["drift_status"]), "ok")
            self.assertEqual(int(r_del2["drifted_since"]), 0)
            self.assertEqual(str(r_mod2["drift_status"]), "file_modified")

            # Full restore: git checkout mod_1.py -> working tree is clean & same_sha=True -> mod_1 must heal!
            subprocess.run(["git", "checkout", "--", "src/mod_1.py"], cwd=repo, check=True, capture_output=True)
            sw_healed = tier0_sweep(data_dir, repo, force=False)
            self.assertEqual(sw_healed["status"], "ok")
            con_ro = open_proj_ro(dbp)
            assert con_ro is not None
            try:
                r_mod3 = con_ro.execute("SELECT drift_status FROM memories WHERE id = ?", (rec_mod["id"],)).fetchone()
            finally:
                con_ro.close()
            self.assertEqual(str(r_mod3["drift_status"]), "ok")

            # Subsequent sweep on clean healed repo returns instant cached
            self.assertEqual(tier0_sweep(data_dir, repo, force=False)["status"], "cached")

    def test_p0_2_near_dup_preserves_long_body_and_rebinds_merged_eff_paths_sha(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo, num_files=2)

            long_body = (
                "Root cause: SQLite writer thread held BEGIN IMMEDIATE across network call.\n"
                "Fix: Compute embeddings outside transaction, then execute short BEGIN IMMEDIATE + COMMIT.\n"
                "Verification: Run 8 concurrent writers under WAL mode with busy_timeout=5000ms."
            )
            r1 = record_memory(
                data_dir,
                repo,
                kind="gotcha",
                title="SQLite WAL 并发写入锁超时治理规范 / SQLite WAL concurrent write timeout",
                summary="并发写入必须在事务外执行外部 I/O 并保持 BEGIN IMMEDIATE 事务短小以避免超时。",
                why_context="Long original root cause explanation with full trace.",
                body=long_body,
                paths=["src/mod_0.py"],
            )

            # Make mod_0.py dirty while mod_1.py stays clean; incoming near-dup has short body + clean mod_1.py
            with open(os.path.join(repo, "src", "mod_0.py"), "a", encoding="utf-8") as fh:
                fh.write("# dirty mod_0\n")

            r2 = record_memory(
                data_dir,
                repo,
                kind="gotcha",
                title="SQLite WAL 并发写入锁超时治理规范 - SQLite WAL concurrent write timeout!",
                summary="并发写入必须在事务外执行外部 I/O，保持 BEGIN IMMEDIATE 事务短小以避免超时",
                why_context="Short note",
                body="Short update note.",
                paths=["src/mod_1.py"],
            )
            self.assertEqual(r1["id"], r2["id"])
            self.assertTrue(r2.get("dedup_merged"))

            got = get_memories_and_wal(data_dir, repo, [str(r1["id"])])
            mem = got["memories"][0]
            # Rich existing body MUST be preserved alongside the short update
            self.assertIn("Root cause: SQLite writer thread", mem["body"])
            self.assertIn("Short update note.", mem["body"])
            self.assertIn("Long original root cause explanation", mem["why_context"])
            self.assertEqual(set(mem["paths"]), {"src/mod_0.py", "src/mod_1.py"})
            # Merged eff_paths includes dirty mod_0.py -> verified_sha MUST be None (not clean SHA of mod_1.py!)
            self.assertIsNone(mem["verified_sha"])

            # Also verify commit_batch rebinds merged eff_paths outside txn
            _seed_wal(data_dir, repo, count=1)
            batch = prepare_batch(data_dir, workspace_path=repo, limit=10)
            com = commit_batch(
                data_dir,
                lease_id=str(batch["lease_id"]),
                upserts=[
                    {
                        "kind": "gotcha",
                        "layer": "L2_SEMANTIC",
                        "title": "SQLite WAL 并发写入锁超时治理规范 / SQLite WAL concurrent write timeout.",
                        "summary": "并发写入必须在事务外执行外部 I/O 并保持 BEGIN IMMEDIATE 事务短小以避免超时",
                        "body": "GC note",
                        "paths": ["src/mod_1.py"],
                    }
                ],
            )
            self.assertEqual(com["committed_ids"], [r1["id"]])
            got_cb = get_memories_and_wal(data_dir, repo, [str(r1["id"])])
            self.assertIn("Root cause: SQLite writer thread", got_cb["memories"][0]["body"])
            self.assertIn("GC note", got_cb["memories"][0]["body"])
            self.assertIsNone(got_cb["memories"][0]["verified_sha"])

    def test_p0_3_p0_6_dedup_pinned_preserved_beyond_80_and_fast_200_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo, num_files=2)
            ctx = resolve_workspace(repo, repo)
            assert ctx is not None
            reg = open_registry_rw(data_dir)
            try:
                ctx = register_or_resolve_project(reg, ctx, create=True)
            finally:
                reg.close()
            dbp = project_db_path(data_dir, ctx.slug, ctx.project_id)

            # Insert 200 distinct memories directly to test LIMIT > 80 and O(N) feature scan speed
            con = open_proj_rw(dbp)
            now = int(time.time())
            try:
                con.execute("BEGIN IMMEDIATE;")
                for i in range(200):
                    mid = f"M-{i:012x}"
                    title = f"Subsystem component_{i} alpha_rule_{i} contract"
                    summary = f"Component_{i} handles unique domain workflow_{i} with isolated state_{i}."
                    con.execute(
                        """
                        INSERT INTO memories(
                            id, project_id, scope_branch, layer, kind, status, pinned, drift_status, drifted_since,
                            importance, confidence, title, summary, why_context, body,
                            paths_json, symbols_json, tags_json, content_hash, core_tokens, detail_tokens, fts_tokens,
                            created_at, updated_at, verified_at
                        ) VALUES (?, ?, '*', 'L2_SEMANTIC', 'decision', 'active', 0, 'ok', 0, 3, 0.85,
                                  ?, ?, 'seed', '', '[]', '[]', '[]', ?, '', '', '', ?, ?, ?)
                        """,
                        (mid, ctx.project_id, title, summary, f"hash_{i:012x}", now - 500 + i, now - 500 + i, now - 500 + i),
                    )
                # Inject one near-duplicate pair at old index 0 vs 199
                con.execute(
                    "UPDATE memories SET title = ?, summary = ? WHERE id = ?",
                    (
                        "Subsystem component_0 alpha_rule_0 contract!",
                        "Component_0 handles unique domain workflow_0 with isolated state_0",
                        "M-0000000000c7",
                    ),
                )
                con.execute("COMMIT;")
            finally:
                con.close()

            # 1. find_best_near_duplicate must find row 0 even though 199 newer rows exist (beyond old LIMIT 80)
            con_ro = open_proj_ro(dbp)
            assert con_ro is not None
            try:
                best = find_best_near_duplicate(
                    con_ro,
                    ctx.project_id,
                    "*",
                    "decision",
                    "Subsystem component_5 alpha_rule_5 contract!",
                    "Component_5 handles unique domain workflow_5 with isolated state_5",
                )
                self.assertIsNotNone(best)
                self.assertEqual(best["id"], "M-000000000005")

                # 2. find_near_duplicates_in_project on 200 rows must be fast (< 250ms) and find the pair
                t0 = time.monotonic()
                dups = find_near_duplicates_in_project(con_ro, ctx.project_id, limit=20)
                elapsed_ms = (time.monotonic() - t0) * 1000.0
                self.assertLess(elapsed_ms, 250.0, f"200-row dedup scan too slow: {elapsed_ms:.1f}ms")
                self.assertTrue(any({d["id_a"], d["id_b"]} == {"M-000000000000", "M-0000000000c7"} for d in dups))
            finally:
                con_ro.close()

    def test_p0_4_p0_5_gc_heartbeat_recovery_mark_gc_complete_and_claimed_at_stats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo)
            pid = _seed_wal(data_dir, repo, count=2)

            # Create a lease with custom TTL=1800 and claimed_at=now-42, committed_at=now
            now = int(time.time())
            reg = open_registry_rw(data_dir)
            try:
                reg.execute("BEGIN IMMEDIATE;")
                reg.execute(
                    """
                    INSERT INTO gc_leases(lease_id, project_id, model_tier, max_wal_id, event_ids_json, claimed_at, expires_at, committed_at)
                    VALUES ('L-claimed-test', ?, 'flash', 2, '[1,2]', ?, ?, ?)
                    """,
                    (pid, now - 42, now - 42 + 1800, now),
                )
                reg.execute("COMMIT;")
            finally:
                reg.close()

            # P0-5: avg_batch_sec MUST use claimed_at (42.0s), NOT expires_at - 600 (~1242s)!
            stats = collect_stats(data_dir, project_id=pid, days=7)
            self.assertAlmostEqual(stats["gc_leases"]["avg_batch_sec"], 42.0, delta=0.5)

            # P0-4a: _evaluate_previous_spawn heals consecutive_failures > 0 when last_spawn_at <= last_eval and a later commit exists
            gate_mod = _load_script_module("ag_memory_gc_gate_p04", os.path.join(_BIN_DIR, "ag_memory_gc_gate.py"))
            reg_ro = open_registry_ro(data_dir)
            assert reg_ro is not None
            try:
                hb_stuck = {
                    "last_spawn_at": now - 300,
                    "last_evaluated_spawn_at": now - 300,
                    "consecutive_failures": 3,
                    "next_retry_at": now + 3600,
                    "last_gc_complete_at": 0,
                }
                fails, nretry, _le = gate_mod._evaluate_previous_spawn(reg_ro, now, hb_stuck, [30, 120, 360], 600)
                self.assertEqual(fails, 0)
                self.assertEqual(nretry, 0)
            finally:
                reg_ro.close()

            # P0-4b: tier0_sweep(mark_gc_complete=True) updates gc_heartbeat.json in BOTH full and cached paths
            hb_path = os.path.join(data_dir, "gc_heartbeat.json")
            write_file_atomic_secure(
                hb_path,
                json.dumps({"consecutive_failures": 2, "next_retry_at": now + 999, "last_spawn_at": now - 100}),
                0o600,
            )
            sw_full = tier0_sweep(data_dir, repo, force=False, mark_gc_complete=True)
            self.assertEqual(sw_full["status"], "ok")
            hb1 = json.loads(Path(hb_path).read_text(encoding="utf-8"))
            self.assertGreater(int(hb1.get("last_gc_complete_at") or 0), 0)
            self.assertEqual(hb1.get("last_gc_project_id"), pid)
            self.assertEqual(hb1.get("consecutive_failures"), 0)
            self.assertEqual(hb1.get("next_retry_at"), 0)

            # Cached path with mark_gc_complete=True also updates heartbeat
            sw_cached = tier0_sweep(data_dir, repo, force=False, mark_gc_complete=True)
            self.assertEqual(sw_cached["status"], "cached")
            hb2 = json.loads(Path(hb_path).read_text(encoding="utf-8"))
            self.assertGreaterEqual(int(hb2.get("last_gc_complete_at") or 0), int(hb1["last_gc_complete_at"]))

    def test_p0_7_mcp_anyof_missing_field_and_redacted_receipt(self) -> None:
        mcp_mod = _load_script_module("ag_memory_mcp_p07", os.path.join(_BIN_DIR, "ag_memory_mcp.py"))
        tools = {t["name"]: t for t in mcp_mod._TOOLS}
        for tname in ("search", "get", "record"):
            self.assertEqual(
                tools[tname]["inputSchema"].get("anyOf"),
                [
                    {"required": ["workspace_path"]},
                    {"required": ["project_id"]},
                    {"properties": {"scope": {"const": "global"}}, "required": ["scope"]},
                ],
            )
        self.assertFalse(tools["record"]["annotations"]["idempotentHint"])

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo)

            # Missing required fields in _tool_record returns clean INVALID_ARGUMENT instead of bare KeyError
            resp_miss = mcp_mod._handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "record", "arguments": {"workspace_path": repo, "kind": "gotcha"}},
                },
                data_dir,
            )
            assert resp_miss is not None
            self.assertTrue(resp_miss["result"]["isError"])
            err_body = json.loads(resp_miss["result"]["content"][0]["text"])
            self.assertEqual(err_body["error"], "ValueError")
            self.assertEqual(err_body["code"], "INVALID_ARGUMENT")
            self.assertIn("title", err_body["message"])

            # Recording with secret bearer token returns redacted=True & redacted_fields=['body']
            resp_red = mcp_mod._handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "record",
                        "arguments": {
                            "workspace_path": repo,
                            "kind": "gotcha",
                            "title": "Auth header sanitization check",
                            "summary": "Verify bearer token redaction sets redacted receipt.",
                            "why_context": "P0-7 test",
                            "body": "Use Authorization: Bearer abcdef1234567890xyz in test.",
                            "paths": ["src/mod_0.py", ".env"],
                        },
                    },
                },
                data_dir,
            )
            assert resp_red is not None
            self.assertFalse(resp_red["result"]["isError"])
            red_payload = json.loads(resp_red["result"]["content"][0]["text"])
            self.assertTrue(red_payload["redacted"])
            self.assertIn("body", red_payload["redacted_fields"])
            self.assertIn("paths", red_payload["redacted_fields"])

            # Clean record returns redacted=False
            clean_res = record_memory(
                data_dir,
                repo,
                kind="convention",
                title="Clean convention entry",
                summary="No secrets anywhere in this convention.",
                why_context="Clean test",
                paths=["src/mod_0.py"],
            )
            self.assertFalse(clean_res["redacted"])

    def test_p1_config_migration_semantic_cb_and_stop_reconcile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            os.makedirs(data_dir, exist_ok=True)

            # 1. Config migration: v1 (no config_version) dampen_min_surfaced=8 -> 15, /api/embeddings -> /api/embed
            legacy_cfg = {
                "recall": {
                    "dampen_min_surfaced": 8,
                    "semantic": {"endpoint": "http://127.0.0.1:11434/api/embeddings"},
                }
            }
            Path(data_dir, "config.json").write_text(json.dumps(legacy_cfg), encoding="utf-8")
            loaded = load_config(data_dir)
            self.assertEqual(loaded["config_version"], CONFIG_VERSION)
            self.assertEqual(loaded["recall"]["dampen_min_surfaced"], 15)
            self.assertEqual(loaded["recall"]["semantic"]["endpoint"], "http://127.0.0.1:11434/api/embed")

            # Custom user override (e.g. 12) must NOT be clobbered
            custom_cfg = {"recall": {"dampen_min_surfaced": 12}}
            Path(data_dir, "config.json").write_text(json.dumps(custom_cfg), encoding="utf-8")
            self.assertEqual(load_config(data_dir)["recall"]["dampen_min_surfaced"], 12)
            save_config(data_dir, load_config(data_dir))
            self.assertEqual(json.loads(Path(data_dir, "config.json").read_text())["config_version"], CONFIG_VERSION)

            # 2. Cross-process semantic circuit breaker persists across in-memory _CB_STATE clear
            sem_cfg = {
                "enabled": True,
                "provider": "ollama",
                "endpoint": "http://127.0.0.1:19999/api/embed",
                "model": "test-model",
                "timeout_ms": 100,
                "allow_remote": False,
            }
            calls = 0

            def _fail_open(*_a, **_kw):
                nonlocal calls
                calls += 1
                raise OSError("connection refused")

            with mock.patch("urllib.request.OpenerDirector.open", side_effect=_fail_open):
                for _ in range(3):
                    self.assertIsNone(fetch_embedding("hello", sem_cfg, data_dir=data_dir))
                self.assertEqual(calls, 3)
                # Simulate fresh Hook subprocess by clearing in-memory _CB_STATE
                _CB_STATE.clear()
                self.assertIsNone(fetch_embedding("hello again", sem_cfg, data_dir=data_dir))
                # Must short-circuit from semantic_cb.json without making a 4th HTTP call!
                self.assertEqual(calls, 3)

            # 3. _handle_stop reconciles pending deferred cmd_fail BEFORE early exit on ERROR
            repo = os.path.join(tmp, "repo_stop")
            _init_git_repo(repo)
            transcript = os.path.join(tmp, "transcript.jsonl")
            Path(transcript).write_text("", encoding="utf-8")
            conv_id = "conv-stop-err"
            buf1 = io.StringIO()
            with mock.patch("sys.stdout", buf1):
                res_post = _handle_post_tool_use(
                    {
                        "conversationId": conv_id,
                        "workspacePaths": [repo],
                        "transcriptPath": transcript,
                        "stepIdx": 7,
                        "toolCall": {"name": "run_command", "args": {"CommandLine": "pytest tests/"}},
                    },
                    data_dir,
                )
            self.assertEqual(res_post["outcome"], "cmd_deferred")

            # Transcript flushes non-zero exit code; turn ends with terminationReason=ERROR
            Path(transcript).write_text(
                json.dumps({"step_index": 7, "exit_code": 1, "stderr": "AssertionError: boom"}) + "\n",
                encoding="utf-8",
            )
            buf2 = io.StringIO()
            with mock.patch("sys.stdout", buf2):
                res_stop = _handle_stop(
                    {
                        "conversationId": conv_id,
                        "workspacePaths": [repo],
                        "transcriptPath": transcript,
                        "terminationReason": "ERROR",
                    },
                    data_dir,
                )
            self.assertEqual(res_stop["outcome"], "skipped_termination")
            ctx_s = resolve_workspace(repo, repo)
            assert ctx_s is not None
            dbp_s = project_db_path(data_dir, ctx_s.slug, ctx_s.project_id)
            con_s = open_proj_ro(dbp_s)
            assert con_s is not None
            try:
                fail_row = con_s.execute(
                    "SELECT event_type, payload_json FROM wal_events WHERE conversation_id = ? AND event_type = 'cmd_fail'",
                    (conv_id,),
                ).fetchone()
            finally:
                con_s.close()
            self.assertIsNotNone(fail_row)
            self.assertIn("AssertionError", str(fail_row["payload_json"]))

    def test_p1_update_lease_lifecycle_file_modified_conv_attribution_and_fast_sh(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo, num_files=4)

            rec = record_memory(
                data_dir,
                repo,
                kind="runbook",
                title="Deployment pipeline verification checklist",
                summary="Verify schema migrations and rollback plan before deployment.",
                why_context="Release runbook",
                body="Step 1: Run dry-run migration.",
                paths=["src/mod_0.py"],
            )
            mid = str(rec["id"])
            ctx = resolve_workspace(repo, repo)
            assert ctx is not None
            dbp = project_db_path(data_dir, ctx.slug, ctx.project_id)

            # Create 4 commits so multi-SHA git log cumulative pre-filter triggers in tier0_sweep
            for idx in range(4):
                with open(os.path.join(repo, "src", f"mod_{idx}.py"), "a", encoding="utf-8") as fh:
                    fh.write(f"# commit {idx}\n")
                _git_commit_all(repo, f"touch mod_{idx}")
                if idx > 0:
                    record_memory(
                        data_dir,
                        repo,
                        kind="decision",
                        title=f"Decision for module {idx} contract",
                        summary=f"Module {idx} follows standard handler interface {idx}.",
                        why_context="Multi-SHA test",
                        paths=[f"src/mod_{idx}.py"],
                    )

            sw = tier0_sweep(data_dir, repo, force=False)
            self.assertEqual(sw["status"], "ok")

            # rec cites mod_0.py which changed -> file_modified, surfaced in audit
            aud = audit_project_memories(data_dir, workspace_path=repo)
            self.assertGreaterEqual(aud["projects"][0]["summary"]["file_modified_count"], 1)
            self.assertTrue(any(item["target_id"] == mid for item in aud["projects"][0]["file_modified_review"]))

            # Close file_modified loop via aged list_open_conflicts_with_slices(include_review=True) + resolve_conflict
            old_ts = int(time.time()) - 45 * 86400
            con_fm = open_proj_rw(dbp)
            try:
                con_fm.execute("UPDATE memories SET updated_at = ?, verified_at = ? WHERE id = ?", (old_ts, old_ts, mid))
            finally:
                con_fm.close()
            fm_items = list_open_conflicts_with_slices(data_dir, ctx.project_id, include_review=True)
            self.assertTrue(any(c["conflict_id"] == f"DRIFT-{mid}" and c["kind"] == "file_modified_review" for c in fm_items))
            dis_fm = resolve_conflict(data_dir, repo, f"DRIFT-{mid}", "dismiss")
            self.assertEqual(dis_fm["status"], "dismissed")

            # Also verify update_memory(append_body + verify_ok=True) and pinned=1 immutability rejection
            upd = update_memory(
                data_dir,
                repo,
                mid,
                append_body="Step 2: Confirm doctor passes.",
                verify_ok=True,
            )
            self.assertEqual(upd["status"], "updated")
            self.assertEqual(upd["drift_status"], "ok")
            got = get_memories_and_wal(data_dir, repo, [mid])
            self.assertIn("Step 1: Run dry-run migration.", got["memories"][0]["body"])
            self.assertIn("Step 2: Confirm doctor passes.", got["memories"][0]["body"])
            self.assertEqual(got["memories"][0]["drift_status"], "ok")

            cli_set_pinned(dbp, mid, 1, project_id=ctx.project_id)
            with self.assertRaises(ValueError):
                update_memory(data_dir, repo, mid, append_body="Must fail on pinned")
            cli_set_pinned(dbp, mid, 0, project_id=ctx.project_id)

            # renew_lease & release_lease lifecycle
            _seed_wal(data_dir, repo, count=2)
            batch = prepare_batch(data_dir, workspace_path=repo, limit=10)
            lid = str(batch["lease_id"])
            ren = renew_lease(data_dir, lid, extend_sec=900)
            self.assertEqual(ren["status"], "renewed")
            rel = release_lease(data_dir, lid)
            self.assertEqual(rel["status"], "released")
            self.assertGreaterEqual(rel["released_wal"], 2)
            # Re-prepare succeeds immediately without waiting for TTL expiry!
            batch2 = prepare_batch(data_dir, workspace_path=repo, limit=10)
            self.assertIsNotNone(batch2["lease_id"])
            release_lease(data_dir, str(batch2["lease_id"]))

            # Exact conversation_id recall attribution in get_memories_and_wal
            conv_a = "conv-surfaced-a"
            conv_b = "conv-other-b"
            chash_a = hashlib.sha256(conv_a.encode("utf-8")).hexdigest()[:16]
            reg = open_registry_rw(data_dir)
            try:
                reg.execute("BEGIN IMMEDIATE;")
                reg.execute(
                    """
                    INSERT INTO session_seen(conv_hash, project_id, is_isolated_gate, surfaced_ids_json, user_why, user_why_flushed, last_failed_cat, updated_at)
                    VALUES (?, ?, 0, ?, '', 0, '', ?)
                    """,
                    (chash_a, ctx.project_id, json.dumps([mid]), int(time.time())),
                )
                reg.execute("COMMIT;")
            finally:
                reg.close()
            HIT_BUFFER.flush_all(timeout_ms=250)
            get_memories_and_wal(data_dir, repo, [mid], conversation_id=conv_a)
            get_memories_and_wal(data_dir, repo, [mid], conversation_id=conv_b)
            HIT_BUFFER.flush_all(timeout_ms=250)
            con_h = open_proj_ro(dbp)
            assert con_h is not None
            try:
                hrow = con_h.execute("SELECT recall_hit_count, search_hit_count FROM memory_hits WHERE memory_id = ?", (mid,)).fetchone()
            finally:
                con_h.close()
            self.assertGreaterEqual(int(hrow["recall_hit_count"]), 1)
            self.assertGreaterEqual(int(hrow["search_hit_count"]), 2)  # initial get + conv_b

            # _upsert_conflict_alert leaves deprecated fts_tokens empty
            con_w = open_proj_rw(dbp)
            try:
                con_w.execute("BEGIN IMMEDIATE;")
                cid, _ = _upsert_conflict_alert(con_w, ctx.project_id, mid, "Conflict test", "Summary", "Why", [], [], [], int(time.time()))
                con_w.execute("COMMIT;")
                ft = con_w.execute("SELECT fts_tokens FROM memories WHERE id = ?", (cid,)).fetchone()[0]
                self.assertEqual(str(ft), "")
            finally:
                con_w.close()

            # post_tool_use_fast.sh short-circuits GC and piped read-only commands, but NOT mutating/shell-meta commands
            fast_sh = os.path.join(_BIN_DIR, "post_tool_use_fast.sh")
            env_fake_py = {**os.environ, "AG_MEMORY_PYTHON": "/nonexistent-python-should-not-run"}
            for should_short in (
                {"trajectorySource": "TRAJECTORY_AGENT_API", "toolCall": {"name": "write_file", "args": {"Path": "a.py"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "rg Service src/ | head -n 5 | wc -l"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "git log --oneline -n 5 | head -n 3"}}},
            ):
                p = subprocess.run(
                    ["/bin/sh", fast_sh],
                    input=json.dumps(should_short),
                    text=True,
                    capture_output=True,
                    env=env_fake_py,
                    check=False,
                )
                self.assertEqual(p.returncode, 0)
                self.assertEqual(p.stdout.strip(), "{}")

            # Mutating / unsafe pipelines MUST NOT short-circuit (must invoke AG_MEMORY_PYTHON)
            marker_py = os.path.join(tmp, "fake_py.sh")
            Path(marker_py).write_text("#!/bin/sh\nprintf '{\"fell_through\":true}\\n'\n", encoding="utf-8")
            os.chmod(marker_py, 0o755)
            env_marker = {**os.environ, "AG_MEMORY_PYTHON": marker_py}
            for should_fall_through in (
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "rg Service src/ || echo fail"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "cat a.txt > b.txt"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "sort a.txt -o a.txt"}}},
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "git branch new-feature"}}},
            ):
                p = subprocess.run(
                    ["/bin/sh", fast_sh],
                    input=json.dumps(should_fall_through),
                    text=True,
                    capture_output=True,
                    env=env_marker,
                    check=False,
                )
                self.assertEqual(p.returncode, 0)
                self.assertIn("fell_through", p.stdout)

            # Verify search_memories uses stored detail_tokens cleanly
            con_r = open_proj_ro(dbp)
            assert con_r is not None
            try:
                hits = search_memories(con_r, ctx.project_id, "main", "main", query="Confirm doctor passes")
                self.assertTrue(any(h["id"] == mid for h in hits))
            finally:
                con_r.close()

            # Verify memory://project/{pid}/status calls get_status scoped to single project_id
            mcp_mod = _load_script_module("ag_memory_mcp_res", os.path.join(_BIN_DIR, "ag_memory_mcp.py"))
            with mock.patch.object(mcp_mod, "get_status", wraps=mcp_mod.get_status) as m_gs:
                res_st = mcp_mod._read_resource(data_dir, f"memory://project/{ctx.project_id}/status")
                m_gs.assert_called_once_with(data_dir, project_id=ctx.project_id)
                self.assertIn(ctx.project_id, res_st["contents"][0]["text"])

    def test_adversarial_regressions_drift_crud_semantic_fast_sh_gc_gate_and_mcp_stdio(self) -> None:
        """Regression suite for all adversarial bugs caught during skeptical review."""
        from ag_memory.drift import _build_sha_cumulative_cache

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo, num_files=3)

            m0 = record_memory(
                data_dir,
                repo,
                kind="gotcha",
                title="Mod 0 drift aging contract",
                summary="Tracks src/mod_0.py across commits.",
                why_context="Aging regression",
                paths=["src/mod_0.py"],
            )
            m1 = record_memory(
                data_dir,
                repo,
                kind="gotcha",
                title="Mod 1 old-sha dirty-checkout healing",
                summary="Tracks src/mod_1.py with verified_sha older than HEAD.",
                why_context="Old SHA healing regression",
                paths=["src/mod_1.py"],
            )
            ctx = resolve_workspace(repo, repo)
            assert ctx is not None
            dbp = project_db_path(data_dir, ctx.slug, ctx.project_id)

            # Commit C2 touches mod_0 ONLY -> m0 becomes committed file_modified, m1 remains ok (verified_sha=C1 != C2)
            Path(repo, "src", "mod_0.py").write_text("class Service0:\n    def run_0(self):\n        return 100\n", encoding="utf-8")
            _git_commit_all(repo, "c2 touch mod_0")
            tier0_sweep(data_dir, repo, force=False)

            # 1. Aged file_modified MUST keep its age across subsequent unrelated commits (no verified_at bump!)
            old_ts = int(time.time()) - 45 * 86400
            con_w = open_proj_rw(dbp)
            try:
                con_w.execute("UPDATE memories SET updated_at = ?, verified_at = ? WHERE id = ?", (old_ts, old_ts, m0["id"]))
            finally:
                con_w.close()
            Path(repo, "src", "mod_2.py").write_text("class Service2:\n    def run_2(self):\n        return 200\n", encoding="utf-8")
            _git_commit_all(repo, "c3 touch mod_2")
            tier0_sweep(data_dir, repo, force=False)
            fm_items = [
                c
                for c in list_open_conflicts_with_slices(data_dir, ctx.project_id, include_review=True)
                if c["kind"] == "file_modified_review"
            ]
            self.assertTrue(any(c["target_id"] == m0["id"] for c in fm_items))

            # 2. Dirty-edit on m1 (verified_sha=C1 != HEAD=C3) -> sweep -> git checkout -> sweep MUST heal back to ok,
            #    and subsequent clean sweep MUST return cached despite committed file_modified on m0!
            Path(repo, "src", "mod_1.py").write_text("# dirty\n", encoding="utf-8")
            tier0_sweep(data_dir, repo, force=False)
            con_r = open_proj_ro(dbp)
            assert con_r is not None
            try:
                self.assertEqual(
                    str(con_r.execute("SELECT drift_status FROM memories WHERE id = ?", (m1["id"],)).fetchone()[0]),
                    "file_modified",
                )
            finally:
                con_r.close()
            subprocess.run(["git", "checkout", "--", "src/mod_1.py"], cwd=repo, check=True, capture_output=True)
            sw_heal = tier0_sweep(data_dir, repo, force=False)
            self.assertEqual(sw_heal["status"], "ok")
            con_r = open_proj_ro(dbp)
            assert con_r is not None
            try:
                self.assertEqual(
                    str(con_r.execute("SELECT drift_status FROM memories WHERE id = ?", (m1["id"],)).fetchone()[0]),
                    "ok",
                )
            finally:
                con_r.close()
            self.assertEqual(tier0_sweep(data_dir, repo, force=False)["status"], "cached")

            # 3. Exact content_hash upsert preserves rich body/why_context & existing verified_sha when incoming paths=[]
            ex1 = record_memory(
                data_dir,
                repo,
                kind="convention",
                title="Exact Hash Upsert Preservation",
                summary="Verify exact hash re-record never clobbers long body or verified_sha.",
                why_context="Detailed original architectural rationale.",
                body="Long multi-step runbook body with critical invariants.",
                paths=["src/mod_1.py"],
            )
            ex1_sha = get_memories_and_wal(data_dir, repo, [ex1["id"]])["memories"][0]["verified_sha"]
            record_memory(
                data_dir,
                repo,
                kind="convention",
                title="Exact Hash Upsert Preservation",
                summary="Verify exact hash re-record never clobbers long body or verified_sha.",
                why_context="Short",
                body="Short",
                paths=[],
            )
            ex1_after = get_memories_and_wal(data_dir, repo, [ex1["id"]])["memories"][0]
            self.assertIn("Long multi-step runbook body", ex1_after["body"])
            self.assertIn("Short", ex1_after["body"])
            self.assertIn("Detailed original architectural rationale", ex1_after["why_context"])
            self.assertEqual(ex1_after["verified_sha"], ex1_sha)

            # 4. Near-duplicate merge with paths=[] into file_modified preserves file_modified & verified_sha
            m0_before = get_memories_and_wal(data_dir, repo, [m0["id"]])["memories"][0]
            nd_fm = record_memory(
                data_dir,
                repo,
                kind="gotcha",
                title="Mod 0 drift aging contract!",
                summary="Tracks src/mod_0.py across commits",
                why_context="Extra note",
                body="Extra note",
                paths=[],
            )
            self.assertTrue(nd_fm.get("dedup_merged"))
            m0_after = get_memories_and_wal(data_dir, repo, [m0["id"]])["memories"][0]
            self.assertEqual(m0_after["drift_status"], "file_modified")
            self.assertEqual(m0_after["verified_sha"], m0_before["verified_sha"])

            # 5. update_memory tracks redaction in symbols/tags, rejects string paths, rejects body+append_body & empty patch
            u_red = update_memory(
                data_dir,
                repo,
                m1["id"],
                tags=["Authorization: Bearer abcdef1234567890xyz"],
                symbols=["token=sk-1234567890abcdefghij"],
            )
            self.assertTrue(u_red["redacted"])
            self.assertIn("tags", u_red["redacted_fields"])
            self.assertIn("symbols", u_red["redacted_fields"])
            with self.assertRaises(TypeError):
                update_memory(data_dir, repo, m1["id"], paths="src/mod_1.py")  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                update_memory(data_dir, repo, m1["id"], body="a", append_body="b")
            with self.assertRaises(ValueError):
                update_memory(data_dir, repo, m1["id"])

            # 6. _build_sha_cumulative_cache handles git rename (--no-renames), merge, and revert without false negatives
            r_git = os.path.join(tmp, "repo_git_adv")
            _init_git_repo(r_git, num_files=3)
            shas = [subprocess.run(["git", "rev-parse", "HEAD"], cwd=r_git, capture_output=True, text=True, check=True).stdout.strip()]
            for k in range(2):
                Path(r_git, "src", f"extra_{k}.py").write_text(f"x={k}\n", encoding="utf-8")
                _git_commit_all(r_git, f"extra {k}")
                shas.append(subprocess.run(["git", "rev-parse", "HEAD"], cwd=r_git, capture_output=True, text=True, check=True).stdout.strip())
            subprocess.run(["git", "mv", "src/mod_0.py", "src/mod_0_new.py"], cwd=r_git, check=True, capture_output=True)
            _git_commit_all(r_git, "rename mod_0")
            # Merge commit from branch
            subprocess.run(["git", "checkout", "-b", "feat"], cwd=r_git, check=True, capture_output=True)
            Path(r_git, "src", "mod_2.py").write_text("# feat change\n", encoding="utf-8")
            _git_commit_all(r_git, "feat mod_2")
            subprocess.run(["git", "checkout", "main"], cwd=r_git, check=True, capture_output=True)
            subprocess.run(["git", "merge", "--no-ff", "feat", "-m", "merge feat"], cwd=r_git, check=True, capture_output=True, env=_git_env())
            cum = _build_sha_cumulative_cache(r_git, set(shas), None)
            self.assertIn("src/mod_0.py", cum[shas[0]])
            self.assertIn("src/mod_0_new.py", cum[shas[0]])
            self.assertIn("src/mod_2.py", cum[shas[0]])

            # 7. semantic.py respects disk circuit-breaker trip even when in-memory fails > 0
            cb_dir = os.path.join(tmp, "cb_adv")
            os.makedirs(cb_dir, exist_ok=True)
            sem_cfg = {
                "enabled": True,
                "provider": "ollama",
                "endpoint": "http://127.0.0.1:19997/api/embed",
                "model": "test-cb",
                "timeout_ms": 50,
            }
            calls = [0]

            def _fail_cb(*_a, **_kw):
                calls[0] += 1
                raise OSError("refused")

            with mock.patch("urllib.request.OpenerDirector.open", side_effect=_fail_cb):
                reset_circuit_breaker(cb_dir)
                fetch_embedding("q1", sem_cfg, data_dir=cb_dir)
                self.assertEqual(calls[0], 1)
                Path(cb_dir, "semantic_cb.json").write_text(
                    json.dumps(
                        {
                            "ollama|http://127.0.0.1:19997/api/embed|test-cb": {
                                "fails": 3,
                                "open_until_epoch": time.time() + 120.0,
                                "updated_at": time.time(),
                            }
                        }
                    ),
                    encoding="utf-8",
                )
                self.assertIsNone(fetch_embedding("q2", sem_cfg, data_dir=cb_dir))
                self.assertEqual(calls[0], 1)

            # 8. post_tool_use_fast.sh blocks sort -o/-uo/--compress-program while short-circuiting rg -o & rtk pipes
            fast_sh = os.path.join(_BIN_DIR, "post_tool_use_fast.sh")
            marker_py = os.path.join(tmp, "marker_py.sh")
            Path(marker_py).write_text("#!/bin/sh\nprintf '{\"fell_through\":true}\\n'\n", encoding="utf-8")
            os.chmod(marker_py, 0o755)
            env_m = {**os.environ, "AG_MEMORY_PYTHON": marker_py}
            for must_fall in (
                "sort -oout.txt a.txt",
                "sort -uo out.txt a.txt",
                "sort --compress-program=sh a.txt",
                "fd -xrm a",
                "rg 'a|b' src/",
            ):
                p = subprocess.run(
                    ["/bin/sh", fast_sh],
                    input=json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": must_fall}}}),
                    text=True,
                    capture_output=True,
                    env=env_m,
                    check=False,
                )
                self.assertIn("fell_through", p.stdout, f"Expected fall-through for {must_fall!r}, got {p.stdout!r}")
            for must_short in (
                "rg -o Service src/ | sort -u | head -n 10",
                "rtk git diff | head -n 20",
                "grep -o foo a.txt | wc -l",
            ):
                p = subprocess.run(
                    ["/bin/sh", fast_sh],
                    input=json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": must_short}}}),
                    text=True,
                    capture_output=True,
                    env=env_m,
                    check=False,
                )
                self.assertEqual(p.stdout.strip(), "{}", f"Expected short-circuit for {must_short!r}, got {p.stdout!r}")

            # 9. gc_gate._evaluate_previous_spawn treats NO_WORK spawn with mark_gc_complete=True as healthy (fails=0)
            gate_mod = _load_script_module("ag_memory_gc_gate_adv", os.path.join(_BIN_DIR, "ag_memory_gc_gate.py"))
            reg_g = open_registry_rw(data_dir)
            try:
                now_g = int(time.time())
                hb_nw = {
                    "last_spawn_at": now_g - 700,
                    "last_evaluated_spawn_at": now_g - 1000,
                    "consecutive_failures": 0,
                    "next_retry_at": 0,
                    "last_gc_complete_at": now_g - 690,
                }
                fails_nw, nretry_nw, _ = gate_mod._evaluate_previous_spawn(reg_g, now_g, hb_nw, [30, 120, 360], 600)
                self.assertEqual(fails_nw, 0)
                self.assertEqual(nretry_nw, 0)
            finally:
                reg_g.close()

            # 10. Real stdio MCP subprocess round-trip for update / empty-patch / renew_lease / release_lease
            _seed_wal(data_dir, repo, count=2)
            proc = subprocess.Popen(
                [sys.executable, "-B", os.path.join(_BIN_DIR, "ag_memory_mcp.py"), "--data-dir", data_dir],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env={**os.environ, "AG_MEMORY_ALLOW_TMP_WORKSPACE": "1"},
            )
            assert proc.stdin is not None and proc.stdout is not None
            try:
                def _rpc(req: dict) -> dict:
                    proc.stdin.write((json.dumps(req) + "\n").encode("utf-8"))
                    proc.stdin.flush()
                    return json.loads(proc.stdout.readline().decode("utf-8"))

                r_init = _rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}})
                self.assertIn("serverInfo", r_init["result"])
                r_empty = _rpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "maintain", "arguments": {"action": "update", "workspace_path": repo, "memory_id": m1["id"], "patch": {}}},
                    }
                )
                self.assertTrue(r_empty["result"]["isError"])
                r_prep = _rpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "maintain", "arguments": {"action": "prepare_batch", "workspace_path": repo, "limit": 5}},
                    }
                )
                lid = json.loads(r_prep["result"]["content"][0]["text"])["lease_id"]
                self.assertTrue(lid)
                r_ren = _rpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {"name": "maintain", "arguments": {"action": "renew_lease", "lease_id": lid, "extend_sec": 700}},
                    }
                )
                self.assertEqual(json.loads(r_ren["result"]["content"][0]["text"])["status"], "renewed")
                r_rel = _rpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {"name": "maintain", "arguments": {"action": "release_lease", "lease_id": lid}},
                    }
                )
                self.assertEqual(json.loads(r_rel["result"]["content"][0]["text"])["status"], "released")
            finally:
                proc.stdin.close()
                proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()
                proc.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
