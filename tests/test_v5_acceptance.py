"""Comprehensive v5.0.0 acceptance tests covering AC-1 through AC-13."""

from __future__ import annotations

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
from typing import Self
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parent.parent
_LIB_DIR = str(_REPO_ROOT / "lib")
_BIN_DIR = str(_REPO_ROOT / "bin")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from ag_memory import SCHEMA_VERSION
from ag_memory.config import _is_valid_cron, set_config_value
from ag_memory.db import (
    HitBuffer,
    cli_set_pinned,
    open_proj_ro,
    open_proj_rw,
    open_registry_ro,
    open_registry_rw,
    project_db_path,
    recompute_wal_episode,
)
from ag_memory.drift import check_memory_drift, tier0_sweep
from ag_memory.export_io import export_memories_impl, import_memories_impl
from ag_memory.gc_ops import (
    commit_batch,
    list_open_conflicts_with_slices,
    prepare_batch,
    reclaim_expired_leases,
    resolve_conflict,
)
from ag_memory.git_ctx import read_code_slices, resolve_workspace
from ag_memory.memory_crud import get_memories_and_wal, record_memory
from ag_memory.migrations import migrate_all
from ag_memory.recall import search_memories, search_recent_staging
from ag_memory.scrub import (
    gitleaks_clean,
    is_secret_path,
    might_contain_secret,
    redact_with_gitleaks,
    sanitize_command_skeleton,
    scrub_text,
)
from ag_memory.semantic import (
    fetch_embedding,
    reset_circuit_breaker,
    upsert_memory_vector,
    validate_semantic_endpoint,
)
from ag_memory.telemetry import collect_stats
from ag_memory.tokenizer import tokenize_dual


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


class TestV5Acceptance(unittest.TestCase):
    def setUp(self) -> None:
        self._old_allow = os.environ.get("AG_MEMORY_ALLOW_TMP_WORKSPACE")
        os.environ["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = "1"
        reset_circuit_breaker()

    def tearDown(self) -> None:
        if self._old_allow is None:
            os.environ.pop("AG_MEMORY_ALLOW_TMP_WORKSPACE", None)
        else:
            os.environ["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = self._old_allow

    def test_ac1_security_scrub_secret_paths_and_slices(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = os.path.join(tmp, "repo")
            data_dir = os.path.join(tmp, "data")
            _init_git_repo(repo)
            env_file = os.path.join(repo, ".env")
            Path(env_file).write_text("DB_PASS=supersecret123\n", encoding="utf-8")
            link_file = os.path.join(repo, "alias.txt")
            os.symlink(".env", link_file)

            self.assertTrue(is_secret_path("alias.txt", root_path=repo))
            self.assertTrue(is_secret_path(".env.example.local"))
            self.assertFalse(is_secret_path(".env.example"))
            self.assertTrue(is_secret_path("config/secrets.yaml"))
            self.assertTrue(is_secret_path("credentials.yml"))

            rec = record_memory(
                data_dir=data_dir,
                workspace_path=repo,
                kind="gotcha",
                title="Secret path filter check",
                summary="Ensure secret paths are stripped",
                why_context="AC-1",
                paths=[".env", "alias.txt", "src/app.py"],
            )
            got = get_memories_and_wal(data_dir, workspace_path=repo, ids=[str(rec["id"])])
            self.assertEqual(got["memories"][0]["paths"], ["src/app.py"])

            self.assertEqual(read_code_slices(repo, [".env", "alias.txt"], ["DB_PASS"]), "")
            self.assertIsNone(check_memory_drift(repo, True, [".env"], ["DB_PASS"], None))

            # Truncated PEM + PGP + suffix KV + headers + mysql -p + curl -u
            self.assertNotIn("MIIEowIBAAK", scrub_text("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKtruncated"))
            self.assertNotIn("PGPDATA", scrub_text("-----BEGIN PGP PRIVATE KEY BLOCK-----\nPGPDATA"))
            self.assertNotIn("myprodkey99", scrub_text("api_key_prod=myprodkey99"))
            self.assertNotIn("rawpass99", scrub_text("db_password_raw=rawpass99"))
            self.assertNotIn("hdrtok1234", scrub_text("Authorization: Token hdrtok12345678"))
            self.assertNotIn("sid=abcdef", scrub_text("Cookie: sid=abcdef123456"))
            self.assertNotIn("RootSecret", scrub_text("mysql -uroot -pRootSecret mydb"))
            self.assertNotIn("alice:pass123", scrub_text("curl -u alice:pass123 https://example.com"))
            # Non-secret token counts preserved
            self.assertIn("4096", scrub_text("core_tokens=4096 token_limit=4096"))
            self.assertFalse(might_contain_secret("今天检查一下记忆系统"))
            self.assertTrue(might_contain_secret("api_key=abcdef"))

            # Fail-closed gitleaks timeout
            with mock.patch("ag_memory.scrub._find_gitleaks", return_value="/usr/bin/true"), mock.patch(
                "subprocess.run", side_effect=subprocess.TimeoutExpired(cmd=["gitleaks"], timeout=1.0)
            ):
                ok_t, reason_t = gitleaks_clean("hello")
                self.assertFalse(ok_t)
                self.assertIn("timed out", reason_t)
                red, flagged = redact_with_gitleaks("line1\nline2\nline3")
                self.assertEqual(red, "[REDACTED_BY_GITLEAKS]")
                self.assertTrue(flagged)

    def test_ac2_semantic_ssrf_embed_and_circuit_breaker(self) -> None:
        ok_bad, _ = validate_semantic_endpoint("http://169.254.169.254/latest/meta-data", allow_remote=True, resolve_dns=False)
        self.assertFalse(ok_bad)
        ok_mapped, _ = validate_semantic_endpoint("http://[::ffff:169.254.169.254]/v1", allow_remote=True, resolve_dns=False)
        self.assertFalse(ok_mapped)
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
            set_config_value(tmp, "recall.semantic.api_key_env", "OPENAI_API_KEY", from_mcp=True)

        class _FakeResp:
            def __init__(self, payload: bytes) -> None:
                self._payload = payload

            def read(self, _n: int = -1) -> bytes:
                return self._payload

            def __enter__(self) -> Self:
                return self

            def __exit__(self, *_exc: object) -> bool:
                return False

        seen_bodies: list[dict] = []

        def _fake_embed(_self, req, timeout=None):
            seen_bodies.append(json.loads((req.data or b"{}").decode("utf-8")))
            return _FakeResp(json.dumps({"embeddings": [[0.5, 0.5]]}).encode("utf-8"))

        sem_cfg = {
            "enabled": True,
            "provider": "ollama",
            "endpoint": "http://127.0.0.1:11434/api/embed",
            "model": "bge-m3",
            "timeout_ms": 300,
        }
        with mock.patch("urllib.request.OpenerDirector.open", _fake_embed):
            vec = fetch_embedding("测试向量", sem_cfg)
        self.assertEqual(vec, [0.5, 0.5])
        self.assertIn("input", seen_bodies[0])

        # Plaintext http non-loopback refuses api_key_env
        with mock.patch.dict(os.environ, {"TEST_SEM_KEY": "secret"}, clear=False), mock.patch(
            "ag_memory.semantic._resolve_and_check_host", return_value=(True, "", False)
        ):
            self.assertIsNone(
                fetch_embedding(
                    "x",
                    {
                        "enabled": True,
                        "provider": "openai_compat",
                        "endpoint": "http://example.com/v1/embeddings",
                        "model": "m",
                        "api_key_env": "TEST_SEM_KEY",
                        "allow_remote": True,
                    },
                )
            )

        # 3 failures open circuit breaker
        calls = {"n": 0}

        def _fail_open(_self, req, timeout=None):
            calls["n"] += 1
            raise TimeoutError("boom")

        with mock.patch("urllib.request.OpenerDirector.open", _fail_open):
            for _ in range(5):
                self.assertIsNone(fetch_embedding("q", sem_cfg))
        self.assertEqual(calls["n"], 3)

    def test_ac3_ac4_cjk_tokenizer_semantic_filters_and_staging(self) -> None:
        toks = tokenize_dual("过滤过期向量对象并防止重定向", for_index=False)
        for keep in ("过滤", "过期", "向量", "对象", "重定", "定向"):
            self.assertIn(keep, toks, f"missing content-bearing bigram {keep} in {toks}")

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo)
            r_gotcha = record_memory(
                data_dir=data_dir,
                workspace_path=repo,
                kind="gotcha",
                layer="L1_EPISODIC",
                title="JWT expiration gotcha",
                summary="Token expiry handling",
                why_context="AC-4",
            )
            r_dec = record_memory(
                data_dir=data_dir,
                workspace_path=repo,
                kind="decision",
                layer="L2_SEMANTIC",
                title="Other doc",
                summary="Unrelated decision",
                why_context="AC-4",
            )
            ctx, dbp = resolve_workspace(repo, repo), None
            assert ctx is not None
            dbp = project_db_path(data_dir, ctx.slug, ctx.project_id)
            con = open_proj_rw(dbp)
            try:
                upsert_memory_vector(con, str(r_gotcha["id"]), "mock", "h1", [1.0, 0.0])
                upsert_memory_vector(con, str(r_dec["id"]), "mock", "h2", [1.0, 0.0])
                # Seed two staging episodes: one in current conv, one in other conv
                now = int(time.time())
                con.execute("BEGIN IMMEDIATE;")
                for cid, txt in (("conv-self", "UniqueStagingToken self"), ("conv-other", "UniqueStagingToken other")):
                    con.execute(
                        "INSERT INTO wal_events(project_id,conversation_id,scope_branch,event_type,tool_name,target_paths,payload_json,processed_state,created_at) "
                        "VALUES (?,?,?,'user_why','edit_file','[\"sub/a.py\"]',?,'pending',?)",
                        (ctx.project_id, cid, "main", json.dumps({"why": txt}), now),
                    )
                    recompute_wal_episode(con, ctx.project_id, cid, bump_edit_seq=True)
                con.execute("COMMIT;")
            finally:
                con.close()

            class _FakeResp:
                def read(self, _n: int = -1) -> bytes:
                    return json.dumps({"embeddings": [[1.0, 0.0]]}).encode("utf-8")

                def __enter__(self) -> Self:
                    return self

                def __exit__(self, *_exc: object) -> bool:
                    return False

            con_ro = open_proj_ro(dbp)
            assert con_ro is not None
            try:
                sem_cfg = {"enabled": True, "provider": "ollama", "endpoint": "http://127.0.0.1:11434/api/embed", "model": "mock", "blend_weight": 0.35}
                with mock.patch("urllib.request.OpenerDirector.open", return_value=_FakeResp()):
                    hits = search_memories(
                        con_ro,
                        ctx.project_id,
                        "main",
                        "main",
                        query="登录失效",
                        kinds=["gotcha"],
                        semantic_config=sem_cfg,
                    )
                hit_ids = [h["id"] for h in hits]
                self.assertEqual(hit_ids, [str(r_gotcha["id"])])
                self.assertGreaterEqual(hits[0]["semantic_score"], 0.99)
                self.assertGreaterEqual(hits[0]["score"], 0.28)

                # Staging excludes self conversation and subdir prefix doesn't bypass cov_star
                stg = search_recent_staging(
                    con_ro,
                    ctx.project_id,
                    "main",
                    query="UniqueStagingToken",
                    exclude_conversation_id="conv-self",
                    workspace_scope_prefix="sub",
                )
                self.assertEqual(len(stg), 1)
                self.assertEqual(stg[0]["conversation_id"], "conv-other")
                stg_miss = search_recent_staging(
                    con_ro,
                    ctx.project_id,
                    "main",
                    query="completely unrelated xyzzy",
                    exclude_conversation_id="conv-self",
                    workspace_scope_prefix="sub",
                )
                self.assertEqual(stg_miss, [])
            finally:
                con_ro.close()

    def test_ac5_rtk_fast_path_transcript_exit_code_and_isolation(self) -> None:
        fast_sh = os.path.join(_BIN_DIR, "post_tool_use_fast.sh")
        if shutil.which("jq"):
            # Extract jq guard check by running fast_sh with a nonexistent python via AG_MEMORY_PYTHON
            def _fast_hit(cmd: str) -> bool:
                payload = json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}})
                env = {**os.environ, "AG_MEMORY_PYTHON": "/nonexistent/python_marker"}
                p = subprocess.run(["/bin/sh", fast_sh], input=payload, text=True, capture_output=True, env=env, check=False)
                # Fast-path exits 0 and emits {}; fallthrough calls nonexistent python (still fails open to {})
                # Direct jq check guarantees exact short-circuit behavior
                del p
                jq_prog = Path(fast_sh).read_text(encoding="utf-8").split("jq -e '", 1)[1].split("' >/dev/null", 1)[0]
                return subprocess.run(["jq", "-e", jq_prog], input=payload, text=True, capture_output=True, check=False).returncode == 0

            self.assertTrue(_fast_hit("rtk git status"))
            self.assertTrue(_fast_hit("rtk rg foo src/"))
            self.assertTrue(_fast_hit("rtk read app.py"))
            self.assertFalse(_fast_hit("find . -delete"))
            self.assertFalse(_fast_hit("rtk bypass pytest"))
            self.assertFalse(_fast_hit("rtk proxy git commit -m x"))

        self.assertEqual(sanitize_command_skeleton("rtk bypass git status"), ("", ""))
        self.assertEqual(sanitize_command_skeleton("rtk read foo.py"), ("", ""))
        self.assertEqual(sanitize_command_skeleton("rtk lint src/")[0], "lint")
        self.assertEqual(sanitize_command_skeleton("git push origin main")[0], "vcs")

        hook_mod = _load_script_module("hook_v5", os.path.join(_BIN_DIR, "ag_memory_hook.py"))
        with tempfile.TemporaryDirectory() as tmp:
            tp = os.path.join(tmp, "tr.jsonl")
            # Same stepIndex: first line has no exitCode, second has camelCase exitCode=2
            Path(tp).write_text(
                json.dumps({"stepIndex": 7, "type": "TOOL_CALL"}) + "\n"
                + json.dumps({"stepIndex": 7, "exitCode": 2, "content": "Command exited with code 2"}) + "\n",
                encoding="utf-8",
            )
            self.assertEqual(hook_mod._read_cmd_exit_from_transcript(tp, step_idx=7), "Command exited with code 2")
            self.assertIsNone(hook_mod._read_cmd_exit_from_transcript(tp, step_idx=None))

            # User discussing [AG-MEMORY-GC] mid-sentence is NOT isolated
            is_gc, _, _ = hook_mod._classify_isolation({"lastUserInput": "Please debug [AG-MEMORY-GC] trigger"})
            self.assertFalse(is_gc)
            is_gc2, _, _ = hook_mod._classify_isolation({"lastUserInput": "[AG-MEMORY-GC] Run unattended distillation"})
            self.assertTrue(is_gc2)

            # Main user session with leading SYSTEM entry & non-empty lastUserInput is NOT misclassified
            tp_main = os.path.join(tmp, "main.jsonl")
            Path(tp_main).write_text(json.dumps({"source": "SYSTEM", "type": "SYSTEM_MESSAGE"}) + "\n", encoding="utf-8")
            _, _, is_sub = hook_mod._classify_isolation({"lastUserInput": "hello", "transcriptPath": tp_main})
            self.assertFalse(is_sub)

    def test_ac6_ac7_ac8_drift_resolution_gc_leases_and_healing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo)
            r_l2 = record_memory(
                data_dir=data_dir,
                workspace_path=repo,
                kind="decision",
                layer="L2_SEMANTIC",
                title="Stale L2 target",
                summary="References removed file",
                why_context="AC-7",
                paths=["src/gone.py"],
            )
            r_pin = record_memory(
                data_dir=data_dir,
                workspace_path=repo,
                kind="convention",
                title="Pinned drift target",
                summary="Must heal drift alert only",
                why_context="AC-6",
                paths=["src/pinfile.py"],
            )
            ctx = resolve_workspace(repo, repo)
            assert ctx is not None
            dbp = project_db_path(data_dir, ctx.slug, ctx.project_id)
            cli_set_pinned(dbp, str(r_pin["id"]), 1, project_id=ctx.project_id)

            # Add semantic conflict on pinned memory too
            record_memory(
                data_dir=data_dir,
                workspace_path=repo,
                kind="decision",
                title="Semantic contradiction",
                summary="Contradicts pinned convention",
                why_context="manual check",
                supersedes_id=str(r_pin["id"]),
            )
            tier0_sweep(data_dir, repo, force=True)
            # Restore pinned file and re-sweep: drift alert heals, semantic conflict remains
            Path(repo, "src", "pinfile.py").write_text("ok = True\n", encoding="utf-8")
            tier0_sweep(data_dir, repo, force=True)
            con_ro = open_proj_ro(dbp)
            assert con_ro is not None
            try:
                active_conflicts = con_ro.execute("SELECT title, tags_json FROM memories WHERE status='conflict'").fetchall()
                self.assertEqual(len(active_conflicts), 1)
                self.assertIn("Semantic contradiction", str(active_conflicts[0]["title"]))
            finally:
                con_ro.close()

            # Force stale_drift age and resolve DRIFT-M-* via dismiss / relocate_scope / supersede
            con = open_proj_rw(dbp)
            try:
                con.execute("BEGIN IMMEDIATE;")
                con.execute("UPDATE memories SET drifted_since = ? WHERE id = ?", (int(time.time()) - 40 * 86400, str(r_l2["id"])))
                con.execute("COMMIT;")
            finally:
                con.close()
            conflicts = list_open_conflicts_with_slices(data_dir, ctx.project_id)
            drift_item = next(c for c in conflicts if c.get("kind") == "stale_drift")
            cid = str(drift_item["conflict_id"])
            self.assertTrue(cid.startswith("DRIFT-M-"))
            rel = resolve_conflict(data_dir, repo, cid, "relocate_scope", {"paths": ["src/app.py"]})
            self.assertEqual(rel["status"], "relocated")
            sup = resolve_conflict(data_dir, repo, cid, "supersede", {"title": "Replaced L2", "summary": "Points to app.py", "paths": ["src/app.py"]})
            self.assertEqual(sup["status"], "superseded")

            # prepare_batch NO_WORK creates zero fake aborted leases
            reg_ro = open_registry_ro(data_dir)
            assert reg_ro is not None
            try:
                before_cnt = reg_ro.execute("SELECT COUNT(*) FROM gc_leases").fetchone()[0]
            finally:
                reg_ro.close()
            empty = prepare_batch(data_dir, workspace_path=repo, limit=10)
            self.assertIsNone(empty["lease_id"])
            reg_ro2 = open_registry_ro(data_dir)
            assert reg_ro2 is not None
            try:
                after_cnt = reg_ro2.execute("SELECT COUNT(*) FROM gc_leases").fetchone()[0]
            finally:
                reg_ro2.close()
            self.assertEqual(before_cnt, after_cnt)

            # Immediate healing of UNEXPIRED committed lease
            con2 = open_proj_rw(dbp)
            try:
                con2.execute("BEGIN IMMEDIATE;")
                con2.execute(
                    "INSERT INTO wal_events(project_id,conversation_id,scope_branch,event_type,tool_name,target_paths,payload_json,processed_state,created_at) "
                    "VALUES (?,?,?,'file_edit','edit_file','[\"src/app.py\"]','{\"file\":\"src/app.py\"}','pending',?)",
                    (ctx.project_id, "c-heal", "main", int(time.time())),
                )
                con2.execute("COMMIT;")
            finally:
                con2.close()
            batch = prepare_batch(data_dir, workspace_path=repo, limit=5)
            lid = str(batch["lease_id"])
            commit_batch(data_dir, lease_id=lid, upserts=[{"kind": "episode", "layer": "L1_EPISODIC", "title": "Heal v5", "summary": "Unexpired heal"}])
            reg_rw = open_registry_rw(data_dir)
            try:
                reg_rw.execute("BEGIN IMMEDIATE;")
                reg_rw.execute("UPDATE gc_leases SET committed_at = NULL, expires_at = ? WHERE lease_id = ?", (int(time.time()) + 500, lid))
                reg_rw.execute("COMMIT;")
            finally:
                reg_rw.close()
            reclaim_expired_leases(None, data_dir, int(time.time()))
            reg_chk = open_registry_ro(data_dir)
            assert reg_chk is not None
            try:
                ca = reg_chk.execute("SELECT committed_at FROM gc_leases WHERE lease_id = ?", (lid,)).fetchone()[0]
                self.assertGreater(int(ca), 0)
            finally:
                reg_chk.close()

    def test_ac9_ac10_v4_to_v5_migration_authorizer_and_conflict_export_import(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo)
            r_pin = record_memory(data_dir=data_dir, workspace_path=repo, kind="decision", title="Pinned V5", summary="Keep pinned", why_context="AC-9")
            ctx = resolve_workspace(repo, repo)
            assert ctx is not None
            dbp = project_db_path(data_dir, ctx.slug, ctx.project_id)
            cli_set_pinned(dbp, str(r_pin["id"]), 1, project_id=ctx.project_id)
            record_memory(data_dir=data_dir, workspace_path=repo, kind="decision", title="Conflict item", summary="Against pin", why_context="AC-10", supersedes_id=str(r_pin["id"]))

            # Authorizer blocks PRAGMA user_version write
            con_lock = open_proj_rw(dbp, lock_ddl=True)
            try:
                with self.assertRaises(sqlite3.DatabaseError):
                    con_lock.execute("PRAGMA user_version = 1;")
            finally:
                con_lock.close()

            # Simulate v4 DB and migrate -> v5 (with pinned=1 row present)
            raw_r = sqlite3.connect(os.path.join(data_dir, "registry.db"))
            raw_r.execute("PRAGMA user_version = 4;")
            raw_r.commit()
            raw_r.close()
            raw_p = sqlite3.connect(dbp)
            raw_p.execute("PRAGMA user_version = 4;")
            raw_p.commit()
            raw_p.close()

            mig = migrate_all(data_dir)
            self.assertEqual(mig["target_version"], SCHEMA_VERSION)
            con_v5 = open_proj_ro(dbp)
            assert con_v5 is not None
            try:
                self.assertEqual(con_v5.execute("PRAGMA user_version;").fetchone()[0], SCHEMA_VERSION)
            finally:
                con_v5.close()

            # Conflict-bearing lossless re-import must succeed idempotently
            bundle = export_memories_impl(data_dir, repo, fmt="json")
            assert isinstance(bundle, dict)
            imp = import_memories_impl(data_dir, repo, bundle, restore_pinned=True)
            self.assertEqual(imp["status"], "ok")

    def test_ac11_ac12_ac13_mcp_v5_install_and_cron_tz(self) -> None:
        self.assertTrue(_is_valid_cron("CRON_TZ=Asia/Shanghai 0 */2 * * *"))
        self.assertTrue(_is_valid_cron("0 */2 * * *"))
        self.assertFalse(_is_valid_cron("BAD_TZ=Asia/Shanghai 0 */2 * * *"))

        mcp_mod = _load_script_module("mcp_v5", os.path.join(_BIN_DIR, "ag_memory_mcp.py"))
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "repo")
            _init_git_repo(repo)
            rec = record_memory(data_dir=data_dir, workspace_path=repo, kind="decision", title="MCP v5 archive test", summary="Retire me", why_context="AC-11")
            mid = str(rec["id"])
            pid = str(rec["project_id"])

            # project_id supported on get + missing_ids + trust
            r_get = mcp_mod._handle_request(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get", "arguments": {"project_id": pid, "ids": [mid, "M-nonexistent"]}}},
                data_dir,
            )
            g_body = json.loads(r_get["result"]["content"][0]["text"])
            self.assertEqual(g_body["trust"], "data-only")
            self.assertEqual(g_body["missing_ids"], ["M-nonexistent"])

            # resources/templates/list
            r_tpl = mcp_mod._handle_request({"jsonrpc": "2.0", "id": 2, "method": "resources/templates/list"}, data_dir)
            self.assertEqual(len(r_tpl["result"]["resourceTemplates"]), 2)

            # unknown tool -> JSON-RPC -32602
            r_unk = mcp_mod._handle_request({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "bogus", "arguments": {}}}, data_dir)
            self.assertEqual(r_unk["error"]["code"], -32602)

            # maintain archive
            r_arch = mcp_mod._handle_request(
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "maintain", "arguments": {"action": "archive", "project_id": pid, "memory_id": mid}}},
                data_dir,
            )
            self.assertFalse(r_arch["result"]["isError"])
            a_body = json.loads(r_arch["result"]["content"][0]["text"])
            self.assertEqual(a_body["status"], "archived")

            # HitBuffer flush_due works on idle interval
            ctx = resolve_workspace(repo, repo)
            assert ctx is not None
            dbp = project_db_path(data_dir, ctx.slug, ctx.project_id)
            hb = HitBuffer(flush_threshold=10, flush_interval_sec=1.0)
            hb.record_hits(dbp, [mid])
            hb._last_flush_at[dbp] = time.monotonic() - 2.0
            self.assertEqual(hb.flush_due(), 1)

            # Stats exposes calibrated window='all_time'
            st = collect_stats(data_dir, project_id=pid, days=7)
            self.assertEqual(st["projects"][0]["memory_hits"]["window"], "all_time")

            # install.py creates registry.db on fresh install
            fresh_data = os.path.join(tmp, "fresh_data")
            p_inst = subprocess.run(
                [sys.executable, "-B", os.path.join(_BIN_DIR, "install.py"), "--data-dir", fresh_data],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(p_inst.returncode, 0, p_inst.stderr)
            self.assertTrue(os.path.isfile(os.path.join(fresh_data, "registry.db")))

    def test_v5_post_restart_regressions(self) -> None:
        from ag_memory.hook_capture import (
            _enqueue_pending_cmd,
            _handle_post_tool_use,
            _handle_stop,
            _load_pending_cmds,
            _pending_cmd_paths,
        )
        from ag_memory.memory_crud import get_status

        # 1. mysql quoted attached password redaction
        red_mysql = scrub_text('mysql -uroot -p"QuotedSecret99" db')
        self.assertNotIn("QuotedSecret99", red_mysql)

        # 2. post_tool_use_fast.sh: stderr guard, rtk git -C skip, rtk lint/vitest fallthrough
        fast_sh = os.path.join(_BIN_DIR, "post_tool_use_fast.sh")
        with tempfile.TemporaryDirectory() as tmp:
            stub_py = os.path.join(tmp, "stub_py.sh")
            with open(stub_py, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\necho FALLTHROUGH\n")
            os.chmod(stub_py, 0o755)
            env = {**os.environ, "AG_MEMORY_PYTHON": stub_py}

            def _run_fast(payload: dict[str, object]) -> str:
                p = subprocess.run(
                    [fast_sh],
                    input=json.dumps(payload),
                    text=True,
                    capture_output=True,
                    env=env,
                    check=False,
                )
                return p.stdout.strip()

            self.assertEqual(_run_fast({"toolCall": {"name": "run_command", "args": {"CommandLine": "rtk git -C /tmp/repo status -sb"}}}), "{}")
            self.assertEqual(_run_fast({"stderr": "boom", "toolCall": {"name": "run_command", "args": {"CommandLine": "ls"}}}), "FALLTHROUGH")
            self.assertEqual(_run_fast({"toolResult": {"stderr": "boom"}, "toolCall": {"name": "run_command", "args": {"CommandLine": "ls"}}}), "FALLTHROUGH")
            self.assertEqual(_run_fast({"toolCall": {"name": "run_command", "args": {"CommandLine": "rtk lint src"}}}), "FALLTHROUGH")
            self.assertEqual(_run_fast({"toolCall": {"name": "run_command", "args": {"CommandLine": "rtk vitest run"}}}), "FALLTHROUGH")

        # 3. Deferred cmd_fail -> cmd_fix reconciliation across PostToolUse + Stop
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo = os.path.join(tmp, "defer_repo")
            os.makedirs(repo, exist_ok=True)
            _init_git_repo(repo)
            transcript = os.path.join(tmp, "transcript.jsonl")
            with open(transcript, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"step_index": 1, "status": "DONE", "exit_code": 0}) + "\n")

            res_def = _handle_post_tool_use(
                {
                    "conversationId": "conv-defer-1",
                    "workspacePaths": [repo],
                    "transcriptPath": transcript,
                    "stepIdx": 2,
                    "toolCall": {"name": "run_command", "args": {"CommandLine": "python3 -m unittest test_missing"}},
                },
                data_dir,
            )
            self.assertEqual(res_def["outcome"], "cmd_deferred")
            self.assertTrue(os.path.isfile(os.path.join(data_dir, "pending_cmds.json")))

            # Host flushes step 2 failure AFTER PostToolUse returned
            with open(transcript, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"step_index": 2, "status": "DONE", "exit_code": 1, "content": "Command exited with code 1\nModuleNotFoundError"}) + "\n")

            # Stop hook reconciles pending failure before emitting turn_stop
            res_stop = _handle_stop(
                {
                    "conversationId": "conv-defer-1",
                    "workspacePaths": [repo],
                    "transcriptPath": transcript,
                    "terminationReason": "NO_TOOL_CALL",
                },
                data_dir,
            )
            self.assertEqual(res_stop["outcome"], "checkpointed")

            # Subsequent passing test command emits cmd_fix once transcript flushes
            res_def2 = _handle_post_tool_use(
                {
                    "conversationId": "conv-defer-1",
                    "workspacePaths": [repo],
                    "transcriptPath": transcript,
                    "stepIdx": 3,
                    "toolCall": {"name": "run_command", "args": {"CommandLine": "python3 -m unittest test_missing"}},
                },
                data_dir,
            )
            self.assertEqual(res_def2["outcome"], "cmd_deferred")
            with open(transcript, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"step_index": 3, "status": "DONE", "exit_code": 0}) + "\n")
            _handle_stop(
                {
                    "conversationId": "conv-defer-1",
                    "workspacePaths": [repo],
                    "transcriptPath": transcript,
                    "terminationReason": "NO_TOOL_CALL",
                },
                data_dir,
            )

            ctx = resolve_workspace(repo, repo)
            assert ctx is not None
            con = open_proj_ro(project_db_path(data_dir, ctx.slug, ctx.project_id))
            assert con is not None
            try:
                ev_types = [str(r[0]) for r in con.execute("SELECT event_type FROM wal_events ORDER BY id ASC").fetchall()]
            finally:
                con.close()
            self.assertIn("cmd_fail", ev_types)
            self.assertIn("cmd_fix", ev_types)

            # 4. tier0_sweep bumps verified_at on unchanged non-pinned ok rows
            rec = record_memory(
                data_dir,
                repo,
                kind="decision",
                title="Ok row sweep check",
                summary="Must advance verified_at when still ok",
                why_context="Avoid starvation",
                paths=["src/app.py"],
            )
            mid = rec["id"]
            dbp = project_db_path(data_dir, ctx.slug, ctx.project_id)
            con_rw = open_proj_rw(dbp)
            con_rw.execute("UPDATE memories SET verified_at = 100 WHERE id = ?", (mid,))
            con_rw.commit()
            con_rw.close()
            tier0_sweep(data_dir, repo, force=True)
            con_ro = open_proj_ro(dbp)
            assert con_ro is not None
            try:
                va = int(con_ro.execute("SELECT verified_at FROM memories WHERE id = ?", (mid,)).fetchone()[0])
            finally:
                con_ro.close()
            self.assertGreater(va, 100)

            # 5. import_memories_impl(restore_pinned=True) never creates status='archived', pinned=1
            cli_set_pinned(dbp, mid, True)
            bundle = export_memories_impl(data_dir, workspace_path=repo)
            for m in bundle["memories"]:
                if m["id"] == mid:
                    m["status"] = "archived"
                    m["pinned"] = 0
            import_memories_impl(data_dir, repo, bundle, restore_pinned=True)
            con_ro2 = open_proj_ro(dbp)
            assert con_ro2 is not None
            try:
                row = con_ro2.execute("SELECT status, pinned FROM memories WHERE id = ?", (mid,)).fetchone()
            finally:
                con_ro2.close()
            self.assertEqual((str(row["status"]), int(row["pinned"])), ("active", 1))

            # 6. get_status filters by project_id
            repo2 = os.path.join(tmp, "other_repo")
            os.makedirs(repo2, exist_ok=True)
            _init_git_repo(repo2)
            record_memory(data_dir, repo2, kind="decision", title="Other", summary="Other", why_context="Filter check")
            st_one = get_status(data_dir, project_id=ctx.project_id)
            self.assertEqual([p["project_id"] for p in st_one["projects"]], [ctx.project_id])

            # 7. _enqueue_pending_cmd deduplicates step_idx=0 properly
            q_dir = os.path.join(tmp, "q_zero")
            _enqueue_pending_cmd(q_dir, "c0", {"step_idx": 0, "cat": "test", "skel": "first", "ts": int(time.time())})
            _enqueue_pending_cmd(q_dir, "c0", {"step_idx": 0, "cat": "test", "skel": "second", "ts": int(time.time())})
            qpath, _ = _pending_cmd_paths(q_dir)
            loaded = _load_pending_cmds(qpath)
            self.assertEqual(len(loaded["c0"]), 1)
            self.assertEqual(loaded["c0"][0]["skel"], "second")


if __name__ == "__main__":
    unittest.main()
