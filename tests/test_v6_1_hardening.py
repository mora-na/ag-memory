"""Regression & acceptance tests for v6.1.0 security, concurrency, GC, recall & fast-path hardening."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import pty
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

from ag_memory import db as db_mod
from ag_memory import drift as drift_mod
from ag_memory import (
    export_io,
    gc_ops,
    git_ctx,
    hook_capture,
    hook_recall,
    ops,
    scrub,
    semantic,
    tokenizer,
)
from ag_memory import recall as recall_mod


def _load_script_module(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _init_git_repo(repo_dir: str, num_files: int = 2) -> str:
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
    return subprocess.run(
        ["git", "-C", repo_dir, "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()


class TestV61Hardening(unittest.TestCase):
    def setUp(self) -> None:
        self._old_allow_tmp = os.environ.get("AG_MEMORY_ALLOW_TMP_WORKSPACE")
        os.environ["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = "1"

    def tearDown(self) -> None:
        if self._old_allow_tmp is None:
            os.environ.pop("AG_MEMORY_ALLOW_TMP_WORKSPACE", None)
        else:
            os.environ["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = self._old_allow_tmp

    def test_ac1_import_sha_and_id_validation_blocks_git_option_injection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            canary = Path(tmp, "canary.txt")
            canary.write_text("KEEP_ME_INTACT", encoding="utf-8")

            payload_obj = {
                "format": "ag-memory-export",
                "version": "6.1.0",
                "schema_version": 6,
                "memories": [
                    {
                        "id": "M-evil;drop",
                        "kind": "gotcha",
                        "layer": "L2_SEMANTIC",
                        "status": "active",
                        "pinned": 1,
                        "title": "SHA injection probe",
                        "summary": "Verify invalid git option SHAs are stripped on import",
                        "paths": ["src/mod_0.py"],
                        "verified_sha": f"--output={canary}",
                        "base_sha": f"--output={canary}",
                    },
                    {
                        "id": "M-validhex12",
                        "kind": "gotcha",
                        "layer": "L2_SEMANTIC",
                        "status": "active",
                        "title": "Valid short hex sha",
                        "summary": "Abbreviated hex SHA stays valid for compatibility",
                        "paths": ["src/mod_1.py"],
                        "verified_sha": "deadbeef0000",
                    },
                ],
            }
            res = export_io.import_memories_impl(data_dir, repo_dir, payload_obj)
            self.assertEqual(res["inserted"], 2)

            resolved = ops.resolve_project_for_op(data_dir, workspace_path=repo_dir, create=False)
            assert resolved is not None
            _ctx, dbp = resolved
            con = db_mod.open_proj_ro(dbp)
            assert con is not None
            try:
                bad_row = con.execute(
                    "SELECT id, pinned, base_sha, verified_sha FROM memories WHERE title='SHA injection probe'"
                ).fetchone()
                good_row = con.execute(
                    "SELECT id, verified_sha FROM memories WHERE id='M-validhex12'"
                ).fetchone()
            finally:
                con.close()

            self.assertNotEqual(bad_row["id"], "M-evil;drop")
            self.assertEqual(bad_row["pinned"], 0)
            self.assertIsNone(bad_row["base_sha"])
            self.assertIsNone(bad_row["verified_sha"])
            self.assertEqual(good_row["verified_sha"], "deadbeef0000")

            # Also verify drift.py & git_ctx.py ignore an injected SHA even if written directly to DB
            con_rw = db_mod.open_proj_rw(dbp)
            try:
                con_rw.execute("BEGIN IMMEDIATE;")
                con_rw.execute(
                    "UPDATE memories SET verified_sha = ?, base_sha = ? WHERE id = ?",
                    (f"--output={canary}", f"--output={canary}", bad_row["id"]),
                )
                con_rw.execute("COMMIT;")
            finally:
                con_rw.close()

            ops.get_memories_and_wal(data_dir, repo_dir, [bad_row["id"]])
            ops.tier0_sweep(data_dir, repo_dir, force=True)
            self.assertFalse(git_ctx.is_valid_git_sha(f"--output={canary}"))
            self.assertTrue(git_ctx.is_valid_git_sha("deadbeef0000"))
            self.assertEqual(canary.read_text(encoding="utf-8"), "KEEP_ME_INTACT")

    def test_ac2_secret_scrubbing_pem_pgp_uris_auth_query_and_hook_capture(self) -> None:
        enc_pem = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "Proc-Type: 4,ENCRYPTED\n"
            "DEK-Info: AES-128-CBC,11223344\n\n"
            "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfnSECRETBODY1234567890\n"
            "-----END RSA PRIVATE KEY-----"
        )
        pgp_key = (
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
            "Version: GnuPG v2\n\n"
            "lQOYBFPGPBODYSECRET999888777666555444333222111\n"
            "-----END PGP PRIVATE KEY BLOCK-----"
        )
        trunc_pem = (
            "-----BEGIN PRIVATE KEY-----\n"
            "Proc-Type: 4,ENCRYPTED\n\n"
            "TRUNCATEDSECRETBODY444455556666\n"
            "AAAA"
        )
        for sample, leak in (
            (enc_pem, "SECRETBODY1234567890"),
            (pgp_key, "PGPBODYSECRET999888"),
            (trunc_pem, "TRUNCATEDSECRETBODY4444"),
        ):
            out = scrub.scrub_text(sample)
            self.assertNotIn(leak, out)
            self.assertIn("REDACTED_PRIVATE_KEY", out)

        extra = (
            "redis://:MyRedisPass888@10.0.0.5:6379/0 | "
            "Authorization: AWS4-HMAC-SHA256 Credential=AKIA1234/2026 | "
            'curl -H"Authorization: SuperHeader999" https://api.x.com/v1?key=SecretQueryKey999&token=TokVal1234'
        )
        out_extra = scrub.scrub_text(extra)
        for leak in ("MyRedisPass888", "AWS4-HMAC-SHA256", "SuperHeader999", "SecretQueryKey999", "TokVal1234"):
            self.assertNotIn(leak, out_extra)

        # Ensure unrelated -path/-print CLI flags are NOT mangled
        find_cmd = "find . -path ./src -print"
        self.assertIn("-path", scrub.scrub_text(find_cmd))
        self.assertIn("-print", scrub.scrub_text(find_cmd))

        # Control / BiDi chars stripped
        bidi = "ok\x7f\u202eEVIL\u2066\u2028text"
        self.assertNotIn("\u202e", scrub.scrub_text(bidi))
        self.assertNotIn("\x7f", scrub.escape_card_field(bidi))
        self.assertNotIn("\u2028", scrub.escape_card_field(bidi))

        # Multi-category last_failed_cat preserves interleaved test -> lint cmd_fix
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            ctx = git_ctx.resolve_workspace(repo_dir, repo_dir)
            assert ctx is not None
            chash = hashlib.sha256(b"conv-multi-cat").hexdigest()[:16]

            hook_capture._apply_cmd_outcome(data_dir, ctx, "conv-multi-cat", chash, "test", "pytest", "AssertionError")
            hook_capture._apply_cmd_outcome(data_dir, ctx, "conv-multi-cat", chash, "lint", "ruff check", "F401")
            out_test, _ = hook_capture._apply_cmd_outcome(data_dir, ctx, "conv-multi-cat", chash, "test", "pytest", "")
            out_lint, _ = hook_capture._apply_cmd_outcome(data_dir, ctx, "conv-multi-cat", chash, "lint", "ruff check", "")
            self.assertEqual(out_test, "cmd_fix")
            self.assertEqual(out_lint, "cmd_fix")

            # Nested dict/list scrubbing + secret branch guard (regex redaction AND gitleaks-only block)
            bad_branch = "feat/sk-proj-1234567890abcdefghijklmnopqrstuvwxyz"
            safe_br = hook_capture._safe_scope_branch(bad_branch)
            self.assertNotIn("sk-proj-", safe_br)
            self.assertIn("[REDACTED_TOKEN]", safe_br)
            with mock.patch.object(scrub, "gitleaks_clean", return_value=(False, "gitleaks_leak")):
                self.assertEqual(hook_capture._safe_scope_branch("feat/hidden-secret"), "[REDACTED_BRANCH]")
            scrubbed_nested = hook_capture._scrub_payload_recursive(
                {"nested": {"tok": "redis://:NestedPass99@host:6379/0"}, "arr": ["?key=ArrSecret999"]},
                scrub.redact_with_gitleaks,
            )
            self.assertNotIn("NestedPass99", json.dumps(scrubbed_nested))
            self.assertNotIn("ArrSecret999", json.dumps(scrubbed_nested))

    def test_ac3_forged_gitdir_blocked_and_worktree_preserves_primary_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            victim = os.path.join(tmp, "victim")
            wt = os.path.join(tmp, "victim_wt")
            forged = os.path.join(tmp, "forged")
            _init_git_repo(victim)
            subprocess.run(["git", "-C", victim, "worktree", "add", "-b", "feat-wt", wt], check=True, capture_output=True)
            os.makedirs(forged, exist_ok=True)
            Path(forged, ".git").write_text(f"gitdir: {os.path.join(victim, '.git')}\n", encoding="utf-8")

            ctx_victim = git_ctx.resolve_workspace(victim, victim)
            ctx_forged = git_ctx.resolve_workspace(forged, forged)
            ctx_wt = git_ctx.resolve_workspace(wt, wt)
            assert ctx_victim is not None and ctx_forged is not None and ctx_wt is not None

            # Forged .git pointer file AND forged symlink .git fall back to isolated dir_* project
            forged_sym = os.path.join(tmp, "forged_sym")
            os.makedirs(forged_sym, exist_ok=True)
            os.symlink(os.path.join(victim, ".git"), os.path.join(forged_sym, ".git"))
            ctx_forged_sym = git_ctx.resolve_workspace(forged_sym, forged_sym)
            assert ctx_forged_sym is not None
            self.assertFalse(ctx_forged_sym.is_git)
            self.assertTrue(ctx_forged_sym.project_id.startswith("dir_"))
            self.assertNotEqual(ctx_forged_sym.project_id, ctx_victim.project_id)

            self.assertFalse(ctx_forged.is_git)
            self.assertTrue(ctx_forged.project_id.startswith("dir_"))
            self.assertNotEqual(ctx_forged.project_id, ctx_victim.project_id)

            # Legitimate worktree shares project_id but NEVER clobbers primary root_path in registry.db
            self.assertTrue(ctx_wt.is_git)
            self.assertEqual(ctx_wt.project_id, ctx_victim.project_id)
            ops.record_memory(data_dir, victim, kind="gotcha", title="Main memory", summary="Primary repo rule", paths=["src/mod_0.py"])
            ops.record_memory(data_dir, wt, kind="gotcha", title="WT memory", summary="Worktree repo rule", paths=["src/mod_1.py"])
            reg = db_mod.open_registry_ro(data_dir)
            assert reg is not None
            try:
                stored_root = reg.execute(
                    "SELECT root_path FROM projects WHERE project_id = ?", (ctx_victim.project_id,)
                ).fetchone()["root_path"]
            finally:
                reg.close()
            self.assertEqual(os.path.realpath(stored_root), os.path.realpath(victim))

    def test_ac4_mcp_error_frames_busy_semantics_allowed_workspaces_and_stuck_exit(self) -> None:
        mcp_mod = _load_script_module("mcp_v61", os.path.join(_BIN_DIR, "ag_memory_mcp.py"))
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_a = os.path.join(tmp, "repo_a")
            repo_b = os.path.join(tmp, "repo_b")
            _init_git_repo(repo_a)
            _init_git_repo(repo_b)
            ops.record_memory(data_dir, repo_a, kind="gotcha", title="Alpha rule", summary="Alpha summary")
            ops.record_memory(data_dir, repo_b, kind="gotcha", title="Beta rule", summary="Beta summary")

            # Live subprocess: non-dict params ("not_a_dict" and []) return -32602 instead of hanging
            env = {**os.environ, "AG_MEMORY_DIR": data_dir, "AG_MEMORY_ALLOW_TMP_WORKSPACE": "1"}
            proc = subprocess.Popen(
                [sys.executable, "-B", os.path.join(_BIN_DIR, "ag_memory_mcp.py")],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            )
            assert proc.stdin is not None and proc.stdout is not None
            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": "not_a_dict"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": []},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "inspect", "arguments": {"action": "status"}}},
            ]
            for r in reqs:
                proc.stdin.write(json.dumps(r) + "\n")
            proc.stdin.flush()
            proc.stdin.close()
            out_lines = [ln.strip() for ln in proc.stdout if ln.strip()]
            proc.wait(timeout=5)
            by_id = {json.loads(ln)["id"]: json.loads(ln) for ln in out_lines}
            self.assertEqual(by_id[1]["error"]["code"], -32602)
            self.assertEqual(by_id[2]["error"]["code"], -32602)
            self.assertFalse(by_id[3]["result"]["isError"])

            # Stuck worker exits promptly via AG_MEMORY_MCP_SHUTDOWN_TIMEOUT_SEC
            env_stuck = {**env, "AG_MEMORY_MCP_SHUTDOWN_TIMEOUT_SEC": "0.3"}
            stuck_code = (
                "import sys, time; sys.path.insert(0, " + repr(_BIN_DIR) + "); "
                "import ag_memory_mcp as m; "
                "m._handle_request = lambda req, dd: (time.sleep(10), None)[1]; "
                "raise SystemExit(m.main())"
            )
            t0 = time.monotonic()
            p_stuck = subprocess.run(
                [sys.executable, "-B", "-c", stuck_code],
                input=json.dumps({"jsonrpc": "2.0", "id": 7, "method": "ping"}) + "\n",
                text=True,
                capture_output=True,
                env=env_stuck,
                timeout=4,
                check=False,
            )
            self.assertEqual(p_stuck.returncode, 0)
            self.assertLess(time.monotonic() - t0, 2.5)

            # Forced unhandled exception emits -32603 in _run_and_write
            err_code = (
                "import sys; sys.path.insert(0, " + repr(_BIN_DIR) + "); "
                "import ag_memory_mcp as m; "
                "m._handle_request = lambda req, dd: (_ for _ in ()).throw(RuntimeError('kaboom')); "
                "raise SystemExit(m.main())"
            )
            p_err = subprocess.run(
                [sys.executable, "-B", "-c", err_code],
                input=json.dumps({"jsonrpc": "2.0", "id": 42, "method": "ping"}) + "\n",
                text=True,
                capture_output=True,
                env=env,
                timeout=5,
                check=False,
            )
            err_resp = json.loads(p_err.stdout.strip())
            self.assertEqual(err_resp["id"], 42)
            self.assertEqual(err_resp["error"]["code"], -32603)

            # SQLITE_BUSY surfaces as isError=True with DB_BUSY hint on MCP search
            with mock.patch.object(mcp_mod, "open_proj_ro", side_effect=sqlite3.OperationalError("database is locked")):
                busy_resp = mcp_mod._handle_request(
                    {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "search", "arguments": {"workspace_path": repo_a, "query": "Alpha"}}},
                    data_dir,
                )
            self.assertTrue(busy_resp["result"]["isError"])
            self.assertEqual(json.loads(busy_resp["result"]["content"][0]["text"])["code"], "DB_BUSY")

            # AG_MEMORY_ALLOWED_WORKSPACES blocks unauthorized repo_b, unscoped inspect/gc_ops, and foreign leases
            ctx_b = git_ctx.resolve_workspace(repo_b, repo_b)
            assert ctx_b is not None
            reg_b = db_mod.open_registry_rw(data_dir)
            try:
                reg_b.execute("BEGIN IMMEDIATE;")
                reg_b.execute(
                    "INSERT INTO gc_leases(lease_id, project_id, model_tier, max_wal_id, event_ids_json, claimed_at, expires_at, committed_at) "
                    "VALUES ('L-foreign-b', ?, 'flash', 1, '[]', 100, 9999999999, NULL)",
                    (ctx_b.project_id,),
                )
                reg_b.execute("COMMIT;")
            finally:
                reg_b.close()
            with mock.patch.dict(os.environ, {"AG_MEMORY_ALLOWED_WORKSPACES": repo_a}, clear=False):
                ok_a = mcp_mod._handle_request(
                    {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "search", "arguments": {"workspace_path": repo_a, "query": "Alpha"}}},
                    data_dir,
                )
                self.assertFalse(ok_a["result"]["isError"])
                bad_b = mcp_mod._handle_request(
                    {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "search", "arguments": {"workspace_path": repo_b, "query": "Beta"}}},
                    data_dir,
                )
                self.assertTrue(bad_b["result"]["isError"])
                self.assertEqual(json.loads(bad_b["result"]["content"][0]["text"])["code"], "FORBIDDEN_WORKSPACE")

                for act_i in ("status", "stats", "audit"):
                    r_ins = mcp_mod._handle_request(
                        {"jsonrpc": "2.0", "id": 20, "method": "tools/call", "params": {"name": "inspect", "arguments": {"action": act_i}}},
                        data_dir,
                    )
                    self.assertFalse(r_ins["result"]["isError"])
                    pids_seen = [p.get("project_id") for p in json.loads(r_ins["result"]["content"][0]["text"]).get("projects", [])]
                    self.assertNotIn(ctx_b.project_id, pids_seen)
                r_logs = mcp_mod._handle_request(
                    {"jsonrpc": "2.0", "id": 21, "method": "tools/call", "params": {"name": "inspect", "arguments": {"action": "logs"}}},
                    data_dir,
                )
                self.assertFalse(r_logs["result"]["isError"])
                for ev in json.loads(r_logs["result"]["content"][0]["text"]).get("events", []):
                    self.assertNotEqual(ev.get("project_id"), ctx_b.project_id)

                for gc_args in (
                    {"action": "prepare_batch"},
                    {"action": "gc_prune"},
                    {"action": "release_lease", "lease_id": "L-foreign-b"},
                    {"action": "renew_lease", "lease_id": "L-foreign-b"},
                    {"action": "commit_batch", "lease_id": "L-foreign-b", "upserts": []},
                ):
                    r_gc = mcp_mod._handle_request(
                        {"jsonrpc": "2.0", "id": 22, "method": "tools/call", "params": {"name": "gc_ops", "arguments": gc_args}},
                        data_dir,
                    )
                    self.assertTrue(r_gc["result"]["isError"], f"Expected FORBIDDEN_WORKSPACE for {gc_args}")
                    self.assertEqual(json.loads(r_gc["result"]["content"][0]["text"])["code"], "FORBIDDEN_WORKSPACE")

    def test_ac5_backup_global_and_busy_abort_heartbeat_lock_and_optimistic_sweep(self) -> None:
        gate_mod = _load_script_module("gate_v61", os.path.join(_BIN_DIR, "ag_memory_gc_gate.py"))
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            ops.record_memory(data_dir, repo_dir, kind="gotcha", title="Proj rule", summary="Proj summary", paths=["src/mod_0.py"])
            ops.record_memory(data_dir, "", scope="global", kind="convention", title="Global tool", summary="Global tip")

            now = int(time.time())
            ts, status = gate_mod._maybe_auto_backup(data_dir, now, 0, interval_hours=1, retain_count=3, hard_cap=5)
            self.assertEqual(status, "ok")
            self.assertEqual(ts, now)
            bdirs = gate_mod._list_db_backup_dirs(os.path.join(data_dir, "backups"))
            self.assertEqual(len(bdirs), 1)
            self.assertTrue(os.path.isfile(os.path.join(bdirs[0], "global.db")))

            # Busy registry aborts cleanly without creating a 0-project backup or trimming existing backup
            with mock.patch.object(gate_mod, "open_registry_ro", side_effect=sqlite3.OperationalError("database is locked")):
                ts2, status2 = gate_mod._maybe_auto_backup(data_dir, now + 7200, ts, interval_hours=1, retain_count=3, hard_cap=5)
            self.assertNotEqual(status2, "ok")
            self.assertEqual(ts2, ts)
            self.assertEqual(len(gate_mod._list_db_backup_dirs(os.path.join(data_dir, "backups"))), 1)

            # Heartbeat preserves max(last_gc_complete_at)
            drift_mod._record_gc_complete_heartbeat(data_dir, "git_proj", now + 500)
            gate_mod._write_heartbeat(
                data_dir,
                pending_projects=0,
                triggered=True,
                last_prune_at=now,
                last_backup_at=ts,
                last_spawn_at=now + 100,
                last_evaluated_spawn_at=now,
                consecutive_failures=2,
                next_retry_at=now + 999,
                reclaimed=0,
                backup_status="skipped_fresh",
                gate_reason="triggered",
                last_gc_complete_at=now + 10,
                last_gc_complete_iso="old",
                last_gc_project_id="old_pid",
            )
            hb = json.loads(Path(data_dir, "gc_heartbeat.json").read_text(encoding="utf-8"))
            self.assertEqual(hb["last_gc_complete_at"], now + 500)
            self.assertEqual(hb["last_gc_project_id"], "git_proj")
            self.assertEqual(hb["consecutive_failures"], 0)

            # Optimistic lock in tier0_sweep does not clobber concurrent update_memory(verify_ok=True)
            rec = ops.record_memory(data_dir, repo_dir, kind="gotcha", title="Race mem", summary="Race summary", paths=["src/mod_0.py"])
            mid = rec["id"]
            # Modify file so drift check would see file_modified
            Path(repo_dir, "src", "mod_0.py").write_text("def func_0():\n    return 999\n", encoding="utf-8")

            orig_check = drift_mod.check_memory_drift
            fired = {"done": False}

            def _racy_check(*args, **kwargs):
                res = orig_check(*args, **kwargs)
                if not fired["done"]:
                    fired["done"] = True
                    # Simulate concurrent update bumping updated_at before Phase 3
                    time.sleep(1.05)
                    ops.update_memory(data_dir, workspace_path=repo_dir, mem_id=mid, summary="Updated concurrently", verify_ok=True)
                return res

            with mock.patch.object(drift_mod, "check_memory_drift", side_effect=_racy_check):
                drift_mod.tier0_sweep(data_dir, repo_dir, force=True)
            got = ops.get_memories_and_wal(data_dir, repo_dir, [mid])["memories"][0]
            self.assertEqual(got["summary"], "Updated concurrently")

    def test_ac6_gc_scoped_reclaim_aliases_preserved_and_global_plus_locks_prune(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_a = os.path.join(tmp, "repo_a")
            repo_b = os.path.join(tmp, "repo_b")
            _init_git_repo(repo_a)
            _init_git_repo(repo_b)
            rec_a = ops.record_memory(
                data_dir,
                repo_a,
                kind="gotcha",
                title="Alias memory",
                summary="Keep search_aliases on relocate_scope",
                search_aliases="中文别名 unique_alias_kw",
                paths=["src/mod_0.py"],
            )
            ops.record_memory(data_dir, repo_b, kind="gotcha", title="Repo B", summary="Other repo")
            ops.record_memory(data_dir, "", scope="global", kind="convention", title="Global tip", summary="Global body")

            ctx_a = git_ctx.resolve_workspace(repo_a, repo_a)
            ctx_b = git_ctx.resolve_workspace(repo_b, repo_b)
            assert ctx_a is not None and ctx_b is not None

            # Holding project_lock on repo_b must NOT block prepare_batch(project_id=repo_a)
            seen_pids: list[str | None] = []
            orig_reclaim = gc_ops.reclaim_expired_leases

            def _spy_reclaim(reg, dd, now, *, project_ids=None):
                seen_pids.append(None if project_ids is None else ",".join(project_ids))
                return orig_reclaim(reg, dd, now, project_ids=project_ids)

            with mock.patch.object(gc_ops, "reclaim_expired_leases", side_effect=_spy_reclaim):
                gc_ops.prepare_batch(data_dir, project_id=ctx_a.project_id)
            self.assertEqual(seen_pids, [ctx_a.project_id])

            # relocate_scope preserves search_aliases in FTS
            gc_ops.resolve_conflict(
                data_dir,
                workspace_path=repo_a,
                conflict_id=f"DRIFT-{rec_a['id']}",
                action="relocate_scope",
                resolution={"paths": ["src/mod_1.py"], "symbols": ["func_1"]},
            )
            resolved_a = ops.resolve_project_for_op(data_dir, workspace_path=repo_a, create=False)
            assert resolved_a is not None
            con_a = db_mod.open_proj_ro(resolved_a[1])
            assert con_a is not None
            try:
                hits = recall_mod.search_memories(con_a, ctx_a.project_id, "main", "main", query="unique_alias_kw")
            finally:
                con_a.close()
            self.assertTrue(any(h["id"] == rec_a["id"] for h in hits))

            # gc_prune prunes global.db and evicts old locks/qhash_* & adopt_*.json
            locks_dir = os.path.join(data_dir, "locks")
            os.makedirs(locks_dir, exist_ok=True)
            old_q = Path(locks_dir, "qhash_deadbeef00001111")
            old_a = Path(locks_dir, "adopt_deadbeef00001111.json")
            old_q.write_text("abc\n", encoding="utf-8")
            old_a.write_text("{}\n", encoding="utf-8")
            old_ts = time.time() - 30 * 86400
            os.utime(old_q, (old_ts, old_ts))
            os.utime(old_a, (old_ts, old_ts))

            pr = gc_ops.gc_prune(data_dir)
            self.assertEqual(pr["status"], "ok")
            self.assertIn("locks_pruned", pr)
            self.assertFalse(old_q.exists())
            self.assertFalse(old_a.exists())

    def test_ac7_cjk_unigrams_wal_summary_sessionstart_multiturn_and_card_cues(self) -> None:
        # Mixed CN/EN query emits zero u_* stop-char tokens
        q_toks = tokenizer.tokenize_dual("在 hooks.json 里修改 pre_invocation 配置", for_index=False)
        self.assertFalse(any(t.startswith("u_") for t in q_toks), f"Unexpected u_* tokens: {q_toks}")
        # Technical CN bigrams stay high-weight (>= 1.8)
        tech_toks = tokenizer.tokenize_dual("向量 对象 前端 后端 内存", for_index=False)
        for bg in ("向量", "对象", "前端", "后端", "内存"):
            self.assertGreaterEqual(tech_toks.get(bg, 0.0), 1.8, f"Bigram {bg} weight dropped: {tech_toks}")

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)

            # _build_episode_text_and_tokens prefers plan_why and strips /boost prefix
            ctx = git_ctx.resolve_workspace(repo_dir, repo_dir)
            assert ctx is not None
            _, dbp = ops.resolve_project_for_op(data_dir, workspace_path=repo_dir, create=True)
            con = db_mod.open_proj_rw(dbp)
            now = int(time.time())
            try:
                con.execute("BEGIN IMMEDIATE;")
                con.execute(
                    "INSERT INTO wal_events(project_id, conversation_id, scope_branch, event_type, tool_name, target_paths, payload_json, processed_state, created_at) VALUES (?, 'c1', 'main', 'user_why', 'edit_file', '[]', ?, 'pending', ?)",
                    (ctx.project_id, json.dumps({"why": "/boost Fix cache race"}), now),
                )
                con.execute(
                    "INSERT INTO wal_events(project_id, conversation_id, scope_branch, event_type, tool_name, target_paths, payload_json, processed_state, created_at) VALUES (?, 'c1', 'main', 'plan_why', 'exit_plan_mode', '[]', ?, 'pending', ?)",
                    (ctx.project_id, json.dumps({"why": "Use optimistic lock", "summary": "Add updated_at guard"}), now + 1),
                )
                rows = con.execute("SELECT * FROM wal_events ORDER BY id ASC").fetchall()
                summ = db_mod._build_episode_text_and_tokens(ctx.project_id, rows)[1]
                con.execute("COMMIT;")
            finally:
                con.close()
            self.assertIn("Use optimistic lock", summ)
            self.assertNotIn("/boost", summ)

            # SessionStart with [session-snapshot] transcript does NOT misclassify main session as subagent
            tx_path = Path(tmp, "tx.jsonl")
            tx_path.write_text(
                json.dumps({"role": "user", "content": "[session-snapshot] workspace state"}) + "\n",
                encoding="utf-8",
            )
            is_gc, _is_gate, is_sub = hook_recall._classify_isolation(
                {"conversationId": "c-ss", "transcriptPath": str(tx_path), "lastUserInput": ""},
                is_session_start=True,
            )
            self.assertFalse(is_gc)
            self.assertFalse(is_sub)

            # Recall cards show [DRIFT-WARN:...] and [summary-only]
            cards = hook_recall._format_recall_cards(
                [
                    {
                        "id": "M-1",
                        "kind": "gotcha",
                        "scope_branch": "*",
                        "title": "Drifted empty",
                        "summary": "Only summary",
                        "updated_at": now,
                        "drift_status": "file_modified",
                        "has_body": False,
                    }
                ],
                [],
                600,
                scrub.escape_card_field,
            )
            self.assertIn("[DRIFT-WARN:file_modified]", cards[0])
            self.assertIn("[summary-only]", cards[0])

            # Multi-turn early-return updates user_why
            chash = hashlib.sha256(b"conv-mt-why").hexdigest()[:16]
            ops.record_memory(data_dir, repo_dir, kind="gotcha", title="Topic A", summary="Alpha rule")
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                hook_recall._handle_pre_invocation(
                    {"conversationId": "conv-mt-why", "invocationNum": 0, "lastUserInput": "First prompt Topic A", "workspacePaths": [repo_dir]},
                    data_dir,
                )
            with mock.patch("sys.stdout", io.StringIO()):
                hook_recall._handle_pre_invocation(
                    {"conversationId": "conv-mt-why", "invocationNum": 1, "lastUserInput": "Second prompt during cooldown", "workspacePaths": [repo_dir]},
                    data_dir,
                )
            reg = db_mod.open_registry_ro(data_dir)
            assert reg is not None
            try:
                srow = reg.execute("SELECT user_why, user_why_flushed FROM session_seen WHERE conv_hash = ?", (chash,)).fetchone()
            finally:
                reg.close()
            self.assertEqual(srow["user_why"], "Second prompt during cooldown")
            self.assertEqual(srow["user_why_flushed"], 0)

    def test_ac8_fast_shell_paths_and_semantic_invalid_response_cb(self) -> None:
        # Use a real executable spy for AG_MEMORY_PYTHON to strictly prove zero Python fallback
        with tempfile.TemporaryDirectory() as tmp:
            spy_marker = Path(tmp, "py_called.marker")
            spy_py = Path(tmp, "spy_python.sh")
            spy_py.write_text(f"#!/bin/sh\necho CALLED > '{spy_marker}'\nprintf '{{}}\\n'\n", encoding="utf-8")
            os.chmod(spy_py, 0o755)
            env_no_py = {**os.environ, "AG_MEMORY_PYTHON": str(spy_py)}
            p_post = subprocess.run(
                ["/bin/sh", os.path.join(_BIN_DIR, "post_tool_use_fast.sh")],
                input=json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": "git status"}}, "toolResult": "ok"}),
                text=True,
                capture_output=True,
                env=env_no_py,
                timeout=3,
                check=False,
            )
            self.assertEqual(p_post.returncode, 0)
            self.assertEqual(p_post.stdout.strip(), "{}")
            self.assertFalse(spy_marker.exists(), "post_tool_use_fast.sh unexpectedly invoked Python")

            # pre_invocation_fast.sh handles multiline lastUserInput & XDG_DATA_HOME precedence in pure shell
            xdg = os.path.join(tmp, "xdg")
            locks_dir = os.path.join(xdg, "ag-memory", "locks")
            os.makedirs(locks_dir, exist_ok=True)
            Path(xdg, "ag-memory", "registry.db").write_bytes(b"")
            conv_id = "conv-fast-ml"
            prompt = "line one\nline two\twith tab"
            chash = hashlib.sha256(conv_id.encode("utf-8")).hexdigest()[:16]
            qhash = hashlib.sha256(prompt.strip().encode("utf-8")).hexdigest()[:24]
            Path(locks_dir, f"qhash_{chash}").write_text(qhash + "\n", encoding="utf-8")

            env_xdg = {
                **env_no_py,
                "AG_MEMORY_DIR": "",
                "XDG_DATA_HOME": xdg,
                "PLUGIN_DATA": os.path.join(tmp, "plugin_data"),
            }
            p_pre = subprocess.run(
                ["/bin/sh", os.path.join(_BIN_DIR, "pre_invocation_fast.sh")],
                input=json.dumps({"conversationId": conv_id, "invocationNum": 2, "lastUserInput": prompt}),
                text=True,
                capture_output=True,
                env=env_xdg,
                timeout=3,
                check=False,
            )
            self.assertEqual(p_pre.returncode, 0)
            self.assertEqual(p_pre.stdout.strip(), "{}")
            self.assertFalse(spy_marker.exists(), "pre_invocation_fast.sh unexpectedly invoked Python")

            # Semantic HTTP 200 invalid JSON trips CB and query_cache deduplicates calls
            class _BadResp:
                def read(self, _n: int = -1) -> bytes:
                    return b'{"not_embedding": []}'

                def __enter__(self):
                    return self

                def __exit__(self, *_a):
                    return False

            call_count = {"n": 0}

            def _fake_open(self_opener, req, timeout=None):
                call_count["n"] += 1
                return _BadResp()

            sem_cfg = {
                "enabled": True,
                "provider": "ollama",
                "endpoint": "http://127.0.0.1:11434/api/embed",
                "model": "cb-invalid-test",
                "allow_remote": False,
                "timeout_ms": 200,
            }
            semantic._CB_STATE.clear()
            with mock.patch("urllib.request.OpenerDirector.open", _fake_open):
                for _ in range(5):
                    semantic.fetch_embedding("probe text", sem_cfg, data_dir=os.path.join(tmp, "cb_data"))
            self.assertLessEqual(call_count["n"], semantic._CB_FAIL_THRESHOLD)

    def test_ac9_hook_tty_and_stalled_pipe_hardening(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            spy_marker = Path(tmp, "py_called.marker")
            spy_py = Path(tmp, "spy_python.sh")
            spy_py.write_text(f"#!/bin/sh\necho CALLED > '{spy_marker}'\nprintf '{{}}\\n'\n", encoding="utf-8")
            os.chmod(spy_py, 0o755)
            env_spy = {**os.environ, "AG_MEMORY_PYTHON": str(spy_py), "AG_MEMORY_DIR": os.path.join(tmp, "data")}

            # 1. PTY stdin guard: all 6 invocations fail open in <1.5s with TTY stderr hint and zero spy Python spawn
            tty_cases = [
                (["/bin/sh", os.path.join(_BIN_DIR, "pre_invocation_fast.sh")], "{}", True),
                (["/bin/sh", os.path.join(_BIN_DIR, "post_tool_use_fast.sh")], "{}", True),
                (["/bin/sh", os.path.join(_BIN_DIR, "run_hook.sh"), "session-start"], "{}", True),
                (["/bin/sh", os.path.join(_BIN_DIR, "run_hook.sh"), "stop"], '{"decision":"allow"}', True),
                ([sys.executable, "-B", os.path.join(_BIN_DIR, "ag_memory_hook.py"), "pre-invocation"], "{}", False),
                ([sys.executable, "-B", os.path.join(_BIN_DIR, "ag_memory_hook.py"), "stop"], '{"decision":"allow"}', False),
            ]
            for cmd, expected_out, check_no_spy in tty_cases:
                master_fd, slave_fd = pty.openpty()
                t0 = time.monotonic()
                proc = None
                try:
                    proc = subprocess.Popen(
                        cmd,
                        stdin=slave_fd,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        env=env_spy if check_no_spy else {**os.environ, "AG_MEMORY_DIR": os.path.join(tmp, "data")},
                    )
                    os.close(slave_fd)
                    slave_fd = -1
                    out, err = proc.communicate(timeout=1.5)
                    elapsed = time.monotonic() - t0
                finally:
                    if slave_fd >= 0:
                        os.close(slave_fd)
                    if proc is not None and proc.poll() is None:
                        proc.kill()
                        proc.wait()
                    os.close(master_fd)
                self.assertEqual(proc.returncode, 0, msg=f"cmd={cmd} err={err}")
                self.assertEqual(out.strip(), expected_out, msg=f"cmd={cmd}")
                self.assertIn("TTY", err, msg=f"cmd={cmd} err={err}")
                self.assertLess(elapsed, 1.5, msg=f"cmd={cmd} elapsed={elapsed:.3f}s")
            self.assertFalse(spy_marker.exists(), "Shell hook spawned Python on TTY stdin")

            # 2. Stalled non-TTY pipe guard: run concurrently, all 5 fail open cleanly within 4.0s
            pipe_cases = [
                (["/bin/sh", os.path.join(_BIN_DIR, "pre_invocation_fast.sh")], "{}", True),
                (["/bin/sh", os.path.join(_BIN_DIR, "post_tool_use_fast.sh")], "{}", True),
                (["/bin/sh", os.path.join(_BIN_DIR, "run_hook.sh"), "session-start"], "{}", True),
                (["/bin/sh", os.path.join(_BIN_DIR, "run_hook.sh"), "stop"], '{"decision":"allow"}', True),
                ([sys.executable, "-B", os.path.join(_BIN_DIR, "ag_memory_hook.py"), "stop"], '{"decision":"allow"}', False),
            ]
            t0 = time.monotonic()
            procs: list[tuple[list[str], str, subprocess.Popen[str], int]] = []
            try:
                for cmd, expected_out, check_no_spy in pipe_cases:
                    r_fd, w_fd = os.pipe()
                    proc = subprocess.Popen(
                        cmd,
                        stdin=r_fd,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        env=env_spy if check_no_spy else {**os.environ, "AG_MEMORY_DIR": os.path.join(tmp, "data")},
                    )
                    os.close(r_fd)
                    procs.append((cmd, expected_out, proc, w_fd))

                for cmd, expected_out, proc, _w_fd in procs:
                    rem = max(0.1, 4.0 - (time.monotonic() - t0))
                    out, err = proc.communicate(timeout=rem)
                    self.assertEqual(proc.returncode, 0, msg=f"cmd={cmd} err={err}")
                    self.assertEqual(out.strip(), expected_out, msg=f"cmd={cmd}")
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 4.0, msg=f"stalled pipe batch elapsed={elapsed:.3f}s")
            finally:
                for _cmd, _expected_out, proc, w_fd in procs:
                    try:
                        if proc.poll() is None:
                            proc.kill()
                            proc.wait()
                    finally:
                        os.close(w_fd)
            self.assertFalse(spy_marker.exists(), "Shell hook spawned Python on stalled non-TTY pipe")

            # 3. Normal regression: /dev/null and valid piped JSON for run_hook.sh
            env_real = {**os.environ, "AG_MEMORY_DIR": os.path.join(tmp, "data")}
            for mode, expected_out in (("session-start", "{}"), ("stop", '{"decision":"allow"}')):
                with open(os.devnull, "r", encoding="utf-8") as devnull:
                    p_null = subprocess.run(
                        ["/bin/sh", os.path.join(_BIN_DIR, "run_hook.sh"), mode],
                        stdin=devnull,
                        text=True,
                        capture_output=True,
                        env=env_real,
                        timeout=3,
                        check=False,
                    )
                self.assertEqual(p_null.returncode, 0, msg=f"mode={mode} err={p_null.stderr}")
                self.assertEqual(p_null.stdout.strip(), expected_out, msg=f"mode={mode}")

                p_json = subprocess.run(
                    ["/bin/sh", os.path.join(_BIN_DIR, "run_hook.sh"), mode],
                    input=json.dumps({"conversationId": "conv-reg", "trajectorySource": "AGENT_API"}),
                    text=True,
                    capture_output=True,
                    env=env_real,
                    timeout=3,
                    check=False,
                )
                self.assertEqual(p_json.returncode, 0, msg=f"mode={mode} err={p_json.stderr}")
                self.assertEqual(p_json.stdout.strip(), expected_out, msg=f"mode={mode}")


if __name__ == "__main__":
    unittest.main()
