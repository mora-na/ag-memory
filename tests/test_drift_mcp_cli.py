"""Tests for drift repo fallback, tier0_sweep timeout resilience, MCP initialize/SIGTERM flush, CLI subcommands, and ops facade parity."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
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

from ag_memory import drift, git_ctx, ops
from ag_memory.db import open_proj_ro


def _init_git_repo(repo_dir: str) -> None:
    os.makedirs(os.path.join(repo_dir, "src"), exist_ok=True)
    with open(os.path.join(repo_dir, "src", "a.py"), "w", encoding="utf-8") as fh:
        fh.write("def primary_fn():\n    return 1\n")
    with open(os.path.join(repo_dir, "src", "b.py"), "w", encoding="utf-8") as fh:
        fh.write("def CrossFileHelperSymbol():\n    return 2\n")
    subprocess.run(["git", "init", "-b", "main", repo_dir], check=True, capture_output=True)
    subprocess.run(["git", "-C", repo_dir, "config", "user.email", "test@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", repo_dir, "config", "user.name", "Test"], check=True, capture_output=True)
    subprocess.run(["git", "-C", repo_dir, "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", repo_dir, "commit", "-m", "init"], check=True, capture_output=True)


def _run_cli(data_dir: str, *cli_args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["AG_MEMORY_DIR"] = data_dir
    env["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = "1"
    return subprocess.run(
        [sys.executable, "-B", os.path.join(_BIN_DIR, "ag_memory_cli.py"), "--data-dir", data_dir, *cli_args],
        text=True,
        capture_output=True,
        env=env,
        timeout=10,
        check=False,
    )


class TestDriftMcpCli(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_allow_tmp = os.environ.get("AG_MEMORY_ALLOW_TMP_WORKSPACE")
        os.environ["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = "1"

    def tearDown(self) -> None:
        if self._orig_allow_tmp is None:
            os.environ.pop("AG_MEMORY_ALLOW_TMP_WORKSPACE", None)
        else:
            os.environ["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = self._orig_allow_tmp

    def test_check_memory_drift_allow_repo_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)

            # Symbol lives in src/b.py while cited path is only src/a.py
            strict_res = drift.check_memory_drift(
                repo_dir,
                False,
                ["src/a.py"],
                ["CrossFileHelperSymbol"],
                None,
                allow_repo_fallback=False,
            )
            self.assertEqual(strict_res, "symbol_missing")

            fallback_res = drift.check_memory_drift(
                repo_dir,
                False,
                ["src/a.py"],
                ["CrossFileHelperSymbol"],
                None,
                allow_repo_fallback=True,
            )
            self.assertEqual(fallback_res, "ok")

    def test_tier0_sweep_survives_single_git_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            ops.record_memory(
                data_dir=data_dir,
                workspace_path=repo_dir,
                kind="decision",
                title="Timeout resilience test memory",
                summary="Ensure tier0_sweep handles git timeouts gracefully",
                why_context="Avoid failing full sweep on one slow git diff",
                paths=["src/a.py"],
                symbols=["primary_fn"],
            )

            orig_run_git_ro = git_ctx.run_git_ro
            call_count = {"n": 0}

            def _flaky_git(root_path: str, args: list[str], timeout: float = 1.5):
                call_count["n"] += 1
                if args and args[0] == "diff" and call_count["n"] % 2 == 1:
                    raise subprocess.TimeoutExpired(cmd=["git", *args], timeout=timeout)
                return orig_run_git_ro(root_path, args, timeout=timeout)

            with mock.patch("ag_memory.drift.run_git_ro", side_effect=_flaky_git):
                res = ops.tier0_sweep(data_dir, repo_dir, force=True)
            self.assertIn("checked", res)
            self.assertGreaterEqual(res["skipped_timeout"], 1)

    def test_mcp_initialize_and_sigterm_flushes_hit_buffer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            rec = ops.record_memory(
                data_dir=data_dir,
                workspace_path=repo_dir,
                kind="decision",
                title="MCP SIGTERM HitBuffer flush test",
                summary="Verify HIT_BUFFER flushes on SIGTERM wakeup",
                why_context="Prevent lost hit_count metrics on server shutdown",
                paths=["src/a.py"],
                symbols=["primary_fn"],
            )
            mem_id = str(rec["id"])

            env = dict(os.environ)
            env["AG_MEMORY_DIR"] = data_dir
            env["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = "1"
            env["PYTHONUNBUFFERED"] = "1"

            with subprocess.Popen(
                [sys.executable, "-u", "-B", os.path.join(_BIN_DIR, "ag_memory_mcp.py")],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            ) as proc:
                try:
                    assert proc.stdin is not None and proc.stdout is not None
                    init_req = {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {"protocolVersion": "2025-06-18", "clientInfo": {"name": "unittest", "version": "1.0"}},
                    }
                    proc.stdin.write(json.dumps(init_req) + "\n")
                    proc.stdin.flush()
                    init_resp = json.loads(proc.stdout.readline())
                    self.assertEqual(init_resp["result"]["serverInfo"]["version"], "5.0.0")
                    self.assertTrue(str(init_resp["result"].get("instructions") or "").strip())

                    get_req = {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "get", "arguments": {"workspace_path": repo_dir, "ids": [mem_id]}},
                    }
                    proc.stdin.write(json.dumps(get_req) + "\n")
                    proc.stdin.flush()
                    get_resp = json.loads(proc.stdout.readline())
                    self.assertFalse(get_resp["result"].get("isError", False))

                    t0 = time.monotonic()
                    proc.terminate()
                    rc = proc.wait(timeout=2.0)
                    self.assertLess(time.monotonic() - t0, 2.0)
                    self.assertEqual(rc, 0)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=2.0)

            _ctx, dbp = ops.resolve_project_for_op(data_dir, workspace_path=repo_dir, create=False)
            con = open_proj_ro(dbp)
            assert con is not None
            try:
                row = con.execute("SELECT hit_count FROM memory_hits WHERE memory_id = ?", (mem_id,)).fetchone()
                self.assertIsNotNone(row)
                self.assertGreaterEqual(int(row["hit_count"]), 1)
            finally:
                con.close()

    def test_cli_v3_subcommands_exit_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            rec = ops.record_memory(
                data_dir=data_dir,
                workspace_path=repo_dir,
                kind="gotcha",
                title="CLI subcommand verification memory",
                summary="Verify CLI search, get, pin, export, import, migrate, config, doctor",
                why_context="End-to-end CLI smoke coverage",
                paths=["src/a.py"],
                symbols=["primary_fn"],
                tags=["cli", "smoke"],
            )
            mem_id = str(rec["id"])
            export_file = os.path.join(tmp, "export.json")

            commands: list[tuple[str, ...]] = [
                ("doctor",),
                ("config", "show"),
                ("config", "set", "gc.watermark_count", "30"),
                ("config", "reset"),
                ("search", "--workspace", repo_dir, "--query", "CLI subcommand verification"),
                ("get", "--workspace", repo_dir, mem_id),
                ("conflicts", "--workspace", repo_dir),
                ("migrate", "--dry-run"),
                ("pin", "--workspace", repo_dir, mem_id),
                ("unpin", "--workspace", repo_dir, mem_id),
            ]
            for cmd in commands:
                p = _run_cli(data_dir, *cmd)
                self.assertEqual(p.returncode, 0, f"CLI {cmd} failed: stdout={p.stdout} stderr={p.stderr}")

            p_exp = _run_cli(data_dir, "export", "--workspace", repo_dir, "--out", export_file)
            self.assertEqual(p_exp.returncode, 0, f"CLI export failed: {p_exp.stderr}")
            self.assertTrue(os.path.isfile(export_file))

            p_imp = _run_cli(data_dir, "import", "--workspace", repo_dir, "--in", export_file)
            self.assertEqual(p_imp.returncode, 0, f"CLI import failed: {p_imp.stderr}")

    def test_install_sidecar_binds_python_bin_and_gate_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plugin_copy = os.path.join(tmp, "plugin")
            data_dir = os.path.join(tmp, "data")
            sidecar_path = os.path.join(tmp, "sidecar.json")
            for sub in ("bin", "lib", "templates"):
                shutil.copytree(_REPO_ROOT / sub, os.path.join(plugin_copy, sub))
            shutil.copy2(_REPO_ROOT / "plugin.json", os.path.join(plugin_copy, "plugin.json"))

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    os.path.join(plugin_copy, "bin", "install.py"),
                    "--plugin-dir",
                    plugin_copy,
                    "--data-dir",
                    data_dir,
                    "--install-sidecar",
                    "--sidecar-path",
                    sidecar_path,
                    "--python",
                    sys.executable,
                    "--agentapi",
                    "/usr/bin/true",
                ],
                text=True,
                capture_output=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"install.py failed: stdout={proc.stdout} stderr={proc.stderr}")

            with open(sidecar_path, "r", encoding="utf-8") as fh:
                sc = json.load(fh)
            args = sc["args"]
            self.assertEqual(args[1], sys.executable)
            self.assertEqual(args[2], "-B")
            self.assertTrue(str(args[3]).endswith("ag_memory_gc_gate.py"))
            self.assertEqual(args[4], "--data-dir")
            self.assertEqual(args[5], os.path.realpath(data_dir))
            self.assertTrue(str(args[0]).startswith("CRON_TZ="))
            self.assertIn("read_only_paths", sc["sandbox"])

            src_sha = hashlib.sha256(Path(plugin_copy, "bin", "ag_memory_gc_gate.py").read_bytes()).hexdigest()
            dst_sha = hashlib.sha256(Path(data_dir, "bin", "ag_memory_gc_gate.py").read_bytes()).hexdigest()
            self.assertEqual(src_sha, dst_sha)

    def test_ops_facade_import_parity(self) -> None:
        expected_symbols = (
            "normalize_scope_branch",
            "resolve_project_for_op",
            "record_memory",
            "tier0_sweep",
            "reclaim_expired_leases",
            "prepare_batch",
            "commit_batch",
            "resolve_conflict",
            "list_open_conflicts_with_slices",
            "normalize_default_branch_scopes",
            "gc_prune",
            "get_status",
            "get_memories_and_wal",
            "set_pin_state",
            "archive_memory",
            "export_memories",
            "import_memories",
        )
        for name in expected_symbols:
            attr = getattr(ops, name, None)
            self.assertTrue(callable(attr), f"ops.{name} missing or not callable")
        # Private _ helpers must no longer be re-exported from ops facade (v4)
        self.assertFalse(hasattr(ops, "_reclaim_expired_leases"))
        self.assertFalse(any(name.startswith("_") for name in ops.__all__))


if __name__ == "__main__":
    unittest.main()
