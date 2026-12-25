"""Tests for v3.0 recall precision/recall gates, 2+1 slot allocation, PreInvocation latency, and dampening."""

from __future__ import annotations

import glob
import json
import os
import shutil
import statistics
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
    open_registry_ro,
    recompute_wal_episode,
)
from ag_memory.migrations import migrate_all
from ag_memory.recall import search_memories

_LIVE_DATA_DIR = os.path.expanduser("~/.local/share/ag-memory")

_POSITIVE_QUERIES = (
    "Boot 2.7 circular dependency",
    "scan package systemPath",
    "office-suite doc-tools",
    "SQL console",
)

_NEGATIVE_QUERIES = (
    "我把vscode Language Support for Java(TM) by Red Hat 插件升级到了最新版本，然后报错：ConfigError: The project is not",
    "换小号去抢卡？这个权益不是只有主号才能使用的么？",
    "那就先把代码提交了",
)


def _copy_sqlite_with_sidecars(src_db: str, dst_db: str) -> None:
    os.makedirs(os.path.dirname(dst_db), mode=0o700, exist_ok=True)
    shutil.copy2(src_db, dst_db)
    for suffix in ("-wal", "-shm"):
        sidecar = src_db + suffix
        if os.path.isfile(sidecar):
            shutil.copy2(sidecar, dst_db + suffix)


def _clone_and_migrate_live(tmp_root: str) -> list[tuple[str, str, str, str]]:
    os.makedirs(os.path.join(tmp_root, "projects"), mode=0o700, exist_ok=True)
    _copy_sqlite_with_sidecars(
        os.path.join(_LIVE_DATA_DIR, "registry.db"),
        os.path.join(tmp_root, "registry.db"),
    )
    for src_p in sorted(glob.glob(os.path.join(_LIVE_DATA_DIR, "projects", "*.db"))):
        _copy_sqlite_with_sidecars(src_p, os.path.join(tmp_root, "projects", os.path.basename(src_p)))
    migrate_all(tmp_root)

    projects: list[tuple[str, str, str, str]] = []
    rcon = open_registry_ro(tmp_root)
    assert rcon is not None
    try:
        for row in rcon.execute("SELECT project_id, root_path, default_branch FROM projects").fetchall():
            pid = str(row["project_id"])
            dbp = find_project_db_by_id(tmp_root, pid)
            if dbp and os.path.isfile(dbp):
                projects.append((pid, str(row["root_path"]), str(row["default_branch"]), dbp))
    finally:
        rcon.close()
    return projects


def _init_git_repo(repo_dir: str) -> None:
    os.makedirs(os.path.join(repo_dir, "src"), exist_ok=True)
    with open(os.path.join(repo_dir, "src", "lock.py"), "w", encoding="utf-8") as fh:
        fh.write("def acquire_lock():\n    return True\n")
    subprocess.run(["git", "init", "-b", "main", repo_dir], check=True, capture_output=True)
    subprocess.run(["git", "-C", repo_dir, "config", "user.email", "test@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", repo_dir, "config", "user.name", "Test"], check=True, capture_output=True)
    subprocess.run(["git", "-C", repo_dir, "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", repo_dir, "commit", "-m", "init"], check=True, capture_output=True)


class TestRecallPrecision(unittest.TestCase):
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
    def test_live_positive_and_negative_queries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projects = _clone_and_migrate_live(tmp)
            self.assertTrue(projects, "Expected at least one project in cloned live DBs")

            for pos_q in _POSITIVE_QUERIES:
                best_hit = None
                for pid, _root, def_br, dbp in projects:
                    con = open_proj_ro(dbp)
                    if con is None:
                        continue
                    try:
                        hits = search_memories(
                            con,
                            pid,
                            cur_branch=def_br,
                            default_branch=def_br,
                            query=pos_q,
                            include_cross_branch=True,
                            limit=5,
                        )
                    finally:
                        con.close()
                    for h in hits:
                        if best_hit is None or h["score"] > best_hit["score"]:
                            best_hit = h
                self.assertIsNotNone(best_hit, f"No hit found for positive query: {pos_q}")
                assert best_hit is not None
                self.assertGreaterEqual(best_hit["cov_star"], 0.30, f"cov_star too low for {pos_q}: {best_hit}")
                self.assertGreaterEqual(best_hit["score"], 0.28, f"score too low for {pos_q}: {best_hit}")

            for neg_q in _NEGATIVE_QUERIES:
                for pid, _root, def_br, dbp in projects:
                    con = open_proj_ro(dbp)
                    if con is None:
                        continue
                    try:
                        hits = search_memories(
                            con,
                            pid,
                            cur_branch=def_br,
                            default_branch=def_br,
                            query=neg_q,
                            include_cross_branch=True,
                            limit=5,
                        )
                    finally:
                        con.close()
                    qualifying = [h for h in hits if h["cov_star"] >= 0.30 and h["score"] >= 0.28]
                    self.assertEqual(
                        qualifying,
                        [],
                        f"Negative query falsely passed threshold ({neg_q}): {qualifying}",
                    )

    def test_slot_allocation_2_formal_plus_1_staging_within_880_chars(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)
            from ag_memory.config import set_config_value

            set_config_value(data_dir, "recall.reserve_staging_slot", "true")

            for idx in range(3):
                ops.record_memory(
                    data_dir=data_dir,
                    workspace_path=repo_dir,
                    kind="gotcha",
                    title=f"Redis distributed lock retry backoff gotcha #{idx + 1}",
                    summary=f"Redis distributed lock retry requires jittered exponential backoff #{idx + 1}",
                    why_context="Prevent thundering herd on redis lock expiry",
                    paths=["src/lock.py"],
                    symbols=["acquire_lock"],
                    tags=["redis", "distributed", "lock", "retry"],
                )

            ctx, dbp = ops.resolve_project_for_op(data_dir, workspace_path=repo_dir, create=False)
            con = open_proj_rw(dbp)
            now = int(time.time())
            try:
                con.execute("BEGIN IMMEDIATE;")
                con.execute(
                    """
                    INSERT INTO wal_events(project_id, conversation_id, scope_branch, event_type, tool_name, target_paths, payload_json, processed_state, created_at)
                    VALUES (?, 'conv-stg-slot', ?, 'user_why', 'edit_file', '["src/lock.py"]', ?, 'pending', ?)
                    """,
                    (
                        ctx.project_id,
                        ctx.branch,
                        json.dumps({"why": "Tuning redis distributed lock retry jitter"}),
                        now,
                    ),
                )
                recompute_wal_episode(con, ctx.project_id, "conv-stg-slot", bump_edit_seq=True)
                con.execute("COMMIT;")
            finally:
                con.close()

            env = dict(os.environ)
            env["AG_MEMORY_DIR"] = data_dir
            env["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = "1"
            payload = json.dumps(
                {
                    "conversationId": "conv-recall-slots",
                    "invocationNum": 0,
                    "lastUserInput": "Fix redis distributed lock retry issue",
                    "workspacePaths": [repo_dir],
                }
            )
            proc = subprocess.run(
                [sys.executable, "-B", os.path.join(_BIN_DIR, "ag_memory_hook.py"), "pre-invocation"],
                input=payload,
                text=True,
                capture_output=True,
                env=env,
                timeout=5,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = json.loads(proc.stdout.strip())
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertLessEqual(len(msg), 880)
            card_lines = [ln for ln in msg.splitlines() if ln.startswith("- [")]
            formal_lines = [ln for ln in card_lines if ln.startswith("- [M-")]
            staging_lines = [ln for ln in card_lines if ln.startswith("- [WAL-")]
            self.assertEqual(len(formal_lines), 2, f"Expected 2 formal cards, got: {card_lines}")
            self.assertEqual(len(staging_lines), 1, f"Expected 1 staging card, got: {card_lines}")

    @unittest.skipUnless(
        os.path.isdir(_LIVE_DATA_DIR) and os.path.isfile(os.path.join(_LIVE_DATA_DIR, "registry.db")),
        "Live ~/.local/share/ag-memory directory not present",
    )
    def test_pre_invocation_median_latency_under_250ms(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projects = _clone_and_migrate_live(tmp)
            self.assertTrue(projects)
            # Pick a cloned project's root_path (or fallback synthetic dir if original root doesn't exist)
            target_ws = next((root for _pid, root, _br, _dbp in projects if os.path.isdir(root)), str(_REPO_ROOT))
            env = dict(os.environ)
            env["AG_MEMORY_DIR"] = tmp
            env["AG_MEMORY_ALLOW_TMP_WORKSPACE"] = "1"

            latencies_ms: list[float] = []
            for idx in range(5):
                payload = json.dumps(
                    {
                        "conversationId": f"conv-bench-{idx}",
                        "invocationNum": 0,
                        "lastUserInput": "Check Boot 2.7 circular dependency and SQL console rules",
                        "workspacePaths": [target_ws],
                    }
                )
                t0 = time.perf_counter()
                proc = subprocess.run(
                    [sys.executable, "-B", os.path.join(_BIN_DIR, "ag_memory_hook.py"), "pre-invocation"],
                    input=payload,
                    text=True,
                    capture_output=True,
                    env=env,
                    timeout=5,
                    check=False,
                )
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                self.assertEqual(proc.returncode, 0, proc.stderr)
                latencies_ms.append(elapsed_ms)

            med = statistics.median(latencies_ms)
            self.assertLess(med, 250.0, f"Median PreInvocation latency too high: {med:.1f}ms ({latencies_ms})")

    def test_ignored_surface_dampening_skips_pinned_and_dampens_unhit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            repo_dir = os.path.join(tmp, "repo")
            _init_git_repo(repo_dir)

            r_pin = ops.record_memory(
                data_dir=data_dir,
                workspace_path=repo_dir,
                kind="decision",
                title="Kafka idempotent producer config baseline",
                summary="Kafka idempotent producer config requires acks=all and retries",
                why_context="Prevent duplicate writes",
                paths=["src/lock.py"],
                tags=["kafka", "idempotent", "producer"],
            )
            r_damp = ops.record_memory(
                data_dir=data_dir,
                workspace_path=repo_dir,
                kind="gotcha",
                title="Kafka idempotent producer config variant B",
                summary="Kafka idempotent producer config requires acks=all and retries",
                why_context="Prevent duplicate writes variant B",
                paths=["src/lock.py"],
                tags=["kafka", "idempotent", "producer"],
            )
            r_fresh = ops.record_memory(
                data_dir=data_dir,
                workspace_path=repo_dir,
                kind="convention",
                title="Kafka idempotent producer config variant C",
                summary="Kafka idempotent producer config requires acks=all and retries",
                why_context="Prevent duplicate writes variant C",
                paths=["src/lock.py"],
                tags=["kafka", "idempotent", "producer"],
            )

            ctx, dbp = ops.resolve_project_for_op(data_dir, workspace_path=repo_dir, create=False)
            ops.set_pin_state(data_dir, repo_dir, str(r_pin["id"]), True)

            con_ro0 = open_proj_ro(dbp)
            assert con_ro0 is not None
            try:
                base_hits = {
                    h["id"]: h["score"]
                    for h in search_memories(
                        con_ro0,
                        ctx.project_id,
                        cur_branch=ctx.branch,
                        default_branch=ctx.default_branch,
                        query="Kafka idempotent producer config",
                        limit=5,
                        dampen_min_surfaced=8,
                        dampen_factor=0.90,
                    )
                }
            finally:
                con_ro0.close()

            con = open_proj_rw(dbp)
            now = int(time.time())
            try:
                con.execute("BEGIN IMMEDIATE;")
                con.execute(
                    """
                    INSERT INTO memory_hits(memory_id, hit_count, last_hit_at, surfaced_count, last_surfaced_at)
                    VALUES (?, 0, 0, 10, ?), (?, 0, 0, 8, ?)
                    ON CONFLICT(memory_id) DO UPDATE SET
                        hit_count = excluded.hit_count,
                        surfaced_count = excluded.surfaced_count,
                        last_surfaced_at = excluded.last_surfaced_at
                    """,
                    (str(r_pin["id"]), now, str(r_damp["id"]), now),
                )
                con.execute("COMMIT;")
            finally:
                con.close()

            con_ro = open_proj_ro(dbp)
            assert con_ro is not None
            try:
                hits = search_memories(
                    con_ro,
                    ctx.project_id,
                    cur_branch=ctx.branch,
                    default_branch=ctx.default_branch,
                    query="Kafka idempotent producer config",
                    limit=5,
                    dampen_min_surfaced=8,
                    dampen_factor=0.90,
                )
            finally:
                con_ro.close()

            by_id = {h["id"]: h for h in hits}
            self.assertIn(r_pin["id"], by_id)
            self.assertIn(r_damp["id"], by_id)
            self.assertIn(r_fresh["id"], by_id)
            self.assertLess(by_id[r_damp["id"]]["score"], base_hits[r_damp["id"]])
            self.assertEqual(by_id[r_pin["id"]]["score"], base_hits[r_pin["id"]])
            self.assertEqual(by_id[r_fresh["id"]]["score"], base_hits[r_fresh["id"]])


if __name__ == "__main__":
    unittest.main()
