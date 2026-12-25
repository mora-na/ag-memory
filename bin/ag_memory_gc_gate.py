#!/usr/bin/env python3
"""Zero-token gate, flock guard, async-safe backoff cooldown, dual-watermark trigger, lease healing, prune & backup."""

from __future__ import annotations

import errno
import fcntl
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True


def _ensure_fallback_path() -> None:
    cur = os.environ.get("PATH", "")
    parts = [p for p in cur.split(os.pathsep) if p]
    for fb in ("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", os.path.expanduser("~/.local/bin")):
        if fb and fb not in parts:
            if fb == "/opt/homebrew/bin":
                parts.insert(0, fb)
            else:
                parts.append(fb)
    os.environ["PATH"] = os.pathsep.join(parts)


def _parse_leading_data_dir(argv: list[str]) -> tuple[str | None, list[str]]:
    """Strip ONLY leading --data-dir <path> / --data-dir=<path> so child agentapi flags stay untouched."""
    if not argv:
        return None, []
    if argv[0] == "--data-dir" and len(argv) >= 2:
        return argv[1], argv[2:]
    if argv[0].startswith("--data-dir="):
        return argv[0].split("=", 1)[1], argv[1:]
    return None, list(argv)


def _sibling_data_dir() -> str | None:
    cand = Path(__file__).resolve().parent.parent
    if (cand / "config.json").is_file() or (cand / "registry.db").is_file():
        return str(cand)
    return None


def _bootstrap_lib_path() -> None:
    """Resolve plugin lib directory; prefer --data-dir / sibling ../config.json first for PLUGIN_DATA installs."""
    lib_candidates: list[str] = []
    cli_data_dir, _ = _parse_leading_data_dir(sys.argv[1:])

    def _read_lib_from_cfg(cfg_path: str) -> None:
        if not cfg_path or not os.path.isfile(cfg_path):
            return
        try:
            with open(cfg_path, "r", encoding="utf-8") as fh:
                obj = json.load(fh)
            if isinstance(obj, dict) and isinstance(obj.get("plugin_lib_dir"), str) and obj["plugin_lib_dir"].strip():
                lib_candidates.append(os.path.expanduser(obj["plugin_lib_dir"].strip()))
        except (OSError, ValueError, TypeError):
            pass

    if cli_data_dir:
        _read_lib_from_cfg(os.path.join(os.path.realpath(os.path.expanduser(cli_data_dir)), "config.json"))

    # 1. Sibling config.json relative to installed gate script (${DATA_DIR}/bin/ag_memory_gc_gate.py)
    _read_lib_from_cfg(str(Path(__file__).resolve().parent.parent / "config.json"))

    # 2. Environment / XDG / legacy fallback
    cand = os.environ.get("AG_MEMORY_DIR") or ""
    if not cand or "${" in cand:
        xdg = os.environ.get("XDG_DATA_HOME") or ""
        if xdg and "${" not in xdg and os.path.isabs(xdg):
            cand = os.path.join(xdg, "ag-memory")
        else:
            cand = os.path.expanduser("~/.local/share/ag-memory")
    _read_lib_from_cfg(os.path.join(os.path.realpath(os.path.expanduser(cand)), "config.json"))

    env_plugin = os.environ.get("AG_MEMORY_PLUGIN_DIR") or ""
    if env_plugin.strip():
        ep = os.path.expanduser(env_plugin.strip())
        lib_candidates.append(os.path.join(ep, "lib"))
        lib_candidates.append(ep)
    lib_candidates.append(str(Path(__file__).resolve().parent.parent / "lib"))
    for ld in lib_candidates:
        if ld and os.path.isdir(ld) and ld not in sys.path:
            sys.path.insert(0, ld)
            break


_ensure_fallback_path()
_bootstrap_lib_path()

from ag_memory.config import (
    ensure_dir_secure,
    ensure_fallback_path,
    load_config,
    open_file_secure,
    write_file_atomic_secure,
)
from ag_memory.db import (
    IncompatibleSchemaError,
    SchemaMigrationRequiredError,
    ensure_data_layout,
    find_project_db_by_id,
    get_data_dir,
    open_proj_ro,
    open_registry_ro,
    open_registry_rw,
    sync_project_pending_stats,
)
from ag_memory.ops import (
    audit_project_memories,
    gc_prune,
    project_lock,
    reclaim_expired_leases,
    tier0_sweep,
)
from ag_memory.telemetry import log_event

ensure_fallback_path()


def _read_heartbeat(data_dir: str) -> dict[str, Any]:
    hb_path = os.path.join(data_dir, "gc_heartbeat.json")
    defaults: dict[str, Any] = {
        "last_prune_at": 0,
        "last_backup_at": 0,
        "last_spawn_at": 0,
        "last_evaluated_spawn_at": 0,
        "consecutive_failures": 0,
        "next_retry_at": 0,
        "tier2_backlog": None,
        "tier2_backlog_at": 0,
        "last_gc_complete_at": 0,
        "last_gc_complete_iso": "",
        "last_gc_project_id": "",
    }
    if not os.path.isfile(hb_path):
        return defaults
    try:
        with open(hb_path, "r", encoding="utf-8") as fh:
            obj = json.load(fh)
        if not isinstance(obj, dict):
            return defaults
        raw_t2 = obj.get("tier2_backlog")
        t2_clean: dict[str, int] | None = None
        if isinstance(raw_t2, dict):
            t2_clean = {str(k): int(v or 0) for k, v in raw_t2.items()}
        return {
            "last_prune_at": int(obj.get("last_prune_at") or 0),
            "last_backup_at": int(obj.get("last_backup_at") or 0),
            "last_spawn_at": int(obj.get("last_spawn_at") or 0),
            "last_evaluated_spawn_at": int(obj.get("last_evaluated_spawn_at") or 0),
            "consecutive_failures": max(0, int(obj.get("consecutive_failures") or 0)),
            "next_retry_at": int(obj.get("next_retry_at") or 0),
            "tier2_backlog": t2_clean,
            "tier2_backlog_at": int(obj.get("tier2_backlog_at") or 0),
            "last_gc_complete_at": int(obj.get("last_gc_complete_at") or 0),
            "last_gc_complete_iso": str(obj.get("last_gc_complete_iso") or ""),
            "last_gc_project_id": str(obj.get("last_gc_project_id") or ""),
        }
    except (OSError, ValueError, TypeError):
        return defaults


def _write_heartbeat(
    data_dir: str,
    *,
    pending_projects: int,
    triggered: bool,
    last_prune_at: int,
    last_backup_at: int,
    last_spawn_at: int,
    last_evaluated_spawn_at: int,
    consecutive_failures: int,
    next_retry_at: int,
    reclaimed: int,
    backup_status: str,
    gate_reason: str,
    tier2_backlog: dict[str, int] | None = None,
    tier2_backlog_at: int = 0,
    last_gc_complete_at: int = 0,
    last_gc_complete_iso: str = "",
    last_gc_project_id: str = "",
) -> None:
    from ag_memory.config import ensure_dir_secure, open_file_secure

    hb_path = os.path.join(data_dir, "gc_heartbeat.json")
    locks_dir = ensure_dir_secure(os.path.join(data_dir, "locks"), 0o700)
    lock_path = os.path.join(locks_dir, "gc_heartbeat.lock")
    lfd: int | None = None
    try:
        lfd = open_file_secure(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(lfd, fcntl.LOCK_EX)
        disk_obj: dict[str, Any] = {}
        if os.path.isfile(hb_path):
            try:
                with open(hb_path, "r", encoding="utf-8") as fh:
                    loaded = json.load(fh)
                if isinstance(loaded, dict):
                    disk_obj = loaded
            except (OSError, ValueError, TypeError):
                disk_obj = {}
        disk_gc_at = int(disk_obj.get("last_gc_complete_at") or 0)
        if disk_gc_at > int(last_gc_complete_at or 0):
            eff_gc_at = disk_gc_at
            eff_gc_iso = str(disk_obj.get("last_gc_complete_iso") or "")
            eff_gc_pid = str(disk_obj.get("last_gc_project_id") or "")
        else:
            eff_gc_at = int(last_gc_complete_at or 0)
            eff_gc_iso = str(last_gc_complete_iso or "")
            eff_gc_pid = str(last_gc_project_id or "")
        eff_failures = int(consecutive_failures)
        eff_next_retry = int(next_retry_at)
        if gate_reason not in ("spawn_timeout", "spawn_error", "spawn_failed") and disk_gc_at >= int(last_spawn_at or 0) and disk_gc_at > 0:
            eff_failures = 0
            eff_next_retry = 0
        payload: dict[str, Any] = {
            "checked_at": int(time.time()),
            "checked_iso": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "pending_projects": pending_projects,
            "reclaimed_leases": reclaimed,
            "last_prune_at": last_prune_at,
            "last_backup_at": last_backup_at,
            "last_spawn_at": last_spawn_at,
            "last_evaluated_spawn_at": last_evaluated_spawn_at,
            "consecutive_failures": eff_failures,
            "next_retry_at": eff_next_retry,
            "backup_status": backup_status,
            "triggered": triggered,
            "gate_reason": gate_reason,
        }
        if tier2_backlog is not None:
            payload["tier2_backlog"] = tier2_backlog
            if tier2_backlog_at > 0:
                payload["tier2_backlog_at"] = int(tier2_backlog_at)
        if eff_gc_at > 0:
            payload["last_gc_complete_at"] = eff_gc_at
            if eff_gc_iso:
                payload["last_gc_complete_iso"] = eff_gc_iso
            if eff_gc_pid:
                payload["last_gc_project_id"] = eff_gc_pid
        write_file_atomic_secure(hb_path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n", 0o600)
    finally:
        if lfd is not None:
            try:
                fcntl.flock(lfd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(lfd)
            except OSError:
                pass


def _list_db_backup_dirs(backup_root: str) -> list[str]:
    if not os.path.isdir(backup_root):
        return []
    return sorted(
        [
            os.path.join(backup_root, n)
            for n in os.listdir(backup_root)
            if not n.startswith(".")
            and not n.startswith("plugin-")
            and not n.startswith("pre-migrate-")
            and os.path.isdir(os.path.join(backup_root, n))
        ],
        reverse=True,
    )


def expired_backups_summary(data_dir: str) -> dict[str, int]:
    """Count and measure quarantined backups under backups/.expired/."""
    exp_dir = os.path.join(data_dir, "backups", ".expired")
    if not os.path.isdir(exp_dir):
        return {"count": 0, "total_bytes": 0}
    count = 0
    total_bytes = 0
    for name in os.listdir(exp_dir):
        p = os.path.join(exp_dir, name)
        count += 1
        if os.path.isfile(p):
            try:
                total_bytes += os.path.getsize(p)
            except OSError:
                pass
        elif os.path.isdir(p):
            for root, _dirs, files in os.walk(p):
                for fn in files:
                    try:
                        total_bytes += os.path.getsize(os.path.join(root, fn))
                    except OSError:
                        pass
    return {"count": count, "total_bytes": total_bytes}


def _quarantine_dir(backup_root: str, target_dir: str) -> bool:
    exp_root = ensure_dir_secure(os.path.join(backup_root, ".expired"), 0o700)
    dst = os.path.join(exp_root, f"{os.path.basename(target_dir)}-{int(time.time())}")
    try:
        os.replace(target_dir, dst)
        return True
    except OSError:
        return False


def _evict_dir(data_dir: str, backup_root: str, old: str) -> str | None:
    bname = os.path.basename(old)
    safe_trash = shutil.which("safe-trash") or os.path.expanduser("~/.local/bin/safe-trash")
    if safe_trash and os.path.isfile(safe_trash) and os.access(safe_trash, os.X_OK):
        proc = subprocess.run([safe_trash, old], text=True, capture_output=True, check=False)
        if proc.returncode == 0:
            return None
    if os.path.isfile("/usr/bin/trash") and os.access("/usr/bin/trash", os.X_OK):
        proc = subprocess.run(["/usr/bin/trash", old], text=True, capture_output=True, check=False)
        if proc.returncode == 0:
            return None
    if _quarantine_dir(backup_root, old):
        log_event(
            data_dir,
            "gc",
            "auto_backup",
            level="warn",
            outcome="quarantined_expired",
            details={"dir": bname},
        )
        return f"{bname}: quarantined_to_expired"
    log_event(
        data_dir,
        "gc",
        "auto_backup",
        level="warn",
        outcome="trash_deferred",
        details={"dir": bname, "reason": "evict_failed"},
    )
    return f"{bname}: evict_failed"


def _trim_old_backups(data_dir: str, backup_root: str, retain_count: int) -> list[str]:
    entries = _list_db_backup_dirs(backup_root)
    warnings: list[str] = []
    for old in entries[retain_count:]:
        w = _evict_dir(data_dir, backup_root, old)
        if w:
            warnings.append(w)
    return warnings


def _backup_sqlite_file(src_path: str, dst_path: str) -> None:
    scon: sqlite3.Connection | None = None
    dcon: sqlite3.Connection | None = None
    try:
        scon = sqlite3.connect(src_path, timeout=2.5)
        dcon = sqlite3.connect(dst_path, timeout=2.5)
        scon.backup(dcon)
        if os.path.exists(dst_path):
            os.chmod(dst_path, 0o600)
    finally:
        if dcon is not None:
            dcon.close()
        if scon is not None:
            scon.close()


def _maybe_auto_backup(
    data_dir: str,
    now: int,
    last_backup_at: int,
    *,
    interval_hours: int,
    retain_count: int,
    hard_cap: int,
) -> tuple[int, str]:
    if now - last_backup_at < interval_hours * 3600:
        return last_backup_at, "skipped_fresh"

    backup_root = ensure_dir_secure(os.path.join(data_dir, "backups"), 0o700)
    existing = _list_db_backup_dirs(backup_root)
    if len(existing) >= hard_cap:
        _trim_old_backups(data_dir, backup_root, retain_count)
        existing = _list_db_backup_dirs(backup_root)
        if len(existing) >= hard_cap:
            log_event(
                data_dir,
                "gc",
                "auto_backup",
                level="warn",
                outcome="backup_cap_reached_run_cli_backup",
                details={"snapshots": len(existing), "cap": hard_cap},
            )
            return last_backup_at, "cap_reached"

    ts = f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
    tmp_dir = os.path.join(backup_root, f".tmp-{ts}")
    final_dir = os.path.join(backup_root, f"auto-{ts}")
    backed_up = 0
    try:
        ensure_dir_secure(tmp_dir, 0o700)
        reg_src = os.path.join(data_dir, "registry.db")
        if os.path.exists(reg_src):
            _backup_sqlite_file(reg_src, os.path.join(tmp_dir, "registry.db"))
            backed_up += 1
        glob_src = os.path.join(data_dir, "global.db")
        if os.path.exists(glob_src):
            _backup_sqlite_file(glob_src, os.path.join(tmp_dir, "global.db"))
            backed_up += 1
        if os.path.exists(reg_src):
            reg_ro = open_registry_ro(data_dir, raise_on_busy=True)
            if reg_ro is None:
                raise sqlite3.OperationalError("registry.db is busy; aborting auto-backup")
            try:
                pids = [str(r["project_id"]) for r in reg_ro.execute("SELECT project_id FROM projects").fetchall()]
            finally:
                reg_ro.close()
            for pid in pids:
                dbp = find_project_db_by_id(data_dir, pid)
                if dbp and os.path.exists(dbp):
                    _backup_sqlite_file(dbp, os.path.join(tmp_dir, os.path.basename(dbp)))
                    backed_up += 1
        os.replace(tmp_dir, final_dir)
    except (OSError, sqlite3.Error) as exc:
        if os.path.isdir(tmp_dir):
            _quarantine_dir(backup_root, tmp_dir)
        log_event(
            data_dir,
            "gc",
            "auto_backup",
            level="error",
            outcome="backup_failed",
            error=f"{type(exc).__name__}: {exc}",
        )
        return last_backup_at, "failed"

    _trim_old_backups(data_dir, backup_root, retain_count)
    log_event(
        data_dir,
        "gc",
        "auto_backup",
        outcome="ok",
        details={"backup_dir": os.path.basename(final_dir), "files": backed_up},
    )
    return now, "ok"


def _backoff_seconds(failures: int, backoff_minutes: list[int]) -> int:
    if not backoff_minutes:
        return 1800
    idx = min(max(1, failures) - 1, len(backoff_minutes) - 1)
    return int(backoff_minutes[idx]) * 60


def _evaluate_previous_spawn(
    reg: sqlite3.Connection,
    now: int,
    hb: dict[str, Any],
    backoff_minutes: list[int],
    lease_ttl_sec: int,
    *,
    spawn_guard_sec: int = 300,
    spawn_timeout_sec: int = 600,
    allow_zero_lease_failure: bool = True,
) -> tuple[int, int, int]:
    """Check leases claimed since last_spawn_at (-2s jitter) to reset or advance backoff cooldown.

    Async-safe: zero-lease spawns only fail once (now - last_spawn_at) >= max(spawn_guard_sec, spawn_timeout_sec)
    on a subsequent gate check (never immediately after rc==0).
    """
    last_spawn_at = int(hb["last_spawn_at"])
    last_eval = int(hb["last_evaluated_spawn_at"])
    failures = int(hb["consecutive_failures"])
    next_retry_at = int(hb["next_retry_at"])
    last_gc_complete_at = int(hb.get("last_gc_complete_at") or 0)

    if last_spawn_at <= 0 or last_spawn_at <= last_eval:
        if failures > 0:
            ref_ts = max(last_eval, last_spawn_at)
            if last_gc_complete_at > ref_ts:
                return 0, 0, max(ref_ts, last_gc_complete_at)
            late_row = reg.execute(
                "SELECT MAX(committed_at) AS max_ca FROM gc_leases WHERE committed_at IS NOT NULL AND committed_at > 0 AND committed_at > ?",
                (max(0, ref_ts - 2),),
            ).fetchone()
            max_ca = int(late_row["max_ca"] or 0) if late_row else 0
            if max_ca > 0:
                return 0, 0, max(ref_ts, max_ca)
        return failures, next_retry_at, last_eval

    rows = reg.execute(
        """
        SELECT committed_at, expires_at, claimed_at FROM gc_leases
        WHERE CASE WHEN claimed_at > 0 THEN claimed_at ELSE MAX(0, expires_at - ?) END >= ?
           OR (committed_at IS NOT NULL AND committed_at >= ?)
        """,
        (lease_ttl_sec, max(0, last_spawn_at - 2), max(0, last_spawn_at - 2)),
    ).fetchall()
    committed = 0
    aborted = 0
    active = 0
    for r in rows:
        ca = r["committed_at"]
        if ca is None:
            if int(r["expires_at"]) > now:
                active += 1
            else:
                aborted += 1
        elif int(ca) > 0:
            committed += 1
        else:
            aborted += 1

    if committed > 0:
        return 0, 0, last_spawn_at
    if aborted == 0 and last_gc_complete_at >= max(0, last_spawn_at - 2):
        return 0, 0, max(last_spawn_at, last_gc_complete_at)
    if aborted > 0 and active == 0:
        failures += 1
        next_retry_at = now + _backoff_seconds(failures, backoff_minutes)
        return failures, next_retry_at, last_spawn_at
    if (
        allow_zero_lease_failure
        and not rows
        and active == 0
        and (now - last_spawn_at) >= max(int(spawn_guard_sec), int(spawn_timeout_sec))
    ):
        failures += 1
        next_retry_at = now + _backoff_seconds(failures, backoff_minutes)
        return failures, next_retry_at, last_spawn_at
    return failures, next_retry_at, last_eval


def _run_gate(data_dir: str, child_argv: list[str] | None = None) -> int:
    spawn_cmd = list(child_argv) if child_argv is not None else _parse_leading_data_dir(sys.argv[1:])[1]
    t0 = time.monotonic()
    full_cfg = load_config(data_dir)
    gc_cfg = full_cfg["gc"]
    ret_cfg = full_cfg["retention"]
    now = int(time.time())

    hb = _read_heartbeat(data_dir)
    last_prune_at = int(hb["last_prune_at"])
    last_backup_at = int(hb["last_backup_at"])
    last_spawn_at = int(hb["last_spawn_at"])
    reclaimed = 0
    pruned = False
    tier2_backlog: dict[str, int] | None = hb.get("tier2_backlog")
    tier2_backlog_at = int(hb.get("tier2_backlog_at") or 0)
    last_gc_complete_at = int(hb.get("last_gc_complete_at") or 0)
    last_gc_complete_iso = str(hb.get("last_gc_complete_iso") or "")
    last_gc_project_id = str(hb.get("last_gc_project_id") or "")
    hb_extra = {
        "last_gc_complete_at": last_gc_complete_at,
        "last_gc_complete_iso": last_gc_complete_iso,
        "last_gc_project_id": last_gc_project_id,
    }

    if now - last_prune_at >= 86400:
        pr = gc_prune(data_dir)
        reclaimed += int(pr.get("reclaimed_leases") or 0)
        last_prune_at = now
        pruned = True
        # Periodic 24h drift sweep on reachable projects with stale last_sweep_at, then record Tier-2 backlog
        reg_sw = open_registry_ro(data_dir)
        sweep_targets: list[str] = []
        if reg_sw is not None:
            try:
                for sr in reg_sw.execute("SELECT root_path, last_sweep_at FROM projects").fetchall():
                    rp = str(sr["root_path"] or "")
                    if rp and os.path.isdir(rp) and (now - int(sr["last_sweep_at"] or 0)) >= 86400:
                        sweep_targets.append(rp)
            except sqlite3.Error:
                pass
            finally:
                reg_sw.close()
        for rp in sweep_targets[:10]:
            try:
                tier0_sweep(data_dir, rp, force=False, deadline_sec=5.0, mark_gc_complete=False)
            except (OSError, sqlite3.Error, ValueError):
                pass
        if bool((full_cfg.get("recall") or {}).get("semantic", {}).get("enabled", False)):
            from ag_memory.ops import reindex_project_vectors

            reg_vec = open_registry_ro(data_dir)
            vec_pids: list[str] = []
            if reg_vec is not None:
                try:
                    vec_pids = [str(r["project_id"]) for r in reg_vec.execute("SELECT project_id FROM projects").fetchall()]
                except sqlite3.Error:
                    pass
                finally:
                    reg_vec.close()
            for vpid in vec_pids[:10]:
                try:
                    reindex_project_vectors(data_dir, project_id=vpid, limit=50)
                except (OSError, sqlite3.Error, ValueError):
                    pass
        try:
            aud = audit_project_memories(data_dir)
            tier2_backlog = {
                "open_conflicts": sum(int(p["summary"]["open_conflicts_count"]) for p in aud.get("projects", [])),
                "stale_drift": sum(int(p["summary"]["stale_drift_count"]) for p in aud.get("projects", [])),
                "pathless_review": sum(int(p["summary"]["pathless_review_count"]) for p in aud.get("projects", [])),
                "near_duplicates": sum(int(p["summary"]["near_duplicate_pairs_count"]) for p in aud.get("projects", [])),
            }
            tier2_backlog_at = now
        except (OSError, sqlite3.Error, ValueError):
            pass
    else:
        reclaimed += reclaim_expired_leases(None, data_dir, now)
        reg_r = open_registry_rw(data_dir)
        try:
            sess_cutoff = now - int(ret_cfg["session_seen_days"]) * 86400
            reg_r.execute("BEGIN IMMEDIATE;")
            reg_r.execute("DELETE FROM session_seen WHERE updated_at < ?", (sess_cutoff,))
            reg_r.execute("DELETE FROM gc_leases WHERE expires_at < ?", (now - 7 * 86400,))
            reg_r.execute("COMMIT;")
        finally:
            reg_r.close()

    last_backup_at, backup_status = _maybe_auto_backup(
        data_dir,
        now,
        last_backup_at,
        interval_hours=int(gc_cfg["backup_interval_hours"]),
        retain_count=int(gc_cfg["backup_retain_count"]),
        hard_cap=int(gc_cfg["backup_hard_cap"]),
    )

    reg_ro = open_registry_ro(data_dir)
    project_rows: list[sqlite3.Row] = []
    active_leases = 0
    failures = int(hb["consecutive_failures"])
    next_retry_at = int(hb["next_retry_at"])
    last_eval = int(hb["last_evaluated_spawn_at"])
    if reg_ro is not None:
        try:
            failures, next_retry_at, last_eval = _evaluate_previous_spawn(
                reg_ro,
                now,
                hb,
                list(gc_cfg["backoff_minutes"]),
                int(gc_cfg["lease_ttl_sec"]),
                spawn_guard_sec=int(gc_cfg["spawn_guard_sec"]),
                spawn_timeout_sec=int(gc_cfg["spawn_timeout_sec"]),
                allow_zero_lease_failure=True,
            )
            active_row = reg_ro.execute(
                "SELECT COUNT(*) FROM gc_leases WHERE committed_at IS NULL AND expires_at > ?",
                (now,),
            ).fetchone()
            active_leases = int(active_row[0]) if active_row else 0
            project_rows = reg_ro.execute("SELECT project_id, has_pending_wal, pending_wal_count FROM projects").fetchall()
        finally:
            reg_ro.close()

    pending_projects = 0
    watermark_met = False
    watermark_count = int(gc_cfg["watermark_count"])
    watermark_age_sec = int(gc_cfg["watermark_age_hours"]) * 3600
    clear_missing: list[str] = []

    for r in project_rows:
        pid = str(r["project_id"])
        dbp = find_project_db_by_id(data_dir, pid)
        if not dbp or not os.path.exists(dbp):
            if int(r["has_pending_wal"]) != 0:
                clear_missing.append(pid)
            continue
        # Skip idle write amplification on projects with zero pending WAL unless running the 24h prune cycle
        if not pruned and int(r["has_pending_wal"]) == 0 and int(r["pending_wal_count"] or 0) == 0:
            continue
        with project_lock(data_dir, pid):
            pcon = open_proj_ro(dbp)
            if pcon is None:
                continue
            try:
                cnt, oldest_at = sync_project_pending_stats(data_dir, pcon, pid)
            finally:
                pcon.close()
        if cnt > 0:
            pending_projects += 1
            if cnt >= watermark_count or (oldest_at > 0 and (now - oldest_at) >= watermark_age_sec):
                watermark_met = True

    if clear_missing:
        reg_clr = open_registry_rw(data_dir)
        try:
            reg_clr.execute("BEGIN IMMEDIATE;")
            for pid in clear_missing:
                reg_clr.execute(
                    "UPDATE projects SET has_pending_wal = 0, pending_wal_count = 0, oldest_pending_at = 0 WHERE project_id = ?",
                    (pid,),
                )
            reg_clr.execute("COMMIT;")
        finally:
            reg_clr.close()

    spawn_guard_active = last_spawn_at > 0 and (now - last_spawn_at) < int(gc_cfg["spawn_guard_sec"])
    active_overlap = active_leases > 0 or spawn_guard_active
    in_backoff = next_retry_at > 0 and now < next_retry_at

    if not spawn_cmd:
        gate_reason = "no_command"
        triggered = False
    elif active_overlap:
        gate_reason = "active_overlap"
        triggered = False
    elif in_backoff:
        gate_reason = "backoff_cooldown"
        triggered = False
    elif not watermark_met:
        gate_reason = "below_watermark"
        triggered = False
    else:
        gate_reason = "triggered"
        triggered = True

    if not triggered:
        _write_heartbeat(
            data_dir,
            pending_projects=pending_projects,
            triggered=False,
            last_prune_at=last_prune_at,
            last_backup_at=last_backup_at,
            last_spawn_at=last_spawn_at,
            last_evaluated_spawn_at=last_eval,
            consecutive_failures=failures,
            next_retry_at=next_retry_at,
            reclaimed=reclaimed,
            backup_status=backup_status,
            gate_reason=gate_reason,
            tier2_backlog=tier2_backlog,
            tier2_backlog_at=tier2_backlog_at,
            **hb_extra,
        )
        log_event(
            data_dir,
            "gc",
            "gc_gate",
            duration_ms=(time.monotonic() - t0) * 1000.0,
            outcome=gate_reason,
            details={
                "pending_projects": pending_projects,
                "reclaimed_leases": reclaimed,
                "pruned": pruned,
                "backup_status": backup_status,
                "consecutive_failures": failures,
                "triggered": False,
                **({"tier2_backlog": tier2_backlog} if tier2_backlog is not None else {}),
            },
        )
        return 0

    spawn_ts = int(time.time())
    _write_heartbeat(
        data_dir,
        pending_projects=pending_projects,
        triggered=True,
        last_prune_at=last_prune_at,
        last_backup_at=last_backup_at,
        last_spawn_at=spawn_ts,
        last_evaluated_spawn_at=last_eval,
        consecutive_failures=failures,
        next_retry_at=next_retry_at,
        reclaimed=reclaimed,
        backup_status=backup_status,
        gate_reason="spawning",
        tier2_backlog=tier2_backlog,
        tier2_backlog_at=tier2_backlog_at,
    )

    backoff_mins = list(gc_cfg["backoff_minutes"])
    timeout_sec = int(gc_cfg["spawn_timeout_sec"])
    try:
        proc = subprocess.run(
            spawn_cmd,
            timeout=timeout_sec,
            capture_output=True,
            text=True,
            check=False,
        )
    except subprocess.TimeoutExpired:
        failures += 1
        fail_now = int(time.time())
        next_retry_at = fail_now + _backoff_seconds(failures, backoff_mins)
        _write_heartbeat(
            data_dir,
            pending_projects=pending_projects,
            triggered=True,
            last_prune_at=last_prune_at,
            last_backup_at=last_backup_at,
            last_spawn_at=spawn_ts,
            last_evaluated_spawn_at=spawn_ts,
            consecutive_failures=failures,
            next_retry_at=next_retry_at,
            reclaimed=reclaimed,
            backup_status=backup_status,
            gate_reason="spawn_timeout",
            tier2_backlog=tier2_backlog,
            tier2_backlog_at=tier2_backlog_at,
            **hb_extra,
        )
        log_event(
            data_dir,
            "gc",
            "gc_gate",
            level="error",
            duration_ms=(time.monotonic() - t0) * 1000.0,
            outcome="spawn_timeout",
            error=f"GC subprocess timed out after {timeout_sec}s",
            details={"consecutive_failures": failures, "next_retry_at": next_retry_at},
        )
        return 124
    except OSError as exc:
        failures += 1
        fail_now = int(time.time())
        next_retry_at = fail_now + _backoff_seconds(failures, backoff_mins)
        _write_heartbeat(
            data_dir,
            pending_projects=pending_projects,
            triggered=True,
            last_prune_at=last_prune_at,
            last_backup_at=last_backup_at,
            last_spawn_at=spawn_ts,
            last_evaluated_spawn_at=spawn_ts,
            consecutive_failures=failures,
            next_retry_at=next_retry_at,
            reclaimed=reclaimed,
            backup_status=backup_status,
            gate_reason="spawn_error",
            tier2_backlog=tier2_backlog,
            tier2_backlog_at=tier2_backlog_at,
            **hb_extra,
        )
        log_event(
            data_dir,
            "gc",
            "gc_gate",
            level="error",
            duration_ms=(time.monotonic() - t0) * 1000.0,
            outcome="spawn_error",
            error=f"{type(exc).__name__}: {exc}",
            details={"consecutive_failures": failures, "next_retry_at": next_retry_at},
        )
        return 1

    if proc.returncode != 0:
        failures += 1
        fail_now = int(time.time())
        next_retry_at = fail_now + _backoff_seconds(failures, backoff_mins)
        _write_heartbeat(
            data_dir,
            pending_projects=pending_projects,
            triggered=True,
            last_prune_at=last_prune_at,
            last_backup_at=last_backup_at,
            last_spawn_at=spawn_ts,
            last_evaluated_spawn_at=spawn_ts,
            consecutive_failures=failures,
            next_retry_at=next_retry_at,
            reclaimed=reclaimed,
            backup_status=backup_status,
            gate_reason="spawn_failed",
            tier2_backlog=tier2_backlog,
            tier2_backlog_at=tier2_backlog_at,
            **hb_extra,
        )
        log_event(
            data_dir,
            "gc",
            "gc_gate",
            level="error",
            duration_ms=(time.monotonic() - t0) * 1000.0,
            outcome="spawn_failed",
            error=f"exit={proc.returncode}: {(proc.stderr or proc.stdout or '').strip()[:180]}",
            details={"exit_code": proc.returncode, "consecutive_failures": failures},
        )
        return proc.returncode

    # Async-safe: do NOT penalize zero-lease immediately after rc==0.
    reg_post = open_registry_ro(data_dir)
    if reg_post is not None:
        try:
            failures, next_retry_at, last_eval = _evaluate_previous_spawn(
                reg_post,
                int(time.time()),
                {
                    "last_spawn_at": spawn_ts,
                    "last_evaluated_spawn_at": last_eval,
                    "consecutive_failures": failures,
                    "next_retry_at": next_retry_at,
                },
                backoff_mins,
                int(gc_cfg["lease_ttl_sec"]),
                spawn_guard_sec=int(gc_cfg["spawn_guard_sec"]),
                spawn_timeout_sec=timeout_sec,
                allow_zero_lease_failure=False,
            )
        finally:
            reg_post.close()

    _write_heartbeat(
        data_dir,
        pending_projects=pending_projects,
        triggered=True,
        last_prune_at=last_prune_at,
        last_backup_at=last_backup_at,
        last_spawn_at=spawn_ts,
        last_evaluated_spawn_at=last_eval,
        consecutive_failures=failures,
        next_retry_at=next_retry_at,
        reclaimed=reclaimed,
        backup_status=backup_status,
        gate_reason="triggered",
        tier2_backlog=tier2_backlog,
        tier2_backlog_at=tier2_backlog_at,
        **hb_extra,
    )
    log_event(
        data_dir,
        "gc",
        "gc_gate",
        duration_ms=(time.monotonic() - t0) * 1000.0,
        outcome="triggered",
        details={
            "pending_projects": pending_projects,
            "reclaimed_leases": reclaimed,
            "pruned": pruned,
            "backup_status": backup_status,
            "triggered": True,
        },
    )
    return 0


def main() -> int:
    cli_data_dir, child_argv = _parse_leading_data_dir(sys.argv[1:])
    eff_override = cli_data_dir or _sibling_data_dir()
    data_dir = ensure_data_layout(get_data_dir(eff_override))
    lock_path = os.path.join(data_dir, "gc_gate.lock")
    lock_fd = open_file_secure(lock_path, os.O_CREAT | os.O_RDWR, 0o600)

    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                log_event(data_dir, "gc", "gc_gate", outcome="lock_busy", details={"triggered": False})
                return 0
            raise

        try:
            return _run_gate(data_dir, child_argv=child_argv)
        except (IncompatibleSchemaError, SchemaMigrationRequiredError) as exc:
            log_event(
                data_dir,
                "gc",
                "gc_gate",
                level="warn",
                outcome="schema_guard",
                error=f"{type(exc).__name__}: {exc}",
            )
            return 0
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(lock_fd)
        except OSError:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
