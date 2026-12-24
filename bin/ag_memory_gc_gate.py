#!/usr/bin/env python3
"""Zero-token gate, flock guard, backoff cooldown, dual-watermark trigger, lease reclamation, prune & backup."""

from __future__ import annotations

import errno
import fcntl
import json
import os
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
    for fb in ("/usr/local/bin", "/usr/bin", "/bin"):
        if fb not in parts:
            parts.append(fb)
    os.environ["PATH"] = os.pathsep.join(parts)


def _bootstrap_lib_path() -> None:
    cand = os.environ.get("AG_MEMORY_DIR") or ""
    if not cand or "${" in cand:
        xdg = os.environ.get("XDG_DATA_HOME") or ""
        if xdg and "${" not in xdg and os.path.isabs(xdg):
            cand = os.path.join(xdg, "ag-memory")
        else:
            cand = os.path.expanduser("~/.local/share/ag-memory")
    data_dir_guess = os.path.realpath(os.path.expanduser(cand))
    cfg_file = os.path.join(data_dir_guess, "config.json")
    lib_candidates: list[str] = []
    if os.path.isfile(cfg_file):
        try:
            with open(cfg_file, "r", encoding="utf-8") as fh:
                obj = json.load(fh)
            if isinstance(obj, dict) and isinstance(obj.get("plugin_lib_dir"), str) and obj["plugin_lib_dir"].strip():
                lib_candidates.append(os.path.expanduser(obj["plugin_lib_dir"].strip()))
        except (OSError, ValueError, TypeError):
            pass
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

from ag_memory.config import load_config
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
from ag_memory.ops import gc_prune, reclaim_expired_leases
from ag_memory.telemetry import log_event


def _read_heartbeat(data_dir: str) -> dict[str, Any]:
    hb_path = os.path.join(data_dir, "gc_heartbeat.json")
    defaults: dict[str, Any] = {
        "last_prune_at": 0,
        "last_backup_at": 0,
        "last_spawn_at": 0,
        "last_evaluated_spawn_at": 0,
        "consecutive_failures": 0,
        "next_retry_at": 0,
    }
    if not os.path.isfile(hb_path):
        return defaults
    try:
        with open(hb_path, "r", encoding="utf-8") as fh:
            obj = json.load(fh)
        if not isinstance(obj, dict):
            return defaults
        return {
            "last_prune_at": int(obj.get("last_prune_at") or 0),
            "last_backup_at": int(obj.get("last_backup_at") or 0),
            "last_spawn_at": int(obj.get("last_spawn_at") or 0),
            "last_evaluated_spawn_at": int(obj.get("last_evaluated_spawn_at") or 0),
            "consecutive_failures": max(0, int(obj.get("consecutive_failures") or 0)),
            "next_retry_at": int(obj.get("next_retry_at") or 0),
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
) -> None:
    hb_path = os.path.join(data_dir, "gc_heartbeat.json")
    tmp_path = hb_path + ".tmp"
    payload = {
        "checked_at": int(time.time()),
        "checked_iso": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "pending_projects": pending_projects,
        "reclaimed_leases": reclaimed,
        "last_prune_at": last_prune_at,
        "last_backup_at": last_backup_at,
        "last_spawn_at": last_spawn_at,
        "last_evaluated_spawn_at": last_evaluated_spawn_at,
        "consecutive_failures": consecutive_failures,
        "next_retry_at": next_retry_at,
        "backup_status": backup_status,
        "triggered": triggered,
        "gate_reason": gate_reason,
    }
    old_umask = os.umask(0o077)
    try:
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        os.replace(tmp_path, hb_path)
    finally:
        os.umask(old_umask)


def _list_db_backup_dirs(backup_root: str) -> list[str]:
    if not os.path.isdir(backup_root):
        return []
    return sorted(
        [
            os.path.join(backup_root, n)
            for n in os.listdir(backup_root)
            if not n.startswith("plugin-")
            and not n.startswith("pre-migrate-")
            and os.path.isdir(os.path.join(backup_root, n))
        ],
        reverse=True,
    )


def _trim_old_backups(data_dir: str, backup_root: str, retain_count: int) -> list[str]:
    entries = _list_db_backup_dirs(backup_root)
    safe_trash = os.path.expanduser("~/.local/bin/safe-trash")
    warnings: list[str] = []
    for old in entries[retain_count:]:
        bname = os.path.basename(old)
        if os.path.isfile(safe_trash) and os.access(safe_trash, os.X_OK):
            proc = subprocess.run([safe_trash, old], text=True, capture_output=True, check=False)
            if proc.returncode != 0:
                warnings.append(f"{bname}: exit={proc.returncode}")
                log_event(
                    data_dir,
                    "gc",
                    "auto_backup",
                    level="warn",
                    outcome="trash_deferred",
                    details={"dir": bname, "exit_code": proc.returncode},
                )
        else:
            warnings.append(f"{bname}: safe-trash unavailable")
            log_event(
                data_dir,
                "gc",
                "auto_backup",
                level="warn",
                outcome="trash_deferred",
                details={"dir": bname, "reason": "safe-trash_unavailable"},
            )
    return warnings


def _backup_sqlite_file(src_path: str, dst_path: str) -> None:
    scon: sqlite3.Connection | None = None
    dcon: sqlite3.Connection | None = None
    try:
        scon = sqlite3.connect(src_path, timeout=2.5)
        dcon = sqlite3.connect(dst_path, timeout=2.5)
        scon.backup(dcon)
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

    backup_root = os.path.join(data_dir, "backups")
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
    bdir = os.path.join(backup_root, ts)
    old_umask = os.umask(0o077)
    backed_up = 0
    try:
        os.makedirs(bdir, mode=0o700, exist_ok=True)
        reg_src = os.path.join(data_dir, "registry.db")
        if os.path.exists(reg_src):
            _backup_sqlite_file(reg_src, os.path.join(bdir, "registry.db"))
            backed_up += 1
        reg_ro = open_registry_ro(data_dir)
        if reg_ro is not None:
            try:
                pids = [str(r["project_id"]) for r in reg_ro.execute("SELECT project_id FROM projects").fetchall()]
            finally:
                reg_ro.close()
            for pid in pids:
                dbp = find_project_db_by_id(data_dir, pid)
                if dbp and os.path.exists(dbp):
                    _backup_sqlite_file(dbp, os.path.join(bdir, os.path.basename(dbp)))
                    backed_up += 1
    except (OSError, sqlite3.Error) as exc:
        log_event(
            data_dir,
            "gc",
            "auto_backup",
            level="error",
            outcome="backup_failed",
            error=f"{type(exc).__name__}: {exc}",
        )
        return last_backup_at, "failed"
    finally:
        os.umask(old_umask)

    _trim_old_backups(data_dir, backup_root, retain_count)
    log_event(
        data_dir,
        "gc",
        "auto_backup",
        outcome="ok",
        details={"backup_dir": os.path.basename(bdir), "files": backed_up},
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
) -> tuple[int, int, int]:
    """Check leases claimed since last_spawn_at to reset or advance backoff cooldown."""
    last_spawn_at = int(hb["last_spawn_at"])
    last_eval = int(hb["last_evaluated_spawn_at"])
    failures = int(hb["consecutive_failures"])
    next_retry_at = int(hb["next_retry_at"])

    if last_spawn_at <= 0 or last_spawn_at <= last_eval:
        return failures, next_retry_at, last_eval

    rows = reg.execute(
        """
        SELECT committed_at, expires_at, claimed_at FROM gc_leases
        WHERE CASE WHEN claimed_at > 0 THEN claimed_at ELSE MAX(0, expires_at - ?) END >= ?
        """,
        (lease_ttl_sec, last_spawn_at),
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
    if aborted > 0 and active == 0:
        failures += 1
        next_retry_at = now + _backoff_seconds(failures, backoff_minutes)
        return failures, next_retry_at, last_spawn_at
    return failures, next_retry_at, last_eval


def _run_gate(data_dir: str) -> int:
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

    if now - last_prune_at >= 86400:
        pr = gc_prune(data_dir)
        reclaimed += int(pr.get("reclaimed_leases") or 0)
        last_prune_at = now
        pruned = True
    else:
        reg_r = open_registry_rw(data_dir)
        try:
            reclaimed += reclaim_expired_leases(reg_r, data_dir, now)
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
            )
            active_row = reg_ro.execute(
                "SELECT COUNT(*) FROM gc_leases WHERE committed_at IS NULL AND expires_at > ?",
                (now,),
            ).fetchone()
            active_leases = int(active_row[0]) if active_row else 0
            project_rows = reg_ro.execute("SELECT project_id, has_pending_wal FROM projects").fetchall()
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

    if len(sys.argv) <= 1:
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
    )

    backoff_mins = list(gc_cfg["backoff_minutes"])
    timeout_sec = int(gc_cfg["spawn_timeout_sec"])
    try:
        proc = subprocess.run(
            sys.argv[1:],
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
    data_dir = ensure_data_layout(get_data_dir())
    lock_path = os.path.join(data_dir, "gc_gate.lock")
    old_umask = os.umask(0o077)
    try:
        lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    finally:
        os.umask(old_umask)

    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                log_event(data_dir, "gc", "gc_gate", outcome="lock_busy", details={"triggered": False})
                return 0
            raise

        try:
            return _run_gate(data_dir)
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
