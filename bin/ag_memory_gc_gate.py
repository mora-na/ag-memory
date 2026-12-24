#!/usr/bin/env python3
"""Zero-token gate, lease reclamation, 24h prune, 72h backup, and telemetry wrapper for Project Memory Daily GC."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
os.environ["PATH"] = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:" + os.environ.get("PATH", "")

_CANDIDATE_LIBS = (
    os.path.expanduser("~/.gemini/config/plugins/ag-memory/lib"),
    str(Path(__file__).resolve().parent.parent / "lib"),
)
for _ld in _CANDIDATE_LIBS:
    if os.path.isdir(_ld) and _ld not in sys.path:
        sys.path.insert(0, _ld)

from ag_memory.db import (
    ensure_data_layout,
    find_project_db_by_id,
    get_data_dir,
    open_proj_ro,
    open_registry_ro,
    open_registry_rw,
)
from ag_memory.ops import _reclaim_expired_leases, gc_prune
from ag_memory.telemetry import log_event

_BACKUP_INTERVAL_SEC = 72 * 3600
_BACKUP_RETAIN_COUNT = 5
_BACKUP_HARD_CAP = 8


def _read_heartbeat(data_dir: str) -> dict[str, int]:
    hb_path = os.path.join(data_dir, "gc_heartbeat.json")
    if not os.path.isfile(hb_path):
        return {"last_prune_at": 0, "last_backup_at": 0}
    try:
        with open(hb_path, "r", encoding="utf-8") as fh:
            obj = json.load(fh)
        return {
            "last_prune_at": int(obj.get("last_prune_at") or 0),
            "last_backup_at": int(obj.get("last_backup_at") or 0),
        }
    except (OSError, ValueError, TypeError):
        return {"last_prune_at": 0, "last_backup_at": 0}


def _write_heartbeat(
    data_dir: str,
    pending_projects: int,
    triggered: bool,
    last_prune_at: int,
    last_backup_at: int,
    reclaimed: int,
    backup_status: str,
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
        "backup_status": backup_status,
        "triggered": triggered,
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
            if not n.startswith("plugin-") and os.path.isdir(os.path.join(backup_root, n))
        ],
        reverse=True,
    )


def _trim_old_backups(data_dir: str, backup_root: str) -> list[str]:
    entries = _list_db_backup_dirs(backup_root)
    safe_trash = os.path.expanduser("~/.local/bin/safe-trash")
    warnings: list[str] = []
    for old in entries[_BACKUP_RETAIN_COUNT:]:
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


def _maybe_auto_backup(data_dir: str, now: int, last_backup_at: int) -> tuple[int, str]:
    if now - last_backup_at < _BACKUP_INTERVAL_SEC:
        return last_backup_at, "skipped_fresh"

    backup_root = os.path.join(data_dir, "backups")
    existing = _list_db_backup_dirs(backup_root)
    if len(existing) >= _BACKUP_HARD_CAP:
        _trim_old_backups(data_dir, backup_root)
        existing = _list_db_backup_dirs(backup_root)
        if len(existing) >= _BACKUP_HARD_CAP:
            log_event(
                data_dir,
                "gc",
                "auto_backup",
                level="warn",
                outcome="backup_cap_reached_run_cli_backup",
                details={"snapshots": len(existing), "cap": _BACKUP_HARD_CAP},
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

    _trim_old_backups(data_dir, backup_root)
    log_event(
        data_dir,
        "gc",
        "auto_backup",
        outcome="ok",
        details={"backup_dir": os.path.basename(bdir), "files": backed_up},
    )
    return now, "ok"


def main() -> int:
    t0 = time.monotonic()
    data_dir = ensure_data_layout(get_data_dir())
    now = int(time.time())
    pending_projects = 0
    hb = _read_heartbeat(data_dir)
    last_prune_at = hb["last_prune_at"]
    last_backup_at = hb["last_backup_at"]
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
            reclaimed += _reclaim_expired_leases(reg_r, data_dir, now)
            reg_r.execute("BEGIN IMMEDIATE;")
            reg_r.execute("DELETE FROM session_seen WHERE updated_at < ?", (now - 7 * 86400,))
            reg_r.execute("DELETE FROM gc_leases WHERE expires_at < ?", (now - 7 * 86400,))
            reg_r.execute("COMMIT;")
        finally:
            reg_r.close()

    last_backup_at, backup_status = _maybe_auto_backup(data_dir, now, last_backup_at)

    reg = open_registry_rw(data_dir)
    try:
        rows = reg.execute("SELECT project_id, has_pending_wal FROM projects").fetchall()
        set_pending: list[str] = []
        clear_pending: list[str] = []
        for r in rows:
            pid = str(r["project_id"])
            dbp = find_project_db_by_id(data_dir, pid)
            if not dbp or not os.path.exists(dbp):
                if int(r["has_pending_wal"]) != 0:
                    clear_pending.append(pid)
                continue
            pcon = open_proj_ro(dbp)
            if pcon is None:
                continue
            try:
                cnt_row = pcon.execute(
                    "SELECT COUNT(*) FROM wal_events WHERE project_id = ? AND processed_state = 'pending'",
                    (pid,),
                ).fetchone()
                cnt = int(cnt_row[0]) if cnt_row else 0
            finally:
                pcon.close()
            if cnt > 0:
                pending_projects += 1
                if int(r["has_pending_wal"]) == 0:
                    set_pending.append(pid)
            elif int(r["has_pending_wal"]) != 0:
                clear_pending.append(pid)

        if set_pending or clear_pending:
            reg.execute("BEGIN IMMEDIATE;")
            for pid in set_pending:
                reg.execute("UPDATE projects SET has_pending_wal = 1 WHERE project_id = ?", (pid,))
            for pid in clear_pending:
                reg.execute("UPDATE projects SET has_pending_wal = 0 WHERE project_id = ?", (pid,))
            reg.execute("COMMIT;")
    finally:
        reg.close()

    triggered = pending_projects > 0 and len(sys.argv) > 1
    _write_heartbeat(data_dir, pending_projects, triggered, last_prune_at, last_backup_at, reclaimed, backup_status)
    log_event(
        data_dir,
        "gc",
        "gc_gate",
        duration_ms=(time.monotonic() - t0) * 1000.0,
        outcome="triggered" if triggered else "idle",
        details={
            "pending_projects": pending_projects,
            "reclaimed_leases": reclaimed,
            "pruned": pruned,
            "backup_status": backup_status,
            "triggered": triggered,
        },
    )
    if not triggered:
        return 0

    os.execvp(sys.argv[1], sys.argv[1:])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
