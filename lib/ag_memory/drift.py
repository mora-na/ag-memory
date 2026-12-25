"""Bounded drift checking, branch promotion, and deadline-aware tier-0 sweep."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import sqlite3
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .config import (
    ensure_dir_secure,
    load_config,
    open_file_secure,
    write_file_atomic_secure,
)
from .db import open_proj_ro, open_proj_rw, open_registry_rw
from .git_ctx import (
    is_branch_memory_merged,
    is_valid_git_sha,
    normalize_rel_path,
    resolve_workspace,
    root_has_source_files,
    run_git_ro,
    symbol_exists,
)
from .memory_crud import _upsert_conflict_alert, resolve_project_for_op
from .telemetry import log_event

_MAX_REPO_FALLBACK_SYMBOLS = 10
_REPO_FALLBACK_TIMEOUT_SEC = 0.5


def _rem_timeout(deadline: float | None, default_cap: float) -> float | None:
    if deadline is None:
        return default_cap
    rem = deadline - time.monotonic()
    if rem <= 0.0:
        return None
    return min(default_cap, max(0.05, rem))


def _parse_name_only_paths(stdout: str, root_path: str) -> set[str]:
    changed: set[str] = set()
    for line in stdout.splitlines():
        raw = line.strip().strip('"')
        if not raw:
            continue
        norm = normalize_rel_path(raw, root_path)
        if norm:
            changed.add(norm)
    return changed


def check_memory_drift(
    root_path: str,
    is_git: bool,
    paths: list[str],
    symbols: list[str],
    verified_sha: str | None,
    *,
    allow_repo_fallback: bool = False,
    deadline: float | None = None,
    skip_git_check: bool = False,
    file_cache: dict[str, str | None] | None = None,
    sha_diff_cache: dict[str, set[str] | None] | None = None,
    dirty_paths_cache: dict[str, set[str] | None] | None = None,
    sha_cum_cache: dict[str, frozenset[str]] | None = None,
) -> str | None:
    """Safely check path & symbol drift with secret exclusion, per-sweep caching & timeout isolation."""
    from .scrub import is_secret_path

    if deadline is not None and time.monotonic() >= deadline:
        return None
    if not root_path or not os.path.isdir(root_path):
        return None
    if is_git and not skip_git_check:
        t_chk = _rem_timeout(deadline, 0.8)
        if t_chk is None:
            return None
        chk = run_git_ro(root_path, ["rev-parse", "--is-inside-work-tree"], timeout=t_chk)
        if chk.returncode != 0:
            return None

    real_root = os.path.realpath(root_path)
    clean_paths = [normalize_rel_path(p, root_path) for p in paths if p and not p.startswith("-")]
    clean_paths = [p for p in clean_paths if p and not is_secret_path(p, root_path=real_root)]
    # If all referenced paths were secret files, never probe them as existence/symbol oracles
    if paths and not clean_paths:
        return None
    existing_targets: list[str] = []
    if clean_paths:
        for rel in clean_paths:
            full = real_root if rel == "." else os.path.realpath(os.path.join(real_root, rel))
            if is_secret_path(full, root_path=real_root):
                continue
            within_root = full == real_root or full.startswith(real_root.rstrip(os.sep) + os.sep)
            if within_root and (os.path.isfile(full) or os.path.isdir(full)):
                existing_targets.append(full)
            else:
                return "path_missing"

    if symbols:
        if clean_paths and existing_targets:
            fallback_used = 0
            for sym in symbols:
                if deadline is not None and time.monotonic() >= deadline:
                    return None
                t_sym = _rem_timeout(deadline, 0.8)
                if t_sym is None:
                    return None
                found = symbol_exists(existing_targets, sym, timeout=t_sym, file_cache=file_cache)
                if found is True:
                    continue
                if found is None:
                    return None
                if allow_repo_fallback and fallback_used < _MAX_REPO_FALLBACK_SYMBOLS:
                    fallback_used += 1
                    t_fb = _rem_timeout(deadline, _REPO_FALLBACK_TIMEOUT_SEC)
                    if t_fb is None:
                        return None
                    fb_found = symbol_exists([real_root], sym, timeout=t_fb)
                    if fb_found is True:
                        continue
                    if fb_found is None:
                        return None
                return "symbol_missing"
        elif not clean_paths and root_has_source_files(real_root):
            for sym in symbols:
                if deadline is not None and time.monotonic() >= deadline:
                    return None
                t_sym = _rem_timeout(deadline, 0.8)
                if t_sym is None:
                    return None
                found = symbol_exists([real_root], sym, timeout=t_sym)
                if found is None:
                    return None
                if found is False:
                    return "symbol_missing"

    if is_git and verified_sha and is_valid_git_sha(verified_sha) and clean_paths:
        verified_sha = verified_sha.strip()
        skip_committed_diff = bool(
            sha_cum_cache is not None
            and verified_sha in sha_cum_cache
            and not _paths_intersect_dirty(clean_paths, root_path, sha_cum_cache[verified_sha])
        )
        if not skip_committed_diff:
            if sha_diff_cache is not None:
                if verified_sha not in sha_diff_cache:
                    t_diff = _rem_timeout(deadline, 1.0)
                    if t_diff is None:
                        return None
                    diff_n = run_git_ro(root_path, ["diff", "--name-only", verified_sha, "HEAD"], timeout=t_diff)
                    if diff_n.returncode != 0:
                        sha_diff_cache[verified_sha] = None
                    else:
                        sha_diff_cache[verified_sha] = _parse_name_only_paths(diff_n.stdout, root_path)
                changed_committed = sha_diff_cache.get(verified_sha)
                if changed_committed is None:
                    return None
                if _paths_intersect_dirty(clean_paths, root_path, changed_committed):
                    return "file_modified"
            else:
                t_diff = _rem_timeout(deadline, 0.8)
                if t_diff is None:
                    return None
                diff_q = run_git_ro(
                    root_path, ["diff", "--quiet", verified_sha, "HEAD", "--", *clean_paths], timeout=t_diff
                )
                if diff_q.returncode == 1:
                    return "file_modified"
                if diff_q.returncode != 0:
                    return None

        # Also detect uncommitted dirty modifications on cited paths (cached per sweep when available)
        if dirty_paths_cache is not None:
            if "wt" not in dirty_paths_cache:
                t_wt = _rem_timeout(deadline, 0.5)
                if t_wt is not None:
                    wt_n = run_git_ro(root_path, ["diff", "--name-only", "HEAD"], timeout=t_wt)
                    if wt_n.returncode == 0:
                        dirty_paths_cache["wt"] = _parse_name_only_paths(wt_n.stdout, root_path)
                    else:
                        dirty_paths_cache["wt"] = None
            dirty_set = dirty_paths_cache.get("wt")
            if dirty_set and _paths_intersect_dirty(clean_paths, root_path, dirty_set):
                return "file_modified"
        else:
            t_wt = _rem_timeout(deadline, 0.4)
            if t_wt is not None:
                wt_q = run_git_ro(root_path, ["diff", "--quiet", "HEAD", "--", *clean_paths], timeout=t_wt)
                if wt_q.returncode == 1:
                    return "file_modified"
    return "ok"


def _collect_dirty_paths(root_path: str) -> tuple[set[str], bool]:
    """Run one bounded `git status --porcelain=v1 -uno` and return (dirty_paths, ok)."""
    st = run_git_ro(root_path, ["status", "--porcelain=v1", "-uno"], timeout=0.4)
    if st.returncode != 0:
        return set(), False
    dirty: set[str] = set()
    for line in st.stdout.splitlines():
        if len(line) < 4:
            continue
        raw = line[3:].strip()
        if not raw:
            continue
        parts = raw.split(" -> ") if " -> " in raw else [raw]
        for p in parts:
            p_clean = p.strip().strip('"')
            norm = normalize_rel_path(p_clean, root_path)
            if norm:
                dirty.add(norm)
    return dirty, True


def _paths_intersect_dirty(mem_paths: list[str], root_path: str, dirty_paths: set[str] | frozenset[str]) -> bool:
    if not mem_paths or not dirty_paths:
        return False
    for mp in mem_paths:
        norm = normalize_rel_path(str(mp), root_path)
        if not norm:
            continue
        if norm == "." or norm in dirty_paths:
            return True
        if any(dp.startswith(norm + "/") or norm.startswith(dp + "/") for dp in dirty_paths):
            return True
    return False


def _build_sha_cumulative_cache(
    root_path: str,
    target_shas: set[str],
    deadline: float | None,
) -> dict[str, frozenset[str]]:
    """Build cumulative changed-file sets along first-parent history in one git log call."""
    if len(target_shas) < 3:
        return {}
    t_log = _rem_timeout(deadline, 0.6)
    if t_log is None:
        return {}
    res = run_git_ro(
        root_path,
        [
            "log",
            "--first-parent",
            "--diff-merges=first-parent",
            "--no-renames",
            "--name-only",
            "-n",
            "200",
            "--format=@@SHA:%H",
        ],
        timeout=t_log,
    )
    if res.returncode != 0:
        return {}
    cum: dict[str, frozenset[str]] = {}
    acc: set[str] = set()
    for line in res.stdout.splitlines():
        raw = line.strip()
        if not raw:
            continue
        if raw.startswith("@@SHA:"):
            sha = raw[6:].strip()
            if sha in target_shas and sha not in cum:
                cum[sha] = frozenset(acc)
                if len(cum) == len(target_shas):
                    break
            continue
        norm = normalize_rel_path(raw.strip('"'), root_path)
        if norm:
            acc.add(norm)
    return cum


def _record_gc_complete_heartbeat(data_dir: str, project_id: str, now: int) -> None:
    """Update gc_heartbeat.json with GC completion timestamp under lock and clear stale backoff counters."""
    import fcntl

    from .config import ensure_dir_secure, open_file_secure

    hb_path = os.path.join(data_dir, "gc_heartbeat.json")
    locks_dir = ensure_dir_secure(os.path.join(data_dir, "locks"), 0o700)
    lock_path = os.path.join(locks_dir, "gc_heartbeat.lock")
    lfd: int | None = None
    try:
        lfd = open_file_secure(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(lfd, fcntl.LOCK_EX)
        payload: dict[str, Any] = {}
        if os.path.isfile(hb_path):
            try:
                with open(hb_path, "r", encoding="utf-8") as fh:
                    loaded = json.load(fh)
                if isinstance(loaded, dict):
                    payload = loaded
            except (OSError, ValueError, TypeError):
                payload = {}
        prev_complete = int(payload.get("last_gc_complete_at") or 0)
        if int(now) >= prev_complete:
            iso_now = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(now))
            payload["last_gc_complete_at"] = int(now)
            payload["last_gc_complete_iso"] = iso_now
            payload["last_gc_project_id"] = str(project_id)
            if not payload.get("checked_at"):
                payload["checked_at"] = int(now)
                payload["checked_iso"] = iso_now
        if int(payload.get("consecutive_failures") or 0) > 0:
            payload["consecutive_failures"] = 0
            payload["next_retry_at"] = 0
            payload["last_evaluated_spawn_at"] = max(
                int(payload.get("last_evaluated_spawn_at") or 0),
                int(payload.get("last_spawn_at") or 0),
                int(now),
            )
        write_file_atomic_secure(hb_path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n", 0o600)
    except OSError:
        pass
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


def _mark_sweep_registry(
    data_dir: str,
    project_id: str,
    *,
    last_sweep_sha: str | None = None,
    last_sweep_at: int | None = None,
    last_seen_at: int | None = None,
    last_gc_at: int | None = None,
) -> None:
    sets: list[str] = []
    params: list[int | str] = []
    if last_sweep_sha is not None:
        sets.append("last_sweep_sha = ?")
        params.append(last_sweep_sha)
    if last_sweep_at is not None:
        sets.append("last_sweep_at = ?")
        params.append(int(last_sweep_at))
    if last_seen_at is not None:
        sets.append("last_seen_at = ?")
        params.append(int(last_seen_at))
    if last_gc_at is not None:
        sets.append("last_gc_at = ?")
        params.append(int(last_gc_at))
    if not sets:
        return
    params.append(project_id)
    reg = open_registry_rw(data_dir)
    try:
        reg.execute("BEGIN IMMEDIATE;")
        reg.execute(f"UPDATE projects SET {', '.join(sets)} WHERE project_id = ?", params)
        reg.execute("COMMIT;")
    except BaseException:
        try:
            reg.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        raise
    finally:
        reg.close()


def tier0_sweep(
    data_dir: str,
    workspace_path: str,
    force: bool = False,
    *,
    deadline_sec: float | None = None,
    mark_gc_complete: bool = False,
) -> dict[str, Any]:
    """Run two-phase lock-free branch promotion + cached dirty-aware, deadline-bounded drift verification."""
    t0 = time.monotonic()
    cfg = load_config(data_dir)
    dcfg = cfg.get("drift") or {}
    if deadline_sec is not None:
        eff_deadline_sec: float | None = float(deadline_sec)
    elif force:
        eff_deadline_sec = None
    elif mark_gc_complete:
        eff_deadline_sec = float(dcfg.get("gc_sweep_deadline_sec", 15))
    else:
        eff_deadline_sec = float(dcfg.get("session_sweep_deadline_ms", 800)) / 1000.0
    deadline = (t0 + max(0.05, eff_deadline_sec)) if eff_deadline_sec is not None else None

    resolved = resolve_project_for_op(data_dir, workspace_path=workspace_path, create=False)
    if resolved is None:
        return {"status": "skipped", "reason": "unrecognized_workspace"}
    ctx, dbp = resolved
    if not os.path.exists(dbp):
        return {"status": "skipped", "reason": "no_db"}

    reg = open_registry_rw(data_dir)
    try:
        prow = reg.execute("SELECT last_sweep_sha FROM projects WHERE project_id = ?", (ctx.project_id,)).fetchone()
    finally:
        reg.close()

    if not os.path.isdir(ctx.root_path):
        return {"status": "skipped", "reason": "unreachable_root"}

    raw_sweep_sha = str(prow["last_sweep_sha"] or "") if prow else ""
    was_dirty_sweep = raw_sweep_sha.endswith(":dirty")
    prev_sweep_sha = raw_sweep_sha[: -len(":dirty")] if was_dirty_sweep else raw_sweep_sha
    same_sha = bool((not force) and ctx.is_git and ctx.head_sha and prev_sweep_sha == ctx.head_sha)
    dirty_paths: set[str] = set()
    status_ok = False
    recheck_ids: set[str] = set()
    if (not force) and ctx.is_git:
        dirty_paths, status_ok = _collect_dirty_paths(ctx.root_path)
        if same_sha:
            con_chk = open_proj_ro(dbp)
            if con_chk is not None:
                try:
                    fm_clause = (
                        "(pinned = 0 AND drift_status = 'file_modified')"
                        if was_dirty_sweep
                        else "(pinned = 0 AND drift_status = 'file_modified' AND verified_sha = ?)"
                    )
                    recheck_params: tuple[Any, ...] = (
                        (ctx.project_id, ctx.project_id)
                        if was_dirty_sweep
                        else (ctx.project_id, ctx.head_sha or "", ctx.project_id)
                    )
                    recheck_rows = con_chk.execute(
                        f"""
                        SELECT id FROM memories
                        WHERE project_id = ? AND status = 'active'
                          AND (
                            (pinned = 0 AND drift_status IN ('path_missing', 'symbol_missing'))
                            OR {fm_clause}
                            OR (pinned = 1 AND id IN (
                                SELECT supersedes_id FROM memories
                                WHERE project_id = ? AND status = 'conflict'
                                  AND tags_json LIKE '%"drift-alert"%'
                                  AND why_context LIKE 'tier0_sweep detected %'
                                  AND supersedes_id IS NOT NULL
                            ))
                          )
                        """,
                        recheck_params,
                    ).fetchall()
                    recheck_ids = {str(r["id"]) for r in recheck_rows}
                finally:
                    con_chk.close()
        if same_sha and (not status_ok or not dirty_paths) and not recheck_ids:
            now_c = int(time.time())
            if was_dirty_sweep and status_ok and not dirty_paths and ctx.head_sha:
                _mark_sweep_registry(
                    data_dir,
                    ctx.project_id,
                    last_sweep_sha=ctx.head_sha,
                    last_gc_at=now_c if mark_gc_complete else None,
                )
            elif mark_gc_complete:
                _mark_sweep_registry(data_dir, ctx.project_id, last_gc_at=now_c)
            if mark_gc_complete:
                _record_gc_complete_heartbeat(data_dir, ctx.project_id, now_c)
            return {"status": "cached", "project_id": ctx.project_id, "head_sha": ctx.head_sha}

    if ctx.is_git:
        chk_t = _rem_timeout(deadline, 0.8)
        if chk_t is None:
            return {"status": "skipped", "reason": "deadline_exceeded"}
        chk = run_git_ro(ctx.root_path, ["rev-parse", "--is-inside-work-tree"], timeout=chk_t)
        if chk.returncode != 0:
            return {"status": "skipped", "reason": "unreachable_git"}

    con_ro = open_proj_ro(dbp)
    if con_ro is None:
        return {"status": "skipped", "reason": "db_unavailable"}
    try:
        rows = con_ro.execute(
            "SELECT id, scope_branch, pinned, drift_status, drifted_since, title, paths_json, symbols_json, base_sha, verified_sha, content_hash, updated_at, verified_at "
            "FROM memories WHERE project_id = ? AND status = 'active' "
            "ORDER BY verified_at ASC, pinned DESC",
            (ctx.project_id,),
        ).fetchall()
    finally:
        con_ro.close()

    now = int(time.time())
    on_default = (not ctx.is_git) or (ctx.branch == ctx.default_branch)
    allow_fallback = bool(force or mark_gc_complete)
    dirty_only = bool(same_sha and (dirty_paths or recheck_ids))
    promotions_plan: list[tuple[str, str, int]] = []
    drift_plan: list[tuple[str, str, int, str, int]] = []
    pinned_alert_plan: list[tuple[str, str, str, list[str], list[str], str]] = []
    pin_ok_ids: list[str] = []
    ok_checked_ids: list[tuple[str, int, str, int]] = []
    skipped_timeout = 0
    checked_count = 0
    file_cache: dict[str, str | None] = {}
    sha_diff_cache: dict[str, set[str] | None] = {ctx.head_sha: set()} if (ctx.head_sha and not force) else {}
    dirty_paths_cache: dict[str, set[str] | None] = {"wt": dirty_paths} if status_ok else {}
    distinct_shas = {
        str(r["verified_sha"]).strip()
        for r in rows
        if r["verified_sha"] and is_valid_git_sha(str(r["verified_sha"])) and str(r["verified_sha"]).strip() != (ctx.head_sha or "")
    }
    sha_cum_cache: dict[str, frozenset[str]] = (
        _build_sha_cumulative_cache(ctx.root_path, distinct_shas, deadline)
        if (ctx.is_git and not dirty_only and len(distinct_shas) >= 3)
        else {}
    )

    for r in rows:
        mem_id = str(r["id"])
        row_updated_at = int(r["updated_at"] or 0)
        row_verified_at = int(r["verified_at"] or 0)
        row_ver_sha = str(r["verified_sha"] or "")
        paths = json.loads(r["paths_json"] or "[]")
        symbols = json.loads(r["symbols_json"] or "[]")
        is_pin = int(r["pinned"]) == 1
        r_branch = str(r["scope_branch"])
        eff_branch = r_branch

        if dirty_only and (mem_id not in recheck_ids) and not _paths_intersect_dirty(paths, ctx.root_path, dirty_paths):
            continue

        if deadline is not None and time.monotonic() >= deadline:
            skipped_timeout += 1
            continue

        checked_count += 1
        try:
            if (
                (not dirty_only)
                and (not is_pin)
                and (on_default or force)
                and r_branch not in ("*", ctx.default_branch)
                and ctx.is_git
                and is_branch_memory_merged(
                    ctx.root_path,
                    r_branch,
                    ctx.default_branch,
                    r["base_sha"],
                    r["verified_sha"],
                    paths,
                    deadline=deadline,
                )
            ):
                promotions_plan.append((mem_id, str(r["content_hash"]), row_updated_at))
                eff_branch = "*"

            should_check = (eff_branch in ("*", ctx.default_branch)) if on_default else (eff_branch == ctx.branch)
            if should_check:
                drift = check_memory_drift(
                    ctx.root_path,
                    ctx.is_git,
                    paths,
                    symbols,
                    r["verified_sha"],
                    allow_repo_fallback=allow_fallback,
                    deadline=deadline,
                    skip_git_check=True,
                    file_cache=file_cache,
                    sha_diff_cache=sha_diff_cache,
                    dirty_paths_cache=dirty_paths_cache,
                    sha_cum_cache=sha_cum_cache,
                )
                if drift is None:
                    skipped_timeout += 1
                    continue
                cur_drifted_since = int(r["drifted_since"] or 0)
                if is_pin:
                    if drift in ("path_missing", "symbol_missing"):
                        fp = f"{drift}:{r['verified_sha'] or ''}:{','.join(paths)}:{','.join(symbols)}"
                        pinned_alert_plan.append((mem_id, drift, str(r["title"]), paths, symbols, fp))
                    elif drift == "ok":
                        pin_ok_ids.append(mem_id)
                elif (
                    drift != str(r["drift_status"])
                    or (drift in ("path_missing", "symbol_missing") and cur_drifted_since <= 0)
                    or (drift == "ok" and cur_drifted_since != 0)
                ):
                    drift_plan.append((mem_id, drift, row_updated_at, row_ver_sha, row_verified_at))
                elif drift == "ok" and (paths or symbols):
                    # Only refresh verified_at when actual paths or symbols are verified ok;
                    # pathless/symbol-less and drifted/file_modified memories must keep aging into review queues.
                    ok_checked_ids.append((mem_id, row_updated_at, row_ver_sha, row_verified_at))
        except (OSError, subprocess.SubprocessError):
            skipped_timeout += 1
            continue

    promoted = 0
    drift_flagged = 0
    pinned_alerts = 0
    if promotions_plan or drift_plan or pinned_alert_plan or pin_ok_ids or ok_checked_ids:
        con = open_proj_rw(dbp)
        try:
            con.execute("BEGIN IMMEDIATE;")
            for mem_id, c_hash, exp_upd in promotions_plan:
                dup = con.execute(
                    "SELECT id FROM memories WHERE project_id = ? AND scope_branch = '*' AND content_hash = ?",
                    (ctx.project_id, c_hash),
                ).fetchone()
                if dup is not None:
                    cur = con.execute(
                        "UPDATE memories SET status = 'superseded', updated_at = ? "
                        "WHERE id = ? AND status = 'active' AND pinned = 0 AND updated_at = ?",
                        (now, mem_id, exp_upd),
                    )
                else:
                    cur = con.execute(
                        "UPDATE memories SET scope_branch = '*', updated_at = ? "
                        "WHERE id = ? AND status = 'active' AND pinned = 0 AND updated_at = ?",
                        (now, mem_id, exp_upd),
                    )
                if (cur.rowcount or 0) > 0:
                    promoted += 1

            for mem_id, drift, exp_upd, exp_sha, exp_ver_at in drift_plan:
                if drift in ("path_missing", "symbol_missing"):
                    cur = con.execute(
                        "UPDATE memories SET drift_status = ?, "
                        "drifted_since = CASE WHEN drifted_since > 0 THEN drifted_since ELSE ? END, "
                        "verified_at = ? WHERE id = ? AND status = 'active' AND pinned = 0 "
                        "AND updated_at = ? AND COALESCE(verified_sha, '') = ? AND verified_at = ?",
                        (drift, now, now, mem_id, exp_upd, exp_sha, exp_ver_at),
                    )
                    if (cur.rowcount or 0) > 0:
                        drift_flagged += 1
                elif drift == "ok":
                    con.execute(
                        "UPDATE memories SET drift_status = ?, drifted_since = 0, verified_at = ? "
                        "WHERE id = ? AND status = 'active' AND pinned = 0 "
                        "AND updated_at = ? AND COALESCE(verified_sha, '') = ? AND verified_at = ?",
                        (drift, now, mem_id, exp_upd, exp_sha, exp_ver_at),
                    )
                else:
                    con.execute(
                        "UPDATE memories SET drift_status = ?, verified_at = ? "
                        "WHERE id = ? AND status = 'active' AND pinned = 0 "
                        "AND updated_at = ? AND COALESCE(verified_sha, '') = ? AND verified_at = ?",
                        (drift, now, mem_id, exp_upd, exp_sha, exp_ver_at),
                    )

            for mem_id, exp_upd, exp_sha, exp_ver_at in ok_checked_ids:
                con.execute(
                    "UPDATE memories SET verified_at = ? "
                    "WHERE id = ? AND status = 'active' AND pinned = 0 "
                    "AND updated_at = ? AND COALESCE(verified_sha, '') = ? AND verified_at = ?",
                    (now, mem_id, exp_upd, exp_sha, exp_ver_at),
                )

            for mem_id in pin_ok_ids:
                # Auto-archive ONLY drift alerts emitted by tier0_sweep; never touch semantic contradiction conflicts
                con.execute(
                    "UPDATE memories SET status = 'archived', updated_at = ? "
                    "WHERE project_id = ? AND status = 'conflict' AND supersedes_id = ? "
                    "AND tags_json LIKE '%\"drift-alert\"%' AND why_context LIKE 'tier0_sweep detected %'",
                    (now, ctx.project_id, mem_id),
                )

            for mem_id, drift, title, paths, symbols, fp in pinned_alert_plan:
                _, created = _upsert_conflict_alert(
                    con,
                    ctx.project_id,
                    mem_id,
                    f"Pinned rule drift ({drift}): {title}"[:140],
                    f"Referenced paths/symbols changed on {ctx.branch}; verify redline {mem_id} against live code.",
                    f"tier0_sweep detected {drift}",
                    paths,
                    symbols,
                    ["drift-alert"],
                    now,
                    drift_fingerprint=fp,
                    scope_branch="*",
                )
                if created:
                    pinned_alerts += 1
            con.execute("COMMIT;")
        except BaseException:
            try:
                con.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise
        finally:
            con.close()

    # Do not poison last_sweep_sha on feature branches or DETACHED HEAD where default-branch/'*' memories were skipped.
    # Tag ':dirty' when the working tree had uncommitted changes so a subsequent git checkout heals file_modified rows
    # even when their verified_sha != HEAD, while clean repos still return instant cached.
    is_detached = bool(ctx.is_git and ctx.branch.startswith("DETACHED:"))
    has_dirty_wt = bool(ctx.is_git and status_ok and dirty_paths)
    live_head_matches = True
    if ctx.is_git and ctx.head_sha:
        live_ctx = resolve_workspace(ctx.root_path, ctx.root_path)
        live_head_matches = bool(live_ctx is not None and live_ctx.head_sha == ctx.head_sha)
    if ctx.is_git and ctx.head_sha and on_default and skipped_timeout == 0 and not is_detached and live_head_matches:
        sweep_sha_update: str | None = f"{ctx.head_sha}:dirty" if has_dirty_wt else ctx.head_sha
    else:
        sweep_sha_update = None
    sweep_at_update = now if (sweep_sha_update is not None or (not ctx.is_git and skipped_timeout == 0)) else None
    seen_update = None if mark_gc_complete else (now if sweep_sha_update is not None else None)
    gc_update = now if mark_gc_complete else None
    _mark_sweep_registry(
        data_dir,
        ctx.project_id,
        last_sweep_sha=sweep_sha_update,
        last_sweep_at=sweep_at_update,
        last_seen_at=seen_update,
        last_gc_at=gc_update,
    )
    if mark_gc_complete:
        _record_gc_complete_heartbeat(data_dir, ctx.project_id, now)

    dur_ms = (time.monotonic() - t0) * 1000.0
    res = {
        "status": "ok",
        "project_id": ctx.project_id,
        "checked": checked_count,
        "dirty_only": dirty_only,
        "promoted": promoted,
        "drift_flagged": drift_flagged,
        "drift_updated": len(drift_plan),
        "pinned_alerts": pinned_alerts,
        "skipped_timeout": skipped_timeout,
    }
    log_event(
        data_dir,
        "ops",
        "tier0_sweep",
        project_id=ctx.project_id,
        slug=ctx.slug,
        duration_ms=dur_ms,
        outcome="ok",
        details={
            "checked": checked_count,
            "dirty_only": dirty_only,
            "promoted": promoted,
            "drift_updated": len(drift_plan),
            "drift_flagged": drift_flagged,
            "pinned_alerts": pinned_alerts,
            "skipped_timeout": skipped_timeout,
            "force": bool(force),
            "mark_gc_complete": bool(mark_gc_complete),
        },
    )
    return res


@contextlib.contextmanager
def try_acquire_sweep_lock(data_dir: str, project_id: str) -> Iterator[bool]:
    """Try acquiring a non-blocking per-project flock to avoid concurrent sweep stampedes."""
    safe_pid = "".join(ch for ch in str(project_id or "unknown") if ch.isalnum() or ch in ("_", "-"))[:64] or "unknown"
    locks_dir = ensure_dir_secure(os.path.join(data_dir, "locks"), 0o700)
    lock_path = os.path.join(locks_dir, f"{safe_pid}.sweep.lock")
    fd = open_file_secure(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    acquired = False
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            acquired = True
        except BlockingIOError:
            acquired = False
        yield acquired
    finally:
        if acquired:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
        with contextlib.suppress(OSError):
            os.close(fd)


def spawn_detached_sweep(data_dir: str, root_path: str, project_id: str) -> bool:
    """Spawn a detached background tier0_sweep process if no sweep lock/stamp is active."""
    if not data_dir or not root_path or not os.path.isdir(root_path):
        return False
    safe_pid = "".join(ch for ch in str(project_id or "unknown") if ch.isalnum() or ch in ("_", "-"))[:64] or "unknown"
    locks_dir = ensure_dir_secure(os.path.join(data_dir, "locks"), 0o700)
    stamp_path = os.path.join(locks_dir, f"{safe_pid}.sweep.stamp")
    with try_acquire_sweep_lock(data_dir, project_id) as got:
        if not got:
            return False
        now = time.time()
        try:
            if os.path.isfile(stamp_path):
                prev_ts = float(Path(stamp_path).read_text(encoding="utf-8").strip() or "0")
                if (now - prev_ts) < 2.0:
                    return False
        except (OSError, ValueError):
            pass
        with contextlib.suppress(OSError):
            write_file_atomic_secure(stamp_path, f"{now:.3f}\n", 0o600)
    cli_path = Path(__file__).resolve().parents[2] / "bin" / "ag_memory_cli.py"
    if not cli_path.is_file():
        return False
    try:
        subprocess.Popen(
            [sys.executable, "-B", str(cli_path), "--data-dir", data_dir, "sweep", "--workspace", root_path],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
        return True
    except OSError:
        return False
