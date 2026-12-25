"""Structured append-only JSONL telemetry, reverse-tail log querying, and usage statistics."""

from __future__ import annotations

import calendar
import json
import math
import os
import re
import shutil
import sqlite3
import subprocess
import time
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any

from .config import ensure_dir_secure, load_config, open_file_secure
from .scrub import clip_text, scrub_text

_LOG_FILE_PREFIX = "events-"
_LOG_FILE_SUFFIX = ".jsonl"
_LOG_NAME_RE = re.compile(r"^events-(\d{4}-\d{2})(?:-(\d{3}))?\.jsonl$")
_DEFAULT_MAX_FILE_BYTES = 5 * 1024 * 1024
_VALID_LEVELS = {"info", "warn", "error"}
_MAX_BYTES_CACHE: dict[str, tuple[int, int]] = {}


def _get_max_log_bytes(data_dir: str) -> int:
    cfg_file = os.path.join(data_dir, "config.json")
    try:
        st = os.stat(cfg_file)
        cached = _MAX_BYTES_CACHE.get(cfg_file)
        if cached and cached[0] == st.st_mtime_ns:
            return cached[1]
        val = int(load_config(data_dir).get("telemetry", {}).get("max_file_bytes", _DEFAULT_MAX_FILE_BYTES))
        _MAX_BYTES_CACHE[cfg_file] = (st.st_mtime_ns, val)
        return val
    except OSError:
        _MAX_BYTES_CACHE.pop(cfg_file, None)
        return _DEFAULT_MAX_FILE_BYTES
    except Exception:  # noqa: BLE001 — fail-open
        return _DEFAULT_MAX_FILE_BYTES


def _logs_dir(data_dir: str) -> str:
    return os.path.join(data_dir, "logs")


def _month_key(ts: float) -> str:
    return time.strftime("%Y-%m", time.localtime(ts))


def _month_end_ts(month_key: str) -> int | None:
    try:
        year_s, mon_s = month_key.split("-", 1)
        year = int(year_s)
        mon = int(mon_s)
        last_day = calendar.monthrange(year, mon)[1]
        return int(time.mktime((year, mon, last_day, 23, 59, 59, 0, 0, -1)))
    except (ValueError, OverflowError):
        return None


def _sanitize_details(details: dict[str, Any] | None) -> dict[str, Any]:
    if not details or not isinstance(details, dict):
        return {}
    out: dict[str, Any] = {}
    for k, v in list(details.items())[:20]:
        ks = scrub_text(str(k), 48)
        if not ks:
            continue
        if isinstance(v, bool) or v is None or isinstance(v, int):
            out[ks] = v
        elif isinstance(v, float):
            out[ks] = round(v, 2) if math.isfinite(v) else 0.0
        elif isinstance(v, (list, tuple)):
            items: list[Any] = []
            for elem in v[:10]:
                if isinstance(elem, (bool, int)):
                    items.append(elem)
                elif isinstance(elem, float):
                    items.append(round(elem, 2) if math.isfinite(elem) else 0.0)
                else:
                    items.append(scrub_text(str(elem), 64))
            out[ks] = items
        else:
            out[ks] = scrub_text(str(v), 160)
    raw = json.dumps(out, ensure_ascii=False, separators=(",", ":"))
    if len(raw) <= 600:
        return out
    trimmed: dict[str, Any] = {}
    for k, v in out.items():
        trimmed[k] = v
        if len(json.dumps(trimmed, ensure_ascii=False, separators=(",", ":"))) > 560:
            trimmed.pop(k, None)
            trimmed["_truncated"] = True
            break
    return trimmed


def log_event(
    data_dir: str,
    component: str,
    event: str,
    *,
    level: str = "info",
    project_id: str = "",
    slug: str = "",
    conv_hash: str = "",
    duration_ms: float | None = None,
    outcome: str = "",
    details: dict[str, Any] | None = None,
    error: str | None = None,
) -> None:
    """Append a single scrubbed JSONL telemetry record; strictly fail-open."""
    if not data_dir:
        return
    try:
        now = time.time()
        now_int = int(now)
        lvl = level.lower() if level and level.lower() in _VALID_LEVELS else "info"
        rec: dict[str, Any] = {
            "ts": now_int,
            "ts_iso": datetime.fromtimestamp(now_int).astimezone().isoformat(timespec="seconds"),
            "level": lvl,
            "component": scrub_text(str(component or "unknown"), 48),
            "event": scrub_text(str(event or "unknown"), 64),
        }
        if project_id:
            rec["project_id"] = scrub_text(str(project_id), 48)
        if slug:
            rec["slug"] = scrub_text(str(slug), 48)
        if conv_hash:
            rec["conv_hash"] = scrub_text(str(conv_hash), 32)
        if duration_ms is not None and math.isfinite(float(duration_ms)):
            rec["duration_ms"] = round(max(0.0, float(duration_ms)), 2)
        if outcome:
            rec["outcome"] = scrub_text(str(outcome), 64)
        clean_details = _sanitize_details(details)
        if clean_details:
            rec["details"] = clean_details
        if error:
            rec["error"] = scrub_text(str(error), 200)

        ldir = ensure_dir_secure(_logs_dir(data_dir), 0o700)
        mkey = _month_key(now)
        max_bytes = _get_max_log_bytes(data_dir)
        base_path = os.path.join(ldir, f"{_LOG_FILE_PREFIX}{mkey}{_LOG_FILE_SUFFIX}")
        lpath = base_path
        if os.path.isfile(base_path):
            try:
                if os.path.getsize(base_path) >= max_bytes:
                    seq = 1
                    while seq <= 999:
                        cand = os.path.join(ldir, f"{_LOG_FILE_PREFIX}{mkey}-{seq:03d}{_LOG_FILE_SUFFIX}")
                        if not os.path.isfile(cand) or os.path.getsize(cand) < max_bytes:
                            lpath = cand
                            break
                        seq += 1
            except OSError:
                pass
        fd = open_file_secure(lpath, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            line = (json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
            os.write(fd, line)
        finally:
            os.close(fd)
    except Exception:  # noqa: BLE001 — telemetry must never break callers
        return


def _list_log_files(data_dir: str, cutoff_ts: int) -> list[tuple[str, str]]:
    ldir = _logs_dir(data_dir)
    if not os.path.isdir(ldir):
        return []
    cutoff_month = _month_key(cutoff_ts)
    parsed: list[tuple[str, int, str]] = []
    try:
        names = os.listdir(ldir)
    except OSError:
        return []
    for name in names:
        m = _LOG_NAME_RE.match(name)
        if not m:
            continue
        mkey = m.group(1)
        if mkey < cutoff_month:
            continue
        seq = int(m.group(2)) if m.group(2) else 0
        full = os.path.join(ldir, name)
        if os.path.isfile(full) and not os.path.islink(full):
            parsed.append((mkey, seq, full))
    # Sort newest first: higher month first, then higher rotation seq (-001 before base 0)
    parsed.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return [(mkey, full) for mkey, _seq, full in parsed]


def _iter_lines_reverse(file_path: str, chunk_size: int = 65536):
    """Yield lines from EOF backward without loading the entire file into memory."""
    try:
        sz = os.path.getsize(file_path)
    except OSError:
        return
    if sz <= 0:
        return
    try:
        with open(file_path, "rb") as fh:
            pos = sz
            carry = b""
            while pos > 0:
                read_len = min(chunk_size, pos)
                pos -= read_len
                fh.seek(pos)
                buf = fh.read(read_len) + carry
                lines = buf.split(b"\n")
                carry = lines[0]
                for raw in reversed(lines[1:]):
                    if raw.strip():
                        yield raw.decode("utf-8", errors="replace")
            if carry.strip():
                yield carry.decode("utf-8", errors="replace")
    except OSError:
        return


def _component_matches(actual: str, filt: str) -> bool:
    if not filt:
        return True
    a = actual.lower()
    f = filt.lower()
    return a == f or a.startswith(f + ":")


def query_logs(
    data_dir: str,
    *,
    days: int = 7,
    level: str | None = None,
    component: str | None = None,
    project_id: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """Query recent JSONL telemetry events (returns chronological tail up to `limit`)."""
    eff_days = max(1, min(int(days or 7), 365))
    eff_limit = max(1, min(int(limit or 50), 200))
    now = int(time.time())
    cutoff_ts = now - eff_days * 86400
    lvl_f = level.strip().lower() if level else ""
    comp_f = component.strip().lower() if component else ""
    proj_f = project_id.strip() if project_id else ""

    files = _list_log_files(data_dir, cutoff_ts)
    matched: list[dict[str, Any]] = []
    total_scanned = 0
    files_checked = 0

    for _mkey, fpath in files:
        files_checked += 1
        stop_file = False
        for raw_line in _iter_lines_reverse(fpath):
            total_scanned += 1
            try:
                obj = json.loads(raw_line)
            except ValueError:
                continue
            if not isinstance(obj, dict):
                continue
            ts = int(obj.get("ts") or 0)
            if ts and ts < cutoff_ts:
                stop_file = True
                break
            if lvl_f and str(obj.get("level") or "").lower() != lvl_f:
                continue
            if comp_f and not _component_matches(str(obj.get("component") or ""), comp_f):
                continue
            if proj_f and str(obj.get("project_id") or "") != proj_f:
                continue
            matched.append(obj)
            if len(matched) >= eff_limit:
                break
        if len(matched) >= eff_limit or stop_file:
            break

    matched.reverse()
    return {
        "days": eff_days,
        "limit": eff_limit,
        "files_checked": files_checked,
        "total_scanned": total_scanned,
        "count": len(matched),
        "events": matched,
    }


def _percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = (len(sorted_vals) - 1) * p
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return round(sorted_vals[lo], 2)
    return round(sorted_vals[lo] * (hi - idx) + sorted_vals[hi] * (idx - lo), 2)


def _has_surfaced_columns(con: sqlite3.Connection) -> bool:
    try:
        cols = {str(r[1]) for r in con.execute("PRAGMA table_info(memory_hits)").fetchall()}
        return "surfaced_count" in cols and "last_surfaced_at" in cols
    except sqlite3.Error:
        return False


def _row_int(row: sqlite3.Row, col: str, default: int = 0) -> int:
    try:
        val = row[col]
        return int(val) if val is not None else default
    except (IndexError, KeyError, TypeError, ValueError):
        return default


def collect_stats(
    data_dir: str,
    *,
    workspace_path: str | None = None,
    project_id: str | None = None,
    days: int = 7,
) -> dict[str, Any]:
    """Aggregate live DB health, recall funnel, GC leases, and JSONL telemetry metrics."""
    from .db import find_project_db_by_id, open_proj_ro, open_registry_ro
    from .git_ctx import register_or_resolve_project, resolve_workspace

    eff_days = max(1, min(int(days or 7), 365))
    now = int(time.time())
    cutoff_ts = now - eff_days * 86400

    target_pid: str | None = project_id.strip() if project_id else None
    reg = open_registry_ro(data_dir)
    if reg is None:
        return {"initialized": False, "days": eff_days, "projects": []}

    prows: list[sqlite3.Row] = []
    lease_stats: dict[str, Any] = {
        "total_batches": 0,
        "committed": 0,
        "aborted": 0,
        "active": 0,
        "total_wal_distilled": 0,
        "avg_batch_sec": 0.0,
    }
    session_stats: dict[str, Any] = {
        "total_sessions": 0,
        "isolated_sessions": 0,
        "surfaced_sessions": 0,
    }
    try:
        if workspace_path and not target_pid:
            ctx = resolve_workspace(workspace_path, workspace_path)
            if ctx is None:
                return {"initialized": True, "days": eff_days, "error": "excluded_or_invalid_workspace", "projects": []}
            ctx = register_or_resolve_project(reg, ctx, create=False)
            target_pid = ctx.project_id
        if target_pid:
            prows = reg.execute("SELECT * FROM projects WHERE project_id = ?", (target_pid,)).fetchall()
            lrows = reg.execute(
                "SELECT * FROM gc_leases WHERE project_id = ? AND expires_at >= ?",
                (target_pid, cutoff_ts),
            ).fetchall()
            srows = reg.execute(
                "SELECT is_isolated_gate, surfaced_ids_json FROM session_seen WHERE project_id = ? AND updated_at >= ?",
                (target_pid, cutoff_ts),
            ).fetchall()
        else:
            prows = reg.execute("SELECT * FROM projects ORDER BY last_seen_at DESC LIMIT 25").fetchall()
            lrows = reg.execute("SELECT * FROM gc_leases WHERE expires_at >= ?", (cutoff_ts,)).fetchall()
            srows = reg.execute(
                "SELECT is_isolated_gate, surfaced_ids_json FROM session_seen WHERE updated_at >= ?",
                (cutoff_ts,),
            ).fetchall()
    finally:
        reg.close()

    lease_ttl_fallback = int(load_config(data_dir).get("gc", {}).get("lease_ttl_sec", 600))
    durs: list[float] = []
    for lr in lrows:
        lease_stats["total_batches"] += 1
        ca = lr["committed_at"]
        try:
            ev_ids = json.loads(lr["event_ids_json"] or "[]")
        except (ValueError, TypeError):
            ev_ids = []
        if ca is None:
            if int(lr["expires_at"]) < now:
                lease_stats["aborted"] += 1
            else:
                lease_stats["active"] += 1
        elif int(ca) <= 0:
            lease_stats["aborted"] += 1
        else:
            lease_stats["committed"] += 1
            lease_stats["total_wal_distilled"] += len(ev_ids)
            claimed_at = _row_int(lr, "claimed_at", 0)
            started = claimed_at if claimed_at > 0 else (int(lr["expires_at"]) - lease_ttl_fallback)
            if int(ca) >= started:
                durs.append(float(int(ca) - started))
    if durs:
        lease_stats["avg_batch_sec"] = round(sum(durs) / len(durs), 2)

    for sr in srows:
        session_stats["total_sessions"] += 1
        if int(sr["is_isolated_gate"]) == 1:
            session_stats["isolated_sessions"] += 1
        try:
            sids = json.loads(sr["surfaced_ids_json"] or "[]")
        except (ValueError, TypeError):
            sids = []
        if sids:
            session_stats["surfaced_sessions"] += 1

    projects_out: list[dict[str, Any]] = []
    for pr in prows:
        pid = str(pr["project_id"])
        dbp = find_project_db_by_id(data_dir, pid)
        pinfo: dict[str, Any] = {
            "project_id": pid,
            "slug": str(pr["slug"]),
            "default_branch": str(pr["default_branch"]),
            "has_pending_wal": _row_int(pr, "has_pending_wal", 0),
            "pending_wal_count": _row_int(pr, "pending_wal_count", 0),
            "oldest_pending_at": _row_int(pr, "oldest_pending_at", 0),
            "last_gc_at": _row_int(pr, "last_gc_at", 0),
            "db_size_bytes": os.path.getsize(dbp) if (dbp and os.path.exists(dbp)) else 0,
            "active_memories": 0,
            "by_layer": {},
            "by_kind": {},
            "pinned_memories": 0,
            "open_conflicts": 0,
            "drift_breakdown": {},
            "wal_counts": {},
            "oldest_pending_age_hours": 0.0,
            "memory_hits": {
                "total_surfaced": 0,
                "total_get_hits": 0,
                "adoption_rate": 0.0,
                "top_surfaced": [],
                "top_hits": [],
            },
        }
        if dbp and os.path.exists(dbp):
            con = open_proj_ro(dbp)
            if con is not None:
                try:
                    by_layer: dict[str, int] = {}
                    by_kind: dict[str, int] = {}
                    drift_b: dict[str, int] = {}
                    active_total = 0
                    pinned_total = 0
                    conflict_total = 0
                    for r in con.execute(
                        "SELECT status, layer, kind, drift_status, pinned, COUNT(*) c FROM memories WHERE project_id = ? GROUP BY 1,2,3,4,5",
                        (pid,),
                    ).fetchall():
                        c = int(r["c"])
                        st = str(r["status"])
                        if st == "conflict":
                            conflict_total += c
                        elif st == "active":
                            active_total += c
                            by_layer[str(r["layer"])] = by_layer.get(str(r["layer"]), 0) + c
                            by_kind[str(r["kind"])] = by_kind.get(str(r["kind"]), 0) + c
                            drift_b[str(r["drift_status"])] = drift_b.get(str(r["drift_status"]), 0) + c
                            if int(r["pinned"]) == 1:
                                pinned_total += c
                    pinfo["active_memories"] = active_total
                    pinfo["by_layer"] = by_layer
                    pinfo["by_kind"] = by_kind
                    pinfo["pinned_memories"] = pinned_total
                    pinfo["open_conflicts"] = conflict_total
                    pinfo["drift_breakdown"] = drift_b

                    wal_counts: dict[str, int] = {}
                    oldest_pending = 0
                    for r in con.execute(
                        "SELECT processed_state, COUNT(*) c, MIN(created_at) mn FROM wal_events WHERE project_id = ? GROUP BY processed_state",
                        (pid,),
                    ).fetchall():
                        st = str(r["processed_state"])
                        wal_counts[st] = int(r["c"])
                        if st == "pending" and r["mn"]:
                            oldest_pending = int(r["mn"])
                    pinfo["wal_counts"] = wal_counts
                    if oldest_pending > 0:
                        pinfo["oldest_pending_age_hours"] = round(max(0.0, (now - oldest_pending) / 3600.0), 1)

                    has_surf = _has_surfaced_columns(con)
                    hit_cols = {str(r[1]) for r in con.execute("PRAGMA table_info(memory_hits);").fetchall()}
                    has_split = "recall_hit_count" in hit_cols and "search_hit_count" in hit_cols
                    tot_recall_hits = 0
                    tot_search_hits = 0
                    if has_surf:
                        if has_split:
                            tot_row = con.execute(
                                "SELECT COALESCE(SUM(surfaced_count), 0), COALESCE(SUM(hit_count), 0), "
                                "COALESCE(SUM(recall_hit_count), 0), COALESCE(SUM(search_hit_count), 0), "
                                "COALESCE(SUM(MIN(recall_hit_count, surfaced_count)), 0) FROM memory_hits"
                            ).fetchone()
                            tot_surf = int(tot_row[0]) if tot_row else 0
                            tot_hits = int(tot_row[1]) if tot_row else 0
                            tot_recall_hits = int(tot_row[2]) if tot_row else 0
                            tot_search_hits = int(tot_row[3]) if tot_row else 0
                            capped_adopted = int(tot_row[4]) if tot_row else 0
                        else:
                            tot_row = con.execute(
                                "SELECT COALESCE(SUM(surfaced_count), 0), COALESCE(SUM(hit_count), 0), "
                                "COALESCE(SUM(MIN(hit_count, surfaced_count)), 0) FROM memory_hits"
                            ).fetchone()
                            tot_surf = int(tot_row[0]) if tot_row else 0
                            tot_hits = int(tot_row[1]) if tot_row else 0
                            capped_adopted = int(tot_row[2]) if tot_row else 0
                            tot_recall_hits = capped_adopted
                            tot_search_hits = max(0, tot_hits - tot_surf)
                        top_surf = [
                            {"id": str(r[0]), "surfaced": int(r[1]), "hits": int(r[2]), "title": clip_text(str(r[3]), 60)}
                            for r in con.execute(
                                """
                                SELECT h.memory_id, h.surfaced_count, h.hit_count, m.title
                                FROM memory_hits h JOIN memories m ON m.id = h.memory_id
                                WHERE h.surfaced_count > 0
                                ORDER BY h.surfaced_count DESC, h.hit_count DESC LIMIT 5
                                """
                            ).fetchall()
                        ]
                        top_hits = [
                            {"id": str(r[0]), "hits": int(r[1]), "surfaced": int(r[2]), "title": clip_text(str(r[3]), 60)}
                            for r in con.execute(
                                """
                                SELECT h.memory_id, h.hit_count, h.surfaced_count, m.title
                                FROM memory_hits h JOIN memories m ON m.id = h.memory_id
                                WHERE h.hit_count > 0
                                ORDER BY h.hit_count DESC, h.surfaced_count DESC LIMIT 5
                                """
                            ).fetchall()
                        ]
                    else:
                        tot_row = con.execute("SELECT COALESCE(SUM(hit_count), 0) FROM memory_hits").fetchone()
                        tot_surf = 0
                        tot_hits = int(tot_row[0]) if tot_row else 0
                        tot_search_hits = tot_hits
                        capped_adopted = 0
                        top_surf = []
                        top_hits = [
                            {"id": str(r[0]), "hits": int(r[1]), "surfaced": 0, "title": clip_text(str(r[2]), 60)}
                            for r in con.execute(
                                """
                                SELECT h.memory_id, h.hit_count, m.title
                                FROM memory_hits h JOIN memories m ON m.id = h.memory_id
                                WHERE h.hit_count > 0
                                ORDER BY h.hit_count DESC LIMIT 5
                                """
                            ).fetchall()
                        ]
                    fb_useful = 0
                    fb_dismissed = 0
                    fb_implicit = 0
                    has_fb = (
                        con.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'memory_feedback'").fetchone()
                        is not None
                    )
                    if has_fb:
                        fb_row = con.execute(
                            "SELECT COALESCE(SUM(useful_count), 0), COALESCE(SUM(dismissed_count), 0), COALESCE(SUM(implicit_adopt_count), 0) FROM memory_feedback"
                        ).fetchone()
                        if fb_row:
                            fb_useful = int(fb_row[0] or 0)
                            fb_dismissed = int(fb_row[1] or 0)
                            fb_implicit = int(fb_row[2] or 0)
                    adoption_rate = min(1.0, round(capped_adopted / tot_surf, 4)) if tot_surf > 0 else 0.0
                    pinfo["memory_hits"] = {
                        "window": "all_time",
                        "total_surfaced": tot_surf,
                        "total_get_hits": tot_hits,
                        "recall_hit_count": tot_recall_hits,
                        "search_hit_count": tot_search_hits,
                        "adopted_unique_sum": capped_adopted,
                        "adoption_rate": adoption_rate,
                        "useful_count": fb_useful,
                        "dismissed_count": fb_dismissed,
                        "implicit_adopt_count": fb_implicit,
                        "top_surfaced": top_surf,
                        "top_hits": top_hits,
                    }
                finally:
                    con.close()
        projects_out.append(pinfo)

    # Aggregate JSONL telemetry
    log_files = _list_log_files(data_dir, cutoff_ts)
    all_log_files = _list_log_files(data_dir, 0)
    total_log_bytes_all = 0
    for _mk, af in all_log_files:
        try:
            total_log_bytes_all += os.path.getsize(af)
        except OSError:
            pass
    total_log_bytes = 0
    ev_by_comp: Counter[str] = Counter()
    error_count = 0
    warn_count = 0
    hook_latencies: dict[str, list[float]] = defaultdict(list)
    pre_inv_total = 0
    pre_inv_surfaced = 0
    noise_savings: Counter[str] = Counter()
    mcp_calls: Counter[str] = Counter()
    mcp_errors: Counter[str] = Counter()
    events_in_window = 0

    for _mkey, fpath in log_files:
        try:
            total_log_bytes += os.path.getsize(fpath)
        except OSError:
            pass
        for raw_line in _iter_lines_reverse(fpath):
            try:
                obj = json.loads(raw_line)
            except ValueError:
                continue
            if not isinstance(obj, dict):
                continue
            ts = int(obj.get("ts") or 0)
            if ts and ts < cutoff_ts:
                break
            if target_pid and str(obj.get("project_id") or "") != target_pid:
                continue
            events_in_window += 1
            lvl = str(obj.get("level") or "info").lower()
            comp = str(obj.get("component") or "unknown")
            ev = str(obj.get("event") or "unknown")
            outcome = str(obj.get("outcome") or "")
            ev_by_comp[comp] += 1
            if lvl == "error":
                error_count += 1
            elif lvl == "warn":
                warn_count += 1
            dur = obj.get("duration_ms")
            if comp.startswith("hook:") and isinstance(dur, (int, float)):
                hook_latencies[comp].append(float(dur))
            if comp == "hook:pre-invocation" and ev != "hook_error" and outcome != "isolated":
                pre_inv_total += 1
                det = obj.get("details") or {}
                if isinstance(det, dict) and (int(det.get("formal") or 0) + int(det.get("staging") or 0)) > 0:
                    pre_inv_surfaced += 1
            if outcome in ("deduped_edit", "skipped_readonly", "skipped_empty_stop"):
                noise_savings[outcome] += 1
            if comp.startswith("mcp:"):
                key = f"{comp}:{ev}"
                mcp_calls[key] += 1
                if lvl == "error" or outcome == "error":
                    mcp_errors[key] += 1

    hook_perf = {
        comp: {
            "count": len(vals),
            "p50_ms": _percentile(sorted(vals), 0.50),
            "p95_ms": _percentile(sorted(vals), 0.95),
        }
        for comp, vals in sorted(hook_latencies.items())
    }

    heartbeat: dict[str, Any] = {}
    hb_path = os.path.join(data_dir, "gc_heartbeat.json")
    if os.path.isfile(hb_path):
        try:
            with open(hb_path, "r", encoding="utf-8") as fh:
                hb_obj = json.load(fh)
            if isinstance(hb_obj, dict):
                heartbeat = hb_obj
        except (OSError, ValueError):
            heartbeat = {}

    return {
        "initialized": True,
        "days": eff_days,
        "generated_at": datetime.fromtimestamp(now).astimezone().isoformat(timespec="seconds"),
        "projects": projects_out,
        "gc_leases": lease_stats,
        "session_seen": session_stats,
        "gc_heartbeat": heartbeat,
        "telemetry": {
            "events_in_window": events_in_window,
            "error_count": error_count,
            "warn_count": warn_count,
            "events_by_component": dict(ev_by_comp.most_common(20)),
            "hook_latency": hook_perf,
            "pre_invocation_recall": {
                "total": pre_inv_total,
                "surfaced": pre_inv_surfaced,
                "rate": round(pre_inv_surfaced / pre_inv_total, 4) if pre_inv_total > 0 else 0.0,
            },
            "noise_savings": dict(noise_savings),
            "mcp_calls": dict(mcp_calls.most_common(20)),
            "mcp_errors": dict(mcp_errors),
            "log_files": {
                "count": len(log_files),
                "total_bytes": total_log_bytes,
                "count_all": len(all_log_files),
                "total_bytes_all": total_log_bytes_all,
            },
        },
    }


def _evict_log_file(data_dir: str, ldir: str, fpath: str, name: str) -> tuple[bool, str | None]:
    """Cross-platform safe trash chain (never direct unlink): safe-trash -> /usr/bin/trash -> gio trash -> trash-put -> .expired/."""
    candidates: list[list[str]] = []
    safe_trash = shutil.which("safe-trash") or os.path.expanduser("~/.local/bin/safe-trash")
    if safe_trash and os.path.isfile(safe_trash) and os.access(safe_trash, os.X_OK):
        candidates.append([safe_trash, fpath])
    if os.path.isfile("/usr/bin/trash") and os.access("/usr/bin/trash", os.X_OK):
        candidates.append(["/usr/bin/trash", fpath])
    gio = shutil.which("gio")
    if gio:
        candidates.append([gio, "trash", fpath])
    trash_put = shutil.which("trash-put")
    if trash_put:
        candidates.append([trash_put, fpath])

    for cmd in candidates:
        try:
            proc = subprocess.run(cmd, text=True, capture_output=True, check=False)
            if proc.returncode == 0:
                return True, None
        except OSError:
            continue

    exp_dir = ensure_dir_secure(os.path.join(ldir, ".expired"), 0o700)
    dst = os.path.join(exp_dir, f"{name}.{int(time.time())}")
    try:
        os.replace(fpath, dst)
        log_event(
            data_dir,
            "gc",
            "log_prune",
            level="warn",
            outcome="quarantined_expired",
            details={"file": name},
        )
        return False, f"{name}: quarantined_to_expired"
    except OSError as exc:
        log_event(
            data_dir,
            "gc",
            "log_prune",
            level="warn",
            outcome="trash_deferred",
            details={"file": name, "reason": str(exc)},
        )
        return False, f"{name}: trash_deferred"


def prune_old_logs(data_dir: str, retain_days: int = 90) -> dict[str, Any]:
    """Move JSONL log files older than `retain_days` to Trash via safe cross-platform chain (never direct unlink)."""
    ldir = _logs_dir(data_dir)
    if not os.path.isdir(ldir):
        return {"pruned": 0, "warnings": []}
    cutoff_ts = int(time.time()) - max(7, int(retain_days)) * 86400
    pruned = 0
    warnings: list[str] = []
    try:
        names = sorted(os.listdir(ldir))
    except OSError as exc:
        return {"pruned": 0, "warnings": [f"listdir_failed: {exc}"]}

    for name in names:
        m = _LOG_NAME_RE.match(name)
        if not m:
            continue
        mkey = m.group(1)
        end_ts = _month_end_ts(mkey)
        if end_ts is None or end_ts >= cutoff_ts:
            continue
        fpath = os.path.join(ldir, name)
        ok, warn = _evict_log_file(data_dir, ldir, fpath, name)
        if ok:
            pruned += 1
        elif warn:
            warnings.append(warn)
    return {"pruned": pruned, "warnings": warnings}
