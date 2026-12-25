"""PostToolUse and Stop hook WAL capture handlers for ag-memory."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import re
import sqlite3
import sys
import time
from collections.abc import Iterator
from typing import Any

from .hook_recall import (
    _atomic_flush_user_why,
    _classify_isolation,
    _conv_hash,
    _workspace_list,
)


@contextlib.contextmanager
def _try_project_lock(data_dir: str, project_id: str, timeout_sec: float = 0.25) -> Iterator[bool]:
    """Bounded non-stalling advisory lock for hook-side pending stats sync to avoid racing GC."""
    from ag_memory.config import ensure_dir_secure, open_file_secure

    locks_dir = ensure_dir_secure(os.path.join(data_dir, "locks"), 0o700)
    safe_pid = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(project_id or "default"))[:80] or "default"
    lock_path = os.path.join(locks_dir, f"{safe_pid}.lock")
    fd = open_file_secure(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    acquired = False
    deadline = time.monotonic() + max(0.0, float(timeout_sec))
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except OSError as exc:
                if exc.errno not in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                    raise
                if time.monotonic() >= deadline:
                    break
                time.sleep(0.015)
        yield acquired
    finally:
        if acquired:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
        with contextlib.suppress(OSError):
            os.close(fd)


def _sync_stats_locked(data_dir: str, con: sqlite3.Connection, project_id: str, now: int) -> None:
    from ag_memory.db import sync_project_pending_stats

    with _try_project_lock(data_dir, project_id, timeout_sec=0.25):
        sync_project_pending_stats(data_dir, con, project_id, last_seen_at=now)


def _subagent_has_file_edits(data_dir: str, project_id: str, conv_id: str) -> bool:
    from ag_memory.db import find_project_db_by_id, open_proj_ro

    dbp = find_project_db_by_id(data_dir, project_id)
    if not dbp or not os.path.exists(dbp):
        return False
    con = open_proj_ro(dbp)
    if con is None:
        return False
    try:
        row = con.execute(
            "SELECT 1 FROM wal_events WHERE project_id = ? AND conversation_id = ? AND event_type = 'file_edit' LIMIT 1",
            (project_id, conv_id),
        ).fetchone()
        return row is not None
    finally:
        con.close()


def _scrub_payload_recursive(val: Any, redact_fn: Any) -> Any:
    if isinstance(val, str):
        red_v, _ = redact_fn(val, max_len=1600)
        return red_v
    if isinstance(val, dict):
        return {str(k): _scrub_payload_recursive(v, redact_fn) for k, v in val.items()}
    if isinstance(val, list):
        return [_scrub_payload_recursive(item, redact_fn) for item in val]
    return val


def _safe_scope_branch(branch: str) -> str:
    from ag_memory.scrub import gitleaks_clean, scrub_text

    clean_br = scrub_text(str(branch or "*"), 80) or "*"
    ok_gl, _ = gitleaks_clean(clean_br)
    return clean_br if ok_gl else "[REDACTED_BRANCH]"


def _parse_failed_cats(raw: str) -> list[str]:
    val = str(raw or "").strip()
    if not val:
        return []
    if val.startswith("["):
        try:
            arr = json.loads(val)
            if isinstance(arr, list):
                return [str(x).strip() for x in arr if str(x).strip()][:4]
        except (ValueError, TypeError):
            pass
    return [val]


def _serialize_failed_cats(cats: list[str]) -> str:
    dedup: list[str] = []
    for c in cats:
        cs = str(c).strip()
        if cs and cs not in dedup:
            dedup.append(cs)
    dedup = dedup[-4:]
    if not dedup:
        return ""
    if len(dedup) == 1:
        return dedup[0]
    return json.dumps(dedup, ensure_ascii=False)


def _append_wal(
    data_dir: str,
    ctx: Any,
    conv_id: str,
    event_type: str,
    tool_name: str,
    target_paths: list[str],
    payload_obj: dict[str, Any],
) -> None:
    from ag_memory.db import (
        find_project_db_by_id,
        open_proj_rw,
        open_registry_rw,
        project_db_path,
        recompute_wal_episode,
    )
    from ag_memory.git_ctx import compute_verified_binding, register_or_resolve_project
    from ag_memory.scrub import clip_text, redact_with_gitleaks

    safe_payload: dict[str, Any] = _scrub_payload_recursive(payload_obj, redact_with_gitleaks)
    safe_branch = _safe_scope_branch(ctx.branch)
    safe_paths: list[str] = []
    for tp in target_paths[:16]:
        tp_s = str(tp)
        red_tp, flagged = redact_with_gitleaks(tp_s, max_len=300)
        if not flagged:
            safe_paths.append(red_tp)
    target_paths = safe_paths
    payload_str = clip_text(json.dumps(safe_payload, ensure_ascii=False), 2000)

    reg = open_registry_rw(data_dir)
    try:
        ctx = register_or_resolve_project(reg, ctx, create=True)
    finally:
        reg.close()

    dbp = find_project_db_by_id(data_dir, ctx.project_id) or project_db_path(data_dir, ctx.slug, ctx.project_id)
    now = int(time.time())
    base_sha: str | None = None
    if ctx.is_git and event_type in ("plan_why", "turn_stop"):
        base_sha, _ = compute_verified_binding(ctx.root_path, ctx.default_branch, target_paths, True, need_verified=False)

    bump_edit_seq = event_type in ("user_why", "plan_why", "file_edit", "cmd_fail", "cmd_fix")
    con = open_proj_rw(dbp)
    try:
        con.execute("BEGIN IMMEDIATE;")
        coalesced = False
        if event_type == "cmd_fail":
            cur_cat = str(safe_payload.get("cat") or "")
            cur_cmd = str(safe_payload.get("cmd") or "")
            cur_err = str(safe_payload.get("err") or "")
            cur_err_prefix = cur_err[:80]
            prev_fails = con.execute(
                """
                SELECT id, payload_json FROM wal_events
                WHERE project_id = ? AND conversation_id = ? AND event_type = 'cmd_fail'
                  AND processed_state = 'pending'
                ORDER BY id DESC LIMIT 10
                """,
                (ctx.project_id, conv_id),
            ).fetchall()
            for pf in prev_fails:
                try:
                    old_p = json.loads(str(pf["payload_json"] or "{}"))
                except (ValueError, TypeError):
                    continue
                if (
                    str(old_p.get("cat") or "") == cur_cat
                    and str(old_p.get("cmd") or "") == cur_cmd
                    and str(old_p.get("err") or "")[:80] == cur_err_prefix
                ):
                    old_p["repeat_count"] = int(old_p.get("repeat_count") or 1) + 1
                    if len(cur_err) > len(str(old_p.get("err") or "")):
                        old_p["err"] = cur_err
                    con.execute(
                        "UPDATE wal_events SET head_sha = ?, payload_json = ?, created_at = ? WHERE id = ?",
                        (ctx.head_sha, clip_text(json.dumps(old_p, ensure_ascii=False), 2000), now, int(pf["id"])),
                    )
                    coalesced = True
                    break

        if not coalesced:
            con.execute(
                """
                INSERT INTO wal_events(
                    project_id, conversation_id, scope_branch, base_sha, head_sha, is_dirty,
                    event_type, tool_name, target_paths, payload_json, lease_id, processed_state, created_at
                ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, NULL, 'pending', ?)
                """,
                (
                    ctx.project_id,
                    conv_id,
                    safe_branch,
                    base_sha,
                    ctx.head_sha,
                    event_type,
                    tool_name,
                    json.dumps(target_paths[:16], ensure_ascii=False),
                    payload_str,
                    now,
                ),
            )
        recompute_wal_episode(
            con,
            ctx.project_id,
            conv_id,
            bump_edit_seq=bump_edit_seq,
            mark_stop_synced=(event_type == "turn_stop"),
        )
        con.execute("COMMIT;")
        _sync_stats_locked(data_dir, con, ctx.project_id, now)
    except BaseException:
        try:
            con.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        raise
    finally:
        con.close()


def _extract_transcript_failure(obj: dict[str, Any], ec: int) -> str:
    msg = f"Command exited with code {ec}"
    for key in ("stderr", "error", "output", "content"):
        raw = str(obj.get(key) or "").strip()
        if raw:
            if raw.startswith(msg):
                return raw[:400]
            return f"{msg}: {raw}"[:400]
    return msg


def _inspect_cmd_exit_from_transcript(transcript_path: str, step_idx: int | None = None) -> tuple[str, str | None]:
    """Inspect structured exit_code in transcript JSONL; return ('found'|'missing', fail_msg_or_None)."""
    if not transcript_path or not os.path.isfile(transcript_path) or step_idx is None:
        return "missing", None
    try:
        sz = os.path.getsize(transcript_path)
    except OSError:
        return "missing", None
    if sz <= 0:
        return "missing", None

    for window in (65536, 262144, 1048576, 4194304):
        start = max(0, sz - window)
        try:
            with open(transcript_path, "rb") as fh:
                fh.seek(start)
                chunk = fh.read().decode("utf-8", errors="replace")
        except OSError:
            return "missing", None
        lines = [ln for ln in chunk.splitlines() if ln.strip()]
        if start > 0:
            if len(lines) <= 1:
                continue
            lines = lines[1:]

        parsed_objs: list[dict[str, Any]] = []
        for raw_ln in reversed(lines):
            try:
                obj = json.loads(raw_ln)
            except ValueError:
                continue
            if isinstance(obj, dict):
                parsed_objs.append(obj)

        min_seen: int | None = None
        saw_step_match = False
        saw_done_no_code = False
        for obj in parsed_objs:
            si = obj.get("step_index")
            if si is None:
                si = obj.get("stepIndex")
            if isinstance(si, int) and not isinstance(si, bool):
                min_seen = si if min_seen is None else min(min_seen, si)
                if si == step_idx:
                    saw_step_match = True
                    ec = obj.get("exitCode") if "exitCode" in obj else obj.get("exit_code")
                    if isinstance(ec, int) and not isinstance(ec, bool):
                        return "found", (None if ec == 0 else _extract_transcript_failure(obj, ec))
                    m = re.search(r"Command exited with code (\d+)", str(obj.get("content") or "")[:400])
                    if m:
                        code_num = int(m.group(1))
                        return "found", (None if code_num == 0 else _extract_transcript_failure(obj, code_num))
                    if str(obj.get("status") or "").upper() == "DONE":
                        saw_done_no_code = True
        if saw_step_match:
            return ("found", None) if saw_done_no_code else ("missing", None)
        if start > 0 and (min_seen is None or min_seen > step_idx):
            continue
        return "missing", None
    return "missing", None


def _read_cmd_exit_from_transcript(transcript_path: str, step_idx: int | None = None) -> str | None:
    """Read structured integer exit_code from transcript JSONL with dynamic window expansion."""
    _state, fail_msg = _inspect_cmd_exit_from_transcript(transcript_path, step_idx)
    return fail_msg


_PENDING_CMD_TTL_SEC = 600
_PENDING_CMD_MAX_CONVS = 32
_PENDING_CMD_MAX_PER_CONV = 16


def _pending_cmd_paths(data_dir: str) -> tuple[str, str]:
    return (
        os.path.join(data_dir, "pending_cmds.json"),
        os.path.join(data_dir, "pending_cmds.lock"),
    )


def _load_pending_cmds(qpath: str) -> dict[str, list[dict[str, Any]]]:
    try:
        with open(qpath, encoding="utf-8") as fh:
            raw = json.load(fh)
        if isinstance(raw, dict):
            return {str(k): v for k, v in raw.items() if isinstance(v, list)}
    except (OSError, ValueError, TypeError):
        pass
    return {}


def _save_pending_cmds(qpath: str, data: dict[str, list[dict[str, Any]]]) -> None:
    from ag_memory.config import open_file_secure

    os.makedirs(os.path.dirname(qpath), mode=0o700, exist_ok=True)
    tmp_path = f"{qpath}.tmp"
    encoded = json.dumps(data, ensure_ascii=False).encode("utf-8")
    fd = open_file_secure(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(encoded)
            fh.flush()
    except OSError:
        return
    os.replace(tmp_path, qpath)


def _prune_pending_cmds(data: dict[str, list[dict[str, Any]]], now: int) -> bool:
    changed = False
    for k in list(data.keys()):
        fresh = [
            e
            for e in data[k]
            if isinstance(e, dict) and (now - int(e.get("ts") or 0)) <= _PENDING_CMD_TTL_SEC
        ]
        if len(fresh) != len(data[k]):
            changed = True
        if fresh:
            data[k] = fresh[-_PENDING_CMD_MAX_PER_CONV:]
        else:
            data.pop(k, None)
            changed = True
    if len(data) > _PENDING_CMD_MAX_CONVS:
        oldest_first = sorted(
            data.keys(),
            key=lambda k: max((int(e.get("ts") or 0) for e in data[k]), default=0),
        )
        for old_k in oldest_first[: len(data) - _PENDING_CMD_MAX_CONVS]:
            data.pop(old_k, None)
            changed = True
    return changed


def _enqueue_pending_cmd(data_dir: str, chash: str, entry: dict[str, Any]) -> None:
    from ag_memory.config import open_file_secure

    qpath, lock_path = _pending_cmd_paths(data_dir)
    os.makedirs(data_dir, mode=0o700, exist_ok=True)
    lfd = open_file_secure(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lfd, fcntl.LOCK_EX)
        now = int(time.time())
        data = _load_pending_cmds(qpath)
        _prune_pending_cmds(data, now)
        lst = data.setdefault(chash, [])
        raw_step = entry.get("step_idx")
        step_idx = raw_step if (isinstance(raw_step, int) and not isinstance(raw_step, bool)) else None
        if step_idx is not None:
            lst = [
                e
                for e in lst
                if not (
                    isinstance(e.get("step_idx"), int)
                    and not isinstance(e.get("step_idx"), bool)
                    and e.get("step_idx") == step_idx
                )
            ]
        lst.append(entry)
        data[chash] = lst[-_PENDING_CMD_MAX_PER_CONV:]
        if len(data) > _PENDING_CMD_MAX_CONVS:
            _prune_pending_cmds(data, now)
        _save_pending_cmds(qpath, data)
    except OSError:
        pass
    finally:
        try:
            fcntl.flock(lfd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(lfd)


def _apply_cmd_outcome(
    data_dir: str,
    ctx: Any,
    conv_id: str,
    chash: str,
    cat: str,
    skel: str,
    fail_msg: str,
) -> tuple[str, bool]:
    from ag_memory.db import open_registry_rw
    from ag_memory.scrub import gitleaks_clean, scrub_text

    reg = open_registry_rw(data_dir)
    prev_cats: list[str] = []
    try:
        srow = reg.execute("SELECT last_failed_cat FROM session_seen WHERE conv_hash = ?", (chash,)).fetchone()
        if srow is not None:
            prev_cats = _parse_failed_cats(str(srow["last_failed_cat"] or ""))
        if fail_msg:
            new_val = _serialize_failed_cats([*prev_cats, cat])
            reg.execute("BEGIN IMMEDIATE;")
            reg.execute(
                """
                INSERT INTO session_seen(conv_hash, project_id, is_isolated_gate, surfaced_ids_json, user_why, user_why_flushed, last_failed_cat, updated_at)
                VALUES (?, ?, 0, '[]', '', 0, ?, ?)
                ON CONFLICT(conv_hash) DO UPDATE SET last_failed_cat = excluded.last_failed_cat, updated_at = excluded.updated_at
                """,
                (chash, ctx.project_id, new_val, int(time.time())),
            )
            reg.execute("COMMIT;")
        elif cat in prev_cats:
            rem_cats = [c for c in prev_cats if c != cat]
            reg.execute("BEGIN IMMEDIATE;")
            reg.execute(
                "UPDATE session_seen SET last_failed_cat = ?, updated_at = ? WHERE conv_hash = ?",
                (_serialize_failed_cats(rem_cats), int(time.time()), chash),
            )
            reg.execute("COMMIT;")
    finally:
        reg.close()

    if fail_msg:
        user_why_pending = _atomic_flush_user_why(data_dir, chash, ctx.project_id, int(time.time()))
        if user_why_pending:
            _append_wal(data_dir, ctx, conv_id, "user_why", "run_command", [], {"why": user_why_pending})
        err_snip = scrub_text(fail_msg, 400)
        if err_snip:
            ok_err, _ = gitleaks_clean(err_snip)
            if not ok_err:
                err_snip = "[REDACTED_ERROR]"
        _append_wal(data_dir, ctx, conv_id, "cmd_fail", "run_command", [], {"cat": cat, "cmd": skel, "err": err_snip})
        return "cmd_fail", bool(user_why_pending)
    if cat in prev_cats:
        _append_wal(data_dir, ctx, conv_id, "cmd_fix", "run_command", [], {"cat": cat, "cmd": skel, "ok": True})
        return "cmd_fix", False
    return "cmd_ok", False


def _reconcile_pending_cmds(data_dir: str, conv_id: str, chash: str, transcript_path: str) -> None:
    """Resolve deferred run_command entries once Antigravity flushes exit_code to transcript.jsonl."""
    qpath, lock_path = _pending_cmd_paths(data_dir)
    if not os.path.isfile(qpath):
        return
    from ag_memory.config import open_file_secure

    resolved: list[tuple[int, dict[str, Any], str | None]] = []
    lfd = open_file_secure(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lfd, fcntl.LOCK_EX)
        now = int(time.time())
        data = _load_pending_cmds(qpath)
        changed = _prune_pending_cmds(data, now)
        cur_list = data.get(chash, [])
        if cur_list:
            remaining: list[dict[str, Any]] = []
            for e in cur_list:
                tp = str(e.get("transcript_path") or transcript_path)
                si_raw = e.get("step_idx")
                si = int(si_raw) if (isinstance(si_raw, int) and not isinstance(si_raw, bool)) else None
                state, fail_msg = _inspect_cmd_exit_from_transcript(tp, si)
                if state == "found":
                    resolved.append((si if si is not None else 0, e, fail_msg))
                    changed = True
                else:
                    remaining.append(e)
            if remaining:
                data[chash] = remaining[-_PENDING_CMD_MAX_PER_CONV:]
            else:
                data.pop(chash, None)
        if changed:
            _save_pending_cmds(qpath, data)
    except OSError:
        return
    finally:
        try:
            fcntl.flock(lfd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(lfd)

    if not resolved:
        return

    from ag_memory.db import open_registry_ro
    from ag_memory.git_ctx import register_or_resolve_project, resolve_workspace
    from ag_memory.telemetry import log_event

    resolved.sort(key=lambda item: item[0])
    for step_idx, entry, fail_msg in resolved:
        ws = str(entry.get("ws") or entry.get("root_path") or "")
        cat = str(entry.get("cat") or "")
        skel = str(entry.get("skel") or "")
        if not ws or not cat:
            continue
        ctx = resolve_workspace(ws, ws)
        if ctx is None:
            continue
        reg_ro = open_registry_ro(data_dir)
        if reg_ro is not None:
            try:
                ctx = register_or_resolve_project(reg_ro, ctx, create=False)
            finally:
                reg_ro.close()
        outcome, flushed_why = _apply_cmd_outcome(data_dir, ctx, conv_id, chash, cat, skel, fail_msg or "")
        if outcome in ("cmd_fail", "cmd_fix"):
            log_event(
                data_dir,
                "hook:post-tool-use",
                "cmd-reconciled",
                outcome=outcome,
                project_id=ctx.project_id,
                slug=ctx.slug,
                conv_hash=chash,
                details={"cat": cat, "step_idx": step_idx, "flushed_why": flushed_why},
            )


def _append_or_dedup_file_edit(
    data_dir: str,
    ctx: Any,
    conv_id: str,
    tool_name: str,
    rel_path: str,
    parent_conv_hash: str = "",
) -> str:
    """Cross-turn pending file_edit coalescing per (project_id, conversation_id, target_paths)."""
    from ag_memory.db import (
        find_project_db_by_id,
        open_proj_rw,
        open_registry_rw,
        project_db_path,
        recompute_wal_episode,
    )
    from ag_memory.git_ctx import register_or_resolve_project
    from ag_memory.scrub import (
        clip_text,
        gitleaks_clean,
        is_provably_benign_edit_payload,
    )

    target_json = json.dumps([rel_path], ensure_ascii=False)
    if not is_provably_benign_edit_payload(rel_path):
        ok_gl, _ = gitleaks_clean(rel_path)
        if not ok_gl:
            return "blocked_secret"

    reg = open_registry_rw(data_dir)
    try:
        ctx = register_or_resolve_project(reg, ctx, create=True)
    finally:
        reg.close()

    safe_branch = _safe_scope_branch(ctx.branch)
    dbp = find_project_db_by_id(data_dir, ctx.project_id) or project_db_path(data_dir, ctx.slug, ctx.project_id)
    now = int(time.time())
    outcome = "wal_appended"
    con = open_proj_rw(dbp)
    try:
        con.execute("BEGIN IMMEDIATE;")
        last_row = con.execute(
            "SELECT event_type FROM wal_events WHERE project_id = ? AND conversation_id = ? ORDER BY id DESC LIMIT 1",
            (ctx.project_id, conv_id),
        ).fetchone()
        crossed_turn = bool(last_row is not None and str(last_row["event_type"]) == "turn_stop")

        existing = con.execute(
            """
            SELECT id, payload_json FROM wal_events
            WHERE project_id = ? AND conversation_id = ? AND event_type = 'file_edit'
              AND processed_state = 'pending' AND target_paths = ?
            ORDER BY id DESC LIMIT 1
            """,
            (ctx.project_id, conv_id, target_json),
        ).fetchone()
        if existing is not None:
            try:
                old_p = json.loads(str(existing["payload_json"] or "{}"))
            except (ValueError, TypeError):
                old_p = {}
            old_turns = int(old_p.get("turns") or 1)
            new_p: dict[str, Any] = {
                "file": rel_path,
                "edits": int(old_p.get("edits") or 1) + 1,
                "turns": old_turns + (1 if crossed_turn else 0),
            }
            if parent_conv_hash:
                new_p["parent_conv"] = parent_conv_hash
            elif old_p.get("parent_conv"):
                new_p["parent_conv"] = str(old_p["parent_conv"])
            con.execute(
                "UPDATE wal_events SET head_sha = ?, payload_json = ?, created_at = ? WHERE id = ?",
                (ctx.head_sha, clip_text(json.dumps(new_p, ensure_ascii=False), 2000), now, int(existing["id"])),
            )
            outcome = "deduped_edit"
        else:
            payload_obj: dict[str, Any] = {"file": rel_path, "edits": 1, "turns": 1}
            if parent_conv_hash:
                payload_obj["parent_conv"] = parent_conv_hash
            con.execute(
                """
                INSERT INTO wal_events(
                    project_id, conversation_id, scope_branch, base_sha, head_sha, is_dirty,
                    event_type, tool_name, target_paths, payload_json, lease_id, processed_state, created_at
                ) VALUES (?, ?, ?, NULL, ?, 1, 'file_edit', ?, ?, ?, NULL, 'pending', ?)
                """,
                (
                    ctx.project_id,
                    conv_id,
                    safe_branch,
                    ctx.head_sha,
                    tool_name,
                    target_json,
                    clip_text(json.dumps(payload_obj, ensure_ascii=False), 2000),
                    now,
                ),
            )
        recompute_wal_episode(con, ctx.project_id, conv_id, bump_edit_seq=True)
        # Best-effort implicit adoption: if editing a file cited by a recently surfaced memory (<=600s), credit it once per session
        _record_implicit_adoption_tx(data_dir, con, ctx.project_id, conv_id, rel_path, now)
        con.execute("COMMIT;")
        _sync_stats_locked(data_dir, con, ctx.project_id, now)
    except BaseException:
        try:
            con.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        raise
    finally:
        con.close()
    return outcome


def _record_implicit_adoption_tx(
    data_dir: str,
    con: sqlite3.Connection,
    project_id: str,
    conv_id: str,
    rel_path: str,
    now: int,
) -> None:
    """Increment memory_feedback.implicit_adopt_count once per (session, memory) when editing a recently surfaced file."""
    if not rel_path or not conv_id or conv_id == "unknown":
        return
    from ag_memory.config import ensure_dir_secure, write_file_atomic_secure
    from ag_memory.db import open_registry_ro
    from ag_memory.git_ctx import normalize_rel_path

    has_fb = (
        con.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'memory_feedback'").fetchone()
        is not None
    )
    if not has_fb:
        return

    chash = _conv_hash(conv_id)
    reg_ro = open_registry_ro(data_dir)
    if reg_ro is None:
        return
    try:
        srow = reg_ro.execute(
            "SELECT surfaced_ids_json, updated_at FROM session_seen WHERE conv_hash = ?",
            (chash,),
        ).fetchone()
    finally:
        reg_ro.close()
    if srow is None or (now - int(srow["updated_at"] or 0)) > 600:
        return
    try:
        sids = [str(x) for x in json.loads(str(srow["surfaced_ids_json"] or "[]")) if str(x).startswith("M-")]
    except (ValueError, TypeError):
        return
    if not sids:
        return

    norm_edit = normalize_rel_path(rel_path)
    if not norm_edit:
        return

    stamp_path = os.path.join(ensure_dir_secure(os.path.join(data_dir, "locks"), 0o700), f"adopt_{chash}.json")
    already: set[str] = set()
    if os.path.isfile(stamp_path):
        try:
            with open(stamp_path, "r", encoding="utf-8") as fh:
                loaded = json.loads(fh.read())
            if isinstance(loaded, list):
                already = {str(x) for x in loaded}
        except (OSError, ValueError, TypeError):
            already = set()
    cand_ids = [mid for mid in sids if mid not in already]
    if not cand_ids:
        return

    placeholders = ",".join("?" for _ in cand_ids)
    rows = con.execute(
        f"SELECT id, paths_json FROM memories WHERE project_id = ? AND status = 'active' AND id IN ({placeholders})",
        [project_id, *cand_ids],
    ).fetchall()
    matched: list[str] = []
    for r in rows:
        try:
            mpaths = json.loads(str(r["paths_json"] or "[]"))
        except (ValueError, TypeError):
            continue
        for mp in mpaths:
            mpn = normalize_rel_path(str(mp))
            if mpn and (mpn == "." or mpn == norm_edit or norm_edit.startswith(mpn + "/") or mpn.startswith(norm_edit + "/")):
                matched.append(str(r["id"]))
                break
    if not matched:
        return
    for mid in matched:
        con.execute(
            """
            INSERT INTO memory_feedback(memory_id, useful_count, dismissed_count, implicit_adopt_count, last_feedback_at)
            VALUES (?, 0, 0, 1, ?)
            ON CONFLICT(memory_id) DO UPDATE SET
                implicit_adopt_count = memory_feedback.implicit_adopt_count + 1,
                last_feedback_at = excluded.last_feedback_at
            """,
            (mid, now),
        )
        already.add(mid)
    try:
        write_file_atomic_secure(stamp_path, json.dumps(sorted(already)[-40:]) + "\n", 0o600)
    except OSError:
        pass


def _handle_post_tool_use(payload: dict[str, Any], data_dir: str) -> dict[str, Any]:
    is_gc, _, is_subagent = _classify_isolation(payload)
    if is_gc:
        sys.stdout.write("{}\n")
        return {"outcome": "isolated", "skip_log": True}

    tool_call = payload.get("toolCall") or {}
    tool_name = str(tool_call.get("name") or "")
    args = tool_call.get("args") or {}
    err = str(payload.get("error") or "")
    conv_id = str(payload.get("conversationId") or "unknown")
    chash = _conv_hash(conv_id)
    parent_id = str(payload.get("parentConversationId") or "")
    parent_chash = _conv_hash(parent_id) if parent_id else ""
    ws_list = _workspace_list(payload)
    fallback_ws = ws_list[0] if ws_list else ""
    transcript_path = str(payload.get("transcriptPath") or "")
    _reconcile_pending_cmds(data_dir, conv_id, chash, transcript_path)

    if tool_name == "exit_plan_mode":
        from ag_memory.db import open_registry_ro
        from ag_memory.git_ctx import register_or_resolve_project, resolve_workspace
        from ag_memory.scrub import scrub_text

        plan_txt = scrub_text(str(args.get("plan") or ""), 1500)
        goal_txt = scrub_text(str(payload.get("lastUserInput") or ""), 350)
        ctx = resolve_workspace(fallback_ws, fallback_ws)
        if ctx is not None and (plan_txt or goal_txt):
            reg_ro = open_registry_ro(data_dir)
            if reg_ro is not None:
                try:
                    ctx = register_or_resolve_project(reg_ro, ctx, create=False)
                finally:
                    reg_ro.close()
            if is_subagent and not _subagent_has_file_edits(data_dir, ctx.project_id, conv_id):
                sys.stdout.write("{}\n")
                return {"outcome": "skipped_subagent", "project_id": ctx.project_id, "conv_hash": chash, "details": {"tool": tool_name}}
            user_why_pending = _atomic_flush_user_why(data_dir, chash, ctx.project_id, int(time.time()))
            if user_why_pending:
                _append_wal(data_dir, ctx, conv_id, "user_why", tool_name, [], {"why": user_why_pending})
            _append_wal(
                data_dir,
                ctx,
                conv_id,
                "plan_why",
                tool_name,
                [],
                {"why": goal_txt, "summary": plan_txt},
            )
            sys.stdout.write("{}\n")
            return {
                "outcome": "wal_appended",
                "project_id": ctx.project_id,
                "slug": ctx.slug,
                "conv_hash": chash,
                "details": {"tool": tool_name, "event_type": "plan_why", "flushed_why": bool(user_why_pending)},
            }
        sys.stdout.write("{}\n")
        return {"outcome": "skipped_empty", "conv_hash": chash, "details": {"tool": tool_name}}

    if tool_name in ("write_file", "edit_file"):
        if err:
            sys.stdout.write("{}\n")
            return {"outcome": "tool_error", "conv_hash": chash, "details": {"tool": tool_name}}
        from ag_memory.db import open_registry_ro
        from ag_memory.git_ctx import (
            normalize_rel_path,
            register_or_resolve_project,
            resolve_workspace,
        )
        from ag_memory.scrub import is_secret_path

        raw_path = str(args.get("Path") or args.get("TargetFile") or args.get("path") or args.get("file_path") or "")
        if not raw_path or is_secret_path(raw_path):
            sys.stdout.write("{}\n")
            return {"outcome": "skipped_secret_or_empty", "conv_hash": chash, "details": {"tool": tool_name}}

        abs_path = raw_path if os.path.isabs(raw_path) else os.path.join(fallback_ws or os.getcwd(), raw_path)
        ctx = resolve_workspace(abs_path, fallback_ws)
        if ctx is None:
            sys.stdout.write("{}\n")
            return {"outcome": "excluded_workspace", "conv_hash": chash, "details": {"tool": tool_name}}
        reg_ro = open_registry_ro(data_dir)
        if reg_ro is not None:
            try:
                ctx = register_or_resolve_project(reg_ro, ctx, create=False)
            finally:
                reg_ro.close()

        real_file = os.path.realpath(abs_path)
        if not (real_file == ctx.root_path or real_file.startswith(ctx.root_path.rstrip(os.sep) + os.sep)):
            sys.stdout.write("{}\n")
            return {"outcome": "outside_root", "project_id": ctx.project_id, "conv_hash": chash, "details": {"tool": tool_name}}
        rel_path = normalize_rel_path(real_file, ctx.root_path)
        if not rel_path or is_secret_path(rel_path):
            sys.stdout.write("{}\n")
            return {"outcome": "skipped_secret_or_empty", "project_id": ctx.project_id, "conv_hash": chash, "details": {"tool": tool_name}}

        user_why_pending = _atomic_flush_user_why(data_dir, chash, ctx.project_id, int(time.time()))
        if user_why_pending:
            _append_wal(data_dir, ctx, conv_id, "user_why", tool_name, [rel_path], {"why": user_why_pending})

        edit_outcome = _append_or_dedup_file_edit(data_dir, ctx, conv_id, tool_name, rel_path, parent_chash)
        sys.stdout.write("{}\n")
        return {
            "outcome": edit_outcome,
            "project_id": ctx.project_id,
            "slug": ctx.slug,
            "conv_hash": chash,
            "details": {"tool": tool_name, "event_type": "file_edit", "flushed_why": bool(user_why_pending)},
        }

    if tool_name == "run_command":
        from ag_memory.db import open_registry_ro
        from ag_memory.git_ctx import register_or_resolve_project, resolve_workspace
        from ag_memory.scrub import sanitize_command_skeleton

        cmd = str(args.get("CommandLine") or "")
        cat, skel = sanitize_command_skeleton(cmd)
        if not cat:
            sys.stdout.write("{}\n")
            return {"outcome": "skipped_readonly", "conv_hash": chash, "details": {"tool": tool_name}}

        ctx = resolve_workspace(fallback_ws, fallback_ws)
        if ctx is None:
            sys.stdout.write("{}\n")
            return {"outcome": "excluded_workspace", "conv_hash": chash, "details": {"tool": tool_name, "cat": cat}}
        reg_ro = open_registry_ro(data_dir)
        if reg_ro is not None:
            try:
                ctx = register_or_resolve_project(reg_ro, ctx, create=False)
            finally:
                reg_ro.close()

        if is_subagent and not _subagent_has_file_edits(data_dir, ctx.project_id, conv_id):
            sys.stdout.write("{}\n")
            return {"outcome": "skipped_subagent", "project_id": ctx.project_id, "conv_hash": chash, "details": {"tool": tool_name, "cat": cat}}

        raw_si = payload.get("stepIdx") if payload.get("stepIdx") is not None else payload.get("stepIndex")
        step_idx = int(raw_si) if (isinstance(raw_si, int) and not isinstance(raw_si, bool)) else None
        if not err and step_idx is not None and transcript_path and os.path.isfile(transcript_path):
            t_state, t_fail = _inspect_cmd_exit_from_transcript(transcript_path, step_idx)
            if t_state == "missing":
                from ag_memory.scrub import redact_with_gitleaks

                safe_skel, _ = redact_with_gitleaks(skel, max_len=300)
                _enqueue_pending_cmd(
                    data_dir,
                    chash,
                    {
                        "step_idx": step_idx,
                        "cat": cat,
                        "skel": safe_skel,
                        "ws": fallback_ws or ctx.root_path,
                        "root_path": ctx.root_path,
                        "transcript_path": transcript_path,
                        "ts": int(time.time()),
                    },
                )
                sys.stdout.write("{}\n")
                return {
                    "outcome": "cmd_deferred",
                    "project_id": ctx.project_id,
                    "slug": ctx.slug,
                    "conv_hash": chash,
                    "details": {"tool": tool_name, "cat": cat, "step_idx": step_idx},
                }
            fail_msg = t_fail or ""
        else:
            fail_msg = err or (_read_cmd_exit_from_transcript(transcript_path, step_idx) or "")

        cmd_outcome, flushed_why = _apply_cmd_outcome(data_dir, ctx, conv_id, chash, cat, skel, fail_msg)
        sys.stdout.write("{}\n")
        details: dict[str, Any] = {"tool": tool_name, "cat": cat}
        if cmd_outcome == "cmd_fail":
            details["flushed_why"] = flushed_why
        return {
            "outcome": cmd_outcome,
            "project_id": ctx.project_id,
            "slug": ctx.slug,
            "conv_hash": chash,
            "details": details,
        }

    sys.stdout.write("{}\n")
    return {"outcome": "ignored_tool", "conv_hash": chash, "details": {"tool": tool_name}}


def _upsert_turn_stop(data_dir: str, ctx: Any, conv_id: str, touched_paths: list[str]) -> None:
    """Emit or coalesce a single pending turn_stop row per (project_id, conversation_id, scope_branch) and sync wal_episodes."""
    from ag_memory.db import (
        find_project_db_by_id,
        open_proj_rw,
        open_registry_rw,
        project_db_path,
        recompute_wal_episode,
    )
    from ag_memory.git_ctx import compute_verified_binding, register_or_resolve_project
    from ag_memory.scrub import clip_text, gitleaks_clean

    clean_branch = _safe_scope_branch(ctx.branch)
    safe_paths: list[str] = []
    for p in touched_paths:
        ps = str(p).strip()
        if ps and ps not in safe_paths:
            safe_paths.append(ps)
            if len(safe_paths) >= 24:
                break

    ok_gl, _ = gitleaks_clean(clean_branch + "\n" + " ".join(safe_paths))
    if not ok_gl:
        safe_paths = []

    reg = open_registry_rw(data_dir)
    try:
        ctx = register_or_resolve_project(reg, ctx, create=True)
    finally:
        reg.close()

    dbp = find_project_db_by_id(data_dir, ctx.project_id) or project_db_path(data_dir, ctx.slug, ctx.project_id)
    now = int(time.time())
    base_sha: str | None = None
    if ctx.is_git:
        base_sha, _ = compute_verified_binding(ctx.root_path, ctx.default_branch, safe_paths, True, need_verified=False)

    con = open_proj_rw(dbp)
    try:
        con.execute("BEGIN IMMEDIATE;")
        existing = con.execute(
            """
            SELECT id, target_paths FROM wal_events
            WHERE project_id = ? AND conversation_id = ? AND scope_branch = ?
              AND event_type = 'turn_stop' AND processed_state = 'pending'
            ORDER BY id DESC LIMIT 1
            """,
            (ctx.project_id, conv_id, clean_branch),
        ).fetchone()
        unioned: list[str] = []
        if existing is not None:
            try:
                old_paths = json.loads(str(existing["target_paths"] or "[]"))
            except (ValueError, TypeError):
                old_paths = []
            for p in old_paths:
                ps = str(p).strip()
                if ps and ps not in unioned:
                    unioned.append(ps)
        for p in safe_paths:
            if p not in unioned:
                unioned.append(p)
        unioned = unioned[:24]

        # Enrich turn_stop payload with structured episode signals for high-fidelity distillation
        ev_type_counts = {
            str(r[0]): int(r[1])
            for r in con.execute(
                "SELECT event_type, COUNT(*) FROM wal_events "
                "WHERE project_id = ? AND conversation_id = ? AND processed_state IN ('pending', 'leased') "
                "GROUP BY event_type",
                (ctx.project_id, conv_id),
            ).fetchall()
        }
        summary = f"Session checkpoint on {clean_branch}: {len(unioned)} file(s) touched"
        stop_payload = {
            "summary": summary,
            "had_plan": ev_type_counts.get("plan_why", 0) > 0,
            "had_cmd_fix": ev_type_counts.get("cmd_fix", 0) > 0,
            "edit_count": ev_type_counts.get("file_edit", 0),
            "touched_files": unioned[:12],
        }
        payload_str = clip_text(json.dumps(stop_payload, ensure_ascii=False), 2000)
        targets_json = json.dumps(unioned, ensure_ascii=False)

        if existing is not None:
            con.execute(
                """
                UPDATE wal_events
                SET base_sha = COALESCE(?, base_sha), head_sha = ?, target_paths = ?, payload_json = ?, created_at = ?
                WHERE id = ?
                """,
                (base_sha, ctx.head_sha, targets_json, payload_str, now, int(existing["id"])),
            )
        else:
            con.execute(
                """
                INSERT INTO wal_events(
                    project_id, conversation_id, scope_branch, base_sha, head_sha, is_dirty,
                    event_type, tool_name, target_paths, payload_json, lease_id, processed_state, created_at
                ) VALUES (?, ?, ?, ?, ?, 1, 'turn_stop', 'stop', ?, ?, NULL, 'pending', ?)
                """,
                (
                    ctx.project_id,
                    conv_id,
                    clean_branch,
                    base_sha,
                    ctx.head_sha,
                    targets_json,
                    payload_str,
                    now,
                ),
            )
        recompute_wal_episode(con, ctx.project_id, conv_id, bump_edit_seq=False, mark_stop_synced=True)
        con.execute("COMMIT;")
        _sync_stats_locked(data_dir, con, ctx.project_id, now)
    except BaseException:
        try:
            con.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        raise
    finally:
        con.close()


def _handle_stop(payload: dict[str, Any], data_dir: str) -> dict[str, Any]:
    is_gc, _, is_subagent = _classify_isolation(payload)
    if is_gc:
        sys.stdout.write('{"decision":"allow"}\n')
        return {"outcome": "isolated", "skip_log": True}

    conv_id = str(payload.get("conversationId") or "unknown")
    chash = _conv_hash(conv_id)
    _reconcile_pending_cmds(data_dir, conv_id, chash, str(payload.get("transcriptPath") or ""))

    term_reason = str(payload.get("terminationReason") or "").upper()
    if term_reason in ("USER_CANCELED", "ERROR") or bool(payload.get("continuationActive", False)):
        sys.stdout.write('{"decision":"allow"}\n')
        return {
            "outcome": "skipped_termination",
            "details": {"reason": term_reason or "continuation_active"},
        }

    from ag_memory.db import find_project_db_by_id, open_proj_ro, open_registry_ro
    from ag_memory.git_ctx import register_or_resolve_project, resolve_workspace

    ws_list = _workspace_list(payload)
    seen_pids: set[str] = set()
    emitted = 0
    skipped_empty = 0
    for ws in ws_list:
        ctx = resolve_workspace(ws, ws)
        if ctx is None:
            continue
        reg_ro = open_registry_ro(data_dir)
        if reg_ro is not None:
            try:
                ctx = register_or_resolve_project(reg_ro, ctx, create=False)
            finally:
                reg_ro.close()
        if ctx.project_id in seen_pids:
            continue
        seen_pids.add(ctx.project_id)
        dbp = find_project_db_by_id(data_dir, ctx.project_id)
        if not dbp or not os.path.exists(dbp):
            continue
        con = open_proj_ro(dbp)
        if con is None:
            continue
        touched: list[str] = []
        should_emit = False
        try:
            ep_row = con.execute(
                """
                SELECT edit_seq, last_stop_edit_seq, paths_json, has_meaningful
                FROM wal_episodes
                WHERE project_id = ? AND conversation_id = ?
                """,
                (ctx.project_id, conv_id),
            ).fetchone()
            if (
                ep_row is not None
                and int(ep_row["edit_seq"]) > int(ep_row["last_stop_edit_seq"])
                and int(ep_row["has_meaningful"]) == 1
            ):
                if is_subagent:
                    has_edit = con.execute(
                        """
                        SELECT 1 FROM wal_events
                        WHERE project_id = ? AND conversation_id = ?
                          AND processed_state IN ('pending', 'leased') AND event_type = 'file_edit'
                        LIMIT 1
                        """,
                        (ctx.project_id, conv_id),
                    ).fetchone()
                    should_emit = has_edit is not None
                else:
                    should_emit = True
                if should_emit:
                    try:
                        touched = [str(p) for p in json.loads(str(ep_row["paths_json"] or "[]")) if str(p).strip()]
                    except (ValueError, TypeError):
                        touched = []
        finally:
            con.close()

        if not should_emit:
            skipped_empty += 1
            continue
        _upsert_turn_stop(data_dir, ctx, conv_id, touched[:24])
        emitted += 1

    sys.stdout.write('{"decision":"allow"}\n')
    if emitted > 0:
        return {"outcome": "checkpointed", "project_id": next(iter(seen_pids), ""), "conv_hash": chash, "details": {"emitted": emitted}}
    if skipped_empty > 0:
        return {"outcome": "skipped_empty_stop", "project_id": next(iter(seen_pids), ""), "conv_hash": chash, "details": {"skipped": skipped_empty}}
    return {"outcome": "noop", "conv_hash": chash}


