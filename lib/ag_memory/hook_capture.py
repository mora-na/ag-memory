"""PostToolUse and Stop hook WAL capture handlers for ag-memory."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import sys
import time
from typing import Any

from .hook_recall import (
    _atomic_flush_user_why,
    _classify_isolation,
    _conv_hash,
    _workspace_list,
)

_GATE_PREFIXES = (
    "GOAL: Try to falsify",
    "GOAL: Independently decide whether each frozen AC",
    "WORKER (run_workflow,",
    "[plan review]",
)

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
        sync_project_pending_stats,
    )
    from ag_memory.git_ctx import compute_verified_binding, register_or_resolve_project
    from ag_memory.scrub import clip_text, redact_with_gitleaks

    safe_payload: dict[str, Any] = {}
    for pk, pv in payload_obj.items():
        if isinstance(pv, str):
            red_v, _ = redact_with_gitleaks(pv, max_len=1600)
            safe_payload[pk] = red_v
        else:
            safe_payload[pk] = pv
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
        base_sha, _ = compute_verified_binding(ctx.root_path, ctx.default_branch, target_paths, True)

    bump_edit_seq = event_type in ("user_why", "plan_why", "file_edit", "cmd_fail", "cmd_fix")
    con = open_proj_rw(dbp)
    try:
        con.execute("BEGIN IMMEDIATE;")
        coalesced = False
        if event_type == "cmd_fail":
            cur_cat = str(payload_obj.get("cat") or "")
            cur_cmd = str(payload_obj.get("cmd") or "")
            cur_err = str(payload_obj.get("err") or "")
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
                    ctx.branch,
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
        sync_project_pending_stats(data_dir, con, ctx.project_id, last_seen_at=now)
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


def _read_cmd_exit_from_transcript(transcript_path: str, step_idx: int | None = None) -> str | None:
    """Read structured integer exit_code from transcript JSONL with dynamic window expansion."""
    if not transcript_path or not os.path.isfile(transcript_path):
        return None
    try:
        sz = os.path.getsize(transcript_path)
    except OSError:
        return None
    if sz <= 0:
        return None

    for window in (65536, 262144, 1048576, 4194304):
        start = max(0, sz - window)
        try:
            with open(transcript_path, "rb") as fh:
                fh.seek(start)
                chunk = fh.read().decode("utf-8", errors="replace")
        except OSError:
            return None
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

        if step_idx is not None:
            min_seen: int | None = None
            for obj in parsed_objs:
                si = obj.get("step_index")
                if si is None:
                    si = obj.get("stepIndex")
                if isinstance(si, int) and not isinstance(si, bool):
                    min_seen = si if min_seen is None else min(min_seen, si)
                    if si == step_idx:
                        ec = obj.get("exit_code")
                        if isinstance(ec, int) and not isinstance(ec, bool):
                            return None if ec == 0 else _extract_transcript_failure(obj, ec)
                        m = re.search(r"Command exited with code (\d+)", str(obj.get("content") or "")[:400])
                        if m:
                            code_num = int(m.group(1))
                            return None if code_num == 0 else _extract_transcript_failure(obj, code_num)
                        return None
            if start > 0 and (min_seen is None or min_seen > step_idx):
                continue
            return None

        for obj in parsed_objs:
            ec = obj.get("exit_code")
            if isinstance(ec, int) and not isinstance(ec, bool):
                return None if ec == 0 else _extract_transcript_failure(obj, ec)
        return None
    return None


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
        sync_project_pending_stats,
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
                    ctx.branch,
                    ctx.head_sha,
                    tool_name,
                    target_json,
                    clip_text(json.dumps(payload_obj, ensure_ascii=False), 2000),
                    now,
                ),
            )
        recompute_wal_episode(con, ctx.project_id, conv_id, bump_edit_seq=True)
        con.execute("COMMIT;")
        sync_project_pending_stats(data_dir, con, ctx.project_id, last_seen_at=now)
    except BaseException:
        try:
            con.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        raise
    finally:
        con.close()
    return outcome


def _handle_post_tool_use(payload: dict[str, Any], data_dir: str) -> dict[str, Any]:
    is_gc, _, is_subagent = _classify_isolation(payload)
    if is_gc:
        sys.stdout.write("{}\n")
        return {"outcome": "isolated", "skip_log": True}

    tool_call = payload.get("toolCall") or {}
    tool_name = str(tool_call.get("name") or "")
    args = tool_call.get("args") or {}
    err = str(payload.get("error") or payload.get("stderr") or "")
    conv_id = str(payload.get("conversationId") or "unknown")
    chash = _conv_hash(conv_id)
    parent_id = str(payload.get("parentConversationId") or "")
    parent_chash = _conv_hash(parent_id) if parent_id else ""
    ws_list = _workspace_list(payload)
    fallback_ws = ws_list[0] if ws_list else ""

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

    if tool_name in ("write_file", "write_to_file", "edit_file", "replace_file_content", "multi_replace_file_content"):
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
        from ag_memory.db import open_registry_ro, open_registry_rw
        from ag_memory.git_ctx import register_or_resolve_project, resolve_workspace
        from ag_memory.scrub import (
            gitleaks_clean,
            sanitize_command_skeleton,
            scrub_text,
        )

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
        fail_msg = err or (_read_cmd_exit_from_transcript(str(payload.get("transcriptPath") or ""), step_idx) or "")

        reg = open_registry_rw(data_dir)
        prev_fail = ""
        try:
            srow = reg.execute("SELECT last_failed_cat FROM session_seen WHERE conv_hash = ?", (chash,)).fetchone()
            if srow is not None:
                prev_fail = str(srow["last_failed_cat"] or "")
            if fail_msg:
                reg.execute("BEGIN IMMEDIATE;")
                reg.execute(
                    """
                    INSERT INTO session_seen(conv_hash, project_id, is_isolated_gate, surfaced_ids_json, user_why, user_why_flushed, last_failed_cat, updated_at)
                    VALUES (?, ?, 0, '[]', '', 0, ?, ?)
                    ON CONFLICT(conv_hash) DO UPDATE SET last_failed_cat = excluded.last_failed_cat, updated_at = excluded.updated_at
                    """,
                    (chash, ctx.project_id, cat, int(time.time())),
                )
                reg.execute("COMMIT;")
            elif prev_fail == cat:
                reg.execute("BEGIN IMMEDIATE;")
                reg.execute("UPDATE session_seen SET last_failed_cat = '', updated_at = ? WHERE conv_hash = ?", (int(time.time()), chash))
                reg.execute("COMMIT;")
        finally:
            reg.close()

        if fail_msg:
            user_why_pending = _atomic_flush_user_why(data_dir, chash, ctx.project_id, int(time.time()))
            if user_why_pending:
                _append_wal(data_dir, ctx, conv_id, "user_why", tool_name, [], {"why": user_why_pending})
            err_snip = scrub_text(fail_msg, 400)
            if err_snip:
                ok_err, _ = gitleaks_clean(err_snip)
                if not ok_err:
                    err_snip = "[REDACTED_ERROR]"
            _append_wal(data_dir, ctx, conv_id, "cmd_fail", tool_name, [], {"cat": cat, "cmd": skel, "err": err_snip})
            sys.stdout.write("{}\n")
            return {
                "outcome": "cmd_fail",
                "project_id": ctx.project_id,
                "slug": ctx.slug,
                "conv_hash": chash,
                "details": {"tool": tool_name, "cat": cat, "flushed_why": bool(user_why_pending)},
            }
        if prev_fail == cat:
            _append_wal(data_dir, ctx, conv_id, "cmd_fix", tool_name, [], {"cat": cat, "cmd": skel, "ok": True})
            sys.stdout.write("{}\n")
            return {"outcome": "cmd_fix", "project_id": ctx.project_id, "slug": ctx.slug, "conv_hash": chash, "details": {"tool": tool_name, "cat": cat}}
        sys.stdout.write("{}\n")
        return {"outcome": "cmd_ok", "project_id": ctx.project_id, "slug": ctx.slug, "conv_hash": chash, "details": {"tool": tool_name, "cat": cat}}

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
        sync_project_pending_stats,
    )
    from ag_memory.git_ctx import compute_verified_binding, register_or_resolve_project
    from ag_memory.scrub import clip_text, gitleaks_clean, scrub_text

    clean_branch = scrub_text(ctx.branch, 80) or "*"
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
        base_sha, _ = compute_verified_binding(ctx.root_path, ctx.default_branch, safe_paths, True)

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
            (ctx.project_id, conv_id, ctx.branch),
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
                    ctx.branch,
                    base_sha,
                    ctx.head_sha,
                    targets_json,
                    payload_str,
                    now,
                ),
            )
        recompute_wal_episode(con, ctx.project_id, conv_id, bump_edit_seq=False, mark_stop_synced=True)
        con.execute("COMMIT;")
        sync_project_pending_stats(data_dir, con, ctx.project_id, last_seen_at=now)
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

    from ag_memory.db import find_project_db_by_id, open_proj_ro, open_registry_ro
    from ag_memory.git_ctx import register_or_resolve_project, resolve_workspace

    conv_id = str(payload.get("conversationId") or "unknown")
    chash = _conv_hash(conv_id)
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


