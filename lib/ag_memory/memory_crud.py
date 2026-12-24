"""Memory CRUD, conflict alert upserts, WAL episode lookup, pin/archive, and import/export."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import time
import uuid
from typing import Any

from . import SCHEMA_VERSION
from .db import (
    HIT_BUFFER,
    cli_set_pinned,
    find_project_db_by_id,
    make_memory_id,
    open_proj_ro,
    open_proj_rw,
    open_registry_ro,
    open_registry_rw,
    project_db_path,
)
from .git_ctx import (
    ProjectCtx,
    compute_verified_binding,
    normalize_rel_path,
    register_or_resolve_project,
    resolve_workspace,
)
from .scrub import clip_text, gitleaks_clean, scrub_text
from .telemetry import log_event

_VALID_KINDS = {"decision", "gotcha", "architecture", "convention", "runbook", "episode"}
_VALID_LAYERS = {"L1_EPISODIC", "L2_SEMANTIC"}
_VALID_STATUSES = {"active", "superseded", "stale", "conflict", "archived"}
_VALID_DRIFT = {"ok", "file_modified", "symbol_missing", "path_missing"}
_WAL_ID_RE = re.compile(r"^WAL-(\d+)$", re.IGNORECASE)


def _split_tokens(
    project_id: str,
    title: str,
    summary: str,
    paths: list[str],
    symbols: list[str],
    tags: list[str],
    body: str = "",
    why_context: str = "",
    mem_id: str = "",
) -> tuple[str, str, str]:
    from .recall import build_split_fts_tokens

    return build_split_fts_tokens(
        project_id,
        title,
        summary,
        paths,
        symbols,
        tags,
        body=body,
        why_context=why_context,
        mem_id=mem_id,
    )


def normalize_scope_branch(raw_branch: str | None, default_branch: str) -> str:
    """Normalize default_branch to '*' across record/commit/resolve without touching non-Git '*'."""
    sb = scrub_text(str(raw_branch or "*"), 120) or "*"
    if default_branch and default_branch != "*" and sb == default_branch:
        return "*"
    return sb


def _json_list(val: list[str] | None, max_items: int = 24) -> list[str]:
    if not val:
        return []
    out: list[str] = []
    for item in val[:max_items]:
        s = scrub_text(str(item), max_len=240)
        if s and s not in out:
            out.append(s)
    return out


def _clean_paths(val: list[str] | None, root_path: str = "", max_items: int = 24) -> list[str]:
    if not val:
        return []
    out: list[str] = []
    for item in val[:max_items]:
        s = normalize_rel_path(scrub_text(str(item), max_len=240), root_path)
        if s and s not in out:
            out.append(s)
    return out


def _content_hash(kind: str, title: str, summary: str) -> str:
    raw = f"{kind}|{title.strip().lower()}|{summary.strip().lower()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def resolve_project_for_op(
    data_dir: str,
    workspace_path: str | None = None,
    project_id: str | None = None,
    create: bool = True,
) -> tuple[ProjectCtx, str] | None:
    """Resolve (ProjectCtx, db_path) from workspace_path or registered project_id."""
    if workspace_path:
        ctx = resolve_workspace(workspace_path, workspace_path)
        if ctx is None:
            return None
        if create:
            reg = open_registry_rw(data_dir)
            try:
                ctx = register_or_resolve_project(reg, ctx, create=True)
            finally:
                reg.close()
        else:
            reg_ro = open_registry_ro(data_dir)
            if reg_ro is not None:
                try:
                    ctx = register_or_resolve_project(reg_ro, ctx, create=False)
                finally:
                    reg_ro.close()
        existing = find_project_db_by_id(data_dir, ctx.project_id)
        dbp = existing or project_db_path(data_dir, ctx.slug, ctx.project_id)
        return ctx, dbp

    if project_id:
        reg_ro = open_registry_ro(data_dir)
        if reg_ro is None:
            return None
        try:
            row = reg_ro.execute("SELECT * FROM projects WHERE project_id = ?", (project_id,)).fetchone()
        finally:
            reg_ro.close()
        if row is None:
            return None
        root_path = str(row["root_path"])
        ctx_live = resolve_workspace(root_path, root_path) if os.path.isdir(root_path) else None
        ctx = ProjectCtx(
            project_id=str(row["project_id"]),
            canonical_key=str(row["canonical_key"]),
            slug=str(row["slug"]),
            root_path=root_path,
            git_dir=ctx_live.git_dir if ctx_live else None,
            git_common_dir=str(row["git_common_dir"]) if row["git_common_dir"] else None,
            is_git=bool(row["git_common_dir"]),
            is_submodule=bool(row["is_submodule"]),
            branch=ctx_live.branch if ctx_live else str(row["default_branch"]),
            default_branch=str(row["default_branch"]),
            head_sha=ctx_live.head_sha if ctx_live else None,
        )
        dbp = find_project_db_by_id(data_dir, ctx.project_id) or project_db_path(data_dir, ctx.slug, ctx.project_id)
        return ctx, dbp

    return None


def _upsert_conflict_alert(
    con: sqlite3.Connection,
    project_id: str,
    target_id: str | None,
    title: str,
    summary: str,
    why_context: str,
    paths: list[str],
    symbols: list[str],
    tags: list[str],
    now: int,
    drift_fingerprint: str = "",
    scope_branch: str = "*",
) -> tuple[str, bool]:
    """Insert or reactivate status='conflict' alert safely; never return a ghost ID or revive same-fingerprint dismissed alerts."""
    if target_id:
        existing = con.execute(
            "SELECT id FROM memories WHERE project_id = ? AND supersedes_id = ? AND status = 'conflict'",
            (project_id, target_id),
        ).fetchone()
        if existing is not None:
            return str(existing["id"]), False

    tgt_key = target_id or "NONE"
    c_hash = _content_hash("decision", f"CONFLICT:{tgt_key}:{drift_fingerprint}:{title}", summary)
    prev = con.execute(
        "SELECT id, status, pinned FROM memories WHERE project_id = ? AND scope_branch = ? AND content_hash = ?",
        (project_id, scope_branch, c_hash),
    ).fetchone()
    if prev is not None:
        if drift_fingerprint and str(prev["status"]) in ("archived", "superseded"):
            return str(prev["id"]), False
        if int(prev["pinned"]) == 0 and str(prev["status"]) != "active":
            prev_id = str(prev["id"])
            core_tok, detail_tok, fts_tok = _split_tokens(
                project_id, title, summary, paths, symbols, tags, "", why_context=why_context, mem_id=prev_id
            )
            con.execute(
                """
                UPDATE memories
                SET status = 'conflict', title = ?, summary = ?, why_context = ?,
                    paths_json = ?, symbols_json = ?, tags_json = ?,
                    supersedes_id = COALESCE(?, supersedes_id),
                    core_tokens = ?, detail_tokens = ?, fts_tokens = ?, updated_at = ?
                WHERE id = ? AND pinned = 0
                """,
                (
                    clip_text(title, 140),
                    clip_text(summary, 360),
                    clip_text(why_context, 1200),
                    json.dumps(paths, ensure_ascii=False),
                    json.dumps(symbols, ensure_ascii=False),
                    json.dumps(tags, ensure_ascii=False),
                    target_id,
                    core_tok,
                    detail_tok,
                    fts_tok,
                    now,
                    prev_id,
                ),
            )
            return prev_id, True
        c_hash = _content_hash("decision", f"CONFLICT:{tgt_key}:{uuid.uuid4().hex[:8]}:{title}", summary)

    new_id = make_memory_id()
    core_tok, detail_tok, fts_tok = _split_tokens(
        project_id, title, summary, paths, symbols, tags, "", why_context=why_context, mem_id=new_id
    )
    con.execute(
        """
        INSERT INTO memories(
            id, project_id, scope_branch, layer, kind, status, pinned, drift_status,
            importance, confidence, title, summary, why_context, body,
            paths_json, symbols_json, tags_json, base_sha, verified_sha,
            supersedes_id, content_hash, core_tokens, detail_tokens, fts_tokens,
            created_at, updated_at, verified_at
        ) VALUES (?, ?, ?, 'L2_SEMANTIC', 'decision', 'conflict', 0, 'ok', 4, 0.9,
                  ?, ?, ?, '', ?, ?, ?, NULL, NULL, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            new_id,
            project_id,
            scope_branch,
            clip_text(title, 140),
            clip_text(summary, 360),
            clip_text(why_context, 1200),
            json.dumps(paths, ensure_ascii=False),
            json.dumps(symbols, ensure_ascii=False),
            json.dumps(tags, ensure_ascii=False),
            target_id,
            c_hash,
            core_tok,
            detail_tok,
            fts_tok,
            now,
            now,
            now,
        ),
    )
    return new_id, True


def record_memory(
    data_dir: str,
    workspace_path: str | None,
    kind: str,
    title: str,
    summary: str,
    why_context: str = "",
    body: str = "",
    paths: list[str] | None = None,
    symbols: list[str] | None = None,
    tags: list[str] | None = None,
    layer: str = "L2_SEMANTIC",
    importance: int = 3,
    confidence: float = 0.85,
    supersedes_id: str | None = None,
    scope_branch: str | None = None,
    status: str = "active",
    project_id: str | None = None,
) -> dict[str, Any]:
    """Validate, scrub, bind SHA, and atomically upsert a memory record (never creates pinned=1)."""
    if kind not in _VALID_KINDS:
        raise ValueError(f"Invalid kind: {kind}")
    if layer not in _VALID_LAYERS:
        raise ValueError(f"Invalid layer: {layer}")
    if status not in ("active", "conflict"):
        raise ValueError(f"Invalid status for record: {status}")

    resolved = resolve_project_for_op(data_dir, workspace_path=workspace_path, project_id=project_id, create=True)
    if resolved is None:
        raise ValueError("Unable to resolve valid project workspace")
    ctx, dbp = resolved

    clean_title = scrub_text(title, 140)
    clean_summary = scrub_text(summary, 360)
    clean_why = scrub_text(why_context, 1200)
    clean_body = scrub_text(body, 4000)
    if not clean_title or not clean_summary:
        raise ValueError("title and summary are required after sanitization")

    clean_paths = _clean_paths(paths, ctx.root_path)
    clean_symbols = _json_list(symbols)
    clean_tags = _json_list(tags)

    raw_branch = scope_branch or ("*" if ctx.branch == ctx.default_branch else ctx.branch)
    branch_val = normalize_scope_branch(raw_branch, ctx.default_branch)

    combined = "\n".join(
        [clean_title, clean_summary, clean_why, clean_body, branch_val, *clean_paths, *clean_symbols, *clean_tags]
    )
    ok, reason = gitleaks_clean(combined)
    if not ok:
        raise ValueError(reason)

    base_sha, verified_sha = compute_verified_binding(ctx.root_path, ctx.default_branch, clean_paths, ctx.is_git)
    now = int(time.time())
    imp = max(1, min(5, int(importance)))
    conf = max(0.0, min(1.0, float(confidence)))

    con = open_proj_rw(dbp)
    try:
        con.execute("BEGIN IMMEDIATE;")
        if supersedes_id:
            tgt = con.execute(
                "SELECT id, pinned FROM memories WHERE id = ? AND project_id = ?",
                (supersedes_id, ctx.project_id),
            ).fetchone()
            if tgt is None:
                con.execute("ROLLBACK;")
                raise ValueError(f"supersedes_id not found in project: {supersedes_id}")
            if int(tgt["pinned"]) == 1 or status == "conflict":
                cid, _ = _upsert_conflict_alert(
                    con,
                    ctx.project_id,
                    str(tgt["id"]),
                    clean_title,
                    clean_summary,
                    clean_why,
                    clean_paths,
                    clean_symbols,
                    clean_tags,
                    now,
                    drift_fingerprint="",
                    scope_branch="*",
                )
                con.execute("COMMIT;")
                return {"id": cid, "project_id": ctx.project_id, "status": "conflict", "target_id": str(tgt["id"])}
            con.execute(
                "UPDATE memories SET status = 'superseded', updated_at = ? WHERE id = ? AND pinned = 0",
                (now, supersedes_id),
            )
        elif status == "conflict":
            cid, _ = _upsert_conflict_alert(
                con,
                ctx.project_id,
                None,
                clean_title,
                clean_summary,
                clean_why,
                clean_paths,
                clean_symbols,
                clean_tags,
                now,
                drift_fingerprint="",
                scope_branch=branch_val,
            )
            con.execute("COMMIT;")
            return {"id": cid, "project_id": ctx.project_id, "status": "conflict", "target_id": None}

        c_hash = _content_hash(kind, clean_title, clean_summary)
        existing = con.execute(
            "SELECT id, pinned FROM memories WHERE project_id = ? AND scope_branch = ? AND content_hash = ?",
            (ctx.project_id, branch_val, c_hash),
        ).fetchone()

        if existing is not None:
            if int(existing["pinned"]) == 1:
                con.execute("COMMIT;")
                return {"id": str(existing["id"]), "project_id": ctx.project_id, "status": "pinned_preserved"}
            mem_id = str(existing["id"])
            core_tok, detail_tok, fts_tok = _split_tokens(
                ctx.project_id,
                clean_title,
                clean_summary,
                clean_paths,
                clean_symbols,
                clean_tags,
                clean_body,
                why_context=clean_why,
                mem_id=mem_id,
            )
            con.execute(
                """
                UPDATE memories SET
                    layer = ?, status = 'active', drift_status = 'ok',
                    importance = ?, confidence = ?,
                    why_context = ?, body = ?, paths_json = ?, symbols_json = ?, tags_json = ?,
                    base_sha = ?, verified_sha = ?, supersedes_id = COALESCE(?, supersedes_id),
                    core_tokens = ?, detail_tokens = ?, fts_tokens = ?, updated_at = ?, verified_at = ?
                WHERE id = ? AND pinned = 0
                """,
                (
                    layer,
                    imp,
                    conf,
                    clean_why,
                    clean_body,
                    json.dumps(clean_paths, ensure_ascii=False),
                    json.dumps(clean_symbols, ensure_ascii=False),
                    json.dumps(clean_tags, ensure_ascii=False),
                    base_sha,
                    verified_sha,
                    supersedes_id,
                    core_tok,
                    detail_tok,
                    fts_tok,
                    now,
                    now,
                    mem_id,
                ),
            )
            con.execute("COMMIT;")
            log_event(
                data_dir,
                "ops",
                "record_memory",
                project_id=ctx.project_id,
                slug=ctx.slug,
                outcome="upserted",
                details={"id": mem_id, "kind": kind, "layer": layer, "scope_branch": branch_val, "upserted": True},
            )
            return {
                "id": mem_id,
                "project_id": ctx.project_id,
                "status": "active",
                "scope_branch": branch_val,
                "upserted": True,
            }

        mem_id = make_memory_id()
        core_tok, detail_tok, fts_tok = _split_tokens(
            ctx.project_id,
            clean_title,
            clean_summary,
            clean_paths,
            clean_symbols,
            clean_tags,
            clean_body,
            why_context=clean_why,
            mem_id=mem_id,
        )
        con.execute(
            """
            INSERT INTO memories(
                id, project_id, scope_branch, layer, kind, status, pinned, drift_status,
                importance, confidence, title, summary, why_context, body,
                paths_json, symbols_json, tags_json, base_sha, verified_sha,
                supersedes_id, content_hash, core_tokens, detail_tokens, fts_tokens,
                created_at, updated_at, verified_at
            ) VALUES (?, ?, ?, ?, ?, 'active', 0, 'ok', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                mem_id,
                ctx.project_id,
                branch_val,
                layer,
                kind,
                imp,
                conf,
                clean_title,
                clean_summary,
                clean_why,
                clean_body,
                json.dumps(clean_paths, ensure_ascii=False),
                json.dumps(clean_symbols, ensure_ascii=False),
                json.dumps(clean_tags, ensure_ascii=False),
                base_sha,
                verified_sha,
                supersedes_id,
                c_hash,
                core_tok,
                detail_tok,
                fts_tok,
                now,
                now,
                now,
            ),
        )
        con.execute("COMMIT;")
        log_event(
            data_dir,
            "ops",
            "record_memory",
            project_id=ctx.project_id,
            slug=ctx.slug,
            outcome="active",
            details={"id": mem_id, "kind": kind, "layer": layer, "scope_branch": branch_val, "upserted": False},
        )
        return {
            "id": mem_id,
            "project_id": ctx.project_id,
            "status": "active",
            "scope_branch": branch_val,
            "upserted": False,
        }
    except BaseException:
        try:
            con.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        raise
    finally:
        con.close()


def _select_wal_window(rows: list[sqlite3.Row], target_wal_id: int, max_rows: int = 8) -> list[sqlite3.Row]:
    if len(rows) <= max_rows:
        return rows
    idx = next((i for i, r in enumerate(rows) if int(r["id"]) == target_wal_id), len(rows) - 1)
    start = max(0, min(idx - (max_rows - 1), len(rows) - max_rows))
    return rows[start : start + max_rows]


def _format_wal_sibling_event(sr: sqlite3.Row) -> tuple[dict[str, Any], str]:
    try:
        pdata = json.loads(str(sr["payload_json"] or "{}"))
    except (ValueError, TypeError):
        pdata = {}
    try:
        paths = json.loads(str(sr["target_paths"] or "[]"))
    except (ValueError, TypeError):
        paths = []
    clean_paths = [scrub_text(str(p), 200) for p in paths[:8] if str(p).strip()]
    clean_payload = scrub_text(json.dumps(pdata, ensure_ascii=False, separators=(",", ":")), 600)
    ev_dict = {
        "id": int(sr["id"]),
        "event_type": str(sr["event_type"]),
        "tool_name": scrub_text(str(sr["tool_name"] or ""), 64),
        "paths": clean_paths,
        "payload": clean_payload,
        "created_at": int(sr["created_at"]),
    }
    line = f"[{ev_dict['id']} {ev_dict['event_type']}] {clean_payload}"
    if clean_paths:
        line += f" paths={','.join(clean_paths[:4])}"
    return ev_dict, line


def get_memories_and_wal(
    data_dir: str,
    workspace_path: str,
    ids: list[str],
    *,
    project_id: str | None = None,
) -> dict[str, Any]:
    """Fetch full M-* memories (with live drift + hit recording) and WAL-* episodes with scrubbed sibling events."""
    from .drift import check_memory_drift

    clean_ids = [str(x).strip() for x in (ids or [])[:10] if str(x).strip()]
    if not clean_ids or (not workspace_path and not project_id):
        raise ValueError("ids and workspace_path are required")
    resolved = resolve_project_for_op(data_dir, workspace_path=workspace_path or None, project_id=project_id, create=False)
    if resolved is None:
        return {"memories": []}
    ctx, dbp = resolved
    con = open_proj_ro(dbp)
    if con is None:
        return {"memories": []}

    mem_ids: list[str] = []
    wal_ids: list[int] = []
    for raw_id in clean_ids:
        m = _WAL_ID_RE.match(raw_id)
        if m:
            wal_ids.append(int(m.group(1)))
        else:
            mem_ids.append(raw_id)

    out: list[dict[str, Any]] = []
    hit_ids: list[str] = []
    try:
        if mem_ids:
            placeholders = ",".join("?" for _ in mem_ids)
            rows = con.execute(
                f"""
                SELECT m.*, coalesce(h.hit_count, 0) AS hit_count
                FROM memories m
                LEFT JOIN memory_hits h ON h.memory_id = m.id
                WHERE m.project_id = ? AND m.id IN ({placeholders})
                """,
                [ctx.project_id, *mem_ids],
            ).fetchall()
            for r in rows:
                ps = json.loads(r["paths_json"] or "[]")
                syms = json.loads(r["symbols_json"] or "[]")
                live_drift = check_memory_drift(ctx.root_path, ctx.is_git, ps, syms, r["verified_sha"])
                eff_drift = live_drift or str(r["drift_status"])
                out.append(
                    {
                        "id": str(r["id"]),
                        "kind": str(r["kind"]),
                        "layer": str(r["layer"]),
                        "status": str(r["status"]),
                        "pinned": int(r["pinned"]),
                        "scope_branch": str(r["scope_branch"]),
                        "drift_status": eff_drift,
                        "drift_warning": f"[DRIFT-WARN: {eff_drift}]"
                        if eff_drift in ("path_missing", "symbol_missing")
                        else "",
                        "title": str(r["title"]),
                        "summary": str(r["summary"]),
                        "why_context": str(r["why_context"]),
                        "body": str(r["body"]),
                        "paths": ps,
                        "symbols": syms,
                        "tags": json.loads(r["tags_json"] or "[]"),
                        "verified_sha": r["verified_sha"],
                        "supersedes_id": r["supersedes_id"],
                        "hit_count": int(r["hit_count"]) + 1,
                        "created_at": int(r["created_at"]),
                        "updated_at": int(r["updated_at"]),
                    }
                )
                hit_ids.append(str(r["id"]))

        for wal_num in wal_ids:
            wr = con.execute(
                "SELECT * FROM wal_events WHERE project_id = ? AND id = ?",
                (ctx.project_id, wal_num),
            ).fetchone()
            ep = None
            conv_id = str(wr["conversation_id"]) if wr is not None else ""
            if conv_id:
                ep = con.execute(
                    "SELECT * FROM wal_episodes WHERE project_id = ? AND conversation_id = ?",
                    (ctx.project_id, conv_id),
                ).fetchone()
            else:
                ep = con.execute(
                    "SELECT * FROM wal_episodes WHERE project_id = ? AND (last_wal_id = ? OR first_wal_id = ?)",
                    (ctx.project_id, wal_num, wal_num),
                ).fetchone()
                if ep is not None:
                    conv_id = str(ep["conversation_id"])
            if wr is None and ep is None:
                continue

            siblings = list(
                con.execute(
                    "SELECT * FROM wal_events WHERE project_id = ? AND conversation_id = ? ORDER BY id ASC LIMIT 64",
                    (ctx.project_id, conv_id),
                ).fetchall()
            )
            selected = _select_wal_window(siblings, wal_num, max_rows=8)
            if not selected and wr is not None:
                selected = [wr]

            sibling_dicts: list[dict[str, Any]] = []
            body_lines: list[str] = []
            body_len = 0
            why_parts: list[str] = []
            for sr in selected:
                ev_dict, line = _format_wal_sibling_event(sr)
                sibling_dicts.append(ev_dict)
                if sr["event_type"] in ("user_why", "plan_why"):
                    try:
                        p_obj = json.loads(str(sr["payload_json"] or "{}"))
                    except (ValueError, TypeError):
                        p_obj = {}
                    w_txt = scrub_text(str(p_obj.get("why") or ""), 400)
                    if w_txt and w_txt not in why_parts:
                        why_parts.append(w_txt)
                sep_len = 1 if body_lines else 0
                if body_len + sep_len + len(line) <= 3000:
                    body_lines.append(line)
                    body_len += sep_len + len(line)
                elif body_len < 3000 and not body_lines:
                    body_lines.append(clip_text(line, 3000))
                    body_len = len(body_lines[0])
                    break
                else:
                    break

            ep_summary = scrub_text(str(ep["summary_text"]), 360) if ep is not None else ""
            if not ep_summary and wr is not None:
                try:
                    pdata = json.loads(str(wr["payload_json"] or "{}"))
                except (ValueError, TypeError):
                    pdata = {}
                ep_summary = scrub_text(
                    str(pdata.get("summary") or pdata.get("why") or pdata.get("cmd") or wr["payload_json"]),
                    360,
                )
            try:
                ep_paths = json.loads(str(ep["paths_json"] or "[]")) if ep is not None else json.loads(
                    str(wr["target_paths"] or "[]")
                )
            except (ValueError, TypeError):
                ep_paths = []
            ep_paths = [scrub_text(str(p), 200) for p in ep_paths[:12] if str(p).strip()]
            ev_kind = str(wr["event_type"]) if wr is not None else "episode"
            scope_br = str(ep["scope_branch"] if ep is not None else wr["scope_branch"])
            out.append(
                {
                    "id": f"WAL-{wal_num}",
                    "kind": "wal_staging",
                    "layer": "WAL_STAGING",
                    "status": str(wr["processed_state"]) if wr is not None else "episode",
                    "pinned": 0,
                    "scope_branch": scrub_text(scope_br, 120),
                    "drift_status": "ok",
                    "drift_warning": "",
                    "title": f"Uncompacted WAL #{wal_num} ({ev_kind})",
                    "summary": ep_summary,
                    "episode_summary": ep_summary,
                    "why_context": clip_text(" | ".join(why_parts), 1200),
                    "body": clip_text("\n".join(body_lines), 3000),
                    "paths": ep_paths,
                    "symbols": [],
                    "tags": ["wal-staging", ev_kind],
                    "conversation_id": conv_id,
                    "events": sibling_dicts,
                    "verified_sha": wr["base_sha"] if wr is not None else None,
                    "supersedes_id": None,
                    "hit_count": 0,
                    "created_at": int(wr["created_at"] if wr is not None else ep["updated_at"]),
                    "updated_at": int(ep["updated_at"] if ep is not None else wr["created_at"]),
                }
            )
    finally:
        con.close()
    HIT_BUFFER.record_hits(dbp, hit_ids)
    return {"project_id": ctx.project_id, "memories": out}


def set_pin_state(
    data_dir: str,
    workspace_path: str,
    mem_id: str,
    pinned: bool,
    *,
    project_id: str | None = None,
) -> dict[str, Any]:
    """Pin or unpin a memory via the human-terminal DB helper."""
    resolved = resolve_project_for_op(data_dir, workspace_path=workspace_path or None, project_id=project_id, create=False)
    if resolved is None:
        raise ValueError("Unable to resolve project")
    ctx, dbp = resolved
    if not os.path.exists(dbp):
        raise ValueError("Project DB missing")
    ok = cli_set_pinned(dbp, mem_id, 1 if pinned else 0)
    if not ok:
        raise ValueError(f"Memory not found: {mem_id}")
    log_event(
        data_dir,
        "ops",
        "set_pin_state",
        project_id=ctx.project_id,
        slug=ctx.slug,
        outcome="pinned" if pinned else "unpinned",
        details={"id": mem_id, "pinned": bool(pinned)},
    )
    return {"status": "ok", "project_id": ctx.project_id, "id": mem_id, "pinned": bool(pinned)}


def archive_memory(
    data_dir: str,
    workspace_path: str,
    mem_id: str,
    *,
    project_id: str | None = None,
) -> dict[str, Any]:
    """Archive a non-pinned memory record."""
    resolved = resolve_project_for_op(data_dir, workspace_path=workspace_path or None, project_id=project_id, create=False)
    if resolved is None:
        raise ValueError("Unable to resolve project")
    ctx, dbp = resolved
    if not os.path.exists(dbp):
        raise ValueError("Project DB missing")
    now = int(time.time())
    con = open_proj_rw(dbp)
    try:
        con.execute("BEGIN IMMEDIATE;")
        row = con.execute(
            "SELECT id, pinned, status FROM memories WHERE id = ? AND project_id = ?",
            (mem_id, ctx.project_id),
        ).fetchone()
        if row is None:
            con.execute("ROLLBACK;")
            raise ValueError(f"Memory not found: {mem_id}")
        if int(row["pinned"]) == 1:
            con.execute("ROLLBACK;")
            raise ValueError(f"Cannot archive pinned=1 memory {mem_id}; unpin first")
        con.execute(
            "UPDATE memories SET status = 'archived', updated_at = ? WHERE id = ? AND project_id = ? AND pinned = 0",
            (now, mem_id, ctx.project_id),
        )
        con.execute("COMMIT;")
    except BaseException:
        try:
            con.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        raise
    finally:
        con.close()
    log_event(
        data_dir,
        "ops",
        "archive_memory",
        project_id=ctx.project_id,
        slug=ctx.slug,
        outcome="archived",
        details={"id": mem_id},
    )
    return {"status": "archived", "project_id": ctx.project_id, "id": mem_id}


def export_memories(
    data_dir: str,
    workspace_path: str,
    fmt: str = "json",
    *,
    project_id: str | None = None,
) -> dict[str, Any] | str:
    """Export project memories as structured JSON dict or Markdown string."""
    norm_fmt = str(fmt or "json").strip().lower()
    if norm_fmt not in ("json", "md", "markdown"):
        raise ValueError(f"Unsupported export format: {fmt}")
    resolved = resolve_project_for_op(data_dir, workspace_path=workspace_path or None, project_id=project_id, create=False)
    if resolved is None:
        raise ValueError("Unable to resolve project")
    ctx, dbp = resolved
    items: list[dict[str, Any]] = []
    con = open_proj_ro(dbp)
    if con is not None:
        try:
            rows = con.execute(
                "SELECT * FROM memories WHERE project_id = ? ORDER BY pinned DESC, updated_at DESC, created_at DESC",
                (ctx.project_id,),
            ).fetchall()
            for r in rows:
                items.append(
                    {
                        "id": str(r["id"]),
                        "scope_branch": str(r["scope_branch"]),
                        "layer": str(r["layer"]),
                        "kind": str(r["kind"]),
                        "status": str(r["status"]),
                        "pinned": int(r["pinned"]),
                        "drift_status": str(r["drift_status"]),
                        "importance": int(r["importance"]),
                        "confidence": float(r["confidence"]),
                        "title": str(r["title"]),
                        "summary": str(r["summary"]),
                        "why_context": str(r["why_context"]),
                        "body": str(r["body"]),
                        "paths": json.loads(r["paths_json"] or "[]"),
                        "symbols": json.loads(r["symbols_json"] or "[]"),
                        "tags": json.loads(r["tags_json"] or "[]"),
                        "base_sha": r["base_sha"],
                        "verified_sha": r["verified_sha"],
                        "supersedes_id": r["supersedes_id"],
                        "content_hash": str(r["content_hash"]),
                        "created_at": int(r["created_at"]),
                        "updated_at": int(r["updated_at"]),
                        "verified_at": int(r["verified_at"]),
                    }
                )
        finally:
            con.close()

    if norm_fmt == "json":
        return {
            "schema_version": SCHEMA_VERSION,
            "project_id": ctx.project_id,
            "slug": ctx.slug,
            "default_branch": ctx.default_branch,
            "exported_at": int(time.time()),
            "memories": items,
        }

    lines: list[str] = [f"# Project Memories: {ctx.slug} ({ctx.project_id})", ""]
    for m in items:
        pin_mark = " [PINNED]" if m["pinned"] else ""
        lines.append(f"## [{m['id']}] {m['title']}{pin_mark}")
        lines.append(
            f"- kind: `{m['kind']}` | layer: `{m['layer']}` | status: `{m['status']}` | "
            f"branch: `{m['scope_branch']}` | importance: {m['importance']} | drift: `{m['drift_status']}`"
        )
        if m["paths"]:
            lines.append(f"- paths: {', '.join(m['paths'])}")
        if m["symbols"]:
            lines.append(f"- symbols: {', '.join(m['symbols'])}")
        if m["tags"]:
            lines.append(f"- tags: {', '.join(m['tags'])}")
        lines.append(f"\n{m['summary']}")
        if m["why_context"]:
            lines.append(f"\n**Why:** {m['why_context']}")
        if m["body"]:
            lines.append(f"\n{m['body']}")
        lines.append("")
    return "\n".join(lines)


def import_memories(
    data_dir: str,
    workspace_path: str,
    payload: dict[str, Any],
    *,
    project_id: str | None = None,
) -> dict[str, Any]:
    """Idempotently upsert exported memories via content_hash without overwriting pinned=1 rows."""
    if not isinstance(payload, dict) or not isinstance(payload.get("memories"), list):
        raise TypeError("payload must be a dict containing a 'memories' list")
    resolved = resolve_project_for_op(data_dir, workspace_path=workspace_path or None, project_id=project_id, create=True)
    if resolved is None:
        raise ValueError("Unable to resolve valid project workspace")
    ctx, dbp = resolved

    prepared: list[dict[str, Any]] = []
    for raw in payload["memories"]:
        if not isinstance(raw, dict):
            raise TypeError("Each memory entry must be a dict")
        kind = str(raw.get("kind") or "episode")
        layer = str(raw.get("layer") or "L2_SEMANTIC")
        st = str(raw.get("status") or "active")
        if kind not in _VALID_KINDS:
            raise ValueError(f"Invalid kind: {kind}")
        if layer not in _VALID_LAYERS:
            raise ValueError(f"Invalid layer: {layer}")
        if st not in _VALID_STATUSES:
            raise ValueError(f"Invalid status: {st}")
        title = scrub_text(str(raw.get("title") or ""), 140)
        summary = scrub_text(str(raw.get("summary") or ""), 360)
        if not title or not summary:
            raise ValueError("Imported memory requires non-empty title and summary")
        why = scrub_text(str(raw.get("why_context") or ""), 1200)
        body = scrub_text(str(raw.get("body") or ""), 4000)
        paths = _clean_paths(raw.get("paths"), ctx.root_path)
        symbols = _json_list(raw.get("symbols"))
        tags = _json_list(raw.get("tags"))
        branch_val = normalize_scope_branch(raw.get("scope_branch"), ctx.default_branch)
        ok, reason = gitleaks_clean("\n".join([title, summary, why, body, branch_val, *paths, *symbols, *tags]))
        if not ok:
            raise ValueError(reason)
        drift = str(raw.get("drift_status") or "ok")
        if drift not in _VALID_DRIFT:
            drift = "ok"
        prepared.append(
            {
                "cand_id": str(raw.get("id") or "").strip(),
                "kind": kind,
                "layer": layer,
                "status": st,
                "drift_status": drift,
                "importance": max(1, min(5, int(raw.get("importance") or 3))),
                "confidence": max(0.0, min(1.0, float(raw.get("confidence") or 0.85))),
                "title": title,
                "summary": summary,
                "why_context": why,
                "body": body,
                "paths": paths,
                "symbols": symbols,
                "tags": tags,
                "scope_branch": branch_val,
                "base_sha": raw.get("base_sha"),
                "verified_sha": raw.get("verified_sha"),
                "content_hash": _content_hash(kind, title, summary),
                "created_at": int(raw.get("created_at") or 0),
                "updated_at": int(raw.get("updated_at") or 0),
                "verified_at": int(raw.get("verified_at") or 0),
            }
        )

    now = int(time.time())
    inserted = 0
    updated = 0
    skipped_pinned = 0
    con = open_proj_rw(dbp)
    try:
        con.execute("BEGIN IMMEDIATE;")
        for u in prepared:
            existing = con.execute(
                "SELECT id, pinned FROM memories WHERE project_id = ? AND scope_branch = ? AND content_hash = ?",
                (ctx.project_id, u["scope_branch"], u["content_hash"]),
            ).fetchone()
            if existing is not None:
                if int(existing["pinned"]) == 1:
                    skipped_pinned += 1
                    continue
                mem_id = str(existing["id"])
                core_tok, detail_tok, fts_tok = _split_tokens(
                    ctx.project_id,
                    u["title"],
                    u["summary"],
                    u["paths"],
                    u["symbols"],
                    u["tags"],
                    u["body"],
                    why_context=u["why_context"],
                    mem_id=mem_id,
                )
                con.execute(
                    """
                    UPDATE memories SET
                        layer = ?, status = ?, drift_status = ?,
                        importance = ?, confidence = ?,
                        why_context = ?, body = ?, paths_json = ?, symbols_json = ?, tags_json = ?,
                        base_sha = COALESCE(?, base_sha), verified_sha = COALESCE(?, verified_sha),
                        core_tokens = ?, detail_tokens = ?, fts_tokens = ?,
                        updated_at = ?, verified_at = ?
                    WHERE id = ? AND pinned = 0
                    """,
                    (
                        u["layer"],
                        u["status"],
                        u["drift_status"],
                        u["importance"],
                        u["confidence"],
                        u["why_context"],
                        u["body"],
                        json.dumps(u["paths"], ensure_ascii=False),
                        json.dumps(u["symbols"], ensure_ascii=False),
                        json.dumps(u["tags"], ensure_ascii=False),
                        u["base_sha"],
                        u["verified_sha"],
                        core_tok,
                        detail_tok,
                        fts_tok,
                        u["updated_at"] or now,
                        u["verified_at"] or now,
                        mem_id,
                    ),
                )
                updated += 1
                continue

            cand_id = u["cand_id"]
            if cand_id.startswith("M-") and len(cand_id) <= 32:
                clash_id = con.execute("SELECT 1 FROM memories WHERE id = ?", (cand_id,)).fetchone()
                mem_id = cand_id if clash_id is None else make_memory_id()
            else:
                mem_id = make_memory_id()

            core_tok, detail_tok, fts_tok = _split_tokens(
                ctx.project_id,
                u["title"],
                u["summary"],
                u["paths"],
                u["symbols"],
                u["tags"],
                u["body"],
                why_context=u["why_context"],
                mem_id=mem_id,
            )
            con.execute(
                """
                INSERT INTO memories(
                    id, project_id, scope_branch, layer, kind, status, pinned, drift_status,
                    importance, confidence, title, summary, why_context, body,
                    paths_json, symbols_json, tags_json, base_sha, verified_sha,
                    supersedes_id, content_hash, core_tokens, detail_tokens, fts_tokens,
                    created_at, updated_at, verified_at
                ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    mem_id,
                    ctx.project_id,
                    u["scope_branch"],
                    u["layer"],
                    u["kind"],
                    u["status"],
                    u["drift_status"],
                    u["importance"],
                    u["confidence"],
                    u["title"],
                    u["summary"],
                    u["why_context"],
                    u["body"],
                    json.dumps(u["paths"], ensure_ascii=False),
                    json.dumps(u["symbols"], ensure_ascii=False),
                    json.dumps(u["tags"], ensure_ascii=False),
                    u["base_sha"],
                    u["verified_sha"],
                    u["content_hash"],
                    core_tok,
                    detail_tok,
                    fts_tok,
                    u["created_at"] or now,
                    u["updated_at"] or now,
                    u["verified_at"] or now,
                ),
            )
            inserted += 1
        con.execute("COMMIT;")
    except BaseException:
        try:
            con.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        raise
    finally:
        con.close()

    log_event(
        data_dir,
        "ops",
        "import_memories",
        project_id=ctx.project_id,
        slug=ctx.slug,
        outcome="ok",
        details={"inserted": inserted, "updated": updated, "skipped_pinned": skipped_pinned},
    )
    return {
        "status": "ok",
        "project_id": ctx.project_id,
        "inserted": inserted,
        "updated": updated,
        "skipped_pinned": skipped_pinned,
        "total": len(prepared),
    }


def normalize_default_branch_scopes(data_dir: str) -> dict[str, int]:
    """Idempotently normalize scope_branch == default_branch -> '*' while preserving active rows."""
    reg = open_registry_ro(data_dir)
    if reg is None:
        return {"projects_checked": 0, "migrated": 0, "superseded_dups": 0}
    try:
        prows = reg.execute("SELECT project_id, default_branch FROM projects").fetchall()
    finally:
        reg.close()

    now = int(time.time())
    projects_checked = 0
    migrated = 0
    superseded_dups = 0

    for pr in prows:
        pid = str(pr["project_id"])
        def_br = str(pr["default_branch"] or "").strip()
        if def_br in ("", "*"):
            continue
        dbp = find_project_db_by_id(data_dir, pid)
        if not dbp or not os.path.exists(dbp):
            continue
        projects_checked += 1
        con = open_proj_rw(dbp)
        try:
            rows = con.execute(
                "SELECT id, kind, title, summary, status, content_hash FROM memories "
                "WHERE project_id = ? AND pinned = 0 AND scope_branch = ?",
                (pid, def_br),
            ).fetchall()
            if not rows:
                continue
            con.execute("BEGIN IMMEDIATE;")
            for r in rows:
                rid = str(r["id"])
                c_hash = str(r["content_hash"])
                r_status = str(r["status"])
                clash = con.execute(
                    "SELECT id, kind, title, summary, status, pinned FROM memories "
                    "WHERE project_id = ? AND scope_branch = '*' AND content_hash = ?",
                    (pid, c_hash),
                ).fetchone()
                if clash is None:
                    con.execute(
                        "UPDATE memories SET scope_branch = '*', updated_at = ? WHERE id = ? AND pinned = 0",
                        (now, rid),
                    )
                    migrated += 1
                elif r_status == "active" and str(clash["status"]) != "active" and int(clash["pinned"]) == 0:
                    legacy_hash = _content_hash(
                        str(clash["kind"]),
                        f"{clash['title']}:legacy:{clash['id']}",
                        str(clash["summary"]),
                    )
                    con.execute(
                        "UPDATE memories SET content_hash = ?, updated_at = ? WHERE id = ? AND pinned = 0",
                        (legacy_hash, now, str(clash["id"])),
                    )
                    con.execute(
                        "UPDATE memories SET scope_branch = '*', updated_at = ? WHERE id = ? AND pinned = 0",
                        (now, rid),
                    )
                    migrated += 1
                elif r_status == "active":
                    con.execute(
                        "UPDATE memories SET status = 'superseded', updated_at = ? WHERE id = ? AND pinned = 0",
                        (now, rid),
                    )
                    superseded_dups += 1
                else:
                    legacy_hash = _content_hash(str(r["kind"]), f"{r['title']}:legacy:{rid}", str(r["summary"]))
                    con.execute(
                        "UPDATE memories SET scope_branch = '*', content_hash = ?, updated_at = ? WHERE id = ? AND pinned = 0",
                        (legacy_hash, now, rid),
                    )
                    migrated += 1
            con.execute("COMMIT;")
        except BaseException:
            try:
                con.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise
        finally:
            con.close()
    return {"projects_checked": projects_checked, "migrated": migrated, "superseded_dups": superseded_dups}


def get_status(data_dir: str, workspace_path: str | None = None) -> dict[str, Any]:
    """Return read-only health & queue statistics including v3 pending & schema fields."""
    reg = open_registry_ro(data_dir)
    if reg is None:
        return {"initialized": False, "projects": []}
    reg_uv = 0
    try:
        uv_r = reg.execute("PRAGMA user_version;").fetchone()
        reg_uv = int(uv_r[0]) if uv_r else 0
        if workspace_path:
            ctx = resolve_workspace(workspace_path, workspace_path)
            if ctx is None:
                return {"initialized": True, "error": "excluded_or_invalid_workspace"}
            ctx = register_or_resolve_project(reg, ctx, create=False)
            prows = reg.execute("SELECT * FROM projects WHERE project_id = ?", (ctx.project_id,)).fetchall()
        else:
            prows = reg.execute("SELECT * FROM projects ORDER BY last_seen_at DESC LIMIT 25").fetchall()
    finally:
        reg.close()

    items: list[dict[str, Any]] = []
    for pr in prows:
        pid = str(pr["project_id"])
        dbp = find_project_db_by_id(data_dir, pid)
        stats: dict[str, Any] = {
            "project_id": pid,
            "slug": str(pr["slug"]),
            "root_path": str(pr["root_path"]),
            "default_branch": str(pr["default_branch"]),
            "has_pending_wal": int(pr["has_pending_wal"]),
            "pending_wal_count": int(pr["pending_wal_count"]),
            "oldest_pending_at": int(pr["oldest_pending_at"]),
            "last_gc_at": int(pr["last_gc_at"]),
            "schema_version": reg_uv,
            "active_memories": 0,
            "pinned_memories": 0,
            "open_conflicts": 0,
            "pending_wal": int(pr["pending_wal_count"]),
        }
        if dbp:
            con = open_proj_ro(dbp)
            if con is not None:
                try:
                    c1 = con.execute(
                        "SELECT COUNT(*) FROM memories WHERE project_id = ? AND status = 'active'", (pid,)
                    ).fetchone()
                    c2 = con.execute(
                        "SELECT COUNT(*) FROM memories WHERE project_id = ? AND status = 'active' AND pinned = 1", (pid,)
                    ).fetchone()
                    c3 = con.execute(
                        "SELECT COUNT(*) FROM memories WHERE project_id = ? AND status = 'conflict'", (pid,)
                    ).fetchone()
                    c4 = con.execute(
                        "SELECT COUNT(*) FROM wal_events WHERE project_id = ? AND processed_state = 'pending'", (pid,)
                    ).fetchone()
                    puv = con.execute("PRAGMA user_version;").fetchone()
                    stats["active_memories"] = int(c1[0]) if c1 else 0
                    stats["pinned_memories"] = int(c2[0]) if c2 else 0
                    stats["open_conflicts"] = int(c3[0]) if c3 else 0
                    stats["pending_wal"] = int(c4[0]) if c4 else 0
                    stats["schema_version"] = int(puv[0]) if puv else reg_uv
                finally:
                    con.close()
        items.append(stats)
    return {"initialized": True, "data_dir": data_dir, "schema_version": reg_uv, "projects": items}
