"""Lossless JSON & Markdown export/import preserving memory_hits, supersedes_id, drifted_since, and optional pinned restore."""

from __future__ import annotations

import json
import re
import sqlite3
import time
from typing import Any

from . import SCHEMA_VERSION
from .db import make_memory_id, open_proj_ro, open_proj_rw
from .git_ctx import is_valid_git_sha
from .schema import drop_pin_triggers, restore_pin_triggers
from .scrub import gitleaks_clean, scrub_text
from .telemetry import log_event


def format_memories_md(slug: str, project_id: str, items: list[dict[str, Any]]) -> str:
    lines: list[str] = [f"# Project Memories: {slug} ({project_id})", ""]
    for m in items:
        pin_mark = " [PINNED]" if m.get("pinned") else ""
        lines.append(f"## [{m['id']}] {m['title']}{pin_mark}")
        lines.append(
            f"- kind: `{m['kind']}` | layer: `{m['layer']}` | status: `{m['status']}` | "
            f"branch: `{m['scope_branch']}` | importance: {m['importance']} | drift: `{m['drift_status']}`"
        )
        if m.get("paths"):
            lines.append(f"- paths: {', '.join(m['paths'])}")
        if m.get("symbols"):
            lines.append(f"- symbols: {', '.join(m['symbols'])}")
        if m.get("tags"):
            lines.append(f"- tags: {', '.join(m['tags'])}")
        lines.append(f"\n{m['summary']}")
        if m.get("why_context"):
            lines.append(f"\n**Why:** {m['why_context']}")
        if m.get("body"):
            lines.append(f"\n{m['body']}")
        lines.append("")
    return "\n".join(lines)


def export_memories_impl(
    data_dir: str,
    workspace_path: str,
    fmt: str = "json",
    *,
    project_id: str | None = None,
) -> dict[str, Any] | str:
    """Export project memories losslessly (including memory_hits, supersedes_id, drifted_since, pinned)."""
    from .memory_crud import resolve_project_for_op

    norm_fmt = str(fmt or "json").strip().lower()
    if norm_fmt not in ("json", "md", "markdown"):
        raise ValueError(f"Unsupported export format: {fmt}")
    resolved = resolve_project_for_op(data_dir, workspace_path=workspace_path or None, project_id=project_id, create=False)
    if resolved is None:
        raise ValueError("Unable to resolve project")
    ctx, dbp = resolved
    items: list[dict[str, Any]] = []
    con = open_proj_ro(dbp, raise_on_busy=True)
    if con is not None:
        try:
            hcols = {str(r[1]) for r in con.execute("PRAGMA table_info(memory_hits);").fetchall()}
            has_split = "recall_hit_count" in hcols and "search_hit_count" in hcols
            has_surf = "surfaced_count" in hcols
            hit_select = (
                "coalesce(h.hit_count, 0) AS hit_count, coalesce(h.recall_hit_count, 0) AS recall_hit_count, "
                "coalesce(h.search_hit_count, 0) AS search_hit_count, coalesce(h.last_hit_at, 0) AS last_hit_at, "
                "coalesce(h.surfaced_count, 0) AS surfaced_count, coalesce(h.last_surfaced_at, 0) AS last_surfaced_at"
                if (has_split and has_surf)
                else (
                    "coalesce(h.hit_count, 0) AS hit_count, 0 AS recall_hit_count, 0 AS search_hit_count, "
                    "coalesce(h.last_hit_at, 0) AS last_hit_at, coalesce(h.surfaced_count, 0) AS surfaced_count, "
                    "coalesce(h.last_surfaced_at, 0) AS last_surfaced_at"
                    if has_surf
                    else "coalesce(h.hit_count, 0) AS hit_count, 0 AS recall_hit_count, 0 AS search_hit_count, "
                    "coalesce(h.last_hit_at, 0) AS last_hit_at, 0 AS surfaced_count, 0 AS last_surfaced_at"
                )
            )
            mcols = {str(r[1]) for r in con.execute("PRAGMA table_info(memories);").fetchall()}
            drift_since_sel = "m.drifted_since" if "drifted_since" in mcols else "0 AS drifted_since"
            rows = con.execute(
                f"""
                SELECT m.*, {drift_since_sel}, {hit_select}
                FROM memories m
                LEFT JOIN memory_hits h ON h.memory_id = m.id
                WHERE m.project_id = ?
                ORDER BY m.pinned DESC, m.updated_at DESC, m.created_at DESC
                """,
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
                        "drifted_since": int(r["drifted_since"] or 0),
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
                        "hits": {
                            "hit_count": int(r["hit_count"] or 0),
                            "recall_hit_count": int(r["recall_hit_count"] or 0),
                            "search_hit_count": int(r["search_hit_count"] or 0),
                            "last_hit_at": int(r["last_hit_at"] or 0),
                            "surfaced_count": int(r["surfaced_count"] or 0),
                            "last_surfaced_at": int(r["last_surfaced_at"] or 0),
                        },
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
    return format_memories_md(ctx.slug, ctx.project_id, items)


def import_memories_impl(
    data_dir: str,
    workspace_path: str,
    payload: dict[str, Any],
    *,
    project_id: str | None = None,
    restore_pinned: bool = False,
) -> dict[str, Any]:
    """Losslessly import exported memories (preserving memory_hits, supersedes_id, and optional --restore-pinned)."""
    from .memory_crud import (
        _VALID_DRIFT,
        _VALID_KINDS,
        _VALID_LAYERS,
        _VALID_STATUSES,
        _clean_paths,
        _content_hash,
        _json_list,
        _split_tokens,
        normalize_scope_branch,
        resolve_project_for_op,
    )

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
        raw_pinned = 1 if (restore_pinned and int(raw.get("pinned") or 0) == 1) else 0
        # Enforce invariant: pinned=1 rows must be active so triggers never lock malformed archived/conflict rows
        eff_pinned = 1 if (raw_pinned == 1 and st == "active") else 0
        raw_chash = str(raw.get("content_hash") or "").strip()
        eff_chash = raw_chash if (raw_chash and len(raw_chash) <= 64) else _content_hash(kind, title, summary)
        hits_raw = raw.get("hits") if isinstance(raw.get("hits"), dict) else {}
        raw_cand_id = str(raw.get("id") or "").strip()
        cand_id = raw_cand_id if re.match(r"^M-[A-Za-z0-9_-]{1,30}$", raw_cand_id) else ""
        raw_base_sha = raw.get("base_sha")
        raw_ver_sha = raw.get("verified_sha")
        safe_base_sha = raw_base_sha.strip() if is_valid_git_sha(raw_base_sha) else None
        safe_ver_sha = raw_ver_sha.strip() if is_valid_git_sha(raw_ver_sha) else None
        prepared.append(
            {
                "cand_id": cand_id,
                "kind": kind,
                "layer": layer,
                "status": st,
                "pinned": eff_pinned,
                "drift_status": drift,
                "drifted_since": max(0, int(raw.get("drifted_since") or 0)),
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
                "base_sha": safe_base_sha,
                "verified_sha": safe_ver_sha,
                "supersedes_id": str(raw.get("supersedes_id") or "").strip() or None,
                "content_hash": eff_chash,
                "created_at": int(raw.get("created_at") or 0),
                "updated_at": int(raw.get("updated_at") or 0),
                "verified_at": int(raw.get("verified_at") or 0),
                "hits": {
                    "hit_count": max(0, int(hits_raw.get("hit_count") or 0)),
                    "recall_hit_count": max(0, int(hits_raw.get("recall_hit_count") or 0)),
                    "search_hit_count": max(0, int(hits_raw.get("search_hit_count") or 0)),
                    "last_hit_at": max(0, int(hits_raw.get("last_hit_at") or 0)),
                    "surfaced_count": max(0, int(hits_raw.get("surfaced_count") or 0)),
                    "last_surfaced_at": max(0, int(hits_raw.get("last_surfaced_at") or 0)),
                },
            }
        )

    now = int(time.time())
    inserted = 0
    updated = 0
    skipped_pinned = 0
    id_map: dict[str, str] = {}
    sup_links: list[tuple[str, str]] = []

    con = open_proj_rw(dbp, lock_ddl=not restore_pinned)
    try:
        con.execute("BEGIN IMMEDIATE;")
        if restore_pinned:
            drop_pin_triggers(con)
        try:
            for u in prepared:
                existing = con.execute(
                    "SELECT id, pinned FROM memories WHERE project_id = ? AND scope_branch = ? AND content_hash = ?",
                    (ctx.project_id, u["scope_branch"], u["content_hash"]),
                ).fetchone()
                if existing is not None:
                    mem_id = str(existing["id"])
                    if u["cand_id"]:
                        id_map[u["cand_id"]] = mem_id
                    if int(existing["pinned"]) == 1 and not restore_pinned:
                        skipped_pinned += 1
                        continue
                    core_tok, detail_tok, _fts_tok = _split_tokens(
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
                    eff_pinned = 1 if (u["pinned"] == 1 or int(existing["pinned"]) == 1) else 0
                    eff_status = "active" if eff_pinned == 1 else u["status"]
                    con.execute(
                        """
                        UPDATE memories SET
                            layer = ?, status = ?, pinned = ?,
                            drift_status = ?, drifted_since = ?,
                            importance = ?, confidence = ?,
                            why_context = ?, body = ?, paths_json = ?, symbols_json = ?, tags_json = ?,
                            base_sha = COALESCE(?, base_sha), verified_sha = COALESCE(?, verified_sha),
                            core_tokens = ?, detail_tokens = ?, fts_tokens = '',
                            updated_at = ?, verified_at = ?
                        WHERE id = ?
                        """,
                        (
                            u["layer"],
                            eff_status,
                            eff_pinned,
                            u["drift_status"],
                            u["drifted_since"],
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
                            u["updated_at"] or now,
                            u["verified_at"] or now,
                            mem_id,
                        ),
                    )
                    updated += 1
                else:
                    cand_id = u["cand_id"]
                    if cand_id.startswith("M-") and len(cand_id) <= 32:
                        clash_id = con.execute("SELECT 1 FROM memories WHERE id = ?", (cand_id,)).fetchone()
                        mem_id = cand_id if clash_id is None else make_memory_id()
                    else:
                        mem_id = make_memory_id()
                    if cand_id:
                        id_map[cand_id] = mem_id

                    core_tok, detail_tok, _fts_tok = _split_tokens(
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
                            id, project_id, scope_branch, layer, kind, status, pinned, drift_status, drifted_since,
                            importance, confidence, title, summary, why_context, body,
                            paths_json, symbols_json, tags_json, base_sha, verified_sha,
                            supersedes_id, content_hash, core_tokens, detail_tokens, fts_tokens,
                            created_at, updated_at, verified_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, '', ?, ?, ?)
                        """,
                        (
                            mem_id,
                            ctx.project_id,
                            u["scope_branch"],
                            u["layer"],
                            u["kind"],
                            u["status"],
                            u["pinned"],
                            u["drift_status"],
                            u["drifted_since"],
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
                            u["created_at"] or now,
                            u["updated_at"] or now,
                            u["verified_at"] or now,
                        ),
                    )
                    inserted += 1

                if u["supersedes_id"]:
                    sup_links.append((mem_id, u["supersedes_id"]))

                hits = u["hits"]
                if any(hits.values()):
                    con.execute(
                        """
                        INSERT INTO memory_hits(
                            memory_id, hit_count, recall_hit_count, search_hit_count,
                            last_hit_at, surfaced_count, last_surfaced_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(memory_id) DO UPDATE SET
                            hit_count = MAX(memory_hits.hit_count, excluded.hit_count),
                            recall_hit_count = MAX(memory_hits.recall_hit_count, excluded.recall_hit_count),
                            search_hit_count = MAX(memory_hits.search_hit_count, excluded.search_hit_count),
                            last_hit_at = MAX(memory_hits.last_hit_at, excluded.last_hit_at),
                            surfaced_count = MAX(memory_hits.surfaced_count, excluded.surfaced_count),
                            last_surfaced_at = MAX(memory_hits.last_surfaced_at, excluded.last_surfaced_at)
                        """,
                        (
                            mem_id,
                            hits["hit_count"],
                            hits["recall_hit_count"],
                            hits["search_hit_count"],
                            hits["last_hit_at"],
                            hits["surfaced_count"],
                            hits["last_surfaced_at"],
                        ),
                    )

            # Second pass: restore valid supersedes_id links (never self-referencing, avoid conflict-dedup crash)
            for mem_id, orig_sup in sup_links:
                mapped_sup = id_map.get(orig_sup, orig_sup)
                if mapped_sup == mem_id:
                    continue
                exists_sup = con.execute(
                    "SELECT 1 FROM memories WHERE id = ? AND project_id = ?",
                    (mapped_sup, ctx.project_id),
                ).fetchone()
                if exists_sup is None:
                    continue
                mrow = con.execute("SELECT status FROM memories WHERE id = ?", (mem_id,)).fetchone()
                if mrow is not None and str(mrow["status"]) == "conflict":
                    dup_cf = con.execute(
                        "SELECT id FROM memories WHERE project_id = ? AND supersedes_id = ? AND status = 'conflict' AND id != ?",
                        (ctx.project_id, mapped_sup, mem_id),
                    ).fetchone()
                    if dup_cf is not None:
                        con.execute("UPDATE memories SET status = 'archived', updated_at = ? WHERE id = ? AND pinned = 0", (now, mem_id))
                        continue
                con.execute(
                    "UPDATE memories SET supersedes_id = ? WHERE id = ?",
                    (mapped_sup, mem_id),
                )
        finally:
            if restore_pinned:
                restore_pin_triggers(con)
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
        details={
            "inserted": inserted,
            "updated": updated,
            "skipped_pinned": skipped_pinned,
            "restore_pinned": bool(restore_pinned),
        },
    )
    return {
        "status": "ok",
        "project_id": ctx.project_id,
        "inserted": inserted,
        "updated": updated,
        "skipped_pinned": skipped_pinned,
        "total": len(prepared),
    }
