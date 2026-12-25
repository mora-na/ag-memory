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

from .config import load_config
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
    if isinstance(val, (str, bytes)) or not isinstance(val, (list, tuple)):
        raise TypeError("Expected a list of strings")
    out: list[str] = []
    for item in val[:max_items]:
        s = scrub_text(str(item), max_len=240)
        if s and s not in out:
            out.append(s)
    return out


def _clean_paths(val: list[str] | None, root_path: str = "", max_items: int = 24) -> list[str]:
    from .scrub import is_secret_path

    if not val:
        return []
    if isinstance(val, (str, bytes)) or not isinstance(val, (list, tuple)):
        raise TypeError("paths must be a list of relative file path strings")
    out: list[str] = []
    for item in val[:max_items]:
        s = normalize_rel_path(scrub_text(str(item), max_len=240), root_path)
        if not s or is_secret_path(s, root_path=root_path):
            continue
        if s not in out:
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
            core_tok, detail_tok, _fts_tok = _split_tokens(
                project_id, title, summary, paths, symbols, tags, "", why_context=why_context, mem_id=prev_id
            )
            con.execute(
                """
                UPDATE memories
                SET status = 'conflict', title = ?, summary = ?, why_context = ?,
                    paths_json = ?, symbols_json = ?, tags_json = ?,
                    supersedes_id = COALESCE(?, supersedes_id),
                    core_tokens = ?, detail_tokens = ?, fts_tokens = '', updated_at = ?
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
                    now,
                    prev_id,
                ),
            )
            return prev_id, True
        c_hash = _content_hash("decision", f"CONFLICT:{tgt_key}:{uuid.uuid4().hex[:8]}:{title}", summary)

    new_id = make_memory_id()
    core_tok, detail_tok, _fts_tok = _split_tokens(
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
                  ?, ?, ?, '', ?, ?, ?, NULL, NULL, ?, ?, ?, ?, '', ?, ?, ?)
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
            now,
            now,
            now,
        ),
    )
    return new_id, True


_REDACT_MARKERS = ("[REDACTED]", "[REDACTED_TOKEN]", "[REDACTED_PEM_KEY]", "[TAG-ESCAPED]")


def _text_was_redacted(raw: str, cleaned: str) -> bool:
    if not raw or not cleaned:
        return False
    for marker in _REDACT_MARKERS:
        if cleaned.count(marker) > raw.count(marker):
            return True
    return False


def _merge_rich_text(old_text: str, new_text: str, max_len: int) -> str:
    """Merge existing and incoming body/why_context without letting short text silently clobber richer content."""
    from .dedup import canonical_text

    old_s = (old_text or "").strip()
    new_s = (new_text or "").strip()
    if not new_s:
        return clip_text(old_s, max_len)
    if not old_s:
        return clip_text(new_s, max_len)
    if new_s in old_s:
        return clip_text(old_s, max_len)
    if old_s in new_s:
        return clip_text(new_s, max_len)
    if canonical_text(new_s) == canonical_text(old_s):
        return clip_text(old_s if len(old_s) >= len(new_s) else new_s, max_len)
    merged = f"{old_s}\n\n{new_s}"
    if len(merged) <= max_len:
        return merged
    if len(old_s) >= len(new_s):
        return clip_text(merged, max_len)
    return clip_text(f"{new_s}\n\n{old_s}", max_len)


def _merge_str_lists(existing_json: Any, incoming: list[str], max_items: int = 24) -> list[str]:
    out: list[str] = []
    try:
        old = json.loads(str(existing_json or "[]"))
        if isinstance(old, list):
            for x in old:
                s = str(x).strip()
                if s and s not in out:
                    out.append(s)
    except (ValueError, TypeError):
        pass
    for x in incoming:
        s = str(x).strip()
        if s and s not in out:
            out.append(s)
    return out[:max_items]


def upsert_memory_tx(
    con: sqlite3.Connection,
    project_id: str,
    *,
    kind: str,
    layer: str,
    status: str,
    title: str,
    summary: str,
    why_context: str,
    body: str,
    paths: list[str],
    symbols: list[str],
    tags: list[str],
    scope_branch: str,
    importance: int,
    confidence: float,
    base_sha: str | None,
    verified_sha: str | None,
    supersedes_id: str | None,
    now: int,
    sem_model: str = "",
    sem_vec: list[float] | None = None,
    on_pinned_supersede: str = "conflict",
    dedup_enabled: bool = True,
    dedup_similarity_threshold: float = 0.78,
    dedup_title_threshold: float = 0.85,
) -> dict[str, Any]:
    """Unified transactional memory upsert shared by record_memory, commit_batch, and resolve_conflict."""
    from .dedup import find_best_near_duplicate
    from .semantic import upsert_memory_vector

    c_hash = _content_hash(kind, title, summary)
    existing = con.execute(
        "SELECT id, pinned, status, drift_status, drifted_since, supersedes_id, layer, importance, confidence, "
        "why_context, body, paths_json, symbols_json, tags_json "
        "FROM memories WHERE project_id = ? AND scope_branch = ? AND content_hash = ?",
        (project_id, scope_branch, c_hash),
    ).fetchone()

    if supersedes_id:
        tgt = con.execute(
            "SELECT id, pinned FROM memories WHERE id = ? AND project_id = ?",
            (str(supersedes_id), project_id),
        ).fetchone()
        if tgt is None:
            raise ValueError(f"supersedes_id not found in project: {supersedes_id}")
        if status == "conflict" or (int(tgt["pinned"]) == 1 and on_pinned_supersede == "conflict"):
            cid, _ = _upsert_conflict_alert(
                con,
                project_id,
                str(tgt["id"]),
                title,
                summary,
                why_context,
                paths,
                symbols,
                tags,
                now,
                drift_fingerprint="",
                scope_branch="*",
            )
            return {"id": cid, "project_id": project_id, "status": "conflict", "target_id": str(tgt["id"])}
        if int(tgt["pinned"]) == 1:
            raise ValueError(f"Cannot supersede pinned=1 target {supersedes_id} with status=active")
        if existing is not None and str(existing["id"]) == str(supersedes_id):
            if str(existing["status"]) == "superseded":
                return {
                    "id": str(existing["id"]),
                    "project_id": project_id,
                    "status": "superseded",
                    "scope_branch": scope_branch,
                    "upserted": False,
                }
        else:
            con.execute(
                "UPDATE memories SET status = 'superseded', updated_at = ? WHERE id = ? AND pinned = 0",
                (now, str(supersedes_id)),
            )
    elif status == "conflict":
        cid, _ = _upsert_conflict_alert(
            con,
            project_id,
            None,
            title,
            summary,
            why_context,
            paths,
            symbols,
            tags,
            now,
            drift_fingerprint="",
            scope_branch=scope_branch,
        )
        return {"id": cid, "project_id": project_id, "status": "conflict", "target_id": None}

    if existing is not None:
        if int(existing["pinned"]) == 1:
            return {"id": str(existing["id"]), "project_id": project_id, "status": "pinned_preserved"}
        if str(existing["status"]) == "superseded" and supersedes_id and str(supersedes_id) == str(existing["id"]):
            return {"id": str(existing["id"]), "project_id": project_id, "status": "superseded", "upserted": False}
        mem_id = str(existing["id"])
        safe_sup = None if (supersedes_id and str(supersedes_id) == mem_id) else supersedes_id
        old_paths = _merge_str_lists(existing["paths_json"], [])
        old_drift = str(existing["drift_status"] or "ok")
        old_drifted_since = int(existing["drifted_since"] or 0)
        eff_why = _merge_rich_text(str(existing["why_context"] or ""), why_context, 1200)
        eff_body = _merge_rich_text(str(existing["body"] or ""), body, 4000)
        if paths:
            eff_paths = list(paths)
            eff_drift = "ok"
            eff_drifted_since = 0
            update_sha_sql = "base_sha = ?, verified_sha = ?,"
            sha_params: tuple[Any, ...] = (base_sha, verified_sha)
        elif old_paths:
            # Pathless re-record must not wipe verified_sha or falsely clear drift on existing tracked paths
            eff_paths = old_paths
            eff_drift = old_drift
            eff_drifted_since = old_drifted_since
            update_sha_sql = ""
            sha_params = ()
        else:
            eff_paths = []
            eff_drift = "ok"
            eff_drifted_since = 0
            update_sha_sql = "base_sha = ?, verified_sha = ?,"
            sha_params = (base_sha, verified_sha)
        eff_syms = symbols if symbols else _merge_str_lists(existing["symbols_json"], [])
        eff_tags = tags if tags else _merge_str_lists(existing["tags_json"], [])
        core_tok, detail_tok, _fts_tok = _split_tokens(
            project_id,
            title,
            summary,
            eff_paths,
            eff_syms,
            eff_tags,
            eff_body,
            why_context=eff_why,
            mem_id=mem_id,
        )
        con.execute(
            f"""
            UPDATE memories SET
                layer = ?, status = 'active', drift_status = ?, drifted_since = ?,
                importance = ?, confidence = ?,
                why_context = ?, body = ?, paths_json = ?, symbols_json = ?, tags_json = ?,
                {update_sha_sql}
                supersedes_id = COALESCE(?, supersedes_id),
                core_tokens = ?, detail_tokens = ?, fts_tokens = '', updated_at = ?, verified_at = ?
            WHERE id = ? AND pinned = 0
            """,
            (
                layer,
                eff_drift,
                eff_drifted_since,
                importance,
                confidence,
                eff_why,
                eff_body,
                json.dumps(eff_paths, ensure_ascii=False),
                json.dumps(eff_syms, ensure_ascii=False),
                json.dumps(eff_tags, ensure_ascii=False),
                *sha_params,
                safe_sup,
                core_tok,
                detail_tok,
                now,
                now,
                mem_id,
            ),
        )
        if sem_vec and sem_model:
            upsert_memory_vector(con, mem_id, sem_model, c_hash, sem_vec)
        return {
            "id": mem_id,
            "project_id": project_id,
            "status": "active",
            "scope_branch": scope_branch,
            "upserted": True,
        }

    # Storage-level near-duplicate detection & safe merge (only when active, no explicit supersedes_id)
    if dedup_enabled and status == "active" and not supersedes_id:
        near = find_best_near_duplicate(
            con,
            project_id,
            scope_branch,
            kind,
            title,
            summary,
            symbols=symbols,
            similarity_threshold=dedup_similarity_threshold,
            title_threshold=dedup_title_threshold,
        )
        if near is not None:
            old_row = near["row"]
            mem_id = str(old_row["id"])
            if int(old_row["pinned"]) == 1:
                return {
                    "id": mem_id,
                    "project_id": project_id,
                    "status": "pinned_preserved",
                    "scope_branch": scope_branch,
                    "upserted": False,
                    "dedup_merged": False,
                    "dedup_pinned_match": True,
                    "dedup_similarity": near["similarity"],
                }
            old_drift = str(old_row["drift_status"] or "ok")
            old_drifted_since = int(old_row["drifted_since"] or 0)
            old_paths = _merge_str_lists(old_row["paths_json"], [])
            eff_layer = "L2_SEMANTIC" if ("L2_SEMANTIC" in (layer, str(old_row["layer"]))) else layer
            eff_imp = max(int(old_row["importance"] or 3), int(importance))
            eff_conf = max(float(old_row["confidence"] or 0.8), float(confidence))
            eff_why = _merge_rich_text(str(old_row["why_context"] or ""), why_context, 1200)
            eff_body = _merge_rich_text(str(old_row["body"] or ""), body, 4000)
            # Never drag dead paths/symbols from a drifted memory into a fresh replacement that supplies new ones,
            # and never let a pathless merge clear file_modified/path_missing/symbol_missing or overwrite verified_sha.
            if old_drift in ("path_missing", "symbol_missing") and paths:
                eff_paths = list(paths)
                eff_syms = list(symbols) if symbols else []
                eff_drift = "ok"
                eff_drifted_since = 0
            elif (not paths) and old_paths:
                eff_paths = old_paths
                eff_syms = _merge_str_lists(old_row["symbols_json"], symbols)
                eff_drift = old_drift
                eff_drifted_since = old_drifted_since
            else:
                eff_paths = _merge_str_lists(old_row["paths_json"], paths)
                eff_syms = _merge_str_lists(old_row["symbols_json"], symbols)
                eff_drift = "ok"
                eff_drifted_since = 0
            eff_tags = _merge_str_lists(old_row["tags_json"], tags)
            paths_changed = set(eff_paths) != set(old_paths)
            preserve_existing_sha = (not paths) and bool(old_paths)
            needs_sha_rebind = bool(paths and eff_paths and set(eff_paths) != set(paths))
            # Only adopt new content_hash if no other row holds it
            clash = con.execute(
                "SELECT id FROM memories WHERE project_id = ? AND scope_branch = ? AND content_hash = ? AND id != ?",
                (project_id, scope_branch, c_hash, mem_id),
            ).fetchone()
            eff_hash = str(old_row["content_hash"]) if clash is not None else c_hash
            core_tok, detail_tok, _fts_tok = _split_tokens(
                project_id,
                title,
                summary,
                eff_paths,
                eff_syms,
                eff_tags,
                eff_body,
                why_context=eff_why,
                mem_id=mem_id,
            )
            if preserve_existing_sha:
                sha_sql = ""
                sha_vals: tuple[Any, ...] = ()
            elif paths_changed:
                sha_sql = "base_sha = ?, verified_sha = ?,"
                sha_vals = (base_sha, verified_sha)
            else:
                sha_sql = "base_sha = COALESCE(?, base_sha), verified_sha = COALESCE(?, verified_sha),"
                sha_vals = (base_sha, verified_sha)
            con.execute(
                f"""
                UPDATE memories SET
                    layer = ?, status = 'active', drift_status = ?, drifted_since = ?,
                    importance = ?, confidence = ?,
                    title = ?, summary = ?, why_context = ?, body = ?,
                    paths_json = ?, symbols_json = ?, tags_json = ?,
                    {sha_sql}
                    content_hash = ?, core_tokens = ?, detail_tokens = ?, fts_tokens = '',
                    updated_at = ?, verified_at = ?
                WHERE id = ? AND pinned = 0
                """,
                (
                    eff_layer,
                    eff_drift,
                    eff_drifted_since,
                    eff_imp,
                    eff_conf,
                    title,
                    summary,
                    eff_why,
                    eff_body,
                    json.dumps(eff_paths, ensure_ascii=False),
                    json.dumps(eff_syms, ensure_ascii=False),
                    json.dumps(eff_tags, ensure_ascii=False),
                    *sha_vals,
                    eff_hash,
                    core_tok,
                    detail_tok,
                    now,
                    now,
                    mem_id,
                ),
            )
            if sem_vec and sem_model:
                upsert_memory_vector(con, mem_id, sem_model, eff_hash, sem_vec)
            return {
                "id": mem_id,
                "project_id": project_id,
                "status": "active",
                "scope_branch": scope_branch,
                "upserted": True,
                "dedup_merged": True,
                "dedup_similarity": near["similarity"],
                "_eff_paths": eff_paths,
                "_needs_sha_rebind": needs_sha_rebind,
            }

    mem_id = make_memory_id()
    core_tok, detail_tok, _fts_tok = _split_tokens(
        project_id,
        title,
        summary,
        paths,
        symbols,
        tags,
        body,
        why_context=why_context,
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
        ) VALUES (?, ?, ?, ?, ?, 'active', 0, 'ok', 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?)
        """,
        (
            mem_id,
            project_id,
            scope_branch,
            layer,
            kind,
            importance,
            confidence,
            title,
            summary,
            why_context,
            body,
            json.dumps(paths, ensure_ascii=False),
            json.dumps(symbols, ensure_ascii=False),
            json.dumps(tags, ensure_ascii=False),
            base_sha,
            verified_sha,
            supersedes_id,
            c_hash,
            core_tok,
            detail_tok,
            now,
            now,
            now,
        ),
    )
    if sem_vec and sem_model:
        upsert_memory_vector(con, mem_id, sem_model, c_hash, sem_vec)
    return {
        "id": mem_id,
        "project_id": project_id,
        "status": "active",
        "scope_branch": scope_branch,
        "upserted": False,
    }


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

    redacted_fields: list[str] = []
    if _text_was_redacted(title, clean_title):
        redacted_fields.append("title")
    if _text_was_redacted(summary, clean_summary):
        redacted_fields.append("summary")
    if _text_was_redacted(why_context, clean_why):
        redacted_fields.append("why_context")
    if _text_was_redacted(body, clean_body):
        redacted_fields.append("body")
    if paths:
        from .scrub import is_secret_path

        if any(is_secret_path(str(p), root_path=ctx.root_path) for p in paths if p):
            redacted_fields.append("paths")
    if symbols and any(_text_was_redacted(str(s), scrub_text(str(s), 240)) for s in symbols):
        redacted_fields.append("symbols")
    if tags and any(_text_was_redacted(str(t), scrub_text(str(t), 240)) for t in tags):
        redacted_fields.append("tags")

    raw_branch = scope_branch or ("*" if ctx.branch == ctx.default_branch else ctx.branch)
    branch_val = normalize_scope_branch(raw_branch, ctx.default_branch)

    combined = "\n".join(
        [clean_title, clean_summary, clean_why, clean_body, branch_val, *clean_paths, *clean_symbols, *clean_tags]
    )
    ok, reason = gitleaks_clean(combined)
    if not ok:
        raise ValueError(reason)

    from .semantic import fetch_embedding

    base_sha, verified_sha = compute_verified_binding(ctx.root_path, ctx.default_branch, clean_paths, ctx.is_git)
    full_cfg = load_config(data_dir)
    sem_cfg = full_cfg.get("recall", {}).get("semantic")
    dedup_cfg = full_cfg.get("dedup") or {}
    sem_model = str(sem_cfg.get("model") or "") if (isinstance(sem_cfg, dict) and sem_cfg.get("enabled")) else ""
    sem_vec = fetch_embedding(f"{clean_title}\n{clean_summary}", sem_cfg, data_dir=data_dir) if sem_model else None
    now = int(time.time())
    imp = max(1, min(5, int(importance)))
    conf = max(0.0, min(1.0, float(confidence)))

    eff_paths_rebind: list[str] = []
    con = open_proj_rw(dbp)
    try:
        con.execute("BEGIN IMMEDIATE;")
        res = upsert_memory_tx(
            con,
            ctx.project_id,
            kind=kind,
            layer=layer,
            status=status,
            title=clean_title,
            summary=clean_summary,
            why_context=clean_why,
            body=clean_body,
            paths=clean_paths,
            symbols=clean_symbols,
            tags=clean_tags,
            scope_branch=branch_val,
            importance=imp,
            confidence=conf,
            base_sha=base_sha,
            verified_sha=verified_sha,
            supersedes_id=supersedes_id,
            now=now,
            sem_model=sem_model,
            sem_vec=sem_vec,
            on_pinned_supersede="conflict",
            dedup_enabled=bool(dedup_cfg.get("enabled", True)),
            dedup_similarity_threshold=float(dedup_cfg.get("similarity_threshold", 0.78)),
            dedup_title_threshold=float(dedup_cfg.get("title_threshold", 0.85)),
        )
        con.execute("COMMIT;")
        if res.pop("_needs_sha_rebind", False):
            eff_paths_rebind = list(res.pop("_eff_paths", []) or [])
        else:
            res.pop("_eff_paths", None)
    except BaseException:
        try:
            con.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        raise
    finally:
        con.close()

    # Rebind verified_sha over merged eff_paths strictly OUTSIDE any SQLite write transaction
    if eff_paths_rebind and res.get("status") == "active":
        eff_base, eff_ver = compute_verified_binding(ctx.root_path, ctx.default_branch, eff_paths_rebind, ctx.is_git)
        con_rb = open_proj_rw(dbp)
        try:
            con_rb.execute("BEGIN IMMEDIATE;")
            con_rb.execute(
                "UPDATE memories SET base_sha = COALESCE(?, base_sha), verified_sha = ? WHERE id = ? AND pinned = 0",
                (eff_base, eff_ver, str(res["id"])),
            )
            con_rb.execute("COMMIT;")
        except BaseException:
            try:
                con_rb.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise
        finally:
            con_rb.close()

    res["redacted"] = bool(redacted_fields)
    if redacted_fields:
        res["redacted_fields"] = redacted_fields

    outcome = "upserted" if res.get("upserted") else str(res.get("status") or "active")
    if res.get("status") == "active":
        log_event(
            data_dir,
            "ops",
            "record_memory",
            project_id=ctx.project_id,
            slug=ctx.slug,
            outcome=outcome,
            details={
                "id": res["id"],
                "kind": kind,
                "layer": layer,
                "scope_branch": branch_val,
                "upserted": bool(res.get("upserted", False)),
                "redacted": bool(redacted_fields),
            },
        )
    return res


def update_memory(
    data_dir: str,
    workspace_path: str | None,
    mem_id: str,
    *,
    project_id: str | None = None,
    title: str | None = None,
    summary: str | None = None,
    why_context: str | None = None,
    body: str | None = None,
    append_body: str | None = None,
    paths: list[str] | None = None,
    symbols: list[str] | None = None,
    tags: list[str] | None = None,
    importance: int | None = None,
    verify_ok: bool = False,
) -> dict[str, Any]:
    """Incrementally patch a non-pinned active M-* memory (supports append_body and verify_ok SHA rebinding)."""
    if not mem_id or not str(mem_id).strip().startswith("M-"):
        raise ValueError(f"Valid M-* memory_id is required: {mem_id}")
    if body is not None and append_body is not None:
        raise ValueError("Cannot specify both body and append_body in update_memory")
    has_any_change = any(
        v is not None for v in (title, summary, why_context, body, append_body, paths, symbols, tags, importance)
    ) or bool(verify_ok)
    if not has_any_change:
        raise ValueError("At least one patch field or verify_ok=True is required for update")
    resolved = resolve_project_for_op(data_dir, workspace_path=workspace_path or None, project_id=project_id, create=False)
    if resolved is None:
        raise ValueError("Unable to resolve project")
    ctx, dbp = resolved
    if not os.path.exists(dbp):
        raise ValueError("Project DB missing")

    from .gc_ops import project_lock
    from .semantic import upsert_memory_vector

    with project_lock(data_dir, ctx.project_id):
        con_ro = open_proj_ro(dbp)
        if con_ro is None:
            raise ValueError("Unable to open project DB read-only")
        try:
            row0 = con_ro.execute(
                "SELECT * FROM memories WHERE id = ? AND project_id = ?",
                (str(mem_id).strip(), ctx.project_id),
            ).fetchone()
        finally:
            con_ro.close()
        if row0 is None:
            raise ValueError(f"Memory not found: {mem_id}")
        if int(row0["pinned"]) == 1:
            raise ValueError(f"Cannot update pinned=1 memory {mem_id}; unpin in terminal or emit conflict")
        if str(row0["status"]) != "active":
            raise ValueError(f"Cannot update non-active memory {mem_id} (status={row0['status']})")

        redacted_fields: list[str] = []
        new_title = str(row0["title"])
        if title is not None:
            new_title = scrub_text(str(title), 140)
            if _text_was_redacted(str(title), new_title):
                redacted_fields.append("title")
        new_summary = str(row0["summary"])
        if summary is not None:
            new_summary = scrub_text(str(summary), 360)
            if _text_was_redacted(str(summary), new_summary):
                redacted_fields.append("summary")
        if not new_title or not new_summary:
            raise ValueError("title and summary cannot be empty after sanitization")

        new_why = str(row0["why_context"] or "")
        if why_context is not None:
            new_why = scrub_text(str(why_context), 1200)
            if _text_was_redacted(str(why_context), new_why):
                redacted_fields.append("why_context")

        old_body = str(row0["body"] or "")
        if body is not None:
            new_body = scrub_text(str(body), 4000)
            if _text_was_redacted(str(body), new_body):
                redacted_fields.append("body")
        elif append_body is not None:
            clean_app = scrub_text(str(append_body), 4000)
            if _text_was_redacted(str(append_body), clean_app):
                redacted_fields.append("append_body")
            new_body = _merge_rich_text(old_body, clean_app, 4000)
        else:
            new_body = old_body

        old_paths = json.loads(row0["paths_json"] or "[]")
        if paths is not None:
            from .scrub import is_secret_path

            new_paths = _clean_paths(paths, ctx.root_path)
            if any(is_secret_path(str(p), root_path=ctx.root_path) for p in paths if p):
                redacted_fields.append("paths")
        else:
            new_paths = list(old_paths)

        old_syms = json.loads(row0["symbols_json"] or "[]")
        if symbols is not None:
            new_syms = _json_list(symbols)
            if any(_text_was_redacted(str(s), scrub_text(str(s), 240)) for s in symbols):
                redacted_fields.append("symbols")
        else:
            new_syms = list(old_syms)

        old_tags = json.loads(row0["tags_json"] or "[]")
        if tags is not None:
            new_tags = _json_list(tags)
            if any(_text_was_redacted(str(t), scrub_text(str(t), 240)) for t in tags):
                redacted_fields.append("tags")
        else:
            new_tags = list(old_tags)
        new_imp = max(1, min(5, int(importance))) if importance is not None else int(row0["importance"])

        combined = "\n".join([new_title, new_summary, new_why, new_body, *new_paths, *new_syms, *new_tags])
        ok, reason = gitleaks_clean(combined)
        if not ok:
            raise ValueError(reason)

        rebind_needed = bool(verify_ok or (paths is not None and set(new_paths) != set(old_paths)))
        base_sha = row0["base_sha"]
        verified_sha = row0["verified_sha"]
        if rebind_needed:
            base_sha, verified_sha = compute_verified_binding(ctx.root_path, ctx.default_branch, new_paths, ctx.is_git)

        sem_cfg = load_config(data_dir).get("recall", {}).get("semantic")
        sem_model = str(sem_cfg.get("model") or "") if (isinstance(sem_cfg, dict) and sem_cfg.get("enabled")) else ""
        sem_vec: list[float] | None = None
        if sem_model and (title is not None or summary is not None):
            from .semantic import fetch_embedding

            sem_vec = fetch_embedding(f"{new_title}\n{new_summary}", sem_cfg, data_dir=data_dir)

        mid = str(row0["id"])
        now = int(time.time())
        c_hash = _content_hash(str(row0["kind"]), new_title, new_summary)
        core_tok, detail_tok, _fts_tok = _split_tokens(
            ctx.project_id,
            new_title,
            new_summary,
            new_paths,
            new_syms,
            new_tags,
            new_body,
            why_context=new_why,
            mem_id=mid,
        )

        con = open_proj_rw(dbp)
        try:
            con.execute("BEGIN IMMEDIATE;")
            clash = con.execute(
                "SELECT id FROM memories WHERE project_id = ? AND scope_branch = ? AND content_hash = ? AND id != ?",
                (ctx.project_id, str(row0["scope_branch"]), c_hash, mid),
            ).fetchone()
            eff_hash = str(row0["content_hash"]) if clash is not None else c_hash
            eff_drift = "ok" if rebind_needed else str(row0["drift_status"])
            eff_drifted_since = 0 if rebind_needed else int(row0["drifted_since"] or 0)
            cur = con.execute(
                """
                UPDATE memories SET
                    title = ?, summary = ?, why_context = ?, body = ?,
                    paths_json = ?, symbols_json = ?, tags_json = ?,
                    importance = ?, drift_status = ?, drifted_since = ?,
                    base_sha = ?, verified_sha = ?, content_hash = ?,
                    core_tokens = ?, detail_tokens = ?, fts_tokens = '',
                    updated_at = ?, verified_at = ?
                WHERE id = ? AND project_id = ? AND pinned = 0 AND status = 'active'
                """,
                (
                    new_title,
                    new_summary,
                    new_why,
                    new_body,
                    json.dumps(new_paths, ensure_ascii=False),
                    json.dumps(new_syms, ensure_ascii=False),
                    json.dumps(new_tags, ensure_ascii=False),
                    new_imp,
                    eff_drift,
                    eff_drifted_since,
                    base_sha,
                    verified_sha,
                    eff_hash,
                    core_tok,
                    detail_tok,
                    now,
                    now if rebind_needed else int(row0["verified_at"] or now),
                    mid,
                    ctx.project_id,
                ),
            )
            if (cur.rowcount or 0) == 0:
                con.execute("ROLLBACK;")
                raise ValueError(f"Memory update blocked (pinned or inactive): {mid}")
            if sem_vec and sem_model:
                upsert_memory_vector(con, mid, sem_model, eff_hash, sem_vec)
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
        "update_memory",
        project_id=ctx.project_id,
        slug=ctx.slug,
        outcome="updated",
        details={"id": mid, "verify_ok": bool(verify_ok), "redacted": bool(redacted_fields)},
    )
    out: dict[str, Any] = {
        "status": "updated",
        "project_id": ctx.project_id,
        "id": mid,
        "drift_status": "ok" if rebind_needed else str(row0["drift_status"]),
        "verified_sha": verified_sha,
        "redacted": bool(redacted_fields),
    }
    if redacted_fields:
        out["redacted_fields"] = redacted_fields
    return out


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
    conversation_id: str | None = None,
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
    deadline = time.monotonic() + 2.0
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
                live_drift = check_memory_drift(
                    ctx.root_path, ctx.is_git, ps, syms, r["verified_sha"], deadline=deadline
                )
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
                    """
                    SELECT * FROM (
                        SELECT * FROM wal_events
                        WHERE project_id = ? AND conversation_id = ?
                        ORDER BY ABS(id - ?) ASC, id ASC
                        LIMIT 16
                    ) ORDER BY id ASC
                    """,
                    (ctx.project_id, conv_id, wal_num),
                ).fetchall()
            )
            selected = _select_wal_window(siblings, wal_num, max_rows=8)
            if not selected and wr is not None:
                selected = [wr]
            elif wr is not None and all(int(sr["id"]) != wal_num for sr in selected):
                selected = sorted([wr, *selected[:7]], key=lambda r: int(r["id"]))

            sibling_dicts: list[dict[str, Any]] = []
            formatted_lines: list[tuple[int, str]] = []
            why_parts: list[str] = []
            for sr in selected:
                ev_dict, line = _format_wal_sibling_event(sr)
                sibling_dicts.append(ev_dict)
                formatted_lines.append((int(sr["id"]), line))
                if sr["event_type"] in ("user_why", "plan_why"):
                    try:
                        p_obj = json.loads(str(sr["payload_json"] or "{}"))
                    except (ValueError, TypeError):
                        p_obj = {}
                    w_txt = scrub_text(str(p_obj.get("why") or ""), 400)
                    if w_txt and w_txt not in why_parts:
                        why_parts.append(w_txt)

            # Guarantee the anchor wal_num line is always retained inside the 3000-char budget
            kept_by_id: dict[int, str] = {}
            body_len = 0
            truncated = False
            anchor_pair = next((p for p in formatted_lines if p[0] == wal_num), None)
            if anchor_pair is not None:
                a_id, a_line = anchor_pair
                a_clipped = clip_text(a_line, 3000)
                if len(a_clipped) < len(a_line):
                    truncated = True
                kept_by_id[a_id] = a_clipped
                body_len = len(a_clipped)
            for s_id, s_line in formatted_lines:
                if s_id in kept_by_id:
                    continue
                sep_len = 1 if kept_by_id else 0
                if body_len + sep_len + len(s_line) <= 3000:
                    kept_by_id[s_id] = s_line
                    body_len += sep_len + len(s_line)
                else:
                    truncated = True
            body_lines = [kept_by_id[s_id] for s_id, _ in formatted_lines if s_id in kept_by_id]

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
            joined_body = "\n".join(body_lines)
            if len(joined_body) > 3000:
                truncated = True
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
                    "body": clip_text(joined_body, 3000),
                    "truncated": truncated,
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

    # Classify M-* hits as recall (surfaced in session_seen) vs search; prefer exact conversation_id when supplied
    recall_ids: set[str] = set()
    if hit_ids:
        reg_ro = open_registry_ro(data_dir)
        if reg_ro is not None:
            try:
                if conversation_id and str(conversation_id).strip():
                    chash = hashlib.sha256(str(conversation_id).strip().encode("utf-8")).hexdigest()[:16]
                    srows = reg_ro.execute(
                        "SELECT surfaced_ids_json FROM session_seen WHERE conv_hash = ?",
                        (chash,),
                    ).fetchall()
                else:
                    cutoff_seen = int(time.time()) - 86400
                    srows = reg_ro.execute(
                        "SELECT surfaced_ids_json FROM session_seen WHERE project_id = ? AND updated_at >= ? ORDER BY updated_at DESC LIMIT 20",
                        (ctx.project_id, cutoff_seen),
                    ).fetchall()
                for srow in srows:
                    try:
                        sids = json.loads(str(srow["surfaced_ids_json"] or "[]"))
                        if isinstance(sids, list):
                            for sid in sids:
                                if sid in hit_ids:
                                    recall_ids.add(str(sid))
                    except (ValueError, TypeError):
                        pass
            except sqlite3.Error:
                pass
            finally:
                reg_ro.close()
    HIT_BUFFER.record_hits(dbp, hit_ids, recall_ids=recall_ids)
    found_ids = {str(item.get("id") or "") for item in out}
    missing_ids = [rid for rid in clean_ids if rid not in found_ids]
    return {"project_id": ctx.project_id, "memories": out, "missing_ids": missing_ids}


def set_pin_state(
    data_dir: str,
    workspace_path: str | None,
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
    ok = cli_set_pinned(dbp, mem_id, 1 if pinned else 0, project_id=ctx.project_id)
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


def reindex_fts(
    data_dir: str,
    workspace_path: str | None = None,
    *,
    project_id: str | None = None,
) -> dict[str, Any]:
    """Recompute FTS5 tokens and rebuild both memories_fts and wal_staging_fts for a project."""
    from .db import reindex_project_fts

    resolved = resolve_project_for_op(data_dir, workspace_path=workspace_path or None, project_id=project_id, create=False)
    if resolved is None:
        raise ValueError("Unable to resolve project")
    ctx, dbp = resolved
    count = reindex_project_fts(dbp, ctx.project_id)
    log_event(
        data_dir,
        "ops",
        "reindex_fts",
        project_id=ctx.project_id,
        slug=ctx.slug,
        outcome="ok",
        details={"reindexed": count},
    )
    return {"status": "ok", "project_id": ctx.project_id, "reindexed": count}


def reindex_project_vectors(
    data_dir: str,
    workspace_path: str | None = None,
    *,
    project_id: str | None = None,
    limit: int = 200,
) -> dict[str, Any]:
    """Backfill semantic embeddings for active memories when recall.semantic is enabled."""
    from .semantic import fetch_embedding, upsert_memory_vector

    resolved = resolve_project_for_op(data_dir, workspace_path=workspace_path or None, project_id=project_id, create=False)
    if resolved is None:
        raise ValueError("Unable to resolve project")
    ctx, dbp = resolved
    sem_cfg = load_config(data_dir).get("recall", {}).get("semantic") or {}
    if not bool(sem_cfg.get("enabled", False)):
        return {"status": "skipped", "reason": "semantic_disabled", "project_id": ctx.project_id, "indexed": 0}
    model_id = str(sem_cfg.get("model") or "").strip()
    if not model_id:
        return {"status": "skipped", "reason": "missing_semantic_model", "project_id": ctx.project_id, "indexed": 0}

    con_ro = open_proj_ro(dbp)
    if con_ro is None:
        return {"status": "skipped", "reason": "db_unavailable", "project_id": ctx.project_id, "indexed": 0}
    try:
        rows = con_ro.execute(
            """
            SELECT m.id, m.title, m.summary, m.content_hash
            FROM memories m
            LEFT JOIN memory_vectors v ON v.memory_id = m.id AND v.model_id = ? AND v.content_hash = m.content_hash
            WHERE m.project_id = ? AND m.status = 'active' AND v.memory_id IS NULL
            ORDER BY m.updated_at DESC
            LIMIT ?
            """,
            (model_id, ctx.project_id, max(1, min(1000, int(limit or 200)))),
        ).fetchall()
    finally:
        con_ro.close()

    computed: list[tuple[str, str, list[float]]] = []
    failed = 0
    for r in rows:
        vec = fetch_embedding(f"{r['title']}\n{r['summary']}", sem_cfg, data_dir=data_dir)
        if vec:
            computed.append((str(r["id"]), str(r["content_hash"]), vec))
        else:
            failed += 1

    if computed:
        con = open_proj_rw(dbp)
        try:
            con.execute("BEGIN IMMEDIATE;")
            for mid, chash, vec in computed:
                upsert_memory_vector(con, mid, model_id, chash, vec)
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
        "reindex_vectors",
        project_id=ctx.project_id,
        slug=ctx.slug,
        outcome="ok",
        details={"indexed": len(computed), "failed": failed, "model": model_id},
    )
    return {"status": "ok", "project_id": ctx.project_id, "model": model_id, "indexed": len(computed), "failed": failed}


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
    """Export project memories losslessly via export_io."""
    from .export_io import export_memories_impl

    return export_memories_impl(data_dir, workspace_path, fmt=fmt, project_id=project_id)


def import_memories(
    data_dir: str,
    workspace_path: str,
    payload: dict[str, Any],
    *,
    project_id: str | None = None,
    restore_pinned: bool = False,
) -> dict[str, Any]:
    """Import project memories losslessly via export_io."""
    from .export_io import import_memories_impl

    return import_memories_impl(
        data_dir,
        workspace_path,
        payload,
        project_id=project_id,
        restore_pinned=restore_pinned,
    )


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


def get_status(data_dir: str, workspace_path: str | None = None, project_id: str | None = None) -> dict[str, Any]:
    """Return read-only health & queue statistics including v3 pending & schema fields."""
    reg = open_registry_ro(data_dir)
    if reg is None:
        return {"initialized": False, "projects": []}
    reg_uv = 0
    try:
        uv_r = reg.execute("PRAGMA user_version;").fetchone()
        reg_uv = int(uv_r[0]) if uv_r else 0
        if project_id:
            prows = reg.execute("SELECT * FROM projects WHERE project_id = ?", (str(project_id),)).fetchall()
        elif workspace_path:
            ctx = resolve_workspace(workspace_path, workspace_path)
            if ctx is None:
                return {"initialized": True, "error": "excluded_or_invalid_workspace"}
            ctx = register_or_resolve_project(reg, ctx, create=False)
            prows = reg.execute("SELECT * FROM projects WHERE project_id = ?", (ctx.project_id,)).fetchall()
        else:
            prows = reg.execute("SELECT * FROM projects ORDER BY last_seen_at DESC LIMIT 25").fetchall()
    finally:
        reg.close()

    cfg = load_config(data_dir)
    dcfg = cfg.get("drift") or {}
    now = int(time.time())
    stale_cutoff = now - int(dcfg.get("auto_archive_days", 30)) * 86400
    pathless_cutoff = now - int(dcfg.get("pathless_review_days", 30)) * 86400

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
            "drifted_memories": 0,
            "drifted_since_zero": 0,
            "stale_drift_count": 0,
            "pathless_review_count": 0,
            "empty_body_count": 0,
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
                    c_drift = con.execute(
                        """
                        SELECT
                          SUM(CASE WHEN drift_status IN ('path_missing', 'symbol_missing') THEN 1 ELSE 0 END),
                          SUM(CASE WHEN drift_status IN ('path_missing', 'symbol_missing') AND drifted_since = 0 THEN 1 ELSE 0 END),
                          SUM(CASE WHEN pinned = 0 AND layer = 'L2_SEMANTIC' AND drift_status IN ('path_missing', 'symbol_missing') AND drifted_since > 0 AND drifted_since < ? THEN 1 ELSE 0 END),
                          SUM(CASE WHEN pinned = 0 AND layer = 'L2_SEMANTIC' AND paths_json = '[]' AND MAX(verified_at, updated_at) < ? THEN 1 ELSE 0 END),
                          SUM(CASE WHEN length(trim(body)) = 0 THEN 1 ELSE 0 END)
                        FROM memories WHERE project_id = ? AND status = 'active'
                        """,
                        (stale_cutoff, pathless_cutoff, pid),
                    ).fetchone()
                    puv = con.execute("PRAGMA user_version;").fetchone()
                    stats["active_memories"] = int(c1[0]) if c1 else 0
                    stats["pinned_memories"] = int(c2[0]) if c2 else 0
                    stats["open_conflicts"] = int(c3[0]) if c3 else 0
                    stats["pending_wal"] = int(c4[0]) if c4 else 0
                    if c_drift:
                        stats["drifted_memories"] = int(c_drift[0] or 0)
                        stats["drifted_since_zero"] = int(c_drift[1] or 0)
                        stats["stale_drift_count"] = int(c_drift[2] or 0)
                        stats["pathless_review_count"] = int(c_drift[3] or 0)
                        stats["empty_body_count"] = int(c_drift[4] or 0)
                    stats["schema_version"] = int(puv[0]) if puv else reg_uv
                finally:
                    con.close()
        items.append(stats)
    # Report quarantined .expired/ backups summary
    exp_dir = os.path.join(data_dir, "backups", ".expired")
    exp_count = 0
    exp_bytes = 0
    if os.path.isdir(exp_dir):
        for name in os.listdir(exp_dir):
            p = os.path.join(exp_dir, name)
            exp_count += 1
            if os.path.isfile(p):
                try:
                    exp_bytes += os.path.getsize(p)
                except OSError:
                    pass
            elif os.path.isdir(p):
                for _r, _d, fns in os.walk(p):
                    for fn in fns:
                        try:
                            exp_bytes += os.path.getsize(os.path.join(_r, fn))
                        except OSError:
                            pass
    out_status: dict[str, Any] = {
        "initialized": True,
        "data_dir": data_dir,
        "schema_version": reg_uv,
        "projects": items,
        "expired_backups": {"count": exp_count, "total_bytes": exp_bytes},
    }
    if exp_count > 0:
        out_status["warnings"] = [f"{exp_count} quarantined backup(s) in backups/.expired ({exp_bytes} bytes)"]
    return out_status
