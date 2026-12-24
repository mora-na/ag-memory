"""High-level transactional operations shared across MCP, Hooks, GC gate, and CLI."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
import uuid
from typing import Any

from .db import (
    ensure_data_layout,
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
    check_memory_drift,
    compute_verified_binding,
    is_branch_memory_merged,
    normalize_rel_path,
    read_code_slices,
    register_or_resolve_project,
    resolve_workspace,
)
from .recall import build_fts_tokens
from .scrub import clip_text, gitleaks_clean, scrub_text
from .telemetry import log_event, prune_old_logs

_VALID_KINDS = {"decision", "gotcha", "architecture", "convention", "runbook", "episode"}
_VALID_LAYERS = {"L1_EPISODIC", "L2_SEMANTIC"}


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
            # Passive tier0_sweep drift alert already dismissed by user for this exact fingerprint
            return str(prev["id"]), False
        if int(prev["pinned"]) == 0 and str(prev["status"]) != "active":
            prev_id = str(prev["id"])
            fts_tok = build_fts_tokens(
                project_id, title, summary, paths, symbols, tags, "", why_context=why_context, mem_id=prev_id
            )
            con.execute(
                """
                UPDATE memories
                SET status = 'conflict', title = ?, summary = ?, why_context = ?,
                    paths_json = ?, symbols_json = ?, tags_json = ?,
                    supersedes_id = COALESCE(?, supersedes_id), fts_tokens = ?, updated_at = ?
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
                    fts_tok,
                    now,
                    prev_id,
                ),
            )
            return prev_id, True
        c_hash = _content_hash("decision", f"CONFLICT:{tgt_key}:{uuid.uuid4().hex[:8]}:{title}", summary)

    new_id = make_memory_id()
    fts_tok = build_fts_tokens(project_id, title, summary, paths, symbols, tags, "", why_context=why_context, mem_id=new_id)
    con.execute(
        """
        INSERT INTO memories(
            id, project_id, scope_branch, layer, kind, status, pinned, drift_status,
            importance, confidence, title, summary, why_context, body,
            paths_json, symbols_json, tags_json, base_sha, verified_sha,
            supersedes_id, content_hash, fts_tokens, created_at, updated_at, verified_at
        ) VALUES (?, ?, ?, 'L2_SEMANTIC', 'decision', 'conflict', 0, 'ok', 4, 0.9,
                  ?, ?, ?, '', ?, ?, ?, NULL, NULL, ?, ?, ?, ?, ?, ?)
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
            fts_tok = build_fts_tokens(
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
                    fts_tokens = ?, updated_at = ?, verified_at = ?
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
            return {"id": mem_id, "project_id": ctx.project_id, "status": "active", "scope_branch": branch_val, "upserted": True}

        mem_id = make_memory_id()
        fts_tok = build_fts_tokens(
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
                supersedes_id, content_hash, fts_tokens, created_at, updated_at, verified_at
            ) VALUES (?, ?, ?, ?, ?, 'active', 0, 'ok', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
        return {"id": mem_id, "project_id": ctx.project_id, "status": "active", "scope_branch": branch_val, "upserted": False}
    except BaseException:
        try:
            con.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        raise
    finally:
        con.close()


def tier0_sweep(data_dir: str, workspace_path: str, force: bool = False) -> dict[str, Any]:
    """Run two-phase lock-free branch promotion + branch-safe drift verification."""
    t0 = time.monotonic()
    resolved = resolve_project_for_op(data_dir, workspace_path=workspace_path, create=False)
    if resolved is None:
        return {"status": "skipped", "reason": "unrecognized_workspace"}
    ctx, dbp = resolved
    if not os.path.exists(dbp):
        return {"status": "skipped", "reason": "no_db"}

    reg = open_registry_rw(data_dir)
    try:
        prow = reg.execute("SELECT last_sweep_sha FROM projects WHERE project_id = ?", (ctx.project_id,)).fetchone()
        if not force and ctx.is_git and ctx.head_sha and prow and prow["last_sweep_sha"] == ctx.head_sha:
            return {"status": "cached", "project_id": ctx.project_id, "head_sha": ctx.head_sha}
    finally:
        reg.close()

    if not os.path.isdir(ctx.root_path):
        return {"status": "skipped", "reason": "unreachable_root"}

    # Phase 1: read active memories read-only and execute git/rg checks WITHOUT holding a DB write lock
    con_ro = open_proj_ro(dbp)
    if con_ro is None:
        return {"status": "skipped", "reason": "db_unavailable"}
    try:
        rows = con_ro.execute(
            "SELECT id, scope_branch, pinned, drift_status, title, paths_json, symbols_json, base_sha, verified_sha, content_hash "
            "FROM memories WHERE project_id = ? AND status = 'active'",
            (ctx.project_id,),
        ).fetchall()
    finally:
        con_ro.close()

    now = int(time.time())
    on_default = (not ctx.is_git) or (ctx.branch == ctx.default_branch)
    promotions_plan: list[tuple[str, str]] = []  # (mem_id, content_hash)
    drift_plan: list[tuple[str, str]] = []  # (mem_id, new_drift)
    pinned_alert_plan: list[tuple[str, str, str, list[str], list[str], str]] = []

    for r in rows:
        mem_id = str(r["id"])
        paths = json.loads(r["paths_json"] or "[]")
        symbols = json.loads(r["symbols_json"] or "[]")
        is_pin = int(r["pinned"]) == 1
        r_branch = str(r["scope_branch"])
        eff_branch = r_branch

        # 1) 3-level branch -> '*' promotion check
        if (
            (not is_pin)
            and r_branch not in ("*", ctx.default_branch)
            and ctx.is_git
            and is_branch_memory_merged(
                ctx.root_path,
                r_branch,
                ctx.default_branch,
                r["base_sha"],
                r["verified_sha"],
                paths,
            )
        ):
            promotions_plan.append((mem_id, str(r["content_hash"])))
            eff_branch = "*"

        # 2) Branch-safe drift verification
        should_check = (eff_branch in ("*", ctx.default_branch)) if on_default else (eff_branch == ctx.branch)
        if should_check:
            drift = check_memory_drift(ctx.root_path, ctx.is_git, paths, symbols, r["verified_sha"])
            if drift is None:
                return {"status": "skipped", "reason": "unreachable_git"}
            if is_pin:
                if drift in ("path_missing", "symbol_missing"):
                    fp = f"{drift}:{r['verified_sha'] or ''}:{','.join(paths)}:{','.join(symbols)}"
                    pinned_alert_plan.append((mem_id, drift, str(r["title"]), paths, symbols, fp))
            elif drift != str(r["drift_status"]):
                drift_plan.append((mem_id, drift))

    # Phase 2: short atomic write transaction for changed rows only (guarding status='active' AND pinned=0)
    promoted = 0
    drift_flagged = 0
    pinned_alerts = 0
    if promotions_plan or drift_plan or pinned_alert_plan:
        con = open_proj_rw(dbp)
        try:
            con.execute("BEGIN IMMEDIATE;")
            for mem_id, c_hash in promotions_plan:
                dup = con.execute(
                    "SELECT id FROM memories WHERE project_id = ? AND scope_branch = '*' AND content_hash = ?",
                    (ctx.project_id, c_hash),
                ).fetchone()
                if dup is not None:
                    cur = con.execute(
                        "UPDATE memories SET status = 'superseded', updated_at = ? WHERE id = ? AND status = 'active' AND pinned = 0",
                        (now, mem_id),
                    )
                else:
                    cur = con.execute(
                        "UPDATE memories SET scope_branch = '*', updated_at = ? WHERE id = ? AND status = 'active' AND pinned = 0",
                        (now, mem_id),
                    )
                if (cur.rowcount or 0) > 0:
                    promoted += 1

            for mem_id, drift in drift_plan:
                cur = con.execute(
                    "UPDATE memories SET drift_status = ?, verified_at = ? WHERE id = ? AND status = 'active' AND pinned = 0",
                    (drift, now, mem_id),
                )
                if (cur.rowcount or 0) > 0 and drift in ("path_missing", "symbol_missing"):
                    drift_flagged += 1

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

    if ctx.is_git and ctx.head_sha:
        reg2 = open_registry_rw(data_dir)
        try:
            reg2.execute("BEGIN IMMEDIATE;")
            reg2.execute(
                "UPDATE projects SET last_sweep_sha = ?, last_seen_at = ? WHERE project_id = ?",
                (ctx.head_sha, now, ctx.project_id),
            )
            reg2.execute("COMMIT;")
        finally:
            reg2.close()

    dur_ms = (time.monotonic() - t0) * 1000.0
    res = {
        "status": "ok",
        "project_id": ctx.project_id,
        "promoted": promoted,
        "drift_flagged": drift_flagged,
        "drift_updated": len(drift_plan),
        "pinned_alerts": pinned_alerts,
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
            "checked": len(rows),
            "promoted": promoted,
            "drift_updated": len(drift_plan),
            "drift_flagged": drift_flagged,
            "pinned_alerts": pinned_alerts,
            "force": bool(force),
        },
    )
    return res


def _reclaim_expired_leases(reg: sqlite3.Connection, data_dir: str, now: int) -> int:
    """Reclaim expired leases and orphan 'leased' WAL rows across all projects without nesting DB txns."""
    reclaimed = 0
    expired = reg.execute(
        "SELECT lease_id, project_id FROM gc_leases WHERE committed_at IS NULL AND expires_at < ?",
        (now,),
    ).fetchall()
    touched_pids: set[str] = set()
    expired_lids: list[str] = []
    for er in expired:
        pid = str(er["project_id"])
        lid = str(er["lease_id"])
        dbp = find_project_db_by_id(data_dir, pid)
        if dbp and os.path.exists(dbp):
            pcon = open_proj_rw(dbp)
            try:
                pcon.execute("BEGIN IMMEDIATE;")
                cur = pcon.execute(
                    "UPDATE wal_events SET processed_state = 'pending', lease_id = NULL WHERE lease_id = ? AND processed_state = 'leased'",
                    (lid,),
                )
                reclaimed += cur.rowcount or 0
                pcon.execute("COMMIT;")
                if (cur.rowcount or 0) > 0:
                    touched_pids.add(pid)
            finally:
                pcon.close()
        expired_lids.append(lid)

    if expired_lids:
        reg.execute("BEGIN IMMEDIATE;")
        for lid in expired_lids:
            reg.execute("UPDATE gc_leases SET committed_at = -1 WHERE lease_id = ?", (lid,))
        reg.execute("COMMIT;")

    active_leases = {
        str(r["lease_id"])
        for r in reg.execute(
            "SELECT lease_id FROM gc_leases WHERE committed_at IS NULL AND expires_at >= ?",
            (now,),
        ).fetchall()
    }
    all_prows = reg.execute("SELECT project_id FROM projects").fetchall()
    for pr in all_prows:
        pid = str(pr["project_id"])
        dbp = find_project_db_by_id(data_dir, pid)
        if not dbp or not os.path.exists(dbp):
            continue
        p_ro = open_proj_ro(dbp)
        if p_ro is None:
            continue
        orphan_ids: list[int] = []
        try:
            lrows = p_ro.execute(
                "SELECT id, lease_id FROM wal_events WHERE project_id = ? AND processed_state = 'leased'",
                (pid,),
            ).fetchall()
            for lr in lrows:
                lid = str(lr["lease_id"] or "")
                if (not lid) or (lid not in active_leases):
                    orphan_ids.append(int(lr["id"]))
        finally:
            p_ro.close()
        if orphan_ids:
            p_rw = open_proj_rw(dbp)
            try:
                p_rw.execute("BEGIN IMMEDIATE;")
                ph = ",".join("?" for _ in orphan_ids)
                cur = p_rw.execute(
                    f"UPDATE wal_events SET processed_state = 'pending', lease_id = NULL WHERE id IN ({ph}) AND processed_state = 'leased'",
                    orphan_ids,
                )
                reclaimed += cur.rowcount or 0
                p_rw.execute("COMMIT;")
                if (cur.rowcount or 0) > 0:
                    touched_pids.add(pid)
            finally:
                p_rw.close()

    if touched_pids:
        reg.execute("BEGIN IMMEDIATE;")
        for pid in touched_pids:
            reg.execute("UPDATE projects SET has_pending_wal = 1 WHERE project_id = ?", (pid,))
        reg.execute("COMMIT;")
    return reclaimed


def prepare_batch(
    data_dir: str,
    workspace_path: str | None = None,
    model_tier: str = "flash",
    limit: int = 40,
) -> dict[str, Any]:
    """Claim a single-project conversation-aligned WAL lease atomically."""
    ensure_data_layout(data_dir)
    now = int(time.time())
    target_pid: str | None = None
    root_path = ""
    slug = ""
    cur_branch = "*"
    default_branch = "main"
    lease_id = "L-" + uuid.uuid4().hex[:16]

    reg = open_registry_rw(data_dir)
    try:
        _reclaim_expired_leases(reg, data_dir, now)
        if workspace_path:
            ctx = resolve_workspace(workspace_path, workspace_path)
            if ctx is not None:
                ctx = register_or_resolve_project(reg, ctx, create=False)
                target_pid = ctx.project_id
                root_path = ctx.root_path
                slug = ctx.slug
                cur_branch = ctx.branch
                default_branch = ctx.default_branch
        else:
            row = reg.execute(
                "SELECT * FROM projects WHERE has_pending_wal = 1 ORDER BY last_seen_at ASC LIMIT 1"
            ).fetchone()
            if row is not None:
                target_pid = str(row["project_id"])
                root_path = str(row["root_path"])
                slug = str(row["slug"])
                default_branch = str(row["default_branch"])
                cur_branch = default_branch
        if target_pid:
            # Insert placeholder lease BEFORE modifying project.db so crash never creates an unknown lease
            reg.execute("BEGIN IMMEDIATE;")
            reg.execute(
                """
                INSERT INTO gc_leases(lease_id, project_id, model_tier, max_wal_id, event_ids_json, expires_at, committed_at)
                VALUES (?, ?, ?, 0, '[]', ?, NULL)
                """,
                (lease_id, target_pid, model_tier, now + 600),
            )
            reg.execute("COMMIT;")
    finally:
        reg.close()

    if not target_pid:
        return {"lease_id": None, "status": "NO_WORK"}
    dbp = find_project_db_by_id(data_dir, target_pid)
    if not dbp or not os.path.exists(dbp):
        reg_abort = open_registry_rw(data_dir)
        try:
            reg_abort.execute("BEGIN IMMEDIATE;")
            reg_abort.execute("UPDATE gc_leases SET committed_at = -1 WHERE lease_id = ?", (lease_id,))
            reg_abort.execute("UPDATE projects SET has_pending_wal = 0 WHERE project_id = ?", (target_pid,))
            reg_abort.execute("COMMIT;")
        finally:
            reg_abort.close()
        return {"lease_id": None, "status": "NO_WORK"}

    eff_limit = max(1, min(int(limit or 40), 80))
    con = open_proj_rw(dbp)
    aligned_extra = 0
    try:
        con.execute("BEGIN IMMEDIATE;")
        wal_rows = list(
            con.execute(
                """
                SELECT * FROM wal_events
                WHERE project_id = ? AND processed_state = 'pending'
                ORDER BY id ASC LIMIT ?
                """,
                (target_pid, eff_limit),
            ).fetchall()
        )
        if not wal_rows:
            con.execute("COMMIT;")
            reg_clr = open_registry_rw(data_dir)
            try:
                reg_clr.execute("BEGIN IMMEDIATE;")
                reg_clr.execute("UPDATE gc_leases SET committed_at = -1 WHERE lease_id = ?", (lease_id,))
                reg_clr.execute("UPDATE projects SET has_pending_wal = 0 WHERE project_id = ?", (target_pid,))
                reg_clr.execute("COMMIT;")
            finally:
                reg_clr.close()
            return {"lease_id": None, "status": "NO_WORK"}

        if len(wal_rows) == eff_limit and len(wal_rows) < 100:
            last_conv = str(wal_rows[-1]["conversation_id"])
            last_id = int(wal_rows[-1]["id"])
            extra_cap = min(25, 100 - len(wal_rows))
            tail_rows = con.execute(
                """
                SELECT * FROM wal_events
                WHERE project_id = ? AND processed_state = 'pending' AND id > ?
                ORDER BY id ASC LIMIT ?
                """,
                (target_pid, last_id, extra_cap),
            ).fetchall()
            for tr in tail_rows:
                if str(tr["conversation_id"]) != last_conv:
                    break
                wal_rows.append(tr)
                aligned_extra += 1

        ev_ids = [int(r["id"]) for r in wal_rows]
        max_wal_id = max(ev_ids)
        placeholders = ",".join("?" for _ in ev_ids)
        con.execute(
            f"UPDATE wal_events SET processed_state = 'leased', lease_id = ? WHERE id IN ({placeholders})",
            [lease_id, *ev_ids],
        )
        con.execute("COMMIT;")
    except BaseException:
        try:
            con.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        reg_fail = open_registry_rw(data_dir)
        try:
            reg_fail.execute("BEGIN IMMEDIATE;")
            reg_fail.execute("UPDATE gc_leases SET committed_at = -1 WHERE lease_id = ?", (lease_id,))
            reg_fail.execute("COMMIT;")
        finally:
            reg_fail.close()
        raise
    finally:
        con.close()

    reg2 = open_registry_rw(data_dir)
    try:
        reg2.execute("BEGIN IMMEDIATE;")
        reg2.execute(
            "UPDATE gc_leases SET max_wal_id = ?, event_ids_json = ? WHERE lease_id = ?",
            (max_wal_id, json.dumps(ev_ids), lease_id),
        )
        reg2.execute("COMMIT;")
    finally:
        reg2.close()

    con_ro = open_proj_ro(dbp)
    pinned_redlines: list[dict[str, Any]] = []
    related_l2: list[dict[str, Any]] = []
    all_paths: list[str] = []
    events_out: list[dict[str, Any]] = []
    for r in wal_rows:
        tp = json.loads(r["target_paths"] or "[]")
        all_paths.extend(tp)
        events_out.append(
            {
                "id": int(r["id"]),
                "conversation_id": str(r["conversation_id"]),
                "branch": str(r["scope_branch"]),
                "event_type": str(r["event_type"]),
                "tool": str(r["tool_name"]),
                "paths": tp,
                "payload": json.loads(r["payload_json"] or "{}"),
                "created_at": int(r["created_at"]),
            }
        )
    if con_ro is not None:
        from .recall import search_memories

        try:
            for pr in con_ro.execute(
                "SELECT id, kind, title, summary, paths_json FROM memories WHERE project_id = ? AND status = 'active' AND pinned = 1 LIMIT 8",
                (target_pid,),
            ).fetchall():
                pinned_redlines.append(
                    {
                        "id": str(pr["id"]),
                        "kind": str(pr["kind"]),
                        "title": str(pr["title"]),
                        "summary": str(pr["summary"]),
                        "paths": json.loads(pr["paths_json"] or "[]"),
                    }
                )
            related_l2 = search_memories(
                con_ro,
                target_pid,
                cur_branch=cur_branch,
                default_branch=default_branch,
                query=" ".join(all_paths[:8]),
                paths=all_paths[:8],
                layer="L2_SEMANTIC",
                limit=15,
                strict_paths=False,
            )
        finally:
            con_ro.close()

    log_event(
        data_dir,
        "gc",
        "prepare_batch",
        project_id=target_pid,
        slug=slug,
        outcome="leased",
        details={
            "lease_id": lease_id,
            "event_count": len(ev_ids),
            "limit": eff_limit,
            "aligned_extra": aligned_extra,
            "model_tier": model_tier,
        },
    )
    return {
        "lease_id": lease_id,
        "project_id": target_pid,
        "slug": slug,
        "root_path": root_path,
        "default_branch": default_branch,
        "events": events_out,
        "pinned_redlines": pinned_redlines,
        "related_l2": related_l2,
    }


def commit_batch(
    data_dir: str,
    lease_id: str,
    upserts: list[dict[str, Any]] | None = None,
    archive_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Atomically validate & commit distilled memories without pinned collisions or ghost IDs."""
    if not lease_id:
        raise ValueError("lease_id is required")
    now = int(time.time())
    reg = open_registry_rw(data_dir)
    try:
        lrow = reg.execute("SELECT * FROM gc_leases WHERE lease_id = ?", (lease_id,)).fetchone()
        if lrow is None:
            raise ValueError("Unknown lease_id")
        if lrow["committed_at"] is not None:
            raise ValueError("Lease already committed or expired")
        if int(lrow["expires_at"]) < now:
            raise ValueError("Lease expired")
        target_pid = str(lrow["project_id"])
        ev_ids = json.loads(lrow["event_ids_json"] or "[]")
        prow = reg.execute("SELECT * FROM projects WHERE project_id = ?", (target_pid,)).fetchone()
        if prow is None:
            raise ValueError("Project missing in registry")
        root_path = str(prow["root_path"])
        default_branch = str(prow["default_branch"])
        is_git = bool(prow["git_common_dir"])
    finally:
        reg.close()

    dbp = find_project_db_by_id(data_dir, target_pid)
    if not dbp or not os.path.exists(dbp):
        raise ValueError("Project database missing")

    upserts_list = upserts or []
    arch_list = archive_ids or []
    prepared: list[dict[str, Any]] = []
    for item in upserts_list:
        if int(item.get("pinned") or 0) == 1:
            raise ValueError("GC commit_batch cannot create or modify pinned=1 memories")
        kind = str(item.get("kind") or "episode")
        layer = str(item.get("layer") or "L1_EPISODIC")
        st = str(item.get("status") or "active")
        if kind not in _VALID_KINDS or layer not in _VALID_LAYERS or st not in ("active", "conflict"):
            raise ValueError(f"Invalid upsert enum: kind={kind}, layer={layer}, status={st}")
        t = scrub_text(str(item.get("title") or ""), 140)
        s = scrub_text(str(item.get("summary") or ""), 360)
        w = scrub_text(str(item.get("why_context") or ""), 1200)
        b = scrub_text(str(item.get("body") or ""), 4000)
        sb = normalize_scope_branch(item.get("scope_branch"), default_branch)
        if not t or not s:
            raise ValueError("Upsert requires non-empty title and summary")
        ps = _clean_paths(item.get("paths"), root_path)
        syms = _json_list(item.get("symbols"))
        tgs = _json_list(item.get("tags"))
        ok, reason = gitleaks_clean("\n".join([t, s, w, b, sb, *ps, *syms, *tgs]))
        if not ok:
            raise ValueError(reason)
        prepared.append(
            {
                "kind": kind,
                "layer": layer,
                "status": st,
                "title": t,
                "summary": s,
                "why_context": w,
                "body": b,
                "paths": ps,
                "symbols": syms,
                "tags": tgs,
                "importance": max(1, min(5, int(item.get("importance") or 3))),
                "confidence": max(0.0, min(1.0, float(item.get("confidence") or 0.8))),
                "supersedes_id": item.get("supersedes_id"),
                "scope_branch": sb,
            }
        )

    con = open_proj_rw(dbp)
    committed_ids: list[str] = []
    archived_count = 0
    try:
        con.execute("BEGIN IMMEDIATE;")
        for aid in arch_list:
            trow = con.execute(
                "SELECT id, pinned FROM memories WHERE id = ? AND project_id = ?",
                (str(aid), target_pid),
            ).fetchone()
            if trow is None or int(trow["pinned"]) == 1:
                raise ValueError(f"archive_id invalid or pinned=1: {aid}")
            con.execute("UPDATE memories SET status = 'archived', updated_at = ? WHERE id = ? AND pinned = 0", (now, str(aid)))
            archived_count += 1

        for u in prepared:
            sup = u["supersedes_id"]
            if sup:
                trow = con.execute(
                    "SELECT id, pinned FROM memories WHERE id = ? AND project_id = ?",
                    (str(sup), target_pid),
                ).fetchone()
                if trow is None:
                    raise ValueError(f"supersedes_id cross-project or missing: {sup}")
                if u["status"] == "conflict":
                    cid, _ = _upsert_conflict_alert(
                        con,
                        target_pid,
                        str(trow["id"]),
                        u["title"],
                        u["summary"],
                        u["why_context"],
                        u["paths"],
                        u["symbols"],
                        u["tags"],
                        now,
                        drift_fingerprint="",
                        scope_branch="*",
                    )
                    committed_ids.append(cid)
                    continue
                if int(trow["pinned"]) == 1:
                    raise ValueError(f"Cannot supersede pinned=1 target {sup} with status=active")
                con.execute(
                    "UPDATE memories SET status = 'superseded', updated_at = ? WHERE id = ? AND pinned = 0",
                    (now, str(sup)),
                )
            elif u["status"] == "conflict":
                cid, _ = _upsert_conflict_alert(
                    con,
                    target_pid,
                    None,
                    u["title"],
                    u["summary"],
                    u["why_context"],
                    u["paths"],
                    u["symbols"],
                    u["tags"],
                    now,
                    drift_fingerprint="",
                    scope_branch=u["scope_branch"],
                )
                committed_ids.append(cid)
                continue

            base_sha, verified_sha = compute_verified_binding(root_path, default_branch, u["paths"], is_git)
            c_hash = _content_hash(u["kind"], u["title"], u["summary"])
            existing = con.execute(
                "SELECT id, pinned FROM memories WHERE project_id = ? AND scope_branch = ? AND content_hash = ?",
                (target_pid, u["scope_branch"], c_hash),
            ).fetchone()
            if existing is not None:
                if int(existing["pinned"]) == 1:
                    committed_ids.append(str(existing["id"]))
                    continue
                mem_id = str(existing["id"])
                fts_tok = build_fts_tokens(
                    target_pid,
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
                        layer = ?, status = 'active', drift_status = 'ok',
                        importance = ?, confidence = ?,
                        why_context = ?, body = ?, paths_json = ?, symbols_json = ?, tags_json = ?,
                        base_sha = ?, verified_sha = ?, supersedes_id = COALESCE(?, supersedes_id),
                        fts_tokens = ?, updated_at = ?, verified_at = ?
                    WHERE id = ? AND pinned = 0
                    """,
                    (
                        u["layer"],
                        u["importance"],
                        u["confidence"],
                        u["why_context"],
                        u["body"],
                        json.dumps(u["paths"], ensure_ascii=False),
                        json.dumps(u["symbols"], ensure_ascii=False),
                        json.dumps(u["tags"], ensure_ascii=False),
                        base_sha,
                        verified_sha,
                        sup,
                        fts_tok,
                        now,
                        now,
                        mem_id,
                    ),
                )
                committed_ids.append(mem_id)
                continue

            mid = make_memory_id()
            fts_tok = build_fts_tokens(
                target_pid,
                u["title"],
                u["summary"],
                u["paths"],
                u["symbols"],
                u["tags"],
                u["body"],
                why_context=u["why_context"],
                mem_id=mid,
            )
            con.execute(
                """
                INSERT INTO memories(
                    id, project_id, scope_branch, layer, kind, status, pinned, drift_status,
                    importance, confidence, title, summary, why_context, body,
                    paths_json, symbols_json, tags_json, base_sha, verified_sha,
                    supersedes_id, content_hash, fts_tokens, created_at, updated_at, verified_at
                ) VALUES (?, ?, ?, ?, ?, 'active', 0, 'ok', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    mid,
                    target_pid,
                    u["scope_branch"],
                    u["layer"],
                    u["kind"],
                    u["importance"],
                    u["confidence"],
                    u["title"],
                    u["summary"],
                    u["why_context"],
                    u["body"],
                    json.dumps(u["paths"], ensure_ascii=False),
                    json.dumps(u["symbols"], ensure_ascii=False),
                    json.dumps(u["tags"], ensure_ascii=False),
                    base_sha,
                    verified_sha,
                    sup,
                    c_hash,
                    fts_tok,
                    now,
                    now,
                    now,
                ),
            )
            committed_ids.append(mid)

        if ev_ids:
            final_state = "distilled" if prepared else "discarded"
            placeholders = ",".join("?" for _ in ev_ids)
            con.execute(
                f"UPDATE wal_events SET processed_state = ? WHERE id IN ({placeholders}) AND lease_id = ?",
                [final_state, *ev_ids, lease_id],
            )
        rem = con.execute(
            "SELECT COUNT(*) AS c FROM wal_events WHERE project_id = ? AND processed_state = 'pending'",
            (target_pid,),
        ).fetchone()
        still_pending = 1 if (rem and int(rem["c"]) > 0) else 0
        con.execute("COMMIT;")
    except BaseException:
        try:
            con.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        raise
    finally:
        con.close()

    reg2 = open_registry_rw(data_dir)
    try:
        reg2.execute("BEGIN IMMEDIATE;")
        reg2.execute("UPDATE gc_leases SET committed_at = ? WHERE lease_id = ?", (now, lease_id))
        reg2.execute("UPDATE projects SET has_pending_wal = ?, last_seen_at = ? WHERE project_id = ?", (still_pending, now, target_pid))
        reg2.execute("COMMIT;")
    finally:
        reg2.close()

    log_event(
        data_dir,
        "gc",
        "commit_batch",
        project_id=target_pid,
        slug=str(prow["slug"]),
        outcome="committed",
        details={
            "lease_id": lease_id,
            "committed": len(committed_ids),
            "archived": archived_count,
            "distilled_wal": len(ev_ids),
            "remaining_pending": still_pending,
        },
    )
    return {
        "status": "committed",
        "project_id": target_pid,
        "committed_ids": committed_ids,
        "archived_count": archived_count,
        "distilled_wal_count": len(ev_ids),
        "remaining_pending": still_pending,
    }


def resolve_conflict(
    data_dir: str,
    workspace_path: str | None,
    conflict_id: str,
    action: str,
    resolution: dict[str, Any] | None = None,
    project_id: str | None = None,
) -> dict[str, Any]:
    """Tier-2 arbiter conflict resolution (`dismiss` | `relocate_scope` | `supersede`) in a single atomic txn."""
    if action not in ("dismiss", "relocate_scope", "supersede"):
        raise ValueError(f"Unsupported conflict resolution action: {action}")
    resolved = resolve_project_for_op(data_dir, workspace_path=workspace_path, project_id=project_id, create=False)
    if resolved is None:
        raise ValueError("Unable to resolve project")
    ctx, dbp = resolved
    if not os.path.exists(dbp):
        raise ValueError("Project DB missing")

    res = resolution or {}
    now = int(time.time())

    # Pre-read + pre-validate secrets BEFORE opening any write lock for supersede/relocate_scope
    con_ro = open_proj_ro(dbp)
    if con_ro is None:
        raise ValueError("Unable to open project DB read-only")
    try:
        crow0 = con_ro.execute(
            "SELECT * FROM memories WHERE id = ? AND project_id = ? AND status = 'conflict'",
            (conflict_id, ctx.project_id),
        ).fetchone()
        if crow0 is None:
            raise ValueError(f"Open conflict not found: {conflict_id}")
        target_id = str(crow0["supersedes_id"]) if crow0["supersedes_id"] else None
        trow0 = None
        if target_id:
            trow0 = con_ro.execute(
                "SELECT * FROM memories WHERE id = ? AND project_id = ?",
                (target_id, ctx.project_id),
            ).fetchone()
            if trow0 is None:
                raise ValueError("Target memory missing")
    finally:
        con_ro.close()

    if action == "relocate_scope":
        if not target_id or trow0 is None:
            raise ValueError("Conflict has no target supersedes_id for relocate_scope")
        if int(trow0["pinned"]) == 1:
            raise ValueError("Target memory is pinned=1; run ag_memory_cli.py unpin/edit in user terminal")
        new_paths = _clean_paths(res.get("paths") or json.loads(trow0["paths_json"] or "[]"), ctx.root_path)
        new_syms = _json_list(res.get("symbols") or json.loads(trow0["symbols_json"] or "[]"))
        ok, reason = gitleaks_clean("\n".join([*new_paths, *new_syms]))
        if not ok:
            raise ValueError(reason)
    elif action == "supersede":
        if trow0 is not None and int(trow0["pinned"]) == 1:
            raise ValueError("Target memory is pinned=1; run ag_memory_cli.py unpin/edit in user terminal")
        src = trow0 if trow0 is not None else crow0
        new_kind = str(res.get("kind") or src["kind"])
        new_layer = str(res.get("layer") or "L2_SEMANTIC")
        if new_kind not in _VALID_KINDS or new_layer not in _VALID_LAYERS:
            raise ValueError("Invalid kind or layer in supersede resolution")
        clean_title = scrub_text(str(res.get("title") or src["title"]), 140)
        clean_summary = scrub_text(str(res.get("summary") or src["summary"]), 360)
        clean_why = scrub_text(str(res.get("why_context") or src["why_context"]), 1200)
        clean_body = scrub_text(str(res.get("body") or src["body"]), 4000)
        if not clean_title or not clean_summary:
            raise ValueError("Supersede replacement requires non-empty title and summary")
        clean_paths = _clean_paths(res.get("paths") or json.loads(src["paths_json"] or "[]"), ctx.root_path)
        clean_syms = _json_list(res.get("symbols") or json.loads(src["symbols_json"] or "[]"))
        clean_tags = _json_list(res.get("tags") or json.loads(src["tags_json"] or "[]"))
        branch_val = normalize_scope_branch(res.get("scope_branch") or src["scope_branch"] or "*", ctx.default_branch)
        ok, reason = gitleaks_clean(
            "\n".join([clean_title, clean_summary, clean_why, clean_body, branch_val, *clean_paths, *clean_syms, *clean_tags])
        )
        if not ok:
            raise ValueError(reason)
        base_sha, verified_sha = compute_verified_binding(ctx.root_path, ctx.default_branch, clean_paths, ctx.is_git)
        imp = max(1, min(5, int(res.get("importance") or src["importance"])))

    con = open_proj_rw(dbp)
    try:
        con.execute("BEGIN IMMEDIATE;")
        crow = con.execute(
            "SELECT * FROM memories WHERE id = ? AND project_id = ? AND status = 'conflict'",
            (conflict_id, ctx.project_id),
        ).fetchone()
        if crow is None:
            con.execute("ROLLBACK;")
            raise ValueError(f"Open conflict not found: {conflict_id}")

        if action == "dismiss":
            con.execute("UPDATE memories SET status = 'archived', updated_at = ? WHERE id = ?", (now, conflict_id))
            con.execute("COMMIT;")
            log_event(
                data_dir,
                "ops",
                "resolve_conflict",
                project_id=ctx.project_id,
                slug=ctx.slug,
                outcome="dismissed",
                details={"conflict_id": conflict_id},
            )
            return {"status": "dismissed", "conflict_id": conflict_id}

        if action == "relocate_scope":
            assert target_id is not None and trow0 is not None
            fts_tok = build_fts_tokens(
                ctx.project_id,
                str(trow0["title"]),
                str(trow0["summary"]),
                new_paths,
                new_syms,
                json.loads(trow0["tags_json"] or "[]"),
                str(trow0["body"]),
                why_context=str(trow0["why_context"]),
                mem_id=target_id,
            )
            con.execute(
                "UPDATE memories SET paths_json = ?, symbols_json = ?, drift_status = 'ok', fts_tokens = ?, verified_at = ?, updated_at = ? WHERE id = ? AND pinned = 0",
                (json.dumps(new_paths, ensure_ascii=False), json.dumps(new_syms, ensure_ascii=False), fts_tok, now, now, target_id),
            )
            con.execute("UPDATE memories SET status = 'archived', updated_at = ? WHERE id = ?", (now, conflict_id))
            con.execute("COMMIT;")
            log_event(
                data_dir,
                "ops",
                "resolve_conflict",
                project_id=ctx.project_id,
                slug=ctx.slug,
                outcome="relocated",
                details={"conflict_id": conflict_id, "target_id": target_id},
            )
            return {"status": "relocated", "target_id": target_id, "conflict_id": conflict_id}

        # Single-transaction atomic supersede
        if target_id:
            con.execute("UPDATE memories SET status = 'superseded', updated_at = ? WHERE id = ? AND pinned = 0", (now, target_id))
        con.execute("UPDATE memories SET status = 'archived', updated_at = ? WHERE id = ?", (now, conflict_id))

        c_hash = _content_hash(new_kind, clean_title, clean_summary)
        clash = con.execute(
            "SELECT id, pinned, status FROM memories WHERE project_id = ? AND scope_branch = ? AND content_hash = ?",
            (ctx.project_id, branch_val, c_hash),
        ).fetchone()
        if (
            clash is not None
            and str(clash["id"]) not in (target_id, conflict_id)
            and int(clash["pinned"]) == 0
            and str(clash["status"]) != "active"
        ):
            reuse_id = str(clash["id"])
            fts_tok = build_fts_tokens(
                ctx.project_id,
                clean_title,
                clean_summary,
                clean_paths,
                clean_syms,
                clean_tags,
                clean_body,
                why_context=clean_why,
                mem_id=reuse_id,
            )
            con.execute(
                """
                UPDATE memories
                SET layer = ?, kind = ?, status = 'active', drift_status = 'ok', importance = ?, confidence = 0.9,
                    title = ?, summary = ?, why_context = ?, body = ?,
                    paths_json = ?, symbols_json = ?, tags_json = ?, base_sha = ?, verified_sha = ?,
                    supersedes_id = ?, fts_tokens = ?, updated_at = ?, verified_at = ?
                WHERE id = ? AND pinned = 0
                """,
                (
                    new_layer,
                    new_kind,
                    imp,
                    clean_title,
                    clean_summary,
                    clean_why,
                    clean_body,
                    json.dumps(clean_paths, ensure_ascii=False),
                    json.dumps(clean_syms, ensure_ascii=False),
                    json.dumps(clean_tags, ensure_ascii=False),
                    base_sha,
                    verified_sha,
                    target_id or conflict_id,
                    fts_tok,
                    now,
                    now,
                    reuse_id,
                ),
            )
            con.execute("COMMIT;")
            log_event(
                data_dir,
                "ops",
                "resolve_conflict",
                project_id=ctx.project_id,
                slug=ctx.slug,
                outcome="superseded",
                details={"conflict_id": conflict_id, "old_id": target_id, "new_id": reuse_id},
            )
            return {"status": "superseded", "old_id": target_id, "new_id": reuse_id, "conflict_id": conflict_id}

        new_id = make_memory_id()
        if clash is not None:
            c_hash = _content_hash(new_kind, f"{clean_title}:superseded:{conflict_id}:{new_id}", clean_summary)
        fts_tok = build_fts_tokens(
            ctx.project_id,
            clean_title,
            clean_summary,
            clean_paths,
            clean_syms,
            clean_tags,
            clean_body,
            why_context=clean_why,
            mem_id=new_id,
        )
        con.execute(
            """
            INSERT INTO memories(
                id, project_id, scope_branch, layer, kind, status, pinned, drift_status,
                importance, confidence, title, summary, why_context, body,
                paths_json, symbols_json, tags_json, base_sha, verified_sha,
                supersedes_id, content_hash, fts_tokens, created_at, updated_at, verified_at
            ) VALUES (?, ?, ?, ?, ?, 'active', 0, 'ok', ?, 0.9, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                new_id,
                ctx.project_id,
                branch_val,
                new_layer,
                new_kind,
                imp,
                clean_title,
                clean_summary,
                clean_why,
                clean_body,
                json.dumps(clean_paths, ensure_ascii=False),
                json.dumps(clean_syms, ensure_ascii=False),
                json.dumps(clean_tags, ensure_ascii=False),
                base_sha,
                verified_sha,
                target_id or conflict_id,
                c_hash,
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
            "resolve_conflict",
            project_id=ctx.project_id,
            slug=ctx.slug,
            outcome="superseded",
            details={"conflict_id": conflict_id, "old_id": target_id, "new_id": new_id},
        )
        return {"status": "superseded", "old_id": target_id, "new_id": new_id, "conflict_id": conflict_id}
    except BaseException:
        try:
            con.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        raise
    finally:
        con.close()


def list_open_conflicts_with_slices(data_dir: str, project_id: str) -> list[dict[str, Any]]:
    resolved = resolve_project_for_op(data_dir, project_id=project_id, create=False)
    if resolved is None:
        return []
    ctx, dbp = resolved
    con = open_proj_ro(dbp)
    if con is None:
        return []
    out: list[dict[str, Any]] = []
    try:
        rows = con.execute(
            "SELECT * FROM memories WHERE project_id = ? AND status = 'conflict' ORDER BY updated_at DESC LIMIT 10",
            (project_id,),
        ).fetchall()
        for r in rows:
            ps = json.loads(r["paths_json"] or "[]")
            syms = json.loads(r["symbols_json"] or "[]")
            out.append(
                {
                    "conflict_id": str(r["id"]),
                    "target_id": str(r["supersedes_id"] or ""),
                    "title": str(r["title"]),
                    "summary": str(r["summary"]),
                    "code_slices": read_code_slices(ctx.root_path, ps, syms),
                }
            )
    finally:
        con.close()
    return out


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


def gc_prune(data_dir: str, project_id: str | None = None) -> dict[str, Any]:
    """Reclaim expired/orphan leases, archive stale unhit L1 >30d, prune processed WAL >90d, prune old logs, optimize & checkpoint."""
    now = int(time.time())
    reg = open_registry_rw(data_dir)
    try:
        reclaimed = _reclaim_expired_leases(reg, data_dir, now)
        reg.execute("BEGIN IMMEDIATE;")
        reg.execute("DELETE FROM session_seen WHERE updated_at < ?", (now - 7 * 86400,))
        reg.execute("DELETE FROM gc_leases WHERE expires_at < ?", (now - 7 * 86400,))
        reg.execute("COMMIT;")
        if project_id:
            pids = [project_id]
        else:
            pids = [str(r["project_id"]) for r in reg.execute("SELECT project_id FROM projects").fetchall()]
    finally:
        reg.close()

    total_wal_pruned = 0
    total_l1_archived = 0
    for pid in pids:
        dbp = find_project_db_by_id(data_dir, pid)
        if not dbp or not os.path.exists(dbp):
            continue
        con = open_proj_rw(dbp)
        try:
            con.execute("BEGIN IMMEDIATE;")
            cur1 = con.execute(
                """
                UPDATE memories SET status = 'archived', updated_at = ?
                WHERE project_id = ? AND status = 'active' AND pinned = 0
                  AND layer = 'L1_EPISODIC' AND updated_at < ?
                  AND id NOT IN (SELECT memory_id FROM memory_hits WHERE hit_count > 0)
                """,
                (now, pid, now - 30 * 86400),
            )
            total_l1_archived += cur1.rowcount or 0
            cur2 = con.execute(
                "DELETE FROM wal_events WHERE project_id = ? AND processed_state IN ('distilled', 'discarded') AND created_at < ?",
                (pid, now - 90 * 86400),
            )
            total_wal_pruned += cur2.rowcount or 0
            con.execute("INSERT INTO memories_fts(memories_fts) VALUES('optimize');")
            con.execute("INSERT INTO memories_fts(memories_fts, rank) VALUES('integrity-check', 1);")
            con.execute("COMMIT;")
            con.execute("PRAGMA incremental_vacuum(50);")
            con.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        finally:
            con.close()
    log_res = prune_old_logs(data_dir, retain_days=90)
    out = {
        "status": "ok",
        "reclaimed_leases": reclaimed,
        "projects_pruned": len(pids),
        "l1_archived": total_l1_archived,
        "wal_pruned": total_wal_pruned,
        "logs_pruned": log_res["pruned"],
    }
    if log_res["warnings"]:
        out["log_warnings"] = log_res["warnings"]
    log_event(
        data_dir,
        "gc",
        "gc_prune",
        outcome="ok",
        details={
            "reclaimed_leases": reclaimed,
            "projects_pruned": len(pids),
            "l1_archived": total_l1_archived,
            "wal_pruned": total_wal_pruned,
            "logs_pruned": log_res["pruned"],
        },
    )
    return out


def get_status(data_dir: str, workspace_path: str | None = None) -> dict[str, Any]:
    """Return read-only health & queue statistics."""
    reg = open_registry_ro(data_dir)
    if reg is None:
        return {"initialized": False, "projects": []}
    try:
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
            "active_memories": 0,
            "pinned_memories": 0,
            "open_conflicts": 0,
            "pending_wal": 0,
        }
        if dbp:
            con = open_proj_ro(dbp)
            if con is not None:
                try:
                    c1 = con.execute("SELECT COUNT(*) FROM memories WHERE project_id = ? AND status = 'active'", (pid,)).fetchone()
                    c2 = con.execute("SELECT COUNT(*) FROM memories WHERE project_id = ? AND status = 'active' AND pinned = 1", (pid,)).fetchone()
                    c3 = con.execute("SELECT COUNT(*) FROM memories WHERE project_id = ? AND status = 'conflict'", (pid,)).fetchone()
                    c4 = con.execute("SELECT COUNT(*) FROM wal_events WHERE project_id = ? AND processed_state = 'pending'", (pid,)).fetchone()
                    stats["active_memories"] = int(c1[0]) if c1 else 0
                    stats["pinned_memories"] = int(c2[0]) if c2 else 0
                    stats["open_conflicts"] = int(c3[0]) if c3 else 0
                    stats["pending_wal"] = int(c4[0]) if c4 else 0
                finally:
                    con.close()
        items.append(stats)
    return {"initialized": True, "data_dir": data_dir, "projects": items}
