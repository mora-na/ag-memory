"""Leased WAL batch preparation/commit, conflict arbitration, project locking, and GC pruning."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import sqlite3
import time
import uuid
from collections.abc import Iterator
from typing import Any

from .config import load_config
from .db import (
    ensure_data_layout,
    find_project_db_by_id,
    make_memory_id,
    open_proj_ro,
    open_proj_rw,
    open_registry_rw,
    recompute_wal_episode,
    sync_project_pending_stats,
)
from .git_ctx import (
    compute_verified_binding,
    read_code_slices,
    register_or_resolve_project,
    resolve_workspace,
)
from .memory_crud import (
    _VALID_KINDS,
    _VALID_LAYERS,
    _clean_paths,
    _content_hash,
    _json_list,
    _split_tokens,
    _upsert_conflict_alert,
    normalize_scope_branch,
    resolve_project_for_op,
)
from .scrub import gitleaks_clean, scrub_text
from .telemetry import log_event, prune_old_logs


@contextlib.contextmanager
def project_lock(data_dir: str, project_id: str) -> Iterator[None]:
    """Acquire an exclusive advisory fcntl.flock on ${AG_MEMORY_DIR}/locks/<safe_pid>.lock."""
    locks_dir = os.path.join(data_dir, "locks")
    old_umask = os.umask(0o077)
    try:
        os.makedirs(locks_dir, mode=0o700, exist_ok=True)
        safe_pid = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(project_id or "default"))[:80] or "default"
        lock_path = os.path.join(locks_dir, f"{safe_pid}.lock")
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(lock_path, flags, 0o600)
    finally:
        os.umask(old_umask)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _sync_pid_stats(data_dir: str, dbp: str, pid: str) -> None:
    p_ro = open_proj_ro(dbp)
    if p_ro is None:
        return
    try:
        sync_project_pending_stats(data_dir, p_ro, pid)
    finally:
        p_ro.close()


def reclaim_expired_leases(reg: sqlite3.Connection, data_dir: str, now: int) -> int:
    """Reclaim expired leases and orphan 'leased' WAL rows across projects and sync pending stats."""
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
            with project_lock(data_dir, pid):
                pcon = open_proj_rw(dbp)
                try:
                    pcon.execute("BEGIN IMMEDIATE;")
                    cur = pcon.execute(
                        "UPDATE wal_events SET processed_state = 'pending', lease_id = NULL "
                        "WHERE lease_id = ? AND processed_state = 'leased'",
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
        with project_lock(data_dir, pid):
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
                        f"UPDATE wal_events SET processed_state = 'pending', lease_id = NULL "
                        f"WHERE id IN ({ph}) AND processed_state = 'leased'",
                        orphan_ids,
                    )
                    reclaimed += cur.rowcount or 0
                    p_rw.execute("COMMIT;")
                    if (cur.rowcount or 0) > 0:
                        touched_pids.add(pid)
                finally:
                    p_rw.close()

    for pid in touched_pids:
        dbp = find_project_db_by_id(data_dir, pid)
        if dbp and os.path.exists(dbp):
            _sync_pid_stats(data_dir, dbp, pid)
    return reclaimed


_reclaim_expired_leases = reclaim_expired_leases


def _abort_lease(data_dir: str, lease_id: str, clear_pending_pid: str | None = None) -> None:
    reg = open_registry_rw(data_dir)
    try:
        reg.execute("BEGIN IMMEDIATE;")
        reg.execute("UPDATE gc_leases SET committed_at = -1 WHERE lease_id = ?", (lease_id,))
        if clear_pending_pid:
            reg.execute(
                "UPDATE projects SET has_pending_wal = 0, pending_wal_count = 0, oldest_pending_at = 0 WHERE project_id = ?",
                (clear_pending_pid,),
            )
        reg.execute("COMMIT;")
    finally:
        reg.close()


def prepare_batch(
    data_dir: str,
    workspace_path: str | None = None,
    project_id: str | None = None,
    model_tier: str = "flash",
    limit: int = 40,
) -> dict[str, Any]:
    """Claim a single-project conversation-aligned WAL lease atomically under project_lock."""
    ensure_data_layout(data_dir)
    cfg = load_config(data_dir)
    lease_ttl = int(cfg["gc"]["lease_ttl_sec"])
    now = int(time.time())
    target_pid: str | None = None
    root_path = ""
    slug = ""
    cur_branch = "*"
    default_branch = "main"
    lease_id = "L-" + uuid.uuid4().hex[:16]

    reg = open_registry_rw(data_dir)
    try:
        reclaim_expired_leases(reg, data_dir, now)
        if workspace_path:
            ctx = resolve_workspace(workspace_path, workspace_path)
            if ctx is not None:
                ctx = register_or_resolve_project(reg, ctx, create=False)
                target_pid = ctx.project_id
                root_path = ctx.root_path
                slug = ctx.slug
                cur_branch = ctx.branch
                default_branch = ctx.default_branch
        elif project_id:
            row = reg.execute("SELECT * FROM projects WHERE project_id = ?", (project_id,)).fetchone()
            if row is not None:
                target_pid = str(row["project_id"])
                root_path = str(row["root_path"])
                slug = str(row["slug"])
                default_branch = str(row["default_branch"])
                cur_branch = default_branch
        else:
            row = reg.execute(
                "SELECT * FROM projects WHERE has_pending_wal = 1 "
                "ORDER BY last_gc_at ASC, oldest_pending_at ASC LIMIT 1"
            ).fetchone()
            if row is not None:
                target_pid = str(row["project_id"])
                root_path = str(row["root_path"])
                slug = str(row["slug"])
                default_branch = str(row["default_branch"])
                cur_branch = default_branch
    finally:
        reg.close()

    if not target_pid:
        return {"lease_id": None, "status": "NO_WORK"}

    dbp = find_project_db_by_id(data_dir, target_pid)
    eff_limit = max(1, min(int(limit or cfg["gc"]["batch_limit"]), 80))
    aligned_extra = 0

    with project_lock(data_dir, target_pid):
        if not dbp or not os.path.exists(dbp):
            reg_clr = open_registry_rw(data_dir)
            try:
                reg_clr.execute("BEGIN IMMEDIATE;")
                reg_clr.execute(
                    "UPDATE projects SET has_pending_wal = 0, pending_wal_count = 0, oldest_pending_at = 0 WHERE project_id = ?",
                    (target_pid,),
                )
                reg_clr.execute("COMMIT;")
            finally:
                reg_clr.close()
            return {"lease_id": None, "status": "NO_WORK"}

        reg_ins = open_registry_rw(data_dir)
        try:
            reg_ins.execute("BEGIN IMMEDIATE;")
            reg_ins.execute(
                """
                INSERT INTO gc_leases(lease_id, project_id, model_tier, max_wal_id, event_ids_json, claimed_at, expires_at, committed_at)
                VALUES (?, ?, ?, 0, '[]', ?, ?, NULL)
                """,
                (lease_id, target_pid, model_tier, now, now + lease_ttl),
            )
            reg_ins.execute("COMMIT;")
        finally:
            reg_ins.close()

        con = open_proj_rw(dbp)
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
                _abort_lease(data_dir, lease_id, clear_pending_pid=target_pid)
                sync_project_pending_stats(data_dir, con, target_pid)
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
            sync_project_pending_stats(data_dir, con, target_pid)
        except BaseException:
            try:
                con.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            _abort_lease(data_dir, lease_id)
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


def _prepare_commit_upserts(
    upserts_list: list[dict[str, Any]],
    root_path: str,
    default_branch: str,
    is_git: bool,
) -> list[dict[str, Any]]:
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
        base_sha, verified_sha = compute_verified_binding(root_path, default_branch, ps, is_git)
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
                "base_sha": base_sha,
                "verified_sha": verified_sha,
            }
        )
    return prepared


def commit_batch(
    data_dir: str,
    lease_id: str,
    upserts: list[dict[str, Any]] | None = None,
    archive_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Atomically validate & commit distilled memories under project_lock with zero git calls inside SQLite txns."""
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
        prow = reg.execute("SELECT * FROM projects WHERE project_id = ?", (target_pid,)).fetchone()
        if prow is None:
            raise ValueError("Project missing in registry")
        root_path = str(prow["root_path"])
        default_branch = str(prow["default_branch"])
        slug = str(prow["slug"])
        is_git = bool(prow["git_common_dir"])
    finally:
        reg.close()

    dbp = find_project_db_by_id(data_dir, target_pid)
    if not dbp or not os.path.exists(dbp):
        raise ValueError("Project database missing")

    arch_list = archive_ids or []
    # Pre-validate secrets and pre-compute git verified bindings strictly OUTSIDE project write txns
    prepared = _prepare_commit_upserts(upserts or [], root_path, default_branch, is_git)

    committed_ids: list[str] = []
    archived_count = 0
    ev_ids: list[int] = []
    still_pending = 0

    with project_lock(data_dir, target_pid):
        reg_chk = open_registry_rw(data_dir)
        try:
            lrow2 = reg_chk.execute("SELECT * FROM gc_leases WHERE lease_id = ?", (lease_id,)).fetchone()
            if lrow2 is None:
                raise ValueError("Unknown lease_id")
            if lrow2["committed_at"] is not None:
                raise ValueError("Lease already committed or expired")
            if int(lrow2["expires_at"]) < now:
                raise ValueError("Lease expired")
            ev_ids = json.loads(lrow2["event_ids_json"] or "[]")
        finally:
            reg_chk.close()

        con = open_proj_rw(dbp)
        try:
            con.execute("BEGIN IMMEDIATE;")
            for aid in arch_list:
                trow = con.execute(
                    "SELECT id, pinned FROM memories WHERE id = ? AND project_id = ?",
                    (str(aid), target_pid),
                ).fetchone()
                if trow is None or int(trow["pinned"]) == 1:
                    raise ValueError(f"archive_id invalid or pinned=1: {aid}")
                con.execute(
                    "UPDATE memories SET status = 'archived', updated_at = ? WHERE id = ? AND pinned = 0",
                    (now, str(aid)),
                )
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

                base_sha, verified_sha = u["base_sha"], u["verified_sha"]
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
                    core_tok, detail_tok, fts_tok = _split_tokens(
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
                            core_tokens = ?, detail_tokens = ?, fts_tokens = ?, updated_at = ?, verified_at = ?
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
                            core_tok,
                            detail_tok,
                            fts_tok,
                            now,
                            now,
                            mem_id,
                        ),
                    )
                    committed_ids.append(mem_id)
                    continue

                mid = make_memory_id()
                core_tok, detail_tok, fts_tok = _split_tokens(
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
                        supersedes_id, content_hash, core_tokens, detail_tokens, fts_tokens,
                        created_at, updated_at, verified_at
                    ) VALUES (?, ?, ?, ?, ?, 'active', 0, 'ok', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                        core_tok,
                        detail_tok,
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
                conv_rows = con.execute(
                    f"SELECT DISTINCT conversation_id FROM wal_events WHERE project_id = ? AND id IN ({placeholders})",
                    [target_pid, *ev_ids],
                ).fetchall()
                for cr in conv_rows:
                    recompute_wal_episode(
                        con,
                        target_pid,
                        str(cr["conversation_id"]),
                        bump_edit_seq=False,
                        mark_stop_synced=False,
                    )

            rem = con.execute(
                "SELECT COUNT(*) AS c FROM wal_events WHERE project_id = ? AND processed_state = 'pending'",
                (target_pid,),
            ).fetchone()
            still_pending = 1 if (rem and int(rem["c"]) > 0) else 0
            con.execute("COMMIT;")

            reg2 = open_registry_rw(data_dir)
            try:
                reg2.execute("BEGIN IMMEDIATE;")
                reg2.execute("UPDATE gc_leases SET committed_at = ? WHERE lease_id = ?", (now, lease_id))
                reg2.execute("COMMIT;")
            finally:
                reg2.close()

            sync_project_pending_stats(
                data_dir,
                con,
                target_pid,
                last_gc_at=(now if still_pending == 0 else None),
                last_seen_at=None,
            )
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
        "gc",
        "commit_batch",
        project_id=target_pid,
        slug=slug,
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
            "\n".join(
                [clean_title, clean_summary, clean_why, clean_body, branch_val, *clean_paths, *clean_syms, *clean_tags]
            )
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
            core_tok, detail_tok, fts_tok = _split_tokens(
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
                "UPDATE memories SET paths_json = ?, symbols_json = ?, drift_status = 'ok', "
                "core_tokens = ?, detail_tokens = ?, fts_tokens = ?, verified_at = ?, updated_at = ? "
                "WHERE id = ? AND pinned = 0",
                (
                    json.dumps(new_paths, ensure_ascii=False),
                    json.dumps(new_syms, ensure_ascii=False),
                    core_tok,
                    detail_tok,
                    fts_tok,
                    now,
                    now,
                    target_id,
                ),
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

        if target_id:
            con.execute(
                "UPDATE memories SET status = 'superseded', updated_at = ? WHERE id = ? AND pinned = 0",
                (now, target_id),
            )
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
            core_tok, detail_tok, fts_tok = _split_tokens(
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
                    supersedes_id = ?, core_tokens = ?, detail_tokens = ?, fts_tokens = ?,
                    updated_at = ?, verified_at = ?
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
                    core_tok,
                    detail_tok,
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
        core_tok, detail_tok, fts_tok = _split_tokens(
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
                supersedes_id, content_hash, core_tokens, detail_tokens, fts_tokens,
                created_at, updated_at, verified_at
            ) VALUES (?, ?, ?, ?, ?, 'active', 0, 'ok', ?, 0.9, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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


def gc_prune(data_dir: str, project_id: str | None = None) -> dict[str, Any]:
    """Reclaim leases, archive stale L1, prune old WAL/logs per config retention, and optimize/check outside write txns."""
    cfg = load_config(data_dir)
    ret = cfg["retention"]
    l1_days = int(ret["l1_archive_days"])
    wal_days = int(ret["wal_prune_days"])
    log_days = int(ret["log_prune_days"])
    seen_days = int(ret["session_seen_days"])
    now = int(time.time())

    reg = open_registry_rw(data_dir)
    try:
        reclaimed = reclaim_expired_leases(reg, data_dir, now)
        reg.execute("BEGIN IMMEDIATE;")
        reg.execute("DELETE FROM session_seen WHERE updated_at < ?", (now - seen_days * 86400,))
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
        with project_lock(data_dir, pid):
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
                    (now, pid, now - l1_days * 86400),
                )
                total_l1_archived += cur1.rowcount or 0
                cur2 = con.execute(
                    "DELETE FROM wal_events WHERE project_id = ? "
                    "AND processed_state IN ('distilled', 'discarded') AND created_at < ?",
                    (pid, now - wal_days * 86400),
                )
                total_wal_pruned += cur2.rowcount or 0
                con.execute("COMMIT;")

                # Run FTS optimization, integrity checks, vacuum & checkpoint OUTSIDE BEGIN IMMEDIATE
                con.execute("INSERT INTO memories_fts(memories_fts) VALUES('optimize');")
                con.execute("INSERT INTO memories_fts(memories_fts, rank) VALUES('integrity-check', 1);")
                con.execute("INSERT INTO wal_staging_fts(wal_staging_fts, rank) VALUES('integrity-check', 1);")
                con.execute("PRAGMA incremental_vacuum(50);")
                con.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            finally:
                con.close()

    log_res = prune_old_logs(data_dir, retain_days=log_days)
    out: dict[str, Any] = {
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
