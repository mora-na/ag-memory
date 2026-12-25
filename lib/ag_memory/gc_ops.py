"""Leased WAL batch preparation/commit, cross-DB lease healing, conflict arbitration, and GC pruning."""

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

from .config import ensure_dir_secure, load_config, open_file_secure
from .db import (
    ensure_data_layout,
    find_project_db_by_id,
    make_memory_id,
    open_proj_ro,
    open_proj_rw,
    open_registry_ro,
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
    normalize_scope_branch,
    resolve_project_for_op,
    upsert_memory_tx,
)
from .scrub import gitleaks_clean, scrub_text
from .telemetry import log_event, prune_old_logs


@contextlib.contextmanager
def project_lock(data_dir: str, project_id: str) -> Iterator[None]:
    """Acquire an exclusive advisory fcntl.flock on ${AG_MEMORY_DIR}/locks/<safe_pid>.lock."""
    locks_dir = ensure_dir_secure(os.path.join(data_dir, "locks"), 0o700)
    safe_pid = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(project_id or "default"))[:80] or "default"
    lock_path = os.path.join(locks_dir, f"{safe_pid}.lock")
    fd = open_file_secure(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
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


def _chunked(items: list[Any], size: int = 400) -> Iterator[list[Any]]:
    for idx in range(0, len(items), size):
        yield items[idx : idx + size]


def _reclaim_single_project_locked(
    data_dir: str,
    pid: str,
    dbp: str,
    now: int,
) -> tuple[int, int]:
    """Reclaim expired/orphan leases and immediately heal ANY uncommitted lease found in committed_leases.

    Strict lock order: project_lock(pid) -> project.db -> short registry.db RW.
    Returns (reclaimed_wal_rows, healed_leases).
    """
    healed: list[tuple[str, int]] = []
    aborted: list[str] = []
    reclaimed = 0

    reg_ro = open_registry_ro(data_dir)
    if reg_ro is None:
        return 0, 0
    try:
        lease_rows = reg_ro.execute(
            "SELECT lease_id, committed_at, expires_at FROM gc_leases WHERE project_id = ?",
            (pid,),
        ).fetchall()
    finally:
        reg_ro.close()

    active_lids: set[str] = set()
    uncommitted_lids: dict[str, int] = {}
    all_uncommitted: set[str] = set()
    for lr in lease_rows:
        lid = str(lr["lease_id"])
        ca = lr["committed_at"]
        exp = int(lr["expires_at"])
        if ca is None:
            all_uncommitted.add(lid)
            if exp >= now:
                active_lids.add(lid)
            else:
                uncommitted_lids[lid] = exp
        elif int(ca) == -1:
            all_uncommitted.add(lid)
            uncommitted_lids[lid] = exp

    p_ro = open_proj_ro(dbp)
    if p_ro is None:
        return 0, 0
    committed_map: dict[str, int] = {}
    orphan_ids: list[int] = []
    orphan_lids: set[str] = set()
    try:
        check_lids = set(all_uncommitted)
        leased_rows = p_ro.execute(
            "SELECT id, lease_id FROM wal_events WHERE project_id = ? AND processed_state = 'leased'",
            (pid,),
        ).fetchall()
        for wr in leased_rows:
            wlid = str(wr["lease_id"] or "")
            if wlid:
                check_lids.add(wlid)
        for chunk in _chunked(list(check_lids)):
            ph = ",".join("?" for _ in chunk)
            for cr in p_ro.execute(
                f"SELECT lease_id, committed_at FROM committed_leases WHERE lease_id IN ({ph})",
                chunk,
            ).fetchall():
                committed_map[str(cr["lease_id"])] = int(cr["committed_at"])

        for wr in leased_rows:
            wlid = str(wr["lease_id"] or "")
            if wlid in committed_map:
                continue
            if (not wlid) or (wlid not in active_lids):
                orphan_ids.append(int(wr["id"]))
                if wlid:
                    orphan_lids.add(wlid)
    finally:
        p_ro.close()

    # Heal ANY uncommitted lease present in committed_leases immediately (even if unexpired)
    for lid in all_uncommitted:
        if lid in committed_map:
            healed.append((lid, committed_map[lid]))
    for lid in uncommitted_lids:
        if lid not in committed_map and lid not in active_lids:
            aborted.append(lid)
    for lid in orphan_lids:
        if lid not in committed_map and lid not in active_lids and lid not in aborted:
            aborted.append(lid)

    if orphan_ids:
        p_rw = open_proj_rw(dbp)
        try:
            p_rw.execute("BEGIN IMMEDIATE;")
            conv_set: set[str] = set()
            for chunk in _chunked(orphan_ids):
                ph = ",".join("?" for _ in chunk)
                cur = p_rw.execute(
                    f"UPDATE wal_events SET processed_state = 'pending', lease_id = NULL "
                    f"WHERE id IN ({ph}) AND processed_state = 'leased'",
                    chunk,
                )
                reclaimed += cur.rowcount or 0
                if (cur.rowcount or 0) > 0:
                    conv_rows = p_rw.execute(
                        f"SELECT DISTINCT conversation_id FROM wal_events WHERE project_id = ? AND id IN ({ph})",
                        [pid, *chunk],
                    ).fetchall()
                    for cr in conv_rows:
                        conv_set.add(str(cr["conversation_id"]))
            for cid in conv_set:
                recompute_wal_episode(
                    p_rw,
                    pid,
                    cid,
                    bump_edit_seq=False,
                    mark_stop_synced=False,
                )
            p_rw.execute("COMMIT;")
            if reclaimed > 0:
                sync_project_pending_stats(data_dir, p_rw, pid)
        except BaseException:
            try:
                p_rw.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise
        finally:
            p_rw.close()

    if healed or aborted:
        reg_rw = open_registry_rw(data_dir)
        try:
            reg_rw.execute("BEGIN IMMEDIATE;")
            for lid, cat in healed:
                reg_rw.execute(
                    "UPDATE gc_leases SET committed_at = ? WHERE lease_id = ? AND (committed_at IS NULL OR committed_at = -1)",
                    (int(cat), lid),
                )
            for lid in aborted:
                reg_rw.execute(
                    "UPDATE gc_leases SET committed_at = -1 WHERE lease_id = ? AND committed_at IS NULL",
                    (lid,),
                )
            reg_rw.execute("COMMIT;")
        except BaseException:
            try:
                reg_rw.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise
        finally:
            reg_rw.close()

    return reclaimed, len(healed)


def reclaim_expired_leases(
    reg: sqlite3.Connection | None,
    data_dir: str,
    now: int,
    *,
    project_ids: list[str] | None = None,
) -> int:
    """Reclaim expired leases and orphan 'leased' WAL rows safely without holding registry write txns across project_lock."""
    # Ensure caller's connection is not inside a write txn before reading candidate IDs.
    own_reg = reg is None
    rcon = open_registry_ro(data_dir) if own_reg else reg
    if rcon is None:
        return 0
    scope_set = {str(p).strip() for p in project_ids if str(p).strip()} if project_ids is not None else None
    try:
        all_pids = [str(r["project_id"]) for r in rcon.execute("SELECT project_id FROM projects").fetchall()]
        if scope_set is not None:
            all_pids = [p for p in all_pids if p in scope_set]
        expired_missing = [
            (str(r["lease_id"]), str(r["project_id"]))
            for r in rcon.execute(
                "SELECT lease_id, project_id FROM gc_leases WHERE committed_at IS NULL AND expires_at < ?",
                (now,),
            ).fetchall()
            if (scope_set is None or str(r["project_id"]) in scope_set)
        ]
    finally:
        if own_reg:
            rcon.close()

    reclaimed = 0
    existing_pids: set[str] = set()
    for pid in all_pids:
        dbp = find_project_db_by_id(data_dir, pid)
        if not dbp or not os.path.exists(dbp):
            continue
        existing_pids.add(pid)
        with project_lock(data_dir, pid):
            rec_n, _healed_n = _reclaim_single_project_locked(data_dir, pid, dbp, now)
            reclaimed += rec_n

    # Abort expired leases whose project DB no longer exists on disk
    missing_lids = [lid for lid, pid in expired_missing if pid not in existing_pids]
    if missing_lids:
        reg_rw = open_registry_rw(data_dir)
        try:
            reg_rw.execute("BEGIN IMMEDIATE;")
            for lid in missing_lids:
                reg_rw.execute(
                    "UPDATE gc_leases SET committed_at = -1 WHERE lease_id = ? AND committed_at IS NULL",
                    (lid,),
                )
            reg_rw.execute("COMMIT;")
        finally:
            reg_rw.close()

    return reclaimed


_reclaim_expired_leases = reclaim_expired_leases


def _abort_lease(data_dir: str, lease_id: str, clear_pending_pid: str | None = None) -> None:
    reg = open_registry_rw(data_dir)
    try:
        reg.execute("BEGIN IMMEDIATE;")
        reg.execute("UPDATE gc_leases SET committed_at = -1 WHERE lease_id = ? AND committed_at IS NULL", (lease_id,))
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

    scoped_pids: list[str] | None = None
    if workspace_path:
        ws_ctx = resolve_workspace(workspace_path, workspace_path)
        if ws_ctx is not None:
            r_pre = open_registry_ro(data_dir)
            if r_pre is not None:
                try:
                    ws_ctx = register_or_resolve_project(r_pre, ws_ctx, create=False)
                finally:
                    r_pre.close()
            scoped_pids = [ws_ctx.project_id]
    elif project_id:
        scoped_pids = [str(project_id)]

    reclaim_expired_leases(None, data_dir, now, project_ids=scoped_pids)

    candidates: list[tuple[str, str, str, str, str]] = []
    reg = open_registry_rw(data_dir)
    try:
        if workspace_path:
            ctx = resolve_workspace(workspace_path, workspace_path)
            if ctx is not None:
                ctx = register_or_resolve_project(reg, ctx, create=False)
                candidates.append((ctx.project_id, ctx.root_path, ctx.slug, ctx.branch, ctx.default_branch))
        elif project_id:
            row = reg.execute("SELECT * FROM projects WHERE project_id = ?", (project_id,)).fetchone()
            if row is not None:
                def_br = str(row["default_branch"])
                candidates.append((str(row["project_id"]), str(row["root_path"]), str(row["slug"]), def_br, def_br))
        else:
            rows = reg.execute(
                "SELECT * FROM projects WHERE has_pending_wal = 1 "
                "ORDER BY last_gc_at ASC, oldest_pending_at ASC"
            ).fetchall()
            for row in rows:
                def_br = str(row["default_branch"])
                candidates.append((str(row["project_id"]), str(row["root_path"]), str(row["slug"]), def_br, def_br))
    finally:
        reg.close()

    if not candidates:
        return {"lease_id": None, "status": "NO_WORK"}

    eff_limit = max(1, min(int(limit or cfg["gc"]["batch_limit"]), 80))
    aligned_extra = 0
    selected_info: tuple[str, str, str, str, str, str] | None = None
    wal_rows: list[sqlite3.Row] = []
    ev_ids: list[int] = []

    for c_pid, c_root, c_slug, c_branch, c_def_br in candidates:
        dbp_c = find_project_db_by_id(data_dir, c_pid)
        with project_lock(data_dir, c_pid):
            if not dbp_c or not os.path.exists(dbp_c):
                reg_clr = open_registry_rw(data_dir)
                try:
                    reg_clr.execute("BEGIN IMMEDIATE;")
                    reg_clr.execute(
                        "UPDATE projects SET has_pending_wal = 0, pending_wal_count = 0, oldest_pending_at = 0 WHERE project_id = ?",
                        (c_pid,),
                    )
                    reg_clr.execute("COMMIT;")
                finally:
                    reg_clr.close()
                continue

            con = open_proj_rw(dbp_c)
            lease_inserted = False
            try:
                # Phase 1: Read candidate pending WAL rows WITHOUT holding a project.db write txn
                cand_wal = list(
                    con.execute(
                        """
                        SELECT * FROM wal_events
                        WHERE project_id = ? AND processed_state = 'pending'
                        ORDER BY id ASC LIMIT ?
                        """,
                        (c_pid, eff_limit),
                    ).fetchall()
                )
                if not cand_wal:
                    sync_project_pending_stats(data_dir, con, c_pid)
                    continue

                if len(cand_wal) == eff_limit and len(cand_wal) < 100:
                    last_conv = str(cand_wal[-1]["conversation_id"])
                    last_id = int(cand_wal[-1]["id"])
                    extra_cap = min(25, 100 - len(cand_wal))
                    tail_rows = con.execute(
                        """
                        SELECT * FROM wal_events
                        WHERE project_id = ? AND processed_state = 'pending' AND id > ?
                        ORDER BY id ASC LIMIT ?
                        """,
                        (c_pid, last_id, extra_cap),
                    ).fetchall()
                    for tr in tail_rows:
                        if str(tr["conversation_id"]) != last_conv:
                            break
                        cand_wal.append(tr)
                        aligned_extra += 1

                ev_ids = [int(r["id"]) for r in cand_wal]
                max_wal_id = max(ev_ids)

                # Phase 2: Register lease in registry.db strictly OUTSIDE any project.db write txn
                reg_ins = open_registry_rw(data_dir)
                try:
                    reg_ins.execute("BEGIN IMMEDIATE;")
                    reg_ins.execute(
                        """
                        INSERT INTO gc_leases(lease_id, project_id, model_tier, max_wal_id, event_ids_json, claimed_at, expires_at, committed_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
                        """,
                        (lease_id, c_pid, model_tier, max_wal_id, json.dumps(ev_ids), now, now + lease_ttl),
                    )
                    reg_ins.execute("COMMIT;")
                    lease_inserted = True
                finally:
                    reg_ins.close()

                # Phase 3: Lease the pending rows in project.db atomically (zero cross-DB write lock nesting)
                orig_ev_count = len(ev_ids)
                placeholders = ",".join("?" for _ in ev_ids)
                con.execute("BEGIN IMMEDIATE;")
                cur_lease = con.execute(
                    f"UPDATE wal_events SET processed_state = 'leased', lease_id = ? "
                    f"WHERE id IN ({placeholders}) AND processed_state = 'pending'",
                    [lease_id, *ev_ids],
                )
                leased_count = cur_lease.rowcount or 0
                if leased_count == 0:
                    con.execute("COMMIT;")
                    _abort_lease(data_dir, lease_id)
                    lease_inserted = False
                    sync_project_pending_stats(data_dir, con, c_pid)
                    continue
                if leased_count < orig_ev_count:
                    actual_ids = [
                        int(r[0])
                        for r in con.execute(
                            "SELECT id FROM wal_events WHERE lease_id = ? AND processed_state = 'leased' ORDER BY id ASC",
                            (lease_id,),
                        ).fetchall()
                    ]
                    if not actual_ids:
                        con.execute("COMMIT;")
                        _abort_lease(data_dir, lease_id)
                        lease_inserted = False
                        sync_project_pending_stats(data_dir, con, c_pid)
                        continue
                    actual_set = set(actual_ids)
                    cand_wal = [r for r in cand_wal if int(r["id"]) in actual_set]
                    ev_ids = actual_ids
                con.execute("COMMIT;")
                if leased_count < orig_ev_count:
                    reg_fix = open_registry_rw(data_dir)
                    try:
                        reg_fix.execute("BEGIN IMMEDIATE;")
                        reg_fix.execute(
                            "UPDATE gc_leases SET event_ids_json = ?, max_wal_id = ? WHERE lease_id = ?",
                            (json.dumps(ev_ids), max(ev_ids), lease_id),
                        )
                        reg_fix.execute("COMMIT;")
                    finally:
                        reg_fix.close()
                sync_project_pending_stats(data_dir, con, c_pid)
                wal_rows = cand_wal
                selected_info = (c_pid, c_root, c_slug, c_branch, c_def_br, dbp_c)
                break
            except BaseException:
                try:
                    con.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                if lease_inserted:
                    _abort_lease(data_dir, lease_id)
                raise
            finally:
                con.close()

    if selected_info is None:
        return {"lease_id": None, "status": "NO_WORK"}
    target_pid, root_path, slug, cur_branch, default_branch, dbp = selected_info

    con_ro = open_proj_ro(dbp)
    pinned_redlines: list[dict[str, Any]] = []
    related_l2: list[dict[str, Any]] = []
    all_paths: list[str] = []
    text_hints: list[str] = []
    events_out: list[dict[str, Any]] = []
    for r in wal_rows:
        tp = json.loads(r["target_paths"] or "[]")
        all_paths.extend(tp)
        p_obj = json.loads(r["payload_json"] or "{}")
        if isinstance(p_obj, dict):
            for k in ("why", "summary", "cmd", "err"):
                val = str(p_obj.get(k) or "").strip()
                if val and len(text_hints) < 12:
                    text_hints.append(val[:120])
        events_out.append(
            {
                "id": int(r["id"]),
                "conversation_id": str(r["conversation_id"]),
                "branch": str(r["scope_branch"]),
                "event_type": str(r["event_type"]),
                "tool": str(r["tool_name"]),
                "paths": tp,
                "payload": p_obj,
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
            uniq_paths = list(dict.fromkeys(str(p) for p in all_paths if str(p).strip()))[:8]
            rel_query = " ".join([*uniq_paths, *text_hints])[:400]
            rcfg = cfg.get("recall") or {}
            related_l2 = search_memories(
                con_ro,
                target_pid,
                cur_branch=cur_branch,
                default_branch=default_branch,
                query=rel_query,
                paths=uniq_paths or None,
                layer="L2_SEMANTIC",
                limit=20,
                strict_paths=False,
                dampen_min_surfaced=int(rcfg.get("dampen_min_surfaced", 15)),
                dampen_factor=float(rcfg.get("dampen_factor", 0.90)),
                dampen_decay_base=float(rcfg.get("dampen_decay_base", rcfg.get("dampen_factor", 0.90))),
                extra_stop_words=list(rcfg.get("extra_stop_words") or []),
                semantic_config=rcfg.get("semantic"),
                data_dir=data_dir,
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


def renew_lease(
    data_dir: str,
    lease_id: str,
    *,
    extend_sec: int | None = None,
) -> dict[str, Any]:
    """Extend an active uncommitted GC lease TTL so long pauses or laptop sleep never orphan a live distillation."""
    if not lease_id:
        raise ValueError("lease_id is required")
    cfg = load_config(data_dir)
    default_ttl = int(cfg["gc"]["lease_ttl_sec"])
    eff_ext = max(60, min(3600, int(extend_sec or default_ttl)))
    now = int(time.time())
    new_expires = now + eff_ext

    reg = open_registry_rw(data_dir)
    try:
        reg.execute("BEGIN IMMEDIATE;")
        lrow = reg.execute("SELECT project_id, expires_at, committed_at FROM gc_leases WHERE lease_id = ?", (lease_id,)).fetchone()
        if lrow is None:
            reg.execute("ROLLBACK;")
            raise ValueError("Unknown lease_id")
        if lrow["committed_at"] is not None:
            reg.execute("ROLLBACK;")
            raise ValueError("Lease already committed or aborted")
        if int(lrow["expires_at"]) < now:
            reg.execute("ROLLBACK;")
            raise ValueError("Lease already expired")
        eff_expires = max(int(lrow["expires_at"]), new_expires)
        reg.execute("UPDATE gc_leases SET expires_at = ? WHERE lease_id = ?", (eff_expires, lease_id))
        reg.execute("COMMIT;")
        pid = str(lrow["project_id"])
    except BaseException:
        try:
            reg.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        raise
    finally:
        reg.close()

    log_event(
        data_dir,
        "gc",
        "renew_lease",
        project_id=pid,
        outcome="renewed",
        details={"lease_id": lease_id, "expires_at": eff_expires},
    )
    return {"status": "renewed", "lease_id": lease_id, "project_id": pid, "expires_at": eff_expires}


def release_lease(
    data_dir: str,
    lease_id: str,
) -> dict[str, Any]:
    """Explicitly abort an active lease and immediately return its leased WAL rows to 'pending'."""
    if not lease_id:
        raise ValueError("lease_id is required")
    reg_ro = open_registry_ro(data_dir)
    if reg_ro is None:
        raise ValueError("Registry unavailable")
    try:
        lrow = reg_ro.execute("SELECT project_id, committed_at FROM gc_leases WHERE lease_id = ?", (lease_id,)).fetchone()
    finally:
        reg_ro.close()
    if lrow is None:
        raise ValueError("Unknown lease_id")
    if lrow["committed_at"] is not None:
        raise ValueError("Lease already committed or aborted")
    pid = str(lrow["project_id"])
    dbp = find_project_db_by_id(data_dir, pid)
    released_wal = 0

    with project_lock(data_dir, pid):
        if dbp and os.path.exists(dbp):
            con = open_proj_rw(dbp)
            try:
                con.execute("BEGIN IMMEDIATE;")
                conv_rows = con.execute(
                    "SELECT DISTINCT conversation_id FROM wal_events WHERE project_id = ? AND lease_id = ? AND processed_state = 'leased'",
                    (pid, lease_id),
                ).fetchall()
                cur = con.execute(
                    "UPDATE wal_events SET processed_state = 'pending', lease_id = NULL "
                    "WHERE project_id = ? AND lease_id = ? AND processed_state = 'leased'",
                    (pid, lease_id),
                )
                released_wal = cur.rowcount or 0
                for cr in conv_rows:
                    recompute_wal_episode(
                        con,
                        pid,
                        str(cr["conversation_id"]),
                        bump_edit_seq=False,
                        mark_stop_synced=False,
                    )
                con.execute("COMMIT;")
                sync_project_pending_stats(data_dir, con, pid)
            except BaseException:
                try:
                    con.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise
            finally:
                con.close()
        _abort_lease(data_dir, lease_id)

    log_event(
        data_dir,
        "gc",
        "release_lease",
        project_id=pid,
        outcome="released",
        details={"lease_id": lease_id, "released_wal": released_wal},
    )
    return {"status": "released", "lease_id": lease_id, "project_id": pid, "released_wal": released_wal}


def _prepare_commit_upserts(
    upserts_list: list[dict[str, Any]],
    root_path: str,
    default_branch: str,
    is_git: bool,
    *,
    sem_cfg: dict[str, Any] | None = None,
    data_dir: str = "",
) -> list[dict[str, Any]]:
    from .semantic import fetch_embedding

    sem_model = str(sem_cfg.get("model") or "") if (isinstance(sem_cfg, dict) and sem_cfg.get("enabled")) else ""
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
        aliases = scrub_text(str(item.get("search_aliases") or ""), 400)
        ok, reason = gitleaks_clean("\n".join([t, s, w, b, aliases, sb, *ps, *syms, *tgs]))
        if not ok:
            raise ValueError(reason)
        base_sha, verified_sha = compute_verified_binding(root_path, default_branch, ps, is_git)
        sem_vec = fetch_embedding(f"{t}\n{s}", sem_cfg, data_dir=data_dir) if sem_model else None
        prepared.append(
            {
                "kind": kind,
                "layer": layer,
                "status": st,
                "title": t,
                "summary": s,
                "why_context": w,
                "body": b,
                "search_aliases": aliases,
                "paths": ps,
                "symbols": syms,
                "tags": tgs,
                "importance": max(1, min(5, int(item.get("importance") or 3))),
                "confidence": max(0.0, min(1.0, float(item.get("confidence") or 0.8))),
                "supersedes_id": item.get("supersedes_id"),
                "scope_branch": sb,
                "base_sha": base_sha,
                "verified_sha": verified_sha,
                "sem_model": sem_model,
                "sem_vec": sem_vec,
            }
        )
    return prepared


def commit_batch(
    data_dir: str,
    lease_id: str,
    upserts: list[dict[str, Any]] | None = None,
    archive_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Atomically validate & commit distilled memories under project_lock with committed_leases healing."""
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
    full_cfg = load_config(data_dir)
    sem_cfg = full_cfg.get("recall", {}).get("semantic")
    dedup_cfg = full_cfg.get("dedup") or {}
    # Pre-validate secrets, compute embeddings, and pre-compute git verified bindings strictly OUTSIDE project write txns
    prepared = _prepare_commit_upserts(upserts or [], root_path, default_branch, is_git, sem_cfg=sem_cfg, data_dir=data_dir)

    committed_ids: list[str] = []
    rebind_targets: list[tuple[str, list[str]]] = []
    archived_count = 0
    ev_ids: list[int] = []
    still_pending = 0
    registry_sync_deferred = False

    with project_lock(data_dir, target_pid):
        # Refresh timestamp AFTER external I/O and lock wait to prevent stale lease expiry checks
        now = int(time.time())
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
                aid_str = str(aid).strip()
                if not aid_str.startswith("M-"):
                    raise ValueError(
                        f"archive_id invalid or pinned=1: {aid} "
                        "(archive_ids only accepts formal M-* memory IDs to retire, never numeric/WAL-* event IDs; "
                        "leased WAL rows are auto-marked distilled on commit_batch — pass archive_ids=[] if no M-* memory should be archived)"
                    )
                trow = con.execute(
                    "SELECT id, pinned FROM memories WHERE id = ? AND project_id = ?",
                    (aid_str, target_pid),
                ).fetchone()
                if trow is None:
                    raise ValueError(f"archive_id invalid or pinned=1: {aid} (M-* memory not found in this project)")
                if int(trow["pinned"]) == 1:
                    raise ValueError(
                        f"archive_id invalid or pinned=1: {aid} "
                        "(pinned=1 memories are immutable; emit status='conflict' with supersedes_id instead)"
                    )
                con.execute(
                    "UPDATE memories SET status = 'archived', updated_at = ? WHERE id = ? AND pinned = 0",
                    (now, aid_str),
                )
                archived_count += 1

            for u in prepared:
                res_u = upsert_memory_tx(
                    con,
                    target_pid,
                    kind=u["kind"],
                    layer=u["layer"],
                    status=u["status"],
                    title=u["title"],
                    summary=u["summary"],
                    why_context=u["why_context"],
                    body=u["body"],
                    paths=u["paths"],
                    symbols=u["symbols"],
                    tags=u["tags"],
                    scope_branch=u["scope_branch"],
                    importance=u["importance"],
                    confidence=u["confidence"],
                    base_sha=u["base_sha"],
                    verified_sha=u["verified_sha"],
                    supersedes_id=u["supersedes_id"],
                    now=now,
                    sem_model=str(u.get("sem_model") or ""),
                    sem_vec=u.get("sem_vec"),
                    on_pinned_supersede="error",
                    dedup_enabled=bool(dedup_cfg.get("enabled", True)),
                    dedup_similarity_threshold=float(dedup_cfg.get("similarity_threshold", 0.78)),
                    dedup_title_threshold=float(dedup_cfg.get("title_threshold", 0.85)),
                    search_aliases=str(u.get("search_aliases") or ""),
                )
                committed_ids.append(str(res_u["id"]))
                if res_u.get("_needs_sha_rebind") and res_u.get("status") == "active":
                    eff_p = list(res_u.get("_eff_paths") or [])
                    if eff_p:
                        rebind_targets.append((str(res_u["id"]), eff_p))

            if ev_ids:
                final_state = "distilled" if (prepared or arch_list) else "discarded"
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

            # Record committed lease idempotently inside project.db txn for cross-DB crash healing
            con.execute(
                "INSERT OR REPLACE INTO committed_leases(lease_id, committed_at) VALUES (?, ?)",
                (lease_id, now),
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
        else:
            # Post-commit registry sync is decoupled so a transient registry lock never triggers rollback/false error
            try:
                reg2 = open_registry_rw(data_dir)
                try:
                    reg2.execute("BEGIN IMMEDIATE;")
                    reg2.execute(
                        "UPDATE gc_leases SET committed_at = ? WHERE lease_id = ? AND (committed_at IS NULL OR committed_at = -1)",
                        (now, lease_id),
                    )
                    reg2.execute("COMMIT;")
                finally:
                    reg2.close()
                sync_project_pending_stats(
                    data_dir,
                    con,
                    target_pid,
                    last_gc_at=now,
                    last_seen_at=None,
                )
            except sqlite3.Error as exc:
                registry_sync_deferred = True
                log_event(
                    data_dir,
                    "gc",
                    "commit_batch_registry_sync",
                    level="warn",
                    project_id=target_pid,
                    slug=slug,
                    outcome="deferred",
                    error=f"{type(exc).__name__}: {exc}",
                    details={"lease_id": lease_id},
                )
        finally:
            con.close()

        # Rebind merged eff_paths verified_sha strictly OUTSIDE any SQLite write transaction
        if rebind_targets:
            computed_rebinds: list[tuple[str, str | None, str | None]] = []
            for mid_rb, eff_p in rebind_targets:
                eb, ev = compute_verified_binding(root_path, default_branch, eff_p, is_git)
                computed_rebinds.append((mid_rb, eb, ev))
            con_rb = open_proj_rw(dbp)
            try:
                con_rb.execute("BEGIN IMMEDIATE;")
                for mid_rb, eb, ev in computed_rebinds:
                    con_rb.execute(
                        "UPDATE memories SET base_sha = COALESCE(?, base_sha), verified_sha = ? WHERE id = ? AND pinned = 0",
                        (eb, ev, mid_rb),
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
            "registry_sync_deferred": registry_sync_deferred,
        },
    )
    out_commit: dict[str, Any] = {
        "status": "committed",
        "project_id": target_pid,
        "committed_ids": committed_ids,
        "archived_count": archived_count,
        "distilled_wal_count": len(ev_ids),
        "remaining_pending": still_pending,
    }
    if registry_sync_deferred:
        out_commit["registry_sync_deferred"] = True
    return out_commit


def resolve_conflict(
    data_dir: str,
    workspace_path: str | None,
    conflict_id: str,
    action: str,
    resolution: dict[str, Any] | None = None,
    project_id: str | None = None,
) -> dict[str, Any]:
    """Tier-2 arbiter resolution for M-* conflicts, DRIFT-M-* stale_drift, and REVIEW-M-* pathless review items."""
    if action not in ("dismiss", "relocate_scope", "supersede"):
        raise ValueError(f"Unsupported conflict resolution action: {action}")
    resolved = resolve_project_for_op(data_dir, workspace_path=workspace_path, project_id=project_id, create=False)
    if resolved is None:
        raise ValueError("Unable to resolve project")
    ctx, dbp = resolved
    if not os.path.exists(dbp):
        raise ValueError("Project DB missing")

    cid_str = str(conflict_id or "")
    is_stale_drift = cid_str.startswith("DRIFT-")
    is_review_item = cid_str.startswith("REVIEW-")
    is_synthetic = is_stale_drift or is_review_item
    synthetic_target_id = (
        cid_str[len("DRIFT-") :] if is_stale_drift else (cid_str[len("REVIEW-") :] if is_review_item else "")
    )
    res = resolution or {}
    sem_cfg = load_config(data_dir).get("recall", {}).get("semantic")
    sem_model = str(sem_cfg.get("model") or "") if (isinstance(sem_cfg, dict) and sem_cfg.get("enabled")) else ""

    con_ro = open_proj_ro(dbp)
    if con_ro is None:
        raise ValueError("Unable to open project DB read-only")
    try:
        if is_synthetic:
            crow0 = None
            target_id: str | None = synthetic_target_id
            trow0 = con_ro.execute(
                "SELECT * FROM memories WHERE id = ? AND project_id = ? AND status = 'active'",
                (synthetic_target_id, ctx.project_id),
            ).fetchone()
            if trow0 is None:
                kind_lbl = "Stale-drift" if is_stale_drift else "Review"
                raise ValueError(f"{kind_lbl} target memory not found or inactive: {conflict_id}")
        else:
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

    base_sha: str | None = None
    verified_sha: str | None = None
    sem_vec: list[float] | None = None
    new_paths: list[str] = []
    new_syms: list[str] = []
    clean_title = clean_summary = clean_why = clean_body = branch_val = new_kind = new_layer = ""
    clean_paths: list[str] = []
    clean_syms: list[str] = []
    clean_tags: list[str] = []
    imp = 3

    if action == "dismiss" and is_synthetic:
        assert trow0 is not None
        d_paths = json.loads(trow0["paths_json"] or "[]")
        base_sha, verified_sha = compute_verified_binding(ctx.root_path, ctx.default_branch, d_paths, ctx.is_git)
    elif action == "relocate_scope":
        if not target_id or trow0 is None:
            raise ValueError("Conflict has no target supersedes_id for relocate_scope")
        if int(trow0["pinned"]) == 1:
            raise ValueError("Target memory is pinned=1; run ag_memory_cli.py unpin/edit in user terminal")
        new_paths = _clean_paths(res.get("paths") or json.loads(trow0["paths_json"] or "[]"), ctx.root_path)
        new_syms = _json_list(res.get("symbols") or json.loads(trow0["symbols_json"] or "[]"))
        ok, reason = gitleaks_clean("\n".join([*new_paths, *new_syms]))
        if not ok:
            raise ValueError(reason)
        base_sha, verified_sha = compute_verified_binding(ctx.root_path, ctx.default_branch, new_paths, ctx.is_git)
    elif action == "supersede":
        if trow0 is not None and int(trow0["pinned"]) == 1:
            raise ValueError("Target memory is pinned=1; run ag_memory_cli.py unpin/edit in user terminal")
        src = trow0 if trow0 is not None else crow0
        assert src is not None
        new_kind = str(res.get("kind") or src["kind"])
        new_layer = str(res.get("layer") or "L2_SEMANTIC")
        if new_kind not in _VALID_KINDS or new_layer not in _VALID_LAYERS:
            raise ValueError("Invalid kind or layer in supersede resolution")
        clean_title = scrub_text(str(res.get("title") or src["title"]), 140)
        clean_summary = scrub_text(str(res.get("summary") or src["summary"]), 360)
        clean_why = scrub_text(str(res.get("why_context") or src["why_context"]), 1200)
        clean_body = scrub_text(str(res.get("body") or src["body"]), 4000)
        src_aliases = str(src["search_aliases"]) if "search_aliases" in set(src.keys()) and src["search_aliases"] else ""
        clean_aliases = scrub_text(str(res["search_aliases"]) if "search_aliases" in res else src_aliases, 400)
        if not clean_title or not clean_summary:
            raise ValueError("Supersede replacement requires non-empty title and summary")
        clean_paths = _clean_paths(res.get("paths") or json.loads(src["paths_json"] or "[]"), ctx.root_path)
        clean_syms = _json_list(res.get("symbols") or json.loads(src["symbols_json"] or "[]"))
        clean_tags = _json_list(res.get("tags") or json.loads(src["tags_json"] or "[]"))
        branch_val = normalize_scope_branch(res.get("scope_branch") or src["scope_branch"] or "*", ctx.default_branch)
        ok, reason = gitleaks_clean(
            "\n".join(
                [
                    clean_title,
                    clean_summary,
                    clean_why,
                    clean_body,
                    clean_aliases,
                    branch_val,
                    *clean_paths,
                    *clean_syms,
                    *clean_tags,
                ]
            )
        )
        if not ok:
            raise ValueError(reason)
        base_sha, verified_sha = compute_verified_binding(ctx.root_path, ctx.default_branch, clean_paths, ctx.is_git)
        imp = max(1, min(5, int(res.get("importance") or src["importance"])))
        if sem_model:
            from .semantic import fetch_embedding

            sem_vec = fetch_embedding(f"{clean_title}\n{clean_summary}", sem_cfg, data_dir=data_dir)

    from .semantic import upsert_memory_vector

    with project_lock(data_dir, ctx.project_id):
        now = int(time.time())
        con = open_proj_rw(dbp)
        try:
            con.execute("BEGIN IMMEDIATE;")
            if is_synthetic:
                trow = con.execute(
                    "SELECT * FROM memories WHERE id = ? AND project_id = ? AND status = 'active'",
                    (synthetic_target_id, ctx.project_id),
                ).fetchone()
                if trow is None:
                    con.execute("ROLLBACK;")
                    kind_lbl = "Stale-drift" if is_stale_drift else "Review"
                    raise ValueError(f"{kind_lbl} target memory not found or inactive: {conflict_id}")
                if int(trow["pinned"]) == 1:
                    con.execute("ROLLBACK;")
                    raise ValueError("Target memory is pinned=1; run ag_memory_cli.py unpin/edit in user terminal")
                crow = None
            else:
                crow = con.execute(
                    "SELECT * FROM memories WHERE id = ? AND project_id = ? AND status = 'conflict'",
                    (conflict_id, ctx.project_id),
                ).fetchone()
                if crow is None:
                    con.execute("ROLLBACK;")
                    raise ValueError(f"Open conflict not found: {conflict_id}")
                trow = None
                if target_id:
                    trow = con.execute(
                        "SELECT * FROM memories WHERE id = ? AND project_id = ?",
                        (target_id, ctx.project_id),
                    ).fetchone()
                    if trow is None:
                        con.execute("ROLLBACK;")
                        raise ValueError("Target memory missing")
                    if action in ("relocate_scope", "supersede") and int(trow["pinned"]) == 1:
                        con.execute("ROLLBACK;")
                        raise ValueError("Target memory is pinned=1; run ag_memory_cli.py unpin/edit in user terminal")

            if action == "dismiss":
                if is_synthetic:
                    cur_d = con.execute(
                        "UPDATE memories SET drift_status = 'ok', drifted_since = 0, "
                        "base_sha = COALESCE(?, base_sha), verified_sha = COALESCE(?, verified_sha), "
                        "verified_at = ?, updated_at = ? WHERE id = ? AND pinned = 0",
                        (base_sha, verified_sha, now, now, synthetic_target_id),
                    )
                    if (cur_d.rowcount or 0) == 0:
                        con.execute("ROLLBACK;")
                        raise ValueError(f"Failed to dismiss target: {synthetic_target_id}")
                else:
                    con.execute("UPDATE memories SET status = 'archived', updated_at = ? WHERE id = ?", (now, conflict_id))
                con.execute("COMMIT;")
                log_event(
                    data_dir,
                    "ops",
                    "resolve_conflict",
                    project_id=ctx.project_id,
                    slug=ctx.slug,
                    outcome="dismissed",
                    details={
                        "conflict_id": conflict_id,
                        "is_stale_drift": is_stale_drift,
                        "is_review_item": is_review_item,
                    },
                )
                return {"status": "dismissed", "conflict_id": conflict_id, "target_id": target_id}

            if action == "relocate_scope":
                assert target_id is not None and trow is not None
                core_tok, detail_tok, _fts_tok = _split_tokens(
                    ctx.project_id,
                    str(trow["title"]),
                    str(trow["summary"]),
                    new_paths,
                    new_syms,
                    json.loads(trow["tags_json"] or "[]"),
                    str(trow["body"]),
                    why_context=str(trow["why_context"]),
                    mem_id=target_id,
                    search_aliases=str(trow["search_aliases"] or "") if "search_aliases" in set(trow.keys()) else "",
                )
                cur_r = con.execute(
                    "UPDATE memories SET paths_json = ?, symbols_json = ?, drift_status = 'ok', drifted_since = 0, "
                    "base_sha = COALESCE(?, base_sha), verified_sha = COALESCE(?, verified_sha), "
                    "core_tokens = ?, detail_tokens = ?, fts_tokens = '', verified_at = ?, updated_at = ? "
                    "WHERE id = ? AND pinned = 0",
                    (
                        json.dumps(new_paths, ensure_ascii=False),
                        json.dumps(new_syms, ensure_ascii=False),
                        base_sha,
                        verified_sha,
                        core_tok,
                        detail_tok,
                        now,
                        now,
                        target_id,
                    ),
                )
                if (cur_r.rowcount or 0) == 0:
                    con.execute("ROLLBACK;")
                    raise ValueError(f"Target memory is pinned=1 or missing: {target_id}")
                if not is_synthetic:
                    con.execute("UPDATE memories SET status = 'archived', updated_at = ? WHERE id = ?", (now, conflict_id))
                con.execute("COMMIT;")
                log_event(
                    data_dir,
                    "ops",
                    "resolve_conflict",
                    project_id=ctx.project_id,
                    slug=ctx.slug,
                    outcome="relocated",
                    details={
                        "conflict_id": conflict_id,
                        "target_id": target_id,
                        "is_stale_drift": is_stale_drift,
                        "is_review_item": is_review_item,
                    },
                )
                return {"status": "relocated", "target_id": target_id, "conflict_id": conflict_id}

            # action == "supersede"
            if target_id:
                cur_s = con.execute(
                    "UPDATE memories SET status = 'superseded', updated_at = ? WHERE id = ? AND pinned = 0",
                    (now, target_id),
                )
                if (cur_s.rowcount or 0) == 0:
                    con.execute("ROLLBACK;")
                    raise ValueError(f"Target memory is pinned=1 or missing: {target_id}")
            if not is_synthetic:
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
                core_tok, detail_tok, _fts_tok = _split_tokens(
                    ctx.project_id,
                    clean_title,
                    clean_summary,
                    clean_paths,
                    clean_syms,
                    clean_tags,
                    clean_body,
                    why_context=clean_why,
                    mem_id=reuse_id,
                    search_aliases=clean_aliases,
                )
                con.execute(
                    """
                    UPDATE memories
                    SET layer = ?, kind = ?, status = 'active', drift_status = 'ok', drifted_since = 0,
                        importance = ?, confidence = 0.9,
                        title = ?, summary = ?, why_context = ?, body = ?,
                        paths_json = ?, symbols_json = ?, tags_json = ?, base_sha = ?, verified_sha = ?,
                        supersedes_id = ?, core_tokens = ?, detail_tokens = ?, fts_tokens = '', search_aliases = ?,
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
                        clean_aliases,
                        now,
                        now,
                        reuse_id,
                    ),
                )
                if sem_vec and sem_model:
                    upsert_memory_vector(con, reuse_id, sem_model, c_hash, sem_vec)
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
            core_tok, detail_tok, _fts_tok = _split_tokens(
                ctx.project_id,
                clean_title,
                clean_summary,
                clean_paths,
                clean_syms,
                clean_tags,
                clean_body,
                why_context=clean_why,
                mem_id=new_id,
                search_aliases=clean_aliases,
            )
            con.execute(
                """
                INSERT INTO memories(
                    id, project_id, scope_branch, layer, kind, status, pinned, drift_status, drifted_since,
                    importance, confidence, title, summary, why_context, body,
                    paths_json, symbols_json, tags_json, base_sha, verified_sha,
                    supersedes_id, content_hash, core_tokens, detail_tokens, fts_tokens, search_aliases,
                    created_at, updated_at, verified_at
                ) VALUES (?, ?, ?, ?, ?, 'active', 0, 'ok', 0, ?, 0.9, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?)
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
                    clean_aliases,
                    now,
                    now,
                    now,
                ),
            )
            if sem_vec and sem_model:
                upsert_memory_vector(con, new_id, sem_model, c_hash, sem_vec)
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


def list_open_conflicts_with_slices(
    data_dir: str,
    project_id: str,
    *,
    include_review: bool = False,
) -> list[dict[str, Any]]:
    resolved = resolve_project_for_op(data_dir, project_id=project_id, create=False)
    if resolved is None:
        return []
    ctx, dbp = resolved
    cfg = load_config(data_dir)
    now = int(time.time())
    stale_cutoff = now - int(cfg["drift"]["auto_archive_days"]) * 86400
    pathless_cutoff = now - int(cfg["drift"].get("pathless_review_days", 30)) * 86400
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
                    "kind": "conflict",
                    "code_slices": read_code_slices(ctx.root_path, ps, syms),
                }
            )
        # Surface stale non-pinned L2_SEMANTIC drifted > auto_archive_days for arbitration
        stale_rows = con.execute(
            """
            SELECT * FROM memories
            WHERE project_id = ? AND status = 'active' AND pinned = 0 AND layer = 'L2_SEMANTIC'
              AND drift_status IN ('path_missing', 'symbol_missing')
              AND drifted_since > 0 AND drifted_since < ?
            ORDER BY drifted_since ASC LIMIT 10
            """,
            (project_id, stale_cutoff),
        ).fetchall()
        for r in stale_rows:
            ps = json.loads(r["paths_json"] or "[]")
            syms = json.loads(r["symbols_json"] or "[]")
            out.append(
                {
                    "conflict_id": f"DRIFT-{r['id']}",
                    "target_id": str(r["id"]),
                    "title": f"[stale_drift:{r['drift_status']}] {r['title']}",
                    "summary": str(r["summary"]),
                    "kind": "stale_drift",
                    "drifted_since": int(r["drifted_since"]),
                    "code_slices": read_code_slices(ctx.root_path, ps, syms),
                }
            )
        if include_review:
            review_rows = con.execute(
                """
                SELECT * FROM memories
                WHERE project_id = ? AND status = 'active' AND pinned = 0 AND layer = 'L2_SEMANTIC'
                  AND paths_json = '[]'
                  AND MAX(verified_at, updated_at) < ?
                ORDER BY MAX(verified_at, updated_at) ASC LIMIT 10
                """,
                (project_id, pathless_cutoff),
            ).fetchall()
            for r in review_rows:
                out.append(
                    {
                        "conflict_id": f"REVIEW-{r['id']}",
                        "target_id": str(r["id"]),
                        "title": f"[pathless_review] {r['title']}",
                        "summary": str(r["summary"]),
                        "kind": "pathless_review",
                        "last_verified_at": max(int(r["verified_at"] or 0), int(r["updated_at"] or 0)),
                        "code_slices": "",
                    }
                )
            fm_rows = con.execute(
                """
                SELECT * FROM memories
                WHERE project_id = ? AND status = 'active' AND pinned = 0 AND layer = 'L2_SEMANTIC'
                  AND drift_status = 'file_modified'
                  AND MAX(verified_at, updated_at) < ?
                ORDER BY MAX(verified_at, updated_at) ASC LIMIT 10
                """,
                (project_id, pathless_cutoff),
            ).fetchall()
            for r in fm_rows:
                ps = json.loads(r["paths_json"] or "[]")
                syms = json.loads(r["symbols_json"] or "[]")
                out.append(
                    {
                        "conflict_id": f"DRIFT-{r['id']}",
                        "target_id": str(r["id"]),
                        "title": f"[file_modified_review] {r['title']}",
                        "summary": str(r["summary"]),
                        "kind": "file_modified_review",
                        "last_verified_at": max(int(r["verified_at"] or 0), int(r["updated_at"] or 0)),
                        "code_slices": read_code_slices(ctx.root_path, ps, syms),
                    }
                )
    finally:
        con.close()
    return out


def audit_project_memories(
    data_dir: str,
    workspace_path: str | None = None,
    project_id: str | None = None,
) -> dict[str, Any]:
    """Read-only quality, drift, pathless-aging, and near-duplicate audit for one or all projects."""
    from .dedup import find_near_duplicates_in_project

    cfg = load_config(data_dir)
    dcfg = cfg.get("drift") or {}
    sem_cfg = cfg.get("recall", {}).get("semantic") or {}
    now = int(time.time())
    pathless_cutoff = now - int(dcfg.get("pathless_review_days", 30)) * 86400

    target_pids: list[tuple[str, str, str]] = []
    if workspace_path or project_id:
        resolved = resolve_project_for_op(data_dir, workspace_path=workspace_path, project_id=project_id, create=False)
        if resolved is None:
            return {"initialized": True, "projects": []}
        ctx, dbp = resolved
        target_pids.append((ctx.project_id, ctx.slug, dbp))
    else:
        reg = open_registry_ro(data_dir)
        if reg is None:
            return {"initialized": False, "projects": []}
        try:
            for pr in reg.execute("SELECT project_id, slug FROM projects ORDER BY last_seen_at DESC LIMIT 25").fetchall():
                pid = str(pr["project_id"])
                dbp = find_project_db_by_id(data_dir, pid) or ""
                target_pids.append((pid, str(pr["slug"]), dbp))
        finally:
            reg.close()

    projects_audit: list[dict[str, Any]] = []
    for pid, slug, dbp in target_pids:
        if not dbp or not os.path.exists(dbp):
            continue
        con = open_proj_ro(dbp)
        if con is None:
            continue
        try:
            agg = con.execute(
                """
                SELECT
                  COUNT(*) AS active_total,
                  SUM(CASE WHEN layer = 'L1_EPISODIC' THEN 1 ELSE 0 END) AS l1_cnt,
                  SUM(CASE WHEN layer = 'L2_SEMANTIC' THEN 1 ELSE 0 END) AS l2_cnt,
                  SUM(CASE WHEN pinned = 1 THEN 1 ELSE 0 END) AS pin_cnt,
                  SUM(CASE WHEN length(trim(body)) = 0 THEN 1 ELSE 0 END) AS empty_body_cnt,
                  SUM(CASE WHEN paths_json = '[]' THEN 1 ELSE 0 END) AS pathless_cnt,
                  SUM(CASE WHEN drift_status IN ('path_missing', 'symbol_missing') THEN 1 ELSE 0 END) AS drifted_cnt,
                  SUM(CASE WHEN drift_status = 'file_modified' THEN 1 ELSE 0 END) AS file_modified_cnt,
                  SUM(CASE WHEN drift_status IN ('path_missing', 'symbol_missing') AND drifted_since = 0 THEN 1 ELSE 0 END) AS drifted_zero_cnt
                FROM memories WHERE project_id = ? AND status = 'active'
                """,
                (pid,),
            ).fetchone()
            pending_wal = int(
                con.execute(
                    "SELECT COUNT(*) FROM wal_events WHERE project_id = ? AND processed_state = 'pending'",
                    (pid,),
                ).fetchone()[0]
            )
            vec_cnt = int(con.execute("SELECT COUNT(*) FROM memory_vectors").fetchone()[0])

            active_drift = [
                {
                    "id": str(r["id"]),
                    "layer": str(r["layer"]),
                    "kind": str(r["kind"]),
                    "drift_status": str(r["drift_status"]),
                    "drifted_since": int(r["drifted_since"] or 0),
                    "drift_age_days": round(max(0.0, (now - int(r["drifted_since"])) / 86400.0), 1)
                    if int(r["drifted_since"] or 0) > 0
                    else 0.0,
                    "title": str(r["title"]),
                }
                for r in con.execute(
                    """
                    SELECT id, layer, kind, drift_status, drifted_since, title
                    FROM memories
                    WHERE project_id = ? AND status = 'active' AND drift_status IN ('path_missing', 'symbol_missing')
                    ORDER BY drifted_since ASC, updated_at ASC LIMIT 20
                    """,
                    (pid,),
                ).fetchall()
            ]
            pathless_review = [
                {
                    "conflict_id": f"REVIEW-{r['id']}",
                    "target_id": str(r["id"]),
                    "kind": str(r["kind"]),
                    "title": str(r["title"]),
                    "last_verified_at": max(int(r["verified_at"] or 0), int(r["updated_at"] or 0)),
                    "age_days": round(
                        max(0.0, (now - max(int(r["verified_at"] or 0), int(r["updated_at"] or 0))) / 86400.0), 1
                    ),
                }
                for r in con.execute(
                    """
                    SELECT id, kind, title, verified_at, updated_at
                    FROM memories
                    WHERE project_id = ? AND status = 'active' AND pinned = 0 AND layer = 'L2_SEMANTIC'
                      AND paths_json = '[]' AND MAX(verified_at, updated_at) < ?
                    ORDER BY MAX(verified_at, updated_at) ASC LIMIT 20
                    """,
                    (pid, pathless_cutoff),
                ).fetchall()
            ]
            file_modified_review = [
                {
                    "conflict_id": f"DRIFT-{r['id']}",
                    "target_id": str(r["id"]),
                    "kind": str(r["kind"]),
                    "layer": str(r["layer"]),
                    "title": str(r["title"]),
                    "paths": json.loads(r["paths_json"] or "[]"),
                    "last_verified_at": max(int(r["verified_at"] or 0), int(r["updated_at"] or 0)),
                }
                for r in con.execute(
                    """
                    SELECT id, kind, layer, title, paths_json, verified_at, updated_at
                    FROM memories
                    WHERE project_id = ? AND status = 'active' AND pinned = 0
                      AND drift_status = 'file_modified'
                    ORDER BY MAX(verified_at, updated_at) ASC LIMIT 20
                    """,
                    (pid,),
                ).fetchall()
            ]
            near_dups = find_near_duplicates_in_project(con, pid, limit=20)
        finally:
            con.close()

        conflicts_all = list_open_conflicts_with_slices(data_dir, pid, include_review=False)
        explicit_conflicts = [c for c in conflicts_all if c.get("kind") == "conflict"]
        stale_drift = [c for c in conflicts_all if c.get("kind") == "stale_drift"]

        projects_audit.append(
            {
                "project_id": pid,
                "slug": slug,
                "summary": {
                    "active_memories": int(agg["active_total"] or 0) if agg else 0,
                    "l1_count": int(agg["l1_cnt"] or 0) if agg else 0,
                    "l2_count": int(agg["l2_cnt"] or 0) if agg else 0,
                    "pinned_count": int(agg["pin_cnt"] or 0) if agg else 0,
                    "empty_body_count": int(agg["empty_body_cnt"] or 0) if agg else 0,
                    "pathless_count": int(agg["pathless_cnt"] or 0) if agg else 0,
                    "drifted_count": int(agg["drifted_cnt"] or 0) if agg else 0,
                    "file_modified_count": int(agg["file_modified_cnt"] or 0) if agg else 0,
                    "drifted_since_zero_count": int(agg["drifted_zero_cnt"] or 0) if agg else 0,
                    "open_conflicts_count": len(explicit_conflicts),
                    "stale_drift_count": len(stale_drift),
                    "pathless_review_count": len(pathless_review),
                    "near_duplicate_pairs_count": len(near_dups),
                    "pending_wal_count": pending_wal,
                    "semantic_enabled": bool(sem_cfg.get("enabled", False)),
                    "vector_count": vec_cnt,
                },
                "conflicts": explicit_conflicts,
                "stale_drift": stale_drift,
                "active_drift": active_drift,
                "file_modified_review": file_modified_review,
                "pathless_review": pathless_review,
                "near_duplicates": near_dups,
            }
        )

    out_audit: dict[str, Any] = {"initialized": True, "projects": projects_audit}
    if len(projects_audit) == 1 and (workspace_path or project_id):
        out_audit["project_id"] = projects_audit[0]["project_id"]
    return out_audit


def gc_prune(data_dir: str, project_id: str | None = None) -> dict[str, Any]:
    """Reclaim/heal leases, archive stale L1 & drifted L1, prune old WAL/committed_leases/logs, and optimize FTS5."""
    cfg = load_config(data_dir)
    ret = cfg["retention"]
    l1_days = int(ret["l1_archive_days"])
    wal_days = int(ret["wal_prune_days"])
    log_days = int(ret["log_prune_days"])
    seen_days = int(ret["session_seen_days"])
    drift_days = int(cfg["drift"]["auto_archive_days"])
    now = int(time.time())

    reclaimed = reclaim_expired_leases(None, data_dir, now)

    reg = open_registry_rw(data_dir)
    try:
        reg.execute("BEGIN IMMEDIATE;")
        reg.execute("DELETE FROM session_seen WHERE updated_at < ?", (now - seen_days * 86400,))
        reg.execute("DELETE FROM gc_leases WHERE expires_at < ?", (now - 7 * 86400,))
        reg.execute("COMMIT;")
        if project_id:
            chk_p = reg.execute("SELECT 1 FROM projects WHERE project_id = ?", (project_id,)).fetchone()
            if chk_p is None:
                raise ValueError(f"Unknown project_id: {project_id}")
            pids = [project_id]
        else:
            pids = [str(r["project_id"]) for r in reg.execute("SELECT project_id FROM projects").fetchall()]
    finally:
        reg.close()

    total_wal_pruned = 0
    total_l1_archived = 0
    total_drift_archived = 0
    total_drifted_since_healed = 0
    total_leases_pruned = 0
    total_memories_pruned = 0
    for pid in pids:
        dbp = find_project_db_by_id(data_dir, pid)
        if not dbp or not os.path.exists(dbp):
            continue
        with project_lock(data_dir, pid):
            con = open_proj_rw(dbp)
            try:
                con.execute("BEGIN IMMEDIATE;")
                # Self-heal any legacy drifted rows with drifted_since = 0 so aging starts cleanly
                cur_heal = con.execute(
                    """
                    UPDATE memories SET drifted_since = ?
                    WHERE project_id = ? AND status = 'active' AND pinned = 0
                      AND drift_status IN ('path_missing', 'symbol_missing')
                      AND drifted_since = 0
                    """,
                    (now, pid),
                )
                total_drifted_since_healed += cur_heal.rowcount or 0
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
                cur_d = con.execute(
                    """
                    UPDATE memories SET status = 'archived', updated_at = ?
                    WHERE project_id = ? AND status = 'active' AND pinned = 0
                      AND layer = 'L1_EPISODIC'
                      AND drift_status IN ('path_missing', 'symbol_missing')
                      AND drifted_since > 0 AND drifted_since < ?
                    """,
                    (now, pid, now - drift_days * 86400),
                )
                total_drift_archived += cur_d.rowcount or 0
                cur2 = con.execute(
                    "DELETE FROM wal_events WHERE project_id = ? "
                    "AND processed_state IN ('distilled', 'discarded') AND created_at < ?",
                    (pid, now - wal_days * 86400),
                )
                total_wal_pruned += cur2.rowcount or 0
                cur3 = con.execute(
                    "DELETE FROM committed_leases WHERE committed_at < ?",
                    (now - 14 * 86400,),
                )
                total_leases_pruned += cur3.rowcount or 0
                cur4 = con.execute(
                    """
                    DELETE FROM memories
                    WHERE project_id = ? AND pinned = 0
                      AND status IN ('archived', 'superseded')
                      AND updated_at < ?
                      AND id NOT IN (SELECT supersedes_id FROM memories WHERE supersedes_id IS NOT NULL)
                    """,
                    (pid, now - wal_days * 86400),
                )
                total_memories_pruned += cur4.rowcount or 0
                con.execute("COMMIT;")

                # Run FTS optimization, integrity checks, vacuum & checkpoint OUTSIDE BEGIN IMMEDIATE
                con.execute("INSERT INTO memories_fts(memories_fts) VALUES('optimize');")
                con.execute("INSERT INTO memories_fts(memories_fts, rank) VALUES('integrity-check', 1);")
                con.execute("INSERT INTO wal_staging_fts(wal_staging_fts, rank) VALUES('integrity-check', 1);")
                con.execute("PRAGMA incremental_vacuum(50);")
                con.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            finally:
                con.close()

    if project_id is None:
        from .db import GLOBAL_PROJECT_ID, global_db_path, open_global_rw

        gdbp = global_db_path(data_dir)
        if os.path.exists(gdbp):
            with project_lock(data_dir, GLOBAL_PROJECT_ID):
                gcon = open_global_rw(data_dir)
                try:
                    gcon.execute("BEGIN IMMEDIATE;")
                    cur_gl1 = gcon.execute(
                        """
                        UPDATE memories SET status = 'archived', updated_at = ?
                        WHERE project_id = ? AND status = 'active' AND pinned = 0
                          AND layer = 'L1_EPISODIC' AND updated_at < ?
                          AND id NOT IN (SELECT memory_id FROM memory_hits WHERE hit_count > 0)
                        """,
                        (now, GLOBAL_PROJECT_ID, now - l1_days * 86400),
                    )
                    total_l1_archived += cur_gl1.rowcount or 0
                    cur_gmem = gcon.execute(
                        """
                        DELETE FROM memories
                        WHERE project_id = ? AND pinned = 0
                          AND status IN ('archived', 'superseded')
                          AND updated_at < ?
                          AND id NOT IN (SELECT supersedes_id FROM memories WHERE supersedes_id IS NOT NULL)
                        """,
                        (GLOBAL_PROJECT_ID, now - wal_days * 86400),
                    )
                    total_memories_pruned += cur_gmem.rowcount or 0
                    gcon.execute("COMMIT;")
                    gcon.execute("INSERT INTO memories_fts(memories_fts) VALUES('optimize');")
                    gcon.execute("INSERT INTO memories_fts(memories_fts, rank) VALUES('integrity-check', 1);")
                    has_stg_fts = gcon.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='wal_staging_fts'"
                    ).fetchone()
                    if has_stg_fts is not None:
                        gcon.execute("INSERT INTO wal_staging_fts(wal_staging_fts, rank) VALUES('integrity-check', 1);")
                    gcon.execute("PRAGMA incremental_vacuum(50);")
                    gcon.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                finally:
                    gcon.close()

    locks_pruned = 0
    locks_dir = os.path.join(data_dir, "locks")
    if os.path.isdir(locks_dir):
        from .telemetry import _evict_log_file

        lock_cutoff = now - seen_days * 86400
        try:
            for lname in sorted(os.listdir(locks_dir)):
                if not (lname.startswith("qhash_") or (lname.startswith("adopt_") and lname.endswith(".json"))):
                    continue
                lpath = os.path.join(locks_dir, lname)
                try:
                    if os.path.isfile(lpath) and os.path.getmtime(lpath) < lock_cutoff:
                        ok_ev, _w_ev = _evict_log_file(data_dir, locks_dir, lpath, lname)
                        if ok_ev:
                            locks_pruned += 1
                except OSError:
                    continue
        except OSError:
            pass

    log_res = prune_old_logs(data_dir, retain_days=log_days)
    out: dict[str, Any] = {
        "status": "ok",
        "reclaimed_leases": reclaimed,
        "projects_pruned": len(pids),
        "drifted_since_healed": total_drifted_since_healed,
        "l1_archived": total_l1_archived,
        "drift_l1_archived": total_drift_archived,
        "wal_pruned": total_wal_pruned,
        "committed_leases_pruned": total_leases_pruned,
        "archived_memories_pruned": total_memories_pruned,
        "locks_pruned": locks_pruned,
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
            "drifted_since_healed": total_drifted_since_healed,
            "l1_archived": total_l1_archived,
            "drift_l1_archived": total_drift_archived,
            "wal_pruned": total_wal_pruned,
            "committed_leases_pruned": total_leases_pruned,
            "archived_memories_pruned": total_memories_pruned,
            "logs_pruned": log_res["pruned"],
        },
    )
    return out
