#!/usr/bin/env python3
"""Human-terminal administration CLI for ag-memory (status, stats, logs, sweep, gc-batch, pin, export/import, doctor, config, migrate)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

_PLUGIN_DIR = Path(__file__).resolve().parent.parent
_LIB_DIR = str(_PLUGIN_DIR / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from ag_memory import SCHEMA_VERSION, __version__
from ag_memory.config import (
    config_path,
    ensure_dir_secure,
    ensure_fallback_path,
    load_config,
    reset_config,
    set_config_value,
    write_file_atomic_secure,
)

ensure_fallback_path()
from ag_memory.db import (
    GLOBAL_PROJECT_ID,
    ensure_data_layout,
    find_project_db_by_id,
    get_data_dir,
    global_db_path,
    open_global_ro,
    open_proj_ro,
    open_registry_ro,
)
from ag_memory.memory_crud import export_memories, get_memories_and_wal, import_memories
from ag_memory.migrations import migrate_all, rollback_from_backup
from ag_memory.ops import (
    archive_memory,
    audit_project_memories,
    commit_batch,
    gc_prune,
    get_status,
    list_open_conflicts_with_slices,
    list_pin_proposals,
    prepare_batch,
    record_memory,
    reindex_fts,
    reindex_project_vectors,
    resolve_conflict,
    resolve_project_for_op,
    review_pin_proposal,
    set_pin_state,
    tier0_sweep,
    try_acquire_sweep_lock,
)
from ag_memory.recall import (
    search_global_memories,
    search_memories,
    search_recent_staging,
)
from ag_memory.semantic import fetch_embedding
from ag_memory.telemetry import collect_stats, query_logs


def _cmd_status(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    print(json.dumps(get_status(data_dir, workspace_path=args.workspace), ensure_ascii=False, indent=2))
    return 0


def _cmd_stats(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    data = collect_stats(data_dir, workspace_path=args.workspace, days=args.days)
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0
    if not data.get("initialized"):
        print("ag-memory 尚未初始化。")
        return 0
    print(f"=== ag-memory 使用统计（近 {data['days']} 天，生成于 {data.get('generated_at', '')}）===")
    for p in data.get("projects", []):
        wal = p.get("wal_counts", {})
        hits = p.get("memory_hits", {})
        drift = p.get("drift_breakdown", {})
        print(
            f"\n[项目] {p['slug']} ({p['project_id']}) | DB={p['db_size_bytes'] // 1024}KB | "
            f"活跃记忆={p['active_memories']} (pinned={p['pinned_memories']}, conflict={p['open_conflicts']})"
        )
        print(f"  漂移分布: {drift}")
        print(f"  WAL 状态: {wal} | 最老待处理={p.get('oldest_pending_age_hours', 0)}h")
        print(
            f"  召回漏斗(全历史): 展示={hits.get('total_surfaced', 0)} / recall命中={hits.get('recall_hit_count', 0)} / "
            f"search命中={hits.get('search_hit_count', 0)} / get总计={hits.get('total_get_hits', 0)} "
            f"(校准采纳率={round(float(hits.get('adoption_rate', 0)) * 100, 1)}%)"
        )
    leases = data.get("gc_leases", {})
    print(
        f"\n[GC 租约] 批次={leases.get('total_batches', 0)} (提交={leases.get('committed', 0)}, "
        f"中止={leases.get('aborted', 0)}, 活跃={leases.get('active', 0)}) | "
        f"蒸馏WAL={leases.get('total_wal_distilled', 0)} | 平均耗时={leases.get('avg_batch_sec', 0)}s"
    )
    sess = data.get("session_seen", {})
    print(
        f"[会话召回] 总会话={sess.get('total_sessions', 0)} | 隔离={sess.get('isolated_sessions', 0)} | "
        f"触发召回={sess.get('surfaced_sessions', 0)}"
    )
    tel = data.get("telemetry", {})
    rec = tel.get("pre_invocation_recall", {})
    lf = tel.get("log_files", {})
    print(
        f"[遥测日志] 事件数={tel.get('events_in_window', 0)} | warn={tel.get('warn_count', 0)} | "
        f"error={tel.get('error_count', 0)} | 日志={lf.get('count', 0)}个/{lf.get('total_bytes', 0) // 1024}KB"
    )
    print(f"  PreInvocation 召回率: {rec.get('surfaced', 0)}/{rec.get('total', 0)} ({round(float(rec.get('rate', 0)) * 100, 1)}%)")
    if tel.get("noise_savings"):
        print(f"  WAL 降噪节省: {tel['noise_savings']}")
    if tel.get("hook_latency"):
        print("  Hook 延迟:")
        for comp, perf in tel["hook_latency"].items():
            print(f"    {comp}: n={perf['count']}, p50={perf['p50_ms']}ms, p95={perf['p95_ms']}ms")
    hb = data.get("gc_heartbeat") or {}
    if hb:
        print(
            f"[GC 心跳] 最近={hb.get('checked_iso', '-')} | 待处理项目={hb.get('pending_projects', 0)} | "
            f"备份状态={hb.get('backup_status', '-')}"
        )
    return 0


def _cmd_logs(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    res = query_logs(
        data_dir,
        days=args.days,
        level=args.level,
        component=args.component,
        project_id=args.project,
        limit=args.tail,
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if not res["events"]:
        print(f"（近 {res['days']} 天无匹配日志）")
        return 0
    for ev in res["events"]:
        ts_iso = ev.get("ts_iso", "")
        lvl = str(ev.get("level", "info")).upper()
        comp = ev.get("component", "")
        ename = ev.get("event", "")
        out = ev.get("outcome", "")
        dur = f" {ev['duration_ms']}ms" if "duration_ms" in ev else ""
        proj = f" proj={ev['slug'] or ev['project_id']}" if (ev.get("slug") or ev.get("project_id")) else ""
        det = f" {json.dumps(ev['details'], ensure_ascii=False, separators=(',', ':'))}" if ev.get("details") else ""
        err = f" ERR={ev['error']}" if ev.get("error") else ""
        print(f"{ts_iso} [{lvl:<5}] {comp} {ename} ({out}){dur}{proj}{det}{err}")
    return 0


def _cmd_sweep(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    if args.force:
        res = tier0_sweep(data_dir, args.workspace, force=True)
    else:
        resolved = resolve_project_for_op(data_dir, workspace_path=args.workspace, create=False)
        if resolved is None:
            res = {"status": "skipped", "reason": "unrecognized_workspace"}
        else:
            ctx, _dbp = resolved
            with try_acquire_sweep_lock(data_dir, ctx.project_id) as got:
                if not got:
                    res = {"status": "skipped", "reason": "sweep_locked", "project_id": ctx.project_id}
                else:
                    res = tier0_sweep(data_dir, args.workspace, force=False)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def _cmd_gc_batch(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    if args.gc_action == "prepare":
        res = prepare_batch(
            data_dir,
            workspace_path=args.workspace,
            model_tier=args.model_tier,
            limit=args.limit,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if args.gc_action == "commit":
        if args.payload_file == "-":
            raw = sys.stdin.read()
        else:
            with open(args.payload_file, "r", encoding="utf-8") as fh:
                raw = fh.read()
        payload = json.loads(raw) if raw.strip() else {}
        if not isinstance(payload, dict):
            raise ValueError("payload JSON must be an object with upserts/archive_ids")
        res = commit_batch(
            data_dir,
            lease_id=args.lease_id,
            upserts=payload.get("upserts"),
            archive_ids=payload.get("archive_ids"),
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    return 1


def _cmd_inspect(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    if getattr(args, "global_scope", False):
        con = open_global_ro(data_dir)
        pid = GLOBAL_PROJECT_ID
    else:
        res = resolve_project_for_op(data_dir, workspace_path=args.workspace, create=False)
        if res is None:
            print("Project not recognized", file=sys.stderr)
            return 1
        ctx, dbp = res
        pid = ctx.project_id
        con = open_proj_ro(dbp)
    if con is None:
        print(f"No memory DB yet for {pid}")
        return 0
    try:
        cols = {str(r[1]) for r in con.execute("PRAGMA table_info(memory_hits)").fetchall()}
        surf_expr = "coalesce(h.surfaced_count, 0) AS surfaced_count" if "surfaced_count" in cols else "0 AS surfaced_count"
        rows = con.execute(
            f"""
            SELECT m.id, m.kind, m.layer, m.status, m.pinned, m.drift_status, m.scope_branch,
                   m.title, m.summary, m.updated_at, coalesce(h.hit_count, 0) AS hits, {surf_expr}
            FROM memories m
            LEFT JOIN memory_hits h ON h.memory_id = m.id
            WHERE m.project_id = ?
            ORDER BY m.pinned DESC, m.updated_at DESC
            LIMIT 50
            """,
            (pid,),
        ).fetchall()
        print(json.dumps([dict(r) for r in rows], ensure_ascii=False, indent=2))
    finally:
        con.close()
    return 0


def _cmd_pin(args: argparse.Namespace, pinned_val: int) -> int:
    data_dir = get_data_dir(args.data_dir)
    scope = "global" if getattr(args, "global_scope", False) else "project"
    try:
        res = set_pin_state(data_dir, args.workspace, args.memory_id, bool(pinned_val), scope=scope)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(f"OK: {res['id']} pinned={1 if res['pinned'] else 0}")
    return 0


def _cmd_add_pin(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    created = record_memory(
        data_dir=data_dir,
        workspace_path=args.workspace,
        kind=args.kind,
        title=args.title,
        summary=args.summary,
        why_context=args.why,
        body=getattr(args, "body", "") or "",
        paths=args.paths or [],
        symbols=args.symbols or [],
        tags=getattr(args, "tags", None) or [],
        layer=getattr(args, "layer", "L2_SEMANTIC") or "L2_SEMANTIC",
        importance=5,
        scope_branch="*",
    )
    if created.get("status") == "conflict":
        print(json.dumps(created, ensure_ascii=False, indent=2))
        print("Error: record conflicted with an existing rule; resolve conflict before pinning", file=sys.stderr)
        return 1
    pin_res = set_pin_state(data_dir, args.workspace, str(created["id"]), True)
    created["pinned"] = 1 if pin_res.get("pinned") else 0
    print(json.dumps(created, ensure_ascii=False, indent=2))
    return 0


def _cmd_archive(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    scope = "global" if getattr(args, "global_scope", False) else "project"
    try:
        res = archive_memory(data_dir, workspace_path=args.workspace, mem_id=args.memory_id, scope=scope)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def _cmd_record(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    scope = "global" if getattr(args, "global_scope", False) else "project"
    res = record_memory(
        data_dir=data_dir,
        workspace_path=args.workspace,
        scope=scope,
        kind=args.kind,
        title=args.title,
        summary=args.summary,
        why_context=args.why,
        body=args.body or "",
        search_aliases=getattr(args, "search_aliases", "") or "",
        paths=args.paths or [],
        symbols=args.symbols or [],
        tags=args.tags or [],
        layer=args.layer,
        importance=args.importance,
        supersedes_id=args.supersedes_id,
        scope_branch=args.scope_branch,
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def _cmd_gc_prune(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    res = gc_prune(data_dir, project_id=args.project_id)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def _cmd_resolve_conflict(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    resolution = None
    if args.resolution_json:
        resolution = json.loads(args.resolution_json)
    res = resolve_conflict(
        data_dir,
        workspace_path=args.workspace,
        conflict_id=args.conflict_id,
        action=args.action,
        resolution=resolution,
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def _cmd_reindex(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    res = reindex_fts(data_dir, workspace_path=args.workspace)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def _cmd_reindex_vectors(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    res = reindex_project_vectors(data_dir, workspace_path=args.workspace, limit=args.limit)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def _format_memories_md(slug: str, project_id: str, rows: list[dict[str, Any]]) -> str:
    lines = [f"# Project Memory Snapshot: {slug} ({project_id})", ""]
    for r in rows:
        dt = time.strftime("%Y-%m-%d %H:%M", time.localtime(int(r.get("updated_at") or 0)))
        pin_tag = " [PINNED]" if int(r.get("pinned") or 0) == 1 else ""
        lines.append(f"## [{r.get('id', '')}]{pin_tag} ({r.get('kind', '')} | {r.get('scope_branch', '*')} | {dt}) {r.get('title', '')}")
        lines.append(f"- Summary: {r.get('summary', '')}")
        if r.get("why_context"):
            lines.append(f"- Why: {r['why_context']}")
        lines.append("")
    return "\n".join(lines)


def _cmd_export_md(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    res = export_memories(data_dir, workspace_path=args.workspace, fmt="md")
    print(res if isinstance(res, str) else "")
    return 0


def _evict_backup_dir(parent: str, old: str) -> str | None:
    bname = os.path.basename(old)
    candidates: list[list[str]] = []
    safe_trash = shutil.which("safe-trash") or os.path.expanduser("~/.local/bin/safe-trash")
    if safe_trash and os.path.isfile(safe_trash) and os.access(safe_trash, os.X_OK):
        candidates.append([safe_trash, old])
    if os.path.isfile("/usr/bin/trash") and os.access("/usr/bin/trash", os.X_OK):
        candidates.append(["/usr/bin/trash", old])
    gio = shutil.which("gio")
    if gio:
        candidates.append([gio, "trash", old])
    trash_put = shutil.which("trash-put")
    if trash_put:
        candidates.append([trash_put, old])
    for cmd in candidates:
        try:
            proc = subprocess.run(cmd, text=True, capture_output=True, check=False)
            if proc.returncode == 0:
                return None
        except OSError:
            continue
    exp_dir = ensure_dir_secure(os.path.join(parent, ".expired"), 0o700)
    try:
        os.replace(old, os.path.join(exp_dir, f"{bname}-{int(time.time())}"))
        return f"{bname}: quarantined_to_expired"
    except OSError as exc:
        return f"{bname}: evict_failed ({exc})"


def _backup_sqlite_file(src_path: str, dst_path: str) -> None:
    scon: sqlite3.Connection | None = None
    dcon: sqlite3.Connection | None = None
    try:
        scon = sqlite3.connect(src_path, timeout=2.5)
        dcon = sqlite3.connect(dst_path, timeout=2.5)
        scon.backup(dcon)
        if os.path.exists(dst_path):
            os.chmod(dst_path, 0o600)
    finally:
        if dcon is not None:
            dcon.close()
        if scon is not None:
            scon.close()


def _cmd_backup(args: argparse.Namespace) -> int:
    data_dir = ensure_data_layout(get_data_dir(args.data_dir))
    retain_count = int(load_config(data_dir)["gc"]["backup_retain_count"])
    parent = ensure_dir_secure(os.path.join(data_dir, "backups"), 0o700)
    ts = f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
    tmp_dir = ensure_dir_secure(os.path.join(parent, f".tmp-{ts}"), 0o700)
    bdir = os.path.join(parent, ts)
    try:
        reg_src = os.path.join(data_dir, "registry.db")
        if os.path.exists(reg_src):
            _backup_sqlite_file(reg_src, os.path.join(tmp_dir, "registry.db"))
        glob_src = global_db_path(data_dir)
        if os.path.exists(glob_src):
            _backup_sqlite_file(glob_src, os.path.join(tmp_dir, "global.db"))
        if os.path.exists(reg_src):
            reg = open_registry_ro(data_dir, raise_on_busy=True)
            if reg is None:
                raise sqlite3.OperationalError("registry.db is busy; aborting backup")
            try:
                pids = [str(row["project_id"]) for row in reg.execute("SELECT project_id FROM projects").fetchall()]
            finally:
                reg.close()
            for pid in pids:
                dbp = find_project_db_by_id(data_dir, pid)
                if dbp and os.path.exists(dbp):
                    _backup_sqlite_file(dbp, os.path.join(tmp_dir, os.path.basename(dbp)))
        os.replace(tmp_dir, bdir)
    except BaseException:
        if os.path.isdir(tmp_dir):
            _evict_backup_dir(parent, tmp_dir)
        raise

    def _is_regular_backup(n: str) -> bool:
        return (
            not n.startswith(".")
            and not n.startswith("plugin-")
            and not n.startswith("pre-migrate-")
            and os.path.isdir(os.path.join(parent, n))
        )

    entries = sorted([os.path.join(parent, n) for n in os.listdir(parent) if _is_regular_backup(n)], reverse=True)
    trash_warnings: list[str] = []
    for old in entries[retain_count:]:
        w = _evict_backup_dir(parent, old)
        if w:
            trash_warnings.append(w)
    remaining = [n for n in os.listdir(parent) if _is_regular_backup(n)]
    out: dict[str, object] = {"backup_dir": bdir, "retained_snapshots": len(remaining)}
    if trash_warnings:
        out["trash_warnings"] = trash_warnings
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def _cmd_config(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    if args.config_action == "show":
        cfg = load_config(data_dir)
        print(json.dumps({"config_path": config_path(data_dir), "config": cfg}, ensure_ascii=False, indent=2))
        return 0
    if args.config_action == "set":
        cfg = set_config_value(data_dir, args.key, args.value)
        print(json.dumps({"status": "ok", "key": args.key, "config": cfg}, ensure_ascii=False, indent=2))
        return 0
    if args.config_action == "reset":
        cfg = reset_config(data_dir)
        print(json.dumps({"status": "ok", "reset": True, "config": cfg}, ensure_ascii=False, indent=2))
        return 0
    return 1


def _cmd_search(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    rcfg = load_config(data_dir)["recall"]
    if getattr(args, "global_scope", False):
        gres = search_global_memories(
            data_dir,
            query=args.query or "",
            kinds=args.kinds or None,
            layer=args.layer,
            since_days=args.since_days,
            sort_by=args.sort_by,
            limit=args.limit,
            dampen_min_surfaced=int(rcfg["dampen_min_surfaced"]),
            dampen_factor=float(rcfg["dampen_factor"]),
            dampen_decay_base=float(rcfg.get("dampen_decay_base", rcfg["dampen_factor"])),
            extra_stop_words=list(rcfg.get("extra_stop_words") or []),
            semantic_config=rcfg.get("semantic"),
        )
        print(json.dumps({"project_id": GLOBAL_PROJECT_ID, "scope": "global", "slug": "global", "branch": "*", "results": gres, "staging_recent": []}, ensure_ascii=False, indent=2))
        return 0
    resolved = resolve_project_for_op(data_dir, workspace_path=args.workspace, create=False)
    if resolved is None:
        print(json.dumps({"project_id": None, "results": [], "staging_recent": []}, ensure_ascii=False, indent=2))
        return 0
    ctx, dbp = resolved
    con = open_proj_ro(dbp)
    if con is None:
        print(json.dumps({"project_id": ctx.project_id, "results": [], "staging_recent": []}, ensure_ascii=False, indent=2))
        return 0
    try:
        res = search_memories(
            con,
            ctx.project_id,
            cur_branch=ctx.branch,
            default_branch=ctx.default_branch,
            query=args.query or "",
            paths=args.paths or None,
            kinds=args.kinds or None,
            layer=args.layer,
            since_days=args.since_days,
            sort_by=args.sort_by,
            include_cross_branch=bool(args.include_cross_branch),
            limit=args.limit,
            strict_paths=True,
            dampen_min_surfaced=int(rcfg["dampen_min_surfaced"]),
            dampen_factor=float(rcfg["dampen_factor"]),
            dampen_decay_base=float(rcfg.get("dampen_decay_base", rcfg["dampen_factor"])),
            extra_stop_words=list(rcfg.get("extra_stop_words") or []),
            semantic_config=rcfg.get("semantic"),
            data_dir=data_dir,
        )
        stg = search_recent_staging(
            con,
            ctx.project_id,
            ctx.branch,
            query=args.query or "",
            paths=args.paths or None,
            limit=2,
            extra_stop_words=list(rcfg.get("extra_stop_words") or []),
            default_branch=ctx.default_branch,
        )
    finally:
        con.close()
    print(json.dumps({"project_id": ctx.project_id, "slug": ctx.slug, "branch": ctx.branch, "results": res, "staging_recent": stg}, ensure_ascii=False, indent=2))
    return 0


def _cmd_get(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    scope = "global" if getattr(args, "global_scope", False) else None
    res = get_memories_and_wal(data_dir, ids=args.ids, workspace_path=args.workspace, scope=scope)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def _cmd_rollback(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    res = rollback_from_backup(data_dir, args.backup)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def _cmd_review_pins(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    scope = "global" if getattr(args, "global_scope", False) else "project"
    if args.approve:
        res = review_pin_proposal(data_dir, args.approve, True, workspace_path=args.workspace, scope=scope)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if args.reject:
        res = review_pin_proposal(data_dir, args.reject, False, workspace_path=args.workspace, scope=scope)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    props = list_pin_proposals(data_dir, workspace_path=args.workspace, scope=scope)
    print(json.dumps({"scope": scope, "proposals": props}, ensure_ascii=False, indent=2))
    return 0


def _cmd_semantic_setup(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    provider = str(args.provider).strip().lower()
    model = str(args.model).strip()
    endpoint = str(args.endpoint or "").strip()
    if not endpoint:
        endpoint = (
            "http://127.0.0.1:11434/api/embed"
            if provider == "ollama"
            else "http://127.0.0.1:8000/v1/embeddings"
        )
    test_cfg = {
        "enabled": True,
        "provider": provider,
        "endpoint": endpoint,
        "model": model,
        "timeout_ms": 1500,
        "blend_weight": 0.35,
        "allow_remote": False,
    }
    t0 = time.monotonic()
    vec = fetch_embedding("ag-memory semantic setup probe 中文探测", test_cfg, data_dir=data_dir)
    latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
    out: dict[str, Any] = {
        "provider": provider,
        "endpoint": endpoint,
        "model": model,
        "ok": bool(vec),
        "dims": len(vec) if vec else 0,
        "latency_ms": latency_ms,
        "applied": False,
    }
    if not vec:
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 1
    if args.apply:
        set_config_value(data_dir, "recall.semantic.provider", provider)
        set_config_value(data_dir, "recall.semantic.endpoint", endpoint)
        set_config_value(data_dir, "recall.semantic.model", model)
        set_config_value(data_dir, "recall.semantic.enabled", "true")
        out["applied"] = True
    if args.backfill and args.workspace:
        out["backfill"] = reindex_project_vectors(data_dir, workspace_path=args.workspace, limit=200)
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def _cmd_conflicts(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    resolved = resolve_project_for_op(data_dir, workspace_path=args.workspace, create=False)
    if resolved is None:
        print(json.dumps({"project_id": None, "conflicts": []}, ensure_ascii=False, indent=2))
        return 0
    ctx, _ = resolved
    conflicts = list_open_conflicts_with_slices(
        data_dir,
        ctx.project_id,
        include_review=bool(getattr(args, "include_review", False)),
    )
    print(json.dumps({"project_id": ctx.project_id, "slug": ctx.slug, "conflicts": conflicts}, ensure_ascii=False, indent=2))
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    res = audit_project_memories(data_dir, workspace_path=args.workspace)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def _cmd_migrate(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    res = migrate_all(data_dir, dry_run=bool(args.dry_run))
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    res = export_memories(data_dir, workspace_path=args.workspace, fmt=args.format)
    if args.format == "md":
        text = res if isinstance(res, str) else _format_memories_md(
            str(res.get("slug") or ""),
            str(res.get("project_id") or ""),
            list(res.get("memories") or []),
        )
    else:
        text = res if isinstance(res, str) else json.dumps(res, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        write_file_atomic_secure(args.output, text, 0o600)
        print(json.dumps({"status": "ok", "output": args.output, "format": args.format}, ensure_ascii=False))
    else:
        sys.stdout.write(text)
    return 0


def _cmd_import(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    if args.input == "-":
        raw = sys.stdin.read()
    else:
        raw = Path(args.input).read_text(encoding="utf-8")
    payload = json.loads(raw)
    res = import_memories(
        data_dir,
        workspace_path=args.workspace,
        payload=payload,
        restore_pinned=bool(getattr(args, "restore_pinned", False)),
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def _strip_cron_tz(expr: str) -> str:
    parts = expr.strip().split()
    if len(parts) == 6 and parts[0].startswith(("CRON_TZ=", "TZ=")):
        return " ".join(parts[1:])
    return " ".join(parts)


def _cmd_doctor(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    fixes_applied: list[str] = []
    if getattr(args, "fix", False):
        gate_src = _PLUGIN_DIR / "bin" / "ag_memory_gc_gate.py"
        gate_dst = Path(data_dir) / "bin" / "ag_memory_gc_gate.py"
        if gate_src.is_file():
            ensure_dir_secure(str(gate_dst.parent), 0o700)
            tmp_g = gate_dst.with_name(f"{gate_dst.name}.tmp.{os.getpid()}")
            shutil.copy2(gate_src, tmp_g)
            os.chmod(tmp_g, 0o755)
            os.replace(tmp_g, gate_dst)
            fixes_applied.append(f"synced gate_mirror -> {gate_dst}")
        cfg_file = config_path(data_dir)
        if os.path.isfile(cfg_file):
            cur_cfg = load_config(data_dir)
            want_lib = str(_PLUGIN_DIR / "lib")
            if cur_cfg.get("plugin_lib_dir") != want_lib:
                set_config_value(data_dir, "plugin_lib_dir", want_lib)
                fixes_applied.append(f"updated plugin_lib_dir -> {want_lib}")
            sem_c = cur_cfg.get("recall", {}).get("semantic") or {}
            if (
                not bool(sem_c.get("enabled", False))
                and str(sem_c.get("endpoint") or "").rstrip("/").endswith("/api/embeddings")
            ):
                new_ep = str(sem_c["endpoint"]).rstrip("/")[: -len("/api/embeddings")] + "/api/embed"
                set_config_value(data_dir, "recall.semantic.endpoint", new_ep)
                fixes_applied.append(f"updated recall.semantic.endpoint -> {new_ep}")

    checks: list[dict[str, Any]] = []
    critical_failures = 0

    def add_check(name: str, ok: bool, detail: str, *, critical: bool = True) -> None:
        nonlocal critical_failures
        status = "ok" if ok else ("fail" if critical else "warn")
        if not ok and critical:
            critical_failures += 1
        checks.append({"check": name, "status": status, "critical": critical, "detail": detail})

    py_ok = sys.version_info >= (3, 10)
    add_check("python_version", py_ok, f"{sys.version.split()[0]} (need >= 3.10)", critical=True)

    fts5_ok = False
    vocab_ok = False
    try:
        mcon = sqlite3.connect(":memory:")
        mcon.execute("CREATE VIRTUAL TABLE t USING fts5(x)")
        fts5_ok = True
        mcon.execute("CREATE VIRTUAL TABLE tv USING fts5vocab(t, row)")
        vocab_ok = True
        mcon.close()
    except sqlite3.Error as exc:
        add_check("sqlite_fts5", False, str(exc), critical=True)
    else:
        add_check("sqlite_fts5", fts5_ok, f"sqlite={sqlite3.sqlite_version}", critical=True)
        add_check("sqlite_fts5vocab", vocab_ok, "available" if vocab_ok else "unavailable", critical=False)

    if os.path.isdir(data_dir):
        mode = stat.S_IMODE(os.stat(data_dir).st_mode)
        add_check("data_dir_perms", mode == 0o700, f"{data_dir} mode={oct(mode)}", critical=True)
    else:
        add_check("data_dir_perms", True, f"{data_dir} not initialized yet", critical=False)

    cfg_file = config_path(data_dir)
    if os.path.isfile(cfg_file):
        try:
            cfg_mode = stat.S_IMODE(os.stat(cfg_file).st_mode)
            add_check("config_json_perms", cfg_mode == 0o600, f"{cfg_file} mode={oct(cfg_mode)}", critical=True)
            with open(cfg_file, "r", encoding="utf-8") as fh:
                raw_cfg = json.load(fh)
            norm_cfg = load_config(data_dir)
            lib_dir = str(norm_cfg.get("plugin_lib_dir") or "")
            lib_ok = bool(lib_dir and os.path.isdir(lib_dir))
            add_check("config_json", isinstance(raw_cfg, dict), f"loaded {cfg_file}", critical=True)
            add_check("plugin_lib_dir", lib_ok, lib_dir or "(unset)", critical=False)
        except (OSError, ValueError, TypeError) as exc:
            add_check("config_json", False, f"{cfg_file}: {exc}", critical=True)
    else:
        add_check("config_json", True, f"defaults active ({cfg_file} absent)", critical=False)

    def _open_ro_checked(db_path: str) -> tuple[sqlite3.Connection, bool]:
        uri_base = Path(db_path).resolve().as_uri()
        con = sqlite3.connect(uri_base + "?mode=ro", uri=True, timeout=1.5)
        try:
            con.execute("PRAGMA user_version;").fetchone()
            return con, False
        except sqlite3.OperationalError as exc:
            con.close()
            msg = str(exc).lower()
            if (
                not os.path.exists(db_path + "-wal")
                and not os.path.exists(db_path + "-shm")
                and ("readonly" in msg or "unable to open" in msg)
            ):
                imm = sqlite3.connect(uri_base + "?mode=ro&immutable=1", uri=True, timeout=1.5)
                imm.execute("PRAGMA user_version;").fetchone()
                return imm, True
            raise

    reg_path = os.path.join(data_dir, "registry.db")
    if os.path.isfile(reg_path):
        try:
            rcon, reg_immutable = _open_ro_checked(reg_path)
            rcon.row_factory = sqlite3.Row
            try:
                uv = int(rcon.execute("PRAGMA user_version;").fetchone()[0])
                qchk = rcon.execute("PRAGMA quick_check;").fetchone()
                qok = bool(qchk and str(qchk[0]).lower() == "ok")
                reg_detail = f"user_version={uv} (expected {SCHEMA_VERSION}) quick_check={qchk[0] if qchk else 'none'}" + (" (ro-immutable)" if reg_immutable else "")
                add_check("registry_schema", uv == SCHEMA_VERSION and qok, reg_detail, critical=True)
                pids = [str(r["project_id"]) for r in rcon.execute("SELECT project_id FROM projects").fetchall()]
            finally:
                rcon.close()
            for pid in pids:
                dbp = find_project_db_by_id(data_dir, pid)
                if not dbp or not os.path.isfile(dbp):
                    add_check(f"project_db:{pid}", False, "missing file", critical=False)
                    continue
                schema_checked = False
                try:
                    pcon_ro, p_imm = _open_ro_checked(dbp)
                    try:
                        puv = int(pcon_ro.execute("PRAGMA user_version;").fetchone()[0])
                        pqchk = pcon_ro.execute("PRAGMA quick_check;").fetchone()
                        pqok = bool(pqchk and str(pqchk[0]).lower() == "ok")
                        detail = f"user_version={puv} quick_check={pqchk[0] if pqchk else 'none'}" + (" (ro-immutable)" if p_imm else "")
                        add_check(f"project_schema:{pid}", puv == SCHEMA_VERSION and pqok, detail, critical=True)
                        schema_checked = True
                        pcon_ro.execute("SELECT count(*) FROM memories_fts;").fetchone()
                        if puv >= 3:
                            pcon_ro.execute("SELECT count(*) FROM wal_staging_fts;").fetchone()
                        add_check(f"project_fts:{pid}", True, "read-only check ok", critical=True)
                    finally:
                        pcon_ro.close()
                except sqlite3.Error as ro_exc:
                    if not schema_checked:
                        add_check(f"project_schema:{pid}", False, str(ro_exc), critical=True)
                    else:
                        add_check(f"project_fts:{pid}", False, str(ro_exc), critical=True)
        except sqlite3.Error as exc:
            add_check("registry_schema", False, str(exc), critical=True)
    else:
        add_check("registry_schema", True, "not initialized yet", critical=False)

    g_path = global_db_path(data_dir)
    if os.path.isfile(g_path):
        try:
            gcon_ro, g_imm = _open_ro_checked(g_path)
            try:
                guv = int(gcon_ro.execute("PRAGMA user_version;").fetchone()[0])
                gqchk = gcon_ro.execute("PRAGMA quick_check;").fetchone()
                gqok = bool(gqchk and str(gqchk[0]).lower() == "ok")
                gdetail = f"user_version={guv} quick_check={gqchk[0] if gqchk else 'none'}" + (" (ro-immutable)" if g_imm else "")
                add_check("global_schema", guv == SCHEMA_VERSION and gqok, gdetail, critical=True)
                gcon_ro.execute("SELECT count(*) FROM memories_fts;").fetchone()
                add_check("global_fts", True, "read-only check ok", critical=True)
            finally:
                gcon_ro.close()
        except sqlite3.Error as exc:
            add_check("global_schema", False, str(exc), critical=True)

    manifest_file = _PLUGIN_DIR / "MANIFEST.sha256"
    if manifest_file.is_file():
        mismatched: list[str] = []
        missing_mf: list[str] = []
        checked_mf = 0
        try:
            for ln in manifest_file.read_text(encoding="utf-8").splitlines():
                raw = ln.strip()
                if not raw:
                    continue
                parts = raw.split("  ", 1)
                if len(parts) != 2:
                    continue
                exp_sha, rel_p = parts[0].strip(), parts[1].strip()
                target_f = _PLUGIN_DIR / rel_p
                checked_mf += 1
                if not target_f.is_file():
                    missing_mf.append(rel_p)
                else:
                    act_sha = hashlib.sha256(target_f.read_bytes()).hexdigest()
                    if act_sha != exp_sha:
                        mismatched.append(rel_p)
            mf_ok = (not mismatched) and (not missing_mf)
            if mf_ok:
                mf_detail = f"{checked_mf} file(s) verified"
            else:
                mf_detail = f"mismatched={mismatched[:5]} missing={missing_mf[:5]}"
            add_check("plugin_manifest", mf_ok, mf_detail, critical=True)
        except OSError as exc:
            add_check("plugin_manifest", False, str(exc), critical=True)

    for rel in (
        "bin/run_hook.sh",
        "bin/ag_memory_hook.py",
        "bin/ag_memory_mcp.py",
        "bin/ag_memory_gc_gate.py",
        "bin/pre_invocation_fast.sh",
        "bin/post_tool_use_fast.sh",
        "hooks.json",
        "mcp_config.json",
    ):
        fp = _PLUGIN_DIR / rel
        add_check(f"plugin_file:{rel}", fp.is_file(), str(fp), critical=True)
        if fp.is_file() and rel.endswith(".json"):
            try:
                json.loads(fp.read_text(encoding="utf-8"))
                add_check(f"json_valid:{rel}", True, "valid json", critical=True)
            except (OSError, ValueError) as exc:
                add_check(f"json_valid:{rel}", False, str(exc), critical=True)

    # Check quarantined backups in backups/.expired/
    exp_dir = Path(data_dir) / "backups" / ".expired"
    if exp_dir.is_dir():
        exp_count = 0
        exp_bytes = 0
        for item in exp_dir.iterdir():
            exp_count += 1
            if item.is_file():
                try:
                    exp_bytes += item.stat().st_size
                except OSError:
                    pass
            elif item.is_dir():
                for sub_f in item.rglob("*"):
                    if sub_f.is_file():
                        try:
                            exp_bytes += sub_f.stat().st_size
                        except OSError:
                            pass
        add_check(
            "expired_backups",
            exp_count == 0,
            f"{exp_count} quarantined item(s), {exp_bytes} bytes in {exp_dir}",
            critical=False,
        )
    else:
        add_check("expired_backups", True, "0 items", critical=False)

    # Check GC heartbeat freshness and sidecar cron parity
    hb_path = Path(data_dir) / "gc_heartbeat.json"
    if hb_path.is_file():
        try:
            hb_obj = json.loads(hb_path.read_text(encoding="utf-8"))
            checked_at = int(hb_obj.get("checked_at") or 0)
            age_h = (int(time.time()) - checked_at) / 3600.0 if checked_at > 0 else 999.0
            add_check(
                "gc_heartbeat_freshness",
                age_h <= 6.0,
                f"last checked {age_h:.1f}h ago ({hb_obj.get('checked_iso', 'unknown')})",
                critical=False,
            )
        except (OSError, ValueError, TypeError) as exc:
            add_check("gc_heartbeat_freshness", False, str(exc), critical=False)
    else:
        add_check("gc_heartbeat_freshness", True, "no heartbeat yet", critical=False)

    gate_src = _PLUGIN_DIR / "bin" / "ag_memory_gc_gate.py"
    gate_mirror = Path(data_dir) / "bin" / "ag_memory_gc_gate.py"
    if not gate_mirror.is_file():
        add_check("gate_mirror", False, f"missing mirror: {gate_mirror}", critical=False)
    elif gate_src.is_file():
        src_sha = hashlib.sha256(gate_src.read_bytes()).hexdigest()
        dst_sha = hashlib.sha256(gate_mirror.read_bytes()).hexdigest()
        add_check(
            "gate_mirror",
            src_sha == dst_sha,
            f"sha256 match ({dst_sha[:12]})" if src_sha == dst_sha else f"mismatch src={src_sha[:12]} dst={dst_sha[:12]}",
            critical=True,
        )
    else:
        add_check("gate_mirror", True, str(gate_mirror), critical=False)
    sidecar_path = Path(os.path.expanduser("~/.gemini/config/sidecars/ag-memory-gc/sidecar.json"))
    add_check("sidecar_json", sidecar_path.is_file(), str(sidecar_path), critical=False)
    if sidecar_path.is_file():
        try:
            sc_obj = json.loads(sidecar_path.read_text(encoding="utf-8"))
            sc_args = sc_obj.get("args") if isinstance(sc_obj, dict) else None
            sc_cron = str(sc_args[0]) if (isinstance(sc_args, list) and sc_args) else ""
            cfg_cron = str(load_config(data_dir)["gc"]["cron"])
            add_check(
                "sidecar_cron_sync",
                _strip_cron_tz(sc_cron) == _strip_cron_tz(cfg_cron),
                f"sidecar='{sc_cron}' vs config='{cfg_cron}'"
                + ("" if _strip_cron_tz(sc_cron) == _strip_cron_tz(cfg_cron) else " (re-run install.py --install-sidecar to sync)"),
                critical=False,
            )
        except (OSError, ValueError, TypeError) as exc:
            add_check("sidecar_cron_sync", False, str(exc), critical=False)

    for tool_bin in ("git", "jq", "rg", "gitleaks"):
        found = shutil.which(tool_bin)
        add_check(f"tool:{tool_bin}", bool(found), found or "not found in PATH", critical=(tool_bin == "git"))
    agentapi_found = shutil.which("agentapi") or os.path.expanduser("~/.gemini/antigravity/bin/agentapi")
    add_check(
        "tool:agentapi",
        bool(agentapi_found and os.path.isfile(agentapi_found) and os.access(agentapi_found, os.X_OK)),
        agentapi_found if (agentapi_found and os.path.isfile(agentapi_found)) else "not found",
        critical=False,
    )

    sem_cfg = load_config(data_dir).get("recall", {}).get("semantic") or {}
    sem_ep = str(sem_cfg.get("endpoint") or "")
    legacy_ep = sem_ep.rstrip("/").endswith("/api/embeddings")
    add_check(
        "semantic_endpoint",
        not legacy_ep,
        f"{sem_ep} (legacy /api/embeddings; prefer /api/embed)" if legacy_ep else (sem_ep or "none"),
        critical=False,
    )

    if os.path.isfile(reg_path):
        try:
            st_all = get_status(data_dir)
            zero_drift = sum(int(p.get("drifted_since_zero") or 0) for p in st_all.get("projects", []))
            tier2_due = sum(
                int(p.get("open_conflicts") or 0)
                + int(p.get("stale_drift_count") or 0)
                + int(p.get("pathless_review_count") or 0)
                for p in st_all.get("projects", [])
            )
            add_check(
                "drifted_since_zero",
                zero_drift == 0,
                f"{zero_drift} drifted row(s) with drifted_since=0 (run sweep or gc-prune)" if zero_drift else "0 rows",
                critical=False,
            )
            add_check(
                "tier2_backlog",
                tier2_due == 0,
                f"{tier2_due} item(s) due for Tier-2 review (run `ag_memory_cli.py audit`)" if tier2_due else "0 items",
                critical=False,
            )
        except sqlite3.Error as exc:
            add_check("tier2_backlog", False, str(exc), critical=False)

    report: dict[str, Any] = {
        "version": __version__,
        "schema_version": SCHEMA_VERSION,
        "data_dir": data_dir,
        "plugin_dir": str(_PLUGIN_DIR),
        "ok": critical_failures == 0,
        "critical_failures": critical_failures,
        "checks": checks,
    }
    if fixes_applied:
        report["fixes_applied"] = fixes_applied
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if critical_failures == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="ag-memory CLI")
    parser.add_argument("--data-dir", default=None)
    sub = parser.add_subparsers(dest="cmd", required=True)
    cwd_default = os.getcwd()

    p_st = sub.add_parser("status")
    p_st.add_argument("--workspace", default=None)

    p_stats = sub.add_parser("stats")
    p_stats.add_argument("--days", type=int, default=7)
    p_stats.add_argument("--workspace", default=None)
    p_stats.add_argument("--json", action="store_true")

    p_logs = sub.add_parser("logs")
    p_logs.add_argument("--tail", type=int, default=50)
    p_logs.add_argument("--level", choices=["info", "warn", "error"], default=None)
    p_logs.add_argument("--component", default=None)
    p_logs.add_argument("--project", default=None)
    p_logs.add_argument("--days", type=int, default=7)
    p_logs.add_argument("--json", action="store_true")

    p_sw = sub.add_parser("sweep")
    p_sw.add_argument("--workspace", default=cwd_default)
    p_sw.add_argument("--force", action="store_true")

    p_gb = sub.add_parser("gc-batch")
    gb_sub = p_gb.add_subparsers(dest="gc_action", required=True)
    p_gbp = gb_sub.add_parser("prepare")
    p_gbp.add_argument("--workspace", default=None)
    p_gbp.add_argument("--limit", type=int, default=40)
    p_gbp.add_argument("--model-tier", choices=["flash_lite", "flash", "pro"], default="flash")
    p_gbc = gb_sub.add_parser("commit")
    p_gbc.add_argument("--lease-id", required=True)
    p_gbc.add_argument("--payload-file", required=True)

    p_gp = sub.add_parser("gc-prune")
    p_gp.add_argument("--project-id", default=None)

    p_in = sub.add_parser("inspect")
    p_in.add_argument("--workspace", default=cwd_default)
    p_in.add_argument("--global", dest="global_scope", action="store_true")

    p_pin = sub.add_parser("pin")
    p_pin.add_argument("--workspace", default=cwd_default)
    p_pin.add_argument("--global", dest="global_scope", action="store_true")
    p_pin.add_argument("memory_id")

    p_unpin = sub.add_parser("unpin")
    p_unpin.add_argument("--workspace", default=cwd_default)
    p_unpin.add_argument("--global", dest="global_scope", action="store_true")
    p_unpin.add_argument("memory_id")

    p_arch = sub.add_parser("archive")
    p_arch.add_argument("--workspace", default=cwd_default)
    p_arch.add_argument("--global", dest="global_scope", action="store_true")
    p_arch.add_argument("memory_id")

    p_rec = sub.add_parser("record")
    p_rec.add_argument("--workspace", default=cwd_default)
    p_rec.add_argument("--global", dest="global_scope", action="store_true")
    p_rec.add_argument("--kind", required=True, choices=["decision", "gotcha", "architecture", "convention", "runbook", "episode"])
    p_rec.add_argument("--title", required=True)
    p_rec.add_argument("--summary", required=True)
    p_rec.add_argument("--why", required=True)
    p_rec.add_argument("--body", default="")
    p_rec.add_argument("--search-aliases", dest="search_aliases", default="")
    p_rec.add_argument("--layer", choices=["L1_EPISODIC", "L2_SEMANTIC"], default="L2_SEMANTIC")
    p_rec.add_argument("--importance", type=int, default=3)
    p_rec.add_argument("--supersedes-id", default=None)
    p_rec.add_argument("--scope-branch", default=None)
    p_rec.add_argument("--paths", nargs="*", default=[])
    p_rec.add_argument("--symbols", nargs="*", default=[])
    p_rec.add_argument("--tags", nargs="*", default=[])

    p_ap = sub.add_parser("add-pin")
    p_ap.add_argument("--workspace", default=cwd_default)
    p_ap.add_argument("--kind", default="decision")
    p_ap.add_argument("--title", required=True)
    p_ap.add_argument("--summary", required=True)
    p_ap.add_argument("--why", required=True)
    p_ap.add_argument("--body", default="")
    p_ap.add_argument("--layer", choices=["L1_EPISODIC", "L2_SEMANTIC"], default="L2_SEMANTIC")
    p_ap.add_argument("--paths", nargs="*", default=[])
    p_ap.add_argument("--symbols", nargs="*", default=[])
    p_ap.add_argument("--tags", nargs="*", default=[])

    p_ex_md = sub.add_parser("export-md")
    p_ex_md.add_argument("--workspace", default=cwd_default)

    sub.add_parser("backup")
    p_doc = sub.add_parser("doctor")
    p_doc.add_argument("--fix", action="store_true", help="Sync gate_mirror and plugin_lib_dir automatically")

    p_cfg = sub.add_parser("config")
    cfg_sub = p_cfg.add_subparsers(dest="config_action", required=True)
    cfg_sub.add_parser("show")
    p_cfg_set = cfg_sub.add_parser("set")
    p_cfg_set.add_argument("key")
    p_cfg_set.add_argument("value")
    cfg_sub.add_parser("reset")

    p_srch = sub.add_parser("search")
    p_srch.add_argument("--workspace", default=cwd_default)
    p_srch.add_argument("--global", dest="global_scope", action="store_true")
    p_srch.add_argument("--query", default="")
    p_srch.add_argument("--paths", nargs="*", default=[])
    p_srch.add_argument("--kinds", nargs="*", default=[])
    p_srch.add_argument("--layer", choices=["L1_EPISODIC", "L2_SEMANTIC"], default=None)
    p_srch.add_argument("--since-days", type=int, default=None)
    p_srch.add_argument("--include-cross-branch", action="store_true")
    p_srch.add_argument("--sort-by", choices=["relevance", "recent"], default="relevance")
    p_srch.add_argument("--limit", type=int, default=8)

    p_get = sub.add_parser("get")
    p_get.add_argument("--workspace", default=cwd_default)
    p_get.add_argument("--global", dest="global_scope", action="store_true")
    p_get.add_argument("ids", nargs="+")

    p_rb = sub.add_parser("rollback")
    p_rb.add_argument("--backup", required=True, help="Pre-migration backup directory to restore from")

    p_rp = sub.add_parser("review-pins")
    p_rp.add_argument("--workspace", default=cwd_default)
    p_rp.add_argument("--global", dest="global_scope", action="store_true")
    p_rp.add_argument("--approve", default=None)
    p_rp.add_argument("--reject", default=None)

    p_ss = sub.add_parser("semantic-setup")
    p_ss.add_argument("--provider", required=True, choices=["ollama", "openai_compat"])
    p_ss.add_argument("--model", required=True)
    p_ss.add_argument("--endpoint", default="")
    p_ss.add_argument("--workspace", default=None)
    p_ss.add_argument("--apply", action="store_true")
    p_ss.add_argument("--backfill", action="store_true")

    p_conf = sub.add_parser("conflicts")
    p_conf.add_argument("--workspace", default=cwd_default)
    p_conf.add_argument("--include-review", action="store_true")

    p_aud = sub.add_parser("audit")
    p_aud.add_argument("--workspace", default=None)

    p_rc = sub.add_parser("resolve-conflict")
    p_rc.add_argument("--workspace", default=cwd_default)
    p_rc.add_argument("conflict_id")
    p_rc.add_argument("action", choices=["dismiss", "relocate_scope", "supersede"])
    p_rc.add_argument("--resolution-json", default=None)

    p_ri = sub.add_parser("reindex")
    p_ri.add_argument("--workspace", default=cwd_default)

    p_riv = sub.add_parser("reindex-vectors")
    p_riv.add_argument("--workspace", default=cwd_default)
    p_riv.add_argument("--limit", type=int, default=200)

    p_mig = sub.add_parser("migrate")
    p_mig.add_argument("--dry-run", action="store_true")

    p_exp = sub.add_parser("export")
    p_exp.add_argument("--workspace", default=cwd_default)
    p_exp.add_argument("--format", choices=["json", "md"], default="json")
    p_exp.add_argument("--output", "--out", dest="output", default=None)

    p_imp = sub.add_parser("import")
    p_imp.add_argument("--workspace", default=cwd_default)
    p_imp.add_argument("--input", "--in", dest="input", required=True)
    p_imp.add_argument("--restore-pinned", action="store_true", help="Restore pinned=1 memories from backup export")

    args = parser.parse_args()
    dispatch = {
        "status": _cmd_status,
        "stats": _cmd_stats,
        "logs": _cmd_logs,
        "sweep": _cmd_sweep,
        "gc-batch": _cmd_gc_batch,
        "gc-prune": _cmd_gc_prune,
        "inspect": _cmd_inspect,
        "pin": lambda a: _cmd_pin(a, 1),
        "unpin": lambda a: _cmd_pin(a, 0),
        "archive": _cmd_archive,
        "record": _cmd_record,
        "add-pin": _cmd_add_pin,
        "export-md": _cmd_export_md,
        "backup": _cmd_backup,
        "doctor": _cmd_doctor,
        "config": _cmd_config,
        "search": _cmd_search,
        "get": _cmd_get,
        "conflicts": _cmd_conflicts,
        "audit": _cmd_audit,
        "resolve-conflict": _cmd_resolve_conflict,
        "reindex": _cmd_reindex,
        "reindex-vectors": _cmd_reindex_vectors,
        "migrate": _cmd_migrate,
        "rollback": _cmd_rollback,
        "review-pins": _cmd_review_pins,
        "semantic-setup": _cmd_semantic_setup,
        "export": _cmd_export,
        "import": _cmd_import,
    }
    return dispatch[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
