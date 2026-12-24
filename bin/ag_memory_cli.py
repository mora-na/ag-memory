#!/usr/bin/env python3
"""Human-terminal administration CLI for ag-memory (status, stats, logs, sweep, gc-batch, pin/unpin, export-md, backup)."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
os.environ["PATH"] = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:" + os.environ.get("PATH", "")

_LIB_DIR = str(Path(__file__).resolve().parent.parent / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from ag_memory.db import (
    cli_set_pinned,
    ensure_data_layout,
    find_project_db_by_id,
    get_data_dir,
    open_proj_ro,
    open_registry_ro,
)
from ag_memory.ops import (
    commit_batch,
    get_status,
    prepare_batch,
    record_memory,
    resolve_project_for_op,
    tier0_sweep,
)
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
            f"  召回漏斗: 展示={hits.get('total_surfaced', 0)} / get命中={hits.get('total_get_hits', 0)} "
            f"(采纳率={round(float(hits.get('adoption_rate', 0)) * 100, 1)}%)"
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
    res = tier0_sweep(data_dir, args.workspace, force=bool(args.force))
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
    res = resolve_project_for_op(data_dir, workspace_path=args.workspace, create=False)
    if res is None:
        print("Project not recognized", file=sys.stderr)
        return 1
    ctx, dbp = res
    con = open_proj_ro(dbp)
    if con is None:
        print(f"No memory DB yet for {ctx.project_id}")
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
            (ctx.project_id,),
        ).fetchall()
        print(json.dumps([dict(r) for r in rows], ensure_ascii=False, indent=2))
    finally:
        con.close()
    return 0


def _cmd_pin(args: argparse.Namespace, pinned_val: int) -> int:
    data_dir = get_data_dir(args.data_dir)
    res = resolve_project_for_op(data_dir, workspace_path=args.workspace, create=False)
    if res is None:
        print("Project not found", file=sys.stderr)
        return 1
    ctx, dbp = res
    ok = cli_set_pinned(dbp, args.memory_id, pinned_val)
    if not ok:
        print(f"Memory {args.memory_id} not found in {ctx.project_id}", file=sys.stderr)
        return 1
    print(f"OK: {args.memory_id} pinned={pinned_val}")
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
        paths=args.paths or [],
        symbols=args.symbols or [],
        importance=5,
        scope_branch="*",
    )
    res = resolve_project_for_op(data_dir, workspace_path=args.workspace, create=False)
    if res is not None:
        cli_set_pinned(res[1], str(created["id"]), 1)
    created["pinned"] = 1
    print(json.dumps(created, ensure_ascii=False, indent=2))
    return 0


def _cmd_export_md(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    res = resolve_project_for_op(data_dir, workspace_path=args.workspace, create=False)
    if res is None:
        return 1
    ctx, dbp = res
    con = open_proj_ro(dbp)
    if con is None:
        return 0
    try:
        rows = con.execute(
            "SELECT * FROM memories WHERE project_id = ? AND status = 'active' ORDER BY pinned DESC, updated_at DESC",
            (ctx.project_id,),
        ).fetchall()
        print(f"# Project Memory Snapshot: {ctx.slug} ({ctx.project_id})\n")
        for r in rows:
            dt = time.strftime("%Y-%m-%d %H:%M", time.localtime(int(r["updated_at"])))
            pin_tag = " [PINNED]" if int(r["pinned"]) == 1 else ""
            print(f"## [{r['id']}]{pin_tag} ({r['kind']} | {r['scope_branch']} | {dt}) {r['title']}")
            print(f"- Summary: {r['summary']}")
            if r["why_context"]:
                print(f"- Why: {r['why_context']}")
            print()
    finally:
        con.close()
    return 0


def _backup_sqlite_file(src_path: str, dst_path: str) -> None:
    scon: sqlite3.Connection | None = None
    dcon: sqlite3.Connection | None = None
    try:
        scon = sqlite3.connect(src_path, timeout=2.5)
        dcon = sqlite3.connect(dst_path, timeout=2.5)
        scon.backup(dcon)
    finally:
        if dcon is not None:
            dcon.close()
        if scon is not None:
            scon.close()


def _cmd_backup(args: argparse.Namespace) -> int:
    data_dir = ensure_data_layout(get_data_dir(args.data_dir))
    ts = f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
    bdir = os.path.join(data_dir, "backups", ts)
    old_umask = os.umask(0o077)
    try:
        os.makedirs(bdir, mode=0o700, exist_ok=True)
        reg_src = os.path.join(data_dir, "registry.db")
        if os.path.exists(reg_src):
            _backup_sqlite_file(reg_src, os.path.join(bdir, "registry.db"))
        reg = open_registry_ro(data_dir)
        if reg is not None:
            try:
                pids = [str(row["project_id"]) for row in reg.execute("SELECT project_id FROM projects").fetchall()]
            finally:
                reg.close()
            for pid in pids:
                dbp = find_project_db_by_id(data_dir, pid)
                if dbp and os.path.exists(dbp):
                    _backup_sqlite_file(dbp, os.path.join(bdir, os.path.basename(dbp)))
    finally:
        os.umask(old_umask)

    parent = os.path.join(data_dir, "backups")
    entries = sorted(
        [
            os.path.join(parent, n)
            for n in os.listdir(parent)
            if not n.startswith("plugin-") and os.path.isdir(os.path.join(parent, n))
        ],
        reverse=True,
    )
    safe_trash = os.path.expanduser("~/.local/bin/safe-trash")
    trash_warnings: list[str] = []
    for old in entries[5:]:
        if os.path.isfile(safe_trash) and os.access(safe_trash, os.X_OK):
            proc = subprocess.run([safe_trash, old], text=True, capture_output=True, check=False)
            if proc.returncode != 0:
                trash_warnings.append(f"{os.path.basename(old)}: exit={proc.returncode}")
        else:
            trash_warnings.append(f"{os.path.basename(old)}: safe-trash unavailable")
    remaining = [n for n in os.listdir(parent) if not n.startswith("plugin-") and os.path.isdir(os.path.join(parent, n))]
    out: dict[str, object] = {"backup_dir": bdir, "retained_snapshots": len(remaining)}
    if trash_warnings:
        out["trash_warnings"] = trash_warnings
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="ag-memory CLI")
    parser.add_argument("--data-dir", default=None)
    sub = parser.add_subparsers(dest="cmd", required=True)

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
    p_sw.add_argument("--workspace", required=True)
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

    p_in = sub.add_parser("inspect")
    p_in.add_argument("--workspace", required=True)

    p_pin = sub.add_parser("pin")
    p_pin.add_argument("--workspace", required=True)
    p_pin.add_argument("memory_id")

    p_unpin = sub.add_parser("unpin")
    p_unpin.add_argument("--workspace", required=True)
    p_unpin.add_argument("memory_id")

    p_ap = sub.add_parser("add-pin")
    p_ap.add_argument("--workspace", required=True)
    p_ap.add_argument("--kind", default="decision")
    p_ap.add_argument("--title", required=True)
    p_ap.add_argument("--summary", required=True)
    p_ap.add_argument("--why", required=True)
    p_ap.add_argument("--paths", nargs="*", default=[])
    p_ap.add_argument("--symbols", nargs="*", default=[])

    p_ex = sub.add_parser("export-md")
    p_ex.add_argument("--workspace", required=True)

    sub.add_parser("backup")

    args = parser.parse_args()
    if args.cmd == "status":
        return _cmd_status(args)
    if args.cmd == "stats":
        return _cmd_stats(args)
    if args.cmd == "logs":
        return _cmd_logs(args)
    if args.cmd == "sweep":
        return _cmd_sweep(args)
    if args.cmd == "gc-batch":
        return _cmd_gc_batch(args)
    if args.cmd == "inspect":
        return _cmd_inspect(args)
    if args.cmd == "pin":
        return _cmd_pin(args, 1)
    if args.cmd == "unpin":
        return _cmd_pin(args, 0)
    if args.cmd == "add-pin":
        return _cmd_add_pin(args)
    if args.cmd == "export-md":
        return _cmd_export_md(args)
    if args.cmd == "backup":
        return _cmd_backup(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
