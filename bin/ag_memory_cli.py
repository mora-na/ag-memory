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
    ensure_fallback_path,
    load_config,
    reset_config,
    set_config_value,
)

ensure_fallback_path()
from ag_memory.db import (
    cli_set_pinned,
    ensure_data_layout,
    find_project_db_by_id,
    get_data_dir,
    open_proj_ro,
    open_registry_ro,
)
from ag_memory.memory_crud import export_memories, get_memories_and_wal, import_memories
from ag_memory.migrations import migrate_all
from ag_memory.ops import (
    commit_batch,
    get_status,
    list_open_conflicts_with_slices,
    prepare_batch,
    record_memory,
    resolve_project_for_op,
    tier0_sweep,
)
from ag_memory.recall import search_memories, search_recent_staging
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
        print(_format_memories_md(ctx.slug, ctx.project_id, [dict(r) for r in rows]))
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
            if not n.startswith("plugin-") and not n.startswith("pre-migrate-") and os.path.isdir(os.path.join(parent, n))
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
    remaining = [
        n
        for n in os.listdir(parent)
        if not n.startswith("plugin-") and not n.startswith("pre-migrate-") and os.path.isdir(os.path.join(parent, n))
    ]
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
            limit=args.limit,
            strict_paths=True,
        )
        stg = search_recent_staging(
            con,
            ctx.project_id,
            ctx.branch,
            query=args.query or "",
            paths=args.paths or None,
            limit=2,
        )
    finally:
        con.close()
    print(json.dumps({"project_id": ctx.project_id, "slug": ctx.slug, "branch": ctx.branch, "results": res, "staging_recent": stg}, ensure_ascii=False, indent=2))
    return 0


def _cmd_get(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    res = get_memories_and_wal(data_dir, ids=args.ids, workspace_path=args.workspace)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def _cmd_conflicts(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    resolved = resolve_project_for_op(data_dir, workspace_path=args.workspace, create=False)
    if resolved is None:
        print(json.dumps({"project_id": None, "conflicts": []}, ensure_ascii=False, indent=2))
        return 0
    ctx, _ = resolved
    conflicts = list_open_conflicts_with_slices(data_dir, ctx.project_id)
    print(json.dumps({"project_id": ctx.project_id, "slug": ctx.slug, "conflicts": conflicts}, ensure_ascii=False, indent=2))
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
        Path(args.output).write_text(text, encoding="utf-8")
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


def _cmd_doctor(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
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
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=1.5)
        try:
            con.execute("PRAGMA user_version;").fetchone()
            return con, False
        except sqlite3.OperationalError as exc:
            con.close()
            msg = str(exc).lower()
            if "readonly" in msg or "unable to open" in msg:
                imm = sqlite3.connect(f"file:{db_path}?mode=ro&immutable=1", uri=True, timeout=1.5)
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
                reg_detail = f"user_version={uv} (expected {SCHEMA_VERSION})" + (" (ro-immutable)" if reg_immutable else "")
                add_check("registry_schema", uv == SCHEMA_VERSION, reg_detail, critical=True)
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
                    pcon = sqlite3.connect(dbp, timeout=1.5)
                    try:
                        puv = int(pcon.execute("PRAGMA user_version;").fetchone()[0])
                        add_check(f"project_schema:{pid}", puv == SCHEMA_VERSION, f"user_version={puv}", critical=True)
                        schema_checked = True
                        pcon.execute("INSERT INTO memories_fts(memories_fts, rank) VALUES('integrity-check', 1);")
                        if puv >= 3:
                            pcon.execute("INSERT INTO wal_staging_fts(wal_staging_fts, rank) VALUES('integrity-check', 1);")
                        add_check(f"project_fts:{pid}", True, "integrity ok", critical=True)
                    finally:
                        pcon.close()
                except sqlite3.OperationalError as exc:
                    msg = str(exc).lower()
                    if "readonly" in msg or "unable to open" in msg:
                        try:
                            pcon_ro, p_imm = _open_ro_checked(dbp)
                            try:
                                puv = int(pcon_ro.execute("PRAGMA user_version;").fetchone()[0])
                                if not schema_checked:
                                    detail = f"user_version={puv}" + (" (ro-immutable)" if p_imm else "")
                                    add_check(f"project_schema:{pid}", puv == SCHEMA_VERSION, detail, critical=True)
                                pcon_ro.execute("SELECT count(*) FROM memories_fts;").fetchone()
                                if puv >= 3:
                                    pcon_ro.execute("SELECT count(*) FROM wal_staging_fts;").fetchone()
                                add_check(
                                    f"project_fts:{pid}",
                                    True,
                                    "read-only check ok (write integrity-check skipped)",
                                    critical=True,
                                )
                            finally:
                                pcon_ro.close()
                        except sqlite3.Error as ro_exc:
                            add_check(f"project_fts:{pid}", False, str(ro_exc), critical=True)
                    else:
                        add_check(f"project_fts:{pid}", False, str(exc), critical=True)
                except sqlite3.Error as exc:
                    add_check(f"project_fts:{pid}", False, str(exc), critical=True)
        except sqlite3.Error as exc:
            add_check("registry_schema", False, str(exc), critical=True)
    else:
        add_check("registry_schema", True, "not initialized yet", critical=False)

    for rel in (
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
                sc_cron == cfg_cron,
                f"sidecar='{sc_cron}' vs config='{cfg_cron}'"
                + ("" if sc_cron == cfg_cron else " (re-run install.py --install-sidecar to sync)"),
                critical=False,
            )
        except (OSError, ValueError, TypeError) as exc:
            add_check("sidecar_cron_sync", False, str(exc), critical=False)

    for tool_bin in ("git", "rg", "gitleaks"):
        found = shutil.which(tool_bin)
        add_check(f"tool:{tool_bin}", bool(found), found or "not found in PATH", critical=(tool_bin == "git"))

    report = {
        "version": __version__,
        "schema_version": SCHEMA_VERSION,
        "data_dir": data_dir,
        "plugin_dir": str(_PLUGIN_DIR),
        "ok": critical_failures == 0,
        "critical_failures": critical_failures,
        "checks": checks,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if critical_failures == 0 else 1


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

    p_ex_md = sub.add_parser("export-md")
    p_ex_md.add_argument("--workspace", required=True)

    sub.add_parser("backup")
    sub.add_parser("doctor")

    p_cfg = sub.add_parser("config")
    cfg_sub = p_cfg.add_subparsers(dest="config_action", required=True)
    cfg_sub.add_parser("show")
    p_cfg_set = cfg_sub.add_parser("set")
    p_cfg_set.add_argument("key")
    p_cfg_set.add_argument("value")
    cfg_sub.add_parser("reset")

    p_srch = sub.add_parser("search")
    p_srch.add_argument("--workspace", required=True)
    p_srch.add_argument("--query", default="")
    p_srch.add_argument("--paths", nargs="*", default=[])
    p_srch.add_argument("--limit", type=int, default=8)

    p_get = sub.add_parser("get")
    p_get.add_argument("--workspace", required=True)
    p_get.add_argument("ids", nargs="+")

    p_conf = sub.add_parser("conflicts")
    p_conf.add_argument("--workspace", required=True)

    p_mig = sub.add_parser("migrate")
    p_mig.add_argument("--dry-run", action="store_true")

    p_exp = sub.add_parser("export")
    p_exp.add_argument("--workspace", required=True)
    p_exp.add_argument("--format", choices=["json", "md"], default="json")
    p_exp.add_argument("--output", "--out", dest="output", default=None)

    p_imp = sub.add_parser("import")
    p_imp.add_argument("--workspace", required=True)
    p_imp.add_argument("--input", "--in", dest="input", required=True)
    p_imp.add_argument("--restore-pinned", action="store_true", help="Restore pinned=1 memories from backup export")

    args = parser.parse_args()
    dispatch = {
        "status": _cmd_status,
        "stats": _cmd_stats,
        "logs": _cmd_logs,
        "sweep": _cmd_sweep,
        "gc-batch": _cmd_gc_batch,
        "inspect": _cmd_inspect,
        "pin": lambda a: _cmd_pin(a, 1),
        "unpin": lambda a: _cmd_pin(a, 0),
        "add-pin": _cmd_add_pin,
        "export-md": _cmd_export_md,
        "backup": _cmd_backup,
        "doctor": _cmd_doctor,
        "config": _cmd_config,
        "search": _cmd_search,
        "get": _cmd_get,
        "conflicts": _cmd_conflicts,
        "migrate": _cmd_migrate,
        "export": _cmd_export,
        "import": _cmd_import,
    }
    return dispatch[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
