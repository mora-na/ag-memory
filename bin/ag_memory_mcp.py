#!/usr/bin/env python3
"""Pure-stdlib JSON-RPC 2.0 Stdio MCP server for ag-memory_store."""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import sys
import time
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
os.environ["PATH"] = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:" + os.environ.get("PATH", "")

_LIB_DIR = str(Path(__file__).resolve().parent.parent / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from ag_memory import __version__
from ag_memory.db import (
    HIT_BUFFER,
    ensure_data_layout,
    get_data_dir,
    open_proj_ro,
)
from ag_memory.git_ctx import check_memory_drift
from ag_memory.ops import (
    commit_batch,
    gc_prune,
    get_status,
    list_open_conflicts_with_slices,
    prepare_batch,
    record_memory,
    resolve_conflict,
    resolve_project_for_op,
    tier0_sweep,
)
from ag_memory.recall import search_memories, search_recent_staging
from ag_memory.scrub import scrub_text
from ag_memory.telemetry import collect_stats, log_event, query_logs

_SUPPORTED_PROTOCOLS = ("2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
_WAL_ID_RE = re.compile(r"^WAL-(\d+)$", re.IGNORECASE)

_TOOLS = [
    {
        "name": "search",
        "description": "Search project memory by query, file paths, kinds, or time window (read-only, zero cross-project leakage).",
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace_path": {"type": "string", "description": "Absolute path inside target repository/workspace."},
                "query": {"type": "string", "description": "Optional keywords, symbol names, or Chinese/English error phrases."},
                "paths": {"type": "array", "items": {"type": "string"}, "description": "Optional relative path prefixes."},
                "kinds": {"type": "array", "items": {"type": "string"}},
                "layer": {"type": "string", "enum": ["L1_EPISODIC", "L2_SEMANTIC"]},
                "since_days": {"type": "integer", "minimum": 1},
                "since_ts": {"type": "integer"},
                "before_ts": {"type": "integer"},
                "sort_by": {"type": "string", "enum": ["relevance", "recent"], "default": "relevance"},
                "include_cross_branch": {"type": "boolean", "default": False},
                "include_staging": {"type": "boolean", "default": True},
                "limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 8},
            },
            "required": ["workspace_path"],
        },
    },
    {
        "name": "get",
        "description": "Read full memory details (M-* or WAL-* staging IDs) and live drift status.",
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "ids": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 10},
                "workspace_path": {"type": "string", "description": "Workspace path to locate project DB & verify live drift."},
            },
            "required": ["ids", "workspace_path"],
        },
    },
    {
        "name": "record",
        "description": "Save or supersede an architectural decision, bug root cause, convention, or episodic summary for a project (prefer bilingual zh+en tags/summary).",
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace_path": {"type": "string"},
                "kind": {"type": "string", "enum": ["decision", "gotcha", "architecture", "convention", "runbook", "episode"]},
                "title": {"type": "string", "maxLength": 140},
                "summary": {"type": "string", "maxLength": 360},
                "why_context": {"type": "string", "maxLength": 1200},
                "body": {"type": "string", "maxLength": 4000},
                "paths": {"type": "array", "items": {"type": "string"}},
                "symbols": {"type": "array", "items": {"type": "string"}},
                "tags": {"type": "array", "items": {"type": "string"}},
                "layer": {"type": "string", "enum": ["L1_EPISODIC", "L2_SEMANTIC"], "default": "L2_SEMANTIC"},
                "importance": {"type": "integer", "minimum": 1, "maximum": 5, "default": 3},
                "supersedes_id": {"type": "string"},
                "scope_branch": {"type": "string"},
                "status": {"type": "string", "enum": ["active", "conflict"], "default": "active"},
            },
            "required": ["workspace_path", "kind", "title", "summary", "why_context"],
        },
    },
    {
        "name": "maintain",
        "description": "Run deterministic maintenance, single-project leased WAL distillation (prepare_batch/commit_batch), conflict arbitration, or GC pruning.",
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["status", "tier0_sweep", "prepare_batch", "commit_batch", "list_conflicts", "resolve_conflict", "gc_prune", "stats", "logs"],
                },
                "workspace_path": {"type": "string"},
                "project_id": {"type": "string"},
                "lease_id": {"type": "string"},
                "model_tier": {"type": "string", "enum": ["flash_lite", "flash", "pro"], "default": "flash"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                "days": {"type": "integer", "minimum": 1, "maximum": 365, "default": 7},
                "level": {"type": "string", "enum": ["info", "warn", "error"]},
                "component": {"type": "string"},
                "upserts": {"type": "array", "items": {"type": "object"}},
                "archive_ids": {"type": "array", "items": {"type": "string"}},
                "conflict_id": {"type": "string"},
                "resolution_action": {"type": "string", "enum": ["dismiss", "relocate_scope", "supersede"]},
                "resolution": {"type": "object"},
                "force": {"type": "boolean", "default": False},
            },
            "required": ["action"],
        },
    },
]


def _tool_search(data_dir: str, args: dict[str, Any]) -> dict[str, Any]:
    ws = str(args.get("workspace_path") or "")
    resolved = resolve_project_for_op(data_dir, workspace_path=ws, create=False)
    if resolved is None:
        return {"project_id": None, "results": [], "staging_recent": []}
    ctx, dbp = resolved
    con = open_proj_ro(dbp)
    if con is None:
        return {"project_id": ctx.project_id, "branch": ctx.branch, "results": [], "staging_recent": []}
    try:
        res = search_memories(
            con,
            ctx.project_id,
            cur_branch=ctx.branch,
            default_branch=ctx.default_branch,
            query=str(args.get("query") or ""),
            paths=args.get("paths"),
            kinds=args.get("kinds"),
            layer=args.get("layer"),
            since_days=args.get("since_days"),
            since_ts=args.get("since_ts"),
            before_ts=args.get("before_ts"),
            sort_by=str(args.get("sort_by") or "relevance"),
            include_cross_branch=bool(args.get("include_cross_branch", False)),
            limit=int(args.get("limit") or 8),
            strict_paths=True,
        )
        stg = []
        if bool(args.get("include_staging", True)):
            stg = search_recent_staging(
                con,
                ctx.project_id,
                ctx.branch,
                query=str(args.get("query") or ""),
                paths=args.get("paths"),
                limit=2,
            )
    finally:
        con.close()
    return {
        "project_id": ctx.project_id,
        "slug": ctx.slug,
        "branch": ctx.branch,
        "results": res,
        "staging_recent": stg,
    }


def _tool_get(data_dir: str, args: dict[str, Any]) -> dict[str, Any]:
    ids = [str(x).strip() for x in (args.get("ids") or [])[:10] if str(x).strip()]
    ws = str(args.get("workspace_path") or "")
    if not ids or not ws:
        raise ValueError("ids and workspace_path are required")
    resolved = resolve_project_for_op(data_dir, workspace_path=ws, create=False)
    if resolved is None:
        return {"memories": []}
    ctx, dbp = resolved
    con = open_proj_ro(dbp)
    if con is None:
        return {"memories": []}

    mem_ids: list[str] = []
    wal_ids: list[int] = []
    for raw_id in ids:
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
                item = {
                    "id": str(r["id"]),
                    "kind": str(r["kind"]),
                    "layer": str(r["layer"]),
                    "status": str(r["status"]),
                    "pinned": int(r["pinned"]),
                    "scope_branch": str(r["scope_branch"]),
                    "drift_status": eff_drift,
                    "drift_warning": f"[DRIFT-WARN: {eff_drift}]" if eff_drift in ("path_missing", "symbol_missing") else "",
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
                out.append(item)
                hit_ids.append(str(r["id"]))

        if wal_ids:
            placeholders = ",".join("?" for _ in wal_ids)
            wrows = con.execute(
                f"SELECT * FROM wal_events WHERE project_id = ? AND id IN ({placeholders})",
                [ctx.project_id, *wal_ids],
            ).fetchall()
            for wr in wrows:
                try:
                    pdata = json.loads(str(wr["payload_json"] or "{}"))
                except (ValueError, TypeError):
                    pdata = {}
                summ = scrub_text(
                    str(pdata.get("summary") or pdata.get("why") or pdata.get("cmd") or wr["payload_json"]),
                    360,
                )
                why_txt = scrub_text(str(pdata.get("why") or ""), 1200)
                out.append(
                    {
                        "id": f"WAL-{wr['id']}",
                        "kind": "wal_staging",
                        "layer": "WAL_STAGING",
                        "status": str(wr["processed_state"]),
                        "pinned": 0,
                        "scope_branch": scrub_text(str(wr["scope_branch"]), 120),
                        "drift_status": "ok",
                        "drift_warning": "",
                        "title": f"Uncompacted WAL #{wr['id']} ({wr['event_type']})",
                        "summary": summ,
                        "why_context": why_txt,
                        "body": scrub_text(str(wr["payload_json"]), 2000),
                        "paths": json.loads(wr["target_paths"] or "[]"),
                        "symbols": [],
                        "tags": ["wal-staging", str(wr["event_type"])],
                        "verified_sha": wr["base_sha"],
                        "supersedes_id": None,
                        "hit_count": 0,
                        "created_at": int(wr["created_at"]),
                        "updated_at": int(wr["created_at"]),
                    }
                )
    finally:
        con.close()
    HIT_BUFFER.record_hits(dbp, hit_ids)
    return {"project_id": ctx.project_id, "memories": out}


def _tool_record(data_dir: str, args: dict[str, Any]) -> dict[str, Any]:
    return record_memory(
        data_dir=data_dir,
        workspace_path=str(args["workspace_path"]),
        kind=str(args["kind"]),
        title=str(args["title"]),
        summary=str(args["summary"]),
        why_context=str(args.get("why_context") or ""),
        body=str(args.get("body") or ""),
        paths=args.get("paths"),
        symbols=args.get("symbols"),
        tags=args.get("tags"),
        layer=str(args.get("layer") or "L2_SEMANTIC"),
        importance=int(args.get("importance") or 3),
        supersedes_id=args.get("supersedes_id"),
        scope_branch=args.get("scope_branch"),
        status=str(args.get("status") or "active"),
    )


def _tool_maintain(data_dir: str, args: dict[str, Any]) -> dict[str, Any]:
    act = str(args.get("action") or "")
    ws = args.get("workspace_path")
    pid = args.get("project_id")
    if act == "status":
        return get_status(data_dir, workspace_path=ws)
    if act == "tier0_sweep":
        if not ws:
            raise ValueError("workspace_path is required for tier0_sweep")
        return tier0_sweep(data_dir, str(ws), force=bool(args.get("force", False)))
    if act == "prepare_batch":
        return prepare_batch(
            data_dir,
            workspace_path=ws,
            model_tier=str(args.get("model_tier") or "flash"),
            limit=int(args.get("limit") or 40),
        )
    if act == "stats":
        return collect_stats(
            data_dir,
            workspace_path=ws,
            project_id=pid,
            days=int(args.get("days") or 7),
        )
    if act == "logs":
        eff_pid = pid
        if not eff_pid and ws:
            res = resolve_project_for_op(data_dir, workspace_path=str(ws), create=False)
            if res is not None:
                eff_pid = res[0].project_id
        return query_logs(
            data_dir,
            days=int(args.get("days") or 7),
            level=args.get("level"),
            component=args.get("component"),
            project_id=eff_pid,
            limit=int(args.get("limit") or 50),
        )
    if act == "commit_batch":
        return commit_batch(
            data_dir,
            lease_id=str(args.get("lease_id") or ""),
            upserts=args.get("upserts"),
            archive_ids=args.get("archive_ids"),
        )
    if act == "list_conflicts":
        if not pid:
            if not ws:
                raise ValueError("project_id or workspace_path required")
            res = resolve_project_for_op(data_dir, workspace_path=str(ws), create=False)
            if res is None:
                return {"conflicts": []}
            pid = res[0].project_id
        return {"project_id": pid, "conflicts": list_open_conflicts_with_slices(data_dir, str(pid))}
    if act == "resolve_conflict":
        return resolve_conflict(
            data_dir,
            workspace_path=ws,
            project_id=pid,
            conflict_id=str(args.get("conflict_id") or ""),
            action=str(args.get("resolution_action") or ""),
            resolution=args.get("resolution"),
        )
    if act == "gc_prune":
        return gc_prune(data_dir, project_id=pid)
    raise ValueError(f"Unknown maintain action: {act}")


def _handle_request(req: dict[str, Any], data_dir: str) -> dict[str, Any] | None:
    if "id" not in req:
        return None
    req_id = req["id"]
    method = str(req.get("method") or "")
    params = req.get("params") or {}

    if method == "initialize":
        client_pv = str(params.get("protocolVersion") or "")
        pv = client_pv if client_pv in _SUPPORTED_PROTOCOLS else "2025-06-18"
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": pv,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "ag-memory-store", "version": __version__},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": _TOOLS}}
    if method == "tools/call":
        tname = str(params.get("name") or "")
        targs = params.get("arguments") or {}
        t0 = time.monotonic()
        ev_name = str(targs.get("action") or tname) if tname == "maintain" else tname
        try:
            if tname == "search":
                res = _tool_search(data_dir, targs)
            elif tname == "get":
                res = _tool_get(data_dir, targs)
            elif tname == "record":
                res = _tool_record(data_dir, targs)
            elif tname == "maintain":
                res = _tool_maintain(data_dir, targs)
            else:
                raise ValueError(f"Unknown tool: {tname}")
            log_event(
                data_dir,
                f"mcp:{tname}",
                ev_name,
                project_id=str(res.get("project_id") or "") if isinstance(res, dict) else "",
                duration_ms=(time.monotonic() - t0) * 1000.0,
                outcome="ok",
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}],
                    "isError": False,
                },
            }
        except Exception as exc:  # noqa: BLE001 — JSON-RPC tool boundary returns structured isError
            log_event(
                data_dir,
                f"mcp:{tname}",
                ev_name,
                level="error",
                duration_ms=(time.monotonic() - t0) * 1000.0,
                outcome="error",
                error=f"{type(exc).__name__}: {exc}",
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {exc}"}],
                    "isError": True,
                },
            }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_message(buf: Any) -> tuple[dict[str, Any] | None, str]:
    while True:
        line = buf.readline()
        if not line:
            return None, "eof"
        s = line.decode("utf-8", errors="replace")
        if not s.strip():
            continue
        if s.lower().startswith("content-length:"):
            length = int(s.split(":", 1)[1].strip())
            while True:
                hdr = buf.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = buf.read(length).decode("utf-8", errors="replace")
            return json.loads(body), "lsp"
        return json.loads(s), "ndjson"


def _write_message(resp: dict[str, Any], mode: str) -> None:
    raw = json.dumps(resp, ensure_ascii=False, separators=(",", ":"))
    if mode == "lsp":
        b = raw.encode("utf-8")
        sys.stdout.buffer.write(f"Content-Length: {len(b)}\r\n\r\n".encode("ascii") + b)
    else:
        sys.stdout.buffer.write((raw + "\n").encode("utf-8"))
    sys.stdout.buffer.flush()


def main() -> int:
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    signal.signal(signal.SIGINT, lambda *_: sys.exit(0))

    parser = argparse.ArgumentParser(description="ag-memory stdio MCP server")
    parser.add_argument("--data-dir", default="")
    args, _ = parser.parse_known_args()
    data_dir = ensure_data_layout(get_data_dir(args.data_dir or None))

    stdin_buf = sys.stdin.buffer
    while True:
        try:
            req, mode = _read_message(stdin_buf)
        except (ValueError, OSError, UnicodeDecodeError) as exc:
            sys.stderr.write(f"[ag-memory-mcp] parse error: {exc}\n")
            sys.stderr.flush()
            continue
        if req is None:
            break
        if isinstance(req, dict):
            resp = _handle_request(req, data_dir)
            if resp is not None:
                _write_message(resp, mode)
    HIT_BUFFER.flush_all()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
