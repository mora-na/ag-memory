#!/usr/bin/env python3
"""Initialize external 0700/0600 ag-memory layout, sync & verify gate mirror, and reindex/upgrade live FTS5."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
os.environ["PATH"] = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:" + os.environ.get("PATH", "")

_PLUGIN_DIR = Path(__file__).resolve().parent.parent
_LIB_DIR = str(_PLUGIN_DIR / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from ag_memory import __version__
from ag_memory.db import (
    ensure_data_layout,
    find_project_db_by_id,
    get_data_dir,
    open_proj_rw,
    open_registry_rw,
    reindex_project_fts,
)
from ag_memory.ops import normalize_default_branch_scopes
from ag_memory.recall import build_fts_tokens
from ag_memory.telemetry import log_event


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description="ag-memory installer & v2.5 reindexer")
    parser.add_argument("--data-dir", default=None)
    parser.add_argument("--upgrade-live-v25", action="store_true")
    args = parser.parse_args()

    data_dir = ensure_data_layout(get_data_dir(args.data_dir))
    reg = open_registry_rw(data_dir)
    try:
        pids = [str(r["project_id"]) for r in reg.execute("SELECT project_id FROM projects").fetchall()]
    finally:
        reg.close()

    bin_dir = _PLUGIN_DIR / "bin"
    for name in ("pre_invocation_fast.sh", "ag_memory_hook.py", "ag_memory_mcp.py", "ag_memory_gc_gate.py", "ag_memory_cli.py", "install.py"):
        p = bin_dir / name
        if p.exists():
            os.chmod(p, 0o755)

    gate_src = bin_dir / "ag_memory_gc_gate.py"
    gate_dst = Path(data_dir) / "bin" / "ag_memory_gc_gate.py"
    shutil.copy2(gate_src, gate_dst)
    os.chmod(gate_dst, 0o755)
    assert _sha256_file(gate_src) == _sha256_file(gate_dst), "gate mirror checksum mismatch"

    live_stats = {"discarded_wal": 0, "enriched_memories": 0}

    migrated_dbs = 0
    scope_stats = {"projects_checked": 0, "migrated": 0, "superseded_dups": 0}
    if args.upgrade_live_v25:
        for pid in pids:
            dbp = find_project_db_by_id(data_dir, pid)
            if dbp and os.path.exists(dbp):
                con = open_proj_rw(dbp)
                con.close()
                migrated_dbs += 1
        scope_stats = normalize_default_branch_scopes(data_dir)

    reindexed = 0
    for pid in pids:
        dbp = find_project_db_by_id(data_dir, pid)
        if dbp and os.path.exists(dbp):
            reindexed += reindex_project_fts(dbp, pid)

    result = {
        "status": "ok",
        "version": __version__,
        "plugin_dir": str(_PLUGIN_DIR),
        "data_dir": data_dir,
        "registry_db": os.path.join(data_dir, "registry.db"),
        "gate_script": str(gate_dst),
        "gate_sha256": _sha256_file(gate_dst),
        "reindexed_rows": reindexed,
        "migrated_dbs": migrated_dbs,
        "scope_normalization": scope_stats,
        **live_stats,
        "python": sys.version.split()[0],
    }
    log_event(
        data_dir,
        "cli:install",
        "upgrade_v25" if args.upgrade_live_v25 else "install",
        outcome="ok",
        details={
            "reindexed_rows": reindexed,
            "migrated_dbs": migrated_dbs,
            "scope_migrated": scope_stats["migrated"],
            "scope_superseded": scope_stats["superseded_dups"],
        },
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
