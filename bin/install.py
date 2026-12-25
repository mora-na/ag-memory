#!/usr/bin/env python3
"""Portable installer for ag-memory v5: leaves plugin dir immutable, prevents PLUGIN_DATA split-brain, configures CRON_TZ sidecar & migration."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import threading
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

_DEFAULT_PLUGIN_DIR = Path(__file__).resolve().parent.parent
_LIB_DIR = str(_DEFAULT_PLUGIN_DIR / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from ag_memory import SCHEMA_VERSION, __version__
from ag_memory.config import (
    config_path,
    detect_local_timezone,
    ensure_dir_secure,
    ensure_fallback_path,
    load_config,
    resolve_data_dir,
    save_config,
    write_file_atomic_secure,
)
from ag_memory.db import ensure_data_layout, open_registry_rw
from ag_memory.migrations import migrate_all
from ag_memory.telemetry import log_event

ensure_fallback_path()


_SYNC_INCLUDE = (
    "bin",
    "lib",
    "rules",
    "skills",
    "templates",
    "assets",
    "docs",
    "hooks.json",
    "mcp_config.json",
    "plugin.json",
    "README.md",
)
_SYNC_SKIP_NAMES = {"__pycache__", ".DS_Store", ".git", "tests", ".ruff_cache", ".pytest_cache"}


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _copy_file_atomic(src: Path, dst: Path, mode: int) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(f"{dst.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    shutil.copy2(src, tmp)
    os.chmod(tmp, mode)
    os.replace(tmp, dst)


def sync_plugin_from_repo(repo_dir: Path, plugin_dir: Path) -> dict[str, Any]:
    """Atomically mirror tracked runtime files from repo_dir to plugin_dir and write MANIFEST.sha256."""
    if not (repo_dir / "lib").is_dir() or not (repo_dir / "bin").is_dir():
        raise FileNotFoundError(f"Source repo missing bin/ or lib/: {repo_dir}")
    plugin_dir.mkdir(parents=True, exist_ok=True)
    entries: list[str] = []
    synced = 0
    for item in _SYNC_INCLUDE:
        sp = repo_dir / item
        if not sp.exists():
            continue
        if sp.is_file():
            dst = plugin_dir / item
            _copy_file_atomic(sp, dst, 0o644)
            entries.append(f"{_sha256_file(dst)}  {item}")
            synced += 1
        elif sp.is_dir():
            for root, dirs, files in os.walk(sp):
                dirs[:] = [d for d in sorted(dirs) if d not in _SYNC_SKIP_NAMES]
                rpath = Path(root)
                for fn in sorted(files):
                    if fn in _SYNC_SKIP_NAMES or fn.endswith(".pyc"):
                        continue
                    fp = rpath / fn
                    rel = fp.relative_to(repo_dir)
                    rel_posix = rel.as_posix()
                    mode = 0o755 if (rel.parts[0] == "bin" and fp.suffix in (".sh", ".py")) else 0o644
                    dst = plugin_dir / rel
                    _copy_file_atomic(fp, dst, mode)
                    entries.append(f"{_sha256_file(dst)}  {rel_posix}")
                    synced += 1
    entries.sort(key=lambda ln: ln.split("  ", 1)[1])
    manifest_path = plugin_dir / "MANIFEST.sha256"
    write_file_atomic_secure(str(manifest_path), "\n".join(entries) + "\n", 0o644)
    return {"synced_files": synced, "manifest_path": str(manifest_path), "manifest_entries": len(entries)}


def _render_template(src: Path, mapping: dict[str, str]) -> str:
    text = src.read_text(encoding="utf-8")
    for k, v in mapping.items():
        text = text.replace(f"{{{{{k}}}}}", v)
    return text


def main() -> int:
    parser = argparse.ArgumentParser(description="Portable ag-memory v6 installer (immutable plugin dir unless --sync-from is passed)")
    parser.add_argument("--plugin-dir", default=str(_DEFAULT_PLUGIN_DIR))
    parser.add_argument("--sync-from", default=None, help="Source repository directory to mirror into --plugin-dir with MANIFEST.sha256")
    parser.add_argument("--data-dir", default=None)
    parser.add_argument("--install-sidecar", action="store_true")
    parser.add_argument("--sidecar-path", default=None)
    parser.add_argument("--migrate", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--python", dest="python_bin", default=None)
    parser.add_argument("--agentapi", dest="agentapi_bin", default=None)
    parser.add_argument("--cron", default=None)
    args = parser.parse_args()

    plugin_dir = Path(os.path.realpath(os.path.expanduser(args.plugin_dir)))
    sync_info: dict[str, Any] | None = None
    if args.sync_from and not args.dry_run:
        repo_dir = Path(os.path.realpath(os.path.expanduser(args.sync_from)))
        sync_info = sync_plugin_from_repo(repo_dir, plugin_dir)
    lib_dir = plugin_dir / "lib"
    bin_dir = plugin_dir / "bin"
    tmpl_dir = plugin_dir / "templates"
    if not lib_dir.is_dir():
        raise FileNotFoundError(f"Plugin lib directory not found: {lib_dir}")

    data_dir = resolve_data_dir(args.data_dir)
    cfg_file = Path(config_path(data_dir))
    cfg_unreadable = False
    if cfg_file.exists():
        try:
            with open(cfg_file, "r", encoding="utf-8") as fh:
                json.load(fh)
        except (OSError, ValueError, TypeError):
            cfg_unreadable = True

    existing_cfg = load_config(data_dir)
    python_bin = args.python_bin or sys.executable or shutil.which("python3") or "python3"
    agentapi_bin = args.agentapi_bin or shutil.which("agentapi") or "agentapi"
    gc_cron = args.cron or str(existing_cfg["gc"]["cron"])
    if not gc_cron.strip().startswith(("CRON_TZ=", "TZ=")):
        tz_name = detect_local_timezone()
        sidecar_cron = f"CRON_TZ={tz_name} {gc_cron.strip()}"
    else:
        sidecar_cron = gc_cron.strip()
    max_batches = str(existing_cfg["gc"]["max_batches_per_run"])
    batch_limit = str(existing_cfg["gc"]["batch_limit"])

    warnings: list[str] = []
    path_py = shutil.which("python3")
    if args.python_bin and path_py and os.path.realpath(args.python_bin) != os.path.realpath(path_py):
        warnings.append(
            f"--python ({args.python_bin}) differs from PATH python3 ({path_py}); hooks/MCP remain portable on PATH python3, custom --python applies to Sidecar."
        )

    mapping = {
        "PYTHON_BIN": python_bin,
        "AG_MEMORY_DIR": data_dir,
        "AGENTAPI_BIN": agentapi_bin,
        "GC_CRON": sidecar_cron,
        "MAX_BATCHES": max_batches,
        "BATCH_LIMIT": batch_limit,
        "PLUGIN_ROOT": str(plugin_dir),
    }

    sidecar_target: Path | None = None
    if args.install_sidecar or args.sidecar_path:
        raw_sc = args.sidecar_path or "~/.gemini/config/sidecars/ag-memory-gc/sidecar.json"
        sidecar_target = Path(os.path.realpath(os.path.expanduser(raw_sc)))

    # Never mutate tracked plugin files (hooks.json / mcp_config.json / pre_invocation_fast.sh)
    render_targets: list[tuple[Path, Path, int]] = []
    if sidecar_target is not None:
        render_targets.append((tmpl_dir / "sidecar.json.tmpl", sidecar_target, 0o600))

    gate_src = bin_dir / "ag_memory_gc_gate.py"
    gate_dst = Path(data_dir) / "bin" / "ag_memory_gc_gate.py"

    if args.dry_run:
        mig_plan = migrate_all(data_dir, dry_run=True) if (args.migrate and os.path.isdir(data_dir)) else None
        out = {
            "status": "dry_run",
            "version": __version__,
            "schema_version": SCHEMA_VERSION,
            "plugin_dir": str(plugin_dir),
            "data_dir": data_dir,
            "config_path": str(cfg_file),
            "plugin_lib_dir": str(lib_dir),
            "rendered_targets": [str(dst) for _, dst, _ in render_targets],
            "gate_mirror": str(gate_dst),
            "migration_plan": mig_plan,
            "warnings": warnings,
        }
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    if cfg_unreadable:
        raise RuntimeError(f"Refusing to overwrite unreadable config file: {cfg_file}")

    data_dir = ensure_data_layout(data_dir)
    existing_cfg["plugin_lib_dir"] = str(lib_dir)
    if args.cron:
        existing_cfg["gc"]["cron"] = args.cron
    cfg_written = save_config(data_dir, existing_cfg)

    rendered_paths: list[str] = []
    for src, dst, mode in render_targets:
        if not src.is_file():
            raise FileNotFoundError(f"Template missing: {src}")
        content = _render_template(src, mapping)
        ensure_dir_secure(str(dst.parent), 0o700)
        write_file_atomic_secure(str(dst), content, mode)
        rendered_paths.append(str(dst))

    # Atomic copy of gate mirror script into external data dir
    gate_dst.parent.mkdir(parents=True, exist_ok=True)
    tmp_gate = gate_dst.with_name(f"{gate_dst.name}.tmp.{os.getpid()}")
    shutil.copy2(gate_src, tmp_gate)
    os.chmod(tmp_gate, 0o755)
    os.replace(tmp_gate, gate_dst)
    gate_sha = _sha256_file(gate_dst)
    if _sha256_file(gate_src) != gate_sha:
        raise RuntimeError("gate mirror checksum mismatch")

    mig_res = migrate_all(data_dir, dry_run=False) if args.migrate else None
    # Initialize empty registry.db on fresh installs AFTER --migrate so Hooks/MCP never split onto $PLUGIN_DATA
    reg_file = Path(data_dir) / "registry.db"
    if not reg_file.exists():
        open_registry_rw(data_dir).close()

    result = {
        "status": "ok",
        "version": __version__,
        "schema_version": SCHEMA_VERSION,
        "plugin_dir": str(plugin_dir),
        "data_dir": data_dir,
        "config_path": cfg_written,
        "rendered_targets": rendered_paths,
        "gate_script": str(gate_dst),
        "gate_sha256": gate_sha,
        "migrated": mig_res,
        "synced": sync_info,
        "python": python_bin,
        "sidecar_cron": sidecar_cron if sidecar_target is not None else "",
        "warnings": warnings,
    }
    if sidecar_target is not None:
        result["sidecar_note"] = (
            "Newly created Antigravity scheduled automations start DISABLED until you enable them in the Automations dashboard."
        )
    log_event(
        data_dir,
        "cli:install",
        "install",
        outcome="ok",
        details={
            "version": __version__,
            "migrated": bool(args.migrate),
            "sidecar": bool(sidecar_target),
        },
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
