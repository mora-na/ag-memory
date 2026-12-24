#!/usr/bin/env python3
"""Portable installer for ag-memory v3: initializes layout, config.json, templates, gate mirror, and optional migration."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

sys.dont_write_bytecode = True


def _ensure_fallback_path() -> None:
    cur = os.environ.get("PATH", "")
    parts = [p for p in cur.split(os.pathsep) if p]
    for fb in ("/usr/local/bin", "/usr/bin", "/bin"):
        if fb not in parts:
            parts.append(fb)
    os.environ["PATH"] = os.pathsep.join(parts)


_ensure_fallback_path()

_DEFAULT_PLUGIN_DIR = Path(__file__).resolve().parent.parent
_LIB_DIR = str(_DEFAULT_PLUGIN_DIR / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from ag_memory import SCHEMA_VERSION, __version__
from ag_memory.config import config_path, load_config, resolve_data_dir, save_config
from ag_memory.db import ensure_data_layout
from ag_memory.migrations import migrate_all
from ag_memory.telemetry import log_event


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _render_template(src: Path, mapping: dict[str, str]) -> str:
    text = src.read_text(encoding="utf-8")
    for k, v in mapping.items():
        text = text.replace(f"{{{{{k}}}}}", v)
    return text


def main() -> int:
    parser = argparse.ArgumentParser(description="Portable ag-memory v3 installer")
    parser.add_argument("--plugin-dir", default=str(_DEFAULT_PLUGIN_DIR))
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
    lib_dir = plugin_dir / "lib"
    bin_dir = plugin_dir / "bin"
    tmpl_dir = plugin_dir / "templates"
    if not lib_dir.is_dir():
        raise FileNotFoundError(f"Plugin lib directory not found: {lib_dir}")

    data_dir = resolve_data_dir(args.data_dir)
    existing_cfg = load_config(data_dir)
    python_bin = args.python_bin or sys.executable or shutil.which("python3") or "python3"
    agentapi_bin = args.agentapi_bin or shutil.which("agentapi") or "agentapi"
    gc_cron = args.cron or str(existing_cfg["gc"]["cron"])
    max_batches = str(existing_cfg["gc"]["max_batches_per_run"])
    batch_limit = str(existing_cfg["gc"]["batch_limit"])

    mapping = {
        "PYTHON_BIN": python_bin,
        "AG_MEMORY_DIR": data_dir,
        "AGENTAPI_BIN": agentapi_bin,
        "GC_CRON": gc_cron,
        "MAX_BATCHES": max_batches,
        "BATCH_LIMIT": batch_limit,
        "PLUGIN_ROOT": str(plugin_dir),
    }

    sidecar_target: Path | None = None
    if args.install_sidecar or args.sidecar_path:
        raw_sc = args.sidecar_path or "~/.gemini/config/sidecars/ag-memory-gc/sidecar.json"
        sidecar_target = Path(os.path.realpath(os.path.expanduser(raw_sc)))

    render_targets = [
        (tmpl_dir / "mcp_config.json.tmpl", plugin_dir / "mcp_config.json", 0o644),
        (tmpl_dir / "hooks.json.tmpl", plugin_dir / "hooks.json", 0o644),
        (tmpl_dir / "pre_invocation_fast.sh.tmpl", bin_dir / "pre_invocation_fast.sh", 0o755),
    ]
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
            "config_path": config_path(data_dir),
            "plugin_lib_dir": str(lib_dir),
            "rendered_targets": [str(dst) for _, dst, _ in render_targets],
            "gate_mirror": str(gate_dst),
            "migration_plan": mig_plan,
        }
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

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
        dst.parent.mkdir(parents=True, exist_ok=True)
        tmp = dst.with_name(f"{dst.name}.tmp.{os.getpid()}")
        tmp.write_text(content, encoding="utf-8")
        os.chmod(tmp, mode)
        os.replace(tmp, dst)
        rendered_paths.append(str(dst))

    for name in (
        "pre_invocation_fast.sh",
        "ag_memory_hook.py",
        "ag_memory_mcp.py",
        "ag_memory_gc_gate.py",
        "ag_memory_cli.py",
        "install.py",
    ):
        p = bin_dir / name
        if p.exists():
            os.chmod(p, 0o755)

    shutil.copy2(gate_src, gate_dst)
    os.chmod(gate_dst, 0o755)
    gate_sha = _sha256_file(gate_dst)
    if _sha256_file(gate_src) != gate_sha:
        raise RuntimeError("gate mirror checksum mismatch")

    mig_res = migrate_all(data_dir, dry_run=False) if args.migrate else None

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
        "python": python_bin,
    }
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
