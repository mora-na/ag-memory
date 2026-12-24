#!/usr/bin/env python3
"""Thin lifecycle hook entrypoint/dispatcher for ag-memory (SessionStart, PreInvocation, PostToolUse, Stop)."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

_LIB_DIR = str(Path(__file__).resolve().parent.parent / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from ag_memory.config import ensure_fallback_path
from ag_memory.hook_capture import (
    _handle_post_tool_use,
    _handle_stop,
    _read_cmd_exit_from_transcript,
)
from ag_memory.hook_recall import (
    _classify_isolation,
    _conv_hash,
    _fail_open,
    _handle_pre_invocation,
    _handle_session_start,
    _transcript_lacks_user_input,
)

ensure_fallback_path()

__all__ = [
    "_classify_isolation",
    "_read_cmd_exit_from_transcript",
    "_transcript_lacks_user_input",
    "main",
]


def main() -> int:
    if len(sys.argv) < 2:
        _fail_open("other")
        return 0
    mode = sys.argv[1].strip().lower()
    t0 = time.monotonic()
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw and raw.strip() else {}
        if not isinstance(payload, dict):
            payload = {}
    except (ValueError, OSError):
        _fail_open(mode)
        return 0

    from ag_memory.db import (
        IncompatibleSchemaError,
        SchemaMigrationRequiredError,
        get_data_dir,
    )
    from ag_memory.telemetry import log_event

    data_dir = get_data_dir()
    meta: dict[str, Any] | None = None
    chash = _conv_hash(str(payload.get("conversationId") or "")) if payload.get("conversationId") else ""
    try:
        if mode == "session-start":
            meta = _handle_session_start(payload, data_dir)
        elif mode == "pre-invocation":
            meta = _handle_pre_invocation(payload, data_dir)
        elif mode == "post-tool-use":
            meta = _handle_post_tool_use(payload, data_dir)
        elif mode == "stop":
            meta = _handle_stop(payload, data_dir)
        else:
            _fail_open(mode)
    except (IncompatibleSchemaError, SchemaMigrationRequiredError) as exc:
        log_event(
            data_dir,
            f"hook:{mode}",
            "schema_guard",
            level="warn",
            conv_hash=chash,
            duration_ms=(time.monotonic() - t0) * 1000.0,
            outcome="fail_open",
            error=f"{type(exc).__name__}: {exc}",
        )
        _fail_open(mode)
    except Exception as exc:  # noqa: BLE001 — fail-open boundary keeps hook non-blocking
        log_event(
            data_dir,
            f"hook:{mode}",
            "hook_error",
            level="error",
            conv_hash=chash,
            duration_ms=(time.monotonic() - t0) * 1000.0,
            outcome="fail_open",
            error=f"{type(exc).__name__}: {exc}",
        )
        _fail_open(mode)
    else:
        if meta and not meta.get("skip_log"):
            log_event(
                data_dir,
                f"hook:{mode}",
                mode,
                project_id=str(meta.get("project_id") or ""),
                slug=str(meta.get("slug") or ""),
                conv_hash=str(meta.get("conv_hash") or ""),
                duration_ms=(time.monotonic() - t0) * 1000.0,
                outcome=str(meta.get("outcome") or "ok"),
                details=meta.get("details"),
            )
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
