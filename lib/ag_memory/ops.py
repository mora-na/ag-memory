"""Thin re-export facade preserving v2/v3 compatibility across MCP, Hooks, GC gate, and CLI."""

from __future__ import annotations

from .drift import check_memory_drift, tier0_sweep
from .gc_ops import (
    _reclaim_expired_leases,
    commit_batch,
    gc_prune,
    list_open_conflicts_with_slices,
    prepare_batch,
    project_lock,
    reclaim_expired_leases,
    resolve_conflict,
)
from .memory_crud import (
    _clean_paths,
    _content_hash,
    _json_list,
    _upsert_conflict_alert,
    archive_memory,
    export_memories,
    get_memories_and_wal,
    get_status,
    import_memories,
    normalize_default_branch_scopes,
    normalize_scope_branch,
    record_memory,
    resolve_project_for_op,
    set_pin_state,
)

__all__ = [
    "_clean_paths",
    "_content_hash",
    "_json_list",
    "_reclaim_expired_leases",
    "_upsert_conflict_alert",
    "archive_memory",
    "check_memory_drift",
    "commit_batch",
    "export_memories",
    "gc_prune",
    "get_memories_and_wal",
    "get_status",
    "import_memories",
    "list_open_conflicts_with_slices",
    "normalize_default_branch_scopes",
    "normalize_scope_branch",
    "prepare_batch",
    "project_lock",
    "reclaim_expired_leases",
    "record_memory",
    "resolve_conflict",
    "resolve_project_for_op",
    "set_pin_state",
    "tier0_sweep",
]
