"""Public re-export facade for ag-memory v6 (private _ helpers removed)."""

from __future__ import annotations

from .drift import (
    check_memory_drift,
    spawn_detached_sweep,
    tier0_sweep,
    try_acquire_sweep_lock,
)
from .gc_ops import (
    audit_project_memories,
    commit_batch,
    gc_prune,
    list_open_conflicts_with_slices,
    prepare_batch,
    project_lock,
    reclaim_expired_leases,
    release_lease,
    renew_lease,
    resolve_conflict,
)
from .memory_crud import (
    archive_memory,
    export_memories,
    get_memories_and_wal,
    get_status,
    import_memories,
    list_pin_proposals,
    normalize_default_branch_scopes,
    normalize_scope_branch,
    propose_pin_memory,
    record_memory,
    record_memory_feedback,
    reindex_fts,
    reindex_project_vectors,
    resolve_project_for_op,
    review_pin_proposal,
    set_pin_state,
    update_memory,
)
from .migrations import rollback_from_backup
from .recall import search_global_memories

__all__ = [
    "archive_memory",
    "audit_project_memories",
    "check_memory_drift",
    "commit_batch",
    "export_memories",
    "gc_prune",
    "get_memories_and_wal",
    "get_status",
    "import_memories",
    "list_open_conflicts_with_slices",
    "list_pin_proposals",
    "normalize_default_branch_scopes",
    "normalize_scope_branch",
    "prepare_batch",
    "project_lock",
    "propose_pin_memory",
    "reclaim_expired_leases",
    "record_memory",
    "record_memory_feedback",
    "reindex_fts",
    "reindex_project_vectors",
    "release_lease",
    "renew_lease",
    "resolve_conflict",
    "resolve_project_for_op",
    "review_pin_proposal",
    "rollback_from_backup",
    "search_global_memories",
    "set_pin_state",
    "spawn_detached_sweep",
    "tier0_sweep",
    "try_acquire_sweep_lock",
    "update_memory",
]
