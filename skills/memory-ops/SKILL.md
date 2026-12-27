---
name: memory-ops
description: >-
  Project and temporal memory maintenance workflow (Tier-0 lexical anchor &
  cold-archive sweep, Dreaming prepare/read_code_slice/commit, conflict & drift
  arbitration, and v9 diagnostics). Use when asked to organize/GC project memory,
  audit drift, resolve conflicts, restore cold-archived memories, or inspect
  ag-memory health.
---

# Project Memory Operations (`memory-ops` — Rust v9.0.0 / Schema v9)

See [dreaming-and-v9.md](references/dreaming-and-v9.md) for Schema v9 architecture, quality/scope gates, CAS reconciliation, and 3-plane rollback details.

1. **Inspect & Diagnose**:
   - Call `inspect(action="status|audit|list_conflicts|diagnose|metrics|gc_runs", workspace_path="<repo>")` or read `memory://projects`, `memory://project/<id>/index`, `memory://project/<id>/diagnose`.
   - Key v9 diagnostics: `zone3_blind_edit_rate`, `quality_gate_rejects`, `cold_archived_count`, `unverified_ttl_count`, `unqualified_project_vaults`.
2. **Tier-0 Sweep & P4/P11 Maintenance**:
   - Call `gc_ops(action="tier0_sweep", workspace_path="<repo>")` to verify pure-Rust lexical `code_anchor` hashes, detect 3-layer Squash/Rebase merges, mark 90d unverified global/anchorless memories as `unverified_ttl`, and conservatively cold-archive 120d/180d zero-hit non-pinned memories (`cold_archived`).
3. **Dreaming (`prepare_dream` -> `read_code_slice` -> `commit_dream`)**:
   - Call `gc_ops(action="prepare_dream", workspace_path="<repo>", limit=200)` (auto-picks project and defaults `model_tier` to `gc.model`, i.e., `gemini-helium-low`). Returns `sessions[]`, `related_memories[]` (`<= 6 KB`, max 12), `code_evidence[]` (`<= 8 KB`), and `maintenance_tasks[]`.
   - If `lease_id` is `null`, stop with `NO_WORK`.
   - When verifying drifted anchors, call `gc_ops(action="read_code_slice", lease_id=..., rel_path=..., start_line=..., max_lines<=80)` (sandboxed, non-secret, `<= 4 KB`).
   - Commit via `gc_ops(action="commit_dream", lease_id=..., upserts=..., archive_ids=[], alias_patches=[], low_risk_merges=[])`. Strict gates hard-reject template parrots (`REJECTED_TEMPLATE_PARROT`), tautological `why_context` (`REJECTED_TAUTOLOGICAL_WHY`), and host-global scope mismatches (`DROPPED_SCOPE_MISMATCH`).
   - Finish with `gc_ops(action="tier0_sweep", workspace_path=root_path, mark_gc_complete=true)`.
4. **Conflict, Drift & Lifecycle Arbitration**:
   - `mutate(action="resolve_conflict", conflict_id="M-..."|"DRIFT-M-..."|"REVIEW-M-...", resolution_action="dismiss"|"relocate_scope"|"supersede", resolution=...)`. `DRIFT-M-*` Dismiss runs live anchor verification first and refuses blind self-blessing.
   - `mutate(action="restore", memory_id="M-...")` unarchives `cold_archived` back to `active` and rebuilds anchors + FTS.
5. **CLI Administration (Human Terminal)**:
   - `ag-memory doctor [--fix] [--sync-sidecar] [--gitleaks]`, `install`, `init-project [dir]`, `verify <id>`, `unarchive <id>`, `project merge <src> <dst>`, `project prune-unqualified`, `backup [--include-telemetry]`, `restore <backup_dir> [--dry-run]`, `review-pins`, `pin`, `unpin`, `add-pin`, `config`, `synonyms`, `export`, `import`.
