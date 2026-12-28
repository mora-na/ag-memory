---
name: memory-ops
description: >-
  Project and temporal memory maintenance workflow (Tier-0 lexical anchor &
  cold-archive sweep, Dreaming prepare/read_code_slice/commit, conflict & drift
  arbitration, and v10 diagnostics). Use when asked to organize/GC project memory,
  audit drift, resolve conflicts, restore cold-archived memories, or inspect
  ag-memory health.
---

# Project Memory Operations (`memory-ops` — v10.0.0 / Schema v10 / Config v4 / Envelope v4)

See [dreaming-and-v10.md](references/dreaming-and-v10.md) for Schema v10 architecture, quality/scope gates, CAS reconciliation, run-keyed Dreaming settlement, and 3-plane rollback details.

1. **Inspect & Diagnose**:
   - Call `inspect(action="status|audit|list_conflicts|diagnose|metrics|gc_runs", workspace_path="<repo>")` or read `memory://projects`, `memory://project/<id>/index`, `memory://project/<id>/diagnose`.
   - Key diagnostics: `zone3_blind_edit_rate`, `quality_gate_rejects`, `cold_archived_count`, `unverified_ttl_count`, `unqualified_project_vaults`, and `gc_state` governance cooldown / `last_audit_at`.
2. **Tier-0 Sweep & P4/P11 Maintenance**:
   - Call `gc_ops(action="tier0_sweep", workspace_path="<repo>")` to verify pure-Rust lexical + `PathExists` anchors, detect 3-layer Squash/Rebase merges, mark `review_ttl_days` unverified global/anchorless memories as `unverified_ttl`, and conservatively cold-archive 120d/180d zero-hit non-pinned memories (`cold_archived`). `tier0_sweep` updates `last_checked_at` only and never pollutes `verified_at` or `gc_state`.
3. **Dreaming (`prepare_dream` -> `read_code_slice` -> `commit_dream`)**:
   - Call `gc_ops(action="prepare_dream", workspace_path="<repo>", dispatch_run_id="<optional>", limit=200)` (auto-picks project by `WalDue > DriftDue > PeriodicAuditDue` and defaults `model_tier` to `gc.model`, i.e., `gemini-helium-low`). Envelope v4 returns `sessions[]`, `related_memories[]` (`<= 6 KB`, max 12), deduplicated `code_evidence[]` (`<= 8 KB`), strongly typed `maintenance_tasks[]` (`<= 5`, no embedded snippets), `gov_work_digest`, and isolated `human_attention`.
   - If `lease_id` is `null`, stop with `NO_WORK`.
   - When verifying drifted anchors, call `gc_ops(action="read_code_slice", lease_id=..., rel_path=..., start_line=..., max_lines<=80)` (sandboxed, non-secret, `<= 4 KB`).
   - Commit via `gc_ops(action="commit_dream", lease_id=..., upserts=..., archive_ids=[], alias_patches=[], low_risk_merges=[], verifications=[], final_batch=...)`. Strict gates hard-reject template parrots (`REJECTED_TEMPLATE_PARROT`), tautological `why_context` (`REJECTED_TAUTOLOGICAL_WHY`), host-global scope mismatches (`DROPPED_SCOPE_MISMATCH`), and `>= 0.90` same-kind non-pinned near-duplicates (`REJECTED_DREAM_NEAR_DUP`). `verifications[]` (`{memory_id, expected_revision, reason?}`) runs isolated CAS re-anchoring without blind washing. `commit_dream` settles `gc_state` automatically when `final_batch=true || !has_more_batches`.
4. **Conflict, Drift & Lifecycle Arbitration**:
   - `mutate(action="resolve_conflict", conflict_id="M-..."|"DRIFT-M-...", resolution_action="dismiss"|"relocate_scope"|"supersede", resolution=...)`. `DRIFT-M-*` Dismiss uses unified `op_verify_or_reanchor_in_tx` and refuses blind self-blessing. (`REVIEW-M-*` is retired in favor of `unverified_ttl`.)
   - `mutate(action="restore", memory_id="M-...")` unarchives `cold_archived` back to `active` and rebuilds anchors + FTS without blind washing missing paths.
5. **CLI Administration (Human Terminal)**:
   - `ag-memory doctor [--fix] [--sync-sidecar] [--gitleaks]`, `install`, `init-project [dir]`, `verify <id>`, `unarchive <id>`, `gc-now --dry-run`, `gc-gate --trigger=manual -- ...`, `project merge <src> <dst>`, `project prune-unqualified`, `backup [--include-telemetry]`, `restore <backup_dir> [--dry-run]`, `review-pins`, `pin`, `unpin`, `add-pin`, `config`, `synonyms`, `export`, `import`.
