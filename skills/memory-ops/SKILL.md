---
name: memory-ops
description: >-
  project and temporal memory maintenance workflow (Tier-0 lexical anchor &
  cold-archive sweep, cross-project attribution rescue/transfer/WAL rehome,
  Dreaming prepare/read_code_slice/commit, conflict & drift arbitration, and
  Schema v12 diagnostics). Use when asked to organize/GC project memory, audit
  drift or split-brain attribution, resolve conflicts, restore cold-archived
  memories, or inspect ag-memory health.
---

# Project Memory Operations (`memory-ops` — v10.2.1 / Schema v12 / Config v4 / Envelope v5)

See [dreaming-and-v11.md](references/dreaming-and-v11.md) for Schema v12 layered `TypeSignature` anchors, server-authoritative Envelope v5 Dreaming FSM, evidence ledger verification gate, turn-boundary quiescence, savepoint-isolated commits, Schema v11 native cross-project attribution, and 3-plane rollback details.

1. **Inspect & Diagnose**:
   - Call `inspect(action="status|audit|list_conflicts|diagnose|metrics|gc_runs", workspace_path="<repo>")` or read `memory://projects`, `memory://project/<id>/index`, `memory://project/<id>/diagnose`.
   - Key diagnostics: `zone3_blind_edit_rate`, `quality_gate_rejects`, `cold_archived_count`, `unverified_ttl_count`, `split_wal_conversations`, `cross_project_memory_candidates`, `cross_project_redirects`, `cross_project_rehomed_wal`, `cross_project_transfers`, `unqualified_project_vaults`, and `gc_state`.
2. **Tier-0 Sweep, Cross-Project Rescue & P4/P11 Maintenance**:
   - Call `gc_ops(action="tier0_sweep", workspace_path="<repo>")` to verify pure-Rust lexical (`TypeSignature` + `SymbolBlock` incl. Java fields/constants, Rust enum variants, JS/TS/Vue exports) + `PathExists` anchors, auto-upgrade legacy zero-`end_line` / class-level symbol anchors, detect 3-layer Squash/Rebase merges, rescue `PathMissing` memories matching a unique sibling project (`relocate_candidates` defers stale auto-archive), mark `review_ttl_days` unverified memories as `unverified_ttl`, and cold-archive 120d/180d zero-hit non-pinned memories plus stale `unverified_ttl` cards with no recent hits/useful feedback (`cold_archived`).
3. **Dreaming (`prepare_dream` -> `read_code_slice` -> `commit_dream`)**:
   - Call `gc_ops(action="prepare_dream", workspace_path="<repo>", dispatch_run_id="<optional>", limit=200)` (auto-picks project — including `__global__` at `PeriodicAuditDue` when global `unverified_ttl` work is due — by `WalDue > DriftDue > PeriodicAuditDue`; embeds `summary`/`why_context`/`body` on `VerifyModifiedAnchor` tasks; skips un-rehomed split WAL sessions before partitioning/pruning).
   - If `lease_id` is `null`, stop with `NO_WORK`.
   - When verifying drifted anchors with `evidence_status` in `partial|omitted`, call `gc_ops(action="read_code_slice", lease_id=..., rel_path=..., start_line=..., max_lines<=100)` (default `80`, sandboxed, non-secret, `<= 8 KB`; follow `next_start_line` when `truncated==true` or `missing_ranges`/`suggested_slice` from `commit_dream`).
   - Commit via `gc_ops(action="commit_dream", lease_id=..., upserts=..., archive_ids=[], alias_patches=[], low_risk_merges=[], verifications=[])` — omit `final_batch` on normal batches so the server settles automatically when work is exhausted or batch budget is reached. `search_aliases` accepts either a string or string array. `SymbolModified` verifications require full evidence or `read_code_slice` coverage for every modified anchor (rejections include `covered_lines`, `required_lines`, `missing_ranges`, and `suggested_slice`). Strict gates hard-reject template parrots (`REJECTED_TEMPLATE_PARROT`), tautological `why_context` (`REJECTED_TAUTOLOGICAL_WHY`), host-global scope mismatches (`DROPPED_SCOPE_MISMATCH`), foreign-repository sessions (`REJECTED_FOREIGN_PROJECT`), and `>= 0.90` same-kind non-pinned near-duplicates (`REJECTED_DREAM_NEAR_DUP`). Business errors isolate per item via SQLite savepoints (`rejected_items`) on `upserts`, `archive_ids` (valid `M-*` IDs), and `verifications` (with per-item guard isolation on `alias_patches` and `low_risk_merges`), while `PinnedImmutable` and malformed non-`M-*` `InvalidArchiveId` on `archive_ids` remain hard whole-batch rejections.
4. **Conflict, Drift, Transfer & Lifecycle Arbitration**:
   - `mutate(action="transfer", workspace_path="<src>", target_workspace_path="<dst>", memory_id="M-...")` relocates a non-pinned memory (two-phase create-then-archive; never exposes `keep_pin` on MCP).
   - `mutate(action="resolve_conflict", conflict_id="M-..."|"DRIFT-M-...", resolution_action="dismiss"|"relocate_scope"|"supersede", resolution=...)`. `DRIFT-M-*` Dismiss uses unified `op_verify_or_reanchor_in_tx`.
   - `mutate(action="restore", memory_id="M-...")` unarchives `cold_archived` back to `active` and rebuilds anchors + FTS.
5. **CLI Administration (Human Terminal)**:
   - `ag-memory doctor [--fix] [--check-attribution] [--sync-sidecar] [--gitleaks]` (reports `operational_health`: bloated `-wal` files, `legacy_zero_end_line_anchors`, `terminal_pending_cmds`, `verification_evidence_rejected_24h`, `zone3_blind_edit_rate_7d`, `active_path_missing_count`, `non_auto_backups`, `unregistered_telemetry_slugs`; `--fix` repairs DB/FTS, expires/prunes stale `pending_cmds`, upgrades legacy `end_line=0` symbol anchors, and runs `WAL TRUNCATE` checkpoints), `memory transfer <id> --from <src> --to <dst> [--keep-pin]`, `wal rehome [--conv <id>] [--from <src>] [--to <dst>] [--dry-run]`, `install`, `init-project [dir]`, `verify <id>`, `unarchive <id>`, `gc-now --dry-run`, `gc-gate --trigger=manual -- ...`, `project merge <src> <dst>`, `project prune-unqualified`, `backup [--include-telemetry]`, `restore <backup_dir> [--dry-run]`, `review-pins`, `pin`, `unpin`, `add-pin`, `config`, `synonyms`, `export`, `import`.
