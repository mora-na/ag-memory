# ag-memory v10.0.0 Reference (Schema v10 / Config v4 / Envelope v4): Dreaming, Gates & Rollback

## Core Architecture (v9 → v10 Native Convergence)
- **Zero-Search `PreInvocation`**: `SessionStart` injects a 3-Zone `<ag-memory-index>` (`<= 2400` chars: Z1 Pinned/Conflicts, Z2 Hot Top-12, Z3 Keyword-Annotated Module Atlas). `PreInvocation` performs zero FTS search and re-injects only on `/compact` signals (S1–S4), `critical_epoch` changes, or debounced `index_epoch` changes (`>= 300s || turn_delta >= 3`).
- **Single-Source DreamWorkPlan (`gc::work_plan`)**: `gc-gate`, `prepare_dream`, `commit_dream`, and `gc-now --dry-run` share `plan_project_dream_work()`. Strongly typed `DreamTask` (`ResolveMissingAnchor`, `VerifyModifiedAnchor`, `VerifyUnverifiedTtl`, `EnrichAliases`, `DedupLowRisk`) strictly filters `pinned == false`; `HumanAttentionSummary` (`open_conflicts`, `pinned_drifted`, `pin_proposals`) is hard-isolated and never triggers `drift_due`.
- **Priority Tiers & Run-Keyed FSM (`gc::fsm`)**: Explicit `DispatchPriorityTier` (`WalDue > DriftDue > PeriodicAuditDue`) eliminates `oldest_eligible_ts=0` starvation. `gc_leases.dispatch_run_id` and `settle_dispatch_run()` provide a single CAS settlement head across `prepare_dream` (no work), `commit_dream` (`final_batch || !has_more_batches`), and `gc-gate` reconciliation. `mark_gc_complete` is removed completely.
- **Independent Governance Cooldown**: Pure-governance zero-progress runs enter exponential cooldown (`24h → 72h → 168h` via `gc.governance_cooldown_hours`, logged as `decision='governance_cooldown'`). Cooldown breaks immediately on `wal_due`, live `gov_work_digest != last_gov_digest`, cooldown expiry, or `--trigger=manual`.
- **Unified Zero-Blind-Wash Verification & `PathExists` Anchors**: `verify`, `mutate(update, verify_ok=true)`, `resolve_conflict(DRIFT-M-*, dismiss)`, and `commit_dream(verifications)` share `op_verify_or_reanchor_in_tx()` (plus `trg_anchor_pin_bi/bu/bd` DB triggers on `memory_anchors`). Auxiliary paths on symbol-anchored memories bind `AnchorKind::PathExists` (`path_exists`) to suppress `FileModified` noise; `memory_state.last_checked_at` decouples `tier0_sweep` polling from `verified_at`.
- **Single-Track Pathless Review**: `drift.pathless_review_days` and `REVIEW-M-*` are removed; all anchorless/global review flows uniformly through `drift.review_ttl_days` (`unverified_ttl`).
- **5 Memory Kinds**: `decision`, `gotcha`, `architecture`, `convention`, `runbook`.
- **Statuses**: `active`, `cold_archived`, `archived`, `superseded`, `conflict`.
- **Drift Statuses**: `ok`, `file_modified`, `symbol_modified`, `symbol_missing`, `path_missing`, `unverified_ttl`.

## Quality & Scope Gates
- **Body Information Gain (`quality_gate.rs`)**: Strips CN/EN boilerplate prefixes and compares `body` against `title + summary + why_context + paths + symbols`. Interactive `record` strips redundant bodies (`containment >= 0.85`); `commit_dream` hard-rejects template parrots (`REJECTED_TEMPLATE_PARROT`), tautological why (`REJECTED_TAUTOLOGICAL_WHY`), and `>= 0.90` same-kind non-pinned near-duplicates (`REJECTED_DREAM_NEAR_DUP`).
- **Scope Mismatch**: Flags project-scoped memories without existing repo-relative paths that reference host paths (`~/`, `~/.gemini/`, `/opt/homebrew/`, etc.) or `>= 2` global toolchain keywords (even when `symbols` is non-empty).

## CAS Reconciliation Tickets
- High-similarity interactive writes return `action: "reconcile_required"` with a 10-minute `reconcile_token` and candidate snapshots (`id`, `title`, `revision`, `drift_status`).
- Resolve with `reconcile_mode="supersede"` (`target_id` + `expected_revision`) or `reconcile_mode="keep_both"` (`reconcile_token` + `distinct_reason`).

## Sandboxed Sidecar & Rollback
- `doctor --fix` repairs SQLite/FTS/schema state and trashes orphan `-wal`/`-shm` sidecar files under `${DATA_DIR}` without modifying `~/.gemini/config/**`.
- Default Dreaming model is `gc.model = "gemini-helium-low"`. `doctor` validates `sidecar.json` matches `gc.model`, effective `gc.cron`/`gc.cron_tz`, `allows_user_interactions: false`, `mcp(ag-memory_store/gc_ops)`, contains `{DISPATCH_RUN_ID}`, and omits `mark_gc_complete`.
- `commit_dream` returns progress-gated `has_more_batches = eligible_sessions_remaining > 0 || (governance_progressed && !post_plan.triggerable_tasks.is_empty())`, `verified_ids`, `verification_rejected`, and `settle_outcome`.
- Use `doctor --sync-sidecar` explicitly to re-render `sidecar.json` with `gc.model`, `allows_user_interactions: false`, and parent-prefix deduplicated `read_only_paths`.
- Cross-version rollback (`v10 → v9`) restores all 3 planes (`runtime.db`, `telemetry.db`, `config.toml`, `synonyms.toml`, and `vaults/*.db`) from `backups/pre-v10-<ts>/` after moving v10 files via `safe-trash`.
