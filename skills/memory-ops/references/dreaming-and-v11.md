# ag-memory v10.0.0 Reference (Schema v11 / Config v4 / Envelope v4): Attribution, Dreaming, Gates & Rollback

## Core Architecture (Schema v10 → v11 Native Cross-Project Attribution)
- **Normalized Session State (`session_seen` + `session_projects`)**: `session_seen` holds conversation-wide fields (15 cols), while `session_projects` tracks per-`(conv_hash, project_id)` activity, `flushed_why_seq`, `last_failed_cats`, `queried_paths`, and 3-Zone index epoch/hash/turn/step/ts. Cross-project work in Container A targeting Project B never collides on cursors or index epochs.
- **Native L1–L4 Attribution SSOT (`ag_mem_store::attribution`)**:
  - **L1 (Explicit Paths)**: `write_file`/`edit_file`, `exit_plan_mode`, and `Stop` conclusions route through `resolve_paths_to_projects` (component-aware longest prefix over registered `project_roots`, then walk-up existing ancestor with `fallback_ws=None`, policy-checked, deduplicated by `project_id`).
  - **L2 (Command CWD Hints)**: `analyze_command` extracts `env -C`, `uv --directory/--project`, `cd`, etc., with `TechStack` guard.
  - **L3 (Session Edit Affinity)** & **L4 (Container Fallback)**: gated by `tech_stacks_compatible` so mismatched stacks (e.g. `cargo test` inside a Java repo) never pollute the container vault.
- **Dynamic Pivot `PreInvocation`**: On `inv_num == 0` routes via L1 or recent edit; on `inv_num > 0` triggers `dynamic_pivot_backfill` (with `include_notices = false`) when edits pivot to a sibling project.
- **Pre-Lock Ownership Gate & Sorted Dual Locks**: `ScopeLockTable` acquires sorted vault locks before `dispatch_tool_with_meta`. `record` auto-redirects S1/S2 `UniqueForeign` only when `workspace_path`-only (no `project_id`, no `supersedes_id`/`target_id`, `!pinned`, policy allows target) and emits `PROJECT_AUTO_REDIRECTED`; otherwise fails closed with `CROSS_PROJECT_MISMATCH`. `mutate(update)` rejects foreign S1/S2 paths before `clean_paths`. `commit_dream` rejects foreign S1/S2/S3 items pre-TX as `REJECTED_FOREIGN_PROJECT`.
- **Two-Phase Crash-Safe WAL Rehome (`gc::rehome`)**: Guarded by dedicated non-blocking `coord_leases("wal_rehome")`; detects split-brain pending WAL sessions, skips dispatched/leased/policy-blocked convs, inserts idempotent target rows (`rehome:{src_pid}:{old_id}` + `_rehomed_from`), marks source rows `'pruned'`, syncs `pending_cmds` and `pending_wal_count`. `prepare_dream` filters un-rehomed split convs before partitioning/pruning.
- **Cross-Project Tier-0 Rescue & Formal Transfer (`ops::transfer`)**: `tier0_sweep` probes sibling projects via `probe_sibling_projects_for_rel_paths` **before** Step 1b auto-archives stale `PathMissing` memories; matches defer auto-archive and emit `relocate_candidates`. Relocate formally via `mutate(action="transfer", target_workspace_path|target_project_id)` (never exposes `keep_pin` on MCP) or `ag-memory memory transfer <id> --from <src> --to <dst> [--keep-pin]`.

## Core Runtime (Inherited from Schema v10)
- **Zero-Search `PreInvocation`**: `SessionStart` injects a 3-Zone `<ag-memory-index>` (`<= 2400` chars: Z1 Pinned/Conflicts, Z2 Hot Top-12, Z3 Keyword-Annotated Module Atlas). `PreInvocation` performs zero FTS search and re-injects only on `/compact` signals (S1–S4), `critical_epoch` changes, dynamic pivot backfills, or debounced `index_epoch` changes (`>= 300s || turn_delta >= 3`).
- **Single-Source DreamWorkPlan (`gc::work_plan`)**: `gc-gate`, `prepare_dream`, `commit_dream`, and `gc-now --dry-run` share `plan_project_dream_work()`. Strongly typed `DreamTask` strictly filters `pinned == false`; `HumanAttentionSummary` is hard-isolated and never triggers `drift_due`.
- **Priority Tiers & Run-Keyed FSM (`gc::fsm`)**: Explicit `DispatchPriorityTier` (`WalDue > DriftDue > PeriodicAuditDue`). `gc_leases.dispatch_run_id` and `settle_dispatch_run()` provide a single CAS settlement head.
- **Independent Governance Cooldown**: Pure-governance zero-progress runs enter exponential cooldown (`24h → 72h → 168h` via `gc.governance_cooldown_hours`). Cooldown breaks immediately on `wal_due`, live `gov_work_digest != last_gov_digest`, cooldown expiry, or `--trigger=manual`.
- **Unified Zero-Blind-Wash Verification & `PathExists` Anchors**: `verify`, `mutate(update, verify_ok=true)`, `resolve_conflict(DRIFT-M-*, dismiss)`, and `commit_dream(verifications)` share `op_verify_or_reanchor_in_tx()` (plus `trg_anchor_pin_bi/bu/bd` DB triggers on `memory_anchors`).
- **5 Memory Kinds**: `decision`, `gotcha`, `architecture`, `convention`, `runbook`.
- **Statuses**: `active`, `cold_archived`, `archived`, `superseded`, `conflict`.
- **Drift Statuses**: `ok`, `file_modified`, `symbol_modified`, `symbol_missing`, `path_missing`, `unverified_ttl`.

## Quality, Ownership & Scope Gates
- **Body Information Gain (`quality_gate.rs`)**: Strips CN/EN boilerplate prefixes. Interactive `record` strips redundant bodies (`containment >= 0.85`); `commit_dream` hard-rejects template parrots (`REJECTED_TEMPLATE_PARROT`), tautological why (`REJECTED_TAUTOLOGICAL_WHY`), `>= 0.90` same-kind non-pinned near-duplicates (`REJECTED_DREAM_NEAR_DUP`), and foreign-repo memories (`REJECTED_FOREIGN_PROJECT`).
- **Scope Mismatch**: Flags project-scoped memories without existing repo-relative paths that reference host paths (`~/`, `~/.gemini/`, `/opt/homebrew/`, etc.) or `>= 2` global toolchain keywords.

## CAS Reconciliation Tickets
- High-similarity interactive writes return `action: "reconcile_required"` with a 10-minute `reconcile_token` and candidate snapshots (`id`, `title`, `revision`, `drift_status`).
- Resolve with `reconcile_mode="supersede"` (`target_id` + `expected_revision`) or `reconcile_mode="keep_both"` (`reconcile_token` + `distinct_reason`).

## Sandboxed Sidecar, Attribution Doctor & Rollback
- `doctor --fix` repairs SQLite/FTS/schema state and trashes orphan `-wal`/`-shm` sidecar files under `${DATA_DIR}` without modifying `~/.gemini/config/**` and **never** auto-transfers formal memories.
- `doctor --check-attribution` audits split-brain WAL sessions and cross-project `PathMissing` relocate candidates; adding `--fix` runs `reconcile_split_wal_sessions` only and prints suggested `ag-memory memory transfer` commands.
- Default Dreaming model is `gc.model = "gemini-helium-low"`. `doctor` validates `sidecar.json` matches `gc.model`, effective `gc.cron`/`gc.cron_tz`, `allows_user_interactions: false`, `mcp(ag-memory_store/gc_ops)`, contains `{DISPATCH_RUN_ID}`, and omits `mark_gc_complete`.
- Use `doctor --sync-sidecar` explicitly to re-render `sidecar.json` with `gc.model`, `allows_user_interactions: false`, and parent-prefix deduplicated `read_only_paths`.
- Cross-version rollback (`v11 → v10`) restores all 3 planes (`runtime.db`, `telemetry.db`, `config.toml`, `synonyms.toml`, and `vaults/*.db`) from `backups/pre-v11-<ts>/` after moving v11 files via `safe-trash`.
