# ag-memory v9.0.0 Reference: Dreaming, Gates & Rollback

## Core Changes from v8 to v9
- **Zero-Search `PreInvocation`**: `SessionStart` injects a 3-Zone `<ag-memory-index>` (`<= 2400` chars: Z1 Pinned/Conflicts, Z2 Hot Top-12, Z3 Keyword-Annotated Module Atlas). `PreInvocation` performs zero FTS search and re-injects only on `/compact` signals (S1–S4), `critical_epoch` changes, or debounced `index_epoch` changes (`>= 300s || turn_delta >= 3`).
- **Removed Concepts**: Legacy episode/layer distinctions, auto-optimizer tuning policies, learned vocab noise mining, and silent near-dup concatenation are removed.
- **5 Memory Kinds**: `decision`, `gotcha`, `architecture`, `convention`, `runbook`.
- **Statuses**: `active`, `cold_archived`, `archived`, `superseded`, `conflict`.
- **Drift Statuses**: `ok`, `file_modified`, `symbol_modified`, `symbol_missing`, `path_missing`, `unverified_ttl`.

## Quality & Scope Gates
- **Body Information Gain (`quality_gate.rs`)**: Strips CN/EN boilerplate prefixes and compares `body` against `title + summary + why_context + paths + symbols`. Interactive `record` strips redundant bodies (`containment >= 0.85`); `commit_dream` hard-rejects template parrots (`REJECTED_TEMPLATE_PARROT`) and tautological why (`REJECTED_TAUTOLOGICAL_WHY`).
- **Scope Mismatch**: Flags project-scoped memories without existing repo-relative paths that reference host paths (`~/`, `~/.gemini/`, `/opt/homebrew/`, etc.) or `>= 2` global toolchain keywords (even when `symbols` is non-empty).

## CAS Reconciliation Tickets
- High-similarity writes return `action: "reconcile_required"` with a 10-minute `reconcile_token` and candidate snapshots (`id`, `title`, `revision`, `drift_status`).
- Resolve with `reconcile_mode="supersede"` (`target_id` + `expected_revision`) or `reconcile_mode="keep_both"` (`reconcile_token` + `distinct_reason`).

## Sandboxed Sidecar & Rollback
- `doctor --fix` repairs SQLite state without modifying `~/.gemini/config/**`.
- Default Dreaming model is `gc.model = "gemini-helium-low"` (lowest Helium tier; Antigravity automatically falls back to `flash` if unavailable). `doctor` reports `sidecar_config` drift if `sidecar.json` differs from `gc.model`, effective `gc.cron`/`gc.cron_tz`, lacks `allows_user_interactions: false`, or misses `mcp(ag-memory_store/gc_ops)` in `access_grants`.
- `commit_dream` returns `pending_wal_remaining`, `eligible_pending_wal_remaining`, `eligible_sessions_remaining`, and `has_more_batches` so unattended Dreaming skips redundant follow-up `prepare_dream` turns once eligible sessions are drained (even if hot-in-flight WAL remains).
- Use `doctor --sync-sidecar` explicitly to re-render `sidecar.json` with `gc.model`, `allows_user_interactions: false`, and parent-prefix deduplicated `read_only_paths`.
- Cross-version v9 -> v8 rollback restores all 3 planes (`runtime.db`, `telemetry.db`, `config.toml`, `synonyms.toml`, and `vaults/*.db`) from `backups/pre-v9-<ts>/` after moving v9 files via `safe-trash`.
