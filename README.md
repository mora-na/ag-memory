# ag-memory (v10.0.0 Native Rust / Schema v10)

Pure offline, zero-ML, zero-network single native Rust binary (`bin/ag-memory`) providing dual-scope (project + global) memory for Antigravity backed by 3-plane `STRICT` SQLite WAL/FTS5, a 3-Zone Index Map, lexical + `PathExists` code anchors, quality & scope gates, and run-keyed evidence-backed Dreaming.

## Architecture

- **7-Crate Acyclic Workspace**:
  `ag-mem-types` -> `ag-mem-text` -> `ag-mem-store` -> `ag-mem-engine` -> `ag-mem-hooks` + `ag-mem-mcp` -> `ag-mem-cli` (`bin/ag-memory`).
- **Single Canonical Data Root**: `--data-dir > $AG_MEMORY_DIR > $XDG_DATA_HOME/ag-memory > ~/.local/share/ag-memory` (never reads `$PLUGIN_DATA`).
- **3-Plane `STRICT` SQLite Storage (Schema v10, Config v4)**:
  - `vaults/__global__.db` & `vaults/<slug>-<pid8>.db`: `vault_meta`, `memories` (unified active/cold_archived/conflict/archived/superseded lifecycle, zero `layer` column, `kind != 'episode'`), `memory_state` (incl. `last_checked_at` decoupled from `verified_at`), `memory_anchors` (lexical + `PathExists` code anchors), `memory_scopes`, `reconcile_tickets` (CAS dedup reconciliation), active-only `memory_search_index` + `memories_fts`, `gc_leases` (run-keyed via `dispatch_run_id`), `wal_events`, `wal_episodes` + `wal_staging_fts`, `wal_idempotency`.
  - `runtime.db`: `runtime_meta` (KV incl. `global_last_sweep_at`), `projects`, `project_roots` (canonical URL normalization & `ProjectRootQualificationGate`), `session_seen` (3-Zone index hash & compact recovery state), `pending_cmds`, `coord_leases`, FK-enforced `gc_state` (run-keyed settlement, independent governance cooldown, `last_gov_digest`, `last_audit_at`).
  - `telemetry.db`: `telemetry_meta`, `events`, `tool_metrics` (Zone-3 prefetched vs blind edits), `gc_runs`.
- **Clean-Slate Recall & Hook Pipeline**:
  - `SessionStart` injects a bounded 3-Zone `<ag-memory-index>` map (≤ 2400 chars) + dual-channel notice (24h throttled).
  - `PreInvocation` performs **zero** full-text search on ordinary turns (O(1) `{}` fast path) and only re-injects the index map on `/compact` signals (S1–S4), `critical_epoch` changes, or debounced `index_epoch` changes (`>= 300s || turn_delta >= 3`).
  - `PostToolUse` tracks Zone-3 prefetched vs blind edits; `Stop` enforces 4-gate `research_conclusion` capture (max 3/session).
- **Quality, Scope, Dreaming & Lifecycle Gates**:
  - Body info-gain & scope-mismatch gates reject template parroting, tautological `why_context`, and mis-scoped writes; `commit_dream` also rejects `>= 0.90` same-kind non-pinned near-duplicates.
  - Priority-tiered, run-keyed Dreaming (`WalDue > DriftDue > PeriodicAuditDue`) with Envelope v4, independent exponential governance cooldown (`24h -> 72h -> 168h`), and hard-isolated `human_attention`.
  - Single-track P4 `review_ttl_days` (`unverified_ttl`, 0.80× penalty, cleared via `verify` or CAS `commit_dream(verifications)`) and P11 7-condition 120d/180d `cold_archived` (pinned immune, restored via `unarchive` / `mutate(action="restore")`).
  - Zero silent near-dup concatenation (`reconcile_required` CAS tickets) and zero-blind-wash verification (`op_verify_or_reanchor_in_tx` + `read_code_slice` ≤80 lines / 4KB / redacted).
- **Zero `DROP TRIGGER` Pin Immutability**: `ag_pin_admin_ok()` registered with `SQLITE_UTF8 | SQLITE_INNOCUOUS` protects both `memories` and `memory_anchors` (`trg_anchor_pin_*`), unlocked only via RAII `HumanPinGuard` on verified human TTY CLI.

## Build & Install

Prerequisite: `Rust >= 1.80`.

```bash
cargo build --release
./target/release/ag-memory install --source . --target ~/.gemini/config/plugins/ag-memory
~/.gemini/config/plugins/ag-memory/bin/ag-memory config show --effective
~/.gemini/config/plugins/ag-memory/bin/ag-memory doctor --gitleaks --source-dir . --plugin-dir ~/.gemini/config/plugins/ag-memory
~/.gemini/config/plugins/ag-memory/bin/ag-memory diagnose --workspace .
```

Pass `--no-sidecar` to `install` if `agentapi` is not installed in your environment.

## CLI Matrix

- **Runtime**: `hook <session-start|pre-invocation|post-tool-use|stop>`, `mcp`, `gc-gate [--trigger=cron|manual] [--force] [--project-id]`
- **Diagnostics & Dreaming**: `diagnose [--days 14]`, `gc-now [--force] [--dry-run]`, `verify <M-id>`, `unarchive <M-id>`
- **Project Governance**: `init-project [dir]`, `project <merge|prune-unqualified [--dry-run]>`
- **Human Pin Admin (verified TTY only)**: `pin`, `unpin`, `add-pin`, `review-pins [--scope global]`, `resolve-conflict --keep-pin`
- **Read / Write / Synonyms**: `search`, `get`, `record`, `archive`, `conflicts`, `resolve-conflict`, `synonyms <check|show|init|test>`
- **Ops & Disaster Recovery**: `init`, `status`, `audit`, `stats`, `logs`, `sweep`, `gc-prune`, `reindex`, `backup [--include-telemetry]`, `restore <backup_dir> [--dry-run] [--vault <name>]`, `export`, `import [--restore-pinned]`, `config <show [--effective]|path|validate|set|unset|reset>`, `doctor [--fix] [--sync-sidecar] [--gitleaks] [--plugin-dir <dir>] [--source-dir <repo>] [--sidecar-dir <dir>]`, `install` (alias: `install-plugin`)

Configuration lives in `${DATA_DIR}/config.toml` (sparse `config_version = 4`, `deny_unknown_fields`), and optional hot-reloaded synonym groups live in `${DATA_DIR}/synonyms.toml`. See [docs/OPERATIONS.md](docs/OPERATIONS.md) for Schema v10 details, `sidecar_sandbox` syncing, Dreaming, pin approval, and `backups/pre-v10-*` 3-plane rollback runbooks.
