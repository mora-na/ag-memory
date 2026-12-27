# ag-memory (v8.0.0 Native Rust / Schema v8)

Pure offline, zero-ML, zero-network single native Rust binary (`bin/ag-memory`) providing dual-scope (project + global) memory for Antigravity backed by 3-plane `STRICT` SQLite WAL/FTS5 with native observability, diagnostics, Zero-Reindex learned vocab, and bounded self-regressive optimization.

## Architecture

- **7-Crate Acyclic Workspace**:
  `ag-mem-types` -> `ag-mem-text` -> `ag-mem-store` -> `ag-mem-engine` -> `ag-mem-hooks` + `ag-mem-mcp` -> `ag-mem-cli` (`bin/ag-memory`).
- **Single Canonical Data Root**: `--data-dir > $AG_MEMORY_DIR > $XDG_DATA_HOME/ag-memory > ~/.local/share/ag-memory` (never reads `$PLUGIN_DATA`).
- **3-Plane `STRICT` SQLite Storage (Schema v8)** (`PRAGMA journal_mode=WAL; synchronous=NORMAL; foreign_keys=ON; recursive_triggers=ON; trusted_schema=OFF; journal_size_limit=8388608;`):
  - `vaults/__global__.db` & `vaults/<slug>-<pid8>.db`: `vault_meta`, `memories` (`origin`, `ON DELETE RESTRICT` on `supersedes_id`), 1:1 `memory_state`, active-only `memory_search_index` + `memories_fts` + `memories_fts_vocab`, Zero-Reindex `vault_learned_vocab` (`cjk_compound`/`cooccur_alias`), domain-local `gc_leases`, `wal_events`, reverse-sliding `wal_episodes` + `wal_staging_fts`, `wal_idempotency`.
  - `runtime.db`: `runtime_meta` KV, `projects`, `project_roots` (worktree identity + primary root promotion), `session_seen` (3-state isolation, `pending_surfaced_json` FIFO queue for 100% Vault-RO `PreInvocation`), 4-state `pending_cmds`, `coord_leases`, FK-enforced `gc_state`, `tuning_policies` (dual-lane 7-state optimizer FSM).
  - `telemetry.db`: `telemetry_meta`, `events`, `recall_traces` (zero raw prompt text), `recall_outcomes` (Two-Tier MCP attribution + 3-Way root causes + multi-tab guard), `gc_runs` (100% execution audit).
- **Zero `DROP TRIGGER` Pin Immutability**: `ag_pin_admin_ok()` registered with `SQLITE_UTF8 | SQLITE_INNOCUOUS`, unlocked only via RAII `HumanPinGuard` on verified human TTY CLI.
- **Stage 0 Denoising, Continuous IDF Scoring & Zero-Reindex Vocab**: language-agnostic prompt denoiser & path extractor, continuous IDF, `SoftGeneric` OR starvation fix, `hit_count` feedback boost, small-table staging recall floor, and `PRAGMA data_version`-driven `VaultRoPool` refresh for `vault_learned_vocab`.
- **Unified GC Readiness & Bounded Self-Optimization**: `gc-gate --trigger=cron|manual` shares `evaluate_project_readiness` with `prepare_batch` (eliminating `NO_WORK` split-brain), drains `pending_surfaced_json`, logs every run to `gc_runs`, and steps the dual-lane optimizer (Lane A Recall Canary A/B + Watchdog; Lane B GC window tuning).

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
- **Observability & Auto-Tuning**: `diagnose [--days 14]`, `gc-now [--force] [--dry-run]`, `optimize <status|run|approve|rollback|freeze|unfreeze|reset> [--dry-run]`
- **Human Pin Admin (verified TTY only)**: `pin`, `unpin`, `add-pin`, `review-pins [--scope global]`, `resolve-conflict --keep-pin`
- **Read / Write / Synonyms**: `search`, `get`, `record`, `archive`, `conflicts`, `resolve-conflict`, `synonyms <check|show|init|test>`
- **Ops & Disaster Recovery**: `init`, `status`, `audit`, `stats`, `logs`, `sweep`, `gc-prune`, `reindex`, `backup [--include-telemetry]`, `restore [--dry-run] [--vault <name>]`, `export`, `import [--restore-pinned]`, `config <show [--effective]|path|validate|set|unset|reset>`, `doctor [--fix] [--gitleaks] [--source-dir <repo>]`, `install` (alias: `install-plugin`)

Configuration lives in `${DATA_DIR}/config.toml` (sparse `config_version = 2`, `deny_unknown_fields`), and optional hot-reloaded synonym groups live in `${DATA_DIR}/synonyms.toml`. See [docs/OPERATIONS.md](docs/OPERATIONS.md) for tuning, observability, Sidecar GC troubleshooting, pin approval, and `backups/pre-v8-*` rollback runbooks.
