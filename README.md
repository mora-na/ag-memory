# ag-memory (v7.0.0 Native Rust / Schema v7)

Pure offline, zero-ML, zero-network single native Rust binary (`bin/ag-memory`) providing dual-scope (project + global) memory for Antigravity backed by 3-plane `STRICT` SQLite WAL/FTS5.

## Architecture

- **7-Crate Acyclic Workspace**:
  `ag-mem-types` -> `ag-mem-text` -> `ag-mem-store` -> `ag-mem-engine` -> `ag-mem-hooks` + `ag-mem-mcp` -> `ag-mem-cli` (`bin/ag-memory`).
- **Single Canonical Data Root**: `--data-dir > $AG_MEMORY_DIR > $XDG_DATA_HOME/ag-memory > ~/.local/share/ag-memory` (never reads `$PLUGIN_DATA`).
- **3-Plane `STRICT` SQLite Storage (Schema v7)** (`PRAGMA journal_mode=WAL; synchronous=NORMAL; foreign_keys=ON; recursive_triggers=ON; trusted_schema=OFF; journal_size_limit=8388608;`):
  - `vaults/__global__.db` & `vaults/<slug>-<pid8>.db`: `vault_meta`, `memories` (`ON DELETE RESTRICT` on `supersedes_id`), 1:1 `memory_state`, active-only `memory_search_index` (purified `idx_core` + `DSG2` version/numeric guards) + `memories_fts` + `memories_fts_vocab`, domain-local `gc_leases` (PID + `proc_start_us`), `wal_events`, reverse-sliding `wal_episodes` + `wal_staging_fts`, `wal_idempotency` (14d TTL).
  - `runtime.db`: `projects`, `project_roots` (worktree identity + primary root promotion), `session_seen` (3-state isolation, `pins_checked`, `has_file_edits` zero-write-lock subagent fast-path), 4-state `pending_cmds` (`pending|backgrounded|acked|expired`), `coord_leases` (`proc_pidinfo(PROC_PIDTBSDINFO)`), `gc_state` (explicit async Dispatch FSM: `idle|dispatched|timeout_reclaimed|spawn_failed`).
  - `telemetry.db`: `telemetry_meta` + isolated 50ms best-effort SQLite ring-buffer with pure SQL aggregation (`<= 90d` & `<= 200,000` rows).
- **Zero `DROP TRIGGER` Pin Immutability**: `ag_pin_admin_ok()` registered with `SQLITE_UTF8 | SQLITE_INNOCUOUS` (never `SQLITE_DETERMINISTIC`), unlocked only via RAII `HumanPinGuard` on verified human TTY CLI (`pin`, `unpin`, `add-pin`, `review-pins`, `resolve-conflict --keep-pin`).
- **Dual-Weight Zero-ML Bilingual Retrieval**: stopword check before `lemmatize_en`, structured `tokenize_query_slots` (`Exact`/`UnmatchedBigram`/`SoftGeneric`), CJK tail unigrams (`u_锁`/`u_池`), `DSG2` version/numeric preservation, purified `idx_core`, POST-IDF `coverage`/`field_cov` + PRE-IDF `domain_weight`, small-vault BM25 smoothing, L1 `search_aliases`, L2 compile-time `phf` concept graph, L3 hot-reloaded `synonyms.toml` DNF `PhraseSlot` (`ArcSwap` + ns stat sig), per-slot 3-gram typo fallback, and df-ascending Prefix Filtering near-dedup audit.
- **Async GC Dispatch FSM & 2-Tier Conversation Envelopes**: `gc-gate` tracks asynchronous `agentapi new-conversation` launches via `gc_state` Dispatch FSM with bounded `stdout+stderr` capture and `telemetry.db` logging; `prepare_batch` emits `envelope_version=2` (`sessions[]` with `narrative[]` + folded `file_edits_summary[]`, quiescence guard, `file_edit_only` 3-way routing); `commit_batch` enforces kind-derived default layers, L2 quality gates, changelog L1 suppression, and zero-escalation `alias_patches` / `low_risk_merges` (Sidecar stays strictly `mcp(ag-memory_store/gc_ops)` only).
- **Unified Online Backup v2**: CLI `backup`, `gc-gate` auto-backup, and `install` pre-migration backups share `create_backup_v2` (AdminRo SQLite Online Backup API + `backup_meta.json`); `evict_old_backups` strictly manages `auto-*` directories.
- **Strict Antigravity Contracts**:
  - `mcp_config.json`: source uses portable `/bin/sh -c 'exec "${PLUGIN_ROOT:-.}/bin/ag-memory" mcp'`; `install` renders canonical absolute `command` + `env.AG_MEMORY_DIR`.
  - `HookOutput`: strict protojson with `user_markdown` nested under `injectSteps[0].systemMessage.metadata`.
  - Pure-`std` cancellable MCP server: dual LSP/NDJSON framing (EOF flush + discard state machine), background `Condvar` `HitBuffer` flusher, `FD_CLOEXEC` signal self-pipe, duplicate `req_id` `-32600`, `memory://project/__global__/pinned|status`, and fail-closed `WorkspacePolicy`.

## Build & Install

```bash
cargo build --release --offline
./target/release/ag-memory install --source . --target ~/.gemini/config/plugins/ag-memory
~/.gemini/config/plugins/ag-memory/bin/ag-memory config validate
~/.gemini/config/plugins/ag-memory/bin/ag-memory synonyms check
~/.gemini/config/plugins/ag-memory/bin/ag-memory doctor --source-dir . --plugin-dir ~/.gemini/config/plugins/ag-memory
```

## CLI Matrix

- **Runtime**: `hook <session-start|pre-invocation|post-tool-use|stop>`, `mcp`, `gc-gate`
- **Human Pin Admin (verified TTY only)**: `pin`, `unpin`, `add-pin`, `review-pins [--scope global]`, `resolve-conflict --keep-pin`
- **Read / Write / Synonyms**: `search`, `get` (CWD fallback), `record`, `archive`, `conflicts`, `resolve-conflict`, `synonyms <check|show|init|test>`
- **Ops & Disaster Recovery**: `init`, `status`, `audit`, `stats`, `logs`, `sweep`, `gc-prune`, `reindex`, `backup` (v2), `restore [--dry-run] [--vault <name>]` (v2/v1 atomic staging), `export`, `import [--restore-pinned]`, `config <show|path|validate|set|reset>`, `doctor [--fix] [--gitleaks] [--source-dir <repo>]`, `install` (alias: `install-plugin`)

Configuration lives in `${DATA_DIR}/config.toml` (`config_version = 1`, `deny_unknown_fields`), and optional hot-reloaded synonym groups live in `${DATA_DIR}/synonyms.toml`. See [docs/OPERATIONS.md](docs/OPERATIONS.md) for tuning, Sidecar GC troubleshooting, pin approval, and disaster-recovery runbooks.
