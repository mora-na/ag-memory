# `ag-memory` Operations Runbook (v7.0.0 / Schema v7)

## 1. Installation & PATH

```bash
cargo build --release --offline
./target/release/ag-memory install --source . --target ~/.gemini/config/plugins/ag-memory
```

Ensure `~/.gemini/config/plugins/ag-memory/bin` is on your shell `PATH`, or invoke the full binary path `~/.gemini/config/plugins/ag-memory/bin/ag-memory`.

`install` automatically:
1. Creates a canonical online SQLite Backup v2 at `${DATA_DIR}/backups/pre-v7-<ts>/` before migrating Schema v6 → v7.
2. Reindexes active memories into purified `idx_core` and verifies FTS5 parity.
3. Renders installed `mcp_config.json` with absolute binary path and `env.AG_MEMORY_DIR`.
4. Updates `MANIFEST.sha256` and verifies it bidirectionally.
5. Renders `~/.gemini/config/sidecars/ag-memory-gc/sidecar.json` with `CRON_TZ`, `gc.sidecar_read_only_paths`, and registered project roots while keeping permissions strictly limited to `mcp(ag-memory_store/gc_ops)`.

Restart Antigravity after upgrading so the running MCP process loads the new binary.

## 2. Configuration (`config.toml`)

Data root precedence: `--data-dir > $AG_MEMORY_DIR > $XDG_DATA_HOME/ag-memory > ~/.local/share/ag-memory`.

Key settings (validate anytime with `ag-memory config validate`):

- `[gc]`
  - `cron = "0 */2 * * *"` — periodic Sidecar schedule.
  - `sidecar_read_only_paths = ["/Users/panpan/work/projects"]` — parent workspace roots readable in sandboxed sidecar runs.
  - `batch_limit = 200` — raw WAL event cap per 2-tier conversation envelope (`envelope_version = 2`).
  - `quiescence_sec = 900` — avoids splitting active in-flight sessions lacking `turn_stop`.
  - `dispatch_timeout_sec = 900` — timeout before zero-progress `dispatched` runs move to `timeout_reclaimed`.
  - `max_raw_events_per_lease = 250` — hard cap per lease (extreme sessions split cleanly on `turn_stop`).
  - `backup_interval_hours = 72`, `backup_retain_count = 5`, `backup_hard_cap = 8` (strictly counts/evicts `auto-*` directories only).
- `[recall]`
  - `min_cov_star = 0.30`, `min_score = 0.42`, `min_domain_weight = 0.80` — calibrated automatic `PreInvocation` injection gate.
  - `orthogonal_jaccard_max = 0.05` — topic-jump cooldown exemption threshold for high-confidence hits.
  - `max_cards = 3`, `max_recall_chars = 1100` — compact 2-line card budget (`title + summary | paths`).
- `[drift]`
  - `auto_archive_days = 30` — stale drift alert threshold.
  - `stale_l2_auto_archive_days = 60` — auto-archive threshold for non-pinned `importance <= 3` `PathMissing` L2 rows.
  - `bg_sweep_interval_sec = 21600` — 6-hour background `tier0_sweep`.
- `[retention]`
  - `l1_archive_days = 14` — automatic archival age for non-pinned `L1_EPISODIC` memories.

Use `ag-memory config set <dotted.key> <value>` to update safely with validation.

## 3. Hot-Reloaded Domain Synonyms (`synonyms.toml`)

`${DATA_DIR}/synonyms.toml` hot-reloads with zero reindex required.

```toml
[global]
canary = ["灰度", "金丝雀", "蓝绿"]
zero-downtime = ["零停机", "无损发布"]

# [projects.my-repo]
# sidecar = ["伴生进程", "守护进程"]
```

Commands: `ag-memory synonyms check | show | init | test "<query>"`.

## 4. Sidecar Automated GC & Troubleshooting

Check health and async Dispatch FSM state:

```bash
~/.gemini/config/plugins/ag-memory/bin/ag-memory doctor --gitleaks --source-dir . --plugin-dir ~/.gemini/config/plugins/ag-memory
sqlite3 ~/.local/share/ag-memory/runtime.db "SELECT project_id, dispatch_state, dispatch_conv_id, fail_count, next_retry_at, last_outcome FROM gc_state;"
~/.gemini/config/plugins/ag-memory/bin/ag-memory logs --component gc_gate --limit 20
```

- Sidecar logs: `~/.gemini/antigravity/sidecar_data/ag-memory-gc/logs/sidecar.log`.
- `gc-gate` tracks asynchronous `agentapi new-conversation` launches in `gc_state.dispatch_state` (`idle -> dispatched -> idle | timeout_reclaimed | spawn_failed`) and logs sanitized `stderr_tail` to `telemetry.db`.
- Notice that `doctor` ignores empty (or `.DS_Store`-only) host-managed `~/.gemini/antigravity/plugin_data/ag-memory` directories, and checks/repairs (`--fix`) `wal_episodes` and `projects.pending_wal_count` consistency.

## 5. Human-Only Pin Approval Workflow

Agents can call `mutate(action="propose_pin")` but cannot set `pinned = 1`. Approve or reject from a verified human terminal:

```bash
ag-memory review-pins [--scope global]
ag-memory review-pins --approve M-xxxx
ag-memory review-pins --reject M-xxxx
ag-memory pin M-xxxx | unpin M-xxxx | add-pin ...
ag-memory resolve-conflict <id> --action supersede --keep-pin ...
```

## 6. Backup v2, Restore & Export/Import

- **Backup v2** (online SQLite Backup API for `vaults/*.db`, `runtime.db`, `config.toml`, `synonyms.toml`, and `backup_meta.json`):
  ```bash
  ag-memory backup [--out <dir>]
  ```
- **Safe Staging Restore** (validates integrity + FTS parity, moves previous live files to `~/.Trash`):
  ```bash
  ag-memory restore <backup_dir> --dry-run
  ag-memory restore <backup_dir> [--vault <name>]
  ```
- **JSON Export / Import** (exports recursive `supersedes_id` closure; `--restore-pinned` requires human TTY):
  ```bash
  ag-memory export --workspace <repo> --out dump.json
  ag-memory import --workspace <repo> --file dump.json [--restore-pinned]
  ```
