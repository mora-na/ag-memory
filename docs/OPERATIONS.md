# `ag-memory` Operations Runbook (v8.0.0 / Schema v8)

## 1. Installation & PATH

```bash
cargo build --release
./target/release/ag-memory install --source . --target ~/.gemini/config/plugins/ag-memory
```

> Add `--offline` to `cargo build --release` when dependencies are already cached locally.

Ensure `~/.gemini/config/plugins/ag-memory/bin` is on your shell `PATH`, or invoke the full binary path `~/.gemini/config/plugins/ag-memory/bin/ag-memory`.

`install` automatically:
1. Creates a full online SQLite Backup v2 (including `telemetry.db`) at `${DATA_DIR}/backups/pre-v8-<ts>/` before migrating Schema v7 → v8 and compacting `config.toml` v1 → sparse v2.
2. Preserves all user overrides (such as `gc.sidecar_read_only_paths`) while pruning unchanged default keys.
3. Renders installed `mcp_config.json` with absolute binary path and `env.AG_MEMORY_DIR`.
4. Updates `MANIFEST.sha256` and verifies it bidirectionally.
5. Renders `~/.gemini/config/sidecars/ag-memory-gc/sidecar.json` with `CRON_TZ`, `--trigger=cron`, `gc.sidecar_read_only_paths`, and registered `project_roots` (including linked worktrees) while keeping permissions strictly limited to `mcp(ag-memory_store/gc_ops)`.

Restart Antigravity after upgrading so the running MCP process loads the new binary.

## 2. Configuration (`config.toml`, sparse v2)

Data root precedence: `--data-dir > $AG_MEMORY_DIR > $XDG_DATA_HOME/ag-memory > ~/.local/share/ag-memory`.

Fresh `config.toml` uses sparse `config_version = 2` (only user-locked overrides are stored, allowing the bounded optimizer to tune non-locked keys). Inspect precedence (`defaults -> policy (tuning_policies) -> user_locked (config.toml) -> hard redlines`) anytime with:

```bash
ag-memory config show --effective [--workspace <repo>]
ag-memory config set <dotted.key> <value>
ag-memory config unset <dotted.key>
ag-memory config validate
```

Key settings:

- `[optimizer]`
  - `enabled = true`, `mode = "auto"` (`auto | shadow_only | off`) — bounded dual-lane optimizer (Lane A: Recall Canary A/B + Watchdog auto-rollback; Lane B: GC window tuning).
- `[gc]`
  - `cron = "0 */2 * * *"` — periodic Sidecar schedule.
  - `sidecar_read_only_paths = []` — optional extra parent workspace roots readable in sandboxed sidecar runs (e.g. `["/path/to/your/projects"]`).
  - `batch_limit = 200` — raw WAL event cap per 2-tier conversation envelope (`envelope_version = 2`).
  - `completed_session_age_sec = 300`, `watermark_signal_score = 12.0` — unified readiness triggers shared by `gc-gate` and `prepare_batch`.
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
  - `l1_archive_days = 14`, `recall_traces_days = 30`, `recall_traces_max_rows = 50000`, `gc_runs_days = 90`.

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

## 4. Observability, Diagnostics, Auto-Tuning & Rollback

Check health, recall funnel, GC runs, learned vocab, and optimizer status:

```bash
~/.gemini/config/plugins/ag-memory/bin/ag-memory doctor --gitleaks --source-dir . --plugin-dir ~/.gemini/config/plugins/ag-memory
~/.gemini/config/plugins/ag-memory/bin/ag-memory diagnose --workspace <repo> --days 14
~/.gemini/config/plugins/ag-memory/bin/ag-memory gc-now --workspace <repo> --dry-run
~/.gemini/config/plugins/ag-memory/bin/ag-memory optimize status --workspace <repo>
~/.gemini/config/plugins/ag-memory/bin/ag-memory optimize <run|approve|rollback|freeze|unfreeze|reset> --workspace <repo>
~/.gemini/config/plugins/ag-memory/bin/ag-memory logs --component gc_gate --limit 20
```

- Sidecar logs: `~/.gemini/antigravity/sidecar_data/ag-memory-gc/logs/sidecar.log`.
- Every `gc-gate` execution (`--trigger=cron|manual`) persists a row in `telemetry.db.gc_runs` with exact `decision` and `skip_reason_code` (`NO_WORK` split-brain eliminated).
- `recall_traces` and `recall_outcomes` quantify real recall precision, adoption, `rescue_search` 3-Way root causes, and multi-tab ambiguity guards without storing raw prompt text.
- **Rollback from v8 → v7**: v8 `ag-memory restore` intentionally fails closed (`SCHEMA_MISMATCH`) on a v7 vault snapshot to avoid mixing v7/v8 planes. To roll back cleanly, move live `runtime.db`, `telemetry.db`, `vaults/*.db`, and `config.toml` aside to a backup or Trash directory, copy the full snapshot from `${DATA_DIR}/backups/pre-v8-<ts>/` back into `${DATA_DIR}/`, and switch back to the v7 binary.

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

- **Backup v2** (online SQLite Backup API for `vaults/*.db`, `runtime.db`, optional `telemetry.db`, `config.toml`, `synonyms.toml`, and `backup_meta.json`):
  ```bash
  ag-memory backup [--out <dir>] [--include-telemetry]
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
