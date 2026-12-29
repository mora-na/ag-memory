# `ag-memory` Operations Runbook (v10.2.1 / Schema v12 / Config v4 / Envelope v5)

## 1. Installation & PATH

```bash
cargo build --release
./target/release/ag-memory install --source . --target ~/.gemini/config/plugins/ag-memory
```

> Add `--offline` to `cargo build --release` when dependencies are already cached locally.

Ensure `~/.gemini/config/plugins/ag-memory/bin` is on your shell `PATH`, or invoke the full binary path `~/.gemini/config/plugins/ag-memory/bin/ag-memory`.

`install` automatically:
1. Creates a full online SQLite Backup v2 (including `telemetry.db`) at `${DATA_DIR}/backups/pre-v12-<ts>/` before running the chained Schema v8/v9/v10/v11 → v12 migration and compacting `config.toml` v1/v2/v3 → sparse v4.
2. Preserves valid user overrides (such as `gc.sidecar_read_only_paths`, migrating `drift.auto_archive_days` → `drift.stale_drift_task_days`) while pruning removed legacy keys (`gc.spawn_guard_sec`, `drift.pathless_review_days`, etc.) and unchanged defaults.
3. Renders installed `mcp_config.json` with canonical absolute binary path and `env.AG_MEMORY_DIR`.
4. Updates `MANIFEST.sha256` and verifies it bidirectionally (moving untracked legacy files to `~/.Trash`).
5. Renders `~/.gemini/config/sidecars/ag-memory-gc/sidecar.json` with `CRON_TZ`, parent-prefix-deduplicated `sandbox.read_only_paths`, and the Envelope v5 run-keyed Dreaming prompt (`{DISPATCH_RUN_ID}`).

Restart Antigravity after upgrading so the running MCP process loads the new binary.

## 2. Configuration (`config.toml`, sparse v4)

Data root precedence: `--data-dir > $AG_MEMORY_DIR > $XDG_DATA_HOME/ag-memory > ~/.local/share/ag-memory`.

Fresh `config.toml` uses sparse `config_version = 4` (only explicit user overrides are stored; default values are loaded from compiled defaults). Inspect or update settings with:

```bash
ag-memory config show [--effective] [--workspace <repo>]
ag-memory config set <dotted.key> <value>
ag-memory config unset <dotted.key>
ag-memory config validate
ag-memory config reset
```

Key settings & defaults:

- `[gc]`
  - `cron = "0 */2 * * *"` — periodic Sidecar schedule (`cron_tz` auto-detected from `/etc/localtime` if unset).
  - `model = "gemini-helium-low"` — Antigravity `agentapi new-conversation --model=<id>` target for unattended Dreaming (lowest Helium thinking tier; Antigravity automatically falls back to `flash` if a pinned model ID is unavailable on an account). After changing via `ag-memory config set gc.model <id>`, run `ag-memory doctor --sync-sidecar` to re-render `sidecar.json`.
  - `sidecar_read_only_paths = []` — optional parent workspace roots readable in sandboxed sidecar runs (deduplicated by parent prefix during `install` / `doctor --sync-sidecar`).
  - `watermark_count = 25`, `watermark_age_hours = 6`, `watermark_signal_score = 12.0`, `completed_session_age_sec = 300` — unified readiness triggers shared by `gc-gate` and `prepare_dream`.
  - `max_batches_per_run = 4`, `batch_limit = 200`, `max_raw_events_per_lease = 250`.
  - `lease_ttl_sec = 600`, `spawn_timeout_sec = 600`, `dispatch_timeout_sec = 900`, `quiescence_sec = 900`.
  - `governance_cooldown_hours = 24` (exponential zero-progress governance cooldown `24h -> 72h -> 168h`), `symbol_modified_trigger_count = 3`, `periodic_audit_interval_days = 7`.
  - `backup_interval_hours = 72`, `backup_retain_count = 5`, `backup_hard_cap = 8` (counts/evicts `auto-*` directories only).
- `[index_map]`
  - `max_index_chars = 2400` — hard cap for the 3-Zone `<ag-memory-index>` map injected on `SessionStart` and post-compact recovery.
- `[recall]`
  - `extra_stop_words = []` — optional additional stop words for lexical recall.
- `[drift]`
  - `stale_drift_task_days = 30`, `stale_drift_auto_archive_days = 60`, `review_ttl_days = 90` (single-track P4 `unverified_ttl` review), `bg_sweep_interval_sec = 21600` (6h sweep incl. `__global__.db`), `gc_sweep_deadline_sec = 15`.
- `[dedup]`
  - `enabled = true`, `similarity_threshold = 0.78`, `title_threshold = 0.85`.
- `[retention]`
  - `cold_archive_days = 120`, `cold_archive_high_imp_days = 180` (P11 conservative `cold_archived` + Stage-2 stale `unverified_ttl` closure when unverified/un-hit for `cold_archive_days` with zero useful feedback; pinned immune), `wal_prune_days = 90`, `wal_idempotency_days = 14`, `session_seen_days = 7`, `telemetry_days = 90`, `telemetry_max_rows = 200000`, `gc_runs_days = 90`.
- `[security]`
  - `scrubbing_enabled = true`, `pinned_immutable = true` (hard redline, cannot be disabled).
- `[telemetry]`
  - `busy_timeout_ms = 50`.

## 3. Project Qualification & Vault Governance

Auto hooks (`SessionStart`/`PreInvocation`/`PostToolUse`/`Stop`) silently skip non-project directories (home dir, container parent dirs, empty dirs). Explicit MCP calls return `NON_PROJECT_WORKSPACE` until a workspace has `.git`, a supported manifest, or `.ag-memory-root`:

```bash
ag-memory init-project [dir]              # creates .ag-memory-root marker
ag-memory project prune-unqualified --dry-run
ag-memory project prune-unqualified       # moves unqualified vault DBs to ~/.Trash and unregisters
ag-memory project merge <src_pid> <dst_pid>
```

## 4. Hot-Reloaded Domain Synonyms (`synonyms.toml`)

`${DATA_DIR}/synonyms.toml` hot-reloads with zero reindex required.

```toml
[global]
canary = ["灰度", "金丝雀", "蓝绿"]
zero-downtime = ["零停机", "无损发布"]

# [projects.my-repo]
# sidecar = ["伴生进程", "守护进程"]
```

Commands: `ag-memory synonyms check | show | init | test "<query>"`.

## 5. Observability, Sidecar Sync, Verification & Diagnostics

```bash
~/.gemini/config/plugins/ag-memory/bin/ag-memory doctor --check-attribution --gitleaks --source-dir . --plugin-dir ~/.gemini/config/plugins/ag-memory
~/.gemini/config/plugins/ag-memory/bin/ag-memory doctor --sync-sidecar
~/.gemini/config/plugins/ag-memory/bin/ag-memory memory transfer <M-id> --from <src_pid_or_path> --to <dst_pid_or_path> [--keep-pin]
~/.gemini/config/plugins/ag-memory/bin/ag-memory wal rehome [--conv <id>] [--from <src>] [--to <dst>] [--dry-run]
~/.gemini/config/plugins/ag-memory/bin/ag-memory diagnose --workspace <repo> --days 14
~/.gemini/config/plugins/ag-memory/bin/ag-memory gc-now --workspace <repo> --dry-run
~/.gemini/config/plugins/ag-memory/bin/ag-memory verify <M-id> --workspace <repo>
~/.gemini/config/plugins/ag-memory/bin/ag-memory unarchive <M-id> --workspace <repo>
~/.gemini/config/plugins/ag-memory/bin/ag-memory logs --component gc_gate --limit 20
```

- **`doctor --fix` safety boundary & `operational_health`**: `doctor` checks `operational_health` (bloated `-wal` files, `legacy_zero_end_line_anchors`, `terminal_pending_cmds`, `verification_evidence_rejected_24h`, `zone3_blind_edit_rate_7d`, `active_path_missing_count`, `non_auto_backups`, and `unregistered_telemetry_slugs`). `doctor --fix` repairs SQLite/FTS/schema state, expires/prunes stale `pending_cmds` (preserving `__global__` in `gc_state`), upgrades legacy `end_line=0` symbol anchors, runs `WAL TRUNCATE` checkpoints across data planes, and trashes orphan `-wal`/`-shm` sidecar files under `${DATA_DIR}` only — it **never** mutates `~/.gemini/config/**` and **never** auto-transfers formal memories (with `--check-attribution --fix` it only rehomes split-brain pending WAL events and prints suggested `memory transfer` commands). Run `doctor --sync-sidecar` (or `install`) explicitly when `sidecar_sandbox` or `sidecar_config` reports drift.
- **`doctor --gitleaks`**: scans `active`, `cold_archived`, `conflict`, `archived`, `superseded`, and `wal_events` across all vaults.
- **Dreaming & verification**: `gc-gate --trigger=cron|manual` runs priority-tiered readiness (`WalDue > DriftDue > PeriodicAuditDue`, including `__global__.db` periodic TTL auditing at `PeriodicAuditDue` without preempting project work), independent governance cooldown, run-keyed settlement, and `bg_sweep_interval_sec` `__global__.db` sweep. Dreaming `read_code_slice` allows up to `max_lines <= 100` (default `80`) / `8 KB` with `truncated`/`next_start_line` pagination, and `commit_dream` isolates per-item business errors via savepoints on `upserts`, `archive_ids` (valid `M-*` IDs; `PinnedImmutable` and malformed non-`M-*` `InvalidArchiveId` fail the whole batch), and `verifications` (with per-item guard isolation on `alias_patches` and `low_risk_merges`). `gc-now` performs lightweight local sweep & accurate `--dry-run` readiness evaluation; manual spawn dispatch uses `ag-memory gc-gate --trigger=manual -- ...`. Use `verify` to refresh lexical code anchors / clear `unverified_ttl`, and `unarchive` (or MCP `mutate(action="restore")`) to bring a `cold_archived` memory back to `active`.
- **Sidecar logs**: `~/.gemini/antigravity/sidecar_data/ag-memory-gc/logs/sidecar.log`.

## 6. Cross-Version Rollback Runbook (v12 → v11, 3-Plane)

`ag-memory restore` intentionally fails closed (`SCHEMA_MISMATCH`) on an older snapshot so mismatched planes are never mixed. To roll back cleanly using the pre-migration backup created at `${DATA_DIR}/backups/pre-v12-<ts>/`:

1. Move the live v12 data planes aside reversibly (to Trash on macOS/Linux, or a backup folder — never `rm`):
   ```bash
   # macOS:
   /usr/bin/trash "${DATA_DIR}/runtime.db" "${DATA_DIR}/runtime.db-wal" "${DATA_DIR}/runtime.db-shm" \
     "${DATA_DIR}/telemetry.db" "${DATA_DIR}/telemetry.db-wal" "${DATA_DIR}/telemetry.db-shm" \
     "${DATA_DIR}/config.toml" "${DATA_DIR}/vaults"/*.db "${DATA_DIR}/vaults"/*.db-wal "${DATA_DIR}/vaults"/*.db-shm
   # Linux: replace `/usr/bin/trash` with `gio trash` (or `trash-put`), or `mv` them to a timestamped backup directory.
   ```
   *(Skip any `-wal`/`-shm` files that do not exist.)*
2. Restore the full pre-v12 snapshot (all 3 planes + config):
   ```bash
   cp "${DATA_DIR}/backups/pre-v12-<ts>/runtime.db" "${DATA_DIR}/runtime.db"
   cp "${DATA_DIR}/backups/pre-v12-<ts>/telemetry.db" "${DATA_DIR}/telemetry.db"
   cp "${DATA_DIR}/backups/pre-v12-<ts>/config.toml" "${DATA_DIR}/config.toml"
   cp "${DATA_DIR}/backups/pre-v12-<ts>/vaults/"*.db "${DATA_DIR}/vaults/"
   ```
   *(Restore `synonyms.toml` from the backup directory if needed.)*
3. Reinstall or switch back to the previous binary and verify:
   ```bash
   ag-memory doctor
   ```
   Confirm `"ok": true`, `"schema_version": 11`, and `fts_parity_ok: true` across every vault.
4. Restart Antigravity so the MCP process reloads the restored binary.

## 7. Human-Only Pin Approval Workflow

Agents can call `mutate(action="propose_pin")` but cannot set `pinned = 1`. Approve or reject from a verified human terminal:

```bash
ag-memory review-pins [--scope global]
ag-memory review-pins --approve M-xxxx
ag-memory review-pins --reject M-xxxx
ag-memory pin M-xxxx | unpin M-xxxx | add-pin ...
ag-memory resolve-conflict <id> --action supersede --keep-pin ...
```

## 8. Backup v2, Restore & Export/Import

- **Backup v2** (online SQLite Backup API for `vaults/*.db`, `runtime.db`, optional `telemetry.db`, `config.toml`, `synonyms.toml`, and `backup_meta.json`):
  ```bash
  ag-memory backup [--out <dir>] [--include-telemetry]
  ```
- **Safe Staging Restore** (note: `restore` operates on backup directories; use `unarchive` for `cold_archived` memories):
  ```bash
  ag-memory restore <backup_dir> --dry-run
  ag-memory restore <backup_dir> [--vault <name>]
  ```
- **JSON Export / Import** (exports recursive `supersedes_id` closure; `--restore-pinned` requires human TTY):
  ```bash
  ag-memory export --workspace <repo> --out dump.json
  ag-memory import --workspace <repo> --file dump.json [--restore-pinned]
  ```

## 9. Cross-Project Attribution, WAL Rehome & Memory Transfer (Schema v12)

When a conversation opened in Container Project A actually edits Project B, `ag-memory` resolves ownership natively across hooks, MCP, Dreaming, and Tier-0 maintenance:

- **Write-time ownership gate (`record`, `mutate(update)`, `commit_dream`)**:
  - `record` auto-redirects S1/S2 `UniqueForeign` absolute/relative paths only when called with `workspace_path` only (no explicit `project_id`, no `supersedes_id`/`target_id`, `!pinned`, and `WorkspacePolicy` allows the target), emitting `PROJECT_AUTO_REDIRECTED`. All other foreign/ambiguous/blocked cases fail closed with `CROSS_PROJECT_MISMATCH`.
  - `mutate(action="update")` rejects foreign S1/S2 paths before `clean_paths`.
  - `commit_dream` rejects foreign S1/S2/S3 upserts pre-transaction as `REJECTED_FOREIGN_PROJECT`.
  - `search` emits `FOREIGN_PATHS_DETECTED:<project_id>` when explicit absolute `paths` point to another registered repository.
- **Audit & Split-WAL Rehoming**:
  ```bash
  ag-memory doctor --check-attribution                # read-only audit (split WAL + relocate candidates)
  ag-memory doctor --check-attribution --fix          # rehomes split WAL only; NEVER auto-transfers formal memories
  ag-memory wal rehome [--conv <id>] [--from <src>] [--to <dst>] [--dry-run]
  ```
- **Two-Phase Formal Memory Transfer** (create in destination B first; archive source A only when destination returns `created`; preserves `hit_count`, `useful_count`, `dismissed_count`, `last_hit_at`, `last_feedback_at`):
  ```bash
  ag-memory memory transfer <M-id> --from <src_pid_or_path> --to <dst_pid_or_path> [--keep-pin]
  ```
  - Via MCP: `mutate(action="transfer", workspace_path="<src>", target_workspace_path="<dst>", memory_id="<M-id>")` (uses sorted dual-vault locks to prevent `A->B` / `B->A` deadlocks). `keep_pin` is intentionally **not exposed on MCP**; transferring `pinned=1` memories requires verified human TTY CLI with `--keep-pin`.
- **Attribution Diagnostics & Metrics** (`ag-memory diagnose` / `inspect(action="metrics|diagnose")`):
  - Counters: `cross_project_redirects`, `cross_project_rejects`, `cross_project_rehomed_wal`, `cross_project_transfers`.
  - Live read-only scan fields: `split_wal_conversations`, `cross_project_memory_candidates`.
