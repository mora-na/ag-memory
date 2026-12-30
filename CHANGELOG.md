# Changelog

All notable changes to `ag-memory` are documented in this file.

## [10.2.2] - 2026-12-30

Architectural SSOT consolidation and follow-up reliability fixes for `module_scope` SQL queries, `__global__.db` lock serialization, `prepare_dream(scope="global")`, and exact-boundary code-slice pagination.

### Fixed
- **SSOT `module_scope` binary range bounds & cold-search LIKE escaping**: Extracted `ag_mem_text::module_scope_prefix_bounds` and applied it across all 5 `module_scope` prefix queries — including `VaultStore::list_module_gotchas` (Zone-3 gotcha lookup previously left on unescaped `LIKE "{norm}/%"`) and all 3 queries in `recall.rs` — plus added `ESCAPE '\'` for `search_cold_archived_like` query tokens so `_`/`%`/`\` characters never act as SQL wildcards.
- **SSOT `ScopeLockTable::canonical_vault_key` across `HitBuffer` & `mutate(transfer)`**: Promoted canonical vault lock key normalization (`__global__.db` -> `"__global__"`) to `ScopeLockTable::canonical_vault_key` so `HitBuffer::flush_all` serializes on `"__global__"` identically to MCP write tools, and updated `write_scope_keys` for `mutate(action="transfer", scope="global", ...)` to lock both `"__global__"` and the destination vault.
- **`gc_ops(action="prepare_dream", scope="global")` routing & global slug**: `prepare_dream` now honors `scope="global"` directly instead of falling through to `pick_ready_project_for_dream()` (which previously held `"__global__"` while mutating an arbitrary project vault) and consistently sets `slug = "__global__"` (`GLOBAL_SLUG`) for `__global__.db` batches.
- **`read_code_slice` exact `8 KiB` newline boundary preservation**: When lines `1..N` occupy exactly `8192` bytes immediately followed by `\n` and line `N+1`, `read_code_slice` now keeps line `N` instead of dropping it prematurely.

## [10.2.1] - 2026-12-30

Targeted reliability patch for `__global__.db` Dreaming, code-slice pagination, `module_scope` SQL prefix filtering, and `archive_ids` contract alignment.

### Fixed
- **`__global__` Dreaming `upserts[]` scope & branch derivation**: `gc_commit_batch_with_telemetry` now derives `vault_scope` from `project_id == GLOBAL_PROJECT_ID` so `__global__.db` Dreaming commits write `Scope::Global` with `scope_branch = "*"` instead of falsely rejecting host-global items with `DROPPED_SCOPE_MISMATCH`.
- **`__global__.db` write-lock unification & expired lease cleanup**: Unified MCP `ScopeLockTable` keys via `canonical_vault_lock_key` so `record(scope="global")`, `prepare_dream(project_id="__global__")`, and lease-only `commit_dream(lease_id=...)` all serialize on `"__global__"`; `gc-gate` Loop 1 now also reclaims expired leases in `__global__.db`.
- **`read_code_slice` line-boundary truncation & blank-line counting**: Applied secret redaction before the `8 KiB` byte budget and clipped strictly at complete `\n` boundaries (with UTF-8-safe single-line fallback), eliminating skipped partial tails on `next_start_line` and preserving exact line counts for trailing or single blank lines.
- **Exact `module_scope` prefix filtering**: Replaced unescaped `LIKE "{ms}/%"` with binary range predicates (`ms.module_scope >= "{ms}/" AND ms.module_scope < "{ms}0"`) across FTS, `cold_archived`, and no-query browse queries in `recall.rs`, preventing `_` and `%` characters in module names from acting as SQL wildcards.
- **`archive_ids` savepoint boundary & docs alignment**: Included `ForbiddenWorkspace` in per-item `archive_ids` business-error isolation and aligned `docs/OPERATIONS.md`, `skills/memory-ops/SKILL.md`, and `skills/memory-ops/references/dreaming-and-v11.md` to reflect exact `archive_ids` semantics (valid `M-*` business errors isolated into `rejected_items`; `PinnedImmutable` and malformed non-`M-*` `InvalidArchiveId` reject the batch).

## [10.2.0] - 2026-12-30

Architectural reliability & precision upgrade across recall, code anchoring, Dreaming FSM, hooks, secret classification, and operational diagnostics (Schema v12 / Config v4 / Envelope v5).

### Added
- **Operational health diagnostics (`ag-memory doctor`)**: Added `operational_health` check reporting bloated `-wal` files, `legacy_zero_end_line_anchors`, `terminal_pending_cmds`, `verification_evidence_rejected_24h`, `zone3_blind_edit_rate_7d`, `active_path_missing_count`, `non_auto_backups`, and `unregistered_telemetry_slugs`. `doctor --fix` now expires/prunes stale `pending_cmds` (preserving `__global__` in `gc_state`), upgrades legacy `end_line=0` symbol anchors via `tier0_sweep`, and runs `WAL TRUNCATE` checkpoints across `runtime.db`, `telemetry.db`, `__global__.db`, and project vaults.
- **Periodic `__global__.db` Dreaming & Stage-2 `unverified_ttl` closure**: `gc-gate` now schedules `__global__.db` at `PeriodicAuditDue` (never preempting project `WalDue`/`DriftDue`) so expired global memories have a Dreaming governance closure. `tier0_sweep` adds Stage-2 cold archive (`cold_archive_unverified_ttl_stale`) for non-pinned `unverified_ttl` memories unverified and un-hit for `cold_archive_days` with zero useful feedback.
- **Expanded lexical code anchors**: Added Java field / `static final` constant extraction, Rust enum variant extraction (`Enum::Variant` and unqualified variants), and JS/TS/Vue export/const resolution, plus automatic `tier0_sweep` upgrade of legacy zero-`end_line` / class-level `symbol_block` anchors and backfill of newly resolvable symbols.
- **Prefix-aware module scope & unified cross-vault search ranking**: Added `normalize_module_scope_query` (collapsing container prefixes like `crates/`/`src/` and consecutive duplicate segments) with prefix-aware `module_scope` filtering across both FTS and `cold_archived` scans; unified `merge_project_and_global_hits` across CLI and MCP (suppressing global typo fallback when active project FTS hits exist); added coalesced high-confidence search hit credit (`score >= 0.50 && coverage >= 0.40`, skipped under `AG_MEMORY_GC_MODE=1`).
- **Composite audit dedup similarity**: Added `evaluate_audit_pair_similarity` blending lexical overlap with shared paths and same-module/same-kind signals while vetoing disjoint declared symbols or mismatched semver/protocol versions.
- **Rich verification evidence diagnostics & pagination**: `read_code_slice` now allows up to `max_lines <= 100` (default `80`) / `8 KiB` and returns `truncated` + `next_start_line`; `VerifyModifiedAnchor` tasks embed `summary`/`why_context`/`body`; `commit_dream` `VERIFICATION_EVIDENCE_REQUIRED` rejections return `covered_lines`, `required_lines`, `missing_ranges`, and `suggested_slice`.
- **Expanded default bilingual synonyms**: Populated starter `[global]` synonym groups in `synonyms.toml` for Java/Spring, Vue/Frontend/Node, Security/Data Masking, Rust/SQLite/FTS5, and Antigravity workflows.

### Changed
- **Per-item savepoint isolation for `archive_ids`**: `commit_dream` now isolates business errors (`InvalidArgument`, `InvalidArchiveId`, `ConflictNotFound`, `CrossProjectMismatch`) per `archive_ids` entry into `rejected_items`, while `PinnedImmutable` strictly fails the entire batch.
- **Flexible `search_aliases` schema**: MCP `record`, `mutate(update)`, and `commit_dream` accept `search_aliases` as either a string or an array of strings.
- **Hook capture & prefetch accuracy**: `PostToolUse` now extracts Zone-3 prefetch keys from both MCP `search`/`get` request arguments and response payloads; `PreInvocation` preserves substantive `user_why` against short approval/closing phrases and persists root isolation state; `transcript.rs` strips tool output wrappers and preserves the final 400 chars of error tails; `cmd_classifier.rs` handles shell heredocs (`<<`) cleanly; `path_extract.rs` expands CN/EN read-only/exclusion phrases.
- **Secret detector false-positive reduction**: Added `is_benign_generic_kv_match` filtering benign boolean/policy/UI identifiers on generic KV rules before redaction.
- **Urgency-bucketed `WalDue` scheduling**: `gc-gate` sorts `WalDue` candidates by urgency bucket and signal score ahead of oldest timestamp.

## [10.1.0] - 2026-12-29

First public open-source & multi-client distribution release (Schema v12 / Config v4 / Envelope v5).

### Added
- **Cross-platform Linux Trash (FreeDesktop Trash 1.0)**: `resolve_trash_dir()` (`$XDG_DATA_HOME/Trash` on Linux, `~/.Trash` on macOS), atomic `renameat2(RENAME_NOREPLACE)`, local-time `.trashinfo` metadata with RFC 2396 percent-encoding (no symlink dereference), and zero-`unlink` `EXDEV` delegation (`gio trash` / `trash-put`).
- **Pure MCP zero-`init` cold start**: `run_mcp_stdio` initializes missing data planes lazily on first start with zero overhead on warm starts.
- **Opt-in default workspace for single-repo MCP clients**: `ag-memory mcp --workspace <dir>` / `AG_MEMORY_DEFAULT_WORKSPACE` wired consistently across `write_scope_keys`, `search`, `get`, `record` (auto-redirect disabled for safety), `mutate`, and `gc_ops(tier0_sweep)` while keeping `resolve_target` strictly fail-closed.
- **Plugin binary skew detection**: `ag-memory doctor` checks both running CLI vs plugin binary (version + SHA-256) and `plugin.json` vs plugin binary. `ag-memory install` now auto-detects `--source` from `<exe_dir>/share/ag-memory` (GitHub Release tarball), `<exe_dir>/../share/ag-memory` (Homebrew `pkgshare`, including symlinked binaries), or `./`.
- **Multi-client rule corpus**: `RuleCorpus::load_default` now also scans `CLAUDE.md`, `~/.claude/CLAUDE.md`, and `~/.codex/AGENTS.md` (still excluding `SKILL.md`).
- **Configurable gate prefixes**: Replaced hardcoded personal prompt prefixes in `transcript.rs` with optional `AG_MEMORY_GATE_PREFIXES`.
- **Distribution scaffolding**: `npm/` 5-package layout (`@mora-na/ag-memory` + 4 platform packages with async signal-forwarding wrapper), Official MCP Registry `server.json` (`2025-12-11` schema), `.github/workflows/ci.yml`, `.github/workflows/release.yml` (4 Unix targets, SLSA attestations, Homebrew tap, npm OIDC, MCP Registry), `.github/dependabot.yml`, `.gitleaks.toml`, `scripts/bump-version.sh`, `SECURITY.md`, and `CONTRIBUTING.md`.

### Changed
- Neutralized MCP `SERVER_INSTRUCTIONS` and completed parameter descriptions across all 6 MCP tools.
- Expanded Linux terminal host allowlist in `pin_guard.rs`.
- Removed personal paths, private repo names, and personal tool dependencies from tests and docs.
- Added targeted upgrade guidance when opening a database whose schema is newer than the running binary.
- Completed `[workspace.package]` metadata across all 7 crates and removed the hardcoded version string from `plugin.json` `displayName`.

## [10.0.0]

Internal Native Rust baseline (Schema v12 / Config v4 / Envelope v5): 3-plane STRICT SQLite WAL/FTS5, native cross-project attribution, layered `TypeSignature` code anchors, evidence-gated Dreaming FSM, and zero-`DROP TRIGGER` Pin immutability.
