# Changelog

All notable changes to `ag-memory` are documented in this file.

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
