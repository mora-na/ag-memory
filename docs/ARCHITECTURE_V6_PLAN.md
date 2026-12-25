# ag-memory Architectural Evolution & v6.0 Upgrade Plan

> **Scope**: System-wide architecture blueprint addressing all P0 reliability bugs, P1 Agent-ergonomics gaps, and systems-engineering bottlenecks identified in end-to-end production testing of `ag-memory v5.1.0`.
> **Status**: Phase 1 (P0 fixes), Phase 2 (v5.2 schema-compatible P1 upgrades), Phase 3A (non-breaking runtime upgrades), and Phase 3B (v6.0.0 schema/protocol evolution) are **implemented in this workspace** (pending user approval to commit and run live v5 -> v6 DDL migration on `~/.local/share/ag-memory`).

---

## 1. Current State & Gap Closure Matrix

| Category | Shortcoming Identified in v5.1.0 | Resolution Phase | Status |
|---|---|---|---|
| **P0 Correctness** | `drift.py` dirty-delete + `git checkout` stuck permanently in `cached` | Phase 1 (P0) | **Fixed** (`recheck_ids` in `lib/ag_memory/drift.py`) |
| **P0 Correctness** | Near-dup merge short `body` clobbers long `body`; `verified_sha` bound to incoming `paths` instead of merged `eff_paths` | Phase 1 (P0) | **Fixed** (`_merge_rich_text` + out-of-txn SHA rebind in `memory_crud.py` & `gc_ops.py`) |
| **P0 Correctness** | `find_best_near_duplicate` filters `AND pinned = 0`, allowing duplicate non-pinned copies of pinned redlines | Phase 1 (P0) | **Fixed** (`dedup.py` + `pinned_preserved` guard in `memory_crud.py`) |
| **P0 Correctness** | `gc_heartbeat.consecutive_failures` lag on late/external commits; `tier0_sweep(mark_gc_complete=True)` omits `gc_heartbeat.json` | Phase 1 (P0) | **Fixed** (`_evaluate_previous_spawn` in `ag_memory_gc_gate.py` & `_record_gc_complete_heartbeat` in `drift.py`) |
| **P0 Telemetry** | `avg_batch_sec` hardcodes `expires_at - 600` instead of `gc_leases.claimed_at` | Phase 1 (P0) | **Fixed** (`lib/ag_memory/telemetry.py`) |
| **P0 Performance** | `find_near_duplicates_in_project` $O(N^2)$ repeated tokenization (~1081ms / 200 rows) & `LIMIT 80` cap | Phase 1 (P0) | **Fixed** ($O(N)$ feature extraction + inverted token index + `LIMIT 1000` in `dedup.py`) |
| **P0 MCP Contract** | Missing `anyOf` scope schema, bare `KeyError` in `_tool_record`, missing `redacted` receipt | Phase 1 (P0) | **Fixed** (`bin/ag_memory_mcp.py`, `lib/ag_memory/memory_crud.py`) |
| **P1 Performance** | `search_memories` re-tokenizes `body[:4000]` on every query (~115ms / 200 rows) | Phase 2 (v5.2) | **Implemented** (reuses stored `detail_tokens` in `lib/ag_memory/recall.py`) |
| **P1 Performance** | `tier0_sweep` runs $O(K)$ sequential `git diff` calls across distinct `verified_sha`s (~606ms / 44 rows) | Phase 2 (v5.2) | **Implemented** (1-shot first-parent `git log` cumulative pre-filter in `lib/ag_memory/drift.py`) |
| **P1 Performance** | `post_tool_use_fast.sh` misses GC short-circuit and piped read-only commands | Phase 2 (v5.2) | **Implemented** (GC bypass + safe multi-stage read-only pipeline matcher) |
| **P1 Concurrency** | Cross-DB nested write lock in `prepare_batch`; unguarded `sync_project_pending_stats` in hooks | Phase 2 (v5.2) | **Implemented** (3-phase lock-free-nesting `prepare_batch`; bounded `_try_project_lock` in `hook_capture.py`) |
| **P1 Reliability** | `_handle_stop` early-return skips `_reconcile_pending_cmds`; `record_surfaced_nonblocking` `busy_timeout=0`; PID-only tmpfile; deprecated `fts_tokens` write | Phase 2 (v5.2) | **Implemented** (`hook_capture.py`, `db.py`, `config.py`, `memory_crud.py`) |
| **P1 Resilience** | In-memory `_CB_STATE` resets across short-lived hook processes | Phase 2 (v5.2) | **Implemented** (`${data_dir}/semantic_cb.json` cross-process circuit breaker in `semantic.py`) |
| **P1 Ergonomics** | No incremental `update`/`append_body`, no `renew_lease`/`release_lease`, no `file_modified` review loop, `get` lacks `conversation_id`, `record` `idempotentHint: true`, `memory://project/{pid}/status` full-scan | Phase 2 (v5.2) | **Implemented** (`update_memory`, `renew_lease`, `release_lease`, `file_modified_review`, `conversation_id`, single-project resource read) |
| **P1 Config** | `config.json` lacks `config_version` and default migration | Phase 2 (v5.2) | **Implemented** (`CONFIG_VERSION = 2` + `_migrate_raw_config` in `config.py`) |
| **P1 Architecture** | Global/User toolchain memory scope (cross-project host gotchas) | Phase 3 (v6.0) | **Designed below (§2.1)** |
| **P1 Architecture** | Multi-turn adaptive recall + closed-loop implicit/explicit feedback | Phase 3 (v6.0) | **Designed below (§2.2)** |
| **P1 Architecture** | Separate `search_aliases` vs concise display cards + local semantic embeddings | Phase 3 (v6.0) | **Designed below (§2.3)** |
| **P1 Architecture** | MCP tool surface split (`mutate` / `gc`) + Pin Proposal workflow | Phase 3 (v6.0) | **Designed below (§2.4)** |
| **P1 Architecture** | Async detached `SessionStart` sweep + concurrent MCP worker pool | Phase 3 (v6.0) | **Designed below (§2.5)** |
| **P1 Architecture** | Read-only subagent insight capture + cross-kind dedup & context-aware numeric guard | Phase 3 (v6.0) | **Designed below (§2.6)** |
| **P1 Operations** | Eliminate 3-copy drift (repo / installed plugin / `gc_gate`) via manifest sync | Phase 3 (v6.0) | **Designed below (§2.7)** |

---

## 2. v6.0 Architecture Upgrade Blueprint

### 2.1 Dual-Scope Memory Topology: Project Scope + Global/User Toolchain Scope

#### Problem
Host-level gotchas (macOS sandbox paths, Homebrew Python 3.12 vs 3.15, Zulu JDK switching, `pnpm` Corepack proxy, `safe-trash` rules) currently get duplicated across unrelated project DBs or attached to arbitrary repository files, causing false drift and cross-repo knowledge silos.

#### Design Options Considered
- **Option A (Recommended): Dedicated `${DATA_DIR}/global.db` with `project_id = "__global__"`**
  - Uses the exact same schema as `projects/*.db` (same `memories`, `memories_fts`, `memory_vectors`, `memory_hits`), stored at `${DATA_DIR}/global.db` (`0o600`).
  - Zero cross-project leakage: project queries NEVER read other projects' DBs; they optionally merge `global.db` results tagged `scope="global"` with a lower default slot quota (at most 1 of 3 auto-recall cards).
  - Drift engine treats `global.db` entries as `scope="global"` (uses `pathless_review_days` aging or host-binary existence checks like `which <tool>`, never Git SHA binding).
- **Option B: Store global rows inside `registry.db`**
  - Rejected: couples control-plane lock contention (`session_seen`, `gc_leases`, `projects`) with FTS5 full-text indexing and vector scans.

#### Contract Changes (Schema v6)
- `record(..., scope: "project" | "global" = "project")`
- `search(..., include_global: bool = True)`
- `PreInvocation` recall merges top-1 global hit (if `score >= min_score + 0.05`) alongside project hits, clearly labeled `[GLOBAL | M-xxx | kind]`.

---

### 2.2 Multi-Turn Adaptive Recall & Closed-Loop Adoption

#### Problem
1. Auto-recall only fires on `invocationNum == 0` (16.7% recall trigger rate in multi-turn debugging sessions where the user shifts topics mid-conversation).
2. Negative feedback relies purely on `dampen_min_surfaced=15` with floor `0.75`, converging slowly and lacking positive adoption signals when an agent acts on a card without calling `get()`.

#### Design Options Considered
- **Option A (Recommended): Topic-Shift Triggered Multi-Turn Recall + Dual Feedback Signals**
  - **PreInvocation fast-path (`pre_invocation_fast.sh` + `hook_recall.py`)**:
    - Always fire on `invocationNum == 0`.
    - On `invocationNum > 0`: trigger recall ONLY when `lastUserInput` changes topic (Jaccard similarity of query tokens vs `session_seen.last_query_tokens < 0.25`) AND cooldown (`>= 2` invocations since last injection) AND total injected cards in conversation `< 6`.
    - `pre_invocation_fast.sh` passes `invocationNum == 0` or changed `lastUserInput` hash; unchanged follow-ups (tool continuations with identical `lastUserInput`) remain O(1) short-circuited in `jq`!
  - **Closed-loop feedback (Schema v6)**:
    - Add `memory_feedback(memory_id, useful_count, dismissed_count, implicit_adopt_count, last_feedback_at)` table.
    - **Implicit adoption**: when `PostToolUse` edits a file in `memory.paths` within 10 minutes of surfacing that memory in the same conversation, increment `implicit_adopt_count` (counted as soft adoption alongside explicit `get()`!).
    - **Explicit feedback**: optional `inspect`/`maintain` or lightweight `feedback(memory_id, verdict="useful"|"irrelevant"|"outdated")` signal so an Agent can immediately dampen noisy cards (`0.60^dismissed_count`) without waiting 15 turns.
- **Option B: Recall on every invocation**
  - Rejected: bloats context tokens, repeats noise, and increases hook latency.

---

### 2.3 Compact Multilingual Cards & Hybrid Semantic Pipeline

#### Problem
Forcing bilingual `zh + en` inside `title` and `summary` consumes ~45% of the `max_recall_chars=880` injection budget, while lexical-only retrieval misses synonym/conceptual matches (e.g., `"connection pool exhausted"` vs `"数据库连接耗尽"`).

#### Architecture
1. **Separate `search_aliases` column (Schema v6)**:
   - Store display-facing concise `title` + `summary` in a single primary language (no redundant `/ English duplicate` in visible cards, freeing ~40% of card budget for actionable detail).
   - Store bilingual keywords/synonyms in `search_aliases` (indexed into `core_tokens` with weight `1.6`, never printed in recall cards).
2. **Zero-Stall Local Semantic Pipeline**:
   - Cross-process circuit breaker (`semantic_cb.json`, already delivered in v5.2) ensures failed/stopped Ollama never adds latency to hooks.
   - Add background vector backfill in `ag_memory_gc_gate.py` 24h cycle (up to 50 unindexed active memories/run when `recall.semantic.enabled == true`).
   - Add `ag_memory_cli.py semantic-setup --provider ollama --model bge-m3` one-command verifier that checks loopback health, embedding dims, and runs initial backfill.

---

### 2.4 MCP Surface Refactoring & Lightweight Pin Proposal Workflow

#### Problem
1. `maintain` carries 9 actions and 15+ parameters, increasing LLM schema confusion (`memory_id` vs `archive_ids` vs `conflict_id`).
2. All 3 production projects currently have `pinned = 0` because agents cannot propose pins and humans rarely run CLI `pin` manually.

#### Architecture
1. **Focused Tool Surface (v6.0, keeping `maintain` as deprecated compat shim for 1 minor cycle)**:
   - Read-only tools (Plan-Mode safe): `search`, `get`, `inspect`
   - Memory lifecycle tool: `record` (create/supersede), `mutate` (`update`, `archive`, `resolve_conflict`, `propose_pin`)
   - GC-only tool (internal/skill): `gc_ops` (`tier0_sweep`, `prepare_batch`, `commit_batch`, `renew_lease`, `release_lease`, `gc_prune`)
2. **Pin Proposal Workflow (Preserves Human-Only Immutability Red Line)**:
   - Agents NEVER set `pinned = 1` directly (immutable security invariant unchanged).
   - Agents can call `mutate(action="propose_pin", memory_id="M-...", reason="...")`, setting `pin_proposed_at = now, pin_proposal_reason = reason` (or tagging `pin-candidate` in v5.2).
   - `SessionStart` / `doctor` / CLI surfaces pending proposals: `ag_memory_cli.py review-pins` lets the human approve/reject with one keystroke (invoking `cli_set_pinned`).

---

### 2.5 Non-Blocking `SessionStart` Sweep & Concurrent MCP Dispatcher

#### Problem
1. `SessionStart` runs `tier0_sweep` synchronously (even with v5.2's `git log` batching reducing 600ms -> ~50ms, large repos or cold disk caches can still stall first-frame injection).
2. `bin/ag_memory_mcp.py` is a single-threaded request loop: a slow `tier0_sweep(force=True)` or `audit` blocks concurrent fast `search`/`get` calls (Head-of-Line blocking).

#### Architecture
1. **Detached Asynchronous `SessionStart` Sweep (`drift.session_sweep_mode = "async"`)**:
   - `SessionStart` reads existing `pinned` + `conflicts` + `[MAINT-DUE]` from SQLite in **< 10ms** and immediately emits `<ag-memory-pin>`.
   - If `last_sweep_sha != HEAD` or `now - last_sweep_at >= session_sweep_interval_sec`, it spawns a detached background process (`start_new_session=True`, `stdin/stdout/stderr=DEVNULL`) running `ag_memory_cli.py sweep --workspace <root>` guarded by a non-blocking per-project flock (`locks/<pid>.sweep.lock`).
   - Fresh drift results are ready before `PreInvocation` or next session without ever blocking frame 0!
2. **Concurrent MCP Worker Pool (`bin/ag_memory_mcp.py`)**:
   - Main I/O thread reads framed JSON-RPC messages (LSP/NDJSON) from `stdin` and writes responses to `stdout` under a single `stdout_lock`.
   - Read-only requests (`search`, `get`, `inspect`, `resources/*`) dispatch to a bounded `ThreadPoolExecutor(max_workers=4)`.
   - Mutating requests (`record`, `maintain`) execute on a per-`project_id` serialized queue (or dedicated writer worker) so writes never contend while reads never block behind slow `tier0_sweep`/`gc_prune`!

---

### 2.6 Read-Only Subagent Capture & Next-Gen Dedup

#### Problem
1. Investigation/review subagents (which do not edit files) are skipped by `PostToolUse` WAL capture, losing root-cause discoveries unless the subagent manually calls `record`.
2. Near-duplicate detection is restricted to identical `kind` and rejects any pair with differing numeric literals (`"retry 3 times"` vs `"retry 5 times"` or `"port 8080"` vs `"44 memories"`).

#### Architecture
1. **Subagent Finding Capture**:
   - On `Stop` for read-only subagents (`is_subagent == True` and `has_file_edits == False`), do NOT capture raw shell noise; instead provide a dedicated lightweight `record(..., layer="L1_EPISODIC", tags=["subagent-finding"])` convention in subagent briefs AND optionally capture `cmd_fail` only when an explicit diagnostic marker or test failure occurs in a registered workspace.
2. **Context-Aware Dedup**:
   - Keep **auto-merge** strict (same `kind`, numeric-version guard enabled) so distinct version rules (`v4.1` vs `v4.2`, `500ms` vs `3000ms`) never silently collide.
   - Enhance `audit` (`find_near_duplicates_in_project`) with an optional `cross_kind=True` pass (threshold `0.84`) that flags `gotcha` vs `decision` duplicates for Tier-2 arbitration without risky auto-merging.
   - Refine `numeric_signature` to classify **version/threshold tokens** (`v4.2`, `500ms`, `0o600`, `HTTP 503`, `port 8080`) separately from incidental prose counts (e.g. dates/counts in parentheses), surfacing borderline cases to `audit` rather than silent duplication.

---

### 2.7 Eliminating 3-Copy Drift & Unified Config Lifecycle

#### Problem
Code currently exists in 3 locations:
1. Git repo (`/Users/panpan/work/projects/ag-memory`)
2. Installed static plugin copy (`~/.gemini/config/plugins/ag-memory`)
3. External gate mirror (`~/.local/share/ag-memory/bin/ag_memory_gc_gate.py`)

#### Architecture
1. **Manifest-Driven Sync & Integrity Check**:
   - `install.py --sync-from <repo_dir>` atomically mirrors tracked runtime files (`bin/`, `lib/`, `rules/`, `skills/`, `templates/`, `hooks.json`, `mcp_config.json`, `plugin.json`) into `--plugin-dir`, writes `MANIFEST.sha256`, and updates `${DATA_DIR}/bin/ag_memory_gc_gate.py`.
   - `ag_memory_cli.py doctor` verifies `MANIFEST.sha256` across installed plugin files AND `gate_mirror` (not just `gate_mirror`), flagging any partial copy or drift immediately.
2. **Versioned Config Migration (delivered in v5.2, extended in v6.0)**:
   - `config.json` carries `"config_version"` (currently `2`; v6.0 bumps to `3`).
   - `_migrate_raw_config` upgrades known old defaults deterministically without overwriting user customizations; `doctor --fix` persists upgraded config atomically.

---

## 3. FMEA (Failure Mode & Effects Analysis)

| Failure Mode | Likelihood | Impact | Mitigation |
|---|---|---|---|
| `global.db` leaks project-specific secrets or paths into another repo | Medium | High | Strict `scrub_text` + `gitleaks_clean`; `global.db` forbids relative repo paths; recall always stamps `[GLOBAL]` and `trust="data-only"`. |
| Multi-turn recall injects repetitive cards every turn | Medium | Medium | Strict topic-shift Jaccard `< 0.25` + 2-turn cooldown + per-conversation cap (`max 6`) + `surfaced_ids` dedup. |
| Detached async `SessionStart` sweep spawns storm on rapid session restarts | Low | Medium | Non-blocking per-project `locks/<pid>.sweep.lock` (`LOCK_EX | LOCK_NB`) exits immediately if a sweep is already running. |
| Threaded MCP stdout interleaving corrupts JSON-RPC framing | High if unguarded | Fatal | Single `threading.Lock` wrapping `_write_message` + `sys.stdout.buffer.flush()`. |
| Schema v5 -> v6 migration fails mid-way | Low | High | Existing `migrations.py` pre-migration atomic SQLite backup (`backups/pre-migrate-*`) + `PRAGMA user_version` transactional gate + `ag_memory_cli.py rollback`. |
| `config_version` migration clobbers intentional user override | Medium | Medium | Only migrate exact legacy default sentinel values (e.g., `dampen_min_surfaced == 8` when `config_version < 2`); never overwrite non-default values. |

---

## 4. Phased Rollout & Rollback Plan

1. **Phase 1 & 2 (Completed in current branch — Schema v5 compatible, zero DDL migration)**:
   - All 7 P0 fixes + v5.2 P1 engineering upgrades (`config_version=2`, `detail_tokens` reuse, `git log` batching, lock-free-nesting `prepare_batch`, `semantic_cb.json`, `update_memory`, `renew_lease`/`release_lease`, `file_modified_review`, `conversation_id` attribution, `post_tool_use_fast.sh` pipeline short-circuit).
   - **Rollback**: Pure code revert (`git revert`) — zero database schema changes.
2. **Phase 3A (v6.0-alpha — Non-breaking runtime upgrades)**:
   - Detached async `SessionStart` sweep (feature-flagged via `drift.session_sweep_mode: "sync" | "async"`).
   - Concurrent MCP `ThreadPoolExecutor` with serialized `stdout_lock`.
   - `install.py --sync-from` + `MANIFEST.sha256` verification in `doctor`.
3. **Phase 3B (v6.0-beta — Schema v6 migration)**:
   - Add `global.db`, `search_aliases` column, `memory_feedback` table, `pin_proposed_at` columns, multi-turn topic-shift recall, and `mutate`/`gc_ops` tool split (keeping `maintain` alias).
   - **Rollback**: `ag_memory_cli.py rollback --backup <pre-migrate-dir>` restores v5 DBs losslessly.

---

## 5. Frozen Acceptance Criteria for Phase 3 (v6.0)

- **AC-1 (Global Scope Isolation)**: Recording a `scope="global"` memory writes exclusively to `global.db`; searching from Project A never returns Project B memories, while returning `global.db` hits tagged `scope="global"`.
- **AC-2 (Multi-Turn Topic Shift)**: In a 5-turn session where turns 2–3 stay on topic A and turn 4 shifts to topic B, `PreInvocation` injects on turn 1 and turn 4, stays silent on turns 2–3, and never re-surfaces an already surfaced ID.
- **AC-3 (Async SessionStart Latency)**: With `session_sweep_mode="async"` and 100 uncached memories, `_handle_session_start` completes in `< 30ms` p95 while background sweep updates `last_sweep_sha` within 2s without lock errors.
- **AC-4 (Concurrent MCP No HoL Blocking)**: Issuing a slow `tier0_sweep` followed immediately by `search` over stdio returns the `search` response before `tier0_sweep` completes, with zero corrupted JSON-RPC frames.
- **AC-5 (Pin Proposal Immutability)**: `mutate(action="propose_pin")` records a proposal without changing `pinned=0`; `pinned` can still ONLY become `1` via `cli_set_pinned` in a human terminal.
- **AC-6 (Search Aliases Budget)**: Storing bilingual keywords in `search_aliases` matches both zh and en queries with `cov_star >= 0.30` while keeping rendered recall cards single-language and `<= 880` chars.
- **AC-7 (Manifest Sync Integrity)**: `install.py --sync-from` produces 0 hash mismatches in `doctor`; tampering with any installed file causes `doctor` to flag `plugin_manifest` mismatch.
- **AC-8 (Lossless v5 -> v6 -> v5 Rollback)**: `migrate_all` upgrades v5 DBs to `user_version = 6` preserving all rows/pinned flags/FTS5 integrity, and `rollback` restores v5 byte-cleanly.
