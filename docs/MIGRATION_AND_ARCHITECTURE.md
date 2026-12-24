# 迁移、回滚与架构指南（Migration & Architecture — v4.0.0）

## 1. Schema `v2/v3 -> v4` 迁移内容
`lib/ag_memory/schema.py` 为唯一 DDL 真相源，`lib/ag_memory/migrations.py` 在 `.migrate.lock` 排他锁下执行幂等链式迁移（`v0/v2 -> v3 -> v4` 或 `v3 -> v4`），迁移前使用 `sqlite3.backup()` 生成不受轮转清理的 `backups/pre-migrate-v4-<ts>-<pid>/`：
- **`registry.db`**：`projects` 增加 `last_sweep_at INTEGER NOT NULL DEFAULT 0`。
- **`project.db`**（无 `memories` 表重建，保留 `ON DELETE CASCADE`）：
  - 新增 `committed_leases(lease_id, committed_at)` 与 `idx_committed_leases_ts`（`gc_prune` 清理 >14 天记录）。
  - 新增 `memory_vectors` 表（默认空表，供可选语义重排使用）。
  - `memories` 增加 `drifted_since INTEGER NOT NULL DEFAULT 0`；清洗历史 `supersedes_id = id` 脏行并安装 `trg_mem_no_self_sup_i` / `trg_mem_no_self_sup_u`。
  - `memory_hits` 增加 `recall_hit_count` / `search_hit_count`，按 `MIN(hit_count, surfaced_count)` 与 `MAX(0, hit_count - surfaced_count)` 回填。
- 迁移后自动执行 `PRAGMA integrity_check`、双 FTS5 `integrity-check` 与 `PRAGMA wal_checkpoint(TRUNCATE)`。

## 2. 完整 `v4 -> v3` 多库回滚 Runbook
1. 退出 Antigravity IDE，确认无存活 `ag_memory_mcp.py` 与 GC Sidecar 进程。
2. 定位最新 `${AG_MEMORY_DIR}/backups/pre-migrate-v4-<timestamp>-<pid>/`。
3. 使用 `safe-trash` 移除 `${AG_MEMORY_DIR}/registry.db-{wal,shm}` 与 `${AG_MEMORY_DIR}/projects/*.db-{wal,shm}`。
4. 同时还原备份目录内的 `registry.db` 与**全部** `projects/*.db`（切勿混用不同版本的库）。
5. 切回 v3.0.0 代码并校验 `PRAGMA user_version == 3` 及 `PRAGMA integrity_check == ok`。

## 3. 模块架构（v4.0.0 单向无环）
| 模块 | 职责 |
| :--- | :--- |
| `lib/ag_memory/schema.py` | 唯一 DDL / 触发器 / FTS5 真相源 |
| `lib/ag_memory/config.py` | 配置加载校验（保留未知键）、`resolve_data_dir`、`ensure_fallback_path`、无 `umask` 安全写 helpers |
| `lib/ag_memory/db.py` | WAL/FTS5 连接、Authorizer、版本门禁、线程安全 `HIT_BUFFER`、`wal_episodes` 重算 |
| `lib/ag_memory/migrations.py` | `v0/v2 -> v3 -> v4` 排他迁移与 `-wal`/`-shm` 安全只读探测 |
| `lib/ag_memory/tokenizer.py` | 中英代码双粒度分词（修复泛化双字词与技术词误杀） |
| `lib/ag_memory/semantic.py` | 可选纯标准库语义重排（默认关闭、localhost SSRF 防护、Fail-Open） |
| `lib/ag_memory/recall.py` | FTS5 + IDF `cov*`（消除 `u_*` 膨胀）+ 连续降权 + 可选语义融合 + Staging 检索 |
| `lib/ag_memory/git_ctx.py` | 纯 Python Git 拓扑（无反向依赖 `drift`）、`symbol_exists` 三值返回 |
| `lib/ag_memory/drift.py` | 实时脏改动检测、DETACHED HEAD 防污染、`drifted_since` 追踪、`tier0_sweep` |
| `lib/ag_memory/gc_ops.py` | 严格锁序 `reclaim_expired_leases`、`committed_leases` 愈合、公平调度、`gc_prune` |
| `lib/ag_memory/memory_crud.py` | CRUD、锚定 `WAL-*` 窗口、`truncated` 标记、命中分流 |
| `lib/ag_memory/export_io.py` | 无损 JSON/Markdown 导入导出（保留 `hits`、`supersedes_id`、`--restore-pinned`） |
| `lib/ag_memory/ops.py` | 纯公开 API 门面（已移除私有 `_` 导出） |
| `lib/ag_memory/scrub.py` | 脱敏、64KB 正则上界、字段级 `redact_with_gitleaks` |
| `lib/ag_memory/telemetry.py` | 5 MB 分片 JSONL 日志、精准 `adoption_rate` 漏斗 |
