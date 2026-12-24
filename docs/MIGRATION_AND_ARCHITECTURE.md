# 迁移、回滚与架构指南（Migration & Architecture — v5.0.0）

## 1. Schema `v4 -> v5` 迁移内容
`lib/ag_memory/schema.py` 为唯一 DDL 真相源，`lib/ag_memory/migrations.py` 在 `.migrate.lock` 排他锁下执行幂等链式迁移（`v0/v2 -> v3 -> v4 -> v5`），迁移前使用 `sqlite3.backup()` 生成不受轮转清理的 `backups/pre-migrate-v5-<ts>-<pid>/`：
- **`registry.db`**：记录 `schema_migrations(version=5, name='v4_to_v5_registry')`；事务内执行 `PRAGMA integrity_check` 通过后才提交 `PRAGMA user_version = 5`。
- **`project.db`**：
  - 新增 `idx_wal_proj_state_id` 与 `idx_wal_conv_state` 复合索引，消除 `prepare_batch` 临时 B-Tree 排序与 `recompute_wal_episode` 全表扫描。
  - 在安全卸载/恢复 `trg_mem_pin_u`、`trg_mem_pin_d` 与 `trg_mem_au` 的事务内，使用 v5 分词器重算全部 `memories`（含 `pinned=1`）并清空冗余 `memories.fts_tokens = ''`；重算全部 `pending|leased` `wal_episodes`；重建 `memories_fts` 与 `wal_staging_fts`。
  - 在 `BEGIN IMMEDIATE` 事务内完成 `PRAGMA integrity_check` 与双 FTS5 `integrity-check` 后才提交 `PRAGMA user_version = 5`（随后执行 `wal_checkpoint(TRUNCATE)`）。

## 2. 完整 `v5 -> v4` 多库回滚 Runbook
1. 退出 Antigravity，确认无存活 `ag_memory_mcp.py` 与 GC Sidecar 进程。
2. 定位 `${AG_MEMORY_DIR}/backups/pre-migrate-v5-<timestamp>-<pid>/`。
3. 使用 `safe-trash` 移除 `${AG_MEMORY_DIR}/registry.db-{wal,shm}` 与 `${AG_MEMORY_DIR}/projects/*.db-{wal,shm}`。
4. 同时还原备份目录内的 `registry.db` 与**全部** `projects/*.db`（切勿混用不同版本）。
5. 切回 v4.0.0 代码并校验 `PRAGMA user_version == 4` 及 `PRAGMA integrity_check == ok`。

## 3. 核心架构不变量（v5.0.0）
- 单一 DDL 真相源（`lib/ag_memory/schema.py`）、零 `os.umask(` 污染、无 `git_ctx -> drift` 循环依赖。
- `_rw_authorizer` 严格禁止写入 `PRAGMA user_version = <N>`；`HitBuffer` 与 `record_surfaced_nonblocking` 写入前检查 `user_version <= SCHEMA_VERSION`。
- 统一写核心 `upsert_memory_tx` 服务于 `record_memory` 与 `commit_batch`；`resolve_conflict` 在 `project_lock` 与 `BEGIN IMMEDIATE` 事务内执行仲裁与向量更新。
- 严格锁序 `project_lock(pid) -> project.db -> short registry.db RW`；外部 I/O（Git/gitleaks/embedding）严格在 SQLite 写事务外执行。
