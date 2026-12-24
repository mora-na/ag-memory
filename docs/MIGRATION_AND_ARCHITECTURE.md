# 迁移、回滚与架构指南（Migration & Architecture）

本文档详述 `ag-memory` 从 `v2.x` 升级至 `v3.0.0` 的事务迁移机制、线上升级顺序、回滚 Runbook、模块职责划分及后续扩展方法。

---

## 1. Schema `v2.x -> v3.0` 迁移序列与备份保护

`lib/ag_memory/migrations.py` 基于 `PRAGMA user_version`（v2.x 为 `0`，v3.0 为 `3`）及 `schema_migrations` 表执行确定性迁移，全过程受 `${AG_MEMORY_DIR}/.migrate.lock` 排他 `flock` 保护：

1. **版本门禁（Version Guard）**：
   - `user_version > 3`：立即抛出 `IncompatibleSchemaError`，拒绝降级写入或误读。
   - `0 < user_version < 3`（或已有表但 `user_version == 0`）：普通 `open_*_ro/rw(..., allow_migrate=False)` 抛出 `SchemaMigrationRequiredError`；生命周期 Hook 捕获后自动 Fail-Open 返回 `{}`。
   - `user_version == 3`：幂等返回 `already_current`。
2. **迁移前热备份保护（`pre-migrate-v3-*`）**：
   - 在任何 `ALTER TABLE` / 重建索引之前，通过 `sqlite3.Connection.backup()` 将 `registry.db` 及全部项目库备份至 `${AG_MEMORY_DIR}/backups/pre-migrate-v3-<YYYYMMDD-HHMMSS>-<pid>/`。
   - `ag_memory_gc_gate.py` 中的 `_list_db_backup_dirs()` 明确跳过 `pre-migrate-*`（及 `plugin-*`）目录，保证迁移前快照**永不被常规 5 份轮转策略自动清理**。
3. **`registry.db` 增量变更**：
   - 创建 `schema_migrations` 表。
   - 为 `projects` 补充 `pending_wal_count`、`oldest_pending_at`、`last_gc_at` 三列；重建复合索引 `idx_proj_pending(has_pending_wal, last_gc_at ASC, oldest_pending_at ASC)`。
   - 为 `gc_leases` 补充 `claimed_at` 列并按 `MAX(0, expires_at - 600)` 回填历史值。
4. **单项目库 `projects/<slug>-<id>.db` 原子重索引与回填**：
   - **安全解锁置顶触发器**：在同一个 `BEGIN IMMEDIATE` 事务内先临时 `DROP TRIGGER`（包括 `trg_mem_pin_u`、`trg_mem_pin_d` 及旧 FTS 触发器）与旧 `memories_fts`，从而安全为 `pinned = 1` 与普通行回填 `core_tokens`、`detail_tokens`、`fts_tokens`。
   - 为 `memory_hits` 补充 `surfaced_count` 与 `last_surfaced_at`。
   - 重建 4 列 `memories_fts`（`core_tokens`, `detail_tokens`, `title`, `summary`）、`memories_active_v` 视图、`memories_fts_vocab`（若 SQLite 支持）及全部 FTS 触发器，并**重新恢复 `trg_mem_pin_u` / `trg_mem_pin_d` 触发器**。
   - 创建 `wal_episodes` 表与 `wal_staging_fts` 虚拟表，遍历 `processed_state IN ('pending', 'leased')` 的会话并回填初始 Episode 索引。
   - 写入 `PRAGMA user_version = 3` 后提交事务，随后执行 `PRAGMA integrity_check`、两张 FTS5 表的 `integrity-check` 以及 `PRAGMA wal_checkpoint(TRUNCATE)`。
   - 调用 `sync_project_pending_stats()` 将精确待处理 WAL 数量与最老时间戳同步回 `registry.db`。

---

## 2. 线上升级顺序（Live Upgrade Order）

请严格按以下顺序执行，切勿在未迁移前直接让旧库承接写流量：

```bash
# 1. 手动执行一次常规快照备份
python3 -B ./bin/ag_memory_cli.py --data-dir "${AG_MEMORY_DIR:-$HOME/.local/share/ag-memory}" backup

# 2. 部署/更新 v3.0.0 插件代码至目标插件目录

# 3. 干跑预览迁移计划
python3 -B ./bin/install.py --data-dir "${AG_MEMORY_DIR:-$HOME/.local/share/ag-memory}" --migrate --dry-run

# 4. 执行事务级迁移（自动生成 pre-migrate-v3-* 备份）
python3 -B ./bin/install.py --data-dir "${AG_MEMORY_DIR:-$HOME/.local/share/ag-memory}" --migrate

# 5. 重启 Antigravity IDE / MCP 服务，并运行健康检查
python3 -B ./bin/ag_memory_cli.py --data-dir "${AG_MEMORY_DIR:-$HOME/.local/share/ag-memory}" doctor
```

---

## 3. 回滚 Runbook（Rollback Procedure）

若升级后需回退至 `v2.5`，**核心红线是在覆盖 `.db` 文件前必须先移除残留的 `-wal` 与 `-shm` 文件**，否则 SQLite 会在打开旧 `.db` 时重放或错配 v3 WAL 帧导致损坏：

1. **停止写入方**：退出 Antigravity IDE，确认无存活的 `ag_memory_mcp.py` 进程，并暂停 GC Sidecar 调度。
2. **定位迁移前备份目录**：
   ```bash
   ls -la "${AG_MEMORY_DIR:-$HOME/.local/share/ag-memory}/backups" | grep pre-migrate-v3
   ```
3. **移除残留 `-wal` / `-shm` 文件**（建议使用 `safe-trash` 归档，切勿直接对恢复后的旧库保留旧 WAL）：
   ```bash
   DATA_DIR="${AG_MEMORY_DIR:-$HOME/.local/share/ag-memory}"
   for f in "$DATA_DIR"/registry.db-wal "$DATA_DIR"/registry.db-shm "$DATA_DIR"/projects/*.db-wal "$DATA_DIR"/projects/*.db-shm; do
     [ -e "$f" ] && safe-trash "$f"
   done
   ```
4. **从 `pre-migrate-v3-*` 还原数据库文件**：
   ```bash
   BACKUP_DIR="$DATA_DIR/backups/pre-migrate-v3-<timestamp>-<pid>"
   cp "$BACKUP_DIR/registry.db" "$DATA_DIR/registry.db"
   cp "$BACKUP_DIR"/*.db "$DATA_DIR/projects/" 2>/dev/null || true
   # 注意：若项目库在 backups 中与 registry.db 同目录，请避免将 registry.db 误拷入 projects/
   ```
   > 更精确的还原脚本建议显式区分 `registry.db` 与 `projects/<slug>-<id>.db`（仅还原对应文件名）。
5. **切回 `v2.5` 代码并验证完整性**：
   ```bash
   python3 -c "import sqlite3, os; d=os.path.expanduser('~/.local/share/ag-memory/registry.db'); c=sqlite3.connect(d); print('uv=', c.execute('PRAGMA user_version').fetchone()[0], 'chk=', c.execute('PRAGMA integrity_check').fetchone()[0])"
   ```
   预期输出：`uv= 0 chk= ok`。

---

## 4. 模块职责映射（Module Decomposition Map）

| 模块路径 | 核心职责 |
| :--- | :--- |
| `lib/ag_memory/__init__.py` | 导出 `__version__ = "3.0.0"` 与 `SCHEMA_VERSION = 3` |
| `lib/ag_memory/config.py` | 外部 `config.json` 加载、严格边界裁剪、不可变安全键校验与 XDG 路径解析 |
| `lib/ag_memory/db.py` | SQLite WAL+FTS5 DDL、`IncompatibleSchemaError` / `SchemaMigrationRequiredError`、硬件级只读/读写 Authorizer、`recompute_wal_episode`、`sync_project_pending_stats`、`HIT_BUFFER`、`cli_set_pinned`、`reindex_project_fts` |
| `lib/ag_memory/migrations.py` | `migrate_all` / `migrate_registry_db` / `migrate_project_db`、`.migrate.lock` 与 `pre-migrate-v3-*` 备份 |
| `lib/ag_memory/git_ctx.py` | 零子进程 Git/Worktree/Submodule 拓扑解析、3 级 Squash-Merge 晋升判断、动态路径排除与无 `rg` 目录遍历 |
| `lib/ag_memory/drift.py` | `check_memory_drift`（含 `allow_repo_fallback` 与 `deadline`）与增量 `tier0_sweep`（单条 git 超时隔离、`mark_gc_complete` 开关） |
| `lib/ag_memory/memory_crud.py` | `record_memory`、`get_memories_and_wal`（`M-*` 与扩展 `WAL-*`）、`set_pin_state`、`archive_memory`、`export_memories`、`import_memories`、`get_status` |
| `lib/ag_memory/gc_ops.py` | 项目级 `flock`、`reclaim_expired_leases`、`prepare_batch`（支持 `project_id` 锁定）、`commit_batch`（事务外预计算 git）、`resolve_conflict`、`gc_prune` |
| `lib/ag_memory/recall.py` | `tokenize_dual`、`build_split_fts_tokens`、4 列 `memories_fts` + `memories_fts_vocab` IDF、`search_memories`（含忽略降权）、`search_recent_staging`（基于 `wal_staging_fts`） |
| `lib/ag_memory/ops.py` | 向后兼容的薄门面（Facade）：重导出 `drift`、`memory_crud`、`gc_ops` 中的全部 24 个公开与内部兼容符号 |
| `lib/ag_memory/scrub.py` | 高危路径黑名单、正则与 `gitleaks` 脱敏、标签转义、命令骨架归类 |
| `lib/ag_memory/telemetry.py` | 按月轮转 JSONL 结构化日志、召回漏斗与延迟分位数（P50/P95）统计 |
| `bin/ag_memory_hook.py` | 4 个生命周期 Hook 入口，Fail-Open 边界、子代理隔离、WAL 去重与原子 `user_why` 刷写 |
| `bin/pre_invocation_fast.sh` | `PreInvocation` 零 Python 开销快速短路脚本 |
| `bin/ag_memory_mcp.py` | Stdio JSON-RPC 2.0 MCP 服务（`set_wakeup_fd` + `SIGTERM` `HIT_BUFFER.flush_all()`） |
| `bin/ag_memory_cli.py` | 人工终端管理 CLI（`status` / `stats` / `logs` / `sweep` / `pin` / `add-pin` / `config` / `migrate` / `doctor` 等） |
| `bin/ag_memory_gc_gate.py` | 2h 定时门控（`flock` + 双水位线 + 退避 + 租约回收 + 72h 自动备份） |
| `bin/install.py` | 初始化外部目录、同步 Gate 镜像、装配 Sidecar 与触发迁移 |

---

## 5. 扩展开发指南（How to Extend）

### 新增 Schema 迁移（例如 `v4`）
1. 在 `lib/ag_memory/__init__.py` 递增 `SCHEMA_VERSION = 4`。
2. 同步更新 `lib/ag_memory/db.py` 中的 `REGISTRY_DDL_STATEMENTS` / `PROJECT_DDL_STATEMENTS`（保证新库直接初始化为最新结构）。
3. 在 `lib/ag_memory/migrations.py` 中增加 `v3 -> v4` 的增量逻辑（保留 `v2 -> v3` 分支以支持跨版本升级），更新 `pre-migrate-v4-*` 标签并记录 `schema_migrations(version=4, ...)`。
4. 在 `tests/test_migrations.py` 补充从 `v0`/`v3` 升级至 `v4` 的往返与幂等测试。

### 新增 MCP 工具或 `maintain` 动作
1. 将纯业务逻辑写入 `lib/ag_memory/` 对应子模块，并在 `lib/ag_memory/ops.py` 门面暴露。
2. 在 `bin/ag_memory_mcp.py` 的 `_TOOLS` Schema 与 `_handle_request` / `_tool_maintain` 分发中添加入口，遵循输入脱敏与只读/读写连接分离原则。
3. 更新 `docs/MCP_GUIDE.md` 并在 `tests/test_drift_mcp_cli.py` 中补充 JSON-RPC 集成断言。

### 新增生命周期 Hook
1. 在 `hooks.json` 声明 Hook 名称、匹配器与严格超时（建议 `<= 3s`）。
2. 在 `bin/ag_memory_hook.py` 增加对应分支，必须用最外层 `try/except` 包裹实现 Fail-Open（异常时输出 `{}` 或 `{"decision":"allow"}` 并记录遥测错误日志），且禁止阻塞用户主对话。
