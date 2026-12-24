# ag-memory (v3.0.0)

零侵入、本地优先（local-first）的 AI 编程助手项目与时序记忆系统。基于外部化单项目隔离的 SQLite WAL + FTS5 引擎、生命周期 Hook 与纯标准库（pure-stdlib）JSON-RPC 2.0 Stdio MCP 服务，实现“高信噪比召回、零仓库污染、低延迟增量蒸馏”。

## 核心特性（v3.0.0 亮点）

- **零侵入外部存储**：所有数据存储于 `${AG_MEMORY_DIR}`（默认 `~/.local/share/ag-memory`，`0700` 目录 / `0600` 文件），绝不向目标 Git 仓库写入任何文件。
- **外部化配置与边界校验（Externalized Config）**：通过 `${AG_MEMORY_DIR}/config.json`（`0600`）统一管理 GC 水位线、召回阈值与保留策略；`security.scrubbing_enabled` 与 `security.pinned_immutable` 设为不可变安全不变量。
- **事务级 Schema 迁移与降级保护**：引入 `PRAGMA user_version = 3`、`schema_migrations`、排他锁 `.migrate.lock` 与 `backups/pre-migrate-v3-<ts>-<pid>/` 迁移前快照（不参与常规备份轮转）；遇到更高版本库自动触发 `IncompatibleSchemaError` 并使 Hook Fail-Open 返回 `{}`。
- **高精度双粒度 FTS5 召回与 Staging 索引**：
  - 4 列 `memories_fts`（`core_tokens`、`detail_tokens`、`title`、`summary`）配合 `memories_fts_vocab` IDF 加权与非对称覆盖率重排（`min_cov_star = 0.30`，`min_score = 0.28`）。
  - 新增 `wal_episodes` 与 `wal_staging_fts` 虚拟表，彻底移除旧版 60 行 WAL 扫描上限，确保未压缩的近期上下文可稳定召回。
  - 忽略展示降权（Ignored-Surface Dampening）：`surfaced_count >= 8` 且 `hit_count == 0` 的非置顶记忆自动衰减（默认因子 `0.90`），`pinned = 1` 红线豁免。
- **2 小时双水位线零 Token 门控 GC**：`ag_memory_gc_gate.py` 使用 `flock` 防重入锁与双水位线（`pending_wal_count >= 25` 或 `oldest_pending_at >= 6h`）判定，空闲时 0 Token 消耗；触发后按项目 `last_gc_at` 公平调度，单次最多批处理 `4 × 40` 条，失败按 `[30, 120, 360]` 分钟指数退避。
- **低噪 WAL 捕获与安全 MCP 退出**：回合级 `file_edit` 去重、并发安全的 `user_why` 原子刷写、基于 `step_idx` 校验的 `cmd_fail` 捕获，以及 MCP 服务 `SIGTERM` 下通过 `set_wakeup_fd` 立即唤醒并执行 `HIT_BUFFER.flush_all()`。

## 架构总览

```mermaid
flowchart LR
    IDE["Antigravity IDE / Agent"] -->|"SessionStart / PreInvocation / PostToolUse / Stop"| HOOK["ag_memory_hook.py (Fail-Open)"]
    HOOK -->|"Read-Only Recall (<ag-memory-pin> / <ag-memory-recall>)"| REG["registry.db (projects, gc_leases, session_seen)"]
    HOOK -->|"Turn-Scoped WAL Append"| PROJ["projects/<slug>-<id>.db (SQLite WAL + FTS5)"]
    IDE <-->|"JSON-RPC 2.0 Stdio (search / get / record / maintain)"| MCP["ag_memory_mcp.py (HIT_BUFFER)"]
    MCP --> REG
    MCP --> PROJ
    CRON["2h Cron (0 */2 * * *)"] --> GATE["ag_memory_gc_gate.py (flock + Dual Watermark)"]
    GATE -->|"Idle: Exit 0 (0 Tokens)"| REG
    GATE -->|"Triggered: Max 4 x 40 Batches"| GC["Flash Distillation Worker (agentapi)"]
    GC -->|"prepare_batch / commit_batch / tier0_sweep"| MCP
```

## 实测开销指标（Measured Overhead）

| 维度 | 实测指标 | 说明 |
| :--- | :--- | :--- |
| **常驻内存（RSS）** | **~34 MB** | 纯 Python 标准库 Stdio MCP 进程 + SQLite WAL 缓存，无第三方重型依赖 |
| **Hook 延迟** | **30–120 ms** | 纯 Python Git 拓扑解析 + `PreInvocation` 快速路径，远低于 250 ms 预算 |
| **磁盘占用** | **~4.3 MB** | 外部化 SQLite WAL/FTS5 库 + 按月轮转 JSONL 遥测日志（含多项目历史数据） |
| **空闲 GC 消耗** | **0 Token** | 未达水位线（`< 25` 条且 `< 6h`）或存在并发锁时 `ag_memory_gc_gate.py` 直接退出 |

## 快速开始（Quick Start）

```bash
# 1. 克隆仓库
git clone https://github.com/mora-na/ag-memory.git
cd ag-memory

# 2. 初始化外部数据目录（0700/0600）、同步 GC 门控脚本并检查环境
python3 -B ./bin/install.py --data-dir "${AG_MEMORY_DIR:-$HOME/.local/share/ag-memory}"

# 3. 执行健康检查（Doctor）
python3 -B ./bin/ag_memory_cli.py --data-dir "${AG_MEMORY_DIR:-$HOME/.local/share/ag-memory}" doctor
```

> 若从 `v2.x` 升级，请先阅读迁移指南并执行 `python3 -B ./bin/install.py --migrate --dry-run` 预览迁移计划。

## 文档导航

| 文档 | 内容说明 |
| :--- | :--- |
| [docs/INSTALL.md](docs/INSTALL.md) | 环境前置要求、`install.py` 参数详解、Antigravity 插件与 Sidecar 配置、`doctor` 验证与卸载清理 |
| [docs/FIRST_RUN.md](docs/FIRST_RUN.md) | `config.json` 全量配置项与调优表、2 小时双水位线设计原理、CLI 置顶红线操作与冒烟测试 |
| [docs/MCP_GUIDE.md](docs/MCP_GUIDE.md) | `search` / `get` / `record` / `maintain` 全工具参考、Token 预算、Prompt 注入防护与 JSON 示例 |
| [docs/MIGRATION_AND_ARCHITECTURE.md](docs/MIGRATION_AND_ARCHITECTURE.md) | `v2.x -> v3.0` Schema 迁移流程、线上升级与回滚 Runbook、模块职责映射及扩展开发指南 |
