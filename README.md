# ag-memory (v4.0.0)

零侵入、本地优先（local-first）的 AI 编程助手项目与时序记忆系统。基于外部化单项目隔离的 SQLite WAL + FTS5 v4 引擎、不可变插件打包、生命周期 Hook 快速路径与纯标准库 JSON-RPC 2.0 Stdio MCP 服务。

## 核心特性（v4.0.0 亮点）

- **不可变插件包与零裂脑数据解析**：插件源码目录保持只读便携（`install.py` 不再覆写 `hooks.json`/`mcp_config.json`/`pre_invocation_fast.sh`），支持 `PLUGIN_DATA` 新装回退并优先复用已有 XDG / `~/.local/share/ag-memory` 数据库。
- **单源 Schema v4（`lib/ag_memory/schema.py`）与跨库自愈**：
  - 统一 `registry.db` 与 `project.db` 的全部 DDL 与触发器定义（无表重建，保留 `ON DELETE CASCADE`）。
  - 新增 `committed_leases` 幂等账本，严格遵守锁序 `project_lock(pid) -> project.db -> short registry.db RW`，自动愈合跨库提交中断，彻底消除 TOCTOU 租约误重置。
  - 新增 `trg_mem_no_self_sup_i` / `trg_mem_no_self_sup_u` 触发器杜绝自引用 `supersedes_id`。
- **公平 GC 调度与异步安全退避**：
  - `commit_batch` 提交即推进 `last_gc_at`，杜绝高频项目饿死其他项目。
  - 异步 `agentapi` 返回 `rc==0` 不再误触发退避，仅在后续巡检超 `max(spawn_guard_sec, spawn_timeout_sec)` 且零租约时退避。
  - 原子备份暂存 `.tmp-*` 与 `.expired/` 隔离排除于 `backup_hard_cap` 之外。
- **高精度中英分词、可选语义重排与漂移自愈**：
  - 独立 `tokenizer.py` 修复技术词停用误杀、泛化中文双字词丢失与单字 `u_*` 分母膨胀。
  - `semantic.py` 提供默认关闭、零强制依赖、仅允许 `localhost` 的可选 Embedding 重排与 Fail-Open。
  - `drifted_since` 追踪漂移时长，`gc_prune` 自动归档漂移 >30 天非置顶 `L1_EPISODIC`，`L2_SEMANTIC` 进入仲裁队列。
- **MCP v4 与 Hook 快速短路**：
  - 新增只读 `inspect` 工具（`readOnlyHint: true`）与 `memory://` MCP Resources，补全 `maintain.upserts[]`/`resolution` 严格 Schema 与多行 LSP `Content-Length` 解析。
  - 新增 `bin/post_tool_use_fast.sh` 严格只读白名单短路，避免无关 Shell 命令触发 Python 冷启动。
  - `memory_hits` 拆分 `recall_hit_count` / `search_hit_count`，校准 `adoption_rate` 至 `[0.0, 1.0]`。

## 文档导航

| 文档 | 内容说明 |
| :--- | :--- |
| [docs/INSTALL.md](docs/INSTALL.md) | 安装前置依赖、不可变插件包与 `PLUGIN_DATA` 解析、`install.py` 与 `doctor` 验证 |
| [docs/FIRST_RUN.md](docs/FIRST_RUN.md) | `config.json` v4 全量配置（含 `semantic` / `drift` / `telemetry`）、调优与置顶红线管理 |
| [docs/MCP_GUIDE.md](docs/MCP_GUIDE.md) | `search` / `get` / `record` / `inspect` / `maintain` 全工具、MCP Resources 与安全边界 |
| [docs/MIGRATION_AND_ARCHITECTURE.md](docs/MIGRATION_AND_ARCHITECTURE.md) | `v2/v3 -> v4` 迁移流程、完整多库回滚 Runbook 与 v4 模块架构 |
