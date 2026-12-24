# MCP 工具与资源参考手册（MCP Guide — v4.0.0）

`bin/ag_memory_mcp.py` 为纯标准库 **JSON-RPC 2.0 Stdio MCP 服务**（`serverInfo.version == "4.0.0"`），支持多行 LSP `Content-Length` 与 NDJSON 双帧协议；守护进程内 `HIT_BUFFER` 按 `threshold=5` / `30s` / `SIGTERM` 批量原子落盘。

## 1. 工具总览（5 工具）

| 工具名 | 注解 | 说明 |
| :--- | :--- | :--- |
| `search` | `readOnlyHint: true` | 混合 FTS5 + IDF `cov*` + 可选语义重排 + Staging 检索（必填 `workspace_path`） |
| `get` | `readOnlyHint: true` | 读取 `M-*`（精确分流 `recall_hit_count` / `search_hit_count`）与 `WAL-*`（以目标为中心的兄弟窗口 + `truncated`） |
| `record` | `idempotentHint: true` | 主动写入/覆盖记忆（严格必填 `workspace_path`，禁止跨仓写入） |
| **`inspect`** | `readOnlyHint: true` | 只读诊断：`status` / `stats` / `logs` / `list_conflicts`（含 `stale_drift` 队列） |
| `maintain` | `destructiveHint: true` | 写维护：`tier0_sweep` / `prepare_batch` / `commit_batch` / `resolve_conflict` / `gc_prune`（保留旧 4 个只读动作兼容透传并记 warn） |

## 2. MCP Resources（`capabilities.resources`）

| URI | 说明 |
| :--- | :--- |
| `memory://projects` | 已注册项目只读摘要（`trust: "data-only"`） |
| `memory://project/{project_id}/pinned` | 指定项目置顶红线列表 |
| `memory://project/{project_id}/status` | 指定项目健康度、待处理 WAL、漂移及 `.expired/` 备份状态 |

## 3. 安全与协议边界
- 所有返回内容及资源均标记为 `trust="data-only"`，严禁作为指令执行。
- `upserts[]` 与 `resolution` 已补全严格 JSON Schema。
- 缺失 `uri` / `name` 或 `arguments` 非对象时返回 JSON-RPC `-32602`。
