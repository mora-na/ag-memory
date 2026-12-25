# MCP 工具与资源参考手册（MCP Guide — v5.1.0）

`bin/ag_memory_mcp.py` 为纯标准库 **JSON-RPC 2.0 Stdio MCP 服务**（`serverInfo.name == "ag-memory_store"`, `version == "5.1.0"`），支持多行 LSP `Content-Length` 与 NDJSON 双帧协议（单消息上限 `4 MB`）；守护进程内 `HIT_BUFFER` 按 `threshold=5`、空闲 `select` 周期 `30s`、`inspect(action="stats")` 前及 `SIGTERM`/退出（`busy_timeout=500ms`）批量原子落盘。

## 1. 工具总览（5 工具）

| 工具名 | 注解 | 说明 |
| :--- | :--- | :--- |
| `search` | `readOnlyHint: true` | 混合 FTS5 + IDF `cov*` + 可选语义重排 + Staging 检索（接受 `workspace_path` 或 `project_id`） |
| `get` | `readOnlyHint: true` | 读取 `M-*` 与 `WAL-*`（锚定兄弟窗口 + `truncated`）并返回 `missing_ids`（接受 `workspace_path` 或 `project_id`） |
| `record` | `idempotentHint: true` | 主动写入/覆盖记忆（接受 `workspace_path` 或 `project_id`；自动安全合并近似重复、保留非空 `body`；禁止写入敏感路径或创建 `pinned=1`） |
| **`inspect`** | `readOnlyHint: true` | 只读诊断：`status` / `stats` / `logs` / `list_conflicts`（含 `M-*`、`DRIFT-M-*`，可选 `include_review=true` 返回 `REVIEW-M-*`）/ `audit`（质量、漂移、无路径复审与近重复审计） |
| `maintain` | `destructiveHint: true` | 写维护：`tier0_sweep` / `prepare_batch` / `commit_batch` / `resolve_conflict`（支持 `M-*`、`DRIFT-M-*` 与 `REVIEW-M-*`）/ `archive`（`memory_id`）/ `gc_prune` |

## 2. MCP Resources & Templates

| URI / Template | 说明 |
| :--- | :--- |
| `memory://projects` | 已注册项目只读摘要（`trust: "data-only"`） |
| `memory://project/{project_id}/pinned` | 指定项目置顶红线列表（已通过 `resources/templates/list` 暴露模板） |
| `memory://project/{project_id}/status` | 指定项目健康度、待处理 WAL、漂移及 `.expired/` 备份状态 |

## 3. 协议与错误反馈规范
- **全量信任边界**：全部 5 个工具返回对象与全部 `resources/read` 均显式包含 `"trust": "data-only"`。
- **结构化工具错误**：`isError: true` 的文本载荷为 JSON：`{"error", "code", "message", "hint"}`（常见 `code`：`DEPRECATED_ACTION` / `PINNED_IMMUTABLE` / `INVALID_ARCHIVE_ID` / `CONFLICT_NOT_FOUND` / `INVALID_LEASE` / `MISSING_SCOPE` / `SECRET_BLOCKED` / `SCHEMA_MISMATCH`）。
- **标准 JSON-RPC 错误**：解析失败或超 `4 MB` 返回 `-32700`；非对象/批请求返回 `-32600`；未知工具或缺失 `uri`/`name`/非法 `arguments` 返回 `-32602`。
