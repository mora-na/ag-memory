# MCP 工具与资源参考手册（MCP Guide — v6.0.0）

`bin/ag_memory_mcp.py` 为纯标准库 **JSON-RPC 2.0 并发 Stdio MCP 服务**（`serverInfo.name == "ag-memory_store"`, `version == "6.0.0"`），支持多行 LSP `Content-Length` 与 NDJSON 双帧协议（单消息上限 `4 MB`）。读请求（`search`/`get`/`inspect`/`resources/*`）分发到 `ThreadPoolExecutor(max_workers=4)`，写请求（`record`/`mutate`/`gc_ops`/`maintain`）串行到单写线程，`_STDOUT_LOCK` 保证响应帧零交错；守护进程内 `HIT_BUFFER` 按 `threshold=5`、空闲 `select` 周期 `30s`、`inspect(action="stats")` 前及 `SIGTERM`/退出（`busy_timeout=500ms`）批量原子落盘。

## 1. 工具总览（7 工具，含 1 兼容别名）

| 工具名 | 注解 | 说明 |
| :--- | :--- | :--- |
| `search` | `readOnlyHint: true` | 双域混合 FTS5 + IDF `cov*` + `search_aliases` 加权 + `memory_feedback` 闭环 + 可选语义重排 + Staging 检索（支持 `workspace_path`/`project_id`/`scope="global"` 与 `include_global`） |
| `get` | `readOnlyHint: true` | 读取 `M-*`（含 `global.db` 回退）与 `WAL-*`（锚定兄弟窗口 + `truncated`）并返回 `missing_ids`（支持 `conversation_id` 精确归因） |
| `record` | `idempotentHint: false` | 主动写入/覆盖记忆（支持 `scope="project"|"global"` 与 `search_aliases`；自动安全合并近似重复、保留富 `body`；返回 `redacted`/`redacted_fields` 回执） |
| **`inspect`** | `readOnlyHint: true` | 只读诊断：`status` / `stats`（含反馈统计）/ `logs` / `list_conflicts`（含 `M-*`、`DRIFT-M-*`、`REVIEW-M-*`）/ `audit`（含跨 `kind` 近重复审计） |
| **`mutate`** | `readOnlyHint: false` | 生命周期变更：`update` / `archive` / `resolve_conflict` / `propose_pin`（不直接置 `pinned=1`）/ `feedback`（`useful`\|`irrelevant`\|`outdated`） |
| **`gc_ops`** | `destructiveHint: true` | GC 与巡检运维：`tier0_sweep` / `prepare_batch` / `commit_batch` / `renew_lease` / `release_lease` / `gc_prune` |
| `maintain` | `destructiveHint: true` | **向后兼容弃用别名**：委托至 `mutate`/`gc_ops` 同一处理逻辑 |

## 2. MCP Resources & Templates

| URI / Template | 说明 |
| :--- | :--- |
| `memory://projects` | 已注册项目只读摘要（`trust: "data-only"`） |
| `memory://project/{project_id}/pinned` | 指定项目置顶红线列表（已通过 `resources/templates/list` 暴露模板） |
| `memory://project/{project_id}/status` | 指定项目健康度、待处理 WAL、漂移及 `.expired/` 备份状态 |

## 3. 协议与错误反馈规范
- **全量信任边界**：全部工具返回对象与全部 `resources/read` 均显式包含 `"trust": "data-only"`。
- **结构化工具错误**：`isError: true` 的文本载荷为 JSON：`{"error", "code", "message", "hint"}`（常见 `code`：`DEPRECATED_ACTION` / `PINNED_IMMUTABLE` / `INVALID_ARCHIVE_ID` / `CONFLICT_NOT_FOUND` / `INVALID_LEASE` / `MISSING_SCOPE` / `SECRET_BLOCKED` / `SCHEMA_MISMATCH`）。
- **标准 JSON-RPC 错误**：解析失败或超 `4 MB` 返回 `-32700`；非对象/批请求返回 `-32600`；未知工具或缺失 `uri`/`name`/非法 `arguments` 返回 `-32602`。
