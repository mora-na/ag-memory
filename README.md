# ag-memory (v5.0.0)

零侵入、本地优先（local-first）的 AI 编程助手项目与时序记忆系统。基于外部化单项目隔离的 SQLite WAL + FTS5 v5 引擎、不可变插件打包、`rtk` 感知快速 Hook 与纯标准库 JSON-RPC 2.0 Stdio MCP 服务。

## 核心特性（v5.0.0 亮点）

- **全链路安全加固**：
  - `_clean_paths`、`read_code_slices`、`check_memory_drift` 统一封堵敏感路径与符号存在性预言机；`scrub.py` 覆盖截断 PEM/PGP、后缀 KV 密钥、`Token/ApiKey/Cookie`、`mysql -p`、`curl -u`、相对 symlink、`yaml/yml` 凭据文件；`gitleaks_clean` 超时 fail-closed，多行脱敏共享 `0.8s / 6` 次预算。
  - `semantic.py` 禁 3xx 重定向、DNS 解析后 IP 校验（拦截 IPv4-mapped IPv6 link-local/CGNAT/loopback 外泄）、支持 Ollama `/api/embed` + `/api/embeddings`、`api_key_env`（禁明文 HTTP 非环回 + 禁 MCP 修改）与 3 次/120s 熔断器。
- **中文长句 + 代码混合召回 v5 & Staging 精度修复**：
  - 仅按纯语气助词切分连续中文（完整保留 `过滤`/`过期`/`向量`/`对象`/`重定向` 等核心词），将 `paths` 移出核心分母上限并对长句 `q_denom` 对数阻尼，FTS `LIMIT 100`。
  - 语义 fallback 严格复用全部查询过滤条件，支持 `PreInvocation` 语义准入；Staging 召回排除当前会话自身并禁止子目录 `path_hit` 绕过相关性门槛。
- **`rtk` 感知快路径 & 捕获可靠性**：
  - 全部 4 个 Hook 经 Python `>= 3.10` 解析器启动；`post_tool_use_fast.sh` 安全识别 `rtk [bypass|proxy]` 只读命令（排除 `find`）；`transcript.jsonl` 兼容 camelCase `exitCode`；`Stop` 跳过 `USER_CANCELED`/`ERROR`/`continuationActive=true`。
- **单源 Schema v5、零假中止租约与 `DRIFT-M-*` 仲裁**：
  - `resolve_conflict` 原生支持 `DRIFT-M-*` 与 `M-*`（持 `project_lock`、事务内复核 pinned 与 `rowcount`），收敛统一写核心 `upsert_memory_tx`。
  - `prepare_batch` 确认 pending WAL 后才插入租约（零 `NO_WORK` 假 `aborted`），支持多项目轮询；`_reclaim_single_project_locked` 立即自愈未过期已提交租约。
  - `v4 -> v5` 迁移在 `BEGIN IMMEDIATE` 内完成完整性与双 FTS5 校验后才提交 `user_version = 5`。
- **Agent 友好 MCP v5 & 零裂脑安装**：
  - `maintain` 去除废弃只读动作、新增 `archive`，`search`/`get`/`record` 同时支持 `workspace_path` 与 `project_id`，全量响应带 `trust="data-only"`，`get` 返回 `missing_ids`，支持 `resources/templates/list`、标准 JSON-RPC `-32700`/`-32600`/`-32602` 与 `HIT_BUFFER` 空闲定时刷盘。
  - `install.py` 新装初始化 `registry.db` 消除 `$PLUGIN_DATA` 裂脑，Sidecar 支持 `CRON_TZ=<IANA>`、`sandbox.read_only_paths` 与 `--data-dir`；CLI 支持 `doctor --fix`、`archive`、`record`、`gc-prune`、`resolve-conflict`、`reindex`、`reindex-vectors`。

## 文档导航

| 文档 | 内容说明 |
| :--- | :--- |
| [docs/INSTALL.md](docs/INSTALL.md) | 安装、零裂脑 `PLUGIN_DATA` 初始化、`CRON_TZ` Sidecar 与 `doctor --fix` |
| [docs/FIRST_RUN.md](docs/FIRST_RUN.md) | `config.json` v5 配置项、语义重排、漂移仲裁与无损备份恢复 |
| [docs/MCP_GUIDE.md](docs/MCP_GUIDE.md) | MCP v5 工具/资源契约、错误码与 `trust="data-only"` 安全边界 |
| [docs/MIGRATION_AND_ARCHITECTURE.md](docs/MIGRATION_AND_ARCHITECTURE.md) | `v2/v3/v4 -> v5` 迁移流程、回滚 Runbook 与模块架构 |
