# ag-memory (v6.1.0)

零侵入、本地优先（local-first）的 AI 编程助手双域（项目 + 全局工具链）时序记忆系统。基于 SQLite WAL + FTS5 v6 引擎、异步 `SessionStart` 漂移扫描、并发 Stdio MCP 服务、多轮主题切换自适应召回、隐式/显式反馈闭环、Manifest 校验同步与 `rtk` 感知快速 Hook。

## 核心特性（v6.0.0 新增）

- **双域记忆隔离（Project + Global Toolchain）**：新增 `${DATA_DIR}/global.db`（`project_id="__global__"`）专门沉淀跨项目本机环境/工具链经验，禁绑仓库相对路径；`PreInvocation` 最多混入 1 条 `[GLOBAL | M-xxx]` 高置信卡片，严格隔离不同项目库。
- **异步 `SessionStart` 扫描 & 并发 MCP 守护进程**：默认 `drift.session_sweep_mode="async"`（per-project `flock` + 防风暴 stamp 分离后台扫，`SessionStart` 观测的是上一轮 sweep 的最终一致漂移状态）；MCP 拆分为 `read_pool(4)` + 单写 `write_pool(1)` 与 `_STDOUT_LOCK`，消除重操作对轻量检索的 Head-of-Line 阻塞。
- **多轮主题切换自适应召回 & 闭环反馈**：`pre_invocation_fast.sh` + `hook_recall.py` 通过 `qhash_*` 与 Jaccard/冷却/上限控制在新话题出现时二次召回；新增 `memory_feedback` 表（显式 `useful`/`irrelevant`/`outdated` + `file_edit` 隐式采纳）。
- **`search_aliases` 与紧凑卡片**：隐藏双语同义词仅参与 `core_tokens` 索引（权重 `1.6`），释放可见卡片 `880` 字符预算。
- **MCP 工具面精简拆分（6 正交工具）& 人类审批 `propose_pin`**：彻底移除已弃用 `maintain` 别名，MCP 仅暴露 `search`/`get`/`record`/`inspect`/`mutate`/`gc_ops`；Agent 可发起 `propose_pin` 提案，由人类终端 `review-pins` 决定是否 `pinned=1`。
- **Manifest 驱动同步 & 无损回滚**：`install.py --sync-from <repo>` 生成 `MANIFEST.sha256` 并由 `doctor` 强校验；新增 `ag_memory_cli.py rollback --backup <pre-migrate-dir>`、`semantic-setup`；`dedup.py` 精细化 `numeric_signature` 并新增跨 `kind` 审计。
- **详尽演进与验收设计**：参见 [docs/ARCHITECTURE_V6_PLAN.md](docs/ARCHITECTURE_V6_PLAN.md)。

## 核心特性（v5.1 / v5.2 基础）

- **高速缓存漂移巡检 & `drifted_since` 自愈**：
  - `tier0_sweep` 采用单次扫描内文件缓存（消除逐符号 `rg` 子进程）与按 `verified_sha` 去重的 `git diff --name-only` / 脏工作区缓存，40+ 活跃记忆仓库全量巡检由 >2s 降至百毫秒内且零超时；区分 `session_sweep_deadline_ms`（800ms）与 `gc_sweep_deadline_sec`（15s）。
  - 修复历史 `drifted_since = 0` 卡死问题：`v3 -> v4` 迁移、`tier0_sweep` 与 `gc_prune` 三处统一回填/自愈 `drifted_since`，确保漂移记忆正常进入 L1 归档与 L2 `stale_drift` 仲裁队列。
- **存储层中英双语近似去重 & 丰富内容保护**：
  - 新增 `dedup.py`（受数字/版本号守卫、符号守卫与 `pinned=1` 不可变保护），在 `record_memory` / `commit_batch` 写入时自动合并高相似近重复记录、保留既有非空 `body`/`why_context` 并合并 `paths`/`symbols`/`tags`；`prepare_batch` 结合 WAL 文本匹配 `related_l2`（覆盖无路径项目）。
- **无路径记忆定期复审、质量审计与 Tier-2 透出**：
  - 新增只读 `inspect(action="audit")` 与 `ag_memory_cli.py audit`，报告空 `body`、无路径老化 L2（`REVIEW-M-*`）、`drifted_since=0`、活跃漂移与近似重复对；`resolve_conflict` 原生支持 `M-*` / `DRIFT-M-*` / `REVIEW-M-*`。
  - `SessionStart` 仅在存在 `stale_drift` 或 `pathless_review` 积压时透出单行 `[MAINT-DUE]` 提示；`ag_memory_gc_gate.py` 在 24h 维护周期自动刷新漂移并将 `tier2_backlog` 写入 `gc_heartbeat.json`。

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
  - `inspect` / `mutate` / `gc_ops` 三权分离，`search`/`get`/`record` 同时支持 `workspace_path` 与 `project_id`，全量响应带 `trust="data-only"`，`get` 返回 `missing_ids`，支持 `resources/templates/list`、标准 JSON-RPC `-32700`/`-32600`/`-32602` 与 `HIT_BUFFER` 空闲定时刷盘。
  - `install.py` 新装初始化 `registry.db` 消除 `$PLUGIN_DATA` 裂脑，Sidecar 支持 `CRON_TZ=<IANA>`、`sandbox.read_only_paths` 与 `--data-dir`；CLI 支持 `doctor --fix`、`archive`、`record`、`gc-prune`、`resolve-conflict`、`reindex`、`reindex-vectors`。

## 文档导航

| 文档 | 内容说明 |
| :--- | :--- |
| [docs/INSTALL.md](docs/INSTALL.md) | 安装、零裂脑 `PLUGIN_DATA` 初始化、`CRON_TZ` Sidecar 与 `doctor --fix` |
| [docs/FIRST_RUN.md](docs/FIRST_RUN.md) | `config.json` v5 配置项、语义重排、漂移仲裁与无损备份恢复 |
| [docs/MCP_GUIDE.md](docs/MCP_GUIDE.md) | MCP v5 工具/资源契约、错误码与 `trust="data-only"` 安全边界 |
| [docs/MIGRATION_AND_ARCHITECTURE.md](docs/MIGRATION_AND_ARCHITECTURE.md) | `v2/v3/v4 -> v5` 迁移流程、回滚 Runbook 与模块架构 |
