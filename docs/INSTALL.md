# 安装与部署指南（Install Guide）

本文档说明如何从零安装 **ag-memory v3.0.0**，完成 Antigravity 插件与 Sidecar 定时蒸馏（GC）装配，并验证运行状态。

## 1. 环境前置要求（Prerequisites）

### 必需依赖
- **Python `>= 3.10`**：需内置支持 `sqlite3` 及 **SQLite FTS5** 扩展（建议同时启用 `fts5vocab` 以获得精确 IDF 评分）。
- **Git**：用于仓库拓扑解析（Worktree / Submodule / 默认分支检测）与漂移校验（`drift_status`）。

可通过以下命令快速确认 Python 与 FTS5 支持：

```bash
python3 -c "import sqlite3, sys; assert sys.version_info >= (3, 10); c = sqlite3.connect(':memory:'); c.execute('CREATE VIRTUAL TABLE t USING fts5(x)'); print('OK', sqlite3.sqlite_version)"
```

### 可选推荐工具
- **`jq`**：用于 `bin/pre_invocation_fast.sh` 在 `invocationNum != 0` 时零 Python 启动开销快速短路（missing 时自动回退到 Python 解析，不影响正确性）。
- **`rg`（ripgrep）**：加速 `check_memory_drift` 的符号存在性校验（缺失时回退到纯 Python 扫描）。
- **`gitleaks`**：在写入 WAL 或正式记忆前提供额外密钥/凭据扫描（缺失时仍由内置正则脱敏与高危路径黑名单兜底）。
- **`safe-trash`**：用于安全归档过期备份快照与超过保留期的 JSONL 日志。

---

## 2. 克隆与安装（Clone & `install.py`）

```bash
git clone https://github.com/mora-na/ag-memory.git
cd ag-memory
python3 -B ./bin/install.py --data-dir "${AG_MEMORY_DIR:-$HOME/.local/share/ag-memory}"
```

### 外部数据目录解析顺序
1. `--data-dir` 命令行参数
2. `AG_MEMORY_DIR` 环境变量
3. `${XDG_DATA_HOME}/ag-memory`（若 `XDG_DATA_HOME` 为合法绝对路径）
4. `~/.local/share/ag-memory`（默认）

安装器会自动建立 `0700` 权限目录树：`projects/`、`backups/`、`bin/`、`logs/`、`locks/`，以及 `0600` 权限的 `config.json` 与 `registry.db`。

### `bin/install.py` 参数说明

| 参数 | 说明 |
| :--- | :--- |
| `--plugin-dir PATH` | 指定插件根目录（默认为脚本所在仓库上级目录），并写入 `config.json` 的 `plugin_lib_dir` |
| `--data-dir PATH` | 指定外部持久化数据目录（默认遵循上述解析顺序） |
| `--install-sidecar` | 生成并安装定时 GC Sidecar 调度配置（由模板 `templates/sidecar.json.tmpl` 渲染） |
| `--sidecar-path PATH` | 自定义 Sidecar 配置文件输出路径 |
| `--migrate` | 在安装或升级时执行 `v2.x -> v3.0` 事务级数据库迁移（含迁移前全量备份） |
| `--dry-run` | 仅输出迁移/安装检查计划，不对数据库与配置做任何写入 |
| `--python PATH` | 指定生成 Sidecar 或包装脚本时使用的 Python 解释器路径 |
| `--agentapi PATH` | 指定 `ag_memory_gc_gate.py` 唤醒无头蒸馏会话时调用的 `agentapi` 可执行文件路径 |
| `--cron EXPR` | 覆盖默认的 GC Cron 表达式（默认 `"0 */2 * * *"`，须为 5 段标准 Cron） |

> **示例（全量部署含 Sidecar 与迁移）**：
> ```bash
> python3 -B ./bin/install.py \
>   --data-dir "${AG_MEMORY_DIR:-$HOME/.local/share/ag-memory}" \
>   --install-sidecar \
>   --migrate
> ```

---

## 3. Antigravity 插件与 Sidecar 配置

### 插件清单与注入文件
仓库根目录已包含完整的 Antigravity 插件装配描述：
- `plugin.json`：插件元数据与推荐提示词。
- `mcp_config.json`：注册 `ag-memory_store` MCP 服务，启动命令为 `python3 -u -B ${PLUGIN_ROOT}/bin/ag_memory_mcp.py`。
- `hooks.json`：绑定 4 个生命周期 Hook：
  - `SessionStart` (`timeout: 3s`) → `bin/ag_memory_hook.py session-start`
  - `PreInvocation` (`timeout: 2s`) → `bin/pre_invocation_fast.sh`
  - `PostToolUse` (`timeout: 3s`) → `bin/ag_memory_hook.py post-tool-use`（匹配文件编辑、`run_command`、`exit_plan_mode`）
  - `Stop` (`timeout: 3s`) → `bin/ag_memory_hook.py stop`
- `rules/AGENTS.md`：定义记忆信任边界（`trust="data-only"`）、按需 `get`/`search` 及高信号 `record` 规则。
- `skills/memory-ops/SKILL.md`：提供 Tier-0 扫描、Tier-1 蒸馏与 Tier-2 冲突仲裁的标准操作流程。

### Sidecar 定时门控（Zero-Token GC Gate）
`install.py` 会将 `bin/ag_memory_gc_gate.py` 镜像同步至 `${AG_MEMORY_DIR}/bin/ag_memory_gc_gate.py` 并校验 SHA-256。配合 `templates/sidecar.json.tmpl`：
- 默认每 2 小时执行一次门控检查（`0 */2 * * *`），使用 `${AG_MEMORY_DIR}/gc_gate.lock` 实现非阻塞单例互斥（项目级批处理另用 `${AG_MEMORY_DIR}/locks/<project_id>.lock`）。
- 仅当某个项目满足水位线（`pending_wal_count >= 25` 或最早待处理事件 `>= 6h`）且未处于退避期时，才通过 `agentapi` 唤醒 Flash 模型执行最多 4 批蒸馏。
- 权限严格收口为 `mcp(ag-memory_store/maintain)`，且读写沙箱仅限于 `${AG_MEMORY_DIR}`。

---

## 4. `doctor` 健康检查与验证

安装或重启 Antigravity IDE 后，运行以下命令核验组件完整性：

```bash
# 运行内置诊断（检查 Python/FTS5、目录/配置权限 0700/0600、schema user_version=3、gate 镜像 SHA-256 一致性、config 合法性）
python3 -B ./bin/ag_memory_cli.py --data-dir "${AG_MEMORY_DIR:-$HOME/.local/share/ag-memory}" doctor

# 查看当前全局与项目状态
python3 -B ./bin/ag_memory_cli.py --data-dir "${AG_MEMORY_DIR:-$HOME/.local/share/ag-memory}" status
```

确认输出中所有检查项均通过且无 `IncompatibleSchemaError` 或 `SchemaMigrationRequiredError` 告警。

---

## 5. 卸载与清理（Uninstall & Cleanup）

由于 `ag-memory` 采用完全外部化存储，卸载过程**不会改动任何业务代码仓库**：

1. **停用插件与 Sidecar**：在 Antigravity 插件管理器中禁用/移除 `ag-memory`，并移除对应的 Sidecar 调度任务或配置。
2. **（可选）导出可读备份**：如需保留项目知识，可先为各项目导出 Markdown 快照：
   ```bash
   python3 -B ./bin/ag_memory_cli.py export-md --workspace ~/path/to/repo > memory-snapshot.md
   ```
3. **清理外部数据目录与插件源码**：使用 `safe-trash`（避免直接硬删除）移入废纸篓：
   ```bash
   safe-trash "${AG_MEMORY_DIR:-$HOME/.local/share/ag-memory}"
   safe-trash ~/path/to/ag-memory
   ```
