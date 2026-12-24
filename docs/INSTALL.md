# 安装与部署指南（Install Guide — v5.0.0）

## 1. 环境要求
- **Python `>= 3.10`**（内置 `sqlite3` + FTS5，建议支持 `fts5vocab`）
- **Git**
- 可选：`jq`（`pre_invocation_fast.sh` / `post_tool_use_fast.sh` 零 Python 短路）、`rg`、`gitleaks`、`safe-trash`（日志/备份清理亦兼容 `/usr/bin/trash`、`gio trash`、`trash-put` 与 `.expired/` 隔离）

## 2. 安装与升级（不可变插件包 + 零裂脑）

v5.0.0 起，`bin/install.py`：
- **不会修改**插件仓库内的 `hooks.json`、`mcp_config.json` 或脚本文件；
- 在 `--migrate` 完成后，若 `registry.db` 尚不存在则自动初始化空 `registry.db`，防止 Hooks/MCP 随后落入 `$PLUGIN_DATA` 造成与 CLI/Sidecar 的数据裂脑；
- 生成 Sidecar 时自动为裸 5 段 Cron 补充本机 `CRON_TZ=<IANA>` 时区前缀，传入 `--data-dir "{{AG_MEMORY_DIR}}"` 与 `sandbox.read_only_paths: ["{{PLUGIN_ROOT}}/lib"]`；
- **注意**：新创建的 Antigravity Scheduled Automation 默认处于 **DISABLED** 状态，需在 Automations 面板手动启用。

```bash
# 新装或同步外部数据目录与 gate 镜像
python3 -B ./bin/install.py --data-dir "${AG_MEMORY_DIR:-$HOME/.local/share/ag-memory}"

# 从 v2/v3/v4 升级到 v5（先干跑预览）
python3 -B ./bin/install.py --data-dir "${AG_MEMORY_DIR:-$HOME/.local/share/ag-memory}" --migrate --dry-run
python3 -B ./bin/install.py --data-dir "${AG_MEMORY_DIR:-$HOME/.local/share/ag-memory}" --migrate --install-sidecar
```

## 3. `doctor [--fix]` 健康检查
```bash
python3 -B ./bin/ag_memory_cli.py doctor
python3 -B ./bin/ag_memory_cli.py doctor --fix
```
检查项包括 Python `>= 3.10`、SQLite FTS5/`fts5vocab`、权限（`0700`/`0600`）、`registry.db` 与全部项目库 `user_version == 5` + 只读 `PRAGMA quick_check`、`hooks.json`/`mcp_config.json` JSON 合法性、`gate_mirror` SHA-256、`sidecar_cron_sync`（自动忽略 `CRON_TZ=` 前缀对比）、`git`/`jq`/`rg`/`gitleaks`/`agentapi` 可用性。`--fix` 可一键同步 `gate_mirror` 与 `plugin_lib_dir`。
