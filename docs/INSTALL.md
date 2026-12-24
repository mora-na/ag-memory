# 安装与部署指南（Install Guide — v4.0.0）

## 1. 环境要求
- **Python `>= 3.10`**（内置 `sqlite3` + FTS5，建议支持 `fts5vocab`）
- **Git**
- 可选：`jq`（加速 `pre_invocation_fast.sh` / `post_tool_use_fast.sh` 零 Python 短路）、`rg`、`gitleaks`、`safe-trash`

## 2. 安装与升级（不可变插件包）

v4.0.0 起，`bin/install.py` **不会修改**插件仓库内的 `hooks.json`、`mcp_config.json` 或 `pre_invocation_fast.sh`（保持 `git diff` 干净）。

```bash
# 新装或同步外部数据目录与 gate 镜像
python3 -B ./bin/install.py --data-dir "${AG_MEMORY_DIR:-$HOME/.local/share/ag-memory}"

# 从 v2/v3 升级（先干跑预览）
python3 -B ./bin/install.py --data-dir "${AG_MEMORY_DIR:-$HOME/.local/share/ag-memory}" --migrate --dry-run
python3 -B ./bin/install.py --data-dir "${AG_MEMORY_DIR:-$HOME/.local/share/ag-memory}" --migrate --install-sidecar
```

### 数据目录解析优先级（零裂脑）
1. `--data-dir`
2. `AG_MEMORY_DIR`
3. 已存在 `registry.db` 的 `${XDG_DATA_HOME}/ag-memory`
4. 已存在 `registry.db` 的 `~/.local/share/ag-memory`
5. `PLUGIN_DATA`（新安装默认使用平台插件数据目录）
6. `${XDG_DATA_HOME}/ag-memory`
7. `~/.local/share/ag-memory`

## 3. `doctor` 健康检查
```bash
python3 -B ./bin/ag_memory_cli.py doctor
```
v4 `doctor` 额外检查：
- `expired_backups`：`backups/.expired/` 隔离数量与占用字节
- `gc_heartbeat_freshness`：GC 心跳新鲜度
- `sidecar_cron_sync`：已安装 Sidecar Cron 与 `config.json:gc.cron` 是否一致
- `registry_schema` / `project_schema`：`user_version == 4` 及双 FTS5 完整性
