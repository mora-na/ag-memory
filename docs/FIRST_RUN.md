# 首次运行与调优指南（First Run & Tuning — v5.0.0）

## `config.json` v5 配置要点

```json
{
  "gc": {
    "cron": "0 */2 * * *"
  },
  "recall": {
    "min_cov_star": 0.30,
    "min_score": 0.28,
    "dampen_min_surfaced": 15,
    "dampen_factor": 0.90,
    "dampen_decay_base": 0.90,
    "semantic": {
      "enabled": false,
      "provider": "none",
      "endpoint": "http://127.0.0.1:11434/api/embed",
      "model": "",
      "api_key_env": "",
      "timeout_ms": 400,
      "blend_weight": 0.35,
      "allow_remote": false
    }
  },
  "drift": {
    "auto_archive_days": 30,
    "session_sweep_interval_sec": 3600
  },
  "telemetry": {
    "max_file_bytes": 5242880
  }
}
```

- **可选语义重排（默认关闭）**：
  - 仅允许 `http://`/`https://`，禁用 3xx 重定向并做 DNS 解析后 IP 校验（默认仅允许 loopback）。
  - Ollama 自动适配 `/api/embed`（`embeddings` 数组）与旧版 `/api/embeddings`（`embedding` 字段）。
  - `api_key_env`（仅允许 `^[A-Z_][A-Z0-9_]*$`，MCP 禁止修改）用于 `openai_compat` 认证；拒绝通过明文 `http://` 向非环回主机发送密钥。
  - 开启后可运行 `python3 -B ./bin/ag_memory_cli.py reindex-vectors --workspace .` 回填历史向量。
- **漂移自愈与 `DRIFT-M-*` 仲裁**：
  - 持续漂移超过 `drift.auto_archive_days` 的非置顶 `L1_EPISODIC` 在 `gc_prune` 自动归档；
  - `L2_SEMANTIC` 以 `DRIFT-M-*` 出现在 `inspect(action="list_conflicts")`，可通过 `maintain(action="resolve_conflict", conflict_id="DRIFT-M-...", resolution_action="dismiss"|"relocate_scope"|"supersede")` 处理；
  - `pinned = 1` 永不自动归档，其漂移告警在文件恢复 `ok` 后自动消警（不误伤语义冲突）。
- **无损备份与恢复**：
  ```bash
  python3 -B ./bin/ag_memory_cli.py export --workspace . --format json --output mem.json
  python3 -B ./bin/ag_memory_cli.py import --workspace . --input mem.json --restore-pinned
  ```
