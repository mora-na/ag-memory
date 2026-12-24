# 首次运行与调优指南（First Run & Tuning — v4.0.0）

## `config.json` v4 新增配置项

除原有 `gc` / `recall` / `retention` / `security` 配置外，v4 新增并保留未知扩展键（保存时不再丢弃）：

```json
{
  "recall": {
    "dampen_decay_base": 0.90,
    "semantic": {
      "enabled": false,
      "provider": "none",
      "endpoint": "http://127.0.0.1:11434/api/embeddings",
      "model": "",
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

- **可选语义重排（默认关闭）**：仅允许 `http://`/`https://`，默认仅允许 `localhost`/`127.0.0.1`/`::1`；如需访问远端端点，须手动在 `config.json` 设置 `"allow_remote": true`（MCP 禁止修改）。
- **漂移自愈**：持续漂移超过 `drift.auto_archive_days` 的非置顶 `L1_EPISODIC` 在 `gc_prune` 自动归档；`L2_SEMANTIC` 进入 `inspect(action="list_conflicts")` 队列待仲裁；`pinned = 1` 永不自动归档。
- **日志分片**：单月日志达到 `telemetry.max_file_bytes`（默认 5 MB）自动切分为 `events-YYYY-MM-001.jsonl`。
- **无损备份与恢复**：
  ```bash
  python3 -B ./bin/ag_memory_cli.py export --workspace ~/path/to/repo --format json --output mem.json
  python3 -B ./bin/ag_memory_cli.py import --workspace ~/path/to/repo --input mem.json --restore-pinned
  ```
