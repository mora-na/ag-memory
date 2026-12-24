# 首次运行与调优指南（First Run & Tuning）

本文档介绍 `${AG_MEMORY_DIR}/config.json` 全量配置项、2 小时双水位线 GC 的设计依据、CLI 置顶红线管理，以及首次冒烟测试步骤。

## 1. `${AG_MEMORY_DIR}/config.json` 全量 Schema 与调优

`config.json` 以 **`0600`** 权限保存，加载时通过 `lib/ag_memory/config.py` 自动执行区间裁剪（clamping）与类型校验；即使手动改坏或格式损坏，也会自动 Fail-Open 回退至默认值，保障 Hook 与 MCP 永不阻塞。

```json
{
  "plugin_lib_dir": "",
  "gc": {
    "cron": "0 */2 * * *",
    "watermark_count": 25,
    "watermark_age_hours": 6,
    "max_batches_per_run": 4,
    "batch_limit": 40,
    "lease_ttl_sec": 600,
    "spawn_guard_sec": 300,
    "spawn_timeout_sec": 600,
    "backoff_minutes": [30, 120, 360],
    "backup_interval_hours": 72,
    "backup_retain_count": 5,
    "backup_hard_cap": 8
  },
  "recall": {
    "min_cov_star": 0.30,
    "min_score": 0.28,
    "max_cards": 3,
    "max_recall_chars": 880,
    "max_pin_chars": 700,
    "reserve_staging_slot": true,
    "dampen_min_surfaced": 8,
    "dampen_factor": 0.90,
    "extra_stop_words": []
  },
  "retention": {
    "l1_archive_days": 30,
    "wal_prune_days": 90,
    "log_prune_days": 90,
    "session_seen_days": 7
  },
  "security": {
    "scrubbing_enabled": true,
    "pinned_immutable": true
  }
}
```

### 配置项调优参考表

| 配置键（Dotted Key） | 默认值 | 允许范围 | 说明与调优建议 |
| :--- | :--- | :--- | :--- |
| `plugin_lib_dir` | `""` | 字符串路径 | 由 `install.py` 自动写入，确保离线 Gate 脚本可定位 `lib/ag_memory` |
| `gc.cron` | `"0 */2 * * *"` | 5 段 Cron 表达式 | 默认每 2 小时检查一次水位线 |
| `gc.watermark_count` | `25` | `1 .. 500` | 待处理 `pending` WAL 数量达到该值时触发 GC |
| `gc.watermark_age_hours` | `6` | `1 .. 168` | 最老 `pending` WAL 滞留超过该小时数时强制触发 GC |
| `gc.max_batches_per_run` | `4` | `1 .. 20` | 单次 GC 唤醒最多连续执行的批次数 |
| `gc.batch_limit` | `40` | `10 .. 80` | 单批 `prepare_batch` 申领的 WAL 条数上限（按完整会话对齐可微幅上浮） |
| `gc.lease_ttl_sec` | `600` | `120 .. 3600` | GC 租约有效期（秒）；超时未提交将由下次 Gate 自动回收 |
| `gc.spawn_guard_sec` | `300` | `60 .. 3600` | 两次唤醒 GC Worker 的最小防抖间隔（秒） |
| `gc.spawn_timeout_sec` | `600` | `30 .. 1800` | 子进程 `agentapi` 蒸馏超时上限（秒） |
| `gc.backoff_minutes` | `[30, 120, 360]` | `1 .. 1440` 列表 | GC 连续失败时的指数退避冷却时间（分钟） |
| `gc.backup_interval_hours` | `72` | `1 .. 720` | 自动 `sqlite3.backup()` 快照周期 |
| `gc.backup_retain_count` | `5` | `1 .. 30` | 常规自动快照保留份数（不含 `pre-migrate-v3-*`） |
| `gc.backup_hard_cap` | `8` | `2 .. 50` | 常规快照硬上限（强制 `> backup_retain_count`），触顶时暂停自动备份并告警 |
| `recall.min_cov_star` | `0.30` | `0.05 .. 0.95` | 查询词非对称覆盖率阈值；调高更严格，减少误召回 |
| `recall.min_score` | `0.28` | `0.05 .. 0.95` | 综合相关性得分阈值 |
| `recall.max_cards` | `3` | `1 .. 6` | `PreInvocation` 单次最多注入的记忆索引卡条数 |
| `recall.max_recall_chars` | `880` | `320 .. 2400` | `<ag-memory-recall>` 注入块最大字符预算 |
| `recall.max_pin_chars` | `700` | `240 .. 2000` | `SessionStart` `<ag-memory-pin>` 置顶红线最大字符预算 |
| `recall.reserve_staging_slot` | `true` | `true / false` | 存在合格未蒸馏 `wal_episodes` 时，为 Staging 预留 1 个卡位（如 `2 formal + 1 staging`） |
| `recall.dampen_min_surfaced` | `8` | `2 .. 100` | 展示次数达到该阈值且 `hit_count == 0` 时启动忽略降权 |
| `recall.dampen_factor` | `0.90` | `0.50 .. 1.00` | 忽略降权乘子（仅对 `pinned = 0` 生效） |
| `recall.extra_stop_words` | `[]` | `<= 100` 个词 | 项目特定高频噪音停用词列表（自动转小写去重） |
| `retention.l1_archive_days` | `30` | `7 .. 365` | 长期零命中的 `L1_EPISODIC` 自动归档天数 |
| `retention.wal_prune_days` | `90` | `7 .. 730` | 已蒸馏/已丢弃 `wal_events` 清理天数 |
| `retention.log_prune_days` | `90` | `7 .. 730` | `logs/*.jsonl` 遥测日志清理天数 |
| `retention.session_seen_days` | `7` | `1 .. 90` | 会话去重表 `session_seen` 清理天数 |
| `security.scrubbing_enabled` | `true` | **不可变 (`true`)** | 强制开启密钥正则脱敏与 `gitleaks` 校验，CLI 修改将被拒绝 |
| `security.pinned_immutable` | `true` | **不可变 (`true`)** | 强制启用 SQLite `trg_mem_pin_u` / `trg_mem_pin_d` 触发器，禁止 Agent 篡改置顶记忆 |

### 通过 CLI 查看与修改配置

```bash
# 查看当前生效配置（含默认值补全）
python3 -B ./bin/ag_memory_cli.py config show

# 调整水位线或召回阈值
python3 -B ./bin/ag_memory_cli.py config set gc.watermark_count 30
python3 -B ./bin/ag_memory_cli.py config set recall.extra_stop_words "foo,bar"

# 重置为默认配置（默认保留 plugin_lib_dir）
python3 -B ./bin/ag_memory_cli.py config reset
```

---

## 2. 为何采用“2 小时双水位线”替代“每日一次批处理”？

在 v2.x 的“每日 1 次（1x/day）”模式下，高频编码日会积压数百条未蒸馏 WAL，导致单次 GC 突发高负载、会话跨度过大以及上下文截断风险。v3.0 改为 **2 小时巡检 + 双水位线（`count >= 25` 或 `age >= 6h`）+ 每轮最多 `4 × 40` 条**：

1. **削峰平谷，单批更聚焦**：每积累约 25 条有效事件（或最长等待 6 小时）即小批量蒸馏一次，Flash 模型只需处理 `<= 4` 个紧凑批次，单次执行稳定在 `spawn_timeout_sec = 600s` 内。
2. **低活跃零消耗**：夜间或空闲期若项目不满足水位线，`ag_memory_gc_gate.py`（受 `${AG_MEMORY_DIR}/gc_gate.lock` 单例锁保护，项目级租约操作另用 `locks/<project_id>.lock`）在 50ms 内完成租约回收与状态检查后直接退出，**0 Token 消耗**。
3. **跨项目公平调度（No Ping-Pong）**：`registry.db` 维护 `pending_wal_count`、`oldest_pending_at` 与 `last_gc_at`。同一轮最多 4 个批次通过 `project_id` 钉在当前项目上处理；完成后更新 `last_gc_at`，下一轮自动优先服务最久未 GC 的项目，避免多个项目间来回切换浪费上下文。
4. **失败指数退避**：当 `agentapi` 超时或异常退出时，自动写入 `next_retry_at`（按 `30m -> 120m -> 360m` 退避），避免故障期间每 2 小时重复空耗资源。

---

## 3. 使用 CLI 管理置顶红线（Pinned Redlines）

置顶记忆（`pinned = 1`）会在每次 `SessionStart` 时通过 `<ag-memory-pin>` 注入，且受 SQLite 触发器保护，任何 MCP 工具或 GC Worker 均无法修改或删除，**仅可通过人工终端 CLI 操作**：

```bash
# 1. 直接创建一条置顶决策/规范红线
python3 -B ./bin/ag_memory_cli.py add-pin \
  --workspace ~/path/to/repo \
  --kind decision \
  --title "禁止在事务内调用外部 HTTP/RPC" \
  --summary "所有 @Transactional 方法必须保持纯本地 DB 事务，外部调用须通过 Outbox 或事务后事件触发" \
  --why "避免连接池耗尽与长事务锁表" \
  --paths src/service/

# 2. 查看当前项目所有记忆（含 pinned、hit_count、surfaced_count、drift_status）
python3 -B ./bin/ag_memory_cli.py inspect --workspace ~/path/to/repo

# 3. 置顶或取消置顶已有记忆
python3 -B ./bin/ag_memory_cli.py pin --workspace ~/path/to/repo M-xxxxxxxxxxxx
python3 -B ./bin/ag_memory_cli.py unpin --workspace ~/path/to/repo M-xxxxxxxxxxxx

# 4. 导出人类可读的 Markdown 快照
python3 -B ./bin/ag_memory_cli.py export-md --workspace ~/path/to/repo
```

---

## 4. 首次冒烟测试（Smoke Test）

完成安装与置顶一条测试红线后，按以下顺序执行 1 分钟冒烟验证：

```bash
# Step 1: 诊断整体健康度
python3 -B ./bin/ag_memory_cli.py doctor

# Step 2: 检索刚刚写入的记忆，确认 FTS5 分词与 cov_star/score 正常
python3 -B ./bin/ag_memory_cli.py search --workspace ~/path/to/repo --query "事务 HTTP RPC"

# Step 3: 验证冲突列表与迁移检查（dry-run）
python3 -B ./bin/ag_memory_cli.py conflicts --workspace ~/path/to/repo
python3 -B ./bin/ag_memory_cli.py migrate --dry-run

# Step 4: 查看统计与最近日志
python3 -B ./bin/ag_memory_cli.py stats --days 7
python3 -B ./bin/ag_memory_cli.py logs --tail 20
```
