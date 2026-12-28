use ag_mem_engine::{
    gc_commit_batch, gc_prepare_batch, gc_release_lease, gc_renew_lease, op_record, op_update,
    run_tier0_sweep, search_staging_scoped_with_paths, search_vault, RecordRequest, SearchOptions,
    UpdatePatch,
};
use ag_mem_store::{ensure_data_layout, HumanPinGuard, VaultStore};
use ag_mem_text::SynonymsStore;
use ag_mem_types::{
    now_ts, Config, DataLayout, DriftStatus, ErrorCode, MemoryKind, MemoryOrigin, Scope,
    GLOBAL_PROJECT_ID,
};

struct GoldenDoc {
    id_tag: &'static str,
    title: &'static str,
    summary: &'static str,
    aliases: &'static str,
    body: &'static str,
    queries: &'static [&'static str],
}

/// 20 diverse engineering memories x 3 colloquial/bilingual queries = 60 golden recall test cases.
const GOLDEN_CORPUS: &[GoldenDoc] = &[
    GoldenDoc {
        id_tag: "sqlite_busy",
        title: "SQLite WAL mode requires BEGIN IMMEDIATE and busy_timeout",
        summary: "Avoid SQLITE_BUSY under concurrent hook and MCP writes",
        aliases: "数据库锁冲突 写锁报错 busy_timeout sqlite_busy wal锁",
        body: "Always set PRAGMA busy_timeout=5000 and open write txns with BEGIN IMMEDIATE.",
        queries: &[
            "数据库老是报锁冲突怎么解",
            "SQLITE_BUSY concurrent write failure",
            "sqlite 并发写入锁住",
        ],
    },
    GoldenDoc {
        id_tag: "hikari_pool",
        title: "HikariCP connection pool exhaustion under slow MyBatis queries",
        summary: "Increase leakDetectionThreshold and bound transaction scope",
        aliases: "连接池耗尽 数据库连接不够 hikari pool exhausted timeout",
        body: "Never perform remote HTTP calls inside @Transactional methods.",
        queries: &[
            "数据库连接池被打满了怎么办",
            "hikari db pool timeout",
            "mybatis 事务里连接池耗尽",
        ],
    },
    GoldenDoc {
        id_tag: "cors_preflight",
        title: "Nginx reverse proxy strips CORS Access-Control-Allow-Origin on 401",
        summary: "Add always keyword to add_header in nginx gateway config",
        aliases: "跨域报错 preflight options 401 cors 反向代理",
        body: "Use add_header Access-Control-Allow-Origin $http_origin always;",
        queries: &[
            "前端请求接口报跨域错误",
            "nginx cors preflight 401",
            "网关反向代理丢了跨域头",
        ],
    },
    GoldenDoc {
        id_tag: "jvm_oom",
        title: "JVM container OOMKilled due to missing MaxRAMPercentage",
        summary: "Set -XX:MaxRAMPercentage=75.0 in Kubernetes pod args",
        aliases: "内存溢出 堆内存爆了 oom container killed jvm heap",
        body: "Default heap ergonomics ignore cgroup limits on older JDK 8 builds.",
        queries: &[
            "容器里 Java 进程内存溢出被杀",
            "jvm heap oom crash in k8s",
            "堆内存爆了怎么配置参数",
        ],
    },
    GoldenDoc {
        id_tag: "tls_cert",
        title: "Corporate proxy self-signed TLS certificate breaks cargo and uv",
        summary: "Configure SSL_CERT_FILE and NODE_EXTRA_CA_CERTS",
        aliases: "自签名证书 证书校验失败 tls ssl x509 proxy 代理",
        body: "Export corporate root CA bundle in PEM format.",
        queries: &[
            "公司代理自签名证书导致下载失败",
            "tls certificate verification error behind proxy",
            "ssl 握手失败 证书问题",
        ],
    },
    GoldenDoc {
        id_tag: "redis_lock",
        title: "Redis distributed lock must verify owner token via Lua script",
        summary: "Prevent deleting another worker's lease after GC pause",
        aliases: "分布式锁 误删锁 redis redlock lua 租约过期",
        body: "Compare value with KEYS[1] before DEL in atomic Lua script.",
        queries: &[
            "redis 分布式锁过期误删怎么避免",
            "distributed lock lua script owner check",
            "锁被别的节点释放了",
        ],
    },
    GoldenDoc {
        id_tag: "kafka_dup",
        title: "Kafka consumer rebalance causes duplicate message processing",
        summary: "Enforce idempotency key unique index in PostgreSQL",
        aliases: "重复消费 幂等性 kafka rebalance duplicate consumer offset",
        body: "Insert event_id ON CONFLICT DO NOTHING inside business transaction.",
        queries: &[
            "消息队列重复消费怎么保证幂等",
            "kafka duplicate consumer processing",
            "消费者重平衡导致数据重复",
        ],
    },
    GoldenDoc {
        id_tag: "pnpm_builds",
        title: "pnpm v10 blocks native postinstall scripts with ERR_PNPM_IGNORED_BUILDS",
        summary: "Approve required native packages explicitly in package.json",
        aliases: "依赖安装脚本被拦截 pnpm ignored builds 原生编译失败",
        body: "Do not silently bypass pnpm build approval; report and ask user.",
        queries: &[
            "pnpm 安装依赖报 ignored builds",
            "ERR_PNPM_IGNORED_BUILDS native postinstall",
            "前端装包脚本被拦截",
        ],
    },
    GoldenDoc {
        id_tag: "port_in_use",
        title: "Dev server fails with EADDRINUSE on port 3000 after crash",
        summary: "Find orphan listener with lsof -i :3000 before restarting",
        aliases: "端口占用 eaddrinuse 端口冲突 3000 lsof",
        body: "Clean up stale dev server processes after integration tests.",
        queries: &[
            "本地启动报端口被占用了",
            "port 3000 bind EADDRINUSE",
            "端口冲突怎么查进程",
        ],
    },
    GoldenDoc {
        id_tag: "fd_leak",
        title: "File descriptor leak triggers EMFILE too many open files",
        summary: "Ensure HTTP bodies and file handles are closed in Drop",
        aliases: "句柄泄漏 描述符耗尽 emfile too many open files fd leak",
        body: "Always drop temp files and close raw fds on error paths.",
        queries: &[
            "进程报打开文件句柄太多 EMFILE",
            "file descriptor leak too many open files",
            "句柄泄漏排查",
        ],
    },
    GoldenDoc {
        id_tag: "stdin_hang",
        title: "Hook scripts hang indefinitely when invoked from interactive TTY",
        summary: "Check isatty(0) and enforce non-blocking poll(2) stdin timeout",
        aliases: "钩子卡死 挂起 stdin tty 阻塞 poll 超时",
        body: "Never call blocking stdin.read_to_end without poll deadline.",
        queries: &[
            "hook 在终端运行直接卡死不动了",
            "stdin hang poll timeout tty",
            "钩子脚本阻塞挂起",
        ],
    },
    GoldenDoc {
        id_tag: "cache_avalanche",
        title: "Redis cache avalanche when hot keys expire simultaneously",
        summary: "Add random jitter to TTL and singleflight mutex on miss",
        aliases: "缓存雪崩 缓存击穿 ttl 同时过期 redis jitter",
        body: "Jitter TTL by +/- 15% and coalesce concurrent DB reloads.",
        queries: &[
            "缓存同时失效把数据库打挂了",
            "redis cache avalanche ttl jitter",
            "缓存雪崩怎么防护",
        ],
    },
    GoldenDoc {
        id_tag: "spring_jakarta",
        title: "Spring Boot 3 requires jakarta.servlet instead of javax.servlet",
        summary: "Align JDK 17+ and jakarta namespace during Boot 3 migration",
        aliases: "springboot3 升级迁移 jakarta javax 包名冲突 编译报错",
        body: "Verify pom.xml before importing javax.* annotations.",
        queries: &[
            "升级 Spring Boot 3 报 javax 找不到",
            "jakarta servlet migration boot 3",
            "jdk17 spring 编译包名报错",
        ],
    },
    GoldenDoc {
        id_tag: "deadlock_mutex",
        title: "Consistent lock ordering prevents AB-BA mutex deadlock",
        summary: "Always acquire runtime lock before vault lock in cross-DB ops",
        aliases: "死锁 互斥锁 锁顺序 卡死 deadlock mutex ab-ba",
        body: "Never hold scope mutex while awaiting writer channel backpressure.",
        queries: &[
            "多线程互斥锁互相等待死锁了",
            "mutex deadlock lock ordering",
            "并发加锁导致程序卡死",
        ],
    },
    GoldenDoc {
        id_tag: "redos_regex",
        title: "Backtracking regex causes CPU spike on long Bearer header",
        summary: "Use linear-time Rust RegexSet without nested quantifiers",
        aliases: "正则回溯 redos cpu飙升 bearer 脱敏卡顿",
        body: "Rust regex crate guarantees O(n) scan time even on adversarial inputs.",
        queries: &[
            "脱敏正则遇到长字符串 CPU 飙升卡死",
            "redos regex backtracking bearer header",
            "正则性能问题",
        ],
    },
    GoldenDoc {
        id_tag: "symlink_guard",
        title: "Open SQLite files with O_NOFOLLOW to block symlink traversal",
        summary: "Validate symlink_metadata before atomic NamedTempFile persist",
        aliases: "符号链接 软链接 安全漏洞 o_nofollow symlink traversal",
        body: "Refuse symlinks on .db, -wal, and -shm sidecar files.",
        queries: &[
            "防止软链接覆盖数据库文件",
            "symlink attack O_NOFOLLOW sqlite",
            "符号链接安全校验",
        ],
    },
    GoldenDoc {
        id_tag: "pin_trigger",
        title: "Enforce pinned memory immutability with SQLITE_INNOCUOUS UDF",
        summary: "Register ag_pin_admin_ok without SQLITE_DETERMINISTIC flag",
        aliases: "固定记忆 不可变 触发器 trusted_schema pin immutable",
        body: "Never DROP TRIGGER to edit pinned rows; use RAII HumanPinGuard.",
        queries: &[
            "pinned 记忆触发器在 trusted_schema=OFF 下怎么生效",
            "pin immutable trigger without drop trigger",
            "固定红线记忆防篡改",
        ],
    },
    GoldenDoc {
        id_tag: "retry_storm",
        title: "Unbounded client retries amplify downstream 503 outage",
        summary: "Cap retry attempts and apply exponential backoff with jitter",
        aliases: "重试风暴 503 雪崩 熔断 退避 retry storm backoff",
        body: "Combine circuit breaker with Retry-After header honoring.",
        queries: &[
            "下游 503 时客户端疯狂重试把服务打崩",
            "retry storm exponential backoff 503",
            "接口重试风暴熔断",
        ],
    },
    GoldenDoc {
        id_tag: "version_token",
        title: "Upgrade protobuf compiler to v2.1.0 to fix enum serialization",
        summary: "Pin protoc 2.1.0 across CI and local macOS brew installs",
        aliases: "版本升级 序列化报错 protoc v2.1.0 2.1.0 兼容性",
        body: "Older 2.0.x drops unknown enum values during JSON decode.",
        queries: &[
            "protobuf 2.1.0 枚举序列化问题",
            "protoc v2.1.0 serialization fix",
            "升级 v2.1.0 修复解码",
        ],
    },
    GoldenDoc {
        id_tag: "mcp_cancel",
        title: "Use rusqlite InterruptHandle for sub-20ms MCP query cancellation",
        summary: "Map notifications/cancelled requestId to active SQLite handle",
        aliases: "mcp 取消请求 中断查询 cancel interrupt_handle 延迟",
        body: "Invoke handle.interrupt() immediately on notifications/cancelled.",
        queries: &[
            "MCP 怎么快速取消正在跑的 SQLite 查询",
            "notifications/cancelled rusqlite InterruptHandle",
            "取消长查询中断机制",
        ],
    },
];

#[test]
fn golden_60_query_bilingual_recall_benchmark_at_least_92_percent() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config::default();
    let vault = VaultStore::open_rw(&dir.path().join("golden.db")).unwrap();

    let mut id_by_tag = std::collections::HashMap::new();
    for doc in GOLDEN_CORPUS {
        let out = op_record(
            &vault,
            "golden_proj",
            "",
            "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: MemoryKind::Gotcha,
                title: doc.title.to_string(),
                summary: doc.summary.to_string(),
                why_context: "Golden benchmark".to_string(),
                body: doc.body.to_string(),
                search_aliases: doc.aliases.to_string(),
                importance: 4,
                confidence: 0.9,
                scope_branch: Some("main".to_string()),
                ..RecordRequest::default()
            },
            &cfg,
        )
        .unwrap();
        id_by_tag.insert(doc.id_tag, out.memory_id);
    }

    let now = now_ts();
    let mut total = 0usize;
    let mut hit_at_3 = 0usize;
    let mut misses = Vec::new();

    for doc in GOLDEN_CORPUS {
        let expected_id = &id_by_tag[doc.id_tag];
        for q in doc.queries {
            total += 1;
            let opts = SearchOptions {
                query: (*q).to_string(),
                current_branch: "main".to_string(),
                limit: 3,
                project_slug: "golden".to_string(),
                enable_typo_fallback: true,
                ..SearchOptions::default()
            };
            let hits = search_vault(&vault, "golden_proj", &opts, &cfg, None, now).unwrap();
            if hits.iter().any(|h| &h.id == expected_id) {
                hit_at_3 += 1;
            } else {
                misses.push(format!(
                    "{} -> '{}' got {:?}",
                    doc.id_tag,
                    q,
                    hits.iter().map(|h| &h.title).collect::<Vec<_>>()
                ));
            }
        }
    }

    let recall = (hit_at_3 as f64) / (total as f64);
    assert!(
        recall >= 0.92,
        "Recall@3 = {:.1}% ({}/{}) < 92%! Misses: {:#?}",
        recall * 100.0,
        hit_at_3,
        total,
        misses
    );

    // 3-gram typo fallback
    let typo_hits = search_vault(
        &vault,
        "golden_proj",
        &SearchOptions {
            query: "hikricp".to_string(),
            current_branch: "main".to_string(),
            limit: 3,
            project_slug: "golden".to_string(),
            enable_typo_fallback: true,
            ..SearchOptions::default()
        },
        &cfg,
        None,
        now,
    )
    .unwrap();
    assert_eq!(typo_hits[0].id, id_by_tag["hikari_pool"]);
    assert_eq!(typo_hits[0].matched_via, "typo_3gram");

    // L3 synonyms.toml query-time expansion
    let syn_path = dir.path().join("synonyms.toml");
    std::fs::write(&syn_path, "[global]\nnginx = [\"反向网关小助手\"]\n").unwrap();
    let syn_store = SynonymsStore::new(&syn_path);
    let l3_hits = search_vault(
        &vault,
        "golden_proj",
        &SearchOptions {
            query: "反向网关小助手".to_string(),
            current_branch: "main".to_string(),
            limit: 3,
            project_slug: "golden".to_string(),
            ..SearchOptions::default()
        },
        &cfg,
        Some(&syn_store),
        now,
    )
    .unwrap();
    assert!(l3_hits.iter().any(|h| h.id == id_by_tag["cors_preflight"]));
}

#[test]
fn dedup_guards_drift_gc_lease_and_staging_recall() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path());
    ensure_data_layout(&layout).unwrap();
    let cfg = Config::default();

    let ws = dir.path().join("repo");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("src/auth.rs"), "pub fn verify_jwt() {}\n").unwrap();
    let root = ws.to_str().unwrap();

    let pv = VaultStore::open_rw(&layout.project_vault_db("repo", "p_repo")).unwrap();
    let gv = VaultStore::open_rw(&layout.global_vault_db()).unwrap();

    // Numeric guard: JDK 17 vs JDK 21 must NOT trigger reconcile
    let r17 = op_record(
        &pv,
        "p_repo",
        root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Convention,
            title: "Use JDK 17 for Spring Boot 3 service".to_string(),
            summary: "Switch JAVA_HOME via use_jdk 17 before Maven build".to_string(),
            search_aliases: "jdk17 java_home maven".to_string(),
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    let r21 = op_record(
        &pv,
        "p_repo",
        root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Convention,
            title: "Use JDK 21 for Spring Boot 3 service".to_string(),
            summary: "Switch JAVA_HOME via use_jdk 21 before Maven build".to_string(),
            search_aliases: "jdk21 java_home maven".to_string(),
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    assert_eq!(r21.action, "created");
    assert_ne!(r17.memory_id, r21.memory_id);

    // Pinned immutable check
    let pin_id = {
        let _guard = HumanPinGuard::acquire_for_test();
        op_record(
            &pv,
            "p_repo",
            root,
            "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: MemoryKind::Convention,
                pinned: true,
                origin: MemoryOrigin::CliHuman,
                title: "Never push directly to main branch".to_string(),
                summary: "All commits must go through PR review".to_string(),
                search_aliases: "git push main branch".to_string(),
                importance: 5,
                ..RecordRequest::default()
            },
            &cfg,
        )
        .unwrap()
        .memory_id
    };
    let upd_err = op_update(
        &pv,
        "p_repo",
        root,
        &pin_id,
        &UpdatePatch {
            title: Some("tampered".to_string()),
            ..UpdatePatch::default()
        },
        &cfg,
    )
    .unwrap_err();
    assert_eq!(upd_err.code(), ErrorCode::PinnedImmutable);

    // Anchor drift check (symbol missing)
    let pm = op_record(
        &pv,
        "p_repo",
        root,
        "*",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            title: "JWT clock skew tolerance".to_string(),
            summary: "Allow 60s leeway in verify_jwt".to_string(),
            body: "Set leeway=60".to_string(),
            search_aliases: "jwt 时钟偏移 鉴权失败".to_string(),
            paths: vec!["src/auth.rs".to_string()],
            symbols: vec!["verify_jwt".to_string()],
            importance: 4,
            scope_branch: Some("*".to_string()),
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    op_record(
        &gv,
        GLOBAL_PROJECT_ID,
        "",
        "*",
        &RecordRequest {
            scope: Scope::Global,
            kind: MemoryKind::Gotcha,
            title: "JWT clock skew tolerance".to_string(),
            summary: "Allow 60s leeway in verify_jwt".to_string(),
            body: "Set leeway=60".to_string(),
            search_aliases: "jwt 时钟偏移 鉴权失败".to_string(),
            importance: 4,
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();

    std::fs::write(ws.join("src/auth.rs"), "pub fn renamed_fn() {}\n").unwrap();
    let rep = run_tier0_sweep(&pv, None, "p_repo", root, "main", &cfg, 5000).unwrap();
    assert_eq!(rep.newly_drifted, 1);
    assert_eq!(
        pv.get_memory(&pm.memory_id).unwrap().unwrap().state.drift_status,
        DriftStatus::SymbolMissing
    );

    // Staging recall
    let now = now_ts();
    pv.conn()
        .execute(
            "INSERT INTO wal_episodes(project_id, conversation_id, scope_branch, title, summary, idx_text, paths_json, event_count, has_meaningful, updated_at)
             VALUES ('p_repo', 'c1', 'main', '修复 redis 超时', '调整连接池 timeout 参数', 'redis timeout 连接池 超时', '[\"src/redis.rs\"]', 3, 1, ?1)",
            [now],
        )
        .unwrap();
    let st_hits = search_staging_scoped_with_paths(
        &pv,
        "p_repo",
        "repo",
        "redis timeout 连接池",
        &["src/redis.rs".to_string()],
        "main",
        false,
        3,
        &[],
    )
    .unwrap();
    assert!(!st_hits.is_empty());
    assert!(st_hits[0].score >= 0.42);

    // GC lease lifecycle
    pv.append_wal_idempotent(
        Some("k1"),
        "p_repo",
        "conv1",
        "main",
        "file_edit",
        "edit_file",
        &["src/auth.rs".to_string()],
        r#"{"path":"src/auth.rs"}"#,
        true,
        false,
        now,
        14,
    )
    .unwrap();
    let mut cfg_gc = cfg.clone();
    cfg_gc.gc.quiescence_sec = 0;
    let batch = gc_prepare_batch(&pv, "p_repo", "repo", root, "flash", 20, &cfg_gc).unwrap();
    let lid = batch.lease_id.clone().unwrap();
    assert_eq!(batch.envelope_version, ag_mem_engine::ENVELOPE_VERSION);
    assert!(gc_renew_lease(&pv, &lid, 600).is_ok());

    let bad_arch = gc_commit_batch(
        &pv,
        None,
        &lid,
        root,
        "main",
        &[],
        &["1".to_string()],
        &[],
        &[],
        &cfg_gc,
    );
    assert_eq!(bad_arch.unwrap_err().code(), ErrorCode::InvalidArchiveId);

    gc_release_lease(&pv, None, &lid).unwrap();
    let batch2 = gc_prepare_batch(&pv, "p_repo", "repo", root, "flash", 20, &cfg_gc).unwrap();
    assert!(batch2.lease_id.is_some());
}
