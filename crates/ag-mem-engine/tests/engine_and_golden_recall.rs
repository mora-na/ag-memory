use ag_mem_engine::{
    gc_commit_batch, gc_prepare_batch, gc_release_lease, gc_renew_lease, op_inspect, op_record,
    op_resolve_conflict, op_update, run_tier0_sweep, search_vault, CommitUpsertItem, RecordRequest,
    SearchOptions, UpdatePatch,
};
use ag_mem_store::{ensure_data_layout, HumanPinGuard, RuntimeStore, VaultStore};
use ag_mem_text::SynonymsStore;
use ag_mem_types::{
    now_ts, Config, DataLayout, DriftStatus, ErrorCode, MemoryKind, MemoryLayer, MemoryOrigin,
    MemoryStatus, ResolutionAction, Scope, GLOBAL_PROJECT_ID,
};
use std::time::Instant;

struct GoldenDoc {
    id_tag: &'static str,
    title: &'static str,
    summary: &'static str,
    aliases: &'static str,
    body: &'static str,
    queries: &'static [&'static str],
}

/// 20 diverse engineering memories x 3 colloquial/bilingual queries = 60 golden recall test cases!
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
    let vp = dir.path().join("golden.db");
    let vault = VaultStore::open_rw(&vp).unwrap();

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
                layer: MemoryLayer::L2Semantic,
                status: MemoryStatus::Active,
                pinned: false,
origin: MemoryOrigin::McpAgent,
                title: doc.title.to_string(),
                summary: doc.summary.to_string(),
                why_context: "Golden benchmark".to_string(),
                body: doc.body.to_string(),
                search_aliases: doc.aliases.to_string(),
                paths: vec![],
                symbols: vec![],
                tags: vec![],
                importance: 4,
                confidence: 0.9,
                supersedes_id: None,
                scope_branch: Some("main".to_string()),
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
    println!(
        "[BENCH] Golden 60-query Recall@3: {:.1}% ({}/{})",
        recall * 100.0,
        hit_at_3,
        total
    );
    assert!(
        total >= 50,
        "benchmark must have >= 50 queries, got {total}"
    );
    assert!(
        recall >= 0.92,
        "Recall@3 = {:.1}% ({}/{}) < 92%! Misses: {:#?}",
        recall * 100.0,
        hit_at_3,
        total,
        misses
    );

    // Explicit 0-hit MCP 3-gram typo fallback check!
    let typo_opts = SearchOptions {
        query: "hikricp".to_string(),
        current_branch: "main".to_string(),
        limit: 3,
        project_slug: "golden".to_string(),
        enable_typo_fallback: true,
        ..SearchOptions::default()
    };
    let typo_hits = search_vault(&vault, "golden_proj", &typo_opts, &cfg, None, now).unwrap();
    assert!(
        !typo_hits.is_empty(),
        "3-gram typo fallback should match HikariCP"
    );
    assert_eq!(typo_hits[0].id, id_by_tag["hikari_pool"]);
    assert_eq!(typo_hits[0].matched_via, "typo_3gram");

    // Anti-polysemy negative query: "swimming pool" should NOT rank HikariCP above threshold
    let neg_opts = SearchOptions {
        query: "swimming pool garden".to_string(),
        current_branch: "main".to_string(),
        limit: 3,
        project_slug: "golden".to_string(),
        enable_typo_fallback: false,
        ..SearchOptions::default()
    };
    let neg_hits = search_vault(&vault, "golden_proj", &neg_opts, &cfg, None, now).unwrap();
    let high_conf = neg_hits.iter().filter(|h| h.coverage >= 0.5).count();
    assert_eq!(
        high_conf, 0,
        "polysemous 'swimming pool' must not high-match: {neg_hits:?}"
    );

    // L3 hot-reloaded synonyms.toml test
    let syn_path = dir.path().join("synonyms.toml");
    std::fs::write(&syn_path, "[global]\nnginx = [\"反向网关小助手\"]\n").unwrap();
    let syn_store = SynonymsStore::new(&syn_path);
    let l3_opts = SearchOptions {
        query: "反向网关小助手".to_string(),
        current_branch: "main".to_string(),
        limit: 3,
        project_slug: "golden".to_string(),
        enable_typo_fallback: false,
        ..SearchOptions::default()
    };
    let l3_hits =
        search_vault(&vault, "golden_proj", &l3_opts, &cfg, Some(&syn_store), now).unwrap();
    assert!(
        l3_hits.iter().any(|h| h.id == id_by_tag["cors_preflight"]),
        "L3 synonyms.toml query-time expansion failed: {l3_hits:?}"
    );
}

#[test]
fn write_time_near_dedup_guards_and_speed() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config::default();
    let vault = VaultStore::open_rw(&dir.path().join("dedup.db")).unwrap();

    // 1. Numeric/version guard: JDK 17 vs JDK 21 MUST NOT merge!
    let r17 = op_record(
        &vault,
        "p1",
        "",
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Convention,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "Use JDK 17 for Spring Boot 3 service".to_string(),
            summary: "Switch JAVA_HOME via use_jdk 17 before Maven build".to_string(),
            why_context: "CI baseline".to_string(),
            body: String::new(),
            search_aliases: "jdk17 java_home maven".to_string(),
            paths: vec![],
            symbols: vec![],
            tags: vec![],
            importance: 4,
            confidence: 0.9,
            supersedes_id: None,
            scope_branch: Some("main".to_string()),
        },
        &cfg,
    )
    .unwrap();

    let r21 = op_record(
        &vault,
        "p1",
        "",
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Convention,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "Use JDK 21 for Spring Boot 3 service".to_string(),
            summary: "Switch JAVA_HOME via use_jdk 21 before Maven build".to_string(),
            why_context: "Virtual threads".to_string(),
            body: String::new(),
            search_aliases: "jdk21 java_home maven".to_string(),
            paths: vec![],
            symbols: vec![],
            tags: vec![],
            importance: 4,
            confidence: 0.9,
            supersedes_id: None,
            scope_branch: Some("main".to_string()),
        },
        &cfg,
    )
    .unwrap();
    assert_eq!(r21.action, "created", "JDK 17 and JDK 21 must NOT merge!");
    assert_ne!(r17.memory_id, r21.memory_id);

    // 2. Pinned guard: NEVER merge into a pinned memory!
    {
        let _guard = HumanPinGuard::acquire_for_test();
        op_record(
            &vault,
            "p1",
            "",
            "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: MemoryKind::Convention,
                layer: MemoryLayer::L2Semantic,
                status: MemoryStatus::Active,
                pinned: true,
origin: MemoryOrigin::CliHuman,
                title: "Never push directly to main branch".to_string(),
                summary: "All commits must go through PR review".to_string(),
                why_context: "Safety".to_string(),
                body: String::new(),
                search_aliases: "git push main branch".to_string(),
                paths: vec![],
                symbols: vec![],
                tags: vec![],
                importance: 5,
                confidence: 1.0,
                supersedes_id: None,
                scope_branch: Some("*".to_string()),
            },
            &cfg,
        )
        .unwrap();
    }
    let after_pin = op_record(
        &vault,
        "p1",
        "",
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Convention,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "Never push directly to main branch".to_string(),
            summary: "All commits go through pull request review".to_string(),
            why_context: "Extra note".to_string(),
            body: String::new(),
            search_aliases: "git push pr".to_string(),
            paths: vec![],
            symbols: vec![],
            tags: vec![],
            importance: 3,
            confidence: 0.8,
            supersedes_id: None,
            scope_branch: Some("main".to_string()),
        },
        &cfg,
    )
    .unwrap();
    assert_eq!(
        after_pin.action, "created",
        "must NEVER merge into pinned memory"
    );

    // 3. Legitimate near-duplicate merges cleanly and fast
    let t0 = Instant::now();
    let merged = op_record(
        &vault,
        "p1",
        "",
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Convention,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "Use JDK 17 for Spring Boot 3 service".to_string(),
            summary: "Always switch JAVA_HOME via use_jdk 17 before running Maven build"
                .to_string(),
            why_context: "Updated note".to_string(),
            body: "Verified on macOS".to_string(),
            search_aliases: "zulu17".to_string(),
            paths: vec![],
            symbols: vec![],
            tags: vec![],
            importance: 4,
            confidence: 0.9,
            supersedes_id: None,
            scope_branch: Some("main".to_string()),
        },
        &cfg,
    )
    .unwrap();
    assert_eq!(merged.action, "merged_near_dup");
    assert_eq!(merged.memory_id, r17.memory_id);
    assert!(t0.elapsed().as_millis() < 50);

    // 4. append_aliases & SPARSE_SEARCH_ALIASES warning
    let sparse = op_record(
        &vault,
        "p1",
        "",
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "Unique cache invalidation bug".to_string(),
            summary: "Flush L1 cache on config reload".to_string(),
            why_context: "Bugfix".to_string(),
            body: String::new(),
            search_aliases: String::new(), // empty!
            paths: vec![],
            symbols: vec![],
            tags: vec![],
            importance: 3,
            confidence: 0.8,
            supersedes_id: None,
            scope_branch: Some("main".to_string()),
        },
        &cfg,
    )
    .unwrap();
    assert!(sparse
        .warnings
        .iter()
        .any(|w| w.contains("AUTO_SEEDED_ALIASES") || w.contains("SPARSE_SEARCH_ALIASES")));

    let updated = op_update(
        &vault,
        "p1",
        "",
        &sparse.memory_id,
        &UpdatePatch {
            append_aliases: Some("缓存失效 配置热重载".to_string()),
            ..UpdatePatch::default()
        },
        &cfg,
    )
    .unwrap();
    assert!(updated.memory.search_aliases.contains("缓存失效"));
}

#[test]
fn fair_global_scoring_drift_sweep_and_gc_lease_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path());
    ensure_data_layout(&layout).unwrap();
    let cfg = Config::default();

    // Workspace with a real file for drift verification
    let ws = dir.path().join("repo");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("src/auth.rs"), "pub fn verify_jwt() {}\n").unwrap();

    let pv = VaultStore::open_rw(&layout.project_vault_db("repo", "p_repo")).unwrap();
    let gv = VaultStore::open_rw(&layout.global_vault_db()).unwrap();

    // Identical memory in project (branch='*') and global -> scores must be equal (no free +0.05 global bonus!)
    let req_base = RecordRequest {
        scope: Scope::Project,
        kind: MemoryKind::Gotcha,
        layer: MemoryLayer::L2Semantic,
        status: MemoryStatus::Active,
        pinned: false,
origin: MemoryOrigin::McpAgent,
        title: "JWT clock skew tolerance".to_string(),
        summary: "Allow 60s leeway in verify_jwt".to_string(),
        why_context: "Clock drift".to_string(),
        body: "Set leeway=60".to_string(),
        search_aliases: "jwt 时钟偏移 鉴权失败".to_string(),
        paths: vec!["src/auth.rs".to_string()],
        symbols: vec!["verify_jwt".to_string()],
        tags: vec![],
        importance: 4,
        confidence: 0.9,
        supersedes_id: None,
        scope_branch: Some("*".to_string()),
    };
    let pm = op_record(&pv, "p_repo", ws.to_str().unwrap(), "*", &req_base, &cfg).unwrap();

    let mut req_g = req_base.clone();
    req_g.scope = Scope::Global;
    req_g.paths = vec![];
    req_g.symbols = vec![];
    op_record(&gv, GLOBAL_PROJECT_ID, "", "*", &req_g, &cfg).unwrap();

    let now = now_ts();
    let ph = search_vault(
        &pv,
        "p_repo",
        &SearchOptions {
            query: "JWT clock skew".to_string(),
            current_branch: "main".to_string(),
            limit: 5,
            project_slug: "repo".to_string(),
            ..SearchOptions::default()
        },
        &cfg,
        None,
        now,
    )
    .unwrap();
    let gh = search_vault(
        &gv,
        GLOBAL_PROJECT_ID,
        &SearchOptions {
            query: "JWT clock skew".to_string(),
            current_branch: "*".to_string(),
            limit: 5,
            project_slug: "__global__".to_string(),
            ..SearchOptions::default()
        },
        &cfg,
        None,
        now,
    )
    .unwrap();
    assert!(
        (ph[0].score - gh[0].score).abs() < 0.05,
        "global must not get free bonus: p={} g={}",
        ph[0].score,
        gh[0].score
    );

    // Drift detection + auto-heal + resolve_conflict
    std::fs::write(ws.join("src/auth.rs"), "pub fn renamed_fn() {}\n").unwrap();
    let rep = run_tier0_sweep(
        &pv,
        None,
        "p_repo",
        ws.to_str().unwrap(),
        "main",
        &cfg,
        5000,
        false,
    )
    .unwrap();
    assert_eq!(rep.newly_drifted, 1);
    let drifted = pv.get_memory(&pm.memory_id).unwrap().unwrap();
    assert_eq!(drifted.state.drift_status, DriftStatus::SymbolMissing);

    // Dismiss drift via DRIFT-M-*
    op_resolve_conflict(
        &pv,
        "p_repo",
        ws.to_str().unwrap(),
        "main",
        &format!("DRIFT-{}", pm.memory_id),
        ResolutionAction::Dismiss,
        None,
        false,
        &cfg,
    )
    .unwrap();
    let healed = pv.get_memory(&pm.memory_id).unwrap().unwrap();
    assert_eq!(healed.state.drift_status, DriftStatus::Ok);

    // GC lease lifecycle + archive_ids rejection of WAL/numeric IDs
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
    let batch = gc_prepare_batch(
        &pv,
        "p_repo",
        "repo",
        ws.to_str().unwrap(),
        "flash",
        20,
        &cfg_gc,
    )
    .unwrap();
    let lid = batch.lease_id.clone().expect("expected lease_id");
    assert_eq!(batch.envelope_version, 2);
    assert_eq!(batch.leased_event_count, 1);
    assert_eq!(batch.sessions.len(), 1);
    let _exp = gc_renew_lease(&pv, &lid, 600).unwrap();

    // Passing numeric WAL ID into archive_ids MUST FAIL!
    let bad_arch = gc_commit_batch(
        &pv,
        None,
        &lid,
        ws.to_str().unwrap(),
        "main",
        &[],
        &["1".to_string()],
        &[],
        &[],
        &cfg_gc,
    );
    assert_eq!(bad_arch.unwrap_err().code(), ErrorCode::InvalidArchiveId);

    // Release & re-claim works
    gc_release_lease(&pv, None, &lid).unwrap();
    let batch2 = gc_prepare_batch(
        &pv,
        "p_repo",
        "repo",
        ws.to_str().unwrap(),
        "flash",
        20,
        &cfg_gc,
    )
    .unwrap();
    let lid2 = batch2.lease_id.clone().unwrap();

    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let committed = gc_commit_batch(
        &pv,
        Some(&rt),
        &lid2,
        ws.to_str().unwrap(),
        "main",
        &[CommitUpsertItem {
            kind: MemoryKind::Gotcha,
            layer: Some(MemoryLayer::L2Semantic),
            status: MemoryStatus::Active,
            title: "Updated auth verify function".to_string(),
            summary: "Renamed verify_jwt in auth.rs".to_string(),
            why_context: "Refactor".to_string(),
            body: String::new(),
            search_aliases: String::new(),
            paths: vec!["src/auth.rs".to_string()],
            symbols: vec![],
            tags: vec![],
            importance: 3,
            confidence: 0.8,
            supersedes_id: None,
            scope_branch: Some("main".to_string()),
        }],
        &[],
        &[],
        &[],
        &cfg,
    )
    .unwrap();
    assert_eq!(committed["distilled_events"], 1);
    assert!(committed["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w.as_str().unwrap_or("").contains("DOWNGRADED_EMPTY_L2_TO_L1")));

    // Inspect status exposes empty_aliases_count & sparse_alias_ids
    let st = op_inspect(
        &layout, &cfg, "status", None, None, false, 7, None, None, 50,
    )
    .unwrap();
    assert!(st["projects"].is_array());
}

#[test]
fn dedup_symbol_guard_rich_body_guard_secret_block_and_conflict_dedup() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config::default();
    let vault = VaultStore::open_rw(&dir.path().join("guards.db")).unwrap();

    // 1. Secret rejection on record
    let sec_err = op_record(
        &vault,
        "p1",
        "",
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "Production token note".to_string(),
            summary: "Use token ghp_1234567890abcdefghijklmnopqrstuvwxyz1234".to_string(),
            why_context: "Test".to_string(),
            body: String::new(),
            search_aliases: "token auth".to_string(),
            paths: vec![],
            symbols: vec![],
            tags: vec![],
            importance: 3,
            confidence: 0.9,
            supersedes_id: None,
            scope_branch: Some("main".to_string()),
        },
        &cfg,
    )
    .unwrap_err();
    assert_eq!(sec_err.code(), ErrorCode::SecretBlocked);

    // 2. Symbol guard: identical title/summary but disjoint symbols MUST NOT merge!
    let s1 = op_record(
        &vault,
        "p1",
        "",
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "Ensure atomic commit in vault writer".to_string(),
            summary: "Wrap SQLite write statements in BEGIN IMMEDIATE".to_string(),
            why_context: "Concurrency".to_string(),
            body: String::new(),
            search_aliases: "sqlite transaction lock".to_string(),
            paths: vec![],
            symbols: vec!["VaultStore::insert_memory".to_string()],
            tags: vec![],
            importance: 4,
            confidence: 0.9,
            supersedes_id: None,
            scope_branch: Some("main".to_string()),
        },
        &cfg,
    )
    .unwrap();

    let s2 = op_record(
        &vault,
        "p1",
        "",
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "Ensure atomic commit in vault writer".to_string(),
            summary: "Wrap SQLite write statements in BEGIN IMMEDIATE".to_string(),
            why_context: "Concurrency".to_string(),
            body: "Different body".to_string(),
            search_aliases: "sqlite transaction lock".to_string(),
            paths: vec![],
            symbols: vec!["RuntimeStore::try_acquire_coord_lease".to_string()],
            tags: vec![],
            importance: 4,
            confidence: 0.9,
            supersedes_id: None,
            scope_branch: Some("main".to_string()),
        },
        &cfg,
    )
    .unwrap();
    assert_eq!(
        s2.action, "created",
        "disjoint symbols must NOT auto-merge!"
    );
    assert_ne!(s1.memory_id, s2.memory_id);

    // 3. Rich-body guard: two distinct rich bodies (>=200 chars, low overlap) MUST NOT merge!
    let body_a = "Step A1: configure HikariCP maximumPoolSize and connectionTimeout with leakDetectionThreshold enabled for MyBatis read replicas. Monitor active connections via Prometheus JMX exporter and verify HikariPool bean initialization order inside Spring Boot auto-configuration.".to_string();
    let body_b = "Step B1: tune Rust rusqlite WAL checkpoint threshold using journal_size_limit and busy_timeout pragmas. Inspect fts5vocab index fragmentation after bulk deletes and validate O_NOFOLLOW file descriptor safety across macOS APFS volumes.".to_string();
    let rb1 = op_record(
        &vault,
        "p1",
        "",
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Runbook,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "Database performance tuning checklist".to_string(),
            summary: "Operational checklist for storage layer tuning".to_string(),
            why_context: "Runbook".to_string(),
            body: body_a,
            search_aliases: "db tuning checklist".to_string(),
            paths: vec![],
            symbols: vec![],
            tags: vec![],
            importance: 4,
            confidence: 0.9,
            supersedes_id: None,
            scope_branch: Some("main".to_string()),
        },
        &cfg,
    )
    .unwrap();
    let rb2 = op_record(
        &vault,
        "p1",
        "",
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Runbook,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "Database performance tuning checklist".to_string(),
            summary: "Operational checklist for storage layer tuning".to_string(),
            why_context: "Runbook".to_string(),
            body: body_b,
            search_aliases: "db tuning checklist".to_string(),
            paths: vec![],
            symbols: vec![],
            tags: vec![],
            importance: 4,
            confidence: 0.9,
            supersedes_id: None,
            scope_branch: Some("main".to_string()),
        },
        &cfg,
    )
    .unwrap();
    assert_eq!(
        rb2.action, "created",
        "distinct rich bodies must NOT merge!"
    );
    assert_ne!(rb1.memory_id, rb2.memory_id);

    // 4. Duplicate conflict record is handled idempotently as `duplicate_conflict`
    let cf_req = RecordRequest {
        scope: Scope::Project,
        kind: MemoryKind::Decision,
        layer: MemoryLayer::L2Semantic,
        status: MemoryStatus::Conflict,
        pinned: false,
origin: MemoryOrigin::McpAgent,
        title: "Contradicting rule".to_string(),
        summary: "Proposes changing pool config".to_string(),
        why_context: "GC".to_string(),
        body: String::new(),
        search_aliases: "conflict rule".to_string(),
        paths: vec![],
        symbols: vec![],
        tags: vec![],
        importance: 3,
        confidence: 0.8,
        supersedes_id: Some(rb1.memory_id.clone()),
        scope_branch: Some("main".to_string()),
    };
    let c1 = op_record(&vault, "p1", "", "main", &cf_req, &cfg).unwrap();
    let c2 = op_record(&vault, "p1", "", "main", &cf_req, &cfg).unwrap();
    assert_eq!(c1.action, "conflict_created");
    assert_eq!(c2.action, "duplicate_conflict");
    assert_eq!(c1.memory_id, c2.memory_id);
}

#[test]
fn regression_gc_commit_atomicity_gc_gate_reclaim_and_browse_path_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();
    let mut cfg = Config::default();
    cfg.gc.watermark_count = 1;

    let ws = dir.path().join("proj");
    std::fs::create_dir_all(&ws).unwrap();
    let ctx = ag_mem_store::resolve_workspace(ws.to_str().unwrap(), None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let proj = rt.upsert_project(&ctx, now_ts()).unwrap();
    let vp = layout.vaults_dir().join(&proj.vault_file);
    let vault = VaultStore::open_rw(&vp).unwrap();

    // 1. Seed WAL event and lease it
    vault
        .append_wal_idempotent(
            Some("atom-1"),
            &ctx.project_id,
            "conv-atom",
            "main",
            "file_edit",
            "edit_file",
            &["src/app_v2/mod.rs".to_string()],
            r#"{"path":"src/app_v2/mod.rs"}"#,
            true,
            false,
            now_ts(),
            14,
        )
        .unwrap();
    let mut cfg_atom = cfg.clone();
    cfg_atom.gc.quiescence_sec = 0;
    let batch = gc_prepare_batch(
        &vault,
        &ctx.project_id,
        &ctx.slug,
        &ctx.root_path,
        "flash",
        10,
        &cfg_atom,
    )
    .unwrap();
    let lid = batch.lease_id.expect("lease_id");

    // 2. Commit batch where item #1 is valid and item #2 contains a secret -> MUST roll back item #1!
    let bad_err = gc_commit_batch(
        &vault,
        Some(&rt),
        &lid,
        &ctx.root_path,
        "main",
        &[
            CommitUpsertItem {
                kind: MemoryKind::Gotcha,
                layer: Some(MemoryLayer::L2Semantic),
                status: MemoryStatus::Active,
                title: "Valid item 1 that must roll back".to_string(),
                summary: "Should not persist when item 2 fails".to_string(),
                why_context: "Atomicity test".to_string(),
                body: "Body 1".to_string(),
                search_aliases: "atomicity rollback test".to_string(),
                paths: vec!["src/app_v2/mod.rs".to_string()],
                symbols: vec![],
                tags: vec![],
                importance: 4,
                confidence: 0.9,
                supersedes_id: None,
                scope_branch: Some("*".to_string()),
            },
            CommitUpsertItem {
                kind: MemoryKind::Gotcha,
                layer: Some(MemoryLayer::L2Semantic),
                status: MemoryStatus::Active,
                title: "Bad item with AKIAIOSFODNN7EXAMPLE".to_string(),
                summary: "Triggers SecretDetected".to_string(),
                why_context: "Fail".to_string(),
                body: String::new(),
                search_aliases: "bad secret".to_string(),
                paths: vec![],
                symbols: vec![],
                tags: vec![],
                importance: 3,
                confidence: 0.8,
                supersedes_id: None,
                scope_branch: Some("*".to_string()),
            },
        ],
        &[],
        &[],
        &[],
        &cfg,
    )
    .unwrap_err();
    assert_eq!(bad_err.code(), ErrorCode::SecretBlocked);

    // Zero memories written, lease still active, WAL still leased!
    let active_after = vault
        .list_memories_by_status(Some(&ctx.project_id), MemoryStatus::Active, 10)
        .unwrap();
    assert!(
        active_after.is_empty(),
        "failed commit_batch must roll back earlier upserts!"
    );
    let l_status: String = vault
        .conn()
        .query_row(
            "SELECT status FROM gc_leases WHERE lease_id = ?1",
            [&lid],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(l_status, "active");

    // 3. Expire the lease and mark last_prune_at recent (<24h) -> run_gc_gate MUST still reclaim it!
    vault
        .conn()
        .execute(
            "UPDATE gc_leases SET expires_at = ?1 WHERE lease_id = ?2",
            rusqlite::params![now_ts() - 10, &lid],
        )
        .unwrap();
    rt.set_meta_i64("gc_gate.last_prune_at", now_ts()).unwrap();
    rt.set_meta_i64("gc_gate.last_backup_at", now_ts()).unwrap();

    let gate_out = ag_mem_engine::run_gc_gate(&layout, &cfg, &[]).unwrap();
    // v8 shared partitioner accurately classifies a single recent hot event without turn_stop
    // as `quiescent_deferred` (preventing split-brain NO_WORK dispatch) while STILL reclaiming the expired lease!
    assert_eq!(
        gate_out["status"], "quiescent_deferred",
        "gc-gate must avoid dispatching hot sessions: {gate_out}"
    );
    let reclaimed_state: String = vault
        .conn()
        .query_row("SELECT status FROM gc_leases WHERE lease_id = ?1", [&lid], |r| r.get(0))
        .unwrap();
    assert_eq!(reclaimed_state, "expired", "gc-gate must reclaim expired leases outside 24h prune window");

    // 4. browse_vault_without_query path boundary: `src/app` must NOT match `src/app_v2/mod.rs`!
    op_record(
        &vault,
        &ctx.project_id,
        &ctx.root_path,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "App v2 path boundary memory".to_string(),
            summary: "Bound to src/app_v2/mod.rs".to_string(),
            why_context: "Boundary check".to_string(),
            body: String::new(),
            search_aliases: "app_v2 boundary".to_string(),
            paths: vec!["src/app_v2/mod.rs".to_string()],
            symbols: vec![],
            tags: vec![],
            importance: 3,
            confidence: 0.9,
            supersedes_id: None,
            scope_branch: Some("*".to_string()),
        },
        &cfg,
    )
    .unwrap();
    let wrong_dir = search_vault(
        &vault,
        &ctx.project_id,
        &SearchOptions {
            query: String::new(),
            paths: vec!["src/app".to_string()],
            limit: 10,
            ..SearchOptions::default()
        },
        &cfg,
        None,
        now_ts(),
    )
    .unwrap();
    assert!(
        wrong_dir.is_empty(),
        "src/app must NOT prefix-match src/app_v2/mod.rs"
    );
    let right_dir = search_vault(
        &vault,
        &ctx.project_id,
        &SearchOptions {
            query: String::new(),
            paths: vec!["./src/app_v2/".to_string()],
            limit: 10,
            ..SearchOptions::default()
        },
        &cfg,
        None,
        now_ts(),
    )
    .unwrap();
    assert_eq!(right_dir.len(), 1);
}

#[test]
fn recall_1500_docs_typo_and_slot_no_double_count() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config::default();
    let vault = VaultStore::open_rw(&dir.path().join("scale1500.db")).unwrap();
    let now = now_ts();

    // Seed 1,500 docs packed with numeric noise (exceeds old LIMIT 4000 vocab prefix!)
    vault.conn().execute_batch("BEGIN IMMEDIATE;").unwrap();
    for i in 0..1500usize {
        let title = format!("Metric batch {:04} {:04} {:04} {:04}", i, i + 1000, i + 2000, i + 3000);
        vault
            .insert_memory(&ag_mem_store::NewMemoryInput {
                id: None,
                project_id: "s1500".to_string(),
                scope: Scope::Project,
                scope_branch: "*".to_string(),
                kind: MemoryKind::Episode,
                layer: MemoryLayer::L1Episodic,
                status: MemoryStatus::Active,
                pinned: false,
origin: MemoryOrigin::McpAgent,
                title,
                summary: format!("Counter sample {} {} {}", 4000 + i, 5000 + i, 6000 + i),
                why_context: String::new(),
                body: String::new(),
                search_aliases: String::new(),
                paths: vec![],
                symbols: vec![],
                tags: vec![],
                importance: 2,
                confidence: 0.7,
                supersedes_id: None,
                verified_binding: String::new(),
                now,
            })
            .unwrap();
    }
    vault.conn().execute_batch("COMMIT;").unwrap();

    // Target doc with English & 2-3 char Chinese tokens sorted AFTER 4,000+ numeric tokens
    let target = op_record(
        &vault,
        "s1500",
        "",
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "Zzzzztypography 连接池 deadlocks".to_string(),
            summary: "Fix zzzzztypography pool exhaustion and 死锁".to_string(),
            why_context: "Scale test".to_string(),
            body: String::new(),
            search_aliases: "zzzzztypography 连接池 死锁".to_string(),
            paths: vec![],
            symbols: vec![],
            tags: vec![],
            importance: 4,
            confidence: 0.9,
            supersedes_id: None,
            scope_branch: None,
        },
        &cfg,
    )
    .unwrap();

    // English typo past numeric prefix
    let en_typo = search_vault(
        &vault,
        "s1500",
        &SearchOptions {
            query: "zzzzztypograpxy".to_string(),
            limit: 5,
            enable_typo_fallback: true,
            ..SearchOptions::default()
        },
        &cfg,
        None,
        now,
    )
    .unwrap();
    assert!(
        en_typo.iter().any(|h| h.id == target.memory_id && h.matched_via == "typo_3gram"),
        "EN typo failed at 1500-doc scale: {en_typo:?}"
    );

    // 2-char CJK typo ("死琐" -> "死锁")
    let cjk2_typo = search_vault(
        &vault,
        "s1500",
        &SearchOptions {
            query: "死琐".to_string(),
            limit: 5,
            enable_typo_fallback: true,
            ..SearchOptions::default()
        },
        &cfg,
        None,
        now,
    )
    .unwrap();
    assert!(
        cjk2_typo.iter().any(|h| h.id == target.memory_id),
        "2-char CJK typo failed at 1500-doc scale: {cjk2_typo:?}"
    );

    // 3-char CJK middle-char typo ("连结池" -> "连接池")
    let cjk3_typo = search_vault(
        &vault,
        "s1500",
        &SearchOptions {
            query: "连结池".to_string(),
            limit: 5,
            enable_typo_fallback: true,
            ..SearchOptions::default()
        },
        &cfg,
        None,
        now,
    )
    .unwrap();
    assert!(
        cjk3_typo.iter().any(|h| h.id == target.memory_id),
        "3-char CJK typo failed at 1500-doc scale: {cjk3_typo:?}"
    );

    // Mixed exact + prefix coverage: "deadlocks zzzzztypogra" should get high coverage (>0.8)
    let mix = search_vault(
        &vault,
        "s1500",
        &SearchOptions {
            query: "deadlocks zzzzztypogra".to_string(),
            limit: 3,
            ..SearchOptions::default()
        },
        &cfg,
        None,
        now,
    )
    .unwrap();
    let hit = mix.iter().find(|h| h.id == target.memory_id).expect("mixed hit missing");
    assert!(hit.coverage >= 0.85, "prefix coverage dropped in mixed query: {hit:?}");
}

#[test]
fn branch_normalization_and_dedup_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config::default();
    let vault = VaultStore::open_rw(&dir.path().join("branch.db")).unwrap();
    let now = now_ts();

    // Recording on default branch `main` MUST normalize to `*`
    let trunk = op_record(
        &vault,
        "bproj",
        "",
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Architecture,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "HikariCP pool size tuning".to_string(),
            summary: "Set maximumPoolSize to 16 for payments service".to_string(),
            why_context: "Baseline".to_string(),
            body: "Prod default".to_string(),
            search_aliases: "hikari 连接池 pool".to_string(),
            paths: vec!["src/db.rs".to_string()],
            symbols: vec![],
            tags: vec![],
            importance: 4,
            confidence: 0.9,
            supersedes_id: None,
            scope_branch: Some("main".to_string()),
        },
        &cfg,
    )
    .unwrap();
    let trunk_mem = vault.get_memory(&trunk.memory_id).unwrap().unwrap();
    assert_eq!(trunk_mem.memory.scope_branch, "*", "main must normalize to '*'");

    // Must be visible on feature branch `feat/payments`!
    let feat_hits = search_vault(
        &vault,
        "bproj",
        &SearchOptions {
            query: "HikariCP".to_string(),
            current_branch: "feat/payments".to_string(),
            default_branch: "main".to_string(),
            limit: 5,
            ..SearchOptions::default()
        },
        &cfg,
        None,
        now,
    )
    .unwrap();
    assert_eq!(feat_hits.len(), 1, "trunk '*' memory must be visible on feat/payments");

    // Near-duplicate write on `feat/payments` MUST NOT merge into trunk `*` memory!
    let branch_rec = op_record(
        &vault,
        "bproj",
        "",
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Architecture,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "HikariCP pool size tuning".to_string(),
            summary: "Experimental maximumPoolSize 16 tweak on feature branch".to_string(),
            why_context: "Experiment".to_string(),
            body: "Branch-only experiment note".to_string(),
            search_aliases: "hikari pool".to_string(),
            paths: vec!["src/db.rs".to_string()],
            symbols: vec![],
            tags: vec![],
            importance: 3,
            confidence: 0.8,
            supersedes_id: None,
            scope_branch: Some("feat/payments".to_string()),
        },
        &cfg,
    )
    .unwrap();
    assert_eq!(branch_rec.action, "created", "feature branch must NOT merge into '*' trunk");
    let trunk_after = vault.get_memory(&trunk.memory_id).unwrap().unwrap();
    assert!(!trunk_after.memory.body.contains("Branch-only experiment note"));
}

#[test]
fn polysemy_negative_suite_and_gc_fair_conv_batch() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path());
    let cfg = Config::default();
    let now = now_ts();
    let vault = VaultStore::open_rw(&dir.path().join("poly.db")).unwrap();

    // Seed engineering memories that used to trigger false positives on polysemous queries
    for (title, aliases) in [
        ("SQLite busy lock deadlock", "sqlite_busy 死锁 阻塞 block lock"),
        ("HikariCP DB connection pool exhausted", "连接池 pool hikari exhausted"),
        ("DDL drop table trigger warning", "drop 删表 trigger sqlite"),
        ("Kill zombie worker process SIGTERM", "kill 僵尸进程 sigterm process"),
    ] {
        op_record(
            &vault,
            "poly",
            "",
            "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: MemoryKind::Gotcha,
                layer: MemoryLayer::L2Semantic,
                status: MemoryStatus::Active,
                pinned: false,
origin: MemoryOrigin::McpAgent,
                title: title.to_string(),
                summary: format!("Engineering note for {title}"),
                why_context: String::new(),
                body: String::new(),
                search_aliases: aliases.to_string(),
                paths: vec![],
                symbols: vec![],
                tags: vec![],
                importance: 4,
                confidence: 0.9,
                supersedes_id: None,
                scope_branch: None,
            },
            &cfg,
        )
        .unwrap();
    }

    // 35 non-engineering/unrelated queries -> expect < 3% false positives (0/35)
    let negatives = [
        "swimming", "garden", "weather forecast", "coffee recipe", "airport lounge",
        "piano lesson", "movie theater", "soccer match", "hiking trail", "bakery menu",
        "bicycle tire", "umbrella rain", "library book", "flight ticket", "hotel breakfast",
        "pasta sauce", "winter jacket", "mountain view", "museum guide", "flower shop",
        "sunset beach", "running shoes", "guitar chord", "tennis court", "camera lens",
        "notebook paper", "birthday cake", "painting brush", "travel luggage", "cinema seat",
        "traffic light", "kitchen knife", "solar panel", "ocean wave", "forest cabin",
    ];
    let mut fp = 0usize;
    for q in negatives {
        let hits = search_vault(
            &vault,
            "poly",
            &SearchOptions {
                query: q.to_string(),
                limit: 3,
                ..SearchOptions::default()
            },
            &cfg,
            None,
            now,
        )
        .unwrap();
        if hits.iter().any(|h| h.coverage >= 0.45) {
            fp += 1;
        }
    }
    let fp_rate = fp as f64 / negatives.len() as f64;
    assert!(fp_rate < 0.03, "polysemy FP rate too high: {fp}/{} ({fp_rate:.3})", negatives.len());

    // Conversation-aligned gc_prepare_batch: conv-A (3 events), conv-B (3 events), limit=4
    // Must take ONLY conv-A (3 events) instead of splitting conv-B in half!
    let p_ws = dir.path().join("gc_conv_ws");
    std::fs::create_dir_all(&p_ws).unwrap();
    let ctx = ag_mem_store::resolve_workspace(p_ws.to_str().unwrap(), None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    rt.upsert_project(&ctx, now).unwrap();
    let pv = VaultStore::open_rw(&layout.vaults_dir().join(&ctx.vault_file)).unwrap();
    for i in 0..3 {
        pv.append_wal_idempotent(
            Some(&format!("ca-{i}")),
            &ctx.project_id,
            "conv-A",
            "*",
            "file_edit",
            "edit_file",
            &["src/a.rs".to_string()],
            "{}",
            true,
            false,
            now - 100 + i,
            14,
        )
        .unwrap();
    }
    for i in 0..3 {
        pv.append_wal_idempotent(
            Some(&format!("cb-{i}")),
            &ctx.project_id,
            "conv-B",
            "*",
            "file_edit",
            "edit_file",
            &["src/b.rs".to_string()],
            "{}",
            true,
            false,
            now - 50 + i,
            14,
        )
        .unwrap();
    }
    let mut cfg_conv = cfg.clone();
    cfg_conv.gc.quiescence_sec = 0;
    let batch = gc_prepare_batch(&pv, &ctx.project_id, &ctx.slug, &ctx.root_path, "flash", 4, &cfg_conv).unwrap();
    assert_eq!(batch.envelope_version, 2);
    assert_eq!(batch.leased_event_count, 3, "must not split conv-B across batch boundary");
    assert_eq!(batch.sessions.len(), 1);
    assert_eq!(batch.sessions[0].conversation_id, "conv-A");
}

#[test]
fn v7_ac12_ac21_ownership_supersedes_conflict_and_pinned_loop() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config::default();
    let vault = VaultStore::open_rw(&dir.path().join("ac12.db")).unwrap();

    // AC-12: op_record rejects invalid status 'archived'
    let bad_st = op_record(
        &vault,
        "p1",
        "",
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Archived,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "Bad status".to_string(),
            summary: "Should fail".to_string(),
            why_context: String::new(),
            body: String::new(),
            search_aliases: "bad status".to_string(),
            paths: vec![],
            symbols: vec![],
            tags: vec![],
            importance: 3,
            confidence: 0.8,
            supersedes_id: None,
            scope_branch: None,
        },
        &cfg,
    );
    assert_eq!(bad_st.unwrap_err().code(), ErrorCode::InvalidArgument);

    // AC-12: conflict without supersedes_id rejected
    let bad_cf = op_record(
        &vault,
        "p1",
        "",
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Conflict,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "Orphan conflict".to_string(),
            summary: "Missing supersedes_id".to_string(),
            why_context: String::new(),
            body: String::new(),
            search_aliases: "orphan conflict".to_string(),
            paths: vec![],
            symbols: vec![],
            tags: vec![],
            importance: 3,
            confidence: 0.8,
            supersedes_id: None,
            scope_branch: None,
        },
        &cfg,
    );
    assert_eq!(bad_cf.unwrap_err().code(), ErrorCode::InvalidArgument);

    // AC-12: ownership check on op_update / op_archive / op_propose_pin / op_feedback
    let m1 = op_record(
        &vault,
        "p1",
        "",
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Decision,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "Original decision".to_string(),
            summary: "Original summary".to_string(),
            why_context: "Initial why".to_string(),
            body: "Body".to_string(),
            search_aliases: "orig decision".to_string(),
            paths: vec![],
            symbols: vec![],
            tags: vec!["t1".to_string()],
            importance: 4,
            confidence: 0.9,
            supersedes_id: None,
            scope_branch: Some("feat/alpha".to_string()),
        },
        &cfg,
    )
    .unwrap();
    let cross_err = op_update(
        &vault,
        "p2",
        "",
        &m1.memory_id,
        &UpdatePatch {
            summary: Some("hijack".to_string()),
            ..UpdatePatch::default()
        },
        &cfg,
    );
    assert_eq!(cross_err.unwrap_err().code(), ErrorCode::ForbiddenWorkspace);

    // AC-12: supersedes_id with identical content_hash MUST NOT be swallowed by exact dedup
    let sup = op_record(
        &vault,
        "p1",
        "",
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Decision,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "Original decision".to_string(),
            summary: "Original summary".to_string(),
            why_context: "Replaced".to_string(),
            body: "Body".to_string(),
            search_aliases: "orig decision".to_string(),
            paths: vec![],
            symbols: vec![],
            tags: vec!["t2".to_string()],
            importance: 4,
            confidence: 0.9,
            supersedes_id: Some(m1.memory_id.clone()),
            scope_branch: Some("feat/alpha".to_string()),
        },
        &cfg,
    )
    .unwrap();
    assert_eq!(sup.action, "created");
    assert_ne!(sup.memory_id, m1.memory_id);
    assert_eq!(
        vault.get_memory(&m1.memory_id).unwrap().unwrap().memory.status,
        MemoryStatus::Superseded
    );

    // AC-12: op_update content_hash collision gives explicit InvalidArgument naming conflicting ID
    let m2 = op_record(
        &vault,
        "p1",
        "",
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Decision,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "Second decision".to_string(),
            summary: "Distinct summary".to_string(),
            why_context: String::new(),
            body: "Distinct body".to_string(),
            search_aliases: "second decision".to_string(),
            paths: vec![],
            symbols: vec![],
            tags: vec![],
            importance: 3,
            confidence: 0.9,
            supersedes_id: None,
            scope_branch: Some("feat/alpha".to_string()),
        },
        &cfg,
    )
    .unwrap();
    let dup_err = op_update(
        &vault,
        "p1",
        "",
        &m2.memory_id,
        &UpdatePatch {
            title: Some("Original decision".to_string()),
            summary: Some("Original summary".to_string()),
            body: Some("Body".to_string()),
            ..UpdatePatch::default()
        },
        &cfg,
    )
    .unwrap_err();
    assert_eq!(dup_err.code(), ErrorCode::InvalidArgument);
    assert!(dup_err.to_string().contains(&sup.memory_id));

    // AC-12: op_get_ro rejects >10 IDs
    let too_many: Vec<String> = (0..11).map(|i| format!("M-{i}")).collect();
    let get_err = ag_mem_engine::op_get_ro(Some(&vault), None, "", &too_many, None).unwrap_err();
    assert_eq!(get_err.code(), ErrorCode::InvalidArgument);

    // AC-21: pinned conflict resolution loop (default_branch preserved, relocate_companion, keep_pin)
    let pinned_id = {
        let _g = HumanPinGuard::acquire_for_test();
        op_record(
            &vault,
            "p1",
            "",
            "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: MemoryKind::Convention,
                layer: MemoryLayer::L2Semantic,
                status: MemoryStatus::Active,
                pinned: true,
origin: MemoryOrigin::CliHuman,
                title: "Pinned feat rule".to_string(),
                summary: "Rule summary on feature branch".to_string(),
                why_context: "Policy".to_string(),
                body: "Body".to_string(),
                search_aliases: "pinned feat rule".to_string(),
                paths: vec![],
                symbols: vec![],
                tags: vec![],
                importance: 5,
                confidence: 1.0,
                supersedes_id: None,
                scope_branch: Some("feat/alpha".to_string()),
            },
            &cfg,
        )
        .unwrap()
        .memory_id
    };
    let cf = op_record(
        &vault,
        "p1",
        "",
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Convention,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Conflict,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "Updated feat rule".to_string(),
            summary: "New rule summary".to_string(),
            why_context: "Conflict".to_string(),
            body: "New body".to_string(),
            search_aliases: "updated feat rule".to_string(),
            paths: vec![],
            symbols: vec![],
            tags: vec![],
            importance: 4,
            confidence: 0.9,
            supersedes_id: Some(pinned_id.clone()),
            scope_branch: Some("feat/alpha".to_string()),
        },
        &cfg,
    )
    .unwrap();
    // Non-admin Supersede on pinned fails with PinnedImmutable
    let p_err = op_resolve_conflict(
        &vault,
        "p1",
        "",
        "main",
        &cf.memory_id,
        ResolutionAction::Supersede,
        None,
        false,
        &cfg,
    )
    .unwrap_err();
    assert_eq!(p_err.code(), ErrorCode::PinnedImmutable);

    // Non-admin RelocateScope creates companion memory and preserves feat/alpha branch!
    let rel = op_resolve_conflict(
        &vault,
        "p1",
        "",
        "main",
        &cf.memory_id,
        ResolutionAction::RelocateScope,
        None,
        false,
        &cfg,
    )
    .unwrap();
    assert_eq!(rel["action"], "relocate_companion");
    let comp_id = rel["new_memory_id"].as_str().unwrap();
    let comp_mem = vault.get_memory(comp_id).unwrap().unwrap();
    assert_eq!(comp_mem.memory.scope_branch, "feat/alpha");
    assert!(!comp_mem.memory.pinned);
    assert!(comp_mem.memory.supersedes_id.is_none());
    // Original pinned memory remains active & pinned
    let orig_pinned = vault.get_memory(&pinned_id).unwrap().unwrap();
    assert!(orig_pinned.memory.pinned);
    assert_eq!(orig_pinned.memory.status, MemoryStatus::Active);

    // Human CLI keep_pin=true on DRIFT supersede preserves pin & branch
    let new_pin_res = {
        let _g = HumanPinGuard::acquire_for_test();
        op_resolve_conflict(
            &vault,
            "p1",
            "",
            "main",
            &format!("DRIFT-{pinned_id}"),
            ResolutionAction::Supersede,
            Some(&ag_mem_engine::ResolutionFields {
                title: Some("Pinned feat rule v2".to_string()),
                ..Default::default()
            }),
            true,
            &cfg,
        )
        .unwrap()
    };
    assert_eq!(new_pin_res["keep_pin"], true);
    let v2_id = new_pin_res["new_memory_id"].as_str().unwrap();
    let v2_mem = vault.get_memory(v2_id).unwrap().unwrap();
    assert!(v2_mem.memory.pinned);
    assert_eq!(v2_mem.memory.scope_branch, "feat/alpha");
}

#[test]
fn v7_ac17_ac19_ac20_prefix_filter_zero_fn_and_drift_unreadable_root() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config::default();
    let vault = VaultStore::open_rw(&dir.path().join("ac20.db")).unwrap();
    let now = now_ts();

    // AC-20: verify tags & why_context preserved on near-dup merge + DSG2 version guard (Vue 2 vs Vue 3)
    let v2 = op_record(
        &vault,
        "p1",
        "",
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "Use Vue 2 reactivity helper for nested objects".to_string(),
            summary: "Call Vue.set for new dynamic properties".to_string(),
            why_context: "Legacy reactivity".to_string(),
            body: String::new(),
            search_aliases: "vue2 reactivity vue.set".to_string(),
            paths: vec![],
            symbols: vec![],
            tags: vec!["frontend".to_string()],
            importance: 3,
            confidence: 0.9,
            supersedes_id: None,
            scope_branch: Some("*".to_string()),
        },
        &cfg,
    )
    .unwrap();
    let v3 = op_record(
        &vault,
        "p1",
        "",
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "Use Vue 3 reactivity helper for nested objects".to_string(),
            summary: "Proxy tracks new dynamic properties automatically".to_string(),
            why_context: "Vue 3 proxy".to_string(),
            body: String::new(),
            search_aliases: "vue3 reactivity proxy".to_string(),
            paths: vec![],
            symbols: vec![],
            tags: vec!["vue3".to_string()],
            importance: 3,
            confidence: 0.9,
            supersedes_id: None,
            scope_branch: Some("*".to_string()),
        },
        &cfg,
    )
    .unwrap();
    assert_eq!(v3.action, "created", "Vue 2 and Vue 3 MUST NOT merge");

    let m_dup = op_record(
        &vault,
        "p1",
        "",
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "Use Vue 2 reactivity helper for nested objects".to_string(),
            summary: "Always call Vue.set when adding new dynamic properties".to_string(),
            why_context: "Avoid silent UI staleness".to_string(),
            body: String::new(),
            search_aliases: "响应性更新".to_string(),
            paths: vec![],
            symbols: vec![],
            tags: vec!["reactivity".to_string()],
            importance: 4,
            confidence: 0.9,
            supersedes_id: None,
            scope_branch: Some("*".to_string()),
        },
        &cfg,
    )
    .unwrap();
    assert_eq!(m_dup.action, "merged_near_dup");
    assert_eq!(m_dup.memory_id, v2.memory_id);
    let merged_v2 = vault.get_memory(&v2.memory_id).unwrap().unwrap();
    assert!(merged_v2.memory.tags.contains(&"frontend".to_string()));
    assert!(merged_v2.memory.tags.contains(&"reactivity".to_string()));
    assert!(merged_v2.memory.why_context.contains("Legacy reactivity"));
    assert!(merged_v2.memory.why_context.contains("Avoid silent UI staleness"));

    // AC-20: Prefix Filtering zero false-negatives vs brute-force across 80 docs
    let pf_vault = VaultStore::open_rw(&dir.path().join("pf.db")).unwrap();
    let topics = ["sqlite", "postgres", "hikari", "redis", "kafka", "nginx", "tokio", "serde"];
    for i in 0..80usize {
        let t = topics[i % topics.len()];
        let title = if i >= 70 {
            // Deliberate duplicate pairs
            format!("{t} transaction lock timeout guide {}", i % 5)
        } else {
            format!("{t} module handler note {i} extra_{i}")
        };
        pf_vault
            .insert_memory(&ag_mem_store::NewMemoryInput {
                id: None,
                project_id: "pf".to_string(),
                scope: Scope::Project,
                scope_branch: "*".to_string(),
                kind: MemoryKind::Gotcha,
                layer: MemoryLayer::L2Semantic,
                status: MemoryStatus::Active,
                pinned: false,
origin: MemoryOrigin::McpAgent,
                title,
                summary: format!("summary for {t} topic {}", i % 10),
                why_context: String::new(),
                body: String::new(),
                search_aliases: String::new(),
                paths: vec![],
                symbols: vec![],
                tags: vec![],
                importance: 3,
                confidence: 0.9,
                supersedes_id: None,
                verified_binding: String::new(),
                now,
            })
            .unwrap();
    }
    let threshold = 0.55;
    let pf_rep = ag_mem_engine::audit_near_duplicates(&pf_vault, "pf", threshold).unwrap();
    assert_eq!(pf_rep.scanned_count, 80);
    assert!(!pf_rep.truncated);

    // Brute-force ground truth
    let mut bf_pairs: Vec<(String, String, f64)> = Vec::new();
    let mut stmt = pf_vault
        .conn()
        .prepare(
            "SELECT m.id, m.kind, m.layer, m.pinned, m.body, idx.dedup_sig_blob
             FROM memories m JOIN memory_search_index idx ON idx.doc_id = m.doc_id
             WHERE m.project_id = 'pf' AND m.status = 'active'",
        )
        .unwrap();
    let rows: Vec<_> = stmt
        .query_map([], |r| {
            let b: Vec<u8> = r.get(5)?;
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(4)?,
                ag_mem_text::decode_dedup_sig_blob(&b),
            ))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for i in 0..rows.len() {
        for j in (i + 1)..rows.len() {
            if let Some(ev) = ag_mem_engine::evaluate_pair_similarity(
                MemoryKind::Gotcha,
                MemoryLayer::L2Semantic,
                false,
                &rows[i].1,
                &rows[i].2,
                MemoryKind::Gotcha,
                MemoryLayer::L2Semantic,
                false,
                &rows[j].1,
                &rows[j].2,
                false,
                false,
                threshold,
                threshold,
            ) {
                bf_pairs.push((
                    rows[i].0.clone(),
                    rows[j].0.clone(),
                    ev.title_sim.max(ev.all_sim),
                ));
            }
        }
    }
    bf_pairs.sort_by(|a, b| b.2.total_cmp(&a.2));
    bf_pairs.truncate(30);
    let pf_set: std::collections::BTreeSet<(String, String)> = pf_rep
        .pairs
        .iter()
        .map(|p| {
            if p.id_a < p.id_b {
                (p.id_a.clone(), p.id_b.clone())
            } else {
                (p.id_b.clone(), p.id_a.clone())
            }
        })
        .collect();
    let bf_set: std::collections::BTreeSet<(String, String)> = bf_pairs
        .iter()
        .map(|(a, b, _)| {
            if a < b {
                (a.clone(), b.clone())
            } else {
                (b.clone(), a.clone())
            }
        })
        .collect();
    assert_eq!(pf_set, bf_set, "Prefix Filtering must have zero false negatives vs brute force!");

    // AC-19: unreadable root sets skipped_unreadable_root=true and does NOT heal drift
    let ws = dir.path().join("repo_drift");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("src/a.rs"), "pub fn alpha_sym() { let url = \"http://x\"; }\n").unwrap();
    let dv = VaultStore::open_rw(&dir.path().join("drift.db")).unwrap();
    let dm = op_record(
        &dv,
        "dp",
        ws.to_str().unwrap(),
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "Alpha symbol rule".to_string(),
            summary: "Uses alpha_sym".to_string(),
            why_context: String::new(),
            body: String::new(),
            search_aliases: "alpha_sym drift".to_string(),
            paths: vec!["src/a.rs".to_string()],
            symbols: vec!["alpha_sym".to_string()],
            tags: vec![],
            importance: 3,
            confidence: 0.9,
            supersedes_id: None,
            scope_branch: Some("*".to_string()),
        },
        &cfg,
    )
    .unwrap();
    // Mark as PathMissing manually, then sweep against missing root -> must NOT heal!
    dv.conn()
        .execute(
            "UPDATE memory_state SET drift_status = 'path_missing', drifted_since = 100 WHERE memory_id = ?1",
            [&dm.memory_id],
        )
        .unwrap();
    let sweep_missing = run_tier0_sweep(
        &dv,
        None,
        "dp",
        dir.path().join("does_not_exist").to_str().unwrap(),
        "main",
        &cfg,
        5000,
        false,
    )
    .unwrap();
    assert!(sweep_missing.skipped_unreadable_root);
    assert_eq!(sweep_missing.healed_drift, 0);
    assert_eq!(
        dv.get_memory(&dm.memory_id).unwrap().unwrap().state.drift_status,
        DriftStatus::PathMissing
    );

    // AC-17: browse_vault_without_query streams past 200 newer unrelated rows when path filter is set
    let bv = VaultStore::open_rw(&dir.path().join("browse.db")).unwrap();
    bv.conn().execute_batch("BEGIN IMMEDIATE;").unwrap();
    bv.insert_memory(&ag_mem_store::NewMemoryInput {
        id: Some("M-OLDTARGET".to_string()),
        project_id: "bp".to_string(),
        scope: Scope::Project,
        scope_branch: "*".to_string(),
        kind: MemoryKind::Gotcha,
        layer: MemoryLayer::L2Semantic,
        status: MemoryStatus::Active,
        pinned: false,
origin: MemoryOrigin::McpAgent,
        title: "Old target path memory".to_string(),
        summary: "Located in src/legacy/core.rs".to_string(),
        why_context: String::new(),
        body: String::new(),
        search_aliases: String::new(),
        paths: vec!["src/legacy/core.rs".to_string()],
        symbols: vec![],
        tags: vec![],
        importance: 1,
        confidence: 0.9,
        supersedes_id: None,
        verified_binding: String::new(),
        now: 1000,
    })
    .unwrap();
    for i in 0..220i64 {
        bv.insert_memory(&ag_mem_store::NewMemoryInput {
            id: None,
            project_id: "bp".to_string(),
            scope: Scope::Project,
            scope_branch: "*".to_string(),
            kind: MemoryKind::Gotcha,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: format!("Newer unrelated {i}"),
            summary: "Other path".to_string(),
            why_context: String::new(),
            body: String::new(),
            search_aliases: String::new(),
            paths: vec!["src/other/file.rs".to_string()],
            symbols: vec![],
            tags: vec![],
            importance: 5,
            confidence: 0.9,
            supersedes_id: None,
            verified_binding: String::new(),
            now: 2000 + i,
        })
        .unwrap();
    }
    bv.conn().execute_batch("COMMIT;").unwrap();
    let bhits = search_vault(
        &bv,
        "bp",
        &SearchOptions {
            query: String::new(),
            paths: vec!["src/legacy".to_string()],
            sort_by: "recent".to_string(),
            limit: 5,
            ..SearchOptions::default()
        },
        &cfg,
        None,
        now,
    )
    .unwrap();
    assert_eq!(bhits.len(), 1);
    assert_eq!(bhits[0].id, "M-OLDTARGET");
}

#[test]
fn v7_ac1_to_ac4_async_gc_fsm_unreadable_root_sweep_and_default_layer() {
    use ag_mem_engine::{run_gc_gate, AliasPatch, LowRiskMerge};
    use ag_mem_types::DataLayout;

    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ag_mem_store::ensure_data_layout(&layout).unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let ctx = ag_mem_store::resolve_workspace(repo.to_str().unwrap(), None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let proj = rt.upsert_project(&ctx, now_ts()).unwrap();
    let pv = VaultStore::open_rw(&layout.vaults_dir().join(&proj.vault_file)).unwrap();
    let mut cfg = Config::default();
    cfg.gc.watermark_count = 1;
    cfg.gc.dispatch_timeout_sec = 300;
    let now = now_ts();

    pv.append_wal_idempotent(
        Some("fsm-1"),
        &ctx.project_id,
        "conv-fsm",
        "*",
        "user_why",
        "pre_inv",
        &[],
        r#"{"why":"Investigate async GC dispatch state machine"}"#,
        false,
        false,
        now - 1000,
        14,
    )
    .unwrap();
    let (pend, old) = pv.pending_wal_stats(&ctx.project_id).unwrap();
    rt.update_project_pending_stats(&ctx.project_id, pend, old, now).unwrap();

    // 1. Spawn script immediately exits 0 printing conversationId on stdout
    let ok_script = dir.path().join("spawn_ok.sh");
    std::fs::write(
        &ok_script,
        "#!/bin/sh\necho '{\"response\":{\"newConversation\":{\"conversationId\":\"conv-async-123\"}}}'\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ok_script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let spawn_args = vec![ok_script.to_string_lossy().to_string()];
    let r1 = run_gc_gate(&layout, &cfg, &spawn_args).unwrap();
    assert_eq!(r1["status"], "dispatched");
    assert_eq!(r1["spawned"], true);
    assert_eq!(r1["conversation_id"], "conv-async-123");

    let gst = rt.get_gc_state(&ctx.project_id).unwrap();
    assert_eq!(gst.dispatch_state, "dispatched");
    assert_eq!(gst.dispatch_conv_id, "conv-async-123");
    assert_eq!(gst.fail_count, 0);

    // 2. Immediate second gc-gate call MUST NOT re-dispatch while in flight
    let r2 = run_gc_gate(&layout, &cfg, &spawn_args).unwrap();
    assert_eq!(r2["spawned"], false);
    assert_eq!(r2["status"], "already_dispatched");

    // 3. Simulate timeout with zero progress -> timeout_reclaimed + fail_count=1 + backoff
    let mut aged = rt.get_gc_state(&ctx.project_id).unwrap();
    aged.dispatched_at = now - 600;
    rt.save_gc_state(&aged).unwrap();
    let r3 = run_gc_gate(&layout, &cfg, &spawn_args).unwrap();
    assert_eq!(r3["settled_dispatches"], 1);
    let gst3 = rt.get_gc_state(&ctx.project_id).unwrap();
    assert_eq!(gst3.dispatch_state, "timeout_reclaimed");
    assert_eq!(gst3.fail_count, 1);
    assert!(gst3.next_retry_at > now);

    // 4. Backup v2 generated by gc-gate contains backup_meta.json and runtime.db
    assert!(r1["did_backup"].as_bool().unwrap_or(false));
    let bk_entries: Vec<_> = std::fs::read_dir(layout.backups_dir())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("auto-"))
        .collect();
    assert_eq!(bk_entries.len(), 1);
    assert!(bk_entries[0].path().join("backup_meta.json").exists());
    assert!(bk_entries[0].path().join("runtime.db").exists());

    // 5. Telemetry recorded spawn event
    let tel = ag_mem_store::TelemetryStore::open_ro(&layout.telemetry_db())
        .unwrap()
        .unwrap();
    let spawn_logs: i64 = tel
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM events WHERE component = 'gc_gate' AND action = 'spawn'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(spawn_logs >= 1);

    // 6. Unreadable root in tier0_sweep STILL runs Stage 1 mark_gc_complete & resets FSM to idle
    let unreg_pid = "p_unreadable_test";
    rt.conn()
        .execute(
            "INSERT INTO projects(project_id, slug, root_path, vault_file, created_at)
             VALUES (?1, 'unreg', '/nonexistent/unreadable/ag-mem-root-xyz', ?2, ?3)",
            rusqlite::params![unreg_pid, ctx.vault_file, now_ts()],
        )
        .unwrap();
    let mut st_unreg = rt.get_gc_state(unreg_pid).unwrap();
    st_unreg.dispatch_state = "dispatched".to_string();
    st_unreg.fail_count = 2;
    rt.save_gc_state(&st_unreg).unwrap();
    let sw = run_tier0_sweep(
        &pv,
        Some(&rt),
        unreg_pid,
        "/nonexistent/unreadable/ag-mem-root-xyz",
        "main",
        &cfg,
        5000,
        true,
    )
    .unwrap();
    assert!(sw.skipped_unreadable_root);
    let gst_done = rt.get_gc_state(unreg_pid).unwrap();
    assert_eq!(gst_done.dispatch_state, "idle");
    assert_eq!(gst_done.fail_count, 0);
    assert!(gst_done.last_gc_at > 0);

    // 7. CommitUpsertItem omitted layer defaults by kind + alias_patches updates FTS + low_risk_merges guards
    let batch = gc_prepare_batch(&pv, &ctx.project_id, &ctx.slug, &ctx.root_path, "flash", 200, &cfg).unwrap();
    let lid = batch.lease_id.expect("expected lease");
    let commit = gc_commit_batch(
        &pv,
        Some(&rt),
        &lid,
        &ctx.root_path,
        "main",
        &[
            CommitUpsertItem {
                kind: MemoryKind::Gotcha,
                layer: None,
                status: MemoryStatus::Active,
                title: "Default layer gotcha rule".to_string(),
                summary: "Should default to L2_SEMANTIC".to_string(),
                why_context: "Verify default layer derived from kind when omitted in commit payload".to_string(),
                body: String::new(), // triggers BODY_FALLBACK_FROM_WHY
                search_aliases: String::new(), // triggers AUTO_SEEDED_ALIASES
                paths: vec!["src/gc.rs".to_string()],
                symbols: vec![],
                tags: vec![],
                importance: 3,
                confidence: 0.9,
                supersedes_id: None,
                scope_branch: Some("*".to_string()),
            },
            CommitUpsertItem {
                kind: MemoryKind::Episode,
                layer: None,
                status: MemoryStatus::Active,
                title: "共修改 12 个文件".to_string(),
                summary: "Changelog dump should be suppressed".to_string(),
                why_context: "test".to_string(),
                body: String::new(),
                search_aliases: String::new(),
                paths: vec![],
                symbols: vec![],
                tags: vec![],
                importance: 2,
                confidence: 0.7,
                supersedes_id: None,
                scope_branch: Some("*".to_string()),
            },
        ],
        &[],
        &[],
        &[],
        &cfg,
    )
    .unwrap();
    assert_eq!(commit["suppressed_l1"], 1);
    let mid = commit["written_ids"][0].as_str().unwrap().to_string();
    let mem = pv.get_memory(&mid).unwrap().unwrap();
    assert_eq!(mem.memory.layer, MemoryLayer::L2Semantic);
    assert!(mem.memory.body.contains("Verify default layer"));
    assert!(!mem.memory.search_aliases.trim().is_empty());

    // Zero-escalation alias_patches updates FTS immediately
    pv.append_wal_idempotent(
        Some("fsm-2"),
        &ctx.project_id,
        "conv-fsm2",
        "*",
        "user_why",
        "pre_inv",
        &[],
        r#"{"why":"Alias patch test"}"#,
        false,
        false,
        now - 1000,
        14,
    )
    .unwrap();
    let b2 = gc_prepare_batch(&pv, &ctx.project_id, &ctx.slug, &ctx.root_path, "flash", 200, &cfg).unwrap();
    let l2 = b2.lease_id.expect("lease2");
    let c2 = gc_commit_batch(
        &pv,
        Some(&rt),
        &l2,
        &ctx.root_path,
        "main",
        &[],
        &[],
        &[AliasPatch {
            memory_id: mid.clone(),
            append_aliases: "zebra_magic_token 斑马别名".to_string(),
        }],
        &[LowRiskMerge {
            keep_id: mid.clone(),
            archive_id: mid.clone(),
            append_aliases: String::new(),
        }],
        &cfg,
    )
    .unwrap();
    assert_eq!(c2["patched_aliases"].as_array().unwrap().len(), 1);
    assert!(c2["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w.as_str().unwrap_or("").contains("LOW_RISK_MERGE_REJECTED_IDS")));
    let fts_hits = search_vault(
        &pv,
        &ctx.project_id,
        &SearchOptions {
            query: "zebra_magic_token".to_string(),
            limit: 5,
            ..SearchOptions::default()
        },
        &cfg,
        None,
        now,
    )
    .unwrap();
    assert!(fts_hits.iter().any(|h| h.id == mid), "patched alias must be immediately FTS-searchable");
}

#[test]
fn v7_ac6_ac21_pure_stopword_empty_envelope_autoprune_and_quiescence() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config::default();
    let pv = VaultStore::open_rw(&dir.path().join("env2.db")).unwrap();
    let now = now_ts();

    op_record(
        &pv,
        "p_env",
        "",
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
origin: MemoryOrigin::McpAgent,
            title: "SQLite lock handling".to_string(),
            summary: "Always configure busy_timeout".to_string(),
            why_context: "Avoid SQLITE_BUSY".to_string(),
            body: "Set PRAGMA busy_timeout = 3000;".to_string(),
            search_aliases: "sqlite 锁冲突 busy".to_string(),
            paths: vec!["src/db.rs".to_string()],
            symbols: vec![],
            tags: vec![],
            importance: 4,
            confidence: 0.9,
            supersedes_id: None,
            scope_branch: Some("*".to_string()),
        },
        &cfg,
    )
    .unwrap();

    // AC-6: Non-empty pure stopword query MUST return empty (NOT filter_browse!)
    for q in ["approved please", "批准", "lgtm"] {
        let hits = search_vault(
            &pv,
            "p_env",
            &SearchOptions {
                query: q.to_string(),
                limit: 5,
                ..SearchOptions::default()
            },
            &cfg,
            None,
            now,
        )
        .unwrap();
        assert!(hits.is_empty(), "pure stopword query {q:?} must return empty, got {hits:?}");
    }

    // AC-21a: Quiet trivial file_edit_only (>2h, <=2 files, <=3 edits) is auto-pruned without leasing
    pv.append_wal_idempotent(
        Some("triv-1"),
        "p_env",
        "conv-trivial",
        "*",
        "file_edit",
        "edit_file",
        &["src/a.rs".to_string()],
        r#"{"edit_summary":"minor typo"}"#,
        true,
        false,
        now - 10_800,
        14,
    )
    .unwrap();

    // AC-21b: Hot active session (no turn_stop, recent) skipped by quiescence guard
    pv.append_wal_idempotent(
        Some("hot-1"),
        "p_env",
        "conv-hot",
        "*",
        "user_why",
        "pre_inv",
        &[],
        r#"{"why":"Working on feature right now"}"#,
        false,
        false,
        now - 60,
        14,
    )
    .unwrap();
    let b_hot = gc_prepare_batch(&pv, "p_env", "env", "", "flash", 200, &cfg).unwrap();
    assert!(b_hot.lease_id.is_none(), "hot session must wait for quiescence window");
    assert_eq!(b_hot.auto_pruned_noise_events, 1, "trivial aged edit must be auto-pruned");

    // AC-21c: 100 file_edits + 3 narrative events collapse into 1 session with zero narrative loss
    for i in 0..3 {
        pv.append_wal_idempotent(
            Some(&format!("nar-{i}")),
            "p_env",
            "conv-big",
            "*",
            "plan_why",
            "exit_plan_mode",
            &[],
            &format!(r#"{{"why":"Narrative decision {i}"}}"#),
            false,
            false,
            now - 5000 + i,
            14,
        )
        .unwrap();
    }
    for i in 0..100 {
        pv.append_wal_idempotent(
            Some(&format!("ed-{i}")),
            "p_env",
            "conv-big",
            "*",
            "file_edit",
            "edit_file",
            &[format!("src/mod_{}.rs", i % 40)],
            r#"{"edit_summary":"update logic"}"#,
            true,
            false,
            now - 4900 + i,
            14,
        )
        .unwrap();
    }
    let b_big = gc_prepare_batch(&pv, "p_env", "env", "", "flash", 200, &cfg).unwrap();
    assert!(b_big.lease_id.is_some());
    assert_eq!(b_big.leased_event_count, 103);
    assert_eq!(b_big.sessions.len(), 1);
    assert_eq!(b_big.sessions[0].distill_mode, "full");
    assert_eq!(b_big.sessions[0].narrative.len(), 3);
    assert!(b_big.sessions[0].file_edits_summary.len() <= 30);
}
