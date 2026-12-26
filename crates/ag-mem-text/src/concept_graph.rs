use phf::phf_map;
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, Copy)]
pub struct ConceptEntry {
    pub expansions: &'static [&'static str],
    /// When non-empty, AT LEAST ONE context term must appear in the query tokens
    /// before this polysemous term is expanded (anti-polysemy gate).
    pub requires_context: &'static [&'static str],
}

#[derive(Debug, Clone, Default)]
pub struct ConceptExpansion {
    /// Expanded token -> weight multiplier (typically 0.55..0.75)
    pub expanded: BTreeMap<String, f64>,
}

const fn exact(expansions: &'static [&'static str]) -> ConceptEntry {
    ConceptEntry {
        expansions,
        requires_context: &[],
    }
}

const fn gated(
    expansions: &'static [&'static str],
    requires_context: &'static [&'static str],
) -> ConceptEntry {
    ConceptEntry {
        expansions,
        requires_context,
    }
}

/// Compile-time `phf` disambiguated engineering concept graph (~210 entries).
/// Zero heap initialization, O(1) lookup, anti-polysemy context gating for ambiguous English words.
static CONCEPT_GRAPH: phf::Map<&'static str, ConceptEntry> = phf_map! {
    // === 1. Memory / OOM / Leaks / GC ===
    "oom" => exact(&["内存溢出", "outofmemory", "heap", "memory", "堆内存"]),
    "内存溢出" => exact(&["oom", "outofmemory", "heap", "memory", "堆内存"]),
    "内存泄漏" => exact(&["leak", "memory", "oom", "heap", "内存泄露"]),
    "内存泄露" => exact(&["leak", "memory", "oom", "heap", "内存泄漏"]),
    "leak" => exact(&["内存泄漏", "内存泄露", "句柄泄漏", "memory", "fd"]),
    "句柄泄漏" => exact(&["fd", "leak", "descriptor", "file", "emfile"]),
    "emfile" => exact(&["句柄泄漏", "fd", "ulimit", "descriptor", "open"]),
    "栈溢出" => exact(&["stackoverflow", "recursion", "stack"]),
    "stackoverflow" => exact(&["栈溢出", "recursion", "stack"]),
    "垃圾回收" => exact(&["gc", "jvm", "stw", "pause", "heap"]),
    "gc" => exact(&["垃圾回收", "jvm", "prune", "distill", "蒸馏"]),
    "heap" => gated(&["堆内存", "oom", "jvm", "memory"], &["oom", "jvm", "java", "memory", "gc", "leak", "size", "xmx", "overflow", "内存", "溢出"]),
    "stack" => gated(&["栈溢出", "trace", "backtrace"], &["overflow", "trace", "panic", "crash", "recursion", "溢出", "堆栈", "报错"]),

    // === 2. Concurrency / Locks / Deadlock / Blocking ===
    "deadlock" => exact(&["死锁", "mutex", "lock", "阻塞", "卡死"]),
    "死锁" => exact(&["deadlock", "mutex", "lock", "阻塞", "卡死", "u_锁"]),
    "mutex" => exact(&["互斥锁", "lock", "deadlock", "并发", "u_锁"]),
    "互斥锁" => exact(&["mutex", "lock", "deadlock", "并发", "u_锁"]),
    "读写锁" => exact(&["rwlock", "lock", "concurrency", "u_锁"]),
    "rwlock" => exact(&["读写锁", "lock", "concurrency", "u_锁"]),
    "乐观锁" => exact(&["cas", "version", "optimistic", "lock", "u_锁"]),
    "悲观锁" => exact(&["pessimistic", "select", "for_update", "lock", "u_锁"]),
    "分布式锁" => exact(&["redlock", "redis", "etcd", "lease", "lock", "u_锁"]),
    "锁竞争" => exact(&["contention", "lock", "busy", "mutex", "u_锁"]),
    "锁冲突" => exact(&["contention", "lock", "busy", "sqlite", "u_锁"]),
    "竞态" => exact(&["race", "concurrency", "atomic", "mutex", "竞态条件"]),
    "竞态条件" => exact(&["race", "concurrency", "atomic", "mutex", "竞态"]),
    "线程安全" => exact(&["threadsafe", "concurrency", "mutex", "atomic", "sync"]),
    "阻塞" => exact(&["block", "hang", "deadlock", "timeout", "卡死"]),
    "卡死" => exact(&["hang", "deadlock", "block", "timeout", "假死", "阻塞"]),
    "假死" => exact(&["hang", "deadlock", "block", "timeout", "卡死"]),
    "block" => gated(&["阻塞", "deadlock", "hang", "卡死", "mutex"], &["thread", "io", "stdin", "socket", "mutex", "lock", "hook", "async", "sync", "sql", "db", "线程", "卡死", "死锁"]),
    "hang" => gated(&["卡死", "阻塞", "deadlock", "timeout", "stdin"], &["hook", "stdin", "tty", "process", "thread", "build", "test", "cli", "mcp", "卡死", "超时"]),
    "race" => gated(&["竞态", "竞态条件", "concurrency", "atomic", "mutex"], &["condition", "thread", "concurrent", "concurrency", "lock", "write", "file", "db", "并发", "冲突"]),
    "lock" => gated(&["u_锁", "mutex", "deadlock", "busy", "lease"], &["sqlite", "db", "file", "thread", "mutex", "deadlock", "busy", "table", "row", "redis", "lease", "cargo", "pnpm", "死锁", "数据库", "并发"]),
    "u_锁" => exact(&["lock", "mutex", "deadlock", "死锁", "锁冲突", "分布式锁"]),

    // === 3. SQLite / Database / Transactions / Indexing ===
    "sqlite" => exact(&["sqlite3", "rusqlite", "wal", "fts5", "busy", "数据库"]),
    "sqlite3" => exact(&["sqlite", "rusqlite", "wal", "fts5", "数据库"]),
    "rusqlite" => exact(&["sqlite", "sqlite3", "wal", "fts5", "interrupt"]),
    "fts5" => exact(&["全文检索", "全文索引", "tokenizer", "bm25", "sqlite"]),
    "全文检索" => exact(&["fts5", "全文索引", "bm25", "tokenizer", "search"]),
    "全文索引" => exact(&["fts5", "全文检索", "bm25", "tokenizer", "index"]),
    "sqlite_busy" => exact(&["busy_timeout", "wal", "lock", "锁冲突", "sqlite"]),
    "busy_timeout" => exact(&["sqlite_busy", "wal", "lock", "锁冲突", "sqlite"]),
    "wal" => exact(&["sqlite", "checkpoint", "journal", "蒸馏", "staging"]),
    "连接池" => exact(&["pool", "hikari", "connection", "exhausted", "timeout"]),
    "hikari" => exact(&["连接池", "pool", "jdbc", "mysql", "postgres", "timeout"]),
    "pool" => gated(&["连接池", "线程池", "hikari", "exhausted", "connection"], &["db", "database", "sql", "jdbc", "hikari", "mysql", "postgres", "redis", "http", "thread", "worker", "connection", "连接", "线程", "数据库"]),
    "慢查询" => exact(&["slow", "query", "index", "explain", "执行计划", "sql"]),
    "执行计划" => exact(&["explain", "query", "index", "慢查询", "sql"]),
    "事务" => exact(&["transaction", "rollback", "commit", "isolation", "acid"]),
    "transaction" => exact(&["事务", "rollback", "commit", "isolation", "sql"]),
    "事务隔离" => exact(&["isolation", "dirty", "phantom", "mvcc", "事务"]),
    "外键" => exact(&["foreign_keys", "fk", "cascade", "constraint", "sqlite"]),
    "触发器" => exact(&["trigger", "sqlite", "recursive_triggers", "trusted_schema"]),
    "trigger" => gated(&["触发器", "sqlite", "recursive_triggers", "pin"], &["sqlite", "sql", "db", "table", "pin", "fts", "fts5", "schema", "数据库"]),
    "drop" => gated(&["删表", "ddl", "truncate", "trigger", "drop_trigger"], &["table", "trigger", "database", "column", "index", "sql", "ddl", "sqlite", "mysql", "postgres", "stash", "packet", "数据库", "触发器"]),
    "数据库" => exact(&["db", "sqlite", "mysql", "postgres", "sql", "schema"]),
    "分库" => exact(&["sharding", "shard", "分表", "分片", "mysql"]),
    "分表" => exact(&["sharding", "shard", "分库", "分片", "mysql"]),
    "主从延迟" => exact(&["replication", "lag", "replica", "slave", "mysql"]),
    "迁移" => exact(&["migrate", "migration", "schema", "ddl", "flyway"]),
    "migration" => exact(&["迁移", "schema", "ddl", "flyway", "alembic"]),
    "回滚" => exact(&["rollback", "revert", "restore", "backup", "transaction"]),
    "rollback" => exact(&["回滚", "revert", "restore", "backup", "transaction"]),
    "index" => gated(&["索引", "fts5", "bm25", "reindex"], &["db", "sql", "sqlite", "mysql", "postgres", "fts", "fts5", "search", "query", "slow", "table", "数据库", "查询"]),
    "table" => gated(&["表锁", "schema", "sql", "strict", "fts5"], &["sql", "sqlite", "mysql", "postgres", "db", "drop", "alter", "lock", "strict", "virtual", "数据库"]),
    "schema" => exact(&["ddl", "migration", "strict", "trusted_schema", "table", "数据库"]),

    // === 4. Network / HTTP / Proxy / TLS / CORS / Timeout ===
    "超时" => exact(&["timeout", "deadline", "slow", "hang", "retry"]),
    "timeout" => exact(&["超时", "deadline", "slow", "hang", "retry", "504"]),
    "跨域" => exact(&["cors", "origin", "preflight", "header", "option"]),
    "cors" => exact(&["跨域", "origin", "preflight", "header", "option"]),
    "代理" => exact(&["proxy", "http_proxy", "https_proxy", "nginx", "gateway", "反向代理"]),
    "反向代理" => exact(&["proxy", "nginx", "gateway", "upstream", "代理"]),
    "proxy" => exact(&["代理", "反向代理", "http_proxy", "https_proxy", "nginx", "403"]),
    "证书" => exact(&["tls", "ssl", "x509", "cert", "pem", "自签名", "证书过期"]),
    "自签名" => exact(&["cert", "tls", "ssl", "ca", "x509", "证书"]),
    "证书过期" => exact(&["cert", "expired", "tls", "ssl", "x509", "证书"]),
    "tls" => exact(&["ssl", "https", "cert", "x509", "证书", "handshake"]),
    "ssl" => exact(&["tls", "https", "cert", "x509", "证书", "handshake"]),
    "端口占用" => exact(&["eaddrinuse", "port", "bind", "lsof", "listen"]),
    "eaddrinuse" => exact(&["端口占用", "port", "bind", "lsof", "listen"]),
    "连接拒绝" => exact(&["econnrefused", "refused", "socket", "port", "tcp"]),
    "econnrefused" => exact(&["连接拒绝", "refused", "socket", "port", "tcp"]),
    "连接重置" => exact(&["econnreset", "reset", "tcp", "keepalive", "socket"]),
    "econnreset" => exact(&["连接重置", "reset", "tcp", "keepalive", "socket"]),
    "port" => gated(&["端口", "端口占用", "eaddrinuse", "listen", "bind"], &["bind", "listen", "occupied", "use", "open", "tcp", "udp", "http", "localhost", "8080", "3000", "占用", "冲突"]),
    "限流" => exact(&["ratelimit", "throttle", "429", "quota", "bucket"]),
    "429" => exact(&["限流", "ratelimit", "throttle", "quota", "backoff"]),
    "502" => exact(&["bad_gateway", "upstream", "nginx", "proxy", "网关"]),
    "503" => exact(&["unavailable", "overload", "circuit", "熔断", "降级"]),
    "504" => exact(&["gateway_timeout", "timeout", "upstream", "超时"]),
    "403" => exact(&["forbidden", "permission", "authz", "registry", "权限不足", "拒绝"]),
    "401" => exact(&["unauthorized", "authn", "jwt", "token", "鉴权", "认证"]),
    "熔断" => exact(&["circuit", "breaker", "fallback", "降级", "503"]),
    "降级" => exact(&["fallback", "degrade", "circuit", "熔断"]),
    "重试" => exact(&["retry", "backoff", "idempotent", "重试风暴"]),
    "重试风暴" => exact(&["retry", "storm", "backoff", "jitter", "限流"]),
    "retry" => exact(&["重试", "backoff", "idempotent", "重试风暴"]),
    "幂等" => exact(&["idempotent", "idempotency", "dedup", "重复消费", "retry"]),
    "幂等性" => exact(&["idempotent", "idempotency", "dedup", "重复消费", "retry"]),
    "idempotent" => exact(&["幂等", "幂等性", "idempotency", "dedup", "retry"]),
    "idempotency" => exact(&["幂等", "幂等性", "idempotent", "wal_idempotency", "dedup"]),

    // === 5. Caching & Messaging ===
    "缓存" => exact(&["cache", "redis", "ttl", "lru", "evict", "缓存穿透", "缓存击穿", "缓存雪崩"]),
    "缓存穿透" => exact(&["penetration", "bloom", "cache", "redis", "null"]),
    "缓存击穿" => exact(&["breakdown", "hotspot", "mutex", "cache", "redis"]),
    "缓存雪崩" => exact(&["avalanche", "ttl", "jitter", "cache", "redis"]),
    "redis" => exact(&["缓存", "cache", "分布式锁", "ttl", "pipeline", "redlock"]),
    "重复消费" => exact(&["duplicate", "idempotent", "幂等", "kafka", "rabbitmq", "offset"]),
    "消息队列" => exact(&["mq", "kafka", "rabbitmq", "queue", "consumer", "producer"]),
    "kafka" => exact(&["消息队列", "topic", "partition", "consumer", "offset", "堆积"]),
    "堆积" => exact(&["backlog", "lag", "queue", "kafka", "backpressure", "积压"]),
    "积压" => exact(&["backlog", "lag", "queue", "kafka", "backpressure", "堆积"]),
    "背压" => exact(&["backpressure", "bounded", "channel", "queue", "throttle"]),
    "cache" => gated(&["缓存", "redis", "ttl", "invalidate", "stale"], &["redis", "hit", "miss", "ttl", "stale", "invalidate", "build", "cargo", "npm", "pnpm", "maven", "缓存", "过期"]),
    "queue" => gated(&["队列", "消息队列", "backlog", "worker", "channel"], &["message", "job", "task", "worker", "mq", "kafka", "rabbitmq", "full", "backlog", "消息", "堆积"]),

    // === 6. Security / Auth / Secrets / Sandbox / Permissions ===
    "脱敏" => exact(&["redact", "scrub", "secret", "mask", "pii"]),
    "redact" => exact(&["脱敏", "scrub", "secret", "gitleaks", "mask"]),
    "scrub" => exact(&["脱敏", "redact", "secret", "sanitize"]),
    "gitleaks" => exact(&["secret", "redact", "脱敏", "密钥", "credential", "scan"]),
    "密钥" => exact(&["secret", "key", "token", "credential", "redact", "脱敏"]),
    "令牌" => exact(&["token", "jwt", "bearer", "pat", "oauth"]),
    "凭证" => exact(&["credential", "secret", "token", "auth", "密钥"]),
    "鉴权" => exact(&["auth", "authn", "authz", "jwt", "oauth", "rbac", "401", "403"]),
    "认证" => exact(&["authn", "auth", "login", "jwt", "oauth", "401", "鉴权"]),
    "授权" => exact(&["authz", "permission", "rbac", "acl", "403", "鉴权"]),
    "越权" => exact(&["idor", "authz", "privilege", "escalation", "permission", "403"]),
    "idor" => exact(&["越权", "authz", "privilege", "escalation", "permission", "403"]),
    "xss" => exact(&["跨站脚本", "escape", "sanitize", "csp", "html"]),
    "跨站脚本" => exact(&["xss", "escape", "sanitize", "csp", "html"]),
    "外连" => exact(&["external", "outbound", "network", "egress", "proxy"]),
    "终端" => exact(&["pty", "tty", "stdin", "terminal", "shell"]),
    "渗透" => exact(&["pentest", "security", "fortify", "vuln", "scan"]),
    "等保" => exact(&["pentest", "compliance", "security", "audit", "fortify"]),
    "权限不足" => exact(&["eperm", "eacces", "403", "permission", "chmod", "sandbox"]),
    "eperm" => exact(&["权限不足", "eacces", "permission", "sandbox", "macos", "trash"]),
    "eacces" => exact(&["权限不足", "eperm", "permission", "chmod", "sandbox"]),
    "沙箱" => exact(&["sandbox", "eperm", "policy", "permission", "read_only_paths"]),
    "sandbox" => exact(&["沙箱", "eperm", "policy", "permission", "sidecar"]),
    "提示词注入" => exact(&["prompt_injection", "untrusted", "data_only", "escape", "trust"]),
    "redos" => exact(&["backtracking", "regex", "linear", "regexset", "正则"]),
    "symlink" => exact(&["符号链接", "软链接", "o_nofollow", "nofollow", "traversal"]),
    "符号链接" => exact(&["symlink", "软链接", "o_nofollow", "nofollow", "realpath"]),
    "软链接" => exact(&["symlink", "符号链接", "o_nofollow", "nofollow"]),
    "key" => gated(&["密钥", "token", "secret", "ssh", "pem", "primary_key"], &["api", "secret", "private", "public", "ssh", "pem", "rsa", "aws", "jwt", "primary", "foreign", "encrypt", "signing", "密钥", "外键"]),

    // === 7. Java / Spring / Maven / Gradle ===
    "npe" => exact(&["nullpointerexception", "空指针", "null", "optional", "java"]),
    "空指针" => exact(&["npe", "nullpointerexception", "null", "optional", "nil"]),
    "jdk" => exact(&["java", "zulu", "jvm", "use_jdk", "java_home", "javac"]),
    "java" => exact(&["jdk", "zulu", "jvm", "use_jdk", "java_home", "javac"]),
    "node" => exact(&["use_node", "nvm", "npm", "pnpm", "nodejs"]),
    "use_node" => exact(&["node", "nvm", "npm", "pnpm", "nodejs"]),
    "nvm" => exact(&["node", "use_node", "npm", "pnpm", "nodejs"]),
    "java_home" => exact(&["jdk", "zulu", "use_jdk", "java", "maven", "gradle"]),
    "spring" => exact(&["springboot", "jakarta", "javax", "bean", "autowired", "transactional"]),
    "jakarta" => exact(&["javax", "springboot", "boot3", "jdk17", "migration"]),
    "javax" => exact(&["jakarta", "springboot", "boot2", "jdk8"]),
    "mybatis" => exact(&["mapper", "sql", "xml", "jdbc", "spring"]),
    "maven" => exact(&["mvn", "pom", "surefire", "checkstyle", "spotbugs", "java"]),
    "gradle" => exact(&["gradlew", "build_gradle", "jvm", "java"]),

    // === 8. Vue / JS / TS / Node / Frontend ===
    "vue" => exact(&["vue2", "vue3", "vite", "webpack", "vue_tsc", "pinia", "vuex"]),
    "vite" => exact(&["vue", "rollup", "hmr", "esm", "frontend", "打包"]),
    "webpack" => exact(&["vue", "loader", "bundle", "chunk", "frontend", "打包"]),
    "pnpm" => exact(&["npm", "yarn", "node", "lockfile", "ignored_builds", "依赖"]),
    "vue_tsc" => exact(&["tsc", "typescript", "typecheck", "vue", "lint"]),
    "乱码" => exact(&["encoding", "utf8", "gbk", "charset", "bom", "unicode"]),
    "截断" => exact(&["truncate", "clip", "utf8", "max_chars", "boundary"]),

    // === 9. Rust / Cargo / Native Binary ===
    "cargo" => exact(&["rust", "rustc", "clippy", "crate", "workspace", "编译"]),
    "clippy" => exact(&["lint", "warning", "rust", "cargo", "fmt"]),
    "编译" => exact(&["compile", "build", "cargo", "rustc", "javac", "构建"]),
    "构建" => exact(&["build", "compile", "cargo", "maven", "gradle", "vite", "打包"]),
    "构建失败" => exact(&["build", "fail", "compile", "error", "编译", "报错"]),
    "打包" => exact(&["bundle", "package", "build", "release", "strip", "binary"]),
    "冷启动" => exact(&["cold_start", "startup", "latency", "binary", "hook"]),

    // === 10. Git / VCS / Branches ===
    "分支" => exact(&["branch", "scope_branch", "merge", "git", "rebase"]),
    "变基" => exact(&["rebase", "git", "conflict", "history"]),
    "暂存" => exact(&["stash", "stage", "staging", "git", "wal"]),
    "合并冲突" => exact(&["conflict", "merge", "git", "rebase"]),
    "push" => gated(&["推送", "git", "remote", "force"], &["git", "branch", "remote", "origin", "force", "tag", "docker", "分支", "远程"]),
    "pull" => gated(&["拉取", "git", "fetch", "merge", "rebase"], &["git", "branch", "remote", "origin", "request", "pr", "docker", "image", "分支"]),
    "reset" => gated(&["重置", "git", "rollback", "clean", "hard"], &["git", "hard", "soft", "branch", "head", "db", "data", "tcp", "connection", "数据库", "连接"]),
    "clean" => gated(&["清理", "prune", "gc", "reset"], &["git", "build", "target", "dist", "cache", "db", "slate", "构建", "清理"]),
    "head" => gated(&["git", "commit", "branch", "detached"], &["git", "commit", "detached", "branch", "rev", "ref", "http", "request"]),
    "stage" => gated(&["暂存", "staging", "wal", "git"], &["git", "commit", "wal", "episode", "deploy", "build", "pipeline"]),

    // === 11. ag-memory Domain Concepts ===
    "漂移" => exact(&["drift", "path_missing", "symbol_missing", "file_modified", "stale_drift"]),
    "代码漂移" => exact(&["drift", "path_missing", "symbol_missing", "tier0_sweep"]),
    "drift" => gated(&["漂移", "代码漂移", "path_missing", "symbol_missing", "tier0_sweep"], &["memory", "code", "file", "path", "symbol", "sweep", "audit", "alert", "warn", "stale", "记忆", "代码"]),
    "蒸馏" => exact(&["distill", "gc_ops", "prepare_batch", "commit_batch", "wal", "gc"]),
    "distill" => exact(&["蒸馏", "gc_ops", "prepare_batch", "commit_batch", "wal"]),
    "归档" => exact(&["archive", "retire", "obsolete", "status"]),
    "固定" => exact(&["pin", "pinned", "immutable", "review_pins", "钉住"]),
    "钉住" => exact(&["pin", "pinned", "immutable", "review_pins", "固定"]),
    "pin" => gated(&["固定", "钉住", "pinned", "immutable", "review_pins", "propose_pin"], &["memory", "immutable", "trigger", "cli", "tty", "propose", "review", "human", "guard", "version", "记忆", "固定"]),
    "租约" => exact(&["lease", "coord_leases", "gc_leases", "renew_lease", "ttl", "抢占"]),
    "续约" => exact(&["renew", "renew_lease", "lease", "ttl", "heartbeat"]),
    "lease" => gated(&["租约", "gc_leases", "coord_leases", "renew_lease", "ttl", "pid"], &["gc", "batch", "wal", "coord", "lock", "pid", "expire", "renew", "release", "distill", "蒸馏", "租约"]),
    "召回" => exact(&["recall", "search", "fts5", "bm25", "rerank", "检索"]),
    "检索" => exact(&["search", "recall", "fts5", "bm25", "query", "召回"]),
    "去重" => exact(&["dedup", "duplicate", "jaccard", "merge", "近似去重"]),
    "近似去重" => exact(&["dedup", "jaccard", "dedup_sig_blob", "merge", "去重"]),
    "钩子" => exact(&["hook", "session_start", "pre_invocation", "post_tool_use", "stop"]),
    "hook" => gated(&["钩子", "session_start", "pre_invocation", "post_tool_use", "stop"], &["session", "pre", "post", "stop", "stdin", "tool", "git", "plugin", "json", "latency", "memory", "钩子"]),
    "同义词" => exact(&["synonym", "synonyms", "search_aliases", "alias", "expansion"]),
    "审计" => exact(&["audit", "inspect", "doctor", "health", "conflict", "drift"]),
    "热加载" => exact(&["hot_reload", "arcswap", "synonyms", "mtime", "inode"]),
    "热更新" => exact(&["hot_reload", "hmr", "arcswap", "synonyms", "vite"]),

    // Duplicate check: remove stale `flush` stopword "why", fix `frame` -> `u_帧`, etc.
    "僵尸进程" => exact(&["zombie", "orphan", "pid", "reap", "waitpid", "proc_pidinfo"]),
    "子进程" => exact(&["subprocess", "child", "spawn", "pid", "exec", "pipe"]),
    "进程" => exact(&["process", "pid", "signal", "sigterm", "proc_pidinfo", "kill"]),
    "管道" => exact(&["pipe", "stdin", "stdout", "eof", "sigpipe", "self_pipe"]),
    "pipe" => gated(&["管道", "stdin", "stdout", "self_pipe", "sigpipe", "eof"], &["stdin", "stdout", "fd", "poll", "signal", "shell", "cmd", "broken", "eof", "mcp", "hook", "信号", "管道"]),
    "poll" => gated(&["轮询", "nonblocking", "stdin", "timeout", "self_pipe"], &["stdin", "fd", "pipe", "signal", "timeout", "mcp", "hook", "io", "nonblocking", "socket"]),
    "flush" => gated(&["刷新", "user_why", "wal", "buffer", "stdout"], &["wal", "user_why", "buffer", "stdout", "log", "disk", "cache", "sync", "checkpoint"]),
    "drain" => gated(&["排空", "shutdown", "graceful", "worker", "mcp"], &["shutdown", "graceful", "mcp", "worker", "thread", "queue", "channel", "sigterm", "exit", "优雅"]),
    "kill" => gated(&["终止", "sigterm", "sigkill", "pid", "process"], &["process", "pid", "worker", "daemon", "task", "signal", "sigterm", "sigkill", "oom", "进程"]),
    "fork" => gated(&["子进程", "spawn", "process", "pid"], &["process", "pid", "exec", "child", "repo", "git", "进程"]),
    "dump" => gated(&["转储", "heap", "thread", "core", "crash", "export"], &["heap", "thread", "core", "jvm", "memory", "sql", "db", "crash", "内存"]),
    "patch" => gated(&["补丁", "update", "mutate", "diff"], &["update", "mutate", "memory", "git", "diff", "append_aliases", "append_body", "hotfix"]),
    "watch" => gated(&["监听", "mtime", "inode", "hot_reload", "fs"], &["file", "fs", "config", "synonyms", "reload", "vite", "webpack", "dev"]),
    "bind" => gated(&["绑定", "port", "eaddrinuse", "socket", "verified_binding"], &["port", "socket", "address", "host", "ip", "drift", "sha", "file", "端口"]),
    "mount" => gated(&["挂载", "volume", "docker", "fs", "path"], &["volume", "docker", "container", "fs", "disk", "path", "vue", "component"]),
    "link" => gated(&["链接", "symlink", "ld", "linker", "binary"], &["sym", "symlink", "soft", "hard", "static", "dynamic", "cargo", "rust", "ld", "binary"]),
    "trace" => gated(&["链路", "追踪", "backtrace", "stack", "log"], &["stack", "back", "span", "log", "debug", "error", "panic", "request", "分布式"]),
    "frame" => gated(&["u_帧", "framing", "content_length", "ndjson", "lsp", "mcp"], &["lsp", "mcp", "ndjson", "content_length", "jsonrpc", "stdio", "stack", "packet"]),
    "page" => gated(&["分页", "sqlite", "mmap", "pagination", "memory"], &["size", "sqlite", "fault", "memory", "cache", "pagination", "limit", "offset"]),
    "slot" => gated(&["槽位", "staging", "build", "budget"], &["build", "staging", "recall", "card", "reserve", "pool", "worker"]),
    "shard" => gated(&["分片", "分库", "分表", "partition", "hash"], &["db", "sql", "mysql", "redis", "kafka", "cluster", "hash", "split", "分库"]),
    "batch" => gated(&["批处理", "prepare_batch", "commit_batch", "gc", "bulk"], &["gc", "wal", "distill", "prepare", "commit", "insert", "sql", "write", "蒸馏"]),
    "stream" => gated(&["流式", "sse", "chunk", "stdin", "transcript"], &["http", "sse", "grpc", "json", "jsonl", "stdin", "file", "transcript", "buffer"]),
    "view" => gated(&["视图", "sqlite", "trusted_schema", "sql"], &["sql", "sqlite", "db", "schema", "trigger", "materialized"]),
    "plan" => gated(&["执行计划", "explain", "plan_mode", "exit_plan_mode"], &["query", "sql", "explain", "index", "mode", "exit_plan_mode", "design"]),
    "scan" => gated(&["全表扫描", "secret", "gitleaks", "entropy", "index"], &["table", "full", "index", "sql", "secret", "gitleaks", "entropy", "security", "regex"]),
    "join" => gated(&["关联查询", "sql", "thread", "shutdown"], &["sql", "table", "query", "left", "inner", "thread", "worker", "shutdown"]),

    // === 13. Common Chinese Colloquial Symptoms -> Technical Terms ===
    "报错" => exact(&["error", "exception", "fail", "panic", "crash"]),
    "崩溃" => exact(&["crash", "panic", "abort", "segfault", "oom"]),
    "挂起" => exact(&["hang", "block", "deadlock", "stall", "卡死"]),
    "卡顿" => exact(&["slow", "latency", "lag", "gc", "stw", "延迟"]),
    "延迟" => exact(&["latency", "lag", "slow", "timeout", "p99"]),
    "丢包" => exact(&["packet_loss", "timeout", "network", "udp", "tcp"]),
    "乱序" => exact(&["out_of_order", "ordering", "sequence", "race", "kafka"]),
    "丢失" => exact(&["loss", "missing", "crash", "persistence", "fsync", "wal"]),
    "损坏" => exact(&["corrupt", "corruption", "integrity", "sqlite", "checksum"]),
    "污染" => exact(&["pollute", "poison", "leak", "cross_project", "isolation"]),
    "依赖冲突" => exact(&["dependency", "version", "conflict", "lockfile", "maven", "pnpm"]),
    "版本冲突" => exact(&["version", "conflict", "semver", "dependency", "compatibility"]),
    "下载失败" => exact(&["registry", "403", "proxy", "timeout", "network", "mirror"]),
    "私有源" => exact(&["registry", "npmrc", "mirror", "403", "proxy"]),
    "镜像源" => exact(&["mirror", "registry", "proxy", "docker", "cargo"]),
    "环境变量" => exact(&["env", "dotenv", "path", "java_home", "config"]),
    "路径" => gated(&["path", "rel_path", "realpath", "workspace", "cwd"], &["rel_path", "realpath", "symlink", "traversal", "drift", "path_missing", "漂移", "软链接", "符号链接", "绝对路径", "相对路径"]),
    "相对路径" => exact(&["rel_path", "path", "workspace", "root_path"]),
    "目录" => gated(&["dir", "directory", "folder", "path", "chmod"], &["chmod", "permission", "eperm", "eacces", "symlink", "trash", "backup", "data_dir", "权限", "备份", "软链接"]),
    "磁盘满" => exact(&["enospc", "disk", "quota", "journal_size_limit", "wal"]),
    "enospc" => exact(&["磁盘满", "disk", "space", "wal", "backup"]),
    "断连" => exact(&["disconnect", "eof", "reset", "keepalive", "reconnect"]),
    "心跳" => exact(&["heartbeat", "keepalive", "health", "lease", "liveness"]),
    "单测" => exact(&["test", "unittest", "pytest", "junit", "cargo_test"]),
    "集成测试" => exact(&["integration", "test", "e2e", "regression"]),
    "回归" => exact(&["regression", "test", "verify", "benchmark"]),
    "根因" => exact(&["root_cause", "gotcha", "bug", "fix", "排查"]),
    "踩坑" => exact(&["gotcha", "pitfall", "bug", "workaround", "坑点"]),
    "坑点" => exact(&["gotcha", "pitfall", "bug", "踩坑"]),
    "规范" => exact(&["convention", "rule", "redline", "style", "lint"]),
    "约定" => exact(&["convention", "contract", "rule", "规范"]),
    "决策" => exact(&["decision", "architecture", "adr", "tradeoff"]),
    "架构" => exact(&["architecture", "design", "topology", "decision"]),
    "手册" => exact(&["runbook", "playbook", "ops", "guide"]),
    "备份" => exact(&["backup", "snapshot", "restore", "rollback"]),
    "恢复" => exact(&["restore", "recovery", "rollback", "backup"]),
    "清理" => exact(&["prune", "gc_prune", "clean", "vacuum", "retention"]),
    "冲突" => exact(&["conflict", "resolve_conflict", "supersede", "merge"]),
    "只读" => exact(&["readonly", "read_only", "immutable", "ro"]),
    "不可变" => exact(&["immutable", "pinned", "readonly", "trigger"]),
    "并发" => exact(&["concurrency", "parallel", "mutex", "lock", "race", "thread"]),
    "异步" => exact(&["async", "nonblocking", "background", "worker"]),
    "同步" => exact(&["sync", "blocking", "consistent", "manifest"]),
    "配置" => gated(&["config", "toml", "json", "setting", "env"], &["toml", "json", "yaml", "env", "config_toml", "validate", "schema", "synonyms", "sidecar", "mcp", "plugin", "钩子", "插件", "同义词"]),
    "日志" => exact(&["log", "telemetry", "audit", "trace"]),
    "指标" => exact(&["metric", "stats", "telemetry", "p95", "p99"]),
    "告警" => exact(&["alert", "warn", "drift_alert", "drift_warn"]),
    "校验" => exact(&["verify", "validate", "checksum", "sha256", "manifest"]),
    "签名" => exact(&["sign", "signature", "hmac", "jwt", "sha256"]),
    "加密" => exact(&["encrypt", "cipher", "aes", "tls", "kms"]),
    "序列化" => exact(&["serialize", "serde", "json", "protobuf", "encode"]),
    "反序列化" => exact(&["deserialize", "serde", "parse", "decode", "json"]),
    "容器" => exact(&["docker", "container", "pod", "k8s", "image"]),
    "部署" => exact(&["deploy", "release", "rollout", "ci", "cd"]),
    "升级" => exact(&["upgrade", "migration", "version", "bump"]),
    "兼容性" => exact(&["compatibility", "compat", "breaking", "semver", "schema"]),
    "接口" => exact(&["api", "endpoint", "contract", "interface", "mcp"]),
    "协议" => exact(&["protocol", "jsonrpc", "http", "grpc", "lsp", "mcp"]),
    "路由" => exact(&["route", "router", "gateway", "nginx", "proxy"]),
    "网关" => exact(&["gateway", "proxy", "nginx", "envoy", "502"]),
    "负载均衡" => exact(&["lb", "loadbalancer", "upstream", "nginx", "envoy"]),
    "工具链" => exact(&["toolchain", "jdk", "node", "cargo", "uv", "global"]),
    "插件" => exact(&["plugin", "hook", "mcp", "manifest", "install"]),
    "离线" => exact(&["offline", "local", "zero_network", "bundled"]),
    "本地" => exact(&["local", "host", "macos", "native", "offline"]),
    "编码" => exact(&["encoding", "utf8", "nfkc", "charset", "base64"]),
    "反射" => exact(&["reflection", "proxy", "dynamic", "java", "spring"]),
    "瓶颈" => exact(&["bottleneck", "perf", "latency", "cpu", "io"]),
    "剖析" => exact(&["profile", "flamegraph", "perf", "benchmark"]),
    "火焰图" => exact(&["flamegraph", "profile", "cpu", "perf"]),
};

/// Expand query tokens using the compile-time disambiguated concept graph,
/// returning expansions grouped by source query slot so same-concept-slot scoring
/// never double-counts multiple expansions from one query word.
pub fn expand_concepts_by_slot(query_tokens: &[String]) -> BTreeMap<String, Vec<(String, f64)>> {
    let token_set: HashSet<&str> = query_tokens.iter().map(String::as_str).collect();
    let mut by_slot: BTreeMap<String, Vec<(String, f64)>> = BTreeMap::new();

    for tok in query_tokens {
        let Some(entry) = CONCEPT_GRAPH.get(tok.as_str()) else {
            continue;
        };
        if !entry.requires_context.is_empty() {
            let ctx_matched = entry
                .requires_context
                .iter()
                .any(|ctx| token_set.contains(*ctx));
            if !ctx_matched {
                continue;
            }
        }
        let weight = if entry.requires_context.is_empty() {
            0.45
        } else {
            0.40
        };
        let mut exps = Vec::new();
        for &exp in entry.expansions {
            if !token_set.contains(exp) {
                exps.push((exp.to_string(), weight));
            }
        }
        if !exps.is_empty() {
            by_slot.insert(tok.clone(), exps);
        }
    }

    by_slot
}

/// Expand query tokens using the compile-time disambiguated concept graph.
/// Enforces `requires_context` anti-polysemy gating so ambiguous words like `block`/`pool`/`drop`
/// never pollute unrelated queries.
pub fn expand_concepts(query_tokens: &[String]) -> ConceptExpansion {
    let mut expanded: BTreeMap<String, f64> = BTreeMap::new();
    for exps in expand_concepts_by_slot(query_tokens).into_values() {
        for (exp, weight) in exps {
            let slot = expanded.entry(exp).or_insert(0.0);
            if weight > *slot {
                *slot = weight;
            }
        }
    }
    ConceptExpansion { expanded }
}

pub fn concept_graph_len() -> usize {
    CONCEPT_GRAPH.len()
}

#[doc(hidden)]
pub fn all_concept_entries() -> Vec<(&'static str, ConceptEntry)> {
    CONCEPT_GRAPH.entries().map(|(&k, &v)| (k, v)).collect()
}
