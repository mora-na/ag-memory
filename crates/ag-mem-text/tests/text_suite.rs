use ag_mem_text::{
    classify_command, contains_secret, detect_secrets, expand_concepts, lemmatize_en,
    might_contain_secret_fast, redact_secrets, tier1_rule_count, tokenize_query, tokenize_text,
    SynonymsStore,
};
use std::time::Instant;

#[test]
fn cjk_segmentation_protects_words_and_preserves_single_char_nouns() {
    // Must NOT destructively split 什么 / 怎么 / 目的 on particles
    let toks_mudi = tokenize_text("这个设计的目的是避免死锁", true, &[]);
    assert!(
        toks_mudi.contains_key("目的"),
        "expected 目的 intact, got {toks_mudi:?}"
    );
    assert!(
        toks_mudi.contains_key("死锁"),
        "expected 死锁, got {toks_mudi:?}"
    );
    assert!(
        !toks_mudi.contains_key("u_目"),
        "must not split 目的 into u_目"
    );

    // Multi-char words must NOT explode into single-char unigrams
    let toks_db = tokenize_text("数据库配置错误", true, &[]);
    assert!(
        toks_db.contains_key("数据库"),
        "expected 数据库, got {toks_db:?}"
    );
    assert!(
        !toks_db.contains_key("u_数"),
        "unigram explosion detected: {toks_db:?}"
    );
    assert!(
        !toks_db.contains_key("u_据"),
        "unigram explosion detected: {toks_db:?}"
    );
    assert!(
        !toks_db.contains_key("u_库"),
        "unigram explosion detected: {toks_db:?}"
    );

    // Isolated single-char engineering term preserved as u_锁
    let toks_lock = tokenize_text("SQLite row 锁 冲突", true, &[]);
    assert!(
        toks_lock.contains_key("u_锁"),
        "expected u_锁 preserved, got {toks_lock:?}"
    );

    // Empty tokens on colloquial ack phrases
    assert!(tokenize_query("继续", &[]).is_empty());
    assert!(tokenize_query("ok", &[]).is_empty());
    assert!(tokenize_query("好的，请继续", &[]).is_empty());
}

#[test]
fn version_unification_and_conservative_lemmatizer() {
    let t1 = tokenize_query("upgrade to v2.1.0", &[]);
    let t2 = tokenize_query("upgrade to 2.1.0", &[]);
    assert!(t1.contains(&"v_2_1_0".to_string()), "got {t1:?}");
    assert!(t2.contains(&"v_2_1_0".to_string()), "got {t2:?}");
    assert_eq!(t1, t2);

    // Conservative lemmatizer MUST protect technical terms
    for protected in [
        "redis", "macos", "status", "https", "tls", "alias", "postgres", "cors", "nginx",
    ] {
        assert_eq!(
            lemmatize_en(protected),
            protected,
            "corrupted protected term {protected}"
        );
    }
    assert_eq!(lemmatize_en("aliases"), "alias");
    assert_eq!(lemmatize_en("retries"), "retry");
    assert_eq!(lemmatize_en("deadlocks"), "deadlock");
    assert_eq!(lemmatize_en("statuses"), "status");
}

#[test]
fn concept_graph_anti_polysemy_gate() {
    // Ambiguous terms WITHOUT engineering context must NOT expand!
    let block_alone = expand_concepts(&["block".to_string()]);
    assert!(
        block_alone.expanded.is_empty(),
        "block alone leaked: {:?}",
        block_alone.expanded
    );

    let swim_pool = expand_concepts(&["swimming".to_string(), "pool".to_string()]);
    assert!(
        swim_pool.expanded.is_empty(),
        "swimming pool leaked: {:?}",
        swim_pool.expanded
    );

    let rain_drop = expand_concepts(&["rain".to_string(), "drop".to_string()]);
    assert!(
        rain_drop.expanded.is_empty(),
        "rain drop leaked: {:?}",
        rain_drop.expanded
    );

    // Ambiguous terms WITH engineering context MUST expand!
    let thread_block = expand_concepts(&["thread".to_string(), "block".to_string()]);
    assert!(
        thread_block.expanded.contains_key("死锁") || thread_block.expanded.contains_key("阻塞")
    );

    let db_pool = expand_concepts(&["db".to_string(), "pool".to_string()]);
    assert!(db_pool.expanded.contains_key("连接池"));

    let sql_drop = expand_concepts(&["sql".to_string(), "drop".to_string(), "table".to_string()]);
    assert!(sql_drop.expanded.contains_key("ddl") || sql_drop.expanded.contains_key("删表"));
}

#[test]
fn synonyms_toml_hot_reloads_via_arcswap() {
    let dir = tempfile::tempdir().unwrap();
    let syn_path = dir.path().join("synonyms.toml");
    std::fs::write(
        &syn_path,
        r#"
[global]
canary = ["灰度", "金丝雀"]

[projects.myrepo]
sidecar = ["守护进程", "伴生进程"]
"#,
    )
    .unwrap();

    let store = SynonymsStore::new(&syn_path);
    let exp1 = store.expand(&["灰度".to_string()], Some("myrepo"));
    assert!(exp1.contains("canary"), "got {exp1:?}");
    let exp_proj = store.expand(&["伴生进程".to_string()], Some("myrepo"));
    assert!(exp_proj.contains("sidecar"), "got {exp_proj:?}");

    // Modify file (change len & mtime) and verify zero-reindex hot reload
    std::thread::sleep(std::time::Duration::from_millis(15));
    std::fs::write(
        &syn_path,
        r#"
[global]
canary = ["灰度", "金丝雀", "蓝绿"]

[projects.myrepo]
sidecar = ["守护进程", "伴生进程", "watchdog"]
"#,
    )
    .unwrap();

    let exp2 = store.expand(&["watchdog".to_string()], Some("myrepo"));
    assert!(exp2.contains("sidecar"), "hot reload failed: {exp2:?}");
}

#[test]
fn security_engine_no_false_positives_and_linear_time() {
    // Must NOT false-positive on normal engineering prose (fixing _BEARER_RE)
    let benign = [
        "Use Basic authentication for internal staging health check",
        "Token verification happens in AuthMiddleware before routing",
        "Bearer token header format is documented in RFC 6750",
        "git commit sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "request_id=550e8400-e29b-41d4-a716-446655440000",
        "password=PLACEHOLDER_CHANGEME",
    ];
    for txt in benign {
        assert!(
            !contains_secret(txt),
            "false positive on benign text: {txt}"
        );
    }

    // Must catch real Tier-1 & Tier-2 secrets
    let secrets = [
        "AKIAIOSFODNN7EXAMPLE",
        concat!("ghp_", "1234567890abcdefghij", "klmnopqrstuvwxyz1234"),
        concat!("sk-proj-", "abcdefghijklmnopqrst", "uvwxyz1234567890"),
        concat!(
            "Authorization: Bearer ",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0.",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        ),
        concat!("postgres://", "admin:S3cr3tP@ssw0rd99", "@db.internal:5432/app"),
        concat!("-----BEGIN ", "OPENSSH PRIVATE KEY-----"),
        concat!("api_secret = ", "\"aB9$kL2mN8pQ4rS7tU1vW5xY3zZ6qW\""),
    ];
    for sec in secrets {
        assert!(contains_secret(sec), "missed secret: {sec}");
        let (red, flag) = redact_secrets(sec, 0);
        assert!(flag);
        assert!(red.contains("[REDACTED_SECRET]"), "not redacted: {red}");
    }

    // Regression: placeholder followed by a real secret of the SAME generic_* rule MUST be caught!
    let mixed = "password=PLACEHOLDER_VALUE\npassword=MyRealProdSecret99!";
    assert!(
        contains_secret(mixed),
        "placeholder before real secret bypassed detect_secrets!"
    );
    let (red_mixed, flag_mixed) = redact_secrets(mixed, 0);
    assert!(flag_mixed);
    assert!(red_mixed.contains("PLACEHOLDER_VALUE"));
    assert!(!red_mixed.contains("MyRealProdSecret99!"));

    // Zero-ReDoS guarantee on 120KB adversarial input
    let evil = format!("Authorization: Bearer {}", "aA1".repeat(40_000));
    let t0 = Instant::now();
    let _ = redact_secrets(&evil, 0);
    assert!(
        t0.elapsed().as_millis() < 100,
        "ReDoS regression: took {:?}",
        t0.elapsed()
    );
}

#[test]
fn security_prefilter_zero_false_negatives_across_all_45_rules_and_tier2() {
    // 1. Fast-path MUST skip regex engine on benign short/CJK/prose hook inputs
    for fast_skip in [
        "",
        "short",
        "继续",
        "数据库锁冲突怎么解决",
        "SQLite busy timeout rule",
        "Use Basic authentication",
        "排查 SQLite WAL 死锁问题",
    ] {
        assert!(
            !might_contain_secret_fast(fast_skip),
            "expected prefilter fast-skip on benign text: {fast_skip:?}"
        );
        assert!(!contains_secret(fast_skip));
    }

    // 2. Exhaustive zero-false-negative verification across ALL 45 Tier-1 rules
    let all_45_tier1_vectors: &[(&str, &str)] = &[
        ("aws_access_key", "AKIAIOSFODNN7EXAMPLE"),
        (
            "aws_secret_kv",
            "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        ),
        (
            "github_pat_classic",
            concat!("ghp_", "1234567890abcdef", "ghijklmnopqrstuvwxyz"),
        ),
        ("github_pat_fine", concat!("github_pat_", "1234567890abcdef", "ghijkl")),
        ("gitlab_pat", concat!("glpat-", "1234567890abcdef", "ghij")),
        ("gitlab_runner", concat!("glrt-", "1234567890abcdef", "ghij")),
        ("openai_key", concat!("sk-", "1234567890abcdef", "ghijklmn")),
        ("anthropic_key", concat!("sk-ant-", "1234567890abcdef", "ghijklmn")),
        (
            "google_api_key",
            concat!("AIzaSy", "A1234567890abcdef", "ghijklmnopqrstuv"),
        ),
        ("slack_token", concat!("xoxb-", "1234567890abcdef", "gh")),
        ("slack_app_token", concat!("xapp-1-", "1234567890abcdef", "ghij")),
        (
            "slack_webhook",
            concat!(
                "https://hooks.slack.com/services/",
                "T12345678/B12345678/",
                "1234567890abcdefghij"
            ),
        ),
        ("stripe_live_key", concat!("sk_live_", "1234567890abcdef", "ghij")),
        ("stripe_webhook", concat!("whsec_", "1234567890abcdef", "ghijklmn")),
        (
            "twilio_key",
            concat!("SK", "0123456789abcdef", "0123456789abcdef"),
        ),
        (
            "sendgrid_key",
            concat!("SG.", "0123456789abcdef.", "0123456789abcdefghijklmn"),
        ),
        (
            "mailgun_key",
            concat!("key-", "0123456789abcdef", "0123456789abcdef"),
        ),
        ("npm_token", concat!("npm_", "1234567890abcdef", "ghijklmnopqrst")),
        (
            "pypi_token",
            concat!("pypi-AgEI", "1234567890abcdef", "ghijklmnopqrst"),
        ),
        ("huggingface_token", concat!("hf_", "1234567890abcdef", "ghijklmn")),
        (
            "supabase_token",
            "sbp_0123456789abcdef0123456789abcdef",
        ),
        ("vault_token", "hvs.1234567890abcdefghij"),
        (
            "linear_api_key",
            "lin_api_1234567890abcdefghijklmnopqrstuv",
        ),
        (
            "telegram_bot_token",
            "12345678:AA1234567890abcdefghijklmnopqrst",
        ),
        (
            "discord_webhook",
            "https://discord.com/api/webhooks/1234567890123456/1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN",
        ),
        (
            "private_key_pem",
            concat!("-----BEGIN ", "PRIVATE KEY-----"),
        ),
        (
            "jwt_token",
            concat!("eyJ0123456789.", "eyJ0123456789.", "0123456789"),
        ),
        ("db_uri_creds", "amqp://a:123456@"),
        ("http_basic_url_creds", "http://a:12345678@h"),
        (
            "auth_bearer_header",
            "authorization: bearer 0123456789abcdef",
        ),
        (
            "auth_basic_header",
            "authorization: basic 0123456789abcdef",
        ),
        ("bearer_raw_token", "Bearer eyJ0123456789abcdef"),
        ("generic_password_kv", "passwd=12345678"),
        ("generic_secret_kv", "app_secret=0123456789ab"),
        ("generic_api_key_kv", "apikey=0123456789abcdef"),
        (
            "azure_storage_key",
            "AccountKey=0123456789abcdefghijklmnopqrstuvwxyzABCDEFGH",
        ),
        (
            "azure_sas_sig",
            "?sig=0123456789abcdefghijklmnopqrstuv",
        ),
        (
            "datadog_api_key",
            "dd_api_key=0123456789abcdef0123456789abcdef",
        ),
        (
            "cloudflare_api_token",
            "cf_api_token=0123456789abcdefghijklmnopqrstuv",
        ),
        (
            "sentry_dsn",
            "https://0123456789abcdef0123456789abcdef@o1.sentry.io/42",
        ),
        (
            "docker_auth_b64",
            "\"auth\":\"0123456789abcdefghijklmn\"",
        ),
        (
            "heroku_api_key",
            "heroku_api_key=01234567-89ab-cdef-0123-456789abcdef",
        ),
        (
            "digitalocean_pat",
            concat!(
                "dop_v1_",
                "0123456789abcdef",
                "0123456789abcdef",
                "0123456789abcdef",
                "0123456789abcdef"
            ),
        ),
        (
            "shopify_token",
            concat!("shpat_", "0123456789abcdef", "0123456789abcdef"),
        ),
        (
            "age_secret_key",
            concat!(
                "AGE-SECRET-KEY-",
                "1QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L",
                "QPZRY9X8GF2TVDW0S3JN54KHCE"
            ),
        ),
    ];
    assert_eq!(
        all_45_tier1_vectors.len(),
        tier1_rule_count(),
        "every Tier-1 rule in TIER1_RULES must have a zero-false-negative prefilter vector"
    );
    for (rule_name, sample) in all_45_tier1_vectors {
        assert!(
            might_contain_secret_fast(sample),
            "prefilter FALSE NEGATIVE for rule {rule_name}: {sample}"
        );
        let findings = detect_secrets(sample);
        assert!(
            findings.iter().any(|f| f.rule == *rule_name && f.tier == 1),
            "detect_secrets missed rule {rule_name} on {sample}; got {findings:?}"
        );
        let (red, was_red) = redact_secrets(sample, 0);
        assert!(was_red, "redact_secrets failed for rule {rule_name}");
        assert!(
            red.contains("[REDACTED_SECRET]"),
            "missing redaction marker for rule {rule_name}: {red}"
        );
    }

    // 3. Non-ASCII password boundary (`generic_password_kv`) + Tier-2 high-entropy secret
    let cjk_pw = "passwd=密码测试九八七六";
    assert!(might_contain_secret_fast(cjk_pw));
    assert!(contains_secret(cjk_pw));

    let tier2 = "my_custom_credential_val = Z9xK2mP7qR4vT8wB1nL5sY";
    assert!(might_contain_secret_fast(tier2));
    let t2_findings = detect_secrets(tier2);
    assert!(
        t2_findings.iter().any(|f| f.tier == 2),
        "expected tier-2 finding, got {t2_findings:?}"
    );
    let (red2, flag2) = redact_secrets(tier2, 0);
    assert!(flag2 && red2.contains("[REDACTED_SECRET]"));
}

#[test]
fn native_command_classifier_quote_pipe_rtk_aware() {
    // Pure read-only commands -> None
    assert_eq!(classify_command("ls -la | rg foo | head -n 20"), None);
    assert_eq!(classify_command("rtk git status && git diff --stat"), None);
    assert_eq!(classify_command("echo 'cargo test && git push'"), None);
    assert_eq!(classify_command("rustc --version"), None);
    assert_eq!(classify_command("cat foo.txt 2>/dev/null"), None);

    // Mutating / build / test / redirected commands -> Some
    assert_eq!(
        classify_command("rtk cargo test --workspace").map(|c| c.category),
        Some("test".to_string())
    );
    assert_eq!(
        classify_command("rtk bypass pnpm install").map(|c| c.category),
        Some("pkg_install".to_string())
    );
    assert_eq!(
        classify_command("echo hello > out.txt").map(|c| c.category),
        Some("file_op".to_string())
    );
    assert_eq!(
        classify_command("git status && git commit -m 'fix'").map(|c| c.category),
        Some("git_write".to_string())
    );
    // Regression: git global flags (-C / --no-pager) and cargo +toolchain overrides
    assert_eq!(
        classify_command("git -C /tmp/repo commit -m 'fix'").map(|c| c.category),
        Some("git_write".to_string())
    );
    assert_eq!(
        classify_command("git --no-pager -c user.name=a push origin main").map(|c| c.category),
        Some("git_write".to_string())
    );
    assert_eq!(classify_command("git -C /tmp/repo status --short"), None);
    assert_eq!(
        classify_command("cargo +nightly test --workspace").map(|c| c.category),
        Some("test".to_string())
    );
}

#[test]
fn tokenizer_short_alnum_cjk_and_no_solo_noise() {
    let toks = tokenize_text("L1 L2 L3 S3 v5 P0 P1 k8s x509 utf8 jdk17", true, &[]);
    for expected in ["l1", "l2", "l3", "s3", "v5", "p0", "p1", "k8s", "x509", "utf8", "jdk17", "jdk", "17"] {
        assert!(toks.contains_key(expected), "missing {expected} in {toks:?}");
    }
    for noise in ["0", "1", "2", "3", "5", "8", "9"] {
        assert!(!toks.contains_key(noise), "single-digit noise {noise} leaked into {toks:?}");
    }

    let ctx_toks = tokenize_text("上下文 中文 提示词注入 高可用 构建失败", true, &[]);
    for expected in ["上下文", "中文", "提示词注入", "高可用", "构建失败"] {
        assert!(ctx_toks.contains_key(expected), "missing {expected} in {ctx_toks:?}");
    }
    assert!(!ctx_toks.contains_key("u_文"), "morpheme split leaked u_文: {ctx_toks:?}");

    let bug_toks = tokenize_text("这是一个bug", false, &[]);
    assert!(!bug_toks.contains_key("u_是"), "solo stop noise u_是 leaked: {bug_toks:?}");
    assert!(bug_toks.contains_key("bug"), "expected bug in {bug_toks:?}");

    // Balanced bilingual query ranking must never starve CJK behind 150 ASCII tokens
    let mut mixed = String::new();
    for i in 0..150 {
        mixed.push_str(&format!("field_{i} "));
    }
    mixed.push_str("数据库 死锁 上下文");
    let ranked = ag_mem_text::tokenize_query_ranked(&mixed, &[], 40);
    assert!(ranked.len() <= 40);
    assert!(ranked.contains(&"数据库".to_string()), "CJK starved: {ranked:?}");
    assert!(ranked.contains(&"死锁".to_string()), "CJK starved: {ranked:?}");
    assert!(ranked.contains(&"上下文".to_string()), "CJK starved: {ranked:?}");

    // Irregular verbs
    assert_eq!(lemmatize_en("frozen"), "freeze");
    assert_eq!(lemmatize_en("stuck"), "stick");
}

#[test]
fn security_bidi_zw_and_tier2_4_2() {
    assert!((ag_mem_text::TIER2_ENTROPY_THRESHOLD - 4.2).abs() < f64::EPSILON);

    let zw_ghp = "g\u{200b}hp_1234567890abcdefghijklmnopqrstuvwxyz1234";
    assert!(contains_secret(zw_ghp), "zero-width char bypassed Tier-1 rule!");
    let (red, flag) = redact_secrets(zw_ghp, 0);
    assert!(flag && red.contains("[REDACTED_SECRET]"));

    let bidi_aws = "AKIA\u{202e}IOSFODNN7EXAMPLE";
    assert!(contains_secret(bidi_aws), "bidi override bypassed Tier-1 rule!");

    let card = ag_mem_text::escape_card_field("hello\u{202e}world\u{200b}!", 100);
    assert_eq!(card, "helloworld!");
}

#[test]
fn synonyms_bidirectional_dnf_and_parse_error_visibility() {
    let dir = tempfile::tempdir().unwrap();
    let syn_path = dir.path().join("synonyms.toml");
    std::fs::write(
        &syn_path,
        r#"
[global]
zero-downtime = ["零停机", "无损发布"]
starlight = ["星环网关"]
"#,
    )
    .unwrap();
    let store = SynonymsStore::new(&syn_path);
    assert!(store.last_error().is_none());

    // Hyphenated English -> DNF has both compound and split words
    let zd = ag_mem_text::compile_synonym_atom("zero-downtime").unwrap();
    assert!(zd.clauses.iter().any(|c| c == &vec!["zero_downtime".to_string()]), "got {zd:?}");
    assert!(zd.clauses.iter().any(|c| c == &vec!["zero".to_string(), "downtime".to_string()]), "got {zd:?}");

    // Unlisted multi-char CJK phrase -> exact primary clause matching indexer output
    let sl = store.expand_slots("starlight", &["starlight".to_string()], None);
    let clauses = sl.by_slot.get("starlight").expect("starlight slot missing");
    let expected_cjk = tokenize_text("星环网关", true, &[]).into_keys().collect::<Vec<_>>();
    assert!(
        clauses.iter().any(|cl| {
            let mut a = cl.clone();
            a.sort();
            let mut b = expected_cjk.clone();
            b.sort();
            a == b
        }),
        "expected DNF clause matching indexer tokens {expected_cjk:?}, got {clauses:?}"
    );

    // Parse error keeps old snapshot AND surfaces error
    std::thread::sleep(std::time::Duration::from_millis(15));
    std::fs::write(&syn_path, "[global\nbroken = [").unwrap();
    let err = store.last_error();
    assert!(err.is_some(), "parse error MUST be surfaced!");
    let still_ok = store.expand_slots("starlight", &["starlight".to_string()], None);
    assert!(still_ok.by_slot.contains_key("starlight"), "previous valid snapshot must be retained on parse error");
}

#[test]
fn concept_graph_and_zh_lexicon_strict_invariants() {
    use ag_mem_text::concept_graph::all_concept_entries;

    let mut bad_keys = Vec::new();
    let mut bad_exps = Vec::new();
    let mut bad_ctx = Vec::new();

    for (key, entry) in all_concept_entries() {
        let ktoks = tokenize_query(key, &[]);
        if !ktoks.iter().any(|t| t == key) {
            bad_keys.push((key, ktoks));
        }
        for &exp in entry.expansions {
            let etoks = tokenize_text(exp, true, &[]);
            let ok = etoks.contains_key(exp)
                || (exp.starts_with("u_") && exp.chars().count() == 3);
            if !ok {
                bad_exps.push((key, exp, etoks.into_keys().collect::<Vec<_>>()));
            }
        }
        for &ctx in entry.requires_context {
            let ctoks = tokenize_query(ctx, &[]);
            if !ctoks.iter().any(|t| t == ctx) {
                bad_ctx.push((key, ctx, ctoks));
            }
        }
    }

    assert!(
        bad_keys.is_empty() && bad_exps.is_empty() && bad_ctx.is_empty(),
        "CONCEPT_GRAPH desynced from tokenizer!\n  bad_keys({}): {:?}\n  bad_exps({}): {:?}\n  bad_ctx({}): {:?}",
        bad_keys.len(),
        bad_keys,
        bad_exps.len(),
        bad_exps,
        bad_ctx.len(),
        bad_ctx
    );
}

#[test]
fn lemmatizer_idempotent_and_symmetric_engineering_corpus() {
    let pairs = [
        ("string", "strings"),
        ("binding", "bindings"),
        ("setting", "settings"),
        ("ranking", "rankings"),
        ("finding", "findings"),
        ("warning", "warnings"),
        ("mapping", "mappings"),
        ("tracing", "tracings"),
        ("logging", "loggings"),
        ("pooling", "poolings"),
        ("locking", "lockings"),
        ("routing", "routings"),
        ("framing", "framings"),
        ("staging", "stagings"),
        ("polling", "pollings"),
        ("padding", "paddings"),
        ("index", "indexes"),
        ("alias", "aliases"),
        ("status", "statuses"),
        ("retry", "retries"),
        ("query", "queries"),
        ("proxy", "proxies"),
        ("entry", "entries"),
        ("memory", "memories"),
        ("policy", "policies"),
        ("binary", "binaries"),
        ("library", "libraries"),
        ("thread", "threads"),
        ("worker", "workers"),
        ("socket", "sockets"),
        ("bucket", "buckets"),
        ("buffer", "buffers"),
        ("stream", "streams"),
        ("signal", "signals"),
        ("plugin", "plugins"),
        ("record", "records"),
        ("backup", "backups"),
        ("symbol", "symbols"),
        ("secret", "secrets"),
        ("header", "headers"),
        ("cookie", "cookies"),
        ("column", "columns"),
        ("schema", "schemas"),
        ("commit", "commits"),
        ("branch", "branches"),
        ("patch", "patches"),
        ("batch", "batches"),
        ("cache", "caches"),
        ("crash", "crashes"),
        ("merge", "merges"),
        ("lease", "leases"),
        ("scope", "scopes"),
        ("frame", "frames"),
        ("table", "tables"),
        ("crate", "crates"),
        ("token", "tokens"),
        ("error", "errors"),
        ("event", "events"),
    ];
    for (sg, pl) in pairs {
        let l_sg = lemmatize_en(sg);
        let l_pl = lemmatize_en(pl);
        assert_eq!(l_sg, l_pl, "asymmetric lemma for {sg} ({l_sg}) vs {pl} ({l_pl})");
        assert_eq!(lemmatize_en(&l_sg), l_sg, "non-idempotent lemma for {sg} -> {l_sg}");
        assert_eq!(lemmatize_en(&l_pl), l_pl, "non-idempotent lemma for {pl} -> {l_pl}");
    }
    assert_eq!(lemmatize_en("string"), "string");
    assert_eq!(lemmatize_en("strings"), "string");

    // 500+ word property test: idempotence across diverse engineering vocabulary + regular plural/verb symmetry
    let regular_nouns: &[&str] = &[
        "adapter", "agent", "alert", "anchor", "annotation", "argument", "artifact", "assertion",
        "asset", "attempt", "attribute", "audit", "backend", "barrier", "baseline", "beacon",
        "benchmark", "binder", "block", "bookmark", "broker", "builder", "bundle", "callback",
        "caller", "candidate", "capsule", "catalog", "channel", "checkpoint", "checker", "chunk",
        "cipher", "circuit", "claim", "cleanup", "client", "cluster", "collector", "command",
        "comment", "compiler", "component", "concept", "condition", "config", "connection",
        "connector", "console", "constant", "constraint", "consumer", "container", "context",
        "contract", "controller", "converter", "counter", "cursor", "daemon", "dashboard",
        "dataset", "deadline", "decoder", "default", "delegate", "descriptor", "detector",
        "device", "diagram", "digest", "directive", "dispatcher", "document", "domain", "driver",
        "endpoint", "engine", "envelope", "epoch", "evaluator", "exception", "executor", "exporter",
        "extension", "factor", "failure", "fallback", "feature", "field", "filter", "fixture",
        "flag", "folder", "formatter", "fragment", "frontend", "function", "gateway", "generator",
        "guard", "handler", "hash", "healthcheck", "helper", "hook", "host", "identifier",
        "importer", "indicator", "injector", "input", "inspector", "instance", "interceptor",
        "interface", "interval", "invariant", "invocation", "issuer", "item", "iterator", "journal",
        "kernel", "key", "label", "launcher", "layer", "layout", "leader", "ledger", "lexer",
        "limit", "limiter", "link", "linker", "listener", "loader", "locale", "lock", "logger",
        "lookup", "loop", "macro", "manifest", "mapper", "marker", "matcher", "member", "merger",
        "message", "gauge", "middleware", "migration", "mirror", "mock", "model", "module",
        "monitor", "mutex", "namespace", "node", "normalizer", "notice", "notification", "object",
        "offset", "operation", "operator", "option", "origin", "outcome", "output", "owner",
        "package", "packet", "page", "param", "parameter", "parser", "partition", "path",
        "pattern", "payload", "peer", "permission", "pipeline", "placeholder", "plan", "planner",
        "pointer", "pool", "port", "prefix", "preview", "probe", "procedure", "processor",
        "producer", "profile", "project", "promise", "prompt", "property", "proposal", "protocol",
        "provider", "queue", "quota", "reader", "receiver", "reducer", "reference", "region",
        "registry", "relation", "release", "replica", "report", "reporter", "request", "resolver",
        "resource", "response", "restart", "result", "retriever", "revision", "router", "rule",
        "runner", "runtime", "sandbox", "scanner", "scheduler", "script", "section", "segment",
        "selector", "sender", "sensor", "sentinel", "sequence", "serializer", "server", "service",
        "session", "shard", "shell", "shortcut", "shutdown", "sidecar", "signature", "sink",
        "slice", "slot", "snapshot", "source", "span", "spec", "stage", "state", "statement",
        "step", "store", "strategy", "stub", "subject", "subshell", "suffix", "summary", "target",
        "task", "template", "tenant", "thread", "threshold", "ticket", "timeout", "timer", "topic",
        "trace", "tracker", "transaction", "transform", "trigger", "tuple", "type", "unit",
        "update", "upgrade", "upload", "user", "validator", "value", "variable", "vault",
        "vector", "vendor", "verdict", "verifier", "version", "view", "watcher", "webhook",
        "widget", "viewport", "workflow", "workspace", "wrapper", "writer",
    ];
    let mut checked_words = std::collections::BTreeSet::new();
    for (sg, pl) in pairs {
        checked_words.insert(sg.to_string());
        checked_words.insert(pl.to_string());
    }
    let mut mismatches = Vec::new();
    for w in regular_nouns {
        let lw = lemmatize_en(w);
        if lemmatize_en(&lw) != lw {
            mismatches.push(format!("non-idempotent {w} -> {lw}"));
        }
        checked_words.insert((*w).to_string());
        let plural = if w.ends_with('s') || w.ends_with('x') || w.ends_with('z')
            || w.ends_with("ch") || w.ends_with("sh")
        {
            format!("{w}es")
        } else if w.ends_with('y')
            && !matches!(w.chars().rev().nth(1), Some('a' | 'e' | 'i' | 'o' | 'u'))
        {
            format!("{}ies", &w[..w.len() - 1])
        } else {
            format!("{w}s")
        };
        let lp = lemmatize_en(&plural);
        if lemmatize_en(&lp) != lp {
            mismatches.push(format!("non-idempotent {plural} -> {lp}"));
        }
        if lw != lp {
            mismatches.push(format!("asymmetric {w} ({lw}) vs {plural} ({lp})"));
        }
        checked_words.insert(plural);
    }
    assert!(mismatches.is_empty(), "lemma mismatches ({}):\n{}", mismatches.len(), mismatches.join("\n"));
    for protected in ["windows", "metrics", "macos", "redis", "postgres", "kubernetes", "status", "alias"] {
        let lp = lemmatize_en(protected);
        assert_eq!(lp, protected, "protected word mutated: {protected} -> {lp}");
        assert_eq!(lemmatize_en(&lp), lp);
        checked_words.insert(protected.to_string());
    }
    assert!(
        checked_words.len() >= 500,
        "AC-15 property test must cover >= 500 distinct words, got {}",
        checked_words.len()
    );
}

#[test]
fn cjk_two_char_tail_unigrams_and_dsg2_version_guard() {
    let dead = tokenize_text("死锁排查", true, &[]);
    assert!(dead.contains_key("死锁") && dead.contains_key("u_锁"), "got {dead:?}");
    let row = tokenize_text("行锁", true, &[]);
    assert!(row.contains_key("行锁") && row.contains_key("u_锁"), "got {row:?}");

    let b_vue2 = ag_mem_text::build_dedup_sig_blob("Vue 2 migration guide", "Vue 2 reactivity", &[], &[]);
    let b_vue3 = ag_mem_text::build_dedup_sig_blob("Vue 3 migration guide", "Vue 3 reactivity", &[], &[]);
    let s2 = ag_mem_text::decode_dedup_sig_blob(&b_vue2);
    let s3 = ag_mem_text::decode_dedup_sig_blob(&b_vue3);
    assert!(!s2.version_hashes.is_empty() && !s3.version_hashes.is_empty());
    assert_ne!(s2.version_hashes, s3.version_hashes);
    assert_ne!(s2.numeric_hashes, s3.numeric_hashes);

    let b_jdk8 = ag_mem_text::build_dedup_sig_blob("JDK 8 GC flags", "Java 8 tuning", &[], &[]);
    let b_jdk17 = ag_mem_text::build_dedup_sig_blob("JDK 17 GC flags", "Java 17 tuning", &[], &[]);
    let j8 = ag_mem_text::decode_dedup_sig_blob(&b_jdk8);
    let j17 = ag_mem_text::decode_dedup_sig_blob(&b_jdk17);
    assert_ne!(j8.version_hashes, j17.version_hashes);
}

#[test]
fn synonyms_phrase_slot_boundaries_and_stopwords() {
    let dir = tempfile::tempdir().unwrap();
    let syn_path = dir.path().join("synonyms.toml");
    std::fs::write(
        &syn_path,
        r#"
[global]
zero-downtime = ["零停机", "无损发布"]
in-memory = ["内存驻留"]
go = ["golang"]
"#,
    )
    .unwrap();
    let store = SynonymsStore::new(&syn_path);

    // Stopword "in" must NOT be reintroduced into FTS5 AND clause
    let atom = ag_mem_text::compile_synonym_atom("in-memory").unwrap();
    for cl in &atom.clauses {
        assert!(!cl.contains(&"in".to_string()), "stopword leaked into clause: {cl:?}");
    }

    // ASCII word boundary: "go" must NOT match "algorithm"
    let algo_slots = store.expand_slots("algorithm", &["algorithm".to_string()], None);
    assert!(algo_slots.phrase_groups.is_empty() && algo_slots.by_slot.is_empty());

    // PhraseSlot preserves both folded_tokens and DNF self_clauses
    let zd = store.expand_slots("zero-downtime deploy", &["zero_downtime".to_string(), "zero".to_string(), "downtime".to_string(), "deploy".to_string()], None);
    assert_eq!(zd.phrase_groups.len(), 1);
    let pg = &zd.phrase_groups[0];
    assert!(pg.folded_tokens.contains(&"zero".to_string()) && pg.folded_tokens.contains(&"downtime".to_string()));
    assert!(pg.self_clauses.iter().any(|c| c == &vec!["zero".to_string(), "downtime".to_string()]));

    // expand() matches phrases too (matches indexer primary CJK tokens)
    let flat = store.expand(&["zero".to_string(), "downtime".to_string()], None);
    assert!(
        flat.contains("零停") && flat.contains("停机") && flat.contains("发布"),
        "got {flat:?}"
    );
}

#[test]
fn cmd_classifier_wrappers_subshells_and_db_curl_git() {
    assert_eq!(classify_command("sudo -u root cargo test").map(|c| c.category), Some("test".into()));
    assert_eq!(classify_command("env -u HTTP_PROXY timeout -s TERM 10 pnpm --filter app test").map(|c| c.category), Some("test".into()));
    assert_eq!(classify_command("uv run pytest tests/").map(|c| c.category), Some("test".into()));
    assert_eq!(classify_command("echo hi; sqlite3 test.db 'DELETE FROM t'").map(|c| c.category), Some("db_migrate".into()));
    assert_eq!(classify_command("curl -X POST https://example.com/api").map(|c| c.category), Some("deploy".into()));
    assert_eq!(classify_command("git stash").map(|c| c.category), Some("git_write".into()));
    assert_eq!(classify_command("git tag v1.0.0").map(|c| c.category), Some("git_write".into()));
    assert_eq!(classify_command("git remote add origin https://example.com/r.git").map(|c| c.category), Some("git_write".into()));
    assert_eq!(classify_command("git config user.name foo").map(|c| c.category), Some("git_write".into()));
    assert_eq!(classify_command("echo $(git commit -m x)").map(|c| c.category), Some("git_write".into()));
    assert_eq!(classify_command("git stash list"), None);
    assert_eq!(classify_command("git tag -l"), None);
    assert_eq!(classify_command("curl https://example.com"), None);
}

#[test]
fn security_long_secret_tail_and_code_expression_non_fp() {
    // >128B high-entropy secret must be redacted in FULL (zero tail leak!)
    let tail = "TAIL9876543210XyZ";
    let long_sec = format!(
        "api_secret_value = aB9xK2mP7qR4vT8wB1nL5sY3zZ6qW0cD2eF4gH6jK8mN1pQ3rS5tU7vW9xY1zA3bC5dE7fG9hJ1kL3mN5pQ7rS9tU1vW3xY5zA7bC9dE1fG3hJ5kL7mN9pQ1rS3tU5vW7{tail}"
    );
    let (red, flag) = redact_secrets(&long_sec, 0);
    assert!(flag, "long secret not detected");
    assert!(!red.contains(tail), "secret tail leaked: {red}");

    // Code expressions must not false-positive
    for benign_code in [
        "password: verify_user_credentials(req)",
        "api_key = env::var(\"MY_KEY\")",
        "client_secret = process.env.CLIENT_SECRET",
    ] {
        assert!(!contains_secret(benign_code), "false positive on code: {benign_code}");
    }
}

#[test]
fn v7_ac15_structured_code_symbol_and_env_template_exempt_while_random_blocked() {
    // Real historical false positive: CamelCase class.method near cookie keyword
    let benign_sym = "cookie auth checks SqlConsoleAuthService.markSpringManaged before access";
    assert!(
        !contains_secret(benign_sym),
        "structured code symbol must not trigger SECRET_BLOCKED: {benign_sym}"
    );
    let env_tmpl = "api_token = ${API_KEY:default_val}";
    assert!(
        !contains_secret(env_tmpl),
        "env template must not trigger SECRET_BLOCKED: {env_tmpl}"
    );

    // Random mixed-case high-entropy secrets MUST stay blocked
    for secret_sample in [
        "api_secret = AbCdEfGhIjKlMnOpQrStUvWxYz",
        "api_secret = AbCdEfGhIjKlMnOpQrStUvWxYz1234",
        "auth_token = Z9xK2mP7qR4vT8wB1nL5sY3z",
    ] {
        assert!(
            contains_secret(secret_sample),
            "high-entropy secret MUST remain blocked: {secret_sample}"
        );
    }
}

#[test]
fn v7_stopwords_before_lemma_slash_strip_and_query_slots() {
    use ag_mem_text::{strip_leading_slash_commands, tokenize_query_slots, QueryTokenKind};

    assert_eq!(strip_leading_slash_commands("/boost 排查死锁"), "排查死锁");
    assert_eq!(strip_leading_slash_commands("/plan /compact refactor auth"), "refactor auth");

    for noise in ["approved", "lgtm", "批准", "approved, please proceed"] {
        let slots = tokenize_query_slots(noise, &[], 32);
        assert!(
            slots.is_empty(),
            "pure conversational noise {noise:?} should produce 0 slots, got {slots:?}"
        );
    }

    let mixed = tokenize_query_slots("/boost 按推荐清理，然后立即重构优化与全量L3验收", &[], 32);
    assert!(
        mixed.iter().all(|s| s.kind == QueryTokenKind::SoftGeneric),
        "expected only SoftGeneric slots for generic workflow prompt, got {mixed:?}"
    );

    let domain = tokenize_query_slots("Fortify 扫描 文件", &[], 32);
    assert!(domain.iter().any(|s| s.token == "fortify" && s.kind == QueryTokenKind::Exact));
    assert!(domain.iter().any(|s| s.token == "文件" && s.kind == QueryTokenKind::SoftGeneric));
}

#[test]
fn v12_ac5_tier2_word_boundary_and_structured_paths() {
    // Real repo-relative Java paths + Java `private` modifier + `udsnew` containing substring `dsn`
    // MUST NOT trigger Tier-2 false positives.
    for benign in [
        "udsnew.js.sgcc.com.cn src/main/java/com/syit/atom/web/config/OutboundEndpointGuard.java",
        "private static String x src/test/java/com/syit/bdc/VueBzjdLrzxNormalizationTest.java",
        "private final UserDTO d src/main/java/com/syit/bdc/UserDTO.java:L12-L48",
        "private Controller c src/main/java/com/syit/bdc/Controller.java",
        "private BdcFdcq2Entity e src/main/java/com/syit/bdc/BdcFdcq2Entity.java",
        "opwd helper src/main/java/com/syit/bdc/fw/service/impl/HouseInfoServiceImpl.java",
        "private_field = 1 src/main/java/com/syit/bdc/land/service/impl/LandMngServiceImpl.java",
        "private static final String BASE = crates/ag-mem-engine/src/gc/prepare.rs",
    ] {
        let f = detect_secrets(benign);
        assert!(
            f.is_empty(),
            "AC-5 false positive on benign input {benign:?}: {f:?}"
        );
    }

    // Pseudo-paths, high-entropy Base64 with slashes, and explicit private_key MUST stay blocked!
    for bad in [
        "db_pwd=Ab3/Cd9Ef2Gh7Jk4Mn8Pq1Rs5Tu.java",
        "api_token = Z9xK2mP7/qR4vT8wB1nL5sY3zA6cD0eF",
        "private_key = Z9xK2mP7qR4vT8wB1nL5sY3zA6cD0eF",
        "secret = Ab3Cd9Ef2Gh7/Jk4Mn8Pq1Rs5Tu.java",
        "token = aB3dE5fG7hJ9kL1mN3pQ/rS5tU7vW9xY.java",
    ] {
        let findings = detect_secrets(bad);
        assert!(
            !findings.is_empty(),
            "AC-5 missed secret in input: {bad:?}"
        );
        let first = &findings[0];
        assert!(first.tier == 1 || first.tier == 2);
        assert!(first.token_len >= 12);
        // Rule / context metadata must never leak the raw token itself.
        assert!(!first.rule.contains("Z9xK2mP7"));
        assert!(!first.rule.contains("Ab3Cd9Ef"));
    }

    let t2 = detect_secrets("api_token = Z9xK2mP7/qR4vT8wB1nL5sY3zA6cD0eF");
    assert_eq!(t2[0].tier, 2);
    assert!(t2[0].context_keyword.is_some());
    assert!(t2[0].token_len >= 20);
}

#[test]
fn v12_arch_refactor_security_heredoc_path_negation_and_module_scope() {
    use ag_mem_text::{derive_path_module, extract_explicit_paths_from_text, normalize_module_scope_query};

    // P1-2: generic_password_kv MUST NOT false-positive on policy-flag hyphenated keys or CJK prose
    for benign in [
        "allow-plaintext-password=true",
        "spring.security.allow-plaintext-password=false",
        "enable-password=false",
        "require_password=true",
        "min-password-length=12",
        "password=true，生产环境禁止明文配置",
        "password:用于校验登录密码的字段说明，不允许明文存储",
        "passwd=false；仅测试环境开启",
    ] {
        let f = detect_secrets(benign);
        assert!(f.is_empty(), "false positive on benign password prose {benign:?}: {f:?}");
    }
    // Real passwords (ASCII + hyphenated credential keys + CJK) MUST remain blocked
    for real_pw in [
        "passwd=12345678",
        "db_password=superSecret99",
        "redis-password=MySuperSecret123",
        "mysql-password=P@ssword99",
        "admin-password=SecretPass123",
        "spring-datasource-password=TopSecret99",
        "passwd=密码测试九八七六",
    ] {
        assert!(contains_secret(real_pw), "missed real secret {real_pw:?}");
    }

    // P1-7: cmd_classifier heredoc + arrow operators (`=>`, `->`, `>=`) MUST NOT false-trigger file_op
    let py_heredoc = "python3 - <<'PY'\nimport sqlite3\nif a > b and c >= d:\n    fn = lambda x: x\n    print('a => b')\nPY";
    assert_eq!(classify_command(py_heredoc), None);
    assert_eq!(classify_command("echo 'a => b' && test 5 >= 3"), None);
    assert_eq!(
        classify_command("echo hello > out.txt").map(|c| c.category),
        Some("file_op".to_string())
    );

    // P1-7: path_extract negation (preceding & trailing Chinese/English cues + CJK punctuation)
    let plan = "修改 /Users/dev/work/proj-a/src/a.rs，/Users/dev/work/proj-b/src/b.rs 仅参考不做修改；不要改动 /Users/dev/work/proj-c/src/c.rs";
    assert_eq!(
        extract_explicit_paths_from_text(plan),
        vec!["/Users/dev/work/proj-a/src/a.rs"]
    );

    // P2-5 & P0-5④: module_scope duplicate segment collapse + query normalization
    assert_eq!(
        derive_path_module("billing-biz/billing-biz/src/main/java/com/acme/Foo.java").as_deref(),
        Some("billing-biz")
    );
    assert_eq!(
        derive_path_module("billing-biz/billing-biz/Foo.java").as_deref(),
        Some("billing-biz")
    );
    assert_eq!(normalize_module_scope_query("crates/ag-mem-store/"), "ag-mem-store");
    assert_eq!(normalize_module_scope_query("./src/billing-biz/billing-biz"), "billing-biz");
    assert_eq!(normalize_module_scope_query("_project"), "_project");
}
