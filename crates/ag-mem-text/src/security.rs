use regex::{Regex, RegexSet};
use std::borrow::Cow;
use std::sync::{LazyLock, OnceLock};

pub const TIER2_ENTROPY_THRESHOLD: f64 = 4.2;

#[inline]
pub fn is_invisible_or_bidi(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'
            | '\u{2066}'..='\u{2069}'
            | '\u{061C}'
            | '\u{FEFF}'
    )
}

/// Zero-alloc ASCII fast path stripping Unicode Bidi overrides/isolates and zero-width chars
/// so invisible characters cannot split secret tokens or spoof rendered cards.
pub fn strip_invisible_and_bidi(s: &str) -> Cow<'_, str> {
    if s.is_ascii() || !s.chars().any(is_invisible_or_bidi) {
        return Cow::Borrowed(s);
    }
    Cow::Owned(s.chars().filter(|&c| !is_invisible_or_bidi(c)).collect())
}

#[derive(Debug, Clone)]
pub struct SecretFinding {
    pub rule: String,
    pub tier: u8,
    pub context_keyword: Option<&'static str>,
    pub token_len: usize,
}

#[derive(Debug, Clone)]
struct Tier2Hit {
    start: usize,
    end: usize,
    context_keyword: &'static str,
}

struct RuleSpec {
    name: &'static str,
    pattern: &'static str,
}

/// 45 linear-time (zero-ReDoS) Tier-1 secret detection rules.
/// Explicitly fixes `_BEARER_RE` so "Basic authentication" / "Token verification" never false-positive.
const TIER1_RULES: &[RuleSpec] = &[
    RuleSpec {
        name: "aws_access_key",
        pattern: r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b",
    },
    RuleSpec {
        name: "aws_secret_kv",
        pattern: r"(?i)\baws_secret_access_key\s*[:=]\s*['\x22]?[A-Za-z0-9/+=]{32,48}",
    },
    RuleSpec {
        name: "github_pat_classic",
        pattern: r"\bgh[pousr]_[A-Za-z0-9_]{36,255}\b",
    },
    RuleSpec {
        name: "github_pat_fine",
        pattern: r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b",
    },
    RuleSpec {
        name: "gitlab_pat",
        pattern: r"\bglpat-[A-Za-z0-9_\-]{20,64}\b",
    },
    RuleSpec {
        name: "gitlab_runner",
        pattern: r"\bglrt-[A-Za-z0-9_\-]{20,64}\b",
    },
    RuleSpec {
        name: "openai_key",
        pattern: r"\bsk-(?:proj-|svcacct-|live-)?[A-Za-z0-9_\-]{24,160}\b",
    },
    RuleSpec {
        name: "anthropic_key",
        pattern: r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_\-]{24,160}\b",
    },
    RuleSpec {
        name: "google_api_key",
        pattern: r"\bAIza[0-9A-Za-z_\-]{35}\b",
    },
    RuleSpec {
        name: "slack_token",
        pattern: r"\bxox[abprs]-[0-9A-Za-z\-]{18,128}\b",
    },
    RuleSpec {
        name: "slack_app_token",
        pattern: r"\bxapp-\d-[A-Za-z0-9\-]{20,128}\b",
    },
    RuleSpec {
        name: "slack_webhook",
        pattern: r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}",
    },
    RuleSpec {
        name: "stripe_live_key",
        pattern: r"\b(?:sk|rk|pk)_live_[0-9A-Za-z]{20,128}\b",
    },
    RuleSpec {
        name: "stripe_webhook",
        pattern: r"\bwhsec_[0-9A-Za-z]{24,128}\b",
    },
    RuleSpec {
        name: "twilio_key",
        pattern: r"\bSK[0-9a-f]{32}\b",
    },
    RuleSpec {
        name: "sendgrid_key",
        pattern: r"\bSG\.[A-Za-z0-9_\-]{16,40}\.[A-Za-z0-9_\-]{24,64}\b",
    },
    RuleSpec {
        name: "mailgun_key",
        pattern: r"\bkey-[0-9a-f]{32}\b",
    },
    RuleSpec {
        name: "npm_token",
        pattern: r"\bnpm_[A-Za-z0-9]{30,64}\b",
    },
    RuleSpec {
        name: "pypi_token",
        pattern: r"\bpypi-AgEI[A-Za-z0-9_\-]{30,200}\b",
    },
    RuleSpec {
        name: "huggingface_token",
        pattern: r"\bhf_[A-Za-z0-9]{24,80}\b",
    },
    RuleSpec {
        name: "supabase_token",
        pattern: r"\bsbp_[0-9a-f]{32,64}\b",
    },
    RuleSpec {
        name: "vault_token",
        pattern: r"\bhvs\.[A-Za-z0-9_\-]{20,128}\b",
    },
    RuleSpec {
        name: "linear_api_key",
        pattern: r"\blin_api_[A-Za-z0-9]{32,64}\b",
    },
    RuleSpec {
        name: "telegram_bot_token",
        pattern: r"\b\d{8,11}:AA[A-Za-z0-9_\-]{30,45}\b",
    },
    RuleSpec {
        name: "discord_webhook",
        pattern: r"https://discord(?:app)?\.com/api/webhooks/\d{16,22}/[A-Za-z0-9_\-]{50,90}",
    },
    RuleSpec {
        name: "private_key_pem",
        pattern: r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----",
    },
    RuleSpec {
        name: "jwt_token",
        pattern: r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b",
    },
    RuleSpec {
        name: "db_uri_creds",
        pattern: r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^/\s:@]{1,64}:[^/\s@]{6,128}@",
    },
    RuleSpec {
        name: "http_basic_url_creds",
        pattern: r"(?i)https?://[^/\s:@]{1,64}:[^/\s@]{8,128}@[A-Za-z0-9.\-]+",
    },
    RuleSpec {
        name: "auth_bearer_header",
        pattern: r"(?i)\bauthorization\s*[:=]\s*['\x22]?bearer\s+[A-Za-z0-9_\-./+=]{16,}\b",
    },
    RuleSpec {
        name: "auth_basic_header",
        pattern: r"(?i)\bauthorization\s*[:=]\s*['\x22]?basic\s+[A-Za-z0-9+/=]{16,}\b",
    },
    RuleSpec {
        name: "bearer_raw_token",
        pattern: r"\bBearer\s+(?:eyJ[A-Za-z0-9_\-.]{16,}|[A-Za-z0-9_\-]{24,}\.[A-Za-z0-9_\-./+=]{8,}|[A-Za-z0-9_\-+/=]{32,})\b",
    },
    RuleSpec {
        name: "generic_password_kv",
        pattern: r"(?i)\b(?:password|passwd|db_pass|db_password|root_password)\s*[:=]\s*['\x22]?[^\s'\x22,;\x60，。；、：（）【】「」《》！？“”’]{8,128}",
    },
    RuleSpec {
        name: "generic_secret_kv",
        pattern: r"(?i)\b(?:client_secret|app_secret|webhook_secret|signing_secret|jwt_secret|api_secret|master_key|encryption_key|private_key)\s*[:=]\s*['\x22]?[A-Za-z0-9_\-./+=]{12,128}",
    },
    RuleSpec {
        name: "generic_api_key_kv",
        pattern: r"(?i)\b(?:api_key|apikey|x-api-key|access_token|refresh_token|auth_token|bot_token)\s*[:=]\s*['\x22]?[A-Za-z0-9_\-./+=]{16,128}",
    },
    RuleSpec {
        name: "azure_storage_key",
        pattern: r"(?i)\bAccountKey=[A-Za-z0-9+/=]{44,96}",
    },
    RuleSpec {
        name: "azure_sas_sig",
        pattern: r"(?i)[?&]sig=[A-Za-z0-9%+/=]{32,128}",
    },
    RuleSpec {
        name: "datadog_api_key",
        pattern: r"(?i)\b(?:dd_api_key|datadog_api_key)\s*[:=]\s*['\x22]?[0-9a-f]{32}\b",
    },
    RuleSpec {
        name: "cloudflare_api_token",
        pattern: r"(?i)\b(?:cf_api_token|cloudflare_api_token)\s*[:=]\s*['\x22]?[A-Za-z0-9_\-]{32,64}\b",
    },
    RuleSpec {
        name: "sentry_dsn",
        pattern: r"https://[0-9a-f]{32}@[a-z0-9.\-]*sentry\.io/\d+",
    },
    RuleSpec {
        name: "docker_auth_b64",
        pattern: r#"(?i)"auth"\s*:\s*"[A-Za-z0-9+/=]{24,}""#,
    },
    RuleSpec {
        name: "heroku_api_key",
        pattern: r"(?i)\bheroku_api_key\s*[:=]\s*['\x22]?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    },
    RuleSpec {
        name: "digitalocean_pat",
        pattern: r"\bdop_v1_[0-9a-f]{64}\b",
    },
    RuleSpec {
        name: "shopify_token",
        pattern: r"\bshp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}\b",
    },
    RuleSpec {
        name: "age_secret_key",
        pattern: r"\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b",
    },
];

const TIER1_COUNT: usize = TIER1_RULES.len();

/// Total number of registered Tier-1 secret rules (keeps exhaustive prefilter tests in sync).
pub const fn tier1_rule_count() -> usize {
    TIER1_COUNT
}

static TIER1_SET: LazyLock<RegexSet> = LazyLock::new(|| {
    let patterns: Vec<&str> = TIER1_RULES.iter().map(|r| r.pattern).collect();
    RegexSet::new(&patterns).expect("valid tier-1 regex set")
});

static TIER1_REGEXES: [OnceLock<Regex>; TIER1_COUNT] = [const { OnceLock::new() }; TIER1_COUNT];

fn tier1_regex(idx: usize) -> &'static Regex {
    TIER1_REGEXES[idx]
        .get_or_init(|| Regex::new(TIER1_RULES[idx].pattern).expect("valid tier-1 regex"))
}

/// Zero-regex O(n) byte prefilter guaranteed to have zero false negatives across all
/// 45 Tier-1 rules and Tier-2 high-entropy token detection.
/// Short-circuits benign/CJK/short strings before touching `TIER1_SET`.
pub fn might_contain_secret_fast(text: &str) -> bool {
    let bytes = text.as_bytes();
    // Shortest possible match across all 45 Tier-1 + Tier-2 rules is `passwd=12345678` (15 bytes).
    if bytes.len() < 15 {
        return false;
    }

    let mut token_run = 0usize;
    let mut dash_run = 0usize;
    let mut word_run = 0usize;
    let mut max_word_run = 0usize;
    let mut has_colon = false;
    let mut has_eq = false;
    let mut has_at = false;
    let mut has_slash = false;

    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+' | b'/' | b'=' | b'.' | b'%')
        {
            token_run += 1;
            if token_run >= 19 {
                return true;
            }
        } else {
            token_run = 0;
        }

        if b == b'-' {
            dash_run += 1;
            if dash_run >= 5 {
                return true;
            }
        } else {
            dash_run = 0;
        }

        if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
            word_run += 1;
            if word_run > max_word_run {
                max_word_run = word_run;
            }
        } else {
            word_run = 0;
        }

        match b {
            b':' => has_colon = true,
            b'=' => has_eq = true,
            b'@' => has_at = true,
            b'/' => has_slash = true,
            _ => {}
        }
    }

    if (has_colon || has_eq) && max_word_run >= 6 {
        return true;
    }
    if has_colon && has_at && has_slash && bytes.len() >= 16 {
        return true;
    }
    false
}

fn is_tier2_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+' | b'/' | b'=' | b'.')
}

fn find_tier2_candidates(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if is_tier2_token_byte(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_tier2_token_byte(bytes[i]) {
                i += 1;
            }
            // Preserve the entire contiguous token span (up to 4096B) so >128B secret tails never leak.
            let full_len = i - start;
            if full_len >= 20 {
                let end = (start + 4096).min(i);
                // If an inline `key=value` has no whitespace around `=`, also evaluate `value`
                // so the preceding context window captures `key=` instead of being empty!
                let tok_bytes = &bytes[start..end];
                if let Some(rel_eq) = tok_bytes.iter().position(|&b| b == b'=') {
                    let val_start = start + rel_eq + 1;
                    if end > val_start && end - val_start >= 20 {
                        out.push((val_start, end));
                        continue;
                    }
                }
                out.push((start, end));
            }
        } else {
            i += 1;
        }
    }
    out
}

fn is_uuid(tok: &str) -> bool {
    let b = tok.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

const SECRET_CONTEXT_KEYWORDS: &[&str] = &[
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "password",
    "passwd",
    "pwd",
    "credential",
    "creds",
    "bearer",
    "private_key",
    "private-key",
    "private key",
    "priv_key",
    "privkey",
    "signing",
    "encrypt",
    "master_key",
    "access_key",
    "client_secret",
    "auth_header",
    "authorization",
    "cookie",
    "dsn",
    "密钥",
    "令牌",
    "密码",
    "凭证",
];

const BENIGN_CONTEXT_KEYWORDS: &[&str] = &[
    "sha256",
    "sha1",
    "md5",
    "checksum",
    "digest",
    "commit",
    "etag",
    "integrity",
    "manifest",
    "content_hash",
    "conv_hash",
    "remote_hash",
    "project_id",
];

fn is_code_expression_value(matched: &str) -> bool {
    let val = matched
        .split_once(['=', ':'])
        .map(|(_, v)| v.trim().trim_matches(|c| c == '"' || c == '\''))
        .unwrap_or(matched);
    if val.is_empty() {
        return true;
    }
    let val_unwrapped = val.trim_end_matches([')', ']', '}']);
    // Function calls, env lookups, template vars, or Rust/TS path expressions
    val.starts_with("env::")
        || val.starts_with("std::env")
        || val.starts_with("process.env")
        || val.starts_with("os.environ")
        || val.starts_with("System.getenv")
        || (val.starts_with("${") && val.ends_with('}'))
        || (val.starts_with("{{") && val.ends_with("}}"))
        || (val.starts_with('<') && val.ends_with('>'))
        || (val.contains('(') && val.ends_with(')'))
        || matches!(
            val_unwrapped.to_ascii_lowercase().as_str(),
            "string"
                | "str"
                | "option"
                | "boolean"
                | "number"
                | "null"
                | "none"
                | "nil"
                | "undefined"
                | "true"
                | "false"
                | "enabled"
                | "disabled"
                | "required"
                | "optional"
                | "plaintext"
                | "encrypted"
                | "masked"
                | "unchanged"
        )
}

fn is_cjk_doc_prose_value(matched: &str) -> bool {
    let Some((_, raw_val)) = matched.split_once(['=', ':']) else {
        return false;
    };
    let val = raw_val.trim().trim_matches(|c| c == '"' || c == '\'');
    if !val.chars().any(|c| ('\u{4E00}'..='\u{9FFF}').contains(&c)) {
        return false;
    }
    const PROSE_CUES: &[&str] = &[
        "用于", "用来", "表示", "说明", "字段", "配置", "参数", "校验", "不允许", "禁止",
        "不可", "不能", "需要", "必须", "默认", "为空", "如果", "支持", "包含", "对应",
        "的", "与", "或", "及", "时", "中",
    ];
    PROSE_CUES.iter().any(|cue| val.contains(cue))
}

fn is_policy_flag_compound_prefix(full_text: &str, match_start: usize) -> bool {
    if match_start == 0 {
        return false;
    }
    let bytes = full_text.as_bytes();
    if !matches!(bytes[match_start - 1], b'-' | b'_') {
        return false;
    }
    let mut start = match_start - 1;
    while start > 0 && matches!(bytes[start - 1], b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_')
    {
        start -= 1;
    }
    let prefix = &full_text[start..match_start - 1];
    if prefix.is_empty() {
        return false;
    }
    const POLICY_SEGMENTS: &[&str] = &[
        "allow",
        "enable",
        "enabled",
        "disable",
        "disabled",
        "require",
        "required",
        "enforce",
        "check",
        "validate",
        "plaintext",
        "plain",
        "use",
        "has",
        "is",
        "no",
        "min",
        "max",
        "show",
        "hide",
        "mask",
        "redact",
        "reset",
        "change",
        "forgot",
        "confirm",
        "skip",
        "policy",
        "strength",
        "complexity",
        "length",
        "len",
        "expire",
        "expiry",
        "ttl",
        "history",
        "retry",
        "format",
        "mode",
        "strategy",
        "encoder",
        "hash",
        "salt",
        "field",
        "param",
        "column",
        "label",
        "prompt",
        "hint",
    ];
    prefix
        .split(['-', '_'])
        .filter(|s| !s.is_empty())
        .any(|seg| {
            let low = seg.to_ascii_lowercase();
            POLICY_SEGMENTS.contains(&low.as_str())
        })
}

fn is_benign_generic_kv_match(full_text: &str, m: regex::Match<'_>, rule_name: &str) -> bool {
    if !rule_name.starts_with("generic_") {
        return false;
    }
    // Only exempt hyphen/underscore compound identifiers that are policy/boolean/feature flags
    // (e.g. `allow-plaintext-password=...`), NEVER real credential keys like `redis-password=...`
    // or `mysql-password=...` or `admin-password=...`.
    if is_policy_flag_compound_prefix(full_text, m.start()) {
        return true;
    }
    if rule_name == "generic_password_kv" && is_cjk_doc_prose_value(m.as_str()) {
        return true;
    }
    is_placeholder(m.as_str())
}

fn is_placeholder(tok: &str) -> bool {
    if is_code_expression_value(tok) {
        return true;
    }
    let upper = tok.to_ascii_uppercase();
    upper.contains("REDACTED")
        || upper.contains("PLACEHOLDER")
        || upper.contains("EXAMPLE")
        || upper.contains("YOUR_")
        || upper.contains("CHANGEME")
        || upper.contains("DUMMY")
        || upper.contains("FAKE")
        || upper.contains("TEST_KEY")
        || upper.contains("TEST_TOKEN")
        || tok.chars().all(|c| c == tok.chars().next().unwrap_or('x'))
}

fn char_classes(s: &str) -> u8 {
    let mut lower = false;
    let mut upper = false;
    let mut digit = false;
    let mut sym = false;
    for ch in s.chars() {
        if ch.is_ascii_lowercase() {
            lower = true;
        } else if ch.is_ascii_uppercase() {
            upper = true;
        } else if ch.is_ascii_digit() {
            digit = true;
        } else {
            sym = true;
        }
    }
    (lower as u8) + (upper as u8) + (digit as u8) + (sym as u8)
}

fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut freq = [0u32; 128];
    let mut len = 0.0f64;
    for b in s.bytes() {
        if (b as usize) < 128 {
            freq[b as usize] += 1;
            len += 1.0;
        }
    }
    if len == 0.0 {
        return 0.0;
    }
    let mut ent = 0.0f64;
    for &c in &freq {
        if c > 0 {
            let p = f64::from(c) / len;
            ent -= p * p.log2();
        }
    }
    ent
}

fn is_structured_code_symbol(tok: &str) -> bool {
    // Reject obvious base64/token punctuation and too many digits
    if tok.contains('+') || tok.contains('/') || tok.contains('=') || tok.contains('-') {
        return false;
    }
    let total_digits = tok.chars().filter(|c| c.is_ascii_digit()).count();
    if total_digits > 2 {
        return false;
    }
    let bytes = tok.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let lower_cnt = tok.chars().filter(|c| c.is_ascii_lowercase()).count();
    let alpha_cnt = tok.chars().filter(|c| c.is_ascii_alphabetic()).count();
    if alpha_cnt == 0 || (lower_cnt as f64) / (tok.len() as f64) < 0.55 {
        return false;
    }
    // Check max contiguous uppercase/digit/symbol run <= 4
    let mut run = 0usize;
    let mut max_run = 0usize;
    for ch in tok.chars() {
        if !ch.is_ascii_lowercase() {
            run += 1;
            max_run = max_run.max(run);
        } else {
            run = 0;
        }
    }
    if max_run > 4 {
        return false;
    }
    // Require structured identifier form: Class.method, Pkg::Sym, or multi-segment CamelCase
    // where each uppercase letter starts a segment followed by >= 2 consecutive lowercase letters.
    let segs: Vec<&str> = if tok.contains("::") {
        tok.split("::").collect()
    } else if tok.contains('.') {
        tok.split('.').collect()
    } else {
        vec![tok]
    };
    if segs.iter().any(|s| s.is_empty()) {
        return false;
    }
    let mut camel_boundaries = 0usize;
    for seg in &segs {
        let chars: Vec<char> = seg.chars().collect();
        if !chars
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == '_')
        {
            return false;
        }
        let mut i = 0;
        while i < chars.len() {
            if chars[i].is_ascii_uppercase() {
                let mut j = i + 1;
                let mut lowers = 0usize;
                while j < chars.len() && chars[j].is_ascii_lowercase() {
                    lowers += 1;
                    j += 1;
                }
                if lowers >= 2 {
                    camel_boundaries += 1;
                } else {
                    // Uppercase acronym segment (like "SQL" or "ID"): only allow if followed by
                    // uppercase-starting word with >=2 lowers and total run stayed <=4
                    let rest_upper_ok = j < chars.len()
                        && chars[j].is_ascii_uppercase()
                        && (j + 2 < chars.len()
                            && chars[j + 1].is_ascii_lowercase()
                            && chars[j + 2].is_ascii_lowercase());
                    if !rest_upper_ok && j < chars.len() {
                        return false;
                    }
                }
                i = j;
            } else {
                i += 1;
            }
        }
    }
    segs.len() >= 2 || camel_boundaries >= 2
}

fn is_env_template_expr(tok: &str) -> bool {
    let Some(inner) = tok.strip_prefix("${").and_then(|s| s.strip_suffix('}')) else {
        return false;
    };
    let var_name = inner.split(':').next().unwrap_or(inner);
    !var_name.is_empty()
        && var_name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && var_name.starts_with(|c: char| c.is_ascii_uppercase() || c == '_')
}

fn case_transitions(s: &str) -> usize {
    let mut transitions = 0usize;
    let mut prev_upper: Option<bool> = None;
    for ch in s.chars() {
        if ch.is_ascii_alphabetic() {
            let is_upper = ch.is_ascii_uppercase();
            if let Some(pu) = prev_upper {
                if pu != is_upper {
                    transitions += 1;
                }
            }
            prev_upper = Some(is_upper);
        } else {
            prev_upper = None;
        }
    }
    transitions
}

fn strip_line_suffix(tok: &str) -> &str {
    let Some((base, suffix)) = tok.rsplit_once(':') else {
        return tok;
    };
    if base.is_empty() || suffix.is_empty() {
        return tok;
    }
    let is_line_spec = |part: &str| -> bool {
        let digits = part.strip_prefix('L').unwrap_or(part);
        !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
    };
    if let Some((a, b)) = suffix.split_once('-') {
        if is_line_spec(a) && is_line_spec(b) {
            return base;
        }
    } else if is_line_spec(suffix) {
        return base;
    }
    tok
}

const BENIGN_PATH_EXTS: &[&str] = &[
    "java", "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "vue", "py", "go", "kt", "kts",
    "scala", "c", "cc", "cpp", "h", "hpp", "cs", "rb", "php", "swift", "sh", "bash", "zsh",
    "sql", "xml", "json", "yaml", "yml", "toml", "md", "txt", "html", "css", "scss", "less",
    "gradle", "properties", "proto", "graphql", "tmpl", "lock",
];

const REAL_UNIX_ABS_PREFIXES: &[&str] = &[
    "/Users/",
    "/home/",
    "/opt/",
    "/usr/",
    "/etc/",
    "/var/",
    "/Library/",
    "/Applications/",
    "/System/",
    "/bin/",
    "/sbin/",
];

fn is_structured_file_path(tok: &str) -> bool {
    let raw = strip_line_suffix(tok);
    if !raw.contains('/')
        || raw.contains("://")
        || raw
            .bytes()
            .any(|b| matches!(b, b'+' | b'=' | b'?' | b'&' | b'@' | b'%'))
        || is_secret_path(raw)
    {
        return false;
    }
    let has_real_unix_prefix = REAL_UNIX_ABS_PREFIXES.iter().any(|p| raw.starts_with(p));
    let trimmed = raw.strip_prefix('/').unwrap_or(raw);
    let segs: Vec<&str> = trimmed.split('/').collect();
    if segs.len() < 2 {
        return false;
    }
    for seg in &segs {
        if seg.is_empty()
            || seg.len() > 80
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return false;
        }
    }
    // Validate directory segments: reject high-entropy random segments.
    for dir in &segs[..segs.len() - 1] {
        let digits = dir.bytes().filter(|b| b.is_ascii_digit()).count();
        if (digits as f64) / (dir.len() as f64) > 0.35 {
            return false;
        }
        if case_transitions(dir) > 4 {
            return false;
        }
        if char_classes(dir) >= 3 && (digits >= 2 || (dir.len() >= 12 && shannon_entropy(dir) >= 3.4)) {
            return false;
        }
    }
    // Validate filename segment: allowlisted extension + non-random stem,
    // OR an extensionless low-entropy final segment under a known Unix system prefix.
    let file = segs[segs.len() - 1];
    if let Some((stem, ext)) = file.rsplit_once('.') {
        if stem.is_empty() {
            return false;
        }
        let ext_lower = ext.to_ascii_lowercase();
        if !BENIGN_PATH_EXTS.contains(&ext_lower.as_str()) {
            return false;
        }
        let stem_digits = stem.bytes().filter(|b| b.is_ascii_digit()).count();
        if stem_digits > 4 {
            return false;
        }
        if stem.len() >= 16
            && char_classes(stem) >= 3
            && shannon_entropy(stem) >= 4.1
            && case_transitions(stem) >= 6
        {
            return false;
        }
        true
    } else if has_real_unix_prefix {
        let digits = file.bytes().filter(|b| b.is_ascii_digit()).count();
        if (digits as f64) / (file.len() as f64) > 0.35 || case_transitions(file) > 4 {
            return false;
        }
        if char_classes(file) >= 3
            && (digits >= 2 || (file.len() >= 12 && shannon_entropy(file) >= 3.4))
        {
            return false;
        }
        true
    } else {
        false
    }
}

fn rightmost_keyword_pos(ctx: &str, kw: &str) -> Option<usize> {
    if !kw.is_ascii() {
        return ctx.rfind(kw);
    }
    let cb = ctx.as_bytes();
    let kb = kw.as_bytes();
    if kb.is_empty() || kb.len() > cb.len() {
        return None;
    }
    let mut best: Option<usize> = None;
    let mut i = 0usize;
    while i + kb.len() <= cb.len() {
        if &cb[i..i + kb.len()] == kb {
            let left_ok = i == 0 || !cb[i - 1].is_ascii_alphanumeric();
            let right_ok =
                i + kb.len() == cb.len() || !cb[i + kb.len()].is_ascii_alphanumeric();
            if left_ok && right_ok {
                best = Some(i);
            }
        }
        i += 1;
    }
    best
}

fn looks_like_benign_token(tok: &str) -> bool {
    if is_placeholder(tok) || is_uuid(tok) || is_env_template_expr(tok) {
        return true;
    }
    if is_structured_file_path(tok) {
        return true;
    }
    // Pure snake_case or kebab-case identifier without digits
    if !tok.chars().any(|c| c.is_ascii_digit())
        && (tok.contains('_') || tok.contains('-') || tok.contains('.'))
        && tok
            .chars()
            .all(|c| c.is_ascii_lowercase() || matches!(c, '_' | '-' | '.'))
    {
        return true;
    }
    if is_structured_code_symbol(tok) {
        return true;
    }
    false
}

fn find_tier2_secret_hits(text: &str) -> Vec<Tier2Hit> {
    let mut hits = Vec::new();
    for (start, end) in find_tier2_candidates(text) {
        let tok = &text[start..end];
        if tok.len() < 20 || looks_like_benign_token(tok) {
            continue;
        }
        // Score entropy on the first 128 bytes, but redact the entire span [start..end].
        let sample_end = end.min(start + 128);
        let sample = &text[start..sample_end];
        if char_classes(sample) < 3 || shannon_entropy(sample) < TIER2_ENTROPY_THRESHOLD {
            continue;
        }
        // Check preceding 48-byte context window (aligned to UTF-8 char boundary)
        let mut ctx_start = start.saturating_sub(48);
        while ctx_start > 0 && !text.is_char_boundary(ctx_start) {
            ctx_start -= 1;
        }
        let ctx = text[ctx_start..start].to_ascii_lowercase();
        let best_benign = BENIGN_CONTEXT_KEYWORDS
            .iter()
            .filter_map(|k| rightmost_keyword_pos(&ctx, k))
            .max();
        let best_secret = SECRET_CONTEXT_KEYWORDS
            .iter()
            .filter_map(|&k| rightmost_keyword_pos(&ctx, k).map(|pos| (pos, k)))
            .max_by_key(|(pos, _)| *pos);
        if let Some((sec_pos, kw)) = best_secret {
            // Only suppress if a benign keyword is CLOSER (strictly to the right) than the
            // closest secret keyword before the token.
            if best_benign.is_some_and(|bp| bp > sec_pos) {
                continue;
            }
            hits.push(Tier2Hit {
                start,
                end,
                context_keyword: kw,
            });
        }
    }
    hits
}

/// Detect Tier-1 and Tier-2 secrets without catastrophic backtracking.
/// Strips Unicode Bidi and zero-width chars first so invisible chars cannot bypass detection.
pub fn detect_secrets(text: &str) -> Vec<SecretFinding> {
    let mut findings = Vec::new();
    if text.is_empty() {
        return findings;
    }
    let clean = strip_invisible_and_bidi(text);
    let text = clean.as_ref();
    if !might_contain_secret_fast(text) {
        return findings;
    }

    // Tier-1: O(n) RegexSet pre-check
    let matches = TIER1_SET.matches(text);
    for idx in matches.iter() {
        let name = TIER1_RULES[idx].name;
        let mut matched_len = 0usize;
        let mut has_real = false;
        for m in tier1_regex(idx).find_iter(text) {
            if is_benign_generic_kv_match(text, m, name) {
                continue;
            }
            has_real = true;
            matched_len = m.as_str().len();
            break;
        }
        if !has_real {
            continue;
        }
        findings.push(SecretFinding {
            rule: name.to_string(),
            tier: 1,
            context_keyword: None,
            token_len: matched_len,
        });
    }

    // Tier-2: context-gated Shannon entropy (zero-regex byte scanner, threshold 4.2)
    if let Some(hit) = find_tier2_secret_hits(text).into_iter().next() {
        findings.push(SecretFinding {
            rule: "tier2_high_entropy_secret".to_string(),
            tier: 2,
            context_keyword: Some(hit.context_keyword),
            token_len: hit.end - hit.start,
        });
    }

    findings
}

pub fn contains_secret(text: &str) -> bool {
    !detect_secrets(text).is_empty()
}

fn redact_secrets_unbounded(text: &str) -> (String, bool) {
    if text.is_empty() {
        return (String::new(), false);
    }
    let clean = strip_invisible_and_bidi(text);
    let clean_ref = clean.as_ref();
    if !might_contain_secret_fast(clean_ref) {
        return (clean_ref.to_string(), false);
    }
    let mut out = clean_ref.to_string();
    let mut redacted = false;

    let matches = TIER1_SET.matches(&out);
    if matches.matched_any() {
        let indices: Vec<usize> = matches.iter().collect();
        for idx in indices {
            let name = TIER1_RULES[idx].name;
            let re = tier1_regex(idx);
            let spans: Vec<(usize, usize)> = re
                .find_iter(&out)
                .filter(|m| !is_benign_generic_kv_match(&out, *m, name))
                .map(|m| (m.start(), m.end()))
                .collect();
            if !spans.is_empty() {
                redacted = true;
                for (s, e) in spans.into_iter().rev() {
                    out.replace_range(s..e, "[REDACTED_SECRET]");
                }
            }
        }
    }

    let tier2_hits = find_tier2_secret_hits(&out);
    if !tier2_hits.is_empty() {
        redacted = true;
        for hit in tier2_hits.into_iter().rev() {
            out.replace_range(hit.start..hit.end, "[REDACTED_SECRET]");
        }
    }

    (out, redacted)
}

/// Redact all Tier-1 and Tier-2 secrets linearly; returns `(redacted_text, was_redacted)`.
/// When `max_len > 0`, truncates to at most `max_len` Unicode scalar values (`clip_utf8_safe`).
pub fn redact_secrets(text: &str, max_len: usize) -> (String, bool) {
    let (out, redacted) = redact_secrets_unbounded(text);
    let clipped = if max_len > 0 {
        clip_utf8_safe(&out, max_len)
    } else {
        out
    };
    (clipped, redacted)
}

/// Redact all Tier-1 and Tier-2 secrets linearly and enforce a strict UTF-8 byte cap
/// (`<= max_bytes`) when `max_bytes > 0`, never splitting a multi-byte character.
pub fn redact_secrets_bytes(text: &str, max_bytes: usize) -> (String, bool) {
    let (out, redacted) = redact_secrets_unbounded(text);
    let clipped = if max_bytes > 0 {
        clip_utf8_bytes_safe(&out, max_bytes)
    } else {
        out
    };
    (clipped, redacted)
}

/// Normalize whitespace and redact secrets, truncating cleanly at UTF-8 char boundaries.
pub fn scrub_text(text: &str, max_len: usize) -> String {
    let cleaned = text.replace('\0', " ");
    let collapsed = cleaned
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let (red, _) = redact_secrets(&collapsed, max_len);
    red
}

/// Detect paths that likely hold secrets (`.env`, private keys, credentials, kubeconfig, netrc, etc.).
pub fn is_secret_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    if base == ".env"
        || (base.starts_with(".env.")
            && !base.ends_with(".example")
            && !base.ends_with(".sample")
            && !base.ends_with(".template"))
    {
        return true;
    }
    if matches!(
        base,
        ".netrc"
            | ".npmrc"
            | ".pypirc"
            | "id_rsa"
            | "id_ed25519"
            | "id_ecdsa"
            | "id_dsa"
            | "credentials"
            | "credentials.json"
            | "service-account.json"
            | "secrets.yaml"
            | "secrets.yml"
            | "secrets.json"
            | "secrets.toml"
            | ".htpasswd"
            | "master.key"
    ) {
        return true;
    }
    if base.ends_with(".pem")
        || base.ends_with(".key")
        || base.ends_with(".p12")
        || base.ends_with(".pfx")
        || base.ends_with(".jks")
        || base.ends_with(".keystore")
    {
        return true;
    }
    lower.contains("/.ssh/")
        || lower.contains("/.aws/credentials")
        || lower.contains("/.gnupg/")
        || lower.contains("/.kube/config")
}

/// Escape text safely for XML-like `<ag-memory-pin>` / `<ag-memory-recall>` card fields.
pub fn escape_card_field(raw: &str, max_chars: usize) -> String {
    let clean = strip_invisible_and_bidi(raw);
    let (red, _) = redact_secrets(&clean, 0);
    let mut out = String::with_capacity(red.len());
    for ch in red.chars() {
        match ch {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\r' | '\n' | '\t' => out.push(' '),
            c if c.is_control() || is_invisible_or_bidi(c) => {}
            c => out.push(c),
        }
    }
    let collapsed = out.split_whitespace().collect::<Vec<_>>().join(" ");
    clip_escaped_safe(&collapsed, max_chars)
}

pub fn clip_utf8_safe(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let char_count = s.chars().count();
    if char_count <= max_chars {
        return s.to_string();
    }
    let take = max_chars.saturating_sub(1);
    let mut out: String = s.chars().take(take).collect();
    out.push('…');
    out
}

/// Truncate `s` so the returned UTF-8 string is strictly `<= max_bytes` bytes long,
/// never splitting a multi-byte character. Appends `'…'` (3 UTF-8 bytes) when truncated
/// and `max_bytes >= '…'.len_utf8()`.
pub fn clip_utf8_bytes_safe(s: &str, max_bytes: usize) -> String {
    if max_bytes == 0 || s.is_empty() {
        return String::new();
    }
    if s.len() <= max_bytes {
        return s.to_string();
    }
    const ELLIPSIS: &str = "…";
    let ellipsis_len = ELLIPSIS.len();
    if max_bytes < ellipsis_len {
        let mut end = max_bytes;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        return s[..end].to_string();
    }
    let mut end = max_bytes - ellipsis_len;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + ellipsis_len);
    out.push_str(&s[..end]);
    out.push_str(ELLIPSIS);
    out
}

/// Clip escaped text without cutting inside an HTML entity like `&lt;` / `&quot;`.
pub fn clip_escaped_safe(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut cut: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    if let Some(amp) = cut.rfind('&') {
        let tail = &cut[amp..];
        if !tail.contains(';') && tail.len() <= 8 {
            cut.truncate(amp);
        }
    }
    cut.push('…');
    cut
}

#[cfg(test)]
mod tests {
    use super::{clip_utf8_bytes_safe, detect_secrets, redact_secrets_bytes};

    #[test]
    fn redact_secrets_bytes_enforces_strict_byte_cap_on_cjk_with_secret() {
        let tok = format!("ghp_{}", "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2");
        let raw = format!("前缀 {tok} {}", "中".repeat(2000));
        let (out, redacted) = redact_secrets_bytes(&raw, 600);
        assert!(redacted);
        assert!(out.contains("[REDACTED_SECRET]"));
        assert!(!out.contains(&tok));
        assert!(out.len() <= 600, "len={}", out.len());
        assert!(out.ends_with('…'));
    }

    #[test]
    fn clip_utf8_bytes_safe_enforces_strict_byte_cap_on_multibyte_utf8() {
        assert_eq!(clip_utf8_bytes_safe("hello", 0), "");
        assert_eq!(clip_utf8_bytes_safe("", 10), "");
        assert_eq!(clip_utf8_bytes_safe("hello", 5), "hello");
        assert_eq!(clip_utf8_bytes_safe("abcdef", 2), "ab");
        assert_eq!(clip_utf8_bytes_safe("abcdef", 3), "…");
        assert_eq!(clip_utf8_bytes_safe("你好", 1), "");
        assert_eq!(clip_utf8_bytes_safe("你好", 2), "");
        assert_eq!(clip_utf8_bytes_safe("你好", 3), "…");
        assert_eq!(clip_utf8_bytes_safe("你好世界", 6), "你…");

        // 4000 CJK chars = 12000 bytes (> 8192 bytes, even though chars <= 8192!)
        let cjk = "中".repeat(4000);
        let clipped_cjk = clip_utf8_bytes_safe(&cjk, 8192);
        assert!(clipped_cjk.len() <= 8192, "len={}", clipped_cjk.len());
        assert!(clipped_cjk.ends_with('…'));

        // 3000 4-byte emoji = 12000 bytes
        let emoji = "🚀".repeat(3000);
        let clipped_emoji = clip_utf8_bytes_safe(&emoji, 8192);
        assert!(clipped_emoji.len() <= 8192, "len={}", clipped_emoji.len());
        assert!(clipped_emoji.ends_with('…'));
    }

    #[test]
    fn hardening_6_slash_prefix_and_rightmost_context_precedence() {
        // Leading '/' must NOT bypass Tier-2 detection for arbitrary high-entropy tokens
        let slash_tok = "token: /aB9xK2mQ7pL4zR8tW1vY";
        assert!(
            !detect_secrets(slash_tok).is_empty(),
            "leading '/' must not bypass Tier-2 detection: {slash_tok}"
        );

        // Real Unix system prefix with low-entropy extensionless binary path IS allowed
        let unix_bin = "token: /opt/homebrew/bin/node";
        assert!(
            detect_secrets(unix_bin).is_empty(),
            "real Unix path must stay benign: {unix_bin}"
        );

        // Rightmost context keyword wins: 'api_secret' is closer than 'path'
        let closer_secret = "path=/tmp/foo api_secret=Ab3cD5eF7gH9jK1mN3pQ";
        assert!(
            !detect_secrets(closer_secret).is_empty(),
            "closer secret context must override earlier benign keyword: {closer_secret}"
        );
    }
}
