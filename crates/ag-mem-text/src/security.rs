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
        pattern: r"(?i)\b(?:password|passwd|db_pass|db_password|root_password)\s*[:=]\s*['\x22]?[^\s'\x22,;]{8,128}",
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
    "private",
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
    // Function calls, env lookups, template vars, or Rust/TS path expressions
    val.starts_with("env::")
        || val.starts_with("std::env")
        || val.starts_with("process.env")
        || val.starts_with("os.environ")
        || val.starts_with("System.getenv")
        || (val.starts_with("${") && val.ends_with('}'))
        || (val.contains('(') && val.ends_with(')'))
        || matches!(
            val.to_ascii_lowercase().as_str(),
            "string" | "str" | "option" | "boolean" | "number" | "null" | "none" | "undefined"
        )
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

fn looks_like_benign_token(tok: &str) -> bool {
    if is_placeholder(tok) || is_uuid(tok) || is_env_template_expr(tok) {
        return true;
    }
    // Pure file path or dotted package/domain name without digits/mixed random chars
    if tok.starts_with('/')
        || tok.contains("/Users/")
        || tok.contains("/opt/")
        || tok.contains("/usr/")
    {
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

fn find_tier2_secret_spans(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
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
        if BENIGN_CONTEXT_KEYWORDS.iter().any(|k| ctx.contains(k)) {
            continue;
        }
        if SECRET_CONTEXT_KEYWORDS.iter().any(|k| ctx.contains(k)) {
            spans.push((start, end));
        }
    }
    spans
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
        // Guard placeholder values inside generic KV rules: skip ONLY if EVERY match is a placeholder!
        if name.starts_with("generic_") {
            let has_real_secret = tier1_regex(idx)
                .find_iter(text)
                .any(|m| !is_placeholder(m.as_str()));
            if !has_real_secret {
                continue;
            }
        }
        findings.push(SecretFinding {
            rule: name.to_string(),
            tier: 1,
        });
    }

    // Tier-2: context-gated Shannon entropy (zero-regex byte scanner, threshold 4.2)
    if !find_tier2_secret_spans(text).is_empty() {
        findings.push(SecretFinding {
            rule: "tier2_high_entropy_secret".to_string(),
            tier: 2,
        });
    }

    findings
}

pub fn contains_secret(text: &str) -> bool {
    !detect_secrets(text).is_empty()
}

/// Redact all Tier-1 and Tier-2 secrets linearly; returns `(redacted_text, was_redacted)`.
pub fn redact_secrets(text: &str, max_len: usize) -> (String, bool) {
    if text.is_empty() {
        return (String::new(), false);
    }
    let clean = strip_invisible_and_bidi(text);
    let clean_ref = clean.as_ref();
    if !might_contain_secret_fast(clean_ref) {
        let clipped = if max_len > 0 {
            clip_utf8_safe(clean_ref, max_len)
        } else {
            clean_ref.to_string()
        };
        return (clipped, false);
    }
    let mut out = clean_ref.to_string();
    let mut redacted = false;

    let matches = TIER1_SET.matches(&out);
    if matches.matched_any() {
        let indices: Vec<usize> = matches.iter().collect();
        for idx in indices {
            let name = TIER1_RULES[idx].name;
            let re = tier1_regex(idx);
            let replaced = re.replace_all(&out, |caps: &regex::Captures<'_>| {
                let s = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                if name.starts_with("generic_") && is_placeholder(s) {
                    s.to_string()
                } else {
                    redacted = true;
                    "[REDACTED_SECRET]".to_string()
                }
            });
            out = replaced.into_owned();
        }
    }

    let tier2_spans = find_tier2_secret_spans(&out);
    if !tier2_spans.is_empty() {
        redacted = true;
        for (start, end) in tier2_spans.into_iter().rev() {
            out.replace_range(start..end, "[REDACTED_SECRET]");
        }
    }

    let clipped = if max_len > 0 {
        clip_utf8_safe(&out, max_len)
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
