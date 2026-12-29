use ag_mem_text::{is_soft_generic_token, tokenize_query};
use ag_mem_types::Scope;
use std::collections::HashSet;
use std::path::Path;

pub const BOILERPLATE_PREFIXES: &[&str] = &[
    "要点与约束:",
    "要点与约束：",
    "核心约束:",
    "核心约束：",
    "背景与原因:",
    "背景与原因：",
    "背景:",
    "背景：",
    "结论:",
    "结论：",
    "注意事项:",
    "注意事项：",
    "关键路径:",
    "关键路径：",
    "关键符号:",
    "关键符号：",
    "相关路径:",
    "相关路径：",
    "相关符号:",
    "相关符号：",
    "key points:",
    "constraints:",
    "summary:",
    "details:",
    "paths:",
    "symbols:",
    "why:",
    "context:",
];

const GLOBAL_TOOLCHAIN_KEYWORDS: &[&str] = &[
    "homebrew",
    "antigravity",
    "zshrc",
    "zshenv",
    "bashrc",
    "bash_profile",
    "launchctl",
    "plutil",
    "safe-trash",
    "safe-restore",
    "delete-guard",
    "pretooluse",
    "posttooluse",
    "rustup",
    "sdkman",
    "jenv",
    "nvm",
    "fnm",
    "pyenv",
    "mise",
    "asdf",
    "colima",
    "orbstack",
    "proxychains",
    "xcode-select",
    "gitleaks",
    "ast-grep",
    "keychain",
    "钥匙串",
    "本机环境",
    "全局工具",
    "环境变量",
    "系统代理",
    "全局代理",
    "插件配置",
    "hooks.json",
    "sidecar.json",
    "mcp_config",
    "global config",
    "shell startup",
    "machine-local",
];

const HOST_PATH_MARKERS: &[&str] = &[
    "~/",
    "~/.gemini/",
    "~/.config/",
    "~/.local/",
    "~/.ssh/",
    "~/.zshrc",
    "~/.zshenv",
    "/etc/",
    "/opt/homebrew/",
    "/library/java/javavirtualmachines/",
    "/applications/",
];

#[derive(Debug, Clone)]
pub struct BodyInfoGainReport {
    pub raw_body_empty: bool,
    pub stripped_body: String,
    pub containment: f64,
    pub novelty_ratio: f64,
    pub novel_tokens: usize,
    pub has_concrete_anchor: bool,
    pub why_summary_jaccard: f64,
    pub low_info_gain: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyGateVerdict {
    Accept { body: String, warning: Option<String> },
    Reject { code: &'static str, reason: String },
}

#[derive(Debug, Clone)]
pub struct ScopeMismatchReport {
    pub mismatched: bool,
    pub signal: &'static str,
    pub reason: String,
}

fn strip_boilerplate_line(line: &str) -> String {
    let mut s = line.trim();
    // Strip markdown heading markers and leading list bullets
    loop {
        let prev = s;
        s = s.trim_start_matches('#').trim_start();
        for bullet in ["- ", "* ", "• ", "· ", "> "] {
            if let Some(rest) = s.strip_prefix(bullet) {
                s = rest.trim_start();
            }
        }
        // Strip numbered list prefix like "1. " or "2) "
        if let Some(pos) = s.find(['.', ')']) {
            if pos > 0 && pos <= 2 && s[..pos].bytes().all(|b| b.is_ascii_digit()) {
                let after = &s[pos + 1..];
                if after.starts_with(' ') || after.starts_with('\t') {
                    s = after.trim_start();
                }
            }
        }
        // Strip bold/italic wrappers around heading prefix
        if let Some(rest) = s.strip_prefix("**") {
            if let Some(end) = rest.find("**") {
                let inner = rest[..end].trim();
                let low = format!("{inner}:").to_ascii_lowercase();
                let is_prefix = BOILERPLATE_PREFIXES
                    .iter()
                    .any(|p| {
                        let pl = p.to_ascii_lowercase();
                        inner.eq_ignore_ascii_case(p.trim_end_matches([':', '：']))
                            || low == pl
                            || inner.to_ascii_lowercase() == pl
                    });
                if is_prefix {
                    s = rest[end + 2..].trim_start_matches([':', '：', ' ', '\t']);
                    continue;
                }
            }
        }
        let low = s.to_ascii_lowercase();
        let mut stripped_any = false;
        for prefix in BOILERPLATE_PREFIXES {
            let pl = prefix.to_ascii_lowercase();
            if low.starts_with(&pl) {
                let byte_len = prefix.len();
                // Careful with UTF-8 case folding: match char count
                let char_len = prefix.chars().count();
                let cut = s
                    .char_indices()
                    .nth(char_len)
                    .map(|(idx, _)| idx)
                    .unwrap_or(byte_len.min(s.len()));
                s = s[cut..].trim_start();
                stripped_any = true;
                break;
            }
        }
        if !stripped_any && s == prev {
            break;
        }
    }
    s.to_string()
}

pub fn strip_boilerplate(body: &str) -> String {
    let mut kept = Vec::new();
    let mut in_fence = false;
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            kept.push(line.to_string());
            continue;
        }
        if in_fence {
            kept.push(line.to_string());
            continue;
        }
        let cleaned = strip_boilerplate_line(trimmed);
        if !cleaned.is_empty() {
            kept.push(cleaned);
        }
    }
    kept.join("\n").trim().to_string()
}

fn content_tokens(text: &str) -> HashSet<String> {
    tokenize_query(text, &[])
        .into_iter()
        .filter(|t| !is_soft_generic_token(t) && t.chars().count() >= 2)
        .collect()
}

fn token_jaccard(a: &HashSet<String>, b: &HashSet<String>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count();
    let union = a.len() + b.len() - inter;
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

fn is_path_line_anchor(tok: &str) -> bool {
    let Some((left, right)) = tok.rsplit_once(':') else {
        return false;
    };
    if right.is_empty() || !right.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    (left.contains('/') || left.contains('.')) && left.len() >= 4
}

fn is_err_code_anchor(tok: &str) -> bool {
    let clean = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-');
    if clean.len() < 3 {
        return false;
    }
    // HTTP / numeric status codes only when preceded by uppercase/code context elsewhere,
    // or specific error code patterns: E0502, ORA-01000, ERR_FOO, SQLITE_BUSY, 4xx/5xx
    if matches!(clean, "400" | "401" | "403" | "404" | "409" | "429" | "500" | "502" | "503" | "504") {
        return true;
    }
    if (clean.starts_with("ERR_") || clean.starts_with("ERROR_") || clean.starts_with("SQLITE_"))
        && clean.len() >= 6
    {
        return true;
    }
    let bytes = clean.as_bytes();
    if bytes.len() == 5 && bytes[0] == b'E' && bytes[1..].iter().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some((pfx, num)) = clean.split_once('-') {
        if (2..=6).contains(&pfx.len())
            && pfx.bytes().all(|b| b.is_ascii_uppercase())
            && (3..=6).contains(&num.len())
            && num.bytes().all(|b| b.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

/// Checks whether `stripped_body` contains at least 1 verifiable technical entity NOT present in `meta_raw`.
pub fn has_concrete_novel_anchor(stripped_body: &str, meta_raw_lower: &str) -> bool {
    // 1. Fenced code block whose inner body is not already in meta_raw
    if let Some(start) = stripped_body.find("```") {
        if let Some(rest_idx) = stripped_body[start + 3..].find("```") {
            let inner = stripped_body[start + 3..start + 3 + rest_idx]
                .lines()
                .skip(1)
                .collect::<Vec<_>>()
                .join("\n")
                .trim()
                .to_ascii_lowercase();
            if inner.len() >= 4 && !meta_raw_lower.contains(&inner) {
                return true;
            }
        }
    }

    // 2. Backtick spans not present in meta_raw
    let mut rest = stripped_body;
    while let Some(open) = rest.find('`') {
        let after = &rest[open + 1..];
        let Some(close) = after.find('`') else {
            break;
        };
        let span = after[..close].trim();
        let low = span.to_ascii_lowercase();
        if span.len() >= 2 && !meta_raw_lower.contains(&low) {
            return true;
        }
        rest = &after[close + 1..];
    }

    // 3. Key=value assignment not present in meta_raw
    for seg in stripped_body.split(['\n', ';', ',']) {
        if let Some((k, v)) = seg.split_once('=') {
            let kt = k
                .split_whitespace()
                .last()
                .unwrap_or("")
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.' && c != '-');
            let vt = v
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(|c: char| c == '`' || c == '"' || c == '\'' || c == ')' || c == ']');
            if kt.len() >= 2
                && !vt.is_empty()
                && !k.ends_with('!')
                && !k.ends_with('=')
                && !v.starts_with('=')
            {
                let pair_low = format!("{kt}={vt}").to_ascii_lowercase();
                let spaced_low = format!("{kt} = {vt}").to_ascii_lowercase();
                if !meta_raw_lower.contains(&pair_low) && !meta_raw_lower.contains(&spaced_low) {
                    return true;
                }
            }
        }
    }

    // 4. Token-level anchors: --flag, path/file.ext:line, error/status code
    for raw in stripped_body.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '[' | ']' | ',' | ';' | '"' | '\'')) {
        let tok = raw.trim_matches(|c: char| matches!(c, '.' | '`' | '。' | '，' | '；'));
        if tok.is_empty() {
            continue;
        }
        let low = tok.to_ascii_lowercase();
        if tok.starts_with("--")
            && tok.len() >= 4
            && tok[2..].chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && !meta_raw_lower.contains(&low)
        {
            return true;
        }
        if is_path_line_anchor(tok) && !meta_raw_lower.contains(&low) {
            return true;
        }
        if is_err_code_anchor(tok) && !meta_raw_lower.contains(&low) {
            return true;
        }
    }

    false
}

/// Evaluate whether `body` adds real information beyond `title`, `summary`, `why_context`, `paths`, `symbols`.
/// CRITICAL: `T_meta` and `meta_raw` MUST include `paths` and `symbols` so boilerplate templates
/// repeating paths/symbols are caught reliably.
pub fn evaluate_body_information_gain(
    title: &str,
    summary: &str,
    why_context: &str,
    body: &str,
    paths: &[String],
    symbols: &[String],
) -> BodyInfoGainReport {
    let why_toks = content_tokens(why_context);
    let sum_toks = content_tokens(summary);
    let why_summary_jaccard = token_jaccard(&why_toks, &sum_toks);

    if body.trim().is_empty() {
        return BodyInfoGainReport {
            raw_body_empty: true,
            stripped_body: String::new(),
            containment: 0.0,
            novelty_ratio: 0.0,
            novel_tokens: 0,
            has_concrete_anchor: false,
            why_summary_jaccard,
            low_info_gain: false,
        };
    }

    let stripped = strip_boilerplate(body);
    let paths_joined = paths.join(" ");
    let symbols_joined = symbols.join(" ");
    let meta_raw_lower = format!(
        "{} {} {} {} {}",
        title, summary, why_context, paths_joined, symbols_joined
    )
    .to_ascii_lowercase();

    let mut t_meta = content_tokens(title);
    t_meta.extend(sum_toks);
    t_meta.extend(why_toks);
    t_meta.extend(content_tokens(&paths_joined));
    t_meta.extend(content_tokens(&symbols_joined));

    if stripped.is_empty() {
        return BodyInfoGainReport {
            raw_body_empty: false,
            stripped_body: stripped,
            containment: 1.0,
            novelty_ratio: 0.0,
            novel_tokens: 0,
            has_concrete_anchor: false,
            why_summary_jaccard,
            low_info_gain: true,
        };
    }

    let t_body = content_tokens(&stripped);
    let has_anchor = has_concrete_novel_anchor(&stripped, &meta_raw_lower);

    if t_body.is_empty() {
        let low = !has_anchor;
        return BodyInfoGainReport {
            raw_body_empty: false,
            stripped_body: stripped,
            containment: if low { 1.0 } else { 0.0 },
            novelty_ratio: 0.0,
            novel_tokens: 0,
            has_concrete_anchor: has_anchor,
            why_summary_jaccard,
            low_info_gain: low,
        };
    }

    let overlap = t_body.intersection(&t_meta).count();
    let novel = t_body.len().saturating_sub(overlap);
    let containment = overlap as f64 / t_body.len() as f64;
    let novelty_ratio = novel as f64 / t_body.len() as f64;

    let low_info_gain = containment >= 0.85
        || (novel < 4 && !has_anchor)
        || (novelty_ratio < 0.25 && novel < 8 && !has_anchor);

    BodyInfoGainReport {
        raw_body_empty: false,
        stripped_body: stripped,
        containment,
        novelty_ratio,
        novel_tokens: novel,
        has_concrete_anchor: has_anchor,
        why_summary_jaccard,
        low_info_gain,
    }
}

/// Interactive `record` policy: strip body when `containment >= 0.85`, warn otherwise.
pub fn apply_interactive_body_gate(
    title: &str,
    summary: &str,
    why_context: &str,
    body: &str,
    paths: &[String],
    symbols: &[String],
) -> BodyGateVerdict {
    let rep = evaluate_body_information_gain(title, summary, why_context, body, paths, symbols);
    if !rep.low_info_gain {
        return BodyGateVerdict::Accept {
            body: body.trim().to_string(),
            warning: None,
        };
    }
    if rep.containment >= 0.85 {
        BodyGateVerdict::Accept {
            body: String::new(),
            warning: Some(format!(
                "BODY_STRIPPED_LOW_INFO_GAIN: containment={:.2}, novel_tokens={}",
                rep.containment, rep.novel_tokens
            )),
        }
    } else {
        BodyGateVerdict::Accept {
            body: body.trim().to_string(),
            warning: Some(format!(
                "LOW_INFO_GAIN_BODY: containment={:.2}, novel_tokens={}, has_anchor={}",
                rep.containment, rep.novel_tokens, rep.has_concrete_anchor
            )),
        }
    }
}

/// Strict `commit_dream` policy: hard-reject template parrots and tautological why_context.
pub fn apply_dream_body_gate(
    title: &str,
    summary: &str,
    why_context: &str,
    body: &str,
    paths: &[String],
    symbols: &[String],
) -> BodyGateVerdict {
    let rep = evaluate_body_information_gain(title, summary, why_context, body, paths, symbols);
    if !rep.raw_body_empty && rep.containment >= 0.85 && rep.why_summary_jaccard >= 0.85 {
        return BodyGateVerdict::Reject {
            code: "REJECTED_TEMPLATE_PARROT",
            reason: format!(
                "dream body parrots metadata (containment={:.2}) and why_context parrots summary (jaccard={:.2})",
                rep.containment, rep.why_summary_jaccard
            ),
        };
    }
    if !why_context.trim().is_empty() && rep.why_summary_jaccard >= 0.85 {
        return BodyGateVerdict::Reject {
            code: "REJECTED_TAUTOLOGICAL_WHY",
            reason: format!(
                "why_context parrots summary (jaccard={:.2})",
                rep.why_summary_jaccard
            ),
        };
    }
    if rep.low_info_gain {
        return BodyGateVerdict::Accept {
            body: String::new(),
            warning: Some(format!(
                "DREAM_BODY_STRIPPED_LOW_INFO_GAIN: containment={:.2}, novel_tokens={}",
                rep.containment, rep.novel_tokens
            )),
        };
    }
    BodyGateVerdict::Accept {
        body: body.trim().to_string(),
        warning: None,
    }
}

fn text_mentions_slug_outside_dotpath(low: &str, slug_low: &str) -> bool {
    if slug_low.len() < 2 {
        return false;
    }
    let mut from = 0;
    while let Some(rel) = low[from..].find(slug_low) {
        let start = from + rel;
        let end = start + slug_low.len();
        let prev = low[..start].chars().next_back();
        let next = low[end..].chars().next();
        // Ignore `~/.gemini/` or `/.config/` style host dotfiles matching a short project slug
        let is_dotpath = prev == Some('.');
        let left_ok = !is_dotpath && prev.map_or(true, |c| !c.is_alphanumeric() && c != '_');
        let right_ok = next.map_or(true, |c| !c.is_alphanumeric() && c != '_');
        if left_ok && right_ok {
            return true;
        }
        from = start + slug_low.chars().next().map(char::len_utf8).unwrap_or(1);
    }
    false
}

/// Detect project-scoped memories that actually describe host/machine-global toolchain config.
/// NOTE: Does NOT require `symbols.is_empty()` because real misplaced global memories often carry symbols.
#[allow(clippy::too_many_arguments)]
pub fn check_scope_mismatch(
    scope: Scope,
    root_path: &str,
    clean_paths: &[String],
    title: &str,
    summary: &str,
    why_context: &str,
    body: &str,
    slug: &str,
) -> ScopeMismatchReport {
    if scope != Scope::Project {
        return ScopeMismatchReport {
            mismatched: false,
            signal: "none",
            reason: String::new(),
        };
    }

    let root = Path::new(root_path);
    let root_readable = ag_mem_store::is_root_readable(root_path);
    let any_path_exists_in_repo = !root_path.is_empty()
        && (!root_readable
            || clean_paths.iter().any(|p| {
                let trimmed = p.trim();
                !trimmed.is_empty()
                    && trimmed != "."
                    && ag_mem_store::resolve_contained_path(root, trimmed).is_some_and(|full| {
                        std::fs::symlink_metadata(&full)
                            .is_ok_and(|m| !m.file_type().is_symlink())
                    })
            }));

    if !clean_paths.is_empty() && any_path_exists_in_repo {
        return ScopeMismatchReport {
            mismatched: false,
            signal: "none",
            reason: String::new(),
        };
    }

    let combined_low = format!("{title}\n{summary}\n{why_context}\n{body}").to_ascii_lowercase();

    // Signal A: host-specific path markers with no existing repo-relative path
    let mut matched_host_paths = Vec::new();
    for marker in HOST_PATH_MARKERS {
        if combined_low.contains(marker) {
            matched_host_paths.push(*marker);
        }
    }
    if !matched_host_paths.is_empty() {
        return ScopeMismatchReport {
            mismatched: true,
            signal: "host_path",
            reason: format!(
                "references host path(s) [{}] without existing repo-relative paths; consider scope='global'",
                matched_host_paths.join(", ")
            ),
        };
    }

    // Signal B: >= 2 global toolchain keywords and no explicit mention of project slug / repo dir name
    let repo_dir_name = root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let slug_low = slug.trim().to_ascii_lowercase();
    let mentions_project = text_mentions_slug_outside_dotpath(&combined_low, &slug_low)
        || (!repo_dir_name.is_empty()
            && repo_dir_name != slug_low
            && text_mentions_slug_outside_dotpath(&combined_low, &repo_dir_name));

    if !mentions_project {
        let hits: Vec<&str> = GLOBAL_TOOLCHAIN_KEYWORDS
            .iter()
            .copied()
            .filter(|kw| combined_low.contains(kw))
            .take(4)
            .collect();
        if hits.len() >= 2 {
            return ScopeMismatchReport {
                mismatched: true,
                signal: "global_toolchain",
                reason: format!(
                    "contains {} global toolchain keywords [{}] without repo-relative paths or project mention; consider scope='global'",
                    hits.len(),
                    hits.join(", ")
                ),
            };
        }
    }

    ScopeMismatchReport {
        mismatched: false,
        signal: "none",
        reason: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_boilerplate_with_paths_and_symbols_in_meta() {
        let title = "票据作废并发锁约束";
        let summary = "作废接口必须先按单据ID加分布式锁";
        let why = "防止重复冲红产生负余额";
        let paths = vec!["src/billing/VoidService.java".to_string()];
        let symbols = vec!["VoidService#voidBill".to_string()];
        let body = "要点与约束：作废接口必须先按单据ID加分布式锁\n背景与原因：防止重复冲红产生负余额\n关键路径：src/billing/VoidService.java\n关键符号：VoidService#voidBill";
        let rep = evaluate_body_information_gain(title, summary, why, body, &paths, &symbols);
        assert!(rep.low_info_gain, "expected low_info_gain, got {rep:?}");
        assert!(rep.containment >= 0.85, "expected containment>=0.85, got {rep:?}");
    }

    #[test]
    fn accepts_body_with_novel_concrete_anchor() {
        let title = "票据作废并发锁约束";
        let summary = "作废接口必须加锁";
        let why = "防重复冲红";
        let body = "锁键格式 `bill:void:{id}`，TTL 30s，失败返回 HTTP 409。";
        let rep = evaluate_body_information_gain(title, summary, why, body, &[], &[]);
        assert!(!rep.low_info_gain, "unexpected low_info_gain: {rep:?}");
        assert!(rep.has_concrete_anchor);
    }

    #[test]
    fn detects_scope_mismatch_even_with_symbols() {
        let rep = check_scope_mismatch(
            Scope::Project,
            "/tmp/nonexistent-empty-gemini",
            &[],
            "Homebrew 代理配置",
            "~/.config/tools 与 /opt/homebrew/bin 需走代理",
            "本机环境限制",
            "",
            "gemini",
        );
        assert!(rep.mismatched);
        assert_eq!(rep.signal, "host_path");
    }
}
