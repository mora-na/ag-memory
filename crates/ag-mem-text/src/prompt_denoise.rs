use crate::tokenizer::is_cjk;
use regex::Regex;
use std::sync::LazyLock;

const DENOISE_CHAR_THRESHOLD: usize = 300;
const DENOISE_LINE_THRESHOLD: usize = 5;
const MAX_PATH_HINTS: usize = 8;

static RE_ERROR_SIGNAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(caused by:|error:|fatal:|panic|exception|errno|sqlite_[a-z_]+|\bE[A-Z]{4,}\b|\bHTTP\s+[45]\d\d\b|\[error\]|failed)")
        .expect("valid error signal regex")
});

static RE_TIMESTAMP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
        .expect("valid timestamp regex")
});

static RE_UUID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
        .expect("valid uuid regex")
});

static RE_HEX_ADDR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b0x[0-9a-fA-F]{4,}\b").expect("valid hex regex")
});

static RE_STACK_FRAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*(at\s+|#\d+\s+|\d+:\s*0x|\.\.\.\s+\d+\s+more|File\s+".*",\s+line\s+\d+)"#)
        .expect("valid stack frame regex")
});

static RE_LOG_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(\[?\d{4}-\d{2}-\d{2}|\d{2}:\d{2}:\d{2}|\[?(TRACE|DEBUG|INFO|WARN|ERROR|FATAL)\]?\s)")
        .expect("valid log prefix regex")
});

#[derive(Debug, Clone, Default)]
pub struct DenoisedPrompt {
    /// Natural language intent prose (Zone A, full weight 1.0).
    pub zone_a: String,
    /// Filtered error/anchor lines from code blocks, stack traces, and logs (Zone B, weight 0.85, TF capped at 1).
    pub zone_b_anchors: Vec<String>,
    /// Extracted language-agnostic path/filename hints across both zones.
    pub path_hints: Vec<String>,
    /// Combined text ready for query tokenization (`zone_a + "\n" + zone_b_anchors`).
    pub denoised_text: String,
    /// Ratio of CJK characters to total alphanumeric/CJK characters in Zone A (or full text if empty).
    pub cjk_ratio: f64,
    pub was_denoised: bool,
}

fn is_boilerplate_frame(line: &str) -> bool {
    const BOILERPLATE: &[&str] = &[
        "java.lang.",
        "sun.reflect.",
        "jdk.internal.",
        "org.springframework.cglib.",
        "org.springframework.aop.",
        "node_modules/",
        "std::rt::",
        "tokio::runtime::",
        "core::ops::function::",
        "__rust_begin_short_backtrace",
    ];
    BOILERPLATE.iter().any(|b| line.contains(b))
}

fn strip_volatile_log_noise(line: &str) -> String {
    let s = RE_TIMESTAMP.replace_all(line, " ");
    let s = RE_UUID.replace_all(&s, " ");
    let s = RE_HEX_ADDR.replace_all(&s, " ");
    s.trim().to_string()
}

fn is_log_or_trace_line(line: &str) -> bool {
    RE_STACK_FRAME.is_match(line) || RE_LOG_PREFIX.is_match(line)
}

/// Language-agnostic structural path & filename hint extractor.
/// Replaces hardcoded 11-extension checks with path shape, well-known build/infra filenames,
/// and broad polyglot extension recognition.
pub fn extract_path_hints(text: &str) -> Vec<String> {
    const WELL_KNOWN_FILES: &[&str] = &[
        "Dockerfile",
        "Containerfile",
        "Makefile",
        "CMakeLists.txt",
        "Justfile",
        "Cargo.toml",
        "Cargo.lock",
        "package.json",
        "pnpm-lock.yaml",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "go.mod",
        "go.sum",
        "pyproject.toml",
        "requirements.txt",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
        "tsconfig.json",
        "vite.config.ts",
        "vite.config.js",
        "sidecar.json",
        "config.toml",
        "synonyms.toml",
    ];
    const EXTS: &[&str] = &[
        ".rs", ".java", ".kt", ".kts", ".scala", ".go", ".py", ".js", ".mjs", ".cjs", ".ts",
        ".tsx", ".jsx", ".vue", ".svelte", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp",
        ".cs", ".fs", ".rb", ".php", ".swift", ".m", ".mm", ".ex", ".exs", ".erl", ".hs", ".lua",
        ".sh", ".bash", ".zsh", ".fish", ".ps1", ".sql", ".toml", ".json", ".jsonc", ".yaml",
        ".yml", ".xml", ".ini", ".cfg", ".conf", ".env", ".md", ".txt", ".tf", ".tfvars",
        ".hcl", ".proto", ".graphql", ".gql", ".gradle", ".cmake", ".nix", ".css", ".scss",
        ".less", ".html", ".tmpl", ".j2",
    ];

    let mut out = Vec::new();
    for raw in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                ',' | ';'
                    | '"'
                    | '\''
                    | '`'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '<'
                    | '>'
                    | '，'
                    | '。'
                    | '：'
                    | '；'
                    | '、'
                    | '|'
            )
    }) {
        let tok = raw
            .trim_matches(|c: char| matches!(c, ':' | '.' | '*' | '!' | '?'))
            .split('#')
            .next()
            .unwrap_or("");
        // Strip trailing :line or :line:col
        let cleaned = match tok.find(':') {
            Some(pos) if tok[pos + 1..].chars().all(|c| c.is_ascii_digit() || c == ':') => {
                &tok[..pos]
            }
            _ => tok,
        };
        if cleaned.len() < 3 || cleaned.len() > 140 {
            continue;
        }
        if cleaned.starts_with("http://")
            || cleaned.starts_with("https://")
            || cleaned.starts_with("file://")
            || cleaned.starts_with("memory://")
            || cleaned.contains("://")
        {
            continue;
        }
        // Reject bare slash commands like `/boost`, `/plan`
        if cleaned.starts_with('/') && !cleaned[1..].contains('/') && !cleaned.contains('.') {
            continue;
        }

        let lower = cleaned.to_ascii_lowercase();
        let file_name = cleaned.rsplit('/').next().unwrap_or(cleaned);
        let has_slash_path = cleaned.contains('/')
            && cleaned
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/_-.@+".contains(&b))
            && !cleaned.starts_with("//")
            && cleaned.split('/').filter(|s| !s.is_empty()).count() >= 2;
        let is_well_known = WELL_KNOWN_FILES
            .iter()
            .any(|wk| file_name.eq_ignore_ascii_case(wk));
        let has_ext = EXTS.iter().any(|ext| lower.ends_with(ext));

        if (has_slash_path || is_well_known || has_ext) && !out.iter().any(|x| x == cleaned) {
            out.push(cleaned.to_string());
            if out.len() >= MAX_PATH_HINTS {
                break;
            }
        }
    }
    out
}

pub fn compute_cjk_ratio(text: &str) -> f64 {
    let mut cjk = 0usize;
    let mut total = 0usize;
    for ch in text.chars() {
        if is_cjk(ch) {
            cjk += 1;
            total += 1;
        } else if ch.is_ascii_alphanumeric() {
            total += 1;
        }
    }
    if total == 0 {
        0.0
    } else {
        (cjk as f64 / total as f64).clamp(0.0, 1.0)
    }
}

/// Stage 0 natural-prompt denoiser for `NaturalPrompt` mode (`PreInvocation`).
/// Separates prose intent (Zone A) from fenced code blocks / stack traces / logs (Zone B)
/// so pasted 40-line stack traces neither blow up `last_topic_tokens` nor drown root-cause tokens.
pub fn preprocess_natural_prompt(raw: &str) -> DenoisedPrompt {
    let path_hints = extract_path_hints(raw);
    let char_len = raw.chars().count();
    let lines: Vec<&str> = raw.lines().collect();

    if char_len <= DENOISE_CHAR_THRESHOLD && lines.len() < DENOISE_LINE_THRESHOLD {
        let trimmed = raw.trim().to_string();
        return DenoisedPrompt {
            cjk_ratio: compute_cjk_ratio(&trimmed),
            denoised_text: trimmed.clone(),
            zone_a: trimmed,
            zone_b_anchors: Vec::new(),
            path_hints,
            was_denoised: false,
        };
    }

    let mut zone_a_lines: Vec<String> = Vec::new();
    let mut zone_b_lines: Vec<&str> = Vec::new();
    let mut in_fence = false;

    for line in &lines {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || is_log_or_trace_line(line) {
            if !trimmed.is_empty() {
                zone_b_lines.push(trimmed);
            }
        } else if !trimmed.is_empty() {
            zone_a_lines.push(trimmed.to_string());
        }
    }

    let mut zone_b_anchors: Vec<String> = Vec::new();
    if !zone_b_lines.is_empty() {
        let n = zone_b_lines.len();
        let mut seen = std::collections::HashSet::new();
        let push_anchor = |l: &str, out: &mut Vec<String>, seen: &mut std::collections::HashSet<String>| {
            if is_boilerplate_frame(l) {
                return;
            }
            let clean = strip_volatile_log_noise(l);
            if !clean.is_empty() && seen.insert(clean.clone()) {
                out.push(clean);
            }
        };
        // First 3 lines
        for l in zone_b_lines.iter().take(3) {
            push_anchor(l, &mut zone_b_anchors, &mut seen);
        }
        // Error signal lines anywhere in Zone B (up to 10 extra)
        for l in zone_b_lines.iter().skip(3).take(n.saturating_sub(6)) {
            if RE_ERROR_SIGNAL.is_match(l) && zone_b_anchors.len() < 13 {
                push_anchor(l, &mut zone_b_anchors, &mut seen);
            }
        }
        // Last 3 lines
        if n > 3 {
            for l in zone_b_lines.iter().skip(n.saturating_sub(3)) {
                push_anchor(l, &mut zone_b_anchors, &mut seen);
            }
        }
    }

    let was_denoised = !zone_b_lines.is_empty() && zone_b_anchors.len() < zone_b_lines.len();
    let zone_a = zone_a_lines.join("\n");
    let mut combined = String::new();
    if !zone_a.is_empty() {
        combined.push_str(&zone_a);
    }
    if !zone_b_anchors.is_empty() {
        if !combined.is_empty() {
            combined.push('\n');
        }
        combined.push_str(&zone_b_anchors.join("\n"));
    }
    let ratio_src = if !zone_a.is_empty() { &zone_a } else { &combined };

    DenoisedPrompt {
        cjk_ratio: compute_cjk_ratio(ratio_src),
        zone_a,
        zone_b_anchors,
        path_hints,
        denoised_text: combined,
        was_denoised,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denoises_40_line_stacktrace_keeping_root_cause() {
        let mut lines = vec![
            "为什么写入时一直报错？请帮忙排查根因".to_string(),
            "```text".to_string(),
            "2026-12-26T10:15:33.123Z ERROR [worker] failed to commit tx 0x7fff1234abcd uuid=550e8400-e29b-41d4-a716-446655440000".to_string(),
        ];
        for i in 0..35 {
            lines.push(format!("    at java.lang.Thread.run(Thread.java:{})", 100 + i));
        }
        lines.push("Caused by: SQLITE_BUSY: database is locked in crates/ag-mem-store/src/runtime.rs:42".to_string());
        lines.push("    at tokio::runtime::scheduler::multi_thread::worker::run".to_string());
        lines.push("    at ag_memory::hooks::persist_state".to_string());
        lines.push("```".to_string());
        let raw = lines.join("\n");

        let d = preprocess_natural_prompt(&raw);
        assert!(d.was_denoised);
        assert!(d.zone_a.contains("排查根因"));
        let joined = d.zone_b_anchors.join("\n");
        assert!(joined.contains("SQLITE_BUSY"));
        assert!(!joined.contains("java.lang.Thread"));
        assert!(!joined.contains("tokio::runtime"));
        assert!(!joined.contains("0x7fff1234abcd"));
        assert!(!joined.contains("550e8400-e29b-41d4-a716-446655440000"));
        assert!(d.path_hints.iter().any(|p| p.contains("crates/ag-mem-store/src/runtime.rs")));
    }

    #[test]
    fn extract_path_hints_handles_polyglot_and_skips_slash_cmds() {
        let text = "/boost check cmd/server/main.go, Dockerfile, build.gradle.kts, infra/vpc.tf, proto/auth.proto and https://example.com/a/b.rs";
        let hints = extract_path_hints(text);
        assert!(hints.contains(&"cmd/server/main.go".to_string()));
        assert!(hints.contains(&"Dockerfile".to_string()));
        assert!(hints.contains(&"build.gradle.kts".to_string()));
        assert!(hints.contains(&"infra/vpc.tf".to_string()));
        assert!(hints.contains(&"proto/auth.proto".to_string()));
        assert!(!hints.iter().any(|h| h == "/boost"));
        assert!(!hints.iter().any(|h| h.contains("example.com")));
    }
}
