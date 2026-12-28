/// Pure lexical extractor for explicit POSIX absolute paths and `file://` URIs in prose,
/// suppressing paths preceded within a short negation window (e.g. "do not touch /path").
pub fn extract_explicit_paths_from_text(text: &str) -> Vec<String> {
    const SYSTEM_SKIP_PREFIXES: &[&str] = &[
        "/dev/",
        "/proc/",
        "/sys/",
        "/usr/bin/",
        "/usr/lib/",
        "/usr/sbin/",
        "/bin/",
        "/sbin/",
        "/etc/",
        "/opt/homebrew/",
        "/System/",
        "/Library/",
    ];
    const NEGATION_MARKERS: &[&str] = &[
        "do not touch",
        "don't touch",
        "do not modify",
        "don't modify",
        "do not edit",
        "don't edit",
        "do not change",
        "don't change",
        "never touch",
        "ignore ",
        "skip ",
        "exclude ",
        "not in ",
        "不要改",
        "不要修改",
        "不要动",
        "勿动",
        "别改",
        "别动",
        "忽略",
        "跳过",
        "排除",
        "不是",
    ];

    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        // Recognize `file:///...`
        let (path_start, is_file_uri) = if text[i..].starts_with("file://") {
            let after = i + 7;
            if after < len && bytes[after] == b'/' {
                (after, true)
            } else {
                i += 1;
                continue;
            }
        } else if bytes[i] == b'/' {
            // Ensure leading `/` is a token boundary, not inside URL/word like `foo/bar` or `https://`
            let prev_ok = if i == 0 {
                true
            } else {
                let prev = text[..i].chars().next_back().unwrap_or(' ');
                matches!(
                    prev,
                    ' ' | '\t' | '\n' | '\r' | '(' | '[' | '{' | '"' | '\'' | '`' | ',' | ';' | ':' | '='
                )
            };
            if !prev_ok {
                i += 1;
                continue;
            }
            // Skip `//` comments or protocol slashes
            if i + 1 < len && bytes[i + 1] == b'/' {
                i += 2;
                continue;
            }
            (i, false)
        } else {
            let ch = text[i..].chars().next().unwrap();
            i += ch.len_utf8();
            continue;
        };

        let mut end = path_start;
        while end < len {
            let ch = text[end..].chars().next().unwrap();
            if ch.is_whitespace()
                || matches!(
                    ch,
                    '"' | '\'' | '`' | ')' | ']' | '}' | '>' | '<' | ',' | ';' | '|' | '*' | '?'
                )
            {
                break;
            }
            end += ch.len_utf8();
        }

        let raw_slice = &text[path_start..end];
        let mut cleaned = raw_slice
            .trim_end_matches('.')
            .trim_end_matches(':')
            .to_string();
        cleaned = strip_line_anchor(&cleaned);
        if is_file_uri {
            cleaned = cleaned.replace("%20", " ");
        }

        let is_valid_abs = cleaned.len() >= 4
            && cleaned.starts_with('/')
            && cleaned.matches('/').count() >= 2
            && !cleaned.contains("://")
            && !SYSTEM_SKIP_PREFIXES.iter().any(|p| cleaned.starts_with(p));

        if is_valid_abs {
            // Check short negation window before match start
            let win_start = floor_char_boundary(text, i.saturating_sub(64));
            let prefix_raw = &text[win_start..i];
            // Restrict window to current clause/sentence so earlier sentences don't mask later paths
            let clause_prefix = prefix_raw
                .rsplit(['.', '!', '?', '。', '！', '？', '\n', ';', '；'])
                .next()
                .unwrap_or(prefix_raw);
            let clause_low = clause_prefix.to_ascii_lowercase();
            let negated = NEGATION_MARKERS
                .iter()
                .any(|m| clause_low.contains(m) || clause_prefix.contains(m));

            if !negated && !out.contains(&cleaned) {
                out.push(cleaned);
            }
        }

        i = end.max(i + 1);
    }
    out
}

fn strip_line_anchor(s: &str) -> String {
    // Strip `#L123` / `#L12-L34`
    if let Some(pos) = s.rfind("#L") {
        let rest = &s[pos + 2..];
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit() || c == '-' || c == 'L') {
            return s[..pos].to_string();
        }
    }
    // Strip trailing `:123` or `:123:45`
    let mut cur = s;
    for _ in 0..2 {
        if let Some(pos) = cur.rfind(':') {
            let tail = &cur[pos + 1..];
            if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) {
                cur = &cur[..pos];
                continue;
            }
        }
        break;
    }
    cur.to_string()
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_abs_and_file_uris_while_respecting_negation_and_anchors() {
        let txt = "Fix /Users/panpan/work/projects/ag-memory/src/lib.rs:42 and file:///Users/panpan/work/projects/ag-memory/Cargo.toml#L10-L12 (do NOT touch /Users/panpan/work/projects/bdcgl_new/pom.xml). Also ignore /opt/homebrew/bin/cargo and 不要修改 /Users/panpan/work/projects/zk-new/README.md.";
        let paths = extract_explicit_paths_from_text(txt);
        assert_eq!(
            paths,
            vec![
                "/Users/panpan/work/projects/ag-memory/src/lib.rs",
                "/Users/panpan/work/projects/ag-memory/Cargo.toml",
            ]
        );
    }

    #[test]
    fn new_sentence_clears_prior_negation_window() {
        let txt = "Do not touch /Users/panpan/work/projects/bdcgl_new. Now edit /Users/panpan/work/projects/ag-memory/Cargo.toml";
        let paths = extract_explicit_paths_from_text(txt);
        assert_eq!(paths, vec!["/Users/panpan/work/projects/ag-memory/Cargo.toml"]);
    }
}
