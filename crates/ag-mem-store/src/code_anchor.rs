use crate::git_ctx::resolve_contained_path;
use ag_mem_types::{now_ts, sha256_hex, AnchorKind, DriftStatus, MemoryAnchorRecord};
use serde::{Deserialize, Serialize};
use std::cell::OnceCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

pub const MAX_ANCHOR_FILE_BYTES: usize = 1024 * 1024; // 1 MiB cap

#[derive(Debug, Clone)]
pub struct AnchorExtract {
    pub hash: String,
    pub start_line: i64,
    pub end_line: i64,
    pub compact_skeleton: Option<String>,
    pub skeleton_truncated: bool,
    pub skeleton_fields_omitted: bool,
    pub omitted_field_tokens: Vec<String>,
}

impl AnchorExtract {
    fn plain(hash: String, start_line: i64, end_line: i64) -> Self {
        Self {
            hash,
            start_line,
            end_line,
            compact_skeleton: None,
            skeleton_truncated: false,
            skeleton_fields_omitted: false,
            omitted_field_tokens: Vec::new(),
        }
    }
}

#[derive(Debug)]
struct CachedSource {
    src: Arc<str>,
    lang: Lang,
    masked: OnceCell<Arc<[u8]>>,
    java_types: OnceCell<Vec<JavaTypeSpan>>,
    rust_impls: OnceCell<Vec<(String, usize, usize)>>,
}

impl CachedSource {
    fn new(src: String, lang: Lang) -> Self {
        Self {
            src: Arc::from(src),
            lang,
            masked: OnceCell::new(),
            java_types: OnceCell::new(),
            rust_impls: OnceCell::new(),
        }
    }

    fn masked(&self) -> &[u8] {
        self.masked
            .get_or_init(|| Arc::from(mask_non_code(&self.src, self.lang)))
            .as_ref()
    }

    fn java_types(&self) -> &[JavaTypeSpan] {
        self.java_types
            .get_or_init(|| find_java_enclosing_types(self.masked()))
            .as_slice()
    }

    fn rust_impls(&self) -> &[(String, usize, usize)] {
        self.rust_impls
            .get_or_init(|| find_rust_impl_blocks(self.masked()))
            .as_slice()
    }
}

/// Single-request stack-owned cache for source reads, symlink/stat checks, and lazy lexical parses.
/// Ensures each file is read from disk and masked at most once per request/phase.
#[derive(Debug, Default)]
pub struct AnchorScanCache {
    files: HashMap<String, Result<CachedSource, String>>,
    disk_reads: usize,
    mask_ops: usize,
}

impl AnchorScanCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn disk_reads(&self) -> usize {
        self.disk_reads
    }

    pub fn mask_ops(&self) -> usize {
        self.mask_ops
    }

    fn cache_key(root: &Path, rel: &str) -> String {
        format!("{}::{}", root.display(), rel.trim())
    }

    fn load_file(&mut self, root: &Path, rel: &str) -> Result<&CachedSource, String> {
        let key = Self::cache_key(root, rel);
        if !self.files.contains_key(&key) {
            self.disk_reads += 1;
            let loaded = read_file_safe_utf8(root, rel).map(|s| {
                let lang = Lang::from_path(rel);
                CachedSource::new(s, lang)
            });
            self.files.insert(key.clone(), loaded);
        }
        match self.files.get(&key).expect("inserted above") {
            Ok(cs) => Ok(cs),
            Err(e) => Err(e.clone()),
        }
    }

    pub fn read_source(&mut self, root: &Path, rel: &str) -> Result<Arc<str>, String> {
        self.load_file(root, rel).map(|cs| Arc::clone(&cs.src))
    }
}

#[derive(Debug, Clone)]
pub struct BuiltAnchors {
    pub anchors: Vec<MemoryAnchorRecord>,
    pub missing_paths: Vec<String>,
    pub unresolved_symbols: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModifiedAnchorInfo {
    pub rel_path: String,
    pub symbol_name: String,
    pub anchor_kind: AnchorKind,
    pub stored_hash: String,
    pub live_hash: String,
    pub live_line: i64,
    #[serde(default)]
    pub end_line: i64,
    #[serde(default)]
    pub compact_skeleton: Option<String>,
    #[serde(default)]
    pub skeleton_truncated: bool,
    #[serde(default)]
    pub skeleton_fields_omitted: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub omitted_field_tokens: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AnchorVerifyReport {
    pub drift_status: DriftStatus,
    pub details: Vec<String>,
    pub missing_paths: Vec<String>,
    pub missing_aux_paths: Vec<String>,
    pub missing_symbols: Vec<String>,
    pub modified_symbols: Vec<String>,
    pub modified_files: Vec<String>,
    pub modified_entries: Vec<ModifiedAnchorInfo>,
    /// Live `(anchor_id, start_line, end_line)` for unchanged precise anchors whose line numbers shifted.
    pub shifted_spans: Vec<(i64, i64, i64)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Java,
    Rust,
    JsTs,
    Vue,
    Python,
    Properties,
    Toml,
    Json,
    Yaml,
    XmlHtml,
    Shell,
    Sql,
    Markdown,
    Other,
}

impl Lang {
    pub fn from_path(path: &str) -> Self {
        let ext = Path::new(path)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        match ext.as_str() {
            "java" | "kt" | "scala" => Self::Java,
            "rs" => Self::Rust,
            "js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx" => Self::JsTs,
            "vue" => Self::Vue,
            "py" => Self::Python,
            "properties" => Self::Properties,
            "toml" => Self::Toml,
            "json" => Self::Json,
            "yml" | "yaml" => Self::Yaml,
            "xml" | "html" | "htm" | "svg" => Self::XmlHtml,
            "sh" | "bash" | "zsh" => Self::Shell,
            "sql" => Self::Sql,
            "md" | "markdown" => Self::Markdown,
            _ => Self::Other,
        }
    }

    fn is_code_block_lang(self) -> bool {
        matches!(self, Self::Java | Self::Rust | Self::JsTs | Self::Vue | Self::Python)
    }

    fn is_config_lang(self) -> bool {
        matches!(self, Self::Properties | Self::Toml | Self::Json | Self::Yaml)
    }
}

fn path_has_symlink_component(root: &Path, rel: &str) -> bool {
    let Some(norm) = crate::git_ctx::normalize_rel_path(rel, None) else {
        return false;
    };
    if norm == "." {
        return false;
    }
    let mut cur = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    for comp in Path::new(&norm).components() {
        cur.push(comp.as_os_str());
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return true;
            }
        }
    }
    false
}

/// Safe read of a regular non-symlink file capped at `MAX_ANCHOR_FILE_BYTES`.
/// Rejects symlinks at ANY component and post-canonicalization secret paths.
fn read_file_safe_utf8(root: &Path, rel: &str) -> Result<String, String> {
    if path_has_symlink_component(root, rel) {
        return Err("symlink_rejected".to_string());
    }
    let Some(full) = resolve_contained_path(root, rel) else {
        return Err("outside_or_escape".to_string());
    };
    let meta = std::fs::symlink_metadata(&full).map_err(|_| "missing".to_string())?;
    if meta.file_type().is_symlink() {
        return Err("symlink_rejected".to_string());
    }
    if !meta.is_file() {
        return Err("not_regular_file".to_string());
    }
    if let Ok(real_root) = std::fs::canonicalize(root) {
        if let Ok(rel_real) = full.strip_prefix(&real_root) {
            let rr = rel_real.to_string_lossy().replace('\\', "/");
            if ag_mem_text::is_secret_path(&rr) {
                return Err("secret_path".to_string());
            }
        }
    }
    if meta.len() as usize > MAX_ANCHOR_FILE_BYTES {
        return Err("exceeds_1mib_limit".to_string());
    }
    let bytes = std::fs::read(&full).map_err(|_| "read_error".to_string())?;
    String::from_utf8(bytes).map_err(|_| "non_utf8".to_string())
}

fn dir_listing_hash(dir: &Path) -> String {
    let mut entries: Vec<String> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if matches!(
                name.as_str(),
                ".git" | "target" | "node_modules" | "dist" | "build" | "__pycache__"
            ) {
                continue;
            }
            entries.push(name);
        }
    }
    entries.sort();
    short_hash(&entries.join("\n"))
}

fn short_hash(s: &str) -> String {
    sha256_hex(s.as_bytes()).chars().take(16).collect()
}

/// Build semantic-preserving token fingerprint.
/// Strips comments, whitespace/indentation, trailing commas, optional line-end semicolons,
/// and single/double quote style differences, while STRICTLY preserving ALL logical,
/// comparison, and arithmetic operators plus `{ } ( ) [ ]` delimiters.
pub fn token_fingerprint(code: &str, lang: Lang) -> String {
    let toks = lex_semantic_tokens(code, lang);
    short_hash(&toks.join("\x1f"))
}

fn lex_semantic_tokens(src: &str, lang: Lang) -> Vec<String> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut out: Vec<String> = Vec::new();
    let mut brace_stack: Vec<usize> = Vec::new(); // template literal `${...}` brace nesting
    let mut in_template = false;
    let mut last_tok_allows_regex = true;

    let push_op = |tok: String, out: &mut Vec<String>, allow_re: &mut bool| {
        if tok == ";" {
            // Strip optional semicolons to stay resilient to prettier/formatter style churn.
            *allow_re = true;
            return;
        }
        if tok == "," {
            // Deferred trailing comma check handled before closing delimiters.
            out.push(tok);
            *allow_re = true;
            return;
        }
        if matches!(tok.as_str(), "}" | ")" | "]")
            && out.last().map(|s| s.as_str()) == Some(",")
        {
            out.pop();
        }
        *allow_re = matches!(
            tok.as_str(),
            "(" | "["
                | "{"
                | ","
                | ":"
                | "?"
                | "="
                | "=="
                | "!="
                | "<"
                | ">"
                | "<="
                | ">="
                | "&&"
                | "||"
                | "!"
                | "~"
                | "+"
                | "-"
                | "*"
                | "/"
                | "%"
                | "&"
                | "|"
                | "^"
                | "=>"
                | "->"
        );
        out.push(tok);
    };

    while i < n {
        if in_template {
            let b = bytes[i];
            if b == b'\\' {
                out.push("T_ESC".to_string());
                i += if i + 1 < n && bytes[i + 1].is_ascii() { 2 } else { 1 };
                continue;
            }
            if b == b'`' {
                in_template = false;
                out.push("`".to_string());
                last_tok_allows_regex = false;
                i += 1;
                continue;
            }
            if b == b'$' && i + 1 < n && bytes[i + 1] == b'{' {
                in_template = false;
                brace_stack.push(0);
                out.push("${".to_string());
                last_tok_allows_regex = true;
                i += 2;
                continue;
            }
            let start = i;
            while i < n && bytes[i] != b'`' && bytes[i] != b'\\' {
                if bytes[i] == b'$' && i + 1 < n && bytes[i + 1] == b'{' {
                    break;
                }
                i += 1;
            }
            let chunk = String::from_utf8_lossy(&bytes[start..i]);
            if !chunk.is_empty() {
                out.push(format!("T:{chunk}"));
            }
            continue;
        }

        let b = bytes[i];
        // Whitespace
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        // XML/HTML comments
        if matches!(lang, Lang::XmlHtml | Lang::Vue)
            && bytes[i..].starts_with(b"<!--")
        {
            if let Some(rel) = src[i + 4..].find("-->") {
                i += 4 + rel + 3;
                continue;
            }
            break;
        }

        // Hash comments (Python / Shell / YAML / Properties)
        if b == b'#'
            && matches!(
                lang,
                Lang::Python | Lang::Shell | Lang::Yaml | Lang::Properties | Lang::Toml
            )
        {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // SQL `--` line comments
        if b == b'-' && i + 1 < n && bytes[i + 1] == b'-' && lang == Lang::Sql {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // `//` line comments
        if b == b'/'
            && i + 1 < n
            && bytes[i + 1] == b'/'
            && matches!(lang, Lang::Java | Lang::Rust | Lang::JsTs | Lang::Vue | Lang::Json)
        {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // `/* ... */` block comments (nested for Rust)
        if b == b'/'
            && i + 1 < n
            && bytes[i + 1] == b'*'
            && matches!(lang, Lang::Java | Lang::Rust | Lang::JsTs | Lang::Vue | Lang::Sql)
        {
            i += 2;
            let mut depth = 1usize;
            while i < n && depth > 0 {
                if lang == Lang::Rust && i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }

        // Rust raw strings r#"..."#
        if lang == Lang::Rust && b == b'r' {
            if let Some((end, content)) = scan_rust_raw_string(src, i) {
                out.push(format!("S:{content}"));
                last_tok_allows_regex = false;
                i = end;
                continue;
            }
        }

        // Triple-quoted strings (Java text block / Python docstring)
        if matches!(lang, Lang::Java | Lang::Python)
            && (bytes[i..].starts_with(b"\"\"\"") || (lang == Lang::Python && bytes[i..].starts_with(b"'''")))
        {
            let delim = &bytes[i..i + 3];
            let start = i + 3;
            i = start;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n && bytes[i + 1].is_ascii() {
                    i += 2;
                    continue;
                }
                if bytes[i..].starts_with(delim) {
                    break;
                }
                i += 1;
            }
            let content = String::from_utf8_lossy(&bytes[start..i.min(n)]);
            out.push(format!("S:{content}"));
            last_tok_allows_regex = false;
            i = (i + 3).min(n);
            continue;
        }

        // Backtick template literal (JS/TS/Vue)
        if b == b'`' && matches!(lang, Lang::JsTs | Lang::Vue) {
            in_template = true;
            out.push("`".to_string());
            i += 1;
            continue;
        }

        // String / char literals (with Rust lifetime guard!)
        if b == b'"' || b == b'\'' {
            if lang == Lang::Rust && b == b'\'' && !is_rust_char_literal(src, i) {
                // Lifetime tick (e.g. 'a, 'static, '_)
                out.push("'".to_string());
                last_tok_allows_regex = false;
                i += 1;
                continue;
            }
            let quote = b;
            let start = i + 1;
            i += 1;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n && bytes[i + 1].is_ascii() {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    break;
                }
                i += 1;
            }
            let content = String::from_utf8_lossy(&bytes[start..i.min(n)]);
            // Normalize single vs double quote style by emitting canonical `S:` token
            out.push(format!("S:{content}"));
            last_tok_allows_regex = false;
            i = (i + 1).min(n);
            continue;
        }

        // JS/TS Regex literal disambiguation
        if b == b'/' && matches!(lang, Lang::JsTs | Lang::Vue) && last_tok_allows_regex {
            if let Some((end, pat)) = scan_js_regex(src, i) {
                out.push(format!("RE:{pat}"));
                last_tok_allows_regex = false;
                i = end;
                continue;
            }
        }

        // Template brace depth tracking
        if b == b'{' && !brace_stack.is_empty() {
            if let Some(top) = brace_stack.last_mut() {
                *top += 1;
            }
        } else if b == b'}' && !brace_stack.is_empty() {
            if let Some(top) = brace_stack.last_mut() {
                if *top == 0 {
                    brace_stack.pop();
                    in_template = true;
                    out.push("}".to_string());
                    i += 1;
                    continue;
                } else {
                    *top -= 1;
                }
            }
        }

        // Two-char semantic operators (byte-slice safe on multi-byte UTF-8)
        if i + 1 < n {
            let two_op = match &bytes[i..i + 2] {
                b"==" => Some("=="),
                b"!=" => Some("!="),
                b"<=" => Some("<="),
                b">=" => Some(">="),
                b"&&" => Some("&&"),
                b"||" => Some("||"),
                b"->" => Some("->"),
                b"=>" => Some("=>"),
                b"::" => Some("::"),
                _ => None,
            };
            if let Some(two) = two_op {
                push_op(two.to_string(), &mut out, &mut last_tok_allows_regex);
                i += 2;
                continue;
            }
        }

        // Single-char semantic operators & delimiters
        if matches!(
            b,
            b'!' | b'~'
                | b'<'
                | b'>'
                | b'='
                | b'+'
                | b'-'
                | b'*'
                | b'/'
                | b'%'
                | b'&'
                | b'|'
                | b'^'
                | b'?'
                | b':'
                | b'{'
                | b'}'
                | b'('
                | b')'
                | b'['
                | b']'
                | b','
                | b';'
                | b'.'
                | b'@'
                | b'#'
        ) {
            push_op((b as char).to_string(), &mut out, &mut last_tok_allows_regex);
            i += 1;
            continue;
        }

        // Identifier / number / UTF-8 word
        let start = i;
        let ch = src[i..].chars().next().unwrap();
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '$' {
            while i < n
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
            }
            let word = &src[start..i];
            last_tok_allows_regex = matches!(
                word,
                "return"
                    | "case"
                    | "throw"
                    | "in"
                    | "of"
                    | "typeof"
                    | "instanceof"
                    | "void"
                    | "delete"
                    | "new"
                    | "else"
                    | "do"
                    | "yield"
                    | "await"
            );
            out.push(word.to_string());
        } else {
            let clen = ch.len_utf8();
            out.push(src[i..i + clen].to_string());
            last_tok_allows_regex = false;
            i += clen;
        }
    }
    out
}

fn is_rust_char_literal(src: &str, quote_pos: usize) -> bool {
    let rest = &src[quote_pos + 1..];
    let mut chars = rest.char_indices();
    let Some((_, first)) = chars.next() else {
        return false;
    };
    if first == '\\' {
        // Escaped char literal: '\n', '\x7f', '\u{1234}'
        let Some((pos2, esc)) = chars.next() else {
            return false;
        };
        if esc == 'u' {
            let after_u = &rest[pos2 + esc.len_utf8()..];
            if let Some(end_brace) = after_u.find('}') {
                return after_u[end_brace + 1..].starts_with('\'');
            }
            return false;
        }
        if esc == 'x' {
            let after_x = &rest[pos2 + 1..];
            return after_x.len() >= 3 && after_x.as_bytes()[2] == b'\'';
        }
        let after = &rest[pos2 + esc.len_utf8()..];
        return after.starts_with('\'');
    }
    // Single char followed immediately by closing quote
    let after = &rest[first.len_utf8()..];
    after.starts_with('\'')
}

fn scan_rust_raw_string(src: &str, pos: usize) -> Option<(usize, &str)> {
    let bytes = src.as_bytes();
    if bytes.get(pos) != Some(&b'r') {
        return None;
    }
    // Check that 'r' is not preceded by ident char
    if pos > 0 && (bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_') {
        return None;
    }
    let mut j = pos + 1;
    let mut hashes = 0usize;
    while j < bytes.len() && bytes[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if bytes.get(j) != Some(&b'"') {
        return None;
    }
    let content_start = j + 1;
    let mut close = String::with_capacity(1 + hashes);
    close.push('"');
    for _ in 0..hashes {
        close.push('#');
    }
    let rel_end = src[content_start..].find(&close)?;
    let content_end = content_start + rel_end;
    Some((content_end + close.len(), &src[content_start..content_end]))
}

fn scan_js_regex(src: &str, slash_pos: usize) -> Option<(usize, &str)> {
    let bytes = src.as_bytes();
    if slash_pos + 1 >= bytes.len() {
        return None;
    }
    let next = bytes[slash_pos + 1];
    if next == b'/' || next == b'*' {
        return None;
    }
    let mut i = slash_pos + 1;
    let mut in_class = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' || b == b'\r' {
            return None;
        }
        if b == b'\\' && i + 1 < bytes.len() && bytes[i + 1].is_ascii() {
            i += 2;
            continue;
        }
        if b == b'[' {
            in_class = true;
        } else if b == b']' {
            in_class = false;
        } else if b == b'/' && !in_class {
            let mut end = i + 1;
            while end < bytes.len() && bytes[end].is_ascii_alphabetic() {
                end += 1;
            }
            return Some((end, &src[slash_pos + 1..i]));
        }
        i += 1;
    }
    None
}

/// Mask comments and string literals with spaces (preserving byte offsets and newlines!)
/// so structural brace/paren matching never gets fooled by `{`, `}`, or keywords in strings/comments.
fn mask_non_code(src: &str, lang: Lang) -> Vec<u8> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut out = bytes.to_vec();
    let mut i = 0usize;
    let mut brace_stack: Vec<usize> = Vec::new();
    let mut in_template = false;
    let mut last_tok_allows_regex = true;

    let mask_range = |buf: &mut [u8], start: usize, end: usize| {
        let len = buf.len();
        for slot in &mut buf[start..end.min(len)] {
            if *slot != b'\n' {
                *slot = b' ';
            }
        }
    };

    while i < n {
        if in_template {
            let b = bytes[i];
            if b == b'\\' {
                let step = if i + 1 < n && bytes[i + 1].is_ascii() { 2 } else { 1 };
                mask_range(&mut out, i, i + step);
                i += step;
                continue;
            }
            if b == b'`' {
                out[i] = b' ';
                in_template = false;
                last_tok_allows_regex = false;
                i += 1;
                continue;
            }
            if b == b'$' && i + 1 < n && bytes[i + 1] == b'{' {
                in_template = false;
                brace_stack.push(0);
                out[i] = b' ';
                out[i + 1] = b' ';
                last_tok_allows_regex = true;
                i += 2;
                continue;
            }
            if b != b'\n' {
                out[i] = b' ';
            }
            i += 1;
            continue;
        }

        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if matches!(lang, Lang::XmlHtml | Lang::Vue) && bytes[i..].starts_with(b"<!--") {
            let end = src[i + 4..].find("-->").map(|r| i + 4 + r + 3).unwrap_or(n);
            mask_range(&mut out, i, end);
            i = end;
            continue;
        }
        if b == b'#' && matches!(lang, Lang::Python | Lang::Shell | Lang::Yaml | Lang::Properties | Lang::Toml) {
            let start = i;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            mask_range(&mut out, start, i);
            continue;
        }
        if b == b'-' && i + 1 < n && bytes[i + 1] == b'-' && lang == Lang::Sql {
            let start = i;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            mask_range(&mut out, start, i);
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'/' && matches!(lang, Lang::Java | Lang::Rust | Lang::JsTs | Lang::Vue) {
            let start = i;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            mask_range(&mut out, start, i);
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' && matches!(lang, Lang::Java | Lang::Rust | Lang::JsTs | Lang::Vue | Lang::Sql) {
            let start = i;
            i += 2;
            let mut depth = 1usize;
            while i < n && depth > 0 {
                if lang == Lang::Rust && i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            mask_range(&mut out, start, i);
            continue;
        }
        if lang == Lang::Rust && b == b'r' {
            if let Some((end, _)) = scan_rust_raw_string(src, i) {
                mask_range(&mut out, i, end);
                last_tok_allows_regex = false;
                i = end;
                continue;
            }
        }
        if matches!(lang, Lang::Java | Lang::Python)
            && (bytes[i..].starts_with(b"\"\"\"") || (lang == Lang::Python && bytes[i..].starts_with(b"'''")))
        {
            let delim = &bytes[i..i + 3];
            let start = i;
            i += 3;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n && bytes[i + 1].is_ascii() {
                    i += 2;
                    continue;
                }
                if bytes[i..].starts_with(delim) {
                    i += 3;
                    break;
                }
                i += 1;
            }
            mask_range(&mut out, start, i);
            last_tok_allows_regex = false;
            continue;
        }
        if b == b'`' && matches!(lang, Lang::JsTs | Lang::Vue) {
            out[i] = b' ';
            in_template = true;
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            if lang == Lang::Rust && b == b'\'' && !is_rust_char_literal(src, i) {
                last_tok_allows_regex = false;
                i += 1;
                continue;
            }
            let quote = b;
            let start = i;
            i += 1;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n && bytes[i + 1].is_ascii() {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            mask_range(&mut out, start, i);
            last_tok_allows_regex = false;
            continue;
        }
        if b == b'/' && matches!(lang, Lang::JsTs | Lang::Vue) && last_tok_allows_regex {
            if let Some((end, _)) = scan_js_regex(src, i) {
                mask_range(&mut out, i, end);
                last_tok_allows_regex = false;
                i = end;
                continue;
            }
        }
        if b == b'{' && !brace_stack.is_empty() {
            if let Some(top) = brace_stack.last_mut() {
                *top += 1;
            }
        } else if b == b'}' && !brace_stack.is_empty() {
            if let Some(top) = brace_stack.last_mut() {
                if *top == 0 {
                    brace_stack.pop();
                    out[i] = b' ';
                    in_template = true;
                    i += 1;
                    continue;
                } else {
                    *top -= 1;
                }
            }
        }

        if b.is_ascii_alphanumeric() || b == b'_' || b == b'$' {
            let start = i;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$') {
                i += 1;
            }
            let w = &src[start..i];
            last_tok_allows_regex = matches!(
                w,
                "return" | "case" | "throw" | "in" | "of" | "typeof" | "instanceof" | "void" | "delete" | "new" | "else" | "do" | "yield" | "await"
            );
        } else {
            last_tok_allows_regex = matches!(
                b,
                b'(' | b'[' | b'{' | b',' | b':' | b'?' | b'=' | b'<' | b'>' | b'&' | b'|' | b'!' | b'~' | b'+' | b'-' | b'*' | b'/' | b'%' | b'^' | b';'
            );
            i += 1;
        }
    }
    out
}

fn byte_to_line(src: &str, byte_pos: usize) -> i64 {
    (src[..byte_pos.min(src.len())]
        .bytes()
        .filter(|&b| b == b'\n')
        .count()
        + 1) as i64
}

fn parse_qualified_symbol(sym: &str) -> (Option<String>, String) {
    let s = sym.trim().trim_end_matches("()");
    if let Some((q, m)) = s.rsplit_once("::") {
        return (Some(q.trim().to_string()), m.trim().to_string());
    }
    if let Some((q, m)) = s.rsplit_once('#') {
        return (Some(q.trim().to_string()), m.trim().to_string());
    }
    if let Some((q, m)) = s.rsplit_once('.') {
        return (Some(q.trim().to_string()), m.trim().to_string());
    }
    (None, s.to_string())
}

fn find_matching_brace(masked: &[u8], open_pos: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, &b) in masked.iter().enumerate().skip(open_pos) {
        if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth -= 1;
            if depth == 0 {
                return Some(idx + 1);
            }
        }
    }
    None
}

fn is_ident_boundary_byte(b: u8) -> bool {
    !(b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}

fn contains_word_in_masked(masked: &[u8], needle: &str) -> Vec<usize> {
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > masked.len() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    let mut i = 0;
    while i + nb.len() <= masked.len() {
        if &masked[i..i + nb.len()] == nb {
            let left_ok = i == 0 || is_ident_boundary_byte(masked[i - 1]);
            let right_ok =
                i + nb.len() == masked.len() || is_ident_boundary_byte(masked[i + nb.len()]);
            if left_ok && right_ok {
                hits.push(i);
            }
            i += nb.len();
        } else {
            i += 1;
        }
    }
    hits
}

/// Find declaration start on the same line by walking backward over modifiers/return type
/// and stopping at statement/block boundaries (`{`, `}`, `;`, or `\n`), preventing single-line
/// sibling methods/impls from polluting the symbol block hash.
fn find_decl_start(src: &str, masked: &[u8], pos: usize) -> usize {
    let mut start = pos;
    while start > 0 {
        let b = masked[start - 1];
        if matches!(b, b'\n' | b'{' | b'}' | b';') {
            break;
        }
        start -= 1;
    }
    while start < pos && src.as_bytes()[start].is_ascii_whitespace() {
        start += 1;
    }
    start
}

/// Walk backwards over contiguous annotation lines (`@Annotation(...)` or `#[...]`)
/// so annotation edits trigger `symbol_modified`.
fn extend_start_with_annotations(src: &str, masked: &[u8], mut decl_pos: usize, marker: u8) -> usize {
    let line_starts: Vec<usize> = std::iter::once(0)
        .chain(src.bytes().enumerate().filter_map(|(i, b)| if b == b'\n' { Some(i + 1) } else { None }))
        .collect();
    let mut cur_line_idx = match line_starts.binary_search(&decl_pos) {
        Ok(i) => i,
        Err(i) => i.saturating_sub(1),
    };
    while cur_line_idx > 0 {
        let prev_start = line_starts[cur_line_idx - 1];
        let prev_end = line_starts[cur_line_idx];
        let prev_trimmed = std::str::from_utf8(&masked[prev_start..prev_end])
            .unwrap_or("")
            .trim();
        if prev_trimmed.is_empty() {
            break;
        }
        // Check if this line starts an annotation or continues a multiline annotation
        let starts_ann = prev_trimmed.as_bytes().first() == Some(&marker)
            || prev_trimmed.ends_with(')')
            || prev_trimmed.ends_with(']')
            || prev_trimmed.ends_with(',')
            || (marker == b'#' && prev_trimmed.starts_with("#["));
        if starts_ann {
            // Walk back until we confirm an annotation marker begins this contiguous block
            let mut probe = cur_line_idx - 1;
            let mut found_marker = prev_trimmed.as_bytes().first() == Some(&marker);
            let mut balance_paren: isize = 0;
            let mut balance_bracket: isize = 0;
            loop {
                let ps = line_starts[probe];
                let pe = line_starts[probe + 1];
                let pt = std::str::from_utf8(&masked[ps..pe]).unwrap_or("").trim();
                for b in pt.bytes() {
                    match b {
                        b')' => balance_paren += 1,
                        b'(' => balance_paren -= 1,
                        b']' => balance_bracket += 1,
                        b'[' => balance_bracket -= 1,
                        _ => {}
                    }
                }
                if pt.as_bytes().first() == Some(&marker) {
                    found_marker = true;
                    break;
                }
                if balance_paren <= 0 && balance_bracket <= 0 {
                    break;
                }
                if probe == 0 {
                    break;
                }
                probe -= 1;
            }
            if found_marker {
                decl_pos = line_starts[probe];
                cur_line_idx = probe;
                continue;
            }
        }
        break;
    }
    decl_pos
}

#[derive(Debug, Clone)]
struct JavaTypeSpan {
    kw: &'static str,
    name: String,
    open_brace: usize,
    end: usize,
}

fn find_java_enclosing_types(masked: &[u8]) -> Vec<JavaTypeSpan> {
    let mut out = Vec::new();
    for kw in ["class", "interface", "enum", "record"] {
        for pos in contains_word_in_masked(masked, kw) {
            let after = &masked[pos + kw.len()..];
            let mut j = 0;
            while j < after.len() && after[j].is_ascii_whitespace() {
                j += 1;
            }
            let name_start = j;
            while j < after.len() && (after[j].is_ascii_alphanumeric() || after[j] == b'_') {
                j += 1;
            }
            if j == name_start {
                continue;
            }
            let name = String::from_utf8_lossy(&after[name_start..j]).to_string();
            let mut k = pos + kw.len() + j;
            while k < masked.len() && masked[k] != b'{' && masked[k] != b';' {
                k += 1;
            }
            if k < masked.len() && masked[k] == b'{' {
                if let Some(end) = find_matching_brace(masked, k) {
                    out.push(JavaTypeSpan {
                        kw,
                        name,
                        open_brace: k,
                        end,
                    });
                }
            }
        }
    }
    out
}

/// Match a Java type by unqualified name (`Foo`) or qualified nested chain (`Outer.Inner`).
fn java_type_matches(types: &[JavaTypeSpan], target: &JavaTypeSpan, qual: Option<&str>, name: &str) -> bool {
    if target.name != name {
        return false;
    }
    let Some(q) = qual.filter(|s| !s.is_empty()) else {
        return true;
    };
    let parts: Vec<&str> = q.split('.').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return true;
    }
    let mut cur_open = target.open_brace;
    let mut cur_end = target.end;
    for part in parts.iter().rev() {
        let enclosing = types
            .iter()
            .filter(|t| t.open_brace < cur_open && t.end > cur_end)
            .min_by_key(|t| t.end - t.open_brace);
        let Some(enc) = enclosing else {
            return false;
        };
        if enc.name != *part {
            return false;
        }
        cur_open = enc.open_brace;
        cur_end = enc.end;
    }
    true
}

/// True iff `header_masked` contains a top-level field initializer `=`
/// (NOT inside annotation/method parameter parentheses `(...)` or brackets `[...]`,
/// and NOT `==`/`!=`/`<=`/`>=`/`=>`, and NOT preceded by a top-level method `(...)` signature).
fn header_has_top_level_field_assign(header_masked: &str) -> bool {
    let b = header_masked.as_bytes();
    let mut pdepth = 0usize;
    let mut bdepth = 0usize;
    let mut saw_top_paren_group = false;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'@' => {
                // Skip annotation identifier; any `(...)` attached belongs to annotation args.
                i += 1;
                while i < b.len()
                    && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'.')
                {
                    i += 1;
                }
                while i < b.len() && b[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < b.len() && b[i] == b'(' {
                    let mut ad = 0usize;
                    while i < b.len() {
                        if b[i] == b'(' {
                            ad += 1;
                        } else if b[i] == b')' {
                            ad -= 1;
                            if ad == 0 {
                                i += 1;
                                break;
                            }
                        }
                        i += 1;
                    }
                }
                continue;
            }
            b'(' => {
                pdepth += 1;
            }
            b')' => {
                if pdepth > 0 {
                    pdepth -= 1;
                    if pdepth == 0 {
                        saw_top_paren_group = true;
                    }
                }
            }
            b'[' => bdepth += 1,
            b']' => bdepth = bdepth.saturating_sub(1),
            b'=' if pdepth == 0 && bdepth == 0 => {
                let prev = if i > 0 { b[i - 1] } else { 0 };
                let next = if i + 1 < b.len() { b[i + 1] } else { 0 };
                let is_compound = matches!(prev, b'=' | b'!' | b'<' | b'>')
                    || matches!(next, b'=' | b'>');
                if !is_compound && !saw_top_paren_group {
                    return true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// Build a signature-only skeleton for a brace-delimited class/interface body (Java / TS / JS).
/// Preserves annotations, headers, scalar/constant fields, method/constructor signatures, and nested
/// type skeletons; collapses method/constructor/initializer bodies and anonymous class/lambda bodies to `{}`.
fn build_brace_type_skeleton(src: &str, masked: &[u8], open_brace: usize, close_end: usize, lang: Lang) -> String {
    let body_start = (open_brace + 1).min(src.len());
    let body_end = close_end.saturating_sub(1).max(body_start).min(src.len());
    let mut out = String::with_capacity((body_end - body_start).min(4096));
    let mut i = body_start;
    let mut seg_start = body_start;

    while i < body_end {
        match masked[i] {
            b';' => {
                out.push_str(&src[seg_start..=i]);
                i += 1;
                seg_start = i;
            }
            b'{' => {
                let Some(block_end) = find_matching_brace(masked, i) else {
                    break;
                };
                if block_end > close_end {
                    break;
                }
                let header_masked = std::str::from_utf8(&masked[seg_start..i]).unwrap_or("");
                let is_nested_type = !contains_word_in_masked(header_masked.as_bytes(), "class").is_empty()
                    || !contains_word_in_masked(header_masked.as_bytes(), "interface").is_empty()
                    || (lang == Lang::Java
                        && (!contains_word_in_masked(header_masked.as_bytes(), "enum").is_empty()
                            || !contains_word_in_masked(header_masked.as_bytes(), "record").is_empty()));
                let is_field_init = header_has_top_level_field_assign(header_masked);
                let is_lambda_or_anon = is_field_init
                    && (!contains_word_in_masked(header_masked.as_bytes(), "new").is_empty()
                        || header_masked.contains("->")
                        || header_masked.contains("=>")
                        || !contains_word_in_masked(header_masked.as_bytes(), "function").is_empty());

                out.push_str(&src[seg_start..i]);
                if is_nested_type {
                    out.push('{');
                    out.push_str(&build_brace_type_skeleton(src, masked, i, block_end, lang));
                    out.push('}');
                } else if is_field_init && !is_lambda_or_anon {
                    // Scalar array/object literal initializer: keep verbatim so constant edits trigger drift.
                    out.push_str(&src[i..block_end]);
                } else {
                    out.push_str("{}");
                }
                i = block_end;
                seg_start = i;
            }
            _ => {
                i += 1;
            }
        }
    }
    if seg_start < body_end {
        out.push_str(&src[seg_start..body_end]);
    }
    out
}

pub const COMPACT_SKELETON_MAX_BYTES: usize = 2800;

fn starts_with_injection_annotation(trimmed: &str) -> bool {
    const NAMES: &[&str] = &[
        "@Autowired",
        "@Resource",
        "@Value",
        "@Inject",
        "@Qualifier",
        "@Lazy",
    ];
    NAMES.iter().any(|ann| {
        trimmed.strip_prefix(ann).is_some_and(|rest| {
            rest.is_empty()
                || rest
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_whitespace() || *b == b'(')
        })
    })
}

fn is_injected_or_plain_field_line(trimmed: &str) -> bool {
    if starts_with_injection_annotation(trimmed) {
        let after_ann = strip_leading_annotations(trimmed);
        if after_ann.is_empty() {
            return true;
        }
        let is_const =
            after_ann.contains("static final") || after_ann.contains("final static");
        let is_type_kw = after_ann.contains("class ")
            || after_ann.contains("interface ")
            || after_ann.contains("enum ")
            || after_ann.contains("record ");
        // Never omit single-line annotated constructors/methods like `@Autowired public Svc(Repo r) {}`.
        return !after_ann.contains('(')
            && !after_ann.contains('{')
            && !is_const
            && !is_type_kw
            && after_ann.ends_with(';');
    }
    let has_paren = trimmed.contains('(');
    let is_const = trimmed.contains("static final") || trimmed.contains("final static");
    let is_type_kw = trimmed.contains("class ")
        || trimmed.contains("interface ")
        || trimmed.contains("enum ")
        || trimmed.contains("record ");
    !has_paren
        && !is_const
        && !is_type_kw
        && trimmed.ends_with(';')
        && (trimmed.starts_with("private ")
            || trimmed.starts_with("protected ")
            || trimmed.starts_with("public ")
            || trimmed.starts_with("readonly ")
            || trimmed.starts_with("final "))
}

/// Strip one or more leading Java/TypeScript annotations (e.g. `@Autowired`,
/// `@Value("${k:d}")`, `@Qualifier("primary") @Resource(name = "ds,1")`) while
/// respecting nested parentheses and quoted string/char literals.
fn strip_leading_annotations(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if !s.starts_with('@') {
            return s;
        }
        let bytes = s.as_bytes();
        let mut i = 1usize;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'.' | b'$'))
        {
            i += 1;
        }
        if i == 1 {
            return "";
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'(' {
            let mut depth = 0usize;
            let mut in_quote: Option<u8> = None;
            let mut escaped = false;
            let mut closed = false;
            while i < bytes.len() {
                let b = bytes[i];
                if let Some(q) = in_quote {
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == q {
                        in_quote = None;
                    }
                } else {
                    match b {
                        b'"' | b'\'' => in_quote = Some(b),
                        b'(' => depth += 1,
                        b')' => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                i += 1;
                                closed = true;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                i += 1;
            }
            if !closed {
                return "";
            }
        }
        s = &s[i..];
    }
}

/// Bounded single-line lookahead deciding whether `bytes[open_idx] == b'<'` opens a
/// generic type argument list (`BiFunction<String, Long, Boolean>`, `Map<string, { a: number }>`,
/// `Fn<(x: number) => boolean, string>`) rather than a comparison operator (`a < b, ok2 = c > d`).
fn is_generic_angle_open(bytes: &[u8], open_idx: usize) -> bool {
    let prev = open_idx.checked_sub(1).map(|idx| bytes[idx]);
    let next = bytes.get(open_idx + 1).copied();
    if prev == Some(b'<') || matches!(next, Some(b'=') | Some(b'<')) {
        return false;
    }
    let mut depth = 1usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut escaped = false;
    let mut i = open_idx + 1;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => in_quote = Some(b),
            b'(' => paren += 1,
            b')' => {
                if paren == 0 {
                    return false;
                }
                paren -= 1;
            }
            b'[' => bracket += 1,
            b']' => {
                if bracket == 0 {
                    return false;
                }
                bracket -= 1;
            }
            b'{' => brace += 1,
            b'}' => {
                if brace == 0 {
                    return false;
                }
                brace -= 1;
            }
            b'<' if paren == 0 && bracket == 0 && brace == 0 => {
                let p = i.checked_sub(1).map(|idx| bytes[idx]);
                let n = bytes.get(i + 1).copied();
                if p == Some(b'<') || matches!(n, Some(b'=') | Some(b'<')) {
                    return false;
                }
                depth += 1;
            }
            b'>' if paren == 0 && bracket == 0 && brace == 0 => {
                let p = i.checked_sub(1).map(|idx| bytes[idx]);
                if !matches!(p, Some(b'-') | Some(b'=')) {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return true;
                    }
                }
            }
            // Top-level statement/expression operators that cannot appear inside a generic type list.
            b';' if paren == 0 && bracket == 0 && brace == 0 => return false,
            b'=' if paren == 0
                && bracket == 0
                && brace == 0
                && bytes.get(i + 1).copied() != Some(b'>') =>
            {
                return false;
            }
            b'&' if paren == 0
                && bracket == 0
                && brace == 0
                && bytes.get(i + 1).copied() == Some(b'&') =>
            {
                return false;
            }
            b'|' if paren == 0
                && bracket == 0
                && brace == 0
                && bytes.get(i + 1).copied() == Some(b'|') =>
            {
                return false;
            }
            b'!' if paren == 0
                && bracket == 0
                && brace == 0
                && bytes.get(i + 1).copied() == Some(b'=') =>
            {
                return false;
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// Split `s` on top-level occurrences of `delim` outside `<...>`, `(...)`, `[...]`, `{...}`,
/// and quoted literals (`"..."`, `'...'`). Avoids treating `->` / `=>` / `<=` / `>=` / `==` / `!=`
/// or comparison `<` expressions as generic angle delimiters or assignment operators.
fn split_top_level(s: &str, delim: u8) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut angle = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut escaped = false;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => in_quote = Some(b),
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            b'<' if paren == 0 && bracket == 0 && brace == 0 => {
                if angle > 0 {
                    let prev = i.checked_sub(1).map(|idx| bytes[idx]);
                    let next = bytes.get(i + 1).copied();
                    if prev != Some(b'<') && !matches!(next, Some(b'=') | Some(b'<')) {
                        angle += 1;
                    }
                } else if is_generic_angle_open(bytes, i) {
                    angle += 1;
                }
            }
            b'>' if paren == 0 && bracket == 0 && brace == 0 => {
                let prev = i.checked_sub(1).map(|idx| bytes[idx]);
                if !matches!(prev, Some(b'-') | Some(b'=')) && angle > 0 {
                    angle -= 1;
                }
            }
            _ => {}
        }
        if b == delim && paren == 0 && bracket == 0 && brace == 0 && angle == 0 {
            let is_compound_eq = delim == b'='
                && (matches!(bytes.get(i + 1), Some(b'=') | Some(b'>'))
                    || matches!(
                        i.checked_sub(1).map(|idx| bytes[idx]),
                        Some(b'=') | Some(b'!') | Some(b'<') | Some(b'>')
                    ));
            if !is_compound_eq {
                parts.push(&s[start..i]);
                start = i + 1;
            }
        }
        i += 1;
    }
    parts.push(&s[start..]);
    parts
}

fn extract_omitted_field_tokens(trimmed: &str, out: &mut BTreeSet<String>) {
    const MAX_OMITTED_TOKENS: usize = 256;
    if out.len() >= MAX_OMITTED_TOKENS {
        return;
    }
    // 1. Extract Spring/config placeholder keys from `${prop.key:default}` inside @Value etc.
    let mut cursor = 0usize;
    while let Some(rel) = trimmed[cursor..].find("${") {
        let start = cursor + rel + 2;
        let Some(end_rel) = trimmed[start..].find('}') else {
            break;
        };
        let inner = &trimmed[start..start + end_rel];
        let prop_key = inner.split(':').next().unwrap_or("").trim();
        if prop_key.len() >= 4
            && prop_key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            && out.len() < MAX_OMITTED_TOKENS
        {
            out.insert(prop_key.to_string());
        }
        cursor = start + end_rel + 1;
    }
    if !trimmed.ends_with(';') {
        return;
    }
    // 2. Strip leading single-line annotations (`@Autowired`, `@Value(...)`, etc.) and
    //    extract declared field identifier(s) using depth-aware top-level delimiter splitting
    //    so multi-parameter generics (`BiFunction<String, Long, Boolean> validator;`) and
    //    initializers with commas never leak type parameters as field names.
    let decl_body = strip_leading_annotations(trimmed)
        .trim_end_matches(';')
        .trim();
    if decl_body.is_empty() {
        return;
    }
    for declarator in split_top_level(decl_body, b',') {
        let before_eq = split_top_level(declarator, b'=')
            .into_iter()
            .next()
            .unwrap_or("")
            .trim();
        let before_type_ann = split_top_level(before_eq, b':')
            .into_iter()
            .next()
            .unwrap_or("")
            .trim();
        let mut cleaned = before_type_ann.trim_end_matches(['?', '!']).trim_end();
        while let Some(stripped) = cleaned.strip_suffix("[]") {
            cleaned = stripped.trim_end();
        }
        let cand = cleaned
            .rsplit(|c: char| c.is_whitespace() || c == '>')
            .next()
            .unwrap_or("");
        let valid_ident = cand.len() >= 4
            && cand
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && cand
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if valid_ident
            && !matches!(
                cand,
                "private"
                    | "protected"
                    | "public"
                    | "final"
                    | "readonly"
                    | "static"
                    | "volatile"
                    | "transient"
                    | "string"
                    | "number"
                    | "boolean"
                    | "void"
                    | "null"
                    | "true"
                    | "false"
            )
            && out.len() < MAX_OMITTED_TOKENS
        {
            out.insert(cand.to_string());
        }
    }
}

struct CompactSkeleton {
    text: String,
    truncated: bool,
    fields_omitted: bool,
    omitted_field_tokens: Vec<String>,
}

/// Compact a type skeleton ONCE and truthfully report BOTH hard truncation AND
/// whether field/`@Value`/`@Autowired` lines were summarized out of the skeleton
/// (along with the omitted field identifiers / `${property}` keys).
/// When the full skeleton exceeds `max_bytes` (e.g. Spring `@Service` classes with dozens
/// of `@Autowired`/`@Value` fields), summarizes repetitive field declarations FIRST so
/// class headers, `static final` constants, and method signatures stay visible.
fn compact_skeleton_text(raw: &str, max_bytes: usize) -> CompactSkeleton {
    let mut lines: Vec<String> = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
        {
            continue;
        }
        lines.push(line.trim_end().to_string());
    }
    let joined = lines.join("\n");
    if joined.len() <= max_bytes {
        return CompactSkeleton {
            text: joined,
            truncated: false,
            fields_omitted: false,
            omitted_field_tokens: Vec::new(),
        };
    }

    let mut prioritized: Vec<String> = Vec::new();
    let mut omitted_fields = 0usize;
    let mut field_marker_emitted = false;
    let mut omitted_tokens: BTreeSet<String> = BTreeSet::new();
    for line in &lines {
        let t = line.trim();
        if is_injected_or_plain_field_line(t) {
            omitted_fields += 1;
            extract_omitted_field_tokens(t, &mut omitted_tokens);
            if !field_marker_emitted {
                prioritized.push("    /* ... injected/instance fields summarized ... */".to_string());
                field_marker_emitted = true;
            }
        } else {
            prioritized.push(line.clone());
        }
    }
    if omitted_fields > 0 {
        for l in &mut prioritized {
            if l.contains("injected/instance fields summarized") {
                *l = format!("    /* ... {omitted_fields} field/injection lines omitted ... */");
                break;
            }
        }
    }
    let omitted_field_tokens: Vec<String> = omitted_tokens.into_iter().collect();
    let prio_joined = prioritized.join("\n");
    if prio_joined.len() <= max_bytes {
        return CompactSkeleton {
            text: prio_joined,
            truncated: false,
            fields_omitted: omitted_fields > 0,
            omitted_field_tokens,
        };
    }

    let mut end = max_bytes.saturating_sub(16);
    while end > 0 && !prio_joined.is_char_boundary(end) {
        end -= 1;
    }
    CompactSkeleton {
        text: format!("{}\n/* ... */", &prio_joined[..end]),
        truncated: true,
        fields_omitted: omitted_fields > 0,
        omitted_field_tokens,
    }
}

/// Extract a signature-level anchor (`TypeSignature`) for Java `class`/`interface`,
/// TS/JS `class`/`interface`, Vue `<script>` classes/interfaces, or Python `class`.
/// Java `enum`/`record` intentionally return `None` so they remain `SymbolBlock`.
fn extract_type_signature_with_masked(
    src: &str,
    masked: &[u8],
    lang: Lang,
    raw_sym: &str,
    java_types_opt: Option<&[JavaTypeSpan]>,
) -> Option<AnchorExtract> {
    let (qual, name) = parse_qualified_symbol(raw_sym);
    if name.is_empty() {
        return None;
    }
    match lang {
        Lang::Java => {
            let owned_types;
            let types = match java_types_opt {
                Some(t) => t,
                None => {
                    owned_types = find_java_enclosing_types(masked);
                    &owned_types
                }
            };
            let mut matched = Vec::new();
            for t in types {
                if !matches!(t.kw, "class" | "interface") {
                    continue;
                }
                if !java_type_matches(types, t, qual.as_deref(), &name) {
                    continue;
                }
                let decl_start = src[..t.open_brace].rfind('\n').map(|p| p + 1).unwrap_or(0);
                let start = extend_start_with_annotations(src, masked, decl_start, b'@');
                let s_line = byte_to_line(src, start);
                let e_line = byte_to_line(src, t.end.saturating_sub(1));
                let header = &src[start..t.open_brace];
                let body_skel = build_brace_type_skeleton(src, masked, t.open_brace, t.end, Lang::Java);
                let full_skel = format!("{header}{{{body_skel}}}");
                let h = token_fingerprint(&full_skel, Lang::Java);
                matched.push((h, s_line, e_line, full_skel));
            }
            if matched.is_empty() {
                return None;
            }
            matched.sort_by(|a, b| a.0.cmp(&b.0));
            let start_line = matched.iter().map(|m| m.1).min().unwrap_or(1);
            let end_line = matched.iter().map(|m| m.2).max().unwrap_or(start_line);
            let combined = matched.iter().map(|m| m.0.as_str()).collect::<Vec<_>>().join("|");
            let raw_joined = matched.iter().map(|m| m.3.as_str()).collect::<Vec<_>>().join("\n\n");
            let compacted = compact_skeleton_text(&raw_joined, COMPACT_SKELETON_MAX_BYTES);
            Some(AnchorExtract {
                hash: short_hash(&combined),
                start_line,
                end_line,
                compact_skeleton: Some(compacted.text),
                skeleton_truncated: compacted.truncated,
                skeleton_fields_omitted: compacted.fields_omitted,
                omitted_field_tokens: compacted.omitted_field_tokens,
            })
        }
        Lang::JsTs => {
            if qual.is_some() {
                return None;
            }
            let mut matched = Vec::new();
            for pos in contains_word_in_masked(masked, &name) {
                let mut prev = pos;
                while prev > 0 && masked[prev - 1].is_ascii_whitespace() {
                    prev -= 1;
                }
                let prev_word = {
                    let mut ps = prev;
                    while ps > 0 && (masked[ps - 1].is_ascii_alphanumeric() || masked[ps - 1] == b'_') {
                        ps -= 1;
                    }
                    &masked[ps..prev]
                };
                if !matches!(prev_word, b"class" | b"interface") {
                    continue;
                }
                let mut k = pos + name.len();
                // Allow multi-line class/interface headers (`extends`, `implements`, generics).
                while k < masked.len() && masked[k] != b'{' && masked[k] != b';' {
                    k += 1;
                }
                if k >= masked.len() || masked[k] != b'{' {
                    continue;
                }
                let Some(end) = find_matching_brace(masked, k) else {
                    continue;
                };
                let decl_start = src[..pos].rfind('\n').map(|p| p + 1).unwrap_or(0);
                let start = extend_start_with_annotations(src, masked, decl_start, b'@');
                let s_line = byte_to_line(src, start);
                let e_line = byte_to_line(src, end.saturating_sub(1));
                let full_skel = if prev_word == b"interface" {
                    src[start..end].to_string()
                } else {
                    let header = &src[start..k];
                    let body_skel = build_brace_type_skeleton(src, masked, k, end, Lang::JsTs);
                    format!("{header}{{{body_skel}}}")
                };
                let h = token_fingerprint(&full_skel, Lang::JsTs);
                matched.push((h, s_line, e_line, full_skel));
            }
            if matched.is_empty() {
                return None;
            }
            matched.sort_by(|a, b| a.0.cmp(&b.0));
            let start_line = matched.iter().map(|m| m.1).min().unwrap_or(1);
            let end_line = matched.iter().map(|m| m.2).max().unwrap_or(start_line);
            let combined = matched.iter().map(|m| m.0.as_str()).collect::<Vec<_>>().join("|");
            let raw_joined = matched.iter().map(|m| m.3.as_str()).collect::<Vec<_>>().join("\n\n");
            let compacted = compact_skeleton_text(&raw_joined, COMPACT_SKELETON_MAX_BYTES);
            Some(AnchorExtract {
                hash: short_hash(&combined),
                start_line,
                end_line,
                compact_skeleton: Some(compacted.text),
                skeleton_truncated: compacted.truncated,
                skeleton_fields_omitted: compacted.fields_omitted,
                omitted_field_tokens: compacted.omitted_field_tokens,
            })
        }
        Lang::Vue => {
            let scripts = extract_vue_scripts(src);
            let mut matched = Vec::new();
            let mut any_child_trunc = false;
            let mut any_child_fields_omitted = false;
            let mut child_omitted_tokens: BTreeSet<String> = BTreeSet::new();
            for (script_body, line_off) in scripts {
                let sm = mask_non_code(&script_body, Lang::JsTs);
                if let Some(ex) = extract_type_signature_with_masked(&script_body, &sm, Lang::JsTs, raw_sym, None) {
                    any_child_trunc |= ex.skeleton_truncated;
                    any_child_fields_omitted |= ex.skeleton_fields_omitted;
                    child_omitted_tokens.extend(ex.omitted_field_tokens);
                    matched.push((
                        ex.hash,
                        ex.start_line + line_off,
                        ex.end_line + line_off,
                        ex.compact_skeleton.unwrap_or_default(),
                    ));
                }
            }
            if matched.is_empty() {
                return None;
            }
            matched.sort_by(|a, b| a.0.cmp(&b.0));
            let start_line = matched.iter().map(|m| m.1).min().unwrap_or(1);
            let end_line = matched.iter().map(|m| m.2).max().unwrap_or(start_line);
            let combined = matched.iter().map(|m| m.0.as_str()).collect::<Vec<_>>().join("|");
            let raw_joined = matched.iter().map(|m| m.3.as_str()).collect::<Vec<_>>().join("\n\n");
            let compacted = compact_skeleton_text(&raw_joined, COMPACT_SKELETON_MAX_BYTES);
            child_omitted_tokens.extend(compacted.omitted_field_tokens);
            Some(AnchorExtract {
                hash: short_hash(&combined),
                start_line,
                end_line,
                compact_skeleton: Some(compacted.text),
                skeleton_truncated: any_child_trunc || compacted.truncated,
                skeleton_fields_omitted: any_child_fields_omitted || compacted.fields_omitted,
                omitted_field_tokens: child_omitted_tokens.into_iter().collect(),
            })
        }
        Lang::Python => extract_python_class_signature(src, raw_sym),
        _ => None,
    }
}

pub fn extract_type_signature(src: &str, lang: Lang, raw_sym: &str) -> Option<AnchorExtract> {
    let masked = mask_non_code(src, lang);
    extract_type_signature_with_masked(src, &masked, lang, raw_sym, None)
}

/// Update Python lexical state `(in_triple, paren_depth)` across one line.
fn py_scan_line_state(line: &str, in_triple: &mut Option<&'static str>, paren_depth: &mut isize) {
    let cb = line.as_bytes();
    let mut k = 0usize;
    while k < cb.len() {
        if !line.is_char_boundary(k) {
            k += 1;
            continue;
        }
        if let Some(delim) = *in_triple {
            if cb[k] == b'\\' && k + 1 < cb.len() {
                k += 1 + line[k + 1..].chars().next().map_or(0, char::len_utf8);
                continue;
            }
            if line[k..].starts_with(delim) {
                *in_triple = None;
                k += 3;
                continue;
            }
            k += 1;
            continue;
        }
        if cb[k] == b'#' {
            break;
        }
        if line[k..].starts_with("\"\"\"") {
            *in_triple = Some("\"\"\"");
            k += 3;
            continue;
        }
        if line[k..].starts_with("'''") {
            *in_triple = Some("'''");
            k += 3;
            continue;
        }
        if cb[k] == b'"' || cb[k] == b'\'' {
            let q = cb[k];
            k += 1;
            while k < cb.len() {
                if cb[k] == b'\\' && k + 1 < cb.len() {
                    k += 1 + line[k + 1..].chars().next().map_or(0, char::len_utf8);
                    continue;
                }
                if cb[k] == q {
                    k += 1;
                    break;
                }
                k += 1;
            }
            continue;
        }
        match cb[k] {
            b'(' | b'[' | b'{' => *paren_depth += 1,
            b')' | b']' | b'}' => *paren_depth -= 1,
            _ => {}
        }
        k += 1;
    }
}

fn is_python_class_header(trimmed: &str, name: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix("class ") else {
        return false;
    };
    let Some(after_name) = rest.strip_prefix(name) else {
        return false;
    };
    let first = after_name.trim_start().as_bytes().first().copied();
    matches!(first, Some(b'(' | b'[' | b':'))
}

/// Build a Python class skeleton recursively, tracking triple-quoted docstrings,
/// paren depth, single-line `def` bodies, PEP 695 generic classes, and nested classes.
fn build_python_class_skeleton_lines(lines: &[&str], class_line_idx: usize, end_idx: usize) -> Vec<String> {
    let mut skel_lines: Vec<String> = Vec::new();
    let mut j = class_line_idx + 1;
    let mut member_indent: Option<usize> = None;
    let mut in_triple: Option<&'static str> = None;
    let mut paren_depth: isize = 0;

    while j < end_idx {
        let cur = lines[j];
        let ct = cur.trim();
        if in_triple.is_some() {
            py_scan_line_state(cur, &mut in_triple, &mut paren_depth);
            j += 1;
            continue;
        }
        if ct.is_empty() || ct.starts_with('#') {
            j += 1;
            continue;
        }
        let ind = cur.len() - cur.trim_start().len();
        if member_indent.is_none() {
            member_indent = Some(ind);
        }
        let mi = member_indent.unwrap_or(ind);
        if ind > mi {
            py_scan_line_state(cur, &mut in_triple, &mut paren_depth);
            j += 1;
            continue;
        }
        if ct.starts_with('@') {
            skel_lines.push(cur.to_string());
            py_scan_line_state(cur, &mut in_triple, &mut paren_depth);
            j += 1;
            continue;
        }
        if ct.starts_with("class ") {
            // Find nested class end respecting docstrings and paren depth.
            let mut n_end = j + 1;
            let mut nt: Option<&'static str> = None;
            let mut np: isize = 0;
            py_scan_line_state(cur, &mut nt, &mut np);
            while n_end < end_idx {
                let nc = lines[n_end];
                let nct = nc.trim();
                if nt.is_none() && np <= 0 && !nct.is_empty() && !nct.starts_with('#') {
                    let nind = nc.len() - nc.trim_start().len();
                    if nind <= ind {
                        break;
                    }
                }
                py_scan_line_state(nc, &mut nt, &mut np);
                n_end += 1;
            }
            skel_lines.push(cur.to_string());
            skel_lines.extend(build_python_class_skeleton_lines(lines, j, n_end));
            j = n_end;
            continue;
        }
        if ct.starts_with("def ") || ct.starts_with("async def ") {
            let mut sig = String::new();
            let mut pdepth: isize = 0;
            let mut d_triple: Option<&'static str> = None;
            let mut found_colon_byte: Option<usize> = None;
            let mut scan_line = j;
            loop {
                let s = lines[scan_line];
                let sb = s.as_bytes();
                let mut k = 0usize;
                while k < sb.len() {
                    if !s.is_char_boundary(k) {
                        k += 1;
                        continue;
                    }
                    if let Some(delim) = d_triple {
                        if sb[k] == b'\\' && k + 1 < sb.len() {
                            k += 1 + s[k + 1..].chars().next().map_or(0, char::len_utf8);
                            continue;
                        }
                        if s[k..].starts_with(delim) {
                            d_triple = None;
                            k += 3;
                            continue;
                        }
                        k += 1;
                        continue;
                    }
                    if sb[k] == b'#' && pdepth == 0 {
                        break;
                    }
                    if s[k..].starts_with("\"\"\"") {
                        d_triple = Some("\"\"\"");
                        k += 3;
                        continue;
                    }
                    if s[k..].starts_with("'''") {
                        d_triple = Some("'''");
                        k += 3;
                        continue;
                    }
                    if sb[k] == b'"' || sb[k] == b'\'' {
                        let q = sb[k];
                        k += 1;
                        while k < sb.len() {
                            if sb[k] == b'\\' && k + 1 < sb.len() {
                                k += 1 + s[k + 1..].chars().next().map_or(0, char::len_utf8);
                                continue;
                            }
                            if sb[k] == q {
                                k += 1;
                                break;
                            }
                            k += 1;
                        }
                        continue;
                    }
                    match sb[k] {
                        b'(' | b'[' | b'{' => pdepth += 1,
                        b')' | b']' | b'}' => pdepth -= 1,
                        b':' if pdepth == 0 => {
                            found_colon_byte = Some(k);
                            break;
                        }
                        _ => {}
                    }
                    k += 1;
                }
                if let Some(cb_idx) = found_colon_byte {
                    // Cut off any inline single-line body (`def f(self): return 1` -> `def f(self): ...`)
                    let head = &s[..=cb_idx];
                    if scan_line == j {
                        sig.push_str(head);
                    } else {
                        sig.push(' ');
                        sig.push_str(head.trim());
                    }
                    break;
                }
                if scan_line == j {
                    sig.push_str(s);
                } else {
                    sig.push(' ');
                    sig.push_str(s.trim());
                }
                if scan_line + 1 >= end_idx {
                    break;
                }
                scan_line += 1;
            }
            skel_lines.push(format!("{sig} ..."));
            j = scan_line + 1;
            continue;
        }
        skel_lines.push(cur.to_string());
        py_scan_line_state(cur, &mut in_triple, &mut paren_depth);
        j += 1;
    }
    skel_lines
}

fn extract_python_class_signature(src: &str, raw_sym: &str) -> Option<AnchorExtract> {
    let (qual, name) = parse_qualified_symbol(raw_sym);
    if qual.is_some() || name.is_empty() {
        return None;
    }
    let lines: Vec<&str> = src.lines().collect();
    let mut matched = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim_start();
        if !is_python_class_header(trimmed, &name) {
            i += 1;
            continue;
        }
        let base_indent = line.len() - trimmed.len();
        let mut start_idx = i;
        while start_idx > 0 {
            let prev = lines[start_idx - 1].trim();
            if prev.starts_with('@') {
                start_idx -= 1;
                continue;
            }
            break;
        }
        // Find end of class block respecting triple-quoted strings and paren depth!
        let mut end_idx = i + 1;
        let mut in_triple: Option<&'static str> = None;
        let mut paren_depth: isize = 0;
        py_scan_line_state(line, &mut in_triple, &mut paren_depth);
        while end_idx < lines.len() {
            let cur = lines[end_idx];
            let ct = cur.trim();
            if in_triple.is_none() && paren_depth <= 0 && !ct.is_empty() && !ct.starts_with('#') {
                let ind = cur.len() - cur.trim_start().len();
                if ind <= base_indent {
                    break;
                }
            }
            py_scan_line_state(cur, &mut in_triple, &mut paren_depth);
            end_idx += 1;
        }
        let mut skel_lines: Vec<String> = Vec::new();
        for l in &lines[start_idx..i] {
            skel_lines.push((*l).to_string());
        }
        skel_lines.push(line.to_string());
        skel_lines.extend(build_python_class_skeleton_lines(&lines, i, end_idx));
        let full_skel = skel_lines.join("\n");
        let h = token_fingerprint(&full_skel, Lang::Python);
        let s_line = (start_idx + 1) as i64;
        let e_line = end_idx.max(start_idx + 1) as i64;
        matched.push((h, s_line, e_line, full_skel));
        i = end_idx;
    }
    if matched.is_empty() {
        return None;
    }
    matched.sort_by(|a, b| a.0.cmp(&b.0));
    let start_line = matched.iter().map(|m| m.1).min().unwrap_or(1);
    let end_line = matched.iter().map(|m| m.2).max().unwrap_or(start_line);
    let combined = matched.iter().map(|m| m.0.as_str()).collect::<Vec<_>>().join("|");
    let raw_joined = matched.iter().map(|m| m.3.as_str()).collect::<Vec<_>>().join("\n\n");
    let compacted = compact_skeleton_text(&raw_joined, COMPACT_SKELETON_MAX_BYTES);
    Some(AnchorExtract {
        hash: short_hash(&combined),
        start_line,
        end_line,
        compact_skeleton: Some(compacted.text),
        skeleton_truncated: compacted.truncated,
        skeleton_fields_omitted: compacted.fields_omitted,
        omitted_field_tokens: compacted.omitted_field_tokens,
    })
}

pub fn extract_symbol_anchor_ext_pub(src: &str, lang: Lang, raw_sym: &str) -> Option<AnchorExtract> {
    extract_symbol_anchor_ext(src, lang, raw_sym)
}

fn extract_symbol_anchor_ext(src: &str, lang: Lang, raw_sym: &str) -> Option<AnchorExtract> {
    let masked = if lang.is_code_block_lang() {
        Some(mask_non_code(src, lang))
    } else {
        None
    };
    extract_symbol_anchor_with_masked(src, masked.as_deref(), lang, raw_sym, None, None)
}

fn extract_symbol_anchor_with_masked(
    src: &str,
    masked: Option<&[u8]>,
    lang: Lang,
    raw_sym: &str,
    java_types_opt: Option<&[JavaTypeSpan]>,
    rust_impls_opt: Option<&[(String, usize, usize)]>,
) -> Option<AnchorExtract> {
    match lang {
        Lang::Java => {
            let owned;
            let m = match masked {
                Some(v) => v,
                None => {
                    owned = mask_non_code(src, Lang::Java);
                    &owned
                }
            };
            extract_java_symbol_ext(src, m, java_types_opt, raw_sym)
        }
        Lang::Rust => {
            let owned;
            let m = match masked {
                Some(v) => v,
                None => {
                    owned = mask_non_code(src, Lang::Rust);
                    &owned
                }
            };
            extract_rust_symbol_ext(src, m, rust_impls_opt, raw_sym)
        }
        Lang::JsTs => {
            let owned;
            let m = match masked {
                Some(v) => v,
                None => {
                    owned = mask_non_code(src, Lang::JsTs);
                    &owned
                }
            };
            extract_jsts_symbol_ext(src, m, raw_sym)
        }
        Lang::Vue => extract_vue_symbol_ext(src, raw_sym),
        Lang::Python => extract_python_symbol_ext(src, raw_sym),
        Lang::Properties => extract_properties_key(src, raw_sym)
            .map(|(h, l)| AnchorExtract::plain(h, l, l)),
        Lang::Toml => extract_toml_key(src, raw_sym)
            .map(|(h, l)| AnchorExtract::plain(h, l, l)),
        Lang::Json => extract_json_key(src, raw_sym)
            .map(|(h, l)| AnchorExtract::plain(h, l, l)),
        Lang::Yaml => extract_yaml_key(src, raw_sym)
            .map(|(h, l)| AnchorExtract::plain(h, l, l)),
        _ => None,
    }
}

fn extract_java_symbol_ext(
    src: &str,
    masked: &[u8],
    java_types_opt: Option<&[JavaTypeSpan]>,
    raw_sym: &str,
) -> Option<AnchorExtract> {
    let (qual, name) = parse_qualified_symbol(raw_sym);
    if name.is_empty() {
        return None;
    }
    let owned_types;
    let types = match java_types_opt {
        Some(t) => t,
        None => {
            owned_types = find_java_enclosing_types(masked);
            &owned_types
        }
    };

    // Direct type match (`MyClass` OR `Outer.Inner`!)
    {
        let mut type_blocks = Vec::new();
        for t in types {
            if java_type_matches(types, t, qual.as_deref(), &name) {
                let decl_start = src[..t.open_brace].rfind('\n').map(|p| p + 1).unwrap_or(0);
                let start = extend_start_with_annotations(src, masked, decl_start, b'@');
                let s_line = byte_to_line(src, start);
                let e_line = byte_to_line(src, t.end.saturating_sub(1));
                type_blocks.push((token_fingerprint(&src[start..t.end], Lang::Java), s_line, e_line));
            }
        }
        if !type_blocks.is_empty() {
            type_blocks.sort_by(|a, b| a.0.cmp(&b.0));
            let line = type_blocks.iter().map(|b| b.1).min().unwrap_or(1);
            let end_line = type_blocks.iter().map(|b| b.2).max().unwrap_or(line);
            let combined = type_blocks.into_iter().map(|b| b.0).collect::<Vec<_>>().join("|");
            return Some(AnchorExtract::plain(short_hash(&combined), line, end_line));
        }
    }

    // Scope range for qualified lookup (`Outer.exec` vs `Inner.exec`)
    let mut allowed_ranges: Vec<(usize, usize)> = Vec::new();
    if let Some(ref q) = qual {
        let target_type = q.rsplit('.').next().unwrap_or(q);
        for t in types {
            if t.name == target_type {
                allowed_ranges.push((t.open_brace, t.end));
            }
        }
        if allowed_ranges.is_empty() {
            return None;
        }
    }

    let is_in_allowed = |pos: usize| -> bool {
        if allowed_ranges.is_empty() {
            return true;
        }
        let innermost = types
            .iter()
            .filter(|t| pos > t.open_brace && pos < t.end)
            .min_by_key(|t| t.end - t.open_brace);
        if let Some(it) = innermost {
            return allowed_ranges
                .iter()
                .any(|(as_, ae)| *as_ == it.open_brace && *ae == it.end);
        }
        allowed_ranges.iter().any(|(s, e)| pos > *s && pos < *e)
    };

    let mut blocks: Vec<(String, i64, i64)> = Vec::new();
    for pos in contains_word_in_masked(masked, &name) {
        if !is_in_allowed(pos) {
            continue;
        }
        let mut prev = pos;
        while prev > 0 && masked[prev - 1].is_ascii_whitespace() {
            prev -= 1;
        }
        if prev > 0 && matches!(masked[prev - 1], b'.' | b',' | b'(' | b'=' | b'!') {
            continue;
        }
        let prev_word_start = {
            let mut ps = prev;
            while ps > 0 && (masked[ps - 1].is_ascii_alphanumeric() || masked[ps - 1] == b'_') {
                ps -= 1;
            }
            &masked[ps..prev]
        };
        if matches!(
            prev_word_start,
            b"return" | b"new" | b"if" | b"while" | b"for" | b"switch" | b"catch" | b"throw"
        ) {
            continue;
        }
        let mut j = pos + name.len();
        while j < masked.len() && masked[j].is_ascii_whitespace() {
            j += 1;
        }
        if j >= masked.len() || masked[j] != b'(' {
            continue;
        }
        let mut pdepth = 0usize;
        let mut k = j;
        while k < masked.len() {
            if masked[k] == b'(' {
                pdepth += 1;
            } else if masked[k] == b')' {
                pdepth -= 1;
                if pdepth == 0 {
                    k += 1;
                    break;
                }
            }
            k += 1;
        }
        if pdepth != 0 {
            continue;
        }
        let mut body_start = k;
        while body_start < masked.len() && masked[body_start] != b'{' && masked[body_start] != b';' {
            body_start += 1;
        }
        if body_start >= masked.len() {
            continue;
        }
        let end = if masked[body_start] == b'{' {
            let Some(e) = find_matching_brace(masked, body_start) else {
                continue;
            };
            e
        } else {
            if prev_word_start.is_empty() && (prev == 0 || masked[prev - 1] != b'>') {
                continue;
            }
            body_start + 1
        };

        let decl_line_start = find_decl_start(src, masked, pos);
        let start = extend_start_with_annotations(src, masked, decl_line_start, b'@');
        let line = byte_to_line(src, start);
        let e_line = byte_to_line(src, end.saturating_sub(1));
        blocks.push((token_fingerprint(&src[start..end], Lang::Java), line, e_line));
    }

    // Fallback 1: Java `static final` constants / class field declarations & Java enum constants
    if blocks.is_empty() {
        for pos in contains_word_in_masked(masked, &name) {
            if !is_in_allowed(pos) {
                continue;
            }
            let innermost_type = types
                .iter()
                .filter(|t| pos > t.open_brace && pos < t.end)
                .min_by_key(|t| t.end - t.open_brace);
            let Some(enclosing) = innermost_type else {
                continue;
            };
            // Ensure we are at direct member brace depth (1 level inside enclosing type)
            let mut depth = 0isize;
            for &b in &masked[enclosing.open_brace..pos] {
                if b == b'{' {
                    depth += 1;
                } else if b == b'}' {
                    depth -= 1;
                }
            }
            if depth != 1 {
                continue;
            }

            let mut j = pos + name.len();
            while j < masked.len() && masked[j].is_ascii_whitespace() {
                j += 1;
            }
            // Case A: Java enum constant (`FOO(1, "x"),` or `FOO,` or `FOO;`)
            if enclosing.kw == "enum" {
                let mut prev = pos;
                while prev > enclosing.open_brace && masked[prev - 1].is_ascii_whitespace() {
                    prev -= 1;
                }
                let prev_ok = prev == enclosing.open_brace + 1
                    || matches!(masked[prev - 1], b'{' | b',' | b'\n');
                if prev_ok && j < masked.len() {
                    let mut k = j;
                    if masked[k] == b'(' {
                        let mut pd = 0usize;
                        while k < masked.len() {
                            if masked[k] == b'(' {
                                pd += 1;
                            } else if masked[k] == b')' {
                                pd -= 1;
                                if pd == 0 {
                                    k += 1;
                                    break;
                                }
                            }
                            k += 1;
                        }
                        while k < masked.len() && masked[k].is_ascii_whitespace() {
                            k += 1;
                        }
                    }
                    if k < masked.len() && masked[k] == b'{' {
                        if let Some(be) = find_matching_brace(masked, k) {
                            k = be;
                            while k < masked.len() && masked[k].is_ascii_whitespace() {
                                k += 1;
                            }
                        }
                    }
                    if k < masked.len() && matches!(masked[k], b',' | b';' | b'}') {
                        let decl_start = src[..pos].rfind('\n').map(|p| p + 1).unwrap_or(0);
                        let start = extend_start_with_annotations(src, masked, decl_start, b'@');
                        let end = (k + 1).min(enclosing.end);
                        blocks.push((
                            token_fingerprint(&src[start..end], Lang::Java),
                            byte_to_line(src, start),
                            byte_to_line(src, end.saturating_sub(1)),
                        ));
                        continue;
                    }
                }
            }

            // Case B: Java field / `static final` constant (`[modifiers] Type NAME = ...;` or `Type NAME;`)
            if j < masked.len() && matches!(masked[j], b'=' | b';') {
                if masked[j] == b'=' && masked[j..].starts_with(b"==") {
                    continue;
                }
                let line_start = src[..pos].rfind('\n').map(|p| p + 1).unwrap_or(0);
                let before_on_line = std::str::from_utf8(&masked[line_start..pos])
                    .unwrap_or("")
                    .trim();
                // Must have a declared type/modifier before the identifier (not a bare assignment `x = 1;`)
                let looks_like_field_decl = !before_on_line.is_empty()
                    && !before_on_line.ends_with('.')
                    && !before_on_line.ends_with(',')
                    && !before_on_line.starts_with("return")
                    && (before_on_line.contains("final")
                        || before_on_line.contains("static")
                        || before_on_line.contains("private")
                        || before_on_line.contains("public")
                        || before_on_line.contains("protected")
                        || before_on_line.split_whitespace().count() >= 1);
                if looks_like_field_decl {
                    let mut k = j;
                    while k < enclosing.end && masked[k] != b';' {
                        if masked[k] == b'{' {
                            if let Some(be) = find_matching_brace(masked, k) {
                                k = be;
                                continue;
                            }
                        }
                        k += 1;
                    }
                    if k < enclosing.end && masked[k] == b';' {
                        let start = extend_start_with_annotations(src, masked, line_start, b'@');
                        let end = k + 1;
                        blocks.push((
                            token_fingerprint(&src[start..end], Lang::Java),
                            byte_to_line(src, start),
                            byte_to_line(src, end.saturating_sub(1)),
                        ));
                    }
                }
            }
        }
    }

    if blocks.is_empty() {
        return None;
    }
    blocks.sort_by(|a, b| a.0.cmp(&b.0));
    let min_line = blocks.iter().map(|b| b.1).min().unwrap_or(1);
    let max_end = blocks.iter().map(|b| b.2).max().unwrap_or(min_line);
    let combined = blocks.into_iter().map(|b| b.0).collect::<Vec<_>>().join("|");
    Some(AnchorExtract::plain(short_hash(&combined), min_line, max_end))
}

fn find_rust_impl_blocks(masked: &[u8]) -> Vec<(String, usize, usize)> {
    let mut out = Vec::new();
    for pos in contains_word_in_masked(masked, "impl") {
        let mut k = pos + 4;
        // Skip optional generic `<...>`
        while k < masked.len() && masked[k].is_ascii_whitespace() {
            k += 1;
        }
        if k < masked.len() && masked[k] == b'<' {
            let mut gdepth = 0usize;
            while k < masked.len() {
                if masked[k] == b'<' {
                    gdepth += 1;
                } else if masked[k] == b'>' {
                    gdepth -= 1;
                    if gdepth == 0 {
                        k += 1;
                        break;
                    }
                }
                k += 1;
            }
        }
        // Scan header up to `{`
        let header_start = k;
        while k < masked.len() && masked[k] != b'{' && masked[k] != b';' {
            k += 1;
        }
        if k >= masked.len() || masked[k] != b'{' {
            continue;
        }
        let header = String::from_utf8_lossy(&masked[header_start..k]);
        let before_where = header.split("where").next().unwrap_or(&header);
        let type_part = before_where
            .split(" for ")
            .last()
            .unwrap_or(before_where)
            .trim();
        let type_name = type_part
            .split('<')
            .next()
            .unwrap_or(type_part)
            .rsplit("::")
            .next()
            .unwrap_or(type_part)
            .trim()
            .to_string();
        if let Some(end) = find_matching_brace(masked, k) {
            out.push((type_name, k, end));
        }
    }
    out
}

fn extract_rust_symbol_ext(
    src: &str,
    masked: &[u8],
    rust_impls_opt: Option<&[(String, usize, usize)]>,
    raw_sym: &str,
) -> Option<AnchorExtract> {
    let (qual, name) = parse_qualified_symbol(raw_sym);
    if name.is_empty() {
        return None;
    }

    let owned_impls;
    let impls = match rust_impls_opt {
        Some(v) => v,
        None => {
            owned_impls = find_rust_impl_blocks(masked);
            &owned_impls
        }
    };
    let allowed_ranges: Vec<(usize, usize)> = if let Some(ref q) = qual {
        let target_type = q.rsplit("::").next().unwrap_or(q);
        impls
            .iter()
            .filter(|(t, _, _)| t == target_type)
            .map(|(_, s, e)| (*s, *e))
            .collect()
    } else {
        Vec::new()
    };

    let mut blocks: Vec<(String, i64, i64)> = Vec::new();
    let keywords = ["fn", "struct", "enum", "trait", "type", "const", "static", "mod", "macro_rules"];
    if qual.is_none() || !allowed_ranges.is_empty() {
        for kw in keywords {
            for pos in contains_word_in_masked(masked, kw) {
                if !allowed_ranges.is_empty()
                    && !allowed_ranges.iter().any(|(s, e)| pos > *s && pos < *e)
                {
                    continue;
                }
                let mut j = pos + kw.len();
                while j < masked.len() && (masked[j].is_ascii_whitespace() || masked[j] == b'!') {
                    j += 1;
                }
                let nstart = j;
                while j < masked.len() && (masked[j].is_ascii_alphanumeric() || masked[j] == b'_') {
                    j += 1;
                }
                if &masked[nstart..j] != name.as_bytes() {
                    continue;
                }
                let mut k = j;
                while k < masked.len() && masked[k] != b'{' && masked[k] != b';' {
                    k += 1;
                }
                if k >= masked.len() {
                    continue;
                }
                let end = if masked[k] == b'{' {
                    let Some(e) = find_matching_brace(masked, k) else {
                        continue;
                    };
                    e
                } else {
                    k + 1
                };
                let decl_line_start = find_decl_start(src, masked, pos);
                let start = extend_start_with_annotations(src, masked, decl_line_start, b'#');
                let line = byte_to_line(src, start);
                let e_line = byte_to_line(src, end.saturating_sub(1));
                blocks.push((token_fingerprint(&src[start..end], Lang::Rust), line, e_line));
            }
        }
    }

    // Fallback: Rust enum variant (`EnumName::Variant` or unqualified `Variant` inside an `enum`)
    if blocks.is_empty() {
        let target_enum = qual.as_deref().map(|q| q.rsplit("::").next().unwrap_or(q));
        for epos in contains_word_in_masked(masked, "enum") {
            let mut j = epos + 4;
            while j < masked.len() && masked[j].is_ascii_whitespace() {
                j += 1;
            }
            let ns = j;
            while j < masked.len() && (masked[j].is_ascii_alphanumeric() || masked[j] == b'_') {
                j += 1;
            }
            let ename = std::str::from_utf8(&masked[ns..j]).unwrap_or("");
            if ename.is_empty() {
                continue;
            }
            if let Some(te) = target_enum {
                if ename != te {
                    continue;
                }
            }
            let mut k = j;
            while k < masked.len() && masked[k] != b'{' && masked[k] != b';' {
                k += 1;
            }
            if k >= masked.len() || masked[k] != b'{' {
                continue;
            }
            let Some(enum_end) = find_matching_brace(masked, k) else {
                continue;
            };
            for vpos in contains_word_in_masked(masked, &name) {
                if vpos <= k || vpos >= enum_end {
                    continue;
                }
                let mut depth = 0isize;
                for &b in &masked[k..vpos] {
                    if b == b'{' {
                        depth += 1;
                    } else if b == b'}' {
                        depth -= 1;
                    }
                }
                if depth != 1 {
                    continue;
                }
                let line_start = src[..vpos].rfind('\n').map(|p| p + 1).unwrap_or(0);
                let before = std::str::from_utf8(&masked[line_start..vpos])
                    .unwrap_or("")
                    .trim();
                if !before.is_empty() && !before.ends_with(',') && !before.ends_with('{') {
                    continue;
                }
                let mut ve = vpos + name.len();
                while ve < enum_end && masked[ve].is_ascii_whitespace() {
                    ve += 1;
                }
                if ve < enum_end && masked[ve] == b'(' {
                    let mut pd = 0usize;
                    while ve < enum_end {
                        if masked[ve] == b'(' {
                            pd += 1;
                        } else if masked[ve] == b')' {
                            pd -= 1;
                            if pd == 0 {
                                ve += 1;
                                break;
                            }
                        }
                        ve += 1;
                    }
                } else if ve < enum_end && masked[ve] == b'{' {
                    if let Some(be) = find_matching_brace(masked, ve) {
                        ve = be;
                    }
                } else if ve < enum_end && masked[ve] == b'=' {
                    while ve < enum_end && !matches!(masked[ve], b',' | b'}') {
                        ve += 1;
                    }
                }
                while ve < enum_end && masked[ve].is_ascii_whitespace() {
                    ve += 1;
                }
                if ve < enum_end && masked[ve] == b',' {
                    ve += 1;
                }
                let start = extend_start_with_annotations(src, masked, line_start, b'#');
                let end = ve.min(enum_end);
                blocks.push((
                    token_fingerprint(&src[start..end], Lang::Rust),
                    byte_to_line(src, start),
                    byte_to_line(src, end.saturating_sub(1)),
                ));
            }
        }
    }

    if blocks.is_empty() {
        return None;
    }
    blocks.sort_by(|a, b| a.0.cmp(&b.0));
    let min_line = blocks.iter().map(|b| b.1).min().unwrap_or(1);
    let max_end = blocks.iter().map(|b| b.2).max().unwrap_or(min_line);
    let combined = blocks.into_iter().map(|b| b.0).collect::<Vec<_>>().join("|");
    Some(AnchorExtract::plain(short_hash(&combined), min_line, max_end))
}

fn extract_jsts_symbol_ext(src: &str, masked: &[u8], raw_sym: &str) -> Option<AnchorExtract> {
    let (_qual, name) = parse_qualified_symbol(raw_sym);
    if name.is_empty() {
        return None;
    }
    let mut blocks: Vec<(String, i64, i64)> = Vec::new();
    for pos in contains_word_in_masked(masked, &name) {
        let mut prev = pos;
        while prev > 0 && masked[prev - 1].is_ascii_whitespace() {
            prev -= 1;
        }
        let prev_word = {
            let mut ps = prev;
            while ps > 0 && (masked[ps - 1].is_ascii_alphanumeric() || masked[ps - 1] == b'_') {
                ps -= 1;
            }
            &masked[ps..prev]
        };
        let mut j = pos + name.len();
        while j < masked.len() && masked[j].is_ascii_whitespace() {
            j += 1;
        }

    // Case 1: function / class / interface / type declaration (allow multi-line class/interface headers!)
        if matches!(prev_word, b"function" | b"class" | b"interface" | b"type") {
            let mut k = j;
            if matches!(prev_word, b"class" | b"interface") {
                while k < masked.len() && masked[k] != b'{' && masked[k] != b';' {
                    k += 1;
                }
            } else {
                while k < masked.len() && masked[k] != b'{' && masked[k] != b';' && masked[k] != b'\n' {
                    k += 1;
                }
            }
            let end = if k < masked.len() && masked[k] == b'{' {
                find_matching_brace(masked, k)?
            } else {
                let mut e = k;
                while e < masked.len() && masked[e] != b';' && masked[e] != b'\n' {
                    e += 1;
                }
                (e + 1).min(src.len())
            };
            let decl_start = src[..pos].rfind('\n').map(|p| p + 1).unwrap_or(0);
            blocks.push((
                token_fingerprint(&src[decl_start..end], Lang::JsTs),
                byte_to_line(src, decl_start),
                byte_to_line(src, end.saturating_sub(1)),
            ));
            continue;
        }

        // Case 2: const/let/var foo = (...) => { ... } or single-expr arrow (ASI)
        if j < masked.len() && masked[j] == b'=' && !masked[j..].starts_with(b"==") {
            let mut k = j + 1;
            if let Some(arrow_rel) = std::str::from_utf8(&masked[k..])
                .unwrap_or("")
                .find("=>")
            {
                let after_arrow_pos = k + arrow_rel + 2;
                let mut a = after_arrow_pos;
                while a < masked.len() && masked[a].is_ascii_whitespace() {
                    a += 1;
                }
                let end = if a < masked.len() && masked[a] == b'{' {
                    find_matching_brace(masked, a)?
                } else {
                    let mut e = a;
                    while e < masked.len() && masked[e] != b';' && masked[e] != b'\n' {
                        e += 1;
                    }
                    e
                };
                let decl_start = src[..pos].rfind('\n').map(|p| p + 1).unwrap_or(0);
                blocks.push((
                    token_fingerprint(&src[decl_start..end], Lang::JsTs),
                    byte_to_line(src, decl_start),
                    byte_to_line(src, end.saturating_sub(1)),
                ));
                continue;
            }
            while k < masked.len() && masked[k] != b'{' && masked[k] != b'\n' {
                k += 1;
            }
            if k < masked.len() && masked[k] == b'{' {
                if let Some(end) = find_matching_brace(masked, k) {
                    let decl_start = src[..pos].rfind('\n').map(|p| p + 1).unwrap_or(0);
                    blocks.push((
                        token_fingerprint(&src[decl_start..end], Lang::JsTs),
                        byte_to_line(src, decl_start),
                        byte_to_line(src, end.saturating_sub(1)),
                    ));
                    continue;
                }
            }
            // Case 2b: Scalar/primitive const/let/var declaration (`export const SET_TOKEN = 'SET_TOKEN'`)
            if matches!(prev_word, b"const" | b"let" | b"var") {
                let mut e = j + 1;
                while e < masked.len() && masked[e] != b';' && masked[e] != b'\n' {
                    e += 1;
                }
                let end = if e < masked.len() && masked[e] == b';' {
                    e + 1
                } else {
                    e
                };
                let decl_start = src[..pos].rfind('\n').map(|p| p + 1).unwrap_or(0);
                blocks.push((
                    token_fingerprint(&src[decl_start..end], Lang::JsTs),
                    byte_to_line(src, decl_start),
                    byte_to_line(src, end.saturating_sub(1)),
                ));
                continue;
            }
        }

        // Case 2c: Object/Vuex/module property entry (`FOO: ...` or `FOO: { ... }`)
        if j < masked.len() && masked[j] == b':' && !masked[j..].starts_with(b"::") {
            let line_start = src[..pos].rfind('\n').map(|p| p + 1).unwrap_or(0);
            let before = std::str::from_utf8(&masked[line_start..pos])
                .unwrap_or("")
                .trim();
            if before.is_empty() || before.ends_with('{') || before.ends_with(',') {
                let mut a = j + 1;
                while a < masked.len() && masked[a].is_ascii_whitespace() {
                    a += 1;
                }
                let end = if a < masked.len() && masked[a] == b'{' {
                    find_matching_brace(masked, a).unwrap_or(a + 1)
                } else {
                    let mut e = a;
                    while e < masked.len() && !matches!(masked[e], b',' | b'\n' | b';' | b'}') {
                        e += 1;
                    }
                    e
                };
                blocks.push((
                    token_fingerprint(&src[line_start..end], Lang::JsTs),
                    byte_to_line(src, line_start),
                    byte_to_line(src, end.saturating_sub(1)),
                ));
                continue;
            }
        }

        // Case 3: Object / Pinia / Vue Options method `async login(...) { ... }`
        if j < masked.len() && masked[j] == b'(' && !matches!(prev_word, b"if" | b"for" | b"while" | b"switch" | b"catch") {
            let mut pdepth = 0usize;
            let mut k = j;
            while k < masked.len() {
                if masked[k] == b'(' {
                    pdepth += 1;
                } else if masked[k] == b')' {
                    pdepth -= 1;
                    if pdepth == 0 {
                        k += 1;
                        break;
                    }
                }
                k += 1;
            }
            while k < masked.len() && masked[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < masked.len() && masked[k] == b'{' {
                if let Some(end) = find_matching_brace(masked, k) {
                    let decl_start = src[..pos].rfind('\n').map(|p| p + 1).unwrap_or(0);
                    blocks.push((
                        token_fingerprint(&src[decl_start..end], Lang::JsTs),
                        byte_to_line(src, decl_start),
                        byte_to_line(src, end.saturating_sub(1)),
                    ));
                }
            }
        }
    }

    if blocks.is_empty() {
        return None;
    }
    blocks.sort_by(|a, b| a.0.cmp(&b.0));
    let min_line = blocks.iter().map(|b| b.1).min().unwrap_or(1);
    let max_end = blocks.iter().map(|b| b.2).max().unwrap_or(min_line);
    let combined = blocks.into_iter().map(|b| b.0).collect::<Vec<_>>().join("|");
    Some(AnchorExtract::plain(short_hash(&combined), min_line, max_end))
}

/// Extract `<script...>` block contents from a Vue SFC (skipping HTML comments).
fn extract_vue_scripts(src: &str) -> Vec<(String, i64)> {
    let masked = mask_non_code(src, Lang::Vue);
    let ms = String::from_utf8_lossy(&masked);
    let mut blocks = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = ms[cursor..].find("<script") {
        let tag_start = cursor + rel;
        let Some(gt_rel) = ms[tag_start..].find('>') else {
            break;
        };
        let body_start = tag_start + gt_rel + 1;
        let Some(close_rel) = ms[body_start..].find("</script>") else {
            break;
        };
        let body_end = body_start + close_rel;
        let line_offset = byte_to_line(src, body_start) - 1;
        blocks.push((src[body_start..body_end].to_string(), line_offset));
        cursor = body_end + "</script>".len();
    }
    blocks
}

fn extract_vue_symbol_ext(src: &str, raw_sym: &str) -> Option<AnchorExtract> {
    let scripts = extract_vue_scripts(src);
    let mut found = Vec::new();
    for (script_body, line_off) in scripts {
        let sm = mask_non_code(&script_body, Lang::JsTs);
        if let Some(ex) = extract_jsts_symbol_ext(&script_body, &sm, raw_sym) {
            found.push((ex.hash, ex.start_line + line_off, ex.end_line + line_off));
        }
    }
    if found.is_empty() {
        return None;
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    let line = found.iter().map(|x| x.1).min().unwrap_or(1);
    let end_line = found.iter().map(|x| x.2).max().unwrap_or(line);
    let combined = found.into_iter().map(|x| x.0).collect::<Vec<_>>().join("|");
    Some(AnchorExtract::plain(short_hash(&combined), line, end_line))
}

fn extract_python_symbol_ext(src: &str, raw_sym: &str) -> Option<AnchorExtract> {
    let (_qual, name) = parse_qualified_symbol(raw_sym);
    if name.is_empty() {
        return None;
    }
    let lines: Vec<&str> = src.lines().collect();
    let mut blocks = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim_start();
        let is_def = trimmed.starts_with(&format!("def {name}("))
            || trimmed.starts_with(&format!("async def {name}("))
            || trimmed.starts_with(&format!("class {name}("))
            || trimmed.starts_with(&format!("class {name}:"));
        if !is_def {
            i += 1;
            continue;
        }
        let base_indent = line.len() - trimmed.len();
        // Walk back over contiguous `@decorator(...)` lines
        let mut start_line = i;
        while start_line > 0 {
            let prev = lines[start_line - 1].trim();
            if prev.starts_with('@') || prev.ends_with(')') || prev.ends_with(',') {
                let mut probe = start_line - 1;
                let mut found_at = prev.starts_with('@');
                while probe > 0 && !found_at {
                    let pt = lines[probe - 1].trim();
                    if pt.is_empty() {
                        break;
                    }
                    probe -= 1;
                    if pt.starts_with('@') {
                        found_at = true;
                        break;
                    }
                }
                if found_at {
                    start_line = probe;
                    continue;
                }
            }
            break;
        }
        // Advance forward honoring empty lines, #comments, paren depth > 0, triple quotes, and indent > base_indent
        let mut j = i;
        let mut paren_depth: isize = 0;
        let mut in_triple: Option<&'static str> = None;
        let mut saw_body_colon = false;
        while j < lines.len() {
            let cur = lines[j];
            let ct = cur.trim();
            if j > i
                && in_triple.is_none()
                && paren_depth <= 0
                && saw_body_colon
                && !ct.is_empty()
                && !ct.starts_with('#')
            {
                let ind = cur.len() - cur.trim_start().len();
                if ind <= base_indent {
                    break;
                }
            }
            // Scan parens and triple quotes on this line
            let cb = cur.as_bytes();
            let mut k = 0;
            while k < cb.len() {
                if let Some(delim) = in_triple {
                    if cb[k] == b'\\' && k + 1 < cb.len() {
                        k += 2;
                        continue;
                    }
                    if cur[k..].starts_with(delim) {
                        in_triple = None;
                        k += 3;
                        continue;
                    }
                    k += 1;
                    continue;
                }
                if cb[k] == b'#' {
                    break;
                }
                if cur[k..].starts_with("\"\"\"") {
                    in_triple = Some("\"\"\"");
                    k += 3;
                    continue;
                }
                if cur[k..].starts_with("'''") {
                    in_triple = Some("'''");
                    k += 3;
                    continue;
                }
                if cb[k] == b'"' || cb[k] == b'\'' {
                    let q = cb[k];
                    k += 1;
                    while k < cb.len() {
                        if cb[k] == b'\\' && k + 1 < cb.len() {
                            k += 2;
                            continue;
                        }
                        if cb[k] == q {
                            k += 1;
                            break;
                        }
                        k += 1;
                    }
                    continue;
                }
                match cb[k] {
                    b'(' | b'[' | b'{' => paren_depth += 1,
                    b')' | b']' | b'}' => paren_depth -= 1,
                    b':' if paren_depth == 0 => saw_body_colon = true,
                    _ => {}
                }
                k += 1;
            }
            j += 1;
        }
        let block = lines[start_line..j].join("\n");
        let s_line = (start_line + 1) as i64;
        let e_line = j.max(start_line + 1) as i64;
        blocks.push((token_fingerprint(&block, Lang::Python), s_line, e_line));
        i = j;
    }
    if blocks.is_empty() {
        return None;
    }
    blocks.sort_by(|a, b| a.0.cmp(&b.0));
    let min_line = blocks.iter().map(|b| b.1).min().unwrap_or(1);
    let max_end = blocks.iter().map(|b| b.2).max().unwrap_or(min_line);
    let combined = blocks.into_iter().map(|b| b.0).collect::<Vec<_>>().join("|");
    Some(AnchorExtract::plain(short_hash(&combined), min_line, max_end))
}

fn extract_properties_key(src: &str, key: &str) -> Option<(String, i64)> {
    let target = key.trim();
    if target.is_empty() {
        return None;
    }
    let lines: Vec<&str> = src.lines().collect();
    let mut matched = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line_no = (i + 1) as i64;
        let t = lines[i].trim_start();
        if t.is_empty() || t.starts_with('#') || t.starts_with('!') {
            i += 1;
            continue;
        }
        let mut logical = t.to_string();
        while logical.ends_with('\\') && i + 1 < lines.len() {
            logical.pop();
            i += 1;
            logical.push_str(lines[i].trim_start());
        }
        if let Some((k, v)) = logical.split_once('=').or_else(|| logical.split_once(':')) {
            let kt = k.trim();
            if kt == target || kt.starts_with(&format!("{target}.")) {
                matched.push((format!("{kt}={}", v.trim()), line_no));
            }
        }
        i += 1;
    }
    if matched.is_empty() {
        return None;
    }
    matched.sort_by(|a, b| a.0.cmp(&b.0));
    let min_line = matched.iter().map(|x| x.1).min().unwrap_or(1);
    let combined = matched.into_iter().map(|x| x.0).collect::<Vec<_>>().join("\n");
    Some((short_hash(&combined), min_line))
}

fn extract_toml_key(src: &str, key: &str) -> Option<(String, i64)> {
    let target = key.trim();
    let val: toml::Value = toml::from_str(src).ok()?;
    let mut cur = &val;
    for part in target.split('.') {
        cur = cur.get(part)?;
    }
    let norm = serde_json::to_string(cur).unwrap_or_default();
    let line = src
        .lines()
        .enumerate()
        .find(|(_, l)| l.contains(target.split('.').next_back().unwrap_or(target)))
        .map(|(i, _)| (i + 1) as i64)
        .unwrap_or(1);
    Some((short_hash(&norm), line))
}

fn extract_json_key(src: &str, key: &str) -> Option<(String, i64)> {
    let target = key.trim();
    let val: serde_json::Value = serde_json::from_str(src).ok()?;
    let mut cur = &val;
    for part in target.split('.') {
        cur = cur.get(part)?;
    }
    let norm = serde_json::to_string(cur).unwrap_or_default();
    let last_seg = target.split('.').next_back().unwrap_or(target);
    let line = src
        .lines()
        .enumerate()
        .find(|(_, l)| l.contains(&format!("\"{last_seg}\"")))
        .map(|(i, _)| (i + 1) as i64)
        .unwrap_or(1);
    Some((short_hash(&norm), line))
}

fn extract_yaml_key(src: &str, key: &str) -> Option<(String, i64)> {
    let target_last = key.trim().split('.').next_back().unwrap_or(key.trim());
    let lines: Vec<&str> = src.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix(&format!("{target_last}:")) {
            let base_indent = line.len() - trimmed.len();
            let mut block = vec![format!("{target_last}:{}", rest.trim())];
            let mut j = idx + 1;
            while j < lines.len() {
                let nl = lines[j];
                let nt = nl.trim_start();
                if nt.is_empty() {
                    block.push(String::new());
                    j += 1;
                    continue;
                }
                let ind = nl.len() - nt.len();
                if ind <= base_indent {
                    break;
                }
                block.push(nt.to_string());
                j += 1;
            }
            return Some((short_hash(&block.join("\n")), (idx + 1) as i64));
        }
    }
    None
}

/// Compute stripped file hash for non-block languages or unmatched files.
pub fn file_stripped_hash(src: &str, lang: Lang) -> String {
    if lang == Lang::Vue {
        // Focus stripped hash on script blocks + full trimmed non-comment content
        let scripts = extract_vue_scripts(src);
        if !scripts.is_empty() {
            let combined = scripts
                .into_iter()
                .map(|(s, _)| token_fingerprint(&s, Lang::JsTs))
                .collect::<Vec<_>>()
                .join("|");
            return short_hash(&combined);
        }
    }
    token_fingerprint(src, lang)
}

/// Return `COARSE_CLASS_ANCHOR:{sym}` warnings when a `gotcha`/`decision` memory binds
/// only coarse `TypeSignature` anchors without any method-level `SymbolBlock` or `ConfigKey`.
pub fn coarse_class_anchor_warnings(anchors: &[MemoryAnchorRecord]) -> Vec<String> {
    let has_fine = anchors
        .iter()
        .any(|a| matches!(a.anchor_kind, AnchorKind::SymbolBlock | AnchorKind::ConfigKey));
    if has_fine {
        return Vec::new();
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for a in anchors {
        if a.anchor_kind == AnchorKind::TypeSignature && seen.insert(a.symbol_name.clone()) {
            out.push(format!("COARSE_CLASS_ANCHOR:{}", a.symbol_name));
        }
    }
    out
}

/// Build M paths × N symbols cross-bound `MemoryAnchorRecord`s for a memory.
/// When `symbols` is non-empty and at least one precise symbol anchor binds,
/// auxiliary files that do not define any declared symbol bind `AnchorKind::PathExists`
/// instead of noisy `FileStripped`. Pure symbol-less memories preserve `FileStripped`.
pub fn build_memory_anchors(
    memory_id: &str,
    root_path: &str,
    paths: &[String],
    symbols: &[String],
) -> BuiltAnchors {
    let mut cache = AnchorScanCache::new();
    build_memory_anchors_cached(memory_id, root_path, paths, symbols, &mut cache)
}

pub fn build_memory_anchors_cached(
    memory_id: &str,
    root_path: &str,
    paths: &[String],
    symbols: &[String],
    cache: &mut AnchorScanCache,
) -> BuiltAnchors {
    let now = now_ts();
    if root_path.is_empty() || paths.is_empty() {
        return BuiltAnchors {
            anchors: Vec::new(),
            missing_paths: Vec::new(),
            unresolved_symbols: symbols.to_vec(),
            warnings: Vec::new(),
        };
    }

    let root = Path::new(root_path);
    let mut anchors = Vec::new();
    let mut missing_paths = Vec::new();
    let mut unmatched_files: Vec<(String, Arc<str>, Lang)> = Vec::new();
    let mut matched_symbols: HashSet<String> = HashSet::new();
    let mut warnings = Vec::new();
    let mut unique_paths: BTreeSet<String> = BTreeSet::new();
    for p in paths {
        let t = p.trim().to_string();
        if !t.is_empty() {
            unique_paths.insert(t);
        }
    }

    for rel in unique_paths.into_iter().take(24) {
        if path_has_symlink_component(root, &rel) {
            missing_paths.push(rel.clone());
            warnings.push(format!("ANCHOR_SYMLINK_REJECTED:{rel}"));
            continue;
        }
        let Some(full) = resolve_contained_path(root, &rel) else {
            missing_paths.push(rel.clone());
            warnings.push(format!("ANCHOR_PATH_OUTSIDE:{rel}"));
            continue;
        };
        let Ok(meta) = std::fs::symlink_metadata(&full) else {
            missing_paths.push(rel.clone());
            warnings.push(format!("ANCHOR_PATH_MISSING:{rel}"));
            continue;
        };
        if meta.file_type().is_symlink() {
            missing_paths.push(rel.clone());
            warnings.push(format!("ANCHOR_SYMLINK_REJECTED:{rel}"));
            continue;
        }
        if meta.is_dir() {
            anchors.push(MemoryAnchorRecord {
                anchor_id: 0,
                memory_id: memory_id.to_string(),
                rel_path: rel,
                symbol_name: String::new(),
                anchor_kind: AnchorKind::DirListing,
                block_hash: dir_listing_hash(&full),
                line_hint: 0,
                end_line: 0,
                updated_at: now,
            });
            continue;
        }
        if !meta.is_file() {
            missing_paths.push(rel.clone());
            continue;
        }
        let cs_res = cache
            .load_file(root, &rel)
            .map(|cs| (Arc::clone(&cs.src), cs.lang));
        let (src, lang) = match cs_res {
            Ok(pair) => pair,
            Err(reason) => {
                if matches!(reason.as_str(), "missing" | "outside_or_escape" | "symlink_rejected") {
                    missing_paths.push(rel.clone());
                }
                warnings.push(format!("ANCHOR_SKIPPED:{rel}:{reason}"));
                continue;
            }
        };
        let mut file_matched_any_sym = false;
        if (lang.is_code_block_lang() || lang.is_config_lang()) && !symbols.is_empty() {
            let key = AnchorScanCache::cache_key(root, &rel);
            let cs_ref = cache.files.get(&key).and_then(|r| r.as_ref().ok()).expect("loaded above");
            let was_unmasked = lang.is_code_block_lang() && cs_ref.masked.get().is_none();
            let masked_opt = if lang.is_code_block_lang() {
                Some(cs_ref.masked())
            } else {
                None
            };
            let java_types_opt = if lang == Lang::Java {
                Some(cs_ref.java_types())
            } else {
                None
            };
            let rust_impls_opt = if lang == Lang::Rust {
                Some(cs_ref.rust_impls())
            } else {
                None
            };
            if was_unmasked {
                cache.mask_ops += 1;
            }
            for sym in symbols {
                // Prefer `TypeSignature` for Java/TS/JS/Vue/Python classes & interfaces.
                if let Some(masked) = masked_opt {
                    if let Some(ex) = extract_type_signature_with_masked(
                        &src,
                        masked,
                        lang,
                        sym,
                        java_types_opt,
                    ) {
                        file_matched_any_sym = true;
                        matched_symbols.insert(sym.clone());
                        anchors.push(MemoryAnchorRecord {
                            anchor_id: 0,
                            memory_id: memory_id.to_string(),
                            rel_path: rel.clone(),
                            symbol_name: sym.clone(),
                            anchor_kind: AnchorKind::TypeSignature,
                            block_hash: ex.hash,
                            line_hint: ex.start_line,
                            end_line: ex.end_line,
                            updated_at: now,
                        });
                        continue;
                    }
                }
                if let Some(ex) = extract_symbol_anchor_with_masked(
                    &src,
                    masked_opt,
                    lang,
                    sym,
                    java_types_opt,
                    rust_impls_opt,
                ) {
                    file_matched_any_sym = true;
                    matched_symbols.insert(sym.clone());
                    let ak = if lang.is_config_lang() {
                        AnchorKind::ConfigKey
                    } else {
                        AnchorKind::SymbolBlock
                    };
                    anchors.push(MemoryAnchorRecord {
                        anchor_id: 0,
                        memory_id: memory_id.to_string(),
                        rel_path: rel.clone(),
                        symbol_name: sym.clone(),
                        anchor_kind: ak,
                        block_hash: ex.hash,
                        line_hint: ex.start_line,
                        end_line: ex.end_line,
                        updated_at: now,
                    });
                }
            }
        }
        if !file_matched_any_sym {
            unmatched_files.push((rel, src, lang));
        }
    }

    let has_precise_symbol_anchor = !symbols.is_empty()
        && anchors.iter().any(|a| a.anchor_kind.is_precise_symbol());

    for (rel, src, lang) in unmatched_files {
        let line_count = src.lines().count().max(1) as i64;
        if has_precise_symbol_anchor {
            anchors.push(MemoryAnchorRecord {
                anchor_id: 0,
                memory_id: memory_id.to_string(),
                rel_path: rel,
                symbol_name: String::new(),
                anchor_kind: AnchorKind::PathExists,
                block_hash: "exists".to_string(),
                line_hint: 1,
                end_line: 1,
                updated_at: now,
            });
        } else {
            anchors.push(MemoryAnchorRecord {
                anchor_id: 0,
                memory_id: memory_id.to_string(),
                rel_path: rel,
                symbol_name: String::new(),
                anchor_kind: AnchorKind::FileStripped,
                block_hash: file_stripped_hash(&src, lang),
                line_hint: 1,
                end_line: line_count,
                updated_at: now,
            });
        }
    }

    let mut unresolved_symbols = Vec::new();
    for sym in symbols {
        if !matched_symbols.contains(sym) {
            unresolved_symbols.push(sym.clone());
            warnings.push(format!("UNRESOLVED_SYMBOL_ANCHOR:{sym}"));
        }
    }

    BuiltAnchors {
        anchors,
        missing_paths,
        unresolved_symbols,
        warnings,
    }
}

/// Live verify existing `MemoryAnchorRecord`s against disk (zero git subprocesses!).
/// Priority: `PathMissing > SymbolMissing > SymbolModified > FileModified > Ok`.
pub fn verify_memory_anchors(root_path: &str, anchors: &[MemoryAnchorRecord]) -> AnchorVerifyReport {
    let mut cache = AnchorScanCache::new();
    verify_memory_anchors_cached(root_path, anchors, &mut cache)
}

pub fn verify_memory_anchors_cached(
    root_path: &str,
    anchors: &[MemoryAnchorRecord],
    cache: &mut AnchorScanCache,
) -> AnchorVerifyReport {
    let mut missing_paths = Vec::new();
    let mut missing_core_paths = Vec::new();
    let mut missing_aux_paths = Vec::new();
    let mut has_ok_precise_symbol = false;
    let mut missing_symbols = Vec::new();
    let mut modified_symbols = Vec::new();
    let mut modified_files = Vec::new();
    let mut modified_entries = Vec::new();
    let mut shifted_spans = Vec::new();
    let mut details = Vec::new();

    if root_path.is_empty() || anchors.is_empty() {
        return AnchorVerifyReport {
            drift_status: DriftStatus::Ok,
            details,
            missing_paths,
            missing_aux_paths,
            missing_symbols,
            modified_symbols,
            modified_files,
            modified_entries,
            shifted_spans,
        };
    }

    let root = Path::new(root_path);
    for a in anchors {
        let is_aux = a.anchor_kind == AnchorKind::PathExists;
        let record_missing_path = |rel: &str,
                                   is_aux: bool,
                                   missing_paths: &mut Vec<String>,
                                   missing_core_paths: &mut Vec<String>,
                                   missing_aux_paths: &mut Vec<String>| {
            if !missing_paths.iter().any(|p| p == rel) {
                missing_paths.push(rel.to_string());
            }
            if is_aux {
                if !missing_aux_paths.iter().any(|p| p == rel) {
                    missing_aux_paths.push(rel.to_string());
                }
            } else if !missing_core_paths.iter().any(|p| p == rel) {
                missing_core_paths.push(rel.to_string());
            }
        };
        if path_has_symlink_component(root, &a.rel_path) {
            record_missing_path(
                &a.rel_path,
                is_aux,
                &mut missing_paths,
                &mut missing_core_paths,
                &mut missing_aux_paths,
            );
            details.push(format!("symlink_rejected:{}", a.rel_path));
            continue;
        }
        let Some(full) = resolve_contained_path(root, &a.rel_path) else {
            record_missing_path(
                &a.rel_path,
                is_aux,
                &mut missing_paths,
                &mut missing_core_paths,
                &mut missing_aux_paths,
            );
            details.push(format!("path_outside:{}", a.rel_path));
            continue;
        };
        let Ok(meta) = std::fs::symlink_metadata(&full) else {
            record_missing_path(
                &a.rel_path,
                is_aux,
                &mut missing_paths,
                &mut missing_core_paths,
                &mut missing_aux_paths,
            );
            if is_aux {
                details.push(format!("aux_path_missing:{}", a.rel_path));
            } else {
                details.push(format!("path_missing:{}", a.rel_path));
            }
            continue;
        };
        if meta.file_type().is_symlink() {
            record_missing_path(
                &a.rel_path,
                is_aux,
                &mut missing_paths,
                &mut missing_core_paths,
                &mut missing_aux_paths,
            );
            details.push(format!("symlink_rejected:{}", a.rel_path));
            continue;
        }
        match a.anchor_kind {
            AnchorKind::PathExists => {
                if !meta.is_file() && !meta.is_dir() {
                    record_missing_path(
                        &a.rel_path,
                        true,
                        &mut missing_paths,
                        &mut missing_core_paths,
                        &mut missing_aux_paths,
                    );
                    details.push(format!("path_invalid:{}", a.rel_path));
                }
            }
            AnchorKind::DirListing => {
                if !meta.is_dir() {
                    if !missing_paths.contains(&a.rel_path) {
                        missing_paths.push(a.rel_path.clone());
                    }
                    details.push(format!("not_dir:{}", a.rel_path));
                } else {
                    let cur_hash = dir_listing_hash(&full);
                    if cur_hash != a.block_hash {
                        modified_files.push(a.rel_path.clone());
                        modified_entries.push(ModifiedAnchorInfo {
                            rel_path: a.rel_path.clone(),
                            symbol_name: String::new(),
                            anchor_kind: AnchorKind::DirListing,
                            stored_hash: a.block_hash.clone(),
                            live_hash: cur_hash,
                            live_line: 0,
                            end_line: 0,
                            compact_skeleton: None,
                            skeleton_truncated: false,
                            skeleton_fields_omitted: false,
                            omitted_field_tokens: Vec::new(),
                        });
                        details.push(format!("dir_modified:{}", a.rel_path));
                    }
                }
            }
            AnchorKind::FileStripped => {
                let Ok(src) = cache.read_source(root, &a.rel_path) else {
                    modified_files.push(a.rel_path.clone());
                    continue;
                };
                let lang = Lang::from_path(&a.rel_path);
                let cur_hash = file_stripped_hash(&src, lang);
                if cur_hash != a.block_hash {
                    let line_count = src.lines().count().max(1) as i64;
                    modified_files.push(a.rel_path.clone());
                    modified_entries.push(ModifiedAnchorInfo {
                        rel_path: a.rel_path.clone(),
                        symbol_name: String::new(),
                        anchor_kind: AnchorKind::FileStripped,
                        stored_hash: a.block_hash.clone(),
                        live_hash: cur_hash,
                        live_line: 1,
                        end_line: line_count,
                        compact_skeleton: None,
                        skeleton_truncated: false,
                        skeleton_fields_omitted: false,
                        omitted_field_tokens: Vec::new(),
                    });
                    details.push(format!("file_modified:{}", a.rel_path));
                }
            }
            AnchorKind::TypeSignature => {
                if cache.load_file(root, &a.rel_path).is_err() {
                    modified_files.push(a.rel_path.clone());
                    continue;
                }
                let key = AnchorScanCache::cache_key(root, &a.rel_path);
                let cs_ref = cache.files.get(&key).and_then(|r| r.as_ref().ok()).expect("loaded above");
                let lang = cs_ref.lang;
                let was_unmasked = cs_ref.masked.get().is_none();
                let masked = cs_ref.masked();
                let java_types_opt = if lang == Lang::Java {
                    Some(cs_ref.java_types())
                } else {
                    None
                };
                if was_unmasked {
                    cache.mask_ops += 1;
                }
                match extract_type_signature_with_masked(
                    &cs_ref.src,
                    masked,
                    lang,
                    &a.symbol_name,
                    java_types_opt,
                ) {
                    None => {
                        missing_symbols.push(format!("{}:{}", a.rel_path, a.symbol_name));
                        details.push(format!("symbol_missing:{}:{}", a.rel_path, a.symbol_name));
                    }
                    Some(ex) => {
                        if ex.hash != a.block_hash {
                            modified_symbols.push(format!("{}:{}", a.rel_path, a.symbol_name));
                            modified_entries.push(ModifiedAnchorInfo {
                                rel_path: a.rel_path.clone(),
                                symbol_name: a.symbol_name.clone(),
                                anchor_kind: AnchorKind::TypeSignature,
                                stored_hash: a.block_hash.clone(),
                                live_hash: ex.hash,
                                live_line: ex.start_line,
                                end_line: ex.end_line,
                                compact_skeleton: ex.compact_skeleton,
                                skeleton_truncated: ex.skeleton_truncated,
                                skeleton_fields_omitted: ex.skeleton_fields_omitted,
                                omitted_field_tokens: ex.omitted_field_tokens,
                            });
                            details.push(format!("symbol_modified:{}:{}", a.rel_path, a.symbol_name));
                        } else {
                            has_ok_precise_symbol = true;
                            if a.anchor_id > 0
                                && (ex.start_line != a.line_hint || ex.end_line != a.end_line)
                            {
                                shifted_spans.push((a.anchor_id, ex.start_line, ex.end_line));
                            }
                        }
                    }
                }
            }
            AnchorKind::SymbolBlock | AnchorKind::ConfigKey => {
                if cache.load_file(root, &a.rel_path).is_err() {
                    modified_files.push(a.rel_path.clone());
                    continue;
                }
                let key = AnchorScanCache::cache_key(root, &a.rel_path);
                let cs_ref = cache.files.get(&key).and_then(|r| r.as_ref().ok()).expect("loaded above");
                let lang = cs_ref.lang;
                let masked_opt = if lang.is_code_block_lang() {
                    Some(cs_ref.masked())
                } else {
                    None
                };
                let java_types_opt = if lang == Lang::Java {
                    Some(cs_ref.java_types())
                } else {
                    None
                };
                let rust_impls_opt = if lang == Lang::Rust {
                    Some(cs_ref.rust_impls())
                } else {
                    None
                };
                match extract_symbol_anchor_with_masked(
                    &cs_ref.src,
                    masked_opt,
                    lang,
                    &a.symbol_name,
                    java_types_opt,
                    rust_impls_opt,
                ) {
                    None => {
                        missing_symbols.push(format!("{}:{}", a.rel_path, a.symbol_name));
                        details.push(format!("symbol_missing:{}:{}", a.rel_path, a.symbol_name));
                    }
                    Some(ex) => {
                        if ex.hash != a.block_hash {
                            modified_symbols.push(format!("{}:{}", a.rel_path, a.symbol_name));
                            modified_entries.push(ModifiedAnchorInfo {
                                rel_path: a.rel_path.clone(),
                                symbol_name: a.symbol_name.clone(),
                                anchor_kind: a.anchor_kind,
                                stored_hash: a.block_hash.clone(),
                                live_hash: ex.hash,
                                live_line: ex.start_line,
                                end_line: ex.end_line,
                                compact_skeleton: ex.compact_skeleton,
                                skeleton_truncated: ex.skeleton_truncated,
                                skeleton_fields_omitted: ex.skeleton_fields_omitted,
                                omitted_field_tokens: ex.omitted_field_tokens,
                            });
                            details.push(format!("symbol_modified:{}:{}", a.rel_path, a.symbol_name));
                        } else {
                            has_ok_precise_symbol = true;
                            if a.anchor_id > 0
                                && (ex.start_line != a.line_hint || ex.end_line != a.end_line)
                            {
                                shifted_spans.push((a.anchor_id, ex.start_line, ex.end_line));
                            }
                        }
                    }
                }
            }
        }
    }

    let drift_status = if !missing_core_paths.is_empty() {
        DriftStatus::PathMissing
    } else if !missing_symbols.is_empty() {
        DriftStatus::SymbolMissing
    } else if !modified_symbols.is_empty() {
        DriftStatus::SymbolModified
    } else if !missing_aux_paths.is_empty() {
        if has_ok_precise_symbol {
            // Core precise symbol anchors are all healthy; missing auxiliary PathExists
            // is minor drift (auto-healed by Tier-0 sweep) rather than catastrophic PathMissing.
            DriftStatus::FileModified
        } else {
            DriftStatus::PathMissing
        }
    } else if !modified_files.is_empty() {
        DriftStatus::FileModified
    } else {
        DriftStatus::Ok
    };

    AnchorVerifyReport {
        drift_status,
        details,
        missing_paths,
        missing_aux_paths,
        missing_symbols,
        modified_symbols,
        modified_files,
        modified_entries,
        shifted_spans,
    }
}

#[cfg(test)]
mod omitted_field_tests {
    use super::{extract_omitted_field_tokens, is_injected_or_plain_field_line};
    use std::collections::BTreeSet;

    fn tokens_for(line: &str) -> Vec<String> {
        let mut out = BTreeSet::new();
        extract_omitted_field_tokens(line.trim(), &mut out);
        out.into_iter().collect()
    }

    #[test]
    fn extracts_single_line_annotated_and_generic_fields_accurately() {
        // 1. Single-line annotated fields must be omitted AND yield field names + placeholders.
        let l1 = "@Autowired private UserService userService;";
        assert!(is_injected_or_plain_field_line(l1));
        assert_eq!(tokens_for(l1), vec!["userService"]);

        let l2 = "@Value(\"${billing.tax.rate:0.08}\") private BigDecimal taxRate;";
        assert!(is_injected_or_plain_field_line(l2));
        assert_eq!(tokens_for(l2), vec!["billing.tax.rate", "taxRate"]);

        let l3 = "@Qualifier(\"primary\") @Resource(name = \"ds,1\") private final DataSource mainDataSource;";
        assert!(is_injected_or_plain_field_line(l3));
        assert_eq!(tokens_for(l3), vec!["mainDataSource"]);

        // 2. Multi-parameter generic fields must NEVER leak type parameters (e.g. `Long`) as field tokens!
        let l4 = "private BiFunction<String, Long, Boolean> validator;";
        assert!(is_injected_or_plain_field_line(l4));
        assert_eq!(tokens_for(l4), vec!["validator"]);

        let l5 = "private Map<String, List<Integer>> cacheMap = Map.of(\"k\", List.of(1, 2));";
        assert_eq!(tokens_for(l5), vec!["cacheMap"]);

        // 3. Multiple declarators + shift operators + TypeScript generics/arrays
        let l6 = "private int mask = 1 << 8, shift = 16 >> 2;";
        assert!(is_injected_or_plain_field_line(l6));
        assert_eq!(tokens_for(l6), vec!["mask", "shift"]);

        let l7 = "private readonly retryPolicy: Map<string, number> = new Map();";
        assert_eq!(tokens_for(l7), vec!["retryPolicy"]);

        let l8 = "private byte payloadBuffer[];";
        assert!(is_injected_or_plain_field_line(l8));
        assert_eq!(tokens_for(l8), vec!["payloadBuffer"]);

        // 4. Single-line annotated constructor/method must NOT be omitted as a field!
        let ctor = "@Autowired public OrderService(UserRepo repo, TaxCalc calc) {}";
        assert!(!is_injected_or_plain_field_line(ctor));
        // Standalone annotation line (no semicolon) is still omitted as field decoration.
        assert!(is_injected_or_plain_field_line("@Autowired"));
        assert!(tokens_for("@Autowired").is_empty());

        // 5. Prefix-colliding non-injection annotations must NEVER be omitted as fields.
        for non_inj in [
            "@ValueObject",
            "@ResourceHandler",
            "@InjectMocks",
            "@LazyCollection",
            "@QualifierGroup",
        ] {
            assert!(
                !is_injected_or_plain_field_line(non_inj),
                "{non_inj} must not collide with injection annotations"
            );
        }

        // 6. Comparison `<` in multi-declarator initializers must NOT swallow subsequent fields.
        let cmp1 = "private boolean okFlag = a < b, otherFlag = c > d;";
        assert!(is_injected_or_plain_field_line(cmp1));
        assert_eq!(tokens_for(cmp1), vec!["okFlag", "otherFlag"]);

        let cmp2 = "private int firstVal = a < b ? 1 : 2, secondVal = 3;";
        assert!(is_injected_or_plain_field_line(cmp2));
        assert_eq!(tokens_for(cmp2), vec!["firstVal", "secondVal"]);

        let cmp3 = "private boolean condAlpha = a < b && c > d, condBeta = true;";
        assert!(is_injected_or_plain_field_line(cmp3));
        assert_eq!(tokens_for(cmp3), vec!["condAlpha", "condBeta"]);

        // 7. TypeScript complex generic types (object literal & arrow fn inside `<...>`)
        let ts1 = "private readonly mapper: Map<string, { a: number; b: string }> = new Map();";
        assert_eq!(tokens_for(ts1), vec!["mapper"]);
        let ts2 = "private readonly callback: Fn<(x: number) => boolean, string>;";
        assert_eq!(tokens_for(ts2), vec!["callback"]);
    }
}
