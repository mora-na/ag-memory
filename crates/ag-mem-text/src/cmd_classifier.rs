use crate::security::redact_secrets;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TechStack {
    Rust,
    Java,
    Node,
    Python,
    Go,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandClassification {
    pub category: String,
    pub skeleton: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandAnalysis {
    pub classification: CommandClassification,
    pub effective_cwd_hints: Vec<String>,
    pub tech_stacks: Vec<TechStack>,
}

/// Quote/pipe/`rtk`-aware native command classifier.
/// Returns `None` for pure read-only commands; returns `Some(CommandClassification)` for
/// mutating/build/test/git-write/deploy/install commands.
pub fn classify_command(cmd: &str) -> Option<CommandClassification> {
    analyze_command(cmd).map(|a| a.classification)
}

/// Full command analysis returning classification, mutating-segment effective CWD hints,
/// and strong ecosystem tech stacks (excludes generic scripting runtimes like `python3`/`node`).
pub fn analyze_command(cmd: &str) -> Option<CommandAnalysis> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }

    let segments = split_shell_segments(trimmed);
    let mut chosen_cat: Option<&'static str> = None;
    let mut skeletons: Vec<String> = Vec::new();
    let mut effective_cwd_hints: Vec<String> = Vec::new();
    let mut tech_stacks: Vec<TechStack> = Vec::new();
    let mut running_cwd: Option<String> = None;

    let push_hint = |hints: &mut Vec<String>, raw: &str| {
        let t = raw.trim().trim_end_matches('/');
        if !t.is_empty() && t != "." && t != "-" && !hints.iter().any(|h| h == t) {
            hints.push(t.to_string());
        }
    };
    let push_stack = |stacks: &mut Vec<TechStack>, st: TechStack| {
        if !stacks.contains(&st) {
            stacks.push(st);
        }
    };

    for seg in &segments {
        let mut seg_hints: Vec<String> = Vec::new();
        for subshell in extract_subshells(seg) {
            if let Some(sub_an) = analyze_command(&subshell) {
                let cat_static = intern_category(&sub_an.classification.category);
                chosen_cat = Some(higher_priority(chosen_cat, cat_static));
                skeletons.push(sub_an.classification.skeleton);
                for h in sub_an.effective_cwd_hints {
                    push_hint(&mut effective_cwd_hints, &h);
                }
                for s in sub_an.tech_stacks {
                    push_stack(&mut tech_stacks, s);
                }
            }
        }
        let has_redir = segment_has_output_redirect(seg);
        let tokens = tokenize_shell_segment(seg);
        extract_wrapper_cwd_hints(&tokens, &mut seg_hints);
        let core = strip_wrappers(&tokens);
        if core.is_empty() {
            if has_redir {
                chosen_cat = Some(higher_priority(chosen_cat, "file_op"));
                skeletons.push("redirect".to_string());
                for h in seg_hints {
                    push_hint(&mut effective_cwd_hints, &h);
                }
                if let Some(ref rc) = running_cwd {
                    push_hint(&mut effective_cwd_hints, rc);
                }
            }
            continue;
        }
        let prog = basename_lower(&core[0]);
        if matches!(prog.as_str(), "cd" | "pushd") && !has_redir {
            if let Some(dir_arg) = core.get(1).map(|s| s.as_str()).filter(|s| !s.starts_with('-')) {
                if dir_arg == "-" {
                    running_cwd = None;
                } else if dir_arg.starts_with('/') || dir_arg.starts_with('~') {
                    running_cwd = Some(dir_arg.to_string());
                } else if let Some(ref base) = running_cwd {
                    running_cwd = Some(format!("{}/{}", base.trim_end_matches('/'), dir_arg));
                } else {
                    running_cwd = Some(dir_arg.to_string());
                }
            }
            continue;
        }
        if prog == "popd" && !has_redir {
            running_cwd = None;
            continue;
        }

        // Extract runner/tool target directory hints BEFORE unwrapping runners like `uv --directory X run ...`
        extract_tool_cwd_hints(&prog, &core, &mut seg_hints);

        // Recursive unwrapping for `sh -c "..."`, `bash -c "..."`, `uv run ...`, `npx ...`, `pnpx ...`, `bunx ...`
        if let Some(unwrapped) = try_unwrap_runner(&prog, &core) {
            if let Some(inner_an) = analyze_command(&unwrapped) {
                let cat_static = intern_category(&inner_an.classification.category);
                chosen_cat = Some(higher_priority(chosen_cat, cat_static));
                skeletons.push(inner_an.classification.skeleton);
                if let Some(st) = infer_tech_stack(&prog) {
                    push_stack(&mut tech_stacks, st);
                }
                for st in inner_an.tech_stacks {
                    push_stack(&mut tech_stacks, st);
                }
                if !seg_hints.is_empty() {
                    for h in seg_hints {
                        push_hint(&mut effective_cwd_hints, &h);
                    }
                } else if !inner_an.effective_cwd_hints.is_empty() {
                    for h in inner_an.effective_cwd_hints {
                        push_hint(&mut effective_cwd_hints, &h);
                    }
                } else if let Some(ref rc) = running_cwd {
                    push_hint(&mut effective_cwd_hints, rc);
                }
                continue;
            }
        }
        let (sub, sub2) = extract_subcommands(&prog, &core);

        let seg_cat = classify_single(&prog, sub.as_deref(), sub2.as_deref(), &core, has_redir);
        if let Some(cat) = seg_cat {
            chosen_cat = Some(higher_priority(chosen_cat, cat));
            skeletons.push(build_skeleton(&prog, &core[1..]));
            if let Some(st) = infer_tech_stack(&prog) {
                push_stack(&mut tech_stacks, st);
            }
            if !seg_hints.is_empty() {
                for h in seg_hints {
                    push_hint(&mut effective_cwd_hints, &h);
                }
            } else if let Some(ref rc) = running_cwd {
                push_hint(&mut effective_cwd_hints, rc);
            }
        }
    }

    let cat = chosen_cat?;
    let raw_skel = skeletons.join(" && ");
    let (safe_skel, _) = redact_secrets(&raw_skel, 240);
    Some(CommandAnalysis {
        classification: CommandClassification {
            category: cat.to_string(),
            skeleton: safe_skel,
        },
        effective_cwd_hints,
        tech_stacks,
    })
}

fn infer_tech_stack(prog: &str) -> Option<TechStack> {
    match prog {
        "cargo" | "rustc" => Some(TechStack::Rust),
        "mvn" | "mvnw" | "gradle" | "gradlew" | "javac" => Some(TechStack::Java),
        "npm" | "pnpm" | "yarn" | "bun" | "vitest" | "jest" | "eslint" | "tsc" | "vue-tsc"
        | "npx" | "pnpx" | "bunx" => Some(TechStack::Node),
        "pytest" | "ruff" | "mypy" | "pyright" | "uv" | "pip" | "pip3" | "poetry" => {
            Some(TechStack::Python)
        }
        "go" => Some(TechStack::Go),
        _ => None,
    }
}

fn parent_dir_hint(path: &str) -> Option<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((parent, _)) = trimmed.rsplit_once('/') {
        if parent.is_empty() {
            Some("/".to_string())
        } else {
            Some(parent.to_string())
        }
    } else {
        None
    }
}

fn extract_wrapper_cwd_hints(tokens: &[String], hints: &mut Vec<String>) {
    let mut idx = 0usize;
    while idx < tokens.len() {
        let t = &tokens[idx];
        if t.contains('=') && !t.starts_with('-') && !t.starts_with('/') {
            let key = t.split('=').next().unwrap_or("");
            if !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                idx += 1;
                continue;
            }
        }
        let base = basename_lower(t);
        match base.as_str() {
            "env" => {
                idx += 1;
                while idx < tokens.len() {
                    let a = tokens[idx].as_str();
                    if a == "-C" || a == "--chdir" {
                        if let Some(dir) = tokens.get(idx + 1) {
                            hints.push(dir.clone());
                        }
                        idx += 2;
                    } else if let Some(dir) = a.strip_prefix("--chdir=") {
                        hints.push(dir.to_string());
                        idx += 1;
                    } else if matches!(a, "-u" | "-S") {
                        idx += 2;
                    } else if a.starts_with('-') || (a.contains('=') && !a.starts_with('/')) {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            "sudo" => {
                idx += 1;
                while idx < tokens.len() && tokens[idx].starts_with('-') {
                    let fl = tokens[idx].as_str();
                    if matches!(fl, "-u" | "-g" | "-C" | "-h" | "-p" | "-r" | "-t" | "-U") {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
            }
            "nice" => {
                idx += 1;
                while idx < tokens.len() && tokens[idx].starts_with('-') {
                    let fl = tokens[idx].as_str();
                    if matches!(fl, "-n" | "--adjustment") {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
            }
            "nohup" | "command" | "time" => {
                idx += 1;
                while idx < tokens.len() && tokens[idx].starts_with('-') {
                    idx += 1;
                }
            }
            "rtk" => {
                idx += 1;
                while idx < tokens.len() && tokens[idx].starts_with('-') {
                    idx += 1;
                }
                if tokens
                    .get(idx)
                    .map(|s| s.eq_ignore_ascii_case("bypass") || s.eq_ignore_ascii_case("proxy"))
                    .unwrap_or(false)
                {
                    idx += 1;
                }
            }
            "timeout" | "gtimeout" => {
                idx += 1;
                while idx < tokens.len() && tokens[idx].starts_with('-') {
                    let fl = tokens[idx].as_str();
                    if matches!(fl, "-s" | "--signal" | "-k" | "--kill-after") {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
                if idx < tokens.len() {
                    idx += 1;
                }
            }
            _ => break,
        }
    }
}

fn extract_tool_cwd_hints(prog: &str, core: &[String], hints: &mut Vec<String>) {
    let mut i = 1usize;
    while i < core.len() {
        let a = core[i].as_str();
        if a == "--" {
            break;
        }
        match prog {
            "git" => {
                if a == "-C" {
                    if let Some(d) = core.get(i + 1) {
                        hints.push(d.clone());
                    }
                    i += 2;
                    continue;
                }
                if let Some(d) = a.strip_prefix("--work-tree=") {
                    hints.push(d.to_string());
                } else if a == "--work-tree" {
                    if let Some(d) = core.get(i + 1) {
                        hints.push(d.clone());
                    }
                    i += 2;
                    continue;
                }
            }
            "cargo" => {
                if a == "--manifest-path" {
                    if let Some(p) = core.get(i + 1).and_then(|s| parent_dir_hint(s)) {
                        hints.push(p);
                    }
                    i += 2;
                    continue;
                }
                if let Some(p) = a.strip_prefix("--manifest-path=").and_then(parent_dir_hint) {
                    hints.push(p);
                }
            }
            "mvn" | "mvnw" => {
                if a == "-f" || a == "--file" {
                    if let Some(p) = core.get(i + 1).and_then(|s| parent_dir_hint(s)) {
                        hints.push(p);
                    }
                    i += 2;
                    continue;
                }
                if let Some(p) = a.strip_prefix("--file=").and_then(parent_dir_hint) {
                    hints.push(p);
                }
            }
            "gradle" | "gradlew" => {
                if a == "-p" || a == "--project-dir" {
                    if let Some(d) = core.get(i + 1) {
                        hints.push(d.clone());
                    }
                    i += 2;
                    continue;
                }
                if let Some(d) = a.strip_prefix("--project-dir=") {
                    hints.push(d.to_string());
                }
            }
            "pnpm" | "npm" | "yarn" | "bun" => {
                if matches!(a, "-C" | "--dir" | "--prefix" | "--cwd") {
                    if let Some(d) = core.get(i + 1) {
                        hints.push(d.clone());
                    }
                    i += 2;
                    continue;
                }
                for pfx in ["--dir=", "--prefix=", "--cwd="] {
                    if let Some(d) = a.strip_prefix(pfx) {
                        hints.push(d.to_string());
                    }
                }
            }
            "uv" => {
                if matches!(a, "--directory" | "--project") {
                    if let Some(d) = core.get(i + 1) {
                        hints.push(d.clone());
                    }
                    i += 2;
                    continue;
                }
                for pfx in ["--directory=", "--project="] {
                    if let Some(d) = a.strip_prefix(pfx) {
                        hints.push(d.to_string());
                    }
                }
            }
            "ag-memory" => {
                if matches!(a, "--source" | "--source-dir") {
                    if let Some(d) = core.get(i + 1) {
                        hints.push(d.clone());
                    }
                    i += 2;
                    continue;
                }
                for pfx in ["--source=", "--source-dir="] {
                    if let Some(d) = a.strip_prefix(pfx) {
                        hints.push(d.to_string());
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
}

fn higher_priority(cur: Option<&'static str>, next: &'static str) -> &'static str {
    let rank = |c: &str| match c {
        "test" => 10,
        "build" => 9,
        "lint" => 8,
        "db_migrate" => 7,
        "git_write" => 6,
        "pkg_install" => 5,
        "deploy" => 4,
        "docker" => 3,
        "file_op" => 2,
        _ => 1,
    };
    match cur {
        None => next,
        Some(c) if rank(next) > rank(c) => next,
        Some(c) => c,
    }
}

/// Extract a heredoc delimiter after `<<` (ignoring `<<<` here-strings).
fn parse_heredoc_delim(chars: &[char], idx: usize) -> Option<(String, usize)> {
    // chars[idx] == '<' && chars[idx+1] == '<'
    if chars.get(idx + 2) == Some(&'<') {
        return None;
    }
    let mut j = idx + 2;
    if chars.get(j) == Some(&'-') {
        j += 1;
    }
    while j < chars.len() && (chars[j] == ' ' || chars[j] == '\t') {
        j += 1;
    }
    let quote = match chars.get(j) {
        Some('\'') => {
            j += 1;
            Some('\'')
        }
        Some('"') => {
            j += 1;
            Some('"')
        }
        Some('\\') => {
            j += 1;
            None
        }
        _ => None,
    };
    let start = j;
    while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_' || chars[j] == '-') {
        j += 1;
    }
    if j == start {
        return None;
    }
    let delim: String = chars[start..j].iter().collect();
    if let Some(q) = quote {
        if chars.get(j) == Some(&q) {
            j += 1;
        }
    }
    Some((delim, j))
}

/// Split shell command on unquoted `&&`, `||`, `;`, `|`, and `\n`,
/// skipping heredoc bodies (`<< 'EOF' ... EOF`) so inline script content is never
/// misinterpreted as shell commands or output redirections.
fn split_shell_segments(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut pending_heredocs: Vec<String> = Vec::new();
    let chars: Vec<char> = cmd.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if escaped {
            cur.push(ch);
            escaped = false;
            i += 1;
            continue;
        }
        if ch == '\\' && !in_single {
            cur.push(ch);
            escaped = true;
            i += 1;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            cur.push(ch);
            i += 1;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            cur.push(ch);
            i += 1;
            continue;
        }
        if !in_single && !in_double {
            if ch == '<' && chars.get(i + 1) == Some(&'<') {
                if let Some((delim, next_i)) = parse_heredoc_delim(&chars, i) {
                    pending_heredocs.push(delim);
                    for &hc in &chars[i..next_i] {
                        cur.push(hc);
                    }
                    i = next_i;
                    continue;
                }
            }
            if ch == '\n' {
                if !cur.trim().is_empty() {
                    out.push(cur.trim().to_string());
                }
                cur.clear();
                i += 1;
                // Consume all pending heredoc bodies line-by-line
                if !pending_heredocs.is_empty() {
                    let delims = std::mem::take(&mut pending_heredocs);
                    for delim in delims {
                        while i < chars.len() {
                            let line_start = i;
                            while i < chars.len() && chars[i] != '\n' {
                                i += 1;
                            }
                            let line: String = chars[line_start..i].iter().collect();
                            if i < chars.len() && chars[i] == '\n' {
                                i += 1;
                            }
                            if line.trim() == delim {
                                break;
                            }
                        }
                    }
                }
                continue;
            }
            if ch == ';' {
                if !cur.trim().is_empty() {
                    out.push(cur.trim().to_string());
                }
                cur.clear();
                i += 1;
                continue;
            }
            if ch == '&' && chars.get(i + 1) == Some(&'&') {
                if !cur.trim().is_empty() {
                    out.push(cur.trim().to_string());
                }
                cur.clear();
                i += 2;
                continue;
            }
            if ch == '|' {
                if !cur.trim().is_empty() {
                    out.push(cur.trim().to_string());
                }
                cur.clear();
                if chars.get(i + 1) == Some(&'|') {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
        }
        cur.push(ch);
        i += 1;
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// Detect unquoted output redirection (`>`, `>>`, `1>`, `&>`) while ignoring `2>/dev/null`,
/// `2>&1`, and non-redirect operators (`=>`, `->`, `>=`, `<>`).
fn segment_has_output_redirect(seg: &str) -> bool {
    let chars: Vec<char> = seg.chars().collect();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if ch == '\\' && !in_single {
            escaped = true;
            i += 1;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_single && !in_double && ch == '>' {
            let prev = i.checked_sub(1).and_then(|p| chars.get(p)).copied();
            let next = chars.get(i + 1).copied();
            // Ignore fat arrow `=>`, thin arrow `->`, comparison `>=`, diamond `<>`
            if matches!(prev, Some('=' | '-' | '<')) || next == Some('=') {
                i += 1;
                continue;
            }
            let rest: String = chars[i..].iter().collect();
            let rest_trimmed = rest.trim_start_matches('>').trim_start();
            if rest_trimmed.starts_with("/dev/null")
                || rest_trimmed.starts_with("&1")
                || rest_trimmed.starts_with("&2")
            {
                i += 1;
                continue;
            }
            return true;
        }
        i += 1;
    }
    false
}

fn tokenize_shell_segment(seg: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in seg.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && !in_single {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if !in_single && !in_double && ch.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn intern_category(cat: &str) -> &'static str {
    match cat {
        "test" => "test",
        "build" => "build",
        "lint" => "lint",
        "db_migrate" => "db_migrate",
        "git_write" => "git_write",
        "pkg_install" => "pkg_install",
        "deploy" => "deploy",
        "docker" => "docker",
        "file_op" => "file_op",
        _ => "script",
    }
}

fn extract_subshells(seg: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = seg.as_bytes();
    let mut i = 0;
    let mut in_single = false;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if !in_single && bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'(') {
            let start = i + 2;
            let mut depth = 1usize;
            let mut j = start;
            while j < bytes.len() && depth > 0 {
                if bytes[j] == b'(' {
                    depth += 1;
                } else if bytes[j] == b')' {
                    depth -= 1;
                }
                j += 1;
            }
            if depth == 0 && j > start + 1 {
                let inner = seg[start..j - 1].trim();
                if !inner.is_empty() {
                    out.push(inner.to_string());
                }
            }
            i = j;
            continue;
        }
        i += 1;
    }
    out
}

fn try_unwrap_runner(prog: &str, core: &[String]) -> Option<String> {
    match prog {
        "sh" | "bash" | "zsh" => {
            let c_idx = core.iter().position(|a| a == "-c" || a == "-lc")?;
            let script = core.get(c_idx + 1)?;
            Some(script.clone())
        }
        "uv" => {
            let mut i = 1;
            while i < core.len() {
                let a = core[i].as_str();
                if matches!(
                    a,
                    "--directory" | "--project" | "--python" | "-p" | "--config-file" | "--cache-dir"
                ) {
                    i += 2;
                } else if a.starts_with('-') {
                    i += 1;
                } else {
                    break;
                }
            }
            if core.get(i).map(|s| s.eq_ignore_ascii_case("run")).unwrap_or(false) {
                i += 1;
                while i < core.len() {
                    let a = core[i].as_str();
                    if matches!(a, "--with" | "--python" | "-p" | "--directory" | "--project" | "--group" | "--extra" | "--package") {
                        i += 2;
                    } else if a.starts_with('-') {
                        i += 1;
                    } else {
                        break;
                    }
                }
                if i < core.len() {
                    return Some(core[i..].join(" "));
                }
            }
            None
        }
        "npx" | "pnpx" | "bunx" => {
            let mut i = 1;
            while i < core.len() {
                let a = core[i].as_str();
                if matches!(a, "-p" | "--package" | "-c" | "--call") {
                    i += 2;
                } else if a.starts_with('-') {
                    i += 1;
                } else {
                    break;
                }
            }
            if i < core.len() {
                return Some(core[i..].join(" "));
            }
            None
        }
        _ => None,
    }
}

/// Strip leading `VAR=val`, `env`, `rtk`, `rtk bypass`, `timeout`, `nohup`, `command`, `time`, `sudo`, `nice`
/// respecting option arity so flag values are never mistaken for the target executable.
fn strip_wrappers(tokens: &[String]) -> Vec<String> {
    let mut idx = 0;
    while idx < tokens.len() {
        let t = &tokens[idx];
        if t.contains('=') && !t.starts_with('-') && !t.starts_with('/') {
            let key = t.split('=').next().unwrap_or("");
            if !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                idx += 1;
                continue;
            }
        }
        let base = basename_lower(t);
        match base.as_str() {
            "sudo" => {
                idx += 1;
                while idx < tokens.len() && tokens[idx].starts_with('-') {
                    let fl = tokens[idx].as_str();
                    if matches!(fl, "-u" | "-g" | "-C" | "-h" | "-p" | "-r" | "-t" | "-U") {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
            }
            "env" => {
                idx += 1;
                while idx < tokens.len() {
                    let a = tokens[idx].as_str();
                    if matches!(a, "-u" | "-C" | "-S") {
                        idx += 2;
                    } else if a.starts_with('-') || (a.contains('=') && !a.starts_with('/')) {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            "nice" => {
                idx += 1;
                while idx < tokens.len() && tokens[idx].starts_with('-') {
                    let fl = tokens[idx].as_str();
                    if matches!(fl, "-n" | "--adjustment") {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
            }
            "nohup" | "command" | "time" => {
                idx += 1;
                while idx < tokens.len() && tokens[idx].starts_with('-') {
                    idx += 1;
                }
            }
            "rtk" => {
                idx += 1;
                while idx < tokens.len() && tokens[idx].starts_with('-') {
                    idx += 1;
                }
                if tokens
                    .get(idx)
                    .map(|s| s.eq_ignore_ascii_case("bypass") || s.eq_ignore_ascii_case("proxy"))
                    .unwrap_or(false)
                {
                    idx += 1;
                }
            }
            "timeout" | "gtimeout" => {
                idx += 1;
                while idx < tokens.len() && tokens[idx].starts_with('-') {
                    let fl = tokens[idx].as_str();
                    if matches!(fl, "-s" | "--signal" | "-k" | "--kill-after") {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
                if idx < tokens.len() {
                    idx += 1;
                }
            }
            _ => break,
        }
    }
    tokens[idx..].to_vec()
}

fn basename_lower(tok: &str) -> String {
    tok.rsplit('/').next().unwrap_or(tok).to_ascii_lowercase()
}

/// Extract the effective subcommand(s), skipping leading global flags such as
/// `git -C /path --no-pager -c key=val commit` or `cargo +nightly test`.
fn extract_subcommands(prog: &str, core: &[String]) -> (Option<String>, Option<String>) {
    let mut idx = 1usize;
    match prog {
        "git" => {
            while idx < core.len() {
                let a = core[idx].as_str();
                if matches!(
                    a,
                    "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--super-prefix"
                ) {
                    idx += 2;
                    continue;
                }
                if a.starts_with('-') {
                    idx += 1;
                    continue;
                }
                break;
            }
        }
        "cargo" => {
            while idx < core.len() {
                let a = core[idx].as_str();
                if a.starts_with('+') {
                    idx += 1;
                    continue;
                }
                if matches!(a, "--color" | "--config" | "-Z") {
                    idx += 2;
                    continue;
                }
                if a.starts_with('-') {
                    idx += 1;
                    continue;
                }
                break;
            }
        }
        "pnpm" | "npm" | "yarn" | "bun" => {
            while idx < core.len() {
                let a = core[idx].as_str();
                if matches!(
                    a,
                    "--filter" | "-F" | "-C" | "--dir" | "--prefix" | "--cwd" | "--workspace" | "-w"
                ) {
                    idx += 2;
                    continue;
                }
                if a.starts_with('-') {
                    idx += 1;
                    continue;
                }
                break;
            }
        }
        _ => {}
    }
    let sub = core.get(idx).map(|s| s.to_ascii_lowercase());
    let sub2 = core.get(idx + 1).map(|s| s.to_ascii_lowercase());
    (sub, sub2)
}

fn is_version_or_help(args: &[String]) -> bool {
    args.len() <= 2
        && args.iter().skip(1).any(|a| {
            matches!(
                a.as_str(),
                "--version" | "-V" | "-v" | "--help" | "-h" | "version"
            )
        })
}

fn classify_single(
    prog: &str,
    sub: Option<&str>,
    sub2: Option<&str>,
    args: &[String],
    has_redir: bool,
) -> Option<&'static str> {
    // Pure read-only utilities (unless redirecting output to a real file)
    if matches!(
        prog,
        "ls" | "ll"
            | "la"
            | "cat"
            | "bat"
            | "head"
            | "tail"
            | "less"
            | "more"
            | "rg"
            | "grep"
            | "egrep"
            | "fgrep"
            | "ag"
            | "ack"
            | "fd"
            | "find"
            | "pwd"
            | "which"
            | "where"
            | "whereis"
            | "type"
            | "echo"
            | "printf"
            | "wc"
            | "sort"
            | "uniq"
            | "cut"
            | "tr"
            | "awk"
            | "jq"
            | "yq"
            | "stat"
            | "file"
            | "uname"
            | "whoami"
            | "id"
            | "date"
            | "cal"
            | "df"
            | "du"
            | "ps"
            | "lsof"
            | "printenv"
            | "true"
            | "false"
            | "test"
            | "["
            | "tree"
            | "diff"
            | "difft"
            | "shasum"
            | "sha256sum"
            | "md5"
            | "md5sum"
            | "readlink"
            | "realpath"
            | "basename"
            | "dirname"
            | "cd"
            | "pushd"
            | "popd"
            | "dirs"
            | "export"
            | "unset"
            | "alias"
            | "use_jdk"
            | "use_node"
    ) {
        if has_redir {
            return Some("file_op");
        }
        return None;
    }

    if is_version_or_help(args) && !has_redir {
        return None;
    }

    match prog {
        "git" => match sub {
            Some(
                "status" | "diff" | "log" | "show" | "branch" | "rev-parse" | "ls-files"
                | "describe" | "shortlog" | "blame" | "reflog",
            ) => {
                let is_mutating_branch = matches!(sub, Some("branch"))
                    && args.iter().skip(2).any(|a| {
                        matches!(a.as_str(), "-d" | "-D" | "-m" | "-M" | "-c" | "-C")
                            || (!a.starts_with('-')
                                && !matches!(a.as_str(), "--list" | "--show-current"))
                    });
                if is_mutating_branch {
                    Some("git_write")
                } else if has_redir {
                    Some("file_op")
                } else {
                    None
                }
            }
            Some("stash") => {
                if matches!(sub2, Some("list" | "show")) && !has_redir {
                    None
                } else {
                    Some("git_write")
                }
            }
            Some("tag") => {
                let is_read = args
                    .iter()
                    .any(|a| matches!(a.as_str(), "-l" | "--list" | "-v" | "--verify"))
                    || args.len() <= 2;
                if is_read && !has_redir {
                    None
                } else {
                    Some("git_write")
                }
            }
            Some("remote") => {
                if matches!(
                    sub2,
                    Some("add" | "remove" | "rm" | "rename" | "set-url" | "set-head" | "prune")
                ) {
                    Some("git_write")
                } else if has_redir {
                    Some("file_op")
                } else {
                    None
                }
            }
            Some("config") => {
                let is_read = args.iter().any(|a| {
                    matches!(
                        a.as_str(),
                        "--get" | "--get-all" | "--list" | "-l" | "--show-origin"
                    )
                });
                let is_write = args.iter().any(|a| {
                    matches!(a.as_str(), "--unset" | "--unset-all" | "--add" | "--replace-all")
                }) || (!is_read && args.len() >= 4);
                if is_write {
                    Some("git_write")
                } else if has_redir {
                    Some("file_op")
                } else {
                    None
                }
            }
            Some(
                "commit" | "push" | "pull" | "merge" | "rebase" | "cherry-pick" | "reset"
                | "checkout" | "switch" | "restore" | "add" | "mv" | "rm" | "revert" | "clean"
                | "init" | "clone" | "fetch",
            ) => Some("git_write"),
            _ => None,
        },
        "cargo" => match sub {
            Some("test" | "nextest" | "bench") => Some("test"),
            Some("build" | "check" | "run" | "install") => Some("build"),
            Some("clippy" | "fmt") => Some("lint"),
            Some("add" | "update" | "remove") => Some("pkg_install"),
            Some("metadata" | "tree" | "pkgid" | "search") => None,
            _ => Some("build"),
        },
        "mvn" | "mvnw" | "gradle" | "gradlew" => {
            if args
                .iter()
                .any(|a| a.contains("test") || a.contains("verify"))
            {
                Some("test")
            } else if args
                .iter()
                .any(|a| a.contains("checkstyle") || a.contains("spotbugs"))
            {
                Some("lint")
            } else {
                Some("build")
            }
        }
        "npm" | "pnpm" | "yarn" | "bun" => match sub {
            Some("test" | "t") => Some("test"),
            Some("install" | "i" | "add" | "remove" | "ci" | "update" | "upgrade") => {
                Some("pkg_install")
            }
            Some("run") => match sub2 {
                Some(s) if s.contains("test") || s.contains("vitest") || s.contains("jest") => {
                    Some("test")
                }
                Some(s) if s.contains("lint") || s.contains("type") || s.contains("fmt") => {
                    Some("lint")
                }
                _ => Some("build"),
            },
            Some("build") => Some("build"),
            Some("lint" | "typecheck") => Some("lint"),
            Some("list" | "ls" | "view" | "info" | "why" | "outdated") => None,
            _ => Some("build"),
        },
        "pytest" | "vitest" | "jest" | "mocha" | "go" if prog != "go" || sub == Some("test") => {
            Some("test")
        }
        "go" => match sub {
            Some("build" | "run" | "install" | "generate") => Some("build"),
            Some("vet") => Some("lint"),
            Some("mod") => Some("pkg_install"),
            Some("list" | "doc" | "env") => None,
            _ => Some("build"),
        },
        "just" | "mise" | "nx" | "turbo" | "bazel" | "dotnet" | "mix" => {
            let joined = args.join(" ").to_ascii_lowercase();
            if matches!(sub, Some("test" | "check")) || joined.contains(" test") {
                Some("test")
            } else if matches!(sub, Some("lint" | "fmt" | "format" | "typecheck")) {
                Some("lint")
            } else if matches!(sub, Some("install" | "restore" | "deps")) {
                Some("pkg_install")
            } else if matches!(sub, Some("list" | "ls" | "tasks" | "query")) && !has_redir {
                None
            } else {
                Some("build")
            }
        }
        "ruff" | "eslint" | "prettier" | "tsc" | "vue-tsc" | "shellcheck" | "shfmt" | "mypy"
        | "pyright" | "biome" => Some("lint"),
        "pip" | "pip3" | "uv" | "brew" | "poetry" => match sub {
            Some("install" | "add" | "sync" | "uninstall" | "upgrade" | "lock") => {
                Some("pkg_install")
            }
            Some("run") => Some("script"),
            Some("list" | "show" | "info" | "search" | "tree") => None,
            _ => Some("pkg_install"),
        },
        "docker" | "podman" | "kubectl" | "helm" => match sub {
            Some("ps" | "images" | "logs" | "inspect" | "get" | "describe" | "status") => None,
            _ => Some("docker"),
        },
        "alembic" | "flyway" | "liquibase" | "prisma" | "sqlx" => Some("db_migrate"),
        "sqlite3" | "psql" | "mysql" | "mariadb" => {
            let upper = args.join(" ").to_ascii_uppercase();
            if ["INSERT ", "UPDATE ", "DELETE ", "CREATE ", "ALTER ", "DROP ", "VACUUM", ".IMPORT", ".BACKUP", ".RESTORE"]
                .iter()
                .any(|kw| upper.contains(kw))
            {
                Some("db_migrate")
            } else if has_redir {
                Some("file_op")
            } else {
                None
            }
        }
        "curl" => {
            let is_mut = args.iter().any(|a| {
                matches!(
                    a.as_str(),
                    "-d" | "--data" | "--data-raw" | "--data-binary" | "-F" | "--form"
                ) || a.starts_with("--data=")
            }) || args
                .windows(2)
                .any(|w| {
                    matches!(w[0].as_str(), "-X" | "--request")
                        && matches!(
                            w[1].to_ascii_uppercase().as_str(),
                            "POST" | "PUT" | "PATCH" | "DELETE"
                        )
                });
            if is_mut {
                Some("deploy")
            } else if has_redir {
                Some("file_op")
            } else {
                None
            }
        }
        "make" | "cmake" | "ninja" | "rustc" | "javac" | "gcc" | "clang" => Some("build"),
        "python" | "python3" | "node" | "ruby" | "perl" | "bash" | "sh" | "zsh" => {
            if args
                .iter()
                .any(|a| a.contains("pytest") || a.contains("unittest"))
            {
                Some("test")
            } else if has_redir {
                Some("file_op")
            } else {
                // Skip pure heredoc inline inspection scripts (`python3 - <<'PY' ... PY`, `node - <<'JS'`)
                // while keeping explicit `python3 -c '...'` / `python3 script.py` classified as `script`.
                let first_arg = args.get(1).map(String::as_str).unwrap_or("");
                let is_heredoc_stdin = first_arg == "-"
                    || args.iter().skip(1).any(|a| a.starts_with("<<"));
                if is_heredoc_stdin && matches!(prog, "python" | "python3" | "node" | "ruby" | "perl")
                {
                    None
                } else if args.len() > 1 {
                    Some("script")
                } else {
                    None
                }
            }
        }
        "mkdir" | "touch" | "cp" | "mv" | "chmod" | "chown" | "ln" | "safe-trash"
        | "safe-restore" | "tar" | "unzip" | "zip" | "sed" => {
            if prog == "sed" && !args.iter().any(|a| a == "-i" || a.starts_with("-i")) && !has_redir
            {
                None
            } else {
                Some("file_op")
            }
        }
        "ag-memory" => match sub {
            Some("status" | "audit" | "search" | "get" | "doctor") => None,
            _ => Some("script"),
        },
        _ => {
            if has_redir {
                Some("file_op")
            } else {
                None
            }
        }
    }
}

fn build_skeleton(prog: &str, args: &[String]) -> String {
    let mut parts = vec![prog.to_string()];
    for a in args.iter().take(4) {
        if a.len() > 60 {
            parts.push("<arg>".to_string());
        } else if a.contains('=') && !a.starts_with('-') {
            let k = a.split('=').next().unwrap_or("k");
            parts.push(format!("{k}=<val>"));
        } else {
            parts.push(a.clone());
        }
    }
    parts.join(" ")
}
