use ag_mem_types::{sanitize_slug, sha256_hex, AppError, AppResult, DataLayout, ErrorCode, ProjectRecord, Scope};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct WorkspaceContext {
    pub project_id: String,
    pub slug: String,
    pub root_path: String,
    pub remote_hash: String,
    pub branch: String,
    pub default_branch: String,
    pub vault_file: String,
    pub is_worktree: bool,
}

/// Fail-closed workspace restriction policy.
/// - Unset or whitespace-only `AG_MEMORY_ALLOWED_WORKSPACES` -> `Unrestricted`.
/// - Set with zero valid entries (e.g. `":"`) -> `Allowlist(vec![])` (rejects ALL workspaces!).
#[derive(Debug, Clone)]
pub enum WorkspacePolicy {
    Unrestricted,
    Allowlist(Vec<PathBuf>),
}

impl WorkspacePolicy {
    pub fn from_env() -> Self {
        let Ok(raw) = std::env::var("AG_MEMORY_ALLOWED_WORKSPACES") else {
            return Self::Unrestricted;
        };
        if raw.trim().is_empty() {
            return Self::Unrestricted;
        }
        let entries: Vec<PathBuf> = raw
            .split(':')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                let p = ag_mem_types::config::expand_tilde(s);
                std::fs::canonicalize(&p).unwrap_or(p)
            })
            .collect();
        Self::Allowlist(entries)
    }

    pub fn from_paths(paths: Vec<PathBuf>) -> Self {
        if paths.is_empty() {
            Self::Unrestricted
        } else {
            Self::Allowlist(paths)
        }
    }

    pub fn is_unrestricted(&self) -> bool {
        matches!(self, Self::Unrestricted)
    }

    pub fn check_path(&self, ws_path: &str) -> AppResult<()> {
        let Self::Allowlist(allowed) = self else {
            return Ok(());
        };
        let trimmed = ws_path.trim();
        if trimmed.is_empty() || allowed.is_empty() {
            return Err(AppError::coded(
                ErrorCode::ForbiddenWorkspace,
                format!("workspace path not in AG_MEMORY_ALLOWED_WORKSPACES: {ws_path}"),
            ));
        }
        let p = ag_mem_types::config::expand_tilde(trimmed);
        let real = canonicalize_or_normalize(&p);
        for root in allowed {
            let real_root = canonicalize_or_normalize(root);
            if real == real_root || real.starts_with(&real_root) {
                return Ok(());
            }
        }
        Err(AppError::coded(
            ErrorCode::ForbiddenWorkspace,
            format!("workspace path not in AG_MEMORY_ALLOWED_WORKSPACES: {ws_path}"),
        ))
    }

    pub fn allows_path(&self, ws_path: &str) -> bool {
        self.check_path(ws_path).is_ok()
    }
}

/// Legacy slice helpers kept thin over `WorkspacePolicy`.
pub fn allowed_workspaces_from_env() -> Vec<PathBuf> {
    match WorkspacePolicy::from_env() {
        WorkspacePolicy::Unrestricted => Vec::new(),
        WorkspacePolicy::Allowlist(v) => v,
    }
}

pub fn is_workspace_allowed(ws_path: &str, allowed: &[PathBuf]) -> AppResult<()> {
    if allowed.is_empty() {
        return Ok(());
    }
    WorkspacePolicy::Allowlist(allowed.to_vec()).check_path(ws_path)
}

pub fn normalize_scope_branch(
    scope: Scope,
    explicit: Option<&str>,
    current_branch: &str,
    default_branch: &str,
) -> String {
    if scope == Scope::Global {
        return "*".to_string();
    }
    let raw = explicit
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| current_branch.trim());
    if raw.is_empty() || raw == "*" || raw == "HEAD" || raw == default_branch.trim() {
        "*".to_string()
    } else {
        raw.to_string()
    }
}

fn is_excluded_workspace_with_data(path: &Path, data_dir: Option<&Path>) -> bool {
    let real = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let s = real.to_string_lossy();
    if matches!(
        s.as_ref(),
        "/" | "/tmp" | "/private/tmp" | "/var/tmp" | "/private/var/tmp" | "/var" | "/private/var" | "/Users"
    ) {
        return true;
    }
    if let Some(home) = dirs::home_dir() {
        let real_home = std::fs::canonicalize(&home).unwrap_or_else(|_| home.clone());
        if real == real_home {
            return true;
        }
        let home_prefixes = [
            ".gemini",
            ".local/share/ag-memory",
            ".ssh",
            ".aws",
            ".gnupg",
            ".kube",
            ".config/gcloud",
            ".azure",
            ".docker",
            "Library/Keychains",
            ".Trash",
        ];
        for rel in home_prefixes {
            let blocked = std::fs::canonicalize(real_home.join(rel))
                .unwrap_or_else(|_| real_home.join(rel));
            if real == blocked || real.starts_with(&blocked) {
                return true;
            }
        }
    }
    if let Some(dd) = data_dir {
        let real_dd = canonicalize_or_normalize(dd);
        if real == real_dd || real.starts_with(&real_dd) {
            return true;
        }
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            let p = canonicalize_or_normalize(&ag_mem_types::expand_tilde(trimmed).join("ag-memory"));
            if real == p || real.starts_with(&p) {
                return true;
            }
        }
    }
    if let Ok(pd) = std::env::var("PLUGIN_DATA") {
        let trimmed = pd.trim();
        if !trimmed.is_empty() {
            let p = canonicalize_or_normalize(&ag_mem_types::expand_tilde(trimmed));
            if real == p || real.starts_with(&p) {
                return true;
            }
        }
    }
    for sys_prefix in ["/etc", "/private/etc", "/System", "/usr"] {
        let bp = Path::new(sys_prefix);
        if real == bp || real.starts_with(bp) {
            return true;
        }
    }
    s.contains("/.Trash/") || s.ends_with("/.Trash")
}

fn is_excluded_workspace(path: &Path) -> bool {
    let default_data = DataLayout::from_env().root;
    is_excluded_workspace_with_data(path, Some(&default_data))
}

fn is_bare_git_dir(dir: &Path) -> bool {
    dir.join("HEAD").is_file() && dir.join("objects").is_dir() && dir.join("refs").is_dir()
}

fn find_git_entry(start: &Path) -> Option<(PathBuf, PathBuf, bool)> {
    if start
        .components()
        .any(|c| matches!(c, Component::Normal(s) if s == ".git"))
    {
        return None;
    }
    let mut cur = Some(start);
    while let Some(dir) = cur {
        let dot_git = dir.join(".git");
        if dot_git.is_file() || (dot_git.is_dir() && dot_git.join("HEAD").is_file()) {
            return Some((dir.to_path_buf(), dot_git, false));
        }
        if is_bare_git_dir(dir) {
            return Some((dir.to_path_buf(), dir.to_path_buf(), true));
        }
        cur = dir.parent();
    }
    None
}

struct PureGitDirs {
    git_dir: PathBuf,
    common_dir: PathBuf,
    is_worktree: bool,
}

fn read_small_nofollow(path: &Path, max_bytes: usize) -> Option<String> {
    let file = crate::fs_sec::open_file_nofollow(path, false, false, 0).ok()?;
    let mut buf = Vec::new();
    file.take(max_bytes as u64).read_to_end(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

fn resolve_git_dir_pure_fs(top: &Path, dot_git: &Path, is_bare: bool) -> Option<PureGitDirs> {
    let meta = std::fs::symlink_metadata(dot_git).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    if is_bare && is_bare_git_dir(dot_git) {
        return Some(PureGitDirs {
            git_dir: dot_git.to_path_buf(),
            common_dir: dot_git.to_path_buf(),
            is_worktree: false,
        });
    }
    if meta.is_dir() && dot_git.join("HEAD").is_file() {
        return Some(PureGitDirs {
            git_dir: dot_git.to_path_buf(),
            common_dir: dot_git.to_path_buf(),
            is_worktree: false,
        });
    }
    if !meta.is_file() {
        return None;
    }
    let content = read_small_nofollow(dot_git, 4096)?;
    let first_line = content.lines().next()?.trim();
    let raw_target = first_line.strip_prefix("gitdir:")?.trim();
    if raw_target.is_empty() {
        return None;
    }
    let candidate = {
        let p = Path::new(raw_target);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            top.join(p)
        }
    };
    let git_dir = std::fs::canonicalize(&candidate).ok()?;
    if !git_dir.join("HEAD").is_file() {
        return None;
    }
    let real_dot_git = std::fs::canonicalize(dot_git).ok()?;
    let real_top = std::fs::canonicalize(top).ok()?;

    let is_valid_worktree = read_small_nofollow(&git_dir.join("gitdir"), 4096)
        .and_then(|back| {
            let bt = back.trim();
            if bt.is_empty() {
                return None;
            }
            let bp = Path::new(bt);
            let abs = if bp.is_absolute() {
                bp.to_path_buf()
            } else {
                git_dir.join(bp)
            };
            std::fs::canonicalize(abs).ok()
        })
        .is_some_and(|back_real| back_real == real_dot_git);

    let common_dir = if is_valid_worktree {
        read_small_nofollow(&git_dir.join("commondir"), 4096)
            .and_then(|cd| {
                let cdt = cd.trim();
                if cdt.is_empty() {
                    return None;
                }
                let cp = Path::new(cdt);
                let abs = if cp.is_absolute() {
                    cp.to_path_buf()
                } else {
                    git_dir.join(cp)
                };
                std::fs::canonicalize(abs).ok()
            })
            .unwrap_or_else(|| git_dir.clone())
    } else {
        let cfg_wt_ok = read_small_nofollow(&git_dir.join("config"), 65536)
            .and_then(|cfg| parse_gitconfig_value(&cfg, "core", None, "worktree"))
            .and_then(|wt| {
                let wp = Path::new(&wt);
                let abs = if wp.is_absolute() {
                    wp.to_path_buf()
                } else {
                    git_dir.join(wp)
                };
                std::fs::canonicalize(abs).ok()
            })
            .is_some_and(|wt_real| wt_real == real_top);
        let in_modules = git_dir.to_string_lossy().contains("/.git/modules/");
        if !cfg_wt_ok && !in_modules {
            return None;
        }
        git_dir.clone()
    };

    Some(PureGitDirs {
        git_dir,
        common_dir,
        is_worktree: is_valid_worktree,
    })
}

fn read_git_branch_fast(git_dir: &Path) -> Option<String> {
    let raw = read_small_nofollow(&git_dir.join("HEAD"), 4096)?;
    let trimmed = raw.trim();
    if let Some(branch) = trimmed.strip_prefix("ref: refs/heads/") {
        if !branch.is_empty() {
            return Some(branch.to_string());
        }
    } else if trimmed.len() >= 40 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some("HEAD".to_string());
    }
    None
}

fn parse_gitconfig_section_header(line: &str) -> Option<(String, Option<String>)> {
    let rest = line.strip_prefix('[')?;
    let close_idx = rest.find(']')?;
    let inner = rest[..close_idx].trim();
    if let Some(q_start) = inner.find('"') {
        let sec = inner[..q_start].trim().to_ascii_lowercase();
        let after_q = &inner[q_start + 1..];
        let mut sub = String::new();
        let mut chars = after_q.chars();
        let mut closed = false;
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(esc) = chars.next() {
                    sub.push(esc);
                }
            } else if ch == '"' {
                closed = true;
                break;
            } else {
                sub.push(ch);
            }
        }
        if !closed {
            return None;
        }
        Some((sec, Some(sub)))
    } else if let Some((sec, sub)) = inner.split_once('.') {
        Some((
            sec.trim().to_ascii_lowercase(),
            Some(sub.trim().to_string()),
        ))
    } else {
        Some((inner.to_ascii_lowercase(), None))
    }
}

fn parse_gitconfig_raw_value(raw_val: &str) -> String {
    let mut out = String::new();
    let mut in_quotes = false;
    let mut chars = raw_val.trim().chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '\\' => {
                if let Some(esc) = chars.next() {
                    match esc {
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        'b' => out.push('\u{0008}'),
                        other => out.push(other),
                    }
                }
            }
            '#' | ';' if !in_quotes => break,
            other => out.push(other),
        }
    }
    out.trim().to_string()
}

fn parse_gitconfig_value(
    content: &str,
    want_sec: &str,
    want_sub: Option<&str>,
    want_key: &str,
) -> Option<String> {
    let want_sec_l = want_sec.to_ascii_lowercase();
    let want_key_l = want_key.to_ascii_lowercase();
    let mut cur_sec = String::new();
    let mut cur_sub: Option<String> = None;
    let mut found: Option<String> = None;

    let mut logical_lines: Vec<String> = Vec::new();
    let mut buf = String::new();
    for line in content.lines() {
        let trimmed_end = line.trim_end();
        if let Some(stripped) = trimmed_end.strip_suffix('\\') {
            buf.push_str(stripped);
        } else {
            buf.push_str(line);
            logical_lines.push(std::mem::take(&mut buf));
        }
    }
    if !buf.is_empty() {
        logical_lines.push(buf);
    }

    for line in logical_lines {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        if t.starts_with('[') {
            if let Some((sec, sub)) = parse_gitconfig_section_header(t) {
                cur_sec = sec;
                cur_sub = sub;
            } else {
                cur_sec.clear();
                cur_sub = None;
            }
            continue;
        }
        let sub_match = match (&cur_sub, want_sub) {
            (Some(a), Some(b)) => a == b,
            (None, None) => true,
            _ => false,
        };
        if cur_sec == want_sec_l && sub_match {
            if let Some((k, v)) = t.split_once('=') {
                if k.trim().eq_ignore_ascii_case(&want_key_l) {
                    let parsed = parse_gitconfig_raw_value(v);
                    if !parsed.is_empty() {
                        found = Some(parsed);
                    }
                }
            }
        }
    }
    found
}

fn ref_exists_in_common_dir(common_dir: &Path, ref_name: &str) -> bool {
    if common_dir.join(ref_name).is_file() {
        return true;
    }
    if let Some(packed) = read_small_nofollow(&common_dir.join("packed-refs"), 262_144) {
        for line in packed.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with('^') {
                continue;
            }
            if let Some((_, rname)) = t.split_once(' ') {
                if rname.trim() == ref_name {
                    return true;
                }
            }
        }
    }
    false
}

/// Preserves slashed default branches (e.g. `refs/remotes/origin/release/v2` -> `release/v2`).
fn read_default_branch_fast(common_dir: &Path, gitconfig: Option<&str>) -> String {
    if let Some(raw) = read_small_nofollow(&common_dir.join("refs/remotes/origin/HEAD"), 1024) {
        if let Some(rest) = raw.trim().strip_prefix("ref: refs/remotes/origin/") {
            let clean = rest.trim();
            if !clean.is_empty() {
                return clean.to_string();
            }
        }
    }
    if let Some(cfg) = gitconfig {
        if let Some(db) = parse_gitconfig_value(cfg, "init", None, "defaultBranch") {
            let clean = db.trim();
            if !clean.is_empty() {
                return clean.to_string();
            }
        }
    }
    if ref_exists_in_common_dir(common_dir, "refs/heads/main") {
        return "main".to_string();
    }
    if ref_exists_in_common_dir(common_dir, "refs/heads/master") {
        return "master".to_string();
    }
    "main".to_string()
}

fn resolve_git_meta(real_probe: &Path) -> Option<(PathBuf, PathBuf, String, String, String, bool)> {
    let (top, dot_git, is_bare) = find_git_entry(real_probe)?;
    let dirs = resolve_git_dir_pure_fs(&top, &dot_git, is_bare)?;
    let real_top = std::fs::canonicalize(&top).unwrap_or(top);
    let real_common = std::fs::canonicalize(&dirs.common_dir).unwrap_or(dirs.common_dir.clone());
    // Compute identity_root:
    // - Normal & linked worktrees whose common_dir ends in `.git` -> common_dir.parent()
    //   (100% compatible with existing v5 main checkout `project_id`, shared across all linked worktrees!)
    // - Bare repos -> common_dir
    let identity_root = if !is_bare
        && real_common
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n == ".git")
    {
        real_common
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| real_top.clone())
    } else {
        real_common
    };

    let br = read_git_branch_fast(&dirs.git_dir).unwrap_or_else(|| "*".to_string());
    let gitconfig = read_small_nofollow(&dirs.common_dir.join("config"), 65536);
    let remote = gitconfig
        .as_deref()
        .and_then(|cfg| parse_gitconfig_value(cfg, "remote", Some("origin"), "url"))
        .unwrap_or_default();
    let rhash = if remote.is_empty() {
        String::new()
    } else {
        sha256_hex(remote.as_bytes()).chars().take(16).collect()
    };
    let def_br = read_default_branch_fast(&dirs.common_dir, gitconfig.as_deref());
    Some((real_top, identity_root, br, rhash, def_br, dirs.is_worktree))
}

pub fn resolve_workspace(target_path: &str, fallback_ws: Option<&str>) -> Option<WorkspaceContext> {
    let raw = if !target_path.trim().is_empty() {
        target_path.trim()
    } else {
        fallback_ws?.trim()
    };
    if raw.is_empty() {
        return None;
    }
    let p = {
        let cand = Path::new(raw);
        if cand.is_relative() {
            if let Some(fb) = fallback_ws {
                Path::new(fb).join(cand)
            } else {
                cand.to_path_buf()
            }
        } else {
            cand.to_path_buf()
        }
    };
    let probe = if p.is_file() {
        p.parent().unwrap_or(&p)
    } else if p.exists() {
        &p
    } else {
        let fb = fallback_ws?;
        let fbp = Path::new(fb);
        if fbp.exists() {
            fbp
        } else {
            return None;
        }
    };

    let real_probe = std::fs::canonicalize(probe).ok()?;
    if is_excluded_workspace(&real_probe) {
        return None;
    }

    let (root_path, identity_root, branch, remote_hash, default_branch, is_worktree) =
        if let Some(meta) = resolve_git_meta(&real_probe) {
            meta
        } else {
            let chosen_root = fallback_ws
                .and_then(|fb| std::fs::canonicalize(fb).ok())
                .filter(|fb_real| !is_excluded_workspace(fb_real) && real_probe.starts_with(fb_real))
                .unwrap_or(real_probe);
            (
                chosen_root.clone(),
                chosen_root,
                "*".to_string(),
                String::new(),
                "main".to_string(),
                false,
            )
        };

    if is_excluded_workspace(&root_path) {
        return None;
    }

    let root_str = root_path.to_string_lossy().to_string();
    let id_root_str = identity_root.to_string_lossy().to_string();
    let raw_slug = identity_root
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "project".to_string());
    let clean_slug = sanitize_slug(&raw_slug);

    let seed = if !remote_hash.is_empty() {
        format!("remote:{remote_hash}:{id_root_str}")
    } else {
        format!("path:{id_root_str}")
    };
    let project_id: String = sha256_hex(seed.as_bytes()).chars().take(16).collect();
    let vault_file = DataLayout::project_vault_filename(&clean_slug, &project_id);

    Some(WorkspaceContext {
        project_id,
        slug: clean_slug,
        root_path: root_str,
        remote_hash,
        branch,
        default_branch,
        vault_file,
        is_worktree,
    })
}

fn canonicalize_or_normalize(p: &Path) -> PathBuf {
    if let Ok(real) = std::fs::canonicalize(p) {
        return real;
    }
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(p))
            .unwrap_or_else(|_| p.to_path_buf())
    };
    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(pre) => normalized.push(pre.as_os_str()),
            Component::RootDir => normalized.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(s) => normalized.push(s),
        }
    }
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut probe = normalized.as_path();
    while !probe.exists() {
        if let Some(name) = probe.file_name() {
            tail.push(name.to_os_string());
        }
        match probe.parent() {
            Some(parent) if parent != probe => probe = parent,
            _ => return normalized,
        }
    }
    let mut base = std::fs::canonicalize(probe).unwrap_or_else(|_| probe.to_path_buf());
    for seg in tail.into_iter().rev() {
        base.push(seg);
    }
    base
}

pub fn normalize_rel_path(path: &str, root_path: Option<&str>) -> Option<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = Path::new(trimmed);
    let rel: PathBuf = if p.is_absolute() {
        let root = root_path?;
        let real_root = canonicalize_or_normalize(Path::new(root));
        let real_p = canonicalize_or_normalize(p);
        real_p.strip_prefix(&real_root).ok()?.to_path_buf()
    } else {
        p.to_path_buf()
    };

    let mut parts: Vec<String> = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(s) => {
                let st = s.to_string_lossy();
                if !st.is_empty() {
                    parts.push(st.to_string());
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        return Some(".".to_string());
    }
    Some(parts.join("/"))
}

/// Safely resolve a repo-relative path contained strictly within `root` (blocks absolute, `..`, and escaping symlinks).
pub fn resolve_contained_path(root: &Path, rel: &str) -> Option<PathBuf> {
    let norm = normalize_rel_path(rel, None)?;
    if norm == "." {
        return std::fs::canonicalize(root).ok();
    }
    let real_root = std::fs::canonicalize(root).ok()?;
    let joined = real_root.join(&norm);
    // Walk lexical check and symlink check
    if let Ok(meta) = std::fs::symlink_metadata(&joined) {
        if meta.file_type().is_symlink() {
            let target = std::fs::canonicalize(&joined).ok()?;
            if !target.starts_with(&real_root) {
                return None;
            }
            return Some(target);
        }
        let real_target = std::fs::canonicalize(&joined).ok()?;
        if !real_target.starts_with(&real_root) {
            return None;
        }
        return Some(real_target);
    }
    Some(joined)
}

/// String-literal-aware comment stripper (preserves `"https://..."`, escaped quotes, single quotes).
pub fn strip_comments_by_ext(ext: &str, text: &str) -> String {
    match ext {
        "rs" | "java" | "js" | "jsx" | "ts" | "tsx" | "go" | "c" | "cc" | "cpp" | "h" | "hpp"
        | "kt" | "swift" | "css" | "scss" => strip_c_like_comments(text),
        "py" | "sh" | "bash" | "zsh" | "toml" | "yaml" | "yml" | "rb" | "pl" => {
            strip_hash_comments(text)
        }
        "sql" => strip_sql_comments(text),
        "vue" | "html" | "xml" | "md" => strip_html_comments(text),
        _ => text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

fn strip_c_like_comments(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut in_line = false;
    let mut in_block = false;
    let mut in_str: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if in_line {
            if b == b'\n' {
                in_line = false;
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if in_block {
            if b == b'*' && bytes.get(i + 1) == Some(&b'/') {
                in_block = false;
                i += 2;
            } else {
                if b == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        if let Some(q) = in_str {
            let ch = text[i..].chars().next().unwrap_or('\0');
            if b == b'\\' && i + 1 < bytes.len() {
                let next_ch = text[i + 1..].chars().next().unwrap_or('\0');
                out.push(ch);
                out.push(next_ch);
                i += 1 + next_ch.len_utf8();
                continue;
            }
            out.push(ch);
            if b == q {
                in_str = None;
            }
            i += ch.len_utf8();
            continue;
        }
        if matches!(b, b'"' | b'\'' | b'`') {
            in_str = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            in_line = true;
            i += 2;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            in_block = true;
            i += 2;
            continue;
        }
        let ch = text[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn strip_hash_comments(text: &str) -> String {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut in_str: Option<char> = None;
        let mut escaped = false;
        let mut keep_end = line.len();
        for (idx, ch) in line.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' && in_str.is_some() {
                escaped = true;
                continue;
            }
            if let Some(q) = in_str {
                if ch == q {
                    in_str = None;
                }
            } else if ch == '"' || ch == '\'' {
                in_str = Some(ch);
            } else if ch == '#' {
                keep_end = idx;
                break;
            }
        }
        let t = line[..keep_end].trim();
        if !t.is_empty() {
            out.push(t);
        }
    }
    out.join("\n")
}

fn strip_sql_comments(text: &str) -> String {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut in_single = false;
        let mut keep_end = line.len();
        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\'' {
                in_single = !in_single;
            } else if !in_single && bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-') {
                keep_end = i;
                break;
            }
            i += 1;
        }
        let t = line[..keep_end].trim();
        if !t.is_empty() {
            out.push(t);
        }
    }
    out.join("\n")
}

fn strip_html_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_comment = false;
    for line in text.lines() {
        let mut s = line;
        let mut line_out = String::new();
        while !s.is_empty() {
            if in_comment {
                if let Some(end) = s.find("-->") {
                    in_comment = false;
                    s = &s[end + 3..];
                } else {
                    break;
                }
            } else if let Some(start) = s.find("<!--") {
                line_out.push_str(&s[..start]);
                in_comment = true;
                s = &s[start + 4..];
            } else {
                line_out.push_str(s);
                break;
            }
        }
        let t = line_out.trim();
        if !t.is_empty() {
            out.push_str(t);
            out.push('\n');
        }
    }
    out
}

pub fn compute_verified_binding(root_path: &str, paths: &[String]) -> String {
    if root_path.is_empty() || paths.is_empty() {
        return String::new();
    }
    let root = Path::new(root_path);
    let mut parts: Vec<String> = Vec::new();
    let mut sorted_paths: Vec<&String> = paths.iter().collect();
    sorted_paths.sort();
    sorted_paths.dedup();
    for rel in sorted_paths.into_iter().take(16) {
        let Some(full) = resolve_contained_path(root, rel) else {
            parts.push(format!("{rel}:outside"));
            continue;
        };
        if full.is_file() {
            if let Ok(bytes) = std::fs::read(&full) {
                let h_input = if bytes.len() <= 512 * 1024 {
                    if let Ok(text) = std::str::from_utf8(&bytes) {
                        let ext = full
                            .extension()
                            .and_then(|s| s.to_str())
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        strip_comments_by_ext(&ext, text).into_bytes()
                    } else {
                        bytes
                    }
                } else {
                    bytes
                };
                let h: String = sha256_hex(&h_input).chars().take(16).collect();
                parts.push(format!("{rel}:{h}"));
            }
        } else if full.is_dir() {
            let mut entries: Vec<String> = Vec::new();
            if let Ok(rd) = std::fs::read_dir(&full) {
                for ent in rd.flatten() {
                    let name = ent.file_name().to_string_lossy().to_string();
                    if matches!(name.as_str(), ".git" | "target" | "node_modules" | "dist") {
                        continue;
                    }
                    entries.push(name);
                }
            }
            entries.sort();
            let h: String = sha256_hex(entries.join("\n").as_bytes())
                .chars()
                .take(16)
                .collect();
            parts.push(format!("{rel}:dir:{h}"));
        } else {
            parts.push(format!("{rel}:missing"));
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        sha256_hex(parts.join("\n").as_bytes())
            .chars()
            .take(24)
            .collect()
    }
}

pub fn is_branch_merged(root_path: &str, branch: &str, default_branch: &str) -> bool {
    if branch.is_empty() || branch == "*" || branch == default_branch || branch == "HEAD" {
        return false;
    }
    let root = Path::new(root_path);
    Command::new("git")
        .args(["merge-base", "--is-ancestor", branch, default_branch])
        .current_dir(root)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

pub fn ctx_from_project_record(rec: &ProjectRecord) -> WorkspaceContext {
    let mut is_wt = false;
    let branch = if !rec.root_path.is_empty() && Path::new(&rec.root_path).exists() {
        let rp = Path::new(&rec.root_path);
        let dot_git = rp.join(".git");
        let (target, is_bare) = if dot_git.exists() {
            (dot_git, false)
        } else if is_bare_git_dir(rp) {
            (rp.to_path_buf(), true)
        } else {
            (dot_git, false)
        };
        if let Some(dirs) = resolve_git_dir_pure_fs(rp, &target, is_bare) {
            is_wt = dirs.is_worktree;
            read_git_branch_fast(&dirs.git_dir).unwrap_or_else(|| "*".to_string())
        } else {
            "*".to_string()
        }
    } else {
        "*".to_string()
    };
    WorkspaceContext {
        project_id: rec.project_id.clone(),
        slug: rec.slug.clone(),
        root_path: rec.root_path.clone(),
        remote_hash: rec.remote_hash.clone(),
        branch,
        default_branch: rec.default_branch.clone(),
        vault_file: rec.vault_file.clone(),
        is_worktree: is_wt,
    }
}
