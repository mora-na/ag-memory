use ag_mem_types::{sanitize_slug, sha256_hex, AppError, AppResult, DataLayout, ErrorCode, ProjectRecord, Scope};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveMode {
    AutoHook,
    ExplicitMcp,
}

#[derive(Debug, Clone, Default)]
pub struct WorkspaceContext {
    pub project_id: String,
    pub slug: String,
    pub root_path: String,
    pub remote_hash: String,
    pub canonical_remote_hash: String,
    pub branch: String,
    pub default_branch: String,
    pub vault_file: String,
    pub is_worktree: bool,
}

const PROJECT_MANIFESTS: &[&str] = &[
    ".ag-memory-root",
    "Cargo.toml",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    "package.json",
    "pnpm-workspace.yaml",
    "pyproject.toml",
    "go.mod",
    "Makefile",
    "CMakeLists.txt",
    "composer.json",
    "Gemfile",
    "deno.json",
    "flake.nix",
];

/// Normalize a Git remote URL (SCP or URI style) into canonical `host[:port]/org/repo` form.
/// Returns `None` for local paths or `file://` URLs.
pub fn normalize_git_remote_url(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty()
        || s.starts_with('/')
        || s.starts_with("./")
        || s.starts_with("../")
        || s.starts_with("file://")
    {
        return None;
    }

    let (scheme, rest) = if let Some((sc, r)) = s.split_once("://") {
        (Some(sc.to_ascii_lowercase()), r)
    } else if let Some((user_host, path)) = s.split_once(':') {
        // SCP-style: [user@]host:org/repo[.git]
        if user_host.contains('/') || user_host.is_empty() || path.is_empty() {
            return None;
        }
        let host = user_host
            .rsplit_once('@')
            .map(|(_, h)| h)
            .unwrap_or(user_host)
            .to_ascii_lowercase();
        let path_norm = normalize_remote_path(&host, path);
        if host.is_empty() || path_norm.is_empty() {
            return None;
        }
        return Some(format!("{host}/{path_norm}"));
    } else {
        return None;
    };

    if matches!(scheme.as_deref(), Some("file")) {
        return None;
    }

    let (authority, path_part) = rest.split_once('/')?;
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let (host_raw, port_opt) = if let Some((h, p)) = host_port.rsplit_once(':') {
        if p.chars().all(|c| c.is_ascii_digit()) {
            (h, Some(p))
        } else {
            (host_port, None)
        }
    } else {
        (host_port, None)
    };
    let host = host_raw.to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let keep_port = match (scheme.as_deref(), port_opt) {
        (Some("https"), Some("443"))
        | (Some("http"), Some("80"))
        | (Some("ssh"), Some("22"))
        | (Some("git"), Some("9418")) => None,
        (_, p) => p,
    };
    let path_norm = normalize_remote_path(&host, path_part);
    if path_norm.is_empty() {
        return None;
    }
    if let Some(port) = keep_port {
        Some(format!("{host}:{port}/{path_norm}"))
    } else {
        Some(format!("{host}/{path_norm}"))
    }
}

fn normalize_remote_path(host_lower: &str, raw_path: &str) -> String {
    let without_query_frag = raw_path
        .split(['?', '#'])
        .next()
        .unwrap_or(raw_path);
    let mut p = without_query_frag.trim().trim_matches('/').to_string();
    if p.len() >= 4 && p[p.len() - 4..].eq_ignore_ascii_case(".git") {
        p.truncate(p.len() - 4);
    }
    p = p.trim_matches('/').to_string();
    if matches!(
        host_lower,
        "github.com" | "gitlab.com" | "gitee.com" | "bitbucket.org" | "dev.azure.com"
    ) {
        p = p.to_ascii_lowercase();
    }
    p
}

pub fn canonical_remote_hash_from_url(raw: &str) -> String {
    normalize_git_remote_url(raw)
        .map(|canon| sha256_hex(canon.as_bytes()).chars().take(16).collect())
        .unwrap_or_default()
}

/// Returns true if `dir` looks like a container parent directory (no `.git`, no `.ag-memory-root`,
/// and >= 2 immediate subdirectories containing `.git`).
pub fn is_container_parent_dir(dir: &Path) -> bool {
    if dir.join(".git").exists() || dir.join(".ag-memory-root").exists() {
        return false;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return false;
    };
    let mut git_children = 0usize;
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() && p.join(".git").exists() {
            git_children += 1;
            if git_children >= 2 {
                return true;
            }
        }
    }
    false
}

/// Returns true if `dir` has an explicit non-git project manifest marker.
pub fn has_project_manifest(dir: &Path) -> bool {
    PROJECT_MANIFESTS.iter().any(|m| dir.join(m).exists())
}

/// Read `canonical_remote_hash` directly from a project root's `.git/config` (pure FS).
pub fn read_canonical_remote_hash_for_root(root_path: &str) -> String {
    let p = Path::new(root_path);
    let Some((_, _, _, _, canon_hash, _, _)) = resolve_git_meta(p) else {
        return String::new();
    };
    canon_hash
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
        "/" | "/tmp" | "/private/tmp" | "/var/tmp" | "/private/var/tmp" | "/var" | "/private/var" | "/Users" | "/home"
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
            ".local/share/Trash",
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
    if let Ok(trash_dir) = crate::fs_sec::resolve_trash_dir() {
        let rt = canonicalize_or_normalize(&trash_dir);
        if real == rt || real.starts_with(&rt) {
            return true;
        }
    }
    s.contains("/.Trash/")
        || s.ends_with("/.Trash")
        || s.contains("/.local/share/Trash/")
        || s.ends_with("/.local/share/Trash")
}

fn is_excluded_workspace(path: &Path) -> bool {
    let default_data = DataLayout::from_env().root;
    is_excluded_workspace_with_data(path, Some(&default_data))
}

fn is_bare_git_dir(dir: &Path) -> bool {
    dir.join("HEAD").is_file() && dir.join("objects").is_dir() && dir.join("refs").is_dir()
}

/// Single authoritative project-directory qualification predicate shared by
/// diagnostics, `project prune-unqualified`, and workspace governance.
pub fn is_qualified_project_dir(path: &Path) -> bool {
    path.is_dir()
        && !is_excluded_workspace(path)
        && !is_container_parent_dir(path)
        && (path.join(".git").exists()
            || is_bare_git_dir(path)
            || path.join(".ag-memory-root").exists()
            || has_project_manifest(path))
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

fn resolve_git_meta(
    real_probe: &Path,
) -> Option<(PathBuf, PathBuf, String, String, String, String, bool)> {
    let (top, dot_git, is_bare) = find_git_entry(real_probe)?;
    let dirs = resolve_git_dir_pure_fs(&top, &dot_git, is_bare)?;
    let real_top = std::fs::canonicalize(&top).unwrap_or(top);
    let real_common = std::fs::canonicalize(&dirs.common_dir).unwrap_or(dirs.common_dir.clone());
    // Compute identity_root:
    // - Normal & linked worktrees whose common_dir ends in `.git` -> common_dir.parent()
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
    let canon_hash = canonical_remote_hash_from_url(&remote);
    let def_br = read_default_branch_fast(&dirs.common_dir, gitconfig.as_deref());
    Some((
        real_top,
        identity_root,
        br,
        rhash,
        canon_hash,
        def_br,
        dirs.is_worktree,
    ))
}

/// Resolve workspace enforcing `ProjectRootQualificationGate`.
/// - `AutoHook`: returns `Ok(None)` for unqualified/empty/container dirs (degrade to global-only).
/// - `ExplicitMcp`: returns `Err(ErrorCode::NonProjectWorkspace)` for unqualified/empty/container dirs.
pub fn resolve_workspace_with_mode(
    target_path: &str,
    fallback_ws: Option<&str>,
    mode: ResolveMode,
) -> AppResult<Option<WorkspaceContext>> {
    let raw = if !target_path.trim().is_empty() {
        target_path.trim()
    } else {
        match fallback_ws {
            Some(fb) => fb.trim(),
            None => return Ok(None),
        }
    };
    if raw.is_empty() {
        return Ok(None);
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
        let Some(fb) = fallback_ws else {
            return Ok(None);
        };
        let fbp = Path::new(fb);
        if fbp.exists() {
            fbp
        } else {
            return Ok(None);
        }
    };

    let Ok(real_probe) = std::fs::canonicalize(probe) else {
        return Ok(None);
    };
    if is_excluded_workspace(&real_probe) {
        return Ok(None);
    }

    let (
        root_path,
        identity_root,
        branch,
        remote_hash,
        canonical_remote_hash,
        default_branch,
        is_worktree,
    ) = if let Some(meta) = resolve_git_meta(&real_probe) {
        meta
    } else {
        let chosen_root = fallback_ws
            .and_then(|fb| std::fs::canonicalize(fb).ok())
            .filter(|fb_real| !is_excluded_workspace(fb_real) && real_probe.starts_with(fb_real))
            .unwrap_or(real_probe);
        // ProjectRootQualificationGate: non-git dirs MUST have an explicit project manifest
        // and MUST NOT be a container parent dir holding >= 2 git repos.
        if is_container_parent_dir(&chosen_root) || !has_project_manifest(&chosen_root) {
            return match mode {
                ResolveMode::AutoHook => Ok(None),
                ResolveMode::ExplicitMcp => Err(AppError::coded(
                    ErrorCode::NonProjectWorkspace,
                    format!(
                        "directory is not a qualified project root (no .git or project manifest): {}. Use scope='global' or run `ag-memory init-project`.",
                        chosen_root.display()
                    ),
                )),
            };
        }
        (
            chosen_root.clone(),
            chosen_root,
            "*".to_string(),
            String::new(),
            String::new(),
            "main".to_string(),
            false,
        )
    };

    if is_excluded_workspace(&root_path) {
        return Ok(None);
    }

    let root_str = root_path.to_string_lossy().to_string();
    let id_root_str = identity_root.to_string_lossy().to_string();
    let raw_slug = identity_root
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "project".to_string());
    let clean_slug = sanitize_slug(&raw_slug);

    // Path-independent v9 project_id when canonical remote exists!
    let seed = if !canonical_remote_hash.is_empty() {
        format!("remote_v9:{canonical_remote_hash}")
    } else {
        format!("path_v9:{id_root_str}")
    };
    let project_id: String = sha256_hex(seed.as_bytes()).chars().take(16).collect();
    let vault_file = DataLayout::project_vault_filename(&clean_slug, &project_id);

    Ok(Some(WorkspaceContext {
        project_id,
        slug: clean_slug,
        root_path: root_str,
        remote_hash,
        canonical_remote_hash,
        branch,
        default_branch,
        vault_file,
        is_worktree,
    }))
}

pub fn resolve_workspace(target_path: &str, fallback_ws: Option<&str>) -> Option<WorkspaceContext> {
    resolve_workspace_with_mode(target_path, fallback_ws, ResolveMode::AutoHook)
        .ok()
        .flatten()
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

/// Safely resolve a repo-relative path contained strictly within `root`.
/// Rejects absolute paths, `..` traversal, AND symlinks at ANY path component
/// (both leaf file symlinks and intermediate directory symlinks).
pub fn resolve_contained_path(root: &Path, rel: &str) -> Option<PathBuf> {
    let norm = normalize_rel_path(rel, None)?;
    if norm == "." {
        return std::fs::canonicalize(root).ok();
    }
    let real_root = std::fs::canonicalize(root).ok()?;
    let mut cur = real_root.clone();
    for comp in Path::new(&norm).components() {
        cur.push(comp.as_os_str());
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return None;
            }
        }
    }
    if cur.exists() {
        let real_target = std::fs::canonicalize(&cur).ok()?;
        if !real_target.starts_with(&real_root) {
            return None;
        }
        return Some(real_target);
    }
    Some(cur)
}

/// Strict file resolution SSOT for reading workspace files safely:
/// - Rejects path escapes, secret paths (both BEFORE and AFTER canonicalization),
///   symlinks at ANY component, missing files, and non-regular files.
/// - Returns `(canonical_abs_path, normalized_rel_path)`.
pub fn resolve_safe_contained_file(root: &Path, rel: &str) -> Result<(PathBuf, String), &'static str> {
    let Some(norm) = normalize_rel_path(rel, None) else {
        return Err("outside_or_escape");
    };
    if norm == "." || norm.is_empty() {
        return Err("not_regular_file");
    }
    if ag_mem_text::is_secret_path(&norm) {
        return Err("secret_path");
    }
    let real_root = std::fs::canonicalize(root).map_err(|_| "missing")?;
    let mut cur = real_root.clone();
    for comp in Path::new(&norm).components() {
        cur.push(comp.as_os_str());
        let meta = std::fs::symlink_metadata(&cur).map_err(|_| "missing")?;
        if meta.file_type().is_symlink() {
            return Err("symlink_rejected");
        }
    }
    let meta = std::fs::symlink_metadata(&cur).map_err(|_| "missing")?;
    if meta.file_type().is_symlink() {
        return Err("symlink_rejected");
    }
    if !meta.is_file() {
        return Err("not_regular_file");
    }
    let real_target = std::fs::canonicalize(&cur).map_err(|_| "missing")?;
    if !real_target.starts_with(&real_root) {
        return Err("outside_or_escape");
    }
    let real_rel = real_target
        .strip_prefix(&real_root)
        .map_err(|_| "outside_or_escape")?
        .to_string_lossy()
        .replace('\\', "/");
    if ag_mem_text::is_secret_path(&real_rel) {
        return Err("secret_path");
    }
    Ok((real_target, real_rel))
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

/// Bounded cold-path `git` command helper (timeout 2s).
fn run_git_bounded(root: &Path, args: &[&str]) -> Option<std::process::Output> {
    let mut cmd = Command::new("git");
    cmd.args(args)
        .current_dir(root)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    let mut child = cmd.spawn().ok()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return child.wait_with_output().ok(),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(_) => return None,
        }
    }
}

/// Cold-path git rename detection (`git log --diff-filter=R -M80% --name-status`).
/// Returns map of `old_path -> (similarity_pct, new_path)`.
pub fn detect_git_renames_batch(
    root_path: &str,
    max_commits: usize,
) -> std::collections::HashMap<String, (u8, String)> {
    let mut map = std::collections::HashMap::new();
    let n_arg = format!("-n{}", max_commits.clamp(1, 200));
    let Some(out) = run_git_bounded(
        Path::new(root_path),
        &["log", &n_arg, "--diff-filter=R", "-M80%", "--name-status", "--format=%H"],
    ) else {
        return map;
    };
    if !out.status.success() {
        return map;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let mut parts = line.split('\t');
        let Some(status) = parts.next() else {
            continue;
        };
        if let Some(pct_str) = status.strip_prefix('R') {
            let pct = pct_str.parse::<u8>().unwrap_or(80);
            if let (Some(old_p), Some(new_p)) = (parts.next(), parts.next()) {
                map.entry(old_p.to_string()).or_insert((pct, new_p.to_string()));
            }
        }
    }
    map
}

/// Cold-path read of a file at `<git_ref>:<rel_path>` (capped at 64 KiB).
pub fn git_show_file_at_ref(root_path: &str, git_ref: &str, rel_path: &str) -> Option<String> {
    let spec = format!("{git_ref}:{rel_path}");
    let out = run_git_bounded(Path::new(root_path), &["show", &spec])?;
    if !out.status.success() || out.stdout.len() > 64 * 1024 {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

/// Layer 1: normal merge check (`merge-base --is-ancestor`).
pub fn is_branch_merged(root_path: &str, branch: &str, default_branch: &str) -> bool {
    if branch.is_empty() || branch == "*" || branch == default_branch || branch == "HEAD" {
        return false;
    }
    run_git_bounded(
        Path::new(root_path),
        &["merge-base", "--is-ancestor", branch, default_branch],
    )
    .is_some_and(|o| o.status.success())
}

/// 3-Layer Squash / Rebase merge check with divergence proof:
/// - L1: `merge-base --is-ancestor branch default`
/// - L2: local branch deleted (`refs/heads/<br>` & `packed-refs` absent) -> caller checks citations on default
/// - L3a: `git cherry default branch` non-empty and every line starts with `- ` (rebased)
/// - L3b: divergence proof `!git diff --quiet <mb> <br> -- <paths>` AND `git diff --quiet <default> <br> -- <paths>` (squashed)
pub fn is_branch_merged_3layer(
    root_path: &str,
    branch: &str,
    default_branch: &str,
    paths: &[String],
) -> bool {
    if branch.is_empty() || branch == "*" || branch == default_branch || branch == "HEAD" {
        return false;
    }
    if is_branch_merged(root_path, branch, default_branch) {
        return true;
    }
    let root = Path::new(root_path);
    // L3a: Rebased commits check (non-empty and all `- `)
    if let Some(cherry) = run_git_bounded(root, &["cherry", default_branch, branch]) {
        if cherry.status.success() {
            let txt = String::from_utf8_lossy(&cherry.stdout);
            let lines: Vec<&str> = txt.lines().filter(|l| !l.trim().is_empty()).collect();
            if !lines.is_empty() && lines.iter().all(|l| l.starts_with("- ")) {
                return true;
            }
        }
    }
    // L3b: Squashed check WITH mandatory divergence proof!
    if !paths.is_empty() {
        let Some(mb_out) = run_git_bounded(root, &["merge-base", default_branch, branch]) else {
            return false;
        };
        if !mb_out.status.success() {
            return false;
        }
        let mb = String::from_utf8_lossy(&mb_out.stdout).trim().to_string();
        if mb.is_empty() {
            return false;
        }
        let mut div_args: Vec<&str> = vec!["diff", "--quiet", &mb, branch, "--"];
        let mut eq_args: Vec<&str> = vec!["diff", "--quiet", default_branch, branch, "--"];
        for p in paths.iter().take(12) {
            div_args.push(p.as_str());
            eq_args.push(p.as_str());
        }
        let diverged = run_git_bounded(root, &div_args)
            .is_some_and(|o| o.status.code() == Some(1));
        if diverged {
            let matches_default = run_git_bounded(root, &eq_args)
                .is_some_and(|o| o.status.success());
            if matches_default {
                return true;
            }
        }
    }
    false
}

/// Pure FS check whether `refs/heads/<branch>` still exists locally.
pub fn local_branch_exists(root_path: &str, branch: &str) -> bool {
    let rp = Path::new(root_path);
    let dot_git = rp.join(".git");
    let (target, is_bare) = if dot_git.exists() {
        (dot_git, false)
    } else if is_bare_git_dir(rp) {
        (rp.to_path_buf(), true)
    } else {
        return false;
    };
    let Some(dirs) = resolve_git_dir_pure_fs(rp, &target, is_bare) else {
        return false;
    };
    ref_exists_in_common_dir(&dirs.common_dir, &format!("refs/heads/{branch}"))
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
        canonical_remote_hash: rec.canonical_remote_hash.clone(),
        branch,
        default_branch: rec.default_branch.clone(),
        vault_file: rec.vault_file.clone(),
        is_worktree: is_wt,
    }
}
