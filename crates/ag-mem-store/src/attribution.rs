use crate::code_anchor::build_memory_anchors;
use crate::git_ctx::{
    ctx_from_project_record, normalize_rel_path, resolve_contained_path,
    resolve_workspace_with_mode, ResolveMode, WorkspaceContext, WorkspacePolicy,
};
use crate::runtime::RuntimeStore;
use ag_mem_text::{analyze_command, extract_explicit_paths_from_text, TechStack};
use ag_mem_types::{expand_tilde, AnchorKind, ProjectRecord};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

const GENERIC_REL_PATHS: &[&str] = &[
    "readme.md",
    "cargo.toml",
    "cargo.lock",
    "package.json",
    "pnpm-lock.yaml",
    "package-lock.json",
    "yarn.lock",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "pyproject.toml",
    "uv.lock",
    "go.mod",
    "go.sum",
    "license",
    "makefile",
    ".gitignore",
    "src/lib.rs",
    "src/main.rs",
    "src/index.ts",
    "src/index.js",
];

#[derive(Debug, Clone)]
pub struct PathResolutionResult {
    /// Allowed matched projects deduplicated by `project_id`, ordered by `project_id`.
    pub matched: Vec<WorkspaceContext>,
    /// Matched paths that were blocked by `WorkspacePolicy`.
    pub blocked_paths: Vec<String>,
}

impl PathResolutionResult {
    pub fn unique_project(&self) -> Option<&WorkspaceContext> {
        if self.matched.len() == 1 && self.blocked_paths.is_empty() {
            self.matched.first()
        } else {
            None
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedCommandTarget {
    pub ctx: WorkspaceContext,
    /// `"l2_cwd_hint" | "l3_session_edit_affinity" | "l4_container_fallback"`
    pub source: &'static str,
}

#[derive(Debug, Clone)]
pub struct SiblingProbeMatch {
    pub project: ProjectRecord,
    pub matched_paths: Vec<String>,
    pub symbol_verified: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SiblingProbeResult {
    pub matches: Vec<SiblingProbeMatch>,
    pub timed_out: bool,
}

impl SiblingProbeResult {
    pub fn unique_match(&self) -> Option<&SiblingProbeMatch> {
        if self.matches.len() == 1 && !self.timed_out {
            self.matches.first()
        } else {
            None
        }
    }
}

/// Canonicalize the deepest existing ancestor and append the remaining lexical components.
/// Never falls back to an unrelated container workspace.
pub fn canonicalize_or_normalize(path: &Path) -> PathBuf {
    if let Ok(c) = std::fs::canonicalize(path) {
        return c;
    }
    let mut missing: Vec<Component<'_>> = Vec::new();
    let mut cur = path;
    while !cur.exists() {
        let Some(name) = cur.components().next_back() else {
            break;
        };
        missing.push(name);
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent == cur {
            break;
        }
        cur = parent;
    }
    let mut base = std::fs::canonicalize(cur).unwrap_or_else(|_| cur.to_path_buf());
    for comp in missing.into_iter().rev() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                base.pop();
            }
            other => base.push(other.as_os_str()),
        }
    }
    base
}

/// Return true iff `root_path` exists, is a directory, and is readable by the current process.
pub fn is_root_readable(root_path: &str) -> bool {
    if root_path.trim().is_empty() {
        return false;
    }
    let p = Path::new(root_path);
    p.is_dir() && std::fs::read_dir(p).is_ok()
}

/// Fast manifest-based tech-stack detection for a repository root.
pub fn detect_repo_tech_stacks(root_path: &str) -> Vec<TechStack> {
    let p = Path::new(root_path);
    if !p.is_dir() {
        return Vec::new();
    }
    let mut stacks = Vec::new();
    if p.join("Cargo.toml").is_file() {
        stacks.push(TechStack::Rust);
    }
    if p.join("pom.xml").is_file()
        || p.join("build.gradle").is_file()
        || p.join("build.gradle.kts").is_file()
    {
        stacks.push(TechStack::Java);
    }
    if p.join("package.json").is_file() {
        stacks.push(TechStack::Node);
    }
    if p.join("pyproject.toml").is_file()
        || p.join("requirements.txt").is_file()
        || p.join("setup.py").is_file()
    {
        stacks.push(TechStack::Python);
    }
    if p.join("go.mod").is_file() {
        stacks.push(TechStack::Go);
    }
    stacks
}

/// Compatible when either side has no strong ecosystem signal, or they share at least one stack.
pub fn tech_stacks_compatible(cmd_stacks: &[TechStack], repo_stacks: &[TechStack]) -> bool {
    if cmd_stacks.is_empty() || repo_stacks.is_empty() {
        return true;
    }
    cmd_stacks.iter().any(|s| repo_stacks.contains(s))
}

fn load_registered_roots(rt_ro: Option<&RuntimeStore>) -> Vec<(PathBuf, ProjectRecord)> {
    let Some(rt) = rt_ro else {
        return Vec::new();
    };
    let Ok(projects) = rt.list_projects() else {
        return Vec::new();
    };
    let mut by_pid: BTreeMap<String, ProjectRecord> = BTreeMap::new();
    let mut roots: Vec<(PathBuf, ProjectRecord)> = Vec::new();
    for proj in projects {
        by_pid.insert(proj.project_id.clone(), proj.clone());
        let canon = canonicalize_or_normalize(Path::new(&proj.root_path));
        roots.push((canon, proj));
    }
    if let Ok(mut stmt) = rt
        .conn()
        .prepare("SELECT root_path, project_id FROM project_roots")
    {
        if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        {
            for (rp, pid) in rows.flatten() {
                if let Some(proj) = by_pid.get(&pid) {
                    let canon = canonicalize_or_normalize(Path::new(&rp));
                    if !roots.iter().any(|(existing, ep)| existing == &canon && ep.project_id == pid) {
                        roots.push((canon, proj.clone()));
                    }
                }
            }
        }
    }
    // Longest canonical prefix first (component count, then byte len)
    roots.sort_by(|a, b| {
        b.0.components()
            .count()
            .cmp(&a.0.components().count())
            .then_with(|| b.0.as_os_str().len().cmp(&a.0.as_os_str().len()))
    });
    roots
}

fn nearest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = path;
    while !cur.exists() {
        let parent = cur.parent()?;
        if parent == cur {
            return None;
        }
        cur = parent;
    }
    Some(cur.to_path_buf())
}

/// L1 explicit path attribution:
/// 1. Component-aware longest-prefix match against registered `project_roots` (works for non-existent planned files!).
/// 2. Otherwise walks up to nearest existing ancestor calling `resolve_workspace_with_mode(ancestor, None, AutoHook)`
///    with `fallback_ws = None` so it NEVER hijacks unknown paths into Container A.
/// 3. Enforces `WorkspacePolicy` on every matched root and deduplicates by `project_id`.
pub fn resolve_paths_to_projects(
    paths: &[String],
    rt_ro: Option<&RuntimeStore>,
    policy: &WorkspacePolicy,
) -> PathResolutionResult {
    let reg_roots = load_registered_roots(rt_ro);
    let mut matched_map: BTreeMap<String, WorkspaceContext> = BTreeMap::new();
    let mut blocked_paths = Vec::new();

    for raw in paths {
        let expanded = expand_tilde(raw.trim());
        let exp_str = expanded.to_string_lossy();
        if exp_str.is_empty() || !expanded.is_absolute() {
            continue;
        }
        let target = canonicalize_or_normalize(&expanded);

        // 1. Registered project_roots longest component-aware prefix match
        if let Some((root_canon, proj)) = reg_roots
            .iter()
            .find(|(root_canon, _)| target.starts_with(root_canon))
        {
            if !policy.allows_path(&root_canon.to_string_lossy())
                || !policy.allows_path(&proj.root_path)
            {
                blocked_paths.push(raw.clone());
                continue;
            }
            matched_map
                .entry(proj.project_id.clone())
                .or_insert_with(|| ctx_from_project_record(proj));
            continue;
        }

        // 2. Walk up to nearest existing ancestor with fallback_ws = None
        if let Some(anc) = nearest_existing_ancestor(&target) {
            let anc_str = anc.to_string_lossy();
            if let Ok(Some(mut ctx)) =
                resolve_workspace_with_mode(&anc_str, None, ResolveMode::AutoHook)
            {
                if !policy.allows_path(&ctx.root_path) {
                    blocked_paths.push(raw.clone());
                    continue;
                }
                if let Some(rt) = rt_ro {
                    if let Ok(Some(existing)) = rt.find_existing_project_for_ctx(&ctx) {
                        ctx.project_id = existing.project_id;
                        ctx.slug = existing.slug;
                        ctx.vault_file = existing.vault_file;
                    }
                }
                matched_map.entry(ctx.project_id.clone()).or_insert(ctx);
            }
        }
    }

    PathResolutionResult {
        matched: matched_map.into_values().collect(),
        blocked_paths,
    }
}

/// L1 explicit path attribution from free-form text (user prompt, plan, or assistant conclusion).
pub fn resolve_text_to_projects(
    text: &str,
    rt_ro: Option<&RuntimeStore>,
    policy: &WorkspacePolicy,
) -> PathResolutionResult {
    let extracted = extract_explicit_paths_from_text(text);
    if extracted.is_empty() {
        return PathResolutionResult {
            matched: Vec::new(),
            blocked_paths: Vec::new(),
        };
    }
    resolve_paths_to_projects(&extracted, rt_ro, policy)
}

/// Resolve a `run_command` target project using priority:
/// - **L2**: Effective CWD hints extracted from mutating segments (`env -C`, `cd`, `git -C`, `cargo --manifest-path`, `mvn -f`, etc.).
/// - **L3**: Single active edited project in `session_projects` (guarded by tech-stack compatibility).
/// - **L4**: Container `payload_cwd` / `fallback_ws` (skipped if strong ecosystem tech stack explicitly conflicts with container AND an allowed sibling uniquely matches? No — if container explicitly conflicts with tech stack and no L2/L3 match exists, still fall back to `None` to avoid polluting container A with foreign stack commands).
pub fn resolve_command_target(
    cmd: &str,
    payload_cwd: Option<&str>,
    fallback_ws: &str,
    chash: &str,
    rt_ro: Option<&RuntimeStore>,
    policy: &WorkspacePolicy,
) -> Option<ResolvedCommandTarget> {
    let analysis = analyze_command(cmd)?;
    let cmd_stacks = &analysis.tech_stacks;

    let base_dir = payload_cwd
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(fallback_ws);

    // L2: Explicit effective CWD hints
    if !analysis.effective_cwd_hints.is_empty() {
        let mut resolved_hints = Vec::new();
        for h in &analysis.effective_cwd_hints {
            let exp = expand_tilde(h);
            let abs = if exp.is_absolute() {
                exp.to_string_lossy().into_owned()
            } else if !base_dir.is_empty() {
                Path::new(base_dir).join(&exp).to_string_lossy().into_owned()
            } else {
                continue;
            };
            resolved_hints.push(abs);
        }
        let l2 = resolve_paths_to_projects(&resolved_hints, rt_ro, policy);
        if let Some(ctx) = l2.unique_project() {
            return Some(ResolvedCommandTarget {
                ctx: ctx.clone(),
                source: "l2_cwd_hint",
            });
        }
        if !l2.blocked_paths.is_empty() && l2.matched.is_empty() {
            return None;
        }
    }

    // L3: Session active edited project affinity (only when unique edited project is stack-compatible)
    if let Some(rt) = rt_ro {
        if let Ok(sp_list) = rt.list_session_projects(chash) {
            let edited_pids: Vec<String> = sp_list
                .into_iter()
                .filter(|sp| sp.edit_count > 0)
                .map(|sp| sp.project_id)
                .collect();
            if edited_pids.len() == 1 {
                if let Ok(Some(proj)) = rt.get_project_by_id(&edited_pids[0]) {
                    if policy.allows_path(&proj.root_path) {
                        let repo_stacks = detect_repo_tech_stacks(&proj.root_path);
                        if tech_stacks_compatible(cmd_stacks, &repo_stacks) {
                            return Some(ResolvedCommandTarget {
                                ctx: ctx_from_project_record(&proj),
                                source: "l3_session_edit_affinity",
                            });
                        }
                    }
                }
            }
        }
    }

    // L4: Container cwd / fallback_ws with strong tech-stack conflict guard
    if !base_dir.trim().is_empty() {
        if let Ok(Some(mut ctx)) =
            resolve_workspace_with_mode(base_dir, Some(fallback_ws), ResolveMode::AutoHook)
        {
            if !policy.allows_path(&ctx.root_path) {
                return None;
            }
            if let Some(rt) = rt_ro {
                if let Ok(Some(existing)) = rt.find_existing_project_for_ctx(&ctx) {
                    ctx.project_id = existing.project_id;
                    ctx.slug = existing.slug;
                    ctx.vault_file = existing.vault_file;
                }
            }
            let repo_stacks = detect_repo_tech_stacks(&ctx.root_path);
            if !tech_stacks_compatible(cmd_stacks, &repo_stacks) {
                return None;
            }
            return Some(ResolvedCommandTarget {
                ctx,
                source: "l4_container_fallback",
            });
        }
    }

    None
}

fn is_generic_rel_path(rel: &str) -> bool {
    let low = rel.trim().trim_start_matches("./").to_ascii_lowercase();
    GENERIC_REL_PATHS.contains(&low.as_str())
}

/// Probe registered, readable, policy-allowed sibling projects for relative paths
/// (shared SSOT for Round 2 S2 ownership gate and Round 3 `tier0_sweep` rescue).
/// Generic boilerplate paths alone (e.g. `Cargo.toml`, `README.md`, `src/lib.rs`) never match
/// unless `symbols` uniquely verify via `code_anchor`.
pub fn probe_sibling_projects_for_rel_paths(
    rel_paths: &[String],
    symbols: &[String],
    exclude_pid: &str,
    rt_ro: Option<&RuntimeStore>,
    policy: &WorkspacePolicy,
    deadline: Option<Instant>,
) -> SiblingProbeResult {
    let mut res = SiblingProbeResult::default();
    let Some(rt) = rt_ro else {
        return res;
    };
    let clean_rels: Vec<String> = rel_paths
        .iter()
        .filter_map(|p| normalize_rel_path(p, None))
        .filter(|p| p != "." && !p.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if clean_rels.is_empty() {
        return res;
    }

    let Ok(projects) = rt.list_projects() else {
        return res;
    };

    for proj in projects {
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                res.timed_out = true;
                break;
            }
        }
        if proj.project_id == exclude_pid {
            continue;
        }
        if !policy.allows_path(&proj.root_path) {
            continue;
        }
        if !is_root_readable(&proj.root_path) {
            continue;
        }
        let root = Path::new(&proj.root_path);
        let mut matched_paths = Vec::new();
        for rp in &clean_rels {
            if let Some(full) = resolve_contained_path(root, rp) {
                if std::fs::symlink_metadata(&full)
                    .is_ok_and(|m| !m.file_type().is_symlink())
                {
                    matched_paths.push(rp.clone());
                }
            }
        }
        if matched_paths.is_empty() {
            continue;
        }
        let matched_non_generic = matched_paths.iter().any(|p| !is_generic_rel_path(p));
        let symbol_verified = if !symbols.is_empty() {
            let built = build_memory_anchors("probe", &proj.root_path, &matched_paths, symbols);
            built.anchors.iter().any(|a| {
                matches!(a.anchor_kind, AnchorKind::SymbolBlock | AnchorKind::ConfigKey)
            })
        } else {
            false
        };
        if matched_non_generic || symbol_verified {
            res.matches.push(SiblingProbeMatch {
                project: proj,
                matched_paths,
                symbol_verified,
            });
        }
    }
    res
}
