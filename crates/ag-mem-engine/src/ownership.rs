use ag_mem_store::{
    ctx_from_project_record, detect_repo_tech_stacks, is_root_readable,
    probe_sibling_projects_for_rel_paths, resolve_contained_path, resolve_paths_to_projects,
    resolve_text_to_projects, tech_stacks_compatible, RuntimeStore, WorkspaceContext,
    WorkspacePolicy,
};
use ag_mem_text::analyze_command;
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnershipSignal {
    None,
    S1AbsolutePaths,
    S2RelativePaths,
    S3TextHeuristic,
}

impl OwnershipSignal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::S1AbsolutePaths => "s1_absolute_paths",
            Self::S2RelativePaths => "s2_relative_paths",
            Self::S3TextHeuristic => "s3_text_heuristic",
        }
    }
}

#[derive(Debug, Clone)]
pub enum OwnershipVerdict {
    MatchTarget,
    UniqueForeign {
        target: WorkspaceContext,
        signal: OwnershipSignal,
        reason: String,
    },
    AmbiguousForeign {
        candidates: Vec<WorkspaceContext>,
        signal: OwnershipSignal,
        reason: String,
    },
    BlockedForeign {
        blocked_paths: Vec<String>,
        reason: String,
    },
}

/// Evaluate whether `raw_paths` / `symbols` / `text` actually belong to `target_ctx`
/// or to another registered project. MUST be called BEFORE `clean_paths` strips foreign paths.
///
/// Priority:
/// - **S1 (Absolute paths)**: strong evidence; catches foreign absolute paths before `clean_paths`.
/// - **S2 (Relative paths + optional symbols)**: gated on `is_root_readable(&target_ctx.root_path)`,
///   fires only when 0 relative paths exist in target and sibling probe yields non-generic/symbol match.
/// - **S3 (Text-only heuristic)**: ONLY when `raw_paths` is empty (never used for silent redirect).
pub fn evaluate_project_ownership(
    raw_paths: &[String],
    symbols: &[String],
    text: &str,
    target_ctx: &WorkspaceContext,
    rt_ro: Option<&RuntimeStore>,
    policy: &WorkspacePolicy,
) -> OwnershipVerdict {
    let abs_paths: Vec<String> = raw_paths
        .iter()
        .filter(|p| {
            let t = p.trim();
            !t.is_empty() && (t.starts_with('/') || t.starts_with("~/"))
        })
        .cloned()
        .collect();
    let rel_paths: Vec<String> = raw_paths
        .iter()
        .filter(|p| {
            let t = p.trim();
            !t.is_empty() && t != "." && !t.starts_with('/') && !t.starts_with("~/")
        })
        .cloned()
        .collect();

    // S1: Explicit absolute paths
    if !abs_paths.is_empty() {
        let s1 = resolve_paths_to_projects(&abs_paths, rt_ro, policy);
        let hits_target = s1
            .matched
            .iter()
            .any(|c| c.project_id == target_ctx.project_id);
        let foreign: Vec<WorkspaceContext> = s1
            .matched
            .into_iter()
            .filter(|c| c.project_id != target_ctx.project_id)
            .collect();

        if hits_target && foreign.is_empty() && s1.blocked_paths.is_empty() {
            return OwnershipVerdict::MatchTarget;
        }
        if hits_target && (!foreign.is_empty() || !s1.blocked_paths.is_empty()) {
            let mut candidates = vec![target_ctx.clone()];
            candidates.extend(foreign);
            return OwnershipVerdict::AmbiguousForeign {
                candidates,
                signal: OwnershipSignal::S1AbsolutePaths,
                reason: "absolute paths span both target project and foreign project(s)".to_string(),
            };
        }
        if !hits_target && !s1.blocked_paths.is_empty() && foreign.is_empty() {
            return OwnershipVerdict::BlockedForeign {
                blocked_paths: s1.blocked_paths,
                reason: "absolute paths point to workspace(s) disallowed by WorkspacePolicy"
                    .to_string(),
            };
        }
        if !hits_target && foreign.len() == 1 && s1.blocked_paths.is_empty() {
            let f = foreign.into_iter().next().unwrap();
            return OwnershipVerdict::UniqueForeign {
                reason: format!(
                    "all absolute paths belong to project '{}' ({})",
                    f.slug, f.project_id
                ),
                target: f,
                signal: OwnershipSignal::S1AbsolutePaths,
            };
        }
        if !hits_target && foreign.len() > 1 {
            return OwnershipVerdict::AmbiguousForeign {
                candidates: foreign,
                signal: OwnershipSignal::S1AbsolutePaths,
                reason: "absolute paths match multiple foreign projects".to_string(),
            };
        }
    }

    // S2: Relative paths (ONLY when target root is readable so offline roots never false-positive)
    if !rel_paths.is_empty() && is_root_readable(&target_ctx.root_path) {
        let target_root = Path::new(&target_ctx.root_path);
        let any_exists_in_target = rel_paths.iter().any(|rp| {
            resolve_contained_path(target_root, rp)
                .is_some_and(|full| {
                    std::fs::symlink_metadata(&full).is_ok_and(|m| !m.file_type().is_symlink())
                })
        });
        if !any_exists_in_target {
            let deadline = Some(Instant::now() + Duration::from_millis(500));
            let probe = probe_sibling_projects_for_rel_paths(
                &rel_paths,
                symbols,
                &target_ctx.project_id,
                rt_ro,
                policy,
                deadline,
            );
            if let Some(unique) = probe.unique_match() {
                return OwnershipVerdict::UniqueForeign {
                    reason: format!(
                        "relative path(s) {:?} missing in '{}' but uniquely present in '{}'",
                        unique.matched_paths, target_ctx.slug, unique.project.slug
                    ),
                    target: ctx_from_project_record(&unique.project),
                    signal: OwnershipSignal::S2RelativePaths,
                };
            }
            if probe.matches.len() > 1 {
                return OwnershipVerdict::AmbiguousForeign {
                    candidates: probe
                        .matches
                        .into_iter()
                        .map(|m| ctx_from_project_record(&m.project))
                        .collect(),
                    signal: OwnershipSignal::S2RelativePaths,
                    reason: "relative paths missing in target and present in multiple sibling projects"
                        .to_string(),
                };
            }
        }
    }

    // S3: Text-only heuristic (only when raw_paths is empty; never triggers silent redirect)
    if raw_paths.is_empty() && !text.trim().is_empty() {
        let s3 = resolve_text_to_projects(text, rt_ro, policy);
        let hits_target = s3
            .matched
            .iter()
            .any(|c| c.project_id == target_ctx.project_id);
        let foreign: Vec<WorkspaceContext> = s3
            .matched
            .into_iter()
            .filter(|c| c.project_id != target_ctx.project_id)
            .collect();
        if !hits_target && !s3.blocked_paths.is_empty() && foreign.is_empty() {
            return OwnershipVerdict::BlockedForeign {
                blocked_paths: s3.blocked_paths,
                reason: "text references path(s) disallowed by WorkspacePolicy".to_string(),
            };
        }
        if !hits_target && foreign.len() == 1 && s3.blocked_paths.is_empty() {
            let f = foreign.into_iter().next().unwrap();
            let text_low = text.to_ascii_lowercase();
            let mentions_target_slug = !target_ctx.slug.is_empty()
                && target_ctx.slug.len() >= 3
                && text_low.contains(&target_ctx.slug.to_ascii_lowercase());
            let target_stacks = detect_repo_tech_stacks(&target_ctx.root_path);
            let cmd_stacks = analyze_command(text)
                .map(|a| a.tech_stacks)
                .unwrap_or_default();
            let stack_conflict = !cmd_stacks.is_empty()
                && !target_stacks.is_empty()
                && !tech_stacks_compatible(&cmd_stacks, &target_stacks);
            if !mentions_target_slug || stack_conflict {
                return OwnershipVerdict::UniqueForeign {
                    reason: format!(
                        "text references foreign project '{}' ({}) with no target project paths",
                        f.slug, f.project_id
                    ),
                    target: f,
                    signal: OwnershipSignal::S3TextHeuristic,
                };
            }
        }
    }

    OwnershipVerdict::MatchTarget
}
