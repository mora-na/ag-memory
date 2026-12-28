use ag_mem_store::{
    ctx_from_project_record, normalize_rel_path, resolve_workspace_with_mode, ResolveMode,
    RuntimeStore, WorkspaceContext,
};
use ag_mem_text::{detect_secrets, is_secret_path, tokenize_query};
use ag_mem_types::{
    now_ts, AppError, AppResult, DataLayout, ErrorCode, Scope, GLOBAL_PROJECT_ID,
};
use std::collections::BTreeSet;
use std::path::PathBuf;

/// Resolve target scope & workspace context with `ResolveMode::ExplicitMcp`.
pub fn resolve_target(
    layout: &DataLayout,
    workspace_path: Option<&str>,
    project_id: Option<&str>,
    scope: Scope,
    create_project_if_missing: bool,
) -> AppResult<(Scope, Option<WorkspaceContext>, PathBuf, String)> {
    resolve_target_with_mode(
        layout,
        workspace_path,
        project_id,
        scope,
        create_project_if_missing,
        ResolveMode::ExplicitMcp,
    )
}

/// Resolve target scope & workspace context enforcing `ProjectRootQualificationGate`
/// and 4-tier `canonical_remote_hash` lookup (fixing split-vault creation).
pub fn resolve_target_with_mode(
    layout: &DataLayout,
    workspace_path: Option<&str>,
    project_id: Option<&str>,
    scope: Scope,
    create_project_if_missing: bool,
    mode: ResolveMode,
) -> AppResult<(Scope, Option<WorkspaceContext>, PathBuf, String)> {
    if scope == Scope::Global {
        return Ok((
            Scope::Global,
            None,
            layout.global_vault_db(),
            GLOBAL_PROJECT_ID.to_string(),
        ));
    }

    if let Some(pid) = project_id.filter(|s| !s.trim().is_empty()) {
        if pid == GLOBAL_PROJECT_ID {
            return Ok((
                Scope::Global,
                None,
                layout.global_vault_db(),
                GLOBAL_PROJECT_ID.to_string(),
            ));
        }
        let rt = RuntimeStore::open_ro(&layout.runtime_db())?.ok_or_else(|| {
            AppError::coded(
                ErrorCode::MissingScope,
                format!("runtime.db not initialized; unknown project_id {pid}"),
            )
        })?;
        let proj = rt.get_project_by_id(pid)?.ok_or_else(|| {
            AppError::coded(
                ErrorCode::MissingScope,
                format!("unknown project_id: {pid}"),
            )
        })?;
        let vault_path = layout.vaults_dir().join(&proj.vault_file);
        let ctx = ctx_from_project_record(&proj);
        return Ok((Scope::Project, Some(ctx), vault_path, proj.project_id));
    }

    let ws = workspace_path
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            AppError::coded(
                ErrorCode::MissingScope,
                "must specify workspace_path, project_id, or scope='global'",
            )
        })?;

    let ctx = resolve_workspace_with_mode(ws, Some(ws), mode)?.ok_or_else(|| {
        AppError::coded(
            ErrorCode::NonProjectWorkspace,
            format!("workspace is not a qualified project root: {ws}"),
        )
    })?;

    let now = now_ts();
    let (final_ctx, vault_file) = if create_project_if_missing {
        let rt = RuntimeStore::open_rw(&layout.runtime_db())?;
        let proj = rt.upsert_project(&ctx, now)?;
        let vf = proj.vault_file.clone();
        let mut c = ctx;
        c.project_id = proj.project_id;
        c.slug = proj.slug;
        c.vault_file = vf.clone();
        (c, vf)
    } else if let Some(rt) = RuntimeStore::open_ro(&layout.runtime_db())? {
        if let Some(proj) = rt.find_existing_project_for_ctx(&ctx)? {
            let vf = proj.vault_file.clone();
            let mut c = ctx;
            c.project_id = proj.project_id;
            c.slug = proj.slug;
            c.vault_file = vf.clone();
            (c, vf)
        } else {
            let vf = ctx.vault_file.clone();
            (ctx, vf)
        }
    } else {
        let vf = ctx.vault_file.clone();
        (ctx, vf)
    };

    let vault_path = layout.vaults_dir().join(&vault_file);
    let pid = final_ctx.project_id.clone();
    Ok((Scope::Project, Some(final_ctx), vault_path, pid))
}

pub fn check_alias_warnings(search_aliases: &str) -> Vec<String> {
    let toks = tokenize_query(search_aliases, &[]);
    if toks.len() < 2 {
        vec![
            "SPARSE_SEARCH_ALIASES: provide 3-5 bilingual colloquial symptom/action synonyms in search_aliases to maximize zero-ML recall"
                .to_string(),
        ]
    } else {
        Vec::new()
    }
}

pub fn validate_no_secrets(fields: &[(&str, &str)], scrubbing_enabled: bool) -> AppResult<()> {
    if !scrubbing_enabled {
        return Ok(());
    }
    for (name, val) in fields {
        let findings = detect_secrets(val);
        if let Some(f) = findings.first() {
            let ctx = f.context_keyword.unwrap_or("none");
            return Err(AppError::coded(
                ErrorCode::SecretBlocked,
                format!(
                    "refusing to persist potential secret in field '{name}' (tier={}, rule={}, context={ctx}, token_len={})",
                    f.tier, f.rule, f.token_len
                ),
            ));
        }
    }
    Ok(())
}

pub fn clean_paths(paths: &[String], root_path: Option<&str>, scope: Scope) -> Vec<String> {
    if scope == Scope::Global {
        return Vec::new();
    }
    let mut out = Vec::new();
    for p in paths {
        if let Some(norm) = normalize_rel_path(p, root_path) {
            if !is_secret_path(&norm) && !out.contains(&norm) {
                out.push(norm);
            }
        }
    }
    out.truncate(24);
    out
}

pub fn merge_alias_strings(existing: &str, added: &str) -> String {
    let mut tokens: BTreeSet<String> = BTreeSet::new();
    let mut ordered: Vec<String> = Vec::new();
    for raw in existing
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .chain(added.split(|c: char| c == ',' || c == ';' || c.is_whitespace()))
    {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        let key = t.to_ascii_lowercase();
        if tokens.insert(key) {
            ordered.push(t.to_string());
        }
    }
    ag_mem_text::clip_utf8_safe(&ordered.join(" "), 400)
}
