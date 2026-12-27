use ag_mem_engine::{op_record, resolve_target, RecordRequest};
use ag_mem_store::{
    normalize_scope_branch, write_file_atomic_secure, HumanPinGuard, RuntimeStore, VaultStore,
};
use ag_mem_types::{
    now_ts, AppError, AppResult, Config, DataLayout, ErrorCode, MemoryFull, MemoryOrigin,
    MemoryStatus, Scope, GLOBAL_PROJECT_ID, SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

#[derive(Debug, Serialize, Deserialize)]
struct ExportBundle {
    schema_version: u32,
    exported_at: i64,
    scope: Scope,
    project_id: String,
    memories: Vec<MemoryFull>,
}

/// Export Active + Conflict memories plus recursive `supersedes_id` closure (depth <= 8).
pub fn cmd_export(
    layout: &DataLayout,
    workspace_path: Option<&str>,
    project_id: Option<&str>,
    scope: Scope,
    out_file: &Path,
) -> AppResult<serde_json::Value> {
    let (resolved_scope, _, vp, pid) =
        resolve_target(layout, workspace_path, project_id, scope, false)?;
    let vault = VaultStore::open_ro(&vp)?.ok_or_else(|| {
        AppError::coded(
            ErrorCode::MissingScope,
            format!("vault not found: {}", vp.display()),
        )
    })?;
    let mut by_id: BTreeMap<String, MemoryFull> = BTreeMap::new();
    let mut frontier: Vec<String> = Vec::new();

    for st in [MemoryStatus::Active, MemoryStatus::Conflict] {
        for m in vault.list_memories_by_status(Some(&pid), st, 50_000)? {
            if let Some(ref sup) = m.memory.supersedes_id {
                frontier.push(sup.clone());
            }
            by_id.insert(m.memory.id.clone(), m);
        }
    }

    for _depth in 0..8 {
        let mut next_frontier = Vec::new();
        for ref_id in frontier {
            if by_id.contains_key(&ref_id) {
                continue;
            }
            if let Some(m) = vault.get_memory(&ref_id)? {
                if let Some(ref sup) = m.memory.supersedes_id {
                    if !by_id.contains_key(sup) {
                        next_frontier.push(sup.clone());
                    }
                }
                by_id.insert(m.memory.id.clone(), m);
            }
        }
        if next_frontier.is_empty() {
            break;
        }
        frontier = next_frontier;
    }

    let memories: Vec<MemoryFull> = by_id.into_values().collect();
    let bundle = ExportBundle {
        schema_version: SCHEMA_VERSION,
        exported_at: now_ts(),
        scope: resolved_scope,
        project_id: pid,
        memories,
    };
    let bytes = serde_json::to_vec_pretty(&bundle)?;
    write_file_atomic_secure(out_file, &bytes, 0o600)?;
    Ok(serde_json::json!({
        "exported": bundle.memories.len(),
        "schema_version": SCHEMA_VERSION,
        "path": out_file.display().to_string(),
    }))
}

/// Two-pass topological import validating `bundle.schema_version ∈ 5..=SCHEMA_VERSION`.
pub fn cmd_import(
    layout: &DataLayout,
    workspace_path: Option<&str>,
    project_id: Option<&str>,
    scope: Scope,
    in_file: &Path,
    restore_pinned: bool,
    cfg: &Config,
) -> AppResult<serde_json::Value> {
    let _guard = if restore_pinned {
        Some(HumanPinGuard::acquire_verified_human()?)
    } else {
        None
    };
    let raw = std::fs::read_to_string(in_file)?;
    let bundle: ExportBundle = serde_json::from_str(&raw)?;
    if !(5..=SCHEMA_VERSION).contains(&bundle.schema_version) {
        return Err(AppError::coded(
            ErrorCode::SchemaMismatch,
            format!(
                "unsupported export bundle schema_version={} (expected 5..={SCHEMA_VERSION})",
                bundle.schema_version
            ),
        ));
    }

    let (resolved_scope, wctx, vp, pid) =
        resolve_target(layout, workspace_path, project_id, scope, true)?;
    let vault = VaultStore::open_rw(&vp)?;
    let root_path = wctx.as_ref().map(|c| c.root_path.as_str()).unwrap_or("");
    let def_branch = wctx
        .as_ref()
        .map(|c| c.default_branch.as_str())
        .unwrap_or("main");

    let bundle_ids: HashSet<String> = bundle
        .memories
        .iter()
        .map(|m| m.memory.id.clone())
        .collect();

    let mut pass1: Vec<MemoryFull> = Vec::new();
    let mut pass2: Vec<MemoryFull> = Vec::new();
    let mut failed: Vec<serde_json::Value> = Vec::new();

    for m in bundle.memories {
        if m.memory.status == MemoryStatus::Conflict {
            if let Some(ref sup) = m.memory.supersedes_id {
                let in_bundle = bundle_ids.contains(sup);
                let in_vault = vault.get_memory(sup)?.is_some();
                if !in_bundle && !in_vault {
                    let (safe_title, _) = ag_mem_text::redact_secrets(&m.memory.title, 140);
                    failed.push(serde_json::json!({
                        "id": m.memory.id,
                        "title": safe_title,
                        "error": format!(
                            "{}: orphan conflict references missing supersedes_id '{sup}'",
                            ErrorCode::InvalidArgument.as_str()
                        ),
                    }));
                    continue;
                }
            }
            pass2.push(m);
        } else if m.memory.supersedes_id.is_some() {
            pass2.push(m);
        } else {
            pass1.push(m);
        }
    }

    let mut id_map: HashMap<String, String> = HashMap::new();
    let mut imported = 0usize;

    let import_one = |m: MemoryFull,
                      remapped_sup: Option<String>,
                      id_map: &mut HashMap<String, String>,
                      failed: &mut Vec<serde_json::Value>,
                      imported: &mut usize| {
        let orig_id = m.memory.id;
        let orig_title = m.memory.title.clone();
        let norm_sb = normalize_scope_branch(
            resolved_scope,
            Some(&m.memory.scope_branch),
            def_branch,
            def_branch,
        );
        // Historical non-active closure parents (`superseded`, `archived`, `cold_archived`)
        // cannot pass `op_record`'s active|conflict status gate; validate secrets and insert directly.
        if matches!(
            m.memory.status,
            MemoryStatus::Superseded | MemoryStatus::Archived | MemoryStatus::ColdArchived
        ) {
            let joined = format!(
                "{}\n{}\n{}\n{}\n{}",
                m.memory.title, m.memory.summary, m.memory.why_context, m.memory.body, m.memory.search_aliases
            );
            if ag_mem_text::contains_secret(&joined) {
                let (safe_title, _) = ag_mem_text::redact_secrets(&orig_title, 140);
                failed.push(serde_json::json!({
                    "id": orig_id,
                    "title": safe_title,
                    "error": format!("{}: secret detected in closure node", ErrorCode::SecretBlocked.as_str()),
                }));
                return;
            }
            let now = now_ts();
            let ms = ag_mem_text::assign_module_scopes(
                resolved_scope == Scope::Global,
                &m.memory.paths,
            );
            let input = ag_mem_store::NewMemoryInput {
                id: None,
                project_id: pid.clone(),
                scope: resolved_scope,
                scope_branch: norm_sb,
                kind: m.memory.kind,
                status: m.memory.status,
                pinned: restore_pinned && m.memory.pinned,
                origin: MemoryOrigin::Import,
                title: m.memory.title,
                summary: m.memory.summary,
                why_context: m.memory.why_context,
                body: m.memory.body,
                search_aliases: m.memory.search_aliases,
                paths: m.memory.paths,
                symbols: m.memory.symbols,
                tags: m.memory.tags,
                module_scope: ms.primary,
                module_scopes: ms.scopes,
                importance: m.memory.importance,
                confidence: m.memory.confidence,
                supersedes_id: remapped_sup,
                distinct_reason: String::new(),
                anchors: Vec::new(),
                now,
            };
            match vault.insert_memory(&input) {
                Ok(created) => {
                    id_map.insert(orig_id, created.memory.id);
                    *imported += 1;
                }
                Err(err) => {
                    let (safe_title, _) = ag_mem_text::redact_secrets(&orig_title, 140);
                    let (safe_err, _) = ag_mem_text::redact_secrets(&err.to_string(), 300);
                    failed.push(serde_json::json!({
                        "id": orig_id,
                        "title": safe_title,
                        "error": format!("{}: {safe_err}", err.code().as_str()),
                    }));
                }
            }
            return;
        }
        // If an imported active child references an already-non-active closure parent
        // (e.g. `superseded`/`archived`), keep all `op_record` gates by passing `supersedes_id=None`,
        // then link the lineage pointers atomically after creation.
        let mut deferred_sup: Option<(String, bool)> = None;
        let effective_sup_for_record = if m.memory.status == MemoryStatus::Active {
            if let Some(ref sup_id) = remapped_sup {
                if let Ok(Some(parent)) = vault.get_memory(sup_id) {
                    if parent.memory.status != MemoryStatus::Active {
                        deferred_sup = Some((
                            sup_id.clone(),
                            parent.memory.status == MemoryStatus::Superseded
                                && parent.memory.superseded_by.is_none()
                                && (!parent.memory.pinned || ag_mem_store::is_pin_admin_active()),
                        ));
                        None
                    } else {
                        remapped_sup
                    }
                } else {
                    remapped_sup
                }
            } else {
                None
            }
        } else {
            remapped_sup
        };
        let mut req = RecordRequest {
            scope: resolved_scope,
            kind: m.memory.kind,
            status: m.memory.status,
            pinned: restore_pinned && m.memory.pinned,
            origin: MemoryOrigin::Import,
            title: m.memory.title,
            summary: m.memory.summary,
            why_context: m.memory.why_context,
            body: m.memory.body,
            search_aliases: m.memory.search_aliases,
            paths: m.memory.paths,
            symbols: m.memory.symbols,
            tags: m.memory.tags,
            importance: m.memory.importance,
            confidence: m.memory.confidence,
            supersedes_id: effective_sup_for_record,
            scope_branch: Some(norm_sb),
            ..RecordRequest::default()
        };
        let mut res = op_record(&vault, &pid, root_path, def_branch, &req, cfg);
        if let Ok(ref out) = res {
            if out.action == "reconcile_required" {
                if let Some(tok) = out.reconcile_token.clone() {
                    req.reconcile_mode = Some("keep_both".to_string());
                    req.reconcile_token = Some(tok);
                    req.distinct_reason = Some("imported from export bundle".to_string());
                    res = op_record(&vault, &pid, root_path, def_branch, &req, cfg);
                }
            }
        }
        match res {
            Ok(out) if !out.memory_id.is_empty() => {
                if let Some((sup_id, backfill_parent)) = deferred_sup {
                    let _ = vault.conn().execute(
                        "UPDATE memories SET supersedes_id = ?1 WHERE id = ?2",
                        rusqlite::params![sup_id, out.memory_id],
                    );
                    if backfill_parent {
                        let _ = vault.conn().execute(
                            "UPDATE memories SET superseded_by = ?1 WHERE id = ?2 AND superseded_by IS NULL",
                            rusqlite::params![out.memory_id, sup_id],
                        );
                    }
                }
                id_map.insert(orig_id, out.memory_id);
                *imported += 1;
            }
            Ok(out) => {
                let (safe_title, _) = ag_mem_text::redact_secrets(&orig_title, 140);
                failed.push(serde_json::json!({
                    "id": orig_id,
                    "title": safe_title,
                    "error": format!(
                        "{}: import did not create memory (action={})",
                        ErrorCode::InvalidArgument.as_str(),
                        out.action
                    ),
                }));
            }
            Err(err) => {
                let (safe_title, _) = ag_mem_text::redact_secrets(&orig_title, 140);
                let (safe_err, _) = ag_mem_text::redact_secrets(&err.to_string(), 300);
                failed.push(serde_json::json!({
                    "id": orig_id,
                    "title": safe_title,
                    "error": format!("{}: {safe_err}", err.code().as_str()),
                }));
            }
        }
    };

    for m in pass1 {
        import_one(m, None, &mut id_map, &mut failed, &mut imported);
    }

    let mut pending = pass2;
    for _round in 0..8 {
        if pending.is_empty() {
            break;
        }
        let mut next_pending = Vec::new();
        let mut progressed = false;
        for m in pending {
            let dep_ready = match m.memory.supersedes_id.as_deref() {
                None => true,
                Some(sup) => id_map.contains_key(sup) || vault.get_memory(sup)?.is_some(),
            };
            if !dep_ready {
                next_pending.push(m);
                continue;
            }
            let remapped = m.memory.supersedes_id.as_deref().and_then(|sup| {
                id_map
                    .get(sup)
                    .cloned()
                    .or_else(|| Some(sup.to_string()))
            });
            import_one(m, remapped, &mut id_map, &mut failed, &mut imported);
            progressed = true;
        }
        pending = next_pending;
        if !progressed {
            break;
        }
    }
    for m in pending {
        let sup_str = m.memory.supersedes_id.clone().unwrap_or_default();
        let (safe_title, _) = ag_mem_text::redact_secrets(&m.memory.title, 140);
        failed.push(serde_json::json!({
            "id": m.memory.id,
            "title": safe_title,
            "error": format!(
                "{}: unresolved supersedes_id dependency '{sup_str}'",
                ErrorCode::InvalidArgument.as_str()
            ),
        }));
    }

    Ok(serde_json::json!({
        "imported": imported,
        "failed_count": failed.len(),
        "failed": failed,
        "restore_pinned": restore_pinned,
        "project_id": pid,
    }))
}

pub fn cmd_reindex(
    layout: &DataLayout,
    workspace_path: Option<&str>,
    project_id: Option<&str>,
    scope: Scope,
    all: bool,
) -> AppResult<serde_json::Value> {
    let mut results: BTreeMap<String, usize> = BTreeMap::new();
    if all {
        if layout.global_vault_db().exists() {
            let gv = VaultStore::open_rw(&layout.global_vault_db())?;
            results.insert(GLOBAL_PROJECT_ID.to_string(), gv.reindex_all()?);
        }
        if let Some(rt) = RuntimeStore::open_ro(&layout.runtime_db())? {
            for p in rt.list_projects()? {
                let vp = layout.vaults_dir().join(&p.vault_file);
                if vp.exists() {
                    let pv = VaultStore::open_rw(&vp)?;
                    results.insert(p.slug, pv.reindex_all()?);
                }
            }
        }
    } else {
        let (_, _, vp, pid) = resolve_target(layout, workspace_path, project_id, scope, false)?;
        let v = VaultStore::open_rw(&vp)?;
        results.insert(pid, v.reindex_all()?);
    }
    Ok(serde_json::json!({ "reindexed": results }))
}
