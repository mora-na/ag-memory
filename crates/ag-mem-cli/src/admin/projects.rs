use ag_mem_engine::{op_record, RecordRequest};
use ag_mem_store::{is_pin_admin_active, is_qualified_project_dir, move_to_trash, RuntimeStore, VaultStore};
use ag_mem_types::{AppError, AppResult, Config, DataLayout, ErrorCode, MemoryStatus};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Move a SQLite database file together with its `-wal` and `-shm` sidecar files to Trash.
pub fn trash_sqlite_db(db_path: &Path) -> AppResult<Vec<String>> {
    let mut trashed = Vec::new();
    let base = db_path.to_string_lossy().to_string();
    for suffix in ["", "-wal", "-shm"] {
        let p = PathBuf::from(format!("{base}{suffix}"));
        if std::fs::symlink_metadata(&p).is_ok() {
            let moved = move_to_trash(&p)?;
            trashed.push(moved.display().to_string());
        }
    }
    Ok(trashed)
}

/// Merge memories from `src_project_id` vault into `dst_project_id` vault in topological order,
/// refusing to silently drop pinned memories and aborting trash/unregister if any row fails.
pub fn cmd_project_merge(
    layout: &DataLayout,
    src_id: &str,
    dst_id: &str,
    cfg: &Config,
) -> AppResult<serde_json::Value> {
    if src_id == dst_id {
        return Err(AppError::invalid("src and dst project IDs must differ"));
    }
    let rt = RuntimeStore::open_rw(&layout.runtime_db())?;
    let src = rt
        .get_project_by_id(src_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown src project_id: {src_id}")))?;
    let dst = rt
        .get_project_by_id(dst_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown dst project_id: {dst_id}")))?;

    let src_vp = layout.vaults_dir().join(&src.vault_file);
    let dst_vp = layout.vaults_dir().join(&dst.vault_file);
    let src_v = VaultStore::open_ro(&src_vp)?
        .ok_or_else(|| AppError::invalid("source vault file missing"))?;
    let dst_v = VaultStore::open_rw(&dst_vp)?;

    let mut rows = Vec::new();
    for st in [MemoryStatus::Active, MemoryStatus::Conflict] {
        rows.extend(src_v.list_memories_by_status(Some(src_id), st, 10_000)?);
    }
    let pinned_count = rows.iter().filter(|m| m.memory.pinned).count();
    if pinned_count > 0 && !is_pin_admin_active() {
        return Err(AppError::coded(
            ErrorCode::PinnedImmutable,
            format!(
                "source project '{src_id}' contains {pinned_count} pinned memory(s); unpin or run merge with verified human pin approval before merging"
            ),
        ));
    }

    let mut pass1 = Vec::new();
    let mut pass2 = Vec::new();
    for m in rows {
        if m.memory.supersedes_id.is_some() || m.memory.status == MemoryStatus::Conflict {
            pass2.push(m);
        } else {
            pass1.push(m);
        }
    }

    let mut id_map: HashMap<String, String> = HashMap::new();
    let mut migrated = 0usize;
    let mut deduped = 0usize;
    let mut failed: Vec<serde_json::Value> = Vec::new();

    let migrate_one = |m: ag_mem_types::MemoryFull,
                       remapped_sup: Option<String>,
                       id_map: &mut HashMap<String, String>,
                       migrated: &mut usize,
                       deduped: &mut usize,
                       failed: &mut Vec<serde_json::Value>| {
        let orig_id = m.memory.id;
        let orig_title = m.memory.title.clone();
        let mut req = RecordRequest {
            scope: m.memory.scope,
            kind: m.memory.kind,
            status: m.memory.status,
            pinned: m.memory.pinned && is_pin_admin_active(),
            origin: m.memory.origin,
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
            supersedes_id: remapped_sup,
            scope_branch: Some(m.memory.scope_branch),
            ..RecordRequest::default()
        };
        let mut res = op_record(&dst_v, dst_id, &dst.root_path, &dst.default_branch, &req, cfg);
        if let Ok(ref out) = res {
            if out.action == "reconcile_required" {
                if let Some(tok) = out.reconcile_token.clone() {
                    req.reconcile_mode = Some("keep_both".to_string());
                    req.reconcile_token = Some(tok);
                    req.distinct_reason = Some(format!("merged from {src_id}"));
                    res = op_record(&dst_v, dst_id, &dst.root_path, &dst.default_branch, &req, cfg);
                }
            }
        }
        match res {
            Ok(out) if !out.memory_id.is_empty() => {
                if matches!(out.action.as_str(), "duplicate_exact" | "duplicate_conflict") {
                    *deduped += 1;
                } else {
                    *migrated += 1;
                }
                id_map.insert(orig_id, out.memory_id);
            }
            Ok(out) => {
                failed.push(serde_json::json!({
                    "id": orig_id,
                    "title": orig_title,
                    "error": format!("unexpected record action={}", out.action),
                }));
            }
            Err(err) => {
                failed.push(serde_json::json!({
                    "id": orig_id,
                    "title": orig_title,
                    "error": format!("{}: {err}", err.code().as_str()),
                }));
            }
        }
    };

    for m in pass1 {
        migrate_one(m, None, &mut id_map, &mut migrated, &mut deduped, &mut failed);
    }
    let mut pending = pass2;
    for _round in 0..8 {
        if pending.is_empty() {
            break;
        }
        let mut next = Vec::new();
        let mut progressed = false;
        for m in pending {
            let ready = match m.memory.supersedes_id.as_deref() {
                None => true,
                Some(sup) => id_map.contains_key(sup) || dst_v.get_memory(sup)?.is_some(),
            };
            if !ready {
                next.push(m);
                continue;
            }
            let remapped = m.memory.supersedes_id.as_deref().map(|sup| {
                id_map
                    .get(sup)
                    .cloned()
                    .unwrap_or_else(|| sup.to_string())
            });
            migrate_one(m, remapped, &mut id_map, &mut migrated, &mut deduped, &mut failed);
            progressed = true;
        }
        pending = next;
        if !progressed {
            break;
        }
    }
    for m in pending {
        failed.push(serde_json::json!({
            "id": m.memory.id,
            "title": m.memory.title,
            "error": format!(
                "unresolved supersedes_id dependency '{}'",
                m.memory.supersedes_id.unwrap_or_default()
            ),
        }));
    }

    let (pending_wal, _) = src_v.pending_wal_stats(src_id).unwrap_or((0, 0));
    drop(src_v);

    let aborted_trash = !failed.is_empty() || pending_wal > 0;
    let trashed_files = if !aborted_trash && src_vp.exists() {
        let moved = trash_sqlite_db(&src_vp)?;
        rt.delete_project(src_id)?;
        moved
    } else {
        Vec::new()
    };
    let trashed = trashed_files.first().cloned();

    Ok(serde_json::json!({
        "src_project_id": src_id,
        "dst_project_id": dst_id,
        "migrated": migrated,
        "deduped": deduped,
        "failed_count": failed.len(),
        "failed": failed,
        "pending_wal_left": pending_wal,
        "aborted_trash": aborted_trash,
        "trashed_src_vault": trashed,
        "trashed_files": trashed_files,
    }))
}

/// Remove unqualified project vaults using the shared `is_qualified_project_dir` predicate,
/// moving their DBs to `~/.Trash` via `move_to_trash` and unregistering from `runtime.db`.
pub fn cmd_project_prune_unqualified(
    layout: &DataLayout,
    dry_run: bool,
) -> AppResult<serde_json::Value> {
    let rt = RuntimeStore::open_rw(&layout.runtime_db())?;
    let projects = rt.list_projects()?;
    let mut pruned = Vec::new();
    for p in projects {
        let rp = Path::new(&p.root_path);
        if is_qualified_project_dir(rp) {
            continue;
        }
        let vp = layout.vaults_dir().join(&p.vault_file);
        if dry_run {
            pruned.push(serde_json::json!({
                "project_id": p.project_id,
                "slug": p.slug,
                "root_path": p.root_path,
                "vault_file": p.vault_file,
                "dry_run": true,
            }));
            continue;
        }
        let trashed_files = trash_sqlite_db(&vp)?;
        let trashed = trashed_files.first().cloned();
        rt.delete_project(&p.project_id)?;
        pruned.push(serde_json::json!({
            "project_id": p.project_id,
            "slug": p.slug,
            "root_path": p.root_path,
            "trashed_vault": trashed,
            "trashed_files": trashed_files,
        }));
    }
    Ok(serde_json::json!({
        "dry_run": dry_run,
        "count": pruned.len(),
        "pruned": pruned,
    }))
}
