use ag_mem_engine::{op_record, RecordRequest};
use ag_mem_store::{
    has_project_manifest, is_container_parent_dir, move_to_trash, RuntimeStore, VaultStore,
};
use ag_mem_types::{AppError, AppResult, Config, DataLayout, MemoryStatus};
use std::path::Path;

/// Merge non-duplicate memories from `src_project_id` vault into `dst_project_id` vault,
/// moving the retired source vault DB to `~/.Trash` via `move_to_trash`.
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

    let mut migrated = 0usize;
    let mut skipped = 0usize;
    for st in [MemoryStatus::Active, MemoryStatus::Conflict] {
        let rows = src_v.list_memories_by_status(Some(src_id), st, 10_000)?;
        for m in rows {
            let req = RecordRequest {
                scope: m.memory.scope,
                kind: m.memory.kind,
                status: m.memory.status,
                pinned: false,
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
                scope_branch: Some(m.memory.scope_branch),
                reconcile_mode: Some("keep_both".to_string()),
                distinct_reason: Some(format!("merged from {src_id}")),
                ..RecordRequest::default()
            };
            match op_record(&dst_v, dst_id, &dst.root_path, &dst.default_branch, &req, cfg) {
                Ok(out) if !out.memory_id.is_empty() => migrated += 1,
                _ => skipped += 1,
            }
        }
    }
    drop(src_v);
    let trashed = if src_vp.exists() {
        Some(move_to_trash(&src_vp)?.display().to_string())
    } else {
        None
    };
    rt.delete_project(src_id)?;

    Ok(serde_json::json!({
        "src_project_id": src_id,
        "dst_project_id": dst_id,
        "migrated": migrated,
        "skipped": skipped,
        "trashed_src_vault": trashed,
    }))
}

/// Remove unqualified project vaults (empty dir, missing dir, or container parent dir)
/// by moving their DBs to `~/.Trash` via `move_to_trash` and unregistering from `runtime.db`.
pub fn cmd_project_prune_unqualified(
    layout: &DataLayout,
    dry_run: bool,
) -> AppResult<serde_json::Value> {
    let rt = RuntimeStore::open_rw(&layout.runtime_db())?;
    let projects = rt.list_projects()?;
    let mut pruned = Vec::new();
    for p in projects {
        let rp = Path::new(&p.root_path);
        let qualified = rp.is_dir()
            && !is_container_parent_dir(rp)
            && (rp.join(".git").exists()
                || rp.join(".ag-memory-root").exists()
                || has_project_manifest(rp));
        if qualified {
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
        let trashed = if vp.exists() {
            Some(move_to_trash(&vp)?.display().to_string())
        } else {
            None
        };
        rt.delete_project(&p.project_id)?;
        pruned.push(serde_json::json!({
            "project_id": p.project_id,
            "slug": p.slug,
            "root_path": p.root_path,
            "trashed_vault": trashed,
        }));
    }
    Ok(serde_json::json!({
        "dry_run": dry_run,
        "count": pruned.len(),
        "pruned": pruned,
    }))
}
