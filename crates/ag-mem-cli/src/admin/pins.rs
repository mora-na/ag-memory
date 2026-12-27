use ag_mem_engine::{op_record, resolve_target, RecordRequest};
use ag_mem_store::{map_sqlite_err, normalize_scope_branch, HumanPinGuard, RuntimeStore, VaultStore};
use ag_mem_types::{
    now_ts, AppError, AppResult, Config, DataLayout, ErrorCode, MemoryStatus, Scope,
    GLOBAL_PROJECT_ID,
};
use rusqlite::params;
use std::path::Path;

/// Set `pinned = 1` or `pinned = 0` inside RAII `HumanPinGuard` (zero `DROP TRIGGER`!).
pub fn cmd_set_pin(
    layout: &DataLayout,
    workspace_path: Option<&str>,
    project_id: Option<&str>,
    scope: Scope,
    memory_id: &str,
    pinned: bool,
) -> AppResult<serde_json::Value> {
    let _guard = HumanPinGuard::acquire_verified_human()?;
    let (_, _, vp, _) = resolve_target(layout, workspace_path, project_id, scope, false)?;
    let vault = VaultStore::open_rw(&vp)?;
    if vault.get_memory(memory_id)?.is_none() {
        return Err(AppError::coded(
            ErrorCode::InvalidArgument,
            format!("memory not found: {memory_id}"),
        ));
    }
    let now = now_ts();
    vault
        .conn()
        .execute(
            "UPDATE memories SET pinned = ?1, updated_at = ?2 WHERE id = ?3",
            params![i64::from(pinned), now, memory_id],
        )
        .map_err(|e| map_sqlite_err("cmd_set_pin", e))?;
    if pinned {
        let _ = vault.conn().execute(
            "UPDATE memory_state SET pin_proposed_at = 0, pin_proposal_reason = '' WHERE memory_id = ?1",
            [memory_id],
        );
    }
    let _ = vault.bump_index_epoch(true);
    Ok(serde_json::json!({
        "memory_id": memory_id,
        "pinned": pinned,
    }))
}

/// Create a new pinned memory directly from verified human CLI (`add-pin`).
pub fn cmd_add_pin(
    layout: &DataLayout,
    workspace_path: Option<&str>,
    project_id: Option<&str>,
    scope: Scope,
    mut req: RecordRequest,
    cfg: &Config,
) -> AppResult<serde_json::Value> {
    let _guard = HumanPinGuard::acquire_verified_human()?;
    let (resolved_scope, wctx, vp, pid) =
        resolve_target(layout, workspace_path, project_id, scope, true)?;
    let vault = VaultStore::open_rw(&vp)?;
    let root_path = wctx.as_ref().map(|c| c.root_path.as_str()).unwrap_or("");
    let raw_branch = wctx.as_ref().map(|c| c.branch.as_str()).unwrap_or("*");
    let def_branch = wctx
        .as_ref()
        .map(|c| c.default_branch.as_str())
        .unwrap_or("main");
    let norm_sb = normalize_scope_branch(
        resolved_scope,
        req.scope_branch.as_deref(),
        raw_branch,
        def_branch,
    );
    req.scope = resolved_scope;
    req.scope_branch = Some(norm_sb);
    req.pinned = true;
    let out = op_record(&vault, &pid, root_path, def_branch, &req, cfg)?;
    Ok(serde_json::to_value(out)?)
}

/// Review, approve, or reject pending pin proposals from verified human CLI.
pub fn cmd_review_pins(
    layout: &DataLayout,
    workspace_path: Option<&str>,
    project_id: Option<&str>,
    scope: Scope,
    approve_id: Option<&str>,
    reject_id: Option<&str>,
) -> AppResult<serde_json::Value> {
    if let Some(aid) = approve_id {
        return cmd_set_pin(layout, workspace_path, project_id, scope, aid, true);
    }
    if let Some(rid) = reject_id {
        let _guard = HumanPinGuard::acquire_verified_human()?;
        let (_, _, vp, _) = resolve_target(layout, workspace_path, project_id, scope, false)?;
        let vault = VaultStore::open_rw(&vp)?;
        vault
            .conn()
            .execute(
                "UPDATE memory_state SET pin_proposed_at = 0, pin_proposal_reason = '' WHERE memory_id = ?1",
                [rid],
            )
            .map_err(|e| map_sqlite_err("reject_pin", e))?;
        return Ok(serde_json::json!({ "memory_id": rid, "proposal_rejected": true }));
    }

    let collect_proposals = |vp: &Path, pid: &str| -> AppResult<Vec<serde_json::Value>> {
        let Some(v) = VaultStore::open_ro(vp)? else {
            return Ok(Vec::new());
        };
        let active = v.list_memories_by_status(Some(pid), MemoryStatus::Active, 2000)?;
        let mut items = Vec::new();
        for m in active {
            if m.state.pin_proposed_at > 0 {
                items.push(serde_json::json!({
                    "id": m.memory.id,
                    "scope": m.memory.scope.as_str(),
                    "project_id": m.memory.project_id,
                    "kind": m.memory.kind.as_str(),
                    "title": m.memory.title,
                    "summary": m.memory.summary,
                    "pin_proposed_at": m.state.pin_proposed_at,
                    "pin_proposal_reason": m.state.pin_proposal_reason,
                }));
            }
        }
        items.sort_by(|a, b| {
            b["pin_proposed_at"]
                .as_i64()
                .unwrap_or(0)
                .cmp(&a["pin_proposed_at"].as_i64().unwrap_or(0))
        });
        Ok(items)
    };

    let mut proposals = Vec::new();
    if scope == Scope::Global {
        proposals.extend(collect_proposals(
            &layout.global_vault_db(),
            GLOBAL_PROJECT_ID,
        )?);
    } else if workspace_path.is_some() || project_id.is_some() {
        let (_, _, vp, pid) = resolve_target(layout, workspace_path, project_id, scope, false)?;
        proposals.extend(collect_proposals(&vp, &pid)?);
    } else {
        if let Some(rt) = RuntimeStore::open_ro(&layout.runtime_db())? {
            for p in rt.list_projects()? {
                let vp = layout.vaults_dir().join(&p.vault_file);
                proposals.extend(collect_proposals(&vp, &p.project_id)?);
            }
        }
        proposals.extend(collect_proposals(
            &layout.global_vault_db(),
            GLOBAL_PROJECT_ID,
        )?);
    }

    Ok(serde_json::json!({
        "scope": scope.as_str(),
        "count": proposals.len(),
        "proposals": proposals,
    }))
}
