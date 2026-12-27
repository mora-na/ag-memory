use super::{CancelToken, McpContext};
use ag_mem_engine::{op_inspect_filtered, render_index_map};
use ag_mem_store::{OpenProfile, RuntimeStore};
use ag_mem_types::{now_ts, AppError, AppResult, ErrorCode, Scope, GLOBAL_PROJECT_ID};
use serde_json::{json, Value};

pub fn handle_resource_read(ctx: &McpContext, uri: &str, cancel: &CancelToken) -> AppResult<Value> {
    let res = handle_resource_read_inner(ctx, uri, cancel);
    cancel.detach_all();
    res
}

fn handle_resource_read_inner(
    ctx: &McpContext,
    uri: &str,
    cancel: &CancelToken,
) -> AppResult<Value> {
    cancel.check_cancelled()?;
    if uri == "memory://projects" {
        let projects = if let Some(rt) =
            RuntimeStore::open_with_profile_ro(&ctx.layout.runtime_db(), OpenProfile::McpRo)?
        {
            cancel.attach_handle(rt.get_interrupt_handle())?;
            let mut list = rt.list_projects()?;
            if !ctx.policy.is_unrestricted() {
                list.retain(|p| ctx.policy.allows_path(&p.root_path));
            }
            list
        } else {
            Vec::new()
        };
        let text = serde_json::to_string_pretty(&json!({
            "trust": "data-only",
            "projects": projects,
        }))?;
        return Ok(json!({
            "contents": [{ "uri": uri, "mimeType": "application/json", "text": text }]
        }));
    }

    if let Some(rest) = uri.strip_prefix("memory://project/") {
        if let Some((pid, leaf)) = rest.split_once('/') {
            if pid == GLOBAL_PROJECT_ID {
                return match leaf {
                    "index" => {
                        let cfg = ctx.config_store.load();
                        let gv = ctx.ro_pool.checkout(&ctx.layout.global_vault_db())?;
                        let rendered = render_index_map(
                            None,
                            None,
                            "global",
                            gv.as_deref(),
                            &cfg,
                            now_ts(),
                        )?;
                        Ok(json!({
                            "contents": [{ "uri": uri, "mimeType": "text/plain", "text": rendered.xml }]
                        }))
                    }
                    "diagnose" => {
                        let cfg = ctx.config_store.load();
                        let diag = op_inspect_filtered(
                            &ctx.layout,
                            &cfg,
                            "diagnose",
                            None,
                            Some(GLOBAL_PROJECT_ID),
                            Some(Scope::Global),
                            &ctx.policy,
                            Some(&ctx.synonyms),
                            false,
                            14,
                            None,
                            None,
                            50,
                            Some(cancel),
                        )?;
                        let text = serde_json::to_string_pretty(&diag)?;
                        Ok(json!({
                            "contents": [{ "uri": uri, "mimeType": "application/json", "text": text }]
                        }))
                    }
                    _ => Err(AppError::coded(
                        ErrorCode::ConflictNotFound,
                        format!("resource not found: {uri}"),
                    )),
                };
            }

            let rt = RuntimeStore::open_with_profile_ro(
                &ctx.layout.runtime_db(),
                OpenProfile::McpRo,
            )?
            .ok_or_else(|| {
                AppError::coded(ErrorCode::ConflictNotFound, "runtime.db not initialized")
            })?;
            cancel.attach_handle(rt.get_interrupt_handle())?;
            let proj = rt.get_project_by_id(pid)?.ok_or_else(|| {
                AppError::coded(
                    ErrorCode::ConflictNotFound,
                    format!("resource not found: unknown project_id {pid}"),
                )
            })?;
            ctx.policy.check_path(&proj.root_path)?;

            return match leaf {
                "index" => {
                    let cfg = ctx.config_store.load();
                    let vp = ctx.layout.vaults_dir().join(&proj.vault_file);
                    let pv = ctx.ro_pool.checkout(&vp)?;
                    let gv = ctx.ro_pool.checkout(&ctx.layout.global_vault_db())?;
                    let rendered = render_index_map(
                        pv.as_deref(),
                        Some(pid),
                        &proj.slug,
                        gv.as_deref(),
                        &cfg,
                        now_ts(),
                    )?;
                    Ok(json!({
                        "contents": [{ "uri": uri, "mimeType": "text/plain", "text": rendered.xml }]
                    }))
                }
                "diagnose" => {
                    let cfg = ctx.config_store.load();
                    let diag = op_inspect_filtered(
                        &ctx.layout,
                        &cfg,
                        "diagnose",
                        None,
                        Some(pid),
                        None,
                        &ctx.policy,
                        Some(&ctx.synonyms),
                        false,
                        14,
                        None,
                        None,
                        50,
                        Some(cancel),
                    )?;
                    let text = serde_json::to_string_pretty(&diag)?;
                    Ok(json!({
                        "contents": [{ "uri": uri, "mimeType": "application/json", "text": text }]
                    }))
                }
                _ => Err(AppError::coded(
                    ErrorCode::ConflictNotFound,
                    format!("resource not found: {uri}"),
                )),
            };
        }
    }

    Err(AppError::coded(
        ErrorCode::ConflictNotFound,
        format!("resource not found: {uri}"),
    ))
}
