pub mod hit_buffer;
pub mod pool;
pub mod resources;
pub mod schema;
pub mod tools_read;
pub mod tools_write;

pub use ag_mem_engine::CancelToken;
pub use hit_buffer::{HitBuffer, HIT_BUFFER_FLUSH_DIRTY_LIMIT, HIT_BUFFER_FLUSH_IDLE_SEC};
pub use pool::{PooledVault, ScopeLockTable, VaultRoPool, MAX_RO_VAULT_POOL};
pub use resources::handle_resource_read;
pub use schema::{resource_definitions, tool_definitions, SERVER_INSTRUCTIONS, SUPPORTED_PROTOCOLS};

use ag_mem_engine::{evaluate_project_ownership, resolve_target, OwnershipSignal, OwnershipVerdict};
use ag_mem_store::{ConfigStore, RuntimeStore, TelemetryWriter, VaultStore, WorkspaceContext, WorkspacePolicy};
use ag_mem_text::SynonymsStore;
use ag_mem_types::{AppError, AppResult, DataLayout, ErrorCode, Scope};
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Debug, Clone, Default)]
pub struct DispatchTelemetryMeta {
    pub project_id: String,
    pub slug: String,
    pub conv_hash: String,
    pub hit_count: usize,
    pub trace_id: Option<String>,
    pub outcome: String,
    // Structured gc_ops observability fields (never contain raw secret tokens)
    pub sub_action: Option<String>,
    pub lease_id: Option<String>,
    pub dispatch_run_id: Option<String>,
    pub batch_index: Option<i64>,
    pub final_batch: Option<bool>,
    pub has_more_batches: Option<bool>,
    pub stop_reason: Option<String>,
    pub settle_outcome: Option<String>,
    pub written_count: Option<usize>,
    pub verified_count: Option<usize>,
    pub rejected_count: Option<usize>,
    pub verification_rejected_count: Option<usize>,
    pub warnings_count: Option<usize>,
    pub rel_path: Option<String>,
    pub start_line: Option<usize>,
    pub end_line: Option<usize>,
}

impl DispatchTelemetryMeta {
    pub fn to_details_json(&self) -> Value {
        let mut map = serde_json::Map::new();
        map.insert("hit_count".to_string(), json!(self.hit_count));
        map.insert("trace_id".to_string(), json!(self.trace_id));
        if let Some(ref v) = self.sub_action {
            map.insert("sub_action".to_string(), json!(v));
        }
        if let Some(ref v) = self.lease_id {
            map.insert("lease_id".to_string(), json!(v));
        }
        if let Some(ref v) = self.dispatch_run_id {
            map.insert("dispatch_run_id".to_string(), json!(v));
        }
        if let Some(v) = self.batch_index {
            map.insert("batch_index".to_string(), json!(v));
        }
        if let Some(v) = self.final_batch {
            map.insert("final_batch".to_string(), json!(v));
        }
        if let Some(v) = self.has_more_batches {
            map.insert("has_more_batches".to_string(), json!(v));
        }
        if let Some(ref v) = self.stop_reason {
            map.insert("stop_reason".to_string(), json!(v));
        }
        if let Some(ref v) = self.settle_outcome {
            map.insert("settle_outcome".to_string(), json!(v));
        }
        if let Some(v) = self.written_count {
            map.insert("written_count".to_string(), json!(v));
        }
        if let Some(v) = self.verified_count {
            map.insert("verified_count".to_string(), json!(v));
        }
        if let Some(v) = self.rejected_count {
            map.insert("rejected_count".to_string(), json!(v));
        }
        if let Some(v) = self.verification_rejected_count {
            map.insert("verification_rejected_count".to_string(), json!(v));
        }
        if let Some(v) = self.warnings_count {
            map.insert("warnings_count".to_string(), json!(v));
        }
        if let Some(ref v) = self.rel_path {
            map.insert("rel_path".to_string(), json!(v));
        }
        if let Some(v) = self.start_line {
            map.insert("start_line".to_string(), json!(v));
        }
        if let Some(v) = self.end_line {
            map.insert("end_line".to_string(), json!(v));
        }
        Value::Object(map)
    }
}

#[derive(Debug)]
pub struct DispatchOutcome {
    pub result: AppResult<Value>,
    pub meta: DispatchTelemetryMeta,
}

pub struct McpContext {
    pub layout: DataLayout,
    pub config_store: ConfigStore,
    pub synonyms: SynonymsStore,
    pub policy: WorkspacePolicy,
    pub default_workspace: Option<String>,
    pub ro_pool: VaultRoPool,
    pub hit_buffer: HitBuffer,
    pub scope_locks: ScopeLockTable,
    pub telemetry: TelemetryWriter,
}

impl McpContext {
    pub fn new(layout: DataLayout, allowed_workspaces: Vec<PathBuf>) -> Self {
        Self::with_policy(layout, WorkspacePolicy::from_paths(allowed_workspaces))
    }

    pub fn with_policy(layout: DataLayout, policy: WorkspacePolicy) -> Self {
        Self::with_policy_and_default(layout, policy, None)
    }

    pub fn with_policy_and_default(
        layout: DataLayout,
        policy: WorkspacePolicy,
        default_workspace: Option<String>,
    ) -> Self {
        let synonyms = SynonymsStore::new(layout.synonyms_path());
        let scope_locks = ScopeLockTable::new();
        let hit_buffer = HitBuffer::new(scope_locks.clone());
        let config_store = ConfigStore::new(layout.clone());
        let cfg = config_store.load();
        let telemetry = TelemetryWriter::new(layout.telemetry_db(), &cfg.telemetry, &cfg.retention);
        Self {
            layout,
            config_store,
            synonyms,
            policy,
            default_workspace,
            ro_pool: VaultRoPool::new(),
            hit_buffer,
            scope_locks,
            telemetry,
        }
    }

    /// Resolve effective workspace path: explicit arg > `project_id` / `scope='global'` > opt-in `default_workspace`.
    /// Returns `(workspace_path, used_default_workspace)`.
    pub(super) fn effective_workspace<'a>(&'a self, args: &'a Value) -> (Option<&'a str>, bool) {
        let explicit_ws = args
            .get("workspace_path")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty());
        let explicit_pid = args
            .get("project_id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty());
        let is_global = args
            .get("scope")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("global"));
        if explicit_ws.is_some() || explicit_pid.is_some() || is_global {
            (explicit_ws, false)
        } else if let Some(ref def) = self.default_workspace {
            (Some(def.as_str()), true)
        } else {
            (None, false)
        }
    }
}

pub fn is_write_tool(tool_name: &str) -> bool {
    matches!(tool_name, "record" | "mutate" | "gc_ops")
}

pub(super) fn check_project_allowed(ctx: &McpContext, root_path: Option<&str>) -> AppResult<()> {
    if let Some(rp) = root_path {
        if !rp.is_empty() {
            ctx.policy.check_path(rp)?;
        }
    }
    Ok(())
}

pub(super) fn json_str_vec(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn find_vault_for_lease(
    ctx: &McpContext,
    ws: Option<&str>,
    pid_arg: Option<&str>,
    lease_id: &str,
) -> AppResult<(PathBuf, Option<ag_mem_types::ProjectRecord>)> {
    if ws.is_some() || pid_arg.is_some() {
        let (_, wctx, vp, pid) = resolve_target(&ctx.layout, ws, pid_arg, Scope::Project, false)?;
        check_project_allowed(ctx, wctx.as_ref().map(|c| c.root_path.as_str()))?;
        let proj = RuntimeStore::open_ro(&ctx.layout.runtime_db())?
            .and_then(|r| r.get_project_by_id(&pid).ok().flatten())
            .or_else(|| {
                wctx.as_ref().map(|c| ag_mem_types::ProjectRecord {
                    project_id: c.project_id.clone(),
                    slug: c.slug.clone(),
                    root_path: c.root_path.clone(),
                    remote_hash: c.remote_hash.clone(),
                    canonical_remote_hash: c.canonical_remote_hash.clone(),
                    default_branch: c.default_branch.clone(),
                    vault_file: c.vault_file.clone(),
                    pending_wal_count: 0,
                    oldest_pending_ts: 0,
                    last_seen_at: 0,
                    created_at: 0,
                })
            });
        return Ok((vp, proj));
    }
    if let Some(rt) = RuntimeStore::open_ro(&ctx.layout.runtime_db())? {
        for p in rt.list_projects()? {
            if !ctx.policy.allows_path(&p.root_path) {
                continue;
            }
            let vp = ctx.layout.vaults_dir().join(&p.vault_file);
            if let Some(v) = VaultStore::open_ro(&vp)? {
                let exists: Option<String> = v
                    .conn()
                    .query_row(
                        "SELECT lease_id FROM gc_leases WHERE lease_id = ?1",
                        [lease_id],
                        |r| r.get(0),
                    )
                    .ok();
                if exists.is_some() {
                    return Ok((vp, Some(p)));
                }
            }
        }
    }
    let gvp = ctx.layout.global_vault_db();
    if gvp.exists() {
        if let Some(gv) = VaultStore::open_ro(&gvp)? {
            let exists: Option<String> = gv
                .conn()
                .query_row(
                    "SELECT lease_id FROM gc_leases WHERE lease_id = ?1",
                    [lease_id],
                    |r| r.get(0),
                )
                .ok();
            if exists.is_some() {
                return Ok((gvp, None));
            }
        }
    }
    Err(AppError::coded(
        ErrorCode::InvalidLease,
        format!("lease_id not found in any allowed vault: {lease_id}"),
    ))
}

pub(super) struct RecordTargetPlan {
    pub scope: Scope,
    pub wctx: Option<WorkspaceContext>,
    pub vault_path: PathBuf,
    pub project_id: String,
    pub redirected_from_project_id: Option<String>,
    pub redirected_from_slug: Option<String>,
    pub used_default_workspace: bool,
}

/// Shared Pre-Lock target resolver used by BOTH `write_scope_keys` and `tool_record`
/// so `ScopeLockTable` always locks the exact vault written to (including S1/S2 auto-redirect).
pub(super) fn resolve_record_write_target(
    ctx: &McpContext,
    args: &Value,
    create_project_if_missing: bool,
) -> AppResult<RecordTargetPlan> {
    use std::str::FromStr;
    let scope = Scope::from_str(
        args.get("scope")
            .and_then(Value::as_str)
            .unwrap_or("project"),
    )
    .map_err(AppError::invalid)?;
    let (ws, used_default) = ctx.effective_workspace(args);
    let pid_arg = args
        .get("project_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());
    let (resolved_scope, wctx, vp, pid) =
        resolve_target(&ctx.layout, ws, pid_arg, scope, create_project_if_missing)?;
    check_project_allowed(ctx, wctx.as_ref().map(|c| c.root_path.as_str()))?;

    if resolved_scope == Scope::Project {
        if let Some(ref target_ctx) = wctx {
            let raw_paths = json_str_vec(args.get("paths"));
            if !raw_paths.is_empty() {
                let symbols = json_str_vec(args.get("symbols"));
                let rt_ro = RuntimeStore::open_ro(&ctx.layout.runtime_db()).ok().flatten();
                let verdict = evaluate_project_ownership(
                    &raw_paths,
                    &symbols,
                    "",
                    target_ctx,
                    rt_ro.as_ref(),
                    &ctx.policy,
                );
                let has_supersede = args
                    .get("supersedes_id")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty())
                    || args
                        .get("target_id")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty());
                let pinned = args.get("pinned").and_then(Value::as_bool).unwrap_or(false);
                // NEVER silently auto-redirect when relying on default_workspace; fail closed instead.
                let can_auto_redirect =
                    ws.is_some() && !used_default && pid_arg.is_none() && !has_supersede && !pinned;

                match verdict {
                    OwnershipVerdict::MatchTarget => {}
                    OwnershipVerdict::UniqueForeign {
                        target,
                        signal,
                        reason,
                    } if signal != OwnershipSignal::S3TextHeuristic => {
                        if can_auto_redirect && ctx.policy.allows_path(&target.root_path) {
                            let (_, new_wctx, new_vp, new_pid) = resolve_target(
                                &ctx.layout,
                                Some(&target.root_path),
                                None,
                                Scope::Project,
                                create_project_if_missing,
                            )?;
                            check_project_allowed(
                                ctx,
                                new_wctx.as_ref().map(|c| c.root_path.as_str()),
                            )?;
                            return Ok(RecordTargetPlan {
                                scope: Scope::Project,
                                wctx: new_wctx,
                                vault_path: new_vp,
                                project_id: new_pid,
                                redirected_from_project_id: Some(pid),
                                redirected_from_slug: Some(target_ctx.slug.clone()),
                                used_default_workspace: false,
                            });
                        }
                        return Err(AppError::coded(
                            ErrorCode::CrossProjectMismatch,
                            format!(
                                "paths belong to project '{}' ({}): {reason}",
                                target.slug, target.project_id
                            ),
                        ));
                    }
                    OwnershipVerdict::AmbiguousForeign {
                        candidates,
                        signal,
                        reason,
                    } if signal != OwnershipSignal::S3TextHeuristic => {
                        let ids: Vec<String> = candidates
                            .iter()
                            .map(|c| format!("{}({})", c.slug, c.project_id))
                            .collect();
                        return Err(AppError::coded(
                            ErrorCode::CrossProjectMismatch,
                            format!(
                                "paths match multiple projects [{}]: {reason}",
                                ids.join(", ")
                            ),
                        ));
                    }
                    OwnershipVerdict::BlockedForeign {
                        blocked_paths,
                        reason,
                    } => {
                        return Err(AppError::coded(
                            ErrorCode::CrossProjectMismatch,
                            format!(
                                "paths blocked by WorkspacePolicy [{}]: {reason}",
                                blocked_paths.join(", ")
                            ),
                        ));
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(RecordTargetPlan {
        scope: resolved_scope,
        wctx,
        vault_path: vp,
        project_id: pid,
        redirected_from_project_id: None,
        redirected_from_slug: None,
        used_default_workspace: used_default,
    })
}

fn resolve_single_vault_lock_key(
    ctx: &McpContext,
    ws: Option<&str>,
    pid_arg: Option<&str>,
    scope: Scope,
) -> Option<String> {
    if scope == Scope::Global {
        return Some("__global__".to_string());
    }
    if ws.is_some_and(|s| !s.trim().is_empty()) || pid_arg.is_some_and(|s| !s.trim().is_empty()) {
        if let Ok((_, _, vp, _)) = resolve_target(&ctx.layout, ws, pid_arg, scope, false) {
            if let Some(k) = ScopeLockTable::canonical_vault_key(&vp) {
                return Some(k);
            }
        }
        if let Some(p) = pid_arg.filter(|s| !s.trim().is_empty()) {
            if p.trim() == ag_mem_types::GLOBAL_PROJECT_ID {
                return Some("__global__".to_string());
            }
            return Some(format!("proj:{}", p.trim()));
        }
        if let Some(w) = ws.filter(|s| !s.trim().is_empty()) {
            return Some(format!("ws:{}", w.trim()));
        }
    }
    None
}

pub fn write_scope_keys(ctx: &McpContext, tool_name: &str, args: &Value) -> Vec<String> {
    if tool_name == "record" {
        if let Ok(plan) = resolve_record_write_target(ctx, args, false) {
            if plan.scope == Scope::Global {
                return vec!["__global__".to_string()];
            }
            if let Some(k) = ScopeLockTable::canonical_vault_key(&plan.vault_path) {
                return vec![k];
            }
        }
    }
    if tool_name == "mutate"
        && args.get("action").and_then(Value::as_str) == Some("transfer")
    {
        let src_scope = if args
            .get("scope")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("global"))
        {
            Scope::Global
        } else {
            Scope::Project
        };
        let (ws, _) = ctx.effective_workspace(args);
        let pid_arg = args.get("project_id").and_then(Value::as_str);
        let dst_ws = args.get("target_workspace_path").and_then(Value::as_str);
        let dst_pid = args.get("target_project_id").and_then(Value::as_str);
        let mut keys = Vec::new();
        if let Some(k) = resolve_single_vault_lock_key(ctx, ws, pid_arg, src_scope) {
            keys.push(k);
        }
        if let Some(k) = resolve_single_vault_lock_key(ctx, dst_ws, dst_pid, Scope::Project) {
            if !keys.contains(&k) {
                keys.push(k);
            }
        }
        if !keys.is_empty() {
            keys.sort();
            return keys;
        }
    }
    if let Some(s) = args.get("scope").and_then(Value::as_str) {
        if s.eq_ignore_ascii_case("global") {
            return vec!["__global__".to_string()];
        }
    }
    let use_default_for_lock = tool_name == "mutate"
        || (tool_name == "gc_ops"
            && args.get("action").and_then(Value::as_str) == Some("tier0_sweep"));
    let ws = if use_default_for_lock {
        ctx.effective_workspace(args).0
    } else {
        args.get("workspace_path").and_then(Value::as_str)
    };
    let pid_arg = args.get("project_id").and_then(Value::as_str);
    if let Some(k) = resolve_single_vault_lock_key(ctx, ws, pid_arg, Scope::Project) {
        return vec![k];
    }
    if tool_name == "gc_ops" {
        if let Some(lid) = args
            .get("lease_id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            if let Ok((vp, _)) = find_vault_for_lease(ctx, None, None, lid) {
                if let Some(k) = ScopeLockTable::canonical_vault_key(&vp) {
                    return vec![k];
                }
            }
            return vec![format!("lease:{}", lid.trim())];
        }
        return vec!["__gc_autopick__".to_string()];
    }
    vec!["__default__".to_string()]
}

fn non_empty_str(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

const META_CONV_KEY_PRIORITY: &[&str] = &[
    "conversationId",
    "conversation_id",
    "sessionId",
    "session_id",
    "trajectoryId",
    "trajectory_id",
];

fn extract_conv_id_from_meta_obj(meta: &Value) -> Option<&str> {
    let map = meta.as_object()?;
    // 1. Direct canonical keys in strict priority order.
    for &key in META_CONV_KEY_PRIORITY {
        if let Some(id) = non_empty_str(map.get(key)) {
            return Some(id);
        }
    }
    // 2. MCP spec reverse-DNS / slash-namespaced `_meta` keys (e.g. `antigravity.dev/conversationId`,
    //    `google.com/conversation_id`), honoring suffix priority deterministically.
    for &suffix in META_CONV_KEY_PRIORITY {
        let mut best: Option<(&str, &str)> = None;
        for (k, v) in map {
            if let Some((_, tail)) = k.rsplit_once('/') {
                if tail == suffix {
                    if let Some(id) = non_empty_str(Some(v)) {
                        let is_better = match best {
                            None => true,
                            Some((bk, _)) => k.as_str() < bk,
                        };
                        if is_better {
                            best = Some((k.as_str(), id));
                        }
                    }
                }
            }
        }
        if let Some((_, id)) = best {
            return Some(id);
        }
    }
    // 3. Nested host metadata object (e.g. `_meta.antigravity.conversationId`).
    if let Some(ag) = map.get("antigravity") {
        for &key in META_CONV_KEY_PRIORITY {
            if let Some(id) = non_empty_str(ag.get(key)) {
                return Some(id);
            }
        }
    }
    None
}

/// Extract the calling conversation ID from MCP request metadata without polluting tool `args`.
///
/// Precedence:
/// 1. Explicit tool arguments (`args.conversation_id` / `args.conversationId`)
/// 2. MCP protocol-level `params._meta` (or top-level `params` conversation fields)
/// 3. Legacy `args._meta` fallback
/// 4. Process env (`AG_MEMORY_CONV_ID` -> `ANTIGRAVITY_CONVERSATION_ID` -> `CONVERSATION_ID`)
pub fn extract_request_conv_id(request_params: Option<&Value>, args: &Value) -> Option<String> {
    if let Some(id) = non_empty_str(args.get("conversation_id"))
        .or_else(|| non_empty_str(args.get("conversationId")))
    {
        return Some(id.to_string());
    }
    if let Some(params) = request_params {
        if let Some(meta) = params.get("_meta") {
            if let Some(id) = extract_conv_id_from_meta_obj(meta) {
                return Some(id.to_string());
            }
        }
        if let Some(id) = extract_conv_id_from_meta_obj(params) {
            return Some(id.to_string());
        }
    }
    if let Some(arg_meta) = args.get("_meta") {
        if let Some(id) = extract_conv_id_from_meta_obj(arg_meta) {
            return Some(id.to_string());
        }
    }
    [
        "AG_MEMORY_CONV_ID",
        "ANTIGRAVITY_CONVERSATION_ID",
        "CONVERSATION_ID",
    ]
    .into_iter()
    .find_map(|var| {
        std::env::var(var)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    })
}

/// Compute `conv_hash` from an MCP JSON-RPC `params` object (e.g. `resources/read`).
pub fn extract_conv_hash_from_params(params: &Value) -> String {
    extract_request_conv_id(Some(params), &Value::Null)
        .as_deref()
        .map(ag_mem_types::conv_hash)
        .unwrap_or_default()
}

pub fn dispatch_tool(
    ctx: &McpContext,
    tool_name: &str,
    args: &Value,
    cancel: &CancelToken,
) -> AppResult<Value> {
    dispatch_tool_with_meta(ctx, tool_name, args, cancel).result
}

pub fn dispatch_tool_with_meta(
    ctx: &McpContext,
    tool_name: &str,
    args: &Value,
    cancel: &CancelToken,
) -> DispatchOutcome {
    dispatch_tool_with_request_params(ctx, tool_name, args, None, cancel)
}

pub fn dispatch_tool_with_request_params(
    ctx: &McpContext,
    tool_name: &str,
    args: &Value,
    request_params: Option<&Value>,
    cancel: &CancelToken,
) -> DispatchOutcome {
    // Populate correlation metadata at entry BEFORE policy/config guards so EVERY error
    // preserves `sub_action`, `project_id`, `lease_id`, `dispatch_run_id`, and `final_batch`.
    let raw_conv_id = extract_request_conv_id(request_params, args);
    let conv_h = raw_conv_id
        .as_deref()
        .map(ag_mem_types::conv_hash)
        .unwrap_or_default();
    let mut meta = DispatchTelemetryMeta {
        project_id: args
            .get("project_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        conv_hash: conv_h,
        outcome: "ok".to_string(),
        sub_action: args
            .get("action")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string),
        lease_id: args
            .get("lease_id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string),
        dispatch_run_id: args
            .get("dispatch_run_id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string),
        final_batch: args.get("final_batch").and_then(Value::as_bool),
        rel_path: args
            .get("rel_path")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string),
        start_line: args
            .get("start_line")
            .and_then(Value::as_u64)
            .map(|n| n as usize),
        ..DispatchTelemetryMeta::default()
    };

    if cancel.is_cancelled() {
        return DispatchOutcome {
            result: Err(AppError::coded(ErrorCode::Cancelled, "request cancelled")),
            meta,
        };
    }

    if let Some(ws) = args.get("workspace_path").and_then(Value::as_str) {
        if !ws.trim().is_empty() {
            if let Err(err) = ctx.policy.check_path(ws) {
                return DispatchOutcome {
                    result: Err(err),
                    meta,
                };
            }
        }
    }

    let res = match tool_name {
        "search" => {
            let cfg = ctx.config_store.load();
            tools_read::tool_search(ctx, args, &cfg, cancel, &mut meta)
        }
        "get" => tools_read::tool_get(ctx, args, cancel, &mut meta),
        "inspect" => {
            let cfg = ctx.config_store.load();
            tools_read::tool_inspect(ctx, args, &cfg, cancel, &mut meta)
        }
        "record" => match ctx.layout.load_config_strict() {
            Ok(cfg) => tools_write::tool_record(ctx, args, &cfg, &mut meta),
            Err(e) => Err(e),
        },
        "mutate" => match ctx.layout.load_config_strict() {
            Ok(cfg) => tools_write::tool_mutate(ctx, args, &cfg, &mut meta),
            Err(e) => Err(e),
        },
        "gc_ops" => match ctx.layout.load_config_strict() {
            Ok(cfg) => tools_write::tool_gc_ops(ctx, args, &cfg, &mut meta),
            Err(e) => Err(e),
        },
        other => Err(AppError::invalid(format!("unknown tool: {other}"))),
    };
    cancel.detach_all();
    let result = res.map(|mut val| {
        if let Some(obj) = val.as_object_mut() {
            obj.entry("trust".to_string())
                .or_insert_with(|| json!("data-only"));
        }
        val
    });
    DispatchOutcome { result, meta }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_request_conv_id_supports_protocol_meta_namespaces_and_precedence() {
        // 1. Standard MCP reverse-DNS / slash-namespaced `_meta` key
        let params_ns = json!({
            "name": "search",
            "arguments": { "query": "x" },
            "_meta": {
                "progressToken": "tok-1",
                "antigravity.dev/conversationId": "conv-ns-1",
                "google.com/sessionId": "sess-fallback"
            }
        });
        assert_eq!(
            extract_request_conv_id(Some(&params_ns), &params_ns["arguments"]).as_deref(),
            Some("conv-ns-1")
        );

        // 2. Explicit args.conversation_id takes precedence over params._meta
        let args_explicit = json!({ "conversation_id": "conv-explicit" });
        assert_eq!(
            extract_request_conv_id(Some(&params_ns), &args_explicit).as_deref(),
            Some("conv-explicit")
        );

        // 3. Direct `_meta.conversationId` wins over namespaced `_meta`
        let params_direct = json!({
            "_meta": {
                "conversationId": "conv-direct",
                "antigravity.dev/conversationId": "conv-ns-2"
            }
        });
        assert_eq!(
            extract_request_conv_id(Some(&params_direct), &json!({})).as_deref(),
            Some("conv-direct")
        );

        // 4. Nested `_meta.antigravity.conversation_id`
        let params_nested = json!({
            "_meta": {
                "antigravity": { "conversation_id": "conv-nested" }
            }
        });
        assert_eq!(
            extract_request_conv_id(Some(&params_nested), &json!({})).as_deref(),
            Some("conv-nested")
        );
    }
}
