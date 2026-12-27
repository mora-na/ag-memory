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

use ag_mem_engine::resolve_target;
use ag_mem_store::{ConfigStore, RuntimeStore, TelemetryWriter, VaultStore, WorkspacePolicy};
use ag_mem_text::SynonymsStore;
use ag_mem_types::{AppError, AppResult, DataLayout, ErrorCode, Scope};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const RECENT_SEARCH_TTL_SEC: i64 = 120;
const RECENT_SEARCH_CAP: usize = 32;

#[derive(Debug, Clone, Default)]
pub struct DispatchTelemetryMeta {
    pub project_id: String,
    pub slug: String,
    pub hit_count: usize,
    pub trace_id: Option<String>,
    pub outcome: String,
}

#[derive(Debug, Clone)]
pub struct DispatchResult {
    pub payload: Value,
    pub meta: DispatchTelemetryMeta,
}

/// Bounded 120s TTL ring caching recent MCP `search` hit IDs per `project_id`
/// for Two-Tier `rescue_search` causal attribution without requiring `conversation_id`.
type RecentSearchMap = HashMap<String, VecDeque<(i64, Vec<String>)>>;

#[derive(Clone, Default)]
pub struct RecentMcpSearchCache {
    inner: Arc<Mutex<RecentSearchMap>>,
}

impl RecentMcpSearchCache {
    pub fn record(&self, project_id: &str, ts: i64, ids: Vec<String>) {
        if project_id.is_empty() || ids.is_empty() {
            return;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let ring = g.entry(project_id.to_string()).or_default();
        while ring.front().is_some_and(|(t, _)| ts - *t > RECENT_SEARCH_TTL_SEC) {
            ring.pop_front();
        }
        if ring.len() >= RECENT_SEARCH_CAP {
            ring.pop_front();
        }
        ring.push_back((ts, ids));
    }

    pub fn contains_recent(&self, project_id: &str, memory_id: &str, now: i64) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ring) = g.get_mut(project_id) else {
            return false;
        };
        while ring.front().is_some_and(|(t, _)| now - *t > RECENT_SEARCH_TTL_SEC) {
            ring.pop_front();
        }
        ring.iter().any(|(_, ids)| ids.iter().any(|id| id == memory_id))
    }
}

pub struct McpContext {
    pub layout: DataLayout,
    pub config_store: ConfigStore,
    pub synonyms: SynonymsStore,
    pub policy: WorkspacePolicy,
    pub ro_pool: VaultRoPool,
    pub hit_buffer: HitBuffer,
    pub recent_searches: RecentMcpSearchCache,
    pub scope_locks: ScopeLockTable,
    pub telemetry: TelemetryWriter,
}

impl McpContext {
    pub fn new(layout: DataLayout, allowed_workspaces: Vec<PathBuf>) -> Self {
        Self::with_policy(layout, WorkspacePolicy::from_paths(allowed_workspaces))
    }

    pub fn with_policy(layout: DataLayout, policy: WorkspacePolicy) -> Self {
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
            ro_pool: VaultRoPool::new(),
            hit_buffer,
            recent_searches: RecentMcpSearchCache::default(),
            scope_locks,
            telemetry,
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
            .and_then(|r| r.get_project_by_id(&pid).ok().flatten());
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
    Err(AppError::coded(
        ErrorCode::InvalidLease,
        format!("lease_id not found in any allowed vault: {lease_id}"),
    ))
}

/// Resolve canonical per-vault scope key so `workspace_path` and `project_id` share one lock.
pub fn write_scope_key(ctx: &McpContext, tool_name: &str, args: &Value) -> String {
    if let Some(s) = args.get("scope").and_then(Value::as_str) {
        if s.eq_ignore_ascii_case("global") {
            return "__global__".to_string();
        }
    }
    let ws = args.get("workspace_path").and_then(Value::as_str);
    let pid_arg = args.get("project_id").and_then(Value::as_str);
    if ws.is_some_and(|s| !s.trim().is_empty()) || pid_arg.is_some_and(|s| !s.trim().is_empty()) {
        if let Ok((_, _, vp, _)) = resolve_target(&ctx.layout, ws, pid_arg, Scope::Project, false) {
            if let Some(fname) = vp.file_name().and_then(|n| n.to_str()) {
                return fname.to_string();
            }
        }
        if let Some(p) = pid_arg.filter(|s| !s.trim().is_empty()) {
            return format!("proj:{}", p.trim());
        }
        if let Some(w) = ws.filter(|s| !s.trim().is_empty()) {
            return format!("ws:{}", w.trim());
        }
    }
    if tool_name == "gc_ops" {
        if let Some(lid) = args
            .get("lease_id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            if let Ok((vp, _)) = find_vault_for_lease(ctx, None, None, lid) {
                if let Some(fname) = vp.file_name().and_then(|n| n.to_str()) {
                    return fname.to_string();
                }
            }
            return format!("lease:{}", lid.trim());
        }
        return "__gc_autopick__".to_string();
    }
    "__default__".to_string()
}

pub fn dispatch_tool(
    ctx: &McpContext,
    tool_name: &str,
    args: &Value,
    cancel: &CancelToken,
) -> AppResult<Value> {
    dispatch_tool_with_meta(ctx, tool_name, args, cancel).map(|r| r.payload)
}

pub fn dispatch_tool_with_meta(
    ctx: &McpContext,
    tool_name: &str,
    args: &Value,
    cancel: &CancelToken,
) -> AppResult<DispatchResult> {
    if cancel.is_cancelled() {
        return Err(AppError::coded(ErrorCode::Cancelled, "request cancelled"));
    }

    if let Some(ws) = args.get("workspace_path").and_then(Value::as_str) {
        if !ws.trim().is_empty() {
            ctx.policy.check_path(ws)?;
        }
    }

    let mut meta = DispatchTelemetryMeta {
        project_id: args
            .get("project_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        outcome: "ok".to_string(),
        ..DispatchTelemetryMeta::default()
    };

    let res = match tool_name {
        "search" => {
            let cfg = ctx.config_store.load();
            tools_read::tool_search(ctx, args, &cfg, cancel, &mut meta)
        }
        "get" => tools_read::tool_get(ctx, args, cancel, &mut meta),
        "inspect" => {
            let cfg = ctx.config_store.load();
            tools_read::tool_inspect(ctx, args, &cfg, cancel)
        }
        "record" => {
            let cfg = ctx.layout.load_config_strict()?;
            tools_write::tool_record(ctx, args, &cfg)
        }
        "mutate" => {
            let cfg = ctx.layout.load_config_strict()?;
            tools_write::tool_mutate(ctx, args, &cfg)
        }
        "gc_ops" => {
            let cfg = ctx.layout.load_config_strict()?;
            tools_write::tool_gc_ops(ctx, args, &cfg)
        }
        other => Err(AppError::invalid(format!("unknown tool: {other}"))),
    };
    cancel.detach_all();
    res.map(|mut val| {
        if let Some(obj) = val.as_object_mut() {
            obj.entry("trust".to_string())
                .or_insert_with(|| json!("data-only"));
        }
        DispatchResult { payload: val, meta }
    })
}
