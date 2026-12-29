pub mod conflict;
pub mod inspect;
pub mod read;
pub mod target;
pub mod transfer;
pub mod update;
pub mod write;

pub use conflict::op_resolve_conflict;
pub use inspect::{op_inspect, op_inspect_filtered};
pub use read::{op_get, op_get_cancellable, op_get_ro};
pub use target::{
    check_alias_warnings, clean_paths, merge_alias_strings, resolve_target,
    resolve_target_with_mode, validate_no_secrets,
};
pub use transfer::{op_transfer_memory, TransferOutcome};
pub use update::{
    op_archive, op_feedback, op_propose_pin, op_restore, op_update, op_update_with_policy,
    op_verify, op_verify_or_reanchor_in_tx, op_verify_or_reanchor_in_tx_cached,
    VerifyReanchorOutcome,
};
pub use write::{op_record, op_record_with_options, seed_aliases_if_sparse};

use ag_mem_types::{
    deserialize_opt_aliases_string, AppError, ErrorCode, MemoryKind, MemoryOrigin, MemoryStatus,
    Scope,
};
use rusqlite::InterruptHandle;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Cooperative + SQLite `InterruptHandle` cancellation slot shared across MCP and engine ops.
#[derive(Clone, Default)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
    interrupt_handles: Arc<Mutex<Vec<InterruptHandle>>>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub fn check_cancelled(&self) -> Result<(), AppError> {
        if self.is_cancelled() {
            Err(AppError::coded(ErrorCode::Cancelled, "request cancelled"))
        } else {
            Ok(())
        }
    }

    pub fn attach_handle(&self, handle: InterruptHandle) -> Result<(), AppError> {
        if self.is_cancelled() {
            handle.interrupt();
            return Err(AppError::coded(ErrorCode::Cancelled, "request cancelled"));
        }
        let mut guard = self
            .interrupt_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.is_cancelled() {
            handle.interrupt();
            return Err(AppError::coded(ErrorCode::Cancelled, "request cancelled"));
        }
        guard.push(handle);
        Ok(())
    }

    pub fn detach_all(&self) {
        let mut guard = self
            .interrupt_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.clear();
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        let guard = self
            .interrupt_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for h in guard.iter() {
            h.interrupt();
        }
    }
}

#[derive(Debug, Clone)]
pub struct RecordRequest {
    pub scope: Scope,
    pub kind: MemoryKind,
    pub status: MemoryStatus,
    pub pinned: bool,
    pub origin: MemoryOrigin,
    pub title: String,
    pub summary: String,
    pub why_context: String,
    pub body: String,
    pub search_aliases: String,
    pub paths: Vec<String>,
    pub symbols: Vec<String>,
    pub tags: Vec<String>,
    pub importance: i64,
    pub confidence: f64,
    pub supersedes_id: Option<String>,
    pub scope_branch: Option<String>,
    /// Optional explicit reconciliation mode: `"create" | "supersede" | "keep_both"`.
    pub reconcile_mode: Option<String>,
    /// Target memory ID for `reconcile_mode = "supersede"`.
    pub target_id: Option<String>,
    /// Optimistic CAS revision required when superseding an existing memory.
    pub expected_revision: Option<i64>,
    /// Ticket returned by a previous `reconcile_required` response.
    pub reconcile_token: Option<String>,
    /// Required reason when `reconcile_mode = "keep_both"`.
    pub distinct_reason: Option<String>,
}

impl Default for RecordRequest {
    fn default() -> Self {
        Self {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            status: MemoryStatus::Active,
            pinned: false,
            origin: MemoryOrigin::McpAgent,
            title: String::new(),
            summary: String::new(),
            why_context: String::new(),
            body: String::new(),
            search_aliases: String::new(),
            paths: Vec::new(),
            symbols: Vec::new(),
            tags: Vec::new(),
            importance: 3,
            confidence: 0.8,
            supersedes_id: None,
            scope_branch: None,
            reconcile_mode: None,
            target_id: None,
            expected_revision: None,
            reconcile_token: None,
            distinct_reason: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RecordOutcome {
    /// `"created" | "duplicate_exact" | "conflict_created" | "duplicate_conflict" | "reconcile_required" | "reconcile_aborted_duplicate_retry" | "rejected"`
    pub action: String,
    pub memory_id: String,
    pub warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reconcile_token: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reject_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_project_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirected_from_project_id: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct UpdatePatch {
    pub title: Option<String>,
    pub summary: Option<String>,
    pub why_context: Option<String>,
    pub body: Option<String>,
    pub append_body: Option<String>,
    pub paths: Option<Vec<String>>,
    pub symbols: Option<Vec<String>>,
    pub tags: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_opt_aliases_string")]
    pub search_aliases: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_aliases_string")]
    pub append_aliases: Option<String>,
    pub importance: Option<i64>,
    #[serde(default)]
    pub verify_ok: bool,
    #[serde(default)]
    pub expected_revision: Option<i64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ResolutionFields {
    pub kind: Option<MemoryKind>,
    pub title: Option<String>,
    pub summary: Option<String>,
    pub why_context: Option<String>,
    pub body: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_aliases_string")]
    pub search_aliases: Option<String>,
    pub paths: Option<Vec<String>>,
    pub symbols: Option<Vec<String>>,
    pub tags: Option<Vec<String>>,
    pub scope_branch: Option<String>,
    pub importance: Option<i64>,
    #[serde(default)]
    pub expected_revision: Option<i64>,
}
