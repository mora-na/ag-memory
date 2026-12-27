pub mod conflict;
pub mod inspect;
pub mod read;
pub mod target;
pub mod update;
pub mod write;

pub use conflict::op_resolve_conflict;
pub use inspect::{op_inspect, op_inspect_filtered};
pub use read::{op_get, op_get_cancellable, op_get_ro};
pub use target::{
    check_alias_warnings, clean_paths, merge_alias_strings, resolve_target, validate_no_secrets,
};
pub use update::{op_archive, op_feedback, op_propose_pin, op_update};
pub use write::{op_record, seed_aliases_if_sparse};

use ag_mem_types::{
    AppError, ErrorCode, MemoryKind, MemoryLayer, MemoryOrigin, MemoryStatus, Scope,
};
use rusqlite::InterruptHandle;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Cooperative + SQLite `InterruptHandle` cancellation slot shared across MCP and engine ops.
/// Holds all attached handles for the request so opening multiple vaults (e.g. `tool_get` opening
/// both project + global vaults) never clobbers an earlier connection's `InterruptHandle`.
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
    pub layer: MemoryLayer,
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
}

#[derive(Debug, Clone, Serialize)]
pub struct RecordOutcome {
    pub action: String, // "created" | "merged_near_dup" | "duplicate_exact" | "conflict_created" | "duplicate_conflict"
    pub memory_id: String,
    pub warnings: Vec<String>,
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
    pub search_aliases: Option<String>,
    pub append_aliases: Option<String>,
    pub importance: Option<i64>,
    #[serde(default)]
    pub verify_ok: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ResolutionFields {
    pub kind: Option<MemoryKind>,
    pub layer: Option<MemoryLayer>,
    pub title: Option<String>,
    pub summary: Option<String>,
    pub why_context: Option<String>,
    pub body: Option<String>,
    pub search_aliases: Option<String>,
    pub paths: Option<Vec<String>>,
    pub symbols: Option<Vec<String>>,
    pub tags: Option<Vec<String>>,
    pub scope_branch: Option<String>,
    pub importance: Option<i64>,
}
