use super::pool::ScopeLockTable;
use ag_mem_store::{OpenProfile, VaultStore};
use ag_mem_types::ErrorCode;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub const HIT_BUFFER_FLUSH_IDLE_SEC: u64 = 15;
pub const HIT_BUFFER_FLUSH_DIRTY_LIMIT: usize = 64;
const MAX_NON_BUSY_RETRIES: u8 = 3;

struct PendingEntry {
    delta: i64,
    last_ts: i64,
    retries: u8,
    has_get: bool,
}

struct HitBufferInner {
    pending: HashMap<(PathBuf, String), PendingEntry>,
    last_flush: Instant,
    shutdown: bool,
}

/// Asynchronous hit-count batching buffer notified via `Condvar` and serialized
/// through the shared `ScopeLockTable` (≤3 non-busy retries).
#[derive(Clone)]
pub struct HitBuffer {
    inner: Arc<(Mutex<HitBufferInner>, Condvar)>,
    scope_locks: ScopeLockTable,
}

impl Default for HitBuffer {
    fn default() -> Self {
        Self::new(ScopeLockTable::new())
    }
}

impl HitBuffer {
    pub fn new(scope_locks: ScopeLockTable) -> Self {
        Self {
            inner: Arc::new((
                Mutex::new(HitBufferInner {
                    pending: HashMap::new(),
                    last_flush: Instant::now(),
                    shutdown: false,
                }),
                Condvar::new(),
            )),
            scope_locks,
        }
    }

    /// Record explicit `mcp.get` hits. Coalesces with an immediately preceding `record_search`
    /// entry in the same flush window so `search -> get` counts as 1 retrieval instead of 2,
    /// while repeated `get` calls still accumulate `delta += 1`.
    pub fn record(&self, targets: Vec<(PathBuf, String)>, now: i64) {
        if targets.is_empty() {
            return;
        }
        let (lock, cvar) = &*self.inner;
        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
        for (vp, mid) in targets {
            let entry = g.pending.entry((vp, mid)).or_insert(PendingEntry {
                delta: 0,
                last_ts: now,
                retries: 0,
                has_get: false,
            });
            if entry.delta == 0 || entry.has_get {
                entry.delta += 1;
            }
            entry.has_get = true;
            if now > entry.last_ts {
                entry.last_ts = now;
            }
        }
        if g.pending.len() >= HIT_BUFFER_FLUSH_DIRTY_LIMIT {
            cvar.notify_one();
        }
    }

    /// Record high-confidence `mcp.search` retrieval hits without double-counting when the same
    /// memory was already retrieved via `get` or `search` within the current flush window.
    pub fn record_search(&self, targets: Vec<(PathBuf, String)>, now: i64) {
        if targets.is_empty() {
            return;
        }
        let (lock, cvar) = &*self.inner;
        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
        for (vp, mid) in targets {
            match g.pending.entry((vp, mid)) {
                std::collections::hash_map::Entry::Occupied(mut occ) => {
                    if now > occ.get().last_ts {
                        occ.get_mut().last_ts = now;
                    }
                }
                std::collections::hash_map::Entry::Vacant(vac) => {
                    vac.insert(PendingEntry {
                        delta: 1,
                        last_ts: now,
                        retries: 0,
                        has_get: false,
                    });
                }
            }
        }
        if g.pending.len() >= HIT_BUFFER_FLUSH_DIRTY_LIMIT {
            cvar.notify_one();
        }
    }

    pub fn overlay_get_json(&self, val: &mut Value, targets: &[(PathBuf, String)]) {
        if targets.is_empty() {
            return;
        }
        let mut id_deltas: HashMap<String, i64> = HashMap::new();
        {
            let (lock, _) = &*self.inner;
            let g = lock.lock().unwrap_or_else(|e| e.into_inner());
            for key in targets {
                if let Some(entry) = g.pending.get(key) {
                    *id_deltas.entry(key.1.clone()).or_insert(0) += entry.delta;
                }
            }
        }
        if id_deltas.is_empty() {
            return;
        }
        if let Some(arr) = val.get_mut("memories").and_then(Value::as_array_mut) {
            for item in arr {
                let id_opt = item
                    .get("id")
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                if let Some(id) = id_opt {
                    if let Some(&delta) = id_deltas.get(&id) {
                        if let Some(hc) = item.get("hit_count").and_then(Value::as_i64) {
                            item["hit_count"] = json!(hc + delta);
                        }
                    }
                }
            }
        }
    }

    pub fn pending_len(&self) -> usize {
        self.inner
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending
            .len()
    }

    /// Background flusher loop running on the dedicated `hit-buffer-flusher` thread.
    pub fn run_flusher_loop(&self) {
        let (lock, cvar) = &*self.inner;
        loop {
            let should_exit = {
                let g = lock.lock().unwrap_or_else(|e| e.into_inner());
                let (g, _) = cvar
                    .wait_timeout_while(
                        g,
                        Duration::from_secs(HIT_BUFFER_FLUSH_IDLE_SEC),
                        |st| !st.shutdown && st.pending.len() < HIT_BUFFER_FLUSH_DIRTY_LIMIT,
                    )
                    .unwrap_or_else(|e| e.into_inner());
                g.shutdown
            };
            let _ = self.flush_all();
            if should_exit {
                break;
            }
        }
    }

    pub fn signal_shutdown(&self) {
        let (lock, cvar) = &*self.inner;
        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
        g.shutdown = true;
        cvar.notify_all();
    }

    pub fn flush_if_due(&self, idle_sec: u64, dirty_limit: usize) -> usize {
        let should = {
            let (lock, _) = &*self.inner;
            let g = lock.lock().unwrap_or_else(|e| e.into_inner());
            !g.pending.is_empty()
                && (g.pending.len() >= dirty_limit
                    || g.last_flush.elapsed() >= Duration::from_secs(idle_sec))
        };
        if should {
            self.flush_all()
        } else {
            0
        }
    }

    pub fn flush_all(&self) -> usize {
        let drained = {
            let (lock, _) = &*self.inner;
            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
            g.last_flush = Instant::now();
            if g.pending.is_empty() {
                return 0;
            }
            std::mem::take(&mut g.pending)
        };

        let mut by_vault: HashMap<PathBuf, Vec<(String, i64, i64, u8)>> = HashMap::new();
        for ((vp, mid), entry) in drained {
            by_vault
                .entry(vp)
                .or_default()
                .push((mid, entry.delta, entry.last_ts, entry.retries));
        }

        let mut flushed = 0usize;
        let mut retry: Vec<(PathBuf, String, i64, i64, u8)> = Vec::new();
        for (vp, items) in by_vault {
            if !vp.exists() {
                continue;
            }
            let scope_key = ScopeLockTable::canonical_vault_key(&vp)
                .unwrap_or_else(|| "__default__".to_string());
            let mtx = self.scope_locks.get(&scope_key);
            let _guard = mtx.lock().unwrap_or_else(|e| e.into_inner());

            let batch_args: Vec<(String, i64, i64)> =
                items.iter().map(|(m, d, ts, _)| (m.clone(), *d, *ts)).collect();
            let err_opt = match VaultStore::open_with_profile_rw(&vp, OpenProfile::McpRw) {
                Ok(v) => match v.record_hit_batch(&batch_args) {
                    Ok(n) => {
                        flushed += n;
                        None
                    }
                    Err(e) => Some(e),
                },
                Err(e) => Some(e),
            };
            if let Some(err) = err_opt {
                let is_busy = err.code() == ErrorCode::DbBusy;
                for (mid, d, ts, r) in items {
                    let next_r = if is_busy { r } else { r.saturating_add(1) };
                    if is_busy || next_r < MAX_NON_BUSY_RETRIES {
                        retry.push((vp.clone(), mid, d, ts, next_r));
                    }
                }
            }
        }
        if !retry.is_empty() {
            let (lock, _) = &*self.inner;
            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
            for (vp, mid, d, ts, r) in retry {
                let entry = g.pending.entry((vp, mid)).or_insert(PendingEntry {
                    delta: 0,
                    last_ts: ts,
                    retries: r,
                    has_get: true,
                });
                entry.delta += d;
                if ts > entry.last_ts {
                    entry.last_ts = ts;
                }
                entry.retries = entry.retries.max(r);
            }
        }
        flushed
    }
}
