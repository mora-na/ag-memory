use crate::fs_sec::{assert_not_symlink, enforce_file_mode_0600, ensure_dir_secure};
use crate::git_ctx::WorkspaceContext;
use crate::proc_info::{current_proc_identity, is_same_live_process};
use crate::schema::{
    apply_common_pragmas, init_runtime_schema, install_ro_authorizer, verify_schema_version,
    OpenProfile,
};
use crate::vault::map_sqlite_err;
use ag_mem_types::{
    AppError, AppResult, ErrorCode, PendingCmdRecord, PendingSurfacedItem, ProjectRecord,
    ProjectRootRecord, SessionSeenRecord, TuningPolicyRecord,
};
pub use ag_mem_types::GcStateRecord;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::thread::ThreadId;

static INPROC_LEASES: LazyLock<Mutex<HashMap<String, (ThreadId, usize)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub struct RuntimeStore {
    conn: Connection,
    path: PathBuf,
}

/// Thread-reentrant, cross-thread-exclusive RAII lease guard backed by `coord_leases`.
pub struct CoordLeaseGuard<'a> {
    runtime: &'a RuntimeStore,
    lease_name: String,
    is_outermost: bool,
}

impl Drop for CoordLeaseGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut map) = INPROC_LEASES.lock() {
            let tid = std::thread::current().id();
            if let Some((owner, count)) = map.get_mut(&self.lease_name) {
                if *owner == tid {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        map.remove(&self.lease_name);
                    }
                }
            }
        }
        if self.is_outermost {
            let _ = self.runtime.release_coord_lease_raw(&self.lease_name);
        }
    }
}

impl RuntimeStore {
    pub fn open_with_profile_rw(path: &Path, profile: OpenProfile) -> AppResult<Self> {
        if let Some(parent) = path.parent() {
            ensure_dir_secure(parent, 0o700)?;
        }
        assert_not_symlink(path)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)
            .map_err(|e| map_sqlite_err("open_runtime_rw", e))?;
        apply_common_pragmas(
            &conn,
            profile.runtime_busy_timeout_ms(),
            profile.runtime_cache_size_kib(),
            false,
        )?;
        init_runtime_schema(&conn)?;
        enforce_file_mode_0600(path);
        Ok(Self {
            conn,
            path: path.to_path_buf(),
        })
    }

    pub fn open_rw(path: &Path) -> AppResult<Self> {
        Self::open_with_profile_rw(path, OpenProfile::AdminRw)
    }

    pub fn open_with_profile_ro(path: &Path, profile: OpenProfile) -> AppResult<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        assert_not_symlink(path)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)
            .map_err(|e| map_sqlite_err("open_runtime_ro", e))?;
        apply_common_pragmas(
            &conn,
            profile.runtime_busy_timeout_ms(),
            profile.runtime_cache_size_kib(),
            true,
        )?;
        verify_schema_version(&conn, "runtime_meta")?;
        install_ro_authorizer(&conn);
        Ok(Some(Self {
            conn,
            path: path.to_path_buf(),
        }))
    }

    pub fn open_ro(path: &Path) -> AppResult<Option<Self>> {
        Self::open_with_profile_ro(path, OpenProfile::AdminRo)
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn get_interrupt_handle(&self) -> rusqlite::InterruptHandle {
        self.conn.get_interrupt_handle()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    // === runtime_meta KV API (replaces legacy gc_state global/notice pseudo-keys) ===
    pub fn get_meta(&self, key: &str) -> AppResult<Option<String>> {
        self.conn
            .query_row(
                "SELECT value FROM runtime_meta WHERE key = ?1",
                [key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_err("get_meta", e))
    }

    pub fn get_meta_i64(&self, key: &str) -> AppResult<i64> {
        Ok(self
            .get_meta(key)?
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0))
    }

    pub fn set_meta(&self, key: &str, value: &str) -> AppResult<()> {
        self.conn
            .execute(
                "INSERT INTO runtime_meta(key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
            .map_err(|e| map_sqlite_err("set_meta", e))?;
        Ok(())
    }

    pub fn set_meta_i64(&self, key: &str, value: i64) -> AppResult<()> {
        self.set_meta(key, &value.to_string())
    }

    /// Upsert project + `project_roots` binding without clobbering a live primary checkout with a linked worktree.
    pub fn upsert_project(&self, ctx: &WorkspaceContext, now: i64) -> AppResult<ProjectRecord> {
        self.conn
            .execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| map_sqlite_err("upsert_proj_begin", e))?;
        let res = (|| -> AppResult<()> {
            let existing: Option<String> = self
                .conn
                .query_row(
                    "SELECT root_path FROM projects WHERE project_id = ?1",
                    [&ctx.project_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| map_sqlite_err("upsert_proj_lookup", e))?;

            let should_update_root = match existing {
                None => true,
                Some(ref prev_root) => {
                    if prev_root == &ctx.root_path || !Path::new(prev_root).exists() {
                        true
                    } else if !ctx.is_worktree {
                        let prev_is_wt: i64 = self
                            .conn
                            .query_row(
                                "SELECT is_worktree FROM project_roots WHERE root_path = ?1",
                                [prev_root],
                                |r| r.get(0),
                            )
                            .unwrap_or(0);
                        prev_is_wt != 0
                    } else {
                        false
                    }
                }
            };

            self.conn
                .execute(
                    "INSERT INTO projects(
                        project_id, slug, root_path, remote_hash, default_branch,
                        vault_file, pending_wal_count, oldest_pending_ts, last_seen_at, created_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, ?7, ?7)
                    ON CONFLICT(project_id) DO UPDATE SET
                        slug = excluded.slug,
                        root_path = CASE WHEN ?8 = 1 THEN excluded.root_path ELSE projects.root_path END,
                        remote_hash = CASE WHEN excluded.remote_hash != '' THEN excluded.remote_hash ELSE projects.remote_hash END,
                        default_branch = excluded.default_branch,
                        last_seen_at = excluded.last_seen_at",
                    params![
                        ctx.project_id,
                        ctx.slug,
                        ctx.root_path,
                        ctx.remote_hash,
                        ctx.default_branch,
                        ctx.vault_file,
                        now,
                        if should_update_root { 1i64 } else { 0i64 },
                    ],
                )
                .map_err(|e| map_sqlite_err("upsert_project", e))?;

            self.conn
                .execute(
                    "INSERT INTO project_roots(root_path, project_id, is_worktree, last_seen_at)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(root_path) DO UPDATE SET
                        project_id = excluded.project_id,
                        is_worktree = excluded.is_worktree,
                        last_seen_at = excluded.last_seen_at",
                    params![
                        ctx.root_path,
                        ctx.project_id,
                        if ctx.is_worktree { 1i64 } else { 0i64 },
                        now,
                    ],
                )
                .map_err(|e| map_sqlite_err("upsert_project_root", e))?;
            Ok(())
        })();

        match res {
            Ok(()) => self
                .conn
                .execute_batch("COMMIT;")
                .map_err(|e| map_sqlite_err("upsert_proj_commit", e))?,
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                return Err(e);
            }
        }

        self.get_project_by_id(&ctx.project_id)?.ok_or_else(|| {
            AppError::coded(ErrorCode::IndexIntegrityError, "project upsert missing")
        })
    }

    pub fn get_project_by_id(&self, project_id: &str) -> AppResult<Option<ProjectRecord>> {
        self.conn
            .query_row(
                "SELECT project_id, slug, root_path, remote_hash, default_branch, vault_file,
                        pending_wal_count, oldest_pending_ts, last_seen_at, created_at
                 FROM projects WHERE project_id = ?1",
                [project_id],
                row_to_project,
            )
            .optional()
            .map_err(|e| map_sqlite_err("get_project_by_id", e))
    }

    /// Resolve project via `project_roots JOIN projects`, falling back to `projects.root_path`.
    pub fn get_project_by_root(&self, root_path: &str) -> AppResult<Option<ProjectRecord>> {
        let joined = self
            .conn
            .query_row(
                "SELECT p.project_id, p.slug, p.root_path, p.remote_hash, p.default_branch, p.vault_file,
                        p.pending_wal_count, p.oldest_pending_ts, p.last_seen_at, p.created_at
                 FROM project_roots pr
                 JOIN projects p ON p.project_id = pr.project_id
                 WHERE pr.root_path = ?1",
                [root_path],
                row_to_project,
            )
            .optional()
            .map_err(|e| map_sqlite_err("get_project_by_root_join", e))?;
        if joined.is_some() {
            return Ok(joined);
        }
        self.conn
            .query_row(
                "SELECT project_id, slug, root_path, remote_hash, default_branch, vault_file,
                        pending_wal_count, oldest_pending_ts, last_seen_at, created_at
                 FROM projects WHERE root_path = ?1",
                [root_path],
                row_to_project,
            )
            .optional()
            .map_err(|e| map_sqlite_err("get_project_by_root", e))
    }

    pub fn list_project_roots(&self, project_id: &str) -> AppResult<Vec<ProjectRootRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT root_path, project_id, is_worktree, last_seen_at
                 FROM project_roots
                 WHERE project_id = ?1
                 ORDER BY is_worktree ASC, last_seen_at DESC",
            )
            .map_err(|e| map_sqlite_err("list_project_roots_prep", e))?;
        let rows = stmt
            .query_map([project_id], |r| {
                Ok(ProjectRootRecord {
                    root_path: r.get(0)?,
                    project_id: r.get(1)?,
                    is_worktree: r.get::<_, i64>(2)? != 0,
                    last_seen_at: r.get(3)?,
                })
            })
            .map_err(|e| map_sqlite_err("list_project_roots_q", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| map_sqlite_err("list_project_roots_row", e))?);
        }
        Ok(out)
    }

    /// Find a readable live root for `project_id` ordered by `(is_worktree ASC, last_seen_at DESC)`.
    /// When `allow_promote == true` and the chosen root differs from `projects.root_path`, updates primary root.
    pub fn resolve_live_root(
        &self,
        project_id: &str,
        now: i64,
        allow_promote: bool,
    ) -> AppResult<Option<String>> {
        let proj = self.get_project_by_id(project_id)?;
        let roots = self.list_project_roots(project_id)?;
        let mut chosen: Option<String> = None;
        for r in &roots {
            let p = Path::new(&r.root_path);
            if p.is_dir() && std::fs::read_dir(p).is_ok() {
                chosen = Some(r.root_path.clone());
                break;
            }
        }
        if chosen.is_none() {
            if let Some(ref p) = proj {
                let rp = Path::new(&p.root_path);
                if rp.is_dir() && std::fs::read_dir(rp).is_ok() {
                    chosen = Some(p.root_path.clone());
                }
            }
        }
        if let (Some(ref live), Some(ref p)) = (&chosen, &proj) {
            if allow_promote && live != &p.root_path {
                let _ = self.conn.execute(
                    "UPDATE projects SET root_path = ?1, last_seen_at = MAX(last_seen_at, ?2) WHERE project_id = ?3",
                    params![live, now, project_id],
                );
            }
        }
        Ok(chosen)
    }

    pub fn prune_dead_project_roots(&self, max_age_sec: i64, now: i64) -> AppResult<usize> {
        let cutoff = now - max_age_sec.max(3600);
        let mut stmt = self
            .conn
            .prepare("SELECT root_path, project_id FROM project_roots WHERE last_seen_at < ?1")
            .map_err(|e| map_sqlite_err("prune_roots_prep", e))?;
        let rows = stmt
            .query_map([cutoff], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(|e| map_sqlite_err("prune_roots_q", e))?;
        let mut to_del = Vec::new();
        for r in rows {
            let (rp, pid) = r.map_err(|e| map_sqlite_err("prune_roots_row", e))?;
            if !Path::new(&rp).exists() {
                to_del.push((rp, pid));
            }
        }
        let mut deleted = 0usize;
        for (rp, pid) in to_del {
            // Keep at least the current projects.root_path row if no other root exists
            let is_primary: bool = self
                .conn
                .query_row(
                    "SELECT root_path = ?1 FROM projects WHERE project_id = ?2",
                    params![rp, pid],
                    |r| r.get(0),
                )
                .unwrap_or(false);
            if is_primary {
                let other_count: i64 = self
                    .conn
                    .query_row(
                        "SELECT COUNT(*) FROM project_roots WHERE project_id = ?1 AND root_path != ?2",
                        params![pid, rp],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                if other_count == 0 {
                    continue;
                }
            }
            deleted += self
                .conn
                .execute("DELETE FROM project_roots WHERE root_path = ?1", [rp])
                .map_err(|e| map_sqlite_err("prune_roots_del", e))?;
        }
        Ok(deleted)
    }

    pub fn list_projects(&self) -> AppResult<Vec<ProjectRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT project_id, slug, root_path, remote_hash, default_branch, vault_file,
                        pending_wal_count, oldest_pending_ts, last_seen_at, created_at
                 FROM projects ORDER BY last_seen_at DESC",
            )
            .map_err(|e| map_sqlite_err("list_projects_prep", e))?;
        let rows = stmt
            .query_map([], row_to_project)
            .map_err(|e| map_sqlite_err("list_projects_q", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| map_sqlite_err("list_projects_row", e))?);
        }
        Ok(out)
    }

    pub fn update_project_pending_stats(
        &self,
        project_id: &str,
        pending_count: i64,
        oldest_ts: i64,
        now: i64,
    ) -> AppResult<()> {
        self.conn
            .execute(
                "UPDATE projects
                 SET pending_wal_count = ?1, oldest_pending_ts = ?2, last_seen_at = MAX(last_seen_at, ?3)
                 WHERE project_id = ?4",
                params![pending_count, oldest_ts, now, project_id],
            )
            .map_err(|e| map_sqlite_err("update_project_pending_stats", e))?;
        Ok(())
    }

    pub fn get_session_seen(&self, conv_hash: &str) -> AppResult<Option<SessionSeenRecord>> {
        self.conn
            .query_row(
                "SELECT conv_hash, project_id, is_isolated_gate, isolation_state, pins_injected,
                        pins_checked, has_file_edits,
                        surfaced_ids_json, adopted_ids_json, last_surfaced_at, user_why,
                        user_why_seq, flushed_why_seq, last_failed_cats_json, last_query_hash,
                        last_topic_tokens, last_search_inv, last_inject_inv, recall_inject_count,
                        transcript_inode, transcript_offset, updated_at,
                        next_surfaced_seq, pending_surfaced_json, last_recall_trace_id
                 FROM session_seen WHERE conv_hash = ?1",
                [conv_hash],
                row_to_session_seen,
            )
            .optional()
            .map_err(|e| map_sqlite_err("get_session_seen", e))
    }

    pub fn get_session_has_file_edits(&self, conv_hash: &str) -> AppResult<bool> {
        let v: Option<i64> = self
            .conn
            .query_row(
                "SELECT has_file_edits FROM session_seen WHERE conv_hash = ?1",
                [conv_hash],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_err("get_session_has_file_edits", e))?;
        Ok(v.unwrap_or(0) != 0)
    }

    pub fn mark_session_has_file_edits(&self, conv_hash: &str, now: i64) -> AppResult<()> {
        self.conn
            .execute(
                "INSERT INTO session_seen(conv_hash, has_file_edits, updated_at)
                 VALUES (?1, 1, ?2)
                 ON CONFLICT(conv_hash) DO UPDATE SET
                    has_file_edits = 1,
                    updated_at = excluded.updated_at",
                params![conv_hash, now],
            )
            .map_err(|e| map_sqlite_err("mark_session_has_file_edits", e))?;
        Ok(())
    }

    pub fn mark_session_pins_checked(&self, conv_hash: &str, injected: bool, now: i64) -> AppResult<()> {
        let inj = i64::from(injected);
        self.conn
            .execute(
                "INSERT INTO session_seen(conv_hash, isolation_state, pins_injected, pins_checked, updated_at)
                 VALUES (?1, 'root', ?2, 1, ?3)
                 ON CONFLICT(conv_hash) DO UPDATE SET
                    isolation_state = 'root',
                    pins_injected = MAX(session_seen.pins_injected, excluded.pins_injected),
                    pins_checked = 1,
                    updated_at = excluded.updated_at",
                params![conv_hash, inj, now],
            )
            .map_err(|e| map_sqlite_err("mark_session_pins_checked", e))?;
        Ok(())
    }

    pub fn mark_session_isolated(&self, conv_hash: &str, state: &str, now: i64) -> AppResult<()> {
        self.conn
            .execute(
                "INSERT INTO session_seen(conv_hash, is_isolated_gate, isolation_state, updated_at)
                 VALUES (?1, 1, ?2, ?3)
                 ON CONFLICT(conv_hash) DO UPDATE SET
                    is_isolated_gate = 1,
                    isolation_state = excluded.isolation_state,
                    updated_at = excluded.updated_at",
                params![conv_hash, state, now],
            )
            .map_err(|e| map_sqlite_err("mark_session_isolated", e))?;
        Ok(())
    }

    pub fn mark_session_pins_injected(&self, conv_hash: &str, now: i64) -> AppResult<()> {
        self.mark_session_pins_checked(conv_hash, true, now)
    }

    /// Atomic `BEGIN IMMEDIATE` read-modify-write for `PreInvocation` recall state:
    /// decouples the 60-item `surfaced_ids_json` dedup ring from the monotonic
    /// `pending_surfaced_json` flush queue (hard cap 128), preventing truncation-induced drift.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_session_recall_atomic(
        &self,
        conv_hash: &str,
        project_id: &str,
        newly_surfaced: &[(String, String)], // (memory_id, target_project_id_or___global__)
        newly_staging_ids: &[String],
        trace_id: &str,
        user_why: &str,
        query_hash: &str,
        new_topic_tokens: &[String],
        inv_num: i64,
        did_inject: bool,
        now: i64,
    ) -> AppResult<()> {
        const DEDUP_RING_CAP: usize = 60;
        const PENDING_QUEUE_CAP: usize = 128;

        let topic_json = if new_topic_tokens.is_empty() {
            String::new()
        } else {
            serde_json::to_string(new_topic_tokens)?
        };

        self.conn
            .execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| map_sqlite_err("upsert_recall_begin", e))?;
        let res = (|| -> AppResult<()> {
            let existing: Option<(String, i64, String, String)> = self
                .conn
                .query_row(
                    "SELECT surfaced_ids_json, next_surfaced_seq, pending_surfaced_json, last_recall_trace_id
                     FROM session_seen WHERE conv_hash = ?1",
                    [conv_hash],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()
                .map_err(|e| map_sqlite_err("upsert_recall_read", e))?;

            let (mut surfaced, mut next_seq, mut pending, prev_trace_id) = match existing {
                Some((sj, ns, pj, tid)) => (
                    serde_json::from_str::<Vec<String>>(&sj).unwrap_or_default(),
                    ns.max(1),
                    serde_json::from_str::<Vec<PendingSurfacedItem>>(&pj).unwrap_or_default(),
                    tid,
                ),
                None => (Vec::new(), 1i64, Vec::new(), String::new()),
            };

            if did_inject {
                for (mid, target_pid) in newly_surfaced {
                    if !surfaced.contains(mid) {
                        surfaced.push(mid.clone());
                    }
                    if mid.starts_with("M-") {
                        pending.push(PendingSurfacedItem {
                            seq: next_seq,
                            project_id: target_pid.clone(),
                            memory_id: mid.clone(),
                            trace_id: trace_id.to_string(),
                            ts: now,
                        });
                        next_seq += 1;
                    }
                }
                for sid in newly_staging_ids {
                    if !surfaced.contains(sid) {
                        surfaced.push(sid.clone());
                    }
                }
                if surfaced.len() > DEDUP_RING_CAP {
                    let start = surfaced.len() - DEDUP_RING_CAP;
                    surfaced = surfaced.split_off(start);
                }
                if pending.len() > PENDING_QUEUE_CAP {
                    let start = pending.len() - PENDING_QUEUE_CAP;
                    pending = pending.split_off(start);
                }
            }

            let surfaced_json = serde_json::to_string(&surfaced)?;
            let pending_json = serde_json::to_string(&pending)?;
            let effective_trace_id = if did_inject && !trace_id.is_empty() {
                trace_id.to_string()
            } else {
                prev_trace_id
            };
            let inject_inv = if did_inject { inv_num } else { -1 };
            let inject_inc = if did_inject { 1i64 } else { 0i64 };
            let surf_ts = if did_inject { now } else { 0 };

            self.conn
                .execute(
                    "INSERT INTO session_seen(
                        conv_hash, project_id, is_isolated_gate, isolation_state, surfaced_ids_json, last_surfaced_at,
                        next_surfaced_seq, pending_surfaced_json, last_recall_trace_id,
                        user_why, user_why_seq, flushed_why_seq, last_query_hash, last_topic_tokens,
                        last_search_inv, last_inject_inv, recall_inject_count, updated_at
                    ) VALUES (
                        ?1, ?2, 0, 'root', ?3, ?4,
                        ?5, ?6, ?7,
                        ?8, CASE WHEN ?8 != '' THEN 1 ELSE 0 END, 0, ?9,
                        CASE WHEN ?10 != '' THEN ?10 ELSE '[]' END,
                        ?11, ?12, ?13, ?14
                    )
                    ON CONFLICT(conv_hash) DO UPDATE SET
                        project_id = CASE WHEN excluded.project_id != '' THEN excluded.project_id ELSE session_seen.project_id END,
                        isolation_state = CASE WHEN session_seen.is_isolated_gate = 0 THEN 'root' ELSE session_seen.isolation_state END,
                        surfaced_ids_json = CASE WHEN ?15 = 1 THEN excluded.surfaced_ids_json ELSE session_seen.surfaced_ids_json END,
                        last_surfaced_at = CASE WHEN ?15 = 1 THEN ?14 ELSE session_seen.last_surfaced_at END,
                        next_surfaced_seq = CASE WHEN ?15 = 1 THEN excluded.next_surfaced_seq ELSE session_seen.next_surfaced_seq END,
                        pending_surfaced_json = CASE WHEN ?15 = 1 THEN excluded.pending_surfaced_json ELSE session_seen.pending_surfaced_json END,
                        last_recall_trace_id = CASE WHEN ?15 = 1 AND excluded.last_recall_trace_id != '' THEN excluded.last_recall_trace_id ELSE session_seen.last_recall_trace_id END,
                        user_why = CASE WHEN ?8 != '' AND ?8 != session_seen.user_why THEN ?8 ELSE session_seen.user_why END,
                        user_why_seq = CASE WHEN ?8 != '' AND ?8 != session_seen.user_why THEN session_seen.user_why_seq + 1 ELSE session_seen.user_why_seq END,
                        last_query_hash = CASE WHEN ?9 != '' THEN ?9 ELSE session_seen.last_query_hash END,
                        last_topic_tokens = CASE WHEN ?10 != '' THEN ?10 ELSE session_seen.last_topic_tokens END,
                        last_search_inv = MAX(session_seen.last_search_inv, ?11),
                        last_inject_inv = CASE WHEN ?13 = 1 THEN ?11 ELSE session_seen.last_inject_inv END,
                        recall_inject_count = session_seen.recall_inject_count + ?13,
                        updated_at = ?14",
                    params![
                        conv_hash,
                        project_id,
                        surfaced_json,
                        surf_ts,
                        next_seq,
                        pending_json,
                        effective_trace_id,
                        user_why,
                        query_hash,
                        topic_json,
                        inv_num,
                        inject_inv,
                        inject_inc,
                        now,
                        if did_inject { 1i64 } else { 0i64 },
                    ],
                )
                .map_err(|e| map_sqlite_err("upsert_recall_write", e))?;
            Ok(())
        })();

        match res {
            Ok(()) => self
                .conn
                .execute_batch("COMMIT;")
                .map_err(|e| map_sqlite_err("upsert_recall_commit", e)),
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    /// Backwards-compatible convenience wrapper (used by existing unit tests).
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_session_recall(
        &self,
        conv_hash: &str,
        project_id: &str,
        surfaced_ids: &[String],
        did_surface_now: bool,
        user_why: &str,
        query_hash: &str,
        new_topic_tokens: &[String],
        inv_num: i64,
        did_inject: bool,
        now: i64,
    ) -> AppResult<()> {
        let formal: Vec<(String, String)> = surfaced_ids
            .iter()
            .filter(|id| id.starts_with("M-"))
            .map(|id| (id.clone(), project_id.to_string()))
            .collect();
        let staging: Vec<String> = surfaced_ids
            .iter()
            .filter(|id| !id.starts_with("M-"))
            .cloned()
            .collect();
        self.upsert_session_recall_atomic(
            conv_hash,
            project_id,
            &formal,
            &staging,
            "",
            user_why,
            query_hash,
            new_topic_tokens,
            inv_num,
            did_inject || did_surface_now,
            now,
        )
    }

    pub fn list_sessions_with_pending_surfaced(
        &self,
        limit: usize,
    ) -> AppResult<Vec<(String, Vec<PendingSurfacedItem>)>> {
        let mut stmt = self
            .conn()
            .prepare(
                "SELECT conv_hash, pending_surfaced_json FROM session_seen
                 WHERE pending_surfaced_json != '[]' AND pending_surfaced_json != ''
                 LIMIT ?1",
            )
            .map_err(|e| map_sqlite_err("list_pend_surf_prep", e))?;
        let rows = stmt
            .query_map([limit.clamp(1, 500) as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| map_sqlite_err("list_pend_surf_q", e))?;
        let mut out = Vec::new();
        for r in rows {
            let (ch, json) = r.map_err(|e| map_sqlite_err("list_pend_surf_row", e))?;
            let items: Vec<PendingSurfacedItem> = serde_json::from_str(&json).unwrap_or_default();
            if !items.is_empty() {
                out.push((ch, items));
            }
        }
        Ok(out)
    }

    /// Atomic `BEGIN IMMEDIATE` diff-remove of flushed `seq`s from `pending_surfaced_json`.
    /// Concurrent `PreInvocation` appends with higher `seq` are strictly preserved.
    pub fn ack_pending_surfaced_seqs(
        &self,
        conv_hash: &str,
        flushed_seqs: &[i64],
        now: i64,
    ) -> AppResult<()> {
        if flushed_seqs.is_empty() {
            return Ok(());
        }
        let flushed_set: HashSet<i64> = flushed_seqs.iter().copied().collect();
        self.conn
            .execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| map_sqlite_err("ack_surf_begin", e))?;
        let res = (|| -> AppResult<()> {
            let cur_json: Option<String> = self
                .conn
                .query_row(
                    "SELECT pending_surfaced_json FROM session_seen WHERE conv_hash = ?1",
                    [conv_hash],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| map_sqlite_err("ack_surf_read", e))?;
            let Some(json) = cur_json else {
                return Ok(());
            };
            let items: Vec<PendingSurfacedItem> = serde_json::from_str(&json).unwrap_or_default();
            let remaining: Vec<PendingSurfacedItem> = items
                .into_iter()
                .filter(|it| !flushed_set.contains(&it.seq))
                .collect();
            let new_json = serde_json::to_string(&remaining)?;
            self.conn
                .execute(
                    "UPDATE session_seen SET pending_surfaced_json = ?1, updated_at = MAX(updated_at, ?2) WHERE conv_hash = ?3",
                    params![new_json, now, conv_hash],
                )
                .map_err(|e| map_sqlite_err("ack_surf_upd", e))?;
            Ok(())
        })();
        match res {
            Ok(()) => self
                .conn
                .execute_batch("COMMIT;")
                .map_err(|e| map_sqlite_err("ack_surf_commit", e)),
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    pub fn count_pending_surfaced_total(&self) -> AppResult<usize> {
        let mut total = 0usize;
        for (_, items) in self.list_sessions_with_pending_surfaced(500)? {
            total += items.len();
        }
        Ok(total)
    }

    pub fn peek_pending_user_why(&self, conv_hash: &str) -> AppResult<Option<(String, i64)>> {
        self.conn
            .query_row(
                "SELECT user_why, user_why_seq FROM session_seen
                 WHERE conv_hash = ?1 AND user_why_seq > flushed_why_seq AND user_why != ''",
                [conv_hash],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| map_sqlite_err("peek_pending_user_why", e))
    }

    pub fn ack_user_why_flushed(
        &self,
        conv_hash: &str,
        seq: i64,
        project_id: &str,
        now: i64,
    ) -> AppResult<()> {
        self.conn
            .execute(
                "UPDATE session_seen
                 SET flushed_why_seq = MAX(flushed_why_seq, ?1),
                     project_id = CASE WHEN ?2 != '' THEN ?2 ELSE project_id END,
                     updated_at = ?3
                 WHERE conv_hash = ?4",
                params![seq, project_id, now, conv_hash],
            )
            .map_err(|e| map_sqlite_err("ack_user_why_flushed", e))?;
        Ok(())
    }

    /// Atomic `BEGIN IMMEDIATE` union merge of `adopted_ids` (zero concurrent overwrite).
    pub fn merge_adopted_ids(
        &self,
        conv_hash: &str,
        new_ids: &[String],
        now: i64,
    ) -> AppResult<()> {
        if new_ids.is_empty() {
            return Ok(());
        }
        self.conn
            .execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| map_sqlite_err("merge_adopt_begin", e))?;
        let res = (|| -> AppResult<()> {
            let existing_json: Option<String> = self
                .conn
                .query_row(
                    "SELECT adopted_ids_json FROM session_seen WHERE conv_hash = ?1",
                    [conv_hash],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| map_sqlite_err("merge_adopt_read", e))?;
            let mut set: HashSet<String> = existing_json
                .as_deref()
                .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
                .unwrap_or_default()
                .into_iter()
                .collect();
            for id in new_ids {
                set.insert(id.clone());
            }
            let mut merged: Vec<String> = set.into_iter().collect();
            merged.sort();
            merged.truncate(60);
            let json = serde_json::to_string(&merged)?;
            self.conn
                .execute(
                    "INSERT INTO session_seen(conv_hash, adopted_ids_json, updated_at)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(conv_hash) DO UPDATE SET
                        adopted_ids_json = excluded.adopted_ids_json,
                        updated_at = excluded.updated_at",
                    params![conv_hash, json, now],
                )
                .map_err(|e| map_sqlite_err("merge_adopt_write", e))?;
            Ok(())
        })();
        match res {
            Ok(()) => self
                .conn
                .execute_batch("COMMIT;")
                .map_err(|e| map_sqlite_err("merge_adopt_commit", e)),
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    pub fn update_transcript_cursor(
        &self,
        conv_hash: &str,
        inode: i64,
        offset: i64,
        now: i64,
    ) -> AppResult<()> {
        self.conn
            .execute(
                "INSERT INTO session_seen(conv_hash, transcript_inode, transcript_offset, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(conv_hash) DO UPDATE SET
                    transcript_inode = excluded.transcript_inode,
                    transcript_offset = excluded.transcript_offset,
                    updated_at = excluded.updated_at",
                params![conv_hash, inode, offset, now],
            )
            .map_err(|e| map_sqlite_err("update_transcript_cursor", e))?;
        Ok(())
    }

    pub fn update_last_failed_cats(
        &self,
        conv_hash: &str,
        failed_cats: &[String],
        now: i64,
    ) -> AppResult<()> {
        let json = serde_json::to_string(failed_cats)?;
        self.conn
            .execute(
                "INSERT INTO session_seen(conv_hash, last_failed_cats_json, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(conv_hash) DO UPDATE SET
                    last_failed_cats_json = excluded.last_failed_cats_json,
                    updated_at = excluded.updated_at",
                params![conv_hash, json, now],
            )
            .map_err(|e| map_sqlite_err("update_last_failed_cats", e))?;
        Ok(())
    }

    // === pending_cmds (4-state FSM: pending | backgrounded | acked | expired) ===
    #[allow(clippy::too_many_arguments)]
    pub fn insert_pending_cmd(
        &self,
        cmd_key: &str,
        conv_hash: &str,
        conversation_id: &str,
        project_id: &str,
        scope_branch: &str,
        step_idx: i64,
        cmd_cat: &str,
        cmd_skeleton: &str,
        now: i64,
    ) -> AppResult<()> {
        self.conn
            .execute(
                "INSERT INTO pending_cmds(
                    cmd_key, conv_hash, conversation_id, project_id, scope_branch, step_idx,
                    cmd_cat, cmd_skeleton, status, task_id, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', '', ?9)
                ON CONFLICT(cmd_key) DO NOTHING",
                params![
                    cmd_key,
                    conv_hash,
                    conversation_id,
                    project_id,
                    scope_branch,
                    step_idx,
                    cmd_cat,
                    cmd_skeleton,
                    now,
                ],
            )
            .map_err(|e| map_sqlite_err("insert_pending_cmd", e))?;
        Ok(())
    }

    pub fn list_pending_cmds(&self, conv_hash: &str) -> AppResult<Vec<PendingCmdRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT cmd_key, conv_hash, conversation_id, project_id, scope_branch, step_idx,
                        cmd_cat, cmd_skeleton, status, task_id, created_at, acked_at
                 FROM pending_cmds
                 WHERE conv_hash = ?1 AND status IN ('pending', 'backgrounded')
                 ORDER BY created_at ASC",
            )
            .map_err(|e| map_sqlite_err("list_pending_cmds_prep", e))?;
        let rows = stmt
            .query_map([conv_hash], row_to_pending_cmd)
            .map_err(|e| map_sqlite_err("list_pending_cmds_q", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| map_sqlite_err("list_pending_cmds_row", e))?);
        }
        Ok(out)
    }

    pub fn mark_pending_cmd_backgrounded(
        &self,
        cmd_key: &str,
        task_id: &str,
        now: i64,
    ) -> AppResult<()> {
        let _ = now;
        self.conn
            .execute(
                "UPDATE pending_cmds
                 SET status = 'backgrounded',
                     task_id = CASE WHEN ?1 != '' THEN ?1 ELSE task_id END
                 WHERE cmd_key = ?2 AND status = 'pending'",
                params![task_id, cmd_key],
            )
            .map_err(|e| map_sqlite_err("mark_pending_cmd_backgrounded", e))?;
        Ok(())
    }

    pub fn mark_pending_cmd_expired(&self, cmd_key: &str, now: i64) -> AppResult<()> {
        self.conn
            .execute(
                "UPDATE pending_cmds
                 SET status = 'expired', acked_at = CASE WHEN acked_at = 0 THEN ?1 ELSE acked_at END
                 WHERE cmd_key = ?2 AND status IN ('pending', 'backgrounded')",
                params![now, cmd_key],
            )
            .map_err(|e| map_sqlite_err("mark_pending_cmd_expired", e))?;
        Ok(())
    }

    pub fn expire_stale_pending_cmds(
        &self,
        conv_hash: &str,
        pending_ttl_sec: i64,
        bg_ttl_sec: i64,
        now: i64,
    ) -> AppResult<usize> {
        let cut_p = now - pending_ttl_sec.max(60);
        let cut_bg = now - bg_ttl_sec.max(60);
        let n1 = self
            .conn
            .execute(
                "UPDATE pending_cmds SET status = 'expired', acked_at = ?1
                 WHERE conv_hash = ?2 AND status = 'pending' AND created_at < ?3",
                params![now, conv_hash, cut_p],
            )
            .map_err(|e| map_sqlite_err("expire_pending_cmds", e))?;
        let n2 = self
            .conn
            .execute(
                "UPDATE pending_cmds SET status = 'expired', acked_at = ?1
                 WHERE conv_hash = ?2 AND status = 'backgrounded' AND created_at < ?3",
                params![now, conv_hash, cut_bg],
            )
            .map_err(|e| map_sqlite_err("expire_bg_cmds", e))?;
        Ok(n1 + n2)
    }

    pub fn expire_stale_pending_cmds_all(
        &self,
        pending_ttl_sec: i64,
        bg_ttl_sec: i64,
        now: i64,
    ) -> AppResult<usize> {
        let cut_p = now - pending_ttl_sec.max(60);
        let cut_bg = now - bg_ttl_sec.max(60);
        let n1 = self
            .conn
            .execute(
                "UPDATE pending_cmds SET status = 'expired', acked_at = ?1
                 WHERE status = 'pending' AND created_at < ?2",
                params![now, cut_p],
            )
            .map_err(|e| map_sqlite_err("expire_all_pending_cmds", e))?;
        let n2 = self
            .conn
            .execute(
                "UPDATE pending_cmds SET status = 'expired', acked_at = ?1
                 WHERE status = 'backgrounded' AND created_at < ?2",
                params![now, cut_bg],
            )
            .map_err(|e| map_sqlite_err("expire_all_bg_cmds", e))?;
        Ok(n1 + n2)
    }

    pub fn ack_pending_cmd(&self, cmd_key: &str, now: i64) -> AppResult<()> {
        self.conn
            .execute(
                "UPDATE pending_cmds SET status = 'acked', acked_at = CASE WHEN acked_at = 0 THEN ?1 ELSE acked_at END
                 WHERE cmd_key = ?2",
                params![now, cmd_key],
            )
            .map_err(|e| map_sqlite_err("ack_pending_cmd", e))?;
        Ok(())
    }

    // === coord_leases (thread-reentrant + cross-thread-exclusive + PID-reuse safe) ===
    pub fn try_acquire_coord_lease_guard(
        &self,
        lease_name: &str,
        ttl_sec: i64,
        now: i64,
    ) -> AppResult<Option<CoordLeaseGuard<'_>>> {
        let tid = std::thread::current().id();
        {
            let mut map = INPROC_LEASES.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((owner, count)) = map.get_mut(lease_name) {
                if *owner != tid {
                    return Ok(None);
                }
                *count += 1;
                return Ok(Some(CoordLeaseGuard {
                    runtime: self,
                    lease_name: lease_name.to_string(),
                    is_outermost: false,
                }));
            }
            map.insert(lease_name.to_string(), (tid, 1));
        }

        match self.try_acquire_coord_lease_raw(lease_name, ttl_sec, now) {
            Ok(true) => Ok(Some(CoordLeaseGuard {
                runtime: self,
                lease_name: lease_name.to_string(),
                is_outermost: true,
            })),
            Ok(false) => {
                if let Ok(mut map) = INPROC_LEASES.lock() {
                    map.remove(lease_name);
                }
                Ok(None)
            }
            Err(e) => {
                if let Ok(mut map) = INPROC_LEASES.lock() {
                    map.remove(lease_name);
                }
                Err(e)
            }
        }
    }

    pub fn try_acquire_coord_lease(
        &self,
        lease_name: &str,
        ttl_sec: i64,
        now: i64,
    ) -> AppResult<bool> {
        self.try_acquire_coord_lease_raw(lease_name, ttl_sec, now)
    }

    fn try_acquire_coord_lease_raw(
        &self,
        lease_name: &str,
        ttl_sec: i64,
        now: i64,
    ) -> AppResult<bool> {
        let (my_pid, my_start) = current_proc_identity();
        let expires_at = now + ttl_sec.max(1);

        self.conn
            .execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| map_sqlite_err("lease_begin", e))?;
        let res = (|| -> AppResult<bool> {
            let existing: Option<(i64, i64, i64)> = self
                .conn
                .query_row(
                    "SELECT owner_pid, proc_start_us, expires_at FROM coord_leases WHERE lease_name = ?1",
                    [lease_name],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(|e| map_sqlite_err("lease_read", e))?;

            let can_take = match existing {
                None => true,
                Some((owner_pid, owner_start, exp)) => {
                    (owner_pid == my_pid && owner_start == my_start)
                        || exp <= now
                        || !is_same_live_process(owner_pid, owner_start)
                }
            };

            if !can_take {
                return Ok(false);
            }

            self.conn
                .execute(
                    "INSERT INTO coord_leases(lease_name, owner_pid, proc_start_us, acquired_at, expires_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(lease_name) DO UPDATE SET
                        owner_pid = excluded.owner_pid,
                        proc_start_us = excluded.proc_start_us,
                        acquired_at = excluded.acquired_at,
                        expires_at = excluded.expires_at",
                    params![lease_name, my_pid, my_start, now, expires_at],
                )
                .map_err(|e| map_sqlite_err("lease_upsert", e))?;
            Ok(true)
        })();

        match res {
            Ok(v) => {
                self.conn
                    .execute_batch("COMMIT;")
                    .map_err(|e| map_sqlite_err("lease_commit", e))?;
                Ok(v)
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    pub fn release_coord_lease(&self, lease_name: &str) -> AppResult<()> {
        self.release_coord_lease_raw(lease_name)
    }

    fn release_coord_lease_raw(&self, lease_name: &str) -> AppResult<()> {
        let (my_pid, my_start) = current_proc_identity();
        self.conn
            .execute(
                "DELETE FROM coord_leases WHERE lease_name = ?1 AND owner_pid = ?2 AND proc_start_us = ?3",
                params![lease_name, my_pid, my_start],
            )
            .map_err(|e| map_sqlite_err("release_coord_lease", e))?;
        Ok(())
    }

    // === gc_state (Schema v8: real projects FK, sweep absorbed, pseudo-keys moved to runtime_meta) ===
    pub fn get_gc_state(&self, project_id: &str) -> AppResult<GcStateRecord> {
        let row = self
            .conn
            .query_row(
                "SELECT project_id, last_gc_at, last_sweep_at, last_sweep_outcome,
                        fail_count, next_retry_at, last_outcome,
                        dispatch_state, dispatch_conv_id, dispatched_at,
                        dispatch_pending_before, dispatch_committed_before, updated_at
                 FROM gc_state WHERE project_id = ?1",
                [project_id],
                row_to_gc_state,
            )
            .optional()
            .map_err(|e| map_sqlite_err("get_gc_state", e))?;
        Ok(row.unwrap_or(GcStateRecord {
            project_id: project_id.to_string(),
            dispatch_state: "idle".to_string(),
            ..GcStateRecord::default()
        }))
    }

    pub fn list_dispatched_gc_states(&self) -> AppResult<Vec<GcStateRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT project_id, last_gc_at, last_sweep_at, last_sweep_outcome,
                        fail_count, next_retry_at, last_outcome,
                        dispatch_state, dispatch_conv_id, dispatched_at,
                        dispatch_pending_before, dispatch_committed_before, updated_at
                 FROM gc_state WHERE dispatch_state = 'dispatched'",
            )
            .map_err(|e| map_sqlite_err("list_dispatched_prep", e))?;
        let rows = stmt
            .query_map([], row_to_gc_state)
            .map_err(|e| map_sqlite_err("list_dispatched_q", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| map_sqlite_err("list_dispatched_row", e))?);
        }
        Ok(out)
    }

    pub fn save_gc_state(&self, st: &GcStateRecord) -> AppResult<()> {
        let ds = match st.dispatch_state.as_str() {
            "idle" | "dispatched" | "timeout_reclaimed" | "spawn_failed" => {
                st.dispatch_state.as_str()
            }
            _ => "idle",
        };
        self.conn
            .execute(
                "INSERT INTO gc_state(
                    project_id, last_gc_at, last_sweep_at, last_sweep_outcome,
                    fail_count, next_retry_at, last_outcome,
                    dispatch_state, dispatch_conv_id, dispatched_at,
                    dispatch_pending_before, dispatch_committed_before, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                ON CONFLICT(project_id) DO UPDATE SET
                    last_gc_at = excluded.last_gc_at,
                    last_sweep_at = excluded.last_sweep_at,
                    last_sweep_outcome = excluded.last_sweep_outcome,
                    fail_count = excluded.fail_count,
                    next_retry_at = excluded.next_retry_at,
                    last_outcome = excluded.last_outcome,
                    dispatch_state = excluded.dispatch_state,
                    dispatch_conv_id = excluded.dispatch_conv_id,
                    dispatched_at = excluded.dispatched_at,
                    dispatch_pending_before = excluded.dispatch_pending_before,
                    dispatch_committed_before = excluded.dispatch_committed_before,
                    updated_at = excluded.updated_at",
                params![
                    st.project_id,
                    st.last_gc_at,
                    st.last_sweep_at,
                    st.last_sweep_outcome,
                    st.fail_count.max(0),
                    st.next_retry_at,
                    st.last_outcome,
                    ds,
                    st.dispatch_conv_id,
                    st.dispatched_at,
                    st.dispatch_pending_before,
                    st.dispatch_committed_before,
                    st.updated_at,
                ],
            )
            .map_err(|e| map_sqlite_err("save_gc_state", e))?;
        Ok(())
    }

    // === tuning_policies (7-State Optimizer FSM) ===
    pub fn get_tuning_policy(&self, scope_id: &str) -> AppResult<Option<TuningPolicyRecord>> {
        self.conn
            .query_row(
                "SELECT scope_id, state, active_lane, active_version, active_params_json,
                        candidate_version, candidate_key, candidate_params_json, previous_params_json,
                        locked_keys_json, profile_json, canary_traffic_pct, canary_started_at,
                        canary_traces, control_traces, baseline_objective, candidate_objective,
                        cooldown_until, rollback_count, consecutive_rollbacks,
                        last_proposal_reason, last_transition_reason, updated_at
                 FROM tuning_policies WHERE scope_id = ?1",
                [scope_id],
                row_to_tuning_policy,
            )
            .optional()
            .map_err(|e| map_sqlite_err("get_tuning_policy", e))
    }

    pub fn list_tuning_policies(&self) -> AppResult<Vec<TuningPolicyRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT scope_id, state, active_lane, active_version, active_params_json,
                        candidate_version, candidate_key, candidate_params_json, previous_params_json,
                        locked_keys_json, profile_json, canary_traffic_pct, canary_started_at,
                        canary_traces, control_traces, baseline_objective, candidate_objective,
                        cooldown_until, rollback_count, consecutive_rollbacks,
                        last_proposal_reason, last_transition_reason, updated_at
                 FROM tuning_policies ORDER BY updated_at DESC",
            )
            .map_err(|e| map_sqlite_err("list_tuning_prep", e))?;
        let rows = stmt
            .query_map([], row_to_tuning_policy)
            .map_err(|e| map_sqlite_err("list_tuning_q", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| map_sqlite_err("list_tuning_row", e))?);
        }
        Ok(out)
    }

    pub fn save_tuning_policy(&self, p: &TuningPolicyRecord) -> AppResult<()> {
        self.conn
            .execute(
                "INSERT INTO tuning_policies(
                    scope_id, state, active_lane, active_version, active_params_json,
                    candidate_version, candidate_key, candidate_params_json, previous_params_json,
                    locked_keys_json, profile_json, canary_traffic_pct, canary_started_at,
                    canary_traces, control_traces, baseline_objective, candidate_objective,
                    cooldown_until, rollback_count, consecutive_rollbacks,
                    last_proposal_reason, last_transition_reason, updated_at
                ) VALUES (
                    ?1, ?2, ?3, ?4, ?5,
                    ?6, ?7, ?8, ?9,
                    ?10, ?11, ?12, ?13,
                    ?14, ?15, ?16, ?17,
                    ?18, ?19, ?20,
                    ?21, ?22, ?23
                )
                ON CONFLICT(scope_id) DO UPDATE SET
                    state = excluded.state,
                    active_lane = excluded.active_lane,
                    active_version = excluded.active_version,
                    active_params_json = excluded.active_params_json,
                    candidate_version = excluded.candidate_version,
                    candidate_key = excluded.candidate_key,
                    candidate_params_json = excluded.candidate_params_json,
                    previous_params_json = excluded.previous_params_json,
                    locked_keys_json = excluded.locked_keys_json,
                    profile_json = excluded.profile_json,
                    canary_traffic_pct = excluded.canary_traffic_pct,
                    canary_started_at = excluded.canary_started_at,
                    canary_traces = excluded.canary_traces,
                    control_traces = excluded.control_traces,
                    baseline_objective = excluded.baseline_objective,
                    candidate_objective = excluded.candidate_objective,
                    cooldown_until = excluded.cooldown_until,
                    rollback_count = excluded.rollback_count,
                    consecutive_rollbacks = excluded.consecutive_rollbacks,
                    last_proposal_reason = excluded.last_proposal_reason,
                    last_transition_reason = excluded.last_transition_reason,
                    updated_at = excluded.updated_at",
                params![
                    p.scope_id,
                    p.state,
                    p.active_lane,
                    p.active_version.max(0),
                    p.active_params_json,
                    p.candidate_version.max(0),
                    p.candidate_key,
                    p.candidate_params_json,
                    p.previous_params_json,
                    p.locked_keys_json,
                    p.profile_json,
                    p.canary_traffic_pct.clamp(5, 50),
                    p.canary_started_at,
                    p.canary_traces.max(0),
                    p.control_traces.max(0),
                    p.baseline_objective,
                    p.candidate_objective,
                    p.cooldown_until,
                    p.rollback_count.max(0),
                    p.consecutive_rollbacks.max(0),
                    p.last_proposal_reason,
                    p.last_transition_reason,
                    p.updated_at,
                ],
            )
            .map_err(|e| map_sqlite_err("save_tuning_policy", e))?;
        Ok(())
    }

    pub fn prune_old_runtime(&self, session_seen_days: i64, now: i64) -> AppResult<(usize, usize)> {
        let cutoff = now - session_seen_days.max(1) * 86_400;
        let ss = self
            .conn
            .execute("DELETE FROM session_seen WHERE updated_at < ?1", [cutoff])
            .map_err(|e| map_sqlite_err("prune_session_seen", e))?;
        let pc = self
            .conn
            .execute("DELETE FROM pending_cmds WHERE created_at < ?1", [cutoff])
            .map_err(|e| map_sqlite_err("prune_pending_cmds", e))?;
        Ok((ss, pc))
    }

    pub fn check_integrity(&self) -> AppResult<bool> {
        let res: String = self
            .conn
            .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err("runtime_integrity_check", e))?;
        Ok(res.eq_ignore_ascii_case("ok"))
    }
}

fn row_to_project(r: &rusqlite::Row<'_>) -> rusqlite::Result<ProjectRecord> {
    Ok(ProjectRecord {
        project_id: r.get(0)?,
        slug: r.get(1)?,
        root_path: r.get(2)?,
        remote_hash: r.get(3)?,
        default_branch: r.get(4)?,
        vault_file: r.get(5)?,
        pending_wal_count: r.get(6)?,
        oldest_pending_ts: r.get(7)?,
        last_seen_at: r.get(8)?,
        created_at: r.get(9)?,
    })
}

fn row_to_gc_state(r: &rusqlite::Row<'_>) -> rusqlite::Result<GcStateRecord> {
    Ok(GcStateRecord {
        project_id: r.get(0)?,
        last_gc_at: r.get(1)?,
        last_sweep_at: r.get(2)?,
        last_sweep_outcome: r.get(3)?,
        fail_count: r.get(4)?,
        next_retry_at: r.get(5)?,
        last_outcome: r.get(6)?,
        dispatch_state: r.get(7)?,
        dispatch_conv_id: r.get(8)?,
        dispatched_at: r.get(9)?,
        dispatch_pending_before: r.get(10)?,
        dispatch_committed_before: r.get(11)?,
        updated_at: r.get(12)?,
    })
}

fn row_to_tuning_policy(r: &rusqlite::Row<'_>) -> rusqlite::Result<TuningPolicyRecord> {
    Ok(TuningPolicyRecord {
        scope_id: r.get(0)?,
        state: r.get(1)?,
        active_lane: r.get(2)?,
        active_version: r.get(3)?,
        active_params_json: r.get(4)?,
        candidate_version: r.get(5)?,
        candidate_key: r.get(6)?,
        candidate_params_json: r.get(7)?,
        previous_params_json: r.get(8)?,
        locked_keys_json: r.get(9)?,
        profile_json: r.get(10)?,
        canary_traffic_pct: r.get(11)?,
        canary_started_at: r.get(12)?,
        canary_traces: r.get(13)?,
        control_traces: r.get(14)?,
        baseline_objective: r.get(15)?,
        candidate_objective: r.get(16)?,
        cooldown_until: r.get(17)?,
        rollback_count: r.get(18)?,
        consecutive_rollbacks: r.get(19)?,
        last_proposal_reason: r.get(20)?,
        last_transition_reason: r.get(21)?,
        updated_at: r.get(22)?,
    })
}

fn row_to_session_seen(r: &rusqlite::Row<'_>) -> rusqlite::Result<SessionSeenRecord> {
    let surf_json: String = r.get(7)?;
    let adopt_json: String = r.get(8)?;
    let failed_json: String = r.get(13)?;
    let topic_json: String = r.get(15)?;
    let pending_surf_json: String = r.get(23)?;
    Ok(SessionSeenRecord {
        conv_hash: r.get(0)?,
        project_id: r.get(1)?,
        is_isolated_gate: r.get::<_, i64>(2)? != 0,
        isolation_state: r.get(3)?,
        pins_injected: r.get::<_, i64>(4)? != 0,
        pins_checked: r.get::<_, i64>(5)? != 0,
        has_file_edits: r.get::<_, i64>(6)? != 0,
        surfaced_ids: serde_json::from_str(&surf_json).unwrap_or_default(),
        adopted_ids: serde_json::from_str(&adopt_json).unwrap_or_default(),
        last_surfaced_at: r.get(9)?,
        next_surfaced_seq: r.get::<_, i64>(22)?.max(1),
        pending_surfaced: serde_json::from_str(&pending_surf_json).unwrap_or_default(),
        last_recall_trace_id: r.get(24)?,
        user_why: r.get(10)?,
        user_why_seq: r.get(11)?,
        flushed_why_seq: r.get(12)?,
        last_failed_cats: serde_json::from_str(&failed_json).unwrap_or_default(),
        last_query_hash: r.get(14)?,
        last_topic_tokens: serde_json::from_str(&topic_json).unwrap_or_default(),
        last_search_inv: r.get(16)?,
        last_inject_inv: r.get(17)?,
        recall_inject_count: r.get(18)?,
        transcript_inode: r.get(19)?,
        transcript_offset: r.get(20)?,
        updated_at: r.get(21)?,
    })
}

fn row_to_pending_cmd(r: &rusqlite::Row<'_>) -> rusqlite::Result<PendingCmdRecord> {
    Ok(PendingCmdRecord {
        cmd_key: r.get(0)?,
        conv_hash: r.get(1)?,
        conversation_id: r.get(2)?,
        project_id: r.get(3)?,
        scope_branch: r.get(4)?,
        step_idx: r.get(5)?,
        cmd_cat: r.get(6)?,
        cmd_skeleton: r.get(7)?,
        status: r.get(8)?,
        task_id: r.get(9)?,
        created_at: r.get(10)?,
        acked_at: r.get(11)?,
    })
}
