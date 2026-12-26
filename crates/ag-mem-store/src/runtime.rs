use crate::fs_sec::{assert_not_symlink, enforce_file_mode_0600, ensure_dir_secure};
use crate::git_ctx::WorkspaceContext;
use crate::proc_info::{current_proc_identity, is_same_live_process};
use crate::schema::{
    apply_common_pragmas, init_runtime_schema, install_ro_authorizer, verify_schema_version,
    OpenProfile,
};
use crate::vault::map_sqlite_err;
use ag_mem_types::{
    AppError, AppResult, ErrorCode, PendingCmdRecord, ProjectRecord, ProjectRootRecord,
    SessionSeenRecord,
};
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

#[derive(Debug, Clone)]
pub struct GcStateRecord {
    pub project_id: String,
    pub last_gc_at: i64,
    pub last_backup_at: i64,
    pub last_prune_at: i64,
    pub fail_count: i64,
    pub next_retry_at: i64,
    pub last_outcome: String,
    pub dispatch_state: String,
    pub dispatch_conv_id: String,
    pub dispatched_at: i64,
    pub dispatch_pending_before: i64,
    pub dispatch_committed_before: i64,
    pub updated_at: i64,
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
                        transcript_inode, transcript_offset, updated_at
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
        let surfaced_json = serde_json::to_string(surfaced_ids)?;
        let topic_json = if new_topic_tokens.is_empty() {
            String::new()
        } else {
            serde_json::to_string(new_topic_tokens)?
        };
        let surf_ts = if did_surface_now { now } else { 0 };
        let inject_inv = if did_inject { inv_num } else { -1 };
        let inject_inc = if did_inject { 1i64 } else { 0i64 };

        self.conn
            .execute(
                "INSERT INTO session_seen(
                    conv_hash, project_id, is_isolated_gate, isolation_state, surfaced_ids_json, last_surfaced_at,
                    user_why, user_why_seq, flushed_why_seq, last_query_hash, last_topic_tokens,
                    last_search_inv, last_inject_inv, recall_inject_count, updated_at
                ) VALUES (
                    ?1, ?2, 0, 'root', ?3, ?4,
                    ?5, CASE WHEN ?5 != '' THEN 1 ELSE 0 END, 0, ?6,
                    CASE WHEN ?7 != '' THEN ?7 ELSE '[]' END,
                    ?8, ?9, ?10, ?11
                )
                ON CONFLICT(conv_hash) DO UPDATE SET
                    project_id = CASE WHEN excluded.project_id != '' THEN excluded.project_id ELSE session_seen.project_id END,
                    isolation_state = CASE WHEN session_seen.is_isolated_gate = 0 THEN 'root' ELSE session_seen.isolation_state END,
                    surfaced_ids_json = CASE WHEN ?12 = 1 THEN excluded.surfaced_ids_json ELSE session_seen.surfaced_ids_json END,
                    last_surfaced_at = CASE WHEN ?12 = 1 THEN ?11 ELSE session_seen.last_surfaced_at END,
                    user_why = CASE WHEN ?5 != '' AND ?5 != session_seen.user_why THEN ?5 ELSE session_seen.user_why END,
                    user_why_seq = CASE WHEN ?5 != '' AND ?5 != session_seen.user_why THEN session_seen.user_why_seq + 1 ELSE session_seen.user_why_seq END,
                    last_query_hash = CASE WHEN ?6 != '' THEN ?6 ELSE session_seen.last_query_hash END,
                    last_topic_tokens = CASE WHEN ?7 != '' THEN ?7 ELSE session_seen.last_topic_tokens END,
                    last_search_inv = MAX(session_seen.last_search_inv, ?8),
                    last_inject_inv = CASE WHEN ?10 = 1 THEN ?8 ELSE session_seen.last_inject_inv END,
                    recall_inject_count = session_seen.recall_inject_count + ?10,
                    updated_at = ?11",
                params![
                    conv_hash,
                    project_id,
                    surfaced_json,
                    surf_ts,
                    user_why,
                    query_hash,
                    topic_json,
                    inv_num,
                    inject_inv,
                    inject_inc,
                    now,
                    if did_surface_now { 1i64 } else { 0i64 },
                ],
            )
            .map_err(|e| map_sqlite_err("upsert_session_recall", e))?;
        Ok(())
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

    // === gc_state ===
    pub fn get_gc_state(&self, project_id: &str) -> AppResult<GcStateRecord> {
        let row = self
            .conn
            .query_row(
                "SELECT project_id, last_gc_at, last_backup_at, last_prune_at, fail_count, next_retry_at,
                        last_outcome, dispatch_state, dispatch_conv_id, dispatched_at,
                        dispatch_pending_before, dispatch_committed_before, updated_at
                 FROM gc_state WHERE project_id = ?1",
                [project_id],
                |r| {
                    Ok(GcStateRecord {
                        project_id: r.get(0)?,
                        last_gc_at: r.get(1)?,
                        last_backup_at: r.get(2)?,
                        last_prune_at: r.get(3)?,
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
                },
            )
            .optional()
            .map_err(|e| map_sqlite_err("get_gc_state", e))?;
        Ok(row.unwrap_or(GcStateRecord {
            project_id: project_id.to_string(),
            last_gc_at: 0,
            last_backup_at: 0,
            last_prune_at: 0,
            fail_count: 0,
            next_retry_at: 0,
            last_outcome: String::new(),
            dispatch_state: "idle".to_string(),
            dispatch_conv_id: String::new(),
            dispatched_at: 0,
            dispatch_pending_before: 0,
            dispatch_committed_before: 0,
            updated_at: 0,
        }))
    }

    pub fn list_dispatched_gc_states(&self) -> AppResult<Vec<GcStateRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT project_id, last_gc_at, last_backup_at, last_prune_at, fail_count, next_retry_at,
                        last_outcome, dispatch_state, dispatch_conv_id, dispatched_at,
                        dispatch_pending_before, dispatch_committed_before, updated_at
                 FROM gc_state WHERE dispatch_state = 'dispatched'",
            )
            .map_err(|e| map_sqlite_err("list_dispatched_prep", e))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(GcStateRecord {
                    project_id: r.get(0)?,
                    last_gc_at: r.get(1)?,
                    last_backup_at: r.get(2)?,
                    last_prune_at: r.get(3)?,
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
            })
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
                    project_id, last_gc_at, last_backup_at, last_prune_at,
                    fail_count, next_retry_at, last_outcome,
                    dispatch_state, dispatch_conv_id, dispatched_at,
                    dispatch_pending_before, dispatch_committed_before, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                ON CONFLICT(project_id) DO UPDATE SET
                    last_gc_at = excluded.last_gc_at,
                    last_backup_at = excluded.last_backup_at,
                    last_prune_at = excluded.last_prune_at,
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
                    st.last_backup_at,
                    st.last_prune_at,
                    st.fail_count,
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

fn row_to_session_seen(r: &rusqlite::Row<'_>) -> rusqlite::Result<SessionSeenRecord> {
    let surf_json: String = r.get(7)?;
    let adopt_json: String = r.get(8)?;
    let failed_json: String = r.get(13)?;
    let topic_json: String = r.get(15)?;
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
