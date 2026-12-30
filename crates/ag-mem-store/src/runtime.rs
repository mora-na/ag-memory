use crate::fs_sec::{assert_not_symlink, enforce_file_mode_0600, ensure_dir_secure};
use crate::git_ctx::WorkspaceContext;
use crate::proc_info::{current_proc_identity, is_same_live_process};
use crate::schema::{
    apply_common_pragmas, init_runtime_schema, install_ro_authorizer, verify_schema_version,
    OpenProfile,
};
use crate::vault::map_sqlite_err;
pub use ag_mem_types::GcStateRecord;
use ag_mem_types::{
    AppError, AppResult, ErrorCode, PendingCmdRecord, ProjectRecord, ProjectRootRecord,
    SessionProjectRecord, SessionSeenRecord,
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

pub struct CoordLeaseGuard<'a> {
    runtime: &'a RuntimeStore,
    lease_name: String,
    inproc_key: String,
}

impl Drop for CoordLeaseGuard<'_> {
    fn drop(&mut self) {
        let tid = std::thread::current().id();
        // Inspect refcount first: only release the SQLite lease when the LAST reentrant guard
        // on this thread drops (even if guards are dropped out of acquisition order), AND keep
        // `INPROC_LEASES` occupied while deleting the DB row so no sibling thread in this process
        // can acquire the same (pid, start_us) DB lease and then have its row deleted here.
        let is_last = {
            let mut map = INPROC_LEASES.lock().unwrap_or_else(|e| e.into_inner());
            match map.get_mut(&self.inproc_key) {
                Some((owner, count)) if *owner == tid && *count > 1 => {
                    *count -= 1;
                    return;
                }
                Some((owner, count)) if *owner == tid && *count == 1 => true,
                _ => false,
            }
        };
        if is_last {
            let _ = self.runtime.release_coord_lease_raw(&self.lease_name);
            let mut map = INPROC_LEASES.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((owner, count)) = map.get_mut(&self.inproc_key) {
                if *owner == tid {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        map.remove(&self.inproc_key);
                    }
                }
            }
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

    // === runtime_meta KV API ===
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

    /// 4-tier zero-split lookup for a workspace context:
    /// 1. `project_roots.root_path == ctx.root_path`
    /// 2. `projects.canonical_remote_hash == ctx.canonical_remote_hash` (non-empty)
    /// 3. `projects.project_id == ctx.project_id`
    pub fn find_existing_project_for_ctx(
        &self,
        ctx: &WorkspaceContext,
    ) -> AppResult<Option<ProjectRecord>> {
        if let Some(p) = self.get_project_by_root(&ctx.root_path)? {
            return Ok(Some(p));
        }
        if !ctx.canonical_remote_hash.is_empty() {
            if let Some(p) = self.get_project_by_canonical_remote(&ctx.canonical_remote_hash)? {
                return Ok(Some(p));
            }
        }
        self.get_project_by_id(&ctx.project_id)
    }

    /// Upsert project + `project_roots` binding using 4-tier zero-split resolution so moving a repo
    /// or switching SSH<->HTTPS never creates a split Vault.
    pub fn upsert_project(&self, ctx: &WorkspaceContext, now: i64) -> AppResult<ProjectRecord> {
        let mut target_pid = ctx.project_id.clone();
        self.conn
            .execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| map_sqlite_err("upsert_proj_begin", e))?;
        let res = (|| -> AppResult<()> {
            // 4-tier lookup inside write transaction
            let matched = self.find_existing_project_for_ctx(ctx)?;
            if let Some(ref existing) = matched {
                target_pid = existing.project_id.clone();
            }

            let existing_root: Option<String> = matched.as_ref().map(|p| p.root_path.clone());
            let should_update_root = match existing_root {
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
                        project_id, slug, root_path, remote_hash, canonical_remote_hash, default_branch,
                        vault_file, pending_wal_count, oldest_pending_ts, last_seen_at, created_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 0, ?8, ?8)
                    ON CONFLICT(project_id) DO UPDATE SET
                        slug = excluded.slug,
                        root_path = CASE WHEN ?9 = 1 THEN excluded.root_path ELSE projects.root_path END,
                        remote_hash = CASE WHEN excluded.remote_hash != '' THEN excluded.remote_hash ELSE projects.remote_hash END,
                        canonical_remote_hash = CASE WHEN excluded.canonical_remote_hash != '' THEN excluded.canonical_remote_hash ELSE projects.canonical_remote_hash END,
                        default_branch = excluded.default_branch,
                        last_seen_at = excluded.last_seen_at",
                    params![
                        target_pid,
                        ctx.slug,
                        ctx.root_path,
                        ctx.remote_hash,
                        ctx.canonical_remote_hash,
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
                        target_pid,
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

        self.get_project_by_id(&target_pid)?.ok_or_else(|| {
            AppError::coded(ErrorCode::IndexIntegrityError, "project upsert missing")
        })
    }

    pub fn get_project_by_id(&self, project_id: &str) -> AppResult<Option<ProjectRecord>> {
        self.conn
            .query_row(
                "SELECT project_id, slug, root_path, remote_hash, canonical_remote_hash,
                        default_branch, vault_file, pending_wal_count, oldest_pending_ts,
                        last_seen_at, created_at
                 FROM projects WHERE project_id = ?1",
                [project_id],
                row_to_project,
            )
            .optional()
            .map_err(|e| map_sqlite_err("get_project_by_id", e))
    }

    pub fn get_project_by_canonical_remote(
        &self,
        canon_hash: &str,
    ) -> AppResult<Option<ProjectRecord>> {
        if canon_hash.is_empty() {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT project_id, slug, root_path, remote_hash, canonical_remote_hash,
                        default_branch, vault_file, pending_wal_count, oldest_pending_ts,
                        last_seen_at, created_at
                 FROM projects WHERE canonical_remote_hash = ?1
                 ORDER BY last_seen_at DESC LIMIT 1",
                [canon_hash],
                row_to_project,
            )
            .optional()
            .map_err(|e| map_sqlite_err("get_project_by_canon_remote", e))
    }

    pub fn get_project_by_root(&self, root_path: &str) -> AppResult<Option<ProjectRecord>> {
        let joined = self
            .conn
            .query_row(
                "SELECT p.project_id, p.slug, p.root_path, p.remote_hash, p.canonical_remote_hash,
                        p.default_branch, p.vault_file, p.pending_wal_count, p.oldest_pending_ts,
                        p.last_seen_at, p.created_at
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
                "SELECT project_id, slug, root_path, remote_hash, canonical_remote_hash,
                        default_branch, vault_file, pending_wal_count, oldest_pending_ts,
                        last_seen_at, created_at
                 FROM projects WHERE root_path = ?1",
                [root_path],
                row_to_project,
            )
            .optional()
            .map_err(|e| map_sqlite_err("get_project_by_root", e))
    }

    pub fn delete_project(&self, project_id: &str) -> AppResult<usize> {
        let n = self
            .conn
            .execute("DELETE FROM projects WHERE project_id = ?1", [project_id])
            .map_err(|e| map_sqlite_err("delete_project", e))?;
        Ok(n)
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
                "SELECT project_id, slug, root_path, remote_hash, canonical_remote_hash,
                        default_branch, vault_file, pending_wal_count, oldest_pending_ts,
                        last_seen_at, created_at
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

    // === session_seen (conversation-wide) & session_projects (per-project, Schema v11) ===
    pub fn get_session_seen(&self, conv_hash: &str) -> AppResult<Option<SessionSeenRecord>> {
        self.conn
            .query_row(
                "SELECT conv_hash, is_isolated_gate, isolation_state,
                        user_why, user_why_seq,
                        transcript_inode, transcript_offset, compact_inode, compact_offset,
                        session_turn_seq, last_user_input_hash, last_initial_steps,
                        last_conclusion_hash, conclusion_emit_count, updated_at
                 FROM session_seen WHERE conv_hash = ?1",
                [conv_hash],
                row_to_session_seen,
            )
            .optional()
            .map_err(|e| map_sqlite_err("get_session_seen", e))
    }

    pub fn get_session_project(
        &self,
        conv_hash: &str,
        project_id: &str,
    ) -> AppResult<Option<SessionProjectRecord>> {
        self.conn
            .query_row(
                "SELECT conv_hash, project_id, edit_count, cmd_count, plan_count,
                        flushed_why_seq, last_failed_cats_json, queried_paths_json,
                        last_index_epoch, last_critical_epoch, last_index_hash,
                        last_index_turn, last_index_step, last_index_ts, last_touched_at
                 FROM session_projects WHERE conv_hash = ?1 AND project_id = ?2",
                params![conv_hash, project_id],
                row_to_session_project,
            )
            .optional()
            .map_err(|e| map_sqlite_err("get_session_project", e))
    }

    pub fn list_session_projects(&self, conv_hash: &str) -> AppResult<Vec<SessionProjectRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT conv_hash, project_id, edit_count, cmd_count, plan_count,
                        flushed_why_seq, last_failed_cats_json, queried_paths_json,
                        last_index_epoch, last_critical_epoch, last_index_hash,
                        last_index_turn, last_index_step, last_index_ts, last_touched_at
                 FROM session_projects
                 WHERE conv_hash = ?1
                 ORDER BY last_touched_at DESC, project_id ASC",
            )
            .map_err(|e| map_sqlite_err("list_session_projects_prep", e))?;
        let rows = stmt
            .query_map([conv_hash], row_to_session_project)
            .map_err(|e| map_sqlite_err("list_session_projects_q", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| map_sqlite_err("list_session_projects_r", e))?);
        }
        Ok(out)
    }

    pub fn get_most_recent_edited_session_project(
        &self,
        conv_hash: &str,
    ) -> AppResult<Option<SessionProjectRecord>> {
        self.conn
            .query_row(
                "SELECT conv_hash, project_id, edit_count, cmd_count, plan_count,
                        flushed_why_seq, last_failed_cats_json, queried_paths_json,
                        last_index_epoch, last_critical_epoch, last_index_hash,
                        last_index_turn, last_index_step, last_index_ts, last_touched_at
                 FROM session_projects
                 WHERE conv_hash = ?1 AND edit_count > 0
                 ORDER BY last_touched_at DESC, project_id ASC
                 LIMIT 1",
                [conv_hash],
                row_to_session_project,
            )
            .optional()
            .map_err(|e| map_sqlite_err("get_most_recent_edited_session_project", e))
    }

    pub fn has_any_session_file_edits(&self, conv_hash: &str) -> AppResult<bool> {
        let v: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM session_projects WHERE conv_hash = ?1 AND edit_count > 0 LIMIT 1",
                [conv_hash],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_err("has_any_session_file_edits", e))?;
        Ok(v.is_some())
    }

    /// Returns `Some(project_id)` if this conversation has ALREADY received `<ag-memory-index>`
    /// for any project (or `__global__`) in `session_projects`, enabling O(1) single-shot
    /// subagent deduplication across dynamic L1 pivots, intra-turn continuations, and wakeups.
    pub fn has_any_session_index_injected(&self, conv_hash: &str) -> AppResult<Option<String>> {
        self.conn
            .query_row(
                "SELECT project_id FROM session_projects
                 WHERE conv_hash = ?1 AND (last_index_ts > 0 OR last_index_hash != '')
                 ORDER BY last_touched_at DESC, project_id ASC
                 LIMIT 1",
                [conv_hash],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_err("has_any_session_index_injected", e))
    }

    /// Latches a conversation as permanently hard-isolated (`is_isolated_gate = 1`) in
    /// `session_seen` so subsequent hooks (`PostToolUse` / `Stop` / `PreInvocation`) stay
    /// isolated even when `last_user_input` or `transcript_path` is absent from the payload.
    pub fn record_isolated_gate(
        &self,
        conv_hash: &str,
        isolation_state: &str,
        now: i64,
    ) -> AppResult<()> {
        if conv_hash.is_empty() {
            return Ok(());
        }
        let state = if isolation_state.is_empty() {
            "gate_prefix"
        } else {
            isolation_state
        };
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
            .map_err(|e| map_sqlite_err("record_isolated_gate", e))?;
        Ok(())
    }

    pub fn has_project_file_edits(&self, conv_hash: &str, project_id: &str) -> AppResult<bool> {
        let v: Option<i64> = self
            .conn
            .query_row(
                "SELECT edit_count FROM session_projects WHERE conv_hash = ?1 AND project_id = ?2",
                params![conv_hash, project_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_err("has_project_file_edits", e))?;
        Ok(v.unwrap_or(0) > 0)
    }

    pub fn record_session_project_activity(
        &self,
        conv_hash: &str,
        project_id: &str,
        edit_delta: i64,
        cmd_delta: i64,
        plan_delta: i64,
        now: i64,
    ) -> AppResult<()> {
        if project_id.is_empty() {
            return Ok(());
        }
        self.conn
            .execute(
                "INSERT INTO session_projects(
                    conv_hash, project_id, edit_count, cmd_count, plan_count, last_touched_at
                 ) VALUES (?1, ?2, MAX(0, ?3), MAX(0, ?4), MAX(0, ?5), ?6)
                 ON CONFLICT(conv_hash, project_id) DO UPDATE SET
                    edit_count = session_projects.edit_count + MAX(0, ?3),
                    cmd_count = session_projects.cmd_count + MAX(0, ?4),
                    plan_count = session_projects.plan_count + MAX(0, ?5),
                    last_touched_at = ?6",
                params![conv_hash, project_id, edit_delta, cmd_delta, plan_delta, now],
            )
            .map_err(|e| map_sqlite_err("record_session_project_activity", e))?;
        Ok(())
    }

    /// Records read-only index injection for a non-GC subagent in `session_projects` ONLY
    /// (never creates or mutates a `session_seen` row), enabling O(1) cross-hook and multi-turn
    /// deduplication across `SessionStart` and `PreInvocation`.
    pub fn record_subagent_index_injected(
        &self,
        conv_hash: &str,
        project_id: &str,
        index_epoch: i64,
        critical_epoch: i64,
        index_hash: &str,
        now: i64,
    ) -> AppResult<()> {
        let pid_key = if project_id.is_empty() {
            ag_mem_types::GLOBAL_PROJECT_ID
        } else {
            project_id
        };
        self.conn
            .execute(
                "INSERT INTO session_projects(
                    conv_hash, project_id,
                    last_index_epoch, last_critical_epoch, last_index_hash,
                    last_index_ts, last_touched_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
                 ON CONFLICT(conv_hash, project_id) DO UPDATE SET
                    last_index_epoch = excluded.last_index_epoch,
                    last_critical_epoch = excluded.last_critical_epoch,
                    last_index_hash = excluded.last_index_hash,
                    last_index_ts = excluded.last_index_ts,
                    last_touched_at = excluded.last_touched_at",
                params![
                    conv_hash,
                    pid_key,
                    index_epoch,
                    critical_epoch,
                    index_hash,
                    now,
                ],
            )
            .map_err(|e| map_sqlite_err("record_subagent_index_injected", e))?;
        Ok(())
    }

    /// Atomically updates per-project index injection state in `session_projects`
    /// and conversation-wide cursor/isolation metadata in `session_seen`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_session_project_index_injected(
        &self,
        conv_hash: &str,
        project_id: &str,
        isolation_state: &str,
        index_epoch: i64,
        critical_epoch: i64,
        index_hash: &str,
        index_turn: i64,
        index_step: i64,
        index_ts: i64,
        initial_steps: i64,
        reset_initial_steps: bool,
        compact_inode: i64,
        compact_offset: i64,
        now: i64,
    ) -> AppResult<()> {
        let pid_key = if project_id.is_empty() {
            ag_mem_types::GLOBAL_PROJECT_ID
        } else {
            project_id
        };
        self.conn
            .execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| map_sqlite_err("rec_idx_proj_begin", e))?;
        let res = (|| -> AppResult<()> {
            self.conn
                .execute(
                    "INSERT INTO session_seen(
                        conv_hash, isolation_state, last_initial_steps,
                        compact_inode, compact_offset, updated_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(conv_hash) DO UPDATE SET
                        isolation_state = CASE WHEN excluded.isolation_state != '' THEN excluded.isolation_state ELSE session_seen.isolation_state END,
                        last_initial_steps = CASE
                            WHEN ?7 != 0 AND excluded.last_initial_steps > 0 THEN excluded.last_initial_steps
                            ELSE MAX(session_seen.last_initial_steps, excluded.last_initial_steps)
                        END,
                        compact_inode = CASE WHEN excluded.compact_inode > 0 THEN excluded.compact_inode ELSE session_seen.compact_inode END,
                        compact_offset = CASE WHEN excluded.compact_inode > 0 THEN excluded.compact_offset ELSE session_seen.compact_offset END,
                        updated_at = excluded.updated_at",
                    params![
                        conv_hash,
                        isolation_state,
                        initial_steps,
                        compact_inode,
                        compact_offset,
                        now,
                        i64::from(reset_initial_steps),
                    ],
                )
                .map_err(|e| map_sqlite_err("rec_idx_proj_seen", e))?;
            self.conn
                .execute(
                    "INSERT INTO session_projects(
                        conv_hash, project_id,
                        last_index_epoch, last_critical_epoch, last_index_hash,
                        last_index_turn, last_index_step, last_index_ts, last_touched_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                     ON CONFLICT(conv_hash, project_id) DO UPDATE SET
                        last_index_epoch = excluded.last_index_epoch,
                        last_critical_epoch = excluded.last_critical_epoch,
                        last_index_hash = excluded.last_index_hash,
                        last_index_turn = excluded.last_index_turn,
                        last_index_step = excluded.last_index_step,
                        last_index_ts = excluded.last_index_ts,
                        last_touched_at = excluded.last_touched_at",
                    params![
                        conv_hash,
                        pid_key,
                        index_epoch,
                        critical_epoch,
                        index_hash,
                        index_turn,
                        index_step,
                        index_ts,
                        now,
                    ],
                )
                .map_err(|e| map_sqlite_err("rec_idx_proj_sp", e))?;
            Ok(())
        })();
        match res {
            Ok(()) => self
                .conn
                .execute_batch("COMMIT;")
                .map_err(|e| map_sqlite_err("rec_idx_proj_commit", e)),
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_pre_invocation_turn_state(
        &self,
        conv_hash: &str,
        session_turn_seq: i64,
        last_user_input_hash: Option<&str>,
        last_initial_steps: Option<i64>,
        user_why: Option<&str>,
        compact_inode: i64,
        compact_offset: i64,
        now: i64,
    ) -> AppResult<()> {
        let input_hash = last_user_input_hash.unwrap_or("");
        let has_steps = last_initial_steps.is_some();
        let steps_val = last_initial_steps.unwrap_or(0);
        let why_val = user_why.unwrap_or("");
        let initial_why_seq = if why_val.is_empty() { 0i64 } else { 1i64 };
        self.conn
            .execute(
                "INSERT INTO session_seen(
                    conv_hash, session_turn_seq, last_user_input_hash, last_initial_steps,
                    user_why, user_why_seq, compact_inode, compact_offset, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(conv_hash) DO UPDATE SET
                    session_turn_seq = MAX(session_seen.session_turn_seq, excluded.session_turn_seq),
                    last_user_input_hash = CASE
                        WHEN excluded.last_user_input_hash != '' THEN excluded.last_user_input_hash
                        ELSE session_seen.last_user_input_hash
                    END,
                    last_initial_steps = CASE
                        WHEN ?10 != 0 THEN excluded.last_initial_steps
                        ELSE session_seen.last_initial_steps
                    END,
                    user_why = CASE
                        WHEN excluded.user_why != '' AND excluded.user_why != session_seen.user_why THEN excluded.user_why
                        ELSE session_seen.user_why
                    END,
                    user_why_seq = CASE
                        WHEN excluded.user_why != '' AND excluded.user_why != session_seen.user_why THEN session_seen.user_why_seq + 1
                        ELSE session_seen.user_why_seq
                    END,
                    compact_inode = CASE WHEN excluded.compact_inode > 0 THEN excluded.compact_inode ELSE session_seen.compact_inode END,
                    compact_offset = CASE WHEN excluded.compact_inode > 0 THEN excluded.compact_offset ELSE session_seen.compact_offset END,
                    updated_at = excluded.updated_at",
                params![
                    conv_hash,
                    session_turn_seq,
                    input_hash,
                    steps_val,
                    why_val,
                    initial_why_seq,
                    compact_inode,
                    compact_offset,
                    now,
                    i64::from(has_steps),
                ],
            )
            .map_err(|e| map_sqlite_err("update_pre_invocation_turn_state", e))?;
        Ok(())
    }

    pub fn update_session_project_index_epoch_and_cursor(
        &self,
        conv_hash: &str,
        project_id: &str,
        index_epoch: i64,
        compact_inode: i64,
        compact_offset: i64,
        now: i64,
    ) -> AppResult<()> {
        let pid_key = if project_id.is_empty() {
            ag_mem_types::GLOBAL_PROJECT_ID
        } else {
            project_id
        };
        self.conn
            .execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| map_sqlite_err("upd_idx_ep_begin", e))?;
        let res = (|| -> AppResult<()> {
            self.conn
                .execute(
                    "INSERT INTO session_seen(
                        conv_hash, compact_inode, compact_offset, updated_at
                     ) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(conv_hash) DO UPDATE SET
                        compact_inode = CASE WHEN excluded.compact_inode > 0 THEN excluded.compact_inode ELSE session_seen.compact_inode END,
                        compact_offset = CASE WHEN excluded.compact_inode > 0 THEN excluded.compact_offset ELSE session_seen.compact_offset END,
                        updated_at = excluded.updated_at",
                    params![conv_hash, compact_inode, compact_offset, now],
                )
                .map_err(|e| map_sqlite_err("upd_idx_ep_seen", e))?;
            self.conn
                .execute(
                    "INSERT INTO session_projects(
                        conv_hash, project_id, last_index_epoch, last_touched_at
                     ) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(conv_hash, project_id) DO UPDATE SET
                        last_index_epoch = excluded.last_index_epoch,
                        last_touched_at = excluded.last_touched_at",
                    params![conv_hash, pid_key, index_epoch, now],
                )
                .map_err(|e| map_sqlite_err("upd_idx_ep_sp", e))?;
            Ok(())
        })();
        match res {
            Ok(()) => self
                .conn
                .execute_batch("COMMIT;")
                .map_err(|e| map_sqlite_err("upd_idx_ep_commit", e)),
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    pub fn update_compact_cursor(
        &self,
        conv_hash: &str,
        compact_inode: i64,
        compact_offset: i64,
        now: i64,
    ) -> AppResult<()> {
        self.conn
            .execute(
                "INSERT INTO session_seen(
                    conv_hash, compact_inode, compact_offset, updated_at
                 ) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(conv_hash) DO UPDATE SET
                    compact_inode = excluded.compact_inode,
                    compact_offset = excluded.compact_offset,
                    updated_at = excluded.updated_at",
                params![conv_hash, compact_inode, compact_offset, now],
            )
            .map_err(|e| map_sqlite_err("update_compact_cursor", e))?;
        Ok(())
    }

    pub fn record_session_conclusion(
        &self,
        conv_hash: &str,
        conclusion_hash: &str,
        now: i64,
    ) -> AppResult<()> {
        self.conn
            .execute(
                "INSERT INTO session_seen(
                    conv_hash, last_conclusion_hash, conclusion_emit_count, updated_at
                 ) VALUES (?1, ?2, 1, ?3)
                 ON CONFLICT(conv_hash) DO UPDATE SET
                    last_conclusion_hash = excluded.last_conclusion_hash,
                    conclusion_emit_count = session_seen.conclusion_emit_count + 1,
                    updated_at = excluded.updated_at",
                params![conv_hash, conclusion_hash, now],
            )
            .map_err(|e| map_sqlite_err("record_session_conclusion", e))?;
        Ok(())
    }

    pub fn record_session_user_why(&self, conv_hash: &str, user_why: &str, now: i64) -> AppResult<()> {
        if user_why.trim().is_empty() {
            return Ok(());
        }
        self.conn
            .execute(
                "INSERT INTO session_seen(conv_hash, user_why, user_why_seq, updated_at)
                 VALUES (?1, ?2, 1, ?3)
                 ON CONFLICT(conv_hash) DO UPDATE SET
                    user_why = CASE WHEN ?2 != session_seen.user_why THEN ?2 ELSE session_seen.user_why END,
                    user_why_seq = CASE WHEN ?2 != session_seen.user_why THEN session_seen.user_why_seq + 1 ELSE session_seen.user_why_seq END,
                    updated_at = ?3",
                params![conv_hash, user_why, now],
            )
            .map_err(|e| map_sqlite_err("record_session_user_why", e))?;
        Ok(())
    }

    pub fn merge_project_queried_paths(
        &self,
        conv_hash: &str,
        project_id: &str,
        new_paths: &[String],
        now: i64,
    ) -> AppResult<()> {
        if new_paths.is_empty() {
            return Ok(());
        }
        let pid_key = if project_id.is_empty() {
            ag_mem_types::GLOBAL_PROJECT_ID
        } else {
            project_id
        };
        self.conn
            .execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| map_sqlite_err("merge_qpaths_begin", e))?;
        let res = (|| -> AppResult<()> {
            let existing: Option<String> = self
                .conn
                .query_row(
                    "SELECT queried_paths_json FROM session_projects WHERE conv_hash = ?1 AND project_id = ?2",
                    params![conv_hash, pid_key],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| map_sqlite_err("merge_qpaths_read", e))?;
            let mut set: HashSet<String> = existing
                .as_deref()
                .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
                .unwrap_or_default()
                .into_iter()
                .collect();
            for p in new_paths {
                let t = p.trim();
                if !t.is_empty() {
                    set.insert(t.to_string());
                }
            }
            let mut merged: Vec<String> = set.into_iter().collect();
            merged.sort();
            merged.truncate(128);
            let json = serde_json::to_string(&merged)?;
            self.conn
                .execute(
                    "INSERT INTO session_projects(conv_hash, project_id, queried_paths_json, last_touched_at)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(conv_hash, project_id) DO UPDATE SET
                        queried_paths_json = excluded.queried_paths_json,
                        last_touched_at = excluded.last_touched_at",
                    params![conv_hash, pid_key, json, now],
                )
                .map_err(|e| map_sqlite_err("merge_qpaths_write", e))?;
            Ok(())
        })();
        match res {
            Ok(()) => self
                .conn
                .execute_batch("COMMIT;")
                .map_err(|e| map_sqlite_err("merge_qpaths_commit", e)),
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    pub fn peek_pending_user_why_for_project(
        &self,
        conv_hash: &str,
        project_id: &str,
    ) -> AppResult<Option<(String, i64)>> {
        self.conn
            .query_row(
                "SELECT ss.user_why, ss.user_why_seq
                 FROM session_seen ss
                 LEFT JOIN session_projects sp
                   ON sp.conv_hash = ss.conv_hash AND sp.project_id = ?2
                 WHERE ss.conv_hash = ?1
                   AND ss.user_why != ''
                   AND ss.user_why_seq > COALESCE(sp.flushed_why_seq, 0)",
                params![conv_hash, project_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| map_sqlite_err("peek_pending_user_why_for_project", e))
    }

    pub fn ack_user_why_flushed_for_project(
        &self,
        conv_hash: &str,
        project_id: &str,
        seq: i64,
        now: i64,
    ) -> AppResult<()> {
        self.conn
            .execute(
                "INSERT INTO session_projects(conv_hash, project_id, flushed_why_seq, last_touched_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(conv_hash, project_id) DO UPDATE SET
                    flushed_why_seq = MAX(session_projects.flushed_why_seq, excluded.flushed_why_seq),
                    last_touched_at = excluded.last_touched_at",
                params![conv_hash, project_id, seq, now],
            )
            .map_err(|e| map_sqlite_err("ack_user_why_flushed_for_project", e))?;
        Ok(())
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

    pub fn update_project_last_failed_cats(
        &self,
        conv_hash: &str,
        project_id: &str,
        failed_cats: &[String],
        now: i64,
    ) -> AppResult<()> {
        let json = serde_json::to_string(failed_cats)?;
        self.conn
            .execute(
                "INSERT INTO session_projects(conv_hash, project_id, last_failed_cats_json, last_touched_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(conv_hash, project_id) DO UPDATE SET
                    last_failed_cats_json = excluded.last_failed_cats_json,
                    last_touched_at = excluded.last_touched_at",
                params![conv_hash, project_id, json, now],
            )
            .map_err(|e| map_sqlite_err("update_project_last_failed_cats", e))?;
        Ok(())
    }

    // === pending_cmds ===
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
        _now: i64,
    ) -> AppResult<()> {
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
        // Prune terminal acked/expired rows older than 24h so pending_cmds never accumulates unboundedly.
        let term_cut = now - 86_400;
        let _ = self.conn.execute(
            "DELETE FROM pending_cmds
             WHERE status IN ('acked', 'expired')
               AND COALESCE(NULLIF(acked_at, 0), created_at) < ?1",
            [term_cut],
        );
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

    // === coord_leases ===
    pub fn try_acquire_coord_lease_guard(
        &self,
        lease_name: &str,
        ttl_sec: i64,
        now: i64,
    ) -> AppResult<Option<CoordLeaseGuard<'_>>> {
        let tid = std::thread::current().id();
        let canon_path = std::fs::canonicalize(&self.path).unwrap_or_else(|_| self.path.clone());
        let inproc_key = format!("{}::{lease_name}", canon_path.display());
        {
            let mut map = INPROC_LEASES.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((owner, count)) = map.get_mut(&inproc_key) {
                if *owner != tid {
                    return Ok(None);
                }
                *count += 1;
                return Ok(Some(CoordLeaseGuard {
                    runtime: self,
                    lease_name: lease_name.to_string(),
                    inproc_key,
                }));
            }
            map.insert(inproc_key.clone(), (tid, 1));
        }

        match self.try_acquire_coord_lease_raw(lease_name, ttl_sec, now) {
            Ok(true) => Ok(Some(CoordLeaseGuard {
                runtime: self,
                lease_name: lease_name.to_string(),
                inproc_key,
            })),
            Ok(false) => {
                let mut map = INPROC_LEASES.lock().unwrap_or_else(|e| e.into_inner());
                map.remove(&inproc_key);
                Ok(None)
            }
            Err(e) => {
                let mut map = INPROC_LEASES.lock().unwrap_or_else(|e| e.into_inner());
                map.remove(&inproc_key);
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
    // `__global__` is intentionally not a row in `projects` (so `gc_state.project_id` FK cannot hold it);
    // persist its `GcStateRecord` transactionally in `runtime_meta` under `gc_state.__global__`.
    const GLOBAL_GC_STATE_META_KEY: &'static str = "gc_state.__global__";

    pub fn get_gc_state(&self, project_id: &str) -> AppResult<GcStateRecord> {
        if project_id == ag_mem_types::GLOBAL_PROJECT_ID {
            if let Some(raw) = self.get_meta(Self::GLOBAL_GC_STATE_META_KEY)? {
                if let Ok(mut st) = serde_json::from_str::<GcStateRecord>(&raw) {
                    st.project_id = ag_mem_types::GLOBAL_PROJECT_ID.to_string();
                    if st.dispatch_state.is_empty() {
                        st.dispatch_state = "idle".to_string();
                    }
                    return Ok(st);
                }
            }
            return Ok(GcStateRecord {
                project_id: ag_mem_types::GLOBAL_PROJECT_ID.to_string(),
                dispatch_state: "idle".to_string(),
                ..GcStateRecord::default()
            });
        }
        let row = self
            .conn()
            .query_row(
                "SELECT project_id, last_gc_at, last_audit_at, last_sweep_at, last_sweep_outcome,
                        fail_count, next_retry_at, last_outcome,
                        dispatch_state, dispatch_run_id, dispatch_conv_id, dispatched_at,
                        dispatch_pending_before, dispatch_committed_before,
                        dispatch_reason, dispatch_pre_gov_digest,
                        last_gov_digest, last_gov_settled_at, gov_no_progress_count,
                        gov_cooldown_until, updated_at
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
                "SELECT project_id, last_gc_at, last_audit_at, last_sweep_at, last_sweep_outcome,
                        fail_count, next_retry_at, last_outcome,
                        dispatch_state, dispatch_run_id, dispatch_conv_id, dispatched_at,
                        dispatch_pending_before, dispatch_committed_before,
                        dispatch_reason, dispatch_pre_gov_digest,
                        last_gov_digest, last_gov_settled_at, gov_no_progress_count,
                        gov_cooldown_until, updated_at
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
        let gst = self.get_gc_state(ag_mem_types::GLOBAL_PROJECT_ID)?;
        if gst.dispatch_state == "dispatched" {
            out.push(gst);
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
        if st.project_id == ag_mem_types::GLOBAL_PROJECT_ID {
            let mut norm = st.clone();
            norm.project_id = ag_mem_types::GLOBAL_PROJECT_ID.to_string();
            norm.dispatch_state = ds.to_string();
            norm.fail_count = norm.fail_count.max(0);
            norm.gov_no_progress_count = norm.gov_no_progress_count.max(0);
            let encoded = serde_json::to_string(&norm)?;
            return self.set_meta(Self::GLOBAL_GC_STATE_META_KEY, &encoded);
        }
        self.conn
            .execute(
                "INSERT INTO gc_state(
                    project_id, last_gc_at, last_audit_at, last_sweep_at, last_sweep_outcome,
                    fail_count, next_retry_at, last_outcome,
                    dispatch_state, dispatch_run_id, dispatch_conv_id, dispatched_at,
                    dispatch_pending_before, dispatch_committed_before,
                    dispatch_reason, dispatch_pre_gov_digest,
                    last_gov_digest, last_gov_settled_at, gov_no_progress_count,
                    gov_cooldown_until, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)
                ON CONFLICT(project_id) DO UPDATE SET
                    last_gc_at = excluded.last_gc_at,
                    last_audit_at = excluded.last_audit_at,
                    last_sweep_at = excluded.last_sweep_at,
                    last_sweep_outcome = excluded.last_sweep_outcome,
                    fail_count = excluded.fail_count,
                    next_retry_at = excluded.next_retry_at,
                    last_outcome = excluded.last_outcome,
                    dispatch_state = excluded.dispatch_state,
                    dispatch_run_id = excluded.dispatch_run_id,
                    dispatch_conv_id = excluded.dispatch_conv_id,
                    dispatched_at = excluded.dispatched_at,
                    dispatch_pending_before = excluded.dispatch_pending_before,
                    dispatch_committed_before = excluded.dispatch_committed_before,
                    dispatch_reason = excluded.dispatch_reason,
                    dispatch_pre_gov_digest = excluded.dispatch_pre_gov_digest,
                    last_gov_digest = excluded.last_gov_digest,
                    last_gov_settled_at = excluded.last_gov_settled_at,
                    gov_no_progress_count = excluded.gov_no_progress_count,
                    gov_cooldown_until = excluded.gov_cooldown_until,
                    updated_at = excluded.updated_at",
                params![
                    st.project_id,
                    st.last_gc_at,
                    st.last_audit_at,
                    st.last_sweep_at,
                    st.last_sweep_outcome,
                    st.fail_count.max(0),
                    st.next_retry_at,
                    st.last_outcome,
                    ds,
                    st.dispatch_run_id,
                    st.dispatch_conv_id,
                    st.dispatched_at,
                    st.dispatch_pending_before,
                    st.dispatch_committed_before,
                    st.dispatch_reason,
                    st.dispatch_pre_gov_digest,
                    st.last_gov_digest,
                    st.last_gov_settled_at,
                    st.gov_no_progress_count.max(0),
                    st.gov_cooldown_until,
                    st.updated_at,
                ],
            )
            .map_err(|e| map_sqlite_err("save_gc_state", e))?;
        Ok(())
    }

    /// Execute a write closure on `runtime.db` inside a `BEGIN IMMEDIATE` transaction (or `SAVEPOINT`).
    pub fn with_write_tx<T, F>(&self, name: &str, f: F) -> AppResult<T>
    where
        F: FnOnce(&RuntimeStore) -> AppResult<T>,
    {
        if self.conn.is_autocommit() {
            self.conn
                .execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| map_sqlite_err(&format!("{name}_begin"), e))?;
            match f(self) {
                Ok(v) => {
                    self.conn
                        .execute_batch("COMMIT;")
                        .map_err(|e| map_sqlite_err(&format!("{name}_commit"), e))?;
                    Ok(v)
                }
                Err(err) => {
                    let _ = self.conn.execute_batch("ROLLBACK;");
                    Err(err)
                }
            }
        } else {
            let sp: String = name
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
                .take(40)
                .collect();
            let sp = if sp.is_empty() || sp.starts_with(|c: char| c.is_ascii_digit()) {
                format!("sp_{sp}")
            } else {
                sp
            };
            self.conn
                .execute_batch(&format!("SAVEPOINT {sp};"))
                .map_err(|e| map_sqlite_err(&format!("{name}_sp_begin"), e))?;
            match f(self) {
                Ok(v) => {
                    self.conn
                        .execute_batch(&format!("RELEASE SAVEPOINT {sp};"))
                        .map_err(|e| map_sqlite_err(&format!("{name}_sp_release"), e))?;
                    Ok(v)
                }
                Err(err) => {
                    let _ = self
                        .conn
                        .execute_batch(&format!("ROLLBACK TO SAVEPOINT {sp}; RELEASE SAVEPOINT {sp};"));
                    Err(err)
                }
            }
        }
    }

    pub fn delete_gc_state(&self, project_id: &str) -> AppResult<usize> {
        if project_id == ag_mem_types::GLOBAL_PROJECT_ID {
            return self
                .conn
                .execute(
                    "DELETE FROM runtime_meta WHERE key = ?1",
                    [Self::GLOBAL_GC_STATE_META_KEY],
                )
                .map_err(|e| map_sqlite_err("delete_global_gc_state", e));
        }
        self.conn
            .execute("DELETE FROM gc_state WHERE project_id = ?1", [project_id])
            .map_err(|e| map_sqlite_err("delete_gc_state", e))
    }

    pub fn checkpoint_wal_truncate(&self) -> AppResult<()> {
        let _ = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |_| Ok(()));
        Ok(())
    }

    pub fn prune_old_runtime(&self, session_seen_days: i64, now: i64) -> AppResult<(usize, usize)> {
        let cutoff = now - session_seen_days.max(1) * 86_400;
        let term_cmd_cutoff = now - 86_400;
        let ss = self
            .conn
            .execute("DELETE FROM session_seen WHERE updated_at < ?1", [cutoff])
            .map_err(|e| map_sqlite_err("prune_session_seen", e))?;
        let _ = self
            .conn
            .execute(
                "DELETE FROM session_projects WHERE last_touched_at < ?1",
                [cutoff],
            )
            .map_err(|e| map_sqlite_err("prune_session_projects", e))?;
        let pc_term = self
            .conn
            .execute(
                "DELETE FROM pending_cmds
                 WHERE status IN ('acked', 'expired')
                   AND COALESCE(NULLIF(acked_at, 0), created_at) < ?1",
                [term_cmd_cutoff],
            )
            .map_err(|e| map_sqlite_err("prune_terminal_pending_cmds", e))?;
        let pc_old = self
            .conn
            .execute("DELETE FROM pending_cmds WHERE created_at < ?1", [cutoff])
            .map_err(|e| map_sqlite_err("prune_pending_cmds", e))?;
        Ok((ss, pc_term + pc_old))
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
        canonical_remote_hash: r.get(4)?,
        default_branch: r.get(5)?,
        vault_file: r.get(6)?,
        pending_wal_count: r.get(7)?,
        oldest_pending_ts: r.get(8)?,
        last_seen_at: r.get(9)?,
        created_at: r.get(10)?,
    })
}

fn row_to_gc_state(r: &rusqlite::Row<'_>) -> rusqlite::Result<GcStateRecord> {
    Ok(GcStateRecord {
        project_id: r.get(0)?,
        last_gc_at: r.get(1)?,
        last_audit_at: r.get(2)?,
        last_sweep_at: r.get(3)?,
        last_sweep_outcome: r.get(4)?,
        fail_count: r.get(5)?,
        next_retry_at: r.get(6)?,
        last_outcome: r.get(7)?,
        dispatch_state: r.get(8)?,
        dispatch_run_id: r.get(9)?,
        dispatch_conv_id: r.get(10)?,
        dispatched_at: r.get(11)?,
        dispatch_pending_before: r.get(12)?,
        dispatch_committed_before: r.get(13)?,
        dispatch_reason: r.get(14)?,
        dispatch_pre_gov_digest: r.get(15)?,
        last_gov_digest: r.get(16)?,
        last_gov_settled_at: r.get(17)?,
        gov_no_progress_count: r.get(18)?,
        gov_cooldown_until: r.get(19)?,
        updated_at: r.get(20)?,
    })
}

fn row_to_session_seen(r: &rusqlite::Row<'_>) -> rusqlite::Result<SessionSeenRecord> {
    Ok(SessionSeenRecord {
        conv_hash: r.get(0)?,
        is_isolated_gate: r.get::<_, i64>(1)? != 0,
        isolation_state: r.get(2)?,
        user_why: r.get(3)?,
        user_why_seq: r.get(4)?,
        transcript_inode: r.get(5)?,
        transcript_offset: r.get(6)?,
        compact_inode: r.get(7)?,
        compact_offset: r.get(8)?,
        session_turn_seq: r.get(9)?,
        last_user_input_hash: r.get(10)?,
        last_initial_steps: r.get(11)?,
        last_conclusion_hash: r.get(12)?,
        conclusion_emit_count: r.get(13)?,
        updated_at: r.get(14)?,
    })
}

fn row_to_session_project(r: &rusqlite::Row<'_>) -> rusqlite::Result<SessionProjectRecord> {
    let failed_json: String = r.get(6)?;
    let queried_json: String = r.get(7)?;
    Ok(SessionProjectRecord {
        conv_hash: r.get(0)?,
        project_id: r.get(1)?,
        edit_count: r.get(2)?,
        cmd_count: r.get(3)?,
        plan_count: r.get(4)?,
        flushed_why_seq: r.get(5)?,
        last_failed_cats: serde_json::from_str(&failed_json).unwrap_or_default(),
        queried_paths: serde_json::from_str(&queried_json).unwrap_or_default(),
        last_index_epoch: r.get(8)?,
        last_critical_epoch: r.get(9)?,
        last_index_hash: r.get(10)?,
        last_index_turn: r.get(11)?,
        last_index_step: r.get(12)?,
        last_index_ts: r.get(13)?,
        last_touched_at: r.get(14)?,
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
