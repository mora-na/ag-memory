use crate::fs_sec::{assert_not_symlink, enforce_file_mode_0600, ensure_dir_secure};
use crate::schema::{
    apply_common_pragmas, init_telemetry_schema, install_ro_authorizer, OpenProfile,
};
use crate::vault::map_sqlite_err;
use ag_mem_types::{
    now_ts, AppResult, GcRunRecord, RetentionConfig, TelemetryConfig, TelemetryEvent,
    ToolMetricRecord,
};
use rusqlite::{params, Connection, OpenFlags};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub struct TelemetryStore {
    conn: Connection,
}

pub struct TelemetryWriter {
    path: PathBuf,
    busy_timeout_ms: u64,
    max_days: i64,
    max_rows: i64,
    store: Mutex<Option<TelemetryStore>>,
}

impl TelemetryWriter {
    pub fn new(path: PathBuf, tel_cfg: &TelemetryConfig, ret_cfg: &RetentionConfig) -> Self {
        Self {
            path,
            busy_timeout_ms: tel_cfg.busy_timeout_ms,
            max_days: ret_cfg.telemetry_days,
            max_rows: ret_cfg.telemetry_max_rows,
            store: Mutex::new(None),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn log(
        &self,
        component: &str,
        action: &str,
        level: &str,
        project_id: &str,
        slug: &str,
        conv_hash: &str,
        duration_ms: f64,
        outcome: &str,
        error: &str,
        details: &serde_json::Value,
    ) {
        let Ok(mut guard) = self.store.lock() else {
            return;
        };
        if guard.is_none() {
            if let Ok(st) = TelemetryStore::open_rw(&self.path, self.busy_timeout_ms) {
                *guard = Some(st);
            }
        }
        if let Some(ref st) = *guard {
            if !st.append_event(
                component,
                action,
                level,
                project_id,
                slug,
                conv_hash,
                duration_ms,
                outcome,
                error,
                details,
                self.max_days,
                self.max_rows,
            ) {
                *guard = None;
            }
        }
    }

    pub fn log_tool_metric(&self, rec: &ToolMetricRecord) {
        let Ok(mut guard) = self.store.lock() else {
            return;
        };
        if guard.is_none() {
            if let Ok(st) = TelemetryStore::open_rw(&self.path, self.busy_timeout_ms) {
                *guard = Some(st);
            }
        }
        if let Some(ref st) = *guard {
            if !st.append_tool_metric(rec) {
                *guard = None;
            }
        }
    }

    pub fn log_gc_run(&self, rec: &GcRunRecord) {
        let Ok(mut guard) = self.store.lock() else {
            return;
        };
        if guard.is_none() {
            if let Ok(st) = TelemetryStore::open_rw(&self.path, self.busy_timeout_ms) {
                *guard = Some(st);
            }
        }
        if let Some(ref st) = *guard {
            if !st.append_gc_run(rec) {
                *guard = None;
            }
        }
    }
}

impl TelemetryStore {
    pub fn open_rw(path: &Path, busy_timeout_ms: u64) -> AppResult<Self> {
        if let Some(parent) = path.parent() {
            ensure_dir_secure(parent, 0o700)?;
        }
        assert_not_symlink(path)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)
            .map_err(|e| map_sqlite_err("open_telemetry_rw", e))?;
        let prof = OpenProfile::TelemetryRw(busy_timeout_ms);
        apply_common_pragmas(
            &conn,
            prof.vault_busy_timeout_ms(),
            prof.cache_size_kib(),
            false,
        )?;
        init_telemetry_schema(&conn)?;
        enforce_file_mode_0600(path);
        Ok(Self { conn })
    }

    pub fn open_ro(path: &Path) -> AppResult<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        assert_not_symlink(path)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)
            .map_err(|e| map_sqlite_err("open_telemetry_ro", e))?;
        let prof = OpenProfile::TelemetryRo;
        apply_common_pragmas(
            &conn,
            prof.vault_busy_timeout_ms(),
            prof.cache_size_kib(),
            true,
        )?;
        install_ro_authorizer(&conn);
        Ok(Some(Self { conn }))
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn get_interrupt_handle(&self) -> rusqlite::InterruptHandle {
        self.conn.get_interrupt_handle()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append_event(
        &self,
        component: &str,
        action: &str,
        level: &str,
        project_id: &str,
        slug: &str,
        conv_hash: &str,
        duration_ms: f64,
        outcome: &str,
        error: &str,
        details: &serde_json::Value,
        _max_days: i64,
        _max_rows: i64,
    ) -> bool {
        let ts = now_ts();
        let details_json = serde_json::to_string(details).unwrap_or_else(|_| "{}".to_string());
        let (safe_err, _) = ag_mem_text::redact_secrets(error, 500);
        self.conn
            .execute(
                "INSERT INTO events(
                    ts, component, action, level, project_id, slug, conv_hash,
                    duration_ms, outcome, error, details_json
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    ts,
                    component,
                    action,
                    level,
                    project_id,
                    slug,
                    conv_hash,
                    duration_ms,
                    outcome,
                    safe_err,
                    details_json,
                ],
            )
            .is_ok()
    }

    pub fn append_tool_metric(&self, rec: &ToolMetricRecord) -> bool {
        self.conn
            .execute(
                "INSERT INTO tool_metrics(ts, project_id, slug, conv_hash, metric_type, detail_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    rec.ts,
                    rec.project_id,
                    rec.slug,
                    rec.conv_hash,
                    rec.metric_type,
                    rec.detail_json,
                ],
            )
            .is_ok()
    }

    pub fn log_tool_metric_best_effort(
        path: &Path,
        tel_cfg: &TelemetryConfig,
        project_id: &str,
        slug: &str,
        conv_hash: &str,
        metric_type: &str,
        detail: &serde_json::Value,
    ) {
        if let Ok(store) = Self::open_rw(path, tel_cfg.busy_timeout_ms) {
            let rec = ToolMetricRecord {
                id: 0,
                ts: now_ts(),
                project_id: project_id.to_string(),
                slug: slug.to_string(),
                conv_hash: conv_hash.to_string(),
                metric_type: metric_type.to_string(),
                detail_json: serde_json::to_string(detail).unwrap_or_else(|_| "{}".to_string()),
            };
            let _ = store.append_tool_metric(&rec);
        }
    }

    pub fn append_gc_run(&self, rec: &GcRunRecord) -> bool {
        self.upsert_gc_run_dispatch(rec)
    }

    /// Pre-insert or post-spawn update of a `gc_runs` dispatch row.
    /// Preserves execution & settlement columns written during synchronous spawn!
    pub fn upsert_gc_run_dispatch(&self, rec: &GcRunRecord) -> bool {
        let (safe_err, _) = ag_mem_text::redact_secrets(&rec.error, 500);
        match self.conn.execute(
            "INSERT INTO gc_runs(
                run_id, ts, trigger_mode, decision, skip_reason_code,
                due_project_id, due_slug, pending_before, signal_score,
                completed_sessions, settled_dispatches, swept_projects,
                did_prune, did_backup, spawned,
                conversation_id, duration_ms, readiness_json, error,
                settled_at, settle_outcome, batches_committed, distilled_events,
                written_count, verified_count, rejected_count,
                verification_rejected_count, read_slices_count, post_gov_digest
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5,
                ?6, ?7, ?8, ?9,
                ?10, ?11, ?12,
                ?13, ?14, ?15,
                ?16, ?17, ?18, ?19,
                ?20, ?21, ?22, ?23,
                ?24, ?25, ?26,
                ?27, ?28, ?29
            ) ON CONFLICT(run_id) DO UPDATE SET
                decision = excluded.decision,
                skip_reason_code = excluded.skip_reason_code,
                settled_dispatches = excluded.settled_dispatches,
                swept_projects = excluded.swept_projects,
                did_prune = excluded.did_prune,
                did_backup = excluded.did_backup,
                spawned = excluded.spawned,
                conversation_id = CASE WHEN excluded.conversation_id != '' THEN excluded.conversation_id ELSE gc_runs.conversation_id END,
                duration_ms = excluded.duration_ms,
                readiness_json = excluded.readiness_json,
                error = excluded.error",
            params![
                rec.run_id,
                rec.ts,
                rec.trigger_mode,
                rec.decision,
                rec.skip_reason_code,
                rec.due_project_id,
                rec.due_slug,
                rec.pending_before.max(0),
                rec.signal_score.max(0.0),
                rec.completed_sessions.max(0),
                rec.settled_dispatches.max(0),
                rec.swept_projects.max(0),
                i64::from(rec.did_prune),
                i64::from(rec.did_backup),
                i64::from(rec.spawned),
                rec.conversation_id,
                rec.duration_ms.max(0.0),
                rec.readiness_json,
                safe_err,
                rec.settled_at.max(0),
                rec.settle_outcome,
                rec.batches_committed.max(0),
                rec.distilled_events.max(0),
                rec.written_count.max(0),
                rec.verified_count.max(0),
                rec.rejected_count.max(0),
                rec.verification_rejected_count.max(0),
                rec.read_slices_count.max(0),
                rec.post_gov_digest,
            ],
        ) {
            Ok(_) => true,
            Err(e) => {
                eprintln!(
                    "[ag-memory][telemetry] upsert_gc_run_dispatch failed (run_id={}, decision={}): {e}",
                    rec.run_id, rec.decision
                );
                false
            }
        }
    }

    pub fn log_gc_run_best_effort(path: &Path, tel_cfg: &TelemetryConfig, rec: &GcRunRecord) {
        match Self::open_rw(path, tel_cfg.busy_timeout_ms) {
            Ok(store) => {
                let _ = store.upsert_gc_run_dispatch(rec);
            }
            Err(e) => {
                eprintln!(
                    "[ag-memory][telemetry] open telemetry.db failed for gc_run {}: {e}",
                    rec.run_id
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_gc_run_batch_best_effort(
        path: &Path,
        tel_cfg: &TelemetryConfig,
        run_id: &str,
        distilled_events: i64,
        written_count: i64,
        verified_count: i64,
        rejected_count: i64,
        verification_rejected_count: i64,
        post_gov_digest: &str,
    ) {
        if run_id.is_empty() {
            return;
        }
        let Ok(store) = Self::open_rw(path, tel_cfg.busy_timeout_ms) else {
            return;
        };
        if let Err(e) = store.conn.execute(
            "UPDATE gc_runs SET
                batches_committed = batches_committed + 1,
                distilled_events = distilled_events + ?2,
                written_count = written_count + ?3,
                verified_count = verified_count + ?4,
                rejected_count = rejected_count + ?5,
                verification_rejected_count = verification_rejected_count + ?6,
                post_gov_digest = CASE WHEN ?7 != '' THEN ?7 ELSE post_gov_digest END
             WHERE run_id = ?1",
            params![
                run_id,
                distilled_events.max(0),
                written_count.max(0),
                verified_count.max(0),
                rejected_count.max(0),
                verification_rejected_count.max(0),
                post_gov_digest,
            ],
        ) {
            eprintln!("[ag-memory][telemetry] record_gc_run_batch failed (run_id={run_id}): {e}");
        }
    }

    pub fn record_gc_run_slice_best_effort(
        path: &Path,
        tel_cfg: &TelemetryConfig,
        run_id: &str,
    ) {
        if run_id.is_empty() {
            return;
        }
        let Ok(store) = Self::open_rw(path, tel_cfg.busy_timeout_ms) else {
            return;
        };
        if let Err(e) = store.conn.execute(
            "UPDATE gc_runs SET read_slices_count = read_slices_count + 1 WHERE run_id = ?1",
            [run_id],
        ) {
            eprintln!("[ag-memory][telemetry] record_gc_run_slice failed (run_id={run_id}): {e}");
        }
    }

    pub fn record_gc_run_settle_best_effort(
        path: &Path,
        tel_cfg: &TelemetryConfig,
        run_id: &str,
        settled_at: i64,
        settle_outcome: &str,
        post_gov_digest: &str,
    ) {
        if run_id.is_empty() {
            return;
        }
        let Ok(store) = Self::open_rw(path, tel_cfg.busy_timeout_ms) else {
            return;
        };
        if let Err(e) = store.conn.execute(
            "UPDATE gc_runs SET
                settled_at = ?2,
                settle_outcome = ?3,
                post_gov_digest = CASE WHEN ?4 != '' THEN ?4 ELSE post_gov_digest END
             WHERE run_id = ?1",
            params![run_id, settled_at.max(0), settle_outcome, post_gov_digest],
        ) {
            eprintln!("[ag-memory][telemetry] record_gc_run_settle failed (run_id={run_id}): {e}");
        }
    }

    pub fn summarize_tool_metrics(
        &self,
        project_id: Option<&str>,
        since_ts: i64,
    ) -> AppResult<BTreeMap<String, i64>> {
        let mut sql = String::from(
            "SELECT metric_type, COUNT(*) FROM tool_metrics WHERE ts >= ?1",
        );
        let mut binds: Vec<rusqlite::types::Value> = vec![since_ts.into()];
        if let Some(pid) = project_id {
            sql.push_str(&format!(" AND project_id = ?{}", binds.len() + 1));
            binds.push(pid.to_string().into());
        }
        sql.push_str(" GROUP BY metric_type");
        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| map_sqlite_err("sum_tool_metrics_prep", e))?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(binds), |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })
            .map_err(|e| map_sqlite_err("sum_tool_metrics_q", e))?;
        let mut out = BTreeMap::new();
        for r in rows {
            let (k, v) = r.map_err(|e| map_sqlite_err("sum_tool_metrics_row", e))?;
            out.insert(k, v);
        }
        Ok(out)
    }

    pub fn query_gc_runs(
        &self,
        project_id: Option<&str>,
        since_ts: i64,
        limit: usize,
    ) -> AppResult<Vec<GcRunRecord>> {
        let mut sql = String::from(
            "SELECT run_id, ts, trigger_mode, decision, skip_reason_code,
                    due_project_id, due_slug, pending_before, signal_score,
                    completed_sessions, settled_dispatches, swept_projects,
                    did_prune, did_backup, spawned,
                    conversation_id, duration_ms, readiness_json, error,
                    settled_at, settle_outcome, batches_committed, distilled_events,
                    written_count, verified_count, rejected_count,
                    verification_rejected_count, read_slices_count, post_gov_digest
             FROM gc_runs WHERE ts >= ?1",
        );
        let mut binds: Vec<rusqlite::types::Value> = vec![since_ts.into()];
        if let Some(pid) = project_id {
            sql.push_str(&format!(
                " AND (due_project_id = ?{} OR due_project_id = '')",
                binds.len() + 1
            ));
            binds.push(pid.to_string().into());
        }
        sql.push_str(&format!(" ORDER BY ts DESC LIMIT ?{}", binds.len() + 1));
        binds.push((limit.clamp(1, 1000) as i64).into());
        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| map_sqlite_err("q_gc_runs_prep", e))?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(binds), |r| {
                Ok(GcRunRecord {
                    run_id: r.get(0)?,
                    ts: r.get(1)?,
                    trigger_mode: r.get(2)?,
                    decision: r.get(3)?,
                    skip_reason_code: r.get(4)?,
                    due_project_id: r.get(5)?,
                    due_slug: r.get(6)?,
                    pending_before: r.get(7)?,
                    signal_score: r.get(8)?,
                    completed_sessions: r.get(9)?,
                    settled_dispatches: r.get(10)?,
                    swept_projects: r.get(11)?,
                    did_prune: r.get::<_, i64>(12)? != 0,
                    did_backup: r.get::<_, i64>(13)? != 0,
                    spawned: r.get::<_, i64>(14)? != 0,
                    conversation_id: r.get(15)?,
                    duration_ms: r.get(16)?,
                    readiness_json: r.get(17)?,
                    error: r.get(18)?,
                    settled_at: r.get(19)?,
                    settle_outcome: r.get(20)?,
                    batches_committed: r.get(21)?,
                    distilled_events: r.get(22)?,
                    written_count: r.get(23)?,
                    verified_count: r.get(24)?,
                    rejected_count: r.get(25)?,
                    verification_rejected_count: r.get(26)?,
                    read_slices_count: r.get(27)?,
                    post_gov_digest: r.get(28)?,
                })
            })
            .map_err(|e| map_sqlite_err("q_gc_runs_q", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| map_sqlite_err("q_gc_runs_row", e))?);
        }
        Ok(out)
    }

    pub fn prune_retention(&self, ret: &RetentionConfig, now: i64) -> AppResult<usize> {
        let mut deleted = self.prune(ret.telemetry_days, ret.telemetry_max_rows, now)?;
        let cut = now - ret.telemetry_days.max(7) * 86_400;
        let gc_cut = now - ret.gc_runs_days.max(7) * 86_400;
        deleted += self
            .conn
            .execute("DELETE FROM tool_metrics WHERE ts < ?1", [cut])
            .unwrap_or(0);
        deleted += self
            .conn
            .execute("DELETE FROM gc_runs WHERE ts < ?1", [gc_cut])
            .unwrap_or(0);
        if deleted > 0 {
            let _ = self.conn.execute_batch("PRAGMA incremental_vacuum(200);");
        }
        let _ = self.checkpoint_wal_truncate();
        Ok(deleted)
    }

    pub fn checkpoint_wal_truncate(&self) -> AppResult<()> {
        let _ = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |_| Ok(()));
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn log_best_effort(
        path: &Path,
        component: &str,
        action: &str,
        level: &str,
        project_id: &str,
        slug: &str,
        conv_hash: &str,
        duration_ms: f64,
        outcome: &str,
        error: &str,
        details: &serde_json::Value,
    ) {
        let def_tel = TelemetryConfig::default();
        let def_ret = RetentionConfig::default();
        Self::log_with_config(
            path,
            &def_tel,
            &def_ret,
            component,
            action,
            level,
            project_id,
            slug,
            conv_hash,
            duration_ms,
            outcome,
            error,
            details,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn log_with_config(
        path: &Path,
        tel_cfg: &TelemetryConfig,
        ret_cfg: &RetentionConfig,
        component: &str,
        action: &str,
        level: &str,
        project_id: &str,
        slug: &str,
        conv_hash: &str,
        duration_ms: f64,
        outcome: &str,
        error: &str,
        details: &serde_json::Value,
    ) {
        let Ok(store) = Self::open_rw(path, tel_cfg.busy_timeout_ms) else {
            return;
        };
        let _ = store.append_event(
            component,
            action,
            level,
            project_id,
            slug,
            conv_hash,
            duration_ms,
            outcome,
            error,
            details,
            ret_cfg.telemetry_days,
            ret_cfg.telemetry_max_rows,
        );
    }

    pub fn prune(&self, max_days: i64, max_rows: i64, now: i64) -> AppResult<usize> {
        const CHUNK: i64 = 1000;
        const MAX_CHUNKS: usize = 50;
        let cutoff = now - max_days.max(1) * 86_400;
        let mut deleted = 0usize;

        for _ in 0..MAX_CHUNKS {
            let n = self
                .conn
                .execute(
                    "DELETE FROM events WHERE id IN (SELECT id FROM events WHERE ts < ?1 LIMIT ?2)",
                    params![cutoff, CHUNK],
                )
                .map_err(|e| map_sqlite_err("telemetry_prune_age", e))?;
            deleted += n;
            if (n as i64) < CHUNK {
                break;
            }
        }

        for _ in 0..MAX_CHUNKS {
            let total: i64 = self
                .conn
                .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
                .map_err(|e| map_sqlite_err("telemetry_prune_count", e))?;
            if total <= max_rows {
                break;
            }
            let take = (total - max_rows).min(CHUNK);
            let n = self
                .conn
                .execute(
                    "DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY id ASC LIMIT ?1)",
                    [take],
                )
                .map_err(|e| map_sqlite_err("telemetry_prune_rows", e))?;
            deleted += n;
            if n == 0 {
                break;
            }
        }

        if deleted > 0 {
            let _ = self.conn.execute_batch("PRAGMA incremental_vacuum(200);");
        }
        let _ = self.checkpoint_wal_truncate();
        Ok(deleted)
    }

    pub fn query_logs(
        &self,
        days: i64,
        level: Option<&str>,
        component: Option<&str>,
        project_id: Option<&str>,
        allowed_project_ids: Option<&[String]>,
        limit: usize,
    ) -> AppResult<Vec<TelemetryEvent>> {
        let cutoff = now_ts() - days.max(1) * 86_400;
        let mut sql = String::from(
            "SELECT id, ts, component, action, level, project_id, slug, conv_hash,
                    duration_ms, outcome, error, details_json
             FROM events WHERE ts >= ?1",
        );
        let mut bind_vals: Vec<rusqlite::types::Value> = vec![cutoff.into()];
        if let Some(lv) = level {
            sql.push_str(&format!(" AND level = ?{}", bind_vals.len() + 1));
            bind_vals.push(lv.to_string().into());
        }
        if let Some(comp) = component {
            sql.push_str(&format!(" AND component = ?{}", bind_vals.len() + 1));
            bind_vals.push(comp.to_string().into());
        }
        if let Some(pid) = project_id {
            sql.push_str(&format!(" AND project_id = ?{}", bind_vals.len() + 1));
            bind_vals.push(pid.to_string().into());
        }
        if let Some(allowed) = allowed_project_ids {
            if allowed.is_empty() {
                return Ok(Vec::new());
            }
            let placeholders: Vec<String> = allowed
                .iter()
                .map(|p| {
                    bind_vals.push(p.clone().into());
                    format!("?{}", bind_vals.len())
                })
                .collect();
            sql.push_str(&format!(" AND project_id IN ({})", placeholders.join(",")));
        }
        sql.push_str(&format!(" ORDER BY id DESC LIMIT ?{}", bind_vals.len() + 1));
        bind_vals.push((limit.clamp(1, 500) as i64).into());

        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| map_sqlite_err("query_logs_prep", e))?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(bind_vals), |r| {
                Ok(TelemetryEvent {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    component: r.get(2)?,
                    action: r.get(3)?,
                    level: r.get(4)?,
                    project_id: r.get(5)?,
                    slug: r.get(6)?,
                    conv_hash: r.get(7)?,
                    duration_ms: r.get(8)?,
                    outcome: r.get(9)?,
                    error: r.get(10)?,
                    details_json: r.get(11)?,
                })
            })
            .map_err(|e| map_sqlite_err("query_logs_q", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| map_sqlite_err("query_logs_row", e))?);
        }
        Ok(out)
    }

    pub fn collect_stats(
        &self,
        days: i64,
        project_id: Option<&str>,
        allowed_project_ids: Option<&[String]>,
    ) -> AppResult<serde_json::Value> {
        let cutoff = now_ts() - days.max(1) * 86_400;
        if let Some(allowed) = allowed_project_ids {
            if allowed.is_empty() {
                return Ok(serde_json::json!({
                    "days": days,
                    "total_events": 0,
                    "error_events": 0,
                    "avg_duration_ms": 0.0,
                    "by_component": {},
                    "by_outcome": {},
                }));
            }
        }

        let mut where_sql = String::from("WHERE ts >= ?1");
        let mut base_params: Vec<rusqlite::types::Value> = vec![cutoff.into()];
        if let Some(pid) = project_id {
            where_sql.push_str(&format!(" AND project_id = ?{}", base_params.len() + 1));
            base_params.push(pid.to_string().into());
        }
        if let Some(allowed) = allowed_project_ids {
            let ph: Vec<String> = allowed
                .iter()
                .map(|p| {
                    base_params.push(p.clone().into());
                    format!("?{}", base_params.len())
                })
                .collect();
            where_sql.push_str(&format!(" AND project_id IN ({})", ph.join(",")));
        }

        let agg_sql = format!(
            "SELECT COUNT(*),
                    COALESCE(SUM(CASE WHEN level = 'error' THEN 1 ELSE 0 END), 0),
                    COALESCE(AVG(duration_ms), 0.0)
             FROM events {where_sql}"
        );
        let (total, errors, avg_ms): (i64, i64, f64) = self
            .conn
            .query_row(&agg_sql, rusqlite::params_from_iter(base_params.clone()), |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .map_err(|e| map_sqlite_err("stats_agg", e))?;

        let mut by_comp: BTreeMap<String, i64> = BTreeMap::new();
        {
            let sql = format!("SELECT component, COUNT(*) FROM events {where_sql} GROUP BY component");
            let mut stmt = self
                .conn
                .prepare(&sql)
                .map_err(|e| map_sqlite_err("stats_comp_prep", e))?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(base_params.clone()), |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                })
                .map_err(|e| map_sqlite_err("stats_comp_q", e))?;
            for r in rows {
                let (k, v) = r.map_err(|e| map_sqlite_err("stats_comp_row", e))?;
                by_comp.insert(k, v);
            }
        }

        let mut by_outcome: BTreeMap<String, i64> = BTreeMap::new();
        {
            let sql = format!("SELECT outcome, COUNT(*) FROM events {where_sql} GROUP BY outcome");
            let mut stmt = self
                .conn
                .prepare(&sql)
                .map_err(|e| map_sqlite_err("stats_out_prep", e))?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(base_params), |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                })
                .map_err(|e| map_sqlite_err("stats_out_q", e))?;
            for r in rows {
                let (k, v) = r.map_err(|e| map_sqlite_err("stats_out_row", e))?;
                by_outcome.insert(k, v);
            }
        }

        Ok(serde_json::json!({
            "days": days,
            "total_events": total,
            "error_events": errors,
            "avg_duration_ms": (avg_ms * 100.0).round() / 100.0,
            "by_component": by_comp,
            "by_outcome": by_outcome,
        }))
    }
}
