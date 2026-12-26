use crate::fs_sec::{assert_not_symlink, enforce_file_mode_0600, ensure_dir_secure};
use crate::schema::{
    apply_common_pragmas, init_telemetry_schema, install_ro_authorizer, OpenProfile,
};
use crate::vault::map_sqlite_err;
use ag_mem_types::{now_ts, AppResult, RetentionConfig, TelemetryConfig, TelemetryEvent};
use rusqlite::{params, Connection, OpenFlags};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub struct TelemetryStore {
    conn: Connection,
}

/// Reusable single-connection telemetry writer for long-lived processes (MCP server).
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
                // Drop handle so next call reopens cleanly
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
        max_days: i64,
        max_rows: i64,
    ) -> bool {
        let ts = now_ts();
        let details_json = serde_json::to_string(details).unwrap_or_else(|_| "{}".to_string());
        let (safe_err, _) = ag_mem_text::redact_secrets(error, 500);
        let ok = self
            .conn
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
            .is_ok();
        if ok {
            let last_id = self.conn.last_insert_rowid();
            if last_id % 256 == 0 {
                let _ = self.prune(max_days, max_rows, ts);
            }
        }
        ok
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

    /// O(1)-memory pure SQL aggregation for `inspect(action="stats")`.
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
