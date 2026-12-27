use super::{map_sqlite_err, VaultStore};
use ag_mem_types::AppResult;
use rusqlite::params;
use std::collections::BTreeMap;

impl VaultStore {
    pub fn record_hit_delta(&self, memory_id: &str, delta: i64, now: i64) -> AppResult<()> {
        self.conn()
            .execute(
                "UPDATE memory_state SET hit_count = hit_count + ?1, last_hit_at = MAX(last_hit_at, ?2) WHERE memory_id = ?3",
                params![delta.max(1), now, memory_id],
            )
            .map_err(|e| map_sqlite_err("record_hit_delta", e))?;
        Ok(())
    }

    pub fn record_hit(&self, memory_id: &str, now: i64) -> AppResult<()> {
        self.record_hit_delta(memory_id, 1, now)
    }

    pub fn record_hit_batch(&self, items: &[(String, i64, i64)]) -> AppResult<usize> {
        if items.is_empty() {
            return Ok(0);
        }
        self.with_write_tx("hit_batch", |v| {
            let mut stmt = v
                .conn()
                .prepare(
                    "UPDATE memory_state
                     SET hit_count = hit_count + ?1, last_hit_at = MAX(last_hit_at, ?2)
                     WHERE memory_id = ?3",
                )
                .map_err(|e| map_sqlite_err("hit_batch_prep", e))?;
            let mut n = 0usize;
            for (mid, delta, ts) in items {
                n += stmt
                    .execute(params![(*delta).max(1), ts, mid])
                    .map_err(|e| map_sqlite_err("hit_batch_exec", e))?;
            }
            Ok(n)
        })
    }

    pub fn counts_summary(&self, project_id: &str) -> AppResult<BTreeMap<String, i64>> {
        let mut out = BTreeMap::new();
        let active: i64 = self
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE project_id = ?1 AND status = 'active'",
                [project_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let cold_archived: i64 = self
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE project_id = ?1 AND status = 'cold_archived'",
                [project_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let pinned: i64 = self
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE project_id = ?1 AND status = 'active' AND pinned = 1",
                [project_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let conflicts: i64 = self
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE project_id = ?1 AND status = 'conflict'",
                [project_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let archived: i64 = self
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE project_id = ?1 AND status IN ('archived', 'superseded')",
                [project_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let unverified_ttl: i64 = self
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memories m JOIN memory_state s ON s.memory_id = m.id
                 WHERE m.project_id = ?1 AND m.status = 'active' AND s.drift_status = 'unverified_ttl'",
                [project_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let pending_wal: i64 = self
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM wal_events WHERE project_id = ?1 AND processed_state = 'pending'",
                [project_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        out.insert("active".to_string(), active);
        out.insert("cold_archived".to_string(), cold_archived);
        out.insert("pinned".to_string(), pinned);
        out.insert("conflicts".to_string(), conflicts);
        out.insert("archived".to_string(), archived);
        out.insert("unverified_ttl".to_string(), unverified_ttl);
        out.insert("pending_wal".to_string(), pending_wal);
        Ok(out)
    }

    pub fn check_integrity(&self) -> AppResult<bool> {
        let res: String = self
            .conn()
            .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err("integrity_check", e))?;
        Ok(res.eq_ignore_ascii_case("ok"))
    }

    /// Read SQLite `PRAGMA data_version;` (read-only safe, increments on external connection commit).
    pub fn data_version(&self) -> AppResult<i64> {
        self.conn()
            .query_row("PRAGMA data_version;", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err("data_version", e))
    }

    pub fn aggregate_memory_state_stats(&self, project_id: &str) -> AppResult<serde_json::Value> {
        let (hits, useful, dismissed, never_used, unverified_ttl, active_total): (
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
        ) = self
            .conn()
            .query_row(
                "SELECT
                    COALESCE(SUM(s.hit_count), 0),
                    COALESCE(SUM(s.useful_count), 0),
                    COALESCE(SUM(s.dismissed_count), 0),
                    COALESCE(SUM(CASE WHEN s.hit_count = 0 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN s.drift_status = 'unverified_ttl' THEN 1 ELSE 0 END), 0),
                    COUNT(*)
                 FROM memories m
                 JOIN memory_state s ON s.memory_id = m.id
                 WHERE m.project_id = ?1 AND m.status = 'active'",
                [project_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .map_err(|e| map_sqlite_err("agg_mem_state", e))?;

        let cold_archived: i64 = self
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE project_id = ?1 AND status = 'cold_archived'",
                [project_id],
                |r| r.get(0),
            )
            .unwrap_or(0);

        let mut origin_map = serde_json::Map::new();
        {
            let mut stmt = self
                .conn()
                .prepare(
                    "SELECT m.origin, COUNT(*),
                            COALESCE(SUM(s.hit_count), 0),
                            COALESCE(SUM(s.useful_count), 0),
                            COALESCE(SUM(s.dismissed_count), 0)
                     FROM memories m
                     JOIN memory_state s ON s.memory_id = m.id
                     WHERE m.project_id = ?1 AND m.status = 'active'
                     GROUP BY m.origin",
                )
                .map_err(|e| map_sqlite_err("agg_origin_prep", e))?;
            let rows = stmt
                .query_map([project_id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                    ))
                })
                .map_err(|e| map_sqlite_err("agg_origin_q", e))?;
            for r in rows.flatten() {
                origin_map.insert(
                    r.0,
                    serde_json::json!({
                        "count": r.1,
                        "hits": r.2,
                        "useful": r.3,
                        "dismissed": r.4,
                    }),
                );
            }
        }

        Ok(serde_json::json!({
            "active_total": active_total,
            "cold_archived_total": cold_archived,
            "unverified_ttl_total": unverified_ttl,
            "hit_total": hits,
            "useful_total": useful,
            "dismissed_total": dismissed,
            "never_used_count": never_used,
            "by_origin": origin_map,
        }))
    }
}
