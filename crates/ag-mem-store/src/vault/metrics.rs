use super::{map_sqlite_err, VaultStore};
use ag_mem_types::AppResult;
use rusqlite::params;
use std::collections::BTreeMap;

impl VaultStore {
    pub fn record_surfaced_batch(&self, memory_ids: &[String], now: i64) -> AppResult<()> {
        if memory_ids.is_empty() {
            return Ok(());
        }
        self.with_write_tx("surf_batch", |v| {
            let mut stmt = v
                .conn()
                .prepare(
                    "UPDATE memory_state
                     SET surfaced_count = surfaced_count + 1, last_surfaced_at = ?1
                     WHERE memory_id = ?2",
                )
                .map_err(|e| map_sqlite_err("surf_prep", e))?;
            for mid in memory_ids {
                stmt.execute(params![now, mid])
                    .map_err(|e| map_sqlite_err("surf_exec", e))?;
            }
            Ok(())
        })
    }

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

    pub fn record_implicit_adopt(&self, memory_ids: &[String], now: i64) -> AppResult<usize> {
        if memory_ids.is_empty() {
            return Ok(0);
        }
        let mut updated = 0usize;
        for mid in memory_ids {
            updated += self
                .conn()
                .execute(
                    "UPDATE memory_state
                     SET implicit_adopt_count = implicit_adopt_count + 1, last_feedback_at = ?1
                     WHERE memory_id = ?2",
                    params![now, mid],
                )
                .map_err(|e| map_sqlite_err("record_implicit_adopt", e))?;
        }
        Ok(updated)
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
        let pending_wal: i64 = self
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM wal_events WHERE project_id = ?1 AND processed_state = 'pending'",
                [project_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        out.insert("active".to_string(), active);
        out.insert("pinned".to_string(), pinned);
        out.insert("conflicts".to_string(), conflicts);
        out.insert("archived".to_string(), archived);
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
}
