use super::{map_sqlite_err, VaultStore};
use ag_mem_types::{AppResult, LearnedVocabEntry, PendingSurfacedItem};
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

    /// Read SQLite `PRAGMA data_version;` (read-only safe, increments on external connection commit).
    pub fn data_version(&self) -> AppResult<i64> {
        self.conn()
            .query_row("PRAGMA data_version;", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err("data_version", e))
    }

    /// Crash-ordered, strictly idempotent `surfaced_count` flush guarded by `wal_idempotency`.
    /// Returns the subset of `seq`s safely committed (either newly incremented or already applied).
    pub fn flush_surfaced_idempotent(
        &self,
        conv_hash: &str,
        items: &[PendingSurfacedItem],
        idem_ttl_sec: i64,
        now: i64,
    ) -> AppResult<Vec<i64>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let exp = now + idem_ttl_sec.max(86_400);
        self.with_write_tx("flush_surfaced_idem", |v| {
            let mut ins_idem = v
                .conn()
                .prepare(
                    "INSERT INTO wal_idempotency(idempotency_key, event_type, created_at, expires_at)
                     VALUES (?1, 'surfaced', ?2, ?3)
                     ON CONFLICT(idempotency_key) DO NOTHING",
                )
                .map_err(|e| map_sqlite_err("surf_idem_prep", e))?;
            let mut upd_state = v
                .conn()
                .prepare(
                    "UPDATE memory_state
                     SET surfaced_count = surfaced_count + 1,
                         last_surfaced_at = MAX(last_surfaced_at, ?1)
                     WHERE memory_id = ?2",
                )
                .map_err(|e| map_sqlite_err("surf_state_prep", e))?;
            let mut flushed = Vec::with_capacity(items.len());
            for it in items {
                let key = format!("surf:{conv_hash}:{}", it.seq);
                let inserted = ins_idem
                    .execute(params![key, now, exp])
                    .map_err(|e| map_sqlite_err("surf_idem_exec", e))?;
                if inserted == 1 {
                    let _ = upd_state
                        .execute(params![it.ts, it.memory_id])
                        .map_err(|e| map_sqlite_err("surf_state_exec", e))?;
                }
                flushed.push(it.seq);
            }
            Ok(flushed)
        })
    }

    pub fn list_active_learned_vocab(&self, limit: usize) -> AppResult<Vec<LearnedVocabEntry>> {
        let mut stmt = self
            .conn()
            .prepare(
                "SELECT term, kind, fts_atoms_json, target_clauses_json, support_count,
                        positive_hits, negative_hits, precision_ema, source, status,
                        created_at, updated_at
                 FROM vault_learned_vocab
                 WHERE status = 'active'
                 ORDER BY precision_ema DESC, support_count DESC, term ASC
                 LIMIT ?1",
            )
            .map_err(|e| map_sqlite_err("list_vocab_prep", e))?;
        let rows = stmt
            .query_map([limit.clamp(1, 512) as i64], |r| {
                Ok(LearnedVocabEntry {
                    term: r.get(0)?,
                    kind: r.get(1)?,
                    fts_atoms_json: r.get(2)?,
                    target_clauses_json: r.get(3)?,
                    support_count: r.get(4)?,
                    positive_hits: r.get(5)?,
                    negative_hits: r.get(6)?,
                    precision_ema: r.get(7)?,
                    source: r.get(8)?,
                    status: r.get(9)?,
                    created_at: r.get(10)?,
                    updated_at: r.get(11)?,
                })
            })
            .map_err(|e| map_sqlite_err("list_vocab_q", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| map_sqlite_err("list_vocab_row", e))?);
        }
        Ok(out)
    }

    pub fn list_all_learned_vocab(&self, limit: usize) -> AppResult<Vec<LearnedVocabEntry>> {
        let mut stmt = self
            .conn()
            .prepare(
                "SELECT term, kind, fts_atoms_json, target_clauses_json, support_count,
                        positive_hits, negative_hits, precision_ema, source, status,
                        created_at, updated_at
                 FROM vault_learned_vocab
                 ORDER BY status ASC, precision_ema DESC, support_count DESC, term ASC
                 LIMIT ?1",
            )
            .map_err(|e| map_sqlite_err("list_all_vocab_prep", e))?;
        let rows = stmt
            .query_map([limit.clamp(1, 2000) as i64], |r| {
                Ok(LearnedVocabEntry {
                    term: r.get(0)?,
                    kind: r.get(1)?,
                    fts_atoms_json: r.get(2)?,
                    target_clauses_json: r.get(3)?,
                    support_count: r.get(4)?,
                    positive_hits: r.get(5)?,
                    negative_hits: r.get(6)?,
                    precision_ema: r.get(7)?,
                    source: r.get(8)?,
                    status: r.get(9)?,
                    created_at: r.get(10)?,
                    updated_at: r.get(11)?,
                })
            })
            .map_err(|e| map_sqlite_err("list_all_vocab_q", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| map_sqlite_err("list_all_vocab_row", e))?);
        }
        Ok(out)
    }

    pub fn upsert_learned_vocab(&self, entry: &LearnedVocabEntry) -> AppResult<()> {
        self.conn()
            .execute(
                "INSERT INTO vault_learned_vocab(
                    term, kind, fts_atoms_json, target_clauses_json, support_count,
                    positive_hits, negative_hits, precision_ema, source, status,
                    created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                 ON CONFLICT(term) DO UPDATE SET
                    kind = excluded.kind,
                    fts_atoms_json = excluded.fts_atoms_json,
                    target_clauses_json = excluded.target_clauses_json,
                    support_count = excluded.support_count,
                    positive_hits = excluded.positive_hits,
                    negative_hits = excluded.negative_hits,
                    precision_ema = excluded.precision_ema,
                    source = excluded.source,
                    status = excluded.status,
                    updated_at = excluded.updated_at",
                params![
                    entry.term,
                    entry.kind,
                    entry.fts_atoms_json,
                    entry.target_clauses_json,
                    entry.support_count.max(1),
                    entry.positive_hits.max(0),
                    entry.negative_hits.max(0),
                    entry.precision_ema.clamp(0.0, 1.0),
                    entry.source,
                    entry.status,
                    entry.created_at,
                    entry.updated_at,
                ],
            )
            .map_err(|e| map_sqlite_err("upsert_learned_vocab", e))?;
        Ok(())
    }

    pub fn counts_learned_vocab(&self) -> AppResult<(i64, i64, i64)> {
        self.conn()
            .query_row(
                "SELECT
                    COALESCE(SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN status = 'candidate' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN status = 'demoted' THEN 1 ELSE 0 END), 0)
                 FROM vault_learned_vocab",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(|e| map_sqlite_err("counts_learned_vocab", e))
    }

    pub fn aggregate_memory_state_stats(&self, project_id: &str) -> AppResult<serde_json::Value> {
        let (surfaced, hits, useful, dismissed, adopted, never_surfaced, active_total): (
            i64,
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
                    COALESCE(SUM(s.surfaced_count), 0),
                    COALESCE(SUM(s.hit_count), 0),
                    COALESCE(SUM(s.useful_count), 0),
                    COALESCE(SUM(s.dismissed_count), 0),
                    COALESCE(SUM(s.implicit_adopt_count), 0),
                    COALESCE(SUM(CASE WHEN s.surfaced_count = 0 AND s.hit_count = 0 THEN 1 ELSE 0 END), 0),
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
                        r.get(6)?,
                    ))
                },
            )
            .map_err(|e| map_sqlite_err("agg_mem_state", e))?;

        let mut origin_map = serde_json::Map::new();
        {
            let mut stmt = self
                .conn()
                .prepare(
                    "SELECT m.origin, COUNT(*), COALESCE(SUM(s.surfaced_count), 0),
                            COALESCE(SUM(s.hit_count), 0), COALESCE(SUM(s.implicit_adopt_count), 0),
                            COALESCE(SUM(s.useful_count), 0), COALESCE(SUM(s.dismissed_count), 0)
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
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                    ))
                })
                .map_err(|e| map_sqlite_err("agg_origin_q", e))?;
            for r in rows.flatten() {
                origin_map.insert(
                    r.0,
                    serde_json::json!({
                        "count": r.1,
                        "surfaced": r.2,
                        "hits": r.3,
                        "adopted": r.4,
                        "useful": r.5,
                        "dismissed": r.6,
                    }),
                );
            }
        }

        Ok(serde_json::json!({
            "active_total": active_total,
            "surfaced_total": surfaced,
            "hit_total": hits,
            "useful_total": useful,
            "dismissed_total": dismissed,
            "implicit_adopt_total": adopted,
            "never_used_count": never_surfaced,
            "by_origin": origin_map,
        }))
    }
}
