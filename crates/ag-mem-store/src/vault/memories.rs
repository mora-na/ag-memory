use super::{map_sqlite_err, VaultStore};
use ag_mem_types::{
    sha256_hex, AnchorKind, AppError, AppResult, DriftStatus, ErrorCode, MemoryAnchorRecord,
    MemoryFull, MemoryKind, MemoryOrigin, MemoryRecord, MemoryStateRecord, MemoryStatus,
    ReconcileTicketRecord, Scope,
};
use rusqlite::{params, OptionalExtension};
use std::str::FromStr;

#[derive(Debug, Clone)]
pub struct NewMemoryInput {
    pub id: Option<String>,
    pub project_id: String,
    pub scope: Scope,
    pub scope_branch: String,
    pub kind: MemoryKind,
    pub status: MemoryStatus,
    pub pinned: bool,
    pub origin: MemoryOrigin,
    pub module_scope: String,
    pub module_scopes: Vec<(String, bool)>,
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
    pub distinct_reason: String,
    pub anchors: Vec<MemoryAnchorRecord>,
    pub now: i64,
}

impl VaultStore {
    pub fn compute_content_hash(
        kind: MemoryKind,
        title: &str,
        summary: &str,
        body: &str,
    ) -> String {
        let seed = format!(
            "{}|{}|{}|{}",
            kind.as_str(),
            title.trim().to_ascii_lowercase(),
            summary.trim().to_ascii_lowercase(),
            body.trim().to_ascii_lowercase()
        );
        sha256_hex(seed.as_bytes()).chars().take(24).collect()
    }

    pub fn generate_memory_id() -> String {
        let u = uuid::Uuid::new_v4().simple().to_string();
        format!("M-{}", &u[..10])
    }

    pub fn bump_index_epoch(&self, is_critical: bool) -> AppResult<()> {
        self.conn()
            .execute(
                "INSERT INTO vault_meta(key, value) VALUES ('index_epoch', '1')
                 ON CONFLICT(key) DO UPDATE SET value = CAST(CAST(vault_meta.value AS INTEGER) + 1 AS TEXT)",
                [],
            )
            .map_err(|e| map_sqlite_err("bump_index_epoch", e))?;
        if is_critical {
            self.conn()
                .execute(
                    "INSERT INTO vault_meta(key, value) VALUES ('critical_epoch', '1')
                     ON CONFLICT(key) DO UPDATE SET value = CAST(CAST(vault_meta.value AS INTEGER) + 1 AS TEXT)",
                    [],
                )
                .map_err(|e| map_sqlite_err("bump_critical_epoch", e))?;
        }
        Ok(())
    }

    pub fn get_vault_meta_i64(&self, key: &str) -> i64 {
        self.conn()
            .query_row(
                "SELECT value FROM vault_meta WHERE key = ?1",
                [key],
                |r| r.get::<_, String>(0),
            )
            .ok()
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0)
    }

    pub fn get_vault_meta(&self, key: &str) -> Option<String> {
        self.conn()
            .query_row(
                "SELECT value FROM vault_meta WHERE key = ?1",
                [key],
                |r| r.get::<_, String>(0),
            )
            .ok()
    }

    pub fn set_vault_meta(&self, key: &str, value: &str) -> AppResult<()> {
        self.conn()
            .execute(
                "INSERT INTO vault_meta(key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
            .map_err(|e| map_sqlite_err("set_vault_meta", e))?;
        Ok(())
    }

    pub fn insert_memory(&self, input: &NewMemoryInput) -> AppResult<MemoryFull> {
        let id = input
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(Self::generate_memory_id);
        let content_hash =
            Self::compute_content_hash(input.kind, &input.title, &input.summary, &input.body);
        let paths_json = serde_json::to_string(&input.paths)?;
        let symbols_json = serde_json::to_string(&input.symbols)?;
        let tags_json = serde_json::to_string(&input.tags)?;
        let module_scope = if input.module_scope.trim().is_empty() {
            if input.scope == Scope::Global {
                "_global".to_string()
            } else {
                "_project".to_string()
            }
        } else {
            input.module_scope.clone()
        };

        self.with_write_tx("insert_memory", |v| {
            v.conn()
                .execute(
                    "INSERT INTO memories(
                        id, project_id, scope, scope_branch, kind, status, pinned, origin,
                        module_scope, revision, title, summary, why_context, body, search_aliases,
                        paths_json, symbols_json, tags_json, importance, confidence,
                        supersedes_id, superseded_by, distinct_reason,
                        content_hash, valid_from, valid_until, created_at, updated_at
                    ) VALUES (
                        ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                        ?9, 1, ?10, ?11, ?12, ?13, ?14,
                        ?15, ?16, ?17, ?18, ?19,
                        ?20, NULL, ?21,
                        ?22, ?23, 0, ?23, ?23
                    )",
                    params![
                        id,
                        input.project_id,
                        input.scope.as_str(),
                        input.scope_branch,
                        input.kind.as_str(),
                        input.status.as_str(),
                        if input.pinned { 1i64 } else { 0i64 },
                        input.origin.as_str(),
                        module_scope,
                        input.title,
                        input.summary,
                        input.why_context,
                        input.body,
                        input.search_aliases,
                        paths_json,
                        symbols_json,
                        tags_json,
                        input.importance.clamp(1, 5),
                        input.confidence.clamp(0.0, 1.0),
                        input.supersedes_id,
                        input.distinct_reason,
                        content_hash,
                        input.now,
                    ],
                )
                .map_err(|e| map_sqlite_err("insert_memory", e))?;

            let doc_id = v.conn().last_insert_rowid();

            // Write memory_scopes rows
            if input.module_scopes.is_empty() {
                v.replace_memory_scopes(&id, &[(module_scope.clone(), true)])?;
            } else {
                v.replace_memory_scopes(&id, &input.module_scopes)?;
            }

            // Write memory_anchors rows
            if !input.anchors.is_empty() {
                v.replace_memory_anchors(&id, &input.anchors)?;
            }

            if input.status == MemoryStatus::Active {
                v.upsert_search_index_row(
                    doc_id,
                    &id,
                    &input.title,
                    &input.summary,
                    &input.why_context,
                    &input.body,
                    &input.search_aliases,
                    &input.paths,
                    &input.symbols,
                    &input.tags,
                )?;
            }

            let is_critical = input.pinned || input.status == MemoryStatus::Conflict;
            v.bump_index_epoch(is_critical)?;

            v.get_memory(&id)?.ok_or_else(|| {
                AppError::coded(
                    ErrorCode::IndexIntegrityError,
                    "inserted memory disappeared",
                )
            })
        })
    }

    pub fn replace_memory_scopes(&self, memory_id: &str, scopes: &[(String, bool)]) -> AppResult<()> {
        self.conn()
            .execute("DELETE FROM memory_scopes WHERE memory_id = ?1", [memory_id])
            .map_err(|e| map_sqlite_err("del_mem_scopes", e))?;
        let mut stmt = self
            .conn()
            .prepare(
                "INSERT INTO memory_scopes(memory_id, module_scope, is_primary)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(memory_id, module_scope) DO UPDATE SET
                    is_primary = MAX(memory_scopes.is_primary, excluded.is_primary)",
            )
            .map_err(|e| map_sqlite_err("ins_mem_scopes_prep", e))?;
        for (sc, primary) in scopes {
            if sc.trim().is_empty() {
                continue;
            }
            stmt.execute(params![memory_id, sc.trim(), i64::from(*primary)])
                .map_err(|e| map_sqlite_err("ins_mem_scopes_exec", e))?;
        }
        Ok(())
    }

    pub fn list_memory_scopes(&self, memory_id: &str) -> AppResult<Vec<(String, bool)>> {
        let mut stmt = self
            .conn()
            .prepare(
                "SELECT module_scope, is_primary FROM memory_scopes
                 WHERE memory_id = ?1 ORDER BY is_primary DESC, module_scope ASC",
            )
            .map_err(|e| map_sqlite_err("list_mem_scopes_prep", e))?;
        let rows = stmt
            .query_map([memory_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0))
            })
            .map_err(|e| map_sqlite_err("list_mem_scopes_q", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| map_sqlite_err("list_mem_scopes_row", e))?);
        }
        Ok(out)
    }

    /// Bulk-load all `memory_scopes` for active memories of `project_id` in one query
    /// (used by Zone-3 Atlas so multi-module memories appear under every real module instead of collapsing).
    pub fn list_all_active_memory_scopes(
        &self,
        project_id: &str,
    ) -> AppResult<std::collections::HashMap<String, Vec<String>>> {
        let mut stmt = self
            .conn()
            .prepare(
                "SELECT ms.memory_id, ms.module_scope
                 FROM memory_scopes ms
                 JOIN memories m ON m.id = ms.memory_id
                 WHERE m.project_id = ?1 AND m.status = 'active'
                 ORDER BY ms.is_primary DESC, ms.module_scope ASC",
            )
            .map_err(|e| map_sqlite_err("list_all_mem_scopes_prep", e))?;
        let rows = stmt
            .query_map([project_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| map_sqlite_err("list_all_mem_scopes_q", e))?;
        let mut out: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        for r in rows {
            let (mid, sc) = r.map_err(|e| map_sqlite_err("list_all_mem_scopes_row", e))?;
            out.entry(mid).or_default().push(sc);
        }
        Ok(out)
    }

    /// Fast O(1)-indexed lookup of active `gotcha` memories belonging to `module_scope`
    /// that can reside in Zone-3 Atlas (returns empty when the project has `<= 12` active memories
    /// AND the module has `<= 3` memories, because all of them already fit in Zone 1/2 Hot).
    /// Returns up to `limit` `(memory_id, title)` tuples ordered by `pinned DESC, importance DESC, updated_at DESC`.
    pub fn list_module_gotchas(
        &self,
        project_id: &str,
        module_scope: &str,
        limit: usize,
    ) -> AppResult<Vec<(String, String)>> {
        let norm = ag_mem_text::normalize_module_scope_query(module_scope);
        if norm.is_empty() {
            return Ok(Vec::new());
        }
        let (prefix_lo, prefix_hi) = ag_mem_text::module_scope_prefix_bounds(&norm);
        let total_active: i64 = self
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE project_id = ?1 AND status = 'active'",
                [project_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if total_active <= 12 {
            let mod_active: i64 = self
                .conn()
                .query_row(
                    "SELECT COUNT(DISTINCT m.id)
                     FROM memories m
                     JOIN memory_scopes ms ON ms.memory_id = m.id
                     WHERE m.project_id = ?1
                       AND m.status = 'active'
                       AND (ms.module_scope = ?2 OR (ms.module_scope >= ?3 AND ms.module_scope < ?4))",
                    params![project_id, norm, prefix_lo, prefix_hi],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if mod_active <= 3 {
                return Ok(Vec::new());
            }
        }
        let mut stmt = self
            .conn()
            .prepare(
                "SELECT DISTINCT m.id, m.title, m.pinned, m.importance, m.updated_at
                 FROM memories m
                 JOIN memory_scopes ms ON ms.memory_id = m.id
                 JOIN memory_state s ON s.memory_id = m.id
                 WHERE m.project_id = ?1
                   AND m.status = 'active'
                   AND m.kind = 'gotcha'
                   AND s.drift_status NOT IN ('path_missing', 'symbol_missing')
                   AND (ms.module_scope = ?2 OR (ms.module_scope >= ?3 AND ms.module_scope < ?4))
                 ORDER BY m.pinned DESC, m.importance DESC, m.updated_at DESC
                 LIMIT ?5",
            )
            .map_err(|e| map_sqlite_err("list_module_gotchas_prep", e))?;
        let rows = stmt
            .query_map(
                params![project_id, norm, prefix_lo, prefix_hi, limit.max(1) as i64],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .map_err(|e| map_sqlite_err("list_module_gotchas_q", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| map_sqlite_err("list_module_gotchas_row", e))?);
        }
        Ok(out)
    }

    pub fn replace_memory_anchors(
        &self,
        memory_id: &str,
        anchors: &[MemoryAnchorRecord],
    ) -> AppResult<()> {
        self.conn()
            .execute("DELETE FROM memory_anchors WHERE memory_id = ?1", [memory_id])
            .map_err(|e| map_sqlite_err("del_mem_anchors", e))?;
        if anchors.is_empty() {
            return Ok(());
        }
        let mut stmt = self
            .conn()
            .prepare(
                "INSERT INTO memory_anchors(
                    memory_id, rel_path, symbol_name, anchor_kind, block_hash, line_hint, end_line, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(memory_id, rel_path, symbol_name, anchor_kind) DO UPDATE SET
                    block_hash = excluded.block_hash,
                    line_hint = excluded.line_hint,
                    end_line = excluded.end_line,
                    updated_at = excluded.updated_at",
            )
            .map_err(|e| map_sqlite_err("ins_mem_anchors_prep", e))?;
        for a in anchors {
            stmt.execute(params![
                memory_id,
                a.rel_path,
                a.symbol_name,
                a.anchor_kind.as_str(),
                a.block_hash,
                a.line_hint,
                a.end_line,
                a.updated_at,
            ])
            .map_err(|e| map_sqlite_err("ins_mem_anchors_exec", e))?;
        }
        Ok(())
    }

    pub fn list_memory_anchors(&self, memory_id: &str) -> AppResult<Vec<MemoryAnchorRecord>> {
        let mut stmt = self
            .conn()
            .prepare(
                "SELECT anchor_id, memory_id, rel_path, symbol_name, anchor_kind, block_hash, line_hint, end_line, updated_at
                 FROM memory_anchors
                 WHERE memory_id = ?1
                 ORDER BY rel_path ASC, symbol_name ASC",
            )
            .map_err(|e| map_sqlite_err("list_anchors_prep", e))?;
        let rows = stmt
            .query_map([memory_id], |r| {
                let ak_s: String = r.get(4)?;
                Ok(MemoryAnchorRecord {
                    anchor_id: r.get(0)?,
                    memory_id: r.get(1)?,
                    rel_path: r.get(2)?,
                    symbol_name: r.get(3)?,
                    anchor_kind: AnchorKind::from_str(&ak_s).unwrap_or(AnchorKind::FileStripped),
                    block_hash: r.get(5)?,
                    line_hint: r.get(6)?,
                    end_line: r.get(7)?,
                    updated_at: r.get(8)?,
                })
            })
            .map_err(|e| map_sqlite_err("list_anchors_q", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| map_sqlite_err("list_anchors_row", e))?);
        }
        Ok(out)
    }

    // === Reconcile Tickets (Vault-local atomic CAS) ===
    pub fn insert_reconcile_ticket(&self, t: &ReconcileTicketRecord) -> AppResult<()> {
        let cand_json = serde_json::to_string(&t.candidate_ids)?;
        self.conn()
            .execute(
                "INSERT INTO reconcile_tickets(token, project_id, content_hash, candidate_ids_json, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![t.token, t.project_id, t.content_hash, cand_json, t.created_at, t.expires_at],
            )
            .map_err(|e| map_sqlite_err("ins_reconcile_ticket", e))?;
        Ok(())
    }

    pub fn find_recent_reconcile_ticket(
        &self,
        project_id: &str,
        content_hash: &str,
        now: i64,
    ) -> AppResult<Option<ReconcileTicketRecord>> {
        self.conn()
            .query_row(
                "SELECT token, project_id, content_hash, candidate_ids_json, created_at, expires_at
                 FROM reconcile_tickets
                 WHERE project_id = ?1 AND content_hash = ?2 AND expires_at > ?3
                 ORDER BY created_at DESC LIMIT 1",
                params![project_id, content_hash, now],
                |r| {
                    let cj: String = r.get(3)?;
                    Ok(ReconcileTicketRecord {
                        token: r.get(0)?,
                        project_id: r.get(1)?,
                        content_hash: r.get(2)?,
                        candidate_ids: serde_json::from_str(&cj).unwrap_or_default(),
                        created_at: r.get(4)?,
                        expires_at: r.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(|e| map_sqlite_err("find_reconcile_ticket", e))
    }

    pub fn consume_reconcile_ticket(
        &self,
        token: &str,
        project_id: &str,
        content_hash: &str,
        now: i64,
    ) -> AppResult<Option<ReconcileTicketRecord>> {
        let row = self
            .conn()
            .query_row(
                "SELECT token, project_id, content_hash, candidate_ids_json, created_at, expires_at
                 FROM reconcile_tickets
                 WHERE token = ?1 AND project_id = ?2 AND content_hash = ?3 AND expires_at > ?4",
                params![token, project_id, content_hash, now],
                |r| {
                    let cj: String = r.get(3)?;
                    Ok(ReconcileTicketRecord {
                        token: r.get(0)?,
                        project_id: r.get(1)?,
                        content_hash: r.get(2)?,
                        candidate_ids: serde_json::from_str(&cj).unwrap_or_default(),
                        created_at: r.get(4)?,
                        expires_at: r.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(|e| map_sqlite_err("consume_ticket_read", e))?;
        if row.is_some() {
            let _ = self
                .conn()
                .execute("DELETE FROM reconcile_tickets WHERE token = ?1", [token]);
        }
        Ok(row)
    }

    pub fn prune_expired_reconcile_tickets(&self, now: i64) -> AppResult<usize> {
        self.conn()
            .execute("DELETE FROM reconcile_tickets WHERE expires_at <= ?1", [now])
            .map_err(|e| map_sqlite_err("prune_reconcile_tickets", e))
    }

    pub fn get_memory(&self, id: &str) -> AppResult<Option<MemoryFull>> {
        let sql = format!("{SELECT_MEMORY_FULL} WHERE m.id = ?1");
        self.conn()
            .query_row(&sql, [id], row_to_memory_full)
            .optional()
            .map_err(|e| map_sqlite_err("get_memory", e))
    }

    pub fn list_memories_by_status(
        &self,
        project_id: Option<&str>,
        status: MemoryStatus,
        limit: usize,
    ) -> AppResult<Vec<MemoryFull>> {
        let mut out = Vec::new();
        if let Some(pid) = project_id {
            let sql = format!(
                "{SELECT_MEMORY_FULL} WHERE m.project_id = ?1 AND m.status = ?2 ORDER BY m.pinned DESC, m.updated_at DESC LIMIT ?3"
            );
            let mut stmt = self
                .conn()
                .prepare(&sql)
                .map_err(|e| map_sqlite_err("list_mem_prep", e))?;
            let rows = stmt
                .query_map(
                    params![pid, status.as_str(), limit as i64],
                    row_to_memory_full,
                )
                .map_err(|e| map_sqlite_err("list_mem_q", e))?;
            for r in rows {
                out.push(r.map_err(|e| map_sqlite_err("list_mem_row", e))?);
            }
        } else {
            let sql = format!(
                "{SELECT_MEMORY_FULL} WHERE m.status = ?1 ORDER BY m.pinned DESC, m.updated_at DESC LIMIT ?2"
            );
            let mut stmt = self
                .conn()
                .prepare(&sql)
                .map_err(|e| map_sqlite_err("list_mem_all_prep", e))?;
            let rows = stmt
                .query_map(params![status.as_str(), limit as i64], row_to_memory_full)
                .map_err(|e| map_sqlite_err("list_mem_all_q", e))?;
            for r in rows {
                out.push(r.map_err(|e| map_sqlite_err("list_mem_all_row", e))?);
            }
        }
        Ok(out)
    }

    pub fn list_active_memories_for_dream(
        &self,
        project_id: &str,
        limit: usize,
    ) -> AppResult<Vec<MemoryFull>> {
        let sql = format!(
            "{SELECT_MEMORY_FULL}
             WHERE m.project_id = ?1 AND m.status = 'active'
             ORDER BY m.pinned DESC, m.importance DESC, m.updated_at DESC
             LIMIT ?2"
        );
        let mut stmt = self
            .conn()
            .prepare(&sql)
            .map_err(|e| map_sqlite_err("list_dream_prep", e))?;
        let rows = stmt
            .query_map(params![project_id, limit as i64], row_to_memory_full)
            .map_err(|e| map_sqlite_err("list_dream_q", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| map_sqlite_err("list_dream_row", e))?);
        }
        Ok(out)
    }

    pub fn list_pinned(&self, project_id: &str, limit: usize) -> AppResult<Vec<MemoryFull>> {
        let sql = format!(
            "{SELECT_MEMORY_FULL} WHERE m.project_id = ?1 AND m.status = 'active' AND m.pinned = 1 ORDER BY m.importance DESC, m.updated_at DESC LIMIT ?2"
        );
        let mut stmt = self
            .conn()
            .prepare(&sql)
            .map_err(|e| map_sqlite_err("list_pinned_prep", e))?;
        let rows = stmt
            .query_map(params![project_id, limit as i64], row_to_memory_full)
            .map_err(|e| map_sqlite_err("list_pinned_q", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| map_sqlite_err("list_pinned_row", e))?);
        }
        Ok(out)
    }

    pub fn list_conflict_supersede_targets(&self, project_id: &str) -> AppResult<Vec<String>> {
        let mut stmt = self
            .conn()
            .prepare(
                "SELECT DISTINCT supersedes_id FROM memories
                 WHERE project_id = ?1 AND status = 'conflict' AND supersedes_id IS NOT NULL",
            )
            .map_err(|e| map_sqlite_err("list_conf_targets_prep", e))?;
        let rows = stmt
            .query_map([project_id], |r| r.get::<_, String>(0))
            .map_err(|e| map_sqlite_err("list_conf_targets_q", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| map_sqlite_err("list_conf_targets_row", e))?);
        }
        Ok(out)
    }
}

pub const SELECT_MEMORY_FULL: &str = "
SELECT
    m.doc_id, m.id, m.project_id, m.scope, m.scope_branch, m.kind, m.status, m.pinned,
    m.origin, m.module_scope, m.revision,
    m.title, m.summary, m.why_context, m.body, m.search_aliases,
    m.paths_json, m.symbols_json, m.tags_json, m.importance, m.confidence,
    m.supersedes_id, m.superseded_by, m.distinct_reason, m.content_hash,
    m.valid_from, m.valid_until, m.created_at, m.updated_at,
    s.drift_status, s.drifted_since, s.verified_at, s.last_checked_at,
    s.hit_count, s.useful_count, s.dismissed_count,
    s.last_hit_at, s.last_feedback_at, s.cold_archived_at, s.cold_archive_reason,
    s.pin_proposed_at, s.pin_proposal_reason
FROM memories m
JOIN memory_state s ON s.memory_id = m.id
";

pub fn row_to_memory_full(r: &rusqlite::Row<'_>) -> rusqlite::Result<MemoryFull> {
    let scope_s: String = r.get(3)?;
    let kind_s: String = r.get(5)?;
    let status_s: String = r.get(6)?;
    let origin_s: String = r.get(8)?;
    let paths_json: String = r.get(16)?;
    let symbols_json: String = r.get(17)?;
    let tags_json: String = r.get(18)?;
    let drift_s: String = r.get(29)?;

    let id: String = r.get(1)?;
    let memory = MemoryRecord {
        doc_id: r.get(0)?,
        id: id.clone(),
        project_id: r.get(2)?,
        scope: Scope::from_str(&scope_s).unwrap_or(Scope::Project),
        scope_branch: r.get(4)?,
        kind: MemoryKind::from_str(&kind_s).unwrap_or(MemoryKind::Gotcha),
        status: MemoryStatus::from_str(&status_s).unwrap_or(MemoryStatus::Active),
        pinned: r.get::<_, i64>(7)? != 0,
        origin: MemoryOrigin::from_str(&origin_s).unwrap_or(MemoryOrigin::McpAgent),
        module_scope: r.get(9)?,
        revision: r.get(10)?,
        title: r.get(11)?,
        summary: r.get(12)?,
        why_context: r.get(13)?,
        body: r.get(14)?,
        search_aliases: r.get(15)?,
        paths: serde_json::from_str(&paths_json).unwrap_or_default(),
        symbols: serde_json::from_str(&symbols_json).unwrap_or_default(),
        tags: serde_json::from_str(&tags_json).unwrap_or_default(),
        importance: r.get(19)?,
        confidence: r.get(20)?,
        supersedes_id: r.get(21)?,
        superseded_by: r.get(22)?,
        distinct_reason: r.get(23)?,
        content_hash: r.get(24)?,
        valid_from: r.get(25)?,
        valid_until: r.get(26)?,
        created_at: r.get(27)?,
        updated_at: r.get(28)?,
    };
    let state = MemoryStateRecord {
        memory_id: id,
        drift_status: DriftStatus::from_str(&drift_s).unwrap_or(DriftStatus::Ok),
        drifted_since: r.get(30)?,
        verified_at: r.get(31)?,
        last_checked_at: r.get(32)?,
        hit_count: r.get(33)?,
        useful_count: r.get(34)?,
        dismissed_count: r.get(35)?,
        last_hit_at: r.get(36)?,
        last_feedback_at: r.get(37)?,
        cold_archived_at: r.get(38)?,
        cold_archive_reason: r.get(39)?,
        pin_proposed_at: r.get(40)?,
        pin_proposal_reason: r.get(41)?,
    };
    Ok(MemoryFull { memory, state })
}
