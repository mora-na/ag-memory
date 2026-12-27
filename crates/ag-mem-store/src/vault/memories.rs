use super::{map_sqlite_err, VaultStore};
use ag_mem_types::{
    sha256_hex, AppError, AppResult, DriftStatus, ErrorCode, MemoryFull, MemoryKind, MemoryLayer,
    MemoryOrigin, MemoryRecord, MemoryStateRecord, MemoryStatus, Scope,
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
    pub layer: MemoryLayer,
    pub status: MemoryStatus,
    pub pinned: bool,
    pub origin: MemoryOrigin,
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
    pub verified_binding: String,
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

        self.with_write_tx("insert_memory", |v| {
            v.conn()
                .execute(
                    "INSERT INTO memories(
                        id, project_id, scope, scope_branch, kind, layer, status, pinned, origin,
                        title, summary, why_context, body, search_aliases,
                        paths_json, symbols_json, tags_json, importance, confidence,
                        supersedes_id, content_hash, created_at, updated_at
                    ) VALUES (
                        ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9,
                        ?10, ?11, ?12, ?13, ?14,
                        ?15, ?16, ?17, ?18, ?19,
                        ?20, ?21, ?22, ?22
                    )",
                    params![
                        id,
                        input.project_id,
                        input.scope.as_str(),
                        input.scope_branch,
                        input.kind.as_str(),
                        input.layer.as_str(),
                        input.status.as_str(),
                        if input.pinned { 1i64 } else { 0i64 },
                        input.origin.as_str(),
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
                        content_hash,
                        input.now,
                    ],
                )
                .map_err(|e| map_sqlite_err("insert_memory", e))?;

            let doc_id = v.conn().last_insert_rowid();

            if !input.verified_binding.is_empty() {
                v.conn()
                    .execute(
                        "UPDATE memory_state SET verified_binding = ?1, verified_at = ?2 WHERE memory_id = ?3",
                        params![input.verified_binding, input.now, id],
                    )
                    .map_err(|e| map_sqlite_err("update_initial_binding", e))?;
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

            v.get_memory(&id)?.ok_or_else(|| {
                AppError::coded(
                    ErrorCode::IndexIntegrityError,
                    "inserted memory disappeared",
                )
            })
        })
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

    /// Directly filter `layer = 'L2_SEMANTIC'` in SQL so >300 L1 rows can never crowd out L2/pinned entries.
    pub fn list_active_l2_for_gc(
        &self,
        project_id: &str,
        limit: usize,
    ) -> AppResult<Vec<MemoryFull>> {
        let sql = format!(
            "{SELECT_MEMORY_FULL}
             WHERE m.project_id = ?1 AND m.status = 'active' AND m.layer = 'L2_SEMANTIC'
             ORDER BY m.pinned DESC, m.importance DESC, m.updated_at DESC
             LIMIT ?2"
        );
        let mut stmt = self
            .conn()
            .prepare(&sql)
            .map_err(|e| map_sqlite_err("list_l2_gc_prep", e))?;
        let rows = stmt
            .query_map(params![project_id, limit as i64], row_to_memory_full)
            .map_err(|e| map_sqlite_err("list_l2_gc_q", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| map_sqlite_err("list_l2_gc_row", e))?);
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
}

pub const SELECT_MEMORY_FULL: &str = "
SELECT
    m.doc_id, m.id, m.project_id, m.scope, m.scope_branch, m.kind, m.layer, m.status, m.pinned,
    m.title, m.summary, m.why_context, m.body, m.search_aliases,
    m.paths_json, m.symbols_json, m.tags_json, m.importance, m.confidence,
    m.supersedes_id, m.content_hash, m.created_at, m.updated_at,
    s.drift_status, s.drifted_since, s.verified_at, s.verified_binding,
    s.hit_count, s.surfaced_count, s.useful_count, s.dismissed_count, s.implicit_adopt_count,
    s.last_hit_at, s.last_surfaced_at, s.last_feedback_at, s.pin_proposed_at, s.pin_proposal_reason,
    m.origin
FROM memories m
JOIN memory_state s ON s.memory_id = m.id
";

pub fn row_to_memory_full(r: &rusqlite::Row<'_>) -> rusqlite::Result<MemoryFull> {
    let scope_s: String = r.get(3)?;
    let kind_s: String = r.get(5)?;
    let layer_s: String = r.get(6)?;
    let status_s: String = r.get(7)?;
    let paths_json: String = r.get(14)?;
    let symbols_json: String = r.get(15)?;
    let tags_json: String = r.get(16)?;
    let drift_s: String = r.get(23)?;
    let origin_s: String = r.get(37)?;

    let id: String = r.get(1)?;
    let memory = MemoryRecord {
        doc_id: r.get(0)?,
        id: id.clone(),
        project_id: r.get(2)?,
        scope: Scope::from_str(&scope_s).unwrap_or(Scope::Project),
        scope_branch: r.get(4)?,
        kind: MemoryKind::from_str(&kind_s).unwrap_or(MemoryKind::Gotcha),
        layer: MemoryLayer::from_str(&layer_s).unwrap_or(MemoryLayer::L2Semantic),
        status: MemoryStatus::from_str(&status_s).unwrap_or(MemoryStatus::Active),
        pinned: r.get::<_, i64>(8)? != 0,
        origin: MemoryOrigin::from_str(&origin_s).unwrap_or(MemoryOrigin::McpAgent),
        title: r.get(9)?,
        summary: r.get(10)?,
        why_context: r.get(11)?,
        body: r.get(12)?,
        search_aliases: r.get(13)?,
        paths: serde_json::from_str(&paths_json).unwrap_or_default(),
        symbols: serde_json::from_str(&symbols_json).unwrap_or_default(),
        tags: serde_json::from_str(&tags_json).unwrap_or_default(),
        importance: r.get(17)?,
        confidence: r.get(18)?,
        supersedes_id: r.get(19)?,
        content_hash: r.get(20)?,
        created_at: r.get(21)?,
        updated_at: r.get(22)?,
    };
    let state = MemoryStateRecord {
        memory_id: id,
        drift_status: DriftStatus::from_str(&drift_s).unwrap_or(DriftStatus::Ok),
        drifted_since: r.get(24)?,
        verified_at: r.get(25)?,
        verified_binding: r.get(26)?,
        hit_count: r.get(27)?,
        surfaced_count: r.get(28)?,
        useful_count: r.get(29)?,
        dismissed_count: r.get(30)?,
        implicit_adopt_count: r.get(31)?,
        last_hit_at: r.get(32)?,
        last_surfaced_at: r.get(33)?,
        last_feedback_at: r.get(34)?,
        pin_proposed_at: r.get(35)?,
        pin_proposal_reason: r.get(36)?,
    };
    Ok(MemoryFull { memory, state })
}
