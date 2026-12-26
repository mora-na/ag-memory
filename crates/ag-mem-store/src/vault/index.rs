use super::{map_sqlite_err, VaultStore};
use ag_mem_text::{build_dedup_sig_blob, build_term_sig_blob, fts_match_terms, tokenize_text};
use ag_mem_types::{AppResult, MemoryStatus};
use rusqlite::params;

#[derive(Debug, Clone, serde::Serialize)]
pub struct FtsParityReport {
    pub fts_parity_ok: bool,
    pub active_count: i64,
    pub msi_count: i64,
    pub fts_docsize_count: i64,
    pub orphan_non_active_msi: i64,
}

impl VaultStore {
    pub fn check_fts_parity(&self) -> AppResult<FtsParityReport> {
        let active_count: i64 = self
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE status = 'active'",
                [],
                |r| r.get(0),
            )
            .map_err(|e| map_sqlite_err("parity_active", e))?;
        let msi_count: i64 = self
            .conn()
            .query_row("SELECT COUNT(*) FROM memory_search_index", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err("parity_msi", e))?;
        let fts_docsize_count: i64 = self
            .conn()
            .query_row("SELECT COUNT(*) FROM memories_fts_docsize", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err("parity_docsize", e))?;
        let orphan_non_active_msi: i64 = self
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memory_search_index idx
                 LEFT JOIN memories m ON m.doc_id = idx.doc_id
                 WHERE m.doc_id IS NULL OR m.status != 'active'",
                [],
                |r| r.get(0),
            )
            .map_err(|e| map_sqlite_err("parity_orphan", e))?;
        let fts_parity_ok = active_count == msi_count
            && msi_count == fts_docsize_count
            && orphan_non_active_msi == 0;
        Ok(FtsParityReport {
            fts_parity_ok,
            active_count,
            msi_count,
            fts_docsize_count,
            orphan_non_active_msi,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_search_index_row(
        &self,
        doc_id: i64,
        memory_id: &str,
        title: &str,
        summary: &str,
        why_context: &str,
        body: &str,
        search_aliases: &str,
        paths: &[String],
        symbols: &[String],
        tags: &[String],
    ) -> AppResult<()> {
        // Purify `idx_core`: keep distinctive module dir names + leaf filename stems only,
        // stripping generic boilerplate path segments so they don't flood BM25.
        let path_core = extract_core_path_tokens(paths);
        let core_text = format!(
            "{} {} {} {}",
            title,
            symbols.join(" "),
            path_core.join(" "),
            tags.join(" ")
        );
        let detail_text = format!("{summary} {why_context} {body} {}", paths.join(" "));

        let core_toks = tokenize_text(&core_text, true, &[]);
        let alias_toks = tokenize_text(search_aliases, true, &[]);
        let detail_toks = tokenize_text(&detail_text, true, &[]);

        let idx_core = fts_match_terms(&core_toks);
        let idx_alias = fts_match_terms(&alias_toks);
        let idx_detail = fts_match_terms(&detail_toks);
        let term_sig_blob = build_term_sig_blob(&core_toks, &alias_toks, &detail_toks);
        let dedup_sig_blob = build_dedup_sig_blob(title, summary, symbols, paths);

        self.conn()
            .execute(
                "INSERT INTO memory_search_index(
                    doc_id, memory_id, idx_core, idx_alias, idx_detail, term_sig_blob, dedup_sig_blob
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                ON CONFLICT(doc_id) DO UPDATE SET
                    memory_id = excluded.memory_id,
                    idx_core = excluded.idx_core,
                    idx_alias = excluded.idx_alias,
                    idx_detail = excluded.idx_detail,
                    term_sig_blob = excluded.term_sig_blob,
                    dedup_sig_blob = excluded.dedup_sig_blob",
                params![
                    doc_id,
                    memory_id,
                    idx_core,
                    idx_alias,
                    idx_detail,
                    term_sig_blob,
                    dedup_sig_blob,
                ],
            )
            .map_err(|e| map_sqlite_err("upsert_search_index_row", e))?;
        Ok(())
    }

    pub fn reindex_all(&self) -> AppResult<usize> {
        self.with_write_tx("reindex_all", |v| {
            v.conn()
                .execute(
                    "DELETE FROM memory_search_index WHERE doc_id NOT IN (SELECT doc_id FROM memories WHERE status = 'active')",
                    [],
                )
                .map_err(|e| map_sqlite_err("reindex_prune_inactive", e))?;
            let active = v.list_memories_by_status(None, MemoryStatus::Active, 100_000)?;
            for m in &active {
                v.upsert_search_index_row(
                    m.memory.doc_id,
                    &m.memory.id,
                    &m.memory.title,
                    &m.memory.summary,
                    &m.memory.why_context,
                    &m.memory.body,
                    &m.memory.search_aliases,
                    &m.memory.paths,
                    &m.memory.symbols,
                    &m.memory.tags,
                )?;
            }
            v.conn()
                .execute(
                    "INSERT INTO memories_fts(memories_fts) VALUES('rebuild')",
                    [],
                )
                .map_err(|e| map_sqlite_err("fts_rebuild", e))?;
            Ok(active.len())
        })
    }
}

/// Extract distinctive module directory names and leaf filename stems from repo-relative paths,
/// stripping generic boilerplate segments so `idx_core` stays high-precision.
fn extract_core_path_tokens(paths: &[String]) -> Vec<String> {
    const BOILERPLATE: &[&str] = &[
        "src", "main", "java", "com", "org", "net", "cn", "lib", "crates",
        "test", "tests", "dist", "build", "target", "node_modules", "resources",
        "static", "app", "pkg", "internal", "cmd", "mod", "index",
    ];
    let mut out = Vec::new();
    for p in paths {
        let segs: Vec<&str> = p
            .split('/')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        if segs.is_empty() {
            continue;
        }
        let last_idx = segs.len() - 1;
        for (i, seg) in segs.iter().enumerate() {
            let val = if i == last_idx {
                seg.rsplit_once('.')
                    .map(|(stem, _)| stem)
                    .unwrap_or(seg)
            } else {
                seg
            };
            let lower = val.to_ascii_lowercase();
            if lower.len() < 2 || BOILERPLATE.contains(&lower.as_str()) {
                continue;
            }
            if !out.iter().any(|x: &String| x == val) {
                out.push(val.to_string());
            }
        }
    }
    out
}
