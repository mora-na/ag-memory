use crate::scoring::{
    score_candidates, score_staging_hybrid, smoothed_idf, CandidateRow, QuerySlot, ScoredCandidate,
};
use ag_mem_store::VaultStore;
use ag_mem_text::{
    char_trigrams, expand_concepts_by_slot, fnv1a_64, fts_oov_pair_expr, is_cjk,
    module_scope_prefix_bounds, normalize_module_scope_query, tokenize_query, tokenize_query_slots,
    QueryTokenKind, SynonymsStore,
};
use ag_mem_types::{
    path_matches_prefix, AppResult, Config, DriftStatus, MemoryKind, MemoryStatus, Scope,
    SearchHit, StagingHit,
};
use rusqlite::params;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::str::FromStr;

#[derive(Debug, Clone, Default)]
pub struct SearchOptions {
    pub query: String,
    pub paths: Vec<String>,
    pub module_scope: Option<String>,
    pub kinds: Vec<MemoryKind>,
    pub include_cold: bool,
    pub since_ts: Option<i64>,
    pub before_ts: Option<i64>,
    pub sort_by: String,
    pub current_branch: String,
    pub default_branch: String,
    pub include_cross_branch: bool,
    pub limit: usize,
    pub project_slug: String,
    pub enable_typo_fallback: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SearchDiagnostics {
    pub query_len_chars: usize,
    pub slot_count: usize,
    pub domain_weight_total: f64,
    pub candidate_count: usize,
    pub raw_scored: Vec<ScoredCandidate>,
}

#[derive(Debug, Clone)]
pub struct SearchOutput {
    pub hits: Vec<SearchHit>,
    pub diagnostics: SearchDiagnostics,
}

fn fts_escape_token(tok: &str) -> String {
    let clean = tok.replace('"', "");
    format!("\"{clean}\"")
}

fn should_prefix(tok: &str) -> bool {
    tok.len() >= 5
        && tok.is_ascii()
        && tok.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && tok.chars().any(|c| c.is_ascii_alphabetic())
        && !tok.starts_with("v_")
}

fn build_fts_clause_for_alt_tokens(alt_clauses: &[Vec<String>]) -> Vec<String> {
    let mut out = Vec::new();
    for cl in alt_clauses {
        if cl.is_empty() {
            continue;
        }
        if cl.len() == 1 {
            out.push(fts_escape_token(&cl[0]));
        } else {
            let inner = cl
                .iter()
                .map(|t| fts_escape_token(t))
                .collect::<Vec<_>>()
                .join(" AND ");
            out.push(format!("({inner})"));
        }
    }
    out
}

fn load_doc_freq_map(vault: &VaultStore, terms: &[String]) -> HashMap<String, i64> {
    let mut map = HashMap::new();
    if terms.is_empty() {
        return map;
    }
    let placeholders = (1..=terms.len())
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!("SELECT term, doc FROM memories_fts_vocab WHERE term IN ({placeholders})");
    if let Ok(mut stmt) = vault.conn().prepare(&sql) {
        let bind: Vec<rusqlite::types::Value> = terms.iter().map(|t| t.clone().into()).collect();
        if let Ok(rows) = stmt.query_map(rusqlite::params_from_iter(bind), |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        }) {
            for row in rows.flatten() {
                map.insert(row.0, row.1);
            }
        }
    }
    map
}

/// Public MCP search entrypoint (3-layer zero-ML FTS + `OovRun` DNF + `typo_3gram` fallback).
pub fn search_vault(
    vault: &VaultStore,
    project_id: &str,
    opts: &SearchOptions,
    cfg: &Config,
    synonyms: Option<&SynonymsStore>,
    now: i64,
) -> AppResult<Vec<SearchHit>> {
    Ok(search_vault_with_diagnostics(vault, project_id, opts, cfg, synonyms, now)?.hits)
}

pub fn search_vault_with_diagnostics(
    vault: &VaultStore,
    project_id: &str,
    opts: &SearchOptions,
    cfg: &Config,
    synonyms: Option<&SynonymsStore>,
    now: i64,
) -> AppResult<SearchOutput> {
    let limit = opts.limit.clamp(1, 50);
    if opts.query.trim().is_empty() {
        let mut hits = browse_vault_without_query(vault, project_id, opts, limit, now)?;
        if opts.include_cold {
            let mut cold = search_cold_archived_like(vault, project_id, &[], opts, 5)?;
            hits.append(&mut cold);
        }
        return Ok(SearchOutput {
            hits,
            diagnostics: SearchDiagnostics::default(),
        });
    }

    let eff_query = opts.query.as_str();
    let query_slots = tokenize_query_slots(eff_query, &cfg.recall.extra_stop_words, 64);
    if query_slots.is_empty() {
        return Ok(SearchOutput {
            hits: Vec::new(),
            diagnostics: SearchDiagnostics {
                query_len_chars: opts.query.chars().count(),
                ..SearchDiagnostics::default()
            },
        });
    }

    let query_tokens: Vec<String> = query_slots.iter().map(|s| s.token.clone()).collect();
    let has_non_soft_slot = query_slots
        .iter()
        .any(|s| s.kind != QueryTokenKind::SoftGeneric);

    let n_docs: i64 = vault
        .conn()
        .query_row("SELECT COUNT(*) FROM memories_fts_docsize", [], |r| r.get(0))
        .unwrap_or(0);
    let df_map = if n_docs > 3 {
        load_doc_freq_map(vault, &query_tokens)
    } else {
        HashMap::new()
    };

    let l2_by_slot = expand_concepts_by_slot(&query_tokens);
    let l3_slots = synonyms
        .map(|s| s.expand_slots(eff_query, &query_tokens, Some(&opts.project_slug)))
        .unwrap_or_default();

    let mut folded_phrase_toks: HashSet<String> = HashSet::new();
    for pg in &l3_slots.phrase_groups {
        if pg.folded_tokens.len() > 1 {
            for t in &pg.folded_tokens {
                folded_phrase_toks.insert(t.clone());
            }
        }
    }

    let mut slots: Vec<QuerySlot> = Vec::new();
    let mut fts_parts: Vec<String> = Vec::new();
    let mut seen_fts: HashSet<String> = HashSet::new();

    for qslot in &query_slots {
        let tok = &qslot.token;
        if folded_phrase_toks.contains(tok) {
            continue;
        }
        let include_in_fts = !has_non_soft_slot || qslot.kind != QueryTokenKind::SoftGeneric;

        // Folded OOV CJK run (`L >= 3`): DNF conjunction of adjacent bigrams
        if !qslot.oov_bigrams.is_empty() {
            let mut alternatives: Vec<(Vec<u64>, f64)> = Vec::new();
            let conj_hashes: Vec<u64> = qslot
                .oov_bigrams
                .iter()
                .map(|b| fnv1a_64(b.as_bytes()))
                .collect();
            alternatives.push((conj_hashes, 1.0));
            for bg in &qslot.oov_bigrams {
                alternatives.push((vec![fnv1a_64(bg.as_bytes())], 0.45));
            }
            if include_in_fts {
                if let Some(expr) = fts_oov_pair_expr(&qslot.oov_bigrams) {
                    if seen_fts.insert(expr.clone()) {
                        fts_parts.push(expr);
                    }
                }
            }
            let df = df_map.get(tok).copied().unwrap_or(0);
            let w_idf = smoothed_idf(n_docs, df, qslot.kind);
            slots.push(QuerySlot {
                direct_token: None,
                direct_hash: None,
                is_prefix: false,
                kind: qslot.kind,
                base_weight: qslot.base_weight,
                zone_weight: 1.0,
                slot_weight: qslot.base_weight * w_idf,
                idf: w_idf,
                alternatives,
            });
            continue;
        }

        let is_pref = should_prefix(tok);
        let mut alternatives: Vec<(Vec<u64>, f64)> = Vec::new();

        for sub2 in &qslot.sub_alternatives {
            alternatives.push((vec![fnv1a_64(sub2.as_bytes())], 0.55));
            if include_in_fts {
                let esc = fts_escape_token(sub2);
                if seen_fts.insert(esc.clone()) {
                    fts_parts.push(esc);
                }
            }
        }

        if let Some(exps) = l2_by_slot.get(tok) {
            for (exp_tok, w) in exps {
                alternatives.push((vec![fnv1a_64(exp_tok.as_bytes())], *w));
                if include_in_fts {
                    let esc = fts_escape_token(exp_tok);
                    if seen_fts.insert(esc.clone()) {
                        fts_parts.push(esc);
                    }
                }
            }
        }
        if let Some(dnf_clauses) = l3_slots.by_slot.get(tok) {
            for cl in dnf_clauses {
                let hashes: Vec<u64> = cl.iter().map(|t| fnv1a_64(t.as_bytes())).collect();
                alternatives.push((hashes, 0.72));
            }
            if include_in_fts {
                for expr in build_fts_clause_for_alt_tokens(dnf_clauses) {
                    if seen_fts.insert(expr.clone()) {
                        fts_parts.push(expr);
                    }
                }
            }
        }

        if include_in_fts {
            let direct_expr = if is_pref {
                format!("{}*", fts_escape_token(tok))
            } else {
                fts_escape_token(tok)
            };
            if seen_fts.insert(direct_expr.clone()) {
                fts_parts.push(direct_expr);
            }
        }

        let df = df_map.get(tok).copied().unwrap_or(0);
        let w_idf = smoothed_idf(n_docs, df, qslot.kind);
        let slot_weight = qslot.base_weight * w_idf;

        slots.push(QuerySlot {
            direct_token: Some(tok.clone()),
            direct_hash: Some(fnv1a_64(tok.as_bytes())),
            is_prefix: is_pref,
            kind: qslot.kind,
            base_weight: qslot.base_weight,
            zone_weight: 1.0,
            slot_weight,
            idf: w_idf,
            alternatives,
        });
    }

    for pg in &l3_slots.phrase_groups {
        if pg.folded_tokens.len() <= 1 && pg.self_clauses.len() <= 1 {
            continue;
        }
        let mut alternatives: Vec<(Vec<u64>, f64)> = Vec::new();
        let self_list = if pg.self_clauses.is_empty() {
            std::slice::from_ref(&pg.folded_tokens)
        } else {
            pg.self_clauses.as_slice()
        };
        for cl in self_list {
            let hashes: Vec<u64> = cl.iter().map(|t| fnv1a_64(t.as_bytes())).collect();
            alternatives.push((hashes, 1.0));
        }
        for expr in build_fts_clause_for_alt_tokens(self_list) {
            if seen_fts.insert(expr.clone()) {
                fts_parts.push(expr);
            }
        }
        for cl in &pg.alt_clauses {
            let hashes: Vec<u64> = cl.iter().map(|t| fnv1a_64(t.as_bytes())).collect();
            alternatives.push((hashes, 0.72));
        }
        for expr in build_fts_clause_for_alt_tokens(&pg.alt_clauses) {
            if seen_fts.insert(expr.clone()) {
                fts_parts.push(expr);
            }
        }
        slots.push(QuerySlot {
            direct_token: None,
            direct_hash: None,
            is_prefix: false,
            kind: QueryTokenKind::Exact,
            base_weight: 1.0,
            zone_weight: 1.0,
            slot_weight: 1.0,
            idf: 1.0,
            alternatives,
        });
    }

    let match_expr = fts_parts.join(" OR ");
    let mut matched_via = "fts_3layer".to_string();
    let mut candidates = if !match_expr.is_empty() {
        query_fts_candidates(vault, project_id, &match_expr, opts, 80)?
    } else {
        Vec::new()
    };

    let mut typo_by_slot: BTreeMap<String, Vec<(u64, f64)>> = BTreeMap::new();
    if candidates.is_empty() && opts.enable_typo_fallback {
        let (typo_map, flat_terms) = find_vocab_typo_matches(vault, &query_tokens)?;
        if !flat_terms.is_empty() {
            let expr = flat_terms
                .iter()
                .map(|t| fts_escape_token(t))
                .collect::<Vec<_>>()
                .join(" OR ");
            candidates = query_fts_candidates(vault, project_id, &expr, opts, 40)?;
            if !candidates.is_empty() {
                matched_via = "typo_3gram".to_string();
                typo_by_slot = typo_map;
            }
        }
    }

    let domain_weight_total: f64 = slots
        .iter()
        .filter(|s| s.kind != QueryTokenKind::SoftGeneric)
        .map(|s| s.base_weight)
        .sum();
    let candidate_count = candidates.len();

    let scored = score_candidates(
        candidates,
        &slots,
        &typo_by_slot,
        n_docs,
        &opts.paths,
        &opts.current_branch,
        &opts.project_slug,
        &matched_via,
        &opts.sort_by,
        cfg,
        now,
    );

    let mut hits: Vec<SearchHit> = scored.iter().take(limit).map(|sc| sc.hit.clone()).collect();

    if opts.include_cold {
        let cold_toks = tokenize_query(eff_query, &cfg.recall.extra_stop_words);
        let mut cold_hits = search_cold_archived_like(vault, project_id, &cold_toks, opts, 5)?;
        hits.append(&mut cold_hits);
    }

    Ok(SearchOutput {
        hits,
        diagnostics: SearchDiagnostics {
            query_len_chars: opts.query.chars().count(),
            slot_count: slots.len(),
            domain_weight_total,
            candidate_count,
            raw_scored: scored,
        },
    })
}

fn query_fts_candidates(
    vault: &VaultStore,
    project_id: &str,
    match_expr: &str,
    opts: &SearchOptions,
    cap: usize,
) -> AppResult<Vec<CandidateRow>> {
    let norm_ms = opts
        .module_scope
        .as_deref()
        .map(normalize_module_scope_query)
        .filter(|s| !s.is_empty());

    let mut sql = String::from(
        "SELECT DISTINCT
            m.id, m.project_id, m.scope, m.scope_branch, m.module_scope, m.revision,
            m.kind, m.status, m.pinned,
            m.title, m.summary, m.paths_json, m.symbols_json, m.importance, m.updated_at,
            s.drift_status, s.hit_count, s.useful_count, s.dismissed_count,
            idx.term_sig_blob, idx.idx_core, idx.idx_alias, idx.idx_detail,
            bm25(memories_fts, 3.2, 2.4, 1.0) AS bm25_score
         FROM memories_fts
         JOIN memory_search_index idx ON idx.doc_id = memories_fts.rowid
         JOIN memories m ON m.doc_id = idx.doc_id
         JOIN memory_state s ON s.memory_id = m.id",
    );
    let mut bind_vals: Vec<rusqlite::types::Value> =
        vec![match_expr.to_string().into(), project_id.to_string().into()];

    if norm_ms.is_some() {
        sql.push_str(" JOIN memory_scopes ms ON ms.memory_id = m.id");
    }

    sql.push_str(
        " WHERE memories_fts MATCH ?1
           AND m.project_id = ?2
           AND m.status = 'active'",
    );

    if let Some(ms) = norm_ms {
        let p_eq = bind_vals.len() + 1;
        let p_lo = bind_vals.len() + 2;
        let p_hi = bind_vals.len() + 3;
        let (lo, hi) = module_scope_prefix_bounds(&ms);
        sql.push_str(&format!(
            " AND (ms.module_scope = ?{p_eq} OR (ms.module_scope >= ?{p_lo} AND ms.module_scope < ?{p_hi}))"
        ));
        bind_vals.push(ms.clone().into());
        bind_vals.push(lo.into());
        bind_vals.push(hi.into());
    }

    if !opts.include_cross_branch && !opts.current_branch.is_empty() && opts.current_branch != "*" {
        let def_br = if opts.default_branch.trim().is_empty() {
            "main"
        } else {
            opts.default_branch.trim()
        };
        sql.push_str(&format!(
            " AND (m.scope_branch = '*' OR m.scope_branch = ?{} OR (m.pinned = 1 AND m.scope_branch = ?{}))",
            bind_vals.len() + 1,
            bind_vals.len() + 2
        ));
        bind_vals.push(opts.current_branch.clone().into());
        bind_vals.push(def_br.to_string().into());
    }
    if let Some(since) = opts.since_ts {
        sql.push_str(&format!(" AND m.updated_at >= ?{}", bind_vals.len() + 1));
        bind_vals.push(since.into());
    }
    if let Some(before) = opts.before_ts {
        sql.push_str(&format!(" AND m.updated_at <= ?{}", bind_vals.len() + 1));
        bind_vals.push(before.into());
    }
    if !opts.kinds.is_empty() {
        let mut placeholders = Vec::new();
        for k in &opts.kinds {
            placeholders.push(format!("?{}", bind_vals.len() + 1));
            bind_vals.push(k.as_str().to_string().into());
        }
        sql.push_str(&format!(" AND m.kind IN ({})", placeholders.join(",")));
    }

    sql.push_str(&format!(
        " ORDER BY bm25_score ASC LIMIT ?{}",
        bind_vals.len() + 1
    ));
    bind_vals.push((cap as i64).into());

    let mut stmt = vault
        .conn()
        .prepare(&sql)
        .map_err(|e| ag_mem_store::map_sqlite_err("fts_search_prep", e))?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(bind_vals), row_to_candidate)
        .map_err(|e| ag_mem_store::map_sqlite_err("fts_search_q", e))?;

    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| ag_mem_store::map_sqlite_err("fts_search_row", e))?);
    }
    Ok(out)
}

/// Optional scan of up to 5 `cold_archived` entries when `include_cold = true`,
/// honoring ALL `SearchOptions` filters (`module_scope`, `kinds`, `since_ts`, `before_ts`, `scope_branch`, `paths`).
fn search_cold_archived_like(
    vault: &VaultStore,
    project_id: &str,
    tokens: &[String],
    opts: &SearchOptions,
    cap: usize,
) -> AppResult<Vec<SearchHit>> {
    let norm_ms = opts
        .module_scope
        .as_deref()
        .map(normalize_module_scope_query)
        .filter(|s| !s.is_empty());

    let mut sql = String::from(
        "SELECT DISTINCT
            m.id, m.project_id, m.scope, m.scope_branch, m.module_scope, m.revision,
            m.kind, m.status, m.pinned, m.title, m.summary, m.paths_json, m.symbols_json,
            m.importance, m.updated_at, s.drift_status
         FROM memories m
         JOIN memory_state s ON s.memory_id = m.id",
    );
    if norm_ms.is_some() {
        sql.push_str(" JOIN memory_scopes ms ON ms.memory_id = m.id");
    }
    sql.push_str(" WHERE m.project_id = ?1 AND m.status = 'cold_archived'");

    let mut binds: Vec<rusqlite::types::Value> = vec![project_id.to_string().into()];
    if let Some(ms) = norm_ms {
        let p_eq = binds.len() + 1;
        let p_lo = binds.len() + 2;
        let p_hi = binds.len() + 3;
        let (lo, hi) = module_scope_prefix_bounds(&ms);
        sql.push_str(&format!(
            " AND (ms.module_scope = ?{p_eq} OR (ms.module_scope >= ?{p_lo} AND ms.module_scope < ?{p_hi}))"
        ));
        binds.push(ms.clone().into());
        binds.push(lo.into());
        binds.push(hi.into());
    }
    if !opts.include_cross_branch && !opts.current_branch.is_empty() && opts.current_branch != "*" {
        let def_br = if opts.default_branch.trim().is_empty() {
            "main"
        } else {
            opts.default_branch.trim()
        };
        sql.push_str(&format!(
            " AND (m.scope_branch = '*' OR m.scope_branch = ?{} OR (m.pinned = 1 AND m.scope_branch = ?{}))",
            binds.len() + 1,
            binds.len() + 2
        ));
        binds.push(opts.current_branch.clone().into());
        binds.push(def_br.to_string().into());
    }
    if let Some(since) = opts.since_ts {
        sql.push_str(&format!(" AND m.updated_at >= ?{}", binds.len() + 1));
        binds.push(since.into());
    }
    if let Some(before) = opts.before_ts {
        sql.push_str(&format!(" AND m.updated_at <= ?{}", binds.len() + 1));
        binds.push(before.into());
    }
    if !opts.kinds.is_empty() {
        let mut ph = Vec::new();
        for k in &opts.kinds {
            ph.push(format!("?{}", binds.len() + 1));
            binds.push(k.as_str().to_string().into());
        }
        sql.push_str(&format!(" AND m.kind IN ({})", ph.join(",")));
    }
    if !tokens.is_empty() {
        let mut ors = Vec::new();
        for tok in tokens.iter().take(6) {
            let escaped = tok
                .to_ascii_lowercase()
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            let p = format!("%{escaped}%");
            let idx = binds.len() + 1;
            ors.push(format!(
                "(LOWER(m.title) LIKE ?{idx} ESCAPE '\\' OR LOWER(m.summary) LIKE ?{idx} ESCAPE '\\' OR LOWER(m.search_aliases) LIKE ?{idx} ESCAPE '\\')"
            ));
            binds.push(p.into());
        }
        sql.push_str(&format!(" AND ({})", ors.join(" OR ")));
    }
    let sql_limit = if opts.paths.is_empty() {
        cap.min(5)
    } else {
        cap.min(5) * 4
    };
    sql.push_str(&format!(" ORDER BY m.updated_at DESC LIMIT ?{}", binds.len() + 1));
    binds.push((sql_limit as i64).into());

    let mut stmt = vault
        .conn()
        .prepare(&sql)
        .map_err(|e| ag_mem_store::map_sqlite_err("cold_search_prep", e))?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(binds), |r| {
            let scope_s: String = r.get(2)?;
            let kind_s: String = r.get(6)?;
            let status_s: String = r.get(7)?;
            let paths_json: String = r.get(11)?;
            let symbols_json: String = r.get(12)?;
            let drift_s: String = r.get(15)?;
            let raw_title: String = r.get(9)?;
            let title = if raw_title.starts_with("[COLD-ARCHIVED]") {
                raw_title
            } else {
                format!("[COLD-ARCHIVED] {raw_title}")
            };
            Ok(SearchHit {
                id: r.get(0)?,
                project_id: r.get(1)?,
                scope: Scope::from_str(&scope_s).unwrap_or(Scope::Project),
                slug: opts.project_slug.clone(),
                scope_branch: r.get(3)?,
                module_scope: r.get(4)?,
                revision: r.get(5)?,
                kind: MemoryKind::from_str(&kind_s).unwrap_or(MemoryKind::Gotcha),
                status: MemoryStatus::from_str(&status_s).unwrap_or(MemoryStatus::ColdArchived),
                pinned: r.get::<_, i64>(8)? != 0,
                title,
                summary: r.get(10)?,
                paths: serde_json::from_str(&paths_json).unwrap_or_default(),
                symbols: serde_json::from_str(&symbols_json).unwrap_or_default(),
                importance: r.get(13)?,
                updated_at: r.get(14)?,
                drift_status: DriftStatus::from_str(&drift_s).unwrap_or(DriftStatus::Ok),
                score: 0.25,
                coverage: 0.0,
                domain_weight: 0.0,
                matched_via: "cold_archived".to_string(),
            })
        })
        .map_err(|e| ag_mem_store::map_sqlite_err("cold_search_q", e))?;
    let mut out = Vec::new();
    for r in rows {
        let hit = r.map_err(|e| ag_mem_store::map_sqlite_err("cold_search_row", e))?;
        if !opts.paths.is_empty() {
            let matched = opts.paths.iter().any(|qp| {
                hit.paths
                    .iter()
                    .any(|mp| path_matches_prefix(mp, qp) || path_matches_prefix(qp, mp))
            });
            if !matched {
                continue;
            }
        }
        out.push(hit);
        if out.len() >= cap.min(5) {
            break;
        }
    }
    Ok(out)
}

fn browse_vault_without_query(
    vault: &VaultStore,
    project_id: &str,
    opts: &SearchOptions,
    limit: usize,
    now: i64,
) -> AppResult<Vec<SearchHit>> {
    let norm_ms = opts
        .module_scope
        .as_deref()
        .map(normalize_module_scope_query)
        .filter(|s| !s.is_empty());

    let mut sql = String::from(
        "SELECT DISTINCT
            m.id, m.project_id, m.scope, m.scope_branch, m.module_scope, m.revision,
            m.kind, m.status, m.pinned,
            m.title, m.summary, m.paths_json, m.symbols_json, m.importance, m.updated_at,
            s.drift_status
         FROM memories m
         JOIN memory_state s ON s.memory_id = m.id",
    );
    let mut bind_vals: Vec<rusqlite::types::Value> = vec![project_id.to_string().into()];

    if norm_ms.is_some() {
        sql.push_str(" JOIN memory_scopes ms ON ms.memory_id = m.id");
    }

    sql.push_str(" WHERE m.project_id = ?1 AND m.status = 'active'");

    if let Some(ms) = norm_ms {
        let p_eq = bind_vals.len() + 1;
        let p_lo = bind_vals.len() + 2;
        let p_hi = bind_vals.len() + 3;
        let (lo, hi) = module_scope_prefix_bounds(&ms);
        sql.push_str(&format!(
            " AND (ms.module_scope = ?{p_eq} OR (ms.module_scope >= ?{p_lo} AND ms.module_scope < ?{p_hi}))"
        ));
        bind_vals.push(ms.clone().into());
        bind_vals.push(lo.into());
        bind_vals.push(hi.into());
    }

    if !opts.include_cross_branch && !opts.current_branch.is_empty() && opts.current_branch != "*" {
        let def_br = if opts.default_branch.trim().is_empty() {
            "main"
        } else {
            opts.default_branch.trim()
        };
        sql.push_str(&format!(
            " AND (m.scope_branch = '*' OR m.scope_branch = ?{} OR (m.pinned = 1 AND m.scope_branch = ?{}))",
            bind_vals.len() + 1,
            bind_vals.len() + 2
        ));
        bind_vals.push(opts.current_branch.clone().into());
        bind_vals.push(def_br.to_string().into());
    }
    if let Some(since) = opts.since_ts {
        sql.push_str(&format!(" AND m.updated_at >= ?{}", bind_vals.len() + 1));
        bind_vals.push(since.into());
    }
    if let Some(before) = opts.before_ts {
        sql.push_str(&format!(" AND m.updated_at <= ?{}", bind_vals.len() + 1));
        bind_vals.push(before.into());
    }
    if !opts.kinds.is_empty() {
        let mut ph = Vec::new();
        for k in &opts.kinds {
            ph.push(format!("?{}", bind_vals.len() + 1));
            bind_vals.push(k.as_str().to_string().into());
        }
        sql.push_str(&format!(" AND m.kind IN ({})", ph.join(",")));
    }

    if opts.sort_by == "recent" {
        sql.push_str(" ORDER BY m.updated_at DESC, m.pinned DESC, m.importance DESC");
    } else {
        sql.push_str(" ORDER BY m.pinned DESC, m.importance DESC, m.updated_at DESC");
    }
    if opts.paths.is_empty() {
        sql.push_str(&format!(" LIMIT ?{}", bind_vals.len() + 1));
        bind_vals.push((limit as i64).into());
    }

    let mut stmt = vault
        .conn()
        .prepare(&sql)
        .map_err(|e| ag_mem_store::map_sqlite_err("browse_prep", e))?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(bind_vals), |r| {
            let scope_s: String = r.get(2)?;
            let kind_s: String = r.get(6)?;
            let status_s: String = r.get(7)?;
            let paths_json: String = r.get(11)?;
            let symbols_json: String = r.get(12)?;
            let drift_s: String = r.get(15)?;
            let pinned = r.get::<_, i64>(8)? != 0;
            let importance: i64 = r.get(13)?;
            let updated_at: i64 = r.get(14)?;
            let drift_status = DriftStatus::from_str(&drift_s).unwrap_or(DriftStatus::Ok);
            let kind = MemoryKind::from_str(&kind_s).unwrap_or(MemoryKind::Gotcha);
            let age_days = ((now - updated_at).max(0) as f64) / 86_400.0;
            let recency = 1.0 / (1.0 + age_days / 90.0);
            let kind_bonus = match kind {
                MemoryKind::Gotcha => 0.04,
                MemoryKind::Decision => 0.03,
                MemoryKind::Convention => 0.02,
                _ => 0.0,
            };
            let drift_pen = match drift_status {
                DriftStatus::PathMissing | DriftStatus::SymbolMissing => 0.12,
                DriftStatus::SymbolModified => 0.06,
                DriftStatus::UnverifiedTtl => 0.08,
                DriftStatus::FileModified => 0.02,
                DriftStatus::Ok => 0.0,
            };
            let browse_score = (0.50
                + if pinned { 0.15 } else { 0.0 }
                + ((importance.clamp(1, 5) - 3) as f64) * 0.04
                + 0.05 * recency
                + kind_bonus
                - drift_pen)
                .clamp(0.10, 0.95);
            Ok(SearchHit {
                id: r.get(0)?,
                project_id: r.get(1)?,
                scope: Scope::from_str(&scope_s).unwrap_or(Scope::Project),
                slug: opts.project_slug.clone(),
                scope_branch: r.get(3)?,
                module_scope: r.get(4)?,
                revision: r.get(5)?,
                kind,
                status: MemoryStatus::from_str(&status_s).unwrap_or(MemoryStatus::Active),
                pinned,
                title: r.get(9)?,
                summary: r.get(10)?,
                paths: serde_json::from_str(&paths_json).unwrap_or_default(),
                symbols: serde_json::from_str(&symbols_json).unwrap_or_default(),
                importance,
                updated_at,
                drift_status,
                score: (browse_score * 10_000.0).round() / 10_000.0,
                coverage: 1.0,
                domain_weight: 0.0,
                matched_via: "filter_browse".to_string(),
            })
        })
        .map_err(|e| ag_mem_store::map_sqlite_err("browse_q", e))?;

    let mut out = Vec::new();
    for r in rows {
        let hit = r.map_err(|e| ag_mem_store::map_sqlite_err("browse_row", e))?;
        if !opts.paths.is_empty() {
            let matched = opts.paths.iter().any(|qp| {
                hit.paths
                    .iter()
                    .any(|mp| path_matches_prefix(mp, qp) || path_matches_prefix(qp, mp))
            });
            if !matched {
                continue;
            }
        }
        out.push(hit);
        if out.len() >= limit {
            break;
        }
    }
    Ok(out)
}

type TypoSlotMatches = BTreeMap<String, Vec<(u64, f64)>>;

fn find_vocab_typo_matches(
    vault: &VaultStore,
    query_tokens: &[String],
) -> AppResult<(TypoSlotMatches, Vec<String>)> {
    let ascii_q: Vec<(&String, BTreeSet<String>, usize)> = query_tokens
        .iter()
        .filter(|t| t.is_ascii() && !t.starts_with("v_") && !t.starts_with("u_") && t.len() >= 4)
        .map(|t| (t, char_trigrams(t), t.len()))
        .filter(|(_, g, _)| !g.is_empty())
        .collect();

    let cjk_q: Vec<(&String, BTreeSet<String>, usize)> = query_tokens
        .iter()
        .filter(|t| {
            !t.is_ascii()
                && !t.starts_with("u_")
                && t.chars().any(is_cjk)
                && t.chars().count() >= 3
        })
        .map(|t| (t, char_trigrams(t), t.chars().count()))
        .collect();

    let mut by_slot: BTreeMap<String, BTreeMap<String, f64>> = BTreeMap::new();

    if !ascii_q.is_empty() {
        let min_len = ascii_q
            .iter()
            .map(|x| x.2)
            .min()
            .unwrap_or(4)
            .saturating_sub(2)
            .max(3) as i64;
        let max_len = (ascii_q.iter().map(|x| x.2).max().unwrap_or(16) + 2) as i64;
        let mut stmt = vault
            .conn()
            .prepare(
                "SELECT term FROM memories_fts_vocab
                 WHERE doc > 0 AND term >= '0' AND term < '{'
                   AND length(term) BETWEEN ?1 AND ?2
                 LIMIT 12000",
            )
            .map_err(|e| ag_mem_store::map_sqlite_err("vocab_typo_ascii_prep", e))?;
        let rows = stmt
            .query_map(params![min_len, max_len], |r| r.get::<_, String>(0))
            .map_err(|e| ag_mem_store::map_sqlite_err("vocab_typo_ascii_q", e))?;
        for row in rows {
            let term = row.map_err(|e| ag_mem_store::map_sqlite_err("vocab_typo_row", e))?;
            if term.starts_with("v_") || term.starts_with("u_") {
                continue;
            }
            let t_grams = char_trigrams(&term);
            if t_grams.is_empty() {
                continue;
            }
            for (qtok, q_grams, _) in &ascii_q {
                let inter = q_grams.intersection(&t_grams).count();
                if inter == 0 {
                    continue;
                }
                let union = q_grams.len() + t_grams.len() - inter;
                let jac = inter as f64 / union.max(1) as f64;
                let lev_ok = simple_edit_distance(qtok, &term) <= 2;
                if jac >= 0.35 || (lev_ok && jac >= 0.20) {
                    let score = (jac.max(0.45) * 0.70).min(0.65);
                    let entry = by_slot
                        .entry((*qtok).clone())
                        .or_default()
                        .entry(term.clone())
                        .or_insert(0.0);
                    if score > *entry {
                        *entry = score;
                    }
                }
            }
        }
    }

    if !cjk_q.is_empty() {
        let min_len = cjk_q
            .iter()
            .map(|x| x.2)
            .min()
            .unwrap_or(3)
            .saturating_sub(1)
            .max(3) as i64;
        let max_len = (cjk_q.iter().map(|x| x.2).max().unwrap_or(6) + 1) as i64;
        let mut stmt = vault
            .conn()
            .prepare(
                "SELECT term FROM memories_fts_vocab
                 WHERE doc > 0 AND term >= '㐀'
                   AND length(term) BETWEEN ?1 AND ?2
                 LIMIT 12000",
            )
            .map_err(|e| ag_mem_store::map_sqlite_err("vocab_typo_cjk_prep", e))?;
        let rows = stmt
            .query_map(params![min_len, max_len], |r| r.get::<_, String>(0))
            .map_err(|e| ag_mem_store::map_sqlite_err("vocab_typo_cjk_q", e))?;
        for row in rows {
            let term = row.map_err(|e| ag_mem_store::map_sqlite_err("vocab_typo_cjk_row", e))?;
            let t_chars: Vec<char> = term.chars().collect();
            if t_chars.len() < 3 {
                continue;
            }
            let t_set: BTreeSet<char> = t_chars.iter().copied().collect();
            for (qtok, q_grams, q_len) in &cjk_q {
                if *q_len == 3 {
                    let q_set: BTreeSet<char> = qtok.chars().collect();
                    let shared = q_set.intersection(&t_set).count();
                    if shared + 1 >= (*q_len).max(t_chars.len())
                        && simple_edit_distance(qtok, &term) <= 1
                    {
                        let entry = by_slot
                            .entry((*qtok).clone())
                            .or_default()
                            .entry(term.clone())
                            .or_insert(0.0);
                        if 0.62 > *entry {
                            *entry = 0.62;
                        }
                    }
                } else {
                    let t_grams = char_trigrams(&term);
                    if t_grams.is_empty() {
                        continue;
                    }
                    let inter = q_grams.intersection(&t_grams).count();
                    if inter == 0 {
                        continue;
                    }
                    let union = q_grams.len() + t_grams.len() - inter;
                    let jac = inter as f64 / union.max(1) as f64;
                    if jac >= 0.35 || simple_edit_distance(qtok, &term) <= 2 {
                        let score = (jac.max(0.45) * 0.70).min(0.65);
                        let entry = by_slot
                            .entry((*qtok).clone())
                            .or_default()
                            .entry(term.clone())
                            .or_insert(0.0);
                        if score > *entry {
                            *entry = score;
                        }
                    }
                }
            }
        }
    }

    let mut per_slot: BTreeMap<String, Vec<(u64, f64)>> = BTreeMap::new();
    let mut flat_set: BTreeSet<String> = BTreeSet::new();
    for (slot_key, terms_map) in by_slot {
        let mut ranked: Vec<(String, f64)> = terms_map.into_iter().collect();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1));
        ranked.truncate(4);
        let hashes: Vec<(u64, f64)> = ranked
            .iter()
            .map(|(t, w)| {
                flat_set.insert(t.clone());
                (fnv1a_64(t.as_bytes()), *w)
            })
            .collect();
        if !hashes.is_empty() {
            per_slot.insert(slot_key, hashes);
        }
    }

    Ok((per_slot, flat_set.into_iter().collect()))
}

fn simple_edit_distance(a: &str, b: &str) -> usize {
    let ac: Vec<char> = a.chars().collect();
    let bc: Vec<char> = b.chars().collect();
    if ac.len().abs_diff(bc.len()) > 2 {
        return 3;
    }
    let mut prev: Vec<usize> = (0..=bc.len()).collect();
    let mut curr = vec![0usize; bc.len() + 1];
    for (i, &ca) in ac.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in bc.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[bc.len()]
}

pub fn search_staging(
    vault: &VaultStore,
    project_id: &str,
    slug: &str,
    query: &str,
    limit: usize,
    extra_stop_words: &[String],
) -> AppResult<Vec<StagingHit>> {
    search_staging_scoped_with_paths(
        vault,
        project_id,
        slug,
        query,
        &[],
        "*",
        true,
        limit,
        extra_stop_words,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn search_staging_scoped(
    vault: &VaultStore,
    project_id: &str,
    slug: &str,
    query: &str,
    current_branch: &str,
    include_cross_branch: bool,
    limit: usize,
    extra_stop_words: &[String],
) -> AppResult<Vec<StagingHit>> {
    search_staging_scoped_with_paths(
        vault,
        project_id,
        slug,
        query,
        &[],
        current_branch,
        include_cross_branch,
        limit,
        extra_stop_words,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn search_staging_scoped_with_paths(
    vault: &VaultStore,
    project_id: &str,
    slug: &str,
    query: &str,
    query_paths: &[String],
    current_branch: &str,
    include_cross_branch: bool,
    limit: usize,
    extra_stop_words: &[String],
) -> AppResult<Vec<StagingHit>> {
    let q_slots = tokenize_query_slots(query, extra_stop_words, 48);
    if q_slots.is_empty() {
        return Ok(Vec::new());
    }
    let q_toks: Vec<String> = q_slots.iter().map(|s| s.token.clone()).collect();
    let has_non_soft = q_slots.iter().any(|s| s.kind != QueryTokenKind::SoftGeneric);
    let l2 = expand_concepts_by_slot(&q_toks);
    let mut fts_parts: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for s in &q_slots {
        if has_non_soft && s.kind == QueryTokenKind::SoftGeneric {
            continue;
        }
        let e = fts_escape_token(&s.token);
        if seen.insert(e.clone()) {
            fts_parts.push(e);
        }
    }
    for exps in l2.into_values() {
        for (t, _) in exps {
            let e = fts_escape_token(&t);
            if seen.insert(e.clone()) {
                fts_parts.push(e);
            }
        }
    }
    let match_expr = fts_parts.join(" OR ");
    if match_expr.is_empty() {
        return Ok(Vec::new());
    }

    let n_episodes: i64 = vault
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM wal_episodes WHERE project_id = ?1 AND event_count > 0",
            [project_id],
            |r| r.get(0),
        )
        .unwrap_or(0);

    let mut sql = String::from(
        "SELECT
            e.episode_id, e.project_id, e.scope_branch, e.title, e.summary,
            e.idx_text, e.paths_json, e.updated_at, bm25(wal_staging_fts, 3.0, 2.0, 1.0) AS score
         FROM wal_staging_fts
         JOIN wal_episodes e ON e.episode_id = wal_staging_fts.rowid
         WHERE wal_staging_fts MATCH ?1
           AND e.project_id = ?2
           AND e.event_count > 0",
    );
    let mut bind_vals: Vec<rusqlite::types::Value> =
        vec![match_expr.into(), project_id.to_string().into()];
    if !include_cross_branch && !current_branch.is_empty() && current_branch != "*" {
        sql.push_str(&format!(
            " AND (e.scope_branch = '*' OR e.scope_branch = ?{})",
            bind_vals.len() + 1
        ));
        bind_vals.push(current_branch.to_string().into());
    }
    sql.push_str(&format!(
        " ORDER BY score ASC LIMIT ?{}",
        bind_vals.len() + 1
    ));
    bind_vals.push((limit as i64).into());

    let q_tok_set: HashSet<&str> = q_toks.iter().map(String::as_str).collect();
    let total_q = q_tok_set.len().max(1) as f64;
    let mut stmt = vault
        .conn()
        .prepare(&sql)
        .map_err(|e| ag_mem_store::map_sqlite_err("staging_search_prep", e))?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(bind_vals), |r| {
            let ep_id: i64 = r.get(0)?;
            let idx_text: String = r.get(5)?;
            let paths_json: String = r.get(6)?;
            let raw_bm25: f64 = r.get(8)?;
            let paths: Vec<String> = serde_json::from_str(&paths_json).unwrap_or_default();
            let ep_toks: HashSet<String> = idx_text
                .split_whitespace()
                .map(|s| s.to_ascii_lowercase())
                .collect();
            let matched = q_tok_set
                .iter()
                .filter(|t| ep_toks.contains(&t.to_ascii_lowercase()))
                .count() as f64;
            let staging_cov = (matched / total_q).clamp(0.0, 1.0);
            let path_hit = !query_paths.is_empty()
                && query_paths.iter().any(|qp| {
                    paths
                        .iter()
                        .any(|mp| path_matches_prefix(mp, qp) || path_matches_prefix(qp, mp))
                });
            let norm_score = score_staging_hybrid(n_episodes, raw_bm25, staging_cov, path_hit);
            Ok(StagingHit {
                wal_id: format!("WAL-{ep_id}"),
                episode_id: ep_id,
                project_id: r.get(1)?,
                slug: slug.to_string(),
                scope_branch: r.get(2)?,
                title: r.get(3)?,
                summary: r.get(4)?,
                paths,
                score: (norm_score * 10_000.0).round() / 10_000.0,
                updated_at: r.get(7)?,
            })
        })
        .map_err(|e| ag_mem_store::map_sqlite_err("staging_search_q", e))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| ag_mem_store::map_sqlite_err("staging_search_row", e))?);
    }
    out.sort_by(|a, b| b.score.total_cmp(&a.score));
    Ok(out)
}

/// True iff a project search with an explicit non-`_global` `module_scope` should skip `__global__.db`.
pub fn should_skip_global_for_module_scope(scope: Scope, module_scope: Option<&str>) -> bool {
    if scope != Scope::Project {
        return false;
    }
    module_scope
        .map(normalize_module_scope_query)
        .filter(|s| !s.is_empty())
        .is_some_and(|ms| ms != "_global")
}

/// Single Source of Truth for calibrating, filtering, capping, and sorting merged
/// project + `__global__` search results across MCP (`tools_read.rs`) and CLI (`main.rs`).
pub fn merge_project_and_global_hits(
    project_hits: Vec<SearchHit>,
    mut global_hits: Vec<SearchHit>,
    is_browse: bool,
    sort_by: &str,
    limit: usize,
) -> Vec<SearchHit> {
    let proj_hit_count = project_hits.len();
    let proj_has_fts = project_hits
        .iter()
        .any(|h| h.status == MemoryStatus::Active && h.matched_via != "typo_3gram");
    let proj_top_score = project_hits
        .iter()
        .filter(|h| h.status == MemoryStatus::Active)
        .map(|h| h.score)
        .fold(0.0f64, f64::max);

    let mult = if is_browse { 0.78 } else { 0.82 };
    for h in &mut global_hits {
        if h.status == MemoryStatus::Active {
            h.score = ((h.score * mult) * 10_000.0).round() / 10_000.0;
        }
    }

    if !is_browse {
        if proj_has_fts {
            // Never let `__global__` typo fallback results pollute a search where project FTS matched
            global_hits
                .retain(|h| h.status != MemoryStatus::Active || h.matched_via != "typo_3gram");
        }
        if proj_top_score >= 0.45 {
            global_hits.retain(|h| {
                h.status != MemoryStatus::Active
                    || (h.coverage >= 0.25 && h.domain_weight >= 0.8)
            });
        }
    }

    let max_global_slots = if proj_hit_count >= limit {
        (limit / 3).max(2)
    } else {
        limit.saturating_sub(proj_hit_count).max((limit / 3).max(2))
    };
    if global_hits.len() > max_global_slots {
        global_hits.truncate(max_global_slots);
    }

    let mut hits = project_hits;
    hits.extend(global_hits);
    sort_merged_search_hits(&mut hits, sort_by);
    hits.truncate(limit);
    hits
}

/// Deterministic sort for search hits (Project wins ties over Global BEFORE `updated_at`).
pub fn sort_merged_search_hits(hits: &mut [SearchHit], sort_by: &str) {
    if sort_by == "recent" {
        hits.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| b.score.total_cmp(&a.score))
                .then_with(|| (a.scope == Scope::Global).cmp(&(b.scope == Scope::Global)))
                .then_with(|| a.id.cmp(&b.id))
        });
    } else {
        hits.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| (a.scope == Scope::Global).cmp(&(b.scope == Scope::Global)))
                .then_with(|| b.updated_at.cmp(&a.updated_at))
                .then_with(|| a.id.cmp(&b.id))
        });
    }
}

fn row_to_candidate(r: &rusqlite::Row<'_>) -> rusqlite::Result<CandidateRow> {
    let scope_s: String = r.get(2)?;
    let kind_s: String = r.get(6)?;
    let status_s: String = r.get(7)?;
    let paths_json: String = r.get(11)?;
    let symbols_json: String = r.get(12)?;
    let drift_s: String = r.get(15)?;
    Ok(CandidateRow {
        id: r.get(0)?,
        project_id: r.get(1)?,
        scope: Scope::from_str(&scope_s).unwrap_or(Scope::Project),
        scope_branch: r.get(3)?,
        module_scope: r.get(4)?,
        revision: r.get(5)?,
        kind: MemoryKind::from_str(&kind_s).unwrap_or(MemoryKind::Gotcha),
        status: MemoryStatus::from_str(&status_s).unwrap_or(MemoryStatus::Active),
        pinned: r.get::<_, i64>(8)? != 0,
        title: r.get(9)?,
        summary: r.get(10)?,
        paths: serde_json::from_str(&paths_json).unwrap_or_default(),
        symbols: serde_json::from_str(&symbols_json).unwrap_or_default(),
        importance: r.get(13)?,
        updated_at: r.get(14)?,
        drift_status: DriftStatus::from_str(&drift_s).unwrap_or(DriftStatus::Ok),
        hit_count: r.get(16)?,
        useful_count: r.get(17)?,
        dismissed_count: r.get(18)?,
        term_sig_blob: r.get(19)?,
        idx_core: r.get(20)?,
        idx_alias: r.get(21)?,
        idx_detail: r.get(22)?,
        bm25_raw: r.get(23)?,
    })
}
