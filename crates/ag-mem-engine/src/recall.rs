use ag_mem_store::VaultStore;
use ag_mem_text::{
    char_trigrams, decode_term_sig_blob, expand_concepts_by_slot, fnv1a_64, is_cjk,
    tokenize_query_ranked, tokenize_query_slots, QueryTokenKind, SynonymsStore, FIELD_ALIAS,
    FIELD_CORE, FIELD_DETAIL,
};
use ag_mem_types::{
    path_matches_prefix, AppResult, Config, DriftStatus, MemoryKind, MemoryLayer, Scope,
    SearchHit, StagingHit,
};
use rusqlite::params;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::str::FromStr;

#[derive(Debug, Clone, Default)]
pub struct SearchOptions {
    pub query: String,
    pub paths: Vec<String>,
    pub kinds: Vec<MemoryKind>,
    pub layer: Option<MemoryLayer>,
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

#[derive(Debug, Clone)]
struct QuerySlot {
    direct_token: Option<String>,
    direct_hash: Option<u64>,
    is_prefix: bool,
    kind: QueryTokenKind,
    /// PRE-IDF base weight (Exact=1.0, UnmatchedBigram=0.55, SoftGeneric=0.25).
    base_weight: f64,
    /// POST-IDF effective slot weight (`base_weight * w_idf`).
    slot_weight: f64,
    /// Alternative DNF conjunction clauses: (token_hashes, weight_multiplier)
    alternatives: Vec<(Vec<u64>, f64)>,
}

#[derive(Debug, Clone)]
struct CandidateRow {
    id: String,
    project_id: String,
    scope: Scope,
    scope_branch: String,
    kind: MemoryKind,
    layer: MemoryLayer,
    pinned: bool,
    title: String,
    summary: String,
    paths: Vec<String>,
    symbols: Vec<String>,
    importance: i64,
    updated_at: i64,
    drift_status: DriftStatus,
    surfaced_count: i64,
    useful_count: i64,
    dismissed_count: i64,
    implicit_adopt_count: i64,
    term_sig_blob: Vec<u8>,
    idx_core: String,
    idx_alias: String,
    idx_detail: String,
    bm25_raw: f64,
}

fn fts_escape_token(tok: &str) -> String {
    let clean = tok.replace('"', "");
    format!("\"{clean}\"")
}

/// Controlled prefix: only for pure ASCII identifier tokens len >= 5 with at least one letter.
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

fn best_prefix_field_weight(tok: &str, c: &CandidateRow) -> Option<f64> {
    if c.idx_core.split_whitespace().any(|w| w.starts_with(tok)) {
        return Some(1.0);
    }
    if c.idx_alias.split_whitespace().any(|w| w.starts_with(tok)) {
        return Some(0.90);
    }
    if c.idx_detail.split_whitespace().any(|w| w.starts_with(tok)) {
        return Some(0.65);
    }
    None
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
        let bind: Vec<rusqlite::types::Value> =
            terms.iter().map(|t| t.clone().into()).collect();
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

fn smoothed_idf(n_docs: i64, df: i64, kind: QueryTokenKind) -> f64 {
    if n_docs < 8 || kind == QueryTokenKind::SoftGeneric || df <= 0 {
        return 1.0;
    }
    let n = n_docs as f64;
    let num = ((n + 1.0) / (df as f64 + 0.5)).ln();
    let den = ((n + 1.0) / 1.5).ln();
    if den <= 0.0 {
        return 1.0;
    }
    (num / den).clamp(0.30, 1.0)
}

/// Search a single Vault (project or global) using the 3-layer zero-ML retrieval engine
/// with dual-weight POST-IDF coverage + PRE-IDF domain evidence, small-vault BM25 smoothing,
/// `idx_core`-purified field weighting, DNF bidirectional `synonyms.toml` `PhraseSlot` expansion,
/// and partitioned per-slot `fts5vocab` typo fallback.
pub fn search_vault(
    vault: &VaultStore,
    project_id: &str,
    opts: &SearchOptions,
    cfg: &Config,
    synonyms: Option<&SynonymsStore>,
    now: i64,
) -> AppResult<Vec<SearchHit>> {
    let limit = opts.limit.clamp(1, 50);
    // Only browse vault when the query itself is truly empty/whitespace.
    // Non-empty pure-stopword queries must return empty rather than random top docs!
    if opts.query.trim().is_empty() {
        return browse_vault_without_query(vault, project_id, opts, limit);
    }

    let query_slots = tokenize_query_slots(&opts.query, &cfg.recall.extra_stop_words, 64);
    if query_slots.is_empty() {
        return Ok(Vec::new());
    }

    let query_tokens: Vec<String> = query_slots.iter().map(|s| s.token.clone()).collect();
    let n_docs: i64 = vault
        .conn()
        .query_row("SELECT COUNT(*) FROM memories_fts_docsize", [], |r| r.get(0))
        .unwrap_or(0);
    let df_map = if n_docs >= 8 {
        load_doc_freq_map(vault, &query_tokens)
    } else {
        HashMap::new()
    };

    let l2_by_slot = expand_concepts_by_slot(&query_tokens);
    let l3_slots = synonyms
        .map(|s| s.expand_slots(&opts.query, &query_tokens, Some(&opts.project_slug)))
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
        let is_pref = should_prefix(tok);
        let mut alternatives: Vec<(Vec<u64>, f64)> = Vec::new();

        // Nested 2-char sub-words of 3+ char ZH lexicon hits remain inside this slot
        for sub2 in &qslot.sub_alternatives {
            alternatives.push((vec![fnv1a_64(sub2.as_bytes())], 0.55));
            let esc = fts_escape_token(sub2);
            if seen_fts.insert(esc.clone()) {
                fts_parts.push(esc);
            }
        }

        if let Some(exps) = l2_by_slot.get(tok) {
            for (exp_tok, w) in exps {
                alternatives.push((vec![fnv1a_64(exp_tok.as_bytes())], *w));
                let esc = fts_escape_token(exp_tok);
                if seen_fts.insert(esc.clone()) {
                    fts_parts.push(esc);
                }
            }
        }
        if let Some(dnf_clauses) = l3_slots.by_slot.get(tok) {
            for cl in dnf_clauses {
                let hashes: Vec<u64> = cl.iter().map(|t| fnv1a_64(t.as_bytes())).collect();
                alternatives.push((hashes, 0.72));
            }
            for expr in build_fts_clause_for_alt_tokens(dnf_clauses) {
                if seen_fts.insert(expr.clone()) {
                    fts_parts.push(expr);
                }
            }
        }

        let direct_expr = if is_pref {
            format!("{}*", fts_escape_token(tok))
        } else {
            fts_escape_token(tok)
        };
        if seen_fts.insert(direct_expr.clone()) {
            fts_parts.push(direct_expr);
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
            slot_weight,
            alternatives,
        });
    }

    // Add multi-token DNF PhraseSlot entries as unified single slots (preserves self_clauses!)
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
            slot_weight: 1.0,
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

    // 0-hit explicit MCP partitioned vocab typo fallback (grouped by source query slot)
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

    if candidates.is_empty() {
        return Ok(Vec::new());
    }

    let total_slot_w: f64 = slots.iter().map(|s| s.slot_weight).sum();
    let eff_denom = if total_slot_w > 8.0 {
        8.0 + 0.5 * (total_slot_w - 8.0)
    } else {
        total_slot_w.max(1e-9)
    };
    let alpha_bm25 = ((n_docs as f64 - 2.0) / 8.0).clamp(0.0, 1.0);

    let mut hits: Vec<SearchHit> = Vec::with_capacity(candidates.len());
    for c in candidates {
        let sig = decode_term_sig_blob(&c.term_sig_blob);
        let sig_map: HashMap<u64, (u8, u8)> = sig
            .into_iter()
            .map(|e| (e.hash, (e.field_mask, e.tf)))
            .collect();

        let mut direct_cov_w = 0.0f64;
        let mut exp_cov_w = 0.0f64;
        let mut field_quality_w = 0.0f64;
        let mut domain_weight = 0.0f64;

        for slot in &slots {
            let mut best_direct = 0.0f64;
            let mut best_direct_fq = 0.0f64;

            if let Some(h) = slot.direct_hash {
                if let Some(&(mask, tf)) = sig_map.get(&h) {
                    let fw = if (mask & FIELD_CORE) != 0 {
                        1.0
                    } else if (mask & FIELD_ALIAS) != 0 {
                        0.90
                    } else if (mask & FIELD_DETAIL) != 0 {
                        0.65
                    } else {
                        0.50
                    };
                    let tf_boost = 1.0 + ((f64::from(tf) - 1.0).min(3.0) * 0.06);
                    best_direct = 1.0;
                    best_direct_fq = fw * tf_boost;
                }
            }

            if best_direct == 0.0 && slot.is_prefix {
                if let Some(ref tok) = slot.direct_token {
                    if let Some(fw) = best_prefix_field_weight(tok, &c) {
                        best_direct = 0.85;
                        best_direct_fq = 0.85 * fw;
                    }
                }
            }

            if best_direct > 0.0 {
                direct_cov_w += best_direct * slot.slot_weight;
                field_quality_w += best_direct_fq.min(1.0) * slot.slot_weight;
                if slot.kind != QueryTokenKind::SoftGeneric {
                    domain_weight += best_direct * slot.base_weight;
                }
                continue;
            }

            let mut best_alt = 0.0f64;
            let mut best_alt_fq = 0.0f64;
            for (alt_hashes, weight) in &slot.alternatives {
                if alt_hashes.is_empty() {
                    continue;
                }
                let mut all_present = true;
                let mut min_fw = 1.0f64;
                for ah in alt_hashes {
                    if let Some(&(mask, _)) = sig_map.get(ah) {
                        let fw = if (mask & FIELD_CORE) != 0 {
                            1.0
                        } else if (mask & FIELD_ALIAS) != 0 {
                            0.92
                        } else {
                            0.70
                        };
                        if fw < min_fw {
                            min_fw = fw;
                        }
                    } else {
                        all_present = false;
                        break;
                    }
                }
                if all_present {
                    let cand_val = *weight * min_fw;
                    if cand_val > best_alt {
                        best_alt = cand_val;
                        best_alt_fq = 0.78 * min_fw;
                    }
                }
            }

            if best_alt > 0.0 {
                exp_cov_w += best_alt * slot.slot_weight;
                field_quality_w += best_alt_fq * slot.slot_weight;
                if slot.kind != QueryTokenKind::SoftGeneric {
                    domain_weight += best_alt * slot.base_weight;
                }
            }
        }

        // Per-slot typo fallback coverage (accumulates across multiple typo query tokens)
        let mut typo_cov_w = 0.0f64;
        if direct_cov_w == 0.0 && exp_cov_w == 0.0 && !typo_by_slot.is_empty() {
            let mut typo_matched = 0.0f64;
            for slot_cands in typo_by_slot.values() {
                let mut slot_best = 0.0f64;
                for &(h, w) in slot_cands {
                    if let Some(&(mask, _)) = sig_map.get(&h) {
                        let fw = if (mask & FIELD_CORE) != 0 {
                            1.0
                        } else if (mask & FIELD_ALIAS) != 0 {
                            0.92
                        } else {
                            0.70
                        };
                        if w * fw > slot_best {
                            slot_best = w * fw;
                        }
                    }
                }
                if slot_best > 0.0 {
                    typo_cov_w += slot_best;
                    typo_matched += 1.0;
                }
            }
            if typo_matched > 0.0 {
                field_quality_w = 0.72 * typo_matched;
                domain_weight = typo_cov_w;
            }
        }

        let cov_direct = (direct_cov_w / eff_denom).min(1.0);
        let cov_exp = ((exp_cov_w + typo_cov_w) / eff_denom).min(0.55);
        let coverage = (cov_direct + cov_exp * (1.0 - cov_direct * 0.5)).min(1.0);

        // Zero-floor BM25 with small-vault evidence compensation (`dom_pre / (dom_pre + 2.5)`)
        let mag = (-c.bm25_raw).max(0.0);
        let bm25_large = mag / (mag + 8.0);
        let bm25_small = domain_weight / (domain_weight + 2.5);
        let bm25_eff = alpha_bm25 * bm25_large + (1.0 - alpha_bm25) * bm25_small;

        // Divide field score by total `eff_denom` so matching 1 weak token out of 6 cannot score 1.0
        let field_cov = (field_quality_w / eff_denom).min(1.0);

        let mut score = 0.50 * coverage + 0.30 * bm25_eff + 0.20 * field_cov;

        if !opts.paths.is_empty() && !c.paths.is_empty() {
            let path_hit = opts.paths.iter().any(|qp| {
                c.paths
                    .iter()
                    .any(|mp| path_matches_prefix(mp, qp) || path_matches_prefix(qp, mp))
            });
            if path_hit {
                score += 0.16;
            }
        }

        score += ((c.importance - 3) as f64) * 0.025;
        if c.layer == MemoryLayer::L2Semantic {
            score += 0.03;
        }
        let age_days = ((now - c.updated_at).max(0) as f64) / 86_400.0;
        let recency = 1.0 / (1.0 + age_days / 120.0);
        score += 0.04 * recency;

        if c.scope == Scope::Project
            && !opts.current_branch.is_empty()
            && opts.current_branch != "*"
        {
            if c.scope_branch == opts.current_branch {
                score += 0.03;
            } else if c.scope_branch != "*" {
                score -= 0.05;
            }
        }

        let pos = (c.useful_count * 2 + c.implicit_adopt_count) as f64;
        let neg = (c.dismissed_count * 2) as f64;
        if pos > 0.0 || neg > 0.0 {
            let fb = ((pos - neg) / (pos + neg + 4.0)).clamp(-0.15, 0.12);
            score += fb;
        }

        // Exempt pinned=1 memories from over-surfaced dampening!
        if !c.pinned
            && c.surfaced_count >= cfg.recall.dampen_min_surfaced
            && c.useful_count == 0
            && c.implicit_adopt_count == 0
        {
            let excess = (c.surfaced_count - cfg.recall.dampen_min_surfaced) / 5 + 1;
            let dampen = cfg.recall.dampen_decay_base.powi(excess.min(6) as i32);
            score *= dampen.max(cfg.recall.dampen_factor.min(0.95));
        }

        match c.drift_status {
            DriftStatus::PathMissing | DriftStatus::SymbolMissing => score -= 0.08,
            DriftStatus::FileModified => score -= 0.02,
            DriftStatus::Ok => {}
        }

        let final_score = score.clamp(0.0, 1.5);
        hits.push(SearchHit {
            id: c.id,
            scope: c.scope,
            project_id: c.project_id,
            slug: opts.project_slug.clone(),
            kind: c.kind,
            layer: c.layer,
            scope_branch: c.scope_branch,
            pinned: c.pinned,
            title: c.title,
            summary: c.summary,
            paths: c.paths,
            symbols: c.symbols,
            importance: c.importance,
            drift_status: c.drift_status,
            score: (final_score * 10_000.0).round() / 10_000.0,
            coverage: (coverage * 10_000.0).round() / 10_000.0,
            domain_weight: (domain_weight * 10_000.0).round() / 10_000.0,
            updated_at: c.updated_at,
            matched_via: matched_via.clone(),
        });
    }

    if opts.sort_by == "recent" {
        hits.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| b.score.total_cmp(&a.score))
        });
    } else {
        hits.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| b.updated_at.cmp(&a.updated_at))
        });
    }
    hits.truncate(limit);
    Ok(hits)
}

fn query_fts_candidates(
    vault: &VaultStore,
    project_id: &str,
    match_expr: &str,
    opts: &SearchOptions,
    cap: usize,
) -> AppResult<Vec<CandidateRow>> {
    let mut sql = String::from(
        "SELECT
            m.id, m.project_id, m.scope, m.scope_branch, m.kind, m.layer, m.pinned,
            m.title, m.summary, m.paths_json, m.symbols_json, m.importance, m.updated_at,
            s.drift_status, s.surfaced_count, s.useful_count, s.dismissed_count, s.implicit_adopt_count,
            idx.term_sig_blob, idx.idx_core, idx.idx_alias, idx.idx_detail,
            bm25(memories_fts, 3.2, 2.4, 1.0) AS bm25_score
         FROM memories_fts
         JOIN memory_search_index idx ON idx.doc_id = memories_fts.rowid
         JOIN memories m ON m.doc_id = idx.doc_id
         JOIN memory_state s ON s.memory_id = m.id
         WHERE memories_fts MATCH ?1
           AND m.project_id = ?2
           AND m.status = 'active'",
    );

    let mut bind_vals: Vec<rusqlite::types::Value> =
        vec![match_expr.to_string().into(), project_id.to_string().into()];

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
    if let Some(layer) = opts.layer {
        sql.push_str(&format!(" AND m.layer = ?{}", bind_vals.len() + 1));
        bind_vals.push(layer.as_str().to_string().into());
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

fn browse_vault_without_query(
    vault: &VaultStore,
    project_id: &str,
    opts: &SearchOptions,
    limit: usize,
) -> AppResult<Vec<SearchHit>> {
    let mut sql = String::from(
        "SELECT
            m.id, m.project_id, m.scope, m.scope_branch, m.kind, m.layer, m.pinned,
            m.title, m.summary, m.paths_json, m.symbols_json, m.importance, m.updated_at,
            s.drift_status
         FROM memories m
         JOIN memory_state s ON s.memory_id = m.id
         WHERE m.project_id = ?1 AND m.status = 'active'",
    );
    let mut bind_vals: Vec<rusqlite::types::Value> = vec![project_id.to_string().into()];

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
    if let Some(layer) = opts.layer {
        sql.push_str(&format!(" AND m.layer = ?{}", bind_vals.len() + 1));
        bind_vals.push(layer.as_str().to_string().into());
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
    // Stream without premature LIMIT when path-filtering so older matching entries aren't starved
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
            let kind_s: String = r.get(4)?;
            let layer_s: String = r.get(5)?;
            let paths_json: String = r.get(9)?;
            let symbols_json: String = r.get(10)?;
            let drift_s: String = r.get(13)?;
            Ok(SearchHit {
                id: r.get(0)?,
                project_id: r.get(1)?,
                scope: Scope::from_str(&scope_s).unwrap_or(Scope::Project),
                slug: opts.project_slug.clone(),
                scope_branch: r.get(3)?,
                kind: MemoryKind::from_str(&kind_s).unwrap_or(MemoryKind::Gotcha),
                layer: MemoryLayer::from_str(&layer_s).unwrap_or(MemoryLayer::L2Semantic),
                pinned: r.get::<_, i64>(6)? != 0,
                title: r.get(7)?,
                summary: r.get(8)?,
                paths: serde_json::from_str(&paths_json).unwrap_or_default(),
                symbols: serde_json::from_str(&symbols_json).unwrap_or_default(),
                importance: r.get(11)?,
                updated_at: r.get(12)?,
                drift_status: DriftStatus::from_str(&drift_s).unwrap_or(DriftStatus::Ok),
                score: 0.5,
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

/// Partitioned 0-hit typo fallback over `memories_fts_vocab`.
/// - ASCII/identifier (`len >= 4`): range `term >= '0' AND term < '{'` covering `0-9`, `_`, `a-z`.
/// - CJK (`len >= 2`): range `term >= '㐀'` (U+3400).
///
/// Returns `(per_slot_hash_candidates, flattened_terms)`.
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
                && t.chars().count() >= 2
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
            .unwrap_or(2)
            .saturating_sub(1)
            .max(2) as i64;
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
            let t_set: BTreeSet<char> = t_chars.iter().copied().collect();
            for (qtok, q_grams, q_len) in &cjk_q {
                if *q_len <= 3 {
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

/// Search recent uncompacted WAL staging episodes via `wal_staging_fts` (branch-filtered by default).
pub fn search_staging(
    vault: &VaultStore,
    project_id: &str,
    slug: &str,
    query: &str,
    limit: usize,
    extra_stop_words: &[String],
) -> AppResult<Vec<StagingHit>> {
    search_staging_scoped(
        vault,
        project_id,
        slug,
        query,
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
    let q_toks = tokenize_query_ranked(query, extra_stop_words, 48);
    if q_toks.is_empty() {
        return Ok(Vec::new());
    }
    let l2 = expand_concepts_by_slot(&q_toks);
    let mut fts_parts: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for t in &q_toks {
        let e = fts_escape_token(t);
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

    let mut sql = String::from(
        "SELECT
            e.episode_id, e.project_id, e.scope_branch, e.title, e.summary,
            e.paths_json, e.updated_at, bm25(wal_staging_fts, 3.0, 2.0, 1.0) AS score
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

    let mut stmt = vault
        .conn()
        .prepare(&sql)
        .map_err(|e| ag_mem_store::map_sqlite_err("staging_search_prep", e))?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(bind_vals), |r| {
            let ep_id: i64 = r.get(0)?;
            let paths_json: String = r.get(5)?;
            let raw_bm25: f64 = r.get(7)?;
            let norm_score = ((-raw_bm25).max(0.0) / ((-raw_bm25).max(0.0) + 4.0)).clamp(0.1, 0.85);
            Ok(StagingHit {
                wal_id: format!("WAL-{ep_id}"),
                episode_id: ep_id,
                project_id: r.get(1)?,
                slug: slug.to_string(),
                scope_branch: r.get(2)?,
                title: r.get(3)?,
                summary: r.get(4)?,
                paths: serde_json::from_str(&paths_json).unwrap_or_default(),
                score: (norm_score * 10_000.0).round() / 10_000.0,
                updated_at: r.get(6)?,
            })
        })
        .map_err(|e| ag_mem_store::map_sqlite_err("staging_search_q", e))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| ag_mem_store::map_sqlite_err("staging_search_row", e))?);
    }
    Ok(out)
}

fn row_to_candidate(r: &rusqlite::Row<'_>) -> rusqlite::Result<CandidateRow> {
    let scope_s: String = r.get(2)?;
    let kind_s: String = r.get(4)?;
    let layer_s: String = r.get(5)?;
    let paths_json: String = r.get(9)?;
    let symbols_json: String = r.get(10)?;
    let drift_s: String = r.get(13)?;
    Ok(CandidateRow {
        id: r.get(0)?,
        project_id: r.get(1)?,
        scope: Scope::from_str(&scope_s).unwrap_or(Scope::Project),
        scope_branch: r.get(3)?,
        kind: MemoryKind::from_str(&kind_s).unwrap_or(MemoryKind::Gotcha),
        layer: MemoryLayer::from_str(&layer_s).unwrap_or(MemoryLayer::L2Semantic),
        pinned: r.get::<_, i64>(6)? != 0,
        title: r.get(7)?,
        summary: r.get(8)?,
        paths: serde_json::from_str(&paths_json).unwrap_or_default(),
        symbols: serde_json::from_str(&symbols_json).unwrap_or_default(),
        importance: r.get(11)?,
        updated_at: r.get(12)?,
        drift_status: DriftStatus::from_str(&drift_s).unwrap_or(DriftStatus::Ok),
        surfaced_count: r.get(14)?,
        useful_count: r.get(15)?,
        dismissed_count: r.get(16)?,
        implicit_adopt_count: r.get(17)?,
        term_sig_blob: r.get(18)?,
        idx_core: r.get(19)?,
        idx_alias: r.get(20)?,
        idx_detail: r.get(21)?,
        bm25_raw: r.get(22)?,
    })
}
