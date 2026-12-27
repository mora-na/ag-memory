use crate::scoring::{
    score_candidates, score_staging_hybrid, smoothed_idf, CandidateRow, QuerySlot, ScoredCandidate,
};
use ag_mem_store::VaultStore;
use ag_mem_text::{
    char_trigrams, compute_cjk_ratio, expand_concepts_by_slot, fnv1a_64, is_cjk,
    preprocess_natural_prompt, tokenize_query_ranked, tokenize_query_slots, LearnedVocabSnapshot,
    QueryTokenKind, SynonymsStore, LEARNED_ALIAS_WEIGHT,
};
use ag_mem_types::{
    path_matches_prefix, AppResult, Config, DriftStatus, MemoryKind, MemoryLayer,
    PreGateCandidate, QueryMode, Scope, SearchHit, StagingHit,
};
use rusqlite::params;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::str::FromStr;

#[derive(Debug, Clone, Default)]
pub struct SearchOptions {
    pub query: String,
    pub mode: QueryMode,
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

#[derive(Debug, Clone, Default)]
pub struct PreGateDiagnostics {
    pub query_len_chars: usize,
    pub cjk_ratio: f64,
    pub slot_count: usize,
    pub domain_weight_total: f64,
    pub unmatched_bigram_ratio: f64,
    pub candidate_count: usize,
    pub pre_gate_candidates: Vec<PreGateCandidate>,
    pub raw_scored: Vec<ScoredCandidate>,
}

#[derive(Debug, Clone)]
pub struct SearchTraceOutput {
    pub hits: Vec<SearchHit>,
    pub diagnostics: PreGateDiagnostics,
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

/// Public wrapper preserving the existing `search_vault` API over `search_vault_with_trace`.
pub fn search_vault(
    vault: &VaultStore,
    project_id: &str,
    opts: &SearchOptions,
    cfg: &Config,
    synonyms: Option<&SynonymsStore>,
    now: i64,
) -> AppResult<Vec<SearchHit>> {
    Ok(search_vault_with_trace(vault, project_id, opts, cfg, synonyms, None, now)?.hits)
}

/// Unified v8 search entrypoint powered by `ScoringKernel`, Stage 0 `NaturalPrompt` denoising,
/// Zero-Reindex `LearnedVocabSnapshot` DNF folding, continuous Laplace IDF + `K_bm25(N)`,
/// `SoftGeneric` FTS OR starvation guard, and `hit_count` feedback wiring.
pub fn search_vault_with_trace(
    vault: &VaultStore,
    project_id: &str,
    opts: &SearchOptions,
    cfg: &Config,
    synonyms: Option<&SynonymsStore>,
    learned_vocab: Option<&LearnedVocabSnapshot>,
    now: i64,
) -> AppResult<SearchTraceOutput> {
    let limit = opts.limit.clamp(1, 50);
    if opts.query.trim().is_empty() {
        return Ok(SearchTraceOutput {
            hits: browse_vault_without_query(vault, project_id, opts, limit)?,
            diagnostics: PreGateDiagnostics::default(),
        });
    }

    let (eff_query, eff_paths, zone_b_tokens, cjk_ratio) = if opts.mode == QueryMode::NaturalPrompt {
        let den = preprocess_natural_prompt(&opts.query);
        let mut merged_paths = opts.paths.clone();
        for p in den.path_hints {
            if !merged_paths.contains(&p) {
                merged_paths.push(p);
            }
        }
        let zb: HashSet<String> = den
            .zone_b_anchors
            .iter()
            .flat_map(|line| tokenize_query_ranked(line, &cfg.recall.extra_stop_words, 24))
            .collect();
        (den.denoised_text, merged_paths, zb, den.cjk_ratio)
    } else {
        (
            opts.query.clone(),
            opts.paths.clone(),
            HashSet::new(),
            compute_cjk_ratio(&opts.query),
        )
    };

    let query_slots = tokenize_query_slots(&eff_query, &cfg.recall.extra_stop_words, 64);
    if query_slots.is_empty() {
        return Ok(SearchTraceOutput {
            hits: Vec::new(),
            diagnostics: PreGateDiagnostics {
                query_len_chars: opts.query.chars().count(),
                cjk_ratio,
                ..PreGateDiagnostics::default()
            },
        });
    }

    let query_tokens: Vec<String> = query_slots.iter().map(|s| s.token.clone()).collect();
    let unmatched_cnt = query_slots
        .iter()
        .filter(|s| s.kind == QueryTokenKind::UnmatchedBigram)
        .count();
    let unmatched_bigram_ratio = unmatched_cnt as f64 / query_slots.len().max(1) as f64;
    let has_non_soft_slot = query_slots
        .iter()
        .any(|s| s.kind != QueryTokenKind::SoftGeneric);

    // Load active Zero-Reindex learned vocab if caller did not supply a cached snapshot
    let owned_vocab;
    let vocab_ref: Option<&LearnedVocabSnapshot> = if let Some(v) = learned_vocab {
        Some(v)
    } else {
        let entries = vault.list_active_learned_vocab(512).unwrap_or_default();
        if entries.is_empty() {
            None
        } else {
            owned_vocab = LearnedVocabSnapshot::from_entries(&entries);
            Some(&owned_vocab)
        }
    };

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
        .map(|s| s.expand_slots(&eff_query, &query_tokens, Some(&opts.project_slug)))
        .unwrap_or_default();

    let mut folded_phrase_toks: HashSet<String> = HashSet::new();
    for pg in &l3_slots.phrase_groups {
        if pg.folded_tokens.len() > 1 {
            for t in &pg.folded_tokens {
                folded_phrase_toks.insert(t.clone());
            }
        }
    }

    // Zero-Reindex `cjk_compound` folding (matches raw query text without modifying static FTS index)
    let mut learned_compound_slots: Vec<Vec<String>> = Vec::new();
    if let Some(vsnap) = vocab_ref {
        for (term, atoms) in &vsnap.cjk_compounds {
            if eff_query.contains(term.as_str()) {
                for a in atoms {
                    folded_phrase_toks.insert(a.clone());
                }
                learned_compound_slots.push(atoms.clone());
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
        // Suppress SoftGeneric from FTS MATCH OR clause when any specific slot exists
        let include_in_fts = !has_non_soft_slot || qslot.kind != QueryTokenKind::SoftGeneric;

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
        let has_human_syn = l3_slots.by_slot.contains_key(tok);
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
        // Human `synonyms.toml` always takes precedence over learned `cooccur_alias`
        if !has_human_syn {
            if let Some(vsnap) = vocab_ref {
                if let Some(learned_cls) = vsnap.cooccur_aliases.get(&tok.to_ascii_lowercase()) {
                    for cl in learned_cls {
                        let hashes: Vec<u64> = cl.iter().map(|t| fnv1a_64(t.as_bytes())).collect();
                        alternatives.push((hashes, LEARNED_ALIAS_WEIGHT));
                    }
                    if include_in_fts {
                        for expr in build_fts_clause_for_alt_tokens(learned_cls) {
                            if seen_fts.insert(expr.clone()) {
                                fts_parts.push(expr);
                            }
                        }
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
        let zone_weight = if opts.mode == QueryMode::NaturalPrompt && zone_b_tokens.contains(tok) {
            0.85
        } else {
            1.0
        };
        let slot_weight = qslot.base_weight * w_idf * zone_weight;

        slots.push(QuerySlot {
            direct_token: Some(tok.clone()),
            direct_hash: Some(fnv1a_64(tok.as_bytes())),
            is_prefix: is_pref,
            kind: qslot.kind,
            base_weight: qslot.base_weight,
            zone_weight,
            slot_weight,
            idf: w_idf,
            alternatives,
        });
    }

    // Add multi-token DNF PhraseSlot entries from `synonyms.toml`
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

    // Zero-Reindex `cjk_compound` slots: full atom conjunction at 1.0 + individual atoms at 0.55 fallback
    for atoms in learned_compound_slots {
        let mut alternatives: Vec<(Vec<u64>, f64)> = Vec::new();
        let conj_hashes: Vec<u64> = atoms.iter().map(|t| fnv1a_64(t.as_bytes())).collect();
        alternatives.push((conj_hashes, 1.0));
        let conj_expr = format!(
            "({})",
            atoms
                .iter()
                .map(|t| fts_escape_token(t))
                .collect::<Vec<_>>()
                .join(" AND ")
        );
        if seen_fts.insert(conj_expr.clone()) {
            fts_parts.push(conj_expr);
        }
        for a in &atoms {
            alternatives.push((vec![fnv1a_64(a.as_bytes())], 0.55));
            let esc = fts_escape_token(a);
            if seen_fts.insert(esc.clone()) {
                fts_parts.push(esc);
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
        opts.mode,
        n_docs,
        &eff_paths,
        &opts.current_branch,
        &opts.project_slug,
        &matched_via,
        &opts.sort_by,
        cfg,
        now,
    );

    let pre_gate_candidates: Vec<PreGateCandidate> = scored
        .iter()
        .take(12)
        .map(|sc| PreGateCandidate {
            id: sc.hit.id.clone(),
            scope: sc.hit.scope.as_str().to_string(),
            raw_undampened: sc.raw_undampened,
            score: sc.hit.score,
            coverage: sc.hit.coverage,
            domain_weight: sc.hit.domain_weight,
            hit_count: sc.hit_count,
            surfaced_count: sc.surfaced_count,
            useful_count: sc.useful_count,
            implicit_adopt_count: sc.implicit_adopt_count,
            pinned: sc.hit.pinned,
            prev_surfaced: false,
            blocked_by: "none".to_string(),
        })
        .collect();

    let hits: Vec<SearchHit> = scored
        .iter()
        .take(limit)
        .map(|sc| sc.hit.clone())
        .collect();

    Ok(SearchTraceOutput {
        hits,
        diagnostics: PreGateDiagnostics {
            query_len_chars: opts.query.chars().count(),
            cjk_ratio,
            slot_count: slots.len(),
            domain_weight_total,
            unmatched_bigram_ratio,
            candidate_count,
            pre_gate_candidates,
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
    let mut sql = String::from(
        "SELECT
            m.id, m.project_id, m.scope, m.scope_branch, m.kind, m.layer, m.pinned,
            m.title, m.summary, m.paths_json, m.symbols_json, m.importance, m.updated_at,
            s.drift_status, s.hit_count, s.surfaced_count, s.useful_count, s.dismissed_count, s.implicit_adopt_count,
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
        hit_count: r.get(14)?,
        surfaced_count: r.get(15)?,
        useful_count: r.get(16)?,
        dismissed_count: r.get(17)?,
        implicit_adopt_count: r.get(18)?,
        term_sig_blob: r.get(19)?,
        idx_core: r.get(20)?,
        idx_alias: r.get(21)?,
        idx_detail: r.get(22)?,
        bm25_raw: r.get(23)?,
    })
}
