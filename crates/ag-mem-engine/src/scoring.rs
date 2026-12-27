use ag_mem_text::{decode_term_sig_blob, QueryTokenKind, FIELD_ALIAS, FIELD_CORE, FIELD_DETAIL};
use ag_mem_types::{
    path_matches_prefix, Config, DriftStatus, MemoryKind, MemoryLayer, PreGateCandidate,
    QueryMode, Scope, SearchHit,
};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct QuerySlot {
    pub direct_token: Option<String>,
    pub direct_hash: Option<u64>,
    pub is_prefix: bool,
    pub kind: QueryTokenKind,
    /// PRE-IDF base weight (Exact=1.0, UnmatchedBigram=0.55, SoftGeneric=0.25).
    pub base_weight: f64,
    /// Zone weight (`1.0` for Zone A prose / PrecisionQuery, `0.85` for Zone B error anchors).
    pub zone_weight: f64,
    /// Post-IDF effective slot weight (`base_weight * w_idf * zone_weight`).
    pub slot_weight: f64,
    /// Per-slot IDF factor.
    pub idf: f64,
    /// Alternative DNF conjunction clauses: `(token_hashes, weight_multiplier)`.
    pub alternatives: Vec<(Vec<u64>, f64)>,
}

#[derive(Debug, Clone)]
pub struct CandidateRow {
    pub id: String,
    pub project_id: String,
    pub scope: Scope,
    pub scope_branch: String,
    pub kind: MemoryKind,
    pub layer: MemoryLayer,
    pub pinned: bool,
    pub title: String,
    pub summary: String,
    pub paths: Vec<String>,
    pub symbols: Vec<String>,
    pub importance: i64,
    pub updated_at: i64,
    pub drift_status: DriftStatus,
    pub hit_count: i64,
    pub surfaced_count: i64,
    pub useful_count: i64,
    pub dismissed_count: i64,
    pub implicit_adopt_count: i64,
    pub term_sig_blob: Vec<u8>,
    pub idx_core: String,
    pub idx_alias: String,
    pub idx_detail: String,
    pub bm25_raw: f64,
}

#[derive(Debug, Clone)]
pub struct ScoredCandidate {
    pub hit: SearchHit,
    pub raw_undampened: f64,
    pub hit_count: i64,
    pub surfaced_count: i64,
    pub useful_count: i64,
    pub implicit_adopt_count: i64,
}

/// Continuous Laplace-smoothed IDF over `N in [3, 15]` (eliminates the legacy `N=8` step cliff).
pub fn smoothed_idf(n_docs: i64, df: i64, kind: QueryTokenKind) -> f64 {
    if kind == QueryTokenKind::SoftGeneric || df <= 0 || n_docs <= 3 {
        return 1.0;
    }
    let n = n_docs as f64;
    let s = ((n - 3.0) / 12.0).clamp(0.0, 1.0);
    let num = ((n + 3.0) / (df as f64 + 1.5)).ln();
    let den = ((n + 3.0) / 2.5).ln();
    if den <= 0.0 {
        return 1.0;
    }
    let raw = (num / den).clamp(0.30, 1.0);
    (1.0 - s * (1.0 - raw)).clamp(0.30, 1.0)
}

/// Continuous vault-size-adaptive BM25 scale (`N in [5, 50]`).
pub fn effective_bm25(n_docs: i64, bm25_raw: f64, domain_weight: f64) -> f64 {
    let n = n_docs.max(1) as f64;
    let idf_max = ((n + 0.5) / 1.5).ln().max(0.5);
    let k_bm25 = (1.8 * idf_max).clamp(3.0, 10.0);
    let alpha = ((n - 5.0) / 45.0).clamp(0.0, 1.0);
    let mag = (-bm25_raw).max(0.0);
    let bm25_large = mag / (mag + k_bm25);
    let bm25_small = domain_weight / (domain_weight + 2.2);
    alpha * bm25_large + (1.0 - alpha) * bm25_small
}

/// Small-table hybrid score for `wal_episodes` staging recall.
/// Revives staging recall when `N_ep` is 1..5 (where raw FTS5 BM25 collapses to ~0).
pub fn score_staging_hybrid(
    n_episodes: i64,
    raw_bm25: f64,
    staging_cov: f64,
    path_hit: bool,
) -> f64 {
    let mag = (-raw_bm25).max(0.0);
    let bm25_norm = (mag / (mag + 4.0)).clamp(0.0, 0.90);
    let alpha_st = ((n_episodes as f64 - 2.0) / 6.0).clamp(0.0, 1.0);
    let cov_part = (0.65 * staging_cov.clamp(0.0, 1.0) + if path_hit { 0.20 } else { 0.0 }).min(0.95);
    (alpha_st * bm25_norm + (1.0 - alpha_st) * cov_part).clamp(0.0, 0.90)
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

/// Pure, IO-free `ScoringKernel` shared bit-for-bit by live retrieval and offline Shadow-Replay.
#[allow(clippy::too_many_arguments)]
pub fn score_candidates(
    candidates: Vec<CandidateRow>,
    slots: &[QuerySlot],
    typo_by_slot: &std::collections::BTreeMap<String, Vec<(u64, f64)>>,
    mode: QueryMode,
    n_docs: i64,
    query_paths: &[String],
    current_branch: &str,
    project_slug: &str,
    matched_via: &str,
    sort_by: &str,
    cfg: &Config,
    now: i64,
) -> Vec<ScoredCandidate> {
    if candidates.is_empty() {
        return Vec::new();
    }

    let total_slot_w: f64 = slots.iter().map(|s| s.slot_weight).sum();
    let eff_denom = match mode {
        QueryMode::PrecisionQuery => {
            if total_slot_w > 6.0 {
                6.0 + 0.6 * (total_slot_w - 6.0)
            } else {
                total_slot_w.max(1e-9)
            }
        }
        QueryMode::NaturalPrompt => {
            let core_part = total_slot_w.min(4.0);
            let tail = (total_slot_w - 4.0).max(0.0);
            (core_part + 1.2 * (1.0 + tail).ln()).max(1e-9)
        }
    };

    let mut out = Vec::with_capacity(candidates.len());
    for c in candidates {
        let sig = decode_term_sig_blob(&c.term_sig_blob);
        let sig_map: HashMap<u64, (u8, u8)> = sig
            .into_iter()
            .map(|e| (e.hash, (e.field_mask, e.tf)))
            .collect();

        let mut direct_cov_w = 0.0f64;
        let mut exp_cov_w = 0.0f64;
        let mut field_quality_w = 0.0f64;
        let mut core_alias_hit_w = 0.0f64;
        let mut domain_weight = 0.0f64;
        let mut dom_idf = 0.0f64;

        for slot in slots {
            let mut best_direct = 0.0f64;
            let mut best_direct_fq = 0.0f64;
            let mut hit_core_or_alias = false;

            if let Some(h) = slot.direct_hash {
                if let Some(&(mask, tf)) = sig_map.get(&h) {
                    let fw = if (mask & FIELD_CORE) != 0 {
                        hit_core_or_alias = true;
                        1.0
                    } else if (mask & FIELD_ALIAS) != 0 {
                        hit_core_or_alias = true;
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
                        if fw >= 0.90 {
                            hit_core_or_alias = true;
                        }
                        best_direct = 0.85;
                        best_direct_fq = 0.85 * fw;
                    }
                }
            }

            if best_direct > 0.0 {
                direct_cov_w += best_direct * slot.slot_weight;
                field_quality_w += best_direct_fq.min(1.0) * slot.slot_weight;
                if hit_core_or_alias {
                    core_alias_hit_w += best_direct * slot.slot_weight;
                }
                if slot.kind != QueryTokenKind::SoftGeneric {
                    domain_weight += best_direct * slot.base_weight;
                    dom_idf += best_direct * slot.base_weight * slot.idf;
                }
                continue;
            }

            let mut best_alt = 0.0f64;
            let mut best_alt_fq = 0.0f64;
            let mut alt_core_or_alias = false;
            for (alt_hashes, weight) in &slot.alternatives {
                if alt_hashes.is_empty() {
                    continue;
                }
                let mut all_present = true;
                let mut min_fw = 1.0f64;
                let mut any_ca = false;
                for ah in alt_hashes {
                    if let Some(&(mask, _)) = sig_map.get(ah) {
                        let fw = if (mask & FIELD_CORE) != 0 {
                            any_ca = true;
                            1.0
                        } else if (mask & FIELD_ALIAS) != 0 {
                            any_ca = true;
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
                        alt_core_or_alias = any_ca;
                    }
                }
            }

            if best_alt > 0.0 {
                exp_cov_w += best_alt * slot.slot_weight;
                field_quality_w += best_alt_fq * slot.slot_weight;
                if alt_core_or_alias {
                    core_alias_hit_w += best_alt * slot.slot_weight;
                }
                if slot.kind != QueryTokenKind::SoftGeneric {
                    domain_weight += best_alt * slot.base_weight;
                    dom_idf += best_alt * slot.base_weight * slot.idf;
                }
            }
        }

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
                dom_idf = typo_cov_w;
            }
        }

        let cov_direct = (direct_cov_w / eff_denom).min(1.0);
        let cov_exp = ((exp_cov_w + typo_cov_w) / eff_denom).min(0.55);
        let cov_prompt = (cov_direct + cov_exp * (1.0 - cov_direct * 0.5)).min(1.0);

        let coverage = match mode {
            QueryMode::PrecisionQuery => cov_prompt,
            QueryMode::NaturalPrompt => {
                // Same-source CORE|ALIAS document coverage capped at 1.4x cov_prompt
                // (prevents short-title alias false-positive explosions on long prompts).
                let core_alias_terms = (c.idx_core.split_whitespace().count()
                    + c.idx_alias.split_whitespace().count())
                .clamp(3, 12) as f64;
                let cov_doc = (core_alias_hit_w / core_alias_terms.min(6.0)).min(1.0);
                let beta = ((total_slot_w - 4.0) / 4.0).clamp(0.0, 0.30);
                let anchored_doc = cov_doc.min(1.4 * cov_prompt);
                ((1.0 - beta) * cov_prompt + beta * anchored_doc).clamp(0.0, 1.0)
            }
        };

        let bm25_eff = effective_bm25(n_docs, c.bm25_raw, dom_idf.max(domain_weight));
        let field_cov = (field_quality_w / eff_denom).min(1.0);

        let mut score = 0.50 * coverage + 0.30 * bm25_eff + 0.20 * field_cov;

        if !query_paths.is_empty() && !c.paths.is_empty() {
            let path_hit = query_paths.iter().any(|qp| {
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

        if c.scope == Scope::Project && !current_branch.is_empty() && current_branch != "*" {
            if c.scope_branch == current_branch {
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

        // Wire previously-dead `hit_count` signal into scoring (capped logarithmic boost)
        if c.hit_count > 0 {
            let hit_boost = 0.04 * ((1.0 + c.hit_count as f64).ln() / 11.0_f64.ln()).min(1.0);
            score += hit_boost;
        }

        match c.drift_status {
            DriftStatus::PathMissing | DriftStatus::SymbolMissing => score -= 0.08,
            DriftStatus::FileModified => score -= 0.02,
            DriftStatus::Ok => {}
        }

        let raw_undampened = score.clamp(0.0, 1.5);
        let final_score = apply_dampening(
            raw_undampened,
            c.pinned,
            c.surfaced_count,
            c.useful_count,
            c.implicit_adopt_count,
            c.hit_count,
            cfg,
        )
        .clamp(0.0, 1.5);

        let eff_dom = match mode {
            QueryMode::PrecisionQuery => domain_weight,
            QueryMode::NaturalPrompt => dom_idf.max(domain_weight),
        };

        out.push(ScoredCandidate {
            hit: SearchHit {
                id: c.id,
                scope: c.scope,
                project_id: c.project_id,
                slug: project_slug.to_string(),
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
                domain_weight: (eff_dom * 10_000.0).round() / 10_000.0,
                updated_at: c.updated_at,
                matched_via: matched_via.to_string(),
            },
            raw_undampened: (raw_undampened * 10_000.0).round() / 10_000.0,
            hit_count: c.hit_count,
            surfaced_count: c.surfaced_count,
            useful_count: c.useful_count,
            implicit_adopt_count: c.implicit_adopt_count,
        });
    }

    if sort_by == "recent" {
        out.sort_by(|a, b| {
            b.hit
                .updated_at
                .cmp(&a.hit.updated_at)
                .then_with(|| b.hit.score.total_cmp(&a.hit.score))
        });
    } else {
        out.sort_by(|a, b| {
            b.hit
                .score
                .total_cmp(&a.hit.score)
                .then_with(|| b.hit.updated_at.cmp(&a.hit.updated_at))
        });
    }
    out
}

/// Pure dampening helper reused verbatim by online `ScoringKernel` and offline Shadow-Replay.
pub fn apply_dampening(
    raw_undampened: f64,
    pinned: bool,
    surfaced_count: i64,
    useful_count: i64,
    implicit_adopt_count: i64,
    hit_count: i64,
    cfg: &Config,
) -> f64 {
    if !pinned
        && surfaced_count >= cfg.recall.dampen_min_surfaced
        && useful_count == 0
        && implicit_adopt_count == 0
        && hit_count == 0
    {
        let excess = (surfaced_count - cfg.recall.dampen_min_surfaced) / 5 + 1;
        let dampen = cfg.recall.dampen_decay_base.powi(excess.min(6) as i32);
        raw_undampened * dampen.max(cfg.recall.dampen_factor.min(0.95))
    } else {
        raw_undampened
    }
}

/// Single shared gating predicate for live `PreInvocation` AND offline Shadow-Replay.
pub fn evaluate_recall_gate(
    cand: &PreGateCandidate,
    cfg: &Config,
    deferred_cooldown_check: bool,
) -> &'static str {
    if cand.prev_surfaced {
        return "prev_surfaced";
    }
    let eff_score = apply_dampening(
        cand.raw_undampened,
        cand.pinned,
        cand.surfaced_count,
        cand.useful_count,
        cand.implicit_adopt_count,
        cand.hit_count,
        cfg,
    );
    if cand.coverage < cfg.recall.min_cov_star {
        return "min_cov";
    }
    if eff_score < cfg.recall.min_score {
        return "min_score";
    }
    if cand.domain_weight < cfg.recall.min_domain_weight {
        return "min_dom_w";
    }
    if deferred_cooldown_check
        && (eff_score < 0.55 || cand.coverage < 0.45 || cand.domain_weight < 1.0)
    {
        return "cooldown_high_bar";
    }
    "none"
}
