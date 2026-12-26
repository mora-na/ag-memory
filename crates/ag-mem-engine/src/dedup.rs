use ag_mem_store::{map_sqlite_err, VaultStore};
use ag_mem_text::{
    build_dedup_sig_blob, decode_dedup_sig_blob, dedup_jaccard, fnv1a_64, tokenize_text, DedupSig,
};
use ag_mem_types::{AppResult, Config, MemoryKind, MemoryLayer};
use rusqlite::params;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
pub struct NearDupMatch {
    pub memory_id: String,
    pub doc_id: i64,
    pub title_sim: f64,
    pub all_sim: f64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DuplicatePair {
    pub id_a: String,
    pub id_b: String,
    pub title_a: String,
    pub title_b: String,
    pub similarity: f64,
    pub cross_kind: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct AuditDupReport {
    pub pairs: Vec<DuplicatePair>,
    pub scanned_count: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct PairEvalResult {
    pub title_sim: f64,
    pub all_sim: f64,
}

fn body_hashes(body: &str) -> Vec<u64> {
    let mut v: Vec<u64> = tokenize_text(body, true, &[])
        .keys()
        .map(|k| fnv1a_64(k.as_bytes()))
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// Unified 5-guard similarity check shared by write-time dedup and offline `audit`.
/// 1. Pinned guard: NEVER match if either side is pinned (in write-time mode).
/// 2. Layer/kind guard: when `strict_kind_layer == true`, require matching `kind` and `layer`.
/// 3. Version/numeric guard (`DSG2`):
///    - Reject if either side declares `version_hashes` and the sets differ.
///    - Reject if both declare `numeric_hashes` and the sets differ.
/// 4. Symbol guard: reject if both declare symbols and symbol sets are disjoint.
/// 5. Rich-body guard: reject if both bodies have `>= 200` chars and body Jaccard `< 0.40`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_pair_similarity(
    kind_a: MemoryKind,
    layer_a: MemoryLayer,
    pinned_a: bool,
    body_a: &str,
    sig_a: &DedupSig,
    kind_b: MemoryKind,
    layer_b: MemoryLayer,
    pinned_b: bool,
    body_b: &str,
    sig_b: &DedupSig,
    strict_kind_layer: bool,
    forbid_pinned: bool,
    title_threshold: f64,
    all_threshold: f64,
) -> Option<PairEvalResult> {
    // Guard 1: pinned
    if forbid_pinned && (pinned_a || pinned_b) {
        return None;
    }

    // Guard 2: layer / kind
    if strict_kind_layer && (kind_a != kind_b || layer_a != layer_b) {
        return None;
    }

    // Guard 3: version / numeric (`DSG2`)
    if (!sig_a.version_hashes.is_empty() || !sig_b.version_hashes.is_empty())
        && sig_a.version_hashes != sig_b.version_hashes
    {
        return None;
    }
    if !sig_a.numeric_hashes.is_empty()
        && !sig_b.numeric_hashes.is_empty()
        && sig_a.numeric_hashes != sig_b.numeric_hashes
    {
        return None;
    }

    // Guard 4: symbol disjointness
    if !sig_a.symbol_hashes.is_empty()
        && !sig_b.symbol_hashes.is_empty()
        && dedup_jaccard(&sig_a.symbol_hashes, &sig_b.symbol_hashes) == 0.0
    {
        return None;
    }

    let title_sim = dedup_jaccard(&sig_a.title_hashes, &sig_b.title_hashes);
    let all_sim = dedup_jaccard(&sig_a.all_hashes, &sig_b.all_hashes);
    if title_sim < title_threshold && all_sim < all_threshold {
        return None;
    }

    // Guard 5: rich-body guard
    if body_a.chars().count() >= 200 && body_b.chars().count() >= 200 {
        let b1 = body_hashes(body_a);
        let b2 = body_hashes(body_b);
        if dedup_jaccard(&b1, &b2) < 0.40 {
            return None;
        }
    }

    Some(PairEvalResult { title_sim, all_sim })
}

/// Fast (`<0.5ms`) write-time near-dedup candidate finder via `dedup_sig_blob`.
/// Filters `m.kind` and `m.layer` directly in SQL and enforces all 5 guards.
#[allow(clippy::too_many_arguments)]
pub fn find_write_near_duplicate(
    vault: &VaultStore,
    project_id: &str,
    scope_branch: &str,
    kind: MemoryKind,
    layer: MemoryLayer,
    title: &str,
    summary: &str,
    body: &str,
    symbols: &[String],
    paths: &[String],
    cfg: &Config,
) -> AppResult<Option<NearDupMatch>> {
    if !cfg.dedup.enabled {
        return Ok(None);
    }

    let incoming_blob = build_dedup_sig_blob(title, summary, symbols, paths);
    let incoming_sig = decode_dedup_sig_blob(&incoming_blob);

    let mut stmt = vault
        .conn()
        .prepare(
            "SELECT m.doc_id, m.id, m.pinned, m.body, idx.dedup_sig_blob
             FROM memories m
             JOIN memory_search_index idx ON idx.doc_id = m.doc_id
             WHERE m.project_id = ?1
               AND m.status = 'active'
               AND m.scope_branch = ?2
               AND m.kind = ?3
               AND m.layer = ?4",
        )
        .map_err(|e| map_sqlite_err("dedup_scan_prep", e))?;

    let rows = stmt
        .query_map(
            params![project_id, scope_branch, kind.as_str(), layer.as_str()],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)? != 0,
                    r.get::<_, String>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                ))
            },
        )
        .map_err(|e| map_sqlite_err("dedup_scan_q", e))?;

    let mut best: Option<NearDupMatch> = None;

    for row in rows {
        let (doc_id, mem_id, pinned, existing_body, blob) =
            row.map_err(|e| map_sqlite_err("dedup_scan_row", e))?;
        let cand_sig = decode_dedup_sig_blob(&blob);
        let Some(eval) = evaluate_pair_similarity(
            kind,
            layer,
            false,
            body,
            &incoming_sig,
            kind,
            layer,
            pinned,
            &existing_body,
            &cand_sig,
            true,
            true,
            cfg.dedup.title_threshold,
            cfg.dedup.similarity_threshold,
        ) else {
            continue;
        };

        let score = eval.title_sim.max(eval.all_sim);
        let replace = best
            .as_ref()
            .map(|b| score > b.title_sim.max(b.all_sim))
            .unwrap_or(true);
        if replace {
            best = Some(NearDupMatch {
                memory_id: mem_id,
                doc_id,
                title_sim: eval.title_sim,
                all_sim: eval.all_sim,
            });
        }
    }

    Ok(best)
}

/// Exact df-ascending Prefix Filtering candidate generator for a single hash-set channel.
/// For every pair `(i, j)` with `Jaccard(S_i, S_j) >= threshold`, the minimum-rank shared
/// token lies in BOTH prefixes of length `|S| - ceil(threshold * |S|) + 1` (zero false negatives).
fn collect_prefix_filter_candidates<'a, F>(
    count: usize,
    threshold: f64,
    get_set: F,
    pairs_out: &mut HashSet<(usize, usize)>,
) where
    F: Fn(usize) -> &'a [u64],
{
    if count < 2 {
        return;
    }
    let t = threshold.clamp(0.0, 1.0);
    if t <= 0.0 {
        for i in 0..count {
            for j in (i + 1)..count {
                pairs_out.insert((i, j));
            }
        }
        return;
    }

    let mut df: HashMap<u64, usize> = HashMap::new();
    for i in 0..count {
        for &h in get_set(i) {
            *df.entry(h).or_insert(0) += 1;
        }
    }

    let mut inverted: HashMap<u64, Vec<usize>> = HashMap::new();
    for i in 0..count {
        let s = get_set(i);
        if s.is_empty() {
            continue;
        }
        let mut ranked: Vec<(usize, u64)> = s.iter().map(|&h| (df[&h], h)).collect();
        ranked.sort_unstable();
        let req = (t * (s.len() as f64)).ceil() as usize;
        let prefix_len = s.len().saturating_sub(req).saturating_add(1).min(s.len());
        for &(_, h) in ranked.iter().take(prefix_len) {
            inverted.entry(h).or_default().push(i);
        }
    }

    for posting in inverted.values() {
        if posting.len() < 2 {
            continue;
        }
        for a in 0..posting.len() {
            let i = posting[a];
            for &j in &posting[(a + 1)..] {
                if i < j {
                    pairs_out.insert((i, j));
                } else if j < i {
                    pairs_out.insert((j, i));
                }
            }
        }
    }
}

/// Audit pairwise near-duplicates (up to 5,000 active rows) using separate df-ascending
/// Prefix Filtering over `title_hashes` and `all_hashes`.
pub fn audit_near_duplicates(
    vault: &VaultStore,
    project_id: &str,
    threshold: f64,
) -> AppResult<AuditDupReport> {
    audit_near_duplicates_cancellable(vault, project_id, threshold, None)
}

/// Cancellable pairwise near-duplicate audit honoring SQLite `SQLITE_INTERRUPT` and `CancelToken`.
pub fn audit_near_duplicates_cancellable(
    vault: &VaultStore,
    project_id: &str,
    threshold: f64,
    cancel: Option<&crate::ops::CancelToken>,
) -> AppResult<AuditDupReport> {
    use std::str::FromStr;

    const MAX_SCAN: usize = 5000;

    if let Some(c) = cancel {
        c.check_cancelled()?;
    }

    let mut stmt = vault
        .conn()
        .prepare(
            "SELECT m.id, m.kind, m.layer, m.pinned, m.title, m.body, idx.dedup_sig_blob
             FROM memories m
             JOIN memory_search_index idx ON idx.doc_id = m.doc_id
             WHERE m.project_id = ?1 AND m.status = 'active'
             ORDER BY m.updated_at DESC
             LIMIT ?2",
        )
        .map_err(|e| map_sqlite_err("audit_dup_prep", e))?;

    let rows = stmt
        .query_map(params![project_id, (MAX_SCAN + 1) as i64], |r| {
            let kind_s: String = r.get(1)?;
            let layer_s: String = r.get(2)?;
            let blob: Vec<u8> = r.get(6)?;
            Ok((
                r.get::<_, String>(0)?,
                MemoryKind::from_str(&kind_s).unwrap_or(MemoryKind::Gotcha),
                MemoryLayer::from_str(&layer_s).unwrap_or(MemoryLayer::L2Semantic),
                r.get::<_, i64>(3)? != 0,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                decode_dedup_sig_blob(&blob),
            ))
        })
        .map_err(|e| map_sqlite_err("audit_dup_q", e))?;

    let mut items = Vec::new();
    for row in rows {
        items.push(row.map_err(|e| map_sqlite_err("audit_dup_row", e))?);
    }

    let truncated = items.len() > MAX_SCAN;
    if truncated {
        items.truncate(MAX_SCAN);
    }
    let scanned_count = items.len();

    let mut cand_pairs: HashSet<(usize, usize)> = HashSet::new();
    collect_prefix_filter_candidates(
        items.len(),
        threshold,
        |i| items[i].6.title_hashes.as_slice(),
        &mut cand_pairs,
    );
    if let Some(c) = cancel {
        c.check_cancelled()?;
    }
    collect_prefix_filter_candidates(
        items.len(),
        threshold,
        |i| items[i].6.all_hashes.as_slice(),
        &mut cand_pairs,
    );

    let mut sorted_cands: Vec<(usize, usize)> = cand_pairs.into_iter().collect();
    sorted_cands.sort_unstable();

    let mut pairs = Vec::new();
    for (idx, (i, j)) in sorted_cands.into_iter().enumerate() {
        if idx % 256 == 0 {
            if let Some(c) = cancel {
                c.check_cancelled()?;
            }
        }
        let (id_a, kind_a, layer_a, pinned_a, title_a, body_a, sig_a) = &items[i];
        let (id_b, kind_b, layer_b, pinned_b, title_b, body_b, sig_b) = &items[j];
        let Some(eval) = evaluate_pair_similarity(
            *kind_a,
            *layer_a,
            *pinned_a,
            body_a,
            sig_a,
            *kind_b,
            *layer_b,
            *pinned_b,
            body_b,
            sig_b,
            false, // audit surfaces cross-kind near-dups too
            false,
            threshold,
            threshold,
        ) else {
            continue;
        };
        let sim = eval.title_sim.max(eval.all_sim);
        pairs.push(DuplicatePair {
            id_a: id_a.clone(),
            id_b: id_b.clone(),
            title_a: title_a.clone(),
            title_b: title_b.clone(),
            similarity: (sim * 1000.0).round() / 1000.0,
            cross_kind: kind_a != kind_b,
        });
    }

    pairs.sort_by(|a, b| b.similarity.total_cmp(&a.similarity));
    pairs.truncate(30);
    Ok(AuditDupReport {
        pairs,
        scanned_count,
        truncated,
    })
}
