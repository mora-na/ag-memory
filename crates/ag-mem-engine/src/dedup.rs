use ag_mem_store::{map_sqlite_err, VaultStore};
use ag_mem_text::{
    build_dedup_sig_blob, decode_dedup_sig_blob, dedup_jaccard, fnv1a_64, tokenize_text, DedupSig,
};
use ag_mem_types::{AppResult, Config, MemoryKind};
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

/// Unified 5-guard similarity check shared by write-time reconciliation and offline `audit`.
/// 1. Pinned guard: NEVER match if either side is pinned (when `forbid_pinned == true`).
/// 2. Kind guard: when `strict_kind == true`, require matching `kind`.
/// 3. Version/numeric guard:
///    - Reject if either side declares `version_hashes` and the sets differ.
///    - Reject if both declare `numeric_hashes` and the sets differ.
/// 4. Symbol guard: reject if both declare symbols and symbol sets are disjoint.
/// 5. Rich-body guard: reject if both bodies have `>= 200` chars and body Jaccard `< 0.40`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_pair_similarity(
    kind_a: MemoryKind,
    pinned_a: bool,
    body_a: &str,
    sig_a: &DedupSig,
    kind_b: MemoryKind,
    pinned_b: bool,
    body_b: &str,
    sig_b: &DedupSig,
    strict_kind: bool,
    forbid_pinned: bool,
    title_threshold: f64,
    all_threshold: f64,
) -> Option<PairEvalResult> {
    if forbid_pinned && (pinned_a || pinned_b) {
        return None;
    }
    if strict_kind && kind_a != kind_b {
        return None;
    }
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

    if body_a.chars().count() >= 200 && body_b.chars().count() >= 200 {
        let b1 = body_hashes(body_a);
        let b2 = body_hashes(body_b);
        if dedup_jaccard(&b1, &b2) < 0.40 {
            return None;
        }
    }

    Some(PairEvalResult { title_sim, all_sim })
}

/// Composite offline audit & `low_risk_merge` similarity check:
/// avoids hard-vetoing on arbitrary counts/numbers while rejecting explicit mismatched semver/protocol
/// version tokens, and reinforces lexical overlap with shared file paths and same-module/same-kind signals.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_audit_pair_similarity(
    kind_a: MemoryKind,
    body_a: &str,
    paths_a: &[String],
    mod_a: &str,
    sig_a: &DedupSig,
    kind_b: MemoryKind,
    body_b: &str,
    paths_b: &[String],
    mod_b: &str,
    sig_b: &DedupSig,
    threshold: f64,
) -> Option<f64> {
    if !sig_a.version_hashes.is_empty()
        && !sig_b.version_hashes.is_empty()
        && sig_a.version_hashes != sig_b.version_hashes
    {
        return None;
    }

    let title_sim = dedup_jaccard(&sig_a.title_hashes, &sig_b.title_hashes);
    let all_sim = dedup_jaccard(&sig_a.all_hashes, &sig_b.all_hashes);
    let lex_sim = title_sim.max(all_sim);

    let path_jac = if !paths_a.is_empty() && !paths_b.is_empty() {
        let sa: HashSet<&str> = paths_a.iter().map(String::as_str).collect();
        let sb: HashSet<&str> = paths_b.iter().map(String::as_str).collect();
        let inter = sa.intersection(&sb).count();
        let uni = sa.len() + sb.len() - inter;
        if uni > 0 {
            inter as f64 / uni as f64
        } else {
            0.0
        }
    } else {
        0.0
    };
    // Distinct code entities (both declare symbols and symbol sets are completely disjoint,
    // even inside the same file like `OrderService.create` vs `OrderService.cancel`) are never duplicates.
    if !sig_a.symbol_hashes.is_empty()
        && !sig_b.symbol_hashes.is_empty()
        && dedup_jaccard(&sig_a.symbol_hashes, &sig_b.symbol_hashes) == 0.0
    {
        return None;
    }
    let same_specific_mod =
        kind_a == kind_b && mod_a == mod_b && !mod_a.is_empty() && !mod_a.starts_with('_');

    let composite_sim = if path_jac > 0.0 && lex_sim >= 0.25 {
        (lex_sim.max(0.65 * lex_sim + 0.35 * path_jac)
            + if same_specific_mod { 0.05 } else { 0.0 })
        .min(1.0)
    } else {
        (lex_sim + if same_specific_mod && lex_sim >= 0.45 { 0.05 } else { 0.0 }).min(1.0)
    };

    if composite_sim < threshold {
        return None;
    }
    if body_a.chars().count() >= 300 && body_b.chars().count() >= 300 && path_jac < 0.50 {
        let b1 = body_hashes(body_a);
        let b2 = body_hashes(body_b);
        if dedup_jaccard(&b1, &b2) < 0.25 {
            return None;
        }
    }
    Some(composite_sim)
}

/// Find top-N write-time near-duplicate candidates (for `reconcile_tickets` CAS).
#[allow(clippy::too_many_arguments)]
pub fn find_write_near_duplicates(
    vault: &VaultStore,
    project_id: &str,
    scope_branch: &str,
    kind: MemoryKind,
    title: &str,
    summary: &str,
    body: &str,
    symbols: &[String],
    paths: &[String],
    cfg: &Config,
    limit: usize,
) -> AppResult<Vec<NearDupMatch>> {
    if !cfg.dedup.enabled || limit == 0 {
        return Ok(Vec::new());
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
               AND m.kind = ?3",
        )
        .map_err(|e| map_sqlite_err("dedup_scan_prep", e))?;

    let rows = stmt
        .query_map(params![project_id, scope_branch, kind.as_str()], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)? != 0,
                r.get::<_, String>(3)?,
                r.get::<_, Vec<u8>>(4)?,
            ))
        })
        .map_err(|e| map_sqlite_err("dedup_scan_q", e))?;

    let mut matches = Vec::new();
    for row in rows {
        let (doc_id, mem_id, pinned, existing_body, blob) =
            row.map_err(|e| map_sqlite_err("dedup_scan_row", e))?;
        let cand_sig = decode_dedup_sig_blob(&blob);
        let Some(eval) = evaluate_pair_similarity(
            kind,
            false,
            body,
            &incoming_sig,
            kind,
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
        matches.push(NearDupMatch {
            memory_id: mem_id,
            doc_id,
            title_sim: eval.title_sim,
            all_sim: eval.all_sim,
        });
    }

    matches.sort_by(|a, b| {
        b.title_sim
            .max(b.all_sim)
            .total_cmp(&a.title_sim.max(a.all_sim))
    });
    matches.truncate(limit);
    Ok(matches)
}

#[allow(clippy::too_many_arguments)]
pub fn find_write_near_duplicate(
    vault: &VaultStore,
    project_id: &str,
    scope_branch: &str,
    kind: MemoryKind,
    title: &str,
    summary: &str,
    body: &str,
    symbols: &[String],
    paths: &[String],
    cfg: &Config,
) -> AppResult<Option<NearDupMatch>> {
    Ok(find_write_near_duplicates(
        vault,
        project_id,
        scope_branch,
        kind,
        title,
        summary,
        body,
        symbols,
        paths,
        cfg,
        1,
    )?
    .into_iter()
    .next())
}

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

pub fn audit_near_duplicates(
    vault: &VaultStore,
    project_id: &str,
    threshold: f64,
) -> AppResult<AuditDupReport> {
    audit_near_duplicates_cancellable(vault, project_id, threshold, None)
}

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
            "SELECT m.id, m.kind, m.pinned, m.title, m.body, m.paths_json, m.module_scope, idx.dedup_sig_blob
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
            let paths_json: String = r.get(5)?;
            let blob: Vec<u8> = r.get(7)?;
            Ok((
                r.get::<_, String>(0)?,
                MemoryKind::from_str(&kind_s).unwrap_or(MemoryKind::Gotcha),
                r.get::<_, i64>(2)? != 0,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                serde_json::from_str::<Vec<String>>(&paths_json).unwrap_or_default(),
                r.get::<_, String>(6)?,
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

    // Lower prefix-filter recall threshold slightly so pairs with strong path/module overlap
    // plus moderate lexical similarity enter candidate evaluation.
    let cand_threshold = (threshold - 0.15).max(0.30);
    let mut cand_pairs: HashSet<(usize, usize)> = HashSet::new();
    collect_prefix_filter_candidates(
        items.len(),
        cand_threshold,
        |i| items[i].7.title_hashes.as_slice(),
        &mut cand_pairs,
    );
    if let Some(c) = cancel {
        c.check_cancelled()?;
    }
    collect_prefix_filter_candidates(
        items.len(),
        cand_threshold,
        |i| items[i].7.all_hashes.as_slice(),
        &mut cand_pairs,
    );

    // Also link pairs sharing >= 1 non-trivial file path or same specific module+kind
    let mut by_path: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, item) in items.iter().enumerate() {
        for p in &item.5 {
            if !p.is_empty() {
                by_path.entry(p.as_str()).or_default().push(idx);
            }
        }
    }
    for posting in by_path.values() {
        if posting.len() < 2 || posting.len() > 64 {
            continue;
        }
        for a in 0..posting.len() {
            for &j in &posting[(a + 1)..] {
                let i = posting[a];
                if i < j {
                    cand_pairs.insert((i, j));
                } else if j < i {
                    cand_pairs.insert((j, i));
                }
            }
        }
    }

    let mut sorted_cands: Vec<(usize, usize)> = cand_pairs.into_iter().collect();
    sorted_cands.sort_unstable();

    let mut pairs = Vec::new();
    for (idx, (i, j)) in sorted_cands.into_iter().enumerate() {
        if idx % 256 == 0 {
            if let Some(c) = cancel {
                c.check_cancelled()?;
            }
        }
        let (id_a, kind_a, _pinned_a, title_a, body_a, paths_a, mod_a, sig_a) = &items[i];
        let (id_b, kind_b, _pinned_b, title_b, body_b, paths_b, mod_b, sig_b) = &items[j];

        let Some(composite_sim) = evaluate_audit_pair_similarity(
            *kind_a,
            body_a,
            paths_a,
            mod_a,
            sig_a,
            *kind_b,
            body_b,
            paths_b,
            mod_b,
            sig_b,
            threshold,
        ) else {
            continue;
        };

        pairs.push(DuplicatePair {
            id_a: id_a.clone(),
            id_b: id_b.clone(),
            title_a: title_a.clone(),
            title_b: title_b.clone(),
            similarity: (composite_sim * 1000.0).round() / 1000.0,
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
