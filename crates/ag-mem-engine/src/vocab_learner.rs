use ag_mem_store::VaultStore;
use ag_mem_text::{
    contains_secret, is_cjk, validate_cjk_compound_candidate, MAX_ACTIVE_LEARNED_VOCAB,
};
use ag_mem_types::{now_ts, AppResult, LearnedVocabEntry};
use std::collections::{HashMap, HashSet};

const MAX_PROMOTIONS_PER_CYCLE: usize = 10;
const MIN_SUPPORT_CORPUS: i64 = 3;
const DEMOTE_PRECISION_THRESHOLD: f64 = 0.40;
const DEMOTE_MIN_EXPOSURES: i64 = 5;

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct VocabLearnReport {
    pub scanned_l2: usize,
    pub promoted: usize,
    pub demoted: usize,
    pub active_total: i64,
}

/// Anti-poisoned Zero-Reindex learned vocab refresh.
/// STRICTLY scans active `L2_SEMANTIC` memories' `title`, `search_aliases`, `symbols`, and `tags`.
/// NEVER reads `wal_events`, `body`, `L1_EPISODIC`, or raw user prompts.
pub fn refresh_learned_vocab(vault: &VaultStore, project_id: &str) -> AppResult<VocabLearnReport> {
    let now = now_ts();
    let active_l2 = vault.list_active_l2_for_gc(project_id, 500)?;
    let mut rep = VocabLearnReport {
        scanned_l2: active_l2.len(),
        ..VocabLearnReport::default()
    };

    // Document-frequency count of valid 3..6 char CJK OOV compounds across active L2 metadata
    let mut compound_df: HashMap<String, (i64, Vec<String>)> = HashMap::new();
    for m in &active_l2 {
        let mut seen_in_doc: HashSet<String> = HashSet::new();
        let meta_text = format!(
            "{} {} {} {}",
            m.memory.title,
            m.memory.search_aliases,
            m.memory.symbols.join(" "),
            m.memory.tags.join(" ")
        );
        let chars: Vec<char> = meta_text.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if is_cjk(chars[i]) {
                let start = i;
                while i < chars.len() && is_cjk(chars[i]) {
                    i += 1;
                }
                let run = &chars[start..i];
                for len in 3..=6usize.min(run.len()) {
                    for s in 0..=run.len() - len {
                        let cand: String = run[s..s + len].iter().collect();
                        if !seen_in_doc.insert(cand.clone()) {
                            continue;
                        }
                        if let Some(atoms) = validate_cjk_compound_candidate(&cand) {
                            let e = compound_df.entry(cand).or_insert((0, atoms));
                            e.0 += 1;
                        }
                    }
                }
            } else {
                i += 1;
            }
        }
    }

    let existing_list = vault.list_all_learned_vocab(2000)?;
    let mut existing: HashMap<String, LearnedVocabEntry> = existing_list
        .into_iter()
        .map(|e| (e.term.clone(), e))
        .collect();
    let mut active_count = existing
        .values()
        .filter(|e| e.status == "active")
        .count();

    // Demote poor-precision or orphaned active entries (zero staleness after archiving/refactoring)
    let mut to_upsert: Vec<LearnedVocabEntry> = Vec::new();
    for entry in existing.values_mut() {
        let total_fb = entry.positive_hits + entry.negative_hits;
        if entry.status == "active"
            && ((total_fb >= DEMOTE_MIN_EXPOSURES && entry.precision_ema < DEMOTE_PRECISION_THRESHOLD)
                || (entry.kind == "cjk_compound"
                    && entry.source == "corpus_pmi"
                    && !compound_df
                        .get(&entry.term)
                        .is_some_and(|(df, _)| *df >= MIN_SUPPORT_CORPUS)))
        {
            entry.status = "demoted".to_string();
            entry.updated_at = now;
            active_count = active_count.saturating_sub(1);
            rep.demoted += 1;
            to_upsert.push(entry.clone());
        }
    }

    // Collect candidates meeting hard admission gate + minimum corpus support
    let mut candidates: Vec<(String, i64, Vec<String>)> = compound_df
        .into_iter()
        .filter(|(term, (df, _))| *df >= MIN_SUPPORT_CORPUS && !contains_secret(term))
        .map(|(term, (df, atoms))| (term, df, atoms))
        .collect();
    candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut promoted_this_cycle = 0usize;
    for (term, df, atoms) in candidates {
        let atoms_json = serde_json::to_string(&atoms).unwrap_or_else(|_| "[]".to_string());
        if let Some(prev) = existing.get_mut(&term) {
            if prev.status == "demoted" {
                continue;
            }
            if prev.status == "candidate"
                && promoted_this_cycle < MAX_PROMOTIONS_PER_CYCLE
                && active_count < MAX_ACTIVE_LEARNED_VOCAB
            {
                prev.status = "active".to_string();
                prev.support_count = df;
                prev.fts_atoms_json = atoms_json;
                prev.updated_at = now;
                active_count += 1;
                promoted_this_cycle += 1;
                rep.promoted += 1;
                to_upsert.push(prev.clone());
            } else if prev.support_count != df {
                prev.support_count = df;
                prev.updated_at = now;
                to_upsert.push(prev.clone());
            }
        } else {
            let can_activate = promoted_this_cycle < MAX_PROMOTIONS_PER_CYCLE
                && active_count < MAX_ACTIVE_LEARNED_VOCAB;
            let status = if can_activate {
                active_count += 1;
                promoted_this_cycle += 1;
                rep.promoted += 1;
                "active"
            } else {
                "candidate"
            };
            to_upsert.push(LearnedVocabEntry {
                term,
                kind: "cjk_compound".to_string(),
                fts_atoms_json: atoms_json,
                target_clauses_json: "[]".to_string(),
                support_count: df,
                positive_hits: 0,
                negative_hits: 0,
                precision_ema: 0.70,
                source: "corpus_pmi".to_string(),
                status: status.to_string(),
                created_at: now,
                updated_at: now,
            });
        }
    }

    if !to_upsert.is_empty() {
        vault.with_write_tx("vocab_learn_refresh", |v| {
            for e in &to_upsert {
                v.upsert_learned_vocab(e)?;
            }
            Ok(())
        })?;
    }

    let (act, _, _) = vault.counts_learned_vocab()?;
    rep.active_total = act;
    Ok(rep)
}
