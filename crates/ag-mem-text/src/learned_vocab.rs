use crate::security::contains_secret;
use crate::synonyms::compile_synonym_atom;
use crate::tokenizer::{
    is_cjk, is_in_zh_lexicon, is_soft_generic_token, is_zh_stop_word, tokenize_cjk_primary_clause,
    QueryTokenKind,
};
use ag_mem_types::{sha256_hex, LearnedVocabEntry};
use std::collections::BTreeMap;

pub const MAX_ACTIVE_LEARNED_VOCAB: usize = 512;
/// Strictly lower than human-curated `synonyms.toml` weight (0.72).
pub const LEARNED_ALIAS_WEIGHT: f64 = 0.65;

/// Compiled runtime view of `vault_learned_vocab` (`status = 'active'`).
/// Zero-Reindex contract: static FTS5 indexes are never rebuilt when this changes.
#[derive(Debug, Clone, Default)]
pub struct LearnedVocabSnapshot {
    /// `cjk_compound`: term -> minimal FTS5 atom list (guaranteed `len >= 2`, zero `u_*` tokens).
    pub cjk_compounds: BTreeMap<String, Vec<String>>,
    /// `cooccur_alias`: source term -> validated DNF conjunction clauses.
    pub cooccur_aliases: BTreeMap<String, Vec<Vec<String>>>,
    pub vocab_hash: String,
}

impl LearnedVocabSnapshot {
    pub fn from_entries(entries: &[LearnedVocabEntry]) -> Self {
        let mut cjk_compounds = BTreeMap::new();
        let mut cooccur_aliases = BTreeMap::new();
        let mut hash_buf = String::new();

        for e in entries.iter().take(MAX_ACTIVE_LEARNED_VOCAB) {
            if e.status != "active" {
                continue;
            }
            if contains_secret(&e.term) {
                continue;
            }
            match e.kind.as_str() {
                "cjk_compound" => {
                    if let Some(valid_atoms) = validate_cjk_compound_candidate(&e.term) {
                        hash_buf.push_str("c:");
                        hash_buf.push_str(&e.term);
                        hash_buf.push('\n');
                        cjk_compounds.insert(e.term.clone(), valid_atoms);
                    }
                }
                "cooccur_alias" => {
                    let parsed: Vec<Vec<String>> =
                        serde_json::from_str(&e.target_clauses_json).unwrap_or_default();
                    let mut validated: Vec<Vec<String>> = Vec::new();
                    for cl in parsed {
                        if cl.is_empty() {
                            continue;
                        }
                        if cl.iter().any(|t| contains_secret(t) || t.starts_with("u_")) {
                            continue;
                        }
                        if !validated.contains(&cl) {
                            validated.push(cl);
                        }
                    }
                    if validated.is_empty() {
                        if let Some(atom) = compile_synonym_atom(&e.term) {
                            validated = atom.clauses;
                        }
                    }
                    if !validated.is_empty() {
                        let key = e.term.trim().to_ascii_lowercase();
                        hash_buf.push_str("a:");
                        hash_buf.push_str(&key);
                        hash_buf.push(':');
                        hash_buf.push_str(&e.target_clauses_json);
                        hash_buf.push('\n');
                        cooccur_aliases.insert(key, validated);
                    }
                }
                _ => {}
            }
        }

        Self {
            cjk_compounds,
            cooccur_aliases,
            vocab_hash: sha256_hex(hash_buf.as_bytes()),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.cjk_compounds.is_empty() && self.cooccur_aliases.is_empty()
    }
}

/// Hard admission gate for Zero-Reindex `cjk_compound` entries:
/// 1. 3..=6 pure CJK chars, not in static `ZH_LEXICON`, not a stopword/soft-generic, no secret.
/// 2. `tokenize_cjk_primary_clause(term)` produces `>= 2` tokens.
/// 3. **ZERO `u_*` single-character tokens** (prevents `"幂等键"` -> `["幂等", "u_键"]` split miss).
/// 4. At least 2 atoms are NOT already in `ZH_LEXICON` (i.e. genuine OOV `UnmatchedBigram` fragmentation).
pub fn validate_cjk_compound_candidate(term: &str) -> Option<Vec<String>> {
    let trimmed = term.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if !(3..=6).contains(&chars.len()) {
        return None;
    }
    if !chars.iter().all(|&c| is_cjk(c)) {
        return None;
    }
    if is_in_zh_lexicon(trimmed) || is_zh_stop_word(trimmed) || is_soft_generic_token(trimmed) {
        return None;
    }
    if contains_secret(trimmed) {
        return None;
    }
    let atoms = tokenize_cjk_primary_clause(trimmed);
    if atoms.len() < 2 {
        return None;
    }
    // Critical boundary guard: reject ANY single-char `u_*` atom (e.g. "幂等键" -> "u_键")
    if atoms.iter().any(|a| a.starts_with("u_")) {
        return None;
    }
    let oov_bigram_count = atoms
        .iter()
        .filter(|a| !is_in_zh_lexicon(a) && a.chars().count() >= 2)
        .count();
    if oov_bigram_count < 2 {
        return None;
    }
    Some(atoms)
}

/// Utility helper returning whether a token would be classified as `UnmatchedBigram`.
pub fn classify_learned_atom_kind(atom: &str) -> QueryTokenKind {
    if is_soft_generic_token(atom) {
        QueryTokenKind::SoftGeneric
    } else if is_in_zh_lexicon(atom) {
        QueryTokenKind::Exact
    } else {
        QueryTokenKind::UnmatchedBigram
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_idempotency_key_due_to_u_char_boundary_split() {
        // "幂等" is in ZH_LEXICON, leaving "键" as single-char `u_键`
        assert!(
            validate_cjk_compound_candidate("幂等键").is_none(),
            "must reject candidate that emits u_* single-char atom"
        );
    }

    #[test]
    fn accepts_pure_oov_four_char_compound_without_u_atoms() {
        let res = validate_cjk_compound_candidate("清分对账");
        assert!(res.is_some(), "expected OOV 4-char CJK compound to pass");
        let atoms = res.unwrap();
        assert!(atoms.len() >= 2);
        assert!(atoms.iter().all(|a| !a.starts_with("u_")));
    }

    #[test]
    fn rejects_short_or_already_known_or_ascii() {
        assert!(validate_cjk_compound_candidate("对账").is_none());
        assert!(validate_cjk_compound_candidate("反向代理").is_none());
        // "反向代理" and "网关" are both in ZH_LEXICON -> 0 OOV bigrams
        assert!(validate_cjk_compound_candidate("反向代理网关").is_none());
        assert!(validate_cjk_compound_candidate("redis缓存").is_none());
    }
}
