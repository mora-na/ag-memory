mod cjk;
mod ident;
mod lemma;
mod lexicon;
mod signatures;

pub use cjk::{is_cjk, tokenize_cjk_primary_clause};
pub use lemma::lemmatize_en;
pub use lexicon::ZH_LEXICON_MAX_CHARS;
pub use signatures::{
    build_dedup_sig_blob, build_term_sig_blob, char_trigrams, decode_dedup_sig_blob,
    decode_term_sig_blob, dedup_jaccard, fnv1a_64, DedupSig, TermSigEntry, FIELD_ALIAS, FIELD_CORE,
    FIELD_DETAIL,
};

/// Build an adjacent bigram-pair disjunction FTS5 expression for an OOV CJK run.
/// For `k >= 2` bigrams `[b1, b2, ..., bk]`, emits `(b1 AND b2) OR (b2 AND b3) ...`
/// so at least 3 consecutive chars must match while still recalling >=67% partial hits.
pub fn fts_oov_pair_expr(bigrams: &[String]) -> Option<String> {
    if bigrams.len() < 2 {
        return None;
    }
    let capped = &bigrams[..bigrams.len().min(6)];
    let pairs: Vec<String> = capped
        .windows(2)
        .map(|w| format!("(\"{}\" AND \"{}\")", w[0].replace('"', ""), w[1].replace('"', "")))
        .collect();
    Some(format!("({})", pairs.join(" OR ")))
}

use cjk::segment_cjk_run;
use ident::{emit_ascii_ident, try_emit_version};
use lexicon::{EN_STOP_WORDS, SOFT_GENERIC_WORDS, ZH_LEXICON, ZH_STOP_WORDS};
use std::collections::{BTreeMap, HashSet};
use unicode_normalization::UnicodeNormalization;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryTokenKind {
    Exact,
    UnmatchedBigram,
    SoftGeneric,
}

#[derive(Debug, Clone)]
pub struct QueryTokenSlot {
    pub token: String,
    pub kind: QueryTokenKind,
    /// PRE-IDF base weight: Exact=1.0, UnmatchedBigram=0.55, SoftGeneric=0.25.
    pub base_weight: f64,
    /// Nested 2-char CJK sub-words of 3+ char lexicon hits (weight 0.55), NOT separate slots.
    pub sub_alternatives: Vec<String>,
    /// Adjacent bigrams when this slot represents a folded OOV CJK run (`L >= 3`).
    pub oov_bigrams: Vec<String>,
}

pub fn is_soft_generic_token(tok: &str) -> bool {
    SOFT_GENERIC_WORDS.contains(tok)
}

pub fn is_in_zh_lexicon(tok: &str) -> bool {
    ZH_LEXICON.contains(tok)
}

pub fn is_zh_stop_word(tok: &str) -> bool {
    ZH_STOP_WORDS.contains(tok)
}

/// Strip leading Antigravity slash commands (e.g., `/boost `, `/plan `, `/compact `).
pub fn strip_leading_slash_commands(text: &str) -> &str {
    const KNOWN: &[&str] = &[
        "/boost", "/plan", "/compact", "/goal", "/grill-me", "/teamwork",
        "/learn", "/schedule", "/browser", "/swarm", "/theme", "/plugin",
        "/automation",
    ];
    let mut s = text.trim_start();
    loop {
        let mut matched = false;
        for cmd in KNOWN {
            if let Some(rest) = s.strip_prefix(cmd) {
                let next_ok = rest
                    .chars()
                    .next()
                    .map(|c| c.is_whitespace() || c == ':')
                    .unwrap_or(true);
                if next_ok {
                    s = rest.trim_start_matches(|c: char| c.is_whitespace() || c == ':');
                    matched = true;
                    break;
                }
            }
        }
        if !matched {
            break;
        }
    }
    s
}

/// Segment a CJK run for structured query slots:
/// - Matched lexicon words emit `Exact` (or `SoftGeneric`), attaching any 2-char lexicon sub-words
///   into `sub_alternatives` rather than splitting them into separate slots.
/// - Unmatched bigrams/chars emit `UnmatchedBigram` (0.55 base weight).
fn segment_cjk_query_slots(
    run: &[char],
    out: &mut Vec<(String, QueryTokenKind, Vec<String>, Vec<String>)>,
) {
    let n = run.len();
    if n == 0 {
        return;
    }
    let mut i = 0;
    let mut unmatched: Vec<char> = Vec::new();
    let flush_unmatched = |buf: &mut Vec<char>,
                           out: &mut Vec<(String, QueryTokenKind, Vec<String>, Vec<String>)>| {
        if buf.is_empty() {
            return;
        }
        let mut raw = Vec::new();
        segment_cjk_run(buf, &mut raw, false, false);
        if raw.len() >= 2 && buf.len() >= 3 && raw.iter().all(|t| !t.starts_with("u_")) {
            // Fold contiguous OOV CJK run into 1 slot with adjacent bigram-pair DNF alternatives
            let capped: Vec<String> = raw.into_iter().take(6).collect();
            let head = capped[0].clone();
            let subs = capped[1..].to_vec();
            out.push((head, QueryTokenKind::UnmatchedBigram, subs, capped));
        } else {
            for tok in raw {
                let kind = if SOFT_GENERIC_WORDS.contains(tok.as_str()) {
                    QueryTokenKind::SoftGeneric
                } else {
                    QueryTokenKind::UnmatchedBigram
                };
                out.push((tok, kind, Vec::new(), Vec::new()));
            }
        }
        buf.clear();
    };

    while i < n {
        let mut matched_len = 0usize;
        let max_len = (n - i).min(ZH_LEXICON_MAX_CHARS);
        for len in (2..=max_len).rev() {
            let cand: String = run[i..i + len].iter().collect();
            if ZH_LEXICON.contains(cand.as_str()) {
                matched_len = len;
                break;
            }
        }
        if matched_len > 0 {
            flush_unmatched(&mut unmatched, out);
            let word: String = run[i..i + matched_len].iter().collect();
            if !ZH_STOP_WORDS.contains(word.as_str()) {
                let mut subs = Vec::new();
                if matched_len >= 3 {
                    let chars: Vec<char> = word.chars().collect();
                    for start in 0..=chars.len() - 2 {
                        let sub2: String = chars[start..start + 2].iter().collect();
                        if ZH_LEXICON.contains(sub2.as_str())
                            && !ZH_STOP_WORDS.contains(sub2.as_str())
                            && !subs.contains(&sub2)
                        {
                            subs.push(sub2);
                        }
                    }
                }
                let kind = if SOFT_GENERIC_WORDS.contains(word.as_str()) {
                    QueryTokenKind::SoftGeneric
                } else {
                    QueryTokenKind::Exact
                };
                out.push((word, kind, subs, Vec::new()));
            }
            i += matched_len;
        } else {
            unmatched.push(run[i]);
            i += 1;
        }
    }
    flush_unmatched(&mut unmatched, out);
}

/// Structured query tokenization returning deduplicated, balanced slots with explicit
/// `Exact` (1.0) / `UnmatchedBigram` (0.55) / `SoftGeneric` (0.25) classification.
pub fn tokenize_query_slots(
    query: &str,
    extra_stop_words: &[String],
    max_tokens: usize,
) -> Vec<QueryTokenSlot> {
    let stripped = strip_leading_slash_commands(query);
    let norm: String = stripped.nfkc().collect();
    let extra_sw: HashSet<String> = extra_stop_words
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let mut raw_slots: Vec<(String, QueryTokenKind, Vec<String>, Vec<String>)> = Vec::new();
    let chars: Vec<char> = norm.chars().collect();
    let n = chars.len();
    let mut i = 0;

    while i < n {
        let ch = chars[i];
        if is_cjk(ch) {
            let start = i;
            while i < n && is_cjk(chars[i]) {
                i += 1;
            }
            segment_cjk_query_slots(&chars[start..i], &mut raw_slots);
        } else if ch.is_ascii_alphanumeric() || ch == '_' {
            let start = i;
            while i < n && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '_' | '-' | '.'))
            {
                if matches!(chars[i], '.' | '-') {
                    let next_ok = chars
                        .get(i + 1)
                        .map(|c| c.is_ascii_alphanumeric())
                        .unwrap_or(false);
                    if !next_ok {
                        break;
                    }
                }
                i += 1;
            }
            let raw: String = chars[start..i].iter().collect();
            let mut toks = Vec::new();
            if try_emit_version(&raw, &mut toks) {
                for t in toks {
                    raw_slots.push((t, QueryTokenKind::Exact, Vec::new(), Vec::new()));
                }
                continue;
            }

            let lower = raw.to_ascii_lowercase();
            if (lower.contains('_') || lower.contains('-')) && !lower.contains('.') {
                let comp = lower.replace('-', "_");
                if comp.len() >= 3 && comp.len() <= 64 {
                    toks.push(comp);
                }
            } else if lower.contains('.') {
                for seg in raw.split('.') {
                    if !seg.is_empty() {
                        emit_ascii_ident(seg, &mut toks);
                    }
                }
                for t in toks {
                    let kind = if SOFT_GENERIC_WORDS.contains(t.as_str()) {
                        QueryTokenKind::SoftGeneric
                    } else {
                        QueryTokenKind::Exact
                    };
                    raw_slots.push((t, kind, Vec::new(), Vec::new()));
                }
                continue;
            }

            emit_ascii_ident(&raw, &mut toks);
            for t in toks {
                let kind = if SOFT_GENERIC_WORDS.contains(t.as_str()) {
                    QueryTokenKind::SoftGeneric
                } else {
                    QueryTokenKind::Exact
                };
                raw_slots.push((t, kind, Vec::new(), Vec::new()));
            }
        } else {
            i += 1;
        }
    }

    let mut by_tok: BTreeMap<String, (QueryTokenKind, u32, Vec<String>, Vec<String>)> =
        BTreeMap::new();
    for (tok, kind, subs, oov) in raw_slots {
        if tok.is_empty() || tok.len() > 64 {
            continue;
        }
        if tok.is_ascii() {
            if tok.len() == 1 || EN_STOP_WORDS.contains(tok.as_str()) || extra_sw.contains(&tok) {
                continue;
            }
        } else if ZH_STOP_WORDS.contains(tok.as_str()) || extra_sw.contains(&tok) {
            continue;
        }
        let entry = by_tok
            .entry(tok)
            .or_insert((kind, 0, Vec::new(), Vec::new()));
        entry.1 += 1;
        // Upgrade UnmatchedBigram -> Exact if seen as Exact elsewhere
        if entry.0 == QueryTokenKind::UnmatchedBigram && kind == QueryTokenKind::Exact {
            entry.0 = QueryTokenKind::Exact;
        }
        for s in subs {
            if !entry.2.contains(&s) {
                entry.2.push(s);
            }
        }
        if entry.3.is_empty() && !oov.is_empty() {
            entry.3 = oov;
        }
    }

    let kind_weight = |k: QueryTokenKind| match k {
        QueryTokenKind::Exact => 1.0,
        QueryTokenKind::UnmatchedBigram => 0.55,
        QueryTokenKind::SoftGeneric => 0.25,
    };

    type RankedItemTuple = (String, QueryTokenKind, u32, usize, Vec<String>, Vec<String>);
    let mut items: Vec<RankedItemTuple> = by_tok
        .into_iter()
        .map(|(t, (k, tf, subs, oov))| {
            let clen = t.chars().count();
            (t, k, tf, clen, subs, oov)
        })
        .collect();

    if max_tokens > 0 && items.len() > max_tokens {
        let mut ascii = Vec::new();
        let mut cjk = Vec::new();
        for it in items {
            if it.0.is_ascii() {
                ascii.push(it);
            } else {
                cjk.push(it);
            }
        }
        let kind_rank = |k: QueryTokenKind| match k {
            QueryTokenKind::Exact => 2u8,
            QueryTokenKind::UnmatchedBigram => 1u8,
            QueryTokenKind::SoftGeneric => 0u8,
        };
        let cmp = |a: &(String, QueryTokenKind, u32, usize, Vec<String>, Vec<String>),
                   b: &(String, QueryTokenKind, u32, usize, Vec<String>, Vec<String>)| {
            kind_rank(b.1)
                .cmp(&kind_rank(a.1))
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| b.3.cmp(&a.3))
                .then_with(|| a.0.cmp(&b.0))
        };
        ascii.sort_by(cmp);
        cjk.sort_by(cmp);
        let half = max_tokens / 2;
        let mut take_cjk = half.min(cjk.len());
        let mut take_ascii = half.min(ascii.len());
        let rem = max_tokens - take_cjk - take_ascii;
        if rem > 0 {
            let extra_cjk = rem.min(cjk.len() - take_cjk);
            take_cjk += extra_cjk;
            let rem2 = rem - extra_cjk;
            take_ascii += rem2.min(ascii.len() - take_ascii);
        }
        items = Vec::with_capacity(take_cjk + take_ascii);
        items.extend(cjk.into_iter().take(take_cjk));
        items.extend(ascii.into_iter().take(take_ascii));
        items.sort_by(|a, b| a.0.cmp(&b.0));
    }

    items
        .into_iter()
        .map(
            |(token, kind, _, _, sub_alternatives, oov_bigrams)| QueryTokenSlot {
                token,
                kind,
                base_weight: kind_weight(kind),
                sub_alternatives,
                oov_bigrams,
            },
        )
        .collect()
}

/// Tokenize text for indexing (`for_index = true`) or query (`for_index = false`).
/// Returns token -> frequency map.
pub fn tokenize_text(
    text: &str,
    for_index: bool,
    extra_stop_words: &[String],
) -> BTreeMap<String, u32> {
    let norm: String = text.nfkc().collect();
    let extra_sw: HashSet<String> = extra_stop_words
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let mut raw_tokens: Vec<String> = Vec::new();
    let chars: Vec<char> = norm.chars().collect();
    let n = chars.len();
    let mut i = 0;

    while i < n {
        let ch = chars[i];
        if is_cjk(ch) {
            let start = i;
            while i < n && is_cjk(chars[i]) {
                i += 1;
            }
            segment_cjk_run(&chars[start..i], &mut raw_tokens, for_index, false);
        } else if ch.is_ascii_alphanumeric() || ch == '_' {
            let start = i;
            while i < n && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '_' | '-' | '.'))
            {
                if matches!(chars[i], '.' | '-') {
                    let next_ok = chars
                        .get(i + 1)
                        .map(|c| c.is_ascii_alphanumeric())
                        .unwrap_or(false);
                    if !next_ok {
                        break;
                    }
                }
                i += 1;
            }
            let raw: String = chars[start..i].iter().collect();
            if try_emit_version(&raw, &mut raw_tokens) {
                continue;
            }

            let lower = raw.to_ascii_lowercase();
            if (lower.contains('_') || lower.contains('-')) && !lower.contains('.') {
                let comp = lower.replace('-', "_");
                if comp.len() >= 3 && comp.len() <= 64 {
                    raw_tokens.push(comp);
                }
            } else if lower.contains('.') {
                for seg in raw.split('.') {
                    if !seg.is_empty() {
                        emit_ascii_ident(seg, &mut raw_tokens);
                    }
                }
                continue;
            }

            emit_ascii_ident(&raw, &mut raw_tokens);
        } else {
            i += 1;
        }
    }

    let mut counts: BTreeMap<String, u32> = BTreeMap::new();
    for tok in raw_tokens {
        if tok.is_empty() || tok.len() > 64 {
            continue;
        }
        if tok.is_ascii() {
            if tok.len() == 1 {
                continue;
            }
            if EN_STOP_WORDS.contains(tok.as_str()) || extra_sw.contains(&tok) {
                continue;
            }
        } else if ZH_STOP_WORDS.contains(tok.as_str()) || extra_sw.contains(&tok) {
            continue;
        }
        *counts.entry(tok).or_insert(0) += 1;
    }
    counts
}

pub fn tokenize_query(query: &str, extra_stop_words: &[String]) -> Vec<String> {
    tokenize_text(query, false, extra_stop_words)
        .into_keys()
        .collect()
}

/// Balanced bilingual query tokenization capped at `max_tokens`.
/// Partitions ASCII vs CJK tokens, ranks each by `(tf DESC, char_len DESC, lex ASC)`,
/// and allocates a 50/50 quota with unused-quota borrowing so long ASCII logs never starve CJK.
pub fn tokenize_query_ranked(
    query: &str,
    extra_stop_words: &[String],
    max_tokens: usize,
) -> Vec<String> {
    let counts = tokenize_text(query, false, extra_stop_words);
    if max_tokens == 0 || counts.len() <= max_tokens {
        return counts.into_keys().collect();
    }
    let mut ascii: Vec<(String, u32, usize)> = Vec::new();
    let mut cjk: Vec<(String, u32, usize)> = Vec::new();
    for (tok, tf) in counts {
        let clen = tok.chars().count();
        if tok.is_ascii() {
            ascii.push((tok, tf, clen));
        } else {
            cjk.push((tok, tf, clen));
        }
    }
    let cmp = |a: &(String, u32, usize), b: &(String, u32, usize)| {
        b.1.cmp(&a.1)
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.0.cmp(&b.0))
    };
    ascii.sort_by(cmp);
    cjk.sort_by(cmp);

    let half = max_tokens / 2;
    let mut take_cjk = half.min(cjk.len());
    let mut take_ascii = half.min(ascii.len());
    let rem = max_tokens - take_cjk - take_ascii;
    if rem > 0 {
        let extra_cjk = rem.min(cjk.len() - take_cjk);
        take_cjk += extra_cjk;
        let rem2 = rem - extra_cjk;
        take_ascii += rem2.min(ascii.len() - take_ascii);
    }

    let mut out: Vec<String> = Vec::with_capacity(take_cjk + take_ascii);
    for (t, _, _) in cjk.into_iter().take(take_cjk) {
        out.push(t);
    }
    for (t, _, _) in ascii.into_iter().take(take_ascii) {
        out.push(t);
    }
    out.sort();
    out
}

/// Convert token map into FTS5-indexable space-separated string (deduped preserving weighted repeats up to 3).
pub fn fts_match_terms(tokens: &BTreeMap<String, u32>) -> String {
    let mut parts = Vec::with_capacity(tokens.len());
    for (tok, &cnt) in tokens {
        let reps = cnt.clamp(1, 3);
        for _ in 0..reps {
            parts.push(tok.as_str());
        }
    }
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use lexicon::ZH_LEXICON;

    #[test]
    fn zh_lexicon_roundtrip_invariant() {
        for &word in ZH_LEXICON.iter() {
            let clen = word.chars().count();
            assert!(
                (1..=ZH_LEXICON_MAX_CHARS).contains(&clen),
                "ZH_LEXICON word {word:?} has len {clen} > {ZH_LEXICON_MAX_CHARS}"
            );
            if ZH_STOP_WORDS.contains(word) {
                continue;
            }
            let toks = tokenize_text(word, true, &[]);
            if clen == 1 {
                let u = format!("u_{word}");
                assert!(
                    toks.contains_key(&u),
                    "ZH_LEXICON 1-char word {word:?} failed round-trip tokenization: {toks:?}"
                );
            } else {
                assert!(
                    toks.contains_key(word),
                    "ZH_LEXICON word {word:?} failed round-trip tokenization: {toks:?}"
                );
            }
        }
    }
}
