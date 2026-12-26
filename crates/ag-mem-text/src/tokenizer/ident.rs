use super::lemma::lemmatize_en;
use super::lexicon::{EN_STOP_WORDS, PROTECTED_EN};

/// Split camelCase / PascalCase / snake_case / kebab-case ASCII identifiers into parts.
pub(crate) fn split_identifier_parts(ident: &str) -> Vec<String> {
    let mut parts = Vec::new();
    for seg in ident.split(['_', '-', '/', '.', ':', '@']) {
        if seg.is_empty() {
            continue;
        }
        let chars: Vec<char> = seg.chars().collect();
        let mut cur = String::new();
        for (idx, &ch) in chars.iter().enumerate() {
            let is_boundary = if idx == 0 {
                false
            } else {
                let prev = chars[idx - 1];
                let next_is_lower = chars
                    .get(idx + 1)
                    .map(|c| c.is_ascii_lowercase())
                    .unwrap_or(false);
                (prev.is_ascii_lowercase() && ch.is_ascii_uppercase())
                    || (prev.is_ascii_uppercase() && ch.is_ascii_uppercase() && next_is_lower)
                    || (prev.is_ascii_alphabetic() && ch.is_ascii_digit())
                    || (prev.is_ascii_digit() && ch.is_ascii_alphabetic())
            };
            if is_boundary && !cur.is_empty() {
                parts.push(cur.to_ascii_lowercase());
                cur.clear();
            }
            cur.push(ch);
        }
        if !cur.is_empty() {
            parts.push(cur.to_ascii_lowercase());
        }
    }
    parts
}

/// Detect and emit unified version tokens: `v2.1.0` <-> `2.1.0` -> `v_2_1_0` and `v_2_1`.
pub(crate) fn try_emit_version(raw: &str, out: &mut Vec<String>) -> bool {
    let s = raw.trim_start_matches(['v', 'V']);
    if !s.contains('.') {
        return false;
    }
    let segs: Vec<&str> = s.split('.').collect();
    if segs.len() < 2 || segs.len() > 4 {
        return false;
    }
    if !segs
        .iter()
        .all(|p| !p.is_empty() && p.len() <= 5 && p.chars().all(|c| c.is_ascii_digit()))
    {
        return false;
    }
    let joined = segs.join("_");
    out.push(format!("v_{joined}"));
    if segs.len() >= 3 {
        out.push(format!("v_{}_{}", segs[0], segs[1]));
    }
    true
}

pub(crate) fn emit_ascii_ident(raw: &str, out: &mut Vec<String>) {
    let lower = raw.to_ascii_lowercase();
    if lower.is_empty() {
        return;
    }
    if PROTECTED_EN.contains(lower.as_str()) {
        out.push(lower);
        return;
    }

    let flat: String = lower
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    let has_mixed_alnum =
        flat.chars().any(|c| c.is_ascii_alphabetic()) && flat.chars().any(|c| c.is_ascii_digit());
    if flat.len() >= 2
        && flat.len() <= 48
        && !EN_STOP_WORDS.contains(flat.as_str())
        && has_mixed_alnum
    {
        out.push(flat.clone());
    }

    let parts = split_identifier_parts(raw);
    if parts.len() > 1 {
        if !has_mixed_alnum
            && flat.len() >= 3
            && flat.len() <= 48
            && !EN_STOP_WORDS.contains(flat.as_str())
        {
            out.push(flat);
        }
        let has_long_alpha = parts
            .iter()
            .any(|p| p.len() >= 3 && p.chars().all(|c| c.is_ascii_alphabetic()));
        for p in parts {
            if has_mixed_alnum && !has_long_alpha {
                continue;
            }
            if p.chars().all(|c| c.is_ascii_digit()) && p.len() < 2 {
                continue;
            }
            let lem = lemmatize_en(&p);
            if !lem.is_empty() && lem.len() >= 2 {
                out.push(lem);
            }
        }
    } else if !has_mixed_alnum {
        if EN_STOP_WORDS.contains(lower.as_str()) {
            return;
        }
        let lem = lemmatize_en(&lower);
        if !lem.is_empty() && !EN_STOP_WORDS.contains(lem.as_str()) {
            out.push(lem);
        }
    }
}
