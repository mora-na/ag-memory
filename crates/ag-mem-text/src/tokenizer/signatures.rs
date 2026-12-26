use super::cjk::is_cjk;
use super::tokenize_text;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;
use unicode_normalization::UnicodeNormalization;

pub const FIELD_CORE: u8 = 0x01;
pub const FIELD_ALIAS: u8 = 0x02;
pub const FIELD_DETAIL: u8 = 0x04;

const DSG2_MAGIC: &[u8; 4] = b"DSG2";

/// Extract character 3-grams for 0-hit explicit MCP typo fallback.
pub fn char_trigrams(text: &str) -> BTreeSet<String> {
    let norm: String = text.nfkc().collect::<String>().to_lowercase();
    let mut out = BTreeSet::new();
    for word in norm.split(|c: char| !c.is_alphanumeric() && !is_cjk(c)) {
        let chars: Vec<char> = word.chars().collect();
        if chars.len() < 3 {
            continue;
        }
        for win in chars.windows(3) {
            out.insert(win.iter().collect());
        }
    }
    out
}

/// Deterministic 64-bit FNV-1a hash for compact binary signatures.
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0100_0000_01b3;
    let mut h = OFFSET_BASIS;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(PRIME);
    }
    h
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TermSigEntry {
    pub hash: u64,
    pub field_mask: u8,
    pub tf: u8,
}

/// Build compact sorted `term_sig_blob`: 10 bytes per unique token `(u64 le, u8 field_mask, u8 tf)`.
pub fn build_term_sig_blob(
    core: &BTreeMap<String, u32>,
    alias: &BTreeMap<String, u32>,
    detail: &BTreeMap<String, u32>,
) -> Vec<u8> {
    let mut merged: BTreeMap<u64, (u8, u8)> = BTreeMap::new();
    for (tok, &cnt) in core {
        let h = fnv1a_64(tok.as_bytes());
        let entry = merged.entry(h).or_insert((0, 0));
        entry.0 |= FIELD_CORE;
        entry.1 = entry.1.saturating_add(cnt.min(255) as u8);
    }
    for (tok, &cnt) in alias {
        let h = fnv1a_64(tok.as_bytes());
        let entry = merged.entry(h).or_insert((0, 0));
        entry.0 |= FIELD_ALIAS;
        entry.1 = entry.1.saturating_add(cnt.min(255) as u8);
    }
    for (tok, &cnt) in detail {
        let h = fnv1a_64(tok.as_bytes());
        let entry = merged.entry(h).or_insert((0, 0));
        entry.0 |= FIELD_DETAIL;
        entry.1 = entry.1.saturating_add(cnt.min(255) as u8);
    }
    let mut blob = Vec::with_capacity(merged.len() * 10);
    for (hash, (mask, tf)) in merged {
        blob.extend_from_slice(&hash.to_le_bytes());
        blob.push(mask);
        blob.push(tf);
    }
    blob
}

pub fn decode_term_sig_blob(blob: &[u8]) -> Vec<TermSigEntry> {
    let count = blob.len() / 10;
    let mut out = Vec::with_capacity(count);
    for chunk in blob.chunks_exact(10) {
        let hash = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        out.push(TermSigEntry {
            hash,
            field_mask: chunk[8],
            tf: chunk[9],
        });
    }
    out
}

#[derive(Debug, Clone, Default)]
pub struct DedupSig {
    pub title_hashes: Vec<u64>,
    pub all_hashes: Vec<u64>,
    /// Explicit tech/version markers (e.g. `vue:2`, `jdk:8`, `http:2`, `v:2.1.0`).
    /// Reject merge if EITHER side is non-empty and they differ.
    pub version_hashes: Vec<u64>,
    /// Standalone numeric values (including single digits `num:2`, `num:3`, `num:8`, `num:8080`).
    /// Reject merge if BOTH sides are non-empty and they differ.
    pub numeric_hashes: Vec<u64>,
    pub symbol_hashes: Vec<u64>,
}

static TECH_VERSION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(vue|vuejs|react|angular|jdk|jvm|java|python|py|node|nodejs|spring|springboot|boot|http|tls|ssl|postgres|postgresql|mysql|redis|es|elasticsearch|kafka|go|golang|rust|dotnet|net|php|ruby|rails|swift|kotlin|gradle|maven|webpack|vite|next|nextjs|nuxt|nuxtjs|eslint|ts|typescript|esbuild|docker|k8s|kubernetes|sqlite|api|schema|v)[\s/\-_]?(\d+(?:\.\d+){0,2})\b",
    )
    .expect("valid tech version regex")
});

static DOTTED_VER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bv?(\d+\.\d+(?:\.\d+){0,2})\b").expect("valid dotted ver regex"));

static NUM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|[^a-z0-9_])(\d{1,6})(?:$|[^a-z0-9_])").expect("valid num regex"));

fn extract_version_and_numeric(raw_text: &str) -> (Vec<u64>, Vec<u64>) {
    let norm: String = raw_text.nfkc().collect::<String>().to_ascii_lowercase();
    let mut ver_tokens: BTreeSet<String> = BTreeSet::new();
    let mut num_tokens: BTreeSet<String> = BTreeSet::new();

    for cap in TECH_VERSION_RE.captures_iter(&norm) {
        let name = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let ver = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        if name == "v" {
            ver_tokens.insert(format!("v:{ver}"));
        } else {
            let canon = match name {
                "vuejs" => "vue",
                "nodejs" => "node",
                "springboot" | "boot" => "spring",
                "postgresql" => "postgres",
                "elasticsearch" => "es",
                "golang" => "go",
                "nextjs" => "next",
                "nuxtjs" => "nuxt",
                "typescript" => "ts",
                "kubernetes" => "k8s",
                "py" => "python",
                "jvm" | "java" => "jdk",
                other => other,
            };
            ver_tokens.insert(format!("tech:{canon}:{ver}"));
        }
    }

    for cap in DOTTED_VER_RE.captures_iter(&norm) {
        if let Some(m) = cap.get(1) {
            ver_tokens.insert(format!("v:{}", m.as_str()));
        }
    }

    for cap in NUM_RE.captures_iter(&norm) {
        if let Some(m) = cap.get(1) {
            num_tokens.insert(format!("num:{}", m.as_str()));
        }
    }

    let mut version_hashes: Vec<u64> = ver_tokens.iter().map(|s| fnv1a_64(s.as_bytes())).collect();
    version_hashes.sort_unstable();
    version_hashes.dedup();
    version_hashes.truncate(32);

    let mut numeric_hashes: Vec<u64> = num_tokens.iter().map(|s| fnv1a_64(s.as_bytes())).collect();
    numeric_hashes.sort_unstable();
    numeric_hashes.dedup();
    numeric_hashes.truncate(32);

    (version_hashes, numeric_hashes)
}

/// Encode DedupSig into `DSG2` binary blob for `<0.5ms` write-time near-dedup & Prefix Filtering.
/// Format: b"DSG2" [u16 n_title][u16 n_all][u16 n_ver][u16 n_num][u16 n_sym] followed by sorted LE u64 arrays.
pub fn build_dedup_sig_blob(
    title: &str,
    summary: &str,
    symbols: &[String],
    paths: &[String],
) -> Vec<u8> {
    let title_toks = tokenize_text(title, true, &[]);
    let mut all_toks = title_toks.clone();
    for (k, v) in tokenize_text(summary, true, &[]) {
        *all_toks.entry(k).or_insert(0) += v;
    }
    for p in paths {
        for (k, v) in tokenize_text(p, true, &[]) {
            *all_toks.entry(k).or_insert(0) += v;
        }
    }

    let mut title_hashes: Vec<u64> = title_toks.keys().map(|k| fnv1a_64(k.as_bytes())).collect();
    title_hashes.sort_unstable();
    title_hashes.dedup();
    title_hashes.truncate(64);

    let mut all_hashes: Vec<u64> = all_toks.keys().map(|k| fnv1a_64(k.as_bytes())).collect();
    all_hashes.sort_unstable();
    all_hashes.dedup();
    all_hashes.truncate(128);

    // Extract versions & single/multi-digit numerics directly from raw NFKC lowercase text
    // so "Vue 2" vs "Vue 3", "JDK 8" vs "JDK 17", "HTTP/2" vs "HTTP/3" are never dropped!
    let combined_raw = format!("{title} {summary}");
    let (version_hashes, numeric_hashes) = extract_version_and_numeric(&combined_raw);

    let mut symbol_hashes: Vec<u64> = symbols
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .map(|s| fnv1a_64(s.as_bytes()))
        .collect();
    symbol_hashes.sort_unstable();
    symbol_hashes.dedup();
    symbol_hashes.truncate(32);

    let total_u64 = title_hashes.len()
        + all_hashes.len()
        + version_hashes.len()
        + numeric_hashes.len()
        + symbol_hashes.len();
    let mut blob = Vec::with_capacity(14 + total_u64 * 8);
    blob.extend_from_slice(DSG2_MAGIC);
    blob.extend_from_slice(&(title_hashes.len() as u16).to_le_bytes());
    blob.extend_from_slice(&(all_hashes.len() as u16).to_le_bytes());
    blob.extend_from_slice(&(version_hashes.len() as u16).to_le_bytes());
    blob.extend_from_slice(&(numeric_hashes.len() as u16).to_le_bytes());
    blob.extend_from_slice(&(symbol_hashes.len() as u16).to_le_bytes());
    for h in title_hashes
        .iter()
        .chain(all_hashes.iter())
        .chain(version_hashes.iter())
        .chain(numeric_hashes.iter())
        .chain(symbol_hashes.iter())
    {
        blob.extend_from_slice(&h.to_le_bytes());
    }
    blob
}

pub fn decode_dedup_sig_blob(blob: &[u8]) -> DedupSig {
    if blob.len() >= 14 && &blob[..4] == DSG2_MAGIC {
        let n_title = u16::from_le_bytes([blob[4], blob[5]]) as usize;
        let n_all = u16::from_le_bytes([blob[6], blob[7]]) as usize;
        let n_ver = u16::from_le_bytes([blob[8], blob[9]]) as usize;
        let n_num = u16::from_le_bytes([blob[10], blob[11]]) as usize;
        let n_sym = u16::from_le_bytes([blob[12], blob[13]]) as usize;
        let expected = 14 + (n_title + n_all + n_ver + n_num + n_sym) * 8;
        if blob.len() < expected {
            return DedupSig::default();
        }
        let mut off = 14;
        let mut read_vec = |n: usize| -> Vec<u64> {
            let mut v = Vec::with_capacity(n);
            for _ in 0..n {
                let h = u64::from_le_bytes([
                    blob[off],
                    blob[off + 1],
                    blob[off + 2],
                    blob[off + 3],
                    blob[off + 4],
                    blob[off + 5],
                    blob[off + 6],
                    blob[off + 7],
                ]);
                v.push(h);
                off += 8;
            }
            v
        };
        return DedupSig {
            title_hashes: read_vec(n_title),
            all_hashes: read_vec(n_all),
            version_hashes: read_vec(n_ver),
            numeric_hashes: read_vec(n_num),
            symbol_hashes: read_vec(n_sym),
        };
    }

    // Legacy non-DSG2 blobs are no longer supported (Schema v7 clean slate).
    DedupSig::default()
}

/// Sorted u64 slice Jaccard similarity in O(|A| + |B|) with zero allocations.
pub fn dedup_jaccard(a: &[u64], b: &[u64]) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    let (mut i, mut j) = (0usize, 0usize);
    let mut inter = 0usize;
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Equal => {
                inter += 1;
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }
    let union = a.len() + b.len() - inter;
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}
