use crate::tokenizer::{is_cjk, tokenize_cjk_primary_clause, tokenize_query};
use arc_swap::ArcSwap;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Default, Deserialize)]
struct RawSynonymsToml {
    #[serde(default)]
    global: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    projects: BTreeMap<String, BTreeMap<String, Vec<String>>>,
}

/// DNF atomic synonym form: each inner `Vec<String>` is a minimal conjunction clause
/// (e.g. `"zero-downtime"` -> `[["zero_downtime"], ["zero", "downtime"]]`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SynonymAtom {
    pub raw: String,
    pub clauses: Vec<Vec<String>>,
}

/// DNF phrase slot preserving both folded tokens (for coverage deduplication) and
/// disjunctive self-clauses (so `"zero-downtime"` matches BOTH `"zero_downtime"` AND `"zero downtime"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhraseSlot {
    pub folded_tokens: Vec<String>,
    pub self_clauses: Vec<Vec<String>>,
    pub alt_clauses: Vec<Vec<String>>,
}

#[derive(Debug, Clone, Default)]
pub struct SynonymSlotExpansion {
    /// Source query slot token -> alternative DNF conjunction clauses.
    pub by_slot: BTreeMap<String, Vec<Vec<String>>>,
    /// Multi-token raw phrases matched in the query.
    pub phrase_groups: Vec<PhraseSlot>,
}

type CompiledPhrase = (String, Vec<String>, Vec<Vec<String>>, Vec<SynonymAtom>);
type MergedPhraseClauses = (Vec<Vec<String>>, Vec<Vec<String>>);

#[derive(Debug, Default, Clone)]
struct ClusterMap {
    by_token: HashMap<String, Vec<SynonymAtom>>,
    /// `(raw_phrase, folded_tokens, self_clauses, alt_atoms)`
    phrases: Vec<CompiledPhrase>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct FileStatSig {
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    ino: u64,
    len: u64,
}

impl FileStatSig {
    fn from_meta(m: &std::fs::Metadata) -> Self {
        Self {
            mtime_sec: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
            ctime_sec: m.ctime(),
            ctime_nsec: m.ctime_nsec(),
            ino: m.ino(),
            len: m.len(),
        }
    }
}

#[derive(Debug, Default, Clone)]
struct SynonymsSnapshot {
    sig: Option<FileStatSig>,
    parse_error: Option<String>,
    global: ClusterMap,
    projects: HashMap<String, ClusterMap>,
}

/// L3 hot-reloaded `synonyms.toml` store backed by `ArcSwap` + nanosecond `(mtime, ctime, ino, len)`.
pub struct SynonymsStore {
    path: PathBuf,
    snap: ArcSwap<SynonymsSnapshot>,
}

impl SynonymsStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let initial = Self::load_initial(&path);
        Self {
            path,
            snap: ArcSwap::from_pointee(initial),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn last_error(&self) -> Option<String> {
        let snap = self.maybe_reload();
        snap.parse_error.clone()
    }

    pub fn render_default_template() -> &'static str {
        "# ag-memory L3 hot-reloaded synonyms.toml\n\
         # Changes take effect immediately with zero reindex required.\n\
         \n\
         [global]\n\
         # Java / Spring / Build\n\
         spring-boot = [\"springboot\", \"boot2\", \"boot3\", \"spring\"]\n\
         jdk-switch = [\"use_jdk\", \"java_home\", \"zulu\", \"jdk8\", \"jdk17\", \"jdk21\"]\n\
         mybatis = [\"mapper\", \"sqlmap\", \"xml_mapper\"]\n\
         transactional = [\"事务注解\", \"事务回滚\", \"rollbackfor\"]\n\
         \n\
         # Vue / Frontend / Node\n\
         vue-typecheck = [\"vue-tsc\", \"vue_tsc\", \"tsc\", \"类型检查\"]\n\
         node-switch = [\"use_node\", \"nvm\", \"node16\", \"node18\", \"node20\", \"node22\"]\n\
         pnpm-build = [\"ignored_builds\", \"err_pnpm_ignored_builds\", \"依赖构建审批\"]\n\
         \n\
         # Security / Data Masking / Pentest\n\
         pentest = [\"渗透\", \"等保\", \"漏洞修复\", \"fortify\", \"安全扫描\"]\n\
         xss = [\"跨站脚本\", \"html转义\", \"sanitize\", \"csp\"]\n\
         idor = [\"越权\", \"水平越权\", \"垂直越权\", \"鉴权绕过\"]\n\
         open-redirect = [\"重定向漏洞\", \"开放重定向\", \"跳转漏洞\"]\n\
         redos = [\"正则回溯\", \"灾难性回溯\", \"backtracking\"]\n\
         data-masking = [\"脱敏\", \"数据脱敏\", \"字段脱敏\", \"脱敏处理\", \"掩码\", \"masking\"]\n\
         secret-scan = [\"gitleaks\", \"密钥泄露\", \"密钥扫描\", \"secret_blocked\"]\n\
         \n\
         # Rust / Native / SQLite / Retrieval\n\
         sqlite-wal = [\"wal模式\", \"sqlite_busy\", \"busy_timeout\", \"锁冲突\", \"checkpoint\"]\n\
         fts5 = [\"全文检索\", \"全文索引\", \"bm25\", \"倒排索引\"]\n\
         zero-downtime = [\"零停机\", \"无损发布\", \"灰度\", \"金丝雀\"]\n\
         \n\
         # Antigravity Ecosystem\n\
         sidecar = [\"伴生进程\", \"守护进程\", \"定时gc\", \"gc-gate\"]\n\
         subagent = [\"子代理\", \"只读子代理\", \"并发代理\"]\n\
         pty-hang = [\"终端卡死\", \"stdin阻塞\", \"hook挂起\", \"timeout\"]\n\
         safe-trash = [\"废纸篓\", \"安全删除\", \"delete-guard\", \"safe-restore\"]\n"
    }

    fn load_initial(path: &Path) -> SynonymsSnapshot {
        let Ok(meta) = std::fs::metadata(path) else {
            return SynonymsSnapshot::default();
        };
        let sig = Some(FileStatSig::from_meta(&meta));
        match Self::parse_file(path) {
            Ok((global, projects)) => SynonymsSnapshot {
                sig,
                parse_error: None,
                global,
                projects,
            },
            Err(err) => SynonymsSnapshot {
                sig,
                parse_error: Some(err),
                global: ClusterMap::default(),
                projects: HashMap::new(),
            },
        }
    }

    fn maybe_reload(&self) -> Arc<SynonymsSnapshot> {
        let cur = self.snap.load_full();
        let meta = match std::fs::metadata(&self.path) {
            Ok(m) => m,
            Err(_) => {
                if cur.sig.is_some() || cur.parse_error.is_some() {
                    let empty = Arc::new(SynonymsSnapshot::default());
                    self.snap.store(empty.clone());
                    return empty;
                }
                return cur;
            }
        };
        let sig = Some(FileStatSig::from_meta(&meta));
        if cur.sig == sig {
            return cur;
        }
        match Self::parse_file(&self.path) {
            Ok((global, projects)) => {
                let fresh = Arc::new(SynonymsSnapshot {
                    sig,
                    parse_error: None,
                    global,
                    projects,
                });
                self.snap.store(fresh.clone());
                fresh
            }
            Err(err) => {
                let keep = Arc::new(SynonymsSnapshot {
                    sig,
                    parse_error: Some(err),
                    global: cur.global.clone(),
                    projects: cur.projects.clone(),
                });
                self.snap.store(keep.clone());
                keep
            }
        }
    }

    fn parse_file(path: &Path) -> Result<(ClusterMap, HashMap<String, ClusterMap>), String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let parsed: RawSynonymsToml =
            toml::from_str(&raw).map_err(|e| format!("synonyms.toml syntax error: {e}"))?;
        let global = build_cluster_map(&parsed.global);
        let mut projects = HashMap::new();
        for (slug, groups) in &parsed.projects {
            projects.insert(slug.to_ascii_lowercase(), build_cluster_map(groups));
        }
        Ok((global, projects))
    }

    /// Flat expansion helper matching both single tokens and phrase groups via token sequences.
    pub fn expand(&self, query_tokens: &[String], project_slug: Option<&str>) -> BTreeSet<String> {
        let synthetic_raw = query_tokens.join(" ");
        self.expand_with_raw(&synthetic_raw, query_tokens, project_slug)
    }

    pub fn expand_with_raw(
        &self,
        raw_query: &str,
        query_tokens: &[String],
        project_slug: Option<&str>,
    ) -> BTreeSet<String> {
        let slots = self.expand_slots(raw_query, query_tokens, project_slug);
        let mut out = BTreeSet::new();
        let tok_set: BTreeSet<&str> = query_tokens.iter().map(String::as_str).collect();
        for clauses in slots.by_slot.into_values() {
            for clause in clauses {
                for tok in clause {
                    if !tok_set.contains(tok.as_str()) {
                        out.insert(tok);
                    }
                }
            }
        }
        for pg in slots.phrase_groups {
            for clause in pg.alt_clauses {
                for tok in clause {
                    if !tok_set.contains(tok.as_str()) {
                        out.insert(tok);
                    }
                }
            }
        }
        out
    }

    /// Slot-aware DNF bidirectional expansion with ASCII word-boundary checks and global/project dedup.
    pub fn expand_slots(
        &self,
        raw_query: &str,
        query_tokens: &[String],
        project_slug: Option<&str>,
    ) -> SynonymSlotExpansion {
        let snap = self.maybe_reload();
        let slug_key = project_slug.map(|s| s.to_ascii_lowercase());
        let proj_map = slug_key.as_deref().and_then(|s| snap.projects.get(s));
        let mut res = SynonymSlotExpansion::default();

        let maps: Vec<&ClusterMap> = std::iter::once(&snap.global).chain(proj_map).collect();

        for tok in query_tokens {
            let mut clauses: Vec<Vec<String>> = Vec::new();
            for cm in &maps {
                if let Some(atoms) = cm.by_token.get(tok) {
                    for atom in atoms {
                        for cl in &atom.clauses {
                            if !cl.is_empty()
                                && !(cl.len() == 1 && cl[0] == *tok)
                                && !clauses.contains(cl)
                            {
                                clauses.push(cl.clone());
                            }
                        }
                    }
                }
            }
            if !clauses.is_empty() {
                res.by_slot.insert(tok.clone(), clauses);
            }
        }

        let raw_lower = raw_query.to_lowercase();
        if !raw_lower.is_empty() {
            let mut merged_phrases: BTreeMap<Vec<String>, MergedPhraseClauses> = BTreeMap::new();
            let q_tok_set: BTreeSet<&str> = query_tokens.iter().map(String::as_str).collect();

            for cm in &maps {
                for (phrase_raw, folded_toks, self_clauses, atoms) in &cm.phrases {
                    if phrase_raw.chars().count() < 2 {
                        continue;
                    }
                    let matched_raw = contains_phrase_bounded(&raw_lower, phrase_raw);
                    let matched_tok = !folded_toks.is_empty()
                        && self_clauses
                            .iter()
                            .any(|cl| !cl.is_empty() && cl.iter().all(|t| q_tok_set.contains(t.as_str())));
                    if !matched_raw && !matched_tok {
                        continue;
                    }
                    let entry = merged_phrases
                        .entry(folded_toks.clone())
                        .or_insert_with(|| (Vec::new(), Vec::new()));
                    for scl in self_clauses {
                        if !scl.is_empty() && !entry.0.contains(scl) {
                            entry.0.push(scl.clone());
                        }
                    }
                    for atom in atoms {
                        for cl in &atom.clauses {
                            if !cl.is_empty() && !entry.1.contains(cl) {
                                entry.1.push(cl.clone());
                            }
                        }
                    }
                }
            }

            for (folded_tokens, (self_clauses, alt_clauses)) in merged_phrases {
                if !alt_clauses.is_empty() {
                    res.phrase_groups.push(PhraseSlot {
                        folded_tokens,
                        self_clauses,
                        alt_clauses,
                    });
                }
            }
        }

        res
    }

    pub fn summary(&self) -> (usize, usize, Option<String>) {
        let snap = self.maybe_reload();
        let g = snap.global.by_token.len() + snap.global.phrases.len();
        let p: usize = snap
            .projects
            .values()
            .map(|m| m.by_token.len() + m.phrases.len())
            .sum();
        (g, p, snap.parse_error.clone())
    }
}

/// ASCII word-boundary anchored substring match (prevents `"go"` matching `"algorithm"`).
fn contains_phrase_bounded(haystack_lower: &str, needle_lower: &str) -> bool {
    if !needle_lower.is_ascii() {
        return haystack_lower.contains(needle_lower);
    }
    let hb = haystack_lower.as_bytes();
    let nb = needle_lower.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return false;
    }
    let mut start = 0usize;
    while let Some(rel) = haystack_lower[start..].find(needle_lower) {
        let pos = start + rel;
        let end = pos + nb.len();
        let left_ok = pos == 0 || !hb[pos - 1].is_ascii_alphanumeric();
        let right_ok = end == hb.len() || !hb[end].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        start = pos + 1;
        while start < hb.len() && !haystack_lower.is_char_boundary(start) {
            start += 1;
        }
    }
    false
}

/// Compile a raw synonym term into minimal DNF conjunction clauses without reintroducing stop-words.
pub fn compile_synonym_atom(raw: &str) -> Option<SynonymAtom> {
    let trimmed = raw.trim().to_lowercase();
    if trimmed.is_empty() {
        return None;
    }
    let has_cjk = trimmed.chars().any(is_cjk);
    let mut clauses: Vec<Vec<String>> = Vec::new();

    if has_cjk && !trimmed.is_ascii() {
        let cjk_toks = tokenize_cjk_primary_clause(&trimmed);
        let ascii_toks: Vec<String> = tokenize_query(&trimmed, &[])
            .into_iter()
            .filter(|t| t.is_ascii())
            .collect();
        let mut combined = cjk_toks;
        for a in ascii_toks {
            if !combined.contains(&a) {
                combined.push(a);
            }
        }
        if !combined.is_empty() {
            clauses.push(combined);
        }
    } else if trimmed.contains('-') || trimmed.contains(' ') {
        let comp = trimmed
            .replace('-', "_")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join("_");
        if comp.len() >= 2 && !comp.contains(char::is_whitespace) {
            clauses.push(vec![comp]);
        }
        // Drop stop-words instead of reintroducing them into FTS5 AND clauses!
        let mut dedup_parts = Vec::new();
        for seg in trimmed.split(['-', '_', ' ', '\t']).filter(|s| !s.is_empty()) {
            for p in tokenize_query(seg, &[]) {
                if p.len() >= 2 && !dedup_parts.contains(&p) {
                    dedup_parts.push(p);
                }
            }
        }
        if !dedup_parts.is_empty() && !clauses.contains(&dedup_parts) {
            clauses.push(dedup_parts);
        }
    } else {
        let toks = tokenize_query(&trimmed, &[]);
        if !toks.is_empty() {
            clauses.push(toks);
        }
    }

    if clauses.is_empty() {
        None
    } else {
        Some(SynonymAtom {
            raw: trimmed,
            clauses,
        })
    }
}

fn build_cluster_map(groups: &BTreeMap<String, Vec<String>>) -> ClusterMap {
    let mut by_token: HashMap<String, Vec<SynonymAtom>> = HashMap::new();
    let mut phrases: Vec<CompiledPhrase> = Vec::new();

    for (canonical, aliases) in groups {
        let mut atoms: Vec<SynonymAtom> = Vec::new();
        let mut push_raw = |s: &str| {
            if let Some(atom) = compile_synonym_atom(s) {
                if !atoms.iter().any(|a| a.raw == atom.raw) {
                    atoms.push(atom);
                }
            }
        };
        push_raw(canonical);
        for a in aliases {
            push_raw(a);
        }
        if atoms.len() < 2 {
            continue;
        }
        for (idx, atom) in atoms.iter().enumerate() {
            let others: Vec<SynonymAtom> = atoms
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != idx)
                .map(|(_, a)| a.clone())
                .collect();

            let mut single_keys: BTreeSet<String> = BTreeSet::new();
            for cl in &atom.clauses {
                if cl.len() == 1 {
                    single_keys.insert(cl[0].clone());
                }
            }
            for k in single_keys {
                let entry = by_token.entry(k).or_default();
                for o in &others {
                    if !entry.iter().any(|e| e.raw == o.raw) {
                        entry.push(o.clone());
                    }
                }
            }

            let is_multi_clause =
                atom.clauses.len() > 1 || atom.clauses.iter().any(|cl| cl.len() > 1);
            let is_cjk_phrase = !atom.raw.is_ascii() && atom.raw.chars().count() >= 2;
            if is_multi_clause || is_cjk_phrase {
                let mut folded_set: BTreeSet<String> = BTreeSet::new();
                for cl in &atom.clauses {
                    for t in cl {
                        folded_set.insert(t.clone());
                    }
                }
                let folded_tokens: Vec<String> = folded_set.into_iter().collect();
                phrases.push((atom.raw.clone(), folded_tokens, atom.clauses.clone(), others));
            }
        }
    }

    ClusterMap { by_token, phrases }
}
