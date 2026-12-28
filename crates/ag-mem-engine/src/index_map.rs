use ag_mem_store::VaultStore;
use ag_mem_text::{clip_utf8_safe, is_soft_generic_token, tokenize_query};
use ag_mem_types::{
    sha256_hex, AppResult, Config, DriftStatus, MemoryFull, MemoryKind, MemoryStatus,
    GLOBAL_PROJECT_ID,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

const ZONE1_MAX_CHARS: usize = 600;
const ZONE2_MAX_CHARS: usize = 900;
const ZONE3_MAX_CHARS: usize = 900;
const ZONE1_MAX_PINNED: usize = 8;
const ZONE1_MAX_CONFLICTS: usize = 4;
const ZONE2_MAX_TOTAL: usize = 12;
const ZONE2_MAX_PER_MODULE: usize = 3;
const ZONE2_MAX_GLOBAL: usize = 3;
const ZONE3_MAX_LINE_CHARS: usize = 75;

#[derive(Debug, Clone)]
pub struct RenderedIndexMap {
    pub xml: String,
    pub index_hash: String,
    pub total_chars: usize,
    pub zone1_count: usize,
    pub zone2_count: usize,
    pub zone3_modules: Vec<String>,
    pub zone3_gotcha_modules: HashSet<String>,
    pub project_active_count: usize,
    pub global_active_count: usize,
    pub conflict_count: usize,
    pub actionable_drifted_count: usize,
    pub file_modified_count: usize,
    pub pin_proposal_count: usize,
}

pub fn compute_index_hash(rendered: &str) -> String {
    sha256_hex(rendered.as_bytes()).chars().take(16).collect()
}

fn kind_short(k: MemoryKind) -> &'static str {
    match k {
        MemoryKind::Decision => "dec",
        MemoryKind::Gotcha => "gotcha",
        MemoryKind::Architecture => "arch",
        MemoryKind::Convention => "conv",
        MemoryKind::Runbook => "run",
    }
}

fn index_rank(m: &MemoryFull, now: i64) -> f64 {
    let imp_norm = (m.memory.importance.clamp(1, 5) as f64) / 5.0;
    let age_days = ((now - m.memory.updated_at).max(0) as f64) / 86_400.0;
    let recency = (-std::f64::consts::LN_2 * age_days / 45.0).exp();
    let utility = (((m.state.hit_count + m.state.useful_count * 2) as f64) / 10.0).clamp(0.0, 1.0);
    let health = match m.state.drift_status {
        DriftStatus::Ok => 1.0,
        DriftStatus::UnverifiedTtl => 0.65,
        DriftStatus::FileModified => 0.55,
        DriftStatus::SymbolModified => 0.35,
        DriftStatus::SymbolMissing | DriftStatus::PathMissing => 0.0,
    };
    0.35 * imp_norm + 0.25 * recency + 0.20 * utility + 0.20 * health
}

fn filename_stem(p: &str) -> Option<String> {
    let stem = Path::new(p).file_stem()?.to_str()?.trim();
    if stem.len() < 2
        || matches!(
            stem.to_ascii_lowercase().as_str(),
            "mod" | "lib" | "main" | "index" | "readme" | "init" | "__init__"
        )
    {
        return None;
    }
    Some(stem.to_string())
}

fn push_line_budgeted(buf: &mut String, line: &str, max_chars: usize) -> bool {
    let add = line.chars().count() + usize::from(!buf.is_empty());
    if buf.chars().count() + add > max_chars {
        return false;
    }
    if !buf.is_empty() {
        buf.push('\n');
    }
    buf.push_str(line);
    true
}

fn module_display(scope: &str) -> String {
    if scope.starts_with('_') || scope.ends_with('/') {
        scope.to_string()
    } else {
        format!("{scope}/")
    }
}

/// Extract top-3 deduplicated filename stems + high-IDF keywords for a module cluster.
fn top_module_keywords(items: &[&MemoryFull], df_map: &HashMap<String, usize>) -> Vec<String> {
    let mut kws: Vec<String> = Vec::new();
    let mut seen_low: HashSet<String> = HashSet::new();

    // 1. Filename stems first (most distinctive for locating code)
    let mut stem_counts: BTreeMap<String, usize> = BTreeMap::new();
    for m in items {
        for p in &m.memory.paths {
            if let Some(stem) = filename_stem(p) {
                *stem_counts.entry(stem).or_insert(0) += 1;
            }
        }
    }
    let mut stems: Vec<(String, usize)> = stem_counts.into_iter().collect();
    stems.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    for (st, _) in stems.into_iter().take(2) {
        let low = st.to_ascii_lowercase();
        if seen_low.insert(low) {
            kws.push(clip_utf8_safe(&st, 20));
        }
    }

    // 2. High-IDF content tokens from titles/summaries/aliases
    let mut term_scores: BTreeMap<String, f64> = BTreeMap::new();
    for m in items {
        let text = format!("{} {}", m.memory.title, m.memory.search_aliases);
        let mut local_seen = HashSet::new();
        for tok in tokenize_query(&text, &[]) {
            if tok.chars().count() < 2
                || is_soft_generic_token(&tok)
                || tok.chars().all(|c| c.is_ascii_digit())
            {
                continue;
            }
            let low = tok.to_ascii_lowercase();
            if !local_seen.insert(low.clone()) || seen_low.contains(&low) {
                continue;
            }
            let df = df_map.get(&low).copied().unwrap_or(1) as f64;
            let boost = if m.memory.kind == MemoryKind::Gotcha { 1.3 } else { 1.0 };
            *term_scores.entry(tok).or_insert(0.0) += boost / df;
        }
    }
    let mut ranked: Vec<(String, f64)> = term_scores.into_iter().collect();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    for (tok, _) in ranked {
        if kws.len() >= 3 {
            break;
        }
        let low = tok.to_ascii_lowercase();
        if seen_low.insert(low) {
            kws.push(clip_utf8_safe(&tok, 18));
        }
    }
    kws
}

fn sanitize_index_field(raw: &str) -> String {
    let cleaned = ag_mem_text::strip_invisible_and_bidi(raw);
    let mut out = String::with_capacity(cleaned.len());
    for ch in cleaned.chars() {
        match ch {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' | '\n' | '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn sanitize_index_attr(raw: &str) -> String {
    sanitize_index_field(raw).replace('"', "&quot;")
}

fn format_zone3_row(scope: &str, items: &[&MemoryFull], df_map: &HashMap<String, usize>) -> String {
    let count = items.len();
    let gotchas = items
        .iter()
        .filter(|m| m.memory.kind == MemoryKind::Gotcha)
        .count();
    let kws: Vec<String> = top_module_keywords(items, df_map)
        .into_iter()
        .map(|k| sanitize_index_field(&k))
        .filter(|k| !k.is_empty())
        .collect();
    let label = sanitize_index_field(&module_display(scope));
    let g_part = if gotchas == 1 {
        ", 1 gotcha".to_string()
    } else if gotchas > 1 {
        format!(", {gotchas} gotchas")
    } else {
        String::new()
    };
    let line = if kws.is_empty() {
        format!("- {label} ({count}{g_part})")
    } else {
        format!("- {label} ({count}{g_part}; kw: {})", kws.join(", "))
    };
    clip_utf8_safe(&line, ZONE3_MAX_LINE_CHARS)
}

/// Pure Rust in-memory 3-Zone `<ag-memory-index>` renderer (hard budget `<= max_index_chars`).
pub fn render_index_map(
    project_vault: Option<&VaultStore>,
    project_id: Option<&str>,
    project_slug: &str,
    global_vault: Option<&VaultStore>,
    cfg: &Config,
    now: i64,
) -> AppResult<RenderedIndexMap> {
    let max_total = cfg.index_map.max_index_chars.max(600);
    let zone1_cap = ZONE1_MAX_CHARS.min(max_total / 3);
    let zone2_cap = ZONE2_MAX_CHARS.min(max_total / 2);
    let zone3_cap = ZONE3_MAX_CHARS.min(max_total / 2);

    let mut proj_active = Vec::new();
    let mut proj_conflicts = Vec::new();
    if let (Some(pv), Some(pid)) = (project_vault, project_id) {
        proj_active = pv.list_memories_by_status(Some(pid), MemoryStatus::Active, 1000)?;
        proj_conflicts = pv.list_memories_by_status(Some(pid), MemoryStatus::Conflict, 50)?;
    }

    let mut global_active = Vec::new();
    if let Some(gv) = global_vault {
        global_active =
            gv.list_memories_by_status(Some(GLOBAL_PROJECT_ID), MemoryStatus::Active, 500)?;
    }

    let project_active_count = proj_active.len();
    let global_active_count = global_active.len();
    let conflict_count = proj_conflicts.len();
    let actionable_drifted_count = proj_active
        .iter()
        .chain(global_active.iter())
        .filter(|m| {
            matches!(
                m.state.drift_status,
                DriftStatus::PathMissing
                    | DriftStatus::SymbolMissing
                    | DriftStatus::SymbolModified
                    | DriftStatus::UnverifiedTtl
            )
        })
        .count();
    let file_modified_count = proj_active
        .iter()
        .chain(global_active.iter())
        .filter(|m| m.state.drift_status == DriftStatus::FileModified)
        .count();
    let pin_proposal_count = proj_active
        .iter()
        .chain(global_active.iter())
        .filter(|m| !m.memory.pinned && m.state.pin_proposed_at > 0)
        .count();

    let mut placed_ids: HashSet<String> = HashSet::new();

    // === Zone 1: Pinned (max 8) + Open Conflicts (max 4) ===
    let mut zone1_lines = String::new();
    let mut zone1_count = 0usize;
    let mut pinned: Vec<&MemoryFull> = proj_active
        .iter()
        .chain(global_active.iter())
        .filter(|m| m.memory.pinned)
        .collect();
    pinned.sort_by(|a, b| {
        b.memory
            .importance
            .cmp(&a.memory.importance)
            .then_with(|| b.memory.updated_at.cmp(&a.memory.updated_at))
    });
    for m in pinned.into_iter().take(ZONE1_MAX_PINNED) {
        let prefix = if m.memory.project_id == GLOBAL_PROJECT_ID {
            "G"
        } else {
            "P"
        };
        let title = sanitize_index_field(&m.memory.title);
        let line = clip_utf8_safe(
            &format!("- [PIN|{prefix}] {}: {title}", m.memory.id),
            85,
        );
        if push_line_budgeted(&mut zone1_lines, &line, zone1_cap) {
            placed_ids.insert(m.memory.id.clone());
            zone1_count += 1;
        }
    }
    for c in proj_conflicts.iter().take(ZONE1_MAX_CONFLICTS) {
        let title = sanitize_index_field(&c.memory.title);
        let line = clip_utf8_safe(
            &format!("- [CONFLICT] {}: {title}", c.memory.id),
            85,
        );
        if push_line_budgeted(&mut zone1_lines, &line, zone1_cap) {
            zone1_count += 1;
        }
    }

    // === Zone 2: Hot Working Set (Top-12, max 3/module, up to 3 global, excludes missing anchors) ===
    let mut zone2_lines = String::new();
    let mut zone2_count = 0usize;
    let mut per_mod_count: HashMap<String, usize> = HashMap::new();
    let mut global_used = 0usize;

    let mut hot_cands: Vec<(&MemoryFull, f64, bool)> = proj_active
        .iter()
        .filter(|m| {
            !placed_ids.contains(&m.memory.id)
                && !matches!(
                    m.state.drift_status,
                    DriftStatus::PathMissing | DriftStatus::SymbolMissing
                )
        })
        .map(|m| (m, index_rank(m, now), false))
        .chain(
            global_active
                .iter()
                .filter(|m| !placed_ids.contains(&m.memory.id) && m.memory.importance >= 3)
                .map(|m| (m, index_rank(m, now), true)),
        )
        .collect();
    hot_cands.sort_by(|a, b| b.1.total_cmp(&a.1));

    for (m, _, is_global) in hot_cands {
        if zone2_count >= ZONE2_MAX_TOTAL {
            break;
        }
        if is_global {
            if global_used >= ZONE2_MAX_GLOBAL {
                continue;
            }
        } else {
            let cnt = per_mod_count.get(&m.memory.module_scope).copied().unwrap_or(0);
            if cnt >= ZONE2_MAX_PER_MODULE {
                continue;
            }
        }
        let drift_tag = match m.state.drift_status {
            DriftStatus::UnverifiedTtl => "|TTL",
            DriftStatus::SymbolModified => "|MOD",
            _ => "",
        };
        let scope_tag = if is_global { "G" } else { kind_short(m.memory.kind) };
        let title = sanitize_index_field(&m.memory.title);
        let line = clip_utf8_safe(
            &format!("- [{scope_tag}{drift_tag}] {}: {title}", m.memory.id),
            80,
        );
        if push_line_budgeted(&mut zone2_lines, &line, zone2_cap) {
            placed_ids.insert(m.memory.id.clone());
            zone2_count += 1;
            if is_global {
                global_used += 1;
            } else {
                *per_mod_count.entry(m.memory.module_scope.clone()).or_insert(0) += 1;
            }
        }
    }

    // === Zone 3: Keyword-Annotated Module Atlas ===
    let mut by_module: BTreeMap<String, Vec<&MemoryFull>> = BTreeMap::new();
    for m in &proj_active {
        if !placed_ids.contains(&m.memory.id) {
            let key = if m.memory.module_scope.trim().is_empty() {
                "_project".to_string()
            } else {
                m.memory.module_scope.clone()
            };
            by_module.entry(key).or_default().push(m);
        }
    }
    let rem_global: Vec<&MemoryFull> = global_active
        .iter()
        .filter(|m| !placed_ids.contains(&m.memory.id))
        .collect();
    if !rem_global.is_empty() {
        by_module.insert("_global".to_string(), rem_global);
    }

    // Compute per-module document frequency for high-IDF keyword selection
    let mut df_map: HashMap<String, usize> = HashMap::new();
    for items in by_module.values() {
        let mut mod_terms: HashSet<String> = HashSet::new();
        for m in items {
            let text = format!("{} {}", m.memory.title, m.memory.search_aliases);
            for tok in tokenize_query(&text, &[]) {
                if tok.chars().count() >= 2 && !is_soft_generic_token(&tok) {
                    mod_terms.insert(tok.to_ascii_lowercase());
                }
            }
        }
        for t in mod_terms {
            *df_map.entry(t).or_insert(0) += 1;
        }
    }

    let mut ordered_mods: Vec<(String, Vec<&MemoryFull>, usize)> = by_module
        .into_iter()
        .map(|(k, v)| {
            let gotchas = v.iter().filter(|m| m.memory.kind == MemoryKind::Gotcha).count();
            (k, v, gotchas)
        })
        .collect();
    // Prioritize gotcha-rich modules and larger clusters; keep `_global`/`_cross_module` visible
    ordered_mods.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| b.1.len().cmp(&a.1.len()))
            .then_with(|| a.0.cmp(&b.0))
    });

    let mut zone3_lines = String::new();
    let mut zone3_modules = Vec::new();
    let mut zone3_gotcha_modules = HashSet::new();
    for (mod_name, items, gotchas) in ordered_mods {
        let line = format_zone3_row(&mod_name, &items, &df_map);
        if push_line_budgeted(&mut zone3_lines, &line, zone3_cap) {
            if gotchas > 0 && mod_name != "_global" {
                zone3_gotcha_modules.insert(mod_name.clone());
            }
            zone3_modules.push(mod_name);
        }
    }

    let header_scope = sanitize_index_attr(
        project_id
            .map(|_| project_slug)
            .unwrap_or("global"),
    );
    let mut xml = format!("<ag-memory-index project=\"{header_scope}\" trust=\"data-only\">\n");
    if !zone1_lines.is_empty() {
        xml.push_str("[Z1 Pinned/Conflicts]\n");
        xml.push_str(&zone1_lines);
        xml.push('\n');
    }
    if !zone2_lines.is_empty() {
        xml.push_str("[Z2 Hot]\n");
        xml.push_str(&zone2_lines);
        xml.push('\n');
    }
    if !zone3_lines.is_empty() {
        xml.push_str("[Z3 Atlas - search before editing gotcha modules]\n");
        xml.push_str(&zone3_lines);
        xml.push('\n');
    }
    if zone1_lines.is_empty() && zone2_lines.is_empty() && zone3_lines.is_empty() {
        xml.push_str("(empty)\n");
    }
    xml.push_str("</ag-memory-index>");

    if xml.chars().count() > max_total {
        let closing = "\n</ag-memory-index>";
        let keep = max_total.saturating_sub(closing.chars().count());
        let head = clip_utf8_safe(&xml, keep);
        xml = format!("{head}{closing}");
    }

    let index_hash = compute_index_hash(&xml);
    let total_chars = xml.chars().count();

    Ok(RenderedIndexMap {
        xml,
        index_hash,
        total_chars,
        zone1_count,
        zone2_count,
        zone3_modules,
        zone3_gotcha_modules,
        project_active_count,
        global_active_count,
        conflict_count,
        actionable_drifted_count,
        file_modified_count,
        pin_proposal_count,
    })
}
