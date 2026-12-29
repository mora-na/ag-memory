use crate::tokenizer::tokenize_text;
use ag_mem_types::MemoryKind;
use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};

/// Always-on static rule corpus for checking whether a `convention` / `runbook` memory
/// merely duplicates content already permanently injected via `AGENTS.md` / `GEMINI.md`
/// or enabled plugin `rules/*.md`.
///
/// NOTE: By design, `SKILL.md` is NEVER scanned because skills are lazy-loaded on demand
/// rather than permanently present in context.
#[derive(Debug, Clone, Default)]
pub struct RuleCorpus {
    all_tokens: HashSet<String>,
    sections: Vec<(String, HashSet<String>)>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RuleShadowCheck {
    pub shadowed: bool,
    pub novelty_ratio: f64,
    pub max_section_overlap: f64,
    pub matched_source: Option<String>,
}

impl RuleCorpus {
    pub fn empty() -> Self {
        Self::default()
    }

    /// Build a corpus from explicit rule files (useful for deterministic unit tests).
    pub fn from_files(files: &[PathBuf]) -> Self {
        let mut all_tokens = HashSet::new();
        let mut sections = Vec::new();
        for p in files {
            if let Ok(meta) = std::fs::symlink_metadata(p) {
                if !meta.file_type().is_file() || meta.len() > 256 * 1024 {
                    continue;
                }
            } else {
                continue;
            }
            let name = p
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            if name.eq_ignore_ascii_case("SKILL.md") {
                continue;
            }
            if let Ok(content) = std::fs::read_to_string(p) {
                let source = p.to_string_lossy().to_string();
                Self::ingest_markdown(&source, &content, &mut all_tokens, &mut sections);
            }
        }
        Self {
            all_tokens,
            sections,
        }
    }

    /// Discover always-on rule files from `~/.gemini/`, `~/.claude/CLAUDE.md`,
    /// `~/.codex/AGENTS.md`, enabled plugins' `rules/*.md`, and the optional
    /// project root `AGENTS.md` / `GEMINI.md` / `CLAUDE.md` (never `SKILL.md`).
    pub fn load_default(project_root: Option<&Path>) -> Self {
        let mut files: BTreeSet<PathBuf> = BTreeSet::new();
        if let Some(home) = dirs::home_dir() {
            let gem = home.join(".gemini");
            for rel in ["GEMINI.md", "AGENTS.md", "config/AGENTS.md", "config/GEMINI.md"] {
                let p = gem.join(rel);
                if p.is_file() {
                    files.insert(p);
                }
            }
            for rel in [".claude/CLAUDE.md", ".codex/AGENTS.md"] {
                let p = home.join(rel);
                if p.is_file() {
                    files.insert(p);
                }
            }
            let disabled = read_disabled_plugins(&gem.join("config/config.json"));
            let plugins_dir = gem.join("config/plugins");
            if let Ok(rd) = std::fs::read_dir(&plugins_dir) {
                for ent in rd.flatten() {
                    let pdir = ent.path();
                    if !pdir.is_dir() {
                        continue;
                    }
                    let pname = ent.file_name().to_string_lossy().to_string();
                    if disabled.contains(&pname) {
                        continue;
                    }
                    let rdir = pdir.join("rules");
                    if let Ok(rrd) = std::fs::read_dir(&rdir) {
                        for rent in rrd.flatten() {
                            let rp = rent.path();
                            if rp.extension().and_then(|e| e.to_str()) == Some("md") {
                                files.insert(rp);
                            }
                        }
                    }
                }
            }
        }
        if let Some(root) = project_root {
            for rel in ["AGENTS.md", "GEMINI.md", "CLAUDE.md"] {
                let p = root.join(rel);
                if p.is_file() {
                    files.insert(p);
                }
            }
            let rules_dir = root.join(".agents/rules");
            if let Ok(rd) = std::fs::read_dir(rules_dir) {
                for ent in rd.flatten() {
                    let rp = ent.path();
                    if rp.extension().and_then(|e| e.to_str()) == Some("md") {
                        files.insert(rp);
                    }
                }
            }
        }
        let vec_files: Vec<PathBuf> = files.into_iter().collect();
        Self::from_files(&vec_files)
    }

    fn ingest_markdown(
        source: &str,
        content: &str,
        all_tokens: &mut HashSet<String>,
        sections: &mut Vec<(String, HashSet<String>)>,
    ) {
        let mut cur_heading = source.to_string();
        let mut cur_buf = String::new();
        let flush = |heading: &str,
                     buf: &mut String,
                     all: &mut HashSet<String>,
                     secs: &mut Vec<(String, HashSet<String>)>| {
            let trimmed = buf.trim();
            if trimmed.len() >= 12 {
                let toks: HashSet<String> = tokenize_text(trimmed, false, &[]).into_keys().collect();
                if toks.len() >= 3 {
                    all.extend(toks.iter().cloned());
                    secs.push((heading.to_string(), toks));
                }
            }
            buf.clear();
        };

        for line in content.lines() {
            if line.starts_with('#') {
                flush(&cur_heading, &mut cur_buf, all_tokens, sections);
                cur_heading = format!("{source}:{}", line.trim_start_matches('#').trim());
            } else {
                cur_buf.push_str(line);
                cur_buf.push('\n');
            }
        }
        flush(&cur_heading, &mut cur_buf, all_tokens, sections);
    }

    /// Evaluate whether a memory is shadowed by always-on static rules.
    /// Gate 1: `architecture`, `gotcha`, `decision`, and `pinned=true` are ALWAYS exempt.
    /// Gate 2: For non-pinned `convention`/`runbook`, require `novelty_ratio < 0.20` AND
    /// single-section overlap `>= 0.75`.
    pub fn check_shadowed(
        &self,
        kind: MemoryKind,
        pinned: bool,
        title: &str,
        summary: &str,
        body: &str,
    ) -> RuleShadowCheck {
        if pinned
            || matches!(
                kind,
                MemoryKind::Architecture | MemoryKind::Gotcha | MemoryKind::Decision
            )
            || self.all_tokens.is_empty()
        {
            return RuleShadowCheck {
                shadowed: false,
                novelty_ratio: 1.0,
                max_section_overlap: 0.0,
                matched_source: None,
            };
        }

        let combined = format!("{title}\n{summary}\n{body}");
        let mem_tokens: HashSet<String> = tokenize_text(&combined, false, &[]).into_keys().collect();
        if mem_tokens.len() < 4 {
            return RuleShadowCheck {
                shadowed: false,
                novelty_ratio: 1.0,
                max_section_overlap: 0.0,
                matched_source: None,
            };
        }
        let novel_count = mem_tokens.difference(&self.all_tokens).count();
        let novelty_ratio = novel_count as f64 / mem_tokens.len() as f64;

        let mut max_overlap = 0.0f64;
        let mut best_src: Option<String> = None;
        for (src, sec_toks) in &self.sections {
            if sec_toks.is_empty() {
                continue;
            }
            let inter = mem_tokens.intersection(sec_toks).count();
            let cov = inter as f64 / mem_tokens.len() as f64;
            if cov > max_overlap {
                max_overlap = cov;
                best_src = Some(src.clone());
            }
        }

        let shadowed = novelty_ratio < 0.20 && max_overlap >= 0.75;
        RuleShadowCheck {
            shadowed,
            novelty_ratio: (novelty_ratio * 1000.0).round() / 1000.0,
            max_section_overlap: (max_overlap * 1000.0).round() / 1000.0,
            matched_source: if shadowed { best_src } else { None },
        }
    }
}

fn read_disabled_plugins(config_json: &Path) -> HashSet<String> {
    let mut out = HashSet::new();
    let Ok(raw) = std::fs::read_to_string(config_json) else {
        return out;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return out;
    };
    if let Some(plugins) = val.get("plugins").and_then(|v| v.as_object()) {
        for (name, obj) in plugins {
            if obj.get("enabled").and_then(|v| v.as_bool()) == Some(false) {
                out.insert(name.clone());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exempts_architecture_and_skips_skill_md() {
        let dir = tempfile::tempdir().unwrap();
        let agents = dir.path().join("AGENTS.md");
        std::fs::write(
            &agents,
            "# Safety\nNever run rm or rmdir directly; always use trash to move files to Trash atomically.\n",
        )
        .unwrap();
        let skill = dir.path().join("SKILL.md");
        std::fs::write(
            &skill,
            "# Deployment\nRun deploy_pipeline_xyz with canary_flag_alpha and verify health_probe_beta.\n",
        )
        .unwrap();

        let corpus = RuleCorpus::from_files(&[agents, skill]);
        // Duplicate convention should trigger RULE_SHADOWED
        let dup = corpus.check_shadowed(
            MemoryKind::Convention,
            false,
            "Never run rm or rmdir directly",
            "Always use trash to move files to Trash atomically",
            "",
        );
        assert!(dup.shadowed, "expected shadowed: {dup:?}");

        // Architecture explaining internals is ALWAYS exempt
        let arch = corpus.check_shadowed(
            MemoryKind::Architecture,
            false,
            "Never run rm or rmdir directly",
            "Always use trash to move files to Trash atomically",
            "",
        );
        assert!(!arch.shadowed);

        // Content only in SKILL.md MUST NOT be shadowed
        let sk = corpus.check_shadowed(
            MemoryKind::Runbook,
            false,
            "Run deploy_pipeline_xyz",
            "Use canary_flag_alpha and verify health_probe_beta",
            "",
        );
        assert!(!sk.shadowed, "SKILL.md must never be scanned: {sk:?}");
    }
}
