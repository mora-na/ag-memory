use std::collections::{BTreeMap, BTreeSet};

pub const SCOPE_GLOBAL: &str = "_global";
pub const SCOPE_PROJECT: &str = "_project";
pub const SCOPE_CROSS_MODULE: &str = "_cross_module";
pub const MAX_SCOPES_PER_MEMORY: usize = 8;

const CONTAINER_SEGMENTS: &[&str] = &[
    "crates", "packages", "apps", "services", "modules", "src", "main", "java", "resources",
    "tests", "test", "lib",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleScopeAssignment {
    pub primary: String,
    /// `(module_scope, is_primary)` tuples, capped at `MAX_SCOPES_PER_MEMORY`.
    pub scopes: Vec<(String, bool)>,
}

/// Derive a deterministic module scope from a repo-relative file path.
/// Strips leading container segments (`crates/`, `packages/`, `apps/`, `services/`,
/// `modules/`, `src/`, etc.) and keeps 1–2 meaningful module segments.
pub fn derive_path_module(rel_path: &str) -> Option<String> {
    let norm = rel_path.trim().replace('\\', "/");
    let norm = norm.trim_start_matches("./").trim_start_matches('/');
    if norm.is_empty() || norm == "." {
        return None;
    }
    let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    if parts.is_empty() {
        return None;
    }
    // Only directory segments define modules when a file has parent dirs.
    let dir_parts = if parts.len() > 1 {
        &parts[..parts.len() - 1]
    } else {
        // Root-level file (e.g. Cargo.toml, hooks.json) belongs to _project.
        return None;
    };

    let mut idx = 0;
    while idx < dir_parts.len()
        && CONTAINER_SEGMENTS.contains(&dir_parts[idx].to_ascii_lowercase().as_str())
    {
        idx += 1;
    }
    if idx >= dir_parts.len() {
        return Some(dir_parts[0].to_string());
    }
    // Skip Java reverse-domain boilerplate `com/org/net` + 1 org segment when deep.
    let mut start = idx;
    if dir_parts.len() - start >= 3
        && matches!(
            dir_parts[start].to_ascii_lowercase().as_str(),
            "com" | "org" | "net" | "io"
        )
    {
        start += 2;
    }
    let remaining = &dir_parts[start..];
    if remaining.is_empty() {
        return Some(dir_parts[idx].to_string());
    }
    let take = if remaining.len() >= 2
        && !CONTAINER_SEGMENTS.contains(&remaining[1].to_ascii_lowercase().as_str())
    {
        2
    } else {
        1
    };
    Some(remaining[..take].join("/"))
}

/// Assign primary `module_scope` and full `memory_scopes` rows for a memory.
///
/// Rules:
/// - Global scope -> `_global`
/// - `|M| == 0` -> `_project`
/// - `|M| == 1` -> `m1`
/// - `|M| == 2` -> higher-frequency module is primary, both written to `memory_scopes`
/// - `|M| >= 3` -> primary is `_cross_module`, up to 8 distinct modules written to `memory_scopes`
pub fn assign_module_scopes(is_global: bool, paths: &[String]) -> ModuleScopeAssignment {
    if is_global {
        return ModuleScopeAssignment {
            primary: SCOPE_GLOBAL.to_string(),
            scopes: vec![(SCOPE_GLOBAL.to_string(), true)],
        };
    }

    let mut freq: BTreeMap<String, usize> = BTreeMap::new();
    for p in paths {
        if let Some(m) = derive_path_module(p) {
            *freq.entry(m).or_insert(0) += 1;
        }
    }
    if freq.is_empty() {
        return ModuleScopeAssignment {
            primary: SCOPE_PROJECT.to_string(),
            scopes: vec![(SCOPE_PROJECT.to_string(), true)],
        };
    }

    let mut ordered: Vec<(String, usize)> = freq.into_iter().collect();
    ordered.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    match ordered.len() {
        1 => {
            let m = ordered[0].0.clone();
            ModuleScopeAssignment {
                primary: m.clone(),
                scopes: vec![(m, true)],
            }
        }
        2 => {
            let primary = ordered[0].0.clone();
            let secondary = ordered[1].0.clone();
            ModuleScopeAssignment {
                primary: primary.clone(),
                scopes: vec![(primary, true), (secondary, false)],
            }
        }
        _ => {
            let mut scopes: Vec<(String, bool)> = Vec::new();
            let mut seen = BTreeSet::new();
            scopes.push((SCOPE_CROSS_MODULE.to_string(), true));
            seen.insert(SCOPE_CROSS_MODULE.to_string());
            for (m, _) in ordered {
                if scopes.len() >= MAX_SCOPES_PER_MEMORY {
                    break;
                }
                if seen.insert(m.clone()) {
                    scopes.push((m, false));
                }
            }
            ModuleScopeAssignment {
                primary: SCOPE_CROSS_MODULE.to_string(),
                scopes,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_clean_module_scopes() {
        assert_eq!(
            derive_path_module("crates/ag-mem-store/src/schema.rs").as_deref(),
            Some("ag-mem-store")
        );
        assert_eq!(
            derive_path_module("src/main/java/com/acme/billing/TaxCalc.java").as_deref(),
            Some("billing")
        );
        assert_eq!(derive_path_module("Cargo.toml"), None);
    }

    #[test]
    fn assigns_single_dual_and_cross_module() {
        let single = assign_module_scopes(false, &["crates/a/src/x.rs".into()]);
        assert_eq!(single.primary, "a");
        assert_eq!(single.scopes, vec![("a".into(), true)]);

        let dual = assign_module_scopes(
            false,
            &[
                "crates/a/src/x.rs".into(),
                "crates/a/src/y.rs".into(),
                "crates/b/src/z.rs".into(),
            ],
        );
        assert_eq!(dual.primary, "a");
        assert_eq!(dual.scopes, vec![("a".into(), true), ("b".into(), false)]);

        let cross = assign_module_scopes(
            false,
            &[
                "crates/a/src/1.rs".into(),
                "crates/b/src/2.rs".into(),
                "crates/c/src/3.rs".into(),
            ],
        );
        assert_eq!(cross.primary, SCOPE_CROSS_MODULE);
        assert_eq!(cross.scopes[0], (SCOPE_CROSS_MODULE.into(), true));
        assert_eq!(cross.scopes.len(), 4);

        let glob = assign_module_scopes(true, &["anything/here.rs".into()]);
        assert_eq!(glob.primary, SCOPE_GLOBAL);
    }
}
