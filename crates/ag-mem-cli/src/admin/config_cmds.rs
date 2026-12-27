use ag_mem_engine::{effective_config_summary, resolve_target};
use ag_mem_store::{ensure_dir_secure, write_file_atomic_secure, RuntimeStore};
use ag_mem_text::{expand_concepts_by_slot, tokenize_query_ranked, SynonymsStore};
use ag_mem_types::{AppError, AppResult, Config, DataLayout, Scope, CONFIG_VERSION, GLOBAL_SLUG};

#[derive(Debug, Clone)]
pub enum ConfigAction {
    Show {
        effective: bool,
        workspace: Option<String>,
        project_id: Option<String>,
    },
    Path,
    Validate,
    Reset,
    Set {
        key: String,
        value: String,
    },
    Unset {
        key: String,
    },
}

#[derive(Debug, Clone)]
pub enum SynonymsAction {
    Check,
    Show,
    Init,
    Test {
        query: String,
        workspace: Option<String>,
        project_id: Option<String>,
        scope: Scope,
    },
}

fn parse_toml_scalar(raw: &str) -> toml::Value {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("true") {
        return toml::Value::Boolean(true);
    }
    if trimmed.eq_ignore_ascii_case("false") {
        return toml::Value::Boolean(false);
    }
    if let Ok(i) = trimmed.parse::<i64>() {
        return toml::Value::Integer(i);
    }
    if let Ok(f) = trimmed.parse::<f64>() {
        return toml::Value::Float(f);
    }
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        let wrap = format!("v = {trimmed}");
        if let Ok(tbl) = toml::from_str::<toml::Table>(&wrap) {
            if let Some(v) = tbl.get("v") {
                return v.clone();
            }
        }
    }
    toml::Value::String(raw.to_string())
}

pub fn cmd_config(layout: &DataLayout, action: ConfigAction) -> AppResult<serde_json::Value> {
    match action {
        ConfigAction::Path => Ok(serde_json::json!({
            "config_path": layout.config_path().display().to_string(),
            "exists": layout.config_path().exists(),
        })),
        ConfigAction::Show {
            effective,
            workspace,
            project_id,
        } => {
            let loaded = layout.load_config_full();
            let mut out = serde_json::json!({
                "path": layout.config_path().display().to_string(),
                "config_version": loaded.config_version,
                "explicit_keys": loaded.explicit_keys,
                "warning": loaded.issue,
                "config": loaded.config,
            });
            if effective {
                let pid = if workspace.is_some() || project_id.is_some() {
                    Some(
                        resolve_target(
                            layout,
                            workspace.as_deref(),
                            project_id.as_deref(),
                            Scope::Project,
                            false,
                        )?
                        .3,
                    )
                } else {
                    None
                };
                let policy = if let Some(ref p) = pid {
                    RuntimeStore::open_ro(&layout.runtime_db())
                        .ok()
                        .flatten()
                        .and_then(|rt| rt.get_tuning_policy(p).ok().flatten())
                } else {
                    None
                };
                let (eff_cfg, sources) = effective_config_summary(&loaded, policy.as_ref());
                out["effective_config"] = serde_json::to_value(eff_cfg)?;
                out["key_sources"] = serde_json::to_value(sources)?;
                out["project_id"] = serde_json::json!(pid);
                out["policy_state"] = serde_json::json!(policy.map(|p| p.state));
            }
            Ok(out)
        }
        ConfigAction::Validate => {
            let loaded = layout.load_config_full();
            if let Some(issue) = loaded.issue {
                return Err(AppError::invalid(issue));
            }
            Ok(serde_json::json!({
                "valid": true,
                "config_version": loaded.config_version,
                "explicit_keys": loaded.explicit_keys,
                "path": layout.config_path().display().to_string(),
            }))
        }
        ConfigAction::Reset => {
            ensure_dir_secure(&layout.root, 0o700)?;
            let content = DataLayout::render_default_config_toml();
            write_file_atomic_secure(&layout.config_path(), content.as_bytes(), 0o600)?;
            Ok(serde_json::json!({
                "reset": true,
                "config_version": CONFIG_VERSION,
                "path": layout.config_path().display().to_string(),
            }))
        }
        ConfigAction::Set { key, value } => {
            let base_raw = if layout.config_path().exists() {
                let raw = std::fs::read_to_string(layout.config_path())?;
                // Automatically compact legacy v1 configs to sparse v2 on write without materializing defaults
                let (compact, _) = DataLayout::compact_v1_to_v2_toml(&raw)?;
                compact
            } else {
                DataLayout::render_default_config_toml()
            };
            let mut tbl: toml::Table = toml::from_str(&base_raw).map_err(|e| {
                AppError::invalid(format!("existing config.toml is invalid TOML: {e}"))
            })?;
            tbl.insert(
                "config_version".to_string(),
                toml::Value::Integer(i64::from(CONFIG_VERSION)),
            );
            let parts: Vec<&str> = key.split('.').filter(|s| !s.is_empty()).collect();
            if parts.is_empty() {
                return Err(AppError::invalid("config key must not be empty"));
            }
            let parsed_val = parse_toml_scalar(&value);
            {
                let mut cur = &mut tbl;
                for seg in &parts[..parts.len() - 1] {
                    let entry = cur
                        .entry((*seg).to_string())
                        .or_insert_with(|| toml::Value::Table(toml::Table::new()));
                    let Some(next) = entry.as_table_mut() else {
                        return Err(AppError::invalid(format!(
                            "config path segment '{seg}' is not a table"
                        )));
                    };
                    cur = next;
                }
                cur.insert(parts[parts.len() - 1].to_string(), parsed_val);
            }
            let serialized = toml::to_string_pretty(&tbl)
                .map_err(|e| AppError::invalid(format!("TOML serialize failed: {e}")))?;
            let candidate: Config = toml::from_str(&serialized)
                .map_err(|e| AppError::invalid(format!("invalid config key/value '{key}': {e}")))?;
            candidate.validate().map_err(|errs| {
                AppError::invalid(format!("config validation failed: {}", errs.join("; ")))
            })?;
            ensure_dir_secure(&layout.root, 0o700)?;
            write_file_atomic_secure(&layout.config_path(), serialized.as_bytes(), 0o600)?;
            Ok(serde_json::json!({
                "updated": true,
                "config_version": CONFIG_VERSION,
                "key": key,
                "value": value,
                "path": layout.config_path().display().to_string(),
            }))
        }
        ConfigAction::Unset { key } => {
            if !layout.config_path().exists() {
                return Ok(serde_json::json!({
                    "removed": false,
                    "key": key,
                    "path": layout.config_path().display().to_string(),
                }));
            }
            let raw = std::fs::read_to_string(layout.config_path())?;
            let (compact, _) = DataLayout::compact_v1_to_v2_toml(&raw)?;
            let mut tbl: toml::Table = toml::from_str(&compact).map_err(|e| {
                AppError::invalid(format!("existing config.toml is invalid TOML: {e}"))
            })?;
            let parts: Vec<&str> = key.split('.').filter(|s| !s.is_empty()).collect();
            if parts.is_empty() {
                return Err(AppError::invalid("config key must not be empty"));
            }
            fn remove_path(tbl: &mut toml::Table, parts: &[&str]) -> bool {
                if parts.len() == 1 {
                    return tbl.remove(parts[0]).is_some();
                }
                let mut hit = false;
                let mut drop_empty = false;
                if let Some(toml::Value::Table(sub)) = tbl.get_mut(parts[0]) {
                    hit = remove_path(sub, &parts[1..]);
                    drop_empty = sub.is_empty();
                }
                if drop_empty {
                    tbl.remove(parts[0]);
                }
                hit
            }
            let removed = remove_path(&mut tbl, &parts);
            tbl.insert(
                "config_version".to_string(),
                toml::Value::Integer(i64::from(CONFIG_VERSION)),
            );
            let serialized = toml::to_string_pretty(&tbl)
                .map_err(|e| AppError::invalid(format!("TOML serialize failed: {e}")))?;
            ensure_dir_secure(&layout.root, 0o700)?;
            write_file_atomic_secure(&layout.config_path(), serialized.as_bytes(), 0o600)?;
            Ok(serde_json::json!({
                "removed": removed,
                "config_version": CONFIG_VERSION,
                "key": key,
                "path": layout.config_path().display().to_string(),
            }))
        }
    }
}

pub fn cmd_synonyms(
    layout: &DataLayout,
    action: SynonymsAction,
    cfg: &Config,
) -> AppResult<serde_json::Value> {
    let syn_path = layout.synonyms_path();
    match action {
        SynonymsAction::Check => {
            let store = SynonymsStore::new(syn_path.clone());
            let (global_groups, project_sections, err) = store.summary();
            Ok(serde_json::json!({
                "ok": err.is_none(),
                "path": syn_path.display().to_string(),
                "exists": syn_path.exists(),
                "global_groups": global_groups,
                "project_sections": project_sections,
                "error": err,
            }))
        }
        SynonymsAction::Show => {
            let exists = syn_path.exists();
            let content = if exists {
                std::fs::read_to_string(&syn_path)?
            } else {
                String::new()
            };
            let store = SynonymsStore::new(syn_path.clone());
            let (global_groups, project_sections, err) = store.summary();
            Ok(serde_json::json!({
                "path": syn_path.display().to_string(),
                "exists": exists,
                "global_groups": global_groups,
                "project_sections": project_sections,
                "error": err,
                "content": content,
            }))
        }
        SynonymsAction::Init => {
            ensure_dir_secure(&layout.root, 0o700)?;
            if syn_path.exists() {
                return Ok(serde_json::json!({
                    "created": false,
                    "path": syn_path.display().to_string(),
                    "reason": "already exists",
                }));
            }
            write_file_atomic_secure(
                &syn_path,
                SynonymsStore::render_default_template().as_bytes(),
                0o600,
            )?;
            Ok(serde_json::json!({
                "created": true,
                "path": syn_path.display().to_string(),
            }))
        }
        SynonymsAction::Test {
            query,
            workspace,
            project_id,
            scope,
        } => {
            let slug = if scope == Scope::Global {
                Some(GLOBAL_SLUG.to_string())
            } else if workspace.is_some() || project_id.is_some() {
                resolve_target(
                    layout,
                    workspace.as_deref(),
                    project_id.as_deref(),
                    scope,
                    false,
                )?
                .1
                .map(|c| c.slug)
            } else {
                None
            };
            let tokens = tokenize_query_ranked(&query, &cfg.recall.extra_stop_words, 64);
            let l2 = expand_concepts_by_slot(&tokens);
            let store = SynonymsStore::new(syn_path.clone());
            let l3 = store.expand_slots(&query, &tokens, slug.as_deref());
            let pg_json: Vec<serde_json::Value> = l3
                .phrase_groups
                .iter()
                .map(|pg| {
                    serde_json::json!({
                        "folded_tokens": pg.folded_tokens,
                        "self_clauses": pg.self_clauses,
                        "alt_clauses": pg.alt_clauses,
                    })
                })
                .collect();
            Ok(serde_json::json!({
                "query": query,
                "project_slug": slug,
                "tokens": tokens,
                "l2_concepts": l2,
                "l3_synonyms": {
                    "by_slot": l3.by_slot,
                    "phrase_groups": pg_json,
                    "syn_error": store.last_error(),
                },
            }))
        }
    }
}
