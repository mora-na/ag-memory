use super::verify_manifest;
use ag_mem_store::{
    ensure_data_layout, ensure_dir_secure, migrate_with_pre_backup, move_to_trash,
    write_file_atomic_secure, OpenProfile, RuntimeStore,
};
use ag_mem_text::SynonymsStore;
use ag_mem_types::{
    is_valid_gc_model, sha256_hex, AppError, AppResult, Config, DataLayout, ErrorCode,
    DEFAULT_GC_MODEL,
};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn locate_agentapi_bin() -> Option<PathBuf> {
    if let Some(home) = dirs::home_dir() {
        let cand = home.join(".gemini/antigravity/bin/agentapi");
        if cand.is_file() {
            return Some(cand);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("agentapi");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

pub(crate) fn resolve_cron_tz(cfg: &Config) -> Option<String> {
    if let Some(ref tz) = cfg.gc.cron_tz {
        let t = tz.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    let link = std::fs::read_link("/etc/localtime").ok()?;
    let s = link.to_string_lossy();
    s.split_once("zoneinfo/").map(|(_, z)| z.to_string())
}

/// Compute the effective `args[0]` cron schedule string for Antigravity's `schedule` sidecar.
/// Per Antigravity's Scheduled Automations spec, if `gc.cron` already begins with `CRON_TZ=`
/// or `TZ=`, preserve it verbatim without prepending a duplicate timezone prefix.
pub(crate) fn effective_sidecar_cron(cfg: &Config) -> String {
    let cron = cfg.gc.cron.trim();
    if cron.starts_with("CRON_TZ=") || cron.starts_with("TZ=") {
        return cron.to_string();
    }
    match resolve_cron_tz(cfg) {
        Some(tz) => format!("CRON_TZ={tz} {cron}"),
        None => cron.to_string(),
    }
}

/// Parent-prefix deduplication: if parent path `A` covers child path `B`, keep only `A`.
/// Canonicalizes existing paths and walks up to the nearest existing ancestor for non-existent paths.
pub fn dedup_parent_prefix_paths<I: IntoIterator<Item = String>>(paths: I) -> Vec<String> {
    let canonicalize_best_effort = |s: &str| -> String {
        let p = Path::new(s);
        if let Ok(canon) = std::fs::canonicalize(p) {
            return canon.to_string_lossy().trim_end_matches('/').to_string();
        }
        let mut suffix: Vec<std::ffi::OsString> = Vec::new();
        let mut cur = p;
        while let Some(parent) = cur.parent() {
            if let Some(name) = cur.file_name() {
                suffix.push(name.to_os_string());
            }
            if let Ok(canon) = std::fs::canonicalize(parent) {
                let mut rebuilt = canon;
                for seg in suffix.into_iter().rev() {
                    rebuilt.push(seg);
                }
                return rebuilt.to_string_lossy().trim_end_matches('/').to_string();
            }
            cur = parent;
        }
        s.to_string()
    };
    let mut norm: Vec<String> = paths
        .into_iter()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .map(|s| canonicalize_best_effort(&s))
        .collect();
    norm.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    norm.dedup();
    let mut kept: Vec<String> = Vec::new();
    for p in norm {
        let p_path = Path::new(&p);
        let covered = kept.iter().any(|parent| {
            p == *parent || p_path.starts_with(Path::new(parent))
        });
        if !covered {
            kept.push(p);
        }
    }
    kept.sort();
    kept
}

fn trash_untracked_legacy_files(target_dir: &Path, expected: &BTreeSet<String>) -> Vec<String> {
    let mut trashed = Vec::new();
    let mut stack = vec![target_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name == "MANIFEST.sha256" || name == ".DS_Store" {
                continue;
            }
            let Ok(rel_path) = p.strip_prefix(target_dir) else {
                continue;
            };
            let rel = rel_path.to_string_lossy().replace('\\', "/");
            if p.is_dir() {
                let has_expected_child = expected
                    .iter()
                    .any(|e| e == &rel || e.starts_with(&format!("{rel}/")));
                if has_expected_child {
                    stack.push(p);
                } else if move_to_trash(&p).is_ok() {
                    trashed.push(rel);
                }
            } else if !expected.contains(&rel) && move_to_trash(&p).is_ok() {
                trashed.push(rel);
            }
        }
    }
    trashed
}

fn render_installed_mcp_config(dest_bin: &Path, data_dir_abs: &Path) -> AppResult<Vec<u8>> {
    let bin_abs = std::fs::canonicalize(dest_bin).unwrap_or_else(|_| dest_bin.to_path_buf());
    let cfg = serde_json::json!({
        "mcpServers": {
            "store": {
                "command": bin_abs.display().to_string(),
                "args": ["mcp"],
                "env": {
                    "AG_MEMORY_DIR": data_dir_abs.display().to_string()
                }
            }
        }
    });
    Ok(serde_json::to_vec_pretty(&cfg)?)
}

pub fn collect_sidecar_ro_paths(
    layout: &DataLayout,
    plugin_root_abs: &Path,
    agentapi_dir: &Path,
    cfg: &Config,
) -> Vec<String> {
    let mut ro = BTreeSet::new();
    ro.insert(plugin_root_abs.join("bin").display().to_string());
    ro.insert(agentapi_dir.display().to_string());
    if Path::new("/private/var/db/timezone").is_dir() {
        ro.insert("/private/var/db/timezone".to_string());
    } else if Path::new("/usr/share/zoneinfo").is_dir() {
        ro.insert("/usr/share/zoneinfo".to_string());
    } else if Path::new("/etc/localtime").exists() {
        ro.insert("/etc/localtime".to_string());
    }
    if let Ok(Some(rt)) =
        RuntimeStore::open_with_profile_ro(&layout.runtime_db(), OpenProfile::AdminRo)
    {
        if let Ok(projs) = rt.list_projects() {
            for p in projs {
                if Path::new(&p.root_path).exists() {
                    ro.insert(p.root_path);
                }
            }
        }
        if let Ok(mut stmt) = rt.conn().prepare("SELECT root_path FROM project_roots") {
            if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                for rp in rows.flatten() {
                    if Path::new(&rp).exists() {
                        ro.insert(rp);
                    }
                }
            }
        }
    }
    for extra in &cfg.gc.sidecar_read_only_paths {
        let t = extra.trim();
        if !t.is_empty() {
            ro.insert(t.to_string());
        }
    }
    dedup_parent_prefix_paths(ro)
}

/// Render `sidecar.json` as JSON without writing to disk (shared by `sync_sidecar_json` and `doctor`).
pub(crate) fn render_sidecar_value(
    layout: &DataLayout,
    plugin_dir: &Path,
    cfg: &Config,
) -> AppResult<serde_json::Value> {
    let tmpl_path = plugin_dir.join("templates/sidecar.json.tmpl");
    if !tmpl_path.exists() {
        return Err(AppError::invalid(format!(
            "sidecar template missing at {}",
            tmpl_path.display()
        )));
    }
    let data_dir_abs = std::fs::canonicalize(&layout.root).unwrap_or_else(|_| layout.root.clone());
    let plugin_root_abs =
        std::fs::canonicalize(plugin_dir).unwrap_or_else(|_| plugin_dir.to_path_buf());
    let agentapi_bin = locate_agentapi_bin().ok_or_else(|| {
        AppError::invalid(
            "agentapi binary not found (checked ~/.gemini/antigravity/bin/agentapi and PATH)",
        )
    })?;
    let agentapi_dir = agentapi_bin
        .parent()
        .ok_or_else(|| AppError::invalid("unable to determine agentapi parent directory"))?;
    let trash_dir = ag_mem_store::resolve_trash_dir()?;

    let cron_expr = effective_sidecar_cron(cfg);
    let gc_model = if is_valid_gc_model(&cfg.gc.model) {
        cfg.gc.model.as_str()
    } else {
        DEFAULT_GC_MODEL
    };
    let raw_tmpl = std::fs::read_to_string(&tmpl_path)?;
    let rendered = raw_tmpl
        .replace("{{PLUGIN_ROOT}}", &plugin_root_abs.display().to_string())
        .replace("{{AG_MEMORY_DIR}}", &data_dir_abs.display().to_string())
        .replace("{{GC_CRON}}", &cron_expr)
        .replace("{{GC_MODEL}}", gc_model)
        .replace("{{MAX_BATCHES}}", &cfg.gc.max_batches_per_run.to_string())
        .replace("{{BATCH_LIMIT}}", &cfg.gc.batch_limit.to_string())
        .replace("{{AGENTAPI_BIN}}", &agentapi_bin.display().to_string())
        .replace("{{AGENTAPI_DIR}}", &agentapi_dir.display().to_string())
        .replace("{{TRASH_DIR}}", &trash_dir.display().to_string());

    if rendered.contains("{{") || rendered.contains("}}") {
        return Err(AppError::invalid(
            "sidecar.json.tmpl contains unresolved {{...}} placeholders after rendering",
        ));
    }
    let mut sc_val: serde_json::Value = serde_json::from_str(&rendered)
        .map_err(|e| AppError::invalid(format!("rendered sidecar.json is not valid JSON: {e}")))?;
    let ro_paths = collect_sidecar_ro_paths(layout, &plugin_root_abs, agentapi_dir, cfg);
    sc_val["sandbox"]["read_only_paths"] = serde_json::json!(ro_paths);
    Ok(sc_val)
}

/// Render `sidecar.json` with parent-prefix deduplicated `read_only_paths`.
pub fn sync_sidecar_json(
    layout: &DataLayout,
    plugin_dir: &Path,
    sidecar_dir: Option<&Path>,
) -> AppResult<String> {
    let cfg = layout.load_config_checked().0;
    let sc_val = render_sidecar_value(layout, plugin_dir, &cfg)?;

    let sc_dir = match sidecar_dir {
        Some(d) => d.to_path_buf(),
        None => dirs::home_dir()
            .ok_or_else(|| AppError::invalid("unable to resolve HOME for sidecar dir"))?
            .join(".gemini/config/sidecars/ag-memory-gc"),
    };
    ensure_dir_secure(&sc_dir, 0o700)?;
    let sc_file = sc_dir.join("sidecar.json");
    write_file_atomic_secure(&sc_file, &serde_json::to_vec_pretty(&sc_val)?, 0o600)?;
    Ok(sc_file.display().to_string())
}

pub fn cmd_install_plugin(
    layout: &DataLayout,
    source_dir: &Path,
    binary_path: &Path,
    target_dir: &Path,
    sidecar_dir: Option<&Path>,
    no_sidecar: bool,
) -> AppResult<serde_json::Value> {
    ensure_dir_secure(target_dir, 0o755)?;
    let bin_dir = target_dir.join("bin");
    ensure_dir_secure(&bin_dir, 0o755)?;

    let mig_report = if layout.runtime_db().exists()
        || layout.global_vault_db().exists()
        || layout.config_path().exists()
    {
        migrate_with_pre_backup(layout)?
    } else {
        ag_mem_store::MigrationReport {
            backup_dir: None,
            migrated_dbs: Vec::new(),
            config_compacted: false,
            config_pruned_defaults: Vec::new(),
        }
    };
    let migration_info = serde_json::json!({
        "migrated": !mig_report.migrated_dbs.is_empty() || mig_report.config_compacted,
        "files": mig_report.migrated_dbs,
        "pre_migration_backup": mig_report.backup_dir,
        "config_compacted": mig_report.config_compacted,
        "config_pruned_keys_count": mig_report.config_pruned_defaults.len(),
    });
    ensure_data_layout(layout)?;
    let data_dir_abs = std::fs::canonicalize(&layout.root).unwrap_or_else(|_| layout.root.clone());

    let static_files: &[&str] = &[
        "plugin.json",
        "hooks.json",
        "rules/AGENTS.md",
        "skills/memory-ops/SKILL.md",
        "skills/memory-ops/references/dreaming-and-v11.md",
        "templates/sidecar.json.tmpl",
        "assets/logo.svg",
        "README.md",
        "docs/OPERATIONS.md",
    ];

    let mut manifest_entries: Vec<(String, String)> = Vec::new();
    let mut expected_set: BTreeSet<String> = BTreeSet::new();

    let bin_bytes = std::fs::read(binary_path)?;
    let dest_bin = bin_dir.join("ag-memory");
    write_file_atomic_secure(&dest_bin, &bin_bytes, 0o755)?;
    manifest_entries.push(("bin/ag-memory".to_string(), sha256_hex(&bin_bytes)));
    expected_set.insert("bin/ag-memory".to_string());

    let mcp_bytes = render_installed_mcp_config(&dest_bin, &data_dir_abs)?;
    write_file_atomic_secure(&target_dir.join("mcp_config.json"), &mcp_bytes, 0o644)?;
    manifest_entries.push(("mcp_config.json".to_string(), sha256_hex(&mcp_bytes)));
    expected_set.insert("mcp_config.json".to_string());

    for rel in static_files {
        let src = source_dir.join(rel);
        if !src.exists() {
            continue;
        }
        let bytes = std::fs::read(&src)?;
        let dst = target_dir.join(rel);
        if let Some(parent) = dst.parent() {
            ensure_dir_secure(parent, 0o755)?;
        }
        write_file_atomic_secure(&dst, &bytes, 0o644)?;
        manifest_entries.push(((*rel).to_string(), sha256_hex(&bytes)));
        expected_set.insert((*rel).to_string());
    }

    let trashed_legacy = trash_untracked_legacy_files(target_dir, &expected_set);

    manifest_entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut manifest_txt = String::new();
    for (rel, hash) in &manifest_entries {
        manifest_txt.push_str(&format!("{hash}  {rel}\n"));
    }
    let manifest_path = target_dir.join("MANIFEST.sha256");
    write_file_atomic_secure(&manifest_path, manifest_txt.as_bytes(), 0o644)?;

    let (m_ok, mismatches) = verify_manifest(target_dir, &manifest_path)?;
    if !m_ok {
        return Err(AppError::coded(
            ErrorCode::IndexIntegrityError,
            format!(
                "installed plugin manifest verification failed: {}",
                mismatches.join(", ")
            ),
        ));
    }

    let syn_path = layout.synonyms_path();
    let syn_created = if !syn_path.exists() {
        write_file_atomic_secure(
            &syn_path,
            SynonymsStore::render_default_template().as_bytes(),
            0o600,
        )?;
        true
    } else {
        false
    };

    let rendered_sidecar = if !no_sidecar && target_dir.join("templates/sidecar.json.tmpl").exists()
    {
        Some(sync_sidecar_json(layout, target_dir, sidecar_dir)?)
    } else {
        None
    };

    Ok(serde_json::json!({
        "installed_to": target_dir.display().to_string(),
        "files_count": manifest_entries.len(),
        "binary_bytes": bin_bytes.len(),
        "trashed_legacy": trashed_legacy,
        "manifest_verified": true,
        "migration": migration_info,
        "data_dir": data_dir_abs.display().to_string(),
        "synonyms_created": syn_created,
        "sidecar_path": rendered_sidecar,
    }))
}

pub fn default_binary_path() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("ag-memory"))
}
