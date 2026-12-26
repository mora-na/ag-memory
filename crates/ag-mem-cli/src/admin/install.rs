use super::verify_manifest;
use ag_mem_store::{
    create_backup_v2, ensure_data_layout, ensure_dir_secure, migrate_all_v6_to_v7, move_to_trash,
    write_file_atomic_secure, OpenProfile, RuntimeStore,
};
use ag_mem_text::SynonymsStore;
use ag_mem_types::{now_ts, sha256_hex, AppError, AppResult, Config, DataLayout, ErrorCode};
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

fn resolve_cron_tz(cfg: &Config) -> Option<String> {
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

fn collect_sidecar_ro_paths(
    layout: &DataLayout,
    plugin_root_abs: &Path,
    agentapi_dir: &Path,
    cfg: &Config,
) -> Vec<String> {
    let mut ro = BTreeSet::new();
    ro.insert(plugin_root_abs.join("bin").display().to_string());
    ro.insert(agentapi_dir.display().to_string());
    if Path::new("/etc/localtime").exists() {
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
    }
    for extra in &cfg.gc.sidecar_read_only_paths {
        let t = extra.trim();
        if !t.is_empty() {
            ro.insert(t.to_string());
        }
    }
    ro.into_iter().collect()
}

fn db_needs_v7_migration(db_path: &Path, meta_table: &str) -> bool {
    if !db_path.exists() {
        return false;
    }
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let Ok(conn) = rusqlite::Connection::open_with_flags(db_path, flags) else {
        return false;
    };
    let sql = format!("SELECT value FROM {meta_table} WHERE key = 'schema_version'");
    match conn.query_row(&sql, [], |r| r.get::<_, String>(0)) {
        Ok(v) => v.parse::<u32>().ok().is_some_and(|n| n < ag_mem_types::SCHEMA_VERSION),
        Err(_) => false,
    }
}

/// Sync native single binary + plugin assets to `target_dir`:
/// - Auto-backs up via canonical online SQLite Backup v2 to `backups/pre-v7-<ts>/` & migrates Schema v6 -> v7.
/// - Renders installed `mcp_config.json` with canonical absolute `command` + `env.AG_MEMORY_DIR`.
/// - Trashes untracked legacy files via `move_to_trash`.
/// - Writes & bidirectionally verifies `MANIFEST.sha256`.
/// - Renders `sidecar.json` with `CRON_TZ=<tz> <cron>` and registered project `read_only_paths`.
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

    let mut pre_v7_backup: Option<String> = None;
    let mut needs_mig = db_needs_v7_migration(&layout.runtime_db(), "runtime_meta")
        || db_needs_v7_migration(&layout.global_vault_db(), "vault_meta")
        || db_needs_v7_migration(&layout.telemetry_db(), "telemetry_meta");
    if !needs_mig {
        if let Ok(rd) = std::fs::read_dir(layout.vaults_dir()) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.extension().and_then(|s| s.to_str()) == Some("db")
                    && db_needs_v7_migration(&p, "vault_meta")
                {
                    needs_mig = true;
                    break;
                }
            }
        }
    }
    if needs_mig {
        let bdir = layout.backups_dir().join(format!("pre-v7-{}", now_ts()));
        let rep = create_backup_v2(layout, &bdir)?;
        pre_v7_backup = Some(rep.backup_dir);
    }

    let migrated_files = if layout.runtime_db().exists() || layout.global_vault_db().exists() {
        migrate_all_v6_to_v7(layout)?
    } else {
        Vec::new()
    };
    let migration_info = serde_json::json!({
        "migrated": !migrated_files.is_empty(),
        "files": migrated_files,
        "pre_v7_backup": pre_v7_backup,
    });
    ensure_data_layout(layout)?;
    let data_dir_abs =
        std::fs::canonicalize(&layout.root).unwrap_or_else(|_| layout.root.clone());

    let static_files: &[&str] = &[
        "plugin.json",
        "hooks.json",
        "rules/AGENTS.md",
        "skills/memory-ops/SKILL.md",
        "templates/sidecar.json.tmpl",
        "assets/logo.svg",
        "README.md",
        "docs/OPERATIONS.md",
    ];

    let mut manifest_entries: Vec<(String, String)> = Vec::new();
    let mut expected_set: BTreeSet<String> = BTreeSet::new();

    // 1. Copy single native binary
    let bin_bytes = std::fs::read(binary_path)?;
    let dest_bin = bin_dir.join("ag-memory");
    write_file_atomic_secure(&dest_bin, &bin_bytes, 0o755)?;
    manifest_entries.push(("bin/ag-memory".to_string(), sha256_hex(&bin_bytes)));
    expected_set.insert("bin/ag-memory".to_string());

    // 2. Render installed mcp_config.json with canonical absolute command + AG_MEMORY_DIR
    let mcp_bytes = render_installed_mcp_config(&dest_bin, &data_dir_abs)?;
    write_file_atomic_secure(&target_dir.join("mcp_config.json"), &mcp_bytes, 0o644)?;
    manifest_entries.push(("mcp_config.json".to_string(), sha256_hex(&mcp_bytes)));
    expected_set.insert("mcp_config.json".to_string());

    // 3. Copy static files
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

    // 4. Trash untracked legacy files/directories in target_dir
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

    // 5. Ensure synonyms.toml template exists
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

    // 6. Render sidecar.json with CRON_TZ & registered project roots
    let mut rendered_sidecar: Option<String> = None;
    if !no_sidecar {
        let tmpl_path = target_dir.join("templates/sidecar.json.tmpl");
        if tmpl_path.exists() {
            let cfg = layout.load_config_checked().0;
            let plugin_root_abs =
                std::fs::canonicalize(target_dir).unwrap_or_else(|_| target_dir.to_path_buf());
            let agentapi_bin = locate_agentapi_bin().ok_or_else(|| {
                AppError::invalid(
                    "agentapi binary not found (checked ~/.gemini/antigravity/bin/agentapi and PATH); pass --no-sidecar to skip sidecar rendering",
                )
            })?;
            let agentapi_dir = agentapi_bin
                .parent()
                .ok_or_else(|| AppError::invalid("unable to determine agentapi parent directory"))?;
            let trash_dir = dirs::home_dir()
                .ok_or_else(|| AppError::invalid("unable to resolve HOME for .Trash"))?
                .join(".Trash");

            let cron_expr = match resolve_cron_tz(&cfg) {
                Some(tz) => format!("CRON_TZ={tz} {}", cfg.gc.cron),
                None => cfg.gc.cron.clone(),
            };
            let raw_tmpl = std::fs::read_to_string(&tmpl_path)?;
            let rendered = raw_tmpl
                .replace("{{PLUGIN_ROOT}}", &plugin_root_abs.display().to_string())
                .replace("{{AG_MEMORY_DIR}}", &data_dir_abs.display().to_string())
                .replace("{{GC_CRON}}", &cron_expr)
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
            let mut sc_val: serde_json::Value = serde_json::from_str(&rendered).map_err(|e| {
                AppError::invalid(format!("rendered sidecar.json is not valid JSON: {e}"))
            })?;
            let ro_paths = collect_sidecar_ro_paths(layout, &plugin_root_abs, agentapi_dir, &cfg);
            sc_val["sandbox"]["read_only_paths"] = serde_json::json!(ro_paths);

            let sc_dir = match sidecar_dir {
                Some(d) => d.to_path_buf(),
                None => dirs::home_dir()
                    .ok_or_else(|| AppError::invalid("unable to resolve HOME for sidecar dir"))?
                    .join(".gemini/config/sidecars/ag-memory-gc"),
            };
            ensure_dir_secure(&sc_dir, 0o700)?;
            let sc_file = sc_dir.join("sidecar.json");
            write_file_atomic_secure(&sc_file, &serde_json::to_vec_pretty(&sc_val)?, 0o600)?;
            rendered_sidecar = Some(sc_file.display().to_string());
        }
    }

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
