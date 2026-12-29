use super::install::{effective_sidecar_cron, render_sidecar_value, sync_sidecar_json};
use super::verify_manifest;
use ag_mem_engine::{
    detect_split_wal_plans, extract_spawn_model, reconcile_split_wal_sessions,
    scan_cross_project_memory_candidates,
};
use ag_mem_store::{
    assert_not_symlink, ensure_data_layout, map_sqlite_err, migrate_with_pre_backup,
    move_to_trash, OpenProfile, RuntimeStore, VaultStore, WorkspacePolicy,
};
use ag_mem_text::SynonymsStore;
use ag_mem_types::{now_ts, sha256_hex, AppResult, DataLayout, CONFIG_VERSION, SCHEMA_VERSION};
use rusqlite::{Connection, OpenFlags};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

fn find_orphan_wal_shm_files(layout: &DataLayout) -> Vec<PathBuf> {
    let mut orphans = Vec::new();
    for dir in [&layout.root, &layout.vaults_dir()] {
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let base_name = if let Some(b) = name.strip_suffix("-wal") {
                Some(b)
            } else {
                name.strip_suffix("-shm")
            };
            if let Some(base) = base_name {
                if base.ends_with(".db") && !dir.join(base).exists() {
                    orphans.push(p);
                }
            }
        }
    }
    orphans.sort();
    orphans
}

fn open_doctor_conn_rw(db_path: &Path) -> AppResult<Connection> {
    assert_not_symlink(db_path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(db_path, flags)
        .map_err(|e| map_sqlite_err("doctor_open_rw", e))?;
    conn.busy_timeout(Duration::from_millis(3000))
        .map_err(|e| map_sqlite_err("doctor_busy_timeout", e))?;
    Ok(conn)
}

fn ensure_incremental_auto_vacuum(db_path: &Path) -> AppResult<bool> {
    if !db_path.exists() {
        return Ok(false);
    }
    let conn = open_doctor_conn_rw(db_path)?;
    let mode: i64 = conn
        .query_row("PRAGMA auto_vacuum;", [], |r| r.get(0))
        .unwrap_or(0);
    if mode == 2 {
        return Ok(false);
    }
    conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL; VACUUM;")
        .map_err(|e| map_sqlite_err("doctor_auto_vacuum_fix", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(true)
}

fn read_schema_version(conn: &Connection, meta_table: &str) -> Option<String> {
    let sql = format!("SELECT value FROM {meta_table} WHERE key = 'schema_version'");
    conn.query_row(&sql, [], |r| r.get::<_, String>(0)).ok()
}

fn verify_mcp_config(
    plugin_dir: &Path,
    source_dir: Option<&Path>,
) -> AppResult<serde_json::Value> {
    let path = plugin_dir.join("mcp_config.json");
    if !path.exists() {
        return Ok(serde_json::json!({
            "check": "mcp_config",
            "ok": false,
            "error": "mcp_config.json missing",
        }));
    }
    let raw = std::fs::read_to_string(&path)?;
    let val: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            return Ok(serde_json::json!({
                "check": "mcp_config",
                "ok": false,
                "error": format!("invalid JSON: {e}"),
            }));
        }
    };
    let cmd = val
        .pointer("/mcpServers/store/command")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let args: Vec<&str> = val
        .pointer("/mcpServers/store/args")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();

    let is_unexpanded = cmd.contains("${PLUGIN_ROOT}");
    let is_source_portable = cmd == "/bin/sh" && args.first() == Some(&"-c");
    let expected_bin = plugin_dir.join("bin/ag-memory");
    let cmd_ok = if is_unexpanded {
        false
    } else if is_source_portable {
        source_dir.is_some()
            && std::fs::canonicalize(plugin_dir).ok()
                == source_dir.and_then(|s| std::fs::canonicalize(s).ok())
    } else {
        Path::new(cmd).is_absolute()
            && Path::new(cmd).is_file()
            && std::fs::canonicalize(cmd).ok() == std::fs::canonicalize(&expected_bin).ok()
            && args == vec!["mcp"]
    };

    Ok(serde_json::json!({
        "check": "mcp_config",
        "ok": cmd_ok,
        "command": cmd,
        "args": args,
        "unexpanded_plugin_root": is_unexpanded,
        "has_ag_memory_dir_env": val.pointer("/mcpServers/store/env/AG_MEMORY_DIR").is_some(),
    }))
}

fn read_binary_version_str(path: &Path) -> Option<String> {
    let out = std::process::Command::new(path)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.split_whitespace()
        .find(|tok| tok.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .map(ToString::to_string)
}

fn check_plugin_binary_skew(plugin_dir: &Path) -> serde_json::Value {
    let plugin_bin = plugin_dir.join("bin/ag-memory");
    let current_ver = env!("CARGO_PKG_VERSION").to_string();
    let current_exe = std::env::current_exe().ok();
    let current_hash = current_exe
        .as_deref()
        .and_then(|p| std::fs::read(p).ok())
        .map(|b| sha256_hex(&b));

    let plugin_bin_hash = std::fs::read(&plugin_bin).ok().map(|b| sha256_hex(&b));
    let plugin_bin_ver = if plugin_bin.is_file() {
        read_binary_version_str(&plugin_bin)
    } else {
        None
    };
    let plugin_json_ver = std::fs::read_to_string(plugin_dir.join("plugin.json"))
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .and_then(|v| v.get("version").and_then(|s| s.as_str()).map(ToString::to_string));

    let mut issues: Vec<String> = Vec::new();
    if !plugin_bin.is_file() {
        issues.push(format!("plugin binary missing at {}", plugin_bin.display()));
    } else {
        if let Some(ref pver) = plugin_bin_ver {
            if pver != &current_ver {
                issues.push(format!(
                    "plugin binary version ({pver}) differs from running CLI ({current_ver})"
                ));
            }
            if let Some(ref pjver) = plugin_json_ver {
                if pjver != pver {
                    issues.push(format!(
                        "plugin.json version ({pjver}) differs from plugin binary version ({pver})"
                    ));
                }
            }
        } else {
            issues.push("failed to execute plugin binary --version".to_string());
        }
        if let (Some(ref ch), Some(ref ph)) = (&current_hash, &plugin_bin_hash) {
            if ch != ph {
                issues.push(
                    "plugin binary sha256 differs from running CLI binary".to_string(),
                );
            }
        }
    }

    let ok = issues.is_empty();
    serde_json::json!({
        "check": "plugin_binary_skew",
        "ok": ok,
        "cli_version": current_ver,
        "plugin_bin_version": plugin_bin_ver,
        "plugin_json_version": plugin_json_ver,
        "issues": issues,
        "hint": if ok {
            None
        } else {
            Some(format!(
                "run 'ag-memory install --target {}' to re-sync plugin binary and assets",
                plugin_dir.display()
            ))
        },
    })
}

fn check_orphan_plugin_data(layout: &DataLayout) -> Option<String> {
    let home = dirs::home_dir()?;
    let orphan = home.join(".gemini/antigravity/plugin_data/ag-memory");
    if !orphan.exists() {
        return None;
    }
    let active = std::fs::canonicalize(&layout.root).unwrap_or_else(|_| layout.root.clone());
    let orphan_real = std::fs::canonicalize(&orphan).unwrap_or_else(|_| orphan.clone());
    if active == orphan_real {
        return None;
    }
    let has_data = std::fs::read_dir(&orphan)
        .ok()
        .map(|rd| {
            rd.flatten().any(|e| {
                e.file_name().to_string_lossy() != ".DS_Store"
            })
        })
        .unwrap_or(false);
    if !has_data {
        return None;
    }
    Some(format!(
        "orphan split-brain directory detected at {} (active root is {}); back up/merge and move it to Trash",
        orphan.display(),
        layout.root.display()
    ))
}

/// Verify `ag-memory` integrity, Schema v12, FTS parity, `sidecar_sandbox`, `config.toml` v4,
/// `synonyms.toml`, orphan `-wal`/`-shm` files, bidirectional `MANIFEST.sha256`, `mcp_config.json`,
/// optional cross-project attribution check (`--check-attribution`), and optional `gitleaks`.
/// CRITICAL: `fix == true` NEVER writes to `~/.gemini/config/**` (only explicit `sync_sidecar == true` does)
/// and NEVER auto-transfers formal memories (only rehomes split-brain WAL events when `check_attribution == true`).
#[allow(clippy::too_many_arguments)]
pub fn cmd_doctor(
    layout: &DataLayout,
    fix: bool,
    sync_sidecar: bool,
    run_gitleaks: bool,
    check_attribution: bool,
    plugin_dir: Option<&Path>,
    source_dir: Option<&Path>,
    sidecar_dir: Option<&Path>,
) -> AppResult<serde_json::Value> {
    let mut fixed_actions: Vec<String> = Vec::new();
    let expected_ver = SCHEMA_VERSION.to_string();

    if fix {
        if layout.runtime_db().exists()
            || layout.global_vault_db().exists()
            || layout.config_path().exists()
        {
            let mig = migrate_with_pre_backup(layout)?;
            if !mig.migrated_dbs.is_empty() {
                fixed_actions.push(format!(
                    "migrated -> v{SCHEMA_VERSION}: {} (backup: {})",
                    mig.migrated_dbs.join(", "),
                    mig.backup_dir.as_deref().unwrap_or("none")
                ));
            }
            if mig.config_compacted {
                fixed_actions.push(format!(
                    "compacted config.toml -> v{CONFIG_VERSION} (pruned {} legacy keys)",
                    mig.config_pruned_defaults.len()
                ));
            }
        }
        ensure_data_layout(layout)?;
        for (name, p) in [
            ("runtime.db", layout.runtime_db()),
            ("telemetry.db", layout.telemetry_db()),
            ("__global__.db", layout.global_vault_db()),
        ] {
            if ensure_incremental_auto_vacuum(&p).unwrap_or(false) {
                fixed_actions.push(format!("{name}: auto_vacuum=INCREMENTAL"));
            }
        }
        for orphan in find_orphan_wal_shm_files(layout) {
            if move_to_trash(&orphan).is_ok() {
                fixed_actions.push(format!("trashed_orphan_sidecar: {}", orphan.display()));
            }
        }
        if let Ok(rt_rw) =
            RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::AdminRw)
        {
            if let Ok(pruned) = rt_rw.conn().execute(
                "DELETE FROM gc_state
                 WHERE project_id != '__global__'
                   AND NOT EXISTS (SELECT 1 FROM projects p WHERE p.project_id = gc_state.project_id)",
                [],
            ) {
                if pruned > 0 {
                    fixed_actions.push(format!("runtime.db: pruned_gc_state_orphans={pruned}"));
                }
            }
            if let Ok(exp) = rt_rw.expire_stale_pending_cmds_all(1800, 7200, now_ts()) {
                if exp > 0 {
                    fixed_actions.push(format!("runtime.db: expired_pending_cmds={exp}"));
                }
            }
            let term_del = rt_rw
                .conn()
                .execute(
                    "DELETE FROM pending_cmds
                     WHERE status IN ('acked', 'expired')
                       AND COALESCE(NULLIF(acked_at, 0), created_at) < ?1",
                    [now_ts() - 86_400],
                )
                .unwrap_or(0);
            if term_del > 0 {
                fixed_actions.push(format!("runtime.db: pruned_terminal_pending_cmds={term_del}"));
            }
            let _ = rt_rw.checkpoint_wal_truncate();
        }
        if layout.global_vault_db().exists() {
            if let Ok(gv_rw) =
                VaultStore::open_with_profile_rw(&layout.global_vault_db(), OpenProfile::AdminRw)
            {
                let _ = gv_rw.checkpoint_wal_truncate();
            }
        }
        if layout.telemetry_db().exists() {
            if let Ok(tel_rw) = ag_mem_store::TelemetryStore::open_rw(&layout.telemetry_db(), 500) {
                let _ = tel_rw.checkpoint_wal_truncate();
            }
        }
        fixed_actions.push("checkpointed_wal_truncate".to_string());
    }

    let default_pdir = dirs::home_dir().map(|h| h.join(".gemini/config/plugins/ag-memory"));
    let pdir = plugin_dir
        .map(Path::to_path_buf)
        .or(default_pdir.filter(|p| p.exists()));

    if sync_sidecar {
        let pd = pdir
            .as_deref()
            .or(source_dir)
            .ok_or_else(|| ag_mem_types::AppError::invalid("--sync-sidecar requires plugin_dir or --source-dir"))?;
        let sc_path = sync_sidecar_json(layout, pd, sidecar_dir)?;
        fixed_actions.push(format!("synced sidecar.json: {sc_path}"));
    }

    let mut checks: Vec<serde_json::Value> = Vec::new();
    let mut ok_all = true;

    // 1. config.toml (Config v4)
    let loaded_cfg = layout.load_config_full();
    let cfg_ok = loaded_cfg.issue.is_none();
    if !cfg_ok {
        ok_all = false;
    }
    checks.push(serde_json::json!({
        "check": "config_toml",
        "ok": cfg_ok,
        "path": layout.config_path().display().to_string(),
        "exists": layout.config_path().exists(),
        "config_version": loaded_cfg.config_version,
        "expected_config_version": CONFIG_VERSION,
        "explicit_keys_count": loaded_cfg.explicit_keys.len(),
        "legacy_warning": if loaded_cfg.config_version < CONFIG_VERSION {
            Some("config.toml is older than v4; run `ag-memory doctor --fix` or `ag-memory install`")
        } else {
            None
        },
        "error": loaded_cfg.issue,
    }));

    // 2. synonyms.toml
    let syn = SynonymsStore::new(layout.synonyms_path());
    let (global_groups, project_count, syn_err) = syn.summary();
    let syn_ok = syn_err.is_none();
    if !syn_ok {
        ok_all = false;
    }
    checks.push(serde_json::json!({
        "check": "synonyms_toml",
        "ok": syn_ok,
        "path": layout.synonyms_path().display().to_string(),
        "exists": layout.synonyms_path().exists(),
        "global_groups": global_groups,
        "project_sections": project_count,
        "error": syn_err,
    }));

    // 3. Storage planes (Schema v12 + FTS parity)
    let mut rt_ver: Option<String> = None;
    let rt_ok = if layout.runtime_db().exists() {
        RuntimeStore::open_with_profile_ro(&layout.runtime_db(), OpenProfile::AdminRo)
            .ok()
            .flatten()
            .map(|r| {
                rt_ver = read_schema_version(r.conn(), "runtime_meta");
                r.check_integrity().unwrap_or(false)
            })
            .unwrap_or(false)
    } else {
        false
    };
    let rt_ver_ok = rt_ver.as_deref() == Some(expected_ver.as_str());

    let mut gv_ver: Option<String> = None;
    let mut gv_parity_ok = false;
    let gv_ok = if layout.global_vault_db().exists() {
        let ro_ok = VaultStore::open_with_profile_ro(&layout.global_vault_db(), OpenProfile::AdminRo)
            .ok()
            .flatten()
            .map(|v| {
                let i_ok = v.check_integrity().unwrap_or(false);
                gv_ver = read_schema_version(v.conn(), "vault_meta");
                gv_parity_ok = v.check_fts_parity().map(|p| p.fts_parity_ok).unwrap_or(false);
                i_ok
            })
            .unwrap_or(false);
        if fix && ro_ok && !gv_parity_ok {
            if let Ok(gv_rw) =
                VaultStore::open_with_profile_rw(&layout.global_vault_db(), OpenProfile::AdminRw)
            {
                if gv_rw.reindex_all().is_ok() {
                    gv_parity_ok = gv_rw
                        .check_fts_parity()
                        .map(|p| p.fts_parity_ok)
                        .unwrap_or(false);
                    fixed_actions.push("__global__.db: reindex_all".to_string());
                }
            }
        }
        ro_ok && gv_parity_ok
    } else {
        false
    };
    let tel_exists = layout.telemetry_db().exists();
    let (tel_ok, tel_ver) = if tel_exists {
        ag_mem_store::TelemetryStore::open_ro(&layout.telemetry_db())
            .ok()
            .flatten()
            .map(|t| {
                let sv = read_schema_version(t.conn(), "telemetry_meta");
                let ic = t
                    .conn()
                    .query_row("PRAGMA integrity_check;", [], |r| r.get::<_, String>(0))
                    .ok();
                (
                    ic.as_deref() == Some("ok") && sv.as_deref() == Some(expected_ver.as_str()),
                    sv,
                )
            })
            .unwrap_or((false, None))
    } else {
        (true, None)
    };
    let gv_ver_ok = gv_ver.as_deref() == Some(expected_ver.as_str());
    if !rt_ok || !rt_ver_ok || !gv_ok || !gv_ver_ok || !tel_ok {
        ok_all = false;
    }
    let neither_db = !layout.runtime_db().exists() && !layout.global_vault_db().exists();
    checks.push(serde_json::json!({
        "check": "storage_planes",
        "ok": rt_ok && rt_ver_ok && gv_ok && gv_ver_ok && tel_ok,
        "runtime_db_ok": rt_ok,
        "runtime_schema_version": rt_ver,
        "global_vault_ok": gv_ok,
        "global_schema_version": gv_ver,
        "global_fts_parity_ok": gv_parity_ok,
        "telemetry_db_present": tel_exists,
        "telemetry_db_ok": tel_ok,
        "telemetry_schema_version": tel_ver,
        "data_dir": layout.root.display().to_string(),
        "orphan_plugin_data_warning": check_orphan_plugin_data(layout),
        "hint": if neither_db {
            Some("Data directory not initialized yet; run 'ag-memory init' first")
        } else {
            None
        },
    }));

    // 4. Project vaults + independent sidecar_sandbox & sidecar_config checks
    let mut vault_checks = Vec::new();
    let orphan_wal_shm_files: Vec<String> = find_orphan_wal_shm_files(layout)
        .into_iter()
        .map(|p| p.display().to_string())
        .collect();
    let mut uncovered_roots: Vec<String> = Vec::new();
    let mut sidecar_present = false;
    let mut sidecar_model: Option<String> = None;
    let mut sidecar_cron: Option<String> = None;
    let mut sidecar_config_issues: Vec<String> = Vec::new();
    let configured_gc_model = loaded_cfg.config.gc.model.clone();
    let expected_sidecar_cron = effective_sidecar_cron(&loaded_cfg.config);

    let sc_file = match sidecar_dir {
        Some(d) => Some(d.join("sidecar.json")),
        None => {
            dirs::home_dir().map(|h| h.join(".gemini/config/sidecars/ag-memory-gc/sidecar.json"))
        }
    };
    let mut sidecar_ro_paths: Option<Vec<String>> = None;
    if let Some(sc_path) = sc_file {
        if let Ok(raw) = std::fs::read_to_string(&sc_path) {
            sidecar_present = true;
            match serde_json::from_str::<serde_json::Value>(&raw) {
                Ok(val) => {
                    if val.get("builtin").and_then(|v| v.as_str()) != Some("schedule") {
                        sidecar_config_issues.push("builtin must be \"schedule\"".to_string());
                    }
                    if val.get("restart_policy").and_then(|v| v.as_str()) != Some("always") {
                        sidecar_config_issues.push("restart_policy must be \"always\"".to_string());
                    }
                    if val
                        .pointer("/agent_permissions/allows_user_interactions")
                        .and_then(|v| v.as_bool())
                        != Some(false)
                    {
                        sidecar_config_issues.push(
                            "agent_permissions.allows_user_interactions should be false"
                                .to_string(),
                        );
                    }
                    let has_gc_ops_grant = val
                        .pointer("/agent_permissions/access_grants")
                        .and_then(|v| v.as_array())
                        .is_some_and(|grants| {
                            grants
                                .iter()
                                .any(|g| g.as_str() == Some("mcp(ag-memory_store/gc_ops)"))
                        });
                    if !has_gc_ops_grant {
                        sidecar_config_issues.push(
                            "agent_permissions.access_grants missing \"mcp(ag-memory_store/gc_ops)\""
                                .to_string(),
                        );
                    }
                    let args: Vec<&str> = val
                        .get("args")
                        .and_then(|v| v.as_array())
                        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                        .unwrap_or_default();
                    if let Some(first_arg) = args.first() {
                        sidecar_cron = Some((*first_arg).to_string());
                        if *first_arg != expected_sidecar_cron {
                            sidecar_config_issues.push(format!(
                                "sidecar cron ({first_arg:?}) differs from expected ({expected_sidecar_cron:?})"
                            ));
                        }
                    } else {
                        sidecar_config_issues
                            .push("args[0] missing cron schedule expression".to_string());
                    }
                    if let Some(nc_pos) = args.iter().position(|a| *a == "new-conversation") {
                        let tail = &args[nc_pos + 1..];
                        let sep_pos = tail.iter().position(|a| *a == "--");
                        let flag_slice = match sep_pos {
                            Some(pos) => {
                                match tail.get(pos + 1) {
                                    Some(prompt) if !prompt.trim().is_empty() => {
                                        if !prompt.contains("{DISPATCH_RUN_ID}") {
                                            sidecar_config_issues.push(
                                                "sidecar prompt missing required {DISPATCH_RUN_ID} placeholder"
                                                    .to_string(),
                                            );
                                        }
                                        if prompt.contains("mark_gc_complete") {
                                            sidecar_config_issues.push(
                                                "sidecar prompt contains removed mark_gc_complete parameter"
                                                    .to_string(),
                                            );
                                        }
                                    }
                                    _ => {
                                        sidecar_config_issues.push(
                                            "missing prompt after \"--\" separator in args"
                                                .to_string(),
                                        );
                                    }
                                }
                                &tail[..pos]
                            }
                            None => {
                                sidecar_config_issues.push(
                                    "missing \"--\" separator before prompt in args".to_string(),
                                );
                                tail
                            }
                        };
                        sidecar_model = extract_spawn_model(flag_slice);
                        if sidecar_model.as_deref() != Some(configured_gc_model.as_str()) {
                            sidecar_config_issues.push(format!(
                                "sidecar model ({:?}) differs from configured gc.model ({:?})",
                                sidecar_model, configured_gc_model
                            ));
                        }
                    } else {
                        sidecar_config_issues
                            .push("args missing agentapi new-conversation".to_string());
                    }
                    if let Some(tmpl_dir) = pdir.as_deref().or(source_dir) {
                        if tmpl_dir.join("templates/sidecar.json.tmpl").exists() {
                            if let Ok(expected_sc) =
                                render_sidecar_value(layout, tmpl_dir, &loaded_cfg.config)
                            {
                                if val.get("args") != expected_sc.get("args") {
                                    sidecar_config_issues.push(
                                        "sidecar args/prompt differ from current template/config"
                                            .to_string(),
                                    );
                                }
                            }
                        }
                    }

                    sidecar_ro_paths = Some(
                        val.pointer("/sandbox/read_only_paths")
                            .and_then(|v| v.as_array())
                            .map(|a| {
                                a.iter()
                                    .filter_map(|x| x.as_str().map(ToString::to_string))
                                    .collect()
                            })
                            .unwrap_or_default(),
                    );
                }
                Err(e) => {
                    sidecar_config_issues.push(format!("sidecar.json is not valid JSON: {e}"));
                }
            }
        }
    }

    let mut gc_state_orphans = 0i64;
    if let Ok(Some(rt)) =
        RuntimeStore::open_with_profile_ro(&layout.runtime_db(), OpenProfile::AdminRo)
    {
        gc_state_orphans = rt
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM gc_state g
                 WHERE g.project_id != '__global__'
                   AND NOT EXISTS (SELECT 1 FROM projects p WHERE p.project_id = g.project_id)",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);

        if let Some(ro_paths) = sidecar_ro_paths.as_deref() {
            if let Ok(mut stmt) = rt.conn().prepare("SELECT root_path FROM project_roots") {
                if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                    for rp in rows.flatten() {
                        if !Path::new(&rp).exists() {
                            continue;
                        }
                        let rp_canon = std::fs::canonicalize(&rp)
                            .map(|p| p.to_string_lossy().into_owned())
                            .unwrap_or_else(|_| rp.clone());
                        let covered = ro_paths.iter().any(|base| {
                            let base_canon = std::fs::canonicalize(base)
                                .map(|p| p.to_string_lossy().into_owned())
                                .unwrap_or_else(|_| base.clone());
                            ag_mem_types::path_matches_prefix(&rp, base)
                                || ag_mem_types::path_matches_prefix(&rp_canon, &base_canon)
                        });
                        if !covered {
                            uncovered_roots.push(rp);
                        }
                    }
                }
            }
        }

        for p in rt.list_projects()? {
            let vp = layout.vaults_dir().join(&p.vault_file);
            let (
                mut vok,
                mut parity_ok,
                sver,
                mut ep_drift_cnt,
                mut pend_mismatch,
                fk_errs,
                mut orphan_wal_pid,
                mut orphan_mem_pid,
            ) = if vp.exists() {
                if fix && ensure_incremental_auto_vacuum(&vp).unwrap_or(false) {
                    fixed_actions.push(format!("{}: auto_vacuum=INCREMENTAL", p.vault_file));
                }
                VaultStore::open_with_profile_ro(&vp, OpenProfile::AdminRo)
                    .ok()
                    .flatten()
                    .map(|v| {
                        let i_ok = v.check_integrity().unwrap_or(false);
                        let sv = read_schema_version(v.conn(), "vault_meta");
                        let p_ok = v.check_fts_parity().map(|r| r.fts_parity_ok).unwrap_or(false);
                        let ep_d = v
                            .check_wal_episodes_drift(&p.project_id)
                            .map(|d| d.len())
                            .unwrap_or(0);
                        let actual_pend = v
                            .pending_wal_stats(&p.project_id)
                            .map(|(c, _)| c)
                            .unwrap_or(p.pending_wal_count);
                        let fke: i64 = v
                            .conn()
                            .prepare("PRAGMA foreign_key_check;")
                            .ok()
                            .and_then(|mut s| {
                                s.query_map([], |_| Ok(1i64))
                                    .ok()
                                    .map(|rs| rs.count() as i64)
                            })
                            .unwrap_or(0);
                        let owp: i64 = v
                            .conn()
                            .query_row(
                                "SELECT COUNT(*) FROM wal_events WHERE project_id != ?1",
                                [&p.project_id],
                                |r| r.get(0),
                            )
                            .unwrap_or(0);
                        let omp: i64 = v
                            .conn()
                            .query_row(
                                "SELECT COUNT(*) FROM memories WHERE project_id != ?1",
                                [&p.project_id],
                                |r| r.get(0),
                            )
                            .unwrap_or(0);
                        (
                            i_ok,
                            p_ok,
                            sv,
                            ep_d,
                            actual_pend != p.pending_wal_count,
                            fke,
                            owp,
                            omp,
                        )
                    })
                    .unwrap_or((false, false, None, 0, false, 1, 0, 0))
            } else {
                (true, true, Some(expected_ver.clone()), 0, false, 0, 0, 0)
            };
            if fix && vp.exists() && vok {
                let needs_structural_fix = !parity_ok
                    || ep_drift_cnt > 0
                    || pend_mismatch
                    || orphan_wal_pid > 0
                    || orphan_mem_pid > 0;
                if let Ok(pv_rw) = VaultStore::open_with_profile_rw(&vp, OpenProfile::AdminRw) {
                    if needs_structural_fix {
                        if orphan_wal_pid > 0 || orphan_mem_pid > 0 {
                            let rehomed = pv_rw.with_write_tx("doctor_rehome_project_id", |v| {
                                let w = v
                                    .conn()
                                    .execute(
                                        "UPDATE wal_events SET project_id = ?1 WHERE project_id != ?1",
                                        [&p.project_id],
                                    )
                                    .map_err(|e| map_sqlite_err("doctor_rehome_wal", e))?;
                                let m = v
                                    .conn()
                                    .execute(
                                        "UPDATE memories SET project_id = ?1 WHERE project_id != ?1",
                                        [&p.project_id],
                                    )
                                    .map_err(|e| map_sqlite_err("doctor_rehome_mem", e))?;
                                let _ = v.conn().execute(
                                    "DELETE FROM wal_episodes WHERE project_id != ?1",
                                    [&p.project_id],
                                );
                                Ok((w, m))
                            });
                            if let Ok((w, m)) = rehomed {
                                if w > 0 {
                                    let _ =
                                        pv_rw.recompute_all_wal_episodes(&p.project_id, now_ts());
                                    orphan_wal_pid = 0;
                                    pend_mismatch = true;
                                    fixed_actions.push(format!(
                                        "{}: rehomed_orphan_wal_project_id={w}",
                                        p.vault_file
                                    ));
                                }
                                if m > 0 {
                                    orphan_mem_pid = 0;
                                    fixed_actions.push(format!(
                                        "{}: rehomed_orphan_mem_project_id={m}",
                                        p.vault_file
                                    ));
                                }
                                ep_drift_cnt = pv_rw
                                    .check_wal_episodes_drift(&p.project_id)
                                    .map(|d| d.len())
                                    .unwrap_or(0);
                            }
                        }
                        if !parity_ok && pv_rw.reindex_all().is_ok() {
                            parity_ok = pv_rw
                                .check_fts_parity()
                                .map(|r| r.fts_parity_ok)
                                .unwrap_or(false);
                            fixed_actions.push(format!("{}: reindex_all", p.vault_file));
                        }
                        if ep_drift_cnt > 0
                            && pv_rw
                                .recompute_all_wal_episodes(&p.project_id, now_ts())
                                .is_ok()
                        {
                            ep_drift_cnt = pv_rw
                                .check_wal_episodes_drift(&p.project_id)
                                .map(|d| d.len())
                                .unwrap_or(0);
                            fixed_actions.push(format!("{}: recompute_wal_episodes", p.vault_file));
                        }
                        if pend_mismatch {
                            if let (Ok((pend, old)), Ok(rt_rw)) = (
                                pv_rw.pending_wal_stats(&p.project_id),
                                RuntimeStore::open_with_profile_rw(
                                    &layout.runtime_db(),
                                    OpenProfile::AdminRw,
                                ),
                            ) {
                                if rt_rw
                                    .update_project_pending_stats(&p.project_id, pend, old, now_ts())
                                    .is_ok()
                                {
                                    pend_mismatch = false;
                                    fixed_actions.push(format!(
                                        "{}: sync_pending_wal_count={pend}",
                                        p.slug
                                    ));
                                }
                            }
                        }
                    }
                    let has_zero_end: i64 = pv_rw
                        .conn()
                        .query_row(
                            "SELECT COUNT(*) FROM memory_anchors a JOIN memories m ON m.id = a.memory_id
                             WHERE m.project_id = ?1 AND m.status = 'active'
                               AND a.anchor_kind IN ('symbol_block', 'type_signature')
                               AND a.end_line <= 0",
                            [&p.project_id],
                            |r| r.get(0),
                        )
                        .unwrap_or(0);
                    if has_zero_end > 0
                        && ag_mem_store::is_root_readable(&p.root_path)
                        && ag_mem_engine::run_tier0_sweep(
                            &pv_rw,
                            None,
                            &p.project_id,
                            &p.root_path,
                            &p.default_branch,
                            &loaded_cfg.config,
                            5000,
                        )
                        .is_ok()
                    {
                        fixed_actions.push(format!(
                            "{}: upgraded_legacy_zero_end_line_anchors",
                            p.slug
                        ));
                    }
                    let _ = pv_rw.checkpoint_wal_truncate();
                }
            }
            let ver_ok = sver.as_deref() == Some(expected_ver.as_str());
            vok = vok
                && parity_ok
                && ver_ok
                && ep_drift_cnt == 0
                && !pend_mismatch
                && fk_errs == 0
                && orphan_wal_pid == 0
                && orphan_mem_pid == 0;
            if !vok {
                ok_all = false;
            }
            vault_checks.push(serde_json::json!({
                "slug": p.slug,
                "project_id": p.project_id,
                "vault_file": p.vault_file,
                "ok": vok,
                "schema_version": sver,
                "fts_parity_ok": parity_ok,
                "foreign_key_errors": fk_errs,
                "wal_episode_drift_count": ep_drift_cnt,
                "pending_wal_count_mismatch": pend_mismatch,
                "orphan_wal_project_id_count": orphan_wal_pid,
                "orphan_memory_project_id_count": orphan_mem_pid,
            }));
        }
    }
    let sidecar_ok = uncovered_roots.is_empty();
    let sidecar_config_ok = !sidecar_present || sidecar_config_issues.is_empty();
    let runtime_health_ok = gc_state_orphans == 0 && orphan_wal_shm_files.is_empty();
    if !runtime_health_ok || !sidecar_ok || !sidecar_config_ok {
        ok_all = false;
    }
    checks.push(serde_json::json!({
        "check": "project_vaults",
        "ok": vault_checks.iter().all(|v| v["ok"].as_bool().unwrap_or(false)),
        "vaults": vault_checks,
    }));
    checks.push(serde_json::json!({
        "check": "sidecar_sandbox",
        "ok": sidecar_ok,
        "sidecar_present": sidecar_present,
        "uncovered_project_roots": uncovered_roots,
        "hint": if sidecar_ok { None } else { Some("run `ag-memory doctor --sync-sidecar`") },
    }));
    checks.push(serde_json::json!({
        "check": "sidecar_config",
        "ok": sidecar_config_ok,
        "sidecar_present": sidecar_present,
        "configured_model": configured_gc_model,
        "sidecar_model": sidecar_model,
        "configured_cron": loaded_cfg.config.gc.cron,
        "expected_sidecar_cron": expected_sidecar_cron,
        "sidecar_cron": sidecar_cron,
        "issues": sidecar_config_issues,
        "hint": if sidecar_config_ok { None } else { Some("run `ag-memory doctor --sync-sidecar`") },
    }));
    checks.push(serde_json::json!({
        "check": "v10_runtime_health",
        "ok": runtime_health_ok,
        "gc_state_orphan_count": gc_state_orphans,
        "orphan_wal_shm_files": orphan_wal_shm_files,
        "hint": if runtime_health_ok { None } else { Some("run `ag-memory doctor --fix`") },
    }));

    // 4b. Operational health checks: WAL bloat, verification loop, Zone-3 blind edit rate,
    //     active path_missing, legacy zero-end-line symbol anchors, terminal pending_cmds,
    //     non-auto-* backup directories, and unregistered telemetry slugs.
    {
        let now = now_ts();
        let mut bloated_wal_files: Vec<serde_json::Value> = Vec::new();
        for dir in [&layout.root, &layout.vaults_dir()] {
            if let Ok(rd) = std::fs::read_dir(dir) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if let Some(base) = name.strip_suffix("-wal") {
                        let wal_sz = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                        let main_sz = std::fs::metadata(dir.join(base))
                            .map(|m| m.len())
                            .unwrap_or(0);
                        let is_bloated = wal_sz > 2 * 1024 * 1024
                            || (wal_sz > 512 * 1024 && main_sz > 0 && wal_sz * 2 > main_sz * 3);
                        if is_bloated {
                            bloated_wal_files.push(serde_json::json!({
                                "file": name,
                                "wal_bytes": wal_sz,
                                "db_bytes": main_sz,
                            }));
                        }
                    }
                }
            }
        }

        let mut active_path_missing_count = 0i64;
        let mut legacy_zero_end_line_anchors = 0i64;
        let mut terminal_pending_cmds = 0i64;
        let mut registered_slugs: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        registered_slugs.insert(ag_mem_types::GLOBAL_SLUG.to_string());
        if let Ok(Some(rt_ro)) =
            RuntimeStore::open_with_profile_ro(&layout.runtime_db(), OpenProfile::AdminRo)
        {
            terminal_pending_cmds = rt_ro
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM pending_cmds WHERE status IN ('acked', 'expired')",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            for p in rt_ro.list_projects().unwrap_or_default() {
                registered_slugs.insert(p.slug.clone());
                let vp = layout.vaults_dir().join(&p.vault_file);
                if let Ok(Some(v)) = VaultStore::open_with_profile_ro(&vp, OpenProfile::AdminRo) {
                    let pm: i64 = v
                        .conn()
                        .query_row(
                            "SELECT COUNT(*) FROM memories m JOIN memory_state s ON s.memory_id = m.id
                             WHERE m.project_id = ?1 AND m.status = 'active' AND s.drift_status = 'path_missing'",
                            [&p.project_id],
                            |r| r.get(0),
                        )
                        .unwrap_or(0);
                    active_path_missing_count += pm;
                    let z0: i64 = v
                        .conn()
                        .query_row(
                            "SELECT COUNT(*) FROM memory_anchors a JOIN memories m ON m.id = a.memory_id
                             WHERE m.project_id = ?1 AND m.status = 'active'
                               AND a.anchor_kind IN ('symbol_block', 'type_signature')
                               AND a.end_line <= 0",
                            [&p.project_id],
                            |r| r.get(0),
                        )
                        .unwrap_or(0);
                    legacy_zero_end_line_anchors += z0;
                }
            }
        }

        let mut verification_rejected_24h = 0i64;
        let mut blind_edits_7d = 0i64;
        let mut prefetched_edits_7d = 0i64;
        let mut unregistered_telemetry_slugs: Vec<String> = Vec::new();
        if let Ok(Some(tel)) = ag_mem_store::TelemetryStore::open_ro(&layout.telemetry_db()) {
            verification_rejected_24h = tel
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM tool_metrics WHERE metric_type = 'verification_evidence_rejected' AND ts >= ?1",
                    [now - 86_400],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            blind_edits_7d = tel
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM tool_metrics WHERE metric_type = 'zone3_blind_edit' AND ts >= ?1",
                    [now - 7 * 86_400],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            prefetched_edits_7d = tel
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM tool_metrics WHERE metric_type = 'zone3_prefetched_edit' AND ts >= ?1",
                    [now - 7 * 86_400],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if let Ok(mut stmt) = tel.conn().prepare(
                "SELECT DISTINCT slug FROM tool_metrics WHERE slug != '' AND ts >= ?1 LIMIT 50",
            ) {
                if let Ok(rows) = stmt.query_map([now - 7 * 86_400], |r| r.get::<_, String>(0)) {
                    for s in rows.flatten() {
                        if !registered_slugs.contains(&s) {
                            unregistered_telemetry_slugs.push(s);
                        }
                    }
                }
            }
        }

        let mut non_auto_backups: Vec<String> = Vec::new();
        if let Ok(rd) = std::fs::read_dir(layout.backups_dir()) {
            for ent in rd.flatten() {
                if let Some(name) = ent.file_name().to_str() {
                    if !name.starts_with("auto-") && !name.starts_with('.') {
                        non_auto_backups.push(name.to_string());
                    }
                }
            }
        }
        non_auto_backups.sort();

        let z3_total = blind_edits_7d + prefetched_edits_7d;
        let z3_blind_rate = if z3_total > 0 {
            ((blind_edits_7d as f64 / z3_total as f64) * 10_000.0).round() / 10_000.0
        } else {
            0.0
        };

        let mut op_warnings: Vec<String> = Vec::new();
        if !bloated_wal_files.is_empty() {
            op_warnings.push(format!(
                "{} bloated -wal file(s) detected; run `ag-memory doctor --fix` to checkpoint",
                bloated_wal_files.len()
            ));
        }
        if verification_rejected_24h >= 3 {
            op_warnings.push(format!(
                "high Dreaming verification rejection count in last 24h ({verification_rejected_24h})"
            ));
        }
        if z3_total >= 5 && z3_blind_rate > 0.75 {
            op_warnings.push(format!(
                "high Zone-3 blind edit rate over 7d ({:.1}%, {blind_edits_7d}/{z3_total})",
                z3_blind_rate * 100.0
            ));
        }
        if active_path_missing_count > 0 {
            op_warnings.push(format!(
                "{active_path_missing_count} active path_missing memor(ies) across project vaults"
            ));
        }
        if legacy_zero_end_line_anchors > 0 {
            op_warnings.push(format!(
                "{legacy_zero_end_line_anchors} legacy symbol anchor(s) with end_line=0; run tier0_sweep to upgrade"
            ));
        }
        if terminal_pending_cmds > 200 {
            op_warnings.push(format!(
                "{terminal_pending_cmds} terminal pending_cmds rows accumulated; run `ag-memory doctor --fix`"
            ));
        }
        if !non_auto_backups.is_empty() {
            op_warnings.push(format!(
                "{} non-auto backup dir(s) in backups/ are never auto-evicted: {}",
                non_auto_backups.len(),
                non_auto_backups.join(", ")
            ));
        }
        if !unregistered_telemetry_slugs.is_empty() {
            op_warnings.push(format!(
                "unregistered slugs in telemetry.db (7d): {}",
                unregistered_telemetry_slugs.join(", ")
            ));
        }

        checks.push(serde_json::json!({
            "check": "operational_health",
            "ok": bloated_wal_files.is_empty() && legacy_zero_end_line_anchors == 0,
            "bloated_wal_files": bloated_wal_files,
            "verification_evidence_rejected_24h": verification_rejected_24h,
            "zone3_blind_edits_7d": blind_edits_7d,
            "zone3_prefetched_edits_7d": prefetched_edits_7d,
            "zone3_blind_edit_rate_7d": z3_blind_rate,
            "active_path_missing_count": active_path_missing_count,
            "legacy_zero_end_line_anchors": legacy_zero_end_line_anchors,
            "terminal_pending_cmds": terminal_pending_cmds,
            "non_auto_backups": non_auto_backups,
            "unregistered_telemetry_slugs": unregistered_telemetry_slugs,
            "warnings": op_warnings,
        }));
    }

    // 5. Bidirectional MANIFEST.sha256 + mcp_config.json check
    if let Some(pd) = pdir {
        let manifest_path = pd.join("MANIFEST.sha256");
        if manifest_path.exists() {
            let (m_ok, mismatches) = verify_manifest(&pd, &manifest_path)?;
            if !m_ok {
                ok_all = false;
            }
            checks.push(serde_json::json!({
                "check": "plugin_manifest",
                "ok": m_ok,
                "plugin_dir": pd.display().to_string(),
                "mismatches": mismatches,
            }));
        } else {
            checks.push(serde_json::json!({
                "check": "plugin_manifest",
                "ok": false,
                "plugin_dir": pd.display().to_string(),
                "error": "MANIFEST.sha256 missing",
            }));
            ok_all = false;
        }
        let mcp_check = verify_mcp_config(&pd, source_dir)?;
        if !mcp_check["ok"].as_bool().unwrap_or(false) {
            ok_all = false;
        }
        checks.push(mcp_check);

        // Dual-dimension plugin binary skew check (catches brew/npm upgrades & half-applied installs)
        let skew_check = check_plugin_binary_skew(&pd);
        if !skew_check["ok"].as_bool().unwrap_or(false) {
            ok_all = false;
        }
        checks.push(skew_check);
    }

    // 6. Optional cross-project attribution check (fix ONLY rehomes split WAL; never auto-transfers memories)
    if check_attribution {
        let policy = WorkspacePolicy::Unrestricted;
        let mut rehome_report: Option<serde_json::Value> = None;
        let (remaining_plans, mem_candidates) = if fix && layout.runtime_db().exists() {
            let rt_rw =
                RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::AdminRw)?;
            let pre_plans = detect_split_wal_plans(layout, &rt_rw, &policy, None, None)?;
            if !pre_plans.is_empty() {
                let rep = reconcile_split_wal_sessions(
                    layout,
                    &rt_rw,
                    &policy,
                    &loaded_cfg.config,
                    now_ts(),
                    false,
                    false,
                    None,
                    None,
                    None,
                )?;
                if rep.events_inserted > 0 || rep.events_pruned > 0 {
                    fixed_actions.push(format!(
                        "wal_rehome: plans={} inserted={} pruned={} pending_cmds={}",
                        rep.plans_count,
                        rep.events_inserted,
                        rep.events_pruned,
                        rep.pending_cmds_rehomed
                    ));
                }
                rehome_report = Some(serde_json::to_value(rep)?);
            }
            let post_plans = detect_split_wal_plans(layout, &rt_rw, &policy, None, None)?;
            let cands = scan_cross_project_memory_candidates(layout, &rt_rw, &policy, None);
            (post_plans, cands)
        } else if let Ok(Some(rt_ro)) =
            RuntimeStore::open_with_profile_ro(&layout.runtime_db(), OpenProfile::AdminRo)
        {
            let plans = detect_split_wal_plans(layout, &rt_ro, &policy, None, None)?;
            let cands = scan_cross_project_memory_candidates(layout, &rt_ro, &policy, None);
            (plans, cands)
        } else {
            (Vec::new(), Vec::new())
        };
        let suggested_commands: Vec<String> = mem_candidates
            .iter()
            .map(|c| {
                format!(
                    "ag-memory memory transfer {} --from {} --to {}",
                    c.memory_id, c.from_project_id, c.to_project_id
                )
            })
            .collect();
        let attr_ok = remaining_plans.is_empty() && mem_candidates.is_empty();
        if !attr_ok {
            ok_all = false;
        }
        checks.push(serde_json::json!({
            "check": "attribution",
            "ok": attr_ok,
            "split_wal_count": remaining_plans.len(),
            "split_wal_plans": remaining_plans,
            "cross_project_memory_candidates": mem_candidates,
            "suggested_commands": suggested_commands,
            "rehome_report": rehome_report,
        }));
    }

    // 7. Optional offline gitleaks audit across ALL statuses (INCLUDING cold_archived!)
    if run_gitleaks {
        let gl_status = run_offline_gitleaks_audit(layout)?;
        if !gl_status["ok"].as_bool().unwrap_or(false) {
            ok_all = false;
        }
        checks.push(gl_status);
    }

    Ok(serde_json::json!({
        "ok": ok_all,
        "version": env!("CARGO_PKG_VERSION"),
        "schema_version": SCHEMA_VERSION,
        "fixed": fixed_actions,
        "checks": checks,
    }))
}

fn dump_vault_for_gitleaks(
    vp: &Path,
    dump_dir: &Path,
    line_maps: &mut HashMap<String, Vec<String>>,
) {
    let Some(fname) = vp.file_name().and_then(|s| s.to_str()) else {
        return;
    };
    let Ok(Some(v)) = VaultStore::open_with_profile_ro(vp, OpenProfile::AdminRo) else {
        return;
    };
    let mut out = String::new();
    let mut line_ids: Vec<String> = Vec::new();
    if let Ok(mut stmt) = v.conn().prepare(
        "SELECT id, title, summary, why_context, body, search_aliases FROM memories ORDER BY doc_id ASC",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
            ))
        }) {
            for (id, title, summary, why, body, aliases) in rows.flatten() {
                let entry = format!("{id} | {title} | {summary} | {why} | {body} | {aliases}");
                for _ in entry.split('\n') {
                    line_ids.push(id.clone());
                }
                out.push_str(&entry);
                out.push('\n');
            }
        }
    }
    if let Ok(mut stmt) = v.conn().prepare("SELECT id, payload_json FROM wal_events") {
        if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))) {
            for (wid, payload) in rows.flatten() {
                let rec_id = format!("WAL-{wid}");
                let entry = format!("{rec_id} | {payload}");
                for _ in entry.split('\n') {
                    line_ids.push(rec_id.clone());
                }
                out.push_str(&entry);
                out.push('\n');
            }
        }
    }
    if !out.is_empty() {
        let basename = format!("{fname}.txt");
        if std::fs::write(dump_dir.join(&basename), out).is_ok() {
            line_maps.insert(basename, line_ids);
        }
    }
}

const GITLEAKS_ALLOWLIST_TOML: &str = r#"[extend]
useDefault = true

[[allowlists]]
description = "Exempt ag-memory ephemeral CAS reconcile tokens"
regexTarget = "secret"
regexes = [
  '''^RT-[0-9a-f]{12}$''',
]
"#;

fn truncate_diag_err(raw: &str, max_chars: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let mut s: String = trimmed.chars().take(max_chars).collect();
        s.push_str("...");
        s
    }
}

fn run_offline_gitleaks_audit(layout: &DataLayout) -> AppResult<serde_json::Value> {
    let bin_ok = std::process::Command::new("gitleaks")
        .arg("version")
        .stdin(std::process::Stdio::null())
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !bin_ok {
        return Ok(serde_json::json!({
            "check": "offline_gitleaks",
            "ok": true,
            "skipped": true,
            "reason": "gitleaks binary not found in PATH",
        }));
    }

    let tmp_dir = tempfile::tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp_dir.path(), std::fs::Permissions::from_mode(0o700))?;
    }
    let dump_dir = tmp_dir.path().join("dump");
    std::fs::create_dir_all(&dump_dir)?;
    let config_path = tmp_dir.path().join("gitleaks.toml");
    let report_path = tmp_dir.path().join("report.json");
    std::fs::write(&config_path, GITLEAKS_ALLOWLIST_TOML)?;

    let mut line_maps: HashMap<String, Vec<String>> = HashMap::new();
    dump_vault_for_gitleaks(&layout.global_vault_db(), &dump_dir, &mut line_maps);
    if let Ok(Some(rt)) =
        RuntimeStore::open_with_profile_ro(&layout.runtime_db(), OpenProfile::AdminRo)
    {
        for p in rt.list_projects()? {
            dump_vault_for_gitleaks(
                &layout.vaults_dir().join(&p.vault_file),
                &dump_dir,
                &mut line_maps,
            );
        }
    }

    let out = std::process::Command::new("gitleaks")
        .args(["detect", "--no-git", "--redact", "--config"])
        .arg(&config_path)
        .arg("--source")
        .arg(&dump_dir)
        .args(["--report-format", "json", "--report-path"])
        .arg(&report_path)
        .stdin(std::process::Stdio::null())
        .output()?;

    let exit_code = out.status.code().unwrap_or(-1);
    match exit_code {
        0 => Ok(serde_json::json!({
            "check": "offline_gitleaks",
            "ok": true,
            "exit_code": 0,
            "findings_count": 0,
            "findings": [],
        })),
        1 => {
            let report_raw = match std::fs::read_to_string(&report_path) {
                Ok(raw) => raw,
                Err(e) => {
                    return Ok(serde_json::json!({
                        "check": "offline_gitleaks",
                        "ok": false,
                        "exit_code": 1,
                        "error": truncate_diag_err(&format!("failed to read gitleaks report: {e}"), 300),
                    }));
                }
            };
            let parsed: Vec<serde_json::Value> = match serde_json::from_str(&report_raw) {
                Ok(v) => v,
                Err(e) => {
                    return Ok(serde_json::json!({
                        "check": "offline_gitleaks",
                        "ok": false,
                        "exit_code": 1,
                        "error": truncate_diag_err(&format!("failed to parse gitleaks report: {e}"), 300),
                    }));
                }
            };
            let total = parsed.len();
            let findings: Vec<serde_json::Value> = parsed
                .iter()
                .take(20)
                .map(|item| {
                    let file_basename = item
                        .get("File")
                        .and_then(|v| v.as_str())
                        .and_then(|s| Path::new(s).file_name())
                        .and_then(|n| n.to_str())
                        .unwrap_or("");
                    let vault = file_basename
                        .strip_suffix(".txt")
                        .unwrap_or(file_basename);
                    let line = item
                        .get("StartLine")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0) as usize;
                    let record_id = line_maps
                        .get(file_basename)
                        .and_then(|ids| line.checked_sub(1).and_then(|i| ids.get(i)))
                        .map(String::as_str)
                        .unwrap_or("unknown");
                    let rule_id = item
                        .get("RuleID")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown");
                    serde_json::json!({
                        "vault": vault,
                        "record_id": record_id,
                        "rule_id": rule_id,
                        "line": line,
                    })
                })
                .collect();
            Ok(serde_json::json!({
                "check": "offline_gitleaks",
                "ok": false,
                "exit_code": 1,
                "findings_count": total,
                "findings": findings,
            }))
        }
        _ => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            Ok(serde_json::json!({
                "check": "offline_gitleaks",
                "ok": false,
                "exit_code": exit_code,
                "error": truncate_diag_err(&stderr, 300),
            }))
        }
    }
}
