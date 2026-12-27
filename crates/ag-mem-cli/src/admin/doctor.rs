use super::verify_manifest;
use ag_mem_store::{
    assert_not_symlink, ensure_data_layout, map_sqlite_err, migrate_with_pre_backup_v7_to_v8,
    OpenProfile, RuntimeStore, VaultStore,
};
use ag_mem_text::SynonymsStore;
use ag_mem_types::{now_ts, AppResult, DataLayout, MemoryStatus, CONFIG_VERSION, SCHEMA_VERSION};
use rusqlite::{Connection, OpenFlags};
use std::path::Path;
use std::time::Duration;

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
    // Antigravity host automatically recreates empty `plugin_data/<plugin>` dirs on restart.
    // Ignore empty directories or directories containing only `.DS_Store`.
    let has_data = std::fs::read_dir(&orphan)
        .ok()
        .map(|rd| {
            rd.flatten().any(|e| {
                let name = e.file_name().to_string_lossy().to_string();
                if name == ".DS_Store" {
                    return false;
                }
                true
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

/// Verify `ag-memory` installation, Schema v8 integrity, FTS parity, `wal_episodes` consistency,
/// `config.toml`, `synonyms.toml`, bidirectional `MANIFEST.sha256`, semantic `mcp_config.json`,
/// orphan `plugin_data` warning (ignoring empty host dirs), and optional offline `gitleaks` audit.
pub fn cmd_doctor(
    layout: &DataLayout,
    fix: bool,
    run_gitleaks: bool,
    plugin_dir: Option<&Path>,
    source_dir: Option<&Path>,
) -> AppResult<serde_json::Value> {
    let mut fixed_actions: Vec<String> = Vec::new();
    let expected_ver = SCHEMA_VERSION.to_string();

    if fix {
        ensure_data_layout(layout)?;
        if let Ok(mig) = migrate_with_pre_backup_v7_to_v8(layout) {
            if !mig.migrated_dbs.is_empty() {
                fixed_actions.push(format!(
                    "migrated v7 -> v8: {} (backup: {})",
                    mig.migrated_dbs.join(", "),
                    mig.backup_dir.as_deref().unwrap_or("none")
                ));
            }
            if mig.config_compacted {
                fixed_actions.push(format!(
                    "compacted config.toml v1 -> v2 (pruned {} default keys)",
                    mig.config_pruned_defaults.len()
                ));
            }
        }
        for (name, p) in [
            ("runtime.db", layout.runtime_db()),
            ("telemetry.db", layout.telemetry_db()),
            ("__global__.db", layout.global_vault_db()),
        ] {
            if ensure_incremental_auto_vacuum(&p).unwrap_or(false) {
                fixed_actions.push(format!("{name}: auto_vacuum=INCREMENTAL"));
            }
        }
    }

    let mut checks: Vec<serde_json::Value> = Vec::new();
    let mut ok_all = true;

    // 1. config.toml (Config v2 sparse check)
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
        "legacy_v1_warning": if loaded_cfg.config_version < CONFIG_VERSION {
            Some("config.toml is v1; run `ag-memory doctor --fix` or `ag-memory install` to compact to sparse v2")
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

    // 3. Storage planes (Schema v8 + FTS parity)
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
        ag_mem_store::TelemetryStore::open_ro(&layout.telemetry_db()).ok().flatten().map(|t| {
            let sv = read_schema_version(t.conn(), "telemetry_meta");
            let ic = t.conn().query_row("PRAGMA integrity_check;", [], |r| r.get::<_, String>(0)).ok();
            (ic.as_deref() == Some("ok") && sv.as_deref() == Some(expected_ver.as_str()), sv)
        }).unwrap_or((false, None))
    } else {
        (true, None)
    };
    let gv_ver_ok = gv_ver.as_deref() == Some(expected_ver.as_str());
    if !rt_ok || !rt_ver_ok || !gv_ok || !gv_ver_ok || !tel_ok {
        ok_all = false;
    }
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
    }));

    // 4. Project vaults + v8 health invariants (gc_state FK orphans, pending_surfaced backlog, learned_vocab, sidecar ro_paths)
    let mut vault_checks = Vec::new();
    let mut gc_state_orphans = 0i64;
    let mut pending_surfaced_backlog = 0usize;
    let mut uncovered_roots: Vec<String> = Vec::new();
    if let Ok(Some(rt)) =
        RuntimeStore::open_with_profile_ro(&layout.runtime_db(), OpenProfile::AdminRo)
    {
        gc_state_orphans = rt
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM gc_state g
                 WHERE NOT EXISTS (SELECT 1 FROM projects p WHERE p.project_id = g.project_id)",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        pending_surfaced_backlog = rt.count_pending_surfaced_total().unwrap_or(0);

        if let Some(home) = dirs::home_dir() {
            let sc_file = home.join(".gemini/config/sidecars/ag-memory-gc/sidecar.json");
            if let Ok(raw) = std::fs::read_to_string(&sc_file) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                    let ro_paths: Vec<String> = val
                        .pointer("/sandbox/read_only_paths")
                        .and_then(|v| v.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(ToString::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    if let Ok(mut stmt) = rt.conn().prepare("SELECT root_path FROM project_roots") {
                        if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                            for rp in rows.flatten() {
                                if !Path::new(&rp).exists() {
                                    continue;
                                }
                                let covered = ro_paths.iter().any(|base| {
                                    ag_mem_types::path_matches_prefix(&rp, base)
                                });
                                if !covered {
                                    uncovered_roots.push(rp);
                                }
                            }
                        }
                    }
                }
            }
        }

        for p in rt.list_projects()? {
            let vp = layout.vaults_dir().join(&p.vault_file);
            let (mut vok, mut parity_ok, sver, mut ep_drift_cnt, mut pend_mismatch, vocab_cnt) =
                if vp.exists() {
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
                            let vc: i64 = v
                                .conn()
                                .query_row(
                                    "SELECT COUNT(*) FROM vault_learned_vocab WHERE status = 'active'",
                                    [],
                                    |r| r.get(0),
                                )
                                .unwrap_or(0);
                            (i_ok, p_ok, sv, ep_d, actual_pend != p.pending_wal_count, vc)
                        })
                        .unwrap_or((false, false, None, 0, false, 0))
                } else {
                    (true, true, Some(expected_ver.clone()), 0, false, 0)
                };
            if fix && vp.exists() && vok && (!parity_ok || ep_drift_cnt > 0 || pend_mismatch) {
                if let Ok(pv_rw) = VaultStore::open_with_profile_rw(&vp, OpenProfile::AdminRw) {
                    if !parity_ok && pv_rw.reindex_all().is_ok() {
                        parity_ok = pv_rw
                            .check_fts_parity()
                            .map(|r| r.fts_parity_ok)
                            .unwrap_or(false);
                        fixed_actions.push(format!("{}: reindex_all", p.vault_file));
                    }
                    if ep_drift_cnt > 0 && pv_rw.recompute_all_wal_episodes(&p.project_id, now_ts()).is_ok() {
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
            }
            let ver_ok = sver.as_deref() == Some(expected_ver.as_str());
            vok = vok && parity_ok && ver_ok && ep_drift_cnt == 0 && !pend_mismatch;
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
                "wal_episode_drift_count": ep_drift_cnt,
                "pending_wal_count_mismatch": pend_mismatch,
                "active_learned_vocab_count": vocab_cnt,
            }));
        }
    }
    if gc_state_orphans > 0 {
        ok_all = false;
    }
    checks.push(serde_json::json!({
        "check": "project_vaults",
        "ok": vault_checks.iter().all(|v| v["ok"].as_bool().unwrap_or(false)),
        "vaults": vault_checks,
    }));
    checks.push(serde_json::json!({
        "check": "v8_runtime_health",
        "ok": gc_state_orphans == 0,
        "gc_state_orphan_count": gc_state_orphans,
        "pending_surfaced_backlog": pending_surfaced_backlog,
        "sidecar_uncovered_project_roots": uncovered_roots,
    }));

    // 5. Bidirectional MANIFEST.sha256 + semantic mcp_config.json check
    let default_pdir = dirs::home_dir().map(|h| h.join(".gemini/config/plugins/ag-memory"));
    let pdir = plugin_dir
        .map(Path::to_path_buf)
        .or(default_pdir.filter(|p| p.exists()));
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
    }

    // 6. Optional offline gitleaks audit across ALL statuses, text fields, and wal_events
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

fn dump_vault_for_gitleaks(vp: &Path, out: &mut String) {
    let Ok(Some(v)) = VaultStore::open_with_profile_ro(vp, OpenProfile::AdminRo) else {
        return;
    };
    for st in [
        MemoryStatus::Active,
        MemoryStatus::Conflict,
        MemoryStatus::Archived,
        MemoryStatus::Superseded,
    ] {
        if let Ok(rows) = v.list_memories_by_status(None, st, 50_000) {
            for m in rows {
                out.push_str(&format!(
                    "{} | {} | {} | {} | {} | {}\n",
                    m.memory.id,
                    m.memory.title,
                    m.memory.summary,
                    m.memory.why_context,
                    m.memory.body,
                    m.memory.search_aliases,
                ));
            }
        }
    }
    if let Ok(mut stmt) = v.conn().prepare("SELECT id, payload_json FROM wal_events") {
        if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))) {
            for row in rows.flatten() {
                out.push_str(&format!("WAL-{} | {}\n", row.0, row.1));
            }
        }
    };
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
    let dump_path = tmp_dir.path().join("memories_dump.txt");
    let mut text = String::new();
    dump_vault_for_gitleaks(&layout.global_vault_db(), &mut text);
    if let Ok(Some(rt)) =
        RuntimeStore::open_with_profile_ro(&layout.runtime_db(), OpenProfile::AdminRo)
    {
        for p in rt.list_projects()? {
            dump_vault_for_gitleaks(&layout.vaults_dir().join(&p.vault_file), &mut text);
        }
    }
    std::fs::write(&dump_path, text)?;

    let out = std::process::Command::new("gitleaks")
        .args(["detect", "--no-git", "--redact", "--source"])
        .arg(tmp_dir.path())
        .stdin(std::process::Stdio::null())
        .output()?;

    Ok(serde_json::json!({
        "check": "offline_gitleaks",
        "ok": out.status.success(),
        "exit_code": out.status.code().unwrap_or(-1),
    }))
}
