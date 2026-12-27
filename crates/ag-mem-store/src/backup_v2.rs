use crate::fs_sec::{
    assert_not_symlink, enforce_file_mode_0600, ensure_dir_secure, move_to_trash,
    write_file_atomic_secure,
};
use crate::schema::migrate_all_v7_to_v8;
use ag_mem_types::{
    now_ts, AppError, AppResult, DataLayout, ErrorCode, CONFIG_VERSION, SCHEMA_VERSION,
};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupV2Report {
    pub backup_version: u32,
    pub schema_version: u32,
    pub backup_dir: String,
    pub created_at: i64,
    pub include_telemetry: bool,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationV8Report {
    pub backup_dir: Option<String>,
    pub migrated_dbs: Vec<String>,
    pub config_compacted: bool,
    pub config_pruned_defaults: Vec<String>,
}

fn backup_sqlite_ro_any_version(src: &Path, dst: &Path, label: &str) -> AppResult<()> {
    assert_not_symlink(src)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(src, flags).map_err(|e| {
        AppError::coded(
            ErrorCode::StorageIo,
            format!("{label} open read-only for backup failed: {e}"),
        )
    })?;
    let _ = conn.busy_timeout(Duration::from_millis(2000));
    let _ = conn.execute_batch("PRAGMA query_only = ON;");
    conn.backup("main", dst, None).map_err(|e| {
        AppError::coded(
            ErrorCode::StorageIo,
            format!("{label} online backup failed: {e}"),
        )
    })?;
    enforce_file_mode_0600(dst);
    Ok(())
}

/// Canonical online SQLite Backup v2 engine (72h `auto-*` default excludes `telemetry.db`).
pub fn create_backup_v2(layout: &DataLayout, target_dir: &Path) -> AppResult<BackupV2Report> {
    create_backup_v2_with_opts(layout, target_dir, false)
}

/// Online SQLite Backup v2 with optional `telemetry.db` inclusion (mandatory for `pre-v8-*` migrations).
pub fn create_backup_v2_with_opts(
    layout: &DataLayout,
    target_dir: &Path,
    include_telemetry: bool,
) -> AppResult<BackupV2Report> {
    let now = now_ts();
    let res = (|| -> AppResult<BackupV2Report> {
        ensure_dir_secure(target_dir, 0o700)?;
        let vaults_out = target_dir.join("vaults");
        ensure_dir_secure(&vaults_out, 0o700)?;

        let mut files = Vec::new();
        let g_path = layout.global_vault_db();
        if g_path.exists() {
            backup_sqlite_ro_any_version(
                &g_path,
                &vaults_out.join("__global__.db"),
                "vaults/__global__.db",
            )?;
            files.push("vaults/__global__.db".to_string());
        }

        let mut observed_schema_ver: u32 = SCHEMA_VERSION;
        let rt_path = layout.runtime_db();
        if rt_path.exists() {
            assert_not_symlink(&rt_path)?;
            let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
            let rt_conn = Connection::open_with_flags(&rt_path, flags).map_err(|e| {
                AppError::coded(
                    ErrorCode::StorageIo,
                    format!("runtime.db open read-only for backup failed: {e}"),
                )
            })?;
            let _ = rt_conn.busy_timeout(Duration::from_millis(2000));
            let _ = rt_conn.execute_batch("PRAGMA query_only = ON;");
            if let Ok(sv) = rt_conn.query_row(
                "SELECT value FROM runtime_meta WHERE key = 'schema_version'",
                [],
                |r| r.get::<_, String>(0),
            ) {
                if let Ok(parsed) = sv.parse::<u32>() {
                    observed_schema_ver = parsed;
                }
            }

            let mut vault_files = Vec::new();
            if let Ok(mut stmt) = rt_conn.prepare("SELECT vault_file FROM projects") {
                if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                    for vf in rows.flatten() {
                        if !vf.is_empty() && !vault_files.contains(&vf) {
                            vault_files.push(vf);
                        }
                    }
                }
            }
            for vf in vault_files {
                let vp = layout.vaults_dir().join(&vf);
                if vp.exists() {
                    backup_sqlite_ro_any_version(
                        &vp,
                        &vaults_out.join(&vf),
                        &format!("vaults/{vf}"),
                    )?;
                    files.push(format!("vaults/{vf}"));
                }
            }

            let rt_dest = target_dir.join("runtime.db");
            rt_conn.backup("main", &rt_dest, None).map_err(|e| {
                AppError::coded(
                    ErrorCode::StorageIo,
                    format!("runtime.db online backup failed: {e}"),
                )
            })?;
            enforce_file_mode_0600(&rt_dest);
            files.push("runtime.db".to_string());
        }

        if include_telemetry && layout.telemetry_db().exists() {
            backup_sqlite_ro_any_version(
                &layout.telemetry_db(),
                &target_dir.join("telemetry.db"),
                "telemetry.db",
            )?;
            files.push("telemetry.db".to_string());
        }

        for (name, src) in [
            ("config.toml", layout.config_path()),
            ("synonyms.toml", layout.synonyms_path()),
        ] {
            if src.exists() {
                let bytes = std::fs::read(&src)?;
                write_file_atomic_secure(&target_dir.join(name), &bytes, 0o600)?;
                files.push(name.to_string());
            }
        }

        let meta = serde_json::json!({
            "backup_version": 2,
            "schema_version": observed_schema_ver,
            "created_at": now,
            "include_telemetry": include_telemetry,
            "files": files,
        });
        write_file_atomic_secure(
            &target_dir.join("backup_meta.json"),
            &serde_json::to_vec_pretty(&meta)?,
            0o600,
        )?;

        Ok(BackupV2Report {
            backup_version: 2,
            schema_version: observed_schema_ver,
            backup_dir: target_dir.display().to_string(),
            created_at: now,
            include_telemetry,
            files,
        })
    })();

    if res.is_err() && target_dir.exists() {
        let _ = move_to_trash(target_dir);
    }
    res
}

fn read_schema_version_ro(path: &Path, meta_table: &str) -> Option<u32> {
    if !path.exists() {
        return None;
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags).ok()?;
    let sql = format!("SELECT value FROM {meta_table} WHERE key = 'schema_version'");
    conn.query_row(&sql, [], |r| r.get::<_, String>(0))
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
}

/// Shared `install` and `doctor --fix` migration entrypoint:
/// 1. Detects if any DB is `< SCHEMA_VERSION` or `config.toml` is legacy v1.
/// 2. Always takes a full `backups/pre-v8-<ts>/` online backup (including `telemetry.db`) FIRST.
/// 3. Aborts cleanly without touching live data if the backup fails.
/// 4. Migrates all DBs `v7 -> v8` and compacts `config.toml` `v1 -> v2` sparsely.
pub fn migrate_with_pre_backup_v7_to_v8(layout: &DataLayout) -> AppResult<MigrationV8Report> {
    let mut needs_db_mig = false;
    for (p, tbl) in [
        (layout.runtime_db(), "runtime_meta"),
        (layout.global_vault_db(), "vault_meta"),
        (layout.telemetry_db(), "telemetry_meta"),
    ] {
        if let Some(v) = read_schema_version_ro(&p, tbl) {
            if v < SCHEMA_VERSION {
                needs_db_mig = true;
            }
        }
    }
    if !needs_db_mig && layout.vaults_dir().exists() {
        if let Ok(rd) = std::fs::read_dir(layout.vaults_dir()) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.extension().and_then(|s| s.to_str()) == Some("db") {
                    if let Some(v) = read_schema_version_ro(&p, "vault_meta") {
                        if v < SCHEMA_VERSION {
                            needs_db_mig = true;
                            break;
                        }
                    }
                }
            }
        }
    }

    let config_raw = if layout.config_path().exists() {
        Some(std::fs::read_to_string(layout.config_path())?)
    } else {
        None
    };
    let needs_cfg_mig = config_raw
        .as_deref()
        .and_then(|s| toml::from_str::<toml::Table>(s).ok())
        .and_then(|t| t.get("config_version").and_then(|v| v.as_integer()))
        .is_some_and(|v| (v as u32) < CONFIG_VERSION);

    if !needs_db_mig && !needs_cfg_mig {
        return Ok(MigrationV8Report {
            backup_dir: None,
            migrated_dbs: Vec::new(),
            config_compacted: false,
            config_pruned_defaults: Vec::new(),
        });
    }

    let backup_dir_path = layout.backups_dir().join(format!("pre-v8-{}", now_ts()));
    let backup = create_backup_v2_with_opts(layout, &backup_dir_path, true)?;

    let migrated_dbs = if needs_db_mig {
        migrate_all_v7_to_v8(layout)?
    } else {
        Vec::new()
    };

    let mut config_compacted = false;
    let mut config_pruned_defaults = Vec::new();
    if needs_cfg_mig {
        if let Some(raw) = config_raw {
            let (compact, pruned) = DataLayout::compact_v1_to_v2_toml(&raw)?;
            write_file_atomic_secure(&layout.config_path(), compact.as_bytes(), 0o600)?;
            config_compacted = true;
            config_pruned_defaults = pruned;
        }
    }

    Ok(MigrationV8Report {
        backup_dir: Some(backup.backup_dir),
        migrated_dbs,
        config_compacted,
        config_pruned_defaults,
    })
}
