use crate::fs_sec::{
    assert_not_symlink, enforce_file_mode_0600, ensure_dir_secure, move_to_trash,
    write_file_atomic_secure,
};
use ag_mem_types::{now_ts, AppError, AppResult, DataLayout, ErrorCode, SCHEMA_VERSION};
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
    pub files: Vec<String>,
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

/// Canonical online SQLite Backup v2 engine used uniformly by CLI `backup`, `gc-gate`,
/// and `install` pre-migration backups.
/// - Opens source DBs read-only with SQLite Online Backup API (never raw `fs::copy` on live WAL DBs).
/// - Works for BOTH Schema v6 (pre-migration backup) and Schema v7 (steady-state backup).
/// - Fail-safe: on any error, moves the partial `target_dir` to Trash via `move_to_trash`.
pub fn create_backup_v2(layout: &DataLayout, target_dir: &Path) -> AppResult<BackupV2Report> {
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

            // Collect vault filenames directly from projects table (works on v6 and v7)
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
            files,
        })
    })();

    if res.is_err() && target_dir.exists() {
        let _ = move_to_trash(target_dir);
    }
    res
}
