use ag_mem_store::{
    assert_not_symlink, create_backup_v2_with_opts, ensure_dir_secure, move_to_trash, OpenProfile,
    RuntimeStore, VaultStore,
};
use ag_mem_types::{now_ts, AppError, AppResult, DataLayout, ErrorCode};
use std::path::{Path, PathBuf};

/// Create a structured Backup v2 directory using the canonical online SQLite Backup v2 engine.
pub fn cmd_backup(
    layout: &DataLayout,
    out_dir: Option<&Path>,
    include_telemetry: bool,
) -> AppResult<serde_json::Value> {
    let now = now_ts();
    let target = out_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| layout.backups_dir().join(format!("manual-{now}")));
    let report = create_backup_v2_with_opts(layout, &target, include_telemetry)?;
    Ok(serde_json::to_value(report)?)
}

fn trash_vault_with_sidecars(db_path: &Path) -> AppResult<Vec<String>> {
    let mut trashed = Vec::new();
    let base = db_path.to_string_lossy().to_string();
    for suffix in ["", "-wal", "-shm"] {
        let p = PathBuf::from(format!("{base}{suffix}"));
        if std::fs::symlink_metadata(&p).is_ok() {
            let moved = move_to_trash(&p)?;
            trashed.push(moved.display().to_string());
        }
    }
    Ok(trashed)
}

/// Safe atomic staging restore supporting both Backup v2 (`vaults/*.db`) and v1 (`*.db`):
/// - Rejects symlinks via `symlink_metadata`.
/// - Stages every DB into a temp file via `backup_to` and validates integrity + FTS parity.
/// - Moves existing live `.db`/`-wal`/`-shm` to Trash via `move_to_trash`.
/// - Atomically renames staged files into place and refreshes `runtime.db` pending stats.
pub fn cmd_restore(
    layout: &DataLayout,
    backup_dir: &Path,
    dry_run: bool,
    vault_filter: Option<&str>,
) -> AppResult<serde_json::Value> {
    if !backup_dir.is_dir() {
        return Err(AppError::coded(
            ErrorCode::InvalidArgument,
            format!("backup directory does not exist: {}", backup_dir.display()),
        ));
    }

    let scan_dir = if backup_dir.join("vaults").is_dir() {
        backup_dir.join("vaults")
    } else {
        backup_dir.to_path_buf()
    };

    let mut candidates: Vec<(String, PathBuf)> = Vec::new();
    for entry in std::fs::read_dir(&scan_dir)? {
        let entry = entry?;
        let p = entry.path();
        let meta = std::fs::symlink_metadata(&p)?;
        if meta.file_type().is_symlink() {
            return Err(AppError::coded(
                ErrorCode::StorageIo,
                format!("refusing to restore symlink in backup dir: {}", p.display()),
            ));
        }
        if !meta.is_file() {
            continue;
        }
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !fname.ends_with(".db") || fname == "runtime.db" || fname == "telemetry.db" {
            continue;
        }
        if let Some(filter) = vault_filter {
            let matches_exact = fname == filter;
            let matches_stem = fname.strip_suffix(".db") == Some(filter);
            if !matches_exact && !matches_stem {
                continue;
            }
        }
        candidates.push((fname.to_string(), p));
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0));
    if candidates.is_empty() {
        return Err(AppError::coded(
            ErrorCode::InvalidArgument,
            format!("no matching .db backup files found in {}", scan_dir.display()),
        ));
    }

    ensure_dir_secure(&layout.vaults_dir(), 0o700)?;
    let mut validated: Vec<(String, PathBuf, i64)> = Vec::new();
    for (fname, src_path) in &candidates {
        assert_not_symlink(src_path)?;
        let v_ro = VaultStore::open_with_profile_ro(src_path, OpenProfile::AdminRo)?.ok_or_else(
            || {
                AppError::coded(
                    ErrorCode::SchemaMismatch,
                    format!("unable to open backup vault: {fname}"),
                )
            },
        )?;
        if !v_ro.check_integrity().unwrap_or(false) {
            return Err(AppError::coded(
                ErrorCode::IndexIntegrityError,
                format!("backup integrity check failed: {fname}"),
            ));
        }
        let parity = v_ro.check_fts_parity()?;
        if !parity.fts_parity_ok {
            return Err(AppError::coded(
                ErrorCode::IndexIntegrityError,
                format!(
                    "backup FTS parity check failed for {fname} (active={}, msi={}, fts={})",
                    parity.active_count, parity.msi_count, parity.fts_docsize_count
                ),
            ));
        }
        validated.push((fname.clone(), src_path.clone(), parity.active_count));
    }

    if dry_run {
        let items: Vec<serde_json::Value> = validated
            .into_iter()
            .map(|(fname, src, cnt)| {
                serde_json::json!({
                    "vault": fname,
                    "source": src.display().to_string(),
                    "active_memories": cnt,
                    "valid": true,
                })
            })
            .collect();
        return Ok(serde_json::json!({
            "dry_run": true,
            "backup_dir": backup_dir.display().to_string(),
            "vaults": items,
        }));
    }

    let now = now_ts();
    let mut restored = Vec::new();
    let mut staged_files: Vec<(String, PathBuf, PathBuf, i64)> = Vec::new();

    // Stage all vaults inside vaults_dir first (same filesystem for atomic rename)
    for (fname, src_path, active_cnt) in validated {
        let stage_path = layout.vaults_dir().join(format!(".restore-stage-{now}-{fname}"));
        let dest_path = layout.vaults_dir().join(&fname);
        let src_vault =
            VaultStore::open_with_profile_ro(&src_path, OpenProfile::AdminRo)?.ok_or_else(
                || AppError::coded(ErrorCode::SchemaMismatch, format!("failed to reopen {fname}")),
            )?;
        src_vault.backup_to(&stage_path)?;
        staged_files.push((fname, stage_path, dest_path, active_cnt));
    }

    // Swap live files (+ -wal/-shm) to Trash and atomically rename staged copies in
    for (fname, stage_path, dest_path, active_cnt) in staged_files {
        let trashed_paths = trash_vault_with_sidecars(&dest_path)?;
        std::fs::rename(&stage_path, &dest_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dest_path, std::fs::Permissions::from_mode(0o600));
        }
        restored.push(serde_json::json!({
            "vault": fname,
            "target": dest_path.display().to_string(),
            "active_memories": active_cnt,
            "trashed_previous": trashed_paths,
        }));
    }

    // Refresh runtime.db pending stats for restored project vaults
    if let Ok(Some(rt_ro)) =
        RuntimeStore::open_with_profile_ro(&layout.runtime_db(), OpenProfile::AdminRo)
    {
        let projects = rt_ro.list_projects().unwrap_or_default();
        drop(rt_ro);
        if let Ok(rt_rw) =
            RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::AdminRw)
        {
            for p in projects {
                let vp = layout.vaults_dir().join(&p.vault_file);
                if let Ok(Some(pv)) = VaultStore::open_with_profile_ro(&vp, OpenProfile::AdminRo) {
                    if let Ok((pend, old)) = pv.pending_wal_stats(&p.project_id) {
                        let _ = rt_rw.update_project_pending_stats(&p.project_id, pend, old, now);
                    }
                }
            }
        }
    }

    Ok(serde_json::json!({
        "dry_run": false,
        "backup_dir": backup_dir.display().to_string(),
        "restored": restored,
    }))
}
