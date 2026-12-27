use ag_mem_types::{now_ts, AppError, AppResult, ErrorCode};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

/// Ensure directory exists with secure permissions, rejecting symlink targets.
pub fn ensure_dir_secure(path: &Path, mode: u32) -> AppResult<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(AppError::coded(
                ErrorCode::StorageIo,
                format!("refusing symlink directory: {}", path.display()),
            ));
        }
        if !meta.is_dir() {
            return Err(AppError::coded(
                ErrorCode::StorageIo,
                format!("expected directory but found file: {}", path.display()),
            ));
        }
        let mode_bits = mode & 0o777;
        if (meta.permissions().mode() & 0o777) != mode_bits {
            fs::set_permissions(path, fs::Permissions::from_mode(mode_bits))?;
        }
        return Ok(());
    }
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// Open a regular file with `O_NOFOLLOW` so symlinks are rejected at the kernel boundary.
pub fn open_file_nofollow(path: &Path, write: bool, create: bool, mode: u32) -> AppResult<File> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(write)
        .create(create)
        .custom_flags(libc::O_NOFOLLOW);
    if create {
        opts.mode(mode);
    }
    let file = opts.open(path).map_err(|e| {
        AppError::coded(
            ErrorCode::StorageIo,
            format!("open_file_nofollow({}) failed: {e}", path.display()),
        )
    })?;
    if create {
        let _ = file.set_permissions(fs::Permissions::from_mode(mode));
    }
    Ok(file)
}

/// Atomically write a file using `NamedTempFile` in the parent directory.
pub fn write_file_atomic_secure(path: &Path, data: &[u8], mode: u32) -> AppResult<()> {
    let parent = path.parent().ok_or_else(|| {
        AppError::coded(
            ErrorCode::StorageIo,
            format!("no parent dir for {}", path.display()),
        )
    })?;
    if let Ok(meta) = fs::symlink_metadata(parent) {
        if meta.file_type().is_symlink() {
            return Err(AppError::coded(
                ErrorCode::StorageIo,
                format!("refusing symlink parent directory: {}", parent.display()),
            ));
        }
        if !meta.is_dir() {
            return Err(AppError::coded(
                ErrorCode::StorageIo,
                format!("expected directory but found file: {}", parent.display()),
            ));
        }
    } else {
        ensure_dir_secure(parent, 0o700)?;
    }

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(AppError::coded(
                ErrorCode::StorageIo,
                format!("refusing to overwrite symlink: {}", path.display()),
            ));
        }
    }

    let mut tmp = NamedTempFile::new_in(parent).map_err(|e| {
        AppError::coded(
            ErrorCode::StorageIo,
            format!("NamedTempFile::new_in failed: {e}"),
        )
    })?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| {
        AppError::coded(
            ErrorCode::StorageIo,
            format!("atomic persist({}) failed: {}", path.display(), e.error),
        )
    })?;
    Ok(())
}

/// Reject if an existing SQLite DB path or its WAL/SHM sidecars is a symlink.
pub fn assert_not_symlink(path: &Path) -> AppResult<()> {
    for suffix in ["", "-wal", "-shm"] {
        let candidate = if suffix.is_empty() {
            path.to_path_buf()
        } else {
            let mut s = path.as_os_str().to_os_string();
            s.push(suffix);
            PathBuf::from(s)
        };
        if let Ok(meta) = fs::symlink_metadata(&candidate) {
            if meta.file_type().is_symlink() {
                return Err(AppError::coded(
                    ErrorCode::StorageIo,
                    format!("refusing symlink sqlite artifact: {}", candidate.display()),
                ));
            }
        }
    }
    Ok(())
}

pub fn enforce_file_mode_0600(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let candidate = if suffix.is_empty() {
            path.to_path_buf()
        } else {
            let mut s = path.as_os_str().to_os_string();
            s.push(suffix);
            PathBuf::from(s)
        };
        if let Ok(meta) = fs::symlink_metadata(&candidate) {
            if !meta.file_type().is_symlink()
                && meta.is_file()
                && (meta.permissions().mode() & 0o777) != 0o600
            {
                let _ = fs::set_permissions(&candidate, fs::Permissions::from_mode(0o600));
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn rename_no_replace(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_src = CString::new(src.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "nul in src"))?;
    let c_dst = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "nul in dst"))?;
    let rc = unsafe {
        libc::renameatx_np(
            libc::AT_FDCWD,
            c_src.as_ptr(),
            libc::AT_FDCWD,
            c_dst.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "macos"))]
fn rename_no_replace(src: &Path, dst: &Path) -> std::io::Result<()> {
    if dst.exists() || fs::symlink_metadata(dst).is_ok() {
        return Err(std::io::Error::from_raw_os_error(libc::EEXIST));
    }
    fs::rename(src, dst)
}

/// Move a file or directory safely into Trash (`~/.Trash`) via atomic no-replace rename.
/// Falls back to `safe-trash --` / `/usr/bin/trash <canonical>` ONLY on cross-device `EXDEV`.
/// NEVER calls `remove_file` or `remove_dir_all`.
pub fn move_to_trash(path: &Path) -> AppResult<PathBuf> {
    if !path.exists() && fs::symlink_metadata(path).is_err() {
        return Err(AppError::coded(
            ErrorCode::InvalidArgument,
            format!("trash target does not exist: {}", path.display()),
        ));
    }
    let home = dirs::home_dir().ok_or_else(|| {
        AppError::coded(
            ErrorCode::StorageIo,
            "cannot resolve HOME for Trash eviction",
        )
    })?;
    let trash_dir = home.join(".Trash");
    let _ = fs::create_dir_all(&trash_dir);

    let base = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "ag-memory-item".to_string());
    let ts = now_ts();
    let pid = std::process::id();

    for seq in 0u32..1000 {
        let dest = if seq == 0 {
            trash_dir.join(&base)
        } else if seq == 1 {
            trash_dir.join(format!("{base}-{ts}-{pid}"))
        } else {
            trash_dir.join(format!("{base}-{ts}-{pid}-{seq}"))
        };
        match rename_no_replace(path, &dest) {
            Ok(()) => return Ok(dest),
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => continue,
            Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
                let safe_trash = home.join(".local/bin/safe-trash");
                if safe_trash.exists() {
                    if let Ok(st) = std::process::Command::new(&safe_trash)
                        .arg("--")
                        .arg(path)
                        .stdin(std::process::Stdio::null())
                        .status()
                    {
                        if st.success() {
                            return Ok(trash_dir.join(&base));
                        }
                    }
                }
                let sys_trash = PathBuf::from("/usr/bin/trash");
                if sys_trash.exists() {
                    let arg_path = if path.is_absolute() {
                        path.to_path_buf()
                    } else {
                        std::fs::canonicalize(path).unwrap_or_else(|_| Path::new(".").join(path))
                    };
                    if let Ok(st) = std::process::Command::new(&sys_trash)
                        .arg(&arg_path)
                        .stdin(std::process::Stdio::null())
                        .status()
                    {
                        if st.success() {
                            return Ok(trash_dir.join(&base));
                        }
                    }
                }
                return Err(AppError::coded(
                    ErrorCode::StorageIo,
                    format!(
                        "cross-device Trash move failed for {}: {e}",
                        path.display()
                    ),
                ));
            }
            Err(e) => {
                return Err(AppError::coded(
                    ErrorCode::StorageIo,
                    format!("failed to move {} to Trash: {e}", path.display()),
                ));
            }
        }
    }

    Err(AppError::coded(
        ErrorCode::StorageIo,
        format!("exhausted Trash name collisions for {}", path.display()),
    ))
}

#[derive(Debug, Clone, Default)]
pub struct BackupEvictionReport {
    pub total_before: usize,
    pub evicted: Vec<String>,
    pub remaining: usize,
    pub at_hard_cap: bool,
}

/// Evict expired non-symlink `auto-*` backup directories exceeding `retain_count` into Trash
/// sorted by parsed numeric epoch timestamp (never lexicographic string order).
pub fn evict_old_backups(
    backups_dir: &Path,
    retain_count: usize,
    hard_cap: usize,
) -> AppResult<BackupEvictionReport> {
    if !backups_dir.exists() {
        return Ok(BackupEvictionReport::default());
    }
    let mut dirs: Vec<(u64, String, PathBuf)> = Vec::new();
    for entry in fs::read_dir(backups_dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        let Some(ts_part) = name.strip_prefix("auto-") else {
            continue;
        };
        let ts_num = ts_part
            .split('-')
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if !meta.file_type().is_symlink() && meta.is_dir() {
                dirs.push((ts_num, name, path));
            }
        }
    }
    // Newest first by numeric epoch timestamp
    dirs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let total_before = dirs.len();
    let mut evicted = Vec::new();
    let mut failed_evictions = 0usize;

    if dirs.len() > retain_count {
        for (_, name, path) in dirs.into_iter().skip(retain_count) {
            match move_to_trash(&path) {
                Ok(_) => evicted.push(name),
                Err(_) => failed_evictions += 1,
            }
        }
    }

    let remaining = total_before.saturating_sub(evicted.len()).max(failed_evictions);
    Ok(BackupEvictionReport {
        total_before,
        evicted,
        remaining,
        at_hard_cap: remaining >= hard_cap,
    })
}
