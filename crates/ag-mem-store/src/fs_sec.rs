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

/// Resolve the OS-appropriate Trash directory:
/// - macOS: `$HOME/.Trash`
/// - Linux / other Unix: `$XDG_DATA_HOME/Trash` (default `$HOME/.local/share/Trash`)
pub fn resolve_trash_dir() -> AppResult<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let home = dirs::home_dir().ok_or_else(|| {
            AppError::coded(
                ErrorCode::StorageIo,
                "cannot resolve HOME for Trash directory",
            )
        })?;
        Ok(home.join(".Trash"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            let trimmed = xdg.trim();
            if !trimmed.is_empty() {
                return Ok(ag_mem_types::expand_tilde(trimmed).join("Trash"));
            }
        }
        let home = dirs::home_dir().ok_or_else(|| {
            AppError::coded(
                ErrorCode::StorageIo,
                "cannot resolve HOME for XDG Trash directory",
            )
        })?;
        Ok(home.join(".local/share/Trash"))
    }
}

/// RFC 2396 percent-encoding for FreeDesktop Trash `.trashinfo` `Path=` values.
/// Preserves `/` and unreserved ASCII bytes `[A-Za-z0-9._~-]`.
pub fn percent_encode_trash_path(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'~' | b'-') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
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

#[cfg(target_os = "linux")]
fn rename_no_replace(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_src = CString::new(src.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "nul in src"))?;
    let c_dst = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "nul in dst"))?;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            c_src.as_ptr(),
            libc::AT_FDCWD,
            c_dst.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        let err = std::io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::ENOSYS) | Some(libc::EINVAL) | Some(libc::EOPNOTSUPP)
        ) {
            if dst.exists() || fs::symlink_metadata(dst).is_ok() {
                return Err(std::io::Error::from_raw_os_error(libc::EEXIST));
            }
            return fs::rename(src, dst);
        }
        Err(err)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn rename_no_replace(src: &Path, dst: &Path) -> std::io::Result<()> {
    if dst.exists() || fs::symlink_metadata(dst).is_ok() {
        return Err(std::io::Error::from_raw_os_error(libc::EEXIST));
    }
    fs::rename(src, dst)
}

#[cfg(any(test, not(target_os = "macos")))]
fn original_abs_path_no_deref(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    if let (Some(parent), Some(name)) = (abs.parent(), abs.file_name()) {
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            return canon_parent.join(name);
        }
    }
    abs
}

#[cfg(any(test, not(target_os = "macos")))]
fn write_trashinfo_noclobber(info_dest: &Path, orig_abs: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let parent = info_dest.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "trashinfo has no parent")
    })?;
    let encoded = percent_encode_trash_path(orig_abs.as_os_str().as_bytes());
    let del_date = ag_mem_types::now_local_iso8601();
    let content = format!("[Trash Info]\nPath={encoded}\nDeletionDate={del_date}\n");
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    tmp.write_all(content.as_bytes())?;
    tmp.as_file().sync_all()?;
    match tmp.persist_noclobber(info_dest) {
        Ok(_) => Ok(()),
        Err(persist_err) => {
            let err = persist_err.error;
            if matches!(
                err.raw_os_error(),
                Some(libc::EPERM) | Some(libc::EOPNOTSUPP)
            ) {
                // Fallback for filesystems without hardlink support (e.g., vfat/exFAT/9p/FUSE):
                // O_CREAT | O_EXCL | O_NOFOLLOW guarantees no-clobber and symlink rejection.
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .mode(0o600)
                    .open(info_dest)?;
                let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
                f.write_all(content.as_bytes())?;
                f.sync_all()?;
                return Ok(());
            }
            Err(err)
        }
    }
}

#[cfg(any(test, not(target_os = "macos")))]
fn move_to_xdg_trash_with<F>(
    path: &Path,
    trash_root: &Path,
    home: Option<&Path>,
    base: &str,
    ts: i64,
    pid: u32,
    mut write_info: F,
) -> AppResult<PathBuf>
where
    F: FnMut(&Path, &Path) -> std::io::Result<()>,
{
    let files_dir = trash_root.join("files");
    let info_dir = trash_root.join("info");
    ensure_dir_secure(trash_root, 0o700)?;
    ensure_dir_secure(&files_dir, 0o700)?;
    ensure_dir_secure(&info_dir, 0o700)?;
    let orig_abs = original_abs_path_no_deref(path);

    for seq in 0u32..1000 {
        let cand = if seq == 0 {
            base.to_string()
        } else if seq == 1 {
            format!("{base}-{ts}-{pid}")
        } else {
            format!("{base}-{ts}-{pid}-{seq}")
        };
        let info_dest = info_dir.join(format!("{cand}.trashinfo"));
        if fs::symlink_metadata(&info_dest).is_ok() {
            continue;
        }
        let files_dest = files_dir.join(&cand);
        match rename_no_replace(path, &files_dest) {
            Ok(()) => match write_info(&info_dest, &orig_abs) {
                Ok(()) => return Ok(files_dest),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    // Another process raced on `info/<cand>.trashinfo` after we claimed
                    // `files/<cand>`. Relocate our entry inside `files/` (same filesystem)
                    // to a PID-unique name rather than overwriting the racing `.trashinfo`.
                    let mut current_files = files_dest;
                    for retry in 1u32..1000 {
                        let uniq = format!("{base}-{ts}-{pid}-r{retry}");
                        let next_info = info_dir.join(format!("{uniq}.trashinfo"));
                        if fs::symlink_metadata(&next_info).is_ok() {
                            continue;
                        }
                        let next_files = files_dir.join(&uniq);
                        match rename_no_replace(&current_files, &next_files) {
                            Ok(()) => {
                                current_files = next_files;
                                match write_info(&next_info, &orig_abs) {
                                    Ok(()) => return Ok(current_files),
                                    Err(re) if re.kind() == std::io::ErrorKind::AlreadyExists => {
                                        continue;
                                    }
                                    Err(re) => {
                                        return Err(AppError::coded(
                                            ErrorCode::StorageIo,
                                            format!(
                                                "failed to write trashinfo {}: {re}",
                                                next_info.display()
                                            ),
                                        ));
                                    }
                                }
                            }
                            Err(re) if re.raw_os_error() == Some(libc::EEXIST) => continue,
                            Err(re) => {
                                return Err(AppError::coded(
                                    ErrorCode::StorageIo,
                                    format!(
                                        "failed to relocate trashed item {} after trashinfo race: {re}",
                                        current_files.display()
                                    ),
                                ));
                            }
                        }
                    }
                    return Err(AppError::coded(
                        ErrorCode::StorageIo,
                        format!(
                            "exhausted trashinfo collision retries for {}",
                            path.display()
                        ),
                    ));
                }
                Err(e) => {
                    return Err(AppError::coded(
                        ErrorCode::StorageIo,
                        format!("failed to write trashinfo {}: {e}", info_dest.display()),
                    ));
                }
            },
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => continue,
            Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
                let arg_path = if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    orig_abs.clone()
                };
                let mut cmds: Vec<(PathBuf, Vec<&str>)> = Vec::new();
                if let Some(h) = home {
                    let safe_trash = h.join(".local/bin/safe-trash");
                    if safe_trash.exists() {
                        cmds.push((safe_trash, vec!["--"]));
                    }
                }
                cmds.push((PathBuf::from("gio"), vec!["trash", "--"]));
                cmds.push((PathBuf::from("trash-put"), vec!["--"]));
                for (prog, prefix) in cmds {
                    if let Ok(st) = std::process::Command::new(&prog)
                        .args(prefix)
                        .arg(&arg_path)
                        .stdin(std::process::Stdio::null())
                        .status()
                    {
                        if st.success() {
                            return Ok(files_dir.join(base));
                        }
                    }
                }
                return Err(AppError::coded(
                    ErrorCode::StorageIo,
                    format!(
                        "cross-device Trash move failed for {}: {e}; install `gio` or `trash-cli` (`trash-put`), or keep AG_MEMORY_DIR on the same filesystem as {}",
                        path.display(),
                        trash_root.display()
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

/// Move a file or directory safely into the OS Trash via atomic no-replace rename.
/// - macOS: `~/.Trash` (`renameatx_np(RENAME_EXCL)`) + `EXDEV` fallback (`safe-trash` -> `/usr/bin/trash`).
/// - Linux: FreeDesktop Trash 1.0 (`$XDG_DATA_HOME/Trash/{files,info}`, `renameat2(RENAME_NOREPLACE)` + `.trashinfo`)
///   + `EXDEV` fallback (`safe-trash` -> `gio trash` -> `trash-put`).
///
/// NEVER calls `remove_file`, `remove_dir_all`, or `unlink`.
pub fn move_to_trash(path: &Path) -> AppResult<PathBuf> {
    if !path.exists() && fs::symlink_metadata(path).is_err() {
        return Err(AppError::coded(
            ErrorCode::InvalidArgument,
            format!("trash target does not exist: {}", path.display()),
        ));
    }
    let home = dirs::home_dir();
    let trash_root = resolve_trash_dir()?;

    let base = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "ag-memory-item".to_string());
    let ts = now_ts();
    let pid = std::process::id();

    #[cfg(target_os = "macos")]
    {
        let _ = fs::create_dir_all(&trash_root);
        for seq in 0u32..1000 {
            let cand = if seq == 0 {
                base.clone()
            } else if seq == 1 {
                format!("{base}-{ts}-{pid}")
            } else {
                format!("{base}-{ts}-{pid}-{seq}")
            };
            let dest = trash_root.join(&cand);
            match rename_no_replace(path, &dest) {
                Ok(()) => return Ok(dest),
                Err(e) if e.raw_os_error() == Some(libc::EEXIST) => continue,
                Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
                    if let Some(ref h) = home {
                        let safe_trash = h.join(".local/bin/safe-trash");
                        if safe_trash.exists() {
                            if let Ok(st) = std::process::Command::new(&safe_trash)
                                .arg("--")
                                .arg(path)
                                .stdin(std::process::Stdio::null())
                                .status()
                            {
                                if st.success() {
                                    return Ok(trash_root.join(&base));
                                }
                            }
                        }
                    }
                    let sys_trash = PathBuf::from("/usr/bin/trash");
                    if sys_trash.exists() {
                        let arg_path = if path.is_absolute() {
                            path.to_path_buf()
                        } else {
                            std::fs::canonicalize(path)
                                .unwrap_or_else(|_| Path::new(".").join(path))
                        };
                        if let Ok(st) = std::process::Command::new(&sys_trash)
                            .arg(&arg_path)
                            .stdin(std::process::Stdio::null())
                            .status()
                        {
                            if st.success() {
                                return Ok(trash_root.join(&base));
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

    #[cfg(not(target_os = "macos"))]
    {
        move_to_xdg_trash_with(
            path,
            &trash_root,
            home.as_deref(),
            &base,
            ts,
            pid,
            write_trashinfo_noclobber,
        )
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_encode_trash_path_preserves_slashes_and_encodes_special_bytes() {
        assert_eq!(
            percent_encode_trash_path(b"/home/user/my file#1 (2026).db"),
            "/home/user/my%20file%231%20%282026%29.db"
        );
        assert_eq!(
            percent_encode_trash_path("/home/测试/a-b_c.d~e".as_bytes()),
            "/home/%E6%B5%8B%E8%AF%95/a-b_c.d~e"
        );
    }

    #[test]
    fn resolve_trash_dir_returns_expected_platform_root() {
        let dir = resolve_trash_dir().expect("resolve_trash_dir");
        #[cfg(target_os = "macos")]
        assert!(
            dir.ends_with(".Trash"),
            "expected macOS ~/.Trash, got {}",
            dir.display()
        );
        #[cfg(not(target_os = "macos"))]
        assert!(
            dir.ends_with("Trash"),
            "expected XDG Trash dir, got {}",
            dir.display()
        );
    }

    #[test]
    fn write_trashinfo_noclobber_is_atomic_and_refuses_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let info_dest = dir.path().join("sample.trashinfo");
        let orig = Path::new("/tmp/my file (1).db");

        write_trashinfo_noclobber(&info_dest, orig).expect("initial trashinfo write");
        let body = fs::read_to_string(&info_dest).unwrap();
        assert!(body.starts_with("[Trash Info]\nPath=/tmp/my%20file%20%281%29.db\nDeletionDate="));
        assert_eq!(fs::metadata(&info_dest).unwrap().permissions().mode() & 0o777, 0o600);

        // Second write to the same destination must fail with AlreadyExists without overwriting.
        let err = write_trashinfo_noclobber(&info_dest, Path::new("/tmp/other.db"))
            .expect_err("must not clobber existing trashinfo");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(&info_dest).unwrap(), body);

        // Symlink destination must also be rejected without following it.
        let target = dir.path().join("victim.txt");
        fs::write(&target, "untouched").unwrap();
        let link = dir.path().join("sym.trashinfo");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let sym_err = write_trashinfo_noclobber(&link, orig)
            .expect_err("must not clobber symlink trashinfo");
        assert_eq!(sym_err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");
    }

    #[test]
    fn xdg_trash_handles_normal_move_collisions_and_trashinfo_race_relocation() {
        let dir = tempfile::tempdir().unwrap();
        let trash_root = dir.path().join("Trash");

        // 1. Normal FreeDesktop Trash 1.0 move creates files/<name> and info/<name>.trashinfo
        let src1 = dir.path().join("item.txt");
        fs::write(&src1, "first").unwrap();
        let dest1 = move_to_xdg_trash_with(
            &src1,
            &trash_root,
            None,
            "item.txt",
            1700000000,
            4242,
            write_trashinfo_noclobber,
        )
        .expect("normal xdg trash");
        assert!(!src1.exists());
        assert_eq!(dest1, trash_root.join("files/item.txt"));
        assert_eq!(fs::read_to_string(&dest1).unwrap(), "first");
        let info1 = trash_root.join("info/item.txt.trashinfo");
        assert!(info1.is_file());
        assert_eq!(fs::metadata(&info1).unwrap().permissions().mode() & 0o777, 0o600);

        // 2. Collision on existing files/item.txt + info/item.txt.trashinfo advances to -<ts>-<pid>
        let src2 = dir.path().join("item.txt");
        fs::write(&src2, "second").unwrap();
        let dest2 = move_to_xdg_trash_with(
            &src2,
            &trash_root,
            None,
            "item.txt",
            1700000000,
            4242,
            write_trashinfo_noclobber,
        )
        .expect("collision xdg trash");
        assert_eq!(dest2, trash_root.join("files/item.txt-1700000000-4242"));
        assert_eq!(fs::read_to_string(&dest2).unwrap(), "second");
        assert!(trash_root
            .join("info/item.txt-1700000000-4242.trashinfo")
            .is_file());

        // 3. Simulated concurrent race: another process creates info/<cand>.trashinfo AFTER
        // our rename_no_replace succeeds -> must relocate inside files/ without clobbering!
        let src3 = dir.path().join("race.txt");
        fs::write(&src3, "mine").unwrap();
        let mut simulated_race_once = true;
        let dest3 = move_to_xdg_trash_with(
            &src3,
            &trash_root,
            None,
            "race.txt",
            1700000000,
            4242,
            |info_dest, orig_abs| {
                if simulated_race_once {
                    simulated_race_once = false;
                    // Simulate another process winning info/race.txt.trashinfo first.
                    fs::write(info_dest, "[Trash Info]\nPath=/other/winner\n").unwrap();
                }
                write_trashinfo_noclobber(info_dest, orig_abs)
            },
        )
        .expect("race relocation must succeed");
        assert!(!src3.exists());
        assert_eq!(dest3, trash_root.join("files/race.txt-1700000000-4242-r1"));
        assert_eq!(fs::read_to_string(&dest3).unwrap(), "mine");
        // Racing process's .trashinfo MUST remain untouched!
        assert_eq!(
            fs::read_to_string(trash_root.join("info/race.txt.trashinfo")).unwrap(),
            "[Trash Info]\nPath=/other/winner\n"
        );
        // Relocated .trashinfo MUST exist with our original path.
        let relocated_info =
            fs::read_to_string(trash_root.join("info/race.txt-1700000000-4242-r1.trashinfo"))
                .unwrap();
        assert!(relocated_info.contains("race.txt"));
    }
}
