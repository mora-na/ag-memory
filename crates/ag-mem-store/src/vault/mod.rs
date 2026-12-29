mod index;
mod memories;
mod metrics;
mod wal;

pub use index::FtsParityReport;
pub use memories::{row_to_memory_full, NewMemoryInput, SELECT_MEMORY_FULL};
pub use wal::RehomeWalEventInput;

use crate::fs_sec::{assert_not_symlink, enforce_file_mode_0600, ensure_dir_secure};
use crate::pin_guard::register_pin_udf;
use crate::schema::{
    apply_common_pragmas, init_vault_schema, install_ro_authorizer, verify_schema_version,
    OpenProfile,
};
use ag_mem_types::{now_ts, AppError, AppResult, ErrorCode};
use rusqlite::{Connection, InterruptHandle, OpenFlags};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub struct VaultStore {
    conn: Connection,
    path: PathBuf,
}

impl VaultStore {
    pub fn open_with_profile_rw(path: &Path, profile: OpenProfile) -> AppResult<Self> {
        if let Some(parent) = path.parent() {
            ensure_dir_secure(parent, 0o700)?;
        }
        assert_not_symlink(path)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)
            .map_err(|e| map_sqlite_err("open_vault_rw", e))?;
        apply_common_pragmas(
            &conn,
            profile.vault_busy_timeout_ms(),
            profile.cache_size_kib(),
            false,
        )?;
        register_pin_udf(&conn)?;
        init_vault_schema(&conn)?;
        enforce_file_mode_0600(path);
        Ok(Self {
            conn,
            path: path.to_path_buf(),
        })
    }

    pub fn open_rw(path: &Path) -> AppResult<Self> {
        Self::open_with_profile_rw(path, OpenProfile::AdminRw)
    }

    pub fn open_with_profile_ro(path: &Path, profile: OpenProfile) -> AppResult<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        assert_not_symlink(path)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)
            .map_err(|e| map_sqlite_err("open_vault_ro", e))?;
        apply_common_pragmas(
            &conn,
            profile.vault_busy_timeout_ms(),
            profile.cache_size_kib(),
            true,
        )?;
        register_pin_udf(&conn)?;
        verify_schema_version(&conn, "vault_meta")?;
        install_ro_authorizer(&conn);
        Ok(Some(Self {
            conn,
            path: path.to_path_buf(),
        }))
    }

    pub fn open_ro(path: &Path) -> AppResult<Option<Self>> {
        Self::open_with_profile_ro(path, OpenProfile::AdminRo)
    }

    /// Execute a write closure inside a proper transaction:
    /// - At top level (`is_autocommit() == true`): uses `BEGIN IMMEDIATE` (honors `busy_timeout`, zero DEFERRED deadlock).
    /// - When nested: uses `SAVEPOINT <name>` so inner failures roll back cleanly without breaking outer txn.
    pub fn with_write_tx<T, F>(&self, name: &str, f: F) -> AppResult<T>
    where
        F: FnOnce(&VaultStore) -> AppResult<T>,
    {
        if self.conn.is_autocommit() {
            self.conn
                .execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| map_sqlite_err(&format!("{name}_begin"), e))?;
            match f(self) {
                Ok(v) => {
                    self.conn
                        .execute_batch("COMMIT;")
                        .map_err(|e| map_sqlite_err(&format!("{name}_commit"), e))?;
                    Ok(v)
                }
                Err(err) => {
                    let _ = self.conn.execute_batch("ROLLBACK;");
                    Err(err)
                }
            }
        } else {
            let sp = sanitize_sp_name(name);
            self.conn
                .execute_batch(&format!("SAVEPOINT {sp};"))
                .map_err(|e| map_sqlite_err(&format!("{name}_sp_begin"), e))?;
            match f(self) {
                Ok(v) => {
                    self.conn
                        .execute_batch(&format!("RELEASE SAVEPOINT {sp};"))
                        .map_err(|e| map_sqlite_err(&format!("{name}_sp_release"), e))?;
                    Ok(v)
                }
                Err(err) => {
                    let _ = self
                        .conn
                        .execute_batch(&format!("ROLLBACK TO SAVEPOINT {sp}; RELEASE SAVEPOINT {sp};"));
                    Err(err)
                }
            }
        }
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn get_interrupt_handle(&self) -> InterruptHandle {
        self.conn.get_interrupt_handle()
    }

    /// Best-effort WAL truncate checkpoint to reclaim `-wal` bloat after maintenance/prune.
    pub fn checkpoint_wal_truncate(&self) -> AppResult<()> {
        let _ = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |_| Ok(()));
        Ok(())
    }

    /// Online atomic SQLite backup via `rusqlite::backup::Backup` staged through `NamedTempFile`.
    pub fn backup_to(&self, dest: &Path) -> AppResult<()> {
        let parent = dest.parent().ok_or_else(|| {
            AppError::coded(
                ErrorCode::StorageIo,
                format!("backup dest has no parent: {}", dest.display()),
            )
        })?;
        ensure_dir_secure(parent, 0o700)?;
        assert_not_symlink(dest)?;

        let tmp = tempfile::NamedTempFile::new_in(parent).map_err(|e| {
            AppError::coded(
                ErrorCode::StorageIo,
                format!("backup NamedTempFile failed: {e}"),
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = tmp
                .as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600));
        }

        {
            let mut dst_conn =
                Connection::open(tmp.path()).map_err(|e| map_sqlite_err("backup_open_dest", e))?;
            let backup = rusqlite::backup::Backup::new(&self.conn, &mut dst_conn)
                .map_err(|e| map_sqlite_err("backup_new", e))?;
            backup
                .run_to_completion(100, Duration::from_millis(5), None)
                .map_err(|e| map_sqlite_err("backup_run", e))?;
        }
        tmp.as_file().sync_all()?;
        tmp.persist(dest).map_err(|e| {
            AppError::coded(
                ErrorCode::StorageIo,
                format!("backup persist({}) failed: {}", dest.display(), e.error),
            )
        })?;
        enforce_file_mode_0600(dest);
        Ok(())
    }
}

fn sanitize_sp_name(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(40)
        .collect();
    if clean.is_empty() || clean.starts_with(|c: char| c.is_ascii_digit()) {
        format!("sp_{clean}")
    } else {
        clean
    }
}

pub fn map_sqlite_err(ctx: &str, err: rusqlite::Error) -> AppError {
    let msg = err.to_string();
    if msg.contains("PIN_IMMUTABLE") {
        return AppError::coded(ErrorCode::PinnedImmutable, format!("{ctx}: {msg}"));
    }
    if msg.contains("INDEX_INTEGRITY_ERROR") {
        return AppError::coded(ErrorCode::IndexIntegrityError, format!("{ctx}: {msg}"));
    }
    if msg.contains("SELF_SUPERSEDE") {
        return AppError::coded(ErrorCode::InvalidArgument, format!("{ctx}: {msg}"));
    }
    if let rusqlite::Error::SqliteFailure(ref f, _) = err {
        match f.code {
            rusqlite::ErrorCode::OperationInterrupted => {
                return AppError::coded(
                    ErrorCode::Cancelled,
                    format!("{ctx}: operation cancelled"),
                );
            }
            rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked => {
                return AppError::coded(ErrorCode::DbBusy, format!("{ctx}: {msg}"));
            }
            rusqlite::ErrorCode::ConstraintViolation => {
                return AppError::coded(ErrorCode::InvalidArgument, format!("{ctx}: {msg}"));
            }
            rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase => {
                return AppError::coded(ErrorCode::IndexIntegrityError, format!("{ctx}: {msg}"));
            }
            rusqlite::ErrorCode::DiskFull
            | rusqlite::ErrorCode::CannotOpen
            | rusqlite::ErrorCode::SystemIoFailure
            | rusqlite::ErrorCode::ReadOnly => {
                return AppError::coded(ErrorCode::StorageIo, format!("{ctx}: {msg}"));
            }
            _ => {}
        }
    }
    if msg.contains("interrupted") {
        return AppError::coded(ErrorCode::Cancelled, format!("{ctx}: operation cancelled"));
    }
    if msg.contains("UNIQUE constraint failed")
        || msg.contains("CHECK constraint failed")
        || msg.contains("FOREIGN KEY constraint failed")
    {
        return AppError::coded(ErrorCode::InvalidArgument, format!("{ctx}: {msg}"));
    }
    AppError::coded(ErrorCode::StorageIo, format!("{ctx}: {msg}"))
}

pub fn ensure_data_layout(layout: &ag_mem_types::DataLayout) -> AppResult<()> {
    ensure_dir_secure(&layout.root, 0o700)?;
    ensure_dir_secure(&layout.vaults_dir(), 0o700)?;
    ensure_dir_secure(&layout.backups_dir(), 0o700)?;
    let _rt = crate::runtime::RuntimeStore::open_rw(&layout.runtime_db())?;
    let _gv = VaultStore::open_rw(&layout.global_vault_db())?;
    let _tel = crate::telemetry::TelemetryStore::open_rw(&layout.telemetry_db(), 50)?;
    if !layout.config_path().exists() {
        let cfg_toml = ag_mem_types::DataLayout::render_default_config_toml();
        crate::fs_sec::write_file_atomic_secure(&layout.config_path(), cfg_toml.as_bytes(), 0o600)?;
    }
    let _ = now_ts();
    Ok(())
}
