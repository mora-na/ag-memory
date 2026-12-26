pub mod backup_v2;
pub mod fs_sec;
pub mod git_ctx;
pub mod pin_guard;
pub mod proc_info;
pub mod runtime;
pub mod schema;
pub mod telemetry;
pub mod vault;

pub use backup_v2::{create_backup_v2, BackupV2Report};
pub use fs_sec::{
    assert_not_symlink, ensure_dir_secure, evict_old_backups, move_to_trash, open_file_nofollow,
    write_file_atomic_secure, BackupEvictionReport,
};
pub use git_ctx::{
    allowed_workspaces_from_env, compute_verified_binding, ctx_from_project_record,
    is_branch_merged, is_workspace_allowed, normalize_rel_path, normalize_scope_branch,
    resolve_contained_path, resolve_workspace, strip_comments_by_ext, WorkspaceContext,
    WorkspacePolicy,
};
pub use pin_guard::{
    audit_ancestor_chain, is_human_tty_cli, is_pin_admin_active, register_pin_udf, HumanPinGuard,
};
pub use proc_info::{
    current_proc_identity, is_same_live_process, proc_start_us, read_ancestor_chain, AncestorInfo,
};
pub use runtime::{CoordLeaseGuard, GcStateRecord, RuntimeStore};
pub use schema::{
    migrate_all_v6_to_v7, migrate_runtime_v6_to_v7, migrate_telemetry_v6_to_v7,
    migrate_vault_v6_to_v7, OpenProfile,
};
pub use telemetry::{TelemetryStore, TelemetryWriter};
pub use vault::{
    ensure_data_layout, map_sqlite_err, row_to_memory_full, FtsParityReport, NewMemoryInput,
    VaultStore, SELECT_MEMORY_FULL,
};
