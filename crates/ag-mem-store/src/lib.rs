pub mod attribution;
pub mod backup_v2;
pub mod code_anchor;
pub mod config_store;
pub mod fs_sec;
pub mod git_ctx;
pub mod pin_guard;
pub mod proc_info;
pub mod runtime;
pub mod schema;
pub mod telemetry;
pub mod vault;

pub use attribution::{
    canonicalize_or_normalize, detect_repo_tech_stacks, is_root_readable,
    probe_sibling_projects_for_rel_paths, resolve_command_target, resolve_paths_to_projects,
    resolve_text_to_projects, tech_stacks_compatible, PathResolutionResult, ResolvedCommandTarget,
    SiblingProbeResult,
};
pub use backup_v2::{
    create_backup_v2, create_backup_v2_with_opts, migrate_with_pre_backup, BackupV2Report,
    MigrationReport,
};
pub use code_anchor::{
    build_memory_anchors, build_memory_anchors_cached, coarse_class_anchor_warnings,
    extract_type_signature, token_fingerprint, verify_memory_anchors, verify_memory_anchors_cached,
    AnchorExtract, AnchorScanCache, AnchorVerifyReport, BuiltAnchors, Lang, ModifiedAnchorInfo,
    COMPACT_SKELETON_MAX_BYTES, MAX_ANCHOR_FILE_BYTES,
};
pub use config_store::ConfigStore;
pub use fs_sec::{
    assert_not_symlink, ensure_dir_secure, evict_old_backups, move_to_trash, open_file_nofollow,
    resolve_trash_dir, write_file_atomic_secure, BackupEvictionReport,
};
pub use git_ctx::{
    allowed_workspaces_from_env, canonical_remote_hash_from_url, ctx_from_project_record,
    detect_git_renames_batch, git_show_file_at_ref, has_project_manifest, is_branch_merged,
    is_branch_merged_3layer, is_container_parent_dir, is_qualified_project_dir,
    is_workspace_allowed, local_branch_exists,
    normalize_git_remote_url, normalize_rel_path, normalize_scope_branch,
    read_canonical_remote_hash_for_root, resolve_contained_path, resolve_safe_contained_file,
    resolve_workspace,
    resolve_workspace_with_mode, strip_comments_by_ext, ResolveMode, WorkspaceContext,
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
    is_wal_file_bloated, migrate_all_to_v10, migrate_all_to_v11, migrate_all_to_v12,
    migrate_runtime_v10_to_v11, migrate_runtime_v11_to_v12, migrate_runtime_v8_to_v9,
    migrate_runtime_v9_to_v10, migrate_telemetry_v10_to_v11, migrate_telemetry_v11_to_v12,
    migrate_telemetry_v8_to_v9, migrate_telemetry_v9_to_v10, migrate_vault_v10_to_v11,
    migrate_vault_v11_to_v12, migrate_vault_v8_to_v9, migrate_vault_v9_to_v10, OpenProfile,
    WAL_AUTOCHECKPOINT_PAGES, WAL_BLOAT_HARD_BYTES, WAL_ESTIMATED_FRAME_BYTES,
    WAL_JOURNAL_SIZE_LIMIT_BYTES,
};
pub use telemetry::{TelemetryStore, TelemetryWriter};
pub use vault::{
    ensure_data_layout, map_sqlite_err, row_to_memory_full, FtsParityReport, NewMemoryInput,
    RehomeWalEventInput, VaultStore, SELECT_MEMORY_FULL,
};
