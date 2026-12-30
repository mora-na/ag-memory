mod admin;

use ag_mem_engine::{
    evaluate_project_readiness_with_state, gc_prune_all, merge_project_and_global_hits, op_archive,
    op_diagnose, op_get_ro, op_inspect_filtered, op_record, op_resolve_conflict, op_restore,
    op_verify, resolve_target, run_gc_gate_with_opts, run_tier0_sweep, search_vault,
    RecordRequest, ResolutionFields, SearchOptions,
};
use ag_mem_hooks::run_hook_cli;
use ag_mem_mcp::run_mcp_stdio_with_default_workspace;
use ag_mem_store::{
    ensure_data_layout, normalize_scope_branch, write_file_atomic_secure, OpenProfile,
    RuntimeStore, VaultStore, WorkspacePolicy,
};
use ag_mem_text::SynonymsStore;
use ag_mem_types::{
    now_ts, AppError, AppResult, DataLayout, GcTriggerMode, MemoryKind, MemoryOrigin, MemoryStatus,
    ResolutionAction, Scope, GLOBAL_PROJECT_ID, GLOBAL_SLUG,
};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::str::FromStr;

#[derive(Parser)]
#[command(
    name = "ag-memory",
    version,
    about = "ag-memory (Schema v12 / Config v4 / Envelope v5) — offline, zero-ML, 3-Zone Index Map SQLite project & global memory engine with native cross-project attribution, lexical + TypeSignature + PathExists code anchors, quality/scope gates, and run-keyed Dreaming"
)]
struct Cli {
    /// Override data directory (precedence: --data-dir > AG_MEMORY_DIR > $XDG_DATA_HOME/ag-memory > ~/.local/share/ag-memory)
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum SynonymsCmd {
    /// Validate synonyms.toml syntax and report group counts
    Check,
    /// Print synonyms.toml contents and summary
    Show,
    /// Write a default synonyms.toml template if it does not exist
    Init,
    /// Inspect tokenization, L2 concept expansion, and L3 DNF synonym expansion for a query
    Test {
        query: String,
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long, default_value = "project")]
        scope: String,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Show parsed config.toml, explicit v4 sparse overrides, and optional effective merged config
    Show {
        #[arg(long)]
        effective: bool,
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
    },
    /// Show resolved config.toml path
    Path,
    /// Strictly validate config.toml syntax, version, and bounds
    Validate,
    /// Reset config.toml to sparse default v4 template (`config_version = 4`)
    Reset,
    /// Update a dotted key in sparse v4 config.toml (automatically compacts v1/v2/v3 without writing defaults)
    Set { key: String, value: String },
    /// Remove a dotted override key from sparse v4 config.toml
    Unset { key: String },
}

#[derive(Subcommand)]
enum ProjectCmd {
    /// Merge memories from a source project vault into a destination project vault
    Merge { src: String, dst: String },
    /// Move unqualified project vaults (empty/missing/container dirs) to Trash and unregister
    PruneUnqualified {
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum MemoryCmd {
    /// Transfer a memory from one project vault to another (two-phase: create in dst, archive in src)
    Transfer {
        memory_id: String,
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        /// Preserve pinned=1 (verified human TTY CLI only)
        #[arg(long)]
        keep_pin: bool,
    },
}

#[derive(Subcommand)]
enum WalCmd {
    /// Rehome split-brain pending WAL events from container project to owning project
    Rehome {
        #[arg(long)]
        conv: Option<String>,
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum Commands {
    /// Execute an Antigravity lifecycle hook (session-start | pre-invocation | post-tool-use | stop)
    Hook { mode: String },
    /// Run pure-std cancellable MCP stdio server
    Mcp {
        /// Optional default workspace root for single-repo MCP clients (precedence: --workspace > AG_MEMORY_DEFAULT_WORKSPACE)
        #[arg(long)]
        workspace: Option<PathBuf>,
    },
    /// Periodic GC gate check (coord_leases, priority-tiered Dreaming readiness, __global__ sweep, prune, backup, optional spawn)
    GcGate {
        #[arg(long, default_value = "cron")]
        trigger: String,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(last = true)]
        spawn_cmd: Vec<String>,
    },
    /// Lightweight local sweep & readiness evaluation (use `gc-gate --trigger=manual -- ...` for manual spawn dispatch)
    GcNow {
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Show Schema v12 diagnostics (zone3_blind_edit_rate, quality_gate_rejects, cross-project attribution metrics, cold_archived_count, unverified_ttl_count, gc_runs)
    Diagnose {
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long, default_value_t = 14)]
        days: i64,
    },
    /// Initialize fresh 3-plane SQLite Schema v12 data layout
    Init,
    /// Mark a directory as a qualified ag-memory project root (.ag-memory-root)
    InitProject { dir: Option<PathBuf> },
    /// Verify a memory's lexical code anchors or refresh unverified_ttl -> ok
    Verify {
        memory_id: String,
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long, default_value = "project")]
        scope: String,
    },
    /// Restore a cold_archived memory back to active and rebuild anchors/FTS
    Unarchive {
        memory_id: String,
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long, default_value = "project")]
        scope: String,
    },
    /// Project vault governance commands (merge, prune-unqualified)
    Project {
        #[command(subcommand)]
        sub: ProjectCmd,
    },
    /// Formal memory governance commands (transfer)
    Memory {
        #[command(subcommand)]
        sub: MemoryCmd,
    },
    /// WAL governance commands (rehome)
    Wal {
        #[command(subcommand)]
        sub: WalCmd,
    },
    /// Verify storage integrity, Schema v12, FTS parity, sidecar_sandbox, config v4, synonyms, MANIFEST, mcp_config, attribution, and optional gitleaks
    Doctor {
        #[arg(long)]
        fix: bool,
        #[arg(long)]
        sync_sidecar: bool,
        #[arg(long)]
        gitleaks: bool,
        #[arg(long)]
        check_attribution: bool,
        #[arg(long)]
        plugin_dir: Option<PathBuf>,
        #[arg(long)]
        source_dir: Option<PathBuf>,
        #[arg(long)]
        sidecar_dir: Option<PathBuf>,
    },
    /// Show memory health & alias quality status
    Status {
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long)]
        scope: Option<String>,
    },
    /// Audit drift, unverified_ttl review, sparse aliases, and near-duplicates
    Audit {
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long)]
        scope: Option<String>,
    },
    /// Show usage and latency telemetry stats
    Stats {
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long, default_value_t = 7)]
        days: i64,
    },
    /// Show structured telemetry logs
    Logs {
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long, default_value_t = 7)]
        days: i64,
        #[arg(long)]
        level: Option<String>,
        #[arg(long)]
        component: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Search memories from CLI
    Search {
        query: String,
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long, default_value = "project")]
        scope: String,
        #[arg(long, default_value_t = 8)]
        limit: usize,
    },
    /// Get full details for M-* or WAL-* IDs (pure read-only)
    Get {
        ids: Vec<String>,
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long, default_value = "project")]
        scope: String,
    },
    /// Record a new memory from CLI
    Record {
        #[arg(long)]
        kind: String,
        #[arg(long, allow_hyphen_values = true)]
        title: String,
        #[arg(long, allow_hyphen_values = true)]
        summary: String,
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        why: String,
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        body: String,
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        aliases: String,
        #[arg(long)]
        paths: Vec<String>,
        #[arg(long)]
        symbols: Vec<String>,
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long, default_value = "project")]
        scope: String,
        #[arg(long, default_value_t = 3)]
        importance: i64,
    },
    /// Archive an existing non-pinned memory
    Archive {
        memory_id: String,
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long, default_value = "project")]
        scope: String,
    },
    /// List open conflicts and drift alerts
    Conflicts {
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long)]
        scope: Option<String>,
    },
    /// Resolve an explicit conflict (M-*) or drift alert (DRIFT-M-*)
    ResolveConflict {
        conflict_id: String,
        #[arg(long)]
        action: String,
        #[arg(long, allow_hyphen_values = true)]
        title: Option<String>,
        #[arg(long, allow_hyphen_values = true)]
        summary: Option<String>,
        #[arg(long, allow_hyphen_values = true)]
        why: Option<String>,
        #[arg(long, allow_hyphen_values = true)]
        body: Option<String>,
        #[arg(long, allow_hyphen_values = true)]
        aliases: Option<String>,
        #[arg(long)]
        paths: Option<Vec<String>>,
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long, default_value = "project")]
        scope: String,
        #[arg(long)]
        keep_pin: bool,
    },
    /// Run Tier-0 deterministic drift & branch-merge sweep
    Sweep {
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long, default_value = "project")]
        scope: String,
    },
    /// Manage hot-reloaded synonyms.toml
    Synonyms {
        #[command(subcommand)]
        sub: SynonymsCmd,
    },
    /// Manage config.toml
    Config {
        #[command(subcommand)]
        sub: ConfigCmd,
    },
    /// Pin an existing memory (verified human TTY CLI only)
    Pin {
        memory_id: String,
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long, default_value = "project")]
        scope: String,
    },
    /// Unpin a pinned memory (verified human TTY CLI only)
    Unpin {
        memory_id: String,
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long, default_value = "project")]
        scope: String,
    },
    /// Create a pinned redline directly (verified human TTY CLI only)
    AddPin {
        #[arg(long)]
        kind: String,
        #[arg(long, allow_hyphen_values = true)]
        title: String,
        #[arg(long, allow_hyphen_values = true)]
        summary: String,
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        why: String,
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        body: String,
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        aliases: String,
        #[arg(long)]
        paths: Vec<String>,
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long, default_value = "project")]
        scope: String,
    },
    /// Review pending pin proposals (approve or reject from verified human TTY CLI)
    ReviewPins {
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long, default_value = "project")]
        scope: String,
        #[arg(long)]
        approve: Option<String>,
        #[arg(long)]
        reject: Option<String>,
    },
    /// Rebuild memory_search_index and FTS5 index
    Reindex {
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long, default_value = "project")]
        scope: String,
        #[arg(long)]
        all: bool,
    },
    /// Prune expired WAL events, idempotency keys, old sessions, and telemetry
    GcPrune {
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long)]
        scope: Option<String>,
    },
    /// Run online SQLite backup of global and project vaults
    Backup {
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        include_telemetry: bool,
    },
    /// Safely restore vaults from a backup directory (swaps existing files to Trash via move_to_trash)
    Restore {
        backup_dir: PathBuf,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        vault: Option<String>,
    },
    /// Export memories (including recursive supersedes_id closure) to JSON
    Export {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long, default_value = "project")]
        scope: String,
    },
    /// Import memories from JSON (--restore-pinned requires verified human TTY CLI)
    Import {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long, default_value = "project")]
        scope: String,
        #[arg(long)]
        restore_pinned: bool,
    },
    /// Install/sync plugin assets, native binary, data layout, and sidecar.json with MANIFEST.sha256
    #[command(visible_alias = "install-plugin")]
    Install {
        /// Source directory containing plugin.json (auto-detected from ../share/ag-memory or ./ when omitted)
        #[arg(long)]
        source: Option<PathBuf>,
        #[arg(long)]
        target: PathBuf,
        #[arg(long)]
        binary: Option<PathBuf>,
        #[arg(long)]
        sidecar_dir: Option<PathBuf>,
        #[arg(long)]
        no_sidecar: bool,
    },
}

fn main() {
    let cli = Cli::parse();
    let layout = match cli.data_dir {
        Some(dir) => DataLayout::new(dir),
        None => DataLayout::from_env(),
    };

    match cli.command {
        Commands::Hook { mode } => {
            let code = run_hook_cli(&mode, &layout);
            std::process::exit(code);
        }
        Commands::Mcp { workspace } => {
            let code = run_mcp_stdio_with_default_workspace(layout, workspace);
            std::process::exit(code);
        }
        other => match run_cli_cmd(other, &layout) {
            Ok(val) => {
                if let Ok(s) = serde_json::to_string_pretty(&val) {
                    println!("{s}");
                }
            }
            Err(err) => {
                eprintln!("{}", err.to_error_json());
                std::process::exit(1);
            }
        },
    }
}

fn resolve_project_id_arg(layout: &DataLayout, raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::invalid("project id or workspace path must be non-empty"));
    }
    if std::path::Path::new(trimmed).exists() {
        let (_, _, _, pid) =
            resolve_target(layout, Some(trimmed), None, Scope::Project, false)?;
        return Ok(pid);
    }
    let (_, _, _, pid) = resolve_target(layout, None, Some(trimmed), Scope::Project, false)?;
    Ok(pid)
}

fn parse_opt_scope(scope: Option<&str>) -> AppResult<Option<Scope>> {
    scope
        .map(|s| Scope::from_str(s).map_err(AppError::invalid))
        .transpose()
}

fn run_cli_cmd(cmd: Commands, layout: &DataLayout) -> AppResult<serde_json::Value> {
    match cmd {
        Commands::Init => {
            ensure_data_layout(layout)?;
            Ok(serde_json::json!({
                "initialized": true,
                "data_dir": layout.root.display().to_string(),
                "schema_version": ag_mem_types::SCHEMA_VERSION,
            }))
        }
        Commands::GcGate {
            trigger,
            force,
            project_id,
            spawn_cmd,
        } => {
            let cfg = layout.load_config_strict()?;
            let mode = match trigger.as_str() {
                "manual" => GcTriggerMode::Manual,
                "cron" => GcTriggerMode::Cron,
                other => {
                    return Err(AppError::invalid(format!(
                        "invalid --trigger '{other}' (expected cron|manual)"
                    )));
                }
            };
            run_gc_gate_with_opts(layout, &cfg, &spawn_cmd, mode, force, project_id.as_deref())
        }
        Commands::GcNow {
            workspace,
            project_id,
            scope,
            force,
            dry_run,
        } => {
            let cfg = layout.load_config_strict()?;
            let sc_opt = scope
                .as_deref()
                .map(|s| Scope::from_str(s).map_err(AppError::invalid))
                .transpose()?;
            if sc_opt == Some(Scope::Global) || project_id.as_deref() == Some(GLOBAL_PROJECT_ID) {
                if dry_run {
                    return Ok(serde_json::json!({
                        "dry_run": true,
                        "scope": "global",
                        "project_id": GLOBAL_PROJECT_ID,
                        "mode": "tier0_sweep_only",
                    }));
                }
                let gv = VaultStore::open_rw(&layout.global_vault_db())?;
                let rep = run_tier0_sweep(
                    &gv,
                    None,
                    GLOBAL_PROJECT_ID,
                    "",
                    "*",
                    &cfg,
                    cfg.drift.gc_sweep_deadline_sec * 1000,
                )?;
                return Ok(serde_json::json!({
                    "scope": "global",
                    "project_id": GLOBAL_PROJECT_ID,
                    "sweep": rep,
                }));
            }
            let policy = WorkspacePolicy::from_env();
            let now = now_ts();
            let target_pid = if workspace.is_some() || project_id.is_some() {
                let (_, wctx, vp, pid) = resolve_target(
                    layout,
                    workspace.as_deref(),
                    project_id.as_deref(),
                    Scope::Project,
                    false,
                )?;
                if let Some(ref c) = wctx {
                    policy.check_path(&c.root_path)?;
                }
                if dry_run {
                    let Some(v) = VaultStore::open_ro(&vp)? else {
                        return Ok(serde_json::json!({
                            "dry_run": true,
                            "project_id": pid,
                            "ready": false,
                            "skip_reason_code": "vault_missing",
                        }));
                    };
                    let rt_ro = RuntimeStore::open_ro(&layout.runtime_db())?;
                    let proj_opt = rt_ro
                        .as_ref()
                        .and_then(|r| r.get_project_by_id(&pid).ok().flatten());
                    let slug = proj_opt
                        .as_ref()
                        .map(|p| p.slug.clone())
                        .or_else(|| wctx.as_ref().map(|c| c.slug.clone()))
                        .unwrap_or_default();
                    let root_path = proj_opt
                        .as_ref()
                        .map(|p| p.root_path.clone())
                        .or_else(|| wctx.as_ref().map(|c| c.root_path.clone()))
                        .unwrap_or_default();
                    let gc_state = rt_ro
                        .as_ref()
                        .and_then(|r| r.get_gc_state(&pid).ok())
                        .unwrap_or_else(|| ag_mem_types::GcStateRecord {
                            project_id: pid.clone(),
                            dispatch_state: "idle".to_string(),
                            ..ag_mem_types::GcStateRecord::default()
                        });
                    let dry_trigger = if force {
                        GcTriggerMode::Manual
                    } else {
                        GcTriggerMode::Cron
                    };
                    let (rdy, _) = evaluate_project_readiness_with_state(
                        &v,
                        &pid,
                        &slug,
                        &root_path,
                        &cfg,
                        dry_trigger,
                        force,
                        now,
                        &gc_state,
                    )?;
                    return Ok(serde_json::json!({
                        "dry_run": true,
                        "readiness": rdy,
                    }));
                }
                Some(pid)
            } else {
                if dry_run {
                    let mut rows = Vec::new();
                    if let Some(rt) = RuntimeStore::open_ro(&layout.runtime_db())? {
                        for p in rt.list_projects()? {
                            if !policy.allows_path(&p.root_path) {
                                continue;
                            }
                            let vp = layout.vaults_dir().join(&p.vault_file);
                            if let Some(v) = VaultStore::open_ro(&vp)? {
                                let gc_state = rt.get_gc_state(&p.project_id)?;
                                let dry_trigger = if force {
                                    GcTriggerMode::Manual
                                } else {
                                    GcTriggerMode::Cron
                                };
                                let (rdy, _) = evaluate_project_readiness_with_state(
                                    &v,
                                    &p.project_id,
                                    &p.slug,
                                    &p.root_path,
                                    &cfg,
                                    dry_trigger,
                                    force,
                                    now,
                                    &gc_state,
                                )?;
                                rows.push(rdy);
                            }
                        }
                    }
                    return Ok(serde_json::json!({
                        "dry_run": true,
                        "projects": rows,
                    }));
                }
                None
            };
            run_gc_gate_with_opts(
                layout,
                &cfg,
                &[],
                GcTriggerMode::Manual,
                force,
                target_pid.as_deref(),
            )
        }
        Commands::Diagnose {
            workspace,
            project_id,
            scope,
            days,
        } => {
            let cfg = layout.load_config_checked().0;
            let sc_opt = scope
                .as_deref()
                .map(|s| Scope::from_str(s).map_err(AppError::invalid))
                .transpose()?;
            let pid = if sc_opt == Some(Scope::Global) {
                Some(GLOBAL_PROJECT_ID.to_string())
            } else if workspace.is_some() || project_id.is_some() {
                Some(
                    resolve_target(
                        layout,
                        workspace.as_deref(),
                        project_id.as_deref(),
                        Scope::Project,
                        false,
                    )?
                    .3,
                )
            } else {
                None
            };
            op_diagnose(
                layout,
                &cfg,
                pid.as_deref(),
                &ag_mem_store::WorkspacePolicy::Unrestricted,
                days,
            )
        }
        Commands::InitProject { dir } => {
            let target = dir
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
            let marker = target.join(".ag-memory-root");
            write_file_atomic_secure(&marker, b"", 0o644)?;
            Ok(serde_json::json!({
                "initialized_project_root": target.display().to_string(),
                "marker": marker.display().to_string(),
            }))
        }
        Commands::Verify {
            memory_id,
            workspace,
            project_id,
            scope,
        } => {
            let sc = Scope::from_str(&scope).map_err(AppError::invalid)?;
            let (_, wctx, vp, pid) = resolve_target(
                layout,
                workspace.as_deref(),
                project_id.as_deref(),
                sc,
                false,
            )?;
            let root = wctx.as_ref().map(|c| c.root_path.as_str()).unwrap_or("");
            let vault = VaultStore::open_rw(&vp)?;
            let _pin_guard = if vault
                .get_memory(&memory_id)?
                .is_some_and(|m| m.memory.pinned)
            {
                Some(ag_mem_store::HumanPinGuard::acquire_verified_human()?)
            } else {
                None
            };
            let mem = op_verify(&vault, &pid, root, &memory_id)?;
            Ok(serde_json::json!({
                "action": "verified",
                "memory_id": mem.memory.id,
                "drift_status": mem.state.drift_status.as_str(),
                "verified_at": mem.state.verified_at,
            }))
        }
        Commands::Unarchive {
            memory_id,
            workspace,
            project_id,
            scope,
        } => {
            let sc = Scope::from_str(&scope).map_err(AppError::invalid)?;
            let (_, wctx, vp, pid) = resolve_target(
                layout,
                workspace.as_deref(),
                project_id.as_deref(),
                sc,
                false,
            )?;
            let root = wctx.as_ref().map(|c| c.root_path.as_str()).unwrap_or("");
            let vault = VaultStore::open_rw(&vp)?;
            let mem = op_restore(&vault, &pid, root, &memory_id)?;
            Ok(serde_json::json!({
                "action": "unarchived",
                "memory_id": mem.memory.id,
                "status": mem.memory.status.as_str(),
                "drift_status": mem.state.drift_status.as_str(),
            }))
        }
        Commands::Project { sub } => {
            let cfg = layout.load_config_checked().0;
            match sub {
                ProjectCmd::Merge { src, dst } => admin::cmd_project_merge(layout, &src, &dst, &cfg),
                ProjectCmd::PruneUnqualified { dry_run } => {
                    admin::cmd_project_prune_unqualified(layout, dry_run)
                }
            }
        }
        Commands::Memory { sub } => {
            let cfg = layout.load_config_strict()?;
            match sub {
                MemoryCmd::Transfer {
                    memory_id,
                    from,
                    to,
                    keep_pin,
                } => {
                    let src_pid = resolve_project_id_arg(layout, &from)?;
                    let dst_pid = resolve_project_id_arg(layout, &to)?;
                    let _pin_guard = if keep_pin {
                        Some(ag_mem_store::HumanPinGuard::acquire_verified_human()?)
                    } else {
                        None
                    };
                    let cli_conv_hash = [
                        "AG_MEMORY_CONV_ID",
                        "ANTIGRAVITY_CONVERSATION_ID",
                        "CONVERSATION_ID",
                    ]
                    .into_iter()
                    .find_map(|k| std::env::var(k).ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .map(|id| ag_mem_types::conv_hash(&id))
                    .unwrap_or_default();
                    let out = ag_mem_engine::op_transfer_memory(
                        layout,
                        &src_pid,
                        &dst_pid,
                        &memory_id,
                        keep_pin,
                        &WorkspacePolicy::Unrestricted,
                        &cfg,
                        &cli_conv_hash,
                    )?;
                    Ok(serde_json::to_value(out)?)
                }
            }
        }
        Commands::Wal { sub } => {
            let cfg = layout.load_config_strict()?;
            match sub {
                WalCmd::Rehome {
                    conv,
                    from,
                    to,
                    dry_run,
                } => {
                    let from_pid = from
                        .as_deref()
                        .map(|s| resolve_project_id_arg(layout, s))
                        .transpose()?;
                    let to_pid = to
                        .as_deref()
                        .map(|s| resolve_project_id_arg(layout, s))
                        .transpose()?;
                    let rt = if dry_run {
                        RuntimeStore::open_with_profile_ro(
                            &layout.runtime_db(),
                            OpenProfile::AdminRo,
                        )?
                        .ok_or_else(|| AppError::invalid("runtime.db not found"))?
                    } else {
                        RuntimeStore::open_with_profile_rw(
                            &layout.runtime_db(),
                            OpenProfile::AdminRw,
                        )?
                    };
                    let rep = ag_mem_engine::reconcile_split_wal_sessions(
                        layout,
                        &rt,
                        &WorkspacePolicy::Unrestricted,
                        &cfg,
                        now_ts(),
                        dry_run,
                        false,
                        from_pid.as_deref(),
                        to_pid.as_deref(),
                        conv.as_deref(),
                    )?;
                    Ok(serde_json::to_value(rep)?)
                }
            }
        }
        Commands::Doctor {
            fix,
            sync_sidecar,
            gitleaks,
            check_attribution,
            plugin_dir,
            source_dir,
            sidecar_dir,
        } => admin::cmd_doctor(
            layout,
            fix,
            sync_sidecar,
            gitleaks,
            check_attribution,
            plugin_dir.as_deref(),
            source_dir.as_deref(),
            sidecar_dir.as_deref(),
        ),
        Commands::Status {
            workspace,
            project_id,
            scope,
        } => {
            let cfg = layout.load_config_checked().0;
            let sc = parse_opt_scope(scope.as_deref())?;
            op_inspect_filtered(
                layout,
                &cfg,
                "status",
                workspace.as_deref(),
                project_id.as_deref(),
                sc,
                &ag_mem_store::WorkspacePolicy::Unrestricted,
                None,
                7,
                None,
                None,
                50,
                None,
            )
        }
        Commands::Audit {
            workspace,
            project_id,
            scope,
        } => {
            let cfg = layout.load_config_checked().0;
            let sc = parse_opt_scope(scope.as_deref())?;
            op_inspect_filtered(
                layout,
                &cfg,
                "audit",
                workspace.as_deref(),
                project_id.as_deref(),
                sc,
                &ag_mem_store::WorkspacePolicy::Unrestricted,
                None,
                7,
                None,
                None,
                50,
                None,
            )
        }
        Commands::Stats {
            workspace,
            project_id,
            scope,
            days,
        } => {
            let cfg = layout.load_config_checked().0;
            let sc = parse_opt_scope(scope.as_deref())?;
            op_inspect_filtered(
                layout,
                &cfg,
                "stats",
                workspace.as_deref(),
                project_id.as_deref(),
                sc,
                &ag_mem_store::WorkspacePolicy::Unrestricted,
                None,
                days,
                None,
                None,
                50,
                None,
            )
        }
        Commands::Logs {
            workspace,
            project_id,
            scope,
            days,
            level,
            component,
            limit,
        } => {
            let cfg = layout.load_config_checked().0;
            let sc = parse_opt_scope(scope.as_deref())?;
            op_inspect_filtered(
                layout,
                &cfg,
                "logs",
                workspace.as_deref(),
                project_id.as_deref(),
                sc,
                &ag_mem_store::WorkspacePolicy::Unrestricted,
                None,
                days,
                level.as_deref(),
                component.as_deref(),
                limit,
                None,
            )
        }
        Commands::Conflicts {
            workspace,
            project_id,
            scope,
        } => {
            let cfg = layout.load_config_checked().0;
            let sc = parse_opt_scope(scope.as_deref())?;
            op_inspect_filtered(
                layout,
                &cfg,
                "list_conflicts",
                workspace.as_deref(),
                project_id.as_deref(),
                sc,
                &ag_mem_store::WorkspacePolicy::Unrestricted,
                None,
                7,
                None,
                None,
                50,
                None,
            )
        }
        Commands::Search {
            query,
            workspace,
            project_id,
            scope,
            limit,
        } => {
            let cfg = layout.load_config_checked().0;
            let sc = Scope::from_str(&scope).map_err(AppError::invalid)?;
            let (resolved_scope, wctx, vp, pid) = resolve_target(
                layout,
                workspace.as_deref(),
                project_id.as_deref(),
                sc,
                false,
            )?;
            let slug = wctx
                .as_ref()
                .map(|c| c.slug.clone())
                .unwrap_or_else(|| GLOBAL_SLUG.to_string());
            let branch = wctx
                .as_ref()
                .map(|c| c.branch.clone())
                .unwrap_or_else(|| "*".to_string());
            let def_branch = wctx
                .as_ref()
                .map(|c| c.default_branch.clone())
                .unwrap_or_else(|| "main".to_string());
            let syns = SynonymsStore::new(layout.synonyms_path());
            let mut hits = Vec::new();
            if let Some(v) = VaultStore::open_ro(&vp)? {
                let opts = SearchOptions {
                    query: query.clone(),
                    current_branch: branch,
                    default_branch: def_branch,
                    include_cross_branch: resolved_scope == Scope::Global,
                    limit,
                    project_slug: slug,
                    enable_typo_fallback: true,
                    ..SearchOptions::default()
                };
                hits = search_vault(&v, &pid, &opts, &cfg, Some(&syns), now_ts())?;
            }
            if resolved_scope == Scope::Project {
                if let Some(gv) = VaultStore::open_ro(&layout.global_vault_db())? {
                    let is_browse = query.trim().is_empty();
                    let proj_has_active_fts = hits
                        .iter()
                        .any(|h| h.status == MemoryStatus::Active && h.matched_via != "typo_3gram");
                    let g_opts = SearchOptions {
                        query,
                        current_branch: "*".to_string(),
                        default_branch: "*".to_string(),
                        include_cross_branch: true,
                        limit,
                        project_slug: GLOBAL_SLUG.to_string(),
                        enable_typo_fallback: !proj_has_active_fts,
                        ..SearchOptions::default()
                    };
                    let g_hits = search_vault(
                        &gv,
                        GLOBAL_PROJECT_ID,
                        &g_opts,
                        &cfg,
                        Some(&syns),
                        now_ts(),
                    )?;
                    hits = merge_project_and_global_hits(hits, g_hits, is_browse, "relevance", limit);
                }
            }
            Ok(serde_json::json!({ "hits": hits }))
        }
        Commands::Get {
            ids,
            workspace,
            project_id,
            scope,
        } => {
            let sc = Scope::from_str(&scope).map_err(AppError::invalid)?;
            let eff_ws = if sc == Scope::Project && workspace.is_none() && project_id.is_none() {
                std::env::current_dir()
                    .ok()
                    .map(|p| p.to_string_lossy().into_owned())
            } else {
                workspace
            };
            let (pv, rp) = if sc == Scope::Project && (eff_ws.is_some() || project_id.is_some()) {
                match resolve_target(
                    layout,
                    eff_ws.as_deref(),
                    project_id.as_deref(),
                    sc,
                    false,
                ) {
                    Ok((_, wctx, vp, _)) => {
                        let rp = wctx.map(|c| c.root_path).unwrap_or_default();
                        let pv = VaultStore::open_ro(&vp)?;
                        (pv, rp)
                    }
                    Err(_) if eff_ws.is_some() && project_id.is_none() => (None, String::new()),
                    Err(e) => return Err(e),
                }
            } else {
                (None, String::new())
            };
            let gv = VaultStore::open_ro(&layout.global_vault_db())?;
            let (val, _) = op_get_ro(pv.as_ref(), gv.as_ref(), &rp, &ids, None)?;
            Ok(val)
        }
        Commands::Record {
            kind,
            title,
            summary,
            why,
            body,
            aliases,
            paths,
            symbols,
            workspace,
            project_id,
            scope,
            importance,
        } => {
            let cfg = layout.load_config_strict()?;
            let sc = Scope::from_str(&scope).map_err(AppError::invalid)?;
            let k = MemoryKind::from_str(&kind).map_err(AppError::invalid)?;
            let (resolved_scope, wctx, vp, pid) = resolve_target(
                layout,
                workspace.as_deref(),
                project_id.as_deref(),
                sc,
                true,
            )?;
            let vault = VaultStore::open_rw(&vp)?;
            let root = wctx.as_ref().map(|c| c.root_path.as_str()).unwrap_or("");
            let raw_branch = wctx.as_ref().map(|c| c.branch.as_str()).unwrap_or("*");
            let def_branch = wctx
                .as_ref()
                .map(|c| c.default_branch.as_str())
                .unwrap_or("main");
            let norm_sb = normalize_scope_branch(resolved_scope, None, raw_branch, def_branch);
            let req = RecordRequest {
                scope: resolved_scope,
                kind: k,
                status: MemoryStatus::Active,
                pinned: false,
                origin: MemoryOrigin::CliHuman,
                title,
                summary,
                why_context: why,
                body,
                search_aliases: aliases,
                paths,
                symbols,
                tags: Vec::new(),
                importance,
                confidence: 0.9,
                supersedes_id: None,
                scope_branch: Some(norm_sb),
                ..RecordRequest::default()
            };
            Ok(serde_json::to_value(op_record(
                &vault, &pid, root, def_branch, &req, &cfg,
            )?)?)
        }
        Commands::Archive {
            memory_id,
            workspace,
            project_id,
            scope,
        } => {
            let _cfg = layout.load_config_strict()?;
            let sc = Scope::from_str(&scope).map_err(AppError::invalid)?;
            let (_, _, vp, pid) = resolve_target(
                layout,
                workspace.as_deref(),
                project_id.as_deref(),
                sc,
                false,
            )?;
            let vault = VaultStore::open_rw(&vp)?;
            op_archive(&vault, &pid, &memory_id)?;
            Ok(serde_json::json!({
                "action": "archived",
                "memory_id": memory_id,
            }))
        }
        Commands::ResolveConflict {
            conflict_id,
            action,
            title,
            summary,
            why,
            body,
            aliases,
            paths,
            workspace,
            project_id,
            scope,
            keep_pin,
        } => {
            let cfg = layout.load_config_strict()?;
            let sc = Scope::from_str(&scope).map_err(AppError::invalid)?;
            let ra = ResolutionAction::from_str(&action).map_err(AppError::invalid)?;
            let _guard = if keep_pin {
                Some(ag_mem_store::HumanPinGuard::acquire_verified_human()?)
            } else {
                None
            };
            let (_, wctx, vp, pid) = resolve_target(
                layout,
                workspace.as_deref(),
                project_id.as_deref(),
                sc,
                false,
            )?;
            let root_path = wctx.as_ref().map(|c| c.root_path.as_str()).unwrap_or("");
            let def_branch = wctx
                .as_ref()
                .map(|c| c.default_branch.as_str())
                .unwrap_or("main");
            let vault = VaultStore::open_rw(&vp)?;
            let has_fields = title.is_some()
                || summary.is_some()
                || why.is_some()
                || body.is_some()
                || aliases.is_some()
                || paths.is_some();
            let res_fields = if has_fields {
                Some(ResolutionFields {
                    title,
                    summary,
                    why_context: why,
                    body,
                    search_aliases: aliases,
                    paths,
                    ..ResolutionFields::default()
                })
            } else {
                None
            };
            op_resolve_conflict(
                &vault,
                &pid,
                root_path,
                def_branch,
                &conflict_id,
                ra,
                res_fields.as_ref(),
                keep_pin,
                &cfg,
            )
        }
        Commands::Sweep {
            workspace,
            project_id,
            scope,
        } => {
            let cfg = layout.load_config_strict()?;
            let sc = Scope::from_str(&scope).map_err(AppError::invalid)?;
            let (resolved_scope, wctx, vp, pid) = resolve_target(
                layout,
                workspace.as_deref(),
                project_id.as_deref(),
                sc,
                false,
            )?;
            let root_path = wctx.as_ref().map(|c| c.root_path.as_str()).unwrap_or("");
            let def_br = if resolved_scope == Scope::Global {
                "*"
            } else {
                wctx.as_ref()
                    .map(|c| c.default_branch.as_str())
                    .unwrap_or("main")
            };
            let vault = VaultStore::open_rw(&vp)?;
            let rt_opt = if resolved_scope == Scope::Global {
                None
            } else {
                Some(RuntimeStore::open_with_profile_rw(
                    &layout.runtime_db(),
                    OpenProfile::AdminRw,
                )?)
            };
            let rep = run_tier0_sweep(
                &vault,
                rt_opt.as_ref(),
                &pid,
                root_path,
                def_br,
                &cfg,
                cfg.drift.gc_sweep_deadline_sec * 1000,
            )?;
            Ok(serde_json::to_value(rep)?)
        }
        Commands::Synonyms { sub } => {
            let cfg = layout.load_config_checked().0;
            let action = match sub {
                SynonymsCmd::Check => admin::SynonymsAction::Check,
                SynonymsCmd::Show => admin::SynonymsAction::Show,
                SynonymsCmd::Init => admin::SynonymsAction::Init,
                SynonymsCmd::Test {
                    query,
                    workspace,
                    project_id,
                    scope,
                } => admin::SynonymsAction::Test {
                    query,
                    workspace,
                    project_id,
                    scope: Scope::from_str(&scope).map_err(AppError::invalid)?,
                },
            };
            admin::cmd_synonyms(layout, action, &cfg)
        }
        Commands::Config { sub } => {
            let action = match sub {
                ConfigCmd::Show {
                    effective,
                    workspace,
                    project_id,
                } => admin::ConfigAction::Show {
                    effective,
                    workspace,
                    project_id,
                },
                ConfigCmd::Path => admin::ConfigAction::Path,
                ConfigCmd::Validate => admin::ConfigAction::Validate,
                ConfigCmd::Reset => admin::ConfigAction::Reset,
                ConfigCmd::Set { key, value } => admin::ConfigAction::Set { key, value },
                ConfigCmd::Unset { key } => admin::ConfigAction::Unset { key },
            };
            admin::cmd_config(layout, action)
        }
        Commands::Pin {
            memory_id,
            workspace,
            project_id,
            scope,
        } => {
            let sc = Scope::from_str(&scope).map_err(AppError::invalid)?;
            admin::cmd_set_pin(
                layout,
                workspace.as_deref(),
                project_id.as_deref(),
                sc,
                &memory_id,
                true,
            )
        }
        Commands::Unpin {
            memory_id,
            workspace,
            project_id,
            scope,
        } => {
            let sc = Scope::from_str(&scope).map_err(AppError::invalid)?;
            admin::cmd_set_pin(
                layout,
                workspace.as_deref(),
                project_id.as_deref(),
                sc,
                &memory_id,
                false,
            )
        }
        Commands::AddPin {
            kind,
            title,
            summary,
            why,
            body,
            aliases,
            paths,
            workspace,
            project_id,
            scope,
        } => {
            let cfg = layout.load_config_strict()?;
            let sc = Scope::from_str(&scope).map_err(AppError::invalid)?;
            let k = MemoryKind::from_str(&kind).map_err(AppError::invalid)?;
            let req = RecordRequest {
                scope: sc,
                kind: k,
                status: MemoryStatus::Active,
                pinned: true,
                origin: MemoryOrigin::CliHuman,
                title,
                summary,
                why_context: why,
                body,
                search_aliases: aliases,
                paths,
                symbols: Vec::new(),
                tags: Vec::new(),
                importance: 5,
                confidence: 1.0,
                supersedes_id: None,
                scope_branch: None,
                ..RecordRequest::default()
            };
            admin::cmd_add_pin(
                layout,
                workspace.as_deref(),
                project_id.as_deref(),
                sc,
                req,
                &cfg,
            )
        }
        Commands::ReviewPins {
            workspace,
            project_id,
            scope,
            approve,
            reject,
        } => {
            let sc = Scope::from_str(&scope).map_err(AppError::invalid)?;
            admin::cmd_review_pins(
                layout,
                workspace.as_deref(),
                project_id.as_deref(),
                sc,
                approve.as_deref(),
                reject.as_deref(),
            )
        }
        Commands::Reindex {
            workspace,
            project_id,
            scope,
            all,
        } => {
            let sc = Scope::from_str(&scope).map_err(AppError::invalid)?;
            admin::cmd_reindex(layout, workspace.as_deref(), project_id.as_deref(), sc, all)
        }
        Commands::GcPrune {
            workspace,
            project_id,
            scope,
        } => {
            let cfg = layout.load_config_strict()?;
            let sc_opt = scope
                .as_deref()
                .map(|s| Scope::from_str(s).map_err(AppError::invalid))
                .transpose()?;
            let pid = if sc_opt == Some(Scope::Global) {
                Some(GLOBAL_PROJECT_ID.to_string())
            } else if workspace.is_some() || project_id.is_some() {
                let (_, _, _, p) = resolve_target(
                    layout,
                    workspace.as_deref(),
                    project_id.as_deref(),
                    Scope::Project,
                    false,
                )?;
                Some(p)
            } else {
                None
            };
            gc_prune_all(
                layout,
                &cfg,
                pid.as_deref(),
                &ag_mem_store::WorkspacePolicy::Unrestricted,
            )
        }
        Commands::Backup {
            out,
            include_telemetry,
        } => admin::cmd_backup(layout, out.as_deref(), include_telemetry),
        Commands::Restore {
            backup_dir,
            dry_run,
            vault,
        } => {
            let _cfg = layout.load_config_strict()?;
            admin::cmd_restore(layout, &backup_dir, dry_run, vault.as_deref())
        }
        Commands::Export {
            out,
            workspace,
            project_id,
            scope,
        } => {
            let sc = Scope::from_str(&scope).map_err(AppError::invalid)?;
            admin::cmd_export(
                layout,
                workspace.as_deref(),
                project_id.as_deref(),
                sc,
                &out,
            )
        }
        Commands::Import {
            file,
            workspace,
            project_id,
            scope,
            restore_pinned,
        } => {
            let cfg = layout.load_config_strict()?;
            let sc = Scope::from_str(&scope).map_err(AppError::invalid)?;
            admin::cmd_import(
                layout,
                workspace.as_deref(),
                project_id.as_deref(),
                sc,
                &file,
                restore_pinned,
                &cfg,
            )
        }
        Commands::Install {
            source,
            target,
            binary,
            sidecar_dir,
            no_sidecar,
        } => {
            let bin = binary.unwrap_or_else(admin::default_binary_path);
            let resolved_source = match source {
                Some(s) => s,
                None => auto_detect_plugin_source(&bin)?,
            };
            admin::cmd_install_plugin(
                layout,
                &resolved_source,
                &bin,
                &target,
                sidecar_dir.as_deref(),
                no_sidecar,
            )
        }
        Commands::Hook { .. } | Commands::Mcp { .. } => unreachable!(),
    }
}

fn auto_detect_plugin_source(bin_path: &std::path::Path) -> AppResult<PathBuf> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    detect_plugin_source_from(bin_path, &cwd)
}

fn detect_plugin_source_from(
    bin_path: &std::path::Path,
    cwd: &std::path::Path,
) -> AppResult<PathBuf> {
    let resolved_bin = if bin_path.is_absolute() {
        bin_path.to_path_buf()
    } else {
        cwd.join(bin_path)
    };
    let mut exe_dirs: Vec<PathBuf> = Vec::new();
    if let Some(parent) = resolved_bin.parent().filter(|p| !p.as_os_str().is_empty()) {
        exe_dirs.push(parent.to_path_buf());
    }
    if let Ok(canon_bin) = std::fs::canonicalize(&resolved_bin) {
        if let Some(parent) = canon_bin.parent().filter(|p| !p.as_os_str().is_empty()) {
            let p = parent.to_path_buf();
            if !exe_dirs.iter().any(|existing| existing == &p) {
                exe_dirs.push(p);
            }
        }
    }

    for exe_dir in &exe_dirs {
        for rel in ["share/ag-memory", "../share/ag-memory"] {
            let candidate = exe_dir.join(rel);
            if candidate.join("plugin.json").is_file() {
                return Ok(std::fs::canonicalize(&candidate).unwrap_or(candidate));
            }
        }
    }

    if cwd.join("plugin.json").is_file() {
        return Ok(std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf()));
    }

    Err(AppError::invalid(
        "could not auto-detect plugin source directory (checked <exe_dir>/share/ag-memory, <exe_dir>/../share/ag-memory, and ./); pass --source <dir>",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_plugin_source_supports_tarball_homebrew_symlink_and_cwd() {
        let dir = tempfile::tempdir().unwrap();
        let empty_cwd = dir.path().join("empty_cwd");
        std::fs::create_dir_all(&empty_cwd).unwrap();

        // 1. Extracted GitHub Release tarball layout: <exe_dir>/share/ag-memory/plugin.json
        let tarball = dir.path().join("ag-memory-v10.1.0");
        std::fs::create_dir_all(tarball.join("share/ag-memory")).unwrap();
        let tarball_bin = tarball.join("ag-memory");
        std::fs::write(&tarball_bin, b"").unwrap();
        std::fs::write(tarball.join("share/ag-memory/plugin.json"), b"{}").unwrap();
        let detected = detect_plugin_source_from(&tarball_bin, &empty_cwd).unwrap();
        assert_eq!(
            detected,
            std::fs::canonicalize(tarball.join("share/ag-memory")).unwrap()
        );

        // 2. Relative binary name anchored to cwd resolves `<cwd>/share/ag-memory`
        let detected_rel =
            detect_plugin_source_from(std::path::Path::new("ag-memory"), &tarball).unwrap();
        assert_eq!(detected_rel, detected);
        let detected_dot_rel =
            detect_plugin_source_from(std::path::Path::new("./ag-memory"), &tarball).unwrap();
        assert_eq!(detected_dot_rel, detected);

        // 3. Symlinked binary in another directory resolves canonical tarball share/ag-memory
        let link_dir = dir.path().join("usr_local_bin");
        std::fs::create_dir_all(&link_dir).unwrap();
        let link_bin = link_dir.join("ag-memory");
        std::os::unix::fs::symlink(&tarball_bin, &link_bin).unwrap();
        let detected_link = detect_plugin_source_from(&link_bin, &empty_cwd).unwrap();
        assert_eq!(detected_link, detected);

        // 3. Homebrew prefix layout: <prefix>/bin/ag-memory + <prefix>/share/ag-memory/plugin.json
        let prefix = dir.path().join("homebrew_prefix");
        std::fs::create_dir_all(prefix.join("bin")).unwrap();
        std::fs::create_dir_all(prefix.join("share/ag-memory")).unwrap();
        let brew_bin = prefix.join("bin/ag-memory");
        std::fs::write(&brew_bin, b"").unwrap();
        std::fs::write(prefix.join("share/ag-memory/plugin.json"), b"{}").unwrap();
        let detected_brew = detect_plugin_source_from(&brew_bin, &empty_cwd).unwrap();
        assert_eq!(
            detected_brew,
            std::fs::canonicalize(prefix.join("share/ag-memory")).unwrap()
        );

        // 4. Source checkout fallback via cwd
        let checkout = dir.path().join("repo_checkout");
        std::fs::create_dir_all(&checkout).unwrap();
        std::fs::write(checkout.join("plugin.json"), b"{}").unwrap();
        let isolated_bin = dir.path().join("isolated/ag-memory");
        std::fs::create_dir_all(isolated_bin.parent().unwrap()).unwrap();
        std::fs::write(&isolated_bin, b"").unwrap();
        let detected_cwd = detect_plugin_source_from(&isolated_bin, &checkout).unwrap();
        assert_eq!(detected_cwd, std::fs::canonicalize(&checkout).unwrap());

        // 5. Missing everywhere returns actionable error
        let err = detect_plugin_source_from(&isolated_bin, &empty_cwd).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("<exe_dir>/share/ag-memory"), "unexpected err: {msg}");
        assert!(msg.contains("<exe_dir>/../share/ag-memory"), "unexpected err: {msg}");
    }
}
