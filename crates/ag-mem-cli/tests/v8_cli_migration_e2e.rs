use ag_mem_store::{ensure_data_layout, OpenProfile, RuntimeStore, TelemetryStore, VaultStore};
use ag_mem_types::{DataLayout, SCHEMA_VERSION};
use serde_json::Value;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_ag-memory")
}

fn run_json(data_dir: &std::path::Path, args: &[&str]) -> Value {
    let out = Command::new(bin())
        .arg("--data-dir")
        .arg(data_dir)
        .args(args)
        .output()
        .expect("failed to execute ag-memory binary");
    assert!(
        out.status.success(),
        "ag-memory {:?} failed (code {:?}):\nstdout: {}\nstderr: {}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    serde_json::from_slice(&out.stdout).expect("stdout must be valid JSON")
}

#[test]
fn v7_to_v8_migration_and_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let plugin_target = dir.path().join("plugin");
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();

    let layout = DataLayout::new(data_dir.clone());
    ensure_data_layout(&layout).unwrap();

    // Seed a real project vault + telemetry.db, then downgrade schema_version tags to '7'
    // and write a bloated v1 config.toml with 2 user overrides.
    let _ = run_json(
        &data_dir,
        &[
            "record",
            "--workspace",
            repo.to_str().unwrap(),
            "--kind",
            "gotcha",
            "--title",
            "Legacy v7 memory",
            "--summary",
            "Survives v7 to v8 upgrade",
            "--why",
            "Migration regression guard",
            "--aliases",
            "legacy v7 migration",
        ],
    );

    let rt = RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::AdminRw).unwrap();
    rt.conn()
        .execute_batch(
            "DROP TABLE gc_state;
             CREATE TABLE gc_state (
                project_id TEXT PRIMARY KEY,
                last_gc_at INTEGER NOT NULL DEFAULT 0,
                last_backup_at INTEGER NOT NULL DEFAULT 0,
                last_prune_at INTEGER NOT NULL DEFAULT 0,
                fail_count INTEGER NOT NULL DEFAULT 0,
                next_retry_at INTEGER NOT NULL DEFAULT 0,
                last_outcome TEXT NOT NULL DEFAULT '',
                dispatch_state TEXT NOT NULL DEFAULT 'idle',
                dispatch_conv_id TEXT NOT NULL DEFAULT '',
                dispatched_at INTEGER NOT NULL DEFAULT 0,
                dispatch_pending_before INTEGER NOT NULL DEFAULT 0,
                dispatch_committed_before INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL
             ) STRICT;
             INSERT INTO gc_state VALUES ('__global_gate__',0,500,600,0,0,'idle','','',0,0,0,700);
             INSERT INTO gc_state VALUES ('__pending_cmd_expire__',0,0,0,0,0,'ok','','',0,0,0,650);
             INSERT INTO gc_state VALUES ('maint_notice:__global__',0,0,0,0,0,'notified','','',0,0,0,660);
             UPDATE runtime_meta SET value = '7' WHERE key = 'schema_version';",
        )
        .unwrap();
    let gv = VaultStore::open_with_profile_rw(&layout.global_vault_db(), OpenProfile::AdminRw).unwrap();
    gv.conn()
        .execute(
            "UPDATE vault_meta SET value = '7' WHERE key = 'schema_version'",
            [],
        )
        .unwrap();
    let tel = TelemetryStore::open_rw(&layout.telemetry_db(), 2000).unwrap();
    tel.conn()
        .execute(
            "UPDATE telemetry_meta SET value = '7' WHERE key = 'schema_version'",
            [],
        )
        .unwrap();
    drop(rt);
    drop(gv);
    drop(tel);

    // Bloated v1 config.toml containing defaults + 2 explicit user overrides
    let v1_toml = r#"
config_version = 1

[gc]
cron = "0 */2 * * *"
batch_limit = 200
sidecar_read_only_paths = ["/Users/example/work"]

[recall]
min_cov_star = 0.30
min_score = 0.45
max_cards = 3
"#;
    std::fs::write(layout.config_path(), v1_toml).unwrap();

    // Run `install --no-sidecar` using the repo root as --source
    let source_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let inst = run_json(
        &data_dir,
        &[
            "install",
            "--source",
            source_dir.to_str().unwrap(),
            "--target",
            plugin_target.to_str().unwrap(),
            "--no-sidecar",
        ],
    );
    assert_eq!(inst["migration"]["migrated"], true);
    assert_eq!(inst["migration"]["config_compacted"], true);
    let bdir_str = inst["migration"]["pre_v8_backup"]
        .as_str()
        .expect("expected pre_v8_backup path");
    let bdir = std::path::Path::new(bdir_str);
    assert!(bdir.join("runtime.db").exists(), "pre-v8 backup must include runtime.db");
    assert!(bdir.join("telemetry.db").exists(), "pre-v8 backup must include telemetry.db");
    assert!(bdir.join("config.toml").exists(), "pre-v8 backup must include config.toml");
    assert!(
        bdir.join("vaults/__global__.db").exists(),
        "pre-v8 backup must include __global__.db"
    );
    assert!(bdir.join("backup_meta.json").exists());

    // Live DBs must be Schema v8
    let rt2 = RuntimeStore::open_ro(&layout.runtime_db()).unwrap().unwrap();
    let rt_ver: String = rt2
        .conn()
        .query_row(
            "SELECT value FROM runtime_meta WHERE key = 'schema_version'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rt_ver, SCHEMA_VERSION.to_string());

    let tel2 = TelemetryStore::open_ro(&layout.telemetry_db()).unwrap().unwrap();
    let tel_ver: String = tel2
        .conn()
        .query_row(
            "SELECT value FROM telemetry_meta WHERE key = 'schema_version'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(tel_ver, SCHEMA_VERSION.to_string());

    // Live config.toml must be compacted sparse v2 preserving ONLY the 2 user overrides
    let cfg_raw = std::fs::read_to_string(layout.config_path()).unwrap();
    assert!(cfg_raw.contains("config_version = 2"));
    assert!(cfg_raw.contains("sidecar_read_only_paths"));
    assert!(cfg_raw.contains("min_score = 0.45"));
    assert!(
        !cfg_raw.contains("min_cov_star"),
        "unchanged v1 default min_cov_star must be pruned during sparse v2 compaction:\n{cfg_raw}"
    );
    assert!(
        !cfg_raw.contains("batch_limit"),
        "unchanged v1 default batch_limit must be pruned during sparse v2 compaction:\n{cfg_raw}"
    );

    // Doctor check must be healthy
    let doc = run_json(
        &data_dir,
        &[
            "doctor",
            "--plugin-dir",
            plugin_target.to_str().unwrap(),
            "--source-dir",
            source_dir.to_str().unwrap(),
        ],
    );
    assert_eq!(doc["ok"], true, "doctor failed after v7->v8 upgrade: {doc}");
    assert_eq!(doc["schema_version"], SCHEMA_VERSION);

    // v8 `restore` MUST fail closed on a v7 vault snapshot (preventing v7/v8 split-brain)
    let mismatch_out = Command::new(bin())
        .arg("--data-dir")
        .arg(&data_dir)
        .args(["restore", bdir_str, "--dry-run"])
        .output()
        .unwrap();
    assert!(!mismatch_out.status.success());
    let mismatch_err = String::from_utf8_lossy(&mismatch_out.stderr);
    assert!(
        mismatch_err.contains("SCHEMA_MISMATCH"),
        "expected fail-closed SCHEMA_MISMATCH on v7 snapshot restore, got: {mismatch_err}"
    );

    // Full snapshot rollback verification: restore pre-v8 backup files into an isolated dir and verify v7 integrity
    let rollback_dir = dir.path().join("rollback_v7");
    std::fs::create_dir_all(rollback_dir.join("vaults")).unwrap();
    std::fs::copy(bdir.join("runtime.db"), rollback_dir.join("runtime.db")).unwrap();
    std::fs::copy(bdir.join("telemetry.db"), rollback_dir.join("telemetry.db")).unwrap();
    std::fs::copy(bdir.join("config.toml"), rollback_dir.join("config.toml")).unwrap();
    std::fs::copy(
        bdir.join("vaults/__global__.db"),
        rollback_dir.join("vaults/__global__.db"),
    )
    .unwrap();
    let rb_conn = rusqlite::Connection::open_with_flags(
        rollback_dir.join("runtime.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let rb_ver: String = rb_conn
        .query_row(
            "SELECT value FROM runtime_meta WHERE key = 'schema_version'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let rb_ok: String = rb_conn
        .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rb_ver, "7");
    assert_eq!(rb_ok, "ok");
    let rb_cfg = std::fs::read_to_string(rollback_dir.join("config.toml")).unwrap();
    assert!(rb_cfg.contains("config_version = 1"));
    assert!(rb_cfg.contains("sidecar_read_only_paths"));

    // v8 Backup v2 -> Record -> v8 Restore round-trip
    let v8_bk = dir.path().join("v8_bk");
    let _ = run_json(&data_dir, &["backup", "--out", v8_bk.to_str().unwrap()]);
    let dry = run_json(&data_dir, &["restore", v8_bk.to_str().unwrap(), "--dry-run"]);
    assert_eq!(dry["dry_run"], true);
    let rest = run_json(&data_dir, &["restore", v8_bk.to_str().unwrap()]);
    assert_eq!(rest["dry_run"], false);
    assert!(rest["restored"].as_array().is_some_and(|a| !a.is_empty()));
}

#[test]
fn v8_cli_subcommands_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let ws = repo.to_str().unwrap();

    let init = run_json(&data_dir, &["init"]);
    assert_eq!(init["schema_version"], SCHEMA_VERSION);

    // Record one memory so project is registered
    let _ = run_json(
        &data_dir,
        &[
            "record",
            "--workspace",
            ws,
            "--kind",
            "convention",
            "--title",
            "CLI e2e rule",
            "--summary",
            "Verify v8 CLI commands",
            "--why",
            "Smoke test",
            "--aliases",
            "cli e2e",
        ],
    );

    // Sparse v2 config set / show --effective / unset / reset
    let _ = run_json(&data_dir, &["config", "set", "recall.min_score", "0.46"]);
    let show = run_json(
        &data_dir,
        &["config", "show", "--effective", "--workspace", ws],
    );
    assert_eq!(show["config_version"], 2);
    assert_eq!(show["key_sources"]["recall.min_score"], "user_locked");
    let unset = run_json(&data_dir, &["config", "unset", "recall.min_score"]);
    assert_eq!(unset["removed"], true);
    let reset = run_json(&data_dir, &["config", "reset"]);
    assert_eq!(reset["config_version"], 2);
    let reset_raw = std::fs::read_to_string(data_dir.join("config.toml")).unwrap();
    assert_eq!(reset_raw, "config_version = 2\n");

    // Diagnose, gc-now --dry-run, gc-gate --trigger=manual
    let diag = run_json(&data_dir, &["diagnose", "--workspace", ws, "--days", "7"]);
    assert!(diag.get("metrics").is_some(), "diagnose missing metrics: {diag}");
    let gc_dry = run_json(&data_dir, &["gc-now", "--workspace", ws, "--dry-run"]);
    assert_eq!(gc_dry["dry_run"], true);
    let gate = run_json(&data_dir, &["gc-gate", "--trigger=manual"]);
    assert!(gate.get("status").is_some(), "gc-gate missing status: {gate}");
    assert!(
        gate.get("skip_reason_code").is_some(),
        "gc-gate missing skip_reason_code: {gate}"
    );
    assert_eq!(gate["trigger_mode"], "manual");

    // Optimizer status / freeze / unfreeze / reset
    let opt_st = run_json(&data_dir, &["optimize", "status", "--workspace", ws]);
    assert!(opt_st.is_object() || opt_st.is_array());
    let frz = run_json(&data_dir, &["optimize", "freeze", "--workspace", ws]);
    assert_eq!(frz["state"], "frozen");
    let unfrz = run_json(&data_dir, &["optimize", "unfreeze", "--workspace", ws]);
    assert_ne!(unfrz["state"], "frozen");
    let rst = run_json(&data_dir, &["optimize", "reset", "--workspace", ws]);
    assert_eq!(rst["state"], "observing");

    // Backup --include-telemetry
    let bdir = dir.path().join("bk-tel");
    let bk = run_json(
        &data_dir,
        &["backup", "--out", bdir.to_str().unwrap(), "--include-telemetry"],
    );
    assert!(bk.get("backup_dir").is_some());
    assert!(bdir.join("telemetry.db").exists());
}
