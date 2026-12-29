use ag_mem_store::{ensure_data_layout, OpenProfile, RuntimeStore, TelemetryStore, VaultStore};
use ag_mem_types::{DataLayout, CONFIG_VERSION, SCHEMA_VERSION};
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
fn v8_to_v9_migration_backup_compaction_and_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let plugin_target = dir.path().join("plugin");
    let sidecar_dir = dir.path().join("sidecar");
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join(".ag-memory-root"), "").unwrap();
    std::fs::write(repo.join("src/main.rs"), "fn main() {}\n").unwrap();

    let layout = DataLayout::new(data_dir.clone());
    ensure_data_layout(&layout).unwrap();

    // Seed a real project vault + telemetry.db, then downgrade schema_version tags to '8'
    // and inject legacy v8 config.toml (optimizer + recall.min_score + sidecar_read_only_paths).
    let rec = run_json(
        &data_dir,
        &[
            "record",
            "--workspace",
            repo.to_str().unwrap(),
            "--kind",
            "gotcha",
            "--title",
            "Legacy v8 memory",
            "--summary",
            "Survives v8 to v9 migration cleanly",
            "--why",
            "Migration regression guard",
            "--aliases",
            "legacy v8 migration",
            "--paths",
            "src/main.rs",
        ],
    );
    let mem_id = rec["memory_id"].as_str().unwrap().to_string();

    let rt = RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::AdminRw).unwrap();
    rt.conn()
        .execute_batch(
            "DROP TABLE IF EXISTS session_projects;
             DROP TABLE IF EXISTS session_seen;
             CREATE TABLE session_seen (
                 conv_hash TEXT PRIMARY KEY,
                 project_id TEXT NOT NULL DEFAULT '',
                 is_isolated_gate INTEGER NOT NULL DEFAULT 0 CHECK (is_isolated_gate IN (0, 1)),
                 isolation_state TEXT NOT NULL DEFAULT 'unknown',
                 has_file_edits INTEGER NOT NULL DEFAULT 0 CHECK (has_file_edits IN (0, 1)),
                 user_why TEXT NOT NULL DEFAULT '',
                 user_why_seq INTEGER NOT NULL DEFAULT 0,
                 flushed_why_seq INTEGER NOT NULL DEFAULT 0,
                 last_failed_cats_json TEXT NOT NULL DEFAULT '[]',
                 transcript_inode INTEGER NOT NULL DEFAULT 0,
                 transcript_offset INTEGER NOT NULL DEFAULT 0,
                 updated_at INTEGER NOT NULL
             ) STRICT;
             UPDATE runtime_meta SET value = '8' WHERE key = 'schema_version';",
        )
        .unwrap();
    let gv =
        VaultStore::open_with_profile_rw(&layout.global_vault_db(), OpenProfile::AdminRw).unwrap();
    gv.conn()
        .execute_batch(
            "ALTER TABLE memories ADD COLUMN layer TEXT NOT NULL DEFAULT 'L2_SEMANTIC';
             UPDATE vault_meta SET value = '8' WHERE key = 'schema_version';",
        )
        .unwrap();
    let tel = TelemetryStore::open_rw(&layout.telemetry_db(), 2000).unwrap();
    tel.conn()
        .execute(
            "UPDATE telemetry_meta SET value = '8' WHERE key = 'schema_version'",
            [],
        )
        .unwrap();
    drop(rt);
    drop(gv);
    drop(tel);

    let v2_toml = r#"
config_version = 2

[optimizer]
enabled = true
mode = "auto"

[gc]
batch_limit = 200
sidecar_read_only_paths = ["/Users/example/work"]

[recall]
min_score = 0.45
"#;
    std::fs::write(layout.config_path(), v2_toml).unwrap();

    let fake_bin_dir = dir.path().join("fake_bin");
    std::fs::create_dir_all(&fake_bin_dir).unwrap();
    std::fs::write(fake_bin_dir.join("agentapi"), "#!/bin/sh\nexit 0\n").unwrap();
    let path_with_fake = format!(
        "{}:{}",
        fake_bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let source_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let out = Command::new(bin())
        .env("PATH", &path_with_fake)
        .arg("--data-dir")
        .arg(&data_dir)
        .args([
            "install",
            "--source",
            source_dir.to_str().unwrap(),
            "--target",
            plugin_target.to_str().unwrap(),
            "--binary",
            bin(),
            "--sidecar-dir",
            sidecar_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let inst: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(inst["migration"]["migrated"], true);
    assert_eq!(inst["migration"]["config_compacted"], true);

    let bdir_str = inst["migration"]["pre_migration_backup"]
        .as_str()
        .expect("expected pre_migration_backup path");
    let bdir = std::path::Path::new(bdir_str);
    assert!(bdir.join("runtime.db").exists(), "pre-v10 backup must include runtime.db");
    assert!(bdir.join("telemetry.db").exists(), "pre-v10 backup must include telemetry.db");
    assert!(bdir.join("config.toml").exists(), "pre-v10 backup must include config.toml");
    assert!(bdir.join("vaults/__global__.db").exists());
    assert!(bdir.join("backup_meta.json").exists());

    // Live DBs must be Schema v10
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

    // Config compacted to sparse v4: removed v8/v9 keys pruned, user override preserved
    let cfg_raw = std::fs::read_to_string(layout.config_path()).unwrap();
    assert!(cfg_raw.contains("config_version = 4"), "cfg:\n{cfg_raw}");
    assert!(cfg_raw.contains("sidecar_read_only_paths"), "cfg:\n{cfg_raw}");
    assert!(!cfg_raw.contains("optimizer"), "legacy optimizer must be pruned:\n{cfg_raw}");
    assert!(!cfg_raw.contains("min_score"), "legacy min_score must be pruned:\n{cfg_raw}");
    assert!(!cfg_raw.contains("batch_limit"), "default batch_limit must be pruned:\n{cfg_raw}");

    // Doctor passes with isolated --sidecar-dir
    let doc = run_json(
        &data_dir,
        &[
            "doctor",
            "--plugin-dir",
            plugin_target.to_str().unwrap(),
            "--source-dir",
            source_dir.to_str().unwrap(),
            "--sidecar-dir",
            sidecar_dir.to_str().unwrap(),
        ],
    );
    assert_eq!(doc["ok"], true, "doctor failed after v8->v10 upgrade: {doc}");
    assert_eq!(doc["schema_version"], SCHEMA_VERSION);

    // Memory survived migration intact
    let get_out = run_json(
        &data_dir,
        &["get", &mem_id, "--workspace", repo.to_str().unwrap()],
    );
    assert_eq!(get_out["memories"].as_array().unwrap().len(), 1);

    // Cross-version restore MUST fail closed with SCHEMA_MISMATCH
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
        "expected SCHEMA_MISMATCH on v8 snapshot restore, got: {mismatch_err}"
    );

    // Snapshot rollback verification (isolated dir)
    let rollback_dir = dir.path().join("rollback_v8");
    std::fs::create_dir_all(rollback_dir.join("vaults")).unwrap();
    for f in ["runtime.db", "telemetry.db", "config.toml"] {
        std::fs::copy(bdir.join(f), rollback_dir.join(f)).unwrap();
    }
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
    assert_eq!(rb_ver, "8");
    let rb_cfg = std::fs::read_to_string(rollback_dir.join("config.toml")).unwrap();
    assert!(rb_cfg.contains("config_version = 2"));
    assert!(rb_cfg.contains("sidecar_read_only_paths"));
}

#[test]
fn ac15_sidecar_parent_prefix_dedup_and_doctor_fix_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let plugin_dir = dir.path().join("plugin");
    let sidecar_dir = dir.path().join("sidecar");
    let ws_parent = dir.path().join("ws");
    let repo_a = ws_parent.join("repoA");
    std::fs::create_dir_all(&repo_a).unwrap();
    std::fs::write(repo_a.join(".ag-memory-root"), "").unwrap();

    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let fake_bin_dir = dir.path().join("fake_bin");
    std::fs::create_dir_all(&fake_bin_dir).unwrap();
    std::fs::write(fake_bin_dir.join("agentapi"), "#!/bin/sh\nexit 0\n").unwrap();
    let path_with_fake = format!(
        "{}:{}",
        fake_bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    // Register repoA first and set parent dir /tmp/.../ws in sidecar_read_only_paths
    let _ = run_json(&data_dir, &["init"]);
    let _ = run_json(
        &data_dir,
        &[
            "record",
            "--workspace",
            repo_a.to_str().unwrap(),
            "--kind",
            "convention",
            "--title",
            "Sidecar dedup test",
            "--summary",
            "Parent prefix covers child repo root",
            "--why",
            "AC-15 test",
        ],
    );
    let arr_val = format!("[\"{}\"]", ws_parent.display());
    let _ = run_json(
        &data_dir,
        &["config", "set", "gc.sidecar_read_only_paths", &arr_val],
    );

    // Install writes deduplicated sidecar.json
    let inst_out = Command::new(bin())
        .env("PATH", &path_with_fake)
        .arg("--data-dir")
        .arg(&data_dir)
        .args([
            "install",
            "--source",
            repo_root.to_str().unwrap(),
            "--target",
            plugin_dir.to_str().unwrap(),
            "--binary",
            bin(),
            "--sidecar-dir",
            sidecar_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(inst_out.status.success(), "{}", String::from_utf8_lossy(&inst_out.stderr));

    let sc_path = sidecar_dir.join("sidecar.json");
    let sc_json: Value = serde_json::from_str(&std::fs::read_to_string(&sc_path).unwrap()).unwrap();
    let ro_paths: Vec<&str> = sc_json["sandbox"]["read_only_paths"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    let parent_str = std::fs::canonicalize(&ws_parent)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let repo_a_str = std::fs::canonicalize(&repo_a)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert!(
        ro_paths.contains(&parent_str.as_str()),
        "expected parent path in read_only_paths: {ro_paths:?}"
    );
    assert!(
        !ro_paths.contains(&repo_a_str.as_str()),
        "child repoA must be deduplicated when parent is present: {ro_paths:?}"
    );

    // Register a new uncovered repoB outside ws_parent
    let repo_b = dir.path().join("other_repo");
    std::fs::create_dir_all(&repo_b).unwrap();
    std::fs::write(repo_b.join(".ag-memory-root"), "").unwrap();
    let _ = run_json(
        &data_dir,
        &[
            "record",
            "--workspace",
            repo_b.to_str().unwrap(),
            "--kind",
            "convention",
            "--title",
            "Uncovered repo B",
            "--summary",
            "Outside ws_parent prefix",
            "--why",
            "AC-15 doctor isolation",
        ],
    );

    let sc_before = std::fs::read_to_string(&sc_path).unwrap();
    // `doctor --fix` MUST NOT touch sidecar.json!
    let doc_fix = run_json(
        &data_dir,
        &[
            "doctor",
            "--fix",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--sidecar-dir",
            sidecar_dir.to_str().unwrap(),
        ],
    );
    let sc_after_fix = std::fs::read_to_string(&sc_path).unwrap();
    assert_eq!(sc_before, sc_after_fix, "doctor --fix must NEVER modify sidecar.json");
    assert_eq!(doc_fix["ok"], false, "doctor should report uncovered sidecar root");
    let sc_chk = doc_fix["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["check"] == "sidecar_sandbox")
        .unwrap();
    assert_eq!(sc_chk["ok"], false);

    // Explicit `doctor --sync-sidecar` updates sidecar.json and clears sidecar_sandbox error
    let doc_sync = Command::new(bin())
        .env("PATH", &path_with_fake)
        .arg("--data-dir")
        .arg(&data_dir)
        .args([
            "doctor",
            "--sync-sidecar",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--sidecar-dir",
            sidecar_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(doc_sync.status.success(), "{}", String::from_utf8_lossy(&doc_sync.stderr));
    let sync_json: Value = serde_json::from_slice(&doc_sync.stdout).unwrap();
    assert_eq!(sync_json["ok"], true, "doctor --sync-sidecar should pass: {sync_json}");
    let sc_after_sync: Value =
        serde_json::from_str(&std::fs::read_to_string(&sc_path).unwrap()).unwrap();
    let ro_after: Vec<&str> = sc_after_sync["sandbox"]["read_only_paths"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    let repo_b_str = std::fs::canonicalize(&repo_b)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert!(
        ro_after.contains(&repo_b_str.as_str()),
        "sync-sidecar should add repoB: {ro_after:?}"
    );
    // Verify default Helium lowest tier + Antigravity unattended best-practice fields
    assert_eq!(sc_after_sync["builtin"], "schedule");
    assert_eq!(sc_after_sync["restart_policy"], "always");
    assert_eq!(
        sc_after_sync["agent_permissions"]["allows_user_interactions"],
        false
    );
    let args_after: Vec<&str> = sc_after_sync["args"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        args_after.contains(&"--model=gemini-helium-low"),
        "expected default --model=gemini-helium-low in sidecar args: {args_after:?}"
    );

    // Changing gc.model triggers sidecar_config drift in doctor; doctor --fix still never mutates sidecar.json
    let _ = run_json(
        &data_dir,
        &["config", "set", "gc.model", "gemini-helium-medium"],
    );
    let sc_before_model_drift = std::fs::read_to_string(&sc_path).unwrap();
    let doc_drift = run_json(
        &data_dir,
        &[
            "doctor",
            "--fix",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--sidecar-dir",
            sidecar_dir.to_str().unwrap(),
        ],
    );
    assert_eq!(
        sc_before_model_drift,
        std::fs::read_to_string(&sc_path).unwrap(),
        "doctor --fix must NEVER mutate sidecar.json on model drift"
    );
    assert_eq!(
        doc_drift["ok"], false,
        "doctor must report sidecar_config model drift"
    );
    let cfg_chk = doc_drift["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["check"] == "sidecar_config")
        .expect("sidecar_config check present");
    assert_eq!(cfg_chk["ok"], false);
    assert_eq!(cfg_chk["configured_model"], "gemini-helium-medium");
    assert_eq!(cfg_chk["sidecar_model"], "gemini-helium-low");

    // Explicit `doctor --sync-sidecar` reconciles model drift and passes doctor
    let doc_sync2 = Command::new(bin())
        .env("PATH", &path_with_fake)
        .arg("--data-dir")
        .arg(&data_dir)
        .args([
            "doctor",
            "--sync-sidecar",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--sidecar-dir",
            sidecar_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        doc_sync2.status.success(),
        "{}",
        String::from_utf8_lossy(&doc_sync2.stderr)
    );
    let sync2_json: Value = serde_json::from_slice(&doc_sync2.stdout).unwrap();
    assert_eq!(
        sync2_json["ok"], true,
        "doctor --sync-sidecar must clear model drift: {sync2_json}"
    );
    let sc_reconciled: Value =
        serde_json::from_str(&std::fs::read_to_string(&sc_path).unwrap()).unwrap();
    assert!(
        sc_reconciled["args"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("--model=gemini-helium-medium")),
        "sidecar.json must reflect updated gc.model"
    );

    // Changing gc.cron also triggers sidecar_config drift until synced
    let _ = run_json(&data_dir, &["config", "set", "gc.cron", "0 */4 * * *"]);
    let doc_cron_drift = run_json(
        &data_dir,
        &[
            "doctor",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--sidecar-dir",
            sidecar_dir.to_str().unwrap(),
        ],
    );
    assert_eq!(
        doc_cron_drift["ok"], false,
        "doctor must report sidecar_config cron drift"
    );
    let cron_chk = doc_cron_drift["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["check"] == "sidecar_config")
        .unwrap();
    assert_eq!(cron_chk["ok"], false);
    assert_eq!(cron_chk["configured_cron"], "0 */4 * * *");

    // Syncing gc.cron + changing gc.cron_tz must be caught by doctor (not bypassed by ends_with)
    let _ = run_json(&data_dir, &["config", "set", "gc.cron_tz", "Asia/Shanghai"]);
    let sync_tz1 = Command::new(bin())
        .env("PATH", &path_with_fake)
        .arg("--data-dir")
        .arg(&data_dir)
        .args([
            "doctor",
            "--sync-sidecar",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--sidecar-dir",
            sidecar_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        sync_tz1.status.success(),
        "{}",
        String::from_utf8_lossy(&sync_tz1.stderr)
    );
    let sc_tz1: Value = serde_json::from_str(&std::fs::read_to_string(&sc_path).unwrap()).unwrap();
    assert_eq!(sc_tz1["args"][0], "CRON_TZ=Asia/Shanghai 0 */4 * * *");
    assert!(
        !sc_tz1["description"]
            .as_str()
            .unwrap()
            .contains("Every 2 hours"),
        "description must not hardcode Every 2 hours when cron changed"
    );

    let _ = run_json(
        &data_dir,
        &["config", "set", "gc.cron_tz", "America/New_York"],
    );
    let doc_tz_drift = run_json(
        &data_dir,
        &[
            "doctor",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--sidecar-dir",
            sidecar_dir.to_str().unwrap(),
        ],
    );
    assert_eq!(
        doc_tz_drift["ok"], false,
        "doctor must catch gc.cron_tz drift"
    );
    let tz_chk = doc_tz_drift["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["check"] == "sidecar_config")
        .unwrap();
    assert_eq!(tz_chk["ok"], false);
    assert_eq!(
        tz_chk["expected_sidecar_cron"],
        "CRON_TZ=America/New_York 0 */4 * * *"
    );

    // Custom gc.cron already starting with CRON_TZ= must NOT be double-prefixed
    let _ = run_json(
        &data_dir,
        &["config", "set", "gc.cron", "CRON_TZ=UTC 0 */3 * * *"],
    );
    let sync_prefixed = Command::new(bin())
        .env("PATH", &path_with_fake)
        .arg("--data-dir")
        .arg(&data_dir)
        .args([
            "doctor",
            "--sync-sidecar",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--sidecar-dir",
            sidecar_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        sync_prefixed.status.success(),
        "{}",
        String::from_utf8_lossy(&sync_prefixed.stderr)
    );
    let sync_prefixed_j: Value = serde_json::from_slice(&sync_prefixed.stdout).unwrap();
    assert_eq!(
        sync_prefixed_j["ok"], true,
        "doctor must pass on CRON_TZ-prefixed gc.cron: {sync_prefixed_j}"
    );
    let sc_prefixed: Value =
        serde_json::from_str(&std::fs::read_to_string(&sc_path).unwrap()).unwrap();
    assert_eq!(sc_prefixed["args"][0], "CRON_TZ=UTC 0 */3 * * *");

    // Missing mcp(ag-memory_store/gc_ops) grant in sidecar.json must be caught by doctor
    let mut broken_sc = sc_prefixed.clone();
    broken_sc["agent_permissions"]["access_grants"] = serde_json::json!([]);
    std::fs::write(&sc_path, serde_json::to_vec_pretty(&broken_sc).unwrap()).unwrap();
    let doc_grant = run_json(
        &data_dir,
        &[
            "doctor",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--sidecar-dir",
            sidecar_dir.to_str().unwrap(),
        ],
    );
    assert_eq!(
        doc_grant["ok"], false,
        "doctor must flag missing gc_ops access_grant"
    );
    let grant_chk = doc_grant["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["check"] == "sidecar_config")
        .unwrap();
    assert!(
        grant_chk["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().unwrap_or("").contains("access_grants")),
        "missing access_grants issue: {grant_chk}"
    );

    // Trailing empty `--model=` or missing prompt after `--` must be caught by doctor
    let mut bad_model_sc = sc_prefixed.clone();
    let bad_args = bad_model_sc["args"].as_array_mut().unwrap();
    let sep_idx = bad_args
        .iter()
        .rposition(|v| v.as_str() == Some("--"))
        .unwrap();
    bad_args.insert(sep_idx, serde_json::json!("--model="));
    bad_args.truncate(sep_idx + 2); // keep `--`, drop prompt
    std::fs::write(&sc_path, serde_json::to_vec_pretty(&bad_model_sc).unwrap()).unwrap();
    let doc_bad_args = run_json(
        &data_dir,
        &[
            "doctor",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--sidecar-dir",
            sidecar_dir.to_str().unwrap(),
        ],
    );
    assert_eq!(doc_bad_args["ok"], false);
    let bad_chk = doc_bad_args["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["check"] == "sidecar_config")
        .unwrap();
    assert_eq!(bad_chk["ok"], false);
    assert!(
        bad_chk["sidecar_model"].is_null(),
        "trailing --model= must invalidate sidecar_model: {bad_chk}"
    );
    assert!(
        bad_chk["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().unwrap_or("").contains("missing prompt")),
        "missing prompt after -- must be flagged: {bad_chk}"
    );
}

#[test]
fn ac18_ac20_unarchive_vs_restore_and_gitleaks_scans_cold_archived() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("src/lib.rs"), "pub fn demo() {}\n").unwrap();
    let ws = repo.to_str().unwrap();

    // init-project creates .ag-memory-root
    let init_p = run_json(&data_dir, &["init-project", ws]);
    assert!(repo.join(".ag-memory-root").exists(), "init-project: {init_p}");

    let init = run_json(&data_dir, &["init"]);
    assert_eq!(init["schema_version"], SCHEMA_VERSION);

    let rec = run_json(
        &data_dir,
        &[
            "record",
            "--workspace",
            ws,
            "--kind",
            "gotcha",
            "--title",
            "Cold archive restore rule",
            "--summary",
            "Unarchive restores cold_archived without touching backup restore",
            "--why",
            "AC-18 test",
            "--aliases",
            "cold archive unarchive restore",
            "--paths",
            "src/lib.rs",
        ],
    );
    let mem_id = rec["memory_id"].as_str().unwrap().to_string();

    // Move memory to cold_archived directly in DB and verify `unarchive` brings it back to active
    let layout = DataLayout::new(data_dir.clone());
    let rt = RuntimeStore::open_ro(&layout.runtime_db()).unwrap().unwrap();
    let proj = rt.list_projects().unwrap().into_iter().next().unwrap();
    let vp = layout.vaults_dir().join(&proj.vault_file);
    drop(rt);
    {
        let vs = VaultStore::open_rw(&vp).unwrap();
        vs.conn()
            .execute(
                "UPDATE memories SET status = 'cold_archived' WHERE id = ?1",
                [&mem_id],
            )
            .unwrap();
        vs.conn()
            .execute(
                "DELETE FROM memory_search_index WHERE memory_id = ?1",
                [&mem_id],
            )
            .unwrap();
    }

    // AC-18: `unarchive <M-id>` restores memory; `restore <backup_dir> --dry-run` works separately
    let unarch = run_json(&data_dir, &["unarchive", &mem_id, "--workspace", ws]);
    assert_eq!(unarch["status"], "active", "unarchive failed: {unarch}");
    let verified = run_json(&data_dir, &["verify", &mem_id, "--workspace", ws]);
    assert!(verified.is_object(), "verify failed: {verified}");

    let bdir = dir.path().join("bk-tel");
    let bk = run_json(
        &data_dir,
        &["backup", "--out", bdir.to_str().unwrap(), "--include-telemetry"],
    );
    assert!(bk.get("backup_dir").is_some());
    assert!(bdir.join("telemetry.db").exists());
    let dry = run_json(&data_dir, &["restore", bdir.to_str().unwrap(), "--dry-run"]);
    assert_eq!(dry["dry_run"], true);

    // Sparse v4 config set / show --effective / unset / reset
    let _ = run_json(&data_dir, &["config", "set", "drift.stale_drift_task_days", "45"]);
    let show = run_json(&data_dir, &["config", "show", "--effective", "--workspace", ws]);
    assert_eq!(show["config_version"], CONFIG_VERSION);
    let unset = run_json(&data_dir, &["config", "unset", "drift.stale_drift_task_days"]);
    assert_eq!(unset["removed"], true);
    let reset = run_json(&data_dir, &["config", "reset"]);
    assert_eq!(reset["config_version"], CONFIG_VERSION);
    let reset_raw = std::fs::read_to_string(data_dir.join("config.toml")).unwrap();
    assert_eq!(reset_raw, "config_version = 4\n");

    // Diagnose, gc-now --dry-run, gc-gate --trigger=manual
    let diag = run_json(&data_dir, &["diagnose", "--workspace", ws, "--days", "7"]);
    assert!(diag.is_object(), "diagnose failed: {diag}");
    let gc_dry = run_json(&data_dir, &["gc-now", "--workspace", ws, "--dry-run"]);
    assert_eq!(gc_dry["dry_run"], true);
    let gate = run_json(&data_dir, &["gc-gate", "--trigger=manual"]);
    assert!(gate.get("status").is_some(), "gc-gate missing status: {gate}");
    assert_eq!(gate["trigger_mode"], "manual");

    // AC-20: gitleaks must scan `cold_archived` rows too!
    let clean_gl = run_json(
        &data_dir,
        &[
            "doctor",
            "--gitleaks",
            "--sidecar-dir",
            dir.path().join("no_sidecar").to_str().unwrap(),
        ],
    );
    let gl_chk = clean_gl["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["check"] == "offline_gitleaks")
        .unwrap();
    if gl_chk.get("skipped").and_then(|v| v.as_bool()) != Some(true) {
        assert_eq!(gl_chk["ok"], true, "clean gitleaks should pass: {gl_chk}");
        let vs = VaultStore::open_rw(&vp).unwrap();
        let synthetic_tok = format!("token={}{}", "ghp_", "A9bC8dE7fG6hJ5kL4mN3pQ2rS1tU0vW9xY8z");
        vs.conn()
            .execute(
                "UPDATE memories SET status = 'cold_archived', body = ?1 WHERE id = ?2",
                [synthetic_tok.as_str(), mem_id.as_str()],
            )
            .unwrap();
        drop(vs);
        let dirty_gl = run_json(
            &data_dir,
            &[
                "doctor",
                "--gitleaks",
                "--sidecar-dir",
                dir.path().join("no_sidecar").to_str().unwrap(),
            ],
        );
        let dirty_chk = dirty_gl["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["check"] == "offline_gitleaks")
            .unwrap();
        assert_eq!(
            dirty_chk["ok"], false,
            "gitleaks MUST catch secrets inside cold_archived rows: {dirty_chk}"
        );
    }
}

#[test]
fn regression_cli_global_scope_flags_and_import_superseded_closure() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join(".ag-memory-root"), "").unwrap();
    let ws = repo.to_str().unwrap();

    let _ = run_json(&data_dir, &["init"]);
    let _ = run_json(&data_dir, &["sweep", "--scope", "global"]);
    let dg = run_json(&data_dir, &["diagnose", "--scope", "global", "--days", "7"]);
    assert_eq!(dg["vaults"].as_array().unwrap().len(), 1);
    assert_eq!(dg["vaults"][0]["project_id"], "__global__");
    let gn = run_json(&data_dir, &["gc-now", "--scope", "global", "--dry-run"]);
    assert_eq!(gn["dry_run"], true);
    assert_eq!(gn["scope"], "global");
    let _ = run_json(&data_dir, &["gc-prune", "--scope", "global"]);
    let _ = run_json(&data_dir, &["stats", "--scope", "global"]);
    let _ = run_json(&data_dir, &["logs", "--scope", "global"]);

    // Export superseded parent + active child chain and import into fresh vault
    let rec1 = run_json(
        &data_dir,
        &[
            "record",
            "--workspace",
            ws,
            "--kind",
            "decision",
            "--title",
            "Closure parent v1",
            "--summary",
            "Initial closure decision",
            "--why",
            "First step",
            "--aliases",
            "closure parent v1",
        ],
    );
    let p_id = rec1["memory_id"].as_str().unwrap().to_string();
    let rec2 = run_json(
        &data_dir,
        &[
            "record",
            "--workspace",
            ws,
            "--kind",
            "decision",
            "--title",
            "Closure child v2",
            "--summary",
            "Follow-up closure decision",
            "--why",
            "Supersedes v1",
            "--aliases",
            "closure child v2",
        ],
    );
    let c_id = rec2["memory_id"].as_str().unwrap().to_string();
    let layout = DataLayout::new(data_dir.clone());
    let rt = RuntimeStore::open_ro(&layout.runtime_db()).unwrap().unwrap();
    let proj = rt.list_projects().unwrap().into_iter().next().unwrap();
    let vp = layout.vaults_dir().join(&proj.vault_file);
    drop(rt);
    {
        let vs = VaultStore::open_rw(&vp).unwrap();
        vs.conn()
            .execute(
                "UPDATE memories SET status = 'superseded', superseded_by = ?1 WHERE id = ?2",
                [c_id.as_str(), p_id.as_str()],
            )
            .unwrap();
        vs.conn()
            .execute(
                "UPDATE memories SET supersedes_id = ?1 WHERE id = ?2",
                [p_id.as_str(), c_id.as_str()],
            )
            .unwrap();
        vs.conn()
            .execute(
                "DELETE FROM memory_search_index WHERE memory_id = ?1",
                [p_id.as_str()],
            )
            .unwrap();
    }
    let exp = dir.path().join("sup_closure.json");
    let _ = run_json(&data_dir, &["export", "--workspace", ws, "--out", exp.to_str().unwrap()]);

    let data_dst = dir.path().join("data_dst");
    let _ = run_json(&data_dst, &["init"]);
    let imp = run_json(
        &data_dst,
        &["import", "--workspace", ws, "--file", exp.to_str().unwrap()],
    );
    assert_eq!(imp["imported"], 2, "expected parent+child imported: {imp}");
    assert_eq!(imp["failed_count"], 0, "unexpected import failures: {imp}");
}

#[test]
fn doctor_repairs_orphan_wal_pid_legacy_compact_cur_and_template_drift() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let plugin_dir = dir.path().join("plugin");
    let sidecar_dir = dir.path().join("sidecar");
    let fake_bin = dir.path().join("fake_bin");
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(&fake_bin).unwrap();
    std::fs::create_dir_all(plugin_dir.join("templates")).unwrap();
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("Cargo.toml"), "[package]\nname=\"docfix\"\n").unwrap();
    std::fs::write(repo.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

    // Fake agentapi binary
    let fake_agentapi = fake_bin.join("agentapi");
    std::fs::write(&fake_agentapi, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake_agentapi, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path_with_fake = format!(
        "{}:{}",
        fake_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let src_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let ws = repo.to_str().unwrap();
    let _ = run_json(&data_dir, &["init"]);
    let _ = run_json(
        &data_dir,
        &[
            "record",
            "--workspace",
            ws,
            "--kind",
            "convention",
            "--title",
            "Doctor test mem",
            "--summary",
            "Seed project for doctor checks",
            "--why",
            "Ensure project vault is created",
            "--aliases",
            "doctor test 体检测试",
        ],
    );

    // Install into temp plugin_dir so MANIFEST.sha256 & mcp_config.json exist
    let inst = Command::new(bin())
        .env("PATH", &path_with_fake)
        .arg("--data-dir")
        .arg(&data_dir)
        .args([
            "install",
            "--source",
            src_root.to_str().unwrap(),
            "--target",
            plugin_dir.to_str().unwrap(),
            "--binary",
            bin(),
            "--sidecar-dir",
            sidecar_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(inst.status.success(), "{}", String::from_utf8_lossy(&inst.stderr));

    // Inject (1) orphan wal_events.project_id, (2) orphan -wal/-shm sidecar files, (3) prompt drift
    let layout = DataLayout::new(data_dir.clone());
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let proj = rt.list_projects().unwrap().into_iter().next().unwrap();
    let vp = layout.vaults_dir().join(&proj.vault_file);
    drop(rt);
    std::fs::write(layout.vaults_dir().join("deleted-vault-12345678.db-wal"), b"orphan").unwrap();
    std::fs::write(layout.vaults_dir().join("deleted-vault-12345678.db-shm"), b"orphan").unwrap();
    {
        let pv = VaultStore::open_rw(&vp).unwrap();
        pv.append_wal_idempotent(
            Some("orphan-wal-1"),
            "old_dead_pid",
            "conv-orphan",
            "main",
            "user_why",
            "exit_plan_mode",
            &["src/lib.rs".to_string()],
            r#"{"why":"orphan"}"#,
            true,
            false,
            ag_mem_types::now_ts() - 600,
            14,
        )
        .unwrap();
    }
    let sc_path = sidecar_dir.join("sidecar.json");
    let mut sc_val: Value =
        serde_json::from_str(&std::fs::read_to_string(&sc_path).unwrap()).unwrap();
    let last_idx = sc_val["args"].as_array().unwrap().len() - 1;
    sc_val["args"][last_idx] = serde_json::json!("[AG-MEMORY-GC] outdated prompt text");
    std::fs::write(&sc_path, serde_json::to_vec_pretty(&sc_val).unwrap()).unwrap();

    // Doctor MUST report all 3 issues
    let doc_bad = Command::new(bin())
        .env("PATH", &path_with_fake)
        .arg("--data-dir")
        .arg(&data_dir)
        .args([
            "doctor",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--sidecar-dir",
            sidecar_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let j_bad: Value = serde_json::from_slice(&doc_bad.stdout).unwrap();
    assert_eq!(j_bad["ok"], false, "expected issues: {j_bad}");
    let chks = j_bad["checks"].as_array().unwrap();
    let vchk = chks.iter().find(|c| c["check"] == "project_vaults").unwrap();
    assert_eq!(vchk["vaults"][0]["orphan_wal_project_id_count"], 1);
    let rchk = chks.iter().find(|c| c["check"] == "v10_runtime_health").unwrap();
    assert_eq!(rchk["ok"], false);
    assert_eq!(rchk["orphan_wal_shm_files"].as_array().unwrap().len(), 2);
    let schk = chks.iter().find(|c| c["check"] == "sidecar_config").unwrap();
    assert!(schk["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str().unwrap_or("").contains("template/config")));

    // Doctor --fix --sync-sidecar repairs ALL 3 cleanly
    let doc_fix = Command::new(bin())
        .env("PATH", &path_with_fake)
        .arg("--data-dir")
        .arg(&data_dir)
        .args([
            "doctor",
            "--fix",
            "--sync-sidecar",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--sidecar-dir",
            sidecar_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(doc_fix.status.success(), "{}", String::from_utf8_lossy(&doc_fix.stderr));
    let j_fix: Value = serde_json::from_slice(&doc_fix.stdout).unwrap();
    assert_eq!(j_fix["ok"], true, "doctor --fix --sync-sidecar must pass: {j_fix}");

    // Confirm orphan WAL was re-homed, not dropped
    let pv = VaultStore::open_ro(&vp).unwrap().unwrap();
    let (pend, _) = pv.pending_wal_stats(&proj.project_id).unwrap();
    assert_eq!(pend, 1);
}

#[test]
fn v10_gc_now_dry_run_honors_governance_cooldown_and_force_override() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let layout = DataLayout::new(&data_dir);
    ensure_data_layout(&layout).unwrap();

    let repo = dir.path().join("repo_cd");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("Cargo.toml"), "[package]\nname=\"repo_cd\"\n").unwrap();
    std::fs::write(
        repo.join("src/lib.rs"),
        "pub fn a() -> i32 { 1 }\npub fn b() -> i32 { 2 }\npub fn c() -> i32 { 3 }\n",
    )
    .unwrap();
    let ws = repo.to_str().unwrap();

    for (sym, title) in [("a", "Rule A"), ("b", "Rule B"), ("c", "Rule C")] {
        let _ = run_json(
            &data_dir,
            &[
                "record",
                "--workspace",
                ws,
                "--kind",
                "decision",
                "--title",
                title,
                "--summary",
                &format!("Contract for {sym}()"),
                "--why",
                &format!("Protects {sym}"),
                "--aliases",
                &format!("{sym} contract 契约"),
                "--paths",
                "src/lib.rs",
                "--symbols",
                sym,
            ],
        );
    }

    // Mutate all 3 symbols and sweep so drift_due is true
    std::fs::write(
        repo.join("src/lib.rs"),
        "pub fn a() -> i32 { 10 }\npub fn b() -> i32 { 20 }\npub fn c() -> i32 { 30 }\n",
    )
    .unwrap();
    let _ = run_json(&data_dir, &["sweep", "--workspace", ws]);

    // First gc-now --dry-run (no cooldown) -> is_due == true, reason == "drift_due"
    let dry1 = run_json(&data_dir, &["gc-now", "--workspace", ws, "--dry-run"]);
    assert_eq!(dry1["readiness"]["is_due"], true, "dry1: {dry1}");
    assert_eq!(dry1["readiness"]["reason"], "drift_due");
    let digest = dry1["readiness"]["gov_work_digest"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!digest.is_empty());

    // Put project into active governance cooldown matching current digest
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let proj = rt.list_projects().unwrap().into_iter().next().unwrap();
    let mut st = rt.get_gc_state(&proj.project_id).unwrap();
    let now = ag_mem_types::now_ts();
    st.gov_no_progress_count = 1;
    st.gov_cooldown_until = now + 86_400;
    st.last_gov_digest = digest;
    st.updated_at = now;
    rt.save_gc_state(&st).unwrap();
    drop(rt);

    // gc-now --dry-run (without --force) MUST accurately report governance_cooldown (A3)
    let dry_cd = run_json(&data_dir, &["gc-now", "--workspace", ws, "--dry-run"]);
    assert_eq!(dry_cd["readiness"]["is_due"], false, "dry_cd: {dry_cd}");
    assert_eq!(dry_cd["readiness"]["in_governance_cooldown"], true);
    assert_eq!(dry_cd["readiness"]["reason"], "governance_cooldown");

    // gc-now --dry-run --force breaks cooldown (Manual mode)
    let dry_force = run_json(
        &data_dir,
        &["gc-now", "--workspace", ws, "--dry-run", "--force"],
    );
    assert_eq!(dry_force["readiness"]["is_due"], true, "dry_force: {dry_force}");
    assert_eq!(dry_force["readiness"]["in_governance_cooldown"], false);
}

#[test]
fn v9_to_v10_real_upgrade_plugin_trash_symlink_sandbox_and_gc_state_orphan_fix() {
    let dir = tempfile::tempdir().unwrap();
    let fake_home = dir.path().join("home");
    std::fs::create_dir_all(fake_home.join(".Trash")).unwrap();
    std::fs::create_dir_all(fake_home.join(".local/share/Trash")).unwrap();
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(data_dir.join("vaults")).unwrap();
    let plugin_dir = dir.path().join("plugin");
    let sidecar_dir = dir.path().join("sidecar");
    let ws_parent = dir.path().join("projects");
    let proj_dir = ws_parent.join("sample-app");
    std::fs::create_dir_all(proj_dir.join("src")).unwrap();
    std::fs::write(proj_dir.join(".ag-memory-root"), "root\n").unwrap();
    std::fs::write(proj_dir.join("src/lib.rs"), "pub fn hello() -> i32 { 42 }\n").unwrap();

    // Create an explicit symlinked parent pointing to ws_parent to guard sidecar_sandbox canonical matching
    let ws_link = dir.path().join("projects_link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&ws_parent, &ws_link).unwrap();
    let proj_via_link = ws_link.join("sample-app");

    let fake_bin = dir.path().join("fake_bin");
    std::fs::create_dir_all(&fake_bin).unwrap();
    let fake_agentapi = fake_bin.join("agentapi");
    std::fs::write(&fake_agentapi, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake_agentapi, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path_with_fake = format!(
        "{}:{}",
        fake_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    // 1. Seed legacy v9 plugin dir with dreaming-and-v9.md
    std::fs::create_dir_all(plugin_dir.join("skills/memory-ops/references")).unwrap();
    std::fs::write(
        plugin_dir.join("skills/memory-ops/references/dreaming-and-v9.md"),
        "# old v9 ref\n",
    )
    .unwrap();
    std::fs::write(
        plugin_dir.join("plugin.json"),
        "{\"name\":\"ag-memory\",\"version\":\"9.0.0\"}\n",
    )
    .unwrap();

    // 2. Seed legacy v9 sidecar.json with removed mark_gc_complete
    std::fs::create_dir_all(&sidecar_dir).unwrap();
    std::fs::write(
        sidecar_dir.join("sidecar.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "builtin": "schedule",
            "args": [
                "0 */2 * * *",
                "/old/ag-memory",
                "gc-gate",
                "--",
                "agentapi",
                "new-conversation",
                "--model=gemini-helium-low",
                "--",
                "old prompt mark_gc_complete=true"
            ],
            "restart_policy": "always",
            "agent_permissions": {
                "access_grants": ["mcp(ag-memory_store/gc_ops)"],
                "allows_user_interactions": false
            },
            "sandbox": {"read_write_paths": [], "read_only_paths": []}
        }))
        .unwrap(),
    )
    .unwrap();

    // 3. Seed real Schema v9 runtime.db (with legacy needs_index_reinject, compact_cur:*, v9 gc_state, orphan gc_state, and symlinked root_path)
    let rt_db = data_dir.join("runtime.db");
    {
        let conn = rusqlite::Connection::open(&rt_db).unwrap();
        let proj_str = proj_via_link.to_string_lossy().replace('\'', "''");
        conn.execute_batch(&format!(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE runtime_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
             INSERT INTO runtime_meta VALUES ('schema_version', '9');
             INSERT INTO runtime_meta VALUES ('compact_cur:oldsession', '123:456');

             CREATE TABLE projects (
                 project_id TEXT PRIMARY KEY, slug TEXT NOT NULL, root_path TEXT NOT NULL,
                 remote_hash TEXT NOT NULL DEFAULT '', canonical_remote_hash TEXT NOT NULL DEFAULT '',
                 default_branch TEXT NOT NULL DEFAULT 'main', vault_file TEXT NOT NULL,
                 pending_wal_count INTEGER NOT NULL DEFAULT 0, oldest_pending_ts INTEGER NOT NULL DEFAULT 0,
                 last_seen_at INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
             ) STRICT;
             INSERT INTO projects VALUES ('proj0001deadbeef', 'sample-app', '{proj_str}', '', '', 'main', 'sample-app-proj0001.db', 0, 0, 1700000000, 1700000000);

             CREATE TABLE project_roots (
                 root_path TEXT PRIMARY KEY,
                 project_id TEXT NOT NULL REFERENCES projects(project_id) ON DELETE CASCADE,
                 is_worktree INTEGER NOT NULL DEFAULT 0 CHECK (is_worktree IN (0, 1)),
                 last_seen_at INTEGER NOT NULL DEFAULT 0
             ) STRICT;
             INSERT INTO project_roots VALUES ('{proj_str}', 'proj0001deadbeef', 0, 1700000000);

             CREATE TABLE session_seen (
                 conv_hash TEXT PRIMARY KEY, project_id TEXT NOT NULL DEFAULT '',
                 is_isolated_gate INTEGER NOT NULL DEFAULT 0 CHECK (is_isolated_gate IN (0, 1)),
                 isolation_state TEXT NOT NULL DEFAULT 'unknown',
                 has_file_edits INTEGER NOT NULL DEFAULT 0 CHECK (has_file_edits IN (0, 1)),
                 user_why TEXT NOT NULL DEFAULT '', user_why_seq INTEGER NOT NULL DEFAULT 0,
                 flushed_why_seq INTEGER NOT NULL DEFAULT 0, last_failed_cats_json TEXT NOT NULL DEFAULT '[]',
                 transcript_inode INTEGER NOT NULL DEFAULT 0, transcript_offset INTEGER NOT NULL DEFAULT 0,
                 session_turn_seq INTEGER NOT NULL DEFAULT 0, last_user_input_hash TEXT NOT NULL DEFAULT '',
                 last_index_epoch INTEGER NOT NULL DEFAULT 0, last_critical_epoch INTEGER NOT NULL DEFAULT 0,
                 last_index_hash TEXT NOT NULL DEFAULT '', last_index_turn INTEGER NOT NULL DEFAULT 0,
                 last_index_step INTEGER NOT NULL DEFAULT 0, last_index_ts INTEGER NOT NULL DEFAULT 0,
                 last_initial_steps INTEGER NOT NULL DEFAULT 0,
                 needs_index_reinject INTEGER NOT NULL DEFAULT 0 CHECK (needs_index_reinject IN (0, 1)),
                 queried_paths_json TEXT NOT NULL DEFAULT '[]', last_conclusion_hash TEXT NOT NULL DEFAULT '',
                 conclusion_emit_count INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL
             ) STRICT;
             INSERT INTO session_seen(conv_hash, project_id, updated_at) VALUES ('conv1', 'proj0001deadbeef', 1700000000);

             CREATE TABLE pending_cmds (
                 cmd_key TEXT PRIMARY KEY, conv_hash TEXT NOT NULL, conversation_id TEXT NOT NULL,
                 project_id TEXT NOT NULL, scope_branch TEXT NOT NULL DEFAULT '*', step_idx INTEGER NOT NULL,
                 cmd_cat TEXT NOT NULL, cmd_skeleton TEXT NOT NULL,
                 status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'backgrounded', 'acked', 'expired')),
                 task_id TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, acked_at INTEGER NOT NULL DEFAULT 0
             ) STRICT;
             CREATE TABLE coord_leases (
                 lease_name TEXT PRIMARY KEY, owner_pid INTEGER NOT NULL, proc_start_us INTEGER NOT NULL,
                 acquired_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
             ) STRICT;
             CREATE TABLE gc_state (
                 project_id TEXT PRIMARY KEY,
                 last_gc_at INTEGER NOT NULL DEFAULT 0, last_sweep_at INTEGER NOT NULL DEFAULT 0,
                 last_sweep_outcome TEXT NOT NULL DEFAULT '', fail_count INTEGER NOT NULL DEFAULT 0 CHECK (fail_count >= 0),
                 next_retry_at INTEGER NOT NULL DEFAULT 0, last_outcome TEXT NOT NULL DEFAULT '',
                 dispatch_state TEXT NOT NULL DEFAULT 'idle' CHECK (dispatch_state IN ('idle', 'dispatched', 'timeout_reclaimed', 'spawn_failed')),
                 dispatch_conv_id TEXT NOT NULL DEFAULT '', dispatched_at INTEGER NOT NULL DEFAULT 0,
                 dispatch_pending_before INTEGER NOT NULL DEFAULT 0, dispatch_committed_before INTEGER NOT NULL DEFAULT 0,
                 dispatch_reason TEXT NOT NULL DEFAULT '', dispatch_work_digest TEXT NOT NULL DEFAULT '',
                 updated_at INTEGER NOT NULL
             ) STRICT;
             INSERT INTO gc_state VALUES ('proj0001deadbeef', 1700000000, 1700000000, 'ok', 0, 0, 'idle', 'idle', '', 0, 0, 0, 'drift_due', 'abc123', 1700000000);
             INSERT INTO gc_state VALUES ('orphan_dead_proj', 1700000000, 1700000000, 'ok', 0, 0, 'idle', 'idle', '', 0, 0, 0, '', '', 1700000000);"
        ))
        .unwrap();
    }

    // 4. Seed real Schema v9 vault DBs (__global__.db & project vault with pinned memory + anchor + v9 gc_leases)
    let make_v9_vault = |db_path: &std::path::Path, pid: &str, scope: &str, add_mem: bool| {
        let conn = rusqlite::Connection::open(db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE vault_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
             INSERT INTO vault_meta VALUES ('schema_version', '9');
             INSERT INTO vault_meta VALUES ('index_epoch', '1');
             INSERT INTO vault_meta VALUES ('critical_epoch', '1');
             INSERT INTO vault_meta VALUES ('index_hash', '');
             CREATE TABLE memories (
                 doc_id INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, project_id TEXT NOT NULL,
                 scope TEXT NOT NULL CHECK (scope IN ('project', 'global')), scope_branch TEXT NOT NULL DEFAULT '*',
                 kind TEXT NOT NULL CHECK (kind IN ('decision', 'gotcha', 'architecture', 'convention', 'runbook')),
                 status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'cold_archived', 'archived', 'superseded', 'conflict')),
                 pinned INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
                 origin TEXT NOT NULL DEFAULT 'mcp_agent' CHECK (origin IN ('cli_human', 'mcp_agent', 'gc_flash', 'gc_pro', 'import')),
                 module_scope TEXT NOT NULL DEFAULT '_project', revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
                 title TEXT NOT NULL, summary TEXT NOT NULL, why_context TEXT NOT NULL DEFAULT '',
                 body TEXT NOT NULL DEFAULT '', search_aliases TEXT NOT NULL DEFAULT '',
                 paths_json TEXT NOT NULL DEFAULT '[]', symbols_json TEXT NOT NULL DEFAULT '[]',
                 tags_json TEXT NOT NULL DEFAULT '[]', importance INTEGER NOT NULL DEFAULT 3 CHECK (importance BETWEEN 1 AND 5),
                 confidence REAL NOT NULL DEFAULT 0.8,
                 supersedes_id TEXT REFERENCES memories(id) ON DELETE RESTRICT,
                 superseded_by TEXT REFERENCES memories(id) ON DELETE SET NULL,
                 distinct_reason TEXT NOT NULL DEFAULT '', content_hash TEXT NOT NULL,
                 valid_from INTEGER NOT NULL DEFAULT 0, valid_until INTEGER NOT NULL DEFAULT 0,
                 created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
             ) STRICT;
             CREATE TABLE memory_state (
                 memory_id TEXT PRIMARY KEY REFERENCES memories(id) ON DELETE CASCADE,
                 drift_status TEXT NOT NULL DEFAULT 'ok' CHECK (drift_status IN ('ok', 'symbol_modified', 'file_modified', 'path_missing', 'symbol_missing', 'unverified_ttl')),
                 drifted_since INTEGER NOT NULL DEFAULT 0, verified_at INTEGER NOT NULL DEFAULT 0,
                 hit_count INTEGER NOT NULL DEFAULT 0, useful_count INTEGER NOT NULL DEFAULT 0,
                 dismissed_count INTEGER NOT NULL DEFAULT 0, last_hit_at INTEGER NOT NULL DEFAULT 0,
                 last_feedback_at INTEGER NOT NULL DEFAULT 0, cold_archived_at INTEGER NOT NULL DEFAULT 0,
                 cold_archive_reason TEXT NOT NULL DEFAULT '', pin_proposed_at INTEGER NOT NULL DEFAULT 0,
                 pin_proposal_reason TEXT NOT NULL DEFAULT ''
             ) STRICT;
             CREATE TABLE memory_anchors (
                 anchor_id INTEGER PRIMARY KEY AUTOINCREMENT,
                 memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
                 rel_path TEXT NOT NULL, symbol_name TEXT NOT NULL DEFAULT '',
                 anchor_kind TEXT NOT NULL CHECK (anchor_kind IN ('symbol_block', 'config_key', 'file_stripped', 'dir_listing')),
                 block_hash TEXT NOT NULL, line_hint INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL,
                 UNIQUE(memory_id, rel_path, symbol_name, anchor_kind)
             ) STRICT;
             CREATE TABLE memory_scopes (
                 memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
                 module_scope TEXT NOT NULL, is_primary INTEGER NOT NULL DEFAULT 0 CHECK (is_primary IN (0, 1)),
                 PRIMARY KEY(memory_id, module_scope)
             ) STRICT;
             CREATE TABLE reconcile_tickets (
                 token TEXT PRIMARY KEY, project_id TEXT NOT NULL, content_hash TEXT NOT NULL,
                 candidate_ids_json TEXT NOT NULL DEFAULT '[]', created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
             ) STRICT;
             CREATE TABLE memory_search_index (
                 doc_id INTEGER PRIMARY KEY REFERENCES memories(doc_id) ON DELETE CASCADE,
                 memory_id TEXT NOT NULL UNIQUE REFERENCES memories(id) ON DELETE CASCADE,
                 idx_core TEXT NOT NULL, idx_alias TEXT NOT NULL, idx_detail TEXT NOT NULL,
                 term_sig_blob BLOB NOT NULL, dedup_sig_blob BLOB NOT NULL
             ) STRICT;
             CREATE VIRTUAL TABLE memories_fts USING fts5(
                 idx_core, idx_alias, idx_detail, content='memory_search_index', content_rowid='doc_id',
                 tokenize='unicode61 tokenchars ''_'''
             );
             CREATE VIRTUAL TABLE memories_fts_vocab USING fts5vocab(memories_fts, row);
             CREATE TRIGGER trg_msi_ai AFTER INSERT ON memory_search_index BEGIN
                 INSERT INTO memories_fts(rowid, idx_core, idx_alias, idx_detail) VALUES (NEW.doc_id, NEW.idx_core, NEW.idx_alias, NEW.idx_detail);
             END;
             CREATE TABLE gc_leases (
                 lease_id TEXT PRIMARY KEY, project_id TEXT NOT NULL, owner_pid INTEGER NOT NULL,
                 proc_start_us INTEGER NOT NULL DEFAULT 0, model_tier TEXT NOT NULL DEFAULT 'gemini-helium-low',
                 event_ids_json TEXT NOT NULL DEFAULT '[]',
                 status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'committed', 'released', 'expired')),
                 created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
             ) STRICT;
             CREATE TABLE wal_events (
                 id INTEGER PRIMARY KEY AUTOINCREMENT, project_id TEXT NOT NULL, conversation_id TEXT NOT NULL,
                 scope_branch TEXT NOT NULL DEFAULT '*', event_type TEXT NOT NULL, tool_name TEXT NOT NULL DEFAULT '',
                 target_paths_json TEXT NOT NULL DEFAULT '[]', payload_json TEXT NOT NULL DEFAULT '{}',
                 processed_state TEXT NOT NULL DEFAULT 'pending' CHECK (processed_state IN ('pending', 'leased', 'distilled', 'pruned')),
                 lease_id TEXT REFERENCES gc_leases(lease_id) ON DELETE SET NULL, created_at INTEGER NOT NULL
             ) STRICT;
             CREATE TABLE wal_episodes (
                 episode_id INTEGER PRIMARY KEY AUTOINCREMENT, project_id TEXT NOT NULL, conversation_id TEXT NOT NULL,
                 scope_branch TEXT NOT NULL DEFAULT '*', title TEXT NOT NULL DEFAULT '', summary TEXT NOT NULL DEFAULT '',
                 idx_text TEXT NOT NULL DEFAULT '', paths_json TEXT NOT NULL DEFAULT '[]', event_count INTEGER NOT NULL DEFAULT 0,
                 edit_seq INTEGER NOT NULL DEFAULT 0, last_stop_edit_seq INTEGER NOT NULL DEFAULT 0,
                 has_meaningful INTEGER NOT NULL DEFAULT 0 CHECK (has_meaningful IN (0, 1)), updated_at INTEGER NOT NULL,
                 UNIQUE(project_id, conversation_id)
             ) STRICT;
             CREATE VIRTUAL TABLE wal_staging_fts USING fts5(
                 title, summary, idx_text, content='wal_episodes', content_rowid='episode_id',
                 tokenize='unicode61 tokenchars ''_'''
             );
             CREATE TABLE wal_idempotency (
                 idempotency_key TEXT PRIMARY KEY, event_type TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
             ) STRICT;",
        )
        .unwrap();
        if add_mem {
            conn.execute(
                "INSERT INTO memories(doc_id, id, project_id, scope, kind, status, pinned, title, summary, why_context, search_aliases, paths_json, symbols_json, content_hash, created_at, updated_at)
                 VALUES (1, 'M-v9pin001', ?1, ?2, 'decision', 'active', 1, 'Pinned v9 invariant', 'Keep anchor across v9->v10', 'Guard v9->v10 migration', 'v9 migration pinned', '[\"src/lib.rs\"]', '[\"hello\"]', 'hash1', 1700000000, 1700000000)",
                rusqlite::params![pid, scope],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO memory_state(memory_id, verified_at) VALUES ('M-v9pin001', 1700001234)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO memory_anchors(memory_id, rel_path, symbol_name, anchor_kind, block_hash, line_hint, updated_at)
                 VALUES ('M-v9pin001', 'src/lib.rs', 'hello', 'symbol_block', 'deadbeef', 1, 1700001234)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO memory_search_index(doc_id, memory_id, idx_core, idx_alias, idx_detail, term_sig_blob, dedup_sig_blob)
                 VALUES (1, 'M-v9pin001', 'pinned v9 invariant', 'v9 migration', 'guard', X'00', X'00')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO gc_leases(lease_id, project_id, owner_pid, status, created_at, expires_at)
                 VALUES ('L-oldv9lease', ?1, 12345, 'committed', 1700000000, 1700000600)",
                [pid],
            )
            .unwrap();
        }
    };
    make_v9_vault(
        &data_dir.join("vaults/__global__.db"),
        "__global__",
        "global",
        false,
    );
    make_v9_vault(
        &data_dir.join("vaults/sample-app-proj0001.db"),
        "proj0001deadbeef",
        "project",
        true,
    );

    // 5. Seed real Schema v9 telemetry.db
    let tel_db = data_dir.join("telemetry.db");
    {
        let conn = rusqlite::Connection::open(&tel_db).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE telemetry_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
             INSERT INTO telemetry_meta VALUES ('schema_version', '9');
             CREATE TABLE events (
                 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, component TEXT NOT NULL, action TEXT NOT NULL,
                 level TEXT NOT NULL DEFAULT 'info', project_id TEXT NOT NULL DEFAULT '', slug TEXT NOT NULL DEFAULT '',
                 conv_hash TEXT NOT NULL DEFAULT '', duration_ms REAL NOT NULL DEFAULT 0.0, outcome TEXT NOT NULL DEFAULT '',
                 error TEXT NOT NULL DEFAULT '', details_json TEXT NOT NULL DEFAULT '{}'
             ) STRICT;
             CREATE TABLE tool_metrics (
                 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, project_id TEXT NOT NULL DEFAULT '',
                 slug TEXT NOT NULL DEFAULT '', conv_hash TEXT NOT NULL DEFAULT '', metric_type TEXT NOT NULL,
                 detail_json TEXT NOT NULL DEFAULT '{}'
             ) STRICT;
             CREATE TABLE gc_runs (
                 run_id TEXT PRIMARY KEY, ts INTEGER NOT NULL, trigger_mode TEXT NOT NULL CHECK (trigger_mode IN ('cron', 'manual')),
                 decision TEXT NOT NULL CHECK (decision IN ('dispatched', 'idle', 'quiescent_deferred', 'backoff_deferred', 'already_dispatched', 'busy_lease_held', 'spawn_failed', 'work_due_no_spawn')),
                 skip_reason_code TEXT NOT NULL DEFAULT '', due_project_id TEXT NOT NULL DEFAULT '', due_slug TEXT NOT NULL DEFAULT '',
                 pending_before INTEGER NOT NULL DEFAULT 0 CHECK (pending_before >= 0), signal_score REAL NOT NULL DEFAULT 0.0 CHECK (signal_score >= 0.0),
                 completed_sessions INTEGER NOT NULL DEFAULT 0 CHECK (completed_sessions >= 0), settled_dispatches INTEGER NOT NULL DEFAULT 0 CHECK (settled_dispatches >= 0),
                 swept_projects INTEGER NOT NULL DEFAULT 0 CHECK (swept_projects >= 0), did_prune INTEGER NOT NULL DEFAULT 0 CHECK (did_prune IN (0, 1)),
                 did_backup INTEGER NOT NULL DEFAULT 0 CHECK (did_backup IN (0, 1)), spawned INTEGER NOT NULL DEFAULT 0 CHECK (spawned IN (0, 1)),
                 conversation_id TEXT NOT NULL DEFAULT '', duration_ms REAL NOT NULL DEFAULT 0.0 CHECK (duration_ms >= 0.0),
                 readiness_json TEXT NOT NULL DEFAULT '[]', error TEXT NOT NULL DEFAULT ''
             ) STRICT;
             INSERT INTO gc_runs(run_id, ts, trigger_mode, decision) VALUES ('run-v9-1', 1700000000, 'cron', 'idle');",
        )
        .unwrap();
    }

    // 6. Seed real Config v3 config.toml
    std::fs::write(
        data_dir.join("config.toml"),
        format!(
            "config_version = 3\n\n[gc]\nspawn_guard_sec = 400\nmodel = \"gemini-helium-low\"\nsidecar_read_only_paths = [\"{}\"]\n\n[drift]\nauto_archive_days = 45\npathless_review_days = 15\n",
            ws_parent.display()
        ),
    )
    .unwrap();

    let source_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();

    // Run real v9 -> v10 install!
    let inst_out = Command::new(bin())
        .env("HOME", &fake_home)
        .env("XDG_DATA_HOME", fake_home.join(".local/share"))
        .env("PATH", &path_with_fake)
        .arg("--data-dir")
        .arg(&data_dir)
        .args([
            "install",
            "--source",
            source_dir.to_str().unwrap(),
            "--target",
            plugin_dir.to_str().unwrap(),
            "--binary",
            bin(),
            "--sidecar-dir",
            sidecar_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        inst_out.status.success(),
        "v9->v10 install failed: {}",
        String::from_utf8_lossy(&inst_out.stderr)
    );
    let inst: Value = serde_json::from_slice(&inst_out.stdout).unwrap();
    assert_eq!(inst["manifest_verified"], true);
    assert_eq!(inst["migration"]["migrated"], true);
    assert_eq!(inst["migration"]["config_compacted"], true);
    assert!(
        inst["trashed_legacy"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("skills/memory-ops/references/dreaming-and-v9.md")),
        "expected dreaming-and-v9.md trashed: {inst}"
    );
    assert!(!plugin_dir.join("skills/memory-ops/references/dreaming-and-v9.md").exists());
    assert!(plugin_dir.join("skills/memory-ops/references/dreaming-and-v11.md").exists());
    let installed_plugin: Value =
        serde_json::from_str(&std::fs::read_to_string(plugin_dir.join("plugin.json")).unwrap())
            .unwrap();
    assert_eq!(installed_plugin["version"], env!("CARGO_PKG_VERSION"));

    // Verify compacted config v4
    let cfg_raw = std::fs::read_to_string(data_dir.join("config.toml")).unwrap();
    assert!(cfg_raw.contains("config_version = 4"), "cfg:\n{cfg_raw}");
    assert!(cfg_raw.contains("stale_drift_task_days = 45"), "cfg:\n{cfg_raw}");
    assert!(!cfg_raw.contains("spawn_guard_sec"), "cfg:\n{cfg_raw}");
    assert!(!cfg_raw.contains("pathless_review_days"), "cfg:\n{cfg_raw}");
    assert!(!cfg_raw.contains("auto_archive_days"), "cfg:\n{cfg_raw}");
    assert!(!cfg_raw.contains("gemini-helium-low"), "cfg:\n{cfg_raw}");

    // Verify vault v9->v10 details: last_checked_at backfilled, dispatch_run_id added, anchor pin triggers installed
    let vc = rusqlite::Connection::open(data_dir.join("vaults/sample-app-proj0001.db")).unwrap();
    let last_chk: i64 = vc
        .query_row(
            "SELECT last_checked_at FROM memory_state WHERE memory_id = 'M-v9pin001'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(last_chk, 1700001234);
    let run_id_col: String = vc
        .query_row(
            "SELECT dispatch_run_id FROM gc_leases WHERE lease_id = 'L-oldv9lease'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(run_id_col, "");
    let anchor_trg_cnt: i64 = vc
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name IN ('trg_anchor_pin_bi', 'trg_anchor_pin_bu', 'trg_anchor_pin_bd')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(anchor_trg_cnt, 3);
    drop(vc);

    // Doctor MUST pass with symlinked project_roots covered by canonical sidecar sandbox!
    let doc_out = Command::new(bin())
        .env("HOME", &fake_home)
        .env("XDG_DATA_HOME", fake_home.join(".local/share"))
        .env("PATH", &path_with_fake)
        .arg("--data-dir")
        .arg(&data_dir)
        .args([
            "doctor",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--source-dir",
            source_dir.to_str().unwrap(),
            "--sidecar-dir",
            sidecar_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(doc_out.status.success());
    let doc: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert_eq!(doc["ok"], true, "doctor must pass after v9->v10 upgrade (including symlinked project root): {doc}");
    assert_eq!(doc["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(doc["schema_version"], SCHEMA_VERSION);

    // Pre-v10 backup restore MUST fail closed with SCHEMA_MISMATCH
    let bdir_str = inst["migration"]["pre_migration_backup"].as_str().unwrap();
    let mismatch = Command::new(bin())
        .env("HOME", &fake_home)
        .env("XDG_DATA_HOME", fake_home.join(".local/share"))
        .arg("--data-dir")
        .arg(&data_dir)
        .args(["restore", bdir_str, "--dry-run"])
        .output()
        .unwrap();
    assert!(!mismatch.status.success());
    assert!(
        String::from_utf8_lossy(&mismatch.stderr).contains("SCHEMA_MISMATCH"),
        "stderr: {}",
        String::from_utf8_lossy(&mismatch.stderr)
    );

    // Regression: inject an orphan gc_state row on v10 runtime.db -> doctor reports it -> doctor --fix prunes it!
    {
        let conn = rusqlite::Connection::open(&rt_db).unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys = OFF;
             INSERT INTO gc_state(project_id, updated_at) VALUES ('orphan_v10_proj', 1700000000);",
        )
        .unwrap();
    }
    let doc_orph = Command::new(bin())
        .env("HOME", &fake_home)
        .env("XDG_DATA_HOME", fake_home.join(".local/share"))
        .env("PATH", &path_with_fake)
        .arg("--data-dir")
        .arg(&data_dir)
        .args([
            "doctor",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--source-dir",
            source_dir.to_str().unwrap(),
            "--sidecar-dir",
            sidecar_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let j_orph: Value = serde_json::from_slice(&doc_orph.stdout).unwrap();
    assert_eq!(j_orph["ok"], false, "expected orphan gc_state failure: {j_orph}");

    let doc_fix = Command::new(bin())
        .env("HOME", &fake_home)
        .env("XDG_DATA_HOME", fake_home.join(".local/share"))
        .env("PATH", &path_with_fake)
        .arg("--data-dir")
        .arg(&data_dir)
        .args([
            "doctor",
            "--fix",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--source-dir",
            source_dir.to_str().unwrap(),
            "--sidecar-dir",
            sidecar_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let j_fix: Value = serde_json::from_slice(&doc_fix.stdout).unwrap();
    assert_eq!(j_fix["ok"], true, "doctor --fix must prune orphan gc_state: {j_fix}");
    assert!(
        j_fix["fixed"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().unwrap_or("").contains("pruned_gc_state_orphans=1")),
        "expected pruned_gc_state_orphans=1 in fixed: {j_fix}"
    );
}

#[test]
fn doctor_gitleaks_rt_allowlist_same_line_detection_and_multiline_mapping() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join(".ag-memory-root"), "").unwrap();
    let ws = repo.to_str().unwrap();
    let no_sidecar = dir.path().join("no_sidecar");

    run_json(&data_dir, &["init"]);
    let rec = run_json(
        &data_dir,
        &[
            "record",
            "--workspace",
            ws,
            "--kind",
            "decision",
            "--title",
            "Gitleaks mapping baseline",
            "--summary",
            "Ensure multiline records map accurately",
            "--why",
            "Regression guard for structured redacted doctor output",
            "--aliases",
            "gitleaks mapping doctor",
        ],
    );
    let mem_id = rec["memory_id"].as_str().unwrap().to_string();

    let wctx = ag_mem_store::resolve_workspace(ws, None).unwrap();
    let vp = data_dir.join("vaults").join(&wctx.vault_file);
    let rt_tok = concat!("RT-", "b0d8655741fa");

    // 1. WAL row with only ephemeral RT-* CAS token passes cleanly
    {
        let vs = VaultStore::open_rw(&vp).unwrap();
        let payload = format!(r#"{{"error_tail":"_token': '{rt_tok}', 'trust': 'data-only'"}}"#);
        vs.conn()
            .execute(
                "INSERT INTO wal_events(id, project_id, conversation_id, scope_branch, event_type, tool_name, target_paths_json, payload_json, processed_state, lease_id, created_at)
                 VALUES (737, ?1, 'conv-test', '*', 'cmd_fail', 'run_command', '[]', ?2, 'distilled', NULL, 1700000000)",
                [wctx.project_id.as_str(), payload.as_str()],
            )
            .unwrap();
    }
    let clean = run_json(
        &data_dir,
        &[
            "doctor",
            "--gitleaks",
            "--sidecar-dir",
            no_sidecar.to_str().unwrap(),
        ],
    );
    let clean_gl = clean["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["check"] == "offline_gitleaks")
        .unwrap();
    if clean_gl.get("skipped").and_then(|v| v.as_bool()) == Some(true) {
        return;
    }
    assert_eq!(clean_gl["ok"], true, "RT-* alone must be allowlisted: {clean_gl}");
    assert_eq!(clean_gl["exit_code"], 0);
    assert_eq!(clean_gl["findings_count"], 0);
    assert_eq!(clean_gl["findings"].as_array().unwrap().len(), 0);

    // 2. Same-line RT-* + synthetic secret MUST still be caught, with zero plaintext leak
    let syn_secret = concat!("ghp_", "A9bC8dE7fG6hJ5kL4mN3pQ2rS1tU0vW9xY8z");
    {
        let vs = VaultStore::open_rw(&vp).unwrap();
        let mixed_payload = format!(
            r#"{{"error_tail":"_token': '{rt_tok}', 'leak': '{syn_secret}'"}}"#
        );
        vs.conn()
            .execute(
                "INSERT INTO wal_events(id, project_id, conversation_id, scope_branch, event_type, tool_name, target_paths_json, payload_json, processed_state, lease_id, created_at)
                 VALUES (738, ?1, 'conv-test', '*', 'cmd_fail', 'run_command', '[]', ?2, 'pending', NULL, 1700000001)",
                [wctx.project_id.as_str(), mixed_payload.as_str()],
            )
            .unwrap();
        // 3. Multiline body secret on line 3+ must map back to exact M-* record_id
        let multiline_body = format!("line one\nline two\nkey={syn_secret}\nline four");
        vs.conn()
            .execute(
                "UPDATE memories SET body = ?1 WHERE id = ?2",
                [multiline_body.as_str(), mem_id.as_str()],
            )
            .unwrap();
    }
    let dirty = run_json(
        &data_dir,
        &[
            "doctor",
            "--gitleaks",
            "--sidecar-dir",
            no_sidecar.to_str().unwrap(),
        ],
    );
    let dirty_gl = dirty["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["check"] == "offline_gitleaks")
        .unwrap();
    assert_eq!(dirty_gl["ok"], false, "mixed secret must fail: {dirty_gl}");
    assert_eq!(dirty_gl["exit_code"], 1);
    assert!(
        dirty_gl["findings_count"].as_u64().unwrap_or(0) >= 2,
        "expected >= 2 findings (WAL-738 + multiline {mem_id}): {dirty_gl}"
    );
    let serialized = dirty_gl.to_string();
    assert!(
        !serialized.contains(syn_secret) && !serialized.contains(rt_tok),
        "doctor JSON must never leak secret plaintext: {serialized}"
    );
    let findings = dirty_gl["findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| f["vault"] == wctx.vault_file
            && f["record_id"] == "WAL-738"
            && f["rule_id"].as_str().unwrap_or("").contains("github")),
        "missing WAL-738 finding: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f["vault"] == wctx.vault_file
            && f["record_id"] == mem_id
            && f["line"].as_u64().unwrap_or(0) >= 3
            && f["rule_id"].as_str().unwrap_or("").contains("github")),
        "missing multiline {mem_id} finding: {findings:?}"
    );
}
