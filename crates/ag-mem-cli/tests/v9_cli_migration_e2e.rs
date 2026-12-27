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
        .execute(
            "UPDATE runtime_meta SET value = '8' WHERE key = 'schema_version'",
            [],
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

    let bdir_str = inst["migration"]["pre_v9_backup"]
        .as_str()
        .expect("expected pre_v9_backup path");
    let bdir = std::path::Path::new(bdir_str);
    assert!(bdir.join("runtime.db").exists(), "pre-v9 backup must include runtime.db");
    assert!(bdir.join("telemetry.db").exists(), "pre-v9 backup must include telemetry.db");
    assert!(bdir.join("config.toml").exists(), "pre-v9 backup must include config.toml");
    assert!(bdir.join("vaults/__global__.db").exists());
    assert!(bdir.join("backup_meta.json").exists());

    // Live DBs must be Schema v9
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

    // Config compacted to sparse v3: removed v8 keys pruned, user override preserved
    let cfg_raw = std::fs::read_to_string(layout.config_path()).unwrap();
    assert!(cfg_raw.contains("config_version = 3"), "cfg:\n{cfg_raw}");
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
    assert_eq!(doc["ok"], true, "doctor failed after v8->v9 upgrade: {doc}");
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

    // Sparse v3 config set / show --effective / unset / reset
    let _ = run_json(&data_dir, &["config", "set", "drift.auto_archive_days", "45"]);
    let show = run_json(&data_dir, &["config", "show", "--effective", "--workspace", ws]);
    assert_eq!(show["config_version"], CONFIG_VERSION);
    let unset = run_json(&data_dir, &["config", "unset", "drift.auto_archive_days"]);
    assert_eq!(unset["removed"], true);
    let reset = run_json(&data_dir, &["config", "reset"]);
    assert_eq!(reset["config_version"], CONFIG_VERSION);
    let reset_raw = std::fs::read_to_string(data_dir.join("config.toml")).unwrap();
    assert_eq!(reset_raw, "config_version = 3\n");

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
