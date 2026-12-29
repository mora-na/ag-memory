use serde_json::Value;
use std::io::Write;
use std::process::{Command, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_ag-memory")
}

#[test]
fn cli_end_to_end_lifecycle_pin_guard_hooks_and_plugin_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let repo_dir = dir.path().join("workspace");
    std::fs::create_dir_all(repo_dir.join("src")).unwrap();
    std::fs::write(repo_dir.join(".ag-memory-root"), "").unwrap();
    std::fs::write(repo_dir.join("src/app.rs"), "pub fn run_app() {}\n").unwrap();

    // 1. init
    let out = Command::new(bin())
        .args(["--data-dir", data_dir.to_str().unwrap(), "init"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. record
    let out = Command::new(bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "record",
            "--workspace",
            repo_dir.to_str().unwrap(),
            "--kind",
            "gotcha",
            "--title",
            "Always run cargo clippy with -D warnings",
            "--summary",
            "CI rejects any clippy warnings across workspace crates",
            "--why",
            "Quality gate",
            "--aliases",
            "clippy lint 编译告警 静态检查",
            "--paths",
            "src/app.rs",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "record failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rec_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let mem_id = rec_json["memory_id"].as_str().unwrap().to_string();

    // 3. search
    let out = Command::new(bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "search",
            "静态检查告警",
            "--workspace",
            repo_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let s_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(!s_json["hits"].as_array().unwrap().is_empty());
    assert_eq!(s_json["hits"][0]["id"], mem_id);

    // 4. Non-TTY `pin` MUST be rejected with PINNED_IMMUTABLE!
    let out = Command::new(bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "pin",
            &mem_id,
            "--workspace",
            repo_dir.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(!out.status.success(), "non-TTY pin must fail");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("PINNED_IMMUTABLE"),
        "expected PINNED_IMMUTABLE, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 5. export -> reindex -> backup -> gc-prune -> doctor
    let exp_file = dir.path().join("export.json");
    for args in [
        vec![
            "export",
            "--workspace",
            repo_dir.to_str().unwrap(),
            "--out",
            exp_file.to_str().unwrap(),
        ],
        vec!["reindex", "--all"],
        vec!["backup"],
        vec!["gc-prune"],
        vec!["status", "--workspace", repo_dir.to_str().unwrap()],
        vec!["audit", "--workspace", repo_dir.to_str().unwrap()],
    ] {
        let out = Command::new(bin())
            .arg("--data-dir")
            .arg(&data_dir)
            .args(&args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "cmd {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 6. Hook piped JSON invocation (`session-start` injects 3-Zone index; `pre-invocation` is zero-search `{}`)
    let run_hook = |mode: &str, body: Value| -> Value {
        let mut hook_cmd = Command::new(bin());
        for (k, _) in std::env::vars() {
            if k.starts_with("ANTIGRAVITY_") || k == "AGENT_API" {
                hook_cmd.env_remove(&k);
            }
        }
        let mut child = hook_cmd
            .args(["--data-dir", data_dir.to_str().unwrap(), "hook", mode])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.as_mut().unwrap(), "{body}").unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "hook {mode} failed");
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let tp = dir.path().join("e2e_transcript.jsonl");
    std::fs::write(
        &tp,
        "{\"source\":\"USER\",\"type\":\"USER_INPUT\",\"content\":\"hello\"}\n",
    )
    .unwrap();
    let ss_json = run_hook(
        "session-start",
        serde_json::json!({
            "conversationId": "e2e-conv-1",
            "workspacePaths": [repo_dir.to_string_lossy()],
            "transcriptPath": tp.to_string_lossy()
        }),
    );
    let ss_msg = ss_json["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .expect("expected injected 3-Zone index on session-start");
    assert!(ss_msg.contains("<ag-memory-index "));
    assert!(ss_msg.contains(&mem_id));

    let hook_json = run_hook(
        "pre-invocation",
        serde_json::json!({
            "conversationId": "e2e-conv-1",
            "invocationNum": 0,
            "workspacePaths": [repo_dir.to_string_lossy()],
            "transcriptPath": tp.to_string_lossy(),
            "lastUserInput": "clippy 静态检查报错怎么修"
        }),
    );
    assert_eq!(
        hook_json,
        serde_json::json!({}),
        "v9 pre-invocation must be zero-search on ordinary turns: {hook_json}"
    );

    // 7. install (alias install-plugin) & doctor MANIFEST.sha256 verification + tamper detection
    let plugin_target = dir.path().join("plugin_out");
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let out = Command::new(bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "install-plugin",
            "--source",
            repo_root.to_str().unwrap(),
            "--target",
            plugin_target.to_str().unwrap(),
            "--binary",
            bin(),
            "--no-sidecar",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "install-plugin failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let doc_ok = Command::new(bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "doctor",
            "--plugin-dir",
            plugin_target.to_str().unwrap(),
            "--sidecar-dir",
            dir.path().join("no_sidecar").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(doc_ok.status.success());
    let doc_json: Value = serde_json::from_slice(&doc_ok.stdout).unwrap();
    assert_eq!(doc_json["ok"], true, "doctor should pass: {doc_json}");

    // Tamper plugin.json -> doctor MUST catch MANIFEST.sha256 mismatch!
    std::fs::write(plugin_target.join("plugin.json"), "{}\n").unwrap();
    let doc_tamper = Command::new(bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "doctor",
            "--plugin-dir",
            plugin_target.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let tamper_json: Value = serde_json::from_slice(&doc_tamper.stdout).unwrap();
    assert_eq!(
        tamper_json["ok"], false,
        "doctor must detect tampered plugin file"
    );

    // Empty MANIFEST.sha256 MUST fail doctor!
    std::fs::write(plugin_target.join("MANIFEST.sha256"), "").unwrap();
    let doc_empty = Command::new(bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "doctor",
            "--plugin-dir",
            plugin_target.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let empty_json: Value = serde_json::from_slice(&doc_empty.stdout).unwrap();
    assert_eq!(
        empty_json["ok"], false,
        "doctor must reject empty MANIFEST.sha256"
    );

    // Offline `doctor --gitleaks` live execution (passes on clean DB)
    let doc_gl = Command::new(bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "doctor",
            "--gitleaks",
            "--sidecar-dir",
            dir.path().join("no_sidecar").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(doc_gl.status.success());
    let gl_json: Value = serde_json::from_slice(&doc_gl.stdout).unwrap();
    let gl_check = gl_json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["check"] == "offline_gitleaks")
        .expect("offline_gitleaks check present");
    assert_eq!(gl_check["ok"], true, "gitleaks check failed: {gl_check}");
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn pty_anti_bypass_blocks_script_and_python_pty_even_with_clean_env() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let repo_dir = dir.path().join("pty_ws");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::write(repo_dir.join(".ag-memory-root"), "").unwrap();

    assert!(Command::new(bin())
        .args(["--data-dir", data_dir.to_str().unwrap(), "init"])
        .status()
        .unwrap()
        .success());

    let clear_agent_envs = |cmd: &mut Command| {
        for (k, _) in std::env::vars() {
            if k.starts_with("ANTIGRAVITY_")
                || k.starts_with("AG_MEMORY_")
                || k.starts_with("CLAUDE")
                || matches!(k.as_str(), "AGENT_API" | "CI" | "GITHUB_ACTIONS" | "CODEX_CI" | "MCP_SERVER")
            {
                cmd.env_remove(&k);
            }
        }
    };

    // 1. `script` PTY wrapper with ALL agent env vars stripped MUST be blocked!
    // BSD `script` (macOS) takes `-q /dev/null <cmd> <args...>`;
    // util-linux `script` (Linux) takes `-q -e -c <shell-cmd> /dev/null`.
    let add_pin_args = [
        "--data-dir",
        data_dir.to_str().unwrap(),
        "add-pin",
        "--workspace",
        repo_dir.to_str().unwrap(),
        "--kind",
        "convention",
        "--title",
        "Attempted script PTY bypass",
        "--summary",
        "Must be rejected by ancestor chain audit",
        "--why",
        "Security test",
        "--aliases",
        "pty bypass test",
    ];
    #[cfg(target_os = "macos")]
    let mut script_cmd = {
        let mut cmd = Command::new("/usr/bin/script");
        cmd.arg("-q").arg("/dev/null").arg(bin()).args(add_pin_args);
        cmd
    };
    #[cfg(target_os = "linux")]
    let mut script_cmd = {
        let sh_quote = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
        let mut parts = Vec::with_capacity(add_pin_args.len() + 1);
        parts.push(sh_quote(bin()));
        parts.extend(add_pin_args.iter().map(|a| sh_quote(a)));
        let joined = parts.join(" ");
        let mut cmd = Command::new("script");
        cmd.args(["-q", "-e", "-c", &joined, "/dev/null"]);
        cmd
    };
    clear_agent_envs(&mut script_cmd);
    script_cmd.stdin(std::process::Stdio::null());
    let script_out = script_cmd.output().unwrap();
    assert!(
        !script_out.status.success(),
        "script PTY wrapper MUST be rejected even with clean env"
    );
    let script_combined = format!(
        "{}{}",
        String::from_utf8_lossy(&script_out.stdout),
        String::from_utf8_lossy(&script_out.stderr)
    );
    assert!(
        script_combined.contains("PINNED_IMMUTABLE"),
        "expected PINNED_IMMUTABLE from script PTY, got: {script_combined}"
    );

    // 2. Python `pty.fork()` wrapper with ALL agent env vars stripped MUST be blocked!
    let py_script = r#"
import os, pty, sys
argv = sys.argv[1:]
pid, fd = pty.fork()
if pid == 0:
    os.execv(argv[0], argv)
out = bytearray()
while True:
    try:
        chunk = os.read(fd, 4096)
        if not chunk:
            break
        out.extend(chunk)
    except OSError:
        break
_, status = os.waitpid(pid, 0)
sys.stdout.write(out.decode("utf-8", "replace"))
sys.exit(os.waitstatus_to_exitcode(status))
"#;
    let mut py_cmd = Command::new("python3");
    clear_agent_envs(&mut py_cmd);
    py_cmd.stdin(std::process::Stdio::null());
    py_cmd.args([
        "-c",
        py_script,
        bin(),
        "--data-dir",
        data_dir.to_str().unwrap(),
        "add-pin",
        "--workspace",
        repo_dir.to_str().unwrap(),
        "--kind",
        "convention",
        "--title",
        "Attempted python pty.fork bypass",
        "--summary",
        "Must be rejected by ancestor chain audit",
        "--why",
        "Security test",
        "--aliases",
        "python pty bypass",
    ]);
    let py_out = py_cmd.output().unwrap();
    assert!(
        !py_out.status.success(),
        "python pty.fork() MUST be rejected even with clean env"
    );
    let py_combined = format!(
        "{}{}",
        String::from_utf8_lossy(&py_out.stdout),
        String::from_utf8_lossy(&py_out.stderr)
    );
    assert!(
        py_combined.contains("PINNED_IMMUTABLE"),
        "expected PINNED_IMMUTABLE from python pty.fork(), got: {py_combined}"
    );
}

#[test]
fn hook_cold_start_latency_benchmark_all_4_hooks() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join(".ag-memory-root"), "").unwrap();
    std::fs::write(ws.join("src/lib.rs"), "pub fn hello() {}\n").unwrap();

    assert!(Command::new(bin())
        .args(["--data-dir", data_dir.to_str().unwrap(), "init"])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "record",
            "--workspace",
            ws.to_str().unwrap(),
            "--kind",
            "gotcha",
            "--title",
            "SQLite busy timeout rule",
            "--summary",
            "Always set busy_timeout=5000",
            "--why",
            "Prevent lock errors",
            "--aliases",
            "锁冲突 sqlite busy_timeout 死锁",
            "--paths",
            "src/lib.rs",
        ])
        .status()
        .unwrap()
        .success());

    let cases: [(&str, serde_json::Value); 4] = [
        (
            "session-start",
            serde_json::json!({ "conversationId": "bench-ID", "workspacePaths": [ws.to_string_lossy()] }),
        ),
        (
            "pre-invocation",
            serde_json::json!({
                "conversationId": "bench-ID",
                "invocationNum": 0,
                "workspacePaths": [ws.to_string_lossy()],
                "lastUserInput": "数据库锁冲突怎么解决"
            }),
        ),
        (
            "post-tool-use",
            serde_json::json!({
                "conversationId": "bench-ID",
                "workspacePaths": [ws.to_string_lossy()],
                "toolCall": { "name": "edit_file", "args": { "Path": ws.join("src/lib.rs").to_string_lossy() } }
            }),
        ),
        (
            "stop",
            serde_json::json!({ "conversationId": "bench-ID", "workspacePaths": [ws.to_string_lossy()] }),
        ),
    ];

    for (mode, tpl) in cases {
        let mut durs_ms = Vec::new();
        for i in 0..8 {
            let body = tpl.to_string().replace("bench-ID", &format!("bench-{i}"));
            let t0 = std::time::Instant::now();
            let mut bench_cmd = Command::new(bin());
            for (k, _) in std::env::vars() {
                if k.starts_with("ANTIGRAVITY_") || k == "AGENT_API" {
                    bench_cmd.env_remove(&k);
                }
            }
            let mut child = bench_cmd
                .args(["--data-dir", data_dir.to_str().unwrap(), "hook", mode])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(body.as_bytes())
                .unwrap();
            let out = child.wait_with_output().unwrap();
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            assert!(out.status.success(), "hook {mode} failed");
            let _: Value = serde_json::from_slice(&out.stdout).expect("valid hook JSON output");
            durs_ms.push(ms);
        }
        durs_ms.sort_by(|a, b| a.total_cmp(b));
        let p50 = durs_ms[durs_ms.len() / 2];
        println!(
            "[BENCH] hook {mode}: min={:.2}ms p50={:.2}ms max={:.2}ms",
            durs_ms[0],
            p50,
            durs_ms[durs_ms.len() - 1]
        );
        #[cfg(not(debug_assertions))]
        assert!(
            p50 < 25.0,
            "release hook {mode} p50 regressed: {p50:.2}ms (target < 25ms)"
        );
        #[cfg(debug_assertions)]
        assert!(p50 < 250.0, "debug hook {mode} p50 too slow: {p50:.2}ms");
    }
}

#[test]
fn cli_import_reports_partial_failures_without_swallowing() {
    let dir = tempfile::tempdir().unwrap();
    let data_src = dir.path().join("data_src");
    let data_dst = dir.path().join("data_dst");
    let ws = dir.path().join("import_ws");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join(".ag-memory-root"), "").unwrap();

    assert!(Command::new(bin())
        .args(["--data-dir", data_src.to_str().unwrap(), "init"])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(bin())
        .args([
            "--data-dir",
            data_src.to_str().unwrap(),
            "record",
            "--workspace",
            ws.to_str().unwrap(),
            "--kind",
            "gotcha",
            "--title",
            "Clean importable memory",
            "--summary",
            "This entry has no secrets and must import cleanly",
            "--why",
            "Import test",
            "--aliases",
            "import clean test",
        ])
        .status()
        .unwrap()
        .success());

    let exp_file = dir.path().join("partial_import.json");
    assert!(Command::new(bin())
        .args([
            "--data-dir",
            data_src.to_str().unwrap(),
            "export",
            "--workspace",
            ws.to_str().unwrap(),
            "--out",
            exp_file.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());

    // Inject two failing memories into the exported bundle:
    // 1) A memory containing an AWS key in body (SecretDetected)
    // 2) A memory containing a GitHub PAT in title (SecretDetected + title must be redacted in report!)
    let mut bundle: Value =
        serde_json::from_str(&std::fs::read_to_string(&exp_file).unwrap()).unwrap();
    let template_item = bundle["memories"][0].clone();

    let mut bad_body = template_item.clone();
    bad_body["id"] = serde_json::json!("M-badbody001");
    bad_body["title"] = serde_json::json!("Leaked AWS key entry");
    bad_body["body"] = serde_json::json!("key=AKIAIOSFODNN7EXAMPLE");

    let mut bad_title = template_item.clone();
    bad_title["id"] = serde_json::json!("M-badtitle02");
    bad_title["title"] =
        serde_json::json!("Token ghp_1234567890abcdefghijklmnopqrstuvwxyz1234 leaked");
    bad_title["summary"] = serde_json::json!("Should be rejected and redacted");

    let mut bad_empty = template_item;
    bad_empty["id"] = serde_json::json!("M-emptytitle03");
    bad_empty["title"] = serde_json::json!("   ");
    bad_empty["summary"] = serde_json::json!("Empty title should fail with INVALID_ARGUMENT");

    let mems = bundle["memories"].as_array_mut().unwrap();
    mems.push(bad_body);
    mems.push(bad_title);
    mems.push(bad_empty);
    std::fs::write(&exp_file, serde_json::to_vec_pretty(&bundle).unwrap()).unwrap();

    assert!(Command::new(bin())
        .args(["--data-dir", data_dst.to_str().unwrap(), "init"])
        .status()
        .unwrap()
        .success());

    let imp_out = Command::new(bin())
        .args([
            "--data-dir",
            data_dst.to_str().unwrap(),
            "import",
            "--workspace",
            ws.to_str().unwrap(),
            "--file",
            exp_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        imp_out.status.success(),
        "import command failed: {}",
        String::from_utf8_lossy(&imp_out.stderr)
    );
    let imp_json: Value = serde_json::from_slice(&imp_out.stdout).unwrap();
    assert_eq!(imp_json["imported"], 1, "unexpected output: {imp_json}");
    assert_eq!(imp_json["failed_count"], 3, "unexpected output: {imp_json}");

    let failed = imp_json["failed"].as_array().unwrap();
    assert_eq!(failed.len(), 3);
    assert_eq!(failed[0]["id"], "M-badbody001");
    assert_eq!(failed[0]["title"], "Leaked AWS key entry");
    assert!(failed[0]["error"]
        .as_str()
        .unwrap()
        .contains("SECRET_BLOCKED"));

    assert_eq!(failed[1]["id"], "M-badtitle02");
    let reported_title = failed[1]["title"].as_str().unwrap();
    assert!(
        !reported_title.contains("ghp_1234567890"),
        "failed item title must NOT leak raw secret: {reported_title}"
    );
    assert!(reported_title.contains("[REDACTED_SECRET]"));
    assert!(failed[1]["error"]
        .as_str()
        .unwrap()
        .contains("SECRET_BLOCKED"));

    assert_eq!(failed[2]["id"], "M-emptytitle03");
    assert!(failed[2]["error"]
        .as_str()
        .unwrap()
        .contains("INVALID_ARGUMENT"));
}

#[test]
fn cli_full_matrix_install_config_synonyms_lifecycle_closure_and_restore() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let plugin_dir = dir.path().join("plugin");
    let sidecar_dir = dir.path().join("sidecar");
    let repo_dir = dir.path().join("ws");
    std::fs::create_dir_all(repo_dir.join("src")).unwrap();
    std::fs::write(repo_dir.join(".ag-memory-root"), "").unwrap();
    std::fs::write(repo_dir.join("src/lib.rs"), "pub fn run() {}\n").unwrap();
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();

    // 1. Create a fake agentapi in PATH so sidecar test runs deterministically even on minimal CI
    let fake_bin_dir = dir.path().join("fake_bin");
    std::fs::create_dir_all(&fake_bin_dir).unwrap();
    let fake_agentapi = fake_bin_dir.join("agentapi");
    std::fs::write(&fake_agentapi, "#!/bin/sh\nexit 0\n").unwrap();
    let path_with_fake = format!(
        "{}:{}",
        fake_bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let fake_home = dir.path().join("home");
    std::fs::create_dir_all(&fake_home).unwrap();
    let inst = Command::new(bin())
        .env("HOME", &fake_home)
        .env("XDG_DATA_HOME", fake_home.join(".local/share"))
        .env("PATH", &path_with_fake)
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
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
    assert!(
        inst.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&inst.stderr)
    );
    let inst_json: Value = serde_json::from_slice(&inst.stdout).unwrap();
    assert_eq!(inst_json["manifest_verified"], true);
    assert_eq!(inst_json["synonyms_created"], true);
    let sc_txt = std::fs::read_to_string(sidecar_dir.join("sidecar.json")).unwrap();
    assert!(!sc_txt.contains("{{"), "unresolved placeholder in sidecar.json: {sc_txt}");
    assert!(sc_txt.contains("{DUE_PROJECT_ID}"), "missing DUE_PROJECT_ID hook in sidecar prompt");
    assert!(sc_txt.contains("{DISPATCH_RUN_ID}"), "missing DISPATCH_RUN_ID hook in sidecar prompt");
    assert!(!sc_txt.contains("mark_gc_complete"), "removed mark_gc_complete must not appear in sidecar prompt");
    let sc_json: Value = serde_json::from_str(&sc_txt).unwrap();
    assert!(sc_json["sandbox"]["read_write_paths"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| {
            let s = v.as_str().unwrap_or("");
            if cfg!(target_os = "macos") {
                s.contains(".Trash")
            } else {
                s.ends_with("/Trash") || s.contains("/Trash/")
            }
        }));
    assert!(!sc_json["sandbox"]["read_only_paths"]
        .as_array()
        .unwrap()
        .is_empty());

    let run_ok = |args: &[&str]| -> Value {
        let out = Command::new(bin())
            .arg("--data-dir")
            .arg(&data_dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "cmd {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };

    // 2. config path | show | validate | set | reset (and reject invalid value)
    assert_eq!(run_ok(&["config", "validate"])["valid"], true);
    assert_eq!(run_ok(&["config", "path"])["exists"], true);
    let _ = run_ok(&["config", "show"]);
    let _ = run_ok(&["config", "set", "gc.batch_limit", "50"]);
    assert_eq!(run_ok(&["config", "show"])["config"]["gc"]["batch_limit"], 50);
    let bad_set = Command::new(bin())
        .args(["--data-dir", data_dir.to_str().unwrap(), "config", "set", "gc.batch_limit", "0"])
        .output()
        .unwrap();
    assert!(!bad_set.status.success(), "out-of-range config set must fail");
    let _ = run_ok(&["config", "reset"]);
    assert_eq!(run_ok(&["config", "show"])["config"]["gc"]["batch_limit"], 200);

    // 3. synonyms check | show | test
    assert_eq!(run_ok(&["synonyms", "check"])["ok"], true);
    let _ = run_ok(&["synonyms", "show"]);
    let syn_test = run_ok(&["synonyms", "test", "数据库锁死"]);
    assert!(!syn_test["tokens"].as_array().unwrap().is_empty());

    // 4. record -> sweep -> conflicts -> stats -> logs -> review-pins --scope global -> backup -> archive -> restore
    let rec = run_ok(&[
        "record",
        "--workspace",
        repo_dir.to_str().unwrap(),
        "--kind",
        "gotcha",
        "--title",
        "Restore test memory",
        "--summary",
        "Must survive backup and restore cycle",
        "--why",
        "DR test",
        "--aliases",
        "灾备 恢复 backup restore",
        "--paths",
        "src/lib.rs",
    ]);
    let mid = rec["memory_id"].as_str().unwrap().to_string();

    let _ = run_ok(&["sweep", "--workspace", repo_dir.to_str().unwrap()]);
    let _ = run_ok(&["conflicts", "--workspace", repo_dir.to_str().unwrap()]);
    let _ = run_ok(&["stats", "--days", "7"]);
    let _ = run_ok(&["logs", "--limit", "10"]);
    let rp = run_ok(&["review-pins", "--scope", "global"]);
    assert_eq!(rp["scope"], "global");

    let bak_dir = dir.path().join("bak");
    let _ = run_ok(&["backup", "--out", bak_dir.to_str().unwrap()]);

    // Archive memory, verify gone from active search, then restore via --dry-run + real restore
    let _ = run_ok(&["archive", &mid, "--workspace", repo_dir.to_str().unwrap()]);
    let after_arch = run_ok(&["search", "灾备恢复", "--workspace", repo_dir.to_str().unwrap()]);
    assert!(after_arch["hits"].as_array().unwrap().is_empty());

    let dry = run_ok(&["restore", bak_dir.to_str().unwrap(), "--dry-run"]);
    assert_eq!(dry["dry_run"], true);
    let rest = run_ok(&["restore", bak_dir.to_str().unwrap()]);
    assert_eq!(rest["dry_run"], false);
    assert!(!rest["restored"].as_array().unwrap().is_empty());

    let after_rest = run_ok(&["search", "灾备恢复", "--workspace", repo_dir.to_str().unwrap()]);
    assert_eq!(after_rest["hits"][0]["id"], mid);

    // 5. export -> import conflict closure + orphan conflict rejection
    let exp_file = dir.path().join("closure.json");
    let _ = run_ok(&["export", "--workspace", repo_dir.to_str().unwrap(), "--out", exp_file.to_str().unwrap()]);
    let mut bundle: Value = serde_json::from_str(&std::fs::read_to_string(&exp_file).unwrap()).unwrap();
    let mut orphan = bundle["memories"][0].clone();
    orphan["id"] = serde_json::json!("M-orphan0001");
    orphan["status"] = serde_json::json!("conflict");
    orphan["supersedes_id"] = serde_json::json!("M-doesnotexist");
    orphan["title"] = serde_json::json!("Orphan conflict entry");
    bundle["memories"].as_array_mut().unwrap().push(orphan);
    let mut valid_conflict = bundle["memories"][0].clone();
    let base_id = valid_conflict["id"].as_str().unwrap().to_string();
    valid_conflict["id"] = serde_json::json!("M-conflict002");
    valid_conflict["status"] = serde_json::json!("conflict");
    valid_conflict["supersedes_id"] = serde_json::json!(base_id);
    valid_conflict["title"] = serde_json::json!("Linked conflict entry");
    valid_conflict["summary"] = serde_json::json!("Conflicts with exported base memory");
    bundle["memories"].as_array_mut().unwrap().push(valid_conflict);
    std::fs::write(&exp_file, serde_json::to_vec_pretty(&bundle).unwrap()).unwrap();

    let data_dst = dir.path().join("data_closure");
    assert!(Command::new(bin())
        .args(["--data-dir", data_dst.to_str().unwrap(), "init"])
        .status()
        .unwrap()
        .success());
    let imp_out = Command::new(bin())
        .args([
            "--data-dir",
            data_dst.to_str().unwrap(),
            "import",
            "--workspace",
            repo_dir.to_str().unwrap(),
            "--file",
            exp_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(imp_out.status.success());
    let imp_json: Value = serde_json::from_slice(&imp_out.stdout).unwrap();
    assert_eq!(imp_json["imported"], 2, "unexpected closure import: {imp_json}");
    assert_eq!(imp_json["failed_count"], 1, "orphan conflict must be rejected: {imp_json}");
    assert!(imp_json["failed"][0]["error"]
        .as_str()
        .unwrap()
        .contains("orphan conflict"));
}

#[test]
fn v7_ac2_ac23_mcp_binary_handshake_legacy_trash_cron_tz_and_backup_v2_restore() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let plugin_dir = dir.path().join("plugin");
    let sidecar_dir = dir.path().join("sidecar");
    let repo_dir = dir.path().join("ws");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::write(repo_dir.join(".ag-memory-root"), "").unwrap();
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();

    // Plant legacy untracked file inside plugin_dir -> install must move_to_trash it!
    std::fs::create_dir_all(plugin_dir.join("legacy_dir")).unwrap();
    std::fs::write(plugin_dir.join("legacy_dir/old.py"), "print('old')\n").unwrap();

    let fake_bin_dir = dir.path().join("fake_bin");
    std::fs::create_dir_all(&fake_bin_dir).unwrap();
    std::fs::write(fake_bin_dir.join("agentapi"), "#!/bin/sh\nexit 0\n").unwrap();
    let path_with_fake = format!(
        "{}:{}",
        fake_bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let fake_home = dir.path().join("home");
    std::fs::create_dir_all(&fake_home).unwrap();
    let inst = Command::new(bin())
        .env("HOME", &fake_home)
        .env("XDG_DATA_HOME", fake_home.join(".local/share"))
        .env("PATH", &path_with_fake)
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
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
    assert!(inst.status.success(), "install failed: {}", String::from_utf8_lossy(&inst.stderr));
    let inst_j: Value = serde_json::from_slice(&inst.stdout).unwrap();
    assert!(!plugin_dir.join("legacy_dir").exists(), "legacy untracked dir must be trashed");
    assert_eq!(inst_j["manifest_verified"], true);

    // Check installed mcp_config.json uses canonical absolute path + AG_MEMORY_DIR
    let mcp_cfg: Value = serde_json::from_str(
        &std::fs::read_to_string(plugin_dir.join("mcp_config.json")).unwrap(),
    )
    .unwrap();
    let mcp_cmd = mcp_cfg["mcpServers"]["store"]["command"].as_str().unwrap();
    assert!(std::path::Path::new(mcp_cmd).is_absolute());
    assert!(!mcp_cmd.contains("${PLUGIN_ROOT}"));
    assert!(mcp_cfg["mcpServers"]["store"]["env"]["AG_MEMORY_DIR"].is_string());

    // Check sidecar.json has CRON_TZ or valid cron + stable timezone dir in read_only_paths
    let sc_j: Value = serde_json::from_str(
        &std::fs::read_to_string(sidecar_dir.join("sidecar.json")).unwrap(),
    )
    .unwrap();
    let cron_arg = sc_j["args"][0].as_str().unwrap();
    assert!(cron_arg.contains("0 */2 * * *"), "unexpected cron: {cron_arg}");
    let ro_paths: Vec<&str> = sc_j["sandbox"]["read_only_paths"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    if std::path::Path::new("/private/var/db/timezone").is_dir() {
        assert!(
            ro_paths.contains(&"/private/var/db/timezone"),
            "sidecar read_only_paths should authorize stable /private/var/db/timezone parent dir: {ro_paths:?}"
        );
        assert!(
            !ro_paths
                .iter()
                .any(|p| p.starts_with("/private/var/db/timezone/tz/")),
            "sidecar read_only_paths must not pin versioned tzdata path: {ro_paths:?}"
        );
    }

    // Doctor passes on installed plugin AND catches extra untracked file!
    let doc_ok = Command::new(bin())
        .env("HOME", &fake_home)
        .env("XDG_DATA_HOME", fake_home.join(".local/share"))
        .env("PATH", &path_with_fake)
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "doctor",
            "--source-dir",
            repo_root.to_str().unwrap(),
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--sidecar-dir",
            sidecar_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let doc_j: Value = serde_json::from_slice(&doc_ok.stdout).unwrap();
    assert_eq!(doc_j["ok"], true, "doctor failed: {doc_j}");

    std::fs::write(plugin_dir.join("unexpected_extra.txt"), "hi").unwrap();
    let doc_extra = Command::new(bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "doctor",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let extra_j: Value = serde_json::from_slice(&doc_extra.stdout).unwrap();
    assert_eq!(extra_j["ok"], false, "bidirectional manifest must catch untracked extra file");

    // Real MCP binary stdio handshake using installed mcp_config.json!
    let mut mcp_child = Command::new(mcp_cmd)
        .args(
            mcp_cfg["mcpServers"]["store"]["args"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap()),
        )
        .env(
            "AG_MEMORY_DIR",
            mcp_cfg["mcpServers"]["store"]["env"]["AG_MEMORY_DIR"]
                .as_str()
                .unwrap(),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = mcp_child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            serde_json::json!({"jsonrpc":"2.0","id":3,"method":"resources/list","params":{}})
        )
        .unwrap();
    }
    let mcp_out = mcp_child.wait_with_output().unwrap();
    assert!(mcp_out.status.success());
    let stdout_s = String::from_utf8_lossy(&mcp_out.stdout);
    let lines: Vec<Value> = stdout_s
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "ag-memory_store");
    assert_eq!(lines[0]["result"]["serverInfo"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(lines[1]["result"]["tools"].as_array().unwrap().len(), 6);

    // Backup v2 -> Record -> Atomic staging restore -> verify reverted
    let rec = Command::new(bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "record",
            "--workspace",
            repo_dir.to_str().unwrap(),
            "--kind",
            "gotcha",
            "--title",
            "Before backup entry",
            "--summary",
            "Saved inside Backup v2",
            "--why",
            "Backup test",
            "--aliases",
            "backup v2 restore",
        ])
        .output()
        .unwrap();
    assert!(rec.status.success());
    let mem_id = serde_json::from_slice::<Value>(&rec.stdout).unwrap()["memory_id"]
        .as_str()
        .unwrap()
        .to_string();

    // `ag-memory get` CWD fallback (no --workspace / --project-id)
    let get_cwd = Command::new(bin())
        .current_dir(&repo_dir)
        .args(["--data-dir", data_dir.to_str().unwrap(), "get", &mem_id])
        .output()
        .unwrap();
    assert!(get_cwd.status.success());
    let get_j: Value = serde_json::from_slice(&get_cwd.stdout).unwrap();
    assert_eq!(get_j["memories"].as_array().unwrap().len(), 1);

    let bdir = dir.path().join("bk_v2");
    let bk = Command::new(bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "backup",
            "--out",
            bdir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(bk.status.success());
    assert!(bdir.join("backup_meta.json").exists());
    assert!(bdir.join("vaults/__global__.db").exists());

    let rest = Command::new(bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "restore",
            bdir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(rest.status.success(), "restore failed: {}", String::from_utf8_lossy(&rest.stderr));
    let get_after = Command::new(bin())
        .current_dir(&repo_dir)
        .args(["--data-dir", data_dir.to_str().unwrap(), "get", &mem_id])
        .output()
        .unwrap();
    let after_j: Value = serde_json::from_slice(&get_after.stdout).unwrap();
    assert_eq!(after_j["memories"].as_array().unwrap().len(), 1);

    // Non-TTY `resolve-conflict --keep-pin` MUST be rejected with PINNED_IMMUTABLE
    let kp = Command::new(bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "resolve-conflict",
            "M-fake",
            "--action",
            "supersede",
            "--keep-pin",
            "--workspace",
            repo_dir.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!kp.status.success());
    assert!(String::from_utf8_lossy(&kp.stderr).contains("PINNED_IMMUTABLE"));

    // AC-16: leading-hyphen free-text flags parse cleanly without clap errors
    let hyp = Command::new(bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "record",
            "--workspace",
            repo_dir.to_str().unwrap(),
            "--kind",
            "convention",
            "--title",
            "Hyphen flag test",
            "--summary",
            "- allow bullet list summaries",
            "--why",
            "- verify clap allow_hyphen_values",
            "--body",
            "- line 1\n- line 2",
        ])
        .output()
        .unwrap();
    assert!(
        hyp.status.success(),
        "hyphen free-text record failed: {}",
        String::from_utf8_lossy(&hyp.stderr)
    );
}

#[test]
fn doctor_detects_plugin_binary_skew_and_schema_newer_than_binary_error_is_actionable() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let plugin_dir = dir.path().join("plugin");
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();

    // Auto-detect --source from cwd when omitted
    let inst = Command::new(bin())
        .current_dir(repo_root)
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "install",
            "--target",
            plugin_dir.to_str().unwrap(),
            "--binary",
            bin(),
            "--no-sidecar",
        ])
        .output()
        .unwrap();
    assert!(
        inst.status.success(),
        "install auto-source failed: {}",
        String::from_utf8_lossy(&inst.stderr)
    );

    // Fresh install has zero skew
    let doc_ok = Command::new(bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "doctor",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--sidecar-dir",
            dir.path().join("no_sidecar").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let j_ok: Value = serde_json::from_slice(&doc_ok.stdout).unwrap();
    let skew_ok = j_ok["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["check"] == "plugin_binary_skew")
        .expect("plugin_binary_skew check present");
    assert_eq!(skew_ok["ok"], true, "skew check failed: {skew_ok}");

    // Tamper plugin.json version -> plugin_binary_skew MUST report ok == false
    let mut pj: Value =
        serde_json::from_str(&std::fs::read_to_string(plugin_dir.join("plugin.json")).unwrap())
            .unwrap();
    pj["version"] = serde_json::json!("99.0.0");
    std::fs::write(
        plugin_dir.join("plugin.json"),
        serde_json::to_vec_pretty(&pj).unwrap(),
    )
    .unwrap();
    let doc_skew = Command::new(bin())
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "doctor",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--sidecar-dir",
            dir.path().join("no_sidecar").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let j_skew: Value = serde_json::from_slice(&doc_skew.stdout).unwrap();
    let skew_bad = j_skew["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["check"] == "plugin_binary_skew")
        .unwrap();
    assert_eq!(skew_bad["ok"], false, "expected skew mismatch: {skew_bad}");
    assert_eq!(j_skew["ok"], false);

    // Schema newer than binary MUST emit actionable re-sync guidance
    let newer_db = dir.path().join("newer.db");
    let conn = rusqlite::Connection::open(&newer_db).unwrap();
    conn.execute_batch(
        "CREATE TABLE vault_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
         INSERT INTO vault_meta VALUES ('schema_version', '999');",
    )
    .unwrap();
    let err = ag_mem_store::schema::init_vault_schema(&conn).unwrap_err();
    assert_eq!(err.code(), ag_mem_types::ErrorCode::SchemaMismatch);
    let msg = err.to_string();
    assert!(
        msg.contains("newer than this binary") && msg.contains("ag-memory install"),
        "unexpected error msg: {msg}"
    );
}

#[test]
fn pure_mcp_zero_init_cold_start_and_doctor_ok() {
    use std::io::{BufRead, BufReader, Write};
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("fresh_mcp_data"); // intentionally does NOT exist yet!
    let repo_dir = dir.path().join("cold_repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::write(repo_dir.join(".ag-memory-root"), "").unwrap();

    let mut child = Command::new(bin())
        .args(["--data-dir", data_dir.to_str().unwrap(), "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let mut stdin = child.stdin.take().unwrap();
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let mut send_and_recv = |id: i64, req: Value| -> Value {
            writeln!(stdin, "{req}").unwrap();
            stdin.flush().unwrap();
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap();
            assert!(n > 0, "unexpected EOF waiting for JSON-RPC response id={id}");
            let resp: Value = serde_json::from_str(&line).unwrap_or_else(|e| {
                panic!("invalid JSON-RPC response for id={id}: {e}; line={line:?}")
            });
            assert_eq!(resp["id"], id, "mismatched response id: {resp}");
            resp
        };

        let init_resp = send_and_recv(
            1,
            serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": { "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } }
            }),
        );
        assert_eq!(
            init_resp["result"]["serverInfo"]["version"],
            env!("CARGO_PKG_VERSION")
        );

        let projects_resp = send_and_recv(
            2,
            serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "resources/read",
                "params": { "uri": "memory://projects" }
            }),
        );
        assert!(projects_resp["result"]["contents"].is_array());

        let status_resp = send_and_recv(
            3,
            serde_json::json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": { "name": "inspect", "arguments": { "action": "status" } }
            }),
        );
        assert!(status_resp["result"]["content"].is_array());

        let record_resp = send_and_recv(
            4,
            serde_json::json!({
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": { "name": "record", "arguments": {
                    "workspace_path": repo_dir.to_str().unwrap(),
                    "kind": "decision",
                    "title": "Cold start test",
                    "summary": "Verify zero-init pure MCP cold start works",
                    "why_context": "First-run UX guarantee"
                }}
            }),
        );
        assert_eq!(record_resp["result"]["isError"], false);

        let search_resp = send_and_recv(
            5,
            serde_json::json!({
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": { "name": "search", "arguments": {
                    "workspace_path": repo_dir.to_str().unwrap(),
                    "query": "cold start"
                }}
            }),
        );
        assert_eq!(search_resp["result"]["isError"], false);
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "mcp stderr: {}", String::from_utf8_lossy(&out.stderr));

    // Doctor MUST report ok: true right after pure MCP cold start without ever running `ag-memory init`!
    let fake_home = dir.path().join("home");
    std::fs::create_dir_all(&fake_home).unwrap();
    let doc = Command::new(bin())
        .env("HOME", &fake_home)
        .env("XDG_DATA_HOME", fake_home.join(".local/share"))
        .args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "doctor",
            "--sidecar-dir",
            dir.path().join("no_sidecar").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let j: Value = serde_json::from_slice(&doc.stdout).unwrap();
    assert_eq!(j["ok"], true, "doctor failed after cold MCP start: {j}");

    // Unwritable / non-directory data root MUST fail fast with exit code 1 and clear diagnostic.
    let bad_root = dir.path().join("occupied_file");
    std::fs::write(&bad_root, b"not a directory").unwrap();
    let bad_mcp = Command::new(bin())
        .env_remove("AG_MEMORY_DEFAULT_WORKSPACE")
        .env_remove("AG_MEMORY_ALLOWED_WORKSPACES")
        .args(["--data-dir", bad_root.to_str().unwrap(), "mcp"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(
        !bad_mcp.status.success(),
        "mcp must fail fast when data directory cannot be initialized"
    );
    assert_eq!(bad_mcp.status.code(), Some(1));
    let bad_stderr = String::from_utf8_lossy(&bad_mcp.stderr);
    assert!(
        bad_stderr.contains("failed to initialize data directory"),
        "expected init failure diagnostic on stderr, got: {bad_stderr}"
    );
}
