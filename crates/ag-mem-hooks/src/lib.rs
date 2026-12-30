pub mod capture_hooks;
pub mod recall_hooks;
pub mod stdin_io;
pub mod transcript;

use ag_mem_store::TelemetryStore;
use ag_mem_types::{conv_hash, DataLayout, HookOutput, HookPayload};
use std::io::Write;
use std::time::Instant;

/// Top-level fail-open hook entrypoint (`session-start`, `pre-invocation`, `post-tool-use`, `stop`).
pub fn run_hook_cli(mode: &str, layout: &DataLayout) -> i32 {
    std::env::set_var("AG_MEMORY_HOOK_MODE", "1");
    let t0 = Instant::now();
    let mode_norm = mode.trim().to_ascii_lowercase();
    let timeout_ms = if mode_norm == "pre-invocation" {
        300
    } else {
        500
    };

    let raw = match stdin_io::read_hook_stdin_bounded(
        &mode_norm,
        timeout_ms,
        stdin_io::MAX_HOOK_STDIN_BYTES,
    ) {
        Ok(Some(s)) => s,
        Ok(None) | Err(_) => {
            emit_fail_open(&mode_norm);
            return 0;
        }
    };

    let payload: HookPayload = if raw.trim().is_empty() {
        HookPayload::default()
    } else {
        match serde_json::from_str(&raw) {
            Ok(p) => p,
            Err(_) => {
                emit_fail_open(&mode_norm);
                return 0;
            }
        }
    };

    let (cfg, cfg_issue) = layout.load_config_checked();
    let chash = payload
        .conversation_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(conv_hash)
        .unwrap_or_default();

    let res = match mode_norm.as_str() {
        "session-start" => recall_hooks::handle_session_start_with_issue(
            &payload,
            layout,
            &cfg,
            cfg_issue.as_deref(),
        ),
        "pre-invocation" => recall_hooks::handle_pre_invocation_with_issue(
            &payload,
            layout,
            &cfg,
            cfg_issue.as_deref(),
        ),
        "post-tool-use" => capture_hooks::handle_post_tool_use(&payload, layout, &cfg),
        "stop" => capture_hooks::handle_stop(&payload, layout, &cfg),
        _ => {
            emit_fail_open(&mode_norm);
            return 0;
        }
    };

    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    match res {
        Ok(meta) => {
            if let Ok(line) = serde_json::to_string(&meta.output) {
                let mut out = std::io::stdout().lock();
                let _ = writeln!(out, "{line}");
                let _ = out.flush();
            } else {
                emit_fail_open(&mode_norm);
            }
            if !meta.skip_log {
                TelemetryStore::log_with_config(
                    &layout.telemetry_db(),
                    &cfg.telemetry,
                    &cfg.retention,
                    &format!("hook:{mode_norm}"),
                    &mode_norm,
                    "info",
                    &meta.project_id,
                    &meta.slug,
                    &meta.conv_hash,
                    elapsed_ms,
                    &meta.outcome,
                    "",
                    &meta.details,
                );
            }
        }
        Err(err) => {
            TelemetryStore::log_with_config(
                &layout.telemetry_db(),
                &cfg.telemetry,
                &cfg.retention,
                &format!("hook:{mode_norm}"),
                "hook_error",
                "error",
                "",
                "",
                &chash,
                elapsed_ms,
                "fail_open",
                &err.to_string(),
                &serde_json::json!({}),
            );
            emit_fail_open(&mode_norm);
        }
    }
    0
}

fn emit_fail_open(mode: &str) {
    let out = if mode == "stop" {
        HookOutput::allow_stop()
    } else {
        HookOutput::empty()
    };
    if let Ok(line) = serde_json::to_string(&out) {
        let mut stdout = std::io::stdout().lock();
        let _ = writeln!(stdout, "{line}");
        let _ = stdout.flush();
    }
}
