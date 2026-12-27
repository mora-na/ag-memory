use ag_mem_mcp::{run_mcp_on_fds, CancelToken, FrameDecoder};
use ag_mem_store::{ensure_data_layout, VaultStore};
use ag_mem_types::DataLayout;
use serde_json::{json, Value};
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Default)]
struct SharedSink(Arc<Mutex<Vec<u8>>>);

impl Write for SharedSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn lsp_frame(v: &Value) -> Vec<u8> {
    let body = serde_json::to_vec(v).unwrap();
    let mut out = format!("Content-Length: {}\r\n\r\n", body.len()).into_bytes();
    out.extend_from_slice(&body);
    out
}

#[test]
fn mcp_dual_framing_concurrent_tools_resources_and_workspace_allowlist() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();

    let allowed_ws = dir.path().join("allowed_repo");
    let blocked_ws = dir.path().join("blocked_repo");
    std::fs::create_dir_all(&allowed_ws).unwrap();
    std::fs::write(allowed_ws.join(".ag-memory-root"), "").unwrap();
    std::fs::create_dir_all(&blocked_ws).unwrap();
    std::fs::write(blocked_ws.join(".ag-memory-root"), "").unwrap();

    let mut fds = [-1i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let rd_fd = fds[0];
    let wr_fd = fds[1];

    let sink = SharedSink::default();
    let sink_clone = sink.clone();
    let allowed_list = vec![std::fs::canonicalize(&allowed_ws).unwrap()];
    let layout_clone = layout.clone();

    let server_thread = thread::spawn(move || {
        run_mcp_on_fds(
            layout_clone,
            allowed_list,
            rd_fd,
            Box::new(sink_clone),
            false,
        )
    });

    // Mix LSP Content-Length and NDJSON requests!
    let mut payload = Vec::new();
    payload.extend_from_slice(&lsp_frame(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-11-25" }
    })));
    payload.extend_from_slice(
        format!(
            "{}\n",
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} })
        )
        .as_bytes(),
    );
    // Record in allowed workspace
    payload.extend_from_slice(&lsp_frame(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "record",
            "arguments": {
                "workspace_path": allowed_ws.to_string_lossy(),
                "kind": "gotcha",
                "title": "Pure std MCP worker pool prevents deadlocks",
                "summary": "Separate read/write/writer threads avoid stdout interleaving",
                "why_context": "Architecture design",
                "body": "4 read workers + 2 write workers + 1 writer thread.",
                "search_aliases": "mcp 并发 死锁 worker pool"
            }
        }
    })));
    // Disallowed workspace MUST return WORKSPACE_NOT_ALLOWED
    payload.extend_from_slice(
        format!(
            "{}\n",
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "search",
                    "arguments": {
                        "workspace_path": blocked_ws.to_string_lossy(),
                        "query": "mcp"
                    }
                }
            })
        )
        .as_bytes(),
    );
    // Resource read memory://projects
    payload.extend_from_slice(&lsp_frame(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "resources/read",
        "params": { "uri": "memory://projects" }
    })));

    // Write all frames and close pipe to test graceful EOF drain!
    unsafe {
        let mut off = 0;
        while off < payload.len() {
            let n = libc::write(
                wr_fd,
                payload[off..].as_ptr().cast::<libc::c_void>(),
                payload.len() - off,
            );
            assert!(n > 0);
            off += n as usize;
        }
        libc::close(wr_fd);
    }

    let exit_code = server_thread.join().unwrap();
    unsafe { libc::close(rd_fd) };
    assert_eq!(
        exit_code, 0,
        "MCP server must drain and exit cleanly with 0"
    );

    let raw_out = sink.0.lock().unwrap().clone();
    let mut dec = FrameDecoder::new();
    dec.push(&raw_out).unwrap();
    let mut responses = std::collections::HashMap::new();
    while let Ok(Some(f)) = dec.next_frame() {
        if let Some(id) = f.payload.get("id").and_then(Value::as_i64) {
            responses.insert(id, f.payload);
        }
    }

    assert_eq!(
        responses.len(),
        5,
        "expected 5 responses, got {:?}",
        responses.keys()
    );
    assert_eq!(
        responses[&1]["result"]["serverInfo"]["name"],
        "ag-memory_store"
    );
    assert_eq!(
        responses[&2]["result"]["tools"].as_array().unwrap().len(),
        6
    );
    assert_eq!(responses[&3]["result"]["isError"], false);
    assert_eq!(responses[&4]["result"]["isError"], true);
    assert!(
        responses[&4]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("FORBIDDEN_WORKSPACE"),
        "expected FORBIDDEN_WORKSPACE error"
    );
    assert!(responses[&5]["result"]["contents"][0]["text"]
        .as_str()
        .unwrap()
        .contains("data-only"));
}

#[test]
fn sqlite_interrupt_handle_cancels_heavy_query_in_under_20ms() {
    let dir = tempfile::tempdir().unwrap();
    let vp = dir.path().join("cancel.db");
    let vault = VaultStore::open_rw(&vp).unwrap();

    let token = CancelToken::new();
    token.attach_handle(vault.get_interrupt_handle()).unwrap();

    let token_cancel = token.clone();
    let cancel_thread = thread::spawn(move || {
        thread::sleep(Duration::from_millis(15));
        let t_cancel = Instant::now();
        token_cancel.cancel();
        t_cancel
    });

    // Heavy recursive CTE query that would take seconds if not interrupted
    let res: Result<i64, _> = vault.conn().query_row(
        "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 20000000) SELECT SUM(x) FROM cnt",
        [],
        |r| r.get(0),
    );
    let t_cancel = cancel_thread.join().unwrap();
    let cancel_latency = t_cancel.elapsed();

    assert!(
        res.is_err(),
        "heavy query MUST be interrupted by CancelToken"
    );
    let mapped = ag_mem_store::map_sqlite_err("cancel_test", res.unwrap_err());
    assert_eq!(mapped.code(), ag_mem_types::ErrorCode::Cancelled);
    assert!(
        cancel_latency.as_millis() < 20,
        "cancellation took {:?} (>= 20ms!)",
        cancel_latency
    );
}

#[test]
fn mcp_concurrent_12_requests_parse_error_recovery_and_cancel_notification() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();

    let ws1 = dir.path().join("repo_a");
    let ws2 = dir.path().join("repo_b");
    std::fs::create_dir_all(&ws1).unwrap();
    std::fs::write(ws1.join(".ag-memory-root"), "").unwrap();
    std::fs::create_dir_all(&ws2).unwrap();
    std::fs::write(ws2.join(".ag-memory-root"), "").unwrap();

    let mut fds = [-1i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let rd_fd = fds[0];
    let wr_fd = fds[1];

    let sink = SharedSink::default();
    let sink_clone = sink.clone();
    let layout_clone = layout.clone();
    let server_thread = thread::spawn(move || {
        run_mcp_on_fds(layout_clone, vec![], rd_fd, Box::new(sink_clone), false)
    });

    let mut payload = Vec::new();
    // 1. Malformed NDJSON line -> must emit -32700 and NOT crash server!
    payload.extend_from_slice(b"{bad json line\n");
    // 2. Concurrent records across 2 scopes + 1 global
    for i in 1..=6 {
        let ws = if i % 2 == 0 { &ws1 } else { &ws2 };
        payload.extend_from_slice(&lsp_frame(&json!({
            "jsonrpc": "2.0",
            "id": 100 + i,
            "method": "tools/call",
            "params": {
                "name": "record",
                "arguments": {
                    "workspace_path": ws.to_string_lossy(),
                    "kind": "gotcha",
                    "title": format!("Concurrent memory entry {i}"),
                    "summary": format!("Summary for concurrent scope write {i}"),
                    "why_context": "Concurrency stress test",
                    "body": format!("Detailed body {i}"),
                    "search_aliases": format!("并发测试 条目{i} concurrent_{i}")
                }
            }
        })));
    }
    // 3. Concurrent reads (search + inspect status + audit + global record + resources)
    for i in 1..=4 {
        let ws = if i % 2 == 0 { &ws1 } else { &ws2 };
        payload.extend_from_slice(
            format!(
                "{}\n",
                json!({
                    "jsonrpc": "2.0",
                    "id": 200 + i,
                    "method": "tools/call",
                    "params": {
                        "name": "inspect",
                        "arguments": {
                            "action": if i % 2 == 0 { "audit" } else { "status" },
                            "workspace_path": ws.to_string_lossy()
                        }
                    }
                })
            )
            .as_bytes(),
        );
    }
    // 4. Wire-level notifications/cancelled (should never corrupt stream)
    payload.extend_from_slice(&lsp_frame(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": { "requestId": 9999 }
    })));
    // 5. Final ping proves server is completely healthy after malformed frame + cancel notification
    payload.extend_from_slice(&lsp_frame(&json!({
        "jsonrpc": "2.0",
        "id": 300,
        "method": "ping",
        "params": {}
    })));

    unsafe {
        let mut off = 0;
        while off < payload.len() {
            let n = libc::write(
                wr_fd,
                payload[off..].as_ptr().cast::<libc::c_void>(),
                payload.len() - off,
            );
            assert!(n > 0);
            off += n as usize;
        }
        libc::close(wr_fd);
    }

    assert_eq!(server_thread.join().unwrap(), 0);
    unsafe { libc::close(rd_fd) };

    let raw_out = sink.0.lock().unwrap().clone();
    let mut dec = FrameDecoder::new();
    dec.push(&raw_out).unwrap();
    let mut saw_parse_err = false;
    let mut ok_ids = std::collections::HashSet::new();
    while let Ok(Some(f)) = dec.next_frame() {
        if let Some(err) = f.payload.get("error") {
            if err["code"] == -32700 {
                saw_parse_err = true;
            }
        } else if let Some(id) = f.payload.get("id").and_then(Value::as_i64) {
            if let Some(res) = f.payload.get("result") {
                if res.get("isError").and_then(Value::as_bool) != Some(true) {
                    ok_ids.insert(id);
                }
            }
        }
    }
    assert!(
        saw_parse_err,
        "expected -32700 parse error on malformed JSON"
    );
    assert!(ok_ids.contains(&300), "expected ping id=300 after recovery");
    for id in [101, 102, 103, 104, 105, 106, 201, 202, 203, 204] {
        assert!(
            ok_ids.contains(&id),
            "missing successful response for id={id}"
        );
    }
}

#[test]
fn regression_mcp_inspect_enforces_workspace_allowlist_and_global_scope() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();

    let allowed_ws = dir.path().join("allowed_a");
    let blocked_ws = dir.path().join("blocked_b");
    std::fs::create_dir_all(&allowed_ws).unwrap();
    std::fs::write(allowed_ws.join(".ag-memory-root"), "").unwrap();
    std::fs::create_dir_all(&blocked_ws).unwrap();
    std::fs::write(blocked_ws.join(".ag-memory-root"), "").unwrap();

    // Register BOTH projects in runtime.db beforehand
    let rt = ag_mem_store::RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let ctx_a = ag_mem_store::resolve_workspace(allowed_ws.to_str().unwrap(), None).unwrap();
    let ctx_b = ag_mem_store::resolve_workspace(blocked_ws.to_str().unwrap(), None).unwrap();
    let proj_a = rt.upsert_project(&ctx_a, ag_mem_types::now_ts()).unwrap();
    let proj_b = rt.upsert_project(&ctx_b, ag_mem_types::now_ts()).unwrap();
    // Create vaults so status reports them if not filtered
    let _va = VaultStore::open_rw(&layout.vaults_dir().join(&proj_a.vault_file)).unwrap();
    let _vb = VaultStore::open_rw(&layout.vaults_dir().join(&proj_b.vault_file)).unwrap();

    let mut fds = [-1i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let (rd_fd, wr_fd) = (fds[0], fds[1]);

    let sink = SharedSink::default();
    let sink_clone = sink.clone();
    let allowed_list = vec![std::fs::canonicalize(&allowed_ws).unwrap()];
    let layout_clone = layout.clone();
    let server = thread::spawn(move || {
        run_mcp_on_fds(
            layout_clone,
            allowed_list,
            rd_fd,
            Box::new(sink_clone),
            false,
        )
    });

    let mut payload = Vec::new();
    // 1. inspect(project_id=blocked) MUST fail with WORKSPACE_NOT_ALLOWED!
    payload.extend_from_slice(&lsp_frame(&json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "inspect",
            "arguments": { "action": "status", "project_id": proj_b.project_id }
        }
    })));
    // 2. unscoped inspect(action="status") MUST filter out blocked project!
    payload.extend_from_slice(&lsp_frame(&json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "inspect",
            "arguments": { "action": "status" }
        }
    })));
    // 3. inspect(action="status", scope="global") returns ONLY global vault!
    payload.extend_from_slice(&lsp_frame(&json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "tools/call",
        "params": {
            "name": "inspect",
            "arguments": { "action": "status", "scope": "global" }
        }
    })));
    // 4. Path traversal workspace_path MUST fail with WORKSPACE_NOT_ALLOWED!
    payload.extend_from_slice(&lsp_frame(&json!({
        "jsonrpc": "2.0",
        "id": 13,
        "method": "tools/call",
        "params": {
            "name": "search",
            "arguments": {
                "workspace_path": format!("{}/../../nonexistent_dir", allowed_ws.display()),
                "query": "test"
            }
        }
    })));

    unsafe {
        let mut off = 0;
        while off < payload.len() {
            let n = libc::write(
                wr_fd,
                payload[off..].as_ptr().cast::<libc::c_void>(),
                payload.len() - off,
            );
            assert!(n > 0);
            off += n as usize;
        }
        libc::close(wr_fd);
    }
    assert_eq!(server.join().unwrap(), 0);
    unsafe { libc::close(rd_fd) };

    let raw_out = sink.0.lock().unwrap().clone();
    let mut dec = FrameDecoder::new();
    dec.push(&raw_out).unwrap();
    let mut responses = std::collections::HashMap::new();
    while let Ok(Some(f)) = dec.next_frame() {
        if let Some(id) = f.payload.get("id").and_then(Value::as_i64) {
            responses.insert(id, f.payload);
        }
    }

    assert_eq!(responses[&10]["result"]["isError"], true);
    assert!(responses[&10]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("FORBIDDEN_WORKSPACE"));

    assert_eq!(responses[&11]["result"]["isError"], false);
    let unscoped_txt = responses[&11]["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(unscoped_txt.contains(&proj_a.project_id));
    assert!(
        !unscoped_txt.contains(&proj_b.project_id),
        "unscoped inspect leaked disallowed project!"
    );

    assert_eq!(responses[&12]["result"]["isError"], false);
    let global_val: Value = serde_json::from_str(
        responses[&12]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let g_projs = global_val["projects"].as_array().unwrap();
    assert_eq!(g_projs.len(), 1);
    assert_eq!(g_projs[0]["project_id"], "__global__");

    assert_eq!(responses[&13]["result"]["isError"], true);
    assert!(responses[&13]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("FORBIDDEN_WORKSPACE"));
}

#[test]
fn mcp_wire_level_notifications_cancelled_aborts_inflight_slow_query() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();

    // Build ONE populated template vault with 350 active memories (bulk txn ~10ms), then clone
    // across 24 registered projects so unscoped `inspect(action="audit")` takes hundreds of ms
    // if uncancelled, giving a wide deterministic window to race wire-level `notifications/cancelled`.
    let template_vp = dir.path().join("template_vault.db");
    {
        let tv = VaultStore::open_rw(&template_vp).unwrap();
        let now = ag_mem_types::now_ts();
        tv.conn().execute_batch("BEGIN IMMEDIATE;").unwrap();
        let mut mem_stmt = tv
            .conn()
            .prepare(
                "INSERT INTO memories(
                    id, project_id, scope, scope_branch, kind, status, pinned,
                    title, summary, why_context, body, search_aliases, paths_json, symbols_json,
                    tags_json, importance, confidence, supersedes_id, content_hash, created_at, updated_at
                ) VALUES (?1, 'tpl_pid', 'project', 'main', 'gotcha', 'active', 0,
                    ?2, ?3, 'ctx', 'body text for audit benchmark', ?4, '[]', '[]', '[]',
                    3, 0.85, NULL, ?5, ?6, ?6)",
            )
            .unwrap();
        let mut idx_stmt = tv
            .conn()
            .prepare(
                "INSERT INTO memory_search_index(doc_id, memory_id, idx_core, idx_alias, idx_detail, term_sig_blob, dedup_sig_blob)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )
            .unwrap();
        for i in 0..350usize {
            let mid = format!("M-tpl{i:06}");
            let title = format!("Heavy audit memory entry {i} sqlite lock concurrency pool");
            let summary = format!("Summary text {i} explaining connection timeout handling");
            let aliases = format!("数据库 锁冲突 连接池 超时 audit_item_{i} pool_{i}");
            let hash = format!("hash_{i:06}");
            let dedup_blob = ag_mem_text::build_dedup_sig_blob(&title, &summary, &[], &[]);
            mem_stmt
                .execute(rusqlite::params![mid, title, summary, aliases, hash, now])
                .unwrap();
            let doc_id = tv.conn().last_insert_rowid();
            idx_stmt
                .execute(rusqlite::params![
                    doc_id,
                    mid,
                    title,
                    aliases,
                    summary,
                    Vec::<u8>::new(),
                    dedup_blob
                ])
                .unwrap();
        }
        drop(mem_stmt);
        drop(idx_stmt);
        tv.conn().execute_batch("COMMIT;").unwrap();
    }

    let rt = ag_mem_store::RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let now = ag_mem_types::now_ts();
    for v_idx in 0..24usize {
        let ws = dir.path().join(format!("heavy_ws_{v_idx:02}"));
        std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join(".ag-memory-root"), "").unwrap();
        let ctx = ag_mem_store::resolve_workspace(ws.to_str().unwrap(), None).unwrap();
        let proj = rt.upsert_project(&ctx, now).unwrap();
        let vp = layout.vaults_dir().join(&proj.vault_file);
        std::fs::copy(&template_vp, &vp).unwrap();
        let pv = VaultStore::open_rw(&vp).unwrap();
        pv.conn()
            .execute(
                "UPDATE memories SET project_id = ?1",
                rusqlite::params![proj.project_id],
            )
            .unwrap();
    }
    drop(rt);

    let mut fds = [-1i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let (rd_fd, wr_fd) = (fds[0], fds[1]);

    let sink = SharedSink::default();
    let sink_clone = sink.clone();
    let layout_clone = layout.clone();
    let server_thread = thread::spawn(move || {
        run_mcp_on_fds(layout_clone, vec![], rd_fd, Box::new(sink_clone), false)
    });

    let write_all_fd = |fd: i32, bytes: &[u8]| unsafe {
        let mut off = 0;
        while off < bytes.len() {
            let n = libc::write(
                fd,
                bytes[off..].as_ptr().cast::<libc::c_void>(),
                bytes.len() - off,
            );
            assert!(n > 0);
            off += n as usize;
        }
    };

    // 1. Send slow unscoped multi-vault `inspect(action="audit")` as request id=701
    let slow_req = lsp_frame(&json!({
        "jsonrpc": "2.0",
        "id": 701,
        "method": "tools/call",
        "params": {
            "name": "inspect",
            "arguments": { "action": "audit" }
        }
    }));
    write_all_fd(wr_fd, &slow_req);

    // 2. Give read worker a short head start so id=701 is genuinely in-flight inside `op_inspect_filtered`
    thread::sleep(Duration::from_millis(20));

    // 3. Send wire-level `notifications/cancelled` for requestId=701 AND a concurrent request id=702
    let t_cancel = Instant::now();
    let mut cancel_and_concurrent = Vec::new();
    cancel_and_concurrent.extend_from_slice(&lsp_frame(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": { "requestId": 701, "reason": "client aborted slow audit" }
    })));
    cancel_and_concurrent.extend_from_slice(&lsp_frame(&json!({
        "jsonrpc": "2.0",
        "id": 702,
        "method": "tools/call",
        "params": {
            "name": "inspect",
            "arguments": { "action": "status", "scope": "global" }
        }
    })));
    write_all_fd(wr_fd, &cancel_and_concurrent);
    unsafe { libc::close(wr_fd) };

    let exit_code = server_thread.join().unwrap();
    let cancel_drain_ms = t_cancel.elapsed().as_millis();
    unsafe { libc::close(rd_fd) };

    assert_eq!(exit_code, 0, "MCP server must drain cleanly");
    assert!(
        cancel_drain_ms < 300,
        "wire-level cancel took too long ({cancel_drain_ms}ms) — slow audit may not have cancelled promptly"
    );

    let raw_out = sink.0.lock().unwrap().clone();
    let mut dec = FrameDecoder::new();
    dec.push(&raw_out).unwrap();
    let mut responses = std::collections::HashMap::new();
    while let Ok(Some(f)) = dec.next_frame() {
        if let Some(id) = f.payload.get("id").and_then(Value::as_i64) {
            responses.insert(id, f.payload);
        }
    }

    assert!(
        !responses.contains_key(&701),
        "cancelled request id=701 MUST emit zero response frames, got: {:?}",
        responses.get(&701)
    );
    assert!(
        responses.contains_key(&702),
        "concurrent request id=702 MUST succeed"
    );
    assert_eq!(responses[&702]["result"]["isError"], false);

    // Verify telemetry recorded `inspect` with outcome `CANCELLED`, proving id=701 was genuinely in-flight!
    let tel = ag_mem_store::TelemetryStore::open_ro(&layout.telemetry_db())
        .unwrap()
        .expect("telemetry db created");
    let logs = tel.query_logs(1, None, Some("mcp"), None, None, 20).unwrap();
    assert!(
        logs.iter()
            .any(|e| e.action == "inspect" && e.outcome == "CANCELLED"),
        "expected CANCELLED telemetry event proving in-flight cancellation; logs={logs:?}"
    );
}

#[test]
fn cancel_token_multi_handle_and_telemetry_stats_interrupt() {
    let dir = tempfile::tempdir().unwrap();
    let pv = VaultStore::open_rw(&dir.path().join("pv.db")).unwrap();
    let gv = VaultStore::open_rw(&dir.path().join("gv.db")).unwrap();

    // Attach BOTH project vault and global vault handles (matching `tool_get`),
    // then run a heavy query on the FIRST vault (`pv`) and cancel.
    let token = CancelToken::new();
    token.attach_handle(pv.get_interrupt_handle()).unwrap();
    token.attach_handle(gv.get_interrupt_handle()).unwrap();

    let tok_cancel = token.clone();
    let canceller = thread::spawn(move || {
        thread::sleep(Duration::from_millis(15));
        let t0 = Instant::now();
        tok_cancel.cancel();
        t0
    });

    let res: Result<i64, _> = pv.conn().query_row(
        "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 20000000) SELECT SUM(x) FROM cnt",
        [],
        |r| r.get(0),
    );
    let t0 = canceller.join().unwrap();
    assert!(
        res.is_err(),
        "first attached vault handle must NOT be clobbered by second attach_handle"
    );
    assert_eq!(
        ag_mem_store::map_sqlite_err("multi_handle_cancel", res.unwrap_err()).code(),
        ag_mem_types::ErrorCode::Cancelled
    );
    assert!(t0.elapsed().as_millis() < 25);

    // TelemetryStore::collect_stats MUST propagate SQLITE_INTERRUPT as ErrorCode::Cancelled
    let tel_path = dir.path().join("tel_cancel.db");
    let tel = ag_mem_store::TelemetryStore::open_rw(&tel_path, 50).unwrap();
    let now = ag_mem_types::now_ts();
    {
        // Insert enough rows via bulk tx so stats scan isn't instantaneous, and interrupt immediately
        let tel_ro = ag_mem_store::TelemetryStore::open_ro(&tel_path)
            .unwrap()
            .unwrap();
        let h = tel_ro.get_interrupt_handle();
        // Seed a few rows first
        for i in 0..50 {
            ag_mem_store::TelemetryStore::log_best_effort(
                &tel_path,
                "mcp",
                "search",
                "info",
                "p1",
                "s1",
                "",
                1.0 + i as f64,
                "ok",
                "",
                &json!({}),
            );
        }
        let _ = now;
        // Interrupt before/during collect_stats: SQLite honors pending interrupt or active cancel
        // Verify pre-cancelled token via op_inspect_filtered(action="stats") returns Cancelled!
        let layout = DataLayout::new(dir.path().join("tel_layout"));
        ensure_data_layout(&layout).unwrap();
        let pre_cancel = CancelToken::new();
        pre_cancel.cancel();
        let cfg = ag_mem_types::Config::default();
        let err = ag_mem_engine::op_inspect_filtered(
            &layout,
            &cfg,
            "stats",
            None,
            None,
            None,
            &ag_mem_store::WorkspacePolicy::Unrestricted,
            None,
            false,
            7,
            None,
            None,
            50,
            Some(&pre_cancel),
        )
        .unwrap_err();
        assert_eq!(err.code(), ag_mem_types::ErrorCode::Cancelled);
        drop(h);
        drop(tel);
    }
}

#[test]
fn mcp_all_6_tools_trust_hit_buffer_ro_pool_and_canonical_scope_key() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();

    let ws = dir.path().join("pool_repo");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join(".ag-memory-root"), "").unwrap();

    // Verify canonical write_scope_key resolves workspace_path & project_id to same vault file
    let ctx_obj = ag_mem_mcp::McpContext::new(layout.clone(), vec![]);
    let rec_res = ag_mem_mcp::dispatch_tool(
        &ctx_obj,
        "record",
        &json!({
            "workspace_path": ws.to_string_lossy(),
            "kind": "gotcha",
            "title": "Hit buffer async flush test",
            "summary": "Verify RO get overlays and flushes hits on drain",
            "why_context": "Zero write lock on get",
            "search_aliases": "hit_buffer 命中计数 缓存刷盘"
        }),
        &CancelToken::new(),
    )
    .unwrap();
    assert_eq!(rec_res["trust"], "data-only");
    let mid = rec_res["memory_id"].as_str().unwrap().to_string();

    let rt = ag_mem_store::RuntimeStore::open_ro(&layout.runtime_db())
        .unwrap()
        .unwrap();
    let proj = rt.list_projects().unwrap().into_iter().next().unwrap();
    drop(rt);
    let k_ws = ag_mem_mcp::dispatch::write_scope_key(
        &ctx_obj,
        "record",
        &json!({ "workspace_path": ws.to_string_lossy() }),
    );
    let k_pid = ag_mem_mcp::dispatch::write_scope_key(
        &ctx_obj,
        "record",
        &json!({ "project_id": proj.project_id }),
    );
    assert_eq!(k_ws, k_pid, "workspace_path and project_id must share one write mutex");

    // Verify RO get buffers hit_count and overlays it immediately
    let get1 = ag_mem_mcp::dispatch_tool(
        &ctx_obj,
        "get",
        &json!({ "workspace_path": ws.to_string_lossy(), "ids": [mid] }),
        &CancelToken::new(),
    )
    .unwrap();
    assert_eq!(get1["trust"], "data-only");
    assert_eq!(get1["memories"][0]["hit_count"], 1);
    assert_eq!(ctx_obj.hit_buffer.pending_len(), 1);

    // Search, inspect, mutate, gc_ops ALL carry trust='data-only'
    for (tool, args) in [
        ("search", json!({ "workspace_path": ws.to_string_lossy(), "query": "hit_buffer" })),
        ("inspect", json!({ "action": "status", "workspace_path": ws.to_string_lossy() })),
        ("mutate", json!({ "action": "feedback", "workspace_path": ws.to_string_lossy(), "memory_id": mid, "verdict": "useful" })),
        ("gc_ops", json!({ "action": "tier0_sweep", "workspace_path": ws.to_string_lossy() })),
    ] {
        let out = ag_mem_mcp::dispatch_tool(&ctx_obj, tool, &args, &CancelToken::new()).unwrap();
        assert_eq!(out["trust"], "data-only", "tool {tool} missing trust='data-only'");
    }

    // Flush buffer -> DB now reflects hit_count=1
    assert!(ctx_obj.hit_buffer.flush_all() >= 1);
    let vp = layout.vaults_dir().join(&proj.vault_file);
    let v = VaultStore::open_ro(&vp).unwrap().unwrap();
    assert_eq!(v.get_memory(&mid).unwrap().unwrap().state.hit_count, 1);

    // Verify VaultRoPool drops cancelled handle instead of reusing it
    let mut pooled = ctx_obj.ro_pool.checkout(&vp).unwrap().unwrap();
    pooled.mark_drop();
    let len_before = ctx_obj.ro_pool.cached_len();
    drop(pooled);
    assert_eq!(ctx_obj.ro_pool.cached_len(), len_before, "cancelled handle must not re-enter RO pool");

    // Verify VaultRoPool caps cache at <= 16 entries
    for i in 0..20 {
        let p = dir.path().join(format!("lru_{i:02}.db"));
        let _ = VaultStore::open_rw(&p).unwrap();
        let _checked = ctx_obj.ro_pool.checkout(&p).unwrap().unwrap();
    }
    assert!(
        ctx_obj.ro_pool.cached_len() <= ag_mem_mcp::dispatch::MAX_RO_VAULT_POOL,
        "RO pool exceeded cap: {}",
        ctx_obj.ro_pool.cached_len()
    );

    // Verify strict config.toml check blocks write tools when invalid
    std::fs::write(layout.config_path(), "[bad toml = ").unwrap();
    let bad_rec = ag_mem_mcp::dispatch_tool(
        &ctx_obj,
        "record",
        &json!({
            "workspace_path": ws.to_string_lossy(),
            "kind": "gotcha",
            "title": "Should fail on invalid config",
            "summary": "Strict check",
            "why_context": "Fail closed on write"
        }),
        &CancelToken::new(),
    );
    assert!(bad_rec.is_err(), "write tool must fail on malformed config.toml");

    // Verify server EOF drain flushes pending HitBuffer automatically
    std::fs::write(
        layout.config_path(),
        DataLayout::render_default_config_toml(),
    )
    .unwrap();
    let mut fds = [-1i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let (rd_fd, wr_fd) = (fds[0], fds[1]);
    let sink = SharedSink::default();
    let sink_c = sink.clone();
    let layout_c = layout.clone();
    let server = thread::spawn(move || {
        run_mcp_on_fds(layout_c, vec![], rd_fd, Box::new(sink_c), false)
    });
    let get_req = lsp_frame(&json!({
        "jsonrpc": "2.0",
        "id": 901,
        "method": "tools/call",
        "params": {
            "name": "get",
            "arguments": { "workspace_path": ws.to_string_lossy(), "ids": [mid] }
        }
    }));
    unsafe {
        let _ = libc::write(wr_fd, get_req.as_ptr().cast::<libc::c_void>(), get_req.len());
        libc::close(wr_fd);
    }
    assert_eq!(server.join().unwrap(), 0);
    unsafe { libc::close(rd_fd) };
    let v2 = VaultStore::open_ro(&vp).unwrap().unwrap();
    assert_eq!(
        v2.get_memory(&mid).unwrap().unwrap().state.hit_count,
        2,
        "MCP server shutdown drain must flush HitBuffer to SQLite"
    );
}

#[test]
fn v7_ac8_ac9_ac10_framing_global_resources_schema_and_policy() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();

    // AC-8: NDJSON flush_eof without trailing '\n' + oversized frame discard recovery
    let mut dec = FrameDecoder::new();
    dec.push(br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).unwrap();
    assert!(dec.next_frame().unwrap().is_none());
    let f = dec.flush_eof().unwrap().expect("flush_eof must emit trailing NDJSON");
    assert_eq!(f.payload["id"], 1);

    let mut dec2 = FrameDecoder::new();
    assert!(dec2.push(b"Content-Length: 99999999\r\n\r\n").is_ok());
    assert!(dec2.next_frame().unwrap_err().code() == ag_mem_types::ErrorCode::InvalidArgument);

    // AC-10: schema/handler parity (no get.conversation_id, no gc_ops.force, record.confidence present)
    let tools = ag_mem_mcp::dispatch::tool_definitions();
    let tools_arr = tools.as_array().unwrap();
    let get_tool = tools_arr.iter().find(|t| t["name"] == "get").unwrap();
    assert!(get_tool["inputSchema"]["properties"].get("conversation_id").is_none());
    let gc_tool = tools_arr.iter().find(|t| t["name"] == "gc_ops").unwrap();
    assert!(gc_tool["inputSchema"]["properties"].get("force").is_none());
    let rec_tool = tools_arr.iter().find(|t| t["name"] == "record").unwrap();
    assert!(rec_tool["inputSchema"]["properties"].get("confidence").is_some());

    // memory://project/__global__/index & diagnose + unknown URI returns -32002
    let mut fds = [-1i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let (rd_fd, wr_fd) = (fds[0], fds[1]);
    let sink = SharedSink::default();
    let sink_c = sink.clone();
    let layout_c = layout.clone();
    let server = thread::spawn(move || {
        run_mcp_on_fds(layout_c, vec![], rd_fd, Box::new(sink_c), false)
    });
    let mut payload = Vec::new();
    payload.extend_from_slice(&lsp_frame(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "resources/read",
        "params": { "uri": "memory://project/__global__/index" }
    })));
    payload.extend_from_slice(&lsp_frame(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "resources/read",
        "params": { "uri": "memory://project/__global__/diagnose" }
    })));
    payload.extend_from_slice(&lsp_frame(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "resources/read",
        "params": { "uri": "memory://project/does-not-exist/bogus" }
    })));
    // Trailing NDJSON without '\n' flushed at EOF!
    payload.extend_from_slice(br#"{"jsonrpc":"2.0","id":4,"method":"ping"}"#);
    unsafe {
        let _ = libc::write(wr_fd, payload.as_ptr().cast::<libc::c_void>(), payload.len());
        libc::close(wr_fd);
    }
    assert_eq!(server.join().unwrap(), 0);
    unsafe { libc::close(rd_fd) };
    let out_bytes = sink.0.lock().unwrap().clone();
    let mut out_dec = FrameDecoder::new();
    out_dec.push(&out_bytes).unwrap();
    let mut resps = std::collections::HashMap::new();
    while let Ok(Some(fr)) = out_dec.next_frame() {
        if let Some(id) = fr.payload.get("id").and_then(Value::as_i64) {
            resps.insert(id, fr.payload);
        }
    }
    assert!(resps[&1].get("result").is_some(), "global pinned failed: {:?}", resps[&1]);
    assert!(resps[&2].get("result").is_some(), "global status failed: {:?}", resps[&2]);
    assert_eq!(resps[&3]["error"]["code"], -32002);
    assert!(resps[&4].get("result").is_some(), "trailing NDJSON ping without newline failed");

    // AC-9: unscoped inspect(logs/stats) with Allowlist must NOT leak forbidden project telemetry
    let allowed_ws = dir.path().join("ok_ws");
    let blocked_ws = dir.path().join("no_ws");
    std::fs::create_dir_all(&allowed_ws).unwrap();
    std::fs::write(allowed_ws.join(".ag-memory-root"), "").unwrap();
    std::fs::create_dir_all(&blocked_ws).unwrap();
    std::fs::write(blocked_ws.join(".ag-memory-root"), "").unwrap();
    let rt = ag_mem_store::RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let ok_ctx = ag_mem_store::resolve_workspace(allowed_ws.to_str().unwrap(), None).unwrap();
    let no_ctx = ag_mem_store::resolve_workspace(blocked_ws.to_str().unwrap(), None).unwrap();
    rt.upsert_project(&ok_ctx, ag_mem_types::now_ts()).unwrap();
    rt.upsert_project(&no_ctx, ag_mem_types::now_ts()).unwrap();
    drop(rt);
    ag_mem_store::TelemetryStore::log_best_effort(
        &layout.telemetry_db(),
        "mcp",
        "search",
        "info",
        &ok_ctx.project_id,
        "ok",
        "",
        1.0,
        "ok",
        "",
        &json!({}),
    );
    ag_mem_store::TelemetryStore::log_best_effort(
        &layout.telemetry_db(),
        "mcp",
        "search",
        "info",
        &no_ctx.project_id,
        "no",
        "",
        1.0,
        "ok",
        "",
        &json!({}),
    );
    let restricted_ctx = ag_mem_mcp::McpContext::with_policy(
        layout.clone(),
        ag_mem_store::WorkspacePolicy::Allowlist(vec![std::fs::canonicalize(&allowed_ws).unwrap()]),
    );
    let logs_out = ag_mem_mcp::dispatch_tool(
        &restricted_ctx,
        "inspect",
        &json!({ "action": "logs", "days": 7 }),
        &CancelToken::new(),
    )
    .unwrap();
    let events = logs_out["events"].as_array().unwrap();
    assert!(events.iter().any(|e| e["project_id"] == ok_ctx.project_id));
    assert!(
        events.iter().all(|e| e["project_id"] != no_ctx.project_id),
        "unscoped logs leaked forbidden project!"
    );
    let stats_out = ag_mem_mcp::dispatch_tool(
        &restricted_ctx,
        "inspect",
        &json!({ "action": "stats", "days": 7 }),
        &CancelToken::new(),
    )
    .unwrap();
    assert_eq!(stats_out["stats"]["total_events"], 1);
}

#[test]
fn v7_ac8_hit_buffer_non_busy_retry_cap_and_dup_req_id() {
    let dir = tempfile::tempdir().unwrap();
    let hb = ag_mem_mcp::dispatch::HitBuffer::default();
    // Point at an existing non-SQLite regular file so open_with_profile_rw fails with a non-busy error
    let bad_vp = dir.path().join("not_sqlite.db");
    std::fs::write(&bad_vp, b"not a sqlite database").unwrap();
    hb.record(vec![(bad_vp, "M-123".to_string())], ag_mem_types::now_ts());
    assert_eq!(hb.pending_len(), 1);
    let _ = hb.flush_all(); // retry 1
    assert_eq!(hb.pending_len(), 1);
    let _ = hb.flush_all(); // retry 2
    assert_eq!(hb.pending_len(), 1);
    let _ = hb.flush_all(); // retry 3 -> dropped!
    assert_eq!(hb.pending_len(), 0, "HitBuffer must drop non-busy errors after 3 retries");

    // Duplicate in-flight req_id returns -32600
    let layout = DataLayout::new(dir.path().join("data_dup"));
    ensure_data_layout(&layout).unwrap();
    let mut fds = [-1i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let (rd_fd, wr_fd) = (fds[0], fds[1]);
    let sink = SharedSink::default();
    let sink_c = sink.clone();
    let layout_c = layout.clone();
    let server = thread::spawn(move || {
        run_mcp_on_fds(layout_c, vec![], rd_fd, Box::new(sink_c), false)
    });
    let mut payload = Vec::new();
    let req = lsp_frame(&json!({
        "jsonrpc": "2.0",
        "id": 555,
        "method": "tools/call",
        "params": { "name": "inspect", "arguments": { "action": "audit" } }
    }));
    payload.extend_from_slice(&req);
    payload.extend_from_slice(&req);
    unsafe {
        let _ = libc::write(wr_fd, payload.as_ptr().cast::<libc::c_void>(), payload.len());
        libc::close(wr_fd);
    }
    assert_eq!(server.join().unwrap(), 0);
    unsafe { libc::close(rd_fd) };
    let out_bytes = sink.0.lock().unwrap().clone();
    let mut dec = FrameDecoder::new();
    dec.push(&out_bytes).unwrap();
    let mut saw_dup_err = false;
    while let Ok(Some(f)) = dec.next_frame() {
        if f.payload.get("id") == Some(&json!(555)) && f.payload["error"]["code"] == -32600 {
            saw_dup_err = true;
        }
    }
    assert!(saw_dup_err, "expected -32600 on duplicate in-flight request id");
}
