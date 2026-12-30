use crate::dispatch::{
    dispatch_tool_with_request_params, extract_conv_hash_from_params, handle_resource_read,
    is_write_tool, resource_definitions, tool_definitions, write_scope_keys, CancelToken,
    McpContext, SERVER_INSTRUCTIONS, SUPPORTED_PROTOCOLS,
};
use crate::framing::{write_frame, FrameDecoder, FrameMode};
use ag_mem_store::WorkspacePolicy;
use ag_mem_types::{DataLayout, ErrorCode};
use crossbeam_channel::{bounded, unbounded, Sender};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

static SIGNAL_PIPE_WR: AtomicI32 = AtomicI32::new(-1);

extern "C" fn on_shutdown_signal(_sig: libc::c_int) {
    let fd = SIGNAL_PIPE_WR.load(Ordering::Relaxed);
    if fd >= 0 {
        let byte: u8 = 1;
        unsafe {
            let _ = libc::write(fd, (&byte as *const u8).cast::<libc::c_void>(), 1);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ReqIdKey {
    Int(i64),
    Uint(u64),
    Str(String),
    Other(String),
}

impl ReqIdKey {
    fn from_value(v: &Value) -> Self {
        match v {
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Self::Int(i)
                } else if let Some(u) = n.as_u64() {
                    Self::Uint(u)
                } else {
                    Self::Other(n.to_string())
                }
            }
            Value::String(s) => Self::Str(s.clone()),
            other => Self::Other(other.to_string()),
        }
    }
}

struct OutFrame {
    mode: FrameMode,
    payload: Value,
}

struct WorkItem {
    req_id: Value,
    req_key: ReqIdKey,
    gen: u64,
    mode: FrameMode,
    method: String,
    params: Value,
    cancel: CancelToken,
}

struct ServerState {
    ctx: McpContext,
    inflight: Mutex<HashMap<ReqIdKey, (u64, CancelToken)>>,
    next_gen: AtomicU64,
}

impl ServerState {
    fn remove_inflight_if_gen(&self, key: &ReqIdKey, gen: u64) {
        let mut map = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
        if map.get(key).is_some_and(|(g, _)| *g == gen) {
            map.remove(key);
        }
    }

    fn cancel_all_inflight(&self) {
        let map = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
        for (_, tok) in map.values() {
            tok.cancel();
        }
    }
}

/// Run the pure-`std` cancellable MCP server over stdio (`STDIN_FILENO` / `STDOUT_FILENO`).
pub fn run_mcp_stdio(layout: DataLayout) -> i32 {
    run_mcp_stdio_with_default_workspace(layout, None)
}

fn ensure_mcp_data_layout(layout: &DataLayout) -> ag_mem_types::AppResult<()> {
    // Zero-init cold start with zero extra SQLite I/O on warm starts.
    if !layout.runtime_db().exists()
        || !layout.global_vault_db().exists()
        || !layout.config_path().exists()
    {
        ag_mem_store::ensure_data_layout(layout)?;
    }
    Ok(())
}

/// Run the pure-`std` cancellable MCP server over stdio with optional default workspace fallback.
/// Precedence: explicit `--workspace` arg > `AG_MEMORY_DEFAULT_WORKSPACE` env var > `None`.
pub fn run_mcp_stdio_with_default_workspace(
    layout: DataLayout,
    default_workspace: Option<std::path::PathBuf>,
) -> i32 {
    std::env::set_var("AG_MEMORY_MCP_MODE", "1");
    let policy = WorkspacePolicy::from_env();

    let raw_default = default_workspace
        .map(|p| p.to_string_lossy().into_owned())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("AG_MEMORY_DEFAULT_WORKSPACE")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });

    let validated_default = match raw_default {
        Some(raw) => {
            let expanded = ag_mem_types::expand_tilde(raw.trim());
            let canon = std::fs::canonicalize(&expanded).unwrap_or(expanded);
            let ws_str = canon.to_string_lossy().into_owned();
            if let Err(err) = policy.check_path(&ws_str) {
                eprintln!(
                    "ag-memory mcp: default workspace blocked by WorkspacePolicy: {err}"
                );
                return 1;
            }
            Some(ws_str)
        }
        None => None,
    };

    if let Err(err) = ensure_mcp_data_layout(&layout) {
        eprintln!(
            "ag-memory mcp: failed to initialize data directory '{}': {err}",
            layout.root.display()
        );
        return 1;
    }

    run_mcp_on_fds_with_policy_and_default(
        layout,
        policy,
        validated_default,
        libc::STDIN_FILENO,
        Box::new(std::io::stdout()),
        true,
    )
}

/// Run the MCP server on arbitrary input FD + boxed writer (keeps legacy Vec<PathBuf> signature).
pub fn run_mcp_on_fds(
    layout: DataLayout,
    allowed_workspaces: Vec<std::path::PathBuf>,
    in_fd: RawFd,
    writer_sink: Box<dyn Write + Send>,
    install_signals: bool,
) -> i32 {
    run_mcp_on_fds_with_policy(
        layout,
        WorkspacePolicy::from_paths(allowed_workspaces),
        in_fd,
        writer_sink,
        install_signals,
    )
}

/// Run the MCP server with explicit fail-closed `WorkspacePolicy`.
/// Never mutates `O_NONBLOCK` on `in_fd`; sets `FD_CLOEXEC | O_NONBLOCK` on signal self-pipe.
pub fn run_mcp_on_fds_with_policy(
    layout: DataLayout,
    policy: WorkspacePolicy,
    in_fd: RawFd,
    writer_sink: Box<dyn Write + Send>,
    install_signals: bool,
) -> i32 {
    run_mcp_on_fds_with_policy_and_default(layout, policy, None, in_fd, writer_sink, install_signals)
}

/// Run the MCP server with explicit `WorkspacePolicy` and optional validated default workspace.
pub fn run_mcp_on_fds_with_policy_and_default(
    layout: DataLayout,
    policy: WorkspacePolicy,
    default_workspace: Option<String>,
    in_fd: RawFd,
    mut writer_sink: Box<dyn Write + Send>,
    install_signals: bool,
) -> i32 {
    let mut sig_fds = [-1i32; 2];
    if unsafe { libc::pipe(sig_fds.as_mut_ptr()) } == 0 {
        for fd in sig_fds {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if flags >= 0 {
                let _ = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
            }
            let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if fd_flags >= 0 {
                let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) };
            }
        }
    }
    let sig_rd = sig_fds[0];
    let sig_wr = sig_fds[1];

    if install_signals && sig_wr >= 0 {
        SIGNAL_PIPE_WR.store(sig_wr, Ordering::Release);
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_shutdown_signal as *const () as usize;
            sa.sa_flags = 0;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
            libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());

            let mut sa_ign: libc::sigaction = std::mem::zeroed();
            sa_ign.sa_sigaction = libc::SIG_IGN;
            libc::sigemptyset(&mut sa_ign.sa_mask);
            libc::sigaction(libc::SIGPIPE, &sa_ign, std::ptr::null_mut());
        }
    }

    let state = Arc::new(ServerState {
        ctx: McpContext::with_policy_and_default(layout, policy, default_workspace),
        inflight: Mutex::new(HashMap::new()),
        next_gen: AtomicU64::new(1),
    });

    let (out_tx, out_rx) = unbounded::<OutFrame>();
    let (read_tx, read_rx) = bounded::<WorkItem>(64);
    let (write_tx, write_rx) = bounded::<WorkItem>(64);

    // Dedicated background HitBuffer flusher thread (Condvar-driven, zero I/O loop blocking)
    let hb_for_thread = state.ctx.hit_buffer.clone();
    let flusher_handle = thread::Builder::new()
        .name("hit-buffer-flusher".to_string())
        .spawn(move || {
            hb_for_thread.run_flusher_loop();
        })
        .expect("spawn hit-buffer-flusher");

    // 1 Writer thread
    let writer_handle = thread::Builder::new()
        .name("mcp-writer".to_string())
        .spawn(move || {
            for frame in out_rx {
                if write_frame(&mut writer_sink, frame.mode, &frame.payload).is_err() {
                    break;
                }
            }
            let _ = writer_sink.flush();
        })
        .expect("spawn mcp-writer");

    // 4 Read worker threads + 2 Write worker threads
    let mut workers = Vec::with_capacity(6);
    for idx in 0..4 {
        let rx = read_rx.clone();
        let tx = out_tx.clone();
        let st = state.clone();
        workers.push(
            thread::Builder::new()
                .name(format!("mcp-read-{idx}"))
                .spawn(move || {
                    for item in rx {
                        if item.cancel.is_cancelled() {
                            st.remove_inflight_if_gen(&item.req_key, item.gen);
                            continue;
                        }
                        let resp = execute_work_item(&st, &item, false);
                        st.remove_inflight_if_gen(&item.req_key, item.gen);
                        if let Some(payload) = resp {
                            if !item.cancel.is_cancelled() {
                                let _ = tx.send(OutFrame {
                                    mode: item.mode,
                                    payload,
                                });
                            }
                        }
                    }
                })
                .expect("spawn mcp-read worker"),
        );
    }

    for idx in 0..2 {
        let rx = write_rx.clone();
        let tx = out_tx.clone();
        let st = state.clone();
        workers.push(
            thread::Builder::new()
                .name(format!("mcp-write-{idx}"))
                .spawn(move || {
                    for item in rx {
                        if item.cancel.is_cancelled() {
                            st.remove_inflight_if_gen(&item.req_key, item.gen);
                            continue;
                        }
                        let resp = execute_work_item(&st, &item, true);
                        st.remove_inflight_if_gen(&item.req_key, item.gen);
                        if let Some(payload) = resp {
                            if !item.cancel.is_cancelled() {
                                let _ = tx.send(OutFrame {
                                    mode: item.mode,
                                    payload,
                                });
                            }
                        }
                    }
                })
                .expect("spawn mcp-write worker"),
        );
    }

    let mut decoder = FrameDecoder::new();
    let mut raw_buf = [0u8; 8192];
    let mut eof_or_signal = false;
    let mut got_signal = false;
    let mut last_mode = FrameMode::Ndjson;

    // Poll loop WITHOUT mutating O_NONBLOCK on in_fd
    while !eof_or_signal {
        let mut pfds = [
            libc::pollfd {
                fd: in_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: sig_rd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let nfds = if sig_rd >= 0 { 2 } else { 1 };
        let pret = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, 250) };
        if pret < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if pret == 0 {
            continue;
        }

        if sig_rd >= 0 && (pfds[1].revents & libc::POLLIN) != 0 {
            got_signal = true;
            state.cancel_all_inflight();
            break;
        }

        if (pfds[0].revents & (libc::POLLERR | libc::POLLNVAL)) != 0
            && (pfds[0].revents & (libc::POLLIN | libc::POLLHUP)) == 0
        {
            break;
        }

        if (pfds[0].revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
            let n = unsafe {
                libc::read(
                    in_fd,
                    raw_buf.as_mut_ptr().cast::<libc::c_void>(),
                    raw_buf.len(),
                )
            };
            if n > 0 {
                if let Err(err) = decoder.push(&raw_buf[..n as usize]) {
                    let _ = out_tx.send(OutFrame {
                        mode: last_mode,
                        payload: jsonrpc_error(Value::Null, -32700, &err.to_string()),
                    });
                }
                loop {
                    match decoder.next_frame() {
                        Ok(Some(frame)) => {
                            last_mode = frame.mode;
                            handle_incoming_payload(
                                &state,
                                frame.mode,
                                frame.payload,
                                &read_tx,
                                &write_tx,
                                &out_tx,
                            );
                        }
                        Ok(None) => break,
                        Err(err) => {
                            let _ = out_tx.send(OutFrame {
                                mode: last_mode,
                                payload: jsonrpc_error(Value::Null, -32700, &err.to_string()),
                            });
                        }
                    }
                }
            } else if n == 0 {
                eof_or_signal = true;
            } else {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted
                    || err.kind() == std::io::ErrorKind::WouldBlock
                {
                    continue;
                }
                eof_or_signal = true;
            }
        }
    }

    // Flush any trailing NDJSON frame without '\n' on clean EOF
    if !got_signal {
        match decoder.flush_eof() {
            Ok(Some(frame)) => {
                handle_incoming_payload(
                    &state,
                    frame.mode,
                    frame.payload,
                    &read_tx,
                    &write_tx,
                    &out_tx,
                );
            }
            Ok(None) => {}
            Err(err) => {
                let _ = out_tx.send(OutFrame {
                    mode: last_mode,
                    payload: jsonrpc_error(Value::Null, -32700, &err.to_string()),
                });
            }
        }
    }

    // Graceful drain: wait for workers, signal & join flusher (runs final flush_all), close writer
    drop(read_tx);
    drop(write_tx);
    for h in workers {
        let _ = h.join();
    }
    state.ctx.hit_buffer.signal_shutdown();
    let _ = flusher_handle.join();
    drop(out_tx);
    let _ = writer_handle.join();

    if install_signals {
        SIGNAL_PIPE_WR.store(-1, Ordering::Release);
    }
    if sig_rd >= 0 {
        unsafe { libc::close(sig_rd) };
    }
    if sig_wr >= 0 {
        unsafe { libc::close(sig_wr) };
    }
    0
}

fn handle_incoming_payload(
    state: &Arc<ServerState>,
    mode: FrameMode,
    payload: Value,
    read_tx: &Sender<WorkItem>,
    write_tx: &Sender<WorkItem>,
    out_tx: &Sender<OutFrame>,
) {
    if let Value::Array(batch) = payload {
        if batch.is_empty() {
            let _ = out_tx.send(OutFrame {
                mode,
                payload: jsonrpc_error(Value::Null, -32600, "empty JSON-RPC batch"),
            });
            return;
        }
        // MCP 2025-11-25 forbids JSON-RPC batching; reject every entry explicitly with -32600.
        for item in batch {
            let id = item
                .as_object()
                .and_then(|o| o.get("id"))
                .cloned()
                .unwrap_or(Value::Null);
            let _ = out_tx.send(OutFrame {
                mode,
                payload: jsonrpc_error(id, -32600, "JSON-RPC batching is forbidden by MCP 2025-11-25"),
            });
        }
        return;
    }
    if !payload.is_object() {
        let _ = out_tx.send(OutFrame {
            mode,
            payload: jsonrpc_error(Value::Null, -32600, "invalid JSON-RPC request"),
        });
        return;
    }
    handle_incoming_frame(state, mode, payload, read_tx, write_tx, out_tx);
}

fn handle_incoming_frame(
    state: &Arc<ServerState>,
    mode: FrameMode,
    msg: Value,
    read_tx: &Sender<WorkItem>,
    write_tx: &Sender<WorkItem>,
    out_tx: &Sender<OutFrame>,
) {
    let method = msg
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let req_id = msg.get("id").cloned();
    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

    let Some(id) = req_id else {
        if method == "notifications/cancelled" {
            if let Some(cid) = params.get("requestId") {
                let key = ReqIdKey::from_value(cid);
                let map = state.inflight.lock().unwrap_or_else(|e| e.into_inner());
                if let Some((_, tok)) = map.get(&key) {
                    tok.cancel();
                }
            }
        }
        return;
    };
    match method.as_str() {
        "initialize" => {
            let client_proto = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(SUPPORTED_PROTOCOLS[0]);
            let chosen = if SUPPORTED_PROTOCOLS.contains(&client_proto) {
                client_proto
            } else {
                SUPPORTED_PROTOCOLS[0]
            };
            let _ = out_tx.send(OutFrame {
                mode,
                payload: json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": chosen,
                        "capabilities": {
                            "tools": { "listChanged": false },
                            "resources": { "subscribe": false, "listChanged": false }
                        },
                        "serverInfo": {
                            "name": "ag-memory_store",
                            "version": env!("CARGO_PKG_VERSION")
                        },
                        "instructions": SERVER_INSTRUCTIONS
                    }
                }),
            });
            return;
        }
        "ping" => {
            let _ = out_tx.send(OutFrame {
                mode,
                payload: json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            });
            return;
        }
        "tools/list" => {
            let _ = out_tx.send(OutFrame {
                mode,
                payload: json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "tools": tool_definitions() }
                }),
            });
            return;
        }
        "resources/list" => {
            let defs = resource_definitions();
            let _ = out_tx.send(OutFrame {
                mode,
                payload: json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "resources": defs["resources"] }
                }),
            });
            return;
        }
        "resources/templates/list" => {
            let defs = resource_definitions();
            let _ = out_tx.send(OutFrame {
                mode,
                payload: json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "resourceTemplates": defs["resourceTemplates"] }
                }),
            });
            return;
        }
        _ => {}
    }

    let req_key = ReqIdKey::from_value(&id);
    let gen = state.next_gen.fetch_add(1, Ordering::Relaxed);
    let cancel = CancelToken::new();
    {
        let mut map = state.inflight.lock().unwrap_or_else(|e| e.into_inner());
        if map.contains_key(&req_key) {
            let _ = out_tx.send(OutFrame {
                mode,
                payload: jsonrpc_error(id, -32600, "duplicate in-flight request id"),
            });
            return;
        }
        map.insert(req_key.clone(), (gen, cancel.clone()));
    }

    let is_write = method == "tools/call"
        && params
            .get("name")
            .and_then(Value::as_str)
            .map(is_write_tool)
            .unwrap_or(false);

    let item = WorkItem {
        req_id: id,
        req_key,
        gen,
        mode,
        method,
        params,
        cancel,
    };

    let req_id_for_err = item.req_id.clone();
    let req_key_for_err = item.req_key.clone();
    let gen_for_err = item.gen;
    let send_res = if is_write {
        write_tx.try_send(item)
    } else {
        read_tx.try_send(item)
    };
    if send_res.is_err() {
        state.remove_inflight_if_gen(&req_key_for_err, gen_for_err);
        let _ = out_tx.send(OutFrame {
            mode,
            payload: jsonrpc_error(req_id_for_err, -32000, "server worker queue full"),
        });
    }
}

fn execute_work_item(state: &Arc<ServerState>, item: &WorkItem, is_write: bool) -> Option<Value> {
    let t0 = Instant::now();
    match item.method.as_str() {
        "tools/call" => {
            let tool_name = item
                .params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("");
            let args = item
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            let scope_mtxs = if is_write {
                let keys = write_scope_keys(&state.ctx, tool_name, &args);
                state.ctx.scope_locks.acquire_sorted(keys)
            } else {
                Vec::new()
            };
            let _scope_guards: Vec<_> = scope_mtxs
                .iter()
                .map(|m| m.lock().unwrap_or_else(|e| e.into_inner()))
                .collect();

            let outcome = dispatch_tool_with_request_params(
                &state.ctx,
                tool_name,
                &args,
                Some(&item.params),
                &item.cancel,
            );
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let arg_pid = args.get("project_id").and_then(Value::as_str).unwrap_or("");
            let meta = outcome.meta;
            let pid = if !meta.project_id.is_empty() {
                meta.project_id.as_str()
            } else {
                arg_pid
            };
            let details = meta.to_details_json();

            match outcome.result {
                Ok(payload) => {
                    state.ctx.telemetry.log(
                        "mcp",
                        tool_name,
                        "info",
                        pid,
                        &meta.slug,
                        &meta.conv_hash,
                        elapsed_ms,
                        &meta.outcome,
                        "",
                        &details,
                    );
                    let text =
                        serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
                    Some(json!({
                        "jsonrpc": "2.0",
                        "id": item.req_id,
                        "result": {
                            "content": [{ "type": "text", "text": text }],
                            "isError": false
                        }
                    }))
                }
                Err(err) if err.code() == ErrorCode::Cancelled => {
                    state.ctx.telemetry.log(
                        "mcp",
                        tool_name,
                        "warn",
                        pid,
                        &meta.slug,
                        &meta.conv_hash,
                        elapsed_ms,
                        err.code().as_str(),
                        &err.to_string(),
                        &details,
                    );
                    None
                }
                Err(err) => {
                    state.ctx.telemetry.log(
                        "mcp",
                        tool_name,
                        "warn",
                        pid,
                        &meta.slug,
                        &meta.conv_hash,
                        elapsed_ms,
                        err.code().as_str(),
                        &err.to_string(),
                        &details,
                    );
                    let err_text = serde_json::to_string(&err.to_error_json())
                        .unwrap_or_else(|_| err.to_string());
                    Some(json!({
                        "jsonrpc": "2.0",
                        "id": item.req_id,
                        "result": {
                            "content": [{ "type": "text", "text": err_text }],
                            "isError": true
                        }
                    }))
                }
            }
        }
        "resources/read" => {
            let uri = item.params.get("uri").and_then(Value::as_str).unwrap_or("");
            let conv_h = extract_conv_hash_from_params(&item.params);
            let res = handle_resource_read(&state.ctx, uri, &item.cancel);
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            match res {
                Ok(val) => {
                    state.ctx.telemetry.log(
                        "mcp",
                        "resources/read",
                        "info",
                        "",
                        "",
                        &conv_h,
                        elapsed_ms,
                        "ok",
                        "",
                        &json!({ "uri": uri }),
                    );
                    Some(json!({ "jsonrpc": "2.0", "id": item.req_id, "result": val }))
                }
                Err(err) if err.code() == ErrorCode::Cancelled => None,
                Err(err) if err.code() == ErrorCode::ConflictNotFound => {
                    state.ctx.telemetry.log(
                        "mcp",
                        "resources/read",
                        "warn",
                        "",
                        "",
                        &conv_h,
                        elapsed_ms,
                        err.code().as_str(),
                        &err.to_string(),
                        &json!({ "uri": uri }),
                    );
                    Some(jsonrpc_error(item.req_id.clone(), -32002, &err.to_string()))
                }
                Err(err) => {
                    state.ctx.telemetry.log(
                        "mcp",
                        "resources/read",
                        "warn",
                        "",
                        "",
                        &conv_h,
                        elapsed_ms,
                        err.code().as_str(),
                        &err.to_string(),
                        &json!({ "uri": uri }),
                    );
                    Some(jsonrpc_error(item.req_id.clone(), -32602, &err.to_string()))
                }
            }
        }
        other => Some(jsonrpc_error(
            item.req_id.clone(),
            -32601,
            &format!("method not found: {other}"),
        )),
    }
}

fn jsonrpc_error(id: Value, code: i64, msg: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": msg
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonrpc_batch_is_rejected_with_32600() {
        let dir = tempfile::TempDir::new().unwrap();
        let layout = DataLayout::new(dir.path().join("data"));
        ag_mem_store::ensure_data_layout(&layout).unwrap();
        let state = Arc::new(ServerState {
            ctx: McpContext::new(layout, vec![]),
            inflight: Mutex::new(HashMap::new()),
            next_gen: AtomicU64::new(1),
        });
        let (read_tx, _read_rx) = unbounded();
        let (write_tx, _write_rx) = unbounded();
        let (out_tx, out_rx) = unbounded();

        let batch = json!([
            { "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} },
            { "jsonrpc": "2.0", "id": "abc", "method": "ping" }
        ]);
        handle_incoming_payload(&state, FrameMode::Ndjson, batch, &read_tx, &write_tx, &out_tx);
        let r1 = out_rx.try_recv().unwrap();
        let r2 = out_rx.try_recv().unwrap();
        assert_eq!(r1.payload["id"], 1);
        assert_eq!(r1.payload["error"]["code"], -32600);
        assert_eq!(r2.payload["id"], "abc");
        assert_eq!(r2.payload["error"]["code"], -32600);
    }

    #[test]
    fn execute_work_item_propagates_protocol_meta_conv_hash_for_tools_and_resources() {
        let dir = tempfile::TempDir::new().unwrap();
        let layout = DataLayout::new(dir.path().join("data"));
        ag_mem_store::ensure_data_layout(&layout).unwrap();
        let state = Arc::new(ServerState {
            ctx: McpContext::new(layout.clone(), vec![]),
            inflight: Mutex::new(HashMap::new()),
            next_gen: AtomicU64::new(1),
        });

        let conv_tool = "conv-mcp-proto-meta-tool";
        let tool_item = WorkItem {
            req_id: json!(101),
            req_key: ReqIdKey::Int(101),
            gen: 1,
            mode: FrameMode::Ndjson,
            method: "tools/call".to_string(),
            params: json!({
                "name": "search",
                "arguments": { "scope": "global", "query": "smoke" },
                "_meta": { "conversationId": conv_tool }
            }),
            cancel: CancelToken::new(),
        };
        let tool_resp = execute_work_item(&state, &tool_item, false)
            .expect("tools/call must return response");
        assert_eq!(tool_resp["result"]["isError"], false);

        let conv_res = "conv-mcp-proto-meta-res";
        let res_item = WorkItem {
            req_id: json!(102),
            req_key: ReqIdKey::Int(102),
            gen: 2,
            mode: FrameMode::Ndjson,
            method: "resources/read".to_string(),
            params: json!({
                "uri": "memory://projects",
                "_meta": { "conversationId": conv_res }
            }),
            cancel: CancelToken::new(),
        };
        let res_resp = execute_work_item(&state, &res_item, false)
            .expect("resources/read must return response");
        assert!(res_resp["result"]["contents"].is_array());

        let tel = ag_mem_store::TelemetryStore::open_ro(&layout.telemetry_db())
            .unwrap()
            .expect("telemetry.db must exist");
        let tool_ev_hash: String = tel
            .conn()
            .query_row(
                "SELECT conv_hash FROM events WHERE component = 'mcp' AND action = 'search' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(tool_ev_hash, ag_mem_types::conv_hash(conv_tool));

        let metric_hash: String = tel
            .conn()
            .query_row(
                "SELECT conv_hash FROM tool_metrics WHERE metric_type = 'mcp_search' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(metric_hash, ag_mem_types::conv_hash(conv_tool));

        let res_ev_hash: String = tel
            .conn()
            .query_row(
                "SELECT conv_hash FROM events WHERE component = 'mcp' AND action = 'resources/read' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(res_ev_hash, ag_mem_types::conv_hash(conv_res));
    }

    #[test]
    fn mcp_stdio_fails_fast_when_data_layout_cannot_be_initialized() {
        let dir = tempfile::TempDir::new().unwrap();
        let file_as_root = dir.path().join("not_a_dir");
        std::fs::write(&file_as_root, b"occupied").unwrap();
        let layout = DataLayout::new(file_as_root);
        let err = ensure_mcp_data_layout(&layout)
            .expect_err("expected error when ensure_data_layout fails on non-directory root");
        assert!(
            err.to_string().contains("expected directory")
                || err.code() == ErrorCode::StorageIo,
            "unexpected error: {err}"
        );
    }
}
