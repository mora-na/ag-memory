use ag_mem_text::scrub_text;
use ag_mem_types::HookPayload;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const GATE_PREFIXES: &[&str] = &[
    "GOAL: Try to falsify",
    "GOAL: Independently decide whether each frozen AC",
    "WORKER (run_workflow,",
    "[plan review]",
];

const MAX_INCREMENTAL_SCAN_BYTES: usize = 4 * 1024 * 1024;
const MAX_SINGLE_LINE_BYTES: usize = 512 * 1024;
const ROTATION_TAIL_BYTES: i64 = 256 * 1024;
const CONCLUSION_TAIL_BYTES: i64 = 64 * 1024;

fn is_task_id_token(s: &str) -> bool {
    let Some((conv, tail)) = s.rsplit_once("/task-") else {
        return false;
    };
    !conv.is_empty() && !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit())
}

fn find_bg_launch_task_id(content: &str) -> Option<String> {
    let lower = content.to_ascii_lowercase();
    let mut from = 0;
    while let Some(pos) = lower[from..].find("task id") {
        let rest_start = from + pos + "task id".len();
        let rest = content[rest_start..]
            .trim_start_matches(|c: char| c.is_whitespace() || c == ':' || c == '=' || c == '"' || c == '\'');
        let tok: String = rest
            .chars()
            .take_while(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | ',' | ')' | ']' | ';'))
            .collect();
        let tok = tok.trim_end_matches('.');
        if is_task_id_token(tok) {
            return Some(tok.to_string());
        }
        from = rest_start;
    }
    None
}

fn find_bg_done_task_id(header: &str) -> Option<String> {
    let lower = header.to_ascii_lowercase();
    let mut from = 0;
    while let Some(pos) = lower[from..].find("task id ") {
        let after = header[from + pos + "task id ".len()..].trim_start();
        let quote = after.chars().next()?;
        if quote == '"' || quote == '\'' {
            let inner = &after[quote.len_utf8()..];
            if let Some(end_q) = inner.find(quote) {
                let tid = &inner[..end_q];
                let tail = inner[end_q + quote.len_utf8()..].trim_start().to_ascii_lowercase();
                if is_task_id_token(tid) && tail.starts_with("finished with result:") {
                    return Some(tid.to_string());
                }
            }
        }
        from += pos + "task id ".len();
    }
    None
}

fn find_exit_code_in_header(header: &str) -> Option<i32> {
    let lower = header.to_ascii_lowercase();
    let needle = "command exited with code ";
    let pos = lower.find(needle)?;
    let after = header[pos + needle.len()..].trim_start();
    let num_str: String = after
        .chars()
        .enumerate()
        .take_while(|(i, c)| c.is_ascii_digit() || (*i == 0 && *c == '-'))
        .map(|(_, c)| c)
        .collect();
    num_str.parse::<i32>().ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolationState {
    RootConfirmed,
    SubagentConfirmed,
    UnknownPending,
}

#[derive(Debug, Clone, Copy)]
pub struct IsolationFlags {
    pub state: IsolationState,
    pub is_gc: bool,
    pub is_structural_gate: bool,
    pub is_subagent: bool,
}

/// 3-state authoritative subagent isolation FSM:
/// - `SubagentConfirmed`: explicit GC / parent_id / SUBAGENT / gate prefix / mismatched env IDs / non-user transcript.
/// - `RootConfirmed`: matching env IDs OR transcript begins with explicit user message.
/// - `UnknownPending`: neither authoritative env nor user transcript seen yet (e.g. `SYSTEM_SDK`-only start).
pub fn classify_isolation(payload: &HookPayload, is_session_start: bool) -> IsolationFlags {
    let traj = payload.trajectory_source.as_deref().unwrap_or("");
    let parent_id = payload.parent_conversation_id.as_deref().unwrap_or("");
    let last_in = payload.last_user_input.as_deref().unwrap_or("");
    let trimmed_in = last_in.trim_start();
    let transcript_path = payload.transcript_path.as_deref().unwrap_or("");

    let is_gc = trimmed_in.starts_with("[AG-MEMORY-GC]") || traj.ends_with("AGENT_API");
    let is_structural_gate = is_gc
        || !parent_id.is_empty()
        || traj.ends_with("SUBAGENT")
        || GATE_PREFIXES.iter().any(|p| trimmed_in.starts_with(p));

    if is_structural_gate {
        return IsolationFlags {
            state: IsolationState::SubagentConfirmed,
            is_gc,
            is_structural_gate: true,
            is_subagent: true,
        };
    }

    let env_conv = std::env::var("ANTIGRAVITY_CONVERSATION_ID").unwrap_or_default();
    let env_root = std::env::var("ANTIGRAVITY_ROOT_CONVERSATION_ID").unwrap_or_default();
    if !env_conv.trim().is_empty() && !env_root.trim().is_empty() {
        let is_sub = env_conv.trim() != env_root.trim();
        return IsolationFlags {
            state: if is_sub {
                IsolationState::SubagentConfirmed
            } else {
                IsolationState::RootConfirmed
            },
            is_gc,
            is_structural_gate: is_sub,
            is_subagent: is_sub,
        };
    }

    let state = classify_transcript_isolation(transcript_path, is_session_start);
    let is_sub = matches!(state, IsolationState::SubagentConfirmed);
    IsolationFlags {
        state,
        is_gc,
        is_structural_gate: false,
        is_subagent: is_sub,
    }
}

pub fn classify_transcript_isolation(
    transcript_path: &str,
    is_session_start: bool,
) -> IsolationState {
    if transcript_path.is_empty() {
        return if is_session_start {
            IsolationState::UnknownPending
        } else {
            IsolationState::RootConfirmed
        };
    }
    let p = Path::new(transcript_path);
    let Ok(file) = File::open(p) else {
        return if is_session_start {
            IsolationState::UnknownPending
        } else {
            IsolationState::RootConfirmed
        };
    };
    let mut reader = BufReader::new(file);
    let mut bytes_read = 0usize;
    let mut parsed = 0usize;
    let mut saw_strong_non_user = false;
    let mut saw_system = false;
    let mut line = String::new();

    while parsed < 12 {
        line.clear();
        let Ok(n) = reader.read_line(&mut line) else {
            break;
        };
        if n == 0 {
            break;
        }
        bytes_read += n;
        if bytes_read > 65_536 && parsed > 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(obj) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        if !obj.is_object() {
            continue;
        }
        parsed += 1;
        let src = obj
            .get("source")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_uppercase();
        let role = obj
            .get("role")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_uppercase();
        let typ = obj
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_uppercase();
        if typ == "USER_INPUT" || src.starts_with("USER") || role == "USER" {
            // Sidecar GC sessions begin with a USER_INPUT containing `[AG-MEMORY-GC]`.
            let content = obj
                .get("content")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if content.contains("[AG-MEMORY-GC]") {
                return IsolationState::SubagentConfirmed;
            }
            return IsolationState::RootConfirmed;
        }
        if matches!(src.as_str(), "MODEL" | "AGENT" | "SUBAGENT" | "AGENT_API")
            || src.contains("SUBAGENT")
            || typ == "SUBAGENT_INPUT"
        {
            saw_strong_non_user = true;
        } else if src == "SYSTEM" || src == "SYSTEM_SDK" {
            saw_system = true;
        }
    }
    if parsed == 0 {
        return IsolationState::UnknownPending;
    }
    if saw_strong_non_user {
        IsolationState::SubagentConfirmed
    } else if saw_system {
        if is_session_start {
            IsolationState::UnknownPending
        } else {
            IsolationState::SubagentConfirmed
        }
    } else {
        IsolationState::UnknownPending
    }
}

/// Stream the first 8 lines (max 128KB) of `transcript_path` checking whether a genuine
/// `<ag-memory-index ` or `<ag-memory-pin ` injection already exists.
pub fn transcript_has_injected_pin(transcript_path: &str) -> bool {
    if transcript_path.is_empty() {
        return false;
    }
    let Ok(file) = File::open(transcript_path) else {
        return false;
    };
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    let mut total_bytes = 0usize;
    let mut lines_seen = 0usize;

    while lines_seen < 8 && total_bytes < 128 * 1024 {
        line.clear();
        let Ok(n) = reader.read_line(&mut line) else {
            break;
        };
        if n == 0 {
            break;
        }
        total_bytes += n;
        lines_seen += 1;
        let trimmed = line.trim();
        if !trimmed.contains("<ag-memory-index ") && !trimmed.contains("<ag-memory-pin ") {
            continue;
        }
        let Ok(obj) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        let src = obj
            .get("source")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_uppercase();
        let typ = obj
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_uppercase();
        if src == "SYSTEM_SDK" && typ == "SYSTEM_MESSAGE" {
            let content = obj
                .get("content")
                .or_else(|| obj.get("text"))
                .or_else(|| obj.get("message"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if content.contains("<ag-memory-index ") || content.contains("<ag-memory-pin ") {
                return true;
            }
        }
    }
    false
}

/// Inspect transcript metadata and tail for `/compact` signals S2 (inode/length rollback)
/// and S3 (`COMPACT`/`SUMMARIZ` event in newly appended lines).
pub fn detect_transcript_compact(
    transcript_path: &str,
    prev_inode: i64,
    prev_offset: i64,
) -> (i64, i64, bool, bool) {
    if transcript_path.is_empty() {
        return (prev_inode, prev_offset, false, false);
    }
    let path = Path::new(transcript_path);
    let Ok(meta) = std::fs::metadata(path) else {
        return (prev_inode, prev_offset, false, false);
    };
    if !meta.is_file() {
        return (prev_inode, prev_offset, false, false);
    }
    let ino = meta.ino() as i64;
    let file_len = meta.len() as i64;
    let s2_rollback = (prev_inode > 0 && ino != prev_inode) || (prev_offset > 0 && file_len < prev_offset);

    let start = if s2_rollback {
        (file_len - CONCLUSION_TAIL_BYTES).max(0) as u64
    } else if prev_offset >= 0 && prev_offset < file_len {
        prev_offset.max(file_len - CONCLUSION_TAIL_BYTES) as u64
    } else {
        return (ino, file_len, false, false);
    };

    let mut s3_event = false;
    if let Ok(mut file) = File::open(path) {
        if file.seek(SeekFrom::Start(start)).is_ok() {
            let mut raw = Vec::new();
            if file
                .take(CONCLUSION_TAIL_BYTES as u64)
                .read_to_end(&mut raw)
                .is_ok()
            {
                let text = String::from_utf8_lossy(&raw);
                for line in text.lines() {
                    let up = line.to_ascii_uppercase();
                    if (up.contains("COMPACT") || up.contains("SUMMARIZ") || up.contains("CONTEXT_SUMMARY"))
                        && (up.contains("\"TYPE\"") || up.contains("\"SOURCE\""))
                        && (up.contains("SYSTEM") || up.contains("CHECKPOINT") || up.contains("SUMMARY"))
                    {
                        s3_event = true;
                        break;
                    }
                }
            }
        }
    }
    (ino, file_len, s2_rollback, s3_event)
}

#[derive(Debug, Clone)]
pub struct CmdExitInfo {
    pub exit_code: i32,
    pub error_tail: String,
    pub line_end_offset: i64,
}

#[derive(Debug, Clone)]
pub struct BgLaunchInfo {
    pub task_id: String,
    pub line_end_offset: i64,
}

#[derive(Debug, Clone)]
pub struct BgCompletionInfo {
    pub task_id: String,
    pub exit_code: Option<i32>,
    pub expired: bool,
    pub error_tail: String,
    pub line_end_offset: i64,
}

#[derive(Debug, Clone, Default)]
pub struct IncrementalTranscriptScan {
    pub inode: i64,
    pub eof_offset: i64,
    /// step_idx -> synchronous exit info discovered in newly appended JSONL lines
    pub cmd_exits: HashMap<i64, CmdExitInfo>,
    /// step_idx -> backgrounded task launch (`GENERIC` / `RUNNING`)
    pub bg_launched: HashMap<i64, BgLaunchInfo>,
    /// task_id -> background task completion (`SYSTEM` / `SYSTEM_MESSAGE`)
    pub bg_completed: HashMap<String, BgCompletionInfo>,
}

/// Read a single line from `reader` bounded by `max_line_bytes`.
/// Returns `Ok(Some((bytes_consumed, Some(line_bytes))))` for normal complete lines ending in `\n`,
/// `Ok(Some((bytes_consumed, None)))` when skipping an oversized line > `max_line_bytes`,
/// and `Ok(None)` on EOF or incomplete line without trailing `\n`.
fn read_bounded_complete_line<R: BufRead>(
    reader: &mut R,
    max_line_bytes: usize,
) -> std::io::Result<Option<(usize, Option<Vec<u8>>)>> {
    let mut line = Vec::new();
    let mut consumed = 0usize;
    let mut oversized = false;
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            return Ok(None);
        }
        if let Some(nl_pos) = avail.iter().position(|&b| b == b'\n') {
            let chunk_len = nl_pos + 1;
            if !oversized && line.len() + chunk_len <= max_line_bytes {
                line.extend_from_slice(&avail[..chunk_len]);
            } else {
                oversized = true;
            }
            consumed += chunk_len;
            reader.consume(chunk_len);
            return Ok(Some((consumed, if oversized { None } else { Some(line) })));
        }
        let chunk_len = avail.len();
        if !oversized && line.len() + chunk_len <= max_line_bytes {
            line.extend_from_slice(avail);
        } else {
            oversized = true;
        }
        consumed += chunk_len;
        reader.consume(chunk_len);
    }
}

/// Streaming incremental `(inode, offset)` transcript scanner:
/// - Bounds total bytes read per call to `4MB` and skips single lines > `512KB` safely to `\n`.
/// - Emits synchronous `cmd_exits`, backgrounded `bg_launched` (`GENERIC/RUNNING`), and
///   `bg_completed` (`SYSTEM/SYSTEM_MESSAGE`, handling both full and truncated-preview formats).
pub fn scan_transcript_incremental(
    transcript_path: &str,
    prev_inode: i64,
    prev_offset: i64,
) -> Option<IncrementalTranscriptScan> {
    if transcript_path.is_empty() {
        return None;
    }
    let path = Path::new(transcript_path);
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let inode = meta.ino() as i64;
    let file_len = meta.len() as i64;

    let (mut start_offset, skip_partial_first_line) =
        if inode == prev_inode && prev_offset >= 0 && prev_offset <= file_len {
            (prev_offset, false)
        } else if file_len > ROTATION_TAIL_BYTES {
            (file_len - ROTATION_TAIL_BYTES, true)
        } else {
            (0, false)
        };

    if start_offset == file_len {
        return Some(IncrementalTranscriptScan {
            inode,
            eof_offset: file_len,
            ..Default::default()
        });
    }

    let mut file = File::open(path).ok()?;
    file.seek(SeekFrom::Start(start_offset as u64)).ok()?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);

    if skip_partial_first_line {
        match read_bounded_complete_line(&mut reader, MAX_SINGLE_LINE_BYTES) {
            Ok(Some((n, _))) => start_offset += n as i64,
            _ => {
                return Some(IncrementalTranscriptScan {
                    inode,
                    eof_offset: prev_offset.max(0),
                    ..Default::default()
                });
            }
        }
    }

    let mut cursor = start_offset;
    let mut total_scanned = 0usize;
    let mut scan = IncrementalTranscriptScan {
        inode,
        eof_offset: start_offset,
        ..Default::default()
    };

    while total_scanned < MAX_INCREMENTAL_SCAN_BYTES {
        let Ok(Some((consumed, maybe_bytes))) =
            read_bounded_complete_line(&mut reader, MAX_SINGLE_LINE_BYTES)
        else {
            break;
        };
        cursor += consumed as i64;
        total_scanned += consumed;
        scan.eof_offset = cursor;

        let Some(line_bytes) = maybe_bytes else {
            continue;
        };
        let line = String::from_utf8_lossy(&line_bytes);
        let trimmed = line.trim();
        if trimmed.is_empty()
            || (!trimmed.contains("exit")
                && !trimmed.contains("Exit")
                && !trimmed.contains("RUNNING")
                && !trimmed.contains("finished with result")
                && !trimmed.contains("status"))
        {
            continue;
        }
        let Ok(obj) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };

        if let Some((step_idx, code, error_tail)) = extract_cmd_exit(&obj) {
            scan.cmd_exits.insert(
                step_idx,
                CmdExitInfo {
                    exit_code: code,
                    error_tail,
                    line_end_offset: cursor,
                },
            );
            continue;
        }

        if let Some((step_idx, task_id)) = extract_bg_launch(&obj) {
            scan.bg_launched.insert(
                step_idx,
                BgLaunchInfo {
                    task_id,
                    line_end_offset: cursor,
                },
            );
            continue;
        }

        if let Some(done) = extract_bg_completion(&obj, cursor) {
            scan.bg_completed.insert(done.task_id.clone(), done);
        }
    }

    Some(scan)
}

fn extract_bg_launch(obj: &serde_json::Value) -> Option<(i64, String)> {
    let typ = obj
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_uppercase();
    let status = obj
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_uppercase();
    if typ != "GENERIC" || status != "RUNNING" {
        return None;
    }
    let step_idx = obj
        .get("stepIdx")
        .or_else(|| obj.get("stepIndex"))
        .or_else(|| obj.get("step_idx"))
        .or_else(|| obj.get("step_index"))
        .and_then(|v| v.as_i64())?;
    let content = obj
        .get("content")
        .or_else(|| obj.get("output"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let tid = find_bg_launch_task_id(content)?;
    Some((step_idx, tid))
}

fn extract_bg_completion(obj: &serde_json::Value, line_end_offset: i64) -> Option<BgCompletionInfo> {
    let src = obj
        .get("source")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_uppercase();
    let typ = obj
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_uppercase();
    if src != "SYSTEM" || typ != "SYSTEM_MESSAGE" {
        return None;
    }
    let content = obj
        .get("content")
        .or_else(|| obj.get("message"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    // Match `Task id "<conv>/task-N" finished with result:` strictly before any `Command output:`
    let header_slice = content
        .split_once("Command output:")
        .map(|(h, _)| h)
        .unwrap_or(content);
    let task_id = find_bg_done_task_id(header_slice)?;

    if let Some(code) = find_exit_code_in_header(header_slice) {
        let error_tail = if code != 0 {
            let trimmed = content.trim();
            let char_len = trimmed.chars().count();
            let tail: String = if char_len > 600 {
                trimmed.chars().skip(char_len - 600).collect()
            } else {
                trimmed.to_string()
            };
            scrub_text(&tail, 400)
        } else {
            String::new()
        };
        return Some(BgCompletionInfo {
            task_id,
            exit_code: Some(code),
            expired: false,
            error_tail,
            line_end_offset,
        });
    }

    let lower = header_slice.to_ascii_lowercase();
    let is_expired = lower.contains("killed")
        || lower.contains("terminated")
        || lower.contains("timed out")
        || lower.contains("canceled")
        || lower.contains("cancelled");
    if is_expired {
        return Some(BgCompletionInfo {
            task_id,
            exit_code: None,
            expired: true,
            error_tail: String::new(),
            line_end_offset,
        });
    }
    None
}

fn extract_error_tail(obj: &serde_json::Value) -> String {
    let raw = obj
        .get("stderr")
        .or_else(|| obj.pointer("/result/stderr"))
        .or_else(|| obj.pointer("/output/stderr"))
        .or_else(|| obj.pointer("/commandOutput/stderr"))
        .or_else(|| obj.get("content"))
        .or_else(|| obj.get("output"))
        .or_else(|| obj.pointer("/result/output"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let char_len = trimmed.chars().count();
    let tail: String = if char_len > 600 {
        trimmed.chars().skip(char_len - 600).collect()
    } else {
        trimmed.to_string()
    };
    scrub_text(&tail, 400)
}

fn extract_cmd_exit(obj: &serde_json::Value) -> Option<(i64, i32, String)> {
    let step_idx = obj
        .get("stepIdx")
        .or_else(|| obj.get("stepIndex"))
        .or_else(|| obj.get("step_idx"))
        .or_else(|| obj.get("step_index"))
        .and_then(|v| v.as_i64())?;

    let exit_code = obj
        .get("exitCode")
        .or_else(|| obj.get("exit_code"))
        .or_else(|| obj.pointer("/result/exitCode"))
        .or_else(|| obj.pointer("/result/exit_code"))
        .or_else(|| obj.pointer("/output/exitCode"))
        .or_else(|| obj.pointer("/output/exit_code"))
        .or_else(|| obj.pointer("/commandOutput/exitCode"))
        .or_else(|| obj.pointer("/commandOutput/exit_code"))
        .or_else(|| obj.pointer("/command_output/exit_code"))
        .or_else(|| obj.pointer("/runCommand/exitCode"))
        .or_else(|| obj.pointer("/run_command/exit_code"))
        .or_else(|| obj.pointer("/commandStatus/exitCode"))
        .or_else(|| obj.pointer("/command_status/exit_code"))
        .or_else(|| obj.pointer("/metadata/exit_code"))
        .or_else(|| obj.pointer("/metadata/exitCode"))
        .and_then(|v| v.as_i64())?;

    let error_tail = if exit_code != 0 {
        extract_error_tail(obj)
    } else {
        String::new()
    };

    Some((step_idx, exit_code as i32, error_tail))
}

/// Read the tail of `transcript_path` (bounded <= 64KB) and extract the most recent
/// genuine assistant prose (`PLANNER_RESPONSE` / `ASSISTANT_MESSAGE`, never `GENERIC` tool outputs!).
pub fn extract_tail_assistant_conclusion(transcript_path: &str, max_chars: usize) -> String {
    if transcript_path.is_empty() || max_chars == 0 {
        return String::new();
    }
    let path = Path::new(transcript_path);
    let Ok(meta) = std::fs::metadata(path) else {
        return String::new();
    };
    if !meta.is_file() || meta.len() == 0 {
        return String::new();
    }
    let file_len = meta.len() as i64;
    let start = (file_len - CONCLUSION_TAIL_BYTES).max(0) as u64;
    let Ok(mut file) = File::open(path) else {
        return String::new();
    };
    if file.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut raw = Vec::new();
    if file
        .take(CONCLUSION_TAIL_BYTES as u64)
        .read_to_end(&mut raw)
        .is_err()
    {
        return String::new();
    }
    let text = String::from_utf8_lossy(&raw);
    for line in text.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(obj) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        let typ = obj
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_uppercase();
        if !matches!(typ.as_str(), "PLANNER_RESPONSE" | "ASSISTANT_MESSAGE") {
            continue;
        }
        let content = obj
            .get("content")
            .or_else(|| obj.get("text"))
            .or_else(|| obj.get("message"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if !content.is_empty() {
            return scrub_text(content, max_chars);
        }
    }
    String::new()
}
