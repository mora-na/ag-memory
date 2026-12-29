use ag_mem_text::scrub_text;
use ag_mem_types::HookPayload;
use std::borrow::Cow;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Optional comma- or newline-separated prompt prefixes indicating an isolated gate/worker session,
/// loaded dynamically from `AG_MEMORY_GATE_PREFIXES` (empty by default).
pub(crate) fn configured_gate_prefixes_from_raw(raw: &str) -> Vec<String> {
    raw.split([',', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn has_configured_gate_prefix_from_raw(trimmed_in: &str, raw: Option<&str>) -> bool {
    let Some(raw) = raw else {
        return false;
    };
    configured_gate_prefixes_from_raw(raw)
        .iter()
        .any(|p| trimmed_in.starts_with(p.as_str()))
}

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
    let gate_prefixes = std::env::var("AG_MEMORY_GATE_PREFIXES").ok();
    let env_conv = std::env::var("ANTIGRAVITY_CONVERSATION_ID").ok();
    let env_root = std::env::var("ANTIGRAVITY_ROOT_CONVERSATION_ID").ok();
    classify_isolation_with_env(
        payload,
        is_session_start,
        gate_prefixes.as_deref(),
        env_conv.as_deref(),
        env_root.as_deref(),
    )
}

pub(crate) fn classify_isolation_with_env(
    payload: &HookPayload,
    is_session_start: bool,
    gate_prefixes_raw: Option<&str>,
    env_conv: Option<&str>,
    env_root: Option<&str>,
) -> IsolationFlags {
    let traj = payload.trajectory_source.as_deref().unwrap_or("");
    let parent_id = payload.parent_conversation_id.as_deref().unwrap_or("");
    let last_in = payload.last_user_input.as_deref().unwrap_or("");
    let trimmed_in = last_in.trim_start();
    let transcript_path = payload.transcript_path.as_deref().unwrap_or("");

    let is_gc = trimmed_in.starts_with("[AG-MEMORY-GC]") || traj.ends_with("AGENT_API");
    let is_structural_gate = is_gc
        || !parent_id.is_empty()
        || traj.ends_with("SUBAGENT")
        || has_configured_gate_prefix_from_raw(trimmed_in, gate_prefixes_raw);

    if is_structural_gate {
        return IsolationFlags {
            state: IsolationState::SubagentConfirmed,
            is_gc,
            is_structural_gate: true,
            is_subagent: true,
        };
    }

    let env_conv = env_conv.unwrap_or("").trim();
    let env_root = env_root.unwrap_or("").trim();
    if !env_conv.is_empty() && !env_root.is_empty() {
        let is_sub = env_conv != env_root;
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CompactScanResult {
    pub inode: i64,
    pub offset: i64,
    pub s2_rollback: bool,
    pub s3_compact_event: bool,
    pub max_step_index: i64,
}

#[derive(serde::Deserialize)]
struct TranscriptEnvelopeMeta {
    #[serde(default)]
    source: Option<String>,
    #[serde(default, rename = "type")]
    typ: Option<String>,
    #[serde(default)]
    event: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default, alias = "stepIndex", alias = "step_idx", alias = "stepIdx")]
    step_index: Option<i64>,
}

fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|w| w.eq_ignore_ascii_case(needle_lower))
}

fn line_may_contain_compact_event(line: &[u8]) -> bool {
    contains_ascii_ci(line, b"checkpoint")
        || contains_ascii_ci(line, b"compact")
        || contains_ascii_ci(line, b"context_summary")
        || contains_ascii_ci(line, b"conversation_summary")
        || contains_ascii_ci(line, b"summariz")
}

fn is_structured_compact_event(meta: &TranscriptEnvelopeMeta) -> bool {
    let src = meta.source.as_deref().unwrap_or("").to_ascii_uppercase();
    if matches!(
        src.as_str(),
        "SYSTEM_SDK" | "MODEL" | "AGENT" | "SUBAGENT" | "AGENT_API"
    ) || src.starts_with("USER")
    {
        return false;
    }
    if !src.is_empty() && src != "SYSTEM" {
        return false;
    }
    let status = meta.status.as_deref().unwrap_or("").to_ascii_uppercase();
    if status == "ERROR" {
        return false;
    }
    let kind = meta
        .typ
        .as_deref()
        .or(meta.event.as_deref())
        .unwrap_or("")
        .to_ascii_uppercase();
    matches!(
        kind.as_str(),
        "CHECKPOINT"
            | "COMPACT"
            | "COMPACTION"
            | "CONTEXT_SUMMARY"
            | "CONVERSATION_SUMMARY"
            | "SUMMARIZATION"
    ) || kind.starts_with("CHECKPOINT_")
        || kind.starts_with("COMPACT_")
}

/// Extract top-level `step_index` cheaply from the leading header prefix of a JSONL line
/// without parsing the whole JSON object or touching `"content"`.
fn extract_step_index_prefix(line: &[u8]) -> Option<i64> {
    let prefix = &line[..line.len().min(128)];
    // Never scan past the start of a content/thinking/tool_calls payload field.
    let stop = [b"\"content\"".as_slice(), b"\"thinking\"", b"\"tool_calls\""]
        .iter()
        .filter_map(|needle| prefix.windows(needle.len()).position(|w| w == *needle))
        .min()
        .unwrap_or(prefix.len());
    let head = &prefix[..stop];
    for key in [
        b"\"step_index\"".as_slice(),
        b"\"stepIndex\"",
        b"\"step_idx\"",
        b"\"stepIdx\"",
    ] {
        if let Some(pos) = head.windows(key.len()).position(|w| w == key) {
            let mut rest = &head[pos + key.len()..];
            while let Some(&b) = rest.first() {
                if b.is_ascii_whitespace() || b == b':' {
                    rest = &rest[1..];
                } else {
                    break;
                }
            }
            let digits: usize = rest
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count();
            if digits > 0 {
                if let Ok(s) = std::str::from_utf8(&rest[..digits]) {
                    return s.parse::<i64>().ok();
                }
            }
        }
    }
    None
}

/// Extract top-level `step_index` safely regardless of JSON key ordering:
/// 1) Fast zero-alloc prefix scan (stops before `"content"`/`"thinking"`/`"tool_calls"`).
/// 2) Bounded `serde_json` metadata-only fallback for lines <= 8 KiB when keys are sorted alphabetically.
fn extract_step_index_from_line(line: &[u8]) -> Option<i64> {
    if let Some(st) = extract_step_index_prefix(line) {
        return Some(st);
    }
    if line.len() <= 8192 && contains_ascii_ci(line, b"\"step") {
        if let Ok(env) = serde_json::from_slice::<TranscriptEnvelopeMeta>(line) {
            return env.step_index;
        }
    }
    None
}

/// Fast EOF baseline cursor for `SessionStart`: returns `(inode, complete_line_offset, max_step_index)`
/// without scanning the whole transcript.
pub fn transcript_eof_cursor(transcript_path: &str) -> (i64, i64, i64) {
    if transcript_path.is_empty() {
        return (0, 0, 0);
    }
    let path = Path::new(transcript_path);
    let Ok(meta) = std::fs::metadata(path) else {
        return (0, 0, 0);
    };
    if !meta.is_file() {
        return (0, 0, 0);
    }
    let ino = meta.ino() as i64;
    let file_len = meta.len() as i64;
    if file_len == 0 {
        return (ino, 0, 0);
    }
    let start = (file_len - CONCLUSION_TAIL_BYTES).max(0) as u64;
    let Ok(mut file) = File::open(path) else {
        return (ino, file_len, 0);
    };
    if file.seek(SeekFrom::Start(start)).is_err() {
        return (ino, file_len, 0);
    }
    let mut tail = Vec::new();
    if file
        .take(CONCLUSION_TAIL_BYTES as u64)
        .read_to_end(&mut tail)
        .is_err()
    {
        return (ino, file_len, 0);
    }
    let complete_off = match tail.iter().rposition(|&b| b == b'\n') {
        Some(pos) => start as i64 + pos as i64 + 1,
        None => {
            if start == 0 {
                0
            } else {
                start as i64
            }
        }
    };
    let mut max_step = 0i64;
    let mut end = tail.len();
    while end > 0 && tail[end - 1] == b'\n' {
        end -= 1;
    }
    for line in tail[..end].split(|&b| b == b'\n').rev().take(6) {
        if let Some(st) = extract_step_index_from_line(line) {
            max_step = max_step.max(st);
        }
    }
    (ino, complete_off, max_step)
}

/// Streaming, metadata-only `/compact` detector sharing `read_bounded_complete_line`:
/// - Detects S2 (inode change or file shrink).
/// - Detects S3 strictly from top-level JSON metadata (`source == "SYSTEM"` or omitted,
///   `status != "ERROR"`, `type`/`event` ∈ compact/checkpoint enum). NEVER inspects `content`.
/// - Never advances `offset` past an incomplete trailing line without `\n`.
pub fn scan_transcript_compact(
    transcript_path: &str,
    prev_inode: i64,
    prev_offset: i64,
) -> CompactScanResult {
    if transcript_path.is_empty() {
        return CompactScanResult {
            inode: prev_inode,
            offset: prev_offset,
            ..Default::default()
        };
    }
    let path = Path::new(transcript_path);
    let Ok(meta) = std::fs::metadata(path) else {
        return CompactScanResult {
            inode: prev_inode,
            offset: prev_offset,
            ..Default::default()
        };
    };
    if !meta.is_file() {
        return CompactScanResult {
            inode: prev_inode,
            offset: prev_offset,
            ..Default::default()
        };
    }
    let ino = meta.ino() as i64;
    let file_len = meta.len() as i64;
    let s2_rollback =
        (prev_inode > 0 && ino != prev_inode) || (prev_offset > 0 && file_len < prev_offset);

    let (mut start_offset, skip_partial_first_line) = if s2_rollback {
        if file_len > ROTATION_TAIL_BYTES {
            ((file_len - ROTATION_TAIL_BYTES).max(0), true)
        } else {
            (0, false)
        }
    } else if prev_inode == ino && prev_offset >= 0 && prev_offset <= file_len {
        (prev_offset, false)
    } else if file_len > ROTATION_TAIL_BYTES {
        ((file_len - ROTATION_TAIL_BYTES).max(0), true)
    } else {
        (0, false)
    };

    if start_offset == file_len {
        return CompactScanResult {
            inode: ino,
            offset: file_len,
            s2_rollback,
            s3_compact_event: false,
            max_step_index: 0,
        };
    }

    let Ok(mut file) = File::open(path) else {
        return CompactScanResult {
            inode: prev_inode,
            offset: prev_offset,
            s2_rollback,
            s3_compact_event: false,
            max_step_index: 0,
        };
    };
    if file.seek(SeekFrom::Start(start_offset as u64)).is_err() {
        return CompactScanResult {
            inode: prev_inode,
            offset: prev_offset,
            s2_rollback,
            s3_compact_event: false,
            max_step_index: 0,
        };
    }
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    if skip_partial_first_line {
        match read_bounded_complete_line(&mut reader, MAX_SINGLE_LINE_BYTES) {
            Ok(Some((n, _))) => start_offset += n as i64,
            _ => {
                return CompactScanResult {
                    inode: ino,
                    offset: prev_offset.max(0),
                    s2_rollback,
                    s3_compact_event: false,
                    max_step_index: 0,
                };
            }
        }
    }

    let mut cursor = start_offset;
    let mut total_scanned = 0usize;
    let mut s3_compact_event = false;
    let mut max_step_index = 0i64;

    while total_scanned < MAX_INCREMENTAL_SCAN_BYTES {
        let Ok(Some((consumed, maybe_bytes))) =
            read_bounded_complete_line(&mut reader, MAX_SINGLE_LINE_BYTES)
        else {
            break;
        };
        cursor += consumed as i64;
        total_scanned += consumed;
        let Some(line_bytes) = maybe_bytes else {
            continue;
        };
        let trimmed = trim_ascii_whitespace(&line_bytes);
        if trimmed.is_empty() {
            continue;
        }
        if let Some(st) = extract_step_index_from_line(trimmed) {
            max_step_index = max_step_index.max(st);
        }
        if !s3_compact_event && line_may_contain_compact_event(trimmed) {
            if let Ok(env) = serde_json::from_slice::<TranscriptEnvelopeMeta>(trimmed) {
                if let Some(st) = env.step_index {
                    max_step_index = max_step_index.max(st);
                }
                if is_structured_compact_event(&env) {
                    s3_compact_event = true;
                }
            }
        }
    }

    CompactScanResult {
        inode: ino,
        offset: cursor,
        s2_rollback,
        s3_compact_event,
        max_step_index,
    }
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some(&b) = bytes.first() {
        if b.is_ascii_whitespace() {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = bytes.last() {
        if b.is_ascii_whitespace() {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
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
            scrub_error_tail(content)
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

/// Replaces standalone ephemeral CAS reconcile tokens (`RT-<12 lowercase hex>`)
/// with `[CAS_TOKEN]` so command failure tails never trip secret scanners.
fn redact_ephemeral_cas_tokens(s: &str) -> Cow<'_, str> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut last_copy = 0usize;
    let mut out: Option<String> = None;

    while i + 15 <= bytes.len() {
        if bytes[i] == b'R' && bytes[i + 1] == b'T' && bytes[i + 2] == b'-' {
            let left_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let right_ok = i + 15 == bytes.len() || !bytes[i + 15].is_ascii_alphanumeric();
            let hex_ok = bytes[i + 3..i + 15]
                .iter()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
            if left_ok && right_ok && hex_ok {
                let buf = out.get_or_insert_with(|| String::with_capacity(s.len()));
                buf.push_str(&s[last_copy..i]);
                buf.push_str("[CAS_TOKEN]");
                i += 15;
                last_copy = i;
                continue;
            }
        }
        i += 1;
    }

    match out {
        Some(mut buf) => {
            buf.push_str(&s[last_copy..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(s),
    }
}

fn strip_tool_output_wrapper(raw: &str) -> &str {
    let mut s = raw.trim();
    for prefix in [
        "A pre-tool hook changed the arguments of this tool call before it ran.",
        "Command exited with code ",
        "Command output:",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            if let Some(nl) = rest.find('\n') {
                s = rest[nl + 1..].trim_start();
            }
        }
    }
    if let Some(idx) = s.find("Command output:\n") {
        s = s[idx + "Command output:\n".len()..].trim_start();
    }
    s
}

fn scrub_error_tail(raw: &str) -> String {
    let stripped = strip_tool_output_wrapper(raw).trim();
    if stripped.is_empty() {
        return String::new();
    }
    // Keep the final 1000 chars before scrubbing, then preserve the FINAL 400 chars
    // (never right-truncate away the actual error message at the tail!).
    let char_len = stripped.chars().count();
    let tail: String = if char_len > 1000 {
        stripped.chars().skip(char_len - 1000).collect()
    } else {
        stripped.to_string()
    };
    let normalized = redact_ephemeral_cas_tokens(&tail);
    let scrubbed = scrub_text(&normalized, 0);
    let slen = scrubbed.chars().count();
    if slen > 400 {
        scrubbed.chars().skip(slen - 400).collect()
    } else {
        scrubbed
    }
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
    scrub_error_tail(raw)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_error_tail_redacts_ephemeral_cas_tokens_in_sync_and_bg() {
        let rt_tok = concat!("RT-", "b0d8655741fa");
        let sync_obj = serde_json::json!({
            "stderr": format!("Traceback _token': '{rt_tok}', 'trust': 'data-only' failed")
        });
        let sync_tail = extract_error_tail(&sync_obj);
        assert!(
            !sync_tail.contains(rt_tok),
            "sync error_tail leaked RT token: {sync_tail}"
        );
        assert!(
            sync_tail.contains("[CAS_TOKEN]"),
            "sync error_tail missing [CAS_TOKEN]: {sync_tail}"
        );

        let bg_obj = serde_json::json!({
            "source": "SYSTEM",
            "type": "SYSTEM_MESSAGE",
            "content": format!(
                "Task id \"conv1/task-9\" finished with result:\nCommand exited with code 1.\nCommand output:\n_token': '{rt_tok}'"
            )
        });
        let bg = extract_bg_completion(&bg_obj, 128).expect("bg completion parsed");
        assert!(
            !bg.error_tail.contains(rt_tok),
            "bg error_tail leaked RT token: {}",
            bg.error_tail
        );
        assert!(
            bg.error_tail.contains("[CAS_TOKEN]"),
            "bg error_tail missing [CAS_TOKEN]: {}",
            bg.error_tail
        );

        // Non-matching tokens (uppercase hex, wrong length, glued to alnum) stay intact.
        let untouched = redact_ephemeral_cas_tokens("ART-b0d8655741fa RT-B0D8655741FA RT-1234");
        assert_eq!(untouched, "ART-b0d8655741fa RT-B0D8655741FA RT-1234");
    }

    #[test]
    fn gate_prefixes_default_empty_and_parse_env_override() {
        assert!(configured_gate_prefixes_from_raw("").is_empty());
        assert_eq!(
            configured_gate_prefixes_from_raw("  WORKER: , REVIEW:\nCHECKLIST:  \n\n"),
            vec!["WORKER:", "REVIEW:", "CHECKLIST:"]
        );

        let payload = HookPayload {
            last_user_input: Some("CUSTOM_GATE: verify this design".to_string()),
            ..HookPayload::default()
        };

        // Pure env injection isolates the test from inherited agent/subagent session env vars.
        let flags_default = classify_isolation_with_env(&payload, false, None, None, None);
        assert!(!flags_default.is_structural_gate);
        assert!(!flags_default.is_subagent);

        let flags_custom = classify_isolation_with_env(
            &payload,
            false,
            Some("OTHER_GATE:,CUSTOM_GATE:"),
            None,
            None,
        );
        assert!(flags_custom.is_structural_gate);
        assert!(flags_custom.is_subagent);
        assert_eq!(flags_custom.state, IsolationState::SubagentConfirmed);

        let flags_root_env =
            classify_isolation_with_env(&payload, false, None, Some("conv-1"), Some("conv-1"));
        assert!(!flags_root_env.is_structural_gate);
        assert!(!flags_root_env.is_subagent);
        assert_eq!(flags_root_env.state, IsolationState::RootConfirmed);

        let flags_sub_env =
            classify_isolation_with_env(&payload, false, None, Some("conv-sub"), Some("conv-1"));
        assert!(flags_sub_env.is_structural_gate);
        assert!(flags_sub_env.is_subagent);
        assert_eq!(flags_sub_env.state, IsolationState::SubagentConfirmed);
    }
}
