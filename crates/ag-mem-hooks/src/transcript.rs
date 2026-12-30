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
const MAX_INSPECT_TOTAL_BYTES: usize = 2 * 1024 * 1024;
const MAX_INSPECT_NON_SYSTEM_BYTES: usize = 65_536;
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

/// Reason a session is hard-isolated (completely silent across all 4 hooks).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolatedReason {
    /// Unattended GC / Dreaming sidecar (`[AG-MEMORY-GC]`, `AGENT_API`, or `AG_MEMORY_GC_MODE=1`).
    GcSidecar,
    /// Operator-configured gate/worker prompt prefix via `AG_MEMORY_GATE_PREFIXES`.
    GatePrefix,
}

impl IsolatedReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GcSidecar => "gc_sidecar",
            Self::GatePrefix => "gate_prefix",
        }
    }
}

/// Authoritative session isolation classification (SSOT across all 4 hooks).
///
/// Using an algebraic enum makes impossible boolean combinations unrepresentable:
/// - `Root`: interactive main session (full index lifecycle, notices, WAL capture, Zone-3 nudge).
/// - `Subagent`: regular coding/research subagent (one-time read-only `<ag-memory-index>` via
///   `SessionStart` or first `PreInvocation`, zero notices, zero `session_seen` writes, edit-only WAL).
/// - `HardIsolated(reason)`: GC sidecar or configured gate prefix (silent across ALL hooks).
/// - `UnknownPending`: not yet distinguishable (e.g., empty or `SYSTEM_SDK`-only start) -> defer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionIsolation {
    Root,
    Subagent,
    HardIsolated(IsolatedReason),
    UnknownPending,
}

impl SessionIsolation {
    pub fn is_hard_isolated(self) -> bool {
        matches!(self, Self::HardIsolated(_))
    }

    pub fn is_gc(self) -> bool {
        matches!(self, Self::HardIsolated(IsolatedReason::GcSidecar))
    }

    pub fn is_subagent(self) -> bool {
        matches!(self, Self::Subagent)
    }

    pub fn is_root(self) -> bool {
        matches!(self, Self::Root)
    }

    pub fn is_unknown(self) -> bool {
        matches!(self, Self::UnknownPending)
    }

    pub fn isolated_reason(self) -> Option<IsolatedReason> {
        match self {
            Self::HardIsolated(r) => Some(r),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Subagent => "subagent",
            Self::HardIsolated(r) => r.as_str(),
            Self::UnknownPending => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct IsolationEnv<'a> {
    pub gate_prefixes: Option<&'a str>,
    pub conv_id: Option<&'a str>,
    pub root_conv_id: Option<&'a str>,
    pub gc_mode: Option<&'a str>,
}

fn content_starts_gc_marker(content: &str) -> bool {
    content.trim_start().starts_with("[AG-MEMORY-GC]")
}

/// Classify the calling session's isolation role using payload metadata, process env,
/// and (when present) the leading entries of `transcript_path`.
pub fn classify_isolation(payload: &HookPayload, is_session_start: bool) -> SessionIsolation {
    let gate_prefixes = std::env::var("AG_MEMORY_GATE_PREFIXES").ok();
    let env_conv = std::env::var("ANTIGRAVITY_CONVERSATION_ID").ok();
    let env_root = std::env::var("ANTIGRAVITY_ROOT_CONVERSATION_ID").ok();
    let gc_mode = std::env::var("AG_MEMORY_GC_MODE").ok();
    classify_isolation_with_env(
        payload,
        is_session_start,
        IsolationEnv {
            gate_prefixes: gate_prefixes.as_deref(),
            conv_id: env_conv.as_deref(),
            root_conv_id: env_root.as_deref(),
            gc_mode: gc_mode.as_deref(),
        },
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TranscriptEvidence {
    HardIsolated(IsolatedReason),
    /// Explicit subagent envelope (`source` contains `SUBAGENT` or `type == "SUBAGENT_INPUT"`).
    /// Authoritative: overrides `env_conv == env_root`.
    ExplicitSubagent,
    /// Leading non-system window contained only `MODEL`/`AGENT`/`ASSISTANT` frames with no
    /// `USER_INPUT` and no explicit `SUBAGENT` marker. Weak signal: yields to `env_conv == env_root`
    /// (e.g. a rotated Root transcript whose first 12 non-system lines are model/tool outputs).
    ModelOnly,
    RootUser,
    SystemOnly,
    /// Transcript file exists and has parsed JSON entries (e.g. rotated step/tool records)
    /// with no `source`/`role`/`type` classification markers.
    Unlabeled,
    /// Transcript path was supplied, but the file is `ENOENT` or has 0 parsed JSON entries yet.
    Pending,
    Unreadable,
}

impl TranscriptEvidence {
    fn into_isolation(self, is_session_start: bool) -> SessionIsolation {
        match self {
            Self::HardIsolated(r) => SessionIsolation::HardIsolated(r),
            Self::ExplicitSubagent => SessionIsolation::Subagent,
            Self::ModelOnly | Self::SystemOnly => {
                if is_session_start {
                    SessionIsolation::UnknownPending
                } else {
                    SessionIsolation::Subagent
                }
            }
            Self::RootUser => SessionIsolation::Root,
            Self::Pending => SessionIsolation::UnknownPending,
            Self::Unlabeled | Self::Unreadable => {
                if is_session_start {
                    SessionIsolation::UnknownPending
                } else {
                    SessionIsolation::Root
                }
            }
        }
    }
}

fn collect_json_text(val: &serde_json::Value, depth: usize, out: &mut String, max_bytes: usize) {
    if depth > 6 || out.len() >= max_bytes {
        return;
    }
    match val {
        serde_json::Value::String(s) => {
            if !s.is_empty() {
                if !out.is_empty() {
                    out.push('\n');
                }
                let rem = max_bytes.saturating_sub(out.len());
                if s.len() <= rem {
                    out.push_str(s);
                } else {
                    let mut cut = rem;
                    while cut > 0 && !s.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    out.push_str(&s[..cut]);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                if out.len() >= max_bytes {
                    break;
                }
                collect_json_text(item, depth + 1, out, max_bytes);
            }
        }
        serde_json::Value::Object(map) => {
            if let Some(kind) = map.get("type").and_then(|v| v.as_str()) {
                let k = kind.to_ascii_lowercase();
                if matches!(
                    k.as_str(),
                    "thinking" | "reasoning" | "tool_use" | "tool_call" | "image" | "image_url"
                ) {
                    return;
                }
            }
            for key in ["parts", "text", "content", "message", "payload"] {
                if let Some(v) = map.get(key) {
                    if v.is_null() {
                        continue;
                    }
                    let before = out.len();
                    collect_json_text(v, depth + 1, out, max_bytes);
                    if !out[before..].trim().is_empty() {
                        return;
                    }
                }
            }
        }
        _ => {}
    }
}

/// Extract plain text from a transcript JSON message supporting both string and structured
/// multi-block array/object payloads (e.g. `[{"type":"text","text":"[AG-MEMORY-GC] ..."}]`,
/// `parts`, `message`, or `payload`, skipping `null`/empty shadow fields).
fn extract_message_text(obj: &serde_json::Value, max_bytes: usize) -> String {
    let mut out = String::new();
    for key in ["content", "parts", "text", "message", "payload"] {
        if let Some(field) = obj.get(key) {
            if field.is_null() {
                continue;
            }
            out.clear();
            collect_json_text(field, 0, &mut out, max_bytes);
            if !out.trim().is_empty() {
                return out;
            }
        }
    }
    out
}

pub(crate) fn classify_isolation_with_env(
    payload: &HookPayload,
    is_session_start: bool,
    env: IsolationEnv<'_>,
) -> SessionIsolation {
    let traj = payload.trajectory_source.as_deref().unwrap_or("");
    let parent_id = payload.parent_conversation_id.as_deref().unwrap_or("").trim();
    let last_in = payload.last_user_input.as_deref().unwrap_or("");
    let trimmed_in = last_in.trim_start();
    let transcript_path = payload.transcript_path.as_deref().unwrap_or("");
    let has_gate_prefixes = env
        .gate_prefixes
        .is_some_and(|raw| !configured_gate_prefixes_from_raw(raw).is_empty());

    // 1. Highest-precedence payload/env hard isolation (zero I/O).
    if env.gc_mode.map(str::trim) == Some("1")
        || trimmed_in.starts_with("[AG-MEMORY-GC]")
        || traj.ends_with("AGENT_API")
    {
        return SessionIsolation::HardIsolated(IsolatedReason::GcSidecar);
    }
    if has_configured_gate_prefix_from_raw(trimmed_in, env.gate_prefixes) {
        return SessionIsolation::HardIsolated(IsolatedReason::GatePrefix);
    }

    // 2. Inspect leading transcript entries when available so GC/gate/subagent markers in
    //    line 1 cannot slip past empty `last_user_input`/`trajectory_source` or equal env IDs.
    let transcript_ev = if !transcript_path.is_empty() {
        let ev = inspect_transcript_evidence(transcript_path, env.gate_prefixes);
        if let TranscriptEvidence::HardIsolated(r) = ev {
            return SessionIsolation::HardIsolated(r);
        }
        Some(ev)
    } else {
        None
    };

    // 3. Authoritative structural subagent signals.
    //    When operator configured `AG_MEMORY_GATE_PREFIXES` and no prompt/transcript line has been
    //    observed yet on `SessionStart`, defer rather than risking an index leak to a gate worker.
    if !parent_id.is_empty() || traj.ends_with("SUBAGENT") {
        if is_session_start
            && has_gate_prefixes
            && trimmed_in.is_empty()
            && matches!(
                transcript_ev,
                None | Some(
                    TranscriptEvidence::Pending
                        | TranscriptEvidence::SystemOnly
                        | TranscriptEvidence::Unreadable
                )
            )
        {
            return SessionIsolation::UnknownPending;
        }
        return SessionIsolation::Subagent;
    }

    if transcript_ev == Some(TranscriptEvidence::ExplicitSubagent) {
        return SessionIsolation::Subagent;
    }

    let env_conv = env.conv_id.unwrap_or("").trim();
    let env_root = env.root_conv_id.unwrap_or("").trim();
    if !env_conv.is_empty() && !env_root.is_empty() {
        if env_conv != env_root {
            if is_session_start
                && has_gate_prefixes
                && trimmed_in.is_empty()
                && matches!(
                    transcript_ev,
                    None | Some(
                        TranscriptEvidence::Pending
                            | TranscriptEvidence::SystemOnly
                            | TranscriptEvidence::Unreadable
                    )
                )
            {
                return SessionIsolation::UnknownPending;
            }
            return SessionIsolation::Subagent;
        }
        // `env_conv == env_root` proves top-level (non-child) topology, NOT absence of a
        // `[AG-MEMORY-GC]` or `AG_MEMORY_GATE_PREFIXES` prompt. Never override an unseen
        // (`Pending`), `SystemOnly`, or `SessionStart` `Unreadable` transcript (e.g. lone
        // oversized >512 KiB `SYSTEM_SDK` before line 2 flushes) into `Root` while
        // `last_user_input` is empty.
        if transcript_ev == Some(TranscriptEvidence::RootUser) {
            return SessionIsolation::Root;
        }
        if trimmed_in.is_empty()
            && (matches!(
                transcript_ev,
                Some(TranscriptEvidence::Pending | TranscriptEvidence::SystemOnly)
            ) || (is_session_start
                && (has_gate_prefixes || transcript_ev == Some(TranscriptEvidence::Unreadable))))
        {
            return SessionIsolation::UnknownPending;
        }
        return SessionIsolation::Root;
    }

    // 4. Transcript-derived fallback (or empty-path fallback).
    match transcript_ev {
        Some(ev) => ev.into_isolation(is_session_start),
        None => {
            if is_session_start {
                SessionIsolation::UnknownPending
            } else {
                SessionIsolation::Root
            }
        }
    }
}

pub fn classify_transcript_isolation(
    transcript_path: &str,
    is_session_start: bool,
) -> SessionIsolation {
    let gate_prefixes = std::env::var("AG_MEMORY_GATE_PREFIXES").ok();
    if transcript_path.is_empty() {
        return if is_session_start {
            SessionIsolation::UnknownPending
        } else {
            SessionIsolation::Root
        };
    }
    inspect_transcript_evidence(transcript_path, gate_prefixes.as_deref())
        .into_isolation(is_session_start)
}

fn inspect_transcript_evidence(
    transcript_path: &str,
    gate_prefixes_raw: Option<&str>,
) -> TranscriptEvidence {
    let p = Path::new(transcript_path);
    let file = match File::open(p) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Transcript path was explicitly supplied by the host, but the JSONL file has not
            // been flushed to disk yet -> treat identically to an empty (0-byte) transcript so
            // newly spawned subagents or gate/GC sessions cannot be misclassified as Root.
            return TranscriptEvidence::Pending;
        }
        Err(_) => return TranscriptEvidence::Unreadable,
    };
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut total_bytes_read = 0usize;
    let mut non_system_bytes_read = 0usize;
    let mut total_parsed = 0usize;
    let mut non_system_parsed = 0usize;
    let mut saw_explicit_subagent = false;
    let mut saw_model_or_agent = false;
    let mut saw_system = false;
    let mut saw_oversized = false;

    while non_system_parsed < 12
        && total_parsed < 64
        && total_bytes_read < MAX_INSPECT_TOTAL_BYTES
        && non_system_bytes_read < MAX_INSPECT_NON_SYSTEM_BYTES
    {
        let remaining_scan = MAX_INSPECT_TOTAL_BYTES.saturating_sub(total_bytes_read);
        let Ok(Some((consumed, maybe_bytes))) = read_bounded_line_or_eof_capped(
            &mut reader,
            MAX_SINGLE_LINE_BYTES,
            remaining_scan,
        ) else {
            break;
        };
        total_bytes_read += consumed;
        let Some(line_bytes) = maybe_bytes else {
            saw_oversized = true;
            continue;
        };
        let trimmed = trim_ascii_whitespace(&line_bytes);
        if trimmed.is_empty() {
            continue;
        }
        let Ok(obj) = serde_json::from_slice::<serde_json::Value>(trimmed) else {
            continue;
        };
        if !obj.is_object() {
            continue;
        }
        total_parsed += 1;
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
        let is_system_src = src == "SYSTEM" || src == "SYSTEM_SDK";
        let is_assistant_msg = role == "ASSISTANT"
            || role == "MODEL"
            || matches!(src.as_str(), "MODEL" | "AGENT")
            || matches!(typ.as_str(), "PLANNER_RESPONSE" | "ASSISTANT_MESSAGE");

        // Precedence 1: Hard-isolated sources and prompt markers ALWAYS win over role/type.
        if src == "AGENT_API" || src.ends_with("AGENT_API") {
            return TranscriptEvidence::HardIsolated(IsolatedReason::GcSidecar);
        }
        if !is_system_src && !is_assistant_msg {
            let content = extract_message_text(&obj, 4096);
            if content_starts_gc_marker(&content) {
                return TranscriptEvidence::HardIsolated(IsolatedReason::GcSidecar);
            }
            if has_configured_gate_prefix_from_raw(content.trim_start(), gate_prefixes_raw) {
                return TranscriptEvidence::HardIsolated(IsolatedReason::GatePrefix);
            }
        }

        if is_system_src {
            saw_system = true;
            continue;
        }
        non_system_parsed += 1;
        non_system_bytes_read += consumed;

        // Precedence 2: Explicit subagent wrappers ALWAYS win over generic `role == "USER"` or
        // `type == "USER_INPUT"` and permanently prevent subsequent `role == "USER"` lines from
        // flipping the session to `RootUser`.
        if src == "SUBAGENT" || src.contains("SUBAGENT") || typ == "SUBAGENT_INPUT" {
            saw_explicit_subagent = true;
            continue;
        }

        // Generic `MODEL`/`AGENT` lines appear in normal rotated/greeting-first Root transcripts
        // as well as model-only subagent transcripts: record them as a fallback signal without
        // blocking a genuine interactive `USER_INPUT` later in the leading window.
        if matches!(src.as_str(), "MODEL" | "AGENT") || role == "ASSISTANT" || role == "MODEL" {
            saw_model_or_agent = true;
            continue;
        }

        // Precedence 3: Genuine interactive Root user message (never override an earlier
        // explicit SUBAGENT entry in the same transcript).
        if !saw_explicit_subagent
            && (typ == "USER_INPUT" || src.starts_with("USER") || role == "USER")
        {
            return TranscriptEvidence::RootUser;
        }
    }
    if total_parsed == 0 {
        return if saw_oversized {
            TranscriptEvidence::Unreadable
        } else {
            TranscriptEvidence::Pending
        };
    }
    if saw_explicit_subagent {
        TranscriptEvidence::ExplicitSubagent
    } else if saw_model_or_agent {
        TranscriptEvidence::ModelOnly
    } else if saw_system {
        TranscriptEvidence::SystemOnly
    } else {
        TranscriptEvidence::Unlabeled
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

fn read_bounded_line_impl<R: BufRead>(
    reader: &mut R,
    max_line_bytes: usize,
    allow_eof_without_nl: bool,
    max_scan_bytes: Option<usize>,
) -> std::io::Result<Option<(usize, Option<Vec<u8>>)>> {
    let mut line = Vec::new();
    let mut consumed = 0usize;
    let mut oversized = false;
    loop {
        if let Some(limit) = max_scan_bytes {
            if consumed >= limit {
                return Ok((consumed > 0).then_some((consumed, None)));
            }
        }
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            if allow_eof_without_nl && consumed > 0 {
                return Ok(Some((consumed, if oversized { None } else { Some(line) })));
            }
            return Ok(None);
        }
        let window = match max_scan_bytes {
            Some(limit) => {
                let rem = limit.saturating_sub(consumed);
                &avail[..avail.len().min(rem)]
            }
            None => avail,
        };
        if let Some(nl_pos) = window.iter().position(|&b| b == b'\n') {
            let chunk_len = nl_pos + 1;
            if !oversized && line.len() + chunk_len <= max_line_bytes {
                line.extend_from_slice(&window[..chunk_len]);
            } else {
                oversized = true;
            }
            consumed += chunk_len;
            reader.consume(chunk_len);
            return Ok(Some((consumed, if oversized { None } else { Some(line) })));
        }
        let chunk_len = window.len();
        if !oversized && line.len() + chunk_len <= max_line_bytes {
            line.extend_from_slice(window);
        } else {
            oversized = true;
        }
        consumed += chunk_len;
        reader.consume(chunk_len);
        if let Some(limit) = max_scan_bytes {
            if consumed >= limit {
                return Ok(Some((consumed, None)));
            }
        }
    }
}

/// Read a single line from `reader` bounded by `max_line_bytes`.
/// Returns `Ok(Some((bytes_consumed, Some(line_bytes))))` for normal complete lines ending in `\n`,
/// `Ok(Some((bytes_consumed, None)))` when skipping an oversized line > `max_line_bytes`,
/// and `Ok(None)` on EOF or incomplete line without trailing `\n`.
fn read_bounded_complete_line<R: BufRead>(
    reader: &mut R,
    max_line_bytes: usize,
) -> std::io::Result<Option<(usize, Option<Vec<u8>>)>> {
    read_bounded_line_impl(reader, max_line_bytes, false, None)
}

/// Bounded line reader that also yields a final non-empty line at EOF without trailing `\n`,
/// and caps total scanned bytes per call to `max_scan_bytes` so corrupt multi-megabyte lines
/// never stall hot hooks.
fn read_bounded_line_or_eof_capped<R: BufRead>(
    reader: &mut R,
    max_line_bytes: usize,
    max_scan_bytes: usize,
) -> std::io::Result<Option<(usize, Option<Vec<u8>>)>> {
    read_bounded_line_impl(reader, max_line_bytes, true, Some(max_scan_bytes))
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
        let content = extract_message_text(&obj, max_chars.saturating_mul(4).max(1024));
        let trimmed_content = content.trim();
        if !trimmed_content.is_empty() {
            return scrub_text(trimmed_content, max_chars);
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
        let iso_default = classify_isolation_with_env(&payload, false, IsolationEnv::default());
        assert_eq!(iso_default, SessionIsolation::Root);

        let iso_custom = classify_isolation_with_env(
            &payload,
            false,
            IsolationEnv {
                gate_prefixes: Some("OTHER_GATE:,CUSTOM_GATE:"),
                ..IsolationEnv::default()
            },
        );
        assert_eq!(
            iso_custom,
            SessionIsolation::HardIsolated(IsolatedReason::GatePrefix)
        );
        assert!(iso_custom.is_hard_isolated());
        assert!(!iso_custom.is_subagent());

        let iso_root_env = classify_isolation_with_env(
            &payload,
            false,
            IsolationEnv {
                conv_id: Some("conv-1"),
                root_conv_id: Some("conv-1"),
                ..IsolationEnv::default()
            },
        );
        assert_eq!(iso_root_env, SessionIsolation::Root);

        let iso_sub_env = classify_isolation_with_env(
            &payload,
            false,
            IsolationEnv {
                conv_id: Some("conv-sub"),
                root_conv_id: Some("conv-1"),
                ..IsolationEnv::default()
            },
        );
        assert_eq!(iso_sub_env, SessionIsolation::Subagent);
        assert!(!iso_sub_env.is_hard_isolated());
    }

    #[test]
    fn transcript_gc_and_gate_prefix_hard_isolate_without_false_positives() {
        let dir = tempfile::tempdir().unwrap();

        // 1. Transcript line 1 starts with [AG-MEMORY-GC] while last_user_input & trajectory_source are empty
        let gc_tp = dir.path().join("gc.jsonl");
        std::fs::write(
            &gc_tp,
            "{\"source\":\"USER\",\"type\":\"USER_INPUT\",\"content\":\"[AG-MEMORY-GC] Run unattended dreaming\"}\n",
        )
        .unwrap();
        let gc_payload = HookPayload {
            transcript_path: Some(gc_tp.to_string_lossy().into_owned()),
            ..HookPayload::default()
        };
        assert_eq!(
            classify_isolation_with_env(&gc_payload, true, IsolationEnv::default()),
            SessionIsolation::HardIsolated(IsolatedReason::GcSidecar)
        );
        // Even if env_conv == env_root, transcript [AG-MEMORY-GC] MUST still hard-isolate
        assert_eq!(
            classify_isolation_with_env(
                &gc_payload,
                false,
                IsolationEnv {
                    conv_id: Some("gc-1"),
                    root_conv_id: Some("gc-1"),
                    ..IsolationEnv::default()
                },
            ),
            SessionIsolation::HardIsolated(IsolatedReason::GcSidecar)
        );

        // 2. Transcript line 1 starts with configured AG_MEMORY_GATE_PREFIXES
        let gate_tp = dir.path().join("gate.jsonl");
        std::fs::write(
            &gate_tp,
            "{\"source\":\"USER\",\"type\":\"USER_INPUT\",\"content\":\"AUDIT_GATE: check release\"}\n",
        )
        .unwrap();
        let gate_payload = HookPayload {
            transcript_path: Some(gate_tp.to_string_lossy().into_owned()),
            ..HookPayload::default()
        };
        assert_eq!(
            classify_isolation_with_env(
                &gate_payload,
                true,
                IsolationEnv {
                    gate_prefixes: Some("AUDIT_GATE:,REVIEW:"),
                    ..IsolationEnv::default()
                },
            ),
            SessionIsolation::HardIsolated(IsolatedReason::GatePrefix)
        );

        // 3. Normal user discussing [AG-MEMORY-GC] mid-sentence OR quoting it on line 2+ stays Root!
        let root_tp = dir.path().join("root-discussing-gc.jsonl");
        std::fs::write(
            &root_tp,
            "{\"source\":\"USER\",\"type\":\"USER_INPUT\",\"content\":\"帮我修复 [AG-MEMORY-GC] 泄漏问题\"}\n",
        )
        .unwrap();
        let root_payload = HookPayload {
            transcript_path: Some(root_tp.to_string_lossy().into_owned()),
            ..HookPayload::default()
        };
        assert_eq!(
            classify_isolation_with_env(&root_payload, true, IsolationEnv::default()),
            SessionIsolation::Root
        );

        let multiline_root_tp = dir.path().join("root-multiline-quoting-gc.jsonl");
        std::fs::write(
            &multiline_root_tp,
            "{\"source\":\"USER\",\"type\":\"USER_INPUT\",\"content\":\"请帮我排查这个模板：\\n[AG-MEMORY-GC] Run unattended dreaming\"}\n",
        )
        .unwrap();
        let multiline_root_payload = HookPayload {
            transcript_path: Some(multiline_root_tp.to_string_lossy().into_owned()),
            ..HookPayload::default()
        };
        assert_eq!(
            classify_isolation_with_env(&multiline_root_payload, true, IsolationEnv::default()),
            SessionIsolation::Root,
            "multi-line Root user prompt quoting [AG-MEMORY-GC] on line 2+ must NOT hard-isolate"
        );
        assert_eq!(
            classify_isolation_with_env(&multiline_root_payload, false, IsolationEnv::default()),
            SessionIsolation::Root
        );

        // 3b. Leading blank line / whitespace before [AG-MEMORY-GC] still hard-isolates as GcSidecar.
        let ws_gc_tp = dir.path().join("gc-leading-ws.jsonl");
        std::fs::write(
            &ws_gc_tp,
            "{\"source\":\"USER\",\"type\":\"USER_INPUT\",\"content\":\"\\n  [AG-MEMORY-GC] Run unattended dreaming\"}\n",
        )
        .unwrap();
        let ws_gc_payload = HookPayload {
            transcript_path: Some(ws_gc_tp.to_string_lossy().into_owned()),
            ..HookPayload::default()
        };
        assert_eq!(
            classify_isolation_with_env(&ws_gc_payload, true, IsolationEnv::default()),
            SessionIsolation::HardIsolated(IsolatedReason::GcSidecar)
        );

        // 3c. Explicit non-existent transcript_path (ENOENT before host flushes JSONL) defers
        //     as UnknownPending even on PreInvocation (is_session_start=false), preventing
        //     subagent-to-Root misclassification while omitted transcript_path stays Root.
        let missing_tp = dir.path().join("not-created-yet.jsonl");
        let missing_payload = HookPayload {
            transcript_path: Some(missing_tp.to_string_lossy().into_owned()),
            ..HookPayload::default()
        };
        assert_eq!(
            classify_isolation_with_env(&missing_payload, false, IsolationEnv::default()),
            SessionIsolation::UnknownPending
        );
        assert_eq!(
            classify_isolation_with_env(&HookPayload::default(), false, IsolationEnv::default()),
            SessionIsolation::Root
        );

        // 4. Coding subagent receiving a SYSTEM_MESSAGE task mentioning [AG-MEMORY-GC] stays Subagent!
        let sub_tp = dir.path().join("sub-discussing-gc.jsonl");
        std::fs::write(
            &sub_tp,
            "{\"source\":\"SYSTEM\",\"type\":\"SYSTEM_MESSAGE\",\"content\":\"[Message] fix [AG-MEMORY-GC] isolation\"}\n",
        )
        .unwrap();
        let sub_payload = HookPayload {
            transcript_path: Some(sub_tp.to_string_lossy().into_owned()),
            ..HookPayload::default()
        };
        assert_eq!(
            classify_isolation_with_env(&sub_payload, true, IsolationEnv::default()),
            SessionIsolation::UnknownPending
        );
        assert_eq!(
            classify_isolation_with_env(&sub_payload, false, IsolationEnv::default()),
            SessionIsolation::Subagent
        );

        // 5. AG_MEMORY_GC_MODE=1 hard-isolates regardless of payload
        assert_eq!(
            classify_isolation_with_env(
                &HookPayload::default(),
                true,
                IsolationEnv {
                    gc_mode: Some("1"),
                    ..IsolationEnv::default()
                },
            ),
            SessionIsolation::HardIsolated(IsolatedReason::GcSidecar)
        );

        // 6. Precedence lattice: AGENT_API + USER_INPUT -> HardIsolated(GcSidecar), NEVER Root!
        let agent_api_user_tp = dir.path().join("agent-api-user-input.jsonl");
        std::fs::write(
            &agent_api_user_tp,
            "{\"type\":\"USER_INPUT\",\"source\":\"AGENT_API\",\"content\":\"unattended job\"}\n",
        )
        .unwrap();
        let agent_api_payload = HookPayload {
            transcript_path: Some(agent_api_user_tp.to_string_lossy().into_owned()),
            ..HookPayload::default()
        };
        assert_eq!(
            classify_isolation_with_env(
                &agent_api_payload,
                true,
                IsolationEnv {
                    conv_id: Some("c-api"),
                    root_conv_id: Some("c-api"),
                    ..IsolationEnv::default()
                },
            ),
            SessionIsolation::HardIsolated(IsolatedReason::GcSidecar)
        );

        // 7. Precedence lattice: role=user + source=SUBAGENT -> Subagent (NEVER Root!),
        //    and a subsequent role=user line without USER source never flips Subagent back to Root.
        let sub_role_user_tp = dir.path().join("sub-role-user.jsonl");
        std::fs::write(
            &sub_role_user_tp,
            "{\"role\":\"user\",\"source\":\"SUBAGENT\",\"content\":\"analyze module\"}\n{\"role\":\"user\",\"content\":\"follow-up frame\"}\n",
        )
        .unwrap();
        let sub_role_payload = HookPayload {
            transcript_path: Some(sub_role_user_tp.to_string_lossy().into_owned()),
            ..HookPayload::default()
        };
        assert_eq!(
            classify_isolation_with_env(&sub_role_payload, true, IsolationEnv::default()),
            SessionIsolation::Subagent
        );
        assert_eq!(
            classify_isolation_with_env(&sub_role_payload, false, IsolationEnv::default()),
            SessionIsolation::Subagent
        );

        // 8. SUBAGENT line carrying a configured gate prefix still HardIsolates as GatePrefix.
        let sub_gate_tp = dir.path().join("sub-gate.jsonl");
        std::fs::write(
            &sub_gate_tp,
            "{\"role\":\"user\",\"source\":\"SUBAGENT\",\"content\":\"WORKER_GATE: check\"}\n",
        )
        .unwrap();
        assert_eq!(
            classify_isolation_with_env(
                &HookPayload {
                    transcript_path: Some(sub_gate_tp.to_string_lossy().into_owned()),
                    ..HookPayload::default()
                },
                true,
                IsolationEnv {
                    gate_prefixes: Some("WORKER_GATE:"),
                    ..IsolationEnv::default()
                },
            ),
            SessionIsolation::HardIsolated(IsolatedReason::GatePrefix)
        );

        // 9. env_conv == env_root MUST NOT override ENOENT/Pending transcript or unseen
        //    AG_MEMORY_GATE_PREFIXES SessionStart/SystemOnly startup into Root.
        let env_root_with_gate = IsolationEnv {
            gate_prefixes: Some("WORKER_GATE:"),
            conv_id: Some("root-1"),
            root_conv_id: Some("root-1"),
            gc_mode: None,
        };
        assert_eq!(
            classify_isolation_with_env(&missing_payload, true, env_root_with_gate),
            SessionIsolation::UnknownPending
        );
        assert_eq!(
            classify_isolation_with_env(&missing_payload, false, env_root_with_gate),
            SessionIsolation::UnknownPending
        );
        assert_eq!(
            classify_isolation_with_env(&HookPayload::default(), true, env_root_with_gate),
            SessionIsolation::UnknownPending
        );
        assert_eq!(
            classify_isolation_with_env(&sub_payload, true, env_root_with_gate),
            SessionIsolation::UnknownPending
        );
        assert_eq!(
            classify_isolation_with_env(&sub_payload, false, env_root_with_gate),
            SessionIsolation::UnknownPending
        );

        // 10. env_conv == env_root + SystemOnly MUST ALSO defer even without AG_MEMORY_GATE_PREFIXES
        //     (guards `[AG-MEMORY-GC]` top-level sidecars before user prompt is flushed).
        let env_root_no_gate = IsolationEnv {
            gate_prefixes: None,
            conv_id: Some("root-2"),
            root_conv_id: Some("root-2"),
            gc_mode: None,
        };
        assert_eq!(
            classify_isolation_with_env(&sub_payload, false, env_root_no_gate),
            SessionIsolation::UnknownPending
        );

        // 11. Rotated / MODEL-first Root transcript (including MODEL quoting `[AG-MEMORY-GC]`)
        //     followed by genuine USER_INPUT must classify as Root (NEVER Subagent or GcSidecar).
        let model_first_tp = dir.path().join("model-first-root.jsonl");
        std::fs::write(
            &model_first_tp,
            "{\"source\":\"MODEL\",\"role\":\"assistant\",\"content\":\"[AG-MEMORY-GC] is the GC prefix\"}\n{\"type\":\"USER_INPUT\",\"role\":\"user\",\"content\":\"thanks, now fix work_plan.rs\"}\n",
        )
        .unwrap();
        assert_eq!(
            classify_isolation_with_env(
                &HookPayload {
                    transcript_path: Some(model_first_tp.to_string_lossy().into_owned()),
                    ..HookPayload::default()
                },
                false,
                IsolationEnv::default(),
            ),
            SessionIsolation::Root
        );

        // 12. >12 leading SYSTEM_SDK lines must NOT mask line 15 `[AG-MEMORY-GC]` prompt.
        let deep_sys_tp = dir.path().join("deep-system-gc.jsonl");
        let mut deep_sys = String::new();
        for i in 0..14 {
            deep_sys.push_str(&format!(
                "{{\"source\":\"SYSTEM_SDK\",\"type\":\"SYSTEM_MESSAGE\",\"content\":\"bootstrap-{i}\"}}\n"
            ));
        }
        deep_sys.push_str("{\"type\":\"USER_INPUT\",\"content\":\"[AG-MEMORY-GC] dream run\"}\n");
        std::fs::write(&deep_sys_tp, deep_sys).unwrap();
        assert_eq!(
            classify_isolation_with_env(
                &HookPayload {
                    transcript_path: Some(deep_sys_tp.to_string_lossy().into_owned()),
                    ..HookPayload::default()
                },
                true,
                IsolationEnv::default(),
            ),
            SessionIsolation::HardIsolated(IsolatedReason::GcSidecar)
        );
    }

    #[test]
    fn model_only_rotated_root_yields_to_env_conv_eq_root_while_explicit_subagent_still_wins() {
        let dir = tempfile::tempdir().unwrap();

        // 1. Rotated Root transcript whose first 14 non-system frames are all MODEL/tool output
        //    with zero USER_INPUT frames.
        let model_only_tp = dir.path().join("rotated-model-only.jsonl");
        let mut body = String::new();
        for i in 0..14 {
            body.push_str(&format!(
                "{{\"source\":\"MODEL\",\"role\":\"assistant\",\"type\":\"GENERIC\",\"content\":\"step-{i}\"}}\n"
            ));
        }
        std::fs::write(&model_only_tp, body).unwrap();
        let model_payload = HookPayload {
            transcript_path: Some(model_only_tp.to_string_lossy().into_owned()),
            ..HookPayload::default()
        };

        // With env_conv == env_root, ModelOnly MUST NOT override top-level Root topology!
        let env_root = IsolationEnv {
            conv_id: Some("root-rotated"),
            root_conv_id: Some("root-rotated"),
            ..IsolationEnv::default()
        };
        assert_eq!(
            classify_isolation_with_env(&model_payload, true, env_root),
            SessionIsolation::Root
        );
        assert_eq!(
            classify_isolation_with_env(&model_payload, false, env_root),
            SessionIsolation::Root
        );

        // Without env topology, ModelOnly falls back safely (UnknownPending on SessionStart, Subagent otherwise).
        assert_eq!(
            classify_isolation_with_env(&model_payload, true, IsolationEnv::default()),
            SessionIsolation::UnknownPending
        );
        assert_eq!(
            classify_isolation_with_env(&model_payload, false, IsolationEnv::default()),
            SessionIsolation::Subagent
        );

        // 2. Explicit SUBAGENT marker MUST STILL override env_conv == env_root.
        let explicit_sub_tp = dir.path().join("explicit-subagent.jsonl");
        std::fs::write(
            &explicit_sub_tp,
            "{\"source\":\"SUBAGENT\",\"role\":\"user\",\"content\":\"delegated task\"}\n",
        )
        .unwrap();
        let explicit_sub_payload = HookPayload {
            transcript_path: Some(explicit_sub_tp.to_string_lossy().into_owned()),
            ..HookPayload::default()
        };
        assert_eq!(
            classify_isolation_with_env(&explicit_sub_payload, true, env_root),
            SessionIsolation::Subagent
        );
        assert_eq!(
            classify_isolation_with_env(&explicit_sub_payload, false, env_root),
            SessionIsolation::Subagent
        );
    }

    #[test]
    fn structured_array_content_detects_gc_marker_gate_prefix_and_conclusion() {
        let dir = tempfile::tempdir().unwrap();
        let env_root = IsolationEnv {
            conv_id: Some("conv-arr"),
            root_conv_id: Some("conv-arr"),
            ..IsolationEnv::default()
        };

        // 1. Structured array content with [AG-MEMORY-GC] hard-isolates even when env_conv == env_root.
        let gc_arr_tp = dir.path().join("gc-array.jsonl");
        std::fs::write(
            &gc_arr_tp,
            "{\"source\":\"USER\",\"type\":\"USER_INPUT\",\"content\":[{\"type\":\"text\",\"text\":\"[AG-MEMORY-GC] Dreaming cycle\"}]}\n",
        )
        .unwrap();
        assert_eq!(
            classify_isolation_with_env(
                &HookPayload {
                    transcript_path: Some(gc_arr_tp.to_string_lossy().into_owned()),
                    ..HookPayload::default()
                },
                true,
                env_root,
            ),
            SessionIsolation::HardIsolated(IsolatedReason::GcSidecar)
        );

        // 2. Leading non-text block followed by gate-prefixed text block hard-isolates as GatePrefix.
        let gate_arr_tp = dir.path().join("gate-array.jsonl");
        std::fs::write(
            &gate_arr_tp,
            "{\"role\":\"user\",\"content\":[{\"type\":\"image\",\"url\":\"x\"},{\"type\":\"text\",\"text\":\"AUDIT_GATE: inspect diff\"}]}\n",
        )
        .unwrap();
        assert_eq!(
            classify_isolation_with_env(
                &HookPayload {
                    transcript_path: Some(gate_arr_tp.to_string_lossy().into_owned()),
                    ..HookPayload::default()
                },
                true,
                IsolationEnv {
                    gate_prefixes: Some("AUDIT_GATE:"),
                    ..env_root
                },
            ),
            SessionIsolation::HardIsolated(IsolatedReason::GatePrefix)
        );

        // 3. Normal Root user quoting [AG-MEMORY-GC] in a SECOND text block stays Root.
        let quote_arr_tp = dir.path().join("quote-array.jsonl");
        std::fs::write(
            &quote_arr_tp,
            "{\"source\":\"USER\",\"type\":\"USER_INPUT\",\"content\":[{\"type\":\"text\",\"text\":\"请排查这个前缀：\"},{\"type\":\"text\",\"text\":\"[AG-MEMORY-GC] Run\"}]}\n",
        )
        .unwrap();
        assert_eq!(
            classify_isolation_with_env(
                &HookPayload {
                    transcript_path: Some(quote_arr_tp.to_string_lossy().into_owned()),
                    ..HookPayload::default()
                },
                true,
                env_root,
            ),
            SessionIsolation::Root
        );

        // 4. Tail assistant conclusion extracts structured text while skipping thinking blocks.
        let concl_tp = dir.path().join("concl-array.jsonl");
        std::fs::write(
            &concl_tp,
            "{\"type\":\"PLANNER_RESPONSE\",\"content\":[{\"type\":\"thinking\",\"text\":\"secret scratchpad\"},{\"type\":\"text\",\"text\":\"根因定位：结构化数组文本块已正确提取。\"}]}\n",
        )
        .unwrap();
        let concl = extract_tail_assistant_conclusion(&concl_tp.to_string_lossy(), 200);
        assert!(concl.contains("根因定位"), "got: {concl}");
        assert!(!concl.contains("scratchpad"), "thinking block leaked: {concl}");

        // 5. Null/empty shadow `content` with nested `payload.message.content` array (depth 4)
        //    and top-level `parts` MUST NOT be missed.
        let null_shadow_tp = dir.path().join("null-shadow-nested.jsonl");
        std::fs::write(
            &null_shadow_tp,
            "{\"source\":\"USER\",\"type\":\"USER_INPUT\",\"content\":null,\"payload\":{\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"[AG-MEMORY-GC] nested dream\"}]}}}\n",
        )
        .unwrap();
        assert_eq!(
            classify_isolation_with_env(
                &HookPayload {
                    transcript_path: Some(null_shadow_tp.to_string_lossy().into_owned()),
                    ..HookPayload::default()
                },
                true,
                env_root,
            ),
            SessionIsolation::HardIsolated(IsolatedReason::GcSidecar)
        );

        let parts_top_tp = dir.path().join("parts-top.jsonl");
        std::fs::write(
            &parts_top_tp,
            "{\"role\":\"user\",\"content\":\"\",\"parts\":[{\"text\":null,\"content\":\"AUDIT_GATE: nested parts\"}]}\n",
        )
        .unwrap();
        assert_eq!(
            classify_isolation_with_env(
                &HookPayload {
                    transcript_path: Some(parts_top_tp.to_string_lossy().into_owned()),
                    ..HookPayload::default()
                },
                true,
                IsolationEnv {
                    gate_prefixes: Some("AUDIT_GATE:"),
                    ..env_root
                },
            ),
            SessionIsolation::HardIsolated(IsolatedReason::GatePrefix)
        );

        // 6. PLANNER_RESPONSE without explicit source/role quoting [AG-MEMORY-GC] is assistant
        //    prose and MUST NOT hard-isolate a Root session.
        let planner_quote_tp = dir.path().join("planner-quote.jsonl");
        std::fs::write(
            &planner_quote_tp,
            "{\"type\":\"PLANNER_RESPONSE\",\"content\":\"[AG-MEMORY-GC] is the GC marker\"}\n{\"type\":\"USER_INPUT\",\"content\":\"got it\"}\n",
        )
        .unwrap();
        assert_eq!(
            classify_isolation_with_env(
                &HookPayload {
                    transcript_path: Some(planner_quote_tp.to_string_lossy().into_owned()),
                    ..HookPayload::default()
                },
                false,
                env_root,
            ),
            SessionIsolation::Root
        );
    }

    #[test]
    fn large_leading_system_sdk_lines_never_blind_isolation_classification() {
        let dir = tempfile::tempdir().unwrap();
        let big_sys_80k = format!(
            "{{\"source\":\"SYSTEM_SDK\",\"content\":\"{}\"}}\n",
            "s".repeat(80 * 1024)
        );
        let huge_sys_600k = format!(
            "{{\"source\":\"SYSTEM_SDK\",\"content\":\"{}\"}}\n",
            "x".repeat(600 * 1024)
        );

        // 1. 80 KiB SYSTEM_SDK line (> 64 KiB) followed by [AG-MEMORY-GC] must still hard-isolate.
        let gc_tp = dir.path().join("big-sys-gc.jsonl");
        std::fs::write(
            &gc_tp,
            format!(
                "{big_sys_80k}{{\"source\":\"USER\",\"type\":\"USER_INPUT\",\"content\":\"[AG-MEMORY-GC] dream\"}}\n"
            ),
        )
        .unwrap();
        let gc_payload = HookPayload {
            transcript_path: Some(gc_tp.to_string_lossy().into_owned()),
            ..HookPayload::default()
        };
        assert_eq!(
            classify_isolation_with_env(&gc_payload, false, IsolationEnv::default()),
            SessionIsolation::HardIsolated(IsolatedReason::GcSidecar),
            "80 KiB leading SYSTEM_SDK line must not blind [AG-MEMORY-GC] detection on line 2"
        );

        // 2. 80 KiB SYSTEM_SDK line followed by normal Root USER_INPUT must classify as Root (NOT SystemOnly/Subagent).
        let root_tp = dir.path().join("big-sys-root.jsonl");
        std::fs::write(
            &root_tp,
            format!(
                "{big_sys_80k}{{\"source\":\"USER\",\"type\":\"USER_INPUT\",\"content\":\"fix bug\"}}\n"
            ),
        )
        .unwrap();
        let root_payload = HookPayload {
            transcript_path: Some(root_tp.to_string_lossy().into_owned()),
            ..HookPayload::default()
        };
        assert_eq!(
            classify_isolation_with_env(&root_payload, false, IsolationEnv::default()),
            SessionIsolation::Root
        );

        // 3. 600 KiB oversized SYSTEM_SDK line (> MAX_SINGLE_LINE_BYTES) is skipped with bounded memory
        //    and line 2 [AG-MEMORY-GC] is still caught.
        let huge_gc_tp = dir.path().join("huge-sys-gc.jsonl");
        std::fs::write(
            &huge_gc_tp,
            format!(
                "{huge_sys_600k}{{\"source\":\"USER\",\"type\":\"USER_INPUT\",\"content\":\"[AG-MEMORY-GC] dream\"}}\n"
            ),
        )
        .unwrap();
        let huge_gc_payload = HookPayload {
            transcript_path: Some(huge_gc_tp.to_string_lossy().into_owned()),
            ..HookPayload::default()
        };
        assert_eq!(
            classify_isolation_with_env(&huge_gc_payload, false, IsolationEnv::default()),
            SessionIsolation::HardIsolated(IsolatedReason::GcSidecar)
        );

        // 4. Single-line transcript without trailing newline still classifies cleanly.
        let no_nl_tp = dir.path().join("no-nl-gc.jsonl");
        std::fs::write(
            &no_nl_tp,
            "{\"source\":\"USER\",\"type\":\"USER_INPUT\",\"content\":\"[AG-MEMORY-GC] no newline\"}",
        )
        .unwrap();
        assert_eq!(
            classify_isolation_with_env(
                &HookPayload {
                    transcript_path: Some(no_nl_tp.to_string_lossy().into_owned()),
                    ..HookPayload::default()
                },
                true,
                IsolationEnv::default(),
            ),
            SessionIsolation::HardIsolated(IsolatedReason::GcSidecar)
        );

        // 5. Mid-stream 80 KiB SYSTEM_SDK AFTER an early MODEL frame must NOT exhaust the
        //    non-system budget and blind line 3 ([AG-MEMORY-GC] or Root USER_INPUT).
        let mid_sys_gc_tp = dir.path().join("mid-sys-gc.jsonl");
        std::fs::write(
            &mid_sys_gc_tp,
            format!(
                "{{\"source\":\"MODEL\",\"content\":\"Initializing\"}}\n{big_sys_80k}{{\"source\":\"USER\",\"type\":\"USER_INPUT\",\"content\":\"[AG-MEMORY-GC] dream\"}}\n"
            ),
        )
        .unwrap();
        assert_eq!(
            classify_isolation_with_env(
                &HookPayload {
                    transcript_path: Some(mid_sys_gc_tp.to_string_lossy().into_owned()),
                    ..HookPayload::default()
                },
                false,
                IsolationEnv::default(),
            ),
            SessionIsolation::HardIsolated(IsolatedReason::GcSidecar),
            "mid-stream 80 KiB SYSTEM_SDK after MODEL must not blind line 3 [AG-MEMORY-GC]"
        );

        // 6. Large (>64 KiB) USER_INPUT immediately after a small MODEL line must STILL be parsed
        //    instead of broken out before inspection.
        let large_user_gc_tp = dir.path().join("large-user-gc.jsonl");
        std::fs::write(
            &large_user_gc_tp,
            format!(
                "{{\"source\":\"MODEL\",\"content\":\"Ready\"}}\n{{\"source\":\"USER\",\"type\":\"USER_INPUT\",\"content\":\"[AG-MEMORY-GC] {}\"}}\n",
                "p".repeat(70 * 1024)
            ),
        )
        .unwrap();
        assert_eq!(
            classify_isolation_with_env(
                &HookPayload {
                    transcript_path: Some(large_user_gc_tp.to_string_lossy().into_owned()),
                    ..HookPayload::default()
                },
                false,
                IsolationEnv::default(),
            ),
            SessionIsolation::HardIsolated(IsolatedReason::GcSidecar),
            "70 KiB [AG-MEMORY-GC] USER_INPUT after MODEL must not be dropped before inspection"
        );

        // 7. Lone 600 KiB oversized SYSTEM_SDK at SessionStart with env_conv == env_root and empty
        //    last_user_input MUST fail closed to UnknownPending (never promote to Root).
        let lone_huge_sys_tp = dir.path().join("lone-huge-sys.jsonl");
        std::fs::write(&lone_huge_sys_tp, &huge_sys_600k).unwrap();
        let env_root = IsolationEnv {
            conv_id: Some("conv-top"),
            root_conv_id: Some("conv-top"),
            ..IsolationEnv::default()
        };
        assert_eq!(
            classify_isolation_with_env(
                &HookPayload {
                    transcript_path: Some(lone_huge_sys_tp.to_string_lossy().into_owned()),
                    ..HookPayload::default()
                },
                true,
                env_root,
            ),
            SessionIsolation::UnknownPending,
            "oversized lone SYSTEM_SDK at SessionStart must defer even when env_conv == env_root"
        );

        // 8. Corrupt multi-megabyte single line without newline must stop at max_scan_bytes
        //    (never read past MAX_INSPECT_TOTAL_BYTES).
        let corrupt = vec![b'x'; MAX_INSPECT_TOTAL_BYTES + 1024 * 1024];
        let mut cursor = std::io::Cursor::new(&corrupt);
        let res = read_bounded_line_or_eof_capped(
            &mut cursor,
            MAX_SINGLE_LINE_BYTES,
            MAX_INSPECT_TOTAL_BYTES,
        )
        .unwrap();
        assert_eq!(res, Some((MAX_INSPECT_TOTAL_BYTES, None)));
        assert_eq!(cursor.position() as usize, MAX_INSPECT_TOTAL_BYTES);
    }
}
