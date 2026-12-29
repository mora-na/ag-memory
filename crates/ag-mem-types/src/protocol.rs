use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_ts() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn sha256_hex(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hex::encode(hasher.finalize())
}

pub fn conv_hash(conv_id: &str) -> String {
    let full = sha256_hex(conv_id.as_bytes());
    full.chars().take(16).collect()
}

pub fn format_date_ymd(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|dt| dt.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| "1970-01-01".to_string())
}

/// Local-time ISO-8601 timestamp without timezone suffix (required by FreeDesktop Trash 1.0 `DeletionDate`).
pub fn now_local_iso8601() -> String {
    chrono::Local::now().format("%Y-%m-%dT%H:%M:%S").to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HookPayload {
    #[serde(default, alias = "conversationId", alias = "conversation_id")]
    pub conversation_id: Option<String>,
    #[serde(
        default,
        alias = "parentConversationId",
        alias = "parent_conversation_id"
    )]
    pub parent_conversation_id: Option<String>,
    #[serde(default, alias = "trajectorySource", alias = "trajectory_source")]
    pub trajectory_source: Option<String>,
    #[serde(default, alias = "workspacePaths", alias = "workspace_paths")]
    pub workspace_paths: Option<Vec<String>>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default, alias = "transcriptPath", alias = "transcript_path")]
    pub transcript_path: Option<String>,
    #[serde(default, alias = "lastUserInput", alias = "last_user_input")]
    pub last_user_input: Option<String>,
    #[serde(default, alias = "invocationNum", alias = "invocation_num")]
    pub invocation_num: Option<i64>,
    #[serde(default, alias = "initialNumSteps", alias = "initial_num_steps")]
    pub initial_num_steps: Option<i64>,
    #[serde(default, alias = "toolCall", alias = "tool_call")]
    pub tool_call: Option<HookToolCall>,
    #[serde(
        default,
        alias = "toolResponse",
        alias = "tool_response",
        alias = "result",
        alias = "output"
    )]
    pub tool_response: Option<serde_json::Value>,
    #[serde(default)]
    pub error: Option<serde_json::Value>,
    #[serde(default, alias = "stepIdx", alias = "step_idx")]
    pub step_idx: Option<i64>,
    #[serde(default, alias = "stepIndex", alias = "step_index")]
    pub step_index: Option<i64>,
    #[serde(default, alias = "terminationReason", alias = "termination_reason")]
    pub termination_reason: Option<String>,
    #[serde(default, alias = "continuationActive", alias = "continuation_active")]
    pub continuation_active: Option<bool>,
    #[serde(default, alias = "fullyIdle", alias = "fully_idle")]
    pub fully_idle: Option<bool>,
}

impl HookPayload {
    pub fn step_number(&self) -> Option<i64> {
        self.step_idx.or(self.step_index)
    }

    pub fn workspace_list(&self) -> Vec<String> {
        const MAX_ROOTS: usize = 6;
        let mut out = Vec::new();
        if let Some(cwd) = &self.cwd {
            let t = cwd.trim();
            if !t.is_empty() {
                out.push(t.to_string());
            }
        }
        if let Some(wss) = &self.workspace_paths {
            for w in wss {
                let t = w.trim();
                if !t.is_empty() && !out.iter().any(|x| x == t) {
                    out.push(t.to_string());
                    if out.len() >= MAX_ROOTS {
                        break;
                    }
                }
            }
        }
        out
    }

    pub fn error_str(&self) -> String {
        match &self.error {
            None | Some(serde_json::Value::Null) => String::new(),
            Some(serde_json::Value::String(s)) => s.clone(),
            Some(other) => other.to_string(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HookToolCall {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub args: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemMessageBox {
    #[serde(rename = "systemMessage")]
    pub system_message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<HookMetadata>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InjectStep {
    #[serde(rename = "systemMessage")]
    pub system_message: SystemMessageBox,
}

impl InjectStep {
    /// Model-only step (NO metadata).
    pub fn model_only(msg: String) -> Self {
        Self {
            system_message: SystemMessageBox {
                system_message: msg,
                metadata: None,
            },
        }
    }

    /// Human-only markdown step (`systemMessage: ""`, zero model token consumption).
    pub fn human_only(user_markdown: String) -> Self {
        Self {
            system_message: SystemMessageBox {
                system_message: String::new(),
                metadata: Some(HookMetadata {
                    user_markdown: Some(user_markdown),
                }),
            },
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HookMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_markdown: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HookOutput {
    #[serde(rename = "injectSteps", skip_serializing_if = "Option::is_none")]
    pub inject_steps: Option<Vec<InjectStep>>,
    #[serde(
        rename = "terminationBehavior",
        skip_serializing_if = "Option::is_none"
    )]
    pub termination_behavior: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
}

impl HookOutput {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn allow_stop() -> Self {
        Self {
            decision: Some("allow".to_string()),
            ..Self::default()
        }
    }

    pub fn inject_steps(steps: Vec<InjectStep>, with_termination_behavior: bool) -> Self {
        if steps.is_empty() {
            return Self::empty();
        }
        Self {
            inject_steps: Some(steps),
            termination_behavior: if with_termination_behavior {
                Some(String::new())
            } else {
                None
            },
            decision: None,
        }
    }

    pub fn inject(
        msg: String,
        with_termination_behavior: bool,
        user_markdown: Option<String>,
    ) -> Self {
        let mut steps = vec![InjectStep::model_only(msg)];
        if let Some(md) = user_markdown {
            if !md.trim().is_empty() {
                steps.push(InjectStep::human_only(md));
            }
        }
        Self::inject_steps(steps, with_termination_behavior)
    }

    pub fn user_notice_only(user_markdown: String) -> Self {
        Self::inject_steps(vec![InjectStep::human_only(user_markdown)], false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn now_local_iso8601_matches_freedesktop_trash_format() {
        let s = now_local_iso8601();
        assert_eq!(s.len(), 19, "expected YYYY-MM-DDTHH:MM:SS, got '{s}'");
        let b = s.as_bytes();
        assert_eq!(b[4], b'-');
        assert_eq!(b[7], b'-');
        assert_eq!(b[10], b'T');
        assert_eq!(b[13], b':');
        assert_eq!(b[16], b':');
        for idx in [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18] {
            assert!(b[idx].is_ascii_digit(), "non-digit at {idx} in '{s}'");
        }
    }
}
