use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    DbBusy,
    ForbiddenWorkspace,
    NonProjectWorkspace,
    CrossProjectMismatch,
    ConflictRevisionMismatch,
    PinnedImmutable,
    InvalidArchiveId,
    ConflictNotFound,
    InvalidLease,
    InvalidArgument,
    MissingScope,
    SecretBlocked,
    VerificationEvidenceRequired,
    SchemaMismatch,
    IndexIntegrityError,
    StorageIo,
    /// Internal cancellation flow only (never sent on the wire).
    Cancelled,
}

impl ErrorCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DbBusy => "DB_BUSY",
            Self::ForbiddenWorkspace => "FORBIDDEN_WORKSPACE",
            Self::NonProjectWorkspace => "NON_PROJECT_WORKSPACE",
            Self::CrossProjectMismatch => "CROSS_PROJECT_MISMATCH",
            Self::ConflictRevisionMismatch => "CONFLICT_REVISION_MISMATCH",
            Self::PinnedImmutable => "PINNED_IMMUTABLE",
            Self::InvalidArchiveId => "INVALID_ARCHIVE_ID",
            Self::ConflictNotFound => "CONFLICT_NOT_FOUND",
            Self::InvalidLease => "INVALID_LEASE",
            Self::InvalidArgument => "INVALID_ARGUMENT",
            Self::MissingScope => "MISSING_SCOPE",
            Self::SecretBlocked => "SECRET_BLOCKED",
            Self::VerificationEvidenceRequired => "VERIFICATION_EVIDENCE_REQUIRED",
            Self::SchemaMismatch => "SCHEMA_MISMATCH",
            Self::IndexIntegrityError => "INDEX_INTEGRITY_ERROR",
            Self::StorageIo => "STORAGE_IO",
            Self::Cancelled => "CANCELLED",
        }
    }

    pub fn retryable(&self) -> bool {
        matches!(self, Self::DbBusy | Self::Cancelled)
    }
}

#[derive(Debug, Error)]
pub enum AppError {
    #[error("[{code:?}] {message}")]
    Coded { code: ErrorCode, message: String },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl AppError {
    pub fn coded(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::Coded {
            code,
            message: message.into(),
        }
    }

    pub fn invalid(msg: impl Into<String>) -> Self {
        Self::coded(ErrorCode::InvalidArgument, msg)
    }

    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Coded { code, .. } => *code,
            Self::Io(_) => ErrorCode::StorageIo,
            Self::Json(_) => ErrorCode::InvalidArgument,
        }
    }

    pub fn to_error_json(&self) -> serde_json::Value {
        serde_json::json!({
            "error": {
                "code": self.code().as_str(),
                "message": self.to_string(),
                "retryable": self.code().retryable(),
            }
        })
    }
}

pub type AppResult<T> = Result<T, AppError>;
