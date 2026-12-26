use thiserror::Error;

#[derive(Debug, Error)]
pub enum IdcError {
    #[error("path_denied: {0}")]
    PathDenied(String),
    #[error("approval_required: {0}")]
    ApprovalRequired(String),
    #[error("policy_denied: {0}")]
    PolicyDenied(String),
    #[error("not_found: {0}")]
    NotFound(String),
    #[error("invalid_args: {0}")]
    InvalidArgs(String),
    #[error("timeout: {0}")]
    Timeout(String),
    #[error("io: {0}")]
    Io(String),
    #[error("internal: {0}")]
    Internal(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("cancelled: {0}")]
    Cancelled(String),
    #[error("audit_failed: {0}")]
    AuditFailed(String),
    #[error("too_large: {0}")]
    TooLarge(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("stopped: {0}")]
    Stopped(String),
}

impl IdcError {
    pub fn code(&self) -> &'static str {
        match self {
            IdcError::PathDenied(_) => "path_denied",
            IdcError::ApprovalRequired(_) => "approval_required",
            IdcError::PolicyDenied(_) => "policy_denied",
            IdcError::NotFound(_) => "not_found",
            IdcError::InvalidArgs(_) => "invalid_args",
            IdcError::Timeout(_) => "timeout",
            IdcError::Io(_) => "io",
            IdcError::Internal(_) => "internal",
            IdcError::Conflict(_) => "conflict",
            IdcError::Cancelled(_) => "cancelled",
            IdcError::AuditFailed(_) => "audit_failed",
            IdcError::TooLarge(_) => "too_large",
            IdcError::Unsupported(_) => "unsupported",
            IdcError::Stopped(_) => "stopped",
        }
    }

    /// Конструктор по коду: удобно там, где код приходит из конфигурации или другого слоя.
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        let message = message.into();
        match code {
            "path_denied" => IdcError::PathDenied(message),
            "approval_required" => IdcError::ApprovalRequired(message),
            "policy_denied" => IdcError::PolicyDenied(message),
            "not_found" => IdcError::NotFound(message),
            "invalid_args" => IdcError::InvalidArgs(message),
            "timeout" => IdcError::Timeout(message),
            "io" => IdcError::Io(message),
            "conflict" => IdcError::Conflict(message),
            "cancelled" => IdcError::Cancelled(message),
            "audit_failed" => IdcError::AuditFailed(message),
            "too_large" => IdcError::TooLarge(message),
            "unsupported" => IdcError::Unsupported(message),
            "stopped" => IdcError::Stopped(message),
            _ => IdcError::Internal(message),
        }
    }
}

pub type Result<T> = std::result::Result<T, IdcError>;
