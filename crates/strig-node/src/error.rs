//! Binding errors: a message and a stable `code`, which reaches JavaScript as
//! `error.code`.

use std::fmt;

use strig::{ExclusiveError, QueryError};

/// Failure of a binding call. `code` is part of the contract and does not change between versions; the
/// message is for human reading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingError {
    pub code: &'static str,
    pub message: String,
}

pub type BindingResult<T> = Result<T, BindingError>;

impl BindingError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// A scalar argument that is not accepted: wrong type, out of range, not finite. The same in the
    /// two targets, and never coerced to a value.
    pub fn invalid_argument(what: &str, cause: impl fmt::Display) -> Self {
        Self::new("INVALID_ARGUMENT", format!("invalid {what}: {cause}"))
    }

    /// A core result that this binding version does not know how to translate: failure, never an
    /// invented value (a new core variant lands here until the binding learns to answer it).
    pub fn unsupported(what: &str) -> Self {
        Self::new("INTERNAL", format!("{what}: unknown core result"))
    }

    /// Input that does not have the expected shape.
    pub fn invalid_input(what: &str, cause: impl fmt::Display) -> Self {
        Self::new("INVALID_INPUT", format!("invalid {what}: {cause}"))
    }
}

impl fmt::Display for BindingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for BindingError {}

impl From<QueryError> for BindingError {
    fn from(error: QueryError) -> Self {
        let code = match &error {
            QueryError::UnknownSubject(_) => "UNKNOWN_SUBJECT",
            QueryError::LimitExceeded { .. } => "QUERY_LIMIT_EXCEEDED",
            QueryError::RelationDepthExceeded { .. } => "RELATION_DEPTH_EXCEEDED",
            _ => "QUERY_ERROR",
        };
        Self::new(code, error.to_string())
    }
}

impl From<ExclusiveError> for BindingError {
    fn from(error: ExclusiveError) -> Self {
        let code = match &error {
            ExclusiveError::ZeroTtl => "EXCLUSIVE_ZERO_TTL",
            ExclusiveError::NotHeld(_) => "EXCLUSIVE_NOT_HELD",
            ExclusiveError::NotHolder { .. } => "EXCLUSIVE_NOT_HOLDER",
            ExclusiveError::AnonymousSubject => "EXCLUSIVE_ANONYMOUS_SUBJECT",
            ExclusiveError::UnidentifiedResource => "EXCLUSIVE_UNIDENTIFIED_RESOURCE",
            ExclusiveError::TtlTooLong(_) => "EXCLUSIVE_TTL_TOO_LONG",
            ExclusiveError::Denied(_) => "EXCLUSIVE_DENIED",
            ExclusiveError::UnknownPermission(_) => "EXCLUSIVE_UNKNOWN_PERMISSION",
            ExclusiveError::Store(_) => "EXCLUSIVE_STORE",
            // The binding does not enable lease auditing: `Audit` does not reach here. A new variant of the
            // core lands on this code, which `ErrorCode` documents as the rest.
            _ => "EXCLUSIVE_ERROR",
        };
        Self::new(code, error.to_string())
    }
}
