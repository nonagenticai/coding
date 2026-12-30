//! Stable adapter error classes.
//!
//! Every failure the MCP adapter can produce maps to one of the fixed classes in
//! [`ErrorClass`], whether it came from local argument validation, the coding HTTP API, or a
//! terminal job verdict. Conflicts are not retryable, except `idempotency_in_flight`, which passes
//! when the first request ends. The adapter itself never retries a conflict.

use std::fmt;

use serde_json::{Value, json};

/// The fixed set of error classes the adapter exposes to MCP clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ErrorClass {
    InvalidArgument,
    NotFound,
    Auth,
    ConflictRevision,
    ConflictContent,
    PathProtected,
    Limit,
    Unsupported,
    CodeFailed,
    InfraTransient,
    StaleSnapshot,
}

impl ErrorClass {
    /// Stable wire spelling of the class.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::InvalidArgument => "invalid_argument",
            Self::NotFound => "not_found",
            Self::Auth => "auth",
            Self::ConflictRevision => "conflict_revision",
            Self::ConflictContent => "conflict_content",
            Self::PathProtected => "path_protected",
            Self::Limit => "limit",
            Self::Unsupported => "unsupported",
            Self::CodeFailed => "code_failed",
            Self::InfraTransient => "infra_transient",
            Self::StaleSnapshot => "stale_snapshot",
        }
    }
}

/// JSON-RPC error code for `UnsupportedProtocolVersionError` (MCP spec 2026-07-28).
///
/// Returned by `server/discover` and by the HTTP transport when a request declares a
/// protocol version the server does not implement. The `data` payload carries
/// `{"supported": [...], "requested": "..."}` per the spec.
pub(crate) const UNSUPPORTED_PROTOCOL_VERSION: i64 = -32_022;

/// One adapter error with a stable class and optional structured detail.
#[derive(Debug, Clone)]
pub(crate) struct AdapterError {
    pub(crate) class: ErrorClass,
    pub(crate) message: String,
    pub(crate) details: Option<Value>,
    pub(crate) retryable: bool,
    pub(crate) server_code: Option<String>,
    pub(crate) http_status: Option<u16>,
}

impl AdapterError {
    fn new(class: ErrorClass, message: impl Into<String>) -> Self {
        Self {
            class,
            message: message.into(),
            details: None,
            retryable: matches!(class, ErrorClass::InfraTransient),
            server_code: None,
            http_status: None,
        }
    }

    #[must_use]
    pub(crate) fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new(ErrorClass::InvalidArgument, message)
    }

    #[must_use]
    pub(crate) fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorClass::NotFound, message)
    }

    #[must_use]
    pub(crate) fn limit(message: impl Into<String>) -> Self {
        Self::new(ErrorClass::Limit, message)
    }

    #[must_use]
    pub(crate) fn unsupported(message: impl Into<String>) -> Self {
        Self::new(ErrorClass::Unsupported, message)
    }

    #[must_use]
    pub(crate) fn code_failed(message: impl Into<String>) -> Self {
        Self::new(ErrorClass::CodeFailed, message)
    }

    #[must_use]
    pub(crate) fn infra_transient(message: impl Into<String>) -> Self {
        Self::new(ErrorClass::InfraTransient, message)
    }

    #[must_use]
    pub(crate) fn stale_snapshot(message: impl Into<String>) -> Self {
        Self::new(ErrorClass::StaleSnapshot, message)
    }

    #[must_use]
    pub(crate) fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    #[must_use]
    pub(crate) fn with_retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }

    /// Render the error as the `structuredContent` object of a failed tool result.
    pub(crate) fn to_json(&self) -> Value {
        let mut error = serde_json::Map::new();
        error.insert("class".to_owned(), json!(self.class.as_str()));
        error.insert("message".to_owned(), json!(self.message));
        error.insert("retryable".to_owned(), json!(self.retryable));
        if let Some(details) = &self.details {
            error.insert("details".to_owned(), details.clone());
        }
        if let Some(code) = &self.server_code {
            error.insert("server_code".to_owned(), json!(code));
        }
        if let Some(status) = self.http_status {
            error.insert("http_status".to_owned(), json!(status));
        }
        json!({ "error": error })
    }

    /// Map one non-2xx coding HTTP response to a stable class.
    pub(crate) fn from_http(status: u16, body: &Value, raw: &str) -> Self {
        let code = body
            .get("error")
            .and_then(|error| error.get("code"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let message = body
            .get("error")
            .and_then(|error| error.get("message"))
            .and_then(Value::as_str)
            .filter(|message| !message.is_empty())
            .map_or_else(
                || {
                    if raw.trim().is_empty() {
                        format!("coding API answered HTTP {status}")
                    } else {
                        raw.trim().chars().take(500).collect()
                    }
                },
                str::to_owned,
            );
        let class = classify(status, code);
        let retryable = match class {
            ErrorClass::InfraTransient => true,
            ErrorClass::Limit => status == 429,
            _ => matches!(code, "idempotency_in_flight" | "workspace_not_ready"),
        };
        let mut error = Self::new(class, message).with_retryable(retryable);
        if !code.is_empty() {
            error.server_code = Some(code.to_owned());
        }
        error.http_status = Some(status);
        if let Some(details) = body.get("error").and_then(|error| error.get("details"))
            && !details.is_null()
        {
            error.details = Some(details.clone());
        }
        error
    }
}

fn classify(status: u16, code: &str) -> ErrorClass {
    if matches!(status, 401 | 403)
        || matches!(code, "unauthorized" | "forbidden")
        || code.ends_with("_not_allowed")
    {
        return ErrorClass::Auth;
    }
    if matches!(
        code,
        "revision_conflict" | "workspace_revision_conflict" | "revision_mismatch"
    ) {
        return ErrorClass::ConflictRevision;
    }
    if code == "path_protected" {
        return ErrorClass::PathProtected;
    }
    if matches!(
        code,
        "edit_conflict"
            | "patch_invalid"
            | "patch_conflict"
            | "idempotency_conflict"
            | "idempotency_in_flight"
            | "workspace_not_ready"
            | "conflict"
    ) {
        return ErrorClass::ConflictContent;
    }
    if matches!(
        code,
        "unsupported"
            | "unsupported_job_kind"
            | "sandbox_not_configured"
            | "workspace_git_not_configured"
            | "not_implemented"
    ) || code.starts_with("unsupported_")
    {
        return ErrorClass::Unsupported;
    }
    if status == 413
        || status == 429
        || code.ends_with("_too_large")
        || code.contains("too_many")
        || code.contains("limit")
    {
        return ErrorClass::Limit;
    }
    if status == 404 || status == 410 || code == "not_found" || code.ends_with("_not_found") {
        return ErrorClass::NotFound;
    }
    if status == 409 {
        return ErrorClass::ConflictContent;
    }
    if status >= 500 || status == 408 {
        return ErrorClass::InfraTransient;
    }
    ErrorClass::InvalidArgument
}

impl fmt::Display for AdapterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.class.as_str(), self.message)
    }
}

impl std::error::Error for AdapterError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflict_classes_are_never_retryable() {
        let revision = AdapterError::from_http(
            409,
            &json!({"error": {"code": "revision_conflict", "message": "moved", "retryable": false}}),
            "",
        );
        assert_eq!(revision.class, ErrorClass::ConflictRevision);
        assert!(!revision.retryable);
        let content = AdapterError::from_http(
            409,
            &json!({"error": {"code": "edit_conflict", "message": "anchor", "retryable": false}}),
            "",
        );
        assert_eq!(content.class, ErrorClass::ConflictContent);
        assert!(!content.retryable);
    }

    /// @verify=BD-5
    #[test]
    fn a_running_request_is_the_one_retryable_conflict() {
        let of = |code: &str| AdapterError::from_http(409, &json!({"error": {"code": code}}), "");
        let running = of("idempotency_in_flight");
        assert_eq!(running.class, ErrorClass::ConflictContent);
        assert!(running.retryable);
        for code in [
            "idempotency_conflict",
            "patch_conflict",
            "conflict",
            "other",
        ] {
            assert!(!of(code).retryable, "{code}");
        }
    }

    #[test]
    fn http_and_code_classes_map_to_the_fixed_set() {
        let cases = [
            (400, "invalid_request", ErrorClass::InvalidArgument),
            (404, "workspace_not_found", ErrorClass::NotFound),
            (401, "unauthorized", ErrorClass::Auth),
            (403, "forbidden", ErrorClass::Auth),
            (413, "workspace_too_large", ErrorClass::Limit),
            (400, "unsupported_job_kind", ErrorClass::Unsupported),
            (503, "unavailable", ErrorClass::InfraTransient),
            (409, "workspace_blob_missing", ErrorClass::ConflictContent),
        ];
        for (status, code, expected) in cases {
            let error = AdapterError::from_http(status, &json!({"error": {"code": code}}), "body");
            assert_eq!(error.class, expected, "{status} {code}");
        }
    }

    /// A missing workspace blob is deterministic: the coding API answers `409
    /// workspace_blob_missing` and the adapter must classify it as a non-retryable conflict, not
    /// as `infra_transient`.
    #[test]
    fn missing_blob_conflict_is_not_retryable() {
        let error = AdapterError::from_http(
            409,
            &json!({"error": {
                "code": "workspace_blob_missing",
                "message": "workspace w: blob abc for notes.txt is missing",
                "retryable": false
            }}),
            "",
        );
        assert_eq!(error.class, ErrorClass::ConflictContent);
        assert!(!error.retryable);
        assert_eq!(error.server_code.as_deref(), Some("workspace_blob_missing"));
    }

    #[test]
    fn workspace_not_ready_is_a_retryable_conflict() {
        let error = AdapterError::from_http(
            409,
            &json!({"error": {
                "code": "workspace_not_ready",
                "message": "workspace w is creating; wait until it is ready",
                "retryable": true
            }}),
            "",
        );
        assert_eq!(error.class, ErrorClass::ConflictContent);
        assert!(error.retryable);
        assert_eq!(error.server_code.as_deref(), Some("workspace_not_ready"));
    }
}
