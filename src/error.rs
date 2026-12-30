//! Errors. Every HTTP failure renders as one envelope so a client parses one shape:
//!
//! ```json
//! {"error": {"code": "job_not_found", "message": "...", "details": null, "retryable": false}}
//! ```
//!
//! This is deliberately NOT the template's FastAPI-style `{"detail": "..."}`: the new API is a
//! fresh contract (see the plan), and every caller is generated from the `OpenAPI` document.

use axum::Json;
use axum::http::header::RETRY_AFTER;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::domain::{ErrorBody, ErrorDetail};

/// The `details` key [`AppError::with_retry_after`] writes and the response header is read from.
const RETRY_AFTER_DETAIL: &str = "retry_after_seconds";

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("{0}")]
    Unauthorized(String),
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Unavailable(String),
    /// A body larger than the route accepts. Kept apart from `BadRequest` so a client can tell
    /// "your tree is too big" from "your tree is malformed" without parsing the message.
    #[error("{0}")]
    PayloadTooLarge(String),
    /// The request did not finish arriving inside the route's read budget. Distinct from
    /// `PayloadTooLarge`: the archive may be well within the cap, the sender was too slow.
    #[error("{0}")]
    RequestTimeout(String),
    #[error("database error")]
    Database(#[from] sqlx::Error),
    /// A typed domain refusal with its own status and stable `code` (workspace conflicts, caps,
    /// and not-found answers that a caller branches on). The other variants keep their generic
    /// codes for the legacy contract.
    #[error("{message}")]
    Coded {
        status: StatusCode,
        code: &'static str,
        message: String,
        details: Option<serde_json::Value>,
        retryable: bool,
    },
}

impl AppError {
    /// Build a [`AppError::Coded`] with a stable code and status.
    #[must_use]
    pub fn coded(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self::Coded {
            status,
            code,
            message: message.into(),
            details: None,
            retryable: false,
        }
    }

    /// Build a retryable [`AppError::Coded`] with a stable code and status.
    #[must_use]
    pub fn coded_retryable(
        status: StatusCode,
        code: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self::Coded {
            status,
            code,
            message: message.into(),
            details: None,
            retryable: true,
        }
    }

    /// Attach structured details to a coded error.
    #[must_use]
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        if let Self::Coded { details: slot, .. } = &mut self {
            *slot = Some(details);
        }
        self
    }

    /// Pass an upstream's `Retry-After` on: `details.retry_after_seconds` for a caller that only
    /// sees the envelope (MCP, a job error), and the HTTP `Retry-After` header on the response.
    #[must_use]
    pub fn with_retry_after(self, seconds: u64) -> Self {
        self.with_details(serde_json::json!({ RETRY_AFTER_DETAIL: seconds }))
    }
}

impl AppError {
    /// The stable wire code of this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unauthorized(_) => "unauthorized",
            Self::BadRequest(_) => "invalid_request",
            Self::NotFound(_) => "not_found",
            Self::Conflict(_) => "conflict",
            Self::Unavailable(_) => "unavailable",
            Self::PayloadTooLarge(_) => "payload_too_large",
            Self::RequestTimeout(_) => "request_timeout",
            Self::Database(_) => "internal",
            Self::Coded { code, .. } => code,
        }
    }

    fn retryable(&self) -> bool {
        matches!(
            self,
            Self::Unavailable(_) | Self::RequestTimeout(_) | Self::Database(_)
        ) || matches!(
            self,
            Self::Coded {
                retryable: true,
                ..
            }
        )
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let status = match &self {
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::RequestTimeout(_) => StatusCode::REQUEST_TIMEOUT,
            Self::Database(e) => {
                tracing::error!(error = %e, "database error");
                StatusCode::INTERNAL_SERVER_ERROR
            }
            Self::Coded { status, .. } => *status,
        };
        let details = match &self {
            Self::Coded { details, .. } => details.clone(),
            _ => None,
        };
        let retry_after = details
            .as_ref()
            .and_then(|details| details.get(RETRY_AFTER_DETAIL))
            .and_then(serde_json::Value::as_u64);
        let body = ErrorBody {
            error: ErrorDetail {
                code: self.code().to_owned(),
                message: self.to_string(),
                details,
                retryable: self.retryable(),
            },
        };
        let mut response = (status, Json(body)).into_response();
        if let Some(seconds) = retry_after {
            response
                .headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from(seconds));
        }
        response
    }
}

/// Failures before the server starts serving.
#[derive(Debug, thiserror::Error)]
pub enum StartupError {
    #[error("config: {0}")]
    Config(#[from] crate::config::ConfigError),
    #[error("database: {0}")]
    Database(#[from] sqlx::Error),
    #[error("migrations: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("worker: {0}")]
    Worker(#[from] AppError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn renders_the_single_envelope() {
        let response = AppError::NotFound("job nope".to_owned()).into_response();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["error"]["code"], "not_found");
        assert_eq!(value["error"]["message"], "job nope");
        assert_eq!(value["error"]["retryable"], false);
    }

    #[tokio::test]
    async fn retry_after_reaches_the_header_and_the_details() {
        let response = AppError::coded_retryable(
            StatusCode::TOO_MANY_REQUESTS,
            "workspace_git_unavailable",
            "rate limited",
        )
        .with_retry_after(42)
        .into_response();
        assert_eq!(response.headers()["retry-after"], "42");
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["error"]["details"]["retry_after_seconds"], 42);
        assert_eq!(value["error"]["retryable"], true);

        let plain = AppError::NotFound("job nope".to_owned()).into_response();
        assert!(!plain.headers().contains_key("retry-after"));
    }

    #[test]
    fn database_errors_are_retryable() {
        assert!(AppError::Database(sqlx::Error::PoolClosed).retryable());
    }

    #[test]
    fn coded_retryable_sets_the_flag() {
        let error = AppError::coded_retryable(
            StatusCode::BAD_GATEWAY,
            "github_api_error",
            "upstream failed",
        );
        assert!(error.retryable());
        assert_eq!(error.code(), "github_api_error");
    }
}
