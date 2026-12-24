//! `POST /api/github`: one typed server-side GitHub operation endpoint.
//!
//! The caller sends `{"op": "<closed op>", "repo": "owner/name", ...}`. The handler is a thin
//! shell over [`crate::github_gateway`]: the token stays in this process (the same trust boundary
//! as workspace GitHub import), every request is validated and allowlisted before GitHub is
//! called, and the response is the GitHub JSON state for the operation.

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::response::{IntoResponse, Response};

use crate::AppState;
use crate::error::AppError;
use crate::github_gateway::{self, GithubAllowlists, GithubRequest};
use crate::tenant::{TenantHeader, TenantId};

/// Run one typed GitHub operation (`issues`, `branches`, `commits`, `pulls`, `actions`,
/// `workflows`). The body is the closed [`GithubRequest`] contract; unknown fields, unknown ops
/// and out-of-bound values are 400 `invalid_request`. Allowlist refusals and default-branch
/// writes are 403 `github_permission_denied` before any GitHub call.
///
/// # Errors
///
/// Rendered in the service's single error envelope: `400 invalid_request`, `401 unauthorized`,
/// `403 github_permission_denied`, `404 github_not_found`, `503 github_not_configured`, and
/// `github_api_error` (retryable on 5xx/429/transport failures).
#[utoipa::path(
    post,
    path = "/api/github",
    tag = "github",
    params(TenantHeader),
    request_body = GithubRequest,
    responses(
        (status = 200, description = "GitHub state returned by the operation", body = serde_json::Value),
        (status = 400, description = "Invalid request, unknown op or out-of-bound input"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 403, description = "Allowlist, default-branch or GitHub permission refusal"),
        (status = 404, description = "GitHub object not found"),
        (status = 413, description = "Action log over the response cap"),
        (status = 429, description = "GitHub rate limit; retry later"),
        (status = 502, description = "GitHub API or App failure; retryable when marked"),
        (status = 503, description = "GitHub App not configured or visibility unknown"),
    )
)]
pub async fn execute(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<GithubRequest>, JsonRejection>,
) -> Response {
    let req = match payload {
        Ok(Json(req)) => req,
        Err(rejection) => {
            return AppError::BadRequest(rejection.body_text()).into_response();
        }
    };
    let lists = GithubAllowlists {
        source: &state.source_repos,
        output: &state.output_repos,
        admin: &state.github_admin_repos,
    };
    let result = github_gateway::execute(state.github_app.as_deref(), &lists, &req).await;
    let number = req.pull_number.or(req.issue_number);
    match &result {
        Ok(_) => audit_call(
            req.op.as_str(),
            &req.repo,
            number,
            tenant.as_str(),
            "ok",
            None,
        ),
        Err(error) => audit_call(
            req.op.as_str(),
            &req.repo,
            number,
            tenant.as_str(),
            "error",
            Some(error_code(error)),
        ),
    }
    match result {
        Ok(body) => Json(body).into_response(),
        Err(error) => error.into_response(),
    }
}

fn error_code(error: &AppError) -> &'static str {
    match error {
        AppError::Coded { code, .. } => code,
        AppError::BadRequest(_) => "invalid_request",
        AppError::Unauthorized(_) => "unauthorized",
        AppError::NotFound(_) => "not_found",
        AppError::Conflict(_) => "conflict",
        AppError::Unavailable(_) => "unavailable",
        AppError::PayloadTooLarge(_) => "payload_too_large",
        AppError::RequestTimeout(_) => "request_timeout",
        AppError::Database(_) => "internal",
    }
}

#[allow(clippy::too_many_arguments)] // reason: one structured audit record with its own fields.
fn audit_call(
    op: &str,
    repo: &str,
    number: Option<u32>,
    tenant: &str,
    outcome: &str,
    error_code: Option<&str>,
) {
    let number_value = number.map_or(0u64, u64::from);
    let error_code = error_code.unwrap_or("");
    tracing::info!(
        target: "github_audit",
        op = op,
        repo = repo,
        number = number_value,
        tenant = tenant,
        outcome = outcome,
        error_code = error_code,
        "github gateway call"
    );
}
