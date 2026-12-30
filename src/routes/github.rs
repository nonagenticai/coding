//! `POST /api/github`: one typed server-side GitHub operation endpoint.
//!
//! The caller sends `{"op": "<closed op>", "repo": "owner/name", ...}`. The handler is a thin
//! shell over [`crate::github_gateway`]: the token stays in this process (the same trust boundary
//! as workspace GitHub import), every request is validated and allowlisted before GitHub is
//! called, and the response is the GitHub JSON state for the operation.
//!
//! Tenant-scoped since U14, rows-only since U21: the tenant allowlists and the tenant's own App
//! installation (or user token) govern the call, a tenant without rows or with a disabled
//! installation is `github_app_not_installed` (403) before any GitHub call, and every outcome
//! (tenant, op, repo, result, typed code — never a payload or secret) is recorded in
//! `github_access_audit`.

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::AppState;
use crate::error::AppError;
use crate::github_gateway::{self, GithubAllowlists, GithubOp, GithubRequest};
use crate::tenant::{TenantHeader, TenantId};
use crate::tenant_github::{self, AuditOutcome};
use crate::workspace::EditOp;
use crate::workspace_store;

/// Run one typed GitHub operation (`issues`, `branches`, `commits`, `pulls`, `actions`,
/// `workflows`). The body is the closed [`GithubRequest`] contract; unknown fields, unknown ops
/// and out-of-bound values are 400 `invalid_request`. Allowlist refusals and default-branch
/// writes are 403 `github_permission_denied` before any GitHub call; a tenant without an active
/// App installation is 403 `github_app_not_installed` before any GitHub call.
///
/// # Errors
///
/// Rendered in the service's single error envelope: `400 invalid_request`, `401 unauthorized`,
/// `403 github_app_not_installed`/`github_permission_denied`, `404 github_not_found`,
/// `503 github_not_configured`, and `github_api_error` (retryable on 5xx/429/transport failures).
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
        (status = 403, description = "Installation, allowlist, default-branch or GitHub permission refusal"),
        (status = 404, description = "GitHub object not found"),
        (status = 413, description = "Action log over the response cap"),
        (status = 429, description = "GitHub rate limit; retry later"),
        (status = 502, description = "GitHub API or App failure; retryable when marked"),
        (status = 503, description = "GitHub App not configured or visibility unknown"),
    )
)]
#[allow(clippy::too_many_lines)] // reason: one handler assembling tenant resolution, the gateway call and audit outcomes.
pub async fn execute(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<GithubRequest>, JsonRejection>,
) -> Response {
    let result = async {
        let req = match payload {
            Ok(Json(req)) => req,
            Err(rejection) => {
                tenant_github::record_audit(
                    &state.pool,
                    tenant.as_str(),
                    "invalid_request",
                    "",
                    AuditOutcome::Error,
                    Some("invalid_request"),
                )
                .await;
                return Err(AppError::BadRequest(rejection.body_text()));
            }
        };
        let op = req.op.as_str();
        let repo = if req.op == GithubOp::ReposList {
            req.owner.clone().unwrap_or_default()
        } else {
            req.repo.clone()
        };
        let number = req.pull_number.or(req.issue_number);
        // Validate the closed request contract before tenant resolution, so a malformed request
        // is always 400 invalid_request whatever the tenant's installation state.
        if let Err(error) = req.validate() {
            let (outcome, code) = tenant_github::classify_error(&error);
            tenant_github::record_audit(&state.pool, tenant.as_str(), op, &repo, outcome, code)
                .await;
            return Err(error);
        }
        let legacy = tenant_github::legacy_defaults_for_state(&state);
        let resolved = match tenant_github::resolve(&state.pool, tenant.as_str(), &legacy).await {
            Ok(resolved) => resolved,
            Err(error) => {
                let (outcome, code) = tenant_github::classify_error(&error);
                tenant_github::record_audit(&state.pool, tenant.as_str(), op, &repo, outcome, code)
                    .await;
                audit_call(
                    op,
                    &repo,
                    number,
                    tenant.as_str(),
                    "error",
                    Some(error_code(&error)),
                );
                return Err(error);
            }
        };
        if resolved.app().is_none() {
            let error = resolved.missing_installation_error();
            tenant_github::record_audit(
                &state.pool,
                tenant.as_str(),
                op,
                &repo,
                AuditOutcome::Denied,
                Some(tenant_github::APP_NOT_INSTALLED_CODE),
            )
            .await;
            audit_call(
                op,
                &repo,
                number,
                tenant.as_str(),
                "error",
                Some(error_code(&error)),
            );
            return Err(error);
        }
        let lists = GithubAllowlists {
            source: &resolved.allowlists.source_repos,
            output: &resolved.allowlists.output_repos,
            admin: resolved.allowlists.admin_repos.as_deref(),
        };
        let mut outcome = github_gateway::execute(resolved.app(), &lists, &req).await;
        if req.op == GithubOp::ActionsArtifactExtract
            && let Ok(file) = outcome
        {
            outcome = store_artifact_file(&state, tenant.as_str(), &req, file).await;
        }
        match outcome {
            Ok(body) => {
                tenant_github::record_audit(
                    &state.pool,
                    tenant.as_str(),
                    op,
                    &repo,
                    AuditOutcome::Allowed,
                    None,
                )
                .await;
                audit_call(op, &repo, number, tenant.as_str(), "ok", None);
                Ok(body)
            }
            Err(error) => {
                let (outcome, code) = tenant_github::classify_error(&error);
                tenant_github::record_audit(&state.pool, tenant.as_str(), op, &repo, outcome, code)
                    .await;
                audit_call(
                    op,
                    &repo,
                    number,
                    tenant.as_str(),
                    "error",
                    Some(error_code(&error)),
                );
                Err(error)
            }
        }
    }
    .await;
    match result {
        Ok(body) => Json(body).into_response(),
        Err(error) => error.into_response(),
    }
}

/// Write the file `actions_artifact_extract` read into the caller's workspace. The store checks
/// the tenant, the path, read-only roots and the size limits.
async fn store_artifact_file(
    state: &AppState,
    tenant: &str,
    req: &GithubRequest,
    file: Value,
) -> Result<Value, AppError> {
    let (Some(workspace_id), Some(source)) = (req.workspace_id.as_deref(), req.path.as_deref())
    else {
        return Err(AppError::BadRequest(
            "actions_artifact_extract requires workspace_id and path".to_owned(),
        ));
    };
    let path = req.workspace_path.as_deref().unwrap_or(source);
    let write = EditOp::Write {
        path: path.to_owned(),
        text: None,
        base64: file["content"].as_str().map(str::to_owned),
        encoding: None,
        executable: None,
    };
    let (revision, results) = workspace_store::apply(
        &state.pool,
        tenant,
        workspace_id,
        req.expected_revision,
        &[write],
    )
    .await?;
    Ok(json!({
        "repo": file["repo"],
        "artifact_id": file["artifact_id"],
        "path": source,
        "bytes": file["bytes"],
        "workspace_id": workspace_id,
        "workspace_path": path,
        "revision": revision,
        "results": results,
    }))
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
