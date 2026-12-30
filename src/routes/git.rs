//! Workspace git, PR validation and related routes. Owned by the git/GitHub wave.
//!
//! Every route is a static-path `POST` with the workspace id in the JSON body and tenant-scoped
//! through `X-Tenant-Id`; another tenant's workspace answers `404 workspace_not_found`. Commit,
//! restore, branch, diff and status operate only on durable workspace revisions and the git
//! metadata tables. Fetch reads an allowlisted source repository; push is the only explicit
//! remote-write action and requires the output allowlist.

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use crate::AppState;
use crate::error::AppError;
use crate::tenant::{TenantHeader, TenantId};
use crate::workspace_git::state::{
    self as git_state, GitBranchRequest, GitCommitRequest, GitDiffRequest, GitFetchRequest,
    GitMergeRequest, GitOperationRequest, GitPushRequest, GitRebaseRequest, GitRestoreRequest,
    GitStatusRequest,
};
use crate::workspace_git::{fetch, pr_validation, remote};
use crate::workspace_store;

/// `POST /api/validation/pr` request.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PrValidationRequest {
    /// Tenant-owned workspace id.
    pub workspace_id: String,
    /// Base revision side of the diff; omitted uses revision 0 (the creation/base snapshot).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_revision: Option<i64>,
    /// Head revision side; omitted validates the current working tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_revision: Option<i64>,
}

fn parse_body<T: serde::de::DeserializeOwned>(
    payload: Result<Json<T>, JsonRejection>,
) -> Result<T, AppError> {
    match payload {
        Ok(Json(body)) => Ok(body),
        Err(rejection) => Err(AppError::BadRequest(rejection.body_text())),
    }
}

/// Workspace git status: current branch, head commit, dirty working tree, remote base and push
/// state.
///
/// # Errors
///
/// `workspace_not_found`/`branch_not_found` (404), `git_invalid` (400), `401` without tenant.
#[utoipa::path(
    post,
    path = "/api/git/status",
    tag = "git",
    params(TenantHeader),
    request_body = GitStatusRequest,
    responses(
        (status = 200, description = "Workspace git status", body = serde_json::Value),
        (status = 400, description = "Invalid request or branch name"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Workspace or branch not found"),
    )
)]
pub async fn git_status(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<GitStatusRequest>, JsonRejection>,
) -> Result<Json<Value>, AppError> {
    let req = parse_body(payload)?;
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.workspace_id).await?;
    Ok(Json(
        git_state::status(&state.pool, tenant.as_str(), &req).await?,
    ))
}

/// Workspace git diff between branch head/base/revisions and the working tree.
///
/// # Errors
///
/// `workspace_not_found`/`revision_not_found`/`branch_not_found` (404), `git_invalid`/`path_invalid`
/// (400), `401` without tenant.
#[utoipa::path(
    post,
    path = "/api/git/diff",
    tag = "git",
    params(TenantHeader),
    request_body = GitDiffRequest,
    responses(
        (status = 200, description = "Bounded unified diff and stats", body = serde_json::Value),
        (status = 400, description = "Invalid request, mode or path"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Workspace, branch or revision not found"),
    )
)]
pub async fn git_diff(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<GitDiffRequest>, JsonRejection>,
) -> Result<Json<Value>, AppError> {
    let req = parse_body(payload)?;
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.workspace_id).await?;
    Ok(Json(
        git_state::diff(&state.pool, tenant.as_str(), &req).await?,
    ))
}

/// Advance a workspace branch with a local commit mapped to a workspace revision. Never writes to
/// GitHub.
///
/// # Errors
///
/// `workspace_not_found`/`branch_not_found`/`revision_not_found` (404), `revision_conflict` (409),
/// `git_invalid` (400), `401` without tenant.
#[utoipa::path(
    post,
    path = "/api/git/commit",
    tag = "git",
    params(TenantHeader),
    request_body = GitCommitRequest,
    responses(
        (status = 200, description = "Local commit created/advanced", body = serde_json::Value),
        (status = 400, description = "Invalid request, message, author or branch"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Workspace, branch or revision not found"),
        (status = 409, description = "Revision conflict"),
    )
)]
pub async fn git_commit(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<GitCommitRequest>, JsonRejection>,
) -> Result<Json<Value>, AppError> {
    let req = parse_body(payload)?;
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.workspace_id).await?;
    Ok(Json(
        git_state::commit(&state.pool, tenant.as_str(), &req).await?,
    ))
}

/// Restore the workspace tree to a recorded revision (does not rewrite branch history).
///
/// # Errors
///
/// `workspace_not_found`/`revision_not_found`/`branch_not_found` (404), `revision_conflict` (409),
/// `git_invalid` (400), `401` without tenant.
#[utoipa::path(
    post,
    path = "/api/git/restore",
    tag = "git",
    params(TenantHeader),
    request_body = GitRestoreRequest,
    responses(
        (status = 200, description = "Workspace restored", body = serde_json::Value),
        (status = 400, description = "Invalid request or revision"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Workspace, branch or revision not found"),
        (status = 409, description = "Revision conflict"),
    )
)]
pub async fn git_restore(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<GitRestoreRequest>, JsonRejection>,
) -> Result<Json<Value>, AppError> {
    let req = parse_body(payload)?;
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.workspace_id).await?;
    Ok(Json(
        git_state::restore(&state.pool, tenant.as_str(), &req).await?,
    ))
}

/// Create, list or switch workspace branches. `switch` checks the branch out: it writes the
/// branch's files and needs a clean working tree, unless both branches have the same files.
///
/// # Errors
///
/// `workspace_not_found`/`branch_not_found` (404), `branch_exists`/`revision_conflict` (409),
/// `git_invalid` (400), `401` without tenant.
#[utoipa::path(
    post,
    path = "/api/git/branch",
    tag = "git",
    params(TenantHeader),
    request_body = GitBranchRequest,
    responses(
        (status = 200, description = "Branch list or result", body = serde_json::Value),
        (status = 400, description = "Invalid operation, name or source"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Workspace, branch or source not found"),
        (status = 409, description = "Branch exists or revision conflict"),
    )
)]
pub async fn git_branch(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<GitBranchRequest>, JsonRejection>,
) -> Result<Json<Value>, AppError> {
    let req = parse_body(payload)?;
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.workspace_id).await?;
    Ok(Json(
        git_state::branch(&state.pool, tenant.as_str(), &req).await?,
    ))
}

/// Merge a fetched base branch or commit into a workspace branch (fast-forward or merge
/// commit); conflicts stop with a bounded report and materialised markers.
///
/// # Errors
///
/// `workspace_not_found`/`branch_not_found`/`commit_not_found` (404),
/// `revision_conflict`/`workspace_git_dirty`/`merge_conflict`/`operation_in_progress` (409),
/// `git_invalid` (400), `401` without tenant.
#[utoipa::path(
    post,
    path = "/api/git/merge",
    tag = "git",
    params(TenantHeader),
    request_body = GitMergeRequest,
    responses(
        (status = 200, description = "Merge completed or up to date", body = serde_json::Value),
        (status = 400, description = "Invalid request, branch or source"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Workspace, branch or commit not found"),
        (status = 409, description = "Conflict report, dirty tree, revision conflict or operation in progress"),
    )
)]
pub async fn git_merge(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<GitMergeRequest>, JsonRejection>,
) -> Result<Json<Value>, AppError> {
    let req = parse_body(payload)?;
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.workspace_id).await?;
    Ok(Json(
        git_state::merge(&state.pool, tenant.as_str(), &req).await?,
    ))
}

/// Rebase a workspace branch onto a fetched base branch or commit; conflicts stop with a
/// bounded report and materialised markers.
///
/// # Errors
///
/// `workspace_not_found`/`branch_not_found`/`commit_not_found` (404),
/// `revision_conflict`/`workspace_git_dirty`/`rebase_conflict`/`operation_in_progress` (409),
/// `git_invalid` (400), `401` without tenant.
#[utoipa::path(
    post,
    path = "/api/git/rebase",
    tag = "git",
    params(TenantHeader),
    request_body = GitRebaseRequest,
    responses(
        (status = 200, description = "Rebase completed or up to date", body = serde_json::Value),
        (status = 400, description = "Invalid request, branch or base"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Workspace, branch or commit not found"),
        (status = 409, description = "Conflict report, dirty tree, revision conflict or operation in progress"),
    )
)]
pub async fn git_rebase(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<GitRebaseRequest>, JsonRejection>,
) -> Result<Json<Value>, AppError> {
    let req = parse_body(payload)?;
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.workspace_id).await?;
    Ok(Json(
        git_state::rebase(&state.pool, tenant.as_str(), &req).await?,
    ))
}

/// Complete an in-progress merge or rebase with the resolved working tree.
///
/// # Errors
///
/// `workspace_not_found`/`branch_not_found` (404),
/// `revision_conflict`/`merge_conflict`/`rebase_conflict`/`no_operation` (409),
/// `git_invalid` (400), `401` without tenant.
#[utoipa::path(
    post,
    path = "/api/git/continue",
    tag = "git",
    params(TenantHeader),
    request_body = GitOperationRequest,
    responses(
        (status = 200, description = "Operation completed", body = serde_json::Value),
        (status = 400, description = "Invalid request or branch"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Workspace or branch not found"),
        (status = 409, description = "Unresolved conflicts, revision conflict or no operation"),
    )
)]
pub async fn git_continue(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<GitOperationRequest>, JsonRejection>,
) -> Result<Json<Value>, AppError> {
    let req = parse_body(payload)?;
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.workspace_id).await?;
    Ok(Json(
        git_state::continue_operation(&state.pool, tenant.as_str(), &req).await?,
    ))
}

/// Abort an in-progress merge or rebase and restore the pre-operation tree.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_conflict`/`no_operation` (409), `git_invalid` (400),
/// `401` without tenant.
#[utoipa::path(
    post,
    path = "/api/git/abort",
    tag = "git",
    params(TenantHeader),
    request_body = GitOperationRequest,
    responses(
        (status = 200, description = "Operation aborted and tree restored", body = serde_json::Value),
        (status = 400, description = "Invalid request or branch"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Workspace not found"),
        (status = 409, description = "Revision conflict or no operation"),
    )
)]
pub async fn git_abort(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<GitOperationRequest>, JsonRejection>,
) -> Result<Json<Value>, AppError> {
    let req = parse_body(payload)?;
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.workspace_id).await?;
    Ok(Json(
        git_state::abort_operation(&state.pool, tenant.as_str(), &req).await?,
    ))
}

/// Explicitly push a committed workspace branch to an allowlisted private GitHub repository.
///
/// # Errors
///
/// `github_permission_denied` (403 off allowlist), `protected_branch` (403),
/// `workspace_git_dirty`/`non_fast_forward` (409), `workspace_not_found`/`branch_not_found`
/// (404), `github_not_configured` (503), `github_api_error` (retryable), `git_invalid` (400),
/// `401` without tenant.
#[utoipa::path(
    post,
    path = "/api/git/push",
    tag = "git",
    params(TenantHeader),
    request_body = GitPushRequest,
    responses(
        (status = 200, description = "Branch pushed", body = serde_json::Value),
        (status = 400, description = "Invalid request"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 403, description = "Output allowlist or protected-branch refusal"),
        (status = 404, description = "Workspace, branch or repository not found"),
        (status = 409, description = "Dirty working tree, stale base or truncated remote tree"),
        (status = 502, description = "GitHub API or App failure"),
        (status = 503, description = "GitHub App not configured or visibility unknown"),
    )
)]
pub async fn git_push(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<GitPushRequest>, JsonRejection>,
) -> Result<Json<Value>, AppError> {
    let req = parse_body(payload)?;
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.workspace_id).await?;
    let legacy = crate::tenant_github::legacy_defaults_for_state(&state);
    let resolved = crate::tenant_github::resolve(&state.pool, tenant.as_str(), &legacy).await?;
    if let Err(error) = resolved.require_output_repo(&req.repo) {
        let (outcome, code) = crate::tenant_github::classify_error(&error);
        crate::tenant_github::record_audit(
            &state.pool,
            tenant.as_str(),
            "git_push",
            &req.repo,
            outcome,
            code,
        )
        .await;
        return Err(error);
    }
    match remote::push(
        &state.pool,
        resolved.app(),
        &resolved.allowlists.output_repos,
        tenant.as_str(),
        &req,
    )
    .await
    {
        Ok(value) => {
            crate::tenant_github::record_audit(
                &state.pool,
                tenant.as_str(),
                "git_push",
                &req.repo,
                crate::tenant_github::AuditOutcome::Allowed,
                None,
            )
            .await;
            Ok(Json(value))
        }
        Err(error) => {
            let (outcome, code) = crate::tenant_github::classify_error(&error);
            crate::tenant_github::record_audit(
                &state.pool,
                tenant.as_str(),
                "git_push",
                &req.repo,
                outcome,
                code,
            )
            .await;
            Err(error)
        }
    }
}

/// Fetch a GitHub ref tree into a workspace branch from an allowlisted source repository and
/// record the remote base metadata. Never writes to GitHub.
///
/// # Errors
///
/// `source_repo_not_allowed` (400), `workspace_git_not_configured` (503),
/// `workspace_git_not_found`/`workspace_not_found`/`branch_not_found` (404),
/// `revision_conflict` (409), `git_invalid` (400), `401` without tenant.
#[utoipa::path(
    post,
    path = "/api/git/fetch",
    tag = "git",
    params(TenantHeader),
    request_body = GitFetchRequest,
    responses(
        (status = 200, description = "Ref fetched and recorded", body = serde_json::Value),
        (status = 400, description = "Invalid request or source repository not allowed"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Workspace, branch or GitHub ref not found"),
        (status = 409, description = "Revision conflict"),
        (status = 413, description = "Fetched tree over the workspace cap"),
        (status = 502, description = "GitHub API or App failure"),
        (status = 503, description = "GitHub App not configured"),
    )
)]
pub async fn git_fetch(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<GitFetchRequest>, JsonRejection>,
) -> Result<Json<Value>, AppError> {
    let req = parse_body(payload)?;
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.workspace_id).await?;
    let legacy = crate::tenant_github::legacy_defaults_for_state(&state);
    let resolved = crate::tenant_github::resolve(&state.pool, tenant.as_str(), &legacy).await?;
    if let Err(error) = resolved.require_source_repo(&req.repo) {
        let (outcome, code) = crate::tenant_github::classify_error(&error);
        crate::tenant_github::record_audit(
            &state.pool,
            tenant.as_str(),
            "git_fetch",
            &req.repo,
            outcome,
            code,
        )
        .await;
        return Err(error);
    }
    match fetch::fetch(
        &state.pool,
        resolved.app(),
        &resolved.allowlists.source_repos,
        tenant.as_str(),
        &req,
    )
    .await
    {
        Ok(value) => {
            crate::tenant_github::record_audit(
                &state.pool,
                tenant.as_str(),
                "git_fetch",
                &req.repo,
                crate::tenant_github::AuditOutcome::Allowed,
                None,
            )
            .await;
            Ok(Json(value))
        }
        Err(error) => {
            let (outcome, code) = crate::tenant_github::classify_error(&error);
            crate::tenant_github::record_audit(
                &state.pool,
                tenant.as_str(),
                "git_fetch",
                &req.repo,
                outcome,
                code,
            )
            .await;
            Err(error)
        }
    }
}

/// Deterministic PR validation evidence bundle over two workspace revisions/working tree.
///
/// # Errors
///
/// `workspace_not_found`/`revision_not_found` (404), `git_invalid` (400), `401` without tenant.
#[utoipa::path(
    post,
    path = "/api/validation/pr",
    tag = "git",
    params(TenantHeader),
    request_body = PrValidationRequest,
    responses(
        (status = 200, description = "Deterministic PR validation evidence bundle", body = serde_json::Value),
        (status = 400, description = "Invalid request or revision"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Workspace or revision not found"),
    )
)]
pub async fn pr_validation(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<PrValidationRequest>, JsonRejection>,
) -> Result<Json<Value>, AppError> {
    let req = parse_body(payload)?;
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.workspace_id).await?;
    let base_revision = req.base_revision.unwrap_or(0);
    if base_revision < 0 {
        return Err(git_state::git_invalid("base_revision must be >= 0"));
    }
    if let Some(head_revision) = req.head_revision
        && head_revision < 0
    {
        return Err(git_state::git_invalid("head_revision must be >= 0"));
    }
    let meta = workspace_store::get(&state.pool, tenant.as_str(), &req.workspace_id).await?;
    let base = git_state::load_tree(
        &state.pool,
        tenant.as_str(),
        &meta.id,
        git_state::TreeSource::Revision(base_revision),
    )
    .await?;
    let (head, head_revision) = match req.head_revision {
        Some(revision) => (
            git_state::load_tree(
                &state.pool,
                tenant.as_str(),
                &meta.id,
                git_state::TreeSource::Revision(revision),
            )
            .await?,
            revision,
        ),
        None => (
            git_state::load_tree(
                &state.pool,
                tenant.as_str(),
                &meta.id,
                git_state::TreeSource::Working,
            )
            .await?,
            meta.revision,
        ),
    };
    let bundle = pr_validation::build_bundle(&meta.id, base_revision, head_revision, &base, &head);
    Ok(Json(bundle))
}

/// Workspace git, PR validation and related routes.
#[must_use]
pub fn router() -> utoipa_axum::router::OpenApiRouter<AppState> {
    use utoipa_axum::routes;
    utoipa_axum::router::OpenApiRouter::new()
        .routes(routes!(git_status))
        .routes(routes!(git_diff))
        .routes(routes!(git_commit))
        .routes(routes!(git_restore))
        .routes(routes!(git_branch))
        .routes(routes!(git_push))
        .routes(routes!(git_fetch))
        .routes(routes!(git_merge))
        .routes(routes!(git_rebase))
        .routes(routes!(git_continue))
        .routes(routes!(git_abort))
        .routes(routes!(pr_validation))
}
