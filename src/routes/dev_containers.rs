//! Workspace-bound persistent dev-container routes (U10).
//!
//! Every route is a static-path `POST` under `/api/dev-envs/` with the workspace or dev-env id
//! in the JSON body and the tenant from `X-Tenant-Id`. `open`, `status`, `close` and `reopen`
//! manage one persistent Pod per workspace (24 h idle / 7 days maximum); `sync` returns the
//! container's changed files in the bounded gzip+base64 transport and can apply them as a
//! workspace revision; `reap` tears down containers past their idle/max bound.

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::ci_bridge::{self, GateRunResponse, RunGatesRequest};
use crate::dev_container::runtime;
use crate::dev_env::Resources;
use crate::error::AppError;
use crate::routes::sessions::engine::model::TeardownReport;
use crate::source_archive::SkippedEntry;
use crate::tenant::{TenantHeader, TenantId};
use crate::workspace::OpOutcome;

fn parse_body<T>(payload: Result<Json<T>, JsonRejection>) -> Result<T, AppError> {
    match payload {
        Ok(Json(value)) => Ok(value),
        Err(rejection) => Err(AppError::BadRequest(rejection.body_text())),
    }
}

/// Open (or reuse) the workspace's dev container at the current revision.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OpenDevContainerRequest {
    /// Tenant-owned workspace id.
    pub workspace_id: String,
    /// Refuse with `revision_conflict` when the workspace is not at this revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
}

/// Address one dev environment by its id or by its workspace id.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DevContainerRefRequest {
    /// Dev-environment record id (from dev-env resolve or open).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Workspace id (alternative to `id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
}

/// Reconstruct a dev container from the current workspace tree and resolved spec.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReopenDevContainerRequest {
    /// Dev-environment record id (from dev-env resolve or open).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Workspace id (alternative to `id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Refuse with `revision_conflict` when the workspace is not at this revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
}

/// Sync the container checkout's changed files back into the workspace.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SyncDevContainerRequest {
    /// Dev-environment record id (from dev-env resolve or open).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Workspace id (alternative to `id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Workspace revision the caller based the sync on; a moved workspace answers
    /// `revision_conflict` without writing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
    /// Apply the changed files as one workspace revision.
    #[serde(default)]
    pub apply: bool,
}

/// Reap dev containers whose idle/max lifetime elapsed.
#[derive(Debug, Clone, Default, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReapDevContainersRequest {
    /// Maximum containers this call processes (default 50, at most 100).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// One workspace-bound dev container as returned by open/status/reopen.
#[allow(clippy::struct_excessive_bools)] // reason: wire-shaped lifecycle flags, each independently reported by the API.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct DevContainerView {
    /// Dev-environment record id.
    pub id: String,
    /// Workspace the container is bound to.
    pub workspace_id: String,
    /// Lifecycle state: `stopped`, `starting`, `running`, `failed`, `closed` or `reaped`.
    pub state: String,
    /// Whether the idle/max lifetime has elapsed.
    pub expired: bool,
    /// Pod name when a container has been started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_name: Option<String>,
    /// Pod namespace when a container has been started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_namespace: Option<String>,
    /// Pod reference (`namespace/name`) when a container has been started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_ref: Option<String>,
    /// Observed Pod phase (`pending`, `running`, `succeeded`, `failed`, `gone`, `unknown`).
    pub pod_phase: String,
    /// Why the Pod phase could not be read, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_error: Option<String>,
    /// Effective digest-pinned image from the resolved spec.
    pub image: String,
    /// Effective image digest from the resolved spec.
    pub image_digest: String,
    /// Resolved spec provenance (`repository`, `caller` or `detected`).
    pub provenance: String,
    /// Workspace revision the container checkout is bound to.
    pub revision: i64,
    /// Workspace revision the resolved spec was recorded at.
    pub spec_revision: i64,
    /// Workspace revision last synced from this container.
    pub synced_revision: i64,
    /// Resolved resource bounds.
    pub resources: Resources,
    /// Working directory inside the workspace.
    pub workdir: String,
    /// Declared toolchains.
    pub toolchains: Vec<String>,
    /// Record creation timestamp.
    pub created_at: String,
    /// Record last update timestamp.
    pub updated_at: String,
    /// Current container start timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    /// Last activity timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    /// Effective expiry timestamp (the earlier of idle and max deadlines).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Idle deadline timestamp (last use + 24 h).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_expires_at: Option<String>,
    /// Maximum-lifetime deadline timestamp (start + 7 days).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_expires_at: Option<String>,
    /// Remaining seconds until the idle deadline (0 when not running).
    pub remaining_idle_seconds: i64,
    /// Remaining seconds until the maximum-lifetime deadline (0 when not running).
    pub remaining_max_seconds: i64,
    /// Last recorded teardown report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub teardown: Option<TeardownReport>,
    /// Whether the last teardown was verified absent.
    pub teardown_verified: bool,
    /// Why the container was closed or reaped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<String>,
    /// Last container error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// True when this call reconstructed the container from the workspace tree.
    pub reconstructed: bool,
    /// True when a previous container's in-memory state was lost by this reconstruction.
    pub in_memory_state_lost: bool,
    /// True when this call reused an already running container.
    pub reused: bool,
}

/// Result of closing a dev container.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct CloseDevContainerResponse {
    /// Dev-environment record id.
    pub id: String,
    /// Workspace the container was bound to.
    pub workspace_id: String,
    /// Resulting state (`closed`).
    pub state: String,
    /// True when the container is closed and its Pod verified absent.
    pub closed: bool,
    /// True when a delete request was accepted.
    pub deleted: bool,
    /// True when a follow-up read proved the Pod absent.
    pub verified_absent: bool,
    /// Pod name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_name: Option<String>,
    /// Pod namespace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_namespace: Option<String>,
    /// Teardown report.
    pub teardown: TeardownReport,
}

/// One changed file in the bounded gzip+base64 sync transport.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct SyncChangedFile {
    /// Workspace-relative path.
    pub path: String,
    /// `added` or `modified`.
    pub status: String,
    /// Always `gzip+base64`.
    pub encoding: String,
    /// gzip-compressed bytes, base64-encoded without line breaks.
    pub data: String,
    /// sha256 of the uncompressed bytes.
    pub sha256: String,
    /// Size of the uncompressed bytes.
    pub size: u64,
    /// Whether the file is executable.
    pub executable: bool,
    /// Whether the entry is a symlink.
    pub symlink: bool,
}

/// Result of syncing changed files from the container checkout.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct SyncDevContainerResponse {
    /// Dev-environment record id.
    pub id: String,
    /// Workspace id.
    pub workspace_id: String,
    /// Expected revision checked for this sync, when supplied or implied by apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
    /// Workspace revision after the sync (unchanged when not applied).
    pub revision: i64,
    /// True when the sync was applied.
    pub applied: bool,
    /// True when the workspace revision advanced.
    pub advanced: bool,
    /// Container checkout base revision the diff was taken against.
    pub base_revision: i64,
    /// Added paths returned in the transport.
    pub added: Vec<String>,
    /// Modified paths returned in the transport.
    pub modified: Vec<String>,
    /// Deleted paths (applied when `apply` is set).
    pub deleted: Vec<String>,
    /// Changed file payloads in the gzip+base64 transport.
    pub files: Vec<SyncChangedFile>,
    /// Unsupported or cap-skipped entries (read-only roots are excluded entirely).
    pub skipped: Vec<SkippedEntry>,
    /// True when the archive or result hit a workspace cap.
    pub truncated: bool,
    /// Per-operation outcomes when applied.
    pub results: Vec<OpOutcome>,
}

/// One container processed by the reaper.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct ReapDevContainerItem {
    /// Dev-environment record id.
    pub id: String,
    /// Workspace id.
    pub workspace_id: String,
    /// State before reaping.
    pub previous_state: String,
    /// State after reaping.
    pub state: String,
    /// True when a delete request was accepted.
    pub deleted: bool,
    /// True when the Pod absence was verified.
    pub verified_absent: bool,
    /// Error when teardown failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Reap summary.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct ReapDevContainersResponse {
    /// Containers processed.
    pub reaped: u32,
    /// Containers whose Pod absence was verified.
    pub verified_absent: u32,
    /// Containers whose teardown failed and will be retried.
    pub failed: u32,
    /// Per-container results.
    pub containers: Vec<ReapDevContainerItem>,
}

/// Open or reuse the workspace's dev container at the current workspace revision.
///
/// # Errors
///
/// `dev_env_invalid`/`dev_env_not_defined` (400), `workspace_not_found` (404),
/// `revision_conflict` (409), `dev_env_resource_ceiling` (422), `dev_container_runtime_unavailable`
/// (503) or a retryable `dev_container_unavailable` when the Pod cannot start.
#[utoipa::path(
    post,
    path = "/api/dev-envs/open",
    tag = "dev-envs",
    params(TenantHeader),
    request_body = OpenDevContainerRequest,
    responses(
        (status = 200, description = "Dev container running or reused", body = DevContainerView),
        (status = 400, description = "Invalid dev environment or workspace"),
        (status = 404, description = "Workspace not found"),
        (status = 409, description = "Workspace revision conflict"),
        (status = 422, description = "Resources exceed the deployment ceiling"),
        (status = 503, description = "Dev container runtime unavailable or Pod did not start")
    )
)]
pub async fn open_dev_container(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<OpenDevContainerRequest>, JsonRejection>,
) -> Result<Json<DevContainerView>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(runtime::open(&state, tenant.as_str(), &req).await?))
}

/// Read dev-container state, Pod phase, image digest and remaining idle/max time.
///
/// # Errors
///
/// `dev_env_not_found` (404), `dev_env_target_required` (400) or database failures.
#[utoipa::path(
    post,
    path = "/api/dev-envs/status",
    tag = "dev-envs",
    params(TenantHeader),
    request_body = DevContainerRefRequest,
    responses(
        (status = 200, description = "Dev container status", body = DevContainerView),
        (status = 400, description = "Missing or malformed id/workspace_id"),
        (status = 404, description = "Dev environment not found")
    )
)]
pub async fn dev_container_status(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<DevContainerRefRequest>, JsonRejection>,
) -> Result<Json<DevContainerView>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(runtime::status(&state, tenant.as_str(), &req).await?))
}

/// Close the dev container: delete its Pod and verify absence.
///
/// # Errors
///
/// `dev_env_not_found` (404), `dev_container_runtime_unavailable` (503) or
/// `dev_container_teardown_failed` (502) when absence could not be verified.
#[utoipa::path(
    post,
    path = "/api/dev-envs/close",
    tag = "dev-envs",
    params(TenantHeader),
    request_body = DevContainerRefRequest,
    responses(
        (status = 200, description = "Container closed and Pod absence verified", body = CloseDevContainerResponse),
        (status = 400, description = "Missing or malformed id/workspace_id"),
        (status = 404, description = "Dev environment not found"),
        (status = 502, description = "Pod deletion could not be verified")
    )
)]
pub async fn close_dev_container(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<DevContainerRefRequest>, JsonRejection>,
) -> Result<Json<CloseDevContainerResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(runtime::close(&state, tenant.as_str(), &req).await?))
}

/// Reconstruct the dev container from the current workspace tree and resolved spec.
///
/// # Errors
///
/// `dev_env_not_found`/`workspace_not_found` (404), `revision_conflict` (409),
/// `dev_env_resource_ceiling` (422), `dev_container_runtime_unavailable` (503) or a retryable
/// `dev_container_unavailable` when the Pod cannot start.
#[utoipa::path(
    post,
    path = "/api/dev-envs/reopen",
    tag = "dev-envs",
    params(TenantHeader),
    request_body = ReopenDevContainerRequest,
    responses(
        (status = 200, description = "Dev container reconstructed; in-memory state was lost", body = DevContainerView),
        (status = 400, description = "Invalid request or dev environment"),
        (status = 404, description = "Dev environment or workspace not found"),
        (status = 409, description = "Workspace revision conflict"),
        (status = 422, description = "Resources exceed the deployment ceiling"),
        (status = 502, description = "Existing Pod deletion could not be verified"),
        (status = 503, description = "Dev container runtime unavailable or Pod did not start")
    )
)]
pub async fn reopen_dev_container(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ReopenDevContainerRequest>, JsonRejection>,
) -> Result<Json<DevContainerView>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(runtime::reopen(&state, tenant.as_str(), &req).await?))
}

/// Return the container checkout's changed files and optionally apply them as a workspace
/// revision.
///
/// # Errors
///
/// `dev_env_not_found` (404), `revision_conflict` (409), `dev_container_not_running` (409),
/// `dev_container_expired` (410), `workspace_too_large` (413) or `dev_container_sync_failed`
/// (502).
#[utoipa::path(
    post,
    path = "/api/dev-envs/sync",
    tag = "dev-envs",
    params(TenantHeader),
    request_body = SyncDevContainerRequest,
    responses(
        (status = 200, description = "Changed files and sync result", body = SyncDevContainerResponse),
        (status = 400, description = "Missing or malformed id/workspace_id"),
        (status = 404, description = "Dev environment not found"),
        (status = 409, description = "Revision conflict or container not running"),
        (status = 410, description = "Container expired"),
        (status = 413, description = "Sync result exceeds the workspace caps"),
        (status = 502, description = "Container checkout could not be read")
    )
)]
pub async fn sync_dev_container(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SyncDevContainerRequest>, JsonRejection>,
) -> Result<Json<SyncDevContainerResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(runtime::sync(&state, tenant.as_str(), &req).await?))
}

/// Reap dev containers past their idle or maximum lifetime for the caller's tenant.
///
/// # Errors
///
/// `dev_container_reap_limit_invalid` (400) or `dev_container_runtime_unavailable` (503) when
/// due Pods exist and the Kubernetes runtime is not configured.
#[utoipa::path(
    post,
    path = "/api/dev-envs/reap",
    tag = "dev-envs",
    params(TenantHeader),
    request_body = ReapDevContainersRequest,
    responses(
        (status = 200, description = "Reap results", body = ReapDevContainersResponse),
        (status = 400, description = "Invalid limit"),
        (status = 503, description = "Dev container runtime not configured")
    )
)]
pub async fn reap_dev_containers(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ReapDevContainersRequest>, JsonRejection>,
) -> Result<Json<ReapDevContainersResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(runtime::reap(&state, tenant.as_str(), &req).await?))
}

/// Run one or all repository-declared `gates.fast[]` recipes inside the dev container as an
/// advisory `coding.gate_run/1` document (never the CI verdict).
///
/// # Errors
///
/// `dev_env_target_required`/`dev_env_target_invalid`/`dev_env_gate_not_defined` (400),
/// `dev_env_not_found` (404), container lifecycle refusals (409/422/503) and database failures.
#[utoipa::path(
    post,
    path = "/api/dev-envs/gates",
    tag = "dev-envs",
    params(TenantHeader),
    request_body = RunGatesRequest,
    responses(
        (status = 200, description = "Advisory fast-gate results (coding.gate_run/1)", body = GateRunResponse),
        (status = 400, description = "Invalid target or no such declared fast gate"),
        (status = 404, description = "Dev environment not found"),
        (status = 409, description = "Workspace revision conflict or container not running"),
        (status = 422, description = "Resources exceed the deployment ceiling"),
        (status = 503, description = "Dev container runtime unavailable or Pod did not start")
    )
)]
pub async fn run_dev_gates(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<RunGatesRequest>, JsonRejection>,
) -> Result<Json<GateRunResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        ci_bridge::run_gates(&state, tenant.as_str(), &req).await?,
    ))
}

/// Dev-container routes.
#[must_use]
pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(open_dev_container))
        .routes(routes!(dev_container_status))
        .routes(routes!(close_dev_container))
        .routes(routes!(reopen_dev_container))
        .routes(routes!(sync_dev_container))
        .routes(routes!(reap_dev_containers))
        .routes(routes!(run_dev_gates))
}
