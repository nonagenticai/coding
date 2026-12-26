//! Workspace-bound persistent dev-container routes (U10).
//!
//! Every route is a static-path `POST` under `/api/dev-envs/` with the workspace or dev-env id
//! in the JSON body and the tenant from `X-Tenant-Id`. `open`, `status`, `close` and `reopen`
//! manage one persistent Pod per workspace (24 h idle / 7 days maximum); `sync` returns the
//! container's changed files in the bounded gzip+base64 transport and can apply them as a
//! workspace revision; `reap` tears down containers past their idle/max bound.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::ci_bridge::{self, GateRunResponse, RunGatesRequest};
use crate::dev_container::{exec, runtime, services};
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
    /// Explicitly retry a failed Containerfile image build for this content, bypassing the
    /// automatic retry cap and cooldown for one fresh attempt.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retry: bool,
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
    /// Explicitly retry a failed Containerfile image build for this content, bypassing the
    /// automatic retry cap and cooldown for one fresh attempt.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retry: bool,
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

/// One recorded `setup` command outcome from the container's first successful start.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
pub struct DevSetupResult {
    /// Position in the resolved spec's `setup` list (zero-based).
    pub index: usize,
    /// Program and arguments the setup command ran.
    pub argv: Vec<String>,
    /// Absolute working directory inside the container.
    pub cwd: String,
    /// `passed` or `failed`.
    pub status: String,
    /// Exit code when the command exited normally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Termination signal when the command was signalled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
    /// True when the per-command or total setup timeout killed the command.
    pub timed_out: bool,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Bounded stdout tail (at most 8 KiB).
    pub stdout: String,
    /// Bounded stderr tail (at most 4 KiB).
    pub stderr: String,
    /// Whether stdout hit the bound.
    pub stdout_truncated: bool,
    /// Whether stderr hit the bound.
    pub stderr_truncated: bool,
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
    /// Effective digest-pinned image from the resolved spec; absent while a Containerfile build
    /// is pending/building or failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Effective image digest from the resolved spec; absent while a build is pending/building.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<String>,
    /// Containerfile build state (`pending`, `building`, `completed`, `failed`), when the spec
    /// builds an image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_state: Option<String>,
    /// Typed build failure reason, when the build failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_error: Option<String>,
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
    /// Setup execution state: `pending`, `completed` or `failed`.
    pub setup_state: String,
    /// Per-command setup outcomes recorded at the last container start.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub setup_results: Vec<DevSetupResult>,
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
/// A running container with a live Pod is reused and answers `running`. Otherwise the open is
/// asynchronous: the response carries `state: "starting"` at once and the Pod is created, waited
/// for (up to 480 s — a cold runner-image pull takes minutes) and materialised in the
/// background; poll `POST /api/dev-envs/status` until `state` reads `running` or `failed`.
///
/// # Errors
///
/// `dev_env_invalid`/`dev_env_not_defined` (400), `workspace_not_found` (404),
/// `revision_conflict`/`dev_env_spec_changed` (409), `dev_env_resource_ceiling` (422),
/// `dev_container_runtime_unavailable` (503) or `dev_container_teardown_failed` (502) when a
/// previous Pod could not be verified absent.
#[utoipa::path(
    post,
    path = "/api/dev-envs/open",
    tag = "dev-envs",
    params(TenantHeader),
    request_body = OpenDevContainerRequest,
    responses(
        (status = 200, description = "Dev container reused (running) or starting (poll status)", body = DevContainerView),
        (status = 400, description = "Invalid dev environment or workspace"),
        (status = 404, description = "Workspace not found"),
        (status = 409, description = "Workspace revision conflict or dev-env spec changed under a live container"),
        (status = 422, description = "Resources exceed the deployment ceiling"),
        (status = 502, description = "Existing Pod deletion could not be verified"),
        (status = 503, description = "Dev container runtime unavailable")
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
/// Asynchronous like `open`: the response carries `state: "starting"` and the previous Pod is
/// torn down, the new Pod started and the checkout materialised in the background; poll
/// `POST /api/dev-envs/status` until `state` reads `running` or `failed`.
///
/// # Errors
///
/// `dev_env_not_found`/`workspace_not_found` (404), `revision_conflict` (409),
/// `dev_env_spec_changed` (409) while the row is `starting`, `dev_env_resource_ceiling` (422),
/// `dev_container_runtime_unavailable` (503) or `dev_container_teardown_failed` (502) when the
/// previous Pod could not be verified absent.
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
        (status = 409, description = "Workspace revision conflict or spec changed while starting"),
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

// ─────────────────────────────────────────────────────────────────────────────
// U11 — dev-container commands, services and logs
// ─────────────────────────────────────────────────────────────────────────────

/// Built-in throwaway services requested for one command.
#[derive(Debug, Clone, Default, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecServicesRequest {
    /// Start (or reuse) the throwaway PostgreSQL 19 service and export its DSN to the child.
    #[serde(default)]
    pub postgres: bool,
    /// Start (or reuse) the throwaway Redis service and export its DSN to the child.
    #[serde(default)]
    pub redis: bool,
}

/// Execute a shell command or direct argv inside the workspace's dev container.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecDevContainerRequest {
    /// Dev-environment record id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Workspace id (alternative to `id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Shell command string run as `/bin/bash -lc <command>` (mutually exclusive with `argv`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Direct argv run without a shell (mutually exclusive with `command`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argv: Option<Vec<String>>,
    /// Relative work directory inside the workspace; omitted means the spec workdir.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Bounded non-secret environment additions (at most 32; secret-shaped names refused).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<BTreeMap<String, String>>,
    /// Timeout in seconds (default 120, at most 86400).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u32>,
    /// Caller-chosen cancellation token (`[A-Za-z0-9._-]{1,64}`); generated when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_id: Option<String>,
    /// Built-in services started for this command and exported to its child only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<ExecServicesRequest>,
}

/// Result of one dev-container command (`coding.dev_exec/1`).
#[allow(clippy::struct_excessive_bools)] // reason: independent wire flags (success, truncation, timeout, cancellation).
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct DevExecResponse {
    /// Contract id: `coding.dev_exec/1`.
    pub contract: String,
    /// Execution id used for cancellation and the run directory.
    pub exec_id: String,
    /// Dev-environment record id.
    pub id: String,
    /// Workspace the container is bound to.
    pub workspace_id: String,
    /// `shell` or `argv`.
    pub mode: String,
    /// Shell command string in `shell` mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Exact argv executed in the container.
    pub argv: Vec<String>,
    /// Effective workspace-relative working directory (`.` is the root).
    pub cwd: String,
    /// Effective timeout in seconds.
    pub timeout_seconds: u32,
    /// Exit code when the process exited normally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Termination signal label when the process was signalled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
    /// True only for exit code 0 without timeout or cancellation.
    pub success: bool,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Bounded stdout tail (at most 32 KiB).
    pub stdout: String,
    /// Bounded stderr tail (at most 16 KiB).
    pub stderr: String,
    /// True when stdout was clipped.
    pub stdout_truncated: bool,
    /// True when stderr was clipped.
    pub stderr_truncated: bool,
    /// True when the command hit its timeout and its process group was killed.
    pub timed_out: bool,
    /// True when the caller cancelled the running exec.
    pub cancelled: bool,
    /// Environment additions injected into the child only (names, never values).
    pub env_keys: Vec<String>,
    /// Built-in services started for this command.
    pub services: Vec<String>,
}

/// Cancel a running foreground exec by its execution id.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CancelDevExecRequest {
    /// Dev-environment record id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Workspace id (alternative to `id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Execution id supplied (or generated) on the running exec request.
    pub exec_id: String,
}

/// Result of cancelling one foreground exec.
#[allow(clippy::struct_excessive_bools)] // reason: independent wire flags (stopped/forced/gone/cancelled).
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct CancelDevExecResponse {
    /// Dev-environment record id.
    pub id: String,
    /// Workspace id.
    pub workspace_id: String,
    /// Execution id that was cancelled.
    pub exec_id: String,
    /// True when a running process group was signalled by this call.
    pub cancelled: bool,
    /// True when the process group needed SIGKILL.
    pub forced: bool,
    /// True when the command had already finished.
    pub already_gone: bool,
    /// True when the process group is gone after the call.
    pub process_group_gone: bool,
    /// Why no process group was cancelled (`already_finished`, `not_started`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Start a shell command or direct argv in the background inside the dev container.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct StartDevCommandRequest {
    /// Dev-environment record id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Workspace id (alternative to `id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Shell command string run as `/bin/bash -lc <command>` (mutually exclusive with `argv`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Direct argv run without a shell (mutually exclusive with `command`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argv: Option<Vec<String>>,
    /// Relative work directory inside the workspace; omitted means the spec workdir.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Bounded non-secret environment additions (at most 32; secret-shaped names refused).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<BTreeMap<String, String>>,
    /// Built-in services started for this command and exported to its child only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<ExecServicesRequest>,
}

/// One background command started in a dev container.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct DevBackgroundCommand {
    /// Stable per-container command id (`cmd-1`, ...).
    pub id: String,
    /// `shell` or `argv`.
    pub mode: String,
    /// Shell command string in `shell` mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Exact argv executed in the container.
    pub argv: Vec<String>,
    /// Effective workspace-relative working directory (`.` is the root).
    pub cwd: String,
    /// Environment additions injected into the child only (names, never values).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_keys: Vec<String>,
    /// `running`, `exited`, `stopped` or `failed`.
    pub state: String,
    /// Process group leader pid inside the container when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<i64>,
    /// RFC 3339 UTC start time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    /// RFC 3339 UTC end time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<String>,
    /// Exit code when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Termination signal label when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
    /// True when the command hit a timeout ceiling.
    pub timed_out: bool,
    /// True when the process group was stopped by a stop or cancel.
    pub cancelled: bool,
    /// Why the command failed, when it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

/// Result of starting one background command.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct StartDevCommandResponse {
    /// Dev-environment record id.
    pub id: String,
    /// Workspace id.
    pub workspace_id: String,
    /// The started command record.
    pub command: DevBackgroundCommand,
}

/// List background commands started in the dev container.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct DevCommandListResponse {
    /// Dev-environment record id.
    pub id: String,
    /// Workspace id.
    pub workspace_id: String,
    /// Background command records.
    pub commands: Vec<DevBackgroundCommand>,
}

/// Read the bounded log tail of one background command.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DevCommandLogRequest {
    /// Dev-environment record id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Workspace id (alternative to `id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Background command id.
    pub command_id: String,
    /// Tail size in bytes (default 32768, at most 65536).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tail_bytes: Option<u32>,
}

/// Bounded log tail of one background command.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct DevCommandLogResponse {
    /// Dev-environment record id.
    pub id: String,
    /// Workspace id.
    pub workspace_id: String,
    /// Background command id.
    pub command_id: String,
    /// Logical state after refreshing the run (`running`, `exited`, `stopped`, `failed`).
    pub state: String,
    /// Bounded log tail.
    pub log: String,
    /// True when the log exceeded the requested tail size.
    pub truncated: bool,
    /// Total log size in bytes when known.
    pub size_bytes: u64,
}

/// Stop a background command's process group.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DevCommandStopRequest {
    /// Dev-environment record id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Workspace id (alternative to `id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Background command id.
    pub command_id: String,
}

/// Result of stopping one background command.
#[allow(clippy::struct_excessive_bools)] // reason: independent wire flags (stopped/forced/gone/cancelled).
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct DevCommandStopResponse {
    /// Dev-environment record id.
    pub id: String,
    /// Workspace id.
    pub workspace_id: String,
    /// Background command id.
    pub command_id: String,
    /// True when the process group is gone.
    pub stopped: bool,
    /// True when the process group needed SIGKILL.
    pub forced: bool,
    /// True when the process had already finished.
    pub already_gone: bool,
    /// True when the process group is gone after the call.
    pub process_group_gone: bool,
    /// Updated command record.
    pub command: DevBackgroundCommand,
}

/// Start the resolved spec's loopback services in the dev container.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct StartDevServicesRequest {
    /// Dev-environment record id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Workspace id (alternative to `id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Service names to start; omitted starts every custom service declared in the spec.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub names: Option<Vec<String>>,
    /// Readiness timeout in seconds (default 30, at most 120).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_timeout_seconds: Option<u32>,
    /// Optional lifetime ceiling override in seconds (default from the spec, at most 14400).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_lifetime_seconds: Option<u32>,
}

/// One service record managed inside a dev container.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct DevService {
    /// Service name (`postgres`/`redis` for built-ins, the spec label for custom services).
    pub name: String,
    /// `custom`, `postgres` or `redis`.
    pub kind: String,
    /// Exact argv the service was started with (empty for built-ins).
    pub argv: Vec<String>,
    /// Loopback port the service listens on, when declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Readiness probe path, when declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_path: Option<String>,
    /// Effective workspace-relative working directory (`.` is the root).
    pub cwd: String,
    /// Environment entry names forwarded to the service (values are never stored).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_keys: Vec<String>,
    /// `starting`, `running`, `exited`, `stopped` or `failed`.
    pub state: String,
    /// Process group leader pid inside the container when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<i64>,
    /// RFC 3339 UTC start time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    /// RFC 3339 UTC end time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<String>,
    /// Exit code when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Termination signal label when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
    /// True when the service hit its lifetime ceiling.
    pub timed_out: bool,
    /// True when the service's process group was stopped.
    pub cancelled: bool,
    /// Recorded lifetime ceiling in seconds.
    pub max_lifetime_seconds: u32,
    /// RFC 3339 UTC lifetime deadline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Lifetime deadline as Unix seconds (enforcement clock).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_epoch: Option<i64>,
    /// Why the service failed or was refused, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
    /// Loopback URL when the service declares a port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// Result of starting one or more spec services.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct StartDevServicesResponse {
    /// Dev-environment record id.
    pub id: String,
    /// Workspace id.
    pub workspace_id: String,
    /// `ready`, `partial` or `failed`.
    pub result: String,
    /// True when every requested service is running and ready.
    pub ready: bool,
    /// Per-service records in request/declaration order.
    pub services: Vec<DevService>,
    /// First failure reason when any service was not ready.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// List services managed in the dev container.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct DevServiceListResponse {
    /// Dev-environment record id.
    pub id: String,
    /// Workspace id.
    pub workspace_id: String,
    /// Service records.
    pub services: Vec<DevService>,
}

/// Read the bounded log tail of one service.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DevServiceLogRequest {
    /// Dev-environment record id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Workspace id (alternative to `id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Service name.
    pub name: String,
    /// Tail size in bytes (default 32768, at most 65536).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tail_bytes: Option<u32>,
}

/// Bounded log tail of one service.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct DevServiceLogResponse {
    /// Dev-environment record id.
    pub id: String,
    /// Workspace id.
    pub workspace_id: String,
    /// Service name.
    pub name: String,
    /// Logical state after refreshing the run.
    pub state: String,
    /// Bounded log tail.
    pub log: String,
    /// True when the log exceeded the requested tail size.
    pub truncated: bool,
    /// Total log size in bytes when known.
    pub size_bytes: u64,
}

/// Stop one service's process group.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DevServiceStopRequest {
    /// Dev-environment record id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Workspace id (alternative to `id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Service name.
    pub name: String,
}

/// Result of stopping one service.
#[allow(clippy::struct_excessive_bools)] // reason: independent wire flags (stopped/forced/gone/cancelled).
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct DevServiceStopResponse {
    /// Dev-environment record id.
    pub id: String,
    /// Workspace id.
    pub workspace_id: String,
    /// Service name.
    pub name: String,
    /// Updated service record.
    pub service: DevService,
    /// True when the process group is gone.
    pub stopped: bool,
    /// True when the process group needed SIGKILL.
    pub forced: bool,
    /// True when the process had already finished.
    pub already_gone: bool,
    /// True when the process group is gone after the call.
    pub process_group_gone: bool,
}

/// Probe one loopback service/port inside the dev container.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProbeDevServiceRequest {
    /// Dev-environment record id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Workspace id (alternative to `id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Registered service whose port should be probed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Explicit loopback port when no service name is given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// HTTP path to request (default `/`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Probe timeout in seconds (default 10, at most 60).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u32>,
}

/// Result of one loopback HTTP probe inside the dev container.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct ProbeDevServiceResponse {
    /// Dev-environment record id.
    pub id: String,
    /// Workspace id.
    pub workspace_id: String,
    /// Probed service name, when addressed by name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Probed loopback port.
    pub port: u16,
    /// Probed HTTP path.
    pub path: String,
    /// True when the loopback HTTP connection received a response.
    pub reachable: bool,
    /// HTTP status code when reachable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Bounded response body (at most 8 KiB).
    pub body: String,
    /// True when the body exceeded the cap.
    pub body_truncated: bool,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Why the probe failed, when it did not reach a response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Execute a shell command or direct argv inside the dev container.
///
/// # Errors
///
/// Typed `400` validation refusals naming the field, `dev_env_not_found` (`404`),
/// `dev_container_not_running` (`409`), `dev_container_expired` (`410`), built-in service start
/// failures (`502`) and database/runtime failures.
#[utoipa::path(
    post,
    path = "/api/dev-envs/exec",
    tag = "dev-envs",
    params(TenantHeader),
    request_body = ExecDevContainerRequest,
    responses(
        (status = 200, description = "Command result (coding.dev_exec/1)", body = DevExecResponse),
        (status = 400, description = "Invalid command, cwd, env, timeout or target"),
        (status = 404, description = "Dev environment not found"),
        (status = 409, description = "Container not running"),
        (status = 410, description = "Container expired"),
        (status = 502, description = "Command or built-in service execution failed")
    )
)]
pub async fn exec_dev_container(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ExecDevContainerRequest>, JsonRejection>,
) -> Result<Json<DevExecResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(exec::exec(&state, tenant.as_str(), &req).await?))
}

/// Cancel a running foreground exec by execution id; kills its process group, not the container.
///
/// # Errors
///
/// `dev_env_target_required`/`dev_exec_id_invalid` (`400`), `dev_env_not_found` (`404`),
/// `dev_container_not_running` (`409`), `dev_container_expired` (`410`) and exec failures (`502`).
#[utoipa::path(
    post,
    path = "/api/dev-envs/exec/cancel",
    tag = "dev-envs",
    params(TenantHeader),
    request_body = CancelDevExecRequest,
    responses(
        (status = 200, description = "Cancellation outcome", body = CancelDevExecResponse),
        (status = 400, description = "Invalid target or exec id"),
        (status = 404, description = "Dev environment not found"),
        (status = 409, description = "Container not running"),
        (status = 410, description = "Container expired"),
        (status = 502, description = "Cancellation script failed")
    )
)]
pub async fn cancel_dev_exec(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<CancelDevExecRequest>, JsonRejection>,
) -> Result<Json<CancelDevExecResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        exec::cancel_exec(&state, tenant.as_str(), &req).await?,
    ))
}

/// Start a shell command or direct argv in the background inside the dev container.
///
/// # Errors
///
/// Typed `400` validation refusals, `dev_env_not_found` (`404`), `dev_container_not_running`
/// (`409`), `dev_container_expired` (`410`), `dev_command_limit` (`409`) and start failures
/// (`502`).
#[utoipa::path(
    post,
    path = "/api/dev-envs/commands",
    tag = "dev-envs",
    params(TenantHeader),
    request_body = StartDevCommandRequest,
    responses(
        (status = 200, description = "Background command started", body = StartDevCommandResponse),
        (status = 400, description = "Invalid command, cwd, env or target"),
        (status = 404, description = "Dev environment not found"),
        (status = 409, description = "Container not running or command limit reached"),
        (status = 410, description = "Container expired"),
        (status = 502, description = "Command could not be started")
    )
)]
pub async fn start_dev_command(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<StartDevCommandRequest>, JsonRejection>,
) -> Result<Json<StartDevCommandResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        exec::start_command(&state, tenant.as_str(), &req).await?,
    ))
}

/// List background commands started in the dev container.
///
/// # Errors
///
/// `dev_env_target_required`/`dev_env_target_invalid` (`400`), `dev_env_not_found` (`404`) and
/// database/runtime failures.
#[utoipa::path(
    post,
    path = "/api/dev-envs/commands/list",
    tag = "dev-envs",
    params(TenantHeader),
    request_body = DevContainerRefRequest,
    responses(
        (status = 200, description = "Background commands", body = DevCommandListResponse),
        (status = 400, description = "Missing or malformed id/workspace_id"),
        (status = 404, description = "Dev environment not found")
    )
)]
pub async fn list_dev_commands(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<DevContainerRefRequest>, JsonRejection>,
) -> Result<Json<DevCommandListResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        exec::list_commands(&state, tenant.as_str(), &req).await?,
    ))
}

/// Read the bounded log tail of one background command.
///
/// # Errors
///
/// Validation refusals (`400`), `dev_env_not_found`/`dev_command_not_found` (`404`),
/// `dev_container_not_running` (`409`) and runtime failures (`502`).
#[utoipa::path(
    post,
    path = "/api/dev-envs/commands/log",
    tag = "dev-envs",
    params(TenantHeader),
    request_body = DevCommandLogRequest,
    responses(
        (status = 200, description = "Bounded command log tail", body = DevCommandLogResponse),
        (status = 400, description = "Invalid target, command id or tail size"),
        (status = 404, description = "Dev environment or command not found"),
        (status = 409, description = "Container not running"),
        (status = 502, description = "Log read failed")
    )
)]
pub async fn dev_command_log(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<DevCommandLogRequest>, JsonRejection>,
) -> Result<Json<DevCommandLogResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        exec::command_log(&state, tenant.as_str(), &req).await?,
    ))
}

/// Stop a background command's process group.
///
/// # Errors
///
/// Validation refusals (`400`), `dev_env_not_found`/`dev_command_not_found` (`404`),
/// `dev_container_not_running` (`409`) and stop failures (`502`).
#[utoipa::path(
    post,
    path = "/api/dev-envs/commands/stop",
    tag = "dev-envs",
    params(TenantHeader),
    request_body = DevCommandStopRequest,
    responses(
        (status = 200, description = "Background command stopped", body = DevCommandStopResponse),
        (status = 400, description = "Invalid target or command id"),
        (status = 404, description = "Dev environment or command not found"),
        (status = 409, description = "Container not running"),
        (status = 502, description = "Stop script failed")
    )
)]
pub async fn stop_dev_command(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<DevCommandStopRequest>, JsonRejection>,
) -> Result<Json<DevCommandStopResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        exec::stop_command(&state, tenant.as_str(), &req).await?,
    ))
}

/// Start the resolved spec's loopback services in the dev container.
///
/// # Errors
///
/// Validation refusals (`400`), `dev_env_not_found`/`dev_service_not_found` (`404`),
/// `dev_container_not_running`/`dev_service_port_in_use` (`409`), `dev_container_expired` (`410`),
/// service refusals reported per service (`not_loopback`, `ready_timeout`, `process_exited`) and
/// runtime failures (`502`).
#[utoipa::path(
    post,
    path = "/api/dev-envs/services",
    tag = "dev-envs",
    params(TenantHeader),
    request_body = StartDevServicesRequest,
    responses(
        (status = 200, description = "Service start results", body = StartDevServicesResponse),
        (status = 400, description = "Invalid target, names or timeout"),
        (status = 404, description = "Dev environment or service not found"),
        (status = 409, description = "Container not running or service port in use"),
        (status = 410, description = "Container expired"),
        (status = 502, description = "Service launch failed")
    )
)]
pub async fn start_dev_services(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<StartDevServicesRequest>, JsonRejection>,
) -> Result<Json<StartDevServicesResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        services::start_services(&state, tenant.as_str(), &req).await?,
    ))
}

/// List services managed in the dev container.
///
/// # Errors
///
/// `dev_env_target_required`/`dev_env_target_invalid` (`400`), `dev_env_not_found` (`404`) and
/// database/runtime failures.
#[utoipa::path(
    post,
    path = "/api/dev-envs/services/list",
    tag = "dev-envs",
    params(TenantHeader),
    request_body = DevContainerRefRequest,
    responses(
        (status = 200, description = "Service records", body = DevServiceListResponse),
        (status = 400, description = "Missing or malformed id/workspace_id"),
        (status = 404, description = "Dev environment not found")
    )
)]
pub async fn list_dev_services(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<DevContainerRefRequest>, JsonRejection>,
) -> Result<Json<DevServiceListResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        services::list_services(&state, tenant.as_str(), &req).await?,
    ))
}

/// Read the bounded log tail of one service.
///
/// # Errors
///
/// Validation refusals (`400`), `dev_env_not_found`/`dev_service_not_found` (`404`),
/// `dev_container_not_running` (`409`) and runtime failures (`502`).
#[utoipa::path(
    post,
    path = "/api/dev-envs/services/log",
    tag = "dev-envs",
    params(TenantHeader),
    request_body = DevServiceLogRequest,
    responses(
        (status = 200, description = "Bounded service log tail", body = DevServiceLogResponse),
        (status = 400, description = "Invalid target, name or tail size"),
        (status = 404, description = "Dev environment or service not found"),
        (status = 409, description = "Container not running"),
        (status = 502, description = "Log read failed")
    )
)]
pub async fn dev_service_log(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<DevServiceLogRequest>, JsonRejection>,
) -> Result<Json<DevServiceLogResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        services::service_log(&state, tenant.as_str(), &req).await?,
    ))
}

/// Stop one service's process group.
///
/// # Errors
///
/// Validation refusals (`400`), `dev_env_not_found`/`dev_service_not_found` (`404`),
/// `dev_container_not_running` (`409`) and stop failures (`502`).
#[utoipa::path(
    post,
    path = "/api/dev-envs/services/stop",
    tag = "dev-envs",
    params(TenantHeader),
    request_body = DevServiceStopRequest,
    responses(
        (status = 200, description = "Service stopped", body = DevServiceStopResponse),
        (status = 400, description = "Invalid target or service name"),
        (status = 404, description = "Dev environment or service not found"),
        (status = 409, description = "Container not running"),
        (status = 502, description = "Stop script failed")
    )
)]
pub async fn stop_dev_service(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<DevServiceStopRequest>, JsonRejection>,
) -> Result<Json<DevServiceStopResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        services::stop_service(&state, tenant.as_str(), &req).await?,
    ))
}

/// Probe one loopback service/port inside the dev container.
///
/// # Errors
///
/// Validation refusals (`400`), `dev_env_not_found`/`dev_service_not_found` (`404`),
/// `dev_container_not_running` (`409`) and probe failures (`502`).
#[utoipa::path(
    post,
    path = "/api/dev-envs/services/probe",
    tag = "dev-envs",
    params(TenantHeader),
    request_body = ProbeDevServiceRequest,
    responses(
        (status = 200, description = "Loopback probe result", body = ProbeDevServiceResponse),
        (status = 400, description = "Invalid port, path, timeout or target"),
        (status = 404, description = "Dev environment or service not found"),
        (status = 409, description = "Container not running"),
        (status = 502, description = "Probe script failed")
    )
)]
pub async fn probe_dev_service(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ProbeDevServiceRequest>, JsonRejection>,
) -> Result<Json<ProbeDevServiceResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        services::probe_service(&state, tenant.as_str(), &req).await?,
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
        .routes(routes!(exec_dev_container))
        .routes(routes!(cancel_dev_exec))
        .routes(routes!(start_dev_command))
        .routes(routes!(list_dev_commands))
        .routes(routes!(dev_command_log))
        .routes(routes!(stop_dev_command))
        .routes(routes!(start_dev_services))
        .routes(routes!(list_dev_services))
        .routes(routes!(dev_service_log))
        .routes(routes!(stop_dev_service))
        .routes(routes!(probe_dev_service))
}
