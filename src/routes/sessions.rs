//! Interactive workspace-session routes.
//!
//! Every route is a static-path `POST` under `/api/sessions/` with the session id (or workspace
//! id for `open`) in the JSON body and the tenant from `X-Tenant-Id`. A session is an opt-in,
//! TTL-bounded sandbox Pod that holds one pinned workspace revision across calls; commands and
//! services run through the Kubernetes exec subresource with a bounded argv allowlist and no
//! shell interpolation. Deletion is verified and reported honestly.

#[path = "../sessions.rs"]
pub mod engine;

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::AppError;
use crate::tenant::{TenantHeader, TenantId};
use crate::workspace::EditOp;

fn parse_body<T>(payload: Result<Json<T>, JsonRejection>) -> Result<T, AppError> {
    match payload {
        Ok(Json(value)) => Ok(value),
        Err(rejection) => Err(AppError::BadRequest(rejection.body_text())),
    }
}

/// Open a TTL-bounded session for a workspace revision.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OpenSessionRequest {
    /// Workspace to materialise into the session Pod; tenant-scoped.
    pub workspace_id: String,
    /// Optional revision pin; refused with `revision_conflict` when the workspace has moved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    /// Requested TTL in seconds (default 900, clamped to 3600).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u32>,
    /// Explicit opt-in; must be `true` — sessions never start implicitly.
    pub opt_in: bool,
    /// Optional caller label (at most 128 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
}

/// Identify one session.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionIdRequest {
    /// Session id.
    pub id: String,
}

/// Execute one bounded allowlisted argv inside a session Pod.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecSessionRequest {
    /// Session id.
    pub id: String,
    /// Program and arguments, validated against the command allowlist; never a shell string.
    pub argv: Vec<String>,
    /// Relative work directory inside the workspace; omitted means the root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Bounded timeout in seconds (default 60, at most 300).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u32>,
}

/// Sync explicit edits back into the workspace as a new revision.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SyncSessionRequest {
    /// Session id.
    pub id: String,
    /// Workspace revision the caller based these changes on; omitted uses the session's last
    /// synced revision. A moved workspace answers `revision_conflict`, never a silent overwrite.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
    /// Workspace edit operations applied atomically through the workspace store.
    pub changes: Vec<EditOp>,
}

/// Start a long-running allowlisted process inside the session Pod.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct StartServiceRequest {
    /// Session id.
    pub id: String,
    /// Allowlisted program and arguments.
    pub argv: Vec<String>,
    /// Loopback port the process will listen on (1024..=65535, never 8000).
    pub port: u16,
    /// Relative work directory inside the workspace; omitted means the root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    /// Optional service label (`[A-Za-z0-9._-]`, at most 64 characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// HTTP path used for readiness probing (default `/`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readiness_path: Option<String>,
    /// Seconds to wait for readiness (default 30, at most 120).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_timeout_seconds: Option<u32>,
    /// Service lifetime ceiling in seconds (default 3600, at most 14400).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_lifetime_seconds: Option<u32>,
}

/// Stop a service started in a session.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct StopServiceRequest {
    /// Session id.
    pub id: String,
    /// Service id returned by `services/start`.
    pub service_id: String,
}

/// Probe one loopback HTTP port inside the session Pod.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProbeServiceRequest {
    /// Session id.
    pub id: String,
    /// Registered service whose port should be probed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_id: Option<String>,
    /// Explicit loopback port when no service id is named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// HTTP path to request (default `/`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Probe timeout in seconds (default 10, at most 60).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u32>,
}

/// Reap expired sessions for the caller's tenant.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReapSessionsRequest {
    /// Maximum sessions this call processes (default 50, at most 100).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// One session as returned by the API.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SessionView {
    /// Session id.
    pub id: String,
    /// Workspace id.
    pub workspace_id: String,
    /// Workspace revision pinned at open.
    pub revision: i64,
    /// Workspace revision last synced back into the workspace.
    pub synced_revision: i64,
    /// Logical status: `opening`, `open`, `closed`, `expired` or `failed`.
    pub status: String,
    /// Whether the TTL has elapsed.
    pub expired: bool,
    /// Remaining TTL seconds (0 when expired or closed).
    pub remaining_ttl_seconds: i64,
    /// Effective TTL seconds.
    pub ttl_seconds: u32,
    /// True when an open request asked for a TTL above the maximum and it was clamped.
    pub ttl_clamped: bool,
    /// Pod name.
    pub pod_name: String,
    /// Pod namespace.
    pub pod_namespace: String,
    /// Last observed Pod phase (`pending`, `running`, `succeeded`, `failed`, `gone`, `unknown`).
    pub pod_phase: String,
    /// Why the Pod phase could not be read, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_error: Option<String>,
    /// Optional caller label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    /// Services registered in this session.
    pub services: Vec<engine::model::SessionService>,
    /// Last recorded teardown report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub teardown: Option<engine::model::TeardownReport>,
    /// Whether teardown was verified.
    pub teardown_verified: bool,
    /// Why the session closed/failed, when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<String>,
    /// Creation timestamp.
    pub created_at: String,
    /// Last update timestamp.
    pub updated_at: String,
    /// Close timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<String>,
}

/// Result of closing (or verifying teardown of) a session.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CloseSessionResponse {
    /// Session id.
    pub id: String,
    /// Resulting logical status.
    pub status: String,
    /// True when the Pod was deleted or observed absent.
    pub closed: bool,
    /// Whether a delete request was accepted.
    pub deleted: bool,
    /// Whether a follow-up read proved the Pod absent.
    pub verified_absent: bool,
    /// Pod name.
    pub pod_name: String,
    /// Teardown report.
    pub teardown: engine::model::TeardownReport,
}

/// Result of one bounded exec in a session.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[allow(clippy::struct_excessive_bools)] // reason: wire-shaped exec response flags, each independently reported by the API
pub struct ExecSessionResponse {
    /// Session id.
    pub session_id: String,
    /// Executed argv.
    pub argv: Vec<String>,
    /// Normalized relative work directory, when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Exit code when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// True when the command exited successfully.
    pub success: bool,
    /// True when the client timeout stopped the exchange.
    pub timed_out: bool,
    /// Bounded stdout.
    pub stdout: String,
    /// Bounded stderr.
    pub stderr: String,
    /// Whether stdout was truncated.
    pub stdout_truncated: bool,
    /// Whether stderr was truncated.
    pub stderr_truncated: bool,
    /// Failure reason from the exec status or client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Duration in milliseconds.
    pub duration_ms: u64,
}

/// Result of syncing changes back into a workspace.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SyncSessionResponse {
    /// Session id.
    pub session_id: String,
    /// Workspace id.
    pub workspace_id: String,
    /// Revision the edit was based on.
    pub expected_revision: i64,
    /// Workspace revision after the sync.
    pub revision: i64,
    /// Whether the workspace revision advanced.
    pub changed: bool,
    /// Changed file paths.
    pub changed_files: Vec<String>,
    /// Per-operation outcomes from the workspace store.
    pub results: Vec<crate::workspace::OpOutcome>,
}

/// Result of starting a service.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StartServiceResponse {
    /// Session id.
    pub session_id: String,
    /// Registered service record.
    pub service: engine::model::SessionService,
    /// True when the readiness probe succeeded.
    pub ready: bool,
    /// `ready`, `failed` or `starting`.
    pub result: String,
    /// Failure reason when not ready.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Loopback URL when ready.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// List services registered in a session.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ServiceListResponse {
    /// Session id.
    pub session_id: String,
    /// Services.
    pub services: Vec<engine::model::SessionService>,
}

/// Result of stopping a service.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StopServiceResponse {
    /// Session id.
    pub session_id: String,
    /// Updated service record.
    pub service: engine::model::SessionService,
    /// True when the process is gone.
    pub stopped: bool,
    /// True when SIGKILL was required.
    pub forced: bool,
}

/// Result of probing a loopback port inside a session Pod.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProbeServiceResponse {
    /// Session id.
    pub session_id: String,
    /// Probed loopback port.
    pub port: u16,
    /// HTTP path requested.
    pub path: String,
    /// True when an HTTP response was received.
    pub reachable: bool,
    /// HTTP status when reachable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Bounded response body.
    pub body: String,
    /// Whether the response body was truncated.
    pub body_truncated: bool,
    /// Probe duration in milliseconds.
    pub duration_ms: u64,
    /// Error reason when not reachable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One session processed by the reaper.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ReapItem {
    /// Session id.
    pub id: String,
    /// Workspace id.
    pub workspace_id: String,
    /// Status before reaping.
    pub previous_status: String,
    /// Status after reaping.
    pub status: String,
    /// Whether the delete request was accepted.
    pub deleted: bool,
    /// Whether teardown was verified absent.
    pub verified_absent: bool,
    /// Error when teardown failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Reap summary.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ReapSessionsResponse {
    /// Sessions processed.
    pub reaped: u32,
    /// Sessions whose Pod absence was verified.
    pub verified_absent: u32,
    /// Sessions whose teardown failed and will be retried.
    pub failed: u32,
    /// Per-session results.
    pub sessions: Vec<ReapItem>,
}

/// Open a session. Returns `201` immediately with the row in `opening` state; a background task
/// starts the Pod, materialises the pinned workspace revision and marks it `open` (or `failed`).
/// Poll `POST /api/sessions/status` until it reads `open` or `failed`.
///
/// # Errors
///
/// `session_opt_in_required`, `session_ttl_invalid`, `session_invalid`, `workspace_not_found`,
/// `revision_conflict`, `session_runtime_unavailable`, or a Pod create failure.
#[utoipa::path(
    post,
    path = "/api/sessions/open",
    tag = "sessions",
    params(TenantHeader),
    request_body = OpenSessionRequest,
    responses(
        (status = 201, description = "Session opened and workspace materialised", body = SessionView),
        (status = 400, description = "Invalid request or missing opt-in"),
        (status = 404, description = "Workspace not found"),
        (status = 409, description = "Workspace revision pin conflict"),
        (status = 503, description = "Session sandbox runtime not configured")
    )
)]
pub async fn open_session(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<OpenSessionRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<SessionView>), AppError> {
    let req = parse_body(payload)?;
    let view = engine::runtime::open(&state, tenant.as_str(), &req).await?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// Read session status, remaining TTL and Pod phase.
///
/// # Errors
///
/// `session_not_found` (404), `invalid_session_id` (400) or a teardown/API failure when the
/// session has expired.
#[utoipa::path(
    post,
    path = "/api/sessions/status",
    tag = "sessions",
    params(TenantHeader),
    request_body = SessionIdRequest,
    responses(
        (status = 200, description = "Session status", body = SessionView),
        (status = 404, description = "Session not found")
    )
)]
pub async fn session_status(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SessionIdRequest>, JsonRejection>,
) -> Result<Json<SessionView>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::runtime::status(&state, tenant.as_str(), &req.id).await?,
    ))
}

/// Close a session, delete its Pod and verify absence.
///
/// # Errors
///
/// `session_not_found` (404), `session_runtime_unavailable` (503) or `session_teardown_failed`
/// (502, with the deletion report in `details`) when absence could not be verified.
#[utoipa::path(
    post,
    path = "/api/sessions/close",
    tag = "sessions",
    params(TenantHeader),
    request_body = SessionIdRequest,
    responses(
        (status = 200, description = "Session closed and Pod absence verified", body = CloseSessionResponse),
        (status = 404, description = "Session not found"),
        (status = 502, description = "Pod deletion could not be verified")
    )
)]
pub async fn close_session(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SessionIdRequest>, JsonRejection>,
) -> Result<Json<CloseSessionResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::runtime::close(&state, tenant.as_str(), &req.id).await?,
    ))
}

/// Execute a bounded allowlisted command inside a session.
///
/// # Errors
///
/// `session_command_refused`, `session_cwd_invalid`, `session_timeout_invalid`,
/// `session_not_found`, `session_expired` (410), `session_not_running` (409) or an exec failure.
#[utoipa::path(
    post,
    path = "/api/sessions/exec",
    tag = "sessions",
    params(TenantHeader),
    request_body = ExecSessionRequest,
    responses(
        (status = 200, description = "Command result", body = ExecSessionResponse),
        (status = 400, description = "Refused argv, cwd or timeout"),
        (status = 404, description = "Session not found"),
        (status = 409, description = "Session not open or Pod not running"),
        (status = 410, description = "Session expired")
    )
)]
pub async fn exec_session(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ExecSessionRequest>, JsonRejection>,
) -> Result<Json<ExecSessionResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::runtime::exec(&state, tenant.as_str(), &req).await?,
    ))
}

/// Start a long-running allowlisted service in a session.
///
/// # Errors
///
/// Validation refusals (400/409), `session_not_found` (404), `session_expired` (410), or a Pod
/// exec failure (502).
#[utoipa::path(
    post,
    path = "/api/sessions/services/start",
    tag = "sessions",
    params(TenantHeader),
    request_body = StartServiceRequest,
    responses(
        (status = 200, description = "Service start result", body = StartServiceResponse),
        (status = 400, description = "Refused argv, port, path or timeout"),
        (status = 404, description = "Session not found"),
        (status = 409, description = "Service cap or port in use"),
        (status = 410, description = "Session expired")
    )
)]
pub async fn start_service(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<StartServiceRequest>, JsonRejection>,
) -> Result<Json<StartServiceResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::runtime::start_service(&state, tenant.as_str(), &req).await?,
    ))
}

/// List services registered in a session.
///
/// # Errors
///
/// `session_not_found` (404) or a malformed id (400).
#[utoipa::path(
    post,
    path = "/api/sessions/services/list",
    tag = "sessions",
    params(TenantHeader),
    request_body = SessionIdRequest,
    responses(
        (status = 200, description = "Services", body = ServiceListResponse),
        (status = 404, description = "Session not found")
    )
)]
pub async fn list_services(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SessionIdRequest>, JsonRejection>,
) -> Result<Json<ServiceListResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::runtime::list_services(&state, tenant.as_str(), &req.id).await?,
    ))
}

/// Stop a service process group in a session.
///
/// # Errors
///
/// `session_service_not_found` (404), `session_not_found` (404), `session_expired` (410) or an
/// exec failure (502).
#[utoipa::path(
    post,
    path = "/api/sessions/services/stop",
    tag = "sessions",
    params(TenantHeader),
    request_body = StopServiceRequest,
    responses(
        (status = 200, description = "Service stopped", body = StopServiceResponse),
        (status = 404, description = "Session or service not found"),
        (status = 502, description = "Stop command could not complete")
    )
)]
pub async fn stop_service(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<StopServiceRequest>, JsonRejection>,
) -> Result<Json<StopServiceResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::runtime::stop_service(&state, tenant.as_str(), &req).await?,
    ))
}

/// Probe a loopback HTTP port inside a session Pod.
///
/// # Errors
///
/// Validation refusals (400), `session_service_not_found` (404), `session_expired` (410) or an
/// exec failure (502).
#[utoipa::path(
    post,
    path = "/api/sessions/services/probe",
    tag = "sessions",
    params(TenantHeader),
    request_body = ProbeServiceRequest,
    responses(
        (status = 200, description = "Probe result", body = ProbeServiceResponse),
        (status = 400, description = "Refused port or path"),
        (status = 404, description = "Session or service not found"),
        (status = 502, description = "Probe command could not complete")
    )
)]
pub async fn probe_service(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ProbeServiceRequest>, JsonRejection>,
) -> Result<Json<ProbeServiceResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::runtime::probe_service(&state, tenant.as_str(), &req).await?,
    ))
}

/// Sync explicit edits back into the workspace as a new revision.
///
/// # Errors
///
/// `session_not_found` (404), `session_expired` (410), `revision_conflict` (409),
/// `workspace_not_found` (404) or a workspace edit refusal.
#[utoipa::path(
    post,
    path = "/api/sessions/sync",
    tag = "sessions",
    params(TenantHeader),
    request_body = SyncSessionRequest,
    responses(
        (status = 200, description = "Synced workspace revision", body = SyncSessionResponse),
        (status = 400, description = "Invalid edit operations"),
        (status = 404, description = "Session or workspace not found"),
        (status = 409, description = "Workspace revision conflict"),
        (status = 413, description = "Workspace would exceed its caps")
    )
)]
pub async fn sync_session(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SyncSessionRequest>, JsonRejection>,
) -> Result<Json<SyncSessionResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::runtime::sync(&state, tenant.as_str(), &req).await?,
    ))
}

/// Reap expired sessions for the caller's tenant: delete Pods and verify absence.
///
/// # Errors
///
/// `session_reap_limit_invalid` (400) or `session_runtime_unavailable` (503) when work exists
/// and the Kubernetes runtime is not configured.
#[utoipa::path(
    post,
    path = "/api/sessions/reap",
    tag = "sessions",
    params(TenantHeader),
    request_body = ReapSessionsRequest,
    responses(
        (status = 200, description = "Reap results", body = ReapSessionsResponse),
        (status = 400, description = "Invalid limit"),
        (status = 503, description = "Session runtime not configured")
    )
)]
pub async fn reap_sessions(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ReapSessionsRequest>, JsonRejection>,
) -> Result<Json<ReapSessionsResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::runtime::reap(&state, tenant.as_str(), &req).await?,
    ))
}

/// Session routes.
#[must_use]
pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(open_session))
        .routes(routes!(session_status))
        .routes(routes!(close_session))
        .routes(routes!(exec_session))
        .routes(routes!(start_service))
        .routes(routes!(list_services))
        .routes(routes!(stop_service))
        .routes(routes!(probe_service))
        .routes(routes!(sync_session))
        .routes(routes!(reap_sessions))
}
