//! Job routes. The async contract conveyor calls:
//!
//! * `POST /api/jobs`          — create (202) — `coding_jobs.create`
//! * `POST /api/jobs/status`   — read by id in a body (200) — `coding_jobs.get`
//!
//! Both paths and methods are exactly what conveyor's `ActionSpec` declares; the bodies are this
//! service's own contract, frozen by the HTTP tests.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::AppState;
use crate::domain::{
    CreateJobRequest, ErrorBody, ErrorDetail, InputError, Job, JobContext, JobKind, JobStatus,
    JobStatusRequest, Source,
};
use crate::error::AppError;
use crate::store;
use crate::tenant::{TenantHeader, TenantId};
use crate::workspace_store;

/// Create a job.
#[utoipa::path(
    post,
    path = "/api/jobs",
    tag = "jobs",
    params(TenantHeader),
    request_body = CreateJobRequest,
    responses(
        (status = 202, description = "Job accepted", body = Job),
        (status = 400, description = "Invalid request"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Referenced source or workspace not found"),
    )
)]
#[allow(clippy::too_many_lines)] // reason: one linear validation sequence; the order is the contract.
pub async fn create_job(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<CreateJobRequest>, JsonRejection>,
) -> Response {
    // A body that does not deserialize — an unknown field, an invalid enum variant — is a client
    // input error and answers the service's one 400 envelope, not axum's 422. `read` in
    // particular is deny-unknown, so a misspelt read field is a 400 that names it.
    let Json(req) = match payload {
        Ok(payload) => payload,
        Err(rejection) => return invalid_json(&rejection),
    };
    if req.timeout_seconds == 0 || req.timeout_seconds > 86_400 {
        return AppError::BadRequest("timeout_seconds must be between 1 and 86400".into())
            .into_response();
    }
    if req.kind == JobKind::ParityPerf {
        return AppError::coded(
            StatusCode::BAD_REQUEST,
            "unsupported_job_kind",
            "kind parity_perf is not implemented: no consumer requests a latency/throughput \
             comparison and shared-hardware timing is not a deterministic parity verdict; \
             parity_openapi, parity_schema and parity_behaviour are the supported parity kinds"
                .to_owned(),
        )
        .into_response();
    }
    if let Err(error) = req.input.validate(req.kind) {
        return invalid_input(error);
    }
    // Context is display metadata only; it is still bounded and control-character free so a job
    // response can never carry an unbounded or broken string.
    if let Some(context) = &req.context
        && let Err(error) = context.validate()
    {
        return invalid_input(error);
    }
    // Tenant-scoped GitHub resolution: a tenant with its own configuration uses its allowlists
    // and App installation; a tenant without one fails closed once the deployment is
    // multi-tenant. Legacy env-driven deployments keep their previous behaviour.
    let legacy = crate::tenant_github::legacy_defaults_for_state(&state);
    let resolved = match crate::tenant_github::resolve(&state.pool, tenant.as_str(), &legacy).await
    {
        Ok(resolved) => resolved,
        Err(error) => return error.into_response(),
    };
    let github_source = req
        .input
        .git_source_urls()
        .into_iter()
        .any(|url| crate::github_app::github_repo_from_url(url).is_some());
    let needs_github_app = github_source
        || matches!(
            req.kind,
            JobKind::RepoTree
                | JobKind::RepoFile
                | JobKind::RepoCreate
                | JobKind::Github
                | JobKind::GithubOp
                | JobKind::CiWait
        );
    if resolved.tenant_scoped && needs_github_app && resolved.app().is_none() {
        return resolved.missing_installation_error().into_response();
    }
    // Repository creation is allowlisted by organisation, separately from the delivery/read
    // repository list: creating a repo is a different authority from writing into one.
    if req.kind == JobKind::RepoCreate {
        let org = req
            .input
            .repo_create
            .as_ref()
            .and_then(|spec| spec.repo.split_once('/'))
            .map_or("", |(org, _)| org);
        if let Err(error) = resolved.require_create_org(org) {
            return error.into_response();
        }
        if !resolved.tenant_scoped
            && !crate::allowlist::org_allowed(&resolved.allowlists.create_orgs, org)
        {
            return AppError::coded(
                StatusCode::BAD_REQUEST,
                "create_org_not_allowed",
                format!(
                    "organisation {org:?} is not on CODING_CREATE_ORGS; a repo_create job may                      only create repositories in an allowlisted organisation"
                ),
            )
            .into_response();
        }
    }
    // A read is refused at the earliest point that can answer without a Pod: the repository must
    // be on the read allowlist (`CODING_SOURCE_REPOS`), never on the delivery's write list. The
    // worker checks it again at claim time.
    if matches!(req.kind, JobKind::RepoTree | JobKind::RepoFile) {
        let repo = req
            .input
            .read
            .as_ref()
            .map_or("", |read| read.repo.as_str());
        if let Err(error) = resolved.require_source_repo(repo) {
            return error.into_response();
        }
        if !resolved.tenant_scoped
            && !crate::allowlist::repo_allowed(&resolved.allowlists.source_repos, repo)
        {
            return source_repo_not_allowed(repo);
        }
    }
    // A git clone from github.com may reach a private repository with the App's installation
    // token, so the repository must be on `CODING_SOURCE_REPOS`. The worker checks it again at
    // claim time before minting a token.
    for url in req.input.git_source_urls() {
        if let Some(repo) = crate::github_app::github_repo_from_url(url) {
            if let Err(error) = resolved.require_source_repo(&repo) {
                return error.into_response();
            }
            if !resolved.tenant_scoped
                && !crate::allowlist::repo_allowed(&resolved.allowlists.source_repos, &repo)
            {
                return source_repo_not_allowed(&repo);
            }
        }
    }
    // A `github` read uses the read allowlist and a comment uses the write allowlist, refused
    // at create time and checked again in the worker before any GitHub call.
    if req.kind == JobKind::Github
        && let Some(spec) = &req.input.github
    {
        if spec.operation.is_write() {
            if let Err(error) = resolved.require_output_repo(&spec.repo) {
                return error.into_response();
            }
            if !resolved.tenant_scoped
                && !crate::allowlist::repo_allowed(&resolved.allowlists.output_repos, &spec.repo)
            {
                return AppError::coded(
                    StatusCode::BAD_REQUEST,
                    "output_repo_not_allowed",
                    format!(
                        "{} is not on {}; a comment may only target an allowlisted repository",
                        spec.repo,
                        crate::allowlist::OUTPUT_REPOS_ENV
                    ),
                )
                .into_response();
            }
        } else {
            if let Err(error) = resolved.require_source_repo(&spec.repo) {
                return error.into_response();
            }
            if !resolved.tenant_scoped
                && !crate::allowlist::repo_allowed(&resolved.allowlists.source_repos, &spec.repo)
            {
                return source_repo_not_allowed(&spec.repo);
            }
        }
    }
    // Every uploaded source must already belong to this tenant: naming another tenant's id would
    // otherwise let a job read an archive the caller never uploaded. Both the single and the
    // multi-source form are checked here, so a bad id is a 404 at create time — never a 202
    // followed by a claim-time failure.
    for id in req.input.upload_source_ids() {
        match store::owns_source(&state.pool, tenant.as_str(), id).await {
            Ok(true) => {}
            Ok(false) => return AppError::NotFound(format!("source {id}")).into_response(),
            Err(error) => return error.into_response(),
        }
    }
    // The same rule for a workspace source: a foreign or missing workspace is a 404 before a row
    // exists, never a 202 that the worker refuses at claim time.
    for id in req.input.workspace_source_ids() {
        match workspace_store::exists(&state.pool, tenant.as_str(), id).await {
            Ok(true) => {}
            Ok(false) => {
                return AppError::coded(
                    StatusCode::NOT_FOUND,
                    "workspace_not_found",
                    format!("workspace {id}"),
                )
                .into_response();
            }
            Err(error) => return error.into_response(),
        }
    }
    // `JobInput` is a closed shape of strings, integers and vectors, so this cannot fail; it is
    // still handled rather than unwrapped because a panic in a handler is a dropped connection.
    let input = match serde_json::to_value(&req.input) {
        Ok(input) => input,
        Err(error) => {
            tracing::error!(error = %error, "job input could not be serialized");
            return AppError::BadRequest("input is not serializable".into()).into_response();
        }
    };
    // The jobs column mirrors a single workspace source for observability; the source itself is
    // the contract (`input.source: {"kind": "workspace", "id": …}`).
    let workspace_id = match &req.input.source {
        Some(Source::Workspace { id, .. }) => Some(id.clone()),
        _ => None,
    };
    let request_hash = crate::workspace::sha256_hex(
        format!("{}\n{}\n{}", req.kind.as_str(), input, req.timeout_seconds).as_bytes(),
    );
    // Context is display metadata, so it is not part of the idempotency request hash: a replay
    // with the same key returns the original job and its original context.
    let context = req.context.unwrap_or_default();
    match store::create_job_with_context(
        &state.pool,
        tenant.as_str(),
        req.kind,
        workspace_id.as_deref(),
        &input,
        &context,
        req.idempotency_key.as_deref(),
        req.timeout_seconds,
        &request_hash,
    )
    .await
    {
        Ok(job) => (StatusCode::ACCEPTED, Json(job)).into_response(),
        Err(error) => error.into_response(),
    }
}

/// Render an [`InputError`] as the service's one error envelope. The shared [`AppError`] has no
/// variant for a caller-specific code, so the envelope is built here instead of widening it.
fn invalid_input(error: InputError) -> Response {
    let body = ErrorBody {
        error: ErrorDetail {
            code: error.code.to_owned(),
            message: error.message,
            details: None,
            retryable: false,
        },
    };
    (StatusCode::BAD_REQUEST, Json(body)).into_response()
}

/// A body the JSON extractor refused. Rendered as the service's input-error envelope with a 400,
/// so an unknown field or a bad enum variant is the same shape a domain validation error is.
fn invalid_json(rejection: &JsonRejection) -> Response {
    let body = ErrorBody {
        error: ErrorDetail {
            code: "invalid_job_input".to_owned(),
            message: rejection.body_text(),
            details: None,
            retryable: false,
        },
    };
    (StatusCode::BAD_REQUEST, Json(body)).into_response()
}

/// Refuse a read whose repository is off `CODING_SOURCE_REPOS`, before a row exists and before
/// any GitHub call.
fn source_repo_not_allowed(repo: &str) -> Response {
    let body = ErrorBody {
        error: ErrorDetail {
            code: "source_repo_not_allowed".to_owned(),
            message: format!(
                "{repo} is not on {}; a job may only read or clone an allowlisted repository",
                crate::allowlist::SOURCE_REPOS_ENV
            ),
            details: None,
            retryable: false,
        },
    };
    (StatusCode::BAD_REQUEST, Json(body)).into_response()
}

/// Read a job by id carried in the body. A POST because conveyor's action engine cannot template
/// a path and a GET carries no body.
/// Read a job's current state by the id in the request body.
///
/// # Errors
///
/// `AppError::BadRequest` for an id that is not a UUID, `AppError::NotFound` when the tenant
/// does not own the job, and `AppError::Database` when the query fails.
#[utoipa::path(
    post,
    path = "/api/jobs/status",
    tag = "jobs",
    params(TenantHeader),
    request_body = JobStatusRequest,
    responses(
        (status = 200, description = "Current job state", body = Job),
        (status = 400, description = "Invalid job id"),
        (status = 401, description = "Missing or invalid tenant"),
        (status = 404, description = "Job not found for this tenant"),
    )
)]
pub async fn job_status(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<JobStatusRequest>, JsonRejection>,
) -> Response {
    let Json(req) = match payload {
        Ok(payload) => payload,
        Err(rejection) => return invalid_json(&rejection),
    };
    match store::get_job(&state.pool, tenant.as_str(), &req.id).await {
        Ok(job) => Json(job).into_response(),
        Err(error) => error.into_response(),
    }
}

/// Read a job by path id (human/UI use; same body as `/api/jobs/status`).
///
/// # Errors
///
/// `AppError::BadRequest` for an id that is not a UUID, `AppError::NotFound` when the tenant
/// does not own the job, and `AppError::Database` when the query fails.
#[utoipa::path(
    get,
    path = "/api/jobs/{id}",
    tag = "jobs",
    params(TenantHeader, ("id" = String, Path, description = "Job id")),
    responses(
        (status = 200, description = "Current job state", body = Job),
        (status = 400, description = "Invalid job id"),
        (status = 404, description = "Job not found for this tenant"),
    )
)]
pub async fn get_job(
    State(state): State<AppState>,
    tenant: TenantId,
    Path(id): Path<String>,
) -> Result<Json<Job>, AppError> {
    Ok(Json(
        store::get_job(&state.pool, tenant.as_str(), &id).await?,
    ))
}

/// Request cancellation. Queued jobs cancel immediately; running jobs are asked to stop and their
/// sandbox Pod is deleted by the worker.
///
/// # Errors
///
/// `AppError::BadRequest` for an id that is not a UUID, `AppError::NotFound` when the tenant
/// does not own the job, and `AppError::Database` when the update fails.
#[utoipa::path(
    post,
    path = "/api/jobs/{id}/cancel",
    tag = "jobs",
    params(TenantHeader, ("id" = String, Path, description = "Job id")),
    responses(
        (status = 200, description = "Job after the cancellation request", body = Job),
        (status = 404, description = "Job not found for this tenant"),
    )
)]
pub async fn cancel_job(
    State(state): State<AppState>,
    tenant: TenantId,
    Path(id): Path<String>,
) -> Result<Json<Job>, AppError> {
    Ok(Json(
        store::cancel_job(&state.pool, tenant.as_str(), &id).await?,
    ))
}

#[derive(Debug, Deserialize)]
pub struct EventsQuery {
    #[serde(default)]
    pub after: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct JobEvent {
    pub seq: i64,
    pub kind: String,
    /// When the event was recorded, as an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
    pub at: String,
    pub payload: serde_json::Value,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct JobEventPage {
    pub events: Vec<JobEvent>,
    /// Pass as `after` to fetch the next page. Unchanged when there is nothing new.
    pub next: i64,
}

/// Read the job's event log after a cursor.
///
/// M0 returns a JSON page; the streaming (SSE) form lands with the sandbox milestone, when a
/// streaming dependency is added deliberately rather than by transitive accident.
///
/// # Errors
///
/// `AppError::BadRequest` for an id that is not a UUID, `AppError::NotFound` when the tenant
/// does not own the job, and `AppError::Database` when either query fails.
#[utoipa::path(
    get,
    path = "/api/jobs/{id}/events",
    tag = "jobs",
    params(
        TenantHeader,
        ("id" = String, Path, description = "Job id"),
        ("after" = Option<i64>, Query, description = "Return events with seq greater than this"),
    ),
    responses(
        (status = 200, description = "Event page", body = JobEventPage),
        (status = 404, description = "Job not found for this tenant"),
    )
)]
pub async fn job_events(
    State(state): State<AppState>,
    tenant: TenantId,
    Path(id): Path<String>,
    Query(query): Query<EventsQuery>,
) -> Result<Json<JobEventPage>, AppError> {
    // Tenant-scope first: an unknown job is 404, never an empty page.
    let _ = store::get_job(&state.pool, tenant.as_str(), &id).await?;
    let rows = store::events_since(&state.pool, tenant.as_str(), &id, query.after, 500).await?;
    let next = rows.last().map_or(query.after, |(seq, _, _, _)| *seq);
    Ok(Json(JobEventPage {
        events: rows
            .into_iter()
            .map(|(seq, kind, at, payload)| JobEvent {
                seq,
                kind,
                at,
                payload,
            })
            .collect(),
        next,
    }))
}

/// Default number of jobs one list page returns.
const DEFAULT_LIST_LIMIT: u32 = 50;
/// Largest jobs list page.
const MAX_LIST_LIMIT: u32 = 200;

/// List the tenant's jobs in id order, optionally filtered by kind, status or context.
#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ListJobsRequest {
    /// Maximum jobs to return; default 50, at most 200.
    #[serde(default)]
    pub limit: Option<u32>,
    /// Return jobs with an id greater than this cursor (the previous page's `next`).
    #[serde(default)]
    pub after: Option<String>,
    /// Only jobs of this kind.
    #[serde(default)]
    pub kind: Option<JobKind>,
    /// Only jobs in this status.
    #[serde(default)]
    pub status: Option<JobStatus>,
    /// Only jobs whose `context.project_id` matches this value.
    #[serde(default)]
    pub project_id: Option<String>,
    /// Only jobs whose `context.action_id` matches this value.
    #[serde(default)]
    pub action_id: Option<String>,
}

/// One page of job summaries. Rows omit the full `result` payload; read it with
/// `POST /api/jobs/status` or `GET /api/jobs/{id}`.
#[derive(Debug, Serialize, ToSchema)]
pub struct JobListPage {
    pub jobs: Vec<Job>,
    /// Pass as `after` for the next page; absent when this is the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

/// List jobs for the tenant with a keyset cursor and optional kind/status filters. Each row is
/// a summary without the full `result`; read the full result by id.
///
/// # Errors
///
/// `invalid_job_input` for a malformed body or limit; a malformed cursor id is a 400.
#[utoipa::path(
    post,
    path = "/api/jobs/list",
    tag = "jobs",
    params(TenantHeader),
    request_body = ListJobsRequest,
    responses(
        (status = 200, description = "Job page", body = JobListPage),
        (status = 400, description = "Invalid request"),
        (status = 401, description = "Missing or invalid tenant"),
    )
)]
pub async fn list_jobs(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ListJobsRequest>, JsonRejection>,
) -> Response {
    let Json(req) = match payload {
        Ok(payload) => payload,
        Err(rejection) => return invalid_json(&rejection),
    };
    let limit = req.limit.unwrap_or(DEFAULT_LIST_LIMIT);
    if limit == 0 || limit > MAX_LIST_LIMIT {
        return AppError::coded(
            StatusCode::BAD_REQUEST,
            "invalid_job_input",
            format!("limit must be 1..={MAX_LIST_LIMIT}"),
        )
        .into_response();
    }
    for (field, value) in [
        ("project_id", req.project_id.as_deref()),
        ("action_id", req.action_id.as_deref()),
    ] {
        if let Some(value) = value
            && let Err(error) = JobContext::validate_field(field, value)
        {
            return AppError::coded(StatusCode::BAD_REQUEST, error.code, error.message)
                .into_response();
        }
    }
    match store::list_jobs(
        &state.pool,
        tenant.as_str(),
        limit,
        req.after.as_deref(),
        req.kind,
        req.status,
        req.project_id.as_deref(),
        req.action_id.as_deref(),
    )
    .await
    {
        Ok((jobs, has_more)) => {
            let next = if has_more {
                jobs.last().map(|job| job.id.clone())
            } else {
                None
            };
            Json(JobListPage { jobs, next }).into_response()
        }
        Err(error) => error.into_response(),
    }
}

/// The body `POST /api/jobs/cancel` sends: the job id.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CancelJobRequest {
    pub id: String,
}

/// Request cancellation by id in a body (the static-path twin of `POST /api/jobs/{id}/cancel`,
/// for callers whose action engine cannot template a path).
///
/// # Errors
///
/// `AppError::BadRequest` for an id that is not a UUID, `AppError::NotFound` when the tenant
/// does not own the job.
#[utoipa::path(
    post,
    path = "/api/jobs/cancel",
    tag = "jobs",
    params(TenantHeader),
    request_body = CancelJobRequest,
    responses(
        (status = 200, description = "Job after the cancellation request", body = Job),
        (status = 404, description = "Job not found for this tenant"),
    )
)]
pub async fn cancel_job_by_id(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<CancelJobRequest>, JsonRejection>,
) -> Result<Json<Job>, AppError> {
    let Json(req) = payload.map_err(|rejection| AppError::BadRequest(rejection.body_text()))?;
    Ok(Json(
        store::cancel_job(&state.pool, tenant.as_str(), &req.id).await?,
    ))
}

/// The body `POST /api/jobs/events` sends: job id plus the event cursor.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EventsRequest {
    pub id: String,
    /// Return events with seq greater than this cursor.
    #[serde(default)]
    pub after: i64,
    /// Maximum events to return; default 500, at most 500.
    #[serde(default)]
    pub limit: Option<u32>,
}

/// Read the job's event log by id in a body (the static-path twin of
/// `GET /api/jobs/{id}/events`).
///
/// # Errors
///
/// `AppError::BadRequest` for a bad id/limit, `AppError::NotFound` when the tenant does not own
/// the job.
#[utoipa::path(
    post,
    path = "/api/jobs/events",
    tag = "jobs",
    params(TenantHeader),
    request_body = EventsRequest,
    responses(
        (status = 200, description = "Event page", body = JobEventPage),
        (status = 404, description = "Job not found for this tenant"),
    )
)]
pub async fn job_events_by_id(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<EventsRequest>, JsonRejection>,
) -> Result<Json<JobEventPage>, AppError> {
    let Json(req) = payload.map_err(|rejection| AppError::BadRequest(rejection.body_text()))?;
    let limit = req.limit.unwrap_or(500);
    if limit == 0 || limit > 500 {
        return Err(AppError::BadRequest("limit must be 1..=500".to_owned()));
    }
    let _ = store::get_job(&state.pool, tenant.as_str(), &req.id).await?;
    let rows = store::events_since(
        &state.pool,
        tenant.as_str(),
        &req.id,
        req.after,
        i64::from(limit),
    )
    .await?;
    let next = rows.last().map_or(req.after, |(seq, _, _, _)| *seq);
    Ok(Json(JobEventPage {
        events: rows
            .into_iter()
            .map(|(seq, kind, at, payload)| JobEvent {
                seq,
                kind,
                at,
                payload,
            })
            .collect(),
        next,
    }))
}

/// One changed file in the job artifact transport, the same shape as `result.files[]` so a paged
/// item is decodable by `POST /api/workspaces/apply`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct JobFile {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub encoding: String,
    pub data: String,
}

/// The upload body a runner Pod sends for its changed files.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct JobFilesUpload {
    pub files: Vec<JobFile>,
}

/// What the artifact upload stored.
#[derive(Debug, Serialize, ToSchema)]
pub struct JobFilesUploaded {
    pub count: usize,
    pub total_bytes: u64,
}

/// The body `POST /api/jobs/files` sends: job id plus the file cursor.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct JobFilesRequest {
    pub id: String,
    /// Return files after this ordinal (exclusive).
    #[serde(default)]
    pub after: Option<i64>,
    /// Maximum files to return; default 100, at most 500.
    #[serde(default)]
    pub limit: Option<u32>,
}

/// One page of a job's stored changed files.
#[derive(Debug, Serialize, ToSchema)]
pub struct JobFilesPage {
    pub files: Vec<JobFile>,
    /// Pass as `after` for the next page; absent when no file follows.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<i64>,
    /// Total number of files the job stored for the artifact transport.
    pub total: usize,
}

/// Store the changed files a runner uploaded with its per-job capability token.
///
/// # Errors
///
/// `AppError::NotFound` for a missing, wrong or expired token, `AppError::BadRequest` for an
/// invalid file item, and `AppError::PayloadTooLarge` when the artifact exceeds the byte cap.
#[utoipa::path(
    post,
    path = "/api/jobs/files/upload",
    tag = "jobs",
    request_body = JobFilesUpload,
    responses(
        (status = 200, description = "Changed files stored", body = JobFilesUploaded),
        (status = 400, description = "Invalid changed-file item"),
        (status = 404, description = "Unknown or expired capability token"),
        (status = 413, description = "Artifact too large"),
    )
)]
#[allow(clippy::too_many_lines)] // reason: one linear token-check/validate/store flow.
pub async fn job_files_upload(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<JobFilesUpload>, JsonRejection>,
) -> Result<Json<JobFilesUploaded>, AppError> {
    let token = headers
        .get("x-files-token")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if token.is_empty() {
        return Err(AppError::NotFound("job files token".to_owned()));
    }
    let Json(body) = payload.map_err(|rejection| AppError::BadRequest(rejection.body_text()))?;
    let Some((job_id, tenant_id)) = store::job_files_token(&state.pool, token).await? else {
        return Err(AppError::NotFound("job files token".to_owned()));
    };
    if body.files.is_empty() {
        return Err(AppError::BadRequest(
            "files must carry at least one changed file".to_owned(),
        ));
    }
    if body.files.len() > crate::workspace::MAX_WORKSPACE_FILES {
        return Err(AppError::BadRequest(format!(
            "files carries {} entries, over the {}-file cap",
            body.files.len(),
            crate::workspace::MAX_WORKSPACE_FILES
        )));
    }
    let max_size = u64::try_from(crate::workspace::MAX_WORKSPACE_FILE_BYTES).unwrap_or(u64::MAX);
    let mut total_encoded = 0usize;
    let mut total_bytes = 0u64;
    let mut files = Vec::with_capacity(body.files.len());
    for file in body.files {
        crate::workspace::validate_path(&file.path)
            .map_err(|error| AppError::BadRequest(error.to_string()))?;
        if file.sha256.len() != 64 || !file.sha256.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(AppError::BadRequest(format!(
                "{}: sha256 must be 64 hex characters",
                file.path
            )));
        }
        if file.encoding != "gzip+base64" {
            return Err(AppError::BadRequest(format!(
                "{}: encoding must be gzip+base64",
                file.path
            )));
        }
        if file.size > max_size {
            return Err(AppError::BadRequest(format!(
                "{}: size {} is over the {max_size}-byte file cap",
                file.path, file.size
            )));
        }
        total_encoded = total_encoded.saturating_add(file.data.len());
        if total_encoded > crate::domain::MAX_ARTIFACT_BYTES {
            return Err(AppError::PayloadTooLarge(format!(
                "files encode to more than the {}-byte artifact cap",
                crate::domain::MAX_ARTIFACT_BYTES
            )));
        }
        total_bytes = total_bytes.saturating_add(file.size);
        let size = i64::try_from(file.size).map_err(|_| {
            AppError::BadRequest(format!("{}: size does not fit in the store", file.path))
        })?;
        files.push(store::NewJobFile {
            path: file.path,
            sha256: file.sha256.to_lowercase(),
            size,
            encoding: file.encoding,
            data: file.data,
        });
    }
    let count = files.len();
    store::replace_job_files(&state.pool, &job_id, &tenant_id, &files).await?;
    Ok(Json(JobFilesUploaded { count, total_bytes }))
}

/// Read one page of a job's artifact-transported changed files.
///
/// # Errors
///
/// `AppError::BadRequest` for a bad id, cursor or limit, and `AppError::NotFound` when the
/// tenant does not own the job.
#[utoipa::path(
    post,
    path = "/api/jobs/files",
    tag = "jobs",
    params(TenantHeader),
    request_body = JobFilesRequest,
    responses(
        (status = 200, description = "Changed-file page", body = JobFilesPage),
        (status = 400, description = "Invalid request"),
        (status = 404, description = "Job not found for this tenant"),
    )
)]
pub async fn job_files(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<JobFilesRequest>, JsonRejection>,
) -> Result<Json<JobFilesPage>, AppError> {
    let Json(req) = payload.map_err(|rejection| AppError::BadRequest(rejection.body_text()))?;
    let limit = req.limit.unwrap_or(100);
    if limit == 0 || limit > 500 {
        return Err(AppError::BadRequest("limit must be 1..=500".to_owned()));
    }
    let after = req.after.unwrap_or(0);
    if after < 0 {
        return Err(AppError::BadRequest(
            "after must be a non-negative ordinal".to_owned(),
        ));
    }
    let _ = store::get_job(&state.pool, tenant.as_str(), &req.id).await?;
    let (rows, has_more, total) =
        store::job_files_page(&state.pool, tenant.as_str(), &req.id, after, limit).await?;
    let next = if has_more {
        rows.last().map(|row| row.0)
    } else {
        None
    };
    let files = rows
        .into_iter()
        .map(|(_, path, sha256, size, encoding, data)| JobFile {
            path,
            sha256,
            size: u64::try_from(size).unwrap_or(0),
            encoding,
            data,
        })
        .collect();
    Ok(Json(JobFilesPage {
        files,
        next,
        total: usize::try_from(total).unwrap_or(usize::MAX),
    }))
}

#[cfg(test)]
mod tests {
    use super::JobEvent;

    #[test]
    fn job_event_wire_carries_its_timestamp() {
        let wire = serde_json::to_value(JobEvent {
            seq: 1,
            kind: "started".to_owned(),
            at: "2026-12-17T10:00:00Z".to_owned(),
            payload: serde_json::json!({}),
        })
        .expect("serializes");
        assert_eq!(wire["seq"], 1);
        assert_eq!(wire["kind"], "started");
        assert_eq!(wire["at"], "2026-12-17T10:00:00Z");
    }
}
