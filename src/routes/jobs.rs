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
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::AppState;
use crate::domain::{
    CreateJobRequest, ErrorBody, ErrorDetail, InputError, Job, JobKind, JobStatus,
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
    if matches!(
        req.kind,
        JobKind::ParitySchema | JobKind::ParityBehaviour | JobKind::ParityPerf
    ) {
        return AppError::coded(
            StatusCode::BAD_REQUEST,
            "unsupported_job_kind",
            format!(
                "kind {} is not implemented: parity_openapi is the only parity kind this \
                 service runs",
                req.kind.as_str()
            ),
        )
        .into_response();
    }
    if let Err(error) = req.input.validate(req.kind) {
        return invalid_input(error);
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
        if !state
            .create_orgs
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(org))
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
        if !crate::allowlist::repo_allowed(&state.source_repos, repo) {
            return source_repo_not_allowed(repo);
        }
    }
    // A git clone from github.com may reach a private repository with the App's installation
    // token, so the repository must be on `CODING_SOURCE_REPOS`. The worker checks it again at
    // claim time before minting a token.
    for url in req.input.git_source_urls() {
        if let Some(repo) = crate::github_app::github_repo_from_url(url)
            && !crate::allowlist::repo_allowed(&state.source_repos, &repo)
        {
            return source_repo_not_allowed(&repo);
        }
    }
    // A `github` read uses the read allowlist and a comment uses the write allowlist, refused
    // at create time and checked again in the worker before any GitHub call.
    if req.kind == JobKind::Github
        && let Some(spec) = &req.input.github
    {
        if spec.operation.is_write() {
            if !crate::allowlist::repo_allowed(&state.output_repos, &spec.repo) {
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
        } else if !crate::allowlist::repo_allowed(&state.source_repos, &spec.repo) {
            return source_repo_not_allowed(&spec.repo);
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
    match store::create_job(
        &state.pool,
        tenant.as_str(),
        req.kind,
        workspace_id.as_deref(),
        &input,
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
    let next = rows.last().map_or(query.after, |(seq, _, _)| *seq);
    Ok(Json(JobEventPage {
        events: rows
            .into_iter()
            .map(|(seq, kind, payload)| JobEvent { seq, kind, payload })
            .collect(),
        next,
    }))
}

/// Default number of jobs one list page returns.
const DEFAULT_LIST_LIMIT: u32 = 50;
/// Largest jobs list page.
const MAX_LIST_LIMIT: u32 = 200;

/// List the tenant's jobs in id order, optionally filtered by kind or status.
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
}

/// One page of jobs.
#[derive(Debug, Serialize, ToSchema)]
pub struct JobListPage {
    pub jobs: Vec<Job>,
    /// Pass as `after` for the next page; absent when this is the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

/// List jobs for the tenant with a keyset cursor and optional kind/status filters.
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
    match store::list_jobs(
        &state.pool,
        tenant.as_str(),
        limit,
        req.after.as_deref(),
        req.kind,
        req.status,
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
    let next = rows.last().map_or(req.after, |(seq, _, _)| *seq);
    Ok(Json(JobEventPage {
        events: rows
            .into_iter()
            .map(|(seq, kind, payload)| JobEvent { seq, kind, payload })
            .collect(),
        next,
    }))
}
