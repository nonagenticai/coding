//! Test orchestration, history, selection and quality routes. Every route is a static-path
//! `POST` with the id in the JSON body and tenant-scoped through `X-Tenant-Id`.

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::StatusCode;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::domain::{CreateJobRequest, Job, JobKind};
use crate::error::AppError;
use crate::tenant::{TenantHeader, TenantId};

#[path = "../testing/mod.rs"]
pub mod engine;

use engine::discovery::{DiscoverRequest, DiscoverResponse};
use engine::history::{
    FlakyRequest, FlakyResponse, HistoryListRequest, HistoryListResponse, HistoryRunRequest,
    ImpactRequest, ImpactResponse, IngestJobRequest, MetricsRequest, RecommendationsRequest,
    RecommendationsResponse, RecordRunRequest, SelectRequest, SelectResponse, TestMetrics,
    TestRunDetail, TrendsResponse,
};
use engine::jobs::{BatchRunRequest, BatchRunResponse, build_batch_requests, create_execution_job};
use engine::parsers::{
    ParseCoverageRequest, ParseFailuresRequest, ParseFailuresResponse, ParseJunitRequest,
    ParsedCoverage, ParsedTestReport, parse_coverage, parse_failures, parse_junit,
};
use engine::quality::{
    QualityCheckRequest, QualityCheckResponse, QualityHistoryRequest, QualityHistoryResponse,
    QualityTrendsResponse,
};
use engine::suites::{
    CreateSuiteRequest, ListSuitesRequest, ListSuitesResponse, RemoveStepRequest, RunIdRequest,
    Suite, SuiteHistoryRequest, SuiteHistoryResponse, SuiteIdRequest, SuiteMetrics,
    SuiteMetricsRequest, SuiteRunView, SuiteStepRequest, UpdateSuiteRequest, add_step, advance_run,
    create_suite, delete_suite, execute_suite, get_run, get_suite, history, list_suites, metrics,
    remove_step, update_step, update_suite,
};

fn parse_body<T>(payload: Result<Json<T>, JsonRejection>) -> Result<T, AppError> {
    match payload {
        Ok(Json(value)) => Ok(value),
        Err(rejection) => Err(AppError::BadRequest(rejection.body_text())),
    }
}

/// Testing and quality routes.
#[must_use]
pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(discover))
        .routes(routes!(run_test))
        .routes(routes!(run_coverage))
        .routes(routes!(list_tests))
        .routes(routes!(batch_tests))
        .routes(routes!(create_suite_route))
        .routes(routes!(update_suite_route))
        .routes(routes!(get_suite_route))
        .routes(routes!(list_suites_route))
        .routes(routes!(delete_suite_route))
        .routes(routes!(add_step_route))
        .routes(routes!(update_step_route))
        .routes(routes!(remove_step_route))
        .routes(routes!(execute_suite_route))
        .routes(routes!(run_get))
        .routes(routes!(run_advance))
        .routes(routes!(suite_history))
        .routes(routes!(suite_metrics))
        .routes(routes!(history_record))
        .routes(routes!(history_ingest))
        .routes(routes!(history_list))
        .routes(routes!(history_get))
        .routes(routes!(test_metrics))
        .routes(routes!(test_trends))
        .routes(routes!(test_select))
        .routes(routes!(test_impact))
        .routes(routes!(test_flaky))
        .routes(routes!(test_recommendations))
        .routes(routes!(parse_failures_route))
        .routes(routes!(parse_junit_route))
        .routes(routes!(parse_coverage_route))
        .routes(routes!(quality_check))
        .routes(routes!(quality_history))
        .routes(routes!(quality_trends))
}

// ─────────────────────────────────────────────────────────────────────────────
// Discovery and execution
// ─────────────────────────────────────────────────────────────────────────────

/// Detect toolchains, languages and test types statically from a workspace snapshot.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid workspace id or path prefix and `workspace_not_found`
/// (404) when the tenant does not own the workspace.
#[utoipa::path(post, path = "/api/testing/discover", tag = "testing", params(TenantHeader),
    request_body = DiscoverRequest,
    responses((status = 200, description = "Static discovery document", body = DiscoverResponse),
        (status = 400, description = "Invalid request"), (status = 404, description = "Workspace not found")))]
pub async fn discover(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<DiscoverRequest>, JsonRejection>,
) -> Result<Json<DiscoverResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::discovery::discover(&state, &tenant, &req).await?,
    ))
}

/// Submit a `test` job for a workspace or other source via the shared job store.
///
/// # Errors
///
/// `AppError::BadRequest` for a non-test kind or invalid input, `workspace_not_found` /
/// `AppError::NotFound` for a missing source and `AppError::Database`.
#[utoipa::path(post, path = "/api/testing/tests/run", tag = "testing", params(TenantHeader),
    request_body = CreateJobRequest,
    responses((status = 202, description = "Test job accepted", body = Job),
        (status = 400, description = "Invalid request"), (status = 404, description = "Source or workspace not found")))]
pub async fn run_test(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<CreateJobRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Job>), AppError> {
    let req = parse_body(payload)?;
    if req.kind != JobKind::Test {
        return Err(AppError::BadRequest(format!(
            "kind {} is not allowed on /api/testing/tests/run; expected test",
            req.kind.as_str()
        )));
    }
    let job = create_execution_job(&state, &tenant, &req).await?;
    Ok((StatusCode::ACCEPTED, Json(job)))
}

/// Submit a `test` job with `input.options.coverage` forced on.
///
/// # Errors
///
/// `AppError::BadRequest` for a non-test kind or an option combination that conflicts with
/// coverage, `workspace_not_found` / `AppError::NotFound` for a missing source and
/// `AppError::Database`.
#[utoipa::path(post, path = "/api/testing/coverage/run", tag = "testing", params(TenantHeader),
    request_body = CreateJobRequest,
    responses((status = 202, description = "Coverage job accepted", body = Job),
        (status = 400, description = "Invalid request"), (status = 404, description = "Source or workspace not found")))]
pub async fn run_coverage(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<CreateJobRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Job>), AppError> {
    let mut req = parse_body(payload)?;
    if req.kind != JobKind::Test {
        return Err(AppError::BadRequest(format!(
            "kind {} is not allowed on /api/testing/coverage/run; expected test",
            req.kind.as_str()
        )));
    }
    req.input.options.coverage = true;
    let job = create_execution_job(&state, &tenant, &req).await?;
    Ok((StatusCode::ACCEPTED, Json(job)))
}

/// Submit a `test` job with `input.options.list_tests` forced on.
///
/// # Errors
///
/// `AppError::BadRequest` for a non-test kind or an option combination that conflicts with
/// listing, `workspace_not_found` / `AppError::NotFound` for a missing source and
/// `AppError::Database`.
#[utoipa::path(post, path = "/api/testing/tests/list", tag = "testing", params(TenantHeader),
    request_body = CreateJobRequest,
    responses((status = 202, description = "Test-list job accepted", body = Job),
        (status = 400, description = "Invalid request"), (status = 404, description = "Source or workspace not found")))]
pub async fn list_tests(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<CreateJobRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Job>), AppError> {
    let mut req = parse_body(payload)?;
    if req.kind != JobKind::Test {
        return Err(AppError::BadRequest(format!(
            "kind {} is not allowed on /api/testing/tests/list; expected test",
            req.kind.as_str()
        )));
    }
    req.input.options.list_tests = true;
    let job = create_execution_job(&state, &tenant, &req).await?;
    Ok((StatusCode::ACCEPTED, Json(job)))
}

/// Create one test job per filter in a bounded batch.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid batch or filter, `workspace_not_found` /
/// `AppError::NotFound` for a missing source and `AppError::Database`.
#[utoipa::path(post, path = "/api/testing/tests/batch", tag = "testing", params(TenantHeader),
    request_body = BatchRunRequest,
    responses((status = 202, description = "Batch test jobs accepted", body = BatchRunResponse),
        (status = 400, description = "Invalid request"), (status = 404, description = "Source or workspace not found")))]
pub async fn batch_tests(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<BatchRunRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<BatchRunResponse>), AppError> {
    let req = parse_body(payload)?;
    let requests = build_batch_requests(&req)?;
    let mut jobs = Vec::with_capacity(requests.len());
    for request in &requests {
        jobs.push(create_execution_job(&state, &tenant, request).await?);
    }
    Ok((StatusCode::ACCEPTED, Json(BatchRunResponse { jobs })))
}

// ─────────────────────────────────────────────────────────────────────────────
// Suites
// ─────────────────────────────────────────────────────────────────────────────

/// Create an empty test suite.
///
/// # Errors
///
/// `AppError::BadRequest` for invalid fields and `workspace_not_found` (404).
#[utoipa::path(post, path = "/api/testing/suites/create", tag = "testing", params(TenantHeader),
    request_body = CreateSuiteRequest,
    responses((status = 201, description = "Suite created", body = Suite),
        (status = 400, description = "Invalid request"), (status = 404, description = "Workspace not found")))]
pub async fn create_suite_route(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<CreateSuiteRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Suite>), AppError> {
    let req = parse_body(payload)?;
    let suite = create_suite(&state.pool, tenant.as_str(), &req).await?;
    Ok((StatusCode::CREATED, Json(suite)))
}

/// Update suite metadata.
///
/// # Errors
///
/// `suite_not_found` (404), `AppError::BadRequest` or `AppError::Conflict`.
#[utoipa::path(post, path = "/api/testing/suites/update", tag = "testing", params(TenantHeader),
    request_body = UpdateSuiteRequest,
    responses((status = 200, description = "Suite updated", body = Suite),
        (status = 400, description = "Invalid request"), (status = 404, description = "Not found"),
        (status = 409, description = "Workspace change invalidates steps")))]
pub async fn update_suite_route(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<UpdateSuiteRequest>, JsonRejection>,
) -> Result<Json<Suite>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        update_suite(&state.pool, tenant.as_str(), &req).await?,
    ))
}

/// Read one suite with its steps.
///
/// # Errors
///
/// `suite_not_found` (404) or `AppError::BadRequest`.
#[utoipa::path(post, path = "/api/testing/suites/get", tag = "testing", params(TenantHeader),
    request_body = SuiteIdRequest,
    responses((status = 200, description = "Suite", body = Suite), (status = 404, description = "Not found")))]
pub async fn get_suite_route(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SuiteIdRequest>, JsonRejection>,
) -> Result<Json<Suite>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        get_suite(&state.pool, tenant.as_str(), &req.id).await?,
    ))
}

/// List the tenant's suites.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid limit.
#[utoipa::path(post, path = "/api/testing/suites/list", tag = "testing", params(TenantHeader),
    request_body = ListSuitesRequest,
    responses((status = 200, description = "Suites", body = ListSuitesResponse)))]
pub async fn list_suites_route(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ListSuitesRequest>, JsonRejection>,
) -> Result<Json<ListSuitesResponse>, AppError> {
    let req = parse_body(payload)?;
    let suites = list_suites(&state.pool, tenant.as_str(), req.limit).await?;
    Ok(Json(ListSuitesResponse { suites }))
}

/// Delete a suite and its run history.
///
/// # Errors
///
/// `suite_not_found` (404) or `AppError::BadRequest`.
#[utoipa::path(post, path = "/api/testing/suites/delete", tag = "testing", params(TenantHeader),
    request_body = SuiteIdRequest,
    responses((status = 200, description = "Deleted"), (status = 404, description = "Not found")))]
pub async fn delete_suite_route(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SuiteIdRequest>, JsonRejection>,
) -> Result<Json<serde_json::Value>, AppError> {
    let req = parse_body(payload)?;
    delete_suite(&state.pool, tenant.as_str(), &req.id).await?;
    Ok(Json(serde_json::json!({"deleted": true})))
}

/// Add one step to a suite DAG.
///
/// # Errors
///
/// `suite_not_found` (404), `step_exists` (409), `AppError::BadRequest` for a DAG/option error.
#[utoipa::path(post, path = "/api/testing/suites/steps/add", tag = "testing", params(TenantHeader),
    request_body = SuiteStepRequest,
    responses((status = 201, description = "Step added", body = Suite),
        (status = 400, description = "Invalid step or DAG"), (status = 404, description = "Suite not found"),
        (status = 409, description = "Step exists")))]
pub async fn add_step_route(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SuiteStepRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Suite>), AppError> {
    let req = parse_body(payload)?;
    let suite = add_step(&state.pool, tenant.as_str(), &req).await?;
    Ok((StatusCode::CREATED, Json(suite)))
}

/// Replace one suite step by id.
///
/// # Errors
///
/// `suite_not_found`, `step_not_found` (404) or `AppError::BadRequest`.
#[utoipa::path(post, path = "/api/testing/suites/steps/update", tag = "testing", params(TenantHeader),
    request_body = SuiteStepRequest,
    responses((status = 200, description = "Step updated", body = Suite),
        (status = 400, description = "Invalid step or DAG"), (status = 404, description = "Not found")))]
pub async fn update_step_route(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SuiteStepRequest>, JsonRejection>,
) -> Result<Json<Suite>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(update_step(&state.pool, tenant.as_str(), &req).await?))
}

/// Remove one suite step when nothing depends on it.
///
/// # Errors
///
/// `suite_not_found`, `step_not_found` (404), `step_has_dependents` (409).
#[utoipa::path(post, path = "/api/testing/suites/steps/remove", tag = "testing", params(TenantHeader),
    request_body = RemoveStepRequest,
    responses((status = 200, description = "Step removed", body = Suite),
        (status = 404, description = "Not found"), (status = 409, description = "Dependents exist")))]
pub async fn remove_step_route(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<RemoveStepRequest>, JsonRejection>,
) -> Result<Json<Suite>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(remove_step(&state.pool, tenant.as_str(), &req).await?))
}

/// Execute a suite: create a run and enqueue ready root step jobs.
///
/// # Errors
///
/// `suite_not_found`, `workspace_not_found` (404), `AppError::BadRequest` for an empty/invalid
/// suite.
#[utoipa::path(post, path = "/api/testing/suites/execute", tag = "testing", params(TenantHeader),
    request_body = SuiteIdRequest,
    responses((status = 202, description = "Suite run started", body = SuiteRunView),
        (status = 400, description = "Invalid suite"), (status = 404, description = "Not found")))]
pub async fn execute_suite_route(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SuiteIdRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<SuiteRunView>), AppError> {
    let req = parse_body(payload)?;
    let run = execute_suite(&state, &tenant, &req.id).await?;
    Ok((StatusCode::ACCEPTED, Json(run)))
}

/// Read one suite run.
///
/// # Errors
///
/// `suite_run_not_found` (404) or `AppError::BadRequest`.
#[utoipa::path(post, path = "/api/testing/suites/runs/get", tag = "testing", params(TenantHeader),
    request_body = RunIdRequest,
    responses((status = 200, description = "Suite run", body = SuiteRunView),
        (status = 404, description = "Not found")))]
pub async fn run_get(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<RunIdRequest>, JsonRejection>,
) -> Result<Json<SuiteRunView>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        get_run(&state.pool, tenant.as_str(), &req.run_id).await?,
    ))
}

/// Advance a suite run: poll step jobs, enqueue ready steps, block dependents, finalize.
///
/// # Errors
///
/// `suite_run_not_found` (404) or `AppError::BadRequest`.
#[utoipa::path(post, path = "/api/testing/suites/runs/advance", tag = "testing", params(TenantHeader),
    request_body = RunIdRequest,
    responses((status = 200, description = "Advanced suite run", body = SuiteRunView),
        (status = 404, description = "Not found")))]
pub async fn run_advance(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<RunIdRequest>, JsonRejection>,
) -> Result<Json<SuiteRunView>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(advance_run(&state, &tenant, &req.run_id).await?))
}

/// List suite run history.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid id/limit.
#[utoipa::path(post, path = "/api/testing/suites/history", tag = "testing", params(TenantHeader),
    request_body = SuiteHistoryRequest,
    responses((status = 200, description = "Suite run history", body = SuiteHistoryResponse)))]
pub async fn suite_history(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SuiteHistoryRequest>, JsonRejection>,
) -> Result<Json<SuiteHistoryResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(history(&state.pool, tenant.as_str(), &req).await?))
}

/// Aggregate metrics over a suite's latest runs.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid suite id/limit.
#[utoipa::path(post, path = "/api/testing/suites/metrics", tag = "testing", params(TenantHeader),
    request_body = SuiteMetricsRequest,
    responses((status = 200, description = "Suite metrics", body = SuiteMetrics)))]
pub async fn suite_metrics(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SuiteMetricsRequest>, JsonRejection>,
) -> Result<Json<SuiteMetrics>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(metrics(&state.pool, tenant.as_str(), &req).await?))
}

// ─────────────────────────────────────────────────────────────────────────────
// History
// ─────────────────────────────────────────────────────────────────────────────

/// Record an explicit test run with named case outcomes.
///
/// # Errors
///
/// `AppError::BadRequest` for invalid fields, `workspace_not_found` (404) and
/// `AppError::Database`.
#[utoipa::path(post, path = "/api/testing/history/record", tag = "testing", params(TenantHeader),
    request_body = RecordRunRequest,
    responses((status = 201, description = "Test run recorded", body = TestRunDetail),
        (status = 400, description = "Invalid request"), (status = 404, description = "Workspace or job not found")))]
pub async fn history_record(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<RecordRunRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<TestRunDetail>), AppError> {
    let req = parse_body(payload)?;
    let detail = engine::history::record_run(&state.pool, tenant.as_str(), &req).await?;
    Ok((StatusCode::CREATED, Json(detail)))
}

/// Ingest a terminal test/check job's structured result into history.
///
/// # Errors
///
/// `AppError::BadRequest` for invalid fields or no test report, `job_not_terminal` (409),
/// `workspace_not_found` / `AppError::NotFound` (404).
#[utoipa::path(post, path = "/api/testing/history/ingest", tag = "testing", params(TenantHeader),
    request_body = IngestJobRequest,
    responses((status = 200, description = "Test run ingested", body = TestRunDetail),
        (status = 400, description = "No test report"), (status = 404, description = "Not found"),
        (status = 409, description = "Job not terminal")))]
pub async fn history_ingest(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<IngestJobRequest>, JsonRejection>,
) -> Result<Json<TestRunDetail>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::history::ingest_job(&state.pool, tenant.as_str(), &req).await?,
    ))
}

/// List test runs newest first.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid id/limit and `workspace_not_found` (404).
#[utoipa::path(post, path = "/api/testing/history/list", tag = "testing", params(TenantHeader),
    request_body = HistoryListRequest,
    responses((status = 200, description = "Test run history", body = HistoryListResponse)))]
pub async fn history_list(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<HistoryListRequest>, JsonRejection>,
) -> Result<Json<HistoryListResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::history::list_history(&state.pool, tenant.as_str(), &req).await?,
    ))
}

/// Read one test run with its case rows.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid id and `test_run_not_found` (404).
#[utoipa::path(post, path = "/api/testing/history/get", tag = "testing", params(TenantHeader),
    request_body = HistoryRunRequest,
    responses((status = 200, description = "Test run detail", body = TestRunDetail),
        (status = 404, description = "Not found")))]
pub async fn history_get(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<HistoryRunRequest>, JsonRejection>,
) -> Result<Json<TestRunDetail>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::history::get_history_run(&state.pool, tenant.as_str(), &req.run_id).await?,
    ))
}

/// Aggregate test metrics over the latest runs.
///
/// # Errors
///
/// `AppError::BadRequest` for invalid ids/limit and `workspace_not_found` (404).
#[utoipa::path(post, path = "/api/testing/metrics", tag = "testing", params(TenantHeader),
    request_body = MetricsRequest,
    responses((status = 200, description = "Test metrics", body = TestMetrics)))]
pub async fn test_metrics(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<MetricsRequest>, JsonRejection>,
) -> Result<Json<TestMetrics>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::history::metrics(&state.pool, tenant.as_str(), &req).await?,
    ))
}

/// Chronological test-run trends.
///
/// # Errors
///
/// `AppError::BadRequest` for invalid ids/limit and `workspace_not_found` (404).
#[utoipa::path(post, path = "/api/testing/trends", tag = "testing", params(TenantHeader),
    request_body = MetricsRequest,
    responses((status = 200, description = "Test trends", body = TrendsResponse)))]
pub async fn test_trends(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<MetricsRequest>, JsonRejection>,
) -> Result<Json<TrendsResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::history::trends(&state.pool, tenant.as_str(), &req).await?,
    ))
}

/// Deterministically select and prioritize tests from changed files and history.
///
/// # Errors
///
/// `AppError::BadRequest` for invalid changed files/scope and `workspace_not_found` (404).
#[utoipa::path(post, path = "/api/testing/select", tag = "testing", params(TenantHeader),
    request_body = SelectRequest,
    responses((status = 200, description = "Prioritized test selection", body = SelectResponse),
        (status = 400, description = "Invalid request"), (status = 404, description = "Workspace not found")))]
pub async fn test_select(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SelectRequest>, JsonRejection>,
) -> Result<Json<SelectResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::history::select_tests(&state, &tenant, &req).await?,
    ))
}

/// Graph impact plus impacted tests for changed files.
///
/// # Errors
///
/// `AppError::BadRequest` for invalid changed files/scope and `workspace_not_found` (404).
#[utoipa::path(post, path = "/api/testing/impact", tag = "testing", params(TenantHeader),
    request_body = ImpactRequest,
    responses((status = 200, description = "Testing impact", body = ImpactResponse),
        (status = 400, description = "Invalid request"), (status = 404, description = "Workspace not found")))]
pub async fn test_impact(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ImpactRequest>, JsonRejection>,
) -> Result<Json<ImpactResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::history::compute_impact(&state, &tenant, &req).await?,
    ))
}

/// Detect flaky tests from recorded run history.
///
/// # Errors
///
/// `AppError::BadRequest` for invalid thresholds and `workspace_not_found` (404).
#[utoipa::path(post, path = "/api/testing/flaky", tag = "testing", params(TenantHeader),
    request_body = FlakyRequest,
    responses((status = 200, description = "Flaky candidates", body = FlakyResponse),
        (status = 400, description = "Invalid request"), (status = 404, description = "Workspace not found")))]
pub async fn test_flaky(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<FlakyRequest>, JsonRejection>,
) -> Result<Json<FlakyResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::history::flaky(&state.pool, tenant.as_str(), &req).await?,
    ))
}

/// Rule-based test recommendations from bounded history.
///
/// # Errors
///
/// `AppError::BadRequest` for invalid ids/limit and `workspace_not_found` (404).
#[utoipa::path(post, path = "/api/testing/recommendations", tag = "testing", params(TenantHeader),
    request_body = RecommendationsRequest,
    responses((status = 200, description = "Recommendations", body = RecommendationsResponse),
        (status = 400, description = "Invalid request"), (status = 404, description = "Workspace not found")))]
pub async fn test_recommendations(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<RecommendationsRequest>, JsonRejection>,
) -> Result<Json<RecommendationsResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::history::recommendations(&state.pool, tenant.as_str(), &req).await?,
    ))
}

/// Parse failure lines from a bounded captured log.
///
/// # Errors
///
/// `AppError::BadRequest` for an empty log/invalid limit and `AppError::PayloadTooLarge` over
/// 512 KiB.
#[utoipa::path(post, path = "/api/testing/parse/failures", tag = "testing", params(TenantHeader),
    request_body = ParseFailuresRequest,
    responses((status = 200, description = "Parsed failures", body = ParseFailuresResponse),
        (status = 400, description = "Invalid request"), (status = 413, description = "Log too large")))]
pub async fn parse_failures_route(
    State(_state): State<AppState>,
    _tenant: TenantId,
    payload: Result<Json<ParseFailuresRequest>, JsonRejection>,
) -> Result<Json<ParseFailuresResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(parse_failures(&req)?))
}

/// Parse a JUnit/TRX/Go-test-JSON report with the runner's parser.
///
/// # Errors
///
/// `AppError::BadRequest` for an unknown format or unparseable report and
/// `AppError::PayloadTooLarge` over 1 MiB.
#[utoipa::path(post, path = "/api/testing/parse/junit", tag = "testing", params(TenantHeader),
    request_body = ParseJunitRequest,
    responses((status = 200, description = "Parsed test report", body = ParsedTestReport),
        (status = 400, description = "Invalid request or report"), (status = 413, description = "Report too large")))]
pub async fn parse_junit_route(
    State(_state): State<AppState>,
    _tenant: TenantId,
    payload: Result<Json<ParseJunitRequest>, JsonRejection>,
) -> Result<Json<ParsedTestReport>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(parse_junit(&req)?))
}

/// Parse a coverage report with the runner's pure parser.
///
/// # Errors
///
/// `AppError::BadRequest` for an unknown format and `AppError::PayloadTooLarge` over 1 MiB.
#[utoipa::path(post, path = "/api/testing/parse/coverage", tag = "testing", params(TenantHeader),
    request_body = ParseCoverageRequest,
    responses((status = 200, description = "Parsed coverage report", body = ParsedCoverage),
        (status = 400, description = "Invalid request"), (status = 413, description = "Report too large")))]
pub async fn parse_coverage_route(
    State(_state): State<AppState>,
    _tenant: TenantId,
    payload: Result<Json<ParseCoverageRequest>, JsonRejection>,
) -> Result<Json<ParsedCoverage>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(parse_coverage(&req)?))
}

// ─────────────────────────────────────────────────────────────────────────────
// Quality
// ─────────────────────────────────────────────────────────────────────────────

/// Evaluate and persist a weighted quality score for a workspace.
///
/// # Errors
///
/// `AppError::BadRequest` for invalid weights/ids, `workspace_not_found` (404),
/// `AppError::NotFound` for an explicit foreign job id.
#[utoipa::path(post, path = "/api/quality/check", tag = "quality", params(TenantHeader),
    request_body = QualityCheckRequest,
    responses((status = 200, description = "Quality check with trend", body = QualityCheckResponse),
        (status = 400, description = "Invalid request"), (status = 404, description = "Workspace or job not found")))]
pub async fn quality_check(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<QualityCheckRequest>, JsonRejection>,
) -> Result<Json<QualityCheckResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::quality::check_quality(&state, &tenant, &req).await?,
    ))
}

/// List persisted quality scores newest first.
///
/// # Errors
///
/// `AppError::BadRequest` for invalid ids/limit and `workspace_not_found` (404).
#[utoipa::path(post, path = "/api/quality/history", tag = "quality", params(TenantHeader),
    request_body = QualityHistoryRequest,
    responses((status = 200, description = "Quality score history", body = QualityHistoryResponse),
        (status = 400, description = "Invalid request"), (status = 404, description = "Workspace not found")))]
pub async fn quality_history(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<QualityHistoryRequest>, JsonRejection>,
) -> Result<Json<QualityHistoryResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::quality::history(&state.pool, tenant.as_str(), &req).await?,
    ))
}

/// Return chronological quality trend points and direction.
///
/// # Errors
///
/// `AppError::BadRequest` for invalid ids/limit and `workspace_not_found` (404).
#[utoipa::path(post, path = "/api/quality/trends", tag = "quality", params(TenantHeader),
    request_body = QualityHistoryRequest,
    responses((status = 200, description = "Quality trends", body = QualityTrendsResponse),
        (status = 400, description = "Invalid request"), (status = 404, description = "Workspace not found")))]
pub async fn quality_trends(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<QualityHistoryRequest>, JsonRejection>,
) -> Result<Json<QualityTrendsResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::quality::trends(&state.pool, tenant.as_str(), &req).await?,
    ))
}
