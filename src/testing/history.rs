//! Test run history, metrics, trends, deterministic selection/impact prioritization, flaky
//! detection and rule-based recommendations.
//!
//! History is tenant- and workspace-scoped. Two kinds of rows exist:
//!
//! * `recorded` runs carry every named case status (so passes and failures are both evidence);
//! * `job` runs are ingested from a terminal test/check job's `result.tests` and
//!   `result.coverage`. Those reports name only failures, so `cases_complete = false`; absence
//!   of a case in a job run is never read as a pass. Flaky detection only counts statuses that
//!   were actually recorded.

use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgPool;
use utoipa::ToSchema;

use crate::AppState;
use crate::domain::{JobKind, JobStatus};
use crate::error::AppError;
use crate::intelligence::impact::{self, ImpactReport};
use crate::store;
use crate::tenant::TenantId;
use crate::{workspace_store, workspace_view};

/// Default number of history runs returned or analysed.
const DEFAULT_RUN_LIMIT: u32 = 50;
/// Largest run page / analysis window.
const MAX_RUN_LIMIT: u32 = 200;
/// Most case rows returned by one history-load query.
const MAX_CASE_ROWS: i64 = 5_000;
/// Most explicit case rows one record request may carry.
const MAX_RECORD_CASES: usize = 500;
/// Most changed files one selection/impact request may carry.
const MAX_CHANGED_FILES: usize = 500;
/// Longest case name.
const MAX_CASE_NAME_BYTES: usize = 500;
/// Longest failure message.
const MAX_CASE_MESSAGE_BYTES: usize = 2_000;
/// Default flaky minimum run count.
const DEFAULT_FLAKY_MIN_RUNS: u32 = 3;
/// Default recommendation limit.
const DEFAULT_RECOMMENDATION_LIMIT: u32 = 20;
/// Largest recommendation limit.
const MAX_RECOMMENDATION_LIMIT: u32 = 50;
/// Runs considered by selection prioritization.
const SELECTION_HISTORY_RUNS: u32 = 50;
/// Runs considered by recommendations.
const RECOMMENDATION_HISTORY_RUNS: u32 = 50;
/// Runs considered by flaky detection.
const FLAKY_HISTORY_RUNS: u32 = 200;
/// Threshold (ms) above which the average run duration triggers a recommendation.
const SLOW_RUN_AVG_MS: f64 = 300_000.0;
/// Coverage percentage below which a recommendation fires.
const LOW_COVERAGE_PERCENT: f64 = 80.0;

// ─────────────────────────────────────────────────────────────────────────────
// DTOs
// ─────────────────────────────────────────────────────────────────────────────

/// One case status supplied when recording a run.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RecordCase {
    /// Test name (`suite::test`, `class::method`, ...).
    pub name: String,
    /// `passed`, `failed` or `skipped`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Request body of `POST /api/testing/history/record`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RecordRunRequest {
    pub workspace_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// `passed`, `failed`, `cancelled` or `not_run`; omitted derives from the cases (a run with
    /// zero executed cases derives `not_run`, never `passed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_percent: Option<f64>,
    pub cases: Vec<RecordCase>,
}

/// Request body of `POST /api/testing/history/ingest`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct IngestJobRequest {
    pub workspace_id: String,
    pub job_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// One stored test run.
#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct TestRunOut {
    pub id: String,
    pub workspace_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    /// `job` or `recorded`.
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// `passed`, `failed`, `cancelled` or `not_run`.
    pub status: String,
    pub total: i32,
    pub passed: i32,
    pub failed: i32,
    pub skipped: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<i64>,
    /// Whether the run carried a machine test report or explicit cases.
    pub reported: bool,
    /// Whether every case's status was recorded (false for job-ingested runs that name only
    /// failures).
    pub cases_complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_percent: Option<f64>,
    /// Whether the run's job built only a part of the tree. Such a run says nothing about the rest.
    pub partial: bool,
    /// What the job was limited to: `build_scope` of its result.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_scope: Option<Value>,
    pub created_at: String,
}

/// One case row returned with a run.
#[derive(Debug, Serialize, ToSchema)]
pub struct TestCaseOut {
    pub name: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// A run with its case rows.
#[derive(Debug, Serialize, ToSchema)]
pub struct TestRunDetail {
    #[serde(flatten)]
    pub run: TestRunOut,
    pub cases: Vec<TestCaseOut>,
}

/// Request body reading history list.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HistoryListRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// Response listing test runs.
#[derive(Debug, Serialize, ToSchema)]
pub struct HistoryListResponse {
    pub runs: Vec<TestRunOut>,
}

/// Request body reading one run.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HistoryRunRequest {
    pub run_id: String,
}

/// Request body for metrics/trends.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MetricsRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// Aggregate test metrics over a bounded run window.
#[derive(Debug, Serialize, ToSchema)]
pub struct TestMetrics {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    pub runs: usize,
    pub passed_runs: usize,
    pub failed_runs: usize,
    pub cancelled_runs: usize,
    /// Runs that executed zero test cases; never counted as passed.
    pub not_run_runs: usize,
    /// Runs that covered only a part of the tree; they are in the other counts too.
    pub partial_runs: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pass_rate: Option<f64>,
    pub total_cases: i64,
    pub passed_cases: i64,
    pub failed_cases: i64,
    pub skipped_cases: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub case_pass_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avg_duration_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_coverage_percent: Option<f64>,
    /// Coverage of a run limited to packages or test targets is in neither coverage number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avg_coverage_percent: Option<f64>,
}

/// One trend point.
#[derive(Debug, Serialize, ToSchema)]
pub struct TrendPoint {
    pub run_id: String,
    pub created_at: String,
    pub status: String,
    pub total: i32,
    pub passed: i32,
    pub failed: i32,
    pub skipped: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pass_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_percent: Option<f64>,
    /// Whether the run covered only a part of the tree.
    pub partial: bool,
}

/// Response of test trends.
#[derive(Debug, Serialize, ToSchema)]
pub struct TrendsResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    pub points: Vec<TrendPoint>,
}

/// Request body of selection/impact.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SelectRequest {
    pub workspace_id: String,
    pub changed_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
}

/// Request body of the impact endpoint (same scope, no selection limit).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ImpactRequest {
    pub workspace_id: String,
    pub changed_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
}

/// Serialisable view of `coding.impact/1`.
#[derive(Debug, Serialize, ToSchema)]
pub struct ImpactView {
    pub schema: String,
    pub changed_paths: Vec<String>,
    pub affected: ImpactAffectedView,
    pub counts: ImpactCountsView,
    pub truncated: bool,
    pub digest: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ImpactAffectedView {
    pub files: Vec<String>,
    pub symbols: Vec<String>,
    pub components: Vec<String>,
    pub routes: Vec<String>,
    pub tests: Vec<String>,
    pub scenarios: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ImpactCountsView {
    pub changed_paths: usize,
    pub files: usize,
    pub symbols: usize,
    pub components: usize,
    pub routes: usize,
    pub tests: usize,
    pub scenarios: usize,
}

impl From<&ImpactReport> for ImpactView {
    fn from(report: &ImpactReport) -> Self {
        Self {
            schema: report.schema.clone(),
            changed_paths: report.changed_paths.clone(),
            affected: ImpactAffectedView {
                files: report.affected.files.clone(),
                symbols: report.affected.symbols.clone(),
                components: report.affected.components.clone(),
                routes: report.affected.routes.clone(),
                tests: report.affected.tests.clone(),
                scenarios: report.affected.scenarios.clone(),
            },
            counts: ImpactCountsView {
                changed_paths: report.counts.changed_paths,
                files: report.counts.files,
                symbols: report.counts.symbols,
                components: report.counts.components,
                routes: report.counts.routes,
                tests: report.counts.tests,
                scenarios: report.counts.scenarios,
            },
            truncated: report.truncated,
            digest: report.digest.clone(),
        }
    }
}

/// History of one test name, matched from recorded cases.
#[derive(Debug, Serialize, ToSchema)]
pub struct TestCaseStat {
    pub runs: i64,
    pub passed: i64,
    pub failed: i64,
    pub skipped: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_rate_percent: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_status: Option<String>,
    pub flaky: bool,
}

/// One ranked test selection entry.
#[derive(Debug, Serialize, ToSchema)]
pub struct SelectedTest {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qualified: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub graph_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Whether the test's own file is one of the changed files (or under a changed directory).
    pub direct: bool,
    /// Deterministic integer priority (higher runs first).
    pub score: i64,
    pub reasons: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub history: Option<TestCaseStat>,
}

/// Response of deterministic test selection.
#[derive(Debug, Serialize, ToSchema)]
pub struct SelectResponse {
    pub schema: String,
    pub workspace_id: String,
    pub changed_files: Vec<String>,
    pub total_impacted: usize,
    pub selected: Vec<SelectedTest>,
    pub truncated: bool,
    pub history_runs_considered: usize,
    pub impact: ImpactView,
}

/// One impacted test in the impact response.
#[derive(Debug, Serialize, ToSchema)]
pub struct ImpactedTest {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qualified: Option<String>,
    pub graph_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub direct: bool,
}

/// Response of the impact endpoint.
#[derive(Debug, Serialize, ToSchema)]
pub struct ImpactResponse {
    pub schema: String,
    pub workspace_id: String,
    pub impact: ImpactView,
    pub impacted_tests: Vec<ImpactedTest>,
    pub total_impacted: usize,
    pub truncated: bool,
}

/// Request body of flaky detection.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FlakyRequest {
    pub workspace_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_runs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// One observed case status in flaky evidence.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CaseEvidence {
    pub run_id: String,
    pub created_at: String,
    pub status: String,
}

/// One flaky test candidate.
#[derive(Debug, Serialize, ToSchema)]
pub struct FlakyTest {
    pub name: String,
    pub runs: usize,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub failure_rate_percent: f64,
    pub flips: usize,
    pub evidence: Vec<CaseEvidence>,
    pub evidence_truncated: bool,
}

/// Response of flaky detection.
#[derive(Debug, Serialize, ToSchema)]
pub struct FlakyResponse {
    pub schema: String,
    pub workspace_id: String,
    pub min_runs: u32,
    pub criteria: String,
    pub considered_cases: usize,
    pub runs_considered: usize,
    pub tests: Vec<FlakyTest>,
    pub truncated: bool,
}

/// Request body of recommendations.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RecommendationsRequest {
    pub workspace_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// One rule-based recommendation.
#[derive(Debug, Serialize, ToSchema)]
pub struct Recommendation {
    pub rule: String,
    pub severity: String,
    pub title: String,
    pub message: String,
    pub evidence: Value,
}

/// Response of recommendations.
#[derive(Debug, Serialize, ToSchema)]
pub struct RecommendationsResponse {
    pub schema: String,
    pub workspace_id: String,
    pub runs_considered: usize,
    pub recommendations: Vec<Recommendation>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Stored history loading
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct CaseRow {
    pub(crate) run_id: String,
    pub(crate) name: String,
    pub(crate) status: String,
}

/// A run with its case rows, chronological helpers applied by callers.
pub(crate) struct HistoryRun {
    pub run: TestRunOut,
    pub cases: Vec<CaseRow>,
}

/// The `build_scope` a job's result names: what a limited Rust run covered.
pub(crate) fn job_build_scope(result: Option<&Value>) -> Option<&Value> {
    result?.get("build_scope").filter(|scope| scope.is_object())
}

/// Whether a run was limited to packages or test targets, so its coverage is not the project's.
/// A `root` alone is where the project lives, and its coverage is the best number there is.
pub(crate) fn names_a_part(scope: &Value) -> bool {
    ["packages", "test_targets"].iter().any(|field| {
        scope
            .get(field)
            .and_then(Value::as_array)
            .is_some_and(|names| !names.is_empty())
    })
}

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

fn clamp_i32(value: usize) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

fn workspace_not_found(id: &str) -> AppError {
    AppError::coded(
        StatusCode::NOT_FOUND,
        "workspace_not_found",
        format!("workspace {id}"),
    )
}

fn validate_workspace_id(workspace_id: &str) -> Result<(), AppError> {
    crate::domain::validate_uuid(workspace_id, "workspace_id")
        .map_err(|error| AppError::BadRequest(error.message))
}

async fn ensure_workspace(pool: &PgPool, tenant: &str, workspace_id: &str) -> Result<(), AppError> {
    validate_workspace_id(workspace_id)?;
    if !workspace_store::exists(pool, tenant, workspace_id).await? {
        return Err(workspace_not_found(workspace_id));
    }
    Ok(())
}

fn validate_case_count(count: usize) -> Result<(), AppError> {
    if count == 0 || count > MAX_RECORD_CASES {
        return Err(AppError::BadRequest(format!(
            "cases must carry 1..={MAX_RECORD_CASES} entries"
        )));
    }
    Ok(())
}

fn validate_limit(limit: Option<u32>, default: u32) -> Result<i64, AppError> {
    let limit = limit.unwrap_or(default);
    if limit == 0 || limit > MAX_RUN_LIMIT {
        return Err(AppError::BadRequest(format!(
            "limit must be 1..={MAX_RUN_LIMIT}"
        )));
    }
    Ok(i64::from(limit))
}

async fn load_runs(
    pool: &PgPool,
    tenant: &str,
    workspace_id: Option<&str>,
    limit: i64,
) -> Result<Vec<TestRunOut>, AppError> {
    let rows: Vec<TestRunOut> = sqlx::query_as(
        r#"
        SELECT id::text AS id, workspace_id::text AS workspace_id, job_id::text AS job_id,
               source, label, status, total, passed, failed, skipped, duration_ms, reported,
               cases_complete, coverage_percent, build_scope,
               coalesce((build_scope->>'partial')::boolean, false) AS partial,
               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at
        FROM test_runs
        WHERE tenant_id = $1 AND ($2::uuid IS NULL OR workspace_id = $2::uuid)
        ORDER BY created_at DESC, seq DESC
        LIMIT $3
        "#,
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

async fn load_case_rows(
    pool: &PgPool,
    tenant: &str,
    workspace_id: Option<&str>,
    limit: i64,
) -> Result<Vec<CaseRow>, AppError> {
    let rows: Vec<CaseRow> = sqlx::query_as(
        r"
        SELECT c.run_id::text AS run_id, c.name, c.status
        FROM test_cases c
        JOIN test_runs r ON r.id = c.run_id AND r.tenant_id = c.tenant_id
        WHERE c.tenant_id = $1
          AND c.run_id IN (
              SELECT id FROM test_runs
              WHERE tenant_id = $1 AND ($2::uuid IS NULL OR workspace_id = $2::uuid)
              ORDER BY created_at DESC, seq DESC
              LIMIT $3
          )
        ORDER BY r.created_at ASC, r.seq ASC, c.id ASC
        LIMIT $4
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(limit)
    .bind(MAX_CASE_ROWS)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

async fn load_history(
    pool: &PgPool,
    tenant: &str,
    workspace_id: Option<&str>,
    limit: i64,
) -> Result<Vec<HistoryRun>, AppError> {
    let runs = load_runs(pool, tenant, workspace_id, limit).await?;
    let cases = load_case_rows(pool, tenant, workspace_id, limit).await?;
    let mut by_run: BTreeMap<String, Vec<CaseRow>> = BTreeMap::new();
    for case in cases {
        by_run.entry(case.run_id.clone()).or_default().push(case);
    }
    let mut out = Vec::with_capacity(runs.len());
    for run in runs {
        let cases = by_run.remove(&run.id).unwrap_or_default();
        out.push(HistoryRun { run, cases });
    }
    Ok(out)
}

// ─────────────────────────────────────────────────────────────────────────────
// Write endpoints: record + ingest
// ─────────────────────────────────────────────────────────────────────────────

fn normalize_case_status(status: &str) -> Result<&'static str, AppError> {
    match status {
        "passed" => Ok("passed"),
        "failed" => Ok("failed"),
        "skipped" => Ok("skipped"),
        other => Err(AppError::BadRequest(format!(
            "case status {other:?} must be passed, failed or skipped"
        ))),
    }
}

async fn load_run_detail(
    pool: &PgPool,
    tenant: &str,
    run_id: &str,
) -> Result<TestRunDetail, AppError> {
    let run: Option<TestRunOut> = sqlx::query_as(
        r#"
        SELECT id::text AS id, workspace_id::text AS workspace_id, job_id::text AS job_id,
               source, label, status, total, passed, failed, skipped, duration_ms, reported,
               cases_complete, coverage_percent, build_scope,
               coalesce((build_scope->>'partial')::boolean, false) AS partial,
               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at
        FROM test_runs
        WHERE tenant_id = $1 AND id = $2::uuid
        "#,
    )
    .bind(tenant)
    .bind(run_id)
    .fetch_optional(pool)
    .await?;
    let Some(run) = run else {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "test_run_not_found",
            format!("test run {run_id} was not found"),
        ));
    };
    let cases: Vec<(String, String, Option<i64>, Option<String>)> = sqlx::query_as(
        r"
        SELECT name, status, duration_ms, message
        FROM test_cases
        WHERE tenant_id = $1 AND run_id = $2::uuid
        ORDER BY id
        LIMIT 1000
        ",
    )
    .bind(tenant)
    .bind(run_id)
    .fetch_all(pool)
    .await?;
    Ok(TestRunDetail {
        run,
        cases: cases
            .into_iter()
            .map(|(name, status, duration_ms, message)| TestCaseOut {
                name,
                status,
                duration_ms,
                message,
            })
            .collect(),
    })
}

/// Record an explicit test run with named case outcomes.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid workspace, job id, job workspace mismatch, case,
/// status or count, `workspace_not_found` / `AppError::NotFound` for a missing target,
/// `AppError::Conflict` (409) when a run is already recorded for the job, and
/// `AppError::Database`.
#[allow(clippy::too_many_lines)] // reason: one linear validation then transaction over cases.
pub(crate) async fn record_run(
    pool: &PgPool,
    tenant: &str,
    req: &RecordRunRequest,
) -> Result<TestRunDetail, AppError> {
    ensure_workspace(pool, tenant, &req.workspace_id).await?;
    validate_case_count(req.cases.len())?;
    let mut build_scope: Option<Value> = None;
    if let Some(job_id) = &req.job_id {
        crate::domain::validate_uuid(job_id, "job_id")
            .map_err(|error| AppError::BadRequest(error.message))?;
        let job = store::get_job(pool, tenant, job_id).await?;
        let request_workspace = req.workspace_id.to_ascii_lowercase();
        if job.workspace_id.as_deref() != Some(request_workspace.as_str()) {
            return Err(AppError::BadRequest(format!(
                "job {job_id} belongs to workspace {}, not {}",
                job.workspace_id.as_deref().unwrap_or("(none)"),
                req.workspace_id
            )));
        }
        build_scope = job_build_scope(job.result.as_ref()).cloned();
    }
    if let Some(duration) = req.duration_ms
        && !(0..=604_800_000).contains(&duration)
    {
        return Err(AppError::BadRequest(
            "duration_ms must be 0..=604800000".to_owned(),
        ));
    }
    if let Some(coverage) = req.coverage_percent
        && !coverage.is_finite()
    {
        return Err(AppError::BadRequest(
            "coverage_percent must be a finite number".to_owned(),
        ));
    }
    if let Some(coverage) = req.coverage_percent
        && !(0.0..=100.0).contains(&coverage)
    {
        return Err(AppError::BadRequest(
            "coverage_percent must be 0..=100".to_owned(),
        ));
    }
    let label = match &req.label {
        Some(label) if label.len() > 200 => {
            return Err(AppError::BadRequest(
                "label must be at most 200 bytes".to_owned(),
            ));
        }
        other => other.clone(),
    };
    let mut names = BTreeSet::new();
    // Bounded even though the count was validated above: the capacity never derives from an
    // unclamped request value.
    let mut cases = Vec::with_capacity(req.cases.len().min(MAX_RECORD_CASES));
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut skipped = 0usize;
    for case in &req.cases {
        let name = case.name.trim();
        if name.is_empty() || name.len() > MAX_CASE_NAME_BYTES {
            return Err(AppError::BadRequest(format!(
                "case name must be 1..={MAX_CASE_NAME_BYTES} bytes"
            )));
        }
        if !names.insert(name.to_owned()) {
            return Err(AppError::BadRequest(format!(
                "duplicate case name {name:?} in one run"
            )));
        }
        let status = normalize_case_status(&case.status)?;
        if let Some(duration) = case.duration_ms
            && !(0..=604_800_000).contains(&duration)
        {
            return Err(AppError::BadRequest(
                "case duration_ms must be 0..=604800000".to_owned(),
            ));
        }
        let message = match &case.message {
            Some(message) if message.len() > MAX_CASE_MESSAGE_BYTES => Some(
                crate::intelligence::truncate(message, MAX_CASE_MESSAGE_BYTES),
            ),
            other => other.clone(),
        };
        match status {
            "passed" => passed += 1,
            "failed" => failed += 1,
            _ => skipped += 1,
        }
        cases.push((name.to_owned(), status, case.duration_ms, message));
    }
    // A run that executed nothing is not a pass: all-skipped or zero passed cases derives
    // `not_run`, and an explicit `passed` over it is refused.
    let derived = if failed > 0 {
        "failed"
    } else if passed == 0 {
        "not_run"
    } else {
        "passed"
    };
    let status = match req.status.as_deref() {
        None => derived.to_owned(),
        Some("passed") if failed > 0 => {
            return Err(AppError::BadRequest(
                "status passed conflicts with failed cases".to_owned(),
            ));
        }
        Some("passed") if passed == 0 => {
            return Err(AppError::BadRequest(
                "status passed conflicts with no executed test cases".to_owned(),
            ));
        }
        Some("passed") => "passed".to_owned(),
        Some("not_run") if failed > 0 || passed > 0 => {
            return Err(AppError::BadRequest(
                "status not_run conflicts with executed cases".to_owned(),
            ));
        }
        Some("not_run") => "not_run".to_owned(),
        Some("failed") => "failed".to_owned(),
        Some("cancelled") => "cancelled".to_owned(),
        Some(other) => {
            return Err(AppError::BadRequest(format!(
                "status {other:?} must be passed, failed, cancelled or not_run"
            )));
        }
    };
    let total = cases.len();
    let mut tx = pool.begin().await?;
    let inserted = sqlx::query_scalar::<_, String>(
        r"
        INSERT INTO test_runs
            (tenant_id, workspace_id, job_id, source, label, status, total, passed, failed,
             skipped, duration_ms, reported, cases_complete, coverage_percent, meta, build_scope)
        VALUES ($1, $2::uuid, $3::uuid, 'recorded', $4, $5, $6, $7, $8, $9, $10, true, true, $11, $12, $13)
        RETURNING id::text
        ",
    )
    .bind(tenant)
    .bind(&req.workspace_id)
    .bind(req.job_id.as_deref())
    .bind(&label)
    .bind(&status)
    .bind(clamp_i32(total))
    .bind(clamp_i32(passed))
    .bind(clamp_i32(failed))
    .bind(clamp_i32(skipped))
    .bind(req.duration_ms)
    .bind(req.coverage_percent)
    .bind(json!({"recorded": true}))
    .bind(build_scope)
    .fetch_one(&mut *tx)
    .await;
    let run_id = match inserted {
        Ok(run_id) => run_id,
        Err(error) => {
            if let sqlx::Error::Database(db) = &error
                && db.code().as_deref() == Some("23505")
            {
                return Err(AppError::Conflict(format!(
                    "a test run is already recorded for job {}",
                    req.job_id.as_deref().unwrap_or_default()
                )));
            }
            return Err(AppError::Database(error));
        }
    };
    for (name, case_status, duration_ms, message) in &cases {
        sqlx::query(
            "INSERT INTO test_cases (run_id, tenant_id, workspace_id, name, status, duration_ms, message) VALUES ($1::uuid, $2, $3::uuid, $4, $5, $6, $7)",
        )
        .bind(&run_id)
        .bind(tenant)
        .bind(&req.workspace_id)
        .bind(name)
        .bind(case_status)
        .bind(duration_ms)
        .bind(message)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    load_run_detail(pool, tenant, &run_id).await
}

#[derive(Debug, Deserialize)]
struct JobTestsResult {
    #[serde(default)]
    tests: Vec<JobTestReport>,
    #[serde(default)]
    coverage: Option<JobCoverageResult>,
}

#[derive(Debug, Deserialize)]
struct JobTestReport {
    #[serde(default)]
    total: usize,
    #[serde(default)]
    passed: usize,
    #[serde(default)]
    failed: usize,
    #[serde(default)]
    skipped: usize,
    #[serde(default)]
    failures: Vec<JobTestFailure>,
}

#[derive(Debug, Deserialize)]
struct JobTestFailure {
    #[serde(default)]
    name: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    message: String,
}

#[derive(Debug, Deserialize)]
struct JobCoverageResult {
    #[serde(default)]
    computed: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    totals: Option<JobCoverageTotals>,
}

#[derive(Debug, Deserialize)]
struct JobCoverageTotals {
    #[serde(default)]
    lines: Option<JobCoverageMetric>,
}

#[derive(Debug, Deserialize)]
struct JobCoverageMetric {
    #[serde(default)]
    percent: Option<f64>,
}

/// Ingest a terminal test/check job's structured result into test history.
///
/// # Errors
///
/// `workspace_not_found`, `AppError::NotFound` for a missing job, `job_not_terminal` (409) while
/// the job is queued/running, `no_test_report` (400) when the result carries no `tests[]`, and
/// `AppError::Database`.
#[allow(clippy::too_many_lines)] // reason: one linear validation and transaction over reports.
pub(crate) async fn ingest_job(
    pool: &PgPool,
    tenant: &str,
    req: &IngestJobRequest,
) -> Result<TestRunDetail, AppError> {
    ensure_workspace(pool, tenant, &req.workspace_id).await?;
    crate::domain::validate_uuid(&req.job_id, "job_id")
        .map_err(|error| AppError::BadRequest(error.message))?;
    let job = store::get_job(pool, tenant, &req.job_id).await?;
    if !matches!(job.kind, JobKind::Test | JobKind::Check) {
        return Err(AppError::BadRequest(format!(
            "job {} is kind {}; only test and check jobs carry test reports",
            job.id,
            job.kind.as_str()
        )));
    }
    if matches!(job.status, JobStatus::Queued | JobStatus::Running) {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "job_not_terminal",
            format!(
                "job {id} is still {status}",
                id = job.id,
                status = job.status.as_str()
            ),
        ));
    }
    let Some(result) = job.result.as_ref() else {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "no_test_report",
            format!("job {id} has no result to ingest", id = job.id),
        ));
    };
    let existing: Option<String> = sqlx::query_scalar(
        "SELECT id::text FROM test_runs WHERE tenant_id = $1 AND job_id = $2::uuid",
    )
    .bind(tenant)
    .bind(&req.job_id)
    .fetch_optional(pool)
    .await?;
    if let Some(existing) = existing {
        return load_run_detail(pool, tenant, &existing).await;
    }
    let report: JobTestsResult = serde_json::from_value(result.clone()).map_err(|error| {
        AppError::coded(
            StatusCode::BAD_REQUEST,
            "no_test_report",
            format!(
                "job {id} result is not a test result shape: {error}",
                id = job.id
            ),
        )
    })?;
    if report.tests.is_empty() {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "no_test_report",
            format!(
                "job {} result carries no tests[] reports; nothing can be recorded",
                job.id
            ),
        ));
    }
    let mut total = 0usize;
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut skipped = 0usize;
    let mut cases: Vec<(String, String)> = Vec::new();
    let mut truncated_cases = false;
    for item in &report.tests {
        total = total.saturating_add(item.total);
        passed = passed.saturating_add(item.passed);
        failed = failed.saturating_add(item.failed);
        skipped = skipped.saturating_add(item.skipped);
        for failure in &item.failures {
            let raw_name = if failure.name.trim().is_empty() {
                failure.path.as_deref().unwrap_or("unnamed failure")
            } else {
                failure.name.trim()
            };
            let name = crate::intelligence::truncate(raw_name, MAX_CASE_NAME_BYTES);
            if name.is_empty() {
                continue;
            }
            if cases.len() >= MAX_RECORD_CASES {
                truncated_cases = true;
                break;
            }
            let message = crate::intelligence::truncate(&failure.message, MAX_CASE_MESSAGE_BYTES);
            cases.push((name, message));
        }
        if truncated_cases {
            break;
        }
    }
    let status = if failed > 0 {
        "failed"
    } else {
        match job.status {
            JobStatus::Succeeded if passed == 0 => "not_run",
            JobStatus::Succeeded => "passed",
            JobStatus::Cancelled => "cancelled",
            _ => "failed",
        }
    };
    let coverage_percent = report.coverage.as_ref().and_then(|coverage| {
        if coverage.computed {
            coverage
                .totals
                .as_ref()
                .and_then(|totals| totals.lines.as_ref())
                .and_then(|lines| lines.percent)
        } else {
            None
        }
    });
    let label = match &req.label {
        Some(label) if label.len() > 200 => {
            return Err(AppError::BadRequest(
                "label must be at most 200 bytes".to_owned(),
            ));
        }
        Some(label) => Some(label.clone()),
        None => Some(format!("job {id}", id = job.id)),
    };
    let mut tx = pool.begin().await?;
    let run_id: String = sqlx::query_scalar(
        r"
        INSERT INTO test_runs
            (tenant_id, workspace_id, job_id, source, label, status, total, passed, failed,
             skipped, duration_ms, reported, cases_complete, coverage_percent, meta, build_scope)
        VALUES ($1, $2::uuid, $3::uuid, 'job', $4, $5, $6, $7, $8, $9, $10, true, false, $11, $12, $13)
        RETURNING id::text
        ",
    )
    .bind(tenant)
    .bind(&req.workspace_id)
    .bind(&job.id)
    .bind(&label)
    .bind(status)
    .bind(clamp_i32(total))
    .bind(clamp_i32(passed))
    .bind(clamp_i32(failed))
    .bind(clamp_i32(skipped))
    .bind(job.timings.duration_ms)
    .bind(coverage_percent)
    .bind(json!({
        "reports": report.tests.len(),
        "named_failures": cases.len(),
        "truncated_cases": truncated_cases,
        "coverage_error": report.coverage.as_ref().and_then(|c| c.error.clone()),
    }))
    .bind(job_build_scope(Some(result)))
    .fetch_one(&mut *tx)
    .await?;
    for (name, message) in &cases {
        sqlx::query(
            "INSERT INTO test_cases (run_id, tenant_id, workspace_id, name, status, duration_ms, message) VALUES ($1::uuid, $2, $3::uuid, $4, 'failed', NULL, $5)",
        )
        .bind(&run_id)
        .bind(tenant)
        .bind(&req.workspace_id)
        .bind(name)
        .bind(message)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    load_run_detail(pool, tenant, &run_id).await
}

// ─────────────────────────────────────────────────────────────────────────────
// Read endpoints
// ─────────────────────────────────────────────────────────────────────────────

/// List recorded/ingested runs newest first.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid workspace id/limit, `workspace_not_found` (404) and
/// `AppError::Database`.
pub(crate) async fn list_history(
    pool: &PgPool,
    tenant: &str,
    req: &HistoryListRequest,
) -> Result<HistoryListResponse, AppError> {
    if let Some(workspace_id) = &req.workspace_id {
        ensure_workspace(pool, tenant, workspace_id).await?;
    }
    let limit = validate_limit(req.limit, DEFAULT_RUN_LIMIT)?;
    let runs = load_runs(pool, tenant, req.workspace_id.as_deref(), limit).await?;
    Ok(HistoryListResponse { runs })
}

/// Read one run with its cases.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed id, `test_run_not_found` (404) and
/// `AppError::Database`.
pub(crate) async fn get_history_run(
    pool: &PgPool,
    tenant: &str,
    run_id: &str,
) -> Result<TestRunDetail, AppError> {
    crate::domain::validate_uuid(run_id, "run_id")
        .map_err(|error| AppError::BadRequest(error.message))?;
    load_run_detail(pool, tenant, run_id).await
}

#[allow(clippy::cast_precision_loss)] // reason: bounded counts and ms durations for rates.
fn compute_metrics(
    workspace_id: Option<String>,
    runs: &[HistoryRun],
) -> (TestMetrics, Vec<CaseRow>) {
    let mut passed_runs = 0usize;
    let mut failed_runs = 0usize;
    let mut cancelled_runs = 0usize;
    let mut not_run_runs = 0usize;
    let mut partial_runs = 0usize;
    let mut total_cases = 0i64;
    let mut passed_cases = 0i64;
    let mut failed_cases = 0i64;
    let mut skipped_cases = 0i64;
    let mut durations = Vec::new();
    let mut coverages = Vec::new();
    let mut latest_coverage = None;
    let mut all_cases = Vec::new();
    for history in runs {
        match history.run.status.as_str() {
            "passed" => passed_runs += 1,
            "failed" => failed_runs += 1,
            "cancelled" => cancelled_runs += 1,
            "not_run" => not_run_runs += 1,
            _ => {}
        }
        total_cases += i64::from(history.run.total);
        passed_cases += i64::from(history.run.passed);
        failed_cases += i64::from(history.run.failed);
        skipped_cases += i64::from(history.run.skipped);
        if let Some(duration) = history.run.duration_ms {
            durations.push(duration);
        }
        partial_runs += usize::from(history.run.partial);
        let whole = !history.run.build_scope.as_ref().is_some_and(names_a_part);
        if let Some(coverage) = history.run.coverage_percent.filter(|_| whole) {
            if latest_coverage.is_none() {
                latest_coverage = Some(coverage);
            }
            coverages.push(coverage);
        }
        all_cases.extend(history.cases.iter().cloned());
    }
    let terminal = passed_runs + failed_runs;
    let pass_rate = (terminal > 0).then(|| {
        round2(
            f64::from(u32::try_from(passed_runs).unwrap_or(u32::MAX)) * 100.0
                / f64::from(u32::try_from(terminal).unwrap_or(u32::MAX)),
        )
    });
    let executed_cases = total_cases.saturating_sub(skipped_cases);
    let case_pass_rate = (executed_cases > 0).then(|| {
        round2(
            f64::from(i32::try_from(passed_cases).unwrap_or(i32::MAX)) * 100.0
                / f64::from(i32::try_from(executed_cases).unwrap_or(i32::MAX)),
        )
    });
    let avg_duration_ms = (!durations.is_empty()).then(|| {
        let sum: i128 = durations.iter().map(|value| i128::from(*value)).sum();
        round2(sum as f64 / durations.len() as f64)
    });
    let avg_coverage_percent = (!coverages.is_empty())
        .then(|| round2(coverages.iter().sum::<f64>() / coverages.len() as f64));
    (
        TestMetrics {
            workspace_id,
            runs: runs.len(),
            passed_runs,
            failed_runs,
            cancelled_runs,
            not_run_runs,
            partial_runs,
            pass_rate,
            total_cases,
            passed_cases,
            failed_cases,
            skipped_cases,
            case_pass_rate,
            avg_duration_ms,
            latest_coverage_percent: latest_coverage,
            avg_coverage_percent,
        },
        all_cases,
    )
}

/// Aggregate test metrics over the latest runs.
///
/// # Errors
///
/// `AppError::BadRequest` for invalid ids/limit, `workspace_not_found` and `AppError::Database`.
pub(crate) async fn metrics(
    pool: &PgPool,
    tenant: &str,
    req: &MetricsRequest,
) -> Result<TestMetrics, AppError> {
    if let Some(workspace_id) = &req.workspace_id {
        ensure_workspace(pool, tenant, workspace_id).await?;
    }
    let limit = validate_limit(req.limit, DEFAULT_RUN_LIMIT)?;
    let history = load_history(pool, tenant, req.workspace_id.as_deref(), limit).await?;
    let (metrics, _) = compute_metrics(req.workspace_id.clone(), &history);
    Ok(metrics)
}

/// Chronological trends over the latest runs.
///
/// # Errors
///
/// `AppError::BadRequest` for invalid ids/limit, `workspace_not_found` and `AppError::Database`.
pub(crate) async fn trends(
    pool: &PgPool,
    tenant: &str,
    req: &MetricsRequest,
) -> Result<TrendsResponse, AppError> {
    if let Some(workspace_id) = &req.workspace_id {
        ensure_workspace(pool, tenant, workspace_id).await?;
    }
    let limit = validate_limit(req.limit, DEFAULT_RUN_LIMIT)?;
    let mut runs = load_runs(pool, tenant, req.workspace_id.as_deref(), limit).await?;
    runs.reverse();
    let points = runs
        .into_iter()
        .map(|run| {
            let executed = run.total.saturating_sub(run.skipped);
            let pass_rate =
                (executed > 0).then(|| round2(f64::from(run.passed) * 100.0 / f64::from(executed)));
            TrendPoint {
                run_id: run.id,
                created_at: run.created_at,
                status: run.status,
                total: run.total,
                passed: run.passed,
                failed: run.failed,
                skipped: run.skipped,
                pass_rate,
                duration_ms: run.duration_ms,
                coverage_percent: run.coverage_percent,
                partial: run.partial,
            }
        })
        .collect();
    Ok(TrendsResponse {
        workspace_id: req.workspace_id.clone(),
        points,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Selection / impact
// ─────────────────────────────────────────────────────────────────────────────

fn clean_changed_files(files: &[String]) -> Result<Vec<String>, AppError> {
    if files.is_empty() || files.len() > MAX_CHANGED_FILES {
        return Err(AppError::BadRequest(format!(
            "changed_files must carry 1..={MAX_CHANGED_FILES} entries"
        )));
    }
    let mut cleaned = BTreeSet::new();
    for raw in files {
        let trimmed = raw.trim().trim_matches('/');
        crate::workspace::validate_path(trimmed)
            .map_err(|error| AppError::BadRequest(format!("changed_files: {error}")))?;
        cleaned.insert(trimmed.to_owned());
    }
    Ok(cleaned.into_iter().collect())
}

fn path_is_direct_test(path: &str, changed: &[String]) -> bool {
    changed.iter().any(|candidate| {
        path == candidate
            || (path.len() > candidate.len()
                && path.starts_with(candidate)
                && path.as_bytes().get(candidate.len()) == Some(&b'/'))
            || (candidate.len() > path.len()
                && candidate.starts_with(path)
                && candidate.as_bytes().get(path.len()) == Some(&b'/'))
    })
}

#[derive(Debug, Clone, Default)]
struct CaseAgg {
    passed: i64,
    failed: i64,
    skipped: i64,
    last_order: i64,
    last_status: Option<String>,
}

fn aggregate_cases(history: &[HistoryRun]) -> BTreeMap<String, CaseAgg> {
    let mut out: BTreeMap<String, CaseAgg> = BTreeMap::new();
    let mut chronological: Vec<&HistoryRun> = history.iter().collect();
    chronological.reverse();
    for (order, history_run) in chronological.iter().enumerate() {
        let order = i64::try_from(order).unwrap_or(i64::MAX);
        for case in &history_run.cases {
            let entry = out.entry(case.name.clone()).or_default();
            match case.status.as_str() {
                "passed" => entry.passed += 1,
                "failed" => entry.failed += 1,
                "skipped" => entry.skipped += 1,
                _ => {}
            }
            if order >= entry.last_order {
                entry.last_order = order;
                entry.last_status = Some(case.status.clone());
            }
        }
    }
    out
}

fn case_matches_node(case_name: &str, node_name: &str) -> bool {
    let base = case_name.trim_end_matches("()");
    if base == node_name {
        return true;
    }
    let tail = base
        .rsplit("::")
        .next()
        .or_else(|| base.rsplit('.').next())
        .unwrap_or(base);
    tail == node_name
}

#[allow(clippy::cast_precision_loss)] // reason: bounded case counts for a percentage.
fn matched_stats(aggregates: &BTreeMap<String, CaseAgg>, node_name: &str) -> Option<TestCaseStat> {
    let mut passed = 0i64;
    let mut failed = 0i64;
    let mut skipped = 0i64;
    let mut last_order = -1i64;
    let mut last_status = None;
    let mut matched = false;
    for (name, agg) in aggregates {
        if !case_matches_node(name, node_name) {
            continue;
        }
        matched = true;
        passed += agg.passed;
        failed += agg.failed;
        skipped += agg.skipped;
        if agg.last_order > last_order {
            last_order = agg.last_order;
            last_status.clone_from(&agg.last_status);
        }
    }
    if !matched {
        return None;
    }
    let runs = passed + failed + skipped;
    let failure_rate_percent = (runs > 0).then(|| round2(failed as f64 * 100.0 / runs as f64));
    let flaky = runs >= i64::from(DEFAULT_FLAKY_MIN_RUNS) && passed > 0 && failed > 0;
    Some(TestCaseStat {
        runs,
        passed,
        failed,
        skipped,
        failure_rate_percent,
        last_status,
        flaky,
    })
}

#[allow(clippy::too_many_arguments)] // reason: explicit impact scope inputs.
async fn build_impact_and_nodes(
    state: &AppState,
    tenant: &TenantId,
    workspace_id: &str,
    changed: &[String],
    path_prefix: Option<&str>,
    include: &[String],
    exclude: &[String],
    languages: &[String],
) -> Result<(crate::intelligence::Graph, ImpactReport, Vec<String>), AppError> {
    let scope = crate::intelligence::Scope {
        path_prefix: path_prefix.map(str::to_owned),
        include: include.to_vec(),
        exclude: exclude.to_vec(),
        languages: languages.to_vec(),
    };
    let view =
        workspace_view::load_scoped(&state.pool, tenant.as_str(), workspace_id, &scope, |_| {
            false
        })
        .await?;
    let graph =
        crate::intelligence::build_graph(&view.tree, &scope).map_err(AppError::BadRequest)?;
    let report = impact::compute(&graph, changed);
    Ok((graph, report, changed.to_vec()))
}

/// Deterministically select and prioritize tests for changed files using graph impact and
/// bounded recorded history.
///
/// # Errors
///
/// `AppError::BadRequest` for invalid ids, changed files or scope, `workspace_not_found` (404)
/// and `AppError::Database`.
#[allow(clippy::too_many_lines)] // reason: one linear impact + history ranking pass.
pub(crate) async fn select_tests(
    state: &AppState,
    tenant: &TenantId,
    req: &SelectRequest,
) -> Result<SelectResponse, AppError> {
    validate_workspace_id(&req.workspace_id)?;
    let changed = clean_changed_files(&req.changed_files)?;
    let limit = req.limit.unwrap_or(50);
    if limit == 0 || limit > 500 {
        return Err(AppError::BadRequest("limit must be 1..=500".to_owned()));
    }
    let (graph, report, changed) = build_impact_and_nodes(
        state,
        tenant,
        &req.workspace_id,
        &changed,
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    )
    .await?;
    let node_by_id: BTreeMap<&str, &crate::intelligence::GraphNode> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let history = load_history(
        &state.pool,
        tenant.as_str(),
        Some(&req.workspace_id),
        i64::from(SELECTION_HISTORY_RUNS.min(MAX_RUN_LIMIT)),
    )
    .await?;
    let history_runs_considered = history.len();
    let aggregates = aggregate_cases(&history);
    let mut candidates: Vec<SelectedTest> = Vec::new();
    for test_id in &report.affected.tests {
        let Some(node) = node_by_id.get(test_id.as_str()) else {
            continue;
        };
        let path = node.path.clone();
        let direct = path
            .as_deref()
            .is_some_and(|candidate| path_is_direct_test(candidate, &changed));
        let history = matched_stats(&aggregates, &node.name);
        let base: i64 = if direct { 1000 } else { 500 };
        let mut reasons = vec![if direct {
            "test file matches changed_files".to_owned()
        } else {
            "affected through graph impact".to_owned()
        }];
        let mut score = base;
        if let Some(stat) = &history {
            if stat.runs > 0 {
                score += (stat.failed * 10_000 / stat.runs) / 100;
            }
            if stat.failed > 0 {
                reasons.push(format!(
                    "history: {} failure(s) in {} recorded run(s)",
                    stat.failed, stat.runs
                ));
            }
            if stat.flaky {
                score += 200;
                reasons.push(
                    "history: both passes and failures observed (flaky candidate)".to_owned(),
                );
            }
            if stat.last_status.as_deref() == Some("failed") {
                score += 50;
                reasons.push("last recorded case status was failed".to_owned());
            }
        } else {
            reasons.push("no matching case history".to_owned());
        }
        candidates.push(SelectedTest {
            name: node.name.clone(),
            qualified: node.qualified.clone(),
            graph_id: Some(node.id.clone()),
            path,
            direct,
            score,
            reasons,
            history,
        });
    }
    let total_impacted = report.affected.tests.len();
    candidates.sort_by(|left, right| {
        right
            .score
            .cmp(&left.score)
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.graph_id.cmp(&right.graph_id))
    });
    let truncated = candidates.len() > usize::try_from(limit).unwrap_or(usize::MAX);
    candidates.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    Ok(SelectResponse {
        schema: "coding.testing.selection/1".to_owned(),
        workspace_id: req.workspace_id.clone(),
        changed_files: changed,
        total_impacted,
        selected: candidates,
        truncated,
        history_runs_considered,
        impact: ImpactView::from(&report),
    })
}

/// Compute graph impact and list the impacted tests (with their history rank) for changed files.
///
/// # Errors
///
/// `AppError::BadRequest` for invalid ids, changed files or scope, `workspace_not_found` (404)
/// and `AppError::Database`.
pub(crate) async fn compute_impact(
    state: &AppState,
    tenant: &TenantId,
    req: &ImpactRequest,
) -> Result<ImpactResponse, AppError> {
    validate_workspace_id(&req.workspace_id)?;
    let changed = clean_changed_files(&req.changed_files)?;
    let (graph, report, _) = build_impact_and_nodes(
        state,
        tenant,
        &req.workspace_id,
        &changed,
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    )
    .await?;
    let node_by_id: BTreeMap<&str, &crate::intelligence::GraphNode> = graph
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let mut impacted: Vec<ImpactedTest> = report
        .affected
        .tests
        .iter()
        .filter_map(|test_id| {
            let node = node_by_id.get(test_id.as_str())?;
            Some(ImpactedTest {
                name: node.name.clone(),
                qualified: node.qualified.clone(),
                graph_id: node.id.clone(),
                path: node.path.clone(),
                direct: node
                    .path
                    .as_deref()
                    .is_some_and(|candidate| path_is_direct_test(candidate, &changed)),
            })
        })
        .collect();
    impacted.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.graph_id.cmp(&right.graph_id))
    });
    let total_impacted = impacted.len();
    let truncated = impacted.len() > 500;
    impacted.truncate(500);
    Ok(ImpactResponse {
        schema: "coding.testing.impact/1".to_owned(),
        workspace_id: req.workspace_id.clone(),
        impact: ImpactView::from(&report),
        impacted_tests: impacted,
        total_impacted,
        truncated,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Flaky detection
// ─────────────────────────────────────────────────────────────────────────────

#[allow(clippy::cast_precision_loss)] // reason: bounded run counts for a failure rate.
#[allow(clippy::too_many_lines)] // reason: one linear bounded flaky-detection pass.
fn compute_flaky(
    workspace_id: &str,
    history: &[HistoryRun],
    min_runs: u32,
    limit: u32,
) -> FlakyResponse {
    let mut chronological: Vec<&HistoryRun> = history.iter().collect();
    chronological.reverse();
    let mut by_test: BTreeMap<String, Vec<CaseEvidence>> = BTreeMap::new();
    for history_run in &chronological {
        let mut per_run: BTreeMap<String, String> = BTreeMap::new();
        for case in &history_run.cases {
            let entry = per_run
                .entry(case.name.clone())
                .or_insert_with(|| case.status.clone());
            // Failure wins when one run names the same test more than once.
            if case.status == "failed" {
                "failed".clone_into(entry);
            } else if case.status == "passed" && entry != "failed" {
                "passed".clone_into(entry);
            }
        }
        for (name, status) in per_run {
            by_test.entry(name).or_default().push(CaseEvidence {
                run_id: history_run.run.id.clone(),
                created_at: history_run.run.created_at.clone(),
                status,
            });
        }
    }
    let considered_cases = by_test.len();
    let min_runs_usize = usize::try_from(min_runs).unwrap_or(usize::MAX);
    let mut tests: Vec<FlakyTest> = Vec::new();
    for (name, evidence) in &by_test {
        let runs = evidence.len();
        let passed = evidence
            .iter()
            .filter(|item| item.status == "passed")
            .count();
        let failed = evidence
            .iter()
            .filter(|item| item.status == "failed")
            .count();
        let skipped = evidence
            .iter()
            .filter(|item| item.status == "skipped")
            .count();
        if runs < min_runs_usize || passed == 0 || failed == 0 {
            continue;
        }
        let mut flips = 0usize;
        let mut previous: Option<&str> = None;
        for item in evidence {
            if item.status == "skipped" {
                continue;
            }
            if let Some(previous_status) = previous
                && previous_status != item.status
            {
                flips += 1;
            }
            previous = Some(&item.status);
        }
        let failure_rate_percent = if runs == 0 {
            0.0
        } else {
            round2(failed as f64 * 100.0 / runs as f64)
        };
        let evidence_cap = 20usize;
        let evidence_truncated = evidence.len() > evidence_cap;
        let latest: Vec<CaseEvidence> = evidence
            .iter()
            .rev()
            .take(evidence_cap)
            .rev()
            .cloned()
            .collect();
        tests.push(FlakyTest {
            name: name.clone(),
            runs,
            passed,
            failed,
            skipped,
            failure_rate_percent,
            flips,
            evidence: latest,
            evidence_truncated,
        });
    }
    tests.sort_by(|left, right| {
        right
            .flips
            .cmp(&left.flips)
            .then_with(|| {
                right
                    .failure_rate_percent
                    .total_cmp(&left.failure_rate_percent)
            })
            .then_with(|| left.name.cmp(&right.name))
    });
    let truncated = tests.len() > usize::try_from(limit).unwrap_or(usize::MAX);
    tests.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    FlakyResponse {
        schema: "coding.testing.flaky/1".to_owned(),
        workspace_id: workspace_id.to_owned(),
        min_runs,
        criteria: format!(
            "at least {min_runs} recorded runs of the case with at least one pass and one fail"
        ),
        considered_cases,
        runs_considered: history.len(),
        tests,
        truncated,
    }
}

/// Detect flaky tests from recorded case history (bounded thresholds and explicit evidence).
///
/// # Errors
///
/// `AppError::BadRequest` for invalid ids, `min_runs` or `limit`, `workspace_not_found` and
/// `AppError::Database`.
pub(crate) async fn flaky(
    pool: &PgPool,
    tenant: &str,
    req: &FlakyRequest,
) -> Result<FlakyResponse, AppError> {
    ensure_workspace(pool, tenant, &req.workspace_id).await?;
    let min_runs = req.min_runs.unwrap_or(DEFAULT_FLAKY_MIN_RUNS);
    if !(2..=50).contains(&min_runs) {
        return Err(AppError::BadRequest("min_runs must be 2..=50".to_owned()));
    }
    let limit = req.limit.unwrap_or(50);
    if limit == 0 || limit > 100 {
        return Err(AppError::BadRequest("limit must be 1..=100".to_owned()));
    }
    let history = load_history(
        pool,
        tenant,
        Some(&req.workspace_id),
        i64::from(FLAKY_HISTORY_RUNS),
    )
    .await?;
    Ok(compute_flaky(&req.workspace_id, &history, min_runs, limit))
}

// ─────────────────────────────────────────────────────────────────────────────
// Recommendations
// ─────────────────────────────────────────────────────────────────────────────

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "high" => 0,
        "warning" => 1,
        _ => 2,
    }
}

/// Produce deterministic rule-based recommendations from bounded test history.
///
/// # Errors
///
/// `AppError::BadRequest` for invalid ids/limit, `workspace_not_found` and `AppError::Database`.
#[allow(clippy::too_many_lines)] // reason: one linear rule evaluation over the loaded history.
#[allow(clippy::cast_precision_loss)] // reason: bounded case counts for skip-rate reporting.
pub(crate) async fn recommendations(
    pool: &PgPool,
    tenant: &str,
    req: &RecommendationsRequest,
) -> Result<RecommendationsResponse, AppError> {
    ensure_workspace(pool, tenant, &req.workspace_id).await?;
    let limit = req.limit.unwrap_or(DEFAULT_RECOMMENDATION_LIMIT);
    if limit == 0 || limit > MAX_RECOMMENDATION_LIMIT {
        return Err(AppError::BadRequest(format!(
            "limit must be 1..={MAX_RECOMMENDATION_LIMIT}"
        )));
    }
    let history = load_history(
        pool,
        tenant,
        Some(&req.workspace_id),
        i64::from(RECOMMENDATION_HISTORY_RUNS),
    )
    .await?;
    let (metrics, cases) = compute_metrics(Some(req.workspace_id.clone()), &history);
    let mut recommendations: Vec<Recommendation> = Vec::new();
    if history.is_empty() {
        recommendations.push(Recommendation {
            rule: "no_history".to_owned(),
            severity: "info".to_owned(),
            title: "No test history".to_owned(),
            message:
                "Record a test run or ingest a finished test/check job to establish a baseline."
                    .to_owned(),
            evidence: json!({"runs": 0}),
        });
    } else {
        let latest = &history[0];
        if latest.run.status == "not_run" {
            recommendations.push(Recommendation {
                rule: "latest_run_not_run".to_owned(),
                severity: "high".to_owned(),
                title: "Latest test run executed no tests".to_owned(),
                message: format!(
                    "Run {} executed zero tests (total {}, skipped {}); a run that executed nothing is not a pass.",
                    latest.run.id, latest.run.total, latest.run.skipped
                ),
                evidence: json!({
                    "run_id": latest.run.id,
                    "total": latest.run.total,
                    "skipped": latest.run.skipped,
                    "created_at": latest.run.created_at,
                }),
            });
        }
        if latest.run.status == "failed" {
            recommendations.push(Recommendation {
                rule: "latest_run_failed".to_owned(),
                severity: "high".to_owned(),
                title: "Latest test run failed".to_owned(),
                message: format!(
                    "Run {} failed with {} failing of {} tests; fix or rerun it before prioritizing others.",
                    latest.run.id, latest.run.failed, latest.run.total
                ),
                evidence: json!({
                    "run_id": latest.run.id,
                    "total": latest.run.total,
                    "failed": latest.run.failed,
                    "created_at": latest.run.created_at,
                }),
            });
        }
        let flaky_report = compute_flaky(&req.workspace_id, &history, DEFAULT_FLAKY_MIN_RUNS, 20);
        if !flaky_report.tests.is_empty() {
            let names: Vec<Value> = flaky_report
                .tests
                .iter()
                .take(10)
                .map(|test| {
                    json!({
                        "name": test.name,
                        "flips": test.flips,
                        "failure_rate_percent": test.failure_rate_percent,
                        "runs": test.runs,
                    })
                })
                .collect();
            recommendations.push(Recommendation {
                rule: "flaky_tests".to_owned(),
                severity: "warning".to_owned(),
                title: "Stabilize flaky tests".to_owned(),
                message: format!(
                    "{} test(s) have both passes and failures in recorded history; address nondeterminism before trusting their verdicts.",
                    flaky_report.tests.len()
                ),
                evidence: json!({"tests": names}),
            });
        }
        let mut failure_counts: BTreeMap<String, i64> = BTreeMap::new();
        for case in &cases {
            if case.status == "failed" {
                *failure_counts.entry(case.name.clone()).or_default() += 1;
            }
        }
        let mut repeated: Vec<(String, i64)> = failure_counts
            .into_iter()
            .filter(|(_name, count)| *count >= 2)
            .collect();
        repeated.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
        if !repeated.is_empty() {
            let evidence = repeated
                .iter()
                .take(10)
                .map(|(name, count)| json!({"name": name, "failures": count}))
                .collect::<Vec<_>>();
            recommendations.push(Recommendation {
                rule: "repeated_failures".to_owned(),
                severity: "high".to_owned(),
                title: "Repeated failing tests".to_owned(),
                message: format!(
                    "{} test(s) failed in two or more recorded runs; fix the most frequent first.",
                    repeated.len()
                ),
                evidence: json!({"tests": evidence}),
            });
        }
        if let Some(pass_rate) = metrics.pass_rate
            && metrics.passed_runs + metrics.failed_runs >= 3
            && pass_rate < 80.0
        {
            recommendations.push(Recommendation {
                rule: "low_pass_rate".to_owned(),
                severity: "warning".to_owned(),
                title: "Low test-run pass rate".to_owned(),
                message: format!(
                    "Only {pass_rate}% of {} terminal test runs passed.",
                    metrics.passed_runs + metrics.failed_runs
                ),
                evidence: json!({
                    "pass_rate": pass_rate,
                    "passed_runs": metrics.passed_runs,
                    "failed_runs": metrics.failed_runs,
                }),
            });
        }
        let total_cases = metrics.total_cases;
        if total_cases >= 5 {
            let skip_rate = metrics.skipped_cases as f64 * 100.0 / total_cases as f64;
            if skip_rate > 20.0 {
                recommendations.push(Recommendation {
                    rule: "high_skip_rate".to_owned(),
                    severity: "info".to_owned(),
                    title: "High skipped-test rate".to_owned(),
                    message: format!(
                        "{:.2}% of recorded cases were skipped; review skipped tests for lost coverage.",
                        round2(skip_rate)
                    ),
                    evidence: json!({
                        "skipped_cases": metrics.skipped_cases,
                        "total_cases": total_cases,
                        "skip_rate_percent": round2(skip_rate),
                    }),
                });
            }
        }
        if let Some(avg) = metrics.avg_duration_ms
            && avg > SLOW_RUN_AVG_MS
        {
            recommendations.push(Recommendation {
                rule: "slow_runs".to_owned(),
                severity: "info".to_owned(),
                title: "Test runs are slow".to_owned(),
                message: format!(
                    "Average recorded run duration is {avg:.0} ms; consider splitting or selecting tests."
                ),
                evidence: json!({"avg_duration_ms": avg, "runs": metrics.runs}),
            });
        }
        if let Some(coverage) = metrics.latest_coverage_percent {
            if coverage < LOW_COVERAGE_PERCENT {
                recommendations.push(Recommendation {
                    rule: "low_coverage".to_owned(),
                    severity: "warning".to_owned(),
                    title: "Coverage below 80%".to_owned(),
                    message: format!(
                        "Latest recorded line coverage is {coverage}%, below the {LOW_COVERAGE_PERCENT}% rule threshold."
                    ),
                    evidence: json!({"coverage_percent": coverage}),
                });
            }
        } else if metrics.runs > 0 {
            recommendations.push(Recommendation {
                rule: "no_coverage_history".to_owned(),
                severity: "info".to_owned(),
                title: "No coverage recorded".to_owned(),
                message: "No recorded run of the whole project carries coverage; run tests with options.coverage, without packages or test_targets, and ingest the job."
                    .to_owned(),
                evidence: json!({"runs": metrics.runs}),
            });
        }
    }
    recommendations.sort_by(|left, right| {
        severity_rank(&left.severity)
            .cmp(&severity_rank(&right.severity))
            .then_with(|| left.rule.cmp(&right.rule))
    });
    recommendations.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    Ok(RecommendationsResponse {
        schema: "coding.testing.recommendations/1".to_owned(),
        workspace_id: req.workspace_id.clone(),
        runs_considered: history.len(),
        recommendations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(id: &str, status: &str) -> HistoryRun {
        HistoryRun {
            run: TestRunOut {
                id: id.to_owned(),
                workspace_id: "11111111-1111-1111-1111-111111111111".to_owned(),
                job_id: None,
                source: "recorded".to_owned(),
                label: None,
                status: status.to_owned(),
                total: 2,
                passed: if status == "passed" { 2 } else { 1 },
                failed: i32::from(status == "failed"),
                skipped: 0,
                duration_ms: Some(1000),
                reported: true,
                cases_complete: true,
                coverage_percent: None,
                partial: false,
                build_scope: None,
                created_at: "2026-01-01T00:00:00Z".to_owned(),
            },
            cases: Vec::new(),
        }
    }

    fn cases(mut history_run: HistoryRun, statuses: &[(&str, &str)]) -> HistoryRun {
        history_run.cases = statuses
            .iter()
            .map(|(name, status)| CaseRow {
                run_id: history_run.run.id.clone(),
                name: (*name).to_owned(),
                status: (*status).to_owned(),
            })
            .collect();
        history_run
    }

    #[test]
    fn record_run_rejects_more_cases_than_the_limit() {
        assert!(validate_case_count(0).is_err());
        assert!(validate_case_count(MAX_RECORD_CASES).is_ok());
        let error = validate_case_count(MAX_RECORD_CASES + 1).expect_err("over limit");
        assert!(
            matches!(error, AppError::BadRequest(ref message) if message.contains("cases must carry")),
            "unexpected error: {error:?}"
        );
    }

    #[test]
    fn ps3_coverage_of_a_package_run_is_not_the_projects() {
        let covered = |id: &str, coverage: f64, scope: Option<Value>| {
            let mut history = run(id, "passed");
            history.run.coverage_percent = Some(coverage);
            history.run.partial = scope.is_some();
            history.run.build_scope = scope;
            history
        };
        let history = [
            covered(
                "r3",
                99.0,
                Some(json!({"packages": ["alpha"], "partial": true})),
            ),
            covered(
                "r2",
                70.0,
                Some(json!({"roots": ["server"], "partial": true})),
            ),
            covered("r1", 60.0, None),
        ];
        let (metrics, _) = compute_metrics(None, &history);
        assert_eq!(metrics.runs, 3);
        assert_eq!(metrics.partial_runs, 2);
        assert_eq!(metrics.latest_coverage_percent, Some(70.0));
        assert_eq!(metrics.avg_coverage_percent, Some(65.0));
    }

    #[test]
    fn flaky_detection_requires_passes_failures_and_evidence() {
        let history = vec![
            cases(
                run("r3", "failed"),
                &[("t1", "failed"), ("stable", "passed")],
            ),
            cases(
                run("r2", "passed"),
                &[("t1", "passed"), ("stable", "passed")],
            ),
            cases(
                run("r1", "passed"),
                &[("t1", "failed"), ("stable", "passed")],
            ),
        ];
        let report = compute_flaky("ws", &history, 3, 50);
        assert_eq!(report.tests.len(), 1);
        assert_eq!(report.tests[0].name, "t1");
        assert_eq!(report.tests[0].passed, 1);
        assert_eq!(report.tests[0].failed, 2);
        assert_eq!(report.tests[0].flips, 2);
        assert_eq!(report.tests[0].evidence.len(), 3);
        let few = compute_flaky("ws", &history, 4, 50);
        assert!(few.tests.is_empty());
    }

    #[test]
    fn case_matching_covers_paths_and_suffixes() {
        assert!(case_matches_node("tests/test_x.py::test_flow", "test_flow"));
        assert!(case_matches_node("mod::tests::test_flow()", "test_flow"));
        assert!(case_matches_node("test_flow", "test_flow"));
        assert!(!case_matches_node("other", "test_flow"));
    }

    #[test]
    fn selection_prioritizes_direct_and_failing_tests() {
        let history = vec![
            cases(run("r2", "failed"), &[("test_flow", "failed")]),
            cases(run("r1", "passed"), &[("test_flow", "passed")]),
        ];
        let aggregates = aggregate_cases(&history);
        let stat = matched_stats(&aggregates, "test_flow").expect("matched");
        assert_eq!(stat.runs, 2);
        assert_eq!(stat.failed, 1);
        assert!(!stat.flaky);
        assert_eq!(stat.last_status.as_deref(), Some("failed"));
    }

    #[test]
    fn recommendations_emit_rules_from_history() {
        // Pure rule helper exercised via flaky/metrics primitives; full HTTP is tested in tests/.
        let history = vec![cases(
            run("r1", "failed"),
            &[("t1", "failed"), ("t2", "passed")],
        )];
        let report = compute_flaky("ws", &history, 3, 50);
        assert!(report.tests.is_empty());
        let (metrics, _) = compute_metrics(Some("ws".to_owned()), &history);
        assert_eq!(metrics.runs, 1);
        assert_eq!(metrics.failed_runs, 1);
    }
}
