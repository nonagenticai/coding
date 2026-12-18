//! Durable test suites: bounded DAGs of job steps, their runs, history and metrics.
//!
//! Lifecycle without a new worker kind: [`execute_suite`] snapshots the suite's steps into a run
//! and [`advance_run`] is the poll-driven driver. It reads each live step job's status, enqueues
//! steps whose dependencies all succeeded, blocks steps whose dependency failed/cancelled, and
//! finalizes the run. A run is `succeeded` only when every step job reached `succeeded`; any
//! failed, timed-out, unsupported, cancelled or blocked step fails the run (fail-fast: remaining
//! pending steps become `blocked`; already-running jobs are left to finish).

use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use utoipa::ToSchema;

use crate::AppState;
use crate::domain::{JobKind, JobOptions, JobStatus, Profile};
use crate::error::AppError;
use crate::store;
use crate::tenant::TenantId;
use crate::workspace_store;

use super::jobs::{build_step_job_request, create_execution_job};

/// Most steps one suite may hold.
pub(crate) const MAX_SUITE_STEPS: usize = 32;
/// Longest dependency chain (number of steps) a suite DAG may have.
pub(crate) const MAX_SUITE_DEPTH: usize = 8;
/// Longest step id.
const MAX_STEP_ID_BYTES: usize = 64;
/// Longest suite name.
const MAX_SUITE_NAME_BYTES: usize = 200;
/// Longest suite description.
const MAX_DESCRIPTION_BYTES: usize = 2_000;
/// Default page size for suite/run listings.
const DEFAULT_LIST_LIMIT: u32 = 50;
/// Largest page size for suite/run listings.
const MAX_LIST_LIMIT: u32 = 200;
/// Allowed step job kinds.
const STEP_KINDS: &[&str] = &["test", "check", "lint", "build"];
/// Placeholder workspace id used by pure step validation when a suite-level workspace supplies it.
const DUMMY_WORKSPACE: &str = "00000000-0000-0000-0000-000000000000";

// ─────────────────────────────────────────────────────────────────────────────
// DTOs
// ─────────────────────────────────────────────────────────────────────────────

/// One step in a suite DAG.
#[allow(clippy::struct_excessive_bools)] // reason: mirrors independent job option flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SuiteStep {
    /// Client-chosen step id, unique within the suite.
    pub id: String,
    /// Job kind: `test`, `check`, `lint` or `build`.
    pub kind: String,
    /// Workspace this step runs against; defaults to the suite has workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Toolchain profile; omitted lets the worker detect it from the tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Step ids that must succeed before this step is enqueued.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<String>,
    /// Test filter passed to the profile's test plan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_filter: Option<String>,
    /// Request coverage (test kind only).
    #[serde(default)]
    pub coverage: bool,
    /// Request the integration-test plan (test/check on java/go/csharp).
    #[serde(default)]
    pub integration: bool,
    /// Request the Go race detector (test on go).
    #[serde(default)]
    pub race: bool,
    /// Skip Rust doctests.
    #[serde(default)]
    pub skip_doc_tests: bool,
    /// Extra allowlisted build-tool args.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub build_args: Vec<String>,
    /// Job timeout in seconds, 1..=86400 (default 900).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u32>,
}

/// A suite with its current steps.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Suite {
    /// Suite id.
    pub id: String,
    /// Human name.
    pub name: String,
    /// Optional description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Default workspace for steps that do not name one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Current steps (bounded DAG).
    pub steps: Vec<SuiteStep>,
    /// Creation timestamp.
    pub created_at: String,
    /// Last update timestamp.
    pub updated_at: String,
}

/// Request body of `POST /api/testing/suites/create`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateSuiteRequest {
    /// Suite name, 1..=200 bytes after trimming.
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
}

/// Request body of `POST /api/testing/suites/update`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateSuiteRequest {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
}

/// Request body carrying one suite id.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SuiteIdRequest {
    pub id: String,
}

/// Request body listing suites.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ListSuitesRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// Response listing suites.
#[derive(Debug, Serialize, ToSchema)]
pub struct ListSuitesResponse {
    pub suites: Vec<Suite>,
}

/// Request body to add or fully replace one suite step.
#[allow(clippy::struct_excessive_bools)] // reason: mirrors the independent job option flags.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SuiteStepRequest {
    pub suite_id: String,
    pub id: String,
    /// `test`, `check`, `lint` or `build`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_filter: Option<String>,
    #[serde(default)]
    pub coverage: bool,
    #[serde(default)]
    pub integration: bool,
    #[serde(default)]
    pub race: bool,
    #[serde(default)]
    pub skip_doc_tests: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub build_args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u32>,
}

impl SuiteStepRequest {
    fn to_step(&self) -> SuiteStep {
        SuiteStep {
            id: self.id.clone(),
            kind: self.kind.clone(),
            workspace_id: self.workspace_id.clone(),
            profile: self.profile.clone(),
            depends_on: self.depends_on.clone(),
            test_filter: self.test_filter.clone(),
            coverage: self.coverage,
            integration: self.integration,
            race: self.race,
            skip_doc_tests: self.skip_doc_tests,
            build_args: self.build_args.clone(),
            timeout_seconds: self.timeout_seconds,
        }
    }
}

/// Request body to remove one suite step.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoveStepRequest {
    pub suite_id: String,
    pub id: String,
}

/// Request body carrying one suite run id.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RunIdRequest {
    pub run_id: String,
}

/// Request body listing suite run history.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SuiteHistoryRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suite_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// Request body for suite metrics.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SuiteMetricsRequest {
    pub suite_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// One step of a suite run with its current job link.
#[derive(Debug, Serialize, ToSchema)]
pub struct RunStepView {
    pub step_id: String,
    pub kind: String,
    pub depends_on: Vec<String>,
    /// `pending`, `queued`, `running`, `succeeded`, `failed`, `cancelled` or `blocked`.
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    /// Live job status from the jobs table, when a job is linked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub updated_at: String,
}

/// A suite run with step states.
#[derive(Debug, Serialize, ToSchema)]
pub struct SuiteRunView {
    pub id: String,
    pub suite_id: String,
    /// `running`, `succeeded`, `failed` or `cancelled`.
    pub status: String,
    pub steps: Vec<RunStepView>,
    pub created_at: String,
    pub updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
}

/// One run in suite history.
#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct SuiteRunSummary {
    pub id: String,
    pub suite_id: String,
    pub status: String,
    pub total_steps: i64,
    pub succeeded_steps: i64,
    pub failed_steps: i64,
    pub pending_steps: i64,
    pub blocked_steps: i64,
    pub queued_steps: i64,
    pub running_steps: i64,
    pub cancelled_steps: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<i64>,
    pub created_at: String,
    pub updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
}

/// Response of suite history.
#[derive(Debug, Serialize, ToSchema)]
pub struct SuiteHistoryResponse {
    pub runs: Vec<SuiteRunSummary>,
}

/// Aggregate metrics over the latest runs of one suite.
#[derive(Debug, Serialize, ToSchema)]
pub struct SuiteMetrics {
    pub suite_id: String,
    pub runs: usize,
    pub succeeded_runs: usize,
    pub failed_runs: usize,
    pub running_runs: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub success_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avg_duration_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p50_duration_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p95_duration_ms: Option<f64>,
    pub avg_steps_per_run: f64,
    pub step_status_counts: BTreeMap<String, i64>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Pure DAG validation and advance planning
// ─────────────────────────────────────────────────────────────────────────────

fn validate_step_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > MAX_STEP_ID_BYTES {
        return Err(format!("step id must be 1..={MAX_STEP_ID_BYTES} bytes"));
    }
    if !id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "step id {id:?} may contain only ASCII letters, digits, '-', '_' and '.'"
        ));
    }
    Ok(())
}

fn step_kind(name: &str) -> Result<JobKind, String> {
    match name {
        "test" => Ok(JobKind::Test),
        "check" => Ok(JobKind::Check),
        "lint" => Ok(JobKind::Lint),
        "build" => Ok(JobKind::Build),
        other => Err(format!(
            "step kind {other:?} must be one of {}",
            STEP_KINDS.join(", ")
        )),
    }
}

fn validate_step(suite_workspace: Option<&str>, step: &SuiteStep) -> Result<(), String> {
    validate_step_id(&step.id)?;
    let kind = step_kind(&step.kind)?;
    if let Some(workspace) = &step.workspace_id {
        crate::domain::validate_uuid(workspace, "workspace_id").map_err(|e| e.message)?;
    }
    if let Some(profile) = &step.profile
        && Profile::parse(profile).is_none()
    {
        return Err(format!("unknown profile {profile:?}"));
    }
    if let Some(timeout) = step.timeout_seconds
        && (timeout == 0 || timeout > 86_400)
    {
        return Err("timeout_seconds must be between 1 and 86400".to_owned());
    }
    let workspace = step
        .workspace_id
        .as_deref()
        .or(suite_workspace)
        .unwrap_or(DUMMY_WORKSPACE);
    let options = JobOptions {
        skip_doc_tests: step.skip_doc_tests,
        test_filter: step.test_filter.clone(),
        coverage: step.coverage,
        race: step.race,
        integration: step.integration,
        build_args: step.build_args.clone(),
        ..JobOptions::default()
    };
    build_step_job_request(
        workspace,
        kind,
        step.profile.as_deref(),
        options,
        step.timeout_seconds,
        None,
    )
    .map(|_| ())
    .map_err(|error| error.to_string())
}

/// Topological order of the step indices (Kahn, deterministic by step id).
///
/// # Errors
///
/// A message naming an unknown dependency, a duplicate step id or a cycle.
pub(crate) fn topological_order(steps: &[SuiteStep]) -> Result<Vec<usize>, String> {
    let mut index: BTreeMap<&str, usize> = BTreeMap::new();
    for (position, step) in steps.iter().enumerate() {
        validate_step_id(&step.id)?;
        if index.insert(step.id.as_str(), position).is_some() {
            return Err(format!("duplicate step id {:?}", step.id));
        }
    }
    let mut indegree = vec![0usize; steps.len()];
    let mut dependents: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (position, step) in steps.iter().enumerate() {
        let mut seen = BTreeSet::new();
        for dependency in &step.depends_on {
            if dependency == &step.id {
                return Err(format!("step {:?} depends on itself", step.id));
            }
            if !seen.insert(dependency.as_str()) {
                return Err(format!(
                    "step {:?} lists dependency {dependency:?} more than once",
                    step.id
                ));
            }
            let Some(&dep_index) = index.get(dependency.as_str()) else {
                return Err(format!(
                    "step {:?} depends on unknown step {dependency:?}",
                    step.id
                ));
            };
            indegree[position] = indegree[position].saturating_add(1);
            dependents.entry(dep_index).or_default().push(position);
        }
    }
    let mut ready: BTreeSet<(String, usize)> = BTreeSet::new();
    for (position, degree) in indegree.iter().enumerate() {
        if *degree == 0 {
            ready.insert((steps[position].id.clone(), position));
        }
    }
    let mut order = Vec::with_capacity(steps.len());
    while let Some((_id, position)) = ready.pop_first() {
        order.push(position);
        if let Some(children) = dependents.get(&position) {
            for child in children {
                indegree[*child] = indegree[*child].saturating_sub(1);
                if indegree[*child] == 0 {
                    ready.insert((steps[*child].id.clone(), *child));
                }
            }
        }
    }
    if order.len() != steps.len() {
        return Err("suite steps contain a dependency cycle".to_owned());
    }
    Ok(order)
}

/// Validate the bounded DAG contract: at most 32 steps, max depth 8, unique ids, known deps and
/// no cycles. Empty step lists are allowed here; execute refuses an empty suite.
///
/// # Errors
///
/// A message naming the violated bound, unknown dependency, cycle or invalid step option.
pub(crate) fn validate_steps(
    steps: &[SuiteStep],
    suite_workspace: Option<&str>,
) -> Result<(), String> {
    if steps.len() > MAX_SUITE_STEPS {
        return Err(format!(
            "suite has {} steps, over the {MAX_SUITE_STEPS}-step cap",
            steps.len()
        ));
    }
    for step in steps {
        validate_step(suite_workspace, step)?;
    }
    let order = topological_order(steps)?;
    let mut depth = vec![0usize; steps.len()];
    let mut max_depth = 0usize;
    for position in order {
        let step = &steps[position];
        let best = step
            .depends_on
            .iter()
            .map(|dep| {
                steps
                    .iter()
                    .position(|candidate| &candidate.id == dep)
                    .map_or(0, |dep_pos| depth[dep_pos])
            })
            .max()
            .unwrap_or(0);
        depth[position] = best.saturating_add(1);
        max_depth = max_depth.max(depth[position]);
    }
    if max_depth > MAX_SUITE_DEPTH {
        return Err(format!(
            "suite dependency depth {max_depth} is over the {MAX_SUITE_DEPTH}-step cap"
        ));
    }
    Ok(())
}

/// Step lifecycle state stored for a suite run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StepStatus {
    Pending,
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
    Blocked,
}

impl StepStatus {
    /// Stable DB/wire spelling.
    #[must_use]
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Blocked => "blocked",
        }
    }

    /// Parse a stored step status.
    #[must_use]
    pub(crate) fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "pending" => Self::Pending,
            "queued" => Self::Queued,
            "running" => Self::Running,
            "succeeded" => Self::Succeeded,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            "blocked" => Self::Blocked,
            _ => return None,
        })
    }

    fn is_terminal_error(self) -> bool {
        matches!(self, Self::Failed | Self::Cancelled | Self::Blocked)
    }
}

/// One step's current state during advance planning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StepState {
    pub status: StepStatus,
    pub job_id: Option<String>,
}

/// The outcome of one pure advance-planning pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdvancePlan {
    /// Steps to enqueue now, in topological order.
    pub enqueue: Vec<String>,
    /// Steps to block now with the reason.
    pub block: Vec<(String, String)>,
    /// Run status after applying the plan (`running`, `succeeded`, `failed`).
    pub run_status: String,
}

/// Pure DAG advance planning: given the step snapshot and current states (after polling job
/// statuses), return which pending steps can be enqueued, which must be blocked, and the run
/// status. Succeeded only when every step is succeeded.
#[must_use]
pub(crate) fn plan_advance(
    steps: &[SuiteStep],
    states: &BTreeMap<String, StepState>,
) -> AdvancePlan {
    let mut current = states.clone();
    for step in steps {
        current.entry(step.id.clone()).or_insert_with(|| StepState {
            status: StepStatus::Pending,
            job_id: None,
        });
    }
    let Ok(order) = topological_order(steps) else {
        return AdvancePlan {
            enqueue: Vec::new(),
            block: Vec::new(),
            run_status: "failed".to_owned(),
        };
    };
    let mut block = Vec::new();
    let any_error = steps.iter().any(|step| {
        current
            .get(&step.id)
            .is_some_and(|entry| entry.status.is_terminal_error())
    });
    if any_error {
        for step in steps {
            let pending = current
                .get(&step.id)
                .is_some_and(|entry| entry.status == StepStatus::Pending);
            if !pending {
                continue;
            }
            let reason = step
                .depends_on
                .iter()
                .find_map(|dependency| {
                    current.get(dependency).and_then(|dep| {
                        dep.status
                            .is_terminal_error()
                            .then(|| format!("dependency {dependency:?} {}", dep.status.as_str()))
                    })
                })
                .unwrap_or_else(|| "run failed before this step could run".to_owned());
            if let Some(entry) = current.get_mut(&step.id) {
                entry.status = StepStatus::Blocked;
            }
            block.push((step.id.clone(), reason));
        }
        return AdvancePlan {
            enqueue: Vec::new(),
            block,
            run_status: "failed".to_owned(),
        };
    }
    let mut enqueue = Vec::new();
    for position in order {
        let step = &steps[position];
        let state = current.get(&step.id).cloned().unwrap_or(StepState {
            status: StepStatus::Pending,
            job_id: None,
        });
        if state.status != StepStatus::Pending {
            continue;
        }
        let all_succeeded = step.depends_on.iter().all(|dependency| {
            current
                .get(dependency)
                .is_some_and(|entry| entry.status == StepStatus::Succeeded)
        });
        if all_succeeded {
            enqueue.push(step.id.clone());
            if let Some(entry) = current.get_mut(&step.id) {
                entry.status = StepStatus::Queued;
            }
        }
    }
    let all_succeeded = !steps.is_empty()
        && steps.iter().all(|step| {
            current
                .get(&step.id)
                .is_some_and(|entry| entry.status == StepStatus::Succeeded)
        });
    AdvancePlan {
        enqueue,
        block,
        run_status: if all_succeeded {
            "succeeded"
        } else {
            "running"
        }
        .to_owned(),
    }
}

fn job_status_to_step(status: JobStatus) -> (StepStatus, Option<String>) {
    match status {
        JobStatus::Queued => (StepStatus::Queued, None),
        JobStatus::Running => (StepStatus::Running, None),
        JobStatus::Succeeded => (StepStatus::Succeeded, None),
        JobStatus::Failed => (StepStatus::Failed, Some("step job failed".to_owned())),
        JobStatus::TimedOut => (StepStatus::Failed, Some("step job timed out".to_owned())),
        JobStatus::Unsupported => (
            StepStatus::Failed,
            Some("step job unsupported for this tree".to_owned()),
        ),
        JobStatus::Cancelled => (StepStatus::Cancelled, Some("step job cancelled".to_owned())),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Store
// ─────────────────────────────────────────────────────────────────────────────

#[derive(sqlx::FromRow)]
struct SuiteRow {
    id: String,
    name: String,
    description: Option<String>,
    workspace_id: Option<String>,
    steps: Value,
    created_at: String,
    updated_at: String,
}

fn parse_steps(value: &Value) -> Result<Vec<SuiteStep>, AppError> {
    serde_json::from_value(value.clone())
        .map_err(|error| AppError::Unavailable(format!("stored suite steps are invalid: {error}")))
}

fn suite_from_row(row: SuiteRow) -> Result<Suite, AppError> {
    Ok(Suite {
        id: row.id,
        name: row.name,
        description: row.description,
        workspace_id: row.workspace_id,
        steps: parse_steps(&row.steps)?,
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}

fn validate_suite_name(name: &str) -> Result<String, AppError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_SUITE_NAME_BYTES {
        return Err(AppError::BadRequest(format!(
            "name must be 1..={MAX_SUITE_NAME_BYTES} bytes after trimming"
        )));
    }
    Ok(trimmed.to_owned())
}

fn validate_description(description: &str) -> Result<(), AppError> {
    if description.len() > MAX_DESCRIPTION_BYTES {
        return Err(AppError::BadRequest(format!(
            "description is {} bytes, over the {MAX_DESCRIPTION_BYTES}-byte cap",
            description.len()
        )));
    }
    Ok(())
}

fn validate_optional_workspace(workspace_id: Option<&str>) -> Result<(), AppError> {
    if let Some(id) = workspace_id {
        crate::domain::validate_uuid(id, "workspace_id")
            .map_err(|error| AppError::BadRequest(error.message))?;
    }
    Ok(())
}

fn validate_limit(limit: Option<u32>) -> Result<i64, AppError> {
    let limit = limit.unwrap_or(DEFAULT_LIST_LIMIT);
    if limit == 0 || limit > MAX_LIST_LIMIT {
        return Err(AppError::BadRequest(format!(
            "limit must be 1..={MAX_LIST_LIMIT}"
        )));
    }
    Ok(i64::from(limit))
}

fn suite_not_found(id: &str) -> AppError {
    AppError::coded(
        StatusCode::NOT_FOUND,
        "suite_not_found",
        format!("suite {id} was not found"),
    )
}

fn run_not_found(id: &str) -> AppError {
    AppError::coded(
        StatusCode::NOT_FOUND,
        "suite_run_not_found",
        format!("suite run {id} was not found"),
    )
}

/// Create an empty suite.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid name/description/workspace id, and `AppError::Database`.
pub(crate) async fn create_suite(
    pool: &PgPool,
    tenant: &str,
    req: &CreateSuiteRequest,
) -> Result<Suite, AppError> {
    let name = validate_suite_name(&req.name)?;
    if let Some(description) = &req.description {
        validate_description(description)?;
    }
    validate_optional_workspace(req.workspace_id.as_deref())?;
    if let Some(id) = req.workspace_id.as_deref()
        && !workspace_store::exists(pool, tenant, id).await?
    {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "workspace_not_found",
            format!("workspace {id}"),
        ));
    }
    let row: SuiteRow = sqlx::query_as(
        r#"
        INSERT INTO test_suites (tenant_id, name, description, workspace_id)
        VALUES ($1, $2, $3, $4::uuid)
        RETURNING id::text AS id, name, description, workspace_id::text AS workspace_id,
                  steps,
                  to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
                  to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at
        "#,
    )
    .bind(tenant)
    .bind(&name)
    .bind(&req.description)
    .bind(req.workspace_id.as_deref())
    .fetch_one(pool)
    .await?;
    suite_from_row(row)
}

/// Read one suite.
///
/// # Errors
///
/// `suite_not_found` (404), `AppError::BadRequest` for a malformed id and `AppError::Database`.
pub(crate) async fn get_suite(pool: &PgPool, tenant: &str, id: &str) -> Result<Suite, AppError> {
    crate::domain::validate_uuid(id, "id").map_err(|error| AppError::BadRequest(error.message))?;
    let row: Option<SuiteRow> = sqlx::query_as(
        r#"
        SELECT id::text AS id, name, description, workspace_id::text AS workspace_id, steps,
               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
               to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at
        FROM test_suites
        WHERE tenant_id = $1 AND id = $2::uuid
        "#,
    )
    .bind(tenant)
    .bind(id)
    .fetch_optional(pool)
    .await?;
    match row {
        Some(row) => suite_from_row(row),
        None => Err(suite_not_found(id)),
    }
}

/// List the tenant's suites, newest first.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid limit and `AppError::Database`.
pub(crate) async fn list_suites(
    pool: &PgPool,
    tenant: &str,
    limit: Option<u32>,
) -> Result<Vec<Suite>, AppError> {
    let limit = validate_limit(limit)?;
    let rows: Vec<SuiteRow> = sqlx::query_as(
        r#"
        SELECT id::text AS id, name, description, workspace_id::text AS workspace_id, steps,
               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
               to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at
        FROM test_suites
        WHERE tenant_id = $1
        ORDER BY created_at DESC, seq DESC
        LIMIT $2
        "#,
    )
    .bind(tenant)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(suite_from_row).collect()
}

/// Update suite metadata.
///
/// # Errors
///
/// `suite_not_found`, `AppError::BadRequest` for invalid fields and `AppError::Database`.
pub(crate) async fn update_suite(
    pool: &PgPool,
    tenant: &str,
    req: &UpdateSuiteRequest,
) -> Result<Suite, AppError> {
    let current = get_suite(pool, tenant, &req.id).await?;
    let name = match &req.name {
        Some(name) => validate_suite_name(name)?,
        None => current.name.clone(),
    };
    let description = match &req.description {
        Some(description) => {
            validate_description(description)?;
            Some(description.clone())
        }
        None => current.description.clone(),
    };
    let workspace_id = match &req.workspace_id {
        Some(workspace) => {
            validate_optional_workspace(Some(workspace))?;
            if !workspace_store::exists(pool, tenant, workspace).await? {
                return Err(AppError::coded(
                    StatusCode::NOT_FOUND,
                    "workspace_not_found",
                    format!("workspace {workspace}"),
                ));
            }
            Some(workspace.clone())
        }
        None => current.workspace_id.clone(),
    };
    if current.workspace_id != workspace_id
        && !current.steps.is_empty()
        && validate_steps(&current.steps, workspace_id.as_deref()).is_err()
    {
        return Err(AppError::Conflict(
            "changing workspace_id would invalidate the suite's steps; remove steps first"
                .to_owned(),
        ));
    }
    let row: SuiteRow = sqlx::query_as(
        r#"
        UPDATE test_suites
        SET name = $3, description = $4, workspace_id = $5::uuid, updated_at = now()
        WHERE tenant_id = $1 AND id = $2::uuid
        RETURNING id::text AS id, name, description, workspace_id::text AS workspace_id, steps,
                  to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
                  to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at
        "#,
    )
    .bind(tenant)
    .bind(&req.id)
    .bind(&name)
    .bind(&description)
    .bind(workspace_id.as_deref())
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| suite_not_found(&req.id))?;
    suite_from_row(row)
}

/// Delete a suite and its run history. Linked suite jobs are not cancelled.
///
/// # Errors
///
/// `suite_not_found` and `AppError::Database`.
pub(crate) async fn delete_suite(pool: &PgPool, tenant: &str, id: &str) -> Result<(), AppError> {
    crate::domain::validate_uuid(id, "id").map_err(|error| AppError::BadRequest(error.message))?;
    let outcome = sqlx::query("DELETE FROM test_suites WHERE tenant_id = $1 AND id = $2::uuid")
        .bind(tenant)
        .bind(id)
        .execute(pool)
        .await?;
    if outcome.rows_affected() == 0 {
        return Err(suite_not_found(id));
    }
    Ok(())
}

async fn write_steps(
    pool: &PgPool,
    tenant: &str,
    suite_id: &str,
    steps: &[SuiteStep],
) -> Result<Suite, AppError> {
    let value = serde_json::to_value(steps)
        .map_err(|error| AppError::BadRequest(format!("serialize steps: {error}")))?;
    let row: SuiteRow = sqlx::query_as(
        r#"
        UPDATE test_suites
        SET steps = $3, updated_at = now()
        WHERE tenant_id = $1 AND id = $2::uuid
        RETURNING id::text AS id, name, description, workspace_id::text AS workspace_id, steps,
                  to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
                  to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at
        "#,
    )
    .bind(tenant)
    .bind(suite_id)
    .bind(&value)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| suite_not_found(suite_id))?;
    suite_from_row(row)
}

/// Add one step after validating the whole bounded DAG.
///
/// # Errors
///
/// `suite_not_found`, `AppError::Conflict` for a duplicate step id, `AppError::BadRequest` for
/// an invalid step or DAG and `AppError::Database`.
pub(crate) async fn add_step(
    pool: &PgPool,
    tenant: &str,
    req: &SuiteStepRequest,
) -> Result<Suite, AppError> {
    let suite = get_suite(pool, tenant, &req.suite_id).await?;
    let step = req.to_step();
    if suite.steps.iter().any(|existing| existing.id == step.id) {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "step_exists",
            format!("step {:?} already exists in this suite", step.id),
        ));
    }
    let mut steps = suite.steps.clone();
    steps.push(step);
    validate_steps(&steps, suite.workspace_id.as_deref()).map_err(AppError::BadRequest)?;
    write_steps(pool, tenant, &req.suite_id, &steps).await
}

/// Replace one step (same id) after validating the whole bounded DAG.
///
/// # Errors
///
/// `suite_not_found`, `step_not_found` (404), `AppError::BadRequest` for an invalid step/DAG
/// and `AppError::Database`.
pub(crate) async fn update_step(
    pool: &PgPool,
    tenant: &str,
    req: &SuiteStepRequest,
) -> Result<Suite, AppError> {
    let suite = get_suite(pool, tenant, &req.suite_id).await?;
    let replacement = req.to_step();
    let mut steps = suite.steps.clone();
    let Some(slot) = steps.iter_mut().find(|step| step.id == req.id) else {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "step_not_found",
            format!(
                "step {:?} was not found in suite {suite_id}",
                req.id,
                suite_id = req.suite_id
            ),
        ));
    };
    *slot = replacement;
    validate_steps(&steps, suite.workspace_id.as_deref()).map_err(AppError::BadRequest)?;
    write_steps(pool, tenant, &req.suite_id, &steps).await
}

/// Remove one step when no other step depends on it.
///
/// # Errors
///
/// `suite_not_found`, `step_not_found` (404), `step_has_dependents` (409) and
/// `AppError::Database`.
pub(crate) async fn remove_step(
    pool: &PgPool,
    tenant: &str,
    req: &RemoveStepRequest,
) -> Result<Suite, AppError> {
    let suite = get_suite(pool, tenant, &req.suite_id).await?;
    if !suite.steps.iter().any(|step| step.id == req.id) {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "step_not_found",
            format!(
                "step {:?} was not found in suite {suite_id}",
                req.id,
                suite_id = req.suite_id
            ),
        ));
    }
    let dependents: Vec<String> = suite
        .steps
        .iter()
        .filter(|step| step.depends_on.iter().any(|dep| dep == &req.id))
        .map(|step| step.id.clone())
        .collect();
    if !dependents.is_empty() {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "step_has_dependents",
            format!(
                "step {:?} is a dependency of {}",
                req.id,
                dependents.join(", ")
            ),
        ));
    }
    let steps: Vec<SuiteStep> = suite
        .steps
        .into_iter()
        .filter(|step| step.id != req.id)
        .collect();
    write_steps(pool, tenant, &req.suite_id, &steps).await
}

// ─────────────────────────────────────────────────────────────────────────────
// Runs
// ─────────────────────────────────────────────────────────────────────────────

#[derive(sqlx::FromRow)]
struct RunRow {
    id: String,
    suite_id: String,
    status: String,
    steps: Value,
    created_at: String,
    updated_at: String,
    finished_at: Option<String>,
}

#[derive(sqlx::FromRow)]
struct RunStepRow {
    step_id: String,
    job_id: Option<String>,
    status: String,
    error: Option<String>,
    updated_at: String,
    job_status: Option<String>,
}

fn resolve_step_workspace(
    suite_workspace: Option<&str>,
    step: &SuiteStep,
) -> Result<String, AppError> {
    step.workspace_id
        .as_deref()
        .or(suite_workspace)
        .map(str::to_owned)
        .ok_or_else(|| {
            AppError::BadRequest(format!(
                "step {:?} names no workspace_id and the suite has no default workspace_id",
                step.id
            ))
        })
}

async fn validate_executable_steps(
    pool: &PgPool,
    tenant: &str,
    suite_workspace: Option<&str>,
    steps: &[SuiteStep],
) -> Result<Vec<(SuiteStep, String)>, AppError> {
    if steps.is_empty() {
        return Err(AppError::BadRequest(
            "a suite needs at least one step before it can execute".to_owned(),
        ));
    }
    validate_steps(steps, suite_workspace).map_err(AppError::BadRequest)?;
    let mut resolved = Vec::with_capacity(steps.len());
    let mut checked: BTreeSet<String> = BTreeSet::new();
    for step in steps {
        let workspace = resolve_step_workspace(suite_workspace, step)?;
        crate::domain::validate_uuid(&workspace, "workspace_id")
            .map_err(|error| AppError::BadRequest(error.message))?;
        if checked.insert(workspace.clone())
            && !workspace_store::exists(pool, tenant, &workspace).await?
        {
            return Err(AppError::coded(
                StatusCode::NOT_FOUND,
                "workspace_not_found",
                format!("workspace {workspace}"),
            ));
        }
        let kind = step_kind(&step.kind).map_err(AppError::BadRequest)?;
        let options = JobOptions {
            skip_doc_tests: step.skip_doc_tests,
            test_filter: step.test_filter.clone(),
            coverage: step.coverage,
            race: step.race,
            integration: step.integration,
            build_args: step.build_args.clone(),
            ..JobOptions::default()
        };
        build_step_job_request(
            &workspace,
            kind,
            step.profile.as_deref(),
            options,
            step.timeout_seconds,
            None,
        )?;
        resolved.push((step.clone(), workspace));
    }
    Ok(resolved)
}

async fn load_run_row(pool: &PgPool, tenant: &str, run_id: &str) -> Result<RunRow, AppError> {
    crate::domain::validate_uuid(run_id, "run_id")
        .map_err(|error| AppError::BadRequest(error.message))?;
    let row: Option<RunRow> = sqlx::query_as(
        r#"
        SELECT id::text AS id, suite_id::text AS suite_id, status, steps,
               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
               to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at,
               to_char(finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS finished_at
        FROM test_suite_runs
        WHERE tenant_id = $1 AND id = $2::uuid
        "#,
    )
    .bind(tenant)
    .bind(run_id)
    .fetch_optional(pool)
    .await?;
    row.ok_or_else(|| run_not_found(run_id))
}

async fn load_run_steps(
    pool: &PgPool,
    tenant: &str,
    run_id: &str,
) -> Result<Vec<RunStepRow>, AppError> {
    let rows: Vec<RunStepRow> = sqlx::query_as(
        r#"
        SELECT rs.step_id, rs.job_id::text AS job_id, rs.status, rs.error,
               to_char(rs.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at,
               j.status AS job_status
        FROM test_suite_run_steps rs
        LEFT JOIN jobs j ON j.id = rs.job_id AND j.tenant_id = rs.tenant_id
        WHERE rs.tenant_id = $1 AND rs.run_id = $2::uuid
        ORDER BY rs.step_id
        "#,
    )
    .bind(tenant)
    .bind(run_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

fn build_run_view(row: RunRow, step_rows: Vec<RunStepRow>) -> Result<SuiteRunView, AppError> {
    let steps = parse_steps(&row.steps)?;
    let by_id: BTreeMap<String, RunStepRow> = step_rows
        .into_iter()
        .map(|step| (step.step_id.clone(), step))
        .collect();
    let mut views = Vec::with_capacity(steps.len());
    for step in &steps {
        let stored = by_id.get(&step.id);
        views.push(RunStepView {
            step_id: step.id.clone(),
            kind: step.kind.clone(),
            depends_on: step.depends_on.clone(),
            status: stored.map_or_else(|| "pending".to_owned(), |entry| entry.status.clone()),
            job_id: stored.and_then(|entry| entry.job_id.clone()),
            job_status: stored.and_then(|entry| entry.job_status.clone()),
            error: stored.and_then(|entry| entry.error.clone()),
            updated_at: stored
                .map_or_else(|| row.updated_at.clone(), |entry| entry.updated_at.clone()),
        });
    }
    Ok(SuiteRunView {
        id: row.id,
        suite_id: row.suite_id,
        status: row.status,
        steps: views,
        created_at: row.created_at,
        updated_at: row.updated_at,
        finished_at: row.finished_at,
    })
}

/// Read one suite run (read-only; stored step statuses advance only on `advance_run`).
///
/// # Errors
///
/// `suite_run_not_found` (404), `AppError::BadRequest` for a malformed id and
/// `AppError::Database`.
pub(crate) async fn get_run(
    pool: &PgPool,
    tenant: &str,
    run_id: &str,
) -> Result<SuiteRunView, AppError> {
    let row = load_run_row(pool, tenant, run_id).await?;
    let step_rows = load_run_steps(pool, tenant, run_id).await?;
    build_run_view(row, step_rows)
}

async fn update_step_row(
    pool: &PgPool,
    tenant: &str,
    run_id: &str,
    step_id: &str,
    status: StepStatus,
    job_id: Option<&str>,
    error: Option<&str>,
) -> Result<(), AppError> {
    if let Some(job_id) = job_id {
        sqlx::query(
            "UPDATE test_suite_run_steps SET status = $4, job_id = $5::uuid, error = $6, updated_at = now() WHERE tenant_id = $1 AND run_id = $2::uuid AND step_id = $3",
        )
        .bind(tenant)
        .bind(run_id)
        .bind(step_id)
        .bind(status.as_str())
        .bind(job_id)
        .bind(error)
        .execute(pool)
        .await?;
    } else {
        sqlx::query(
            "UPDATE test_suite_run_steps SET status = $4, error = $5, updated_at = now() WHERE tenant_id = $1 AND run_id = $2::uuid AND step_id = $3",
        )
        .bind(tenant)
        .bind(run_id)
        .bind(step_id)
        .bind(status.as_str())
        .bind(error)
        .execute(pool)
        .await?;
    }
    Ok(())
}

async fn block_step(
    pool: &PgPool,
    tenant: &str,
    run_id: &str,
    step_id: &str,
    reason: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE test_suite_run_steps SET status = 'blocked', error = $4, updated_at = now() WHERE tenant_id = $1 AND run_id = $2::uuid AND step_id = $3 AND status = 'pending'",
    )
    .bind(tenant)
    .bind(run_id)
    .bind(step_id)
    .bind(reason)
    .execute(pool)
    .await?;
    Ok(())
}

async fn set_run_finished(
    pool: &PgPool,
    tenant: &str,
    run_id: &str,
    status: &str,
) -> Result<(), AppError> {
    sqlx::query(
        r"
        UPDATE test_suite_runs
        SET status = $3, updated_at = now(),
            finished_at = CASE WHEN $3 = 'running' THEN finished_at ELSE now() END
        WHERE tenant_id = $1 AND id = $2::uuid AND status = 'running'
        ",
    )
    .bind(tenant)
    .bind(run_id)
    .bind(status)
    .execute(pool)
    .await?;
    Ok(())
}

/// Execute a suite: snapshot its steps, create a run and enqueue the ready root steps.
///
/// # Errors
///
/// `suite_not_found`, `workspace_not_found`, `AppError::BadRequest` for an empty or invalid
/// suite and `AppError::Database`.
pub(crate) async fn execute_suite(
    state: &AppState,
    tenant: &TenantId,
    suite_id: &str,
) -> Result<SuiteRunView, AppError> {
    let suite = get_suite(&state.pool, tenant.as_str(), suite_id).await?;
    let resolved = validate_executable_steps(
        &state.pool,
        tenant.as_str(),
        suite.workspace_id.as_deref(),
        &suite.steps,
    )
    .await?;
    let steps: Vec<SuiteStep> = resolved
        .into_iter()
        .map(|(mut step, workspace)| {
            step.workspace_id = Some(workspace);
            step
        })
        .collect();
    let steps_json = serde_json::to_value(&steps)
        .map_err(|error| AppError::BadRequest(format!("serialize steps: {error}")))?;
    let mut tx = state.pool.begin().await?;
    let run_id: String = sqlx::query_scalar(
        "INSERT INTO test_suite_runs (tenant_id, suite_id, status, steps) VALUES ($1, $2::uuid, 'running', $3) RETURNING id::text",
    )
    .bind(tenant.as_str())
    .bind(suite_id)
    .bind(&steps_json)
    .fetch_one(&mut *tx)
    .await?;
    for step in &steps {
        sqlx::query(
            "INSERT INTO test_suite_run_steps (run_id, tenant_id, step_id, status) VALUES ($1::uuid, $2, $3, 'pending')",
        )
        .bind(&run_id)
        .bind(tenant.as_str())
        .bind(&step.id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    advance_run(state, tenant, &run_id).await
}

/// Advance a suite run: poll live step jobs, enqueue ready steps, block dependents and finalize.
///
/// # Errors
///
/// `suite_run_not_found` (404), `AppError::BadRequest` for a malformed id and `AppError::Database`.
#[allow(clippy::too_many_lines)] // reason: one linear poll/plan/enqueue/persist pass over the DAG.
pub(crate) async fn advance_run(
    state: &AppState,
    tenant: &TenantId,
    run_id: &str,
) -> Result<SuiteRunView, AppError> {
    let row = load_run_row(&state.pool, tenant.as_str(), run_id).await?;
    if row.status != "running" {
        let step_rows = load_run_steps(&state.pool, tenant.as_str(), run_id).await?;
        return build_run_view(row, step_rows);
    }
    let steps = parse_steps(&row.steps)?;
    let suite_id = row.suite_id.clone();
    let suite_workspace: Option<String> = sqlx::query_scalar(
        "SELECT workspace_id::text FROM test_suites WHERE tenant_id = $1 AND id = $2::uuid",
    )
    .bind(tenant.as_str())
    .bind(&suite_id)
    .fetch_optional(&state.pool)
    .await?
    .flatten();
    let existing = load_run_steps(&state.pool, tenant.as_str(), run_id).await?;
    let mut states: BTreeMap<String, StepState> = steps
        .iter()
        .map(|step| {
            (
                step.id.clone(),
                StepState {
                    status: StepStatus::Pending,
                    job_id: None,
                },
            )
        })
        .collect();
    for stored in existing {
        let stored_status = StepStatus::parse(&stored.status).unwrap_or(StepStatus::Pending);
        states.insert(
            stored.step_id,
            StepState {
                status: stored_status,
                job_id: stored.job_id,
            },
        );
    }
    // 1. Poll live jobs for non-terminal steps.
    for step in &steps {
        let Some(state_entry) = states.get(&step.id).cloned() else {
            continue;
        };
        if !matches!(state_entry.status, StepStatus::Queued | StepStatus::Running) {
            continue;
        }
        let Some(job_id) = state_entry.job_id.clone() else {
            continue;
        };
        match store::get_job(&state.pool, tenant.as_str(), &job_id).await {
            Ok(job) => {
                let (next, mut error) = job_status_to_step(job.status);
                if next != state_entry.status || next.is_terminal_error() {
                    if let Some(job_error) = &job.error
                        && next == StepStatus::Failed
                    {
                        error = Some(format!(
                            "step job failed: {message}",
                            message = job_error.message
                        ));
                    }
                    update_step_row(
                        &state.pool,
                        tenant.as_str(),
                        run_id,
                        &step.id,
                        next,
                        None,
                        error.as_deref(),
                    )
                    .await?;
                    if let Some(entry) = states.get_mut(&step.id) {
                        entry.status = next;
                    }
                }
            }
            Err(AppError::NotFound(_)) => {
                let message = format!("job {job_id} no longer exists");
                update_step_row(
                    &state.pool,
                    tenant.as_str(),
                    run_id,
                    &step.id,
                    StepStatus::Failed,
                    None,
                    Some(&message),
                )
                .await?;
                if let Some(entry) = states.get_mut(&step.id) {
                    entry.status = StepStatus::Failed;
                }
            }
            Err(error) => return Err(error),
        }
    }
    // 2. Plan and apply blocks/enqueues.
    let plan = plan_advance(&steps, &states);
    for (step_id, reason) in &plan.block {
        block_step(&state.pool, tenant.as_str(), run_id, step_id, reason).await?;
        if let Some(entry) = states.get_mut(step_id) {
            entry.status = StepStatus::Blocked;
        }
    }
    for step_id in &plan.enqueue {
        let Some(step) = steps.iter().find(|candidate| &candidate.id == step_id) else {
            continue;
        };
        let Some(entry) = states.get(step_id).cloned() else {
            continue;
        };
        if entry.status != StepStatus::Queued && entry.status != StepStatus::Pending {
            continue;
        }
        if entry.job_id.is_some() {
            continue;
        }
        // Claim the pending row atomically; a concurrent advance that already claimed it is skipped.
        let claimed: Option<String> = sqlx::query_scalar(
            "UPDATE test_suite_run_steps SET status = 'queued', error = NULL, updated_at = now() WHERE tenant_id = $1 AND run_id = $2::uuid AND step_id = $3 AND status = 'pending' AND job_id IS NULL RETURNING step_id",
        )
        .bind(tenant.as_str())
        .bind(run_id)
        .bind(step_id)
        .fetch_optional(&state.pool)
        .await?;
        if claimed.is_none() {
            continue;
        }
        let workspace = match resolve_step_workspace(suite_workspace.as_deref(), step) {
            Ok(workspace) => workspace,
            Err(error) => {
                update_step_row(
                    &state.pool,
                    tenant.as_str(),
                    run_id,
                    step_id,
                    StepStatus::Failed,
                    None,
                    Some(&error.to_string()),
                )
                .await?;
                if let Some(state_entry) = states.get_mut(step_id) {
                    state_entry.status = StepStatus::Failed;
                }
                continue;
            }
        };
        let kind = match step_kind(&step.kind) {
            Ok(kind) => kind,
            Err(message) => {
                update_step_row(
                    &state.pool,
                    tenant.as_str(),
                    run_id,
                    step_id,
                    StepStatus::Failed,
                    None,
                    Some(&message),
                )
                .await?;
                if let Some(state_entry) = states.get_mut(step_id) {
                    state_entry.status = StepStatus::Failed;
                }
                continue;
            }
        };
        let options = JobOptions {
            skip_doc_tests: step.skip_doc_tests,
            test_filter: step.test_filter.clone(),
            coverage: step.coverage,
            race: step.race,
            integration: step.integration,
            build_args: step.build_args.clone(),
            ..JobOptions::default()
        };
        let idempotency_key = format!("suite-run-{run_id}:{step_id}");
        match build_step_job_request(
            &workspace,
            kind,
            step.profile.as_deref(),
            options,
            step.timeout_seconds,
            Some(idempotency_key),
        ) {
            Ok(request) => match create_execution_job(state, tenant, &request).await {
                Ok(job) => {
                    update_step_row(
                        &state.pool,
                        tenant.as_str(),
                        run_id,
                        step_id,
                        StepStatus::Queued,
                        Some(&job.id),
                        None,
                    )
                    .await?;
                    if let Some(state_entry) = states.get_mut(step_id) {
                        state_entry.status = StepStatus::Queued;
                        state_entry.job_id = Some(job.id);
                    }
                }
                Err(error) => {
                    update_step_row(
                        &state.pool,
                        tenant.as_str(),
                        run_id,
                        step_id,
                        StepStatus::Failed,
                        None,
                        Some(&error.to_string()),
                    )
                    .await?;
                    if let Some(state_entry) = states.get_mut(step_id) {
                        state_entry.status = StepStatus::Failed;
                    }
                }
            },
            Err(error) => {
                update_step_row(
                    &state.pool,
                    tenant.as_str(),
                    run_id,
                    step_id,
                    StepStatus::Failed,
                    None,
                    Some(&error.to_string()),
                )
                .await?;
                if let Some(state_entry) = states.get_mut(step_id) {
                    state_entry.status = StepStatus::Failed;
                }
            }
        }
    }
    // 3. Recompute terminal status from the final states (enqueue failures can fail the run).
    let mut all_succeeded = !steps.is_empty();
    let mut any_error = false;
    for step in &steps {
        let step_status = states
            .get(&step.id)
            .map_or(StepStatus::Pending, |entry| entry.status);
        all_succeeded &= step_status == StepStatus::Succeeded;
        any_error |= step_status.is_terminal_error();
    }
    let next_run_status = if all_succeeded {
        "succeeded"
    } else if any_error {
        "failed"
    } else {
        "running"
    };
    if any_error {
        for step in &steps {
            if let Some(entry) = states.get_mut(&step.id)
                && entry.status == StepStatus::Pending
            {
                block_step(
                    &state.pool,
                    tenant.as_str(),
                    run_id,
                    &step.id,
                    "run failed before this step could run",
                )
                .await?;
                entry.status = StepStatus::Blocked;
            }
        }
    }
    set_run_finished(&state.pool, tenant.as_str(), run_id, next_run_status).await?;
    let row = load_run_row(&state.pool, tenant.as_str(), run_id).await?;
    let step_rows = load_run_steps(&state.pool, tenant.as_str(), run_id).await?;
    build_run_view(row, step_rows)
}

/// List suite run history, newest first, optionally filtered to one suite.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid suite id or limit and `AppError::Database`.
pub(crate) async fn history(
    pool: &PgPool,
    tenant: &str,
    req: &SuiteHistoryRequest,
) -> Result<SuiteHistoryResponse, AppError> {
    if let Some(suite_id) = &req.suite_id {
        crate::domain::validate_uuid(suite_id, "suite_id")
            .map_err(|error| AppError::BadRequest(error.message))?;
    }
    let limit = validate_limit(req.limit)?;
    let rows: Vec<SuiteRunSummary> = sqlx::query_as(
        r#"
        SELECT r.id::text AS id, r.suite_id::text AS suite_id, r.status,
               (SELECT count(*) FROM test_suite_run_steps s WHERE s.run_id = r.id AND s.tenant_id = r.tenant_id)::bigint AS total_steps,
               (SELECT count(*) FROM test_suite_run_steps s WHERE s.run_id = r.id AND s.tenant_id = r.tenant_id AND s.status = 'succeeded')::bigint AS succeeded_steps,
               (SELECT count(*) FROM test_suite_run_steps s WHERE s.run_id = r.id AND s.tenant_id = r.tenant_id AND s.status = 'failed')::bigint AS failed_steps,
               (SELECT count(*) FROM test_suite_run_steps s WHERE s.run_id = r.id AND s.tenant_id = r.tenant_id AND s.status = 'pending')::bigint AS pending_steps,
               (SELECT count(*) FROM test_suite_run_steps s WHERE s.run_id = r.id AND s.tenant_id = r.tenant_id AND s.status = 'blocked')::bigint AS blocked_steps,
               (SELECT count(*) FROM test_suite_run_steps s WHERE s.run_id = r.id AND s.tenant_id = r.tenant_id AND s.status = 'queued')::bigint AS queued_steps,
               (SELECT count(*) FROM test_suite_run_steps s WHERE s.run_id = r.id AND s.tenant_id = r.tenant_id AND s.status = 'running')::bigint AS running_steps,
               (SELECT count(*) FROM test_suite_run_steps s WHERE s.run_id = r.id AND s.tenant_id = r.tenant_id AND s.status = 'cancelled')::bigint AS cancelled_steps,
               CASE WHEN r.finished_at IS NOT NULL THEN (EXTRACT(EPOCH FROM (r.finished_at - r.created_at)) * 1000)::bigint END AS duration_ms,
               to_char(r.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
               to_char(r.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at,
               to_char(r.finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS finished_at
        FROM test_suite_runs r
        WHERE r.tenant_id = $1 AND ($2::uuid IS NULL OR r.suite_id = $2::uuid)
        ORDER BY r.created_at DESC, r.seq DESC
        LIMIT $3
        "#,
    )
    .bind(tenant)
    .bind(req.suite_id.as_deref())
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(SuiteHistoryResponse { runs: rows })
}

/// Aggregate suite metrics over the latest runs.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid suite id/limit and `AppError::Database`.
#[allow(clippy::cast_precision_loss)] // reason: bounded run/step counts and ms durations.
pub(crate) async fn metrics(
    pool: &PgPool,
    tenant: &str,
    req: &SuiteMetricsRequest,
) -> Result<SuiteMetrics, AppError> {
    crate::domain::validate_uuid(&req.suite_id, "suite_id")
        .map_err(|error| AppError::BadRequest(error.message))?;
    let limit = validate_limit(req.limit)?;
    let runs: Vec<SuiteRunSummary> = sqlx::query_as(
        r#"
        SELECT r.id::text AS id, r.suite_id::text AS suite_id, r.status,
               (SELECT count(*) FROM test_suite_run_steps s WHERE s.run_id = r.id AND s.tenant_id = r.tenant_id)::bigint AS total_steps,
               (SELECT count(*) FROM test_suite_run_steps s WHERE s.run_id = r.id AND s.tenant_id = r.tenant_id AND s.status = 'succeeded')::bigint AS succeeded_steps,
               (SELECT count(*) FROM test_suite_run_steps s WHERE s.run_id = r.id AND s.tenant_id = r.tenant_id AND s.status = 'failed')::bigint AS failed_steps,
               (SELECT count(*) FROM test_suite_run_steps s WHERE s.run_id = r.id AND s.tenant_id = r.tenant_id AND s.status = 'pending')::bigint AS pending_steps,
               (SELECT count(*) FROM test_suite_run_steps s WHERE s.run_id = r.id AND s.tenant_id = r.tenant_id AND s.status = 'blocked')::bigint AS blocked_steps,
               (SELECT count(*) FROM test_suite_run_steps s WHERE s.run_id = r.id AND s.tenant_id = r.tenant_id AND s.status = 'queued')::bigint AS queued_steps,
               (SELECT count(*) FROM test_suite_run_steps s WHERE s.run_id = r.id AND s.tenant_id = r.tenant_id AND s.status = 'running')::bigint AS running_steps,
               (SELECT count(*) FROM test_suite_run_steps s WHERE s.run_id = r.id AND s.tenant_id = r.tenant_id AND s.status = 'cancelled')::bigint AS cancelled_steps,
               CASE WHEN r.finished_at IS NOT NULL THEN (EXTRACT(EPOCH FROM (r.finished_at - r.created_at)) * 1000)::bigint END AS duration_ms,
               to_char(r.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
               to_char(r.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at,
               to_char(r.finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS finished_at
        FROM test_suite_runs r
        WHERE r.tenant_id = $1 AND r.suite_id = $2::uuid
        ORDER BY r.created_at DESC, r.seq DESC
        LIMIT $3
        "#,
    )
    .bind(tenant)
    .bind(&req.suite_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    let step_counts: Vec<(String, i64)> = sqlx::query_as(
        r"
        SELECT s.status, count(*)::bigint
        FROM test_suite_run_steps s
        WHERE s.tenant_id = $1
          AND s.run_id IN (
              SELECT id FROM test_suite_runs
              WHERE tenant_id = $1 AND suite_id = $2::uuid
              ORDER BY created_at DESC, seq DESC
              LIMIT $3
          )
        GROUP BY s.status
        ORDER BY s.status
        ",
    )
    .bind(tenant)
    .bind(&req.suite_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    let step_status_counts: BTreeMap<String, i64> = step_counts.into_iter().collect();
    let succeeded_runs = runs.iter().filter(|run| run.status == "succeeded").count();
    let failed_runs = runs.iter().filter(|run| run.status == "failed").count();
    let running_runs = runs.iter().filter(|run| run.status == "running").count();
    let terminal = succeeded_runs + failed_runs;
    let success_rate = (terminal > 0).then(|| {
        round2(
            f64::from(u32::try_from(succeeded_runs).unwrap_or(u32::MAX)) * 100.0
                / f64::from(u32::try_from(terminal).unwrap_or(u32::MAX)),
        )
    });
    let mut durations: Vec<f64> = runs
        .iter()
        .filter_map(|run| run.duration_ms.map(|ms| ms as f64))
        .collect();
    durations.sort_by(f64::total_cmp);
    let avg_duration_ms = if durations.is_empty() {
        None
    } else {
        Some(round2(
            durations.iter().sum::<f64>() / durations.len() as f64,
        ))
    };
    let p50_duration_ms = percentile(&durations, 0.50);
    let p95_duration_ms = percentile(&durations, 0.95);
    let total_steps: i64 = runs.iter().map(|run| run.total_steps).sum();
    let avg_steps_per_run = if runs.is_empty() {
        0.0
    } else {
        round2(total_steps as f64 / runs.len() as f64)
    };
    Ok(SuiteMetrics {
        suite_id: req.suite_id.clone(),
        runs: runs.len(),
        succeeded_runs,
        failed_runs,
        running_runs,
        success_rate,
        avg_duration_ms,
        p50_duration_ms,
        p95_duration_ms,
        avg_steps_per_run,
        step_status_counts,
    })
}

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)] // reason: percentile over a bounded sorted duration slice.
fn percentile(sorted: &[f64], fraction: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let last = sorted.len().saturating_sub(1);
    let position = ((sorted.len() as f64 - 1.0) * fraction).clamp(0.0, last as f64);
    let lower = position.floor() as usize;
    let upper = position.ceil() as usize;
    let value = if lower == upper {
        sorted[lower]
    } else {
        let weight = position - lower as f64;
        sorted[lower] * (1.0 - weight) + sorted[upper] * weight
    };
    Some(round2(value))
}

/// Helper returning the JSON shape used by tests for a bare step.
#[cfg(test)]
fn step(id: &str, kind: &str, deps: &[&str]) -> SuiteStep {
    SuiteStep {
        id: id.to_owned(),
        kind: kind.to_owned(),
        workspace_id: None,
        profile: None,
        depends_on: deps.iter().map(|dep| (*dep).to_owned()).collect(),
        test_filter: None,
        coverage: false,
        integration: false,
        race: false,
        skip_doc_tests: false,
        build_args: Vec::new(),
        timeout_seconds: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORKSPACE: &str = "11111111-1111-1111-1111-111111111111";

    fn state(status: StepStatus, job_id: Option<&str>) -> StepState {
        StepState {
            status,
            job_id: job_id.map(str::to_owned),
        }
    }

    #[test]
    fn topological_order_rejects_cycles_and_orders_dependencies_first() {
        let steps = vec![
            step("c", "test", &["b"]),
            step("b", "test", &["a"]),
            step("a", "test", &[]),
        ];
        let order = topological_order(&steps).expect("acyclic");
        let ids: Vec<&str> = order.iter().map(|i| steps[*i].id.as_str()).collect();
        assert_eq!(ids, vec!["a", "b", "c"]);
        let cycle = vec![step("a", "test", &["b"]), step("b", "test", &["a"])];
        assert!(topological_order(&cycle).is_err());
    }

    #[test]
    fn validate_steps_enforces_bounds_depth_and_unknown_deps() {
        let mut steps = Vec::new();
        for index in 0..=MAX_SUITE_STEPS {
            steps.push(step(&format!("s{index}"), "test", &[]));
        }
        assert!(validate_steps(&steps, Some(WORKSPACE)).is_err());
        let mut deep = Vec::new();
        for index in 0..=MAX_SUITE_DEPTH {
            let deps: Vec<String> = if index == 0 {
                Vec::new()
            } else {
                vec![format!("s{}", index - 1)]
            };
            let mut item = step(&format!("s{index}"), "test", &[]);
            item.depends_on = deps;
            deep.push(item);
        }
        assert!(validate_steps(&deep, Some(WORKSPACE)).is_err());
        let unknown = vec![step("a", "test", &["missing"])];
        assert!(validate_steps(&unknown, Some(WORKSPACE)).is_err());
        let valid = vec![step("lint", "lint", &[]), step("test", "test", &["lint"])];
        assert!(validate_steps(&valid, Some(WORKSPACE)).is_ok());
    }

    #[test]
    fn plan_advance_enqueues_roots_then_dependents_only_after_success() {
        let steps = vec![step("lint", "lint", &[]), step("test", "test", &["lint"])];
        let mut states = BTreeMap::new();
        let plan = plan_advance(&steps, &states);
        assert_eq!(plan.enqueue, vec!["lint"]);
        assert_eq!(plan.run_status, "running");
        assert_eq!(plan.block.len(), 0);

        states.insert("lint".to_owned(), state(StepStatus::Succeeded, Some("j1")));
        let plan = plan_advance(&steps, &states);
        assert_eq!(plan.enqueue, vec!["test"]);
        assert_eq!(plan.run_status, "running");

        states.insert("lint".to_owned(), state(StepStatus::Succeeded, Some("j1")));
        states.insert("test".to_owned(), state(StepStatus::Succeeded, Some("j2")));
        let plan = plan_advance(&steps, &states);
        assert_eq!(plan.enqueue.len(), 0);
        assert_eq!(plan.run_status, "succeeded");
    }

    #[test]
    fn plan_advance_blocks_dependents_and_fails_run_when_a_step_fails() {
        let steps = vec![
            step("lint", "lint", &[]),
            step("test", "test", &["lint"]),
            step("independent", "build", &[]),
        ];
        let mut states = BTreeMap::new();
        states.insert("lint".to_owned(), state(StepStatus::Failed, Some("j1")));
        states.insert("test".to_owned(), state(StepStatus::Pending, None));
        states.insert("independent".to_owned(), state(StepStatus::Pending, None));
        let plan = plan_advance(&steps, &states);
        assert_eq!(plan.run_status, "failed");
        assert!(
            plan.block
                .iter()
                .any(|(id, reason)| id == "test" && reason.contains("lint"))
        );
        assert!(
            plan.block
                .iter()
                .any(|(id, reason)| id == "independent" && reason.contains("run failed"))
        );
    }

    #[test]
    fn empty_steps_are_never_reported_succeeded() {
        let plan = plan_advance(&[], &BTreeMap::new());
        assert_eq!(plan.run_status, "running");
    }
}
