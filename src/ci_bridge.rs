//! CI bridge and fast-gate recipes (U13).
//!
//! Repository-declared `gates.fast[]` recipes run inside the workspace's dev container and are
//! returned as `coding.gate_run/1`. They are advisory feedback only: a passing fast gate is never
//! a CI verdict (`fast: true`, `advisory: true`, and no check/CI verdict field). GitHub CI stays
//! the verdict through the existing gateway operations and the bounded `ci_wait` job.
//!
//! The module also owns the deterministic failure-summary shaping function over a failed Actions
//! run's jobs/steps and logs: failing check names, the first failing step and a bounded log
//! excerpt (at most 16 KiB). Log text is treated strictly as data — it is never executed, and no
//! instruction inside it is followed. Evidence records `{repo, head_sha, branch, pr?, run_id?,
//! check_verdict, waited_ms}` are returned inline; no CI state is stored.

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use utoipa::ToSchema;

use crate::AppState;
use crate::dev_container::{runtime, store};
use crate::dev_env::{
    DEFAULT_GATE_TIMEOUT_SECONDS, DevEnvSpec, GateRecipe, MAX_GATE_TIMEOUT_SECONDS,
};
use crate::error::AppError;
use crate::routes::dev_containers::OpenDevContainerRequest;
use crate::routes::sessions::engine::exec_plan::build_exec_argv;
use crate::routes::sessions::engine::kube::{ExecOutcome, SessionKube, SessionKubeError};

/// Schema id of a fast-gate run result document.
pub const GATE_RUN_CONTRACT: &str = "coding.gate_run/1";
/// Largest bounded output tail kept for one fast-gate run, in bytes (16 KiB).
pub const MAX_GATE_OUTPUT_TAIL_BYTES: usize = 16 * 1024;
/// Largest bounded failure-log excerpt returned by the shaping function, in bytes (16 KiB).
pub const MAX_FAILURE_LOG_EXCERPT_BYTES: usize = 16 * 1024;
/// Largest single first-error line kept in the failure summary, in bytes (4 KiB).
const MAX_FIRST_ERROR_LINE_BYTES: usize = 4 * 1024;
/// Largest combined decompressed log text read from one Actions log archive, in bytes (8 MiB).
const MAX_ZIP_LOG_TEXT_BYTES: usize = 8 * 1024 * 1024;
/// Largest number of entries read from one Actions log archive.
const MAX_ZIP_ENTRIES: usize = 256;
/// Context lines kept before the first error line in the excerpt.
const ERROR_CONTEXT_LINES: usize = 2;
/// Conclusions that mean a job or step failed.
const FAILING_CONCLUSIONS: &[&str] = &[
    "failure",
    "timed_out",
    "cancelled",
    "action_required",
    "startup_failure",
    "stale",
];

/// Request to run one or all declared fast-gate recipes in the workspace dev container.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RunGatesRequest {
    /// Dev-environment record id (from dev-env resolve or dev container open).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Workspace id (alternative to `id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Run only the recipe with this name; omitted runs every declared `gates.fast[]` recipe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// One fast-gate recipe result (`coding.gate_run/1` entry).
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct GateRun {
    /// Recipe name from `gates.fast[]`.
    pub name: String,
    /// Program and arguments executed in the dev container.
    pub argv: Vec<String>,
    /// Process exit code when the container reported one.
    pub exit_code: Option<i32>,
    /// Termination signal label when the process timed out or was signalled.
    pub signal: Option<String>,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Bounded tail of combined stdout/stderr (at most 16 KiB).
    pub output_tail: String,
    /// True when the output or tail was clipped.
    pub truncated: bool,
    /// Always true: a fast gate is advisory feedback, never the GitHub CI verdict.
    pub fast: bool,
    /// Check status: `pass`, `fail` or `error`.
    pub status: String,
}

/// Response to `POST /api/dev-envs/gates`: one advisory `coding.gate_run/1` document.
///
/// The document deliberately carries no CI verdict field; a CI verdict exists only on GitHub
/// check reads (`pulls_checks`/`commits_checks` or `ci_wait` evidence).
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct GateRunResponse {
    /// Contract id: `coding.gate_run/1`.
    pub contract: String,
    /// Always true: fast gates are advisory feedback.
    pub advisory: bool,
    /// Always true: the fast-gate marker carried on the result.
    pub fast: bool,
    /// Dev-environment record id.
    pub dev_env_id: String,
    /// Workspace the container is bound to.
    pub workspace_id: String,
    /// Workspace revision the container checkout is bound to.
    pub revision: i64,
    /// Aggregate status: `error` if any gate errored, else `fail` if any failed, else `pass`.
    pub status: String,
    /// Per-recipe results in declaration order.
    pub gates: Vec<GateRun>,
}

/// Inline CI evidence record returned with a bounded `ci_wait` result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct CiEvidence {
    /// Repository (`owner/name`).
    pub repo: String,
    /// Head commit SHA the verdict is about.
    pub head_sha: Option<String>,
    /// Branch name (from the PR head or the caller-supplied branch), when known.
    pub branch: Option<String>,
    /// Pull request number, when the wait targeted a pull request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr: Option<u32>,
    /// Actions workflow run id observed in the snapshot, when one exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<u64>,
    /// Three-valued check verdict: `passed`, `failed` or `pending` (never `passed` on nothing).
    pub check_verdict: String,
    /// Milliseconds spent waiting before the result was produced.
    pub waited_ms: u64,
    /// Deterministic failure summary, when the caller attached one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_summary: Option<Value>,
}

impl CiEvidence {
    /// Attach a deterministic failure summary to this evidence record.
    #[must_use]
    pub fn with_failure_summary(mut self, summary: Option<Value>) -> Self {
        self.failure_summary = summary;
        self
    }
}

fn validate_uuid_field(value: &str, field: &str) -> Result<(), AppError> {
    crate::domain::validate_uuid(value, field).map_err(|error| AppError::BadRequest(error.message))
}

fn dev_env_not_found() -> AppError {
    AppError::coded(
        StatusCode::NOT_FOUND,
        "dev_env_not_found",
        "dev environment not found",
    )
}

fn target_invalid() -> AppError {
    AppError::coded(
        StatusCode::BAD_REQUEST,
        "dev_env_target_invalid",
        "id and workspace_id name different dev environments",
    )
}

fn gate_not_defined(message: impl Into<String>) -> AppError {
    let message = message.into();
    AppError::coded(StatusCode::BAD_REQUEST, "dev_env_gate_not_defined", message)
}

fn validate_target(id: Option<&str>, workspace_id: Option<&str>) -> Result<(), AppError> {
    if id.is_none() && workspace_id.is_none() {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "dev_env_target_required",
            "supply id or workspace_id".to_owned(),
        ));
    }
    if let Some(id) = id {
        validate_uuid_field(id, "dev environment id")?;
    }
    if let Some(workspace_id) = workspace_id {
        validate_uuid_field(workspace_id, "workspace id")?;
    }
    Ok(())
}

fn map_kube_error(error: SessionKubeError) -> AppError {
    match error {
        SessionKubeError::Config(message) => AppError::coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "dev_container_runtime_unavailable",
            format!("dev container sandbox runtime is unavailable: {message}"),
        ),
        SessionKubeError::NotFound(name) => AppError::coded(
            StatusCode::NOT_FOUND,
            "dev_container_pod_not_found",
            format!("dev container pod {name:?} does not exist"),
        ),
        SessionKubeError::ForeignPod {
            name,
            expected,
            found,
        } => AppError::coded(
            StatusCode::CONFLICT,
            "dev_container_pod_conflict",
            format!("pod {name:?} belongs to {found:?}, not dev environment {expected:?}"),
        ),
        SessionKubeError::Manifest(message) => AppError::coded(
            StatusCode::INTERNAL_SERVER_ERROR,
            "dev_container_runtime_error",
            message,
        ),
        SessionKubeError::Protocol(message) => AppError::coded_retryable(
            StatusCode::BAD_GATEWAY,
            "dev_container_exec_failed",
            format!("dev container exec protocol error: {message}"),
        ),
        SessionKubeError::Transport(message) => AppError::coded_retryable(
            StatusCode::BAD_GATEWAY,
            "dev_container_kubernetes_error",
            format!("kubernetes API: {message}"),
        ),
        SessionKubeError::Api { status, body } => AppError::coded_retryable(
            StatusCode::BAD_GATEWAY,
            "dev_container_kubernetes_error",
            format!("kubernetes API returned {status}: {body}"),
        ),
    }
}

async fn require_target_row(
    state: &AppState,
    tenant: &str,
    id: Option<&str>,
    workspace_id: Option<&str>,
) -> Result<store::DevEnvRow, AppError> {
    validate_target(id, workspace_id)?;
    let row = match (id, workspace_id) {
        (Some(id), Some(workspace_id)) => match store::find_by_id(&state.pool, tenant, id).await? {
            Some(row) if row.workspace_id == workspace_id => Some(row),
            Some(_) => return Err(target_invalid()),
            None => None,
        },
        (Some(id), None) => store::find_by_id(&state.pool, tenant, id).await?,
        (None, Some(workspace_id)) => {
            store::find_by_workspace(&state.pool, tenant, workspace_id).await?
        }
        (None, None) => return Err(dev_env_not_found()),
    };
    row.ok_or_else(dev_env_not_found)
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Keep the last `max` bytes of `text` on a UTF-8 character boundary; report whether clipped.
fn tail_excerpt(text: &str, max: usize) -> (String, bool) {
    if text.len() <= max {
        return (text.to_owned(), false);
    }
    let mut start = text.len().saturating_sub(max);
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    (text[start..].to_owned(), true)
}

/// Keep at most the first `max` bytes of `text` on a UTF-8 character boundary.
fn head_excerpt(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

fn combine_output(stdout: &str, stderr: &str) -> String {
    match (stdout.is_empty(), stderr.is_empty()) {
        (true, true) => String::new(),
        (false, true) => stdout.to_owned(),
        (true, false) => stderr.to_owned(),
        (false, false) => format!("{stdout}\n{stderr}"),
    }
}

fn signal_from_outcome(outcome: &ExecOutcome) -> Option<String> {
    if outcome.timed_out {
        return Some("timeout".to_owned());
    }
    let reason = outcome.reason.as_deref()?;
    let lower = reason.to_ascii_lowercase();
    if lower.contains("signal") || lower == "oomkilled" {
        Some(reason.to_owned())
    } else {
        None
    }
}

/// Resolve the relative work directory for a recipe from the spec `workdir` and the recipe `cwd`.
fn gate_working_dir(workdir: &str, cwd: Option<&str>) -> Option<String> {
    let base = workdir.trim();
    let base = if base.is_empty() || base == "." {
        None
    } else {
        Some(base)
    };
    let recipe = cwd
        .map(str::trim)
        .filter(|value| !value.is_empty() && *value != ".");
    match (base, recipe) {
        (None, None) => None,
        (Some(base), None) => Some(base.to_owned()),
        (None, Some(recipe)) => Some(recipe.to_owned()),
        (Some(base), Some(recipe)) => Some(format!("{base}/{recipe}")),
    }
}

fn error_run(recipe: &GateRecipe, message: &str, duration_ms: u64) -> GateRun {
    let (output_tail, truncated) = tail_excerpt(message, MAX_GATE_OUTPUT_TAIL_BYTES);
    GateRun {
        name: recipe.name.clone(),
        argv: recipe.argv.clone(),
        exit_code: None,
        signal: None,
        duration_ms,
        output_tail,
        truncated,
        fast: true,
        status: "error".to_owned(),
    }
}

async fn run_recipe(
    kube: &SessionKube,
    pod_name: &str,
    spec: &DevEnvSpec,
    recipe: &GateRecipe,
) -> GateRun {
    let cwd = gate_working_dir(&spec.workdir, recipe.cwd.as_deref());
    let planned = build_exec_argv(&recipe.argv, cwd.as_deref());
    let timeout_seconds = recipe
        .timeout
        .unwrap_or(DEFAULT_GATE_TIMEOUT_SECONDS)
        .clamp(1, MAX_GATE_TIMEOUT_SECONDS);
    let started = Instant::now();
    let outcome = match kube
        .exec(
            pod_name,
            &planned,
            None,
            Duration::from_secs(u64::from(timeout_seconds)),
        )
        .await
    {
        Ok(outcome) => outcome,
        Err(error) => {
            return error_run(recipe, &error.to_string(), elapsed_ms(started));
        }
    };
    let combined = combine_output(&outcome.stdout, &outcome.stderr);
    let (output_tail, tail_clipped) = tail_excerpt(&combined, MAX_GATE_OUTPUT_TAIL_BYTES);
    let truncated = tail_clipped || outcome.stdout_truncated || outcome.stderr_truncated;
    let status = if outcome.timed_out {
        "error"
    } else if outcome.success {
        "pass"
    } else if outcome.exit_code.is_some() {
        "fail"
    } else {
        "error"
    };
    GateRun {
        name: recipe.name.clone(),
        argv: recipe.argv.clone(),
        exit_code: if outcome.success && outcome.exit_code.is_none() {
            Some(0)
        } else {
            outcome.exit_code
        },
        signal: signal_from_outcome(&outcome),
        duration_ms: outcome.duration_ms,
        output_tail,
        truncated,
        fast: true,
        status: status.to_owned(),
    }
}

fn aggregate_status(gates: &[GateRun]) -> &'static str {
    if gates.iter().any(|gate| gate.status == "error") {
        "error"
    } else if gates.iter().any(|gate| gate.status == "fail") {
        "fail"
    } else {
        "pass"
    }
}

/// Run one or all declared `gates.fast[]` recipes inside the workspace's dev container.
///
/// The container is opened/reused/reconstructed through the U10 lifecycle when needed. Results
/// are advisory `coding.gate_run/1` records with `fast: true` and no CI verdict field.
///
/// # Errors
///
/// `dev_env_target_required`/`dev_env_target_invalid`/`dev_env_gate_not_defined` (400),
/// `dev_env_not_found` (404), container lifecycle errors from `open` (409/422/503) and database
/// failures.
#[allow(clippy::too_many_lines)] // reason: one linear protocol over target resolution, container open and recipe execution.
pub async fn run_gates(
    state: &AppState,
    tenant: &str,
    req: &RunGatesRequest,
) -> Result<GateRunResponse, AppError> {
    validate_target(req.id.as_deref(), req.workspace_id.as_deref())?;
    let row = match require_target_row(
        state,
        tenant,
        req.id.as_deref(),
        req.workspace_id.as_deref(),
    )
    .await
    {
        Ok(row) => row,
        Err(error) => {
            let missing_workspace_row = req.id.is_none()
                && req.workspace_id.is_some()
                && matches!(&error, AppError::Coded { code, .. } if *code == "dev_env_not_found");
            if !missing_workspace_row {
                return Err(error);
            }
            let workspace_id = req.workspace_id.clone().unwrap_or_default();
            let _ = runtime::open(
                state,
                tenant,
                &OpenDevContainerRequest {
                    workspace_id: workspace_id.clone(),
                    expected_revision: None,
                    retry: false,
                },
            )
            .await?;
            store::find_by_workspace(&state.pool, tenant, &workspace_id)
                .await?
                .ok_or_else(dev_env_not_found)?
        }
    };
    let view = runtime::open(
        state,
        tenant,
        &OpenDevContainerRequest {
            workspace_id: row.workspace_id.clone(),
            expected_revision: None,
            retry: false,
        },
    )
    .await?;
    if view.state != "running" {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "dev_container_not_running",
            format!(
                "dev environment {} is {}; open it before running gates",
                view.id, view.state
            ),
        ));
    }
    let pod_name = view
        .pod_name
        .clone()
        .ok_or_else(|| AppError::Unavailable("the dev container has no Pod name".to_owned()))?;
    let row = store::find_by_workspace(&state.pool, tenant, &view.workspace_id)
        .await?
        .ok_or_else(dev_env_not_found)?;
    let spec = row.spec()?;
    let recipes: Vec<GateRecipe> = match req.name.as_deref() {
        Some(name) => {
            let trimmed = name.trim();
            let selected: Vec<GateRecipe> = spec
                .gates
                .fast
                .iter()
                .filter(|recipe| recipe.name.as_str() == trimmed)
                .cloned()
                .collect();
            if selected.is_empty() {
                let available: Vec<&str> = spec
                    .gates
                    .fast
                    .iter()
                    .map(|recipe| recipe.name.as_str())
                    .collect();
                return Err(gate_not_defined(format!(
                    "no fast gate named {trimmed:?}; declared gates: {available:?}"
                )));
            }
            selected
        }
        None => spec.gates.fast.clone(),
    };
    if recipes.is_empty() {
        return Err(gate_not_defined(
            "the dev-environment spec declares no gates.fast[] recipes",
        ));
    }
    let kube = SessionKube::from_env_dev().map_err(map_kube_error)?;
    let mut gates = Vec::with_capacity(recipes.len());
    for recipe in &recipes {
        gates.push(run_recipe(&kube, &pod_name, &spec, recipe).await);
    }
    let status = aggregate_status(&gates).to_owned();
    Ok(GateRunResponse {
        contract: GATE_RUN_CONTRACT.to_owned(),
        advisory: true,
        fast: true,
        dev_env_id: row.id,
        workspace_id: row.workspace_id,
        revision: row.container_revision.unwrap_or(row.revision),
        status,
        gates,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// CI evidence and deterministic failure summary (U13 P2/P3)
// ─────────────────────────────────────────────────────────────────────────────

/// True when a GitHub conclusion means failure.
#[must_use]
pub fn is_failing_conclusion(conclusion: &str) -> bool {
    FAILING_CONCLUSIONS.contains(&conclusion)
}

/// Map a `ci_wait` state spelling (`success`/`failure`/`cancelled`/`pending`) to the
/// three-valued check verdict. Missing checks stay `pending`; they are never `passed`.
#[must_use]
pub fn check_verdict_for_state(state: &str) -> &'static str {
    match state {
        "success" => "passed",
        "failure" | "cancelled" => "failed",
        _ => "pending",
    }
}

/// Pick the Actions run id observed in a CI snapshot: the failing run when the verdict failed,
/// otherwise the first run with an id.
#[must_use]
pub fn snapshot_run_id(snapshot: Option<&Value>, check_verdict: &str) -> Option<u64> {
    let runs = snapshot?.get("actions_runs").and_then(Value::as_array)?;
    if check_verdict == "failed"
        && let Some(failed) = runs.iter().find(|run| {
            run.get("conclusion")
                .and_then(Value::as_str)
                .is_some_and(is_failing_conclusion)
        })
        && let Some(id) = failed.get("id").and_then(Value::as_u64)
    {
        return Some(id);
    }
    runs.iter()
        .find_map(|run| run.get("id").and_then(Value::as_u64))
}

/// Build the inline CI evidence record for one bounded wait.
#[allow(clippy::too_many_arguments)] // reason: one flat evidence shape matching the wire contract.
#[must_use]
pub fn evidence_for_snapshot(
    repo: &str,
    snapshot: Option<&Value>,
    pr: Option<u32>,
    commit: Option<&str>,
    branch: Option<&str>,
    check_verdict: &str,
    waited_ms: u64,
) -> CiEvidence {
    let head_sha = snapshot
        .and_then(|value| value.get("head_sha"))
        .and_then(Value::as_str)
        .filter(|sha| !sha.is_empty())
        .map(str::to_owned)
        .or_else(|| commit.map(str::to_owned));
    let branch = branch
        .map(str::to_owned)
        .or_else(|| {
            snapshot
                .and_then(|value| value.get("pull_request"))
                .and_then(|pull| pull.get("head_ref"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .or_else(|| {
            snapshot
                .and_then(|value| value.get("branch"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        });
    let run_id = snapshot_run_id(snapshot, check_verdict);
    CiEvidence {
        repo: repo.to_owned(),
        head_sha,
        branch,
        pr,
        run_id,
        check_verdict: check_verdict.to_owned(),
        waited_ms,
        failure_summary: None,
    }
}

const ERROR_LINE_MARKERS: &[&str] = &[
    "##[error]",
    "error[",
    "error:",
    " error ",
    "panicked at",
    "traceback (most recent call last)",
    "fatal:",
    "failed:",
    "assertion failed",
];

fn is_error_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    ERROR_LINE_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

fn jobs_array(jobs: &Value) -> &[Value] {
    if let Some(items) = jobs.as_array() {
        return items;
    }
    jobs.get("jobs")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn job_fails(job: &Value) -> bool {
    job.get("conclusion")
        .and_then(Value::as_str)
        .is_some_and(is_failing_conclusion)
}

fn step_fails(step: &Value) -> bool {
    step.get("conclusion")
        .and_then(Value::as_str)
        .is_some_and(is_failing_conclusion)
}

fn first_failing_step(failing_jobs: &[&Value]) -> Option<Value> {
    for job in failing_jobs {
        let job_name = job.get("name").and_then(Value::as_str).unwrap_or("");
        let job_id = job.get("id").cloned().unwrap_or(Value::Null);
        if let Some(steps) = job.get("steps").and_then(Value::as_array) {
            for step in steps {
                if !step_fails(step) {
                    continue;
                }
                return Some(json!({
                    "job": job_name,
                    "job_id": job_id,
                    "step": step.get("name").and_then(Value::as_str).unwrap_or(""),
                    "step_number": step.get("number").cloned().unwrap_or(Value::Null),
                    "conclusion": step.get("conclusion").cloned().unwrap_or(Value::Null),
                }));
            }
        }
    }
    None
}

fn error_excerpt(log_text: &str) -> (String, Option<String>, Option<usize>, bool) {
    let mut lines: Vec<(usize, &str)> = Vec::new();
    let mut offset = 0usize;
    for line in log_text.split_inclusive('\n') {
        lines.push((offset, line));
        offset += line.len();
    }
    let match_index = lines.iter().position(|(_, line)| is_error_line(line));
    let (start_byte, error_line, error_line_number) = match match_index {
        Some(index) => {
            let context_start = index.saturating_sub(ERROR_CONTEXT_LINES);
            let line_text = lines[index].1.trim_end_matches(['\r', '\n']);
            (
                lines[context_start].0,
                Some(head_excerpt(line_text, MAX_FIRST_ERROR_LINE_BYTES)),
                Some(index + 1),
            )
        }
        None => (0, None, None),
    };
    let rest = &log_text[start_byte..];
    if rest.len() <= MAX_FAILURE_LOG_EXCERPT_BYTES {
        return (rest.to_owned(), error_line, error_line_number, false);
    }
    let mut end = MAX_FAILURE_LOG_EXCERPT_BYTES;
    while end > 0 && !rest.is_char_boundary(end) {
        end -= 1;
    }
    (rest[..end].to_owned(), error_line, error_line_number, true)
}

/// Deterministically shape a failed Actions run's jobs/steps and log text into a failure summary.
///
/// The summary names the failing checks (job names), the first failing step, the first real
/// error line and a log excerpt bounded to [`MAX_FAILURE_LOG_EXCERPT_BYTES`] (16 KiB). Log text is
/// treated strictly as data: nothing in it is executed and no instruction in it is followed.
#[must_use]
pub fn failure_summary(run: &Value, jobs: &Value, log_text: &str) -> Value {
    let all_jobs = jobs_array(jobs);
    let failing_jobs: Vec<&Value> = all_jobs.iter().filter(|job| job_fails(job)).collect();
    let mut failing_checks: Vec<String> = failing_jobs
        .iter()
        .map(|job| {
            job.get("name")
                .and_then(Value::as_str)
                .filter(|name| !name.is_empty())
                .map_or_else(
                    || {
                        job.get("id")
                            .map_or_else(|| "unnamed-job".to_owned(), ToString::to_string)
                    },
                    str::to_owned,
                )
        })
        .collect();
    if failing_checks.is_empty()
        && run
            .get("conclusion")
            .and_then(Value::as_str)
            .is_some_and(is_failing_conclusion)
        && let Some(name) = run
            .get("name")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
    {
        failing_checks.push(name.to_owned());
    }
    let failing_job_entries: Vec<Value> = failing_jobs
        .iter()
        .map(|job| {
            json!({
                "id": job.get("id").cloned().unwrap_or(Value::Null),
                "name": job.get("name").cloned().unwrap_or(Value::Null),
                "conclusion": job.get("conclusion").cloned().unwrap_or(Value::Null),
                "html_url": job.get("html_url").cloned().unwrap_or(Value::Null),
            })
        })
        .collect();
    let first_step = first_failing_step(&failing_jobs);
    let (log_excerpt, first_error_line, first_error_line_number, log_excerpt_truncated) =
        error_excerpt(log_text);
    let run_id = run
        .get("id")
        .and_then(Value::as_u64)
        .or_else(|| jobs.get("run_id").and_then(Value::as_u64));
    json!({
        "run_id": run_id,
        "run_name": run.get("name").cloned().unwrap_or(Value::Null),
        "head_sha": run.get("head_sha").cloned().unwrap_or(Value::Null),
        "conclusion": run.get("conclusion").cloned().unwrap_or(Value::Null),
        "failing_checks": failing_checks,
        "failing_jobs": failing_job_entries,
        "first_failing_step": first_step,
        "first_error_line": first_error_line,
        "first_error_line_number": first_error_line_number,
        "log_excerpt": log_excerpt,
        "log_excerpt_bytes": log_excerpt.len(),
        "log_excerpt_truncated": log_excerpt_truncated,
        "truncated": log_excerpt_truncated,
        "max_log_excerpt_bytes": MAX_FAILURE_LOG_EXCERPT_BYTES,
        "log_treated_as_data": true,
        "log_executed": false,
    })
}

fn read_le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice: [u8; 2] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

fn read_le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

/// Offset of the ZIP end-of-central-directory record, when `bytes` is a ZIP archive.
fn zip_eocd_offset(bytes: &[u8]) -> Option<usize> {
    let last = bytes.len().checked_sub(22)?;
    let earliest = last.saturating_sub(usize::from(u16::MAX));
    (earliest..=last)
        .rev()
        .find(|&offset| bytes.get(offset..offset + 4) == Some(&b"PK\x05\x06"[..]))
}

/// Extract the UTF-8 text entries of a bounded Actions log ZIP archive (stored or deflated).
///
/// Never inflates past [`MAX_ZIP_LOG_TEXT_BYTES`], never executes anything and returns `None`
/// for an archive it cannot parse (zip64, truncated, encrypted-only, unsupported method).
#[allow(clippy::similar_names)] // reason: ZIP header field names (name_len, local_name_len, …).
fn zip_log_text(bytes: &[u8]) -> Option<String> {
    use std::io::Read as _;
    let eocd = zip_eocd_offset(bytes)?;
    let raw_count = read_le_u16(bytes, eocd + 10)?;
    let raw_directory = read_le_u32(bytes, eocd + 16)?;
    if raw_count == u16::MAX || raw_directory == u32::MAX {
        return None;
    }
    let entry_count = usize::from(raw_count);
    let mut cursor = usize::try_from(raw_directory).ok()?;
    let mut text = String::new();
    for _ in 0..entry_count.min(MAX_ZIP_ENTRIES) {
        if read_le_u32(bytes, cursor)? != 0x0201_4b50 {
            break;
        }
        let flags = read_le_u16(bytes, cursor + 8)?;
        let method = read_le_u16(bytes, cursor + 10)?;
        let compressed_size = usize::try_from(read_le_u32(bytes, cursor + 20)?).ok()?;
        let name_len = usize::from(read_le_u16(bytes, cursor + 28)?);
        let extra_len = usize::from(read_le_u16(bytes, cursor + 30)?);
        let comment_len = usize::from(read_le_u16(bytes, cursor + 32)?);
        let local_offset = usize::try_from(read_le_u32(bytes, cursor + 42)?).ok()?;
        let name_start = cursor.checked_add(46)?;
        let name_end = name_start.checked_add(name_len)?;
        let name = bytes
            .get(name_start..name_end)
            .map_or_else(String::new, |raw| String::from_utf8_lossy(raw).into_owned());
        cursor = name_end.checked_add(extra_len)?.checked_add(comment_len)?;
        if name.ends_with('/') || flags & 0x0001 != 0 {
            continue;
        }
        let remainder = MAX_ZIP_LOG_TEXT_BYTES.saturating_sub(text.len());
        if remainder == 0 {
            break;
        }
        if read_le_u32(bytes, local_offset)? != 0x0403_4b50 {
            continue;
        }
        let local_name_len = usize::from(read_le_u16(bytes, local_offset + 26)?);
        let local_extra_len = usize::from(read_le_u16(bytes, local_offset + 28)?);
        let data_start = local_offset
            .checked_add(30)?
            .checked_add(local_name_len)?
            .checked_add(local_extra_len)?;
        let data_end = data_start.checked_add(compressed_size)?;
        let data = bytes.get(data_start..data_end)?;
        let limit = u64::try_from(remainder).unwrap_or(u64::MAX);
        let decoded = match method {
            0 => data
                .get(..remainder.min(data.len()))
                .unwrap_or(data)
                .to_vec(),
            8 => {
                let mut buffer = Vec::new();
                let mut reader = flate2::read::DeflateDecoder::new(data).take(limit);
                if reader.read_to_end(&mut buffer).is_err() {
                    continue;
                }
                buffer
            }
            _ => continue,
        };
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&String::from_utf8_lossy(&decoded));
    }
    Some(text)
}

fn logs_text_from_document(logs: &Value) -> String {
    if let Some(raw) = logs.as_str() {
        return raw.to_owned();
    }
    let Some(content) = logs.get("content").and_then(Value::as_str) else {
        return String::new();
    };
    if logs.get("encoding").and_then(Value::as_str) != Some("base64") {
        return content.to_owned();
    }
    crate::workspace::base64_decode(content).map_or_else(
        |_| content.to_owned(),
        |bytes| {
            if bytes.starts_with(b"PK\x03\x04") {
                zip_log_text(&bytes).unwrap_or_else(|| String::from_utf8_lossy(&bytes).into_owned())
            } else {
                String::from_utf8_lossy(&bytes).into_owned()
            }
        },
    )
}

/// [`failure_summary`] over an `actions_runs_logs` document (`{encoding, content}`) or plain text.
///
/// Base64 content is decoded and, when it is a GitHub Actions log ZIP archive, its text entries
/// are extracted up to a bounded size. Non-text bytes are never interpreted and nothing is
/// executed.
#[must_use]
pub fn failure_summary_from_documents(run: &Value, jobs: &Value, logs: &Value) -> Value {
    let text = logs_text_from_document(logs);
    failure_summary(run, jobs, &text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tail_and_head_excerpts_stay_on_utf8_boundaries() {
        let (tail, clipped) = tail_excerpt("abcdef", 3);
        assert_eq!(tail, "def");
        assert!(clipped);
        let (tail, clipped) = tail_excerpt("éé", 3);
        assert!(tail.len() <= 3);
        assert!(clipped);
        assert_eq!(head_excerpt("abcdef", 3), "abc");
    }

    #[test]
    fn check_verdict_never_turns_missing_into_passed() {
        assert_eq!(check_verdict_for_state("success"), "passed");
        assert_eq!(check_verdict_for_state("failure"), "failed");
        assert_eq!(check_verdict_for_state("cancelled"), "failed");
        assert_eq!(check_verdict_for_state("pending"), "pending");
        assert_eq!(check_verdict_for_state("absent"), "pending");
    }

    #[test]
    fn evidence_names_branch_from_pull_or_caller() {
        let snapshot = json!({
            "head_sha": "abc",
            "pull_request": {"head_ref": "feature/x"},
            "actions_runs": [{"id": 7, "conclusion": "success"}]
        });
        let evidence =
            evidence_for_snapshot("o/r", Some(&snapshot), Some(2), None, None, "passed", 12);
        assert_eq!(evidence.branch.as_deref(), Some("feature/x"));
        assert_eq!(evidence.run_id, Some(7));
        assert_eq!(evidence.waited_ms, 12);
        let commit =
            evidence_for_snapshot("o/r", None, None, Some("abc"), Some("main"), "pending", 5);
        assert_eq!(commit.branch.as_deref(), Some("main"));
        assert_eq!(commit.head_sha.as_deref(), Some("abc"));
        assert_eq!(commit.run_id, None);
    }

    #[test]
    fn failure_summary_prefers_failed_run_and_first_failing_step() {
        let run = json!({"id": 9, "name": "CI", "conclusion": "failure"});
        let jobs = json!({"jobs": [
            {"id": 1, "name": "ok", "conclusion": "success", "steps": []},
            {"id": 2, "name": "unit", "conclusion": "failure", "steps": [
                {"number": 1, "name": "checkout", "conclusion": "success"},
                {"number": 2, "name": "cargo test", "conclusion": "failure"}
            ]},
            {"id": 3, "name": "lint", "conclusion": "failure", "steps": []}
        ]});
        let summary = failure_summary(&run, &jobs, "ok\nline\nerror: boom\ntail\n");
        assert_eq!(summary["failing_checks"], json!(["unit", "lint"]));
        assert_eq!(summary["first_failing_step"]["job"], "unit");
        assert_eq!(summary["first_failing_step"]["step"], "cargo test");
        assert_eq!(summary["first_error_line"], "error: boom");
        assert!(
            summary["log_excerpt"].as_str().unwrap_or("").len() <= MAX_FAILURE_LOG_EXCERPT_BYTES
        );
        assert_eq!(summary["log_executed"], false);
    }

    #[test]
    fn failure_summary_bounds_huge_logs() {
        use std::fmt::Write as _;
        let run = json!({"id": 1, "name": "CI", "conclusion": "failure"});
        let jobs = json!([]);
        let mut log = String::from("start\n");
        log.push_str("error: first problem\n");
        for index in 0..5000 {
            let _ = writeln!(log, "filler line {index}");
        }
        let summary = failure_summary(&run, &jobs, &log);
        let excerpt = summary["log_excerpt"].as_str().unwrap_or("");
        assert!(excerpt.len() <= MAX_FAILURE_LOG_EXCERPT_BYTES);
        assert_eq!(summary["log_excerpt_truncated"], true);
        assert_eq!(summary["truncated"], true);
        assert_eq!(summary["first_error_line"], "error: first problem");
    }

    fn build_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        use std::io::Write as _;
        let mut out = Vec::new();
        let mut directory = Vec::new();
        for (name, data, deflate) in entries {
            let compressed = if *deflate {
                let mut encoder =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                encoder.write_all(data).expect("deflate");
                encoder.finish().expect("finish deflate")
            } else {
                (*data).to_vec()
            };
            let local_offset = u32::try_from(out.len()).expect("offset fits");
            let method: u16 = if *deflate { 8 } else { 0 };
            let name_len = u16::try_from(name.len()).expect("name fits");
            let comp_len = u32::try_from(compressed.len()).expect("compressed fits");
            let raw_len = u32::try_from(data.len()).expect("raw fits");
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&comp_len.to_le_bytes());
            out.extend_from_slice(&raw_len.to_le_bytes());
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&compressed);
            directory.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            directory.extend_from_slice(&20u16.to_le_bytes());
            directory.extend_from_slice(&20u16.to_le_bytes());
            directory.extend_from_slice(&0u16.to_le_bytes());
            directory.extend_from_slice(&method.to_le_bytes());
            directory.extend_from_slice(&0u16.to_le_bytes());
            directory.extend_from_slice(&0u16.to_le_bytes());
            directory.extend_from_slice(&0u32.to_le_bytes());
            directory.extend_from_slice(&comp_len.to_le_bytes());
            directory.extend_from_slice(&raw_len.to_le_bytes());
            directory.extend_from_slice(&name_len.to_le_bytes());
            directory.extend_from_slice(&0u16.to_le_bytes());
            directory.extend_from_slice(&0u16.to_le_bytes());
            directory.extend_from_slice(&0u16.to_le_bytes());
            directory.extend_from_slice(&0u16.to_le_bytes());
            directory.extend_from_slice(&0u32.to_le_bytes());
            directory.extend_from_slice(&local_offset.to_le_bytes());
            directory.extend_from_slice(name.as_bytes());
        }
        let directory_offset = u32::try_from(out.len()).expect("offset fits");
        let directory_size = u32::try_from(directory.len()).expect("size fits");
        let count = u16::try_from(entries.len()).expect("count fits");
        out.extend_from_slice(&directory);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&directory_size.to_le_bytes());
        out.extend_from_slice(&directory_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn failure_summary_reads_zip_log_archives_as_data() {
        let run = json!({"id": 5, "name": "CI", "conclusion": "failure"});
        let jobs = json!({"jobs": [{
            "id": 1,
            "name": "unit",
            "conclusion": "failure",
            "steps": [{"number": 2, "name": "cargo test", "conclusion": "failure"}]
        }]});
        for deflate in [false, true] {
            let zip = build_zip(&[
                ("unit/1_checkout.txt", b"checkout ok\n", deflate),
                (
                    "unit/2_cargo test.txt",
                    b"running\nerror: defective widget\nmore\n",
                    deflate,
                ),
            ]);
            let logs_doc = json!({
                "encoding": "base64",
                "content": crate::workspace::base64_encode(&zip)
            });
            let summary = failure_summary_from_documents(&run, &jobs, &logs_doc);
            assert_eq!(summary["first_error_line"], "error: defective widget");
            assert_eq!(summary["first_failing_step"]["step"], "cargo test");
            assert_eq!(summary["truncated"], false);
            assert_eq!(summary["log_treated_as_data"], true);
        }
    }
}
