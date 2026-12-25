//! Worker-side `ci_wait` job kind: poll GitHub check runs and Actions runs for a pull request or
//! commit until they reach a terminal state or the CI-wait timeout expires.
//!
//! No source tree is used or required: the job parses `input.ci_wait`, checks the source
//! allowlist, and reads GitHub through the App using the same internal snapshot helper as the
//! gateway (`commits_checks` / `pulls_checks`). A missing check is never treated as success:
//! success needs at least one successful check or completed Actions run, no pending check or run,
//! and no failing/cancelled conclusion.

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use utoipa::ToSchema;

use crate::domain::{JobError, JobInput, JobKind};
use crate::error::AppError;
use crate::github_app::GitHubApp;
use crate::github_gateway::{self, GithubAllowlists};
use crate::store::JobClaim;

/// Default CI-wait timeout in seconds when the spec omits `timeout_seconds`.
pub const DEFAULT_CI_WAIT_TIMEOUT_SECONDS: u64 = 900;
/// Largest CI-wait timeout accepted.
pub const MAX_CI_WAIT_TIMEOUT_SECONDS: u64 = 86_400;
/// First poll interval.
const INITIAL_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// Largest poll interval after exponential backoff.
const MAX_POLL_INTERVAL: Duration = Duration::from_secs(10);
/// Extra time bound for fetching failure jobs/logs when the terminal failing snapshot already
/// arrived at or past the wait deadline. The normal bound is the remaining wait budget.
const FAILURE_SUMMARY_FETCH_FALLBACK_SECONDS: u64 = 15;

/// The closed input of a `ci_wait` job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CiWaitSpec {
    /// The repository to watch, `owner/name` on github.com.
    pub repo: String,
    /// Pull request number whose head checks/runs are watched. Mutually exclusive with `commit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr: Option<u64>,
    /// Commit SHA whose checks/runs are watched. Mutually exclusive with `pr`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    /// Branch name carried into the inline evidence record (for a PR wait, the snapshot's PR
    /// head ref is used when this is omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Maximum seconds to wait before answering `timed_out`; default 900, 1..=86400.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u64>,
}

/// Closed terminal/pending state derived from one CI snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CiState {
    /// At least one success signal and nothing pending, failing or cancelled.
    Success,
    /// A failing check/run or failing combined status was observed (terminal).
    Failure,
    /// A cancelled check/run was observed and nothing failed (terminal).
    Cancelled,
    /// Work is still running, checks have not appeared yet, or only neutral/skipped results
    /// exist (never success).
    Pending,
}

impl CiState {
    /// Wire spelling used in the result's `state` field.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Cancelled => "cancelled",
            Self::Pending => "pending",
        }
    }
}

/// Validated CI-wait parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ValidatedSpec {
    repo: String,
    pr: Option<u32>,
    commit: Option<String>,
    branch: Option<String>,
    timeout_seconds: u64,
}

/// Poll pacing seam.
#[derive(Debug, Clone, Copy)]
pub struct CiWaitPacing {
    /// First wait between polls.
    pub initial: Duration,
    /// Largest wait between polls after backoff.
    pub max: Duration,
}

impl Default for CiWaitPacing {
    fn default() -> Self {
        Self {
            initial: INITIAL_POLL_INTERVAL,
            max: MAX_POLL_INTERVAL,
        }
    }
}

fn invalid(message: impl Into<String>) -> JobError {
    JobError {
        code: "invalid_job_spec".to_owned(),
        message: message.into(),
        details: None,
        retryable: false,
    }
}

fn validate_repo(repo: &str) -> Result<(), JobError> {
    let mut parts = repo.split('/');
    let (Some(owner), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(invalid(format!(
            "input.ci_wait.repo {repo:?} must be exactly `owner/name`"
        )));
    };
    let owner_ok = !owner.is_empty()
        && owner.len() <= 39
        && owner
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && !owner.starts_with('-')
        && !owner.ends_with('-');
    let name_ok = !name.is_empty()
        && name.len() <= 100
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        && name != "."
        && name != "..";
    if repo.len() <= 140 && !repo.contains("..") && owner_ok && name_ok {
        Ok(())
    } else {
        Err(invalid(format!(
            "input.ci_wait.repo {repo:?} is not a valid GitHub owner/name"
        )))
    }
}

fn resolve_spec(spec: &CiWaitSpec) -> Result<ValidatedSpec, JobError> {
    validate_repo(&spec.repo)?;
    if spec.pr.is_some() == spec.commit.is_some() {
        return Err(invalid(
            "input.ci_wait must carry exactly one of pr or commit",
        ));
    }
    let pr = match spec.pr {
        Some(0) => {
            return Err(invalid("input.ci_wait.pr must be >= 1"));
        }
        Some(number) => Some(u32::try_from(number).map_err(|_| {
            invalid("input.ci_wait.pr is out of range for a GitHub pull request number")
        })?),
        None => None,
    };
    let commit = match &spec.commit {
        Some(commit) => {
            let trimmed = commit.trim();
            let valid = !trimmed.is_empty()
                && trimmed.len() <= 40
                && trimmed.bytes().all(|byte| byte.is_ascii_hexdigit());
            if !valid {
                return Err(invalid(
                    "input.ci_wait.commit must be 1..=40 hexadecimal characters",
                ));
            }
            Some(trimmed.to_ascii_lowercase())
        }
        None => None,
    };
    let branch = match &spec.branch {
        Some(raw) => {
            let trimmed = raw.trim();
            let valid = !trimmed.is_empty()
                && trimmed.len() <= 255
                && !trimmed
                    .bytes()
                    .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace());
            if !valid {
                return Err(invalid(
                    "input.ci_wait.branch must be 1..=255 bytes without whitespace or control \
                     characters",
                ));
            }
            Some(trimmed.to_owned())
        }
        None => None,
    };
    let timeout_seconds = spec
        .timeout_seconds
        .unwrap_or(DEFAULT_CI_WAIT_TIMEOUT_SECONDS);
    if timeout_seconds == 0 || timeout_seconds > MAX_CI_WAIT_TIMEOUT_SECONDS {
        return Err(invalid(format!(
            "input.ci_wait.timeout_seconds must be 1..={MAX_CI_WAIT_TIMEOUT_SECONDS}"
        )));
    }
    Ok(ValidatedSpec {
        repo: spec.repo.trim().to_owned(),
        pr,
        commit,
        branch,
        timeout_seconds,
    })
}

/// Validate a `ci_wait` spec at submit time.
///
/// # Errors
///
/// The same `invalid_job_spec` errors the worker reports for a malformed `ci_wait` spec.
pub fn validate_spec(spec: &CiWaitSpec) -> Result<(), JobError> {
    resolve_spec(spec).map(|_| ())
}

/// Effective timeout: the CI-wait timeout capped so the job can report `timed_out` before its
/// own deadline. `None` when the job deadline is not positive.
fn effective_timeout(spec_timeout: u64, claim_timeout_seconds: i64) -> (u64, bool) {
    let Ok(job_timeout) = u64::try_from(claim_timeout_seconds.max(1)) else {
        return (spec_timeout, false);
    };
    if spec_timeout > job_timeout {
        (job_timeout, true)
    } else {
        (spec_timeout, false)
    }
}

fn is_failing_conclusion(conclusion: &str) -> bool {
    matches!(
        conclusion,
        "failure" | "timed_out" | "action_required" | "startup_failure" | "stale"
    )
}

/// Classify one snapshot into a terminal or pending state.
///
/// Precedence: failure > cancelled > pending > success. Success requires at least one explicit
/// success signal (a completed successful check run, a successful Actions run, or a non-empty
/// successful combined status) and no pending/failing/cancelled signal. Missing checks stay
/// `Pending`; skipped/neutral-only results stay `Pending`.
#[must_use]
pub fn classify(snapshot: &Value) -> CiState {
    let mut success = false;
    let mut failure = false;
    let mut cancelled = false;
    let mut pending = false;

    if let Some(runs) = snapshot.get("check_runs").and_then(Value::as_array) {
        for run in runs {
            let status = run.get("status").and_then(Value::as_str).unwrap_or("");
            let conclusion = run.get("conclusion").and_then(Value::as_str);
            if status != "completed" {
                pending = true;
                continue;
            }
            match conclusion {
                Some("success") => success = true,
                Some(value) if is_failing_conclusion(value) => failure = true,
                Some("cancelled") => cancelled = true,
                Some("neutral" | "skipped") => {}
                _ => pending = true,
            }
        }
    }
    if let Some(combined) = snapshot.get("combined_status").and_then(Value::as_object) {
        let state = combined.get("state").and_then(Value::as_str).unwrap_or("");
        let total = combined
            .get("statuses_total")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let successes = combined
            .get("successes")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        match state {
            "failure" | "error" => failure = true,
            "pending" if total > 0 => pending = true,
            "success" if total > 0 && successes > 0 => success = true,
            _ => {}
        }
    }
    if let Some(runs) = snapshot.get("actions_runs").and_then(Value::as_array) {
        for run in runs {
            let status = run.get("status").and_then(Value::as_str).unwrap_or("");
            let conclusion = run.get("conclusion").and_then(Value::as_str);
            if status != "completed" {
                pending = true;
                continue;
            }
            match conclusion {
                Some("success") => success = true,
                Some(value) if is_failing_conclusion(value) => failure = true,
                Some("cancelled") => cancelled = true,
                Some("neutral" | "skipped") => {}
                _ => pending = true,
            }
        }
    }

    if failure {
        CiState::Failure
    } else if cancelled {
        CiState::Cancelled
    } else if pending {
        CiState::Pending
    } else if success {
        CiState::Success
    } else {
        CiState::Pending
    }
}

fn check_conclusions(snapshot: Option<&Value>) -> Vec<Value> {
    let mut out = Vec::new();
    let Some(snapshot) = snapshot else {
        return out;
    };
    if let Some(runs) = snapshot.get("check_runs").and_then(Value::as_array) {
        for run in runs {
            out.push(json!({
                "name": run.get("name").cloned().unwrap_or(Value::Null),
                "source": "check_run",
                "status": run.get("status").cloned().unwrap_or(Value::Null),
                "conclusion": run.get("conclusion").cloned().unwrap_or(Value::Null),
                "url": run.get("url").cloned().unwrap_or(Value::Null),
            }));
        }
    }
    if let Some(runs) = snapshot.get("actions_runs").and_then(Value::as_array) {
        for run in runs {
            out.push(json!({
                "name": run.get("name").cloned().unwrap_or(Value::Null),
                "source": "actions_run",
                "status": run.get("status").cloned().unwrap_or(Value::Null),
                "conclusion": run.get("conclusion").cloned().unwrap_or(Value::Null),
                "url": run.get("html_url").cloned().unwrap_or(Value::Null),
            }));
        }
    }
    out
}

fn result_head_sha(snapshot: Option<&Value>) -> Value {
    snapshot
        .and_then(|value| value.get("head_sha"))
        .cloned()
        .unwrap_or(Value::Null)
}

#[allow(clippy::too_many_arguments)] // reason: one honest result builder needs the job identity and timing.
fn build_result(
    state: CiState,
    snapshot: Option<&Value>,
    spec: &ValidatedSpec,
    waited_seconds: u64,
    waited_ms: u64,
    polls: u32,
    last_error: Option<&str>,
    spec_timeout: u64,
    job_timeout: u64,
    capped_by_job_deadline: bool,
    failure_summary: Option<&Value>,
) -> Value {
    let (status, state_name, terminal) = match state {
        CiState::Success => ("succeeded", "success", true),
        CiState::Failure => ("failed", "failure", true),
        CiState::Cancelled => ("failed", "cancelled", true),
        CiState::Pending => ("timeout", "timed_out", false),
    };
    let check_verdict = crate::ci_bridge::check_verdict_for_state(state.as_str());
    let evidence = crate::ci_bridge::evidence_for_snapshot(
        &spec.repo,
        snapshot,
        spec.pr,
        spec.commit.as_deref(),
        spec.branch.as_deref(),
        check_verdict,
        waited_ms,
    )
    .with_failure_summary(failure_summary.cloned());
    let evidence_value = serde_json::to_value(&evidence).unwrap_or(Value::Null);
    let conclusions = check_conclusions(snapshot);
    let check_names: Vec<Value> = conclusions
        .iter()
        .filter_map(|entry| entry.get("name").cloned())
        .filter(|name| !name.is_null())
        .collect();
    let counts = snapshot
        .and_then(|value| value.get("checks"))
        .cloned()
        .unwrap_or(Value::Null);
    let target = match spec.pr {
        Some(pr) => format!("{}#{pr}", spec.repo),
        None => format!(
            "{}@{}",
            spec.repo,
            spec.commit.as_deref().unwrap_or_default()
        ),
    };
    let summary = match state {
        CiState::Success => format!("ci_wait: success for {target}"),
        CiState::Failure => format!("ci_wait: failure for {target}"),
        CiState::Cancelled => format!("ci_wait: cancelled for {target}"),
        CiState::Pending => format!(
            "ci_wait: timed out after {waited_seconds}s for {target}; CI was still pending or \
             missing checks"
        ),
    };
    let mut result = json!({
        "status": status,
        "state": state_name,
        "terminal": terminal,
        "summary": summary,
        "repo": spec.repo,
        "pr": spec.pr,
        "commit": spec.commit,
        "head_sha": result_head_sha(snapshot),
        "checks_present": conclusions.len(),
        "check_names": check_names,
        "check_conclusions": conclusions,
        "check_runs": snapshot
            .and_then(|value| value.get("check_runs"))
            .cloned()
            .unwrap_or(Value::Array(Vec::new())),
        "actions_runs": snapshot
            .and_then(|value| value.get("actions_runs"))
            .cloned()
            .unwrap_or(Value::Array(Vec::new())),
        "checks": counts,
        "combined_status": snapshot
            .and_then(|value| value.get("combined_status"))
            .cloned()
            .unwrap_or(Value::Null),
        "timed_out": state == CiState::Pending,
        "timeout_seconds": if capped_by_job_deadline { job_timeout } else { spec_timeout },
        "ci_timeout_seconds": spec_timeout,
        "job_timeout_seconds": job_timeout,
        "capped_by_job_deadline": capped_by_job_deadline,
        "waited_seconds": waited_seconds,
        "waited_ms": waited_ms,
        "polls": polls,
        "last_error": last_error,
        "missing_checks_are_not_success": true,
        "check_verdict": check_verdict,
        "evidence": evidence_value,
    });
    if let Some(summary) = failure_summary {
        result["failure_summary"] = summary.clone();
    }
    result
}

/// The failing Actions run document used to shape a failure summary from the snapshot.
fn failing_run_document(snapshot: Option<&Value>, run_id: Option<u64>, state: CiState) -> Value {
    let runs = snapshot
        .and_then(|value| value.get("actions_runs"))
        .and_then(Value::as_array);
    let mut run = runs
        .and_then(|items| {
            items
                .iter()
                .find(|run| run.get("id").and_then(Value::as_u64) == run_id)
                .or_else(|| {
                    items.iter().find(|run| {
                        run.get("conclusion")
                            .and_then(Value::as_str)
                            .is_some_and(crate::ci_bridge::is_failing_conclusion)
                    })
                })
        })
        .cloned()
        .unwrap_or_else(|| json!({}));
    if run.get("id").and_then(Value::as_u64).is_none()
        && let Some(id) = run_id
    {
        run["id"] = json!(id);
    }
    if run.get("head_sha").and_then(Value::as_str).is_none()
        && let Some(sha) = snapshot
            .and_then(|value| value.get("head_sha"))
            .filter(|sha| !sha.is_null())
            .cloned()
    {
        run["head_sha"] = sha;
    }
    if !run
        .get("conclusion")
        .and_then(Value::as_str)
        .is_some_and(crate::ci_bridge::is_failing_conclusion)
    {
        run["conclusion"] = json!(match state {
            CiState::Cancelled => "cancelled",
            _ => "failure",
        });
    }
    run
}

/// Jobs document for the failure summary: the fetched run jobs when present, else the failing
/// check/run names observed in the snapshot (step-less entries).
fn failing_jobs_document(snapshot: Option<&Value>, fetched: Value) -> Value {
    let fetched_has_jobs = fetched
        .get("jobs")
        .and_then(Value::as_array)
        .is_some_and(|jobs| !jobs.is_empty());
    if fetched_has_jobs {
        return fetched;
    }
    let mut entries: Vec<Value> = Vec::new();
    if let Some(snapshot) = snapshot {
        if let Some(checks) = snapshot.get("check_runs").and_then(Value::as_array) {
            for check in checks {
                if check
                    .get("conclusion")
                    .and_then(Value::as_str)
                    .is_some_and(crate::ci_bridge::is_failing_conclusion)
                {
                    entries.push(json!({
                        "id": check.get("id").cloned().unwrap_or(Value::Null),
                        "name": check.get("name").cloned().unwrap_or(Value::Null),
                        "conclusion": check.get("conclusion").cloned().unwrap_or(Value::Null),
                        "html_url": check.get("url").cloned().unwrap_or(Value::Null),
                        "steps": [],
                    }));
                }
            }
        }
        if entries.is_empty()
            && let Some(runs) = snapshot.get("actions_runs").and_then(Value::as_array)
        {
            for run in runs {
                if run
                    .get("conclusion")
                    .and_then(Value::as_str)
                    .is_some_and(crate::ci_bridge::is_failing_conclusion)
                {
                    entries.push(json!({
                        "id": run.get("id").cloned().unwrap_or(Value::Null),
                        "name": run.get("name").cloned().unwrap_or(Value::Null),
                        "conclusion": run.get("conclusion").cloned().unwrap_or(Value::Null),
                        "html_url": run.get("html_url").cloned().unwrap_or(Value::Null),
                        "steps": [],
                    }));
                }
            }
        }
    }
    let total = entries.len();
    json!({
        "jobs": entries,
        "total_count": total,
        "truncated": false,
        "source": "snapshot",
    })
}

/// Fetch the failing run's jobs/steps and bounded log archive within the wait budget and shape
/// the deterministic failure summary. Returns `None` for a passing or pending verdict.
async fn failure_summary_for_terminal(
    app: &GitHubApp,
    lists: &GithubAllowlists<'_>,
    spec: &ValidatedSpec,
    snapshot: Option<&Value>,
    state: CiState,
    deadline: Instant,
) -> Option<Value> {
    if !matches!(state, CiState::Failure | CiState::Cancelled) {
        return None;
    }
    let check_verdict = crate::ci_bridge::check_verdict_for_state(state.as_str());
    let run_id = crate::ci_bridge::snapshot_run_id(snapshot, check_verdict);
    let run = failing_run_document(snapshot, run_id, state);
    let fetched = if let Some(run_id) = run_id {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let budget = if remaining.is_zero() {
            Duration::from_secs(FAILURE_SUMMARY_FETCH_FALLBACK_SECONDS)
        } else {
            remaining
        };
        match tokio::time::timeout(
            budget,
            crate::github_gateway::ci_run_failure_documents(Some(app), lists, &spec.repo, run_id),
        )
        .await
        {
            Ok(Ok(documents)) => Some((
                documents.get("jobs").cloned().unwrap_or(Value::Null),
                documents.get("logs").cloned().unwrap_or(Value::Null),
            )),
            _ => None,
        }
    } else {
        None
    };
    let (jobs, logs) = fetched.unwrap_or((Value::Null, Value::Null));
    let jobs = failing_jobs_document(snapshot, jobs);
    Some(crate::ci_bridge::failure_summary_from_documents(
        &run, &jobs, &logs,
    ))
}

fn is_retryable(error: &AppError) -> bool {
    matches!(
        error,
        AppError::Coded {
            retryable: true,
            ..
        } | AppError::Unavailable(_)
    )
}

fn job_error_from_app(error: AppError) -> JobError {
    match error {
        AppError::Coded {
            code,
            message,
            details,
            retryable,
            ..
        } => JobError {
            code: code.to_owned(),
            message,
            details,
            retryable,
        },
        AppError::BadRequest(message) => JobError {
            code: "invalid_job_spec".to_owned(),
            message,
            details: None,
            retryable: false,
        },
        AppError::NotFound(message) => JobError {
            code: "github_not_found".to_owned(),
            message,
            details: None,
            retryable: false,
        },
        AppError::Unauthorized(message) => JobError {
            code: "unauthorized".to_owned(),
            message,
            details: None,
            retryable: false,
        },
        AppError::Unavailable(message) => JobError {
            code: "github_api_error".to_owned(),
            message,
            details: None,
            retryable: true,
        },
        other => JobError {
            code: "github_api_error".to_owned(),
            message: other.to_string(),
            details: None,
            retryable: false,
        },
    }
}

/// Execute one `ci_wait` claim in the worker process using the configured source allowlist.
///
/// # Errors
///
/// `invalid_job_spec` for a malformed input/spec, `source_repo_not_allowed` when the repository
/// is not on `CODING_SOURCE_REPOS`, `github_app_error` without the App, and mapped GitHub errors
/// for non-retryable upstream refusals. A CI timeout is a successful job result with
/// `status: "timeout"` and `state: "timed_out"`, not an `Err`.
pub async fn execute(github_app: Option<&GitHubApp>, claim: JobClaim) -> Result<Value, JobError> {
    let allowlist = crate::allowlist::configured_source_repos();
    execute_with_allowlist_and_pacing(github_app, claim, &allowlist, CiWaitPacing::default()).await
}

/// [`execute`] with caller-supplied read allowlist and poll pacing (the test seam).
///
/// # Errors
///
/// The same classes as [`execute`].
pub async fn execute_with_allowlist(
    github_app: Option<&GitHubApp>,
    claim: JobClaim,
    allowlist: &[String],
) -> Result<Value, JobError> {
    execute_with_allowlist_and_pacing(github_app, claim, allowlist, CiWaitPacing::default()).await
}

/// [`execute_with_allowlist`] with explicit pacing, used by tests to avoid real waits.
///
/// # Errors
///
/// The same classes as [`execute`].
#[allow(clippy::too_many_lines)] // reason: one linear poll loop with retry/backoff and timeout.
pub async fn execute_with_allowlist_and_pacing(
    github_app: Option<&GitHubApp>,
    claim: JobClaim,
    allowlist: &[String],
    pacing: CiWaitPacing,
) -> Result<Value, JobError> {
    let input: JobInput = serde_json::from_value(claim.input.clone())
        .map_err(|err| invalid(format!("the job input is not a valid JobInput: {err}")))?;
    input
        .validate(JobKind::CiWait)
        .map_err(|err| invalid(format!("the job input is invalid: {}", err.message)))?;
    let raw_spec = input
        .ci_wait
        .clone()
        .ok_or_else(|| invalid("kind ci_wait requires input.ci_wait".to_owned()))?;
    let spec = resolve_spec(&raw_spec)?;
    if !crate::allowlist::repo_allowed(allowlist, &spec.repo) {
        return Err(JobError {
            code: "source_repo_not_allowed".to_owned(),
            message: format!(
                "{} is not on {}; ci_wait may only watch an allowlisted repository",
                spec.repo,
                crate::allowlist::SOURCE_REPOS_ENV
            ),
            details: None,
            retryable: false,
        });
    }
    let app = github_app.ok_or_else(|| JobError {
        code: "github_app_error".to_owned(),
        message: "the GitHub App is not configured, so CI cannot be watched".to_owned(),
        details: None,
        retryable: false,
    })?;
    let lists = GithubAllowlists {
        source: allowlist,
        output: &[],
        admin: &[],
    };
    let job_timeout_i64 = claim.timeout_seconds.max(1);
    let job_timeout = u64::try_from(job_timeout_i64).unwrap_or(u64::from(u32::MAX));
    let (timeout_seconds, capped_by_job_deadline) =
        effective_timeout(spec.timeout_seconds, job_timeout_i64);
    let started = Instant::now();
    let deadline = started + Duration::from_secs(timeout_seconds);
    let mut interval = pacing.initial.min(pacing.max.max(Duration::from_millis(1)));
    let mut polls: u32 = 0;
    let mut last_snapshot: Option<Value> = None;
    let mut last_error: Option<String>;

    loop {
        polls = polls.saturating_add(1);
        match github_gateway::ci_snapshot(
            Some(app),
            &lists,
            &spec.repo,
            spec.pr,
            spec.commit.as_deref(),
        )
        .await
        {
            Ok(snapshot) => {
                let state = classify(&snapshot);
                last_snapshot = Some(snapshot);
                last_error = None;
                if state != CiState::Pending {
                    let failure_summary = failure_summary_for_terminal(
                        app,
                        &lists,
                        &spec,
                        last_snapshot.as_ref(),
                        state,
                        deadline,
                    )
                    .await;
                    let elapsed = started.elapsed();
                    let waited = elapsed.as_secs();
                    let waited_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
                    return Ok(build_result(
                        state,
                        last_snapshot.as_ref(),
                        &spec,
                        waited,
                        waited_ms,
                        polls,
                        None,
                        spec.timeout_seconds,
                        job_timeout,
                        capped_by_job_deadline,
                        failure_summary.as_ref(),
                    ));
                }
            }
            Err(error) => {
                if !is_retryable(&error) {
                    return Err(job_error_from_app(error));
                }
                last_error = Some(error.to_string());
            }
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(now);
        let sleep_for = interval.min(remaining);
        if sleep_for.is_zero() {
            break;
        }
        tokio::time::sleep(sleep_for).await;
        interval = interval
            .checked_mul(2)
            .unwrap_or(pacing.max)
            .min(pacing.max.max(Duration::from_millis(1)));
    }
    let elapsed = started.elapsed();
    let waited = elapsed.as_secs();
    let waited_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    Ok(build_result(
        CiState::Pending,
        last_snapshot.as_ref(),
        &spec,
        waited,
        waited_ms,
        polls,
        last_error.as_deref(),
        spec.timeout_seconds,
        job_timeout,
        capped_by_job_deadline,
        None,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(runs: &Value, actions: &Value, combined: &Value) -> Value {
        json!({
            "repo": "o/r",
            "pr": 1,
            "head_sha": "abc",
            "check_runs": runs,
            "actions_runs": actions,
            "combined_status": combined,
        })
    }

    #[test]
    fn missing_checks_are_pending_never_success() {
        let empty = snapshot(
            &json!([]),
            &json!([]),
            &json!({"state": "pending", "statuses_total": 0}),
        );
        assert_eq!(classify(&empty), CiState::Pending);
        let skipped = snapshot(
            &json!([{"name": "ci", "status": "completed", "conclusion": "skipped"}]),
            &json!([]),
            &json!({"state": "pending", "statuses_total": 0}),
        );
        assert_eq!(classify(&skipped), CiState::Pending);
        let neutral = snapshot(
            &json!([{"name": "lint", "status": "completed", "conclusion": "neutral"}]),
            &json!([]),
            &json!({"state": "pending", "statuses_total": 0}),
        );
        assert_eq!(classify(&neutral), CiState::Pending);
    }

    #[test]
    fn terminal_success_failure_and_cancelled_are_distinct() {
        let success = snapshot(
            &json!([
                {"name": "ci", "status": "completed", "conclusion": "success"},
                {"name": "lint", "status": "completed", "conclusion": "neutral"}
            ]),
            &json!([]),
            &json!({"state": "success", "statuses_total": 1, "successes": 1}),
        );
        assert_eq!(classify(&success), CiState::Success);

        let failure = snapshot(
            &json!([
                {"name": "ci", "status": "completed", "conclusion": "failure"},
                {"name": "slow", "status": "in_progress", "conclusion": null}
            ]),
            &json!([]),
            &json!({"state": "failure", "statuses_total": 0}),
        );
        assert_eq!(
            classify(&failure),
            CiState::Failure,
            "failure beats pending"
        );

        let cancelled = snapshot(
            &json!([{"name": "ci", "status": "completed", "conclusion": "cancelled"}]),
            &json!([]),
            &json!({"state": "pending", "statuses_total": 0}),
        );
        assert_eq!(classify(&cancelled), CiState::Cancelled);
    }

    #[test]
    fn pending_check_or_actions_run_blocks_success() {
        let pending_check = snapshot(
            &json!([
                {"name": "a", "status": "completed", "conclusion": "success"},
                {"name": "b", "status": "queued", "conclusion": null}
            ]),
            &json!([]),
            &json!({"state": "pending", "statuses_total": 0}),
        );
        assert_eq!(classify(&pending_check), CiState::Pending);

        let pending_actions = snapshot(
            &json!([{"name": "a", "status": "completed", "conclusion": "success"}]),
            &json!([{"name": "workflow", "status": "in_progress", "conclusion": null}]),
            &json!({"state": "pending", "statuses_total": 0}),
        );
        assert_eq!(classify(&pending_actions), CiState::Pending);

        let failed_actions = snapshot(
            &json!([]),
            &json!([{"name": "workflow", "status": "completed", "conclusion": "failure"}]),
            &json!({"state": "pending", "statuses_total": 0}),
        );
        assert_eq!(classify(&failed_actions), CiState::Failure);

        let success_actions_only = snapshot(
            &json!([]),
            &json!([{"name": "workflow", "status": "completed", "conclusion": "success"}]),
            &json!({"state": "pending", "statuses_total": 0}),
        );
        assert_eq!(classify(&success_actions_only), CiState::Success);
    }

    #[test]
    fn combined_status_failure_and_pending_are_respected() {
        let failed = snapshot(
            &json!([]),
            &json!([]),
            &json!({"state": "failure", "statuses_total": 1, "successes": 0}),
        );
        assert_eq!(classify(&failed), CiState::Failure);
        let pending = snapshot(
            &json!([]),
            &json!([]),
            &json!({"state": "pending", "statuses_total": 1, "successes": 0}),
        );
        assert_eq!(classify(&pending), CiState::Pending);
        let legacy_success = snapshot(
            &json!([]),
            &json!([]),
            &json!({"state": "success", "statuses_total": 1, "successes": 1}),
        );
        assert_eq!(classify(&legacy_success), CiState::Success);
    }

    #[test]
    fn spec_validation_rejects_bad_shapes_and_accepts_pr_or_commit() {
        assert!(
            resolve_spec(&CiWaitSpec {
                repo: "o/r".to_owned(),
                pr: Some(7),
                commit: None,
                branch: None,
                timeout_seconds: None,
            })
            .is_ok()
        );
        assert!(
            resolve_spec(&CiWaitSpec {
                repo: "o/r".to_owned(),
                pr: None,
                commit: Some("0123456789abcdef0123456789abcdef01234567".to_owned()),
                branch: None,
                timeout_seconds: Some(60),
            })
            .is_ok()
        );
        for bad in [
            CiWaitSpec {
                repo: "o".to_owned(),
                pr: Some(1),
                commit: None,
                branch: None,
                timeout_seconds: None,
            },
            CiWaitSpec {
                repo: "o/r".to_owned(),
                pr: Some(1),
                commit: Some("abc".to_owned()),
                branch: None,
                timeout_seconds: None,
            },
            CiWaitSpec {
                repo: "o/r".to_owned(),
                pr: None,
                commit: None,
                branch: None,
                timeout_seconds: None,
            },
            CiWaitSpec {
                repo: "o/r".to_owned(),
                pr: Some(0),
                commit: None,
                branch: None,
                timeout_seconds: None,
            },
            CiWaitSpec {
                repo: "o/r".to_owned(),
                pr: None,
                commit: Some("xyz".to_owned()),
                branch: None,
                timeout_seconds: None,
            },
            CiWaitSpec {
                repo: "o/r".to_owned(),
                pr: Some(1),
                commit: None,
                branch: None,
                timeout_seconds: Some(0),
            },
            CiWaitSpec {
                repo: "o/r".to_owned(),
                pr: Some(1),
                commit: None,
                branch: None,
                timeout_seconds: Some(MAX_CI_WAIT_TIMEOUT_SECONDS + 1),
            },
        ] {
            assert!(resolve_spec(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn effective_timeout_is_capped_by_job_deadline_and_distinct_fields() {
        assert_eq!(effective_timeout(600, 900), (600, false));
        assert_eq!(effective_timeout(1200, 900), (900, true));
        let spec = resolve_spec(&CiWaitSpec {
            repo: "o/r".to_owned(),
            pr: Some(1),
            commit: None,
            branch: None,
            timeout_seconds: Some(600),
        })
        .expect("valid");
        let result = build_result(
            CiState::Pending,
            None,
            &spec,
            10,
            10_000,
            3,
            Some("timeout"),
            600,
            900,
            false,
            None,
        );
        assert_eq!(result["status"], "timeout");
        assert_eq!(result["state"], "timed_out");
        assert_eq!(result["timed_out"], true);
        assert_eq!(result["checks_present"], 0);
        assert_eq!(result["missing_checks_are_not_success"], true);
    }

    #[test]
    fn result_carries_check_names_and_conclusions() {
        let spec = resolve_spec(&CiWaitSpec {
            repo: "o/r".to_owned(),
            pr: None,
            commit: Some("0123456789abcdef0123456789abcdef01234567".to_owned()),
            branch: None,
            timeout_seconds: Some(60),
        })
        .expect("valid");
        let snap = snapshot(
            &json!([
                {"name": "unit", "status": "completed", "conclusion": "success", "url": "u"}
            ]),
            &json!([{"name": "build", "status": "completed", "conclusion": "failure", "html_url": "v"}]),
            &json!({"state": "failure", "statuses_total": 1, "successes": 0}),
        );
        let result = build_result(
            CiState::Failure,
            Some(&snap),
            &spec,
            4,
            4_000,
            2,
            None,
            60,
            900,
            false,
            None,
        );
        assert_eq!(result["status"], "failed");
        assert_eq!(result["state"], "failure");
        assert_eq!(result["check_names"], json!(["unit", "build"]));
        let conclusions = result["check_conclusions"].as_array().expect("conclusions");
        assert_eq!(conclusions.len(), 2);
        assert_eq!(conclusions[1]["conclusion"], "failure");
    }
}
