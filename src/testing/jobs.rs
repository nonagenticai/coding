//! Job-request construction for the testing routes. Every execution route ends in the same
//! job store the `POST /api/jobs` handler uses, so validation, idempotency, tenant scoping and
//! the worker contract are shared instead of re-invented.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::AppState;
use crate::domain::{
    CreateJobRequest, Job, JobContext, JobInput, JobKind, JobOptions, Profile, Source,
};
use crate::error::AppError;
use crate::store;
use crate::tenant::TenantId;
use crate::workspace::sha256_hex;
use crate::workspace_store;

/// Default job timeout in seconds, matching `POST /api/jobs`.
pub(crate) const DEFAULT_JOB_TIMEOUT_SECONDS: u32 = 900;
/// Largest number of runs one batch endpoint creates.
pub(crate) const MAX_BATCH_RUNS: usize = 16;
/// Job kinds a testing/suite route may submit.
pub(crate) const EXECUTION_KINDS: [JobKind; 4] =
    [JobKind::Test, JobKind::Check, JobKind::Lint, JobKind::Build];

/// Validate the timeout and input contract of a job request, then create the job for `tenant`.
///
/// # Errors
///
/// `invalid_job_input` (400) for an invalid timeout, kind, input or context, `AppError::NotFound`
/// for a foreign or missing upload source, `workspace_not_found` (404) for a foreign or missing
/// workspace, `workspace_not_ready` (409) for a workspace that is not `ready`, and
/// `AppError::Database` when persistence fails.
pub(crate) async fn create_execution_job(
    state: &AppState,
    tenant: &TenantId,
    req: &CreateJobRequest,
) -> Result<Job, AppError> {
    if req.timeout_seconds == 0 || req.timeout_seconds > 86_400 {
        return Err(AppError::BadRequest(
            "timeout_seconds must be between 1 and 86400".to_owned(),
        ));
    }
    if !EXECUTION_KINDS.contains(&req.kind) {
        return Err(AppError::BadRequest(format!(
            "testing execution accepts kind test, check, lint or build, not {}",
            req.kind.as_str()
        )));
    }
    req.input
        .validate(req.kind)
        .map_err(|error| AppError::BadRequest(error.message))?;
    // Context is display metadata only; it is still bounded and control-character free so a job
    // response can never carry an unbounded or broken string. Same validation and error code as
    // `POST /api/jobs`.
    if let Some(context) = &req.context
        && let Err(error) = context.validate()
    {
        return Err(AppError::coded(
            axum::http::StatusCode::BAD_REQUEST,
            error.code,
            error.message,
        ));
    }
    for id in req.input.upload_source_ids() {
        if !store::owns_source(&state.pool, tenant.as_str(), id).await? {
            return Err(AppError::NotFound(format!("source {id}")));
        }
    }
    for id in req.input.workspace_source_ids() {
        match workspace_store::state(&state.pool, tenant.as_str(), id).await? {
            Some(state) if state == "ready" => {}
            Some(state) => return Err(workspace_store::workspace_not_ready(id, &state)),
            None => {
                return Err(AppError::coded(
                    axum::http::StatusCode::NOT_FOUND,
                    "workspace_not_found",
                    format!("workspace {id}"),
                ));
            }
        }
    }
    // The same rows-only tenant GitHub resolver every job-create path uses: an unallowlisted
    // repository or a missing installation is refused (and audited) before a job row exists.
    let legacy = crate::tenant_github::legacy_defaults_for_state(state);
    crate::tenant_github::precheck_job_input(
        &state.pool,
        tenant.as_str(),
        req.kind,
        &req.input,
        &legacy,
    )
    .await?;
    let input = serde_json::to_value(&req.input)
        .map_err(|error| AppError::BadRequest(format!("input is not serializable: {error}")))?;
    let workspace_id = match &req.input.source {
        Some(Source::Workspace { id, .. }) => Some(id.clone()),
        _ => None,
    };
    let request_hash =
        sha256_hex(format!("{}\n{}\n{}", req.kind.as_str(), input, req.timeout_seconds).as_bytes());
    let context: JobContext = req.context.clone().unwrap_or_default();
    let job = store::NewJob {
        kind: req.kind,
        workspace_id: workspace_id.as_deref(),
        input: &input,
        context: &context,
        idempotency_key: req.idempotency_key.as_deref(),
        timeout_seconds: req.timeout_seconds,
        request_hash: &request_hash,
    };
    store::submit_job(&state.pool, tenant.as_str(), &job, &req.input).await
}

/// One batch test request: the same typed source and plan options, one job per filter.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchRunRequest {
    /// Where the code comes from (workspace, upload, git or inline).
    pub source: Source,
    /// Toolchain profile; omitted defaults to rust.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// One `options.test_filter` per created job, 1..=16 entries.
    pub filters: Vec<String>,
    /// Java/go/csharp integration-test plan.
    #[serde(default)]
    pub integration: bool,
    /// Go race detector.
    #[serde(default)]
    pub race: bool,
    /// Skip Rust doctests.
    #[serde(default)]
    pub skip_doc_tests: bool,
    /// Job timeout in seconds, 1..=86400 (default 900).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u32>,
}

/// Response of the batch tests endpoint.
#[derive(Debug, Serialize, ToSchema)]
pub struct BatchRunResponse {
    /// Created jobs in request order.
    pub jobs: Vec<Job>,
}

/// Turn a [`BatchRunRequest`] into validated `POST /api/jobs` request bodies.
///
/// # Errors
///
/// `AppError::BadRequest` for a filter count outside 1..=16, an unknown profile, an invalid
/// timeout or an option combination the job contract refuses.
pub(crate) fn build_batch_requests(
    req: &BatchRunRequest,
) -> Result<Vec<CreateJobRequest>, AppError> {
    if req.filters.is_empty() || req.filters.len() > MAX_BATCH_RUNS {
        return Err(AppError::BadRequest(format!(
            "filters must carry 1..={MAX_BATCH_RUNS} entries"
        )));
    }
    let profile = match &req.profile {
        Some(name) => Profile::parse(name)
            .ok_or_else(|| AppError::BadRequest(format!("unknown profile {name:?}")))?,
        None => Profile::default(),
    };
    let timeout_seconds = req.timeout_seconds.unwrap_or(DEFAULT_JOB_TIMEOUT_SECONDS);
    if timeout_seconds == 0 || timeout_seconds > 86_400 {
        return Err(AppError::BadRequest(
            "timeout_seconds must be between 1 and 86400".to_owned(),
        ));
    }
    // Bounded even though the count was validated above: the capacity never derives from an
    // unclamped request value.
    let mut requests = Vec::with_capacity(req.filters.len().min(MAX_BATCH_RUNS));
    for filter in &req.filters {
        let input = JobInput {
            profile,
            source: Some(req.source.clone()),
            options: JobOptions {
                skip_doc_tests: req.skip_doc_tests,
                test_filter: Some(filter.clone()),
                integration: req.integration,
                race: req.race,
                ..JobOptions::default()
            },
            ..JobInput::default()
        };
        input
            .validate(JobKind::Test)
            .map_err(|error| AppError::BadRequest(error.message))?;
        requests.push(CreateJobRequest {
            kind: JobKind::Test,
            input,
            idempotency_key: None,
            timeout_seconds,
            context: None,
        });
    }
    Ok(requests)
}

/// The execution request wire body shared by the single-run routes: a full `CreateJobRequest`
/// whose kind is pinned by the endpoint (test, coverage, list). Re-exported for the routes.
pub(crate) fn profile_from_name(name: Option<&str>) -> Result<Profile, AppError> {
    match name {
        Some(value) => Profile::parse(value)
            .ok_or_else(|| AppError::BadRequest(format!("unknown profile {value:?}"))),
        None => Ok(Profile::default()),
    }
}

/// Build one suite step's typed job request for `workspace_id`.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid profile, workspace id or option combination.
pub(crate) fn build_step_job_request(
    workspace_id: &str,
    kind: JobKind,
    profile: Option<&str>,
    options: JobOptions,
    timeout_seconds: Option<u32>,
    idempotency_key: Option<String>,
) -> Result<CreateJobRequest, AppError> {
    let profile = profile_from_name(profile)?;
    let timeout_seconds = timeout_seconds.unwrap_or(DEFAULT_JOB_TIMEOUT_SECONDS);
    if timeout_seconds == 0 || timeout_seconds > 86_400 {
        return Err(AppError::BadRequest(
            "timeout_seconds must be between 1 and 86400".to_owned(),
        ));
    }
    let input = JobInput {
        profile,
        source: Some(Source::Workspace {
            id: workspace_id.to_owned(),
            revision: None,
        }),
        options,
        ..JobInput::default()
    };
    input
        .validate(kind)
        .map_err(|error| AppError::BadRequest(error.message))?;
    Ok(CreateJobRequest {
        kind,
        input,
        idempotency_key,
        timeout_seconds,
        context: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::InlineFile;

    fn batch_request(filters: Vec<String>) -> BatchRunRequest {
        BatchRunRequest {
            source: Source::Inline {
                files: vec![InlineFile {
                    path: "src/lib.rs".to_owned(),
                    text: "pub fn x() {}\n".to_owned(),
                }],
            },
            profile: None,
            filters,
            integration: false,
            race: false,
            skip_doc_tests: false,
            timeout_seconds: None,
        }
    }

    #[test]
    fn batch_rejects_more_filters_than_the_limit() {
        let filters: Vec<String> = (0..=MAX_BATCH_RUNS)
            .map(|index| format!("test_{index}"))
            .collect();
        let error = build_batch_requests(&batch_request(filters)).expect_err("over limit");
        assert!(
            matches!(error, AppError::BadRequest(ref message) if message.contains("filters must carry")),
            "unexpected error: {error:?}"
        );
        assert!(build_batch_requests(&batch_request(Vec::new())).is_err());
        let at_limit: Vec<String> = (0..MAX_BATCH_RUNS)
            .map(|index| format!("test_{index}"))
            .collect();
        assert_eq!(
            build_batch_requests(&batch_request(at_limit))
                .expect("at the limit")
                .len(),
            MAX_BATCH_RUNS
        );
    }
}
