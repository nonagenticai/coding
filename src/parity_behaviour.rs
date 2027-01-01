//! `parity_behaviour`: bounded replay of ordered cases against every side of a rewrite.
//!
//! Sides are `cli` (a bounded allowlisted argv run per case, comparing exit code, stdout and,
//! when `compare_stderr` is set, stderr) or `http` (a bounded allowlisted service started against
//! fresh throwaway PostgreSQL/Redis, health-checked, then replayed with ordered requests comparing
//! status, a header subset and JSON body). `start` and `migrate` argv are validated against the
//! compiled-in [`crate::runner::command`] allowlist — never a shell.
//!
//! Every case is reported and none is dropped. Outputs are capped at 1 MiB, differences per case
//! are bounded, and the report caps itself at construction. The comparison runs origin sides
//! first and the target last; `equal` is true only when the comparison computed and every case on
//! every side matched its inline `expected_*` values or recording.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::time::Instant as TokioInstant;

use crate::domain::{
    JobInput, ParityBehaviourCase, ParityBehaviourSide, ParityBehaviourSpec, ParitySideKind,
    ParityUpstreamStub, Profile,
};
use crate::parity_schema::Side;
use crate::runner::exec::{Cancellation, ChildCtx, Mode, Stop, run_child};
use crate::runner::result::{Check, CheckStatus, RunnerResult, Status};
use crate::runner::{postgres, redis};

/// The most bytes captured from one CLI stream or HTTP response body.
pub const MAX_CAPTURE_BYTES: usize = 1024 * 1024;
/// The most differences kept per case.
const MAX_DIFFERENCES_PER_CASE: usize = 32;
/// The most characters quoted in one difference value or side error.
const MAX_VALUE_TEXT: usize = 512;
/// The whole report stays inside the result-line budget with room for checks.
const MAX_REPORT_BYTES: usize = 96 * 1024;
/// How often the health path is polled.
const HEALTH_POLL: Duration = Duration::from_millis(100);
/// Capture cap for a migration child's output.
const MIGRATION_CAPTURE_BYTES: usize = 64 * 1024;

/// One difference computed for a case. Values are clamped at construction.
#[derive(Debug, Clone, Serialize)]
pub struct Difference {
    /// The side source this difference belongs to.
    pub source: String,
    /// JSON Pointer (`/exit`, `/stdout`, `/status`, `/headers/content-type`, `/body/...`).
    pub pointer: String,
    /// Expected value, or `None` when the expectation does not name it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<Value>,
    /// Actual value, or `None` when the response/stream did not provide it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual: Option<Value>,
}

/// What the comparison found for one case across every side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseStatus {
    /// Every side ran the case and matched its expectation.
    Equal,
    /// At least one side produced a difference.
    Differ,
    /// A side could not run the case (missing service, request error, bad recording).
    Error,
}

/// One side's outcome for one case.
#[derive(Debug, Clone, Serialize)]
pub struct SideReport {
    /// The source name.
    pub source: String,
    /// `cli` or `http`.
    pub kind: String,
    /// CLI exit code, when the process exited normally.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// HTTP response status, when a response arrived.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    /// Why this side could not complete the case.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Whether captured stdout/HTTP body hit the 1 MiB cap.
    pub stdout_truncated: bool,
    /// Whether captured stderr hit the 1 MiB cap.
    pub stderr_truncated: bool,
}

/// One ordered case in the report.
#[derive(Debug, Clone, Serialize)]
pub struct CaseReport {
    /// Case name.
    pub name: String,
    /// Case verdict.
    pub status: CaseStatus,
    /// One entry per side, in source declaration order.
    pub sides: Vec<SideReport>,
    /// Bounded computed differences.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub differences: Vec<Difference>,
}

/// Counts over every case.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct Counts {
    pub cases: usize,
    pub equal: usize,
    pub differ: usize,
    pub error: usize,
}

/// The structured result of one `parity_behaviour` job.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// Whether the replay ran to completion (all sides set up and answered health/start).
    pub computed: bool,
    /// Why it did not compute, when it did not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The target source name.
    pub target: String,
    /// Every source name in the job, in declaration order.
    pub sources: Vec<String>,
    /// True only when computed and every case on every side matched.
    pub equal: bool,
    /// Counts over every case.
    pub counts: Counts,
    /// One entry per case — every case is reported, none is dropped.
    pub cases: Vec<CaseReport>,
    /// Side setup errors, bounded.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
    /// Whether differences or errors were capped.
    pub truncated: bool,
}

impl Report {
    /// Fit inside [`MAX_REPORT_BYTES`] without ever dropping a case.
    #[must_use]
    pub fn capped(mut self) -> Self {
        if serialised_len(&self) <= MAX_REPORT_BYTES {
            return self;
        }
        self.truncated = true;
        for case in &mut self.cases {
            case.differences.clear();
        }
        if serialised_len(&self) > MAX_REPORT_BYTES {
            for case in &mut self.cases {
                for side in &mut case.sides {
                    if let Some(error) = side.error.as_mut() {
                        *error = clip(error, 120);
                    }
                }
            }
            self.errors.truncate(8);
        }
        if serialised_len(&self) > MAX_REPORT_BYTES {
            for case in &mut self.cases {
                for side in &mut case.sides {
                    if let Some(error) = side.error.as_mut() {
                        *error = clip(error, 48);
                    }
                }
            }
            self.errors.clear();
        }
        self
    }

    /// Last-resort trim for the result writer: clear differences and error text, keep every case.
    pub fn drop_entries(&mut self) {
        self.truncated = true;
        for case in &mut self.cases {
            case.differences.clear();
            for side in &mut case.sides {
                side.error = side.error.as_ref().map(|error| clip(error, 48));
            }
        }
        self.errors.clear();
    }
}

fn serialised_len(report: &Report) -> usize {
    serde_json::to_vec(report).map_or(usize::MAX, |bytes| bytes.len())
}

fn clip(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut cut = max;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &text[..cut])
}

fn bounded(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(clip(text, MAX_VALUE_TEXT)),
        other => {
            let text = other.to_string();
            if text.len() <= MAX_VALUE_TEXT {
                other.clone()
            } else {
                Value::String(format!("{}…", clip(&text, MAX_VALUE_TEXT)))
            }
        }
    }
}

#[allow(clippy::needless_pass_by_value)]
fn difference(source: &str, pointer: &str, expected: Value, actual: Value) -> Difference {
    Difference {
        source: source.to_owned(),
        pointer: pointer.to_owned(),
        expected: Some(bounded(&expected)),
        actual: Some(bounded(&actual)),
    }
}

/// One recording file's expected fields.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Recording {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exit: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stdout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stderr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "json")]
    body: Option<Value>,
}

/// A local loopback stub server that answers the configured upstream routes.
struct StubServer {
    url: String,
    task: tokio::task::JoinHandle<()>,
}

impl StubServer {
    async fn start(stubs: Vec<ParityUpstreamStub>) -> Result<Self, String> {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|error| format!("bind: {error}"))?;
        let port = listener
            .local_addr()
            .map_err(|error| format!("local address: {error}"))?
            .port();
        let app = axum::Router::new()
            .fallback(serve_stub)
            .with_state(Arc::new(stubs));
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(Self {
            url: format!("http://127.0.0.1:{port}"),
            task,
        })
    }
}

impl Drop for StubServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// reason: axum handlers take their extractors by value.
#[allow(clippy::needless_pass_by_value)]
async fn serve_stub(
    State(stubs): State<Arc<Vec<ParityUpstreamStub>>>,
    request: axum::extract::Request,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let method = request.method().as_str().to_owned();
    let path = request.uri().path().to_owned();
    let Some(stub) = stubs
        .iter()
        .find(|stub| stub.method.eq_ignore_ascii_case(&method) && stub.path == path)
    else {
        return (
            axum::http::StatusCode::NOT_FOUND,
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            "{\"error\":\"no upstream stub matched\"}",
        )
            .into_response();
    };
    let status = axum::http::StatusCode::from_u16(stub.status)
        .unwrap_or(axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    let body = stub.body.as_ref().map_or_else(Vec::new, |value| {
        serde_json::to_vec(value).unwrap_or_default()
    });
    let mut builder = axum::response::Response::builder().status(status);
    let mut has_content_type = false;
    for (name, value) in &stub.headers {
        if name.eq_ignore_ascii_case("content-type") {
            has_content_type = true;
        }
        if let (Ok(name), Ok(value)) = (
            axum::http::HeaderName::from_bytes(name.as_bytes()),
            axum::http::HeaderValue::from_str(value),
        ) {
            builder = builder.header(name, value);
        }
    }
    if !has_content_type && stub.body.is_some() {
        builder = builder.header(axum::http::header::CONTENT_TYPE, "application/json");
    }
    builder
        .body(axum::body::Body::from(body))
        .unwrap_or_else(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// The env vars injected into the target side for the configured stubs.
fn stub_env(stubs: &[ParityUpstreamStub], base_url: &str) -> Vec<(String, String)> {
    stubs
        .iter()
        .filter_map(|stub| {
            stub.env
                .as_ref()
                .map(|key| (key.clone(), base_url.to_owned()))
        })
        .collect()
}

/// Map a request path through the configured route map: exact match or longest prefix on a path
/// boundary, leaving unmatched paths unchanged.
fn map_route(path: &str, map: &BTreeMap<String, String>) -> String {
    let mut best: Option<(&str, usize)> = None;
    for (from, to) in map {
        if !from.starts_with('/') {
            continue;
        }
        let boundary_ok = if from == "/" {
            path.starts_with('/')
        } else {
            path == from
                || path
                    .strip_prefix(from.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        };
        if !boundary_ok {
            continue;
        }
        let from_len = if from == "/" { 0 } else { from.len() };
        if best.is_none_or(|(_, current)| from_len > current) {
            best = Some((to.as_str(), from_len));
        }
    }
    match best {
        Some((to, from_len)) => {
            let rest = &path[from_len..];
            format!("{}{rest}", to.trim_end_matches('/'))
        }
        None => path.to_owned(),
    }
}

fn wait_deadline(deadline: TokioInstant, timeout: Duration, now: TokioInstant) -> TokioInstant {
    std::cmp::min(deadline, now + timeout)
}

/// Resolve an allowlisted relative target binary inside `workdir`, refusing anything outside the
/// source tree. Other allowlisted programs are returned unchanged.
fn resolve_start_program(root: &Path, workdir: &Path, program: &str) -> Result<String, String> {
    if !crate::runner::command::is_allowed_target_binary(program) {
        return Ok(program.to_owned());
    }
    let candidate = workdir.join(program);
    let canonical = std::fs::canonicalize(&candidate)
        .map_err(|error| format!("target binary {program:?} is not present: {error}"))?;
    if !canonical.starts_with(root) {
        return Err(format!(
            "target binary {program:?} resolves outside the source tree"
        ));
    }
    if !canonical.is_file() {
        return Err(format!("target binary {program:?} is not a file"));
    }
    Ok(canonical.to_string_lossy().into_owned())
}

fn sanitized_case_name(case: &ParityBehaviourCase) -> String {
    let safe: String = case
        .name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if safe.trim_matches('.').is_empty() {
        "_".to_owned()
    } else {
        safe
    }
}

fn effective_recording_path(case: &ParityBehaviourCase, record: bool) -> Option<String> {
    if let Some(path) = &case.recording {
        return Some(path.clone());
    }
    if !record {
        return None;
    }
    Some(format!(
        ".parity-recordings/{}.json",
        sanitized_case_name(case)
    ))
}

/// The shared recording path under the job scratch directory; origins write here and the target
/// reads here in record mode so each side's separate source tree sees the captured response.
fn shared_recording_path(work_dir: &Path, case: &ParityBehaviourCase) -> PathBuf {
    work_dir
        .join("parity-recordings")
        .join(format!("{}.json", sanitized_case_name(case)))
}

fn write_shared_recording(
    work_dir: &Path,
    case: &ParityBehaviourCase,
    recording: &Recording,
) -> Result<(), String> {
    let path = shared_recording_path(work_dir, case);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| format!("create directory: {error}"))?;
    }
    let bytes =
        serde_json::to_vec_pretty(recording).map_err(|error| format!("serialise: {error}"))?;
    if bytes.len() > MAX_CAPTURE_BYTES {
        return Err(format!(
            "recording is {} bytes, over the {MAX_CAPTURE_BYTES}-byte cap",
            bytes.len()
        ));
    }
    std::fs::write(&path, bytes).map_err(|error| format!("write: {error}"))
}

fn recordable_headers(headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    const VOLATILE: [&str; 5] = [
        "date",
        "server",
        "content-length",
        "transfer-encoding",
        "connection",
    ];
    headers
        .iter()
        .filter(|(name, _)| !VOLATILE.contains(&name.as_str()))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

fn write_recording(
    workdir: &Path,
    root: &Path,
    path: &str,
    recording: &Recording,
) -> Result<(), String> {
    crate::workspace::validate_path(path).map_err(|error| format!("path: {error}"))?;
    let target = workdir.join(path);
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).map_err(|error| format!("create directory: {error}"))?;
        let canonical_parent =
            std::fs::canonicalize(parent).map_err(|error| format!("resolve directory: {error}"))?;
        if !canonical_parent.starts_with(root) {
            return Err("recording path resolves outside the source tree".to_owned());
        }
    }
    if let Ok(metadata) = std::fs::symlink_metadata(&target)
        && metadata.file_type().is_symlink()
    {
        return Err("recording path is a symlink".to_owned());
    }
    let bytes =
        serde_json::to_vec_pretty(recording).map_err(|error| format!("serialise: {error}"))?;
    if bytes.len() > MAX_CAPTURE_BYTES {
        return Err(format!(
            "recording is {} bytes, over the {MAX_CAPTURE_BYTES}-byte cap",
            bytes.len()
        ));
    }
    std::fs::write(&target, bytes).map_err(|error| format!("write: {error}"))
}

/// The resolved expectation for one case on one side.
#[derive(Debug, Default)]
struct Expected {
    exit: Option<i32>,
    status: Option<u16>,
    headers: BTreeMap<String, String>,
    stdout: Option<String>,
    stderr: Option<String>,
    body: Option<Value>,
}

/// One side's outcome for one case, before source/kind are attached.
#[derive(Debug, Clone, Default)]
struct CaseSideOutcome {
    exit_code: Option<i32>,
    status_code: Option<u16>,
    error: Option<String>,
    stdout_truncated: bool,
    stderr_truncated: bool,
    differences: Vec<Difference>,
}

fn all_error(cases: &[ParityBehaviourCase], reason: &str) -> Vec<CaseSideOutcome> {
    cases
        .iter()
        .map(|_| CaseSideOutcome {
            error: Some(reason.to_owned()),
            ..CaseSideOutcome::default()
        })
        .collect()
}

enum SideRunError {
    Setup(String),
    Stopped(Status, String),
}

/// Run one `parity_behaviour` job. Always returns a result carrying a report.
// reason: one linear flow — setup and replay each origin side, then the target, then report.
#[allow(clippy::too_many_lines)]
pub async fn execute(
    input: &JobInput,
    sides: &[Side],
    work_dir: &Path,
    deadline: TokioInstant,
    cancel: &mut Cancellation,
    mut result: RunnerResult,
) -> RunnerResult {
    let source_names: Vec<String> = sides.iter().map(|side| side.name.clone()).collect();
    let Some(parity) = input.parity.clone() else {
        return finish_invalid(result, "kind parity_behaviour carries no input.parity");
    };
    let Some(behaviour) = parity.behaviour.clone() else {
        return finish_invalid(
            result,
            "kind parity_behaviour requires input.parity.behaviour {cases, sides}",
        );
    };
    if let Err(error) = input.validate(crate::domain::JobKind::ParityBehaviour) {
        return finish_invalid(result, &error.message);
    }
    if !sides.iter().any(|side| side.name == parity.target) {
        return finish_setup(
            result,
            &parity.target,
            &source_names,
            &behaviour,
            vec![format!(
                "input.parity.target {:?} names no source in this job",
                parity.target
            )],
        );
    }

    // Origin sides first, then the target, per the slice contract.
    let mut order: Vec<&Side> = sides
        .iter()
        .filter(|side| side.name != parity.target)
        .collect();
    if let Some(target) = sides.iter().find(|side| side.name == parity.target) {
        order.push(target);
    }

    let mut side_outcomes: BTreeMap<String, Vec<CaseSideOutcome>> = BTreeMap::new();
    let mut setup_errors: Vec<String> = Vec::new();
    for (index, side) in order.iter().enumerate() {
        if cancel.received().await {
            return stop(
                result,
                Status::Cancelled,
                "the job was cancelled during parity_behaviour",
            );
        }
        if TokioInstant::now() >= deadline {
            return stop(
                result,
                Status::Timeout,
                "the job deadline was reached during parity_behaviour",
            );
        }
        let Some(side_spec) = behaviour.sides.get(&side.name) else {
            let reason = format!(
                "input.parity.behaviour.sides is missing source {:?}",
                side.name
            );
            setup_errors.push(reason.clone());
            side_outcomes.insert(side.name.clone(), all_error(&behaviour.cases, &reason));
            continue;
        };
        match run_side(
            side,
            side_spec,
            &behaviour,
            index,
            work_dir,
            deadline,
            cancel,
            side.name == parity.target,
        )
        .await
        {
            Ok(outcomes) => {
                side_outcomes.insert(side.name.clone(), outcomes);
            }
            Err(SideRunError::Setup(reason)) => {
                let message = format!("source {:?}: {reason}", side.name);
                setup_errors.push(message.clone());
                side_outcomes.insert(side.name.clone(), all_error(&behaviour.cases, &message));
            }
            Err(SideRunError::Stopped(status, summary)) => {
                return stop(result, status, &summary);
            }
        }
    }

    if cancel.received().await {
        return stop(
            result,
            Status::Cancelled,
            "the job was cancelled during parity_behaviour",
        );
    }
    if TokioInstant::now() >= deadline {
        return stop(
            result,
            Status::Timeout,
            "the job deadline was reached during parity_behaviour",
        );
    }

    let computed = setup_errors.is_empty();
    if !computed {
        return finish_setup(
            result,
            &parity.target,
            &source_names,
            &behaviour,
            setup_errors,
        );
    }

    let mut counts = Counts::default();
    let mut cases: Vec<CaseReport> = Vec::new();
    let mut truncated = false;
    for (case_index, case) in behaviour.cases.iter().enumerate() {
        counts.cases += 1;
        let mut side_reports: Vec<SideReport> = Vec::new();
        let mut differences: Vec<Difference> = Vec::new();
        let mut any_error = false;
        for source in &source_names {
            let Some(side) = behaviour.sides.get(source) else {
                continue;
            };
            let outcome = side_outcomes
                .get(source)
                .and_then(|outs| outs.get(case_index))
                .cloned()
                .unwrap_or_else(|| CaseSideOutcome {
                    error: Some("the side did not report this case".to_owned()),
                    ..CaseSideOutcome::default()
                });
            if outcome.error.is_some() {
                any_error = true;
            }
            for item in outcome.differences {
                if differences.len() >= MAX_DIFFERENCES_PER_CASE {
                    truncated = true;
                    break;
                }
                differences.push(item);
            }
            side_reports.push(SideReport {
                source: source.clone(),
                kind: match side.kind {
                    ParitySideKind::Cli => "cli".to_owned(),
                    ParitySideKind::Http => "http".to_owned(),
                },
                exit_code: outcome.exit_code,
                status_code: outcome.status_code,
                error: outcome.error,
                stdout_truncated: outcome.stdout_truncated,
                stderr_truncated: outcome.stderr_truncated,
            });
        }
        let status = if any_error {
            counts.error += 1;
            CaseStatus::Error
        } else if differences.is_empty() {
            counts.equal += 1;
            CaseStatus::Equal
        } else {
            counts.differ += 1;
            CaseStatus::Differ
        };
        cases.push(CaseReport {
            name: case.name.clone(),
            status,
            sides: side_reports,
            differences,
        });
    }
    let equal = counts.differ == 0 && counts.error == 0 && counts.equal == counts.cases;
    let report = Report {
        computed: true,
        reason: None,
        target: parity.target.clone(),
        sources: source_names,
        equal,
        counts,
        cases,
        errors: Vec::new(),
        truncated,
    }
    .capped();
    let summary = if equal {
        format!(
            "behaviour equal: {} cases on {} sides",
            report.counts.cases,
            sides.len()
        )
    } else {
        format!(
            "behaviour differs: {} of {} cases equal, {} differ, {} error",
            report.counts.equal, report.counts.cases, report.counts.differ, report.counts.error
        )
    };
    let summary_lines = report_summary_lines(&report);
    result.checks.push(Check {
        source: None,
        name: "behaviour replay".to_owned(),
        status: if equal {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        exit_code: Some(i32::from(!equal)),
        signal: None,
        duration_ms: 0,
        output_tail: (!equal).then_some(summary_lines),
        findings: None,
        reason: None,
    });
    result.status = if equal {
        Status::Succeeded
    } else {
        Status::Failed
    };
    result.summary = summary;
    result.parity_behaviour = Some(report);
    result
}

fn finish_invalid(mut result: RunnerResult, reason: &str) -> RunnerResult {
    result.status = Status::InvalidSpec;
    result.summary = String::from(reason);
    result.error = Some(reason.to_owned());
    result
}

fn finish_setup(
    mut result: RunnerResult,
    target: &str,
    sources: &[String],
    behaviour: &ParityBehaviourSpec,
    errors: Vec<String>,
) -> RunnerResult {
    let reason = errors
        .first()
        .cloned()
        .unwrap_or_else(|| "the behaviour comparison could not run".to_owned());
    let cases: Vec<CaseReport> = behaviour
        .cases
        .iter()
        .map(|case| {
            let mut sides: Vec<SideReport> = Vec::new();
            for source in sources {
                let Some(side) = behaviour.sides.get(source) else {
                    continue;
                };
                sides.push(SideReport {
                    source: source.clone(),
                    kind: match side.kind {
                        ParitySideKind::Cli => "cli".to_owned(),
                        ParitySideKind::Http => "http".to_owned(),
                    },
                    exit_code: None,
                    status_code: None,
                    error: Some(reason.clone()),
                    stdout_truncated: false,
                    stderr_truncated: false,
                });
            }
            CaseReport {
                name: case.name.clone(),
                status: CaseStatus::Error,
                sides,
                differences: Vec::new(),
            }
        })
        .collect();
    let report = Report {
        computed: false,
        reason: Some(reason.clone()),
        target: target.to_owned(),
        sources: sources.to_vec(),
        equal: false,
        counts: Counts {
            cases: cases.len(),
            equal: 0,
            differ: 0,
            error: cases.len(),
        },
        cases,
        errors,
        truncated: false,
    }
    .capped();
    result.checks.push(Check {
        source: None,
        name: "behaviour replay".to_owned(),
        status: CheckStatus::Failed,
        exit_code: Some(1),
        signal: None,
        duration_ms: 0,
        output_tail: Some(report.errors.join("\n")),
        findings: None,
        reason: Some(reason.clone()),
    });
    result.status = Status::Failed;
    result.summary = format!("the behaviour comparison did not run: {reason}");
    result.parity_behaviour = Some(report);
    result
}

fn stop(mut result: RunnerResult, status: Status, summary: &str) -> RunnerResult {
    result.status = status;
    result.summary = String::from(summary);
    result
}

fn report_summary_lines(report: &Report) -> String {
    let mut lines = Vec::new();
    for case in &report.cases {
        if lines.len() >= 20 {
            break;
        }
        if case.status == CaseStatus::Equal {
            continue;
        }
        for side in &case.sides {
            if let Some(error) = &side.error {
                lines.push(format!("{} [{}]: {error}", case.name, side.source));
                if lines.len() >= 20 {
                    break;
                }
            }
        }
        for item in &case.differences {
            lines.push(format!(
                "{} [{}] {}: expected {}, got {}",
                case.name,
                item.source,
                item.pointer,
                quote(item.expected.as_ref()),
                quote(item.actual.as_ref())
            ));
            if lines.len() >= 20 {
                break;
            }
        }
    }
    if lines.is_empty() {
        "no differences".to_owned()
    } else {
        lines.join("\n")
    }
}

fn quote(value: Option<&Value>) -> String {
    match value {
        Some(value) => clip(&value.to_string(), 120),
        None => "<absent>".to_owned(),
    }
}

/// Run one side: fresh tossables, optional migrate, then every case in order.
// reason: one linear side lifecycle; setup failures are classified before any case runs.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn run_side(
    side: &Side,
    side_spec: &ParityBehaviourSide,
    behaviour: &ParityBehaviourSpec,
    index: usize,
    work_dir: &Path,
    deadline: TokioInstant,
    cancel: &mut Cancellation,
    is_target: bool,
) -> Result<Vec<CaseSideOutcome>, SideRunError> {
    let (root, resolved_dir) = resolve_workdir(&side.dir, side_spec.workdir.as_deref())
        .map_err(|error| SideRunError::Setup(format!("workdir: {error}")))?;
    let scratch = work_dir.join(format!("parity-behaviour-{index}"));
    std::fs::create_dir_all(&scratch)
        .map_err(|error| SideRunError::Setup(format!("scratch directory: {error}")))?;

    let needs_redis = side_spec.kind == ParitySideKind::Http;
    let needs_postgres = side_spec.kind == ParitySideKind::Http || side_spec.migrate.is_some();

    let mut pg_handle: Option<postgres::ThrowawayPostgres> = None;
    let mut redis_handle: Option<redis::ThrowawayRedis> = None;
    if needs_postgres {
        if !postgres::available() {
            return Err(SideRunError::Setup(
                "the throwaway PostgreSQL 19 binaries are not available on this host".to_owned(),
            ));
        }
        let handle = tokio::select! {
            result = postgres::start_ephemeral(&scratch) => result,
            () = tokio::time::sleep_until(deadline) => {
                return Err(SideRunError::Stopped(
                    Status::Timeout,
                    "the job deadline was reached while the throwaway Postgres started".to_owned(),
                ));
            }
            () = cancel.cancelled() => {
                return Err(SideRunError::Stopped(
                    Status::Cancelled,
                    "the job was cancelled while the throwaway Postgres started".to_owned(),
                ));
            }
        };
        match handle {
            Ok(handle) => pg_handle = Some(handle),
            Err(error) => {
                return Err(SideRunError::Setup(format!(
                    "throwaway Postgres could not start: {error}"
                )));
            }
        }
    }
    if needs_redis {
        if !redis::available() {
            return Err(SideRunError::Setup(
                "redis-server is not available on this host".to_owned(),
            ));
        }
        let handle = tokio::select! {
            result = redis::start_ephemeral(&scratch) => result,
            () = tokio::time::sleep_until(deadline) => {
                return Err(SideRunError::Stopped(
                    Status::Timeout,
                    "the job deadline was reached while the throwaway Redis started".to_owned(),
                ));
            }
            () = cancel.cancelled() => {
                return Err(SideRunError::Stopped(
                    Status::Cancelled,
                    "the job was cancelled while the throwaway Redis started".to_owned(),
                ));
            }
        };
        match handle {
            Ok(handle) => redis_handle = Some(handle),
            Err(error) => {
                return Err(SideRunError::Setup(format!(
                    "throwaway Redis could not start: {error}"
                )));
            }
        }
    }

    let stub_server = if is_target && !behaviour.upstream_stubs.is_empty() {
        Some(
            StubServer::start(behaviour.upstream_stubs.clone())
                .await
                .map_err(|error| {
                    SideRunError::Setup(format!("upstream stubs could not start: {error}"))
                })?,
        )
    } else {
        None
    };

    let mut env: Vec<(String, String)> = Vec::new();
    let program = side_spec.start.first().map_or("", String::as_str);
    if matches!(program, "uv" | "python" | "python3" | "pytest" | "ruff") {
        for (key, value) in crate::runner::mutate::python_env() {
            env.push((key.to_owned(), value.to_owned()));
        }
    }
    for (key, value) in &side_spec.env {
        env.push((key.clone(), value.clone()));
    }
    if let Some(server) = &stub_server {
        env.extend(stub_env(&behaviour.upstream_stubs, &server.url));
    }
    if let Some(handle) = &pg_handle {
        let url = handle.url();
        env.push(("TEST_DATABASE_URL".to_owned(), url.clone()));
        env.push((
            "DATABASE_URL".to_owned(),
            if side.profile == Profile::Python {
                sqlalchemy_dsn(&url)
            } else {
                url
            },
        ));
    }
    if let Some(handle) = &redis_handle {
        let url = handle.url();
        let port = redis::port_of(&url).unwrap_or(redis::PORT);
        env.push(("TEST_REDIS_URL".to_owned(), url.clone()));
        env.push(("REDIS_URL".to_owned(), url));
        env.push(("REDIS_HOST".to_owned(), "127.0.0.1".to_owned()));
        env.push(("REDIS_PORT".to_owned(), port.to_string()));
    }

    // HTTP service port: explicit side env wins, else a free local port.
    let mut http_port: Option<u16> = None;
    if side_spec.kind == ParitySideKind::Http {
        let port = if let Some(raw) = side_spec.env.get("PORT") {
            raw.parse::<u16>().map_err(|_| {
                SideRunError::Setup(format!("side env PORT {raw:?} is not a port number"))
            })?
        } else {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .map_err(|error| SideRunError::Setup(format!("free port: {error}")))?;
            let port = listener
                .local_addr()
                .map_err(|error| SideRunError::Setup(format!("free port: {error}")))?
                .port();
            drop(listener);
            env.push(("PORT".to_owned(), port.to_string()));
            if !side_spec.env.contains_key("HOST") {
                env.push(("HOST".to_owned(), "127.0.0.1".to_owned()));
            }
            port
        };
        http_port = Some(port);
    }

    if let Some(migrate) = &side_spec.migrate {
        if let Err(error) = crate::runner::command::validate_side_argv(migrate) {
            return Err(SideRunError::Setup(format!(
                "migrate argv refused: {error}"
            )));
        }
        let env_refs: Vec<(&str, &str)> = env
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        let program = migrate.first().map_or("", String::as_str);
        let migrate_program = resolve_start_program(&root, &resolved_dir, program)
            .map_err(|error| SideRunError::Setup(format!("migrate binary: {error}")))?;
        let migrate_args: Vec<&str> = migrate.iter().skip(1).map(String::as_str).collect();
        let target_dir = PathBuf::from(format!("{}.target", resolved_dir.display()));
        let migrate_deadline = wait_deadline(
            deadline,
            Duration::from_secs(behaviour.migrate_timeout),
            TokioInstant::now(),
        );
        let outcome = run_child(
            Mode::Bounded {
                stdout_cap: MIGRATION_CAPTURE_BYTES,
                stderr_cap: MIGRATION_CAPTURE_BYTES,
                stream: false,
            },
            &migrate_program,
            &migrate_args,
            &ChildCtx {
                dir: &resolved_dir,
                target_dir: &target_dir,
                env: &env_refs,
                no_cache: false,
            },
            migrate_deadline,
            cancel,
        )
        .await
        .map_err(|error| SideRunError::Setup(format!("migration could not start: {error}")))?;
        match outcome.stop {
            Stop::TimedOut => {
                if TokioInstant::now() >= deadline {
                    return Err(SideRunError::Stopped(
                        Status::Timeout,
                        "the job deadline was reached during the behaviour migration".to_owned(),
                    ));
                }
                return Err(SideRunError::Setup(format!(
                    "migration exceeded migrate_timeout ({}s)",
                    behaviour.migrate_timeout
                )));
            }
            Stop::Cancelled => {
                return Err(SideRunError::Stopped(
                    Status::Cancelled,
                    "the job was cancelled during the behaviour migration".to_owned(),
                ));
            }
            Stop::Exited {
                code: Some(0),
                signal: None,
            } => {}
            Stop::Exited { code, .. } => {
                return Err(SideRunError::Setup(format!(
                    "migration failed (exit {code:?}): {}",
                    tail(&outcome.stderr, 1024)
                )));
            }
        }
    }

    let record_side = behaviour.record && !is_target;
    let empty_route_map = BTreeMap::new();
    let route_map = if !side_spec.route_map.is_empty() {
        &side_spec.route_map
    } else if is_target {
        &behaviour.route_map
    } else {
        &empty_route_map
    };
    let outcomes = match side_spec.kind {
        ParitySideKind::Cli => {
            run_cli_cases(
                side,
                side_spec,
                behaviour,
                &root,
                &resolved_dir,
                &env,
                work_dir,
                record_side,
                deadline,
                cancel,
            )
            .await
        }
        ParitySideKind::Http => {
            let Some(port) = http_port else {
                if let Some(mut handle) = redis_handle.take() {
                    handle.stop();
                }
                if let Some(handle) = pg_handle.take() {
                    handle.stop();
                }
                return Err(SideRunError::Setup(
                    "no port was chosen for the http side".to_owned(),
                ));
            };
            run_http_cases(
                side,
                side_spec,
                behaviour,
                port,
                &root,
                &resolved_dir,
                &env,
                route_map,
                work_dir,
                record_side,
                deadline,
                cancel,
            )
            .await
        }
    };

    if let Some(mut handle) = redis_handle.take() {
        handle.stop();
        for _ in 0..40 {
            if !redis::accepting_connections(redis::PORT).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    if let Some(handle) = pg_handle.take() {
        handle.stop();
    }
    outcomes
}

fn sqlalchemy_dsn(url: &str) -> String {
    if let Some(rest) = url
        .strip_prefix("postgres://")
        .or_else(|| url.strip_prefix("postgresql://"))
    {
        format!("postgresql+psycopg://{rest}")
    } else {
        url.to_owned()
    }
}

fn tail(text: &str, keep: usize) -> String {
    let mut start = text.len().saturating_sub(keep);
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].trim().to_owned()
}

fn resolve_workdir(root: &Path, relative: Option<&str>) -> Result<(PathBuf, PathBuf), String> {
    let root = std::fs::canonicalize(root)
        .map_err(|error| format!("source tree is unavailable: {error}"))?;
    let candidate = match relative {
        None | Some(".") => root.clone(),
        Some(relative) => {
            crate::runner::command::validate_cwd(relative)?;
            std::fs::canonicalize(root.join(relative))
                .map_err(|error| format!("workdir {relative:?} is not present: {error}"))?
        }
    };
    if !candidate.starts_with(&root) {
        return Err("workdir resolves outside the source tree".to_owned());
    }
    if !candidate.is_dir() {
        return Err("workdir is not a directory".to_owned());
    }
    Ok((root, candidate))
}

fn load_expected(
    case: &ParityBehaviourCase,
    recording_path: Option<&str>,
    shared_recording: Option<&Path>,
    workdir: &Path,
    root: &Path,
) -> Result<Expected, String> {
    let mut expected = Expected::default();
    let mut parsed: Option<Recording> = None;
    if let Some(shared) = shared_recording
        && shared.is_file()
    {
        let metadata = std::fs::metadata(shared)
            .map_err(|error| format!("recording {:?} is unreadable: {error}", shared.display()))?;
        if metadata.len() > u64::try_from(MAX_CAPTURE_BYTES).unwrap_or(u64::MAX) {
            return Err(format!(
                "recording {:?} is {} bytes, over the {MAX_CAPTURE_BYTES}-byte cap",
                shared.display(),
                metadata.len()
            ));
        }
        let bytes = std::fs::read(shared).map_err(|error| {
            format!(
                "recording {:?} could not be read: {error}",
                shared.display()
            )
        })?;
        parsed =
            Some(serde_json::from_slice(&bytes).map_err(|error| {
                format!("recording {:?} is not JSON: {error}", shared.display())
            })?);
    }
    if let Some(recording) = recording_path
        && parsed.is_none()
    {
        crate::workspace::validate_path(recording)
            .map_err(|error| format!("recording path: {error}"))?;
        let candidate = std::fs::canonicalize(workdir.join(recording))
            .map_err(|error| format!("recording {recording:?} is unreadable: {error}"))?;
        if !candidate.starts_with(root) {
            return Err(format!(
                "recording {recording:?} resolves outside the source tree"
            ));
        }
        let metadata = std::fs::metadata(&candidate)
            .map_err(|error| format!("recording {recording:?} is unreadable: {error}"))?;
        if metadata.len() > u64::try_from(MAX_CAPTURE_BYTES).unwrap_or(u64::MAX) {
            return Err(format!(
                "recording {recording:?} is {} bytes, over the {MAX_CAPTURE_BYTES}-byte cap",
                metadata.len()
            ));
        }
        let bytes = std::fs::read(&candidate)
            .map_err(|error| format!("recording {recording:?} could not be read: {error}"))?;
        parsed = Some(
            serde_json::from_slice(&bytes)
                .map_err(|error| format!("recording {recording:?} is not JSON: {error}"))?,
        );
    }
    if let Some(parsed) = parsed {
        expected.exit = parsed.exit;
        expected.status = parsed.status;
        expected.headers = parsed
            .headers
            .into_iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), value))
            .collect();
        expected.stdout = parsed.stdout;
        expected.stderr = parsed.stderr;
        expected.body = parsed.body;
    }
    if let Some(exit) = case.expected_exit {
        expected.exit = Some(exit);
    }
    if let Some(status) = case.expected_status {
        expected.status = Some(status);
    }
    if !case.expected_headers.is_empty() {
        expected.headers = case
            .expected_headers
            .iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), value.clone()))
            .collect();
    }
    if let Some(stdout) = &case.expected_stdout {
        expected.stdout = Some(stdout.clone());
    }
    if let Some(stderr) = &case.expected_stderr {
        expected.stderr = Some(stderr.clone());
    }
    if let Some(body) = &case.expected_body {
        expected.body = Some(body.clone());
    }
    Ok(expected)
}

fn error_outcome(message: impl Into<String>) -> CaseSideOutcome {
    CaseSideOutcome {
        error: Some(message.into()),
        ..CaseSideOutcome::default()
    }
}

// reason: one ordered loop over the bounded cases; a stop condition fills every remaining case.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn run_cli_cases(
    side: &Side,
    side_spec: &ParityBehaviourSide,
    behaviour: &ParityBehaviourSpec,
    root: &Path,
    workdir: &Path,
    env: &[(String, String)],
    record_dir: &Path,
    record_side: bool,
    deadline: TokioInstant,
    cancel: &mut Cancellation,
) -> Result<Vec<CaseSideOutcome>, SideRunError> {
    let env_refs: Vec<(&str, &str)> = env
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    let target_dir = PathBuf::from(format!("{}.target", workdir.display()));
    let mut outcomes = Vec::with_capacity(behaviour.cases.len());
    for case in &behaviour.cases {
        if cancel.received().await {
            return Err(SideRunError::Stopped(
                Status::Cancelled,
                "the job was cancelled during parity_behaviour".to_owned(),
            ));
        }
        if TokioInstant::now() >= deadline {
            return Err(SideRunError::Stopped(
                Status::Timeout,
                "the job deadline was reached during parity_behaviour".to_owned(),
            ));
        }
        let mut argv = side_spec.start.clone();
        argv.extend(case.args.iter().cloned());
        if let Err(error) = crate::runner::command::validate_side_argv(&argv) {
            outcomes.push(error_outcome(format!("argv refused: {error}")));
            continue;
        }
        let expected = if record_side {
            None
        } else {
            let shared = if behaviour.record {
                Some(shared_recording_path(record_dir, case))
            } else {
                None
            };
            match load_expected(
                case,
                effective_recording_path(case, behaviour.record).as_deref(),
                shared.as_deref(),
                workdir,
                root,
            ) {
                Ok(expected) => Some(expected),
                Err(error) => {
                    outcomes.push(error_outcome(error));
                    continue;
                }
            }
        };
        let program =
            match resolve_start_program(root, workdir, argv.first().map_or("", String::as_str)) {
                Ok(program) => program,
                Err(error) => {
                    outcomes.push(error_outcome(format!("target binary: {error}")));
                    continue;
                }
            };
        let rest: Vec<&str> = argv.iter().skip(1).map(String::as_str).collect();
        let outcome = match run_child(
            Mode::Bounded {
                stdout_cap: MAX_CAPTURE_BYTES,
                stderr_cap: MAX_CAPTURE_BYTES,
                stream: false,
            },
            &program,
            &rest,
            &ChildCtx {
                dir: workdir,
                target_dir: &target_dir,
                env: &env_refs,
                no_cache: false,
            },
            deadline,
            cancel,
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                outcomes.push(error_outcome(format!("could not start: {error}")));
                continue;
            }
        };
        match outcome.stop {
            Stop::TimedOut => {
                return Err(SideRunError::Stopped(
                    Status::Timeout,
                    "the job deadline was reached during a behaviour case".to_owned(),
                ));
            }
            Stop::Cancelled => {
                return Err(SideRunError::Stopped(
                    Status::Cancelled,
                    "the job was cancelled during a behaviour case".to_owned(),
                ));
            }
            Stop::Exited { code, .. } => {
                if record_side {
                    let Some(recording_path) = effective_recording_path(case, true) else {
                        outcomes.push(error_outcome("no recording path for record mode"));
                        continue;
                    };
                    if outcome.stdout_truncated || outcome.stderr_truncated {
                        outcomes.push(error_outcome(format!(
                            "output exceeded the {MAX_CAPTURE_BYTES}-byte cap and cannot be \
                             recorded"
                        )));
                        continue;
                    }
                    let recorded = Recording {
                        exit: code,
                        status: None,
                        headers: BTreeMap::new(),
                        stdout: Some(outcome.stdout.clone()),
                        stderr: Some(outcome.stderr.clone()),
                        body: None,
                    };
                    if let Err(error) = write_recording(workdir, root, &recording_path, &recorded) {
                        outcomes.push(error_outcome(format!("recording: {error}")));
                        continue;
                    }
                    if let Err(error) = write_shared_recording(record_dir, case, &recorded) {
                        outcomes.push(error_outcome(format!("recording: {error}")));
                        continue;
                    }
                    outcomes.push(CaseSideOutcome {
                        exit_code: code,
                        status_code: None,
                        error: None,
                        stdout_truncated: outcome.stdout_truncated,
                        stderr_truncated: outcome.stderr_truncated,
                        differences: Vec::new(),
                    });
                    continue;
                }
                let Some(expected) = expected else {
                    outcomes.push(error_outcome("case has no expectation"));
                    continue;
                };
                let stdout_truncated = outcome.stdout_truncated;
                let stderr_truncated = outcome.stderr_truncated;
                let mut differences = Vec::new();
                if let Some(expected_exit) = expected.exit
                    && code != Some(expected_exit)
                {
                    differences.push(difference(
                        &side.name,
                        "/exit",
                        Value::from(expected_exit),
                        code.map_or(Value::Null, Value::from),
                    ));
                }
                if let Some(expected_stdout) = &expected.stdout {
                    let same = !stdout_truncated && &outcome.stdout == expected_stdout;
                    if !same {
                        let actual = if stdout_truncated {
                            Value::String(format!(
                                "{}…<truncated at {MAX_CAPTURE_BYTES} bytes>",
                                clip(&outcome.stdout, MAX_VALUE_TEXT)
                            ))
                        } else {
                            Value::String(outcome.stdout.clone())
                        };
                        differences.push(difference(
                            &side.name,
                            "/stdout",
                            Value::String(expected_stdout.clone()),
                            actual,
                        ));
                    }
                }
                if behaviour.compare_stderr
                    && let Some(expected_stderr) = &expected.stderr
                {
                    let same = !stderr_truncated && &outcome.stderr == expected_stderr;
                    if !same {
                        let actual = if stderr_truncated {
                            Value::String(format!(
                                "{}…<truncated at {MAX_CAPTURE_BYTES} bytes>",
                                clip(&outcome.stderr, MAX_VALUE_TEXT)
                            ))
                        } else {
                            Value::String(outcome.stderr.clone())
                        };
                        differences.push(difference(
                            &side.name,
                            "/stderr",
                            Value::String(expected_stderr.clone()),
                            actual,
                        ));
                    }
                }
                outcomes.push(CaseSideOutcome {
                    exit_code: code,
                    status_code: None,
                    error: None,
                    stdout_truncated,
                    stderr_truncated,
                    differences,
                });
            }
        }
    }
    Ok(outcomes)
}

fn header_map(headers: &BTreeMap<String, String>) -> Result<reqwest::header::HeaderMap, String> {
    let mut map = reqwest::header::HeaderMap::new();
    for (name, value) in headers {
        let name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|error| format!("invalid header name {name:?}: {error}"))?;
        let value = reqwest::header::HeaderValue::from_str(value)
            .map_err(|error| format!("invalid header value: {error}"))?;
        map.insert(name, value);
    }
    Ok(map)
}

fn merged_headers(
    side_headers: &BTreeMap<String, String>,
    case_headers: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut merged: BTreeMap<String, String> = side_headers
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value.clone()))
        .collect();
    for (name, value) in case_headers {
        merged.insert(name.to_ascii_lowercase(), value.clone());
    }
    merged
}

fn method(name: &str) -> Option<reqwest::Method> {
    Some(match name {
        "GET" => reqwest::Method::GET,
        "POST" => reqwest::Method::POST,
        "PUT" => reqwest::Method::PUT,
        "PATCH" => reqwest::Method::PATCH,
        "DELETE" => reqwest::Method::DELETE,
        "HEAD" => reqwest::Method::HEAD,
        "OPTIONS" => reqwest::Method::OPTIONS,
        _ => return None,
    })
}

fn pointer_ignored(pointer: &str, ignore: &[String]) -> bool {
    ignore.iter().any(|entry| {
        let entry = entry.trim_end_matches('/');
        !entry.is_empty() && (pointer == entry || pointer.starts_with(&format!("{entry}/")))
    })
}

fn escape(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

#[allow(clippy::too_many_lines)]
fn diff_json(
    expected: &Value,
    actual: &Value,
    pointer: &str,
    source: &str,
    ignore: &[String],
    out: &mut Vec<Difference>,
    limit: usize,
) {
    if out.len() >= limit || pointer_ignored(pointer, ignore) {
        return;
    }
    match (expected, actual) {
        (Value::Object(expected), Value::Object(actual)) => {
            let keys: std::collections::BTreeSet<&String> =
                expected.keys().chain(actual.keys()).collect();
            for key in keys {
                let child = format!("{pointer}/{}", escape(key));
                if pointer_ignored(&child, ignore) {
                    continue;
                }
                match (expected.get(key), actual.get(key)) {
                    (Some(expected), Some(actual)) => {
                        diff_json(expected, actual, &child, source, ignore, out, limit);
                    }
                    (Some(expected), None) => out.push(Difference {
                        source: source.to_owned(),
                        pointer: child,
                        expected: Some(bounded(expected)),
                        actual: None,
                    }),
                    (None, Some(actual)) => out.push(Difference {
                        source: source.to_owned(),
                        pointer: child,
                        expected: None,
                        actual: Some(bounded(actual)),
                    }),
                    (None, None) => {}
                }
            }
        }
        (Value::Array(expected), Value::Array(actual)) if expected.len() != actual.len() => {
            out.push(Difference {
                source: source.to_owned(),
                pointer: pointer.to_owned(),
                expected: Some(bounded(&Value::Array(expected.clone()))),
                actual: Some(bounded(&Value::Array(actual.clone()))),
            });
        }
        (Value::Array(expected), Value::Array(actual)) => {
            for (index, (expected, actual)) in expected.iter().zip(actual).enumerate() {
                diff_json(
                    expected,
                    actual,
                    &format!("{pointer}/{index}"),
                    source,
                    ignore,
                    out,
                    limit,
                );
            }
        }
        _ => {
            if expected != actual {
                out.push(Difference {
                    source: source.to_owned(),
                    pointer: pointer.to_owned(),
                    expected: Some(bounded(expected)),
                    actual: Some(bounded(actual)),
                });
            }
        }
    }
}

fn header_differences(
    source: &str,
    expected: &BTreeMap<String, String>,
    actual: &BTreeMap<String, String>,
) -> Vec<Difference> {
    let mut out = Vec::new();
    for (name, expected_value) in expected {
        let actual_value = actual.get(name);
        if actual_value != Some(expected_value) {
            out.push(Difference {
                source: source.to_owned(),
                pointer: format!("/headers/{}", escape(name)),
                expected: Some(Value::String(expected_value.clone())),
                actual: actual_value.map(|value| Value::String(value.clone())),
            });
        }
    }
    out
}

// reason: one ordered lifecycle — start service, wait health, replay cases, always stop child.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn run_http_cases(
    side: &Side,
    side_spec: &ParityBehaviourSide,
    behaviour: &ParityBehaviourSpec,
    port: u16,
    root: &Path,
    workdir: &Path,
    env: &[(String, String)],
    route_map: &BTreeMap<String, String>,
    record_dir: &Path,
    record_side: bool,
    deadline: TokioInstant,
    cancel: &mut Cancellation,
) -> Result<Vec<CaseSideOutcome>, SideRunError> {
    if let Err(error) = crate::runner::command::validate_side_argv(&side_spec.start) {
        return Err(SideRunError::Setup(format!("start argv refused: {error}")));
    }
    let program = resolve_start_program(
        root,
        workdir,
        side_spec.start.first().map_or("", String::as_str),
    )
    .map_err(|error| SideRunError::Setup(format!("start binary: {error}")))?;
    let args: Vec<&str> = side_spec.start.iter().skip(1).map(String::as_str).collect();
    let mut command = crate::runner::child_env::tokio_command(
        &program,
        crate::runner::child_env::Profile::RepositoryCode,
    );
    command
        .args(&args)
        .current_dir(workdir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    for (key, value) in env {
        command.env(key.as_str(), value.as_str());
    }
    let mut child = command
        .spawn()
        .map_err(|error| SideRunError::Setup(format!("service could not start: {error}")))?;

    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|error| SideRunError::Setup(format!("http client: {error}")))?;
    let base = format!("http://127.0.0.1:{port}");
    let health_path = side_spec.health.as_deref().unwrap_or("/health");
    // Build the health headers from the side header subset.
    let side_lower: BTreeMap<String, String> = side_spec
        .headers
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value.clone()))
        .collect();
    let health_headers = header_map(&side_lower).map_err(SideRunError::Setup)?;

    let health_deadline = wait_deadline(
        deadline,
        Duration::from_secs(behaviour.startup_timeout),
        TokioInstant::now(),
    );
    let mut healthy = false;
    let mut health_error = String::new();
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            health_error = format!("service exited before health (status {status})");
            break;
        }
        if cancel.received().await {
            return Err(SideRunError::Stopped(
                Status::Cancelled,
                "the job was cancelled while waiting for service health".to_owned(),
            ));
        }
        if TokioInstant::now() >= health_deadline {
            health_error = format!(
                "health path {health_path:?} did not answer 2xx before the health deadline"
            );
            break;
        }
        let request = client
            .get(format!("{base}{health_path}"))
            .headers(health_headers.clone())
            .timeout(Duration::from_secs(2));
        match request.send().await {
            Ok(response) if response.status().is_success() => {
                healthy = true;
                break;
            }
            Ok(_) | Err(_) => tokio::time::sleep(HEALTH_POLL).await,
        }
    }
    if !healthy {
        let _ = child.start_kill();
        let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
        return Err(SideRunError::Setup(health_error));
    }

    let mut outcomes = Vec::with_capacity(behaviour.cases.len());
    for case in &behaviour.cases {
        if cancel.received().await {
            let _ = child.start_kill();
            return Err(SideRunError::Stopped(
                Status::Cancelled,
                "the job was cancelled during parity_behaviour".to_owned(),
            ));
        }
        if TokioInstant::now() >= deadline {
            let _ = child.start_kill();
            return Err(SideRunError::Stopped(
                Status::Timeout,
                "the job deadline was reached during parity_behaviour".to_owned(),
            ));
        }
        let expected = if record_side {
            None
        } else {
            let shared = if behaviour.record {
                Some(shared_recording_path(record_dir, case))
            } else {
                None
            };
            match load_expected(
                case,
                effective_recording_path(case, behaviour.record).as_deref(),
                shared.as_deref(),
                workdir,
                root,
            ) {
                Ok(expected) => Some(expected),
                Err(error) => {
                    outcomes.push(error_outcome(error));
                    continue;
                }
            }
        };
        let Some(request_spec) = &case.request else {
            outcomes.push(error_outcome("case has no request on an http side"));
            continue;
        };
        let Some(http_method) = method(&request_spec.method) else {
            outcomes.push(error_outcome(format!(
                "unsupported method {:?}",
                request_spec.method
            )));
            continue;
        };
        let headers = merged_headers(&side_spec.headers, &request_spec.headers);
        let request_headers = match header_map(&headers) {
            Ok(map) => map,
            Err(error) => {
                outcomes.push(error_outcome(error));
                continue;
            }
        };
        let mut builder = client
            .request(
                http_method,
                format!("{base}{}", map_route(&request_spec.path, route_map)),
            )
            .headers(request_headers);
        if let Some(body) = &request_spec.body {
            builder = builder.json(body);
        }
        let mut response = match builder.send().await {
            Ok(response) => response,
            Err(error) => {
                outcomes.push(error_outcome(format!("request failed: {error}")));
                continue;
            }
        };
        let status_code = response.status().as_u16();
        let mut actual_headers: BTreeMap<String, String> = BTreeMap::new();
        for (name, value) in response.headers() {
            if let Ok(text) = value.to_str() {
                actual_headers.insert(name.as_str().to_ascii_lowercase(), text.to_owned());
            }
        }
        let mut body_bytes: Vec<u8> = Vec::new();
        let mut body_truncated = false;
        let mut body_error: Option<String> = None;
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    let remaining = MAX_CAPTURE_BYTES.saturating_sub(body_bytes.len());
                    if chunk.len() > remaining {
                        body_bytes.extend_from_slice(&chunk[..remaining]);
                        body_truncated = true;
                        break;
                    }
                    body_bytes.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(error) => {
                    body_error = Some(format!("reading response body failed: {error}"));
                    break;
                }
            }
        }
        if let Some(error) = body_error {
            outcomes.push(CaseSideOutcome {
                status_code: Some(status_code),
                error: Some(error),
                ..CaseSideOutcome::default()
            });
            continue;
        }
        if record_side {
            if body_truncated {
                outcomes.push(CaseSideOutcome {
                    status_code: Some(status_code),
                    error: Some(format!(
                        "response body exceeded the {MAX_CAPTURE_BYTES}-byte cap and cannot be \
                         recorded"
                    )),
                    ..CaseSideOutcome::default()
                });
                continue;
            }
            let Some(recording_path) = effective_recording_path(case, true) else {
                outcomes.push(error_outcome("no recording path for record mode"));
                continue;
            };
            let text = String::from_utf8_lossy(&body_bytes);
            let body = if text.trim().is_empty() {
                None
            } else {
                Some(
                    serde_json::from_str::<Value>(&text)
                        .unwrap_or_else(|_| Value::String(text.into_owned())),
                )
            };
            let recorded = Recording {
                exit: None,
                status: Some(status_code),
                headers: recordable_headers(&actual_headers),
                stdout: None,
                stderr: None,
                body,
            };
            if let Err(error) = write_recording(workdir, root, &recording_path, &recorded) {
                outcomes.push(CaseSideOutcome {
                    status_code: Some(status_code),
                    error: Some(format!("recording: {error}")),
                    ..CaseSideOutcome::default()
                });
                continue;
            }
            if let Err(error) = write_shared_recording(record_dir, case, &recorded) {
                outcomes.push(CaseSideOutcome {
                    status_code: Some(status_code),
                    error: Some(format!("recording: {error}")),
                    ..CaseSideOutcome::default()
                });
                continue;
            }
            outcomes.push(CaseSideOutcome {
                exit_code: None,
                status_code: Some(status_code),
                error: None,
                stdout_truncated: false,
                stderr_truncated: false,
                differences: Vec::new(),
            });
            continue;
        }
        let Some(expected) = expected else {
            outcomes.push(error_outcome("case has no expectation"));
            continue;
        };
        let mut differences = Vec::new();
        if let Some(expected_status) = expected.status
            && expected_status != status_code
        {
            differences.push(difference(
                &side.name,
                "/status",
                Value::from(expected_status),
                Value::from(status_code),
            ));
        }
        differences.extend(header_differences(
            &side.name,
            &expected.headers,
            &actual_headers,
        ));
        if let Some(expected_body) = &expected.body {
            if body_truncated {
                differences.push(difference(
                    &side.name,
                    "/body",
                    expected_body.clone(),
                    Value::String(format!("<body truncated at {MAX_CAPTURE_BYTES} bytes>")),
                ));
            } else {
                let text = String::from_utf8_lossy(&body_bytes);
                match serde_json::from_str::<Value>(&text) {
                    Ok(actual_body) => diff_json(
                        expected_body,
                        &actual_body,
                        "",
                        &side.name,
                        &behaviour.ignore_paths,
                        &mut differences,
                        MAX_DIFFERENCES_PER_CASE,
                    ),
                    Err(error) => differences.push(difference(
                        &side.name,
                        "/body",
                        expected_body.clone(),
                        Value::String(format!(
                            "not JSON ({error}): {}",
                            clip(&text, MAX_VALUE_TEXT)
                        )),
                    )),
                }
            }
        }
        outcomes.push(CaseSideOutcome {
            exit_code: None,
            status_code: Some(status_code),
            error: None,
            stdout_truncated: body_truncated,
            stderr_truncated: false,
            differences,
        });
    }
    let _ = child.start_kill();
    let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
    Ok(outcomes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ignore_paths_remove_only_matching_subtrees() {
        let expected = json!({"id": 1, "meta": {"ts": "then", "ok": true}});
        let actual = json!({"id": 1, "meta": {"ts": "now", "ok": true}});
        let mut out = Vec::new();
        diff_json(
            &expected,
            &actual,
            "",
            "origin",
            &["/meta/ts".to_owned()],
            &mut out,
            32,
        );
        assert!(out.is_empty(), "{out:?}");

        let mut out = Vec::new();
        diff_json(&expected, &actual, "", "origin", &[], &mut out, 32);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].pointer, "/meta/ts");
        assert_eq!(out[0].source, "origin");
    }

    #[test]
    fn header_subset_compares_only_expected_headers() {
        let mut expected = BTreeMap::new();
        expected.insert("content-type".to_owned(), "application/json".to_owned());
        let mut actual = BTreeMap::new();
        actual.insert("content-type".to_owned(), "application/json".to_owned());
        actual.insert("date".to_owned(), "today".to_owned());
        assert!(header_differences("origin", &expected, &actual).is_empty());
        actual.insert("content-type".to_owned(), "text/plain".to_owned());
        let diff = header_differences("origin", &expected, &actual);
        assert_eq!(diff.len(), 1);
        assert_eq!(diff[0].pointer, "/headers/content-type");
    }

    #[test]
    fn report_cap_keeps_every_case() {
        let mut cases = Vec::new();
        for index in 0..100 {
            cases.push(CaseReport {
                name: format!("case-{index}"),
                status: CaseStatus::Differ,
                sides: vec![SideReport {
                    source: "origin".to_owned(),
                    kind: "cli".to_owned(),
                    exit_code: Some(0),
                    status_code: None,
                    error: Some("e".repeat(MAX_VALUE_TEXT)),
                    stdout_truncated: false,
                    stderr_truncated: false,
                }],
                differences: (0..32)
                    .map(|inner| Difference {
                        source: "origin".to_owned(),
                        pointer: format!("/stdout/{inner}"),
                        expected: Some(Value::String("e".repeat(MAX_VALUE_TEXT))),
                        actual: Some(Value::String("a".repeat(MAX_VALUE_TEXT))),
                    })
                    .collect(),
            });
        }
        let report = Report {
            computed: true,
            reason: None,
            target: "target".to_owned(),
            sources: vec!["target".to_owned(), "origin".to_owned()],
            equal: false,
            counts: Counts {
                cases: 100,
                equal: 0,
                differ: 100,
                error: 0,
            },
            cases,
            errors: Vec::new(),
            truncated: false,
        }
        .capped();
        assert!(report.truncated);
        assert_eq!(report.cases.len(), 100, "no case is ever dropped");
        assert!(serialised_len(&report) <= MAX_REPORT_BYTES);
        let mut dropped = report;
        dropped.drop_entries();
        assert_eq!(dropped.cases.len(), 100);
    }

    #[test]
    fn bounded_values_never_split_a_character() {
        let value = Value::String("é".repeat(MAX_VALUE_TEXT));
        let clipped = bounded(&value);
        let text = clipped.as_str().expect("string");
        assert!(text.len() <= MAX_VALUE_TEXT + "…".len());
        assert!(text.ends_with('…'));
    }

    #[test]
    fn recording_json_shape_parses_and_unknown_fields_are_refused() {
        let parsed: Recording = serde_json::from_value(json!({
            "status": 200,
            "headers": {"content-type": "application/json"},
            "body": {"ok": true}
        }))
        .expect("recording");
        assert_eq!(parsed.status, Some(200));
        assert!(parsed.body.is_some());
        let bad: Result<Recording, _> = serde_json::from_value(json!({"bogus": 1}));
        assert!(bad.is_err());
    }

    #[test]
    fn behaviour_config_defaults_and_new_fields_parse() {
        let minimal: ParityBehaviourSpec = serde_json::from_value(json!({
            "cases": [{"name": "ok", "expected_exit": 0}],
            "sides": {"target": {"kind": "cli", "start": ["python3", "cli.py"]}}
        }))
        .expect("minimal spec parses");
        assert!(!minimal.record);
        assert_eq!(minimal.startup_timeout, 60);
        assert_eq!(minimal.migrate_timeout, 300);
        assert!(minimal.route_map.is_empty());
        assert!(minimal.upstream_stubs.is_empty());
        assert!(minimal.sides["target"].route_map.is_empty());

        let full: ParityBehaviourSpec = serde_json::from_value(json!({
            "cases": [{"name": "list", "request": {"path": "/api/jobs"}}],
            "sides": {
                "target": {
                    "kind": "http",
                    "start": ["target/debug/api"],
                    "route_map": {"/api": "/v2/api"}
                },
                "origin": {"kind": "http", "start": ["python3", "-m", "uvicorn", "app:app"]}
            },
            "route_map": {"/api": "/v2/api"},
            "upstream_stubs": [{
                "method": "GET",
                "path": "/upstream",
                "status": 201,
                "headers": {"x-stub": "1"},
                "body": {"ok": true},
                "env": "UPSTREAM_URL"
            }],
            "record": true,
            "startup_timeout": 15,
            "migrate_timeout": 90
        }))
        .expect("full spec parses");
        assert!(full.record);
        assert_eq!(full.startup_timeout, 15);
        assert_eq!(full.migrate_timeout, 90);
        assert_eq!(full.route_map["/api"], "/v2/api");
        assert_eq!(full.sides["target"].route_map["/api"], "/v2/api");
        assert_eq!(full.upstream_stubs[0].status, 201);
        assert_eq!(full.upstream_stubs[0].env.as_deref(), Some("UPSTREAM_URL"));
        let defaults: ParityUpstreamStub =
            serde_json::from_value(json!({"path": "/x"})).expect("stub defaults");
        assert_eq!(defaults.method, "GET");
        assert_eq!(defaults.status, 200);
    }

    #[test]
    fn route_map_rewrites_exact_and_longest_prefix() {
        let mut map = BTreeMap::new();
        map.insert("/api".to_owned(), "/v2/api".to_owned());
        map.insert("/api/internal".to_owned(), "/internal".to_owned());
        assert_eq!(map_route("/api/jobs", &map), "/v2/api/jobs");
        assert_eq!(map_route("/api", &map), "/v2/api");
        assert_eq!(map_route("/api/internal/health", &map), "/internal/health");
        assert_eq!(map_route("/apix/jobs", &map), "/apix/jobs");
        assert_eq!(map_route("/other", &map), "/other");
        let mut root = BTreeMap::new();
        root.insert("/".to_owned(), "/v2".to_owned());
        assert_eq!(map_route("/jobs", &root), "/v2/jobs");
    }

    #[test]
    fn target_binary_paths_are_allowlisted_and_traversal_refused() {
        use crate::runner::command::{is_allowed_target_binary, validate_side_argv};
        let argv = |program: &str| vec![program.to_owned(), "--port".to_owned(), "9000".to_owned()];
        for program in [
            "target/debug/api",
            "target/release/api",
            "target/debug/worker-2",
        ] {
            assert!(is_allowed_target_binary(program), "{program}");
            assert!(validate_side_argv(&argv(program)).is_ok(), "{program}");
        }
        for program in [
            "/tmp/target/debug/api",
            "../target/debug/api",
            "target/debug/../api",
            "target/debug/a/b",
            "target/other/api",
            "./target/debug/api",
            "target/debug/",
            "target/debug/.",
            "target/debug/..",
            "target\\debug\\api",
            "/abs/api",
        ] {
            assert!(!is_allowed_target_binary(program), "{program}");
            assert!(validate_side_argv(&argv(program)).is_err(), "{program}");
        }
        assert!(validate_side_argv(&["python3".to_owned(), "cli.py".to_owned()]).is_ok());
    }

    #[test]
    fn target_binary_resolves_inside_source_tree() {
        let root = std::env::temp_dir().join(format!("coding-parity-bin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let debug = root.join("target/debug");
        std::fs::create_dir_all(&debug).expect("create target dir");
        std::fs::write(debug.join("api"), b"#!/bin/sh\n").expect("write binary");
        let root = std::fs::canonicalize(&root).expect("canonical temp root");
        let nested = root.join("sub");
        std::fs::create_dir_all(&nested).expect("create nested workdir");
        let resolved =
            resolve_start_program(&root, &root, "target/debug/api").expect("resolves inside root");
        assert_eq!(
            std::path::PathBuf::from(resolved),
            root.join("target/debug/api")
        );
        assert!(
            resolve_start_program(&root, &nested, "target/debug/api").is_err(),
            "a target binary outside the side workdir is refused"
        );
        assert_eq!(
            resolve_start_program(&root, &root, "python3").expect("ordinary program"),
            "python3"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn upstream_stubs_serve_responses_and_inject_env() {
        let stubs = vec![ParityUpstreamStub {
            method: "POST".to_owned(),
            path: "/upstream/verify".to_owned(),
            status: 201,
            headers: BTreeMap::from([("x-stub".to_owned(), "yes".to_owned())]),
            body: Some(json!({"ok": true})),
            env: Some("UPSTREAM_URL".to_owned()),
        }];
        let server = StubServer::start(stubs.clone())
            .await
            .expect("stub server starts");
        assert_eq!(
            stub_env(&stubs, &server.url),
            vec![("UPSTREAM_URL".to_owned(), server.url.clone())]
        );
        let client = reqwest::Client::new();
        let response = client
            .post(format!("{}/upstream/verify", server.url))
            .send()
            .await
            .expect("stub responds");
        assert_eq!(response.status().as_u16(), 201);
        assert_eq!(
            response
                .headers()
                .get("x-stub")
                .and_then(|value| value.to_str().ok()),
            Some("yes")
        );
        assert_eq!(
            response.json::<Value>().await.expect("json body"),
            json!({"ok": true})
        );
        let missing = client
            .get(format!("{}/nope", server.url))
            .send()
            .await
            .expect("unmatched responds");
        assert_eq!(missing.status().as_u16(), 404);
        drop(server);
    }

    #[test]
    fn timeouts_are_configurable_and_bounded_by_job_deadline() {
        let now = TokioInstant::now();
        let job_deadline = now + Duration::from_secs(10);
        assert_eq!(
            wait_deadline(job_deadline, Duration::from_secs(60), now),
            job_deadline,
            "the job deadline caps a longer startup timeout"
        );
        let later = now + Duration::from_secs(1);
        let far_job = later + Duration::from_secs(600);
        assert_eq!(
            wait_deadline(far_job, Duration::from_secs(15), later),
            later + Duration::from_secs(15),
            "a short migrate timeout fires before the job deadline"
        );
    }

    #[test]
    fn record_mode_names_and_writes_recordings() {
        let case: ParityBehaviourCase =
            serde_json::from_value(json!({"name": "list jobs/1"})).expect("case");
        assert_eq!(effective_recording_path(&case, false), None);
        assert_eq!(
            effective_recording_path(&case, true).as_deref(),
            Some(".parity-recordings/list_jobs_1.json")
        );
        let explicit: ParityBehaviourCase =
            serde_json::from_value(json!({"name": "ok", "recording": "rec/ok.json"}))
                .expect("case");
        assert_eq!(
            effective_recording_path(&explicit, false).as_deref(),
            Some("rec/ok.json")
        );

        let root = std::env::temp_dir().join(format!("coding-parity-rec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("create temp root");
        let root = std::fs::canonicalize(&root).expect("canonical temp root");
        let recorded = Recording {
            exit: None,
            status: Some(200),
            headers: BTreeMap::from([("content-type".to_owned(), "application/json".to_owned())]),
            stdout: None,
            stderr: None,
            body: Some(json!({"ok": true})),
        };
        write_recording(&root, &root, "rec/ok.json", &recorded).expect("write recording");
        let bytes = std::fs::read(root.join("rec/ok.json")).expect("read recording");
        let parsed: Recording = serde_json::from_slice(&bytes).expect("recording parses");
        assert_eq!(parsed.status, Some(200));
        assert_eq!(parsed.body, Some(json!({"ok": true})));
        assert!(write_recording(&root, &root, "../escape.json", &recorded).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_small_replay_compares_json_bodies_with_ignore_paths() {
        let mut out = Vec::new();
        diff_json(
            &json!({"ok": true, "request_id": "a"}),
            &json!({"ok": false, "request_id": "b"}),
            "",
            "target",
            &["/request_id".to_owned()],
            &mut out,
            32,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].pointer, "/ok");
        assert_eq!(out[0].expected, Some(json!(true)));
        assert_eq!(out[0].actual, Some(json!(false)));
    }
}
