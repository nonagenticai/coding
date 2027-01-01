//! Materialising a job's source and running its plan, bounded by a deadline and SIGTERM.
//!
//! Nothing here uses a shell: every child is an argv from [`crate::runner::plan`] or a fixed git
//! command, so a request cannot inject arguments. The source path is validated before it is
//! joined, so a file cannot be written outside the work tree.

use std::collections::VecDeque;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::time::Instant as TokioInstant;

use crate::domain::{JobKind, Profile, Source};
use crate::runner::Planned;
use crate::runner::child_env;
use crate::runner::dependency_cache::{DependencyCache, Layout, looks_damaged};
use crate::runner::plan;
use crate::runner::plan_with_tree;
use crate::runner::postgres;
use crate::runner::redis;
use crate::runner::result::{
    BuildScope, CacheStats, Check, CheckStatus, DuplicationArtifactManifest,
    DuplicationTruncationReason, FamilyReport, FamilyStatus, FindingsArtifactManifest,
    MAX_CHECK_OUTPUT_BYTES, MAX_FIRST_ERROR_BYTES, OUT_OF_MEMORY, ReportArtifact, RunnerResult,
    SOURCE_UNAVAILABLE, SourceInfo, Status, failed_output_tail,
};
use crate::runner::spec::{ArtifactUpload, RunnerSpec};

/// The largest compressed report artifact payload accepted by the artifact transport.
const MAX_REPORT_ARTIFACT_COMPRESSED_BYTES: usize = 4 * 1024 * 1024;
/// The largest uncompressed report artifact payload.
const MAX_REPORT_ARTIFACT_UNCOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
/// How long one report artifact upload may take.
const REPORT_ARTIFACT_UPLOAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
/// How many times one report artifact upload is attempted. A kata Pod is `Running` before its
/// guest network is, so a fast analysis can otherwise finish and fail the upload in milliseconds.
const ARTIFACT_UPLOAD_ATTEMPTS: u32 = 6;
/// The first wait between report artifact upload attempts; each later wait doubles.
const ARTIFACT_UPLOAD_BACKOFF: std::time::Duration = std::time::Duration::from_millis(250);

/// The work base. Inside the Pod this is the writable `emptyDir` mounted at `/tmp`; every source
/// and every scratch file lives under it.
pub const WORK_DIR: &str = "/tmp";
/// Where a single-source job's tree is written. Unchanged, so a job that names one source runs
/// exactly as it did before multi-source existed.
pub const SOURCE_DIR: &str = "/tmp/src";
/// The most stderr text carried into an error message.
const MAX_ERROR_TEXT: usize = 2048;
/// The most text read from a failing HTTP response. The status and a tail name the failure; the
/// whole body is neither needed nor safe to buffer.
const MAX_ERROR_BODY: usize = 4096;
/// How long sccache's own server may take to answer `--show-stats` before the job stops caring.
/// The stats are informational; a wedged server must never cost a passing job its result line.
const SCCACHE_STATS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
/// Default bounded readiness window for the cache proxy health check and sccache server start.
const DEFAULT_CACHE_READY_TIMEOUT_MS: u64 = 3_000;
/// The largest accepted cache readiness window.
const MAX_CACHE_READY_TIMEOUT_MS: u64 = 10_000;
/// `CODING_CACHE_READY_TIMEOUT_MS`: overrides the bounded cache readiness window.
const CACHE_READY_TIMEOUT_ENV: &str = "CODING_CACHE_READY_TIMEOUT_MS";
/// Whether the runner-owned sccache server is running for this process. Set only after
/// `sccache --start-server` succeeded with the runner's own cache environment; never inferred
/// from the presence of the binary.
static SCCACHE_SERVER_READY: AtomicBool = AtomicBool::new(false);
/// How long the output pumps are given to finish after the child is gone. A grandchild can hold
/// the pipe open; waiting on it forever would cost the job its result line.
const PUMP_GRACE: std::time::Duration = std::time::Duration::from_secs(2);
/// How many times the first fetch of an uploaded source is attempted. A kata Pod is `Running`
/// before its guest network is, so the first connect can be refused outright.
const DOWNLOAD_ATTEMPTS: u32 = 6;
/// How many times a fetch the API answers with 503 is attempted: the worker that held the archive
/// is gone. Its job is claimed again once the lease expired (60 s, checked every 30 s), and the
/// next worker then serves the same archive under the same address, so waiting about 165 s in
/// total saves the Pod.
const UNAVAILABLE_ATTEMPTS: u32 = 16;
/// The first wait between fetch attempts; each later wait doubles, up to [`DOWNLOAD_MAX_WAIT`].
const DOWNLOAD_BACKOFF: std::time::Duration = std::time::Duration::from_millis(500);
const DOWNLOAD_MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(15);

/// SIGTERM, as a value the caller creates once. The worker's cancel deletes the Pod, which sends
/// SIGTERM before SIGKILL; the runner uses that window to write `cancelled`.
pub struct Cancellation {
    signal: Signal,
}

impl Cancellation {
    /// Subscribe to SIGTERM. A failure here is fatal for the process, not for a job.
    ///
    /// # Errors
    ///
    /// The `std::io::Error` from registering the SIGTERM handler.
    pub fn new() -> std::io::Result<Self> {
        Ok(Self {
            signal: signal(SignalKind::terminate())?,
        })
    }

    /// Whether SIGTERM has already arrived, without awaiting one. The in-process parity step has
    /// no child to select on, so it polls this between documents and routes instead.
    ///
    /// A single poll of the signal stream: `biased` makes the signal the first branch, and an
    /// always-ready `ready(())` second means the call never waits.
    pub async fn received(&mut self) -> bool {
        tokio::select! {
            biased;
            _ = self.signal.recv() => true,
            () = std::future::ready(()) => false,
        }
    }

    /// Wait until SIGTERM arrives. Used by the in-process parity steps to select on cancel
    /// alongside a child or service wait without firing when no signal has arrived.
    pub async fn cancelled(&mut self) {
        let _ = self.signal.recv().await;
    }
}

/// Why a child stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stop {
    /// It exited on its own. `code` is the exit status when it exited normally; `signal` is the
    /// terminating signal when the kernel killed it (one of the two is always `None` on unix).
    Exited {
        code: Option<i32>,
        signal: Option<i32>,
    },
    /// The job deadline was reached; the runner killed it.
    TimedOut,
    /// SIGTERM arrived; the runner killed it.
    Cancelled,
}

impl Stop {
    /// The stop for a finished child, keeping both the exit code and any terminating signal.
    fn from_status(status: std::process::ExitStatus) -> Self {
        use std::os::unix::process::ExitStatusExt;
        Self::Exited {
            code: status.code(),
            signal: status.signal(),
        }
    }
}

/// What one child produced. `stdout`/`stderr` are only filled in capture mode; `tail` is the
/// bounded last bytes of a streamed child, which is what a failed check reports.
#[allow(clippy::struct_excessive_bools)] // reason: independent truncation flags for the tail, report, stdout and stderr captures.
pub(crate) struct Outcome {
    pub(crate) stop: Stop,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    pub(crate) tail: String,
    /// The tail hit its byte cap and dropped earlier output.
    pub(crate) tail_truncated: bool,
    /// The first error lines from the start of the stream, captured even when the tail dropped
    /// the beginning of the output.
    pub(crate) first_error: Option<String>,
    /// The report capture hit its byte cap; the parsed findings are a prefix of the real set.
    pub(crate) truncated: bool,
    /// The bounded stdout capture hit its cap.
    pub(crate) stdout_truncated: bool,
    /// The bounded stderr capture hit its cap.
    pub(crate) stderr_truncated: bool,
}

#[derive(Clone, Copy)]
pub(crate) enum Mode {
    /// Child writes straight to the Pod log.
    Stream,
    /// Child output is captured (setup steps, where the message belongs in `error`).
    Capture,
    /// Child output is captured for a scanner report, bounded at [`REPORT_CAPTURE_CAP`] bytes.
    Report,
    /// Child output is streamed and stdout is also captured (bounded) for structured parsing.
    StreamCapture,
    /// Child stdout/stderr are captured separately, each bounded from the front. With `stream`
    /// the whole output also goes to the Pod log.
    Bounded {
        stdout_cap: usize,
        stderr_cap: usize,
        stream: bool,
    },
}

/// The byte cap on a report child's stdout. Clippy JSON for a large workspace and a secret scan
/// of a big repository both fit; beyond this the report is truncated and marked so.
const REPORT_CAPTURE_CAP: usize = 32 * 1024 * 1024;

/// A scratch file removed when the guard drops, including on an early return from the plan.
struct ScopedFile(PathBuf);

impl Drop for ScopedFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Run a job in `work_dir` ([`WORK_DIR`] in a Pod) with the image's scanner binaries. Its `src` is
/// emptied first. Always returns a result; a crash is the only way to get no result line.
pub async fn run_in(spec: &RunnerSpec, cancel: &mut Cancellation, work_dir: &Path) -> RunnerResult {
    run_in_with(
        &crate::runner::security::Tools::default(),
        spec,
        cancel,
        work_dir,
    )
    .await
}

/// [`run_in`] with the given scanner binaries.
pub async fn run_in_with(
    tools: &crate::runner::security::Tools,
    spec: &RunnerSpec,
    cancel: &mut Cancellation,
    work_dir: &Path,
) -> RunnerResult {
    let oom_before = postgres::cgroup_oom_kills();
    // The job future carries the whole plan, capture and analysis state (about 16 KiB), so it is
    // boxed here once: every caller (the Pod's `run`, the tests' `run_in`) then holds a small
    // future instead of a ~16 KiB one that trips `clippy::large_futures` at each await site.
    let mut result = Box::pin(run_units(tools, spec, cancel, work_dir)).await;
    // Not every kind runs its tools as plan steps, which look at this counter themselves.
    if result.status == Status::Failed
        && result.error_code.is_none()
        && oom_killed_during(oom_before, postgres::cgroup_oom_kills())
    {
        result.error_code = Some(OUT_OF_MEMORY);
        result.error.get_or_insert_with(|| {
            format!(
                "the kernel OOM-killed a process of this job ({})",
                postgres::cgroup_memory()
            )
        });
    }
    if let Some(partition) = &spec.input.options.partition {
        result.summary = format!("partition {partition} only: {}", result.summary);
        result.partition = Some(partition.clone());
    }
    // A refused selection covered nothing, so it has no scope.
    if result.status != Status::InvalidSpec
        && let Some(scope) = BuildScope::of(spec.kind, &spec.input)
    {
        result.summary = format!("{}: {}", scope.label(), result.summary);
        result.build_scope = Some(scope);
    }
    result
}

/// The end of a job that stopped during the selection check, or `None` when it may go on. A child
/// is only stopped by the job's own deadline or by SIGTERM; both are the end of the job.
fn stopped_in_selection(stop: Stop) -> Option<(Status, String)> {
    let (status, what) = match stop {
        Stop::Exited { .. } => return None,
        Stop::TimedOut => (Status::Timeout, "the job deadline was exceeded"),
        Stop::Cancelled => (Status::Cancelled, "the job was cancelled"),
    };
    let summary = format!("{what} while checking the selected packages and features");
    Some((status, summary))
}

/// Refuse a build selection that names what the workspace does not have: `None` lets the plan run.
///
/// Cargo builds any dependency by name and passes without compiling a line of the workspace. When
/// `cargo metadata` itself fails the plan runs, and fails for the same reason with its own output.
async fn refused_selection(
    tools: &crate::runner::security::Tools,
    spec: &RunnerSpec,
    units: &[Unit<'_>],
    deadline: TokioInstant,
    cancel: &mut Cancellation,
) -> Option<(Status, String)> {
    let options = &spec.input.options;
    if options.packages.is_empty() && options.features.is_empty() {
        return None;
    }
    for unit in units.iter().filter(|unit| unit.profile == Profile::Rust) {
        let dir = unit_plan_dir(unit);
        let outcome = run_child(
            Mode::Report,
            tools.program("cargo"),
            &["metadata", "--no-deps", "--format-version", "1"],
            &ChildCtx {
                dir: &dir,
                target_dir: &target_dir_for(&dir),
                env: &[],
                no_cache: false,
            },
            deadline,
            cancel,
        )
        .await;
        let Ok(outcome) = outcome else { continue };
        if let Some(end) = stopped_in_selection(outcome.stop) {
            return Some(end);
        }
        if !matches!(outcome.stop, Stop::Exited { code: Some(0), .. }) {
            continue;
        }
        let place = unit
            .name
            .map_or_default(|name| format!("source {name:?}: "));
        let metadata: crate::runner::selection::Metadata =
            match serde_json::from_str(&outcome.stdout) {
                Ok(metadata) => metadata,
                Err(error) => {
                    return Some((
                        Status::Failed,
                        format!("{place}the output of cargo metadata could not be read: {error}"),
                    ));
                }
            };
        if let Err(problem) = crate::runner::selection::check(options, &metadata) {
            return Some((Status::InvalidSpec, format!("{place}{problem}")));
        }
    }
    None
}

/// Whether the doctest step failed only because no selected package has a library. That says
/// nothing about the code: cargo refuses `--doc` for a package with only binaries.
fn doctests_have_no_library(
    step: &crate::runner::Planned,
    tail: &str,
    first_error: Option<&str>,
) -> bool {
    const REFUSAL: &str = "error: no library targets found in package";
    step.name == crate::runner::RUST_DOCTEST.name
        && (tail.contains(REFUSAL) || first_error.is_some_and(|text| text.contains(REFUSAL)))
}

/// One source to check, with the name it reports under (multi-source only) and its own profile.
struct Unit<'a> {
    name: Option<&'a str>,
    profile: Profile,
    source: Option<&'a Source>,
    dir: PathBuf,
    /// Subdirectory inside `dir` where this unit's plan runs; `None` means `dir` itself.
    root: Option<&'a str>,
}

/// The directory a unit's plan runs in: its materialised tree, rooted at an optional sub-path.
fn unit_plan_dir(unit: &Unit<'_>) -> PathBuf {
    match unit.root {
        Some(root) => unit.dir.join(root),
        None => unit.dir.clone(),
    }
}

/// The units of a job: one unnamed source at `<work>/src`, or every named source at
/// `<work>/sources/<name>`. Names and count were validated by the API and again by [`RunnerSpec`];
/// this only maps them onto the filesystem.
fn units<'a>(spec: &'a RunnerSpec, work_dir: &Path) -> Vec<Unit<'a>> {
    if spec.input.sources.is_empty() {
        return vec![Unit {
            name: None,
            profile: spec.input.profile,
            source: spec.input.source.as_ref(),
            dir: work_dir.join("src"),
            root: None,
        }];
    }
    spec.input
        .sources
        .iter()
        .map(|named| Unit {
            name: Some(named.name.as_str()),
            profile: named.profile,
            source: Some(&named.source),
            dir: work_dir.join("sources").join(&named.name),
            root: named.root.as_deref(),
        })
        .collect()
}

/// A step's name, plus the source it ran against when the job has several.
fn step_label(unit: &Unit<'_>, step: &str) -> String {
    match unit.name {
        Some(name) => format!("{step} on source {name:?}"),
        None => step.to_owned(),
    }
}

/// Join earlier per-source summaries with a final stop message, so a timeout on source 2 keeps
/// what source 1 already reported.
fn merge_summary(earlier: &[String], last: String) -> String {
    if earlier.is_empty() {
        last
    } else {
        format!("{}; {last}", earlier.join("; "))
    }
}

/// Put the (possibly partial) source summaries on the result, in the shape the caller used: a
/// single-source job reports `source`, a multi-source job `sources`. Called before a failure
/// return too, so the result of a job that died while materialising source 2 still names source 1.
fn attach_sources(result: &mut RunnerResult, multi: bool, infos: &mut [Option<SourceInfo>]) {
    if multi {
        result.sources = infos.iter_mut().filter_map(Option::take).collect();
    } else {
        result.source = infos.first_mut().and_then(Option::take);
    }
    // Record commit provenance as soon as the sources are known: git sources carry their
    // resolved checkout commit (`job_result`); uploaded sources record `resolved_commit: null`
    // with `commit_provenance: "client_head"`.
    result.record_provenance();
}

/// Wall-clock milliseconds since `started`, as the result's `duration_ms` type. A step short of
/// 584 million years fits in `u64`, so the conversion cannot fail.
fn elapsed_millis(started: TokioInstant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).expect("elapsed ms fit in u64")
}

/// Prefix each discovered name with its source on a multi-source job, so a caller can attribute
/// a node or filter back to a tree. A single-source job keeps the bare names.
fn prefix_test_names(names: Vec<String>, multi_source: bool, source: Option<&str>) -> Vec<String> {
    if multi_source {
        match source {
            Some(name) => names
                .into_iter()
                .map(|test_name| format!("{name}/{test_name}"))
                .collect(),
            None => names,
        }
    } else {
        names
    }
}

/// Bounded test-name discovery for a `test` job with `input.options.list_tests`: run each
/// profile's compiled-in lister (no database, no Redis), parse its stdout, or scan the tree
/// statically for JavaScript/TypeScript and Java, and return the names in `result.list_tests`.
/// A profile without a bounded lister answers `unsupported` with a reason.
#[allow(clippy::too_many_lines)] // reason: per-unit lister loop mirrors the main plan loop.
async fn run_test_discovery(
    tools: &crate::runner::security::Tools,
    spec: &RunnerSpec,
    units: &[Unit<'_>],
    deadline: TokioInstant,
    cancel: &mut Cancellation,
    mut result: RunnerResult,
) -> RunnerResult {
    let mut all_names: Vec<String> = Vec::new();
    let mut checks: Vec<Check> = Vec::new();
    let mut check_name = "test discovery".to_owned();
    let mut any_failed = false;
    let mut summaries: Vec<String> = Vec::new();
    let mut any_unavailable: Option<(Option<String>, String)> = None;
    let source_count = units.iter().filter(|unit| unit.source.is_some()).count();
    let multi_source = source_count > 1;
    let single_source_name = if source_count == 1 {
        units
            .iter()
            .find(|unit| unit.source.is_some())
            .and_then(|unit| unit.name.map(str::to_owned))
    } else {
        None
    };
    for unit in units {
        if unit.source.is_none() {
            continue;
        }
        let plan_dir = unit_plan_dir(unit);
        let target_dir = target_dir_for(&plan_dir);
        let js_manager = crate::runner::detect_js_manager(&plan_dir);
        let c_build =
            crate::runner::detect_c_build(&plan_dir).unwrap_or(crate::runner::CBuild::Cmake);
        // JavaScript/TypeScript and Java are listed statically from their conventions: no test
        // binary, package manager or build tool runs, so the scan needs no toolchain env.
        let static_discovery = match unit.profile {
            Profile::Js => Some((
                "js static test discovery",
                crate::runner::discovery::discover_js_tests(&plan_dir),
            )),
            Profile::Java => Some((
                "java static test discovery",
                crate::runner::discovery::discover_java_tests(&plan_dir),
            )),
            _ => None,
        };
        if let Some((check, discovered)) = static_discovery {
            check_name.clear();
            check_name.push_str(check);
            checks.push(Check {
                source: unit.name.map(str::to_owned),
                name: check.to_owned(),
                status: CheckStatus::Passed,
                exit_code: Some(0),
                signal: None,
                duration_ms: 0,
                output_tail: None,
                findings: None,
                reason: None,
            });
            all_names.extend(prefix_test_names(discovered, multi_source, unit.name));
            continue;
        }
        let Some(steps) = crate::runner::test_list_plan(unit.profile, js_manager, c_build) else {
            let reason = match unit.name {
                Some(name) => format!(
                    "test discovery is not supported for profile {} (source {name:?}): no bounded \
                     lister",
                    unit.profile.as_str()
                ),
                None => format!(
                    "test discovery is not supported for profile {}: no bounded lister",
                    unit.profile.as_str()
                ),
            };
            any_unavailable = Some((unit.name.map(str::to_owned), reason));
            continue;
        };
        let python = unit.profile == Profile::Python;
        let go = unit.profile == Profile::Go;
        let c = unit.profile == Profile::C;
        let csharp = unit.profile == Profile::CSharp;
        let mut stdout_capture = String::new();
        let mut failed = false;
        let last_index = steps.len().saturating_sub(1);
        for (step_index, step) in steps.iter().enumerate() {
            let label = step_label(unit, step.name);
            let env: Vec<(&str, &str)> = {
                let mut env = Vec::new();
                if python {
                    env.push(("HOME", "/tmp"));
                    env.push(("UV_CACHE_DIR", "/tmp/uv-cache"));
                    env.push(("UV_PYTHON_INSTALL_DIR", crate::runner::PYTHON_INSTALL_DIR));
                    env.push(("UV_PYTHON_DOWNLOADS", "never"));
                }
                if go {
                    env.push(("HOME", "/tmp"));
                    env.push(("GOCACHE", "/tmp/go-cache"));
                    env.push(("GOPATH", "/tmp/go"));
                    env.push(("GOMODCACHE", "/tmp/go/pkg/mod"));
                    env.push(("GOTOOLCHAIN", "local"));
                }
                if c {
                    env.push(("HOME", "/tmp"));
                }
                if csharp {
                    env.push(("HOME", "/tmp"));
                    env.push(("DOTNET_CLI_HOME", "/tmp"));
                    env.push(("NUGET_PACKAGES", "/tmp/nuget"));
                    env.push(("DOTNET_CLI_TELEMETRY_OPTOUT", "1"));
                    env.push(("DOTNET_SKIP_FIRST_TIME_EXPERIENCE", "1"));
                }
                env
            };
            let started = TokioInstant::now();
            let mut argv = crate::runner::step_argv(step, None);
            crate::runner::apply_build_selection(step, &spec.input.options, &mut argv);
            let argv_refs: Vec<&str> = argv.iter().map(String::as_str).collect();
            let outcome = run_child(
                Mode::StreamCapture,
                tools.program(step.program),
                &argv_refs,
                &ChildCtx {
                    dir: &plan_dir,
                    target_dir: &target_dir,
                    env: env.as_slice(),
                    no_cache: spec.no_cache,
                },
                deadline,
                cancel,
            )
            .await;
            let duration_ms = elapsed_millis(started);
            let outcome = match outcome {
                Ok(outcome) => outcome,
                Err(err) => {
                    result.status = Status::Failed;
                    result.error = Some(format!("{label} could not start: {err}"));
                    result.summary = format!("{label} could not start");
                    result.checks = checks;
                    return result;
                }
            };
            match outcome.stop {
                Stop::Exited { code, signal } => {
                    let step_failed = code != Some(0);
                    checks.push(Check {
                        source: unit.name.map(str::to_owned),
                        name: step.name.to_owned(),
                        status: if step_failed {
                            CheckStatus::Failed
                        } else {
                            CheckStatus::Passed
                        },
                        exit_code: code,
                        signal,
                        duration_ms,
                        output_tail: if step_failed {
                            failed_output_tail(
                                &outcome.tail,
                                outcome.tail_truncated,
                                outcome.first_error.as_deref(),
                            )
                        } else {
                            None
                        },
                        findings: None,
                        reason: None,
                    });
                    if step_failed {
                        failed = true;
                        any_failed = true;
                        summaries.push(format!(
                            "test discovery failed at {label} (exit {})",
                            code.map_or_else(|| "signal".to_owned(), |c| c.to_string())
                        ));
                        break;
                    }
                    if step_index == last_index {
                        stdout_capture.clone_from(&outcome.stdout);
                    }
                }
                Stop::TimedOut => {
                    result.status = Status::Timeout;
                    result.summary = format!(
                        "the job deadline of {}s was exceeded during {label}",
                        spec.deadline_seconds
                    );
                    result.list_tests =
                        Some(crate::runner::discovery::TestListReport::unavailable(
                            unit.name.map(str::to_owned),
                            step.name,
                            result.summary.clone(),
                        ));
                    result.checks = checks;
                    return result;
                }
                Stop::Cancelled => {
                    result.status = Status::Cancelled;
                    result.summary = match unit.name {
                        Some(_) => format!("the job was cancelled while running (at {label})"),
                        None => "the job was cancelled while running".to_owned(),
                    };
                    result.list_tests =
                        Some(crate::runner::discovery::TestListReport::unavailable(
                            unit.name.map(str::to_owned),
                            step.name,
                            result.summary.clone(),
                        ));
                    result.checks = checks;
                    return result;
                }
            }
        }
        if failed {
            continue;
        }
        let names = match unit.profile {
            Profile::Rust => crate::runner::discovery::parse_rust_test_list(&stdout_capture),
            Profile::Python => crate::runner::discovery::parse_pytest_collect(&stdout_capture),
            Profile::Go => crate::runner::discovery::parse_go_test_list(&stdout_capture),
            Profile::C => crate::runner::discovery::parse_ctest_list(&stdout_capture),
            Profile::CSharp => crate::runner::discovery::parse_dotnet_list_tests(&stdout_capture),
            // Handled by the static branch above; these profiles never reach a command lister.
            Profile::Js | Profile::Java => Vec::new(),
        };
        if let Some(last) = steps.last() {
            check_name.clear();
            check_name.push_str(last.name);
        }
        // One report carries every source's names; when the job has several sources, prefix
        // each name with its source so a caller can attribute a node/filter back to a tree.
        all_names.extend(prefix_test_names(names, multi_source, unit.name));
    }
    result.checks = checks;
    if let Some((source, reason)) = any_unavailable {
        result.status = Status::Unsupported;
        result.summary.clone_from(&reason);
        let report_source = if multi_source { None } else { source };
        result.list_tests = Some(crate::runner::discovery::TestListReport::unavailable(
            report_source,
            check_name,
            reason,
        ));
        return result;
    }
    if source_count == 0 {
        result.status = Status::Unsupported;
        "kind test needs a source tree and this job carried none".clone_into(&mut result.summary);
        result.list_tests = Some(crate::runner::discovery::TestListReport::unavailable(
            None,
            check_name,
            result.summary.clone(),
        ));
        return result;
    }
    let report_source = if multi_source {
        None
    } else {
        single_source_name
    };
    let report =
        crate::runner::discovery::TestListReport::bounded(report_source, check_name, all_names);
    if any_failed {
        result.status = Status::Failed;
        result.summary = summaries.join("; ");
        result.list_tests = Some(report);
        return result;
    }
    result.status = Status::Succeeded;
    result.summary = if report.truncated {
        format!(
            "discovered {} test names (showing {})",
            report.count,
            report.names.len()
        )
    } else {
        format!("discovered {} test names", report.count)
    };
    result.list_tests = Some(report);
    result
}

/// The whole job, before its result says which part of the tree it covered.
// reason: the measured step sequence (clone -> services -> run -> classify) reads as one flow.
#[allow(clippy::too_many_lines)]
async fn run_units(
    tools: &crate::runner::security::Tools,
    spec: &RunnerSpec,
    cancel: &mut Cancellation,
    work_dir: &Path,
) -> RunnerResult {
    let units = units(spec, work_dir);
    // Every unit must have a plan before anything is cloned or started: a job that would check
    // two sources and cannot check one of them is answered before it burns a clone or a database.
    // `parity_openapi`, the security kinds, the report kinds and `image_scan` are the exceptions
    // by design: they have no command plan (none of them executes a plan), and their branches
    // below read the materialised trees or a registry reference instead.
    for unit in &units {
        // Every other kind must have a plan before a clone is paid for.
        if !matches!(
            spec.kind,
            JobKind::ParityOpenapi
                | JobKind::ParitySchema
                | JobKind::ParityBehaviour
                | JobKind::Scan
                | JobKind::Analyze
                | JobKind::CrateMap
                | JobKind::DependencyUpgrade
                | JobKind::Sbom
                | JobKind::SbomVulns
                | JobKind::ImageScan
                | JobKind::Format
                | JobKind::Lock
                | JobKind::Command
                | JobKind::Contract
        ) && plan(unit.profile, spec.kind).is_none()
        {
            return RunnerResult::new(
                Status::Unsupported,
                match unit.name {
                    Some(name) => format!(
                        "kind {} is not implemented for profile {} by this runner (source {name:?})",
                        spec.kind.as_str(),
                        unit.profile.as_str()
                    ),
                    None => format!(
                        "kind {} is not implemented for profile {} by this runner",
                        spec.kind.as_str(),
                        unit.profile.as_str()
                    ),
                },
            );
        }
    }

    let deadline = TokioInstant::now() + std::time::Duration::from_secs(spec.deadline_seconds);
    let multi = !spec.input.sources.is_empty();
    let mut infos: Vec<Option<SourceInfo>> = units
        .iter()
        .map(|unit| {
            unit.source.map(|source| SourceInfo {
                name: unit.name.map(str::to_owned),
                kind: match source {
                    Source::Inline { .. } => "inline".to_owned(),
                    Source::Git { .. } => "git".to_owned(),
                    Source::Upload { .. } => "upload".to_owned(),
                    Source::Workspace { .. } => "workspace".to_owned(),
                },
                files: crate::runner::spec::file_count(source),
                commit: None,
            })
        })
        .collect();

    println!(
        "== coding-runner {} job={} kind={} deadline={}s{} ==",
        env!("CARGO_PKG_VERSION"),
        spec.job_id,
        spec.kind.as_str(),
        spec.deadline_seconds,
        if multi {
            format!(" sources={}", units.len())
        } else {
            String::new()
        },
    );

    // A no-cache job never starts or queries sccache.
    if !spec.no_cache {
        ensure_sccache_server(deadline).await;
    }

    let mut result = RunnerResult::new(Status::Succeeded, String::new());
    let coverage_requested = spec.kind == JobKind::Test && spec.input.options.coverage;
    if coverage_requested {
        // Present from the start so every early exit (timeout, cancel, setup failure) still
        // reports an explicit computed:false with a reason instead of silently omitting coverage.
        result.coverage = Some(crate::runner::coverage::CoverageReport::uncomputed(
            "coverage was requested but the test plan ended before a report was produced",
        ));
    }
    for (index, unit) in units.iter().enumerate() {
        let Some(source) = unit.source else {
            continue;
        };
        match materialise(
            source,
            &unit.dir,
            &target_dir_for(&unit.dir),
            deadline,
            cancel,
        )
        .await
        {
            Ok(materialised) => {
                if let Some(info) = infos[index].as_mut() {
                    info.commit = materialised.commit;
                    if let Some(files) = materialised.files {
                        info.files = files;
                    }
                }
            }
            Err(failure) => {
                attach_sources(&mut result, multi, &mut infos);
                return failure.into_result(result, unit.name);
            }
        }
    }
    attach_sources(&mut result, multi, &mut infos);

    // The server-prepared base-revision snapshot (`analyze.changed.base_revision`), when the
    // worker delivered one: materialise it beside the source tree so the analysis families can
    // diff against it without `.git`.
    let mut base_dir: Option<PathBuf> = None;
    if spec.kind == JobKind::Analyze
        && let Some(base_source) = spec
            .input
            .analyze
            .as_ref()
            .and_then(|analyze| analyze.base_snapshot.as_ref())
    {
        let dir = work_dir.join("base");
        let target = target_dir_for(&dir);
        match materialise(base_source, &dir, &target, deadline, cancel).await {
            Ok(_) => base_dir = Some(dir),
            Err(failure) => return failure.into_result(result, None),
        }
    }

    // `contract` runs its pure-Rust evaluator over the materialised tree(s) in-process.
    if spec.kind == JobKind::Contract {
        let Some(contract) = spec.input.contract.as_ref() else {
            result.status = Status::InvalidSpec;
            "kind contract requires input.contract {mode, paths?}".clone_into(&mut result.summary);
            return result;
        };
        let targets: Vec<(Option<String>, PathBuf)> = units
            .iter()
            .filter(|unit| unit.source.is_some())
            .map(|unit| (unit.name.map(str::to_owned), unit_plan_dir(unit)))
            .collect();
        return crate::runner::contracts::execute(contract, &targets, result);
    }

    // `parity_openapi` binds two or more materialised trees and compares their OpenAPI documents
    // in-process: no command plan, no database, no Redis. Its marker is the document itself, so
    // it runs before the profile-marker check below — that check exists for kinds that build.
    if spec.kind == JobKind::ParityOpenapi {
        let pairs: Vec<(String, PathBuf)> = units
            .iter()
            .map(|unit| (unit.name.unwrap_or("src").to_owned(), unit_plan_dir(unit)))
            .collect();
        return crate::parity::execute(&spec.input, &pairs, deadline, cancel, result).await;
    }

    // `parity_schema` and `parity_behaviour` also run in-process on the materialised trees, with
    // no command plan: each side gets fresh tossables from the throwaway helpers, and the
    // comparison modules own every compiled-in/allowlisted step and its bounds.
    if matches!(spec.kind, JobKind::ParitySchema | JobKind::ParityBehaviour) {
        let sides: Vec<crate::parity_schema::Side> = units
            .iter()
            .map(|unit| crate::parity_schema::Side {
                name: unit.name.unwrap_or("src").to_owned(),
                profile: unit.profile,
                dir: unit_plan_dir(unit),
            })
            .collect();
        return if spec.kind == JobKind::ParitySchema {
            crate::parity_schema::execute(&spec.input, &sides, work_dir, deadline, cancel, result)
                .await
        } else {
            crate::parity_behaviour::execute(
                &spec.input,
                &sides,
                work_dir,
                deadline,
                cancel,
                result,
            )
            .await
        };
    }

    // `image_scan` names a registry reference and carries no source tree at all, so the report
    // loop below (which skips units without one) can never reach it: its check is the scan.
    if spec.kind == JobKind::ImageScan {
        let outcome = if let Some(image) = spec.input.image.as_deref() {
            crate::runner::reports::image_scan(tools, image, deadline, cancel).await
        } else {
            match units.iter().find(|unit| unit.source.is_some()) {
                Some(unit) => {
                    crate::runner::reports::image_scan_tree(
                        tools,
                        &unit_plan_dir(unit),
                        deadline,
                        cancel,
                    )
                    .await
                }
                None => crate::runner::reports::Outcome::Unsupported(
                    "kind image_scan needs input.image or a source tree carrying a Dockerfile"
                        .to_owned(),
                ),
            }
        };
        let (status, summary) = match outcome {
            crate::runner::reports::Outcome::Reports {
                checks,
                sboms,
                summary,
                status,
                ..
            } => {
                result.checks.extend(checks);
                result.sboms.extend(sboms);
                (status, summary)
            }
            crate::runner::reports::Outcome::Unsupported(summary) => (Status::Unsupported, summary),
            crate::runner::reports::Outcome::TimedOut(summary) => (Status::Timeout, summary),
            crate::runner::reports::Outcome::Cancelled(summary) => (Status::Cancelled, summary),
        };
        result.status = status;
        result.summary = summary;
        return result;
    }

    // The report kinds (`crate_map`, `dependency_upgrade`, `sbom`, `sbom_vulns`) have no command
    // plan and read the materialised trees directly. They run BEFORE the profile-marker gate for the same reason
    // the security kinds do: they detect their ecosystem from the tree, not from
    // `input.profile`, so a Python repository sent as `rust` is still answered.
    let upgrade_apply = spec.kind == JobKind::DependencyUpgrade
        && spec
            .input
            .upgrade
            .as_ref()
            .is_some_and(|upgrade| upgrade.apply);
    if matches!(
        spec.kind,
        JobKind::CrateMap | JobKind::DependencyUpgrade | JobKind::Sbom | JobKind::SbomVulns
    ) && !upgrade_apply
    {
        let mut summaries: Vec<String> = Vec::new();
        let mut any_failed = false;
        let mut any_unsupported = false;
        for unit in &units {
            if unit.source.is_none() {
                continue;
            }
            let plan_dir = unit_plan_dir(unit);
            let target_dir = target_dir_for(&plan_dir);
            match crate::runner::reports::run_unit(
                tools,
                spec.kind,
                spec.input
                    .upgrade
                    .as_ref()
                    .and_then(|upgrade| upgrade.ecosystem),
                &plan_dir,
                unit.name,
                &target_dir,
                deadline,
                cancel,
            )
            .await
            {
                crate::runner::reports::Outcome::Reports {
                    checks,
                    crate_maps,
                    sboms,
                    summary,
                    status,
                } => {
                    result.checks.extend(checks);
                    result.crate_maps.extend(crate_maps);
                    result.sboms.extend(sboms);
                    if status == Status::Failed {
                        any_failed = true;
                    } else if status == Status::Unsupported {
                        any_unsupported = true;
                    }
                    summaries.push(summary);
                }
                crate::runner::reports::Outcome::Unsupported(summary) => {
                    any_unsupported = true;
                    summaries.push(summary);
                }
                crate::runner::reports::Outcome::TimedOut(summary) => {
                    result.status = Status::Timeout;
                    result.summary = merge_summary(&summaries, summary);
                    return result;
                }
                crate::runner::reports::Outcome::Cancelled(summary) => {
                    result.status = Status::Cancelled;
                    result.summary = merge_summary(&summaries, summary);
                    return result;
                }
            }
        }
        if summaries.is_empty() {
            // A report kind with no tree at all has nothing to report on: never an empty pass.
            result.status = Status::Unsupported;
            result.summary = format!(
                "kind {} needs a source tree and this job carried none",
                spec.kind.as_str()
            );
            return result;
        }
        result.status = if any_failed {
            Status::Failed
        } else if any_unsupported {
            Status::Unsupported
        } else {
            Status::Succeeded
        };
        result.summary = summaries.join("; ");
        return result;
    }

    // The mutating kinds (`format`, `lock`) run BEFORE the profile-marker gate and detect their
    // ecosystem from the tree, like the report kinds: the result carries the changed files as
    // gzip+base64 for the caller to apply to its workspace, or uploads them as an artifact when
    // they exceed the inline result-line budget.
    if matches!(spec.kind, JobKind::Format | JobKind::Lock) || upgrade_apply {
        let mut summaries: Vec<String> = Vec::new();
        let mut collected_files: Vec<crate::runner::result::ChangedFile> = Vec::new();
        let mut ignored = std::collections::BTreeMap::new();
        let mut any_failed = false;
        let mut any_unsupported = false;
        for unit in &units {
            if unit.source.is_none() {
                continue;
            }
            let plan_dir = unit_plan_dir(unit);
            let target_dir = target_dir_for(&plan_dir);
            let ignored_before = crate::runner::mutate::ignored_snapshot(&plan_dir);
            let outcome = if upgrade_apply {
                let upgrade = spec.input.upgrade.as_ref();
                let packages: &[String] =
                    upgrade.map_or(&[], |upgrade| upgrade.packages.as_slice());
                let mode =
                    upgrade.map_or(crate::domain::UpgradeMode::InRange, |upgrade| upgrade.mode);
                crate::runner::mutate::run_upgrade(
                    tools,
                    &plan_dir,
                    unit.name,
                    packages,
                    mode,
                    upgrade.and_then(|upgrade| upgrade.ecosystem),
                    unit.root,
                    &spec.input.options,
                    &target_dir,
                    deadline,
                    cancel,
                )
                .await
            } else {
                crate::runner::mutate::run_unit(
                    tools,
                    spec.kind,
                    &plan_dir,
                    unit.name,
                    unit.root,
                    &spec.input.options,
                    &target_dir,
                    deadline,
                    cancel,
                )
                .await
            };
            crate::runner::mutate::count_ignored(
                &ignored_before,
                &crate::runner::mutate::ignored_snapshot(&plan_dir),
                unit.root,
                &mut ignored,
            );
            match outcome {
                crate::runner::mutate::Outcome::Changed {
                    checks,
                    files,
                    summary,
                    status,
                } => {
                    result.checks.extend(checks);
                    collected_files.extend(files);
                    if status == Status::Failed {
                        any_failed = true;
                    }
                    summaries.push(summary);
                }
                crate::runner::mutate::Outcome::Unsupported(summary) => {
                    any_unsupported = true;
                    summaries.push(summary);
                }
                crate::runner::mutate::Outcome::TimedOut(summary) => {
                    result.status = Status::Timeout;
                    result.summary = merge_summary(&summaries, summary);
                    return result;
                }
                crate::runner::mutate::Outcome::Cancelled(summary) => {
                    result.status = Status::Cancelled;
                    result.summary = merge_summary(&summaries, summary);
                    return result;
                }
            }
        }
        if summaries.is_empty() {
            result.status = Status::Unsupported;
            result.summary = format!(
                "kind {} needs a source tree and this job carried none",
                spec.kind.as_str()
            );
            return result;
        }
        result.status = if any_failed {
            Status::Failed
        } else if any_unsupported {
            Status::Unsupported
        } else {
            Status::Succeeded
        };
        result.summary = summaries.join("; ");
        // A failed upgrade returns no files, so one failed source also drops the files of the
        // sources that succeeded.
        if upgrade_apply && any_failed {
            collected_files.clear();
        }
        crate::runner::mutate::note_ignored(&mut result, ignored);
        match crate::runner::mutate::finalize_files(
            collected_files,
            spec.input.options.result_files,
            spec.files_upload.as_ref(),
        )
        .await
        {
            Ok(finalized) => {
                result.files = finalized.files;
                result.files_artifact = finalized.artifact;
            }
            Err(reason) => {
                result.checks.push(Check {
                    source: None,
                    name: "files".to_owned(),
                    status: CheckStatus::Failed,
                    exit_code: None,
                    signal: None,
                    duration_ms: 0,
                    output_tail: None,
                    findings: None,
                    reason: Some(reason.clone()),
                });
                result.status = Status::Failed;
                result.summary = merge_summary(
                    &summaries,
                    format!("changed files could not be transported: {reason}"),
                );
            }
        }
        return result;
    }

    // The security kinds run BEFORE the profile-marker gate and ignore their profile: `scan`
    // works on any tree (secrets are ecosystem-agnostic), and `analyze` detects its language from
    // the tree because a caller that sends no profile defaults to `rust` even for a Python
    // repository. A tree with no analyzer is answered `unsupported` by the module itself.
    if matches!(spec.kind, JobKind::Scan | JobKind::Analyze) {
        let mut summaries: Vec<String> = Vec::new();
        for unit in &units {
            if unit.source.is_none() {
                continue;
            }
            let plan_dir = unit_plan_dir(unit);
            let target_dir = target_dir_for(&plan_dir);
            let verdict = if spec.kind == JobKind::Analyze {
                crate::runner::security::run_analyze(
                    tools,
                    &plan_dir,
                    unit.name,
                    &target_dir,
                    spec.input.analyze.as_ref(),
                    base_dir.as_deref(),
                    deadline,
                    cancel,
                )
                .await
            } else {
                crate::runner::security::run_unit(
                    tools,
                    spec.kind,
                    &plan_dir,
                    unit.name,
                    &target_dir,
                    deadline,
                    cancel,
                )
                .await
            };
            match verdict {
                crate::runner::security::Verdict::Checks(checks) => {
                    result.checks.extend(checks);
                }
                crate::runner::security::Verdict::Analysis {
                    source,
                    ecosystem,
                    mut checks,
                    mut families,
                    artifacts,
                } => {
                    handle_analysis_artifacts(
                        spec.artifact_upload.as_ref(),
                        artifacts,
                        &mut families,
                        &mut checks,
                    )
                    .await;
                    result.checks.extend(checks);
                    result.analysis.push(crate::runner::result::AnalysisReport {
                        source,
                        ecosystem,
                        families,
                    });
                    result.record_provenance();
                }
                crate::runner::security::Verdict::Unsupported(summary) => {
                    if result.checks.is_empty() {
                        result.status = Status::Unsupported;
                        result.summary = summary;
                        return result;
                    }
                    summaries.push(summary.clone());
                    result.checks.push(Check {
                        source: unit.name.map(str::to_owned),
                        name: "unsupported".to_owned(),
                        status: CheckStatus::Unavailable,
                        exit_code: None,
                        signal: None,
                        duration_ms: 0,
                        output_tail: None,
                        findings: None,
                        reason: Some(summary),
                    });
                }
                crate::runner::security::Verdict::TimedOut(summary) => {
                    result.status = Status::Timeout;
                    result.summary = merge_summary(&summaries, summary);
                    return result;
                }
                crate::runner::security::Verdict::Cancelled(summary) => {
                    result.status = Status::Cancelled;
                    result.summary = merge_summary(&summaries, summary);
                    return result;
                }
            }
        }
        if spec.kind == JobKind::Analyze {
            return finish_analysis(result);
        }
        return finish_security(result);
    }

    // Each source's profile is the caller's claim about that tree. A tree without the profile's
    // marker is a mismatch, not a failing check: running cargo in a Python tree (or uv in a Rust
    // one) fails for a reason that says nothing about the repository. The API checked the same
    // shape, and this process checks it again because the spec arrives through a Pod env var.
    if spec.kind != JobKind::Command {
        for unit in &units {
            let markers = unit.profile.marker_files();
            let plan_dir = unit_plan_dir(unit);
            if unit.profile.has_marker(&plan_dir) {
                continue;
            }
            let marker = markers.join(" or ");
            result.status = Status::Unsupported;
            result.summary = match unit.name {
                Some(name) => format!(
                    "profile {} expects {marker} at the root of source {name:?}; it is not there",
                    unit.profile.as_str()
                ),
                None => format!(
                    "profile {} expects {marker} at the root of the source; it is not there",
                    unit.profile.as_str()
                ),
            };
            return result;
        }
    }

    if let Some((status, problem)) = refused_selection(tools, spec, &units, deadline, cancel).await
    {
        let stopped = matches!(status, Status::Timeout | Status::Cancelled);
        let error = (!stopped).then(|| problem.clone());
        return command_failed(result, status, problem, error);
    }

    // `list_tests` discovers test names without running the suite and without a database or
    // Redis; profiles with no bounded lister answer an explicit `unsupported`.
    if spec.kind == JobKind::Test && spec.input.options.list_tests {
        return run_test_discovery(tools, spec, &units, deadline, cancel, result).await;
    }

    // A plan that runs a test suite gets a throwaway database, exactly as CI and rbuild give one:
    // the estate's harnesses fail CLOSED without `TEST_DATABASE_URL`, so a repository whose tests
    // touch a database would otherwise report a failing run for a reason that is not its code.
    //
    // It starts LAZILY, immediately before the first step that needs it. Measured 2026-11-15: a
    // cluster opened before `fmt`/`clippy` was gone by the time `cargo test` ran, the failed check
    // that followed read as "your code is bad", and the gate blocked a push of good code. See
    // [`Database`] for the lazy start and the classification that make that unreadable as a
    // repository's fault.
    let exported = postgres::exported_url();
    if let Some(url) = exported.as_deref() {
        // The environment already names a database: use it, never start a second one. This is what
        // makes the runner composable — a repository's own tests that call the runner inherit this
        // URL instead of colliding with the job's cluster on port 5432 and its data directory.
        println!("== postgres: using the database this process was given ({url})");
    }
    let mut database = Database::new(work_dir, exported);
    if crate::runner::needs_database(spec.kind) && !database.available() {
        // No cluster possible on this host (a developer's Mac, or the control-plane image): run
        // the plan as it ran before this module existed, and say so rather than fail.
        println!("== postgres: not installed on this host; running without TEST_DATABASE_URL");
    }

    // The same contract for Redis: the estate's harnesses read `TEST_REDIS_URL` / `REDIS_URL` and
    // many fail closed without one. An exported URL wins; otherwise the server starts lazily.
    let exported_redis = redis::exported_url();
    if let Some(url) = exported_redis.as_deref() {
        println!("== redis: using the server this process was given ({url})");
    }
    let exported_private_redis = redis::exported_private_url();
    if let Some(url) = exported_private_redis.as_deref() {
        println!("== redis: using the private server this process was given ({url})");
    }
    let mut redis = Redis::new(work_dir, exported_redis, exported_private_redis);
    if crate::runner::needs_redis(spec.kind) && !redis.available() {
        println!("== redis: not installed on this host; running without TEST_REDIS_URL/REDIS_URL");
    }

    if spec.kind == JobKind::Command {
        // A `command` argv is arbitrary: restore and save the dependency cache and report the
        // compilation-cache statistics only for a single Rust tree (or an argv starting with
        // `cargo`). Every other command runs untouched, with no cache field. A no-cache job skips
        // the dependency cache and sccache entirely.
        let rust_cache = !spec.no_cache && command_uses_dependency_cache(spec, &units);
        let mut dependency_cache: Option<DependencyCache> = None;
        if rust_cache
            && let Some(offer) = &spec.dependency_cache
            && let Some(unit) = units.first()
            && let Some(cargo_home) = std::env::var_os("CARGO_HOME")
        {
            let plan_dir = unit_plan_dir(unit);
            let layout = Layout {
                target_dir: target_dir_for(&plan_dir),
                cargo_home: PathBuf::from(cargo_home),
            };
            let opened = DependencyCache::open(offer, &plan_dir, layout, deadline, cancel).await;
            let Ok(cache) = opened else {
                result.status = Status::Cancelled;
                "the job was cancelled while restoring its dependencies"
                    .clone_into(&mut result.summary);
                return result;
            };
            dependency_cache = cache;
        }
        let mut result = run_command_kind(
            spec,
            &units,
            &mut database,
            &mut redis,
            deadline,
            cancel,
            result,
        )
        .await;
        if rust_cache && !matches!(result.status, Status::Timeout | Status::Cancelled) {
            report_and_save_cache(
                &mut result,
                spec.no_cache,
                dependency_cache,
                deadline,
                cancel,
            )
            .await;
        }
        return result;
    }

    let mut database_url: Option<String> = None;
    // The same database in the spelling the estate's Python suites read (SQLAlchemy + psycopg).
    let mut database_alias: Option<String> = None;
    let mut redis_url: Option<String> = None;
    // The port the started Redis actually listens on, for the Python suite's REDIS_HOST/REDIS_PORT.
    let mut redis_port: Option<String> = None;
    let mut private_redis_url: Option<String> = None;
    let mut coverage_reports: Vec<(Option<String>, crate::runner::coverage::CoverageReport)> =
        Vec::new();
    // Set when the compilation cache failed once, or from the start for a no-cache job: later
    // steps run without `RUSTC_WRAPPER` so a broken or absent cache can never turn the rest of
    // the plan into failures about the code.
    let mut cache_disabled = spec.no_cache;
    // The restored dependencies of a single-source Rust build; saved again after the checks.
    let mut dependency_cache: Option<DependencyCache> = None;
    // One plan per source, in the order the job declared them. The throwaway Postgres and Redis
    // are the job's, not a source's: they start lazily at the first step anywhere that needs one
    // and every later step of every later source reuses them.
    for unit in &units {
        // A per-source target dir beside its tree: deterministic, and never the shell's own
        // CARGO_TARGET_DIR (which in CI points at the outer build). Two Rust sources must not
        // share one, or their builds would race in one directory.
        let plan_dir = unit_plan_dir(unit);
        let target_dir = target_dir_for(&plan_dir);
        if !spec.no_cache
            && let Some(offer) = &spec.dependency_cache
            && units.len() == 1
            && unit.profile == Profile::Rust
            && let Some(cargo_home) = std::env::var_os("CARGO_HOME")
        {
            let layout = Layout {
                target_dir: target_dir.clone(),
                cargo_home: PathBuf::from(cargo_home),
            };
            let opened = DependencyCache::open(offer, &plan_dir, layout, deadline, cancel).await;
            let Ok(cache) = opened else {
                result.status = Status::Cancelled;
                "the job was cancelled while restoring its dependencies"
                    .clone_into(&mut result.summary);
                return result;
            };
            dependency_cache = cache;
        }
        let js_manager = crate::runner::detect_js_manager(&plan_dir);
        let c_build =
            crate::runner::detect_c_build(&plan_dir).unwrap_or(crate::runner::CBuild::Cmake);
        let java_build =
            crate::runner::detect_java_build(&plan_dir).unwrap_or(crate::runner::JavaBuild::Maven);
        // Checked for every unit before a Pod ran anything; a `None` here cannot happen, and is
        // skipped rather than unwrapped because a panic costs the job its result line.
        // A Gradle coverage request on a tree whose build script does not apply the jacoco
        // plugin cannot write a report. Run the normal test plan and let coverage.rs report an
        // explicit `computed: false` reason instead of failing on an unknown Gradle task.
        let mut plan_options = spec.input.options.clone();
        let java_gradle_without_jacoco = spec.kind == JobKind::Test
            && plan_options.coverage
            && unit.profile == Profile::Java
            && java_build == crate::runner::JavaBuild::Gradle
            && !crate::runner::gradle_has_jacoco(&plan_dir);
        if java_gradle_without_jacoco {
            plan_options.coverage = false;
        }
        let Some(planned) = plan_with_tree(
            unit.profile,
            spec.kind,
            &plan_options,
            js_manager,
            c_build,
            java_build,
            &plan_dir,
        ) else {
            continue;
        };
        // Gradle's jacoco plugin writes only HTML unless XML is enabled. The runner owns one
        // fixed init script at a fixed relative path; the plan passes it with `--init-script`
        // and the guard below removes it when this source's plan ends (or returns early).
        let _gradle_jacoco_init = if plan_options.coverage
            && unit.profile == Profile::Java
            && java_build == crate::runner::JavaBuild::Gradle
        {
            let path = plan_dir.join(crate::runner::GRADLE_JACOCO_INIT_SCRIPT);
            if let Err(error) = std::fs::write(&path, crate::runner::GRADLE_JACOCO_INIT_CONTENT) {
                result.status = Status::Failed;
                "could not write the Gradle JaCoCo init script".clone_into(&mut result.summary);
                result.error = Some(format!("{}: {error}", path.display()));
                return result;
            }
            Some(ScopedFile(path))
        } else {
            None
        };
        let python = unit.profile == Profile::Python;
        let go = unit.profile == Profile::Go;
        let js = unit.profile == Profile::Js;
        let c = unit.profile == Profile::C;
        let java = unit.profile == Profile::Java;
        let csharp = unit.profile == Profile::CSharp;
        for step in planned {
            // Every message about this step names its source when the job has several: one Pod
            // can run four plans, and "pytest timed out" does not say which tree hung.
            let label = step_label(unit, step.name);
            // A step is attempted twice **only** when the database died under it. The first attempt's
            // death is printed with its log tail, so the retry hides nothing; a second death is the
            // job's error. The measured failure (a cluster that vanished while the test step was still
            // compiling) is exactly the case this recovers from: the re-run finds the build done and
            // a fresh cluster listening.
            let unit_tag = unit.name.unwrap_or("src");
            let junit_report_path = if step.name == "pytest" {
                Some(work_dir.join(format!("pytest-{unit_tag}.xml")))
            } else if step.program == "cargo-nextest" || step.name == "cargo llvm-cov" {
                Some(work_dir.join(format!("nextest-{unit_tag}.xml")))
            } else if step.name == "bun test" {
                Some(work_dir.join(format!("bun-{unit_tag}.xml")))
            } else if step.name == "ctest" {
                Some(work_dir.join(format!("ctest-{unit_tag}.xml")))
            } else {
                None
            };
            let csharp_coverage = coverage_requested && unit.profile == Profile::CSharp;
            let dotnet_trx_path = if step.name == "dotnet test" {
                if csharp_coverage {
                    // The coverage plan already passes --results-directory .coding-coverage; the
                    // TRX lands in that directory beside the coverlet report.
                    Some(
                        plan_dir
                            .join(crate::runner::coverage::COBERTURA_RESULTS_DIR)
                            .join(format!("dotnet-{unit_tag}.trx")),
                    )
                } else {
                    Some(work_dir.join(format!("dotnet-{unit_tag}.trx")))
                }
            } else {
                None
            };
            // `google-java-format` is optional in the runner image. A missing formatter is an
            // honest `unavailable`, never a failed check about the repository's code.
            if step.program == "google-java-format"
                && !crate::runner::security::tool_available(tools.program(step.program))
            {
                result.checks.push(Check {
                    source: unit.name.map(str::to_owned),
                    name: step.name.to_owned(),
                    status: CheckStatus::Unavailable,
                    exit_code: None,
                    signal: None,
                    duration_ms: 0,
                    output_tail: None,
                    findings: None,
                    reason: Some(
                        "google-java-format is not installed in this runner image; the java \
                         format check did not run"
                            .to_owned(),
                    ),
                });
                continue;
            }
            let mut attempt: u32 = 0;
            let mut duration_ms = 0u64;
            // Whether this step already re-ran once without the compilation cache.
            let mut cache_retry_used = false;
            'attempt: loop {
                attempt += 1;
                if step.needs_database && database.available() {
                    let ensured = tokio::select! {
                        result = database.ensure() => result,
                        () = tokio::time::sleep_until(deadline) => {
                            result.status = Status::Timeout;
                            result.summary =
                                format!("the throwaway Postgres did not start for {label}");
                            return result;
                        }
                        _ = cancel.signal.recv() => {
                            result.status = Status::Cancelled;
                            result.summary = format!(
                                "the job was cancelled while the throwaway Postgres was starting \
                                 for {label}"
                            );
                            return result;
                        }
                    };
                    match ensured {
                        Ok(url) => {
                            // Printed on purpose: the URL carries no secret (trust auth, a throwaway
                            // cluster), and when a test reports "Connection refused" the first
                            // question is always *which* database it was told to use.
                            println!(
                                "== postgres: `{}` gets TEST_DATABASE_URL={url} accepting={}",
                                label,
                                crate::runner::postgres::accepting_connections().await
                            );
                            database_alias = Some(sqlalchemy_dsn(&url));
                            database_url = Some(url);
                        }
                        Err(error) => {
                            result.status = Status::Failed;
                            result.summary =
                                format!("the throwaway Postgres is not usable for {label}");
                            result.error = Some(error);
                            return result;
                        }
                    }
                }
                if step.needs_redis && redis.available() {
                    let ensured = tokio::select! {
                        result = redis.ensure() => result,
                        () = tokio::time::sleep_until(deadline) => {
                            result.status = Status::Timeout;
                            result.summary =
                                format!("the throwaway Redis did not start for {label}");
                            return result;
                        }
                        _ = cancel.signal.recv() => {
                            result.status = Status::Cancelled;
                            result.summary = format!(
                                "the job was cancelled while the throwaway Redis was starting \
                                 for {label}"
                            );
                            return result;
                        }
                    };
                    match ensured {
                        Ok(url) => {
                            // Probe the port the URL actually names: the CI exports a dind Redis on a
                            // random host port, and dialling 6379 would report a healthy server as
                            // unreachable.
                            let port = crate::runner::redis::port_of(&url)
                                .unwrap_or(crate::runner::redis::PORT);
                            println!(
                                "== redis: `{}` gets TEST_REDIS_URL={url} accepting={}",
                                label,
                                crate::runner::redis::accepting_connections(port).await
                            );
                            redis_port = Some(port.to_string());
                            redis_url = Some(url);
                        }
                        Err(error) => {
                            result.status = Status::Failed;
                            result.summary =
                                format!("the throwaway Redis is not usable for {label}");
                            result.error = Some(error);
                            return result;
                        }
                    }
                    let can_private = redis.can_start_private();
                    let ensured = tokio::select! {
                        result = redis.ensure_private() => result,
                        () = tokio::time::sleep_until(deadline) => {
                            result.status = Status::Timeout;
                            result.summary =
                                format!("the private Redis did not start for {label}");
                            return result;
                        }
                        _ = cancel.signal.recv() => {
                            result.status = Status::Cancelled;
                            result.summary = format!(
                                "the job was cancelled while the private Redis was starting \
                                 for {label}"
                            );
                            return result;
                        }
                    };
                    match ensured {
                        Ok(url) => {
                            println!("== redis: `{label}` gets TEST_REDIS_PRIVATE_URL={url}");
                            private_redis_url = Some(url);
                        }
                        // The private server exists for one test shape (a FLUSHALL that must not touch
                        // its siblings). A host without `redis-server` — the control-plane image, a
                        // developer's Mac, the CI runner — runs the step without it; a test that needs
                        // it reports its own failure. Only a host that CAN provide one and fails is a
                        // setup error.
                        Err(error) if can_private => {
                            result.status = Status::Failed;
                            result.summary =
                                format!("the private throwaway Redis is not usable for {label}");
                            result.error = Some(error);
                            return result;
                        }
                        Err(error) => println!(
                            "== redis: no private server on this host ({error}); running without \
                         TEST_REDIS_PRIVATE_URL"
                        ),
                    }
                }
                // Only a step that needs a service is told about it: a build script must not probe an
                // address whose server has not started.
                let env: Vec<(&str, &str)> = {
                    let mut env = Vec::new();
                    if python {
                        // The runner image's Python is read-only and preinstalled; every writable
                        // path a job needs is under the /tmp scratch the sandbox mounts, and
                        // downloads are off so uv cannot fetch a CPython into that scratch per job.
                        env.push(("HOME", "/tmp"));
                        env.push(("UV_CACHE_DIR", "/tmp/uv-cache"));
                        env.push(("UV_PYTHON_INSTALL_DIR", crate::runner::PYTHON_INSTALL_DIR));
                        env.push(("UV_PYTHON_DOWNLOADS", "never"));
                    }
                    if go {
                        // The Go toolchain is read-only in the image; module/build caches must be
                        // writable under /tmp and a target go.mod may not download a newer toolchain.
                        env.push(("HOME", "/tmp"));
                        env.push(("GOCACHE", "/tmp/go-cache"));
                        env.push(("GOPATH", "/tmp/go"));
                        env.push(("GOMODCACHE", "/tmp/go/pkg/mod"));
                        env.push(("GOTOOLCHAIN", "local"));
                    }
                    if js {
                        // Package managers write caches under HOME/XDG; keep every one in /tmp.
                        env.push(("HOME", "/tmp"));
                        env.push(("XDG_CACHE_HOME", "/tmp/.cache"));
                        env.push(("XDG_CONFIG_HOME", "/tmp/.config"));
                        env.push(("XDG_DATA_HOME", "/tmp/.local/share"));
                        env.push(("npm_config_cache", "/tmp/npm-cache"));
                        env.push(("BUN_INSTALL_CACHE_DIR", "/tmp/bun-cache"));
                    }
                    if c {
                        env.push(("HOME", "/tmp"));
                        if spec.input.options.coverage {
                            env.push(("CFLAGS", "--coverage"));
                            env.push(("CXXFLAGS", "--coverage"));
                            env.push(("LDFLAGS", "--coverage"));
                        }
                    }
                    if java {
                        // Maven and Gradle write their caches under HOME / GRADLE_USER_HOME, both
                        // under the Pod's writable /tmp scratch.
                        env.push(("HOME", "/tmp"));
                        env.push(("GRADLE_USER_HOME", "/tmp/gradle"));
                        env.push(("MAVEN_OPTS", "-Duser.home=/tmp"));
                    }
                    if csharp {
                        env.push(("HOME", "/tmp"));
                        env.push(("DOTNET_CLI_HOME", "/tmp"));
                        env.push(("NUGET_PACKAGES", "/tmp/nuget"));
                        env.push(("DOTNET_CLI_TELEMETRY_OPTOUT", "1"));
                        env.push(("DOTNET_SKIP_FIRST_TIME_EXPERIENCE", "1"));
                    }
                    if let (true, Some(url)) = (step.needs_database, database_url.as_deref()) {
                        env.push(("TEST_DATABASE_URL", url));
                        if python {
                            // The same server in the estate's Python spelling: SQLAlchemy names the
                            // driver, and the driver is psycopg v3 (`postgresql+psycopg://`).
                            if let Some(alias) = database_alias.as_deref() {
                                env.push(("DATABASE_URL", alias));
                            }
                        }
                    }
                    if let (true, Some(url)) = (step.needs_redis, redis_url.as_deref()) {
                        env.push(("TEST_REDIS_URL", url));
                        env.push(("REDIS_URL", url));
                        if python {
                            // The estate's Python services read the host/port pair, not a URL.
                            env.push(("REDIS_HOST", "127.0.0.1"));
                            env.push(("REDIS_PORT", redis_port.as_deref().unwrap_or("6379")));
                        }
                    }
                    if let (true, Some(url)) = (step.needs_redis, private_redis_url.as_deref()) {
                        env.push(("TEST_REDIS_PRIVATE_URL", url));
                    }
                    env
                };
                // The worker reads the job's current phase from this line.
                println!("{}{label}", crate::log_text::STEP_MARKER);
                let started = TokioInstant::now();
                let mut argv: Vec<String> = crate::runner::step_argv_with_race(
                    step,
                    spec.input.options.test_filter.as_deref(),
                    spec.input.options.race,
                );
                crate::runner::apply_test_run_options(step, &spec.input.options, &mut argv);
                crate::runner::apply_build_selection(step, &spec.input.options, &mut argv);
                crate::runner::apply_build_args(step, &spec.input.options.build_args, &mut argv);
                if step.program == "cargo-nextest" {
                    // nextest spawns cargo for its build phase; pass the bounded job count as a
                    // flag too, so it cannot fall back to the guest's reported 8 CPUs.
                    argv.push("--build-jobs".to_owned());
                    argv.push(cargo_jobs());
                }
                let mut nextest_config: Option<PathBuf> = None;
                if step.program == "clang-format" {
                    for file in crate::runner::c_source_files(&plan_dir) {
                        argv.push(file);
                    }
                }
                if step.program == "google-java-format" {
                    for file in crate::runner::java_source_files(&plan_dir) {
                        argv.push(file);
                    }
                }
                if let Some(trx_path) = &dotnet_trx_path {
                    let _ = std::fs::remove_file(trx_path);
                    let file_name = trx_path.file_name().map_or_else(
                        || format!("dotnet-{unit_tag}.trx"),
                        |name| name.to_string_lossy().into_owned(),
                    );
                    argv.push("--logger".to_owned());
                    argv.push(format!("trx;LogFileName={file_name}"));
                    if !csharp_coverage {
                        argv.push("--results-directory".to_owned());
                        argv.push(work_dir.display().to_string());
                    }
                }
                if let Some(report_path) = &junit_report_path {
                    let _ = std::fs::remove_file(report_path);
                    if step.name == "pytest" {
                        argv.push(format!("--junitxml={}", report_path.display()));
                    } else if step.program == "cargo-nextest" || step.name == "cargo llvm-cov" {
                        let config_path = work_dir.join(format!("nextest-{unit_tag}.toml"));
                        let repo_config = nextest_repo_config(&plan_dir, work_dir);
                        let body = nextest_config_body(
                            repo_config.as_deref(),
                            report_path,
                            Some(MAX_NEXTEST_TEST_THREADS),
                        );
                        if let Err(error) = std::fs::write(&config_path, body) {
                            println!(
                                "== tests: could not write nextest junit config {}: {error}",
                                config_path.display()
                            );
                        } else {
                            argv.push("--config-file".to_owned());
                            argv.push(config_path.display().to_string());
                            nextest_config = Some(config_path);
                        }
                    } else if step.name == "bun test" {
                        argv.push(format!("--reporter-outfile={}", report_path.display()));
                    } else if step.name == "ctest" {
                        argv.push("--output-junit".to_owned());
                        argv.push(report_path.display().to_string());
                    }
                }
                let argv_refs: Vec<&str> = argv.iter().map(String::as_str).collect();
                let mode = if step.capture_stdout || step.fail_on_stdout {
                    Mode::StreamCapture
                } else {
                    Mode::Stream
                };
                let oom_before = postgres::cgroup_oom_kills();
                let outcome = run_child(
                    mode,
                    tools.program(step.program),
                    &argv_refs,
                    &ChildCtx {
                        dir: &plan_dir,
                        target_dir: &target_dir,
                        env: env.as_slice(),
                        no_cache: cache_disabled,
                    },
                    deadline,
                    cancel,
                )
                .await;
                let oom_after = postgres::cgroup_oom_kills();
                if let Some(config_path) = nextest_config {
                    let _ = std::fs::remove_file(config_path);
                }
                duration_ms += elapsed_millis(started);
                let outcome = match outcome {
                    Ok(outcome) => outcome,
                    Err(err) => {
                        result.status = Status::Failed;
                        result.error = Some(format!("{label} could not start: {err}"));
                        result.summary = format!("{label} could not start");
                        return result;
                    }
                };
                match outcome.stop {
                    Stop::Exited { code, signal } => {
                        let stdout_empty = outcome.stdout.trim().is_empty();
                        let failed = code != Some(0) || (step.fail_on_stdout && !stdout_empty);
                        // A kernel OOM kill inside the job's cgroup is infrastructure, never a
                        // verdict about the code. Check it before the cache classification:
                        // sccache reports a SIGKILLed rustc as "Compile terminated by signal 9",
                        // and retrying without the wrapper would only be OOM-killed again.
                        if failed && oom_killed_during(oom_before, oom_after) {
                            let memory = postgres::cgroup_memory();
                            let detail = crate::runner::security::first_line(
                                outcome
                                    .first_error
                                    .as_deref()
                                    .unwrap_or(outcome.tail.as_str()),
                            );
                            let message = format!(
                                "the kernel OOM-killed a process during {label} ({memory}): \
                                 {detail}"
                            );
                            println!("== memory: {message}");
                            result.status = Status::Failed;
                            result.summary = format!("the job ran out of memory during {label}");
                            result.error = Some(message);
                            result.error_code = Some(OUT_OF_MEMORY);
                            return result;
                        }
                        // A child killed by a signal, or `cargo clippy` exiting 255, is a dead
                        // compiler rather than a verdict on the code: rust-clippy maps a
                        // signal-killed inner `cargo check` to `-1 as u8` = 255. Report it as an
                        // error so the client maps it to infrastructure (exit 3), and check it
                        // before the cache classification just like the OOM branch above.
                        if failed && is_signal_or_clippy_255_failure(step, outcome.stop) {
                            let detail = crate::runner::security::first_line(
                                outcome
                                    .first_error
                                    .as_deref()
                                    .unwrap_or(outcome.tail.as_str()),
                            );
                            let message = format!(
                                "the compiler was killed by a signal during {label}: \
                                 rust-clippy maps a signal-killed inner `cargo check` to -1 as \
                                 u8 (exit 255); inner cargo check killed by signal or likely \
                                 OOM. Reported as infrastructure (exit 3): {detail}"
                            );
                            println!("== memory: {message}");
                            result.status = Status::Failed;
                            result.summary =
                                format!("the compiler was killed by a signal during {label}");
                            result.error = Some(message);
                            return result;
                        }
                        // Restored dependency files that turn out to be damaged are not a verdict
                        // about the code: drop them and run the step again without them.
                        if failed
                            && let Some(cache) = dependency_cache.as_mut()
                            && cache.is_restored()
                            && (looks_damaged(&outcome.tail)
                                || outcome.first_error.as_deref().is_some_and(looks_damaged))
                        {
                            cache.discard();
                            // Do not spend a service-restart attempt on the cache retry.
                            attempt = attempt.saturating_sub(1);
                            println!(
                                "== dependency cache: {label} failed on dependency files; \
                                 re-running without the restored ones"
                            );
                            continue 'attempt;
                        }
                        // A compilation-cache failure is never a verdict about the code. An
                        // sccache wrapper failure is bypassed by re-running the step once without
                        // the wrapper; if the step then fails again, the failure is the step's
                        // own verdict, never a "cache failed" result. A cargo registry/disk
                        // failure (scratch or download) cannot be bypassed and stays an
                        // infrastructure result.
                        let cache_failure = is_cache_failure(&outcome.tail)
                            || outcome.first_error.as_deref().is_some_and(is_cache_failure);
                        let wrapper_failure = is_sccache_failure(&outcome.tail)
                            || outcome
                                .first_error
                                .as_deref()
                                .is_some_and(is_sccache_failure);
                        if failed && cache_failure && wrapper_failure {
                            if !cache_disabled && sccache_available() && !cache_retry_used {
                                cache_disabled = true;
                                cache_retry_used = true;
                                // Do not spend a service-restart attempt on the cache retry.
                                attempt = attempt.saturating_sub(1);
                                println!(
                                    "== cache: the compilation cache failed during {label}; \
                                     re-running without it"
                                );
                                continue 'attempt;
                            }
                        } else if failed && cache_failure {
                            result.status = Status::Failed;
                            result.summary = format!("the compilation cache failed during {label}");
                            result.error = Some(format!(
                                "the compilation cache failed during {label}: {}",
                                crate::runner::security::first_line(&outcome.tail)
                            ));
                            return result;
                        }
                        // A step that needed a database and failed while nothing was listening is an
                        // infrastructure failure, not a verdict about the repository. The probe
                        // decides, never the child's exit code: a test can fail for its own reasons
                        // while the server is healthy, and that failure must still be reported as one.
                        //
                        // `is_ours()` is part of the test, for two reasons. On a host with no Postgres
                        // binaries this runner deliberately runs the plan without a database, and a
                        // test that fails there is the repository's business. On a database the
                        // environment provided, the probe below (which dials 127.0.0.1:5432) would be
                        // asking about a different server than the one the step used — so only a
                        // cluster this process started can be judged dead.
                        if failed
                            && step.needs_database
                            && database.is_ours()
                            && !crate::runner::postgres::accepting_connections().await
                        {
                            let death = database.died(&label);
                            println!("== postgres: {death}");
                            if attempt >= SERVICE_ATTEMPTS {
                                result.status = Status::Failed;
                                result.summary =
                                    format!("the throwaway Postgres died during {label}");
                                result.error = Some(death);
                                return result;
                            }
                            match database.restart().await {
                                Ok(()) => {
                                    println!(
                                        "== postgres: restarted; re-running `{}` (attempt {} of \
                                     {SERVICE_ATTEMPTS})",
                                        label,
                                        attempt + 1
                                    );
                                    continue 'attempt;
                                }
                                Err(error) => {
                                    result.status = Status::Failed;
                                    result.summary =
                                        format!("the throwaway Postgres died during {label}");
                                    result.error = Some(format!("{death}\n{error}"));
                                    return result;
                                }
                            }
                        }
                        // The same classification for Redis: a step that failed while the server this
                        // process started is not listening is infrastructure, not a verdict about the
                        // repository. An exported URL is never judged or restarted — it is not ours.
                        let redis_dead = redis.is_ours()
                            && !crate::runner::redis::accepting_connections(
                                crate::runner::redis::PORT,
                            )
                            .await;
                        let private_redis_dead = redis.private_is_ours()
                            && !crate::runner::redis::accepting_connections(
                                crate::runner::redis::PRIVATE_PORT,
                            )
                            .await;
                        if failed && step.needs_redis && (redis_dead || private_redis_dead) {
                            let death = redis.died(&label);
                            println!("== redis: {death}");
                            if attempt >= SERVICE_ATTEMPTS {
                                result.status = Status::Failed;
                                result.summary = format!("the throwaway Redis died during {label}");
                                result.error = Some(death);
                                return result;
                            }
                            match redis.restart().await {
                                Ok(()) => {
                                    println!(
                                        "== redis: restarted; re-running `{}` (attempt {} of \
                                     {SERVICE_ATTEMPTS})",
                                        label,
                                        attempt + 1
                                    );
                                    continue 'attempt;
                                }
                                Err(error) => {
                                    result.status = Status::Failed;
                                    result.summary =
                                        format!("the throwaway Redis died during {label}");
                                    result.error = Some(format!("{death}\n{error}"));
                                    return result;
                                }
                            }
                        }
                        let mut test_reason: Option<String> = None;
                        let mut saw_test_report = false;
                        let mut executed_tests = 0usize;
                        if let Some(report_path) = &junit_report_path {
                            if report_path.is_file() {
                                match crate::runner::junit::parse_file(
                                    report_path,
                                    unit.name,
                                    step.name,
                                ) {
                                    Ok(report) => {
                                        saw_test_report = true;
                                        executed_tests = executed_tests.saturating_add(
                                            report.total.saturating_sub(report.skipped),
                                        );
                                        result.tests.push(report);
                                    }
                                    Err(error) => {
                                        test_reason = Some(format!(
                                            "JUnit report could not be parsed: {error}"
                                        ));
                                        println!("== tests: {error}");
                                    }
                                }
                            }
                            let _ = std::fs::remove_file(report_path);
                        } else if step.name == "go test" && !outcome.stdout.trim().is_empty() {
                            match crate::runner::junit::parse_go_test_json(
                                &outcome.stdout,
                                unit.name,
                                step.name,
                            ) {
                                Ok(report) => {
                                    saw_test_report = true;
                                    executed_tests = executed_tests.saturating_add(
                                        report.total.saturating_sub(report.skipped),
                                    );
                                    result.tests.push(report);
                                }
                                Err(error) => {
                                    test_reason =
                                        Some(format!("Go test JSON could not be parsed: {error}"));
                                    println!("== tests: {error}");
                                }
                            }
                        } else if matches!(
                            step.name,
                            "mvn test" | "mvn verify" | "gradle test" | "gradle integrationTest"
                        ) {
                            // Surefire, Failsafe and Gradle write one JUnit XML per test class.
                            // Without them (an early build failure, or a tool that never reached
                            // the test phase) fall back to the console summary line when the
                            // output carries one.
                            let report_dirs: Vec<std::path::PathBuf> = match (java_build, step.name)
                            {
                                (crate::runner::JavaBuild::Maven, "mvn verify") => vec![
                                    plan_dir.join("target").join("surefire-reports"),
                                    plan_dir.join("target").join("failsafe-reports"),
                                ],
                                (crate::runner::JavaBuild::Maven, _) => {
                                    vec![plan_dir.join("target").join("surefire-reports")]
                                }
                                (crate::runner::JavaBuild::Gradle, "gradle integrationTest") => {
                                    vec![
                                        plan_dir
                                            .join("build")
                                            .join("test-results")
                                            .join("integrationTest"),
                                    ]
                                }
                                (crate::runner::JavaBuild::Gradle, _) => {
                                    vec![plan_dir.join("build").join("test-results").join("test")]
                                }
                            };
                            let mut report_files = Vec::new();
                            for report_dir in &report_dirs {
                                report_files
                                    .extend(crate::runner::junit::find_junit_reports(report_dir));
                            }
                            if !report_files.is_empty() {
                                match crate::runner::junit::parse_file_list(
                                    &report_files,
                                    unit.name,
                                    step.name,
                                ) {
                                    Ok(report) => {
                                        saw_test_report = true;
                                        executed_tests = executed_tests.saturating_add(
                                            report.total.saturating_sub(report.skipped),
                                        );
                                        result.tests.push(report);
                                    }
                                    Err(error) => {
                                        test_reason = Some(format!(
                                            "JUnit report could not be parsed: {error}"
                                        ));
                                        println!("== tests: {error}");
                                    }
                                }
                            } else if let Some(report) = crate::runner::junit::parse_console_summary(
                                step.name,
                                &outcome.stdout,
                                unit.name,
                            ) {
                                saw_test_report = true;
                                executed_tests = executed_tests
                                    .saturating_add(report.total.saturating_sub(report.skipped));
                                result.tests.push(report);
                            }
                        } else if step.name == "dotnet test" {
                            if let Some(trx_path) = &dotnet_trx_path
                                && trx_path.is_file()
                            {
                                match crate::runner::junit::parse_trx_file(
                                    trx_path, unit.name, step.name,
                                ) {
                                    Ok(report) => {
                                        saw_test_report = true;
                                        executed_tests = executed_tests.saturating_add(
                                            report.total.saturating_sub(report.skipped),
                                        );
                                        result.tests.push(report);
                                    }
                                    Err(error) => {
                                        test_reason = Some(format!(
                                            "TRX report could not be parsed: {error}"
                                        ));
                                        println!("== tests: {error}");
                                    }
                                }
                                let _ = std::fs::remove_file(trx_path);
                            } else if let Some(report) = crate::runner::junit::parse_console_summary(
                                step.name,
                                &outcome.stdout,
                                unit.name,
                            ) {
                                saw_test_report = true;
                                executed_tests = executed_tests
                                    .saturating_add(report.total.saturating_sub(report.skipped));
                                result.tests.push(report);
                            }
                        }
                        let no_library = failed
                            && doctests_have_no_library(
                                step,
                                &outcome.tail,
                                outcome.first_error.as_deref(),
                            );
                        let status = if no_library {
                            test_reason = Some(
                                "no selected package has a library, so there are no doctests to \
                                 run"
                                .to_owned(),
                            );
                            CheckStatus::Unavailable
                        } else {
                            test_step_status(failed, saw_test_report, executed_tests)
                        };
                        if !failed && saw_test_report && executed_tests == 0 {
                            test_reason = Some(
                                "the test step executed zero tests; a run that executed nothing is not a pass"
                                    .to_owned(),
                            );
                        }
                        result.checks.push(Check {
                            source: unit.name.map(str::to_owned),
                            name: step.name.to_owned(),
                            status,
                            exit_code: code,
                            signal,
                            duration_ms,
                            output_tail: if failed && !no_library {
                                failed_output_tail(
                                    &outcome.tail,
                                    outcome.tail_truncated,
                                    outcome.first_error.as_deref(),
                                )
                            } else {
                                None
                            },
                            findings: None,
                            reason: test_reason,
                        });
                        break 'attempt;
                    }
                    Stop::TimedOut => {
                        result.status = Status::Timeout;
                        result.summary = format!(
                            "the job deadline of {}s was exceeded during {label}",
                            spec.deadline_seconds
                        );
                        return result;
                    }
                    Stop::Cancelled => {
                        result.status = Status::Cancelled;
                        result.summary = match unit.name {
                            Some(_) => format!("the job was cancelled while running (at {label})"),
                            None => "the job was cancelled while running".to_owned(),
                        };
                        return result;
                    }
                }
            }
        }
        if coverage_requested {
            let report = crate::runner::coverage::read_profile_report(
                unit.profile,
                &plan_dir,
                js_manager,
                c_build,
            );
            crate::runner::coverage::cleanup_profile_report(
                unit.profile,
                &plan_dir,
                js_manager,
                c_build,
            );
            coverage_reports.push((unit.name.map(str::to_owned), report));
        }
    }
    if coverage_requested {
        result.coverage = Some(crate::runner::coverage::merge_coverage(coverage_reports));
    }

    // Bounded evidence for the next reader: how the cluster lived and how it ended. The URL is
    // deterministic and carries no secret, so nothing here needs redacting.
    if let Some(diagnostics) = database.diagnostics() {
        println!("{diagnostics}");
    }
    if let Some(diagnostics) = redis.diagnostics() {
        println!("{diagnostics}");
    }

    report_and_save_cache(
        &mut result,
        spec.no_cache || cache_disabled,
        dependency_cache,
        deadline,
        cancel,
    )
    .await;

    finish(result)
}

/// Report the compilation-cache statistics and save the restored dependency archive after the
/// job's checks are decided. Informational only: the verdict was decided by the checks above, and
/// a cache that is unreachable, unconfigured, disabled or absent leaves `cache` `None` rather
/// than changing the result. A no-cache job never runs sccache at all — not even `--show-stats`
/// — and reports no cache.
async fn report_and_save_cache(
    result: &mut RunnerResult,
    no_cache: bool,
    dependency_cache: Option<DependencyCache>,
    deadline: TokioInstant,
    cancel: &mut Cancellation,
) {
    if !no_cache && let Some(stats) = sccache_stats().await {
        println!(
            "sccache hits={} misses={} errors={}",
            stats.hits, stats.misses, stats.errors
        );
        result.cache = Some(stats);
    }

    if let Some(cache) = dependency_cache {
        cache.save(deadline, cancel).await;
    }
}

/// Whether a `command` job uses the dependency cache and reports the compilation-cache stats.
///
/// The argv of a `command` job is arbitrary, so Rust is detected from the materialised tree as
/// well as the program: one Rust tree (`Cargo.toml` at its root) or an argv whose program is
/// `cargo` (the allowlist admits only the bare name). Everything else runs untouched.
fn command_uses_dependency_cache(spec: &RunnerSpec, units: &[Unit<'_>]) -> bool {
    if units.len() != 1 || !spec.input.sources.is_empty() {
        return false;
    }
    let Some(unit) = units.first() else {
        return false;
    };
    if unit.source.is_none() || unit.profile != Profile::Rust {
        return false;
    }
    let cargo = spec
        .input
        .command
        .as_ref()
        .and_then(|command| command.argv.first())
        .is_some_and(|program| program == "cargo");
    cargo || Profile::Rust.has_marker(&unit_plan_dir(unit))
}

/// A test step that produced a report claiming zero executed tests is not a pass.
fn test_step_status(failed: bool, saw_test_report: bool, executed_tests: usize) -> CheckStatus {
    if failed {
        CheckStatus::Failed
    } else if saw_test_report && executed_tests == 0 {
        CheckStatus::Unavailable
    } else {
        CheckStatus::Passed
    }
}

/// Derive the verdict and the human summary from the checks collected so far.
///
/// An `unavailable` check never decides the verdict by itself: a job where some checks ran and
/// passed succeeds with the unavailable count named, and a job where nothing could run is
/// `unsupported` rather than a zero-check pass.
fn finish(mut result: RunnerResult) -> RunnerResult {
    let total = result.checks.len();
    let failing: Vec<&Check> = result
        .checks
        .iter()
        .filter(|check| check.status == CheckStatus::Failed)
        .collect();
    let passed = result
        .checks
        .iter()
        .filter(|check| check.status == CheckStatus::Passed)
        .count();
    let unavailable = result
        .checks
        .iter()
        .filter(|check| check.status == CheckStatus::Unavailable)
        .count();
    if failing.is_empty() {
        if total == 0 {
            result.status = Status::Unsupported;
            "no checks ran".clone_into(&mut result.summary);
        } else if passed == 0 && unavailable > 0 {
            result.status = Status::Unsupported;
            result.summary = result
                .checks
                .iter()
                .find_map(|check| check.reason.clone())
                .unwrap_or_else(|| format!("none of the {total} checks could run"));
        } else if unavailable > 0 {
            result.status = Status::Succeeded;
            result.summary =
                format!("{passed} of {total} checks passed; {unavailable} unavailable");
        } else {
            result.status = Status::Succeeded;
            result.summary = format!("{total} of {total} checks passed");
        }
    } else {
        result.status = Status::Failed;
        // Name the failing sources: with several plans in one Pod, "3 of 9 checks failed" does
        // not tell a caller which tree to look at.
        let names: Vec<&str> = failing
            .iter()
            .filter_map(|check| check.source.as_deref())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        result.summary = if names.is_empty() {
            format!("{} of {total} checks failed", failing.len())
        } else {
            format!(
                "{} of {total} checks failed ({})",
                failing.len(),
                names.join(", ")
            )
        };
    }
    result
}

/// Mark a `command` job failed/invalid with one summary and optional error.
fn command_failed(
    mut result: RunnerResult,
    status: Status,
    summary: impl Into<String>,
    error: Option<String>,
) -> RunnerResult {
    result.status = status;
    result.summary = summary.into();
    result.error = error;
    result
}

/// Run one bounded `command` job: lazily start only the requested services, hand their URLs to
/// the command environment, and attach the command's result (including changed files) to the
/// job result.
// reason: one linear flow over spec validation, lazy services, execution and result mapping.
#[allow(clippy::too_many_lines)]
async fn run_command_kind(
    spec: &RunnerSpec,
    units: &[Unit<'_>],
    database: &mut Database,
    redis: &mut Redis,
    job_deadline: TokioInstant,
    cancel: &mut Cancellation,
    mut result: RunnerResult,
) -> RunnerResult {
    let Some(command) = spec.input.command.as_ref() else {
        return command_failed(
            result,
            Status::InvalidSpec,
            "kind command requires input.command",
            Some("kind command requires input.command".to_owned()),
        );
    };
    if let Err(message) = crate::runner::command::validate_spec(command) {
        let error = message.clone();
        return command_failed(result, Status::InvalidSpec, message, Some(error));
    }
    if units.len() != 1 || !spec.input.sources.is_empty() {
        return command_failed(
            result,
            Status::InvalidSpec,
            "kind command runs against one input.source; input.sources is not supported",
            Some(
                "kind command runs against one input.source; input.sources is not supported"
                    .to_owned(),
            ),
        );
    }
    let Some(unit) = units.first() else {
        return command_failed(
            result,
            Status::InvalidSpec,
            "kind command has no source tree",
            Some("kind command has no source tree".to_owned()),
        );
    };
    let mut deadline = job_deadline;
    if let Some(seconds) = command.timeout {
        deadline = deadline.min(TokioInstant::now() + std::time::Duration::from_secs(seconds));
    }
    let plan_dir = unit_plan_dir(unit);
    let target_dir = target_dir_for(&plan_dir);
    let program_name = command.argv.first().map_or("", String::as_str);
    let mut env_owned: Vec<(String, String)> = crate::runner::mutate::command_env(program_name)
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
    let services = command.services.as_ref();
    if services.is_some_and(|services| services.postgres) {
        if !database.available() {
            return command_failed(
                result,
                Status::Failed,
                "the throwaway Postgres is not available for command",
                Some(
                    "no TEST_DATABASE_URL was exported and this host has no PostgreSQL 19 binaries"
                        .to_owned(),
                ),
            );
        }
        let ensured = tokio::select! {
            ensured = database.ensure() => ensured,
            () = tokio::time::sleep_until(deadline) => {
                return command_failed(
                    result,
                    Status::Timeout,
                    "the command deadline was reached while the throwaway Postgres was starting",
                    None,
                );
            }
            _ = cancel.signal.recv() => {
                return command_failed(
                    result,
                    Status::Cancelled,
                    "the job was cancelled while the throwaway Postgres was starting",
                    None,
                );
            }
        };
        match ensured {
            Ok(url) => {
                println!(
                    "== postgres: command gets TEST_DATABASE_URL={url} accepting={}",
                    crate::runner::postgres::accepting_connections().await
                );
                env_owned.push(("TEST_DATABASE_URL".to_owned(), url.clone()));
                env_owned.push(("DATABASE_URL".to_owned(), url));
            }
            Err(error) => {
                return command_failed(
                    result,
                    Status::Failed,
                    "the throwaway Postgres is not usable for command",
                    Some(error),
                );
            }
        }
    }
    if services.is_some_and(|services| services.redis) {
        if !redis.available() {
            return command_failed(
                result,
                Status::Failed,
                "the throwaway Redis is not available for command",
                Some(
                    "no TEST_REDIS_URL/REDIS_URL was exported and this host has no redis-server"
                        .to_owned(),
                ),
            );
        }
        let ensured = tokio::select! {
            ensured = redis.ensure() => ensured,
            () = tokio::time::sleep_until(deadline) => {
                return command_failed(
                    result,
                    Status::Timeout,
                    "the command deadline was reached while the throwaway Redis was starting",
                    None,
                );
            }
            _ = cancel.signal.recv() => {
                return command_failed(
                    result,
                    Status::Cancelled,
                    "the job was cancelled while the throwaway Redis was starting",
                    None,
                );
            }
        };
        match ensured {
            Ok(url) => {
                let port =
                    crate::runner::redis::port_of(&url).unwrap_or(crate::runner::redis::PORT);
                println!(
                    "== redis: command gets TEST_REDIS_URL={url} accepting={}",
                    crate::runner::redis::accepting_connections(port).await
                );
                env_owned.push(("TEST_REDIS_URL".to_owned(), url.clone()));
                env_owned.push(("REDIS_URL".to_owned(), url));
                env_owned.push(("REDIS_HOST".to_owned(), "127.0.0.1".to_owned()));
                env_owned.push(("REDIS_PORT".to_owned(), port.to_string()));
            }
            Err(error) => {
                return command_failed(
                    result,
                    Status::Failed,
                    "the throwaway Redis is not usable for command",
                    Some(error),
                );
            }
        }
    }
    let env_refs: Vec<(&str, &str)> = env_owned
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    let ignored_before = command
        .mutates
        .then(|| crate::runner::mutate::ignored_snapshot(&plan_dir));
    let outcome = crate::runner::command::run_unit(
        command,
        &plan_dir,
        &target_dir,
        deadline,
        cancel,
        &env_refs,
    )
    .await;
    result.status = outcome.status;
    result.summary = outcome.summary;
    result.error = outcome.error;
    if let Some(before) = ignored_before {
        let mut ignored = std::collections::BTreeMap::new();
        crate::runner::mutate::count_ignored(
            &before,
            &crate::runner::mutate::ignored_snapshot(&plan_dir),
            None,
            &mut ignored,
        );
        crate::runner::mutate::note_ignored(&mut result, ignored);
    }
    // With deletions the files never travel inline: a client that applies only inline files would
    // otherwise leave the deleted ones in place.
    let transport = if outcome.deleted.is_empty() {
        spec.input.options.result_files
    } else {
        Some(crate::domain::ResultFiles::Artifact)
    };
    result.deleted_files = outcome.deleted;
    match crate::runner::mutate::finalize_files(
        outcome.files,
        transport,
        spec.files_upload.as_ref(),
    )
    .await
    {
        Ok(finalized) => {
            result.files = finalized.files;
            result.files_artifact = finalized.artifact;
        }
        Err(reason) => {
            result.status = Status::Failed;
            result.deleted_files = Vec::new();
            result.summary =
                format!("the command changed files could not be transported: {reason}");
            result.error = Some(reason);
        }
    }
    if let Some(check) = outcome.check {
        result.checks.push(check);
    }
    result.stdout = Some(outcome.stdout);
    result.stderr = Some(outcome.stderr);
    result.stdout_truncated = outcome.stdout_truncated;
    result.stderr_truncated = outcome.stderr_truncated;
    if let Some(diagnostics) = database.diagnostics() {
        println!("{diagnostics}");
    }
    if let Some(diagnostics) = redis.diagnostics() {
        println!("{diagnostics}");
    }
    result
}

/// The verdict for a security job, which is not the check-plan rule.
///
/// A scan unit's job is to produce a report for every check it can run. One check that could
/// not produce its report is that check's outcome, not the unit's verdict:
///
/// * any check produced a report → `succeeded`, and the summary carries the finding counts and
///   how many checks failed or did not run, so a green job that found ten advisories cannot
///   read as "clean" and a lost report cannot read as a clean one either;
/// * nothing produced a report and a check failed → `failed`;
/// * no scanner could run at all (every check `unavailable`) → `unsupported`, never green.
///
/// Measured 2026-12-12: a dependencies check with no Python 3.12 failed the whole unit and
/// discarded a passing secret check in the same job.
fn finish_security(mut result: RunnerResult) -> RunnerResult {
    let total = result.checks.len();
    let failed = result
        .checks
        .iter()
        .filter(|check| check.status == CheckStatus::Failed)
        .count();
    let ran = result
        .checks
        .iter()
        .filter(|check| check.status == CheckStatus::Passed)
        .count();
    let unavailable = total - failed - ran;
    let findings: usize = result
        .checks
        .iter()
        .filter_map(|check| check.findings.as_ref())
        .map(|findings| findings.count)
        .sum();
    let truncated = result
        .checks
        .iter()
        .filter_map(|check| check.findings.as_ref())
        .any(|findings| findings.truncated);
    if ran > 0 {
        result.status = Status::Succeeded;
        result.summary = if failed == 0 {
            format!(
                "{ran} of {total} checks ran ({findings} findings{}); {unavailable} unavailable",
                if truncated { ", list truncated" } else { "" }
            )
        } else {
            format!(
                "{ran} of {total} checks ran ({findings} findings{}); {failed} failed, \
                 {unavailable} unavailable",
                if truncated { ", list truncated" } else { "" }
            )
        };
    } else if failed > 0 {
        result.status = Status::Failed;
        result.summary = format!("{failed} of {total} checks did not produce a report");
    } else {
        result.status = Status::Unsupported;
        "no scanner could run on this tree".clone_into(&mut result.summary);
    }
    result
}

/// The verdict for an `analyze` job from its per-family reports: every family is reported as
/// `ran`, `failed` or `unsupported`; a job where some family ran is `succeeded` (findings are
/// data), a job where none ran but one failed is `failed`, and a tree with no runnable family is
/// `unsupported` with the first unsupported reason as its summary.
fn finish_analysis(mut result: RunnerResult) -> RunnerResult {
    let mut ran = 0usize;
    let mut failed = 0usize;
    let mut degraded = 0usize;
    let mut unsupported = 0usize;
    let mut findings = 0usize;
    let mut truncated = false;
    let mut first_reason: Option<String> = None;
    for report in &result.analysis {
        for family in &report.families {
            match family.status {
                crate::runner::result::FamilyStatus::Ran => ran += 1,
                crate::runner::result::FamilyStatus::Degraded => {
                    degraded += 1;
                    if first_reason.is_none() {
                        first_reason.clone_from(&family.reason);
                    }
                }
                crate::runner::result::FamilyStatus::Failed => {
                    failed += 1;
                    if first_reason.is_none() {
                        first_reason.clone_from(&family.reason);
                    }
                }
                crate::runner::result::FamilyStatus::Unsupported => {
                    unsupported += 1;
                    if first_reason.is_none() {
                        first_reason.clone_from(&family.reason);
                    }
                }
            }
            if let Some(report_findings) = &family.findings {
                findings += report_findings.count;
                truncated |= report_findings.truncated;
            }
            if let Some(structure) = &family.structure {
                truncated |= structure.truncated;
            }
            if let Some(complexity) = &family.complexity {
                truncated |= complexity.truncated;
            }
            if let Some(dependencies) = &family.dependencies {
                truncated |= dependencies.truncated;
            }
            if let Some(duplication) = &family.duplication {
                findings += duplication.clusters;
                truncated |= duplication.truncated;
            }
        }
    }
    let total = ran + failed + degraded + unsupported;
    let extra = if truncated { ", list truncated" } else { "" };
    if ran > 0 {
        result.status = Status::Succeeded;
        result.summary = if failed == 0 && degraded == 0 {
            format!(
                "{ran} of {total} analysis families ran ({findings} findings{extra}); \
                 {unsupported} unsupported"
            )
        } else if failed == 0 {
            format!(
                "{ran} of {total} analysis families ran ({findings} findings{extra}); \
                 {degraded} degraded, {unsupported} unsupported"
            )
        } else {
            format!(
                "{ran} of {total} analysis families ran ({findings} findings{extra}); \
                 {failed} failed, {degraded} degraded, {unsupported} unsupported"
            )
        };
    } else if degraded > 0 {
        result.status = Status::Failed;
        let detail = first_reason.map_or_else(String::new, |reason| format!(": {reason}"));
        result.summary = format!("{degraded} of {total} analysis families degraded{detail}");
    } else if failed > 0 {
        result.status = Status::Failed;
        let detail = first_reason.map_or_else(String::new, |reason| format!(": {reason}"));
        result.summary = format!("{failed} of {total} analysis families failed{detail}");
    } else {
        result.status = Status::Unsupported;
        result.summary =
            first_reason.unwrap_or_else(|| "no analyzer could run on this tree".to_owned());
    }
    let includes_clean_code = result
        .analysis
        .iter()
        .flat_map(|report| report.families.iter())
        .any(|family| crate::runner::clean_code::is_clean_code_aspect(&family.family));
    if includes_clean_code {
        result.clean_code = Some(crate::runner::clean_code::summarise(&result.analysis));
    }
    result
}

/// gzip at level 6, then standard base64 (no line breaks), and the compressed byte length.
fn encode_report_artifact(bytes: &[u8]) -> Result<(String, usize), String> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::new(6));
    encoder
        .write_all(bytes)
        .map_err(|error| format!("gzip: {error}"))?;
    let compressed = encoder.finish().map_err(|error| format!("gzip: {error}"))?;
    let compressed_bytes = compressed.len();
    Ok((artifact_base64_encode(&compressed), compressed_bytes))
}

fn artifact_base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).map_or(0, |b| u32::from(*b));
        let b2 = chunk.get(2).map_or(0, |b| u32::from(*b));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((n >> 18) & 63) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 63) as usize]));
        out.push(if chunk.len() > 1 {
            char::from(TABLE[((n >> 6) & 63) as usize])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(TABLE[(n & 63) as usize])
        } else {
            '='
        });
    }
    out
}

fn artifact_sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// Why a report artifact was not uploaded. A transport-cap overrun degrades the report
/// (`ArtifactCap`); every other failure keeps the family/check failure semantics.
#[derive(Debug)]
enum ArtifactUploadError {
    Cap(String),
    Other(String),
}

impl From<String> for ArtifactUploadError {
    fn from(reason: String) -> Self {
        Self::Other(reason)
    }
}

/// Upload a complete report artifact to `POST /api/jobs/artifacts/upload` and build its manifest.
///
/// # Errors
///
/// `ArtifactUploadError::Cap` when the payload exceeds the transport caps (degraded result), and
/// `ArtifactUploadError::Other` when no upload capability is configured, compression fails, or
/// the upload answers a non-success status.
async fn upload_report_artifact(
    upload: Option<&ArtifactUpload>,
    artifact: &ReportArtifact,
) -> Result<UploadedArtifact, ArtifactUploadError> {
    let Some(upload) = upload else {
        return Err(ArtifactUploadError::Other(
            "this job has no report artifact upload configured".to_owned(),
        ));
    };
    if artifact.bytes.len() > MAX_REPORT_ARTIFACT_UNCOMPRESSED_BYTES {
        return Err(ArtifactUploadError::Cap(format!(
            "uncompressed report artifact is {} bytes, over the {}-byte cap",
            artifact.bytes.len(),
            MAX_REPORT_ARTIFACT_UNCOMPRESSED_BYTES
        )));
    }
    let (data, compressed_bytes) = encode_report_artifact(&artifact.bytes)?;
    if compressed_bytes > MAX_REPORT_ARTIFACT_COMPRESSED_BYTES {
        return Err(ArtifactUploadError::Cap(format!(
            "compressed report artifact is {compressed_bytes} bytes, over the \
             {MAX_REPORT_ARTIFACT_COMPRESSED_BYTES}-byte cap"
        )));
    }
    let sha256 = artifact_sha256_hex(&artifact.bytes);
    let client = reqwest::Client::builder()
        .timeout(REPORT_ARTIFACT_UPLOAD_TIMEOUT)
        .user_agent(concat!("coding-runner/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|error| format!("the artifact upload client could not be built: {error}"))?;
    let body = if artifact.source_key.is_empty() {
        serde_json::json!({
            "kind": artifact.kind,
            "format": artifact.format,
            "encoding": "gzip+json",
            "sha256": sha256,
            "data": data,
        })
    } else {
        serde_json::json!({
            "kind": artifact.kind,
            "source": artifact.source_key,
            "format": artifact.format,
            "encoding": "gzip+json",
            "sha256": sha256,
            "data": data,
        })
    };
    let mut attempt = 0_u32;
    let response = loop {
        attempt += 1;
        match client
            .post(&upload.url)
            .header("x-artifact-token", &upload.token)
            .json(&body)
            .send()
            .await
        {
            Ok(response)
                if (response.status().is_server_error()
                    || response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS)
                    && attempt < ARTIFACT_UPLOAD_ATTEMPTS =>
            {
                tokio::time::sleep(ARTIFACT_UPLOAD_BACKOFF * 2_u32.pow(attempt - 1)).await;
            }
            Ok(response) => break response,
            Err(_) if attempt < ARTIFACT_UPLOAD_ATTEMPTS => {
                tokio::time::sleep(ARTIFACT_UPLOAD_BACKOFF * 2_u32.pow(attempt - 1)).await;
            }
            Err(error) => {
                return Err(ArtifactUploadError::Other(format!(
                    "the report artifact could not be uploaded after {attempt} attempts: {error}"
                )));
            }
        }
    };
    let status = response.status();
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        let tail: String = body.chars().take(512).collect();
        return Err(ArtifactUploadError::Other(format!(
            "the report artifact upload answered {status}: {tail}"
        )));
    }
    let is_duplication = artifact.kind == "duplication_report";
    Ok(UploadedArtifact {
        kind: artifact.kind.to_owned(),
        format: artifact.format.to_owned(),
        encoding: "gzip+json".to_owned(),
        sha256,
        compressed_bytes: u64::try_from(compressed_bytes).unwrap_or(u64::MAX),
        uncompressed_bytes: u64::try_from(artifact.bytes.len()).unwrap_or(u64::MAX),
        complete: artifact.complete,
        clusters: is_duplication.then_some(artifact.clusters),
        locations: is_duplication.then_some(artifact.locations),
        findings: (!is_duplication).then_some(u64::try_from(artifact.findings).unwrap_or(u64::MAX)),
    })
}

/// What one successful artifact upload recorded, before projection onto the family contracts.
#[derive(Debug)]
struct UploadedArtifact {
    kind: String,
    format: String,
    encoding: String,
    sha256: String,
    compressed_bytes: u64,
    uncompressed_bytes: u64,
    complete: bool,
    clusters: Option<usize>,
    locations: Option<usize>,
    findings: Option<u64>,
}

/// Upload every report artifact an analyze run staged and attach the resulting manifests to the
/// matching family reports (duplication report manifests and complete finding-list artifacts).
async fn handle_analysis_artifacts(
    upload: Option<&ArtifactUpload>,
    artifacts: Vec<ReportArtifact>,
    families: &mut [FamilyReport],
    checks: &mut [Check],
) {
    for artifact in artifacts {
        let is_duplication = artifact.kind == "duplication_report";
        if !is_duplication && upload.is_none() {
            let message = format!(
                "{} not uploaded (no artifact transport configured); full finding list unavailable",
                artifact.kind
            );
            degrade_artifact_family(families, checks, &artifact, &message, true);
            continue;
        }
        match upload_report_artifact(upload, &artifact).await {
            Ok(uploaded) => attach_uploaded_artifact(families, &artifact, uploaded),
            Err(ArtifactUploadError::Cap(reason)) => {
                if is_duplication {
                    let message =
                        format!("duplication artifact not uploaded (transport cap): {reason}");
                    for family in families.iter_mut() {
                        if let Some(duplication) = family.duplication.as_mut() {
                            duplication
                                .add_truncation_reason(DuplicationTruncationReason::ArtifactCap);
                            duplication.refresh_counts();
                        }
                    }
                    append_check_reason(checks, "analysis:duplication", &message);
                } else {
                    let message =
                        format!("{} not uploaded (transport cap): {reason}", artifact.kind);
                    degrade_artifact_family(families, checks, &artifact, &message, true);
                }
            }
            Err(ArtifactUploadError::Other(reason)) => {
                let message = format!("report artifact upload failed: {reason}");
                if is_duplication {
                    for family in families.iter_mut() {
                        if family.family == "duplication" {
                            family.status = FamilyStatus::Failed;
                            family.reason = Some(message.clone());
                        }
                    }
                    if let Some(check) = checks
                        .iter_mut()
                        .find(|check| check.name == "analysis:duplication")
                    {
                        check.status = CheckStatus::Failed;
                        check.reason = Some(message);
                    }
                } else {
                    degrade_artifact_family(families, checks, &artifact, &message, false);
                }
            }
        }
    }
}

fn attach_uploaded_artifact(
    families: &mut [FamilyReport],
    artifact: &ReportArtifact,
    uploaded: UploadedArtifact,
) {
    if artifact.kind == "duplication_report" {
        let manifest = DuplicationArtifactManifest {
            format: uploaded.format,
            encoding: uploaded.encoding,
            sha256: uploaded.sha256,
            compressed_bytes: uploaded.compressed_bytes,
            uncompressed_bytes: uploaded.uncompressed_bytes,
            clusters: uploaded.clusters.unwrap_or(artifact.clusters),
            locations: uploaded.locations.unwrap_or(artifact.locations),
            engine: artifact.engine.clone().unwrap_or_default(),
            complete: uploaded.complete,
        };
        for family in families.iter_mut() {
            if let Some(duplication) = family.duplication.as_mut() {
                duplication.artifact = Some(manifest.clone());
            }
        }
        return;
    }
    let Some(aspect) = artifact.kind.strip_prefix("clean_code_findings_") else {
        return;
    };
    let manifest = FindingsArtifactManifest {
        kind: uploaded.kind,
        format: uploaded.format,
        encoding: uploaded.encoding,
        sha256: uploaded.sha256,
        compressed_bytes: uploaded.compressed_bytes,
        uncompressed_bytes: uploaded.uncompressed_bytes,
        findings: uploaded
            .findings
            .unwrap_or_else(|| u64::try_from(artifact.findings).unwrap_or(u64::MAX)),
        complete: uploaded.complete,
    };
    for family in families.iter_mut() {
        if family.family != aspect {
            continue;
        }
        if let Some(report) = family.design.as_mut() {
            report.findings_artifact = Some(manifest.clone());
        }
        if let Some(report) = family.documentation.as_mut() {
            report.findings_artifact = Some(manifest.clone());
        }
        if let Some(report) = family.tests.as_mut() {
            report.findings_artifact = Some(manifest.clone());
        }
        if let Some(report) = family.data_architecture.as_mut() {
            report.findings_artifact = Some(manifest.clone());
        }
    }
}

fn degrade_artifact_family(
    families: &mut [FamilyReport],
    checks: &mut [Check],
    artifact: &ReportArtifact,
    message: &str,
    degraded: bool,
) {
    let aspect = artifact
        .kind
        .strip_prefix("clean_code_findings_")
        .unwrap_or_default();
    for family in families.iter_mut() {
        if family.family != aspect {
            continue;
        }
        if degraded {
            family.status = FamilyStatus::Degraded;
            let existing = family.reason.take();
            family.reason = Some(match existing {
                Some(existing) if !existing.is_empty() => format!("{existing}; {message}"),
                _ => message.to_owned(),
            });
        } else {
            family.status = FamilyStatus::Failed;
            family.reason = Some(message.to_owned());
        }
    }
    let name = format!("analysis:{aspect}");
    if !degraded && let Some(check) = checks.iter_mut().find(|check| check.name == name) {
        check.status = CheckStatus::Failed;
    }
    append_check_reason(checks, &name, message);
}

fn append_check_reason(checks: &mut [Check], name: &str, message: &str) {
    if let Some(check) = checks.iter_mut().find(|check| check.name == name) {
        let existing = check.reason.take();
        check.reason = Some(match existing {
            Some(existing) if !existing.is_empty() => format!("{existing}; {message}"),
            _ => message.to_owned(),
        });
    }
}

/// How many times a step is run when one of its services dies under it. Two, not a loop: the first
/// death is printed with its log tail, and a second one is the job's error rather than another
/// retry.
const SERVICE_ATTEMPTS: u32 = 2;

/// The job's throwaway database: started lazily, immediately before the step that needs it, and
/// never allowed to read as a verdict about the repository.
///
/// Four properties, each earned by a measured failure on 2026-11-15:
///
/// * **Inherited** — a `TEST_DATABASE_URL` already in the environment wins and nothing is
///   started. Without this, a repository whose tests call the runner (`coding`'s `tests/runner.rs`
///   does) starts a second Postgres on the same port *and the same data directory*, and its drop
///   stops the job's cluster — measured: `received immediate shutdown request` 163 s into a run.
/// * **Lazy** — nothing is started until a step actually needs a database, so `fmt` and `clippy`
///   never hold one open. The measured failure had the cluster idle for four minutes before the
///   test step, and gone by the time it ran.
/// * **Classified** — a step that fails while nothing is listening becomes a job error (the
///   client's exit 3, which a hook does not block on), never a failed check (exit 1, which does).
/// * **Retried once** — a cluster that died mid-step is replaced and the step is re-run once. The
///   death is printed with its postmaster log tail first, so the retry hides no cause; if the new
///   cluster dies too, the job fails as infrastructure.
struct Database {
    /// The directory the cluster lives in: `/tmp` in the Pod, beside the source tree.
    scratch: PathBuf,
    /// A database the environment already provides (`TEST_DATABASE_URL`). When set, this process
    /// uses it and never starts a cluster of its own — see [`postgres::exported_url`].
    exported: Option<String>,
    handle: Option<postgres::ThrowawayPostgres>,
}

impl Database {
    fn new(scratch: &Path, exported: Option<String>) -> Self {
        Self {
            scratch: scratch.to_path_buf(),
            exported,
            handle: None,
        }
    }

    /// Whether a step that needs a database can be given one: either the environment supplies it
    /// or this host can start a cluster.
    fn available(&self) -> bool {
        self.exported.is_some() || postgres::available()
    }

    /// Whether the database is one this process started — the only kind whose death this runner
    /// can judge (and the only kind it may stop or restart).
    fn is_ours(&self) -> bool {
        self.handle.is_some()
    }

    /// The DSN, starting the cluster the first time it is asked for.
    ///
    /// A database the environment already provides wins, always: starting a second cluster would
    /// collide with it on port 5432 and, worse, on its data directory. Every plan in this runner
    /// has at most one step that needs a database, so this starts once; the handle is kept so a
    /// plan with a second such step reuses the cluster instead of starting another on the port.
    async fn ensure(&mut self) -> Result<String, String> {
        if let Some(url) = self.exported.as_ref() {
            return Ok(url.clone());
        }
        if let Some(handle) = self.handle.as_ref() {
            return Ok(handle.url());
        }
        match postgres::start(&self.scratch).await {
            Ok(handle) => {
                let url = handle.url();
                self.handle = Some(handle);
                Ok(url)
            }
            Err(error) => Err(format!("the throwaway Postgres could not start: {error}")),
        }
    }

    /// Replace a cluster that died mid-step. The caller has already captured its log; dropping the
    /// handle stops whatever is left of it, and `start` discards the old data directory.
    ///
    /// Nothing is restarted when the database came from the environment: it is not this process's
    /// to replace, and the step is re-run against it as it is.
    async fn restart(&mut self) -> Result<(), String> {
        if self.exported.is_some() {
            return Ok(());
        }
        self.handle = None;
        match postgres::start(&self.scratch).await {
            Ok(handle) => {
                self.handle = Some(handle);
                Ok(())
            }
            Err(error) => Err(format!("restarting the throwaway Postgres failed: {error}")),
        }
    }

    /// The error for a step that failed while the database was gone. The step's own output is not
    /// a verdict about the repository, so it is not reported as one.
    fn died(&self, step: &str) -> String {
        let tail = self
            .handle
            .as_ref()
            .map_or_default(postgres::ThrowawayPostgres::log_tail);
        format!(
            "the throwaway Postgres died during `{step}`; the check did not run against a \
             database. {}\n--- postgres log (tail) ---\n{}",
            postgres::cgroup_memory(),
            tail.trim()
        )
    }

    /// A bounded block for the Pod log: how the cluster lived and how it ended.
    fn diagnostics(&self) -> Option<String> {
        let handle = self.handle.as_ref()?;
        Some(format!(
            "== postgres: {} pid={:?} rss_peak_kb={:?}\n== postgres log (tail):\n{}",
            postgres::cgroup_memory(),
            handle.pid(),
            handle.rss_peak_kb(),
            handle.log_tail().trim()
        ))
    }
}

/// The job's throwaway Redis: started lazily, immediately before the step that needs it, and never
/// allowed to read as a verdict about the repository.
///
/// The properties mirror [`Database`]: inherited (a `TEST_REDIS_URL`/`REDIS_URL` already in the
/// environment wins), lazy, classified (a failed step while ours is not listening is a job error,
/// the client's exit 3), and restarted once with the death printed first.
struct Redis {
    scratch: PathBuf,
    exported: Option<String>,
    exported_private: Option<String>,
    /// The shared server (`TEST_REDIS_URL` / `REDIS_URL`).
    handle: Option<redis::ThrowawayRedis>,
    /// The private server (`TEST_REDIS_PRIVATE_URL`), for a test that wipes Redis.
    private: Option<redis::ThrowawayRedis>,
}

impl Redis {
    fn new(scratch: &Path, exported: Option<String>, exported_private: Option<String>) -> Self {
        Self {
            scratch: scratch.to_path_buf(),
            exported,
            exported_private,
            handle: None,
            private: None,
        }
    }

    /// Whether a step that needs Redis can be given one: either the environment supplies it or
    /// this host can start a server.
    fn available(&self) -> bool {
        self.exported.is_some() || redis::available()
    }

    /// Whether the shared server is one this process started — the only kind whose death this
    /// runner can judge (and the only kind it may stop or restart).
    fn is_ours(&self) -> bool {
        self.handle.is_some()
    }

    /// Whether the private server is ours.
    fn private_is_ours(&self) -> bool {
        self.private.is_some()
    }

    /// Whether this host can provide a private server at all: one was exported, or the binary is
    /// installed. The kata runner image always has it; the control-plane image and the CI host do
    /// not. A host that *can* start one and fails is a setup error; a host that cannot is not.
    fn can_start_private(&self) -> bool {
        self.exported_private.is_some() || redis::available()
    }

    /// The shared URL, starting the server the first time it is asked for.
    async fn ensure(&mut self) -> Result<String, String> {
        if let Some(url) = self.exported.as_ref() {
            return Ok(url.clone());
        }
        if let Some(handle) = self.handle.as_ref() {
            return Ok(handle.url());
        }
        match redis::start(&self.scratch, redis::PORT).await {
            Ok(handle) => {
                let url = handle.url();
                self.handle = Some(handle);
                Ok(url)
            }
            Err(error) => Err(format!("the throwaway Redis could not start: {error}")),
        }
    }

    /// The private URL, starting the second server when the shared one is ours.
    async fn ensure_private(&mut self) -> Result<String, String> {
        if let Some(url) = self.exported_private.as_ref() {
            return Ok(url.clone());
        }
        if let Some(handle) = self.private.as_ref() {
            return Ok(handle.url());
        }
        // A suite that runs several runner jobs in **one** process (this repository's own tests)
        // shares the Pod's private port. Use the server already listening instead of failing to
        // bind a second one; a server this process did not start is never stopped or judged.
        if redis::accepting_connections(redis::PRIVATE_PORT).await {
            return Ok(redis::PRIVATE_DSN.to_owned());
        }
        match redis::start(&self.scratch, redis::PRIVATE_PORT).await {
            Ok(handle) => {
                let url = handle.url();
                self.private = Some(handle);
                Ok(url)
            }
            Err(error) => Err(format!(
                "the private throwaway Redis could not start: {error}"
            )),
        }
    }

    /// Replace the servers that died mid-step. Nothing is restarted when the URL came from the
    /// environment: it is not this process's to replace.
    async fn restart(&mut self) -> Result<(), String> {
        self.handle = None;
        self.private = None;
        if self.exported.is_none() {
            match redis::start(&self.scratch, redis::PORT).await {
                Ok(handle) => self.handle = Some(handle),
                Err(error) => {
                    return Err(format!("restarting the throwaway Redis failed: {error}"));
                }
            }
        }
        if self.exported_private.is_none() {
            match redis::start(&self.scratch, redis::PRIVATE_PORT).await {
                Ok(handle) => self.private = Some(handle),
                Err(error) => {
                    return Err(format!(
                        "restarting the private throwaway Redis failed: {error}"
                    ));
                }
            }
        }
        Ok(())
    }

    /// The error for a step that failed while a server was gone.
    fn died(&self, step: &str) -> String {
        let main = self
            .handle
            .as_ref()
            .map_or_default(redis::ThrowawayRedis::log_tail);
        let private = self
            .private
            .as_ref()
            .map_or_default(redis::ThrowawayRedis::log_tail);
        format!(
            "the throwaway Redis died during `{step}`; the check did not run against a server. \
             {}\n--- redis log (tail) ---\n{}\n--- private redis log (tail) ---\n{}",
            postgres::cgroup_memory(),
            main.trim(),
            private.trim()
        )
    }

    /// A bounded block for the Pod log: how the servers lived and how they ended.
    fn diagnostics(&self) -> Option<String> {
        let handle = self.handle.as_ref()?;
        let private = self.private.as_ref().map_or_default(|private| {
            format!(
                "== private redis: pid={:?} rss_peak_kb={:?}\n== private redis log (tail):\n{}",
                private.pid(),
                private.rss_peak_kb(),
                private.log_tail().trim()
            )
        });
        Some(format!(
            "== redis: pid={:?} rss_peak_kb={:?}\n== redis log (tail):\n{}\n{private}",
            handle.pid(),
            handle.rss_peak_kb(),
            handle.log_tail().trim(),
        ))
    }
}

/// A setup step that stopped the job before any check ran.
struct Failure {
    stop: Stop,
    message: String,
}

/// A [`Failure`] to put a source in place, and its code for the worker, if it has one.
struct SourceFailure {
    failure: Failure,
    code: Option<&'static str>,
}

impl From<Failure> for SourceFailure {
    fn from(failure: Failure) -> Self {
        Self {
            failure,
            code: None,
        }
    }
}

impl SourceFailure {
    /// The result for a setup failure. `source_name` names which source could not be
    /// materialised; a multi-source job must not report an anonymous setup failure.
    fn into_result(self, mut result: RunnerResult, source_name: Option<&str>) -> RunnerResult {
        result.error_code = self.code;
        result.status = match self.failure.stop {
            Stop::TimedOut => Status::Timeout,
            Stop::Cancelled => Status::Cancelled,
            Stop::Exited { .. } => Status::Failed,
        };
        let message = match source_name {
            Some(name) => format!("source {name:?}: {}", self.failure.message),
            None => self.failure.message,
        };
        result.summary.clone_from(&message);
        result.error = Some(message);
        result
    }
}

/// What materialising a source produced, beyond the files on disk.
#[derive(Debug, Default)]
struct Materialised {
    /// The checked-out commit for a git source.
    commit: Option<String>,
    /// The number of files in an uploaded archive (known only after it is unpacked).
    files: Option<usize>,
}

/// Put the source at `dir`.
#[allow(clippy::too_many_lines)] // reason: one match per source variant; splitting hides the rules.
async fn materialise(
    source: &Source,
    dir: &Path,
    target_dir: &Path,
    deadline: TokioInstant,
    cancel: &mut Cancellation,
) -> Result<Materialised, SourceFailure> {
    reset_dir(dir)?;
    match source {
        Source::Inline { files } => {
            for file in files {
                let path = dir.join(&file.path);
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent).map_err(|err| Failure {
                        stop: Stop::Exited {
                            code: None,
                            signal: None,
                        },
                        message: format!("could not create {:?}: {err}", parent.display()),
                    })?;
                }
                std::fs::write(&path, file.text.as_bytes()).map_err(|err| Failure {
                    stop: Stop::Exited {
                        code: None,
                        signal: None,
                    },
                    message: format!("could not write {:?}: {err}", path.display()),
                })?;
            }
            Ok(Materialised::default())
        }
        Source::Git {
            url,
            git_ref,
            depth,
            token,
        } => {
            let depth_arg = format!("--depth={depth}");
            // The installation token travels as a git config value, never in the URL: a URL is
            // what a proxy, a log or a panic message records.
            let auth = token
                .as_deref()
                .map(crate::github_app::git_authorization_header);
            let git_env: Vec<(&str, &str)> = match auth.as_deref() {
                Some(header) => vec![
                    ("GIT_CONFIG_COUNT", "1"),
                    ("GIT_CONFIG_KEY_0", "http.extraHeader"),
                    ("GIT_CONFIG_VALUE_0", header),
                ],
                None => Vec::new(),
            };
            let ctx = ChildCtx {
                dir,
                target_dir,
                env: git_env.as_slice(),
                no_cache: false,
            };
            run_git(&["init", "-q"], &ctx, deadline, cancel).await?;
            run_git(&["remote", "add", "origin", url], &ctx, deadline, cancel).await?;
            run_git(
                &["fetch", &depth_arg, "origin", git_ref],
                &ctx,
                deadline,
                cancel,
            )
            .await?;
            run_git(
                &["checkout", "--detach", "FETCH_HEAD"],
                &ctx,
                deadline,
                cancel,
            )
            .await?;
            let head = run_git(&["rev-parse", "HEAD"], &ctx, deadline, cancel).await?;
            Ok(Materialised {
                commit: Some(head.trim().to_owned()),
                files: None,
            })
        }
        Source::Upload {
            id,
            url,
            token,
            sha256,
        } => {
            let url = url.as_deref().ok_or_else(|| Failure {
                stop: Stop::Exited {
                    code: None,
                    signal: None,
                },
                message: "upload source has no url".to_owned(),
            })?;
            let blob =
                download(url, token.as_deref().unwrap_or_default(), deadline, cancel).await?;
            // Verify before unpacking: the hash is what the API recorded for these exact bytes.
            let got = crate::source_archive::sha256_hex(&blob);
            if let Some(expected) = sha256.as_deref()
                && got != expected
            {
                return Err(Failure {
                    stop: Stop::Exited {
                        code: None,
                        signal: None,
                    },
                    message: format!(
                        "the downloaded source hashes to {got}, not the recorded {expected}"
                    ),
                }
                .into());
            }
            let manifest = crate::source_archive::unpack(&blob, dir).map_err(|err| Failure {
                stop: Stop::Exited {
                    code: None,
                    signal: None,
                },
                message: format!("uploaded source {id} could not be unpacked: {err}"),
            })?;
            Ok(Materialised {
                commit: None,
                files: Some(manifest.files),
            })
        }
        Source::Workspace { .. } => Err(Failure {
            stop: Stop::Exited {
                code: None,
                signal: None,
            },
            message: "a workspace source is resolved by the worker; a runner never receives it"
                .to_owned(),
        }
        .into()),
    }
}

/// Fetch an uploaded archive from the API with the capability token the worker minted.
///
/// The byte cap is enforced here as well as on the server: a runner that trusts a `Content-Length`
/// has no defence of its own.
///
/// A transient failure is retried, because the fetch is the first thing this process does and a
/// kata Pod is `Running` before its guest network is. Measured 2026-11-14: an immediate connect
/// was refused while the same connect six seconds later reached the API, so a single attempt
/// failed **every** job at startup.
///
/// A fetch that still fails is [`SOURCE_UNAVAILABLE`]; a deadline, a cancel and an oversized
/// archive are not.
async fn download(
    url: &str,
    token: &str,
    deadline: TokioInstant,
    cancel: &mut Cancellation,
) -> Result<Vec<u8>, SourceFailure> {
    let client = reqwest::Client::builder().build().map_err(|err| Failure {
        stop: Stop::Exited {
            code: None,
            signal: None,
        },
        message: format!("could not build an http client: {err}"),
    })?;

    let mut attempt = 1;
    loop {
        match fetch_once(&client, url, token, deadline, cancel).await {
            Ok(blob) => return Ok(blob),
            Err(error) if attempt < error.attempts => {
                let wait = download_wait(attempt);
                if TokioInstant::now() + wait >= deadline {
                    return Err(error.into());
                }
                println!(
                    "== source fetch: {} — attempt {attempt}/{}, retrying in {}ms",
                    error.failure.message,
                    error.attempts,
                    wait.as_millis()
                );
                tokio::select! {
                    () = tokio::time::sleep(wait) => {}
                    () = tokio::time::sleep_until(deadline) => {
                        return Err(Failure { stop: Stop::TimedOut, message: "the deadline was reached while waiting to retry the source fetch".to_owned() }.into());
                    }
                    _ = cancel.signal.recv() => {
                        return Err(Failure { stop: Stop::Cancelled, message: "the job was cancelled while waiting to retry the source fetch".to_owned() }.into());
                    }
                }
                attempt += 1;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

/// The wait after the `attempt`th failed fetch, counted from 1.
fn download_wait(attempt: u32) -> std::time::Duration {
    let doubled = 2_u32.saturating_pow(attempt.saturating_sub(1));
    DOWNLOAD_BACKOFF
        .saturating_mul(doubled)
        .min(DOWNLOAD_MAX_WAIT)
}

/// Read a failing response's body with the job's own deadline and cancel, bounded to a tail.
///
/// `response.text()` has neither: a proxy that stalls mid-body would hang past the deadline, and
/// the runner would be `SIGKILL`ed before writing its result.
async fn error_body(
    response: &mut reqwest::Response,
    deadline: TokioInstant,
    cancel: &mut Cancellation,
) -> String {
    let mut body = Vec::new();
    loop {
        let next = tokio::select! {
            chunk = response.chunk() => chunk.ok().flatten(),
            () = tokio::time::sleep_until(deadline) => break,
            _ = cancel.signal.recv() => break,
        };
        let Some(chunk) = next else { break };
        let room = MAX_ERROR_BODY.saturating_sub(body.len());
        if room == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..chunk.len().min(room)]);
    }
    tail(&String::from_utf8_lossy(&body))
}

/// A failed fetch.
struct FetchError {
    failure: Failure,
    /// How often to try in total when this is the answer: 1 is not again from this Pod, and 0
    /// means a new Pod would fail the same way.
    attempts: u32,
}

impl From<FetchError> for SourceFailure {
    fn from(error: FetchError) -> Self {
        Self {
            code: (error.attempts > 0).then_some(SOURCE_UNAVAILABLE),
            failure: error.failure,
        }
    }
}

/// One attempt: connect, read the body to the cap, return it.
async fn fetch_once(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    deadline: TokioInstant,
    cancel: &mut Cancellation,
) -> Result<Vec<u8>, FetchError> {
    let setup = |message: String| FetchError {
        failure: Failure {
            stop: Stop::Exited {
                code: None,
                signal: None,
            },
            message,
        },
        attempts: DOWNLOAD_ATTEMPTS,
    };

    let response = tokio::select! {
        response = client.get(url).header("x-source-token", token).send() => response,
        () = tokio::time::sleep_until(deadline) => {
            return Err(FetchError { failure: Failure { stop: Stop::TimedOut, message: "the deadline was reached while fetching the uploaded source".to_owned() }, attempts: 0 });
        }
        _ = cancel.signal.recv() => {
            return Err(FetchError { failure: Failure { stop: Stop::Cancelled, message: "the job was cancelled while fetching the uploaded source".to_owned() }, attempts: 0 });
        }
    };
    let response =
        response.map_err(|err| setup(format!("could not fetch the uploaded source: {err}")))?;

    let mut response = response;
    let status = response.status();
    if !status.is_success() {
        let body = error_body(&mut response, deadline, cancel).await;
        let message = format!("the source download answered {status}: {body}");
        return Err(FetchError {
            failure: Failure {
                stop: Stop::Exited {
                    code: None,
                    signal: None,
                },
                message,
            },
            // A client error is the server saying no to this address and token; a 5xx or 429 is
            // worth another try.
            attempts: if status == reqwest::StatusCode::SERVICE_UNAVAILABLE {
                UNAVAILABLE_ATTEMPTS
            } else if status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                DOWNLOAD_ATTEMPTS
            } else {
                1
            },
        });
    }

    let cap = crate::source_archive::MAX_COMPRESSED_BYTES;
    let mut blob = Vec::new();
    loop {
        let next = tokio::select! {
            chunk = response.chunk() => {
                chunk.map_err(|err| setup(format!("the source download failed mid-body: {err}")))?
            }
            () = tokio::time::sleep_until(deadline) => {
                return Err(FetchError { failure: Failure { stop: Stop::TimedOut, message: "the deadline was reached while reading the uploaded source".to_owned() }, attempts: 0 });
            }
            _ = cancel.signal.recv() => {
                return Err(FetchError { failure: Failure { stop: Stop::Cancelled, message: "the job was cancelled while reading the uploaded source".to_owned() }, attempts: 0 });
            }
        };
        let Some(chunk) = next else { break };
        if blob.len() + chunk.len() > cap {
            return Err(FetchError {
                failure: Failure {
                    stop: Stop::Exited {
                        code: None,
                        signal: None,
                    },
                    message: format!("the uploaded source is over the {cap}-byte cap"),
                },
                attempts: 0,
            });
        }
        blob.extend_from_slice(&chunk);
    }
    if blob.is_empty() {
        return Err(FetchError {
            failure: Failure {
                stop: Stop::Exited {
                    code: None,
                    signal: None,
                },
                message: "the source download returned no bytes".to_owned(),
            },
            attempts: DOWNLOAD_ATTEMPTS,
        });
    }
    Ok(blob)
}

/// Everything a child needs beyond its argv. Grouped so the signatures stay readable and clippy's
/// argument-count lint has nothing to say.
pub(crate) struct ChildCtx<'a> {
    pub(crate) dir: &'a Path,
    pub(crate) target_dir: &'a Path,
    /// Extra environment for this child only (the GitHub App header, currently).
    pub(crate) env: &'a [(&'a str, &'a str)],
    /// Drop `RUSTC_WRAPPER` for this child: the compilation cache is unavailable or already
    /// failed, and a broken cache must never be reported as a verdict about the code.
    pub(crate) no_cache: bool,
}

/// One fixed git command. A non-zero exit is a setup failure carrying the stderr tail.
async fn run_git(
    args: &[&str],
    ctx: &ChildCtx<'_>,
    deadline: TokioInstant,
    cancel: &mut Cancellation,
) -> Result<String, Failure> {
    let outcome = run_child(Mode::Capture, "git", args, ctx, deadline, cancel)
        .await
        .map_err(|err| Failure {
            stop: Stop::Exited {
                code: None,
                signal: None,
            },
            message: format!("git {} could not start: {err}", args.join(" ")),
        })?;
    match outcome.stop {
        Stop::TimedOut | Stop::Cancelled => Err(Failure {
            stop: outcome.stop,
            message: "the job stopped during the git checkout".to_owned(),
        }),
        Stop::Exited { code, signal } if code != Some(0) => Err(Failure {
            stop: Stop::Exited { code, signal },
            message: format!(
                "git {} failed (exit {code:?}): {}",
                args.join(" "),
                tail(&outcome.stderr)
            ),
        }),
        Stop::Exited { .. } => Ok(outcome.stdout),
    }
}

/// Empty the work directory so a retry never inherits files from an earlier attempt.
fn reset_dir(dir: &Path) -> Result<(), Failure> {
    match std::fs::remove_dir_all(dir) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(Failure {
                stop: Stop::Exited {
                    code: None,
                    signal: None,
                },
                message: format!("could not clear {:?}: {err}", dir.display()),
            });
        }
    }
    std::fs::create_dir_all(dir).map_err(|err| Failure {
        stop: Stop::Exited {
            code: None,
            signal: None,
        },
        message: format!("could not create {:?}: {err}", dir.display()),
    })
}

/// The last [`MAX_ERROR_TEXT`] bytes of a child's stderr, lossy-decoded.
fn tail(text: &str) -> String {
    if text.len() <= MAX_ERROR_TEXT {
        return text.trim().to_owned();
    }
    let mut keep = MAX_ERROR_TEXT;
    while keep > 0 && !text.is_char_boundary(text.len() - keep) {
        keep -= 1;
    }
    format!("…{}", &text[text.len() - keep..])
}

/// The cargo target dir for a run: a sibling of the source dir, so two runs never share one and
/// the shell's own `CARGO_TARGET_DIR` (the outer build, in CI) is never reused.
fn target_dir_for(source_dir: &Path) -> PathBuf {
    PathBuf::from(format!("{}.target", source_dir.display()))
}

/// The SQLAlchemy/psycopg v3 spelling of a PostgreSQL URL, derived from the same URL the step is
/// told to use. `postgres://` and `postgresql://` are the same DSN; `SQLAlchemy` needs the driver
/// named, and the estate's driver is psycopg v3 (`postgresql+psycopg://`).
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

/// The memory budgeted for one cargo compile job: the worst measured single-`rustc` peak
/// (`agent-api` codegen at ~6.1 GiB). Two jobs in a 10 GiB VM oversubscribe it and the kernel
/// OOM-kills `rustc`.
const CARGO_JOB_MEMORY_MIB: u64 = 6 * 1024;
/// Most nextest test processes allowed at once. The compile tier's CPU limit is 4, but the kata
/// guest reports 8 CPUs whatever the limit, so nextest's `num-cpus` default would run eight test
/// binaries at once inside a 10 GiB VM.
const MAX_NEXTEST_TEST_THREADS: u8 = 4;

/// The `CARGO_BUILD_JOBS` value for this job: `CODING_RUNNER_CARGO_JOBS` (1..=8, else 1), capped
/// to what the cgroup's memory limit can hold at one [`CARGO_JOB_MEMORY_MIB`] per compile job.
fn cargo_jobs() -> String {
    let configured = configured_cargo_jobs(
        std::env::var(crate::sandbox::CARGO_JOBS_ENV)
            .ok()
            .as_deref(),
    );
    capped_cargo_jobs(configured, postgres::memory_limit_mib()).to_string()
}

/// The configured compile-job count, before the memory cap.
fn configured_cargo_jobs(raw: Option<&str>) -> u8 {
    raw.and_then(crate::sandbox::cargo_jobs_from_env)
        .unwrap_or(crate::sandbox::DEFAULT_CARGO_JOBS)
}

/// Cap compile parallelism so each job keeps [`CARGO_JOB_MEMORY_MIB`] of the VM's memory: a
/// 10 GiB VM admits one job, 12 GiB two. An unreadable limit leaves the configured count alone.
fn capped_cargo_jobs(configured: u8, memory_limit_mib: Option<u64>) -> u8 {
    let Some(limit) = memory_limit_mib else {
        return configured;
    };
    let fit = (limit / CARGO_JOB_MEMORY_MIB).max(1);
    let capped = u64::from(configured).min(fit);
    u8::try_from(capped).unwrap_or(configured).max(1)
}

/// The `CARGO_BUILD_JOBS` value for a raw `CODING_RUNNER_CARGO_JOBS` value: a valid count
/// (1..=8), else one compile job at a time.
#[cfg(test)]
fn cargo_jobs_from(raw: Option<&str>) -> String {
    configured_cargo_jobs(raw).to_string()
}

/// Whether the cgroup's OOM-kill counter advanced between two snapshots. Both must be readable:
/// a missing counter is a hole in the evidence, never a zero.
fn oom_killed_during(before: Option<u64>, after: Option<u64>) -> bool {
    matches!((before, after), (Some(before), Some(after)) if after > before)
}

/// Whether a failed step was killed by `SIGKILL` (the cgroup OOM killer), or is `cargo clippy`
/// exiting 255.
///
/// `rust-clippy` maps a signal-killed inner `cargo check` to `-1 as u8` (255), so the signal
/// itself never reaches this process. Both mean the compiler died — likely OOM — and the client
/// maps the result to infrastructure (exit 3), never a verdict on the code. Any other signal
/// (for example a SIGSEGV in the project's own test binary) stays a normal failed check.
fn is_signal_or_clippy_255_failure(step: &Planned, outcome: Stop) -> bool {
    const SIGKILL: i32 = 9;
    match outcome {
        Stop::Exited { code, signal } => {
            signal == Some(SIGKILL) || (step.name == "cargo clippy" && code == Some(255))
        }
        Stop::TimedOut | Stop::Cancelled => false,
    }
}

/// The repository's own nextest config (`<root>/.config/nextest.toml`), searched from the unit's
/// plan directory up to the job's work directory.
///
/// The runner passes `--config-file` for the `JUnit` report, and that option *replaces* the file
/// nextest would discover. Without the merge the repository's test groups and overrides would be
/// silently dropped — conveyor's serial browser and Redis-loss groups among them.
fn nextest_repo_config(plan_dir: &Path, work_dir: &Path) -> Option<String> {
    let mut dir = plan_dir.to_path_buf();
    loop {
        let candidate = dir.join(".config").join("nextest.toml");
        if candidate.is_file() {
            return std::fs::read_to_string(candidate).ok();
        }
        if dir == work_dir {
            return None;
        }
        match dir.parent() {
            Some(parent) if parent.starts_with(work_dir) => dir = parent.to_path_buf(),
            _ => return None,
        }
    }
}

/// The generated nextest config: the repository's own config when it parses, the `JUnit` report
/// path, and a `test-threads` cap unless the repository already asked for fewer.
fn nextest_config_body(
    repo_config: Option<&str>,
    junit_path: &Path,
    max_test_threads: Option<u8>,
) -> String {
    let mut root = repo_config
        .and_then(|text| toml::from_str::<toml::Value>(text).ok())
        .and_then(|value| value.as_table().cloned())
        .unwrap_or_default();
    if let Some(default) = profile_default(&mut root) {
        if let Some(junit) = child_table(default, "junit") {
            junit.insert(
                "path".to_owned(),
                toml::Value::String(junit_path.display().to_string()),
            );
        }
        if let Some(max) = max_test_threads {
            let current = default
                .get("test-threads")
                .and_then(toml::Value::as_integer);
            let keep = current.is_some_and(|threads| (1..=i64::from(max)).contains(&threads));
            if !keep {
                default.insert(
                    "test-threads".to_owned(),
                    toml::Value::Integer(i64::from(max)),
                );
            }
        }
    }
    toml::to_string(&toml::Value::Table(root)).unwrap_or_else(|_| {
        format!(
            "[profile.default.junit]\npath = {:?}\n",
            junit_path.display().to_string()
        )
    })
}

/// The `profile.default` table of a nextest config, created when absent.
fn profile_default(root: &mut toml::Table) -> Option<&mut toml::Table> {
    let profile = child_table(root, "profile")?;
    child_table(profile, "default")
}

/// One table-valued child of `parent`, created as an empty table when absent or not a table.
fn child_table<'a>(parent: &'a mut toml::Table, key: &str) -> Option<&'a mut toml::Table> {
    if !matches!(parent.get(key), Some(toml::Value::Table(_))) {
        parent.insert(key.to_owned(), toml::Value::Table(toml::Table::new()));
    }
    parent.get_mut(key).and_then(toml::Value::as_table_mut)
}

/// Lower-cased markers of an sccache wrapper failure. A retry without `RUSTC_WRAPPER` bypasses
/// these.
const SCCACHE_FAILURE_MARKERS: &[&str] = &[
    "sccache: error",
    "sccache: fatal",
    "sccache server",
    "failed to start sccache",
    "failed to connect to sccache",
    "connection to sccache",
    "sccache: compile terminated",
    "sccache: compiler killed",
    "sccache: encountered",
];
/// Lower-cased markers of a cargo cache/registry failure (scratch disk, registry download).
/// Infrastructure either way: the compile never got to judge the code.
const CARGO_CACHE_FAILURE_MARKERS: &[&str] = &[
    "error: failed to download from",
    "error: failed to update the registry",
    "failed to create directory `/tmp/cargo",
    "failed to open `/tmp/cargo",
    "failed to write `/tmp/cargo",
    "no space left on device",
];

fn matches_any_marker(output: &str, markers: &[&str]) -> bool {
    let lower = output.to_ascii_lowercase();
    markers.iter().any(|marker| lower.contains(marker))
}

/// Whether the failure is specifically the sccache wrapper, which a retry without the wrapper can
/// bypass.
pub(crate) fn is_sccache_failure(output: &str) -> bool {
    matches_any_marker(output, SCCACHE_FAILURE_MARKERS)
}

/// Whether a failed step's output names a compilation-cache failure (sccache or cargo cache).
/// Such a failure is infrastructure, never a verdict about the code.
pub(crate) fn is_cache_failure(output: &str) -> bool {
    is_sccache_failure(output) || matches_any_marker(output, CARGO_CACHE_FAILURE_MARKERS)
}

/// Whether this image carries `sccache`. Answered once per process: a binary cannot appear
/// midway through a job, and every child would otherwise pay for the check.
fn sccache_available() -> bool {
    static AVAILABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        let mut command = child_env::std_command("sccache", child_env::Profile::RunnerInternal);
        command
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command.status().is_ok_and(|status| status.success())
    })
}

/// Whether the runner-owned sccache server is ready for this job's children.
fn sccache_client_ready() -> bool {
    SCCACHE_SERVER_READY.load(Ordering::Relaxed)
}

/// The bounded cache readiness window from `CODING_CACHE_READY_TIMEOUT_MS`.
fn cache_ready_timeout() -> std::time::Duration {
    cache_ready_timeout_from(std::env::var(CACHE_READY_TIMEOUT_ENV).ok().as_deref())
}

fn cache_ready_timeout_from(raw: Option<&str>) -> std::time::Duration {
    let millis = raw
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_CACHE_READY_TIMEOUT_MS)
        .min(MAX_CACHE_READY_TIMEOUT_MS);
    std::time::Duration::from_millis(millis)
}

/// Probe the loopback cache proxy's `/healthz` until it answers or `ready_by` passes. The probe is
/// bounded by the job deadline and the configured readiness window, and a failed probe simply
/// means the job runs uncached.
async fn cache_proxy_ready(ready_by: TokioInstant) -> bool {
    let Ok(endpoint) = std::env::var("SCCACHE_ENDPOINT") else {
        return false;
    };
    let endpoint = endpoint.trim().trim_end_matches('/');
    if !(endpoint.starts_with("http://") || endpoint.starts_with("https://")) {
        return false;
    }
    let url = format!("{endpoint}/healthz");
    let Ok(client) = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_millis(500))
        .build()
    else {
        return false;
    };
    loop {
        let now = TokioInstant::now();
        if now >= ready_by {
            return false;
        }
        let attempt = (ready_by - now).min(std::time::Duration::from_millis(500));
        let response = tokio::time::timeout(attempt, client.get(&url).send()).await;
        if let Ok(Ok(response)) = response
            && response.status().is_success()
        {
            return true;
        }
        let now = TokioInstant::now();
        if now >= ready_by {
            return false;
        }
        let pause = (ready_by - now).min(std::time::Duration::from_millis(50));
        tokio::time::sleep(pause).await;
    }
}

/// Start the runner-owned sccache server once, when the Pod's environment enables the cache.
///
/// The runner's sccache runs in anonymous S3 mode against the loopback cache proxy; it receives
/// only non-secret client settings and never a storage credential. Before starting it the runner
/// probes the proxy's `/healthz` within the bounded readiness window; an unhealthy proxy means the
/// job runs uncached. The server is the runner's own child, never spawned with a repository-
/// controlled environment.
async fn ensure_sccache_server(deadline: TokioInstant) {
    if sccache_client_ready() {
        return;
    }
    if std::env::var("RUSTC_WRAPPER").ok().as_deref() != Some("sccache") {
        return;
    }
    let ready_by = deadline.min(TokioInstant::now() + cache_ready_timeout());
    if !cache_proxy_ready(ready_by).await {
        println!("== cache: cache proxy is not ready; running without the compilation cache");
        return;
    }
    if !sccache_available() {
        println!("== cache: sccache is not installed; running without the compilation cache");
        return;
    }
    let mut command = child_env::tokio_command("sccache", child_env::Profile::RunnerInternal);
    command
        .arg("--start-server")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    for (key, value) in child_env::sccache_server_environment() {
        command.env(key, value);
    }
    let limit = ready_by;
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            println!(
                "== cache: sccache server could not start ({error}); running without the \
                 compilation cache"
            );
            return;
        }
    };
    let status = tokio::select! {
        status = child.wait() => status,
        () = tokio::time::sleep_until(limit) => {
            let _ = child.start_kill();
            let _ = child.wait().await;
            println!(
                "== cache: the sccache server did not start before the deadline; running without \
                 the compilation cache"
            );
            return;
        }
    };
    match status {
        Ok(status) if status.success() => {
            SCCACHE_SERVER_READY.store(true, Ordering::Relaxed);
            println!(
                "== cache: sccache server started on 127.0.0.1:{}",
                child_env::SCCACHE_SERVER_PORT
            );
        }
        Ok(status) => println!(
            "== cache: sccache server failed to start ({status}); running without the \
             compilation cache"
        ),
        Err(error) => println!(
            "== cache: sccache server failed ({error}); running without the compilation cache"
        ),
    }
}

/// What sccache reports for this job, when it is present and its output parses.
///
/// Never an error: the cache cannot change a verdict, so every failure here is `None`.
async fn sccache_stats() -> Option<CacheStats> {
    if !sccache_client_ready() || !sccache_available() {
        return None;
    }
    let mut command = child_env::tokio_command("sccache", child_env::Profile::RunnerInternal);
    command
        .args(["--show-stats", "--stats-format=json"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    for (key, value) in child_env::sccache_client_environment() {
        command.env(key, value);
    }
    let output = tokio::time::timeout(SCCACHE_STATS_TIMEOUT, command.output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_sccache_stats(&String::from_utf8_lossy(&output.stdout))
}

/// One counter from sccache's stats document.
///
/// sccache 0.19 serialises `cache_hits`, `cache_misses` and `cache_errors` as `PerLanguageCount`
/// (`{"counts": {"Rust": 12}}`); older releases used a plain number. Both are accepted, and a shape
/// that is neither is `None` rather than a zero that reads like a real measurement. A missing
/// `cache_errors` means no errors were reported, so it defaults to zero.
fn counter(stats: &serde_json::Value, key: &str) -> Option<u64> {
    match stats.get(key)? {
        serde_json::Value::Number(number) => number.as_u64(),
        serde_json::Value::Object(_) => Some(
            stats.get(key)?["counts"]
                .as_object()?
                .values()
                .filter_map(serde_json::Value::as_u64)
                .sum(),
        ),
        _ => None,
    }
}

fn parse_sccache_stats(raw: &str) -> Option<CacheStats> {
    let doc: serde_json::Value = serde_json::from_str(raw.trim()).ok()?;
    let stats = doc.get("stats").unwrap_or(&doc);
    Some(CacheStats {
        hits: counter(stats, "cache_hits")?,
        misses: counter(stats, "cache_misses")?,
        errors: counter(stats, "cache_errors").unwrap_or(0),
    })
}

/// Run one child under the job deadline and SIGTERM.
// reason: spawn, tee/capture, and the three stop conditions must be read together.
#[allow(clippy::too_many_lines)]
pub(crate) async fn run_child(
    mode: Mode,
    program: &str,
    args: &[&str],
    ctx: &ChildCtx<'_>,
    deadline: TokioInstant,
    cancel: &mut Cancellation,
) -> std::io::Result<Outcome> {
    let mut command = child_env::tokio_command(program, child_env::Profile::RepositoryCode);
    command
        .args(args)
        .current_dir(ctx.dir)
        .stdin(Stdio::null())
        .env("CARGO_TERM_COLOR", "never")
        .env("CARGO_TARGET_DIR", ctx.target_dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        // ONE compile job at a time unless the worker set `CODING_RUNNER_CARGO_JOBS` (1..=8). The
        // guest reports 8 CPUs to cargo regardless of the CPU limit — so without a bound cargo
        // would run eight rustc processes. Measured 2026-11-19 on `agent` under the 6 GiB guest:
        // the heaviest crate needs most of the VM by itself (`sccache: Compile terminated by
        // signal 9` even with two jobs), while every other crate comes from sccache (886 hits, 0
        // misses). The VM now boots at 15 GiB with a 16 GiB limit (`sandbox::resources_for`), so
        // the worker may raise the count for repos whose crates fit two at a time — never for
        // every repo at once without measuring the memory.
        .env("CARGO_BUILD_JOBS", cargo_jobs())
        // CI's rust job sets these; without them every dev/test-profile artifact carries DWARF,
        // which is what makes a target directory multi-gigabyte. The gate exists to reproduce
        // CI's verdict, so it builds the way CI builds. `TEST` is pinned separately because a
        // tree may pin its own test profile and the test profile does not always inherit dev.
        .env("CARGO_PROFILE_DEV_DEBUG", "0")
        .env("CARGO_PROFILE_TEST_DEBUG", "0")
        // Incremental artefacts are a large share of a fresh target dir and are never reused in
        // a one-job Pod; CI disables them for the same reason.
        .env("CARGO_INCREMENTAL", "0")
        // Bound rustc's backend (codegen) parallelism: the kata guest reports 8 CPUs whatever
        // the CPU limit, and `--jobs-backend` defaults to that count. On the conveyor tree
        // (347k lines in `crates/actions`) the 8-way codegen OOM-killed the guest at the 16 GiB
        // tier (job ead84e60, 2026-12-29) while CI builds the same workspace on a 4-vCPU 16 GB
        // runner; 4 matches the CPU limit and the CI runner. `--jobs-backend` is an unstable
        // flag, so the child needs RUSTC_BOOTSTRAP=1 and -Z unstable-options.
        .env("RUSTC_BOOTSTRAP", "1")
        .env("RUSTFLAGS", "-Z unstable-options --jobs-backend=4")
        .kill_on_drop(true);
    // A cache that cannot work must never fail a check. Children receive the wrapper only when
    // the runner-owned server started; a step retried after a cache failure drops it too
    // (`ctx.no_cache`), and a no-cache job never starts the server at all. They get the local
    // server port and never the cache backend settings or credentials, which stay in the
    // runner process and its server.
    if !ctx.no_cache && sccache_client_ready() {
        command
            .env("RUSTC_WRAPPER", "sccache")
            .env(
                child_env::SCCACHE_SERVER_PORT_ENV,
                child_env::SCCACHE_SERVER_PORT.to_string(),
            )
            .env(child_env::SCCACHE_IGNORE_SERVER_IO_ERROR_ENV, "1");
    }
    // A JS/TS tree's installed dependencies put their CLIs in `node_modules/.bin`, as npm scripts
    // expect; prepend it to the inherited PATH (which carries the image's global binaries) for
    // every child whose tree has one.
    let node_bin = ctx.dir.join("node_modules").join(".bin");
    if node_bin.is_dir() {
        let inherited = std::env::var_os("PATH").unwrap_or_default();
        let paths = std::iter::once(node_bin).chain(std::env::split_paths(&inherited));
        if let Ok(joined) = std::env::join_paths(paths) {
            command.env("PATH", joined);
        }
    }
    for (key, value) in ctx.env {
        command.env(key, value);
    }
    match mode {
        Mode::Stream => {
            // Tee: the child's output still goes to the Pod log, and a bounded copy travels back
            // in the result so a failing check carries its own diagnostics.
            command.stdout(Stdio::piped()).stderr(Stdio::piped());
            let mut child = command.spawn()?;
            let buffer = OutputBuffer::new(MAX_CHECK_OUTPUT_BYTES);
            let out_capture = FirstErrorCapture::new();
            let err_capture = FirstErrorCapture::new();
            let out = child.stdout.take().map(|stdout| {
                tokio::spawn(pump(
                    stdout,
                    tokio::io::stdout(),
                    buffer.clone(),
                    out_capture.clone(),
                ))
            });
            let err = child.stderr.take().map(|stderr| {
                tokio::spawn(pump(
                    stderr,
                    tokio::io::stderr(),
                    buffer.clone(),
                    err_capture.clone(),
                ))
            });
            let stop = tokio::select! {
                status = child.wait() => Stop::from_status(status?),
                () = tokio::time::sleep_until(deadline) => {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                    Stop::TimedOut
                }
                _ = cancel.signal.recv() => {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                    Stop::Cancelled
                }
            };
            // The pipes close when the child is gone, so both pumps end on their own — unless a
            // grandchild inherited the pipe and outlived the child (a test that leaks a process).
            // Then the pump would never see EOF and this await would hang the whole job: bound it
            // and let the orphan go rather than lose the result line.
            for mut task in [out, err].into_iter().flatten() {
                if tokio::time::timeout(PUMP_GRACE, &mut task).await.is_err() {
                    task.abort();
                }
            }
            let (tail, tail_truncated) = buffer.snapshot_info();
            Ok(Outcome {
                stop,
                stdout: String::new(),
                stderr: String::new(),
                tail,
                tail_truncated,
                first_error: combine_first_error(&err_capture, &out_capture),
                truncated: false,
                stdout_truncated: false,
                stderr_truncated: false,
            })
        }
        Mode::StreamCapture => {
            command.stdout(Stdio::piped()).stderr(Stdio::piped());
            let mut child = command.spawn()?;
            let buffer = OutputBuffer::new(MAX_CHECK_OUTPUT_BYTES);
            let captured = CaptureBuffer::new(REPORT_CAPTURE_CAP);
            let out_capture = FirstErrorCapture::new();
            let err_capture = FirstErrorCapture::new();
            let out = child.stdout.take().map(|stdout| {
                tokio::spawn(pump_captured(
                    stdout,
                    tokio::io::stdout(),
                    buffer.clone(),
                    captured.clone(),
                    out_capture.clone(),
                ))
            });
            let err = child.stderr.take().map(|stderr| {
                tokio::spawn(pump(
                    stderr,
                    tokio::io::stderr(),
                    buffer.clone(),
                    err_capture.clone(),
                ))
            });
            let stop = tokio::select! {
                status = child.wait() => Stop::from_status(status?),
                () = tokio::time::sleep_until(deadline) => {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                    Stop::TimedOut
                }
                _ = cancel.signal.recv() => {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                    Stop::Cancelled
                }
            };
            for mut task in [out, err].into_iter().flatten() {
                if tokio::time::timeout(PUMP_GRACE, &mut task).await.is_err() {
                    task.abort();
                }
            }
            let (stdout, truncated) = captured.snapshot();
            let (tail, tail_truncated) = buffer.snapshot_info();
            Ok(Outcome {
                stop,
                stdout,
                stderr: String::new(),
                tail,
                tail_truncated,
                first_error: combine_first_error(&err_capture, &out_capture),
                truncated,
                stdout_truncated: false,
                stderr_truncated: false,
            })
        }
        Mode::Capture => {
            command.stdout(Stdio::piped()).stderr(Stdio::piped());
            let output = tokio::select! {
                output = command.output() => output?,
                () = tokio::time::sleep_until(deadline) => {
                    return Ok(Outcome {
                        stop: Stop::TimedOut,
                        stdout: String::new(),
                        stderr: String::new(),
                        tail: String::new(),
                        tail_truncated: false,
                        first_error: None,
                        truncated: false,
                        stdout_truncated: false,
                        stderr_truncated: false,
                    });
                }
                _ = cancel.signal.recv() => {
                    return Ok(Outcome {
                        stop: Stop::Cancelled,
                        stdout: String::new(),
                        stderr: String::new(),
                        tail: String::new(),
                        tail_truncated: false,
                        first_error: None,
                        truncated: false,
                        stdout_truncated: false,
                        stderr_truncated: false,
                    });
                }
            };
            Ok(Outcome {
                stop: Stop::from_status(output.status),
                stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
                tail: String::new(),
                tail_truncated: false,
                first_error: None,
                truncated: false,
                stdout_truncated: false,
                stderr_truncated: false,
            })
        }
        Mode::Report => {
            // A scanner report is JSON on stdout and can be large (clippy emits one object per
            // diagnostic *and* per artifact). `command.output()` is unbounded, so a hostile or
            // noisy tree could exhaust the VM before the report is parsed. Read at most
            // `REPORT_CAPTURE_CAP` bytes, keep draining the pipe, and mark the truncation.
            command.stdout(Stdio::piped()).stderr(Stdio::piped());
            let mut child = command.spawn()?;
            let mut pipe = child.stdout.take().ok_or_else(|| {
                std::io::Error::other("the scanner's stdout pipe was not created")
            })?;
            let stderr = child.stderr.take();
            let errbuf = OutputBuffer::new(MAX_CHECK_OUTPUT_BYTES);
            let err_capture = FirstErrorCapture::new();
            let err_task = stderr.map(|stderr| {
                tokio::spawn(pump(
                    stderr,
                    tokio::io::sink(),
                    errbuf.clone(),
                    err_capture.clone(),
                ))
            });
            let mut out: Vec<u8> = Vec::new();
            let mut truncated = false;
            let mut chunk = vec![0u8; 64 * 1024];
            let stop = loop {
                tokio::select! {
                    read = pipe.read(&mut chunk) => {
                        match read? {
                            0 => {
                                let status = child.wait().await?;
                                break Stop::from_status(status);
                            }
                            n => {
                                let room = REPORT_CAPTURE_CAP.saturating_sub(out.len());
                                let take = n.min(room);
                                out.extend_from_slice(&chunk[..take]);
                                if take < n {
                                    truncated = true;
                                }
                            }
                        }
                    }
                    () = tokio::time::sleep_until(deadline) => {
                        let _ = child.start_kill();
                        let _ = child.wait().await;
                        break Stop::TimedOut;
                    }
                    _ = cancel.signal.recv() => {
                        let _ = child.start_kill();
                        let _ = child.wait().await;
                        break Stop::Cancelled;
                    }
                }
            };
            if let Some(mut task) = err_task
                && tokio::time::timeout(PUMP_GRACE, &mut task).await.is_err()
            {
                task.abort();
            }
            let (tail, tail_truncated) = errbuf.snapshot_info();
            Ok(Outcome {
                stop,
                stdout: String::from_utf8_lossy(&out).into_owned(),
                stderr: String::new(),
                tail,
                tail_truncated,
                first_error: err_capture
                    .captured_error()
                    .or_else(|| err_capture.head_excerpt()),
                truncated,
                stdout_truncated: truncated,
                stderr_truncated: false,
            })
        }
        Mode::Bounded {
            stdout_cap,
            stderr_cap,
            stream,
        } => {
            command.stdout(Stdio::piped()).stderr(Stdio::piped());
            let mut child = command.spawn()?;
            let out_buffer = BoundedCapture::new(stdout_cap);
            let err_buffer = BoundedCapture::new(stderr_cap);
            let out = child.stdout.take().map(|stdout| {
                let sink = stream.then(tokio::io::stdout);
                tokio::spawn(pump_bounded(stdout, sink, out_buffer.clone()))
            });
            let err = child.stderr.take().map(|stderr| {
                let sink = stream.then(tokio::io::stderr);
                tokio::spawn(pump_bounded(stderr, sink, err_buffer.clone()))
            });
            let stop = tokio::select! {
                status = child.wait() => Stop::from_status(status?),
                () = tokio::time::sleep_until(deadline) => {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                    Stop::TimedOut
                }
                _ = cancel.signal.recv() => {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                    Stop::Cancelled
                }
            };
            for mut task in [out, err].into_iter().flatten() {
                if tokio::time::timeout(PUMP_GRACE, &mut task).await.is_err() {
                    task.abort();
                }
            }
            let (stdout, stdout_truncated) = out_buffer.snapshot();
            let (stderr, stderr_truncated) = err_buffer.snapshot();
            Ok(Outcome {
                stop,
                stdout,
                stderr,
                tail: String::new(),
                tail_truncated: false,
                first_error: None,
                truncated: stdout_truncated || stderr_truncated,
                stdout_truncated,
                stderr_truncated,
            })
        }
    }
}

/// A bounded tail of a streamed child's output: the last `cap` bytes, across both streams.
#[derive(Clone)]
struct OutputBuffer {
    inner: Arc<Mutex<OutputBufferInner>>,
    cap: usize,
}

struct OutputBufferInner {
    bytes: VecDeque<u8>,
    /// Some byte was dropped because the cap was exceeded.
    truncated: bool,
}

impl OutputBuffer {
    fn new(cap: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(OutputBufferInner {
                bytes: VecDeque::with_capacity(cap),
                truncated: false,
            })),
            cap,
        }
    }

    fn push(&self, chunk: &[u8]) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        inner.bytes.extend(chunk.iter().copied());
        while inner.bytes.len() > self.cap {
            // Dropping the oldest bytes may split a UTF-8 sequence at the front; the tail is
            // decoded lossily, so a replacement character there is expected and harmless.
            let excess = inner.bytes.len() - self.cap;
            inner.bytes.drain(..excess);
            inner.truncated = true;
        }
    }

    /// The bounded tail and whether earlier bytes were dropped.
    fn snapshot_info(&self) -> (String, bool) {
        let Ok(inner) = self.inner.lock() else {
            return (String::new(), false);
        };
        let bytes: Vec<u8> = inner.bytes.iter().copied().collect();
        (
            String::from_utf8_lossy(&bytes).into_owned(),
            inner.truncated,
        )
    }
}

/// Lower-cased markers that make a line an error line (rustc/cargo, nextest, pytest, ...).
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
    "sccache:",
];
/// A single line longer than this is not scanned for error markers past its head.
const MAX_ERROR_SCAN_LINE_BYTES: usize = 2048;

/// Whether one output line looks like an error line.
fn is_error_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    ERROR_LINE_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

/// Captures the first error lines of one child stream as they arrive, bounded at
/// [`MAX_FIRST_ERROR_BYTES`], so the beginning of a large log survives when the tail buffer
/// drops it. The head is kept as a fallback when no error line matches.
#[derive(Clone)]
struct FirstErrorCapture {
    inner: Arc<Mutex<FirstErrorInner>>,
}

struct FirstErrorInner {
    pending: Vec<u8>,
    head: Vec<u8>,
    captured: Vec<u8>,
    capturing: bool,
    done: bool,
}

impl FirstErrorCapture {
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(FirstErrorInner {
                pending: Vec::new(),
                head: Vec::new(),
                captured: Vec::new(),
                capturing: false,
                done: false,
            })),
        }
    }

    fn push(&self, chunk: &[u8]) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        for &byte in chunk {
            if inner.head.len() < MAX_FIRST_ERROR_BYTES {
                inner.head.push(byte);
            }
            if inner.done {
                continue;
            }
            if byte == b'\n' {
                let line = String::from_utf8_lossy(&inner.pending).into_owned();
                inner.pending.clear();
                if !inner.capturing && is_error_line(&line) {
                    inner.capturing = true;
                }
                if inner.capturing {
                    inner.captured.extend_from_slice(line.as_bytes());
                    inner.captured.push(b'\n');
                    if inner.captured.len() >= MAX_FIRST_ERROR_BYTES {
                        inner.captured.truncate(MAX_FIRST_ERROR_BYTES);
                        inner.done = true;
                    }
                }
            } else if inner.pending.len() < MAX_ERROR_SCAN_LINE_BYTES {
                inner.pending.push(byte);
            }
        }
    }

    /// The first error lines captured from the stream, if an error line matched.
    fn captured_error(&self) -> Option<String> {
        let Ok(inner) = self.inner.lock() else {
            return None;
        };
        if inner.captured.is_empty() {
            return None;
        }
        Some(String::from_utf8_lossy(&inner.captured).into_owned())
    }

    /// The first bytes of the stream, used when no error line matched.
    fn head_excerpt(&self) -> Option<String> {
        let Ok(inner) = self.inner.lock() else {
            return None;
        };
        if inner.head.is_empty() {
            return None;
        }
        Some(String::from_utf8_lossy(&inner.head).into_owned())
    }
}

/// Prefer the stderr first error, then stdout's, then the stderr head, then stdout's.
fn combine_first_error(stderr: &FirstErrorCapture, stdout: &FirstErrorCapture) -> Option<String> {
    stderr
        .captured_error()
        .or_else(|| stdout.captured_error())
        .or_else(|| stderr.head_excerpt())
        .or_else(|| stdout.head_excerpt())
}

/// A bounded capture of one child stream: keeps the first `cap` bytes and drains the rest.
#[derive(Clone)]
struct BoundedCapture {
    inner: Arc<Mutex<BoundedInner>>,
}

struct BoundedInner {
    bytes: Vec<u8>,
    cap: usize,
    truncated: bool,
}

impl BoundedCapture {
    fn new(cap: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(BoundedInner {
                bytes: Vec::new(),
                cap,
                truncated: false,
            })),
        }
    }

    fn push(&self, chunk: &[u8]) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let room = inner.cap.saturating_sub(inner.bytes.len());
        let take = chunk.len().min(room);
        inner.bytes.extend_from_slice(&chunk[..take]);
        if take < chunk.len() {
            inner.truncated = true;
        }
    }

    fn snapshot(&self) -> (String, bool) {
        let Ok(inner) = self.inner.lock() else {
            return (String::new(), false);
        };
        (
            String::from_utf8_lossy(&inner.bytes).into_owned(),
            inner.truncated,
        )
    }
}

/// Drain one child stream into a [`BoundedCapture`], and all of it into `sink` when there is one,
/// until the pipe closes.
///
/// Output that ends without a newline gets one in `sink`: the runner's result line follows on the
/// same stream and must start a line of its own.
async fn pump_bounded<R, W>(mut reader: R, mut sink: Option<W>, capture: BoundedCapture)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut chunk = vec![0u8; 8192];
    let mut line_open = false;
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                let bytes = &chunk[..read];
                capture.push(bytes);
                if let Some(sink) = sink.as_mut() {
                    let _ = sink.write_all(bytes).await;
                    let _ = sink.flush().await;
                }
                line_open = !bytes.ends_with(b"\n");
            }
        }
    }
    if line_open && let Some(sink) = sink.as_mut() {
        let _ = sink.write_all(b"\n").await;
        let _ = sink.flush().await;
    }
}

/// A bounded head buffer for a child's stdout (structured test output).
#[derive(Clone)]
struct CaptureBuffer {
    inner: Arc<Mutex<(Vec<u8>, bool)>>,
    cap: usize,
}

impl CaptureBuffer {
    fn new(cap: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new((Vec::new(), false))),
            cap,
        }
    }

    fn push(&self, chunk: &[u8]) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let (bytes, truncated) = &mut *inner;
        let room = self.cap.saturating_sub(bytes.len());
        let take = chunk.len().min(room);
        bytes.extend_from_slice(&chunk[..take]);
        if take < chunk.len() {
            *truncated = true;
        }
    }

    fn snapshot(&self) -> (String, bool) {
        let Ok(inner) = self.inner.lock() else {
            return (String::new(), false);
        };
        let (bytes, truncated) = &*inner;
        (String::from_utf8_lossy(bytes).into_owned(), *truncated)
    }
}

/// Copy stdout to `sink`, the shared tail buffer, the bounded head capture and the first-error
/// capture.
async fn pump_captured<R, W>(
    mut reader: R,
    mut sink: W,
    buffer: OutputBuffer,
    captured: CaptureBuffer,
    first_error: FirstErrorCapture,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut chunk = vec![0u8; 8192];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                let _ = sink.write_all(&chunk[..read]).await;
                let _ = sink.flush().await;
                buffer.push(&chunk[..read]);
                captured.push(&chunk[..read]);
                first_error.push(&chunk[..read]);
            }
        }
    }
}

/// Copy one child stream to `sink`, the shared tail buffer and the first-error capture until
/// the pipe closes.
async fn pump<R, W>(
    mut reader: R,
    mut sink: W,
    buffer: OutputBuffer,
    first_error: FirstErrorCapture,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut chunk = vec![0u8; 8192];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                let _ = sink.write_all(&chunk[..read]).await;
                let _ = sink.flush().await;
                buffer.push(&chunk[..read]);
                first_error.push(&chunk[..read]);
            }
        }
    }
}

/// The default work directory, so callers can print it.
#[must_use]
pub fn default_source_dir() -> PathBuf {
    PathBuf::from(SOURCE_DIR)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::result::{
        AnalysisReport, DuplicationReport, FamilyReport, FamilyStatus, Findings,
        OUTPUT_TRUNCATED_MARKER,
    };

    #[tokio::test]
    async fn bounded_output_is_streamed_whole_and_leaves_the_line_closed() {
        for (output, streamed) in [("abcdef", "abcdef\n"), ("abc\n", "abc\n"), ("", "")] {
            let capture = BoundedCapture::new(3);
            let mut log = Vec::new();
            pump_bounded(output.as_bytes(), Some(&mut log), capture.clone()).await;
            assert_eq!(String::from_utf8_lossy(&log), streamed);
            let (kept, truncated) = capture.snapshot();
            assert_eq!(kept, output.chars().take(3).collect::<String>());
            assert_eq!(truncated, output.len() > 3);
        }
    }

    #[test]
    fn ps2_a_job_that_stops_during_the_selection_check_does_not_run_its_plan() {
        let status = |stop| stopped_in_selection(stop).map(|(status, _)| status);
        assert_eq!(status(Stop::Cancelled), Some(Status::Cancelled));
        assert_eq!(status(Stop::TimedOut), Some(Status::Timeout));
        let failed = Stop::Exited {
            code: Some(101),
            signal: None,
        };
        assert_eq!(status(failed), None, "the plan reports it");
    }

    #[test]
    fn a_fetch_waits_longer_than_a_lease_for_the_next_worker() {
        let total: std::time::Duration = (1..UNAVAILABLE_ATTEMPTS).map(download_wait).sum();
        // The lease (60 s), the check for expired leases (30 s), and time to pack the tree.
        assert!(total >= std::time::Duration::from_secs(150), "{total:?}");
        assert!(total <= std::time::Duration::from_secs(180), "{total:?}");
        assert_eq!(download_wait(1), DOWNLOAD_BACKOFF);
        assert_eq!(download_wait(u32::MAX), DOWNLOAD_MAX_WAIT);
    }

    #[test]
    fn cargo_jobs_defaults_to_one_and_honours_a_valid_count() {
        assert_eq!(cargo_jobs_from(None), "1");
        assert_eq!(cargo_jobs_from(Some("1")), "1");
        assert_eq!(cargo_jobs_from(Some("2")), "2");
        assert_eq!(cargo_jobs_from(Some(" 4 ")), "4");
        assert_eq!(cargo_jobs_from(Some("0")), "1");
        assert_eq!(cargo_jobs_from(Some("9")), "1");
        assert_eq!(cargo_jobs_from(Some("two")), "1");
    }

    #[test]
    fn cargo_jobs_are_capped_by_the_cgroup_memory_limit() {
        // 10 GiB (the compile tier) holds one 6 GiB compile job, whatever CODING_RUNNER_CARGO_JOBS
        // says: two jobs were measured to OOM the kata VM.
        assert_eq!(capped_cargo_jobs(2, Some(10_240)), 1);
        assert_eq!(capped_cargo_jobs(8, Some(10_240)), 1);
        assert_eq!(capped_cargo_jobs(1, Some(10_240)), 1);
        // 12 GiB admits two; a tiny limit still admits one; an unreadable limit leaves the
        // configured count unchanged rather than pretending to know the memory.
        assert_eq!(capped_cargo_jobs(2, Some(12_288)), 2);
        assert_eq!(capped_cargo_jobs(4, Some(24_576)), 4);
        assert_eq!(capped_cargo_jobs(2, Some(512)), 1);
        assert_eq!(capped_cargo_jobs(2, None), 2);
    }

    #[test]
    fn a_new_oom_kill_during_a_step_is_detected_from_the_cgroup_counter() {
        assert!(oom_killed_during(Some(0), Some(1)));
        assert!(oom_killed_during(Some(2), Some(8)));
        assert!(
            !oom_killed_during(Some(1), Some(1)),
            "an unchanged counter is not a kill"
        );
        assert!(
            !oom_killed_during(None, Some(1)),
            "a missing before snapshot is not evidence"
        );
        assert!(
            !oom_killed_during(Some(1), None),
            "a missing after snapshot is not evidence"
        );
    }

    #[test]
    fn a_signal_kill_or_clippy_255_is_a_killed_compiler() {
        let planned = |name: &'static str| Planned {
            name,
            program: "cargo",
            args: &[],
            needs_database: false,
            needs_redis: false,
            capture_stdout: false,
            fail_on_stdout: false,
        };
        let clippy = planned("cargo clippy");
        let test = planned("cargo nextest");
        let killed = Stop::Exited {
            code: None,
            signal: Some(9),
        };
        let clippy_255 = Stop::Exited {
            code: Some(255),
            signal: None,
        };
        assert!(is_signal_or_clippy_255_failure(&clippy, killed));
        assert!(is_signal_or_clippy_255_failure(&test, killed));
        assert!(is_signal_or_clippy_255_failure(&clippy, clippy_255));
        assert!(
            !is_signal_or_clippy_255_failure(&test, clippy_255),
            "exit 255 is only clippy's signal-mapping convention"
        );
        assert!(!is_signal_or_clippy_255_failure(
            &clippy,
            Stop::Exited {
                code: Some(101),
                signal: None,
            }
        ));
        let segfault = Stop::Exited {
            code: None,
            signal: Some(11),
        };
        assert!(
            !is_signal_or_clippy_255_failure(&test, segfault),
            "a SIGSEGV in the project's own test binary is a failed check, not a killed compiler"
        );
        assert!(
            !is_signal_or_clippy_255_failure(&clippy, segfault),
            "only SIGKILL (the OOM killer) is attributed to memory"
        );
        assert!(!is_signal_or_clippy_255_failure(&clippy, Stop::TimedOut));
        assert!(!is_signal_or_clippy_255_failure(&clippy, Stop::Cancelled));
    }

    #[test]
    fn nextest_config_keeps_the_repository_test_groups_and_bounds_threads() {
        let repo = r"
[test-groups.serial-browser]
max-threads = 1

[[profile.default.overrides]]
filter = 'package(conveyor-media) & test(/browser/)'
test-group = 'serial-browser'

[profile.default]
test-threads = 16
";
        let path = Path::new("/tmp/nextest.xml");
        let body = nextest_config_body(Some(repo), path, Some(MAX_NEXTEST_TEST_THREADS));
        let parsed: toml::Value = toml::from_str(&body).expect("valid TOML");
        let default = parsed
            .get("profile")
            .and_then(|profile| profile.get("default"))
            .expect("profile.default");
        assert_eq!(
            parsed
                .get("test-groups")
                .and_then(|groups| groups.get("serial-browser"))
                .and_then(|group| group.get("max-threads"))
                .and_then(toml::Value::as_integer),
            Some(1),
            "the repository's serial groups survive the generated config: {body}"
        );
        assert_eq!(
            default
                .get("overrides")
                .and_then(toml::Value::as_array)
                .and_then(|entries| entries.first())
                .and_then(|entry| entry.get("test-group"))
                .and_then(toml::Value::as_str),
            Some("serial-browser"),
            "the repository's overrides survive: {body}"
        );
        assert_eq!(
            default
                .get("test-threads")
                .and_then(toml::Value::as_integer),
            Some(4),
            "a higher repository test-threads value is capped: {body}"
        );
        assert_eq!(
            default
                .get("junit")
                .and_then(|junit| junit.get("path"))
                .and_then(toml::Value::as_str),
            Some("/tmp/nextest.xml")
        );

        // A repository that already asked for fewer threads keeps its value.
        let quiet =
            nextest_config_body(Some("[profile.default]\ntest-threads = 1\n"), path, Some(4));
        let parsed: toml::Value = toml::from_str(&quiet).expect("valid TOML");
        assert_eq!(
            parsed
                .get("profile")
                .and_then(|profile| profile.get("default"))
                .and_then(|default| default.get("test-threads"))
                .and_then(toml::Value::as_integer),
            Some(1)
        );

        // No repository config: the base config is still valid and carries the cap and JUnit path.
        let bare = nextest_config_body(None, path, Some(4));
        let parsed: toml::Value = toml::from_str(&bare).expect("valid TOML");
        let default = parsed
            .get("profile")
            .and_then(|profile| profile.get("default"))
            .expect("profile.default");
        assert_eq!(
            default
                .get("test-threads")
                .and_then(toml::Value::as_integer),
            Some(4)
        );
        assert_eq!(
            default
                .get("junit")
                .and_then(|junit| junit.get("path"))
                .and_then(toml::Value::as_str),
            Some("/tmp/nextest.xml")
        );
    }

    #[test]
    fn a_job_with_zero_checks_and_zero_executed_tests_is_never_a_pass() {
        let empty = finish(RunnerResult::new(Status::Succeeded, ""));
        assert_eq!(empty.status, Status::Unsupported, "{empty:?}");
        assert_eq!(empty.summary, "no checks ran");
        assert_eq!(
            test_step_status(false, true, 0),
            CheckStatus::Unavailable,
            "a report with zero executed tests is not a pass"
        );
        assert_eq!(test_step_status(false, true, 3), CheckStatus::Passed);
        assert_eq!(test_step_status(true, true, 0), CheckStatus::Failed);
        assert_eq!(
            test_step_status(false, false, 0),
            CheckStatus::Passed,
            "a non-test step with no test report keeps its exit-code verdict"
        );
    }

    #[test]
    fn cache_ready_timeout_is_defaulted_capped_and_positive() {
        assert_eq!(
            cache_ready_timeout_from(None),
            std::time::Duration::from_millis(DEFAULT_CACHE_READY_TIMEOUT_MS)
        );
        assert_eq!(
            cache_ready_timeout_from(Some("not-a-number")),
            std::time::Duration::from_millis(DEFAULT_CACHE_READY_TIMEOUT_MS)
        );
        assert_eq!(
            cache_ready_timeout_from(Some("0")),
            std::time::Duration::from_millis(DEFAULT_CACHE_READY_TIMEOUT_MS)
        );
        assert_eq!(
            cache_ready_timeout_from(Some("250")),
            std::time::Duration::from_millis(250)
        );
        assert_eq!(
            cache_ready_timeout_from(Some("999999")),
            std::time::Duration::from_millis(MAX_CACHE_READY_TIMEOUT_MS)
        );
    }

    #[test]
    fn compilation_cache_failures_are_classified_as_infrastructure() {
        for output in [
            "sccache: error: Server sent an error: connection refused\n",
            "sccache: error: failed to connect to the sccache server\n",
            "sccache: Compile terminated by signal 9\n",
            "sccache: Compiler killed by signal 9\n",
            "sccache: encountered an I/O error\n",
            "error: failed to download from `https://index.crates.io/...`\n",
            "error: failed to update the registry\n",
            "error: No space left on device (os error 28)\n",
        ] {
            assert!(
                is_cache_failure(output),
                "{output:?} must be a cache failure"
            );
        }
        assert!(
            is_sccache_failure("sccache: error: Server sent an error\n"),
            "the sccache wrapper failure is retryable without the wrapper"
        );
        assert!(
            is_sccache_failure("sccache: Compiler killed by signal 9\n"),
            "a killed compiler through sccache is a wrapper failure"
        );
        assert!(
            is_sccache_failure("sccache: encountered an I/O error\n"),
            "an sccache encountered line is a wrapper failure"
        );
        assert!(
            is_error_line("sccache: Compile terminated by signal 9"),
            "an sccache line starts first-error capture before the compiler's own error"
        );
        assert!(
            !is_sccache_failure("error: failed to download from `https://index.crates.io/`\n"),
            "a cargo registry failure is not an sccache wrapper failure"
        );
        // A real compile error is never a cache failure.
        for output in [
            "error[E0425]: cannot find value `x` in this scope\n",
            "error: could not compile `sample` (lib) due to 1 previous error\n",
            "test result: FAILED. 1 passed; 1 failed\n",
        ] {
            assert!(
                !is_cache_failure(output),
                "{output:?} is a verdict about the code, not a cache failure"
            );
        }
    }

    #[test]
    fn the_first_error_is_captured_when_the_tail_drops_the_beginning() {
        let tail = OutputBuffer::new(64);
        let capture = FirstErrorCapture::new();
        let chunks: [&[u8]; 4] = [
            b"Compiling many crates\n",
            b"error[E0433]: failed to resolve: use of undeclared crate `foo`\n",
            b"  --> src/lib.rs:3:5\n",
            b"this line is long enough to push the earlier bytes out of the tail buffer\n",
        ];
        for chunk in chunks {
            tail.push(chunk);
            capture.push(chunk);
        }
        let (tail_text, truncated) = tail.snapshot_info();
        assert!(truncated, "the 64-byte tail dropped earlier output");
        assert!(
            !tail_text.contains("error[E0433]"),
            "the tail lost the first error"
        );
        let first = capture
            .captured_error()
            .expect("the first error line was captured");
        assert!(
            first.contains("error[E0433]: failed to resolve"),
            "first error: {first}"
        );
        assert!(first.contains("src/lib.rs:3:5"), "context follows: {first}");
        let combined = failed_output_tail(&tail_text, truncated, Some(first.as_str()))
            .expect("a truncated failed tail is built");
        assert!(combined.len() <= MAX_CHECK_OUTPUT_BYTES, "bounded");
        assert!(combined.starts_with(OUTPUT_TRUNCATED_MARKER));
        assert!(
            combined.contains("error[E0433]: failed to resolve"),
            "{combined}"
        );
        assert!(combined.ends_with(&tail_text), "the tail is kept");
    }

    #[test]
    fn a_truncated_tail_without_an_error_line_falls_back_to_the_head() {
        let capture = FirstErrorCapture::new();
        capture.push(b"first line\nsecond line\n");
        assert!(capture.captured_error().is_none());
        let head = capture.head_excerpt().expect("head fallback");
        assert!(head.contains("first line"));
        let combined = failed_output_tail("last line\n", true, Some(head.as_str()))
            .expect("truncated output is marked");
        assert!(combined.starts_with(OUTPUT_TRUNCATED_MARKER));
        assert!(combined.contains("first line"));
        assert!(combined.ends_with("last line\n"));
    }

    #[test]
    fn an_untruncated_failed_tail_is_returned_unchanged() {
        assert_eq!(
            failed_output_tail("boom\n", false, Some("error: boom\n")),
            Some("boom\n".to_owned())
        );
        assert_eq!(failed_output_tail("", false, None), None);
    }

    #[test]
    fn parses_both_sccache_stats_shapes_and_refuses_a_guess() {
        // The shape the runner actually receives: sccache 0.19 serialises ALL THREE counters as
        // per-language counts. The original fixture below used numbers for misses and errors,
        // which is why a parser that read them as zero passed the test and lied in production.
        let counts = r#"{"stats":{"compile_requests":9,"cache_hits":{"counts":{"Rust":5,"C/C++":2}},"cache_misses":{"counts":{"Rust":2}},"cache_errors":{"counts":{"Rust":1}}}}"#;
        assert_eq!(
            parse_sccache_stats(counts),
            Some(CacheStats {
                hits: 7,
                misses: 2,
                errors: 1
            })
        );
        // Older releases reported a single number, and may omit cache_errors entirely.
        let number = r#"{"stats":{"cache_hits":4,"cache_misses":1}}"#;
        assert_eq!(
            parse_sccache_stats(number),
            Some(CacheStats {
                hits: 4,
                misses: 1,
                errors: 0
            })
        );
        // Anything else is absent — never a guessed zero that reads like "the cache did nothing".
        assert_eq!(parse_sccache_stats("not json"), None);
        assert_eq!(parse_sccache_stats(r#"{"stats":{"unexpected":1}}"#), None);
        // Present but unreadable is refused too: a zero there would be a lie, not a measurement.
        assert_eq!(
            parse_sccache_stats(r#"{"stats":{"cache_hits":{},"cache_misses":{"counts":{}}}}"#),
            None
        );
    }

    #[test]
    fn a_step_label_names_its_source_only_when_the_job_has_several() {
        let multi = Unit {
            name: Some("source-1"),
            profile: Profile::Rust,
            source: None,
            dir: PathBuf::from("/tmp/sources/source-1"),
            root: None,
        };
        assert_eq!(
            step_label(&multi, "cargo test"),
            "cargo test on source \"source-1\""
        );
        let single = Unit {
            name: None,
            profile: Profile::Rust,
            source: None,
            dir: PathBuf::from("/tmp/src"),
            root: None,
        };
        assert_eq!(step_label(&single, "cargo test"), "cargo test");
    }

    #[test]
    fn tail_bounds_the_error_text() {
        let big = "x".repeat(MAX_ERROR_TEXT * 2);
        assert!(tail(&big).len() <= MAX_ERROR_TEXT + 4);
        assert_eq!(tail("  short  "), "short");
    }

    #[test]
    fn the_python_database_alias_names_the_driver() {
        // Both PostgreSQL spellings are the same DSN; SQLAlchemy must still be told the driver,
        // and a test suite that reads DATABASE_URL fails on "no driver" otherwise.
        assert_eq!(
            sqlalchemy_dsn("postgres://postgres:pw@127.0.0.1:5432/postgres"),
            "postgresql+psycopg://postgres:pw@127.0.0.1:5432/postgres"
        );
        assert_eq!(
            sqlalchemy_dsn("postgresql://a@b:1/c"),
            "postgresql+psycopg://a@b:1/c"
        );
        // Anything already carrying a driver-qualified scheme is left alone.
        assert_eq!(
            sqlalchemy_dsn("postgresql+psycopg://a@b:1/c"),
            "postgresql+psycopg://a@b:1/c"
        );
    }

    #[tokio::test]
    async fn an_exported_database_is_used_and_no_cluster_is_started() {
        // The live failure this guards: this repository's own `tests/runner.rs` calls `run_in`,
        // whose scratch is `/tmp` — the job's own data directory. A nested runner that starts a
        // second cluster there stops the job's cluster on drop, and the failed test that follows
        // reads as the repository's fault.
        let scratch =
            std::env::temp_dir().join(format!("coding-db-exported-{}", std::process::id()));
        let url = "postgres://harness@127.0.0.1:5432/harness".to_owned();
        let mut database = Database::new(&scratch, Some(url.clone()));

        assert!(
            database.available(),
            "an exported URL is a database, whether or not this host has the binaries"
        );
        assert_eq!(database.ensure().await.unwrap(), url);
        assert!(
            database.handle.is_none(),
            "no cluster may be started beside an exported database"
        );
        assert!(
            database.restart().await.is_ok(),
            "a no-op, not a second cluster"
        );
        assert!(database.handle.is_none(), "still nothing of ours to stop");
        assert!(
            database.diagnostics().is_none(),
            "there is no cluster of ours to diagnose"
        );
        assert!(
            database
                .died("cargo test")
                .starts_with("the throwaway Postgres died during `cargo test`")
        );
    }

    fn security_check(name: &str, status: CheckStatus) -> Check {
        Check {
            source: None,
            name: name.to_owned(),
            status,
            exit_code: None,
            signal: None,
            duration_ms: 0,
            output_tail: None,
            findings: None,
            reason: None,
        }
    }

    #[test]
    fn a_failed_check_does_not_discard_a_passing_report() {
        // The 2026-12-12 live failure: a dependencies check that could not run (no Python 3.12
        // in the image) failed the whole scan unit and threw away a passing secret check.
        let mut result = RunnerResult::new(Status::Succeeded, "");
        result
            .checks
            .push(security_check("secret", CheckStatus::Passed));
        result
            .checks
            .push(security_check("dependencies", CheckStatus::Failed));
        let result = finish_security(result);
        assert_eq!(result.status, Status::Succeeded, "{result:?}");
        assert!(
            result.summary.contains("1 of 2 checks ran") && result.summary.contains("1 failed"),
            "the summary must not hide the lost report: {}",
            result.summary
        );
        // The unit's verdict does not rewrite the check's own outcome.
        assert_eq!(result.checks[0].status, CheckStatus::Passed);
        assert_eq!(result.checks[1].status, CheckStatus::Failed);
    }

    #[test]
    fn a_security_unit_with_no_report_and_a_failure_is_failed() {
        let mut result = RunnerResult::new(Status::Succeeded, "");
        result
            .checks
            .push(security_check("secret", CheckStatus::Failed));
        let result = finish_security(result);
        assert_eq!(result.status, Status::Failed, "{result:?}");
        assert_eq!(result.summary, "1 of 1 checks did not produce a report");
    }

    #[test]
    fn a_security_unit_with_only_unavailable_checks_is_unsupported() {
        let mut result = RunnerResult::new(Status::Succeeded, "");
        result
            .checks
            .push(security_check("dependencies", CheckStatus::Unavailable));
        result
            .checks
            .push(security_check("iac", CheckStatus::Unavailable));
        let result = finish_security(result);
        assert_eq!(result.status, Status::Unsupported, "{result:?}");
        assert_eq!(result.summary, "no scanner could run on this tree");
    }

    fn quality_family(findings: usize) -> FamilyReport {
        FamilyReport {
            family: "quality".to_owned(),
            status: FamilyStatus::Ran,
            reason: None,
            findings: Some(Findings {
                count: findings,
                truncated: false,
                items: Vec::new(),
            }),
            structure: None,
            complexity: None,
            duplication: None,
            dependencies: None,
            documentation: None,
            design: None,
            tests: None,
            data_architecture: None,
            scope_applied: None,
            scope_note: None,
            scope: None,
            duration_ms: 1,
        }
    }

    fn duplication_family(clusters: usize, truncated: bool) -> AnalysisReport {
        AnalysisReport {
            source: None,
            ecosystem: "rust".to_owned(),
            families: vec![FamilyReport {
                family: "duplication".to_owned(),
                status: FamilyStatus::Ran,
                reason: None,
                findings: None,
                structure: None,
                complexity: None,
                duplication: Some(DuplicationReport {
                    files: 2,
                    loc: 20,
                    clusters,
                    duplicated_lines: 12,
                    truncated,
                    complete: !truncated,
                    ..DuplicationReport::default()
                }),
                dependencies: None,
                documentation: None,
                design: None,
                tests: None,
                data_architecture: None,
                scope_applied: None,
                scope_note: None,
                scope: None,
                duration_ms: 1,
            }],
        }
    }

    #[test]
    fn analyze_summary_counts_duplication_clusters_and_truncation() {
        let mut result = RunnerResult::new(Status::Succeeded, "");
        let mut report = duplication_family(3, false);
        report.families.push(quality_family(2));
        result.analysis.push(report);
        let result = finish_analysis(result);
        assert_eq!(result.status, Status::Succeeded);
        assert!(
            result.summary.contains("(5 findings)"),
            "duplication clusters must join the findings count: {}",
            result.summary
        );
        assert!(!result.summary.contains("list truncated"));

        let mut truncated = RunnerResult::new(Status::Succeeded, "");
        truncated.analysis.push(duplication_family(31, true));
        let truncated = finish_analysis(truncated);
        assert!(
            truncated.summary.contains("(31 findings, list truncated)"),
            "a bounded duplication report must surface its truncation: {}",
            truncated.summary
        );
    }

    #[tokio::test]
    async fn artifact_over_transport_cap_is_a_cap_not_an_upload_failure() {
        let upload = ArtifactUpload {
            url: "http://127.0.0.1:9".to_owned(),
            token: "token".to_owned(),
        };
        let artifact = crate::runner::result::ReportArtifact {
            kind: "duplication_report",
            format: crate::runner::result::DUPLICATION_CONTRACT,
            engine: Some(crate::runner::result::DuplicationEngine::default()),
            source_key: String::new(),
            bytes: vec![b' '; MAX_REPORT_ARTIFACT_UNCOMPRESSED_BYTES + 1],
            clusters: 0,
            locations: 0,
            findings: 0,
            complete: true,
        };
        let error = upload_report_artifact(Some(&upload), &artifact)
            .await
            .expect_err("over cap");
        assert!(
            matches!(error, ArtifactUploadError::Cap(_)),
            "a transport-cap overrun must degrade the report, not fail the family"
        );
    }

    #[tokio::test]
    async fn artifact_upload_retries_while_the_kata_network_comes_up() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let server = std::thread::spawn(move || {
            let (first, _) = listener.accept().expect("first connection");
            drop(first);
            let (mut second, _) = listener.accept().expect("second connection");
            let mut received = Vec::new();
            let mut chunk = [0_u8; 4096];
            loop {
                let count = second.read(&mut chunk).expect("read request");
                if count == 0 {
                    break;
                }
                received.extend_from_slice(&chunk[..count]);
                if let Some(head_end) = received.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&received[..head_end]);
                    let content_length = head
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|value| value.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if received.len() >= head_end + 4 + content_length {
                        break;
                    }
                }
            }
            second
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .expect("write response");
            second.flush().expect("flush response");
        });
        let upload = ArtifactUpload {
            url: format!("http://{addr}/api/jobs/artifacts/upload"),
            token: "token".to_owned(),
        };
        let artifact = crate::runner::result::ReportArtifact {
            kind: "duplication_report",
            format: crate::runner::result::DUPLICATION_CONTRACT,
            engine: Some(crate::runner::result::DuplicationEngine::default()),
            source_key: String::new(),
            bytes: br#"{"format":"coding.duplication/6"}"#.to_vec(),
            clusters: 0,
            locations: 0,
            findings: 0,
            complete: true,
        };
        let manifest = upload_report_artifact(Some(&upload), &artifact)
            .await
            .expect("the upload retries a broken first connection");
        assert_eq!(manifest.sha256, artifact_sha256_hex(&artifact.bytes));
        server.join().expect("server thread");
    }

    /// A command job uses the dependency cache only for one Rust tree or an argv starting with
    /// `cargo`; an arbitrary argv in another tree, another profile or several sources does not.
    #[test]
    fn command_dependency_cache_detects_rust_tree_or_cargo_argv() {
        fn unit<'a>(dir: &Path, profile: Profile, source: Option<&'a Source>) -> Unit<'a> {
            Unit {
                name: None,
                profile,
                source,
                dir: dir.to_path_buf(),
                root: None,
            }
        }
        let base = std::env::temp_dir().join(format!("coding-exec-cache-{}", std::process::id()));
        let rust = base.join("rust");
        let other = base.join("other");
        std::fs::create_dir_all(&rust).expect("rust dir");
        std::fs::create_dir_all(&other).expect("other dir");
        std::fs::write(rust.join("Cargo.toml"), "[package]\n").expect("manifest");
        let source = Source::Inline { files: Vec::new() };
        let spec_for = |argv: &[&str], profile: Profile| RunnerSpec {
            job_id: "job".to_owned(),
            tenant_id: "t".to_owned(),
            kind: JobKind::Command,
            attempt: 1,
            workspace_id: None,
            deadline_seconds: 60,
            input: crate::domain::JobInput {
                profile,
                source: Some(source.clone()),
                command: Some(crate::domain::CommandSpec {
                    argv: argv.iter().map(|arg| (*arg).to_owned()).collect(),
                    ..crate::domain::CommandSpec::default()
                }),
                ..crate::domain::JobInput::default()
            },
            files_upload: None,
            artifact_upload: None,
            build_upload: None,
            dependency_cache: None,
            no_cache: false,
        };
        let cargo = spec_for(&["cargo", "check"], Profile::Rust);
        let shell_command = spec_for(&["bash", "ok.sh"], Profile::Rust);
        // A single Rust tree with any argv, and a cargo argv in any tree.
        assert!(command_uses_dependency_cache(
            &shell_command,
            &[unit(&rust, Profile::Rust, Some(&source))]
        ));
        assert!(command_uses_dependency_cache(
            &cargo,
            &[unit(&other, Profile::Rust, Some(&source))]
        ));
        // An arbitrary argv in a non-Rust tree is untouched, as is a non-Rust profile.
        assert!(!command_uses_dependency_cache(
            &shell_command,
            &[unit(&other, Profile::Rust, Some(&source))]
        ));
        let python_cargo = spec_for(&["cargo", "check"], Profile::Python);
        assert!(!command_uses_dependency_cache(
            &python_cargo,
            &[unit(&other, Profile::Python, Some(&source))]
        ));
        // Several sources, no source, or a multi-source spec never use the command cache.
        assert!(!command_uses_dependency_cache(
            &cargo,
            &[
                unit(&other, Profile::Rust, Some(&source)),
                unit(&rust, Profile::Rust, Some(&source)),
            ]
        ));
        assert!(!command_uses_dependency_cache(
            &cargo,
            &[unit(&other, Profile::Rust, None)]
        ));
        let mut multi = cargo.clone();
        multi.input.sources = vec![crate::domain::NamedSource {
            name: "x".to_owned(),
            profile: Profile::Rust,
            source: source.clone(),
            root: None,
        }];
        assert!(!command_uses_dependency_cache(
            &multi,
            &[unit(&other, Profile::Rust, Some(&source))]
        ));
        let _ = std::fs::remove_dir_all(&base);
    }
}
