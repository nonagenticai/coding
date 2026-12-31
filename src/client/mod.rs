//! The client: `coding check`, a thin HTTP caller for a box with no toolchain, no docker and no
//! cluster access beyond a reachable URL.
//!
//! It packs one snapshot of the repository (the working tree by default; the index for a
//! pre-commit gate; HEAD for a pre-push gate), uploads it, asks for one `check` job and polls to a
//! verdict. The exit code is the contract a hook or a pipeline branches on:
//!
//! | code | meaning |
//! |---|---|
//! | 0 | every check passed |
//! | 1 | a check failed — the code is the problem |
//! | 2 | usage, configuration, or a kind this runner cannot execute |
//! | 3 | infrastructure: unreachable app, 5xx, timeout, cancelled, a dead runner |
//! | 130 | interrupted |
//!
//! A failed *check* is never 3 and an infrastructure failure is never 1: a hook can fail open on
//! 3 and still block on 1.

pub mod actions;
pub mod hook;
pub mod pack;

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::domain::{JobKind, JobOptions, JobStatus, Profile};

/// The `--profile` the caller asked for. `auto` is resolved from the packed tree; the explicit
/// values exist for the one layout auto cannot decide (a repository that carries several
/// toolchains).
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ProfileArg {
    /// Detect from the tree: Cargo.toml + Cargo.lock, pyproject.toml + uv.lock,
    /// package.json/tsconfig.json, go.mod, CMakeLists.txt/Makefile, pom.xml/build.gradle(.kts),
    /// or a root .sln/.csproj.
    Auto,
    /// Require Cargo.toml + Cargo.lock.
    Rust,
    /// Require pyproject.toml + uv.lock.
    Python,
    /// Require package.json or tsconfig.json.
    Js,
    /// Require go.mod.
    Go,
    /// Require CMakeLists.txt or Makefile.
    C,
    /// Require pom.xml, build.gradle or build.gradle.kts.
    Java,
    /// Require a .sln or .csproj at the tree root.
    #[value(name = "csharp")]
    CSharp,
}

/// The tree, check names and verdict are all in order.
pub const EXIT_OK: u8 = 0;
/// A check failed.
pub const EXIT_FAILED: u8 = 1;
/// The caller asked for something this tool or this runner cannot do.
pub const EXIT_USAGE: u8 = 2;
/// The app, the network or the runner failed — not the code.
pub const EXIT_INFRA: u8 = 3;
/// Ctrl-C.
pub const EXIT_INTERRUPTED: u8 = 130;

/// How often the client asks for the job's state once the fast window has passed.
///
/// The gate runs on every branch of every repo, so these intervals are not a local cost: each
/// poll is a request through the public gateway, an `ext_authz` decision and a Postgres read.
/// Measured 2026-12-01: a 10-minute check cost ~335 polls, and the polls alone were 358 of the
/// 360 metering events the estate wrote in 13 minutes. At 5 s the same check costs ~130, and the
/// gate still notices completion within a quarter of the time it takes to report the result.
const POLL_INTERVAL: Duration = Duration::from_secs(5);
/// Inside the fast window. A check that finishes in seconds must still be noticed in a fraction
/// of one, and 500 ms is well inside what a human perceives as immediate. The window is short
/// because a check that outlives it is a compile job, and those want the calm interval.
const POLL_INTERVAL_FAST: Duration = Duration::from_millis(500);
const POLL_FAST_WINDOW: Duration = Duration::from_secs(5);
/// Per-request timeout. The upload gets its own, longer one.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const UPLOAD_TIMEOUT: Duration = Duration::from_mins(25);
/// Poll statuses worth retrying: an ingress 502/503/504 while the app's pods restart, and a 500
/// from the database pool while it reconnects (measured 2026-11-19: the gate's own CI job hit a
/// 503, then a 500 "database error", during the app's image-automation rollout). A persistent one
/// is still an infrastructure failure — the retry is bounded.
const TRANSIENT_POLL_STATUSES: [u16; 4] = [500, 502, 503, 504];
/// Consecutive transient polls tolerated before giving up (calm interval apart: about 15 s).
/// Kept as a WALL-CLOCK budget, not a poll count: when the calm interval went 2 s -> 5 s this
/// went 6 -> 3 so a rolling deployment still gets its ~12-15 s instead of being cut off after
/// the same number of (now much sparser) attempts.
const TRANSIENT_POLL_LIMIT: u32 = 3;

/// One `coding check` invocation.
#[derive(Debug)]
pub struct CheckArgs {
    /// `--url` or `CODING_URL`. Required.
    pub url: Option<String>,
    /// `--tenant` or `CODING_TENANT`, default `local`.
    pub tenant: Option<String>,
    /// The licence bearer token. `--token` or `CODING_TOKEN`, then `git config coding.token`.
    /// Never printed and never passed on a command line by the hooks.
    pub token: Option<String>,
    /// The gates to run against the one packed snapshot, in order. `--gates build,test` is the
    /// pre-push gate: one pack, one upload, two jobs on the same source. An empty list is
    /// resolved by the CLI to the single `--kind` (or `check`).
    pub gates: Vec<JobKind>,
    /// `--profile`; `auto` (the default) detects the toolchain from the packed tree.
    pub profile: ProfileArg,
    /// Which snapshot to pack: the working tree (default), the index, or HEAD.
    pub snapshot: pack::Snapshot,
    pub timeout_seconds: u32,
    /// `--skip-doc-tests`: the lightweight Rust check plan.
    pub skip_doc_tests: bool,
    /// `--package`, `--features` and `--test-target`: what a Rust gate builds.
    pub packages: Vec<String>,
    pub features: Vec<String>,
    pub test_targets: Vec<String>,
    /// Print the job JSON instead of the human verdict.
    pub json: bool,
    /// Pack and print the manifest; upload nothing.
    pub dry_run: bool,
    /// The directory to pack; the current directory by default.
    pub dir: Option<PathBuf>,
}

/// A failure that is not a check result.
#[derive(Debug)]
pub enum ClientError {
    Usage(String),
    Infra(String),
}

impl ClientError {
    pub(super) fn exit(&self) -> u8 {
        match self {
            Self::Usage(_) => EXIT_USAGE,
            Self::Infra(_) => EXIT_INFRA,
        }
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(message) | Self::Infra(message) => f.write_str(message),
        }
    }
}

/// Run `coding check` and return the process exit code.
pub async fn check(args: CheckArgs) -> u8 {
    match run_check(args).await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("coding check: {error}");
            error.exit()
        }
    }
}

// reason: one linear upload -> poll -> verdict flow reads better kept together.
#[allow(clippy::too_many_lines)]
async fn run_check(args: CheckArgs) -> Result<u8, ClientError> {
    if !args.test_targets.is_empty() && args.gates.iter().any(|gate| *gate != JobKind::Test) {
        // The service refuses this too, but only when it gets to that gate, after the ones before.
        return Err(ClientError::Usage(
            "--test-target only applies to the test gate; use --kind test".to_owned(),
        ));
    }
    // The URL is resolved only after the dry-run exit below: what a dry run shows is the tree it
    // would send, and that is true with no app reachable at all.
    let tenant = args
        .tenant
        .clone()
        .or_else(|| std::env::var("CODING_TENANT").ok())
        .map(|tenant| tenant.trim().to_owned())
        .filter(|tenant| !tenant.is_empty())
        .unwrap_or_else(|| "local".to_owned());
    let dir = match args.dir {
        Some(dir) => dir,
        None => std::env::current_dir().map_err(|err| {
            ClientError::Usage(format!("cannot read the working directory: {err}"))
        })?,
    };
    // The hook body never passes a token on the command line (it would be visible in `ps`);
    // the CLI reads `coding.token` from the same git config the hook already uses.
    let token = resolve_token(args.token.clone(), git_config(&dir, "coding.token"));

    let tree = pack::collect(&dir, args.snapshot).map_err(|err| match err {
        pack::PackError::Usage(message) => ClientError::Usage(message),
        pack::PackError::Io(message) => ClientError::Infra(message),
    })?;
    let skipped_secrets = tree.skipped_secrets.len();
    if skipped_secrets > 0 {
        eprintln!(
            "warning: skipped {skipped_secrets} secret-shaped file(s): they look like credentials \
             and were not sent"
        );
    }
    for path in &tree.skipped_irregular {
        eprintln!("warning: not sending {path}: not a regular file");
    }
    let profile = detect_profile(&tree, args.profile)?;
    println!("profile: {}", profile.as_str());
    println!("snapshot: {}", args.snapshot.as_str());
    let blob = pack::pack(&tree).map_err(|err| ClientError::Infra(err.to_string()))?;
    let sha256 = crate::source_archive::sha256_hex(&blob);
    let total = tree.bytes();
    println!(
        "packed {} files, {total} bytes ({} compressed), sha256 {sha256}",
        tree.files.len(),
        blob.len()
    );
    match (&tree.head, tree.dirty) {
        (Some(head), dirty) => println!(
            "source: {} at {} ({})",
            tree.root.display(),
            &head[..head.len().min(12)],
            if dirty { "dirty" } else { "clean" }
        ),
        (None, _) => println!("source: {} (no commits yet)", tree.root.display()),
    }
    if args.dry_run {
        for file in &tree.files {
            println!("  {} ({} bytes)", file.path, file.data.len());
        }
        println!("dry run: nothing uploaded");
        return Ok(EXIT_OK);
    }
    let base = resolve_url(args.url.as_deref(), std::env::var("CODING_URL").ok())?;

    let client = reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .build()
        .map_err(|err| ClientError::Infra(format!("cannot build an http client: {err}")))?;

    // 1. Upload the archive. The first request leaves a laptop moments after an `ssh -L` tunnel
    //    starts, and a tunnel is not ready the instant it prints — one attempt would report
    //    "cannot reach the app" for a tunnel that is fine a second later.
    let upload = send_with_retry(RetryPolicy::Writes, || {
        authorize(
            client
                .post(format!("{base}/api/sources"))
                .header("x-tenant-id", &tenant)
                .header(reqwest::header::CONTENT_TYPE, "application/gzip")
                .timeout(UPLOAD_TIMEOUT)
                .body(blob.clone()),
            token.as_deref(),
        )
    })
    .await?;
    let upload = read_json(upload).await?;
    let source_id = upload
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| ClientError::Infra(format!("the upload response has no id: {upload}")))?
        .to_owned();
    println!("uploaded source {source_id}");

    // 2. Ask for one job per gate, all against the SAME uploaded source. The snapshot is packed
    //    and uploaded once; a retried POST carries this gate's idempotency key.
    let mut input = json!({"source": {"kind": "upload", "id": source_id}});
    let options = JobOptions {
        skip_doc_tests: args.skip_doc_tests,
        packages: args.packages,
        features: args.features,
        test_targets: args.test_targets,
        ..JobOptions::default()
    };
    if !options.is_default() {
        // Unset options are omitted for the same mixed-rollout reason as `profile`: an older
        // runner image denies unknown fields.
        input["options"] = json!(options);
    }
    if profile != Profile::Rust {
        // Omitted for rust on purpose: rust is the server's default, and a runner image built
        // before profiles existed denies unknown fields, so a Rust job must keep the exact body
        // it sent before profiles existed.
        input["profile"] = json!(profile.as_str());
    }
    let multiple = args.gates.len() > 1;
    let mut jobs: Vec<Value> = Vec::with_capacity(args.gates.len());
    let mut codes: Vec<u8> = Vec::with_capacity(args.gates.len());
    let mut stopped_at: Option<usize> = None;
    for (index, gate) in args.gates.iter().enumerate() {
        if multiple {
            println!("gate {}/{}: {}", index + 1, args.gates.len(), gate.as_str());
        }
        let request = json!({
            "kind": gate.as_str(),
            "input": input.clone(),
            "timeout_seconds": args.timeout_seconds,
            // A retried POST after a lost response must return THIS job, not create a second
            // Pod; a fresh invocation must never be handed the previous run's finished job.
            "idempotency_key": invocation_key(&sha256, *gate),
        });
        let created = send_with_retry(RetryPolicy::Writes, || {
            authorize(
                client
                    .post(format!("{base}/api/jobs"))
                    .header("x-tenant-id", &tenant)
                    .json(&request),
                token.as_deref(),
            )
        })
        .await?;
        let created = read_json(created).await?;
        let job_id = created
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| ClientError::Infra(format!("the job response has no id: {created}")))?
            .to_owned();
        println!("job {job_id} {}", created_status(&created));

        let job = match poll_or_cancel(
            &client,
            &base,
            &tenant,
            &job_id,
            args.timeout_seconds,
            token.as_deref(),
        )
        .await?
        {
            PollOutcome::Verdict(job) => job,
            PollOutcome::Interrupted => return Ok(EXIT_INTERRUPTED),
        };
        let code = verdict_code(&job);
        if !args.json {
            print_verdict(&job);
        }
        jobs.push(job);
        codes.push(code);
        if code == EXIT_FAILED {
            stopped_at = Some(index);
            break;
        }
    }

    if args.json {
        let document = if multiple {
            Value::Array(jobs.clone())
        } else {
            jobs.first().cloned().unwrap_or(Value::Null)
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&document).unwrap_or_else(|_| document.to_string())
        );
    } else if let Some(index) = stopped_at {
        for gate in &args.gates[index + 1..] {
            println!(
                "not run: {} gate (the {} gate failed)",
                gate.as_str(),
                args.gates[index].as_str()
            );
        }
    }

    // A failed check blocks; infrastructure and unsupported kinds still let a hook fail open, in
    // that order of importance.
    Ok(combined_exit(&codes))
}

/// The exit code after several gates: a failed check wins over everything, then infrastructure,
/// then a kind this runner cannot execute. The gates after a failed one are not run.
fn combined_exit(codes: &[u8]) -> u8 {
    if codes.contains(&EXIT_FAILED) {
        EXIT_FAILED
    } else if codes.contains(&EXIT_INFRA) {
        EXIT_INFRA
    } else if codes.contains(&EXIT_USAGE) {
        EXIT_USAGE
    } else {
        EXIT_OK
    }
}

/// The outcome of polling one job.
pub(super) enum PollOutcome {
    Verdict(Value),
    Interrupted,
}

/// Poll one job to a verdict, or cancel it on Ctrl-C and tell the caller to stop.
async fn poll_or_cancel(
    client: &reqwest::Client,
    base: &str,
    tenant: &str,
    job_id: &str,
    timeout_seconds: u32,
    token: Option<&str>,
) -> Result<PollOutcome, ClientError> {
    poll_or_cancel_with(client, base, tenant, job_id, timeout_seconds, token, true).await
}

/// Poll one job to a verdict, optionally narrating status transitions on stdout. The catalog
/// action CLI runs quiet under `--json` so stdout stays a single JSON document.
#[allow(clippy::too_many_arguments)] // reason: mirrors the polling parameters of the existing helper.
pub(super) async fn poll_or_cancel_with(
    client: &reqwest::Client,
    base: &str,
    tenant: &str,
    job_id: &str,
    timeout_seconds: u32,
    token: Option<&str>,
    narrate: bool,
) -> Result<PollOutcome, ClientError> {
    let poll = poll_to_verdict_with(
        client,
        base,
        tenant,
        job_id,
        timeout_seconds,
        token,
        narrate,
    );
    tokio::pin!(poll);
    tokio::select! {
        result = &mut poll => Ok(PollOutcome::Verdict(result?)),
        _ = tokio::signal::ctrl_c() => {
            eprintln!("\ninterrupted: asking the app to cancel job {job_id}");
            let _ = authorize(
                client
                    .post(format!("{base}/api/jobs/{job_id}/cancel"))
                    .header("x-tenant-id", tenant),
                token,
            )
            .send()
            .await;
            Ok(PollOutcome::Interrupted)
        }
    }
}

/// The URL to talk to, from the flag, the environment, or neither.
fn resolve_url(flag: Option<&str>, env: Option<String>) -> Result<String, ClientError> {
    let raw = flag
        .map(str::to_owned)
        .or(env)
        .map(|url| url.trim().to_owned())
        .filter(|url| !url.is_empty())
        .ok_or_else(|| {
            ClientError::Usage(
                "--url (or CODING_URL) is required, e.g. http://127.0.0.1:8687 through \
                 `ssh -N -L 8687:localhost:8687 user@host`"
                    .to_owned(),
            )
        })?;
    if !(raw.starts_with("http://") || raw.starts_with("https://")) {
        return Err(ClientError::Usage(
            "--url must start with http:// or https://".to_owned(),
        ));
    }
    Ok(raw.trim_end_matches('/').to_owned())
}

/// The licence bearer, if one was supplied. `--token`/`CODING_TOKEN` wins over `git config
/// coding.token`; a blank value is treated as absent so an empty config cannot send `Bearer `.
fn resolve_token(flag: Option<String>, git_config_value: Option<String>) -> Option<String> {
    [flag, git_config_value]
        .into_iter()
        .flatten()
        .map(|token| token.trim().to_owned())
        .find(|token| !token.is_empty())
}

/// Read one git config value from `dir`. Any failure is `None`: the token is optional, and a
/// missing git or a missing key must not turn an unauthenticated call into an error.
fn git_config(dir: &std::path::Path, key: &str) -> Option<String> {
    let mut command =
        crate::runner::child_env::std_command("git", crate::runner::child_env::Profile::Client);
    command.arg("-C").arg(dir).args(["config", "--get", key]);
    let output = command.output().ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8(output.stdout).ok()?.trim().to_owned();
    (!value.is_empty()).then_some(value)
}

/// Add the licence bearer when one is configured. In-cluster callers send no token and keep the
/// exact requests they sent before this existed.
fn authorize(request: reqwest::RequestBuilder, token: Option<&str>) -> reqwest::RequestBuilder {
    match token {
        Some(token) => request.header(reqwest::header::AUTHORIZATION, format!("Bearer {token}")),
        None => request,
    }
}

/// Whether a poll status is worth retrying (a rolling deployment, not a verdict).
fn is_transient_poll_status(status: reqwest::StatusCode) -> bool {
    TRANSIENT_POLL_STATUSES.contains(&status.as_u16())
}

/// How many attempts a request that has not reach the app yet gets.
const TRANSPORT_ATTEMPTS: u32 = 3;
/// The first wait between those attempts; each later wait doubles.
const TRANSPORT_BACKOFF: Duration = Duration::from_millis(500);

/// What a transport failure is allowed to mean for this request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetryPolicy {
    /// A GET: the server changed nothing, so any failed attempt may be repeated.
    Reads,
    /// A POST: only a failure that happened BEFORE the connection was established is safe to
    /// repeat. A timeout or a reset may arrive after the server stored the archive or created the
    /// job, and a blind retry would upload twice or run two Pods; the client would then poll only
    /// the id it happens to receive.
    Writes,
}

impl RetryPolicy {
    fn allows(self, error: &reqwest::Error) -> bool {
        match self {
            Self::Reads => true,
            Self::Writes => error.is_connect(),
        }
    }
}

/// Send a request, retrying a **transport** failure a couple of times. A refusal or an error
/// status is the app answering, and is never retried here. A write is retried only when the
/// connection itself failed (`RetryPolicy::Writes`): see the enum for why.
async fn send_with_retry(
    policy: RetryPolicy,
    build: impl Fn() -> reqwest::RequestBuilder,
) -> Result<reqwest::Response, ClientError> {
    let mut attempt = 1;
    loop {
        match build().send().await {
            Ok(response) => return Ok(response),
            Err(error) if policy.allows(&error) && attempt < TRANSPORT_ATTEMPTS => {
                let wait = TRANSPORT_BACKOFF * 2u32.pow(attempt - 1);
                eprintln!(
                    "coding check: {error} — attempt {attempt}/{TRANSPORT_ATTEMPTS}, retrying in {}ms",
                    wait.as_millis()
                );
                tokio::time::sleep(wait).await;
                attempt += 1;
            }
            Err(error) => {
                return Err(ClientError::Infra(format!("cannot reach the app: {error}")));
            }
        }
    }
}

/// A job idempotency key that is stable across the retries of ONE invocation and different for
/// every invocation.
///
/// It must not be derived from the tree alone: the pre-push hook runs the same snapshot twice a
/// day, and a tree-derived key would hand the second run the first run's finished job. It must not
/// be random per attempt either, or a retried POST would create a second job. Time + pid + the
/// archive digest gives one key per process run, stable while that run retries.
fn invocation_key(sha256: &str, kind: JobKind) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    crate::source_archive::sha256_hex(
        format!("{}:{sha256}:{nanos}:{}", kind.as_str(), std::process::id()).as_bytes(),
    )
}

/// Read a response as JSON, mapping a refusal to the right exit class.
async fn read_json(response: reqwest::Response) -> Result<Value, ClientError> {
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    let value: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    if status.is_success() {
        if value.is_null() {
            return Err(ClientError::Infra(
                "the app answered with an empty body".to_owned(),
            ));
        }
        return Ok(value);
    }
    let message = value
        .get("error")
        .and_then(|error| error.get("message"))
        .and_then(Value::as_str)
        .map_or_else(|| body.trim().chars().take(400).collect(), str::to_owned);
    let message = format!("the app refused the request ({status}): {message}");
    // 4xx is something the caller can fix (the tree, the tenant); 429 and 5xx are not.
    if status.is_client_error() && status != reqwest::StatusCode::TOO_MANY_REQUESTS {
        Err(ClientError::Usage(message))
    } else {
        Err(ClientError::Infra(message))
    }
}

fn created_status(job: &Value) -> String {
    job.get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned()
}

/// Whether the job's own status is terminal. The domain owns the list: a status the client
/// forgets here would be polled until the budget runs out.
fn is_terminal_status(status: &str) -> bool {
    JobStatus::parse(status).is_some_and(JobStatus::is_terminal)
}

/// Poll the job until it is terminal, narrating each transition. Returns the final job.
/// Prints status transitions on stdout only when `narrate` is true.
#[allow(clippy::too_many_arguments)] // reason: mirrors the polling parameters of the existing helper.
async fn poll_to_verdict_with(
    client: &reqwest::Client,
    base: &str,
    tenant: &str,
    job_id: &str,
    timeout_seconds: u32,
    token: Option<&str>,
    narrate: bool,
) -> Result<Value, ClientError> {
    let started = std::time::Instant::now();
    let budget = Duration::from_secs(u64::from(timeout_seconds) + 120);
    let mut last = String::new();
    let mut last_transport_error = String::new();
    let mut transient_polls = 0u32;
    loop {
        // A failed *read* is transient by nature — the tunnel can blip — so it is reported once
        // and the loop keeps going until its budget runs out. A refusal from the app still ends
        // the poll at once through read_json, because that is the app answering. The exception is
        // a bounded window of 5xx statuses that a rolling deployment produces (see
        // TRANSIENT_POLL_STATUSES): those are retried like a transport blip.
        match send_with_retry(RetryPolicy::Reads, || {
            authorize(
                client
                    .get(format!("{base}/api/jobs/{job_id}"))
                    .header("x-tenant-id", tenant),
                token,
            )
        })
        .await
        {
            Ok(response) => {
                let status = response.status();
                if is_transient_poll_status(status) {
                    transient_polls += 1;
                    let message = format!(
                        "the app answered {status} (transient; {transient_polls}/{TRANSIENT_POLL_LIMIT})"
                    );
                    if message != last_transport_error {
                        eprintln!(
                            "  [{:>5.1}s] {message}; still polling",
                            started.elapsed().as_secs_f32()
                        );
                        last_transport_error = message;
                    }
                    if transient_polls > TRANSIENT_POLL_LIMIT {
                        return Err(ClientError::Infra(format!(
                            "the app kept answering {status} for {transient_polls} polls"
                        )));
                    }
                } else {
                    transient_polls = 0;
                    let job = read_json(response).await?;
                    let status = created_status(&job);
                    if status != last {
                        if narrate {
                            println!("  [{:>5.1}s] {status}", started.elapsed().as_secs_f32());
                        }
                        last.clone_from(&status);
                    }
                    if is_terminal_status(&status) {
                        return Ok(job);
                    }
                }
            }
            Err(error) => {
                let message = error.to_string();
                if message != last_transport_error {
                    eprintln!(
                        "  [{:>5.1}s] could not read the job ({message}); still polling",
                        started.elapsed().as_secs_f32()
                    );
                    last_transport_error = message;
                }
            }
        }
        if started.elapsed() > budget {
            return Err(ClientError::Infra(format!(
                "job {job_id} was still {last} after {}s",
                started.elapsed().as_secs()
            )));
        }
        tokio::time::sleep(poll_interval(started.elapsed(), transient_polls)).await;
    }
}

/// The wait before the next poll.
///
/// A transient 5xx keeps the calm interval: `TRANSIENT_POLL_LIMIT` polls at 5 s is the ~15 s a
/// rolling deployment needs, and the fast interval would spend that budget in 1.5 s.
fn poll_interval(elapsed: Duration, transient_polls: u32) -> Duration {
    if transient_polls == 0 && elapsed < POLL_FAST_WINDOW {
        POLL_INTERVAL_FAST
    } else {
        POLL_INTERVAL
    }
}

/// The exit code a finished job maps to.
fn verdict_code(job: &Value) -> u8 {
    let result = job.get("result");
    let result_status = result
        .and_then(|result| result.get("status"))
        .and_then(Value::as_str);
    match result_status {
        Some("succeeded") => EXIT_OK,
        Some("failed") => {
            // A *check* failed only if a check actually ran. A runner that failed to set the job
            // up (a bad archive, an expired token, an unreachable API) reports `failed` with an
            // error and no checks — infrastructure, which a hook must not block on.
            let ran_a_check = result
                .and_then(|result| result.get("checks"))
                .and_then(Value::as_array)
                .is_some_and(|checks| !checks.is_empty());
            let carried_an_error = result
                .and_then(|result| result.get("error"))
                .is_some_and(|error| !error.is_null());
            if ran_a_check && !carried_an_error {
                EXIT_FAILED
            } else {
                EXIT_INFRA
            }
        }
        // The runner has no plan for the kind, or the spec was unusable: nothing ran.
        Some("unsupported" | "invalid_spec") => EXIT_USAGE,
        Some("timeout" | "cancelled") => EXIT_INFRA,
        // A job that ended without a result ended in the job's own error path.
        _ => match job
            .get("error")
            .and_then(|error| error.get("code"))
            .and_then(Value::as_str)
        {
            Some("invalid_job_spec" | "sandbox_not_configured") => EXIT_USAGE,
            _ => EXIT_INFRA,
        },
    }
}

/// The human verdict: one line per check, then the tail of each failure.
fn print_verdict(job: &Value) {
    let result = job.get("result");
    let Some(result) = result else {
        let error = job.get("error").cloned().unwrap_or(Value::Null);
        println!(
            "verdict: {} — {}",
            job.get("status")
                .and_then(Value::as_str)
                .unwrap_or("unknown"),
            error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("no result and no message")
        );
        return;
    };

    if let Some(checks) = result.get("checks").and_then(Value::as_array) {
        println!();
        for check in checks {
            let name = check.get("name").and_then(Value::as_str).unwrap_or("?");
            let status = check
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let exit = check
                .get("exit_code")
                .and_then(Value::as_i64)
                .map_or_default(|code| format!(" (exit {code})"));
            let duration = check
                .get("duration_ms")
                .and_then(Value::as_u64)
                .map_or_default(|ms| {
                    format!(
                        "  {:.1}s",
                        std::time::Duration::from_millis(ms).as_secs_f64()
                    )
                });
            let marker = match status {
                "passed" => "PASS",
                "unavailable" => "N/A ",
                _ => "FAIL",
            };
            println!("  {marker}  {name}{exit}{duration}");
        }
    }
    for check in result
        .get("checks")
        .and_then(Value::as_array)
        .map_or_default(Vec::as_slice)
    {
        if check.get("status").and_then(Value::as_str) != Some("failed") {
            continue;
        }
        if let Some(tail) = check.get("output_tail").and_then(Value::as_str) {
            println!(
                "\n--- {} ---\n{}",
                check.get("name").and_then(Value::as_str).unwrap_or("?"),
                tail.trim_end()
            );
        }
    }
    println!(
        "\nverdict: {}",
        result
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or("no summary")
    );
    if let Some(error) = result.get("error").and_then(Value::as_str) {
        println!("error: {error}");
    }
}

/// Resolve the profile from the packed tree.
///
/// The profile decides the whole command plan, so a wrong answer spends a Pod and reports a
/// failure that says nothing about the code. Every ambiguous or unsupported layout is therefore a
/// usage error here, before anything is uploaded.
fn detect_profile(tree: &pack::Tree, requested: ProfileArg) -> Result<Profile, ClientError> {
    let has_rust = tree.has("Cargo.toml") && tree.has("Cargo.lock");
    let has_python = tree.has("pyproject.toml") && tree.has("uv.lock");
    let has_js = tree.has("package.json") || tree.has("tsconfig.json");
    let has_go = tree.has("go.mod");
    let has_c = tree.has("CMakeLists.txt") || tree.has("Makefile");
    let has_java = tree.has("pom.xml") || tree.has("build.gradle") || tree.has("build.gradle.kts");
    let has_csharp = tree.files.iter().any(|file| {
        !file.path.contains('/')
            && Path::new(&file.path).extension().is_some_and(|extension| {
                let extension = extension.to_string_lossy();
                extension.eq_ignore_ascii_case("sln") || extension.eq_ignore_ascii_case("csproj")
            })
    });
    let present = |profile: Profile| match profile {
        Profile::Rust => has_rust,
        Profile::Python => has_python,
        Profile::Js => has_js,
        Profile::Go => has_go,
        Profile::C => has_c,
        Profile::Java => has_java,
        Profile::CSharp => has_csharp,
    };
    let files_for = |profile: Profile| match profile {
        Profile::Rust => "Cargo.toml and Cargo.lock",
        Profile::Python => "pyproject.toml and uv.lock",
        Profile::Js => "package.json or tsconfig.json",
        Profile::Go => "go.mod",
        Profile::C => "CMakeLists.txt or Makefile",
        Profile::Java => "pom.xml, build.gradle or build.gradle.kts",
        Profile::CSharp => ".sln or .csproj",
    };
    let explicit = match requested {
        ProfileArg::Auto => None,
        ProfileArg::Rust => Some(Profile::Rust),
        ProfileArg::Python => Some(Profile::Python),
        ProfileArg::Js => Some(Profile::Js),
        ProfileArg::Go => Some(Profile::Go),
        ProfileArg::C => Some(Profile::C),
        ProfileArg::Java => Some(Profile::Java),
        ProfileArg::CSharp => Some(Profile::CSharp),
    };
    if let Some(profile) = explicit {
        if present(profile) {
            return Ok(profile);
        }
        return Err(ClientError::Usage(format!(
            "--profile {} needs {} at the root of {}",
            profile.as_str(),
            files_for(profile),
            tree.root.display()
        )));
    }
    let matches: Vec<Profile> = [
        Profile::Rust,
        Profile::Python,
        Profile::Js,
        Profile::Go,
        Profile::C,
        Profile::Java,
        Profile::CSharp,
    ]
    .into_iter()
    .filter(|profile| present(*profile))
    .collect();
    match matches.as_slice() {
        [only] => Ok(*only),
        [] => Err(ClientError::Usage(format!(
            "{} has no recognised toolchain marker ({}); choose with \
             --profile rust|python|js|go|c|java|csharp",
            tree.root.display(),
            [
                Profile::Rust,
                Profile::Python,
                Profile::Js,
                Profile::Go,
                Profile::C,
                Profile::Java,
                Profile::CSharp
            ]
            .iter()
            .map(|profile| format!("{}: {}", profile.as_str(), files_for(*profile)))
            .collect::<Vec<_>>()
            .join(", ")
        ))),
        many => Err(ClientError::Usage(format!(
            "{} carries several toolchains ({}); choose with \
             --profile rust|python|js|go|c|java|csharp",
            tree.root.display(),
            many.iter()
                .map(|profile| profile.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(paths: &[&str]) -> pack::Tree {
        pack::Tree {
            root: PathBuf::from("/tmp/tree"),
            files: paths
                .iter()
                .map(|path| crate::source_archive::PackFile {
                    path: (*path).to_owned(),
                    data: Vec::new(),
                    executable: false,
                    symlink: false,
                })
                .collect(),
            head: None,
            dirty: false,
            skipped_secrets: Vec::new(),
            skipped_irregular: Vec::new(),
        }
    }

    #[test]
    fn polling_is_fast_early_and_calm_afterwards() {
        // A check that finishes in seconds must be noticed in a fraction of one, but a compile
        // job must not cost the app a request every 500 ms for minutes.
        assert_eq!(poll_interval(Duration::ZERO, 0), POLL_INTERVAL_FAST);
        // Just inside the window, derived rather than written out, so shrinking the window
        // cannot leave a literal that silently stops testing the boundary.
        assert_eq!(poll_interval(POLL_FAST_WINDOW / 2, 0), POLL_INTERVAL_FAST);
        assert_eq!(poll_interval(POLL_FAST_WINDOW, 0), POLL_INTERVAL);
        // The transient-5xx window is `TRANSIENT_POLL_LIMIT` calm polls, whatever the clock says:
        // a rolling deployment needs ~12 s, and fast polls would spend that budget in 1.5 s.
        assert_eq!(poll_interval(Duration::from_secs(1), 1), POLL_INTERVAL);
        assert_eq!(
            u128::from(TRANSIENT_POLL_LIMIT) * POLL_INTERVAL.as_millis(),
            15_000,
            "the retry budget must stay the ~12-15 s a rollout needs"
        );
    }

    #[test]
    fn auto_detects_each_layout_and_refuses_the_undecidable_ones() {
        assert_eq!(
            detect_profile(&tree(&["Cargo.toml", "Cargo.lock"]), ProfileArg::Auto).unwrap(),
            Profile::Rust
        );
        assert_eq!(
            detect_profile(&tree(&["pyproject.toml", "uv.lock"]), ProfileArg::Auto).unwrap(),
            Profile::Python
        );
        assert_eq!(
            detect_profile(&tree(&["pom.xml"]), ProfileArg::Auto).unwrap(),
            Profile::Java
        );
        assert_eq!(
            detect_profile(&tree(&["build.gradle.kts"]), ProfileArg::Auto).unwrap(),
            Profile::Java
        );
        assert_eq!(
            detect_profile(&tree(&["App.csproj"]), ProfileArg::Auto).unwrap(),
            Profile::CSharp
        );
        assert_eq!(
            detect_profile(&tree(&["App.sln"]), ProfileArg::Auto).unwrap(),
            Profile::CSharp
        );
        // Both toolchains: the client cannot know which one the caller means.
        assert!(matches!(
            detect_profile(
                &tree(&["Cargo.toml", "Cargo.lock", "pyproject.toml", "uv.lock"]),
                ProfileArg::Auto
            ),
            Err(ClientError::Usage(_))
        ));
        // Neither, and each half of a pair, are all usage errors: a plan without its lock file
        // would fail as a check, which reads like the repository's fault.
        for paths in [
            &["README.md"][..],
            &["Cargo.toml"][..],
            &["pyproject.toml"][..],
            &["Cargo.toml", "pyproject.toml"][..],
        ] {
            assert!(
                matches!(
                    detect_profile(&tree(paths), ProfileArg::Auto),
                    Err(ClientError::Usage(_))
                ),
                "{paths:?} must be a usage error"
            );
        }
    }

    #[test]
    fn an_explicit_profile_still_needs_its_own_files() {
        assert_eq!(
            detect_profile(&tree(&["Cargo.toml", "Cargo.lock"]), ProfileArg::Rust).unwrap(),
            Profile::Rust
        );
        assert_eq!(
            detect_profile(&tree(&["pyproject.toml", "uv.lock"]), ProfileArg::Python).unwrap(),
            Profile::Python
        );
        assert!(matches!(
            detect_profile(&tree(&["Cargo.toml", "Cargo.lock"]), ProfileArg::Python),
            Err(ClientError::Usage(_))
        ));
        assert!(matches!(
            detect_profile(&tree(&["pyproject.toml", "uv.lock"]), ProfileArg::Rust),
            Err(ClientError::Usage(_))
        ));
    }

    fn job(result: Option<&Value>, error: Option<&Value>) -> Value {
        json!({
            "id": "j",
            "kind": "check",
            "status": if result.is_some() { "succeeded" } else { "failed" },
            "result": result,
            "error": error,
        })
    }

    #[test]
    fn the_exit_code_separates_a_failed_check_from_a_failed_run() {
        let passed =
            json!({"status": "succeeded", "checks": [{"name": "cargo fmt", "status": "passed"}]});
        let failed =
            json!({"status": "failed", "checks": [{"name": "cargo test", "status": "failed"}]});
        // A runner that died setting the job up: `failed`, an error, and no check ever ran.
        let setup_failure =
            json!({"status": "failed", "error": "the downloaded source hashes to …"});
        assert_eq!(verdict_code(&job(Some(&passed), None)), EXIT_OK);
        assert_eq!(verdict_code(&job(Some(&failed), None)), EXIT_FAILED);
        assert_eq!(
            verdict_code(&job(Some(&setup_failure), None)),
            EXIT_INFRA,
            "an infrastructure failure must not block a hook as if the code were bad"
        );
        assert_eq!(
            verdict_code(&job(Some(&json!({"status": "unsupported"})), None)),
            EXIT_USAGE
        );
        assert_eq!(
            verdict_code(&job(Some(&json!({"status": "invalid_spec"})), None)),
            EXIT_USAGE
        );
        assert_eq!(
            verdict_code(&job(Some(&json!({"status": "cancelled"})), None)),
            EXIT_INFRA
        );
        assert_eq!(
            verdict_code(&job(
                None,
                Some(&json!({"code": "runner_failed", "retryable": false}))
            )),
            EXIT_INFRA
        );
        assert_eq!(
            verdict_code(&job(
                None,
                Some(&json!({"code": "sandbox_not_configured", "retryable": false}))
            )),
            EXIT_USAGE
        );
    }

    #[test]
    fn the_url_falls_back_to_the_environment_and_trails_no_slash() {
        assert_eq!(
            resolve_url(None, Some("http://127.0.0.1:8687/".to_owned())).unwrap(),
            "http://127.0.0.1:8687"
        );
        assert!(matches!(
            resolve_url(None, None).unwrap_err(),
            ClientError::Usage(_)
        ));
        assert!(matches!(
            resolve_url(Some("ftp://x"), None).unwrap_err(),
            ClientError::Usage(_)
        ));
    }

    #[test]
    fn the_token_prefers_the_flag_then_git_config_and_ignores_blanks() {
        assert_eq!(
            resolve_token(Some(" flag ".to_owned()), Some("git".to_owned())).as_deref(),
            Some("flag")
        );
        assert_eq!(
            resolve_token(None, Some("git".to_owned())).as_deref(),
            Some("git")
        );
        assert_eq!(
            resolve_token(Some("   ".to_owned()), Some("git".to_owned())).as_deref(),
            Some("git"),
            "a blank flag must not mask a configured token"
        );
        assert_eq!(resolve_token(None, Some("  ".to_owned())), None);
        assert_eq!(resolve_token(None, None), None);
    }

    #[test]
    fn only_a_rolling_deployments_statuses_are_transient_polls() {
        for status in [500, 502, 503, 504] {
            assert!(
                is_transient_poll_status(reqwest::StatusCode::from_u16(status).unwrap()),
                "{status} must be retried"
            );
        }
        for status in [200, 201, 401, 403, 404, 409, 429] {
            assert!(
                !is_transient_poll_status(reqwest::StatusCode::from_u16(status).unwrap()),
                "{status} is an answer, not a rollout"
            );
        }
    }

    #[test]
    fn the_authorization_header_is_only_added_when_a_token_exists() {
        let client = reqwest::Client::new();
        let with = authorize(client.get("http://127.0.0.1:1/health"), Some("t"))
            .build()
            .unwrap();
        assert_eq!(
            with.headers().get(reqwest::header::AUTHORIZATION).unwrap(),
            "Bearer t"
        );
        let without = authorize(client.get("http://127.0.0.1:1/health"), None)
            .build()
            .unwrap();
        assert!(
            without
                .headers()
                .get(reqwest::header::AUTHORIZATION)
                .is_none()
        );
    }

    #[test]
    fn a_failed_gate_wins_over_infrastructure_and_usage() {
        assert_eq!(combined_exit(&[EXIT_OK, EXIT_OK]), EXIT_OK);
        assert_eq!(combined_exit(&[EXIT_OK, EXIT_FAILED]), EXIT_FAILED);
        assert_eq!(combined_exit(&[EXIT_INFRA, EXIT_OK]), EXIT_INFRA);
        assert_eq!(combined_exit(&[EXIT_USAGE, EXIT_OK]), EXIT_USAGE);
        assert_eq!(
            combined_exit(&[EXIT_USAGE, EXIT_INFRA]),
            EXIT_INFRA,
            "infrastructure is more serious than an unsupported kind"
        );
        assert_eq!(
            combined_exit(&[EXIT_INFRA, EXIT_FAILED]),
            EXIT_FAILED,
            "a failed check blocks whatever else happened"
        );
    }

    #[test]
    fn an_invocation_key_is_unique_per_call_and_never_the_tree_alone() {
        let first = invocation_key("abc", JobKind::Check);
        let second = invocation_key("abc", JobKind::Check);
        assert_ne!(
            first, second,
            "two runs on the same tree must not share a job"
        );
        assert_eq!(first.len(), 64, "sha256 hex");
        assert!(first.chars().all(|c| c.is_ascii_hexdigit()));
    }

    /// A server that accepts connections and never answers, counting them.
    async fn stalling_server() -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a local port");
        let address = listener.local_addr().expect("local addr");
        let accepts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&accepts);
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                // Keep the connection open so the client, not the peer, ends the attempt.
                held.push(socket);
            }
        });
        (format!("http://{address}/api/sources"), accepts)
    }

    #[tokio::test]
    async fn a_write_is_not_retried_after_the_connection_was_made() {
        let (url, accepts) = stalling_server().await;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(100))
            .build()
            .unwrap();
        let result = send_with_retry(RetryPolicy::Writes, || client.post(&url)).await;
        assert!(result.is_err(), "a timed-out write is infrastructure");
        assert_eq!(
            accepts.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a write the server may already have applied must not be sent twice"
        );
    }

    #[tokio::test]
    async fn a_read_is_retried_after_the_connection_was_made() {
        let (url, accepts) = stalling_server().await;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(100))
            .build()
            .unwrap();
        let result = send_with_retry(RetryPolicy::Reads, || client.get(&url)).await;
        assert!(result.is_err());
        assert_eq!(
            accepts.load(std::sync::atomic::Ordering::SeqCst),
            usize::try_from(TRANSPORT_ATTEMPTS).unwrap(),
            "a read changes nothing and may be retried"
        );
    }
}
