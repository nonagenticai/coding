//! The worker loop: claim, heartbeat, execute, finish — plus the reaper that recovers leases
//! abandoned by a worker that died.
//!
//! M1's production executor is the kata sandbox: one Pod per claimed job, polled to a terminal
//! state, logged once, and always deleted. Lease discipline stays in this module; the Pod is
//! only ever touched through [`Sandbox`], so the loop's tests never need a cluster.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio::sync::Semaphore;

use crate::domain::{JobError, JobInput, JobKind, Profile, Source};
use crate::error::AppError;
use crate::github_app::GitHubApp;
use crate::job_tier::{CALL_KINDS, JobTier, LIGHT_KINDS};
use crate::log_text;
use crate::node_memory::{self, MemoryFloor, MemoryGate};
use crate::routes::sessions::engine::kube::SessionKube;
use crate::runner::result::{OUT_OF_MEMORY, SOURCE_UNAVAILABLE};
use crate::sandbox::{
    LOG_BYTE_CAP, PodFailure, PodShape, PodState, Sandbox, SandboxError, log_was_truncated,
};
use crate::source_archive::{self, PackFile};
use crate::store::{self, JobClaim, LeaseOwner, LightJobs, Slot};
use crate::workspace::{self, Tree};
use crate::workspace_archive::batch_ranges;
use crate::workspace_store;
use crate::workspace_transfer::{PackedArchive, Published, Transfer};

/// What an executor resolves to. Boxed so the loop can be driven with a substitute in tests and
/// so each `JobKind` can dispatch to its own implementation from M1 on.
pub type ExecutorFuture = Pin<Box<dyn Future<Output = Result<Value, JobError>> + Send + 'static>>;

/// A job executor. `Fn` (not `FnMut`) so one instance can be shared without a lock.
pub type JobExecutor = dyn Fn(JobClaim) -> ExecutorFuture + Send + Sync;

/// How the loop paces itself.
#[derive(Debug, Clone)]
pub struct WorkerSettings {
    /// A claim stays valid without a heartbeat for this long.
    pub lease_seconds: i64,
    /// How often the owner renews its lease; must stay well under `lease_seconds`.
    pub heartbeat_interval: Duration,
    /// Sleep between empty polls.
    pub poll_interval: Duration,
    /// How often the reaper looks for abandoned leases.
    pub reap_interval: Duration,
    /// Age after which the orphan-Pod reaper deletes a runner Pod that carries no
    /// `coding.io/reap-at` annotation (an older build). A Pod created by this version is reaped
    /// by its own job deadline instead, so a long job is never killed by this fallback.
    pub pod_deadline_seconds: u64,
    /// How many heavy jobs this process runs at once. Each slot has its own fencing token.
    pub concurrency: usize,
    /// Slots that claim only light jobs, so a short job does not wait behind a long one. Zero
    /// turns them off: the general slots then take light jobs too, in queue order.
    pub light_concurrency: usize,
    /// The free node memory below which no light Pod starts. It also turns the lanes per tier on:
    /// with `None` the slots claim as before there were tiers (see [`lanes`]).
    pub memory_floor: Option<MemoryFloor>,
}

impl Default for WorkerSettings {
    fn default() -> Self {
        Self {
            lease_seconds: 60,
            heartbeat_interval: Duration::from_secs(15),
            poll_interval: Duration::from_secs(1),
            reap_interval: Duration::from_secs(30),
            pod_deadline_seconds: 900,
            concurrency: DEFAULT_CONCURRENCY,
            light_concurrency: DEFAULT_LIGHT_CONCURRENCY,
            memory_floor: None,
        }
    }
}

/// The default number of concurrent jobs. Four 1-CPU/2-GiB Pods fit the `coding-runs` quota
/// (8 CPU requested, 24 GiB requested) with room for a second job later.
const DEFAULT_CONCURRENCY: usize = 4;
/// Upper bound on `CODING_WORKER_CONCURRENCY`: the kata quota is 8 CPU and the worker's pool is
/// 10 connections. Raising this is a deliberate, measured change, not an env tweak.
const MAX_CONCURRENCY: usize = 8;
/// `CODING_WORKER_CONCURRENCY`: how many jobs this worker process runs at once.
const CONCURRENCY_ENV: &str = "CODING_WORKER_CONCURRENCY";

/// The default number of light slots: one, so a short job no longer waits behind a long one.
const DEFAULT_LIGHT_CONCURRENCY: usize = 1;
/// Upper bound on `CODING_WORKER_LIGHT_CONCURRENCY`; each light Pod is limited to 2 GiB.
const MAX_LIGHT_CONCURRENCY: usize = 4;
/// `CODING_WORKER_LIGHT_CONCURRENCY`: slots that claim only light jobs. Zero turns them off. More
/// than one needs the memory floor of [`node_memory`].
const LIGHT_CONCURRENCY_ENV: &str = "CODING_WORKER_LIGHT_CONCURRENCY";

/// Slots for jobs that only wait (`ci_wait`), beside the others. They need no Pod and hold no other
/// slot, so a wait never delays work; the number bounds the polls against the GitHub rate limit.
const WAIT_CONCURRENCY: usize = 4;
/// Slots for the GitHub calls the worker makes itself ([`CALL_KINDS`]), beside the others. Few,
/// because a delivery packs a whole tree in this process.
const CALL_CONCURRENCY: usize = 2;

/// Parse `CODING_WORKER_CONCURRENCY`.
fn concurrency_from(raw: Option<&str>) -> usize {
    slots_from(
        CONCURRENCY_ENV,
        raw,
        DEFAULT_CONCURRENCY,
        1,
        MAX_CONCURRENCY,
    )
}

/// Parse `CODING_WORKER_LIGHT_CONCURRENCY`.
fn light_concurrency_from(raw: Option<&str>) -> usize {
    slots_from(
        LIGHT_CONCURRENCY_ENV,
        raw,
        DEFAULT_LIGHT_CONCURRENCY,
        0,
        MAX_LIGHT_CONCURRENCY,
    )
}

/// The light slots this worker may use. Without a memory floor nothing stops a second light Pod from
/// filling the node beside a heavy one, so there is at most one light slot then.
fn guarded_light_concurrency(wanted: usize, floor: Option<&MemoryFloor>) -> usize {
    if floor.is_none() && wanted > 1 {
        tracing::warn!(
            wanted,
            "{LIGHT_CONCURRENCY_ENV} above 1 needs {} and {}; using 1",
            node_memory::METRICS_URL_ENV,
            node_memory::METRICS_INSTANCE_ENV
        );
        return 1;
    }
    wanted
}

/// Parse a slot count. Unset/empty keeps the default; a value below `min`, a non-integer or an
/// oversized value is a warning and a fallback, never a refusal to start — a mistyped env var
/// must not take the worker down.
fn slots_from(env: &str, raw: Option<&str>, default: usize, min: usize, max: usize) -> usize {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return default;
    };
    match raw.parse::<usize>() {
        Ok(value) if value < min => {
            tracing::warn!(
                env,
                value = raw,
                min,
                "below the minimum; using the default"
            );
            default
        }
        Ok(value) if value > max => {
            tracing::warn!(
                env,
                value = raw,
                max,
                "above the supported maximum; clamped"
            );
            max
        }
        Ok(value) => value,
        Err(_) => {
            tracing::warn!(env, value = raw, "not an integer; using the default");
            default
        }
    }
}

/// How often the executor polls a running Pod. Nothing streams: the whole log is read once, when
/// the job ends, and a running job's tail every [`PROGRESS_INTERVAL`]. Every poll is one Get per running Pod (at most
/// `concurrency`, four), so this is cheap; the interval is the delay between a Pod finishing and
/// its verdict being recorded, which a developer waits through.
const STATE_POLL_INTERVAL: Duration = Duration::from_millis(500);
/// How much extra time a Pod may spend scheduling and pulling before its job deadline starts.
/// The runner's own clock starts when its container does, not when the Pod is created, so a cold
/// image pull would otherwise eat the job's budget and the worker would delete the Pod before the
/// runner could write its structured timeout.
const STARTUP_GRACE: Duration = Duration::from_secs(120);
/// The runner times itself out this long before the worker's deadline, so it can still write its
/// result line (its timeout path waits up to two 2 s pump graces first) and the worker can read
/// it before deleting the Pod.
const RUNNER_DEADLINE_MARGIN_SECONDS: i64 = 15;
/// How many trailing log lines the executor asks the API for. The byte cap is enforced by
/// [`Sandbox::logs`] regardless.
const LOG_TAIL_LINES: u32 = 2000;
/// How long after a Pod starts its first progress event is written, and the time between later
/// ones. An event is written only when the phase or the tail changed.
const PROGRESS_FIRST: Duration = Duration::from_secs(2);
const PROGRESS_INTERVAL: Duration = Duration::from_secs(15);
/// The most log tail one progress event carries.
const PROGRESS_TAIL_BYTES: usize = 2 * 1024;
/// The longest a progress step may hold up the Pod poll. Progress is dropped, never waited for.
const PROGRESS_TIMEOUT: Duration = Duration::from_secs(3);
/// The longest a cancelled job's Pod is kept to save its log.
const CANCEL_LOG_TIMEOUT: Duration = Duration::from_secs(5);
/// The most a job's log is retained as a `runner_log` artifact (raw bytes before JSON
/// escaping and gzip). Bounded so the JSON payload stays inside the artifact transport caps.
const MAX_RETAINED_LOG_BYTES: usize = 4 * 1024 * 1024;
/// Artifact kind and format of the retained Pod log (`POST /api/jobs/artifacts`).
const RUNNER_LOG_KIND: &str = "runner_log";
const RUNNER_LOG_FORMAT: &str = "coding.log/1";
/// How long the worker waits for the cancel-flag read before it polls the Pod anyway. A stalled
/// database must not stop pod-state polling; the lease heartbeat already owns the "database is
/// gone" decision.
const CANCEL_CHECK_TIMEOUT: Duration = Duration::from_secs(1);
/// Exit codes that mean the sandbox/VM was killed or could not run the container: the kata shim
/// died (255), the container was `SIGKILLed` (137, OOM or runtime) or `SIGTERMed` (143).
const INFRASTRUCTURE_EXIT_CODES: [i32; 3] = [255, 137, 143];
/// Markers the kata shim leaves when its agent is gone (pod status/message).
const KATA_STATUS_MARKERS: [&str; 4] = [
    "dead agent",
    "failed to ping agent",
    "deadlineexceeded",
    "agent is dead",
];
/// The same markers in the Pod log (narrower: `deadlineexceeded` can appear in a test's output).
const KATA_LOG_MARKERS: [&str; 3] = ["dead agent", "failed to ping agent", "agent is dead"];
/// Where this service's own API answers from inside the cluster. Only an `Upload` source needs
/// it, and only that kind fails without it — a worker that refuses to start because a later
/// feature is unconfigured would take the git and inline jobs down with it.
const API_URL_ENV: &str = "CODING_API_URL";
/// An upload older than this is deleted unless a queued or running job still references it.
const SOURCE_RETENTION_SECONDS: i64 = 2 * 60 * 60;
/// `CODING_WORKSPACE_RETENTION_SECONDS`: default age after which an untouched workspace (and its
/// blobs) is reaped. Seven days keeps a multi-day agent session alive without unbounded growth.
/// The sweep never deletes a workspace that still holds unfinished work — uncommitted changes,
/// unpushed commits, an open conflict, a running merge or rebase, an active ingest or a
/// non-ready state — and logs each kept workspace with its reasons.
const WORKSPACE_RETENTION_ENV: &str = "CODING_WORKSPACE_RETENTION_SECONDS";
const DEFAULT_WORKSPACE_RETENTION_SECONDS: i64 = 7 * 24 * 60 * 60;
/// `CODING_RUNNER_LOG_RETENTION_SECONDS`: age after which the content of a job's `runner_log`
/// artifact is dropped. Nothing else of the job is.
const RUNNER_LOG_RETENTION_ENV: &str = "CODING_RUNNER_LOG_RETENTION_SECONDS";
const DEFAULT_RUNNER_LOG_RETENTION_SECONDS: i64 = 30 * 24 * 60 * 60;
/// Logs dropped per reaper tick.
const RUNNER_LOG_EXPIRY_BATCH: i64 = 200;
/// Terminal jobs keep their idempotency key this long, then the reaper clears it.
const IDEMPOTENCY_RETENTION_SECONDS: i64 = 7 * 24 * 60 * 60;

/// The production executor, boxed for [`run_with`]. The sandbox is captured, so a test can
/// inject one pointed at a local stub and the worker loop never learns the difference.
///
/// The pool rides along for one reason: a cancel must delete the running Pod while the job
/// runs, not after it finishes. The identity for that check is the claim's own fencing token,
/// never the process `worker_id`: a stale slot must not read the cancel flag of a re-lease.
pub fn sandbox_executor(
    sandbox: Sandbox,
    pool: PgPool,
    api_url: Option<String>,
    github_app: Option<Arc<GitHubApp>>,
) -> Box<JobExecutor> {
    sandbox_executor_with(sandbox, pool, api_url, github_app, Transfer::default())
}

/// [`sandbox_executor`] with the worker's blob cache and source relay.
#[allow(clippy::too_many_lines)] // reason: one linear tenant-resolve and kind-dispatch table.
pub fn sandbox_executor_with(
    sandbox: Sandbox,
    pool: PgPool,
    api_url: Option<String>,
    github_app: Option<Arc<GitHubApp>>,
    transfer: Transfer,
) -> Box<JobExecutor> {
    Box::new(move |claim: JobClaim| -> ExecutorFuture {
        let sandbox = sandbox.clone();
        let pool = pool.clone();
        let api_url = api_url.clone();
        let github_app = github_app.clone();
        let transfer = transfer.clone();
        Box::pin(async move {
            // Resolve the claim's tenant GitHub context once from its rows only. A tenant with
            // no rows or no active installation fails closed before any GitHub call.
            let legacy = crate::tenant_github::LegacyTenantDefaults {
                github_app: github_app.as_deref(),
                allowlists: crate::tenant_github::RepoAllowlists::default(),
                key_root: crate::github_app::configured_tenant_key_root(),
            };
            let needs_github = claim_needs_github(&claim);
            let audit_tenant = claim.tenant_id.clone();
            let audit_op = claim.kind.as_str();
            let audit_repo = crate::tenant_github::repo_from_input(&claim.input);
            let result = async {
                let resolved = crate::tenant_github::resolve(&pool, &claim.tenant_id, &legacy)
                    .await
                    .map_err(app_to_job)?;
                if resolved.app().is_none() && needs_github {
                    return Err(JobError {
                        code: crate::tenant_github::APP_NOT_INSTALLED_CODE.to_owned(),
                        message: format!(
                            "tenant {} has no active GitHub App installation",
                            claim.tenant_id
                        ),
                        details: None,
                        retryable: false,
                    });
                }
                let app = resolved.app();
                // `github_op` never reaches the sandbox: the worker performs the delivery with
                // the App's write token, so no Pod ever holds it. The read kinds are the same:
                // the worker reads with the tenant token, no Pod and no source tree.
                if claim.kind == crate::domain::JobKind::GithubOp {
                    crate::deliver::execute_with_allowlist(
                        &pool,
                        app,
                        claim,
                        &resolved.allowlists.output_repos,
                    )
                    .await
                } else if claim.kind == crate::domain::JobKind::Github {
                    crate::github::execute_with_allowlist(
                        app,
                        claim,
                        &resolved.allowlists.source_repos,
                        &resolved.allowlists.output_repos,
                    )
                    .await
                } else if matches!(
                    claim.kind,
                    crate::domain::JobKind::RepoTree | crate::domain::JobKind::RepoFile
                ) {
                    crate::read::execute_with_allowlist(
                        app,
                        claim,
                        &resolved.allowlists.source_repos,
                    )
                    .await
                } else if claim.kind == crate::domain::JobKind::RepoCreate {
                    crate::repo_create::execute_with_allowlist(
                        app,
                        claim,
                        &resolved.allowlists.create_orgs,
                    )
                    .await
                } else if claim.kind == crate::domain::JobKind::CiWait {
                    crate::ci_wait::execute_with_allowlist(
                        app,
                        claim,
                        &resolved.allowlists.source_repos,
                    )
                    .await
                } else if claim.kind == crate::domain::JobKind::Hunt {
                    crate::hunt::execute(&pool, app, claim).await
                } else if claim.kind == crate::domain::JobKind::ClosureAudit {
                    crate::closure_audit::execute(&pool, app, claim).await
                } else if matches!(
                    claim.kind,
                    crate::domain::JobKind::Graph
                        | crate::domain::JobKind::Diagram
                        | crate::domain::JobKind::Architecture
                        | crate::domain::JobKind::Traceability
                        | crate::domain::JobKind::Impact
                        | crate::domain::JobKind::Redundancy
                ) {
                    crate::intelligence_jobs::execute(&pool, app, claim).await
                } else {
                    execute_sandbox_with_context(
                        &sandbox,
                        &pool,
                        api_url.as_deref(),
                        app,
                        &resolved.allowlists.source_repos,
                        &transfer,
                        claim,
                    )
                    .await
                }
            }
            .await;
            if needs_github {
                crate::tenant_github::audit_job_outcome(
                    &pool,
                    &audit_tenant,
                    audit_op,
                    &audit_repo,
                    &result,
                )
                .await;
            }
            result
        })
    })
}

/// Whether a job claim needs GitHub access (and therefore an active tenant installation).
fn claim_needs_github(claim: &JobClaim) -> bool {
    if matches!(
        claim.kind,
        crate::domain::JobKind::GithubOp
            | crate::domain::JobKind::Github
            | crate::domain::JobKind::RepoTree
            | crate::domain::JobKind::RepoFile
            | crate::domain::JobKind::RepoCreate
            | crate::domain::JobKind::CiWait
    ) {
        return true;
    }
    let is_git = |value: &Value| value.get("kind").and_then(Value::as_str) == Some("git");
    if claim.input.get("source").is_some_and(is_git) {
        return true;
    }
    claim
        .input
        .get("sources")
        .and_then(Value::as_array)
        .is_some_and(|entries| {
            entries
                .iter()
                .any(|entry| entry.get("source").is_some_and(is_git))
        })
}

/// Resolve every source a job names into the source the Pod will see.
///
/// Uploads and workspaces become fetch URLs with a capability token minted for this attempt and
/// the archive's sha256 for the Pod to verify. A github.com git source is fetched service-side
/// with the tenant's installation token and handed to the Pod as the same uploaded-archive
/// transport, so no installation token ever enters a Pod spec.
struct Prepared {
    input: Value,
    /// `{id, revision}` for every workspace the job read, reported on the result.
    workspaces: Vec<Value>,
    /// For `evaluate`: the diff of the trial edits and the applied operation outcomes.
    evaluate: Option<Value>,
    /// The kind the Pod should run for `evaluate` (`check` unless the caller chose another
    /// runnable kind such as `test`).
    kind: Option<JobKind>,
}

/// Whether preparing a job's sources packs and publishes the archives its Pod fetches, or only
/// resolves their fingerprint-equivalent shape for a pre-publish adoption probe.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PrepareMode {
    /// Pack and publish every source the Pod fetches.
    Publish,
    /// Resolve and validate the sources without packing or publishing; a workspace, upload or
    /// allowlisted GitHub source becomes the `{"kind":"upload"}` placeholder the spec
    /// fingerprint normalizes a published upload to.
    FingerprintOnly,
}

async fn prepare_input(
    pool: &PgPool,
    api_url: Option<&str>,
    github_app: Option<&GitHubApp>,
    source_repos: &[String],
    transfer: &Transfer,
    claim: &JobClaim,
    mode: PrepareMode,
) -> Result<Prepared, JobError> {
    let mut input = claim.input.clone();
    let mut workspaces: Vec<Value> = Vec::new();

    if claim.kind == JobKind::Evaluate {
        return prepare_evaluate(pool, api_url, transfer, claim, input, mode).await;
    }
    if claim.kind == JobKind::Analyze {
        prepare_analyze_base_snapshot(pool, api_url, transfer, claim, &mut input, mode).await?;
    }

    // The pre-multi-source form: one source, prepared exactly as it always was.
    if let Some(source) = input.get("source").cloned() {
        let mut source = source;
        if let Some(usage) = prepare_source(
            pool,
            api_url,
            github_app,
            source_repos,
            transfer,
            claim,
            &mut source,
            mode,
        )
        .await?
        {
            workspaces.push(usage);
        }
        input["source"] = source;
    }

    // The multi-source form: every entry's own `source`, each prepared the same way.
    if let Some(sources) = input.get("sources").and_then(Value::as_array).cloned() {
        let mut prepared = Vec::with_capacity(sources.len());
        for entry in sources {
            let mut entry = entry;
            if let Some(source) = entry.get("source").cloned() {
                let mut source = source;
                if let Some(usage) = prepare_source(
                    pool,
                    api_url,
                    github_app,
                    source_repos,
                    transfer,
                    claim,
                    &mut source,
                    mode,
                )
                .await?
                {
                    workspaces.push(usage);
                }
                entry["source"] = source;
            }
            prepared.push(entry);
        }
        input["sources"] = Value::Array(prepared);
    }
    Ok(Prepared {
        input,
        workspaces,
        evaluate: None,
        kind: None,
    })
}

/// A workspace revision conflict: the workspace moved past the revision the caller pinned.
fn revision_conflict(id: &str, current_revision: i64, expected: i64) -> JobError {
    JobError {
        code: "revision_conflict".to_owned(),
        message: format!(
            "workspace {id} is at revision {current_revision}, not the expected {expected}"
        ),
        details: Some(json!({"current_revision": current_revision})),
        retryable: false,
    }
}

/// Refuse a stale workspace revision pin before any snapshot upload or Pod creation.
pub(crate) fn check_revision_pin(
    id: &str,
    current_revision: i64,
    pinned: Option<i64>,
) -> Result<(), JobError> {
    match pinned {
        Some(expected) if expected != current_revision => {
            Err(revision_conflict(id, current_revision, expected))
        }
        _ => Ok(()),
    }
}

/// The revision this job was submitted with, or that an earlier attempt ran on, if one is
/// recorded. Every attempt uses that revision: a Pod of the earlier attempt may be adopted, and
/// its verdict must not be reported for content it never saw.
async fn first_attempt_revision(
    pool: &PgPool,
    claim: &JobClaim,
    workspace_id: &str,
) -> Result<Option<i64>, JobError> {
    store::job_workspace_revision(pool, &claim.id, workspace_id)
        .await
        .map_err(app_to_job)
}

/// The number and tree of the workspace revision a worker-side job reads: the one it was submitted
/// with, or the current one for a job without a recorded revision.
pub(crate) async fn load_job_workspace(
    pool: &PgPool,
    claim: &JobClaim,
    workspace_id: &str,
    pinned: Option<i64>,
) -> Result<(i64, Tree), JobError> {
    let recorded = first_attempt_revision(pool, claim, workspace_id).await?;
    let (revision, tree) = Transfer::new(None, None)
        .load_tree(pool, &claim.tenant_id, workspace_id, recorded)
        .await
        .map_err(app_to_job)?;
    check_revision_pin(workspace_id, revision, pinned)?;
    Ok((revision, tree))
}

/// Record the revision this job runs on, before a Pod can exist for it. The probe for an existing
/// Pod records nothing.
async fn keep_revision(
    pool: &PgPool,
    claim: &JobClaim,
    workspace_id: &str,
    revision: i64,
    mode: PrepareMode,
) -> Result<(), JobError> {
    if mode == PrepareMode::FingerprintOnly {
        return Ok(());
    }
    let kept = store::keep_job_workspace_revision(pool, &claim.id, workspace_id, revision)
        .await
        .map_err(app_to_job)?;
    match kept {
        Some(kept) if kept != revision => Err(JobError {
            code: "workspace_unavailable".to_owned(),
            message: format!(
                "another attempt of this job runs on revision {kept} of workspace {workspace_id}"
            ),
            details: None,
            retryable: true,
        }),
        _ => Ok(()),
    }
}

/// Read the optional `revision` pin from a workspace source JSON value.
fn parse_revision_pin(source: &Value) -> Result<Option<i64>, JobError> {
    match source.get("revision") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            let revision = value.as_i64().ok_or_else(|| {
                invalid_spec("workspace source revision must be a non-negative integer".to_owned())
            })?;
            if revision < 0 {
                return Err(invalid_spec(
                    "workspace source revision must be a non-negative integer".to_owned(),
                ));
            }
            Ok(Some(revision))
        }
    }
}

/// Prepare an `evaluate` claim: trial-apply `input.evaluate.changes` to an ephemeral copy of the
/// target workspace tree (never persisted), snapshot each referenced workspace into the upload
/// transport once, and let the Pod run the selected plan for every slice.
// reason: one linear flow over the single-source and multi-slice forms; the order is the contract.
#[allow(clippy::too_many_lines)]
/// Refuse trial changes that target a path inside a read-only workspace root.
async fn check_evaluate_writable(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    changes: &[workspace::EditOp],
) -> Result<(), JobError> {
    if changes.is_empty() {
        return Ok(());
    }
    let roots = workspace_store::roots(pool, tenant, workspace_id)
        .await
        .map_err(app_to_job)?;
    for op in changes {
        for path in workspace::op_paths(op) {
            if let Err(error) = workspace_store::check_op_writable(&roots, path) {
                return Err(JobError {
                    code: error.code().to_owned(),
                    message: error.to_string(),
                    details: None,
                    retryable: false,
                });
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)] // reason: one evaluate preparation over the single- and multi-slice forms.
async fn prepare_evaluate(
    pool: &PgPool,
    api_url: Option<&str>,
    transfer: &Transfer,
    claim: &JobClaim,
    mut input: Value,
    mode: PrepareMode,
) -> Result<Prepared, JobError> {
    let parsed: JobInput = serde_json::from_value(claim.input.clone())
        .map_err(|err| invalid_spec(format!("evaluate input is not a valid JobInput: {err}")))?;
    let spec = parsed.evaluate.clone().unwrap_or_default();
    let eval_kind = spec.kind.unwrap_or(JobKind::Check);
    let to_bytes = |source: &Tree| -> BTreeMap<String, Vec<u8>> {
        source
            .iter()
            .map(|(path, file)| (path.clone(), file.data.clone()))
            .collect()
    };

    if parsed.sources.is_empty() {
        let Some(Source::Workspace { id, revision }) = parsed.source.clone() else {
            return Err(invalid_spec(
                "kind evaluate requires input.source = {\"kind\": \"workspace\", \"id\": …}"
                    .to_owned(),
            ));
        };
        let first = first_attempt_revision(pool, claim, &id).await?;
        let (current, original) = transfer
            .load_tree(pool, &claim.tenant_id, &id, first)
            .await
            .map_err(app_to_job)?;
        check_revision_pin(&id, current, revision)?;
        check_revision_pin(&id, current, spec.expected_revision)?;
        keep_revision(pool, claim, &id, current, mode).await?;
        check_evaluate_writable(pool, &claim.tenant_id, &id, &spec.changes).await?;
        let (tree, outcomes) = if spec.changes.is_empty() {
            (original.clone(), Vec::new())
        } else {
            workspace::apply_ops_full(&original, &spec.changes).map_err(|error| JobError {
                code: error.code().to_owned(),
                message: error.to_string(),
                details: None,
                retryable: false,
            })?
        };
        let diff = workspace::diff_trees(&to_bytes(&original), &to_bytes(&tree), None);
        let profile = spec.profile.unwrap_or_else(|| detect_profile(&tree));
        let source =
            workspace_upload_source(pool, api_url, transfer, claim, &id, &tree, mode).await?;
        if let Some(object) = input.as_object_mut() {
            object.remove("evaluate");
            if profile.is_rust() {
                object.remove("profile");
            } else {
                object.insert(
                    "profile".to_owned(),
                    Value::String(profile.as_str().to_owned()),
                );
            }
            object.insert("source".to_owned(), source);
        }
        return Ok(Prepared {
            input,
            workspaces: vec![json!({"id": id, "revision": current})],
            evaluate: Some(json!({"diff": diff, "changes": outcomes})),
            kind: Some(eval_kind),
        });
    }

    // Multi-slice form: every named source is a workspace slice; `target` (default `target`, or
    // the only slice) names the workspace whose snapshot receives the trial changes.
    let target_name = spec
        .target
        .as_deref()
        .or_else(|| {
            parsed
                .sources
                .iter()
                .any(|named| named.name == "target")
                .then_some("target")
        })
        .or_else(|| (parsed.sources.len() == 1).then_some(parsed.sources[0].name.as_str()))
        .ok_or_else(|| {
            invalid_spec(
                "kind evaluate with several sources requires input.evaluate.target naming the \
                 slice whose workspace is evaluated"
                    .to_owned(),
            )
        })?;
    let target_slice = parsed
        .sources
        .iter()
        .find(|named| named.name == target_name)
        .ok_or_else(|| {
            invalid_spec(format!(
                "input.evaluate.target {target_name:?} names no source in input.sources"
            ))
        })?;
    let Source::Workspace { id: target_id, .. } = target_slice.source.clone() else {
        return Err(invalid_spec(format!(
            "evaluate target slice {target_name:?} is not a workspace source"
        )));
    };
    let mut ids: Vec<String> = Vec::new();
    let mut pins: BTreeMap<String, Option<i64>> = BTreeMap::new();
    for named in &parsed.sources {
        let Source::Workspace { id, revision } = &named.source else {
            return Err(invalid_spec(
                "kind evaluate with input.sources requires every source to be a workspace"
                    .to_owned(),
            ));
        };
        let slot = pins.entry(id.clone()).or_insert(*revision);
        match (*slot, *revision) {
            (Some(a), Some(b)) if a != b => {
                return Err(invalid_spec(format!(
                    "source slices for workspace {id} pin different revisions {a} and {b}"
                )));
            }
            (None, Some(b)) => *slot = Some(b),
            _ => {}
        }
        if !ids.contains(id) {
            ids.push(id.clone());
        }
    }
    let mut uploads: BTreeMap<String, Value> = BTreeMap::new();
    let mut usages: Vec<Value> = Vec::new();
    let mut evaluation: Option<Value> = None;
    for id in &ids {
        let first = first_attempt_revision(pool, claim, id).await?;
        let (current, original) = transfer
            .load_tree(pool, &claim.tenant_id, id, first)
            .await
            .map_err(app_to_job)?;
        let pinned = pins.get(id).copied().flatten();
        check_revision_pin(id, current, pinned)?;
        keep_revision(pool, claim, id, current, mode).await?;
        let tree = if *id == target_id {
            check_revision_pin(id, current, spec.expected_revision)?;
            check_evaluate_writable(pool, &claim.tenant_id, id, &spec.changes).await?;
            let (tree, outcomes) = if spec.changes.is_empty() {
                (original.clone(), Vec::new())
            } else {
                workspace::apply_ops_full(&original, &spec.changes).map_err(|error| JobError {
                    code: error.code().to_owned(),
                    message: error.to_string(),
                    details: None,
                    retryable: false,
                })?
            };
            let diff = workspace::diff_trees(&to_bytes(&original), &to_bytes(&tree), None);
            evaluation = Some(json!({"diff": diff, "changes": outcomes}));
            tree
        } else {
            original
        };
        let upload =
            workspace_upload_source(pool, api_url, transfer, claim, id, &tree, mode).await?;
        uploads.insert(id.clone(), upload);
        usages.push(json!({"id": id, "revision": current}));
    }
    if let Some(object) = input.as_object_mut() {
        object.remove("evaluate");
        object.remove("profile");
        object.remove("source");
        if let Some(sources) = object.get_mut("sources").and_then(Value::as_array_mut) {
            for entry in sources {
                let Some(id) = entry
                    .get("source")
                    .and_then(|source| source.get("id"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                else {
                    continue;
                };
                if let Some(upload) = uploads.get(&id) {
                    entry["source"] = upload.clone();
                }
            }
        }
    }
    Ok(Prepared {
        input,
        workspaces: usages,
        evaluate: Some(evaluation.unwrap_or_else(|| json!({}))),
        kind: Some(eval_kind),
    })
}

/// Detect a workspace tree's toolchain profile for `evaluate` in the documented precedence:
/// Rust (`Cargo.toml`), Python (`pyproject.toml`), JS (`package.json`/`tsconfig.json`), Go
/// (`go.mod`), C/C++ (`CMakeLists.txt`/`Makefile`), Java (`pom.xml`/`build.gradle(.kts)`), C#
/// (root `.sln`/`.csproj`), else Rust (the historical default).
fn detect_profile(tree: &Tree) -> Profile {
    if tree.contains_key("Cargo.toml") {
        Profile::Rust
    } else if tree.contains_key("pyproject.toml") {
        Profile::Python
    } else if tree.contains_key("package.json") || tree.contains_key("tsconfig.json") {
        Profile::Js
    } else if tree.contains_key("go.mod") {
        Profile::Go
    } else if tree.contains_key("CMakeLists.txt") || tree.contains_key("Makefile") {
        Profile::C
    } else if tree.contains_key("pom.xml")
        || tree.contains_key("build.gradle")
        || tree.contains_key("build.gradle.kts")
    {
        Profile::Java
    } else if tree_has_root_extension(tree, "sln") || tree_has_root_extension(tree, "csproj") {
        Profile::CSharp
    } else {
        Profile::Rust
    }
}

/// Whether a workspace tree carries a root file with `extension` (case-insensitive).
fn tree_has_root_extension(tree: &Tree, extension: &str) -> bool {
    tree.keys().any(|path| {
        !path.contains('/')
            && path
                .rsplit_once('.')
                .is_some_and(|(_, found)| found.eq_ignore_ascii_case(extension))
    })
}

/// Materialise the workspace revision an analyze request names in `changed.base_revision`.
///
/// A workspace source reaches a runner as a plain upload with no `.git` history, so the runner
/// cannot resolve a workspace revision on its own. When the request names a workspace revision
/// (`base_revision` is a non-negative integer) the worker loads that revision's tree from the
/// workspace store and uploads it as the server-prepared `analyze.base_snapshot`, so the
/// documentation and data-architecture families can diff against it without `.git`. A git ref
/// (non-integer) or a non-workspace source is left to the runner's own handling. A workspace
/// that is not `ready` is refused with `workspace_not_ready`.
async fn prepare_analyze_base_snapshot(
    pool: &PgPool,
    api_url: Option<&str>,
    transfer: &Transfer,
    claim: &JobClaim,
    input: &mut Value,
    mode: PrepareMode,
) -> Result<(), JobError> {
    let Some(base) = input
        .pointer("/analyze/changed/base_revision")
        .and_then(Value::as_str)
    else {
        return Ok(());
    };
    let Some(id) = input
        .get("source")
        .filter(|source| source.get("kind").and_then(Value::as_str) == Some("workspace"))
        .and_then(|source| source.get("id"))
        .and_then(Value::as_str)
        .map(str::to_owned)
    else {
        return Ok(());
    };
    let Ok(revision) = base.trim().parse::<i64>() else {
        return Ok(());
    };
    if revision < 0 {
        return Ok(());
    }
    workspace_store::ensure_ready(pool, &claim.tenant_id, &id)
        .await
        .map_err(app_to_job)?;
    let files = workspace_store::list_revision_files(pool, &claim.tenant_id, &id, revision)
        .await
        .map_err(app_to_job)?;
    let shas: BTreeSet<String> = files.iter().map(|file| file.sha256.clone()).collect();
    let blobs = workspace_store::load_blobs(pool, &claim.tenant_id, &shas)
        .await
        .map_err(app_to_job)?;
    // Blobs are content-addressed: files with identical content share one sha256. The shared
    // builder clones a hash several files use and errors on a missing blob, so duplicate files
    // stay in the base snapshot and a broken base fails instead of silently shrinking.
    let tree = workspace_store::tree_from_files(&id, files, blobs).map_err(app_to_job)?;
    if tree.is_empty() {
        return Ok(());
    }
    let upload = workspace_upload_source(
        pool,
        api_url,
        transfer,
        claim,
        &format!("{id}@{revision}"),
        &tree,
        mode,
    )
    .await?;
    if let Some(analyze) = input.get_mut("analyze").and_then(Value::as_object_mut) {
        analyze.insert("base_snapshot".to_owned(), upload);
    }
    Ok(())
}

/// Give one source whatever only the server can supply: an upload's fetch URL, capability token
/// and hash, a workspace snapshot turned into an upload, or a github.com clone fetched
/// service-side as an uploaded archive. Returns the `{id, revision}` of a workspace source for
/// the job result.
///
/// In [`PrepareMode::FingerprintOnly`] every source is resolved to the upload placeholder the
/// spec fingerprint normalizes a published upload to, without packing, publishing or cloning.
#[allow(clippy::too_many_arguments)] // reason: the resolved tenant context rides alongside the source being prepared.
async fn prepare_source(
    pool: &PgPool,
    api_url: Option<&str>,
    github_app: Option<&GitHubApp>,
    source_repos: &[String],
    transfer: &Transfer,
    claim: &JobClaim,
    source: &mut Value,
    mode: PrepareMode,
) -> Result<Option<Value>, JobError> {
    // `origin` is worker metadata attached to a prepared GitHub upload source for the cache
    // scope. A caller-supplied one is discarded so a job can never choose its own cache scope.
    if let Some(object) = source.as_object_mut() {
        object.remove("origin");
    }
    match source.get("kind").and_then(Value::as_str) {
        // The fingerprint normalizes a published upload source to its `kind`, so an upload
        // needs neither its minted token nor its hash for the probe.
        Some("upload") if mode == PrepareMode::FingerprintOnly => Ok(None),
        Some("upload") => {
            prepare_upload_source(pool, api_url, claim, source).await?;
            Ok(None)
        }
        Some("workspace") => {
            let id = source
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid_spec("a workspace source must name its id".to_owned()))?
                .to_owned();
            let revision = parse_revision_pin(source)?;
            let (uploaded, current_revision) = prepare_workspace_source_streaming(
                pool, api_url, transfer, claim, &id, revision, mode,
            )
            .await?;
            *source = uploaded;
            Ok(Some(json!({"id": id, "revision": current_revision})))
        }
        Some("git") => {
            let url = source
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if let Some(repo) = crate::github_app::github_repo_from_url(url) {
                if !crate::allowlist::repo_allowed(source_repos, &repo) {
                    return Err(JobError {
                        code: crate::tenant_github::SOURCE_REPO_NOT_ALLOWED_CODE.to_owned(),
                        message: format!(
                            "{repo} is not on the source allowlist; a git source may only clone \
                             an allowlisted repository"
                        ),
                        details: None,
                        retryable: false,
                    });
                }
                // An installation token never enters a Pod: fetch the tree here and hand the Pod
                // the ordinary uploaded-archive transport, whose capability token only reaches
                // this service.
                let app = github_app.ok_or_else(|| JobError {
                    code: crate::tenant_github::APP_NOT_INSTALLED_CODE.to_owned(),
                    message: format!(
                        "tenant {} has no active GitHub App installation",
                        claim.tenant_id
                    ),
                    details: None,
                    retryable: false,
                })?;
                let git_ref = source.get("ref").and_then(Value::as_str).unwrap_or("main");
                if mode == PrepareMode::FingerprintOnly {
                    // The fingerprint normalizes a published upload to its kind; skip the
                    // clone and the archive publish. The worker-set origin matches the published
                    // form so both sides fingerprint identically and keep the git cache scope.
                    *source = attach_git_origin(json!({ "kind": "upload" }), &repo, git_ref);
                    return Ok(None);
                }
                let fetched =
                    crate::workspace_git::fetch_tree(Some(app), source_repos, &repo, git_ref)
                        .await
                        .map_err(app_to_job)?;
                let uploaded = workspace_upload_source(
                    pool,
                    api_url,
                    transfer,
                    claim,
                    "git source",
                    &fetched.tree,
                    mode,
                )
                .await?;
                *source = attach_git_origin(uploaded, &repo, git_ref);
            }
            Ok(None)
        }
        _ => Ok(None),
    }
}

/// Attach the worker-validated git origin to a prepared upload source. The cache scope reads
/// `origin` to keep a GitHub-fetched source on its repository/branch prefixes; the worker strips
/// any caller-supplied `origin` before preparation and only attaches its own.
fn attach_git_origin(mut source: Value, repo: &str, git_ref: &str) -> Value {
    if let Some(object) = source.as_object_mut() {
        object.insert(
            "origin".to_owned(),
            json!({ "kind": "git", "repo": repo, "ref": git_ref }),
        );
    }
    source
}

/// Snapshot a workspace tree as a stored upload source and return its prepared upload value.
/// In [`PrepareMode::FingerprintOnly`] the tree is not packed or published: the value is the
/// upload placeholder the spec fingerprint normalizes a published upload to.
async fn workspace_upload_source(
    pool: &PgPool,
    api_url: Option<&str>,
    transfer: &Transfer,
    claim: &JobClaim,
    workspace_id: &str,
    tree: &Tree,
    mode: PrepareMode,
) -> Result<Value, JobError> {
    if tree.is_empty() {
        return Err(invalid_spec(format!(
            "workspace {workspace_id} is empty; there is nothing to run against"
        )));
    }
    if mode == PrepareMode::FingerprintOnly {
        return Ok(json!({ "kind": "upload" }));
    }
    let files: Vec<PackFile> = tree
        .iter()
        .map(|(path, file)| PackFile {
            path: path.clone(),
            data: file.data.clone(),
            executable: file.executable,
            symlink: file.symlink,
        })
        .collect();
    let blob = source_archive::pack(&files).map_err(|error| {
        invalid_spec(format!(
            "workspace {workspace_id} cannot be packed: {error}"
        ))
    })?;
    let sha256 = source_archive::sha256_hex(&blob);
    publish_archive(pool, api_url, transfer, claim, &sha256, files.len(), blob).await
}

/// Make a packed archive fetchable by this job's runner and return the prepared upload source.
async fn publish_archive(
    pool: &PgPool,
    api_url: Option<&str>,
    transfer: &Transfer,
    claim: &JobClaim,
    sha256: &str,
    files: usize,
    archive: Vec<u8>,
) -> Result<Value, JobError> {
    let published = transfer
        .publish(
            pool,
            api_url,
            PackedArchive {
                tenant: &claim.tenant_id,
                job_id: &claim.id,
                sha256,
                files,
                data: archive,
            },
        )
        .await
        .map_err(app_to_job)?;
    match published {
        Published::Relayed(source) => Ok(source),
        Published::Stored(id) => {
            let mut source = json!({"kind": "upload", "id": id});
            prepare_upload_source(pool, api_url, claim, &mut source).await?;
            Ok(source)
        }
    }
}

/// Blobs held in memory for one batch while streaming a workspace snapshot into an archive.
/// A single file can be up to [`crate::limits::MAX_FILE_BYTES`], so the budget is soft: a batch
/// always carries at least one file.
const SNAPSHOT_BATCH_BYTES: u64 = 8 * 1024 * 1024;
/// The most files one batch carries, so a tree of many tiny files is still streamed in bounded
/// chunks.
const SNAPSHOT_BATCH_FILES: usize = 256;
/// How many batches can sit in the channel between the DB reader and the blocking packer.
const PACK_CHANNEL_DEPTH: usize = 2;

/// One workspace archive is assembled and stored at a time: each holds its compressed archive
/// and its `sqlx` bind buffer, so concurrent packs multiply the worker's peak memory.
static PACK_SLOTS: OnceLock<Semaphore> = OnceLock::new();
/// Makes the spool file name unique within this process.
static SPOOL_SEQ: AtomicU64 = AtomicU64::new(0);

fn pack_slots() -> &'static Semaphore {
    PACK_SLOTS.get_or_init(|| Semaphore::new(1))
}

/// One entry handed from the async DB reader to the blocking tar/gzip writer.
struct StreamEntry {
    path: String,
    data: Vec<u8>,
    executable: bool,
    symlink: bool,
}

/// What the async reader sends to the blocking packer.
enum PackMessage {
    Entries(Vec<StreamEntry>),
    Finish,
}

/// Writes through to the spool file while hashing the compressed bytes and counting them.
struct HashingWriter<W: std::io::Write> {
    inner: W,
    hasher: Sha256,
    bytes: u64,
}

impl<W: std::io::Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            bytes: 0,
        }
    }

    /// Flush and return the writer, the lowercase hex sha256 and the byte count.
    fn finish(mut self) -> std::io::Result<(W, String, u64)> {
        use std::fmt::Write as _;
        std::io::Write::flush(&mut self.inner)?;
        let digest = self.hasher.finalize();
        let mut sha256 = String::with_capacity(64);
        for byte in digest {
            let _ = write!(sha256, "{byte:02x}");
        }
        Ok((self.inner, sha256, self.bytes))
    }
}

impl<W: std::io::Write> std::io::Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let written = std::io::Write::write(&mut self.inner, buf)?;
        self.hasher.update(&buf[..written]);
        self.bytes = self
            .bytes
            .saturating_add(u64::try_from(written).unwrap_or(u64::MAX));
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::Write::flush(&mut self.inner)
    }
}

/// Removes the spool file on every exit path.
struct SpoolGuard(PathBuf);

impl Drop for SpoolGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn spool_path(claim: &JobClaim) -> PathBuf {
    let seq = SPOOL_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "coding-source-{}-{}-{seq}.tar.gz",
        std::process::id(),
        claim.id
    ))
}

/// Turn one batch's metadata and loaded blobs into entries ready for the packer, moving a blob
/// whose sha256 is used once in the batch and cloning one shared by several files.
fn stream_entries(
    workspace_id: &str,
    batch: &[workspace_store::FileMeta],
    mut blobs: HashMap<String, Vec<u8>>,
) -> Result<Vec<StreamEntry>, JobError> {
    let mut uses: HashMap<&str, usize> = HashMap::new();
    for file in batch {
        *uses.entry(file.sha256.as_str()).or_insert(0) += 1;
    }
    let mut entries = Vec::with_capacity(batch.len());
    for file in batch {
        let shared = uses.get(file.sha256.as_str()).copied().unwrap_or(0) > 1;
        let data = if shared {
            blobs.get(&file.sha256).cloned()
        } else {
            blobs.remove(&file.sha256)
        }
        .ok_or_else(|| {
            app_to_job(workspace_store::blob_missing(
                workspace_id,
                Some(&file.sha256),
                &file.path,
            ))
        })?;
        entries.push(StreamEntry {
            path: file.path.clone(),
            data,
            executable: file.executable(),
            symlink: file.is_symlink(),
        });
    }
    Ok(entries)
}

/// Resolve a workspace source by streaming its snapshot straight into an uploaded archive.
///
/// Unlike [`workspace_upload_source`], this never materialises the whole tree: the pinned
/// revision's blobs are read in bounded batches (from the worker's cache where possible), tarred
/// and gzipped on a blocking thread into a spool file, hashed while writing, and only the
/// compressed archive is read back to hand it to the runner. Peak memory is one batch plus the
/// compressed archive, instead of the uncompressed tree, a cloned `Vec<PackFile>` and the archive.
#[allow(clippy::too_many_lines)] // reason: one linear open, stream, spool and store flow.
async fn prepare_workspace_source_streaming(
    pool: &PgPool,
    api_url: Option<&str>,
    transfer: &Transfer,
    claim: &JobClaim,
    workspace_id: &str,
    revision_pin: Option<i64>,
    mode: PrepareMode,
) -> Result<(Value, i64), JobError> {
    let first = first_attempt_revision(pool, claim, workspace_id).await?;
    let mut snapshot = transfer
        .open(pool, &claim.tenant_id, workspace_id, first)
        .await
        .map_err(app_to_job)?;
    let current_revision = snapshot.revision;
    check_revision_pin(workspace_id, current_revision, revision_pin)?;
    if snapshot.files.is_empty() {
        return Err(invalid_spec(format!(
            "workspace {workspace_id} is empty; there is nothing to run against"
        )));
    }
    if !crate::limits::entries_fit(snapshot.files.len()) {
        return Err(invalid_spec(format!(
            "workspace {workspace_id} cannot be packed: source tree carries {} entries, over \
             the {}-entry cap",
            snapshot.files.len(),
            crate::limits::MAX_ENTRIES
        )));
    }
    if mode == PrepareMode::FingerprintOnly {
        // Resolve and pin the revision without packing, spooling or publishing an archive.
        snapshot.finish().await.map_err(app_to_job)?;
        return Ok((json!({ "kind": "upload" }), current_revision));
    }
    let Ok(_permit) = pack_slots().acquire().await else {
        return Err(invalid_spec(format!(
            "workspace {workspace_id} cannot be packed: the source pack gate is closed"
        )));
    };

    let path = spool_path(claim);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|error| {
            invalid_spec(format!(
                "workspace {workspace_id} cannot be packed: cannot create the archive spool \
                 file: {error}"
            ))
        })?;
    let _spool = SpoolGuard(path.clone());

    let (tx, mut rx) = tokio::sync::mpsc::channel::<PackMessage>(PACK_CHANNEL_DEPTH);
    let pack_task = tokio::task::spawn_blocking(
        move || -> Result<(String, u64), source_archive::ArchiveError> {
            let mut stream = source_archive::PackStream::new(HashingWriter::new(file));
            while let Some(message) = rx.blocking_recv() {
                match message {
                    PackMessage::Entries(entries) => {
                        for entry in entries {
                            stream.append(
                                &entry.path,
                                &entry.data,
                                entry.executable,
                                entry.symlink,
                            )?;
                        }
                    }
                    PackMessage::Finish => {
                        let writer = stream.finish()?;
                        let (_file, sha256, bytes) = writer.finish().map_err(|error| {
                            source_archive::ArchiveError::Io(format!(
                                "cannot flush the archive spool file: {error}"
                            ))
                        })?;
                        return Ok((sha256, bytes));
                    }
                }
            }
            Err(source_archive::ArchiveError::Io(
                "the archive stream closed before it finished".to_owned(),
            ))
        },
    );

    let files = std::mem::take(&mut snapshot.files);
    let sent: Result<(), JobError> = async {
        for (start, end) in batch_ranges(&files, SNAPSHOT_BATCH_FILES, SNAPSHOT_BATCH_BYTES) {
            let batch = &files[start..end];
            let mut batch_shas: Vec<String> = Vec::new();
            for file in batch {
                if !batch_shas.iter().any(|sha| sha == &file.sha256) {
                    batch_shas.push(file.sha256.clone());
                }
            }
            let blobs = snapshot.load_blobs(&batch_shas).await.map_err(app_to_job)?;
            let entries = stream_entries(workspace_id, batch, blobs)?;
            tx.send(PackMessage::Entries(entries)).await.map_err(|_| {
                invalid_spec(format!(
                    "workspace {workspace_id} cannot be packed: the archive writer stopped early"
                ))
            })?;
        }
        Ok(())
    }
    .await;

    if let Err(error) = sent {
        drop(tx);
        let _ = pack_task.await;
        return Err(error);
    }
    if let Err(error) = snapshot.finish().await {
        drop(tx);
        let _ = pack_task.await;
        return Err(app_to_job(error));
    }
    if tx.send(PackMessage::Finish).await.is_err() {
        let _ = pack_task.await;
        return Err(invalid_spec(format!(
            "workspace {workspace_id} cannot be packed: the archive writer stopped early"
        )));
    }
    drop(tx);
    let outcome = pack_task
        .await
        .map_err(|error| {
            invalid_spec(format!(
                "workspace {workspace_id} cannot be packed: the archive task failed: {error}"
            ))
        })?
        .map_err(|error| {
            invalid_spec(format!(
                "workspace {workspace_id} cannot be packed: {error}"
            ))
        })?;
    let (sha256, _) = outcome;
    keep_revision(pool, claim, workspace_id, current_revision, mode).await?;
    let archive = tokio::fs::read(&path).await.map_err(|error| {
        invalid_spec(format!(
            "workspace {workspace_id} cannot be packed: cannot read the archive spool file: \
             {error}"
        ))
    })?;
    if !crate::limits::compressed_fits(archive.len()) {
        return Err(invalid_spec(format!(
            "workspace {workspace_id} cannot be packed: {}",
            source_archive::ArchiveError::TooLarge {
                size: archive.len()
            }
        )));
    }
    let source = publish_archive(
        pool,
        api_url,
        transfer,
        claim,
        &sha256,
        files.len(),
        archive,
    )
    .await?;
    Ok((source, current_revision))
}

/// Map a workspace-store refusal onto the job error envelope.
pub(crate) fn app_to_job(error: AppError) -> JobError {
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
        other => JobError {
            code: "workspace_unavailable".to_owned(),
            message: other.to_string(),
            details: None,
            retryable: true,
        },
    }
}

/// Turn an uploaded source's id into the URL, capability token and hash the Pod fetches.
async fn prepare_upload_source(
    pool: &PgPool,
    api_url: Option<&str>,
    claim: &JobClaim,
    source: &mut Value,
) -> Result<(), JobError> {
    let id = source
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_spec("an upload source must name its id".to_owned()))?
        .to_owned();
    let Some(base) = api_url else {
        return Err(invalid_spec(format!(
            "{API_URL_ENV} is not set, so an uploaded source cannot be fetched"
        )));
    };
    let minted = store::mint_source_token(pool, &claim.tenant_id, &claim.id, &id).await;
    let (token, sha256) = match minted {
        Ok(Some(minted)) => minted,
        Ok(None) => {
            return Err(invalid_spec(format!(
                "source {id} does not exist for this tenant (it may have been reaped)"
            )));
        }
        Err(error) => {
            return Err(JobError {
                code: "source_unavailable".to_owned(),
                message: format!("could not mint a token for source {id}: {error}"),
                details: None,
                retryable: true,
            });
        }
    };
    let Some(object) = source.as_object_mut() else {
        return Err(invalid_spec("an upload source is not an object".to_owned()));
    };
    object.insert(
        "url".to_owned(),
        Value::String(format!(
            "{}/api/sources/{id}/blob",
            base.trim_end_matches('/')
        )),
    );
    object.insert("token".to_owned(), Value::String(token));
    object.insert("sha256".to_owned(), Value::String(sha256));
    Ok(())
}

/// A spec the server itself cannot satisfy. Permanent: retrying changes nothing.
pub(crate) fn invalid_spec(message: String) -> JobError {
    JobError {
        code: "invalid_job_spec".to_owned(),
        message,
        details: None,
        retryable: false,
    }
}

/// Run one job in the sandbox: create the Pod, poll it, read its log once, always delete it.
///
/// Outcomes (the Pod is deleted on every path, including timeout):
/// - `Succeeded` -> the runner's last `{"coding_result": ...}` NDJSON line, with the log-read
///   metadata and the retained full log as a `runner_log` artifact.
/// - `Failed` -> the Pod's last status and log tail are logged and persisted in `details`;
///   exit 255/137/143 (or a kata dead-agent status) is `runner_infrastructure`, retryable,
///   and everything else is the terminal `runner_failed`.
/// - deadline exceeded -> `timeout`, retryable.
///
/// # Errors
///
/// `JobError` with `source_unavailable`, `github_app_error` or `invalid_job_spec` when the
/// input cannot be prepared, with a `sandbox_*` code when the Pod cannot be created, and with
/// `runner_failed`, `runner_infrastructure`, `pod_gone`, `timeout` or `cancelled` from the pod
/// poll. A failed Pod delete is logged, not returned.
#[allow(clippy::too_many_lines)] // reason: resolve, execute and audit one sandbox job.
pub async fn execute_sandbox(
    sandbox: &Sandbox,
    pool: &PgPool,
    api_url: Option<&str>,
    github_app: Option<&GitHubApp>,
    claim: JobClaim,
) -> Result<Value, JobError> {
    if !claim_needs_github(&claim) {
        return execute_sandbox_with_context(
            sandbox,
            pool,
            api_url,
            github_app,
            &[],
            &Transfer::default(),
            claim,
        )
        .await;
    }
    let tenant = claim.tenant_id.clone();
    let op = claim.kind.as_str();
    let repo = crate::tenant_github::repo_from_input(&claim.input);
    let legacy = crate::tenant_github::LegacyTenantDefaults {
        github_app,
        allowlists: crate::tenant_github::RepoAllowlists::default(),
        key_root: crate::github_app::configured_tenant_key_root(),
    };
    let resolved = match crate::tenant_github::resolve(pool, &claim.tenant_id, &legacy).await {
        Ok(resolved) => resolved,
        Err(error) => {
            let error = app_to_job(error);
            crate::tenant_github::audit_job_outcome(pool, &tenant, op, &repo, &Err(error.clone()))
                .await;
            return Err(error);
        }
    };
    let result = if resolved.app().is_none() {
        Err(JobError {
            code: crate::tenant_github::APP_NOT_INSTALLED_CODE.to_owned(),
            message: format!(
                "tenant {} has no active GitHub App installation",
                claim.tenant_id
            ),
            details: None,
            retryable: false,
        })
    } else {
        execute_sandbox_with_context(
            sandbox,
            pool,
            api_url,
            resolved.app(),
            &resolved.allowlists.source_repos,
            &Transfer::default(),
            claim,
        )
        .await
    };
    crate::tenant_github::audit_job_outcome(pool, &tenant, op, &repo, &result).await;
    result
}

/// The runner Pod of a claimed job, created or adopted.
struct StartedPod {
    prepared: Prepared,
    /// The kind the Pod runs; it differs from the job's for `evaluate`.
    kind: JobKind,
    namespace: String,
    pod: String,
}

/// Prepare a job's input, then adopt the Pod an earlier attempt left or create a new one.
#[allow(clippy::too_many_lines)] // reason: one linear probe, prepare, spec and create flow.
async fn start_pod(
    sandbox: &Sandbox,
    pool: &PgPool,
    api_url: Option<&str>,
    github_app: Option<&GitHubApp>,
    source_repos: &[String],
    transfer: &Transfer,
    claim: &JobClaim,
) -> Result<StartedPod, JobError> {
    // A retry first checks whether an earlier attempt left a runner Pod it can adopt, before
    // `prepare_input` publishes: a finished Pod needs no archive, so the retry must not pack and
    // publish it again. A Pod that still runs may not have fetched its archive yet: the archive is
    // published again and `create_run` adopts that Pod.
    let (prepared, adopted_pod) = if claim.ran_before() {
        match probe_adoptable_pod(
            sandbox,
            pool,
            api_url,
            github_app,
            source_repos,
            transfer,
            claim,
        )
        .await
        {
            Some((pod, prepared)) => {
                tracing::info!(
                    job_id = %claim.id,
                    pod = %pod,
                    attempt = claim.attempts,
                    "workspace transfer: skipped archive publish; adopting existing runner pod"
                );
                (prepared, Some(pod))
            }
            None => (
                prepare_input(
                    pool,
                    api_url,
                    github_app,
                    source_repos,
                    transfer,
                    claim,
                    PrepareMode::Publish,
                )
                .await?,
                None,
            ),
        }
    } else {
        (
            prepare_input(
                pool,
                api_url,
                github_app,
                source_repos,
                transfer,
                claim,
                PrepareMode::Publish,
            )
            .await?,
            None,
        )
    };
    // `evaluate` runs a runnable plan (default `check`, or `test`/`lint`/`build` when asked) for
    // every slice in the Pod; the runner never sees the `evaluate` object or a workspace source.
    let spec_kind = prepared.kind.unwrap_or(claim.kind);
    let (pod, pod_namespace) = if let Some(pod) = adopted_pod {
        let pod_namespace = sandbox.namespace_for(spec_kind).to_owned();
        (pod, pod_namespace)
    } else {
        let mut spec = job_spec(
            sandbox,
            pool,
            api_url,
            claim,
            spec_kind,
            prepared.input.clone(),
            true,
        )
        .await?;

        let cache_disabled = sandbox.sccache_disabled_for(&claim.tenant_id);
        if let Some(cache) = crate::dependency_cache::configured()
            && !cache_disabled
        {
            let workspace_ref = crate::dependency_cache::workspace_ref(
                pool,
                claim,
                &prepared.workspaces,
            )
            .await
            .unwrap_or_else(|error| {
                tracing::warn!(job_id = %claim.id, %error, "dependency cache: no workspace ref");
                None
            });
            if let Some(offer) = dependency_cache_offer(
                Some(cache),
                cache_disabled,
                claim,
                workspace_ref.as_deref(),
                spec.to_string().len(),
            )
            .await
            {
                spec["dependency_cache"] = offer;
            }
        }

        let pod = sandbox
            .create_run(
                &claim.id,
                &claim.tenant_id,
                PodShape {
                    kind: spec_kind,
                    tier: claim.tier,
                },
                &spec,
            )
            .await
            .map_err(|error| sandbox_job_error(&error))?;
        let pod_namespace = sandbox.namespace_for(spec_kind).to_owned();
        (pod, pod_namespace)
    };
    Ok(StartedPod {
        prepared,
        kind: spec_kind,
        namespace: pod_namespace,
        pod,
    })
}

/// [`execute_sandbox`] with the tenant's resolved App and source allowlist supplied by the worker
/// loop. No installation token is ever placed in the Pod.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // reason: the resolved tenant context rides alongside the sandbox handles; one linear spec assembly, poll and cleanup flow.
async fn execute_sandbox_with_context(
    sandbox: &Sandbox,
    pool: &PgPool,
    api_url: Option<&str>,
    github_app: Option<&GitHubApp>,
    source_repos: &[String],
    transfer: &Transfer,
    claim: JobClaim,
) -> Result<Value, JobError> {
    // Relayed archives stay in memory until this job is done with its Pod.
    let _held = transfer.hold(&claim.id);
    let started = start_pod(
        sandbox,
        pool,
        api_url,
        github_app,
        source_repos,
        transfer,
        &claim,
    )
    .await;
    let StartedPod {
        prepared,
        kind: spec_kind,
        namespace: pod_namespace,
        pod,
    } = match started {
        Ok(started) => started,
        Err(error) => {
            // The Pod of an earlier attempt, or of a create whose answer was lost, may run. This
            // job is about to give up its place under the heavy cap, so its Pod goes first.
            let may_have_pod = claim.ran_before() || error.code == "sandbox_error";
            if may_have_pod && error.code != "sandbox_conflict" {
                let pod = Sandbox::pod_name(&claim.id);
                let namespace = sandbox.namespace_for(claim.kind);
                if !sandbox.delete_until_gone(namespace, &pod).await {
                    tracing::warn!(job_id = %claim.id, pod = %pod, "sandbox: could not delete the runner pod of a job that did not start");
                }
            }
            return Err(error);
        }
    };

    let mut outcome = poll_pod(sandbox, pool, &claim, &pod_namespace, &pod).await;

    if let Err(error) = &mut outcome
        && may_requeue(error, claim.kind)
    {
        // The next attempt uses the same Pod name: it must not find this Pod, whose result is
        // already known.
        if !sandbox.delete_until_gone(&pod_namespace, &pod).await {
            error.retryable = false;
            error
                .message
                .push_str("; not retried, because the runner pod could not be removed");
        }
    } else if let Err(error) = sandbox.delete_in(&pod_namespace, &pod).await {
        tracing::warn!(
            job_id = %claim.id,
            pod = %pod,
            error = %error,
            "sandbox: could not delete the runner pod"
        );
    }
    if spec_kind == JobKind::DevEnvBuild {
        settle_build_outcome(pool, &claim, &outcome).await;
    }
    Ok(attach_prepared(outcome?, &prepared))
}

/// Build the runner Pod spec for a prepared job.
///
/// With `mint_tokens` false the per-attempt upload capability tokens are omitted and only their
/// URLs kept: the spec is then used to probe for an adoptable Pod and never sent to the API. The
/// spec fingerprint strips `token` keys and normalizes an upload source to its `kind`, so the
/// minted and dry forms fingerprint identically.
#[allow(clippy::too_many_arguments)] // reason: the resolved tenant context rides alongside the prepared input.
async fn job_spec(
    sandbox: &Sandbox,
    pool: &PgPool,
    api_url: Option<&str>,
    claim: &JobClaim,
    spec_kind: JobKind,
    input: Value,
    mint_tokens: bool,
) -> Result<Value, JobError> {
    let files_upload = if needs_files_transport(spec_kind, &input) {
        match api_url {
            Some(base) => {
                let mut upload = json!({
                    "url": format!("{}/api/jobs/files/upload", base.trim_end_matches('/')),
                });
                if mint_tokens {
                    let token = mint_upload_token(pool, claim, UploadTokenKind::Files).await?;
                    upload["token"] = json!(token);
                }
                Some(upload)
            }
            None => None,
        }
    } else {
        None
    };
    let build_upload = if spec_kind == JobKind::DevEnvBuild {
        let base = api_url.ok_or_else(|| {
            invalid_spec(format!(
                "job {} is a dev_env_build but this worker has no API URL",
                claim.id
            ))
        })?;
        let mut upload = json!({
            "url": format!("{}/api/jobs/dev-env-build/upload", base.trim_end_matches('/')),
        });
        if mint_tokens {
            let token = mint_upload_token(pool, claim, UploadTokenKind::DevEnvBuild).await?;
            upload["token"] = json!(token);
        }
        Some(upload)
    } else {
        None
    };
    let artifact_upload =
        if needs_report_artifact(spec_kind, &input) && sandbox.analyze_options_enabled() {
            let base = api_url.ok_or_else(|| {
                invalid_spec(format!(
                    "job {} requests a complete report artifact but this worker has no API URL",
                    claim.id
                ))
            })?;
            let mut upload = json!({
                "url": format!("{}/api/jobs/artifacts/upload", base.trim_end_matches('/')),
            });
            if mint_tokens {
                let token = mint_upload_token(pool, claim, UploadTokenKind::Artifact).await?;
                upload["token"] = json!(token);
            }
            Some(upload)
        } else {
            None
        };
    let mut spec = json!({
        "job_id": &claim.id,
        "tenant_id": &claim.tenant_id,
        "kind": spec_kind.as_str(),
        "workspace_id": &claim.workspace_id,
        "attempt": claim.attempts,
        "input": input,
        // The runner self-times out just before the worker's own poll deadline, so its final
        // result line is still written and readable before the Pod is deleted.
        "deadline_seconds": claim
            .timeout_seconds
            .saturating_sub(RUNNER_DEADLINE_MARGIN_SECONDS)
            .max(1),
    });
    if let Some(upload) = files_upload {
        spec["files_upload"] = upload;
    }
    if let Some(upload) = build_upload {
        spec["build_upload"] = upload;
    }
    if let Some(upload) = artifact_upload {
        spec["artifact_upload"] = upload;
    }
    if sandbox.sccache_disabled_for(&claim.tenant_id) {
        // The runner reads this as its no-cache marker: no sccache wrapper, no server call,
        // no dependency-cache offer, and `result.cache` stays absent.
        spec["no_cache"] = json!(true);
    }
    Ok(spec)
}

/// The dependency-cache offer for a job, or `None` for a cache-disabled tenant or no cache.
async fn dependency_cache_offer(
    cache: Option<&crate::dependency_cache::DependencyCache>,
    cache_disabled: bool,
    claim: &JobClaim,
    workspace_ref: Option<&str>,
    spec_bytes: usize,
) -> Option<Value> {
    if cache_disabled {
        return None;
    }
    cache?.offer(claim, workspace_ref, spec_bytes).await
}

/// Which per-attempt upload capability token to mint for a runner Pod spec.
#[derive(Clone, Copy)]
enum UploadTokenKind {
    Files,
    DevEnvBuild,
    Artifact,
}

impl UploadTokenKind {
    fn missing_row_message(self) -> &'static str {
        match self {
            Self::Files => "an artifact upload token",
            Self::DevEnvBuild => "a dev-env build upload token",
            Self::Artifact => "a report artifact upload token",
        }
    }
}

/// Mint the per-attempt upload capability token for one upload kind.
async fn mint_upload_token(
    pool: &PgPool,
    claim: &JobClaim,
    kind: UploadTokenKind,
) -> Result<String, JobError> {
    let ttl = claim.timeout_seconds.saturating_add(300).clamp(60, 90_000);
    let minted = match kind {
        UploadTokenKind::Files => {
            store::mint_job_files_token(pool, &claim.tenant_id, &claim.id, ttl).await
        }
        UploadTokenKind::DevEnvBuild => {
            store::mint_dev_env_build_token(pool, &claim.tenant_id, &claim.id, ttl).await
        }
        UploadTokenKind::Artifact => {
            store::mint_job_artifact_token(pool, &claim.tenant_id, &claim.id, ttl).await
        }
    };
    let row = minted.map_err(app_to_job)?;
    row.ok_or_else(|| {
        invalid_spec(format!(
            "job {} has no row for {}",
            claim.id,
            kind.missing_row_message()
        ))
    })
}

/// Look for an existing runner Pod an earlier attempt left that this retry can adopt without
/// re-packing and re-publishing its workspace archive.
///
/// Runs the sources through a [`PrepareMode::FingerprintOnly`] preparation (validating pins,
/// workspaces and allowlists without packing or publishing) and fingerprints the spec the retry
/// would create. Returns the Pod name and that prepared context when the sandbox reports a
/// finished, fingerprint-matching Pod of this job; otherwise `None` and the caller prepares and
/// publishes as usual. An error anywhere in the probe is logged and treated as `None`, so the
/// optimisation never turns a working create path into a failure.
#[allow(clippy::too_many_arguments)] // reason: the resolved tenant context rides alongside the transfer handle.
async fn probe_adoptable_pod(
    sandbox: &Sandbox,
    pool: &PgPool,
    api_url: Option<&str>,
    github_app: Option<&GitHubApp>,
    source_repos: &[String],
    transfer: &Transfer,
    claim: &JobClaim,
) -> Option<(String, Prepared)> {
    let prepared = match prepare_input(
        pool,
        api_url,
        github_app,
        source_repos,
        transfer,
        claim,
        PrepareMode::FingerprintOnly,
    )
    .await
    {
        Ok(prepared) => prepared,
        Err(error) => {
            tracing::debug!(
                job_id = %claim.id,
                code = %error.code,
                "workspace transfer: no adoptable runner pod probe; preparing normally"
            );
            return None;
        }
    };
    let spec_kind = prepared.kind.unwrap_or(claim.kind);
    let spec = match job_spec(
        sandbox,
        pool,
        api_url,
        claim,
        spec_kind,
        prepared.input.clone(),
        false,
    )
    .await
    {
        Ok(spec) => spec,
        Err(error) => {
            tracing::debug!(
                job_id = %claim.id,
                code = %error.code,
                "workspace transfer: no adoptable runner pod probe; preparing normally"
            );
            return None;
        }
    };
    match sandbox.adoptable_pod(&claim.id, spec_kind, &spec).await {
        Ok(Some(pod)) => Some((pod, prepared)),
        Ok(None) => None,
        Err(error) => {
            tracing::warn!(
                job_id = %claim.id,
                error = %error,
                "workspace transfer: existing runner pod probe failed; preparing normally"
            );
            None
        }
    }
}

/// Reconcile the `dev_env_image_builds` row after a builder Pod reaches a terminal outcome.
///
/// A successful upload already recorded the completed row; this only marks rows that did not
/// complete (builder failure, timeout, or a result with no accepted archive) as failed so
/// `resolve`/`open` surface the typed build failure without waiting for an extra sweep.
async fn settle_build_outcome(pool: &PgPool, claim: &JobClaim, outcome: &Result<Value, JobError>) {
    let update = match outcome {
        Ok(result) => {
            let succeeded = result.get("status").and_then(Value::as_str) == Some("succeeded");
            if succeeded {
                crate::dev_env_build::mark_job_succeeded_without_archive(
                    pool,
                    &claim.tenant_id,
                    &claim.id,
                )
                .await
            } else {
                let message = result
                    .get("summary")
                    .and_then(Value::as_str)
                    .filter(|summary| !summary.trim().is_empty())
                    .unwrap_or("builder job reported failure");
                crate::dev_env_build::mark_job_failed(pool, &claim.tenant_id, &claim.id, message)
                    .await
            }
        }
        Err(error) => {
            crate::dev_env_build::mark_job_failed(pool, &claim.tenant_id, &claim.id, &error.message)
                .await
        }
    };
    if let Err(error) = update {
        tracing::warn!(
            job_id = %claim.id,
            error = %error,
            "dev-env build state could not be updated after the builder job"
        );
    }
}

/// Whether this analyze job requests the complete duplication report artifact.
fn needs_report_artifact(kind: JobKind, input: &Value) -> bool {
    if kind != JobKind::Analyze {
        return false;
    }
    if input
        .pointer("/analyze/duplication/report")
        .and_then(Value::as_str)
        == Some("artifact")
    {
        return true;
    }
    match input.pointer("/analyze/families").and_then(Value::as_array) {
        None => true,
        Some(families) if families.is_empty() => true,
        Some(families) => families
            .iter()
            .filter_map(Value::as_str)
            .any(crate::runner::clean_code::is_clean_code_aspect),
    }
}

/// Whether this job kind can return changed files and therefore needs an artifact upload
/// capability in its Pod spec.
fn needs_files_transport(kind: JobKind, input: &Value) -> bool {
    matches!(kind, JobKind::Format | JobKind::Lock)
        || (kind == JobKind::Command
            && input.pointer("/command/mutates").and_then(Value::as_bool) == Some(true))
        || (kind == JobKind::DependencyUpgrade
            && input
                .get("upgrade")
                .and_then(|upgrade| upgrade.get("apply"))
                .and_then(Value::as_bool)
                == Some(true))
}

/// Add the worker's workspace usage (and, for `evaluate`, the trial diff and outcomes) to the
/// runner's result object. Non-objects are returned unchanged.
fn attach_prepared(result: Value, prepared: &Prepared) -> Value {
    let Value::Object(mut object) = result else {
        return result;
    };
    if !prepared.workspaces.is_empty() {
        object.insert(
            "workspaces".to_owned(),
            Value::Array(prepared.workspaces.clone()),
        );
    }
    if let Some(Value::Object(extra)) = &prepared.evaluate {
        for (key, value) in extra {
            object.insert(key.clone(), value.clone());
        }
    }
    Value::Object(object)
}

/// Whether running out of memory ends this claim with `out_of_memory`: in the light tier, where the
/// small Pod is the likely cause, and in the one heavy retry of such a job. Any other heavy job
/// keeps the infrastructure classification.
fn ends_on_out_of_memory(claim: &JobClaim) -> bool {
    claim.tier == JobTier::Light || claim.escalated
}

/// The error of a job whose Pod, or a process in it, was killed for memory. Not a verdict about the
/// code. It is retryable only from the light tier, and then only as a heavy job.
fn out_of_memory(claim: &JobClaim, reason: &str, details: Value) -> JobError {
    let limit = crate::sandbox::resources_for(PodShape {
        kind: claim.kind,
        tier: claim.tier,
    });
    JobError {
        code: OUT_OF_MEMORY.to_owned(),
        message: format!(
            "the {} job ran out of memory in the {} tier (limit {}): {reason}",
            claim.kind.as_str(),
            claim.tier.as_str(),
            limit["limits"]["memory"].as_str().unwrap_or("unknown")
        ),
        details: Some(details),
        retryable: claim.tier == JobTier::Light,
    }
}

/// Poll a Pod to a terminal state. A state-read failure is logged and retried until the
/// deadline: a transient API blip must not turn a running job into a failure.
// reason: the loop is the job's state machine; the deadline extension and the terminal arms must
// be read together.
#[allow(clippy::too_many_lines)]
async fn poll_pod(
    sandbox: &Sandbox,
    pool: &PgPool,
    claim: &JobClaim,
    namespace: &str,
    pod: &str,
) -> Result<Value, JobError> {
    let timeout_seconds = claim.timeout_seconds;
    // `max(0)` is non-negative, so the conversion cannot fail; a negative column would be a
    // database bug and is clamped rather than wrapping.
    let clamped = u64::try_from(timeout_seconds.max(0)).expect("clamped to non-negative");
    let mut deadline = tokio::time::Instant::now() + Duration::from_secs(clamped);
    // Set on the first Pending poll and consumed on the first Running one: the interval the Pod
    // spent starting is added to the job's deadline, up to STARTUP_GRACE.
    let mut pending_since: Option<tokio::time::Instant> = None;
    let mut progress = Progress::new();
    let log_container = log_container_for(claim.kind);
    loop {
        // A cancel is checked on every tick, so the Pod dies within one interval rather than
        // running to its deadline. The caller sees `cancelled` and `execute_claim` records the
        // terminal state from the row. The read is bounded: a stalled database must not stop the
        // pod-state poll (the heartbeat task owns the lease decision on a database outage).
        let cancel = tokio::time::timeout(
            CANCEL_CHECK_TIMEOUT,
            store::cancel_requested(pool, &claim.lease_owner, &claim.id),
        )
        .await;
        match cancel {
            Ok(Ok(true)) => {
                tracing::info!(
                    job_id = %claim.id,
                    pod = %pod,
                    "sandbox: cancel requested; deleting the runner pod"
                );
                let _ = tokio::time::timeout(
                    CANCEL_LOG_TIMEOUT,
                    save_unfinished_log(sandbox, pool, claim, namespace, pod),
                )
                .await;
                return Err(JobError {
                    code: "cancelled".to_owned(),
                    message: "the job was cancelled while it ran".to_owned(),
                    details: None,
                    retryable: false,
                });
            }
            Ok(Ok(false)) => {}
            Ok(Err(error)) => {
                tracing::warn!(job_id = %claim.id, error = %error, "sandbox: cancel check failed");
            }
            Err(_) => {
                tracing::warn!(
                    job_id = %claim.id,
                    "sandbox: cancel check timed out; polling the pod"
                );
            }
        }
        match sandbox.state_in(namespace, pod).await {
            Ok(PodState::Succeeded { exit_code }) => {
                let log = match read_log(sandbox, namespace, pod, log_container).await {
                    Ok(log) => log,
                    Err(error) => {
                        // The Pod says it succeeded, but without its log the verdict line cannot
                        // be verified. That is the log read failing, not a verdict about the
                        // code: classify it as infrastructure, never as `runner_failed`.
                        return Err(JobError {
                            code: "log_unavailable".to_owned(),
                            message: format!(
                                "the runner pod finished but its log could not be read: {error}"
                            ),
                            details: None,
                            retryable: true,
                        });
                    }
                };
                tracing::info!(
                    pod = %pod,
                    exit_code = ?exit_code,
                    "sandbox: runner pod finished; reading result line"
                );
                let result = match result_from_log(&log, exit_code) {
                    Ok(result) => result,
                    Err(reason) => {
                        return Err(JobError {
                            code: "runner_failed".to_owned(),
                            message: reason,
                            details: if log.is_empty() {
                                None
                            } else {
                                Some(Value::String(log_text::redact(&log)))
                            },
                            retryable: false,
                        });
                    }
                };
                tracing::info!(
                    pod = %pod,
                    status = ?result["status"],
                    "sandbox: runner verdict parsed"
                );
                // The runner never saw the code, so this is no verdict about it.
                if result["error_code"] == SOURCE_UNAVAILABLE {
                    return Err(JobError {
                        code: SOURCE_UNAVAILABLE.to_owned(),
                        message: result["error"]
                            .as_str()
                            .unwrap_or("the runner could not fetch its source")
                            .to_owned(),
                        details: Some(json!({
                            "log_tail": tail_excerpt(&log_text::redact(&log), LOG_BYTE_CAP),
                        })),
                        retryable: true,
                    });
                }
                if result["error_code"] == OUT_OF_MEMORY && ends_on_out_of_memory(claim) {
                    let reason = result["error"].as_str().unwrap_or("a process was killed");
                    let log_tail = tail_excerpt(&log_text::redact(&log), LOG_BYTE_CAP);
                    return Err(out_of_memory(
                        claim,
                        reason,
                        json!({ "log_tail": log_tail }),
                    ));
                }
                return Ok(
                    attach_log_evidence(sandbox, pool, claim, namespace, pod, &log, result).await,
                );
            }
            Ok(PodState::Failed { failure }) => {
                let failure = *failure;
                // The Pod still exists here: the caller deletes it after this returns. Read the
                // whole retained log, classify the failure, log a warning and persist the last
                // status with the log tail so an infrastructure failure is never mistaken for a
                // verdict about the code.
                let log = match read_log_full(sandbox, namespace, pod, log_container).await {
                    Ok(log) => log,
                    Err(error) => {
                        tracing::warn!(
                            job_id = %claim.id,
                            pod = %pod,
                            error = %error,
                            "sandbox: could not read the failed pod log"
                        );
                        String::new()
                    }
                };
                let log_truncated = log_truncated(&log, claim);
                let infrastructure = is_infrastructure_pod_failure(&failure, &log);
                let log_artifact = retain_log_artifact(pool, claim, &log, log_truncated).await;
                let mut details = json!({
                    "log_tail": tail_excerpt(&log_text::redact(&log), LOG_BYTE_CAP),
                    "log_truncated": log_truncated,
                    "pod_status": &failure,
                });
                if let Some(manifest) = log_artifact {
                    details["log_artifact"] = manifest;
                }
                tracing::warn!(
                    job_id = %claim.id,
                    pod = %pod,
                    reason = %failure.reason,
                    exit_code = ?failure.exit_code,
                    terminated_reason = ?failure.terminated_reason,
                    status_reason = ?failure.status_reason,
                    message = ?failure.message,
                    node_name = ?failure.node_name,
                    pod_uid = ?failure.pod_uid,
                    conditions = ?failure.conditions,
                    log_truncated = ?log_truncated,
                    infrastructure,
                    "sandbox: runner pod failed"
                );
                if failure.terminated_reason.as_deref() == Some("OOMKilled")
                    && ends_on_out_of_memory(claim)
                {
                    return Err(out_of_memory(claim, &failure.reason, details));
                }
                return Err(JobError {
                    code: if infrastructure {
                        "runner_infrastructure"
                    } else {
                        "runner_failed"
                    }
                    .to_owned(),
                    message: failure.reason,
                    details: Some(details),
                    retryable: infrastructure,
                });
            }
            Ok(PodState::Gone) => {
                return Err(JobError {
                    code: "pod_gone".to_owned(),
                    message: "the runner pod disappeared before reaching a terminal state"
                        .to_owned(),
                    details: None,
                    retryable: true,
                });
            }
            Ok(PodState::Pending) => {
                pending_since.get_or_insert_with(tokio::time::Instant::now);
            }
            Ok(PodState::Running) => {
                if let Some(pending) = pending_since.take() {
                    let extension = startup_extension(pending.elapsed());
                    deadline += extension;
                    tracing::info!(
                        job_id = %claim.id,
                        pod = %pod,
                        extension_secs = extension.as_secs(),
                        "sandbox: extended the job deadline for pod startup"
                    );
                }
                progress.report(sandbox, pool, claim, namespace, pod).await;
            }
            Ok(PodState::Stuck { reason }) => {
                return Err(JobError {
                    code: "sandbox_error".to_owned(),
                    message: format!("the runner pod cannot start: {reason}"),
                    details: None,
                    // A bad registry response or a scheduling delay is not a verdict about the
                    // code; the caller may try again.
                    retryable: true,
                });
            }
            Err(error) => {
                tracing::warn!(pod = %pod, error = %error, "sandbox: pod state poll failed");
            }
        }

        let now = tokio::time::Instant::now();
        if now >= deadline {
            let details = save_unfinished_log(sandbox, pool, claim, namespace, pod).await;
            return Err(JobError {
                code: "timeout".to_owned(),
                message: format!("the runner pod did not finish within {timeout_seconds}s"),
                details,
                retryable: true,
            });
        }
        tokio::time::sleep(STATE_POLL_INTERVAL.min(deadline - now)).await;
    }
}

/// What a running job last reported, so an unchanged tail is not written again.
struct Progress {
    started: tokio::time::Instant,
    next: tokio::time::Instant,
    phase: Option<String>,
    tail: String,
}

impl Progress {
    fn new() -> Self {
        let started = tokio::time::Instant::now();
        Self {
            started,
            next: started + PROGRESS_FIRST,
            phase: None,
            tail: String::new(),
        }
    }

    /// Write a progress event when one is due and there is something new. Best effort: a failure
    /// is logged and never reaches the job.
    async fn report(
        &mut self,
        sandbox: &Sandbox,
        pool: &PgPool,
        claim: &JobClaim,
        namespace: &str,
        pod: &str,
    ) {
        if tokio::time::Instant::now() < self.next {
            return;
        }
        let written = tokio::time::timeout(PROGRESS_TIMEOUT, async {
            let log = read_log(sandbox, namespace, pod, log_container_for(claim.kind)).await?;
            let Some(payload) = self.next_payload(&log) else {
                return Ok(());
            };
            store::record_progress(pool, &claim.lease_owner, &claim.id, &payload)
                .await
                .map(|_| ())
                .map_err(|error| error.to_string())
        })
        .await;
        match written {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::debug!(job_id = %claim.id, %error, "could not record job progress");
            }
            Err(_) => tracing::debug!(job_id = %claim.id, "recording job progress timed out"),
        }
        self.next = tokio::time::Instant::now() + PROGRESS_INTERVAL;
    }

    /// The event for this log, or `None` when neither the phase nor the tail changed.
    fn next_payload(&mut self, log: &str) -> Option<Value> {
        let log = log_text::redact(log);
        // A step that prints a lot pushes its own marker out of the tail; it is still running.
        let phase = log_text::current_step(&log)
            .map(str::to_owned)
            .or_else(|| self.phase.clone());
        let tail = tail_excerpt(&log, PROGRESS_TAIL_BYTES);
        if phase == self.phase && tail == self.tail {
            return None;
        }
        self.phase.clone_from(&phase);
        self.tail.clone_from(&tail);
        Some(json!({
            "phase": phase,
            "elapsed_seconds": self.started.elapsed().as_secs(),
            "log_tail": tail,
        }))
    }
}

/// Keep the log of a Pod that is about to be deleted without a verdict, and return the error
/// details that point at it.
async fn save_unfinished_log(
    sandbox: &Sandbox,
    pool: &PgPool,
    claim: &JobClaim,
    namespace: &str,
    pod: &str,
) -> Option<Value> {
    let log = read_log_full(sandbox, namespace, pod, log_container_for(claim.kind))
        .await
        .ok()?;
    if log.trim().is_empty() {
        return None;
    }
    let truncated = log_truncated(&log, claim);
    let mut details = json!({
        "log_tail": tail_excerpt(&log_text::redact(&log), LOG_BYTE_CAP),
        "log_truncated": truncated,
    });
    if let Some(manifest) = retain_log_artifact(pool, claim, &log, truncated).await {
        details["log_artifact"] = manifest;
    }
    Some(details)
}

/// How much of a Pod's Pending interval extends the job deadline. The cap keeps a Pod stuck in
/// scheduling from extending the job forever.
fn startup_extension(pending: Duration) -> Duration {
    pending.min(STARTUP_GRACE)
}

/// The container whose log is the job's log: the builder for `dev_env_build`, the runner for
/// every other kind. A multi-container Pod requires naming the container explicitly.
fn log_container_for(kind: JobKind) -> &'static str {
    if kind == JobKind::DevEnvBuild {
        crate::sandbox::BUILDER_CONTAINER_NAME
    } else {
        crate::sandbox::RUNNER_CONTAINER_NAME
    }
}

/// Read the log once, at the end.
///
/// A read failure never turns a *failed* Pod into a different verdict: the Pod already decided
/// that, and the tail is only the explanation. On the success path the log IS the verdict, so the
/// caller must classify a read failure as infrastructure rather than inventing `runner_failed`.
async fn read_log(
    sandbox: &Sandbox,
    namespace: &str,
    pod: &str,
    container: &str,
) -> Result<String, String> {
    sandbox
        .logs_container_in(namespace, pod, container, LOG_TAIL_LINES)
        .await
        .map_err(|error| error.to_string())
}

/// Read the whole Pod log (no line limit), bounded at [`MAX_RETAINED_LOG_BYTES`]. The END is
/// kept and a cut read starts with the truncation marker.
async fn read_log_full(
    sandbox: &Sandbox,
    namespace: &str,
    pod: &str,
    container: &str,
) -> Result<String, String> {
    sandbox
        .logs_all_capped_in_container(namespace, pod, container, MAX_RETAINED_LOG_BYTES)
        .await
        .map_err(|error| error.to_string())
}

/// Whether a log read lost its beginning: `true` when it was cut at the byte cap, `false` when it
/// begins with the runner's start line, and `None` when neither can be shown. The kubelet rotates
/// a large log and returns only the newest file.
fn log_truncated(log: &str, claim: &JobClaim) -> Option<bool> {
    if log_was_truncated(log) {
        Some(true)
    } else {
        log_text::has_start(log, &claim.id).then_some(false)
    }
}

/// The last `max` bytes of `text` on a UTF-8 character boundary.
fn tail_excerpt(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut start = text.len() - max;
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_owned()
}

/// Whether a failed Pod's status is an infrastructure failure rather than a verdict about the
/// code: the kata shim died (exit 255), the container was killed by signal (137/143), or the
/// status/log carries the kata dead-agent message.
fn is_infrastructure_pod_failure(failure: &PodFailure, log: &str) -> bool {
    if let Some(code) = failure.exit_code
        && INFRASTRUCTURE_EXIT_CODES.contains(&code)
    {
        return true;
    }
    let status_texts: [Option<&str>; 5] = [
        Some(failure.reason.as_str()),
        failure.status_reason.as_deref(),
        failure.message.as_deref(),
        failure.terminated_reason.as_deref(),
        failure.terminated_message.as_deref(),
    ];
    for text in status_texts.into_iter().flatten() {
        let lower = text.to_ascii_lowercase();
        if KATA_STATUS_MARKERS
            .iter()
            .any(|marker| lower.contains(marker))
        {
            return true;
        }
    }
    let lower_log = log.to_ascii_lowercase();
    KATA_LOG_MARKERS
        .iter()
        .any(|marker| lower_log.contains(marker))
}

/// Record the log-read metadata on a runner result and persist the whole retained log as a
/// `runner_log` artifact, whatever the verdict: what a passing suite ran is evidence too.
async fn attach_log_evidence(
    sandbox: &Sandbox,
    pool: &PgPool,
    claim: &JobClaim,
    namespace: &str,
    pod: &str,
    tail_log: &str,
    mut result: Value,
) -> Value {
    let (truncated, artifact) =
        match read_log_full(sandbox, namespace, pod, log_container_for(claim.kind)).await {
            Ok(full) => {
                let truncated = log_truncated(&full, claim);
                let artifact = retain_log_artifact(pool, claim, &full, truncated).await;
                (truncated, artifact)
            }
            Err(error) => {
                tracing::warn!(
                    job_id = %claim.id,
                    pod = %pod,
                    error = %error,
                    "sandbox: could not read the full pod log; retaining the tail"
                );
                let truncated = log_truncated(tail_log, claim);
                let artifact = retain_log_artifact(pool, claim, tail_log, truncated).await;
                (truncated, artifact)
            }
        };
    if let Value::Object(object) = &mut result {
        let has_log = object.get("log").is_some_and(Value::is_object);
        if has_log || truncated == Some(true) || artifact.is_some() {
            let log = object
                .entry("log".to_owned())
                .or_insert_with(|| json!({ "truncated": false }));
            if let Value::Object(entry) = log {
                entry.insert("truncated".to_owned(), json!(truncated));
                if let Some(manifest) = artifact {
                    entry.insert("artifact".to_owned(), manifest);
                }
            }
        }
    }
    result
}

/// Persist the redacted `log` as the job's `runner_log` artifact and return its manifest. Best
/// effort: a storage failure is logged, never turned into a job failure.
async fn retain_log_artifact(
    pool: &PgPool,
    claim: &JobClaim,
    log: &str,
    truncated: Option<bool>,
) -> Option<Value> {
    if log.trim().is_empty() {
        return None;
    }
    let payload = json!({
        "format": RUNNER_LOG_FORMAT,
        "truncated": truncated,
        "log": log_text::redact(log),
    });
    let bytes = serde_json::to_vec(&payload).ok()?;
    if bytes.len() > crate::domain::MAX_JOB_ARTIFACT_UNCOMPRESSED_BYTES {
        tracing::warn!(
            job_id = %claim.id,
            bytes = bytes.len(),
            "runner log artifact is over the uncompressed cap; not stored"
        );
        return None;
    }
    let compressed = gzip_bytes(&bytes)?;
    if compressed.len() > crate::domain::MAX_JOB_ARTIFACT_COMPRESSED_BYTES {
        tracing::warn!(
            job_id = %claim.id,
            bytes = compressed.len(),
            "runner log artifact is over the compressed cap; not stored"
        );
        return None;
    }
    let sha256 = sha256_hex(&bytes);
    let artifact = store::NewJobArtifact {
        kind: RUNNER_LOG_KIND.to_owned(),
        source_key: String::new(),
        format: RUNNER_LOG_FORMAT.to_owned(),
        encoding: "gzip+json".to_owned(),
        sha256: sha256.clone(),
        bytes: i64::try_from(bytes.len()).ok()?,
        compressed_bytes: i64::try_from(compressed.len()).ok()?,
        data: base64_standard(&compressed),
    };
    let stored = tokio::time::timeout(
        Duration::from_secs(2),
        store::upsert_job_artifact(pool, &claim.id, &claim.tenant_id, &artifact),
    )
    .await;
    match stored {
        Ok(Ok(())) => Some(json!({
            "kind": RUNNER_LOG_KIND,
            "format": RUNNER_LOG_FORMAT,
            "encoding": "gzip+json",
            "sha256": sha256,
            "bytes": bytes.len(),
            "truncated": truncated,
        })),
        Ok(Err(error)) => {
            tracing::warn!(job_id = %claim.id, error = %error, "could not store the runner log artifact");
            None
        }
        Err(_) => {
            tracing::warn!(job_id = %claim.id, "storing the runner log artifact timed out");
            None
        }
    }
}

/// gzip at level 6 (the artifact transport encoding).
fn gzip_bytes(bytes: &[u8]) -> Option<Vec<u8>> {
    use std::io::Write as _;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(6));
    encoder.write_all(bytes).ok()?;
    encoder.finish().ok()
}

/// Lower-case SHA-256 hex of `bytes`.
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    digest
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// Standard base64 with padding (the artifact transport encoding).
fn base64_standard(input: &[u8]) -> String {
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

/// The job result: the runner's `{"coding_result": …}` line, wherever it sits in the log.
///
/// A Pod that exited 0 without that line is NOT a pass. The runner writes the line whenever it
/// finishes, so its absence means the line was lost — a log read too small for it, or a process
/// that is not the runner — and the old fallback (`{"exit":"succeeded"}`) reported exactly that
/// as a green job. A gate that passes when its verdict is missing is worse than no gate.
fn result_from_log(log: &str, exit_code: Option<i32>) -> Result<Value, String> {
    for line in log.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(Value::Object(object)) = serde_json::from_str::<Value>(trimmed)
            && let Some(result) = object.get("coding_result")
        {
            return Ok(result.clone());
        }
    }
    Err(format!(
        "the runner pod exited {} without writing a result line; the log tail is in the job's \
         error details",
        exit_code.map_or_else(|| "0".to_owned(), |code| code.to_string())
    ))
}

/// Map a sandbox failure onto the job envelope. Manifest and configuration errors are
/// permanent; transport and API failures may succeed on a retry.
fn sandbox_job_error(error: &SandboxError) -> JobError {
    let (code, retryable) = match error {
        SandboxError::Missing(_)
        | SandboxError::Invalid { .. }
        | SandboxError::Credential(_)
        | SandboxError::ProfileNotEnabled { .. }
        | SandboxError::SourcesNotEnabled
        | SandboxError::TestRunnerNotEnabled
        | SandboxError::ScanNotEnabled
        | SandboxError::AnalyzeNotEnabled
        | SandboxError::ContractNotEnabled
        | SandboxError::AnalyzeOptionsNotEnabled
        | SandboxError::AnalyzeBlocksNotEnabled
        | SandboxError::CrateMapNotEnabled
        | SandboxError::DependencyUpgradeNotEnabled
        | SandboxError::SbomNotEnabled
        | SandboxError::ImageScanNotEnabled
        | SandboxError::MutateNotEnabled
        | SandboxError::CommandNotEnabled
        | SandboxError::TestFilterNotEnabled
        | SandboxError::TestRunOptionsNotEnabled
        | SandboxError::BuildSelectionNotEnabled
        | SandboxError::OptionsNotEnabled
        | SandboxError::RootsNotEnabled
        | SandboxError::JsNotEnabled
        | SandboxError::GoNotEnabled
        | SandboxError::CNotEnabled
        | SandboxError::JavaNotEnabled
        | SandboxError::CSharpNotEnabled
        | SandboxError::BuilderNotEnabled => ("sandbox_not_configured", false),
        SandboxError::Manifest(_) | SandboxError::SpecTooLarge { .. } => {
            ("invalid_job_spec", false)
        }
        SandboxError::ForeignPod { .. } | SandboxError::ForeignPodName { .. } => {
            ("sandbox_conflict", false)
        }
        SandboxError::NotFound(_) => ("sandbox_not_found", true),
        SandboxError::Transport(_) | SandboxError::Api { .. } => ("sandbox_error", true),
    };
    JobError {
        code: code.to_owned(),
        message: error.to_string(),
        details: None,
        retryable,
    }
}

/// Run until `shutdown` resolves. Every in-flight job is allowed to finish; no new one is
/// claimed. `CODING_WORKER_CONCURRENCY` sets how many run at once (default 4), and
/// `CODING_WORKER_LIGHT_CONCURRENCY` how many short jobs run beside them (default 1).
///
/// The sandbox is built before the loop starts: an unset namespace or a non-digest-pinned
/// image is a startup failure, never a stream of failing jobs.
///
/// # Errors
///
/// `AppError::Unavailable` when the sandbox environment is unset or invalid, or when the
/// `GitHub` App configuration is present but broken.
pub async fn run(
    pool: PgPool,
    worker_id: impl Into<String>,
    shutdown: impl Future<Output = ()> + Send,
) -> Result<(), AppError> {
    let sandbox =
        Sandbox::from_env().map_err(|error| AppError::Unavailable(format!("sandbox: {error}")))?;
    log_sccache_disabled_tenants(sandbox.sccache_disabled_tenants());
    let worker_id = worker_id.into();
    let github_app = GitHubApp::from_env().map_err(|error| AppError::Unavailable(error.clone()))?;
    if github_app.is_none() {
        tracing::warn!(
            "worker: no GitHub App configured; git jobs can clone public repositories only"
        );
    }
    let github_app = github_app.map(Arc::new);
    // Materialise the deployment's current environment App/allowlists for the configured
    // bootstrap tenants (`CODING_GITHUB_BOOTSTRAP_TENANTS`) once; every tenant reads rows only
    // afterwards.
    let bootstrap = crate::tenant_github::bootstrap_defaults_from_env();
    match crate::tenant_github::bootstrap_deployment_tenants(&pool, &bootstrap).await {
        Ok(tenants) if !tenants.is_empty() => {
            tracing::info!(
                ?tenants,
                "worker: materialised deployment tenant GitHub rows"
            );
        }
        Ok(_) => {}
        Err(error) => {
            tracing::warn!(error = %error, "worker: deployment tenant GitHub bootstrap failed");
        }
    }
    let api_url = std::env::var(API_URL_ENV)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    if api_url.is_none() {
        tracing::warn!(
            env = API_URL_ENV,
            "worker: no API url; jobs with an uploaded source will fail closed"
        );
    }
    let transfer = Transfer::from_env(api_url.as_deref()).await;
    let memory_floor = MemoryFloor::from_env(|env| std::env::var(env).ok());
    let settings = WorkerSettings {
        concurrency: concurrency_from(std::env::var(CONCURRENCY_ENV).ok().as_deref()),
        light_concurrency: guarded_light_concurrency(
            light_concurrency_from(std::env::var(LIGHT_CONCURRENCY_ENV).ok().as_deref()),
            memory_floor.as_ref(),
        ),
        memory_floor,
        ..WorkerSettings::default()
    };
    run_with_sandbox(
        pool.clone(),
        worker_id,
        shutdown,
        settings,
        sandbox_executor_with(sandbox.clone(), pool, api_url, github_app, transfer),
        sandbox,
    )
    .await
}

/// Log the startup cache-disabled tenant setting: tenant ids only, never a secret value.
fn log_sccache_disabled_tenants(disabled: &crate::config::SccacheDisabledTenants) {
    match disabled {
        crate::config::SccacheDisabledTenants::Unset => tracing::info!(
            "sccache: CODING_SCCACHE_DISABLED_TENANTS is not set; job Pods keep the cache \
             environment"
        ),
        crate::config::SccacheDisabledTenants::All => tracing::warn!(
            "sccache: CODING_SCCACHE_DISABLED_TENANTS is present but empty, unreadable or \
             invalid; the compilation and dependency caches are disabled for every tenant"
        ),
        crate::config::SccacheDisabledTenants::Listed(tenants) => tracing::info!(
            tenants = ?tenants,
            "sccache: compilation and dependency caches disabled for these tenants"
        ),
    }
}

/// The loop with explicit timings and a substitutable executor (the integration tests use both).
///
/// # Errors
///
/// Currently never: the loop drains and returns `Ok`, so the `Result` is kept for future
/// startup checks rather than for a failure that exists today.
pub async fn run_with(
    pool: PgPool,
    worker_id: impl Into<String>,
    shutdown: impl Future<Output = ()> + Send,
    settings: WorkerSettings,
    executor: Box<JobExecutor>,
) -> Result<(), AppError> {
    run_inner(pool, worker_id, shutdown, settings, executor, None).await
}

/// [`run_with`] plus the orphan-Pod reaper. A Pod outlives its job when the worker dies between
/// creating it and deleting it, so the production path must reap by age as well as by outcome.
///
/// # Errors
///
/// Currently never: the loop drains and returns `Ok`, so the `Result` is kept for future
/// startup checks rather than for a failure that exists today.
pub async fn run_with_sandbox(
    pool: PgPool,
    worker_id: impl Into<String>,
    shutdown: impl Future<Output = ()> + Send,
    settings: WorkerSettings,
    executor: Box<JobExecutor>,
    sandbox: Sandbox,
) -> Result<(), AppError> {
    run_inner(pool, worker_id, shutdown, settings, executor, Some(sandbox)).await
}

#[allow(clippy::too_many_lines)] // reason: one linear start, claim-loop and stop sequence.
async fn run_inner(
    pool: PgPool,
    worker_id: impl Into<String>,
    shutdown: impl Future<Output = ()> + Send,
    settings: WorkerSettings,
    executor: Box<JobExecutor>,
    sandbox: Option<Sandbox>,
) -> Result<(), AppError> {
    let worker_id = worker_id.into();
    tracing::info!(
        worker_id = %worker_id,
        lease_seconds = settings.lease_seconds,
        concurrency = settings.concurrency,
        light_concurrency = settings.light_concurrency,
        memory_floor = ?settings.memory_floor,
        "worker started"
    );

    let reaper = tokio::spawn(reap_loop(
        pool.clone(),
        sandbox.clone(),
        settings.reap_interval,
    ));
    // Interactive sessions and dev containers are not job Pods (the sandbox reaper selects
    // `coding.io/job`), so expired session and dev-container Pods, abandoned `opening`/
    // `starting` rows and unverified teardowns need their own sweeps on the worker.
    let session_kube = if sandbox.is_some() {
        SessionKube::from_env().ok()
    } else {
        None
    };
    let session_reaper = session_kube.as_ref().map(|kube| {
        tokio::spawn(session_reap_loop(
            pool.clone(),
            kube.clone(),
            settings.reap_interval,
        ))
    });
    // Dev containers live in the dev namespace (`CODING_DEV_NAMESPACE`), not the job namespace.
    let dev_kube = if sandbox.is_some() {
        SessionKube::from_env_dev().ok()
    } else {
        None
    };
    let dev_container_reaper = dev_kube.as_ref().map(|kube| {
        tokio::spawn(dev_container_reap_loop(
            pool.clone(),
            kube.clone(),
            settings.reap_interval,
        ))
    });
    let dependency_cache_sweeper = tokio::spawn(crate::dependency_cache::sweep_loop());
    let pod_reaper = sandbox.map(|sandbox| {
        tokio::spawn(pod_reap_loop(
            sandbox,
            settings.reap_interval,
            Duration::from_secs(settings.pod_deadline_seconds),
        ))
    });
    let mut shutdown = std::pin::pin!(shutdown);
    let executor: Arc<JobExecutor> = Arc::from(executor);
    let mut in_flight: tokio::task::JoinSet<Result<(), AppError>> = tokio::task::JoinSet::new();
    let mut stopping = false;
    // The claim itself caps the heavy jobs over all workers, because the Pods of a worker that died
    // still run. A task holds its permit until it ends, however it ends, so a panicked slot is freed
    // too.
    let lanes = lanes(&settings);
    let mut memory = settings.memory_floor.clone().map(MemoryGate::start);
    let mut marked = false;

    loop {
        // Poll shutdown once, without consuming it: the select below polls it again only while
        // it has not fired. A completed future is never polled twice.
        if !stopping && shutdown_requested(&mut shutdown).await {
            stopping = true;
        }
        if stopping {
            // Drain: every claimed job keeps its Pod and its lease until its executor returns.
            // Dropping the whole worker future still aborts these tasks (JoinSet's Drop), which
            // is the killed-worker path the lease reaper covers.
            // What does not end before this process is killed is taken over by the next worker; the
            // mark keeps that from using an attempt. No claim is under way here, so none is missed.
            if in_flight.is_empty() {
                break;
            }
            if !marked {
                match store::mark_interrupted(&pool, &worker_id).await {
                    Ok(jobs) => {
                        marked = true;
                        tracing::info!(
                            jobs,
                            "worker stopping: its running jobs keep their attempt"
                        );
                    }
                    Err(error) => {
                        tracing::warn!(%error, "worker stopping: could not mark its running jobs");
                    }
                }
            }
            tokio::select! {
                joined = in_flight.join_next() => {
                    if let Some(joined) = joined {
                        log_slot(joined);
                    }
                }
                () = tokio::time::sleep(Duration::from_secs(1)), if !marked => {}
            }
            continue;
        }

        // Every kind of slot gets a turn in every pass, so a steady stream of light jobs cannot keep
        // the general slots from claiming.
        let mut claimed = false;
        for lane in &lanes {
            let Ok(permit) = Arc::clone(&lane.permits).try_acquire_owned() else {
                continue;
            };
            let mut slot = lane.slot;
            if matches!(slot.light, LightJobs::Except(_))
                && let Some(memory) = &mut memory
            {
                let beside_light = lane.permits.available_permits() + 1 < lane.size;
                if !memory.open(beside_light) {
                    if slot.heavy_cap == 0 {
                        continue;
                    }
                    slot.light = LightJobs::None;
                }
            }
            // The claim is awaited alone, never raced against shutdown: dropping a sqlx query
            // mid-flight can leave its pooled connection unusable.
            if let Some(claim) =
                claim_or_backoff(&pool, &worker_id, settings.lease_seconds, slot).await
            {
                claimed = true;
                if claim.tier == JobTier::Light
                    && !is_worker_side(claim.kind)
                    && let Some(memory) = &mut memory
                {
                    memory.started();
                }
                let pool = pool.clone();
                let worker_id = worker_id.clone();
                let settings = settings.clone();
                let executor = Arc::clone(&executor);
                in_flight.spawn(async move {
                    let _permit = permit;
                    execute_claim(&pool, &worker_id, claim, &settings, executor.as_ref()).await
                });
            }
            if shutdown_requested(&mut shutdown).await {
                stopping = true;
                break;
            }
        }
        if claimed || stopping {
            continue;
        }

        tokio::select! {
            biased;
            () = &mut shutdown, if !stopping => {
                stopping = true;
            }
            joined = in_flight.join_next(), if !in_flight.is_empty() => {
                if let Some(joined) = joined {
                    log_slot(joined);
                }
            }
            () = tokio::time::sleep(settings.poll_interval) => {}
        }
    }

    reaper.abort();
    if let Some(session_reaper) = session_reaper {
        session_reaper.abort();
    }
    if let Some(dev_container_reaper) = dev_container_reaper {
        dev_container_reaper.abort();
    }
    if let Some(pod_reaper) = pod_reaper {
        pod_reaper.abort();
    }
    dependency_cache_sweeper.abort();
    tracing::info!(
        worker_id = %worker_id,
        concurrency = settings.concurrency,
        "worker stopped: no longer claiming"
    );
    Ok(())
}

/// One family of worker slots: how many there are, and what they claim.
struct Lane {
    permits: Arc<Semaphore>,
    size: usize,
    slot: Slot<'static>,
}

impl Lane {
    fn new(size: usize, slot: Slot<'static>) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(size)),
            size,
            slot,
        }
    }
}

/// The slots of one worker.
///
/// With a memory floor every tier has its own: light Pods, heavy jobs, waits, and the GitHub calls.
/// Without light slots the general ones take the light Pods too.
///
/// Without a memory floor nothing keeps a light Pod from filling the node beside a heavy one, so no
/// job may run beside a heavy one that did not before there were tiers: a light slot takes only
/// [`LIGHT_KINDS`], and a general slot takes the oldest job of any kind.
fn lanes(settings: &WorkerSettings) -> Vec<Lane> {
    let nothing = Slot {
        light: LightJobs::None,
        wait: false,
        heavy_cap: 0,
        light_kinds: None,
    };
    if settings.memory_floor.is_none() {
        let light = Slot {
            light: LightJobs::All,
            light_kinds: Some(LIGHT_KINDS),
            ..nothing
        };
        let general = Slot {
            heavy_cap: settings.concurrency,
            ..light
        };
        return vec![
            Lane::new(settings.light_concurrency, light),
            Lane::new(settings.concurrency, general),
        ];
    }
    let pods = LightJobs::Except(CALL_KINDS);
    let light = Slot {
        light: pods,
        ..nothing
    };
    let general = Slot {
        light: if settings.light_concurrency == 0 {
            pods
        } else {
            LightJobs::None
        },
        heavy_cap: settings.concurrency,
        ..nothing
    };
    let wait = Slot {
        wait: true,
        ..nothing
    };
    let calls = Slot {
        light: LightJobs::Only(CALL_KINDS),
        ..nothing
    };
    vec![
        Lane::new(settings.light_concurrency, light),
        Lane::new(settings.concurrency, general),
        Lane::new(WAIT_CONCURRENCY, wait),
        Lane::new(CALL_CONCURRENCY, calls),
    ]
}

/// Report a finished slot. A panicked slot is a `JoinError`; its job's lease then lapses and the
/// reaper retries it, so the loop must keep running.
fn log_slot(joined: Result<Result<(), AppError>, tokio::task::JoinError>) {
    match joined {
        Ok(Ok(())) => {}
        // A transient database error must not take the worker down: the lease will lapse and the
        // reaper will hand the job to the next attempt.
        Ok(Err(error)) => tracing::warn!(error = %error, "job execution failed; continuing"),
        Err(error) => tracing::warn!(error = %error, "job slot panicked; the lease will lapse"),
    }
}

/// Has shutdown fired? Polls once; never blocks.
async fn shutdown_requested<F>(shutdown: &mut Pin<&mut F>) -> bool
where
    F: Future<Output = ()>,
{
    tokio::select! {
        biased;
        () = shutdown => true,
        () = std::future::ready(()) => false,
    }
}

/// Claim one job, or log and back off. A database blip must not terminate the worker: the
/// in-flight lease lapses and the reaper retries it.
async fn claim_or_backoff(
    pool: &PgPool,
    worker_id: &str,
    lease_seconds: i64,
    slot: Slot<'_>,
) -> Option<JobClaim> {
    match store::claim_job_of(pool, worker_id, lease_seconds, slot).await {
        Ok(claim) => claim,
        Err(error) => {
            tracing::warn!(error = %error, "claim failed; backing off");
            tokio::time::sleep(Duration::from_secs(5)).await;
            None
        }
    }
}

/// The kinds that run in the worker process itself (no Pod). Those executors get the worker-side
/// cancel poll so a cancel request converges while they run.
const WORKER_SIDE_KINDS: &[JobKind] = &[
    JobKind::GithubOp,
    JobKind::Github,
    JobKind::RepoTree,
    JobKind::RepoFile,
    JobKind::RepoCreate,
    JobKind::Graph,
    JobKind::Diagram,
    JobKind::Architecture,
    JobKind::Traceability,
    JobKind::Impact,
    JobKind::Redundancy,
    JobKind::CiWait,
    JobKind::Hunt,
    JobKind::ClosureAudit,
];

fn is_worker_side(kind: JobKind) -> bool {
    WORKER_SIDE_KINDS.contains(&kind)
}

/// What racing a worker-side executor against lease loss and cancel polling produced.
#[derive(Debug)]
enum WorkerSideOutcome {
    /// The executor finished; its result is the job outcome.
    Finished(Result<Value, JobError>),
    /// The claim lost its lease; the executor was dropped.
    LeaseLost,
    /// A cancel was observed; the executor was dropped.
    Cancelled,
}

/// Run a worker-side executor while watching for lease loss and cancellation. On lease loss or
/// cancel the executor future is dropped, so the work stops at its next await point.
async fn run_worker_side<F, C, Fut>(
    exec: F,
    lease_lost: &mut tokio::sync::oneshot::Receiver<()>,
    poll_interval: Duration,
    mut cancel_requested: C,
) -> Result<WorkerSideOutcome, AppError>
where
    F: Future<Output = Result<Value, JobError>>,
    C: FnMut() -> Fut,
    Fut: Future<Output = Result<bool, AppError>>,
{
    let mut exec = std::pin::pin!(exec);
    let mut tick = tokio::time::interval(poll_interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            _ = &mut *lease_lost => return Ok(WorkerSideOutcome::LeaseLost),
            _ = tick.tick() => {
                if cancel_requested().await? {
                    return Ok(WorkerSideOutcome::Cancelled);
                }
            }
            outcome = &mut exec => return Ok(WorkerSideOutcome::Finished(outcome)),
        }
    }
}

/// Run one claimed job to an outcome. Every write is owner-scoped in the store, so a slot that
/// lost its lease cannot overwrite whoever owns the job now.
#[allow(clippy::too_many_lines)] // reason: one linear claim, lease, cancel and outcome flow.
async fn execute_claim(
    pool: &PgPool,
    worker_id: &str,
    claim: JobClaim,
    settings: &WorkerSettings,
    executor: &JobExecutor,
) -> Result<(), AppError> {
    let owner = claim.lease_owner.clone();
    store::append_event(
        pool,
        &claim.id,
        "started",
        &json!({
            "worker_id": worker_id,
            "lease_owner": owner.as_str(),
            "attempt": claim.attempts,
        }),
    )
    .await?;

    // The request may have arrived between the claim and now; do not start work that was
    // already called off.
    if store::cancel_requested(pool, &owner, &claim.id).await? {
        store::cancel_claimed(pool, &owner, &claim.id).await?;
        tracing::info!(job_id = %claim.id, "job cancelled before it ran");
        return Ok(());
    }

    // The guard aborts the renewal on **every** exit from this scope: normal return, `?`, a
    // panic unwind, or a JoinSet abort of this future. A detached heartbeat would keep a dead
    // slot's lease alive forever, so the reaper could never reclaim the job.
    //
    // The heartbeat also owns the other direction: when the claim is lost, it signals here, and
    // the executor is dropped instead of being allowed to duplicate work the new owner has
    // already started.
    let (lease_lost, lease_lost_rx) = tokio::sync::oneshot::channel();
    let _heartbeat = AbortOnDrop::new(tokio::spawn(heartbeat_loop(
        pool.clone(),
        owner.clone(),
        claim.id.clone(),
        settings.lease_seconds,
        settings.heartbeat_interval,
        lease_lost,
    )));
    let mut lease_lost = lease_lost_rx;

    // Worker-side kinds (no Pod) are dropped the moment a cancel is observed: their executor
    // has no Pod poll of its own, so without this a GitHub delivery or an intelligence batch
    // would run to completion. Sandbox kinds keep their own poll, which deletes the Pod before
    // returning `cancelled`.
    let mut exec_future = executor(claim.clone());
    let outcome = if is_worker_side(claim.kind) {
        let cancel_pool: PgPool = PgPool::clone(pool);
        let cancel_owner: LeaseOwner = LeaseOwner::clone(&owner);
        let cancel_id: String = String::clone(&claim.id);
        match run_worker_side(
            exec_future,
            &mut lease_lost,
            Duration::from_millis(200),
            move || {
                let pool = PgPool::clone(&cancel_pool);
                let owner = LeaseOwner::clone(&cancel_owner);
                let id = String::clone(&cancel_id);
                async move { store::cancel_requested(&pool, &owner, &id).await }
            },
        )
        .await?
        {
            WorkerSideOutcome::Finished(outcome) => outcome,
            WorkerSideOutcome::LeaseLost => {
                tracing::warn!(
                    job_id = %claim.id,
                    "lease lost while the job ran; abandoning it rather than duplicating work"
                );
                return Ok(());
            }
            WorkerSideOutcome::Cancelled => {
                store::cancel_claimed(pool, &owner, &claim.id).await?;
                tracing::info!(job_id = %claim.id, "worker-side job cancelled while it ran");
                return Ok(());
            }
        }
    } else {
        tokio::select! {
            biased;
            _ = &mut lease_lost => {
                tracing::warn!(
                    job_id = %claim.id,
                    "lease lost while the job ran; abandoning it rather than duplicating work"
                );
                return Ok(());
            }
            outcome = &mut exec_future => outcome,
        }
    };

    // Re-check before recording an outcome: a cancel that arrived while the job ran wins, and
    // the executor's result is discarded rather than recorded as success.
    if store::cancel_requested(pool, &owner, &claim.id).await? {
        store::cancel_claimed(pool, &owner, &claim.id).await?;
        tracing::info!(job_id = %claim.id, "job cancelled while it ran; result discarded");
        return Ok(());
    }

    match outcome {
        Ok(result) => {
            if !store::complete_job(pool, &owner, &claim.id, &result).await? {
                tracing::warn!(
                    job_id = %claim.id,
                    "lease lost before completion; the reaper will retry"
                );
            }
        }
        Err(mut error) => {
            // A retryable infrastructure failure is retried within the job's `max_attempts`
            // budget instead of ending the job: a dead kata shim or a vanished Pod says nothing
            // about the code. A timeout keeps its terminal `timed_out` status, and a dev-env
            // build keeps its own retry policy (the build row's cap and cooldown), so neither is
            // requeued here. A source that could not be fetched is retried once: the worker publishes
            // it again for a new Pod, and if that fails too, another try will not help. A light job
            // that ran out of memory is retried only in the larger Pod of the heavy tier, once.
            if error.code == OUT_OF_MEMORY && error.retryable {
                if store::escalate_job(pool, &owner, &claim.id, &error).await? {
                    tracing::warn!(
                        job_id = %claim.id,
                        message = %error.message,
                        "light job ran out of memory; requeued once as a heavy job"
                    );
                    return Ok(());
                }
                // The same request would run out of memory again.
                error.retryable = false;
            }
            let requeued = may_requeue(&error, claim.kind)
                && !(error.code == SOURCE_UNAVAILABLE
                    && store::was_retried_for(pool, &claim.id, SOURCE_UNAVAILABLE).await?)
                && store::requeue_job(pool, &owner, &claim.id, &error).await?;
            if requeued {
                tracing::warn!(
                    job_id = %claim.id,
                    code = %error.code,
                    message = %error.message,
                    "job requeued after a retryable failure"
                );
            } else if !store::fail_job(pool, &owner, &claim.id, &error).await? {
                tracing::warn!(job_id = %claim.id, "lease lost before failure; the reaper will retry");
            }
        }
    }
    Ok(())
}

/// Whether a failed attempt of this kind goes back to the queue while attempts are left.
fn may_requeue(error: &JobError, kind: JobKind) -> bool {
    error.retryable && error.code != "timeout" && kind != JobKind::DevEnvBuild
}

/// Aborts a spawned task when dropped. The heartbeat must never outlive the claim it renews.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl AbortOnDrop {
    fn new(handle: tokio::task::JoinHandle<()>) -> Self {
        Self(handle)
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Renew the lease until the job is finished or this claim is no longer the owner.
///
/// The claim is lost in two ways: the renewal says another owner has the row (`Ok(false)`), or no
/// renewal has succeeded for one lease interval while the database is unreachable. In both cases
/// the executor must stop — a reaper elsewhere may already have requeued the job, and two workers
/// doing the same work is worse than a job that has to be retried.
async fn heartbeat_loop(
    pool: PgPool,
    owner: LeaseOwner,
    job_id: String,
    lease_seconds: i64,
    interval: Duration,
    lost: tokio::sync::oneshot::Sender<()>,
) {
    // Stop just before the row's `lease_expires_at`, not at it: the reaper claims a lease the
    // instant it expires, so waiting until then guarantees a window with two owners.
    let lease_budget =
        Duration::from_secs(u64::try_from(lease_seconds).unwrap_or(0)).saturating_sub(interval);
    let mut last_ok = tokio::time::Instant::now();
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await; // the first tick is immediate
    loop {
        ticker.tick().await;
        match store::heartbeat(&pool, &owner, &job_id, lease_seconds).await {
            Ok(true) => last_ok = tokio::time::Instant::now(),
            Ok(false) => {
                tracing::warn!(job_id = %job_id, "lease lost; stop heartbeating");
                let _ = lost.send(());
                return;
            }
            Err(error) => {
                tracing::warn!(job_id = %job_id, error = %error, "heartbeat failed");
                if last_ok.elapsed() >= lease_budget {
                    tracing::warn!(
                        job_id = %job_id,
                        "no lease renewal succeeded for {lease_budget:?}; abandoning the claim"
                    );
                    let _ = lost.send(());
                    return;
                }
            }
        }
    }
}

/// One sweep over the abandoned leases. `reap_cancelled` goes first: it turns a
/// cancel-requested job whose lease lapsed into a terminal row, which the requeue must never
/// pick up (`claim_job` skips `cancel_requested` and would strand it queued forever).
///
/// A job that ends here has nobody left to adopt its Pod, so with a sandbox the Pod is deleted
/// first; a job whose Pod could not be deleted stays `running` until a later sweep.
pub async fn reap_leases(pool: &PgPool, sandbox: Option<&Sandbox>) {
    let pod_gone = match sandbox {
        None => None,
        Some(sandbox) => match delete_abandoned_pods(pool, sandbox).await {
            Ok(ids) => Some(ids),
            Err(error) => {
                tracing::warn!(error = %error, "reaper: abandoned pod sweep failed");
                Some(Vec::new())
            }
        },
    };
    match store::reap_cancelled(pool, pod_gone.as_deref()).await {
        Ok(count) if count > 0 => {
            tracing::info!(count, "reaper: expired cancelled jobs marked terminal");
        }
        Ok(_) => {}
        Err(error) => tracing::warn!(error = %error, "reaper: cancelled sweep failed"),
    }
    match store::reap_expired(pool, pod_gone.as_deref()).await {
        Ok((requeued, failed)) if requeued + failed > 0 => {
            tracing::info!(requeued, failed, "reaper: reclaimed abandoned leases");
        }
        Ok(_) => {}
        Err(error) => tracing::warn!(error = %error, "reaper: lease sweep failed"),
    }
}

/// Delete the Pods of the lapsed jobs that are about to end. Returns the ids of the jobs that have
/// no Pod any more; a Pod that is still terminating is looked at again in the next sweep.
async fn delete_abandoned_pods(pool: &PgPool, sandbox: &Sandbox) -> Result<Vec<String>, AppError> {
    let mut gone = Vec::new();
    for (id, kind) in store::lapsed_to_end(pool).await? {
        let kind = JobKind::parse(&kind);
        let pod = Sandbox::pod_name(&id);
        // An unknown kind never got a Pod from this build; its lookup in the job namespace is a 404.
        let namespace = sandbox.namespace_for(kind.unwrap_or(JobKind::Test));
        if kind.is_some_and(is_worker_side) {
            gone.push(id);
            continue;
        }
        if let Err(error) = sandbox.delete_in(namespace, &pod).await {
            tracing::warn!(job_id = %id, pod = %pod, error = %error, "reaper: could not delete an abandoned pod");
        }
        if matches!(sandbox.state_in(namespace, &pod).await, Ok(PodState::Gone)) {
            gone.push(id);
        } else {
            tracing::info!(job_id = %id, pod = %pod, "reaper: an abandoned pod is not gone yet; its job stays open");
        }
    }
    Ok(gone)
}

/// Sweep abandoned leases, and what else has expired, every `period`.
async fn reap_loop(pool: PgPool, sandbox: Option<Sandbox>, period: Duration) {
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        reap_leases(&pool, sandbox.as_ref()).await;
        match store::fail_moved_pins(&pool).await {
            Ok(count) if count > 0 => {
                tracing::info!(count, "reaper: queued jobs failed on a moved workspace");
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(error = %error, "reaper: pinned job sweep failed"),
        }
        // Uploads are large rows: sweep them on the same tick, behind the lease sweeps so a
        // recovered job never loses the archive its retry still needs.
        match store::reap_sources(&pool, SOURCE_RETENTION_SECONDS).await {
            Ok(count) if count > 0 => {
                tracing::info!(count, "reaper: deleted unreferenced source uploads");
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(error = %error, "reaper: source sweep failed"),
        }
        match store::expire_idempotency_keys(&pool, IDEMPOTENCY_RETENTION_SECONDS).await {
            Ok(count) if count > 0 => {
                tracing::info!(count, "reaper: cleared expired job idempotency keys");
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(error = %error, "reaper: idempotency sweep failed"),
        }
        let retention =
            retention_seconds(WORKSPACE_RETENTION_ENV, DEFAULT_WORKSPACE_RETENTION_SECONDS);
        match workspace_store::reap_expired_report(&pool, retention).await {
            Ok(report) if report.deleted > 0 || !report.kept.is_empty() => {
                tracing::info!(
                    deleted = report.deleted,
                    kept = report.kept.len(),
                    "reaper: workspace retention sweep finished; unfinished work is kept"
                );
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(error = %error, "reaper: workspace sweep failed"),
        }
        let retention = retention_seconds(
            RUNNER_LOG_RETENTION_ENV,
            DEFAULT_RUNNER_LOG_RETENTION_SECONDS,
        );
        match store::expire_runner_logs(&pool, retention, RUNNER_LOG_EXPIRY_BATCH).await {
            Ok(count) if count > 0 => {
                tracing::info!(count, "reaper: dropped expired runner logs");
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(error = %error, "reaper: runner log sweep failed"),
        }
    }
}

/// The retention in the environment variable `env`, parsed with the same forgiving rule as the
/// other worker knobs: unset or invalid falls back to `default` and logs a warning rather than
/// failing.
fn retention_seconds_from(env: &str, default: i64, raw: Option<&str>) -> i64 {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return default;
    };
    match raw.parse::<i64>() {
        Ok(value) if value > 0 => value,
        _ => {
            tracing::warn!(
                env,
                value = raw,
                "must be a positive integer; using the default"
            );
            default
        }
    }
}

fn retention_seconds(env: &str, default: i64) -> i64 {
    retention_seconds_from(env, default, std::env::var(env).ok().as_deref())
}

/// Delete runner Pods that outlived the deadline. The executor deletes its own Pod on every
/// outcome, so anything this finds belongs to a worker that died mid-run.
/// Reap expired interactive sessions and abandoned `opening` rows on every tick. Sessions are
/// not job Pods, so the sandbox reaper's `coding.io/job` selector never sees them: without this
/// loop an expired session Pod, or a row left `opening` by a restarted API, would live forever.
async fn session_reap_loop(pool: PgPool, kube: SessionKube, period: Duration) {
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        match crate::routes::sessions::engine::runtime::reap_all(&pool, &kube, 50).await {
            Ok(report) if report.reaped > 0 || report.failed > 0 => {
                tracing::info!(
                    reaped = report.reaped,
                    verified_absent = report.verified_absent,
                    failed = report.failed,
                    "reaper: swept session Pods"
                );
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(error = %error, "reaper: session sweep failed"),
        }
    }
}

/// Reap expired dev containers, abandoned `starting` rows and unverified teardowns on every
/// tick. Dev-container Pods carry `coding.io/dev-env`, not `coding.io/job`, so the job Pod
/// reaper never sees them: without this loop an idle/expired dev container would hold its kata
/// VM until someone called `POST /api/dev-envs/reap`.
async fn dev_container_reap_loop(pool: PgPool, kube: SessionKube, period: Duration) {
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        match crate::dev_container::runtime::reap_all(&pool, &kube, 50).await {
            Ok(report) if report.reaped > 0 || report.failed > 0 => {
                tracing::info!(
                    reaped = report.reaped,
                    verified_absent = report.verified_absent,
                    failed = report.failed,
                    "reaper: swept dev containers"
                );
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(error = %error, "reaper: dev container sweep failed"),
        }
    }
}

async fn pod_reap_loop(sandbox: Sandbox, period: Duration, older_than: Duration) {
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        match sandbox.reap(older_than).await {
            Ok(0) => {}
            Ok(count) => tracing::info!(count, "reaper: deleted orphan runner Pods"),
            Err(error) => tracing::warn!(error = %error, "reaper: pod sweep failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace_archive::batch_ranges;
    use serde_json::json;

    fn claim_with(source: &serde_json::Value) -> JobClaim {
        JobClaim {
            id: "11111111-1111-4111-8111-111111111111".to_owned(),
            tenant_id: "t".to_owned(),
            kind: crate::domain::JobKind::Test,
            workspace_id: None,
            input: json!({"source": source}),
            timeout_seconds: 60,
            attempts: 1,
            shutdowns: 0,
            tier: crate::job_tier::JobTier::Heavy,
            escalated: false,
            lease_owner: LeaseOwner::new("test-worker/unit"),
        }
    }

    #[tokio::test]
    async fn a_cache_disabled_tenant_gets_no_dependency_cache_offer() {
        async fn sts_ok() -> &'static str {
            "<AssumeRoleResponse><AssumeRoleResult><Credentials>\
             <AccessKeyId>stub-access</AccessKeyId>\
             <SecretAccessKey>stub-secret</SecretAccessKey>\
             <SessionToken>stub-token</SessionToken>\
             </Credentials></AssumeRoleResult></AssumeRoleResponse>"
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind sts stub");
        let address = listener.local_addr().expect("sts stub address");
        let app = axum::Router::new().fallback(sts_ok);
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let endpoint = format!("http://{address}");
        let cache = crate::dependency_cache::DependencyCache::from_lookup(move |name| match name {
            "CODING_DEPENDENCY_CACHE_BUCKET" => Some("test-deps".to_owned()),
            "CODING_DEPENDENCY_CACHE_ENDPOINT" => Some(endpoint.clone()),
            "CODING_DEPENDENCY_CACHE_ACCESS_KEY" => Some("test-access".to_owned()),
            "CODING_DEPENDENCY_CACHE_SECRET_KEY" => Some("test-secret".to_owned()),
            _ => None,
        })
        .expect("valid dependency cache")
        .expect("configured");
        let claim = JobClaim {
            id: "11111111-1111-4111-8111-111111111111".to_owned(),
            tenant_id: "tenant-a".to_owned(),
            kind: JobKind::Test,
            workspace_id: None,
            input: json!({
                "source": { "kind": "git", "url": "https://example.com/o/r", "ref": "main" }
            }),
            timeout_seconds: 60,
            attempts: 1,
            shutdowns: 0,
            tier: crate::job_tier::JobTier::Heavy,
            escalated: false,
            lease_owner: LeaseOwner::new("test-worker/unit"),
        };
        assert!(
            dependency_cache_offer(Some(&cache), true, &claim, None, 100)
                .await
                .is_none(),
            "a cache-disabled tenant gets no offer"
        );
        assert!(
            dependency_cache_offer(Some(&cache), false, &claim, None, 100)
                .await
                .is_some(),
            "an unlisted tenant keeps the offer"
        );
        assert!(
            dependency_cache_offer(None, false, &claim, None, 100)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn job_spec_marks_a_listed_tenant_no_cache_and_leaves_others_unchanged() {
        let sandbox_for = |disabled: &'static str| {
            let config = crate::sandbox::SandboxConfig::from_lookup(
                |key| match key {
                    "CODING_RUNS_NAMESPACE" => Some("coding-runs".to_owned()),
                    "CODING_RUNNER_IMAGE" => Some("example@sha256:abc".to_owned()),
                    "SANDBOX_API_URL" => Some("http://127.0.0.1:1".to_owned()),
                    "SANDBOX_TOKEN" => Some("test-token".to_owned()),
                    "CODING_SCCACHE_DISABLED_TENANTS" => Some(disabled.to_owned()),
                    _ => None,
                },
                |_| None,
            )
            .expect("valid sandbox config");
            Sandbox::new(config).expect("client")
        };
        let pool = sqlx::PgPool::connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("lazy pool");
        let input = json!({
            "source": { "kind": "inline", "files": [{ "path": "a.txt", "text": "ok" }] }
        });
        for (tenant, expected) in [("tenant-a", true), ("tenant-b", false)] {
            let mut claim = claim_with(&json!({}));
            claim.tenant_id = tenant.to_owned();
            let spec = job_spec(
                &sandbox_for("tenant-a"),
                &pool,
                None,
                &claim,
                JobKind::Test,
                input.clone(),
                true,
            )
            .await
            .expect("spec");
            if expected {
                assert_eq!(spec["no_cache"], json!(true));
            } else {
                assert!(spec.get("no_cache").is_none());
            }
        }
    }

    #[test]
    fn a_retention_comes_from_the_env_with_a_safe_fallback() {
        let days = 24 * 60 * 60;
        assert_eq!(DEFAULT_RUNNER_LOG_RETENTION_SECONDS, 30 * days);
        let from = |raw| retention_seconds_from("X", 30 * days, raw);
        assert_eq!(from(None), 30 * days);
        assert_eq!(from(Some("3600")), 3600);
        for invalid in ["", "0", "-5", "soon"] {
            assert_eq!(from(Some(invalid)), 30 * days, "{invalid:?}");
        }
    }

    #[test]
    fn concurrency_comes_from_the_env_with_a_safe_fallback() {
        assert_eq!(concurrency_from(None), 4);
        assert_eq!(concurrency_from(Some("")), 4);
        assert_eq!(concurrency_from(Some("  ")), 4);
        assert_eq!(concurrency_from(Some("3")), 3);
        assert_eq!(concurrency_from(Some("8")), 8);
        // A value we cannot honour is a warning, never a refusal to start.
        assert_eq!(concurrency_from(Some("0")), 4);
        assert_eq!(concurrency_from(Some("-2")), 4);
        assert_eq!(concurrency_from(Some("many")), 4);
        assert_eq!(concurrency_from(Some("99")), 8);
    }

    #[test]
    fn light_slots_default_to_one_and_can_be_turned_off() {
        assert_eq!(light_concurrency_from(None), 1);
        assert_eq!(light_concurrency_from(Some("0")), 0);
        assert_eq!(light_concurrency_from(Some("2")), 2);
        assert_eq!(light_concurrency_from(Some("99")), 4);
        assert_eq!(light_concurrency_from(Some("-1")), 1);
        assert_eq!(light_concurrency_from(Some("many")), 1);
    }

    /// The slots may not outrun the check that protects the heavy job beside them.
    #[test]
    fn a_second_light_slot_needs_the_memory_floor() {
        let floor = MemoryFloor {
            url: "http://metrics".to_owned(),
            instance: "node-a".to_owned(),
            min_memory_mib: 1,
            min_shm_mib: 1,
            settle: Duration::ZERO,
            refresh: Duration::from_secs(5),
            max_age: Duration::from_secs(15),
        };
        assert_eq!(guarded_light_concurrency(2, None), 1);
        assert_eq!(guarded_light_concurrency(0, None), 0);
        assert_eq!(guarded_light_concurrency(2, Some(&floor)), 2);
    }

    /// A light slot runs beside the heavy one, so a kind whose Pod is not small must not be in it.
    #[test]
    fn light_kinds_are_the_small_resource_tier() {
        let small = json!({
            "requests": { "cpu": "500m", "memory": "1Gi" },
            "limits": { "cpu": "1", "memory": "2048Mi" },
        });
        for kind in LIGHT_KINDS {
            assert_eq!(
                crate::sandbox::resources_for(*kind),
                small,
                "{}",
                kind.as_str()
            );
            assert_eq!(
                is_worker_side(*kind),
                CALL_KINDS.contains(kind),
                "{}",
                kind.as_str()
            );
        }
        assert!(CALL_KINDS.iter().all(|kind| LIGHT_KINDS.contains(kind)));
        for kind in [
            JobKind::Test,
            JobKind::Check,
            JobKind::Build,
            JobKind::Lint,
            JobKind::Analyze,
            JobKind::Command,
            JobKind::DevEnvBuild,
            JobKind::Evaluate,
            JobKind::CiWait,
            JobKind::ParityBehaviour,
        ] {
            assert!(!LIGHT_KINDS.contains(&kind), "{}", kind.as_str());
        }
    }

    fn failed_pod(exit_code: Option<i32>, reason: &str, message: Option<&str>) -> PodFailure {
        PodFailure {
            reason: reason.to_owned(),
            status_reason: None,
            message: message.map(str::to_owned),
            terminated_reason: Some("Error".to_owned()),
            terminated_message: None,
            exit_code,
            started_at: None,
            finished_at: None,
            container: None,
            conditions: Vec::new(),
            node_name: None,
            pod_uid: None,
        }
    }

    #[test]
    fn exit_255_137_143_and_dead_agent_are_retryable_infrastructure() {
        for (failure, log) in [
            (failed_pod(Some(255), "Error (exit 255)", None), ""),
            (failed_pod(Some(137), "OOMKilled (exit 137)", None), ""),
            (failed_pod(Some(143), "Error (exit 143)", None), ""),
            (
                failed_pod(Some(1), "Error (exit 1)", None),
                "sccache: failed to ping agent: DeadlineExceeded; Dead agent\n",
            ),
        ] {
            assert!(
                is_infrastructure_pod_failure(&failure, log),
                "{failure:?} with log {log:?} must be infrastructure"
            );
        }
        // A runner crash (a panic exit code) or a bare failed Pod is a terminal runner failure,
        // not infrastructure.
        let crashed = failed_pod(Some(101), "Error (exit 101)", None);
        assert!(!is_infrastructure_pod_failure(
            &crashed,
            "thread 'main' panicked\n"
        ));
        let bare = failed_pod(None, "failed", None);
        assert!(!is_infrastructure_pod_failure(&bare, ""));
        let dead_agent_status = failed_pod(
            Some(1),
            "Error (exit 1)",
            Some("failed to ping agent: DeadlineExceeded: Dead agent"),
        );
        assert!(is_infrastructure_pod_failure(&dead_agent_status, ""));
    }

    #[tokio::test]
    async fn a_non_github_git_source_is_left_unchanged_without_a_token() {
        let app = GitHubApp::with_signer("2333879", "12345678", "http://127.0.0.1:1", |_| {
            Ok(vec![1u8; 256])
        });
        let pool = sqlx::PgPool::connect_lazy("postgres://postgres:postgres@127.0.0.1:1/x")
            .expect("lazy pool");
        for url in [
            "https://gitlab.com/o/r.git",
            "https://evil.example/github.com/o/r.git",
            "https://github.com.evil.example/o/r.git",
            // The host-confusion forms: a string check passes these, the parsed URL does not.
            "https://github.com:443@evil.example/o/r.git",
            "https://github.com@evil.example/o/r.git",
            // Cleartext: a token would travel unprotected.
            "http://github.com/o/r.git",
        ] {
            let claim = claim_with(&json!({"kind": "git", "url": url}));
            let input = prepare_input(
                &pool,
                None,
                Some(&app),
                &["o/*".to_owned()],
                &Transfer::default(),
                &claim,
                PrepareMode::Publish,
            )
            .await
            .expect("passes through")
            .input;
            assert_eq!(input["source"]["kind"], "git");
            assert_eq!(input["source"]["url"], url);
            assert!(
                input["source"].get("token").is_none(),
                "{url} gets no token"
            );
            assert!(
                input["source"].get("url").and_then(Value::as_str) == Some(url),
                "{url} is not rewritten to a server fetch"
            );
        }
    }

    #[tokio::test]
    async fn a_github_git_source_without_an_app_fails_closed() {
        let claim = claim_with(&json!({"kind": "git", "url": "https://github.com/o/r.git"}));
        let pool = sqlx::PgPool::connect_lazy("postgres://postgres:postgres@127.0.0.1:1/x")
            .expect("lazy pool");
        let Err(error) = prepare_input(
            &pool,
            None,
            None,
            &["o/*".to_owned()],
            &Transfer::default(),
            &claim,
            PrepareMode::Publish,
        )
        .await
        else {
            panic!("a github source without a tenant App is refused");
        };
        assert_eq!(error.code, "github_app_not_installed", "{error:?}");
    }

    #[tokio::test]
    async fn every_named_github_source_is_checked_against_the_allowlist() {
        let claim = {
            let mut claim =
                claim_with(&json!({"kind": "git", "url": "https://github.com/o/unused"}));
            claim.input = json!({"sources": [
                {"name": "denied", "profile": "rust",
                 "source": {"kind": "git", "url": "https://github.com/evil/repo"}},
                {"name": "allowed", "profile": "rust",
                 "source": {"kind": "git", "url": "https://github.com/o/target-rs"}}
            ]});
            claim
        };
        let pool = sqlx::PgPool::connect_lazy("postgres://postgres:postgres@127.0.0.1:1/x")
            .expect("lazy pool");
        let Err(error) = prepare_input(
            &pool,
            None,
            None,
            &["o/*".to_owned()],
            &Transfer::default(),
            &claim,
            PrepareMode::Publish,
        )
        .await
        else {
            panic!("an unallowlisted named source is refused");
        };
        assert_eq!(error.code, "source_repo_not_allowed", "{error:?}");
    }

    #[tokio::test]
    async fn a_non_allowlisted_github_clone_is_refused_before_minting() {
        let app = GitHubApp::with_signer("1", "2", "http://127.0.0.1:1", |_| Ok(vec![1u8; 256]));
        let claim = claim_with(&json!({
            "kind": "git",
            "url": "https://github.com/evil/repo.git"
        }));
        let pool = sqlx::PgPool::connect_lazy("postgres://postgres:postgres@127.0.0.1:1/x")
            .expect("lazy pool");
        let allowed = vec!["allowed/*".to_owned()];
        let Err(error) = prepare_input(
            &pool,
            None,
            Some(&app),
            &allowed,
            &Transfer::default(),
            &claim,
            PrepareMode::Publish,
        )
        .await
        else {
            panic!("non-allowlisted clone is refused");
        };
        assert_eq!(error.code, "source_repo_not_allowed");
    }

    fn worker_cache_config() -> crate::sandbox::CacheConfig {
        crate::sandbox::CacheConfig {
            bucket: "test-bucket".to_owned(),
            endpoint: "http://127.0.0.1:9000".to_owned(),
            region: crate::sandbox::DEFAULT_SCCACHE_REGION.to_owned(),
            use_ssl: false,
            key_prefix: "coding/".to_owned(),
            sts: None,
            write_repos: vec!["https://github.com/nonagenticai/coding".to_owned()],
            default_branch: "main".to_owned(),
            max_object_bytes: crate::cache_proxy::DEFAULT_MAX_OBJECT_BYTES,
        }
    }

    #[tokio::test]
    async fn a_github_git_source_keeps_its_cache_scope_through_preparation() {
        let app = GitHubApp::with_signer("1", "2", "http://127.0.0.1:1", |_| Ok(vec![1u8; 256]));
        let pool = sqlx::PgPool::connect_lazy("postgres://postgres:postgres@127.0.0.1:1/x")
            .expect("lazy pool");
        let cache = worker_cache_config();
        let mut main_prefix: Option<String> = None;
        for git_ref in ["main", "feature/x"] {
            let claim = claim_with(&json!({
                "kind": "git",
                "url": "https://github.com/nonagenticai/coding.git",
                "ref": git_ref
            }));
            let prepared = prepare_input(
                &pool,
                None,
                Some(&app),
                &["nonagenticai/*".to_owned()],
                &Transfer::default(),
                &claim,
                PrepareMode::FingerprintOnly,
            )
            .await
            .expect("github source prepared");
            assert_eq!(prepared.input["source"]["kind"], "upload");
            assert_eq!(
                prepared.input["source"]["origin"],
                json!({"kind": "git", "repo": "nonagenticai/coding", "ref": git_ref})
            );
            let scope = cache.scope_for("tenant-a", &claim.id, &json!({ "input": prepared.input }));
            if git_ref == "main" {
                assert!(scope.write_prefix.starts_with("coding/tenant-a/"));
                assert!(scope.write_prefix.ends_with("/main/"));
                assert_eq!(scope.read_prefixes, vec![scope.write_prefix.clone()]);
                main_prefix = Some(scope.write_prefix);
            } else {
                let main = main_prefix.clone().expect("main scope visited first");
                assert!(scope.write_prefix.contains("/branches/"));
                assert_eq!(
                    scope.read_prefixes,
                    vec![scope.write_prefix.clone(), main.clone()],
                    "a branch reads its own prefix then the main fallback"
                );
                assert!(!scope.write_prefix.starts_with(&main));
            }
        }
    }

    #[tokio::test]
    async fn a_job_supplied_origin_is_discarded_before_scope_derivation() {
        let pool = sqlx::PgPool::connect_lazy("postgres://postgres:postgres@127.0.0.1:1/x")
            .expect("lazy pool");
        let cache = worker_cache_config();
        let mut claim = claim_with(&json!({
            "kind": "upload",
            "id": "up-1",
            "origin": {"kind": "git", "repo": "nonagenticai/coding", "ref": "main"}
        }));
        let prepared = prepare_input(
            &pool,
            None,
            None,
            &[],
            &Transfer::default(),
            &claim,
            PrepareMode::FingerprintOnly,
        )
        .await
        .expect("upload source prepared");
        assert!(
            prepared.input["source"].get("origin").is_none(),
            "caller origin stripped: {}",
            prepared.input["source"]
        );
        let scope = cache.scope_for("tenant-a", &claim.id, &json!({ "input": prepared.input }));
        assert!(
            scope.write_prefix.starts_with("coding/tenant-a/uploads/"),
            "a forged origin never gets a repository prefix: {}",
            scope.write_prefix
        );

        claim.input = json!({"sources": [{
            "name": "target",
            "profile": "rust",
            "source": {
                "kind": "upload",
                "id": "up-1",
                "origin": {"kind": "git", "repo": "nonagenticai/coding", "ref": "main"}
            }
        }]});
        let prepared = prepare_input(
            &pool,
            None,
            None,
            &[],
            &Transfer::default(),
            &claim,
            PrepareMode::FingerprintOnly,
        )
        .await
        .expect("named upload source prepared");
        assert!(
            prepared.input["sources"][0]["source"]
                .get("origin")
                .is_none(),
            "caller origin stripped from a named source: {}",
            prepared.input["sources"][0]["source"]
        );
    }

    #[test]
    fn evaluate_profile_detection_covers_the_language_markers() {
        let tree = |paths: &[&str]| -> Tree {
            paths
                .iter()
                .map(|path| {
                    (
                        (*path).to_owned(),
                        crate::workspace::TreeFile {
                            data: Vec::new(),
                            executable: false,
                            symlink: false,
                        },
                    )
                })
                .collect()
        };
        assert_eq!(detect_profile(&tree(&["Cargo.toml"])), Profile::Rust);
        assert_eq!(detect_profile(&tree(&["pyproject.toml"])), Profile::Python);
        assert_eq!(detect_profile(&tree(&["package.json"])), Profile::Js);
        assert_eq!(detect_profile(&tree(&["tsconfig.json"])), Profile::Js);
        assert_eq!(detect_profile(&tree(&["go.mod"])), Profile::Go);
        assert_eq!(detect_profile(&tree(&["CMakeLists.txt"])), Profile::C);
        assert_eq!(detect_profile(&tree(&["Makefile"])), Profile::C);
        assert_eq!(detect_profile(&tree(&["pom.xml"])), Profile::Java);
        assert_eq!(detect_profile(&tree(&["build.gradle"])), Profile::Java);
        assert_eq!(detect_profile(&tree(&["build.gradle.kts"])), Profile::Java);
        assert_eq!(detect_profile(&tree(&["App.csproj"])), Profile::CSharp);
        assert_eq!(detect_profile(&tree(&["App.sln"])), Profile::CSharp);
        assert_eq!(detect_profile(&tree(&["src/App.csproj"])), Profile::Rust);
        assert_eq!(detect_profile(&tree(&["README.md"])), Profile::Rust);
        // Precedence is stable for multi-toolchain workspace roots.
        assert_eq!(
            detect_profile(&tree(&["pyproject.toml", "package.json"])),
            Profile::Python
        );
        assert_eq!(
            detect_profile(&tree(&["CMakeLists.txt", "go.mod"])),
            Profile::Go
        );
    }

    #[test]
    fn a_pod_start_extends_the_deadline_only_up_to_the_grace() {
        assert_eq!(
            startup_extension(Duration::from_millis(500)),
            Duration::from_millis(500),
            "the runner starts when its container does"
        );
        assert_eq!(
            startup_extension(Duration::from_secs(3600)),
            STARTUP_GRACE,
            "a Pod stuck in scheduling cannot extend the job forever"
        );
    }

    #[test]
    fn worker_side_cancel_poll_covers_every_non_sandbox_kind() {
        for kind in [
            JobKind::GithubOp,
            JobKind::Github,
            JobKind::RepoTree,
            JobKind::RepoFile,
            JobKind::RepoCreate,
            JobKind::Graph,
            JobKind::Diagram,
            JobKind::Architecture,
            JobKind::Traceability,
            JobKind::Impact,
            JobKind::Redundancy,
            JobKind::CiWait,
            JobKind::Hunt,
            JobKind::ClosureAudit,
        ] {
            assert!(
                is_worker_side(kind),
                "{kind:?} runs worker-side and must poll cancel"
            );
        }
        for kind in [
            JobKind::Test,
            JobKind::Lint,
            JobKind::Build,
            JobKind::Check,
            JobKind::Command,
            JobKind::Evaluate,
            JobKind::Format,
            JobKind::Lock,
            JobKind::Analyze,
            JobKind::Scan,
            JobKind::Sbom,
            JobKind::SbomVulns,
            JobKind::ImageScan,
            JobKind::DependencyUpgrade,
            JobKind::CrateMap,
            JobKind::ParityOpenapi,
            JobKind::ParitySchema,
            JobKind::ParityBehaviour,
            JobKind::ParityPerf,
            JobKind::Contract,
            JobKind::DevEnvBuild,
        ] {
            assert!(
                !is_worker_side(kind),
                "{kind:?} runs in a Pod and polls its own cancel"
            );
        }
    }

    #[tokio::test]
    async fn a_worker_side_cancel_drops_a_running_executor() {
        use std::sync::atomic::{AtomicU32, Ordering};

        let (_lease_tx, mut lease_lost) = tokio::sync::oneshot::channel();
        let polls = Arc::new(AtomicU32::new(0));
        let polls_for_check = Arc::clone(&polls);
        let outcome = run_worker_side(
            std::future::pending::<Result<Value, JobError>>(),
            &mut lease_lost,
            Duration::from_millis(5),
            move || {
                let polls = Arc::clone(&polls_for_check);
                async move {
                    let next = polls.fetch_add(1, Ordering::SeqCst) + 1;
                    Ok(next >= 3)
                }
            },
        )
        .await
        .expect("no database error");
        assert!(matches!(outcome, WorkerSideOutcome::Cancelled));
        assert!(
            polls.load(Ordering::SeqCst) >= 3,
            "the cancel poll kept ticking until it saw the flag"
        );
    }

    #[tokio::test]
    async fn a_worker_side_executor_result_finishes_over_pending_cancel() {
        let (_lease_tx, mut lease_lost) = tokio::sync::oneshot::channel();
        let outcome = run_worker_side(
            std::future::ready(Ok(json!({"status": "succeeded"}))),
            &mut lease_lost,
            Duration::from_secs(60),
            || async { Ok(false) },
        )
        .await
        .expect("no database error");
        let WorkerSideOutcome::Finished(result) = outcome else {
            panic!("expected the executor result");
        };
        let value = result.expect("executor outcome");
        assert_eq!(value["status"], "succeeded");
    }

    #[tokio::test]
    async fn a_worker_side_lease_loss_abandons_the_executor() {
        let (lease_tx, mut lease_lost) = tokio::sync::oneshot::channel();
        lease_tx.send(()).expect("signal lease loss");
        let outcome = run_worker_side(
            std::future::pending::<Result<Value, JobError>>(),
            &mut lease_lost,
            Duration::from_millis(5),
            || async { Ok(false) },
        )
        .await
        .expect("no database error");
        assert!(matches!(outcome, WorkerSideOutcome::LeaseLost));
    }

    #[test]
    fn report_artifact_transport_is_requested_by_clean_code_and_duplication_artifact_jobs() {
        assert!(needs_report_artifact(
            JobKind::Analyze,
            &json!({"analyze": {"duplication": {"report": "artifact"}}})
        ));
        assert!(needs_report_artifact(
            JobKind::Analyze,
            &json!({"analyze": {"families": ["duplication"]}})
        ));
        assert!(needs_report_artifact(
            JobKind::Analyze,
            &json!({"analyze": {"families": ["design", "documentation"]}})
        ));
        assert!(needs_report_artifact(
            JobKind::Analyze,
            &json!({"analyze": {}})
        ));
        assert!(needs_report_artifact(JobKind::Analyze, &json!({})));
        assert!(!needs_report_artifact(
            JobKind::Analyze,
            &json!({"analyze": {"families": ["structure", "complexity"]}})
        ));
        assert!(!needs_report_artifact(
            JobKind::Test,
            &json!({"analyze": {"duplication": {"report": "artifact"}}})
        ));
    }

    #[test]
    fn analyze_options_refusal_is_non_retryable_sandbox_not_configured() {
        let error = sandbox_job_error(&crate::sandbox::SandboxError::AnalyzeOptionsNotEnabled);
        assert_eq!(error.code, "sandbox_not_configured");
        assert!(!error.retryable);
    }

    fn meta(path: &str, size: i64) -> workspace_store::FileMeta {
        workspace_store::FileMeta {
            path: path.to_owned(),
            sha256: "0".repeat(64),
            size,
            mode: 420,
            binary: false,
        }
    }

    #[test]
    fn snapshot_batches_bound_both_file_count_and_declared_bytes() {
        let files: Vec<workspace_store::FileMeta> =
            (0..5).map(|index| meta(&format!("f{index}"), 4)).collect();
        assert_eq!(
            batch_ranges(&files, 2, 1024),
            vec![(0, 2), (2, 4), (4, 5)],
            "the file-count bound splits the tree"
        );
        assert_eq!(
            batch_ranges(&files, 100, 8),
            vec![(0, 2), (2, 4), (4, 5)],
            "the byte bound splits the tree"
        );
        // A single file over the byte budget is still its own batch, never an empty loop.
        let large = vec![meta("big", 100), meta("small", 1)];
        assert_eq!(batch_ranges(&large, 100, 8), vec![(0, 1), (1, 2)]);
        assert_eq!(batch_ranges(&[], 100, 8), [] as [(usize, usize); 0]);
    }
}
