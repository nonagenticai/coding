//! The kata sandbox: one plain Pod per job, driven directly against the Kubernetes API.
//!
//! **Client choice.** The surface is five REST calls (`create`, `state`, `logs`, `delete`,
//! `reap`), the credential is already a mounted service-account file, and the workspace's
//! `reqwest` carries it. `kube` + `k8s-openapi` would add a second API client to a lock file
//! several lanes share; conveyor made the same call (`apps/server/src/sandbox.rs`), and this is
//! a deliberate port of it — with the sharp edges removed:
//!
//! - a **Pod**, not a `batch/v1` Job, created directly by the worker. No `ConfigMap`: the job
//!   spec rides in a bounded `CODING_JOB_SPEC` env var, so a run that dies leaves one Pod that
//!   the reaper can still find and delete.
//! - the image is **digest-pinned and configured once**, never carried by a request payload.
//! - logs are read once, at the end, with `tailLines` **and** a hard byte cap; an oversized log
//!   is truncated, never buffered whole.
//! - a `409 AlreadyExists` is a reattach **only** when the existing Pod carries our
//!   `coding.io/job` label value. Reusing someone else's Pod is refused.
//! - Restricted-PSS fields are actually set, not merely claimed.
//!
//! **Fail-closed.** [`SandboxConfig::from_lookup`] refuses to build without a namespace, without
//! a digest-pinned image, and — for an `https://` API — without a readable CA. It never falls
//! back to public roots, and it never defaults the namespace to `default`.

use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::cache_proxy::{
    CACHE_PROXY_URL, DEFAULT_MAX_OBJECT_BYTES, ENV_ACCESS_KEY_ID as PROXY_ACCESS_KEY_ID_ENV,
    ENV_BUCKET as PROXY_BUCKET_ENV, ENV_ENDPOINT as PROXY_ENDPOINT_ENV, ENV_HOST as PROXY_HOST_ENV,
    ENV_LISTEN as PROXY_LISTEN_ENV, ENV_MAX_OBJECT_BYTES as PROXY_MAX_OBJECT_BYTES_ENV,
    ENV_READ_PREFIXES as PROXY_READ_PREFIXES_ENV, ENV_REGION as PROXY_REGION_ENV,
    ENV_SECRET_ACCESS_KEY as PROXY_SECRET_ACCESS_KEY_ENV,
    ENV_SESSION_TOKEN as PROXY_SESSION_TOKEN_ENV, ENV_TMP_DIR as PROXY_TMP_DIR_ENV,
    ENV_WRITE_PREFIX as PROXY_WRITE_PREFIX_ENV, MAX_ALLOWED_OBJECT_BYTES,
};
use crate::cache_sts::{CacheSession, StsConfig, assume_role, session_duration};
use crate::config::{
    SCCACHE_DISABLED_TENANTS_ENV, SccacheDisabledTenants, parse_sccache_disabled_tenants,
};
use crate::dev_env::EnvVar;
use crate::dev_env_build::BUILDER_IMAGE_ENV;
use crate::domain::{JobKind, Profile};
use crate::job_tier::JobTier;

/// `CODING_RUNS_NAMESPACE`: the namespace runner Pods are created in. Required.
pub const NAMESPACE_ENV: &str = "CODING_RUNS_NAMESPACE";
/// How long a deleted Pod may take to disappear. Its own grace period is 10 s.
const POD_GONE_TIMEOUT: Duration = Duration::from_secs(60);
const POD_GONE_POLL: Duration = Duration::from_millis(500);
/// `CODING_DEV_NAMESPACE`: the namespace dev-container Pods and `dev_env_build` builder Pods are
/// created in. Optional; unset falls back to [`NAMESPACE_ENV`]. The deployment sets it to a
/// dedicated kata namespace whose `PodSecurity` profile allows the `SETUID`/`SETGID`
/// capabilities rootless Docker and `BuildKit` need (`newuidmap` maps a subordinate ID range
/// inside the VM)
/// without weakening the Restricted profile that guards untrusted job Pods.
pub const DEV_NAMESPACE_ENV: &str = "CODING_DEV_NAMESPACE";
/// `CODING_RUNNER_IMAGE`: the runner image, `image@sha256:<digest>`. Required.
pub const RUNNER_IMAGE_ENV: &str = "CODING_RUNNER_IMAGE";
/// `CODING_RUNNER_MULTI_SOURCE`: whether the pinned runner image executes a job's `sources` list.
/// Absent or anything but an affirmative value is `false` — a typo refuses the job before a Pod
/// rather than sending a spec the image cannot parse.
pub const MULTI_SOURCE_ENV: &str = "CODING_RUNNER_MULTI_SOURCE";
/// `CODING_RUNNER_PROFILES`: the toolchain profiles the runner image carries, comma-separated.
/// Unset means `rust`, the image's historical content. A job naming a profile that is not listed
/// is refused before a Pod is created, so a deployment that has not been told about a profile
/// fails with a message instead of an `invalid job spec` from an older runner.
pub const PROFILES_ENV: &str = "CODING_RUNNER_PROFILES";
/// `CODING_RUNNER_NEXTEST`: whether the pinned runner image carries `cargo-nextest`, which the
/// Rust `test` plan needs. Off unless set, so a worker rolled ahead of its image refuses the job
/// with a legible message instead of failing it on `cargo-nextest: not found`.
pub const NEXTEST_ENV: &str = "CODING_RUNNER_NEXTEST";
/// `CODING_RUNNER_SCAN`: whether the pinned runner image carries the scan kind's tools
/// (betterleaks, cargo-audit, pip-audit). Off unless set, so a worker rolled ahead of its image
/// refuses the job before a Pod instead of reporting the kind unimplemented from inside it.
pub const SCAN_ENV: &str = "CODING_RUNNER_SCAN";
/// `CODING_RUNNER_ANALYZE`: whether the pinned runner image carries the analyze kind's analyzers
/// (clippy is shared; ruff is baked in for this kind). Off unless set, same refusal as [`SCAN_ENV`].
pub const ANALYZE_ENV: &str = "CODING_RUNNER_ANALYZE";
/// `CODING_RUNNER_CONTRACT`: whether the pinned runner image implements the `contract` kind
/// (pure-Rust evaluator, no extra binaries). Off unless set, so a worker rolled ahead of its
/// image refuses the job before a Pod instead of reporting the kind unimplemented from inside it.
pub const CONTRACT_ENV: &str = "CODING_RUNNER_CONTRACT";
/// `CODING_RUNNER_ANALYZE_OPTIONS`: whether the pinned runner image understands the additive
/// analyze request fields (`input.analyze.scope` and `input.analyze.duplication`). Off unless
/// set, same pre-Pod refusal as [`ANALYZE_ENV`].
pub const ANALYZE_OPTIONS_ENV: &str = "CODING_RUNNER_ANALYZE_OPTIONS";
/// `CODING_RUNNER_ANALYZE_BLOCKS`: whether the pinned runner image understands AST statement-block
/// duplication (`input.analyze.duplication.granularity` and block thresholds). Off unless set,
/// same pre-Pod refusal as [`ANALYZE_OPTIONS_ENV`].
pub const ANALYZE_BLOCKS_ENV: &str = "CODING_RUNNER_ANALYZE_BLOCKS";
/// `CODING_RUNNER_CRATE_MAP`: whether the pinned runner image implements the `crate_map` report
/// (the compiled-in `PyPI`→crate table). Off unless set, so a worker rolled ahead of its image
/// refuses the kind before a Pod instead of reporting it unimplemented from inside one.
pub const CRATE_MAP_ENV: &str = "CODING_RUNNER_CRATE_MAP";
/// `CODING_RUNNER_DEPENDENCY_UPGRADE`: whether the pinned runner image implements the
/// `dependency_upgrade` lookup (`uv tree --outdated`; `cargo metadata` plus the crates.io sparse
/// index). Off unless set, same refusal as [`CRATE_MAP_ENV`].
pub const DEPENDENCY_UPGRADE_ENV: &str = "CODING_RUNNER_DEPENDENCY_UPGRADE";
/// `CODING_RUNNER_SBOM`: whether the pinned runner image carries `syft`, which the `sbom` kind
/// catalogs the tree with. Off unless set, same refusal as [`CRATE_MAP_ENV`].
pub const SBOM_ENV: &str = "CODING_RUNNER_SBOM";
/// `CODING_RUNNER_IMAGE_SCAN`: whether the pinned runner image carries `trivy`, which the
/// `image_scan` kind scans container image references with. Off unless set, same refusal as
/// [`CRATE_MAP_ENV`].
pub const IMAGE_SCAN_ENV: &str = "CODING_RUNNER_IMAGE_SCAN";
/// `CODING_RUNNER_MUTATE`: whether the pinned runner image implements the mutating kinds
/// (`format`, `lock`) and returns changed files in the result. Off unless set, same refusal as
/// [`CRATE_MAP_ENV`]: an older runner would answer the kind `unsupported` from inside the Pod.
pub const MUTATE_ENV: &str = "CODING_RUNNER_MUTATE";
/// `CODING_RUNNER_COMMAND`: whether the pinned runner image implements the bounded `command`
/// kind (fixed argv, no shell, allowlisted toolchains). Off unless set, so a worker rolled ahead
/// of its image refuses the job before a Pod exists.
pub const COMMAND_ENV: &str = "CODING_RUNNER_COMMAND";
/// `CODING_RUNNER_ROOTS`: whether the pinned runner image understands a named source's `root`.
pub const ROOTS_ENV: &str = "CODING_RUNNER_ROOTS";
/// `CODING_RUNNER_TEST_FILTER`: whether the pinned runner image understands
/// `input.options.test_filter`. Off unless set: an older runner denies the unknown field.
pub const TEST_FILTER_ENV: &str = "CODING_RUNNER_TEST_FILTER";
/// `CODING_RUNNER_TEST_RUN_OPTIONS`: whether the pinned runner image understands
/// `input.options.no_fail_fast`, `partition` and `test_threads`. Off unless set, for the same
/// reason as [`TEST_FILTER_ENV`].
pub const TEST_RUN_OPTIONS_ENV: &str = "CODING_RUNNER_TEST_RUN_OPTIONS";
/// `CODING_RUNNER_BUILD_SELECTION`: whether the pinned runner image understands
/// `input.options.packages`, `features` and `test_targets`. Off unless set, for the same reason as
/// [`TEST_FILTER_ENV`].
///
/// The API reads the same name ([`build_selection_enabled`]): set both together.
pub const BUILD_SELECTION_ENV: &str = "CODING_RUNNER_BUILD_SELECTION";
/// `CODING_RUNNER_OPTIONS`: whether the pinned runner image understands `input.options`
/// (the lightweight check). Off unless set: an older runner denies the unknown field, which a
/// hook reads as a request error.
pub const OPTIONS_ENV: &str = "CODING_RUNNER_OPTIONS";
/// `CODING_RUNNER_JS`: whether the pinned runner image carries the JavaScript/TypeScript
/// toolchain (node, npm, pnpm, bun). Off unless set, so a worker rolled ahead of its image
/// refuses a `js` job before a Pod exists.
pub const JS_ENV: &str = "CODING_RUNNER_JS";
/// `CODING_RUNNER_GO`: whether the pinned runner image carries the Go toolchain (go, gofmt).
/// Off unless set, same refusal as [`JS_ENV`].
pub const GO_ENV: &str = "CODING_RUNNER_GO";
/// `CODING_RUNNER_C`: whether the pinned runner image carries the C/C++ toolchain (cmake,
/// ctest, make, clang-format). Off unless set, same refusal as [`JS_ENV`].
pub const C_ENV: &str = "CODING_RUNNER_C";
/// `CODING_RUNNER_JAVA`: whether the pinned runner image carries the Java toolchain (JDK, Maven,
/// Gradle, google-java-format). Off unless set, same refusal as [`JS_ENV`].
pub const JAVA_ENV: &str = "CODING_RUNNER_JAVA";
/// `CODING_RUNNER_CSHARP`: whether the pinned runner image carries the .NET SDK (dotnet)
/// toolchain. Off unless set, same refusal as [`JS_ENV`].
pub const CSHARP_ENV: &str = "CODING_RUNNER_CSHARP";
/// `CODING_KATA_RUNTIME_CLASS`: the `RuntimeClass` that puts the Pod on the kata runtime.
pub const RUNTIME_CLASS_ENV: &str = "CODING_KATA_RUNTIME_CLASS";
/// `CODING_KATA_RUNTIME_CLASS_LARGE`: the `RuntimeClass` used for the heavy
/// tier, whose VMs must boot with more memory than the default profile.
/// Absent falls back to [`RUNTIME_CLASS_ENV`], so a deployment that has not been told about the
/// large profile keeps its previous behaviour instead of naming a class the node does not have.
pub const RUNTIME_CLASS_LARGE_ENV: &str = "CODING_KATA_RUNTIME_CLASS_LARGE";
/// `CODING_RUNS_PULL_SECRET`: the imagePullSecret in the runs namespace. The runner image is
/// private, and a Pod created with the default `ServiceAccount` has no pull credential — without
/// this the run dies in `ImagePullBackOff`. Empty omits the field (public image).
pub const PULL_SECRET_ENV: &str = "CODING_RUNS_PULL_SECRET";
/// The estate's standard pull-secret name, present in every service namespace.
pub const DEFAULT_PULL_SECRET: &str = "registry-pull-secret";
/// `CODING_RUNNER_CARGO_JOBS`: how many cargo compile jobs (`CARGO_BUILD_JOBS`) one job's runner
/// may run at once, 1..=8. Unset leaves the runner's own default (1). The worker forwards it to
/// the Pod as an env var and the runner reads it in `runner::exec::run_child`; raise it only with
/// the compile tier's memory in mind — two rustc jobs share one 10 GiB VM, and `agent-api`
/// codegen alone already peaks at ~6.1 GiB.
pub const CARGO_JOBS_ENV: &str = "CODING_RUNNER_CARGO_JOBS";
/// The compile-job count when `CODING_RUNNER_CARGO_JOBS` is unset (one job at a time).
pub const DEFAULT_CARGO_JOBS: u8 = 1;
/// The largest `CODING_RUNNER_CARGO_JOBS` accepted — the guest reports 8 CPUs whatever the
/// CPU limit, so a larger value only buys more memory pressure.
pub const MAX_CARGO_JOBS: u8 = 8;

/// Parse `CODING_RUNNER_CARGO_JOBS`: an integer in 1..=`MAX_CARGO_JOBS`, else `None`.
#[must_use]
pub fn cargo_jobs_from_env(raw: &str) -> Option<u8> {
    raw.trim()
        .parse::<u8>()
        .ok()
        .filter(|jobs| (1..=MAX_CARGO_JOBS).contains(jobs))
}

/// `CODING_SCCACHE_BUCKET` (optional): the `MinIO` bucket for the compilation cache. Unset or empty
/// disables the cache entirely, and a job then runs exactly as it did before caching existed.
pub const SCCACHE_BUCKET_ENV: &str = "CODING_SCCACHE_BUCKET";
/// `CODING_SCCACHE_ENDPOINT`: the S3 endpoint sccache talks to. **Required whenever the bucket is
/// set** — this is a public repository, so no private infrastructure address is baked in here; the
/// deployment supplies it.
pub const SCCACHE_ENDPOINT_ENV: &str = "CODING_SCCACHE_ENDPOINT";
/// `CODING_SCCACHE_REGION`: `MinIO` ignores a region; the AWS SDK does not accept a request without
/// one.
pub const SCCACHE_REGION_ENV: &str = "CODING_SCCACHE_REGION";
/// `CODING_SCCACHE_USE_SSL`: `true` when the endpoint is https.
pub const SCCACHE_USE_SSL_ENV: &str = "CODING_SCCACHE_USE_SSL";
/// `CODING_SCCACHE_KEY_PREFIX`: the base object prefix. Trusted git builds live under `<base>git/`
/// and everything else under `<base>uploads/` — two caches that never read each other's objects.
/// The CI runners share the same bucket and write at the root
/// (`.github/workflows/rust-library.yml`).
pub const SCCACHE_KEY_PREFIX_ENV: &str = "CODING_SCCACHE_KEY_PREFIX";
/// `CODING_SCCACHE_WRITE_REPOS`: comma-separated repository URLs whose jobs may use the trusted
/// per-repository cache scope. Empty is the safe default: every job uses an isolated uploads
/// prefix.
pub const SCCACHE_WRITE_REPOS_ENV: &str = "CODING_SCCACHE_WRITE_REPOS";
/// `CODING_SCCACHE_DEFAULT_BRANCH`: the protected default branch name for allowlisted
/// repositories. Default `main`; any other ref gets a branch-scoped prefix.
pub const SCCACHE_DEFAULT_BRANCH_ENV: &str = "CODING_SCCACHE_DEFAULT_BRANCH";
/// `CODING_CACHE_PROXY_STS_ENDPOINT`: the storage backend `STS` origin the worker calls to mint
/// per-job session credentials. Required together with the other `STS` variables.
pub const CACHE_PROXY_STS_ENDPOINT_ENV: &str = "CODING_CACHE_PROXY_STS_ENDPOINT";
/// `CODING_CACHE_PROXY_STS_REGION`: the region for the `STS` signing scope; defaults to the cache
/// region.
pub const CACHE_PROXY_STS_REGION_ENV: &str = "CODING_CACHE_PROXY_STS_REGION";
/// `CODING_CACHE_PROXY_STS_ROLE`: the role ARN sent with the `AssumeRole` request.
pub const CACHE_PROXY_STS_ROLE_ENV: &str = "CODING_CACHE_PROXY_STS_ROLE";
/// `CODING_CACHE_PROXY_STS_ACCESS_KEY`: the worker-only parent identity access key (from a
/// Secret reference in the worker deployment; never placed in a job Pod).
pub const CACHE_PROXY_STS_ACCESS_KEY_ENV: &str = "CODING_CACHE_PROXY_STS_ACCESS_KEY";
/// `CODING_CACHE_PROXY_STS_SECRET_KEY`: the worker-only parent identity secret key (from the
/// same worker Secret reference; never placed in a job Pod).
pub const CACHE_PROXY_STS_SECRET_KEY_ENV: &str = "CODING_CACHE_PROXY_STS_SECRET_KEY";
/// `CODING_CACHE_PROXY_MAX_OBJECT_BYTES`: the proxy's maximum buffered/forwarded object size.
pub const CACHE_PROXY_MAX_OBJECT_BYTES_ENV: &str = "CODING_CACHE_PROXY_MAX_OBJECT_BYTES";

/// `MinIO` ignores the region, but the S3 client requires a syntactically valid one.
pub const DEFAULT_SCCACHE_REGION: &str = "us-east-1";
pub const DEFAULT_SCCACHE_KEY_PREFIX: &str = "coding/";
pub const DEFAULT_SCCACHE_DEFAULT_BRANCH: &str = "main";
/// How long the worker waits for the storage `STS` request to connect and answer.
const STS_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const STS_TIMEOUT: Duration = Duration::from_secs(5);
pub const CACHE_PROXY_SIDECAR_NAME: &str = "cache-proxy";
pub const RUNNER_CONTAINER_NAME: &str = "runner";
pub const BUILDER_CONTAINER_NAME: &str = "builder";
pub const CACHE_PROXY_CPU_REQUEST: &str = "10m";
pub const CACHE_PROXY_MEMORY_REQUEST: &str = "32Mi";
pub const CACHE_PROXY_CPU_LIMIT: &str = "100m";
pub const CACHE_PROXY_MEMORY_LIMIT: &str = "64Mi";
pub const CACHE_PROXY_TMP_VOLUME: &str = "cache-proxy-tmp";
pub const CACHE_PROXY_TMP_SIZE_LIMIT: &str = "256Mi";
pub const CACHE_PROXY_WRAPPER: &str =
    "while :; do /usr/local/bin/coding-cache-proxy >/dev/null 2>&1; sleep 1; done";
/// `SANDBOX_API_URL`: overrides the in-cluster API address (tests use a local stub).
pub const API_URL_ENV: &str = "SANDBOX_API_URL";
/// `SANDBOX_TOKEN`: overrides the mounted service-account token.
pub const TOKEN_ENV: &str = "SANDBOX_TOKEN";
/// `SANDBOX_CA_PATH`: overrides the mounted cluster CA.
pub const CA_PATH_ENV: &str = "SANDBOX_CA_PATH";

/// The default `RuntimeClass` that selects the kata runtime on the runner node.
pub const DEFAULT_RUNTIME_CLASS: &str = "coding-kata";
/// Unix seconds when the Pod was created: the clock for the fallback age policy.
pub const CREATED_AT_ANNOTATION: &str = "coding.io/created-at";
/// When the reaper may delete this Pod. Minted from the job's own deadline in
/// [`Sandbox::pod_manifest`]: a job's Pod lives as long as the job, never a fixed 15 minutes.
pub const REAP_AT_ANNOTATION: &str = "coding.io/reap-at";
/// Image-pull and final-log slack added to a job's deadline before the reaper may delete it.
pub const REAP_SLACK_SECONDS: u64 = 300;
/// Fingerprint of the Pod's job kind and normalized job spec. An existing Pod of a job is adopted
/// only when this equals what the worker would stamp now, or when the Pod predates the annotation.
pub const SPEC_FINGERPRINT_ANNOTATION: &str = "coding.io/spec-fingerprint";
/// The image the Pod was created with. Kept apart from [`SPEC_FINGERPRINT_ANNOTATION`], so a
/// rollout of the runner image can be told from a changed spec.
pub const IMAGE_ANNOTATION: &str = "coding.io/runner-image";

/// What to do with the Pod that already holds a job's deterministic name.
///
/// A started Pod is doing the job, so a worker rollout must not restart it: it is adopted unless
/// its spec really differs. A Pod that has not started has done nothing yet, so it is adopted only
/// when it is exactly the Pod this worker would create.
enum Reattach {
    Adopt(Adopted),
    Terminating,
    Gone,
    Replace(Replaced),
}

/// How an adopted Pod relates to the Pod this worker would create.
enum Adopted {
    /// The same spec and the same image.
    Same,
    /// A started Pod from a worker that did not stamp fingerprints yet. The job row it was built
    /// from is immutable, so only the spec's shape can differ.
    Unstamped,
    /// A started Pod with the same spec on another runner image.
    OtherImage { found: Option<String> },
}

/// Why an existing Pod is deleted and created again.
enum Replaced {
    /// Its spec differs from what this worker would send.
    OtherSpec { found: String },
    /// It has not started, and its fingerprint or image is not the current one.
    NotStarted,
}

/// Normalize a job spec for fingerprinting: strip fields that every attempt of the same job
/// legitimately re-mints (tokens, upload ids/URLs, retry counter, cache offer, archive digest) so
/// an adopted Pod is refused only for a real spec or image change.
fn normalized_spec_for_fingerprint(value: &Value) -> Value {
    match value {
        Value::Object(object) => {
            let mut normalized = serde_json::Map::new();
            let is_upload_source = object.get("kind").and_then(Value::as_str) == Some("upload");
            for (key, item) in object {
                if matches!(key.as_str(), "token" | "attempt" | "dependency_cache") {
                    continue;
                }
                if is_upload_source && matches!(key.as_str(), "id" | "url" | "sha256") {
                    continue;
                }
                normalized.insert(key.clone(), normalized_spec_for_fingerprint(item));
            }
            Value::Object(normalized)
        }
        Value::Array(items) => {
            Value::Array(items.iter().map(normalized_spec_for_fingerprint).collect())
        }
        other => other.clone(),
    }
}

/// Stable fingerprint of a Pod's job kind and normalized job spec. A Pod that carries a different
/// value is never adopted. The image is not part of it: see [`IMAGE_ANNOTATION`]. Not a security
/// boundary — only a deterministic mismatch check.
#[must_use]
pub fn spec_fingerprint(kind: JobKind, spec_json: &Value) -> String {
    let normalized = normalized_spec_for_fingerprint(spec_json);
    let text = serde_json::to_string(&normalized).unwrap_or_default();
    let mut bytes = Vec::with_capacity(text.len() + 24);
    bytes.extend_from_slice(kind.as_str().as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(text.as_bytes());
    format!("{:016x}", fnv1a(&bytes))
}
/// The in-cluster service-account directory.
pub const SERVICE_ACCOUNT_DIR: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
/// The runner spec is passed as an env var; Kubernetes' object cap makes a bigger request
/// unworkable, so it is refused before create.
pub const MAX_SPEC_BYTES: usize = 64 * 1024;
/// The hard cap on a log read. A larger log is truncated with a marker.
pub const LOG_BYTE_CAP: usize = 256 * 1024;
/// Prepended to a log read that hit its byte cap (the kept tail follows the marker).
pub const LOG_TRUNCATION_MARKER: &str = "\n...[log truncated at the byte cap]\n";
/// Whether a log read came back cut at its byte cap: the marker is prepended to the kept tail.
#[must_use]
pub fn log_was_truncated(log: &str) -> bool {
    log.starts_with(LOG_TRUNCATION_MARKER)
}
/// The scratch `emptyDir` cap. A read-only root filesystem needs somewhere writable.
/// 8 GiB, not 1 GiB: a cargo target dir does not fit in 1 GiB.
pub const SCRATCH_SIZE_LIMIT: &str = "8Gi";
/// The non-root uid/gid every runner process runs as.
pub const RUN_AS_ID: u64 = 65532;
/// The per-request HTTP timeout.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

const STATE_SUCCEEDED: &str = "Succeeded";
const STATE_FAILED: &str = "Failed";
const STATE_RUNNING: &str = "Running";

/// Why a sandbox call did not succeed.
#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    /// A required environment variable is unset.
    #[error("{0} is not set")]
    Missing(&'static str),
    /// A defined value cannot be used.
    #[error("{name} is invalid: {reason}")]
    Invalid { name: &'static str, reason: String },
    /// The service-account credential or CA could not be read.
    #[error("sandbox credential: {0}")]
    Credential(String),
    /// The API request did not reach the server.
    #[error("kubernetes API: {0}")]
    Transport(String),
    /// The API answered a non-success status.
    #[error("kubernetes API returned {status}: {body}")]
    Api { status: u16, body: String },
    /// The named Pod does not exist.
    #[error("pod {0:?} does not exist")]
    NotFound(String),
    /// The manifest is unusable (bad name, unreadable spec).
    #[error("manifest: {0}")]
    Manifest(String),
    /// The job spec is over the env-size cap.
    #[error("job spec is {size} bytes, over the {MAX_SPEC_BYTES}-byte cap")]
    SpecTooLarge { size: usize },
    /// An existing Pod with the deterministic name belongs to another job.
    #[error("pod {name:?} carries coding.io/job={found:?}, not {expected:?}")]
    ForeignPod {
        name: String,
        expected: String,
        found: Option<String>,
    },
    /// The create response named a Pod other than the one we asked for.
    #[error("API returned pod {returned:?} for job {expected:?}")]
    ForeignPodName { expected: String, returned: String },
    /// The job asks for a profile this worker's runner image was not configured to execute.
    #[error(
        "profile {requested:?} is not enabled on this worker (CODING_RUNNER_PROFILES={enabled:?})"
    )]
    ProfileNotEnabled { requested: String, enabled: String },
    /// The job carries a `sources` list and the pinned runner image predates support for it.
    #[error(
        "this worker's runner image does not execute multi-source jobs (set {MULTI_SOURCE_ENV}=1 \
         when the image does)"
    )]
    SourcesNotEnabled,
    /// The job asks for a Rust test run and the pinned runner image has no `cargo-nextest`.
    #[error(
        "this worker's runner image does not carry cargo-nextest (set {NEXTEST_ENV}=1 when it \
         does); the Rust test plan runs test binaries in parallel, as CI does"
    )]
    TestRunnerNotEnabled,
    /// The job asks for `scan` and the pinned runner image has no scanner binaries.
    #[error(
        "this worker's runner image does not carry the scan tools (set {SCAN_ENV}=1 when it does)"
    )]
    ScanNotEnabled,
    /// The job asks for `analyze` and the pinned runner image has no analyzers.
    #[error(
        "this worker's runner image does not carry the analyzers (set {ANALYZE_ENV}=1 when it does)"
    )]
    AnalyzeNotEnabled,
    /// The job asks for `contract` and the pinned runner image does not implement it.
    #[error(
        "this worker's runner image does not implement contract jobs (set {CONTRACT_ENV}=1 when \
         it does)"
    )]
    ContractNotEnabled,
    /// The job carries analyze scope or duplication options and the pinned runner image predates
    /// the additive analyze request fields.
    #[error(
        "this worker's runner image does not understand analyze scope/duplication options (set \
         {ANALYZE_OPTIONS_ENV}=1 when it does)"
    )]
    AnalyzeOptionsNotEnabled,
    /// The job asks for AST statement-block duplication and the pinned runner image predates it.
    #[error(
        "this worker's runner image does not understand analyze block duplication (set \
         {ANALYZE_BLOCKS_ENV}=1 when it does)"
    )]
    AnalyzeBlocksNotEnabled,
    /// The job asks for `crate_map` and the pinned runner image does not implement it.
    #[error(
        "this worker's runner image does not implement crate_map (set {CRATE_MAP_ENV}=1 when it \
         does)"
    )]
    CrateMapNotEnabled,
    /// The job asks for `dependency_upgrade` and the pinned runner image does not implement it.
    #[error(
        "this worker's runner image does not implement dependency_upgrade (set \
         {DEPENDENCY_UPGRADE_ENV}=1 when it does)"
    )]
    DependencyUpgradeNotEnabled,
    /// The job asks for `sbom` and the pinned runner image has no SBOM cataloguer.
    #[error(
        "this worker's runner image does not carry the sbom scanner (set {SBOM_ENV}=1 when it \
         does)"
    )]
    SbomNotEnabled,
    /// The job asks for `image_scan` and the pinned runner image has no image scanner.
    #[error(
        "this worker's runner image does not carry the image scanner (set {IMAGE_SCAN_ENV}=1 \
         when it does)"
    )]
    ImageScanNotEnabled,
    /// The job asks for `format` or `lock` and the pinned runner image does not implement them.
    #[error(
        "this worker's runner image does not implement the mutating kinds (set {MUTATE_ENV}=1 \
         when it does)"
    )]
    MutateNotEnabled,
    /// The job asks for `command` and the pinned runner image predates the bounded kind.
    #[error(
        "this worker's runner image does not execute bounded command jobs (set {COMMAND_ENV}=1 \
         when it does)"
    )]
    CommandNotEnabled,
    /// The job carries `input.options.test_filter` and the pinned runner image predates it.
    #[error(
        "this worker's runner image does not understand test_filter (set {TEST_FILTER_ENV}=1 \
         when it does)"
    )]
    TestFilterNotEnabled,
    /// The job carries `no_fail_fast`, `partition` or `test_threads` and the pinned runner image
    /// predates them.
    #[error(
        "this worker's runner image does not understand no_fail_fast, partition or test_threads \
         (set {TEST_RUN_OPTIONS_ENV}=1 when it does)"
    )]
    TestRunOptionsNotEnabled,
    /// The job names packages, features or test targets and the pinned runner image predates them.
    #[error(
        "this worker's runner image does not understand packages, features or test_targets (set \
         {BUILD_SELECTION_ENV}=1 when it does)"
    )]
    BuildSelectionNotEnabled,
    /// The job carries `input.options` and the pinned runner image predates the field.
    #[error(
        "this worker's runner image does not understand input.options (set {OPTIONS_ENV}=1 when \
         it does)"
    )]
    OptionsNotEnabled,
    /// A named source carries `root` and the pinned runner image predates it.
    #[error(
        "this worker's runner image does not understand a named source's root (set \
         {ROOTS_ENV}=1 when it does)"
    )]
    RootsNotEnabled,
    /// The job asks for the `js` profile and the pinned runner image has no JS toolchain.
    #[error(
        "this worker's runner image does not carry the JavaScript toolchain (set {JS_ENV}=1 \
         when it does)"
    )]
    JsNotEnabled,
    /// The job asks for the `go` profile and the pinned runner image has no Go toolchain.
    #[error(
        "this worker's runner image does not carry the Go toolchain (set {GO_ENV}=1 when it does)"
    )]
    GoNotEnabled,
    /// The job asks for the `c` profile and the pinned runner image has no C/C++ toolchain.
    #[error(
        "this worker's runner image does not carry the C/C++ toolchain (set {C_ENV}=1 when it \
         does)"
    )]
    CNotEnabled,
    /// The job asks for the `java` profile and the pinned runner image has no Java toolchain.
    #[error(
        "this worker's runner image does not carry the Java toolchain (set {JAVA_ENV}=1 when it \
         does)"
    )]
    JavaNotEnabled,
    /// The job asks for the `csharp` profile and the pinned runner image has no .NET SDK.
    #[error(
        "this worker's runner image does not carry the .NET SDK (set {CSHARP_ENV}=1 when it does)"
    )]
    CSharpNotEnabled,
    /// The job asks for `dev_env_build` and no digest-pinned builder image is configured.
    #[error(
        "no dev-env builder image is configured (set {BUILDER_IMAGE_ENV}=image@sha256:<digest>)"
    )]
    BuilderNotEnabled,
}

/// The compilation-cache settings carried into every runner Pod.
///
/// The runner container gets only non-secret anonymous S3 client settings pointing at the
/// loopback cache proxy. The proxy native sidecar receives the job's short-lived session
/// credential minted by the worker, the backend endpoint/bucket/region and the worker-fixed
/// read/write prefixes for this job. Without a configured `STS` parent identity (or when minting
/// fails) the worker creates the Pod without any cache access and the runner runs uncached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheConfig {
    pub bucket: String,
    /// Backend S3-compatible endpoint the proxy signs requests for.
    pub endpoint: String,
    pub region: String,
    pub use_ssl: bool,
    /// Base prefix, always ending in `/`.
    pub key_prefix: String,
    /// The worker-only parent identity used to mint one short-lived session per job Pod.
    pub sts: Option<StsConfig>,
    /// Normalised repository URLs whose protected default branch may read/write its main scope.
    pub write_repos: Vec<String>,
    /// Protected default branch name (normalised without `refs/heads/`).
    pub default_branch: String,
    /// Maximum object size the proxy buffers/forwards.
    pub max_object_bytes: u64,
}

/// The worker-fixed cache prefixes one job Pod uses. `read_prefixes` is ordered: the job's own
/// write prefix first, then any read fallback (a branch reads its own prefix then the repository
/// main prefix). `write_prefix` is the only prefix PUT may target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheScope {
    pub read_prefixes: Vec<String>,
    pub write_prefix: String,
}

impl CacheConfig {
    /// Derive the worker-fixed cache scope for one job at Pod creation. Nothing comes from a
    /// caller-supplied cache field; the job's sources and ref are validated against the worker's
    /// allowlist and protected default branch.
    #[must_use]
    pub fn scope_for(&self, tenant: &str, job_id: &str, spec_json: &Value) -> CacheScope {
        let base = if self.key_prefix.ends_with('/') {
            self.key_prefix.clone()
        } else {
            format!("{}/", self.key_prefix)
        };
        let tenant_segment = safe_segment(tenant);
        let input = &spec_json["input"];
        let named_count = input
            .get("sources")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let sources = source_objects(spec_json);
        if named_count > 0 && sources.len() != named_count {
            return Self::upload_scope(&base, &tenant_segment, job_id);
        }
        if sources.is_empty() || self.write_repos.is_empty() {
            return Self::upload_scope(&base, &tenant_segment, job_id);
        }
        let mut repository: Option<String> = None;
        let mut refs: Vec<String> = Vec::new();
        for source in &sources {
            let Some((url, raw_ref)) = cache_git_origin(source) else {
                return Self::upload_scope(&base, &tenant_segment, job_id);
            };
            let normalised = normalise_repo(&url);
            if !self.write_repos.contains(&normalised) {
                return Self::upload_scope(&base, &tenant_segment, job_id);
            }
            match &repository {
                None => repository = Some(normalised),
                Some(first) if first == &normalised => {}
                Some(_) => return Self::upload_scope(&base, &tenant_segment, job_id),
            }
            refs.push(normalise_ref(&raw_ref));
        }
        let Some(repository) = repository else {
            return Self::upload_scope(&base, &tenant_segment, job_id);
        };
        let Some(ref_name) = refs.first().map(String::as_str) else {
            return Self::upload_scope(&base, &tenant_segment, job_id);
        };
        if refs.iter().any(|other| other != ref_name) {
            return Self::upload_scope(&base, &tenant_segment, job_id);
        }
        let repo_segment = repo_segment(&repository);
        let main_prefix = format!("{base}{tenant_segment}/{repo_segment}/main/");
        if normalise_ref(ref_name) == self.default_branch {
            CacheScope {
                read_prefixes: vec![main_prefix.clone()],
                write_prefix: main_prefix,
            }
        } else {
            let branch_prefix = format!(
                "{base}{tenant_segment}/{repo_segment}/branches/{}/",
                short_hash(ref_name.as_bytes(), 16)
            );
            CacheScope {
                read_prefixes: vec![branch_prefix.clone(), main_prefix],
                write_prefix: branch_prefix,
            }
        }
    }

    fn upload_scope(base: &str, tenant_segment: &str, job_id: &str) -> CacheScope {
        let job_segment = safe_segment(job_id);
        let prefix = format!("{base}{tenant_segment}/uploads/{job_segment}/");
        CacheScope {
            read_prefixes: vec![prefix.clone()],
            write_prefix: prefix,
        }
    }
}

/// A path segment from a tenant or job id: safe unreserved characters only, with a hash fallback
/// when the input could be ambiguous or is outside the safe set.
fn safe_segment(raw: &str) -> String {
    let valid = !raw.is_empty()
        && raw.len() <= 64
        && raw != "."
        && raw != ".."
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    if valid {
        raw.to_owned()
    } else {
        format!("seg-{}", short_hash(raw.as_bytes(), 16))
    }
}

/// Repository identity segment: a readable slug plus a short hash of the canonical URL so two
/// allowlisted repositories can never collide on the same prefix.
fn repo_segment(normalised_url: &str) -> String {
    let mut slug = String::with_capacity(normalised_url.len());
    for character in normalised_url.chars() {
        if character.is_ascii_alphanumeric() {
            slug.push(character.to_ascii_lowercase());
        } else if matches!(character, '.' | '_') {
            slug.push(character);
        } else {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches('-');
    let slug = if slug.is_empty() { "repo" } else { slug };
    format!("{slug}-{}", short_hash(normalised_url.as_bytes(), 8))
}

/// A git ref normalised for protected-branch comparison and prefix hashing.
fn normalise_ref(raw: &str) -> String {
    let trimmed = raw.trim();
    let trimmed = trimmed.strip_prefix("refs/heads/").unwrap_or(trimmed);
    trimmed.trim_start_matches('/').to_owned()
}

/// The first `characters` lower-case hex characters of SHA-256 of `bytes`.
fn short_hash(bytes: &[u8], characters: usize) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(characters);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
        if out.len() >= characters {
            break;
        }
    }
    out.truncate(characters);
    out
}

/// The sandbox client's configuration. Built from env in a pod, from a lookup in tests.
///
/// The booleans are independent image capabilities, not a state machine: each gates one job
/// shape before a Pod is created, so they are deliberately not packed into an enum.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxConfig {
    /// The namespace runner Pods are created in.
    pub namespace: String,
    /// The namespace dev-container Pods and `dev_env_build` builder Pods are created in
    /// (`CODING_DEV_NAMESPACE`, falling back to `namespace`).
    pub dev_namespace: String,
    /// The digest-pinned runner image. One image for every kind at M1; per-kind overrides can
    /// be added without changing the wire contract because a payload can never name an image.
    pub runner_image: String,
    /// The digest-pinned builder image (`CODING_BUILDER_IMAGE`) used only for `dev_env_build`:
    /// rootless `BuildKit` plus the `coding-builder` entrypoint. `None` refuses that kind before a
    /// Pod exists.
    pub builder_image: Option<String>,
    /// The toolchain profiles that image can execute. `rust` unless `CODING_RUNNER_PROFILES`
    /// says otherwise; a job asking for anything else is refused before a Pod exists.
    pub profiles: Vec<Profile>,
    /// Whether that image executes a job's `sources` list. `false` unless
    /// `CODING_RUNNER_MULTI_SOURCE` says otherwise, so a job created before the image was
    /// rolled is refused with a legible message instead of `invalid job spec` from the Pod.
    pub multi_source: bool,
    /// Whether that image carries `cargo-nextest`. `false` unless `CODING_RUNNER_NEXTEST` says
    /// otherwise; a Rust `test` job is then refused before a Pod exists.
    pub nextest: bool,
    /// Whether that image carries the scan tools. `false` unless `CODING_RUNNER_SCAN` says so.
    pub scan: bool,
    /// Whether that image carries the static analyzers. `false` unless `CODING_RUNNER_ANALYZE`
    /// says so.
    pub analyze: bool,
    /// Whether that image implements the pure-Rust `contract` kind. `false` unless
    /// `CODING_RUNNER_CONTRACT` says so.
    pub contract: bool,
    /// Whether that image understands the additive analyze scope/duplication request fields.
    /// `false` unless `CODING_RUNNER_ANALYZE_OPTIONS` says so.
    pub analyze_options: bool,
    /// Whether that image understands AST statement-block duplication
    /// (`input.analyze.duplication.granularity`). `false` unless `CODING_RUNNER_ANALYZE_BLOCKS`
    /// says so.
    pub analyze_blocks: bool,
    /// Whether that image implements the `crate_map` report. `false` unless
    /// `CODING_RUNNER_CRATE_MAP` says so.
    pub crate_map: bool,
    /// Whether that image implements the `dependency_upgrade` lookup. `false` unless
    /// `CODING_RUNNER_DEPENDENCY_UPGRADE` says so.
    pub dependency_upgrade: bool,
    /// Whether that image carries `syft`. `false` unless `CODING_RUNNER_SBOM` says so.
    pub sbom: bool,
    /// Whether that image carries `trivy`. `false` unless `CODING_RUNNER_IMAGE_SCAN` says so.
    pub image_scan: bool,
    /// Whether that image implements the mutating `format`/`lock` kinds. `false` unless
    /// `CODING_RUNNER_MUTATE` says so.
    pub mutate: bool,
    /// Whether that image implements the bounded `command` kind. `false` unless
    /// `CODING_RUNNER_COMMAND` says so.
    pub command: bool,
    /// Whether that image understands `input.options.test_filter`. `false` unless
    /// `CODING_RUNNER_TEST_FILTER` says so.
    pub test_filter: bool,
    /// Whether that image understands `no_fail_fast`, `partition` and `test_threads`. `false`
    /// unless `CODING_RUNNER_TEST_RUN_OPTIONS` says so.
    pub test_run_options: bool,
    /// Whether that image understands `packages`, `features` and `test_targets`. `false` unless
    /// `CODING_RUNNER_BUILD_SELECTION` says so.
    pub build_selection: bool,
    /// Whether that image understands `input.options`. `false` unless `CODING_RUNNER_OPTIONS`
    /// says so.
    pub options: bool,
    /// Whether that image understands a named source's `root`. `false` unless
    /// `CODING_RUNNER_ROOTS` says so.
    pub roots: bool,
    /// Whether that image carries the JavaScript/TypeScript toolchain. `false` unless
    /// `CODING_RUNNER_JS` says so.
    pub js: bool,
    /// Whether that image carries the Go toolchain. `false` unless `CODING_RUNNER_GO` says so.
    pub go: bool,
    /// Whether that image carries the C/C++ toolchain. `false` unless `CODING_RUNNER_C` says so.
    pub c: bool,
    /// Whether that image carries the Java toolchain. `false` unless `CODING_RUNNER_JAVA` says so.
    pub java: bool,
    /// Whether that image carries the .NET SDK. `false` unless `CODING_RUNNER_CSHARP` says so.
    pub csharp: bool,
    /// The `RuntimeClass` that selects the kata runtime.
    pub runtime_class: String,
    /// The `RuntimeClass` for the heavy tier, whose VMs must boot with that tier's
    /// memory. `None` means "use [`Self::runtime_class`]" — see [`RUNTIME_CLASS_LARGE_ENV`].
    pub runtime_class_large: Option<String>,
    /// The API server base URL, e.g. `https://10.43.0.1:443`.
    pub api_url: String,
    /// The service-account bearer token.
    pub token: String,
    /// The cluster CA in PEM. Required for `https://`; absent only for a plaintext test stub.
    pub ca_pem: Option<Vec<u8>>,
    /// The imagePullSecret placed on every runner Pod (`None` only for a public image).
    pub pull_secret: Option<String>,
    /// The compilation cache, when `CODING_SCCACHE_BUCKET` names one.
    pub cache: Option<CacheConfig>,
    /// Tenants whose job Pods get no cache environment, cache Secret reference or dependency
    /// cache offer (`CODING_SCCACHE_DISABLED_TENANTS`). [`SccacheDisabledTenants::Unset`] keeps
    /// the cache on for every tenant; a present but unusable value disables it for every tenant.
    pub sccache_disabled_tenants: SccacheDisabledTenants,
    /// Cargo compile jobs per job (`CODING_RUNNER_CARGO_JOBS`, 1..=8); `None` leaves the
    /// runner's default of one.
    pub cargo_jobs: Option<u8>,
}

impl SandboxConfig {
    /// Read the sandbox configuration from the process environment.
    ///
    /// # Errors
    ///
    /// `SandboxError::Missing` for an unset required variable, `SandboxError::Invalid` for a
    /// value that cannot be used, and `SandboxError::Credential` when the service-account token
    /// or CA PEM cannot be read.
    pub fn from_env() -> Result<Self, SandboxError> {
        Self::from_lookup(
            |key| match std::env::var(key) {
                Ok(value) => Some(value),
                Err(std::env::VarError::NotPresent) => None,
                // A present but non-UTF-8 value must not look absent: the NUL sentinel is an
                // invalid token, so the cache-disabled parser disables the cache for every
                // tenant (fail-safe) instead of falling back to cache-on.
                Err(std::env::VarError::NotUnicode(_)) => Some("\u{0}".to_owned()),
            },
            |path| std::fs::read(path).ok(),
        )
    }

    /// Build from a lookup pair (env, file read) so every fail-closed path is testable.
    ///
    /// `CODING_RUNS_NAMESPACE` and `CODING_RUNNER_IMAGE` are required; the image must be
    /// digest-pinned. The API address, token and CA default to the mounted service account and
    /// are overridable for tests. A CA that cannot be read fails **closed** for an `https://`
    /// endpoint: the client is never allowed to fall back to public roots.
    ///
    /// # Errors
    ///
    /// `SandboxError::Missing` for an unset required variable, `SandboxError::Invalid` for a
    /// value that cannot be used, and `SandboxError::Credential` when the service-account token
    /// or CA PEM cannot be read.
    // reason: one linear list of fail-closed checks; splitting it would hide a required env.
    #[allow(clippy::too_many_lines)]
    pub fn from_lookup(
        get: impl Fn(&str) -> Option<String>,
        read_file: impl Fn(&str) -> Option<Vec<u8>>,
    ) -> Result<Self, SandboxError> {
        // Presence is significant for this one variable: empty or blank (present) must disable
        // the cache for everybody, while absent leaves it on. Read it before trimming/filtering.
        let raw_sccache_disabled_tenants = get(SCCACHE_DISABLED_TENANTS_ENV);
        let get = |key: &str| {
            get(key)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let sccache_disabled_tenants =
            parse_sccache_disabled_tenants(raw_sccache_disabled_tenants.as_deref());

        let namespace = get(NAMESPACE_ENV).ok_or(SandboxError::Missing(NAMESPACE_ENV))?;
        let dev_namespace = get(DEV_NAMESPACE_ENV).unwrap_or_else(|| namespace.clone());
        let runner_image = get(RUNNER_IMAGE_ENV).ok_or(SandboxError::Missing(RUNNER_IMAGE_ENV))?;
        if !runner_image.contains("@sha256:") {
            return Err(SandboxError::Invalid {
                name: RUNNER_IMAGE_ENV,
                reason: "must be digest-pinned as image@sha256:<digest>".to_owned(),
            });
        }

        let builder_image = match get(BUILDER_IMAGE_ENV) {
            Some(image) => {
                if !image.contains("@sha256:") {
                    return Err(SandboxError::Invalid {
                        name: BUILDER_IMAGE_ENV,
                        reason: "must be digest-pinned as image@sha256:<digest>".to_owned(),
                    });
                }
                Some(image)
            }
            None => None,
        };
        let runtime_class =
            get(RUNTIME_CLASS_ENV).unwrap_or_else(|| DEFAULT_RUNTIME_CLASS.to_owned());
        let runtime_class_large = get(RUNTIME_CLASS_LARGE_ENV);
        let profiles = profiles_from(get(PROFILES_ENV).as_deref())?;
        let multi_source = flag_from(get(MULTI_SOURCE_ENV).as_deref());
        let nextest = flag_from(get(NEXTEST_ENV).as_deref());
        let scan = flag_from(get(SCAN_ENV).as_deref());
        let analyze = flag_from(get(ANALYZE_ENV).as_deref());
        let contract = flag_from(get(CONTRACT_ENV).as_deref());
        let analyze_options = flag_from(get(ANALYZE_OPTIONS_ENV).as_deref());
        let analyze_blocks = flag_from(get(ANALYZE_BLOCKS_ENV).as_deref());
        let crate_map = flag_from(get(CRATE_MAP_ENV).as_deref());
        let dependency_upgrade = flag_from(get(DEPENDENCY_UPGRADE_ENV).as_deref());
        let sbom = flag_from(get(SBOM_ENV).as_deref());
        let image_scan = flag_from(get(IMAGE_SCAN_ENV).as_deref());
        let mutate = flag_from(get(MUTATE_ENV).as_deref());
        let command = flag_from(get(COMMAND_ENV).as_deref());
        let test_filter = flag_from(get(TEST_FILTER_ENV).as_deref());
        let test_run_options = flag_from(get(TEST_RUN_OPTIONS_ENV).as_deref());
        let build_selection = flag_from(get(BUILD_SELECTION_ENV).as_deref());
        let options = flag_from(get(OPTIONS_ENV).as_deref());
        let roots = flag_from(get(ROOTS_ENV).as_deref());
        let js = flag_from(get(JS_ENV).as_deref());
        let go = flag_from(get(GO_ENV).as_deref());
        let c = flag_from(get(C_ENV).as_deref());
        let java = flag_from(get(JAVA_ENV).as_deref());
        let csharp = flag_from(get(CSHARP_ENV).as_deref());

        let api_url = if let Some(url) = get(API_URL_ENV) {
            url
        } else {
            let host = get("KUBERNETES_SERVICE_HOST").ok_or(SandboxError::Missing(
                "KUBERNETES_SERVICE_HOST (or SANDBOX_API_URL)",
            ))?;
            let port = get("KUBERNETES_SERVICE_PORT").unwrap_or_else(|| "443".to_owned());
            format!("https://{host}:{port}")
        };
        if !(api_url.starts_with("https://") || api_url.starts_with("http://")) {
            return Err(SandboxError::Invalid {
                name: API_URL_ENV,
                reason: format!("{api_url:?} is not an http(s) URL"),
            });
        }

        let token = match get(TOKEN_ENV) {
            Some(token) => token,
            None => read_file(&format!("{SERVICE_ACCOUNT_DIR}/token"))
                .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_owned())
                .filter(|token| !token.is_empty())
                .ok_or_else(|| {
                    SandboxError::Credential(format!(
                        "{SERVICE_ACCOUNT_DIR}/token is missing or empty"
                    ))
                })?,
        };

        let ca_pem = match get(CA_PATH_ENV) {
            Some(path) => {
                let pem = read_file(&path)
                    .filter(|bytes| !bytes.is_empty())
                    .ok_or_else(|| {
                        SandboxError::Credential(format!("{path} is missing or empty"))
                    })?;
                Some(pem)
            }
            None => match read_file(&format!("{SERVICE_ACCOUNT_DIR}/ca.crt")) {
                Some(pem) if !pem.is_empty() => Some(pem),
                _ if api_url.starts_with("https://") => {
                    return Err(SandboxError::Credential(format!(
                        "{SERVICE_ACCOUNT_DIR}/ca.crt is missing or empty; refusing to fall \
                         back to public roots"
                    )));
                }
                // A plaintext endpoint has no TLS trust to configure.
                _ => None,
            },
        };

        // An explicit empty value disables the field (public image); unset keeps the estate
        // default, because a Pod with no pull credential can never start the private runner.
        let pull_secret = match get(PULL_SECRET_ENV) {
            Some(value) if value == "none" => None,
            Some(value) => Some(value),
            None => Some(DEFAULT_PULL_SECRET.to_owned()),
        };

        // An unset bucket is the off switch: the Pod then carries no cache environment at all.
        // With a bucket set, the endpoint is REQUIRED — this repository is public, so it must not
        // carry a private address as a default, and a missing endpoint is a deploy-time error
        // (CrashLoop), never a Pod that silently cannot reach its cache.
        let cache = match get(SCCACHE_BUCKET_ENV) {
            Some(bucket) => {
                let endpoint =
                    get(SCCACHE_ENDPOINT_ENV).ok_or(SandboxError::Missing(SCCACHE_ENDPOINT_ENV))?;
                if !(endpoint.starts_with("https://") || endpoint.starts_with("http://")) {
                    return Err(SandboxError::Invalid {
                        name: SCCACHE_ENDPOINT_ENV,
                        reason: format!("{endpoint:?} is not an http(s) URL"),
                    });
                }
                let use_ssl = match get(SCCACHE_USE_SSL_ENV).as_deref() {
                    None => endpoint.starts_with("https://"),
                    Some("true" | "1" | "yes") => true,
                    Some("false" | "0" | "no") => false,
                    Some(other) => {
                        return Err(SandboxError::Invalid {
                            name: SCCACHE_USE_SSL_ENV,
                            reason: format!("{other:?} is not a boolean"),
                        });
                    }
                };
                let prefix = get(SCCACHE_KEY_PREFIX_ENV)
                    .unwrap_or_else(|| DEFAULT_SCCACHE_KEY_PREFIX.to_owned());
                let prefix = if prefix.ends_with('/') {
                    prefix
                } else {
                    format!("{prefix}/")
                };
                let default_branch = get(SCCACHE_DEFAULT_BRANCH_ENV)
                    .unwrap_or_else(|| DEFAULT_SCCACHE_DEFAULT_BRANCH.to_owned());
                let default_branch = normalise_ref(&default_branch);
                if default_branch.is_empty()
                    || default_branch.len() > 255
                    || default_branch
                        .bytes()
                        .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
                {
                    return Err(SandboxError::Invalid {
                        name: SCCACHE_DEFAULT_BRANCH_ENV,
                        reason: "must be a non-empty branch name".to_owned(),
                    });
                }
                let region =
                    get(SCCACHE_REGION_ENV).unwrap_or_else(|| DEFAULT_SCCACHE_REGION.to_owned());
                let sts_requested = [
                    CACHE_PROXY_STS_ENDPOINT_ENV,
                    CACHE_PROXY_STS_REGION_ENV,
                    CACHE_PROXY_STS_ROLE_ENV,
                    CACHE_PROXY_STS_ACCESS_KEY_ENV,
                    CACHE_PROXY_STS_SECRET_KEY_ENV,
                ]
                .iter()
                .any(|name| get(name).is_some());
                let sts = if sts_requested {
                    let sts_endpoint = get(CACHE_PROXY_STS_ENDPOINT_ENV)
                        .ok_or(SandboxError::Missing(CACHE_PROXY_STS_ENDPOINT_ENV))?;
                    let sts_access_key = get(CACHE_PROXY_STS_ACCESS_KEY_ENV)
                        .ok_or(SandboxError::Missing(CACHE_PROXY_STS_ACCESS_KEY_ENV))?;
                    let sts_secret_key = get(CACHE_PROXY_STS_SECRET_KEY_ENV)
                        .ok_or(SandboxError::Missing(CACHE_PROXY_STS_SECRET_KEY_ENV))?;
                    let sts_role = get(CACHE_PROXY_STS_ROLE_ENV)
                        .ok_or(SandboxError::Missing(CACHE_PROXY_STS_ROLE_ENV))?;
                    let sts_region =
                        get(CACHE_PROXY_STS_REGION_ENV).unwrap_or_else(|| region.clone());
                    let config = StsConfig::new(
                        &sts_endpoint,
                        &sts_region,
                        &sts_role,
                        &sts_access_key,
                        &sts_secret_key,
                    )
                    .map_err(|reason| SandboxError::Invalid {
                        name: CACHE_PROXY_STS_ENDPOINT_ENV,
                        reason,
                    })?;
                    Some(config)
                } else {
                    None
                };
                let max_object_bytes = match get(CACHE_PROXY_MAX_OBJECT_BYTES_ENV) {
                    Some(raw) => raw
                        .parse::<u64>()
                        .ok()
                        .filter(|value| *value > 0 && *value <= MAX_ALLOWED_OBJECT_BYTES)
                        .ok_or_else(|| SandboxError::Invalid {
                            name: CACHE_PROXY_MAX_OBJECT_BYTES_ENV,
                            reason: format!(
                                "must be an integer between 1 and {MAX_ALLOWED_OBJECT_BYTES}"
                            ),
                        })?,
                    None => DEFAULT_MAX_OBJECT_BYTES,
                };
                Some(CacheConfig {
                    bucket,
                    endpoint,
                    region,
                    use_ssl,
                    key_prefix: prefix,
                    sts,
                    write_repos: repos_from(get(SCCACHE_WRITE_REPOS_ENV).as_deref()),
                    default_branch,
                    max_object_bytes,
                })
            }
            None => None,
        };
        let cargo_jobs = match get(CARGO_JOBS_ENV) {
            None => None,
            Some(raw) => Some(
                cargo_jobs_from_env(&raw).ok_or_else(|| SandboxError::Invalid {
                    name: CARGO_JOBS_ENV,
                    reason: format!("{raw:?} is not an integer between 1 and {MAX_CARGO_JOBS}"),
                })?,
            ),
        };

        Ok(Self {
            namespace,
            dev_namespace,
            runner_image,
            builder_image,
            profiles,
            multi_source,
            nextest,
            scan,
            analyze,
            contract,
            analyze_options,
            analyze_blocks,
            crate_map,
            dependency_upgrade,
            sbom,
            image_scan,
            mutate,
            command,
            test_filter,
            test_run_options,
            build_selection,
            options,
            roots,
            js,
            go,
            c,
            java,
            csharp,
            runtime_class,
            runtime_class_large,
            api_url,
            token,
            ca_pem,
            pull_secret,
            cache,
            sccache_disabled_tenants,
            cargo_jobs,
        })
    }
}

/// Whether the job spec carries non-default `input.analyze.scope` or `input.analyze.duplication`.
fn analyze_options_requested(spec_json: &Value) -> bool {
    let Some(analyze) = spec_json.pointer("/input/analyze") else {
        return false;
    };
    if analyze.is_null() {
        return false;
    }
    let has_scope = analyze
        .get("scope")
        .is_some_and(|scope| scope.as_object().is_some_and(|object| !object.is_empty()));
    let has_duplication = analyze.get("duplication").is_some_and(|duplication| {
        duplication
            .as_object()
            .is_some_and(|object| !object.is_empty())
    });
    has_scope || has_duplication
}

/// Whether the job spec asks for AST statement-block duplication.
fn analyze_blocks_requested(spec_json: &Value) -> bool {
    let Some(duplication) = spec_json.pointer("/input/analyze/duplication") else {
        return false;
    };
    if duplication.is_null() {
        return false;
    }
    let granularity = duplication
        .get("granularity")
        .and_then(Value::as_str)
        .unwrap_or("symbol");
    if granularity != "symbol" {
        return true;
    }
    duplication
        .get("block_min_tokens")
        .is_some_and(|value| !value.is_null())
        || duplication
            .get("block_min_lines")
            .is_some_and(|value| !value.is_null())
}

/// Parse `CODING_RUNNER_PROFILES`. Unset or empty is `rust`, the image's historical content; an
/// unknown name fails closed at startup, so a typo in the deployment is a `CrashLoop` rather than
/// a worker that silently refuses a profile it was meant to run.
fn profiles_from(value: Option<&str>) -> Result<Vec<Profile>, SandboxError> {
    let Some(value) = value else {
        return Ok(vec![Profile::Rust]);
    };
    let mut profiles = Vec::new();
    for name in value
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        let profile = Profile::parse(name).ok_or_else(|| SandboxError::Invalid {
            name: PROFILES_ENV,
            reason: format!(
                "unknown profile {name:?} (known: rust, python, js, go, c, java, csharp)"
            ),
        })?;
        if !profiles.contains(&profile) {
            profiles.push(profile);
        }
    }
    if profiles.is_empty() {
        profiles.push(Profile::Rust);
    }
    Ok(profiles)
}

/// Parse `CODING_RUNNER_MULTI_SOURCE`. Only an affirmative value enables the capability; a typo
/// leaves it off, which refuses the job instead of sending a spec the image cannot parse.
fn flag_from(value: Option<&str>) -> bool {
    matches!(
        value.map(str::trim),
        Some("1" | "true" | "yes" | "TRUE" | "YES")
    )
}

/// Whether this process may offer and accept a build selection: [`BUILD_SELECTION_ENV`]. The worker
/// has its own setting, so the API refuses at submission what the worker would refuse much later.
#[must_use]
pub fn build_selection_enabled() -> bool {
    flag_from(std::env::var(BUILD_SELECTION_ENV).ok().as_deref())
}

/// Parse `CODING_SCCACHE_WRITE_REPOS`: a comma-separated allowlist, normalised so the job's own
/// URL spelling (`https://github.com/o/r.git` vs `https://github.com/o/r/`) cannot miss.
fn repos_from(value: Option<&str>) -> Vec<String> {
    value
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .map(normalise_repo)
        .collect()
}

/// The form both sides of the allowlist comparison use: lower-case, no trailing slash, no `.git`.
fn normalise_repo(url: &str) -> String {
    let url = url.trim().trim_end_matches('/').to_lowercase();
    url.strip_suffix(".git").unwrap_or(&url).to_owned()
}

/// The git repository and ref a source contributes to the cache scope. A source still in `git`
/// form carries its own URL. A GitHub git source is fetched by the worker and reaches the Pod as
/// an `upload` whose worker-set `origin` names the validated repository and ref; the worker
/// strips any caller-supplied `origin` before attaching its own, so this metadata never comes
/// from the job input.
fn cache_git_origin(source: &Value) -> Option<(String, String)> {
    match source.get("kind").and_then(Value::as_str)? {
        "git" => {
            let url = source.get("url").and_then(Value::as_str)?;
            let git_ref = source.get("ref").and_then(Value::as_str).unwrap_or("main");
            Some((url.to_owned(), git_ref.to_owned()))
        }
        "upload" => {
            let origin = source.get("origin")?;
            if origin.get("kind").and_then(Value::as_str) != Some("git") {
                return None;
            }
            let repo = origin.get("repo").and_then(Value::as_str)?;
            let (owner, name) = repo.split_once('/')?;
            if owner.is_empty()
                || name.is_empty()
                || name.contains('/')
                || !owner
                    .bytes()
                    .chain(name.bytes())
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            {
                return None;
            }
            let git_ref = origin.get("ref").and_then(Value::as_str).unwrap_or("main");
            Some((format!("https://github.com/{repo}"), git_ref.to_owned()))
        }
        _ => None,
    }
}

/// Every `Source` object a job spec carries, in either wire form.
fn source_objects(spec_json: &Value) -> Vec<&Value> {
    let input = &spec_json["input"];
    let mut sources = Vec::new();
    if let Some(single) = input.get("source").filter(|value| !value.is_null()) {
        sources.push(single);
    }
    if let Some(list) = input.get("sources").and_then(Value::as_array) {
        for named in list {
            if let Some(source) = named.get("source") {
                sources.push(source);
            }
        }
    }
    sources
}

/// The profile a job spec asks for. Absent means `rust`, exactly as the API's default does.
fn profile_of_spec(spec_json: &Value) -> Result<Profile, SandboxError> {
    match spec_json.pointer("/input/profile").and_then(Value::as_str) {
        None => Ok(Profile::Rust),
        Some(name) => Profile::parse(name).ok_or_else(|| SandboxError::Invalid {
            name: PROFILES_ENV,
            reason: format!("job asks for unknown profile {name:?}"),
        }),
    }
}

/// Every profile a job spec asks for: one per named source, or the job-level profile for a
/// single-source job. A named source without a profile is a request error, and an unknown one is
/// refused exactly as a job-level unknown profile is.
fn profiles_of_spec(spec_json: &Value) -> Result<Vec<Profile>, SandboxError> {
    let Some(sources) = spec_json
        .pointer("/input/sources")
        .and_then(Value::as_array)
        .filter(|sources| !sources.is_empty())
    else {
        return Ok(vec![profile_of_spec(spec_json)?]);
    };
    let mut profiles = Vec::with_capacity(sources.len());
    for (index, source) in sources.iter().enumerate() {
        let Some(name) = source.get("profile").and_then(Value::as_str) else {
            return Err(SandboxError::Invalid {
                name: PROFILES_ENV,
                reason: format!("input.sources[{index}] names no profile"),
            });
        };
        let profile = Profile::parse(name).ok_or_else(|| SandboxError::Invalid {
            name: PROFILES_ENV,
            reason: format!("input.sources[{index}] asks for unknown profile {name:?}"),
        })?;
        if !profiles.contains(&profile) {
            profiles.push(profile);
        }
    }
    Ok(profiles)
}

/// Whether the spec carries the multi-source form.
fn has_sources(spec_json: &Value) -> bool {
    spec_json
        .pointer("/input/sources")
        .and_then(Value::as_array)
        .is_some_and(|sources| !sources.is_empty())
}

/// `imagePullSecrets` as the API expects it: an empty list when no secret is configured.
fn pull_secrets_json(pull_secret: Option<&str>) -> Value {
    match pull_secret {
        Some(name) => json!([{ "name": name }]),
        None => json!([]),
    }
}

/// One Pod condition as the Kubernetes API reported it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct PodCondition {
    /// `PodScheduled`, `Ready`, `ContainersReady`, `Initialized`, ...
    #[serde(rename = "type")]
    pub kind: String,
    /// `True`, `False` or `Unknown`.
    pub status: String,
    /// Machine reason, when the API gave one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Human message, when the API gave one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// The last status of a Pod that reached `Failed`, captured before the Pod is deleted.
///
/// The kata shim can kill a Pod without the runner ever writing a result line; this is the
/// evidence a reader needs to tell an infrastructure failure (a dead VM/shim, exit 255/137/143)
/// from a runner crash, so it is logged and persisted in the job's error details.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct PodFailure {
    /// Human summary: the Pod's own reason, or `"<reason> (exit <code>)"` from the container.
    pub reason: String,
    /// `status.reason` (Pod level), e.g. `Error`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_reason: Option<String>,
    /// `status.message` (Pod level); on kata this carries the shim message (`Dead agent`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// `containerStatuses[].state.terminated.reason`, e.g. `Error`, `OOMKilled`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terminated_reason: Option<String>,
    /// `containerStatuses[].state.terminated.message`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terminated_message: Option<String>,
    /// `containerStatuses[].state.terminated.exitCode`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// `containerStatuses[].state.terminated.startedAt`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    /// `containerStatuses[].state.terminated.finishedAt`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    /// The terminated container's name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    /// Every Pod condition (`type`, `status`, `reason`, `message`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<PodCondition>,
    /// `spec.nodeName`: which node (and so which kata shim) ran the Pod.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_name: Option<String>,
    /// `metadata.uid`: the exact Pod object, which outlives the name in API events.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pod_uid: Option<String>,
}

/// The observed state of a runner Pod.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PodState {
    /// Accepted, not yet running (scheduling, image pull).
    Pending,
    /// At least one container is running.
    Running,
    /// Every container exited 0. `exit_code` is the terminated container's code when the API
    /// reported one; a Pod that is `Succeeded` but never published `containerStatuses` carries
    /// `None`, never a fabricated `0`.
    Succeeded { exit_code: Option<i32> },
    /// The Pod failed; `failure` carries the last status the API published for it.
    Failed { failure: Box<PodFailure> },
    /// The Pod cannot make progress: a container waiting on an image or config reason that does
    /// not resolve, or a Pod the scheduler refuses. Distinct from `Failed` because nothing about
    /// the job's code ran, so the job's error is retryable infrastructure.
    Stuck { reason: String },
    /// The Pod no longer exists (reaped, deleted, or never created).
    Gone,
}

/// A configured Kubernetes API client for the kata sandbox.
#[derive(Clone, Debug)]
pub struct Sandbox {
    config: SandboxConfig,
    client: Client,
    sts_client: Client,
}

impl Sandbox {
    /// Build a client from an explicit configuration.
    ///
    /// # Errors
    ///
    /// `SandboxError::Credential` when the CA PEM cannot be parsed, and
    /// `SandboxError::Transport` when the HTTP client cannot be built.
    pub fn new(config: SandboxConfig) -> Result<Self, SandboxError> {
        let mut builder = Client::builder().timeout(REQUEST_TIMEOUT);
        let mut sts_builder = Client::builder()
            .timeout(STS_TIMEOUT)
            .connect_timeout(STS_CONNECT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none());
        if let Some(pem) = config.ca_pem.as_deref() {
            let certificate = reqwest::Certificate::from_pem(pem)
                .map_err(|err| SandboxError::Credential(format!("CA PEM: {err}")))?;
            // Trust ONLY the cluster CA. This is the opposite of merging it into a public
            // bundle: an API server is never authenticated against the public web PKI.
            builder = builder.tls_certs_only([certificate.clone()]);
            sts_builder = sts_builder.tls_certs_only([certificate]);
        }
        let client = builder
            .build()
            .map_err(|err| SandboxError::Transport(err.to_string()))?;
        let sts_client = sts_builder
            .build()
            .map_err(|err| SandboxError::Transport(err.to_string()))?;
        if config
            .cache
            .as_ref()
            .is_some_and(|cache| cache.sts.is_none())
        {
            tracing::warn!("compilation cache: no STS identity configured; job Pods run uncached");
        }
        Ok(Self {
            config,
            client,
            sts_client,
        })
    }

    /// Build from the process environment. The fail-closed path is what makes the worker
    /// refuse to start without a namespace or a digest-pinned image.
    ///
    /// # Errors
    ///
    /// `SandboxError::Missing`, `Invalid` or `Credential` from reading the environment, and
    /// `SandboxError::Credential` or `Transport` from building the client.
    pub fn from_env() -> Result<Self, SandboxError> {
        Self::new(SandboxConfig::from_env()?)
    }

    /// The namespace runner Pods are created in.
    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.config.namespace
    }

    /// The configured cache-disabled tenant list (`CODING_SCCACHE_DISABLED_TENANTS`).
    #[must_use]
    pub fn sccache_disabled_tenants(&self) -> &SccacheDisabledTenants {
        &self.config.sccache_disabled_tenants
    }

    /// Whether this tenant's job Pods carry no cache environment, credential or offer.
    #[must_use]
    pub fn sccache_disabled_for(&self, tenant: &str) -> bool {
        self.config.sccache_disabled_tenants.disables(tenant)
    }

    /// The namespace a Pod of this kind is created in: `dev_env_build` builders run in the
    /// dedicated dev namespace (`CODING_DEV_NAMESPACE`); every other kind runs in
    /// `CODING_RUNS_NAMESPACE`.
    #[must_use]
    pub fn namespace_for(&self, kind: JobKind) -> &str {
        if kind == JobKind::DevEnvBuild {
            &self.config.dev_namespace
        } else {
            &self.config.namespace
        }
    }

    /// The `RuntimeClass` a Pod of this kind runs under.
    ///
    /// The heavy tier uses the large profile when one is configured: their VM has to
    /// **boot** with their memory. Measured on worker3 2026-11-19 — kata sizes every VM at
    /// `default_memory` (256 MiB in the small profile) and memory above ~6 GiB is never hot-plugged
    /// into it, so an 8 GiB Pod saw a 162 MiB guest. `lint` belongs here because the gate lints
    /// generated code too, and `agent`'s lint plan peaks at ~6.1 GiB — a Pod the small profile
    /// admits and then OOM-kills at the guest's boot size. `default_memory` is a per-`ConfigPath`
    /// value, which is why the large profile is a separate handler and `RuntimeClass` rather than a
    /// Pod annotation: the `io.katacontainers.config.hypervisor.default_memory` annotation is
    /// accepted but does not move the boot size on kata 3.31.0.
    fn runtime_class_for(&self, tier: JobTier) -> &str {
        if tier == JobTier::Heavy
            && let Some(large) = &self.config.runtime_class_large
        {
            return large;
        }
        &self.config.runtime_class
    }

    /// The deterministic Pod name for a job. A repeated create therefore names the same object
    /// and the API answers `409`, which [`Sandbox::create_run`] treats as a reattach.
    #[must_use]
    pub fn pod_name(job_id: &str) -> String {
        let mut slug = String::with_capacity(job_id.len());
        for character in job_id.chars() {
            if character.is_ascii_alphanumeric() {
                slug.push(character.to_ascii_lowercase());
            } else {
                slug.push('-');
            }
        }
        let slug = slug.trim_matches('-');
        if slug.is_empty() {
            return format!("coding-run-{:08x}", fnv1a(job_id.as_bytes()));
        }
        let name = format!("coding-run-{slug}");
        if name.len() <= 63 {
            return name;
        }
        let hash = fnv1a(name.as_bytes());
        let head: String = name.chars().take(54).collect();
        format!("{}-{hash:08x}", head.trim_end_matches('-'))
    }

    /// The runner or builder image a Pod of this kind runs.
    fn image_for(&self, kind: JobKind) -> Result<&str, SandboxError> {
        if kind == JobKind::DevEnvBuild {
            self.config
                .builder_image
                .as_deref()
                .ok_or(SandboxError::BuilderNotEnabled)
        } else {
            Ok(self.config.runner_image.as_str())
        }
    }

    /// Probe this job's deterministic Pod name for an existing runner Pod a retry can adopt
    /// without re-packing and re-publishing its workspace archive.
    ///
    /// Returns the Pod name when an earlier attempt left a Pod that is this job's own, is not
    /// terminating, has finished and does not carry a different spec fingerprint — the same
    /// `Adopt` decision a `409 AlreadyExists` takes in [`Self::create_run`]. A `Pending` or
    /// `Running` Pod may not have fetched its source archive yet, so it is not reported here: the
    /// caller publishes the archive again and `create_run` adopts the Pod. Returns `None` for an
    /// absent, terminating, unfinished, mismatched or foreign Pod.
    ///
    /// # Errors
    ///
    /// `SandboxError::BuilderNotEnabled` for a builder Pod with no builder image, and
    /// `SandboxError::Transport` or `SandboxError::Api` when the Pod read fails. Callers treat
    /// an error as "no adoptable Pod" and prepare normally.
    pub async fn adoptable_pod(
        &self,
        job_id: &str,
        kind: JobKind,
        spec_json: &Value,
    ) -> Result<Option<String>, SandboxError> {
        let image = self.image_for(kind)?;
        let fingerprint = spec_fingerprint(kind, spec_json);
        let name = Self::pod_name(job_id);
        let namespace = self.namespace_for(kind);
        let pod = match self.get_pod_in(namespace, &name).await {
            Ok(pod) => pod,
            Err(SandboxError::NotFound(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        match Self::reattach_decision(job_id, &name, &fingerprint, image, &pod) {
            Ok(Reattach::Adopt(adopted)) if pod_finished(&pod) => {
                log_adoption(job_id, &name, image, &adopted);
                Ok(Some(name))
            }
            Ok(_) | Err(_) => Ok(None),
        }
    }

    /// The Pod manifest for one job. Public so tests can assert the Restricted-PSS fields
    /// without a cluster.
    ///
    /// # Errors
    ///
    /// `SandboxError::Manifest` when the job id is not a valid label value or the spec cannot
    /// be serialized, and `SandboxError::SpecTooLarge` when the encoded spec exceeds the
    /// env-size cap.
    #[allow(clippy::too_many_lines)] // reason: one declarative Pod manifest with the builder capability branch.
    pub fn pod_manifest(
        &self,
        job_id: &str,
        tenant: &str,
        shape: impl Into<PodShape>,
        spec_json: &Value,
    ) -> Result<Value, SandboxError> {
        self.pod_manifest_with_session(job_id, tenant, shape, spec_json, None)
    }

    /// Render the Pod manifest with a worker-minted per-job cache session.
    ///
    /// Without a session (cache off, cache-disabled tenant, builder Pod or a failed `STS` mint)
    /// the Pod carries no cache sidecar, no cache environment and no credential. When a session
    /// is present it is placed on the cache-proxy sidecar only; the runner container never
    /// receives it.
    ///
    /// # Errors
    ///
    /// `SandboxError::Manifest` when the job id is not a valid label value or the spec cannot
    /// be serialized, and `SandboxError::SpecTooLarge` when the encoded spec exceeds the
    /// env-size cap.
    #[allow(clippy::too_many_lines)] // reason: one declarative Pod manifest with the builder capability branch.
    pub fn pod_manifest_with_session(
        &self,
        job_id: &str,
        tenant: &str,
        shape: impl Into<PodShape>,
        spec_json: &Value,
        cache_session: Option<&CacheSession>,
    ) -> Result<Value, SandboxError> {
        let shape = shape.into();
        let kind = shape.kind;
        if !is_label_value(job_id) {
            return Err(SandboxError::Manifest(format!(
                "job id {job_id:?} is not a valid Kubernetes label value"
            )));
        }
        let spec_text = serde_json::to_string(spec_json)
            .map_err(|err| SandboxError::Manifest(format!("job spec: {err}")))?;
        if spec_text.len() > MAX_SPEC_BYTES {
            return Err(SandboxError::SpecTooLarge {
                size: spec_text.len(),
            });
        }
        let name = Self::pod_name(job_id);
        let created_at = unix_now();
        // The reaper must never delete a healthy long job. `deadline_seconds` is the runner's own
        // self-timeout (the worker sets `timeout-5`); the slack covers image pull and the final
        // log read. A spec without one (a test fixture) gets no annotation and falls back to the
        // worker's age policy.
        let reap_at = spec_json["deadline_seconds"].as_u64().map(|deadline| {
            created_at
                .saturating_add(deadline)
                .saturating_add(REAP_SLACK_SECONDS)
        });
        let image = self.image_for(kind)?;
        let mut annotations = json!({
            (CREATED_AT_ANNOTATION): created_at.to_string(),
            (SPEC_FINGERPRINT_ANNOTATION): spec_fingerprint(kind, spec_json),
            (IMAGE_ANNOTATION): image,
            "coding.io/tenant": tenant,
            "coding.io/kind": kind.as_str(),
        });
        if let Some(reap_at) = reap_at {
            annotations[REAP_AT_ANNOTATION] = json!(reap_at.to_string());
        }

        // The spec must stay env[0]: tests and readers of the manifest have always found it there,
        // and the cache variables are appended after it rather than around it. The builder Pod
        // carries NO compilation-cache credential and no pull secret: its image is public and
        // its only capability is the per-job spec (source download + archive upload tokens).
        // A cache-disabled tenant's Pod carries no cache environment, sidecar, Secret reference
        // or volume either: nothing cache-related is left for a job to read or reuse.
        let cache_context: Option<(CacheConfig, CacheScope, CacheSession)> = match kind {
            JobKind::DevEnvBuild => None,
            _ if self.sccache_disabled_for(tenant) => None,
            _ => match (self.config.cache.as_ref(), cache_session) {
                (Some(cache), Some(session)) => {
                    let scope = cache.scope_for(tenant, job_id, spec_json);
                    Some((cache.clone(), scope, session.clone()))
                }
                _ => None,
            },
        };
        let mut env = vec![json!({ "name": "CODING_JOB_SPEC", "value": spec_text })];
        if kind != JobKind::DevEnvBuild {
            if let Some((cache, scope, _)) = &cache_context {
                env.extend(runner_cache_env(cache, scope));
            }
            if let Some(jobs) = self.config.cargo_jobs {
                env.push(json!({ "name": CARGO_JOBS_ENV, "value": jobs.to_string() }));
            }
        }

        let container_name = if kind == JobKind::DevEnvBuild {
            BUILDER_CONTAINER_NAME
        } else {
            RUNNER_CONTAINER_NAME
        };
        // The builder runs rootless BuildKit inside the kata VM: rootlesskit's `newuidmap` needs
        // CAP_SETUID/CAP_SETGID to map the image's subordinate ID range, and on the kata guest
        // kernel 6.18.28 the uid_map write additionally requires CAP_DAC_OVERRIDE (to open the
        // mapping file) and CAP_SYS_ADMIN (measured 2026-12-25: SETUID/SETGID alone failed with
        // `open of uid_map failed: Permission denied` / `write to uid_map failed: Operation not
        // permitted`; adding SYS_ADMIN made the multi-ID map succeed). A Restricted-PSS Pod has
        // an empty bounding set, so the builder runs in the dedicated dev namespace with these
        // four capabilities added, still non-root, read-only root and no privilege beyond the
        // VM. Every other job kind keeps the Restricted profile unchanged.
        let (allow_privilege_escalation, capabilities) = if kind == JobKind::DevEnvBuild {
            (
                true,
                json!({
                    "drop": ["ALL"],
                    "add": ["SETUID", "SETGID", "DAC_OVERRIDE", "SYS_ADMIN"]
                }),
            )
        } else {
            (false, json!({ "drop": ["ALL"] }))
        };
        let mut manifest = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": name,
                "namespace": self.namespace_for(kind),
                "labels": { "coding.io/job": job_id },
                "annotations": annotations,
            },
            "spec": {
                "runtimeClassName": self.runtime_class_for(shape.tier),
                "restartPolicy": "Never",
                // Cancel deletes the Pod; the runner needs this window to write its result.
                "terminationGracePeriodSeconds": 10,
                "automountServiceAccountToken": false,
                "enableServiceLinks": false,
                "securityContext": {
                    "runAsNonRoot": true,
                    "runAsUser": RUN_AS_ID,
                    "runAsGroup": RUN_AS_ID,
                    "fsGroup": RUN_AS_ID,
                    "seccompProfile": { "type": "RuntimeDefault" },
                },
                "containers": [{
                    "name": container_name,
                    "image": image,
                    "env": env,
                    "resources": runner_resources_for(shape, cache_context.is_some()),
                    "securityContext": {
                        "runAsNonRoot": true,
                        "runAsUser": RUN_AS_ID,
                        "runAsGroup": RUN_AS_ID,
                        "allowPrivilegeEscalation": allow_privilege_escalation,
                        "readOnlyRootFilesystem": true,
                        "capabilities": capabilities,
                        "seccompProfile": { "type": "RuntimeDefault" },
                    },
                    "volumeMounts": [{ "name": "scratch", "mountPath": "/tmp" }],
                }],
                "volumes": [{
                    "name": "scratch",
                    "emptyDir": { "sizeLimit": SCRATCH_SIZE_LIMIT },
                }],
            },
        });
        if let Some((cache, scope, session)) = &cache_context {
            manifest["spec"]["initContainers"] =
                json!([cache_proxy_container(image, cache, scope, session)]);
            if let Some(volumes) = manifest["spec"]["volumes"].as_array_mut() {
                volumes.push(json!({
                    "name": CACHE_PROXY_TMP_VOLUME,
                    "emptyDir": { "sizeLimit": CACHE_PROXY_TMP_SIZE_LIMIT },
                }));
            }
        }
        if kind != JobKind::DevEnvBuild {
            manifest["spec"]["imagePullSecrets"] =
                pull_secrets_json(self.config.pull_secret.as_deref());
        }
        Ok(manifest)
    }

    /// Whether this worker's runner image understands the additive analyze scope/duplication
    /// request fields.
    #[must_use]
    pub fn analyze_options_enabled(&self) -> bool {
        self.config.analyze_options
    }

    /// Mint one short-lived storage session for a job's exact cache scope.
    ///
    /// Returns `None` (the Pod runs uncached) when the cache is off, the kind or tenant has no
    /// cache, no `STS` identity is configured, the job deadline exceeds the session ceiling, or
    /// the storage `STS` call fails. Cache availability never fails a job.
    async fn mint_cache_session(
        &self,
        job_id: &str,
        tenant: &str,
        kind: JobKind,
        spec_json: &Value,
    ) -> Option<CacheSession> {
        if kind == JobKind::DevEnvBuild || self.sccache_disabled_for(tenant) {
            return None;
        }
        let cache = self.config.cache.as_ref()?;
        let Some(sts) = cache.sts.as_ref() else {
            tracing::warn!(
                job_id = %job_id,
                "cache proxy: no STS identity configured; job runs uncached"
            );
            return None;
        };
        let scope = cache.scope_for(tenant, job_id, spec_json);
        let Some(duration) = session_duration(spec_json["deadline_seconds"].as_u64()) else {
            tracing::warn!(
                job_id = %job_id,
                "cache proxy: job deadline exceeds the session ceiling; job runs uncached"
            );
            return None;
        };
        match assume_role(
            &self.sts_client,
            sts,
            &cache.bucket,
            &scope.read_prefixes,
            &scope.write_prefix,
            duration,
        )
        .await
        {
            Ok(session) => Some(session),
            Err(reason) => {
                tracing::warn!(
                    job_id = %job_id,
                    reason = %reason,
                    "cache proxy: STS session unavailable; job runs uncached"
                );
                None
            }
        }
    }

    /// Create the runner Pod for a job, returning its deterministic name.
    ///
    /// A `409 AlreadyExists` is this worker's own retry **only** when the existing Pod carries
    /// our `coding.io/job` label; anything else is refused. A success response naming a Pod
    /// other than the one requested is refused too — that would be someone else's run.
    ///
    /// # Errors
    ///
    /// `SandboxError::SourcesNotEnabled` or `SandboxError::ProfileNotEnabled` when the spec
    /// asks for a capability this worker was not configured with, the manifest and spec-size
    /// errors [`Self::pod_manifest`] raises, `SandboxError::ForeignPod` or
    /// `SandboxError::ForeignPodName` when a `409` names a Pod that is not this job's, and
    /// `SandboxError::Transport` or `SandboxError::Api` when the create request fails or an
    /// earlier Pod of this job does not disappear.
    #[allow(clippy::too_many_lines)] // reason: one linear pre-Pod gate over every capability flag.
    pub async fn create_run(
        &self,
        job_id: &str,
        tenant: &str,
        shape: impl Into<PodShape>,
        spec_json: &Value,
    ) -> Result<String, SandboxError> {
        let shape = shape.into();
        let kind = shape.kind;
        // Refuse a spec shape or profile this worker was not configured with BEFORE a Pod is
        // created: the runner image that starts would not understand the spec, and that would
        // surface as an `invalid job spec` failure for a job that is perfectly well formed.
        if has_sources(spec_json) && !self.config.multi_source {
            return Err(SandboxError::SourcesNotEnabled);
        }
        if !self.config.roots
            && spec_json
                .pointer("/input/sources")
                .and_then(Value::as_array)
                .is_some_and(|sources| {
                    sources
                        .iter()
                        .any(|source| source.get("root").is_some_and(|root| !root.is_null()))
                })
        {
            return Err(SandboxError::RootsNotEnabled);
        }
        if kind == JobKind::DevEnvBuild && self.config.builder_image.is_none() {
            return Err(SandboxError::BuilderNotEnabled);
        }
        let requested_profiles = if kind == JobKind::DevEnvBuild {
            Vec::new()
        } else {
            profiles_of_spec(spec_json)?
        };
        // The Rust `check` plan runs test after lint, and both `test` and `check` run
        // `cargo-nextest`, so an image without it would fail the job on
        // `cargo-nextest: not found` — a failure that reads like the code's. Refuse it before a
        // Pod exists; see the check after the profile gate below.
        if kind == JobKind::Scan && !self.config.scan {
            return Err(SandboxError::ScanNotEnabled);
        }
        if kind == JobKind::Analyze && !self.config.analyze {
            return Err(SandboxError::AnalyzeNotEnabled);
        }
        if kind == JobKind::Contract && !self.config.contract {
            return Err(SandboxError::ContractNotEnabled);
        }
        if kind == JobKind::Analyze
            && !self.config.analyze_options
            && analyze_options_requested(spec_json)
        {
            return Err(SandboxError::AnalyzeOptionsNotEnabled);
        }
        if kind == JobKind::Analyze
            && !self.config.analyze_blocks
            && analyze_blocks_requested(spec_json)
        {
            return Err(SandboxError::AnalyzeBlocksNotEnabled);
        }
        // The report kinds are gated the same way: an image rolled before the kind existed would
        // answer it `unsupported` from inside the Pod, which reads like a verdict about the tree.
        if kind == JobKind::CrateMap && !self.config.crate_map {
            return Err(SandboxError::CrateMapNotEnabled);
        }
        if kind == JobKind::DependencyUpgrade && !self.config.dependency_upgrade {
            return Err(SandboxError::DependencyUpgradeNotEnabled);
        }
        if matches!(kind, JobKind::Sbom | JobKind::SbomVulns) && !self.config.sbom {
            return Err(SandboxError::SbomNotEnabled);
        }
        if kind == JobKind::ImageScan && !self.config.image_scan {
            return Err(SandboxError::ImageScanNotEnabled);
        }
        if matches!(kind, JobKind::Format | JobKind::Lock) && !self.config.mutate {
            return Err(SandboxError::MutateNotEnabled);
        }
        if kind == JobKind::Command && !self.config.command {
            return Err(SandboxError::CommandNotEnabled);
        }
        if !self.config.test_filter
            && spec_json
                .pointer("/input/options/test_filter")
                .is_some_and(|filter| !filter.is_null())
        {
            return Err(SandboxError::TestFilterNotEnabled);
        }
        if !self.config.test_run_options
            && ["no_fail_fast", "partition", "test_threads"]
                .iter()
                .any(|field| {
                    spec_json
                        .pointer(&format!("/input/options/{field}"))
                        .is_some_and(|value| !value.is_null())
                })
        {
            return Err(SandboxError::TestRunOptionsNotEnabled);
        }
        if !self.config.build_selection
            && ["packages", "features", "test_targets"]
                .iter()
                .any(|field| {
                    spec_json
                        .pointer(&format!("/input/options/{field}"))
                        .is_some_and(|value| !value.is_null())
                })
        {
            return Err(SandboxError::BuildSelectionNotEnabled);
        }
        if kind == JobKind::DependencyUpgrade
            && spec_json.pointer("/input/upgrade/apply") == Some(&serde_json::Value::Bool(true))
            && !self.config.mutate
        {
            return Err(SandboxError::MutateNotEnabled);
        }
        for profile in &requested_profiles {
            match profile {
                Profile::Js if !self.config.js => return Err(SandboxError::JsNotEnabled),
                Profile::Go if !self.config.go => return Err(SandboxError::GoNotEnabled),
                Profile::C if !self.config.c => return Err(SandboxError::CNotEnabled),
                Profile::Java if !self.config.java => return Err(SandboxError::JavaNotEnabled),
                Profile::CSharp if !self.config.csharp => {
                    return Err(SandboxError::CSharpNotEnabled);
                }
                _ => {}
            }
        }
        if !self.config.options
            && spec_json
                .pointer("/input/options")
                .is_some_and(|options| !options.is_null() && *options != serde_json::json!({}))
        {
            return Err(SandboxError::OptionsNotEnabled);
        }
        for profile in &requested_profiles {
            if !self.config.profiles.contains(profile) {
                return Err(SandboxError::ProfileNotEnabled {
                    requested: profile.as_str().to_owned(),
                    enabled: self
                        .config
                        .profiles
                        .iter()
                        .map(|profile| profile.as_str())
                        .collect::<Vec<_>>()
                        .join(","),
                });
            }
        }
        // Both `test` and `check` run `cargo-nextest` for a Rust tree.
        if matches!(kind, JobKind::Test | JobKind::Check)
            && requested_profiles.contains(&Profile::Rust)
            && !self.config.nextest
        {
            return Err(SandboxError::TestRunnerNotEnabled);
        }
        let cache_session = self
            .mint_cache_session(job_id, tenant, kind, spec_json)
            .await;
        let manifest = self.pod_manifest_with_session(
            job_id,
            tenant,
            shape,
            spec_json,
            cache_session.as_ref(),
        )?;
        let name = Self::pod_name(job_id);
        let namespace = self.namespace_for(kind);
        let image = self.image_for(kind)?;
        let fingerprint = spec_fingerprint(kind, spec_json);
        let path = format!("/api/v1/namespaces/{namespace}/pods");
        let deadline = tokio::time::Instant::now() + POD_GONE_TIMEOUT;
        let mut terminating_logged = false;
        let response = loop {
            let response = self
                .client
                .post(self.url(&path))
                .bearer_auth(&self.config.token)
                .json(&manifest)
                .send()
                .await
                .map_err(|err| SandboxError::Transport(err.to_string()))?;
            if response.status() != StatusCode::CONFLICT {
                break response;
            }
            match self
                .can_reattach_in(namespace, job_id, &name, &fingerprint, image)
                .await?
            {
                Reattach::Adopt(adopted) => {
                    log_adoption(job_id, &name, image, &adopted);
                    return Ok(name);
                }
                Reattach::Replace(Replaced::OtherSpec { found }) => {
                    tracing::warn!(
                        job_id = %job_id,
                        pod = %name,
                        expected_fingerprint = %fingerprint,
                        found_fingerprint = %found,
                        "sandbox: existing runner pod has a different spec; deleting it to recreate"
                    );
                    self.delete_in(namespace, &name).await?;
                }
                Reattach::Replace(Replaced::NotStarted) => {
                    tracing::info!(
                        job_id = %job_id,
                        pod = %name,
                        "sandbox: existing runner pod is outdated and has not started; deleting it to recreate"
                    );
                    self.delete_in(namespace, &name).await?;
                }
                Reattach::Terminating => {
                    if !terminating_logged {
                        tracing::info!(
                            job_id = %job_id,
                            pod = %name,
                            wait_seconds = POD_GONE_TIMEOUT.as_secs(),
                            "sandbox: existing runner pod is terminating; waiting for the name to free"
                        );
                        terminating_logged = true;
                    }
                }
                Reattach::Gone => {}
            }
            if tokio::time::Instant::now() >= deadline {
                tracing::warn!(
                    job_id = %job_id,
                    pod = %name,
                    wait_seconds = POD_GONE_TIMEOUT.as_secs(),
                    "sandbox: existing runner pod did not disappear within the bounded wait"
                );
                return Err(SandboxError::Api {
                    status: StatusCode::CONFLICT.as_u16(),
                    body: format!(
                        "the previous pod {name:?} of job {job_id:?} is still terminating after {}s",
                        POD_GONE_TIMEOUT.as_secs()
                    ),
                });
            }
            tokio::time::sleep(POD_GONE_POLL).await;
        };
        let status = response.status();
        if !status.is_success() {
            return Err(SandboxError::Api {
                status: status.as_u16(),
                body: capped(response.text().await.unwrap_or_default()),
            });
        }

        if let Ok(body) = response.json::<Value>().await
            && let Some(returned) = body["metadata"]["name"].as_str()
            && returned != name
        {
            return Err(SandboxError::ForeignPodName {
                expected: job_id.to_owned(),
                returned: returned.to_owned(),
            });
        }
        Ok(name)
    }

    /// Read one Pod's state.
    ///
    /// # Errors
    ///
    /// `SandboxError::Transport` when the request does not reach the API, and
    /// `SandboxError::Api` when it answers a non-success status other than `404`.
    pub async fn state(&self, name: &str) -> Result<PodState, SandboxError> {
        self.state_in(&self.config.namespace, name).await
    }

    /// Read one Pod's state in an explicit namespace (the dev namespace for builder Pods).
    ///
    /// # Errors
    ///
    /// As [`Self::state`].
    pub async fn state_in(&self, namespace: &str, name: &str) -> Result<PodState, SandboxError> {
        let pod = match self.get_pod_in(namespace, name).await {
            Ok(pod) => pod,
            Err(SandboxError::NotFound(_)) => return Ok(PodState::Gone),
            Err(error) => return Err(error),
        };
        let status = &pod["status"];
        Ok(match status["phase"].as_str() {
            Some(STATE_SUCCEEDED) => PodState::Succeeded {
                exit_code: success_exit_code(status),
            },
            Some(STATE_FAILED) => PodState::Failed {
                failure: Box::new(pod_failure(&pod)),
            },
            Some(STATE_RUNNING) => PodState::Running,
            _ => match waiting_reason(status) {
                Some(reason) => PodState::Stuck { reason },
                None => PodState::Pending,
            },
        })
    }

    /// Read a Pod's log, bounded by [`LOG_BYTE_CAP`]. The body is streamed and the read stops
    /// at the cap, so an oversized log is never buffered whole.
    ///
    /// # Errors
    ///
    /// `SandboxError::NotFound` when the Pod is gone, `SandboxError::Transport` when the
    /// request or the streamed body fails, and `SandboxError::Api` for any other non-success
    /// status.
    pub async fn logs(&self, name: &str, tail_lines: u32) -> Result<String, SandboxError> {
        self.logs_in(&self.config.namespace, name, tail_lines).await
    }

    /// Read a Pod's log in an explicit namespace (the dev namespace for builder Pods).
    ///
    /// # Errors
    ///
    /// As [`Self::logs`].
    pub async fn logs_in(
        &self,
        namespace: &str,
        name: &str,
        tail_lines: u32,
    ) -> Result<String, SandboxError> {
        self.logs_container_in(namespace, name, RUNNER_CONTAINER_NAME, tail_lines)
            .await
    }

    /// Read one named container's log in a Pod, bounded by [`LOG_BYTE_CAP`].
    ///
    /// # Errors
    ///
    /// As [`Self::logs`].
    pub async fn logs_container_in(
        &self,
        namespace: &str,
        name: &str,
        container: &str,
        tail_lines: u32,
    ) -> Result<String, SandboxError> {
        self.logs_capped_in(namespace, name, container, Some(tail_lines), LOG_BYTE_CAP)
            .await
    }

    /// Read a Pod's whole log (no `tailLines` limit), bounded by `byte_cap` bytes: the END of the
    /// stream is kept, and a truncated read starts with [`LOG_TRUNCATION_MARKER`]. Used to retain
    /// the full log of a failed Pod as an artifact before the Pod is deleted.
    ///
    /// # Errors
    ///
    /// As [`Self::logs`].
    pub async fn logs_all_capped_in(
        &self,
        namespace: &str,
        name: &str,
        byte_cap: usize,
    ) -> Result<String, SandboxError> {
        self.logs_all_capped_in_container(namespace, name, RUNNER_CONTAINER_NAME, byte_cap)
            .await
    }

    /// Read one named container's whole log in a Pod, bounded by `byte_cap` bytes.
    ///
    /// # Errors
    ///
    /// As [`Self::logs`].
    pub async fn logs_all_capped_in_container(
        &self,
        namespace: &str,
        name: &str,
        container: &str,
        byte_cap: usize,
    ) -> Result<String, SandboxError> {
        self.logs_capped_in(namespace, name, container, None, byte_cap)
            .await
    }

    async fn logs_capped_in(
        &self,
        namespace: &str,
        name: &str,
        container: &str,
        tail_lines: Option<u32>,
        byte_cap: usize,
    ) -> Result<String, SandboxError> {
        if container.is_empty()
            || container.len() > 63
            || !container
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(SandboxError::Manifest(format!(
                "invalid log container {container:?}"
            )));
        }
        let path = match tail_lines {
            Some(lines) => {
                format!(
                    "/api/v1/namespaces/{namespace}/pods/{name}/log?container={container}&tailLines={lines}"
                )
            }
            None => format!("/api/v1/namespaces/{namespace}/pods/{name}/log?container={container}"),
        };
        let mut response = self
            .client
            .get(self.url(&path))
            .bearer_auth(&self.config.token)
            .send()
            .await
            .map_err(|err| SandboxError::Transport(err.to_string()))?;
        let status = response.status();
        if status == StatusCode::NOT_FOUND {
            return Err(SandboxError::NotFound(name.to_owned()));
        }
        if !status.is_success() {
            return Err(SandboxError::Api {
                status: status.as_u16(),
                body: capped(response.text().await.unwrap_or_default()),
            });
        }

        let keep = byte_cap.saturating_sub(LOG_TRUNCATION_MARKER.len());
        // Keep the END of the stream: a runner writes its one result line LAST, and a log read
        // that keeps the head silently drops the verdict (measured: any job whose cargo output
        // passes 256 KiB would answer `succeeded` with no result at all).
        let mut body: std::collections::VecDeque<u8> = std::collections::VecDeque::new();
        let mut truncated = false;
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    body.extend(chunk.iter().copied());
                    while body.len() > keep {
                        body.pop_front();
                        truncated = true;
                    }
                }
                Ok(None) => break,
                Err(err) => return Err(SandboxError::Transport(err.to_string())),
            }
        }
        let body: Vec<u8> = body.into();
        Ok(bounded_log_cap(&body, truncated, byte_cap))
    }

    /// Delete a Pod. Best effort: a `404` means the reaper or the TTL already got it.
    ///
    /// # Errors
    ///
    /// `SandboxError::Transport` when the request fails, and `SandboxError::Api` for a
    /// non-success status other than `404`.
    pub async fn delete(&self, name: &str) -> Result<(), SandboxError> {
        self.delete_in(&self.config.namespace, name).await
    }

    /// Delete a Pod in an explicit namespace (the dev namespace for builder Pods).
    ///
    /// # Errors
    ///
    /// As [`Self::delete`].
    pub async fn delete_in(&self, namespace: &str, name: &str) -> Result<(), SandboxError> {
        let path = format!("/api/v1/namespaces/{namespace}/pods/{name}");
        let response = self
            .client
            .delete(self.url(&path))
            .bearer_auth(&self.config.token)
            .send()
            .await
            .map_err(|err| SandboxError::Transport(err.to_string()))?;
        let status = response.status();
        if status.is_success() || status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        Err(SandboxError::Api {
            status: status.as_u16(),
            body: capped(response.text().await.unwrap_or_default()),
        })
    }

    /// Delete a Pod and wait until its name is free, so a new Pod of the same job cannot collide
    /// with, or attach to, the old one. Returns whether it is gone within [`POD_GONE_TIMEOUT`].
    pub async fn delete_until_gone(&self, namespace: &str, name: &str) -> bool {
        let deadline = tokio::time::Instant::now() + POD_GONE_TIMEOUT;
        loop {
            if let Err(error) = self.delete_in(namespace, name).await {
                tracing::warn!(pod = %name, error = %error, "sandbox: pod delete failed");
            }
            if matches!(self.state_in(namespace, name).await, Ok(PodState::Gone)) {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(POD_GONE_POLL).await;
        }
    }

    /// Delete runner Pods whose own deadline has passed (`coding.io/reap-at`). A Pod without
    /// that annotation — one created by a version before per-job deadlines — falls back to the
    /// `older_than` age policy. Returns how many Pods were deleted.
    ///
    /// # Errors
    ///
    /// `SandboxError::Transport` when the list request or its body fails, and
    /// `SandboxError::Api` when the list answers a non-success status. A failed delete of one
    /// Pod is logged and not returned.
    pub async fn reap(&self, older_than: Duration) -> Result<usize, SandboxError> {
        let mut namespaces: Vec<&str> = vec![self.config.namespace.as_str()];
        if self.config.dev_namespace != self.config.namespace {
            namespaces.push(self.config.dev_namespace.as_str());
        }
        let mut deleted = 0;
        for namespace in namespaces {
            deleted += self.reap_in(namespace, older_than).await?;
        }
        Ok(deleted)
    }

    /// Reap expired runner Pods in one namespace.
    async fn reap_in(&self, namespace: &str, older_than: Duration) -> Result<usize, SandboxError> {
        // An existence selector on the label; `%2F` is the encoded `/` in `coding.io/job`.
        let path = format!("/api/v1/namespaces/{namespace}/pods?labelSelector=coding.io%2Fjob");
        let response = self
            .client
            .get(self.url(&path))
            .bearer_auth(&self.config.token)
            .send()
            .await
            .map_err(|err| SandboxError::Transport(err.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            return Err(SandboxError::Api {
                status: status.as_u16(),
                body: capped(response.text().await.unwrap_or_default()),
            });
        }
        let body = response
            .json::<Value>()
            .await
            .map_err(|err| SandboxError::Transport(err.to_string()))?;
        let items = body["items"].as_array().cloned().unwrap_or_default();
        let now = unix_now();
        let mut deleted = 0;
        for pod in items {
            let Some(name) = pod["metadata"]["name"]
                .as_str()
                .filter(|name| !name.is_empty())
            else {
                continue;
            };
            let annotations = &pod["metadata"]["annotations"];
            let created = annotations[CREATED_AT_ANNOTATION]
                .as_str()
                .and_then(|value| value.parse::<u64>().ok());
            // A Pod created by this version carries its own deadline, so a long job is never
            // killed by the age policy. Only an older build's Pod falls back to `older_than`; a
            // labelled Pod with neither annotation is still ours to clean up.
            let reap_at = annotations[REAP_AT_ANNOTATION]
                .as_str()
                .and_then(|value| value.parse::<u64>().ok());
            let expired = match reap_at {
                Some(reap_at) => now >= reap_at,
                None => created
                    .is_none_or(|created| now.saturating_sub(created) >= older_than.as_secs()),
            };
            if !expired {
                continue;
            }
            match self.delete_in(namespace, name).await {
                Ok(()) => deleted += 1,
                Err(error) => {
                    tracing::warn!(pod = %name, namespace = %namespace, error = %error, "sandbox: reaper delete failed");
                }
            }
        }
        Ok(deleted)
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.config.api_url.trim_end_matches('/'), path)
    }

    /// Decide what to do about a Pod that already holds this job's deterministic name after a
    /// `409 AlreadyExists`.
    async fn can_reattach_in(
        &self,
        namespace: &str,
        job_id: &str,
        name: &str,
        fingerprint: &str,
        image: &str,
    ) -> Result<Reattach, SandboxError> {
        let pod = match self.get_pod_in(namespace, name).await {
            Ok(pod) => pod,
            Err(SandboxError::NotFound(_)) => return Ok(Reattach::Gone),
            Err(error) => return Err(error),
        };
        Self::reattach_decision(job_id, name, fingerprint, image, &pod)
    }

    /// Decide what an existing Pod holding this job's deterministic name means.
    ///
    /// The Pod is an orphan of a dead or rolled worker. Another job's Pod is an error, and a
    /// terminating Pod is waited for by the caller (`POD_GONE_TIMEOUT`). Otherwise:
    ///
    /// | Pod | spec fingerprint | image | decision |
    /// |---|---|---|---|
    /// | any | differs | any | replace |
    /// | started | same | same or other | adopt |
    /// | started | missing | any | adopt |
    /// | not started | same | same | adopt; the caller has published its archive again |
    /// | not started | missing, or same on another image | — | replace; no work is lost |
    fn reattach_decision(
        job_id: &str,
        name: &str,
        fingerprint: &str,
        image: &str,
        pod: &Value,
    ) -> Result<Reattach, SandboxError> {
        let found = pod["metadata"]["labels"]["coding.io/job"]
            .as_str()
            .map(str::to_owned);
        if found.as_deref() != Some(job_id) {
            return Err(SandboxError::ForeignPod {
                name: name.to_owned(),
                expected: job_id.to_owned(),
                found,
            });
        }
        if !pod["metadata"]["deletionTimestamp"].is_null() {
            return Ok(Reattach::Terminating);
        }
        let annotations = &pod["metadata"]["annotations"];
        let started = pod_started(pod);
        let adopted = match annotations[SPEC_FINGERPRINT_ANNOTATION].as_str() {
            Some(found) if found != fingerprint => {
                return Ok(Reattach::Replace(Replaced::OtherSpec {
                    found: found.to_owned(),
                }));
            }
            Some(_) => match annotations[IMAGE_ANNOTATION].as_str() {
                Some(found) if found == image => Adopted::Same,
                found => Adopted::OtherImage {
                    found: found.map(str::to_owned),
                },
            },
            None => Adopted::Unstamped,
        };
        Ok(if started || matches!(adopted, Adopted::Same) {
            Reattach::Adopt(adopted)
        } else {
            Reattach::Replace(Replaced::NotStarted)
        })
    }

    async fn get_pod_in(&self, namespace: &str, name: &str) -> Result<Value, SandboxError> {
        let path = format!("/api/v1/namespaces/{namespace}/pods/{name}");
        let response = self
            .client
            .get(self.url(&path))
            .bearer_auth(&self.config.token)
            .send()
            .await
            .map_err(|err| SandboxError::Transport(err.to_string()))?;
        let status = response.status();
        if status == StatusCode::NOT_FOUND {
            return Err(SandboxError::NotFound(name.to_owned()));
        }
        if !status.is_success() {
            return Err(SandboxError::Api {
                status: status.as_u16(),
                body: capped(response.text().await.unwrap_or_default()),
            });
        }
        response
            .json::<Value>()
            .await
            .map_err(|err| SandboxError::Transport(err.to_string()))
    }
}

/// Record why an existing Pod was kept, so a job that finished on an older image can be traced.
fn log_adoption(job_id: &str, pod: &str, image: &str, adopted: &Adopted) {
    match adopted {
        Adopted::Same => {
            tracing::info!(job_id = %job_id, pod = %pod, "sandbox: adopted existing runner pod");
        }
        Adopted::Unstamped => tracing::warn!(
            job_id = %job_id,
            pod = %pod,
            "sandbox: adopted a started runner pod that carries no spec fingerprint"
        ),
        Adopted::OtherImage { found } => tracing::warn!(
            job_id = %job_id,
            pod = %pod,
            pod_image = ?found,
            worker_image = %image,
            "sandbox: adopted a started runner pod on another image; its spec is the same"
        ),
    }
}

/// Whether a Pod's container has started. Only `Pending` (or an absent status) has not, and a
/// `Pending` Pod has not fetched its source archive yet: a retry adopts such a Pod only after
/// the archive is published.
fn pod_started(pod: &Value) -> bool {
    matches!(
        pod["status"]["phase"].as_str(),
        Some("Running" | "Succeeded" | "Failed")
    )
}

/// Whether a Pod reached a terminal phase. A `Running` Pod may still have to fetch its source, so
/// only a finished one needs no archive.
fn pod_finished(pod: &Value) -> bool {
    matches!(
        pod["status"]["phase"].as_str(),
        Some("Succeeded" | "Failed")
    )
}

/// The non-secret cache client environment the runner container receives. The runner's sccache
/// runs in anonymous S3 mode against the loopback cache proxy: no storage credential and no
/// credential Secret reference is ever placed in the runner container.
fn runner_cache_env(cache: &CacheConfig, scope: &CacheScope) -> Vec<Value> {
    vec![
        json!({ "name": "RUSTC_WRAPPER", "value": "sccache" }),
        json!({ "name": "CARGO_INCREMENTAL", "value": "0" }),
        json!({ "name": "SCCACHE_BUCKET", "value": &cache.bucket }),
        json!({ "name": "SCCACHE_ENDPOINT", "value": CACHE_PROXY_URL }),
        json!({ "name": "SCCACHE_REGION", "value": &cache.region }),
        json!({ "name": "SCCACHE_S3_USE_SSL", "value": "false" }),
        json!({ "name": "SCCACHE_S3_KEY_PREFIX", "value": &scope.write_prefix }),
        json!({ "name": "SCCACHE_S3_NO_CREDENTIALS", "value": "true" }),
        json!({ "name": "SCCACHE_IDLE_TIMEOUT", "value": "0" }),
        json!({ "name": "SCCACHE_LOG", "value": "warn" }),
    ]
}

/// The cache proxy sidecar's own environment: backend bucket/endpoint/region, worker-fixed
/// prefixes and the per-job session credential. It never carries the job spec, any job token or
/// the worker's parent identity.
fn cache_proxy_env(cache: &CacheConfig, scope: &CacheScope, session: &CacheSession) -> Vec<Value> {
    let read_prefixes = scope.read_prefixes.join(",");
    let host = format!("127.0.0.1:{}", crate::cache_proxy::CACHE_PROXY_PORT);
    vec![
        json!({ "name": PROXY_LISTEN_ENV, "value": &host }),
        json!({ "name": PROXY_HOST_ENV, "value": &host }),
        json!({ "name": PROXY_ENDPOINT_ENV, "value": &cache.endpoint }),
        json!({ "name": PROXY_BUCKET_ENV, "value": &cache.bucket }),
        json!({ "name": PROXY_REGION_ENV, "value": &cache.region }),
        json!({ "name": PROXY_READ_PREFIXES_ENV, "value": read_prefixes }),
        json!({ "name": PROXY_WRITE_PREFIX_ENV, "value": &scope.write_prefix }),
        json!({ "name": PROXY_MAX_OBJECT_BYTES_ENV, "value": cache.max_object_bytes.to_string() }),
        json!({ "name": PROXY_TMP_DIR_ENV, "value": "/tmp" }),
        json!({ "name": PROXY_ACCESS_KEY_ID_ENV, "value": session.access_key() }),
        json!({ "name": PROXY_SECRET_ACCESS_KEY_ENV, "value": session.secret_key() }),
        json!({ "name": PROXY_SESSION_TOKEN_ENV, "value": session.session_token() }),
    ]
}

/// The native sidecar container manifest for the cache proxy.
fn cache_proxy_container(
    image: &str,
    cache: &CacheConfig,
    scope: &CacheScope,
    session: &CacheSession,
) -> Value {
    json!({
        "name": CACHE_PROXY_SIDECAR_NAME,
        "image": image,
        "restartPolicy": "Always",
        "command": ["/bin/sh", "-c", CACHE_PROXY_WRAPPER],
        "env": cache_proxy_env(cache, scope, session),
        "resources": cache_proxy_resources(),
        "securityContext": {
            "runAsNonRoot": true,
            "runAsUser": RUN_AS_ID,
            "runAsGroup": RUN_AS_ID,
            "allowPrivilegeEscalation": false,
            "readOnlyRootFilesystem": true,
            "capabilities": { "drop": ["ALL"] },
            "seccompProfile": { "type": "RuntimeDefault" },
        },
        "volumeMounts": [{ "name": CACHE_PROXY_TMP_VOLUME, "mountPath": "/tmp" }],
        "livenessProbe": {
            "exec": { "command": ["/usr/local/bin/coding-cache-proxy", "--healthcheck"] },
            "initialDelaySeconds": 2,
            "periodSeconds": 3,
            "timeoutSeconds": 2,
            "failureThreshold": 2,
            "successThreshold": 1,
        },
    })
}

/// The cache proxy sidecar's resource request and limit.
#[must_use]
pub fn cache_proxy_resources() -> Value {
    json!({
        "requests": { "cpu": CACHE_PROXY_CPU_REQUEST, "memory": CACHE_PROXY_MEMORY_REQUEST },
        "limits": { "cpu": CACHE_PROXY_CPU_LIMIT, "memory": CACHE_PROXY_MEMORY_LIMIT },
    })
}

/// Runner container resources, reduced by the cache proxy sidecar's share when one is present so
/// the Pod CPU request totals and all limit totals stay at the pre-sidecar tiers. The sidecar
/// requests 32Mi memory (meeting the namespace `LimitRange` minimum) while the runner keeps the
/// earlier 16Mi memory-request reduction, so the Pod memory request total is 16Mi above the base
/// tier: 2064Mi for heavy jobs and 1040Mi for light jobs.
#[must_use]
pub fn runner_resources_for(shape: impl Into<PodShape>, with_cache_proxy: bool) -> Value {
    let shape = shape.into();
    if !with_cache_proxy {
        return resources_for(shape);
    }
    let (requests_cpu, requests_memory, limits_cpu, limits_memory) = if shape.tier == JobTier::Heavy
    {
        // Base heavy tier: 1 CPU / 2Gi requests, 4 CPU / 19Gi limits.
        // Subtract 10m CPU / 16Mi memory requests and the proxy's 100m/64Mi limits, so Pod
        // limits stay 4 CPU / 19Gi and CPU requests stay 1 CPU; memory requests total 2064Mi.
        ("990m", "2032Mi", "3900m", "19392Mi")
    } else {
        // Base light tier: 500m / 1Gi requests, 1 CPU / 2Gi limits.
        // Pod limits stay 1 CPU / 2Gi and CPU requests stay 500m; memory requests total 1040Mi.
        ("490m", "1008Mi", "900m", "1984Mi")
    };
    json!({
        "requests": { "cpu": requests_cpu, "memory": requests_memory },
        "limits": { "cpu": limits_cpu, "memory": limits_memory },
    })
}

/// The per-kind resource table. Test and build legs compile things and get the larger tier;
/// analysis and scan (and every kind that does not run in the sandbox yet) get the smaller one.
///
/// ⚠️ The CPU **limit** is what bounds cargo: inside a cgroup, `available_parallelism()` reports
/// the quota, so a 2-core limit runs at most ~2 rustc jobs however large the node is. Measured on
/// `coding` itself (2026-11-19): clippy peaked at 1426m of a 2000m limit and took ~149 s, i.e. the
/// limit, not the node, was the ceiling. The limit is raised without touching the request on
/// purpose — the `coding-runs` `ResourceQuota` caps `requests.cpu` at 8, so raising the *request*
/// would cut concurrency from 8 jobs to 4, while `limits.cpu` is not capped by the quota at all.
/// The `LimitRange` ceiling in `coding-runs` is 6 CPU / 20Gi; a value above that is admitted by the
/// API and then refused at Pod creation, so keep this table inside it.
///
/// ⚠️ CPU and memory are coupled through cargo: a larger CPU *limit* raises the job count cargo
/// derives from the cgroup, so raising CPU without memory buys SIGKILLs on heavy workspaces
/// (measured 2026-11-19 on `agent`: four rustc jobs over a 4 GiB limit). The runner bounds that
/// coupling itself with `CARGO_BUILD_JOBS` — see `runner::exec::run_child`. Raise both together or
/// neither.
///
/// ⚠️ 6 GiB, not 4, because a single compile need not fit 4: measured 2026-11-19, one `clippy`
/// process on `agent-api` peaked at **3.9 GiB RSS**, leaving nothing of a 4 GiB Pod for cargo,
/// sccache and the OS — the kernel killed it with `SIGKILL` even with two compile jobs.
///
/// ⚠️ 19 GiB for the compile kinds and `lint`, because a large Rust workspace OOM-killed the
/// compiler at the old tiers: measured 2026-12-29 on the conveyor tree (347k lines in
/// `crates/actions`), clippy died by signal 9 at the 7168 Mi lint limit, `cargo nextest --no-run`
/// hit the 10 GiB compile limit (`cgroup_oom_kill=1`, cgroup peak = limit), and the 16 GiB tier
/// still lost the kata guest during codegen (build job ead84e60, exit 255). That headroom only
/// exists when the VM *boots* with the memory: measured on worker3 2026-11-19, a Pod above
/// ~6 GiB never had its memory hot-plugged at all (an 8 GiB Pod ran in a 162 MiB guest), which
/// is why the compile kinds select the large kata profile — see [`Sandbox::runtime_class_for`].
/// The large profile boots 18 GiB and the last 1 GiB arrives over the one hot-plug size that was
/// measured to work.
///
/// The guest reports 8 CPUs whatever the CPU limit, which is why `CARGO_BUILD_JOBS` — not the
/// cgroup — is what bounds parallelism. The `coding-runs` `ResourceQuota` (`limits.memory: 160Gi`)
/// admits eight of the 20 GiB Pods.
#[must_use]
pub fn resources_for(shape: impl Into<PodShape>) -> Value {
    let (request_cpu, request_memory, limit_cpu, limit_memory_mib) =
        if shape.into().tier == JobTier::Heavy {
            ("1", "2Gi", "4", 19_456)
        } else {
            ("500m", "1Gi", "1", 2_048)
        };
    let limit_memory = format!("{limit_memory_mib}Mi");
    json!({
        "requests": { "cpu": request_cpu, "memory": request_memory },
        "limits": { "cpu": limit_cpu, "memory": limit_memory },
    })
}

/// What decides the size and the runtime class of a job Pod.
#[derive(Debug, Clone, Copy)]
pub struct PodShape {
    /// The kind the Pod runs; it differs from the job's for `evaluate`.
    pub kind: JobKind,
    /// The tier on the job row.
    pub tier: JobTier,
}

/// The shape of a job of this kind that says nothing else: the Rust profile, no scope.
impl From<JobKind> for PodShape {
    fn from(kind: JobKind) -> Self {
        Self {
            kind,
            tier: JobTier::classify(kind, &Value::Null),
        }
    }
}

/// The Pod label carrying the dev-environment id; a `409` reattach only accepts a Pod with this
/// label value.
pub const DEV_CONTAINER_LABEL: &str = "coding.io/dev-env";
/// The role label used by the dev-container `NetworkPolicy` (egress only; no cluster reach).
pub const DEV_CONTAINER_ROLE: &str = "dev-container";
/// The bounded writable work volume mount inside a dev container.
pub const DEV_CONTAINER_WORKSPACE_ROOT: &str = "/workspace";
/// Smallest scratch (`/tmp`) `emptyDir` cap inside a dev container.
pub const DEV_CONTAINER_SCRATCH_MIN_GI: u32 = 4;

/// Scratch (`/tmp`) `emptyDir` cap for a dev container: the larger of 4 GiB and the workspace
/// volume's `disk_gi`. The scratch volume holds the build-output defaults (`CARGO_TARGET_DIR`,
/// caches under `HOME=/tmp`) and the run logs; a cargo target directory for a large workspace can
/// exceed 4 GiB, and kubelet evicts a Pod whose `emptyDir` exceeds its sizeLimit — which would
/// also discard the `/workspace` volume and any unsynced edits. Tying the cap to the caller's
/// `disk_gi` keeps the build-cache budget in proportion to the workspace they sized (the ceiling
/// `DEV_CONTAINER_MAX_DISK_GI` still bounds it).
#[must_use]
pub fn dev_container_scratch_size_limit(disk_gi: u32) -> String {
    format!("{}Gi", disk_gi.max(DEV_CONTAINER_SCRATCH_MIN_GI))
}
/// Default `CARGO_TARGET_DIR` for a dev container: cargo's build output lands on the `/tmp`
/// scratch volume instead of `/workspace/target`, so a `cargo check`/`build` in the checkout is
/// not reported as added files by `dev_env.sync` when the repository has no `.gitignore`. An
/// explicit `CARGO_TARGET_DIR` in the resolved spec's `env` wins.
pub const DEV_CONTAINER_CARGO_TARGET_DIR: &str = "/tmp/cargo-target";
/// Default `PYTHONDONTWRITEBYTECODE` for a dev container: Python writes `__pycache__/*.pyc` into
/// the checkout by default, the same sync pollution class as cargo's `target/`. An explicit spec
/// `env` entry wins.
pub const DEV_CONTAINER_PYTHONDONTWRITEBYTECODE: &str = "1";
/// Fixed keep-alive init for a dev container.
///
/// Before holding the container alive it writes the shell and git configuration a dev shell
/// needs, both under the writable scratch volume (`HOME=/tmp`):
///
/// - `~/.profile` and `~/.bashrc` re-export the image's `PATH`. `/etc/profile` in Debian resets
///   `PATH` to `/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games` for every login shell,
///   which drops the toolchain directories the image's `ENV PATH` names (`/opt/cargo/bin`,
///   `/usr/local/go/bin`, `/opt/java/openjdk/bin`, `/opt/maven/bin`, `/opt/gradle/bin`,
///   `/usr/lib/postgresql/19/bin`): `bash -lc 'cargo --version'` answered `cargo: command not
///   found` (measured 2026-12-25 in a live dev container). Login shells read `~/.profile` after
///   `/etc/profile`, so re-exporting there restores the image's `PATH` for every `bash -lc`
///   command the exec route runs.
/// - `~/.gitconfig` trusts `/workspace` as a safe directory. The workspace emptyDir is created
///   owned by `root:<fsGroup>` (only the files inside are owned by the non-root uid), so git
///   answered `fatal: detected dubious ownership in repository at '/workspace'` for every
///   `git log`/`git status`/`git diff` in the checkout (measured 2026-12-25).
///
/// It pre-creates the rootless runtime directories, runs the image's setuid-root
/// `coding-proc-unmask` helper (which detaches the runtime's masked `/proc` submounts; kernel
/// 6.18 `mount_too_revealing()` otherwise refuses every user-namespace proc mount), then starts
/// rootless Docker/buildkit when the image carries them and holds the container alive until the
/// Pod is deleted.
pub const DEV_CONTAINER_KEEPALIVE_SCRIPT: &str = "printf 'export PATH=%s\\n' \"$PATH\" > \"$HOME/.profile\"; printf 'export PATH=%s\\n' \"$PATH\" > \"$HOME/.bashrc\"; printf '[safe]\\n\\tdirectory = /workspace\\n' > \"$HOME/.gitconfig\"; mkdir -p /tmp/run /tmp/.docker /tmp/run/docker/libnetwork; if [ -x /usr/local/libexec/coding-proc-unmask ]; then /usr/local/libexec/coding-proc-unmask >/tmp/proc-unmask.log 2>&1 || true; fi; if command -v dockerd-rootless.sh >/dev/null 2>&1; then dockerd-rootless.sh >/tmp/rootless-docker.log 2>&1 & fi; if command -v buildkitd-rootless >/dev/null 2>&1; then buildkitd-rootless >/tmp/buildkitd.log 2>&1 & fi; trap 'exit 0' TERM INT; while true; do sleep 3600 & wait $!; done";
/// Deployment ceiling for a dev container's CPU (inside the `coding-runs` `LimitRange`).
pub const DEV_CONTAINER_MAX_CPU: u32 = 6;
/// Deployment ceiling for a dev container's memory in MiB (the `coding-runs` `LimitRange`).
pub const DEV_CONTAINER_MAX_MEMORY_MI: u32 = 12_288;
/// Deployment ceiling for a dev container's writable disk in GiB.
pub const DEV_CONTAINER_MAX_DISK_GI: u32 = 100;
/// Idle bound: a dev container with no activity for 24 hours is reaped.
pub const DEV_CONTAINER_IDLE_SECONDS: i64 = 86_400;
/// Maximum lifetime: a dev container is reaped after 7 days from start.
pub const DEV_CONTAINER_MAX_LIFETIME_SECONDS: i64 = 604_800;

/// Runtime settings a dev-container Pod inherits from the deployment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevContainerPodSettings {
    /// Namespace the Pod is created in (`CODING_RUNS_NAMESPACE`).
    pub namespace: String,
    /// Kata `RuntimeClass` for the dev container.
    pub runtime_class: String,
    /// Image pull secret name (`None` only for a public image).
    pub pull_secret: Option<String>,
    /// Deployment egress proxy for plain HTTP package egress, when configured.
    pub http_proxy: Option<String>,
    /// Deployment egress proxy for HTTPS package egress, when configured.
    pub https_proxy: Option<String>,
    /// Hosts that bypass the deployment proxy, when configured.
    pub no_proxy: Option<String>,
}

/// Everything one dev-container Pod manifest needs from the request and the resolved spec.
#[derive(Clone, Debug)]
pub struct DevContainerPodInput<'a> {
    /// Dev-environment record id (also the Pod label value).
    pub dev_env_id: &'a str,
    /// Tenant owning the workspace.
    pub tenant: &'a str,
    /// Workspace the container is bound to.
    pub workspace_id: &'a str,
    /// Workspace revision the checkout is pinned to.
    pub revision: i64,
    /// Digest-pinned image from the resolved spec.
    pub image: &'a str,
    /// CPU request/limit from the resolved spec.
    pub cpu: u32,
    /// Memory request/limit in MiB from the resolved spec.
    pub memory_mi: u32,
    /// Writable workspace volume cap in GiB from the resolved spec.
    pub disk_gi: u32,
    /// Non-secret environment entries from the resolved spec.
    pub env: &'a [EnvVar],
    /// Unix-seconds creation time.
    pub created_at: u64,
    /// Unix-seconds hard lifetime deadline (`created_at + 7 days`).
    pub max_expires_at: i64,
}

/// Deterministic Pod name for one dev environment (`coding-dev-<id>`), at most 63 characters.
#[must_use]
pub fn dev_container_pod_name(dev_env_id: &str) -> String {
    let mut slug = String::with_capacity(dev_env_id.len());
    for character in dev_env_id.chars() {
        if character.is_ascii_alphanumeric() {
            slug.push(character.to_ascii_lowercase());
        } else {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches('-');
    let name = if slug.is_empty() {
        format!("coding-dev-{:08x}", fnv1a(dev_env_id.as_bytes()))
    } else {
        format!("coding-dev-{slug}")
    };
    if name.len() <= 63 {
        return name;
    }
    let hash = fnv1a(name.as_bytes()) & 0xffff_ffff;
    let head: String = name.chars().take(48).collect();
    format!("{}-{hash:08x}", head.trim_end_matches('-'))
}

/// Resource requests/limits for a dev container from the resolved spec, inside the ceilings.
#[must_use]
pub fn dev_container_resources(cpu: u32, memory_mi: u32) -> Value {
    let cpu = cpu.to_string();
    let memory = format!("{memory_mi}Mi");
    json!({
        "requests": { "cpu": cpu, "memory": memory },
        "limits": { "cpu": cpu, "memory": memory },
    })
}

/// The Pod manifest for one workspace-bound dev container.
///
/// The Pod runs in the dedicated dev namespace (`CODING_DEV_NAMESPACE`) inside the kata VM:
/// non-root, read-only root filesystem, no service-account token, no host mounts and only two
/// bounded `emptyDir` volumes (`/workspace` and `/tmp`). It carries exactly `SETUID`, `SETGID`,
/// `DAC_OVERRIDE` and `SYS_ADMIN` (with privilege escalation allowed for the setuid
/// `newuidmap`/`newgidmap` helpers and the setuid `coding-proc-unmask` helper): the kata guest
/// kernel 6.18.28 needs all four for rootlesskit's successor-ID mapping and for detaching the
/// runtime's masked `/proc` submounts so rootless Docker and `BuildKit` can start build
/// containers; every other capability is dropped and the Pod is not privileged. No credential
/// of any kind is placed in the Pod: the environment holds fixed non-secret values, the
/// build-output defaults below, the resolved spec's validated non-secret entries and the
/// deployment proxy when one is configured.
///
/// The container always starts with `workingDir` `/workspace`: the workspace `emptyDir` mount
/// root exists at container start, while the checkout (and any subdirectory a spec `workdir`
/// names) is materialised only after the Pod is `Running`. A `workingDir` under a subdirectory
/// that does not exist yet makes the kata shim refuse to start the container (`ENOENT`); every
/// exec, service and gate resolves the spec `workdir` per command instead.
///
/// Build-output defaults: `CARGO_TARGET_DIR` and `PYTHONDONTWRITEBYTECODE` are set unless the
/// resolved spec's `env` names the variable itself. `dev_env.sync` archives everything under
/// `/workspace` except `.git`, so a cache a toolchain writes into the checkout by default would
/// otherwise surface as added files; both defaults point at the `/tmp` scratch volume instead.
#[allow(clippy::too_many_lines)] // reason: one declarative Pod manifest literal.
#[must_use]
pub fn dev_container_pod_manifest(
    settings: &DevContainerPodSettings,
    input: &DevContainerPodInput<'_>,
) -> Value {
    let name = dev_container_pod_name(input.dev_env_id);
    let mut env = vec![
        json!({ "name": "HOME", "value": "/tmp" }),
        json!({ "name": "XDG_RUNTIME_DIR", "value": "/tmp/run" }),
        json!({ "name": "DOCKER_CONFIG", "value": "/tmp/.docker" }),
        json!({ "name": "DOCKER_HOST", "value": "unix:///tmp/run/docker.sock" }),
        json!({ "name": "CODING_ROOTLESS_DOCKER", "value": "1" }),
        json!({ "name": "CODING_DEV_ENV_ID", "value": input.dev_env_id }),
        json!({ "name": "CODING_WORKSPACE_ROOT", "value": DEV_CONTAINER_WORKSPACE_ROOT }),
    ];
    for (name, value) in [
        ("CARGO_TARGET_DIR", DEV_CONTAINER_CARGO_TARGET_DIR),
        (
            "PYTHONDONTWRITEBYTECODE",
            DEV_CONTAINER_PYTHONDONTWRITEBYTECODE,
        ),
    ] {
        if !input.env.iter().any(|entry| entry.name == name) {
            env.push(json!({ "name": name, "value": value }));
        }
    }
    for entry in input.env {
        env.push(json!({ "name": entry.name, "value": entry.value }));
    }
    if let Some(proxy) = settings.http_proxy.as_deref() {
        env.push(json!({ "name": "HTTP_PROXY", "value": proxy }));
        env.push(json!({ "name": "http_proxy", "value": proxy }));
    }
    if let Some(proxy) = settings.https_proxy.as_deref() {
        env.push(json!({ "name": "HTTPS_PROXY", "value": proxy }));
        env.push(json!({ "name": "https_proxy", "value": proxy }));
    }
    if let Some(no_proxy) = settings.no_proxy.as_deref() {
        env.push(json!({ "name": "NO_PROXY", "value": no_proxy }));
        env.push(json!({ "name": "no_proxy", "value": no_proxy }));
    }
    let reap_at = u64::try_from(input.max_expires_at).unwrap_or(input.created_at);
    json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "namespace": settings.namespace,
            "labels": {
                (DEV_CONTAINER_LABEL): input.dev_env_id,
                "coding.io/role": DEV_CONTAINER_ROLE,
            },
            "annotations": {
                (CREATED_AT_ANNOTATION): input.created_at.to_string(),
                (REAP_AT_ANNOTATION): reap_at.to_string(),
                "coding.io/tenant": input.tenant,
                "coding.io/workspace": input.workspace_id,
                "coding.io/revision": input.revision.to_string(),
                "coding.io/kind": DEV_CONTAINER_ROLE,
                "coding.io/rootless-docker": "true",
                "coding.io/idle-timeout-seconds": DEV_CONTAINER_IDLE_SECONDS.to_string(),
                "coding.io/max-lifetime-seconds": DEV_CONTAINER_MAX_LIFETIME_SECONDS.to_string(),
            },
        },
        "spec": {
            "runtimeClassName": settings.runtime_class,
            "restartPolicy": "Never",
            "terminationGracePeriodSeconds": 10,
            "automountServiceAccountToken": false,
            "enableServiceLinks": false,
            "imagePullSecrets": pull_secrets_json(settings.pull_secret.as_deref()),
            "securityContext": {
                "runAsNonRoot": true,
                "runAsUser": RUN_AS_ID,
                "runAsGroup": RUN_AS_ID,
                "fsGroup": RUN_AS_ID,
                "seccompProfile": { "type": "RuntimeDefault" },
            },
            "containers": [{
                "name": "dev",
                "image": input.image,
                "command": ["/bin/sh", "-c", DEV_CONTAINER_KEEPALIVE_SCRIPT],
                "workingDir": DEV_CONTAINER_WORKSPACE_ROOT,
                "env": env,
                "resources": dev_container_resources(input.cpu, input.memory_mi),
                "securityContext": {
                    "runAsNonRoot": true,
                    "runAsUser": RUN_AS_ID,
                    "runAsGroup": RUN_AS_ID,
                    // rootlesskit's setuid `newuidmap` needs CAP_SETUID/CAP_SETGID, and on the
                    // kata guest kernel 6.18.28 the uid_map write also needs CAP_DAC_OVERRIDE
                    // and CAP_SYS_ADMIN; the setuid `coding-proc-unmask` helper uses
                    // CAP_SYS_ADMIN to detach the runtime's masked /proc submounts. A
                    // Restricted-PSS pod has an empty bounding set at all. The Pod stays
                    // non-privileged.
                    "allowPrivilegeEscalation": true,
                    "readOnlyRootFilesystem": true,
                    "capabilities": { "drop": ["ALL"], "add": ["SETUID", "SETGID", "DAC_OVERRIDE", "SYS_ADMIN"] },
                    "seccompProfile": { "type": "RuntimeDefault" },
                },
                "volumeMounts": [
                    { "name": "workspace", "mountPath": DEV_CONTAINER_WORKSPACE_ROOT },
                    { "name": "scratch", "mountPath": "/tmp" },
                ],
            }],
            "volumes": [
                {
                    "name": "workspace",
                    "emptyDir": { "sizeLimit": format!("{}Gi", input.disk_gi) },
                },
                {
                    "name": "scratch",
                    "emptyDir": { "sizeLimit": dev_container_scratch_size_limit(input.disk_gi) },
                },
            ],
        },
    })
}

/// The first container's terminated exit code, when the API published one. A Pod that just
/// flipped to `Succeeded` may not carry `containerStatuses` yet, so this is an `Option`.
fn success_exit_code(status: &Value) -> Option<i32> {
    let exit_code = status["containerStatuses"][0]["state"]["terminated"]["exitCode"].as_i64()?;
    i32::try_from(exit_code).ok()
}

/// The reason a failed Pod should report: the Pod's own reason first, then the first
/// terminated container's reason and exit code.
/// Why a Pod that is neither Running nor terminal cannot start, if the reason is one that will
/// not resolve on its own.
///
/// `ImagePullBackOff` is included on purpose: the runner image is pinned by digest, so a registry
/// that cannot serve it is a configuration or availability problem, not a slow pull to wait out.
/// A plain `ContainerCreating` is not a reason and stays `Pending`.
fn waiting_reason(status: &Value) -> Option<String> {
    if let Some(containers) = status["containerStatuses"].as_array() {
        for container in containers {
            let waiting = &container["state"]["waiting"];
            let Some(reason) = waiting["reason"]
                .as_str()
                .filter(|reason| !reason.is_empty())
            else {
                continue;
            };
            if !matches!(
                reason,
                "ErrImagePull"
                    | "ImagePullBackOff"
                    | "InvalidImageName"
                    | "CreateContainerConfigError"
                    | "CreateContainerError"
                    | "RunContainerError"
                    | "CrashLoopBackOff"
            ) {
                continue;
            }
            let message = waiting["message"].as_str().unwrap_or_default();
            return Some(if message.is_empty() {
                reason.to_owned()
            } else {
                format!("{reason}: {message}")
            });
        }
    }
    if let Some(conditions) = status["conditions"].as_array() {
        for condition in conditions {
            if condition["type"].as_str() == Some("PodScheduled")
                && condition["status"].as_str() == Some("False")
                && condition["reason"].as_str() == Some("Unschedulable")
            {
                let message = condition["message"].as_str().unwrap_or_default();
                return Some(if message.is_empty() {
                    "Unschedulable".to_owned()
                } else {
                    format!("Unschedulable: {message}")
                });
            }
        }
    }
    None
}

fn failure_reason(status: &Value) -> String {
    if let Some(reason) = status["reason"]
        .as_str()
        .filter(|reason| !reason.is_empty())
    {
        return reason.to_owned();
    }
    if let Some(containers) = status["containerStatuses"].as_array() {
        for container in containers {
            let terminated = &container["state"]["terminated"];
            let reason = terminated["reason"]
                .as_str()
                .filter(|reason| !reason.is_empty());
            let exit_code = terminated["exitCode"].as_i64();
            match (reason, exit_code) {
                (Some(reason), Some(code)) => return format!("{reason} (exit {code})"),
                (Some(reason), None) => return reason.to_owned(),
                (None, Some(code)) => return format!("exit {code}"),
                (None, None) => {}
            }
        }
    }
    "failed".to_owned()
}

/// Capture the last status of a failed Pod: its reason, the terminated container's reason, exit
/// code and times, every condition, the node and the Pod UID.
fn pod_failure(pod: &Value) -> PodFailure {
    let status = &pod["status"];
    let mut terminated_reason = None;
    let mut terminated_message = None;
    let mut exit_code = None;
    let mut started_at = None;
    let mut finished_at = None;
    let mut container = None;
    if let Some(containers) = status["containerStatuses"].as_array() {
        for entry in containers {
            let terminated = &entry["state"]["terminated"];
            if terminated.is_null() {
                continue;
            }
            container = non_empty_str(&entry["name"]);
            terminated_reason = non_empty_str(&terminated["reason"]);
            terminated_message = non_empty_str(&terminated["message"]);
            exit_code = terminated["exitCode"]
                .as_i64()
                .and_then(|code| i32::try_from(code).ok());
            started_at = non_empty_str(&terminated["startedAt"]);
            finished_at = non_empty_str(&terminated["finishedAt"]);
            break;
        }
    }
    let conditions =
        status["conditions"]
            .as_array()
            .map_or_else(Vec::<PodCondition>::new, |entries| {
                entries
                    .iter()
                    .filter_map(|entry| {
                        let kind = non_empty_str(&entry["type"])?;
                        let status = non_empty_str(&entry["status"])?;
                        Some(PodCondition {
                            kind,
                            status,
                            reason: non_empty_str(&entry["reason"]),
                            message: non_empty_str(&entry["message"]),
                        })
                    })
                    .collect()
            });
    PodFailure {
        reason: failure_reason(status),
        status_reason: non_empty_str(&status["reason"]),
        message: non_empty_str(&status["message"]),
        terminated_reason,
        terminated_message,
        exit_code,
        started_at,
        finished_at,
        container,
        conditions,
        node_name: non_empty_str(&pod["spec"]["nodeName"]),
        pod_uid: non_empty_str(&pod["metadata"]["uid"]),
    }
}

fn non_empty_str(value: &Value) -> Option<String> {
    value
        .as_str()
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

/// Decode the streamed body and guarantee the result never exceeds `byte_cap`. Lossy UTF-8
/// decoding can expand invalid bytes, so the cap is enforced again after decoding — and the
/// **tail** is what survives, because the runner's verdict is the last line it writes.
fn bounded_log_cap(body: &[u8], truncated: bool, byte_cap: usize) -> String {
    let text = String::from_utf8_lossy(body).into_owned();
    if !truncated && text.len() <= byte_cap {
        return text;
    }
    let keep = byte_cap.saturating_sub(LOG_TRUNCATION_MARKER.len());
    let start = text.len().saturating_sub(keep);
    // Drop the line the cut went through: without its beginning, `NAME=` for example, the
    // redaction does not recognise a secret in the rest of it.
    let start = text.as_bytes()[start..]
        .iter()
        .position(|byte| *byte == b'\n')
        .map_or(text.len(), |newline| start + newline + 1);
    let mut out = String::with_capacity(LOG_TRUNCATION_MARKER.len() + text.len() - start);
    out.push_str(LOG_TRUNCATION_MARKER);
    out.push_str(&text[start..]);
    out
}

/// A Kubernetes label value: non-empty, at most 63 characters of `[A-Za-z0-9._-]`.
fn is_label_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
}

/// A stable 64-bit hash for name truncation. Not a security boundary — only a collision
/// suffix so two long job ids cannot silently share a Pod name.
fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn capped(body: String) -> String {
    const CAP: usize = 500;
    if body.len() <= CAP {
        return body;
    }
    let mut end = CAP;
    while !body.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &body[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_fingerprint_is_stable_and_ignores_retry_volatile_fields() {
        let spec = json!({
            "job_id": "job-1",
            "tenant_id": "tenant-1",
            "kind": "build",
            "attempt": 1,
            "deadline_seconds": 300,
            "input": {
                "sources": [{
                    "kind": "upload",
                    "id": "up-1",
                    "url": "https://coding.example.com/api/sources/up-1/blob",
                    "token": "secret-token-1",
                    "sha256": "aaa",
                }]
            },
            "files_upload": {
                "url": "https://coding.example.com/api/jobs/files/upload",
                "token": "files-token-1",
            },
        });
        let first = spec_fingerprint(JobKind::Build, &spec);
        let mut retried = spec.clone();
        retried["attempt"] = json!(2);
        retried["input"]["sources"][0]["id"] = json!("up-2");
        retried["input"]["sources"][0]["url"] =
            json!("https://coding.example.com/api/sources/up-2/blob");
        retried["input"]["sources"][0]["token"] = json!("secret-token-2");
        retried["input"]["sources"][0]["sha256"] = json!("bbb");
        retried["files_upload"]["token"] = json!("files-token-2");
        assert_eq!(first, spec_fingerprint(JobKind::Build, &retried));
    }

    #[test]
    fn spec_fingerprint_changes_with_kind_or_spec() {
        let spec = json!({
            "job_id": "job-1",
            "tenant_id": "tenant-1",
            "kind": "build",
            "input": { "command": ["cargo", "test"] },
        });
        let base = spec_fingerprint(JobKind::Build, &spec);
        assert_ne!(base, spec_fingerprint(JobKind::Lint, &spec));
        let mut changed = spec.clone();
        changed["input"]["command"] = json!(["cargo", "check"]);
        assert_ne!(base, spec_fingerprint(JobKind::Build, &changed));
    }

    /// The dry pre-publish probe must fingerprint a retry spec the same way attempt 1 did: a
    /// published upload source normalizes to its `kind`, while an unprepared workspace source
    /// would not — so the probe replaces it with the upload placeholder.
    #[test]
    fn spec_fingerprint_treats_a_published_upload_source_like_its_placeholder() {
        let published = json!({
            "job_id": "job-1",
            "tenant_id": "tenant-1",
            "kind": "check",
            "attempt": 2,
            "input": { "source": {
                "kind": "upload",
                "id": "11111111-1111-4111-8111-111111111111",
                "url": "http://api.test/api/sources/11111111-1111-4111-8111-111111111111/blob",
                "token": "minted-for-attempt-1",
                "sha256": "abc",
            }},
            "deadline_seconds": 30,
        });
        let dry = json!({
            "job_id": "job-1",
            "tenant_id": "tenant-1",
            "kind": "check",
            "attempt": 1,
            "input": { "source": { "kind": "upload" } },
            "deadline_seconds": 30,
        });
        assert_eq!(
            spec_fingerprint(JobKind::Check, &published),
            spec_fingerprint(JobKind::Check, &dry)
        );
        let workspace = json!({
            "job_id": "job-1",
            "tenant_id": "tenant-1",
            "kind": "check",
            "input": { "source": { "kind": "workspace", "id": "ws-1", "revision": 3 } },
            "deadline_seconds": 30,
        });
        assert_ne!(
            spec_fingerprint(JobKind::Check, &published),
            spec_fingerprint(JobKind::Check, &workspace)
        );
    }

    /// `coding-runs` carries a `LimitRange` of at most 6 CPU / 20Gi per container. A value above it
    /// is accepted by the API and then refused when the Pod is created — a job that can never run,
    /// and the failure surfaces as `sandbox_error` rather than as anything about the code. Pin the
    /// table against that ceiling here so a future bump fails in review and not in production.
    #[test]
    fn every_kind_fits_the_coding_runs_limit_range() {
        fn millicores(raw: &str) -> i64 {
            match raw.strip_suffix('m') {
                Some(value) => value.parse().expect("millicores"),
                None => raw.parse::<i64>().expect("cores") * 1000,
            }
        }
        fn mebibytes(raw: &str) -> i64 {
            match raw.strip_suffix("Mi") {
                Some(value) => value.parse::<i64>().expect("MiB"),
                None => match raw.strip_suffix("Gi") {
                    Some(value) => value.parse::<i64>().expect("GiB") * 1024,
                    None => panic!("{raw:?} is not a memory quantity"),
                },
            }
        }

        for kind in [JobKind::Test, JobKind::Build, JobKind::Lint, JobKind::Check] {
            let resources = resources_for(kind);
            let request_cpu =
                millicores(resources["requests"]["cpu"].as_str().expect("request cpu"));
            let limit_cpu = millicores(resources["limits"]["cpu"].as_str().expect("limit cpu"));
            let request_memory = mebibytes(
                resources["requests"]["memory"]
                    .as_str()
                    .expect("request memory"),
            );
            let limit_memory = mebibytes(
                resources["limits"]["memory"]
                    .as_str()
                    .expect("limit memory"),
            );

            assert!(
                request_cpu <= limit_cpu,
                "{kind:?}: a request above the limit"
            );
            assert!(
                request_memory <= limit_memory,
                "{kind:?}: a memory request above the limit"
            );
            assert!(
                limit_cpu <= 6_000,
                "{kind:?}: {limit_cpu}m is over the 6 CPU LimitRange ceiling"
            );
            assert!(
                limit_memory <= 20 * 1024,
                "{kind:?}: {limit_memory}Mi is over the 20Gi LimitRange ceiling"
            );
        }
    }

    /// `lint` and `analyze` are compile-sized jobs: both run `clippy` over the whole workspace,
    /// generated code included, and `agent`'s lint plan peaks at ~6.1 GiB. Pin the tier so a
    /// future refactor cannot quietly return them to the 6 GiB Pod the small kata VM OOM-kills.
    #[test]
    fn lint_and_analyze_get_the_large_tier_memory() {
        for kind in [JobKind::Lint, JobKind::Analyze] {
            let resources = resources_for(kind);
            assert_eq!(resources["requests"]["memory"], "2Gi");
            assert_eq!(resources["limits"]["cpu"], "4");
        }
        // The compile tier and lint share the 19 GiB limit: measured OOM at 7 GiB (lint), 10 GiB
        // (test) and guest death at 16 GiB (build) on the conveyor tree, 2026-12-29.
        assert_eq!(
            resources_for(JobKind::Analyze)["limits"]["memory"],
            "19456Mi"
        );
        assert_eq!(resources_for(JobKind::Lint)["limits"]["memory"], "19456Mi");
        // The single-tool kinds stay where they were.
        assert_eq!(resources_for(JobKind::Scan)["limits"]["memory"], "2048Mi");
    }

    #[test]
    fn a_short_log_is_returned_unchanged() {
        let text = "line one\n{\"coding_result\":{\"status\":\"succeeded\"}}\n";
        assert_eq!(bounded_log_cap(text.as_bytes(), false, LOG_BYTE_CAP), text);
    }

    /// The runner writes its verdict LAST. A log read that keeps the head drops it, and the job
    /// then answers "succeeded" with no result at all — which a client cannot tell from a pass.
    #[test]
    fn an_oversized_log_keeps_the_tail_where_the_verdict_is() {
        let mut text = String::new();
        while text.len() < LOG_BYTE_CAP * 2 {
            text.push_str("cargo chatter that a human will never read\n");
        }
        text.push_str("{\"coding_result\":{\"status\":\"failed\"}}\n");
        let bounded = bounded_log_cap(text.as_bytes(), false, LOG_BYTE_CAP);
        assert!(bounded.len() <= LOG_BYTE_CAP, "cap {}", bounded.len());
        assert!(bounded.starts_with(LOG_TRUNCATION_MARKER));
        assert!(
            bounded.ends_with("{\"coding_result\":{\"status\":\"failed\"}}\n"),
            "the verdict line survives: …{}",
            &bounded[bounded.len().saturating_sub(120)..]
        );
    }

    #[test]
    fn a_cut_log_starts_with_a_whole_line() {
        let text = format!("API_TOKEN={}\nnext line\n", "s3cr3t".repeat(20));
        let bounded = bounded_log_cap(text.as_bytes(), false, 100);
        assert_eq!(bounded, format!("{LOG_TRUNCATION_MARKER}next line\n"));
        let bounded = bounded_log_cap(b"cr3t\nnext line\n", true, 100);
        assert_eq!(bounded, format!("{LOG_TRUNCATION_MARKER}next line\n"));
    }

    /// The bytes are cut before the redaction, so a cut anywhere in a token must not leave a part
    /// of it behind.
    #[test]
    fn no_cut_leaves_a_part_of_an_installation_token() {
        let parts = ["hEad-1".repeat(6), "pAy_2".repeat(20), "sIg-3".repeat(12)];
        let token = format!("ghs_12345_eyJ{}.{}.{}", parts[0], parts[1], parts[2]);
        let text = format!("before\nuse {token} now\nafter\n");
        for cap in LOG_TRUNCATION_MARKER.len()..=text.len() {
            // The body as it is collected from response chunks of any size.
            let mut body = Vec::new();
            for chunk in text.as_bytes().chunks(cap % 7 + 1) {
                body.extend_from_slice(chunk);
            }
            let log = crate::log_text::redact(&bounded_log_cap(&body, false, cap));
            for part in ["ghs_", "hEad", "pAy", "sIg"] {
                assert!(!log.contains(part), "cap {cap}: {log}");
            }
        }
    }

    #[test]
    fn the_truncation_marker_stays_within_the_cap() {
        let bounded = bounded_log_cap(&vec![b'x'; LOG_BYTE_CAP * 2], true, LOG_BYTE_CAP);
        assert!(bounded.len() <= LOG_BYTE_CAP);
    }

    fn config_with(pairs: &[(&str, &str)]) -> SandboxConfig {
        SandboxConfig::from_lookup(
            |key| {
                pairs
                    .iter()
                    .find(|(name, _)| *name == key)
                    .map(|(_, value)| (*value).to_owned())
            },
            |_| None,
        )
        .expect("a plaintext test configuration")
    }

    fn base_pairs() -> Vec<(&'static str, &'static str)> {
        vec![
            (NAMESPACE_ENV, "coding-runs"),
            (RUNNER_IMAGE_ENV, "example@sha256:abc"),
            (API_URL_ENV, "http://127.0.0.1:1"),
            (TOKEN_ENV, "test-token"),
        ]
    }

    #[test]
    fn cargo_jobs_is_forwarded_to_the_pod_only_when_configured() {
        let spec = serde_json::json!({"input": {"profile": "rust"}});
        let sandbox = Sandbox::new(config_with(&base_pairs())).expect("client");
        let manifest = sandbox
            .pod_manifest("job-1", "tenant", JobKind::Check, &spec)
            .expect("manifest");
        let env = manifest["spec"]["containers"][0]["env"]
            .as_array()
            .expect("env array");
        assert!(env.iter().all(|entry| entry["name"] != CARGO_JOBS_ENV));

        let mut pairs = base_pairs();
        pairs.push((CARGO_JOBS_ENV, "2"));
        let configured = Sandbox::new(config_with(&pairs)).expect("client");
        let manifest = configured
            .pod_manifest("job-2", "tenant", JobKind::Check, &spec)
            .expect("manifest");
        let env = manifest["spec"]["containers"][0]["env"]
            .as_array()
            .expect("env array");
        let entry = env
            .iter()
            .find(|entry| entry["name"] == CARGO_JOBS_ENV)
            .expect("cargo jobs env");
        assert_eq!(entry["value"], "2");

        assert_eq!(cargo_jobs_from_env("1"), Some(1));
        assert_eq!(cargo_jobs_from_env(" 4 "), Some(4));
        assert_eq!(cargo_jobs_from_env("0"), None);
        assert_eq!(cargo_jobs_from_env("9"), None);
        assert_eq!(cargo_jobs_from_env("two"), None);

        let invalid = SandboxConfig::from_lookup(
            |key| {
                base_pairs()
                    .into_iter()
                    .chain([(CARGO_JOBS_ENV, "9")])
                    .find(|(name, _)| *name == key)
                    .map(|(_, value)| value.to_owned())
            },
            |_| None,
        );
        match invalid {
            Err(SandboxError::Invalid { name, .. }) => assert_eq!(name, CARGO_JOBS_ENV),
            other => panic!("an out-of-range count must be refused, got {other:?}"),
        }
    }

    #[test]
    fn multi_source_is_off_unless_the_value_is_affirmative() {
        assert!(flag_from(Some("1")));
        assert!(flag_from(Some("true")));
        assert!(!flag_from(Some("0")));
        assert!(!flag_from(Some("maybe")));
        assert!(!flag_from(None));
    }

    #[test]
    fn every_named_source_profile_is_collected() {
        let spec = serde_json::json!({"input": {"sources": [
            {"name": "target", "profile": "rust", "source": {"kind": "git", "url": "https://x/y"}},
            {"name": "source-1", "profile": "python", "source": {"kind": "git", "url": "https://x/z"}}
        ]}});
        assert_eq!(
            profiles_of_spec(&spec).expect("known profiles"),
            vec![Profile::Rust, Profile::Python]
        );
        // A named source without a profile is a request error, not a default.
        let spec = serde_json::json!({"input": {"sources": [
            {"name": "target", "source": {"kind": "git", "url": "https://x/y"}}
        ]}});
        assert!(profiles_of_spec(&spec).is_err());
        // A single-source job still answers with its job-level profile.
        let spec = serde_json::json!({"input": {"profile": "python"}});
        assert_eq!(
            profiles_of_spec(&spec).expect("known"),
            vec![Profile::Python]
        );
    }

    #[tokio::test]
    async fn a_sources_job_is_refused_before_any_pod_when_the_image_predates_it() {
        let sandbox = Sandbox::new(config_with(&base_pairs())).expect("client");
        let spec = serde_json::json!({"input": {"sources": [
            {"name": "target", "profile": "rust", "source": {"kind": "git", "url": "https://x/y"}}
        ]}});
        match sandbox
            .create_run("job-1", "tenant", JobKind::Check, &spec)
            .await
        {
            Err(SandboxError::SourcesNotEnabled) => {}
            other => panic!("expected SourcesNotEnabled, got {other:?}"),
        }
    }

    /// A worker rolled ahead of its runner image would otherwise fail the job inside the Pod on
    /// `cargo-nextest: not found`, which reads as a failure of the code under test.
    #[tokio::test]
    async fn a_rust_test_job_is_refused_before_any_pod_when_the_image_has_no_nextest() {
        let sandbox = Sandbox::new(config_with(&base_pairs())).expect("client");
        let spec = serde_json::json!({"input": {"profile": "rust"}});
        match sandbox
            .create_run("job-1", "tenant", JobKind::Test, &spec)
            .await
        {
            Err(SandboxError::TestRunnerNotEnabled) => {}
            other => panic!("expected TestRunnerNotEnabled, got {other:?}"),
        }
    }

    /// `check` runs the same nextest suite after lint, so it needs the same pre-Pod gate.
    #[tokio::test]
    async fn a_rust_check_job_is_refused_before_any_pod_when_the_image_has_no_nextest() {
        let sandbox = Sandbox::new(config_with(&base_pairs())).expect("client");
        let spec = serde_json::json!({"input": {"profile": "rust"}});
        match sandbox
            .create_run("job-2", "tenant", JobKind::Check, &spec)
            .await
        {
            Err(SandboxError::TestRunnerNotEnabled) => {}
            other => panic!("expected TestRunnerNotEnabled, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn scan_and_analyze_are_refused_before_any_pod_when_the_image_lacks_them() {
        let sandbox = Sandbox::new(config_with(&base_pairs())).expect("client");
        let spec = serde_json::json!({"input": {"source": {"kind": "git", "url": "https://x/y"}}});
        match sandbox
            .create_run("job-1", "tenant", JobKind::Scan, &spec)
            .await
        {
            Err(SandboxError::ScanNotEnabled) => {}
            other => panic!("expected ScanNotEnabled, got {other:?}"),
        }
        match sandbox
            .create_run("job-2", "tenant", JobKind::Analyze, &spec)
            .await
        {
            Err(SandboxError::AnalyzeNotEnabled) => {}
            other => panic!("expected AnalyzeNotEnabled, got {other:?}"),
        }
    }

    #[test]
    fn contract_capability_is_off_unless_the_flag_is_affirmative() {
        let off = config_with(&base_pairs());
        assert!(!off.contract);
        let mut pairs = base_pairs();
        pairs.push((CONTRACT_ENV, "1"));
        assert!(config_with(&pairs).contract);
        let mut pairs = base_pairs();
        pairs.push((CONTRACT_ENV, "maybe"));
        assert!(!config_with(&pairs).contract);
    }

    #[tokio::test]
    async fn a_contract_job_is_refused_before_any_pod_when_the_image_lacks_it() {
        let spec = serde_json::json!({"input": {
            "source": {"kind": "git", "url": "https://x/y"},
            "contract": {"mode": "check"}
        }});
        let sandbox = Sandbox::new(config_with(&base_pairs())).expect("client");
        match sandbox
            .create_run("job-1", "tenant", JobKind::Contract, &spec)
            .await
        {
            Err(SandboxError::ContractNotEnabled) => {}
            other => panic!("expected ContractNotEnabled, got {other:?}"),
        }
        // With the flag on the gate lets the job through to the API request (which fails on the
        // unreachable test endpoint with a transport error, never the gate error).
        let mut pairs = base_pairs();
        pairs.push((CONTRACT_ENV, "1"));
        let sandbox = Sandbox::new(config_with(&pairs)).expect("client");
        if let Err(SandboxError::ContractNotEnabled) = sandbox
            .create_run("job-2", "tenant", JobKind::Contract, &spec)
            .await
        {
            panic!("the gate must pass when {CONTRACT_ENV}=1");
        }
    }

    #[tokio::test]
    async fn analyze_options_are_refused_before_any_pod_when_the_image_predates_them() {
        let mut pairs = base_pairs();
        pairs.push((ANALYZE_ENV, "1"));
        let sandbox = Sandbox::new(config_with(&pairs)).expect("client");
        let spec = serde_json::json!({"input": {
            "source": {"kind": "git", "url": "https://x/y"},
            "analyze": {"families": ["duplication"], "duplication": {"min_tokens": 50}}
        }});
        match sandbox
            .create_run("job-1", "tenant", JobKind::Analyze, &spec)
            .await
        {
            Err(SandboxError::AnalyzeOptionsNotEnabled) => {}
            other => panic!("expected AnalyzeOptionsNotEnabled, got {other:?}"),
        }
        let plain = serde_json::json!({"input": {
            "source": {"kind": "git", "url": "https://x/y"},
            "analyze": {"families": ["duplication"]}
        }});
        assert!(!analyze_options_requested(&plain));
        assert!(analyze_options_requested(&spec));
        let scoped = serde_json::json!({"input": {"analyze": {"scope": {"include": ["app/**"]}}}});
        assert!(analyze_options_requested(&scoped));
    }

    #[tokio::test]
    async fn analyze_blocks_are_refused_before_any_pod_when_the_image_predates_them() {
        let mut pairs = base_pairs();
        pairs.push((ANALYZE_ENV, "1"));
        pairs.push((ANALYZE_OPTIONS_ENV, "1"));
        let sandbox = Sandbox::new(config_with(&pairs)).expect("client");
        let spec = serde_json::json!({"input": {
            "source": {"kind": "git", "url": "https://x/y"},
            "analyze": {"families": ["duplication"], "duplication": {"granularity": "both"}}
        }});
        match sandbox
            .create_run("job-1", "tenant", JobKind::Analyze, &spec)
            .await
        {
            Err(SandboxError::AnalyzeBlocksNotEnabled) => {}
            other => panic!("expected AnalyzeBlocksNotEnabled, got {other:?}"),
        }
        let symbol_only = serde_json::json!({"input": {
            "source": {"kind": "git", "url": "https://x/y"},
            "analyze": {"families": ["duplication"], "duplication": {"granularity": "symbol"}}
        }});
        assert!(!analyze_blocks_requested(&symbol_only));
        assert!(analyze_blocks_requested(&spec));
        let threshold_only = serde_json::json!({"input": {
            "analyze": {"duplication": {"block_min_tokens": 40}}
        }});
        assert!(analyze_blocks_requested(&threshold_only));
    }

    #[tokio::test]
    async fn input_options_are_refused_before_any_pod_when_the_image_predates_them() {
        let sandbox = Sandbox::new(config_with(&base_pairs())).expect("client");
        let spec = serde_json::json!({"input": {
            "source": {"kind": "git", "url": "https://x/y"},
            "options": {"skip_doc_tests": true}
        }});
        match sandbox
            .create_run("job-1", "tenant", JobKind::Check, &spec)
            .await
        {
            Err(SandboxError::OptionsNotEnabled) => {}
            other => panic!("expected OptionsNotEnabled, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_named_source_profile_the_image_lacks_is_refused_before_any_pod() {
        let mut pairs = base_pairs();
        pairs.push((MULTI_SOURCE_ENV, "1"));
        pairs.push((PROFILES_ENV, "rust"));
        let sandbox = Sandbox::new(config_with(&pairs)).expect("client");
        let spec = serde_json::json!({"input": {"sources": [
            {"name": "target", "profile": "rust", "source": {"kind": "git", "url": "https://x/y"}},
            {"name": "source-1", "profile": "python", "source": {"kind": "git", "url": "https://x/z"}}
        ]}});
        match sandbox
            .create_run("job-1", "tenant", JobKind::Check, &spec)
            .await
        {
            Err(SandboxError::ProfileNotEnabled { requested, .. }) => {
                assert_eq!(requested, "python");
            }
            other => panic!("expected ProfileNotEnabled, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn java_and_csharp_are_refused_before_any_pod_when_the_image_lacks_them() {
        let mut pairs = base_pairs();
        pairs.push((PROFILES_ENV, "rust,java,csharp"));
        let sandbox = Sandbox::new(config_with(&pairs)).expect("client");
        let spec = serde_json::json!({"input": {"profile": "java"}});
        match sandbox
            .create_run("job-1", "tenant", JobKind::Test, &spec)
            .await
        {
            Err(SandboxError::JavaNotEnabled) => {}
            other => panic!("expected JavaNotEnabled, got {other:?}"),
        }
        let spec = serde_json::json!({"input": {"profile": "csharp"}});
        match sandbox
            .create_run("job-2", "tenant", JobKind::Test, &spec)
            .await
        {
            Err(SandboxError::CSharpNotEnabled) => {}
            other => panic!("expected CSharpNotEnabled, got {other:?}"),
        }
    }
}
