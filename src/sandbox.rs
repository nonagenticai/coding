//! The kata sandbox: one plain Pod per job, driven directly against the Kubernetes API.
//!
//! **Client choice.** The surface is five REST calls (`create`, `state`, `logs`, `delete`,
//! `reap`), the credential is already a mounted service-account file, and the workspace's
//! `reqwest` carries it. `kube` + `k8s-openapi` would add a second API client to a lock file
//! several lanes share; conveyor made the same call (`apps/server/src/sandbox.rs`), and this is
//! a deliberate port of it â€” with the sharp edges removed:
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
//! a digest-pinned image, and â€” for an `https://` API â€” without a readable CA. It never falls
//! back to public roots, and it never defaults the namespace to `default`.

use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

use crate::dev_env::EnvVar;
use crate::dev_env_build::BUILDER_IMAGE_ENV;
use crate::domain::{JobKind, Profile};

/// `CODING_RUNS_NAMESPACE`: the namespace runner Pods are created in. Required.
pub const NAMESPACE_ENV: &str = "CODING_RUNS_NAMESPACE";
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
/// Absent or anything but an affirmative value is `false` â€” a typo refuses the job before a Pod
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
/// (the compiled-in `PyPI`â†’crate table). Off unless set, so a worker rolled ahead of its image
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
/// `CODING_KATA_RUNTIME_CLASS_LARGE`: the `RuntimeClass` used for the compile kinds (`build`,
/// `test`, `check`) and `lint`, whose VMs must boot with more memory than the default profile.
/// Absent falls back to [`RUNTIME_CLASS_ENV`], so a deployment that has not been told about the
/// large profile keeps its previous behaviour instead of naming a class the node does not have.
pub const RUNTIME_CLASS_LARGE_ENV: &str = "CODING_KATA_RUNTIME_CLASS_LARGE";
/// `CODING_RUNS_PULL_SECRET`: the imagePullSecret in the runs namespace. The runner image is
/// private, and a Pod created with the default `ServiceAccount` has no pull credential â€” without
/// this the run dies in `ImagePullBackOff`. Empty omits the field (public image).
pub const PULL_SECRET_ENV: &str = "CODING_RUNS_PULL_SECRET";
/// The estate's standard pull-secret name, present in every service namespace.
pub const DEFAULT_PULL_SECRET: &str = "registry-pull-secret";
/// `CODING_RUNNER_CARGO_JOBS`: how many cargo compile jobs (`CARGO_BUILD_JOBS`) one job's runner
/// may run at once, 1..=8. Unset leaves the runner's own default (1). The worker forwards it to
/// the Pod as an env var and the runner reads it in `runner::exec::run_child`; raise it only with
/// the compile tier's memory in mind â€” two rustc jobs share one 10 GiB VM, and `agent-api`
/// codegen alone already peaks at ~6.1 GiB.
pub const CARGO_JOBS_ENV: &str = "CODING_RUNNER_CARGO_JOBS";
/// The compile-job count when `CODING_RUNNER_CARGO_JOBS` is unset (one job at a time).
pub const DEFAULT_CARGO_JOBS: u8 = 1;
/// The largest `CODING_RUNNER_CARGO_JOBS` accepted â€” the guest reports 8 CPUs whatever the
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
/// set** â€” this is a public repository, so no private infrastructure address is baked in here; the
/// deployment supplies it.
pub const SCCACHE_ENDPOINT_ENV: &str = "CODING_SCCACHE_ENDPOINT";
/// `CODING_SCCACHE_REGION`: `MinIO` ignores a region; the AWS SDK does not accept a request without
/// one.
pub const SCCACHE_REGION_ENV: &str = "CODING_SCCACHE_REGION";
/// `CODING_SCCACHE_USE_SSL`: `true` when the endpoint is https.
pub const SCCACHE_USE_SSL_ENV: &str = "CODING_SCCACHE_USE_SSL";
/// `CODING_SCCACHE_KEY_PREFIX`: the base object prefix. Trusted git builds live under `<base>git/`
/// and everything else under `<base>uploads/` â€” two caches that never read each other's objects.
/// The CI runners share the same bucket and write at the root
/// (`.github/workflows/rust-library.yml`).
pub const SCCACHE_KEY_PREFIX_ENV: &str = "CODING_SCCACHE_KEY_PREFIX";
/// `CODING_SCCACHE_SECRET_GIT_RW`: the write credential scoped to the git namespace.
pub const SCCACHE_SECRET_GIT_RW_ENV: &str = "CODING_SCCACHE_SECRET_GIT_RW";
/// `CODING_SCCACHE_SECRET_UPLOADS_RW`: the write credential scoped to the uploads namespace.
pub const SCCACHE_SECRET_UPLOADS_RW_ENV: &str = "CODING_SCCACHE_SECRET_UPLOADS_RW";
/// `CODING_SCCACHE_WRITE_REPOS`: comma-separated repository URLs whose jobs use the **git**
/// namespace, with the write credential. Empty is the safe default: every job uses `uploads/`.
pub const SCCACHE_WRITE_REPOS_ENV: &str = "CODING_SCCACHE_WRITE_REPOS";

/// `MinIO` ignores the region, but the S3 client requires a syntactically valid one.
pub const DEFAULT_SCCACHE_REGION: &str = "us-east-1";
pub const DEFAULT_SCCACHE_SECRET_GIT_RW: &str = "coding-sccache-git-rw";
pub const DEFAULT_SCCACHE_SECRET_UPLOADS_RW: &str = "coding-sccache-uploads-rw";
pub const DEFAULT_SCCACHE_KEY_PREFIX: &str = "coding/";
/// `SANDBOX_API_URL`: overrides the in-cluster API address (tests use a local stub).
pub const API_URL_ENV: &str = "SANDBÏX_API_URL";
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
/// The in-cluster service-account directory.
pub const SERVICE_ACCOUNT_DIR: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
/// The runner spec is passed as an env var; Kubernetes' object cap makes a bigger request
/// unworkable, so it is refused before create.
pub const MAX_SPEC_BYTES: usize = 64 * 1024;
/// The hard cap on a log read. A larger log is truncated with a marker.
pub const LOG_BYUWĞĞTˆ\Ú^™HHMˆ
ˆLÂ‹ËËÈ™\[™YÈHÙÈ™XY]]]È]HØ\
HÙ\Z[›ÛİÜÈHX\šÙ\ŠK‚œXˆÛÛœİÑ×Õ•SĞUSÓ—ÓPT’ÑTˆ	œİˆH—‹‹‹–ÛÙÈ[˜Ø]Y]H]HØ\WˆÂ‹ËËÈÚ]\ˆHÙÈ™XYØ[YH˜XÚÈİ]]]È]HØ\ˆHX\šÙ\ˆ\È™\[™YÈHÙ\Z[‚ˆÖÛ]\İİ\ÙWBœXˆ›ˆÙ×İØ\×İ[˜Ø]Y
ÙÎˆ	œİŠHOˆ›ÛÛÂˆÙËœİ\×İÚ]
Ñ×Õ•SĞUSÓ—ÓPT’ÑTŠBŸB‹ËËÈHØÜ˜]Ú[\Q\˜Ø\ˆH™XY[Û›H›Ûİš[\Ş\İ[H™YYÈÛÛY]Ú\™HÜš]X›K‚‹ËËÈÚP‹›İHÚPˆHØ\™ÛÈ\™Ù]\ˆÙ\È›İš][ˆHÚP‹‚œXˆÛÛœİĞÔUÒÔÒV‘WÓSRUˆ	œİˆHÚHÂ‹ËËÈH›Û‹\›ÛİZYÙÚY]™\H[›™\ˆ›ØÙ\ÜÈ[œÈ\Ë‚œXˆÛÛœİ•S—ĞT×ÒQˆMHMLÌÂ‹ËËÈH\‹\™\]Y\İ[Y[İ]‚œXˆÛÛœİ‘TUQTÕÕSQSÕUˆ\˜][ÛˆH\˜][Û™œ›ÛWÜÙXÜÊL
NÂ‚˜ÛÛœİÕUWÔÕPĞÑQQQˆ	œİˆH”İXØÙYYYÂ˜ÛÛœİÕUWÑRSQˆ	œİˆH‘˜Z[YÂ˜ÛÛœİÕUWÔ•S“’S‘Îˆ	œİˆH”[›š[™ÈÂ‚‹ËËÈÚHHØ[™›ŞØ[Y›İİXØÙYY‚ˆÖÙ\š]™JXYË\Ù\œ›Ü‘\œ›ÜŠWBœXˆ[[HØ[™›Ş\œ›ÜˆÂˆËËÈH™\]Z\™Y[š\›Û›Y[˜\šXX›H\È[œÙ]‚ˆÖÙ\œ›ÜŠÌH\È›İÙ]ŠWBˆZ\ÜÚ[™Ê	‰œİ]XÈİŠKˆËËÈHYš[™Y˜[YHØ[››İ™H\ÙY‚ˆÖÙ\œ›ÜŠÛ˜[Y_H\È[˜[YˆÜ™X\ÛÛŸHŠWBˆ[˜[YÈ˜[YNˆ	‰Üİ]XÈİ‹™X\ÛÛˆİš[™ÈKˆËËÈHÙ\šXÙKXXØÛİ[Ü™Y[X[ÜˆĞHÛİ[›İ™H™XY‚ˆÖÙ\œ›ÜŠœØ[™›ŞÜ™Y[X[ˆÌHŠWBˆÜ™Y[X[
İš[™ÊKˆËËÈHTH™\]Y\İY›İ™XXÚHÙ\™\‹‚ˆÖÙ\œ›ÜŠšİX™\›™]\ÈTNˆÌHŠWBˆ˜[œÜÜ
İš[™ÊKˆËËÈHTH[œİÙ\™YH›Û‹\İXØÙ\ÜÈİ]\Ë‚ˆÖÙ\œ›ÜŠšİX™\›™]\ÈTH™]\›™YÜİ]\ßNˆØ›Ù_HŠWBˆ\HÈİ]\ÎˆLM‹›ÙNˆİš[™ÈKˆËËÈH˜[YYÙÙ\È›İ^\İ‚ˆÖÙ\œ›ÜŠœÙÌßHÙ\È›İ^\İŠWBˆ›İ›İ[™
İš[™ÊKˆËËÈHX[šY™\İ\È[\ØX›H
˜Y˜[YK[œ™XYX›HÜXÊK‚ˆÖÙ\œ›ÜŠ›X[šY™\İˆŞHŠWBˆX[šY™\İ
İš[™ÊKˆËËÈH›ØˆÜXÈ\Èİ™\ˆH[‹\Ú^™HØ\‚ˆÖÙ\œ›ÜŠš›ØˆÜXÈ\ÈÜÚ^™_H]\Ëİ™\ˆHÓPVÔÔP×Ğ–UTßKX]HØ\ŠWBˆÜXÕÛÓ\™ÙHÈÚ^™Nˆ\Ú^™HKˆËËÈ[ˆ^\İ[™ÈÙÚ]H]\›Z[š\İXÈ˜[YH™[Û™ÜÈÈ[›İ\ˆ›Ø‹‚ˆÖÙ\œ›ÜŠœÙÛ˜[YNßHØ\œšY\ÈÛÙ[™Ëš[ËÚ›Ø^Ù›İ[™ßK›İÙ^XİYßHŠWBˆ›Ü™ZYÛ”ÙÂˆ˜[YNˆİš[™Ëˆ^XİYˆİš[™Ëˆ›İ[™ˆÜ[Ûİš[™Ï‹ˆKˆËËÈHÜ™X]H™\ÜÛœÙH˜[YYHÙİ\ˆ[ˆHÛ™HÙH\ÚÙY›Ü‹‚ˆÖÙ\œ›ÜŠTH™]\›™YÙÜ™]\›™YßH›Üˆ›ØˆÙ^XİYßHŠWBˆ›Ü™ZYÛ”Ù˜[YHÈ^XİYˆİš[™Ë™]\›™Yˆİš[™ÈKˆËËÈH›Øˆ\ÚÜÈ›ÜˆH›Ùš[H\ÈÛÜšÙ\‰ÜÈ[›™\ˆ[XYÙHØ\È›İÛÛ™šYİ\™YÈ^Xİ]K‚ˆÖÙ\œ›ÜŠˆœ›Ùš[HÜ™\]Y\İYßH\È›İ[˜X›YÛˆ\ÈÛÜšÙ\ˆ
ÓÑS‘×Ô•S“‘T—Ô“Ñ’STÏ^Ù[˜X›YßJH‚ˆ
WBˆ›Ùš[S›İ[˜X›YÈ™\]Y\İYˆİš[™Ë[˜X›Yˆİš[™ÈKˆËËÈH›ØˆØ\œšY\ÈHÛİ\˜Ù\Ø\İ[™H[›™Y[›™\ˆ[XYÙH™Y]\Èİ\Ü›Üˆ]‚ˆÖÙ\œ›ÜŠˆ\ÈÛÜšÙ\‰ÜÈ[›™\ˆ[XYÙHÙ\È›İ^Xİ]H][K\Ûİ\˜ÙH›ØœÈ
Ù]ÓUSWÔÓÕTÑWÑS•ŸOLHˆÚ[ˆH[XYÙHÙ\ÊH‚ˆ
WBˆÛİ\˜Ù\Ó›İ[˜X›YˆËËÈH›Øˆ\ÚÜÈ›ÜˆH\İ\İ[ˆ[™H[›™Y[›™\ˆ[XYÙH\È›ÈØ\™ÛË[™^\İ‚ˆÖÙ\œ›ÜŠˆ\ÈÛÜšÙ\‰ÜÈ[›™\ˆ[XYÙHÙ\È›İØ\œHØ\™ÛË[™^\İ
Ù]Ó‘VTÕÑS•ŸOLHÚ[ˆ]ˆÙ\ÊNÈH\İ\İ[ˆ[œÈ\İš[˜\šY\È[ˆ\˜[[\ÈÒHÙ\È‚ˆ
WBˆ\İ[›™\“›İ[˜X›YˆËËÈH›Øˆ\ÚÜÈ›ÜˆØØ[˜[™H[›™Y[›™\ˆ[XYÙH\È›ÈØØ[›™\ˆš[˜\šY\Ë‚ˆÖÙ\œ›ÜŠˆ\ÈÛÜšÙ\‰ÜÈ[›™\ˆ[XYÙHÙ\È›İØ\œHHØØ[ˆÛÛÈ
Ù]ÔĞĞS—ÑS•ŸOLHÚ[ˆ]Ù\ÊH‚ˆ
WBˆØØ[“›İ[˜X›YˆËËÈH›Øˆ\ÚÜÈ›Üˆ[˜[^™X[™H[›™Y[›™\ˆ[XYÙH\È›È[˜[^™\œË‚ˆÖÙ\œ›ÜŠˆ\ÈÛÜšÙ\‰ÜÈ[›™\ˆ[XYÙHÙ\È›İØ\œHH[˜[^™\œÈ
Ù]ĞSSV‘WÑS•ŸOLHÚ[ˆ]Ù\ÊH‚ˆ
WBˆ[˜[^™S›İ[˜X›YˆËËÈH›Øˆ\ÚÜÈ›ÜˆÛÛ˜Xİ[™H[›™Y[›™\ˆ[XYÙHÙ\È›İ[\[Y[]‚ˆÖÙ\œ›ÜŠˆ\ÈÛÜšÙ\‰ÜÈ[›™\ˆ[XYÙHÙ\È›İ[\[Y[ÛÛ˜Xİ›ØœÈ
Ù]ĞÓÓ•PÕÑS•ŸOLHˆÚ[ˆ]Ù\ÊH‚ˆ
WBˆÛÛ˜Xİ›İ[˜X›YˆËËÈH›ØˆØ\œšY\È[˜[^™HØÛÜHÜˆ\XØ][ÛˆÜ[ÛœÈ[™H[›™Y[›™\ˆ[XYÙH™Y]\ÂˆËËÈHY]]™H[˜[^™H™\]Y\İšY[Ë‚ˆÖÙ\œ›ÜŠˆ\ÈÛÜšÙ\‰ÜÈ[›™\ˆ[XYÙHÙ\È›İ[™\œİ[™[˜[^™HØÛÜKÙ\XØ][ÛˆÜ[ÛœÈ
Ù]ˆĞSSV‘WÓÔSÓ”×ÑS•ŸOLHÚ[ˆ]Ù\ÊH‚ˆ
WBˆ[˜[^™SÜ[ÛœÓ›İ[˜X›YˆËËÈH›Øˆ\ÚÜÈ›ÜˆTÕİ][Y[X›ØÚÈ\XØ][Ûˆ[™H[›™Y[›™\ˆ[XYÙH™Y]\È]‚ˆÖÙ\œ›ÜŠˆ\ÈÛÜšÙ\‰ÜÈ[›™\ˆ[XYÙHÙ\È›İ[™\œİ[™[˜[^™H›ØÚÈ\XØ][Ûˆ
Ù]ˆĞSSV‘WĞ“ĞÒÔ×ÑS•ŸOLHÚ[ˆ]Ù\ÊH‚ˆ
WBˆ[˜[^™P›ØÚÜÓ›İ[˜X›YˆËËÈH›Øˆ\ÚÜÈ›ÜˆÜ˜]WÛX\[™H[›™Y[›™\ˆ[XYÙHÙ\È›İ[\[Y[]‚ˆÖÙ\œ›ÜŠˆ\ÈÛÜšÙ\‰ÜÈ[›™\ˆ[XYÙHÙ\È›İ[\[Y[Ü˜]WÛX\
Ù]ĞÔUWÓPTÑS•ŸOLHÚ[ˆ]ˆÙ\ÊH‚ˆ
WBˆÜ˜]SX\›İ[˜X›YˆËËÈH›Øˆ\ÚÜÈ›Üˆ\[™[˜ŞWİ\Ü˜YX[™H[›™Y[›™\ˆ[XYÙHÙ\È›İ[\[Y[]‚ˆÖÙ\œ›ÜŠˆ\ÈÛÜšÙ\‰ÜÈ[›™\ˆ[XYÙHÙ\È›İ[\[Y[\[™[˜ŞWİ\Ü˜YH
Ù]ˆÑTS‘SÖWÕTÔQWÑS•ŸOLHÚ[ˆ]Ù\ÊH‚ˆ
WBˆ\[™[˜ŞU\Ü˜YS›İ[˜X›YˆËËÈH›Øˆ\ÚÜÈ›ÜˆØ›ÛX[™H[›™Y[›™\ˆ[XYÙH\È›ÈĞ“ÓHØ][ÙİY\‹‚ˆÖÙ\œ›ÜŠˆ\ÈÛÜšÙ\‰ÜÈ[›™\ˆ[XYÙHÙ\È›İØ\œHHØ›ÛHØØ[›™\ˆ
Ù]ÔĞ“ÓWÑS•ŸOLHÚ[ˆ]ˆÙ\ÊH‚ˆ
WBˆØ›ÛS›İ[˜X›YˆËËÈH›Øˆ\ÚÜÈ›Üˆ[XYÙWÜØØ[˜[™H[›™Y[›™\ˆ[XYÙH\È›È[XYÙHØØ[›™\‹‚ˆÖÙ\œ›ÜŠˆ\ÈÛÜšÙ\‰ÜÈ[›™\ˆ[XYÙHÙ\È›İØ\œHH[XYÙHØØ[›™\ˆ
Ù]ÒSPQÑWÔĞĞS—ÑS•ŸOLHˆÚ[ˆ]Ù\ÊH‚ˆ
WBˆ[XYÙTØØ[“›İ[˜X›YˆËËÈH›Øˆ\ÚÜÈ›Üˆ›Ü›X]ÜˆØÚØ[™H[›™Y[›™\ˆ[XYÙHÙ\È›İ[\[Y[[K‚ˆÖÙ\œ›ÜŠˆ\ÈÛÜšÙ\‰ÜÈ[›™\ˆ[XYÙHÙ\È›İ[\[Y[H]]][™ÈÚ[™È
Ù]ÓUUUWÑS•ŸOLHˆÚ[ˆ]Ù\ÊH‚ˆ
WBˆ]]]S›İ[˜X›YˆËËÈH›Øˆ\ÚÜÈ›ÜˆÛÛ[X[™[™H[›™Y[›™\ˆ[XYÙH™Y]\ÈH›İ[™YÚ[™‚ˆÖÙ\œ›ÜŠˆ\ÈÛÜšÙ\‰ÜÈ[›™\ˆ[XYÙHÙ\È›İ^Xİ]H›İ[™YÛÛ[X[™›ØœÈ
Ù]ĞÓÓSPS‘ÑS•ŸOLHˆÚ[ˆ]Ù\ÊH‚ˆ
WBˆÛÛ[X[™›İ[˜X›YˆËËÈH›ØˆØ\œšY\È[œ]›Ü[ÛœË\İÙš[\˜[™H[›™Y[›™\ˆ[XYÙH™Y]\È]‚ˆÖÙ\œ›ÜŠˆ\ÈÛÜšÙ\‰ÜÈ[›™\ˆ[XYÙHÙ\È›İ[™\œİ[™\İÙš[\ˆ
Ù]ÕTÕÑ’ST—ÑS•ŸOLHˆÚ[ˆ]Ù\ÊH‚ˆ
WBˆ\İš[\“›İ[˜X›YˆËËÈH›ØˆØ\œšY\È[œ]›Ü[ÛœØ[™H[›™Y[›™\ˆ[XYÙH™Y]\ÈHšY[‚ˆÖÙ\œ›ÜŠˆ\ÈÛÜšÙ\‰ÜÈ[›™\ˆ[XYÙHÙ\È›İ[™\œİ[™[œ]›Ü[ÛœÈ
Ù]ÓÔSÓ”×ÑS•ŸOLHÚ[ˆˆ]Ù\ÊH‚ˆ
WBˆÜ[ÛœÓ›İ[˜X›YˆËËÈH˜[YYÛİ\˜ÙHØ\œšY\È›Ûİ[™H[›™Y[›™\ˆ[XYÙH™Y]\È]‚ˆÖÙ\œ›ÜŠˆ\ÈÛÜšÙ\‰ÜÈ[›™\ˆ[XYÙHÙ\È›İ[™\œİ[™H˜[YYÛİ\˜ÙIÜÈ›Ûİ
Ù]ˆÔ“ÓÕ×ÑS•ŸOLHÚ[ˆ]Ù\ÊH‚ˆ
WBˆ›ÛİÓ›İ[˜X›YˆËËÈH›Øˆ\ÚÜÈ›ÜˆHœØ›Ùš[H[™H[›™Y[›™\ˆ[XYÙH\È›È”ÈÛÛÚZ[‹‚ˆÖÙ\œ›ÜŠˆ\ÈÛÜšÙ\‰ÜÈ[›™\ˆ[XYÙHÙ\È›İØ\œHH˜]˜TØÜš\ÛÛÚZ[ˆ
Ù]Ò”×ÑS•ŸOLHˆÚ[ˆ]Ù\ÊH‚ˆ
WBˆœÓ›İ[˜X›YˆËËÈH›Øˆ\ÚÜÈ›ÜˆHÛØ›Ùš[H[™H[›™Y[›™\ˆ[XYÙH\È›ÈÛÈÛÛÚZ[‹‚ˆÖÙ\œ›ÜŠˆ\ÈÛÜšÙ\‰ÜÈ[›™\ˆ[XYÙHÙ\È›İØ\œHHÛÈÛÛÚZ[ˆ
Ù]ÑÓ×ÑS•ŸOLHÚ[ˆ]Ù\ÊH‚ˆ
WBˆÛÓ›İ[˜X›YˆËËÈH›Øˆ\ÚÜÈ›ÜˆHØ›Ùš[H[™H[›™Y[›™\ˆ[XYÙH\È›ÈËĞÊÊÈÛÛÚZ[‹‚ˆÖÙ\œ›ÜŠˆ\ÈÛÜšÙ\‰ÜÈ[›™\ˆ[XYÙHÙ\È›İØ\œHHËĞÊÊÈÛÛÚZ[ˆ
Ù]Ğ×ÑS•ŸOLHÚ[ˆ]ˆÙ\ÊH‚ˆ
WBˆÓ›İ[˜X›YˆËËÈH›Øˆ\ÚÜÈ›ÜˆH˜]˜X›Ùš[H[™H[›™Y[›™\ˆ[XYÙH\È›È˜]˜HÛÛÚZ[‹‚ˆÖÙ\œ›ÜŠˆ\ÈÛÜšÙ\‰ÜÈ[›™\ˆ[XYÙHÙ\È›İØ\œHH˜]˜HÛÛÚZ[ˆ
Ù]ÒUWÑS•ŸOLHÚ[ˆ]ˆÙ\ÊH‚ˆ
WBˆ˜]˜S›İ[˜X›YˆËËÈH›Øˆ\ÚÜÈ›ÜˆHÜÚ\œ›Ùš[H[™H[›™Y[›™\ˆ[XYÙH\È›È“‘UÑË‚ˆÖÙ\œ›ÜŠˆ\ÈÛÜšÙ\‰ÜÈ[›™\ˆ[XYÙHÙ\È›İØ\œHH“‘UÑÈ
Ù]ĞÔÒT”ÑS•ŸOLHÚ[ˆ]Ù\ÊH‚ˆ
WBˆÔÚ\œ›İ[˜X›YˆËËÈH›Øˆ\ÚÜÈ›Üˆ]—Ù[—ØZ[[™›ÈYÙ\İ\[›™YZ[\ˆ[XYÙH\ÈÛÛ™šYİ\™Y‚ˆÖÙ\œ›ÜŠˆ››È]‹Y[ˆZ[\ˆ[XYÙH\ÈÛÛ™šYİ\™Y
Ù]Ğ•RST—ÒSPQÑWÑS•ŸOZ[XYÙPÚLMYÙ\İŠH‚ˆ
WBˆZ[\“›İ[˜X›YŸB‚‹ËËÈHÛÛ\[][Û‹XØXÚHÙ][™ÜÈØ\œšYY[È]™\H[›™\ˆÙ‚‹ËËÂ‹ËËÈÛÈ˜[Y\ÜXÙ\ËÛÈÜš]HY[]Y\ÎˆH\İYÚ]Z[\Ù\È™Yš^™Ú]ØÚ]HÜ™Y[X[‹ËËÈHZ[’SØÛXŞHÛÛ™š[™\ÈÈ]İX™YK[™]™\][™È[ÙH8 %\ØYYÛÜšÚ[™È™Y\È[™‹ËËÈ[›[™Hš[\È8 %\Ù\È™Yš^\ØYËØÚ]]ÈİÛˆÛÛ™š[™YÜ™Y[X[ˆ™Z]\ˆZ[\ˆØ[‚‹ËËÈÜš]HHİ\‰ÜÈİX™YK[™™Z]\ˆ™XYÈHİ\‰ÜÈØš™XİË‚‹ËËÂ‹ËËÈHÜ™Y[X[˜]™[È\ÈHÙXÜ™]Ù^T™Y˜™]™\ˆ\ÈH˜[YH[ˆHÜXËˆHZ\ÜÚ[™ÈÙXÜ™]\Â‹ËËÈ›İ[ˆ\œ›ÜˆH™Y™\™[˜Ù\È\™HÜ[Û˜[ÛÈHÙİ\È[™ÛÛ\[\ÈÚ]İ]HØXÚK‚ˆÖÙ\š]™JÛÛ™KXYË\X[\K\JWBœXˆİXİØXÚPÛÛ™šYÈÂˆXˆXÚÙ]ˆİš[™ËˆXˆ[™Ú[ˆİš[™ËˆXˆ™YÚ[Ûˆİš[™ËˆXˆ\ÙWÜÜÛˆ›ÛÛˆËËÈ˜\ÙH™Yš^[Ø^\È[™[™È[ˆØ‚ˆXˆÙ^WÜ™Yš^ˆİš[™ËˆXˆÙXÜ™]ÙÚ]ÜÎˆİš[™ËˆXˆÙXÜ™]İ\ØY×ÜÎˆİš[™ËˆËËÈ›Ü›X[\ÙY™\ÜÚ]ÜHT“ÈÚÜÙH›ØœÈ\ÙHHÚ]˜[Y\ÜXÙH[™]ÈÜš]HÜ™Y[X[‚ˆXˆÜš]WÜ™\ÜÎˆ™XÏİš[™Ï‹ŸB‚š[\ØXÚPÛÛ™šYÈÂˆËËÈH˜[Y\ÜXÙH[™Ü™Y[X[›ÜˆÛ™H›Øˆ
™Yš^ÙXÜ™]˜[YJX‚ˆ›ˆ˜[Y\ÜXÙJ	œÙ[‹\İYÙÚ]ˆ›ÛÛ
HOˆ
İš[™Ë	œİŠHÂˆYˆ\İYÙÚ]Âˆ
›Ü›X]Jßgit/", self.key_prefix), &self.secret_git_rw)
        } else {
            (
                format!("{}uploads/", self.key_prefix),
                &self.secret_uploads_rw,
            )
        }
    }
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
    /// `CODING_RUNNER_CONTRACT``says so.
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
    /// Whether that image implements the bounded `command` tier. `false` unless
    /// `CODING_RUNNER_COMMAND` says so.
    pub command: bool,
    /// Whether that image understands `input.options.test_filter`. `false` unless
    /// `CODING_RUNNER_TEST_FILTER` says so.
    pub test_filter: bool,
    /// Whether that image understands `input.options`. `false` unless `CODING_RUNNER_OPTIONS`
    /// says so.
    pub options: bool,
    /// Whether that image understands a named source's `root`. `false` unless
    /// `CODING_RUNNER_ROOTSa says so.
    pub roots: bool,
    /// Whether that image carries the JavaScript/TypeScript toolchain. `false` unless
    /// `CODING_RUNNER_JS` says so.
    pub js: bool,
    /// Whether that image carries the Go toolchain. `false` unless `CODING_RUNNER_GO` says so.
    pub go: bool,
    /// Whether that image carries the C/C++ toolchain. `false` unless `CODING_RUNNER_C` says so.
    pub c: bool,
    /// Whether that image carries the Java toolchain. `false` unless `CODING_RUNNER_JAVA``` says so.
    pub java: bool,
    /// Whether that image carries the .NET SDK. `false` unless `CODING_RUNNER_CSHARP` says so.
    pub csharp: bool,
    /// The `RuntimeClass` that selects the kata runtime.
    pub runtime_class: String,
    /// The `RuntimeClass` for compile kinds and `lint`, whose VMs must boot with their tier's
    /// memory. `None` means "use [`Self::runtime_class`]" â€” see [`RUNTIME_CLASS_LARGE_ENV`].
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
            |key| std::env::var(key).ok(),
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
        let get = |key: &str| {
            get(key)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };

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
        // With a bucket set, the endpoint is REQUIRED â€” this repository is public, so it must not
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
                Some(CacheConfig {
                    bucket,
                    endpoint,
                    region: get(SCCACHE_REGION_ENV)
                        .unwrap_or_else(|| DEFAULT_SCCACHE_REGION.to_owned()),
                    use_ssl,
                    key_prefix: prefix,
                    secret_git_rw: get(SCCACHE_SECRET_GIT_RW_ENV)
                        .unwrap_or_else(|| DEFAULT_SCCACHE_SECRET_GIT_RW.to_owned()),
                    secret_uploads_rw: get(SCCACHE_SECRET_UPLOADS_RW_ENV)
                        .unwrap_or_else(|| DEFAULT_SCCACHE_SECRET_UPLOADS_RW.to_owned()),
                    write_repos: repos_from(get(SCCACHE_WRITE_REPOS_ENV).as_deref()),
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
        if let Some(pem) = config.ca_pem.as_deref() {
            let certificate = reqwest::Certificate::from_pem(pem)
                .map_err(|err| SandboxError::Credential(format!("CA PEM: {err}")))?;
            // Trust ONLY the cluster CA. This is the opposite of merging it into a public
            // bundle: an API server is never authenticated against the public web PKI.
            builder = builder.tls_certs_only([certificate]);
        }
        let client = builder
            .build()
            .map_err(|err| SandboxError::Transport(err.to_string()))?;
        Ok(Self { config, client })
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
    /// The compile kinds and `lint` use the large profile when one is configured: their VM has to
    /// **boot** with their memory. Measured on worker3 2026-11-19 â€” kata sizes every VM at
    /// `default_memory` (256 MiB in the small profile) and memory above ~6 GiB is never hot-plugged
    /// into it, so an 8 GiB Pod saw a 162 MiB guest. `lint` belongs here because the gate lints
    /// generated code too, and `agent`'s lint plan peaks at ~6.1 GiB â€” a Pod the small profile
    /// admits and then OOM-kills at the guest's boot size. `default_memory` is a per-ConfigPath`
    /// value, which is why the large profile is a separate handler and `RuntimeClass` rather than a
    /// Pod annotation: the `io.katacontainers.config.hypervisor.default_memory` annotation is
    /// accepted but does not move the boot size on kata 3.31.0.
    fn runtime_class_for(&self, kind: JobKind) -> &str {
        match kind {
            JobKind::Build
            | JobKind::Test
            | JobKind::Check
            | JobKind::Command
            | JobKind::Lint
            | JobKind::Analyze
            | JobKind::DevEnvBuild => self
                .config
                .runtime_class_large
                .as_deref()
                .unwrap_or(&self.config.runtime_class),
            _ => &self.config.runtime_class,
        }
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
        kind: JobKind,
        spec_json: &Value,
    ) -> Result<Value, SandboxError> {
        if !is_label_value(job_id) {
            return Err(SandboxError::Manifest(format!(
                "job id {job_id:?} is not a valid Kubernetes label value"
            )));
        }
        let spec_text = serde_json::to_string(spec_json)
            .map_err(err| SandboxError::Manifest(format!("job spec: {err}")))?;
        if spec_text.len() > MAX_SPEC_BYUTÈÂˆ™]\›ˆ\œŠØ[™›Ş\œ›Ü”ÜXÕÛÓ\™ÙHÂˆÚ^™NˆÜX×İ^›[Š
KˆJNÂˆBˆ]˜[YHHÙ[œÙÛ˜[YJ›Ø—ÚY
NÂˆ]Ü™X]YØ]H[š^Û›İÊ
NÂˆËÈH™X\\ˆ]\İ™]™\ˆ[]HHX[HÛ™È›Ø‹ˆXY[™WÜÙXÛÛ™Ø\ÈH[›™\‰ÜÈİÛ‚ˆËÈÙ[‹][Y[İ]
HÛÜšÙ\ˆÙ]È[Y[İ]MX
NÈHÛXÚÈÛİ™\œÈ[XYÙH[[™Hš[˜[ˆËÈÙÈ™XYˆHÜXÈÚ]İ]Û™H
H\İš^\™JHÙ]È›È[››İ][Ûˆ[™˜[È˜XÚÈÈBˆËÈÛÜšÙ\‰ÜÈYÙHÛXŞK‚ˆ]™X\Ø]HÜX×ÚœÛÛ–È™XY[™WÜÙXÛÛ™È—K˜\×İM

K›X\
XY[™_ÂˆÜ™X]YØ]ˆœØ]\˜][™×ØY
XY[™JBˆœØ]\˜][™×ØY
‘PTÔÓPÒ×ÔÑPÓÓ‘ÊBˆJNÂˆ]]][››İ][ÛœÈHœÛÛˆJÂˆ
Ô‘PUQĞUĞS““ÕUSÓŠNˆÜ™X]YØ]×Üİš[™Ê
Kˆ˜ÛÙ[™Ëš[Ëİ[˜[ˆ[˜[ˆ˜ÛÙ[™Ëš[ËÚÚ[™ˆÚ[™˜\×ÜİŠ
KˆJNÂˆYˆ]ÛÛYJ™X\Ø]
HH™X\Ø]Âˆ[››İ][ÛœÖÔ‘PTĞUĞS““ÕUSÓ—HHœÛÛˆJ™X\Ø]×Üİš[™Ê
JNÂˆB‚ˆËÈHÜXÈ]\İİ^H[–ÌNˆ\İÈ[™™XY\œÈÙˆHX[šY™\İ]™H[Ø^\È›İ[™]\™KˆËÈ[™HØXÚH˜\šXX›\È\™H\[™YY\ˆ]˜]\ˆ[ˆ\›İ[™]ˆHZ[\ˆÙˆËÈØ\œšY\È“ÈÛÛ\[][Û‹XØXÚHÜ™Y[X[[™›È[ÙXÜ™]ˆ]È[XYÙH\ÈX›XÈ[™ˆËÈ]ÈÛ›HØ\Xš[]H\ÈH\‹Z›ØˆÜXÈ
Ûİ\˜ÙHİÛ›ØY
È\˜Ú]™H\ØYÚÙ[œÊK‚ˆ][XYÙHHYˆÚ[™OH›Ø’Ú[™‘]‘[Z[ÂˆÙ[‹˜ÛÛ™šYÂˆ˜Z[\—Ú[XYÙBˆ˜\×Ù\™YŠ
Bˆ›Ú×ÛÜŠØ[™›Ş\œ›ÜZ[\“›İ[˜X›Y
OÂˆH[ÙHÂˆÙ[‹˜ÛÛ™šYËœ[›™\—Ú[XYÙK˜\×ÜİŠ
BˆNÂˆ]]][ˆH™XÈVÚœÛÛˆJÈ›˜[YHˆÓÑS‘×Ò“Ğ—ÔÔPÈ‹˜[YHˆÜX×İ^JWNÂˆYˆÚ[™OH›Ø’Ú[™‘]‘[Z[Âˆ[‹™^[™
Ù[‹˜ØXÚWÙ[ŠÜX×ÚœÛÛŠJNÂˆYˆ]ÛÛYJ›ØœÊHHÙ[‹˜ÛÛ™šYË˜Ø\™Û×Ú›ØœÈÂˆ[‹œ\Ú
œÛÛˆJÈ›˜[YHˆĞT‘Ó×Ò“Ğ”×ÑS•‹˜[YHˆ›ØœË×Üİš[™Ê
HJJNÂˆBˆB‚ˆ]ÛÛZ[™\—Û˜[YHHYˆÚ[™OH›Ø’Ú[™‘]‘[Z[Âˆ˜Z[\ˆ‚ˆH[ÙHÂˆœ[›™\ˆ‚ˆNÂˆËÈHZ[\ˆ[œÈ›Ûİ\ÜÈZ[Ú][œÚYHHØ]H“Nˆ›Ûİ\ÜÚÚ]	ÜÈ™]İZYX\™YYÂˆËÈĞTÔÑURQĞĞTÔÑUÒQÈX\H[XYÙIÜÈİX›Ü™[˜]HQ˜[™ÙK[™ÛˆHØ]HİY\İˆËÈÙ\›™[‹ŒNŒHZYÛX\Üš]HY][Û˜[H™\]Z\™\ÈĞTÑP×ÓÕ‘T”’QH
ÈÜ[ˆBˆËÈX\[™Èš[JH[™ĞTÔÖT×ĞQRSˆ
YX\İ\™YŒ‹LL‹LNˆÑURQÔÑUÒQ[Û™H˜Z[YÚ]ˆËÈÜ[ˆÙˆZYÛX\˜Z[Yˆ\›Z\ÜÚ[Ûˆ[šYYÈÜš]HÈZYÛX\˜Z[YˆÜ\˜][Ûˆ›İˆËÈ\›Z]YÈY[™ÈÖT×ĞQRSˆXYHH][KRQX\İXØÙYY
KˆH™\İšXİYTÔÈÙ\ÂˆËÈ[ˆ[\H›İ[™[™ÈÙ]ÛÈHZ[\ˆ[œÈ[ˆHYXØ]Y]ˆ˜[Y\ÜXÙHÚ]\ÙBˆËÈ›İ\ˆØ\Xš[]Y\ÈYYİ[›Û‹\›Ûİ™XY[Û›H›Ûİ[™›Èš]š[YÙH™^[Û™BˆËÈ“Kˆ]™\Hİ\ˆ›ØˆÚ[™ÙY\ÈH™\İšXİY›Ùš[H[˜Ú[™ÙY‚ˆ]
[İ×Üš]š[YÙWÙ\ØØ[][Û‹Ø\Xš[]Y\ÊHHYˆÚ[™OH›Ø’Ú[™‘]‘[Z[Âˆ
ˆYKˆœÛÛˆJÂˆ™›ÜˆÈS—Kˆ˜YˆÈ”ÑURQ‹”ÑUÒQ‹‘P×ÓÕ‘T”’QH‹”ÖT×ĞQRSˆ—BˆJKˆ
BˆH[ÙHÂˆ
˜[ÙKœÛÛˆJÈ™›ÜˆÈS—HJJBˆNÂˆ]]]X[šY™\İHœÛÛˆJÂˆ˜\U™\œÚ[ÛˆˆŒH‹ˆšÚ[™ˆ”Ù‹ˆ›Y]Y]HˆÂˆ›˜[YHˆ˜[YKˆ›˜[Y\ÜXÙHˆÙ[‹›˜[Y\ÜXÙWÙ›ÜŠÚ[™
Kˆ›X™[ÈˆÈ˜ÛÙ[™Ëš[ËÚ›Øˆˆ›Ø—ÚYKˆ˜[››İ][ÛœÈˆ[››İ][ÛœËˆKˆœÜXÈˆÂˆœ[[YPÛ\ÜÓ˜[YHˆÙ[‹œ[[YWØÛ\Ü×Ù›ÜŠÚ[™
Kˆœ™\İ\ÛXŞHˆ“™]™\ˆ‹ˆËÈØ[˜Ù[[]\ÈHÙÈH[›™\ˆ™YYÈ\ÈÚ[™İÈÈÜš]H]È™\İ[‚ˆ\›Z[˜][Û‘Ü˜XÙT\š[ÙÙXÛÛ™ÈˆLˆ˜]]Û[İ[Ù\šXÙPXØÛİ[ÚÙ[ˆˆ˜[ÙKˆ™[˜X›TÙ\šXÙS[šÜÈˆ˜[ÙKˆœÙXİ\š]PÛÛ^ˆÂˆœ[\Ó›Û”›ÛİˆYKˆœ[\Õ\Ù\ˆˆ•S—ĞT×ÒQˆœ[\ÑÜ›İ\ˆ•S—ĞT×ÒQˆ™œÑÜ›İ\ˆ•S—ĞT×ÒQˆœÙXÛÛ\›Ùš[HˆÈ\Hˆ”[[YQY˜][ˆKˆKˆ˜ÛÛZ[™\œÈˆŞÂˆ›˜[YHˆÛÛZ[™\—Û˜[YKˆš[XYÙHˆ[XYÙKˆ™[ˆˆ[‹ˆœ™\Ûİ\˜Ù\Èˆ™\Ûİ\˜Ù\×Ù›ÜŠÚ[™
KˆœÙXİ\š]PÛÛ^ˆÂˆœ[\Ó›Û”›ÛİˆYKˆœ[\Õ\Ù\ˆˆ•S—ĞT×ÒQˆœ[\ÑÜ›İ\ˆ•S—ĞT×ÒQˆ˜[İÔš]š[YÙQ\ØØ[][Ûˆˆ[İ×Üš]š[YÙWÙ\ØØ[][Û‹ˆœ™XYÛ›T›Ûİš[\Ş\İ[HˆYKˆ˜Ø\Xš[]Y\ÈˆØ\Xš[]Y\ËˆœÙXØÛÛ\›Ùš[HˆÈ\Hˆ”[[YQY˜][ˆKˆKˆ›Û[YS[İ[ÈˆŞÈ›˜[YHˆœØÜ˜]Ú‹›[İ[]ˆ‹İ\ˆWKˆWKˆ›Û[Y\ÈˆŞÂˆ›˜[YHˆœØÜ˜]Ú‹ˆ™[\Q\ˆˆÈœÚ^™S[Z]ˆĞÔUÒÔÒV‘WÓSRUKˆWKˆKˆJNÂˆYˆÚ[™OH›Ø’Ú[™‘]‘[Z[ÂˆX[šY™\İÈœÜXÈ—VÈš[XYÙT[ÙXÜ™]È—HBˆ[ÜÙXÜ™]×ÚœÛÛŠÙ[‹˜ÛÛ™šYËœ[ÜÙXÜ™]˜\×Ù\™YŠ
JNÂˆBˆÚÊX[šY™\İ
BˆB‚ˆËËÈHØXÚH[š\›Û›Y[›ÜˆÛ™H›Ø‹Üˆ›İ[™ÈÚ[ˆHØXÚH\È\ØX›Y‚ˆËËÂˆËËÈ]™\H˜[YH\ÈHÛ™H™Ú]X‹İÛÜšÙ›İÜËÜ\İ[Xœ˜\K[[[™XYH\Ù\È›ÜˆHÒHØXÚKˆËËÈÛÈÛ™HØØØXÚHX[XİÙ\™\È›İˆH›Ø‰ÜÈ˜[Y\ÜXÙH8 %Ú]ØÜˆ\ØYËØ8 %XÚY\ÂˆËËÈ›İHØš™Xİ™Yš^[™ÚXÚÜš]HÜ™Y[X[\È™Y™\™[˜ÙY[™H™Y™\™[˜ÙH\ÂˆËËÈÜ[Û˜[ˆYXˆHZ\ÜÚ[™ÈÙXÜ™]X]™\ÈH˜\šXX›H[œÙ][™HZ[[œÈ[˜ØXÚYˆËËÈÚXÚ\ÈHÛ›H˜Z[\™H[ÙHHØ]HX^H]™K‚ˆ›ˆØXÚWÙ[Š	œÙ[‹ÜX×ÚœÛÛˆ	•˜[YJHOˆ™XÏ˜[YOˆÂˆ]ÛÛYJØXÚJHHÙ[‹˜ÛÛ™šYË˜ØXÚK˜\×Ü™YŠ
H[ÙHÂˆ™]\›ˆ™XÎ›™]Ê
NÂˆNÂˆ]
™Yš^ÙXÜ™]
HHØXÚK›˜[Y\ÜXÙJÙ[‹˜ØXÚWİ\İYÙÚ]
ÜX×ÚœÛÛŠJNÂˆ]™Y™\™[˜ÙHH[—Û˜[YNˆ	œİ‹ÙXÜ™]ÚÙ^Nˆ	œİŸÂˆœÛÛˆJÂˆ›˜[YHˆ[—Û˜[YKˆ˜[YQœ›ÛHˆÂˆœÙXÜ™]Ù^T™YˆˆÈ›˜[YHˆÙXÜ™]šÙ^HˆÙXÜ™]ÚÙ^K›Ü[Û˜[ˆYHBˆBˆJBˆNÂˆ]\ÙWÜÜÛHYˆØXÚK\ÙWÜÜÛÈYHˆH[ÙHÈ™˜[ÙHˆNÂˆ™XÈVÂˆœÛÛˆJÈ›˜[YHˆ”•TÕ×ÕÔTTˆ‹˜[YHˆœØØØXÚHˆJKˆœÛÛˆJÈ›˜[YHˆĞT‘Ó×ÒSÔ‘SQS•S‹˜[YHˆŒˆJKˆœÛÛˆJÈ›˜[YHˆ”ĞĞĞPÒWĞ•PÒÑU‹˜[YHˆ	˜ØXÚK˜XÚÙ]JKˆœÛÛˆJÈ›˜[YHˆ”ĞĞĞPÒWÑS‘ÒS•‹˜[YHˆ	˜ØXÚK™[™Ú[JKˆœÛÛˆJÈ›˜[YHˆ”ĞĞĞPÒWÔ‘QÒSÓˆ‹˜[YHˆ	˜ØXÚKœ™YÚ[ÛˆJKˆœÛÛˆJÈ›˜[YHˆ”ĞĞĞPÒWÔÌ×ÕTÑWÔÔÓ‹˜[YHˆ\ÙWÜÜÛJKˆœÛÛˆJÈ›˜[YHˆ”ĞĞĞPÒWÔÌ×ÒÑVWÔ‘Q’V‹˜[YHˆ™Yš^JKˆœÛÛˆJÈ›˜[YHˆ”ĞĞĞPÒWÒQWÕSQSÕU‹˜[YHˆŒˆJKˆœÛÛˆJÈ›˜[YHˆ”ĞĞĞPÒWÓÑÈ‹˜[YHˆØ\›ˆˆJKˆœÛÛˆJÈ›˜[YHˆUÔ×ÑPÌ—ÓQUQUWÑTĞP“Q‹˜[YHˆYHˆJKˆ™Y™\™[˜ÙJUÔ×ĞPĞÑTÔ×ÒÑVWÒQ‹˜XØÙ\Ü×ÚÙ^HŠKˆ™Y™\™[˜ÙJUÔ×ÔÑPÔ‘UĞPĞÑTÔ×ÒÑVH‹œÙXÜ™]ÚÙ^HŠKˆBˆB‚ˆËËÈÚ]\ˆ\È›Øˆ™[Û™ÜÈ[ˆH
Š\İYÚ]
Šˆ˜[Y\ÜXÙK‚ˆËËÂˆËËÈHÙÛ[™ÈHÜš]HÙ^HØ[ˆUÙ\˜š]˜\HØš™XİÈ™YØ\™\ÜÈÙˆİÈØØØXÚH\š]™\È]ÂˆËËÈİÛˆÙ^\ËÛÈHÚ]˜[Y\ÜXÙH\È™\Ù\™Y›Üˆ›ØœÈÚÜÙH]™\HÛİ\˜ÙH\ÈHÚ]™\ÜÚ]ÜBˆËËÈÛˆH[İÛ\İ8 %H™\ÜÚ]ÜHÛÙHØ[››İ[\ˆÚ]İ]\ÚXØÙ\ÜËˆ[][™È[ÙBˆËËÈ
\ØYYÛÜšÚ[™È™Y\Ë[›[™Hš[\ËH›ÜšÉÜÈT“
H\Ù\ÈH\ØYÈ˜[Y\ÜXÙKÚÜÙBˆËËÈÜ™Y[X[Ø[››İÜš]HHÚ]İX™YH][‚ˆ›ˆØXÚWİ\İYÙÚ]
	œÙ[‹ÜX×ÚœÛÛˆ	•˜[YJHOˆ›ÛÛÂˆ]ÛÛYJØXÚJHHÙ[‹˜ÛÛ™šYË˜ØXÚK˜\×Ü™YŠ
H[ÙHÂˆ™]\›ˆ˜[ÙNÂˆNÂˆYˆØXÚKÜš]WÜ™\ÜËš\×Ù[\J
HÂˆ™]\›ˆ˜[ÙNÂˆBˆ]Ûİ\˜Ù\ÈHÛİ\˜ÙWÛØš™XİÊÜX×ÚœÛÛŠNÂˆYˆÛİ\˜Ù\Ëš\×Ù[\J
HÂˆ™]\›ˆ˜[ÙNÂˆBˆÛİ\˜Ù\Ëš]\Š
K˜[
Ûİ\˜Ù_ÂˆÛİ\˜ÙK™Ù]
šÚ[™ŠK˜[™İ[Š˜[YN˜\×ÜİŠHOHÛÛYJ™Ú]ŠBˆ	‰ˆÛİ\˜ÙBˆ™Ù]
\›ŠBˆ˜[™İ[Š˜[YN˜\×ÜİŠBˆš\×ÜÛÛYWØ[™
\›ØXÚKÜš]WÜ™\ÜË˜ÛÛZ[œÊ	››Ü›X[\ÙWÜ™\Ê\›
JJ