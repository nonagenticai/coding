//! Domain types shared by the HTTP API, the store and the worker.
//!
//! Timestamps are RFC 3339 UTC strings produced by Postgres (`to_char`), so the API needs no
//! date crate and `--locked` stays valid.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use crate::job_tier::JobTier;

/// What a job does. Closed set: the worker maps each kind to an allowlisted runner image and
/// command plan, so a request can never name an image or an arbitrary binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum JobKind {
    /// Run the repository's test suite and return normalized results.
    Test,
    /// Run the repository's linters/formatters and return their parsed output.
    Lint,
    /// Compile/build the repository.
    Build,
    /// The pre-commit gate: format, clippy and the test suite, in one Pod and one clone.
    Check,
    /// Execute one bounded, allowlisted argv directly in the Pod (no shell).
    Command,
    /// Trial-evaluate proposed edits against a workspace: apply them to an ephemeral copy, run
    /// the profile's check plan, and return the diff and checks without touching the workspace.
    Evaluate,
    /// Rewrite the tree with its formatter (`cargo fmt` / `ruff format`) and return the changed
    /// files as gzip+base64 in the result; the workspace is not touched by the job itself.
    Format,
    /// Re-resolve the lockfile (`Cargo.lock` via `cargo metadata`, `uv.lock` via `uv lock`) and
    /// return the changed lockfile(s) in the result.
    Lock,
    /// Static analysis families (structure, complexity, dependencies, quality, hunts).
    Analyze,
    /// Dependency/CVE and secret scanning.
    Scan,
    /// Software bill of materials over a source tree.
    Sbom,
    /// Catalog the source tree with syft and scan the SBOM for known vulnerabilities with grype.
    SbomVulns,
    /// Vulnerability scan of a container image reference; needs no source tree.
    ImageScan,
    /// Deliver a bounded tree as a branch and a pull request (worker-side; no Pod).
    GithubOp,
    /// Read PR state/checks/files/comments or post a comment (worker-side; no Pod).
    Github,
    /// Bulk dependency upgrade (replaces coding-repo-jobs).
    DependencyUpgrade,
    /// `PyPI` package -> crate mapping for the rewrite capability.
    CrateMap,
    /// Create a new GitHub repository in an allowlisted organisation (worker-side; no Pod).
    RepoCreate,
    /// Rewrite parity: `OpenAPI` contract diff.
    ParityOpenapi,
    /// Rewrite parity: database schema diff.
    ParitySchema,
    /// Rewrite parity: recorded request/response behaviour diff.
    ParityBehaviour,
    /// Rewrite parity: latency/throughput comparison.
    ParityPerf,
    /// Return a branch's pinned tree: sorted `{path, blob_sha}` entries, capped.
    RepoTree,
    /// Return one file's exact UTF-8 text at a commit, branch or tag ref (resolved to its
    /// commit), with its blob sha and sha256.
    RepoFile,
    /// Deterministic multi-language code graph (`coding.graph/1`) over a source tree
    /// (worker-side; no Pod).
    Graph,
    /// Programmatic UML / architecture diagrams (`coding.diagram/1`) over a source tree
    /// (worker-side; no Pod).
    Diagram,
    /// Architecture artifact bundle (`coding.architecture/1`) over a source tree
    /// (worker-side; no Pod).
    Architecture,
    /// BDD and artifact-anchor traceability (`coding.traceability/1`) over a source tree
    /// (worker-side; no Pod).
    Traceability,
    /// Change impact (`coding.impact/1`) for changed paths over a source tree
    /// (worker-side; no Pod).
    Impact,
    /// Structural redundancy candidates (`coding.redundancy/1`) over a source tree
    /// (worker-side; no Pod).
    Redundancy,
    /// Check a source tree against declared contracts (`coding.contracts/1`); runs in the
    /// runner Pod because it parses untrusted source.
    Contract,
    /// Poll GitHub checks/Actions runs for a commit or pull request to terminal state
    /// (worker-side; no Pod).
    CiWait,
    /// Bug-hunter findings over a source tree (worker-side; no Pod).
    Hunt,
    /// Deterministic audit of closed GitHub work against a source tree (worker-side; no Pod).
    ClosureAudit,
    /// Build one dev-environment Containerfile in a sandboxed builder Pod (rootless `BuildKit`)
    /// and upload the bounded OCI archive to the coding API for service-side registry push.
    DevEnvBuild,
}

impl JobKind {
    /// Stable wire/DB spelling. Kept explicit so the DB and the API cannot drift.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Test => "test",
            Self::Lint => "lint",
            Self::Build => "build",
            Self::Check => "check",
            Self::Command => "command",
            Self::Evaluate => "evaluate",
            Self::Format => "format",
            Self::Lock => "lock",
            Self::Analyze => "analyze",
            Self::Scan => "scan",
            Self::Sbom => "sbom",
            Self::SbomVulns => "sbom_vulns",
            Self::ImageScan => "image_scan",
            Self::GithubOp => "github_op",
            Self::Github => "github",
            Self::DependencyUpgrade => "dependency_upgrade",
            Self::CrateMap => "crate_map",
            Self::RepoCreate => "repo_create",
            Self::ParityOpenapi => "parity_openapi",
            Self::ParitySchema => "parity_schema",
            Self::ParityBehaviour => "parity_behaviour",
            Self::ParityPerf => "parity_perf",
            Self::RepoTree => "repo_tree",
            Self::RepoFile => "repo_file",
            Self::Graph => "graph",
            Self::Diagram => "diagram",
            Self::Architecture => "architecture",
            Self::Traceability => "traceability",
            Self::Impact => "impact",
            Self::Redundancy => "redundancy",
            Self::Contract => "contract",
            Self::CiWait => "ci_wait",
            Self::Hunt => "hunt",
            Self::ClosureAudit => "closure_audit",
            Self::DevEnvBuild => "dev_env_build",
        }
    }

    /// Parse the DB/wire spelling. `None` means a row written by a newer build, not a request
    /// error, so the caller renders it as `503` rather than blaming the client.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "test" => Self::Test,
            "lint" => Self::Lint,
            "build" => Self::Build,
            "check" => Self::Check,
            "command" => Self::Command,
            "evaluate" => Self::Evaluate,
            "format" => Self::Format,
            "lock" => Self::Lock,
            "analyze" => Self::Analyze,
            "scan" => Self::Scan,
            "sbom" => Self::Sbom,
            "sbom_vulns" => Self::SbomVulns,
            "image_scan" => Self::ImageScan,
            "github_op" => Self::GithubOp,
            "github" => Self::Github,
            "dependency_upgrade" => Self::DependencyUpgrade,
            "crate_map" => Self::CrateMap,
            "repo_create" => Self::RepoCreate,
            "parity_openapi" => Self::ParityOpenapi,
            "parity_schema" => Self::ParitySchema,
            "parity_behaviour" => Self::ParityBehaviour,
            "parity_perf" => Self::ParityPerf,
            "repo_tree" => Self::RepoTree,
            "repo_file" => Self::RepoFile,
            "graph" => Self::Graph,
            "diagram" => Self::Diagram,
            "architecture" => Self::Architecture,
            "traceability" => Self::Traceability,
            "impact" => Self::Impact,
            "redundancy" => Self::Redundancy,
            "contract" => Self::Contract,
            "ci_wait" => Self::CiWait,
            "hunt" => Self::Hunt,
            "closure_audit" => Self::ClosureAudit,
            "dev_env_build" => Self::DevEnvBuild,
            _ => return None,
        })
    }
}

/// The toolchain family a job's command plan runs under.
///
/// Closed set, and deliberately not a [`JobKind`]: the estate ruling is that a language is a
/// property of the code under test, not a new kind of job. `Rust` is the default, and the wire
/// shape is kept unchanged for it (see [`JobInput::profile`]) so that a runner image built before
/// profiles existed parses a Rust job exactly as it always did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    /// Cargo: fmt, clippy, build, test.
    #[default]
    Rust,
    /// uv: lock/sync, ruff, ty, pytest.
    Python,
    /// JavaScript/TypeScript: lockfile-selected bun, npm or pnpm scripts.
    Js,
    /// Go: gofmt, go vet, go build, go test.
    Go,
    /// C/C++: clang-format with cmake/ctest or make.
    C,
    /// Java: Maven or Gradle with google-java-format.
    Java,
    /// C#: dotnet build, test and format.
    #[serde(rename = "csharp")]
    CSharp,
}

impl Profile {
    /// Stable wire/DB spelling, for the same reason [`JobKind::as_str`] exists.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Python => "python",
            Self::Js => "js",
            Self::Go => "go",
            Self::C => "c",
            Self::Java => "java",
            Self::CSharp => "csharp",
        }
    }

    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "rust" => Self::Rust,
            "python" => Self::Python,
            "js" => Self::Js,
            "go" => Self::Go,
            "c" => Self::C,
            "java" => Self::Java,
            "csharp" => Self::CSharp,
            _ => return None,
        })
    }

    /// Whether this is the default. Serde uses it to omit the field entirely for Rust jobs.
    #[must_use]
    pub fn is_rust(&self) -> bool {
        matches!(self, Self::Rust)
    }

    /// The files any one of which proves the tree is this profile's, checked by the runner
    /// against the materialised source. A mismatch is reported as `unsupported`, never as a
    /// failing check.
    #[must_use]
    pub fn marker_files(self) -> &'static [&'static str] {
        match self {
            Self::Rust => &["Cargo.toml"],
            Self::Python => &["pyproject.toml"],
            Self::Js => &["package.json", "tsconfig.json"],
            Self::Go => &["go.mod"],
            Self::C => &["CMakeLists.txt", "Makefile"],
            Self::Java => &["pom.xml", "build.gradle", "build.gradle.kts"],
            // Markers starting with a dot name an extension: any root file ending in the
            // extension proves the tree (a C# project is rarely named `*.csproj` literally).
            Self::CSharp => &[".sln", ".csproj"],
        }
    }

    /// Whether this profile has a coverage tool plan and report reader (`coverage.rs`). Every
    /// profile carries one; coverage is refused at validation for any profile that does not.
    #[must_use]
    pub fn supports_coverage(self) -> bool {
        matches!(
            self,
            Self::Rust | Self::Python | Self::Js | Self::Go | Self::C | Self::Java | Self::CSharp
        )
    }

    /// Whether this profile has a bounded test-name lister for `options.list_tests`. C# uses
    /// `dotnet test --list-tests`; JavaScript/TypeScript and Java are listed statically from
    /// their test-file conventions without running a toolchain.
    #[must_use]
    pub fn supports_list_tests(self) -> bool {
        matches!(
            self,
            Self::Rust | Self::Python | Self::Js | Self::Go | Self::C | Self::Java | Self::CSharp
        )
    }

    /// Whether this profile's marker is present at the root of `dir`. A marker written with a
    /// leading dot (`.sln`, `.csproj`) matches any file with that extension at the root; every
    /// other marker is an exact file name.
    #[must_use]
    pub fn has_marker(self, dir: &std::path::Path) -> bool {
        self.marker_files().iter().any(|marker| {
            if let Some(extension) = marker.strip_prefix('.') {
                std::fs::read_dir(dir).is_ok_and(|entries| {
                    entries.flatten().any(|entry| {
                        entry.file_type().is_ok_and(|kind| kind.is_file())
                            && entry.path().extension().is_some_and(|found| {
                                found.to_string_lossy().eq_ignore_ascii_case(extension)
                            })
                    })
                })
            } else {
                dir.join(marker).is_file()
            }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
    /// The runner has no plan for this `(kind, tree)` pair: nothing ran. Never a pass.
    Unsupported,
    /// The job's own deadline was reached; the runner killed the child. Never a pass.
    TimedOut,
}

impl JobStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Unsupported => "unsupported",
            Self::TimedOut => "timed_out",
        }
    }

    #[must_use]
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Cancelled | Self::Unsupported | Self::TimedOut
        )
    }

    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "queued" => Self::Queued,
            "running" => Self::Running,
            "succeeded" => Self::Succeeded,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            "unsupported" => Self::Unsupported,
            "timed_out" => Self::TimedOut,
            _ => return None,
        })
    }
}

/// Maximum total size of an inline source, in bytes of file text. The whole job spec rides in one
/// Pod env var, so the files must leave room for the envelope.
const MAX_INLINE_BYTES: usize = 49_152;

/// How many named sources one job may carry. The unified run the rewrite gate needs is one target
/// plus a handful of pinned sources; the cap bounds the Pod's 8 GiB scratch and its deadline.
pub const MAX_SOURCES: usize = 8;

/// A source name is a path component under `/tmp/sources`: lowercase, a leading letter, no
/// separators. Validating it here keeps a request from naming a path outside that directory.
pub const MAX_SOURCE_NAME_BYTES: usize = 32;

/// Whether a source name is one the runner can materialise as `/tmp/sources/<name>`.
#[must_use]
pub fn valid_source_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SOURCE_NAME_BYTES {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes
        .iter()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

/// How large the serialised input may be. The Pod spec rides in one 64 KiB env var, so the input
/// must leave room for the worker's envelope (job ids, the deadline) *and* the fields the worker
/// adds afterwards (an upload's url/token/sha256, an installation token). Counted on the JSON,
/// not the file text: escaping can make a small tree large.
const MAX_INPUT_JSON_BYTES: usize = 52 * 1024;
/// `evaluate.changes` is applied in the worker and never rides in the Pod env; it is bounded on
/// its own (matching the workspace apply request cap) instead of the 52 KiB transport cap.
const MAX_EVALUATE_CHANGES_BYTES: usize = 8 * 1024 * 1024;

/// How many `input.options.packages` one job may name.
pub const MAX_BUILD_PACKAGES: usize = 32;
/// How many `input.options.features` one job may name.
pub const MAX_BUILD_FEATURES: usize = 32;
/// How many `input.options.test_targets` one job may name.
pub const MAX_TEST_TARGETS: usize = 32;
/// The longest package, feature or test target name accepted.
pub const MAX_BUILD_NAME_BYTES: usize = 128;

/// The longest `input.options.test_filter` accepted.
const MAX_TEST_FILTER_BYTES: usize = 512;
/// The most shards `input.options.partition` may split a suite into.
pub const MAX_TEST_PARTITIONS: u32 = 64;
/// The most concurrent test processes `input.options.test_threads` may ask for. The runner's
/// own default stays lower; a caller raising it accepts the memory cost of its own suite.
pub const MAX_TEST_THREADS: u32 = 8;
/// The most include/exclude globs `input.intelligence` accepts per list.
const MAX_INTELLIGENCE_GLOBS: usize = 64;
/// The most diagrams one `diagram` job may request.
const MAX_INTELLIGENCE_DIAGRAMS: usize = 32;
/// The most caller anchors one `traceability` job may carry.
const MAX_INTELLIGENCE_ANCHORS: usize = 200;
/// The most changed paths one `impact` job may name.
const MAX_INTELLIGENCE_PATHS: usize = 500;

/// The most encoded bytes one job's changed-file artifact may carry.
pub const MAX_ARTIFACT_BYTES: usize = 32 * 1024 * 1024;
/// The largest compressed complete report artifact accepted by the job artifact transport.
pub const MAX_JOB_ARTIFACT_COMPRESSED_BYTES: usize = 4 * 1024 * 1024;
/// The largest uncompressed complete report artifact accepted by the job artifact transport.
pub const MAX_JOB_ARTIFACT_UNCOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
/// The largest JSON request body for the job artifact routes (base64-inflated compressed cap
/// plus envelope).
pub const MAX_JOB_ARTIFACT_REQUEST_BYTES: usize = 6 * 1024 * 1024;

/// Path filters for the changed files a mutating job returns. `prefix` matches a directory
/// (`src` matches `src/a.rs` and not `src2/a.rs`); `include`/`exclude` are globs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PathOptions {
    /// Restrict changed files to this relative directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Keep only matching globs (at most 64); empty means every path.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Skip matching globs (at most 64).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
}

/// How a mutating job should return its changed files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ResultFiles {
    /// Keep small results inline in the result line; fall back to the artifact transport when
    /// they exceed the line budget.
    Inline,
    /// Always store changed files through the job artifact transport.
    Artifact,
}

/// Per-job plan options. Closed and defaulted, and omitted from the wire when default: a runner
/// image built before a field existed denies unknown fields, so a mixed rollout must not see it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub struct JobOptions {
    /// Run the Rust `check`/`test` plan without the doctest step. That step is what makes a large
    /// workspace exceed a 900 s job deadline on a cold cache.
    #[serde(default, skip_serializing_if = "is_false")]
    pub skip_doc_tests: bool,
    /// Restrict a `test`/`check` run to matching tests: a nextest filter expression (`-E`) for
    /// Rust, a pytest `-k` expression for Python, `-t` for bun tests and a positional pass-through
    /// after `--` for npm/pnpm test scripts. When set, the Rust doctest step is skipped.
    /// Validated as 1..=512 bytes with no control characters; the tool itself rejects a malformed
    /// expression as a failed check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_filter: Option<String>,
    /// Restrict the changed files returned by `format`, `lock` and `dependency_upgrade` apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paths: Option<PathOptions>,
    /// Where a mutating job should return its changed files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_files: Option<ResultFiles>,
    /// Measure test coverage and return the normalized report in `result.coverage`. Only `test`
    /// jobs (including an `evaluate` whose `evaluate.kind` is `test`) on profiles with a
    /// supported coverage tool (all current profiles) may set it; a
    /// requested report that could not be produced is reported `computed: false` with a reason.
    #[serde(default, skip_serializing_if = "is_false")]
    pub coverage: bool,
    /// List the repository's test names instead of running them, into `result.list_tests`.
    /// Only `test` jobs (including an `evaluate` whose `evaluate.kind` is `test`) may set it; a
    /// profile without a bounded lister answers `unsupported`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub list_tests: bool,
    /// Run Go tests with the race detector (`go test -race`). Only a `test` job (including an
    /// `evaluate` whose `evaluate.kind` is `test`) whose sources all use the `go` profile may
    /// set it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub race: bool,
    /// Run the integration-test plan instead of the unit-test plan: Java Maven `mvn -B
    /// -Dstyle.color=never verify` (Failsafe, reads `target/failsafe-reports`), Gradle `gradle
    /// --no-daemon integrationTest`, Go `go test -json -count=1 ./...` (uncached), C# `dotnet
    /// test --filter Category=Integration`. Only `test`/`check` jobs on the `java`, `go` or
    /// `csharp` profiles may set it; rejected with `coverage` or `list_tests`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub integration: bool,
    /// Extra bounded arguments appended to the profile's build-tool steps (`mvn`, `gradle`,
    /// `dotnet`, `go`) for `test`, `check`, `build` and `lint` jobs on the `java`, `csharp` and
    /// `go` profiles. Each entry is a self-contained argument validated against that tool's
    /// compiled-in allowlist (Maven `-P<profile>`, allowlisted `-D<property>` and goals; Gradle
    /// tasks/flags/`-P<key>=<value>`; dotnet options; Go test flags such as `-count=1`,
    /// `-tags=…`, `-bench=…`). Shell metacharacters, URLs and unknown flags are refused.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub build_args: Vec<String>,
    /// Run every Rust test even after one failed (nextest's `--no-fail-fast`, and the same flag
    /// for the doctest step). The default stops the suite at the first failure and reports the
    /// rest as not run. Only `test`/`check` plans on the `rust` profile may set it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_fail_fast: bool,
    /// Run one shard of a Rust suite: nextest's `count:M/N` or `hash:M/N`, `1 <= M <= N <= 64`.
    /// The doctest step runs in shard 1 only, so the N shards together equal one whole run. A
    /// shard that selects no test is a failed check, never a pass. Only `test` plans on the
    /// `rust` profile may set it; rejected with `coverage`, whose report would be partial.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition: Option<String>,
    /// How many Rust test processes nextest runs at once, 1..=8. Absent keeps the runner's cap
    /// of 4, or the repository's own lower `test-threads`. Only `test`/`check` plans on the
    /// `rust` profile may set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_threads: Option<u32>,
    /// Build only these packages of the Rust workspace, and what they depend on: `cargo -p` on
    /// every step, the formatter included. `test_filter` alone limits what runs, not what is
    /// built. Packages that depend on the named ones are not built or tested. Exact names, at
    /// most 32; only `test`, `lint`, `check` and `build` plans with one `rust` source. A name is
    /// looked up in the whole workspace, also when the source has a `root`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<String>,
    /// Cargo features to enable, `<feature>` or `<package>/<feature>`, at most 32. The same kinds
    /// and profile as `packages`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
    /// Build and run only these integration test targets (`cargo --test <name>`), at most 32.
    /// Unit tests and doctests are then left out. Only `test` plans on the `rust` profile.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub test_targets: Vec<String>,
}

/// Whether `name` is one plain cargo name: ASCII letters, digits, `_`, `-` and the bytes in
/// `extra`, starting with a letter, a digit or `_`. A flag, path, glob, package id or list of
/// names is none of these.
fn plain_cargo_name(name: &str, extra: &[u8]) -> bool {
    name.len() <= MAX_BUILD_NAME_BYTES
        && name
            .bytes()
            .next()
            .is_some_and(|first| first.is_ascii_alphanumeric() || first == b'_')
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-') || extra.contains(&byte)
        })
}

/// Whether `name` is a feature as cargo's command line takes it: `<feature>` or
/// `<package>/<feature>`.
fn plain_feature_name(name: &str) -> bool {
    match name.split_once('/') {
        Some((package, feature)) => {
            name.len() <= MAX_BUILD_NAME_BYTES
                && plain_cargo_name(package, b"")
                && plain_cargo_name(feature, b"+.")
        }
        None => plain_cargo_name(name, b"+."),
    }
}

/// The `(shard, shards)` pair of a `count:M/N` or `hash:M/N` partition, or `None` when the text
/// is anything else. Plain decimal only: no sign, no leading zero, no spaces.
#[must_use]
pub fn parse_test_partition(text: &str) -> Option<(u32, u32)> {
    fn number(text: &str) -> Option<u32> {
        let plain = !text.is_empty()
            && !text.starts_with('0')
            && text.bytes().all(|byte| byte.is_ascii_digit());
        plain.then(|| text.parse().ok()).flatten()
    }
    let spec = text
        .strip_prefix("count:")
        .or_else(|| text.strip_prefix("hash:"))?;
    let (shard, shards) = spec.split_once('/')?;
    let (shard, shards) = (number(shard)?, number(shards)?);
    (shard <= shards && shards <= MAX_TEST_PARTITIONS).then_some((shard, shards))
}

impl JobOptions {
    /// Whether every option is at its default (the wire omits the object then).
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Whether the job names packages, features or test targets.
    #[must_use]
    pub fn selects_build(&self) -> bool {
        !(self.packages.is_empty() && self.features.is_empty() && self.test_targets.is_empty())
    }
}

/// Serde's `skip_serializing_if` for a bool field: serde passes `&bool`, so the reference is
/// required even though the value is one byte.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

/// The typed, closed input a job carries. `source` says where the code comes from; a kind that
/// needs code must supply it. `sources` is the multi-source form — every entry names its own
/// toolchain profile — and the two are mutually exclusive. Unknown fields are a parse error, so a
/// caller cannot smuggle a field this contract does not name into the stored jsonb.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct JobInput {
    /// The toolchain family the plan runs under.
    ///
    /// Omitted from the wire (and from the stored jsonb) for `rust`, the default: a runner image
    /// built before profiles existed denies unknown fields, so sending the key for every job
    /// would break a Rust job during a mixed rollout for no gain.
    ///
    /// With `sources`, this must be left at the default: each named source carries its own
    /// profile, and two opinions about one tree are a request error rather than a precedence rule.
    #[serde(default, skip_serializing_if = "Profile::is_rust")]
    pub profile: Profile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Source>,
    /// Several named sources checked in one Pod, each under its own profile.
    ///
    /// Omitted when empty, for the same mixed-rollout reason as `profile`: a runner image built
    /// before this field existed denies unknown fields, so a single-source job must not carry it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<NamedSource>,
    /// The container image `image_scan` scans, e.g. `ghcr.io/nonagenticai/coding:1.2.3`.
    ///
    /// Only `image_scan` may set it: every other kind runs or scans a source tree, and an image
    /// reference is not a tree. Omitted when absent, for the same mixed-rollout reason as
    /// `profile`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// The delivery target for `github_op`: the job's `source` (an upload) is a bounded tree the
    /// WORKER turns into a branch and a pull request. No Pod is spawned for that kind, so the
    /// App's installation token never reaches untrusted code. Only `github_op` may set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<OutputSpec>,
    /// Several delivery targets processed in order for `github_op`; mutually exclusive with
    /// `output`. Use for a combined workspace that maps roots to several repositories.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outputs: Vec<OutputSpec>,
    /// The GitHub read/comment operation for kind `github` (worker-side; no Pod). Omitted for
    /// every other kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github: Option<GithubSpec>,
    /// The parity contract for `parity_openapi`: which named source is the rewrite's contract
    /// (the others are pinned origins) and, optionally, the slice's routes. Only
    /// `parity_openapi` may set it. Every source carries its `OpenAPI` document at `openapi.json`
    /// (the fixture convention); the runner reads them from the materialised trees.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parity: Option<ParitySpec>,
    /// What a `repo_tree` or `repo_file` job reads. Only those two kinds set it: the WORKER reads
    /// the repository with the App's installation token, so no Pod is spawned and no source tree
    /// is materialised. Omitted when absent, for the same mixed-rollout reason as `profile`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read: Option<ReadSpec>,
    /// Plan options for this job. Omitted when default, for the same mixed-rollout reason as
    /// `profile`.
    #[serde(default, skip_serializing_if = "JobOptions::is_default")]
    pub options: JobOptions,
    /// Trial-evaluation settings for `evaluate`: the proposed edit batch and the workspace
    /// revision they were written against. Only `evaluate` may set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluate: Option<EvaluateSpec>,
    /// The repository to create for `repo_create`. Only `repo_create` may set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_create: Option<RepoCreateSpec>,
    /// The upgrade settings for `dependency_upgrade`. Only that kind may set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade: Option<UpgradeSpec>,
    /// The bounded argv for `command`. Only `command` may set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<CommandSpec>,
    /// The analysis family selection for `analyze`. Only that kind may set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analyze: Option<AnalyzeSpec>,
    /// The code-intelligence options for `graph`, `diagram`, `architecture`, `traceability` and
    /// `impact`. Only those worker-side kinds may set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intelligence: Option<IntelligenceSpec>,
    /// The contract settings for `contract`. Only `contract` may set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract: Option<crate::contracts::ContractSpec>,
    /// The CI-wait settings for `ci_wait`. Only `ci_wait` may set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci_wait: Option<crate::ci_wait::CiWaitSpec>,
    /// The hunt settings for `hunt`. Only `hunt` may set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hunt: Option<crate::hunt::HuntSpec>,
    /// The closure-audit settings for `closure_audit`. Only that kind may set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closure_audit: Option<crate::closure_audit::ClosureAuditSpec>,
    /// The Containerfile build settings for `dev_env_build`. Only that kind may set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev_env_build: Option<DevEnvBuildSpec>,
}

/// The bounded Containerfile build request for one `dev_env_build` job.
///
/// The builder Pod receives the context and Containerfile through the existing uploaded-source
/// capability transport; this spec names the declared base digest and content hash the archive
/// must reference. No registry, GitHub or tenant credential is part of the spec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DevEnvBuildSpec {
    /// Content hash of the base image, Containerfile, context and args (`64` lowercase hex).
    pub content_hash: String,
    /// Digest-pinned base image reference (`name@sha256:<64 hex>`).
    pub base_image: String,
    /// Workspace-relative Containerfile path.
    pub containerfile: String,
    /// Workspace-relative build context directory (`"."` for the root).
    pub context: String,
    /// Build arguments.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<crate::dev_env::BuildArg>,
}

/// The `repo_create` settings: a new repository in an allowlisted organisation.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RepoCreateSpec {
    /// `org/name`; the organisation must be listed in `CODING_CREATE_ORGS`.
    pub repo: String,
    /// Whether the new repository is private; default true.
    #[serde(default = "default_true")]
    pub private: bool,
    /// Optional GitHub description (at most 350 characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

fn default_true() -> bool {
    true
}

/// The `evaluate` kind's options. `changes` are applied to an ephemeral copy of the workspace
/// source (never persisted); `expected_revision` refuses a stale base with `revision_conflict`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EvaluateSpec {
    /// Edit operations to trial (same shape as `POST /api/workspaces/apply` ops).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<crate::workspace::EditOp>,
    /// When set, the evaluation only proceeds if the workspace is still at this revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
    /// Toolchain to evaluate under; when omitted, detected from the tree in precedence order
    /// (`Cargo.toml` → rust, `pyproject.toml` → python, `package.json`/`tsconfig.json` → js,
    /// `go.mod` → go, `CMakeLists.txt`/`Makefile` → c, `pom.xml`/`build.gradle(.kts)` → java, a
    /// root `.sln`/`.csproj` → csharp, else rust). Single-source form only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<Profile>,
    /// Which runnable plan to evaluate with: `check` (default), `test`, `lint` or `build`.
    /// `test` with `options.test_filter` lets a TDD flow observe a failing new test without the
    /// formatter/linter gate stopping the run first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<JobKind>,
    /// When the multi-source form is used, the named slice whose workspace receives `changes`
    /// (default: the slice named `target`, else the only slice). Its workspace id is the one
    /// restored/edited; slices referencing other workspace ids are read-only snapshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

/// How `dependency_upgrade` with `apply: true` changes dependency versions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UpgradeMode {
    /// Refresh the lockfile within the manifests' existing constraints (`cargo update`,
    /// `uv lock --upgrade`). The default; omitted from the wire so older runner images accept
    /// the spec.
    #[default]
    InRange,
    /// Bump every outdated direct dependency to its newest stable release: each manifest
    /// version constraint is rewritten to that release and the lockfile is refreshed.
    /// Implemented for Rust (`Cargo.lock`), Python (`uv.lock`), JavaScript/TypeScript
    /// (`package-lock.json`/`pnpm-lock.yaml`/`bun.lock`) and Go (`go.mod`); C/C++, Java and C#
    /// answer `unsupported`. `all` and `major` are accepted as aliases.
    #[serde(alias = "all", alias = "major")]
    Latest,
}

/// The ecosystem a `dependency_upgrade` is asked to work on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UpgradeEcosystem {
    /// Rust (`Cargo.toml` and `Cargo.lock`).
    Rust,
    /// Python (`uv.lock`).
    Python,
    /// JavaScript/TypeScript (an npm, pnpm or bun lockfile).
    #[serde(rename = "javascript")]
    JavaScript,
    /// Go (`go.mod`).
    Go,
}

/// Whether one `input.upgrade.packages` entry is a safe direct-dependency name: a crate, `PyPI`
/// or npm package name (including an `@scope/name`) or a Go module path. Path-traversal segments,
/// whitespace, URLs and shell characters are rejected, and so is a leading `-`, which a package
/// manager would read as a flag.
#[must_use]
pub fn valid_upgrade_package_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 128 || name.starts_with(['/', '-']) || name.ends_with('/') {
        return false;
    }
    for (index, segment) in name.split('/').enumerate() {
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
        let plain = segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'~'));
        let scoped = index == 0
            && segment.strip_prefix('@').is_some_and(|rest| {
                !rest.is_empty()
                    && rest.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'~')
                    })
            });
        if !plain && !scoped {
            return false;
        }
    }
    // `@` is only the npm scope marker at the start; Go module paths must not carry one.
    name.matches('@').count() <= 1 && (!name.contains('@') || name.starts_with('@'))
}

impl UpgradeMode {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InRange => "in_range",
            Self::Latest => "latest",
        }
    }

    /// Whether this is the default. Serde uses it to omit the field for in-range upgrades.
    #[must_use]
    pub fn is_in_range(&self) -> bool {
        matches!(self, Self::InRange)
    }
}

/// The `dependency_upgrade` settings. Without `apply` the kind is the outdated lookup; with
/// `apply: true` it rewrites the lockfile (within the manifest's constraints, or to every
/// outdated direct dependency's newest stable release when `mode` is `latest`) and returns the
/// changed files gzip+base64 in `result.files`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpgradeSpec {
    /// Rewrite the lockfile and return the changed files.
    #[serde(default)]
    pub apply: bool,
    /// Restrict the upgrade to these direct dependency names; empty = every outdated one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<String>,
    /// How far to move dependencies when applying. Defaults to `in_range` and is omitted from
    /// the wire then, so a runner image built before the field existed still parses the spec.
    #[serde(default, skip_serializing_if = "UpgradeMode::is_in_range")]
    pub mode: UpgradeMode,
    /// The ecosystem to look up or upgrade. The job is `unsupported` when the project root does
    /// not carry that ecosystem's files; no other ecosystem is ever upgraded instead. Omitted: the
    /// runner detects one ecosystem from the project root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<UpgradeEcosystem>,
}

/// One bounded, allowlisted command for the `command` kind. Closed and `deny_unknown_fields`:
/// a caller supplies argv, cwd, whether to return changed files, lazy services and a timeout;
/// it never supplies a shell string, environment variable or image.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CommandSpec {
    /// The program and arguments, executed directly with exec (never through a shell).
    /// `argv[0]` and its subcommand are checked against the compiled-in allowlist. A script of the
    /// source tree runs as `["bash", "<relative path>", args…]`; `bash -c` is refused.
    pub argv: Vec<String>,
    /// A relative directory inside the source tree to run in; omitted means the tree root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Snapshot the source tree before and after and return changed files gzip+base64.
    #[serde(default, skip_serializing_if = "is_false")]
    pub mutates: bool,
    /// Throwaway services started lazily in the Pod before the command runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<CommandServices>,
    /// Maximum seconds for this command; omitted uses the job deadline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u64>,
}

/// Which throwaway services a `command` asks the Pod to start before running.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CommandServices {
    /// Start the throwaway PostgreSQL 19 and export `TEST_DATABASE_URL` / `DATABASE_URL`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub postgres: bool,
    /// Start the throwaway Redis and export `TEST_REDIS_URL` / `REDIS_URL`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub redis: bool,
}

/// One static-analysis family an `analyze` job may run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AnalyzeFamily {
    /// Files, symbols and lines of code from the same tree-sitter outline as workspace symbols.
    Structure,
    /// Bounded per-function complexity metrics (top-N).
    Complexity,
    /// Deterministic exact, normalized and near code-duplication clusters.
    Duplication,
    /// Lockfile/manifest dependency inventory.
    Dependency,
    /// Existing linter diagnostics (clippy, ruff, eslint, go vet).
    Quality,
    /// Security rules (clippy, ruff `S`, semgrep community rules).
    Hunts,
    /// Public-symbol doc coverage, missing docs, TODO/commented-code inventories, stale
    /// references, broken relative links and docs-sync (`coding.documentation/1`).
    Documentation,
    /// Design and typing rules plus recomputed graph facts (`coding.design/1`).
    Design,
    /// Coverage gate, patch coverage and test-quality rules (`coding.tests/1`).
    Tests,
    /// Schema and migration rules, immutability and replay drift (`coding.data_architecture/1`).
    DataArchitecture,
}

impl AnalyzeFamily {
    /// The wire/result spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Structure => "structure",
            Self::Complexity => "complexity",
            Self::Duplication => "duplication",
            Self::Dependency => "dependency",
            Self::Quality => "quality",
            Self::Hunts => "hunts",
            Self::Documentation => "documentation",
            Self::Design => "design",
            Self::Tests => "tests",
            Self::DataArchitecture => "data_architecture",
        }
    }
}

/// The most globs an analyze scope's include or exclude list may carry.
pub const MAX_ANALYZE_SCOPE_GLOBS: usize = 64;
/// The largest single analyze scope glob pattern, in bytes.
pub const MAX_ANALYZE_SCOPE_GLOB_BYTES: usize = 256;
/// The most language names an analyze scope may list.
pub const MAX_ANALYZE_SCOPE_LANGUAGES: usize = 32;
/// The largest accepted `duplication.min_tokens`.
pub const MAX_DUPLICATION_MIN_TOKENS: u32 = 100_000;
/// The largest accepted `duplication.min_lines`.
pub const MAX_DUPLICATION_MIN_LINES: u32 = 10_000;
/// The largest accepted `documentation.max_files`.
pub const MAX_DOCUMENTATION_MAX_FILES: u32 = 5_000;
/// The largest accepted `design.max_function_length`.
pub const MAX_DESIGN_MAX_FUNCTION_LENGTH: u32 = 10_000;
/// The largest accepted `design.max_parameters`.
pub const MAX_DESIGN_MAX_PARAMETERS: u32 = 255;
/// The largest accepted `design.max_nesting_depth`.
pub const MAX_DESIGN_MAX_NESTING_DEPTH: u32 = 64;
/// The largest accepted `design.max_fan_out`.
pub const MAX_DESIGN_MAX_FAN_OUT: u32 = 1_000;
/// The most rule ids `design.enabled_rules` may list.
pub const MAX_DESIGN_ENABLED_RULES: usize = 32;
/// The largest coverage report text the `tests` family accepts, in bytes.
pub const MAX_TESTS_COVERAGE_BYTES: usize = 32 * 1024 * 1024;
/// The most flaky test names `tests.flaky_tests` may list.
pub const MAX_TESTS_FLAKY_TESTS: usize = 1_000;
/// The longest accepted flaky test name, in bytes.
pub const MAX_TESTS_FLAKY_NAME_BYTES: usize = 256;
/// The most applied-migration manifest entries `data_architecture.applied` may carry.
pub const MAX_DATA_ARCHITECTURE_APPLIED: usize = 10_000;
/// The longest accepted applied-migration checksum, in bytes.
pub const MAX_DATA_ARCHITECTURE_CHECKSUM_BYTES: usize = 128;
/// The most changed line ranges `changed.changed_lines` may carry.
pub const MAX_CHANGED_LINE_RANGES: usize = 5_000;
/// The most distinct files `changed.changed_lines` may name.
pub const MAX_CHANGED_FILES: usize = 500;
/// The longest accepted `changed.base_revision`, in bytes.
pub const MAX_CHANGED_BASE_REVISION_BYTES: usize = 256;

/// The path and language scope an analyze request applies to file-walking families
/// (`structure`, `complexity`, `duplication`). Omitted/empty means no scope restriction.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AnalyzeScope {
    /// Restrict analysis to files under this relative directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Keep only paths matching these globs (at most 64).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Skip paths matching these globs (at most 64).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Restrict analysis to these language names (at most 32).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
}

impl AnalyzeScope {
    /// Whether the scope carries any restriction.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.path_prefix.is_none()
            && self.include.is_empty()
            && self.exclude.is_empty()
            && self.languages.is_empty()
    }
}

/// Where the duplication family reads its options: explicit request fields and defaults only,
/// or additionally the source tree's `.jscpd.json` (bounded declarative subset).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DuplicationConfigMode {
    /// Ignore any `.jscpd.json` in the tree.
    #[default]
    Off,
    /// Read the tree-root `.jscpd.json` for the supported subset (never executed).
    Repo,
}

/// How the complete duplication report is delivered: bounded inline items, plus a full report
/// artifact uploaded to the job artifact transport.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DuplicationReportMode {
    /// Bounded top-30 clusters in the result line only.
    #[default]
    Inline,
    /// Upload the complete retained cluster list and attach its manifest to the report.
    Artifact,
}

/// Unit granularity the duplication family extracts from the tree.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DuplicationGranularity {
    /// Whole symbols only: functions/methods, function-less containers and whole-file fallback
    /// units (the default; unchanged since contract `coding.duplication/3`).
    #[default]
    Symbol,
    /// AST statement blocks only: statement windows inside functions, class/container bodies
    /// and module top level.
    Block,
    /// Both symbol units and AST statement blocks.
    Both,
}

impl DuplicationGranularity {
    /// Whether symbol units are collected.
    #[must_use]
    pub fn symbol(self) -> bool {
        matches!(self, Self::Symbol | Self::Both)
    }

    /// Whether block units are collected.
    #[must_use]
    pub fn block(self) -> bool {
        matches!(self, Self::Block | Self::Both)
    }

    /// The wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Symbol => "symbol",
            Self::Block => "block",
            Self::Both => "both",
        }
    }
}

/// One duplication clone kind selected for clustering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DuplicationKind {
    /// Identical normalised source content.
    Exact,
    /// Identical token streams with identifiers/literals normalised (Type-2).
    Normalized,
    /// Shingle-similarity candidates (Type-3).
    Near,
}

impl DuplicationKind {
    /// The wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Normalized => "normalized",
            Self::Near => "near",
        }
    }
}

/// How much of the eligible unit universe the duplication engine discovers.
///
/// `bounded` keeps the exact `/5` behavior: unit, seed, shingle and near-candidate caps apply
/// and remain the default. `exhaustive` discovers every eligible unit and pair (no bounded
/// caps), reporting stage counters and a resumable cursor when an explicit budget stops
/// verification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DuplicationMode {
    /// Exact `/5` behavior with the bounded caps and quotas (the default).
    #[default]
    Bounded,
    /// Complete enumeration/representation/candidate/verification discovery.
    Exhaustive,
}

impl DuplicationMode {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bounded => "bounded",
            Self::Exhaustive => "exhaustive",
        }
    }

    /// Whether this is the default (`bounded`), used to omit the field on the wire.
    #[must_use]
    pub fn is_bounded(&self) -> bool {
        matches!(self, Self::Bounded)
    }
}

/// Phase budget for exhaustive duplication discovery.
///
/// Only verification can be budgeted: when `max_pairs_verified` pairs have been verified the
/// engine returns a deterministic partial result with `discovery.complete: false`,
/// `discovery.budget_exhausted: true` and `discovery.cursor` naming the next pair ordinal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DuplicationBudget {
    /// Maximum verification pairs to check before returning a resumable partial result.
    pub max_pairs_verified: u64,
}

/// Prefix of the opaque resumable verification cursor (`pairs:<next_pair_ordinal>`).
pub const DUPLICATION_CURSOR_PREFIX: &str = "pairs:";

/// Format the opaque verification cursor for the next pair ordinal.
#[must_use]
pub fn duplication_cursor(next_pair_ordinal: u64) -> String {
    format!("{DUPLICATION_CURSOR_PREFIX}{next_pair_ordinal}")
}

/// Parse and validate an opaque verification cursor, returning the next pair ordinal.
///
/// The canonical form is `pairs:<decimal u64>` with no leading zeros (except `0`) and no
/// surrounding whitespace or control characters. Any other shape is malformed.
#[must_use]
pub fn parse_duplication_cursor(value: &str) -> Option<u64> {
    let digits = value.strip_prefix(DUPLICATION_CURSOR_PREFIX)?;
    if digits.is_empty()
        || (digits.len() > 1 && digits.starts_with('0'))
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
        || digits.len() > 20
    {
        return None;
    }
    digits.parse::<u64>().ok()
}

/// Request overrides for the duplication family. Every field is optional and omitted on the
/// wire when default; request values take precedence over repo config, which takes precedence
/// over defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DuplicationOptions {
    /// Whether a tree-root `.jscpd.json` is read (default `off`).
    #[serde(default)]
    pub config: DuplicationConfigMode,
    /// Discovery mode: `bounded` (default, exact `/5` behavior) or `exhaustive` (complete
    /// discovery, contract `coding.duplication/6`). Omitted when default for mixed-rollout
    /// safety with runners that predate the field.
    #[serde(default, skip_serializing_if = "DuplicationMode::is_bounded")]
    pub mode: DuplicationMode,
    /// Optional verification-pair budget for `mode: "exhaustive"` only; rejected in `bounded`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget: Option<DuplicationBudget>,
    /// Optional opaque resumable cursor from `discovery.cursor` (`pairs:<ordinal>`), valid only
    /// with `mode: "exhaustive"`; malformed or `bounded` cursors are rejected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// Minimum normalised token count for a unit (1..=100000; default 10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_tokens: Option<u32>,
    /// Minimum line count for a unit (1..=10000; default 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_lines: Option<u32>,
    /// Minimum sequence-aware near-similarity in basis points for `near` clusters
    /// (0..=10000; default 6500). Lowering it is recorded as
    /// `options.min_similarity_bp_lowered` in the `/5` report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_similarity_bp: Option<u16>,
    /// Selected clone kinds; empty means all three.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<DuplicationKind>,
    /// Optional duplication-ratio threshold in basis points (0..=10000). When set, the report
    /// carries a `gate` verdict; the job itself still succeeds when the family ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold_bp: Option<u32>,
    /// Inline top-N report (default) or complete report artifact.
    #[serde(default)]
    pub report: DuplicationReportMode,
    /// Unit granularity (default `symbol`; `block`/`both` add AST statement-block units).
    #[serde(default)]
    pub granularity: DuplicationGranularity,
    /// Minimum normalized token count for a block unit (1..=10000; default 30).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_min_tokens: Option<u32>,
    /// Minimum line span for a block unit (1..=1000; default 3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_min_lines: Option<u32>,
    /// Apply the built-in generated/snapshot/locale/minified exclusions. When unset, defaults
    /// apply for `config: "off"`, and are disabled when a `.jscpd.json` is read (`config:
    /// "repo"` with a present config) so the repo's own `ignore` list is authoritative; set
    /// `false`/`true` explicitly to override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_default_excludes: Option<bool>,
}

impl Default for DuplicationOptions {
    fn default() -> Self {
        Self {
            config: DuplicationConfigMode::Off,
            mode: DuplicationMode::Bounded,
            budget: None,
            cursor: None,
            min_tokens: None,
            min_lines: None,
            min_similarity_bp: None,
            kinds: Vec::new(),
            threshold_bp: None,
            report: DuplicationReportMode::Inline,
            granularity: DuplicationGranularity::Symbol,
            block_min_tokens: None,
            block_min_lines: None,
            use_default_excludes: None,
        }
    }
}

impl DuplicationOptions {
    /// Whether every field is at its default (used to omit the object on the wire).
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// One inclusive changed-line range in a workspace file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangedLineRange {
    /// Workspace-relative path of the changed file.
    pub path: String,
    /// First changed line (1-based, inclusive).
    pub start_line: u32,
    /// Last changed line (1-based, inclusive).
    pub end_line: u32,
}

/// A diff basis for checks that need one (docs-sync, new suppressions, patch coverage).
/// `changed` is valid for any analyze request; checks that need it report `not_computed`
/// with a reason when it is absent and never report clean.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangedSpec {
    /// Workspace revision or git ref the change is relative to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_revision: Option<String>,
    /// Explicit changed line ranges (at most [`MAX_CHANGED_FILES`] distinct files).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_lines: Vec<ChangedLineRange>,
}

impl ChangedSpec {
    /// Whether neither a base revision nor any changed line range is supplied.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.base_revision.is_none() && self.changed_lines.is_empty()
    }
}

/// Request options for the `documentation` family. Closed and bounded; valid only when the
/// family is selected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DocumentationOptions {
    /// Maximum eligible files read before the scan is marked incomplete (1..=5000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_files: Option<u32>,
}

impl DocumentationOptions {
    /// Whether every field is at its default (used to omit the object on the wire).
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// One design rule the `design` family can run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DesignRule {
    /// Functions longer than `max_function_length` lines.
    LongFunction,
    /// Functions with more than `max_parameters` parameters.
    ParameterCount,
    /// Functions nested deeper than `max_nesting_depth`.
    NestingDepth,
    /// Boolean-typed or flag-named parameters.
    BooleanFlagParameter,
    /// Wildcard imports.
    WildcardImport,
    /// Circular import cycles from the recomputed graph.
    CircularImport,
    /// Weak types (`Any`, `any`, `unknown`, `interface{}`) and missing Python annotations.
    TypingHygiene,
    /// Suppression inventory and new suppressions on changed lines.
    Suppressions,
    /// Dead-code candidates from the recomputed graph.
    DeadCode,
    /// `.coding/architecture.json` rule violations from the recomputed graph.
    ArchitectureRules,
    /// Modules over `max_fan_out` outbound imports from the recomputed graph.
    FanOut,
}

impl DesignRule {
    /// The wire/result spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LongFunction => "long_function",
            Self::ParameterCount => "parameter_count",
            Self::NestingDepth => "nesting_depth",
            Self::BooleanFlagParameter => "boolean_flag_parameter",
            Self::WildcardImport => "wildcard_import",
            Self::CircularImport => "circular_import",
            Self::TypingHygiene => "typing_hygiene",
            Self::Suppressions => "suppressions",
            Self::DeadCode => "dead_code",
            Self::ArchitectureRules => "architecture_rules",
            Self::FanOut => "fan_out",
        }
    }

    /// Parse a wire spelling; unknown names are `None`.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "long_function" => Self::LongFunction,
            "parameter_count" => Self::ParameterCount,
            "nesting_depth" => Self::NestingDepth,
            "boolean_flag_parameter" => Self::BooleanFlagParameter,
            "wildcard_import" => Self::WildcardImport,
            "circular_import" => Self::CircularImport,
            "typing_hygiene" => Self::TypingHygiene,
            "suppressions" => Self::Suppressions,
            "dead_code" => Self::DeadCode,
            "architecture_rules" => Self::ArchitectureRules,
            "fan_out" => Self::FanOut,
            _ => return None,
        })
    }
}

/// Request options for the `design` family. Closed and bounded; valid only when the family is
/// selected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DesignOptions {
    /// Maximum function length in lines before `long_function` fires (1..=10000; default 50).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_function_length: Option<u32>,
    /// Maximum parameter count before `parameter_count` fires (1..=255; default 5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_parameters: Option<u32>,
    /// Maximum nesting depth before `nesting_depth` fires (1..=64; default 4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_nesting_depth: Option<u32>,
    /// Maximum outbound imports per module before `high_fan_out` fires (1..=1000; default 10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fan_out: Option<u32>,
    /// Enabled rule ids; empty means every rule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enabled_rules: Vec<DesignRule>,
}

impl DesignOptions {
    /// Whether every field is at its default (used to omit the object on the wire).
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Whether `rule` is enabled (an empty `enabled_rules` enables every rule).
    #[must_use]
    pub fn rule_enabled(&self, rule: DesignRule) -> bool {
        self.enabled_rules.is_empty() || self.enabled_rules.contains(&rule)
    }
}

/// One applied-migration manifest entry: the migration path and the checksum that was applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AppliedMigration {
    /// Workspace-relative migration path.
    pub path: String,
    /// Applied content checksum (sha256 hex, optionally prefixed `sha256:`).
    pub checksum: String,
}

/// Request options for the `data_architecture` family. Closed and bounded; valid only when the
/// family is selected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DataArchitectureOptions {
    /// Caller-supplied applied migration manifest for the immutability check.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applied: Vec<AppliedMigration>,
}

impl DataArchitectureOptions {
    /// Whether every field is at its default (used to omit the object on the wire).
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// A coverage report format the `tests` family parses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CoverageFormat {
    /// LCOV trace file.
    Lcov,
    /// coverage.py JSON (`pytest-cov`).
    PytestJson,
    /// llvm-cov JSON export.
    LlvmCovJson,
    /// Go cover profile (`go test -coverprofile`).
    GoCoverprofile,
    /// Istanbul JSON (`coverage-final.json` or `coverage-summary.json`).
    IstanbulJson,
    /// `JaCoCo` XML.
    Jacoco,
    /// Cobertura XML.
    Cobertura,
    /// gcovr XML (Cobertura shape).
    Gcovr,
}

impl CoverageFormat {
    /// The wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lcov => "lcov",
            Self::PytestJson => "pytest_json",
            Self::LlvmCovJson => "llvm_cov_json",
            Self::GoCoverprofile => "go_coverprofile",
            Self::IstanbulJson => "istanbul_json",
            Self::Jacoco => "jacoco",
            Self::Cobertura => "cobertura",
            Self::Gcovr => "gcovr",
        }
    }
}

/// Pre-summarised covered and total line counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CoverageLineCounts {
    /// Lines covered at least once.
    pub covered: u64,
    /// Total executable lines.
    pub total: u64,
}

/// Caller-supplied coverage input: report text in one supported format, or a pre-summarised
/// line count/percentage. The runner Pod has no service database, so coverage travels here.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CoverageInput {
    /// Report format, required when `report` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<CoverageFormat>,
    /// Coverage report text (at most 32 MiB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<String>,
    /// Pre-summarised covered and total line counts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_lines: Option<CoverageLineCounts>,
    /// Pre-summarised line coverage percentage (0..=100).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_pct: Option<u32>,
    /// Pre-summarised function coverage in basis points (0..=10000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub functions_bp: Option<u32>,
    /// Pre-summarised branch coverage in basis points (0..=10000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branches_bp: Option<u32>,
}

impl CoverageInput {
    /// Whether the input carries no coverage information at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.report.is_none()
            && self.coverage_lines.is_none()
            && self.coverage_pct.is_none()
            && self.functions_bp.is_none()
            && self.branches_bp.is_none()
    }
}

/// Coverage thresholds in basis points (0..=10000); unset means the metric is not gated.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TestsThresholds {
    /// Minimum line coverage in basis points (0..=10000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lines_bp: Option<u32>,
    /// Minimum function coverage in basis points (0..=10000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub functions_bp: Option<u32>,
    /// Minimum branch coverage in basis points (0..=10000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branches_bp: Option<u32>,
}

impl TestsThresholds {
    /// Whether every threshold is unset.
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Request options for the `tests` family. Closed and bounded; valid only when the family is
/// selected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TestsOptions {
    /// Caller-supplied coverage report text or pre-summarised metrics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<CoverageInput>,
    /// Coverage thresholds; unset metrics are not gated.
    #[serde(default, skip_serializing_if = "TestsThresholds::is_default")]
    pub thresholds: TestsThresholds,
    /// Whether a failing coverage gate fails the family check (default false, advisory).
    #[serde(default, skip_serializing_if = "is_false")]
    pub enforced: bool,
    /// Optional caller-supplied flaky test names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flaky_tests: Vec<String>,
    /// Optional base coverage report for a read-time delta.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_coverage: Option<CoverageInput>,
}

impl TestsOptions {
    /// Whether every field is at its default (used to omit the object on the wire).
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// The `analyze` family selection, scope, shared diff basis and family option blocks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AnalyzeSpec {
    /// The families to run; empty/omitted means all applicable ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub families: Vec<AnalyzeFamily>,
    /// Path/language scope for `structure`, `complexity`, `duplication` and `documentation`.
    #[serde(default, skip_serializing_if = "AnalyzeScope::is_empty")]
    pub scope: AnalyzeScope,
    /// Duplication-family options (valid only when `families` is empty or includes
    /// `duplication`).
    #[serde(default, skip_serializing_if = "DuplicationOptions::is_default")]
    pub duplication: DuplicationOptions,
    /// Shared diff basis for checks that need one (docs-sync, new suppressions, patch
    /// coverage). Absent means those checks are `not_computed`, never clean.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<ChangedSpec>,
    /// Server-prepared snapshot of the tree at `changed.base_revision` (a workspace revision).
    /// The worker materialises the workspace revision tree from the workspace store and sets
    /// this at claim time, so the runner can diff against it without `.git`; a client request
    /// must not set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_snapshot: Option<Source>,
    /// Documentation-family options (valid only when `families` is empty or includes
    /// `documentation`).
    #[serde(default, skip_serializing_if = "DocumentationOptions::is_default")]
    pub documentation: DocumentationOptions,
    /// Design-family options (valid only when `families` is empty or includes `design`).
    #[serde(default, skip_serializing_if = "DesignOptions::is_default")]
    pub design: DesignOptions,
    /// Data-architecture-family options (valid only when `families` is empty or includes
    /// `data_architecture`).
    #[serde(default, skip_serializing_if = "DataArchitectureOptions::is_default")]
    pub data_architecture: DataArchitectureOptions,
    /// Tests-family options (valid only when `families` is empty or includes `tests`).
    #[serde(default, skip_serializing_if = "TestsOptions::is_default")]
    pub tests: TestsOptions,
}

/// Canonical analyze language name for a caller-supplied alias, or `None` when unknown.
#[must_use]
pub fn canonical_analyze_language(value: &str) -> Option<&'static str> {
    match value.trim().to_ascii_lowercase().as_str() {
        "python" | "py" => Some("python"),
        "rust" | "rs" => Some("rust"),
        "javascript" | "js" => Some("javascript"),
        "typescript" | "ts" => Some("typescript"),
        "tsx" => Some("tsx"),
        "go" | "golang" => Some("go"),
        "c" => Some("c"),
        "cpp" | "c++" | "cxx" | "cc" => Some("cpp"),
        "java" => Some("java"),
        "csharp" | "cs" | "c#" => Some("csharp"),
        _ => None,
    }
}

/// One diagram request for a `diagram` job: kind and optional output formats (default
/// `conveyor_uml` and `mermaid`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct IntelligenceDiagram {
    /// Diagram family: `class`, `package`, `component`, `sequence`, `er` or `use_case`.
    pub kind: String,
    /// Output formats: `conveyor_uml`, `mermaid`, `plantuml` or `dot`; empty means the default pair.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub formats: Vec<String>,
}

/// The code-intelligence options for the batch kinds `graph`, `diagram`, `architecture`,
/// `traceability`, `impact` and `redundancy`. Closed and `deny_unknown_fields`: scope fields apply to all five
/// and each kind-specific field is refused for the other kinds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct IntelligenceSpec {
    /// Restrict analysis to files under this relative directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Keep only paths matching these globs (at most 64).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Skip paths matching these globs (at most 64).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Restrict analysis to these language names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
    /// For `graph`: analyses to run (`cycles`, `coupling`, `routes`, `dead_code`, `boundaries`);
    /// empty means the graph alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub analyses: Vec<String>,
    /// For `diagram`: the diagrams to generate; required non-empty for `diagram`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagrams: Vec<IntelligenceDiagram>,
    /// For `traceability`: caller-supplied artifact anchors.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anchors: Vec<crate::intelligence::traceability::AnchorInput>,
    /// For `impact`: changed paths relative to the tree root.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// For `impact`: include the workspace diff when the source is a workspace (default true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_workspace_diff: Option<bool>,
}

/// How many tree entries a read returns when the request does not say.
pub const DEFAULT_READ_LIMIT: u32 = 5_000;
/// The largest tree entry count a read may ask for.
pub const MAX_READ_LIMIT: u32 = 20_000;
/// A file read is bounded well below the contents API's own limit, so one job returns one file.
pub const MAX_READ_FILE_BYTES: usize = 512 * 1024;

/// What a `repo_tree` or `repo_file` job reads. Closed and deny-unknown: a caller cannot smuggle a
/// field this contract does not name into the stored jsonb.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadSpec {
    /// The repository to read, `owner/name` on github.com.
    pub repo: String,
    /// The ref to read: a branch, tag or full commit for either `repo_tree` or `repo_file`.
    #[serde(rename = "ref")]
    pub git_ref: String,
    /// The file path for `repo_file`; relative to the repository root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Restrict a `repo_tree` to the entries under this relative path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// The most tree entries to return; default [`DEFAULT_READ_LIMIT`], at most
    /// [`MAX_READ_LIMIT`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

impl ReadSpec {
    /// The effective entry cap: the request's limit, or the default.
    #[must_use]
    pub fn limit(&self) -> u32 {
        self.limit.unwrap_or(DEFAULT_READ_LIMIT).min(MAX_READ_LIMIT)
    }
}

/// The parity contract shared by `parity_openapi`, `parity_schema` and `parity_behaviour`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ParitySpec {
    /// The named source that carries the rewrite's contract; every other source is a pinned
    /// origin. Default `target`.
    #[serde(default = "default_parity_target")]
    pub target: String,
    /// The routes the slice names. Empty means the union of every origin's document (the
    /// `rewrite_parity_qa` form); non-empty means exactly those routes, and a route in the
    /// target that is not named fails (the `rewrite_slice` form). Only `parity_openapi` uses
    /// this field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<ParityRoute>,
    /// The `parity_schema` contract: per-source mapping and ignore lists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<ParitySchemaSpec>,
    /// The `parity_behaviour` contract: ordered replay cases and per-source side configs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behaviour: Option<ParityBehaviourSpec>,
    /// `parity_openapi` only: prefix rewrites applied to origin route paths before matching the
    /// target, e.g. `{"/api": "/v2/api"}`. Longest matching prefix wins.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub path_prefix_map: BTreeMap<String, String>,
    /// `parity_openapi` only: ignored route rules (path/operation patterns).
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        alias = "ignore",
        alias = "openapi_ignore"
    )]
    pub ignore_routes: Vec<ParityIgnoreRule>,
    /// `parity_openapi` only: how security requirements are compared; default `ignore`.
    #[serde(default)]
    pub auth: ParityAuthMode,
    /// `parity_openapi` only: per-source document path override (default `openapi.json`).
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        alias = "documents",
        alias = "openapi_paths"
    )]
    pub document_paths: BTreeMap<String, String>,
}

/// How `parity_openapi` compares operation security requirements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ParityAuthMode {
    /// Security requirements are annotations and do not affect the comparison.
    #[default]
    Ignore,
    /// Security requirements (and the document-level default) are compared verbatim.
    Require,
}

/// One `parity_openapi` ignore rule: a path pattern and an optional operation method.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ParityIgnoreRule {
    /// HTTP method to ignore (`GET`, `POST`, ...); any method when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Path literal or `*`/`?` wildcard pattern matched against the `OpenAPI` path.
    pub path: String,
}

/// The `parity_schema` contract: optional per-source normalization applied to each snapshot.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ParitySchemaSpec {
    /// Per-source renames, keyed by a named source in `input.sources`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mapping: BTreeMap<String, ParitySchemaMapping>,
    /// Per-source excluded object names, keyed by a named source in `input.sources`. An entry
    /// matches `name`, `schema.name`, or a `<kind>:`-prefixed form for `table`, `enum`,
    /// `sequence`, `view`, `function`, `trigger`, `policy` or `extension`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ignore: BTreeMap<String, Vec<String>>,
}

/// One source's name normalization for `parity_schema`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ParitySchemaMapping {
    /// The schema in this source whose objects are normalized to `public`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// Additional source-schema → output-schema renames, applied alongside `schema`. When both
    /// name the same source schema, `schemas` wins.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub schemas: BTreeMap<String, String>,
    /// A table-name prefix stripped from this source's tables, sequences and references.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_prefix: Option<String>,
    /// Additional table-name prefixes stripped alongside `table_prefix`; the longest matching
    /// prefix wins.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub table_prefixes: Vec<String>,
}

/// The `parity_behaviour` contract: an ordered, bounded replay against every side.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ParityBehaviourSpec {
    /// Ordered cases replayed against every side; 1..=[`MAX_PARITY_CASES`].
    pub cases: Vec<ParityBehaviourCase>,
    /// JSON Pointer paths ignored when comparing JSON bodies (at most
    /// [`MAX_PARITY_IGNORE_PATHS`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore_paths: Vec<String>,
    /// Whether CLI sides compare stderr in addition to exit code and stdout.
    #[serde(default)]
    pub compare_stderr: bool,
    /// Per-source side configuration, keyed by every named source in `input.sources`.
    pub sides: BTreeMap<String, ParityBehaviourSide>,
    /// Recorded/upstream request paths mapped to local side paths. Exact or longest-prefix
    /// match; a side's own `route_map` overrides this map for that side.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub route_map: BTreeMap<String, String>,
    /// Stubbed upstream responses served on a local loopback server for the target side.
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "stubs")]
    pub upstream_stubs: Vec<ParityUpstreamStub>,
    /// Capture origin-side outputs into recordings that the target side compares against.
    #[serde(default)]
    pub record: bool,
    /// Seconds an HTTP side may take to answer its health path; default 60.
    #[serde(default = "default_startup_timeout")]
    pub startup_timeout: u64,
    /// Seconds one migration command may run; default 300.
    #[serde(default = "default_migrate_timeout")]
    pub migrate_timeout: u64,
}

/// Default health-wait bound for a `parity_behaviour` HTTP side, in seconds.
pub const DEFAULT_PARITY_STARTUP_TIMEOUT: u64 = 60;
/// Default migration-command bound for a `parity_behaviour` side, in seconds.
pub const DEFAULT_PARITY_MIGRATE_TIMEOUT: u64 = 300;

fn default_startup_timeout() -> u64 {
    DEFAULT_PARITY_STARTUP_TIMEOUT
}

fn default_migrate_timeout() -> u64 {
    DEFAULT_PARITY_MIGRATE_TIMEOUT
}

/// One stubbed upstream response served locally for a `parity_behaviour` target side.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ParityUpstreamStub {
    /// HTTP method matched on the stub server; default `GET`.
    #[serde(default = "default_parity_method")]
    pub method: String,
    /// Request path matched on the stub server.
    pub path: String,
    /// Response status; default 200.
    #[serde(default = "default_stub_status")]
    pub status: u16,
    /// Response headers.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    /// JSON response body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
    /// Env var injected into the target side with the stub server base URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<String>,
}

fn default_stub_status() -> u16 {
    200
}

/// How one `parity_behaviour` side is driven.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ParitySideKind {
    /// Run `side.start` plus case `args` as a bounded child process.
    Cli,
    /// Start `side.start` as an HTTP service and replay case requests against it.
    Http,
}

/// One `parity_behaviour` side: how to run or start one named source.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ParityBehaviourSide {
    /// Whether this side is a CLI invocation or an HTTP service.
    pub kind: ParitySideKind,
    /// Relative working directory inside the source tree; default the source root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    /// Compiled-in allowlisted argv: the CLI program or the HTTP service start command.
    pub start: Vec<String>,
    /// Optional allowlisted migration argv run against a fresh throwaway database first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migrate: Option<Vec<String>>,
    /// HTTP health path polled after start; default `/health`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<String>,
    /// Environment variables added to the side processes (at most
    /// [`MAX_PARITY_SIDE_ENV`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Headers sent on health checks and every HTTP request (at most
    /// [`MAX_PARITY_SIDE_HEADERS`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    /// Per-side route map overriding `input.parity.behaviour.route_map` for this side.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub route_map: BTreeMap<String, String>,
}

/// One ordered `parity_behaviour` case.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ParityBehaviourCase {
    /// Unique case name carried in the report.
    pub name: String,
    /// CLI sides: argv elements appended to `side.start`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// HTTP sides: the request replayed in order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<ParityBehaviourRequest>,
    /// CLI sides: expected exit code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_exit: Option<i32>,
    /// HTTP sides: expected status code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_status: Option<u16>,
    /// HTTP sides: expected response header subset (compared case-insensitively by name).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub expected_headers: BTreeMap<String, String>,
    /// CLI sides: expected stdout, verbatim, bounded to 1 MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_stdout: Option<String>,
    /// CLI sides: expected stderr when `compare_stderr` is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_stderr: Option<String>,
    /// HTTP sides: expected JSON body (ignored paths removed before comparison).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_body: Option<Value>,
    /// Relative path to a bounded JSON recording supplying expected fields; inline
    /// `expected_*` values override the recording per field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recording: Option<String>,
}

/// One HTTP request replayed by a `parity_behaviour` case.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ParityBehaviourRequest {
    /// HTTP method; default `GET`.
    #[serde(default = "default_parity_method")]
    pub method: String,
    /// Request path beginning with `/`.
    pub path: String,
    /// Request headers; case headers override side headers with the same name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    /// Optional JSON request body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
}

/// Bounds on the `parity_behaviour` contract.
pub const MAX_PARITY_CASES: usize = 100;
pub const MAX_PARITY_IGNORE_PATHS: usize = 64;
pub const MAX_PARITY_SIDE_ENV: usize = 32;
pub const MAX_PARITY_SIDE_HEADERS: usize = 32;
/// Bounds on the `parity_schema` contract.
pub const MAX_PARITY_SCHEMA_IGNORE: usize = 256;
/// The most schema renames or extra prefixes one source mapping may carry.
pub const MAX_PARITY_SCHEMA_MAPPING_ENTRIES: usize = 64;
/// Bounds on the `parity_openapi` ignore and prefix rules.
const MAX_PARITY_OPENAPI_RULES: usize = 256;
const MAX_PARITY_PREFIX_MAP: usize = 128;
/// Bounds on the `parity_behaviour` route maps and upstream stubs.
const MAX_PARITY_ROUTE_MAP: usize = 128;
const MAX_PARITY_UPSTREAM_STUBS: usize = 64;

fn default_parity_method() -> String {
    "GET".to_owned()
}

fn default_parity_target() -> String {
    "target".to_owned()
}

/// One route a slice names: the HTTP method and the `OpenAPI` path.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ParityRoute {
    pub method: ParityMethod,
    pub path: String,
}

/// The HTTP methods an `OpenAPI` path item declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "UPPERCASE")]
pub enum ParityMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
    Options,
}

impl ParityMethod {
    /// The wire/`OpenAPI` spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
        }
    }
}

/// A parity job compares one target against its origins; the union needs at least one origin.
const MIN_PARITY_SOURCES: usize = 2;
/// Bounds on what one job may ask the runner to compare.
const MAX_PARITY_ROUTES: usize = 500;
const MAX_PARITY_PATH_BYTES: usize = 500;

/// Why a [`ParitySpec`] was refused. The target must name a source in THIS job, because the
/// runner reads the compared trees from this job's materialised sources.
fn validate_parity_target(
    parity: &ParitySpec,
    sources: &[NamedSource],
    kind: JobKind,
) -> Result<(), InputError> {
    if sources.len() < MIN_PARITY_SOURCES {
        return Err(InputError::new(format!(
            "kind {} compares a target against at least one origin: input.sources \
             must carry {MIN_PARITY_SOURCES} or more named sources",
            kind.as_str()
        )));
    }
    if !sources.iter().any(|source| source.name == parity.target) {
        return Err(InputError::new(format!(
            "input.parity.target {:?} names no source in input.sources",
            parity.target
        )));
    }
    Ok(())
}

/// OpenAPI-only fields must not be set on the schema or behaviour contracts.
fn reject_openapi_fields(parity: &ParitySpec, kind: JobKind) -> Result<(), InputError> {
    if !parity.path_prefix_map.is_empty()
        || !parity.ignore_routes.is_empty()
        || parity.auth != ParityAuthMode::Ignore
        || !parity.document_paths.is_empty()
    {
        return Err(InputError::new(format!(
            "kind {} must not set input.parity.path_prefix_map, ignore_routes, auth or \
             document_paths; only parity_openapi reads them",
            kind.as_str()
        )));
    }
    Ok(())
}

/// Validate one `OpenAPI` path literal or wildcard pattern.
fn validate_openapi_path_value(
    field: &str,
    path: &str,
    wildcards: bool,
    max: usize,
) -> Result<(), InputError> {
    let valid = path.starts_with('/')
        && path.len() <= max
        && !path.chars().any(char::is_control)
        && !path.chars().any(char::is_whitespace)
        && path.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'/' | b'.' | b'_' | b'-' | b'{' | b'}')
                || (wildcards && matches!(b, b'*' | b'?'))
        });
    if valid {
        return Ok(());
    }
    Err(InputError::new(format!(
        "{field} {path:?} must start '/', be 1..={max} bytes of path characters{}",
        if wildcards {
            " (and * ? wildcards)"
        } else {
            ""
        }
    )))
}

/// Validate one behaviour route map: keys/values are request paths.
fn validate_route_map(field: &str, map: &BTreeMap<String, String>) -> Result<(), InputError> {
    if map.len() > MAX_PARITY_ROUTE_MAP {
        return Err(InputError::new(format!(
            "{field} carries {} entries, over the {MAX_PARITY_ROUTE_MAP}-entry cap",
            map.len()
        )));
    }
    for (from, to) in map {
        validate_http_path(&format!("{field} key"), from, 1024)?;
        validate_http_path(&format!("{field}[{from:?}]"), to, 1024)?;
    }
    Ok(())
}

/// The allowed HTTP methods named by stub and ignore rules.
fn valid_http_method_name(method: &str) -> bool {
    matches!(
        method.to_ascii_uppercase().as_str(),
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS" | "TRACE"
    )
}

/// The `parity_openapi` contract: its target plus its optional named routes.
fn validate_parity_openapi(parity: &ParitySpec, sources: &[NamedSource]) -> Result<(), InputError> {
    validate_parity_target(parity, sources, JobKind::ParityOpenapi)?;
    if parity.schema.is_some() || parity.behaviour.is_some() {
        return Err(InputError::new(
            "kind parity_openapi must not set input.parity.schema or input.parity.behaviour; \
             only parity_schema and parity_behaviour set them",
        ));
    }
    if parity.path_prefix_map.len() > MAX_PARITY_PREFIX_MAP {
        return Err(InputError::new(format!(
            "input.parity.path_prefix_map carries {} entries, over the \
             {MAX_PARITY_PREFIX_MAP}-entry cap",
            parity.path_prefix_map.len()
        )));
    }
    for (from, to) in &parity.path_prefix_map {
        validate_openapi_path_value(
            "input.parity.path_prefix_map key",
            from,
            false,
            MAX_PARITY_PATH_BYTES,
        )?;
        validate_openapi_path_value(
            &format!("input.parity.path_prefix_map[{from:?}]"),
            to,
            false,
            MAX_PARITY_PATH_BYTES,
        )?;
    }
    if parity.ignore_routes.len() > MAX_PARITY_OPENAPI_RULES {
        return Err(InputError::new(format!(
            "input.parity.ignore_routes carries {} entries, over the \
             {MAX_PARITY_OPENAPI_RULES}-entry cap",
            parity.ignore_routes.len()
        )));
    }
    for rule in &parity.ignore_routes {
        if let Some(method) = &rule.method
            && !valid_http_method_name(method)
        {
            return Err(InputError::new(format!(
                "input.parity.ignore_routes method {method:?} must be GET, POST, PUT, PATCH, \
                 DELETE, HEAD, OPTIONS or TRACE"
            )));
        }
        validate_openapi_path_value(
            "input.parity.ignore_routes path",
            &rule.path,
            true,
            MAX_PARITY_PATH_BYTES,
        )?;
    }
    for (source, path) in &parity.document_paths {
        if !sources.iter().any(|named| named.name == *source) {
            return Err(InputError::new(format!(
                "input.parity.document_paths names no source {source:?} in input.sources"
            )));
        }
        crate::workspace::validate_path(path).map_err(|error| {
            InputError::new(format!("input.parity.document_paths.{source}: {error}"))
        })?;
    }
    if parity.routes.len() > MAX_PARITY_ROUTES {
        return Err(InputError::new(format!(
            "input.parity.routes carries {} routes, over the {MAX_PARITY_ROUTES}-route cap",
            parity.routes.len()
        )));
    }
    for route in &parity.routes {
        let valid = route.path.starts_with('/')
            && route.path.len() <= MAX_PARITY_PATH_BYTES
            && !route.path.contains("..")
            && !route.path.chars().any(char::is_whitespace)
            && !route.path.chars().any(char::is_control)
            && route.path.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'{' | b'}')
            });
        if !valid {
            return Err(InputError::new(format!(
                "input.parity.routes path {:?} must be an OpenAPI path: starts '/', \
                 1..={MAX_PARITY_PATH_BYTES} bytes of [A-Za-z0-9/._-{{}}], no whitespace, no '..'",
                route.path
            )));
        }
    }
    Ok(())
}

/// Identifier-ish text used for schema mapping and ignore entries: short and control-free.
fn validate_schema_name(field: &str, value: &str, max: usize) -> Result<(), InputError> {
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(InputError::new(format!(
            "{field} must be 1..={max} bytes with no control characters"
        )));
    }
    Ok(())
}

/// The `parity_schema` contract: per-source mappings and ignores on the declared sources.
fn validate_parity_schema(
    parity: &ParitySpec,
    schema: &ParitySchemaSpec,
    sources: &[NamedSource],
) -> Result<(), InputError> {
    validate_parity_target(parity, sources, JobKind::ParitySchema)?;
    reject_openapi_fields(parity, JobKind::ParitySchema)?;
    if !parity.routes.is_empty() {
        return Err(InputError::new(
            "kind parity_schema must not set input.parity.routes; only parity_openapi reads routes",
        ));
    }
    if parity.behaviour.is_some() {
        return Err(InputError::new(
            "kind parity_schema must not set input.parity.behaviour; only parity_behaviour replays \
             behaviour cases",
        ));
    }
    let known = |name: &str| sources.iter().any(|source| source.name == name);
    for (source, mapping) in &schema.mapping {
        if !known(source) {
            return Err(InputError::new(format!(
                "input.parity.schema.mapping names no source {source:?} in input.sources"
            )));
        }
        if let Some(name) = &mapping.schema {
            validate_schema_name(
                &format!("input.parity.schema.mapping.{source}.schema"),
                name,
                63,
            )?;
        }
        if let Some(prefix) = &mapping.table_prefix {
            validate_schema_name(
                &format!("input.parity.schema.mapping.{source}.table_prefix"),
                prefix,
                128,
            )?;
        }
        if mapping.schemas.len() > MAX_PARITY_SCHEMA_MAPPING_ENTRIES {
            return Err(InputError::new(format!(
                "input.parity.schema.mapping.{source}.schemas carries {} entries, over the \
                 {MAX_PARITY_SCHEMA_MAPPING_ENTRIES}-entry cap",
                mapping.schemas.len()
            )));
        }
        for (from, to) in &mapping.schemas {
            validate_schema_name(
                &format!("input.parity.schema.mapping.{source}.schemas"),
                from,
                63,
            )?;
            validate_schema_name(
                &format!("input.parity.schema.mapping.{source}.schemas"),
                to,
                63,
            )?;
        }
        if mapping.table_prefixes.len() > MAX_PARITY_SCHEMA_MAPPING_ENTRIES {
            return Err(InputError::new(format!(
                "input.parity.schema.mapping.{source}.table_prefixes carries {} entries, over \
                 the {MAX_PARITY_SCHEMA_MAPPING_ENTRIES}-entry cap",
                mapping.table_prefixes.len()
            )));
        }
        for prefix in &mapping.table_prefixes {
            validate_schema_name(
                &format!("input.parity.schema.mapping.{source}.table_prefixes"),
                prefix,
                128,
            )?;
        }
    }
    for (source, entries) in &schema.ignore {
        if !known(source) {
            return Err(InputError::new(format!(
                "input.parity.schema.ignore names no source {source:?} in input.sources"
            )));
        }
        if entries.len() > MAX_PARITY_SCHEMA_IGNORE {
            return Err(InputError::new(format!(
                "input.parity.schema.ignore.{source} carries {} entries, over the \
                 {MAX_PARITY_SCHEMA_IGNORE}-entry cap",
                entries.len()
            )));
        }
        for entry in entries {
            validate_schema_name(&format!("input.parity.schema.ignore.{source}"), entry, 256)?;
        }
    }
    Ok(())
}

fn valid_env_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    let Some(first) = bytes.first() else {
        return false;
    };
    (first.is_ascii_alphabetic() || *first == b'_')
        && key.len() <= 128
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn validate_headers(field: &str, headers: &BTreeMap<String, String>) -> Result<(), InputError> {
    if headers.len() > MAX_PARITY_SIDE_HEADERS {
        return Err(InputError::new(format!(
            "{field} carries {} headers, over the {MAX_PARITY_SIDE_HEADERS}-header cap",
            headers.len()
        )));
    }
    let mut seen = std::collections::BTreeSet::new();
    for (name, value) in headers {
        if !valid_header_name(name) {
            return Err(InputError::new(format!(
                "{field} header name {name:?} must be a valid HTTP token"
            )));
        }
        if !seen.insert(name.to_ascii_lowercase()) {
            return Err(InputError::new(format!(
                "{field} repeats header {name:?} (names are case-insensitive)"
            )));
        }
        if value.len() > 1024
            || value.contains('\r')
            || value.contains('\n')
            || value.contains('\0')
        {
            return Err(InputError::new(format!(
                "{field} header {name:?} value must be at most 1024 bytes with no CR, LF or NUL"
            )));
        }
    }
    Ok(())
}

fn validate_http_path(field: &str, path: &str, max: usize) -> Result<(), InputError> {
    let valid = path.starts_with('/')
        && path.len() <= max
        && !path.chars().any(char::is_whitespace)
        && !path.chars().any(char::is_control);
    if !valid {
        return Err(InputError::new(format!(
            "{field} {path:?} must start '/' and be 1..={max} bytes with no whitespace or \
             control characters"
        )));
    }
    Ok(())
}

/// The `parity_behaviour` contract: bounded cases, closed side configs and allowlisted argv.
// reason: one linear validation pass; every broken rule names its field and case.
#[allow(clippy::too_many_lines)]
fn validate_parity_behaviour(
    parity: &ParitySpec,
    behaviour: &ParityBehaviourSpec,
    sources: &[NamedSource],
) -> Result<(), InputError> {
    validate_parity_target(parity, sources, JobKind::ParityBehaviour)?;
    reject_openapi_fields(parity, JobKind::ParityBehaviour)?;
    let max_timeout = crate::runner::spec::MAX_DEADLINE_SECONDS;
    for (field, value) in [
        ("startup_timeout", behaviour.startup_timeout),
        ("migrate_timeout", behaviour.migrate_timeout),
    ] {
        if value == 0 || value > max_timeout {
            return Err(InputError::new(format!(
                "input.parity.behaviour.{field} must be between 1 and {max_timeout} seconds"
            )));
        }
    }
    validate_route_map("input.parity.behaviour.route_map", &behaviour.route_map)?;
    if behaviour.upstream_stubs.len() > MAX_PARITY_UPSTREAM_STUBS {
        return Err(InputError::new(format!(
            "input.parity.behaviour.upstream_stubs carries {} entries, over the \
             {MAX_PARITY_UPSTREAM_STUBS}-entry cap",
            behaviour.upstream_stubs.len()
        )));
    }
    for (index, stub) in behaviour.upstream_stubs.iter().enumerate() {
        let field = format!("input.parity.behaviour.upstream_stubs[{index}]");
        if !valid_http_method_name(&stub.method) {
            return Err(InputError::new(format!(
                "{field}.method {:?} must be GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS or TRACE",
                stub.method
            )));
        }
        validate_http_path(&format!("{field}.path"), &stub.path, 1024)?;
        if !(100..=599).contains(&stub.status) {
            return Err(InputError::new(format!(
                "{field}.status {} must be an HTTP status 100..=599",
                stub.status
            )));
        }
        validate_headers(&format!("{field}.headers"), &stub.headers)?;
        if let Some(env) = &stub.env
            && !valid_env_key(env)
        {
            return Err(InputError::new(format!(
                "{field}.env {env:?} must match [A-Za-z_][A-Za-z0-9_]* up to 128 bytes"
            )));
        }
        if let Some(body) = &stub.body {
            let too_large = match serde_json::to_vec(body) {
                Ok(bytes) => bytes.len() > 1024 * 1024,
                Err(_) => false,
            };
            if too_large {
                return Err(InputError::new(format!(
                    "{field}.body must serialise to at most 1 MiB of JSON"
                )));
            }
        }
    }
    if !parity.routes.is_empty() {
        return Err(InputError::new(
            "kind parity_behaviour must not set input.parity.routes; only parity_openapi reads \
             routes",
        ));
    }
    if parity.schema.is_some() {
        return Err(InputError::new(
            "kind parity_behaviour must not set input.parity.schema; only parity_schema maps \
             schemas",
        ));
    }
    if behaviour.cases.is_empty() || behaviour.cases.len() > MAX_PARITY_CASES {
        return Err(InputError::new(format!(
            "input.parity.behaviour.cases must carry 1..={MAX_PARITY_CASES} cases"
        )));
    }
    if behaviour.ignore_paths.len() > MAX_PARITY_IGNORE_PATHS {
        return Err(InputError::new(format!(
            "input.parity.behaviour.ignore_paths carries {} entries, over the \
             {MAX_PARITY_IGNORE_PATHS}-entry cap",
            behaviour.ignore_paths.len()
        )));
    }
    for pointer in &behaviour.ignore_paths {
        if !pointer.starts_with('/')
            || pointer.len() <= 1
            || pointer.len() > 512
            || pointer.chars().any(char::is_control)
        {
            return Err(InputError::new(format!(
                "input.parity.behaviour.ignore_paths entry {pointer:?} must be a JSON Pointer \
                 starting '/' (1..=512 bytes, no control characters)"
            )));
        }
    }
    for named in sources {
        if !behaviour.sides.contains_key(&named.name) {
            return Err(InputError::new(format!(
                "input.parity.behaviour.sides is missing source {:?}",
                named.name
            )));
        }
    }
    for source in behaviour.sides.keys() {
        if !sources.iter().any(|named| named.name == *source) {
            return Err(InputError::new(format!(
                "input.parity.behaviour.sides names no source {source:?} in input.sources"
            )));
        }
    }
    let mut side_kind: Option<ParitySideKind> = None;
    for (name, side) in &behaviour.sides {
        let field = format!("input.parity.behaviour.sides.{name}");
        if let Some(expected) = side_kind {
            if side.kind != expected {
                return Err(InputError::new(format!(
                    "{field}.kind differs from the other sides: every side must be cli or every \
                     side must be http"
                )));
            }
        } else {
            side_kind = Some(side.kind);
        }
        if side.start.is_empty() {
            return Err(InputError::new(format!(
                "{field}.start must carry at least the program"
            )));
        }
        crate::runner::command::validate_side_argv(&side.start)
            .map_err(|message| InputError::new(format!("{field}.start: {message}")))?;
        if let Some(migrate) = &side.migrate {
            if migrate.is_empty() {
                return Err(InputError::new(format!(
                    "{field}.migrate must carry at least the program"
                )));
            }
            crate::runner::command::validate_side_argv(migrate)
                .map_err(|message| InputError::new(format!("{field}.migrate: {message}")))?;
        }
        if let Some(workdir) = &side.workdir {
            crate::runner::command::validate_cwd(workdir)
                .map_err(|message| InputError::new(format!("{field}.workdir: {message}")))?;
        }
        if side.env.len() > MAX_PARITY_SIDE_ENV {
            return Err(InputError::new(format!(
                "{field}.env carries {} entries, over the {MAX_PARITY_SIDE_ENV}-entry cap",
                side.env.len()
            )));
        }
        for (key, value) in &side.env {
            if !valid_env_key(key) {
                return Err(InputError::new(format!(
                    "{field}.env key {key:?} must match [A-Za-z_][A-Za-z0-9_]* up to 128 bytes"
                )));
            }
            if value.len() > 2048 || value.contains('\0') {
                return Err(InputError::new(format!(
                    "{field}.env value for {key:?} must be at most 2048 bytes with no NUL"
                )));
            }
        }
        validate_route_map(&format!("{field}.route_map"), &side.route_map)?;
        if side.kind == ParitySideKind::Http {
            if let Some(health) = &side.health {
                validate_http_path(&format!("{field}.health"), health, 512)?;
            }
            validate_headers(&format!("{field}.headers"), &side.headers)?;
        } else {
            if side.health.is_some() {
                return Err(InputError::new(format!(
                    "{field}.health is only valid for an http side"
                )));
            }
            if !side.headers.is_empty() {
                return Err(InputError::new(format!(
                    "{field}.headers is only valid for an http side"
                )));
            }
        }
    }
    let kind = side_kind.unwrap_or(ParitySideKind::Cli);
    let mut names = std::collections::BTreeSet::new();
    for case in &behaviour.cases {
        let valid_name = !case.name.is_empty()
            && case.name.len() <= 128
            && !case.name.chars().any(char::is_control);
        if !valid_name {
            return Err(InputError::new(format!(
                "input.parity.behaviour.cases name {:?} must be 1..=128 bytes with no control \
                 characters",
                case.name
            )));
        }
        if !names.insert(case.name.as_str()) {
            return Err(InputError::new(format!(
                "input.parity.behaviour.cases repeats the name {:?}",
                case.name
            )));
        }
        if let Some(recording) = &case.recording {
            crate::workspace::validate_path(recording).map_err(|error| {
                InputError::new(format!("case {:?} recording: {error}", case.name))
            })?;
        }
        match kind {
            ParitySideKind::Cli => {
                if case.request.is_some() {
                    return Err(InputError::new(format!(
                        "case {:?} sets request, which is only valid for an http side",
                        case.name
                    )));
                }
                if case.expected_status.is_some()
                    || case.expected_body.is_some()
                    || !case.expected_headers.is_empty()
                {
                    return Err(InputError::new(format!(
                        "case {:?} sets an http expectation (expected_status, expected_headers \
                         or expected_body) on a cli side",
                        case.name
                    )));
                }
                if !behaviour.record
                    && case.expected_exit.is_none()
                    && case.expected_stdout.is_none()
                    && case.expected_stderr.is_none()
                    && case.recording.is_none()
                {
                    return Err(InputError::new(format!(
                        "case {:?} must carry expected_exit, expected_stdout, expected_stderr or \
                         a recording",
                        case.name
                    )));
                }
                for (source, side) in &behaviour.sides {
                    let mut argv = side.start.clone();
                    argv.extend(case.args.iter().cloned());
                    crate::runner::command::validate_side_argv(&argv).map_err(|message| {
                        InputError::new(format!(
                            "case {:?} on side {source:?} argv: {message}",
                            case.name
                        ))
                    })?;
                }
            }
            ParitySideKind::Http => {
                if !case.args.is_empty() {
                    return Err(InputError::new(format!(
                        "case {:?} sets args, which is only valid for a cli side",
                        case.name
                    )));
                }
                if case.expected_exit.is_some()
                    || case.expected_stdout.is_some()
                    || case.expected_stderr.is_some()
                {
                    return Err(InputError::new(format!(
                        "case {:?} sets a cli expectation (expected_exit, expected_stdout or \
                         expected_stderr) on an http side",
                        case.name
                    )));
                }
                let Some(request) = &case.request else {
                    return Err(InputError::new(format!(
                        "case {:?} requires request {{method?, path, headers?, body?}} on an http \
                         side",
                        case.name
                    )));
                };
                if !matches!(
                    request.method.as_str(),
                    "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
                ) {
                    return Err(InputError::new(format!(
                        "case {:?} request.method {:?} must be GET, POST, PUT, PATCH, DELETE, \
                         HEAD or OPTIONS",
                        case.name, request.method
                    )));
                }
                validate_http_path(
                    &format!("case {:?} request.path", case.name),
                    &request.path,
                    1024,
                )?;
                validate_headers(
                    &format!("case {:?} request.headers", case.name),
                    &request.headers,
                )?;
                validate_headers(
                    &format!("case {:?} expected_headers", case.name),
                    &case.expected_headers,
                )?;
                if !behaviour.record
                    && case.expected_status.is_none()
                    && case.expected_body.is_none()
                    && case.expected_headers.is_empty()
                    && case.recording.is_none()
                {
                    return Err(InputError::new(format!(
                        "case {:?} must carry expected_status, expected_headers, expected_body \
                         or a recording",
                        case.name
                    )));
                }
            }
        }
    }
    Ok(())
}

/// What a `github` job does: one bounded GitHub API operation, worker-side with no Pod.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GithubOperation {
    PrState,
    PrChecks,
    PrFiles,
    PrComments,
    Issue,
    IssueComments,
    Branch,
    Compare,
    PrComment,
    IssueComment,
}

impl GithubOperation {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PrState => "pr_state",
            Self::PrChecks => "pr_checks",
            Self::PrFiles => "pr_files",
            Self::PrComments => "pr_comments",
            Self::Issue => "issue",
            Self::IssueComments => "issue_comments",
            Self::Branch => "branch",
            Self::Compare => "compare",
            Self::PrComment => "pr_comment",
            Self::IssueComment => "issue_comment",
        }
    }

    /// Whether this operation writes (on `CODING_OUTPUT_REPOS`) rather than reads.
    #[must_use]
    pub fn is_write(self) -> bool {
        matches!(self, Self::PrComment | Self::IssueComment)
    }

    /// Whether the operation addresses a numbered PR/issue.
    #[must_use]
    pub fn needs_number(self) -> bool {
        !matches!(self, Self::Branch | Self::Compare)
    }
}

/// The closed input of a `github` job.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GithubSpec {
    pub operation: GithubOperation,
    /// `owner/name` on github.com.
    pub repo: String,
    /// PR or issue number for the numbered operations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<u64>,
    /// Branch/ref for `branch` and `compare` (the head ref).
    #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
    pub git_ref: Option<String>,
    /// Base ref for `compare`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    /// Comment body for `pr_comment`/`issue_comment` (at most 65,536 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// List page (default 1) for the paged read operations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<u32>,
    /// Items per page (default 100, at most 100).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_page: Option<u32>,
}

/// The longest comment body accepted.
pub const MAX_GITHUB_COMMENT_BYTES: usize = 65_536;

fn validate_github(spec: &GithubSpec) -> Result<(), InputError> {
    validate_repo_shape("input.github.repo", &spec.repo)?;
    if spec.operation.needs_number() {
        if spec.number.is_none_or(|number| number == 0) {
            return Err(InputError::new(format!(
                "input.github.number must be a positive PR or issue number for {}",
                spec.operation.as_str()
            )));
        }
    } else if spec.number.is_some() {
        return Err(InputError::new(format!(
            "input.github.number is not used by {}",
            spec.operation.as_str()
        )));
    }
    match spec.operation {
        GithubOperation::Branch | GithubOperation::Compare => {
            let Some(git_ref) = &spec.git_ref else {
                return Err(InputError::new(format!(
                    "input.github.ref is required for {}",
                    spec.operation.as_str()
                )));
            };
            validate_output_ref("input.github.ref", git_ref)?;
        }
        _ if spec.git_ref.is_some() => {
            return Err(InputError::new(format!(
                "input.github.ref is not used by {}",
                spec.operation.as_str()
            )));
        }
        _ => {}
    }
    if spec.operation == GithubOperation::Compare {
        let Some(base) = &spec.base else {
            return Err(InputError::new("input.github.base is required for compare"));
        };
        validate_output_ref("input.github.base", base)?;
    } else if spec.base.is_some() {
        return Err(InputError::new(format!(
            "input.github.base is not used by {}",
            spec.operation.as_str()
        )));
    }
    if spec.operation.is_write() {
        let Some(body) = &spec.body else {
            return Err(InputError::new(format!(
                "input.github.body is required for {}",
                spec.operation.as_str()
            )));
        };
        if body.trim().is_empty() || body.len() > MAX_GITHUB_COMMENT_BYTES {
            return Err(InputError::new(format!(
                "input.github.body must be 1..={MAX_GITHUB_COMMENT_BYTES} bytes after trimming"
            )));
        }
    } else if spec.body.is_some() {
        return Err(InputError::new(format!(
            "input.github.body is only valid for pr_comment or issue_comment, not {}",
            spec.operation.as_str()
        )));
    }
    if let Some(page) = spec.page
        && (page == 0 || page > 1000)
    {
        return Err(InputError::new("input.github.page must be 1..=1000"));
    }
    if let Some(per_page) = spec.per_page
        && !(1..=100).contains(&per_page)
    {
        return Err(InputError::new("input.github.per_page must be 1..=100"));
    }
    Ok(())
}

/// Where a `github_op` delivery writes. Bounds are enforced before a row exists, because the
/// worker performs this with the App's write token: a caller must not be able to choose an
/// arbitrary host, ref or unbounded text.
// reason: OutputSpec mirrors the flat github_op output flags; `allow_moved_base` is the fourth independent opt-in
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OutputSpec {
    /// The target repository, `owner/name` on github.com.
    pub repo: String,
    /// The branch the PR is based on; default `main`.
    #[serde(default = "default_base")]
    pub base: String,
    /// The created branch is `<prefix>/<job id>`; default `coding/deliver`.
    #[serde(default = "default_branch_prefix")]
    pub branch_prefix: String,
    /// The PR title; required and bounded.
    pub title: String,
    /// The PR body; default empty, bounded.
    #[serde(default)]
    pub body: String,
    /// An explicit branch name (create or update); must start with `<branch_prefix>/`. Used to
    /// keep one branch and one PR across iterative deliveries instead of `<prefix>/<job id>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// The commit message; default `<title>\n\n<body>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_message: Option<String>,
    /// Open the PR as a draft.
    #[serde(default, skip_serializing_if = "is_false")]
    pub draft: bool,
    /// Deliver only paths matching these globs (at most 64); empty means every path.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Skip paths matching these globs (at most 64).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// A workspace subtree whose contents become the repository root. Omitted = the workspace
    /// root. A workspace imported under `sources/a` delivers to its repository with `root:
    /// "sources/a"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    /// Delete paths that were imported from this repository base and are absent from the
    /// delivered subtree. Default false: overlay only (add/modify), never delete.
    #[serde(default, skip_serializing_if = "is_false")]
    pub prune: bool,
    /// After creating or updating the PR, mark a draft PR ready for review.
    #[serde(default, skip_serializing_if = "is_false")]
    pub mark_ready: bool,
    /// Deliver even when the repo's base branch moved past the workspace base, provided the
    /// delivered paths do not intersect the paths changed upstream since the workspace base;
    /// default false (refuse `workspace_base_stale`).
    #[serde(default)]
    pub allow_moved_base: bool,
    /// The commit the delivery branch must be at. A branch that is elsewhere, or does not exist,
    /// is refused (`output_branch_moved`). It also states that the caller has seen that commit,
    /// so a path both sides changed takes the workspace's version instead of
    /// `output_branch_conflict`. Omitted: the delivery goes on top of whatever head it finds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_head: Option<String>,
}

fn default_base() -> String {
    "main".to_owned()
}

fn default_branch_prefix() -> String {
    "coding/deliver".to_owned()
}

/// The caps [`validate_output`] enforces. GitHub's own limits are larger; these bound what a
/// single job may ask the worker to write.
const MAX_OUTPUT_REPO_BYTES: usize = 140;
const MAX_OUTPUT_REF_BYTES: usize = 200;
const MAX_OUTPUT_TITLE_BYTES: usize = 200;
const MAX_OUTPUT_BODY_BYTES: usize = 60_000;
const MAX_OUTPUT_MESSAGE_BYTES: usize = 10_000;
/// At most this many delivery targets in one `github_op` job.
const MAX_DELIVERY_OUTPUTS: usize = 16;

/// Why an [`OutputSpec`] was refused.
fn validate_output(output: &OutputSpec) -> Result<(), InputError> {
    validate_output_repo(&output.repo)?;
    validate_output_ref("output.base", &output.base)?;
    validate_output_ref("output.branch_prefix", &output.branch_prefix)?;
    if output.branch_prefix.ends_with('/') {
        return Err(InputError::new(
            "output.branch_prefix must not end with '/'",
        ));
    }
    let title = output.title.trim();
    if title.is_empty() || title.len() > MAX_OUTPUT_TITLE_BYTES {
        return Err(InputError::new(format!(
            "output.title must be 1..={MAX_OUTPUT_TITLE_BYTES} bytes after trimming"
        )));
    }
    if output.body.len() > MAX_OUTPUT_BODY_BYTES {
        return Err(InputError::new(format!(
            "output.body is {} bytes, over the {MAX_OUTPUT_BODY_BYTES}-byte cap",
            output.body.len()
        )));
    }
    if let Some(branch) = &output.branch {
        validate_output_ref("output.branch", branch)?;
        let expected_prefix = format!("{}/", output.branch_prefix);
        if !branch.starts_with(&expected_prefix) || branch.as_str() == expected_prefix {
            return Err(InputError::new(format!(
                "output.branch {branch:?} must start with {expected_prefix:?} followed by a name"
            )));
        }
        if crate::github_gateway::is_protected_branch(branch, None) {
            return Err(InputError::new(format!(
                "output.branch {branch:?} is a protected branch; deliver to a branch of its own"
            )));
        }
        if *branch == output.base {
            return Err(InputError::new(format!(
                "output.branch {branch:?} is the base branch; a delivery needs a branch of its own"
            )));
        }
    }
    if let Some(head) = &output.expected_head
        && !(head.len() == 40 && head.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    {
        return Err(InputError::new(
            "output.expected_head must be a full lowercase 40-character commit SHA",
        ));
    }
    if let Some(message) = &output.commit_message
        && (message.trim().is_empty() || message.len() > MAX_OUTPUT_MESSAGE_BYTES)
    {
        return Err(InputError::new(format!(
            "output.commit_message must be 1..={MAX_OUTPUT_MESSAGE_BYTES} bytes after trimming"
        )));
    }
    for (field, globs) in [("include", &output.include), ("exclude", &output.exclude)] {
        if globs.len() > 64 {
            return Err(InputError::new(format!(
                "output.{field} carries more than 64 globs"
            )));
        }
        for glob in globs {
            if glob.is_empty() || glob.len() > 256 {
                return Err(InputError::new(format!(
                    "output.{field} entry must be 1..=256 bytes"
                )));
            }
        }
    }
    if let Some(root) = &output.root {
        crate::workspace::validate_path(root)
            .map_err(|error| InputError::new(format!("output.root: {error}")))?;
    }
    crate::workspace::PathFilter::for_delivery(&output.include, &output.exclude)
        .map_err(|error| InputError::new(format!("output include/exclude: {error}")))?;
    Ok(())
}

fn validate_output_repo(repo: &str) -> Result<(), InputError> {
    validate_repo_shape("output.repo", repo)
}

/// The `owner/name` shape a GitHub repository must have, shared by a delivery's target and a
/// read's source. `field` names the offending field in the error.
fn validate_repo_shape(field: &str, repo: &str) -> Result<(), InputError> {
    let mut parts = repo.split('/');
    let (Some(owner), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(InputError::new(format!(
            "{field} must be exactly `owner/name`"
        )));
    };
    if repo.len() > MAX_OUTPUT_REPO_BYTES || repo.contains("..") {
        return Err(InputError::new(format!("{field} is malformed")));
    }
    // GitHub *logins* are alphanumeric + hyphen, 1..=39, and may not begin or end with a
    // hyphen (no dots or underscores). Repository names additionally allow `.` and `_` — and a
    // name like `.github` is legitimate, so a leading dot is allowed on the NAME only.
    let owner_ok = !owner.is_empty()
        && owner.len() <= 39
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !owner.starts_with('-')
        && !owner.ends_with('-');
    let name_ok = !name.is_empty()
        && name.len() <= 100
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && name != "."
        && name != "..";
    if !owner_ok || !name_ok {
        return Err(InputError::new(format!(
            "{field} must be `owner/name`: the owner is a GitHub login (1..=39 alphanumeric/\
             hyphen, no leading or trailing hyphen) and the name is 1..=100 of [A-Za-z0-9._-]"
        )));
    }
    Ok(())
}

fn validate_output_ref(field: &str, value: &str) -> Result<(), InputError> {
    let valid = value.len() <= MAX_OUTPUT_REF_BYTES
        && crate::ref_name::problem(value).is_none()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'));
    if !valid {
        return Err(InputError::new(format!(
            "{field} must be a git ref: 1..={MAX_OUTPUT_REF_BYTES} characters of [A-Za-z0-9._/-], \
             no leading '-', no '..', and no part between slashes that is empty, starts with '.' \
             or ends with '.lock'"
        )));
    }
    Ok(())
}

/// One source of a multi-source job: the name it is materialised under and the profile its plan
/// runs under. The pair is explicit because a unified run checks a Rust target and its pinned
/// Python sources in one Pod.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NamedSource {
    /// The directory name: `/tmp/sources/<name>`.
    pub name: String,
    /// The toolchain family this source's plan runs under.
    pub profile: Profile,
    /// Where this source comes from.
    pub source: Source,
    /// Optional subdirectory inside the materialised tree to run the plan in (for a workspace
    /// holding several projects, e.g. `sources/billing`). Omitted means the tree root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
}

/// Where the code under test comes from. Tagged by `kind`, so a typo is a parse error rather than
/// a source the runner silently cannot materialise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Source {
    /// Files carried inline with the request; written to the work dir before the plan runs.
    Inline { files: Vec<InlineFile> },
    /// A bounded clone of a git repository at one ref.
    ///
    /// `token` is set by the worker only, and only for a github.com URL: a short-lived GitHub App
    /// installation token that lets the clone reach a private repository. A request that sets it
    /// is refused, so a caller cannot make the Pod present a credential of its choosing.
    Git {
        url: String,
        #[serde(rename = "ref", default = "default_ref")]
        git_ref: String,
        #[serde(default = "default_depth")]
        depth: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token: Option<String>,
    },
    /// A durable workspace tree created through `POST /api/workspaces`.
    ///
    /// A request names `id` and optionally `revision`: the worker snapshots the workspace's
    /// tree into the ordinary upload transport at claim time, so the runner never learns about
    /// workspaces. When `revision` is set, a job for a workspace that has moved is refused with
    /// `revision_conflict` when it is submitted. A job that only reads then runs on the revision
    /// it was submitted with, also when the workspace is edited while it waits. A job that returns
    /// changed files or delivers the tree runs on the workspace as it is at the start, and ends
    /// in `revision_conflict` when that is no longer `revision`.
    Workspace {
        id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revision: Option<i64>,
    },
    /// An archive the client uploaded to `POST /api/sources`.
    ///
    /// A request names only `id`. `url`, `token` and `sha256` are filled in by the worker when it
    /// hands the spec to the Pod: the fetch address and the capability token are the server's to
    /// decide, so a caller cannot point a runner at a URL of its choosing.
    Upload {
        id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha256: Option<String>,
    },
}

/// One file of an inline source. `path` is relative and checked by [`JobInput::validate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct InlineFile {
    pub path: String,
    pub text: String,
}

fn default_depth() -> u32 {
    1
}

/// Why [`JobInput::validate`] rejected a request. The route renders this as the service's one
/// error envelope; `code` is always `"invalid_job_input"`, so a client branches on one value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputError {
    pub code: &'static str,
    pub message: String,
}

impl InputError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            code: "invalid_job_input",
            message: message.into(),
        }
    }
}

/// Kinds that cannot run without code. One place inside this module, so the requirement and the
/// error message cannot drift apart. `image_scan` scans an image reference, not a tree, and is the
/// one kind deliberately absent here.
fn needs_source(kind: JobKind) -> bool {
    matches!(
        kind,
        JobKind::Test
            | JobKind::Lint
            | JobKind::Build
            | JobKind::Check
            | JobKind::Command
            | JobKind::Evaluate
            | JobKind::Format
            | JobKind::Lock
            | JobKind::Scan
            | JobKind::Analyze
            | JobKind::CrateMap
            | JobKind::DependencyUpgrade
            | JobKind::Sbom
            | JobKind::SbomVulns
            | JobKind::Graph
            | JobKind::Diagram
            | JobKind::Architecture
            | JobKind::Traceability
            | JobKind::Impact
            | JobKind::Redundancy
            | JobKind::Contract
            | JobKind::Hunt
            | JobKind::DevEnvBuild
    )
}

/// The worker-side code-intelligence batch kinds that accept `input.intelligence`.
fn is_intelligence_kind(kind: JobKind) -> bool {
    matches!(
        kind,
        JobKind::Graph
            | JobKind::Diagram
            | JobKind::Architecture
            | JobKind::Traceability
            | JobKind::Impact
            | JobKind::Redundancy
    )
}

/// The two kinds that read a repository through the App instead of running a source tree.
fn is_read_kind(kind: JobKind) -> bool {
    matches!(kind, JobKind::RepoTree | JobKind::RepoFile)
}

/// Why a [`ReadSpec`] was refused. Both kinds accept a branch, tag or commit ref under the same
/// git-ref grammar a delivery's base uses; the worker resolves the ref to its commit and reports
/// what it pinned. `repo_file` also requires a relative path.
fn validate_read(read: &ReadSpec, kind: JobKind) -> Result<(), InputError> {
    validate_repo_shape("input.read.repo", &read.repo)?;
    validate_output_ref("input.read.ref", &read.git_ref)?;
    if kind == JobKind::RepoFile {
        let Some(path) = &read.path else {
            return Err(InputError::new(
                "kind repo_file requires input.read.path: the file to return",
            ));
        };
        validate_path(path)?;
    } else if let Some(path) = &read.path {
        validate_path(path)?;
    }
    if let Some(prefix) = &read.prefix {
        validate_path(prefix)?;
    }
    if let Some(limit) = read.limit
        && (limit == 0 || limit > MAX_READ_LIMIT)
    {
        return Err(InputError::new(format!(
            "input.read.limit must be 1..={MAX_READ_LIMIT}"
        )));
    }
    Ok(())
}

impl JobInput {
    /// Enforce the input contract for `kind`: a source is required for the kinds that run code,
    /// and every source that is present must be materialisable.
    ///
    /// # Errors
    ///
    /// `InputError` naming the first violated rule: a source missing for a code-running kind,
    /// or a source field that is malformed, out of range or not allowed for its variant.
    #[allow(clippy::too_many_lines)] // reason: one linear contract; order of checks is the message.
    pub fn validate(&self, kind: JobKind) -> Result<(), InputError> {
        // The delivery target is checked BEFORE the whole-input JSON cap: a bounded field must
        // report its own cap, not the generic serialisation one (a 60 KB body is over the body
        // cap and also over the input cap; the body message is the actionable one).
        if kind == JobKind::GithubOp {
            if self.output.is_some() && !self.outputs.is_empty() {
                return Err(InputError::new(
                    "input.output and input.outputs are mutually exclusive; send one target with \
                     output or several with outputs",
                ));
            }
            let targets = self.delivery_outputs();
            if targets.is_empty() {
                return Err(InputError::new(
                    "kind github_op requires input.output {repo, title} or input.outputs: there \
                     is nothing to deliver without it",
                ));
            }
            if targets.len() > MAX_DELIVERY_OUTPUTS {
                return Err(InputError::new(format!(
                    "input.outputs carries {} targets, over the {MAX_DELIVERY_OUTPUTS}-target cap",
                    targets.len()
                )));
            }
            for output in targets {
                validate_output(output)?;
            }
            match &self.source {
                Some(Source::Upload { .. } | Source::Inline { .. } | Source::Workspace { .. }) => {}
                Some(Source::Git { .. }) => {
                    return Err(InputError::new(
                        "kind github_op delivers a bounded tree, not a clone: input.source must \
                         be an upload, inline, or workspace source. A git source is refused \
                         because a delivery names the files it changes",
                    ));
                }
                None => {
                    return Err(InputError::new(
                        "kind github_op requires input.source (an upload, inline or workspace \
                         tree) — the output to deliver",
                    ));
                }
            }
        } else if self.output.is_some() || !self.outputs.is_empty() {
            return Err(InputError::new(format!(
                "kind {} must not set input.output or input.outputs; only github_op delivers",
                kind.as_str()
            )));
        }
        if is_read_kind(kind) {
            self.validate_read_kind(kind)?;
        } else if self.read.is_some() {
            return Err(InputError::new(format!(
                "kind {} must not set input.read; only repo_tree and repo_file read a repository",
                kind.as_str()
            )));
        }
        self.validate_shape(kind)?;
        self.validate_command(kind)?;
        if kind == JobKind::RepoCreate {
            let Some(spec) = &self.repo_create else {
                return Err(InputError::new(
                    "kind repo_create requires input.repo_create {repo, private?, description?}",
                ));
            };
            validate_repo_shape("input.repo_create.repo", &spec.repo)?;
            if self.source.is_some()
                || !self.sources.is_empty()
                || self.image.is_some()
                || self.output.is_some()
                || !self.outputs.is_empty()
                || self.github.is_some()
                || self.read.is_some()
                || self.parity.is_some()
                || self.evaluate.is_some()
                || self.analyze.is_some()
            {
                return Err(InputError::new(
                    "kind repo_create creates an empty repository: it must not carry a source, \
                     image, output, read, parity, evaluate or analyze field",
                ));
            }
            if let Some(description) = &spec.description
                && (description.trim().is_empty() || description.len() > 350)
            {
                return Err(InputError::new(
                    "input.repo_create.description must be 1..=350 bytes after trimming",
                ));
            }
        } else if self.repo_create.is_some() {
            return Err(InputError::new(format!(
                "kind {} must not set input.repo_create; only repo_create creates a repository",
                kind.as_str()
            )));
        }
        self.validate_options(kind)?;
        if kind == JobKind::ImageScan {
            let has_source = self.source.is_some();
            let has_sources = !self.sources.is_empty();
            match (&self.image, has_source, has_sources) {
                (Some(_), true, _) | (Some(_), _, true) => {
                    return Err(InputError::new(
                        "kind image_scan scans either input.image or a source tree with a \
                         Dockerfile, never both; omit input.source and input.sources when \
                         input.image is set",
                    ));
                }
                (Some(image), false, false) => validate_image_ref(image)?,
                (None, true, false) => {}
                (None, _, true) => {
                    return Err(InputError::new(
                        "kind image_scan with a source tree takes one input.source (with a \
                         Dockerfile), not input.sources",
                    ));
                }
                (None, false, false) => {
                    return Err(InputError::new(
                        "kind image_scan requires input.image (a container image reference) or \
                         input.source (a tree containing a Dockerfile whose FROM base images are \
                         scanned)",
                    ));
                }
            }
        } else if self.image.is_some() {
            return Err(InputError::new(format!(
                "kind {} must not set input.image; only image_scan scans a container image",
                kind.as_str()
            )));
        }
        self.validate_upgrade(kind)?;
        self.validate_analyze(kind)?;
        if self
            .analyze
            .as_ref()
            .is_some_and(|analyze| analyze.base_snapshot.is_some())
        {
            return Err(InputError::new(
                "input.analyze.base_snapshot is prepared by the worker; a request must not set \
                 it",
            ));
        }
        self.validate_contract(kind)?;
        self.validate_ci_wait(kind)?;
        self.validate_hunt(kind)?;
        self.validate_closure_audit(kind)?;
        self.validate_dev_env_build(kind)?;
        if kind == JobKind::Github {
            let Some(spec) = &self.github else {
                return Err(InputError::new(
                    "kind github requires input.github {operation, repo}: there is nothing to do \
                     without it",
                ));
            };
            if self.source.is_some()
                || !self.sources.is_empty()
                || self.image.is_some()
                || self.output.is_some()
                || self.read.is_some()
                || self.parity.is_some()
                || self.evaluate.is_some()
                || self.repo_create.is_some()
                || self.upgrade.is_some()
            {
                return Err(InputError::new(
                    "kind github carries only input.github; it must not set a source, image, \
                     output, read, parity, evaluate, repo_create or upgrade field",
                ));
            }
            validate_github(spec)?;
        } else if self.github.is_some() {
            return Err(InputError::new(format!(
                "kind {} must not set input.github; only github reads or comments",
                kind.as_str()
            )));
        }
        self.validate_analyze(kind)?;
        self.validate_intelligence(kind)?;
        if kind == JobKind::ParityPerf {
            return Err(InputError::new(
                "kind parity_perf is not implemented: no consumer requests a latency/throughput \
                 comparison and shared-hardware timing is not a deterministic parity verdict; \
                 use parity_openapi, parity_schema or parity_behaviour",
            ));
        }
        match kind {
            JobKind::ParityOpenapi => {
                let Some(parity) = &self.parity else {
                    return Err(InputError::new(
                        "kind parity_openapi requires input.parity {target, routes?}: there is \
                         nothing to compare without it",
                    ));
                };
                validate_parity_openapi(parity, &self.sources)?;
            }
            JobKind::ParitySchema => {
                let Some(parity) = &self.parity else {
                    return Err(InputError::new(
                        "kind parity_schema requires input.parity {target?, schema?}: there is \
                         nothing to compare without it",
                    ));
                };
                let default = ParitySchemaSpec::default();
                validate_parity_schema(
                    parity,
                    parity.schema.as_ref().unwrap_or(&default),
                    &self.sources,
                )?;
            }
            JobKind::ParityBehaviour => {
                let Some(parity) = &self.parity else {
                    return Err(InputError::new(
                        "kind parity_behaviour requires input.parity {target?, behaviour}: there \
                         is nothing to compare without it",
                    ));
                };
                let Some(behaviour) = &parity.behaviour else {
                    return Err(InputError::new(
                        "kind parity_behaviour requires input.parity.behaviour {cases, sides}: \
                         there is nothing to replay without it",
                    ));
                };
                validate_parity_behaviour(parity, behaviour, &self.sources)?;
            }
            _ => {
                if self.parity.is_some() {
                    return Err(InputError::new(format!(
                        "kind {} must not set input.parity; only parity_openapi, parity_schema and \
                         parity_behaviour compare",
                        kind.as_str()
                    )));
                }
            }
        }
        if kind == JobKind::Evaluate {
            let Some(evaluate) = &self.evaluate else {
                return Err(InputError::new(
                    "kind evaluate requires input.evaluate {} (it may carry `changes`, \
                     `expected_revision` and `profile`)",
                ));
            };
            if let Some(plan) = evaluate.kind
                && !matches!(
                    plan,
                    JobKind::Check | JobKind::Test | JobKind::Lint | JobKind::Build
                )
            {
                return Err(InputError::new(
                    "input.evaluate.kind must be check, test, lint or build",
                ));
            }
            if self.sources.is_empty() {
                if !matches!(self.source, Some(Source::Workspace { .. })) {
                    return Err(InputError::new(
                        "kind evaluate runs against a workspace: input.source must be \
                         {\"kind\": \"workspace\", \"id\": …} or input.sources must name \
                         workspace slices",
                    ));
                }
                if evaluate.target.is_some() {
                    return Err(InputError::new(
                        "input.evaluate.target names a slice and is only valid with input.sources",
                    ));
                }
            } else {
                if !self
                    .sources
                    .iter()
                    .all(|named| matches!(named.source, Source::Workspace { .. }))
                {
                    return Err(InputError::new(
                        "kind evaluate with input.sources requires every source to be a workspace",
                    ));
                }
                if evaluate.profile.is_some() {
                    return Err(InputError::new(
                        "input.evaluate.profile is only valid with a single workspace source; \
                         each named slice carries its own profile",
                    ));
                }
                let target = evaluate
                    .target
                    .as_deref()
                    .or_else(|| {
                        self.sources
                            .iter()
                            .any(|named| named.name == "target")
                            .then_some("target")
                    })
                    .or_else(|| (self.sources.len() == 1).then_some(self.sources[0].name.as_str()))
                    .ok_or_else(|| {
                        InputError::new(
                            "kind evaluate with several sources requires input.evaluate.target \
                             naming the slice whose workspace is evaluated",
                        )
                    })?;
                if !self.sources.iter().any(|named| named.name == target) {
                    return Err(InputError::new(format!(
                        "input.evaluate.target {target:?} names no source in input.sources"
                    )));
                }
            }
            if evaluate.changes.len() > crate::workspace::MAX_APPLY_OPS {
                return Err(InputError::new(format!(
                    "input.evaluate.changes carries {} operations, over the {}-operation cap",
                    evaluate.changes.len(),
                    crate::workspace::MAX_APPLY_OPS
                )));
            }
            for op in &evaluate.changes {
                for path in crate::workspace::op_paths(op) {
                    crate::workspace::validate_path(path)
                        .map_err(|error| InputError::new(error.to_string()))?;
                }
            }
        } else if self.evaluate.is_some() {
            return Err(InputError::new(format!(
                "kind {} must not set input.evaluate; only evaluate trials edits",
                kind.as_str()
            )));
        }
        if self.source.is_none() && self.sources.is_empty() && needs_source(kind) {
            return Err(InputError::new(format!(
                "kind {} requires input.source or input.sources",
                kind.as_str()
            )));
        }
        self.validate_transport(kind)?;
        Ok(())
    }

    /// Bound the input only where the Pod env transport actually carries it. Worker-side kinds
    /// (`github_op`, `repo_create`, repository reads) spawn no Pod and are bounded by their own
    /// field caps; `evaluate` applies `changes` in the worker and strips them before the spec is
    /// sent, so only the prepared input is capped and the changes have their own larger cap.
    fn validate_transport(&self, kind: JobKind) -> Result<(), InputError> {
        let to_bytes = |value: &Self| {
            serde_json::to_string(value)
                .map(|json| json.len())
                .map_err(|err| InputError::new(format!("input could not be serialised: {err}")))
        };
        if kind == JobKind::Evaluate {
            let mut prepared = self.clone();
            let changes_bytes = match prepared.evaluate.as_ref() {
                Some(evaluate) => serde_json::to_string(&evaluate.changes)
                    .map(|json| json.len())
                    .map_err(|err| {
                        InputError::new(format!("changes could not be serialised: {err}"))
                    })?,
                None => 0,
            };
            if changes_bytes > MAX_EVALUATE_CHANGES_BYTES {
                return Err(InputError::new(format!(
                    "input.evaluate.changes serialises to {changes_bytes} bytes, over the \
                     {MAX_EVALUATE_CHANGES_BYTES}-byte cap"
                )));
            }
            prepared.evaluate = None;
            let bytes = to_bytes(&prepared)?;
            if bytes > MAX_INPUT_JSON_BYTES {
                return Err(InputError::new(format!(
                    "the prepared evaluate input serialises to {bytes} bytes, over the \
                     {MAX_INPUT_JSON_BYTES}-byte cap"
                )));
            }
            return Ok(());
        }
        if matches!(
            kind,
            JobKind::GithubOp
                | JobKind::RepoCreate
                | JobKind::RepoTree
                | JobKind::RepoFile
                | JobKind::ClosureAudit
        ) {
            return Ok(());
        }
        let bytes = to_bytes(self)?;
        if bytes > MAX_INPUT_JSON_BYTES {
            return Err(InputError::new(format!(
                "input serialises to {bytes} bytes, over the {MAX_INPUT_JSON_BYTES}-byte cap \
                 (escaping counts against it)"
            )));
        }
        Ok(())
    }

    /// The URLs of every `git` source in whichever form this input uses, for the allowlist check.
    #[must_use]
    pub fn git_source_urls(&self) -> Vec<&str> {
        let mut urls = Vec::new();
        if let Some(Source::Git { url, .. }) = &self.source {
            urls.push(url.as_str());
        }
        for named in &self.sources {
            if let Source::Git { url, .. } = &named.source {
                urls.push(url.as_str());
            }
        }
        urls
    }

    /// The option fields a job may set, checked before a row exists.
    #[allow(clippy::too_many_lines)]
    fn validate_options(&self, kind: JobKind) -> Result<(), InputError> {
        // `evaluate` runs a runnable plan chosen by `input.evaluate.kind` (default `check`) under
        // `input.evaluate.profile` (or the detected tree profile); its options are validated
        // against that underlying plan, matching what the worker hands the Pod.
        let effective_kind = if kind == JobKind::Evaluate {
            self.evaluate
                .as_ref()
                .and_then(|spec| spec.kind)
                .unwrap_or(JobKind::Check)
        } else {
            kind
        };
        let profiles: Vec<Profile> = if self.sources.is_empty() {
            let profile = if kind == JobKind::Evaluate {
                self.evaluate
                    .as_ref()
                    .and_then(|spec| spec.profile)
                    .unwrap_or(self.profile)
            } else {
                self.profile
            };
            vec![profile]
        } else {
            self.sources.iter().map(|named| named.profile).collect()
        };
        if self.options.coverage {
            if effective_kind != JobKind::Test {
                return Err(InputError::new(
                    "input.options.coverage is only valid for kind test",
                ));
            }
            if let Some(profile) = profiles.iter().find(|profile| !profile.supports_coverage()) {
                return Err(InputError::new(format!(
                    "input.options.coverage is not supported for profile {}",
                    profile.as_str()
                )));
            }
        }
        if self.options.list_tests {
            if effective_kind != JobKind::Test {
                return Err(InputError::new(
                    "input.options.list_tests is only valid for kind test",
                ));
            }
            if let Some(profile) = profiles
                .iter()
                .find(|profile| !profile.supports_list_tests())
            {
                return Err(InputError::new(format!(
                    "input.options.list_tests is not supported for profile {}: no bounded test \
                     lister is compiled in",
                    profile.as_str()
                )));
            }
            if self.options.coverage {
                return Err(InputError::new(
                    "input.options.list_tests and input.options.coverage are mutually exclusive: \
                     listing tests does not run them",
                ));
            }
            if self.options.race {
                return Err(InputError::new(
                    "input.options.list_tests and input.options.race are mutually exclusive: \
                     listing tests does not run them",
                ));
            }
            if self.options.test_filter.is_some() {
                return Err(InputError::new(
                    "input.options.test_filter is not valid with input.options.list_tests; list \
                     the tests first, then send a filtered test job",
                ));
            }
        }
        if self.options.race {
            if effective_kind != JobKind::Test {
                return Err(InputError::new(
                    "input.options.race is only valid for a go test job",
                ));
            }
            if let Some(profile) = profiles.iter().find(|profile| **profile != Profile::Go) {
                return Err(InputError::new(format!(
                    "input.options.race is only valid for profile go, not {}",
                    profile.as_str()
                )));
            }
        }
        if let Some(filter) = &self.options.test_filter
            && (filter.trim().is_empty()
                || filter.len() > MAX_TEST_FILTER_BYTES
                || filter.chars().any(char::is_control))
        {
            return Err(InputError::new(format!(
                "input.options.test_filter must be 1..={MAX_TEST_FILTER_BYTES} bytes with no \
                 control characters"
            )));
        }
        self.validate_test_run_options(effective_kind, &profiles)?;
        self.validate_build_selection(effective_kind, &profiles)?;
        if let Some(paths) = &self.options.paths {
            if let Some(prefix) = &paths.prefix {
                let trimmed = prefix.trim_end_matches('/');
                if trimmed.is_empty() {
                    return Err(InputError::new(
                        "input.options.paths.prefix must be a non-empty relative path",
                    ));
                }
                crate::workspace::validate_path(trimmed).map_err(|error| {
                    InputError::new(format!("input.options.paths.prefix: {error}"))
                })?;
            }
            for (field, globs) in [("include", &paths.include), ("exclude", &paths.exclude)] {
                if globs.len() > 64 {
                    return Err(InputError::new(format!(
                        "input.options.paths.{field} carries more than 64 globs"
                    )));
                }
                for glob in globs {
                    if glob.is_empty() || glob.len() > 256 {
                        return Err(InputError::new(format!(
                            "input.options.paths.{field} entry must be 1..=256 bytes"
                        )));
                    }
                }
            }
            crate::workspace::PathFilter::for_delivery(&paths.include, &paths.exclude).map_err(
                |error| InputError::new(format!("input.options.paths include/exclude: {error}")),
            )?;
        }
        if self.options.integration {
            if !matches!(kind, JobKind::Test | JobKind::Check) {
                return Err(InputError::new(
                    "input.options.integration is only valid for kind test or check",
                ));
            }
            if let Some(profile) = profiles
                .iter()
                .copied()
                .find(|profile| !matches!(profile, Profile::Java | Profile::Go | Profile::CSharp))
            {
                return Err(InputError::new(format!(
                    "input.options.integration is not supported for profile {}: integration                      plans exist for java, go and csharp",
                    profile.as_str()
                )));
            }
            if self.options.coverage {
                return Err(InputError::new(
                    "input.options.integration and input.options.coverage are mutually exclusive",
                ));
            }
            if self.options.list_tests {
                return Err(InputError::new(
                    "input.options.integration and input.options.list_tests are mutually                      exclusive: listing tests does not run them",
                ));
            }
        }
        if !self.options.build_args.is_empty() {
            if !matches!(
                kind,
                JobKind::Test | JobKind::Check | JobKind::Build | JobKind::Lint
            ) {
                return Err(InputError::new(
                    "input.options.build_args is only valid for kind test, check, build or lint",
                ));
            }
            crate::runner::command::validate_build_args(&profiles, &self.options.build_args)
                .map_err(InputError::new)?;
        }
        Ok(())
    }

    /// `packages`, `features` and `test_targets`: each name becomes part of one cargo argument, so
    /// only plain names pass, and a job that would ignore them is refused.
    fn validate_build_selection(
        &self,
        effective_kind: JobKind,
        profiles: &[Profile],
    ) -> Result<(), InputError> {
        type NameRule = fn(&str) -> bool;
        let options = &self.options;
        let fields: [(&str, &[String], usize, NameRule, &str); 3] = [
            (
                "packages",
                &options.packages,
                MAX_BUILD_PACKAGES,
                |name| plain_cargo_name(name, b""),
                "an exact package name (letters, digits, _ and -)",
            ),
            (
                "features",
                &options.features,
                MAX_BUILD_FEATURES,
                plain_feature_name,
                "one feature name, <feature> or <package>/<feature>",
            ),
            (
                "test_targets",
                &options.test_targets,
                MAX_TEST_TARGETS,
                |name| plain_cargo_name(name, b"."),
                "an exact integration test target name, without a path or .rs",
            ),
        ];
        for (field, names, cap, valid, rule) in fields {
            if names.is_empty() {
                continue;
            }
            let test_only = field == "test_targets";
            let runnable = if test_only {
                effective_kind == JobKind::Test
            } else {
                matches!(
                    effective_kind,
                    JobKind::Test | JobKind::Lint | JobKind::Check | JobKind::Build
                )
            };
            if !runnable {
                return Err(InputError::new(format!(
                    "input.options.{field} is only valid for kind {}, not {}",
                    if test_only {
                        "test"
                    } else {
                        "test, lint, check or build"
                    },
                    effective_kind.as_str()
                )));
            }
            if let Some(profile) = profiles.iter().find(|profile| **profile != Profile::Rust) {
                return Err(InputError::new(format!(
                    "input.options.{field} is only valid for profile rust, not {}",
                    profile.as_str()
                )));
            }
            if self.sources.len() > 1 {
                return Err(InputError::new(format!(
                    "input.options.{field} needs a job with one source: the names belong to one \
                     workspace, and this job has {}",
                    self.sources.len()
                )));
            }
            if names.len() > cap {
                return Err(InputError::new(format!(
                    "input.options.{field} carries {} names, over the cap of {cap}",
                    names.len()
                )));
            }
            for (index, name) in names.iter().enumerate() {
                if !valid(name) {
                    return Err(InputError::new(format!(
                        "input.options.{field} entry {name:?} must be {rule}, at most \
                         {MAX_BUILD_NAME_BYTES} bytes"
                    )));
                }
                if names[..index].contains(name) {
                    return Err(InputError::new(format!(
                        "input.options.{field} names {name:?} twice"
                    )));
                }
            }
        }
        Ok(())
    }

    /// `no_fail_fast`, `partition` and `test_threads`: nextest-only, so refused wherever they
    /// would otherwise be silently ignored.
    fn validate_test_run_options(
        &self,
        effective_kind: JobKind,
        profiles: &[Profile],
    ) -> Result<(), InputError> {
        let options = &self.options;
        for (field, set) in [
            ("no_fail_fast", options.no_fail_fast),
            ("partition", options.partition.is_some()),
            ("test_threads", options.test_threads.is_some()),
        ] {
            if !set {
                continue;
            }
            if !matches!(effective_kind, JobKind::Test | JobKind::Check) {
                return Err(InputError::new(format!(
                    "input.options.{field} is only valid for kind test or check"
                )));
            }
            if let Some(profile) = profiles.iter().find(|profile| **profile != Profile::Rust) {
                return Err(InputError::new(format!(
                    "input.options.{field} is only valid for profile rust, not {}",
                    profile.as_str()
                )));
            }
            if options.list_tests {
                return Err(InputError::new(format!(
                    "input.options.{field} and input.options.list_tests are mutually exclusive: \
                     listing tests does not run them"
                )));
            }
        }
        if let Some(partition) = &options.partition {
            if effective_kind != JobKind::Test {
                return Err(InputError::new(
                    "input.options.partition is only valid for kind test: every shard of a check \
                     would repeat its lint steps",
                ));
            }
            if options.coverage {
                return Err(InputError::new(
                    "input.options.partition and input.options.coverage are mutually exclusive: \
                     one shard's coverage report is partial",
                ));
            }
            if parse_test_partition(partition).is_none() {
                return Err(InputError::new(format!(
                    "input.options.partition must be count:M/N or hash:M/N with \
                     1 <= M <= N <= {MAX_TEST_PARTITIONS}"
                )));
            }
        }
        if let Some(threads) = options.test_threads
            && !(1..=MAX_TEST_THREADS).contains(&threads)
        {
            return Err(InputError::new(format!(
                "input.options.test_threads must be 1..={MAX_TEST_THREADS}"
            )));
        }
        Ok(())
    }

    /// `input.dev_env_build` is only for `dev_env_build`: one bounded Containerfile build over
    /// an uploaded capability-token source, with a declared content hash and base digest.
    fn validate_dev_env_build(&self, kind: JobKind) -> Result<(), InputError> {
        if kind != JobKind::DevEnvBuild {
            if self.dev_env_build.is_some() {
                return Err(InputError::new(format!(
                    "kind {} must not set input.dev_env_build; only dev_env_build builds a \
                     Containerfile",
                    kind.as_str()
                )));
            }
            return Ok(());
        }
        let Some(spec) = &self.dev_env_build else {
            return Err(InputError::new(
                "kind dev_env_build requires input.dev_env_build {content_hash, base_image, \
                 containerfile, context, args?}",
            ));
        };
        if !self.sources.is_empty() {
            return Err(InputError::new(
                "kind dev_env_build runs against one source: input.sources is not supported; send \
                 input.source",
            ));
        }
        match &self.source {
            Some(Source::Upload { .. }) => {}
            Some(_) => {
                return Err(InputError::new(
                    "kind dev_env_build requires an upload source: the worker snapshots the \
                     bounded build context into the capability-token transport, and a git source \
                     would place a GitHub credential in the builder Pod",
                ));
            }
            None => {
                return Err(InputError::new(
                    "kind dev_env_build requires input.source (an upload source carrying the \
                     bounded build context)",
                ));
            }
        }
        let hash_ok = spec.content_hash.len() == 64
            && spec
                .content_hash
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        if !hash_ok {
            return Err(InputError::new(
                "input.dev_env_build.content_hash must be 64 lowercase hex characters",
            ));
        }
        let Some((base_name, base_digest)) = spec.base_image.split_once('@') else {
            return Err(InputError::new(
                "input.dev_env_build.base_image must be digest-pinned as name@sha256:<64 hex>",
            ));
        };
        let digest_hex = base_digest.strip_prefix("sha256:").unwrap_or_default();
        let base_ok = !base_name.is_empty()
            && digest_hex.len() == 64
            && digest_hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        if !base_ok {
            return Err(InputError::new(
                "input.dev_env_build.base_image must be digest-pinned as name@sha256:<64 hex>",
            ));
        }
        crate::workspace::validate_path(&spec.containerfile).map_err(|error| {
            InputError::new(format!("input.dev_env_build.containerfile: {error}"))
        })?;
        if spec.context != "." {
            crate::workspace::validate_path(&spec.context).map_err(|error| {
                InputError::new(format!("input.dev_env_build.context: {error}"))
            })?;
        }
        crate::dev_env::validate_build_args_for_job(&spec.args)
            .map_err(|message| InputError::new(format!("input.dev_env_build.args: {message}")))?;
        Ok(())
    }

    /// `input.command` is only for `command`: one bounded, allowlisted argv on one source.
    fn validate_command(&self, kind: JobKind) -> Result<(), InputError> {
        if kind != JobKind::Command {
            if self.command.is_some() {
                return Err(InputError::new(format!(
                    "kind {} must not set input.command; only command runs one bounded argv",
                    kind.as_str()
                )));
            }
            return Ok(());
        }
        let Some(command) = &self.command else {
            return Err(InputError::new(
                "kind command requires input.command {argv, cwd?, mutates?, services?, timeout?}",
            ));
        };
        if !self.sources.is_empty() {
            return Err(InputError::new(
                "kind command runs against one source: input.sources is not supported; send \
                 input.source",
            ));
        }
        crate::runner::command::validate_spec(command).map_err(InputError::new)?;
        Ok(())
    }

    /// `input.contract` is only for `contract`, which requires its spec and a source tree.
    fn validate_contract(&self, kind: JobKind) -> Result<(), InputError> {
        if kind != JobKind::Contract {
            if self.contract.is_some() {
                return Err(InputError::new(format!(
                    "kind {} must not set input.contract; only contract checks contracts",
                    kind.as_str()
                )));
            }
            return Ok(());
        }
        let Some(spec) = &self.contract else {
            return Err(InputError::new(
                "kind contract requires input.contract {mode, paths?}: there is nothing to check \
                 without it",
            ));
        };
        crate::contracts::validate_spec(spec).map_err(InputError::new)?;
        Ok(())
    }

    /// `input.ci_wait` is only for `ci_wait`, which polls GitHub without a source tree.
    fn validate_ci_wait(&self, kind: JobKind) -> Result<(), InputError> {
        if kind != JobKind::CiWait {
            if self.ci_wait.is_some() {
                return Err(InputError::new(format!(
                    "kind {} must not set input.ci_wait; only ci_wait polls GitHub CI state",
                    kind.as_str()
                )));
            }
            return Ok(());
        }
        let Some(spec) = &self.ci_wait else {
            return Err(InputError::new(
                "kind ci_wait requires input.ci_wait {repo, pr? or commit?}: there is nothing to \
                 watch without it",
            ));
        };
        if self.source.is_some() || !self.sources.is_empty() {
            return Err(InputError::new(
                "kind ci_wait polls GitHub without code: input.source and input.sources must be \
                 omitted",
            ));
        }
        crate::ci_wait::validate_spec(spec).map_err(|error| InputError::new(error.message))?;
        Ok(())
    }

    /// `input.hunt` is only for `hunt`, which requires its spec and a source tree.
    fn validate_hunt(&self, kind: JobKind) -> Result<(), InputError> {
        if kind != JobKind::Hunt {
            if self.hunt.is_some() {
                return Err(InputError::new(format!(
                    "kind {} must not set input.hunt; only hunt runs bug-hunter findings",
                    kind.as_str()
                )));
            }
            return Ok(());
        }
        let Some(spec) = &self.hunt else {
            return Err(InputError::new(
                "kind hunt requires input.hunt {profile?, include?, exclude?}: there is nothing \
                 to hunt without it",
            ));
        };
        if !self.sources.is_empty() {
            return Err(InputError::new(
                "kind hunt runs against one source: input.sources is not supported; send \
                 input.source",
            ));
        }
        if self.source.is_none() {
            return Err(InputError::new(
                "kind hunt requires input.source: a tree to hunt",
            ));
        }
        crate::hunt::validate_spec(spec).map_err(InputError::new)?;
        Ok(())
    }

    /// `input.closure_audit` is only for `closure_audit`; it needs one source tree and a spec.
    fn validate_closure_audit(&self, kind: JobKind) -> Result<(), InputError> {
        if kind != JobKind::ClosureAudit {
            if self.closure_audit.is_some() {
                return Err(InputError::new(format!(
                    "kind {} must not set input.closure_audit; only closure_audit audits closed work",
                    kind.as_str()
                )));
            }
            return Ok(());
        }
        let Some(spec) = &self.closure_audit else {
            return Err(InputError::new(
                "kind closure_audit requires input.closure_audit {mode?, snapshot?, baseline_job_id?}",
            ));
        };
        crate::closure_audit::validate_spec(spec).map_err(InputError::new)?;
        if spec.mode.as_deref() == Some("snapshot") {
            if self.source.is_some() || !self.sources.is_empty() {
                return Err(InputError::new(
                    "kind closure_audit in snapshot mode reads GitHub without code: input.source                      and input.sources must be omitted",
                ));
            }
            return Ok(());
        }
        if !self.sources.is_empty() {
            return Err(InputError::new(
                "kind closure_audit runs against one source: input.sources is not supported; send \
                 input.source",
            ));
        }
        if self.source.is_none() {
            return Err(InputError::new(
                "kind closure_audit requires input.source: a tree to audit",
            ));
        }
        Ok(())
    }

    /// `input.upgrade` is only for `dependency_upgrade`; package names are bounded and simple.
    fn validate_upgrade(&self, kind: JobKind) -> Result<(), InputError> {
        if kind != JobKind::DependencyUpgrade {
            if self.upgrade.is_some() {
                return Err(InputError::new(format!(
                    "kind {} must not set input.upgrade; only dependency_upgrade may set it",
                    kind.as_str()
                )));
            }
            return Ok(());
        }
        let Some(upgrade) = &self.upgrade else {
            return Ok(());
        };
        if upgrade.packages.len() > 64 {
            return Err(InputError::new(
                "input.upgrade.packages carries more than 64 packages",
            ));
        }
        for package in &upgrade.packages {
            if !valid_upgrade_package_name(package) {
                return Err(InputError::new(format!(
                    "input.upgrade.packages entry {package:?} must be 1..=128 characters of a \
                     package name, npm @scope/name or Go module path"
                )));
            }
        }
        Ok(())
    }

    /// `input.intelligence` is only for the six code-intelligence batch kinds; diagram kinds
    /// and formats and analysis names are closed, and a source is required (single form).
    #[allow(clippy::too_many_lines)] // reason: one closed per-kind schema check; splitting hides the rules.
    fn validate_intelligence(&self, kind: JobKind) -> Result<(), InputError> {
        if !is_intelligence_kind(kind) {
            if self.intelligence.is_some() {
                return Err(InputError::new(format!(
                    "kind {} must not set input.intelligence; only graph, diagram, architecture, \
                     traceability, impact and redundancy read code intelligence",
                    kind.as_str()
                )));
            }
            return Ok(());
        }
        if !self.sources.is_empty() {
            return Err(InputError::new(format!(
                "kind {} runs over one source: input.sources is not supported; send input.source",
                kind.as_str()
            )));
        }
        let Some(source) = &self.source else {
            return Err(InputError::new(format!(
                "kind {} requires input.source {{kind: inline|upload|workspace|git}}",
                kind.as_str()
            )));
        };
        if let Source::Git { url, .. } = source
            && crate::github_app::github_repo_from_url(url).is_none()
        {
            return Err(InputError::new(format!(
                "kind {} runs worker-side with no Pod: a git source must be a github.com \
                 repository URL",
                kind.as_str()
            )));
        }
        let Some(spec) = &self.intelligence else {
            if kind == JobKind::Diagram {
                return Err(InputError::new(
                    "kind diagram requires input.intelligence.diagrams naming at least one diagram",
                ));
            }
            return Ok(());
        };
        if spec.include.len() > MAX_INTELLIGENCE_GLOBS
            || spec.exclude.len() > MAX_INTELLIGENCE_GLOBS
        {
            return Err(InputError::new(format!(
                "input.intelligence include/exclude accept at most {MAX_INTELLIGENCE_GLOBS} globs"
            )));
        }
        for glob in spec.include.iter().chain(spec.exclude.iter()) {
            if glob.is_empty() || glob.len() > 256 {
                return Err(InputError::new(
                    "input.intelligence include/exclude entries must be 1..=256 bytes",
                ));
            }
        }
        crate::workspace::PathFilter::new(
            spec.path_prefix.as_deref(),
            &spec.include,
            &spec.exclude,
        )
        .map_err(|error| InputError::new(format!("input.intelligence: {error}")))?;
        if !spec.analyses.is_empty() {
            if kind != JobKind::Graph {
                return Err(InputError::new(format!(
                    "kind {} must not set input.intelligence.analyses; only graph runs analyses",
                    kind.as_str()
                )));
            }
            for name in &spec.analyses {
                if crate::intelligence::analyses::AnalysisKind::parse(name).is_none() {
                    return Err(InputError::new(format!(
                        "input.intelligence.analyses entry {name:?}; expected cycles, coupling, \
                         routes, dead_code or boundaries"
                    )));
                }
            }
        }
        if !spec.diagrams.is_empty() || kind == JobKind::Diagram {
            if kind != JobKind::Diagram {
                return Err(InputError::new(format!(
                    "kind {} must not set input.intelligence.diagrams; only diagram generates \
                     diagrams",
                    kind.as_str()
                )));
            }
            if spec.diagrams.is_empty() {
                return Err(InputError::new(
                    "kind diagram requires input.intelligence.diagrams naming at least one diagram",
                ));
            }
            if spec.diagrams.len() > MAX_INTELLIGENCE_DIAGRAMS {
                return Err(InputError::new(format!(
                    "input.intelligence.diagrams carries {} entries, over the \
                     {MAX_INTELLIGENCE_DIAGRAMS}-diagram cap",
                    spec.diagrams.len()
                )));
            }
            for item in &spec.diagrams {
                let kind_name = item.kind.as_str();
                if crate::intelligence::diagrams::parse_kind(kind_name).is_none() {
                    return Err(InputError::new(format!(
                        "input.intelligence.diagrams kind {kind_name:?}; expected class, \
                         package, component, sequence, er or use_case"
                    )));
                }
                for format in &item.formats {
                    if crate::intelligence::diagrams::parse_format(format).is_none() {
                        return Err(InputError::new(format!(
                            "input.intelligence.diagrams format {format:?}; expected \
                             conveyor_uml, mermaid, plantuml or dot"
                        )));
                    }
                }
            }
        }
        if !spec.anchors.is_empty() {
            if kind != JobKind::Traceability {
                return Err(InputError::new(format!(
                    "kind {} must not set input.intelligence.anchors; only traceability resolves \
                     anchors",
                    kind.as_str()
                )));
            }
            if spec.anchors.len() > MAX_INTELLIGENCE_ANCHORS {
                return Err(InputError::new(format!(
                    "input.intelligence.anchors carries {} entries, over the \
                     {MAX_INTELLIGENCE_ANCHORS}-anchor cap",
                    spec.anchors.len()
                )));
            }
        }
        if !spec.paths.is_empty() || spec.include_workspace_diff.is_some() {
            if kind != JobKind::Impact {
                if !spec.paths.is_empty() {
                    return Err(InputError::new(format!(
                        "kind {} must not set input.intelligence.paths; only impact reports \
                         changed paths",
                        kind.as_str()
                    )));
                }
                return Err(InputError::new(format!(
                    "kind {} must not set input.intelligence.include_workspace_diff; only impact \
                     uses the workspace diff",
                    kind.as_str()
                )));
            }
            if spec.paths.len() > MAX_INTELLIGENCE_PATHS {
                return Err(InputError::new(format!(
                    "input.intelligence.paths carries {} entries, over the \
                     {MAX_INTELLIGENCE_PATHS}-path cap",
                    spec.paths.len()
                )));
            }
            for path in &spec.paths {
                crate::workspace::validate_path(path).map_err(|error| {
                    InputError::new(format!("input.intelligence.paths: {error}"))
                })?;
            }
        }
        Ok(())
    }

    /// Validate only the analyze request contract (`input.analyze`), without the request-shape
    /// source rules. The runner receives a worker-prepared spec whose upload/git/workspace
    /// sources are server-materialized (`url`/`token`/`sha256`), which the client-request
    /// source validator deliberately refuses; the runner validates the materialized source
    /// itself.
    ///
    /// # Errors
    ///
    /// The same `InputError` [`Self::validate`] returns for an invalid analyze scope, family
    /// list, duplication option or kind.
    pub fn validate_analyze_options(&self) -> Result<(), InputError> {
        self.validate_analyze(JobKind::Analyze)
    }

    /// `input.analyze` is only for `analyze`; family names are closed and unique, the scope
    /// globs are bounded relative patterns and duplication options are bounded and only valid
    /// when the duplication family is selected.
    #[allow(clippy::too_many_lines)] // reason: one linear contract over scope and duplication options.
    fn validate_analyze(&self, kind: JobKind) -> Result<(), InputError> {
        if kind != JobKind::Analyze {
            if self.analyze.is_some() {
                return Err(InputError::new(format!(
                    "kind {} must not set input.analyze; only analyze selects families",
                    kind.as_str()
                )));
            }
            return Ok(());
        }
        let Some(analyze) = &self.analyze else {
            return Ok(());
        };
        let mut seen = std::collections::HashSet::new();
        for family in &analyze.families {
            if !seen.insert(*family) {
                return Err(InputError::new(format!(
                    "input.analyze.families repeats {:?}",
                    family.as_str()
                )));
            }
        }
        let scope = &analyze.scope;
        if let Some(prefix) = &scope.path_prefix {
            crate::workspace::validate_path(prefix).map_err(|error| {
                InputError::new(format!("input.analyze.scope.path_prefix: {error}"))
            })?;
        }
        validate_analyze_globs("include", &scope.include)?;
        validate_analyze_globs("exclude", &scope.exclude)?;
        if scope.languages.len() > MAX_ANALYZE_SCOPE_LANGUAGES {
            return Err(InputError::new(format!(
                "input.analyze.scope.languages carries {} entries, over the \
                 {MAX_ANALYZE_SCOPE_LANGUAGES}-language cap",
                scope.languages.len()
            )));
        }
        for language in &scope.languages {
            if canonical_analyze_language(language).is_none() {
                return Err(InputError::new(format!(
                    "input.analyze.scope.languages names unknown language {language:?}"
                )));
            }
        }
        let duplication = &analyze.duplication;
        let uses_duplication =
            analyze.families.is_empty() || analyze.families.contains(&AnalyzeFamily::Duplication);
        if !uses_duplication && !duplication.is_default() {
            return Err(InputError::new(
                "input.analyze.duplication is only valid when input.analyze.families is empty \
                 or includes duplication",
            ));
        }
        if let Some(min_tokens) = duplication.min_tokens
            && !(1..=MAX_DUPLICATION_MIN_TOKENS).contains(&min_tokens)
        {
            return Err(InputError::new(format!(
                "input.analyze.duplication.min_tokens must be between 1 and \
                 {MAX_DUPLICATION_MIN_TOKENS}"
            )));
        }
        if let Some(min_lines) = duplication.min_lines
            && !(1..=MAX_DUPLICATION_MIN_LINES).contains(&min_lines)
        {
            return Err(InputError::new(format!(
                "input.analyze.duplication.min_lines must be between 1 and \
                 {MAX_DUPLICATION_MIN_LINES}"
            )));
        }
        if let Some(similarity) = duplication.min_similarity_bp
            && similarity > 10_000
        {
            return Err(InputError::new(
                "input.analyze.duplication.min_similarity_bp must be between 0 and 10000",
            ));
        }
        if let Some(threshold) = duplication.threshold_bp
            && threshold > 10_000
        {
            return Err(InputError::new(
                "input.analyze.duplication.threshold_bp must be between 0 and 10000",
            ));
        }
        if let Some(min_tokens) = duplication.block_min_tokens
            && !(1..=10_000).contains(&min_tokens)
        {
            return Err(InputError::new(
                "input.analyze.duplication.block_min_tokens must be between 1 and 10000",
            ));
        }
        if let Some(min_lines) = duplication.block_min_lines
            && !(1..=1_000).contains(&min_lines)
        {
            return Err(InputError::new(
                "input.analyze.duplication.block_min_lines must be between 1 and 1000",
            ));
        }
        let mut seen_kinds = std::collections::HashSet::new();
        for kind in &duplication.kinds {
            if !seen_kinds.insert(*kind) {
                return Err(InputError::new(format!(
                    "input.analyze.duplication.kinds repeats {:?}",
                    kind.as_str()
                )));
            }
        }
        match duplication.mode {
            DuplicationMode::Bounded => {
                if duplication.budget.is_some() {
                    return Err(InputError::new(
                        "input.analyze.duplication.budget is only valid when \
                         input.analyze.duplication.mode is exhaustive",
                    ));
                }
                if duplication.cursor.is_some() {
                    return Err(InputError::new(
                        "input.analyze.duplication.cursor is only valid when \
                         input.analyze.duplication.mode is exhaustive",
                    ));
                }
            }
            DuplicationMode::Exhaustive => {
                if let Some(budget) = &duplication.budget
                    && budget.max_pairs_verified == 0
                {
                    return Err(InputError::new(
                        "input.analyze.duplication.budget.max_pairs_verified must be at least 1",
                    ));
                }
                if let Some(cursor) = &duplication.cursor
                    && parse_duplication_cursor(cursor).is_none()
                {
                    return Err(InputError::new(
                        "input.analyze.duplication.cursor is malformed: expected \
                         pairs:<next_pair_ordinal> (non-negative decimal, no leading zeros)",
                    ));
                }
            }
        }
        let documentation = &analyze.documentation;
        let uses_documentation =
            analyze.families.is_empty() || analyze.families.contains(&AnalyzeFamily::Documentation);
        if !uses_documentation && !documentation.is_default() {
            return Err(InputError::new(
                "input.analyze.documentation is only valid when input.analyze.families is empty \
                 or includes documentation",
            ));
        }
        if let Some(max_files) = documentation.max_files
            && !(1..=MAX_DOCUMENTATION_MAX_FILES).contains(&max_files)
        {
            return Err(InputError::new(format!(
                "input.analyze.documentation.max_files must be between 1 and \
                 {MAX_DOCUMENTATION_MAX_FILES}"
            )));
        }
        let design = &analyze.design;
        let uses_design =
            analyze.families.is_empty() || analyze.families.contains(&AnalyzeFamily::Design);
        if !uses_design && !design.is_default() {
            return Err(InputError::new(
                "input.analyze.design is only valid when input.analyze.families is empty or \
                 includes design",
            ));
        }
        if let Some(max) = design.max_function_length
            && !(1..=MAX_DESIGN_MAX_FUNCTION_LENGTH).contains(&max)
        {
            return Err(InputError::new(format!(
                "input.analyze.design.max_function_length must be between 1 and \
                 {MAX_DESIGN_MAX_FUNCTION_LENGTH}"
            )));
        }
        if let Some(max) = design.max_parameters
            && !(1..=MAX_DESIGN_MAX_PARAMETERS).contains(&max)
        {
            return Err(InputError::new(format!(
                "input.analyze.design.max_parameters must be between 1 and \
                 {MAX_DESIGN_MAX_PARAMETERS}"
            )));
        }
        if let Some(max) = design.max_nesting_depth
            && !(1..=MAX_DESIGN_MAX_NESTING_DEPTH).contains(&max)
        {
            return Err(InputError::new(format!(
                "input.analyze.design.max_nesting_depth must be between 1 and \
                 {MAX_DESIGN_MAX_NESTING_DEPTH}"
            )));
        }
        if let Some(max) = design.max_fan_out
            && !(1..=MAX_DESIGN_MAX_FAN_OUT).contains(&max)
        {
            return Err(InputError::new(format!(
                "input.analyze.design.max_fan_out must be between 1 and \
                 {MAX_DESIGN_MAX_FAN_OUT}"
            )));
        }
        if design.enabled_rules.len() > MAX_DESIGN_ENABLED_RULES {
            return Err(InputError::new(format!(
                "input.analyze.design.enabled_rules carries {} entries, over the \
                 {MAX_DESIGN_ENABLED_RULES}-rule cap",
                design.enabled_rules.len()
            )));
        }
        let mut seen_design_rules = std::collections::HashSet::new();
        for rule in &design.enabled_rules {
            if !seen_design_rules.insert(*rule) {
                return Err(InputError::new(format!(
                    "input.analyze.design.enabled_rules repeats {:?}",
                    rule.as_str()
                )));
            }
        }
        let tests = &analyze.tests;
        let uses_tests =
            analyze.families.is_empty() || analyze.families.contains(&AnalyzeFamily::Tests);
        if !uses_tests && !tests.is_default() {
            return Err(InputError::new(
                "input.analyze.tests is only valid when input.analyze.families is empty or \
                 includes tests",
            ));
        }
        if let Some(coverage) = &tests.coverage {
            validate_coverage_input("coverage", coverage)?;
        }
        if let Some(base) = &tests.base_coverage {
            validate_coverage_input("base_coverage", base)?;
        }
        for (name, value) in [
            ("lines_bp", tests.thresholds.lines_bp),
            ("functions_bp", tests.thresholds.functions_bp),
            ("branches_bp", tests.thresholds.branches_bp),
        ] {
            if let Some(value) = value
                && value > 10_000
            {
                return Err(InputError::new(format!(
                    "input.analyze.tests.thresholds.{name} must be between 0 and 10000"
                )));
            }
        }
        if tests.flaky_tests.len() > MAX_TESTS_FLAKY_TESTS {
            return Err(InputError::new(format!(
                "input.analyze.tests.flaky_tests carries {} entries, over the \
                 {MAX_TESTS_FLAKY_TESTS}-entry cap",
                tests.flaky_tests.len()
            )));
        }
        for name in &tests.flaky_tests {
            if name.trim().is_empty() {
                return Err(InputError::new(
                    "input.analyze.tests.flaky_tests must not contain empty names",
                ));
            }
            if name.len() > MAX_TESTS_FLAKY_NAME_BYTES {
                return Err(InputError::new(format!(
                    "input.analyze.tests.flaky_tests contains a name over \
                     {MAX_TESTS_FLAKY_NAME_BYTES} bytes"
                )));
            }
            if name.chars().any(char::is_control) {
                return Err(InputError::new(
                    "input.analyze.tests.flaky_tests must not contain control characters",
                ));
            }
        }
        let data_architecture = &analyze.data_architecture;
        let uses_data_architecture = analyze.families.is_empty()
            || analyze.families.contains(&AnalyzeFamily::DataArchitecture);
        if !uses_data_architecture && !data_architecture.is_default() {
            return Err(InputError::new(
                "input.analyze.data_architecture is only valid when input.analyze.families is \
                 empty or includes data_architecture",
            ));
        }
        if data_architecture.applied.len() > MAX_DATA_ARCHITECTURE_APPLIED {
            return Err(InputError::new(format!(
                "input.analyze.data_architecture.applied carries {} entries, over the \
                 {MAX_DATA_ARCHITECTURE_APPLIED}-entry cap",
                data_architecture.applied.len()
            )));
        }
        let mut seen_applied = std::collections::HashSet::new();
        for entry in &data_architecture.applied {
            crate::workspace::validate_path(&entry.path).map_err(|error| {
                InputError::new(format!(
                    "input.analyze.data_architecture.applied.path: {error}"
                ))
            })?;
            if !seen_applied.insert(entry.path.as_str()) {
                return Err(InputError::new(format!(
                    "input.analyze.data_architecture.applied repeats {:?}",
                    entry.path
                )));
            }
            let checksum = entry.checksum.trim();
            if checksum.is_empty() {
                return Err(InputError::new(
                    "input.analyze.data_architecture.applied.checksum must not be empty",
                ));
            }
            if checksum.len() > MAX_DATA_ARCHITECTURE_CHECKSUM_BYTES {
                return Err(InputError::new(format!(
                    "input.analyze.data_architecture.applied.checksum is over \
                     {MAX_DATA_ARCHITECTURE_CHECKSUM_BYTES} bytes"
                )));
            }
            if checksum.chars().any(char::is_control) {
                return Err(InputError::new(
                    "input.analyze.data_architecture.applied.checksum must not contain control \
                     characters",
                ));
            }
        }
        if let Some(changed) = &analyze.changed {
            if changed.is_empty() {
                return Err(InputError::new(
                    "input.analyze.changed must set base_revision or changed_lines",
                ));
            }
            if let Some(base) = &changed.base_revision {
                if base.trim().is_empty() {
                    return Err(InputError::new(
                        "input.analyze.changed.base_revision must not be empty",
                    ));
                }
                if base.len() > MAX_CHANGED_BASE_REVISION_BYTES {
                    return Err(InputError::new(format!(
                        "input.analyze.changed.base_revision is over \
                         {MAX_CHANGED_BASE_REVISION_BYTES} bytes"
                    )));
                }
                if base.chars().any(char::is_control) {
                    return Err(InputError::new(
                        "input.analyze.changed.base_revision must not contain control characters",
                    ));
                }
            }
            if changed.changed_lines.len() > MAX_CHANGED_LINE_RANGES {
                return Err(InputError::new(format!(
                    "input.analyze.changed.changed_lines carries {} entries, over the \
                     {MAX_CHANGED_LINE_RANGES}-range cap",
                    changed.changed_lines.len()
                )));
            }
            let mut changed_files = std::collections::HashSet::new();
            for range in &changed.changed_lines {
                crate::workspace::validate_path(&range.path).map_err(|error| {
                    InputError::new(format!("input.analyze.changed.changed_lines: {error}"))
                })?;
                if range.start_line == 0 {
                    return Err(InputError::new(
                        "input.analyze.changed.changed_lines.start_line must be at least 1",
                    ));
                }
                if range.end_line < range.start_line {
                    return Err(InputError::new(
                        "input.analyze.changed.changed_lines.end_line must be at least \
                         start_line",
                    ));
                }
                changed_files.insert(range.path.as_str());
            }
            if changed_files.len() > MAX_CHANGED_FILES {
                return Err(InputError::new(format!(
                    "input.analyze.changed.changed_lines names {} files, over the \
                     {MAX_CHANGED_FILES}-file cap",
                    changed_files.len()
                )));
            }
        }
        Ok(())
    }

    /// The read requirements: a `read` body, no source tree, and a valid [`ReadSpec`].
    fn validate_read_kind(&self, kind: JobKind) -> Result<(), InputError> {
        let Some(read) = &self.read else {
            return Err(InputError::new(format!(
                "kind {} requires input.read {{repo, ref}}: there is nothing to read without it",
                kind.as_str()
            )));
        };
        if self.source.is_some() || !self.sources.is_empty() {
            return Err(InputError::new(format!(
                "kind {} reads a repository: input.source and input.sources must be omitted",
                kind.as_str()
            )));
        }
        validate_read(read, kind)
    }

    /// The delivery targets of a `github_op` job (`output` or `outputs`), in order.
    #[must_use]
    pub fn delivery_outputs(&self) -> Vec<&OutputSpec> {
        match &self.output {
            Some(one) => vec![one],
            None => self.outputs.iter().collect(),
        }
    }

    /// Every upload id this input references, in whichever form it uses.
    ///
    /// The route checks each one belongs to the caller before a row exists: without that, a
    /// foreign or stale id is accepted here and only refused by the worker at claim time, after
    /// the caller has been told 202.
    #[must_use]
    pub fn upload_source_ids(&self) -> Vec<&str> {
        let mut ids = Vec::new();
        if let Some(Source::Upload { id, .. }) = &self.source {
            ids.push(id.as_str());
        }
        for named in &self.sources {
            if let Source::Upload { id, .. } = &named.source {
                ids.push(id.as_str());
            }
        }
        ids
    }

    /// Every workspace id this input references, in whichever form it uses.
    #[must_use]
    pub fn workspace_source_ids(&self) -> Vec<&str> {
        let mut ids = Vec::new();
        if let Some(Source::Workspace { id, .. }) = &self.source {
            ids.push(id.as_str());
        }
        for named in &self.sources {
            if let Source::Workspace { id, .. } = &named.source {
                ids.push(id.as_str());
            }
        }
        ids
    }

    /// The rules that hold for every kind, including the ones that run no code.
    fn validate_shape(&self, _kind: JobKind) -> Result<(), InputError> {
        if self.source.is_some() && !self.sources.is_empty() {
            return Err(InputError::new(
                "input.source and input.sources are mutually exclusive; send exactly one form",
            ));
        }
        if let Some(source) = &self.source {
            validate_source(source)?;
        }
        if !self.sources.is_empty() {
            if !self.profile.is_rust() {
                return Err(InputError::new(
                    "input.profile must be omitted when input.sources is used: each named source \
                     carries its own profile",
                ));
            }
            if self.sources.len() > MAX_SOURCES {
                return Err(InputError::new(format!(
                    "input.sources carries {} sources, over the {MAX_SOURCES}-source cap",
                    self.sources.len()
                )));
            }
            let mut names = std::collections::HashSet::with_capacity(self.sources.len());
            let mut inline_total = 0usize;
            for named in &self.sources {
                if !valid_source_name(&named.name) {
                    return Err(InputError::new(format!(
                        "source name {:?} must match ^[a-z][a-z0-9-]{{0,{}}}",
                        named.name,
                        MAX_SOURCE_NAME_BYTES - 1
                    )));
                }
                if !names.insert(named.name.as_str()) {
                    return Err(InputError::new(format!(
                        "input.sources repeats the name {:?}",
                        named.name
                    )));
                }
                validate_source(&named.source)?;
                if let Some(root) = &named.root {
                    crate::workspace::validate_path(root).map_err(|error| {
                        InputError::new(format!("source {:?} root: {error}", named.name))
                    })?;
                }
                inline_total = inline_total.saturating_add(inline_bytes(&named.source));
            }
            // The per-source cap bounds one tree; this bounds the job, so several inline sources
            // cannot together outgrow the Pod env the whole spec rides in.
            if inline_total > MAX_INLINE_BYTES {
                return Err(InputError::new(format!(
                    "inline sources total {inline_total} bytes, over the {MAX_INLINE_BYTES}-byte cap"
                )));
            }
        }
        Ok(())
    }
}

/// The file text an inline source carries; zero for every source that is a reference.
fn inline_bytes(source: &Source) -> usize {
    match source {
        Source::Inline { files } => files.iter().map(|file| file.text.len()).sum(),
        Source::Git { .. } | Source::Upload { .. } | Source::Workspace { .. } => 0,
    }
}

/// The largest container image reference an `image_scan` job may name.
const MAX_IMAGE_REF_BYTES: usize = 512;

/// A container image reference the scanner can hand to `docker`/`trivy` as one argv word.
///
/// The first byte must be alphanumeric, so the reference can never start with `-` and be read as
/// a flag; the rest is the image grammar (`registry:port/org/name:tag@sha256:…`). This is a bound
/// on the shape only: whether the image exists is the scan's answer, not the API's.
/// Validate one caller-supplied coverage input block (`tests.coverage` or
/// `tests.base_coverage`).
fn validate_coverage_input(field: &str, input: &CoverageInput) -> Result<(), InputError> {
    if let Some(report) = &input.report {
        if input.format.is_none() {
            return Err(InputError::new(format!(
                "input.analyze.tests.{field}.format is required when report is set"
            )));
        }
        if report.len() > MAX_TESTS_COVERAGE_BYTES {
            return Err(InputError::new(format!(
                "input.analyze.tests.{field}.report is {} bytes, over the \
                 {MAX_TESTS_COVERAGE_BYTES}-byte cap",
                report.len()
            )));
        }
    } else if input.coverage_lines.is_none()
        && input.coverage_pct.is_none()
        && input.functions_bp.is_none()
        && input.branches_bp.is_none()
    {
        return Err(InputError::new(format!(
            "input.analyze.tests.{field} must set report or coverage_lines/coverage_pct"
        )));
    }
    if let Some(lines) = &input.coverage_lines
        && lines.covered > lines.total
    {
        return Err(InputError::new(format!(
            "input.analyze.tests.{field}.coverage_lines.covered must not exceed total"
        )));
    }
    if let Some(pct) = input.coverage_pct
        && pct > 100
    {
        return Err(InputError::new(format!(
            "input.analyze.tests.{field}.coverage_pct must be between 0 and 100"
        )));
    }
    for (name, value) in [
        ("functions_bp", input.functions_bp),
        ("branches_bp", input.branches_bp),
    ] {
        if let Some(value) = value
            && value > 10_000
        {
            return Err(InputError::new(format!(
                "input.analyze.tests.{field}.{name} must be between 0 and 10000"
            )));
        }
    }
    Ok(())
}

/// Bounded relative glob list for one analyze scope field.
fn validate_analyze_globs(field: &str, globs: &[String]) -> Result<(), InputError> {
    if globs.len() > MAX_ANALYZE_SCOPE_GLOBS {
        return Err(InputError::new(format!(
            "input.analyze.scope.{field} carries {} entries, over the \
             {MAX_ANALYZE_SCOPE_GLOBS}-glob cap",
            globs.len()
        )));
    }
    for pattern in globs {
        if pattern.is_empty() || pattern.len() > MAX_ANALYZE_SCOPE_GLOB_BYTES {
            return Err(InputError::new(format!(
                "input.analyze.scope.{field}: glob must be 1..={MAX_ANALYZE_SCOPE_GLOB_BYTES} \
                 bytes"
            )));
        }
        if pattern.starts_with('/') || pattern.contains('\\') {
            return Err(InputError::new(format!(
                "input.analyze.scope.{field}: glob {pattern:?} is not a relative pattern"
            )));
        }
        for component in pattern.split('/') {
            if component.is_empty() || component == "." || component == ".." {
                return Err(InputError::new(format!(
                    "input.analyze.scope.{field}: glob {pattern:?} escapes the tree"
                )));
            }
        }
        if globset::Glob::new(pattern).is_err() {
            return Err(InputError::new(format!(
                "input.analyze.scope.{field}: glob {pattern:?} is malformed"
            )));
        }
    }
    Ok(())
}

fn validate_image_ref(image: &str) -> Result<(), InputError> {
    let bytes = image.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= MAX_IMAGE_REF_BYTES
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..].iter().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'/' | b':' | b'@' | b'-')
        });
    if !valid {
        return Err(InputError::new(format!(
            "input.image {image:?} must be a container image reference: \
             1..={MAX_IMAGE_REF_BYTES} bytes, the first ASCII alphanumeric, the rest \
             [A-Za-z0-9._/:@-] (a leading '-' would be read as a flag)"
        )));
    }
    Ok(())
}

/// The source rules. The runner enforces the same rules again on the spec it is handed, so keep
/// the two in step: whatever this function admits must be something the runner can materialise.
#[allow(clippy::too_many_lines)] // reason: one closed match over every source variant.
fn validate_source(source: &Source) -> Result<(), InputError> {
    match source {
        Source::Inline { files } => {
            if files.is_empty() {
                return Err(InputError::new(
                    "inline source must contain at least one file",
                ));
            }
            let mut total = 0usize;
            let mut seen = std::collections::HashSet::with_capacity(files.len());
            for file in files {
                total = total.saturating_add(file.text.len());
                validate_path(&file.path)?;
                if !seen.insert(file.path.as_str()) {
                    return Err(InputError::new(format!(
                        "inline source repeats path {:?}",
                        file.path
                    )));
                }
            }
            if total > MAX_INLINE_BYTES {
                return Err(InputError::new(format!(
                    "inline source is {total} bytes, over the {MAX_INLINE_BYTES}-byte cap"
                )));
            }
            Ok(())
        }
        Source::Git {
            url,
            git_ref,
            depth,
            token,
        } => {
            if token.is_some() {
                return Err(InputError::new(
                    "a git source's token is minted by the server, never supplied by a request",
                ));
            }
            if url.is_empty() || url.len() > 2048 {
                return Err(InputError::new("git url must be 1..=2048 characters"));
            }
            if url.starts_with('-') {
                return Err(InputError::new("git url must not start with '-'"));
            }
            if !(url.starts_with("https://") || url.starts_with("http://")) {
                return Err(InputError::new(
                    "git url must start with https:// or http://",
                ));
            }
            if url
                .chars()
                .any(|c| c.is_ascii_whitespace() || c.is_ascii_control())
            {
                return Err(InputError::new(
                    "git url must not contain whitespace or control characters",
                ));
            }
            if git_ref.is_empty() || git_ref.len() > 200 {
                return Err(InputError::new("git ref must be 1..=200 characters"));
            }
            if git_ref.starts_with('-') || git_ref.starts_with('/') {
                return Err(InputError::new("git ref must not start with '-' or '/'"));
            }
            if git_ref.contains("..") {
                return Err(InputError::new("git ref must not contain '..'"));
            }
            if !git_ref
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-'))
            {
                return Err(InputError::new(
                    "git ref has characters outside [A-Za-z0-9._/-]",
                ));
            }
            if let Some(problem) = crate::ref_name::problem(git_ref) {
                return Err(InputError::new(format!(
                    "git ref {git_ref:?} is not a valid git ref: {problem}"
                )));
            }
            if !(1..=1000).contains(depth) {
                return Err(InputError::new("git depth must be between 1 and 1000"));
            }
            Ok(())
        }
        Source::Upload {
            id,
            url,
            token,
            sha256,
        } => {
            validate_uuid(id, "source id")?;
            if url.is_some() || token.is_some() || sha256.is_some() {
                return Err(InputError::new(
                    "an upload source is created by the server: a request may set only its id",
                ));
            }
            Ok(())
        }
        Source::Workspace { id, revision } => {
            validate_uuid(id, "workspace source id")?;
            if let Some(revision) = revision
                && *revision < 0
            {
                return Err(InputError::new("workspace source revision must be >= 0"));
            }
            Ok(())
        }
    }
}

/// A canonical UUID, as Postgres renders one. The id is cast in SQL, so a malformed one would
/// otherwise surface as a database error rather than a 400 that names the field.
///
/// # Errors
///
/// `InputError` when `value` is not 36 characters or not a canonical hyphenated UUID.
pub fn validate_uuid(value: &str, field: &str) -> Result<(), InputError> {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return Err(InputError::new(format!(
            "{field} must be a 36-character UUID"
        )));
    }
    for (index, byte) in bytes.iter().enumerate() {
        let ok = match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        };
        if !ok {
            return Err(InputError::new(format!("{field} is not a UUID")));
        }
    }
    Ok(())
}

/// A relative path inside the source tree, with no way out of it.
fn validate_path(path: &str) -> Result<(), InputError> {
    if path.is_empty() || path.len() > 512 {
        return Err(InputError::new("file path must be 1..=512 characters"));
    }
    if path.contains('\0') {
        return Err(InputError::new(format!("file path {path:?} contains NUL")));
    }
    if path.starts_with('/') || path.contains('\\') || path.ends_with('/') {
        return Err(InputError::new(format!(
            "file path {path:?} is not a relative file path"
        )));
    }
    for component in path.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(InputError::new(format!(
                "file path {path:?} escapes the source tree"
            )));
        }
    }
    Ok(())
}

/// The one error shape. `retryable` tells a caller whether re-submitting can help.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct JobError {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
    pub retryable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Timings {
    pub queued_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<i64>,
}

/// Longest accepted value of one [`JobContext`] field, in characters.
pub const MAX_JOB_CONTEXT_FIELD_CHARS: usize = 200;

/// Bounded, display-only provenance attached to a job: which project, repository and action
/// submitted it. Never consulted for authorization or execution.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct JobContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
}

impl JobContext {
    /// Check every present field is a bounded, control-character-free string.
    ///
    /// # Errors
    ///
    /// `InputError` naming the first field that is too long or contains a control character.
    pub fn validate(&self) -> Result<(), InputError> {
        for (name, value) in [
            ("project_id", &self.project_id),
            ("project_name", &self.project_name),
            ("repo", &self.repo),
            ("action_id", &self.action_id),
            ("workspace_id", &self.workspace_id),
        ] {
            if let Some(value) = value {
                Self::validate_field(&format!("context.{name}"), value)?;
            }
        }
        Ok(())
    }

    /// Validate one bounded context string (also used by the list `project_id`/`action_id`
    /// filters).
    ///
    /// # Errors
    ///
    /// `InputError` when `value` exceeds [`MAX_JOB_CONTEXT_FIELD_CHARS`] characters or contains a
    /// control character.
    pub fn validate_field(field: &str, value: &str) -> Result<(), InputError> {
        if value.chars().count() > MAX_JOB_CONTEXT_FIELD_CHARS {
            return Err(InputError::new(format!(
                "{field} must be at most {MAX_JOB_CONTEXT_FIELD_CHARS} characters"
            )));
        }
        if value.chars().any(char::is_control) {
            return Err(InputError::new(format!(
                "{field} must not contain control characters"
            )));
        }
        Ok(())
    }

    /// True when no field carries a value, so the job response omits `context` entirely.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        [
            &self.project_id,
            &self.project_name,
            &self.repo,
            &self.action_id,
            &self.workspace_id,
        ]
        .into_iter()
        .all(|value| match value {
            None => true,
            Some(text) => text.is_empty(),
        })
    }
}

/// A job as returned by every read endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Job {
    pub id: String,
    pub kind: JobKind,
    pub status: JobStatus,
    /// A cancellation was asked for while the job was running; the worker confirms it by moving
    /// the job to `cancelled`.
    #[serde(default)]
    pub cancel_requested: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<JobError>,
    /// Optional bounded display metadata (project, repository, action) supplied at submit time;
    /// omitted when the job carries none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<JobContext>,
    /// Where the job runs; omitted for a job that ended before tiers existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<JobTier>,
    /// Set when a light job ran out of memory and was retried once as a heavy job:
    /// `{from, to, reason, attempt}`. The job's result carries the same object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation: Option<Value>,
    pub timings: Timings,
}

fn default_ref() -> String {
    "main".to_owned()
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateJobRequest {
    pub kind: JobKind,
    #[serde(default)]
    pub input: JobInput,
    /// Caller-supplied dedupe key. Unique per tenant: a replay returns the original job.
    #[serde(default)]
    pub idempotency_key: Option<String>,
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u32,
    /// Optional bounded display metadata (project, repository, action), echoed on every read;
    /// never consulted for authorization or execution.
    #[serde(default)]
    pub context: Option<JobContext>,
    /// Ask for a heavier tier than the service would choose: `heavy` gives a light job the large
    /// Pod and a place under the heavy cap. A lighter tier than the classified one is refused.
    #[serde(default)]
    pub tier: Option<JobTier>,
}

fn default_timeout() -> u32 {
    900
}

/// The `POST /api/jobs/status` body. A POST because conveyor's action engine cannot template a
/// path and a GET carries no body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct JobStatusRequest {
    pub id: String,
}

/// First HTTP-level failure code: the request never reached the store.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ErrorBody {
    pub error: ErrorDetail,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ErrorDetail {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
    pub retryable: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_wire_names_are_stable() {
        assert_eq!(JobKind::GithubOp.as_str(), "github_op");
        assert_eq!(JobKind::ParityOpenapi.as_str(), "parity_openapi");
        assert_eq!(JobKind::Sbom.as_str(), "sbom");
        assert_eq!(JobKind::SbomVulns.as_str(), "sbom_vulns");
        assert_eq!(JobKind::ImageScan.as_str(), "image_scan");
        assert_eq!(JobKind::parse("sbom"), Some(JobKind::Sbom));
        assert_eq!(JobKind::parse("sbom_vulns"), Some(JobKind::SbomVulns));
        assert_eq!(JobKind::parse("image_scan"), Some(JobKind::ImageScan));
        assert_eq!(
            serde_json::to_string(&JobKind::DependencyUpgrade).unwrap(),
            "\"dependency_upgrade\""
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn intelligence_batch_kinds_and_spec_are_closed() {
        for (kind, name) in [
            (JobKind::Graph, "graph"),
            (JobKind::Diagram, "diagram"),
            (JobKind::Architecture, "architecture"),
            (JobKind::Traceability, "traceability"),
            (JobKind::Impact, "impact"),
            (JobKind::Redundancy, "redundancy"),
        ] {
            assert_eq!(kind.as_str(), name);
            assert_eq!(JobKind::parse(name), Some(kind));
        }
        let inline = Source::Inline {
            files: vec![InlineFile {
                path: "src/lib.rs".to_owned(),
                text: "pub fn f() {}\n".to_owned(),
            }],
        };
        let bare = JobInput {
            source: Some(inline.clone()),
            ..JobInput::default()
        };
        assert!(bare.validate(JobKind::Graph).is_ok());
        assert!(bare.validate(JobKind::Architecture).is_ok());
        assert!(bare.validate(JobKind::Traceability).is_ok());
        assert!(bare.validate(JobKind::Impact).is_ok());
        assert!(bare.validate(JobKind::Redundancy).is_ok());
        assert!(
            bare.validate(JobKind::Diagram).is_err(),
            "diagram requires at least one diagram"
        );
        assert!(
            bare.validate(JobKind::Check).is_ok(),
            "a plain check input still validates"
        );

        let diagram = JobInput {
            source: Some(inline.clone()),
            intelligence: Some(IntelligenceSpec {
                diagrams: vec![IntelligenceDiagram {
                    kind: "class".to_owned(),
                    formats: Vec::new(),
                }],
                ..IntelligenceSpec::default()
            }),
            ..JobInput::default()
        };
        assert!(diagram.validate(JobKind::Diagram).is_ok());
        assert!(
            diagram.validate(JobKind::Graph).is_err(),
            "diagrams are only for diagram"
        );
        let mut bad_diagram = diagram.clone();
        bad_diagram.intelligence = Some(IntelligenceSpec {
            diagrams: vec![IntelligenceDiagram {
                kind: "flow".to_owned(),
                formats: Vec::new(),
            }],
            ..IntelligenceSpec::default()
        });
        assert!(bad_diagram.validate(JobKind::Diagram).is_err());
        let mut bad_format = diagram;
        bad_format.intelligence = Some(IntelligenceSpec {
            diagrams: vec![IntelligenceDiagram {
                kind: "class".to_owned(),
                formats: vec!["svg".to_owned()],
            }],
            ..IntelligenceSpec::default()
        });
        assert!(bad_format.validate(JobKind::Diagram).is_err());

        let graph = JobInput {
            source: Some(inline.clone()),
            intelligence: Some(IntelligenceSpec {
                analyses: vec!["cycles".to_owned(), "routes".to_owned()],
                ..IntelligenceSpec::default()
            }),
            ..JobInput::default()
        };
        assert!(graph.validate(JobKind::Graph).is_ok());
        assert!(
            graph.validate(JobKind::Architecture).is_err(),
            "analyses are only for graph"
        );
        let mut bad_analysis = graph;
        bad_analysis.intelligence = Some(IntelligenceSpec {
            analyses: vec!["nope".to_owned()],
            ..IntelligenceSpec::default()
        });
        assert!(bad_analysis.validate(JobKind::Graph).is_err());

        let impact = JobInput {
            source: Some(inline.clone()),
            intelligence: Some(IntelligenceSpec {
                paths: vec!["src/lib.rs".to_owned()],
                include_workspace_diff: Some(false),
                ..IntelligenceSpec::default()
            }),
            ..JobInput::default()
        };
        assert!(impact.validate(JobKind::Impact).is_ok());
        assert!(
            impact.validate(JobKind::Graph).is_err(),
            "paths are only for impact"
        );
        let mut bad_path = impact;
        bad_path.intelligence = Some(IntelligenceSpec {
            paths: vec!["../escape".to_owned()],
            ..IntelligenceSpec::default()
        });
        assert!(bad_path.validate(JobKind::Impact).is_err());

        let on_check = JobInput {
            source: Some(inline.clone()),
            intelligence: Some(IntelligenceSpec::default()),
            ..JobInput::default()
        };
        assert!(
            on_check.validate(JobKind::Check).is_err(),
            "non-intelligence kinds must not set input.intelligence"
        );
        let multi = JobInput {
            sources: vec![NamedSource {
                name: "target".to_owned(),
                profile: Profile::Rust,
                source: inline.clone(),
                root: None,
            }],
            ..JobInput::default()
        };
        assert!(
            multi.validate(JobKind::Graph).is_err(),
            "batch kinds take one source"
        );
        let non_github = JobInput {
            source: Some(Source::Git {
                url: "https://example.com/org/repo".to_owned(),
                git_ref: "main".to_owned(),
                depth: 1,
                token: None,
            }),
            ..JobInput::default()
        };
        assert!(
            non_github.validate(JobKind::Graph).is_err(),
            "a worker-side git source must be github.com"
        );
    }

    #[test]
    fn profile_wire_names_and_markers_round_trip() {
        for profile in [
            Profile::Rust,
            Profile::Python,
            Profile::Js,
            Profile::Go,
            Profile::C,
            Profile::Java,
            Profile::CSharp,
        ] {
            assert_eq!(Profile::parse(profile.as_str()), Some(profile));
            assert_eq!(
                serde_json::to_string(&profile).unwrap(),
                format!("\"{}\"", profile.as_str())
            );
        }
        assert_eq!(
            Profile::Java.marker_files(),
            &["pom.xml", "build.gradle", "build.gradle.kts"]
        );
        assert_eq!(Profile::CSharp.marker_files(), &[".sln", ".csproj"]);
        let dir = std::env::temp_dir().join(format!(
            "coding-profile-marker-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        assert!(!Profile::CSharp.has_marker(&dir));
        std::fs::write(dir.join("App.csproj"), "<Project/>").expect("csproj");
        assert!(Profile::CSharp.has_marker(&dir));
        assert!(!Profile::Java.has_marker(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn rust_input(options: JobOptions) -> JobInput {
        JobInput {
            source: Some(Source::Inline {
                files: vec![InlineFile {
                    path: "Cargo.toml".to_owned(),
                    text: "[package]\nname = \"x\"\n".to_owned(),
                }],
            }),
            options,
            ..JobInput::default()
        }
    }

    #[test]
    fn test_run_options_are_omitted_when_absent_and_accepted_when_valid() {
        let json = serde_json::to_string(&rust_input(JobOptions::default())).expect("json");
        for field in ["no_fail_fast", "partition", "test_threads"] {
            assert!(!json.contains(field), "{field} leaked into {json}");
        }
        for partition in ["count:1/1", "count:3/8", "hash:64/64"] {
            let options = JobOptions {
                no_fail_fast: true,
                partition: Some(partition.to_owned()),
                test_threads: Some(MAX_TEST_THREADS),
                ..JobOptions::default()
            };
            let validated = rust_input(options).validate(JobKind::Test);
            assert!(validated.is_ok(), "{partition}: {validated:?}");
        }
        let check = JobOptions {
            no_fail_fast: true,
            test_threads: Some(1),
            ..JobOptions::default()
        };
        assert!(rust_input(check).validate(JobKind::Check).is_ok());
    }

    fn selecting(field: &str, names: &[&str]) -> JobInput {
        rust_input(
            serde_json::from_value(serde_json::json!({ field: names })).expect("known option"),
        )
    }

    #[test]
    fn ps2_plain_names_are_accepted_and_absent_ones_stay_off_the_wire() {
        let json = serde_json::to_string(&rust_input(JobOptions::default())).expect("json");
        for field in ["packages", "features", "test_targets"] {
            assert!(!json.contains(field), "{field} leaked into {json}");
        }
        for kind in [JobKind::Test, JobKind::Lint, JobKind::Check, JobKind::Build] {
            for (field, names) in [
                ("packages", &["alpha", "beta_2-x", "_c"][..]),
                ("features", &["tls", "alpha/tls", "c++20", "v1.2"][..]),
            ] {
                let validated = selecting(field, names).validate(kind);
                assert!(
                    validated.is_ok(),
                    "{field} on {}: {validated:?}",
                    kind.as_str()
                );
            }
        }
        assert!(
            selecting("test_targets", &["http_routes", "smoke-2"])
                .validate(JobKind::Test)
                .is_ok()
        );
        let mut listing = selecting("packages", &["alpha"]);
        listing.options.list_tests = true;
        let validated = listing.validate(JobKind::Test);
        assert!(validated.is_ok(), "{validated:?}");
        let mut filtered = selecting("packages", &["alpha"]);
        filtered.options.test_filter = Some("test(x)".to_owned());
        let validated = filtered.validate(JobKind::Test);
        assert!(validated.is_ok(), "{validated:?}");
    }

    #[test]
    fn ps2_names_that_are_not_plain_are_refused() {
        let long = "a".repeat(MAX_BUILD_NAME_BYTES + 1);
        for bad in [
            "",
            "-p",
            "--config=x",
            "../alpha",
            "crates/alpha/x",
            "al*",
            "alpha beta",
            "alpha,beta",
            "alpha@1.0.0",
            "path+file:///x#alpha",
            "alpha\n",
            "alph\u{e4}",
            long.as_str(),
        ] {
            for field in ["packages", "features", "test_targets"] {
                let error = selecting(field, &[bad])
                    .validate(JobKind::Test)
                    .expect_err(bad);
                assert!(error.message.contains(field), "{field} {bad:?}: {error:?}");
            }
        }
        for (field, bad) in [
            ("packages", "alpha/tls"),
            ("packages", "alpha.x"),
            ("features", "alpha/"),
            ("features", "/tls"),
            ("test_targets", "tests/smoke"),
        ] {
            assert!(
                selecting(field, &[bad]).validate(JobKind::Test).is_err(),
                "{field} {bad:?}"
            );
        }
        for field in ["packages", "features", "test_targets"] {
            let error = selecting(field, &["same", "same"])
                .validate(JobKind::Test)
                .expect_err("repeated");
            assert!(error.message.contains("twice"), "{error:?}");
            let many: Vec<String> = (0..=MAX_BUILD_PACKAGES).map(|n| format!("p{n}")).collect();
            let many: Vec<&str> = many.iter().map(String::as_str).collect();
            let error = selecting(field, &many)
                .validate(JobKind::Test)
                .expect_err("too many");
            assert!(error.message.contains("cap of 32"), "{error:?}");
        }
    }

    #[test]
    fn ps2_a_selection_is_refused_where_it_would_be_ignored() {
        for field in ["packages", "features", "test_targets"] {
            let mut python = selecting(field, &["alpha"]);
            python.profile = Profile::Python;
            let error = python.validate(JobKind::Test).expect_err("python");
            assert!(error.message.contains("profile rust"), "{error:?}");
            for kind in [JobKind::Format, JobKind::Lock, JobKind::Scan] {
                assert!(
                    selecting(field, &["alpha"]).validate(kind).is_err(),
                    "{field} on {}",
                    kind.as_str()
                );
            }
            let single = selecting(field, &["alpha"]);
            let named = |name: &str| NamedSource {
                name: name.to_owned(),
                profile: Profile::Rust,
                source: single.source.clone().expect("a source"),
                root: Some("crates/alpha".to_owned()),
            };
            let mut one = single.clone();
            one.source = None;
            one.sources = vec![named("target")];
            assert!(one.validate(JobKind::Test).is_ok(), "{field} with a root");
            one.sources.push(named("other"));
            let error = one.validate(JobKind::Test).expect_err("two sources");
            assert!(error.message.contains("one source"), "{error:?}");
        }
        for kind in [JobKind::Check, JobKind::Lint, JobKind::Build] {
            let error = selecting("test_targets", &["smoke"])
                .validate(kind)
                .expect_err("test targets");
            assert!(
                error.message.contains("only valid for kind test"),
                "{error:?}"
            );
        }
    }

    #[test]
    fn malformed_partitions_and_thread_counts_are_refused() {
        for bad in [
            "",
            "1/2",
            "count:0/2",
            "count:3/2",
            "count:1/65",
            "count:1/0",
            "count:01/2",
            "count:+1/2",
            "count: 1/2",
            "count:1/2 --run-ignored all",
            "slice:1/2",
            "count:1/2/3",
            "count:99999999999/99999999999",
        ] {
            let options = JobOptions {
                partition: Some(bad.to_owned()),
                ..JobOptions::default()
            };
            assert!(
                rust_input(options).validate(JobKind::Test).is_err(),
                "partition {bad:?} must be refused"
            );
        }
        for bad in [0, MAX_TEST_THREADS + 1] {
            let options = JobOptions {
                test_threads: Some(bad),
                ..JobOptions::default()
            };
            assert!(
                rust_input(options).validate(JobKind::Test).is_err(),
                "test_threads {bad} must be refused"
            );
        }
    }

    #[test]
    fn test_run_options_are_refused_where_they_would_be_ignored() {
        let each = [
            JobOptions {
                no_fail_fast: true,
                ..JobOptions::default()
            },
            JobOptions {
                partition: Some("count:1/2".to_owned()),
                ..JobOptions::default()
            },
            JobOptions {
                test_threads: Some(2),
                ..JobOptions::default()
            },
        ];
        for options in each {
            for kind in [JobKind::Lint, JobKind::Build, JobKind::Format] {
                assert!(
                    rust_input(options.clone()).validate(kind).is_err(),
                    "{options:?} on {}",
                    kind.as_str()
                );
            }
            let mut python = rust_input(options.clone());
            python.profile = Profile::Python;
            let error = python.validate(JobKind::Test).expect_err("python");
            assert!(error.message.contains("profile rust"), "{error:?}");
            let mut listing = rust_input(options);
            listing.options.list_tests = true;
            assert!(listing.validate(JobKind::Test).is_err());
        }
        let sharded = JobOptions {
            partition: Some("count:1/2".to_owned()),
            ..JobOptions::default()
        };
        assert!(
            rust_input(sharded.clone())
                .validate(JobKind::Check)
                .is_err()
        );
        let mut covered = rust_input(sharded);
        covered.options.coverage = true;
        assert!(covered.validate(JobKind::Test).is_err());
    }

    #[test]
    fn test_filter_is_omitted_when_absent_and_validated_when_set() {
        let source = Source::Inline {
            files: vec![InlineFile {
                path: "Cargo.toml".to_owned(),
                text: "[package]\nname = \"x\"\n".to_owned(),
            }],
        };
        let default = JobInput {
            source: Some(source.clone()),
            ..JobInput::default()
        };
        assert!(
            !serde_json::to_string(&default)
                .unwrap()
                .contains("test_filter")
        );
        let filtered = JobInput {
            source: Some(source.clone()),
            options: JobOptions {
                test_filter: Some("test(needle)".to_owned()),
                ..JobOptions::default()
            },
            ..JobInput::default()
        };
        assert!(filtered.validate(JobKind::Test).is_ok());
        for bad in ["", "   ", "a\nb", &"x".repeat(513)] {
            let input = JobInput {
                source: Some(source.clone()),
                options: JobOptions {
                    test_filter: Some(bad.to_owned()),
                    ..JobOptions::default()
                },
                ..JobInput::default()
            };
            assert!(
                input.validate(JobKind::Test).is_err(),
                "bad filter {bad:?} must be refused"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn coverage_list_tests_and_race_validate_by_kind_and_profile() {
        let source = Source::Inline {
            files: vec![InlineFile {
                path: "go.mod".to_owned(),
                text: "module example.com/x\n\ngo 1.23\n".to_owned(),
            }],
        };
        let input = |profile: Profile, options: JobOptions| JobInput {
            profile,
            source: Some(source.clone()),
            options,
            ..JobInput::default()
        };
        // Absent options stay off the wire.
        let wire = serde_json::to_string(&input(Profile::Go, JobOptions::default())).unwrap();
        assert!(
            !wire.contains("coverage") && !wire.contains("list_tests") && !wire.contains("race"),
            "{wire}"
        );
        // coverage: test kind only, supported profiles only.
        let coverage = JobOptions {
            coverage: true,
            ..JobOptions::default()
        };
        assert!(
            input(Profile::Rust, coverage.clone())
                .validate(JobKind::Test)
                .is_ok()
        );
        assert!(
            input(Profile::Go, coverage.clone())
                .validate(JobKind::Test)
                .is_ok()
        );
        assert!(
            input(Profile::Java, coverage.clone())
                .validate(JobKind::Test)
                .is_ok()
        );
        assert!(
            input(Profile::CSharp, coverage.clone())
                .validate(JobKind::Test)
                .is_ok()
        );
        assert!(
            input(Profile::Go, coverage.clone())
                .validate(JobKind::Check)
                .is_err()
        );
        assert!(
            input(Profile::Go, coverage.clone())
                .validate(JobKind::Lint)
                .is_err()
        );
        // race: only a go test job.
        let race = JobOptions {
            race: true,
            ..JobOptions::default()
        };
        assert!(
            input(Profile::Go, race.clone())
                .validate(JobKind::Test)
                .is_ok()
        );
        assert!(
            input(Profile::Go, race.clone())
                .validate(JobKind::Check)
                .is_err()
        );
        assert!(
            input(Profile::Rust, race.clone())
                .validate(JobKind::Test)
                .is_err()
        );
        // coverage + race on a go test job is valid.
        let both = JobOptions {
            coverage: true,
            race: true,
            ..JobOptions::default()
        };
        assert!(input(Profile::Go, both).validate(JobKind::Test).is_ok());
        // list_tests: test kind only, exclusive with running options.
        let list = JobOptions {
            list_tests: true,
            ..JobOptions::default()
        };
        assert!(
            input(Profile::Rust, list.clone())
                .validate(JobKind::Test)
                .is_ok()
        );
        assert!(
            input(Profile::Rust, list.clone())
                .validate(JobKind::Check)
                .is_err()
        );
        assert!(
            input(
                Profile::Rust,
                JobOptions {
                    list_tests: true,
                    coverage: true,
                    ..JobOptions::default()
                }
            )
            .validate(JobKind::Test)
            .is_err()
        );
        assert!(
            input(Profile::CSharp, list.clone())
                .validate(JobKind::Test)
                .is_ok()
        );
        for profile in [Profile::Js, Profile::Java] {
            assert!(
                input(profile, list.clone()).validate(JobKind::Test).is_ok(),
                "{profile:?} has a bounded lister"
            );
        }
        assert!(
            input(
                Profile::Rust,
                JobOptions {
                    list_tests: true,
                    test_filter: Some("test(a)".to_owned()),
                    ..JobOptions::default()
                }
            )
            .validate(JobKind::Test)
            .is_err()
        );
        // test_filter: js, Java and C# all honour a bounded filter.
        let filter = JobOptions {
            test_filter: Some("test(a)".to_owned()),
            ..JobOptions::default()
        };
        for profile in [Profile::Js, Profile::Java, Profile::CSharp] {
            assert!(
                input(profile, filter.clone())
                    .validate(JobKind::Test)
                    .is_ok(),
                "{profile:?}"
            );
        }
        // Multi-source: race requires every source to be Go.
        let mixed = JobInput {
            profile: Profile::Rust,
            sources: vec![
                NamedSource {
                    name: "a".to_owned(),
                    profile: Profile::Go,
                    source: source.clone(),
                    root: None,
                },
                NamedSource {
                    name: "b".to_owned(),
                    profile: Profile::Python,
                    source: source.clone(),
                    root: None,
                },
            ],
            options: race,
            ..JobInput::default()
        };
        assert!(mixed.validate(JobKind::Test).is_err());
    }

    #[test]
    fn mutation_path_options_are_validated_and_result_files_round_trip() {
        let source = Source::Inline {
            files: vec![InlineFile {
                path: "Cargo.toml".to_owned(),
                text: "[package]\nname = \"x\"\n".to_owned(),
            }],
        };
        let valid = JobInput {
            source: Some(source.clone()),
            options: JobOptions {
                paths: Some(PathOptions {
                    prefix: Some("src/".to_owned()),
                    include: vec!["src/**".to_owned()],
                    exclude: vec!["src/gen/**".to_owned()],
                }),
                result_files: Some(ResultFiles::Artifact),
                ..JobOptions::default()
            },
            ..JobInput::default()
        };
        assert!(valid.validate(JobKind::Format).is_ok());
        let json = serde_json::to_string(&valid).unwrap();
        assert!(json.contains("\"result_files\":\"artifact\""), "{json}");
        assert!(json.contains("\"prefix\":\"src/\""), "{json}");
        for paths in [
            PathOptions {
                prefix: Some("../escape".to_owned()),
                include: Vec::new(),
                exclude: Vec::new(),
            },
            PathOptions {
                prefix: None,
                include: vec!["[".to_owned()],
                exclude: Vec::new(),
            },
            PathOptions {
                prefix: None,
                include: Vec::new(),
                exclude: vec![String::new()],
            },
        ] {
            let input = JobInput {
                source: Some(source.clone()),
                options: JobOptions {
                    paths: Some(paths),
                    ..JobOptions::default()
                },
                ..JobInput::default()
            };
            assert!(
                input.validate(JobKind::Format).is_err(),
                "invalid paths must be refused"
            );
        }
        let omitted = JobInput {
            source: Some(source),
            ..JobInput::default()
        };
        let json = serde_json::to_string(&omitted).unwrap();
        assert!(
            !json.contains("result_files") && !json.contains("\"paths\""),
            "{json}"
        );
    }

    #[test]
    fn upgrade_spec_is_only_for_dependency_upgrade_and_bounded() {
        let source = Source::Inline {
            files: vec![InlineFile {
                path: "Cargo.toml".to_owned(),
                text: "[package]\nname = \"x\"\n".to_owned(),
            }],
        };
        let mut input = JobInput {
            source: Some(source.clone()),
            ..JobInput::default()
        };
        input.upgrade = Some(UpgradeSpec {
            apply: true,
            packages: vec!["serde".to_owned()],
            ..UpgradeSpec::default()
        });
        assert!(input.validate(JobKind::DependencyUpgrade).is_ok());
        assert!(
            input.validate(JobKind::Check).is_err(),
            "only dependency_upgrade may set input.upgrade"
        );
        let mut bad = input.clone();
        bad.upgrade = Some(UpgradeSpec {
            apply: true,
            packages: vec!["has space".to_owned()],
            ..UpgradeSpec::default()
        });
        assert!(bad.validate(JobKind::DependencyUpgrade).is_err());
        let mut good = input;
        good.upgrade = None;
        assert!(good.validate(JobKind::DependencyUpgrade).is_ok());
    }

    #[test]
    fn upgrade_mode_defaults_in_range_and_accepts_latest_aliases() {
        // The default omits `mode` from the wire so a pre-field runner image still parses it.
        let spec = UpgradeSpec {
            apply: true,
            packages: Vec::new(),
            mode: UpgradeMode::InRange,
            ecosystem: None,
        };
        let json = serde_json::to_value(&spec).unwrap();
        assert!(json.get("mode").is_none(), "{json}");
        let parsed: UpgradeSpec = serde_json::from_value(json).unwrap();
        assert_eq!(parsed.mode, UpgradeMode::InRange);

        for alias in ["latest", "all", "major"] {
            let parsed: UpgradeSpec =
                serde_json::from_value(serde_json::json!({"apply": true, "mode": alias})).unwrap();
            assert_eq!(parsed.mode, UpgradeMode::Latest, "{alias}");
        }
        assert_eq!(UpgradeMode::Latest.as_str(), "latest");
        assert_eq!(UpgradeMode::InRange.as_str(), "in_range");
        assert!(
            serde_json::from_value::<UpgradeSpec>(serde_json::json!({"mode": "publish"})).is_err(),
            "unknown modes are refused at parse time"
        );
        // Existing validation bounds still apply to the extended spec.
        let input = JobInput {
            source: Some(Source::Inline {
                files: vec![InlineFile {
                    path: "Cargo.toml".to_owned(),
                    text: "[package]\nname = \"x\"\n".to_owned(),
                }],
            }),
            upgrade: Some(UpgradeSpec {
                apply: true,
                packages: (0..65).map(|index| format!("crate-{index}")).collect(),
                mode: UpgradeMode::Latest,
                ecosystem: None,
            }),
            ..JobInput::default()
        };
        assert!(input.validate(JobKind::DependencyUpgrade).is_err());
        let mut valid = input;
        valid.upgrade.as_mut().unwrap().packages.truncate(64);
        assert!(valid.validate(JobKind::DependencyUpgrade).is_ok());
    }

    #[test]
    fn upgrade_package_names_accept_npm_scopes_and_go_module_paths() {
        for valid in [
            "serde",
            "typing_extensions",
            "requests-oauthlib",
            "@scope/pkg",
            "@types/node",
            "github.com/pkg/errors",
            "golang.org/x/sync",
            "example.com/mod/v2",
        ] {
            assert!(valid_upgrade_package_name(valid), "{valid} must be valid");
        }
        for invalid in [
            "",
            "has space",
            "../escape",
            "a/../b",
            "a//b",
            "/abs",
            "trailing/",
            "https://example.com/pkg",
            "foo@1.2.3",
            "@scope/pkg@1",
            "a;rm",
            "@",
            "--latest",
            "-g",
            "-t",
        ] {
            assert!(
                !valid_upgrade_package_name(invalid),
                "{invalid} must be rejected"
            );
        }
    }

    #[test]
    fn terminal_states_are_the_five_outcomes() {
        assert!(JobStatus::Succeeded.is_terminal());
        assert!(JobStatus::Failed.is_terminal());
        assert!(JobStatus::Cancelled.is_terminal());
        assert!(JobStatus::Unsupported.is_terminal());
        assert!(JobStatus::TimedOut.is_terminal());
        assert!(!JobStatus::Queued.is_terminal());
        assert!(!JobStatus::Running.is_terminal());
    }

    #[test]
    fn job_status_wire_names_round_trip() {
        for status in [
            JobStatus::Queued,
            JobStatus::Running,
            JobStatus::Succeeded,
            JobStatus::Failed,
            JobStatus::Cancelled,
            JobStatus::Unsupported,
            JobStatus::TimedOut,
        ] {
            assert_eq!(JobStatus::parse(status.as_str()), Some(status));
            assert_eq!(
                serde_json::to_string(&status).unwrap(),
                format!("\"{}\"", status.as_str())
            );
        }
        assert_eq!(JobStatus::parse("timed-out"), None);
    }

    fn inline(files: &[(&str, &str)]) -> JobInput {
        JobInput {
            read: None,
            options: JobOptions::default(),
            evaluate: None,
            repo_create: None,
            upgrade: None,
            command: None,
            analyze: None,
            intelligence: None,
            contract: None,
            ci_wait: None,
            hunt: None,
            closure_audit: None,
            dev_env_build: None,
            profile: Profile::Rust,
            output: None,
            outputs: Vec::new(),
            github: None,
            parity: None,
            image: None,
            sources: Vec::new(),
            source: Some(Source::Inline {
                files: files
                    .iter()
                    .map(|(path, text)| InlineFile {
                        path: (*path).to_owned(),
                        text: (*text).to_owned(),
                    })
                    .collect(),
            }),
        }
    }

    fn git(url: &str, git_ref: &str) -> JobInput {
        JobInput {
            read: None,
            options: JobOptions::default(),
            evaluate: None,
            repo_create: None,
            upgrade: None,
            command: None,
            analyze: None,
            intelligence: None,
            contract: None,
            ci_wait: None,
            hunt: None,
            closure_audit: None,
            dev_env_build: None,
            profile: Profile::Rust,
            output: None,
            outputs: Vec::new(),
            github: None,
            parity: None,
            image: None,
            sources: Vec::new(),
            source: Some(Source::Git {
                url: url.to_owned(),
                git_ref: git_ref.to_owned(),
                depth: 1,
                token: None,
            }),
        }
    }

    fn reject(input: &JobInput, kind: JobKind) -> InputError {
        input
            .validate(kind)
            .expect_err(&format!("{input:?} must be rejected for {kind:?}"))
    }

    #[test]
    fn security_kinds_require_a_source() {
        let empty = JobInput::default();
        for kind in [JobKind::Scan, JobKind::Analyze] {
            let error = reject(&empty, kind);
            assert_eq!(error.code, "invalid_job_input");
            assert!(
                error.message.contains("requires input.source"),
                "{}",
                error.message
            );
        }
    }

    #[test]
    fn valid_inline_source_is_accepted() {
        for kind in [JobKind::Test, JobKind::Lint, JobKind::Build, JobKind::Check] {
            assert!(
                inline(&[("src/main.rs", "fn main() {}")])
                    .validate(kind)
                    .is_ok(),
                "{kind:?}"
            );
        }
        assert!(
            inline(&[("Cargo.toml", ""), ("src/lib.rs", "pub fn f() {}")])
                .validate(JobKind::Test)
                .is_ok()
        );
    }

    #[test]
    fn kinds_that_run_code_require_a_source() {
        for kind in [
            JobKind::Test,
            JobKind::Lint,
            JobKind::Build,
            JobKind::Check,
            JobKind::Scan,
            JobKind::Analyze,
            JobKind::CrateMap,
            JobKind::DependencyUpgrade,
            JobKind::Sbom,
        ] {
            let error = reject(&JobInput::default(), kind);
            assert_eq!(error.code, "invalid_job_input");
            assert_eq!(
                error.message,
                format!(
                    "kind {} requires input.source or input.sources",
                    kind.as_str()
                )
            );
        }
        // Every parity kind now needs its contract and at least two named sources.
        for kind in [
            JobKind::ParityOpenapi,
            JobKind::ParitySchema,
            JobKind::ParityBehaviour,
        ] {
            assert!(JobInput::default().validate(kind).is_err(), "{kind:?}");
        }
        // `parity_perf` stays refused: no consumer and no deterministic contract.
        let error = reject(&JobInput::default(), JobKind::ParityPerf);
        assert!(
            error.message.contains("not implemented"),
            "{}",
            error.message
        );
        // `image_scan` is the one kind that needs an image reference instead of a tree.
        let error = reject(&JobInput::default(), JobKind::ImageScan);
        assert!(error.message.contains("input.image"), "{error:?}");
        // `github_op` is no longer a no-op placeholder: it needs an output spec and a source.
        assert!(JobInput::default().validate(JobKind::GithubOp).is_err());
    }

    #[test]
    fn empty_inline_source_is_rejected() {
        let error = reject(&inline(&[]), JobKind::Test);
        assert_eq!(error.code, "invalid_job_input");
        assert!(
            error.message.contains("at least one file"),
            "{}",
            error.message
        );
    }

    #[test]
    fn inline_cap_is_the_sum_of_the_file_text() {
        let cap = MAX_INLINE_BYTES;
        assert!(
            inline(&[("a.txt", "x".repeat(cap).as_str())])
                .validate(JobKind::Test)
                .is_ok(),
            "exactly the cap is allowed"
        );
        let error = reject(
            &inline(&[("a.txt", "x".repeat(cap + 1).as_str())]),
            JobKind::Test,
        );
        assert_eq!(error.code, "invalid_job_input");
        assert_eq!(
            error.message,
            format!(
                "inline source is {} bytes, over the {cap}-byte cap",
                cap + 1
            )
        );

        // The cap is the sum across files, not a per-file allowance.
        let half = "x".repeat(cap / 2 + 1);
        let error = reject(
            &inline(&[("a.txt", half.as_str()), ("b.txt", half.as_str())]),
            JobKind::Test,
        );
        assert_eq!(error.code, "invalid_job_input");
        assert_eq!(
            error.message,
            format!(
                "inline source is {} bytes, over the {cap}-byte cap",
                2 * (cap / 2 + 1)
            )
        );
    }

    #[test]
    fn inline_paths_cannot_escape_the_source_tree() {
        for bad in [
            "../etc/passwd",
            "a/../b",
            "/etc/passwd",
            "a//b",
            "a/",
            "a\\b",
            ".",
            "..",
            "",
        ] {
            let error = reject(&inline(&[(bad, "x")]), JobKind::Test);
            assert_eq!(error.code, "invalid_job_input", "{bad:?}");
        }
        assert!(
            inline(&[("src/deep/mod.rs", "x"), ("Cargo.toml", "x")])
                .validate(JobKind::Test)
                .is_ok()
        );
    }

    #[test]
    fn duplicate_inline_paths_are_rejected() {
        let error = reject(
            &inline(&[("Cargo.toml", "a"), ("Cargo.toml", "b")]),
            JobKind::Test,
        );
        assert_eq!(error.code, "invalid_job_input");
        assert!(error.message.contains("repeats path"), "{}", error.message);
    }

    #[test]
    fn valid_git_source_is_accepted() {
        assert!(
            git("https://github.com/nonagenticai/coding.git", "main")
                .validate(JobKind::Build)
                .is_ok()
        );
        assert!(
            git("http://git.example.com/o/r", "feature/x-1.2")
                .validate(JobKind::Test)
                .is_ok()
        );
    }

    #[test]
    fn git_url_cannot_be_argv() {
        for bad in [
            "-x",
            "--upload-pack=x",
            "git://host/repo",
            "https://host/repo with space",
            "",
        ] {
            let error = reject(&git(bad, "main"), JobKind::Test);
            assert_eq!(error.code, "invalid_job_input", "url {bad:?}");
        }
    }

    #[test]
    fn git_ref_cannot_be_argv_or_escape() {
        for bad in [
            "--",
            "--upload-pack=x",
            "/main",
            "a..b",
            "main~1",
            "main^",
            "main space",
            "./main",
            "main/",
        ] {
            let error = reject(&git("https://host/repo", bad), JobKind::Test);
            assert_eq!(error.code, "invalid_job_input", "ref {bad:?}");
        }
        let error = reject(&git("https://host/repo", &"r".repeat(201)), JobKind::Test);
        assert_eq!(error.code, "invalid_job_input");
    }

    #[test]
    fn git_depth_is_bounded() {
        for depth in [0u32, 1001] {
            let input = JobInput {
                read: None,
                options: JobOptions::default(),
                evaluate: None,
                repo_create: None,
                upgrade: None,
                command: None,
                analyze: None,
                intelligence: None,
                contract: None,
                ci_wait: None,
                hunt: None,
                closure_audit: None,
                dev_env_build: None,
                profile: Profile::Rust,
                output: None,
                outputs: Vec::new(),
                github: None,
                parity: None,
                image: None,
                sources: Vec::new(),
                source: Some(Source::Git {
                    url: "https://host/repo".to_owned(),
                    git_ref: "main".to_owned(),
                    depth,
                    token: None,
                }),
            };
            let error = reject(&input, JobKind::Test);
            assert_eq!(error.code, "invalid_job_input");
            assert!(error.message.contains("depth"), "{}", error.message);
        }
    }

    fn upload(id: &str) -> JobInput {
        JobInput {
            read: None,
            options: JobOptions::default(),
            evaluate: None,
            repo_create: None,
            upgrade: None,
            command: None,
            analyze: None,
            intelligence: None,
            contract: None,
            ci_wait: None,
            hunt: None,
            closure_audit: None,
            dev_env_build: None,
            profile: Profile::Rust,
            output: None,
            outputs: Vec::new(),
            github: None,
            parity: None,
            image: None,
            sources: Vec::new(),
            source: Some(Source::Upload {
                id: id.to_owned(),
                url: None,
                token: None,
                sha256: None,
            }),
        }
    }

    fn output(repo: &str) -> OutputSpec {
        OutputSpec {
            repo: repo.to_owned(),
            base: "main".to_owned(),
            branch_prefix: "coding/deliver".to_owned(),
            title: "deliver the tree".to_owned(),
            body: String::new(),
            branch: None,
            commit_message: None,
            draft: false,
            include: Vec::new(),
            exclude: Vec::new(),
            root: None,
            prune: false,
            mark_ready: false,
            allow_moved_base: false,
            expected_head: None,
        }
    }

    fn deliver(output_spec: Option<OutputSpec>, source: Option<Source>) -> JobInput {
        JobInput {
            read: None,
            options: JobOptions::default(),
            evaluate: None,
            repo_create: None,
            upgrade: None,
            command: None,
            analyze: None,
            intelligence: None,
            contract: None,
            ci_wait: None,
            hunt: None,
            closure_audit: None,
            dev_env_build: None,
            profile: Profile::Rust,
            output: output_spec,
            outputs: Vec::new(),
            github: None,
            parity: None,
            image: None,
            source,
            sources: Vec::new(),
        }
    }

    fn upload_source() -> Source {
        Source::Upload {
            id: "00000000-0000-0000-0000-000000000001".to_owned(),
            url: None,
            token: None,
            sha256: None,
        }
    }

    #[test]
    fn github_op_requires_a_deliverable_source_and_an_output() {
        let ok = deliver(Some(output("nonagenticai/fixture")), Some(upload_source()));
        assert!(ok.validate(JobKind::GithubOp).is_ok());

        // An inline source is deliverable too: it carries the files the agent changed.
        let inline_source = Source::Inline {
            files: vec![InlineFile {
                path: "a.rs".to_owned(),
                text: "x".to_owned(),
            }],
        };
        let ok = deliver(
            Some(output("nonagenticai/fixture")),
            Some(inline_source.clone()),
        );
        assert!(ok.validate(JobKind::GithubOp).is_ok());

        let no_output = deliver(None, Some(upload_source()));
        let error = reject(&no_output, JobKind::GithubOp);
        assert!(error.message.contains("input.output"), "{}", error.message);

        let no_source = deliver(Some(output("nonagenticai/fixture")), None);
        let error = reject(&no_source, JobKind::GithubOp);
        assert!(error.message.contains("input.source"), "{}", error.message);

        // A deliverable source still obeys the inline caps.
        let over = Source::Inline {
            files: vec![InlineFile {
                path: "a.rs".to_owned(),
                text: "x".repeat(MAX_INLINE_BYTES + 1),
            }],
        };
        let error = reject(
            &deliver(Some(output("nonagenticai/fixture")), Some(over)),
            JobKind::GithubOp,
        );
        assert!(error.message.contains("byte cap"), "{}", error.message);

        // A clone is still refused: a delivery names the files it changes.
        let clone = Source::Git {
            url: "https://github.com/o/r".to_owned(),
            git_ref: "main".to_owned(),
            depth: 1,
            token: None,
        };
        let error = reject(
            &deliver(Some(output("nonagenticai/fixture")), Some(clone)),
            JobKind::GithubOp,
        );
        assert!(error.message.contains("git source"), "{}", error.message);
    }

    #[test]
    fn output_is_refused_on_every_other_kind() {
        let input = deliver(Some(output("nonagenticai/fixture")), Some(upload_source()));
        let error = reject(&input, JobKind::Check);
        assert!(
            error.message.contains("only github_op"),
            "{}",
            error.message
        );
    }

    #[test]
    fn the_output_repo_refs_title_and_body_are_bounded() {
        for repo in ["owner", "a/b/c", "a b/c", "a/..", ".x/y", ""] {
            let input = deliver(Some(output(repo)), Some(upload_source()));
            let error = reject(&input, JobKind::GithubOp);
            assert!(
                error.message.contains("output.repo"),
                "{repo}: {}",
                error.message
            );
        }
        for base in ["", "/main", "main/", "main..x", "-main", "main x"] {
            let mut spec = output("nonagenticai/fixture");
            spec.base = base.to_owned();
            let input = deliver(Some(spec), Some(upload_source()));
            let error = reject(&input, JobKind::GithubOp);
            assert!(
                error.message.contains("output.base"),
                "{base}: {}",
                error.message
            );
        }
        let mut spec = output("nonagenticai/fixture");
        spec.branch_prefix = "coding/deliver/".to_owned();
        let error = reject(
            &deliver(Some(spec), Some(upload_source())),
            JobKind::GithubOp,
        );
        assert!(
            error.message.contains("output.branch_prefix"),
            "{}",
            error.message
        );

        let mut spec = output("nonagenticai/fixture");
        spec.title = " ".to_owned();
        let error = reject(
            &deliver(Some(spec), Some(upload_source())),
            JobKind::GithubOp,
        );
        assert!(error.message.contains("output.title"), "{}", error.message);
        let mut spec = output("nonagenticai/fixture");
        spec.title = "t".repeat(MAX_OUTPUT_TITLE_BYTES + 1);
        let error = reject(
            &deliver(Some(spec), Some(upload_source())),
            JobKind::GithubOp,
        );
        assert!(error.message.contains("output.title"), "{}", error.message);
        let mut spec = output("nonagenticai/fixture");
        spec.body = "b".repeat(MAX_OUTPUT_BODY_BYTES + 1);
        let error = reject(
            &deliver(Some(spec), Some(upload_source())),
            JobKind::GithubOp,
        );
        assert!(error.message.contains("output.body"), "{}", error.message);
    }

    fn route(method: ParityMethod, path: &str) -> ParityRoute {
        ParityRoute {
            method,
            path: path.to_owned(),
        }
    }

    fn parity(routes: Vec<ParityRoute>, target: &str) -> ParitySpec {
        ParitySpec {
            target: target.to_owned(),
            routes,
            schema: None,
            behaviour: None,
            path_prefix_map: std::collections::BTreeMap::new(),
            ignore_routes: Vec::new(),
            auth: ParityAuthMode::Ignore,
            document_paths: std::collections::BTreeMap::new(),
        }
    }

    fn parity_job(spec: Option<ParitySpec>, list: Vec<NamedSource>) -> JobInput {
        JobInput {
            read: None,
            options: JobOptions::default(),
            evaluate: None,
            repo_create: None,
            upgrade: None,
            command: None,
            analyze: None,
            intelligence: None,
            contract: None,
            ci_wait: None,
            hunt: None,
            closure_audit: None,
            dev_env_build: None,
            profile: Profile::Rust,
            output: None,
            outputs: Vec::new(),
            github: None,
            parity: spec,
            image: None,
            sources: list,
            source: None,
        }
    }

    fn origin_and_target() -> Vec<NamedSource> {
        vec![
            named("target", Profile::Rust, "main"),
            named("source-1", Profile::Python, "abc123"),
        ]
    }

    #[test]
    fn parity_openapi_requires_the_spec_and_a_named_target() {
        let slice = parity_job(
            Some(parity(
                vec![route(ParityMethod::Get, "/api/jobs")],
                "target",
            )),
            origin_and_target(),
        );
        assert!(slice.validate(JobKind::ParityOpenapi).is_ok());
        // The union form names no routes; it is still a parity job.
        let union = parity_job(Some(parity(Vec::new(), "target")), origin_and_target());
        assert!(union.validate(JobKind::ParityOpenapi).is_ok());

        // Without the spec there is nothing to compare.
        let none = parity_job(None, origin_and_target());
        let error = reject(&none, JobKind::ParityOpenapi);
        assert!(error.message.contains("input.parity"), "{}", error.message);
        // The runner reads the document from the target's tree, so it must name one of THIS
        // job's sources — not a source that exists in some other job.
        let unknown = parity_job(Some(parity(Vec::new(), "origin")), origin_and_target());
        let error = reject(&unknown, JobKind::ParityOpenapi);
        assert!(
            error.message.contains("names no source"),
            "{}",
            error.message
        );
    }

    #[test]
    fn parity_compares_a_target_with_at_least_one_origin() {
        let one = parity_job(
            Some(parity(Vec::new(), "target")),
            vec![named("target", Profile::Rust, "main")],
        );
        let error = reject(&one, JobKind::ParityOpenapi);
        assert!(error.message.contains("2 or more"), "{}", error.message);
    }

    #[test]
    fn parity_is_refused_on_every_other_kind() {
        let input = parity_job(Some(parity(Vec::new(), "target")), origin_and_target());
        for kind in [JobKind::Test, JobKind::Lint, JobKind::Build, JobKind::Check] {
            let error = reject(&input, kind);
            assert!(
                error.message.contains("only parity_openapi"),
                "{kind:?}: {}",
                error.message
            );
        }
    }

    #[test]
    fn the_parity_routes_are_bounded() {
        let too_many = vec![route(ParityMethod::Get, "/a"); MAX_PARITY_ROUTES + 1];
        let error = reject(
            &parity_job(Some(parity(too_many, "target")), origin_and_target()),
            JobKind::ParityOpenapi,
        );
        assert!(error.message.contains("over the"), "{}", error.message);
        for bad in [
            "",
            "api/jobs",
            "/api jobs",
            "/api/../jobs",
            "/api/jobs?x=1",
            "/api/jo\u{1}s",
            "/api/%2e%2e",
        ] {
            let input = parity_job(
                Some(parity(vec![route(ParityMethod::Get, bad)], "target")),
                origin_and_target(),
            );
            let error = reject(&input, JobKind::ParityOpenapi);
            assert!(
                error.message.contains("OpenAPI path"),
                "{bad:?}: {}",
                error.message
            );
        }
        let long = format!("/{}", "a".repeat(MAX_PARITY_PATH_BYTES));
        let input = parity_job(
            Some(parity(vec![route(ParityMethod::Get, &long)], "target")),
            origin_and_target(),
        );
        let error = reject(&input, JobKind::ParityOpenapi);
        assert!(error.message.contains("OpenAPI path"), "{}", error.message);
        // A templated path is the normal form and stays valid.
        let templated = parity_job(
            Some(parity(
                vec![route(ParityMethod::Get, "/api/jobs/{id}")],
                "target",
            )),
            origin_and_target(),
        );
        assert!(templated.validate(JobKind::ParityOpenapi).is_ok());
    }

    #[test]
    fn a_parity_spec_round_trips_on_the_wire() {
        // The target defaults to "target", the name the fixtures use.
        let spec: ParitySpec = serde_json::from_value(serde_json::json!({"routes": []})).unwrap();
        assert_eq!(spec.target, "target");

        let input = parity_job(
            Some(parity(
                vec![route(ParityMethod::Delete, "/api/jobs/{id}")],
                "target",
            )),
            origin_and_target(),
        );
        let value = serde_json::to_value(&input).unwrap();
        assert_eq!(value["parity"]["target"], "target");
        assert_eq!(value["parity"]["routes"][0]["method"], "DELETE");
        assert_eq!(value["parity"]["routes"][0]["path"], "/api/jobs/{id}");
        // The union form sends no routes key at all, so an older reader never sees an empty list.
        let union = parity_job(Some(parity(Vec::new(), "target")), origin_and_target());
        let value = serde_json::to_value(&union).unwrap();
        assert!(value["parity"].get("routes").is_none());
    }

    #[test]
    fn an_upload_source_names_only_its_id() {
        assert!(
            upload("6f1a1f6a-1d3a-4f2c-9a1e-2f4a1b7c8d90")
                .validate(JobKind::Check)
                .is_ok()
        );
        // The fetch address, the token and the hash are the server's to decide.
        let mut with_url = upload("6f1a1f6a-1d3a-4f2c-9a1e-2f4a1b7c8d90");
        if let Some(Source::Upload { url, .. }) = with_url.source.as_mut() {
            *url = Some("http://elsewhere/blob".to_owned());
        }
        let error = reject(&with_url, JobKind::Check);
        assert!(error.message.contains("created by the server"), "{error:?}");
        // And the id must be one Postgres can cast.
        for bad in [
            "",
            "nope",
            "6f1a1f6a1d3a4f2c9a1e2f4a1b7c8d90",
            "zz1a1f6a-1d3a-4f2c-9a1e-2f4a1b7c8d90",
        ] {
            let error = reject(&upload(bad), JobKind::Check);
            assert!(error.message.contains("source id"), "{bad:?}: {error:?}");
        }
    }

    #[test]
    fn a_client_cannot_supply_a_git_token() {
        let input = JobInput {
            read: None,
            options: JobOptions::default(),
            evaluate: None,
            repo_create: None,
            upgrade: None,
            command: None,
            analyze: None,
            intelligence: None,
            contract: None,
            ci_wait: None,
            hunt: None,
            closure_audit: None,
            dev_env_build: None,
            profile: Profile::Rust,
            output: None,
            outputs: Vec::new(),
            github: None,
            parity: None,
            image: None,
            sources: Vec::new(),
            source: Some(Source::Git {
                url: "https://github.com/o/r".to_owned(),
                git_ref: "main".to_owned(),
                depth: 1,
                token: Some("ghs_supplied".to_owned()),
            }),
        };
        let error = reject(&input, JobKind::Test);
        assert!(error.message.contains("minted by the server"), "{error:?}");
        // And it never serialises into a stored request when absent.
        let value = serde_json::to_value(git("https://host/repo", "main")).unwrap();
        assert!(value["source"].get("token").is_none(), "{value}");
    }

    #[test]
    fn job_input_rejects_unknown_fields() {
        let raw = r#"{"source":{"kind":"inline","files":[{"path":"a.txt","text":""}]},"bogus":1}"#;
        assert!(serde_json::from_str::<JobInput>(raw).is_err());
    }

    #[test]
    fn job_input_serde_defaults_source_and_git_fields() {
        assert!(JobInput::default().source.is_none());
        assert!(
            serde_json::from_str::<JobInput>("{}")
                .expect("an empty object is the default input")
                .source
                .is_none()
        );
        let input: JobInput =
            serde_json::from_str(r#"{"source":{"kind":"git","url":"https://host/repo"}}"#)
                .expect("git source with defaults");
        match input.source {
            Some(Source::Git { git_ref, depth, .. }) => {
                assert_eq!(git_ref, "main");
                assert_eq!(depth, 1);
            }
            other => panic!("expected a git source, got {other:?}"),
        }
    }

    #[test]
    fn source_wire_shape_is_tagged_and_stable() {
        let value = serde_json::to_value(git("https://host/repo", "main")).unwrap();
        assert_eq!(value["source"]["kind"], "git");
        assert_eq!(value["source"]["url"], "https://host/repo");
        assert_eq!(value["source"]["ref"], "main");
        assert_eq!(value["source"]["depth"], 1);

        let value = serde_json::to_value(inline(&[("Cargo.toml", "x")])).unwrap();
        assert_eq!(value["source"]["kind"], "inline");
        assert_eq!(value["source"]["files"][0]["path"], "Cargo.toml");
        assert_eq!(value["source"]["files"][0]["text"], "x");
    }

    fn named(name: &str, profile: Profile, git_ref: &str) -> NamedSource {
        NamedSource {
            name: name.to_owned(),
            profile,
            source: Source::Git {
                url: format!("https://github.com/o/{name}"),
                git_ref: git_ref.to_owned(),
                depth: 1,
                token: None,
            },
            root: None,
        }
    }

    fn sources(list: Vec<NamedSource>) -> JobInput {
        JobInput {
            read: None,
            options: JobOptions::default(),
            evaluate: None,
            repo_create: None,
            upgrade: None,
            command: None,
            analyze: None,
            intelligence: None,
            contract: None,
            ci_wait: None,
            hunt: None,
            closure_audit: None,
            dev_env_build: None,
            profile: Profile::Rust,
            output: None,
            outputs: Vec::new(),
            github: None,
            parity: None,
            image: None,
            source: None,
            sources: list,
        }
    }

    #[test]
    fn a_multi_source_job_is_two_named_sources() {
        let input = sources(vec![
            named("target", Profile::Rust, "main"),
            named("source-1", Profile::Python, "abc123"),
        ]);
        assert!(input.validate(JobKind::Check).is_ok());
        // The wire keeps the named form, and a source names its own profile.
        let value = serde_json::to_value(&input).unwrap();
        assert_eq!(value["sources"][0]["name"], "target");
        assert_eq!(value["sources"][1]["profile"], "python");
        assert!(value.get("source").is_none());
        // A single-source job must not gain a `sources` key: an old runner denies unknown fields.
        let value = serde_json::to_value(git("https://host/repo", "main")).unwrap();
        assert!(value.get("sources").is_none());
    }

    #[test]
    fn the_two_source_forms_are_mutually_exclusive() {
        for kind in [JobKind::Test, JobKind::Lint, JobKind::Build, JobKind::Check] {
            let mut input = sources(vec![named("target", Profile::Rust, "main")]);
            input.source = Some(Source::Git {
                url: "https://host/repo".to_owned(),
                git_ref: "main".to_owned(),
                depth: 1,
                token: None,
            });
            let error = reject(&input, kind);
            assert!(
                error.message.contains("mutually exclusive"),
                "{}",
                error.message
            );
        }
    }

    #[test]
    fn a_named_source_must_be_a_safe_path_component() {
        for bad in [
            "",
            "Target",
            "1target",
            "tar get",
            "target/one",
            "target.one",
            "../target",
            "target_1",
            &"a".repeat(MAX_SOURCE_NAME_BYTES + 1),
        ] {
            let error = reject(
                &sources(vec![named(bad, Profile::Rust, "main")]),
                JobKind::Check,
            );
            assert!(error.message.contains("source name"), "{bad:?}");
        }
        for good in ["target", "source-1", "a", "py-source-2024"] {
            assert!(
                sources(vec![named(good, Profile::Rust, "main")])
                    .validate(JobKind::Check)
                    .is_ok(),
                "{good:?}"
            );
        }
    }

    #[test]
    fn names_are_unique_and_the_count_is_bounded() {
        let error = reject(
            &sources(vec![
                named("target", Profile::Rust, "main"),
                named("target", Profile::Python, "main"),
            ]),
            JobKind::Check,
        );
        assert!(error.message.contains("repeats the name"), "{error:?}");

        let over: Vec<NamedSource> = (0..=MAX_SOURCES)
            .map(|index| named(&format!("source-{index}"), Profile::Rust, "main"))
            .collect();
        let error = reject(&sources(over), JobKind::Check);
        assert!(error.message.contains("source cap"), "{error:?}");
    }

    #[test]
    fn the_job_level_profile_must_be_omitted_with_sources() {
        let mut input = sources(vec![named("target", Profile::Rust, "main")]);
        input.profile = Profile::Python;
        let error = reject(&input, JobKind::Check);
        assert!(error.message.contains("input.profile"), "{error:?}");
    }

    #[test]
    fn inline_bytes_are_summed_across_sources() {
        let big = "x".repeat(MAX_INLINE_BYTES / 2 + 1);
        let input = sources(vec![
            NamedSource {
                name: "one".to_owned(),
                profile: Profile::Rust,
                source: Source::Inline {
                    files: vec![InlineFile {
                        path: "Cargo.toml".to_owned(),
                        text: big.clone(),
                    }],
                },
                root: None,
            },
            NamedSource {
                name: "two".to_owned(),
                profile: Profile::Rust,
                source: Source::Inline {
                    files: vec![InlineFile {
                        path: "Cargo.toml".to_owned(),
                        text: big,
                    }],
                },
                root: None,
            },
        ]);
        let error = reject(&input, JobKind::Check);
        assert!(error.message.contains("inline sources total"), "{error:?}");
    }

    #[test]
    fn an_escaping_source_cannot_outgrow_the_pod_spec() {
        // Control characters are one byte of text and six bytes of JSON; the cap is on the JSON.
        let input = sources(vec![NamedSource {
            name: "one".to_owned(),
            profile: Profile::Rust,
            source: Source::Inline {
                files: vec![InlineFile {
                    path: "src/lib.rs".to_owned(),
                    text: "\u{1}".repeat(MAX_INLINE_BYTES / 2),
                }],
            },
            root: None,
        }]);
        let error = reject(&input, JobKind::Check);
        assert!(error.message.contains("serialises to"), "{}", error.message);
    }

    #[test]
    fn a_named_git_source_cannot_supply_its_own_token() {
        let mut source = named("target", Profile::Rust, "main");
        if let Source::Git { token, .. } = &mut source.source {
            *token = Some("ghs_supplied".to_owned());
        }
        let error = reject(&sources(vec![source]), JobKind::Check);
        assert!(error.message.contains("minted by the server"), "{error:?}");
    }
    #[test]
    fn a_github_job_refuses_unknown_or_merge_operation() {
        let merge: Result<JobInput, _> = serde_json::from_value(serde_json::json!({
            "github": {"operation": "merge", "repo": "fixture/repo", "number": 1}
        }));
        assert!(
            merge.is_err(),
            "merge is not part of the closed operation set"
        );
        let bad = JobInput {
            github: Some(crate::domain::GithubSpec {
                operation: crate::domain::GithubOperation::PrState,
                repo: "fixture/repo".to_owned(),
                number: None,
                git_ref: None,
                base: None,
                body: None,
                page: None,
                per_page: None,
            }),
            ..JobInput::default()
        };
        assert!(bad.validate(JobKind::Github).is_err());
    }

    #[test]
    fn analyze_spec_is_only_for_analyze_and_family_names_are_unique() {
        let source = Source::Inline {
            files: vec![InlineFile {
                path: "Cargo.toml".to_owned(),
                text: "[package]\nname = \"x\"\n".to_owned(),
            }],
        };
        let mut input = JobInput {
            source: Some(source),
            ..JobInput::default()
        };
        input.analyze = Some(AnalyzeSpec {
            families: vec![AnalyzeFamily::Structure, AnalyzeFamily::Hunts],
            ..AnalyzeSpec::default()
        });
        assert_eq!(input.validate(JobKind::Analyze), Ok(()));
        let error = reject(&input, JobKind::Check);
        assert!(error.message.contains("only analyze"), "{error:?}");
        input.analyze = Some(AnalyzeSpec {
            families: vec![AnalyzeFamily::Structure, AnalyzeFamily::Structure],
            ..AnalyzeSpec::default()
        });
        let error = reject(&input, JobKind::Analyze);
        assert!(error.message.contains("repeats"), "{error:?}");
        // Input omitting input.analyze keeps the wire shape unchanged, and a family list with no
        // families is accepted as the default-all form.
        let default = JobInput::default();
        assert!(!serde_json::to_string(&default).unwrap().contains("analyze"));
        input.analyze = Some(AnalyzeSpec {
            families: Vec::new(),
            ..AnalyzeSpec::default()
        });
        assert_eq!(input.validate(JobKind::Analyze), Ok(()));
        assert!(
            serde_json::from_str::<JobInput>(r#"{"analyze":{"families":["bogus"]}}"#).is_err(),
            "an unknown family is a parse error"
        );
    }

    fn schema_parity(schema: ParitySchemaSpec) -> ParitySpec {
        ParitySpec {
            target: "target".to_owned(),
            routes: Vec::new(),
            schema: Some(schema),
            behaviour: None,
            path_prefix_map: std::collections::BTreeMap::new(),
            ignore_routes: Vec::new(),
            auth: ParityAuthMode::Ignore,
            document_paths: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)] // reason: one contract matrix over mapping, ignore and routes.
    fn parity_schema_contract_is_closed_and_bounded() {
        let empty = ParitySchemaSpec::default();
        assert!(
            parity_job(Some(schema_parity(empty.clone())), origin_and_target())
                .validate(JobKind::ParitySchema)
                .is_ok()
        );
        let mut mapping = std::collections::BTreeMap::new();
        mapping.insert(
            "source-1".to_owned(),
            ParitySchemaMapping {
                schema: Some("app".to_owned()),
                table_prefix: Some("legacy_".to_owned()),
                ..ParitySchemaMapping::default()
            },
        );
        let mut ignore = std::collections::BTreeMap::new();
        ignore.insert("source-1".to_owned(), vec!["alembic_version".to_owned()]);
        let input = parity_job(
            Some(schema_parity(ParitySchemaSpec { mapping, ignore })),
            origin_and_target(),
        );
        assert!(input.validate(JobKind::ParitySchema).is_ok());

        // The extended mapping shape (multi-schema plus additive prefixes) validates and the
        // legacy single-map JSON still deserializes with the defaults.
        let mut extended = std::collections::BTreeMap::new();
        extended.insert(
            "source-1".to_owned(),
            ParitySchemaMapping {
                schemas: std::collections::BTreeMap::from([
                    ("app".to_owned(), "public".to_owned()),
                    ("billing".to_owned(), "public".to_owned()),
                ]),
                table_prefixes: vec!["legacy_".to_owned(), "old_".to_owned()],
                ..ParitySchemaMapping::default()
            },
        );
        let input = parity_job(
            Some(schema_parity(ParitySchemaSpec {
                mapping: extended,
                ignore: std::collections::BTreeMap::new(),
            })),
            origin_and_target(),
        );
        assert!(input.validate(JobKind::ParitySchema).is_ok());
        let legacy: ParitySchemaMapping =
            serde_json::from_str(r#"{"schema":"app","table_prefix":"legacy_"}"#)
                .expect("legacy mapping shape deserializes");
        assert_eq!(legacy.schema.as_deref(), Some("app"));
        assert_eq!(legacy.schemas, std::collections::BTreeMap::new());
        assert_eq!(legacy.table_prefixes, Vec::<String>::new());

        let mut bad = std::collections::BTreeMap::new();
        bad.insert("unknown".to_owned(), ParitySchemaMapping::default());
        let error = reject(
            &parity_job(
                Some(schema_parity(ParitySchemaSpec {
                    mapping: bad,
                    ignore: std::collections::BTreeMap::new(),
                })),
                origin_and_target(),
            ),
            JobKind::ParitySchema,
        );
        assert!(
            error.message.contains("mapping names no source"),
            "{}",
            error.message
        );

        let mut bad_ignore = std::collections::BTreeMap::new();
        bad_ignore.insert("unknown".to_owned(), vec!["x".to_owned()]);
        let error = reject(
            &parity_job(
                Some(schema_parity(ParitySchemaSpec {
                    mapping: std::collections::BTreeMap::new(),
                    ignore: bad_ignore,
                })),
                origin_and_target(),
            ),
            JobKind::ParitySchema,
        );
        assert!(
            error.message.contains("ignore names no source"),
            "{}",
            error.message
        );

        // routes belong to parity_openapi only.
        let mut with_routes = schema_parity(empty);
        with_routes
            .routes
            .push(route(ParityMethod::Get, "/api/jobs"));
        let error = reject(
            &parity_job(Some(with_routes), origin_and_target()),
            JobKind::ParitySchema,
        );
        assert!(error.message.contains("routes"), "{}", error.message);

        // A schema contract is refused on parity_behaviour and parity_openapi.
        let error = reject(
            &parity_job(
                Some(schema_parity(ParitySchemaSpec::default())),
                origin_and_target(),
            ),
            JobKind::ParityBehaviour,
        );
        assert!(error.message.contains("behaviour"), "{}", error.message);
        let error = reject(
            &parity_job(
                Some(schema_parity(ParitySchemaSpec::default())),
                origin_and_target(),
            ),
            JobKind::ParityOpenapi,
        );
        assert!(error.message.contains("schema"), "{}", error.message);
    }

    fn behaviour_side(kind: ParitySideKind, start: &[&str]) -> ParityBehaviourSide {
        ParityBehaviourSide {
            kind,
            workdir: None,
            start: start.iter().map(|arg| (*arg).to_owned()).collect(),
            migrate: None,
            health: None,
            env: std::collections::BTreeMap::new(),
            headers: std::collections::BTreeMap::new(),
            route_map: std::collections::BTreeMap::new(),
        }
    }

    fn behaviour_spec() -> ParityBehaviourSpec {
        let mut sides = std::collections::BTreeMap::new();
        sides.insert(
            "target".to_owned(),
            behaviour_side(ParitySideKind::Cli, &["python3", "cli.py"]),
        );
        sides.insert(
            "source-1".to_owned(),
            behaviour_side(ParitySideKind::Cli, &["python3", "cli.py"]),
        );
        ParityBehaviourSpec {
            cases: vec![ParityBehaviourCase {
                name: "help".to_owned(),
                args: vec!["--help".to_owned()],
                request: None,
                expected_exit: Some(0),
                expected_status: None,
                expected_headers: std::collections::BTreeMap::new(),
                expected_stdout: None,
                expected_stderr: None,
                expected_body: None,
                recording: None,
            }],
            ignore_paths: Vec::new(),
            compare_stderr: false,
            sides,
            route_map: std::collections::BTreeMap::new(),
            upstream_stubs: Vec::new(),
            record: false,
            startup_timeout: DEFAULT_PARITY_STARTUP_TIMEOUT,
            migrate_timeout: DEFAULT_PARITY_MIGRATE_TIMEOUT,
        }
    }

    fn behaviour_parity(behaviour: ParityBehaviourSpec) -> ParitySpec {
        ParitySpec {
            target: "target".to_owned(),
            routes: Vec::new(),
            schema: None,
            behaviour: Some(behaviour),
            path_prefix_map: std::collections::BTreeMap::new(),
            ignore_routes: Vec::new(),
            auth: ParityAuthMode::Ignore,
            document_paths: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)] // reason: one contract matrix over cli and http validation.
    fn parity_behaviour_contract_accepts_cli_and_http_and_refuses_bad_argv() {
        let valid = parity_job(
            Some(behaviour_parity(behaviour_spec())),
            origin_and_target(),
        );
        assert!(valid.validate(JobKind::ParityBehaviour).is_ok());

        // A refused program (shell) fails validation at create time.
        let mut bad = behaviour_spec();
        bad.sides.insert(
            "target".to_owned(),
            behaviour_side(ParitySideKind::Cli, &["sh", "-c", "x"]),
        );
        let error = reject(
            &parity_job(Some(behaviour_parity(bad)), origin_and_target()),
            JobKind::ParityBehaviour,
        );
        assert!(error.message.contains("allowlist"), "{}", error.message);

        // More than the case cap is refused.
        let mut many = behaviour_spec();
        many.cases = (0..=MAX_PARITY_CASES)
            .map(|index| ParityBehaviourCase {
                name: format!("case-{index}"),
                args: vec!["--help".to_owned()],
                request: None,
                expected_exit: Some(0),
                expected_status: None,
                expected_headers: std::collections::BTreeMap::new(),
                expected_stdout: None,
                expected_stderr: None,
                expected_body: None,
                recording: None,
            })
            .collect();
        let error = reject(
            &parity_job(Some(behaviour_parity(many)), origin_and_target()),
            JobKind::ParityBehaviour,
        );
        assert!(error.message.contains("cases"), "{}", error.message);

        // Every source must have a side, and kinds cannot mix.
        let mut missing = behaviour_spec();
        missing.sides.remove("source-1");
        let error = reject(
            &parity_job(Some(behaviour_parity(missing)), origin_and_target()),
            JobKind::ParityBehaviour,
        );
        assert!(
            error.message.contains("missing source"),
            "{}",
            error.message
        );

        let mut mixed = behaviour_spec();
        mixed.sides.insert(
            "source-1".to_owned(),
            behaviour_side(ParitySideKind::Http, &["python3", "server.py"]),
        );
        let error = reject(
            &parity_job(Some(behaviour_parity(mixed)), origin_and_target()),
            JobKind::ParityBehaviour,
        );
        assert!(error.message.contains("differs"), "{}", error.message);

        // An http contract validates its request shape and requires the behaviour object.
        let mut http = behaviour_spec();
        http.sides.insert(
            "target".to_owned(),
            behaviour_side(ParitySideKind::Http, &["python3", "server.py"]),
        );
        http.sides.insert(
            "source-1".to_owned(),
            behaviour_side(ParitySideKind::Http, &["python3", "server.py"]),
        );
        http.cases = vec![ParityBehaviourCase {
            name: "list".to_owned(),
            args: Vec::new(),
            request: Some(ParityBehaviourRequest {
                method: "GET".to_owned(),
                path: "/api/jobs".to_owned(),
                headers: std::collections::BTreeMap::new(),
                body: None,
            }),
            expected_exit: None,
            expected_status: Some(200),
            expected_headers: std::collections::BTreeMap::new(),
            expected_stdout: None,
            expected_stderr: None,
            expected_body: None,
            recording: None,
        }];
        let input = parity_job(Some(behaviour_parity(http)), origin_and_target());
        assert!(input.validate(JobKind::ParityBehaviour).is_ok());
        let value = serde_json::to_value(&input).unwrap();
        assert_eq!(value["parity"]["behaviour"]["cases"][0]["name"], "list");
        assert_eq!(
            value["parity"]["behaviour"]["sides"]["target"]["kind"],
            "http"
        );

        let none = parity_job(
            Some(ParitySpec {
                target: "target".to_owned(),
                routes: Vec::new(),
                schema: None,
                behaviour: None,
                path_prefix_map: std::collections::BTreeMap::new(),
                ignore_routes: Vec::new(),
                auth: ParityAuthMode::Ignore,
                document_paths: std::collections::BTreeMap::new(),
            }),
            origin_and_target(),
        );
        let error = reject(&none, JobKind::ParityBehaviour);
        assert!(error.message.contains("behaviour"), "{}", error.message);
    }

    #[test]
    #[allow(clippy::too_many_lines)] // reason: one table over kind/profile/allowlist refusals.
    fn integration_and_build_args_validate_by_kind_profile_and_allowlist() {
        let source = Source::Inline {
            files: vec![InlineFile {
                path: "pom.xml".to_owned(),
                text: "<project/>\n".to_owned(),
            }],
        };
        let input = |profile: Profile, options: JobOptions| JobInput {
            profile,
            source: Some(source.clone()),
            options,
            ..JobInput::default()
        };
        let wire = serde_json::to_string(&JobOptions::default()).unwrap();
        assert!(
            !wire.contains("integration") && !wire.contains("build_args"),
            "defaults stay off the wire: {wire}"
        );
        let integration = JobOptions {
            integration: true,
            ..JobOptions::default()
        };
        for profile in [Profile::Java, Profile::Go, Profile::CSharp] {
            assert!(
                input(profile, integration.clone())
                    .validate(JobKind::Test)
                    .is_ok(),
                "{profile:?} test integration"
            );
            assert!(
                input(profile, integration.clone())
                    .validate(JobKind::Check)
                    .is_ok(),
                "{profile:?} check integration"
            );
            assert!(
                input(profile, integration.clone())
                    .validate(JobKind::Build)
                    .is_err(),
                "{profile:?} build integration must be refused"
            );
        }
        for profile in [Profile::Rust, Profile::Python, Profile::Js, Profile::C] {
            assert!(
                input(profile, integration.clone())
                    .validate(JobKind::Test)
                    .is_err(),
                "{profile:?} has no integration plan"
            );
        }
        assert!(
            input(
                Profile::Java,
                JobOptions {
                    integration: true,
                    coverage: true,
                    ..JobOptions::default()
                }
            )
            .validate(JobKind::Test)
            .is_err(),
            "integration and coverage are mutually exclusive"
        );
        assert!(
            input(
                Profile::Java,
                JobOptions {
                    integration: true,
                    list_tests: true,
                    ..JobOptions::default()
                }
            )
            .validate(JobKind::Test)
            .is_err(),
            "integration and list_tests are mutually exclusive"
        );
        let args = |values: &[&str]| JobOptions {
            build_args: values.iter().map(|value| (*value).to_owned()).collect(),
            ..JobOptions::default()
        };
        for kind in [JobKind::Test, JobKind::Check, JobKind::Build, JobKind::Lint] {
            assert!(
                input(Profile::Java, args(&["-Pintegration", "verify"]))
                    .validate(kind)
                    .is_ok(),
                "java build_args on {kind:?}"
            );
        }
        assert!(
            input(Profile::Java, args(&["-Pintegration"]))
                .validate(JobKind::Format)
                .is_err(),
            "build_args are not valid on format"
        );
        assert!(
            input(Profile::CSharp, args(&["--configuration=Release"]))
                .validate(JobKind::Build)
                .is_ok()
        );
        assert!(
            input(Profile::Go, args(&["-tags=integration", "-count=1"]))
                .validate(JobKind::Test)
                .is_ok()
        );
        for (profile, values) in [
            (Profile::Rust, &["-Pintegration"][..]),
            (Profile::Python, &["-Pintegration"][..]),
            (Profile::Js, &["--no-restore"][..]),
            (Profile::C, &["-Pintegration"][..]),
            (Profile::Java, &["deploy"][..]),
            (Profile::Java, &["-Dexec.mainClass=evil"][..]),
            (Profile::Go, &["-exec=evil"][..]),
            (Profile::CSharp, &["--filter=a|b"][..]),
        ] {
            assert!(
                input(profile, args(values))
                    .validate(JobKind::Build)
                    .is_err(),
                "{profile:?} {values:?} must be refused"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)] // reason: one table of evaluate option/kind/profile cases.
    fn evaluate_options_follow_the_underlying_plan_kind_and_profile() {
        let workspace_source = Source::Workspace {
            id: "00000000-0000-0000-0000-000000000001".to_owned(),
            revision: None,
        };
        let evaluate =
            |kind: Option<JobKind>, profile: Option<Profile>, options: JobOptions| JobInput {
                source: Some(workspace_source.clone()),
                evaluate: Some(EvaluateSpec {
                    changes: Vec::new(),
                    expected_revision: None,
                    profile,
                    kind,
                    target: None,
                }),
                options,
                ..JobInput::default()
            };
        // A test-plan evaluate accepts coverage, list_tests and Go race.
        assert!(
            evaluate(
                Some(JobKind::Test),
                None,
                JobOptions {
                    coverage: true,
                    ..JobOptions::default()
                }
            )
            .validate(JobKind::Evaluate)
            .is_ok()
        );
        assert!(
            evaluate(
                Some(JobKind::Test),
                None,
                JobOptions {
                    list_tests: true,
                    ..JobOptions::default()
                }
            )
            .validate(JobKind::Evaluate)
            .is_ok()
        );
        assert!(
            evaluate(
                Some(JobKind::Test),
                Some(Profile::Go),
                JobOptions {
                    race: true,
                    ..JobOptions::default()
                }
            )
            .validate(JobKind::Evaluate)
            .is_ok()
        );
        // The default evaluate plan is `check`: a test-only option is refused there.
        assert!(
            evaluate(
                None,
                None,
                JobOptions {
                    coverage: true,
                    ..JobOptions::default()
                }
            )
            .validate(JobKind::Evaluate)
            .is_err()
        );
        assert!(
            evaluate(
                Some(JobKind::Check),
                None,
                JobOptions {
                    race: true,
                    ..JobOptions::default()
                }
            )
            .validate(JobKind::Evaluate)
            .is_err()
        );
        // race still requires the go profile under an evaluate test plan.
        assert!(
            evaluate(
                Some(JobKind::Test),
                Some(Profile::Rust),
                JobOptions {
                    race: true,
                    ..JobOptions::default()
                }
            )
            .validate(JobKind::Evaluate)
            .is_err()
        );
        // JS test_filter is accepted (bounded) on an evaluate test plan.
        assert!(
            evaluate(
                Some(JobKind::Test),
                Some(Profile::Js),
                JobOptions {
                    test_filter: Some("pattern".to_owned()),
                    ..JobOptions::default()
                }
            )
            .validate(JobKind::Evaluate)
            .is_ok()
        );
    }

    #[test]
    fn job_wire_view_always_reports_cancel_requested() {
        let job = Job {
            id: "11111111-1111-4111-8111-111111111111".to_owned(),
            kind: JobKind::Test,
            status: JobStatus::Running,
            cancel_requested: true,
            workspace_id: None,
            result: None,
            error: None,
            context: None,
            tier: None,
            escalation: None,
            timings: Timings {
                queued_at: "2026-12-17T10:00:00Z".to_owned(),
                started_at: None,
                finished_at: None,
                duration_ms: None,
            },
        };
        let wire = serde_json::to_value(&job).expect("serializes");
        assert_eq!(wire["cancel_requested"], serde_json::json!(true));
        // A body written before the field existed still decodes, as not requested.
        let mut legacy = wire.clone();
        assert!(
            legacy
                .as_object_mut()
                .expect("object")
                .remove("cancel_requested")
                .is_some()
        );
        let decoded: Job = serde_json::from_value(legacy).expect("legacy body decodes");
        assert!(!decoded.cancel_requested);
    }

    #[test]
    fn image_scan_accepts_an_image_or_a_dockerfile_tree_but_not_both() {
        let inline = Source::Inline {
            files: vec![InlineFile {
                path: "Dockerfile".to_owned(),
                text: "FROM alpine:3.20\n".to_owned(),
            }],
        };
        let image = JobInput {
            image: Some("alpine:3.20".to_owned()),
            ..JobInput::default()
        };
        assert!(image.validate(JobKind::ImageScan).is_ok());
        let tree = JobInput {
            source: Some(inline.clone()),
            ..JobInput::default()
        };
        assert!(tree.validate(JobKind::ImageScan).is_ok());
        let both = JobInput {
            image: Some("alpine:3.20".to_owned()),
            source: Some(inline.clone()),
            ..JobInput::default()
        };
        assert!(both.validate(JobKind::ImageScan).is_err());
        assert!(JobInput::default().validate(JobKind::ImageScan).is_err());

        // sbom_vulns is a source-tree report kind; it refuses input.image.
        assert!(JobInput::default().validate(JobKind::SbomVulns).is_err());
        assert!(
            JobInput {
                source: Some(inline),
                ..JobInput::default()
            }
            .validate(JobKind::SbomVulns)
            .is_ok()
        );
        assert!(
            JobInput {
                image: Some("alpine:3.20".to_owned()),
                ..JobInput::default()
            }
            .validate(JobKind::SbomVulns)
            .is_err()
        );
    }

    #[test]
    fn analyze_scope_and_duplication_options_are_bounded_and_relative() {
        let source = Source::Inline {
            files: vec![InlineFile {
                path: "a.py".to_owned(),
                text: "print(1)\n".to_owned(),
            }],
        };
        let base = || JobInput {
            source: Some(source.clone()),
            analyze: Some(AnalyzeSpec {
                families: vec![AnalyzeFamily::Duplication],
                scope: AnalyzeScope {
                    path_prefix: Some("app".to_owned()),
                    include: vec!["app/**".to_owned()],
                    exclude: vec!["app/generated/**".to_owned()],
                    languages: vec!["py".to_owned(), "ts".to_owned()],
                },
                duplication: DuplicationOptions {
                    config: DuplicationConfigMode::Repo,
                    min_tokens: Some(50),
                    min_lines: Some(6),
                    min_similarity_bp: Some(8_000),
                    kinds: vec![DuplicationKind::Exact, DuplicationKind::Near],
                    threshold_bp: Some(100),
                    report: DuplicationReportMode::Artifact,
                    use_default_excludes: Some(false),
                    ..DuplicationOptions::default()
                },
                ..AnalyzeSpec::default()
            }),
            ..JobInput::default()
        };
        assert_eq!(base().validate(JobKind::Analyze), Ok(()));
        assert_eq!(canonical_analyze_language("py"), Some("python"));
        assert_eq!(canonical_analyze_language("C++"), Some("cpp"));
        assert_eq!(canonical_analyze_language("C#"), Some("csharp"));
        assert_eq!(canonical_analyze_language("klingon"), None);

        // Escaping / malformed globs are rejected rather than normalized.
        for bad in ["/abs/**", "../up/**", "a/../b", "a//b", "a\\b", "", "["] {
            let mut input = base();
            if let Some(analyze) = input.analyze.as_mut() {
                analyze.scope.include = vec![bad.to_owned()];
            }
            let error = reject(&input, JobKind::Analyze);
            assert!(
                error.message.contains("input.analyze.scope.include"),
                "{bad:?}: {error:?}"
            );
        }
        // Unknown language and over-bound lists are rejected.
        let mut input = base();
        if let Some(analyze) = input.analyze.as_mut() {
            analyze.scope.languages = vec!["klingon".to_owned()];
        }
        assert!(
            reject(&input, JobKind::Analyze)
                .message
                .contains("languages")
        );
        let mut input = base();
        if let Some(analyze) = input.analyze.as_mut() {
            analyze.scope.include = vec!["a/**".to_owned(); MAX_ANALYZE_SCOPE_GLOBS + 1];
        }
        assert!(reject(&input, JobKind::Analyze).message.contains("include"));

        // Duplication options require the duplication family (or empty/default-all).
        let mut input = base();
        if let Some(analyze) = input.analyze.as_mut() {
            analyze.families = vec![AnalyzeFamily::Structure];
        }
        assert!(
            reject(&input, JobKind::Analyze)
                .message
                .contains("duplication")
        );

        // Numeric bounds.
        for (field, value) in [
            ("min_tokens", 0u32),
            ("min_tokens", MAX_DUPLICATION_MIN_TOKENS + 1),
            ("min_lines", 0u32),
        ] {
            let mut input = base();
            if let Some(analyze) = input.analyze.as_mut() {
                match field {
                    "min_tokens" => analyze.duplication.min_tokens = Some(value),
                    _ => analyze.duplication.min_lines = Some(value),
                }
            }
            assert!(reject(&input, JobKind::Analyze).message.contains(field));
        }
        let mut input = base();
        if let Some(analyze) = input.analyze.as_mut() {
            analyze.duplication.min_similarity_bp = Some(10_001);
        }
        assert!(
            reject(&input, JobKind::Analyze)
                .message
                .contains("min_similarity_bp")
        );
        let mut input = base();
        if let Some(analyze) = input.analyze.as_mut() {
            analyze.duplication.threshold_bp = Some(10_001);
        }
        assert!(
            reject(&input, JobKind::Analyze)
                .message
                .contains("threshold_bp")
        );
        let mut input = base();
        if let Some(analyze) = input.analyze.as_mut() {
            analyze.duplication.kinds = vec![DuplicationKind::Exact, DuplicationKind::Exact];
        }
        assert!(
            reject(&input, JobKind::Analyze)
                .message
                .contains("kinds repeats")
        );

        // Defaults are omitted on the wire; new fields serialize when set.
        let default = serde_json::to_string(&AnalyzeSpec::default()).expect("wire");
        assert_eq!(default, "{}");
        let minimal = serde_json::to_string(&AnalyzeSpec {
            families: vec![AnalyzeFamily::Duplication],
            ..AnalyzeSpec::default()
        })
        .expect("wire");
        assert!(!minimal.contains("\"scope\":"), "{minimal}");
        assert!(!minimal.contains("\"duplication\":"), "{minimal}");
        let parsed: JobInput = serde_json::from_str(
            r#"{"analyze":{"families":["duplication"],"scope":{"include":["app/**"],"languages":["python"]},"duplication":{"config":"repo","min_tokens":50,"min_lines":6,"threshold_bp":100,"report":"artifact","kinds":["exact","near"]}}}"#,
        )
        .expect("the closed request shape parses");
        let analyze = parsed.analyze.expect("analyze");
        assert_eq!(analyze.scope.include, vec!["app/**".to_owned()]);
        assert_eq!(analyze.duplication.min_tokens, Some(50));
        assert_eq!(analyze.duplication.report, DuplicationReportMode::Artifact);
        // Unknown keys are refused by the closed schema.
        assert!(
            serde_json::from_str::<JobInput>(
                r#"{"analyze":{"families":["duplication"],"duplication":{"minTokens":50}}}"#
            )
            .is_err()
        );
        // Block granularity and block thresholds are bounded and parse on the wire.
        let mut with_blocks = base();
        if let Some(analyze) = with_blocks.analyze.as_mut() {
            analyze.duplication.granularity = DuplicationGranularity::Both;
            analyze.duplication.block_min_tokens = Some(30);
            analyze.duplication.block_min_lines = Some(3);
        }
        assert_eq!(with_blocks.validate(JobKind::Analyze), Ok(()));
        for (tokens, lines) in [
            (Some(0), None),
            (Some(10_001), None),
            (None, Some(0)),
            (None, Some(1001)),
        ] {
            let mut invalid = base();
            if let Some(analyze) = invalid.analyze.as_mut() {
                analyze.duplication.block_min_tokens = tokens;
                analyze.duplication.block_min_lines = lines;
            }
            assert!(
                reject(&invalid, JobKind::Analyze)
                    .message
                    .contains("block_min")
            );
        }
        let parsed_blocks: JobInput = serde_json::from_str(
            r#"{"analyze":{"families":["duplication"],"duplication":{"granularity":"both","block_min_tokens":40,"block_min_lines":4}}}"#,
        )
        .expect("block options parse");
        assert_eq!(
            parsed_blocks
                .analyze
                .expect("analyze")
                .duplication
                .granularity,
            DuplicationGranularity::Both
        );
        // A parsed escaping glob is refused by validation.
        let mut escaping = JobInput {
            source: Some(Source::Inline {
                files: vec![InlineFile {
                    path: "a.py".to_owned(),
                    text: "print(1)\n".to_owned(),
                }],
            }),
            ..JobInput::default()
        };
        escaping.analyze = Some(AnalyzeSpec {
            families: vec![AnalyzeFamily::Duplication],
            scope: AnalyzeScope {
                include: vec!["../x".to_owned()],
                ..AnalyzeScope::default()
            },
            ..AnalyzeSpec::default()
        });
        assert!(escaping.validate(JobKind::Analyze).is_err());
    }

    #[test]
    fn analyze_option_validation_accepts_the_worker_materialized_upload() {
        let input = JobInput {
            source: Some(Source::Upload {
                id: "11111111-1111-4111-8111-111111111111".to_owned(),
                url: Some(
                    "https://api.example/api/sources/11111111-1111-4111-8111-111111111111/blob"
                        .to_owned(),
                ),
                token: Some("ab".repeat(16)),
                sha256: Some("a".repeat(64)),
            }),
            analyze: Some(AnalyzeSpec {
                families: vec![AnalyzeFamily::Duplication],
                scope: AnalyzeScope {
                    include: vec!["app/**".to_owned()],
                    ..AnalyzeScope::default()
                },
                duplication: DuplicationOptions {
                    config: DuplicationConfigMode::Repo,
                    min_tokens: Some(50),
                    ..DuplicationOptions::default()
                },
                ..AnalyzeSpec::default()
            }),
            ..JobInput::default()
        };
        assert_eq!(input.validate_analyze_options(), Ok(()));
        // The client-request validator still refuses a request-supplied url/token/sha256.
        assert!(input.validate(JobKind::Analyze).is_err());
    }
}
