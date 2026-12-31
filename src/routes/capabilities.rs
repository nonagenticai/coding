//! `GET /api/capabilities`: one machine-readable document describing the toolchain profiles,
//! the compiled-in plans and tools each profile supports, the accepted job kinds, the
//! source limits, the analysis families and scan checks, the task presets and the
//! code-intelligence document schemas. Static except for the configured git-source flag.

use axum::Json;
use axum::extract::State;
use serde::Serialize;

use crate::AppState;

/// One toolchain profile and what a job may ask it to do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProfileCapability {
    pub name: &'static str,
    pub markers: &'static [&'static str],
    pub job_kinds: &'static [&'static str],
    pub tools: &'static [&'static str],
    /// Test types the profile's configured commands and discovery conventions cover.
    pub test_types: &'static [&'static str],
    /// Whether `input.options.coverage` is executed for this profile's `test` jobs.
    pub coverage: bool,
    /// Normalized report formats the profile's coverage parser understands.
    pub coverage_formats: &'static [&'static str],
    /// Whether `input.options.list_tests` has a bounded lister for this profile.
    pub test_discovery: bool,
    /// Explicit spelling of `test_discovery` for the `options.list_tests` contract.
    pub list_tests: bool,
}

/// Static capability flags describing this build's compiled-in runner plans. They are not
/// runtime worker gates: the worker's `CODING_RUNNER_*` environment flags are checked separately
/// before a Pod is created. `coverage`, `list_tests` and `race` describe the job options the
/// runner implementation accepts in this release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct RunnerCapabilities {
    pub profiles: &'static [&'static str],
    pub multi_source: bool,
    pub nextest: bool,
    pub scan: bool,
    pub analyze: bool,
    /// Whether the runner understands the additive `input.analyze.scope` and
    /// `input.analyze.duplication` request fields (worker env `CODING_RUNNER_ANALYZE_OPTIONS`).
    pub analyze_options: bool,
    /// Whether the runner understands AST statement-block duplication
    /// (`input.analyze.duplication.granularity` and block thresholds).
    pub analyze_blocks: bool,
    /// Whether the runner implements exhaustive duplication discovery
    /// (`input.analyze.duplication.mode: "exhaustive"`, `budget` and `cursor`; contract
    /// `coding.duplication/6`).
    pub analyze_exhaustive: bool,
    pub crate_map: bool,
    pub dependency_upgrade: bool,
    /// Profiles whose trees `dependency_upgrade` supports (outdated lookup, in-range apply and
    /// `mode: latest`). C/C++, Java and C# answer `unsupported`.
    pub dependency_upgrade_profiles: &'static [&'static str],
    /// `dependency_upgrade` modes this build understands (`in_range` default, `latest`).
    pub dependency_upgrade_modes: &'static [&'static str],
    pub sbom: bool,
    pub sbom_vulns: bool,
    pub image_scan: bool,
    pub mutate: bool,
    pub command: bool,
    pub test_filter: bool,
    /// Whether the runner understands `no_fail_fast`, `partition` and `test_threads`.
    /// Deployment gate: worker env `CODING_RUNNER_TEST_RUN_OPTIONS`.
    pub test_run_options: bool,
    /// Whether the runner understands `packages`, `features` and `test_targets`.
    /// Deployment gate: env `CODING_RUNNER_BUILD_SELECTION`, set on both the API and the worker.
    /// This is the API's value; while it is `false` such a job is refused at submission.
    pub build_selection: bool,
    pub options: bool,
    pub roots: bool,
    pub js: bool,
    pub go: bool,
    pub c: bool,
    pub java: bool,
    pub csharp: bool,
    pub coverage: bool,
    pub list_tests: bool,
    pub race: bool,
    /// Whether `repo_file` accepts a branch or tag ref as well as a full commit, resolving it to
    /// its commit before reading the file.
    pub repo_file_refs: bool,
    /// Whether the runner implements the pure-Rust `contract` kind (`coding.contracts/1`).
    /// Deployment gate: worker env `CODING_RUNNER_CONTRACT`.
    pub contract: bool,
}

/// One accepted job kind and where it executes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JobKindCapability {
    pub name: &'static str,
    pub execution: &'static str,
    /// Human title for task-facing UI; present for the kinds the console composes directly.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<&'static str>,
    /// Human description of what the kind does; present with `title`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<&'static str>,
    /// Source kinds the job accepts when it requires a source tree.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_kinds: Option<&'static [&'static str]>,
    /// Whether `input.source` or `input.sources` is required.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requires_source: Option<bool>,
}

/// One fixed threshold or cap published for an analyze family. Thresholds are read-only:
/// jobs cannot override them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LimitCapability {
    pub name: &'static str,
    pub value: u64,
    pub unit: &'static str,
    pub description: &'static str,
}

/// One static-analysis family an `analyze` job may select.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AnalyzeFamilyCapability {
    pub name: &'static str,
    pub description: &'static str,
    /// Key inside `analysis[].families[]` that carries the family's result.
    pub result_key: &'static str,
    /// Detected tree ecosystems that can run this family.
    pub supported_ecosystems: &'static [&'static str],
    /// Fixed detector thresholds (not configurable per job).
    pub thresholds: &'static [LimitCapability],
    /// Fixed input and output caps (not configurable per job).
    pub caps: &'static [LimitCapability],
}

/// One security check a `scan` job schedules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanCheckCapability {
    pub name: &'static str,
    pub description: &'static str,
}

/// One contract mode a `contract` job evaluates; reports use `output_schema`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContractModeCapability {
    pub name: &'static str,
    pub description: &'static str,
    /// Schema identifier of the typed report attached to the job result.
    pub output_schema: &'static str,
}

/// Upload limits enforced by `POST /api/sources`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UploadSourceCapability {
    pub content_type: &'static str,
    pub max_compressed_bytes: usize,
    pub max_expanded_bytes: u64,
    pub max_entries: usize,
    pub max_file_bytes: u64,
}

/// Limits for the inline source form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InlineSourceCapability {
    pub max_bytes: usize,
}

/// Whether and how git sources are offered, without exposing configured repositories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GitSourceCapability {
    pub enabled: bool,
    pub host: &'static str,
    pub allowlist_only: bool,
}

/// The source kinds and limits a caller must respect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourcesCapability {
    pub kinds: &'static [&'static str],
    pub upload: UploadSourceCapability,
    pub inline: InlineSourceCapability,
    pub git: GitSourceCapability,
}

/// One task-facing preset: the job kind and family filter the console submits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PresetCapability {
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub kind: &'static str,
    /// Family filter for an `analyze` preset; empty means every family the ecosystem supports.
    pub families: &'static [&'static str],
    /// Toolchain profiles this preset applies to (`analyze` and `scan` ignore the profile).
    pub profiles: &'static [&'static str],
}

/// The capabilities document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Capabilities {
    pub service: &'static str,
    pub profiles: Vec<ProfileCapability>,
    pub job_kinds: Vec<JobKindCapability>,
    pub unsupported_kinds: &'static [&'static str],
    pub runner_capabilities: RunnerCapabilities,
    pub schemas: &'static [&'static str],
    /// Duplication discovery modes this service advertises (`bounded`, `exhaustive`).
    pub duplication_modes: &'static [&'static str],
    pub analyze_families: &'static [AnalyzeFamilyCapability],
    pub scan_checks: &'static [ScanCheckCapability],
    /// Additive contract-kind modes (`contract` job) and their output schema.
    pub contract_modes: &'static [ContractModeCapability],
    pub sources: SourcesCapability,
    pub presets: &'static [PresetCapability],
    /// GitHub gateway contract features enforced by this build; callers gate writes on these.
    pub github_gateway_features: &'static [&'static str],
}

const PROFILES: &[ProfileCapability] = &[
    ProfileCapability {
        name: "rust",
        markers: &["Cargo.toml"],
        job_kinds: &["test", "lint", "build", "check", "format", "lock"],
        tools: &[
            "cargo fmt",
            "cargo clippy",
            "cargo build",
            "cargo nextest",
            "cargo test --doc",
        ],
        test_types: &["unit", "integration", "doc"],
        coverage: true,
        coverage_formats: &["lcov", "llvm-cov-json"],
        test_discovery: true,
        list_tests: true,
    },
    ProfileCapability {
        name: "python",
        markers: &["pyproject.toml"],
        job_kinds: &["test", "lint", "check", "format", "lock"],
        tools: &[
            "uv lock",
            "uv sync",
            "ruff check",
            "ruff format",
            "ty check",
            "pytest",
        ],
        test_types: &["unit", "integration", "e2e"],
        coverage: true,
        coverage_formats: &["pytest-json"],
        test_discovery: true,
        list_tests: true,
    },
    ProfileCapability {
        name: "js",
        markers: &["package.json", "tsconfig.json"],
        job_kinds: &["test", "lint", "build", "check", "format", "lock"],
        tools: &[
            "bun|npm|pnpm install",
            "<pm> run lint",
            "<pm> test",
            "<pm> run build",
        ],
        test_types: &["unit", "integration", "e2e"],
        coverage: true,
        coverage_formats: &["lcov", "istanbul-json"],
        test_discovery: true,
        list_tests: true,
    },
    ProfileCapability {
        name: "go",
        markers: &["go.mod"],
        job_kinds: &["test", "lint", "build", "check", "format", "lock"],
        tools: &["gofmt", "go vet", "go build", "go test -json"],
        test_types: &["unit", "integration"],
        coverage: true,
        coverage_formats: &["go-coverprofile"],
        test_discovery: true,
        list_tests: true,
    },
    ProfileCapability {
        name: "c",
        markers: &["CMakeLists.txt", "Makefile"],
        job_kinds: &["test", "lint", "build", "check", "format"],
        tools: &["clang-format", "cmake", "ctest", "make"],
        test_types: &["unit", "integration"],
        coverage: true,
        coverage_formats: &["cobertura-xml"],
        test_discovery: true,
        list_tests: true,
    },
    ProfileCapability {
        name: "java",
        markers: &["pom.xml", "build.gradle", "build.gradle.kts"],
        job_kinds: &["test", "lint", "build", "check", "format"],
        tools: &[
            "google-java-format",
            "mvn",
            "gradle",
            "mvn verify",
            "gradle integrationTest",
        ],
        test_types: &["unit", "integration"],
        coverage: true,
        coverage_formats: &["jacoco-xml"],
        test_discovery: true,
        list_tests: true,
    },
    ProfileCapability {
        name: "csharp",
        markers: &[".sln", ".csproj"],
        job_kinds: &["test", "lint", "build", "check", "format"],
        tools: &[
            "dotnet format",
            "dotnet build",
            "dotnet test",
            "dotnet test --filter",
        ],
        test_types: &["unit", "integration"],
        coverage: true,
        coverage_formats: &["cobertura-xml"],
        test_discovery: true,
        list_tests: true,
    },
];

/// The source kinds an `analyze` or `scan` job accepts.
const SOURCE_KINDS: &[&str] = &["inline", "upload", "workspace", "git"];

const fn job_kind(name: &'static str, execution: &'static str) -> JobKindCapability {
    JobKindCapability {
        name,
        execution,
        title: None,
        description: None,
        source_kinds: None,
        requires_source: None,
    }
}

const fn source_job_kind(
    name: &'static str,
    title: &'static str,
    description: &'static str,
) -> JobKindCapability {
    JobKindCapability {
        name,
        execution: "pod",
        title: Some(title),
        description: Some(description),
        source_kinds: Some(SOURCE_KINDS),
        requires_source: Some(true),
    }
}

const JOB_KINDS: &[JobKindCapability] = &[
    job_kind("test", "pod"),
    job_kind("lint", "pod"),
    job_kind("build", "pod"),
    job_kind("check", "pod"),
    job_kind("command", "pod"),
    job_kind("evaluate", "pod"),
    job_kind("format", "pod"),
    job_kind("lock", "pod"),
    source_job_kind(
        "analyze",
        "Static analysis",
        "Run static-analysis families over a source tree: structure, complexity, duplication, \
         dependency inventory, quality linters and security hunts.",
    ),
    source_job_kind(
        "scan",
        "Security & dependency scan",
        "Scan a source tree for committed secrets, vulnerable dependencies and \
         infrastructure-as-code misconfiguration.",
    ),
    job_kind("sbom", "pod"),
    job_kind("sbom_vulns", "pod"),
    job_kind("image_scan", "pod"),
    job_kind("parity_openapi", "pod"),
    job_kind("parity_schema", "pod"),
    job_kind("parity_behaviour", "pod"),
    job_kind("github_op", "worker"),
    job_kind("github", "worker"),
    job_kind("dependency_upgrade", "pod"),
    job_kind("crate_map", "pod"),
    job_kind("repo_create", "worker"),
    job_kind("repo_tree", "worker"),
    job_kind("repo_file", "worker"),
    job_kind("graph", "worker"),
    job_kind("diagram", "worker"),
    job_kind("architecture", "worker"),
    job_kind("traceability", "worker"),
    job_kind("impact", "worker"),
    JobKindCapability {
        name: "redundancy",
        execution: "worker",
        title: Some("Structural redundancy"),
        description: Some(
            "Deterministic structural-redundancy candidates (symbol, component and scenario \
             signatures) in the worker process, with no Pod and no LLM.",
        ),
        source_kinds: Some(SOURCE_KINDS),
        requires_source: Some(true),
    },
    JobKindCapability {
        name: "contract",
        execution: "pod",
        title: Some("Contract check"),
        description: Some(
            "Check a source tree's implemented HTTP, GraphQL, CLI and UI surfaces against \
             declared contracts in the runner Pod.",
        ),
        source_kinds: Some(SOURCE_KINDS),
        requires_source: Some(true),
    },
    JobKindCapability {
        name: "hunt",
        execution: "worker",
        title: Some("Bug hunt"),
        description: Some(
            "Hunt a source tree for bug-hunter findings in the worker process, with no Pod.",
        ),
        source_kinds: Some(SOURCE_KINDS),
        requires_source: Some(true),
    },
    JobKindCapability {
        name: "closure_audit",
        execution: "worker",
        title: Some("Closure audit"),
        description: Some(
            "Capture a normalized closed-work snapshot or audit it against a source tree with \
             fixed deterministic rules, no LLM and no Pod.",
        ),
        source_kinds: Some(SOURCE_KINDS),
        requires_source: Some(false),
    },
    JobKindCapability {
        name: "ci_wait",
        execution: "worker",
        title: Some("Wait for CI"),
        description: Some(
            "Poll GitHub check runs and Actions runs for a pull request or commit until they \
             reach a terminal state, in the worker process.",
        ),
        source_kinds: None,
        requires_source: Some(false),
    },
];

const UNSUPPORTED_KINDS: &[&str] = &["parity_perf"];
const RUNNER_CAPABILITIES: RunnerCapabilities = RunnerCapabilities {
    profiles: &["rust", "python", "js", "go", "c", "java", "csharp"],
    multi_source: true,
    nextest: true,
    scan: true,
    analyze: true,
    analyze_options: true,
    analyze_blocks: true,
    analyze_exhaustive: true,
    crate_map: true,
    dependency_upgrade: true,
    dependency_upgrade_profiles: &["rust", "python", "js", "go"],
    dependency_upgrade_modes: &["in_range", "latest"],
    sbom: true,
    sbom_vulns: true,
    image_scan: true,
    mutate: true,
    command: true,
    test_filter: true,
    test_run_options: true,
    // The document carries the API's own setting: see `capabilities`.
    build_selection: false,
    options: true,
    roots: true,
    js: true,
    go: true,
    c: true,
    java: true,
    csharp: true,
    coverage: true,
    list_tests: true,
    race: true,
    repo_file_refs: true,
    contract: true,
};
const SCHEMAS: &[&str] = &[
    "coding.graph/1",
    "coding.analyses/1",
    "coding.architecture/1",
    "coding.diagram/1",
    "coding.traceability/1",
    "coding.impact/1",
    "coding.documentation/1",
    "coding.design/1",
    "coding.tests/1",
    "coding.data_architecture/1",
    "coding.duplication/2",
    "coding.duplication/3",
    "coding.duplication/4",
    "coding.duplication/5",
    "coding.duplication/6",
    "coding.contracts/1",
    "coding.syntax_validation/1",
    "coding.snippet_check/1",
    "coding.snippet_check_batch/1",
    "coding.references/1",
    "coding.consistency/1",
    "coding.file_reference/1",
    "coding.function_reference/1",
    "coding.class_reference/1",
    "coding.claim_consistency/1",
    "coding.code_validation/1",
    "coding.closure_audit/1",
    "coding.closures/1",
    "coding.closures.export/1",
];

/// Duplication discovery modes supported by this runner/engine build.
const DUPLICATION_MODES: &[&str] = &["bounded", "exhaustive"];

/// Ecosystems with tree-sitter parsing for structure, complexity and duplication.
const PARSED_ECOSYSTEMS: &[&str] = &[
    "rust",
    "python",
    "javascript",
    "typescript",
    "go",
    "c",
    "java",
    "csharp",
];
/// Ecosystems with duplication units: tree-sitter languages plus HTML/Jinja and CSS templates.
const DUPLICATION_ECOSYSTEMS: &[&str] = &[
    "rust",
    "python",
    "javascript",
    "typescript",
    "go",
    "c",
    "java",
    "csharp",
    "html",
    "css",
];
/// Ecosystems with a dependency inventory and a quality linter.
const INVENTORY_ECOSYSTEMS: &[&str] = &[
    "rust",
    "python",
    "javascript",
    "typescript",
    "go",
    "java",
    "csharp",
];
/// Ecosystems with a security-hunts ruleset (clippy, ruff S rules or semgrep community rules).
const HUNTS_ECOSYSTEMS: &[&str] = &[
    "rust",
    "python",
    "javascript",
    "typescript",
    "go",
    "c",
    "java",
    "csharp",
    "ruby",
    "php",
];

const STRUCTURE_CAPS: &[LimitCapability] = &[
    LimitCapability {
        name: "max_files",
        value: 5_000,
        unit: "files",
        description: "Maximum source files read from one tree.",
    },
    LimitCapability {
        name: "max_file_bytes",
        value: 524_288,
        unit: "bytes",
        description: "Maximum size of one source file read (512 KiB).",
    },
    LimitCapability {
        name: "max_languages",
        value: 32,
        unit: "languages",
        description: "Maximum distinct languages named in the summary.",
    },
];

const COMPLEXITY_CAPS: &[LimitCapability] = &[
    LimitCapability {
        name: "max_files",
        value: 5_000,
        unit: "files",
        description: "Maximum source files read from one tree.",
    },
    LimitCapability {
        name: "max_file_bytes",
        value: 524_288,
        unit: "bytes",
        description: "Maximum size of one source file read (512 KiB).",
    },
    LimitCapability {
        name: "max_functions",
        value: 2_000,
        unit: "functions",
        description: "Maximum functions analyzed before the report is marked truncated.",
    },
    LimitCapability {
        name: "top_functions",
        value: 20,
        unit: "functions",
        description: "Maximum highest-complexity functions returned in the report.",
    },
];

const DUPLICATION_THRESHOLDS: &[LimitCapability] = &[
    LimitCapability {
        name: "min_unit_tokens",
        value: 10,
        unit: "tokens",
        description: "Minimum normalized tokens for a function or file unit to be compared.",
    },
    LimitCapability {
        name: "min_near_shared",
        value: 2,
        unit: "shingles",
        description: "Minimum shared winnowed shingles for a near-duplicate candidate pair.",
    },
    LimitCapability {
        name: "shingle_tokens",
        value: 4,
        unit: "tokens",
        description: "Token width of each fingerprint shingle.",
    },
    LimitCapability {
        name: "winnow_window",
        value: 4,
        unit: "shingles",
        description: "Winnowing window over each unit's shingle sequence.",
    },
    LimitCapability {
        name: "near_similarity_bp",
        value: 6_500,
        unit: "basis_points",
        description: "Minimum sequence-aware shingle similarity for a near cluster (65%; metric token_sequence_shingle_jaccard_v2 in contract coding.duplication/6). Bounded mode keeps every /5 cap; exhaustive mode removes the unit/seed/shingle/near-candidate caps and reports discovery-stage counters.",
    },
    LimitCapability {
        name: "block_min_tokens",
        value: 30,
        unit: "tokens",
        description: "Default minimum normalized token count for an AST statement-block unit (granularity block/both).",
    },
    LimitCapability {
        name: "block_min_lines",
        value: 3,
        unit: "lines",
        description: "Default minimum line span for an AST statement-block unit (granularity block/both).",
    },
];

const DUPLICATION_CAPS: &[LimitCapability] = &[
    LimitCapability {
        name: "max_files",
        value: 5_000,
        unit: "files",
        description: "Maximum source files read from one tree.",
    },
    LimitCapability {
        name: "max_file_bytes",
        value: 524_288,
        unit: "bytes",
        description: "Maximum size of one source file read (512 KiB).",
    },
    LimitCapability {
        name: "max_units",
        value: 5_000,
        unit: "units",
        description: "Maximum code units collected for clustering.",
    },
    LimitCapability {
        name: "max_shingles",
        value: 600_000,
        unit: "shingles",
        description: "Maximum fingerprint shingles built across the tree (400,000 symbol + 200,000 block budgets).",
    },
    LimitCapability {
        name: "max_near_candidates",
        value: 256,
        unit: "candidates",
        description: "Maximum near-duplicate candidate pairs scored with full similarity.",
    },
    LimitCapability {
        name: "max_unit_tokens_for_shingles",
        value: 8_000,
        unit: "tokens",
        description: "Units longer than this are excluded from near-shingle fingerprinting.",
    },
    LimitCapability {
        name: "max_clusters",
        value: 30,
        unit: "clusters",
        description: "Maximum duplication clusters returned in the report.",
    },
    LimitCapability {
        name: "max_locations",
        value: 10,
        unit: "locations",
        description: "Maximum locations returned per duplication cluster.",
    },
];

const DEPENDENCY_CAPS: &[LimitCapability] = &[
    LimitCapability {
        name: "max_inventory_items",
        value: 200,
        unit: "items",
        description: "Maximum dependency inventory entries returned.",
    },
    LimitCapability {
        name: "max_finding_items",
        value: 100,
        unit: "items",
        description: "Maximum finding items returned in the result line.",
    },
];

const FINDINGS_CAPS: &[LimitCapability] = &[
    LimitCapability {
        name: "max_finding_items",
        value: 100,
        unit: "items",
        description: "Maximum finding items returned in the result line.",
    },
    LimitCapability {
        name: "max_output_bytes",
        value: 32_768,
        unit: "bytes",
        description: "Maximum tool output captured for parsing (32 KiB).",
    },
];

const DOCUMENTATION_CAPS: &[LimitCapability] = &[
    LimitCapability {
        name: "max_files",
        value: 5_000,
        unit: "files",
        description: "Maximum eligible files read from one tree.",
    },
    LimitCapability {
        name: "max_file_bytes",
        value: 524_288,
        unit: "bytes",
        description: "Maximum size of one source file read (512 KiB).",
    },
    LimitCapability {
        name: "max_finding_items",
        value: 100,
        unit: "items",
        description: "Maximum finding items returned in the result line.",
    },
    LimitCapability {
        name: "max_file_metrics",
        value: 100,
        unit: "files",
        description: "Maximum per-file coverage rows returned.",
    },
];

const DESIGN_CAPS: &[LimitCapability] = &[
    LimitCapability {
        name: "max_files",
        value: 5_000,
        unit: "files",
        description: "Maximum eligible files read from one tree.",
    },
    LimitCapability {
        name: "max_file_bytes",
        value: 524_288,
        unit: "bytes",
        description: "Maximum size of one source file read (512 KiB).",
    },
    LimitCapability {
        name: "max_finding_items",
        value: 100,
        unit: "items",
        description: "Maximum finding items returned in the result line.",
    },
    LimitCapability {
        name: "max_suppression_rows",
        value: 200,
        unit: "rows",
        description: "Maximum per-file suppression inventory rows returned.",
    },
];

const TESTS_CAPS: &[LimitCapability] = &[
    LimitCapability {
        name: "max_files",
        value: 20_000,
        unit: "files",
        description: "Maximum eligible files read from one tree.",
    },
    LimitCapability {
        name: "max_file_bytes",
        value: 1_048_576,
        unit: "bytes",
        description: "Maximum size of one source file read (1 MiB).",
    },
    LimitCapability {
        name: "max_finding_items",
        value: 100,
        unit: "items",
        description: "Maximum finding items returned in the result line.",
    },
    LimitCapability {
        name: "max_coverage_report_bytes",
        value: 33_554_432,
        unit: "bytes",
        description: "Maximum caller-supplied coverage report text (32 MiB).",
    },
];

const DATA_ARCHITECTURE_CAPS: &[LimitCapability] = &[
    LimitCapability {
        name: "max_files",
        value: 5_000,
        unit: "files",
        description: "Maximum eligible files read from one tree.",
    },
    LimitCapability {
        name: "max_file_bytes",
        value: 524_288,
        unit: "bytes",
        description: "Maximum size of one source file read (512 KiB).",
    },
    LimitCapability {
        name: "max_finding_items",
        value: 100,
        unit: "items",
        description: "Maximum finding items returned in the result line.",
    },
    LimitCapability {
        name: "max_applied_entries",
        value: 10_000,
        unit: "entries",
        description: "Maximum applied-migration manifest entries accepted.",
    },
];

const ANALYZE_FAMILIES: &[AnalyzeFamilyCapability] = &[
    AnalyzeFamilyCapability {
        name: "structure",
        description: "Files, symbols and lines of code from the tree-sitter outline of the tree.",
        result_key: "structure",
        supported_ecosystems: PARSED_ECOSYSTEMS,
        thresholds: &[],
        caps: STRUCTURE_CAPS,
    },
    AnalyzeFamilyCapability {
        name: "complexity",
        description: "Per-function cyclomatic complexity and line span, highest complexity first.",
        result_key: "complexity",
        supported_ecosystems: PARSED_ECOSYSTEMS,
        thresholds: &[],
        caps: COMPLEXITY_CAPS,
    },
    AnalyzeFamilyCapability {
        name: "duplication",
        description: "Deterministic exact, normalized and near duplicate code clusters across \
                      functions, methods, files, HTML/Jinja element/template regions, CSS \
                      rule blocks, Svelte script/style/markup units and SQL statements.",
        result_key: "duplication",
        supported_ecosystems: DUPLICATION_ECOSYSTEMS,
        thresholds: DUPLICATION_THRESHOLDS,
        caps: DUPLICATION_CAPS,
    },
    AnalyzeFamilyCapability {
        name: "dependency",
        description: "Bounded lockfile and manifest dependency inventory across detected \
                      ecosystems.",
        result_key: "dependencies",
        supported_ecosystems: INVENTORY_ECOSYSTEMS,
        thresholds: &[],
        caps: DEPENDENCY_CAPS,
    },
    AnalyzeFamilyCapability {
        name: "quality",
        description: "Existing linter diagnostics from clippy (Rust), ruff (Python), eslint \
                      (JavaScript/TypeScript), go vet (Go), google-java-format (Java) and \
                      dotnet format (C#).",
        result_key: "findings",
        supported_ecosystems: INVENTORY_ECOSYSTEMS,
        thresholds: &[],
        caps: FINDINGS_CAPS,
    },
    AnalyzeFamilyCapability {
        name: "hunts",
        description: "Security rules from clippy security lints (Rust), ruff S rules (Python) \
                      and semgrep community rules (other ecosystems).",
        result_key: "findings",
        supported_ecosystems: HUNTS_ECOSYSTEMS,
        thresholds: &[],
        caps: FINDINGS_CAPS,
    },
    AnalyzeFamilyCapability {
        name: "documentation",
        description: "Public-symbol doc coverage, missing docs, TODO/commented-code inventories, \
                      heuristic stale references, broken relative links and docs-sync when a \
                      changed basis is supplied.",
        result_key: "documentation",
        supported_ecosystems: PARSED_ECOSYSTEMS,
        thresholds: &[],
        caps: DOCUMENTATION_CAPS,
    },
    AnalyzeFamilyCapability {
        name: "design",
        description: "Function length, parameter count, nesting depth, boolean-flag parameters, \
                      wildcard imports, typing hygiene, suppression inventory and recomputed \
                      graph facts (cycles, dead code, architecture rules, fan-out).",
        result_key: "design",
        supported_ecosystems: PARSED_ECOSYSTEMS,
        thresholds: &[],
        caps: DESIGN_CAPS,
    },
    AnalyzeFamilyCapability {
        name: "tests",
        description: "Tri-state coverage threshold gate, patch coverage on changed lines, \
                      coverage delta against a base report and test-quality rules: untested \
                      change, flaky, skipped, and tests that cannot fail (assertion_free, \
                      empty_test, tautological_assertion, silent_return for Rust, Python, \
                      JavaScript, TypeScript, Go, Java, C#, C and C++; self_referential_source \
                      for Rust, Python, JavaScript and TypeScript; unawaited_assertion for \
                      JavaScript and TypeScript). Gherkin feature files: \
                      scenario_without_check, step_without_check, absence_only, unbound_step \
                      (step definitions of playwright-bdd, cucumber-js, pytest-bdd, behave and \
                      Rust cucumber, or a .coding-bdd.json step list) and unverified_scenario \
                      (@verify ids in Rust, Python, JavaScript and TypeScript tests; not in Go, \
                      Java, C#, C, C++ or Svelte files). Keywords are read in English and Dutch; \
                      tags on an Examples block are not read.",
        result_key: "tests",
        supported_ecosystems: PARSED_ECOSYSTEMS,
        thresholds: &[],
        caps: TESTS_CAPS,
    },
    AnalyzeFamilyCapability {
        name: "data_architecture",
        description: "Schema and migration rules (missing primary key, unindexed foreign key, \
                      naming, nullability, orphan tables, numbering gaps), destructive-migration \
                      detection, migration immutability and replayed schema drift.",
        result_key: "data_architecture",
        supported_ecosystems: PARSED_ECOSYSTEMS,
        thresholds: &[],
        caps: DATA_ARCHITECTURE_CAPS,
    },
];

const SCAN_CHECKS: &[ScanCheckCapability] = &[
    ScanCheckCapability {
        name: "secret",
        description: "Scans the tree for committed secrets with Betterleaks; matched secrets \
                      are redacted and never copied into results.",
    },
    ScanCheckCapability {
        name: "dependencies",
        description: "Scans lockfiles and manifests for vulnerable dependencies: cargo-audit \
                      (Rust), pip-audit (Python), trivy fs (other ecosystems).",
    },
    ScanCheckCapability {
        name: "iac",
        description: "Scans infrastructure-as-code files for misconfiguration with trivy \
                      config when the tree carries infrastructure-as-code markers.",
    },
];

const CONTRACT_MODES: &[ContractModeCapability] = &[
    ContractModeCapability {
        name: "check",
        description: "Compares client calls against declared FastAPI routes, Pydantic models \
                      and OpenAPI specs: route path, method, request/response fields, query \
                      parameters and status codes. Output schema coding.contracts/1.",
        output_schema: crate::contracts::CONTRACT_SCHEMA,
    },
    ContractModeCapability {
        name: "dead_surface",
        description: "Reconciles declared routes and GraphQL surface against attributed \
                      consumers, the allowlist and the committed ratchet baseline.",
        output_schema: crate::contracts::CONTRACT_SCHEMA,
    },
    ContractModeCapability {
        name: "flow",
        description: "Checks declared producer/consumer model edges (contracts/flow.json) for \
                      missing fields, dropped required fields and incompatible type annotations.",
        output_schema: crate::contracts::CONTRACT_SCHEMA,
    },
    ContractModeCapability {
        name: "graphql",
        description: "Validates GraphQL operation documents against the SDL schema or federated \
                      supergraph: unknown fields and arguments, missing required arguments, \
                      variable type positions and parse errors.",
        output_schema: crate::contracts::CONTRACT_SCHEMA,
    },
];

const ALL_PROFILES: &[&str] = &["rust", "python", "js", "go", "c", "java", "csharp"];
const BUILD_PROFILES: &[&str] = &["rust", "js", "go", "c", "java", "csharp"];
const NO_FAMILIES: &[&str] = &[];
const DUPLICATION_FAMILIES: &[&str] = &["duplication"];

const PRESETS: &[PresetCapability] = &[
    PresetCapability {
        id: "find_duplicate_code",
        title: "Find duplicate code",
        description: "Find exact, normalized and near duplicate code blocks across source files \
                      in supported languages.",
        kind: "analyze",
        families: DUPLICATION_FAMILIES,
        profiles: ALL_PROFILES,
    },
    PresetCapability {
        id: "full_static_analysis",
        title: "Full static analysis",
        description: "Run every static-analysis family the detected ecosystem supports: \
                      structure, complexity, duplication, dependencies, quality and hunts.",
        kind: "analyze",
        families: NO_FAMILIES,
        profiles: ALL_PROFILES,
    },
    PresetCapability {
        id: "security_dependency_scan",
        title: "Security & dependency scan",
        description: "Scan for committed secrets, vulnerable dependencies and \
                      infrastructure-as-code misconfiguration.",
        kind: "scan",
        families: NO_FAMILIES,
        profiles: ALL_PROFILES,
    },
    PresetCapability {
        id: "run_tests",
        title: "Run tests",
        description: "Run the repository's test suite under the selected toolchain profile.",
        kind: "test",
        families: NO_FAMILIES,
        profiles: ALL_PROFILES,
    },
    PresetCapability {
        id: "lint",
        title: "Lint",
        description: "Run lint diagnostics under the selected toolchain profile.",
        kind: "lint",
        families: NO_FAMILIES,
        profiles: ALL_PROFILES,
    },
    PresetCapability {
        id: "build",
        title: "Build",
        description: "Build the repository under the selected toolchain profile.",
        kind: "build",
        families: NO_FAMILIES,
        profiles: BUILD_PROFILES,
    },
    PresetCapability {
        id: "check",
        title: "Check",
        description: "Run the profile's combined check plan.",
        kind: "check",
        families: NO_FAMILIES,
        profiles: ALL_PROFILES,
    },
];

fn sources_capability(source_repos: &[String]) -> SourcesCapability {
    SourcesCapability {
        kinds: SOURCE_KINDS,
        upload: UploadSourceCapability {
            content_type: "application/gzip",
            max_compressed_bytes: crate::limits::MAX_COMPRESSED_BYTES,
            max_expanded_bytes: crate::limits::MAX_UNCOMPRESSED_BYTES,
            max_entries: crate::limits::MAX_ENTRIES,
            max_file_bytes: crate::limits::MAX_FILE_BYTES,
        },
        inline: InlineSourceCapability {
            max_bytes: crate::runner::spec::MAX_INLINE_BYTES,
        },
        git: GitSourceCapability {
            enabled: !source_repos.is_empty(),
            host: "github.com",
            allowlist_only: true,
        },
    }
}

fn capabilities_doc(source_repos: &[String]) -> Capabilities {
    Capabilities {
        service: "coding",
        profiles: PROFILES.to_vec(),
        job_kinds: JOB_KINDS.to_vec(),
        unsupported_kinds: UNSUPPORTED_KINDS,
        runner_capabilities: RUNNER_CAPABILITIES,
        schemas: SCHEMAS,
        duplication_modes: DUPLICATION_MODES,
        analyze_families: ANALYZE_FAMILIES,
        scan_checks: SCAN_CHECKS,
        contract_modes: CONTRACT_MODES,
        sources: sources_capability(source_repos),
        presets: PRESETS,
        github_gateway_features: crate::github_gateway::GITHUB_GATEWAY_FEATURES,
    }
}

/// Service capabilities: profiles with markers/tools/kinds/test types, accepted job kinds
/// with their execution side, refused kinds, analyze families, scan checks, source limits and
/// task presets, and code-intelligence schema versions.
#[utoipa::path(
    get,
    path = "/api/capabilities",
    tag = "meta",
    responses((status = 200, description = "Service capability document"))
)]
pub async fn capabilities(State(state): State<AppState>) -> Json<Capabilities> {
    let mut document = capabilities_doc(&state.source_repos);
    document.runner_capabilities.build_selection = crate::sandbox::build_selection_enabled();
    Json(document)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::analysis::{
        MAX_ANALYSIS_FILES, MAX_ANALYSIS_FUNCTIONS, MAX_ANALYZE_FILE_BYTES,
    };
    use crate::runner::duplication::{
        MAX_DUPLICATION_SHINGLES, MAX_DUPLICATION_UNITS, MAX_NEAR_CANDIDATES,
        MAX_UNIT_TOKENS_FOR_SHINGLES, MIN_NEAR_SHARED, MIN_UNIT_TOKENS, NEAR_THRESHOLD_BP,
        SHINGLE_TOKENS, WINNOW_WINDOW,
    };
    use crate::runner::result::{
        MAX_CHECK_OUTPUT_BYTES, MAX_COMPLEXITY_TOP, MAX_DEPENDENCY_ITEMS, MAX_DUPLICATION_CLUSTERS,
        MAX_DUPLICATION_LOCATIONS, MAX_FINDING_ITEMS, MAX_STRUCTURE_LANGUAGES,
    };

    fn family<'a>(doc: &'a Capabilities, name: &str) -> &'a AnalyzeFamilyCapability {
        doc.analyze_families
            .iter()
            .find(|family| family.name == name)
            .unwrap_or_else(|| panic!("family {name}"))
    }

    fn limit<'a>(limits: &'a [LimitCapability], name: &str) -> &'a LimitCapability {
        limits
            .iter()
            .find(|limit| limit.name == name)
            .unwrap_or_else(|| panic!("limit {name}"))
    }

    #[test]
    fn github_gateway_features_are_advertised_and_tied_to_enforcement() {
        let doc = capabilities_doc(&[]);
        assert_eq!(
            doc.github_gateway_features,
            &["commits_create_file_changes.expected_head_sha"]
        );
        assert_eq!(
            doc.github_gateway_features,
            crate::github_gateway::GITHUB_GATEWAY_FEATURES
        );
        let token = crate::github_gateway::FEATURE_COMMITS_CREATE_FILE_CHANGES_EXPECTED_HEAD_SHA;
        let (op, field) = token.split_once('.').expect("op.field");
        assert_eq!(
            op,
            crate::github_gateway::GithubOp::CommitsCreateFileChanges.as_str()
        );
        assert_eq!(field, crate::github_gateway::FIELD_EXPECTED_HEAD_SHA);
        // Enforcement validates the same field: a request naming it with a non-40-hex value is
        // refused before any GitHub call.
        let mut body = serde_json::json!({
            "op": op,
            "repo": "o/r",
            "branch": "feature/x",
            "message": "m",
            "changes": [{"path": "a.txt", "content": "x"}],
        });
        body[field] = serde_json::json!("not-a-sha");
        let request: crate::github_gateway::GithubRequest =
            serde_json::from_value(body).expect("request parses");
        let error = request.validate().expect_err("malformed sha is refused");
        assert!(
            error.to_string().contains(field),
            "error names the enforced field: {error}"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)] // reason: one capability document assertion table.
    fn document_lists_profiles_kinds_and_schemas() {
        let doc = capabilities_doc(&[]);
        let names: Vec<&str> = doc.profiles.iter().map(|profile| profile.name).collect();
        assert_eq!(
            names,
            vec!["rust", "python", "js", "go", "c", "java", "csharp"]
        );
        let rust = doc
            .profiles
            .iter()
            .find(|profile| profile.name == "rust")
            .expect("rust profile");
        assert!(rust.tools.contains(&"cargo clippy"));
        assert!(rust.job_kinds.contains(&"check"));
        assert!(
            doc.job_kinds
                .iter()
                .any(|kind| kind.name == "github_op" && kind.execution == "worker")
        );
        assert!(
            doc.job_kinds
                .iter()
                .any(|kind| kind.name == "test" && kind.execution == "pod")
        );
        assert!(
            doc.job_kinds
                .iter()
                .any(|kind| kind.name == "graph" && kind.execution == "worker")
        );
        assert!(
            doc.job_kinds
                .iter()
                .any(|kind| kind.name == "diagram" && kind.execution == "worker")
        );
        assert!(doc.unsupported_kinds.contains(&"parity_perf"));
        assert!(!doc.unsupported_kinds.contains(&"parity_schema"));
        assert!(
            doc.job_kinds
                .iter()
                .any(|kind| kind.name == "parity_schema" && kind.execution == "pod")
        );
        assert!(
            doc.job_kinds
                .iter()
                .any(|kind| kind.name == "parity_behaviour" && kind.execution == "pod")
        );
        assert!(doc.schemas.contains(&"coding.graph/1"));
        assert!(doc.schemas.contains(&"coding.duplication/6"));
        assert!(doc.schemas.contains(&"coding.duplication/5"));
        assert!(doc.schemas.contains(&"coding.duplication/4"));
        assert!(doc.schemas.contains(&"coding.duplication/3"));
        assert!(doc.schemas.contains(&"coding.duplication/2"));
        assert_eq!(doc.duplication_modes, &["bounded", "exhaustive"]);
        assert!(doc.runner_capabilities.analyze_exhaustive);
        assert!(rust.coverage && rust.test_discovery);
        assert!(rust.coverage_formats.contains(&"lcov"));
        let js = doc
            .profiles
            .iter()
            .find(|profile| profile.name == "js")
            .expect("js profile");
        assert!(js.coverage);
        assert!(js.test_discovery && js.list_tests, "js static lister");
        assert_eq!(js.test_types, &["unit", "integration", "e2e"]);
        let java = doc
            .profiles
            .iter()
            .find(|profile| profile.name == "java")
            .expect("java profile");
        assert!(java.coverage);
        assert_eq!(java.coverage_formats, &["jacoco-xml"]);
        assert!(java.test_discovery && java.list_tests, "java static lister");
        assert_eq!(java.test_types, &["unit", "integration"]);
        assert!(
            java.tools.contains(&"mvn verify") && java.tools.contains(&"gradle integrationTest"),
            "java capabilities name the integration plans"
        );
        assert!(java.job_kinds.contains(&"format"));
        assert!(!java.job_kinds.contains(&"lock"));
        let csharp = doc
            .profiles
            .iter()
            .find(|profile| profile.name == "csharp")
            .expect("csharp profile");
        assert!(csharp.coverage);
        assert_eq!(csharp.coverage_formats, &["cobertura-xml"]);
        assert!(csharp.test_discovery && csharp.list_tests);
        assert!(csharp.job_kinds.contains(&"format"));
        let c = doc
            .profiles
            .iter()
            .find(|profile| profile.name == "c")
            .expect("c profile");
        assert_eq!(c.coverage_formats, &["cobertura-xml"]);
        assert!(c.job_kinds.contains(&"format"));
        assert!(!c.job_kinds.contains(&"lock"));
        assert!(rust.job_kinds.contains(&"format"));
        assert!(rust.job_kinds.contains(&"lock"));
        assert!(doc.runner_capabilities.coverage);
        assert!(doc.runner_capabilities.list_tests);
        assert!(doc.runner_capabilities.race);
        assert!(doc.runner_capabilities.repo_file_refs);
        assert!(doc.runner_capabilities.java);
        assert!(doc.runner_capabilities.csharp);
        assert!(doc.runner_capabilities.dependency_upgrade);
        assert_eq!(
            doc.runner_capabilities.dependency_upgrade_profiles,
            &["rust", "python", "js", "go"]
        );
        assert_eq!(
            doc.runner_capabilities.dependency_upgrade_modes,
            &["in_range", "latest"]
        );
        assert!(rust.test_types.contains(&"unit"));
        assert!(rust.test_types.contains(&"integration"));
        assert!(rust.test_types.contains(&"doc"));
    }

    #[test]
    #[allow(clippy::too_many_lines)] // reason: one test pins every family's thresholds and caps.
    fn document_describes_analyze_families_with_fixed_thresholds_and_caps() {
        let doc = capabilities_doc(&[]);
        let names: Vec<&str> = doc
            .analyze_families
            .iter()
            .map(|family| family.name)
            .collect();
        assert_eq!(
            names,
            vec![
                "structure",
                "complexity",
                "duplication",
                "dependency",
                "quality",
                "hunts",
                "documentation",
                "design",
                "tests",
                "data_architecture"
            ]
        );
        assert!(
            doc.analyze_families
                .iter()
                .all(|family| !family.description.is_empty())
        );
        assert_eq!(family(&doc, "structure").result_key, "structure");
        assert_eq!(family(&doc, "complexity").result_key, "complexity");
        assert_eq!(family(&doc, "dependency").result_key, "dependencies");
        assert_eq!(family(&doc, "quality").result_key, "findings");
        assert_eq!(family(&doc, "hunts").result_key, "findings");
        let documentation = family(&doc, "documentation");
        assert_eq!(documentation.result_key, "documentation");
        assert!(documentation.supported_ecosystems.contains(&"rust"));
        assert!(documentation.supported_ecosystems.contains(&"python"));
        assert_eq!(
            limit(documentation.caps, "max_files").value,
            u64::try_from(crate::runner::documentation::MAX_DOCUMENTATION_FILES).expect("fits")
        );
        assert_eq!(
            limit(documentation.caps, "max_finding_items").value,
            u64::try_from(crate::runner::documentation::MAX_DOCUMENTATION_FINDINGS).expect("fits")
        );
        let design = family(&doc, "design");
        assert_eq!(design.result_key, "design");
        assert!(design.supported_ecosystems.contains(&"rust"));
        assert!(design.supported_ecosystems.contains(&"python"));
        assert_eq!(
            limit(design.caps, "max_files").value,
            u64::try_from(crate::runner::design::MAX_DESIGN_FILES).expect("fits")
        );
        assert_eq!(
            limit(design.caps, "max_suppression_rows").value,
            u64::try_from(crate::runner::design::MAX_DESIGN_SUPPRESSION_ROWS).expect("fits")
        );
        let tests = family(&doc, "tests");
        assert_eq!(tests.result_key, "tests");
        assert!(tests.supported_ecosystems.contains(&"rust"));
        assert!(tests.supported_ecosystems.contains(&"python"));
        assert_eq!(
            limit(tests.caps, "max_files").value,
            u64::try_from(crate::runner::tests::MAX_TESTS_FILES).expect("fits")
        );
        assert_eq!(
            limit(tests.caps, "max_file_bytes").value,
            crate::runner::tests::MAX_TESTS_FILE_BYTES
        );
        assert_eq!(
            limit(tests.caps, "max_coverage_report_bytes").value,
            u64::try_from(crate::domain::MAX_TESTS_COVERAGE_BYTES).expect("fits")
        );
        let data_architecture = family(&doc, "data_architecture");
        assert_eq!(data_architecture.result_key, "data_architecture");
        assert!(data_architecture.supported_ecosystems.contains(&"rust"));
        assert!(data_architecture.supported_ecosystems.contains(&"python"));
        assert_eq!(
            limit(data_architecture.caps, "max_files").value,
            u64::try_from(crate::runner::data_architecture::MAX_DATA_ARCHITECTURE_FILES)
                .expect("fits")
        );
        assert_eq!(
            limit(data_architecture.caps, "max_applied_entries").value,
            u64::try_from(crate::domain::MAX_DATA_ARCHITECTURE_APPLIED).expect("fits")
        );

        let duplication = family(&doc, "duplication");
        assert_eq!(duplication.result_key, "duplication");
        assert!(duplication.supported_ecosystems.contains(&"rust"));
        assert!(duplication.supported_ecosystems.contains(&"python"));
        assert!(duplication.supported_ecosystems.contains(&"c"));
        assert!(!duplication.supported_ecosystems.contains(&"ruby"));
        assert!(duplication.supported_ecosystems.contains(&"html"));
        assert!(duplication.supported_ecosystems.contains(&"css"));
        assert!(
            !family(&doc, "structure")
                .supported_ecosystems
                .contains(&"html")
        );
        assert_eq!(
            limit(duplication.thresholds, "min_unit_tokens").value,
            u64::from(MIN_UNIT_TOKENS)
        );
        assert_eq!(
            limit(duplication.thresholds, "near_similarity_bp").value,
            u64::from(NEAR_THRESHOLD_BP)
        );
        assert_eq!(
            limit(duplication.thresholds, "shingle_tokens").value,
            u64::try_from(SHINGLE_TOKENS).expect("fits")
        );
        assert_eq!(
            limit(duplication.thresholds, "winnow_window").value,
            u64::try_from(WINNOW_WINDOW).expect("fits")
        );
        assert_eq!(
            limit(duplication.thresholds, "min_near_shared").value,
            u64::try_from(MIN_NEAR_SHARED).expect("fits")
        );
        assert_eq!(
            limit(duplication.caps, "max_clusters").value,
            u64::try_from(MAX_DUPLICATION_CLUSTERS).expect("fits")
        );
        assert_eq!(
            limit(duplication.caps, "max_locations").value,
            u64::try_from(MAX_DUPLICATION_LOCATIONS).expect("fits")
        );
        assert_eq!(
            limit(duplication.caps, "max_units").value,
            u64::try_from(MAX_DUPLICATION_UNITS).expect("fits")
        );
        assert_eq!(
            limit(duplication.caps, "max_shingles").value,
            u64::try_from(MAX_DUPLICATION_SHINGLES).expect("fits")
        );
        assert_eq!(
            limit(duplication.caps, "max_near_candidates").value,
            u64::try_from(MAX_NEAR_CANDIDATES).expect("fits")
        );
        assert_eq!(
            limit(duplication.caps, "max_unit_tokens_for_shingles").value,
            u64::try_from(MAX_UNIT_TOKENS_FOR_SHINGLES).expect("fits")
        );
        assert_eq!(
            limit(duplication.caps, "max_files").value,
            u64::try_from(MAX_ANALYSIS_FILES).expect("fits")
        );
        assert_eq!(
            limit(duplication.caps, "max_file_bytes").value,
            u64::try_from(MAX_ANALYZE_FILE_BYTES).expect("fits")
        );

        let structure = family(&doc, "structure");
        assert_eq!(
            limit(structure.caps, "max_languages").value,
            u64::try_from(MAX_STRUCTURE_LANGUAGES).expect("fits")
        );
        assert_eq!(
            limit(structure.caps, "max_files").value,
            u64::try_from(MAX_ANALYSIS_FILES).expect("fits")
        );
        let complexity = family(&doc, "complexity");
        assert_eq!(
            limit(complexity.caps, "max_functions").value,
            u64::try_from(MAX_ANALYSIS_FUNCTIONS).expect("fits")
        );
        assert_eq!(
            limit(complexity.caps, "top_functions").value,
            u64::try_from(MAX_COMPLEXITY_TOP).expect("fits")
        );
        let dependency = family(&doc, "dependency");
        assert_eq!(
            limit(dependency.caps, "max_inventory_items").value,
            u64::try_from(MAX_DEPENDENCY_ITEMS).expect("fits")
        );
        assert_eq!(
            limit(dependency.caps, "max_finding_items").value,
            u64::try_from(MAX_FINDING_ITEMS).expect("fits")
        );
        let quality = family(&doc, "quality");
        assert_eq!(
            limit(quality.caps, "max_finding_items").value,
            u64::try_from(MAX_FINDING_ITEMS).expect("fits")
        );
        assert_eq!(
            limit(quality.caps, "max_output_bytes").value,
            u64::try_from(MAX_CHECK_OUTPUT_BYTES).expect("fits")
        );
        assert!(!dependency.supported_ecosystems.contains(&"c"));
        assert!(family(&doc, "hunts").supported_ecosystems.contains(&"ruby"));
    }

    #[test]
    fn document_lists_scan_checks_and_kind_metadata() {
        let doc = capabilities_doc(&[]);
        let names: Vec<&str> = doc.scan_checks.iter().map(|check| check.name).collect();
        assert_eq!(names, vec!["secret", "dependencies", "iac"]);
        assert!(
            doc.scan_checks
                .iter()
                .all(|check| !check.description.is_empty())
        );
        for name in ["analyze", "scan"] {
            let kind = doc
                .job_kinds
                .iter()
                .find(|kind| kind.name == name)
                .unwrap_or_else(|| panic!("kind {name}"));
            assert_eq!(kind.execution, "pod");
            assert!(kind.title.is_some_and(|title| !title.is_empty()));
            assert!(kind.description.is_some_and(|text| !text.is_empty()));
            assert_eq!(
                kind.source_kinds,
                Some(&["inline", "upload", "workspace", "git"][..])
            );
            assert_eq!(kind.requires_source, Some(true));
        }
        // Other kinds keep their original two-field wire shape.
        let test_kind = doc
            .job_kinds
            .iter()
            .find(|kind| kind.name == "test")
            .expect("test kind");
        let value = serde_json::to_value(test_kind).expect("serializes");
        assert!(value.get("title").is_none());
        assert!(value.get("description").is_none());
        assert!(value.get("source_kinds").is_none());
        assert!(value.get("requires_source").is_none());
    }

    #[test]
    fn document_lists_contract_modes_and_schema() {
        let doc = capabilities_doc(&[]);
        let names: Vec<&str> = doc.contract_modes.iter().map(|mode| mode.name).collect();
        assert_eq!(names, vec!["check", "dead_surface", "flow", "graphql"]);
        assert!(
            doc.contract_modes
                .iter()
                .all(|mode| !mode.description.is_empty())
        );
        assert!(
            doc.contract_modes
                .iter()
                .all(|mode| mode.output_schema == crate::contracts::CONTRACT_SCHEMA)
        );
        assert!(doc.schemas.contains(&crate::contracts::CONTRACT_SCHEMA));
        assert!(doc.runner_capabilities.contract);
        let contract = doc
            .job_kinds
            .iter()
            .find(|kind| kind.name == "contract")
            .expect("contract kind");
        assert_eq!(contract.execution, "pod");
        assert_eq!(
            contract.source_kinds,
            Some(&["inline", "upload", "workspace", "git"][..])
        );
        assert_eq!(contract.requires_source, Some(true));
    }

    #[test]
    fn document_lists_source_limits_and_git_state_without_leaking_allowlist() {
        let doc = capabilities_doc(&["private/repo".to_owned()]);
        assert_eq!(doc.sources.kinds, &["inline", "upload", "workspace", "git"]);
        assert_eq!(
            doc.sources.upload.max_compressed_bytes,
            crate::limits::MAX_COMPRESSED_BYTES
        );
        assert_eq!(
            doc.sources.upload.max_expanded_bytes,
            crate::limits::MAX_UNCOMPRESSED_BYTES
        );
        assert_eq!(doc.sources.upload.max_entries, crate::limits::MAX_ENTRIES);
        assert_eq!(
            doc.sources.upload.max_file_bytes,
            crate::limits::MAX_FILE_BYTES
        );
        assert_eq!(doc.sources.upload.content_type, "application/gzip");
        assert_eq!(
            doc.sources.inline.max_bytes,
            crate::runner::spec::MAX_INLINE_BYTES
        );
        assert_eq!(doc.sources.inline.max_bytes, 48 * 1024);
        assert!(doc.sources.git.enabled);
        assert_eq!(doc.sources.git.host, "github.com");
        assert!(doc.sources.git.allowlist_only);
        let serialized = serde_json::to_string(&doc.sources.git).expect("serializes");
        assert!(
            !serialized.contains("private/repo"),
            "allowlist entries must not leak: {serialized}"
        );

        let disabled = capabilities_doc(&[]);
        assert!(!disabled.sources.git.enabled);
        assert_eq!(disabled.sources.git.host, "github.com");
        assert!(disabled.sources.git.allowlist_only);
    }

    #[test]
    fn document_lists_task_presets() {
        let doc = capabilities_doc(&[]);
        let preset = |id: &str| {
            doc.presets
                .iter()
                .find(|preset| preset.id == id)
                .unwrap_or_else(|| panic!("preset {id}"))
        };
        let duplication = preset("find_duplicate_code");
        assert_eq!(duplication.kind, "analyze");
        assert_eq!(duplication.families, &["duplication"]);
        let full = preset("full_static_analysis");
        assert_eq!(full.kind, "analyze");
        assert!(full.families.is_empty(), "no family filter");
        let scan = preset("security_dependency_scan");
        assert_eq!(scan.kind, "scan");
        for (id, kind) in [
            ("run_tests", "test"),
            ("lint", "lint"),
            ("build", "build"),
            ("check", "check"),
        ] {
            let preset = preset(id);
            assert_eq!(preset.kind, kind);
            assert!(
                preset.profiles.contains(&"rust"),
                "{id} must name at least the rust profile"
            );
        }
        assert!(
            !preset("build").profiles.contains(&"python"),
            "python has no build plan"
        );
        assert!(preset("run_tests").profiles.contains(&"python"));
    }
}
