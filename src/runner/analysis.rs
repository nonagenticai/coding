//! Static analysis families for the `analyze` job: structure, complexity, duplication,
//! dependency, quality, hunts and documentation.
//!
//! Each family is a real, bounded implementation and reports `ran`, `failed` or `unsupported`
//! with a reason. The ecosystem is detected from the materialised tree (not from
//! `input.profile`), and the default family set is exactly the families that ecosystem can run —
//! a family an ecosystem cannot run is refused as `unsupported`, never advertised as a default.
//!
//! * `structure` — files, symbols and lines of code from the same tree-sitter outline as
//!   `/api/workspaces/symbols`.
//! * `complexity` — per-function cyclomatic complexity and line span, bounded top-N.
//! * `duplication` — deterministic exact, normalized and near code-duplication clusters over
//!   tree-sitter units and normalized-token shingles.
//! * `dependency` — bounded lockfile/manifest inventory reusing the scan/crate-map detection.
//! * `quality` — clippy (Rust), ruff (Python), eslint (JavaScript/TypeScript), `go vet` (Go).
//! * `hunts` — clippy security lints (Rust), ruff `S` rules (Python), semgrep community rules
//!   (the other semgrep-supported ecosystems).
//! * `documentation` — public-symbol doc coverage, missing docs, TODO/commented-code inventories,
//!   heuristic stale references, exact broken relative links and docs-sync when `changed` is
//!   supplied.
//!
//! Findings carry the rule (`id`), message (`title`), file/target path (`path`) and line, and
//! are bounded at [`MAX_FINDING_ITEMS`] with the true count and `truncated` flag.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::domain::{
    AnalyzeFamily, AnalyzeScope, AnalyzeSpec, DuplicationConfigMode, DuplicationGranularity,
    DuplicationKind, DuplicationMode, DuplicationReportMode, canonical_analyze_language,
};
use crate::runner::duplication::{self, DetectOptions, GranularitySelection, KindSelection};
use crate::runner::duplication_config::{self, ConfigKeyKind, ConfigLoad, ExclusionRules};
use crate::runner::exec::{Cancellation, Stop};
use crate::runner::result::{
    Check, CheckStatus, ComplexityReport, DataArchitectureReport, DependencyInventory,
    DependencyItem, DesignReport, DocumentationReport, DuplicationCluster, DuplicationConfigKey,
    DuplicationConfigReport, DuplicationCoverage, DuplicationDelivery, DuplicationDiscovery,
    DuplicationDiscoveryCandidates, DuplicationDiscoveryClustering,
    DuplicationDiscoveryEnumeration, DuplicationDiscoveryRepresentation,
    DuplicationDiscoveryVerification, DuplicationEngine, DuplicationExclusion,
    DuplicationFileSeeds, DuplicationGate, DuplicationGateMetric, DuplicationKindDetail,
    DuplicationKindSummary, DuplicationLocation, DuplicationOptionsReport, DuplicationReport,
    DuplicationSampling, DuplicationScopeReport, DuplicationTruncationDetail,
    DuplicationTruncationReason, DuplicationUnitStats, DuplicationUnsupportedExtension,
    FamilyCheckStatus, FamilyReport, FamilyScopeReport, FamilyScopeSkip, FamilyStatus, Finding,
    Findings, FunctionComplexity, MAX_COMPLEXITY_TOP, MAX_DEPENDENCY_ITEMS,
    MAX_DUPLICATION_CLUSTERS, MAX_DUPLICATION_LOCATIONS, MAX_FINDING_ITEMS,
    MAX_STRUCTURE_LANGUAGES, ReportArtifact, StructureSummary, TestsReport,
    duplication_artifact_complete,
};
use crate::runner::security::{self, ToolRun, Tools};
use crate::symbols;

/// The most files the structure, complexity and duplication families analyze from one tree.
pub const MAX_ANALYSIS_FILES: usize = 5_000;
/// The raw walk cap before scope/language/policy filtering; generous so unsupported files do
/// not consume the analysis cap. Exceeding it is reported as `walk_cap`.
pub const MAX_ANALYSIS_WALK_FILES: usize = 50_000;
/// The largest source file the structure and complexity families read.
pub const MAX_ANALYZE_FILE_BYTES: usize = 512 * 1024;
/// The most functions the complexity family analyzes before marking the report truncated.
pub const MAX_ANALYSIS_FUNCTIONS: usize = 2_000;

/// The detected ecosystem of an analyze tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AnalyzeEcosystem {
    Rust,
    Python,
    JavaScript,
    TypeScript,
    Go,
    C,
    Java,
    Ruby,
    Php,
    CSharp,
    Html,
    Css,
    Shell,
    Unknown,
}

impl AnalyzeEcosystem {
    fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Python => "python",
            Self::JavaScript => "javascript",
            Self::TypeScript => "typescript",
            Self::Go => "go",
            Self::C => "c",
            Self::Java => "java",
            Self::Ruby => "ruby",
            Self::Php => "php",
            Self::CSharp => "csharp",
            Self::Html => "html",
            Self::Css => "css",
            Self::Shell => "shell",
            Self::Unknown => "unknown",
        }
    }

    fn display(self) -> &'static str {
        match self {
            Self::Rust => "Rust",
            Self::Python => "Python",
            Self::JavaScript => "JavaScript",
            Self::TypeScript => "TypeScript",
            Self::Go => "Go",
            Self::C => "C/C++",
            Self::Java => "Java",
            Self::Ruby => "Ruby",
            Self::Php => "PHP",
            Self::CSharp => "C#",
            Self::Html => "static/HTML",
            Self::Css => "CSS",
            Self::Shell => "shell",
            Self::Unknown => "unknown",
        }
    }

    /// Families this ecosystem can actually run; the default set when `input.analyze` omits
    /// `families`. An ecosystem with no implementation advertises none.
    fn applicable(self) -> &'static [AnalyzeFamily] {
        const FULL: &[AnalyzeFamily] = &[
            AnalyzeFamily::Structure,
            AnalyzeFamily::Complexity,
            AnalyzeFamily::Duplication,
            AnalyzeFamily::Dependency,
            AnalyzeFamily::Quality,
            AnalyzeFamily::Hunts,
            AnalyzeFamily::Documentation,
            AnalyzeFamily::Design,
            AnalyzeFamily::Tests,
            AnalyzeFamily::DataArchitecture,
        ];
        const C_FAMILIES: &[AnalyzeFamily] = &[
            AnalyzeFamily::Structure,
            AnalyzeFamily::Complexity,
            AnalyzeFamily::Duplication,
            AnalyzeFamily::Hunts,
            AnalyzeFamily::Documentation,
            AnalyzeFamily::Design,
            AnalyzeFamily::Tests,
            AnalyzeFamily::DataArchitecture,
        ];
        const JAVA_CSHARP_FAMILIES: &[AnalyzeFamily] = &[
            AnalyzeFamily::Structure,
            AnalyzeFamily::Complexity,
            AnalyzeFamily::Duplication,
            AnalyzeFamily::Dependency,
            AnalyzeFamily::Quality,
            AnalyzeFamily::Hunts,
            AnalyzeFamily::Documentation,
            AnalyzeFamily::Design,
            AnalyzeFamily::Tests,
            AnalyzeFamily::DataArchitecture,
        ];
        const HUNTS_ONLY: &[AnalyzeFamily] = &[AnalyzeFamily::Hunts];
        const DUPLICATION_ONLY: &[AnalyzeFamily] = &[AnalyzeFamily::Duplication];
        match self {
            Self::Rust | Self::Python | Self::JavaScript | Self::TypeScript | Self::Go => FULL,
            Self::C => C_FAMILIES,
            Self::Java | Self::CSharp => JAVA_CSHARP_FAMILIES,
            Self::Ruby | Self::Php => HUNTS_ONLY,
            Self::Html | Self::Css => DUPLICATION_ONLY,
            Self::Shell | Self::Unknown => &[],
        }
    }

    fn supports(self, family: AnalyzeFamily) -> bool {
        self.applicable().contains(&family)
    }

    fn semgrep_language(self) -> Option<&'static str> {
        Some(match self {
            Self::JavaScript => "javascript",
            Self::TypeScript => "typescript",
            Self::Go => "go",
            Self::Java => "java",
            Self::Ruby => "ruby",
            Self::Php => "php",
            Self::CSharp => "csharp",
            Self::C => "c",
            _ => return None,
        })
    }

    fn unsupported_detail(self, family: AnalyzeFamily) -> String {
        match (self, family) {
            (Self::C, AnalyzeFamily::Quality) => {
                "no quality analyzer for C/C++ trees (clippy/ruff/eslint/go vet do not cover C/C++)"
                    .to_owned()
            }
            (Self::C, AnalyzeFamily::Dependency) => {
                "no dependency lockfile or manifest inventory for C/C++ trees".to_owned()
            }
            (
                Self::Ruby | Self::Php,
                AnalyzeFamily::Structure | AnalyzeFamily::Complexity | AnalyzeFamily::Duplication,
            ) => format!("no tree-sitter grammar for {} trees", self.display()),
            (Self::Ruby | Self::Php, AnalyzeFamily::Quality | AnalyzeFamily::Dependency) => {
                format!(
                    "no {} analyzer for {} trees",
                    family.as_str(),
                    self.display()
                )
            }
            (Self::Html | Self::Css, AnalyzeFamily::Structure | AnalyzeFamily::Complexity) => {
                format!(
                    "no tree-sitter outline/complexity for {} trees; only duplication supports them \
                 (HTML element/Jinja region, CSS rule-block, Svelte script/style/markup and SQL statement units)",
                    self.display()
                )
            }
            (Self::Shell | Self::Unknown, AnalyzeFamily::Duplication) => format!(
                "no source parser for {} trees; duplication supports Rust, Python, JavaScript, \
                 TypeScript, Go, C/C++, Java, C#, HTML/Jinja, CSS, Svelte and SQL",
                self.display()
            ),
            _ => format!(
                "family {} is not implemented for {} trees",
                family.as_str(),
                self.display()
            ),
        }
    }
}

/// Whether the tests of a tree without a test language are its Gherkin feature files, which the
/// `tests` family then judges when the job asks for it.
fn only_features_hold_tests(ecosystem: AnalyzeEcosystem, dir: &Path) -> bool {
    matches!(
        ecosystem,
        AnalyzeEcosystem::Html
            | AnalyzeEcosystem::Css
            | AnalyzeEcosystem::Shell
            | AnalyzeEcosystem::Unknown
    ) && collect_source_files(dir, MAX_ANALYSIS_WALK_FILES)
        .0
        .iter()
        .any(|path| crate::runner::test_quality::bdd::is_feature(path))
}

fn detect_ecosystem(dir: &Path) -> AnalyzeEcosystem {
    if dir.join("Cargo.toml").is_file() || dir.join("Cargo.lock").is_file() {
        return AnalyzeEcosystem::Rust;
    }
    if dir.join("pyproject.toml").is_file()
        || dir.join("uv.lock").is_file()
        || dir.join("poetry.lock").is_file()
        || dir.join("Pipfile.lock").is_file()
        || dir.join("environment.yml").is_file()
        || dir.join("environment.yaml").is_file()
        || security::requirements_file(dir).is_some()
    {
        return AnalyzeEcosystem::Python;
    }
    if let Some(language) = security::semgrep_language(dir) {
        return match language {
            "typescript" => AnalyzeEcosystem::TypeScript,
            "javascript" => AnalyzeEcosystem::JavaScript,
            "go" => AnalyzeEcosystem::Go,
            "java" => AnalyzeEcosystem::Java,
            "ruby" => AnalyzeEcosystem::Ruby,
            "php" => AnalyzeEcosystem::Php,
            "csharp" => AnalyzeEcosystem::CSharp,
            "c" => AnalyzeEcosystem::C,
            _ => AnalyzeEcosystem::Unknown,
        };
    }
    // Manifests in subdirectories (monorepos) still name an ecosystem.
    let files = security::dependency_files(dir);
    let has = |names: &[&str]| files.iter().any(|file| names.contains(&file.name.as_str()));
    if has(&["cargo.toml", "cargo.lock"]) {
        return AnalyzeEcosystem::Rust;
    }
    if has(&[
        "uv.lock",
        "poetry.lock",
        "pipfile.lock",
        "pyproject.toml",
        "environment.yml",
        "environment.yaml",
    ]) || files
        .iter()
        .any(|file| file.name.starts_with("requirements") || file.name.starts_with("constraints"))
    {
        return AnalyzeEcosystem::Python;
    }
    if has(&["go.mod"]) {
        return AnalyzeEcosystem::Go;
    }
    if has(&["pom.xml", "build.gradle", "build.gradle.kts"]) {
        return AnalyzeEcosystem::Java;
    }
    if has(&["packages.lock.json", "packages.config"]) {
        return AnalyzeEcosystem::CSharp;
    }
    // A code folder without a manifest is still a code tree: score source extensions (including
    // HTML and shell) by majority before the remaining generic markers, so a Python web app with
    // templates stays Python while a shell repo with one helper `.py` stays Shell.
    let by_source = source_extension_ecosystem(dir);
    if by_source != AnalyzeEcosystem::Unknown {
        return by_source;
    }
    let markers = security::tree_markers(dir);
    if markers.html {
        return AnalyzeEcosystem::Html;
    }
    if markers.shell {
        return AnalyzeEcosystem::Shell;
    }
    AnalyzeEcosystem::Unknown
}

/// Extension-to-ecosystem table in deterministic tie-break order: the first entry with the
/// highest source-file count wins a tie.
const SOURCE_EXTENSION_ECOSYSTEMS: &[(AnalyzeEcosystem, &[&str])] = &[
    (AnalyzeEcosystem::Rust, &["rs"]),
    (AnalyzeEcosystem::Python, &["py"]),
    (AnalyzeEcosystem::JavaScript, &["js", "jsx", "mjs", "cjs"]),
    (AnalyzeEcosystem::TypeScript, &["ts", "tsx", "mts", "cts"]),
    (AnalyzeEcosystem::Go, &["go"]),
    (
        AnalyzeEcosystem::C,
        &["c", "h", "cc", "cpp", "cxx", "hpp", "hh", "hxx"],
    ),
    (AnalyzeEcosystem::Java, &["java"]),
    (AnalyzeEcosystem::CSharp, &["cs"]),
    (AnalyzeEcosystem::Ruby, &["rb"]),
    (AnalyzeEcosystem::Php, &["php"]),
    (
        AnalyzeEcosystem::Html,
        &["html", "htm", "jinja", "jinja2", "j2"],
    ),
    (AnalyzeEcosystem::Css, &["css"]),
    (AnalyzeEcosystem::Shell, &["sh", "bash", "zsh"]),
];

/// Detect a tree's ecosystem from the dominant source-file extension count when no manifest or
/// semgrep marker does. Uses the same bounded walk and excluded directories as the other analyze
/// families; counts include HTML/HTML-like and shell source files so majority decides.
fn source_extension_ecosystem(dir: &Path) -> AnalyzeEcosystem {
    let (files, _truncated) = collect_source_files(dir, MAX_ANALYSIS_FILES);
    let mut counts = vec![0usize; SOURCE_EXTENSION_ECOSYSTEMS.len()];
    for relative in &files {
        if duplication::is_excluded_path(relative) {
            continue;
        }
        let Some(extension) = Path::new(relative)
            .extension()
            .and_then(|extension| extension.to_str())
        else {
            continue;
        };
        let extension = extension.to_ascii_lowercase();
        if let Some(index) = SOURCE_EXTENSION_ECOSYSTEMS
            .iter()
            .position(|(_, extensions)| extensions.contains(&extension.as_str()))
        {
            counts[index] = counts[index].saturating_add(1);
        }
    }
    let mut best: Option<(usize, AnalyzeEcosystem)> = None;
    for (index, &(ecosystem, _)) in SOURCE_EXTENSION_ECOSYSTEMS.iter().enumerate() {
        let count = counts[index];
        if count == 0 {
            continue;
        }
        if best.is_none_or(|(best_count, _)| count > best_count) {
            best = Some((count, ecosystem));
        }
    }
    best.map_or(AnalyzeEcosystem::Unknown, |(_, ecosystem)| ecosystem)
}

/// The outcome of one family, before it is wrapped into a check and a family report.
struct FamilyRun {
    status: FamilyStatus,
    reason: Option<String>,
    findings: Option<Findings>,
    structure: Option<StructureSummary>,
    complexity: Option<ComplexityReport>,
    duplication: Option<DuplicationReport>,
    dependencies: Option<DependencyInventory>,
    documentation: Option<DocumentationReport>,
    design: Option<DesignReport>,
    tests: Option<TestsReport>,
    data_architecture: Option<DataArchitectureReport>,
    artifact: Option<ReportArtifact>,
    scope_applied: Option<bool>,
    scope_note: Option<String>,
    /// Work this family skipped outside the effective scope, with the reason.
    scope_skipped: Vec<FamilyScopeSkip>,
}

impl FamilyRun {
    fn unsupported(reason: String) -> Self {
        Self {
            status: FamilyStatus::Unsupported,
            reason: Some(reason),
            findings: None,
            structure: None,
            complexity: None,
            duplication: None,
            dependencies: None,
            documentation: None,
            design: None,
            tests: None,
            data_architecture: None,
            artifact: None,
            scope_applied: None,
            scope_note: None,
            scope_skipped: Vec::new(),
        }
    }

    fn failed(reason: String) -> Self {
        Self {
            status: FamilyStatus::Failed,
            reason: Some(reason),
            findings: None,
            structure: None,
            complexity: None,
            duplication: None,
            dependencies: None,
            documentation: None,
            design: None,
            tests: None,
            data_architecture: None,
            artifact: None,
            scope_applied: None,
            scope_note: None,
            scope_skipped: Vec::new(),
        }
    }
}

/// Run `analyze` over one materialised tree. `spec` is the caller's analyze request (families,
/// scope, duplication options); an absent spec or empty family list selects every family
/// applicable to the detected ecosystem.
pub async fn run(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    spec: Option<&AnalyzeSpec>,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> security::Verdict {
    run_with_base(tools, dir, source, target_dir, spec, None, deadline, cancel).await
}

/// [`run`] with the materialised base-revision snapshot (`analyze.base_snapshot`), when the
/// worker delivered one; families that diff against `changed.base_revision` read it.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)] // reason: one analyze run assembles every family check/report.
pub async fn run_with_base(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    spec: Option<&AnalyzeSpec>,
    base_dir: Option<&Path>,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> security::Verdict {
    let default_spec = AnalyzeSpec::default();
    let spec = spec.unwrap_or(&default_spec);
    let requested = &spec.families;
    let ecosystem = detect_ecosystem(dir);
    let families: Vec<AnalyzeFamily> = if requested.is_empty() {
        ecosystem.applicable().to_vec()
    } else {
        let mut unique = Vec::with_capacity(requested.len());
        let mut seen = HashSet::with_capacity(requested.len());
        for family in requested {
            if seen.insert(*family) {
                unique.push(*family);
            }
        }
        unique
    };
    if families.is_empty() {
        return security::Verdict::Unsupported(format!(
            "analyze has no analyzer for this tree: detected {}",
            security::describe_ecosystem(dir)
        ));
    }
    let scope_requested = !spec.scope.is_empty();
    let mut checks = Vec::new();
    let mut reports = Vec::new();
    let mut artifacts: Vec<ReportArtifact> = Vec::new();
    for family in families {
        let started = Instant::now();
        let supported = ecosystem.supports(family)
            || family == AnalyzeFamily::Tests && only_features_hold_tests(ecosystem, dir);
        let run = if supported {
            match run_family(
                tools, family, ecosystem, dir, source, target_dir, spec, base_dir, deadline, cancel,
            )
            .await
            {
                Ok(run) => run,
                Err(stop) => return stop,
            }
        } else {
            FamilyRun::unsupported(format!(
                "analyze family {} is not supported for {} trees: {}",
                family.as_str(),
                ecosystem.display(),
                ecosystem.unsupported_detail(family)
            ))
        };
        let duration_ms = elapsed_ms(started);
        // A gate verdict never fails the check when it is reported only (`enforced: false`):
        // the check passes with the advisory verdict recorded in its reason.
        let (enforced_gate_failure, advisory_gate_note) =
            if family == AnalyzeFamily::Duplication {
                let gate = run
                    .duplication
                    .as_ref()
                    .and_then(|report| report.gate.as_ref());
                let failure = gate
                    .filter(|gate| gate.enforced && gate.verdict == "fail")
                    .map(|gate| {
                        format!(
                            "duplication gate failed: {} bp over {} bp threshold ({}; {} verdict)",
                            gate.value_bp, gate.threshold_bp, gate.metric, gate.verdict
                        )
                    });
                let note = gate.filter(|gate| !gate.enforced).map(|gate| {
                format!(
                    "duplication gate advisory verdict: {} (metric {}; {} bp vs {} bp threshold; \
                     origin {}; not enforced)",
                    gate.verdict, gate.metric, gate.value_bp, gate.threshold_bp,
                    gate.threshold_origin
                )
            });
                (failure, note)
            } else if family == AnalyzeFamily::Tests {
                let gate = run.tests.as_ref().and_then(|report| report.gate.as_ref());
                let failure = gate
                    .filter(|gate| gate.enforced && gate.verdict == "fail")
                    .map(|gate| {
                        let detail = gate
                            .metrics
                            .iter()
                            .filter(|metric| metric.verdict == "fail")
                            .map(|metric| {
                                format!(
                                    "{} {} bp below {} bp threshold",
                                    metric.metric,
                                    metric.value_bp.unwrap_or(0),
                                    metric.threshold_bp
                                )
                            })
                            .collect::<Vec<_>>()
                            .join(", ");
                        if detail.is_empty() {
                            "tests coverage gate failed".to_owned()
                        } else {
                            format!("tests coverage gate failed: {detail}")
                        }
                    });
                let note = gate.filter(|gate| !gate.enforced).map(|gate| {
                    format!(
                        "tests coverage gate advisory verdict: {}; not enforced",
                        gate.verdict
                    )
                });
                (failure, note)
            } else {
                (None, None)
            };
        let check_status = if enforced_gate_failure.is_some() {
            CheckStatus::Failed
        } else {
            match run.status {
                FamilyStatus::Ran => CheckStatus::Passed,
                FamilyStatus::Degraded | FamilyStatus::Failed => CheckStatus::Failed,
                FamilyStatus::Unsupported => CheckStatus::Unavailable,
            }
        };
        let check_findings = if family == AnalyzeFamily::Duplication {
            run.duplication.as_ref().map(|report| Findings {
                count: report.clusters,
                truncated: report.truncated,
                items: Vec::new(),
            })
        } else {
            run.findings.clone()
        };
        let mut reason_parts: Vec<String> = Vec::new();
        if let Some(failure) = enforced_gate_failure {
            reason_parts.push(failure);
        }
        if let Some(reason) = &run.reason {
            reason_parts.push(reason.clone());
        }
        if let Some(note) = advisory_gate_note {
            reason_parts.push(note);
        }
        let check_reason = if reason_parts.is_empty() {
            None
        } else {
            Some(reason_parts.join("; "))
        };
        let file_family = matches!(
            family,
            AnalyzeFamily::Structure
                | AnalyzeFamily::Complexity
                | AnalyzeFamily::Duplication
                | AnalyzeFamily::Documentation
                | AnalyzeFamily::Design
                | AnalyzeFamily::Tests
                | AnalyzeFamily::DataArchitecture
        );
        let (scope_applied, scope_note) = if let Some(applied) = run.scope_applied {
            (Some(applied), run.scope_note)
        } else if scope_requested && file_family {
            (Some(true), None)
        } else if scope_requested {
            (
                Some(false),
                Some(
                    "scope applies to structure, complexity, duplication and Rust quality/hunts \
                     only; this family ran over the whole tree"
                        .to_owned(),
                ),
            )
        } else {
            (None, None)
        };
        let scope_report = if scope_requested {
            let applied = scope_applied.unwrap_or(false);
            Some(FamilyScopeReport {
                applied,
                path_prefix: if applied {
                    spec.scope.path_prefix.clone()
                } else {
                    None
                },
                include: if applied {
                    spec.scope.include.clone()
                } else {
                    Vec::new()
                },
                exclude: if applied {
                    spec.scope.exclude.clone()
                } else {
                    Vec::new()
                },
                skipped_outside_scope: run.scope_skipped.clone(),
            })
        } else {
            None
        };
        if let Some(mut report_artifact) = run.artifact {
            report_artifact.source_key.clear();
            report_artifact.source_key.push_str(source.unwrap_or(""));
            artifacts.push(report_artifact);
        }
        checks.push(Check {
            source: source.map(str::to_owned),
            name: check_name(family).to_owned(),
            status: check_status,
            exit_code: None,
            signal: None,
            duration_ms,
            output_tail: None,
            findings: check_findings,
            reason: check_reason,
        });
        reports.push(FamilyReport {
            family: family.as_str().to_owned(),
            status: run.status,
            reason: run.reason,
            findings: run.findings,
            structure: run.structure,
            complexity: run.complexity,
            duplication: run.duplication,
            dependencies: run.dependencies,
            documentation: run.documentation,
            design: run.design,
            tests: run.tests,
            data_architecture: run.data_architecture,
            scope_applied,
            scope_note,
            scope: scope_report,
            duration_ms,
        });
    }
    security::Verdict::Analysis {
        source: source.map(str::to_owned),
        ecosystem: ecosystem.as_str().to_owned(),
        checks,
        families: reports,
        artifacts,
    }
}

fn check_name(family: AnalyzeFamily) -> &'static str {
    match family {
        AnalyzeFamily::Hunts => "analysis",
        AnalyzeFamily::Structure => "analysis:structure",
        AnalyzeFamily::Complexity => "analysis:complexity",
        AnalyzeFamily::Duplication => "analysis:duplication",
        AnalyzeFamily::Dependency => "analysis:dependency",
        AnalyzeFamily::Quality => "analysis:quality",
        AnalyzeFamily::Documentation => "analysis:documentation",
        AnalyzeFamily::Design => "analysis:design",
        AnalyzeFamily::Tests => "analysis:tests",
        AnalyzeFamily::DataArchitecture => "analysis:data_architecture",
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[allow(clippy::too_many_arguments)] // reason: one dispatcher mirrors the runner call shape.
async fn run_family(
    tools: &Tools,
    family: AnalyzeFamily,
    ecosystem: AnalyzeEcosystem,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    spec: &AnalyzeSpec,
    base_dir: Option<&Path>,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<FamilyRun, security::Verdict> {
    Ok(match family {
        AnalyzeFamily::Structure => run_structure(dir, &spec.scope),
        AnalyzeFamily::Complexity => run_complexity(dir, &spec.scope),
        AnalyzeFamily::Duplication => run_duplication(dir, spec),
        AnalyzeFamily::Dependency => run_dependency(dir, ecosystem),
        AnalyzeFamily::Quality => {
            run_quality(
                tools,
                ecosystem,
                dir,
                source,
                target_dir,
                deadline,
                cancel,
                &spec.scope,
            )
            .await?
        }
        AnalyzeFamily::Hunts => {
            run_hunts(
                tools,
                ecosystem,
                dir,
                source,
                target_dir,
                deadline,
                cancel,
                &spec.scope,
            )
            .await?
        }
        AnalyzeFamily::Documentation => run_documentation(dir, spec, base_dir),
        AnalyzeFamily::Design => run_design(dir, spec),
        AnalyzeFamily::Tests => run_tests(dir, spec),
        AnalyzeFamily::DataArchitecture => {
            run_data_architecture(dir, spec, target_dir, base_dir).await
        }
    })
}

/// Run the `documentation` family over `dir`. An incomplete scan is reported as
/// `FamilyStatus::Degraded` with a reason and its top-level check is not clean.
fn run_documentation(dir: &Path, spec: &AnalyzeSpec, base_dir: Option<&Path>) -> FamilyRun {
    let report = match crate::runner::documentation::analyze(
        dir,
        &spec.scope,
        &spec.documentation,
        spec.changed.as_ref(),
        base_dir,
    ) {
        Ok((report, artifact)) => (report, artifact),
        Err(reason) => return FamilyRun::failed(format!("analyze scope: {reason}")),
    };
    let (report, artifact) = report;
    let degraded = !report.coverage.complete;
    let items: Vec<Finding> = report
        .findings
        .iter()
        .map(|finding| Finding {
            id: finding.rule.clone(),
            title: finding.message.clone(),
            severity: Some(finding.severity.clone()),
            path: Some(finding.path.clone()),
            line: Some(finding.start_line),
            package: None,
            version: None,
            latest_version: None,
            fixed_version: None,
        })
        .collect();
    let findings = Findings {
        count: report.findings_total,
        truncated: report.findings_truncated || report.findings_total > items.len(),
        items,
    };
    let reason = degraded.then(|| {
        let skipped = report.coverage.partition.files_skipped.total();
        format!(
            "documentation coverage incomplete: {skipped} of {} eligible files were not \
             analyzed",
            report.coverage.partition.files_eligible
        )
    });
    FamilyRun {
        status: if degraded {
            FamilyStatus::Degraded
        } else {
            FamilyStatus::Ran
        },
        reason,
        findings: Some(findings),
        structure: None,
        complexity: None,
        duplication: None,
        dependencies: None,
        documentation: Some(report),
        design: None,
        tests: None,
        data_architecture: None,
        artifact,
        scope_applied: if spec.scope.is_empty() {
            None
        } else {
            Some(true)
        },
        scope_note: None,
        scope_skipped: Vec::new(),
    }
}

/// Run the `design` family over `dir`. A truncated graph or an incomplete scan is reported as
/// `FamilyStatus::Degraded` with a reason and its top-level check is not clean.
fn run_design(dir: &Path, spec: &AnalyzeSpec) -> FamilyRun {
    let report =
        match crate::runner::design::analyze(dir, &spec.scope, &spec.design, spec.changed.as_ref())
        {
            Ok((report, artifact)) => (report, artifact),
            Err(reason) => return FamilyRun::failed(format!("analyze scope: {reason}")),
        };
    let (report, artifact) = report;
    let degraded = !report.coverage.complete;
    let items: Vec<Finding> = report
        .findings
        .iter()
        .map(|finding| Finding {
            id: finding.rule.clone(),
            title: finding.message.clone(),
            severity: Some(finding.severity.clone()),
            path: Some(finding.path.clone()),
            line: Some(finding.start_line),
            package: None,
            version: None,
            latest_version: None,
            fixed_version: None,
        })
        .collect();
    let findings = Findings {
        count: report.findings_total,
        truncated: report.findings_truncated || report.findings_total > items.len(),
        items,
    };
    let reason = degraded.then(|| {
        let skipped = report.coverage.partition.files_skipped.total();
        format!(
            "design coverage incomplete: {skipped} of {} eligible files were not analyzed",
            report.coverage.partition.files_eligible
        )
    });
    FamilyRun {
        status: if degraded {
            FamilyStatus::Degraded
        } else {
            FamilyStatus::Ran
        },
        reason,
        findings: Some(findings),
        structure: None,
        complexity: None,
        duplication: None,
        dependencies: None,
        documentation: None,
        design: Some(report),
        tests: None,
        data_architecture: None,
        artifact,
        scope_applied: if spec.scope.is_empty() {
            None
        } else {
            Some(true)
        },
        scope_note: None,
        scope_skipped: Vec::new(),
    }
}

/// Run the `tests` family over `dir`. An absent/unparseable coverage input or an indeterminate
/// patch-coverage check is reported as `FamilyStatus::Degraded`, never clean.
fn run_tests(dir: &Path, spec: &AnalyzeSpec) -> FamilyRun {
    let report =
        match crate::runner::tests::analyze(dir, &spec.scope, &spec.tests, spec.changed.as_ref()) {
            Ok((report, artifact)) => (report, artifact),
            Err(reason) => return FamilyRun::failed(format!("analyze scope: {reason}")),
        };
    let (report, artifact) = report;
    let degraded_reason = if !report.coverage.complete {
        Some(format!(
            "tests coverage incomplete: {} of {} eligible files were not analyzed",
            report.coverage.partition.files_skipped.total(),
            report.coverage.partition.files_eligible
        ))
    } else if let Some(gate) = report
        .gate
        .as_ref()
        .filter(|gate| gate.verdict == "indeterminate")
    {
        Some(
            gate.reason
                .clone()
                .unwrap_or_else(|| "tests coverage gate is indeterminate".to_owned()),
        )
    } else if report.patch_coverage.status == "indeterminate" {
        Some(
            report
                .patch_coverage
                .reason
                .clone()
                .unwrap_or_else(|| "patch coverage is indeterminate".to_owned()),
        )
    } else {
        None
    };
    let degraded = degraded_reason.is_some();
    let items: Vec<Finding> = report
        .findings
        .iter()
        .map(|finding| Finding {
            id: finding.rule.clone(),
            title: finding.message.clone(),
            severity: Some(finding.severity.clone()),
            path: (!finding.path.is_empty()).then(|| finding.path.clone()),
            line: (finding.start_line > 0).then_some(finding.start_line),
            package: None,
            version: None,
            latest_version: None,
            fixed_version: None,
        })
        .collect();
    let findings = Findings {
        count: report.findings_total,
        truncated: report.findings_truncated || report.findings_total > items.len(),
        items,
    };
    FamilyRun {
        status: if degraded {
            FamilyStatus::Degraded
        } else {
            FamilyStatus::Ran
        },
        reason: degraded_reason,
        findings: Some(findings),
        structure: None,
        complexity: None,
        duplication: None,
        dependencies: None,
        documentation: None,
        design: None,
        tests: Some(report),
        data_architecture: None,
        artifact,
        scope_applied: if spec.scope.is_empty() {
            None
        } else {
            Some(true)
        },
        scope_note: None,
        scope_skipped: Vec::new(),
    }
}

/// Run the `data_architecture` family over `dir`. Rules without an input, a missing immutability
/// basis and a replay that did not run are reported as `FamilyStatus::Degraded`, never clean.
async fn run_data_architecture(
    dir: &Path,
    spec: &AnalyzeSpec,
    target_dir: &Path,
    base_dir: Option<&Path>,
) -> FamilyRun {
    let scratch_root = target_dir.join("data-architecture");
    let report = match crate::runner::data_architecture::analyze(
        dir,
        &spec.scope,
        &spec.data_architecture,
        spec.changed.as_ref(),
        base_dir,
        &scratch_root,
    )
    .await
    {
        Ok((report, artifact)) => (report, artifact),
        Err(reason) => return FamilyRun::failed(format!("analyze scope: {reason}")),
    };
    let (report, artifact) = report;
    let degraded_reason = if report.coverage.complete {
        report
            .checks
            .iter()
            .find(|check| check.status != FamilyCheckStatus::Computed)
            .map(|check| {
                check.reason.clone().unwrap_or_else(|| {
                    format!(
                        "data_architecture check {} is {}",
                        check.name,
                        check.status.as_str()
                    )
                })
            })
    } else {
        Some(format!(
            "data_architecture coverage incomplete: {} of {} eligible files were not analyzed",
            report.coverage.partition.files_skipped.total(),
            report.coverage.partition.files_eligible
        ))
    };
    let degraded = degraded_reason.is_some();
    let items: Vec<Finding> = report
        .findings
        .iter()
        .map(|finding| Finding {
            id: finding.rule.clone(),
            title: finding.message.clone(),
            severity: Some(finding.severity.clone()),
            path: Some(finding.path.clone()),
            line: Some(finding.start_line),
            package: None,
            version: None,
            latest_version: None,
            fixed_version: None,
        })
        .collect();
    let findings = Findings {
        count: report.findings_total,
        truncated: report.findings_truncated || report.findings_total > items.len(),
        items,
    };
    FamilyRun {
        status: if degraded {
            FamilyStatus::Degraded
        } else {
            FamilyStatus::Ran
        },
        reason: degraded_reason,
        findings: Some(findings),
        structure: None,
        complexity: None,
        duplication: None,
        dependencies: None,
        documentation: None,
        design: None,
        tests: None,
        data_architecture: Some(report),
        artifact,
        scope_applied: if spec.scope.is_empty() {
            None
        } else {
            Some(true)
        },
        scope_note: None,
        scope_skipped: Vec::new(),
    }
}

// ── file walking ───────────────────────────────────────────────────────────────────────────

/// Skipped directories that may also hold written source.
const BUILD_DIRECTORIES: &[&str] = &["build", "coverage", "dist", "obj", "vendor"];

fn skip_dir(name: &str) -> bool {
    BUILD_DIRECTORIES.contains(&name)
        || matches!(
            name,
            ".git"
                | ".worktrees"
                | "target"
                | "node_modules"
                | ".venv"
                | "venv"
                | ".next"
                | ".cache"
                | "__pycache__"
                | ".gradle"
        )
}

/// The tree's relative file paths, sorted and bounded at `max_files` (raw walk; caller filters).
pub(crate) fn collect_source_files(dir: &Path, max_files: usize) -> (Vec<String>, bool) {
    collect_files(dir, max_files, skip_dir)
}

/// The files in [`BUILD_DIRECTORIES`], which [`collect_source_files`] leaves out.
pub(crate) fn collect_build_files(dir: &Path, max_files: usize) -> (Vec<String>, bool) {
    let (mut files, truncated) = collect_files(dir, max_files, |name| {
        skip_dir(name) && !BUILD_DIRECTORIES.contains(&name)
    });
    files.retain(|path| {
        path.rsplit_once('/').is_some_and(|(directory, _)| {
            directory
                .split('/')
                .any(|part| BUILD_DIRECTORIES.contains(&part))
        })
    });
    (files, truncated)
}

fn collect_files(dir: &Path, max_files: usize, skip: impl Fn(&str) -> bool) -> (Vec<String>, bool) {
    let mut stack = vec![dir.to_path_buf()];
    let mut files = Vec::new();
    let mut truncated = false;
    while let Some(current) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&current) else {
            continue;
        };
        let mut children: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
        children.sort();
        for path in children {
            let Ok(metadata) = path.symlink_metadata() else {
                continue;
            };
            let file_type = metadata.file_type();
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                let name = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("");
                if skip(name) {
                    continue;
                }
                stack.push(path);
                continue;
            }
            if !file_type.is_file() {
                continue;
            }
            if files.len() >= max_files {
                truncated = true;
                return (files, truncated);
            }
            if let Ok(relative) = path.strip_prefix(dir) {
                files.push(relative.to_string_lossy().into_owned());
            }
        }
    }
    files.sort();
    (files, truncated)
}

#[allow(dead_code)] // kept for the existing structure/complexity helper contract.
fn read_bounded(dir: &Path, relative: &str) -> Option<String> {
    let path = dir.join(relative);
    let metadata = std::fs::metadata(&path).ok()?;
    if metadata.len() > MAX_ANALYZE_FILE_BYTES as u64 {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

// ── scoped walker ──────────────────────────────────────────────────────────────────────────

fn compile_globset(patterns: &[String], label: &str) -> Result<Option<GlobSet>, String> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = GlobBuilder::new(pattern)
            .literal_separator(true)
            .build()
            .map_err(|error| format!("{label} glob {pattern:?}: {error}"))?;
        builder.add(glob);
    }
    builder
        .build()
        .map(Some)
        .map_err(|error| format!("{label} globs: {error}"))
}

fn language_in_scope(path: &str, requested: &BTreeSet<&'static str>) -> bool {
    let canonical = match symbols::language_name(path).to_ascii_lowercase().as_str() {
        "c++" => "cpp".to_owned(),
        "c#" => "csharp".to_owned(),
        other => other.to_owned(),
    };
    match canonical.as_str() {
        "tsx" => requested.contains("tsx") || requested.contains("typescript"),
        other => requested.contains(other),
    }
}

/// Compiled analyze scope: prefix, then exclude, then include, plus the language filter. No
/// hidden default excludes (walker `skip_dir` hygiene stays separate). The optional
/// `config_path` is the `.jscpd.json` `path` restriction, applied *after* the request scope so
/// files it rejects are reported as `excluded_scope` rather than `outside_scope`.
pub(crate) struct ScopeFilter {
    prefix: Option<String>,
    include: Option<GlobSet>,
    exclude: Option<GlobSet>,
    languages: Option<BTreeSet<&'static str>>,
    config_path: Option<GlobSet>,
}

impl ScopeFilter {
    fn compile(
        prefix: Option<String>,
        include: &[String],
        exclude: &[String],
        languages: &[String],
    ) -> Result<Self, String> {
        let mut requested_languages = BTreeSet::new();
        for language in languages {
            let canonical = canonical_analyze_language(language)
                .ok_or_else(|| format!("unknown analyze language {language:?}"))?;
            requested_languages.insert(canonical);
        }
        Ok(Self {
            prefix,
            include: compile_globset(include, "include")?,
            exclude: compile_globset(exclude, "exclude")?,
            languages: if requested_languages.is_empty() {
                None
            } else {
                Some(requested_languages)
            },
            config_path: None,
        })
    }

    pub(crate) fn from_scope(scope: &AnalyzeScope) -> Result<Self, String> {
        Self::compile(
            scope.path_prefix.clone(),
            &scope.include,
            &scope.exclude,
            &scope.languages,
        )
    }

    fn with_config_path(mut self, patterns: &[String]) -> Result<Self, String> {
        self.config_path = compile_globset(patterns, "config path")?;
        Ok(self)
    }

    pub(crate) fn in_scope(&self, path: &str) -> bool {
        if let Some(prefix) = &self.prefix
            && !(path == prefix.as_str() || path.starts_with(&format!("{prefix}/")))
        {
            return false;
        }
        if let Some(exclude) = &self.exclude
            && exclude.is_match(path)
        {
            return false;
        }
        if let Some(include) = &self.include
            && !include.is_match(path)
        {
            return false;
        }
        if let Some(languages) = &self.languages
            && !language_in_scope(path, languages)
        {
            return false;
        }
        true
    }

    fn in_config_path(&self, path: &str) -> bool {
        self.config_path
            .as_ref()
            .is_none_or(|globset| globset.is_match(path))
    }
}

struct WalkedFile {
    path: String,
    text: String,
}

struct WalkOutcome {
    files: Vec<WalkedFile>,
    coverage: DuplicationCoverage,
    reasons: BTreeSet<DuplicationTruncationReason>,
    matched_exclusions: BTreeMap<String, u64>,
}

/// Expand one normalized `.jscpd.json` `ignore` entry exactly like `ExclusionRules` does:
/// `.` matches the whole tree, a glob is used as-is, and a bare path matches the path and its
/// descendants.
fn expand_config_entry(entry: &str) -> Vec<String> {
    if entry == "." {
        return vec!["**".to_owned()];
    }
    if entry
        .chars()
        .any(|c| matches!(c, '*' | '?' | '[' | ']' | '{' | '}'))
    {
        vec![entry.to_owned()]
    } else {
        vec![entry.to_owned(), format!("{entry}/**")]
    }
}

/// Compile `<label, matchers>` for every active `repo_config` exclusion rule so one file can be
/// tested against every rule (counts are per matching rule, never first-match).
fn compile_config_exclusion_matchers(
    exclusions: &ExclusionRules,
) -> Vec<(String, Vec<globset::GlobMatcher>)> {
    let mut out = Vec::new();
    for (pattern, source) in exclusions.descriptors() {
        if source != "repo_config" {
            continue;
        }
        let mut matchers = Vec::new();
        let mut ok = true;
        for expanded in expand_config_entry(&pattern) {
            let Ok(glob) = GlobBuilder::new(&expanded).literal_separator(true).build() else {
                ok = false;
                break;
            };
            matchers.push(glob.compile_matcher());
        }
        if ok {
            out.push((pattern, matchers));
        }
    }
    out
}

/// Every built-in default exclusion pattern that matches `path`. Mirrors
/// `duplication_config::default_excluded` but returns all matches rather than the first, so the
/// exclusion report counts every matching rule.
fn default_rule_matches(path: &str) -> Vec<&'static str> {
    use duplication_config::DEFAULT_EXCLUSION_PATTERNS;
    let normalised = path.replace('\\', "/").to_ascii_lowercase();
    let segments: Vec<&str> = normalised.split('/').collect();
    let name = segments.last().copied().unwrap_or("");
    let mut matched: Vec<&'static str> = Vec::new();
    let mut push = |pattern: &'static str| {
        if !matched.contains(&pattern) {
            matched.push(pattern);
        }
    };
    for segment in &segments {
        let pattern = match *segment {
            "generated" => "**/generated/**",
            "__generated__" => "**/__generated__/**",
            "snapshots" => "**/snapshots/**",
            "__snapshots__" => "**/__snapshots__/**",
            "locales" => "**/locales/**",
            "locale" => "**/locale/**",
            "i18n" => "**/i18n/**",
            "l10n" => "**/l10n/**",
            _ => continue,
        };
        push(pattern);
    }
    if name.contains(".min.") {
        push("**/*.min.*");
    }
    if name.contains(".generated.") {
        push("**/*.generated.*");
    }
    for (suffix, pattern) in [
        (".pb.go", "**/*.pb.go"),
        ("_pb2.py", "**/*_pb2.py"),
        (".d.ts", "**/*.d.ts"),
        (".g.dart", "**/*.g.dart"),
    ] {
        if name.ends_with(suffix) {
            push(pattern);
        }
    }
    debug_assert!(
        matched
            .iter()
            .copied()
            .all(|pattern| DEFAULT_EXCLUSION_PATTERNS.contains(&pattern))
    );
    matched
}

/// Lowercased extension of `path` without the leading dot (`""` when absent).
fn path_extension(path: &str) -> String {
    Path::new(path)
        .extension()
        .and_then(|extension| extension.to_str())
        .map_or_else(String::new, str::to_ascii_lowercase)
}

/// Walk one tree, classify every file with the mutually exclusive precedence
/// `outside_scope → excluded_scope → excluded_config / excluded_default →
/// unsupported_language → too_large → unreadable → cap → analyzed`, and apply the analysis cap
/// after scope/language/policy filtering. Every matching exclusion rule is counted in
/// `matched_exclusions`, not just the first.
#[allow(clippy::too_many_lines)] // reason: one linear walk with labelled partition counters.
fn walk_scoped(
    dir: &Path,
    scope: &ScopeFilter,
    exclusions: &ExclusionRules,
    require_parseable: fn(&str) -> bool,
) -> WalkOutcome {
    let mut reasons = BTreeSet::new();
    let mut coverage = DuplicationCoverage::default();
    let mut matched_exclusions: BTreeMap<String, u64> = BTreeMap::new();
    let mut unsupported_extensions: BTreeMap<String, u64> = BTreeMap::new();
    let mut files = Vec::new();
    let config_matchers = compile_config_exclusion_matchers(exclusions);
    let default_enabled = exclusions
        .descriptors()
        .iter()
        .any(|(_, source)| *source == "default");
    let (paths, walk_truncated) = collect_source_files(dir, MAX_ANALYSIS_WALK_FILES);
    if walk_truncated {
        reasons.insert(DuplicationTruncationReason::WalkCap);
    }
    for relative in paths {
        coverage.files_walked = coverage.files_walked.saturating_add(1);
        if !scope.in_scope(&relative) {
            coverage.files_outside_scope += 1;
            continue;
        }
        coverage.files_eligible = coverage.files_eligible.saturating_add(1);
        if !scope.in_config_path(&relative) {
            coverage.files_skipped.excluded_scope += 1;
            continue;
        }
        let default_hits = if default_enabled {
            default_rule_matches(&relative)
        } else {
            Vec::new()
        };
        let config_hits: Vec<&str> = config_matchers
            .iter()
            .filter(|(_, matchers)| matchers.iter().any(|matcher| matcher.is_match(&relative)))
            .map(|(pattern, _)| pattern.as_str())
            .collect();
        let mut labels: Vec<&str> = Vec::new();
        labels.extend(default_hits.iter().copied());
        labels.extend(config_hits.iter().copied());
        let mut seen_labels: BTreeSet<&str> = BTreeSet::new();
        for label in labels {
            if seen_labels.insert(label) {
                *matched_exclusions.entry(label.to_owned()).or_insert(0) += 1;
            }
        }
        if exclusions.is_excluded(&relative) {
            if config_hits.is_empty() {
                coverage.files_skipped.excluded_default += 1;
            } else {
                coverage.files_skipped.excluded_config += 1;
            }
            continue;
        }
        if !require_parseable(&relative) {
            coverage.files_skipped.unsupported_language += 1;
            *unsupported_extensions
                .entry(path_extension(&relative))
                .or_insert(0) += 1;
            continue;
        }
        let path = dir.join(&relative);
        let Ok(metadata) = std::fs::metadata(&path) else {
            coverage.files_skipped.unreadable += 1;
            reasons.insert(DuplicationTruncationReason::Unreadable);
            continue;
        };
        if metadata.len() > MAX_ANALYZE_FILE_BYTES as u64 {
            coverage.files_skipped.too_large += 1;
            reasons.insert(DuplicationTruncationReason::FileTooLarge);
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            coverage.files_skipped.unreadable += 1;
            reasons.insert(DuplicationTruncationReason::Unreadable);
            continue;
        };
        if usize::try_from(coverage.files_analyzed).unwrap_or(usize::MAX) >= MAX_ANALYSIS_FILES {
            coverage.files_skipped.cap += 1;
            reasons.insert(DuplicationTruncationReason::FileCap);
            continue;
        }
        coverage.files_analyzed = coverage.files_analyzed.saturating_add(1);
        files.push(WalkedFile {
            path: relative,
            text,
        });
    }
    let mut extensions: Vec<DuplicationUnsupportedExtension> = unsupported_extensions
        .into_iter()
        .map(|(extension, files)| DuplicationUnsupportedExtension { extension, files })
        .collect();
    extensions.sort_by(|left, right| {
        right
            .files
            .cmp(&left.files)
            .then_with(|| left.extension.cmp(&right.extension))
    });
    coverage.unsupported_extensions = extensions;
    // File-coverage completeness only: cluster/location/item caps do not clear this flag.
    // Report-level completeness is `DuplicationReport::complete`.
    coverage.complete = !reasons.iter().any(|reason| {
        matches!(
            reason,
            DuplicationTruncationReason::WalkCap
                | DuplicationTruncationReason::FileCap
                | DuplicationTruncationReason::FileTooLarge
                | DuplicationTruncationReason::Unreadable
        )
    });
    debug_assert!(
        coverage.partition_valid(),
        "walk coverage partition invariant violated: {coverage:?}"
    );
    WalkOutcome {
        files,
        coverage,
        reasons,
        matched_exclusions,
    }
}

// ── structure ──────────────────────────────────────────────────────────────────────────────

/// A compact description of the effective request scope for report reasons and notes.
fn scope_description(scope: &AnalyzeScope) -> String {
    let prefix = scope
        .path_prefix
        .as_deref()
        .map_or_else(|| "(none)".to_owned(), |prefix| format!("`{prefix}`"));
    format!(
        "path_prefix={prefix} include={:?} exclude={:?}",
        scope.include, scope.exclude
    )
}

/// The ignored-outside-scope entry for a file-walking family, when it skipped files.
fn files_outside_scope_skip(scope: &AnalyzeScope, outside: u64) -> Vec<FamilyScopeSkip> {
    if outside == 0 {
        return Vec::new();
    }
    vec![FamilyScopeSkip {
        what: "files outside the requested scope".to_owned(),
        reason: format!(
            "not analyzed: {outside} file(s) fell outside the effective scope ({})",
            scope_description(scope)
        ),
    }]
}

fn run_structure(dir: &Path, scope: &AnalyzeScope) -> FamilyRun {
    let filter = match ScopeFilter::from_scope(scope) {
        Ok(filter) => filter,
        Err(reason) => return FamilyRun::failed(format!("analyze scope: {reason}")),
    };
    let walk = walk_scoped(
        dir,
        &filter,
        &ExclusionRules::none(),
        symbols::supports_path,
    );
    let mut truncated = !walk.reasons.is_empty();
    let mut outline = symbols::Outline::default();
    let mut languages: BTreeMap<String, u64> = BTreeMap::new();
    let mut loc: u64 = 0;
    let mut counted: u64 = 0;
    for file in &walk.files {
        counted = counted.saturating_add(1);
        loc = loc.saturating_add(u64::try_from(file.text.lines().count()).unwrap_or(u64::MAX));
        let language = symbols::language_name(&file.path);
        if languages.len() < MAX_STRUCTURE_LANGUAGES || languages.contains_key(&language) {
            *languages.entry(language).or_insert(0) += 1;
        } else {
            truncated = true;
        }
        symbols::parse_file(&file.path, &file.text, &mut outline);
    }
    truncated |= outline.truncated;
    FamilyRun {
        status: FamilyStatus::Ran,
        reason: None,
        findings: None,
        structure: Some(StructureSummary {
            files: counted,
            symbols: u64::try_from(outline.symbols.len()).unwrap_or(u64::MAX),
            loc,
            languages,
            truncated,
        }),
        complexity: None,
        duplication: None,
        dependencies: None,
        documentation: None,
        design: None,
        tests: None,
        data_architecture: None,
        artifact: None,
        scope_applied: if scope.is_empty() { None } else { Some(true) },
        scope_note: None,
        scope_skipped: files_outside_scope_skip(scope, walk.coverage.files_outside_scope),
    }
}

// ── complexity ─────────────────────────────────────────────────────────────────────────────

fn run_complexity(dir: &Path, scope: &AnalyzeScope) -> FamilyRun {
    let filter = match ScopeFilter::from_scope(scope) {
        Ok(filter) => filter,
        Err(reason) => return FamilyRun::failed(format!("analyze scope: {reason}")),
    };
    let walk = walk_scoped(
        dir,
        &filter,
        &ExclusionRules::none(),
        symbols::supports_path,
    );
    let mut truncated = !walk.reasons.is_empty();
    let mut metrics: Vec<symbols::FunctionMetric> = Vec::new();
    for file in &walk.files {
        if metrics.len() >= MAX_ANALYSIS_FUNCTIONS {
            truncated = true;
            break;
        }
        let limit = MAX_ANALYSIS_FUNCTIONS - metrics.len();
        let found = symbols::function_metrics(&file.path, &file.text, limit);
        if found.len() >= limit
            && limit > 0
            && metrics.len() + found.len() >= MAX_ANALYSIS_FUNCTIONS
        {
            truncated = true;
        }
        metrics.extend(found);
    }
    let functions = metrics.len();
    metrics.sort_by(|left, right| {
        right
            .complexity
            .cmp(&left.complexity)
            .then_with(|| right.lines.cmp(&left.lines))
            .then_with(|| left.path.cmp(&right.path))
            .then_with(|| left.start_line.cmp(&right.start_line))
    });
    if metrics.len() > MAX_COMPLEXITY_TOP {
        truncated = true;
        metrics.truncate(MAX_COMPLEXITY_TOP);
    }
    let top = metrics
        .into_iter()
        .map(|metric| FunctionComplexity {
            path: metric.path,
            name: metric.name,
            kind: metric.kind,
            line: metric.start_line,
            lines: metric.lines,
            complexity: metric.complexity,
        })
        .collect();
    FamilyRun {
        status: FamilyStatus::Ran,
        reason: None,
        findings: None,
        structure: None,
        complexity: Some(ComplexityReport {
            functions,
            top,
            truncated,
        }),
        duplication: None,
        dependencies: None,
        documentation: None,
        design: None,
        tests: None,
        data_architecture: None,
        artifact: None,
        scope_applied: if scope.is_empty() { None } else { Some(true) },
        scope_note: None,
        scope_skipped: files_outside_scope_skip(scope, walk.coverage.files_outside_scope),
    }
}

// ── duplication ────────────────────────────────────────────────────────────────────────────

/// The resolved duplication request: effective scope, options with provenance, exclusions and
/// the detector options.
struct ResolvedDuplication {
    effective_scope: AnalyzeScope,
    /// Expanded `.jscpd.json` `path` patterns, intersected with the request scope by the walker.
    config_path_patterns: Vec<String>,
    options: DuplicationOptionsReport,
    config: DuplicationConfigReport,
    exclusions: ExclusionRules,
    detect: DetectOptions,
    report_mode: DuplicationReportMode,
    /// Requested discovery mode (`bounded` default or `exhaustive`).
    mode: DuplicationMode,
    threshold_bp: Option<u32>,
    threshold_source: String,
}

/// Resolve request > `.jscpd.json` > default without executing anything from the tree.
#[allow(clippy::too_many_lines)] // reason: one linear precedence resolution over every option.
fn resolve_duplication(dir: &Path, spec: &AnalyzeSpec) -> Result<ResolvedDuplication, String> {
    let requested_options = &spec.duplication;
    let load: Option<ConfigLoad> = match requested_options.config {
        DuplicationConfigMode::Off => None,
        DuplicationConfigMode::Repo => Some(
            duplication_config::load_config(dir)
                .map_err(|reason| format!("duplication config: {reason}"))?,
        ),
    };
    let mut effective_scope = spec.scope.clone();
    let mut config_path_patterns: Vec<String> = Vec::new();
    let mut config_keys: Vec<DuplicationConfigKey> = Vec::new();
    let mut config_report = load
        .as_ref()
        .map_or_else(DuplicationConfigReport::default, |load| load.report.clone());
    let mut sources: BTreeMap<String, String> = BTreeMap::new();
    if let Some(load) = &load {
        for record in &load.records {
            let (applied, superseded_by): (bool, Option<&str>) = match record.kind {
                ConfigKeyKind::Path => {
                    if spec.scope.include.is_empty() {
                        effective_scope.include.extend(load.path_patterns.clone());
                    }
                    (true, None)
                }
                ConfigKeyKind::Ignore => (true, None),
                ConfigKeyKind::MinTokens => (
                    requested_options.min_tokens.is_none(),
                    Some("input.analyze.duplication.min_tokens"),
                ),
                ConfigKeyKind::MinLines => (
                    requested_options.min_lines.is_none(),
                    Some("input.analyze.duplication.min_lines"),
                ),
                ConfigKeyKind::Threshold => (
                    requested_options.threshold_bp.is_none(),
                    Some("input.analyze.duplication.threshold_bp"),
                ),
                ConfigKeyKind::Ignored => (false, None),
            };
            config_keys.push(duplication_config::config_key(
                record,
                applied,
                superseded_by,
            ));
        }
    }
    config_report.keys = config_keys;
    if let Some(load) = &load {
        config_path_patterns.clone_from(&load.path_patterns);
    }
    let (min_tokens, min_tokens_source) = if let Some(value) = requested_options.min_tokens {
        (value, "request")
    } else if let Some(value) = load.as_ref().and_then(|load| load.min_tokens) {
        (value, "repo_config")
    } else {
        (10, "default")
    };
    let (min_lines, min_lines_source) = if let Some(value) = requested_options.min_lines {
        (value, "request")
    } else if let Some(value) = load.as_ref().and_then(|load| load.min_lines) {
        (value, "repo_config")
    } else {
        (1, "default")
    };
    let (min_similarity_bp, min_similarity_source) =
        if let Some(value) = requested_options.min_similarity_bp {
            (value, "request")
        } else {
            (6_500, "default")
        };
    let granularity = requested_options.granularity;
    let granularity_source = if granularity == DuplicationGranularity::Symbol {
        "default"
    } else {
        "request"
    };
    let (block_min_tokens, block_min_tokens_source) =
        if let Some(value) = requested_options.block_min_tokens {
            (value, "request")
        } else {
            (30, "default")
        };
    let (block_min_lines, block_min_lines_source) =
        if let Some(value) = requested_options.block_min_lines {
            (value, "request")
        } else {
            (3, "default")
        };
    let (threshold_bp, threshold_source) = if let Some(value) = requested_options.threshold_bp {
        (Some(value), "request")
    } else if let Some(value) = load.as_ref().and_then(|load| load.threshold_bp) {
        (Some(value), "repo_config")
    } else {
        (None, "default")
    };
    let (kinds, kinds_source) = if requested_options.kinds.is_empty() {
        (
            vec![
                DuplicationKind::Exact,
                DuplicationKind::Normalized,
                DuplicationKind::Near,
            ],
            "default",
        )
    } else {
        (requested_options.kinds.clone(), "request")
    };
    let kind_names: Vec<String> = kinds.iter().map(|kind| kind.as_str().to_owned()).collect();
    let selection = KindSelection {
        exact: kinds.contains(&DuplicationKind::Exact),
        normalized: kinds.contains(&DuplicationKind::Normalized),
        near: kinds.contains(&DuplicationKind::Near),
    };
    let report_mode = requested_options.report;
    let report_source = if report_mode == DuplicationReportMode::Inline {
        "default"
    } else {
        "request"
    };
    let config_source = match requested_options.config {
        DuplicationConfigMode::Off => "default",
        DuplicationConfigMode::Repo => "request",
    };
    // With a present `.jscpd.json` the repo's own ignore list is authoritative; built-in
    // defaults apply only for config-off / absent config unless the request sets the flag.
    let repo_config_present = load.as_ref().is_some_and(|load| load.report.present);
    let use_default_excludes = requested_options
        .use_default_excludes
        .unwrap_or(!repo_config_present);
    let default_excludes_source = if requested_options.use_default_excludes.is_some() {
        "request"
    } else if use_default_excludes {
        "default"
    } else {
        "repo_config"
    };
    sources.insert("config".to_owned(), config_source.to_owned());
    sources.insert("min_tokens".to_owned(), min_tokens_source.to_owned());
    sources.insert("min_lines".to_owned(), min_lines_source.to_owned());
    sources.insert(
        "min_similarity_bp".to_owned(),
        min_similarity_source.to_owned(),
    );
    sources.insert("kinds".to_owned(), kinds_source.to_owned());
    sources.insert("granularity".to_owned(), granularity_source.to_owned());
    sources.insert(
        "block_min_tokens".to_owned(),
        block_min_tokens_source.to_owned(),
    );
    sources.insert(
        "block_min_lines".to_owned(),
        block_min_lines_source.to_owned(),
    );
    sources.insert("threshold_bp".to_owned(), threshold_source.to_owned());
    let threshold_origin = threshold_source.to_owned();
    sources.insert("report".to_owned(), report_source.to_owned());
    sources.insert(
        "use_default_excludes".to_owned(),
        default_excludes_source.to_owned(),
    );
    let ignore_entries = load
        .as_ref()
        .map_or_else(Vec::new, |load| load.ignore_entries.clone());
    let exclusions = ExclusionRules::build(use_default_excludes, &ignore_entries)?;
    let options = DuplicationOptionsReport {
        min_tokens,
        min_lines,
        min_similarity_bp,
        granularity: granularity.as_str().to_owned(),
        block_min_tokens,
        block_min_lines,
        threshold_bp,
        kinds: kind_names,
        use_default_excludes,
        near_metric: duplication::NEAR_METRIC_ID.to_owned(),
        min_similarity_bp_lowered: requested_options
            .min_similarity_bp
            .is_some_and(|value| value < duplication::NEAR_THRESHOLD_BP),
        sources,
    };
    let detect = DetectOptions {
        min_tokens,
        min_lines,
        min_similarity_bp,
        kinds: selection,
        exclusions: exclusions.clone(),
        granularity: GranularitySelection {
            symbol: granularity.symbol(),
            block: granularity.block(),
        },
        block_min_tokens,
        block_min_lines,
        mode: requested_options.mode,
        max_pairs_verified: requested_options
            .budget
            .as_ref()
            .map(|budget| budget.max_pairs_verified),
        cursor: requested_options.cursor.clone(),
    };
    Ok(ResolvedDuplication {
        effective_scope,
        config_path_patterns,
        options,
        config: config_report,
        exclusions,
        detect,
        report_mode,
        mode: requested_options.mode,
        threshold_bp,
        threshold_source: threshold_origin,
    })
}

#[derive(serde::Serialize)]
struct DuplicationArtifactPayload<'a> {
    format: &'a str,
    engine: &'a DuplicationEngine,
    mode: DuplicationMode,
    /// Artifact-level completeness: no engine/coverage cap cut the retained list
    /// (inline `item_cap`, `location_cap` and `result_line_budget` do not make it incomplete).
    complete: bool,
    /// Report-level truncated flag (`!report.complete`).
    truncated: bool,
    /// Discovery-stage completeness and counters (the census guarantee).
    discovery: &'a DuplicationDiscovery,
    /// Delivery (retention/transport) accounting, separate from discovery completeness.
    delivery: &'a DuplicationDelivery,
    files: u64,
    loc: u64,
    clusters_total: usize,
    clusters_retained: usize,
    clusters_omitted: usize,
    duplicated_lines: u64,
    ratio_bp: u16,
    removable_lines: u64,
    removable_ratio_bp: u16,
    exact_normalized_duplicated_lines: u64,
    exact_normalized_ratio_bp: u16,
    files_with_duplicates: u64,
    units: DuplicationArtifactUnits<'a>,
    sampling: &'a DuplicationSampling,
    by_kind: &'a [DuplicationKindSummary],
    by_kind_detail: &'a [DuplicationKindDetail],
    truncation_reasons: &'a [DuplicationTruncationReason],
    truncation_details: &'a [DuplicationTruncationDetail],
    coverage: &'a DuplicationCoverage,
    scope: &'a DuplicationScopeReport,
    exclusions: &'a [DuplicationExclusion],
    config: &'a DuplicationConfigReport,
    options: &'a DuplicationOptionsReport,
    gate: &'a Option<DuplicationGate>,
    /// Every retained cluster with its full member locations (no inline location/item caps).
    clusters: &'a [DuplicationCluster],
}

/// Artifact `units` object: the report's unit counters plus `per_file` seed accounting.
#[derive(serde::Serialize)]
struct DuplicationArtifactUnits<'a> {
    #[serde(flatten)]
    stats: DuplicationUnitStats,
    per_file: &'a [DuplicationFileSeeds],
}

/// Map the engine's `/5` cluster metadata onto the retained clusters, preserving the
/// one-to-one alignment between `outcome.retained` and `outcome.engine_clusters`.
fn retained_with_engine_metadata(outcome: &duplication::DetectOutcome) -> Vec<DuplicationCluster> {
    debug_assert_eq!(
        outcome.retained.len(),
        outcome.engine_clusters.len(),
        "engine cluster metadata must align one-to-one with retained clusters"
    );
    outcome
        .retained
        .iter()
        .enumerate()
        .map(
            |(index, cluster)| match outcome.engine_clusters.get(index) {
                Some(engine) => DuplicationCluster {
                    cluster_id: engine.cluster_id.clone(),
                    kind: engine.kind.to_owned(),
                    language: engine.language.to_owned(),
                    tokens: engine.tokens,
                    lines: engine.lines,
                    similarity: engine.similarity,
                    similarity_metric: engine.similarity_metric.to_owned(),
                    granularity: engine.granularity.to_owned(),
                    same_file: engine.same_file,
                    overlap_lines: engine.overlap_lines,
                    min_pairwise_similarity_bp: engine.min_pairwise_similarity_bp,
                    actionable: engine.actionable,
                    locations_total: engine.locations_total,
                    locations_omitted: engine.locations_omitted,
                    locations: engine
                        .locations
                        .iter()
                        .map(|location| DuplicationLocation {
                            path: location.path.clone(),
                            start_line: location.start_line,
                            end_line: location.end_line,
                            symbol: location.symbol.clone(),
                            role: location.role.to_owned(),
                        })
                        .collect(),
                },
                None => cluster.clone(),
            },
        )
        .collect()
}

/// Merge inclusive line ranges per path into a deduplicated union count.
fn union_span_count(intervals: &mut BTreeMap<String, Vec<(u32, u32)>>) -> u64 {
    let mut total: u64 = 0;
    for ranges in intervals.values_mut() {
        ranges.sort_unstable();
        let mut current: Option<(u32, u32)> = None;
        for &(start, end) in ranges.iter() {
            match current {
                None => current = Some((start, end)),
                Some((current_start, current_end)) => {
                    if start <= current_end.saturating_add(1) {
                        current = Some((current_start, current_end.max(end)));
                    } else {
                        total = total.saturating_add(u64::from(
                            current_end.saturating_sub(current_start).saturating_add(1),
                        ));
                        current = Some((start, end));
                    }
                }
            }
        }
        if let Some((start, end)) = current {
            total = total.saturating_add(u64::from(end.saturating_sub(start).saturating_add(1)));
        }
    }
    total
}

/// Per-kind summaries from the engine's pre-retention totals (metrics are computed over the
/// complete discovered cluster set, before delivery retention).
fn kind_summaries_from_totals(
    totals: &[duplication::KindTotals],
    denominator: u64,
) -> Vec<DuplicationKindSummary> {
    ["exact", "normalized", "near"]
        .into_iter()
        .map(
            |kind| match totals.iter().find(|total| total.kind == kind) {
                Some(total) => DuplicationKindSummary {
                    kind: kind.to_owned(),
                    clusters: total.clusters,
                    locations: total.locations,
                    files: total.files,
                    duplicated_lines: total.duplicated_lines,
                    removable_lines: total.removable_lines,
                    ratio_bp: duplication::ratio_bp(total.duplicated_lines, denominator),
                },
                None => DuplicationKindSummary {
                    kind: kind.to_owned(),
                    clusters: 0,
                    locations: 0,
                    files: 0,
                    duplicated_lines: 0,
                    removable_lines: 0,
                    ratio_bp: 0,
                },
            },
        )
        .collect()
}

fn kind_rank(kind: &str) -> u8 {
    match kind {
        "exact" => 0,
        "normalized" => 1,
        "near" => 2,
        _ => 3,
    }
}

fn granularity_rank(granularity: &str) -> u8 {
    match granularity {
        "symbol" => 0,
        "file" => 1,
        "block" => 2,
        _ => 3,
    }
}

fn role_rank(role: &str) -> u8 {
    match role {
        "production" => 0,
        "test" => 1,
        "generated" => 2,
        _ => 3,
    }
}

#[derive(Default)]
struct KindDetailAccum {
    clusters: usize,
    locations: usize,
    files: BTreeSet<String>,
    duplicated: BTreeMap<String, Vec<(u32, u32)>>,
    removable: BTreeMap<String, Vec<(u32, u32)>>,
}

fn kind_details_from_retained(
    retained: &[DuplicationCluster],
    denominator: u64,
) -> Vec<DuplicationKindDetail> {
    let mut by_key: BTreeMap<(String, String, String), KindDetailAccum> = BTreeMap::new();
    for cluster in retained {
        let mut roles: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (index, location) in cluster.locations.iter().enumerate() {
            roles.entry(location.role.as_str()).or_default().push(index);
        }
        for (role, indices) in roles {
            let key = (
                cluster.kind.clone(),
                cluster.granularity.clone(),
                role.to_owned(),
            );
            let accum = by_key.entry(key).or_default();
            accum.clusters = accum.clusters.saturating_add(1);
            for index in indices {
                let location = &cluster.locations[index];
                accum.locations = accum.locations.saturating_add(1);
                accum.files.insert(location.path.clone());
                accum
                    .duplicated
                    .entry(location.path.clone())
                    .or_default()
                    .push((location.start_line, location.end_line));
                if index > 0 {
                    accum
                        .removable
                        .entry(location.path.clone())
                        .or_default()
                        .push((location.start_line, location.end_line));
                }
            }
        }
    }
    let mut details: Vec<DuplicationKindDetail> = by_key
        .into_iter()
        .map(|((kind, granularity, role), mut accum)| {
            let duplicated_lines = union_span_count(&mut accum.duplicated);
            let removable_lines = union_span_count(&mut accum.removable);
            DuplicationKindDetail {
                kind,
                granularity,
                role,
                clusters: accum.clusters,
                locations: accum.locations,
                files: accum.files.len(),
                duplicated_lines,
                removable_lines,
                ratio_bp: duplication::ratio_bp(duplicated_lines, denominator),
            }
        })
        .collect();
    details.sort_by(|left, right| {
        kind_rank(&left.kind)
            .cmp(&kind_rank(&right.kind))
            .then_with(|| {
                granularity_rank(&left.granularity).cmp(&granularity_rank(&right.granularity))
            })
            .then_with(|| role_rank(&left.role).cmp(&role_rank(&right.role)))
            .then_with(|| left.kind.cmp(&right.kind))
            .then_with(|| left.granularity.cmp(&right.granularity))
            .then_with(|| left.role.cmp(&right.role))
    });
    details
}

fn metric_verdict(passed: bool, discovery_incomplete: bool) -> String {
    if discovery_incomplete {
        "indeterminate".to_owned()
    } else if passed {
        "pass".to_owned()
    } else {
        "fail".to_owned()
    }
}

/// Pre-retention `duplicated-lines-union/v1` totals over the complete discovered cluster set,
/// per kind (exact, normalized, near) plus the exact+normalized union. The engine computes
/// these before delivery retention; the gate is evaluated over them so retention never changes
/// the verdict.
struct GateTotals {
    exact: u64,
    normalized: u64,
    near: u64,
    exact_normalized: u64,
}

impl GateTotals {
    fn from_outcome(outcome: &duplication::DetectOutcome) -> Self {
        let kind_lines = |kind: &str| {
            outcome
                .by_kind
                .iter()
                .find(|total| total.kind == kind)
                .map_or(0, |total| total.duplicated_lines)
        };
        Self {
            exact: kind_lines("exact"),
            normalized: kind_lines("normalized"),
            near: kind_lines("near"),
            exact_normalized: outcome.exact_normalized_duplicated_lines,
        }
    }
}

#[allow(clippy::too_many_arguments)] // reason: one verdict over pre-retention totals and discovery state.
fn build_gate(
    requested_kinds: &[String],
    totals: &GateTotals,
    denominator: u64,
    threshold_bp: u32,
    threshold_origin: &str,
    discovery_incomplete: bool,
) -> DuplicationGate {
    let primary_kinds: Vec<String> = requested_kinds
        .iter()
        .filter(|kind| matches!(kind.as_str(), "exact" | "normalized"))
        .cloned()
        .collect();
    let exact_normalized_lines = totals.exact_normalized;
    let exact_normalized_value_bp = duplication::ratio_bp(exact_normalized_lines, denominator);
    let exact_normalized_passed =
        duplication::gate_passes(exact_normalized_lines, denominator, threshold_bp);
    let mut metrics: Vec<DuplicationGateMetric> = Vec::new();
    let (primary_value_bp, primary_passed, primary_verdict, indeterminate_reason) =
        if primary_kinds.is_empty() {
            (
                0,
                false,
                "indeterminate".to_owned(),
                Some("no_primary_metric".to_owned()),
            )
        } else {
            let wants_exact = primary_kinds.iter().any(|kind| kind == "exact");
            let wants_normalized = primary_kinds.iter().any(|kind| kind == "normalized");
            let lines = match (wants_exact, wants_normalized) {
                (true, true) => totals.exact_normalized,
                (true, false) => totals.exact,
                (false, true) => totals.normalized,
                (false, false) => 0,
            };
            let value_bp = duplication::ratio_bp(lines, denominator);
            let passed = duplication::gate_passes(lines, denominator, threshold_bp);
            let verdict = metric_verdict(passed, discovery_incomplete);
            metrics.push(DuplicationGateMetric {
                id: "exact-normalized-duplicated-lines/v1".to_owned(),
                kinds: primary_kinds.clone(),
                value_bp,
                passed,
                verdict: verdict.clone(),
                advisory: false,
            });
            let reason = if discovery_incomplete {
                Some("clustering_truncated".to_owned())
            } else {
                None
            };
            (value_bp, passed, verdict, reason)
        };
    if requested_kinds.iter().any(|kind| kind == "near") {
        let value_bp = duplication::ratio_bp(totals.near, denominator);
        let passed = duplication::gate_passes(totals.near, denominator, threshold_bp);
        metrics.push(DuplicationGateMetric {
            id: "near-duplicated-lines/v1".to_owned(),
            kinds: vec!["near".to_owned()],
            value_bp,
            passed,
            verdict: metric_verdict(passed, discovery_incomplete),
            advisory: true,
        });
    }
    let metric = if primary_kinds.is_empty() {
        "none"
    } else {
        "exact-normalized-duplicated-lines/v1"
    };
    DuplicationGate {
        metric: metric.to_owned(),
        basis: "union of inclusive member line spans across the complete discovered cluster set \
                of the requested exact/normalized kinds divided by units.loc_parsed (computed \
                before delivery retention); near is advisory; not comparable to jscpd"
            .to_owned(),
        kinds: requested_kinds.to_vec(),
        threshold_bp,
        threshold_origin: threshold_origin.to_owned(),
        value_bp: primary_value_bp,
        passed: primary_passed,
        exact_normalized_value_bp,
        exact_normalized_passed,
        comparable_to_jscpd: false,
        enforced: false,
        verdict: primary_verdict,
        indeterminate_reason,
        metrics,
    }
}

#[allow(clippy::too_many_lines)] // reason: one bounded report assembly over resolved options.
fn run_duplication(dir: &Path, spec: &AnalyzeSpec) -> FamilyRun {
    let resolved = match resolve_duplication(dir, spec) {
        Ok(resolved) => resolved,
        Err(reason) => return FamilyRun::failed(reason),
    };
    let mut scope_filter = match ScopeFilter::from_scope(&spec.scope) {
        Ok(filter) => filter,
        Err(reason) => return FamilyRun::failed(format!("analyze scope: {reason}")),
    };
    if !resolved.config_path_patterns.is_empty() {
        scope_filter = match scope_filter.with_config_path(&resolved.config_path_patterns) {
            Ok(filter) => filter,
            Err(reason) => return FamilyRun::failed(format!("duplication config: {reason}")),
        };
    }
    let walk = walk_scoped(
        dir,
        &scope_filter,
        &resolved.exclusions,
        duplication::supports_path,
    );
    let inputs: Vec<duplication::InputFile> = walk
        .files
        .iter()
        .map(|file| duplication::InputFile {
            path: file.path.clone(),
            text: file.text.clone(),
        })
        .collect();
    let outcome = duplication::detect_with_options(&inputs, &resolved.detect, false);
    let mode = resolved.mode;
    let mut reasons = walk.reasons.clone();
    reasons.extend(outcome.reasons.iter().copied());
    let mut discovery = discovery_from_engine(&outcome.discovery);
    if discovery.budget_exhausted {
        reasons.insert(DuplicationTruncationReason::BudgetExhausted);
        discovery.complete = false;
    }
    discovery.complete &= !reasons.iter().any(|reason| reason.is_discovery());
    let mut coverage = walk.coverage.clone();
    debug_assert_eq!(
        coverage.files_analyzed, outcome.files_analyzed,
        "the walker and detector must analyze the same eligible files"
    );
    coverage.files_analyzed = outcome.files_analyzed;
    debug_assert!(
        coverage.partition_valid(),
        "duplication coverage partition invariant violated: {coverage:?}"
    );
    let clusters_true = outcome.clusters;
    let clusters_retained = outcome.clusters_retained;
    let clusters_omitted = outcome.clusters_omitted;
    let retained = retained_with_engine_metadata(&outcome);
    let items = duplication::project_inline_items(&retained, &mut reasons);
    let items_returned = items.len();
    let items_omitted = clusters_true.saturating_sub(items_returned);
    if items_omitted > 0 {
        reasons.insert(DuplicationTruncationReason::ItemCap);
    }
    let units = DuplicationUnitStats {
        cap: outcome.units.cap,
        collected: outcome.units.collected,
        block_cap: outcome.units.block_cap,
        block_collected: outcome.units.block_collected,
        files_parsed: outcome.units.files_parsed,
        files_unit_skipped: outcome.units.files_unit_skipped,
        loc_parsed: outcome.units.loc_parsed,
        loc_unit_skipped: outcome.units.loc_unit_skipped,
        seeds_total: outcome.units.seeds_total,
        seeds_unattempted: outcome.units.seeds_unattempted,
    };
    let mut sampling = DuplicationSampling {
        exhaustive: mode == DuplicationMode::Exhaustive && discovery.complete,
        seeds_total: outcome.sampling.seeds_total,
        seeds_attempted: outcome.sampling.seeds_attempted,
        seeds_unattempted: outcome.sampling.seeds_unattempted,
    };
    if mode == DuplicationMode::Exhaustive {
        // For exhaustive mode, seeds_total is the full enumerated universe and
        // seeds_attempted == seeds_total when discovery is complete.
        sampling.seeds_total = discovery.enumeration.units_total;
        if discovery.complete {
            sampling.seeds_attempted = sampling.seeds_total;
            sampling.seeds_unattempted = 0;
        } else {
            sampling.seeds_attempted = sampling.seeds_attempted.min(sampling.seeds_total);
            sampling.seeds_unattempted = sampling
                .seeds_total
                .saturating_sub(sampling.seeds_attempted);
        }
    }
    let denominator = if units.loc_parsed > 0 {
        units.loc_parsed
    } else {
        outcome.loc
    };
    let duplicated_lines = outcome.duplicated_lines;
    let ratio = duplication::ratio_bp(duplicated_lines, denominator);
    let removable_lines = outcome.removable_lines;
    let exact_normalized = outcome.exact_normalized_duplicated_lines;
    let exact_normalized_ratio = duplication::ratio_bp(exact_normalized, denominator);
    // Metrics are computed from the engine's pre-retention totals over the complete discovered
    // cluster set, so delivery retention never changes them.
    let by_kind = kind_summaries_from_totals(&outcome.by_kind, denominator);
    let by_kind_detail = kind_details_from_retained(&retained, denominator);
    let requested_kinds = resolved.options.kinds.clone();
    let discovery_incomplete = !discovery.complete;
    let gate_totals = GateTotals::from_outcome(&outcome);
    let gate = resolved.threshold_bp.map(|threshold_bp| {
        build_gate(
            &requested_kinds,
            &gate_totals,
            denominator,
            threshold_bp,
            &resolved.threshold_source,
            discovery_incomplete,
        )
    });
    let scope_is_empty = spec.scope.is_empty();
    let scope_requested = serde_json::to_value(&spec.scope).unwrap_or_else(|_| json!({}));
    let scope_effective = json!({
        "path_prefix": resolved.effective_scope.path_prefix.clone(),
        "include": resolved.effective_scope.include.clone(),
        "exclude": resolved.effective_scope.exclude.clone(),
        "languages": resolved.effective_scope.languages.clone(),
        "config_path_include": resolved.config_path_patterns.clone(),
    });
    let scope = DuplicationScopeReport {
        requested: scope_requested,
        effective: scope_effective,
    };
    let exclusions_report = resolved.exclusions.report(&walk.matched_exclusions);
    let inline_locations: usize = items.iter().map(|item| item.locations.len()).sum();
    let inline_omitted_locations = outcome.locations.saturating_sub(inline_locations);
    let reasons_vec: Vec<DuplicationTruncationReason> = reasons.iter().copied().collect();
    let truncation_details = truncation_details(
        &reasons_vec,
        &outcome.units,
        &outcome.counters,
        &coverage,
        &discovery,
        clusters_retained,
        clusters_omitted,
        items_returned,
        items_omitted,
        inline_locations,
        inline_omitted_locations,
    );
    let mut options = resolved.options;
    outcome.near_metric.clone_into(&mut options.near_metric);
    options.min_similarity_bp_lowered = outcome.min_similarity_bp_lowered;
    let mut severity_counts: BTreeMap<String, u64> = BTreeMap::new();
    for cluster in &retained {
        let severity = crate::runner::clean_code::cluster_severity(cluster).to_owned();
        *severity_counts.entry(severity).or_insert(0) += 1;
    }
    if clusters_omitted > 0 {
        *severity_counts.entry("unknown".to_owned()).or_insert(0) +=
            u64::try_from(clusters_omitted).unwrap_or(u64::MAX);
    }
    let mut report = DuplicationReport {
        engine: DuplicationEngine::default(),
        mode,
        discovery,
        delivery: DuplicationDelivery::default(),
        files: outcome.files_analyzed,
        loc: outcome.loc,
        clusters: clusters_true,
        clusters_retained,
        clusters_omitted,
        items_returned,
        items_omitted,
        duplicated_lines,
        ratio_bp: ratio,
        removable_lines,
        removable_ratio_bp: duplication::ratio_bp(removable_lines, denominator),
        exact_normalized_duplicated_lines: exact_normalized,
        exact_normalized_ratio_bp: exact_normalized_ratio,
        files_with_duplicates: outcome.files_with_duplicates,
        units,
        sampling,
        by_kind,
        by_kind_detail,
        truncation_details,
        truncated: false,
        complete: false,
        truncation_reasons: reasons_vec,
        coverage,
        scope,
        exclusions: exclusions_report,
        config: resolved.config,
        options,
        gate,
        items,
        artifact: None,
        severity_counts,
    };
    report.refresh_counts();
    let mut artifact = None;
    if resolved.report_mode == DuplicationReportMode::Artifact {
        let per_file: Vec<DuplicationFileSeeds> = outcome
            .units
            .per_file
            .iter()
            .map(|file| DuplicationFileSeeds {
                path: file.path.clone(),
                seeds_total: file.seeds_total,
                seeds_attempted: file.seeds_attempted,
                seeds_omitted: file.seeds_omitted,
                shingles_truncated: file.shingles_truncated,
            })
            .collect();
        let payload = DuplicationArtifactPayload {
            format: crate::runner::result::DUPLICATION_CONTRACT,
            engine: &report.engine,
            mode: report.mode,
            complete: duplication_artifact_complete(&report.truncation_reasons),
            truncated: report.truncated,
            discovery: &report.discovery,
            delivery: &report.delivery,
            files: report.files,
            loc: report.loc,
            clusters_total: report.clusters,
            clusters_retained: report.clusters_retained,
            clusters_omitted: report.clusters_omitted,
            duplicated_lines: report.duplicated_lines,
            ratio_bp: report.ratio_bp,
            removable_lines: report.removable_lines,
            removable_ratio_bp: report.removable_ratio_bp,
            exact_normalized_duplicated_lines: report.exact_normalized_duplicated_lines,
            exact_normalized_ratio_bp: report.exact_normalized_ratio_bp,
            files_with_duplicates: report.files_with_duplicates,
            units: DuplicationArtifactUnits {
                stats: report.units.clone(),
                per_file: &per_file,
            },
            sampling: &report.sampling,
            by_kind: &report.by_kind,
            by_kind_detail: &report.by_kind_detail,
            truncation_reasons: &report.truncation_reasons,
            truncation_details: &report.truncation_details,
            coverage: &report.coverage,
            scope: &report.scope,
            exclusions: &report.exclusions,
            config: &report.config,
            options: &report.options,
            gate: &report.gate,
            clusters: &retained,
        };
        match serde_json::to_vec(&payload) {
            Ok(bytes) => {
                artifact = Some(ReportArtifact {
                    kind: "duplication_report",
                    format: crate::runner::result::DUPLICATION_CONTRACT,
                    engine: Some(report.engine.clone()),
                    source_key: String::new(),
                    bytes,
                    clusters: retained.len(),
                    locations: outcome.locations,
                    findings: 0,
                    complete: crate::runner::result::duplication_artifact_complete(
                        &report.truncation_reasons,
                    ),
                });
            }
            Err(error) => {
                return FamilyRun::failed(format!(
                    "duplication artifact could not be serialized: {error}"
                ));
            }
        }
    }
    let scope_skipped = files_outside_scope_skip(&spec.scope, report.coverage.files_outside_scope);
    FamilyRun {
        status: FamilyStatus::Ran,
        reason: None,
        findings: None,
        structure: None,
        complexity: None,
        duplication: Some(report),
        dependencies: None,
        documentation: None,
        design: None,
        tests: None,
        data_architecture: None,
        artifact,
        scope_applied: if scope_is_empty { None } else { Some(true) },
        scope_note: None,
        scope_skipped,
    }
}

#[allow(clippy::too_many_arguments)] // reason: one linear truncation-detail mapping.
/// Map the engine's discovery outcome onto the `/6` report discovery block.
fn discovery_from_engine(discovery: &duplication::DiscoveryOutcome) -> DuplicationDiscovery {
    DuplicationDiscovery {
        complete: discovery.complete,
        budget_exhausted: discovery.budget_exhausted,
        cursor: discovery.cursor.clone(),
        enumeration: DuplicationDiscoveryEnumeration {
            complete: discovery.enumeration.complete,
            units_total: discovery.enumeration.units_total,
            units_eligible: discovery.enumeration.units_eligible,
            units_represented: discovery.enumeration.units_represented,
            units_unrepresentable: discovery.enumeration.units_unrepresentable,
        },
        representation: DuplicationDiscoveryRepresentation {
            complete: discovery.representation.complete,
            units_with_complete_shingles: discovery.representation.units_with_complete_shingles,
            shingles_total: discovery.representation.shingles_total,
        },
        candidates: DuplicationDiscoveryCandidates {
            complete: discovery.candidates.complete,
            candidate_pairs: discovery.candidates.candidate_pairs,
        },
        verification: DuplicationDiscoveryVerification {
            complete: discovery.verification.complete,
            pairs_verified: discovery.verification.pairs_verified,
            pairs_remaining: discovery.verification.pairs_remaining,
        },
        clustering: DuplicationDiscoveryClustering {
            complete: discovery.clustering.complete,
            clusters_derived: discovery.clustering.clusters_derived,
        },
    }
}

#[allow(clippy::too_many_arguments)] // reason: one linear truncation-detail mapping.
fn truncation_details(
    reasons: &[DuplicationTruncationReason],
    units: &duplication::UnitAccounting,
    counters: &duplication::EngineCounters,
    coverage: &DuplicationCoverage,
    discovery: &DuplicationDiscovery,
    clusters_retained: usize,
    clusters_omitted: usize,
    items_returned: usize,
    items_omitted: usize,
    inline_locations: usize,
    inline_omitted_locations: usize,
) -> Vec<DuplicationTruncationDetail> {
    let to_u64 = |value: usize| u64::try_from(value).unwrap_or(u64::MAX);
    reasons
        .iter()
        .map(|reason| {
            let mut detail = DuplicationTruncationDetail::bare(*reason);
            match reason {
                DuplicationTruncationReason::UnitCap => {
                    detail.cap = Some(to_u64(duplication::MAX_DUPLICATION_UNITS));
                    detail.retained = Some(to_u64(units.collected));
                    detail.omitted = Some(counters.symbol_unattempted);
                    detail.files = Some(counters.symbol_budget_affected_files);
                    detail.seeds = Some(counters.symbol_unattempted);
                }
                DuplicationTruncationReason::BlockCap => {
                    detail.cap = Some(to_u64(duplication::MAX_DUPLICATION_BLOCK_UNITS));
                    detail.retained = Some(to_u64(units.block_collected));
                    detail.omitted = Some(counters.block_unattempted);
                    detail.files = Some(counters.block_budget_affected_files);
                    detail.seeds = Some(counters.block_unattempted);
                    if counters.block_truncated_files > 0 {
                        detail.per_file_seed_cap =
                            Some(to_u64(duplication::MAX_BLOCK_SEEDS_PER_FILE));
                        detail.per_file_seed_cap_files = Some(counters.block_truncated_files);
                    }
                }
                DuplicationTruncationReason::NearCandidateCap => {
                    detail.cap = Some(to_u64(duplication::MAX_NEAR_CANDIDATES));
                    detail.seeds = Some(counters.near_candidate_saturated_seeds);
                }
                DuplicationTruncationReason::ShingleCap => {
                    let budget = units
                        .symbol_shingle_budget
                        .saturating_add(units.block_shingle_budget);
                    if budget > 0 {
                        detail.cap = Some(to_u64(budget));
                    }
                    detail.shingles_dropped = Some(units.shingles_truncated);
                }
                DuplicationTruncationReason::SymbolsCap => {
                    detail.files = Some(counters.symbols_truncated_files);
                }
                DuplicationTruncationReason::ClusterCap => {
                    detail.cap = Some(to_u64(duplication::MAX_DUPLICATION_ENGINE_CLUSTERS));
                    detail.retained = Some(to_u64(clusters_retained));
                    detail.omitted = Some(to_u64(clusters_omitted));
                }
                DuplicationTruncationReason::LocationCap => {
                    detail.cap = Some(to_u64(MAX_DUPLICATION_LOCATIONS));
                    detail.retained = Some(to_u64(inline_locations));
                    detail.omitted = Some(to_u64(inline_omitted_locations));
                }
                DuplicationTruncationReason::ItemCap => {
                    detail.cap = Some(to_u64(MAX_DUPLICATION_CLUSTERS));
                    detail.retained = Some(to_u64(items_returned));
                    detail.omitted = Some(to_u64(items_omitted));
                }
                DuplicationTruncationReason::WalkCap => {
                    detail.cap = Some(to_u64(MAX_ANALYSIS_WALK_FILES));
                }
                DuplicationTruncationReason::FileCap => {
                    detail.cap = Some(to_u64(MAX_ANALYSIS_FILES));
                    detail.files = Some(coverage.files_skipped.cap);
                    detail.omitted = Some(coverage.files_skipped.cap);
                }
                DuplicationTruncationReason::FileTooLarge => {
                    detail.files = Some(coverage.files_skipped.too_large);
                }
                DuplicationTruncationReason::Unreadable => {
                    detail.files = Some(coverage.files_skipped.unreadable);
                }
                DuplicationTruncationReason::BudgetExhausted => {
                    detail.retained = Some(discovery.verification.pairs_verified);
                    detail.omitted = Some(discovery.verification.pairs_remaining);
                }
                DuplicationTruncationReason::ResultLineBudget
                | DuplicationTruncationReason::ArtifactCap => {}
            }
            detail
        })
        .collect()
}

// ── dependency inventory ───────────────────────────────────────────────────────────────────

#[derive(Debug)]
enum FamilyError {
    Unsupported(String),
    Failed(String),
}

fn run_dependency(dir: &Path, ecosystem: AnalyzeEcosystem) -> FamilyRun {
    match dependency_inventory(dir, ecosystem) {
        Ok(inventory) => {
            let items: Vec<Finding> = inventory
                .items
                .iter()
                .take(MAX_FINDING_ITEMS)
                .map(|item| Finding {
                    id: format!("dependency:{}", item.kind),
                    title: match &item.version {
                        Some(version) => format!("{} {version}", item.name),
                        None => item.name.clone(),
                    },
                    severity: None,
                    path: Some(item.path.clone()),
                    line: None,
                    package: Some(item.name.clone()),
                    version: item.version.clone(),
                    latest_version: None,
                    fixed_version: None,
                })
                .collect();
            let findings = Findings {
                count: inventory.count,
                truncated: inventory.count > items.len(),
                items,
            };
            FamilyRun {
                status: FamilyStatus::Ran,
                reason: None,
                findings: Some(findings),
                structure: None,
                complexity: None,
                duplication: None,
                dependencies: Some(inventory),
                documentation: None,
                design: None,
                tests: None,
                data_architecture: None,
                artifact: None,
                scope_applied: None,
                scope_note: None,
                scope_skipped: Vec::new(),
            }
        }
        Err(FamilyError::Unsupported(reason)) => FamilyRun::unsupported(reason),
        Err(FamilyError::Failed(reason)) => FamilyRun::failed(reason),
    }
}

/// Read every dependency manifest/lockfile in the tree recursively (bounded by the shared
/// security walk) and build one inventory covering all detected ecosystems. Inside a directory a
/// resolved lockfile wins over its manifest for the same ecosystem; each item keeps the path of
/// the file that declared it.
#[allow(clippy::too_many_lines)] // reason: one per-ecosystem parser dispatch for the inventory.
fn dependency_inventory(
    dir: &Path,
    ecosystem: AnalyzeEcosystem,
) -> Result<DependencyInventory, FamilyError> {
    let files = security::dependency_files(dir);
    if files.is_empty() {
        let reason = match ecosystem {
            AnalyzeEcosystem::Rust => {
                "no Cargo.lock or Cargo.toml manifest for this Rust tree".to_owned()
            }
            AnalyzeEcosystem::Python => {
                "no uv.lock, pyproject.toml or requirements file for this Python tree".to_owned()
            }
            AnalyzeEcosystem::JavaScript | AnalyzeEcosystem::TypeScript => {
                "no package-lock.json or package.json manifest for this JavaScript tree".to_owned()
            }
            AnalyzeEcosystem::Go => "no go.mod manifest for this Go tree".to_owned(),
            other => format!(
                "no dependency lockfile or manifest inventory for {} trees",
                other.display()
            ),
        };
        return Err(FamilyError::Unsupported(reason));
    }
    let mut by_dir: BTreeMap<&str, Vec<&security::DependencyFile>> = BTreeMap::new();
    for file in &files {
        by_dir.entry(file.dir.as_str()).or_default().push(file);
    }
    let mut sources: Vec<String> = Vec::new();
    let mut items: Vec<DependencyItem> = Vec::new();
    for entries in by_dir.values() {
        if let Some(file) = first_dependency(entries, &["cargo.lock"]) {
            let text = read_manifest(dir, &file.path)?;
            items.extend(parse_cargo_lock(&text, &file.path)?);
            sources.push(file.path.clone());
        } else if let Some(file) = first_dependency(entries, &["cargo.toml"]) {
            let text = read_manifest(dir, &file.path)?;
            items.extend(parse_cargo_manifest(&text, &file.path)?);
            sources.push(file.path.clone());
        }
        let python = first_dependency(entries, &["uv.lock"])
            .map(|file| ("uv", file))
            .or_else(|| first_dependency(entries, &["poetry.lock"]).map(|file| ("poetry", file)))
            .or_else(|| first_dependency(entries, &["pipfile.lock"]).map(|file| ("pipfile", file)))
            .or_else(|| {
                first_dependency(entries, &["environment.yml", "environment.yaml"])
                    .map(|file| ("conda", file))
            })
            .or_else(|| {
                first_dependency(entries, &["pyproject.toml"]).map(|file| ("pyproject", file))
            })
            .or_else(|| {
                entries
                    .iter()
                    .copied()
                    .filter(|file| {
                        file.name.starts_with("requirements")
                            || file.name.starts_with("constraints")
                    })
                    .min_by(|left, right| left.path.cmp(&right.path))
                    .map(|file| ("requirements", file))
            });
        if let Some((kind, file)) = python {
            let text = read_manifest(dir, &file.path)?;
            let parsed = match kind {
                "uv" => parse_uv_lock(&text, &file.path)?,
                "poetry" => parse_poetry_lock(&text, &file.path)?,
                "pipfile" => parse_pipfile_lock(&text, &file.path)?,
                "conda" => parse_conda_environment(&text, &file.path),
                "pyproject" => parse_pyproject(&text, &file.path)?,
                _ => parse_requirements(&text, &file.path),
            };
            items.extend(parsed);
            sources.push(file.path.clone());
        }
        let javascript = first_dependency(entries, &["package-lock.json"])
            .map(|file| ("npm", file))
            .or_else(|| first_dependency(entries, &["bun.lock"]).map(|file| ("bun", file)))
            .or_else(|| first_dependency(entries, &["bun.lockb"]).map(|file| ("bun-lockb", file)))
            .or_else(|| first_dependency(entries, &["yarn.lock"]).map(|file| ("yarn", file)))
            .or_else(|| first_dependency(entries, &["pnpm-lock.yaml"]).map(|file| ("pnpm", file)))
            .or_else(|| {
                first_dependency(entries, &["package.json"]).map(|file| ("manifest", file))
            });
        if let Some((kind, file)) = javascript {
            sources.push(file.path.clone());
            match kind {
                "npm" => {
                    let text = read_manifest(dir, &file.path)?;
                    items.extend(parse_package_lock(&text, &file.path)?);
                }
                "bun" => {
                    let text = read_manifest(dir, &file.path)?;
                    items.extend(parse_bun_lock(&text, &file.path));
                }
                "bun-lockb" => {
                    // Binary Bun lockfile: record the source; its bytes are not parsed here.
                }
                "yarn" => {
                    let text = read_manifest(dir, &file.path)?;
                    items.extend(parse_yarn_lock(&text, &file.path));
                }
                "pnpm" => {
                    let text = read_manifest(dir, &file.path)?;
                    items.extend(parse_pnpm_lock(&text, &file.path));
                }
                _ => {
                    let text = read_manifest(dir, &file.path)?;
                    items.extend(parse_package_json(&text, &file.path)?);
                }
            }
        }
        if let Some(file) = first_dependency(entries, &["go.mod"]) {
            let text = read_manifest(dir, &file.path)?;
            items.extend(parse_go_mod(&text, &file.path));
            sources.push(file.path.clone());
        }
        if let Some(file) = first_dependency(entries, &["pom.xml"]) {
            let text = read_manifest(dir, &file.path)?;
            items.extend(parse_pom_xml(&text, &file.path));
            sources.push(file.path.clone());
        } else if let Some(file) = first_dependency(entries, &["build.gradle", "build.gradle.kts"])
        {
            let text = read_manifest(dir, &file.path)?;
            items.extend(parse_gradle(&text, &file.path));
            sources.push(file.path.clone());
        }
        if let Some(file) = first_dependency(entries, &["packages.lock.json"]) {
            let text = read_manifest(dir, &file.path)?;
            items.extend(parse_dotnet_lock(&text, &file.path)?);
            sources.push(file.path.clone());
        } else if let Some(file) = first_dependency(entries, &["packages.config"]) {
            let text = read_manifest(dir, &file.path)?;
            items.extend(parse_packages_config(&text, &file.path));
            sources.push(file.path.clone());
        }
        if let Some(file) = first_dependency(entries, &["composer.lock"]) {
            let text = read_manifest(dir, &file.path)?;
            items.extend(parse_composer_lock(&text, &file.path)?);
            sources.push(file.path.clone());
        }
        if let Some(file) = first_dependency(entries, &["gemfile.lock"]) {
            let text = read_manifest(dir, &file.path)?;
            items.extend(parse_gemfile_lock(&text, &file.path));
            sources.push(file.path.clone());
        }
    }
    if sources.is_empty() {
        return Err(FamilyError::Unsupported(format!(
            "no dependency lockfile or manifest inventory for {} trees",
            ecosystem.display()
        )));
    }
    sources.sort();
    sources.dedup();
    Ok(bounded_inventory(ecosystem, sources, items))
}

fn first_dependency<'a>(
    files: &[&'a security::DependencyFile],
    names: &[&str],
) -> Option<&'a security::DependencyFile> {
    names
        .iter()
        .find_map(|name| files.iter().copied().find(|file| file.name == *name))
}

fn read_manifest(root: &Path, relative: &str) -> Result<String, FamilyError> {
    std::fs::read_to_string(root.join(relative))
        .map_err(|error| FamilyError::Failed(format!("{relative} could not be read: {error}")))
}

fn bounded_inventory(
    ecosystem: AnalyzeEcosystem,
    sources: Vec<String>,
    mut items: Vec<DependencyItem>,
) -> DependencyInventory {
    items.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.version.cmp(&right.version))
    });
    let count = items.len();
    let truncated = count > MAX_DEPENDENCY_ITEMS;
    items.truncate(MAX_DEPENDENCY_ITEMS);
    DependencyInventory {
        ecosystem: ecosystem.as_str().to_owned(),
        sources,
        count,
        truncated,
        items,
    }
}

#[derive(Deserialize)]
struct CargoLock {
    #[serde(default)]
    package: Vec<CargoLockPackage>,
}

#[derive(Deserialize)]
struct CargoLockPackage {
    name: String,
    #[serde(default)]
    version: Option<String>,
}

fn parse_cargo_lock(text: &str, relative: &str) -> Result<Vec<DependencyItem>, FamilyError> {
    let lock: CargoLock = toml::from_str(text)
        .map_err(|error| FamilyError::Failed(format!("{relative} is not TOML: {error}")))?;
    Ok(lock
        .package
        .into_iter()
        .map(|package| DependencyItem {
            name: package.name,
            version: package.version,
            kind: "locked".to_owned(),
            path: relative.to_owned(),
        })
        .collect())
}

fn parse_cargo_manifest(text: &str, relative: &str) -> Result<Vec<DependencyItem>, FamilyError> {
    let value: toml::Value = toml::from_str(text)
        .map_err(|error| FamilyError::Failed(format!("{relative} is not TOML: {error}")))?;
    let mut items = Vec::new();
    for (table, kind) in [
        ("dependencies", "direct"),
        ("dev-dependencies", "dev"),
        ("build-dependencies", "build"),
    ] {
        if let Some(dependencies) = value.get(table).and_then(toml::Value::as_table) {
            for (name, spec) in dependencies {
                items.push(DependencyItem {
                    name: name.clone(),
                    version: toml_dependency_version(spec),
                    kind: kind.to_owned(),
                    path: relative.to_owned(),
                });
            }
        }
    }
    Ok(items)
}

/// A Cargo/pyproject dependency spec: either a version string or a table with `version`.
fn toml_dependency_version(spec: &toml::Value) -> Option<String> {
    match spec {
        toml::Value::String(version) => Some(version.clone()),
        other => other
            .get("version")
            .and_then(toml::Value::as_str)
            .map(str::to_owned),
    }
}

#[derive(Deserialize)]
struct UvLock {
    #[serde(default)]
    package: Vec<UvPackage>,
}

#[derive(Deserialize)]
struct UvPackage {
    name: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    source: Option<BTreeMap<String, toml::Value>>,
}

fn parse_uv_lock(text: &str, relative: &str) -> Result<Vec<DependencyItem>, FamilyError> {
    let lock: UvLock = toml::from_str(text)
        .map_err(|error| FamilyError::Failed(format!("{relative} is not TOML: {error}")))?;
    Ok(lock
        .package
        .into_iter()
        .filter(|package| {
            !package.source.as_ref().is_some_and(|source| {
                source.contains_key("editable") || source.contains_key("virtual")
            })
        })
        .map(|package| DependencyItem {
            name: package.name,
            version: package.version,
            kind: "locked".to_owned(),
            path: relative.to_owned(),
        })
        .collect())
}

#[derive(Deserialize)]
struct PoetryLock {
    #[serde(default)]
    package: Vec<PoetryPackage>,
}

#[derive(Deserialize)]
struct PoetryPackage {
    name: String,
    #[serde(default)]
    version: Option<String>,
}

fn parse_poetry_lock(text: &str, relative: &str) -> Result<Vec<DependencyItem>, FamilyError> {
    let lock: PoetryLock = toml::from_str(text)
        .map_err(|error| FamilyError::Failed(format!("{relative} is not TOML: {error}")))?;
    Ok(lock
        .package
        .into_iter()
        .map(|package| DependencyItem {
            name: package.name,
            version: package.version,
            kind: "locked".to_owned(),
            path: relative.to_owned(),
        })
        .collect())
}

fn parse_pipfile_lock(text: &str, relative: &str) -> Result<Vec<DependencyItem>, FamilyError> {
    let value: Value = serde_json::from_str(text)
        .map_err(|error| FamilyError::Failed(format!("{relative} is not JSON: {error}")))?;
    let mut items = Vec::new();
    for (section, kind) in [("default", "locked"), ("develop", "dev")] {
        let Some(packages) = value.get(section).and_then(Value::as_object) else {
            continue;
        };
        for (name, spec) in packages {
            let version = spec
                .get("version")
                .and_then(Value::as_str)
                .map(|version| version.trim_start_matches('=').trim().to_owned())
                .filter(|version| !version.is_empty() && version != "*");
            items.push(DependencyItem {
                name: name.clone(),
                version,
                kind: kind.to_owned(),
                path: relative.to_owned(),
            });
        }
    }
    Ok(items)
}

fn parse_conda_spec(spec: &str) -> Option<(String, Option<String>)> {
    let spec = spec.trim().trim_matches(['\'', '"']);
    if spec.is_empty() || spec.starts_with('#') {
        return None;
    }
    let spec = spec.rsplit("::").next().unwrap_or(spec).trim();
    let end = spec.find(['=', '<', '>', '~', ' ']).unwrap_or(spec.len());
    let name = spec[..end].trim();
    if name.is_empty() {
        return None;
    }
    let rest = spec[end..].trim();
    let version = if rest.is_empty() {
        None
    } else {
        let cleaned = rest.trim_start_matches(['=', '>', '<', '~']).trim();
        let first = cleaned.split([',', ' ']).next().unwrap_or("").trim();
        (!first.is_empty() && first != "*").then(|| first.to_owned())
    };
    Some((name.to_owned(), version))
}

fn parse_conda_environment(text: &str, relative: &str) -> Vec<DependencyItem> {
    let mut items = Vec::new();
    let mut in_dependencies = false;
    let mut pip_indent: Option<usize> = None;
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw.len() - raw.trim_start().len();
        if indent == 0 {
            in_dependencies = trimmed == "dependencies:";
            pip_indent = None;
            continue;
        }
        if !in_dependencies {
            continue;
        }
        if matches!(trimmed, "- pip:" | "- pip") {
            pip_indent = Some(indent);
            continue;
        }
        if let Some(pip) = pip_indent {
            if indent <= pip {
                pip_indent = None;
            } else if let Some(spec) = trimmed.strip_prefix("- ") {
                if let Some((name, version)) = parse_requirement(spec) {
                    items.push(DependencyItem {
                        name,
                        version,
                        kind: "pip".to_owned(),
                        path: relative.to_owned(),
                    });
                }
                continue;
            }
        }
        if let Some(spec) = trimmed.strip_prefix("- ")
            && let Some((name, version)) = parse_conda_spec(spec)
        {
            items.push(DependencyItem {
                name,
                version,
                kind: "direct".to_owned(),
                path: relative.to_owned(),
            });
        }
    }
    items
}

#[allow(clippy::too_many_lines)] // reason: PEP 621 and Poetry dependency tables in one parser.
fn parse_pyproject(text: &str, relative: &str) -> Result<Vec<DependencyItem>, FamilyError> {
    let value: toml::Value = toml::from_str(text)
        .map_err(|error| FamilyError::Failed(format!("{relative} is not TOML: {error}")))?;
    let mut items = Vec::new();
    if let Some(dependencies) = value
        .get("project")
        .and_then(|project| project.get("dependencies"))
        .and_then(toml::Value::as_array)
    {
        for dependency in dependencies {
            if let Some((name, version)) = dependency.as_str().and_then(parse_requirement) {
                items.push(DependencyItem {
                    name,
                    version,
                    kind: "direct".to_owned(),
                    path: relative.to_owned(),
                });
            }
        }
    }
    for (table_key, kind) in [
        ("optional-dependencies", "optional"),
        ("dependency-groups", "group"),
    ] {
        let groups = value
            .get("project")
            .and_then(|project| project.get(table_key))
            .or_else(|| value.get(table_key));
        if let Some(groups) = groups.and_then(toml::Value::as_table) {
            for group in groups.values().filter_map(toml::Value::as_array) {
                for dependency in group {
                    if let Some((name, version)) = dependency.as_str().and_then(parse_requirement) {
                        items.push(DependencyItem {
                            name,
                            version,
                            kind: kind.to_owned(),
                            path: relative.to_owned(),
                        });
                    }
                }
            }
        }
    }
    // Poetry tables: `[tool.poetry.dependencies]`, `dev-dependencies` and named groups.
    if let Some(poetry) = value
        .get("tool")
        .and_then(|tool| tool.get("poetry"))
        .and_then(toml::Value::as_table)
    {
        for (table_key, kind) in [("dependencies", "direct"), ("dev-dependencies", "dev")] {
            if let Some(dependencies) = poetry.get(table_key).and_then(toml::Value::as_table) {
                for (name, spec) in dependencies {
                    if name == "python" {
                        continue;
                    }
                    items.push(DependencyItem {
                        name: name.clone(),
                        version: toml_dependency_version(spec),
                        kind: kind.to_owned(),
                        path: relative.to_owned(),
                    });
                }
            }
        }
        if let Some(groups) = poetry.get("group").and_then(toml::Value::as_table) {
            for group in groups.values() {
                if let Some(dependencies) =
                    group.get("dependencies").and_then(toml::Value::as_table)
                {
                    for (name, spec) in dependencies {
                        items.push(DependencyItem {
                            name: name.clone(),
                            version: toml_dependency_version(spec),
                            kind: "group".to_owned(),
                            path: relative.to_owned(),
                        });
                    }
                }
            }
        }
    }
    Ok(items)
}

fn parse_requirements(text: &str, relative: &str) -> Vec<DependencyItem> {
    text.lines()
        .filter_map(parse_requirement)
        .map(|(name, version)| DependencyItem {
            name,
            version,
            kind: "requirement".to_owned(),
            path: relative.to_owned(),
        })
        .collect()
}

/// Parse a `PEP 508` requirement string into `(name, version/constraint)`.
fn parse_requirement(text: &str) -> Option<(String, Option<String>)> {
    let main = text
        .split('#')
        .next()
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    if main.is_empty() || main.starts_with('-') {
        return None;
    }
    let mut end = main.len();
    for (index, character) in main.char_indices() {
        if matches!(character, '[' | '<' | '>' | '=' | '!' | '~' | ' ' | '\t') {
            end = index;
            break;
        }
    }
    let name = main[..end].trim();
    if name.is_empty() {
        return None;
    }
    let rest = main[end..].trim();
    let rest = if let Some(after_bracket) = rest.strip_prefix('[') {
        after_bracket
            .split_once(']')
            .map_or("", |(_, after)| after.trim())
    } else {
        rest
    };
    let version = if rest.is_empty() {
        None
    } else {
        let cleaned = rest.trim_start_matches(['=', '!', '>', '<', '~']).trim();
        let first = cleaned.split(',').next().unwrap_or(cleaned).trim();
        (!first.is_empty()).then(|| first.to_owned())
    };
    Some((name.to_owned(), version))
}

fn parse_package_lock(text: &str, relative: &str) -> Result<Vec<DependencyItem>, FamilyError> {
    let value: Value = serde_json::from_str(text)
        .map_err(|error| FamilyError::Failed(format!("{relative} is not JSON: {error}")))?;
    let mut items = Vec::new();
    if let Some(packages) = value.get("packages").and_then(Value::as_object) {
        for (path, package) in packages {
            if path.is_empty() {
                continue;
            }
            let name = package
                .get("name")
                .and_then(Value::as_str)
                .map_or_else(|| package_name_from_lock_path(path), str::to_owned);
            if name.is_empty() {
                continue;
            }
            items.push(DependencyItem {
                name,
                version: package
                    .get("version")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                kind: "locked".to_owned(),
                path: relative.to_owned(),
            });
        }
    } else if let Some(dependencies) = value.get("dependencies").and_then(Value::as_object) {
        for (name, package) in dependencies {
            items.push(DependencyItem {
                name: name.clone(),
                version: package
                    .get("version")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                kind: "locked".to_owned(),
                path: relative.to_owned(),
            });
        }
    }
    Ok(items)
}

fn parse_package_json(text: &str, relative: &str) -> Result<Vec<DependencyItem>, FamilyError> {
    let value: Value = serde_json::from_str(text)
        .map_err(|error| FamilyError::Failed(format!("{relative} is not JSON: {error}")))?;
    let mut items = Vec::new();
    for (field, kind) in [
        ("dependencies", "direct"),
        ("devDependencies", "dev"),
        ("peerDependencies", "peer"),
        ("optionalDependencies", "optional"),
    ] {
        if let Some(dependencies) = value.get(field).and_then(Value::as_object) {
            for (name, version) in dependencies {
                items.push(DependencyItem {
                    name: name.clone(),
                    version: version.as_str().map(str::to_owned),
                    kind: kind.to_owned(),
                    path: relative.to_owned(),
                });
            }
        }
    }
    Ok(items)
}

/// Bun's text lockfile embeds `["pkg@1.2.3", ...]` package entries; extract those identities.
fn parse_bun_lock(text: &str, relative: &str) -> Vec<DependencyItem> {
    let Ok(regex) = regex::Regex::new(r#""(@?[^"\s]+?)@(\d[^"\s]*?)""#) else {
        return Vec::new();
    };
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut items = Vec::new();
    for captures in regex.captures_iter(text) {
        let name = captures[1].to_owned();
        let version = captures[2].to_owned();
        if seen.insert((name.clone(), version.clone())) {
            items.push(DependencyItem {
                name,
                version: Some(version),
                kind: "locked".to_owned(),
                path: relative.to_owned(),
            });
        }
    }
    items
}

fn yarn_header_name(line: &str) -> Option<String> {
    let first = line
        .trim()
        .trim_end_matches(':')
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches('"');
    if first.is_empty() {
        return None;
    }
    let at = if let Some(rest) = first.strip_prefix('@') {
        rest.find('@').map(|index| index + 1)
    } else {
        first.find('@')
    }?;
    let name = first[..at].trim();
    (!name.is_empty()).then(|| name.to_owned())
}

fn parse_yarn_lock(text: &str, relative: &str) -> Vec<DependencyItem> {
    let mut items = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            current = yarn_header_name(line);
            continue;
        }
        let trimmed = line.trim();
        let version = trimmed
            .strip_prefix("version ")
            .map(|rest| rest.trim().trim_matches('"'))
            .or_else(|| {
                trimmed
                    .strip_prefix("version:")
                    .map(|rest| rest.trim().trim_matches('"'))
            });
        if let Some(version) = version
            && let Some(name) = current.take()
            && seen.insert((name.clone(), version.to_owned()))
        {
            items.push(DependencyItem {
                name,
                version: Some(version.to_owned()),
                kind: "locked".to_owned(),
                path: relative.to_owned(),
            });
        }
    }
    items
}

fn parse_pnpm_lock(text: &str, relative: &str) -> Vec<DependencyItem> {
    let mut items = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut in_packages = false;
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = raw.len() - raw.trim_start().len();
        if indent == 0 {
            in_packages = trimmed == "packages:";
            continue;
        }
        if !in_packages || indent != 2 {
            continue;
        }
        let Some(key) = trimmed.strip_suffix(':') else {
            continue;
        };
        let key = key.trim().trim_matches(['\'', '"']);
        let key = key.trim_start_matches('/');
        let key = key.split('(').next().unwrap_or(key);
        let Some((name, version)) = key.rsplit_once('@') else {
            continue;
        };
        if name.is_empty()
            || !version
                .chars()
                .next()
                .is_some_and(|character| character.is_ascii_digit())
        {
            continue;
        }
        if seen.insert((name.to_owned(), version.to_owned())) {
            items.push(DependencyItem {
                name: name.to_owned(),
                version: Some(version.to_owned()),
                kind: "locked".to_owned(),
                path: relative.to_owned(),
            });
        }
    }
    items
}

fn package_name_from_lock_path(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    trimmed
        .rsplit_once("node_modules/")
        .map_or(trimmed, |(_, name)| name)
        .to_owned()
}

fn parse_go_mod(text: &str, relative: &str) -> Vec<DependencyItem> {
    let mut items = Vec::new();
    let mut in_require = false;
    for raw in text.lines() {
        let indirect = raw.contains("// indirect");
        let line = raw.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("require") {
            let rest = line.trim_start_matches("require").trim();
            if rest == "(" {
                in_require = true;
                continue;
            }
            if !rest.is_empty() {
                push_go_require(rest, indirect, relative, &mut items);
            }
            continue;
        }
        if in_require {
            if line == ")" {
                in_require = false;
                continue;
            }
            push_go_require(line, indirect, relative, &mut items);
        }
    }
    items
}

fn push_go_require(line: &str, indirect: bool, relative: &str, items: &mut Vec<DependencyItem>) {
    let mut tokens = line.split_whitespace();
    let Some(name) = tokens.next() else {
        return;
    };
    let version = tokens.next().map(str::to_owned);
    items.push(DependencyItem {
        name: name.to_owned(),
        version,
        kind: if indirect { "indirect" } else { "direct" }.to_owned(),
        path: relative.to_owned(),
    });
}

fn xml_tag(block: &str, tag: &str) -> Option<String> {
    let start_tag = format!("<{tag}>");
    let end_tag = format!("</{tag}>");
    let start = block.find(&start_tag)? + start_tag.len();
    let end = block[start..].find(&end_tag)? + start;
    let value = block[start..end].trim();
    (!value.is_empty()).then(|| value.to_owned())
}

fn xml_attr(tag: &str, attr: &str) -> Option<String> {
    let regex = regex::Regex::new(&format!(r#"(?i)\b{attr}\s*=\s*["']([^"']+)["']"#)).ok()?;
    regex.captures(tag).map(|captures| captures[1].to_owned())
}

fn parse_pom_xml(text: &str, relative: &str) -> Vec<DependencyItem> {
    let Ok(regex) = regex::Regex::new(r"(?s)<dependency>(.*?)</dependency>") else {
        return Vec::new();
    };
    let mut items = Vec::new();
    for captures in regex.captures_iter(text) {
        let block = &captures[1];
        let Some(artifact) = xml_tag(block, "artifactId") else {
            continue;
        };
        let name = match xml_tag(block, "groupId") {
            Some(group) => format!("{group}:{artifact}"),
            None => artifact,
        };
        let kind = xml_tag(block, "scope")
            .map_or_else(|| "direct".to_owned(), |scope| scope.to_ascii_lowercase());
        items.push(DependencyItem {
            name,
            version: xml_tag(block, "version"),
            kind,
            path: relative.to_owned(),
        });
    }
    items
}

fn parse_gradle(text: &str, relative: &str) -> Vec<DependencyItem> {
    let Ok(regex) = regex::Regex::new(
        r#"(?m)^\s*(implementation|api|compileOnly|runtimeOnly|testImplementation|testRuntimeOnly|compile|annotationProcessor|kapt)\s*\(?\s*["']([^"':\s]+):([^"':\s]+):([^"'\s)]+)["']"#,
    ) else {
        return Vec::new();
    };
    let mut items = Vec::new();
    for captures in regex.captures_iter(text) {
        let configuration = &captures[1];
        items.push(DependencyItem {
            name: format!("{}:{}", &captures[2], &captures[3]),
            version: Some(captures[4].to_owned()),
            kind: if configuration.to_ascii_lowercase().contains("test") {
                "test".to_owned()
            } else {
                "direct".to_owned()
            },
            path: relative.to_owned(),
        });
    }
    items
}

fn parse_dotnet_lock(text: &str, relative: &str) -> Result<Vec<DependencyItem>, FamilyError> {
    let value: Value = serde_json::from_str(text)
        .map_err(|error| FamilyError::Failed(format!("{relative} is not JSON: {error}")))?;
    let dependencies = value
        .get("dependencies")
        .and_then(Value::as_object)
        .ok_or_else(|| FamilyError::Failed(format!("{relative} has no dependencies object")))?;
    let mut items = Vec::new();
    for packages in dependencies.values().filter_map(Value::as_object) {
        for (name, package) in packages {
            let kind = package
                .get("type")
                .and_then(Value::as_str)
                .map_or_else(|| "locked".to_owned(), str::to_ascii_lowercase);
            items.push(DependencyItem {
                name: name.clone(),
                version: package
                    .get("resolved")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                kind,
                path: relative.to_owned(),
            });
        }
    }
    Ok(items)
}

fn parse_packages_config(text: &str, relative: &str) -> Vec<DependencyItem> {
    let Ok(regex) = regex::Regex::new(r"(?i)<package\b([^>]*)>") else {
        return Vec::new();
    };
    let mut items = Vec::new();
    for captures in regex.captures_iter(text) {
        let attributes = &captures[1];
        let Some(name) = xml_attr(attributes, "id") else {
            continue;
        };
        items.push(DependencyItem {
            name,
            version: xml_attr(attributes, "version"),
            kind: "direct".to_owned(),
            path: relative.to_owned(),
        });
    }
    items
}

fn parse_composer_lock(text: &str, relative: &str) -> Result<Vec<DependencyItem>, FamilyError> {
    let value: Value = serde_json::from_str(text)
        .map_err(|error| FamilyError::Failed(format!("{relative} is not JSON: {error}")))?;
    let mut items = Vec::new();
    for (section, kind) in [("packages", "locked"), ("packages-dev", "dev")] {
        let Some(packages) = value.get(section).and_then(Value::as_array) else {
            continue;
        };
        for package in packages {
            let Some(name) = package.get("name").and_then(Value::as_str) else {
                continue;
            };
            items.push(DependencyItem {
                name: name.to_owned(),
                version: package
                    .get("version")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                kind: kind.to_owned(),
                path: relative.to_owned(),
            });
        }
    }
    Ok(items)
}

fn parse_gemfile_lock(text: &str, relative: &str) -> Vec<DependencyItem> {
    let Ok(regex) = regex::Regex::new(r"^    ([A-Za-z0-9_.\-]+) \(([^)]+)\)$") else {
        return Vec::new();
    };
    let mut items = Vec::new();
    let mut in_specs = false;
    for line in text.lines() {
        if line.starts_with("  specs:") {
            in_specs = true;
            continue;
        }
        if in_specs && !line.starts_with(' ') {
            in_specs = false;
        }
        if !in_specs {
            continue;
        }
        if let Some(captures) = regex.captures(line) {
            items.push(DependencyItem {
                name: captures[1].to_owned(),
                version: Some(captures[2].to_owned()),
                kind: "locked".to_owned(),
                path: relative.to_owned(),
            });
        }
    }
    items
}

// ── quality and hunts ──────────────────────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)] // reason: one family dispatcher over the run context.
async fn run_quality(
    tools: &Tools,
    ecosystem: AnalyzeEcosystem,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
    scope: &AnalyzeScope,
) -> Result<FamilyRun, security::Verdict> {
    match ecosystem {
        AnalyzeEcosystem::Rust => {
            run_clippy(
                tools, dir, source, target_dir, deadline, cancel, false, scope,
            )
            .await
        }
        AnalyzeEcosystem::Python => {
            run_ruff(tools, dir, source, target_dir, deadline, cancel, false).await
        }
        AnalyzeEcosystem::JavaScript | AnalyzeEcosystem::TypeScript => {
            run_eslint(tools, dir, source, target_dir, deadline, cancel).await
        }
        AnalyzeEcosystem::Go => run_go_vet(tools, dir, source, target_dir, deadline, cancel).await,
        AnalyzeEcosystem::Java => {
            run_google_java_format(tools, dir, source, target_dir, deadline, cancel).await
        }
        AnalyzeEcosystem::CSharp => {
            run_dotnet_format(tools, dir, source, target_dir, deadline, cancel).await
        }
        other => Ok(FamilyRun::unsupported(format!(
            "analyze family quality is not supported for {} trees: {}",
            other.display(),
            other.unsupported_detail(AnalyzeFamily::Quality)
        ))),
    }
}

#[allow(clippy::too_many_arguments)] // reason: one family dispatcher over the run context.
async fn run_hunts(
    tools: &Tools,
    ecosystem: AnalyzeEcosystem,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
    scope: &AnalyzeScope,
) -> Result<FamilyRun, security::Verdict> {
    match ecosystem {
        AnalyzeEcosystem::Rust => {
            run_clippy(
                tools, dir, source, target_dir, deadline, cancel, true, scope,
            )
            .await
        }
        AnalyzeEcosystem::Python => {
            run_ruff(tools, dir, source, target_dir, deadline, cancel, true).await
        }
        other => {
            let Some(language) = other.semgrep_language() else {
                return Ok(FamilyRun::unsupported(format!(
                    "analyze family hunts is not supported for {} trees: no semgrep ruleset",
                    other.display()
                )));
            };
            run_semgrep(tools, language, dir, source, target_dir, deadline, cancel).await
        }
    }
}

fn tool_missing_reason(tool: &str, ecosystem: AnalyzeEcosystem, family: &str) -> String {
    format!(
        "the runner image carries no {tool} binary; cannot run the {family} family for {} trees",
        ecosystem.display()
    )
}

/// The most scoped Rust crate manifests clippy will run for one analyze family.
const MAX_SCOPED_CLIPPY_CRATES: usize = 64;

/// One Rust crate selected by the requested path scope.
struct ScopedRustTarget {
    manifest: String,
    package: String,
}

impl ScopedRustTarget {
    fn crate_dir(&self) -> &str {
        self.manifest
            .strip_suffix("Cargo.toml")
            .map_or("", |dir| dir.trim_end_matches('/'))
    }
}

/// The Rust crates selected inside a path scope, plus whether the manifest walk hit its cap.
struct ScopedRustTargets {
    targets: Vec<ScopedRustTarget>,
    walk_truncated: bool,
}

/// Resolve the Rust crate manifests inside the requested path scope, or why clippy must be
/// skipped.
///
/// Only manifests whose directory lies inside `path_prefix` are ever selected; a scope that
/// selects no crate (for example a non-Rust subdirectory of a Rust workspace), or carries file
/// globs cargo clippy cannot honour, skips the family with a reason naming the scope.
fn scoped_clippy_targets(
    dir: &Path,
    scope: &AnalyzeScope,
    family: &str,
) -> Result<ScopedRustTargets, (String, FamilyScopeSkip)> {
    let described = scope_description(scope);
    let skip = |detail: String| -> (String, FamilyScopeSkip) {
        let reason = format!(
            "clippy skipped by scope: {described}: {detail}; {family} did not run and Rust \
             targets outside the requested scope were not compiled or scanned"
        );
        let skipped = FamilyScopeSkip {
            what: format!("Rust targets outside the requested scope ({described})"),
            reason: reason.clone(),
        };
        (reason, skipped)
    };
    if !scope.languages.is_empty()
        && !scope
            .languages
            .iter()
            .any(|language| canonical_analyze_language(language) == Some("rust"))
    {
        return Err(skip("the scope languages exclude Rust".to_owned()));
    }
    if !scope.include.is_empty() || !scope.exclude.is_empty() {
        return Err(skip(
            "cargo clippy cannot apply include/exclude file globs".to_owned(),
        ));
    }
    let Some(prefix) = scope.path_prefix.as_deref() else {
        return Err(skip(
            "no path_prefix selects Rust crate manifests".to_owned(),
        ));
    };
    let prefix = prefix.trim_end_matches('/');
    let (files, walk_truncated) = collect_source_files(dir, MAX_ANALYSIS_WALK_FILES);
    let mut targets = Vec::new();
    for path in files {
        if path != "Cargo.toml" && !path.ends_with("/Cargo.toml") {
            continue;
        }
        let crate_dir = path
            .strip_suffix("Cargo.toml")
            .map_or("", |dir| dir.trim_end_matches('/'));
        if !(crate_dir == prefix || crate_dir.starts_with(&format!("{prefix}/"))) {
            continue;
        }
        let text = match std::fs::read_to_string(dir.join(&path)) {
            Ok(text) => text,
            Err(error) => return Err(skip(format!("cannot read {path}: {error}"))),
        };
        let manifest: toml::Value = match toml::from_str(&text) {
            Ok(value) => value,
            Err(error) => return Err(skip(format!("cannot parse {path}: {error}"))),
        };
        let Some(name) = manifest
            .get("package")
            .and_then(|package| package.get("name"))
            .and_then(toml::Value::as_str)
        else {
            continue;
        };
        targets.push(ScopedRustTarget {
            manifest: path,
            package: name.to_owned(),
        });
    }
    if targets.is_empty() {
        let detail = if walk_truncated {
            format!(
                "no Rust crate manifest (Cargo.toml with [package]) was found inside path_prefix \
                 `{prefix}` within the {MAX_ANALYSIS_WALK_FILES}-file walk cap (walk truncated; \
                 crates beyond the cap were not selected)"
            )
        } else {
            format!(
                "no Rust crate manifest (Cargo.toml with [package]) lies inside path_prefix \
                 `{prefix}`"
            )
        };
        return Err(skip(detail));
    }
    if targets.len() > MAX_SCOPED_CLIPPY_CRATES {
        return Err(skip(format!(
            "the scope selects {} Rust crates, over the supported {MAX_SCOPED_CLIPPY_CRATES}",
            targets.len()
        )));
    }
    Ok(ScopedRustTargets {
        targets,
        walk_truncated,
    })
}

/// Map a scoped crate's clippy finding path back to the tree-root-relative path, so the scope
/// filter and the report use one path space.
fn scoped_clippy_finding_path(path: &str, crate_dir: &str) -> String {
    if crate_dir.is_empty()
        || Path::new(path).is_absolute()
        || path == crate_dir
        || path.starts_with(&format!("{crate_dir}/"))
    {
        return path.to_owned();
    }
    format!("{crate_dir}/{}", path.trim_start_matches("./"))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // reason: one clippy runner shared by quality and hunts.
async fn run_clippy(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
    hunts: bool,
    scope: &AnalyzeScope,
) -> Result<FamilyRun, security::Verdict> {
    let family = if hunts { "hunts" } else { "quality" };
    // Scoping gates clippy when any path restriction (path_prefix, include or exclude) is set;
    // a scope with none of them (no scope, or a languages-only filter) keeps the whole-workspace
    // invocation as before.
    let path_prefix_set = scope.path_prefix.as_deref().is_some_and(|prefix| {
        let trimmed = prefix.trim_matches('/');
        !trimmed.is_empty() && trimmed != "."
    });
    let path_scope = path_prefix_set || !scope.include.is_empty() || !scope.exclude.is_empty();
    let scoped_targets = if path_scope {
        match scoped_clippy_targets(dir, scope, family) {
            Ok(selection) => Some(selection),
            Err((reason, skipped)) => {
                return Ok(FamilyRun {
                    status: FamilyStatus::Degraded,
                    reason: Some(reason.clone()),
                    findings: None,
                    structure: None,
                    complexity: None,
                    duplication: None,
                    dependencies: None,
                    documentation: None,
                    design: None,
                    tests: None,
                    data_architecture: None,
                    artifact: None,
                    scope_applied: Some(true),
                    scope_note: Some(reason),
                    scope_skipped: vec![skipped],
                });
            }
        }
    } else {
        None
    };
    if !security::tool_available(tools.cargo) {
        return Ok(FamilyRun::unsupported(tool_missing_reason(
            "cargo",
            AnalyzeEcosystem::Rust,
            family,
        )));
    }
    let base = [
        "clippy",
        "--message-format=json",
        "--all-targets",
        "--locked",
    ];
    let security_lints = [
        "--",
        "-W",
        "clippy::correctness",
        "-W",
        "clippy::suspicious",
        "-W",
        "clippy::unwrap_used",
        "-W",
        "clippy::expect_used",
        "-W",
        "clippy::panic",
        "-W",
        "clippy::indexing_slicing",
        "-W",
        "clippy::arithmetic_side_effects",
    ];
    let name = if hunts {
        "analysis"
    } else {
        "analysis:quality"
    };
    let Some(selection) = scoped_targets else {
        let args: Vec<&str> = if hunts {
            base.iter().chain(security_lints.iter()).copied().collect()
        } else {
            base.to_vec()
        };
        let started = Instant::now();
        let outcome =
            security::run_tool(tools.cargo, &args, dir, target_dir, &[], deadline, cancel).await;
        return finish_findings_run(
            source,
            name,
            outcome,
            security::parse_clippy,
            &[Some(0)],
            dir,
            started,
        );
    };
    let targets = selection.targets;
    let walk_truncated = selection.walk_truncated;
    let filter = match ScopeFilter::from_scope(scope) {
        Ok(filter) => filter,
        Err(reason) => return Ok(FamilyRun::failed(format!("analyze scope: {reason}"))),
    };
    let packages: Vec<&str> = targets
        .iter()
        .map(|target| target.package.as_str())
        .collect();
    let selected = packages.join(", ");
    let mut note = format!(
        "scope applied: {}; clippy ran only for Rust package(s) inside the scope: {selected}; \
         Rust targets outside the requested scope were not compiled or scanned",
        scope_description(scope)
    );
    let mut skip_reason = format!(
        "not compiled or scanned; clippy ran only for {selected} inside the requested scope"
    );
    if walk_truncated {
        let cap_note = format!(
            "; the scope manifest walk hit the {MAX_ANALYSIS_WALK_FILES}-file cap, so Rust \
             crates beyond the cap were not selected"
        );
        note.push_str(&cap_note);
        skip_reason.push_str(&cap_note);
    }
    let skipped = FamilyScopeSkip {
        what: format!(
            "Rust targets outside the requested scope ({})",
            scope_description(scope)
        ),
        reason: skip_reason,
    };
    let mut items: Vec<Finding> = Vec::new();
    let mut in_scope_count: usize = 0;
    let mut truncated = false;
    let mut outside_findings: usize = 0;
    let mut completed: Vec<&str> = Vec::new();
    for target in &targets {
        let mut args: Vec<&str> = base.to_vec();
        args.push("--manifest-path");
        args.push(target.manifest.as_str());
        if hunts {
            args.extend(security_lints.iter().copied());
        }
        let started = Instant::now();
        let outcome =
            security::run_tool(tools.cargo, &args, dir, target_dir, &[], deadline, cancel).await;
        let mut run = finish_findings_run(
            source,
            name,
            outcome,
            security::parse_clippy,
            &[Some(0)],
            dir,
            started,
        )?;
        if run.status != FamilyStatus::Ran {
            let completed_desc = if completed.is_empty() {
                "none".to_owned()
            } else {
                completed.join(", ")
            };
            let partial_note = format!(
                "scope applied: {}; clippy ran for completed package(s): {completed_desc}, then \
                 failed for package `{}`; Rust targets outside the requested scope were not \
                 compiled or scanned",
                scope_description(scope),
                target.package
            );
            let partial_skip = FamilyScopeSkip {
                what: format!(
                    "Rust targets outside the requested scope ({})",
                    scope_description(scope)
                ),
                reason: format!(
                    "not compiled or scanned; clippy was limited to the selected Rust package(s) \
                     inside the requested scope and stopped at failing package `{}`",
                    target.package
                ),
            };
            run.scope_applied = Some(true);
            run.scope_note = Some(partial_note);
            run.scope_skipped = vec![partial_skip];
            return Ok(run);
        }
        completed.push(target.package.as_str());
        if let Some(findings) = run.findings.take() {
            truncated |= findings.truncated || findings.count > findings.items.len();
            let crate_dir = target.crate_dir();
            for mut item in findings.items {
                if let Some(path) = item.path.as_mut() {
                    *path = scoped_clippy_finding_path(path, crate_dir);
                    if !filter.in_scope(path) {
                        outside_findings += 1;
                        continue;
                    }
                }
                in_scope_count += 1;
                items.push(item);
            }
        }
    }
    if items.len() > MAX_FINDING_ITEMS {
        truncated = true;
        items.truncate(MAX_FINDING_ITEMS);
    }
    let mut skips = vec![skipped];
    if outside_findings > 0 {
        let reason = format!(
            "omitted from findings: {outside_findings} Rust diagnostic(s) fell outside the \
             requested scope"
        );
        skips.push(FamilyScopeSkip {
            what: "Rust diagnostics outside the requested scope".to_owned(),
            reason,
        });
    }
    Ok(FamilyRun {
        status: FamilyStatus::Ran,
        reason: None,
        findings: Some(Findings {
            count: in_scope_count.max(items.len()),
            truncated,
            items,
        }),
        structure: None,
        complexity: None,
        duplication: None,
        dependencies: None,
        documentation: None,
        design: None,
        tests: None,
        data_architecture: None,
        artifact: None,
        scope_applied: Some(true),
        scope_note: Some(note),
        scope_skipped: skips,
    })
}

async fn run_ruff(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
    hunts: bool,
) -> Result<FamilyRun, security::Verdict> {
    if !security::tool_available(tools.ruff) {
        return Ok(FamilyRun::unsupported(tool_missing_reason(
            "ruff",
            AnalyzeEcosystem::Python,
            if hunts { "hunts" } else { "quality" },
        )));
    }
    let args: &[&str] = if hunts {
        &[
            "check",
            "--isolated",
            "--select",
            "S",
            "--output-format",
            "json",
            "--no-cache",
            ".",
        ]
    } else {
        &[
            "check",
            "--isolated",
            "--output-format",
            "json",
            "--no-cache",
            ".",
        ]
    };
    let started = Instant::now();
    let outcome = security::run_tool(
        tools.ruff,
        args,
        dir,
        target_dir,
        &security::python_env(),
        deadline,
        cancel,
    )
    .await;
    let name = if hunts {
        "analysis"
    } else {
        "analysis:quality"
    };
    finish_findings_run(
        source,
        name,
        outcome,
        security::parse_ruff,
        &[Some(0), Some(1)],
        dir,
        started,
    )
}

async fn run_eslint(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<FamilyRun, security::Verdict> {
    // Prefer the image's global eslint; fall back to a repository's installed binary when the
    // image binary is absent (the tree's node_modules/.bin is also on the child's PATH).
    let local = dir.join("node_modules").join(".bin").join("eslint");
    let local_program = local.to_string_lossy().into_owned();
    let program = if security::tool_available(tools.eslint) {
        tools.eslint
    } else if local.is_file() {
        local_program.as_str()
    } else {
        return Ok(FamilyRun::unsupported(tool_missing_reason(
            "eslint",
            AnalyzeEcosystem::JavaScript,
            "quality",
        )));
    };
    let started = Instant::now();
    let outcome = security::run_tool(
        program,
        &["--format", "json", "."],
        dir,
        target_dir,
        &[("HOME", "/tmp")],
        deadline,
        cancel,
    )
    .await;
    finish_findings_run(
        source,
        "analysis:quality",
        outcome,
        parse_eslint,
        &[Some(0), Some(1)],
        dir,
        started,
    )
}

async fn run_go_vet(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<FamilyRun, security::Verdict> {
    if !security::tool_available(tools.go) {
        return Ok(FamilyRun::unsupported(tool_missing_reason(
            "go",
            AnalyzeEcosystem::Go,
            "quality",
        )));
    }
    let outcome = security::run_tool(
        tools.go,
        &["vet", "./..."],
        dir,
        target_dir,
        &[
            ("HOME", "/tmp"),
            ("GOCACHE", "/tmp/go-cache"),
            ("GOPATH", "/tmp/go"),
        ],
        deadline,
        cancel,
    )
    .await;
    let _ = source;
    finish_go_vet(outcome, dir)
}

async fn run_semgrep(
    tools: &Tools,
    language: &str,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<FamilyRun, security::Verdict> {
    let rules = Path::new(tools.semgrep_rules).join(language);
    if !rules.is_dir() {
        return Ok(FamilyRun::unsupported(format!(
            "analyze has no analyzer for this tree: the runner image carries no {} semgrep rules",
            security::language_display(language)
        )));
    }
    if !security::tool_available(tools.semgrep) {
        return Ok(FamilyRun::unsupported(tool_missing_reason(
            "semgrep",
            AnalyzeEcosystem::Unknown,
            "hunts",
        )));
    }
    let started = Instant::now();
    let rules = rules.to_string_lossy().into_owned();
    let outcome = security::run_tool(
        tools.semgrep,
        &[
            "scan",
            "--config",
            rules.as_str(),
            "--json",
            "--metrics=off",
            "--disable-version-check",
            "--quiet",
            "--timeout",
            "60",
            ".",
        ],
        dir,
        target_dir,
        &[("HOME", "/tmp"), ("SEMGREP_SEND_METRICS", "off")],
        deadline,
        cancel,
    )
    .await;
    match outcome {
        ToolRun::TimedOut(text) => Err(security::Verdict::TimedOut(text)),
        ToolRun::Cancelled(text) => Err(security::Verdict::Cancelled(text)),
        ToolRun::CouldNotStart(error) => Ok(FamilyRun::unsupported(format!(
            "semgrep could not start: {error}"
        ))),
        outcome @ ToolRun::Exited(_) => {
            let check = security::classify_semgrep(source, outcome, started);
            let mut findings = check.findings.clone().map(|mut findings| {
                for item in &mut findings.items {
                    if let Some(path) = item.path.as_mut() {
                        *path = normalise_path(path, dir);
                    }
                }
                findings
            });
            let status = match check.status {
                CheckStatus::Passed => FamilyStatus::Ran,
                CheckStatus::Failed => FamilyStatus::Failed,
                CheckStatus::Unavailable => FamilyStatus::Unsupported,
            };
            let reason = check.reason.clone().or_else(|| check.output_tail.clone());
            if status != FamilyStatus::Ran {
                findings = None;
            }
            Ok(FamilyRun {
                status,
                reason,
                findings,
                structure: None,
                complexity: None,
                duplication: None,
                dependencies: None,
                documentation: None,
                design: None,
                tests: None,
                data_architecture: None,
                artifact: None,
                scope_applied: None,
                scope_note: None,
                scope_skipped: Vec::new(),
            })
        }
    }
}

fn finish_findings_run(
    source: Option<&str>,
    name: &str,
    outcome: ToolRun,
    parse: fn(&str) -> Result<Vec<Finding>, String>,
    ran_codes: &[Option<i32>],
    dir: &Path,
    started: Instant,
) -> Result<FamilyRun, security::Verdict> {
    match outcome {
        ToolRun::TimedOut(text) => Err(security::Verdict::TimedOut(text)),
        ToolRun::Cancelled(text) => Err(security::Verdict::Cancelled(text)),
        ToolRun::CouldNotStart(error) => Ok(FamilyRun::unsupported(format!(
            "{name} could not start: {error}"
        ))),
        outcome @ ToolRun::Exited(_) => {
            let mut check =
                security::classify_report(source, name, outcome, parse, ran_codes, started);
            if let Some(findings) = check.findings.as_mut() {
                for item in &mut findings.items {
                    if let Some(path) = item.path.as_mut() {
                        *path = normalise_path(path, dir);
                    }
                }
            }
            let status = match check.status {
                CheckStatus::Passed => FamilyStatus::Ran,
                CheckStatus::Failed => FamilyStatus::Failed,
                CheckStatus::Unavailable => FamilyStatus::Unsupported,
            };
            let reason = check.reason.clone().or_else(|| check.output_tail.clone());
            let findings = if status == FamilyStatus::Ran {
                check.findings.clone()
            } else {
                None
            };
            // A failed family's reason should always carry the actionable line.
            let reason = reason.or_else(|| {
                (status != FamilyStatus::Ran).then(|| format!("{name} did not produce a report"))
            });
            Ok(FamilyRun {
                status,
                reason,
                findings,
                structure: None,
                complexity: None,
                duplication: None,
                dependencies: None,
                documentation: None,
                design: None,
                tests: None,
                data_architecture: None,
                artifact: None,
                scope_applied: None,
                scope_note: None,
                scope_skipped: Vec::new(),
            })
        }
    }
}

fn finish_go_vet(outcome: ToolRun, dir: &Path) -> Result<FamilyRun, security::Verdict> {
    match outcome {
        ToolRun::TimedOut(text) => Err(security::Verdict::TimedOut(text)),
        ToolRun::Cancelled(text) => Err(security::Verdict::Cancelled(text)),
        ToolRun::CouldNotStart(error) => Ok(FamilyRun::unsupported(format!(
            "go vet could not start: {error}"
        ))),
        ToolRun::Exited(outcome) => {
            let code = match outcome.stop {
                Stop::Exited { code, .. } => code,
                Stop::TimedOut | Stop::Cancelled => {
                    unreachable!("run_tool maps those stops to separate variants")
                }
            };
            if !matches!(code, Some(0 | 1)) {
                return Ok(FamilyRun::failed(format!(
                    "go vet exited {}: {}",
                    code.map_or_else(|| "by signal".to_owned(), |code| code.to_string()),
                    security::first_line(&outcome.tail)
                )));
            }
            let text = if outcome.stdout.trim().is_empty() {
                outcome.tail.clone()
            } else {
                outcome.stdout.clone()
            };
            let mut findings = Findings::bounded(parse_go_vet(&text));
            findings.truncated |= outcome.truncated;
            if code == Some(1) && findings.count == 0 && !text.trim().is_empty() {
                return Ok(FamilyRun::failed(format!(
                    "go vet exited 1 but produced no parseable diagnostics: {}",
                    security::first_line(&text)
                )));
            }
            for item in &mut findings.items {
                if let Some(path) = item.path.as_mut() {
                    *path = normalise_path(path, dir);
                }
            }
            Ok(FamilyRun {
                status: FamilyStatus::Ran,
                reason: None,
                findings: Some(findings),
                structure: None,
                complexity: None,
                duplication: None,
                dependencies: None,
                documentation: None,
                design: None,
                tests: None,
                data_architecture: None,
                artifact: None,
                scope_applied: None,
                scope_note: None,
                scope_skipped: Vec::new(),
            })
        }
    }
}

fn csharp_quality_env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("HOME", "/tmp"),
        ("DOTNET_CLI_HOME", "/tmp"),
        ("NUGET_PACKAGES", "/tmp/nuget"),
        ("DOTNET_CLI_TELEMETRY_OPTOUT", "1"),
        ("DOTNET_SKIP_FIRST_TIME_EXPERIENCE", "1"),
    ]
}

async fn run_google_java_format(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<FamilyRun, security::Verdict> {
    if !security::tool_available(tools.google_java_format) {
        return Ok(FamilyRun::unsupported(tool_missing_reason(
            "google-java-format",
            AnalyzeEcosystem::Java,
            "quality",
        )));
    }
    let mut args: Vec<String> = vec!["--dry-run".to_owned(), "--set-exit-if-changed".to_owned()];
    args.extend(crate::runner::java_source_files(dir));
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let outcome = security::run_tool(
        tools.google_java_format,
        &arg_refs,
        dir,
        target_dir,
        &[("HOME", "/tmp")],
        deadline,
        cancel,
    )
    .await;
    let _ = source;
    match outcome {
        ToolRun::TimedOut(text) => Err(security::Verdict::TimedOut(text)),
        ToolRun::Cancelled(text) => Err(security::Verdict::Cancelled(text)),
        ToolRun::CouldNotStart(error) => Ok(FamilyRun::unsupported(format!(
            "google-java-format could not start: {error}"
        ))),
        ToolRun::Exited(outcome) => {
            let code = match outcome.stop {
                Stop::Exited { code, .. } => code,
                Stop::TimedOut | Stop::Cancelled => {
                    unreachable!("run_tool maps those stops to separate variants")
                }
            };
            if !matches!(code, Some(0 | 1)) {
                return Ok(FamilyRun::failed(format!(
                    "google-java-format exited {}: {}",
                    code.map_or_else(|| "by signal".to_owned(), |code| code.to_string()),
                    security::first_line(&outcome.tail)
                )));
            }
            let text = if outcome.stdout.trim().is_empty() {
                outcome.tail.as_str()
            } else {
                outcome.stdout.as_str()
            };
            let mut findings = Findings::bounded(parse_google_java_format(text));
            findings.truncated |= outcome.truncated;
            if code == Some(1) && findings.count == 0 && !text.trim().is_empty() {
                return Ok(FamilyRun::failed(format!(
                    "google-java-format exited 1 but produced no parseable diagnostics: {}",
                    security::first_line(text)
                )));
            }
            for item in &mut findings.items {
                if let Some(path) = item.path.as_mut() {
                    *path = normalise_path(path, dir);
                }
            }
            Ok(FamilyRun {
                status: FamilyStatus::Ran,
                reason: None,
                findings: Some(findings),
                structure: None,
                complexity: None,
                duplication: None,
                dependencies: None,
                documentation: None,
                design: None,
                tests: None,
                data_architecture: None,
                artifact: None,
                scope_applied: None,
                scope_note: None,
                scope_skipped: Vec::new(),
            })
        }
    }
}

async fn run_dotnet_format(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<FamilyRun, security::Verdict> {
    if !security::tool_available(tools.dotnet) {
        return Ok(FamilyRun::unsupported(tool_missing_reason(
            "dotnet",
            AnalyzeEcosystem::CSharp,
            "quality",
        )));
    }
    let env = csharp_quality_env();
    let outcome = security::run_tool(
        tools.dotnet,
        &["format", "--verify-no-changes"],
        dir,
        target_dir,
        &env,
        deadline,
        cancel,
    )
    .await;
    let _ = source;
    match outcome {
        ToolRun::TimedOut(text) => Err(security::Verdict::TimedOut(text)),
        ToolRun::Cancelled(text) => Err(security::Verdict::Cancelled(text)),
        ToolRun::CouldNotStart(error) => Ok(FamilyRun::unsupported(format!(
            "dotnet format could not start: {error}"
        ))),
        ToolRun::Exited(outcome) => {
            let code = match outcome.stop {
                Stop::Exited { code, .. } => code,
                Stop::TimedOut | Stop::Cancelled => {
                    unreachable!("run_tool maps those stops to separate variants")
                }
            };
            if !matches!(code, Some(0..=2)) {
                return Ok(FamilyRun::failed(format!(
                    "dotnet format exited {}: {}",
                    code.map_or_else(|| "by signal".to_owned(), |code| code.to_string()),
                    security::first_line(&outcome.tail)
                )));
            }
            let text = if outcome.stdout.trim().is_empty() {
                outcome.tail.as_str()
            } else {
                outcome.stdout.as_str()
            };
            let mut findings = Findings::bounded(parse_dotnet_format(text));
            findings.truncated |= outcome.truncated;
            if code != Some(0) && findings.count == 0 && !text.trim().is_empty() {
                findings = Findings::bounded(vec![Finding {
                    id: "dotnet-format".to_owned(),
                    title: security::first_line(text).clone(),
                    severity: Some("warning".to_owned()),
                    path: None,
                    line: None,
                    package: None,
                    version: None,
                    latest_version: None,
                    fixed_version: None,
                }]);
            }
            for item in &mut findings.items {
                if let Some(path) = item.path.as_mut() {
                    *path = normalise_path(path, dir);
                }
            }
            Ok(FamilyRun {
                status: FamilyStatus::Ran,
                reason: None,
                findings: Some(findings),
                structure: None,
                complexity: None,
                duplication: None,
                dependencies: None,
                documentation: None,
                design: None,
                tests: None,
                data_architecture: None,
                artifact: None,
                scope_applied: None,
                scope_note: None,
                scope_skipped: Vec::new(),
            })
        }
    }
}

/// `google-java-format --dry-run --set-exit-if-changed`: one file path per file it would change.
fn parse_google_java_format(text: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let cleaned = line
            .strip_prefix("Would reformat:")
            .or_else(|| line.strip_prefix("Would reformat "))
            .unwrap_or(line)
            .trim();
        let path = cleaned
            .split_whitespace()
            .map(|token| token.trim_matches(|character| character == '"' || character == '\''))
            .find(|token| token.to_ascii_lowercase().ends_with(".java"))
            .map(str::to_owned);
        let title = if path.is_some() {
            "file is not formatted with google-java-format".to_owned()
        } else {
            line.to_owned()
        };
        findings.push(Finding {
            id: "google-java-format".to_owned(),
            title,
            severity: Some("warning".to_owned()),
            path,
            line: None,
            package: None,
            version: None,
            latest_version: None,
            fixed_version: None,
        });
    }
    findings
}

/// `dotnet format --verify-no-changes` diagnostics: `path(line,col): severity RULE: message`, plus
/// a plain `.cs` path per file when the tool prints only paths.
fn parse_dotnet_format(text: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some((location, rest)) = line.split_once("):")
            && let Some((path, coords)) = location.rsplit_once('(')
            && let Ok(line_no) = coords
                .split(',')
                .next()
                .unwrap_or(coords)
                .trim()
                .parse::<u32>()
        {
            let rest = rest.trim();
            let (tag, message) = rest
                .split_once(':')
                .map_or(("", rest), |(tag, message)| (tag.trim(), message.trim()));
            let mut words = tag.split_whitespace();
            let severity = match words.next().unwrap_or("").to_ascii_lowercase().as_str() {
                "error" => Some("error".to_owned()),
                "warning" => Some("warning".to_owned()),
                "info" => Some("low".to_owned()),
                _ => None,
            };
            let rule = words.next().unwrap_or("diagnostic");
            let title = if message.is_empty() {
                rest.to_owned()
            } else {
                message.to_owned()
            };
            findings.push(Finding {
                id: format!("dotnet-format:{rule}"),
                title,
                severity,
                path: Some(path.trim().to_owned()),
                line: Some(line_no),
                package: None,
                version: None,
                latest_version: None,
                fixed_version: None,
            });
            continue;
        }
        if line.to_ascii_lowercase().ends_with(".cs") && !line.contains(' ') {
            findings.push(Finding {
                id: "dotnet-format".to_owned(),
                title: "file is not formatted with dotnet format".to_owned(),
                severity: Some("warning".to_owned()),
                path: Some(line.to_owned()),
                line: None,
                package: None,
                version: None,
                latest_version: None,
                fixed_version: None,
            });
        }
    }
    findings
}

/// eslint JSON: `[{filePath, messages[].{ruleId, message, line, severity}}]`.
fn parse_eslint(stdout: &str) -> Result<Vec<Finding>, String> {
    let value: Value = serde_json::from_str(stdout)
        .map_err(|error| format!("the eslint report is not JSON: {error}"))?;
    let list = value
        .as_array()
        .ok_or_else(|| "the eslint report is not an array".to_owned())?;
    let mut findings = Vec::new();
    for file in list {
        let path = file
            .get("filePath")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let Some(messages) = file.get("messages").and_then(Value::as_array) else {
            continue;
        };
        for message in messages {
            let id = message
                .get("ruleId")
                .and_then(Value::as_str)
                .unwrap_or("eslint")
                .to_owned();
            let title = message
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("an eslint diagnostic")
                .to_owned();
            let severity = message
                .get("severity")
                .and_then(Value::as_u64)
                .map(|level| {
                    if level >= 2 {
                        "error".to_owned()
                    } else {
                        "warning".to_owned()
                    }
                });
            findings.push(Finding {
                id,
                title,
                severity,
                path: path.clone(),
                line: message
                    .get("line")
                    .and_then(Value::as_u64)
                    .and_then(|line| u32::try_from(line).ok()),
                package: None,
                version: None,
                latest_version: None,
                fixed_version: None,
            });
        }
    }
    Ok(findings)
}

/// `go vet` text diagnostics: `path.go:line[:col]: message` (a `# package` header is ignored).
fn parse_go_vet(stdout: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for raw in stdout.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let body = line.strip_prefix("vet: ").unwrap_or(line);
        let Some((file, rest)) = body.split_once(':') else {
            continue;
        };
        let Some((line_text, rest)) = rest.split_once(':') else {
            continue;
        };
        let Ok(line_no) = line_text.trim().parse::<u32>() else {
            continue;
        };
        let message = match rest.split_once(':') {
            Some((maybe_column, after))
                if !maybe_column.trim().is_empty()
                    && maybe_column.trim().chars().all(|c| c.is_ascii_digit()) =>
            {
                after.trim()
            }
            _ => rest.trim(),
        };
        if message.is_empty() {
            continue;
        }
        findings.push(Finding {
            id: "go-vet".to_owned(),
            title: message.to_owned(),
            severity: Some("warning".to_owned()),
            path: Some(file.trim().to_owned()),
            line: Some(line_no),
            package: None,
            version: None,
            latest_version: None,
            fixed_version: None,
        });
    }
    findings
}

/// Make a tool-reported path relative to the tree root, so every finding's target path is in
/// the same workspace vocabulary.
fn normalise_path(raw: &str, dir: &Path) -> String {
    let cleaned = raw.replace('\\', "/");
    let dir_text = dir.to_string_lossy().replace('\\', "/");
    let prefix = dir_text.trim_end_matches('/');
    let mut path = cleaned.as_str();
    if let Ok(stripped) = Path::new(&cleaned).strip_prefix(dir) {
        return stripped.to_string_lossy().replace('\\', "/");
    }
    if !prefix.is_empty()
        && let Some(rest) = path.strip_prefix(prefix)
        && let Some(rest) = rest.strip_prefix('/')
    {
        path = rest;
    }
    while let Some(rest) = path.strip_prefix("./") {
        path = rest;
    }
    if path.is_empty() {
        cleaned
    } else {
        path.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecosystem_detection_prefers_manifests_and_distinguishes_ts() {
        let dir = std::env::temp_dir().join(format!(
            "coding-analyze-eco-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("tree");
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::Unknown);
        std::fs::write(dir.join("package.json"), "{}").expect("pkg");
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::JavaScript);
        std::fs::write(dir.join("tsconfig.json"), "{}").expect("ts");
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::TypeScript);
        std::fs::write(dir.join("Cargo.toml"), "[package]").expect("cargo");
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::Rust);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn temp_tree(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "coding-analysis-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("tree");
        dir
    }

    #[test]
    fn manifest_less_trees_fall_back_to_source_extensions() {
        let dir = temp_tree("fallback-python");
        std::fs::create_dir_all(dir.join("src")).expect("src");
        std::fs::write(dir.join("src/a.py"), "def add(a, b):\n    return a + b\n").expect("a");
        std::fs::write(dir.join("src/b.py"), "def add(a, b):\n    return a + b\n").expect("b");
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::Python);
        // Generic HTML markers must not outrank real Python sources.
        std::fs::write(dir.join("index.html"), "<html></html>\n").expect("html");
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::Python);
        // Excluded dependency directories do not vote.
        std::fs::create_dir_all(dir.join("node_modules/pkg")).expect("node_modules");
        for index in 0..5 {
            std::fs::write(
                dir.join(format!("node_modules/pkg/f{index}.rs")),
                "pub fn f() {}\n",
            )
            .expect("vendored rust");
        }
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::Python);
        let _ = std::fs::remove_dir_all(&dir);

        for (extension, expected) in [
            ("rs", AnalyzeEcosystem::Rust),
            ("py", AnalyzeEcosystem::Python),
            ("js", AnalyzeEcosystem::JavaScript),
            ("jsx", AnalyzeEcosystem::JavaScript),
            ("mjs", AnalyzeEcosystem::JavaScript),
            ("cjs", AnalyzeEcosystem::JavaScript),
            ("ts", AnalyzeEcosystem::TypeScript),
            ("tsx", AnalyzeEcosystem::TypeScript),
            ("go", AnalyzeEcosystem::Go),
            ("c", AnalyzeEcosystem::C),
            ("h", AnalyzeEcosystem::C),
            ("cc", AnalyzeEcosystem::C),
            ("cpp", AnalyzeEcosystem::C),
            ("hpp", AnalyzeEcosystem::C),
            ("hh", AnalyzeEcosystem::C),
            ("java", AnalyzeEcosystem::Java),
            ("cs", AnalyzeEcosystem::CSharp),
            ("rb", AnalyzeEcosystem::Ruby),
            ("php", AnalyzeEcosystem::Php),
            ("html", AnalyzeEcosystem::Html),
            ("htm", AnalyzeEcosystem::Html),
            ("jinja", AnalyzeEcosystem::Html),
            ("jinja2", AnalyzeEcosystem::Html),
            ("j2", AnalyzeEcosystem::Html),
            ("css", AnalyzeEcosystem::Css),
            ("sh", AnalyzeEcosystem::Shell),
            ("bash", AnalyzeEcosystem::Shell),
            ("zsh", AnalyzeEcosystem::Shell),
        ] {
            let dir = temp_tree(&format!("ext-{extension}"));
            std::fs::write(dir.join(format!("main.{extension}")), "source\n").expect("source");
            assert_eq!(
                detect_ecosystem(&dir),
                expected,
                "extension .{extension} must map to {}",
                expected.display()
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn manifest_less_html_and_shell_trees_vote_by_extension_majority() {
        // A shell repo with one stray Python helper is still a shell tree.
        let dir = temp_tree("shell-with-helper-py");
        std::fs::create_dir_all(dir.join("scripts")).expect("scripts");
        for index in 0..3 {
            std::fs::write(
                dir.join(format!("scripts/step{index}.sh")),
                "#!/bin/sh\necho step\n",
            )
            .expect("sh");
        }
        std::fs::write(dir.join("tools.py"), "def helper():\n    return 1\n").expect("py");
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::Shell);
        let _ = std::fs::remove_dir_all(&dir);

        // An HTML site with one helper script is still a static/HTML tree.
        let dir = temp_tree("html-with-helper-js");
        std::fs::create_dir_all(dir.join("site")).expect("site");
        for index in 0..3 {
            std::fs::write(
                dir.join(format!("site/page{index}.html")),
                "<html><body>page</body></html>\n",
            )
            .expect("html");
        }
        std::fs::write(dir.join("site/app.js"), "console.log('hi');\n").expect("js");
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::Html);
        let _ = std::fs::remove_dir_all(&dir);

        // A Python web app with HTML templates keeps Python as the dominant language.
        let dir = temp_tree("python-with-templates");
        std::fs::create_dir_all(dir.join("app/templates")).expect("templates");
        for index in 0..3 {
            std::fs::write(
                dir.join(format!("app/mod{index}.py")),
                "def handler():\n    return 'ok'\n",
            )
            .expect("py");
        }
        for index in 0..2 {
            std::fs::write(
                dir.join(format!("app/templates/page{index}.html")),
                "<html><body>{{ page }}</body></html>\n",
            )
            .expect("template");
        }
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::Python);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_less_mixed_trees_are_dominant_and_deterministic() {
        let dir = temp_tree("mixed-python-rust");
        std::fs::write(dir.join("a.py"), "x = 1\n").expect("py");
        std::fs::write(dir.join("b.py"), "y = 2\n").expect("py");
        std::fs::write(dir.join("main.rs"), "fn main() {}\n").expect("rs");
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::Python);
        // Equal counts break the tie by the fixed table order (Rust before Python).
        std::fs::write(dir.join("lib.rs"), "pub fn lib() {}\n").expect("rs");
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::Rust);
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::Rust);
        let _ = std::fs::remove_dir_all(&dir);

        let dir = temp_tree("mixed-js-ts");
        std::fs::write(dir.join("a.ts"), "export const a = 1;\n").expect("ts");
        std::fs::write(dir.join("b.ts"), "export const b = 2;\n").expect("ts");
        std::fs::write(dir.join("c.js"), "export const c = 3;\n").expect("js");
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::TypeScript);
        std::fs::remove_file(dir.join("b.ts")).expect("rm");
        // JavaScript precedes TypeScript in the tie-break table.
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::JavaScript);
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::JavaScript);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifests_and_markers_keep_priority_over_source_extensions() {
        let dir = temp_tree("manifest-rust");
        std::fs::write(dir.join("Cargo.toml"), "[package]\nname = \"x\"\n").expect("cargo");
        for index in 0..4 {
            std::fs::write(dir.join(format!("m{index}.py")), "x = 1\n").expect("py");
        }
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::Rust);
        let _ = std::fs::remove_dir_all(&dir);

        let dir = temp_tree("manifest-python");
        std::fs::write(dir.join("pyproject.toml"), "[project]\nname = \"x\"\n").expect("pyproject");
        for index in 0..4 {
            std::fs::write(dir.join(format!("m{index}.rs")), "fn m() {}\n").expect("rs");
        }
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::Python);
        let _ = std::fs::remove_dir_all(&dir);

        let dir = temp_tree("manifest-js-ts");
        std::fs::write(dir.join("package.json"), "{\"name\":\"x\"}\n").expect("package");
        std::fs::write(dir.join("app.ts"), "export const x = 1;\n").expect("ts");
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::JavaScript);
        std::fs::write(dir.join("tsconfig.json"), "{}\n").expect("tsconfig");
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::TypeScript);
        let _ = std::fs::remove_dir_all(&dir);

        let dir = temp_tree("manifest-nested");
        std::fs::create_dir_all(dir.join("service")).expect("service");
        std::fs::write(dir.join("service/Cargo.toml"), "[package]\nname = \"x\"\n").expect("cargo");
        for index in 0..4 {
            std::fs::write(dir.join(format!("m{index}.py")), "x = 1\n").expect("py");
        }
        std::fs::write(dir.join("index.html"), "<html></html>\n").expect("html");
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::Rust);
        let _ = std::fs::remove_dir_all(&dir);

        let dir = temp_tree("marker-html-shell");
        std::fs::write(dir.join("index.html"), "<html></html>\n").expect("html");
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::Html);
        std::fs::remove_file(dir.join("index.html")).expect("rm");
        std::fs::write(dir.join("deploy.sh"), "#!/bin/sh\n").expect("sh");
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::Shell);
        let _ = std::fs::remove_dir_all(&dir);

        let dir = temp_tree("non-code");
        std::fs::write(dir.join("README.md"), "# docs\n").expect("md");
        std::fs::write(dir.join("notes.txt"), "notes\n").expect("txt");
        std::fs::write(dir.join("data.json"), "{}\n").expect("json");
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::Unknown);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn applicable_families_never_advertise_what_an_ecosystem_cannot_run() {
        assert_eq!(
            AnalyzeEcosystem::Rust.applicable(),
            &[
                AnalyzeFamily::Structure,
                AnalyzeFamily::Complexity,
                AnalyzeFamily::Duplication,
                AnalyzeFamily::Dependency,
                AnalyzeFamily::Quality,
                AnalyzeFamily::Hunts,
                AnalyzeFamily::Documentation,
                AnalyzeFamily::Design,
                AnalyzeFamily::Tests,
                AnalyzeFamily::DataArchitecture,
            ]
        );
        for ecosystem in [
            AnalyzeEcosystem::Python,
            AnalyzeEcosystem::JavaScript,
            AnalyzeEcosystem::TypeScript,
            AnalyzeEcosystem::Go,
            AnalyzeEcosystem::C,
            AnalyzeEcosystem::Java,
            AnalyzeEcosystem::CSharp,
        ] {
            assert!(
                ecosystem.supports(AnalyzeFamily::Duplication),
                "{} should support duplication",
                ecosystem.display()
            );
        }
        assert!(
            !AnalyzeEcosystem::C
                .applicable()
                .contains(&AnalyzeFamily::Quality)
        );
        assert!(
            !AnalyzeEcosystem::C
                .applicable()
                .contains(&AnalyzeFamily::Dependency)
        );
        assert_eq!(
            AnalyzeEcosystem::Html.applicable(),
            &[AnalyzeFamily::Duplication]
        );
        assert_eq!(
            AnalyzeEcosystem::Css.applicable(),
            &[AnalyzeFamily::Duplication]
        );
        assert_eq!(AnalyzeEcosystem::Shell.applicable().len(), 0);
        let java_families = &[
            AnalyzeFamily::Structure,
            AnalyzeFamily::Complexity,
            AnalyzeFamily::Duplication,
            AnalyzeFamily::Dependency,
            AnalyzeFamily::Quality,
            AnalyzeFamily::Hunts,
            AnalyzeFamily::Documentation,
            AnalyzeFamily::Design,
            AnalyzeFamily::Tests,
            AnalyzeFamily::DataArchitecture,
        ];
        assert_eq!(AnalyzeEcosystem::Java.applicable(), java_families);
        assert_eq!(AnalyzeEcosystem::CSharp.applicable(), java_families);
    }

    #[test]
    fn duplication_is_unadvertised_for_unsupported_ecosystems() {
        for ecosystem in [AnalyzeEcosystem::Html, AnalyzeEcosystem::Css] {
            assert!(
                ecosystem.supports(AnalyzeFamily::Duplication),
                "{} should support duplication",
                ecosystem.display()
            );
        }
        for ecosystem in [
            AnalyzeEcosystem::Ruby,
            AnalyzeEcosystem::Php,
            AnalyzeEcosystem::Shell,
            AnalyzeEcosystem::Unknown,
        ] {
            assert!(
                !ecosystem.supports(AnalyzeFamily::Duplication),
                "{} must not advertise duplication",
                ecosystem.display()
            );
            let detail = ecosystem.unsupported_detail(AnalyzeFamily::Duplication);
            assert!(
                detail.contains(ecosystem.display()),
                "{detail} should name {}",
                ecosystem.display()
            );
        }
    }

    #[test]
    fn duplication_walk_reports_exact_clusters_and_skips_bad_files() {
        let dir = std::env::temp_dir().join(format!(
            "coding-duplication-walk-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("generated")).expect("tree");
        let source = "def add(a, b):\n    total = a + b\n    return total\n";
        std::fs::write(dir.join("a.py"), source).expect("a");
        std::fs::write(dir.join("b.py"), source).expect("b");
        std::fs::write(dir.join("empty.py"), "").expect("empty");
        std::fs::write(dir.join("generated/c.py"), source).expect("generated");
        std::fs::write(dir.join("binary.py"), vec![0xffu8, 0xfe, 0x00]).expect("binary");
        let family = run_duplication(&dir, &AnalyzeSpec::default());
        assert_eq!(family.status, FamilyStatus::Ran);
        let report = family.duplication.expect("duplication report");
        assert_eq!(report.files, 3);
        assert_eq!(report.clusters, 1);
        assert_eq!(report.items.len(), 1);
        let cluster = &report.items[0];
        assert_eq!(cluster.kind, "exact");
        assert_eq!(cluster.language, "Python");
        assert_eq!(cluster.locations.len(), 2);
        assert_eq!(report.duplicated_lines, 6);
        assert!(report.truncated);
        assert!(
            report
                .truncation_reasons
                .contains(&DuplicationTruncationReason::Unreadable)
        );
        assert_eq!(report.coverage.files_skipped.unreadable, 1);
        assert!(!report.coverage.complete);
        assert!(!report.complete);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn java_and_csharp_format_diagnostics_are_parsed() {
        let java = parse_google_java_format(
            "Would reformat: src/main/java/App.java\nsrc/main/java/Other.java\n",
        );
        assert_eq!(java.len(), 2);
        assert_eq!(java[0].id, "google-java-format");
        assert_eq!(java[0].path.as_deref(), Some("src/main/java/App.java"));
        assert_eq!(java[1].path.as_deref(), Some("src/main/java/Other.java"));

        let csharp = parse_dotnet_format(
            "Program.cs(5,9): error WHITESPACE: Fix whitespace formatting.\nsrc/Lib.cs\n",
        );
        assert_eq!(csharp.len(), 2);
        assert_eq!(csharp[0].id, "dotnet-format:WHITESPACE");
        assert_eq!(csharp[0].path.as_deref(), Some("Program.cs"));
        assert_eq!(csharp[0].line, Some(5));
        assert_eq!(csharp[0].severity.as_deref(), Some("error"));
        assert_eq!(csharp[1].path.as_deref(), Some("src/Lib.cs"));
    }

    #[test]
    fn requirement_parsing_handles_specifiers_and_extras() {
        assert_eq!(
            parse_requirement("requests==2.31.0"),
            Some(("requests".to_owned(), Some("2.31.0".to_owned())))
        );
        assert_eq!(
            parse_requirement("uvicorn[standard]>=0.20; python_version >= '3.10'"),
            Some(("uvicorn".to_owned(), Some("0.20".to_owned())))
        );
        assert_eq!(parse_requirement("-r other.txt"), None);
        assert_eq!(parse_requirement("flask"), Some(("flask".to_owned(), None)));
    }

    #[test]
    fn go_vet_output_is_parsed_with_file_and_line() {
        let findings = parse_go_vet(
            "# example.com/pkg\n./main.go:12:2: fmt.Printf call has arguments but no formatting directives\nmain.go:4: suspicious construct\n",
        );
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].id, "go-vet");
        assert_eq!(findings[0].path.as_deref(), Some("./main.go"));
        assert_eq!(findings[0].line, Some(12));
        assert_eq!(findings[1].line, Some(4));
    }

    #[test]
    fn eslint_json_is_parsed_with_rule_and_severity() {
        let report = r#"[{"filePath":"/tmp/src/web/app.ts","messages":[
            {"ruleId":"no-eval","message":"eval is unsafe","line":3,"severity":2},
            {"ruleId":null,"message":"parsing error","line":1,"severity":1}
        ]}]"#;
        let findings = parse_eslint(report).expect("parses");
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].id, "no-eval");
        assert_eq!(findings[0].severity.as_deref(), Some("error"));
        assert_eq!(findings[1].id, "eslint");
        assert_eq!(findings[1].line, Some(1));
    }

    #[test]
    fn structure_and_complexity_walks_are_bounded() {
        use std::fmt::Write as _;
        let dir = std::env::temp_dir().join(format!(
            "coding-analyze-bounds-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("tree");
        for index in 0..3 {
            std::fs::write(
                dir.join(format!("f{index}.py")),
                "def f(x):\n    return x\n",
            )
            .expect("source");
        }
        let (files, truncated) = collect_source_files(&dir, 2);
        assert_eq!(files.len(), 2);
        assert!(truncated, "a capped walk marks truncation");

        let structure = run_structure(&dir, &AnalyzeScope::default());
        let summary = structure.structure.expect("structure summary");
        assert_eq!(summary.files, 3);
        assert_eq!(summary.symbols, 3);
        assert_eq!(summary.loc, 6);
        assert!(!summary.truncated);

        let mut functions = String::new();
        for index in 0..(MAX_COMPLEXITY_TOP + 5) {
            let _ = writeln!(
                functions,
                "def fn{index}(x):\n    if x:\n        return 1\n    return 0"
            );
        }
        std::fs::write(dir.join("many.py"), functions).expect("functions");
        let complexity = run_complexity(&dir, &AnalyzeScope::default());
        let report = complexity.complexity.expect("complexity report");
        assert_eq!(report.top.len(), MAX_COMPLEXITY_TOP);
        assert!(report.truncated, "top-N truncation is flagged");
        assert!(report.functions >= MAX_COMPLEXITY_TOP);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)] // reason: one fixture matrix over every new ecosystem.
    fn recursive_inventory_covers_new_ecosystems_and_monorepo_paths() {
        let dir = std::env::temp_dir().join(format!(
            "coding-inventory-new-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        for (path, text) in [
            (
                "services/api/poetry.lock",
                "[[package]]\nname = \"requests\"\nversion = \"2.32.0\"\n",
            ),
            (
                "services/api/pyproject.toml",
                "[tool.poetry]\nname = \"api\"\n",
            ),
            (
                "web/bun.lock",
                "{\"packages\":{\"react\":[\"react@19.0.0\",\"\",{},\"sha512-x\"]}}",
            ),
            (
                "admin/pom.xml",
                "<project><dependencies><dependency><groupId>org.slf4j</groupId>\
                 <artifactId>slf4j-api</artifactId><version>2.0.9</version></dependency>\
                 </dependencies></project>",
            ),
            (
                "desktop/packages.config",
                "<packages><package id=\"Newtonsoft.Json\" version=\"13.0.3\" /></packages>",
            ),
            (
                "infra/environment.yml",
                "name: demo\ndependencies:\n  - numpy=1.26.0\n  - pip:\n    - flask==3.0.0\n",
            ),
            (
                "js/yarn.lock",
                "\"lodash@^4.17.20\":\n  version \"4.17.21\"\n",
            ),
            (
                "pnpm/pnpm-lock.yaml",
                "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {}\n",
            ),
            (
                "pipenv/Pipfile.lock",
                "{\"default\":{\"requests\":{\"version\":\"==2.31.0\"}},\"develop\":{}}",
            ),
        ] {
            let path = dir.join(path);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("tree");
            std::fs::write(path, text).expect("file");
        }
        let inventory = dependency_inventory(&dir, AnalyzeEcosystem::Python).expect("inventory");
        let has = |name: &str, version: &str, path: &str| {
            inventory.items.iter().any(|item| {
                item.name == name && item.version.as_deref() == Some(version) && item.path == path
            })
        };
        assert!(has("requests", "2.32.0", "services/api/poetry.lock"));
        assert!(has("react", "19.0.0", "web/bun.lock"));
        assert!(has("org.slf4j:slf4j-api", "2.0.9", "admin/pom.xml"));
        assert!(has("Newtonsoft.Json", "13.0.3", "desktop/packages.config"));
        assert!(has("numpy", "1.26.0", "infra/environment.yml"));
        assert!(has("flask", "3.0.0", "infra/environment.yml"));
        assert!(has("lodash", "4.17.21", "js/yarn.lock"));
        assert!(has("lodash", "4.17.21", "pnpm/pnpm-lock.yaml"));
        assert!(has("requests", "2.31.0", "pipenv/Pipfile.lock"));
        assert!(
            inventory
                .sources
                .contains(&"services/api/poetry.lock".to_owned()),
            "{:?}",
            inventory.sources
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn new_ecosystem_manifests_are_detected_recursively() {
        let dir = std::env::temp_dir().join(format!(
            "coding-detect-new-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).expect("tree");
        std::fs::write(dir.join("sub/poetry.lock"), "").expect("poetry");
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::Python);
        std::fs::remove_file(dir.join("sub/poetry.lock")).expect("rm");
        std::fs::write(dir.join("sub/pom.xml"), "<project/>").expect("maven");
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::Java);
        std::fs::remove_file(dir.join("sub/pom.xml")).expect("rm");
        std::fs::write(dir.join("sub/packages.config"), "<packages/>").expect("nuget");
        assert_eq!(detect_ecosystem(&dir), AnalyzeEcosystem::CSharp);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tool_paths_are_normalised_to_the_tree_root() {
        let dir = Path::new("/tmp/coding-src");
        assert_eq!(
            normalise_path("/tmp/coding-src/src/lib.rs", dir),
            "src/lib.rs"
        );
        assert_eq!(normalise_path("./app.py", dir), "app.py");
        assert_eq!(normalise_path("app.py", dir), "app.py");
    }

    const DUPLICATE_FUNCTION: &str = "def compute(values):\n    total = 0\n    count = 0\n    for value in values:\n        if value > 0:\n            total += value\n            count += 1\n        else:\n            count += 0\n    average = total / count if count else 0\n    return average\n";

    #[test]
    fn scope_filters_files_and_reports_coverage() {
        let dir = temp_tree("scope");
        for path in ["app/a.py", "app/b.py", "tests/c.py", "scripts/d.py"] {
            let full = dir.join(path);
            std::fs::create_dir_all(full.parent().expect("parent")).expect("dirs");
            std::fs::write(full, DUPLICATE_FUNCTION).expect("source");
        }
        let spec = AnalyzeSpec {
            families: vec![AnalyzeFamily::Duplication],
            scope: AnalyzeScope {
                include: vec!["app/**".to_owned()],
                languages: vec!["python".to_owned()],
                ..AnalyzeScope::default()
            },
            duplication: crate::domain::DuplicationOptions {
                min_tokens: Some(10),
                min_lines: Some(1),
                ..crate::domain::DuplicationOptions::default()
            },
            ..AnalyzeSpec::default()
        };
        let family = run_duplication(&dir, &spec);
        assert_eq!(family.status, FamilyStatus::Ran);
        assert_eq!(family.scope_applied, Some(true));
        let report = family.duplication.expect("report");
        assert_eq!(report.files, 2, "{report:?}");
        assert_eq!(report.clusters, 1);
        assert_eq!(report.coverage.files_walked, 4);
        assert_eq!(report.coverage.files_eligible, 2);
        assert_eq!(report.coverage.files_outside_scope, 2);
        assert_eq!(report.coverage.files_analyzed, 2);
        assert_eq!(report.coverage.files_skipped.cap, 0);
        assert!(report.coverage.partition_valid());
        assert!(report.coverage.complete);
        assert!(report.complete);
        assert!(!report.truncated);
        assert_eq!(report.scope.effective["include"], json!(["app/**"]));
        let paths: Vec<&str> = report.items[0]
            .locations
            .iter()
            .map(|location| location.path.as_str())
            .collect();
        assert_eq!(paths, vec!["app/a.py", "app/b.py"]);
        assert_eq!(
            u64::try_from(report.items[0].locations.len()).expect("fits"),
            2
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplication_exclusions_do_not_apply_to_structure() {
        let dir = temp_tree("family-exclusions");
        for path in ["generated/g.py", "app/a.py"] {
            let full = dir.join(path);
            std::fs::create_dir_all(full.parent().expect("parent")).expect("dirs");
            std::fs::write(full, DUPLICATE_FUNCTION).expect("source");
        }
        let structure = run_structure(&dir, &AnalyzeScope::default());
        assert_eq!(
            structure.structure.expect("summary").files,
            2,
            "duplication default exclusions never filter structure"
        );
        let duplication = run_duplication(&dir, &AnalyzeSpec::default());
        let report = duplication.duplication.expect("report");
        assert_eq!(report.files, 1);
        assert_eq!(report.coverage.files_skipped.excluded_default, 1);
        assert_eq!(report.coverage.files_skipped.excluded_config, 0);
        assert_eq!(report.coverage.files_skipped.excluded_scope, 0);
        assert!(report.coverage.partition_valid());
        assert!(
            report
                .exclusions
                .iter()
                .any(|entry| entry.pattern.contains("generated") && entry.matched_files == 1)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn jscpd_config_is_resolved_with_provenance_and_request_wins() {
        let dir = temp_tree("jscpd-resolution");
        std::fs::create_dir_all(dir.join("app")).expect("app");
        std::fs::write(dir.join("app/a.py"), DUPLICATE_FUNCTION).expect("a");
        std::fs::write(dir.join("app/b.py"), DUPLICATE_FUNCTION).expect("b");
        std::fs::write(
            dir.join(".jscpd.json"),
            r#"{
              "path": ["app"],
              "ignore": ["app/skip/**"],
              "minTokens": 20,
              "minLines": 6,
              "threshold": 1.25,
              "reporters": ["console"],
              "gitignore": true
            }"#,
        )
        .expect("config");
        let mut spec = AnalyzeSpec {
            families: vec![AnalyzeFamily::Duplication],
            duplication: crate::domain::DuplicationOptions {
                config: DuplicationConfigMode::Repo,
                ..crate::domain::DuplicationOptions::default()
            },
            ..AnalyzeSpec::default()
        };
        let report = run_duplication(&dir, &spec).duplication.expect("report");
        assert!(report.config.present);
        assert_eq!(report.config.sha256.as_deref().map(str::len), Some(64));
        assert_eq!(report.options.min_tokens, 20);
        assert_eq!(
            report.options.sources.get("min_tokens").map(String::as_str),
            Some("repo_config")
        );
        assert_eq!(
            report
                .options
                .sources
                .get("threshold_bp")
                .map(String::as_str),
            Some("repo_config")
        );
        assert_eq!(report.options.threshold_bp, Some(125));
        let gate = report.gate.expect("gate");
        assert_eq!(gate.threshold_bp, 125);
        assert_eq!(gate.metric, "exact-normalized-duplicated-lines/v1");
        assert_eq!(gate.value_bp, report.exact_normalized_ratio_bp);
        assert_eq!(gate.passed, report.exact_normalized_ratio_bp <= 125);
        assert!(!gate.passed);
        assert_eq!(gate.verdict, "fail");
        assert_eq!(gate.threshold_origin, "repo_config");
        assert!(gate.metrics.iter().any(|metric| {
            metric.id == "exact-normalized-duplicated-lines/v1" && !metric.advisory
        }));
        assert!(
            gate.metrics
                .iter()
                .any(|metric| { metric.id == "near-duplicated-lines/v1" && metric.advisory })
        );
        assert!(
            report
                .config
                .keys
                .iter()
                .any(|key| key.key == "reporters" && key.status == "ignored")
        );
        assert!(
            report
                .config
                .keys
                .iter()
                .any(|key| key.key == "minTokens" && key.status == "applied")
        );
        assert!(
            report.scope.effective["include"]
                .as_array()
                .is_some_and(|list| list.contains(&json!("app/**")))
        );
        assert!(
            report
                .exclusions
                .iter()
                .any(|entry| entry.pattern == "app/skip/**" && entry.source == "repo_config")
        );

        // A request value supersedes the repo config and the key says so.
        spec.scope.include = vec!["app/**".to_owned()];
        spec.duplication.min_tokens = Some(10);
        let overridden = run_duplication(&dir, &spec).duplication.expect("report");
        assert_eq!(overridden.options.min_tokens, 10);
        assert_eq!(
            overridden
                .options
                .sources
                .get("min_tokens")
                .map(String::as_str),
            Some("request")
        );
        let superseded = overridden
            .config
            .keys
            .iter()
            .find(|key| key.key == "minTokens")
            .expect("minTokens");
        assert_eq!(superseded.status, "superseded");
        assert_eq!(
            superseded.detail.as_deref(),
            Some("input.analyze.duplication.min_tokens")
        );
        assert!(
            overridden
                .config
                .keys
                .iter()
                .any(|key| key.key == "path" && key.status == "applied"),
            "config path is intersected with the request scope, not discarded"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn analysis_cap_applies_after_filtering_and_reports_skips() {
        // Unsupported files do not consume the 1,000-file analysis cap.
        let dir = temp_tree("cap-after-filter");
        for index in 0..(MAX_ANALYSIS_FILES + 5) {
            std::fs::write(dir.join(format!("note{index}.txt")), "not code\n").expect("txt");
        }
        std::fs::write(dir.join("a.py"), DUPLICATE_FUNCTION).expect("a");
        std::fs::write(dir.join("b.py"), DUPLICATE_FUNCTION).expect("b");
        let report = run_duplication(&dir, &AnalyzeSpec::default())
            .duplication
            .expect("report");
        assert_eq!(report.files, 2, "{report:?}");
        assert!(report.truncation_reasons.is_empty(), "{report:?}");
        assert!(report.coverage.complete);
        assert!(report.complete);
        assert_eq!(
            report.coverage.files_skipped.unsupported_language,
            u64::try_from(MAX_ANALYSIS_FILES + 5).expect("fits")
        );
        assert_eq!(report.coverage.files_skipped.cap, 0);
        assert_eq!(
            report.coverage.files_walked,
            report.coverage.files_eligible + report.coverage.files_outside_scope
        );
        assert!(report.coverage.partition_valid());
        let _ = std::fs::remove_dir_all(&dir);

        // Eligible files beyond the cap are counted as skipped with their reason.
        let dir = temp_tree("cap-eligible");
        for index in 0..(MAX_ANALYSIS_FILES + 3) {
            std::fs::write(dir.join(format!("m{index}.py")), "x = 1\n").expect("py");
        }
        let report = run_duplication(&dir, &AnalyzeSpec::default())
            .duplication
            .expect("report");
        assert_eq!(
            report.files,
            u64::try_from(MAX_ANALYSIS_FILES).expect("fits")
        );
        assert_eq!(report.coverage.files_skipped.cap, 3);
        assert!(
            report
                .truncation_reasons
                .contains(&DuplicationTruncationReason::FileCap)
        );
        assert!(!report.coverage.complete);
        assert!(!report.complete);
        assert!(
            report.gate.is_none(),
            "no threshold was configured, so no gate is emitted"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn artifact_payload_carries_artifact_level_complete() {
        let dir = temp_tree("artifact-complete");
        std::fs::write(dir.join("a.py"), DUPLICATE_FUNCTION).expect("a");
        std::fs::write(dir.join("b.py"), DUPLICATE_FUNCTION).expect("b");
        let spec = AnalyzeSpec {
            families: vec![AnalyzeFamily::Duplication],
            duplication: crate::domain::DuplicationOptions {
                report: DuplicationReportMode::Artifact,
                ..crate::domain::DuplicationOptions::default()
            },
            ..AnalyzeSpec::default()
        };
        let family = run_duplication(&dir, &spec);
        assert_eq!(family.status, FamilyStatus::Ran);
        let report = family.duplication.as_ref().expect("report");
        assert!(report.complete);
        let artifact = family.artifact.expect("artifact");
        let payload: serde_json::Value =
            serde_json::from_slice(&artifact.bytes).expect("artifact json");
        assert_eq!(payload["format"], "coding.duplication/6");
        assert_eq!(payload["complete"], true);
        assert_eq!(payload["mode"], "bounded");
        assert_eq!(payload["engine"]["version"], "6.0.0");
        assert_eq!(payload["engine"]["contract"], "coding.duplication/6");
        assert_eq!(payload["discovery"]["complete"], true);
        assert_eq!(payload["delivery"]["complete"], true);
        assert_eq!(payload["coverage"]["complete"], true);
        assert_eq!(payload["clusters"].as_array().expect("clusters").len(), 1);
        let _ = std::fs::remove_dir_all(&dir);

        // More locations than the per-cluster cap truncates the engine output: both the report
        // and the artifact payload are incomplete.
        let dir = temp_tree("artifact-location-cap");
        for index in 0..=crate::runner::result::MAX_DUPLICATION_LOCATIONS {
            std::fs::write(dir.join(format!("f{index}.py")), DUPLICATE_FUNCTION).expect("source");
        }
        let family = run_duplication(&dir, &spec);
        let report = family.duplication.as_ref().expect("report");
        assert!(report.truncated);
        assert!(!report.complete);
        assert!(report.coverage.complete, "file coverage had no gap");
        assert!(
            report
                .truncation_reasons
                .contains(&DuplicationTruncationReason::LocationCap)
        );
        let artifact = family.artifact.expect("artifact");
        let payload: serde_json::Value =
            serde_json::from_slice(&artifact.bytes).expect("artifact json");
        // The artifact keeps every location; only the inline projection is capped.
        assert_eq!(payload["complete"], true);
        assert_eq!(
            payload["truncation_reasons"]
                .as_array()
                .expect("reasons")
                .iter()
                .filter(|reason| *reason == "location_cap")
                .count(),
            1
        );
        let cluster = &payload["clusters"][0];
        assert_eq!(cluster["locations_total"], 11);
        assert_eq!(cluster["locations_omitted"], 0);
        assert_eq!(
            cluster["locations"].as_array().expect("locations").len(),
            11
        );
        let item = &report.items[0];
        assert_eq!(
            item.locations.len(),
            crate::runner::result::MAX_DUPLICATION_LOCATIONS
        );
        assert_eq!(item.locations_total, 11);
        assert_eq!(item.locations_omitted, 1);
        assert_eq!(item.cluster_id, cluster["cluster_id"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn payload_union_lines(clusters: &Value) -> u64 {
        let mut intervals: BTreeMap<String, Vec<(u32, u32)>> = BTreeMap::new();
        for cluster in clusters.as_array().expect("clusters") {
            for location in cluster["locations"].as_array().expect("locations") {
                let path = location["path"].as_str().expect("path").to_owned();
                let start =
                    u32::try_from(location["start_line"].as_u64().expect("start")).expect("fits");
                let end = u32::try_from(location["end_line"].as_u64().expect("end")).expect("fits");
                intervals.entry(path).or_default().push((start, end));
            }
        }
        let mut total = 0u64;
        for ranges in intervals.values_mut() {
            ranges.sort_unstable();
            let mut current: Option<(u32, u32)> = None;
            for &(start, end) in ranges.as_slice() {
                match current {
                    None => current = Some((start, end)),
                    Some((current_start, current_end)) => {
                        if start <= current_end.saturating_add(1) {
                            current = Some((current_start, current_end.max(end)));
                        } else {
                            total += u64::from(current_end - current_start + 1);
                            current = Some((start, end));
                        }
                    }
                }
            }
            if let Some((start, end)) = current {
                total += u64::from(end - start + 1);
            }
        }
        total
    }

    #[test]
    fn artifact_is_self_contained_and_metrics_are_reproducible() {
        let dir = temp_tree("artifact-reproducible");
        std::fs::write(dir.join("a.py"), DUPLICATE_FUNCTION).expect("a");
        std::fs::write(dir.join("b.py"), DUPLICATE_FUNCTION).expect("b");
        let spec = AnalyzeSpec {
            families: vec![AnalyzeFamily::Duplication],
            duplication: crate::domain::DuplicationOptions {
                report: DuplicationReportMode::Artifact,
                min_tokens: Some(10),
                min_lines: Some(1),
                threshold_bp: Some(100),
                ..crate::domain::DuplicationOptions::default()
            },
            ..AnalyzeSpec::default()
        };
        let family = run_duplication(&dir, &spec);
        let report = family.duplication.as_ref().expect("report");
        let artifact = family.artifact.expect("artifact");
        let payload: Value = serde_json::from_slice(&artifact.bytes).expect("payload");
        assert_eq!(payload["format"], "coding.duplication/6");
        assert_eq!(payload["engine"]["version"], "6.0.0");
        assert_eq!(payload["engine"]["contract"], "coding.duplication/6");
        assert_eq!(payload["mode"], "bounded");
        assert_eq!(payload["discovery"]["complete"], true);
        assert_eq!(payload["delivery"]["complete"], true);
        assert_eq!(payload["complete"], true);
        assert_eq!(payload["truncated"], false);
        assert_eq!(payload["duplicated_lines"], report.duplicated_lines);
        assert_eq!(payload["ratio_bp"], report.ratio_bp);
        assert_eq!(
            payload_union_lines(&payload["clusters"]),
            payload["duplicated_lines"].as_u64().expect("lines"),
            "artifact alone reproduces duplicated_lines"
        );
        assert_eq!(payload["units"]["loc_parsed"], 22);
        assert_eq!(payload["units"]["files_parsed"], 2);
        assert_eq!(payload["by_kind"][0]["kind"], "exact");
        assert_eq!(payload["by_kind"][0]["clusters"], 1);
        assert_eq!(payload["by_kind"][0]["duplicated_lines"], 22);
        assert_eq!(payload["by_kind"][1]["kind"], "normalized");
        assert_eq!(payload["by_kind"][2]["kind"], "near");
        assert_eq!(payload["clusters_retained"], 1);
        assert_eq!(payload["clusters_omitted"], 0);
        assert!(
            payload.get("items_returned").is_none(),
            "artifact payload must not copy inline item counts"
        );
        assert!(payload.get("items_omitted").is_none());
        assert_eq!(payload["sampling"]["seeds_total"], report.units.seeds_total);
        assert_eq!(
            payload["units"]["per_file"]
                .as_array()
                .expect("per_file")
                .len(),
            2
        );
        assert_eq!(payload["by_kind_detail"][0]["kind"], "exact");
        assert_eq!(payload["by_kind_detail"][0]["role"], "production");
        assert_eq!(payload["clusters"][0]["actionable"], true);
        assert_eq!(payload["clusters"][0]["same_file"], false);
        assert_eq!(payload["clusters"][0]["overlap_lines"], 0);
        assert_eq!(payload["clusters"][0]["locations"][0]["role"], "production");
        assert_eq!(payload["by_kind"][0]["removable_lines"], 11);
        assert_eq!(
            payload["options"]["near_metric"],
            "token_sequence_shingle_jaccard_v2"
        );
        assert_eq!(payload["options"]["min_similarity_bp_lowered"], false);
        assert_eq!(payload["gate"]["threshold_origin"], "request");
        assert_eq!(payload["gate"]["comparable_to_jscpd"], false);
        assert_eq!(payload["gate"]["enforced"], false);
        assert_eq!(payload["gate"]["passed"], false);
        assert_eq!(payload["gate"]["exact_normalized_passed"], false);
        assert_eq!(payload["gate"]["value_bp"], 10_000);
        assert!(payload["exclusions"].is_array());
        assert_eq!(payload["config"]["present"], false);
        assert_eq!(payload["options"]["min_similarity_bp"], 6_500);
        let cluster_id = payload["clusters"][0]["cluster_id"].as_str().expect("id");
        assert_eq!(report.items[0].cluster_id, cluster_id);
        assert_eq!(report.items[0].similarity_metric, "content_identity");
        assert_eq!(report.items[0].locations_total, 2);
        assert_eq!(report.items[0].locations_omitted, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn repo_config_disables_default_excludes_unless_requested_explicitly() {
        let dir = temp_tree("repo-default-excludes");
        std::fs::create_dir_all(dir.join("app/i18n")).expect("dirs");
        std::fs::write(dir.join("app/i18n/a.py"), DUPLICATE_FUNCTION).expect("a");
        std::fs::write(dir.join("app/b.py"), DUPLICATE_FUNCTION).expect("b");
        std::fs::write(
            dir.join(".jscpd.json"),
            r#"{"ignore": ["**/snapshots/**"], "minTokens": 10, "minLines": 1}"#,
        )
        .expect("config");
        let base_spec = || AnalyzeSpec {
            families: vec![AnalyzeFamily::Duplication],
            scope: AnalyzeScope {
                include: vec!["app/**".to_owned()],
                ..AnalyzeScope::default()
            },
            duplication: crate::domain::DuplicationOptions {
                config: DuplicationConfigMode::Repo,
                ..crate::domain::DuplicationOptions::default()
            },
            ..AnalyzeSpec::default()
        };
        let report = run_duplication(&dir, &base_spec())
            .duplication
            .expect("report");
        assert!(!report.options.use_default_excludes);
        assert_eq!(
            report
                .options
                .sources
                .get("use_default_excludes")
                .map(String::as_str),
            Some("repo_config")
        );
        assert_eq!(report.files, 2, "app/i18n/* is analysed under repo config");
        assert_eq!(report.files_with_duplicates, 2);
        assert_eq!(report.config.unimplemented.len(), 0);
        let mut spec = base_spec();
        spec.duplication.use_default_excludes = Some(true);
        let report = run_duplication(&dir, &spec).duplication.expect("report");
        assert!(report.options.use_default_excludes);
        assert_eq!(
            report
                .options
                .sources
                .get("use_default_excludes")
                .map(String::as_str),
            Some("request")
        );
        assert_eq!(
            report.files, 1,
            "explicit request re-enables default excludes"
        );
        assert_eq!(report.coverage.files_skipped.excluded_default, 1);
        assert!(report.coverage.partition_valid());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn coverage_partition_splits_buckets_and_counts_every_matching_rule() {
        let dir = temp_tree("coverage-partition");
        for path in [
            "src/a.py",
            "src/b.py",
            "app/out.py",
            "src/ignored/c.py",
            "src/generated/snapshots/g.py",
            "src/snapshots/s.py",
            "outside/other.py",
        ] {
            let full = dir.join(path);
            std::fs::create_dir_all(full.parent().expect("parent")).expect("dirs");
            std::fs::write(full, DUPLICATE_FUNCTION).expect("source");
        }
        std::fs::write(dir.join("src/page.html"), "<html><body>x</body></html>\n").expect("html");
        std::fs::write(
            dir.join(".jscpd.json"),
            r#"{
              "path": ["src"],
              "ignore": ["**/ignored/**", "src/generated/**"],
              "minTokens": 10,
              "minLines": 1
            }"#,
        )
        .expect("config");
        let spec = AnalyzeSpec {
            families: vec![AnalyzeFamily::Duplication],
            scope: AnalyzeScope {
                include: vec!["src/**".to_owned(), "app/**".to_owned()],
                ..AnalyzeScope::default()
            },
            duplication: crate::domain::DuplicationOptions {
                config: DuplicationConfigMode::Repo,
                use_default_excludes: Some(true),
                ..crate::domain::DuplicationOptions::default()
            },
            ..AnalyzeSpec::default()
        };
        let report = run_duplication(&dir, &spec).duplication.expect("report");
        assert_eq!(report.files, 3, "{report:?}");
        let coverage = &report.coverage;
        // Nine files are walked: the seven paths plus src/page.html (now supported as HTML) and
        // .jscpd.json, which is outside the request scope like outside/other.py.
        assert_eq!(coverage.files_walked, 9);
        assert_eq!(coverage.files_eligible, 7);
        assert_eq!(coverage.files_outside_scope, 2);
        assert_eq!(coverage.files_analyzed, 3);
        assert_eq!(coverage.files_skipped.excluded_scope, 1);
        assert_eq!(coverage.files_skipped.excluded_config, 2);
        assert_eq!(coverage.files_skipped.excluded_default, 1);
        assert_eq!(coverage.files_skipped.unsupported_language, 0);
        assert_eq!(coverage.files_skipped.too_large, 0);
        assert_eq!(coverage.files_skipped.unreadable, 0);
        assert_eq!(coverage.files_skipped.cap, 0);
        assert!(coverage.partition_valid());
        assert!(
            coverage.unsupported_extensions.is_empty(),
            "HTML and CSS are supported, not listed as unsupported: {:?}",
            coverage.unsupported_extensions
        );
        let matched = |pattern: &str| {
            report
                .exclusions
                .iter()
                .find(|entry| entry.pattern == pattern)
                .map_or(-1, |entry| {
                    i64::try_from(entry.matched_files).expect("fits")
                })
        };
        // src/generated/snapshots/g.py matches three rules at once (default generated, default
        // snapshots, repo config src/generated/**): every matching rule is counted.
        assert_eq!(matched("**/generated/**"), 1);
        assert_eq!(matched("**/ignored/**"), 1);
        assert_eq!(matched("**/snapshots/**"), 2);
        assert_eq!(matched("src/generated/**"), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplication_walk_analyzes_html_jinja_and_css_and_omits_them_from_unsupported() {
        let dir = temp_tree("html-css-supported");
        std::fs::write(
            dir.join("page.html"),
            "<html><body><div class=\"x\">Hello</div></body></html>\n",
        )
        .expect("html");
        std::fs::write(
            dir.join("card.jinja"),
            "{% macro card(x) %}\n<p>{{ x }}</p>\n{% endmacro %}\n",
        )
        .expect("jinja");
        std::fs::write(
            dir.join("style.css"),
            ".card {\n  color: red;\n  padding: 8px;\n  margin: 4px;\n}\n",
        )
        .expect("css");
        std::fs::write(
            dir.join("App.svelte"),
            "<script>\n  const total = items.length;\n</script>\n<section class=\"card\">\n  <p>{total}</p>\n</section>\n",
        )
        .expect("svelte");
        std::fs::write(
            dir.join("schema.sql"),
            "SELECT id, email FROM users WHERE active = 1;\n",
        )
        .expect("sql");
        std::fs::write(dir.join("notes.txt"), "not code\n").expect("txt");
        let report = run_duplication(&dir, &AnalyzeSpec::default())
            .duplication
            .expect("report");
        assert_eq!(report.files, 5, "{report:?}");
        assert_eq!(report.coverage.files_skipped.unsupported_language, 1);
        let extensions: Vec<&str> = report
            .coverage
            .unsupported_extensions
            .iter()
            .map(|entry| entry.extension.as_str())
            .collect();
        assert_eq!(extensions, vec!["txt"], "{report:?}");
        assert!(
            !report
                .coverage
                .unsupported_extensions
                .iter()
                .any(|entry| matches!(
                    entry.extension.as_str(),
                    "html" | "jinja" | "css" | "svelte" | "sql"
                )),
            "{report:?}"
        );
        assert!(report.coverage.partition_valid());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gate_primary_metric_and_indeterminate_verdicts() {
        let dir = temp_tree("gate-semantics");
        std::fs::write(dir.join("a.py"), DUPLICATE_FUNCTION).expect("a");
        std::fs::write(dir.join("b.py"), DUPLICATE_FUNCTION).expect("b");
        let base = |duplication: crate::domain::DuplicationOptions| AnalyzeSpec {
            families: vec![AnalyzeFamily::Duplication],
            duplication,
            ..AnalyzeSpec::default()
        };
        // Default kinds: primary is exact+normalized over requested kinds, near advisory.
        let report = run_duplication(
            &dir,
            &base(crate::domain::DuplicationOptions {
                threshold_bp: Some(10_000),
                ..crate::domain::DuplicationOptions::default()
            }),
        )
        .duplication
        .expect("report");
        let gate = report.gate.expect("gate");
        assert_eq!(gate.verdict, "pass");
        assert!(gate.passed);
        assert_eq!(gate.value_bp, report.exact_normalized_ratio_bp);
        assert!(gate.indeterminate_reason.is_none());
        assert_eq!(gate.metrics.len(), 2);
        assert!(!gate.metrics[0].advisory);
        assert!(gate.metrics[1].advisory);
        assert_eq!(gate.metrics[1].id, "near-duplicated-lines/v1");
        assert_eq!(gate.threshold_origin, "request");
        assert_eq!(
            report.options.near_metric,
            "token_sequence_shingle_jaccard_v2"
        );
        assert!(!report.options.min_similarity_bp_lowered);

        // Only near requested: no primary metric, so indeterminate.
        let report = run_duplication(
            &dir,
            &base(crate::domain::DuplicationOptions {
                kinds: vec![DuplicationKind::Near],
                threshold_bp: Some(1_000),
                min_similarity_bp: Some(5_000),
                ..crate::domain::DuplicationOptions::default()
            }),
        )
        .duplication
        .expect("report");
        let gate = report.gate.expect("gate");
        assert_eq!(gate.verdict, "indeterminate");
        assert_eq!(
            gate.indeterminate_reason.as_deref(),
            Some("no_primary_metric")
        );
        assert_eq!(gate.metric, "none");
        assert_eq!(gate.kinds, vec!["near".to_owned()]);
        assert_eq!(gate.metrics.len(), 1);
        assert_eq!(gate.metrics[0].kinds, vec!["near".to_owned()]);
        assert!(gate.metrics[0].advisory);
        assert!(report.options.min_similarity_bp_lowered);

        // A file over the size cap truncates the cluster set: even a passing ratio is
        // indeterminate until the cluster set is complete.
        std::fs::write(dir.join("huge.py"), vec![b'#'; MAX_ANALYZE_FILE_BYTES + 1]).expect("huge");
        let report = run_duplication(
            &dir,
            &base(crate::domain::DuplicationOptions {
                threshold_bp: Some(10_000),
                ..crate::domain::DuplicationOptions::default()
            }),
        )
        .duplication
        .expect("report");
        let gate = report.gate.expect("gate");
        assert_eq!(gate.verdict, "indeterminate");
        assert_eq!(
            gate.indeterminate_reason.as_deref(),
            Some("clustering_truncated")
        );
        assert!(
            gate.metrics
                .iter()
                .all(|metric| metric.verdict == "indeterminate"),
            "{gate:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn truncation_details_quantify_location_cap() {
        let dir = temp_tree("truncation-details");
        for index in 0..12 {
            std::fs::write(dir.join(format!("f{index}.py")), DUPLICATE_FUNCTION).expect("source");
        }
        let spec = AnalyzeSpec {
            families: vec![AnalyzeFamily::Duplication],
            duplication: crate::domain::DuplicationOptions {
                min_tokens: Some(10),
                min_lines: Some(1),
                ..crate::domain::DuplicationOptions::default()
            },
            ..AnalyzeSpec::default()
        };
        let report = run_duplication(&dir, &spec).duplication.expect("report");
        assert_eq!(report.clusters, 1);
        assert_eq!(report.items[0].locations.len(), 10);
        assert_eq!(report.items[0].locations_total, 12);
        assert_eq!(report.items[0].locations_omitted, 2);
        assert!(report.truncated);
        assert!(!report.complete);
        assert!(report.coverage.complete, "file coverage is complete");
        let detail = report
            .truncation_details
            .iter()
            .find(|detail| detail.reason == DuplicationTruncationReason::LocationCap)
            .expect("location cap detail");
        assert_eq!(detail.cap, Some(10));
        assert_eq!(detail.retained, Some(10));
        assert_eq!(detail.omitted, Some(2));
        assert_eq!(report.units.files_parsed, 12);
        assert_eq!(report.units.files_unit_skipped, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bounded_mode_reports_six_contract_without_claiming_exhaustive_sampling() {
        let dir = temp_tree("v6-bounded");
        std::fs::write(dir.join("a.py"), DUPLICATE_FUNCTION).expect("a");
        std::fs::write(dir.join("b.py"), DUPLICATE_FUNCTION).expect("b");
        let report = run_duplication(&dir, &AnalyzeSpec::default())
            .duplication
            .expect("report");
        assert_eq!(report.mode, crate::domain::DuplicationMode::Bounded);
        assert_eq!(report.engine.version, "6.0.0");
        assert_eq!(report.engine.contract, "coding.duplication/6");
        assert!(report.discovery.complete, "{report:?}");
        assert!(!report.discovery.budget_exhausted);
        assert!(report.discovery.cursor.is_none());
        assert!(report.discovery.enumeration.complete);
        assert!(report.discovery.representation.complete);
        assert!(report.discovery.candidates.complete);
        assert!(report.discovery.verification.complete);
        assert!(report.discovery.clustering.complete);
        assert!(
            !report.sampling.exhaustive,
            "bounded mode never claims exhaustive sampling"
        );
        assert!(report.delivery.complete, "{report:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gate_is_not_indeterminate_when_only_delivery_retention_truncates() {
        let dir = temp_tree("v6-delivery-gate");
        for index in 0..12 {
            std::fs::write(dir.join(format!("f{index}.py")), DUPLICATE_FUNCTION).expect("source");
        }
        let spec = AnalyzeSpec {
            families: vec![AnalyzeFamily::Duplication],
            duplication: crate::domain::DuplicationOptions {
                min_tokens: Some(10),
                min_lines: Some(1),
                threshold_bp: Some(100),
                ..crate::domain::DuplicationOptions::default()
            },
            ..AnalyzeSpec::default()
        };
        let report = run_duplication(&dir, &spec).duplication.expect("report");
        assert!(report.discovery.complete, "{report:?}");
        assert!(!report.delivery.complete, "{report:?}");
        let detail = report
            .truncation_details
            .iter()
            .find(|detail| detail.reason == DuplicationTruncationReason::LocationCap)
            .expect("location cap detail");
        assert_eq!(
            detail.scope,
            crate::runner::result::DuplicationTruncationScope::Delivery
        );
        let gate = report.gate.as_ref().expect("gate");
        assert_ne!(
            gate.verdict, "indeterminate",
            "delivery retention must not make the gate indeterminate: {gate:?}"
        );
        assert_eq!(gate.verdict, "fail", "12 duplicated files exceed 100 bp");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn exhaustive_mode_reports_complete_discovery_and_exhaustive_sampling() {
        let dir = temp_tree("v6-exhaustive-complete");
        std::fs::write(dir.join("a.py"), DUPLICATE_FUNCTION).expect("a");
        std::fs::write(dir.join("b.py"), DUPLICATE_FUNCTION).expect("b");
        let spec = AnalyzeSpec {
            families: vec![AnalyzeFamily::Duplication],
            duplication: crate::domain::DuplicationOptions {
                mode: crate::domain::DuplicationMode::Exhaustive,
                threshold_bp: Some(100),
                ..crate::domain::DuplicationOptions::default()
            },
            ..AnalyzeSpec::default()
        };
        let report = run_duplication(&dir, &spec).duplication.expect("report");
        assert_eq!(report.mode, crate::domain::DuplicationMode::Exhaustive);
        assert!(report.discovery.complete, "{report:?}");
        assert!(!report.discovery.budget_exhausted);
        assert!(report.discovery.cursor.is_none());
        assert!(report.discovery.enumeration.units_total >= 2);
        assert_eq!(
            report.sampling.seeds_total, report.discovery.enumeration.units_total,
            "exhaustive seeds_total is the full enumerated universe"
        );
        assert_eq!(report.sampling.seeds_attempted, report.sampling.seeds_total);
        assert_eq!(report.sampling.seeds_unattempted, 0);
        assert!(
            report.sampling.exhaustive,
            "exhaustive + complete discovery"
        );
        assert!(report.discovery.enumeration.complete);
        assert!(report.discovery.representation.complete);
        assert!(report.discovery.candidates.complete);
        assert!(report.discovery.verification.complete);
        assert!(report.discovery.clustering.complete);
        let gate = report.gate.as_ref().expect("gate");
        assert_eq!(gate.verdict, "fail", "100% duplicated vs 100 bp threshold");
        assert!(gate.indeterminate_reason.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn exhaustive_budget_exhaustion_reports_resumable_partial() {
        let dir = temp_tree("v6-budget-partial");
        for index in 0..4 {
            std::fs::write(dir.join(format!("f{index}.py")), DUPLICATE_FUNCTION).expect("source");
        }
        let spec = AnalyzeSpec {
            families: vec![AnalyzeFamily::Duplication],
            duplication: crate::domain::DuplicationOptions {
                mode: crate::domain::DuplicationMode::Exhaustive,
                budget: Some(crate::domain::DuplicationBudget {
                    max_pairs_verified: 1,
                }),
                threshold_bp: Some(100),
                ..crate::domain::DuplicationOptions::default()
            },
            ..AnalyzeSpec::default()
        };
        let report = run_duplication(&dir, &spec).duplication.expect("report");
        assert_eq!(report.mode, crate::domain::DuplicationMode::Exhaustive);
        assert!(
            report.discovery.budget_exhausted,
            "4 identical files have 6 candidate/verification pairs; budget 1 must stop: {:?}",
            report.discovery
        );
        assert!(!report.discovery.complete);
        assert!(!report.sampling.exhaustive);
        let cursor = report
            .discovery
            .cursor
            .as_deref()
            .expect("resumable cursor");
        assert!(
            crate::domain::parse_duplication_cursor(cursor).is_some(),
            "cursor {cursor:?} must be pairs:<ordinal>"
        );
        let detail = report
            .truncation_details
            .iter()
            .find(|detail| detail.reason == DuplicationTruncationReason::BudgetExhausted)
            .expect("budget exhausted detail");
        assert_eq!(
            detail.scope,
            crate::runner::result::DuplicationTruncationScope::Discovery
        );
        assert!(
            report
                .truncation_reasons
                .contains(&DuplicationTruncationReason::BudgetExhausted)
        );
        let gate = report.gate.as_ref().expect("gate");
        assert_eq!(gate.verdict, "indeterminate");
        assert_eq!(
            gate.indeterminate_reason.as_deref(),
            Some("clustering_truncated")
        );

        // Resuming the same request with the returned cursor advances and completes.
        let resumed_spec = AnalyzeSpec {
            families: vec![AnalyzeFamily::Duplication],
            duplication: crate::domain::DuplicationOptions {
                mode: crate::domain::DuplicationMode::Exhaustive,
                cursor: Some(cursor.to_owned()),
                threshold_bp: Some(100),
                ..crate::domain::DuplicationOptions::default()
            },
            ..AnalyzeSpec::default()
        };
        let resumed = run_duplication(&dir, &resumed_spec)
            .duplication
            .expect("resumed report");
        assert!(
            resumed.discovery.complete,
            "an unbudgeted resume must complete discovery: {:?}",
            resumed.discovery
        );
        assert!(resumed.sampling.exhaustive);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
