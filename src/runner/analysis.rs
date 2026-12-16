//! Static analysis families for the `analyze` job: structure, complexity, dependency, quality
//! and hunts.
//!
//! Each family is a real, bounded implementation and reports `ran`, `failed` or `unsupported`
//! with a reason. The ecosystem is detected from the materialised tree (not from
//! `input.profile`), and the default family set is exactly the families that ecosystem can run —
//! a family an ecosystem cannot run is refused as `unsupported`, never advertised as a default.
//!
//! * `structure` — files, symbols and lines of code from the same tree-sitter outline as
//!   `/api/workspaces/symbols`.
//! * `complexity` — per-function cyclomatic complexity and line span, bounded top-N.
//! * `dependency` — bounded lockfile/manifest inventory reusing the scan/crate-map detection.
//! * `quality` — clippy (Rust), ruff (Python), eslint (JavaScript/TypeScript), `go vet` (Go).
//! * `hunts` — clippy security lints (Rust), ruff `S` rules (Python), semgrep community rules
//!   (the other semgrep-supported ecosystems).
//!
//! Findings carry the rule (`id`), message (`title`), file/target path (`path`) and line, and
//! are bounded at [`MAX_FINDING_ITEMS`] with the true count and `truncated` flag.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;
use tokio::time::Instant;

use crate::domain::AnalyzeFamily;
use crate::runner::exec::{Cancellation, Stop};
use crate::runner::result::{
    Check, CheckStatus, ComplexityReport, DependencyInventory, DependencyItem, FamilyReport,
    FamilyStatus, Finding, Findings, FunctionComplexity, MAX_COMPLEXITY_TOP, MAX_DEPENDENCY_ITEMS,
    MAX_FINDING_ITEMS, MAX_STRUCTURE_LANGUAGES, StructureSummary,
};
use crate::runner::security::{self, ToolRun, Tools};
use crate::symbols;

/// The most files the structure and complexity families read from one tree.
pub const MAX_ANALYSIS_FILES: usize = 1_000;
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
            AnalyzeFamily::Dependency,
            AnalyzeFamily::Quality,
            AnalyzeFamily::Hunts,
        ];
        const C_FAMILIES: &[AnalyzeFamily] = &[
            AnalyzeFamily::Structure,
            AnalyzeFamily::Complexity,
            AnalyzeFamily::Hunts,
        ];
        const JAVA_CSHARP_FAMILIES: &[AnalyzeFamily] = &[
            AnalyzeFamily::Structure,
            AnalyzeFamily::Complexity,
            AnalyzeFamily::Quality,
            AnalyzeFamily::Hunts,
        ];
        const HUNTS_ONLY: &[AnalyzeFamily] = &[AnalyzeFamily::Hunts];
        match self {
            Self::Rust | Self::Python | Self::JavaScript | Self::TypeScript | Self::Go => FULL,
            Self::C => C_FAMILIES,
            Self::Java | Self::CSharp => JAVA_CSHARP_FAMILIES,
            Self::Ruby | Self::Php => HUNTS_ONLY,
            Self::Html | Self::Shell | Self::Unknown => &[],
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
            (Self::Ruby | Self::Php, AnalyzeFamily::Structure | AnalyzeFamily::Complexity) => {
                format!("no tree-sitter grammar for {} trees", self.display())
            }
            (Self::Ruby | Self::Php, AnalyzeFamily::Quality | AnalyzeFamily::Dependency) => {
                format!(
                    "no {} analyzer for {} trees",
                    family.as_str(),
                    self.display()
                )
            }
            (Self::Java | Self::CSharp, AnalyzeFamily::Dependency) => format!(
                "no dependency lockfile or manifest inventory for {} trees",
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

fn detect_ecosystem(dir: &Path) -> AnalyzeEcosystem {
    if dir.join("Cargo.toml").is_file() || dir.join("Cargo.lock").is_file() {
        return AnalyzeEcosystem::Rust;
    }
    if dir.join("pyproject.toml").is_file()
        || dir.join("uv.lock").is_file()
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
    let markers = security::tree_markers(dir);
    if markers.html {
        return AnalyzeEcosystem::Html;
    }
    if markers.shell {
        return AnalyzeEcosystem::Shell;
    }
    AnalyzeEcosystem::Unknown
}

/// The outcome of one family, before it is wrapped into a check and a family report.
struct FamilyRun {
    status: FamilyStatus,
    reason: Option<String>,
    findings: Option<Findings>,
    structure: Option<StructureSummary>,
    complexity: Option<ComplexityReport>,
    dependencies: Option<DependencyInventory>,
}

impl FamilyRun {
    fn unsupported(reason: String) -> Self {
        Self {
            status: FamilyStatus::Unsupported,
            reason: Some(reason),
            findings: None,
            structure: None,
            complexity: None,
            dependencies: None,
        }
    }

    fn failed(reason: String) -> Self {
        Self {
            status: FamilyStatus::Failed,
            reason: Some(reason),
            findings: None,
            structure: None,
            complexity: None,
            dependencies: None,
        }
    }
}

/// Run `analyze` over one materialised tree. `requested` is the caller's family list; empty
/// selects every family applicable to the detected ecosystem.
pub async fn run(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    requested: &[AnalyzeFamily],
    deadline: Instant,
    cancel: &mut Cancellation,
) -> security::Verdict {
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
    let mut checks = Vec::new();
    let mut reports = Vec::new();
    for family in families {
        let started = Instant::now();
        let run = if ecosystem.supports(family) {
            match run_family(
                tools, family, ecosystem, dir, source, target_dir, deadline, cancel,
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
        let check_status = match run.status {
            FamilyStatus::Ran => CheckStatus::Passed,
            FamilyStatus::Failed => CheckStatus::Failed,
            FamilyStatus::Unsupported => CheckStatus::Unavailable,
        };
        checks.push(Check {
            source: source.map(str::to_owned),
            name: check_name(family).to_owned(),
            status: check_status,
            exit_code: None,
            duration_ms,
            output_tail: None,
            findings: run.findings.clone(),
            reason: run.reason.clone(),
        });
        reports.push(FamilyReport {
            family: family.as_str().to_owned(),
            status: run.status,
            reason: run.reason,
            findings: run.findings,
            structure: run.structure,
            complexity: run.complexity,
            dependencies: run.dependencies,
            duration_ms,
        });
    }
    security::Verdict::Analysis {
        source: source.map(str::to_owned),
        ecosystem: ecosystem.as_str().to_owned(),
        checks,
        families: reports,
    }
}

fn check_name(family: AnalyzeFamily) -> &'static str {
    match family {
        AnalyzeFamily::Hunts => "analysis",
        AnalyzeFamily::Structure => "analysis:structure",
        AnalyzeFamily::Complexity => "analysis:complexity",
        AnalyzeFamily::Dependency => "analysis:dependency",
        AnalyzeFamily::Quality => "analysis:quality",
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
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<FamilyRun, security::Verdict> {
    Ok(match family {
        AnalyzeFamily::Structure => run_structure(dir),
        AnalyzeFamily::Complexity => run_complexity(dir),
        AnalyzeFamily::Dependency => run_dependency(dir, ecosystem),
        AnalyzeFamily::Quality => {
            run_quality(tools, ecosystem, dir, source, target_dir, deadline, cancel).await?
        }
        AnalyzeFamily::Hunts => {
            run_hunts(tools, ecosystem, dir, source, target_dir, deadline, cancel).await?
        }
    })
}

// ── file walking ───────────────────────────────────────────────────────────────────────────

fn skip_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | ".worktrees"
            | "target"
            | "node_modules"
            | ".venv"
            | "venv"
            | "dist"
            | "build"
            | "vendor"
            | ".next"
            | ".cache"
            | "coverage"
            | "__pycache__"
            | ".gradle"
            | "obj"
    )
}

/// The tree's relative file paths, sorted and bounded at `max_files`.
fn collect_source_files(dir: &Path, max_files: usize) -> (Vec<String>, bool) {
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
                if skip_dir(name) {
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

fn read_bounded(dir: &Path, relative: &str) -> Option<String> {
    let path = dir.join(relative);
    let metadata = std::fs::metadata(&path).ok()?;
    if metadata.len() > MAX_ANALYZE_FILE_BYTES as u64 {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

// ── structure ──────────────────────────────────────────────────────────────────────────────

fn run_structure(dir: &Path) -> FamilyRun {
    let (files, mut truncated) = collect_source_files(dir, MAX_ANALYSIS_FILES);
    let mut outline = symbols::Outline::default();
    let mut languages: BTreeMap<String, u64> = BTreeMap::new();
    let mut loc: u64 = 0;
    let mut counted: u64 = 0;
    for relative in &files {
        let Some(text) = read_bounded(dir, relative) else {
            truncated = true;
            continue;
        };
        counted = counted.saturating_add(1);
        loc = loc.saturating_add(u64::try_from(text.lines().count()).unwrap_or(u64::MAX));
        let language = symbols::language_name(relative);
        if languages.len() < MAX_STRUCTURE_LANGUAGES || languages.contains_key(&language) {
            *languages.entry(language).or_insert(0) += 1;
        } else {
            truncated = true;
        }
        symbols::parse_file(relative, &text, &mut outline);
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
        dependencies: None,
    }
}

// ── complexity ─────────────────────────────────────────────────────────────────────────────

fn run_complexity(dir: &Path) -> FamilyRun {
    let (files, mut truncated) = collect_source_files(dir, MAX_ANALYSIS_FILES);
    let mut metrics: Vec<symbols::FunctionMetric> = Vec::new();
    for relative in &files {
        if metrics.len() >= MAX_ANALYSIS_FUNCTIONS {
            truncated = true;
            break;
        }
        let Some(text) = read_bounded(dir, relative) else {
            truncated = true;
            continue;
        };
        let limit = MAX_ANALYSIS_FUNCTIONS - metrics.len();
        let found = symbols::function_metrics(relative, &text, limit);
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
        dependencies: None,
    }
}

// ── dependency inventory ───────────────────────────────────────────────────────────────────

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
                dependencies: Some(inventory),
            }
        }
        Err(FamilyError::Unsupported(reason)) => FamilyRun::unsupported(reason),
        Err(FamilyError::Failed(reason)) => FamilyRun::failed(reason),
    }
}

fn dependency_inventory(
    dir: &Path,
    ecosystem: AnalyzeEcosystem,
) -> Result<DependencyInventory, FamilyError> {
    match ecosystem {
        AnalyzeEcosystem::Rust => rust_dependencies(dir, ecosystem),
        AnalyzeEcosystem::Python => python_dependencies(dir, ecosystem),
        AnalyzeEcosystem::JavaScript | AnalyzeEcosystem::TypeScript => {
            npm_dependencies(dir, ecosystem)
        }
        AnalyzeEcosystem::Go => go_dependencies(dir, ecosystem),
        other => Err(FamilyError::Unsupported(format!(
            "no dependency lockfile or manifest inventory for {} trees",
            other.display()
        ))),
    }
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

fn rust_dependencies(
    dir: &Path,
    ecosystem: AnalyzeEcosystem,
) -> Result<DependencyInventory, FamilyError> {
    let lock_path = dir.join("Cargo.lock");
    if lock_path.is_file() {
        let text = std::fs::read_to_string(&lock_path).map_err(|error| {
            FamilyError::Failed(format!("Cargo.lock could not be read: {error}"))
        })?;
        let lock: CargoLock = toml::from_str(&text)
            .map_err(|error| FamilyError::Failed(format!("Cargo.lock is not TOML: {error}")))?;
        let items = lock
            .package
            .into_iter()
            .map(|package| DependencyItem {
                name: package.name,
                version: package.version,
                kind: "locked".to_owned(),
                path: "Cargo.lock".to_owned(),
            })
            .collect();
        return Ok(bounded_inventory(
            ecosystem,
            vec!["Cargo.lock".to_owned()],
            items,
        ));
    }
    let manifest = dir.join("Cargo.toml");
    if !manifest.is_file() {
        return Err(FamilyError::Unsupported(
            "no Cargo.lock or Cargo.toml manifest for this Rust tree".to_owned(),
        ));
    }
    let text = std::fs::read_to_string(&manifest)
        .map_err(|error| FamilyError::Failed(format!("Cargo.toml could not be read: {error}")))?;
    let value: toml::Value = toml::from_str(&text)
        .map_err(|error| FamilyError::Failed(format!("Cargo.toml is not TOML: {error}")))?;
    let mut items = Vec::new();
    for (table, kind) in [
        ("dependencies", "direct"),
        ("dev-dependencies", "dev"),
        ("build-dependencies", "build"),
    ] {
        if let Some(dependencies) = value.get(table).and_then(toml::Value::as_table) {
            for (name, spec) in dependencies {
                let version = match spec {
                    toml::Value::String(version) => Some(version.clone()),
                    other => other
                        .get("version")
                        .and_then(toml::Value::as_str)
                        .map(str::to_owned),
                };
                items.push(DependencyItem {
                    name: name.clone(),
                    version,
                    kind: kind.to_owned(),
                    path: "Cargo.toml".to_owned(),
                });
            }
        }
    }
    Ok(bounded_inventory(
        ecosystem,
        vec!["Cargo.toml".to_owned()],
        items,
    ))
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

#[allow(clippy::too_many_lines)] // reason: one manifest/lockfile parser family per ecosystem.
fn python_dependencies(
    dir: &Path,
    ecosystem: AnalyzeEcosystem,
) -> Result<DependencyInventory, FamilyError> {
    let lock_path = dir.join("uv.lock");
    if lock_path.is_file() {
        let text = std::fs::read_to_string(&lock_path)
            .map_err(|error| FamilyError::Failed(format!("uv.lock could not be read: {error}")))?;
        let lock: UvLock = toml::from_str(&text)
            .map_err(|error| FamilyError::Failed(format!("uv.lock is not TOML: {error}")))?;
        let items = lock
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
                path: "uv.lock".to_owned(),
            })
            .collect();
        return Ok(bounded_inventory(
            ecosystem,
            vec!["uv.lock".to_owned()],
            items,
        ));
    }
    let manifest = dir.join("pyproject.toml");
    if manifest.is_file() {
        let text = std::fs::read_to_string(&manifest).map_err(|error| {
            FamilyError::Failed(format!("pyproject.toml could not be read: {error}"))
        })?;
        let value: toml::Value = toml::from_str(&text)
            .map_err(|error| FamilyError::Failed(format!("pyproject.toml is not TOML: {error}")))?;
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
                        path: "pyproject.toml".to_owned(),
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
                        if let Some((name, version)) =
                            dependency.as_str().and_then(parse_requirement)
                        {
                            items.push(DependencyItem {
                                name,
                                version,
                                kind: kind.to_owned(),
                                path: "pyproject.toml".to_owned(),
                            });
                        }
                    }
                }
            }
        }
        return Ok(bounded_inventory(
            ecosystem,
            vec!["pyproject.toml".to_owned()],
            items,
        ));
    }
    if let Some(requirements) = security::requirements_file(dir) {
        let path = dir.join(&requirements);
        let text = std::fs::read_to_string(&path).map_err(|error| {
            FamilyError::Failed(format!("{requirements} could not be read: {error}"))
        })?;
        let items = text
            .lines()
            .filter_map(parse_requirement)
            .map(|(name, version)| DependencyItem {
                name,
                version,
                kind: "requirement".to_owned(),
                path: requirements.clone(),
            })
            .collect();
        return Ok(bounded_inventory(ecosystem, vec![requirements], items));
    }
    Err(FamilyError::Unsupported(
        "no uv.lock, pyproject.toml or requirements file for this Python tree".to_owned(),
    ))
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

fn npm_dependencies(
    dir: &Path,
    ecosystem: AnalyzeEcosystem,
) -> Result<DependencyInventory, FamilyError> {
    let lock_path = dir.join("package-lock.json");
    if lock_path.is_file() {
        let text = std::fs::read_to_string(&lock_path).map_err(|error| {
            FamilyError::Failed(format!("package-lock.json could not be read: {error}"))
        })?;
        let value: Value = serde_json::from_str(&text).map_err(|error| {
            FamilyError::Failed(format!("package-lock.json is not JSON: {error}"))
        })?;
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
                    path: "package-lock.json".to_owned(),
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
                    path: "package-lock.json".to_owned(),
                });
            }
        }
        return Ok(bounded_inventory(
            ecosystem,
            vec!["package-lock.json".to_owned()],
            items,
        ));
    }
    let manifest = dir.join("package.json");
    if !manifest.is_file() {
        return Err(FamilyError::Unsupported(
            "no package-lock.json or package.json manifest for this JavaScript tree".to_owned(),
        ));
    }
    let text = std::fs::read_to_string(&manifest)
        .map_err(|error| FamilyError::Failed(format!("package.json could not be read: {error}")))?;
    let value: Value = serde_json::from_str(&text)
        .map_err(|error| FamilyError::Failed(format!("package.json is not JSON: {error}")))?;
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
                    path: "package.json".to_owned(),
                });
            }
        }
    }
    Ok(bounded_inventory(
        ecosystem,
        vec!["package.json".to_owned()],
        items,
    ))
}

fn package_name_from_lock_path(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    trimmed
        .rsplit_once("node_modules/")
        .map_or(trimmed, |(_, name)| name)
        .to_owned()
}

fn go_dependencies(
    dir: &Path,
    ecosystem: AnalyzeEcosystem,
) -> Result<DependencyInventory, FamilyError> {
    let manifest = dir.join("go.mod");
    if !manifest.is_file() {
        return Err(FamilyError::Unsupported(
            "no go.mod manifest for this Go tree".to_owned(),
        ));
    }
    let text = std::fs::read_to_string(&manifest)
        .map_err(|error| FamilyError::Failed(format!("go.mod could not be read: {error}")))?;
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
                push_go_require(rest, indirect, &mut items);
            }
            continue;
        }
        if in_require {
            if line == ")" {
                in_require = false;
                continue;
            }
            push_go_require(line, indirect, &mut items);
        }
    }
    Ok(bounded_inventory(
        ecosystem,
        vec!["go.mod".to_owned()],
        items,
    ))
}

fn push_go_require(line: &str, indirect: bool, items: &mut Vec<DependencyItem>) {
    let mut tokens = line.split_whitespace();
    let Some(name) = tokens.next() else {
        return;
    };
    let version = tokens.next().map(str::to_owned);
    items.push(DependencyItem {
        name: name.to_owned(),
        version,
        kind: if indirect { "indirect" } else { "direct" }.to_owned(),
        path: "go.mod".to_owned(),
    });
}

// ── quality and hunts ──────────────────────────────────────────────────────────────────────

async fn run_quality(
    tools: &Tools,
    ecosystem: AnalyzeEcosystem,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<FamilyRun, security::Verdict> {
    match ecosystem {
        AnalyzeEcosystem::Rust => {
            run_clippy(tools, dir, source, target_dir, deadline, cancel, false).await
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

async fn run_hunts(
    tools: &Tools,
    ecosystem: AnalyzeEcosystem,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<FamilyRun, security::Verdict> {
    match ecosystem {
        AnalyzeEcosystem::Rust => {
            run_clippy(tools, dir, source, target_dir, deadline, cancel, true).await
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

async fn run_clippy(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
    hunts: bool,
) -> Result<FamilyRun, security::Verdict> {
    if !security::tool_available(tools.cargo) {
        return Ok(FamilyRun::unsupported(tool_missing_reason(
            "cargo",
            AnalyzeEcosystem::Rust,
            if hunts { "hunts" } else { "quality" },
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
    let args: Vec<&str> = if hunts {
        base.iter().chain(security_lints.iter()).copied().collect()
    } else {
        base.to_vec()
    };
    let started = Instant::now();
    let outcome =
        security::run_tool(tools.cargo, &args, dir, target_dir, &[], deadline, cancel).await;
    let name = if hunts {
        "analysis"
    } else {
        "analysis:quality"
    };
    finish_findings_run(
        source,
        name,
        outcome,
        security::parse_clippy,
        &[Some(0)],
        dir,
        started,
    )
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
                dependencies: None,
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
                dependencies: None,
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
                Stop::Exited(code) => code,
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
                dependencies: None,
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
                Stop::Exited(code) => code,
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
                dependencies: None,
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
                Stop::Exited(code) => code,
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
                dependencies: None,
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

    #[test]
    fn applicable_families_never_advertise_what_an_ecosystem_cannot_run() {
        assert_eq!(
            AnalyzeEcosystem::Rust.applicable(),
            &[
                AnalyzeFamily::Structure,
                AnalyzeFamily::Complexity,
                AnalyzeFamily::Dependency,
                AnalyzeFamily::Quality,
                AnalyzeFamily::Hunts,
            ]
        );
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
        assert_eq!(AnalyzeEcosystem::Html.applicable().len(), 0);
        assert_eq!(AnalyzeEcosystem::Shell.applicable().len(), 0);
        let java_families = &[
            AnalyzeFamily::Structure,
            AnalyzeFamily::Complexity,
            AnalyzeFamily::Quality,
            AnalyzeFamily::Hunts,
        ];
        assert_eq!(AnalyzeEcosystem::Java.applicable(), java_families);
        assert_eq!(AnalyzeEcosystem::CSharp.applicable(), java_families);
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

        let structure = run_structure(&dir);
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
        let complexity = run_complexity(&dir);
        let report = complexity.complexity.expect("complexity report");
        assert_eq!(report.top.len(), MAX_COMPLEXITY_TOP);
        assert!(report.truncated, "top-N truncation is flagged");
        assert!(report.functions >= MAX_COMPLEXITY_TOP);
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
}
