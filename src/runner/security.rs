//! Security scans and static analysis for a materialised tree, run in the job Pod.
//!
//! Two kinds share this module because they share one rule: **a report is only green when the
//! tool actually ran and its output parsed**. The tool's exit code and its JSON report decide
//! that; the presence of findings never flips a check to failed, because a finding is the data
//! the caller came for, not a malfunction.
//!
//! * `scan` is ecosystem-agnostic for secrets (betterleaks), manifest-driven for dependencies
//!   (`Cargo.lock` → cargo-audit; `uv.lock`/`pyproject.toml`/`requirements*.txt` → pip-audit;
//!   any other known lockfile → `trivy fs`), and runs `trivy config` when the tree carries `IaC`
//!   files. An ecosystem with no scanner is an `unavailable` check with a reason — never silence.
//! * `analyze` delegates to [`crate::runner::analysis`], which detects the ecosystem from the
//!   tree (not from `input.profile`) and runs the requested structure, complexity, dependency,
//!   quality and hunts families. The tree-marker detection below is shared by `scan`,
//!   `crate_map` and the analysis families.
//!
//! The scanned tree is untrusted input. Scanner argv is compiled in; a repository cannot name a
//! binary or an argument. Betterleaks always runs with `--redact`, so a matched secret never
//! reaches the result; its config is the repository's own `.betterleaks.toml` when present
//! (the estate's convention: a repository owns its allowlist) and the image's vendored fleet
//! config otherwise. The config source and its sha256 are recorded on the check.

use std::path::Path;

use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use crate::domain::JobKind;
use crate::runner::PYTHON_INSTALL_DIR;
use crate::runner::exec::{Cancellation, ChildCtx, Mode, Outcome, Stop, run_child};
use crate::runner::reports::parse_trivy;
use crate::runner::result::{Check, CheckStatus, FamilyReport, Finding, Findings};

/// The fixed path `uv export` writes the audit requirements to. The steps of one unit run
/// sequentially, so one path is enough and no payload chooses it.
const AUDIT_REQUIREMENTS: &str = "/tmp/coding-audit-requirements.txt";
/// The throwaway environment pip-audit inspects. Built by uv (never by `venv`/ensurepip, which
/// aborts inside the uv-managed `CPython`), so the audit needs no venv of pip-audit's own.
const AUDIT_VENV: &str = "/tmp/coding-audit-venv";
const AUDIT_PYTHON: &str = "/tmp/coding-audit-venv/bin/python";
const AUDIT_SITE: &str = "/tmp/coding-audit-venv/lib/python3.14/site-packages";
/// pip-audit's cache path. It MUST be passed explicitly: without `--cache-dir`, pip-audit asks
/// platformdirs for a user cache dir, and platformdirs refuses ANY path under a world-writable,
/// non-sticky directory — which is exactly the kata Pod's `/tmp` emptyDir — with
/// `PermissionError: /tmp, writable by another user`. Reproduced 2026-12-04 in the deployed
/// image with `/tmp` mode 0777: bare `--path` fails, `--cache-dir` succeeds with a JSON report.
const AUDIT_CACHE: &str = "/tmp/coding-audit-cache";

/// Where the runner image installs the scanner binaries and the fleet betterleaks config.
pub const IMAGE_BETTERLEAKS: &str = "betterleaks";
pub const IMAGE_CARGO_AUDIT: &str = "cargo-audit";
pub const IMAGE_CARGO_DENY: &str = "cargo-deny";
pub const IMAGE_PIP_AUDIT: &str = "/opt/uv/tools/pip-audit/bin/pip-audit";
pub const IMAGE_RUFF: &str = "/opt/uv/tools/ruff/bin/ruff";
pub const IMAGE_FLEET_CONFIG: &str = "/opt/betterleaks/fleet.toml";
pub const IMAGE_SEMGREP: &str = "/opt/uv/tools/semgrep/bin/semgrep";
/// The pinned community ruleset, one directory per language (`typescript`, `go`, ...).
pub const IMAGE_SEMGREP_RULES: &str = "/opt/semgrep-rules";
/// The SBOM cataloguer and the image vulnerability scanner, both on the image's `PATH`.
pub const IMAGE_SYFT: &str = "syft";
pub const IMAGE_TRIVY: &str = "trivy";
/// The crates.io sparse index base URL the Rust outdated lookup reads. A field on [`Tools`] so
/// tests can point the lookup at a local fixture without inventing a payload-chosen URL.
pub const IMAGE_CRATES_INDEX: &str = "https://index.crates.io";

/// trivy's cache path inside the Pod's `/tmp`, shared by the `IaC` and dependency scans.
const TRIVY_CACHE: &str = "/tmp/trivy-cache";

/// The scanner binaries. A struct, not a constant at each call site, so tests can point a job at
/// fixture executables without inventing a payload-chosen argv.
#[derive(Debug, Clone, Copy)]
pub struct Tools {
    pub betterleaks: &'static str,
    pub cargo: &'static str,
    pub cargo_nextest: &'static str,
    pub uv: &'static str,
    pub cargo_audit: &'static str,
    pub cargo_deny: &'static str,
    pub pip_audit: &'static str,
    pub ruff: &'static str,
    pub semgrep: &'static str,
    pub semgrep_rules: &'static str,
    pub syft: &'static str,
    pub trivy: &'static str,
    pub fleet_config: &'static str,
    pub eslint: &'static str,
    pub prettier: &'static str,
    pub tsc: &'static str,
    pub bun: &'static str,
    pub npm: &'static str,
    pub pnpm: &'static str,
    pub go: &'static str,
    pub gofmt: &'static str,
    pub cmake: &'static str,
    pub ctest: &'static str,
    pub make: &'static str,
    pub clang_format: &'static str,
    pub mvn: &'static str,
    pub gradle: &'static str,
    pub google_java_format: &'static str,
    pub dotnet: &'static str,
    pub crates_index: &'static str,
}

impl Tools {
    /// Resolve a compiled-in plan step's program name to the executable to spawn. Production
    /// uses the name itself; tests point fixtures through these fields so no test mutates `PATH`.
    #[must_use]
    pub fn program(&self, name: &'static str) -> &'static str {
        match name {
            "cargo-nextest" => self.cargo_nextest,
            "bun" => self.bun,
            "npm" => self.npm,
            "pnpm" => self.pnpm,
            "eslint" => self.eslint,
            "prettier" => self.prettier,
            "tsc" => self.tsc,
            "go" => self.go,
            "gofmt" => self.gofmt,
            "cmake" => self.cmake,
            "ctest" => self.ctest,
            "make" => self.make,
            "clang-format" => self.clang_format,
            "mvn" => self.mvn,
            "gradle" => self.gradle,
            "google-java-format" => self.google_java_format,
            "dotnet" => self.dotnet,
            other => other,
        }
    }
}

impl Default for Tools {
    fn default() -> Self {
        Self {
            betterleaks: IMAGE_BETTERLEAKS,
            cargo: "cargo",
            cargo_nextest: "cargo-nextest",
            uv: "uv",
            cargo_audit: IMAGE_CARGO_AUDIT,
            cargo_deny: IMAGE_CARGO_DENY,
            pip_audit: IMAGE_PIP_AUDIT,
            ruff: IMAGE_RUFF,
            semgrep: IMAGE_SEMGREP,
            semgrep_rules: IMAGE_SEMGREP_RULES,
            syft: IMAGE_SYFT,
            trivy: IMAGE_TRIVY,
            fleet_config: IMAGE_FLEET_CONFIG,
            eslint: "eslint",
            prettier: "prettier",
            tsc: "tsc",
            bun: "bun",
            npm: "npm",
            pnpm: "pnpm",
            go: "go",
            gofmt: "gofmt",
            cmake: "cmake",
            ctest: "ctest",
            make: "make",
            clang_format: "clang-format",
            mvn: "mvn",
            gradle: "gradle",
            google_java_format: "google-java-format",
            dotnet: "dotnet",
            crates_index: IMAGE_CRATES_INDEX,
        }
    }
}

/// What running one unit produced.
pub enum Verdict {
    /// The checks this unit's scanners produced (each may itself be `unavailable`).
    Checks(Vec<Check>),
    /// The per-family report of an `analyze` unit.
    Analysis {
        /// The named source, for a multi-source job.
        source: Option<String>,
        /// The detected ecosystem (`rust`, `python`, `typescript`, …).
        ecosystem: String,
        /// One check per requested family.
        checks: Vec<Check>,
        /// One report per requested family.
        families: Vec<FamilyReport>,
        /// Complete report payloads staged for the job artifact transport, when requested.
        artifacts: Vec<crate::runner::result::ReportArtifact>,
    },
    /// Nothing here can be analysed; the job is `unsupported`, never green.
    Unsupported(String),
    /// The job deadline was reached.
    TimedOut(String),
    /// SIGTERM arrived (the Pod is being deleted).
    Cancelled(String),
}

/// One dependency-related manifest or lockfile found below the job root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DependencyFile {
    /// Path relative to the job root, `/`-separated (e.g. `services/api/poetry.lock`).
    pub(crate) path: String,
    /// Relative directory holding the file (empty string for the root).
    pub(crate) dir: String,
    /// Lowercased basename used for matching.
    pub(crate) name: String,
}

/// How one detected dependency manifest is audited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DependencyAudit {
    /// `cargo-audit audit --json` in the manifest directory.
    CargoAudit,
    /// `uv export` followed by `pip-audit` through a throwaway `uv` venv.
    Uv,
    /// `pip-audit` over a requirements/constraints file through a throwaway `uv` venv.
    Requirements,
    /// `trivy fs` at the tree root (trivy reports per-target paths itself).
    Trivy,
    /// A recognisable project whose lockfile is missing, or whose tool is absent.
    Unavailable(String),
}

/// One auditable dependency manifest/lockfile in the tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DependencyTarget {
    /// Ecosystem identity recorded on the check/finding (e.g. `cargo`, `poetry`, `bun`).
    pub(crate) ecosystem: &'static str,
    /// Path relative to the job root.
    pub(crate) path: String,
    /// Relative directory holding the manifest (empty string for the root).
    pub(crate) dir: String,
    /// Basename as it appears on disk.
    pub(crate) name: String,
    pub(crate) audit: DependencyAudit,
}

/// Depth bound for the bounded dependency walk.
const MAX_DEPENDENCY_DEPTH: usize = 8;
/// Cap on dependency manifests/lockfiles collected from one tree.
const MAX_DEPENDENCY_FILES: usize = 512;
/// Cap on directory entries visited by the dependency walk.
const MAX_DEPENDENCY_ENTRIES: usize = 20_000;

/// Whether `name` (lowercased) is a dependency manifest or lockfile this module understands.
fn is_dependency_file(name: &str) -> bool {
    if name.starts_with("requirements") || name.starts_with("constraints") {
        return Path::new(name)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("txt"));
    }
    matches!(
        name,
        "cargo.lock"
            | "cargo.toml"
            | "uv.lock"
            | "pyproject.toml"
            | "poetry.lock"
            | "pipfile.lock"
            | "environment.yml"
            | "environment.yaml"
            | "package-lock.json"
            | "package.json"
            | "bun.lock"
            | "bun.lockb"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "go.mod"
            | "go.sum"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "packages.lock.json"
            | "packages.config"
            | "composer.lock"
            | "gemfile.lock"
            | "mix.lock"
            | "pubspec.lock"
    )
}

/// Collect every recognized dependency manifest/lockfile below `dir`, bounded by depth, visited
/// entries and collected files. Directories that hold build output or vendored trees are skipped.
pub(crate) fn dependency_files(dir: &Path) -> Vec<DependencyFile> {
    fn walk(
        dir: &Path,
        dir_rel: &str,
        depth: usize,
        entries: &mut usize,
        files: &mut Vec<DependencyFile>,
    ) {
        if depth > MAX_DEPENDENCY_DEPTH
            || *entries >= MAX_DEPENDENCY_ENTRIES
            || files.len() >= MAX_DEPENDENCY_FILES
        {
            return;
        }
        let Ok(read) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in read.flatten() {
            if *entries >= MAX_DEPENDENCY_ENTRIES || files.len() >= MAX_DEPENDENCY_FILES {
                return;
            }
            *entries += 1;
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let actual = entry.file_name().to_string_lossy().into_owned();
            let lower = actual.to_ascii_lowercase();
            if kind.is_dir() {
                if matches!(
                    lower.as_str(),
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
                ) {
                    continue;
                }
                let child_rel = if dir_rel.is_empty() {
                    actual.clone()
                } else {
                    format!("{dir_rel}/{actual}")
                };
                walk(&entry.path(), &child_rel, depth + 1, entries, files);
                continue;
            }
            if !kind.is_file() || !is_dependency_file(&lower) {
                continue;
            }
            let path = if dir_rel.is_empty() {
                actual.clone()
            } else {
                format!("{dir_rel}/{actual}")
            };
            files.push(DependencyFile {
                path,
                dir: dir_rel.to_owned(),
                name: lower,
            });
        }
    }
    let mut entries = 0usize;
    let mut files = Vec::new();
    walk(dir, "", 0, &mut entries, &mut files);
    files.sort_by(|left, right| left.path.cmp(&right.path));
    files
}

/// The first file in `files` with one of `names`, in the given preference order.
fn first_named<'a>(files: &'a [DependencyFile], names: &[&str]) -> Option<&'a DependencyFile> {
    names
        .iter()
        .find_map(|wanted| files.iter().find(|file| file.name == *wanted))
}

/// Resolve the recognized files of one tree into auditable targets (per manifest/ecosystem).
///
/// One primary manifest is chosen per ecosystem family in each directory so a project that keeps
/// both a lockfile and its manifest is audited once, from the resolved lockfile.
#[allow(clippy::too_many_lines)] // reason: one precedence table for every supported ecosystem.
pub(crate) fn dependency_targets_for_files(
    root: &Path,
    files: &[DependencyFile],
) -> Vec<DependencyTarget> {
    let mut by_dir: std::collections::BTreeMap<&str, Vec<&DependencyFile>> =
        std::collections::BTreeMap::new();
    for file in files {
        by_dir.entry(file.dir.as_str()).or_default().push(file);
    }
    let mut targets = Vec::new();
    for entries in by_dir.into_values() {
        let owned: Vec<DependencyFile> = entries.into_iter().cloned().collect();
        let push = |targets: &mut Vec<DependencyTarget>,
                    file: &DependencyFile,
                    ecosystem: &'static str,
                    audit: DependencyAudit| {
            targets.push(DependencyTarget {
                ecosystem,
                path: file.path.clone(),
                dir: file.dir.clone(),
                name: file.name.clone(),
                audit,
            });
        };
        if let Some(file) = first_named(&owned, &["cargo.lock"]) {
            push(&mut targets, file, "cargo", DependencyAudit::CargoAudit);
        }
        if let Some(file) = first_named(&owned, &["uv.lock"]) {
            push(&mut targets, file, "uv", DependencyAudit::Uv);
        } else if let Some(file) = first_named(&owned, &["poetry.lock"]) {
            push(&mut targets, file, "poetry", DependencyAudit::Trivy);
        } else if let Some(file) = first_named(&owned, &["pipfile.lock"]) {
            push(&mut targets, file, "pipenv", DependencyAudit::Trivy);
        } else if let Some(file) = first_named(&owned, &["environment.yml", "environment.yaml"]) {
            push(&mut targets, file, "conda", DependencyAudit::Trivy);
        } else if let Some(file) = first_named(&owned, &["pyproject.toml"]) {
            // A Poetry project must not be sent to `uv export --locked`: it would fail for the
            // wrong reason. Without `poetry.lock` there is no resolved graph to audit.
            let poetry = root.join(&file.path);
            let is_poetry =
                std::fs::read_to_string(&poetry).is_ok_and(|text| text.contains("[tool.poetry]"));
            if is_poetry {
                push(
                    &mut targets,
                    file,
                    "poetry",
                    DependencyAudit::Unavailable(
                        "Poetry project has no poetry.lock; only a resolved poetry.lock can be \
                         audited (run `poetry lock` first)"
                            .to_owned(),
                    ),
                );
            } else {
                push(&mut targets, file, "python", DependencyAudit::Uv);
            }
        } else if let Some(file) = owned.iter().find(|file| {
            file.name.starts_with("requirements") || file.name.starts_with("constraints")
        }) {
            push(
                &mut targets,
                file,
                "requirements",
                DependencyAudit::Requirements,
            );
        }
        for (ecosystem, names) in [
            ("npm", &["package-lock.json"][..]),
            ("bun", &["bun.lock", "bun.lockb"][..]),
            ("yarn", &["yarn.lock"][..]),
            ("pnpm", &["pnpm-lock.yaml"][..]),
        ] {
            if let Some(file) = first_named(&owned, names) {
                push(&mut targets, file, ecosystem, DependencyAudit::Trivy);
                break;
            }
        }
        if let Some(file) = first_named(&owned, &["go.mod", "go.sum"]) {
            push(&mut targets, file, "go", DependencyAudit::Trivy);
        }
        if let Some(file) = first_named(&owned, &["pom.xml"]) {
            push(&mut targets, file, "maven", DependencyAudit::Trivy);
        } else if let Some(file) = first_named(&owned, &["build.gradle", "build.gradle.kts"]) {
            push(&mut targets, file, "gradle", DependencyAudit::Trivy);
        }
        if let Some(file) = first_named(&owned, &["packages.lock.json", "packages.config"]) {
            push(&mut targets, file, "nuget", DependencyAudit::Trivy);
        }
        for (ecosystem, name) in [
            ("composer", "composer.lock"),
            ("bundler", "gemfile.lock"),
            ("hex", "mix.lock"),
            ("pub", "pubspec.lock"),
        ] {
            if let Some(file) = first_named(&owned, &[name]) {
                push(&mut targets, file, ecosystem, DependencyAudit::Trivy);
            }
        }
    }
    targets.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.ecosystem.cmp(right.ecosystem))
    });
    targets
}

/// Resolve the auditable dependency targets of a tree.
#[cfg(test)]
pub(crate) fn dependency_targets(dir: &Path) -> Vec<DependencyTarget> {
    let files = dependency_files(dir);
    dependency_targets_for_files(dir, &files)
}

/// Directories below `dir` that carry a `Cargo.toml`, for the cargo-deny check.
pub(crate) fn cargo_manifest_dirs(files: &[DependencyFile]) -> Vec<String> {
    let mut dirs: Vec<String> = files
        .iter()
        .filter(|file| file.name == "cargo.toml")
        .map(|file| file.dir.clone())
        .collect();
    dirs.sort();
    dirs.dedup();
    dirs
}

/// The path of a repository `deny.toml` relative to `manifest_dir`, if the tree carries one.
fn deny_config_for(root: &Path, manifest_dir: &str) -> Option<String> {
    let in_manifest = ["deny.toml", ".cargo/deny.toml"]
        .iter()
        .find(|relative| root.join(manifest_dir).join(relative).is_file());
    if let Some(relative) = in_manifest {
        return Some((*relative).to_owned());
    }
    let in_root = ["deny.toml", ".cargo/deny.toml"]
        .iter()
        .find(|relative| root.join(relative).is_file())?;
    let depth = manifest_dir
        .split('/')
        .filter(|part| !part.is_empty())
        .count();
    if depth == 0 {
        return Some((*in_root).to_owned());
    }
    let mut relative = "../".repeat(depth);
    relative.push_str(in_root);
    Some(relative)
}

/// Run `kind` for one materialised tree.
pub async fn run_unit(
    tools: &Tools,
    kind: JobKind,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Verdict {
    match kind {
        JobKind::Scan => scan(tools, dir, source, target_dir, deadline, cancel).await,
        JobKind::Analyze => {
            crate::runner::analysis::run(tools, dir, source, target_dir, None, deadline, cancel)
                .await
        }
        _ => Verdict::Unsupported(format!("kind {} is not a security kind", kind.as_str())),
    }
}

/// `analyze` with an explicit family/scope/options spec; an absent spec or empty family list
/// selects every family applicable to the detected ecosystem. `base_dir` is the materialised
/// base-revision snapshot when the worker supplied one (`analyze.base_snapshot`).
#[allow(clippy::too_many_arguments)] // reason: mirrors the analysis dispatcher call shape.
pub async fn run_analyze(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    spec: Option<&crate::domain::AnalyzeSpec>,
    base_dir: Option<&Path>,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Verdict {
    crate::runner::analysis::run_with_base(
        tools, dir, source, target_dir, spec, base_dir, deadline, cancel,
    )
    .await
}

/// `scan`: secrets always, dependencies by manifest, infrastructure as code when the tree has it.
async fn scan(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Verdict {
    let secret = match scan_secrets(tools, dir, source, target_dir, deadline, cancel).await {
        Ok(check) => check,
        Err(stop) => return stop,
    };
    let dependencies =
        match scan_dependencies(tools, dir, source, target_dir, deadline, cancel).await {
            Ok(checks) => checks,
            Err(stop) => return stop,
        };
    let iac = match scan_iac(tools, dir, source, target_dir, deadline, cancel).await {
        Ok(check) => check,
        Err(stop) => return stop,
    };
    let mut checks = vec![secret];
    checks.extend(dependencies);
    checks.push(iac);
    Verdict::Checks(checks)
}

/// Secrets first: they are ecosystem-agnostic, and they are the fastest failure.
async fn scan_secrets(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<Check, Verdict> {
    let started = Instant::now();
    let config = betterleaks_config(tools, dir);
    let args = [
        "dir",
        "--redact",
        "--no-banner",
        "--exit-code",
        "0",
        "-f",
        "json",
        "-r",
        "-",
        "-c",
        config.path.as_str(),
        ".",
    ];
    let outcome = run_tool(
        tools.betterleaks,
        &args,
        dir,
        target_dir,
        &[],
        deadline,
        cancel,
    )
    .await;
    match outcome {
        ToolRun::TimedOut(text) => Err(Verdict::TimedOut(text)),
        ToolRun::Cancelled(text) => Err(Verdict::Cancelled(text)),
        ToolRun::CouldNotStart(error) => Ok(report_check(
            source,
            "secret",
            CheckStatus::Failed,
            None,
            Some(format!("the secret scanner could not start: {error}")),
            started,
        )),
        ToolRun::Exited(outcome) => {
            if !matches!(outcome.stop, Stop::Exited { code: Some(0), .. }) {
                return Ok(report_check(
                    source,
                    "secret",
                    CheckStatus::Failed,
                    None,
                    Some(format!(
                        "the secret scanner exited {:?}: {}",
                        outcome.stop,
                        first_line(&outcome.tail)
                    )),
                    started,
                ));
            }
            match parse_betterleaks(&outcome.stdout) {
                Ok(items) => {
                    let mut findings = Findings::bounded(items);
                    findings.truncated |= outcome.truncated;
                    Ok(report_check(
                        source,
                        "secret",
                        CheckStatus::Passed,
                        Some(findings),
                        Some(config.describe),
                        started,
                    ))
                }
                Err(reason) => Ok(failed_check(
                    source,
                    "secret",
                    with_tail(reason, &outcome.tail),
                    &outcome.tail,
                    started,
                )),
            }
        }
    }
}

/// Dependencies by every detected manifest; no manifest, no scanner (and a recorded reason).
///
/// The tree is walked recursively (bounded depth/entries/manifests) so a monorepo's manifests in
/// subdirectories are scanned too. Each manifest is its own check (all named `dependencies`) with
/// findings carrying the manifest path as `path`; a tool the image lacks is recorded as
/// `unavailable`, never a crash and never a silent pass.
async fn scan_dependencies(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<Vec<Check>, Verdict> {
    let started = Instant::now();
    let files = dependency_files(dir);
    let targets = dependency_targets_for_files(dir, &files);
    if targets.is_empty() {
        let reason = format!(
            "no dependency scanner for this tree (detected {}); the secret scan above still ran",
            describe_ecosystem(dir)
        );
        return Ok(vec![report_check(
            source,
            "dependencies",
            CheckStatus::Unavailable,
            None,
            Some(reason),
            started,
        )]);
    }
    let mut checks = Vec::new();
    let mut trivy_targets: Vec<&DependencyTarget> = Vec::new();
    for target in &targets {
        match &target.audit {
            DependencyAudit::Trivy => trivy_targets.push(target),
            DependencyAudit::CargoAudit => {
                checks.push(
                    scan_cargo_audit_target(
                        tools, dir, target, source, target_dir, deadline, cancel,
                    )
                    .await?,
                );
            }
            DependencyAudit::Uv | DependencyAudit::Requirements => {
                checks.push(
                    scan_python_target(tools, dir, target, source, target_dir, deadline, cancel)
                        .await?,
                );
            }
            DependencyAudit::Unavailable(reason) => {
                checks.push(with_manifest(
                    report_check(
                        source,
                        "dependencies",
                        CheckStatus::Unavailable,
                        None,
                        Some(reason.clone()),
                        started,
                    ),
                    target,
                ));
            }
        }
    }
    if !trivy_targets.is_empty() {
        checks.push(
            scan_dependencies_with_trivy(
                tools,
                dir,
                &trivy_targets,
                source,
                target_dir,
                deadline,
                cancel,
            )
            .await?,
        );
    }
    for manifest_dir in cargo_manifest_dirs(&files) {
        checks.push(
            scan_cargo_deny(
                tools,
                dir,
                &manifest_dir,
                source,
                target_dir,
                deadline,
                cancel,
            )
            .await?,
        );
    }
    Ok(checks)
}

/// Record the manifest identity on a check: findings carry the manifest path, and the check's
/// reason names the manifest/ecosystem.
fn with_manifest(mut check: Check, target: &DependencyTarget) -> Check {
    let identity = format!("manifest {} ({})", target.path, target.ecosystem);
    if let Some(findings) = check.findings.as_mut() {
        for finding in &mut findings.items {
            if finding.path.is_none() {
                finding.path = Some(target.path.clone());
            }
        }
    }
    check.reason = match check.reason.take() {
        Some(reason) => Some(format!("{reason}; {identity}")),
        None => Some(identity),
    };
    check
}

fn manifest_cwd(dir: &Path, target_dir_rel: &str) -> std::path::PathBuf {
    if target_dir_rel.is_empty() {
        dir.to_path_buf()
    } else {
        dir.join(target_dir_rel)
    }
}

/// A Rust lockfile audited by `cargo-audit audit --json`.
async fn scan_cargo_audit_target(
    tools: &Tools,
    dir: &Path,
    target: &DependencyTarget,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<Check, Verdict> {
    let started = Instant::now();
    if !tool_available(tools.cargo_audit) {
        return Ok(with_manifest(
            report_check(
                source,
                "dependencies",
                CheckStatus::Unavailable,
                None,
                Some(format!(
                    "not run (tool unavailable): cargo-audit is not installed in the runner image ({})",
                    tools.cargo_audit
                )),
                started,
            ),
            target,
        ));
    }
    let cwd = manifest_cwd(dir, &target.dir);
    let outcome = run_tool(
        tools.cargo_audit,
        &["audit", "--json"],
        &cwd,
        target_dir,
        &[],
        deadline,
        cancel,
    )
    .await;
    match outcome {
        ToolRun::TimedOut(text) => Err(Verdict::TimedOut(text)),
        ToolRun::Cancelled(text) => Err(Verdict::Cancelled(text)),
        outcome => Ok(with_manifest(
            classify_report(
                source,
                "dependencies",
                outcome,
                parse_cargo_audit,
                &[Some(0), Some(1)],
                started,
            ),
            target,
        )),
    }
}

/// A Python lockfile/requirements file audited through a throwaway `uv` venv and `pip-audit`.
#[allow(clippy::too_many_lines)] // reason: export, throwaway venv and pip-audit form one flow.
async fn scan_python_target(
    tools: &Tools,
    dir: &Path,
    target: &DependencyTarget,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<Check, Verdict> {
    let started = Instant::now();
    let cwd = manifest_cwd(dir, &target.dir);
    let requirements_path = match target.audit {
        DependencyAudit::Uv => {
            match export_requirements(tools, &cwd, target_dir, source, deadline, cancel).await {
                Ok(path) => path,
                Err(Verdict::Checks(mut checks)) => {
                    if let Some(check) = checks.pop() {
                        return Ok(with_manifest(check, target));
                    }
                    return Ok(with_manifest(
                        report_check(
                            source,
                            "dependencies",
                            CheckStatus::Failed,
                            None,
                            Some("the Python dependency export failed".to_owned()),
                            started,
                        ),
                        target,
                    ));
                }
                Err(stop) => return Err(stop),
            }
        }
        DependencyAudit::Requirements => {
            let basename = target
                .path
                .rsplit('/')
                .next()
                .unwrap_or(target.name.as_str());
            cwd.join(basename).to_string_lossy().into_owned()
        }
        _ => unreachable!("only Uv and Requirements reach scan_python_target"),
    };
    // Build the environment with uv — the machinery every check plan already uses inside the
    // kata VM — and audit the installed set. pip-audit's own `-r` mode creates a venv with
    // ensurepip, which aborts inside the uv-managed CPython (measured on portal-bff); `--path`
    // audits a directory of installed distributions and needs no venv. A fresh venv per manifest
    // keeps one project's packages out of the next manifest's audit.
    let _ = std::fs::remove_dir_all(AUDIT_VENV);
    for args in [
        vec!["venv", "--python", "3.14", AUDIT_VENV, "--quiet"],
        vec![
            "pip",
            "install",
            "--python",
            AUDIT_PYTHON,
            "--requirement",
            requirements_path.as_str(),
            "--quiet",
        ],
    ] {
        if let Some(check) =
            uv_step(tools, &args, &cwd, target_dir, source, deadline, cancel).await?
        {
            return Ok(with_manifest(check, target));
        }
    }
    if !tool_available(tools.pip_audit) {
        return Ok(with_manifest(
            report_check(
                source,
                "dependencies",
                CheckStatus::Unavailable,
                None,
                Some(format!(
                    "not run (tool unavailable): pip-audit is not installed in the runner image ({})",
                    tools.pip_audit
                )),
                started,
            ),
            target,
        ));
    }
    let outcome = run_tool(
        tools.pip_audit,
        &[
            "--path",
            AUDIT_SITE,
            "--cache-dir",
            AUDIT_CACHE,
            "--format",
            "json",
            "--progress-spinner",
            "off",
        ],
        &cwd,
        target_dir,
        &python_env(),
        deadline,
        cancel,
    )
    .await;
    match outcome {
        ToolRun::TimedOut(text) => Err(Verdict::TimedOut(text)),
        ToolRun::Cancelled(text) => Err(Verdict::Cancelled(text)),
        outcome => Ok(with_manifest(
            classify_report(
                source,
                "dependencies",
                outcome,
                parse_pip_audit,
                &[Some(0), Some(1)],
                started,
            ),
            target,
        )),
    }
}

/// The dependency scan for lockfiles with no native auditor: one `trivy fs` over the tree.
#[allow(clippy::too_many_lines)] // reason: availability, invocation, parsing and manifest note.
async fn scan_dependencies_with_trivy(
    tools: &Tools,
    dir: &Path,
    targets: &[&DependencyTarget],
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<Check, Verdict> {
    let started = Instant::now();
    let manifest_list = targets
        .iter()
        .map(|target| format!("{} ({})", target.path, target.ecosystem))
        .collect::<Vec<_>>()
        .join(", ");
    if !tool_available(tools.trivy) {
        return Ok(report_check(
            source,
            "dependencies",
            CheckStatus::Unavailable,
            None,
            Some(format!(
                "the runner image carries no vulnerability scanner for this lockfile \
                 (manifests: {manifest_list})"
            )),
            started,
        ));
    }
    // No `--skip-db-update`: the database is fetched per job, so a lockfile is never judged
    // against data inherited from an earlier scan.
    let outcome = run_tool(
        tools.trivy,
        &[
            "fs",
            "--scanners",
            "vuln",
            "--format",
            "json",
            "--quiet",
            "--cache-dir",
            TRIVY_CACHE,
            ".",
        ],
        dir,
        target_dir,
        &[("HOME", "/tmp")],
        deadline,
        cancel,
    )
    .await;
    match outcome {
        ToolRun::TimedOut(text) => Err(Verdict::TimedOut(text)),
        ToolRun::Cancelled(text) => Err(Verdict::Cancelled(text)),
        outcome => {
            let mut check = classify_report(
                source,
                "dependencies",
                outcome,
                parse_trivy,
                &[Some(0)],
                started,
            );
            if let Some(findings) = check.findings.as_mut() {
                for finding in &mut findings.items {
                    if finding.path.is_none() {
                        finding.path = targets.first().map(|target| target.path.clone());
                    }
                }
            }
            if check.status == CheckStatus::Passed {
                check.reason = Some(format!("lockfiles: {manifest_list}"));
            }
            Ok(check)
        }
    }
}

/// Cargo-deny: licence, ban, source and advisory checks for a Rust manifest directory.
///
/// The binary is `cargo-deny` from the runner image; a repository `deny.toml` (in the manifest
/// directory or the tree root) is passed with `--config`. JSON diagnostics arrive on stderr,
/// matching cargo-deny's `--format json` contract; a run without a `summary` line did not complete.
async fn scan_cargo_deny(
    tools: &Tools,
    dir: &Path,
    manifest_dir_rel: &str,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<Check, Verdict> {
    let started = Instant::now();
    if !tool_available(tools.cargo_deny) {
        return Ok(report_check(
            source,
            "cargo-deny",
            CheckStatus::Unavailable,
            None,
            Some(format!(
                "not run (tool unavailable): cargo-deny is not installed in the runner image ({})",
                tools.cargo_deny
            )),
            started,
        ));
    }
    let cwd = manifest_cwd(dir, manifest_dir_rel);
    let mut args = vec!["--format".to_owned(), "json".to_owned()];
    if let Some(config) = deny_config_for(dir, manifest_dir_rel) {
        args.push("--config".to_owned());
        args.push(config);
    }
    args.push("check".to_owned());
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let outcome = run_tool(
        tools.cargo_deny,
        &arg_refs,
        &cwd,
        target_dir,
        &[("HOME", "/tmp")],
        deadline,
        cancel,
    )
    .await;
    match outcome {
        ToolRun::TimedOut(text) => Err(Verdict::TimedOut(text)),
        ToolRun::Cancelled(text) => Err(Verdict::Cancelled(text)),
        outcome => Ok(classify_cargo_deny(source, outcome, started)),
    }
}

/// Infrastructure as code: `trivy config` over the tree, only when the tree is `IaC` at all. A tree
/// with no `IaC` marker is `unavailable` (there is nothing to scan), never a silent pass.
async fn scan_iac(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<Check, Verdict> {
    let started = Instant::now();
    if !has_iac_markers(dir) {
        return Ok(report_check(
            source,
            "iac",
            CheckStatus::Unavailable,
            None,
            Some(
                "no IaC files detected (Dockerfile, compose, Terraform, Kubernetes manifests, Helm)"
                    .to_owned(),
            ),
            started,
        ));
    }
    if !tool_available(tools.trivy) {
        return Ok(report_check(
            source,
            "iac",
            CheckStatus::Unavailable,
            None,
            Some("the runner image carries no IaC scanner".to_owned()),
            started,
        ));
    }
    let outcome = run_tool(
        tools.trivy,
        &[
            "config",
            "--format",
            "json",
            "--skip-check-update",
            "--skip-version-check",
            "--quiet",
            "--cache-dir",
            TRIVY_CACHE,
            ".",
        ],
        dir,
        target_dir,
        &[("HOME", "/tmp")],
        deadline,
        cancel,
    )
    .await;
    match outcome {
        ToolRun::TimedOut(text) => Err(Verdict::TimedOut(text)),
        ToolRun::Cancelled(text) => Err(Verdict::Cancelled(text)),
        outcome => Ok(classify_report(
            source,
            "iac",
            outcome,
            parse_trivy_config,
            &[Some(0)],
            started,
        )),
    }
}

/// Whether the tree carries anything an `IaC` scanner understands: a `Dockerfile*`, a compose
/// file, Terraform, a chart or kustomization, or a `k8s/`, `helm/` or `deploy/` directory.
///
/// The walk is recursive because `IaC` almost never sits at the repository root (this estate's
/// gitops repo keeps every manifest under `clusters/`). It is bounded by depth and skips the
/// directories that cannot hold the job's own `IaC`.
fn has_iac_markers(dir: &Path) -> bool {
    const MAX_DEPTH: usize = 8;
    fn walk(dir: &Path, depth: usize) -> bool {
        if depth > MAX_DEPTH {
            return false;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return false;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                if matches!(
                    name.as_str(),
                    ".git" | ".worktrees" | "target" | "node_modules" | ".venv" | "venv"
                ) {
                    continue;
                }
                if matches!(name.as_str(), "k8s" | "helm" | "deploy")
                    || walk(&entry.path(), depth + 1)
                {
                    return true;
                }
                continue;
            }
            let extension = name.rsplit_once('.').map(|(_, extension)| extension);
            if name.starts_with("dockerfile")
                || (name.starts_with("docker-compose") && matches!(extension, Some("yml" | "yaml")))
                || name == "chart.yaml"
                || name == "kustomization.yaml"
                || extension == Some("tf")
            {
                return true;
            }
        }
        false
    }
    walk(dir, 0)
}

/// Whether the runner can spawn `program` at all: an absolute fixture path must exist, and a bare
/// name (the image's `trivy`) must be on `PATH`.
pub(crate) fn tool_available(program: &str) -> bool {
    let path = Path::new(program);
    if path.components().count() > 1 {
        return path.is_file();
    }
    std::env::var_os("PATH")
        .is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(program).is_file()))
}

/// One `uv` step of the Python audit. `Ok(None)` means it succeeded; `Some(check)` is a failed
/// dependency check with the tool's own words.
async fn uv_step(
    tools: &Tools,
    args: &[&str],
    dir: &Path,
    target_dir: &Path,
    source: Option<&str>,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<Option<Check>, Verdict> {
    let started = Instant::now();
    match run_tool(
        tools.uv,
        args,
        dir,
        target_dir,
        &python_env(),
        deadline,
        cancel,
    )
    .await
    {
        ToolRun::TimedOut(text) => Err(Verdict::TimedOut(text)),
        ToolRun::Cancelled(text) => Err(Verdict::Cancelled(text)),
        ToolRun::CouldNotStart(error) => Ok(Some(uv_missing_check(
            source,
            "the Python dependency environment",
            &error,
            started,
        ))),
        ToolRun::Exited(outcome) if !matches!(outcome.stop, Stop::Exited { code: Some(0), .. }) => {
            Ok(Some(uv_step_failure(
                source,
                "the Python dependency environment",
                format!(
                    "the Python dependency environment failed: {}",
                    first_line(&outcome.tail)
                ),
                &outcome.tail,
                started,
            )))
        }
        ToolRun::Exited(_) => Ok(None),
    }
}

/// Resolve a Python tree's dependencies to a requirements file for pip-audit.
async fn export_requirements(
    tools: &Tools,
    dir: &Path,
    target_dir: &Path,
    source: Option<&str>,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<String, Verdict> {
    let started = Instant::now();
    let outcome = run_tool(
        tools.uv,
        &[
            "export",
            "--locked",
            // pip-audit installs the exported pins into a throwaway venv; hashes and the
            // project's own editable line are not installable from a requirements file there.
            "--no-hashes",
            "--no-emit-project",
            "--format",
            "requirements-txt",
            "--output-file",
            AUDIT_REQUIREMENTS,
            "--quiet",
        ],
        dir,
        target_dir,
        &python_env(),
        deadline,
        cancel,
    )
    .await;
    match outcome {
        ToolRun::TimedOut(text) => Err(Verdict::TimedOut(text)),
        ToolRun::Cancelled(text) => Err(Verdict::Cancelled(text)),
        ToolRun::CouldNotStart(error) => Err(Verdict::Checks(vec![uv_missing_check(
            source,
            "the Python dependency export",
            &error,
            started,
        )])),
        ToolRun::Exited(outcome) if !matches!(outcome.stop, Stop::Exited { code: Some(0), .. }) => {
            Err(Verdict::Checks(vec![uv_step_failure(
                source,
                "the Python dependency export",
                format!(
                    "the Python dependency export failed: {}",
                    first_line(&outcome.tail)
                ),
                &outcome.tail,
                started,
            )]))
        }
        ToolRun::Exited(_) => Ok(AUDIT_REQUIREMENTS.to_owned()),
    }
}

/// The semgrep ruleset a tree's markers select, in the documented detection order.
///
/// The markers are found anywhere in the tree: a `SvelteKit` repository keeps its only
/// `package.json`/`tsconfig.json` under `web/`, and a root-only check would answer a real
/// TypeScript tree `unsupported`.
pub(crate) fn semgrep_language(dir: &Path) -> Option<&'static str> {
    let markers = tree_markers(dir);
    if markers.package_json && markers.tsconfig {
        return Some("typescript");
    }
    if markers.package_json {
        return Some("javascript");
    }
    if markers.go_mod {
        return Some("go");
    }
    if markers.java {
        return Some("java");
    }
    if markers.ruby {
        return Some("ruby");
    }
    if markers.php {
        return Some("php");
    }
    if markers.csharp {
        return Some("csharp");
    }
    if markers.c {
        return Some("c");
    }
    None
}

/// The analyzer/semgrep markers found below `dir`, bounded by depth and skipping directories
/// that cannot hold the job's own source.
///
/// A set of independent flags is the natural shape here: each marker is only ever tested on its
/// own, and grouping them would obscure that.
#[allow(clippy::struct_excessive_bools)]
#[derive(Default)]
pub(crate) struct TreeMarkers {
    pub(crate) package_json: bool,
    pub(crate) tsconfig: bool,
    pub(crate) go_mod: bool,
    pub(crate) java: bool,
    pub(crate) ruby: bool,
    pub(crate) php: bool,
    pub(crate) csharp: bool,
    pub(crate) c: bool,
    pub(crate) html: bool,
    pub(crate) shell: bool,
}

/// Collect [`TreeMarkers`] recursively. Bounded depth and a skip-list keep a large monorepo
/// (or a vendored `node_modules`) from turning detection into a filesystem walk of the whole
/// tree.
pub(crate) fn tree_markers(dir: &Path) -> TreeMarkers {
    const MAX_DEPTH: usize = 8;
    fn walk(dir: &Path, depth: usize, markers: &mut TreeMarkers) {
        if depth > MAX_DEPTH {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                if matches!(
                    name.as_str(),
                    ".git"
                        | ".worktrees"
                        | "target"
                        | "node_modules"
                        | ".venv"
                        | "venv"
                        | "dist"
                        | "build"
                        | "vendor"
                ) {
                    continue;
                }
                walk(&entry.path(), depth + 1, markers);
                continue;
            }
            match name.as_str() {
                "package.json" => markers.package_json = true,
                "tsconfig.json" => markers.tsconfig = true,
                "go.mod" => markers.go_mod = true,
                "pom.xml" | "build.gradle" | "build.gradle.kts" => markers.java = true,
                "gemfile" => markers.ruby = true,
                "composer.json" => markers.php = true,
                "cmakelists.txt" => markers.c = true,
                _ => {}
            }
            if has_extension(&name, &["csproj", "sln"]) {
                markers.csharp = true;
            }
            if has_extension(&name, &["c", "h", "cc", "cpp", "cxx", "hpp", "hh", "hxx"]) {
                markers.c = true;
            }
            if has_extension(&name, &["html", "htm"]) {
                markers.html = true;
            }
            if has_extension(&name, &["sh"]) {
                markers.shell = true;
            }
        }
    }
    let mut markers = TreeMarkers::default();
    walk(dir, 0, &mut markers);
    markers
}

/// Whether a file name carries one of `extensions`, case-insensitively.
fn has_extension(name: &str, extensions: &[&str]) -> bool {
    Path::new(name).extension().is_some_and(|extension| {
        extensions
            .iter()
            .any(|candidate| extension.eq_ignore_ascii_case(candidate))
    })
}

/// A ruleset directory name as the ecosystem is written in a message.
pub(crate) fn language_display(language: &str) -> &'static str {
    match language {
        "typescript" => "TypeScript",
        "javascript" => "JavaScript",
        "go" => "Go",
        "java" => "Java",
        "ruby" => "Ruby",
        "php" => "PHP",
        "csharp" => "C#",
        _ => "C",
    }
}

/// A human name for what a tree is, for an `unsupported` summary.
pub(crate) fn describe_ecosystem(dir: &Path) -> &'static str {
    let markers = tree_markers(dir);
    if markers.package_json {
        "a TypeScript/JavaScript tree"
    } else if markers.html {
        "a static/HTML tree"
    } else if markers.shell {
        "a shell tree"
    } else {
        "a tree with no analyzer marker"
    }
}

/// The Python dependency manager a directory is written for, from its real markers.
///
/// `uv` owns a tree with `uv.lock`; a `[tool.poetry]` `pyproject.toml` or `poetry.lock` is Poetry,
/// and Pipenv/Conda markers are reported separately so a mutation/upgrade step can refuse
/// honestly instead of running `uv lock` or `uv export --locked` against another manager's tree.
pub(crate) fn python_manager(dir: &Path) -> &'static str {
    if dir.join("uv.lock").is_file() {
        return "uv";
    }
    if dir.join("poetry.lock").is_file() {
        return "poetry";
    }
    if let Ok(text) = std::fs::read_to_string(dir.join("pyproject.toml"))
        && text.contains("[tool.poetry]")
    {
        return "poetry";
    }
    if dir.join("Pipfile.lock").is_file() || dir.join("Pipfile").is_file() {
        return "pipenv";
    }
    if dir.join("environment.yml").is_file() || dir.join("environment.yaml").is_file() {
        return "conda";
    }
    if dir.join("pdm.lock").is_file() {
        return "pdm";
    }
    "uv"
}

/// The first requirements/constraints file at the tree root, if any.
pub(crate) fn requirements_file(dir: &Path) -> Option<String> {
    let entries = std::fs::read_dir(dir).ok()?;
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy().into_owned();
            ((name.starts_with("requirements") || name.starts_with("constraints"))
                && Path::new(&name)
                    .extension()
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("txt")))
            .then_some(name)
        })
        .collect();
    names.sort();
    names.into_iter().next()
}

/// Where betterleaks gets its rules, and what the result records about that.
struct BleaksConfig {
    path: String,
    describe: String,
}

fn betterleaks_config(tools: &Tools, dir: &Path) -> BleaksConfig {
    let repo_config = dir.join(".betterleaks.toml");
    if repo_config.is_file() {
        return BleaksConfig {
            path: repo_config.to_string_lossy().into_owned(),
            describe: format!(
                "config: repository .betterleaks.toml sha256:{}",
                sha256_file(&repo_config)
            ),
        };
    }
    let fleet = Path::new(tools.fleet_config);
    BleaksConfig {
        path: tools.fleet_config.to_owned(),
        describe: format!("config: fleet sha256:{}", sha256_file(fleet)),
    }
}

fn sha256_file(path: &Path) -> String {
    match std::fs::read(path) {
        Ok(bytes) => {
            let digest = Sha256::digest(&bytes);
            digest
                .iter()
                .fold(String::with_capacity(64), |mut out, byte| {
                    use std::fmt::Write as _;
                    let _ = write!(out, "{byte:02x}");
                    out
                })
        }
        Err(_) => "unreadable".to_owned(),
    }
}

pub(crate) enum ToolRun {
    Exited(Outcome),
    TimedOut(String),
    Cancelled(String),
    CouldNotStart(String),
}

pub(crate) async fn run_tool(
    program: &str,
    args: &[&str],
    dir: &Path,
    target_dir: &Path,
    env: &[(&str, &str)],
    deadline: Instant,
    cancel: &mut Cancellation,
) -> ToolRun {
    let ctx = ChildCtx {
        dir,
        target_dir,
        env,
        no_cache: false,
    };
    match run_child(Mode::Report, program, args, &ctx, deadline, cancel).await {
        Err(error) => ToolRun::CouldNotStart(error.to_string()),
        Ok(outcome) => match outcome.stop {
            Stop::Exited { .. } => ToolRun::Exited(outcome),
            Stop::TimedOut => {
                ToolRun::TimedOut("the job deadline was reached during a scan".to_owned())
            }
            Stop::Cancelled => {
                ToolRun::Cancelled("the job was cancelled while a scan ran".to_owned())
            }
        },
    }
}

pub(crate) fn python_env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("HOME", "/tmp"),
        ("UV_CACHE_DIR", "/tmp/uv-cache"),
        ("UV_PYTHON_INSTALL_DIR", PYTHON_INSTALL_DIR),
        ("UV_PYTHON_DOWNLOADS", "never"),
    ]
}

/// Classify a scanner's outcome by the one rule that matters: did it run?
pub(crate) fn classify_report(
    source: Option<&str>,
    name: &str,
    outcome: ToolRun,
    parse: fn(&str) -> Result<Vec<Finding>, String>,
    ran_codes: &[Option<i32>],
    started: Instant,
) -> Check {
    match outcome {
        ToolRun::TimedOut(text) | ToolRun::Cancelled(text) => {
            report_check(source, name, CheckStatus::Failed, None, Some(text), started)
        }
        ToolRun::CouldNotStart(error) => report_check(
            source,
            name,
            CheckStatus::Failed,
            None,
            Some(format!("{name} could not start: {error}")),
            started,
        ),
        ToolRun::Exited(outcome) => {
            let code = match outcome.stop {
                Stop::Exited { code, .. } => code,
                Stop::TimedOut | Stop::Cancelled => {
                    unreachable!("run_tool maps those stops to ToolRun::TimedOut/Cancelled")
                }
            };
            if !ran_codes.contains(&code) {
                return failed_check(
                    source,
                    name,
                    format!(
                        "{name} exited {}: {}",
                        code.map_or_else(|| "by signal".to_owned(), |code| code.to_string()),
                        first_line(&outcome.tail)
                    ),
                    &outcome.tail,
                    started,
                );
            }
            match parse(&outcome.stdout) {
                Ok(items) => {
                    let mut findings = Findings::bounded(items);
                    findings.truncated |= outcome.truncated;
                    report_check(
                        source,
                        name,
                        CheckStatus::Passed,
                        Some(findings),
                        None,
                        started,
                    )
                }
                Err(reason) => failed_check(
                    source,
                    name,
                    with_tail(reason, &outcome.tail),
                    &outcome.tail,
                    started,
                ),
            }
        }
    }
}

/// Classify semgrep by the same rule as every other analyzer: green only when the tool exited 0
/// and its JSON parsed. `errors[]` means semgrep skipped files: with findings it is a partial
/// run the reason records; with no findings it is a partial run only when `paths.scanned` proves
/// files were read, and a failure otherwise (an empty report is not evidence about the tree).
pub(crate) fn classify_semgrep(source: Option<&str>, outcome: ToolRun, started: Instant) -> Check {
    match outcome {
        ToolRun::TimedOut(text) | ToolRun::Cancelled(text) => report_check(
            source,
            "analysis",
            CheckStatus::Failed,
            None,
            Some(text),
            started,
        ),
        ToolRun::CouldNotStart(error) => report_check(
            source,
            "analysis",
            CheckStatus::Failed,
            None,
            Some(format!("semgrep could not start: {error}")),
            started,
        ),
        ToolRun::Exited(outcome) => {
            let code = match outcome.stop {
                Stop::Exited { code, .. } => code,
                Stop::TimedOut | Stop::Cancelled => {
                    unreachable!("run_tool maps those stops to ToolRun::TimedOut/Cancelled")
                }
            };
            if code != Some(0) {
                return failed_check(
                    source,
                    "analysis",
                    format!(
                        "semgrep exited {}: {}",
                        code.map_or_else(|| "by signal".to_owned(), |code| code.to_string()),
                        first_line(&outcome.tail)
                    ),
                    &outcome.tail,
                    started,
                );
            }
            let report = match parse_semgrep(&outcome.stdout) {
                Ok(report) => report,
                Err(reason) => {
                    return failed_check(
                        source,
                        "analysis",
                        with_tail(reason, &outcome.tail),
                        &outcome.tail,
                        started,
                    );
                }
            };
            if report.findings.is_empty() && !report.errors.is_empty() {
                // A file the type-aware parser could not read is a recorded limitation, not a
                // failed run, as long as the report proves files were scanned (semgrep's
                // `paths.scanned`). With nothing scanned, the check fails: an empty report is
                // not evidence about the tree.
                if let Some(scanned) = report.scanned.filter(|scanned| *scanned > 0) {
                    let note = format!(
                        "semgrep scanned {scanned} files; {} could not be parsed: {}",
                        report.errors.len(),
                        summarise_errors(&report.errors)
                    );
                    return report_check(
                        source,
                        "analysis",
                        CheckStatus::Passed,
                        Some(Findings::bounded(Vec::new())),
                        Some(note),
                        started,
                    );
                }
                let note = format!(
                    "semgrep reported errors and no findings: {}",
                    summarise_errors(&report.errors)
                );
                return failed_check(source, "analysis", note, &outcome.tail, started);
            }
            let mut findings = Findings::bounded(report.findings);
            findings.truncated |= outcome.truncated;
            let note = (!report.errors.is_empty()).then(|| {
                format!(
                    "partial run: semgrep reported {} errors: {}",
                    report.errors.len(),
                    summarise_errors(&report.errors)
                )
            });
            report_check(
                source,
                "analysis",
                CheckStatus::Passed,
                Some(findings),
                note,
                started,
            )
        }
    }
}

/// The first few semgrep errors, bounded so a pathological report cannot crowd out the result.
fn summarise_errors(errors: &[String]) -> String {
    let joined = errors
        .iter()
        .take(3)
        .cloned()
        .collect::<Vec<_>>()
        .join("; ");
    joined.chars().take(800).collect()
}

pub(crate) fn report_check(
    source: Option<&str>,
    name: &str,
    status: CheckStatus,
    findings: Option<Findings>,
    note: Option<String>,
    started: Instant,
) -> Check {
    Check {
        source: source.map(str::to_owned),
        name: name.to_owned(),
        status,
        exit_code: None,
        signal: None,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        output_tail: None,
        findings,
        reason: note,
    }
}

/// A parse failure's reason, plus the scanner's own last words: an empty report with no
/// explanation is exactly the evidence hole this service exists to close.
pub(crate) fn with_tail(reason: String, tail: &str) -> String {
    let last = tail
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    if last.is_empty() {
        reason
    } else {
        let last: String = last.chars().take(400).collect();
        format!("{reason}; scanner said: {last}")
    }
}

/// A failed check: the human note, plus the scanner's own stderr so the result is diagnosable.
pub(crate) fn failed_check(
    source: Option<&str>,
    name: &str,
    note: String,
    tail: &str,
    started: Instant,
) -> Check {
    let mut check = report_check(source, name, CheckStatus::Failed, None, Some(note), started);
    let tail = tail.trim();
    if !tail.is_empty() {
        check.output_tail = Some(tail.to_owned());
    }
    check
}

pub(crate) fn first_line(text: &str) -> String {
    let line = text.lines().next().unwrap_or("").trim();
    if line.is_empty() {
        "(no output)".to_owned()
    } else {
        line.chars().take(400).collect()
    }
}

/// Whether uv failed because no interpreter matching the project's Python requirement is
/// installed while managed downloads are off (`UV_PYTHON_DOWNLOADS=never`). uv's own wording,
/// measured 2026-12-12:
///
/// ```text
/// error: No interpreter found for Python ==3.12.* in managed installations or search path
/// hint: A managed Python download is available for Python ==3.12.*, but Python downloads are set to 'never'
/// ```
///
/// That is a capability gap in the runner image, not a verdict about the scanned tree.
fn uv_interpreter_unavailable(tail: &str) -> bool {
    tail.to_ascii_lowercase()
        .contains("no interpreter found for python")
}

/// A Python dependency step that did not produce its report. A missing interpreter is recorded
/// as `unavailable` (not run) on that check; any other failure stays `failed`. The unit's verdict
/// is decided by [`crate::runner::exec`] from all the checks, so one broken check cannot discard
/// a report a sibling produced (measured 2026-12-12: a dependencies check with no Python 3.12
/// took a passing secret check down with it).
fn uv_step_failure(
    source: Option<&str>,
    what: &str,
    note: String,
    tail: &str,
    started: Instant,
) -> Check {
    if uv_interpreter_unavailable(tail) {
        report_check(
            source,
            "dependencies",
            CheckStatus::Unavailable,
            None,
            Some(format!(
                "not run (tool unavailable): {what} found no Python interpreter for this project \
                 in the runner image (managed downloads are off): {}",
                first_line(tail)
            )),
            started,
        )
    } else {
        failed_check(source, "dependencies", note, tail, started)
    }
}

/// A Python dependency step whose tool could not start at all. `uv` is part of the runner image,
/// so this is the image's gap, not the tree's failure; record it as not run.
fn uv_missing_check(source: Option<&str>, what: &str, error: &str, started: Instant) -> Check {
    report_check(
        source,
        "dependencies",
        CheckStatus::Unavailable,
        None,
        Some(format!(
            "not run (tool unavailable): {what} could not start: {error}"
        )),
        started,
    )
}

// ── parsers ────────────────────────────────────────────────────────────────────────────────

/// betterleaks/gitleaks JSON: an array of `{RuleID, Description, File, StartLine, Secret}`.
fn parse_betterleaks(stdout: &str) -> Result<Vec<Finding>, String> {
    let value: Value =
        serde_json::from_str(stdout).map_err(|e| format!("the secret report is not JSON: {e}"))?;
    let list = value
        .as_array()
        .ok_or_else(|| "the secret report is not an array".to_owned())?;
    Ok(list
        .iter()
        .map(|item| Finding {
            id: item
                .get("RuleID")
                .and_then(Value::as_str)
                .unwrap_or("secret")
                .to_owned(),
            title: item
                .get("Description")
                .and_then(Value::as_str)
                .unwrap_or("a secret was detected")
                .to_owned(),
            severity: None,
            path: item.get("File").and_then(Value::as_str).map(str::to_owned),
            line: item
                .get("StartLine")
                .and_then(Value::as_u64)
                .and_then(|line| u32::try_from(line).ok()),
            package: None,
            version: None,
            latest_version: None,
            fixed_version: None,
        })
        .collect())
}

/// cargo-audit JSON: `vulnerabilities.list[].{advisory.id, advisory.title, package.name,
/// package.version}`.
fn parse_cargo_audit(stdout: &str) -> Result<Vec<Finding>, String> {
    let value: Value =
        serde_json::from_str(stdout).map_err(|e| format!("the audit report is not JSON: {e}"))?;
    let list = value
        .pointer("/vulnerabilities/list")
        .and_then(Value::as_array)
        .ok_or_else(|| "the audit report has no vulnerabilities.list".to_owned())?;
    Ok(list
        .iter()
        .map(|item| Finding {
            id: item
                .pointer("/advisory/id")
                .and_then(Value::as_str)
                .unwrap_or("advisory")
                .to_owned(),
            title: item
                .pointer("/advisory/title")
                .and_then(Value::as_str)
                .unwrap_or("a dependency advisory")
                .to_owned(),
            severity: item
                .pointer("/advisory/severity")
                .and_then(Value::as_str)
                .map(str::to_owned),
            path: None,
            line: None,
            package: item
                .pointer("/package/name")
                .and_then(Value::as_str)
                .map(str::to_owned),
            version: item
                .pointer("/package/version")
                .and_then(Value::as_str)
                .map(str::to_owned),
            latest_version: None,
            fixed_version: None,
        })
        .collect())
}

/// cargo-deny JSON lines on stderr: `{"type":"diagnostic","fields":{code, severity, message,
/// labels, graphs, advisory}}` plus the required `{"type":"summary","fields":{...}}` line that
/// proves the run completed. A run with no summary is an unreadable report, not a clean one.
#[allow(clippy::too_many_lines)] // reason: one JSON diagnostic-to-finding mapping.
fn parse_cargo_deny(stderr: &str) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    let mut summary = false;
    let mut parsed_any = false;
    for line in stderr.lines() {
        let line = line.trim();
        if line.is_empty() || !line.starts_with('{') {
            continue;
        }
        let value: Value = serde_json::from_str(line)
            .map_err(|error| format!("the cargo-deny report is not JSON: {error}"))?;
        parsed_any = true;
        let kind = value.get("type").and_then(Value::as_str).unwrap_or("");
        if kind == "summary" {
            summary = true;
            continue;
        }
        if kind != "diagnostic" {
            continue;
        }
        let Some(fields) = value.get("fields") else {
            continue;
        };
        let id = fields
            .get("code")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| {
                fields
                    .pointer("/advisory/id")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "cargo-deny".to_owned());
        let title = fields
            .get("message")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| {
                fields
                    .pointer("/advisory/title")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| id.clone());
        let (path, line_no) = fields
            .get("labels")
            .and_then(Value::as_array)
            .and_then(|labels| labels.first())
            .and_then(|label| label.get("span"))
            .and_then(Value::as_str)
            .map_or((None, None), parse_span);
        findings.push(Finding {
            id,
            title,
            severity: fields
                .get("severity")
                .and_then(Value::as_str)
                .map(str::to_owned),
            path,
            line: line_no,
            package: fields
                .pointer("/graphs/0/Krate/name")
                .and_then(Value::as_str)
                .map(str::to_owned),
            version: fields
                .pointer("/graphs/0/Krate/version")
                .and_then(Value::as_str)
                .map(str::to_owned),
            latest_version: None,
            fixed_version: None,
        });
    }
    if !parsed_any || !summary {
        return Err("cargo-deny did not emit its summary line".to_owned());
    }
    Ok(findings)
}

/// Split a `path:line:column` (or `path:line`, or `path`) label span.
fn parse_span(span: &str) -> (Option<String>, Option<u32>) {
    let mut parts: Vec<&str> = span.trim().split(':').collect();
    let mut line = None;
    if parts.len() >= 2
        && parts
            .last()
            .is_some_and(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
    {
        let last = parts.pop().unwrap_or("");
        if parts.len() >= 2
            && parts
                .last()
                .is_some_and(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
        {
            let maybe_line = parts.pop().unwrap_or("");
            line = maybe_line.parse().ok();
        } else {
            line = last.parse().ok();
        }
    }
    let path = parts.join(":");
    ((!path.is_empty()).then_some(path), line)
}

/// Classify a cargo-deny run: green only when its JSON summary parsed. Findings are data.
fn classify_cargo_deny(source: Option<&str>, outcome: ToolRun, started: Instant) -> Check {
    match outcome {
        ToolRun::TimedOut(text) | ToolRun::Cancelled(text) => report_check(
            source,
            "cargo-deny",
            CheckStatus::Failed,
            None,
            Some(text),
            started,
        ),
        ToolRun::CouldNotStart(error) => report_check(
            source,
            "cargo-deny",
            CheckStatus::Unavailable,
            None,
            Some(format!(
                "not run (tool unavailable): cargo-deny could not start: {error}"
            )),
            started,
        ),
        ToolRun::Exited(outcome) => {
            let code = match outcome.stop {
                Stop::Exited { code, .. } => code,
                Stop::TimedOut | Stop::Cancelled => {
                    unreachable!("run_tool maps those stops to ToolRun::TimedOut/Cancelled")
                }
            };
            // `mode: report` keeps stderr in `tail` (the bounded capture), not `stderr`.
            let stderr = outcome.tail.as_str();
            if code != Some(0) && code != Some(1) {
                return failed_check(
                    source,
                    "cargo-deny",
                    format!(
                        "cargo-deny exited {}: {}",
                        code.map_or_else(|| "by signal".to_owned(), |code| code.to_string()),
                        first_line(stderr)
                    ),
                    stderr,
                    started,
                );
            }
            match parse_cargo_deny(stderr) {
                Ok(items) => {
                    let mut findings = Findings::bounded(items);
                    findings.truncated |= outcome.truncated;
                    report_check(
                        source,
                        "cargo-deny",
                        CheckStatus::Passed,
                        Some(findings),
                        None,
                        started,
                    )
                }
                Err(reason) => failed_check(
                    source,
                    "cargo-deny",
                    with_tail(reason, stderr),
                    stderr,
                    started,
                ),
            }
        }
    }
}

/// pip-audit JSON: `dependencies[].{name, version, vulns[].{id, description}}`.
fn parse_pip_audit(stdout: &str) -> Result<Vec<Finding>, String> {
    let value: Value =
        serde_json::from_str(stdout).map_err(|e| format!("the audit report is not JSON: {e}"))?;
    let dependencies = value
        .get("dependencies")
        .and_then(Value::as_array)
        .ok_or_else(|| "the audit report has no dependencies".to_owned())?;
    let mut findings = Vec::new();
    for dependency in dependencies {
        let name = dependency
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("?")
            .to_owned();
        let version = dependency
            .get("version")
            .and_then(Value::as_str)
            .map(str::to_owned);
        for vuln in dependency
            .get("vulns")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            findings.push(Finding {
                id: vuln
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("advisory")
                    .to_owned(),
                title: vuln
                    .get("description")
                    .and_then(Value::as_str)
                    .map_or_else(|| "a dependency advisory".to_owned(), first_line),
                severity: None,
                path: None,
                line: None,
                package: Some(name.clone()),
                version: version.clone(),
                latest_version: None,
                fixed_version: None,
            });
        }
    }
    Ok(findings)
}

/// ruff JSON: `[{code, message, filename, location.row}]`.
pub(crate) fn parse_ruff(stdout: &str) -> Result<Vec<Finding>, String> {
    let value: Value =
        serde_json::from_str(stdout).map_err(|e| format!("the ruff report is not JSON: {e}"))?;
    let list = value
        .as_array()
        .ok_or_else(|| "the ruff report is not an array".to_owned())?;
    Ok(list
        .iter()
        .map(|item| Finding {
            id: item
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("ruff")
                .to_owned(),
            title: item
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("a lint diagnostic")
                .to_owned(),
            severity: None,
            path: item
                .get("filename")
                .and_then(Value::as_str)
                .map(str::to_owned),
            line: item
                .pointer("/location/row")
                .and_then(Value::as_u64)
                .and_then(|line| u32::try_from(line).ok()),
            package: None,
            version: None,
            latest_version: None,
            fixed_version: None,
        })
        .collect())
}

/// trivy's misconfiguration JSON: `Results[].{Target, Misconfigurations[].{ID, AVDID, Title,
/// Message, Severity, CauseMetadata.StartLine}}`. A missing/null `Results` is a clean report (a
/// tree with nothing the checks apply to), not an unreadable one.
fn parse_trivy_config(stdout: &str) -> Result<Vec<Finding>, String> {
    let value: Value =
        serde_json::from_str(stdout).map_err(|e| format!("the IaC report is not JSON: {e}"))?;
    let empty: Vec<Value> = Vec::new();
    let results = match value.get("Results") {
        None | Some(Value::Null) => &empty,
        Some(Value::Array(results)) => results,
        Some(_) => return Err("the IaC report's Results is not a list".to_owned()),
    };
    let mut findings = Vec::new();
    for result in results {
        let target = result
            .get("Target")
            .and_then(Value::as_str)
            .unwrap_or("configuration")
            .to_owned();
        let misconfigurations = match result.get("Misconfigurations") {
            None | Some(Value::Null) => continue,
            Some(Value::Array(misconfigurations)) => misconfigurations,
            Some(_) => {
                return Err("the IaC report's Misconfigurations is not a list".to_owned());
            }
        };
        for misconfiguration in misconfigurations {
            let id = misconfiguration
                .get("ID")
                .or_else(|| misconfiguration.get("AVDID"))
                .and_then(Value::as_str)
                .unwrap_or("misconfiguration")
                .to_owned();
            findings.push(Finding {
                title: misconfiguration
                    .get("Title")
                    .and_then(Value::as_str)
                    .or_else(|| misconfiguration.get("Message").and_then(Value::as_str))
                    .map_or_else(|| id.clone(), str::to_owned),
                severity: misconfiguration
                    .get("Severity")
                    .and_then(Value::as_str)
                    .map(str::to_lowercase),
                path: Some(target.clone()),
                line: misconfiguration
                    .pointer("/CauseMetadata/StartLine")
                    .and_then(Value::as_u64)
                    .and_then(|line| u32::try_from(line).ok()),
                package: None,
                version: None,
                latest_version: None,
                fixed_version: None,
                id,
            });
        }
    }
    Ok(findings)
}

/// One parsed semgrep report: the findings, the files semgrep could not read, and — when the
/// report states it — how many files it scanned.
struct SemgrepReport {
    findings: Vec<Finding>,
    errors: Vec<String>,
    scanned: Option<usize>,
}

/// semgrep's JSON: `{results[].{check_id, path, start.line, extra.{message, severity}},
/// errors[].{message}}`.
fn parse_semgrep(stdout: &str) -> Result<SemgrepReport, String> {
    let value: Value = serde_json::from_str(stdout)
        .map_err(|e| format!("the analysis report is not JSON: {e}"))?;
    let results = value
        .get("results")
        .and_then(Value::as_array)
        .ok_or_else(|| "the analysis report has no results".to_owned())?;
    let errors = match value.get("errors") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(errors)) => errors
            .iter()
            .filter_map(|error| error.get("message").and_then(Value::as_str))
            .map(first_line)
            .collect(),
        Some(_) => return Err("the analysis report's errors is not a list".to_owned()),
    };
    // `paths.scanned` is the report's own proof that it read something. A file-level parse
    // error on a huge repository is a limitation to record; zero scanned files is not a scan.
    let scanned = value
        .pointer("/paths/scanned")
        .and_then(Value::as_array)
        .map(Vec::len);
    let mut findings = Vec::with_capacity(results.len());
    for result in results {
        let id = result
            .get("check_id")
            .and_then(Value::as_str)
            .unwrap_or("semgrep")
            .to_owned();
        findings.push(Finding {
            title: result
                .pointer("/extra/message")
                .and_then(Value::as_str)
                .map_or_else(|| id.clone(), str::to_owned),
            severity: result
                .pointer("/extra/severity")
                .and_then(Value::as_str)
                .and_then(semgrep_severity),
            path: result
                .get("path")
                .and_then(Value::as_str)
                .map(str::to_owned),
            line: result
                .pointer("/start/line")
                .and_then(Value::as_u64)
                .and_then(|line| u32::try_from(line).ok()),
            package: None,
            version: None,
            latest_version: None,
            fixed_version: None,
            id,
        });
    }
    Ok(SemgrepReport {
        findings,
        errors,
        scanned,
    })
}

/// semgrep's severity names, mapped onto the result contract's scale.
fn semgrep_severity(severity: &str) -> Option<String> {
    let mapped = match severity {
        "ERROR" => "high",
        "WARNING" => "medium",
        "INFO" => "low",
        _ => return None,
    };
    Some(mapped.to_owned())
}

/// clippy's line-delimited JSON: `{"reason":"compiler-message","message":{...}}`.
///
/// The `Result` is the shared parser signature: malformed lines are skipped rather than failing
/// the report, because cargo interleaves artifact lines with diagnostics.
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn parse_clippy(stdout: &str) -> Result<Vec<Finding>, String> {
    let mut findings = Vec::new();
    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if value.get("reason").and_then(Value::as_str) != Some("compiler-message") {
            continue;
        }
        let Some(message) = value.get("message") else {
            continue;
        };
        let level = message
            .get("level")
            .and_then(Value::as_str)
            .unwrap_or("warning");
        if level != "warning" && level != "error" {
            continue;
        }
        let span = message
            .pointer("/spans/0")
            .filter(|span| span.get("is_primary").and_then(Value::as_bool) != Some(false));
        findings.push(Finding {
            id: message
                .pointer("/code/code")
                .and_then(Value::as_str)
                .unwrap_or("rustc")
                .to_owned(),
            title: message
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("a compiler diagnostic")
                .to_owned(),
            severity: Some(level.to_owned()),
            path: span
                .and_then(|span| span.get("file_name"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            line: span
                .and_then(|span| span.get("line_start"))
                .and_then(Value::as_u64)
                .and_then(|line| u32::try_from(line).ok()),
            package: None,
            version: None,
            latest_version: None,
            fixed_version: None,
        });
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::result::MAX_FINDING_ITEMS;

    #[test]
    fn a_missing_interpreter_is_a_not_run_check_not_a_failure() {
        // The exact uv wording from the 2026-12-12 evidence (netcare-openplanner redo).
        let tail = "error: No interpreter found for Python ==3.12.* in managed installations or \
                    search path\n\nhint: A managed Python download is available for Python \
                    ==3.12.*, but Python downloads are set to 'never'";
        assert!(uv_interpreter_unavailable(tail));
        let check = uv_step_failure(
            None,
            "the Python dependency export",
            "the Python dependency export failed: error: No interpreter found".to_owned(),
            tail,
            Instant::now(),
        );
        assert_eq!(check.status, CheckStatus::Unavailable, "{check:?}");
        let reason = check.reason.as_deref().unwrap_or("");
        assert!(reason.contains("tool unavailable"), "{reason}");
        assert!(reason.contains("No interpreter found"), "{reason}");
    }

    #[test]
    fn another_uv_failure_stays_failed() {
        let tail = "error: failed to parse `pyproject.toml`";
        assert!(!uv_interpreter_unavailable(tail));
        let check = uv_step_failure(
            None,
            "the Python dependency export",
            format!("the Python dependency export failed: {tail}"),
            tail,
            Instant::now(),
        );
        assert_eq!(check.status, CheckStatus::Failed, "{check:?}");
        assert_eq!(check.output_tail.as_deref(), Some(tail));
    }

    #[test]
    fn a_uv_binary_that_could_not_start_is_not_run() {
        let check = uv_missing_check(
            None,
            "the Python dependency export",
            "No such file or directory",
            Instant::now(),
        );
        assert_eq!(check.status, CheckStatus::Unavailable, "{check:?}");
        assert!(
            check
                .reason
                .as_deref()
                .unwrap_or("")
                .contains("could not start"),
            "{:?}",
            check.reason
        );
    }

    #[test]
    fn a_parse_failure_keeps_the_scanner_words() {
        assert_eq!(with_tail("bad json".to_owned(), "  "), "bad json");
        // The actionable line of a traceback is its LAST one; the first is just its header.
        let reason = with_tail(
            "bad json".to_owned(),
            "Traceback (most recent call last):\n  File x\nValueError: boom\n",
        );
        assert!(reason.contains("ValueError: boom"), "{reason}");
        assert!(!reason.contains("Traceback"), "{reason}");
    }

    #[test]
    fn a_failed_check_carries_its_scanner_tail() {
        let check = failed_check(
            None,
            "dependencies",
            "no report".to_owned(),
            "Traceback\nValueError: boom",
            Instant::now(),
        );
        assert_eq!(
            check.output_tail.as_deref(),
            Some("Traceback\nValueError: boom")
        );
    }

    #[test]
    fn a_secret_report_is_parsed_and_a_secret_value_is_not_copied() {
        let report = r#"[
            {"RuleID":"aws-access-token","Description":"AWS Access Token","File":"src/config.rs",
             "StartLine":12,"Secret":"AKIAIOSFODNN7EXAMPLE"}
        ]"#;
        let findings = parse_betterleaks(report).expect("parses");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "aws-access-token");
        assert_eq!(findings[0].path.as_deref(), Some("src/config.rs"));
        assert_eq!(findings[0].line, Some(12));
        let serialised = serde_json::to_string(&findings).unwrap();
        assert!(!serialised.contains("AKIAIOSFODNN7EXAMPLE"));
    }

    #[test]
    fn a_cargo_audit_report_is_parsed() {
        let report = serde_json::json!({
            "vulnerabilities": {
                "found": true,
                "count": 1,
                "list": [{
                    "advisory": {
                        "id": "RUSTSEC-2026-0001",
                        "title": "a bad crate",
                        "severity": "high"
                    },
                    "package": {"name": "bad", "version": "1.2.3"}
                }]
            }
        });
        let findings = parse_cargo_audit(&report.to_string()).expect("parses");
        assert_eq!(findings[0].id, "RUSTSEC-2026-0001");
        assert_eq!(findings[0].package.as_deref(), Some("bad"));
        assert_eq!(findings[0].version.as_deref(), Some("1.2.3"));
        assert_eq!(findings[0].severity.as_deref(), Some("high"));
    }

    #[test]
    fn a_pip_audit_report_is_parsed() {
        let report = serde_json::json!({
            "dependencies": [{
                "name": "requests", "version": "2.0.0",
                "vulns": [{"id": "GHSA-xxxx", "description": "first line\nsecond line"}]
            }]
        });
        let findings = parse_pip_audit(&report.to_string()).expect("parses");
        assert_eq!(findings[0].id, "GHSA-xxxx");
        assert_eq!(findings[0].title, "first line");
        assert_eq!(findings[0].package.as_deref(), Some("requests"));
    }

    #[test]
    fn a_ruff_report_is_parsed() {
        let report = serde_json::json!([{
            "code": "S105", "message": "hardcoded password",
            "filename": "/tmp/src/app.py", "location": {"row": 7, "column": 1}
        }]);
        let findings = parse_ruff(&report.to_string()).expect("parses");
        assert_eq!(findings[0].id, "S105");
        assert_eq!(findings[0].line, Some(7));
    }

    #[test]
    fn a_clippy_report_keeps_only_diagnostics() {
        let report = concat!(
            r#"{"reason":"compiler-artifact","message":null}"#,
            "\n",
            r#"{"reason":"compiler-message","message":{"level":"warning","code":{"code":"clippy::unwrap_used"},"message":"used unwrap","spans":[{"file_name":"src/lib.rs","line_start":3,"is_primary":true}]}}"#,
            "\n",
            r#"{"reason":"compiler-message","message":{"level":"note","code":null,"message":"a note","spans":[]}}"#
        );
        let findings = parse_clippy(report).expect("parses");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "clippy::unwrap_used");
        assert_eq!(findings[0].path.as_deref(), Some("src/lib.rs"));
        assert_eq!(findings[0].line, Some(3));
    }

    #[test]
    fn an_unreadable_report_is_an_error_not_zero_findings() {
        assert!(parse_betterleaks("not json").is_err());
        assert!(parse_cargo_audit("{}").is_err());
        assert!(parse_pip_audit("{}").is_err());
        assert!(parse_ruff("{}").is_err());
    }

    #[test]
    fn findings_are_bounded_with_the_true_count() {
        let items: Vec<Finding> = (0..MAX_FINDING_ITEMS + 50)
            .map(|index| Finding {
                id: format!("id-{index}"),
                title: "t".to_owned(),
                severity: None,
                path: None,
                line: None,
                package: None,
                version: None,
                latest_version: None,
                fixed_version: None,
            })
            .collect();
        let bounded = Findings::bounded(items);
        assert_eq!(bounded.count, MAX_FINDING_ITEMS + 50);
        assert_eq!(bounded.items.len(), MAX_FINDING_ITEMS);
        assert!(bounded.truncated);
    }

    #[test]
    fn iac_markers_are_found_below_the_root() {
        let dir = std::env::temp_dir().join(format!(
            "coding-iac-markers-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("charts/service/templates")).expect("tree");
        std::fs::write(dir.join("README.md"), "not IaC").expect("readme");
        assert!(!has_iac_markers(&dir), "a README is not IaC");
        std::fs::write(dir.join("charts/service/Chart.yaml"), "apiVersion: v2").expect("chart");
        assert!(
            has_iac_markers(&dir),
            "a chart below the root is IaC the scanner understands"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn semgrep_language_finds_nested_markers() {
        let dir = std::env::temp_dir().join(format!(
            "coding-nested-markers-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("web/src")).expect("tree");
        std::fs::write(dir.join("web/package.json"), "{}").expect("manifest");
        assert_eq!(semgrep_language(&dir), Some("javascript"));
        std::fs::write(dir.join("web/tsconfig.json"), "{}").expect("tsconfig");
        assert_eq!(
            semgrep_language(&dir),
            Some("typescript"),
            "a nested tsconfig selects the TypeScript ruleset"
        );
        // Vendored dependencies are not the repository's own source.
        std::fs::create_dir_all(dir.join("web/node_modules/dep")).expect("dep");
        std::fs::write(dir.join("web/node_modules/dep/package.json"), "{}").expect("dep");
        std::fs::remove_file(dir.join("web/package.json")).expect("remove");
        std::fs::remove_file(dir.join("web/tsconfig.json")).expect("remove");
        assert_eq!(
            semgrep_language(&dir),
            None,
            "node_modules does not make a tree TypeScript"
        );
        std::fs::write(dir.join("web/index.html"), "<html></html>").expect("html");
        assert!(semgrep_language(&dir).is_none());
        assert!(describe_ecosystem(&dir).contains("HTML"));
        std::fs::remove_file(dir.join("web/index.html")).expect("remove");
        std::fs::create_dir_all(dir.join("scripts")).expect("scripts");
        std::fs::write(dir.join("scripts/run.sh"), "echo ok").expect("shell");
        assert!(describe_ecosystem(&dir).contains("shell"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn fixture_tree(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "coding-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("tree");
        dir
    }

    #[test]
    #[allow(clippy::too_many_lines)] // reason: one fixture matrix over the monorepo layout.
    fn dependency_detection_finds_monorepo_manifests_recursively() {
        let dir = fixture_tree("dep-detect");
        for (path, text) in [
            (
                "services/api/poetry.lock",
                "[[package]]\nname=\"requests\"\n",
            ),
            (
                "services/api/pyproject.toml",
                "[tool.poetry]\nname = \"api\"\n",
            ),
            ("web/bun.lock", "{\"lockfileVersion\":1}"),
            ("admin/pom.xml", "<project/>"),
            ("worker/build.gradle", "plugins {}"),
            ("desktop/packages.config", "<packages/>"),
            ("tools/go.mod", "module example.com/t\n"),
            (
                "infra/environment.yml",
                "name: x\ndependencies:\n  - numpy=1.2\n",
            ),
            ("node_modules/skip/poetry.lock", ""),
            ("web/vendor/skip/pom.xml", "<project/>"),
        ] {
            let path = dir.join(path);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).expect("parent");
            }
            std::fs::write(path, text).expect("file");
        }
        let targets = dependency_targets(&dir);
        let summary: Vec<(&str, &str)> = targets
            .iter()
            .map(|target| (target.ecosystem, target.path.as_str()))
            .collect();
        assert!(
            summary.contains(&("poetry", "services/api/poetry.lock")),
            "{summary:?}"
        );
        assert!(summary.contains(&("bun", "web/bun.lock")), "{summary:?}");
        assert!(summary.contains(&("maven", "admin/pom.xml")), "{summary:?}");
        assert!(
            summary.contains(&("gradle", "worker/build.gradle")),
            "{summary:?}"
        );
        assert!(
            summary.contains(&("nuget", "desktop/packages.config")),
            "{summary:?}"
        );
        assert!(summary.contains(&("go", "tools/go.mod")), "{summary:?}");
        assert!(
            summary.contains(&("conda", "infra/environment.yml")),
            "{summary:?}"
        );
        assert!(
            !summary
                .iter()
                .any(|(_, path)| path.contains("node_modules") || path.contains("vendor")),
            "vendored trees are never scanned: {summary:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn poetry_pyproject_without_a_lock_is_not_sent_to_uv() {
        let dir = fixture_tree("dep-poetry-unlocked");
        std::fs::write(
            dir.join("pyproject.toml"),
            "[tool.poetry]\nname = \"api\"\ndependencies = { requests = \"^2\" }\n",
        )
        .expect("manifest");
        let targets = dependency_targets(&dir);
        assert_eq!(targets.len(), 1, "{targets:?}");
        assert_eq!(targets[0].ecosystem, "poetry");
        assert!(
            matches!(&targets[0].audit, DependencyAudit::Unavailable(reason) if reason.contains("poetry.lock")),
            "{:?}",
            targets[0].audit
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn package_lock_and_manifest_pick_one_auditor_per_directory() {
        let dir = fixture_tree("dep-precedence");
        std::fs::write(dir.join("package.json"), "{}").expect("manifest");
        std::fs::write(dir.join("package-lock.json"), "{}").expect("lock");
        std::fs::write(dir.join("uv.lock"), "version = 1\n").expect("uv");
        std::fs::write(dir.join("requirements.txt"), "requests==2\n").expect("req");
        let targets = dependency_targets(&dir);
        let names: Vec<&str> = targets.iter().map(|target| target.ecosystem).collect();
        assert!(names.contains(&"uv"), "{names:?}");
        assert!(names.contains(&"npm"), "{names:?}");
        assert!(
            !names.contains(&"python") && !names.contains(&"requirements"),
            "the uv lock and npm lock files resolve their families: {names:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deny_config_is_resolved_relative_to_the_manifest_dir() {
        let dir = fixture_tree("dep-deny-config");
        std::fs::create_dir_all(dir.join("services/api")).expect("tree");
        std::fs::write(dir.join("deny.toml"), "[licenses]\n").expect("config");
        assert_eq!(
            deny_config_for(&dir, "services/api").as_deref(),
            Some("../../deny.toml")
        );
        std::fs::write(dir.join("services/api/deny.toml"), "[licenses]\n").expect("local");
        assert_eq!(
            deny_config_for(&dir, "services/api").as_deref(),
            Some("deny.toml")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cargo_deny_json_diagnostics_are_parsed_and_need_a_summary() {
        let stderr = concat!(
            r#"{"type":"diagnostic","fields":{"code":"unlicensed","severity":"error","message":"license not allowed","labels":[{"span":"Cargo.toml:10:5"}],"graphs":[{"Krate":{"name":"badcrate","version":"1.2.3"}}]}}"#,
            "\n",
            r#"{"type":"summary","fields":{"licenses":{"errors":1}}}"#,
            "\n"
        );
        let findings = parse_cargo_deny(stderr).expect("parses");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "unlicensed");
        assert_eq!(findings[0].severity.as_deref(), Some("error"));
        assert_eq!(findings[0].path.as_deref(), Some("Cargo.toml"));
        assert_eq!(findings[0].line, Some(10));
        assert_eq!(findings[0].package.as_deref(), Some("badcrate"));
        assert_eq!(findings[0].version.as_deref(), Some("1.2.3"));
        // No summary line: the run did not complete, never a clean pass.
        assert!(parse_cargo_deny(r#"{"type":"diagnostic","fields":{"message":"x"}}"#).is_err());
        assert!(parse_cargo_deny("").is_err());
    }

    #[test]
    fn semgrep_reports_its_scanned_file_count() {
        let report = parse_semgrep(
            r#"{"results":[],"errors":[{"message":"Syntax error at line 1"}],
                "paths":{"scanned":["a.ts","b.ts"],"skipped":[]}}"#,
        )
        .expect("parses");
        assert_eq!(
            report.scanned,
            Some(2),
            "the report proves two files were read"
        );
        assert_eq!(report.errors.len(), 1);
        // A report that does not state what it scanned claims no scan.
        let report =
            parse_semgrep(r#"{"results":[],"errors":[{"message":"boom"}]}"#).expect("parses");
        assert_eq!(report.scanned, None);
    }
}
