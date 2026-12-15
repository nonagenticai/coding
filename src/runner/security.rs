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
//! * `analyze` detects its language from the tree, not from `input.profile`: the round-3 harness
//!   sends no profile, so a Python repository arrives labelled `rust`, and a profile-gated
//!   analyzer would never reach ruff. `Cargo.toml` → clippy; `pyproject.toml` → ruff's
//!   flake8-bandit (`S`) rules; every other supported ecosystem → semgrep with the pinned
//!   ruleset; an HTML-only or shell-only tree is `unsupported`, naming what was detected.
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
use crate::runner::result::{Check, CheckStatus, Finding, Findings};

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
pub const IMAGE_PIP_AUDIT: &str = "/opt/uv/tools/pip-audit/bin/pip-audit";
pub const IMAGE_RUFF: &str = "/opt/uv/tools/ruff/bin/ruff";
pub const IMAGE_FLEET_CONFIG: &str = "/opt/betterleaks/fleet.toml";
pub const IMAGE_SEMGREP: &str = "/opt/uv/tools/semgrep/bin/semgrep";
/// The pinned community ruleset, one directory per language (`typescript`, `go`, ...).
pub const IMAGE_SEMGREP_RULES: &str = "/opt/semgrep-rules";
/// The SBOM cataloguer and the image vulnerability scanner, both on the image's `PATH`.
pub const IMAGE_SYFT: &str = "syft";
pub const IMAGE_TRIVY: &str = "trivy";

/// trivy's cache path inside the Pod's `/tmp`, shared by the `IaC` and dependency scans.
const TRIVY_CACHE: &str = "/tmp/trivy-cache";

/// The scanner binaries. A struct, not a constant at each call site, so tests can point a job at
/// fixture executables without inventing a payload-chosen argv.
#[derive(Debug, Clone, Copy)]
pub struct Tools {
    pub betterleaks: &'static str,
    pub cargo: &'static str,
    pub uv: &'static str,
    pub cargo_audit: &'static str,
    pub pip_audit: &'static str,
    pub ruff: &'static str,
    pub semgrep: &'static str,
    pub semgrep_rules: &'static str,
    pub syft: &'static str,
    pub trivy: &'static str,
    pub fleet_config: &'static str,
    pub bun: &'static str,
    pub npm: &'static str,
    pub pnpm: &'static str,
    pub go: &'static str,
    pub gofmt: &'static str,
    pub cmake: &'static str,
    pub ctest: &'static str,
    pub make: &'static str,
    pub clang_format: &'static str,
}

impl Tools {
    /// Resolve a compiled-in plan step's program name to the executable to spawn. Production
    /// uses the name itself; tests point fixtures through these fields so no test mutates `PATH`.
    #[must_use]
    pub fn program(&self, name: &'static str) -> &'static str {
        match name {
            "bun" => self.bun,
            "npm" => self.npm,
            "pnpm" => self.pnpm,
            "go" => self.go,
            "gofmt" => self.gofmt,
            "cmake" => self.cmake,
            "ctest" => self.ctest,
            "make" => self.make,
            "clang-format" => self.clang_format,
            other => other,
        }
    }
}

impl Default for Tools {
    fn default() -> Self {
        Self {
            betterleaks: IMAGE_BETTERLEAKS,
            cargo: "cargo",
            uv: "uv",
            cargo_audit: IMAGE_CARGO_AUDIT,
            pip_audit: IMAGE_PIP_AUDIT,
            ruff: IMAGE_RUFF,
            semgrep: IMAGE_SEMGREP,
            semgrep_rules: IMAGE_SEMGREP_RULES,
            syft: IMAGE_SYFT,
            trivy: IMAGE_TRIVY,
            fleet_config: IMAGE_FLEET_CONFIG,
            bun: "bun",
            npm: "npm",
            pnpm: "pnpm",
            go: "go",
            gofmt: "gofmt",
            cmake: "cmake",
            ctest: "ctest",
            make: "make",
            clang_format: "clang-format",
        }
    }
}

/// What running one unit produced.
pub enum Verdict {
    /// The checks this unit's scanners produced (each may itself be `unavailable`).
    Checks(Vec<Check>),
    /// Nothing here can be analysed; the job is `unsupported`, never green.
    Unsupported(String),
    /// The job deadline was reached.
    TimedOut(String),
    /// SIGTERM arrived (the Pod is being deleted).
    Cancelled(String),
}

/// The dependency ecosystem a tree declares.
enum Ecosystem {
    Rust,
    /// Python. `Some(file)` is a requirements/constraints file audited directly; `None` means the
    /// tree's lockfile is exported with `uv export` first.
    Python(Option<String>),
    /// A lockfile with no native auditor; `trivy fs` reads it instead.
    Trivy,
    /// No scanner; the value is the reason a result records.
    Unsupported(String),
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
        JobKind::Analyze => analyze(tools, dir, source, target_dir, deadline, cancel).await,
        _ => Verdict::Unsupported(format!("kind {} is not a security kind", kind.as_str())),
    }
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
            Ok(check) => check,
            // The dependency step's early exit carries its failed check; keep the secret result
            // beside it rather than discarding work that already ran.
            Err(Verdict::Checks(mut checks)) => {
                checks.insert(0, secret);
                return Verdict::Checks(checks);
            }
            Err(stop) => return stop,
        };
    let iac = match scan_iac(tools, dir, source, target_dir, deadline, cancel).await {
        Ok(check) => check,
        Err(stop) => return stop,
    };
    Verdict::Checks(vec![secret, dependencies, iac])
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
            if outcome.stop != Stop::Exited(Some(0)) {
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

/// Dependencies by detected manifest; no manifest, no scanner (and a recorded reason).
async fn scan_dependencies(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<Check, Verdict> {
    let started = Instant::now();
    match detect_ecosystem(dir) {
        Ecosystem::Unsupported(reason) => Ok(report_check(
            source,
            "dependencies",
            CheckStatus::Unavailable,
            None,
            Some(reason),
            started,
        )),
        Ecosystem::Rust => {
            let outcome = run_tool(
                tools.cargo_audit,
                &["audit", "--json"],
                dir,
                target_dir,
                &[],
                deadline,
                cancel,
            )
            .await;
            Ok(classify_report(
                source,
                "dependencies",
                outcome,
                parse_cargo_audit,
                &[Some(0), Some(1)],
                started,
            ))
        }
        Ecosystem::Trivy => {
            scan_dependencies_with_trivy(tools, dir, source, target_dir, deadline, cancel).await
        }
        Ecosystem::Python(requirements) => {
            let requirements_path = match requirements {
                Some(name) => dir.join(name).to_string_lossy().into_owned(),
                None => {
                    export_requirements(tools, dir, target_dir, source, deadline, cancel).await?
                }
            };
            // Build the environment with uv — the machinery every check plan already uses inside
            // the kata VM — and audit the installed set. pip-audit's own `-r` mode creates a venv
            // with ensurepip, which aborts inside the uv-managed CPython (measured on portal-bff);
            // `--path` audits a directory of installed distributions and needs no venv.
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
                    uv_step(tools, &args, dir, target_dir, source, deadline, cancel).await?
                {
                    return Ok(check);
                }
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
                dir,
                target_dir,
                &python_env(),
                deadline,
                cancel,
            )
            .await;
            Ok(classify_report(
                source,
                "dependencies",
                outcome,
                parse_pip_audit,
                &[Some(0), Some(1)],
                started,
            ))
        }
    }
}

/// The fallback dependency scan for a lockfile with no native auditor: `trivy fs`.
async fn scan_dependencies_with_trivy(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<Check, Verdict> {
    let started = Instant::now();
    if !tool_available(tools.trivy) {
        return Ok(report_check(
            source,
            "dependencies",
            CheckStatus::Unavailable,
            None,
            Some("the runner image carries no vulnerability scanner for this lockfile".to_owned()),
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
        outcome => Ok(classify_report(
            source,
            "dependencies",
            outcome,
            parse_trivy,
            &[Some(0)],
            started,
        )),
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
fn tool_available(program: &str) -> bool {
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
        ToolRun::Exited(outcome) if outcome.stop != Stop::Exited(Some(0)) => {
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
        ToolRun::Exited(outcome) if outcome.stop != Stop::Exited(Some(0)) => {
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

/// `analyze`: language detected from the tree, never from `input.profile`.
async fn analyze(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Verdict {
    let started = Instant::now();
    if dir.join("Cargo.toml").is_file() {
        let outcome = run_tool(
            tools.cargo,
            &[
                "clippy",
                "--message-format=json",
                "--all-targets",
                "--locked",
            ],
            dir,
            target_dir,
            &[],
            deadline,
            cancel,
        )
        .await;
        return Verdict::Checks(vec![classify_report(
            source,
            "analysis",
            outcome,
            parse_clippy,
            &[Some(0)],
            started,
        )]);
    }
    if dir.join("pyproject.toml").is_file() {
        let outcome = run_tool(
            tools.ruff,
            &[
                "check",
                "--isolated",
                "--select",
                "S",
                "--output-format",
                "json",
                "--no-cache",
                ".",
            ],
            dir,
            target_dir,
            &python_env(),
            deadline,
            cancel,
        )
        .await;
        return Verdict::Checks(vec![classify_report(
            source,
            "analysis",
            outcome,
            parse_ruff,
            &[Some(0), Some(1)],
            started,
        )]);
    }
    if let Some(language) = semgrep_language(dir) {
        return match semgrep_analysis(tools, language, dir, source, target_dir, deadline, cancel)
            .await
        {
            Ok(check) => Verdict::Checks(vec![check]),
            Err(stop) => stop,
        };
    }
    Verdict::Unsupported(format!(
        "analyze has no analyzer for this tree: detected {}",
        describe_ecosystem(dir)
    ))
}

/// `analysis` by semgrep with the ruleset the tree's ecosystem selects. A ruleset directory the
/// image does not carry is `unsupported`, naming the ecosystem — never a silent pass.
async fn semgrep_analysis(
    tools: &Tools,
    language: &str,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<Check, Verdict> {
    let rules = Path::new(tools.semgrep_rules).join(language);
    if !rules.is_dir() {
        return Err(Verdict::Unsupported(format!(
            "analyze has no analyzer for this tree: the runner image carries no {} semgrep rules",
            language_display(language)
        )));
    }
    let started = Instant::now();
    let rules = rules.to_string_lossy().into_owned();
    let outcome = run_tool(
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
    Ok(classify_semgrep(source, outcome, started))
}

/// The semgrep ruleset a tree's markers select, in the documented detection order.
///
/// The markers are found anywhere in the tree: a `SvelteKit` repository keeps its only
/// `package.json`/`tsconfig.json` under `web/`, and a root-only check would answer a real
/// TypeScript tree `unsupported`.
fn semgrep_language(dir: &Path) -> Option<&'static str> {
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
struct TreeMarkers {
    package_json: bool,
    tsconfig: bool,
    go_mod: bool,
    java: bool,
    ruby: bool,
    php: bool,
    csharp: bool,
    c: bool,
    html: bool,
    shell: bool,
}

/// Collect [`TreeMarkers`] recursively. Bounded depth and a skip-list keep a large monorepo
/// (or a vendored `node_modules`) from turning detection into a filesystem walk of the whole
/// tree.
fn tree_markers(dir: &Path) -> TreeMarkers {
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
            if has_extension(&name, &["csproj"]) {
                markers.csharp = true;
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
fn language_display(language: &str) -> &'static str {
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
fn describe_ecosystem(dir: &Path) -> &'static str {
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

fn detect_ecosystem(dir: &Path) -> Ecosystem {
    if dir.join("Cargo.lock").is_file() {
        return Ecosystem::Rust;
    }
    if dir.join("uv.lock").is_file() || dir.join("pyproject.toml").is_file() {
        return Ecosystem::Python(None);
    }
    if let Some(requirements) = requirements_file(dir) {
        return Ecosystem::Python(Some(requirements));
    }
    if has_vulnerability_lockfile(dir) {
        return Ecosystem::Trivy;
    }
    Ecosystem::Unsupported(format!(
        "no dependency scanner for this tree (detected {}); the secret scan above still ran",
        describe_ecosystem(dir)
    ))
}

/// Lockfiles with no native auditor; `trivy fs` reads each of them.
fn has_vulnerability_lockfile(dir: &Path) -> bool {
    [
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "go.mod",
        "composer.lock",
        "Gemfile.lock",
        "packages.lock.json",
        "mix.lock",
        "pubspec.lock",
    ]
    .iter()
    .any(|name| dir.join(name).is_file())
}

/// The first requirements/constraints file at the tree root, if any.
fn requirements_file(dir: &Path) -> Option<String> {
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

enum ToolRun {
    Exited(Outcome),
    TimedOut(String),
    Cancelled(String),
    CouldNotStart(String),
}

async fn run_tool(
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
    };
    match run_child(Mode::Report, program, args, &ctx, deadline, cancel).await {
        Err(error) => ToolRun::CouldNotStart(error.to_string()),
        Ok(outcome) => match outcome.stop {
            Stop::Exited(_) => ToolRun::Exited(outcome),
            Stop::TimedOut => {
                ToolRun::TimedOut("the job deadline was reached during a scan".to_owned())
            }
            Stop::Cancelled => {
                ToolRun::Cancelled("the job was cancelled while a scan ran".to_owned())
            }
        },
    }
}

fn python_env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("HOME", "/tmp"),
        ("UV_CACHE_DIR", "/tmp/uv-cache"),
        ("UV_PYTHON_INSTALL_DIR", PYTHON_INSTALL_DIR),
        ("UV_PYTHON_DOWNLOADS", "never"),
    ]
}

/// Classify a scanner's outcome by the one rule that matters: did it run?
fn classify_report(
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
                Stop::Exited(code) => code,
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
fn classify_semgrep(source: Option<&str>, outcome: ToolRun, started: Instant) -> Check {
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
                Stop::Exited(code) => code,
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
fn parse_ruff(stdout: &str) -> Result<Vec<Finding>, String> {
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
fn parse_clippy(stdout: &str) -> Result<Vec<Finding>, String> {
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
