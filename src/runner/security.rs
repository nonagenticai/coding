//! Security scans and static analysis for a materialised tree, run in the job Pod.
//!
//! Two kinds share this module because they share one rule: **a report is only green when the
//! tool actually ran and its output parsed**. The tool's exit code and its JSON report decide
//! that; the presence of findings never flips a check to failed, because a finding is the data
//! the caller came for, not a malfunction.
//!
//! * `scan` is ecosystem-agnostic for secrets (betterleaks) and manifest-driven for dependencies
//!   (`Cargo.lock` → cargo-audit; `uv.lock`/`pyproject.toml`/`requirements*.txt` → pip-audit).
//!   An ecosystem with no scanner is an `unavailable` check with a reason — never silence.
//! * `analyze` detects its language from the tree, not from `input.profile`: the round-3 harness
//!   sends no profile, so a Python repository arrives labelled `rust`, and a profile-gated
//!   analyzer would never reach ruff. `Cargo.toml` → clippy; `pyproject.toml` → ruff's
//!   flake8-bandit (`S`) rules; anything else is `unsupported`, naming what was detected.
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
/// The SBOM cataloguer and the image vulnerability scanner, both on the image's `PATH`.
pub const IMAGE_SYFT: &str = "syft";
pub const IMAGE_TRIVY: &str = "trivy";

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
    pub syft: &'static str,
    pub trivy: &'static str,
    pub fleet_config: &'static str,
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
            syft: IMAGE_SYFT,
            trivy: IMAGE_TRIVY,
            fleet_config: IMAGE_FLEET_CONFIG,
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

/// `scan`: secrets always, dependencies by manifest.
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
    Verdict::Checks(vec![secret, dependencies])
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
        ToolRun::CouldNotStart(error) => Ok(Some(failed_check(
            source,
            "dependencies",
            format!("the Python dependency environment could not start: {error}"),
            "",
            started,
        ))),
        ToolRun::Exited(outcome) if outcome.stop != Stop::Exited(Some(0)) => {
            Ok(Some(failed_check(
                source,
                "dependencies",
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
        ToolRun::CouldNotStart(error) => Err(Verdict::Checks(vec![failed_check(
            source,
            "dependencies",
            format!("the Python dependency export could not start: {error}"),
            "",
            started,
        )])),
        ToolRun::Exited(outcome) if outcome.stop != Stop::Exited(Some(0)) => {
            Err(Verdict::Checks(vec![failed_check(
                source,
                "dependencies",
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
    Verdict::Unsupported(format!(
        "analyze has no analyzer for this tree: detected {}",
        describe_ecosystem(dir)
    ))
}

/// A human name for what a tree is, for an `unsupported` summary.
fn describe_ecosystem(dir: &Path) -> &'static str {
    if dir.join("package.json").is_file() {
        "a TypeScript/JavaScript tree (no analyzer for this profile yet)"
    } else if dir.join("index.html").is_file() || has_extension(dir, "html") {
        "a static/HTML tree (no analyzer for this profile yet)"
    } else if has_extension(dir, "sh") {
        "a shell tree (no analyzer for this profile yet)"
    } else {
        "a tree with no Cargo.toml or pyproject.toml"
    }
}

fn has_extension(dir: &Path, extension: &str) -> bool {
    std::fs::read_dir(dir).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            entry
                .path()
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case(extension))
        })
    })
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
    Ecosystem::Unsupported(format!(
        "no dependency scanner for this tree (detected {}); the secret scan above still ran",
        describe_ecosystem(dir)
    ))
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
}
