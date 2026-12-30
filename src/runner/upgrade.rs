//! The `dependency_upgrade` report: which direct dependencies have a newer release available,
//! plus the manifest rewrites a `mode: latest` bump applies.
//!
//! One check, `outdated`, per ecosystem:
//!
//! * **Python** runs `uv tree --outdated --depth 1 --all-groups --frozen --universal` and reads
//!   the `(latest: v…)` annotations off its stdout.
//! * **Rust** runs `cargo metadata --locked --no-deps` for the workspace's direct dependencies,
//!   reads the versions `Cargo.lock` resolved, and asks the crates.io sparse index for each
//!   package's newest release.
//! * **JavaScript/TypeScript** runs `npm outdated --json` / `pnpm outdated --json`, or parses the
//!   `bun outdated` table, and keeps the direct dependencies declared in the tree's
//!   `package.json` manifests.
//! * **Go** runs `go list -m -u -json all` and keeps the direct modules that report an `Update`.
//!
//! The check is green only when the lookup actually completed. A tool that failed, a missing
//! binary, unparseable output, a lockfile the lookup mutated, or an unreachable index is a
//! `failed` check carrying the tool's own words — never an empty success, which would read as
//! "everything is current".
//!
//! The tree is untrusted input. argv is compiled in, and the only network request is a sparse-
//! index GET whose URL is derived from a package name the lock already resolved.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use semver::{Version, VersionReq};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use crate::domain::{UpgradeEcosystem, UpgradeMode};
use crate::routes::packages::engine::manifest as manifest_helpers;
use crate::runner::PYTHON_INSTALL_DIR;
use crate::runner::exec::{Cancellation, ChildCtx, Mode, Stop, run_child};
use crate::runner::mutate::{go_env, js_env};
use crate::runner::result::{Check, CheckStatus, Finding, Findings};
use crate::runner::security::Tools;
use crate::runner::{JsManager, detect_js_manager};

/// The check name every `dependency_upgrade` result carries.
const CHECK: &str = "outdated";
/// How long one sparse-index GET may take before it is a lookup failure.
const INDEX_TIMEOUT: Duration = Duration::from_secs(10);
/// The most stderr text a failed check carries.
const MAX_TAIL: usize = 2048;
/// Bounds on the manifest scan a `latest` bump performs: at most this many manifests and visited
/// directory entries, each manifest at most this many bytes.
const MAX_MANIFESTS: usize = 256;
const MAX_MANIFEST_ENTRIES: usize = 20_000;
const MAX_MANIFEST_BYTES: usize = 2 * 1024 * 1024;
/// Directories never scanned for workspace `Cargo.toml` manifests (build output, vendored trees,
/// VCS metadata and environments).
const MANIFEST_SKIP_DIRS: &[&str] = &[
    ".git",
    ".worktrees",
    "target",
    "node_modules",
    "vendor",
    ".venv",
    "venv",
    "dist",
    "build",
    ".coding-build",
    "__pycache__",
    ".gradle",
    "obj",
];

/// The source `cargo metadata` and `Cargo.lock` give a crates.io package.
const CRATES_IO_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// The dependency ecosystem a tree declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ecosystem {
    /// A tree with a resolved `uv.lock`.
    Python,
    /// A tree with a resolved `Cargo.lock`.
    Rust,
    /// A JavaScript/TypeScript tree with a supported package manager's lockfile.
    Js(JsManager),
    /// A Go module tree (`go.mod`).
    Go,
}

/// The lockfiles a JavaScript dependency upgrade resolves from, per manager.
const JS_LOCKFILES: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
];

impl Ecosystem {
    /// The requested ecosystem, when `dir` itself carries the files its upgrade needs. A tree that
    /// declares several ecosystems is served for the requested one only.
    ///
    /// # Errors
    ///
    /// Returns a human-readable reason when `dir` cannot serve the request; the caller must not
    /// fall back to another ecosystem.
    pub fn requested(dir: &Path, target: UpgradeEcosystem) -> Result<Self, String> {
        let has = |name: &str| dir.join(name).is_file();
        let (served, needs) = match target {
            UpgradeEcosystem::Rust if has("Cargo.toml") && has("Cargo.lock") => {
                (Some(Self::Rust), "")
            }
            UpgradeEcosystem::Rust => (None, "rust, which needs Cargo.toml and Cargo.lock"),
            UpgradeEcosystem::Python if has("uv.lock") => (Some(Self::Python), ""),
            UpgradeEcosystem::Python => (None, "python, which needs uv.lock"),
            UpgradeEcosystem::JavaScript if JS_LOCKFILES.iter().any(|name| has(name)) => {
                (Some(Self::Js(detect_js_manager(dir))), "")
            }
            UpgradeEcosystem::JavaScript => (
                None,
                "javascript, which needs package-lock.json, pnpm-lock.yaml or bun.lock (yarn is \
                 not installed in the runner image)",
            ),
            UpgradeEcosystem::Go if has("go.mod") => (Some(Self::Go), ""),
            UpgradeEcosystem::Go => (None, "go, which needs go.mod"),
        };
        served.ok_or_else(|| {
            format!(
                "dependency_upgrade was asked for {needs} at the project root; nothing was \
                 upgraded"
            )
        })
    }

    /// Detect the ecosystem from the tree's own resolved lockfile. `Err` carries an honest reason
    /// for a recognized manager this lookup does not support (Poetry, Pipenv, Conda, Yarn,
    /// Maven/Gradle, `NuGet`, C/C++) or for a tree with no resolved lockfile at all.
    ///
    /// # Errors
    ///
    /// Returns a human-readable reason when the tree has no lookup this runner implements.
    pub fn detect(dir: &Path) -> Result<Self, String> {
        if dir.join("uv.lock").is_file() {
            return Ok(Self::Python);
        }
        if dir.join("Cargo.lock").is_file() {
            return Ok(Self::Rust);
        }
        if dir.join("poetry.lock").is_file()
            || std::fs::read_to_string(dir.join("pyproject.toml"))
                .is_ok_and(|text| text.contains("[tool.poetry]"))
        {
            return Err(
                "Poetry projects have no dependency_upgrade lookup in the runner image (only \
                 uv.lock, Cargo.lock, package-lock.json/pnpm-lock.yaml/bun.lock and go.mod are \
                 supported)"
                    .to_owned(),
            );
        }
        if dir.join("Pipfile.lock").is_file() || dir.join("Pipfile").is_file() {
            return Err(
                "Pipenv projects have no dependency_upgrade lookup in the runner image (only \
                 uv.lock, Cargo.lock, package-lock.json/pnpm-lock.yaml/bun.lock and go.mod are \
                 supported)"
                    .to_owned(),
            );
        }
        if dir.join("environment.yml").is_file() || dir.join("environment.yaml").is_file() {
            return Err(
                "Conda environments have no dependency_upgrade lookup in the runner image (only \
                 uv.lock, Cargo.lock, package-lock.json/pnpm-lock.yaml/bun.lock and go.mod are \
                 supported)"
                    .to_owned(),
            );
        }
        if dir.join("pyproject.toml").is_file() {
            return Err(
                "Python projects need a resolved uv.lock for dependency_upgrade; pyproject.toml \
                 without uv.lock is unsupported"
                    .to_owned(),
            );
        }
        if JS_LOCKFILES.iter().any(|name| dir.join(name).is_file()) {
            return Ok(Self::Js(detect_js_manager(dir)));
        }
        if dir.join("yarn.lock").is_file() {
            return Err(
                "Yarn projects have no dependency_upgrade lookup: yarn is not installed in the \
                 runner image (only npm, pnpm and bun are available)"
                    .to_owned(),
            );
        }
        if dir.join("package.json").is_file() {
            return Err(
                "JavaScript projects need a resolved package-lock.json, pnpm-lock.yaml or bun.lock \
                 for dependency_upgrade"
                    .to_owned(),
            );
        }
        if dir.join("go.mod").is_file() {
            return Ok(Self::Go);
        }
        if ["pom.xml", "build.gradle", "build.gradle.kts"]
            .iter()
            .any(|name| dir.join(name).is_file())
        {
            return Err(
                "Maven/Gradle projects have no dependency_upgrade lookup: the runner image has \
                 Maven 3.9.9 and Gradle 8.10.2 but no allowlisted outdated/update task"
                    .to_owned(),
            );
        }
        if dir.join("packages.lock.json").is_file()
            || dir.join("packages.config").is_file()
            || crate::domain::Profile::CSharp.has_marker(dir)
        {
            return Err(
                "NuGet/.NET projects have no dependency_upgrade lookup: the runner image has .NET \
                 SDK 8.0.404 and no allowlisted outdated/package-update command"
                    .to_owned(),
            );
        }
        if crate::runner::detect_c_build(dir).is_some() {
            return Err(
                "C/C++ projects have no dependency_upgrade lookup: the runner image has no package \
                 manager or lockfile for C/C++"
                    .to_owned(),
            );
        }
        Err(
            "no resolved uv.lock, Cargo.lock, package-lock.json/pnpm-lock.yaml/bun.lock or go.mod \
             in this tree"
                .to_owned(),
        )
    }
}

/// One outdated direct dependency, with the current and newest versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutdatedPackage {
    /// Dependency name (`PyPI` project, npm package or Go module path).
    pub name: String,
    /// Version currently resolved.
    pub current: String,
    /// Newest version reported by the lookup.
    pub latest: String,
}

impl OutdatedPackage {
    /// The result finding reported for this dependency.
    #[must_use]
    pub fn finding(&self) -> Finding {
        Finding {
            id: self.name.clone(),
            title: format!("{} -> {}", self.current, self.latest),
            severity: None,
            path: None,
            line: None,
            package: Some(self.name.clone()),
            version: Some(self.current.clone()),
            latest_version: Some(self.latest.clone()),
            fixed_version: None,
        }
    }
}

/// What running the outdated lookup produced.
pub enum Verdict {
    /// The one check, passed or failed.
    Checks(Vec<Check>),
    /// The job deadline was reached.
    TimedOut(String),
    /// SIGTERM arrived (the Pod is being deleted).
    Cancelled(String),
}

/// One outdated Python dependency, with the dependency group it was found in.
struct OutdatedUv {
    /// Whether the dependency comes from a dev/test group.
    dev: bool,
    /// The dependency and its versions.
    package: OutdatedPackage,
}

/// One outdated direct crate dependency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutdatedCrate {
    /// Published crate name (the name in `Cargo.lock` and the crates.io index).
    pub name: String,
    /// Version `Cargo.lock` currently resolves.
    pub current: String,
    /// Newest non-yanked, non-prerelease release in the sparse index.
    pub latest: String,
    /// Dependency keys that declare this crate in `Cargo.toml` manifests (the crate name, or
    /// the local alias when the dependency is renamed).
    pub keys: Vec<String>,
}

impl OutdatedCrate {
    /// The result finding reported for this crate.
    #[must_use]
    pub fn finding(&self) -> Finding {
        Finding {
            id: self.name.clone(),
            title: format!("{} -> {}", self.current, self.latest),
            severity: None,
            path: None,
            line: None,
            package: Some(self.name.clone()),
            version: Some(self.current.clone()),
            latest_version: Some(self.latest.clone()),
            fixed_version: None,
        }
    }
}

/// One direct crates.io dependency as `cargo metadata` and `Cargo.lock` describe it.
#[derive(Debug, Clone)]
struct DirectCrate {
    name: String,
    /// The oldest of `resolved`: the version the outdated lookup compares.
    current: String,
    /// The locked versions the manifests' declarations resolve to, oldest first.
    resolved: Vec<String>,
    keys: Vec<String>,
}

impl DirectCrate {
    /// Whether `requested` is the crate name or an alias a manifest gives it.
    fn is_named(&self, requested: &str) -> bool {
        self.name == requested || self.keys.iter().any(|key| key == requested)
    }
}

/// Why a Rust dependency lookup stopped before it had an answer.
pub enum LookupStop {
    /// The job deadline was reached.
    TimedOut(String),
    /// SIGTERM arrived (the Pod is being deleted).
    Cancelled(String),
    /// The lookup could not complete; `reason` names the cause and `tail` carries tool output.
    Failed { reason: String, tail: String },
}

impl LookupStop {
    fn failed(reason: String) -> Self {
        Self::Failed {
            reason,
            tail: String::new(),
        }
    }
}

impl From<LookupStop> for RustOutdated {
    fn from(stop: LookupStop) -> Self {
        match stop {
            LookupStop::TimedOut(summary) => Self::TimedOut(summary),
            LookupStop::Cancelled(summary) => Self::Cancelled(summary),
            LookupStop::Failed { reason, tail } => Self::Failed { reason, tail },
        }
    }
}

/// What the Rust outdated lookup produced for one tree.
pub enum RustOutdated {
    /// The lookup completed; `entries` is empty when every direct dependency is current.
    Completed(Vec<OutdatedCrate>),
    /// The job deadline was reached.
    TimedOut(String),
    /// SIGTERM arrived (the Pod is being deleted).
    Cancelled(String),
    /// The lookup could not complete; `reason` names the cause and `tail` carries tool output.
    Failed { reason: String, tail: String },
}

/// What the Python outdated lookup produced for one tree.
pub enum PythonOutdated {
    /// The lookup completed; `outdated` is empty when every direct dependency is current and
    /// `listed` names every package uv reported on.
    Completed {
        outdated: Vec<OutdatedPackage>,
        listed: BTreeSet<String>,
    },
    /// The job deadline was reached.
    TimedOut(String),
    /// SIGTERM arrived (the Pod is being deleted).
    Cancelled(String),
    /// The lookup could not complete; `reason` names the cause and `tail` carries tool output.
    Failed { reason: String, tail: String },
}

/// What the JavaScript outdated lookup produced for one tree.
pub enum JsOutdated {
    /// The lookup completed; `entries` is empty when every direct dependency is current.
    Completed(Vec<OutdatedPackage>),
    /// The job deadline was reached.
    TimedOut(String),
    /// SIGTERM arrived (the Pod is being deleted).
    Cancelled(String),
    /// The lookup could not complete; `reason` names the cause and `tail` carries tool output.
    Failed { reason: String, tail: String },
}

/// What the Go outdated lookup produced for one tree.
pub enum GoOutdated {
    /// The lookup completed; `outdated` is empty when every direct dependency is current and
    /// `direct` names every direct module dependency (`go.mod` require, not indirect/replaced).
    Completed {
        outdated: Vec<OutdatedPackage>,
        direct: Vec<String>,
    },
    /// The job deadline was reached.
    TimedOut(String),
    /// SIGTERM arrived (the Pod is being deleted).
    Cancelled(String),
    /// The lookup could not complete; `reason` names the cause and `tail` carries tool output.
    Failed { reason: String, tail: String },
}

/// Run the outdated lookup for one materialised tree.
#[must_use]
pub async fn outdated(
    tools: &Tools,
    ecosystem: Ecosystem,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Verdict {
    match ecosystem {
        Ecosystem::Python => python(tools, dir, source, target_dir, deadline, cancel).await,
        Ecosystem::Rust => rust(tools, dir, source, target_dir, deadline, cancel).await,
        Ecosystem::Js(manager) => {
            js(tools, manager, dir, source, target_dir, deadline, cancel).await
        }
        Ecosystem::Go => go(tools, dir, source, target_dir, deadline, cancel).await,
    }
}

/// `uv tree --outdated` for a Python tree.
async fn python(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Verdict {
    let started = Instant::now();
    match python_outdated(tools, dir, target_dir, deadline, cancel).await {
        PythonOutdated::Completed { outdated, .. } => {
            let items = outdated.iter().map(OutdatedPackage::finding).collect();
            Verdict::Checks(vec![passed(source, items, started)])
        }
        PythonOutdated::TimedOut(reason) => Verdict::TimedOut(reason),
        PythonOutdated::Cancelled(reason) => Verdict::Cancelled(reason),
        PythonOutdated::Failed { reason, tail } => {
            Verdict::Checks(vec![failed(source, reason, &tail, started)])
        }
    }
}

/// Look up every outdated direct dependency of a Python (`uv.lock`) tree via `uv tree --outdated`.
/// The lookup is `--frozen`, and a run that mutates the lockfile is a failure.
///
/// # Errors / Failures
///
/// Every failure is returned as [`PythonOutdated::Failed`] with the tool's own words; a timeout,
/// cancellation or mutated lockfile is never reported as "everything is current".
#[allow(clippy::too_many_lines)] // reason: one lookup flow over spawn, stop class and parse.
#[must_use]
pub async fn python_outdated(
    tools: &Tools,
    dir: &Path,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> PythonOutdated {
    let lock = dir.join("uv.lock");
    let before = sha256_of(&lock);
    let env = python_env();
    let outcome = run_child(
        Mode::Capture,
        tools.uv,
        &[
            "tree",
            "--outdated",
            "--depth",
            "1",
            "--all-groups",
            "--frozen",
            // Without it uv leaves out the dependencies of other platforms.
            "--universal",
            "--color",
            "never",
            "--no-progress",
        ],
        &ChildCtx {
            dir,
            target_dir,
            env: env.as_slice(),
            no_cache: false,
        },
        deadline,
        cancel,
    )
    .await;
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(err) => {
            return PythonOutdated::Failed {
                reason: format!("`uv tree --outdated` could not start: {err}"),
                tail: String::new(),
            };
        }
    };
    match outcome.stop {
        Stop::TimedOut => {
            return PythonOutdated::TimedOut(
                "the job deadline was reached during the dependency lookup".to_owned(),
            );
        }
        Stop::Cancelled => {
            return PythonOutdated::Cancelled(
                "the job was cancelled during the dependency lookup".to_owned(),
            );
        }
        Stop::Exited { .. } => {}
    }
    if sha256_of(&lock) != before {
        return PythonOutdated::Failed {
            reason: "the lookup mutated the lockfile".to_owned(),
            tail: String::new(),
        };
    }
    if !matches!(outcome.stop, Stop::Exited { code: Some(0), .. }) {
        return PythonOutdated::Failed {
            reason: format!(
                "`uv tree --outdated` exited {}: {}",
                exit_text(outcome.stop),
                first_line(&outcome.stderr)
            ),
            tail: outcome.stderr,
        };
    }
    match parse_uv_tree_entries(&outcome.stdout) {
        Ok(outdated) => PythonOutdated::Completed {
            outdated,
            listed: uv_tree_names(&outcome.stdout),
        },
        Err(reason) => PythonOutdated::Failed {
            reason,
            tail: outcome.stderr,
        },
    }
}

/// `npm/pnpm outdated --json` or `bun outdated` for a JavaScript/TypeScript tree.
async fn js(
    tools: &Tools,
    manager: JsManager,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Verdict {
    let started = Instant::now();
    match js_outdated(tools, manager, dir, target_dir, deadline, cancel).await {
        JsOutdated::Completed(entries) => {
            let items = entries.iter().map(OutdatedPackage::finding).collect();
            Verdict::Checks(vec![passed(source, items, started)])
        }
        JsOutdated::TimedOut(reason) => Verdict::TimedOut(reason),
        JsOutdated::Cancelled(reason) => Verdict::Cancelled(reason),
        JsOutdated::Failed { reason, tail } => {
            Verdict::Checks(vec![failed(source, reason, &tail, started)])
        }
    }
}

/// Look up every outdated direct dependency of a JavaScript/TypeScript tree, in the root and in
/// every workspace member, and keep only the dependencies declared in the tree's `package.json`
/// manifests (transitive entries reported by a manager are dropped).
///
/// npm and pnpm compare what is installed. Without `node_modules`, npm reports no `current` and
/// omits every dev and workspace dependency, so the locked tree is installed first, without
/// lifecycle scripts.
///
/// # Errors / Failures
///
/// Every failure is returned as [`JsOutdated::Failed`] with the tool's own words; an empty or
/// unparseable report is never reported as "everything is current".
#[must_use]
pub async fn js_outdated(
    tools: &Tools,
    manager: JsManager,
    dir: &Path,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> JsOutdated {
    match js_lookup(
        tools,
        manager,
        dir,
        target_dir,
        deadline,
        cancel,
        UpgradeMode::Latest,
    )
    .await
    {
        Ok(entries) => JsOutdated::Completed(entries),
        Err(LookupStop::TimedOut(summary)) => JsOutdated::TimedOut(summary),
        Err(LookupStop::Cancelled(summary)) => JsOutdated::Cancelled(summary),
        Err(LookupStop::Failed { reason, tail }) => JsOutdated::Failed { reason, tail },
    }
}

/// The install of the locked tree that a manager's `outdated` compares against; bun reads its
/// lockfile instead.
fn js_install_args(manager: JsManager) -> Option<&'static [&'static str]> {
    match manager {
        JsManager::Npm => Some(&["ci", "--ignore-scripts", "--no-audit", "--no-fund"]),
        JsManager::Pnpm => Some(&["install", "--frozen-lockfile", "--ignore-scripts"]),
        JsManager::Bun => None,
    }
}

/// The `outdated` argv that covers the root and every workspace member. npm covers the members of
/// an installed tree by itself. pnpm reports the newest release within the range only with
/// `--compatible`; npm and bun print it beside the newest release.
fn js_outdated_args(
    manager: JsManager,
    dir: &Path,
    mode: UpgradeMode,
) -> Result<Vec<&'static str>, String> {
    let mut args = vec!["outdated"];
    match manager {
        JsManager::Npm => args.push("--json"),
        JsManager::Pnpm => {
            args.push("--json");
            if is_pnpm_workspace(dir) {
                args.push("--recursive");
            }
            if mode == UpgradeMode::InRange {
                args.push("--compatible");
            }
        }
        JsManager::Bun => {
            if package_json_workspaces(dir)?.is_some() {
                args.push("--filter=*");
            }
        }
    }
    Ok(args)
}

fn is_pnpm_workspace(dir: &Path) -> bool {
    dir.join("pnpm-workspace.yaml").is_file()
}

/// Run one lookup command to its exit code and output; a stop is an error, an exit is not.
async fn lookup_command(
    program: &str,
    args: &[&str],
    env: &[(&'static str, &'static str)],
    dir: &Path,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<crate::runner::exec::Outcome, LookupStop> {
    let ctx = ChildCtx {
        dir,
        target_dir,
        env,
        no_cache: false,
    };
    let outcome = run_child(Mode::Capture, program, args, &ctx, deadline, cancel)
        .await
        .map_err(|err| {
            LookupStop::failed(format!(
                "`{program} {}` could not start: {err}",
                args.join(" ")
            ))
        })?;
    match outcome.stop {
        Stop::TimedOut => Err(LookupStop::TimedOut(
            "the job deadline was reached during the dependency lookup".to_owned(),
        )),
        Stop::Cancelled => Err(LookupStop::Cancelled(
            "the job was cancelled during the dependency lookup".to_owned(),
        )),
        Stop::Exited { .. } => Ok(outcome),
    }
}

/// A lookup command that exited with a status its caller does not accept.
fn lookup_exit(program: &str, args: &[&str], outcome: crate::runner::exec::Outcome) -> LookupStop {
    LookupStop::Failed {
        reason: format!(
            "`{program} {}` exited {}: {}",
            args.join(" "),
            exit_text(outcome.stop),
            first_line(&outcome.stderr)
        ),
        tail: outcome.stderr,
    }
}

/// The declared packages with a newer release: any stable one for `Latest`, one that the declared
/// range allows for `InRange`.
async fn js_lookup(
    tools: &Tools,
    manager: JsManager,
    dir: &Path,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
    mode: UpgradeMode,
) -> Result<Vec<OutdatedPackage>, LookupStop> {
    let declared = js_declared_dependencies(dir).map_err(LookupStop::failed)?;
    let lock = js_lockfile(dir, manager);
    let before = lock.as_deref().and_then(sha256_of);
    let env = js_env();
    let program = tools.program(manager.as_str());
    if let Some(args) = js_install_args(manager) {
        let outcome =
            lookup_command(program, args, &env, dir, target_dir, deadline, cancel).await?;
        if exit_code(&outcome.stop) != Some(0) {
            return Err(lookup_exit(program, args, outcome));
        }
    }
    let args = js_outdated_args(manager, dir, mode).map_err(LookupStop::failed)?;
    let outcome = lookup_command(program, &args, &env, dir, target_dir, deadline, cancel).await?;
    if lock.as_deref().and_then(sha256_of) != before {
        return Err(LookupStop::failed(
            "the lookup mutated the lockfile".to_owned(),
        ));
    }
    // npm and pnpm exit 1 when outdated packages exist; that is a completed lookup when the
    // output parses. Any other exit status is a failure.
    let exit = exit_code(&outcome.stop);
    let completed = match exit {
        Some(0) => true,
        Some(1) => !outcome.stdout.trim().is_empty(),
        _ => false,
    };
    if !completed {
        return Err(lookup_exit(program, &args, outcome));
    }
    let parsed = match manager {
        JsManager::Bun => parse_bun_outdated(&outcome.stdout, mode),
        JsManager::Npm => {
            let lock_text = lock
                .as_deref()
                .and_then(|path| std::fs::read_to_string(path).ok())
                .unwrap_or_default();
            parse_js_outdated_json(manager, mode, &outcome.stdout, &declared, &lock_text)
        }
        JsManager::Pnpm => parse_js_outdated_json(manager, mode, &outcome.stdout, &declared, ""),
    };
    let parsed = parsed.map_err(|reason| LookupStop::Failed {
        reason,
        tail: outcome.stderr,
    })?;
    Ok(merge_js_entries(parsed, &declared))
}

/// One entry per declared package: the newest `latest`, and the oldest `current` when workspace
/// members hold different versions.
fn merge_js_entries(
    parsed: Vec<OutdatedPackage>,
    declared: &BTreeSet<String>,
) -> Vec<OutdatedPackage> {
    let mut by_name: BTreeMap<String, OutdatedPackage> = BTreeMap::new();
    for entry in parsed {
        if !declared.contains(&entry.name) {
            continue;
        }
        match by_name.get_mut(&entry.name) {
            Some(known) => {
                if newer_available(&known.latest, &entry.latest) {
                    known.latest = entry.latest;
                }
                if newer_available(&entry.current, &known.current) {
                    known.current = entry.current;
                }
            }
            None => {
                by_name.insert(entry.name.clone(), entry);
            }
        }
    }
    by_name.into_values().collect()
}

/// `go list -m -u -json all` for a Go module tree.
async fn go(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Verdict {
    let started = Instant::now();
    match go_outdated(tools, dir, target_dir, deadline, cancel).await {
        GoOutdated::Completed { outdated, .. } => {
            let items = outdated.iter().map(OutdatedPackage::finding).collect();
            Verdict::Checks(vec![passed(source, items, started)])
        }
        GoOutdated::TimedOut(reason) => Verdict::TimedOut(reason),
        GoOutdated::Cancelled(reason) => Verdict::Cancelled(reason),
        GoOutdated::Failed { reason, tail } => {
            Verdict::Checks(vec![failed(source, reason, &tail, started)])
        }
    }
}

/// Look up every outdated direct module of a Go tree via `go list -m -u -json all`.
///
/// # Errors / Failures
///
/// Every failure is returned as [`GoOutdated::Failed`] with the tool's own words; a `go.mod`
/// `go`/`toolchain` directive newer than the image's Go fails with Go's own message (the runner
/// sets `GOTOOLCHAIN=local` and never downloads a toolchain).
#[allow(clippy::too_many_lines)] // reason: one lookup flow over spawn, stop class and module parse.
#[must_use]
pub async fn go_outdated(
    tools: &Tools,
    dir: &Path,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> GoOutdated {
    let mod_file = dir.join("go.mod");
    let sum_file = dir.join("go.sum");
    let mod_before = sha256_of(&mod_file);
    let sum_before = sha256_of(&sum_file);
    let env = go_env();
    let outcome = run_child(
        Mode::Capture,
        tools.go,
        &["list", "-m", "-u", "-json", "all"],
        &ChildCtx {
            dir,
            target_dir,
            env: env.as_slice(),
            no_cache: false,
        },
        deadline,
        cancel,
    )
    .await;
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(err) => {
            return GoOutdated::Failed {
                reason: format!("`go list -m -u -json all` could not start: {err}"),
                tail: String::new(),
            };
        }
    };
    match outcome.stop {
        Stop::TimedOut => {
            return GoOutdated::TimedOut(
                "the job deadline was reached during the dependency lookup".to_owned(),
            );
        }
        Stop::Cancelled => {
            return GoOutdated::Cancelled(
                "the job was cancelled during the dependency lookup".to_owned(),
            );
        }
        Stop::Exited { .. } => {}
    }
    if sha256_of(&mod_file) != mod_before || sha256_of(&sum_file) != sum_before {
        return GoOutdated::Failed {
            reason: "the lookup mutated go.mod or go.sum".to_owned(),
            tail: String::new(),
        };
    }
    if !matches!(outcome.stop, Stop::Exited { code: Some(0), .. }) {
        return GoOutdated::Failed {
            reason: format!(
                "`go list -m -u -json all` exited {}: {}",
                exit_text(outcome.stop),
                first_line(&outcome.stderr)
            ),
            tail: outcome.stderr,
        };
    }
    let modules = match parse_go_list(&outcome.stdout) {
        Ok(modules) => modules,
        Err(reason) => {
            return GoOutdated::Failed {
                reason,
                tail: outcome.stderr,
            };
        }
    };
    let mut direct = Vec::new();
    let mut outdated = Vec::new();
    for module in modules {
        if module.main || module.indirect || module.replace.is_some() || module.path.is_empty() {
            continue;
        }
        direct.push(module.path.clone());
        let Some(update) = module.update else {
            continue;
        };
        if update.version.is_empty()
            || module.version.is_empty()
            || update.version == module.version
        {
            continue;
        }
        outdated.push(OutdatedPackage {
            name: module.path,
            current: module.version,
            latest: update.version,
        });
    }
    direct.sort();
    direct.dedup();
    outdated.sort_by(|left, right| left.name.cmp(&right.name));
    GoOutdated::Completed { outdated, direct }
}

/// `cargo metadata` plus the crates.io sparse index for a Rust tree.
async fn rust(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Verdict {
    let started = Instant::now();
    match rust_outdated(tools, dir, target_dir, deadline, cancel, &[]).await {
        RustOutdated::Completed(entries) => {
            let items = entries.iter().map(OutdatedCrate::finding).collect();
            Verdict::Checks(vec![passed(source, items, started)])
        }
        RustOutdated::TimedOut(reason) => Verdict::TimedOut(reason),
        RustOutdated::Cancelled(reason) => Verdict::Cancelled(reason),
        RustOutdated::Failed { reason, tail } => {
            Verdict::Checks(vec![failed(source, reason, &tail, started)])
        }
    }
}

/// Look up every outdated direct crates.io dependency of a Rust workspace.
///
/// `packages` restricts the lookup to those direct dependency names (published crate name or a
/// `Cargo.toml` alias); empty means every direct dependency. A requested name that is not a
/// direct crates.io dependency is a `Failed` outcome, never a silent empty result; one without an
/// entry in a completed lookup has no newer release. Only the selected dependencies are queried
/// from the sparse index.
///
/// # Errors / Failures
///
/// Every failure is returned as [`RustOutdated::Failed`] with the tool's own words; a timeout,
/// cancellation or unreachable index is never reported as "everything is current".
#[must_use]
pub async fn rust_outdated(
    tools: &Tools,
    dir: &Path,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
    packages: &[String],
) -> RustOutdated {
    let direct = match rust_direct(tools, dir, target_dir, deadline, cancel).await {
        Ok(direct) => direct,
        Err(stop) => return stop.into(),
    };
    let selected = match select_direct(direct, packages) {
        Ok(selected) => selected,
        Err(reason) => {
            return RustOutdated::Failed {
                reason,
                tail: String::new(),
            };
        }
    };
    let client = match reqwest::Client::builder()
        .timeout(INDEX_TIMEOUT)
        .user_agent(concat!("coding-runner/", env!("CARGO_PKG_VERSION")))
        .build()
    {
        Ok(client) => client,
        Err(err) => {
            return RustOutdated::Failed {
                reason: format!("the crates.io client could not be built: {err}"),
                tail: String::new(),
            };
        }
    };
    let mut entries = Vec::new();
    for dependency in selected {
        if Instant::now() >= deadline {
            return RustOutdated::TimedOut(
                "the job deadline was reached during the dependency lookup".to_owned(),
            );
        }
        if cancel.received().await {
            return RustOutdated::Cancelled(
                "the job was cancelled during the dependency lookup".to_owned(),
            );
        }
        match lookup(
            &client,
            tools.crates_index,
            &dependency.name,
            &dependency.current,
            deadline,
        )
        .await
        {
            Lookup::Latest(Some(latest)) => entries.push(OutdatedCrate {
                name: dependency.name,
                current: dependency.current,
                latest,
                keys: dependency.keys,
            }),
            Lookup::Latest(None) => {}
            Lookup::Deadline => {
                return RustOutdated::TimedOut(
                    "the job deadline was reached during the dependency lookup".to_owned(),
                );
            }
            Lookup::Failed(reason) => {
                return RustOutdated::Failed {
                    reason,
                    tail: String::new(),
                };
            }
        }
    }
    RustOutdated::Completed(entries)
}

/// The workspace's direct crates.io dependencies, from `cargo metadata` and `Cargo.lock`.
async fn rust_direct(
    tools: &Tools,
    dir: &Path,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<Vec<DirectCrate>, LookupStop> {
    let lock = dir.join("Cargo.lock");
    let before = sha256_of(&lock);
    let outcome = run_child(
        Mode::Capture,
        tools.cargo,
        &["metadata", "--locked", "--no-deps", "--format-version", "1"],
        &ChildCtx {
            dir,
            target_dir,
            env: &[],
            no_cache: false,
        },
        deadline,
        cancel,
    )
    .await
    .map_err(|err| LookupStop::failed(format!("`cargo metadata` could not start: {err}")))?;
    match outcome.stop {
        Stop::TimedOut => {
            return Err(LookupStop::TimedOut(
                "the job deadline was reached during the dependency lookup".to_owned(),
            ));
        }
        Stop::Cancelled => {
            return Err(LookupStop::Cancelled(
                "the job was cancelled during the dependency lookup".to_owned(),
            ));
        }
        Stop::Exited { .. } => {}
    }
    if sha256_of(&lock) != before {
        return Err(LookupStop::failed(
            "the lookup mutated the lockfile".to_owned(),
        ));
    }
    if !matches!(outcome.stop, Stop::Exited { code: Some(0), .. }) {
        return Err(LookupStop::Failed {
            reason: format!(
                "`cargo metadata` exited {}: {}",
                exit_text(outcome.stop),
                first_line(&outcome.stderr)
            ),
            tail: outcome.stderr,
        });
    }
    let lock_text = std::fs::read_to_string(&lock)
        .map_err(|err| LookupStop::failed(format!("Cargo.lock could not be read: {err}")))?;
    direct_dependencies_with_keys(&outcome.stdout, &lock_text).map_err(LookupStop::failed)
}

/// What became of one package an upgrade was asked to move.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageResult {
    pub name: String,
    pub change: PackageChange,
}

/// The change of one [`PackageResult`]. `NoChange` needs evidence that nothing newer applies; an
/// unmoved package without it is `Failed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageChange {
    Bumped { from: String, to: String },
    NoChange { current: String, reason: String },
    Failed(String),
}

impl PackageResult {
    fn failed(name: &str, reason: String) -> Self {
        Self {
            name: name.to_owned(),
            change: PackageChange::Failed(reason),
        }
    }
}

/// The versions a lockfile holds for the workspace's direct dependencies.
#[derive(Debug, Default, Clone)]
pub struct LockedVersions {
    versions: BTreeMap<String, BTreeSet<String>>,
    /// The constraints bun's binary lockfile keys each package by. bun can leave the earlier one
    /// in the lockfile after it rewrites `package.json`.
    constraints: BTreeMap<String, BTreeSet<String>>,
}

impl LockedVersions {
    fn text(&self, name: &str) -> String {
        self.versions.get(name).map_or_default(joined)
    }

    fn select(names: &[String], versions: impl Fn(&str) -> BTreeSet<String>) -> Self {
        Self {
            versions: names
                .iter()
                .map(|name| (name.clone(), versions(name)))
                .collect(),
            constraints: BTreeMap::new(),
        }
    }
}

fn joined(versions: &BTreeSet<String>) -> String {
    let versions: Vec<&str> = versions.iter().map(String::as_str).collect();
    versions.join(", ")
}

/// A named request, checked against the declared direct dependencies.
#[derive(Debug, Default)]
pub struct NamedUpgrade {
    /// The package names the lockfile uses.
    pub names: Vec<String>,
    /// The package arguments for the update command.
    pub specs: Vec<String>,
    /// What the lockfile holds for `names` before the update.
    pub locked: LockedVersions,
    /// The requested packages that cannot be upgraded. With any of them nothing may run.
    pub refused: Vec<PackageResult>,
}

/// Resolve the named packages of an upgrade. Every manager exits 0 for a name the workspace does
/// not declare (bun and Go even add it), so an undeclared name is refused here. So is a Go module
/// under a `replace` directive: its required version does not decide what is built.
/// A crate locked at several versions is ambiguous by name for `cargo update -p`, so it is named
/// `name@version` for every version a direct dependency resolves to.
///
/// # Errors
///
/// The lookup stopped, or a manifest or lockfile is unreadable.
pub async fn named_upgrade(
    tools: &Tools,
    ecosystem: Ecosystem,
    dir: &Path,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
    packages: &[String],
) -> Result<NamedUpgrade, LookupStop> {
    if packages.is_empty() {
        return Ok(NamedUpgrade::default());
    }
    if ecosystem == Ecosystem::Rust {
        return named_crates(tools, dir, target_dir, deadline, cancel, packages).await;
    }
    let declared = match ecosystem {
        Ecosystem::Python => python_declared_dependencies(dir),
        Ecosystem::Js(_) => js_declared_dependencies(dir),
        _ => go_mod_direct(dir).map(|modules| modules.into_keys().collect()),
    }
    .map_err(LookupStop::failed)?;
    let replaced = if ecosystem == Ecosystem::Go {
        go_mod_replaced(dir).map_err(LookupStop::failed)?
    } else {
        BTreeSet::new()
    };
    let mut named = NamedUpgrade::default();
    let mut accepted = BTreeSet::new();
    for package in packages.iter().collect::<BTreeSet<_>>() {
        let name = if ecosystem == Ecosystem::Python {
            manifest_helpers::normalized_name(package)
        } else {
            package.clone()
        };
        if !declared.contains(&name) {
            named.refused.push(PackageResult::failed(
                package,
                format!("`{package}` is not a direct registry dependency of this project"),
            ));
        } else if replaced.contains(&name) {
            named.refused.push(PackageResult::failed(
                package,
                format!(
                    "`{package}` is under a `replace` directive in go.mod, which decides what is \
                     built; change that directive instead"
                ),
            ));
        } else {
            accepted.insert(name);
        }
    }
    named.names = accepted.into_iter().collect();
    named.specs.clone_from(&named.names);
    if named.refused.is_empty() {
        named.locked = locked_direct(
            tools,
            ecosystem,
            dir,
            target_dir,
            deadline,
            cancel,
            &named.names,
            None,
        )
        .await?;
    }
    Ok(named)
}

async fn named_crates(
    tools: &Tools,
    dir: &Path,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
    packages: &[String],
) -> Result<NamedUpgrade, LookupStop> {
    let direct = rust_direct(tools, dir, target_dir, deadline, cancel).await?;
    let all = std::fs::read_to_string(dir.join("Cargo.lock"))
        .map_err(|err| format!("Cargo.lock could not be read: {err}"))
        .and_then(|text| locked_versions(&text))
        .map_err(LookupStop::failed)?;
    let mut named = NamedUpgrade::default();
    let (known, unknown): (Vec<String>, Vec<String>) = packages
        .iter()
        .cloned()
        .partition(|package| direct.iter().any(|dependency| dependency.is_named(package)));
    named.refused = unknown
        .iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|package| PackageResult::failed(package, not_a_direct_crate(package)))
        .collect();
    if known.is_empty() {
        return Ok(named);
    }
    for dependency in select_direct(direct, &known).map_err(LookupStop::failed)? {
        if all
            .get(&dependency.name)
            .is_some_and(|versions| versions.len() > 1)
        {
            for version in &dependency.resolved {
                named.specs.push(format!("{}@{version}", dependency.name));
            }
        } else {
            named.specs.push(dependency.name.clone());
        }
        named.locked.versions.insert(
            dependency.name.clone(),
            dependency.resolved.into_iter().collect(),
        );
        named.names.push(dependency.name);
    }
    Ok(named)
}

/// Read what the lockfile holds for the direct dependencies `names`. `earlier` is the state before
/// an update, for a read after it.
///
/// # Errors
///
/// The lookup stopped, or a manifest or lockfile is unreadable.
// reason: the tree, limits, cancellation and the two states are separate inputs.
#[allow(clippy::too_many_arguments)]
pub async fn locked_direct(
    tools: &Tools,
    ecosystem: Ecosystem,
    dir: &Path,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
    names: &[String],
    earlier: Option<&LockedVersions>,
) -> Result<LockedVersions, LookupStop> {
    if names.is_empty() {
        return Ok(LockedVersions::default());
    }
    let read = |name: &str| {
        std::fs::read_to_string(dir.join(name))
            .map_err(|err| LookupStop::failed(format!("{name} could not be read: {err}")))
    };
    let all: BTreeMap<String, BTreeSet<String>> = match ecosystem {
        Ecosystem::Js(manager) => {
            return js_locked_direct(
                tools, manager, dir, target_dir, deadline, cancel, names, earlier,
            )
            .await;
        }
        Ecosystem::Rust => locked_versions(&read("Cargo.lock")?)
            .map_err(LookupStop::failed)?
            .into_iter()
            .map(|(name, versions)| (name, versions.iter().map(ToString::to_string).collect()))
            .collect(),
        Ecosystem::Python => uv_locked_versions(&read("uv.lock")?).map_err(LookupStop::failed)?,
        Ecosystem::Go => go_mod_direct(dir)
            .map_err(LookupStop::failed)?
            .into_iter()
            .map(|(name, version)| (name, BTreeSet::from([version])))
            .collect(),
    };
    Ok(LockedVersions::select(names, |name| {
        all.get(name).cloned().unwrap_or_default()
    }))
}

/// [`locked_direct`] for a JavaScript lockfile.
// reason: the same inputs as its caller.
#[allow(clippy::too_many_arguments)]
async fn js_locked_direct(
    tools: &Tools,
    manager: JsManager,
    dir: &Path,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
    names: &[String],
    earlier: Option<&LockedVersions>,
) -> Result<LockedVersions, LookupStop> {
    let path = js_lockfile(dir, manager)
        .ok_or_else(|| LookupStop::failed("the JavaScript lockfile is missing".to_owned()))?;
    if path.file_name().is_some_and(|name| name == "bun.lockb") {
        // bun prints its binary lockfile in the yarn format.
        let args = ["bun.lockb"];
        let outcome = lookup_command(
            tools.bun,
            &args,
            &js_env(),
            dir,
            target_dir,
            deadline,
            cancel,
        )
        .await?;
        if exit_code(&outcome.stop) != Some(0) {
            return Err(lookup_exit(tools.bun, &args, outcome));
        }
        let mut constraints = js_constraints(dir, names).map_err(LookupStop::failed)?;
        for (name, known) in earlier.iter().flat_map(|earlier| &earlier.constraints) {
            constraints
                .entry(name.clone())
                .or_default()
                .extend(known.iter().cloned());
        }
        let mut locked = LockedVersions::select(names, |name| {
            constraints
                .get(name)
                .map_or_default(|known| yarn_versions(&outcome.stdout, name, known))
        });
        locked.constraints = constraints;
        return Ok(locked);
    }
    let text = std::fs::read_to_string(&path).map_err(|err| {
        LookupStop::failed(format!("{} could not be read: {err}", path.display()))
    })?;
    match manager {
        JsManager::Npm => {
            let lock: Value = serde_json::from_str(&text).map_err(|err| {
                LookupStop::failed(format!("the npm lockfile is not valid JSON: {err}"))
            })?;
            Ok(LockedVersions::select(names, |name| {
                npm_direct_versions(&lock, name)
            }))
        }
        JsManager::Pnpm => Ok(LockedVersions::select(names, |name| {
            pnpm_direct_versions(&text, name)
        })),
        JsManager::Bun => {
            let members = js_package_names(dir).map_err(LookupStop::failed)?;
            Ok(LockedVersions::select(names, |name| {
                bun_direct_versions(&text, name, &members)
            }))
        }
    }
}

/// bun before 1.2 ignores a text `bun.lock`: `bun update` resolves from nothing, writes a second
/// lockfile and exits 0.
const BUN_TEXT_LOCK: &str = "the runner's bun does not read the text `bun.lock`: it wrote a separate \
                             `bun.lockb` and left `bun.lock` as it was, so nothing was upgraded";

/// What a `latest` bump did to every crate in `entries`: `Failed` unless `Cargo.lock` holds the
/// newest release. An older copy that a transitive dependency still needs may stay beside it.
///
/// # Errors
///
/// `Cargo.lock` is unreadable.
pub fn latest_crate_results(
    dir: &Path,
    entries: &[OutdatedCrate],
) -> Result<Vec<PackageResult>, String> {
    let text = std::fs::read_to_string(dir.join("Cargo.lock"))
        .map_err(|err| format!("Cargo.lock could not be read: {err}"))?;
    let locked = locked_versions(&text)?;
    Ok(entries
        .iter()
        .map(|entry| {
            let reached = locked.get(&entry.name).and_then(|versions| {
                versions.iter().map(ToString::to_string).find(|version| {
                    *version == entry.latest || newer_available(&entry.latest, version)
                })
            });
            match reached {
                Some(to) => PackageResult {
                    name: entry.name.clone(),
                    change: PackageChange::Bumped {
                        from: entry.current.clone(),
                        to,
                    },
                },
                None => PackageResult::failed(
                    &entry.name,
                    format!(
                        "`cargo update` succeeded but Cargo.lock does not hold `{}` {}",
                        entry.name, entry.latest
                    ),
                ),
            }
        })
        .collect())
}

/// What the update commands did to every package in `names`, compared with `before`. Package
/// managers exit 0 when they move nothing, so an unmoved package is `NoChange` only when a lookup
/// confirms that an in-range update has nothing newer to offer, and `Failed` otherwise.
///
/// # Errors
///
/// The lookup stopped, or a manifest or lockfile is unreadable.
// reason: the tree, limits, cancellation and the state to compare are separate inputs.
#[allow(clippy::too_many_arguments)]
pub async fn package_results(
    tools: &Tools,
    ecosystem: Ecosystem,
    dir: &Path,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
    mode: UpgradeMode,
    names: &[String],
    before: &LockedVersions,
) -> Result<Vec<PackageResult>, LookupStop> {
    let after = locked_direct(
        tools,
        ecosystem,
        dir,
        target_dir,
        deadline,
        cancel,
        names,
        Some(before),
    )
    .await?;
    if ecosystem == Ecosystem::Js(JsManager::Bun)
        && dir.join("bun.lock").is_file()
        && dir.join("bun.lockb").is_file()
    {
        return Err(LookupStop::failed(BUN_TEXT_LOCK.to_owned()));
    }
    let none = BTreeSet::new();
    let mut results = Vec::new();
    let mut unmoved = Vec::new();
    for name in names {
        let old = before.versions.get(name).unwrap_or(&none);
        let new = after.versions.get(name).unwrap_or(&none);
        // Cargo.lock also lists the copies that transitive dependencies use, so there the direct
        // version going away is the proof: cargo keeps one version per compatible range.
        let moved = if ecosystem == Ecosystem::Rust {
            old.is_empty() || !old.is_subset(new)
        } else {
            // A copy that appears or goes away is not a version that moved.
            let known = |versions: &BTreeSet<String>| -> BTreeSet<String> {
                let mut versions = versions.clone();
                versions.remove(UNKNOWN_VERSION);
                versions
            };
            known(old) != known(new)
        };
        if new.is_empty() {
            results.push(PackageResult::failed(
                name,
                format!("the lockfile holds no version of `{name}` after the upgrade command"),
            ));
        } else if moved {
            results.push(PackageResult {
                name: name.clone(),
                change: PackageChange::Bumped {
                    from: if old.is_empty() {
                        "not locked".to_owned()
                    } else {
                        joined(old)
                    },
                    to: moved_to(ecosystem, old, new),
                },
            });
        } else if mode == UpgradeMode::Latest {
            results.push(PackageResult::failed(
                name,
                format!(
                    "the upgrade command succeeded but did not move `{name}` ({})",
                    joined(old)
                ),
            ));
        } else {
            unmoved.push(name.clone());
        }
    }
    if !unmoved.is_empty() {
        results.extend(
            explain_unmoved(
                tools, ecosystem, dir, target_dir, deadline, cancel, &unmoved, before,
            )
            .await?,
        );
    }
    Ok(results)
}

/// The versions a moved package is locked at now. Of the copies in `Cargo.lock`, those in the range
/// of an `old` version are the direct ones.
fn moved_to(ecosystem: Ecosystem, old: &BTreeSet<String>, new: &BTreeSet<String>) -> String {
    let direct: BTreeSet<String> = new
        .iter()
        .filter(|version| {
            ecosystem != Ecosystem::Rust
                || old.iter().any(|old| {
                    VersionReq::parse(old).is_ok_and(|range| {
                        Version::parse(version).is_ok_and(|version| range.matches(&version))
                    })
                })
        })
        .cloned()
        .collect();
    joined(if direct.is_empty() { new } else { &direct })
}

/// The direct dependencies with a newer release that an in-range update could take (for cargo and
/// uv: any newer release), and the names the lookup reported on when it says so.
async fn in_range_lookup(
    tools: &Tools,
    ecosystem: Ecosystem,
    dir: &Path,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
    names: &[String],
) -> Result<(Vec<OutdatedPackage>, Option<BTreeSet<String>>), LookupStop> {
    match ecosystem {
        Ecosystem::Rust => {
            match rust_outdated(tools, dir, target_dir, deadline, cancel, names).await {
                RustOutdated::Completed(entries) => {
                    let entries = entries.into_iter().map(|entry| OutdatedPackage {
                        name: entry.name,
                        current: entry.current,
                        latest: entry.latest,
                    });
                    Ok((entries.collect(), None))
                }
                RustOutdated::TimedOut(summary) => Err(LookupStop::TimedOut(summary)),
                RustOutdated::Cancelled(summary) => Err(LookupStop::Cancelled(summary)),
                RustOutdated::Failed { reason, tail } => Err(LookupStop::Failed { reason, tail }),
            }
        }
        Ecosystem::Python => {
            match python_outdated(tools, dir, target_dir, deadline, cancel).await {
                PythonOutdated::Completed { outdated, listed } => Ok((outdated, Some(listed))),
                PythonOutdated::TimedOut(summary) => Err(LookupStop::TimedOut(summary)),
                PythonOutdated::Cancelled(summary) => Err(LookupStop::Cancelled(summary)),
                PythonOutdated::Failed { reason, tail } => Err(LookupStop::Failed { reason, tail }),
            }
        }
        Ecosystem::Js(manager) => js_lookup(
            tools,
            manager,
            dir,
            target_dir,
            deadline,
            cancel,
            UpgradeMode::InRange,
        )
        .await
        .map(|entries| (entries, None)),
        Ecosystem::Go => match go_outdated(tools, dir, target_dir, deadline, cancel).await {
            GoOutdated::Completed { outdated, direct } => {
                Ok((outdated, Some(direct.into_iter().collect())))
            }
            GoOutdated::TimedOut(summary) => Err(LookupStop::TimedOut(summary)),
            GoOutdated::Cancelled(summary) => Err(LookupStop::Cancelled(summary)),
            GoOutdated::Failed { reason, tail } => Err(LookupStop::Failed { reason, tail }),
        },
    }
}

/// Look up why an in-range update left `names` alone. npm, pnpm, bun and Go say whether a newer
/// release applies. cargo and uv resolved the package again and kept it, which is the answer; their
/// lookup adds what the newest release is.
// reason: the same inputs as its caller.
#[allow(clippy::too_many_arguments)]
async fn explain_unmoved(
    tools: &Tools,
    ecosystem: Ecosystem,
    dir: &Path,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
    names: &[String],
    before: &LockedVersions,
) -> Result<Vec<PackageResult>, LookupStop> {
    let lookup = in_range_lookup(tools, ecosystem, dir, target_dir, deadline, cancel, names).await;
    let (newer, listed) = match lookup {
        Ok(completed) => completed,
        Err(LookupStop::Failed { reason, .. }) => {
            return Ok(names
                .iter()
                .map(|name| {
                    PackageResult::failed(
                        name,
                        format!("could not confirm why `{name}` did not move: {reason}"),
                    )
                })
                .collect());
        }
        Err(stop) => return Err(stop),
    };
    let resolved_again = matches!(ecosystem, Ecosystem::Rust | Ecosystem::Python);
    Ok(names
        .iter()
        .map(
            |name| match newer.iter().find(|entry| entry.name == *name) {
                None if matches!(ecosystem, Ecosystem::Js(_)) => unchanged(
                    name,
                    before,
                    listed.as_ref(),
                    "the declared range allows no newer release".to_owned(),
                ),
                None => unchanged(name, before, listed.as_ref(), NEWEST.to_owned()),
                Some(entry) if resolved_again => unchanged(
                    name,
                    before,
                    listed.as_ref(),
                    format!(
                        "the project's constraints and resolver settings keep it there; the \
                         newest release is {}",
                        entry.latest
                    ),
                ),
                Some(entry) => PackageResult::failed(
                    name,
                    format!(
                        "the upgrade command succeeded but left `{name}` at {}, although {} is \
                         allowed",
                        before.text(name),
                        entry.latest
                    ),
                ),
            },
        )
        .collect())
}

const NEWEST: &str = "it is already the newest release";

/// `NoChange` for a package that a completed lookup has nothing newer for, or `Failed` when the
/// lookup does not list it or the lockfile does not hold it.
fn unchanged(
    name: &str,
    locked: &LockedVersions,
    listed: Option<&BTreeSet<String>>,
    reason: String,
) -> PackageResult {
    let current = locked.text(name);
    if current.is_empty() || listed.is_some_and(|listed| !listed.contains(name)) {
        return PackageResult::failed(
            name,
            format!(
                "could not confirm that `{name}` has no newer release: the {} does not list it",
                if current.is_empty() {
                    "lockfile"
                } else {
                    "lookup"
                }
            ),
        );
    }
    PackageResult {
        name: name.to_owned(),
        change: PackageChange::NoChange { current, reason },
    }
}

/// The results of the named packages that a completed `latest` lookup reports no newer release for:
/// those without an entry in `outdated`. `listed` names every package the lookup reported on, when
/// it says so.
#[must_use]
pub fn already_newest(
    named: &NamedUpgrade,
    outdated: &[&str],
    listed: Option<&BTreeSet<String>>,
) -> Vec<PackageResult> {
    named
        .names
        .iter()
        .filter(|name| !outdated.contains(&name.as_str()))
        .map(|name| unchanged(name, &named.locked, listed, NEWEST.to_owned()))
        .collect()
}

fn not_a_direct_crate(name: &str) -> String {
    format!("`{name}` is not a direct crates.io dependency of this workspace")
}

/// Restrict direct dependencies to the named packages, refusing an unknown name.
fn select_direct(
    direct: Vec<DirectCrate>,
    packages: &[String],
) -> Result<Vec<DirectCrate>, String> {
    if packages.is_empty() {
        return Ok(direct);
    }
    let mut seen = BTreeSet::new();
    let mut selected = Vec::new();
    for requested in packages {
        let Some(found) = direct
            .iter()
            .find(|dependency| dependency.is_named(requested))
        else {
            return Err(not_a_direct_crate(requested));
        };
        // The crate name and its alias select the same dependency once.
        if seen.insert(found.name.as_str()) {
            selected.push(found.clone());
        }
    }
    selected.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(selected)
}

/// One package's answer from the sparse index.
enum Lookup {
    /// The newest version above the current one, when there is one.
    Latest(Option<String>),
    /// The job deadline arrived during the request.
    Deadline,
    /// The lookup failed; the reason names the package.
    Failed(String),
}

/// Ask the sparse index at `index_base` for one package's newest non-yanked, non-prerelease
/// release.
async fn lookup(
    client: &reqwest::Client,
    index_base: &str,
    name: &str,
    current: &str,
    deadline: Instant,
) -> Lookup {
    let base = index_base.trim_end_matches('/');
    let url = format!("{base}/{}", index_path(name));
    let response = match tokio::time::timeout_at(deadline, client.get(url.as_str()).send()).await {
        Err(_) => return Lookup::Deadline,
        Ok(Err(err)) => {
            return Lookup::Failed(format!(
                "the crates.io index lookup for `{name}` failed: {err}"
            ));
        }
        Ok(Ok(response)) => response,
    };
    let status = response.status();
    if !status.is_success() {
        return Lookup::Failed(format!(
            "the crates.io index answered {status} for `{name}`"
        ));
    }
    let body = match tokio::time::timeout_at(deadline, response.text()).await {
        Err(_) => return Lookup::Deadline,
        Ok(Err(err)) => {
            return Lookup::Failed(format!(
                "the crates.io index response for `{name}` could not be read: {err}"
            ));
        }
        Ok(Ok(body)) => body,
    };
    match latest_version_in_index(&body, name, current) {
        Ok(latest) => Lookup::Latest(latest),
        Err(reason) => Lookup::Failed(reason),
    }
}

/// Parse `uv tree --outdated` stdout into one entry per outdated direct dependency.
///
/// `uv` prints a `name v<version>` line per package, with `(latest: v<version>)` on an outdated
/// one and `(group: dev)` on a dependency that comes from a dev/test group. Tree glyphs are
/// cosmetic; the version tokens are the data. A line that does not carry the `name v<version>`
/// head is not a tree line, so the whole output is refused rather than reported as current.
fn parse_uv_tree_entries(stdout: &str) -> Result<Vec<OutdatedPackage>, String> {
    let mut outdated: BTreeMap<String, OutdatedUv> = BTreeMap::new();
    let mut saw_line = false;
    for (index, raw) in stdout.lines().enumerate() {
        let line = raw.trim_start_matches(['│', '├', '└', '─', '╰', '╭', ' ', '\t']);
        if line.is_empty() || line.starts_with('[') {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let Some(name) = tokens.next() else {
            continue;
        };
        let Some(locked) = tokens.next() else {
            return Err(format!(
                "`uv tree --outdated` printed a line with no version (line {})",
                index + 1
            ));
        };
        let Some(current) = locked.strip_prefix('v') else {
            return Err(format!(
                "`uv tree --outdated` printed an unreadable version at `{name}` (line {})",
                index + 1
            ));
        };
        saw_line = true;
        // uv prints the requested extras with the name: `requests[socks]`.
        let name = name.split('[').next().unwrap_or(name);
        let Some(latest) = latest_annotation(line) else {
            continue;
        };
        if latest == current {
            continue;
        }
        let dev = line.contains("(group: dev)");
        outdated
            .entry(name.to_owned())
            .and_modify(|existing| existing.dev &= dev)
            .or_insert_with(|| OutdatedUv {
                dev,
                package: OutdatedPackage {
                    name: name.to_owned(),
                    current: current.to_owned(),
                    latest: latest.to_owned(),
                },
            });
    }
    if !saw_line {
        return Err("`uv tree --outdated` printed no tree".to_owned());
    }
    // Normal dependencies first: a package that appears in both a normal and a dev group is one
    // upgrade decision, and the dev annotation does not lose its place for it.
    let mut items = Vec::with_capacity(outdated.len());
    items.extend(
        outdated
            .values()
            .filter(|entry| !entry.dev)
            .map(|entry| entry.package.clone()),
    );
    items.extend(
        outdated
            .values()
            .filter(|entry| entry.dev)
            .map(|entry| entry.package.clone()),
    );
    Ok(items)
}

/// Every package `uv tree` prints, outdated or not.
fn uv_tree_names(stdout: &str) -> BTreeSet<String> {
    stdout
        .lines()
        .filter_map(|line| {
            let line = line.trim_start_matches(['│', '├', '└', '─', '╰', '╭', ' ', '\t']);
            let (name, _) = line.split_once(" v")?;
            Some(name.split('[').next().unwrap_or(name).to_owned())
        })
        .collect()
}

/// Parse `uv tree --outdated` stdout into findings (used by the unit tests).
#[cfg(test)]
fn parse_uv_tree(stdout: &str) -> Result<Vec<Finding>, String> {
    Ok(parse_uv_tree_entries(stdout)?
        .iter()
        .map(OutdatedPackage::finding)
        .collect())
}

/// The version token of a `(latest: v<version>)` annotation.
fn latest_annotation(line: &str) -> Option<&str> {
    let start = line.find("(latest: ")? + "(latest: ".len();
    let rest = &line[start..];
    let end = rest.find(')')?;
    let version = rest[..end].trim();
    Some(version.strip_prefix('v').unwrap_or(version))
}

/// The workspace's direct dependencies and the versions `Cargo.lock` resolved for them.
#[cfg(test)]
fn direct_dependencies(metadata: &str, lock: &str) -> Result<Vec<(String, String)>, String> {
    Ok(direct_dependencies_with_keys(metadata, lock)?
        .into_iter()
        .map(|dependency| (dependency.name, dependency.current))
        .collect())
}

/// The workspace's direct crates.io dependencies, the versions `Cargo.lock` resolved for them,
/// and every dependency key that declares each one in `Cargo.toml` (the published name, or the
/// local alias when the dependency is renamed).
fn direct_dependencies_with_keys(metadata: &str, lock: &str) -> Result<Vec<DirectCrate>, String> {
    let value: Value = serde_json::from_str(metadata)
        .map_err(|err| format!("`cargo metadata` did not return JSON: {err}"))?;
    let packages = value
        .get("packages")
        .and_then(Value::as_array)
        .ok_or_else(|| "`cargo metadata` returned no packages".to_owned())?;
    let mut declared: BTreeMap<String, DeclaredCrate> = BTreeMap::new();
    for dependency in packages
        .iter()
        .filter_map(|package| package.get("dependencies").and_then(Value::as_array))
        .flatten()
    {
        // `name` is the published crate name, which the lockfile and the index know; `rename` is
        // the key Cargo.toml writes when it differs, which a manifest rewrite must target.
        let Some(name) = dependency.get("name").and_then(Value::as_str) else {
            continue;
        };
        // A path dependency has a null source; git and other registries name their own. None of
        // them has a newer crates.io release to point at.
        if dependency.get("source").is_some_and(|source| {
            source
                .as_str()
                .is_none_or(|source| !source.starts_with(CRATES_IO_SOURCE))
        }) {
            continue;
        }
        let key = dependency
            .get("rename")
            .and_then(Value::as_str)
            .unwrap_or(name);
        let entry = declared.entry(name.to_owned()).or_default();
        entry.keys.insert(key.to_owned());
        entry.requirements.extend(
            dependency
                .get("req")
                .and_then(Value::as_str)
                .and_then(|req| VersionReq::parse(req).ok()),
        );
    }
    let locked = locked_versions(lock)?;
    let mut direct = Vec::with_capacity(declared.len());
    for (name, declared) in declared {
        let Some(versions) = locked.get(&name) else {
            return Err(format!("Cargo.lock has no resolved version for `{name}`"));
        };
        // Only path or git packages of that name are locked: not an upgrade candidate.
        let resolved = declared.resolved(versions);
        let Some(current) = resolved.first().cloned() else {
            continue;
        };
        direct.push(DirectCrate {
            name,
            current,
            resolved,
            keys: declared.keys.into_iter().collect(),
        });
    }
    Ok(direct)
}

/// How the workspace's manifests declare one crate.
#[derive(Default)]
struct DeclaredCrate {
    /// The `Cargo.toml` keys that declare it.
    keys: BTreeSet<String>,
    /// The version requirement of each declaration.
    requirements: Vec<VersionReq>,
}

impl DeclaredCrate {
    /// The locked crates.io versions the declarations resolve to, oldest first. The same crate may
    /// also be locked at a newer version that only a transitive dependency uses; reporting that one
    /// would call an outdated direct dependency current. Falls back to the newest locked version
    /// when no requirement matches.
    fn resolved(&self, locked: &[Version]) -> Vec<String> {
        let mut matching: Vec<&Version> = locked
            .iter()
            .filter(|version| self.requirements.iter().any(|req| req.matches(version)))
            .collect();
        if matching.is_empty() {
            matching.extend(locked.iter().max());
        }
        matching.sort();
        matching.into_iter().map(Version::to_string).collect()
    }
}

/// Every manifest matching `wanted` under `dir` (relative path, absolute path), bounded by file
/// count and visited entries. Symlinks are never followed.
fn manifest_files(
    dir: &Path,
    kind: &str,
    wanted: fn(&str) -> bool,
) -> Result<Vec<(String, PathBuf)>, String> {
    fn walk(
        root: &Path,
        dir: &Path,
        kind: &str,
        wanted: fn(&str) -> bool,
        manifests: &mut Vec<(String, PathBuf)>,
        entries: &mut usize,
    ) -> Result<(), String> {
        let mut children: Vec<_> = std::fs::read_dir(dir)
            .map_err(|err| format!("could not read {}: {err}", dir.display()))?
            .flatten()
            .collect();
        children.sort_by_key(std::fs::DirEntry::file_name);
        for entry in children {
            if *entries >= MAX_MANIFEST_ENTRIES {
                return Err(format!(
                    "the workspace has more than {MAX_MANIFEST_ENTRIES} entries; refusing a partial \
                     {kind} scan"
                ));
            }
            *entries += 1;
            let Ok(entry_kind) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            if entry_kind.is_dir() {
                let name = entry.file_name();
                if MANIFEST_SKIP_DIRS.contains(&name.to_string_lossy().as_ref()) {
                    continue;
                }
                walk(root, &path, kind, wanted, manifests, entries)?;
            } else if entry_kind.is_file() && entry.file_name().to_str().is_some_and(wanted) {
                if manifests.len() >= MAX_MANIFESTS {
                    return Err(format!(
                        "the workspace has more than {MAX_MANIFESTS} {kind} manifests; refusing a \
                         partial manifest rewrite"
                    ));
                }
                let relative = path
                    .strip_prefix(root)
                    .map_err(|_| format!("could not relativise {}", path.display()))?;
                let relative = relative.to_string_lossy().replace('\\', "/");
                manifests.push((relative, path));
            }
        }
        Ok(())
    }
    let mut manifests = Vec::new();
    let mut entries = 0usize;
    walk(dir, dir, kind, wanted, &mut manifests, &mut entries)?;
    Ok(manifests)
}

/// Every `Cargo.toml` under `dir`, bounded.
fn cargo_manifests(dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    manifest_files(dir, "Cargo.toml", |name| name == "Cargo.toml")
}

/// Dependency keys in one `Cargo.toml` that carry a version constraint (a string value, an
/// inline table with a `version` key, or a `[dependencies.<name>]` subtable). Dependencies that
/// only reference a path, a git source or `workspace = true` carry no version here.
fn manifest_constraint_keys(text: &str) -> BTreeSet<String> {
    fn collect(table: &toml::map::Map<String, toml::Value>, keys: &mut BTreeSet<String>) {
        for (key, spec) in table {
            let has_version = match spec {
                toml::Value::String(_) => true,
                other => {
                    other.get("version").and_then(toml::Value::as_str).is_some()
                        && other.get("path").is_none()
                        && other.get("git").is_none()
                }
            };
            if has_version {
                keys.insert(key.clone());
            }
        }
    }
    let Ok(value) = toml::from_str::<toml::Value>(text) else {
        return BTreeSet::new();
    };
    let mut keys = BTreeSet::new();
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(table) = value.get(section).and_then(toml::Value::as_table) {
            collect(table, &mut keys);
        }
    }
    if let Some(table) = value
        .get("workspace")
        .and_then(|workspace| workspace.get("dependencies"))
        .and_then(toml::Value::as_table)
    {
        collect(table, &mut keys);
    }
    if let Some(targets) = value.get("target").and_then(toml::Value::as_table) {
        for target in targets.values() {
            for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(table) = target.get(section).and_then(toml::Value::as_table) {
                    collect(table, &mut keys);
                }
            }
        }
    }
    keys
}

/// Rewrite every `Cargo.toml` under `dir` so the outdated crates' version constraints permit
/// their `latest` version, preserving the rest of the file layout. All edits are computed and
/// validated before any file is written; the changed manifest paths (relative to `dir`) are
/// returned. Fails when any outdated crate has no version constraint in any scanned manifest,
/// so a bump can never silently skip a dependency.
///
/// # Errors
///
/// A manifest scan cap, unreadable or invalid TOML, a missing constraint, or a write failure.
pub fn rewrite_manifests_for_latest(
    dir: &Path,
    outdated: &[OutdatedCrate],
) -> Result<Vec<String>, String> {
    if outdated.is_empty() {
        return Ok(Vec::new());
    }
    let manifests = cargo_manifests(dir)?;
    let mut planned: Vec<(String, std::path::PathBuf, String)> = Vec::new();
    let mut matched: BTreeSet<String> = BTreeSet::new();
    for (relative, path) in manifests {
        let size = std::fs::metadata(&path)
            .map_err(|err| format!("Cargo.toml {relative:?} could not be inspected: {err}"))?
            .len();
        if usize::try_from(size).unwrap_or(usize::MAX) > MAX_MANIFEST_BYTES {
            return Err(format!(
                "Cargo.toml {relative:?} is over the {MAX_MANIFEST_BYTES}-byte manifest cap"
            ));
        }
        let text = std::fs::read_to_string(&path)
            .map_err(|err| format!("Cargo.toml {relative:?} could not be read: {err}"))?;
        let declared = manifest_constraint_keys(&text);
        if declared.is_empty() {
            continue;
        }
        let mut updates: Vec<(String, String)> = Vec::new();
        for entry in outdated {
            for key in &entry.keys {
                if declared.contains(key) {
                    updates.push((key.clone(), entry.latest.clone()));
                    matched.insert(entry.name.clone());
                }
            }
        }
        if updates.is_empty() {
            continue;
        }
        let (rewritten, _matched_keys, _missing_keys) =
            crate::routes::packages::engine::manifest::cargo_update_constraints(
                &relative, &text, &updates,
            )?;
        if let Some(new_text) = rewritten
            && new_text != text
        {
            planned.push((relative, path, new_text));
        }
    }
    for entry in outdated {
        if !matched.contains(&entry.name) {
            return Err(format!(
                "could not find a Cargo.toml version constraint for `{}` (manifest keys: {})",
                entry.name,
                entry.keys.join(", ")
            ));
        }
    }
    let mut changed = Vec::with_capacity(planned.len());
    for (relative, path, text) in planned {
        std::fs::write(&path, text)
            .map_err(|err| format!("could not write {relative:?}: {err}"))?;
        changed.push(relative);
    }
    Ok(changed)
}

// ── Python `latest` manifest rewrite ─────────────────────────────────────────────────────

/// The Python manifest files a `latest` bump rewrites: `pyproject.toml` and `requirements*.txt`.
fn python_manifest_files(dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    manifest_files(dir, "Python", |name| {
        name == "pyproject.toml"
            || (name.starts_with("requirements")
                && Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("txt")))
    })
}

/// The direct dependency names declared in one `pyproject.toml` (normalized).
fn pyproject_direct_names(text: &str, relative: &str) -> Result<BTreeSet<String>, String> {
    let value: toml::Value =
        toml::from_str(text).map_err(|err| format!("{relative} is not valid TOML: {err}"))?;
    let mut names = BTreeSet::new();
    if let Some(project) = value.get("project").and_then(toml::Value::as_table) {
        if let Some(toml::Value::Array(items)) = project.get("dependencies") {
            add_requirement_names(items, &mut names);
        }
        match project.get("optional-dependencies") {
            Some(toml::Value::Array(items)) => add_requirement_names(items, &mut names),
            Some(toml::Value::Table(groups)) => {
                for items in groups.values().filter_map(toml::Value::as_array) {
                    add_requirement_names(items, &mut names);
                }
            }
            _ => {}
        }
    }
    if let Some(groups) = value
        .get("dependency-groups")
        .and_then(toml::Value::as_table)
    {
        for items in groups.values().filter_map(toml::Value::as_array) {
            add_requirement_names(items, &mut names);
        }
    }
    if let Some(items) = value
        .get("tool")
        .and_then(|tool| tool.get("uv"))
        .and_then(|uv| uv.get("dev-dependencies"))
        .and_then(toml::Value::as_array)
    {
        add_requirement_names(items, &mut names);
    }
    if let Some(poetry) = value
        .get("tool")
        .and_then(|tool| tool.get("poetry"))
        .and_then(toml::Value::as_table)
    {
        for key in ["dependencies", "dev-dependencies"] {
            if let Some(table) = poetry.get(key).and_then(toml::Value::as_table) {
                add_poetry_names(table, &mut names);
            }
        }
        if let Some(groups) = poetry.get("group").and_then(toml::Value::as_table) {
            for group in groups.values() {
                if let Some(table) = group.get("dependencies").and_then(toml::Value::as_table) {
                    add_poetry_names(table, &mut names);
                }
            }
        }
    }
    Ok(names)
}

fn add_requirement_names(items: &[toml::Value], names: &mut BTreeSet<String>) {
    for item in items {
        if let Some(value) = item.as_str()
            && let Some(name) = manifest_helpers::requirement_registry_name(value)
        {
            names.insert(name);
        }
    }
}

fn add_poetry_names(table: &toml::map::Map<String, toml::Value>, names: &mut BTreeSet<String>) {
    for (name, spec) in table {
        if name.eq_ignore_ascii_case("python") {
            continue;
        }
        let registry = match spec {
            toml::Value::String(_) => true,
            other => {
                other.get("path").is_none()
                    && other.get("git").is_none()
                    && other.get("url").is_none()
            }
        };
        if registry {
            names.insert(manifest_helpers::normalized_name(name));
        }
    }
}

/// Rewrite `pyproject.toml` and `requirements*.txt` version constraints for the selected
/// outdated Python dependencies to `>=<latest>`, returning the selected entries. `packages`
/// restricts the selection to named direct dependencies (an unknown name fails). Toolchain pins
/// (`requires-python`, `.python-version`, Dockerfile `python:3.x`) are never touched: a project
/// pin such as `>=3.12,<3.13` stays exactly as declared.
///
/// # Errors
///
/// A manifest scan cap, unreadable or invalid manifest, an unknown requested package, or an
/// outdated dependency with no constraint in any manifest.
#[allow(clippy::too_many_lines)] // reason: scan → select → rewrite → write is one bounded flow.
pub fn rewrite_python_manifests_for_latest(
    dir: &Path,
    outdated: &[OutdatedPackage],
    packages: &[String],
) -> Result<Vec<OutdatedPackage>, String> {
    let manifests = python_manifest_files(dir)?;
    let mut texts: Vec<(String, PathBuf, String)> = Vec::new();
    let mut declared = BTreeSet::new();
    for (relative, path) in manifests {
        let size = std::fs::metadata(&path)
            .map_err(|err| format!("{relative:?} could not be inspected: {err}"))?
            .len();
        if usize::try_from(size).unwrap_or(usize::MAX) > MAX_MANIFEST_BYTES {
            return Err(format!(
                "{relative:?} is over the {MAX_MANIFEST_BYTES}-byte manifest cap"
            ));
        }
        let text = std::fs::read_to_string(&path)
            .map_err(|err| format!("{relative:?} could not be read: {err}"))?;
        let is_pyproject =
            path.file_name().and_then(|name| name.to_str()) == Some("pyproject.toml");
        let names = if is_pyproject {
            pyproject_direct_names(&text, &relative)?
        } else {
            manifest_helpers::requirements_registry_names(&text)
        };
        declared.extend(names);
        texts.push((relative, path, text));
    }
    let selected = select_python_entries(outdated, packages, &declared)?;
    if selected.is_empty() {
        return Ok(selected);
    }
    let updates: Vec<(String, String)> = selected
        .iter()
        .map(|entry| (entry.name.clone(), format!(">={}", entry.latest)))
        .collect();
    let mut matched = BTreeSet::new();
    let mut planned: Vec<(String, PathBuf, String)> = Vec::new();
    for (relative, path, text) in texts {
        let is_pyproject =
            path.file_name().and_then(|name| name.to_str()) == Some("pyproject.toml");
        let (rewritten, matched_names, _missing) = if is_pyproject {
            manifest_helpers::pyproject_update_constraints(&relative, &text, &updates)?
        } else {
            manifest_helpers::requirements_update_constraints(&relative, &text, &updates)?
        };
        for name in matched_names {
            matched.insert(manifest_helpers::normalized_name(&name));
        }
        if let Some(new_text) = rewritten
            && new_text != text
        {
            planned.push((relative, path, new_text));
        }
    }
    for entry in &selected {
        if !matched.contains(&manifest_helpers::normalized_name(&entry.name)) {
            return Err(format!(
                "could not find a pyproject.toml or requirements*.txt constraint for `{}`",
                entry.name
            ));
        }
    }
    for (relative, path, text) in planned {
        std::fs::write(&path, text)
            .map_err(|err| format!("could not write {relative:?}: {err}"))?;
    }
    Ok(selected)
}

fn select_python_entries(
    outdated: &[OutdatedPackage],
    packages: &[String],
    declared: &BTreeSet<String>,
) -> Result<Vec<OutdatedPackage>, String> {
    if packages.is_empty() {
        return Ok(outdated.to_vec());
    }
    let mut requested = BTreeSet::new();
    for package in packages {
        let normalized = manifest_helpers::normalized_name(package);
        let is_outdated = outdated
            .iter()
            .any(|entry| manifest_helpers::normalized_name(&entry.name) == normalized);
        if !declared.contains(&normalized) && !is_outdated {
            return Err(format!(
                "`{package}` is not a direct dependency of this project"
            ));
        }
        requested.insert(normalized);
    }
    let mut selected: Vec<OutdatedPackage> = outdated
        .iter()
        .filter(|entry| requested.contains(&manifest_helpers::normalized_name(&entry.name)))
        .cloned()
        .collect();
    selected.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(selected)
}

/// Read one manifest within the size cap.
fn read_manifest(relative: &str, path: &Path) -> Result<String, String> {
    let size = std::fs::metadata(path)
        .map_err(|err| format!("{relative:?} could not be inspected: {err}"))?
        .len();
    if usize::try_from(size).unwrap_or(usize::MAX) > MAX_MANIFEST_BYTES {
        return Err(format!(
            "{relative:?} is over the {MAX_MANIFEST_BYTES}-byte manifest cap"
        ));
    }
    std::fs::read_to_string(path).map_err(|err| format!("{relative:?} could not be read: {err}"))
}

/// The registry dependencies every `pyproject.toml` declares (normalized): what `uv.lock` holds as
/// direct.
fn python_declared_dependencies(dir: &Path) -> Result<BTreeSet<String>, String> {
    let mut names = BTreeSet::new();
    for (relative, path) in python_manifest_files(dir)? {
        if path
            .file_name()
            .is_some_and(|name| name == "pyproject.toml")
        {
            names.extend(pyproject_direct_names(
                &read_manifest(&relative, &path)?,
                &relative,
            )?);
        }
    }
    Ok(names)
}

/// The versions `uv.lock` holds for each package.
fn uv_locked_versions(text: &str) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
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
    }
    let lock: UvLock =
        toml::from_str(text).map_err(|err| format!("uv.lock could not be read: {err}"))?;
    let mut versions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for package in lock.package {
        versions
            .entry(package.name)
            .or_default()
            .extend(package.version);
    }
    Ok(versions)
}

// ── JavaScript/TypeScript `latest` manifest rewrite ─────────────────────────────────────

/// The lockfile a JavaScript manager resolves, if present.
fn js_lockfile(dir: &Path, manager: JsManager) -> Option<PathBuf> {
    let names: &[&str] = match manager {
        JsManager::Npm => &["package-lock.json", "npm-shrinkwrap.json"],
        JsManager::Pnpm => &["pnpm-lock.yaml"],
        JsManager::Bun => &["bun.lock", "bun.lockb"],
    };
    for name in names {
        let path = dir.join(name);
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

/// Whether a `package.json` dependency spec names a registry release (not a local path,
/// workspace link, git URL or npm alias, which a `latest` bump must not rewrite).
fn is_registry_spec(spec: &str) -> bool {
    let spec = spec.trim();
    let lower = spec.to_ascii_lowercase();
    !(spec.is_empty()
        || spec.starts_with("file:")
        || spec.starts_with("link:")
        || spec.starts_with("portal:")
        || spec.starts_with("workspace:")
        || spec.starts_with("patch:")
        || spec.starts_with("npm:")
        || spec.starts_with("../")
        || spec.starts_with("./")
        || spec.starts_with('/')
        || lower.starts_with("git+")
        || lower.starts_with("git://")
        || lower.starts_with("github:")
        || lower.starts_with("gitlab:")
        || lower.starts_with("bitbucket:")
        || lower.starts_with("http://")
        || lower.starts_with("https://"))
}

/// The `package.json` tables that declare dependencies.
const JS_SECTIONS: [&str; 4] = [
    "dependencies",
    "devDependencies",
    "peerDependencies",
    "optionalDependencies",
];

fn js_manifests(dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    manifest_files(dir, "package.json", |name| name == "package.json")
}

fn package_json_registry_deps(text: &str, relative: &str) -> Result<BTreeSet<String>, String> {
    let value: Value =
        serde_json::from_str(text).map_err(|err| format!("{relative} is not valid JSON: {err}"))?;
    let Some(root) = value.as_object() else {
        return Err(format!("{relative}: package.json root is not an object"));
    };
    let mut names = BTreeSet::new();
    for section in JS_SECTIONS {
        if let Some(map) = root.get(section).and_then(Value::as_object) {
            for (name, spec) in map {
                if spec.as_str().is_some_and(is_registry_spec) {
                    names.insert(name.clone());
                }
            }
        }
    }
    Ok(names)
}

fn js_declared_dependencies(dir: &Path) -> Result<BTreeSet<String>, String> {
    let mut names = BTreeSet::new();
    for (relative, path) in js_manifests(dir)? {
        names.extend(package_json_registry_deps(
            &read_manifest(&relative, &path)?,
            &relative,
        )?);
    }
    Ok(names)
}

fn read_package_json(relative: &str, path: &Path) -> Result<Value, String> {
    serde_json::from_str(&read_manifest(relative, path)?)
        .map_err(|err| format!("{relative} is not valid JSON: {err}"))
}

/// The root manifest's `workspaces` patterns, as an array or as `{"packages": [...]}`.
fn package_json_workspaces(dir: &Path) -> Result<Option<Vec<String>>, String> {
    let root = read_package_json("package.json", &dir.join("package.json"))?;
    Ok(root
        .get("workspaces")
        .and_then(|value| {
            value
                .as_array()
                .or_else(|| value.get("packages")?.as_array())
        })
        .map(|patterns| {
            patterns
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        }))
}

/// The `name` of every `package.json`: bun.lock keys a member's own copy `<member>/<package>`.
fn js_package_names(dir: &Path) -> Result<BTreeSet<String>, String> {
    let mut names = BTreeSet::new();
    for (relative, path) in js_manifests(dir)? {
        if let Some(name) = read_package_json(&relative, &path)?
            .get("name")
            .and_then(Value::as_str)
        {
            names.insert(name.to_owned());
        }
    }
    Ok(names)
}

/// Every constraint the manifests declare for `names`.
fn js_constraints(
    dir: &Path,
    names: &[String],
) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    let mut constraints: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (relative, path) in js_manifests(dir)? {
        let manifest = read_package_json(&relative, &path)?;
        for section in JS_SECTIONS {
            for name in names {
                if let Some(spec) = manifest
                    .get(section)
                    .and_then(|table| table.get(name))
                    .and_then(Value::as_str)
                {
                    constraints
                        .entry(name.clone())
                        .or_default()
                        .insert(spec.to_owned());
                }
            }
        }
    }
    Ok(constraints)
}

/// Stands beside the versions of a package when the lockfile has no copy for a member that declares
/// it.
const UNKNOWN_VERSION: &str = "unknown";

/// The versions of `name` that the root and the workspace members which declare it use in an npm
/// lockfile. Any other copy is transitive, also one that npm put in a member's own `node_modules`.
/// [`UNKNOWN_VERSION`] is added when only some of the members have a copy.
fn npm_direct_versions(lock: &Value, name: &str) -> BTreeSet<String> {
    let version = |body: &Value| {
        body.get("version")
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    if let Some(packages) = lock.get("packages").and_then(Value::as_object) {
        let mut versions = BTreeSet::new();
        let mut unknown = false;
        for (member, body) in packages {
            let declared = JS_SECTIONS.iter().any(|section| {
                body.get(section)
                    .and_then(|table| table.get(name))
                    .is_some()
            });
            if !declared || member.split('/').any(|part| part == "node_modules") {
                continue;
            }
            // The copy node resolves: the nearest `node_modules` at or above the member.
            let copy = std::iter::successors(Some(member.as_str()), |dir| {
                (!dir.is_empty()).then(|| dir.rsplit_once('/').map_or("", |(above, _)| above))
            })
            .find_map(|dir| {
                let separator = if dir.is_empty() { "" } else { "/" };
                packages.get(&format!("{dir}{separator}node_modules/{name}"))
            });
            let is_true = |value: Option<&Value>| value.and_then(Value::as_bool) == Some(true);
            if let Some(found) = copy.and_then(version) {
                versions.insert(found);
            } else if !is_true(copy.and_then(|copy| copy.get("link")))
                && !is_true(
                    body.get("peerDependenciesMeta")
                        .and_then(|meta| meta.get(name)?.get("optional")),
                )
            {
                // Neither a link to another member nor a peer that may be absent.
                unknown = true;
            }
        }
        if unknown && !versions.is_empty() {
            versions.insert(UNKNOWN_VERSION.to_owned());
        }
        return versions;
    }
    lock.get("dependencies")
        .and_then(|table| table.get(name))
        .and_then(version)
        .into_iter()
        .collect()
}

/// The versions of `name` in the `importers` of a `pnpm-lock.yaml` (the whole head of a lockfile
/// without importers), without the peer suffix.
fn pnpm_direct_versions(text: &str, name: &str) -> BTreeSet<String> {
    let indent = |line: &str| line.len() - line.trim_start().len();
    let unquote = |value: &str| value.trim().trim_matches(['\'', '"']).to_owned();
    let has_importers = text.lines().any(|line| line == "importers:");
    let mut versions = BTreeSet::new();
    let mut inside = !has_importers;
    // Under `importers` a dependency sits below its importer and its table.
    let shallowest = if has_importers { 6 } else { 2 };
    let mut entry: Option<usize> = None;
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let depth = indent(line);
        if depth == 0 {
            if line == "packages:" {
                break;
            }
            inside = !has_importers || line == "importers:";
            entry = None;
            continue;
        }
        if !inside {
            continue;
        }
        if let Some(at) = entry
            && depth > at
        {
            if depth == at + 2
                && let Some(version) = line.trim().strip_prefix("version:")
            {
                let version = unquote(version);
                versions.insert(version.split('(').next().unwrap_or_default().to_owned());
            }
            continue;
        }
        entry = line
            .trim()
            .strip_suffix(':')
            .is_some_and(|key| depth >= shallowest && unquote(key) == name)
            .then_some(depth);
    }
    versions
}

/// The versions of `name` that a text `bun.lock` holds for the root and the workspace members.
fn bun_direct_versions(text: &str, name: &str, members: &BTreeSet<String>) -> BTreeSet<String> {
    text.lines()
        .filter_map(|line| {
            let (key, value) = line.trim().strip_prefix('"')?.split_once("\": [\"")?;
            let direct = key == name
                || key
                    .strip_suffix(name)
                    .and_then(|owner| owner.strip_suffix('/'))
                    .is_some_and(|owner| members.contains(owner));
            if !direct {
                return None;
            }
            let (resolved, _) = value.split_once('"')?;
            resolved
                .rsplit_once('@')
                .map(|(_, version)| version.to_owned())
        })
        .collect()
}

/// The versions bun's yarn-format print holds for `name` under any of `constraints`.
fn yarn_versions(text: &str, name: &str, constraints: &BTreeSet<String>) -> BTreeSet<String> {
    let keys: BTreeSet<String> = constraints
        .iter()
        .map(|constraint| format!("{name}@{constraint}"))
        .collect();
    let mut versions = BTreeSet::new();
    let mut wanted = false;
    for line in text.lines() {
        if let Some(header) = line.strip_suffix(':')
            && !line.starts_with([' ', '#'])
        {
            wanted = header
                .split(", ")
                .any(|key| keys.contains(key.trim_matches('"')));
        } else if wanted && let Some(version) = line.strip_prefix("  version ") {
            versions.insert(version.trim_matches('"').to_owned());
        }
    }
    versions
}

/// The argv of each in-range update step for a JavaScript manager. npm updates workspace members
/// from the root, pnpm needs `--recursive`, and bun must run in the member that declares the
/// package: from the root it would add the package to the root manifest.
///
/// # Errors
///
/// An unreadable manifest or workspace pattern, or a package that no workspace manifest declares.
pub fn js_update_steps(
    manager: JsManager,
    dir: &Path,
    packages: &[String],
) -> Result<Vec<Vec<String>>, String> {
    let step = |options: &[&str], package: Option<&String>| {
        let mut argv = vec!["update".to_owned()];
        argv.extend(options.iter().map(|option| (*option).to_owned()));
        if let Some(package) = package {
            argv.extend(["--".to_owned(), package.clone()]);
        }
        argv
    };
    if manager != JsManager::Bun {
        let options: &[&str] = if manager == JsManager::Pnpm && is_pnpm_workspace(dir) {
            &["--recursive"]
        } else {
            &[]
        };
        return Ok(if packages.is_empty() {
            vec![step(options, None)]
        } else {
            packages
                .iter()
                .map(|package| step(options, Some(package)))
                .collect()
        });
    }
    let mut steps = Vec::new();
    let mut found = BTreeSet::new();
    for (member, declared) in bun_members(dir)? {
        let options: Vec<&str> = if member.is_empty() {
            Vec::new()
        } else {
            vec!["--cwd", member.as_str()]
        };
        if packages.is_empty() {
            steps.push(step(&options, None));
        }
        for package in packages {
            if declared.contains(package) {
                found.insert(package);
                steps.push(step(&options, Some(package)));
            }
        }
    }
    if let Some(package) = packages.iter().find(|package| !found.contains(package)) {
        return Err(format!(
            "`{package}` is declared only in a package.json outside this bun workspace, so nothing \
             was upgraded"
        ));
    }
    Ok(steps)
}

/// The root (`""`) and every workspace member directory with the packages each declares.
fn bun_members(dir: &Path) -> Result<Vec<(String, BTreeSet<String>)>, String> {
    let mut include = globset::GlobSetBuilder::new();
    let mut exclude = globset::GlobSetBuilder::new();
    for pattern in package_json_workspaces(dir)?.unwrap_or_default() {
        let (set, pattern) = match pattern.strip_prefix('!') {
            Some(rest) => (&mut exclude, rest),
            None => (&mut include, pattern.as_str()),
        };
        let pattern = pattern.trim_start_matches("./").trim_end_matches('/');
        let glob = globset::GlobBuilder::new(pattern)
            .literal_separator(true)
            .build()
            .map_err(|err| format!("package.json workspace pattern {pattern:?}: {err}"))?;
        set.add(glob);
    }
    let compile = |set: globset::GlobSetBuilder| {
        set.build()
            .map_err(|err| format!("package.json workspaces: {err}"))
    };
    let (include, exclude) = (compile(include)?, compile(exclude)?);
    let mut members = Vec::new();
    for (relative, path) in js_manifests(dir)? {
        let member = relative
            .strip_suffix("package.json")
            .unwrap_or_default()
            .trim_end_matches('/');
        if member.is_empty() || (include.is_match(member) && !exclude.is_match(member)) {
            let declared =
                package_json_registry_deps(&read_manifest(&relative, &path)?, &relative)?;
            members.push((member.to_owned(), declared));
        }
    }
    Ok(members)
}

/// Rewrite every `package.json` that declares a selected outdated registry dependency so its
/// version constraint permits `^<latest>`, returning the selected entries. Transitive entries a
/// manager reports are dropped; `packages` restricts to named direct dependencies (an unknown
/// name fails). Local paths, workspace links, git URLs and npm aliases are never rewritten.
///
/// # Errors
///
/// A manifest scan cap, unreadable or invalid `package.json`, an unknown requested package, or a
/// selected dependency that no manifest declares.
#[allow(clippy::too_many_lines)] // reason: scan → select → rewrite → write is one bounded flow.
pub fn rewrite_js_manifests_for_latest(
    dir: &Path,
    outdated: &[OutdatedPackage],
    packages: &[String],
) -> Result<Vec<OutdatedPackage>, String> {
    let manifests = js_manifests(dir)?;
    let mut texts: Vec<(String, PathBuf, String, BTreeSet<String>)> = Vec::new();
    let mut declared = BTreeSet::new();
    for (relative, path) in manifests {
        let size = std::fs::metadata(&path)
            .map_err(|err| format!("{relative:?} could not be inspected: {err}"))?
            .len();
        if usize::try_from(size).unwrap_or(usize::MAX) > MAX_MANIFEST_BYTES {
            return Err(format!(
                "{relative:?} is over the {MAX_MANIFEST_BYTES}-byte manifest cap"
            ));
        }
        let text = std::fs::read_to_string(&path)
            .map_err(|err| format!("{relative:?} could not be read: {err}"))?;
        let names = package_json_registry_deps(&text, &relative)?;
        declared.extend(names.iter().cloned());
        texts.push((relative, path, text, names));
    }
    let mut requested = BTreeSet::new();
    for package in packages {
        if !declared.contains(package) {
            return Err(format!(
                "`{package}` is not a direct dependency in any package.json"
            ));
        }
        requested.insert(package.clone());
    }
    let mut selected: Vec<OutdatedPackage> = outdated
        .iter()
        .filter(|entry| declared.contains(&entry.name))
        .filter(|entry| packages.is_empty() || requested.contains(&entry.name))
        .cloned()
        .collect();
    selected.sort_by(|left, right| left.name.cmp(&right.name));
    if selected.is_empty() {
        return Ok(selected);
    }
    let mut matched = BTreeSet::new();
    let mut planned: Vec<(String, PathBuf, String)> = Vec::new();
    for (relative, path, text, names) in texts {
        let updates: Vec<(String, String)> = selected
            .iter()
            .filter(|entry| names.contains(&entry.name))
            .map(|entry| {
                (
                    entry.name.clone(),
                    manifest_helpers::derive_constraint(
                        manifest_helpers::Ecosystem::JavaScript,
                        &entry.latest,
                    ),
                )
            })
            .collect();
        if updates.is_empty() {
            continue;
        }
        let (rewritten, matched_names, _missing) =
            manifest_helpers::package_json_update_constraints(&relative, &text, &updates)?;
        matched.extend(matched_names);
        if let Some(new_text) = rewritten
            && new_text != text
        {
            planned.push((relative, path, new_text));
        }
    }
    for entry in &selected {
        if !matched.contains(&entry.name) {
            return Err(format!(
                "could not find a package.json dependency constraint for `{}`",
                entry.name
            ));
        }
    }
    for (relative, path, text) in planned {
        std::fs::write(&path, text)
            .map_err(|err| format!("could not write {relative:?}: {err}"))?;
    }
    Ok(selected)
}

// ── JavaScript/TypeScript outdated parsers ──────────────────────────────────────────────

/// Whether `latest` is a newer release than `current` (semver when both parse, else differing).
fn newer_available(current: &str, latest: &str) -> bool {
    if current == latest {
        return false;
    }
    match (Version::parse(current), Version::parse(latest)) {
        (Ok(current), Ok(latest)) => latest > current,
        _ => true,
    }
}

/// Parse `npm outdated --json` / `pnpm outdated --json` stdout into the outdated packages among
/// `declared` (for npm `InRange`, those whose `wanted` is newer): an object keyed by package, whose value is one entry or, in an npm workspace, a
/// list with one entry per dependent.
///
/// An entry without `current` is a package that is not installed, such as an optional dependency
/// for another platform: pnpm's `wanted` is then the locked version, and npm's is taken from
/// `npm_lock`.
///
/// # Errors
///
/// Output that is not such an object, a reported error, or a declared package whose versions
/// cannot be read: it is never skipped, because a missing entry means "up to date".
fn parse_js_outdated_json(
    manager: JsManager,
    mode: UpgradeMode,
    stdout: &str,
    declared: &BTreeSet<String>,
    npm_lock: &str,
) -> Result<Vec<OutdatedPackage>, String> {
    let program = manager.as_str();
    if stdout.trim().is_empty() {
        return Ok(Vec::new());
    }
    let value: Value = serde_json::from_str(stdout)
        .map_err(|err| format!("`{program} outdated --json` did not return JSON: {err}"))?;
    let Value::Object(map) = &value else {
        return Err(format!(
            "`{program} outdated --json` returned an unexpected JSON value"
        ));
    };
    if let Some(error) = map.get("error")
        && error.get("latest").is_none()
        && !error.is_array()
    {
        let message = ["summary", "message", "code"]
            .iter()
            .find_map(|key| error.get(key).and_then(Value::as_str))
            .unwrap_or("unknown error");
        return Err(format!(
            "`{program} outdated --json` reported an error: {message}"
        ));
    }
    let locked = |name: &str| -> Option<String> {
        let lock: Value = serde_json::from_str(npm_lock).ok()?;
        npm_direct_versions(&lock, name)
            .into_iter()
            .filter(|version| version != UNKNOWN_VERSION)
            .reduce(|oldest, version| {
                if newer_available(&version, &oldest) {
                    version
                } else {
                    oldest
                }
            })
    };
    let target = if manager == JsManager::Npm && mode == UpgradeMode::InRange {
        "wanted"
    } else {
        "latest"
    };
    let mut entries = Vec::new();
    for (name, body) in map.iter().filter(|(name, _)| declared.contains(*name)) {
        let bodies = body
            .as_array()
            .map_or_else(|| std::slice::from_ref(body), Vec::as_slice);
        for body in bodies {
            let field = |key: &str| {
                body.get(key)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                    .map(str::to_owned)
            };
            let current = field("current").or_else(|| {
                if manager == JsManager::Pnpm {
                    field("wanted")
                } else {
                    locked(name)
                }
            });
            let (Some(current), Some(latest)) = (current, field(target)) else {
                return Err(format!(
                    "`{program} outdated --json` returned no current or {target} version for \
                     `{name}`"
                ));
            };
            if newer_available(&current, &latest) {
                entries.push(OutdatedPackage {
                    name: name.clone(),
                    current,
                    latest,
                });
            }
        }
    }
    Ok(entries)
}

/// Remove ANSI CSI escapes from a tool's table output.
fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' && chars.peek() == Some(&'[') {
            let _ = chars.next();
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

/// Parse the `bun outdated` table (`| Package | Current | Update | Latest |`) into outdated
/// packages. Bun has no JSON output mode; the header names the columns so an extra Workspace
/// column is tolerated, and `(dev)`, `(peer)` and `(optional)` suffixes are stripped from package
/// names. When nothing is outdated bun prints its version banner and no table.
fn parse_bun_outdated(stdout: &str, mode: UpgradeMode) -> Result<Vec<OutdatedPackage>, String> {
    let clean = strip_ansi(stdout);
    let banner_only = clean.lines().all(|line| {
        let line = line.trim();
        line.is_empty() || line == "Resolving..." || line.starts_with("bun outdated v")
    });
    if banner_only {
        return Ok(Vec::new());
    }
    let target = match mode {
        UpgradeMode::InRange => "Update",
        UpgradeMode::Latest => "Latest",
    };
    let mut columns: Option<(usize, usize, usize)> = None;
    let mut entries = Vec::new();
    for raw in clean.lines() {
        let trimmed = raw.trim();
        let Some(rest) = trimmed
            .strip_prefix('|')
            .or_else(|| trimmed.strip_prefix('│'))
        else {
            continue;
        };
        let normalized = rest.replace('│', "|");
        let without_end = normalized.strip_suffix('|').unwrap_or(&normalized);
        let cells: Vec<&str> = without_end.split('|').map(str::trim).collect();
        if cells.iter().all(|cell| {
            cell.is_empty()
                || cell
                    .chars()
                    .all(|ch| matches!(ch, '-' | ':' | '─' | '=' | ' '))
        }) {
            continue;
        }
        if columns.is_none() {
            let header = (
                cells
                    .iter()
                    .position(|cell| cell.eq_ignore_ascii_case("Package")),
                cells
                    .iter()
                    .position(|cell| cell.eq_ignore_ascii_case("Current")),
                cells
                    .iter()
                    .position(|cell| cell.eq_ignore_ascii_case(target)),
            );
            if let (Some(package), Some(current), Some(latest)) = header {
                columns = Some((package, current, latest));
            }
            continue;
        }
        let Some((package_col, current_col, latest_col)) = columns else {
            continue;
        };
        let cell = |column: usize| cells.get(column).copied().filter(|cell| !cell.is_empty());
        let (Some(package), Some(current), Some(latest)) =
            (cell(package_col), cell(current_col), cell(latest_col))
        else {
            return Err(format!(
                "`bun outdated` printed a row with a missing cell: {trimmed}"
            ));
        };
        let name = [" (dev)", " (peer)", " (optional)"]
            .iter()
            .find_map(|suffix| package.strip_suffix(suffix))
            .unwrap_or(package);
        if newer_available(current, latest) {
            entries.push(OutdatedPackage {
                name: name.to_owned(),
                current: current.to_owned(),
                latest: latest.to_owned(),
            });
        }
    }
    if columns.is_none() {
        return Err("`bun outdated` printed no table".to_owned());
    }
    Ok(entries)
}

// ── Go outdated parsing and selection ───────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct GoListModule {
    #[serde(rename = "Path", default)]
    path: String,
    #[serde(rename = "Version", default)]
    version: String,
    #[serde(rename = "Main", default)]
    main: bool,
    #[serde(rename = "Indirect", default)]
    indirect: bool,
    #[serde(rename = "Replace", default)]
    replace: Option<Value>,
    #[serde(rename = "Update", default)]
    update: Option<GoListUpdate>,
    #[serde(rename = "Error", default)]
    error: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct GoListUpdate {
    #[serde(rename = "Version", default)]
    version: String,
}

/// Parse `go list -m -u -json all`'s concatenated JSON stream into modules.
fn parse_go_list(stdout: &str) -> Result<Vec<GoListModule>, String> {
    let mut modules = Vec::new();
    let stream = serde_json::Deserializer::from_str(stdout).into_iter::<GoListModule>();
    for item in stream {
        let module =
            item.map_err(|err| format!("`go list -m -u -json all` did not return JSON: {err}"))?;
        if let Some(error) = &module.error {
            let message = error
                .get("Err")
                .and_then(Value::as_str)
                .unwrap_or("unknown error");
            return Err(format!(
                "`go list -m -u -json all` reported an error for `{}`: {message}",
                module.path
            ));
        }
        modules.push(module);
    }
    if modules.is_empty() {
        return Err("`go list -m -u -json all` printed no modules".to_owned());
    }
    Ok(modules)
}

/// Whether `path` is a safe Go module path (the only shape passed as `go get <path>@latest`).
#[must_use]
pub fn valid_go_module_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 200
        && !path.starts_with(['/', '-'])
        && !path.ends_with('/')
        && path.split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
                })
        })
}

/// Select the outdated Go modules to bump for `packages` (empty = every outdated direct module).
///
/// # Errors
///
/// A requested name that is not a direct module dependency, or a module path that is not a safe
/// Go module path.
pub fn select_go_outdated(
    outdated: &[OutdatedPackage],
    direct: &[String],
    packages: &[String],
) -> Result<Vec<OutdatedPackage>, String> {
    let is_direct = |name: &str| direct.iter().any(|candidate| candidate.as_str() == name);
    let mut selected = Vec::new();
    if packages.is_empty() {
        selected.extend(
            outdated
                .iter()
                .filter(|entry| is_direct(&entry.name))
                .cloned(),
        );
    } else {
        let mut seen = BTreeSet::new();
        for requested in packages {
            if !seen.insert(requested.as_str()) {
                continue;
            }
            if !is_direct(requested) {
                return Err(format!(
                    "`{requested}` is not a direct module dependency of this workspace"
                ));
            }
            if let Some(entry) = outdated
                .iter()
                .find(|entry| entry.name.as_str() == requested.as_str())
            {
                selected.push(entry.clone());
            }
        }
    }
    for entry in &selected {
        if !valid_go_module_path(&entry.name) {
            return Err(format!("`{}` is not a valid Go module path", entry.name));
        }
    }
    selected.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(selected)
}

/// The fields and the comment of every `directive` entry in a `go.mod`, from its single lines and
/// its blocks.
fn go_mod_entries<'a>(text: &'a str, directive: &str) -> Vec<(Vec<&'a str>, &'a str)> {
    let mut entries = Vec::new();
    let mut block = false;
    for raw in text.lines() {
        let (line, comment) = raw.split_once("//").unwrap_or((raw, ""));
        let line = line.trim();
        let entry = if block {
            if line == ")" {
                block = false;
                continue;
            }
            line
        } else if let Some(rest) = line
            .strip_prefix(directive)
            .filter(|rest| rest.starts_with([' ', '\t', '(']))
        {
            let rest = rest.trim();
            if rest == "(" {
                block = true;
                continue;
            }
            rest
        } else {
            continue;
        };
        let fields = entry
            .split_whitespace()
            .map(|field| field.trim_matches('"'))
            .collect();
        entries.push((fields, comment.trim()));
    }
    entries
}

/// The direct requirements of the root `go.mod` and their versions.
fn go_mod_direct(dir: &Path) -> Result<BTreeMap<String, String>, String> {
    let text = read_manifest("go.mod", &dir.join("go.mod"))?;
    Ok(go_mod_entries(&text, "require")
        .into_iter()
        .filter(|(_, comment)| *comment != "indirect")
        .filter_map(|(fields, _)| match fields.as_slice() {
            [path, version, ..] => Some(((*path).to_owned(), (*version).to_owned())),
            _ => None,
        })
        .collect())
}

/// The direct requirements that a `replace` directive in the root `go.mod` applies to. A directive
/// with a version applies to that version only.
fn go_mod_replaced(dir: &Path) -> Result<BTreeSet<String>, String> {
    let text = read_manifest("go.mod", &dir.join("go.mod"))?;
    let direct = go_mod_direct(dir)?;
    Ok(go_mod_entries(&text, "replace")
        .into_iter()
        .filter_map(|(fields, _)| match fields.as_slice() {
            [path, "=>", ..] => Some((*path).to_owned()),
            [path, version, "=>", ..]
                if direct
                    .get(*path)
                    .is_some_and(|required| required == version) =>
            {
                Some((*path).to_owned())
            }
            _ => None,
        })
        .collect())
}

/// The `Cargo.lock` shape this report reads.
#[derive(Debug, Deserialize)]
struct CargoLock {
    #[serde(default)]
    package: Vec<LockedCargoPackage>,
}

/// One `[[package]]` entry of `Cargo.lock`.
#[derive(Debug, Deserialize)]
struct LockedCargoPackage {
    name: String,
    version: String,
    /// Present for registry and git dependencies; absent for path dependencies.
    #[serde(default)]
    source: Option<String>,
}

/// The crates.io versions `Cargo.lock` resolved for each package name; empty for a name that is
/// locked from another source only.
fn locked_versions(text: &str) -> Result<BTreeMap<String, Vec<Version>>, String> {
    let lock: CargoLock =
        toml::from_str(text).map_err(|err| format!("Cargo.lock could not be read: {err}"))?;
    let mut versions: BTreeMap<String, Vec<Version>> = BTreeMap::new();
    for package in lock.package {
        let LockedCargoPackage {
            name,
            version,
            source,
        } = package;
        let crates_io = source.is_some_and(|source| source.starts_with(CRATES_IO_SOURCE));
        let parsed = Version::parse(&version).map_err(|err| {
            format!("the locked version of `{name}` (`{version}`) is not semver: {err}")
        })?;
        let known = versions.entry(name).or_default();
        if crates_io {
            known.push(parsed);
        }
    }
    Ok(versions)
}

/// The newest non-yanked, non-prerelease version above `current` in a sparse-index body.
fn latest_version_in_index(
    body: &str,
    name: &str,
    current: &str,
) -> Result<Option<String>, String> {
    let current = Version::parse(current).map_err(|err| {
        format!("the locked version of `{name}` (`{current}`) is not semver: {err}")
    })?;
    let mut best: Option<Version> = None;
    for (index, line) in body.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let entry: Value = serde_json::from_str(line).map_err(|err| {
            format!(
                "the crates.io index entry for `{name}` is not JSON (line {}): {err}",
                index + 1
            )
        })?;
        let vers = entry.get("vers").and_then(Value::as_str).ok_or_else(|| {
            format!(
                "the crates.io index entry for `{name}` has no `vers` (line {})",
                index + 1
            )
        })?;
        if entry.get("yanked").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let version = Version::parse(vers).map_err(|err| {
            format!(
                "the crates.io index entry for `{name}` has an unreadable version `{vers}`: {err}"
            )
        })?;
        if !version.pre.is_empty() || version <= current {
            continue;
        }
        if best.as_ref().is_none_or(|best| version > *best) {
            best = Some(version);
        }
    }
    Ok(best.map(|version| version.to_string()))
}

/// The crates.io sparse-index path for a crate name, lowercased as the index stores it.
fn index_path(name: &str) -> String {
    let name = name.to_lowercase();
    match name.len() {
        1 => format!("1/{name}"),
        2 => format!("2/{name}"),
        3 => format!("3/{}/{name}", &name[..1]),
        _ => format!("{}/{}/{name}", &name[..2], &name[2..4]),
    }
}

/// The check a completed lookup produces.
fn passed(source: Option<&str>, items: Vec<Finding>, started: Instant) -> Check {
    Check {
        source: source.map(str::to_owned),
        name: CHECK.to_owned(),
        status: CheckStatus::Passed,
        exit_code: None,
        signal: None,
        duration_ms: elapsed_millis(started),
        output_tail: None,
        findings: Some(Findings::bounded(items)),
        reason: None,
    }
}

/// The check a failed lookup produces.
fn failed(source: Option<&str>, reason: String, tail: &str, started: Instant) -> Check {
    let tail = tail.trim();
    Check {
        source: source.map(str::to_owned),
        name: CHECK.to_owned(),
        status: CheckStatus::Failed,
        exit_code: None,
        signal: None,
        duration_ms: elapsed_millis(started),
        output_tail: if tail.is_empty() {
            None
        } else {
            Some(bounded_tail(tail))
        },
        findings: None,
        reason: Some(reason),
    }
}

fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// The last [`MAX_TAIL`] bytes of a tool's output, on a character boundary.
fn bounded_tail(text: &str) -> String {
    if text.len() <= MAX_TAIL {
        return text.to_owned();
    }
    let mut start = text.len() - MAX_TAIL;
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    format!("…{}", &text[start..])
}

fn exit_text(stop: Stop) -> String {
    match stop {
        Stop::Exited {
            code: Some(code), ..
        } => code.to_string(),
        Stop::Exited { .. } => "by signal".to_owned(),
        Stop::TimedOut | Stop::Cancelled => "without an exit status".to_owned(),
    }
}

fn exit_code(stop: &Stop) -> Option<i32> {
    match stop {
        Stop::Exited { code, .. } => *code,
        Stop::TimedOut | Stop::Cancelled => None,
    }
}

fn first_line(text: &str) -> String {
    let line = text.lines().next().unwrap_or("").trim();
    if line.is_empty() {
        "(no output)".to_owned()
    } else {
        line.chars().take(400).collect()
    }
}

/// The lockfile's sha256, or `None` when it does not exist.
fn sha256_of(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let digest = Sha256::digest(&bytes);
    Some(
        digest
            .iter()
            .fold(String::with_capacity(64), |mut out, byte| {
                use std::fmt::Write as _;
                let _ = write!(out, "{byte:02x}");
                out
            }),
    )
}

/// The environment every `uv` step runs with: the image's read-only `CPython`, and no downloads.
fn python_env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("HOME", "/tmp"),
        ("UV_CACHE_DIR", "/tmp/uv-cache"),
        ("UV_PYTHON_INSTALL_DIR", PYTHON_INSTALL_DIR),
        ("UV_PYTHON_DOWNLOADS", "never"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dependency_upgrade_parses_sparse_index_versions() {
        // Newest first, so a parser that keeps the last line instead of the maximum fails.
        let body = concat!(
            r#"{"name":"demo","vers":"1.2.3","yanked":false}"#,
            "\n",
            r#"{"name":"demo","vers":"1.0.0","yanked":false}"#,
            "\n",
            r#"{"name":"demo","vers":"2.0.0","yanked":true}"#,
            "\n",
            r#"{"name":"demo","vers":"3.0.0-rc.1","yanked":false}"#,
            "\n",
        );
        assert_eq!(
            latest_version_in_index(body, "demo", "1.0.0").unwrap(),
            Some("1.2.3".to_owned())
        );
        // A yanked release and a prerelease are never offered.
        assert_eq!(
            latest_version_in_index(body, "demo", "1.2.3").unwrap(),
            None
        );
        assert!(latest_version_in_index("not json", "demo", "1.0.0").is_err());
        assert!(latest_version_in_index(body, "demo", "not a version").is_err());

        // The sparse index's shard layout.
        assert_eq!(index_path("x"), "1/x");
        assert_eq!(index_path("xy"), "2/xy");
        assert_eq!(index_path("xyz"), "3/x/xyz");
        assert_eq!(index_path("serde_json"), "se/rd/serde_json");
        assert_eq!(index_path("Serde-JSON"), "se/rd/serde-json");
    }

    #[test]
    fn a_uv_tree_line_becomes_an_outdated_finding() {
        let tree = "sample v0.1.0\n\
                    ├── fastapi v0.110.0 (latest: v0.115.0)\n\
                    ├── current v1.0.0 (latest: v1.0.0)\n\
                    └── pytest v8.0.0 (group: dev) (latest: v8.3.0)";
        let findings = parse_uv_tree(tree).expect("parses");
        assert_eq!(findings.len(), 2, "the current package is not a finding");
        assert_eq!(findings[0].id, "fastapi");
        assert_eq!(findings[0].title, "0.110.0 -> 0.115.0");
        assert_eq!(findings[0].version.as_deref(), Some("0.110.0"));
        assert_eq!(findings[0].latest_version.as_deref(), Some("0.115.0"));
        assert_eq!(
            findings[1].id, "pytest",
            "dev entries come after normal ones"
        );
        assert!(parse_uv_tree("").is_err(), "no tree is never a pass");
        assert!(parse_uv_tree("error: no solution").is_err());

        // Captured from uv 0.13.7: a requested extra is printed with the name.
        let names: Vec<String> =
            parse_uv_tree_entries(include_str!("../../tests/fixtures/upgrade/python/tree.txt"))
                .expect("captured tree")
                .into_iter()
                .map(|entry| entry.name)
                .collect();
        assert!(names.contains(&"requests".to_owned()), "{names:?}");
        assert_eq!(names.len(), 3, "{names:?}");
    }

    /// `cargo metadata --no-deps` output for these dependency objects, in the shape cargo emits.
    fn metadata_with(dependencies: &str) -> String {
        format!(
            r#"{{"packages":[{{"name":"sample","version":"0.1.0","dependencies":[{dependencies}]}}],
            "workspace_members":["path+file:///tmp/sample#0.1.0"]}}"#
        )
    }

    /// One `[[package]]` entry locked from crates.io.
    fn locked(name: &str, version: &str) -> String {
        format!(
            "[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = \"{CRATES_IO_SOURCE}\"\n\n"
        )
    }

    #[test]
    fn a_renamed_dependency_keeps_its_published_name_and_its_manifest_key() {
        let metadata = metadata_with(
            r#"{"name":"real-crate","source":"registry+https://github.com/rust-lang/crates.io-index","req":"^1","kind":null,"rename":"alias","target":null}"#,
        );
        let lock = locked("real-crate", "1.2.3");
        let direct = direct_dependencies(&metadata, &lock).expect("parses");
        assert_eq!(direct, vec![("real-crate".to_owned(), "1.2.3".to_owned())]);
        let keyed = direct_dependencies_with_keys(&metadata, &lock).expect("parses");
        assert_eq!(keyed[0].keys, vec!["alias".to_owned()]);
        // The alias and the published name both select it, once.
        let both = ["alias".to_owned(), "real-crate".to_owned()];
        let selected = select_direct(keyed, &both).expect("selects");
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].name, "real-crate");
    }

    #[test]
    fn a_newer_transitive_version_does_not_hide_an_outdated_direct_one() {
        let source = CRATES_IO_SOURCE;
        let metadata = metadata_with(&format!(
            r#"{{"name":"syn","source":"{source}","req":"^1","rename":null}},
               {{"name":"rand","source":"{source}","req":"^0.8","rename":null}},
               {{"name":"rand","source":"{source}","req":"^0.9","rename":null}}"#
        ));
        let lock = [
            locked("syn", "1.0.109"),
            locked("syn", "3.0.12"),
            locked("rand", "0.8.5"),
            locked("rand", "0.9.1"),
        ]
        .concat();
        assert_eq!(
            direct_dependencies(&metadata, &lock).expect("parses"),
            vec![
                ("rand".to_owned(), "0.8.5".to_owned()),
                ("syn".to_owned(), "1.0.109".to_owned()),
            ]
        );
    }

    #[test]
    fn requested_ecosystem_is_served_only_from_its_own_root_files() {
        let dir = std::env::temp_dir().join(format!(
            "coding-upgrade-requested-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        for name in [
            "Cargo.toml",
            "Cargo.lock",
            "package.json",
            "package-lock.json",
        ] {
            std::fs::write(dir.join(name), "").expect(name);
        }
        assert_eq!(Ecosystem::detect(&dir), Ok(Ecosystem::Rust));
        assert_eq!(
            Ecosystem::requested(&dir, UpgradeEcosystem::Rust),
            Ok(Ecosystem::Rust)
        );
        assert_eq!(
            Ecosystem::requested(&dir, UpgradeEcosystem::JavaScript),
            Ok(Ecosystem::Js(JsManager::Npm))
        );
        for (target, needs) in [
            (UpgradeEcosystem::Python, "uv.lock"),
            (UpgradeEcosystem::Go, "go.mod"),
        ] {
            let reason = Ecosystem::requested(&dir, target).expect_err(needs);
            assert!(reason.contains(needs), "{reason}");
            assert!(reason.contains("nothing was upgraded"), "{reason}");
        }
        // A Cargo.toml without its lockfile does not serve `rust`, whatever else is there.
        std::fs::remove_file(dir.join("Cargo.lock")).expect("remove lock");
        let reason = Ecosystem::requested(&dir, UpgradeEcosystem::Rust).expect_err("no lock");
        assert!(reason.contains("Cargo.lock"), "{reason}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn latest_rewrite_updates_workspace_and_member_constraints() {
        let dir = std::env::temp_dir().join(format!(
            "coding-upgrade-latest-rewrite-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("crates/a")).expect("mkdir");
        let root = concat!(
            "[workspace]\nmembers = [\"crates/a\"]\n\n",
            "[workspace.dependencies]\n",
            "serde = \"1.0\"\n",
            "tokio = { version = \"1.2\", features = [\"full\"] }\n",
        );
        let member = concat!(
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\n\n",
            "[dependencies]\n",
            "serde = { workspace = true }\n",
            "alias = { package = \"real-crate\", version = \"0.9\" }\n",
            "tokio = { version = \"1.2\", features = [\"full\"] }\n\n",
            "[target.'cfg(unix)'.dependencies]\n",
            "libc = \"0.2\"\n",
        );
        std::fs::write(dir.join("Cargo.toml"), root).expect("root");
        std::fs::write(dir.join("crates/a/Cargo.toml"), member).expect("member");
        let outdated = vec![
            OutdatedCrate {
                name: "serde".to_owned(),
                current: "1.0.100".to_owned(),
                latest: "2.0.1".to_owned(),
                keys: vec!["serde".to_owned()],
            },
            OutdatedCrate {
                name: "tokio".to_owned(),
                current: "1.2.0".to_owned(),
                latest: "1.40.0".to_owned(),
                keys: vec!["tokio".to_owned()],
            },
            OutdatedCrate {
                name: "real-crate".to_owned(),
                current: "0.9.0".to_owned(),
                latest: "1.0.0".to_owned(),
                keys: vec!["alias".to_owned()],
            },
            OutdatedCrate {
                name: "libc".to_owned(),
                current: "0.2.0".to_owned(),
                latest: "0.3.0".to_owned(),
                keys: vec!["libc".to_owned()],
            },
        ];
        let changed = rewrite_manifests_for_latest(&dir, &outdated).expect("rewrites");
        assert_eq!(
            changed,
            vec!["Cargo.toml".to_owned(), "crates/a/Cargo.toml".to_owned()]
        );
        let root_after = std::fs::read_to_string(dir.join("Cargo.toml")).expect("root");
        assert!(root_after.contains("serde = \"2.0.1\""), "{root_after}");
        assert!(
            root_after.contains("tokio = { version = \"1.40.0\", features = [\"full\"] }"),
            "{root_after}"
        );
        let member_after =
            std::fs::read_to_string(dir.join("crates/a/Cargo.toml")).expect("member");
        assert!(
            member_after.contains("serde = { workspace = true }"),
            "a workspace-inherited dependency keeps its member entry: {member_after}"
        );
        assert!(
            member_after.contains("alias = { package = \"real-crate\", version = \"1.0.0\" }"),
            "{member_after}"
        );
        assert!(
            member_after.contains("tokio = { version = \"1.40.0\", features = [\"full\"] }"),
            "{member_after}"
        );
        assert!(member_after.contains("libc = \"0.3.0\""), "{member_after}");
        toml::from_str::<toml::Value>(&root_after).expect("root is valid TOML");
        toml::from_str::<toml::Value>(&member_after).expect("member is valid TOML");

        // A crate with no version constraint in any manifest is an error, not a silent skip.
        let missing = vec![OutdatedCrate {
            name: "absent".to_owned(),
            current: "1.0.0".to_owned(),
            latest: "2.0.0".to_owned(),
            keys: vec!["absent".to_owned()],
        }];
        let error = rewrite_manifests_for_latest(&dir, &missing).expect_err("missing must fail");
        assert!(error.contains("absent"), "{error}");
        assert_eq!(
            rewrite_manifests_for_latest(&dir, &[]).expect("empty"),
            Vec::<String>::new()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn direct_dependencies_skip_path_and_git_sources() {
        let metadata = metadata_with(
            r#"{"name":"local","source":null,"req":"*","path":"/tmp/local"},
               {"name":"from-git","source":"git+https://example.invalid/repo?rev=abc","req":"*"},
               {"name":"from-index","source":"registry+https://github.com/rust-lang/crates.io-index","req":"^3"}"#,
        );
        let lock = concat!(
            "version = 4\n\n[[package]]\nname = \"sample\"\nversion = \"0.1.0\"\n\n",
            "[[package]]\nname = \"local\"\nversion = \"0.1.0\"\n\n",
            "[[package]]\nname = \"from-git\"\nversion = \"2.0.0\"\n",
            "source = \"git+https://example.invalid/repo?rev=abc\"\n\n",
            "[[package]]\nname = \"from-index\"\nversion = \"3.0.0\"\n",
            "source = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
        );
        let direct = direct_dependencies(&metadata, lock).expect("parses");
        assert_eq!(direct, vec![("from-index".to_owned(), "3.0.0".to_owned())]);
    }

    #[test]
    fn ecosystem_detection_needs_a_resolved_lockfile() {
        let dir = std::env::temp_dir().join(format!(
            "coding-upgrade-detect-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        std::fs::write(dir.join("pyproject.toml"), "").expect("manifest");
        std::fs::write(dir.join("Cargo.toml"), "").expect("manifest");
        assert!(Ecosystem::detect(&dir).is_err(), "a manifest is not a lock");
        std::fs::write(dir.join("uv.lock"), "").expect("python lock");
        assert_eq!(Ecosystem::detect(&dir), Ok(Ecosystem::Python));
        let _ = std::fs::remove_file(dir.join("uv.lock"));
        std::fs::write(dir.join("Cargo.lock"), "").expect("rust lock");
        assert_eq!(Ecosystem::detect(&dir), Ok(Ecosystem::Rust));
        let _ = std::fs::remove_dir_all(&dir);

        // An unsupported manager gets an explicit reason naming it, never a uv attempt.
        let dir = std::env::temp_dir().join(format!(
            "coding-upgrade-detect-unsupported-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        std::fs::write(dir.join("poetry.lock"), "").expect("poetry lock");
        let reason = Ecosystem::detect(&dir).expect_err("poetry is unsupported");
        assert!(reason.contains("Poetry"), "{reason}");
        let _ = std::fs::remove_file(dir.join("poetry.lock"));
        std::fs::write(dir.join("pyproject.toml"), "[tool.poetry]\nname = \"x\"\n")
            .expect("poetry manifest");
        let reason = Ecosystem::detect(&dir).expect_err("poetry manifest is unsupported");
        assert!(reason.contains("Poetry"), "{reason}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ecosystem_detection_covers_js_go_and_explicit_unsupported_trees() {
        let dir = std::env::temp_dir().join(format!(
            "coding-upgrade-detect-multilang-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        std::fs::write(dir.join("package.json"), "{}").expect("package");
        let reason = Ecosystem::detect(&dir).expect_err("no js lock");
        assert!(reason.contains("resolved"), "{reason}");
        std::fs::write(dir.join("package-lock.json"), "{}").expect("npm lock");
        assert_eq!(Ecosystem::detect(&dir), Ok(Ecosystem::Js(JsManager::Npm)));
        let _ = std::fs::remove_file(dir.join("package-lock.json"));
        std::fs::write(dir.join("pnpm-lock.yaml"), "lockfileVersion: 9\n").expect("pnpm lock");
        assert_eq!(Ecosystem::detect(&dir), Ok(Ecosystem::Js(JsManager::Pnpm)));
        let _ = std::fs::remove_file(dir.join("pnpm-lock.yaml"));
        std::fs::write(dir.join("bun.lock"), "{}\n").expect("bun lock");
        assert_eq!(Ecosystem::detect(&dir), Ok(Ecosystem::Js(JsManager::Bun)));
        let _ = std::fs::remove_file(dir.join("bun.lock"));
        std::fs::write(dir.join("yarn.lock"), "# yarn lockfile v1\n").expect("yarn lock");
        let reason = Ecosystem::detect(&dir).expect_err("yarn is unsupported");
        assert!(reason.contains("Yarn"), "{reason}");
        let _ = std::fs::remove_file(dir.join("yarn.lock"));
        let _ = std::fs::remove_file(dir.join("package.json"));
        std::fs::write(dir.join("go.mod"), "module example.com/x\n").expect("go mod");
        assert_eq!(Ecosystem::detect(&dir), Ok(Ecosystem::Go));
        let _ = std::fs::remove_file(dir.join("go.mod"));
        std::fs::write(dir.join("pom.xml"), "<project/>").expect("pom");
        let reason = Ecosystem::detect(&dir).expect_err("maven is unsupported");
        assert!(reason.contains("Maven"), "{reason}");
        let _ = std::fs::remove_file(dir.join("pom.xml"));
        std::fs::write(dir.join("App.csproj"), "<Project/>").expect("csproj");
        let reason = Ecosystem::detect(&dir).expect_err("dotnet is unsupported");
        assert!(reason.contains(".NET"), "{reason}");
        let _ = std::fs::remove_file(dir.join("App.csproj"));
        std::fs::write(dir.join("CMakeLists.txt"), "project(x)\n").expect("cmake");
        let reason = Ecosystem::detect(&dir).expect_err("c is unsupported");
        assert!(reason.contains("C/C++"), "{reason}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `(name, current, latest)` of every entry, for comparison.
    fn versions(entries: &[OutdatedPackage]) -> Vec<(&str, &str, &str)> {
        entries
            .iter()
            .map(|entry| {
                (
                    entry.name.as_str(),
                    entry.current.as_str(),
                    entry.latest.as_str(),
                )
            })
            .collect()
    }

    fn declared(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// Every input is captured from npm 11.21.
    #[test]
    fn npm_outdated_json_is_read_as_npm_prints_it() {
        let direct = declared(&["is-number", "is-odd", "ms", "semver", "@esbuild/linux-x64"]);
        let parse = |json: &str, lock: &str| {
            parse_js_outdated_json(JsManager::Npm, UpgradeMode::Latest, json, &direct, lock)
                .map(|entries| merge_js_entries(entries, &direct))
        };
        let installed = parse(
            include_str!("../../tests/fixtures/upgrade/npm/outdated.json"),
            "",
        )
        .expect("installed tree");
        let expected = vec![
            ("is-odd", "2.0.0", "3.0.1"),
            ("ms", "2.0.0", "2.1.3"),
            ("semver", "7.0.0", "7.8.6"),
        ];
        assert_eq!(versions(&installed), expected);

        // Not installed: no `current` at all. The lockfile supplies it, and without one the
        // lookup fails instead of dropping the package.
        let json = include_str!("../../tests/fixtures/upgrade/npm/outdated-not-installed.json");
        let lock = include_str!("../../tests/fixtures/upgrade/npm/lock.json");
        let bare = parse(json, lock).expect("lockfile versions");
        assert_eq!(
            versions(&bare),
            vec![("is-odd", "2.0.0", "3.0.1"), ("semver", "7.0.0", "7.8.6")]
        );
        let reason = parse(json, "").expect_err("no current version");
        assert!(reason.contains("`is-odd`"), "{reason}");

        // An optional dependency for another platform stays uninstalled after `npm ci`.
        let optional = parse(
            include_str!("../../tests/fixtures/upgrade/npm/outdated-optional.json"),
            include_str!("../../tests/fixtures/upgrade/npm/lock-optional.json"),
        )
        .expect("optional dependency");
        assert!(
            versions(&optional).contains(&("@esbuild/linux-x64", "0.20.0", "0.28.2")),
            "{optional:?}"
        );

        // A workspace lists one entry per member for the same package.
        let workspace = parse(
            include_str!("../../tests/fixtures/upgrade/npm-workspace/outdated.json"),
            "",
        )
        .expect("workspace");
        assert_eq!(
            versions(&workspace),
            vec![
                ("is-number", "6.0.0", "7.0.0"),
                ("is-odd", "1.0.0", "3.0.1"),
                ("ms", "2.0.0", "2.1.3"),
                ("semver", "7.0.0", "7.8.6"),
            ]
        );

        assert!(parse("{}\n", "").is_ok_and(|entries| entries.is_empty()));
        assert!(parse("not json", "").is_err());
        let reason = parse(
            include_str!("../../tests/fixtures/upgrade/npm/outdated-error.json"),
            "",
        )
        .expect_err("a reported error");
        assert!(reason.contains("No workspaces found!"), "{reason}");
    }

    /// Captured from pnpm 9.15.3 in a workspace, before and after an install.
    #[test]
    fn pnpm_outdated_json_covers_workspace_members() {
        let direct = declared(&["is-number", "is-odd", "ms", "semver"]);
        for json in [
            include_str!("../../tests/fixtures/upgrade/pnpm-workspace/outdated.json"),
            include_str!("../../tests/fixtures/upgrade/pnpm-workspace/outdated-not-installed.json"),
        ] {
            let entries =
                parse_js_outdated_json(JsManager::Pnpm, UpgradeMode::Latest, json, &direct, "")
                    .expect("pnpm json");
            let entries = merge_js_entries(entries, &direct);
            assert_eq!(
                versions(&entries),
                vec![
                    ("is-number", "6.0.0", "7.0.0"),
                    ("is-odd", "2.0.0", "3.0.1"),
                    ("ms", "2.0.0", "2.1.3"),
                    ("semver", "7.0.0", "7.8.6"),
                ]
            );
        }
    }

    /// What an in-range update could still move, as npm 11.21, pnpm 9.15.3 (`--compatible`, before
    /// and after an update) and bun 1.1.38 print it.
    #[test]
    fn in_range_reports_name_only_what_the_declared_range_allows() {
        let direct = declared(&["is-number", "is-odd", "ms", "semver"]);
        let json = |manager, text: &str| {
            parse_js_outdated_json(manager, UpgradeMode::InRange, text, &direct, "").expect("json")
        };
        let semver = vec![("semver", "7.0.0", "7.8.6")];
        for (entries, expected) in [
            (
                json(
                    JsManager::Npm,
                    include_str!("../../tests/fixtures/upgrade/npm/outdated.json"),
                ),
                semver.clone(),
            ),
            (
                json(
                    JsManager::Npm,
                    include_str!("../../tests/fixtures/upgrade/npm/outdated-updated.json"),
                ),
                Vec::new(),
            ),
            (
                json(
                    JsManager::Pnpm,
                    include_str!(
                        "../../tests/fixtures/upgrade/pnpm-workspace/outdated-compatible.json"
                    ),
                ),
                semver.clone(),
            ),
            (
                json(
                    JsManager::Pnpm,
                    include_str!(
                        "../../tests/fixtures/upgrade/pnpm-workspace/outdated-compatible-updated.json"
                    ),
                ),
                Vec::new(),
            ),
            (
                parse_bun_outdated(
                    include_str!("../../tests/fixtures/upgrade/bun-workspace/outdated.txt"),
                    UpgradeMode::InRange,
                )
                .expect("bun table"),
                semver,
            ),
        ] {
            assert_eq!(versions(&entries), expected);
        }
    }

    /// A package the lookup does not mention is not confirmed as current.
    #[test]
    fn an_unlisted_package_is_not_reported_as_no_change() {
        let tree = include_str!("../../tests/fixtures/upgrade/python/tree.txt");
        let listed = uv_tree_names(tree);
        assert_eq!(
            listed,
            declared(&["idna", "iniconfig", "requests", "sample"])
        );
        let requested = ["colorama".to_owned(), "idna".to_owned()];
        let named = NamedUpgrade {
            locked: LockedVersions::select(&requested, |_| declared(&["1.0"])),
            names: requested.to_vec(),
            ..NamedUpgrade::default()
        };
        let results = already_newest(&named, &[], Some(&listed));
        assert!(
            matches!(&results[0].change, PackageChange::Failed(reason) if reason.contains("could not confirm")),
            "{results:?}"
        );
        assert!(
            matches!(&results[1].change, PackageChange::NoChange { current, .. } if current == "1.0"),
            "{results:?}"
        );
    }

    #[test]
    fn go_mod_replace_directives_name_the_modules_they_apply_to() {
        let dir = std::env::temp_dir().join(format!(
            "coding-upgrade-replace-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        std::fs::write(
            dir.join("go.mod"),
            "module example.com/sample\n\nrequire example.com/one v1.0.0\n\nrequire (\n\texample.com/two v1.0.0\n\texample.com/three v1.0.0\n\texample.com/four v1.0.0 // indirect\n)\n\nreplace example.com/one => ../one\n\nreplace (\n\texample.com/two v1.0.0 => example.com/fork v1.2.0\n\texample.com/three v0.9.0 => ../three\n)\n",
        )
        .expect("go.mod");
        let direct: Vec<String> = go_mod_direct(&dir).expect("direct").into_keys().collect();
        assert_eq!(
            direct,
            ["example.com/one", "example.com/three", "example.com/two"]
        );
        assert_eq!(
            go_mod_replaced(&dir),
            Ok(declared(&["example.com/one", "example.com/two"]))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Captured from bun 1.1.38.
    #[test]
    fn bun_outdated_tables_are_read_as_bun_prints_them() {
        let direct = declared(&["is-number", "is-odd", "ms", "semver", "@esbuild/linux-x64"]);
        let parse = |table: &str| {
            parse_bun_outdated(table, UpgradeMode::Latest)
                .map(|entries| merge_js_entries(entries, &direct))
        };
        let workspace = parse(include_str!(
            "../../tests/fixtures/upgrade/bun-workspace/outdated.txt"
        ))
        .expect("workspace table");
        assert_eq!(
            versions(&workspace),
            vec![
                ("is-number", "6.0.0", "7.0.0"),
                ("is-odd", "1.0.0", "3.0.1"),
                ("ms", "2.0.0", "2.1.3"),
                ("semver", "7.0.0", "7.8.6"),
            ]
        );
        let suffixes = parse(include_str!(
            "../../tests/fixtures/upgrade/bun-workspace/outdated-suffixes.txt"
        ))
        .expect("peer and optional rows");
        assert_eq!(
            versions(&suffixes),
            vec![
                ("@esbuild/linux-x64", "0.20.0", "0.28.2"),
                ("is-odd", "2.0.0", "3.0.1"),
                ("ms", "2.0.0", "2.1.3"),
            ]
        );
        // Nothing outdated: the banner and no table.
        let current = parse(include_str!(
            "../../tests/fixtures/upgrade/bun-workspace/outdated-none.txt"
        ))
        .expect("up to date");
        assert!(current.is_empty(), "{current:?}");
        assert!(parse("error: missing lockfile, nothing outdated").is_err());
    }

    #[test]
    fn npm_reports_a_member_without_a_locked_copy_as_unknown() {
        let lock = serde_json::json!({"lockfileVersion": 3, "packages": {
            "": {"workspaces": ["packages/*"]},
            "packages/a": {"dependencies": {"semver": "^7.0.0", "ms": "2.0.0", "ui": "1.0.0"}},
            "packages/a/node_modules/semver": {"version": "7.0.0"},
            "packages/b": {
                "dependencies": {"semver": "^6.0.0", "lost": "^1.0.0", "ui": "1.0.0"},
                "peerDependencies": {"ms": "2.0.0"},
                "peerDependenciesMeta": {"ms": {"optional": true}}
            },
            "packages/a/node_modules/ms": {"version": "2.0.0"},
            "packages/a/node_modules/ui": {"version": "1.0.0"},
            "node_modules/ui": {"resolved": "packages/ui", "link": true}
        }});
        assert_eq!(
            npm_direct_versions(&lock, "semver"),
            declared(&["7.0.0", UNKNOWN_VERSION])
        );
        assert_eq!(npm_direct_versions(&lock, "ms"), declared(&["2.0.0"]));
        assert_eq!(npm_direct_versions(&lock, "ui"), declared(&["1.0.0"]));
        assert!(npm_direct_versions(&lock, "lost").is_empty());
    }

    /// The lockfiles are captured before and after each manager updated `semver`.
    #[test]
    fn js_lockfiles_give_the_direct_versions_of_every_workspace_member() {
        let set = declared;
        for (text, semver) in [
            (
                include_str!("../../tests/fixtures/upgrade/npm-workspace/lock.json"),
                "7.0.0",
            ),
            (
                include_str!("../../tests/fixtures/upgrade/npm-workspace/lock-updated.json"),
                "7.8.6",
            ),
        ] {
            let lock: Value = serde_json::from_str(text).expect("npm lockfile");
            assert_eq!(npm_direct_versions(&lock, "semver"), set(&[semver]));
            assert_eq!(
                npm_direct_versions(&lock, "is-odd"),
                set(&["1.0.0", "2.0.0"])
            );
            // 3.0.0 and 4.0.0 are nested copies that `is-odd` uses.
            assert_eq!(npm_direct_versions(&lock, "is-number"), set(&["6.0.0"]));
            // Hoisted to the root, but only a dependency of a dependency.
            assert!(npm_direct_versions(&lock, "is-buffer").is_empty());
        }
        for (text, semver) in [
            (
                include_str!("../../tests/fixtures/upgrade/pnpm-workspace/lock.yaml"),
                "7.0.0",
            ),
            (
                include_str!("../../tests/fixtures/upgrade/pnpm-workspace/lock-updated.yaml"),
                "7.8.6",
            ),
        ] {
            assert_eq!(pnpm_direct_versions(text, "semver"), set(&[semver]));
            assert_eq!(
                pnpm_direct_versions(text, "is-odd"),
                set(&["1.0.0", "2.0.0"])
            );
            assert_eq!(pnpm_direct_versions(text, "is-number"), set(&["6.0.0"]));
            assert!(pnpm_direct_versions(text, "is-buffer").is_empty());
        }
        for (text, semver) in [
            (
                include_str!("../../tests/fixtures/upgrade/bun-workspace/lockb.txt"),
                "7.0.0",
            ),
            (
                include_str!("../../tests/fixtures/upgrade/bun-workspace/lockb-updated.txt"),
                "7.8.6",
            ),
        ] {
            assert_eq!(
                yarn_versions(text, "semver", &set(&["^7.0.0"])),
                set(&[semver])
            );
            assert_eq!(
                yarn_versions(text, "is-odd", &set(&["^1.0.0", "^2.0.0"])),
                set(&["1.0.0", "2.0.0"])
            );
        }
        let text = include_str!("../../tests/fixtures/upgrade/bun-workspace/lock-text.txt");
        let members = set(&["root", "a", "b"]);
        assert_eq!(
            bun_direct_versions(text, "is-odd", &members),
            set(&["1.0.0", "2.0.0"])
        );
        assert_eq!(
            bun_direct_versions(text, "is-number", &members),
            set(&["6.0.0"])
        );
    }

    #[test]
    fn js_update_steps_reach_the_member_that_declares_the_package() {
        let dir = std::env::temp_dir().join(format!(
            "coding-upgrade-js-steps-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        for (path, text) in [
            (
                "package.json",
                include_str!("../../tests/fixtures/upgrade/bun-workspace/root.json"),
            ),
            (
                "packages/a/package.json",
                include_str!("../../tests/fixtures/upgrade/bun-workspace/a.json"),
            ),
            (
                "packages/b/package.json",
                include_str!("../../tests/fixtures/upgrade/bun-workspace/b.json"),
            ),
            // Not matched by the `packages/*` pattern.
            (
                "tool/package.json",
                r#"{"dependencies":{"left-pad":"^1.0.0"}}"#,
            ),
        ] {
            let path = dir.join(path);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            std::fs::write(path, text).expect("manifest");
        }
        let steps = |manager: JsManager, packages: &[&str]| -> Result<Vec<String>, String> {
            let packages: Vec<String> = packages.iter().map(|name| (*name).to_owned()).collect();
            js_update_steps(manager, &dir, &packages)
                .map(|steps| steps.iter().map(|step| step.join(" ")).collect())
        };
        assert_eq!(
            steps(JsManager::Bun, &["ms", "is-number"]).expect("bun"),
            vec![
                "update -- is-number",
                "update --cwd packages/a -- ms",
                "update --cwd packages/b -- ms",
            ]
        );
        assert_eq!(
            steps(JsManager::Bun, &[]).expect("bun"),
            vec![
                "update",
                "update --cwd packages/a",
                "update --cwd packages/b"
            ]
        );
        assert!(steps(JsManager::Bun, &["left-pad"]).is_err());
        assert_eq!(
            steps(JsManager::Npm, &["ms"]).expect("npm"),
            vec!["update -- ms"]
        );
        assert_eq!(
            steps(JsManager::Pnpm, &["ms"]).expect("pnpm"),
            vec!["update -- ms"]
        );
        std::fs::write(
            dir.join("pnpm-workspace.yaml"),
            "packages:\n  - \"packages/*\"\n",
        )
        .expect("pnpm workspace");
        assert_eq!(
            steps(JsManager::Pnpm, &["ms"]).expect("pnpm"),
            vec!["update --recursive -- ms"]
        );
        assert_eq!(
            js_outdated_args(JsManager::Pnpm, &dir, UpgradeMode::Latest),
            Ok(vec!["outdated", "--json", "--recursive"])
        );
        assert_eq!(
            js_outdated_args(JsManager::Pnpm, &dir, UpgradeMode::InRange),
            Ok(vec!["outdated", "--json", "--recursive", "--compatible"])
        );
        assert_eq!(
            js_outdated_args(JsManager::Bun, &dir, UpgradeMode::InRange),
            Ok(vec!["outdated", "--filter=*"])
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn latest_rewrites_js_manifests_and_skips_non_registry_specs() {
        let dir = std::env::temp_dir().join(format!(
            "coding-upgrade-latest-js-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("web")).expect("mkdir");
        std::fs::write(
            dir.join("package.json"),
            concat!(
                "{\n",
                "  \"name\": \"root\",\n",
                "  \"dependencies\": {\n",
                "    \"react\": \"^18.2.0\",\n",
                "    \"local\": \"file:../local\",\n",
                "    \"alias\": \"npm:other@^1.0.0\"\n",
                "  }\n",
                "}\n",
            ),
        )
        .expect("root package");
        std::fs::write(
            dir.join("web/package.json"),
            concat!(
                "{\n",
                "  \"name\": \"web\",\n",
                "  \"dependencies\": {\n",
                "    \"react\": \"^17.0.0\",\n",
                "    \"zod\": \"3.22.0\"\n",
                "  }\n",
                "}\n",
            ),
        )
        .expect("web package");
        let outdated = vec![
            OutdatedPackage {
                name: "react".to_owned(),
                current: "18.2.0".to_owned(),
                latest: "19.0.0".to_owned(),
            },
            OutdatedPackage {
                name: "zod".to_owned(),
                current: "3.22.0".to_owned(),
                latest: "3.24.2".to_owned(),
            },
            OutdatedPackage {
                name: "transitive".to_owned(),
                current: "1.0.0".to_owned(),
                latest: "2.0.0".to_owned(),
            },
        ];
        let selected = rewrite_js_manifests_for_latest(&dir, &outdated, &[]).expect("rewrite");
        let names: Vec<&str> = selected.iter().map(|entry| entry.name.as_str()).collect();
        assert_eq!(names, vec!["react", "zod"]);
        let root = std::fs::read_to_string(dir.join("package.json")).expect("root");
        assert!(root.contains("\"react\": \"^19.0.0\""), "{root}");
        assert!(root.contains("\"local\": \"file:../local\""), "{root}");
        assert!(root.contains("\"alias\": \"npm:other@^1.0.0\""), "{root}");
        let web = std::fs::read_to_string(dir.join("web/package.json")).expect("web");
        assert!(web.contains("\"react\": \"^19.0.0\""), "{web}");
        assert!(web.contains("\"zod\": \"^3.24.2\""), "{web}");
        let error = rewrite_js_manifests_for_latest(&dir, &outdated, &["missing".to_owned()])
            .expect_err("unknown package must fail");
        assert!(error.contains("missing"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn go_list_parses_direct_outdated_modules_and_rejects_errors() {
        // Captured from go 1.23.4.
        let modules = parse_go_list(include_str!("../../tests/fixtures/upgrade/go/list.json"))
            .expect("modules");
        assert!(modules[0].main);
        let update = |path: &str| {
            modules
                .iter()
                .find(|module| module.path == path)
                .and_then(|module| module.update.as_ref())
                .map(|update| update.version.as_str())
        };
        assert_eq!(update("github.com/pkg/errors"), Some("v0.9.1"));
        assert_eq!(update("github.com/inconshreveable/mousetrap"), None);
        let replaced =
            r#"{"Path":"example.com/replaced","Version":"v1.0.0","Replace":{"Path":"../local"}}"#;
        assert!(
            parse_go_list(replaced).expect("replaced")[0]
                .replace
                .is_some()
        );
        assert!(parse_go_list("").is_err());
        assert!(parse_go_list("not json").is_err());
        let error = r#"{"Path":"example.com/sample","Error":{"Err":"missing go.sum entry"}}"#;
        let reason = parse_go_list(error).expect_err("error is refused");
        assert!(reason.contains("missing go.sum entry"), "{reason}");

        let outdated = vec![OutdatedPackage {
            name: "github.com/pkg/errors".to_owned(),
            current: "v0.8.0".to_owned(),
            latest: "v0.9.1".to_owned(),
        }];
        let direct = vec![
            "github.com/pkg/errors".to_owned(),
            "github.com/spf13/pflag".to_owned(),
        ];
        let selected = select_go_outdated(&outdated, &direct, &[]).expect("all");
        assert_eq!(selected.len(), 1);
        let error = select_go_outdated(&outdated, &direct, &["example.com/nope".to_owned()])
            .expect_err("unknown");
        assert!(error.contains("example.com/nope"), "{error}");
        // Direct but already current: nothing to run.
        let selected =
            select_go_outdated(&outdated, &direct, &["github.com/spf13/pflag".to_owned()]);
        assert_eq!(selected, Ok(Vec::new()));
        assert!(!valid_go_module_path("-t"));
        assert!(valid_go_module_path("golang.org/x/sync"));
        assert!(!valid_go_module_path("../escape"));
        assert!(!valid_go_module_path("example.com/pkg@latest"));
    }
}
