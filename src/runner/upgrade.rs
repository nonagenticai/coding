//! The `dependency_upgrade` report: which direct dependencies have a newer release available,
//! plus the manifest rewrites a `mode: latest` bump applies.
//!
//! One check, `outdated`, per ecosystem:
//!
//! * **Python** runs `uv tree --outdated --depth 1 --all-groups --frozen` and reads the
//!   `(latest: v…)` annotations off its stdout.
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

use crate::domain::UpgradeEcosystem;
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
    /// The lookup completed; `entries` is empty when every direct dependency is current.
    Completed(Vec<OutdatedPackage>),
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
        PythonOutdated::Completed(entries) => {
            let items = entries.iter().map(OutdatedPackage::finding).collect();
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
        Ok(entries) => PythonOutdated::Completed(entries),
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

/// Look up every outdated direct dependency of a JavaScript/TypeScript tree and keep only the
/// dependencies declared in the tree's `package.json` manifests (transitive entries reported by a
/// manager are dropped).
///
/// # Errors / Failures
///
/// Every failure is returned as [`JsOutdated::Failed`] with the tool's own words; an empty or
/// unparseable report is never reported as "everything is current".
#[allow(clippy::too_many_lines)] // reason: one lookup flow over spawn, exit code, parse and filter.
#[must_use]
pub async fn js_outdated(
    tools: &Tools,
    manager: JsManager,
    dir: &Path,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> JsOutdated {
    let declared = match js_declared_dependencies(dir) {
        Ok(declared) => declared,
        Err(reason) => {
            return JsOutdated::Failed {
                reason,
                tail: String::new(),
            };
        }
    };
    let lock = js_lockfile(dir, manager);
    let before = lock.as_deref().and_then(sha256_of);
    let env = js_env();
    let (program, args): (&str, &[&str]) = match manager {
        JsManager::Bun => (tools.bun, &["outdated"][..]),
        JsManager::Npm => (tools.npm, &["outdated", "--json"][..]),
        JsManager::Pnpm => (tools.pnpm, &["outdated", "--json"][..]),
    };
    let outcome = run_child(
        Mode::Capture,
        program,
        args,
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
            return JsOutdated::Failed {
                reason: format!("`{program} {}` could not start: {err}", args.join(" ")),
                tail: String::new(),
            };
        }
    };
    match outcome.stop {
        Stop::TimedOut => {
            return JsOutdated::TimedOut(
                "the job deadline was reached during the dependency lookup".to_owned(),
            );
        }
        Stop::Cancelled => {
            return JsOutdated::Cancelled(
                "the job was cancelled during the dependency lookup".to_owned(),
            );
        }
        Stop::Exited { .. } => {}
    }
    if lock.as_deref().and_then(sha256_of) != before {
        return JsOutdated::Failed {
            reason: "the lookup mutated the lockfile".to_owned(),
            tail: String::new(),
        };
    }
    let exit = exit_code(&outcome.stop);
    let stdout_empty = outcome.stdout.trim().is_empty();
    if stdout_empty {
        if exit == Some(0) {
            return JsOutdated::Completed(Vec::new());
        }
        return JsOutdated::Failed {
            reason: format!(
                "`{program} {}` exited {}: {}",
                args.join(" "),
                exit_text(outcome.stop),
                first_line(&outcome.stderr)
            ),
            tail: outcome.stderr,
        };
    }
    // npm and pnpm exit 1 when outdated packages exist; that is a completed lookup when the
    // output parses. Any other exit status is a failure.
    if !matches!(exit, Some(0 | 1)) {
        return JsOutdated::Failed {
            reason: format!(
                "`{program} {}` exited {}: {}",
                args.join(" "),
                exit_text(outcome.stop),
                first_line(&outcome.stderr)
            ),
            tail: outcome.stderr,
        };
    }
    let parsed = match manager {
        JsManager::Bun => parse_bun_outdated(&outcome.stdout),
        JsManager::Npm | JsManager::Pnpm => parse_js_outdated_json(manager, &outcome.stdout),
    };
    let parsed = match parsed {
        Ok(entries) => entries,
        Err(reason) => {
            return JsOutdated::Failed {
                reason,
                tail: outcome.stderr,
            };
        }
    };
    let mut by_name: BTreeMap<String, OutdatedPackage> = BTreeMap::new();
    for entry in parsed {
        if !declared.contains(&entry.name) {
            continue;
        }
        let name = entry.name.clone();
        if let Some(existing) = by_name.get_mut(&name) {
            if newer_available(&existing.latest, &entry.latest) {
                *existing = entry;
            }
        } else {
            by_name.insert(name, entry);
        }
    }
    JsOutdated::Completed(by_name.into_values().collect())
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
/// direct crates.io dependency is a `Failed` outcome, never a silent empty result. Only the
/// selected dependencies are queried from the sparse index.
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

/// The `cargo update -p` package specs for a named in-range subset. A crate locked at several
/// versions is ambiguous by name, so it is named `name@version` for every version a direct
/// dependency resolves to; every other name is passed as given.
///
/// # Errors
///
/// The lookup stopped, or a crate locked at several versions is not a direct dependency.
pub async fn rust_update_specs(
    tools: &Tools,
    dir: &Path,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
    packages: &[String],
) -> Result<Vec<String>, LookupStop> {
    // An unreadable lockfile is cargo's to report.
    let locked = std::fs::read_to_string(dir.join("Cargo.lock"))
        .ok()
        .and_then(|text| locked_versions(&text).ok())
        .unwrap_or_default();
    let (ambiguous, mut specs): (Vec<String>, Vec<String>) =
        packages.iter().cloned().partition(|package| {
            locked
                .get(package)
                .is_some_and(|versions| versions.len() > 1)
        });
    if ambiguous.is_empty() {
        return Ok(specs);
    }
    let direct = rust_direct(tools, dir, target_dir, deadline, cancel).await?;
    for dependency in select_direct(direct, &ambiguous).map_err(LookupStop::failed)? {
        for version in &dependency.resolved {
            specs.push(format!("{}@{version}", dependency.name));
        }
    }
    Ok(specs)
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
        let Some(found) = direct.iter().find(|dependency| {
            dependency.name.as_str() == requested.as_str()
                || dependency
                    .keys
                    .iter()
                    .any(|key| key.as_str() == requested.as_str())
        }) else {
            return Err(format!(
                "`{requested}` is not a direct crates.io dependency of this workspace"
            ));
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
    for section in [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ] {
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
    let manifests = js_manifests(dir)?;
    let mut names = BTreeSet::new();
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
        names.extend(package_json_registry_deps(&text, &relative)?);
    }
    Ok(names)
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

/// One parsed `outdated --json` entry.
enum JsJsonEntry {
    /// The entry has current/latest versions and is up to date.
    Current,
    /// The entry has a newer release.
    Outdated(OutdatedPackage),
}

/// Parse one JSON outdated entry; `None` when the object has no usable current/latest pair.
fn js_json_outdated_entry(
    name: &str,
    body: &serde_json::Map<String, Value>,
) -> Option<JsJsonEntry> {
    let current = body.get("current").and_then(Value::as_str)?.trim();
    let latest = body.get("latest").and_then(Value::as_str)?.trim();
    if name.is_empty() || current.is_empty() || latest.is_empty() {
        return None;
    }
    if newer_available(current, latest) {
        Some(JsJsonEntry::Outdated(OutdatedPackage {
            name: name.to_owned(),
            current: current.to_owned(),
            latest: latest.to_owned(),
        }))
    } else {
        Some(JsJsonEntry::Current)
    }
}

/// Parse `npm outdated --json` / `pnpm outdated --json` stdout into outdated packages.
fn parse_js_outdated_json(
    manager: JsManager,
    stdout: &str,
) -> Result<Vec<OutdatedPackage>, String> {
    let program = manager.as_str();
    if stdout.trim().is_empty() {
        return Ok(Vec::new());
    }
    let value: Value = serde_json::from_str(stdout)
        .map_err(|err| format!("`{program} outdated --json` did not return JSON: {err}"))?;
    let mut entries = Vec::new();
    let mut saw_fields = false;
    match &value {
        Value::Object(map) => {
            for (name, body) in map {
                if let Some(object) = body.as_object()
                    && let Some(entry) = js_json_outdated_entry(name, object)
                {
                    saw_fields = true;
                    if let JsJsonEntry::Outdated(entry) = entry {
                        entries.push(entry);
                    }
                }
            }
            if !map.is_empty() && !saw_fields {
                return Err(format!(
                    "`{program} outdated --json` returned entries with no current/latest versions"
                ));
            }
        }
        Value::Array(items) => {
            for item in items {
                let Some(object) = item.as_object() else {
                    continue;
                };
                let Some(name) = object
                    .get("name")
                    .or_else(|| object.get("package"))
                    .and_then(Value::as_str)
                else {
                    continue;
                };
                if let Some(entry) = js_json_outdated_entry(name, object) {
                    saw_fields = true;
                    if let JsJsonEntry::Outdated(entry) = entry {
                        entries.push(entry);
                    }
                }
            }
            if !items.is_empty() && !saw_fields {
                return Err(format!(
                    "`{program} outdated --json` returned entries with no current/latest versions"
                ));
            }
        }
        _ => {
            return Err(format!(
                "`{program} outdated --json` returned an unexpected JSON value"
            ));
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
/// column is tolerated, and `(dev)` suffixes are stripped from package names.
fn parse_bun_outdated(stdout: &str) -> Result<Vec<OutdatedPackage>, String> {
    let clean = strip_ansi(stdout);
    if clean.trim().is_empty() || clean.to_ascii_lowercase().contains("no outdated") {
        return Ok(Vec::new());
    }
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
                    .position(|cell| cell.eq_ignore_ascii_case("Latest")),
            );
            if let (Some(package), Some(current), Some(latest)) = header {
                columns = Some((package, current, latest));
            }
            continue;
        }
        let Some((package_col, current_col, latest_col)) = columns else {
            continue;
        };
        let Some(package) = cells.get(package_col).copied() else {
            continue;
        };
        let name = package
            .strip_suffix(" (dev)")
            .or_else(|| package.strip_suffix("(dev)"))
            .unwrap_or(package)
            .trim();
        let Some(current) = cells
            .get(current_col)
            .copied()
            .map(str::trim)
            .filter(|cell| !cell.is_empty())
        else {
            continue;
        };
        let Some(latest) = cells
            .get(latest_col)
            .copied()
            .map(str::trim)
            .filter(|cell| !cell.is_empty())
        else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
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
        && !path.starts_with('/')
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

    #[test]
    fn js_outdated_json_and_bun_table_parse_direct_entries() {
        let json = r#"{"react":{"current":"18.2.0","wanted":"18.3.1","latest":"19.0.0"},"current":{"current":"1.0.0","latest":"1.0.0"}}"#;
        let entries = parse_js_outdated_json(JsManager::Npm, json).expect("npm json");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "react");
        assert_eq!(entries[0].current, "18.2.0");
        assert_eq!(entries[0].latest, "19.0.0");
        assert_eq!(
            parse_js_outdated_json(JsManager::Pnpm, "{}")
                .expect("empty")
                .len(),
            0
        );
        assert!(parse_js_outdated_json(JsManager::Npm, "not json").is_err());
        assert!(parse_js_outdated_json(JsManager::Npm, r#"{"x":{"latest":"2.0.0"}}"#).is_err());

        let table = "| Package | Current | Update | Latest |\n\
                     |---|---|---|---|\n\
                     | react | 18.2.0 | 18.3.1 | 19.0.0 |\n\
                     | eslint (dev) | 8.57.1 | 8.57.1 | 9.20.0 |\n\
                     | current | 1.0.0 | 1.0.0 | 1.0.0 |\n";
        let entries = parse_bun_outdated(table).expect("bun table");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "react");
        assert_eq!(entries[0].latest, "19.0.0");
        assert_eq!(entries[1].name, "eslint");
        assert_eq!(
            parse_bun_outdated("no outdated dependencies")
                .expect("empty")
                .len(),
            0
        );
        assert!(parse_bun_outdated("error: offline").is_err());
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
        let stream = concat!(
            r#"{"Path":"example.com/sample","Main":true}"#,
            "\n",
            r#"{"Path":"github.com/pkg/errors","Version":"v0.9.1","Update":{"Version":"v0.9.2"}}"#,
            "\n",
            r#"{"Path":"example.com/replaced","Version":"v1.0.0","Replace":{"Path":"../local"}}"#,
            "\n",
        );
        let modules = parse_go_list(stream).expect("modules");
        assert_eq!(modules.len(), 3);
        assert!(modules[0].main);
        assert_eq!(
            modules[1]
                .update
                .as_ref()
                .map(|update| update.version.as_str()),
            Some("v0.9.2")
        );
        assert!(modules[2].replace.is_some());
        assert!(parse_go_list("").is_err());
        assert!(parse_go_list("not json").is_err());
        let error = r#"{"Path":"example.com/sample","Error":{"Err":"missing go.sum entry"}}"#;
        let reason = parse_go_list(error).expect_err("error is refused");
        assert!(reason.contains("missing go.sum entry"), "{reason}");

        let outdated = vec![OutdatedPackage {
            name: "github.com/pkg/errors".to_owned(),
            current: "v0.9.1".to_owned(),
            latest: "v0.9.2".to_owned(),
        }];
        let direct = vec!["github.com/pkg/errors".to_owned()];
        let selected = select_go_outdated(&outdated, &direct, &[]).expect("all");
        assert_eq!(selected.len(), 1);
        let error = select_go_outdated(&outdated, &direct, &["example.com/nope".to_owned()])
            .expect_err("unknown");
        assert!(error.contains("example.com/nope"), "{error}");
        assert!(valid_go_module_path("golang.org/x/sync"));
        assert!(!valid_go_module_path("../escape"));
        assert!(!valid_go_module_path("example.com/pkg@latest"));
    }
}
