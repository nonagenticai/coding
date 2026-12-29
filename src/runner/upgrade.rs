//! The `dependency_upgrade` report: which direct dependencies have a newer release available.
//!
//! One check, `outdated`, for either ecosystem:
//!
//! * **Python** runs `uv tree --outdated --depth 1 --all-groups --frozen` and reads the
//!   `(latest: v…)` annotations off its stdout.
//! * **Rust** runs `cargo metadata --locked --no-deps` for the workspace's direct dependencies,
//!   reads the versions `Cargo.lock` resolved, and asks the crates.io sparse index for each
//!   package's newest release.
//!
//! The check is green only when the lookup actually completed. A `uv`/`cargo` that failed, a
//! missing binary, unparseable output, a lockfile the lookup mutated, or an unreachable index is
//! a `failed` check carrying the tool's own words — never an empty success, which would read as
//! "everything is current".
//!
//! The tree is untrusted input. argv is compiled in, and the only network request is a sparse-
//! index GET whose URL is derived from a package name the lock already resolved.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use semver::Version;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use crate::runner::PYTHON_INSTALL_DIR;
use crate::runner::exec::{Cancellation, ChildCtx, Mode, Stop, run_child};
use crate::runner::result::{Check, CheckStatus, Finding, Findings};
use crate::runner::security::Tools;

/// The check name every `dependency_upgrade` result carries.
const CHECK: &str = "outdated";
/// The crates.io sparse index. One GET per direct dependency.
const INDEX: &str = "https://index.crates.io";
/// How long one sparse-index GET may take before it is a lookup failure.
const INDEX_TIMEOUT: Duration = Duration::from_secs(10);
/// The most stderr text a failed check carries.
const MAX_TAIL: usize = 2048;

/// The dependency ecosystem a tree declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ecosystem {
    /// A tree with a resolved `uv.lock`.
    Python,
    /// A tree with a resolved `Cargo.lock`.
    Rust,
}

impl Ecosystem {
    /// Detect the ecosystem from the tree's own resolved lockfile. `Err` carries an honest reason
    /// for a recognized manager this lookup does not support (Poetry, Pipenv, Conda, npm/bun/yarn/
    /// pnpm, Maven/Gradle, `NuGet`) or for a tree with no resolved lockfile at all.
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
                "Poetry projects have no outdated lookup in the runner image (only uv.lock and \
                 Cargo.lock are supported)"
                    .to_owned(),
            );
        }
        if dir.join("Pipfile.lock").is_file() || dir.join("Pipfile").is_file() {
            return Err(
                "Pipenv projects have no outdated lookup in the runner image (only uv.lock and \
                 Cargo.lock are supported)"
                    .to_owned(),
            );
        }
        if dir.join("environment.yml").is_file() || dir.join("environment.yaml").is_file() {
            return Err(
                "Conda environments have no outdated lookup in the runner image (only uv.lock and \
                 Cargo.lock are supported)"
                    .to_owned(),
            );
        }
        if [
            "package-lock.json",
            "bun.lock",
            "bun.lockb",
            "yarn.lock",
            "pnpm-lock.yaml",
        ]
        .iter()
        .any(|name| dir.join(name).is_file())
            || dir.join("package.json").is_file()
        {
            return Err(
                "JavaScript projects have no outdated lookup in the runner image (only uv.lock and \
                 Cargo.lock are supported)"
                    .to_owned(),
            );
        }
        if ["pom.xml", "build.gradle", "build.gradle.kts"]
            .iter()
            .any(|name| dir.join(name).is_file())
        {
            return Err(
                "Maven/Gradle projects have no outdated lookup in the runner image (only uv.lock \
                 and Cargo.lock are supported)"
                    .to_owned(),
            );
        }
        if dir.join("packages.lock.json").is_file() || dir.join("packages.config").is_file() {
            return Err(
                "NuGet projects have no outdated lookup in the runner image (only uv.lock and \
                 Cargo.lock are supported)"
                    .to_owned(),
            );
        }
        Err("no resolved uv.lock or Cargo.lock in this tree".to_owned())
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

/// One outdated dependency, with the dependency group it was found in.
struct Outdated {
    /// Whether the dependency comes from a dev/test group.
    dev: bool,
    /// The finding reported for it.
    finding: Finding,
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
            return Verdict::Checks(vec![failed(
                source,
                format!("`uv tree --outdated` could not start: {err}"),
                "",
                started,
            )]);
        }
    };
    match outcome.stop {
        Stop::TimedOut => {
            return Verdict::TimedOut(
                "the job deadline was reached during the dependency lookup".to_owned(),
            );
        }
        Stop::Cancelled => {
            return Verdict::Cancelled(
                "the job was cancelled during the dependency lookup".to_owned(),
            );
        }
        Stop::Exited { .. } => {}
    }
    if sha256_of(&lock) != before {
        return Verdict::Checks(vec![failed(
            source,
            "the lookup mutated the lockfile".to_owned(),
            "",
            started,
        )]);
    }
    if !matches!(outcome.stop, Stop::Exited { code: Some(0), .. }) {
        return Verdict::Checks(vec![failed(
            source,
            format!(
                "`uv tree --outdated` exited {}: {}",
                exit_text(outcome.stop),
                first_line(&outcome.stderr)
            ),
            &outcome.stderr,
            started,
        )]);
    }
    match parse_uv_tree(&outcome.stdout) {
        Ok(items) => Verdict::Checks(vec![passed(source, items, started)]),
        Err(reason) => Verdict::Checks(vec![failed(source, reason, &outcome.stderr, started)]),
    }
}

/// `cargo metadata` plus the crates.io sparse index for a Rust tree.
// reason: the measured sequence (metadata → lock → one GET per direct dependency) reads as one flow.
#[allow(clippy::too_many_lines)]
async fn rust(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Verdict {
    let started = Instant::now();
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
    .await;
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(err) => {
            return Verdict::Checks(vec![failed(
                source,
                format!("`cargo metadata` could not start: {err}"),
                "",
                started,
            )]);
        }
    };
    match outcome.stop {
        Stop::TimedOut => {
            return Verdict::TimedOut(
                "the job deadline was reached during the dependency lookup".to_owned(),
            );
        }
        Stop::Cancelled => {
            return Verdict::Cancelled(
                "the job was cancelled during the dependency lookup".to_owned(),
            );
        }
        Stop::Exited { .. } => {}
    }
    if sha256_of(&lock) != before {
        return Verdict::Checks(vec![failed(
            source,
            "the lookup mutated the lockfile".to_owned(),
            "",
            started,
        )]);
    }
    if !matches!(outcome.stop, Stop::Exited { code: Some(0), .. }) {
        return Verdict::Checks(vec![failed(
            source,
            format!(
                "`cargo metadata` exited {}: {}",
                exit_text(outcome.stop),
                first_line(&outcome.stderr)
            ),
            &outcome.stderr,
            started,
        )]);
    }
    let lock_text = match std::fs::read_to_string(&lock) {
        Ok(text) => text,
        Err(err) => {
            return Verdict::Checks(vec![failed(
                source,
                format!("Cargo.lock could not be read: {err}"),
                "",
                started,
            )]);
        }
    };
    let direct = match direct_dependencies(&outcome.stdout, &lock_text) {
        Ok(direct) => direct,
        Err(reason) => return Verdict::Checks(vec![failed(source, reason, "", started)]),
    };
    let client = match reqwest::Client::builder()
        .timeout(INDEX_TIMEOUT)
        .user_agent(concat!("coding-runner/", env!("CARGO_PKG_VERSION")))
        .build()
    {
        Ok(client) => client,
        Err(err) => {
            return Verdict::Checks(vec![failed(
                source,
                format!("the crates.io client could not be built: {err}"),
                "",
                started,
            )]);
        }
    };
    let mut items = Vec::new();
    for (name, current) in direct {
        if Instant::now() >= deadline {
            return Verdict::TimedOut(
                "the job deadline was reached during the dependency lookup".to_owned(),
            );
        }
        if cancel.received().await {
            return Verdict::Cancelled(
                "the job was cancelled during the dependency lookup".to_owned(),
            );
        }
        match lookup(&client, &name, &current, deadline).await {
            Lookup::Latest(Some(latest)) => items.push(Finding {
                id: name.clone(),
                title: format!("{current} -> {latest}"),
                severity: None,
                path: None,
                line: None,
                package: Some(name),
                version: Some(current),
                latest_version: Some(latest),
                fixed_version: None,
            }),
            Lookup::Latest(None) => {}
            Lookup::Deadline => {
                return Verdict::TimedOut(
                    "the job deadline was reached during the dependency lookup".to_owned(),
                );
            }
            Lookup::Failed(reason) => {
                return Verdict::Checks(vec![failed(source, reason, "", started)]);
            }
        }
    }
    Verdict::Checks(vec![passed(source, items, started)])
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

/// Ask the sparse index for one package's newest non-yanked, non-prerelease release.
async fn lookup(client: &reqwest::Client, name: &str, current: &str, deadline: Instant) -> Lookup {
    let url = format!("{INDEX}/{}", index_path(name));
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

/// Parse `uv tree --outdated` stdout into one finding per outdated direct dependency.
///
/// `uv` prints a `name v<version>` line per package, with `(latest: v<version>)` on an outdated
/// one and `(group: dev)` on a dependency that comes from a dev/test group. Tree glyphs are
/// cosmetic; the version tokens are the data. A line that does not carry the `name v<version>`
/// head is not a tree line, so the whole output is refused rather than reported as current.
fn parse_uv_tree(stdout: &str) -> Result<Vec<Finding>, String> {
    let mut outdated: BTreeMap<String, Outdated> = BTreeMap::new();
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
            .or_insert_with(|| Outdated {
                dev,
                finding: Finding {
                    id: name.to_owned(),
                    title: format!("{current} -> {latest}"),
                    severity: None,
                    path: None,
                    line: None,
                    package: Some(name.to_owned()),
                    version: Some(current.to_owned()),
                    latest_version: Some(latest.to_owned()),
                    fixed_version: None,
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
            .map(|entry| entry.finding.clone()),
    );
    items.extend(
        outdated
            .values()
            .filter(|entry| entry.dev)
            .map(|entry| entry.finding.clone()),
    );
    Ok(items)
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
fn direct_dependencies(metadata: &str, lock: &str) -> Result<Vec<(String, String)>, String> {
    let value: Value = serde_json::from_str(metadata)
        .map_err(|err| format!("`cargo metadata` did not return JSON: {err}"))?;
    let packages = value
        .get("packages")
        .and_then(Value::as_array)
        .ok_or_else(|| "`cargo metadata` returned no packages".to_owned())?;
    let mut members: BTreeSet<String> = value
        .get("workspace_members")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|id| id.as_str())
        .filter_map(member_name)
        .collect();
    if members.is_empty() {
        // `--no-deps` returns only the workspace members, so their names are the member set when
        // the ids are absent or unreadable.
        members = packages
            .iter()
            .filter_map(|package| package.get("name").and_then(Value::as_str))
            .map(str::to_owned)
            .collect();
    }
    let mut names: BTreeSet<String> = BTreeSet::new();
    for package in packages {
        for dependency in package
            .get("dependencies")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            // `name` is the rename in Cargo.toml; `package` is the published crate name. The
            // lockfile and the crates.io index know the published name only.
            let Some(name) = dependency
                .get("package")
                .and_then(Value::as_str)
                .or_else(|| dependency.get("name").and_then(Value::as_str))
            else {
                continue;
            };
            if !members.contains(name) {
                names.insert(name.to_owned());
            }
        }
    }
    let locked = locked_versions(lock)?;
    let mut direct = Vec::with_capacity(names.len());
    for name in names {
        let Some(resolved) = locked.get(&name) else {
            return Err(format!("Cargo.lock has no resolved version for `{name}`"));
        };
        // A path or git dependency is not a crates.io release: there is no newer index version
        // to point at, so it is not an upgrade candidate.
        if !resolved.crates_io {
            continue;
        }
        direct.push((name, resolved.version.clone()));
    }
    Ok(direct)
}

/// The package name out of a `cargo metadata` package id (`path+file:///…#name@version`).
fn member_name(id: &str) -> Option<String> {
    let fragment = id.rsplit_once('#')?.1;
    Some(
        fragment
            .split_once('@')
            .map_or(fragment, |(name, _)| name)
            .to_owned(),
    )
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

/// One resolved version, and whether it came from crates.io.
struct ResolvedVersion {
    version: String,
    crates_io: bool,
}

/// The version `Cargo.lock` resolved for each package.
///
/// A name locked at several versions keeps the highest, so the report never claims a package is
/// current while one of its locked versions is not.
fn locked_versions(text: &str) -> Result<BTreeMap<String, ResolvedVersion>, String> {
    let lock: CargoLock =
        toml::from_str(text).map_err(|err| format!("Cargo.lock could not be read: {err}"))?;
    let mut versions: BTreeMap<String, Vec<(String, bool)>> = BTreeMap::new();
    for package in lock.package {
        let crates_io = package.source.as_deref().is_some_and(|source| {
            source.starts_with("registry+https://github.com/rust-lang/crates.io-index")
        });
        versions
            .entry(package.name)
            .or_default()
            .push((package.version, crates_io));
    }
    Ok(versions
        .into_iter()
        .map(|(name, versions)| {
            let highest = versions
                .into_iter()
                .max_by(
                    |(a, _), (b, _)| match (Version::parse(a), Version::parse(b)) {
                        (Ok(a), Ok(b)) => a.cmp(&b),
                        _ => a.cmp(b),
                    },
                )
                .unwrap_or_else(|| (String::new(), false));
            (
                name,
                ResolvedVersion {
                    version: highest.0,
                    crates_io: highest.1,
                },
            )
        })
        .collect())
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

    #[test]
    fn direct_dependencies_use_the_published_package_name() {
        // A renamed dependency: `name` is the local alias, `package` is the crates.io crate.
        let metadata = r#"{"packages":[{"name":"sample","version":"0.1.0",
            "dependencies":[{"name":"alias","package":"real-crate","kind":null}]}],
            "workspace_members":["path+file:///tmp/src#sample@0.1.0"]}"#;
        let lock = concat!(
            "version = 4\n\n[[package]]\nname = \"sample\"\nversion = \"0.1.0\"\n\n",
            "[[package]]\nname = \"real-crate\"\nversion = \"1.2.3\"\n",
            "source = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
        );
        let direct = direct_dependencies(metadata, lock).expect("parses");
        assert_eq!(direct, vec![("real-crate".to_owned(), "1.2.3".to_owned())]);
    }

    #[test]
    fn direct_dependencies_skip_path_and_git_sources() {
        let metadata = r#"{"packages":[{"name":"sample","version":"0.1.0",
            "dependencies":[
                {"name":"local","kind":null},
                {"name":"from-git","kind":null},
                {"name":"from-index","kind":null}]}],
            "workspace_members":["path+file:///tmp/src#sample@0.1.0"]}"#;
        let lock = concat!(
            "version = 4\n\n[[package]]\nname = \"sample\"\nversion = \"0.1.0\"\n\n",
            "[[package]]\nname = \"local\"\nversion = \"0.1.0\"\n\n",
            "[[package]]\nname = \"from-git\"\nversion = \"2.0.0\"\n",
            "source = \"git+https://example.invalid/repo?rev=abc\"\n\n",
            "[[package]]\nname = \"from-index\"\nversion = \"3.0.0\"\n",
            "source = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
        );
        let direct = direct_dependencies(metadata, lock).expect("parses");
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
}
