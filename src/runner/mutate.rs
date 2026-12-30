//! The mutating kinds (`format`, `lock`): run a fixed, non-verdict command inside the Pod and
//! return the files whose bytes changed as gzip+base64, ready to apply to a workspace.
//!
//! Both kinds are the missing half of the agent loop: the check plans run `cargo fmt --check`,
//! `--locked` builds and `uv lock --check`, so a tree with an unformatted file or a stale lockfile
//! fails before any test runs. Without these kinds an agent with no shell could edit code and a
//! manifest but never make the gate green again.
//!
//! The tree is snapshotted (path → sha256, size) before the command and after it; only files whose
//! bytes differ are returned. The caller applies them through `POST /api/workspaces/apply` — the
//! job itself mutates nothing outside its Pod. Small results travel inline in the result line;
//! larger results are uploaded to the job artifact transport (`POST /api/jobs/files/upload`) and
//! paged back through `POST /api/jobs/files`, so a partial file is never returned and the NDJSON
//! result line stays bounded.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use crate::domain::{JobOptions, PathOptions, ResultFiles, UpgradeMode};
use crate::runner::PYTHON_INSTALL_DIR;
use crate::runner::exec::{Cancellation, ChildCtx, Mode, Stop, run_child};
use crate::runner::result::{
    ChangedFile, Check, CheckStatus, FilesArtifact, Finding, Findings, IgnoredChanges, IgnoredPath,
    RunnerResult, Status,
};
use crate::runner::security::Tools;
use crate::runner::spec::FilesUpload;
use crate::runner::upgrade::{
    Ecosystem as UpgradeEcosystem, GoOutdated, JsOutdated, LookupStop, NamedUpgrade, OutdatedCrate,
    OutdatedPackage, PackageChange, PackageResult, PythonOutdated, RustOutdated, already_newest,
    js_update_steps, latest_crate_results, locked_direct, named_upgrade, package_results,
};
use crate::runner::{CBuild, JsManager, c_source_files, detect_c_build, detect_js_manager};

/// The check name a `format` or `lock` job reports.
const FORMAT_CHECK: &str = "format";
const LOCK_CHECK: &str = "lock";
/// The most compressed+encoded bytes kept inline in the result line. Leaves room inside
/// `RESULT_LINE_BUDGET` (192 KiB) for the checks and the rest of the document; larger results
/// use the artifact transport.
pub const MAX_FILES_RESULT_BYTES: usize = 96 * 1024;
/// The most changed files kept inline in the result line; larger results use the artifact
/// transport.
pub const MAX_CHANGED_FILES: usize = 64;
/// The most stderr text a failed check carries.
const MAX_TAIL: usize = 2048;
/// Skipped places named in `ignored_changes.paths`.
const MAX_IGNORED_PATHS: usize = 50;
/// How long one artifact upload may take.
const ARTIFACT_UPLOAD_TIMEOUT: Duration = Duration::from_secs(60);

/// Directories never snapshotted or returned: build output, environments and VCS metadata.
const SKIP_DIRS: &[&str] = &[
    ".git",
    ".venv",
    ".coding-build",
    "target",
    "node_modules",
    "__pycache__",
    "dist",
    "build",
    "bin",
    "obj",
    ".gradle",
];

/// What running one mutating unit produced.
pub enum Outcome {
    /// The command ran: its checks and any changed files.
    Changed {
        checks: Vec<Check>,
        files: Vec<ChangedFile>,
        summary: String,
        status: Status,
    },
    /// The tree is not one this kind can handle (no manifest marker).
    Unsupported(String),
    /// The job deadline was reached.
    TimedOut(String),
    /// SIGTERM arrived (the Pod is being deleted).
    Cancelled(String),
}

/// The changed files of one mutating job, transported either inline or through the artifact
/// channel.
pub struct FinalFiles {
    /// Inline files, empty when the artifact transport was used.
    pub files: Vec<ChangedFile>,
    /// The artifact manifest when the files were uploaded server-side.
    pub artifact: Option<FilesArtifact>,
}

/// Compile the caller's path filters for a mutating job.
struct PathSelection {
    prefix: Option<String>,
    globs: crate::workspace::PathFilter,
}

impl PathSelection {
    fn compile(paths: Option<&PathOptions>) -> Result<Self, String> {
        let Some(paths) = paths else {
            let globs = crate::workspace::PathFilter::for_delivery(&[], &[])
                .map_err(|error| format!("path filter: {error}"))?;
            return Ok(Self {
                prefix: None,
                globs,
            });
        };
        let prefix = paths
            .prefix
            .as_deref()
            .map(|prefix| prefix.trim_end_matches('/'))
            .filter(|prefix| !prefix.is_empty())
            .map(str::to_owned);
        let globs = crate::workspace::PathFilter::for_delivery(&paths.include, &paths.exclude)
            .map_err(|error| format!("path filter: {error}"))?;
        Ok(Self { prefix, globs })
    }

    fn matches(&self, path: &str) -> bool {
        if let Some(prefix) = &self.prefix
            && !(path == prefix || path.starts_with(&format!("{prefix}/")))
        {
            return false;
        }
        self.globs.matches(path)
    }
}

/// Prefix a changed-file path with its source root, so result paths are workspace-relative.
fn effective_path(root: Option<&str>, path: &str) -> String {
    match root.filter(|root| !root.is_empty()) {
        Some(root) => format!("{root}/{path}"),
        None => path.to_owned(),
    }
}

/// Transport changed files according to the caller's option: small results stay inline, larger
/// results are uploaded and represented by a bounded manifest.
///
/// # Errors
///
/// A `String` when the files exceed the inline budget and there is no upload capability, when the
/// artifact is over the byte cap, or when the upload fails.
pub async fn finalize_files(
    mut files: Vec<ChangedFile>,
    requested: Option<ResultFiles>,
    upload: Option<&FilesUpload>,
) -> Result<FinalFiles, String> {
    files.sort_by(|left, right| left.path.cmp(&right.path));
    let encoded_bytes = files.iter().map(|file| file.data.len()).sum::<usize>();
    let fits_inline = files.len() <= MAX_CHANGED_FILES && encoded_bytes <= MAX_FILES_RESULT_BYTES;
    let force_artifact = requested == Some(ResultFiles::Artifact);
    if files.is_empty() || (!force_artifact && fits_inline) {
        return Ok(FinalFiles {
            files,
            artifact: None,
        });
    }
    if encoded_bytes > crate::domain::MAX_ARTIFACT_BYTES {
        return Err(format!(
            "the changed files encode to {encoded_bytes} bytes, over the {}-byte artifact cap",
            crate::domain::MAX_ARTIFACT_BYTES
        ));
    }
    let Some(upload) = upload else {
        return Err(format!(
            "the command changed {} file(s) ({encoded_bytes} encoded bytes), which does not fit \
             the inline result line, and this job has no artifact upload configured",
            files.len()
        ));
    };
    upload_artifact(upload, &files).await?;
    let total_bytes = files.iter().map(|file| file.size).sum::<u64>();
    let sha256 = crate::change_set::digest(
        files
            .iter()
            .map(|file| (file.path.as_str(), file.sha256.as_str(), file.size)),
    );
    Ok(FinalFiles {
        files: Vec::new(),
        artifact: Some(FilesArtifact {
            count: files.len(),
            total_bytes,
            sha256,
        }),
    })
}

async fn upload_artifact(upload: &FilesUpload, files: &[ChangedFile]) -> Result<(), String> {
    let client = reqwest::Client::builder()
        .timeout(ARTIFACT_UPLOAD_TIMEOUT)
        .user_agent(concat!("coding-runner/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|err| format!("the artifact upload client could not be built: {err}"))?;
    let response = client
        .post(&upload.url)
        .header("x-files-token", &upload.token)
        .json(&json!({ "files": files }))
        .send()
        .await
        .map_err(|err| format!("the changed files could not be uploaded: {err}"))?;
    let status = response.status();
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        let tail: String = body.chars().take(512).collect();
        return Err(format!(
            "the changed files upload answered {status}: {tail}"
        ));
    }
    Ok(())
}

/// Run one `format` or `lock` unit against one materialised tree.
// reason: one linear flow — command, stop class, snapshot diff, changed-file encoding.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
#[must_use]
pub async fn run_unit(
    tools: &Tools,
    kind: crate::domain::JobKind,
    dir: &Path,
    source: Option<&str>,
    root: Option<&str>,
    options: &JobOptions,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Outcome {
    let Some(ecosystem) = detect_ecosystem(dir) else {
        return Outcome::Unsupported(format!(
            "kind {} has no command for this tree: detected {}",
            kind.as_str(),
            describe_tree(dir)
        ));
    };
    let (check_name, program, args, env): (
        &str,
        &str,
        Vec<String>,
        Vec<(&'static str, &'static str)>,
    ) = match (kind, ecosystem) {
        (crate::domain::JobKind::Format, MutateEcosystem::Rust) => (
            FORMAT_CHECK,
            tools.cargo,
            vec!["fmt".to_owned()],
            Vec::new(),
        ),
        (crate::domain::JobKind::Format, MutateEcosystem::Python) => (
            FORMAT_CHECK,
            // The baked ruff tool runs directly: it needs no project environment, no
            // `uv.lock`, and no network, so a lockless tree formats deterministically.
            tools.ruff,
            ["format", "--config", "extend-exclude=['*.md']", "."]
                .iter()
                .map(|arg| (*arg).to_owned())
                .collect(),
            python_env(),
        ),
        (crate::domain::JobKind::Format, MutateEcosystem::Js(manager)) => {
            if crate::runner::js_has_script(dir, "format") {
                (
                    FORMAT_CHECK,
                    tools.program(manager.as_str()),
                    vec!["run".to_owned(), "format".to_owned()],
                    js_env(),
                )
            } else {
                (
                    FORMAT_CHECK,
                    tools.prettier,
                    vec!["--write".to_owned(), ".".to_owned()],
                    js_env(),
                )
            }
        }
        (crate::domain::JobKind::Format, MutateEcosystem::Go) => (
            FORMAT_CHECK,
            tools.gofmt,
            vec!["-w".to_owned(), ".".to_owned()],
            go_env(),
        ),
        (crate::domain::JobKind::Format, MutateEcosystem::C(_)) => {
            let mut args = vec![
                "-i".to_owned(),
                "--style=file".to_owned(),
                "--fallback-style=LLVM".to_owned(),
            ];
            args.extend(c_source_files(dir));
            (FORMAT_CHECK, tools.clang_format, args, c_env())
        }
        (crate::domain::JobKind::Format, MutateEcosystem::Java) => {
            let mut args = vec!["--replace".to_owned()];
            args.extend(crate::runner::java_source_files(dir));
            (FORMAT_CHECK, tools.google_java_format, args, java_env())
        }
        (crate::domain::JobKind::Format, MutateEcosystem::CSharp) => (
            FORMAT_CHECK,
            tools.dotnet,
            vec!["format".to_owned()],
            csharp_env(),
        ),
        (crate::domain::JobKind::Lock, MutateEcosystem::Rust) => (
            LOCK_CHECK,
            tools.cargo,
            // `cargo update` reconciles Cargo.lock with the manifests within their
            // constraints; its output is small (Mode::Capture buffers stdout, and
            // `cargo metadata` prints a multi-megabyte JSON document for a large workspace).
            vec!["update".to_owned()],
            Vec::new(),
        ),
        (crate::domain::JobKind::Lock, MutateEcosystem::Python) => {
            let manager = crate::runner::security::python_manager(dir);
            if manager != "uv" {
                return Outcome::Unsupported(format!(
                    "kind lock is not applicable to {manager} projects: only uv.lock is resolved \
                     by this runner (run `{manager} lock` in the workspace)"
                ));
            }
            (LOCK_CHECK, tools.uv, vec!["lock".to_owned()], python_env())
        }
        (crate::domain::JobKind::Lock, MutateEcosystem::Js(manager)) => (
            LOCK_CHECK,
            tools.program(manager.as_str()),
            vec!["install".to_owned()],
            js_env(),
        ),
        (crate::domain::JobKind::Lock, MutateEcosystem::Go) => (
            LOCK_CHECK,
            tools.go,
            vec!["mod".to_owned(), "tidy".to_owned()],
            go_env(),
        ),
        (crate::domain::JobKind::Lock, MutateEcosystem::C(_)) => {
            return Outcome::Unsupported(
                "kind lock is not applicable to C/C++ trees: there is no lockfile to resolve"
                    .to_owned(),
            );
        }
        (crate::domain::JobKind::Lock, MutateEcosystem::Java) => {
            return Outcome::Unsupported(
                "kind lock is not applicable to Java trees: Maven and Gradle resolve dependencies \
                 during the build, with no lockfile mutation this kind can return"
                    .to_owned(),
            );
        }
        (crate::domain::JobKind::Lock, MutateEcosystem::CSharp) => {
            return Outcome::Unsupported(
                "kind lock is not applicable to C# trees: dotnet restore resolves the lockfile \
                 graph, with no bounded lock mutation command this kind can return"
                    .to_owned(),
            );
        }
        _ => {
            return Outcome::Unsupported(format!("kind {} is not a mutating kind", kind.as_str()));
        }
    };
    let selection = match PathSelection::compile(options.paths.as_ref()) {
        Ok(selection) => selection,
        Err(reason) => return failed_outcome(source, check_name, reason, Instant::now()),
    };

    let before = snapshot(dir);
    let started = Instant::now();
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let outcome = match run_child(
        Mode::Capture,
        program,
        &arg_refs,
        &ChildCtx {
            dir,
            target_dir,
            env: &env,
            no_cache: false,
        },
        deadline,
        cancel,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(err) => {
            return Outcome::Changed {
                checks: vec![failed(
                    source,
                    check_name,
                    format!("`{program} {}` could not start: {err}", args.join(" ")),
                    "",
                    started,
                )],
                files: Vec::new(),
                summary: format!("the {check_name} command could not start"),
                status: Status::Failed,
            };
        }
    };
    match outcome.stop {
        Stop::TimedOut => {
            return Outcome::TimedOut(format!("the job deadline was reached during {check_name}"));
        }
        Stop::Cancelled => {
            return Outcome::Cancelled(format!("the job was cancelled during {check_name}"));
        }
        Stop::Exited { .. } => {}
    }
    if !matches!(outcome.stop, Stop::Exited { code: Some(0), .. }) {
        return Outcome::Changed {
            checks: vec![failed(
                source,
                check_name,
                format!(
                    "`{program} {}` exited {}: {}",
                    args.join(" "),
                    exit_text(outcome.stop),
                    first_line(&outcome.stderr)
                ),
                &outcome.stderr,
                started,
            )],
            files: Vec::new(),
            summary: format!("the {check_name} command failed"),
            status: Status::Failed,
        };
    }

    let after = snapshot(dir);
    let files = match collect_changed(dir, &before, &after, root, &selection) {
        Ok(files) => files,
        Err(reason) => return failed_outcome(source, check_name, reason, started),
    };

    let count = files.len();
    let summary = match source {
        Some(name) => format!("{count} file(s) changed by {check_name} in source {name:?}"),
        None => format!("{count} file(s) changed by {check_name}"),
    };
    Outcome::Changed {
        checks: vec![Check {
            source: source.map(str::to_owned),
            name: check_name.to_owned(),
            status: CheckStatus::Passed,
            exit_code: Some(0),
            signal: None,
            duration_ms: elapsed_millis(started),
            output_tail: None,
            findings: None,
            reason: None,
        }],
        files,
        summary,
        status: Status::Succeeded,
    }
}

/// A failed mutating job: one failed check, no files, the verdict `failed`.
fn failed_outcome(source: Option<&str>, name: &str, reason: String, started: Instant) -> Outcome {
    Outcome::Changed {
        checks: vec![failed(source, name, reason, "", started)],
        files: Vec::new(),
        summary: format!("the {name} job failed"),
        status: Status::Failed,
    }
}

/// Encode the files whose bytes changed between two snapshots as gzip+base64, applying the
/// caller's path filters. A deletion is an error here (only a `command` job may remove files); the
/// count/byte limits are transport thresholds handled by [`finalize_files`], not failures here.
fn collect_changed(
    dir: &Path,
    before: &BTreeMap<String, (String, u64)>,
    after: &BTreeMap<String, (String, u64)>,
    root: Option<&str>,
    selection: &PathSelection,
) -> Result<Vec<ChangedFile>, String> {
    let (changed, deleted) = diff_snapshots(before, after);
    if !deleted.is_empty() {
        return Err(format!(
            "the command removed {} file(s) ({}): a mutating job may not delete files",
            deleted.len(),
            deleted.join(", ")
        ));
    }
    encode_changed(dir, &changed, root, selection)
}

/// Encode `changed` as gzip+base64 result files.
fn encode_changed(
    dir: &Path,
    changed: &BTreeMap<String, (String, u64)>,
    root: Option<&str>,
    selection: &PathSelection,
) -> Result<Vec<ChangedFile>, String> {
    let mut files = Vec::new();
    let mut encoded_total = 0usize;
    for (path, (sha, size)) in changed {
        let target = effective_path(root, path);
        if !selection.matches(&target) {
            continue;
        }
        let bytes = std::fs::read(dir.join(path))
            .map_err(|err| format!("could not read changed file {path}: {err}"))?;
        let data = encode_gzip_base64(&bytes);
        encoded_total = encoded_total.saturating_add(data.len());
        if encoded_total > crate::domain::MAX_ARTIFACT_BYTES {
            return Err(format!(
                "the changed files encode to {encoded_total} bytes, over the {}-byte artifact cap",
                crate::domain::MAX_ARTIFACT_BYTES
            ));
        }
        files.push(ChangedFile {
            path: target,
            sha256: sha.clone(),
            size: *size,
            encoding: "gzip+base64",
            data,
        });
    }
    Ok(files)
}

/// Collect all changed files and all removed files of a mutating command (no path filter, no
/// root prefix).
///
/// # Errors
///
/// The size cap of [`collect_changed`], too many removals, or a path that vanished from the
/// snapshot without being removed (it became a link, or cannot be read).
pub(crate) fn collect_changed_command(
    dir: &Path,
    before: &BTreeMap<String, (String, u64)>,
    after: &BTreeMap<String, (String, u64)>,
) -> Result<(Vec<ChangedFile>, Vec<String>), String> {
    let selection = PathSelection::compile(None)?;
    let (changed, deleted) = diff_snapshots(before, after);
    let path_bytes: usize = deleted.iter().map(String::len).sum();
    if deleted.len() > crate::change_set::MAX_DELETED
        || path_bytes > crate::change_set::MAX_DELETED_BYTES
    {
        return Err(format!(
            "the command removed {} file(s) ({path_bytes} path bytes), over the cap of {} files \
             and {} path bytes",
            deleted.len(),
            crate::change_set::MAX_DELETED,
            crate::change_set::MAX_DELETED_BYTES
        ));
    }
    for path in &deleted {
        // A snapshot leaves out links and unreadable files: only a path that is really gone, or
        // is a directory now, was removed.
        let gone = match std::fs::symlink_metadata(dir.join(path)) {
            Ok(meta) => meta.is_dir(),
            Err(error) => matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ),
        };
        if !gone {
            return Err(format!(
                "{path} is no longer a readable regular file; that change cannot be returned"
            ));
        }
    }
    Ok((encode_changed(dir, &changed, None, &selection)?, deleted))
}

/// The entries [`snapshot`] leaves out: `path → (skipped directory or link, fingerprint)`. Files
/// are told apart by size and modification time, because a build directory is too large to hash.
pub(crate) fn ignored_snapshot(dir: &Path) -> BTreeMap<String, (String, String)> {
    let mut out = BTreeMap::new();
    walk_ignored(dir, dir, None, &mut out);
    out
}

fn walk_ignored(
    root: &Path,
    dir: &Path,
    skipped: Option<&str>,
    out: &mut BTreeMap<String, (String, String)>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let (Ok(file_type), path) = (entry.file_type(), entry.path()) else {
            continue;
        };
        let Some(key) = path.strip_prefix(root).ok().and_then(Path::to_str) else {
            continue;
        };
        if file_type.is_dir() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            // Git's own state and this runner's build directory are not part of the tree.
            if matches!(name.as_ref(), ".git" | ".coding-build") {
                continue;
            }
            let starts = skipped.is_none() && SKIP_DIRS.contains(&name.as_ref());
            let skipped = if starts { Some(key) } else { skipped };
            walk_ignored(root, &path, skipped, out);
        } else if file_type.is_symlink() {
            let target = std::fs::read_link(&path).unwrap_or_default();
            out.insert(
                key.to_owned(),
                (
                    skipped.unwrap_or(key).to_owned(),
                    format!("-> {}", target.display()),
                ),
            );
        } else if let Some(skipped) = skipped {
            let fingerprint = entry.metadata().map_or_else(
                |_| String::new(),
                |meta| format!("{} {:?}", meta.len(), meta.modified().ok()),
            );
            out.insert(key.to_owned(), (skipped.to_owned(), fingerprint));
        }
    }
}

/// Count in `places` (skipped directory or link → entries) what changed between two
/// [`ignored_snapshot`]s. `root` prefixes the paths as [`effective_path`] does.
pub(crate) fn count_ignored(
    before: &BTreeMap<String, (String, String)>,
    after: &BTreeMap<String, (String, String)>,
    root: Option<&str>,
    places: &mut BTreeMap<String, usize>,
) {
    let written = after
        .iter()
        .filter(|(path, entry)| before.get(*path) != Some(*entry));
    let removed = before.iter().filter(|(path, _)| !after.contains_key(*path));
    for (_, (place, _)) in written.chain(removed) {
        *places.entry(effective_path(root, place)).or_default() += 1;
    }
}

/// Record the counted changes in the job result, and say so in its summary.
pub(crate) fn note_ignored(result: &mut RunnerResult, places: BTreeMap<String, usize>) {
    let count: usize = places.values().sum();
    if count == 0 {
        return;
    }
    let mut paths: Vec<IgnoredPath> = places
        .into_iter()
        .map(|(path, count)| IgnoredPath { path, count })
        .collect();
    paths.sort_by(|left, right| (right.count, &left.path).cmp(&(left.count, &right.path)));
    paths.truncate(MAX_IGNORED_PATHS);
    let names: Vec<&str> = paths
        .iter()
        .take(3)
        .map(|place| place.path.as_str())
        .collect();
    result.summary = format!(
        "{}; {count} change(s) in skipped paths ({}) are not returned",
        result.summary,
        names.join(", ")
    );
    result.ignored_changes = Some(IgnoredChanges { count, paths });
}

/// One upgrade run: the tool to spawn, the argv of each step, and the environment they need.
struct UpgradePlan<'a> {
    program: &'a str,
    steps: Vec<Vec<String>>,
    env: Vec<(&'static str, &'static str)>,
}

/// The in-range update commands. `--` ends the options wherever the tool supports it, so a package
/// can never be read as a flag; cargo and uv take the name as an option value, which they refuse
/// when it starts with `-`.
fn upgrade_plan<'a>(
    tools: &'a Tools,
    ecosystem: UpgradeEcosystem,
    dir: &Path,
    packages: &[String],
) -> Result<UpgradePlan<'a>, String> {
    let argv = |args: &[&str]| args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
    Ok(match ecosystem {
        UpgradeEcosystem::Rust => {
            // One command: a first `cargo update` can drop the version a second one names.
            let mut step = argv(&["update"]);
            for spec in packages {
                step.extend(["-p".to_owned(), spec.clone()]);
            }
            UpgradePlan {
                program: tools.cargo,
                steps: vec![step],
                env: Vec::new(),
            }
        }
        UpgradeEcosystem::Python => UpgradePlan {
            program: tools.uv,
            steps: if packages.is_empty() {
                vec![argv(&["lock", "--upgrade"])]
            } else {
                packages
                    .iter()
                    .map(|package| argv(&["lock", "--upgrade-package", package]))
                    .collect()
            },
            env: python_env(),
        },
        UpgradeEcosystem::Js(manager) => UpgradePlan {
            program: tools.program(manager.as_str()),
            steps: js_update_steps(manager, dir, packages)?,
            env: js_env(),
        },
        UpgradeEcosystem::Go => {
            let mut steps = if packages.is_empty() {
                vec![argv(&["get", "-u", "./..."])]
            } else {
                packages
                    .iter()
                    .map(|package| argv(&["get", "-u", "--", package]))
                    .collect()
            };
            steps.push(argv(&["mod", "tidy"]));
            UpgradePlan {
                program: tools.go,
                steps,
                env: go_env(),
            }
        }
    })
}

/// A failed step of an upgrade command sequence.
enum StepFailure {
    TimedOut(String),
    Cancelled(String),
    Failed { reason: String, tail: String },
}

/// Run each argv step in order with the same program and environment; stop at the first failed,
/// timed-out or cancelled step.
async fn run_command_steps<S: AsRef<str>>(
    program: &str,
    steps: &[Vec<S>],
    env: &[(&'static str, &'static str)],
    dir: &Path,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Result<(), StepFailure> {
    for step in steps {
        let mut arg_refs: Vec<&str> = Vec::with_capacity(step.len());
        for arg in step {
            arg_refs.push(arg.as_ref());
        }
        let outcome = match run_child(
            Mode::Capture,
            program,
            &arg_refs,
            &ChildCtx {
                dir,
                target_dir,
                env,
                no_cache: false,
            },
            deadline,
            cancel,
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(err) => {
                return Err(StepFailure::Failed {
                    reason: format!("`{program} {}` could not start: {err}", arg_refs.join(" ")),
                    tail: String::new(),
                });
            }
        };
        match outcome.stop {
            Stop::TimedOut => {
                return Err(StepFailure::TimedOut(
                    "the job deadline was reached during the dependency upgrade".to_owned(),
                ));
            }
            Stop::Cancelled => {
                return Err(StepFailure::Cancelled(
                    "the job was cancelled during the dependency upgrade".to_owned(),
                ));
            }
            Stop::Exited { .. } => {}
        }
        if !matches!(outcome.stop, Stop::Exited { code: Some(0), .. }) {
            return Err(StepFailure::Failed {
                reason: format!(
                    "`{program} {}` exited {}: {}",
                    arg_refs.join(" "),
                    exit_text(outcome.stop),
                    first_line(&outcome.stderr)
                ),
                tail: outcome.stderr,
            });
        }
    }
    Ok(())
}

/// Map a failed command step to the job outcome.
fn step_failure_outcome(source: Option<&str>, started: Instant, failure: StepFailure) -> Outcome {
    match failure {
        StepFailure::TimedOut(summary) => Outcome::TimedOut(summary),
        StepFailure::Cancelled(summary) => Outcome::Cancelled(summary),
        StepFailure::Failed { reason, tail } => Outcome::Changed {
            checks: vec![failed(source, "upgrade", reason, &tail, started)],
            files: Vec::new(),
            summary: "the upgrade command failed".to_owned(),
            status: Status::Failed,
        },
    }
}

/// Map a failed outdated lookup to the job outcome.
fn lookup_failure_outcome(
    source: Option<&str>,
    started: Instant,
    reason: String,
    tail: &str,
) -> Outcome {
    Outcome::Changed {
        checks: vec![failed(source, "upgrade", reason, tail, started)],
        files: Vec::new(),
        summary: "the upgrade lookup failed".to_owned(),
        status: Status::Failed,
    }
}

/// Map a stopped lookup or check to the job outcome.
fn lookup_stop_outcome(source: Option<&str>, started: Instant, stop: LookupStop) -> Outcome {
    match stop {
        LookupStop::TimedOut(summary) => Outcome::TimedOut(summary),
        LookupStop::Cancelled(summary) => Outcome::Cancelled(summary),
        LookupStop::Failed { reason, tail } => {
            lookup_failure_outcome(source, started, reason, &tail)
        }
    }
}

/// Snapshot the changed files after an upgrade flow and build the succeeded outcome.
fn finish_upgrade_outcome(
    source: Option<&str>,
    dir: &Path,
    before: &BTreeMap<String, (String, u64)>,
    root: Option<&str>,
    selection: &PathSelection,
    started: Instant,
    findings: Option<Vec<Finding>>,
) -> Outcome {
    let after = snapshot(dir);
    let files = match collect_changed(dir, before, &after, root, selection) {
        Ok(files) => files,
        Err(reason) => return failed_outcome(source, "upgrade", reason, started),
    };
    let count = files.len();
    let (summary, check_findings) = findings.map_or_else(
        || {
            let summary = match source {
                Some(name) => format!("{count} file(s) changed by upgrade in source {name:?}"),
                None => format!("{count} file(s) changed by upgrade"),
            };
            (summary, None)
        },
        |items| {
            let outdated_count = items.len();
            let summary = match source {
                Some(name) => format!(
                    "{count} file(s) changed by upgrade in source {name:?}; {outdated_count} \
                     outdated dependencies"
                ),
                None => format!(
                    "{count} file(s) changed by upgrade; {outdated_count} outdated dependencies"
                ),
            };
            (summary, Some(Findings::bounded(items)))
        },
    );
    Outcome::Changed {
        checks: vec![Check {
            source: source.map(str::to_owned),
            name: "upgrade".to_owned(),
            status: CheckStatus::Passed,
            exit_code: Some(0),
            signal: None,
            duration_ms: elapsed_millis(started),
            output_tail: None,
            findings: check_findings,
            reason: None,
        }],
        files,
        summary,
        status: Status::Succeeded,
    }
}

/// Add what became of each package to a finished upgrade. One failed package fails the job, and
/// then no files are returned. A named request also gets one check per package, `upgrade <name>`,
/// whose reason starts with `bumped:` or `no_change:` when it passed.
fn report_packages(
    outcome: Outcome,
    source: Option<&str>,
    started: Instant,
    named: &NamedUpgrade,
    results: &[PackageResult],
) -> Outcome {
    let (mut checks, mut files, mut summary, mut status) = match outcome {
        Outcome::Changed {
            checks,
            files,
            summary,
            status,
        } => (checks, files, summary, status),
        stopped => return stopped,
    };
    let failures: Vec<&str> = results
        .iter()
        .filter_map(|result| match &result.change {
            PackageChange::Failed(reason) => Some(reason.as_str()),
            _ => None,
        })
        .collect();
    if !failures.is_empty() {
        let reason = format!("{}; nothing was upgraded", failures.join("; "));
        checks = vec![failed(source, "upgrade", reason, "", started)];
        files = Vec::new();
        "the upgrade failed".clone_into(&mut summary);
        status = Status::Failed;
    }
    if named.names.is_empty() && named.refused.is_empty() {
        return Outcome::Changed {
            checks,
            files,
            summary,
            status,
        };
    }
    let returned = status == Status::Succeeded;
    let check = |name: &str, status: CheckStatus, reason: String| Check {
        source: source.map(str::to_owned),
        name: format!("upgrade {name}"),
        status,
        exit_code: None,
        signal: None,
        duration_ms: elapsed_millis(started),
        output_tail: None,
        findings: None,
        reason: Some(reason),
    };
    let mut unchanged = Vec::new();
    for result in results {
        let name = result.name.as_str();
        checks.push(match &result.change {
            PackageChange::Bumped { from, to } if returned => {
                check(name, CheckStatus::Passed, format!("bumped: {from} -> {to}"))
            }
            PackageChange::Bumped { from, to } => check(
                name,
                CheckStatus::Unavailable,
                format!("not returned, because the upgrade failed: {from} -> {to}"),
            ),
            PackageChange::NoChange { current, reason } => {
                unchanged.push(format!("{name} {current}"));
                check(
                    name,
                    CheckStatus::Passed,
                    format!("no_change: `{name}` stays at {current}: {reason}"),
                )
            }
            PackageChange::Failed(reason) => check(name, CheckStatus::Failed, reason.clone()),
        });
    }
    for name in &named.names {
        if !results.iter().any(|result| result.name == *name) {
            checks.push(check(
                name,
                CheckStatus::Unavailable,
                "not upgraded, because the upgrade failed".to_owned(),
            ));
        }
    }
    if returned && !unchanged.is_empty() {
        summary = format!("{summary}; no_change: {}", unchanged.join(", "));
    }
    Outcome::Changed {
        checks,
        files,
        summary,
        status,
    }
}

/// Whether the tree carries a JavaScript lockfile the runner image has a manager for.
fn js_has_supported_lockfile(dir: &Path) -> bool {
    [
        "package-lock.json",
        "npm-shrinkwrap.json",
        "pnpm-lock.yaml",
        "bun.lock",
        "bun.lockb",
    ]
    .iter()
    .any(|name| dir.join(name).is_file())
}

/// The ecosystem a `dependency_upgrade` apply without an explicit one works on, or why this tree
/// has none.
fn detect_upgrade_ecosystem(dir: &Path) -> Result<UpgradeEcosystem, String> {
    let Some(ecosystem) = detect_ecosystem(dir) else {
        return Err(format!(
            "dependency_upgrade has no command for this tree: detected {}",
            describe_tree(dir)
        ));
    };
    Ok(match ecosystem {
        MutateEcosystem::Rust => UpgradeEcosystem::Rust,
        MutateEcosystem::Python => {
            let manager = crate::runner::security::python_manager(dir);
            if manager != "uv" {
                return Err(format!(
                    "dependency_upgrade apply has no command for {manager} projects: Python \
                     dependency_upgrade supports uv.lock projects only"
                ));
            }
            UpgradeEcosystem::Python
        }
        MutateEcosystem::Js(manager) => {
            if !js_has_supported_lockfile(dir) {
                if dir.join("yarn.lock").is_file() {
                    return Err(
                        "dependency_upgrade has no command for Yarn projects: yarn is not \
                         installed in the runner image (only npm, pnpm and bun are available)"
                            .to_owned(),
                    );
                }
                return Err(
                    "dependency_upgrade needs a resolved package-lock.json, pnpm-lock.yaml or \
                     bun.lock for JavaScript/TypeScript trees"
                        .to_owned(),
                );
            }
            UpgradeEcosystem::Js(manager)
        }
        MutateEcosystem::Go => UpgradeEcosystem::Go,
        MutateEcosystem::C(_) => {
            return Err(
                "dependency_upgrade is not supported for C/C++ trees: the runner image has no \
                 package manager or lockfile for C/C++"
                    .to_owned(),
            );
        }
        MutateEcosystem::Java => {
            return Err(
                "dependency_upgrade is not supported for Java trees: the runner image has Maven \
                 3.9.9 and Gradle 8.10.2 but no allowlisted outdated/update task"
                    .to_owned(),
            );
        }
        MutateEcosystem::CSharp => {
            return Err(
                "dependency_upgrade is not supported for C# trees: the runner image has .NET SDK \
                 8.0.404 and no allowlisted outdated/package-update command"
                    .to_owned(),
            );
        }
    })
}

/// Apply `dependency_upgrade` with `apply: true`: run the ecosystem's update command within the
/// manifest's constraints (or for the named packages only) and return the changed lockfile(s)
/// through the same gzip+base64 channel as `format`/`lock`. With `mode: latest`, every outdated
/// direct dependency is moved to its newest stable release: manifest version constraints are
/// rewritten, the lockfile is refreshed, and the outdated list is reported as check findings
/// beside the changed files. Supported ecosystems: Rust (`Cargo.lock`), Python (`uv.lock`),
/// JavaScript/TypeScript (`npm`/`pnpm`/`bun` lockfiles) and Go (`go.mod`); C/C++, Java and C#
/// answer `unsupported`. With `requested`, only that ecosystem is upgraded or the unit is
/// `unsupported`.
// reason: one linear flow — commands, stop class, snapshot diff, changed-file encoding.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
#[must_use]
pub async fn run_upgrade(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    packages: &[String],
    mode: UpgradeMode,
    requested: Option<crate::domain::UpgradeEcosystem>,
    root: Option<&str>,
    options: &JobOptions,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Outcome {
    let resolved = match requested {
        Some(target) => UpgradeEcosystem::requested(dir, target),
        None => detect_upgrade_ecosystem(dir),
    };
    let upgrade_ecosystem = match resolved {
        Ok(ecosystem) => ecosystem,
        Err(reason) => return Outcome::Unsupported(reason),
    };
    let started = Instant::now();
    let named = match named_upgrade(
        tools,
        upgrade_ecosystem,
        dir,
        target_dir,
        deadline,
        cancel,
        packages,
    )
    .await
    {
        Ok(named) => named,
        Err(stop) => return lookup_stop_outcome(source, started, stop),
    };
    if !named.refused.is_empty() {
        let refused = failed_outcome(source, "upgrade", String::new(), started);
        return report_packages(refused, source, started, &named, &named.refused);
    }
    let mut results = Vec::new();
    let outcome = match (mode, upgrade_ecosystem) {
        (UpgradeMode::InRange, _) => {
            run_in_range_upgrade(
                tools,
                upgrade_ecosystem,
                dir,
                source,
                &named,
                root,
                options,
                target_dir,
                deadline,
                cancel,
                &mut results,
            )
            .await
        }
        (UpgradeMode::Latest, UpgradeEcosystem::Rust) => {
            run_latest_rust_upgrade(
                tools,
                dir,
                source,
                &named,
                root,
                options,
                target_dir,
                deadline,
                cancel,
                &mut results,
            )
            .await
        }
        (UpgradeMode::Latest, UpgradeEcosystem::Python) => {
            run_latest_python_upgrade(
                tools,
                dir,
                source,
                &named,
                root,
                options,
                target_dir,
                deadline,
                cancel,
                &mut results,
            )
            .await
        }
        (UpgradeMode::Latest, UpgradeEcosystem::Js(manager)) => {
            run_latest_js_upgrade(
                tools,
                manager,
                dir,
                source,
                &named,
                root,
                options,
                target_dir,
                deadline,
                cancel,
                &mut results,
            )
            .await
        }
        (UpgradeMode::Latest, UpgradeEcosystem::Go) => {
            run_latest_go_upgrade(
                tools,
                dir,
                source,
                &named,
                root,
                options,
                target_dir,
                deadline,
                cancel,
                &mut results,
            )
            .await
        }
    };
    report_packages(outcome, source, started, &named, &results)
}

/// Apply `dependency_upgrade` within the manifests' constraints: run the ecosystem's update command
/// for the whole tree or the named packages, and record what became of each named one.
// reason: the tree, request, limits and cancellation are separate inputs.
#[allow(clippy::too_many_arguments)]
#[must_use]
async fn run_in_range_upgrade(
    tools: &Tools,
    upgrade_ecosystem: UpgradeEcosystem,
    dir: &Path,
    source: Option<&str>,
    named: &NamedUpgrade,
    root: Option<&str>,
    options: &JobOptions,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
    results: &mut Vec<PackageResult>,
) -> Outcome {
    let started = Instant::now();
    let selection = match PathSelection::compile(options.paths.as_ref()) {
        Ok(selection) => selection,
        Err(reason) => return failed_outcome(source, "upgrade", reason, started),
    };
    let UpgradePlan {
        program,
        steps: commands,
        env,
    } = match upgrade_plan(tools, upgrade_ecosystem, dir, &named.specs) {
        Ok(plan) => plan,
        Err(reason) => return failed_outcome(source, "upgrade", reason, started),
    };
    let before = snapshot(dir);
    if let Err(failure) =
        run_command_steps(program, &commands, &env, dir, target_dir, deadline, cancel).await
    {
        return step_failure_outcome(source, started, failure);
    }
    match package_results(
        tools,
        upgrade_ecosystem,
        dir,
        target_dir,
        deadline,
        cancel,
        UpgradeMode::InRange,
        &named.names,
        &named.locked,
    )
    .await
    {
        Ok(found) => results.extend(found),
        Err(stop) => return lookup_stop_outcome(source, started, stop),
    }
    finish_upgrade_outcome(source, dir, &before, root, &selection, started, None)
}

/// Apply `dependency_upgrade` in `latest` mode for a Rust workspace: look up every outdated
/// direct crates.io dependency, rewrite each manifest constraint to its newest stable release,
/// run `cargo update` (or `cargo update -p <crate>@<version>` for a named subset), and return the
/// outdated list as findings plus the changed files (manifests and lockfile).
// reason: lookup → manifest rewrite → lockfile refresh → snapshot diff is one linear flow.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
#[must_use]
async fn run_latest_rust_upgrade(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    named: &NamedUpgrade,
    root: Option<&str>,
    options: &JobOptions,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
    results: &mut Vec<PackageResult>,
) -> Outcome {
    let packages = named.names.as_slice();
    let selection = match PathSelection::compile(options.paths.as_ref()) {
        Ok(selection) => selection,
        Err(reason) => return failed_outcome(source, "upgrade", reason, Instant::now()),
    };
    let before = snapshot(dir);
    let started = Instant::now();
    let entries = match crate::runner::upgrade::rust_outdated(
        tools, dir, target_dir, deadline, cancel, packages,
    )
    .await
    {
        RustOutdated::Completed(entries) => entries,
        RustOutdated::TimedOut(summary) => return Outcome::TimedOut(summary),
        RustOutdated::Cancelled(summary) => return Outcome::Cancelled(summary),
        RustOutdated::Failed { reason, tail } => {
            return lookup_failure_outcome(source, started, reason, &tail);
        }
    };
    let outdated: Vec<&str> = entries.iter().map(|entry| entry.name.as_str()).collect();
    results.extend(already_newest(named, &outdated, None));
    if !entries.is_empty() {
        if let Err(reason) = crate::runner::upgrade::rewrite_manifests_for_latest(dir, &entries) {
            return failed_outcome(source, "upgrade", reason, started);
        }
        let mut step = vec!["update".to_owned()];
        if !packages.is_empty() {
            // The version keeps the spec unambiguous when the crate is locked more than once.
            step.extend(
                entries.iter().flat_map(|entry| {
                    ["-p".to_owned(), format!("{}@{}", entry.name, entry.current)]
                }),
            );
        }
        if let Err(failure) =
            run_command_steps(tools.cargo, &[step], &[], dir, target_dir, deadline, cancel).await
        {
            return step_failure_outcome(source, started, failure);
        }
        match latest_crate_results(dir, &entries) {
            Ok(found) => results.extend(found),
            Err(reason) => return failed_outcome(source, "upgrade", reason, started),
        }
    }
    let findings = entries
        .iter()
        .map(OutdatedCrate::finding)
        .collect::<Vec<Finding>>();
    finish_upgrade_outcome(
        source,
        dir,
        &before,
        root,
        &selection,
        started,
        Some(findings),
    )
}

/// Apply `dependency_upgrade` in `latest` mode for a Python (`uv.lock`) tree: look up every
/// outdated direct dependency via `uv tree --outdated`, rewrite the `pyproject.toml` /
/// `requirements*.txt` constraints to `>=<latest>`, refresh the lockfile with
/// `uv lock --upgrade` (or `--upgrade-package` for a named subset), and return findings plus
/// the changed manifests and lockfile. Toolchain pins are never modified.
// reason: lookup → manifest rewrite → lockfile refresh → snapshot diff is one linear flow.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
#[must_use]
async fn run_latest_python_upgrade(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    named: &NamedUpgrade,
    root: Option<&str>,
    options: &JobOptions,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
    results: &mut Vec<PackageResult>,
) -> Outcome {
    let packages = named.names.as_slice();
    let selection = match PathSelection::compile(options.paths.as_ref()) {
        Ok(selection) => selection,
        Err(reason) => return failed_outcome(source, "upgrade", reason, Instant::now()),
    };
    let before = snapshot(dir);
    let started = Instant::now();
    let (entries, listed) =
        match crate::runner::upgrade::python_outdated(tools, dir, target_dir, deadline, cancel)
            .await
        {
            PythonOutdated::Completed { outdated, listed } => (outdated, listed),
            PythonOutdated::TimedOut(summary) => return Outcome::TimedOut(summary),
            PythonOutdated::Cancelled(summary) => return Outcome::Cancelled(summary),
            PythonOutdated::Failed { reason, tail } => {
                return lookup_failure_outcome(source, started, reason, &tail);
            }
        };
    let all: Vec<String> = entries.iter().map(|entry| entry.name.clone()).collect();
    let locked = match locked_direct(
        tools,
        UpgradeEcosystem::Python,
        dir,
        target_dir,
        deadline,
        cancel,
        &all,
        None,
    )
    .await
    {
        Ok(locked) => locked,
        Err(stop) => return lookup_stop_outcome(source, started, stop),
    };
    let selected = match crate::runner::upgrade::rewrite_python_manifests_for_latest(
        dir, &entries, packages,
    ) {
        Ok(selected) => selected,
        Err(reason) => return failed_outcome(source, "upgrade", reason, started),
    };
    let outdated: Vec<&str> = selected.iter().map(|entry| entry.name.as_str()).collect();
    results.extend(already_newest(named, &outdated, Some(&listed)));
    if !selected.is_empty() {
        let steps: Vec<Vec<&str>> = if packages.is_empty() {
            vec![vec!["lock", "--upgrade"]]
        } else {
            selected
                .iter()
                .map(|entry| vec!["lock", "--upgrade-package", entry.name.as_str()])
                .collect()
        };
        let env = python_env();
        if let Err(failure) =
            run_command_steps(tools.uv, &steps, &env, dir, target_dir, deadline, cancel).await
        {
            return step_failure_outcome(source, started, failure);
        }
        let rewritten: Vec<String> = selected.iter().map(|entry| entry.name.clone()).collect();
        match package_results(
            tools,
            UpgradeEcosystem::Python,
            dir,
            target_dir,
            deadline,
            cancel,
            UpgradeMode::Latest,
            &rewritten,
            &locked,
        )
        .await
        {
            Ok(found) => results.extend(found),
            Err(stop) => return lookup_stop_outcome(source, started, stop),
        }
    }
    let findings: Vec<Finding> = selected.iter().map(OutdatedPackage::finding).collect();
    finish_upgrade_outcome(
        source,
        dir,
        &before,
        root,
        &selection,
        started,
        Some(findings),
    )
}

/// Apply `dependency_upgrade` in `latest` mode for a JavaScript/TypeScript tree: look up every
/// outdated direct dependency with the tree's manager, rewrite the `package.json` constraints to
/// `^<latest>`, refresh the lockfile with `<pm> install`, and return findings plus the changed
/// `package.json` manifest(s) and lockfile.
// reason: lookup → manifest rewrite → lockfile refresh → snapshot diff is one linear flow.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
#[must_use]
async fn run_latest_js_upgrade(
    tools: &Tools,
    manager: JsManager,
    dir: &Path,
    source: Option<&str>,
    named: &NamedUpgrade,
    root: Option<&str>,
    options: &JobOptions,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
    results: &mut Vec<PackageResult>,
) -> Outcome {
    let packages = named.names.as_slice();
    let selection = match PathSelection::compile(options.paths.as_ref()) {
        Ok(selection) => selection,
        Err(reason) => return failed_outcome(source, "upgrade", reason, Instant::now()),
    };
    let before = snapshot(dir);
    let started = Instant::now();
    let entries = match crate::runner::upgrade::js_outdated(
        tools, manager, dir, target_dir, deadline, cancel,
    )
    .await
    {
        JsOutdated::Completed(entries) => entries,
        JsOutdated::TimedOut(summary) => return Outcome::TimedOut(summary),
        JsOutdated::Cancelled(summary) => return Outcome::Cancelled(summary),
        JsOutdated::Failed { reason, tail } => {
            return lookup_failure_outcome(source, started, reason, &tail);
        }
    };
    let all: Vec<String> = entries.iter().map(|entry| entry.name.clone()).collect();
    let locked = match locked_direct(
        tools,
        UpgradeEcosystem::Js(manager),
        dir,
        target_dir,
        deadline,
        cancel,
        &all,
        None,
    )
    .await
    {
        Ok(locked) => locked,
        Err(stop) => return lookup_stop_outcome(source, started, stop),
    };
    let selected =
        match crate::runner::upgrade::rewrite_js_manifests_for_latest(dir, &entries, packages) {
            Ok(selected) => selected,
            Err(reason) => return failed_outcome(source, "upgrade", reason, started),
        };
    let outdated: Vec<&str> = selected.iter().map(|entry| entry.name.as_str()).collect();
    results.extend(already_newest(named, &outdated, None));
    if !selected.is_empty() {
        let program = tools.program(manager.as_str());
        let steps: Vec<Vec<&str>> = vec![vec!["install"]];
        let env = js_env();
        if let Err(failure) =
            run_command_steps(program, &steps, &env, dir, target_dir, deadline, cancel).await
        {
            return step_failure_outcome(source, started, failure);
        }
        let rewritten: Vec<String> = selected.iter().map(|entry| entry.name.clone()).collect();
        match package_results(
            tools,
            UpgradeEcosystem::Js(manager),
            dir,
            target_dir,
            deadline,
            cancel,
            UpgradeMode::Latest,
            &rewritten,
            &locked,
        )
        .await
        {
            Ok(found) => results.extend(found),
            Err(stop) => return lookup_stop_outcome(source, started, stop),
        }
    }
    let findings: Vec<Finding> = selected.iter().map(OutdatedPackage::finding).collect();
    finish_upgrade_outcome(
        source,
        dir,
        &before,
        root,
        &selection,
        started,
        Some(findings),
    )
}

/// Apply `dependency_upgrade` in `latest` mode for a Go module tree: look up every outdated
/// direct module via `go list -m -u -json all`, run `go get <module>@latest` for each selected
/// module, then `go mod tidy`, and return findings plus the changed `go.mod`/`go.sum`.
// reason: lookup → module selection → go get/tidy → snapshot diff is one linear flow.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
#[must_use]
async fn run_latest_go_upgrade(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    named: &NamedUpgrade,
    root: Option<&str>,
    options: &JobOptions,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
    results: &mut Vec<PackageResult>,
) -> Outcome {
    let packages = named.names.as_slice();
    let selection = match PathSelection::compile(options.paths.as_ref()) {
        Ok(selection) => selection,
        Err(reason) => return failed_outcome(source, "upgrade", reason, Instant::now()),
    };
    let before = snapshot(dir);
    let started = Instant::now();
    let (outdated, direct) =
        match crate::runner::upgrade::go_outdated(tools, dir, target_dir, deadline, cancel).await {
            GoOutdated::Completed { outdated, direct } => (outdated, direct),
            GoOutdated::TimedOut(summary) => return Outcome::TimedOut(summary),
            GoOutdated::Cancelled(summary) => return Outcome::Cancelled(summary),
            GoOutdated::Failed { reason, tail } => {
                return lookup_failure_outcome(source, started, reason, &tail);
            }
        };
    let all: Vec<String> = outdated.iter().map(|entry| entry.name.clone()).collect();
    let locked = match locked_direct(
        tools,
        UpgradeEcosystem::Go,
        dir,
        target_dir,
        deadline,
        cancel,
        &all,
        None,
    )
    .await
    {
        Ok(locked) => locked,
        Err(stop) => return lookup_stop_outcome(source, started, stop),
    };
    let selected = match crate::runner::upgrade::select_go_outdated(&outdated, &direct, packages) {
        Ok(selected) => selected,
        Err(reason) => return failed_outcome(source, "upgrade", reason, started),
    };
    let newer: Vec<&str> = selected.iter().map(|entry| entry.name.as_str()).collect();
    let listed = direct.into_iter().collect();
    results.extend(already_newest(named, &newer, Some(&listed)));
    if !selected.is_empty() {
        let mut steps: Vec<Vec<String>> = selected
            .iter()
            .map(|entry| {
                vec![
                    "get".to_owned(),
                    "--".to_owned(),
                    format!("{}@latest", entry.name),
                ]
            })
            .collect();
        steps.push(vec!["mod".to_owned(), "tidy".to_owned()]);
        let env = go_env();
        if let Err(failure) =
            run_command_steps(tools.go, &steps, &env, dir, target_dir, deadline, cancel).await
        {
            return step_failure_outcome(source, started, failure);
        }
        let rewritten: Vec<String> = selected.iter().map(|entry| entry.name.clone()).collect();
        match package_results(
            tools,
            UpgradeEcosystem::Go,
            dir,
            target_dir,
            deadline,
            cancel,
            UpgradeMode::Latest,
            &rewritten,
            &locked,
        )
        .await
        {
            Ok(found) => results.extend(found),
            Err(stop) => return lookup_stop_outcome(source, started, stop),
        }
    }
    let findings: Vec<Finding> = selected.iter().map(OutdatedPackage::finding).collect();
    finish_upgrade_outcome(
        source,
        dir,
        &before,
        root,
        &selection,
        started,
        Some(findings),
    )
}

/// `(path → (sha256, size))` for every regular file under `dir`, skipping the build/VCS/env
/// directories [`SKIP_DIRS`].
pub(crate) fn snapshot(dir: &Path) -> BTreeMap<String, (String, u64)> {
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, (String, u64)>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if file_type.is_dir() {
            if SKIP_DIRS.contains(&name.as_ref()) {
                continue;
            }
            walk(root, &path, out);
        } else if file_type.is_file() {
            let Ok(relative) = path.strip_prefix(root) else {
                continue;
            };
            let Some(key) = relative.to_str() else {
                continue;
            };
            let key = key.replace('\\', "/");
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            out.insert(key, (sha256_hex(&bytes), size));
        }
    }
}

/// `(changed, deleted)`: files whose bytes differ or that are new, and paths absent afterwards.
fn diff_snapshots(
    before: &BTreeMap<String, (String, u64)>,
    after: &BTreeMap<String, (String, u64)>,
) -> (BTreeMap<String, (String, u64)>, Vec<String>) {
    let mut changed = BTreeMap::new();
    for (path, meta) in after {
        if before.get(path) != Some(meta) {
            changed.insert(path.clone(), meta.clone());
        }
    }
    let deleted = before
        .keys()
        .filter(|path| !after.contains_key(*path))
        .cloned()
        .collect();
    (changed, deleted)
}

/// gzip at level 6, then standard base64 (no line breaks).
#[must_use]
pub fn encode_gzip_base64(bytes: &[u8]) -> String {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::new(6));
    let _ = encoder.write_all(bytes);
    let compressed = encoder.finish().unwrap_or_default();
    base64_encode(&compressed)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).map_or(0, |b| u32::from(*b));
        let b2 = chunk.get(2).map_or(0, |b| u32::from(*b));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((n >> 18) & 63) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 63) as usize]));
        out.push(if chunk.len() > 1 {
            char::from(TABLE[((n >> 6) & 63) as usize])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(TABLE[(n & 63) as usize])
        } else {
            '='
        });
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// The ecosystem of a tree for the mutating kinds: the manifest that a formatter or lock
/// resolver reads. A lockfile is the output these kinds may create, so it is never the detector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MutateEcosystem {
    Rust,
    Python,
    Js(JsManager),
    Go,
    C(CBuild),
    Java,
    CSharp,
}

/// The environment every `uv` step runs with: the image's read-only `CPython`, and no downloads.
pub(crate) fn python_env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("HOME", "/tmp"),
        ("UV_CACHE_DIR", "/tmp/uv-cache"),
        ("UV_PYTHON_INSTALL_DIR", PYTHON_INSTALL_DIR),
        ("UV_PYTHON_DOWNLOADS", "never"),
    ]
}

/// The environment every JS package-manager step runs with: caches under `/tmp`.
pub(crate) fn js_env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("HOME", "/tmp"),
        ("XDG_CACHE_HOME", "/tmp/.cache"),
        ("XDG_CONFIG_HOME", "/tmp/.config"),
        ("XDG_DATA_HOME", "/tmp/.local/share"),
        ("npm_config_cache", "/tmp/npm-cache"),
        ("BUN_INSTALL_CACHE_DIR", "/tmp/bun-cache"),
    ]
}

/// The environment every Go step runs with: writable caches under `/tmp`, local toolchain only.
pub(crate) fn go_env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("HOME", "/tmp"),
        ("GOCACHE", "/tmp/go-cache"),
        ("GOPATH", "/tmp/go"),
        ("GOMODCACHE", "/tmp/go/pkg/mod"),
        ("GOTOOLCHAIN", "local"),
    ]
}

/// The environment `clang-format` runs with.
pub(crate) fn c_env() -> Vec<(&'static str, &'static str)> {
    vec![("HOME", "/tmp")]
}

/// The environment Java build tools and `google-java-format` run with: writable `/tmp` caches.
pub(crate) fn java_env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("HOME", "/tmp"),
        ("MAVEN_OPTS", "-Duser.home=/tmp"),
        ("GRADLE_USER_HOME", "/tmp/gradle"),
    ]
}

/// The environment `dotnet` steps run with: writable `HOME` and `NUGET_PACKAGES` caches under `/tmp`.
pub(crate) fn csharp_env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("HOME", "/tmp"),
        ("DOTNET_CLI_HOME", "/tmp"),
        ("NUGET_PACKAGES", "/tmp/nuget"),
        ("DOTNET_CLI_TELEMETRY_OPTOUT", "1"),
        ("DOTNET_SKIP_FIRST_TIME_EXPERIENCE", "1"),
    ]
}

/// The child environment for the bounded `command` kind, matching the plan steps' writable
/// caches under `/tmp` so a package manager or build tool never writes to a read-only `HOME`.
pub(crate) fn command_env(program: &str) -> Vec<(&'static str, &'static str)> {
    match program {
        "uv" | "ruff" | "python" | "python3" | "pytest" => python_env(),
        "node" | "bun" | "npm" | "pnpm" => js_env(),
        "go" | "gofmt" => go_env(),
        "java" | "mvn" | "gradle" => java_env(),
        "dotnet" => csharp_env(),
        "clang-format" | "cmake" | "make" | "ctest" => c_env(),
        _ => Vec::new(),
    }
}

/// Detect a tree's ecosystem from its manifest markers (never from a lockfile the job creates).
fn detect_ecosystem(dir: &Path) -> Option<MutateEcosystem> {
    if dir.join("Cargo.toml").is_file() {
        Some(MutateEcosystem::Rust)
    } else if dir.join("pyproject.toml").is_file()
        || dir.join("uv.lock").is_file()
        || dir.join("poetry.lock").is_file()
        || dir.join("Pipfile.lock").is_file()
        || dir.join("environment.yml").is_file()
        || dir.join("environment.yaml").is_file()
    {
        Some(MutateEcosystem::Python)
    } else if dir.join("package.json").is_file() || dir.join("tsconfig.json").is_file() {
        Some(MutateEcosystem::Js(detect_js_manager(dir)))
    } else if dir.join("go.mod").is_file() {
        Some(MutateEcosystem::Go)
    } else if let Some(c_build) = detect_c_build(dir) {
        Some(MutateEcosystem::C(c_build))
    } else if dir.join("pom.xml").is_file()
        || dir.join("build.gradle").is_file()
        || dir.join("build.gradle.kts").is_file()
    {
        Some(MutateEcosystem::Java)
    } else if crate::domain::Profile::CSharp.has_marker(dir) {
        Some(MutateEcosystem::CSharp)
    } else {
        None
    }
}

/// A short description of what the tree looks like, for the `unsupported` message.
fn describe_tree(dir: &Path) -> String {
    let mut markers = Vec::new();
    for marker in [
        "Cargo.toml",
        "pyproject.toml",
        "uv.lock",
        "poetry.lock",
        "Pipfile.lock",
        "environment.yml",
        "package.json",
        "tsconfig.json",
        "go.mod",
        "CMakeLists.txt",
        "Makefile",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
    ] {
        if dir.join(marker).is_file() {
            markers.push(marker);
        }
    }
    if crate::domain::Profile::CSharp.has_marker(dir) {
        markers.push(".sln/.csproj");
    }
    if markers.is_empty() {
        "no supported manifest marker".to_owned()
    } else {
        markers.join(", ")
    }
}

fn failed(source: Option<&str>, name: &str, reason: String, tail: &str, started: Instant) -> Check {
    let tail = tail.trim();
    Check {
        source: source.map(str::to_owned),
        name: name.to_owned(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_known_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        let compressed = decode_base64(&encode_gzip_base64(b"hello\n"));
        let mut reader = flate2::read::GzDecoder::new(compressed.as_slice());
        let mut text = String::new();
        std::io::Read::read_to_string(&mut reader, &mut text).expect("gunzip");
        assert_eq!(text, "hello\n");
    }

    #[test]
    fn gzip_round_trips() {
        let text = b"fn main() {}\n".repeat(100);
        let encoded = encode_gzip_base64(&text);
        let compressed = decode_base64(&encoded);
        let mut reader = flate2::read::GzDecoder::new(compressed.as_slice());
        let mut plain = Vec::new();
        std::io::Read::read_to_end(&mut reader, &mut plain).expect("gunzip");
        assert_eq!(plain, text);
        assert!(encoded.len() < text.len(), "compression shrinks text");
    }

    fn decode_base64(input: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buffer: u32 = 0;
        let mut bits = 0u32;
        for byte in input.bytes() {
            if byte == b'=' {
                break;
            }
            let value = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => continue,
            };
            buffer = (buffer << 6) | u32::from(value);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(u8::try_from((buffer >> bits) & 0xff).unwrap_or(0));
            }
        }
        out
    }

    #[test]
    fn diff_snapshots_reports_changed_new_and_deleted() {
        let mut before = BTreeMap::new();
        before.insert("a.txt".to_owned(), ("one".to_owned(), 3));
        before.insert("gone.txt".to_owned(), ("x".to_owned(), 1));
        let mut after = BTreeMap::new();
        after.insert("a.txt".to_owned(), ("two".to_owned(), 3));
        after.insert("new.txt".to_owned(), ("n".to_owned(), 1));
        let (changed, deleted) = diff_snapshots(&before, &after);
        assert_eq!(changed.keys().collect::<Vec<_>>(), vec!["a.txt", "new.txt"]);
        assert_eq!(deleted, vec!["gone.txt".to_owned()]);
    }

    #[test]
    fn snapshot_skips_build_and_env_dirs() {
        let root = std::env::temp_dir().join(format!("coding-mutate-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("target")).unwrap();
        std::fs::create_dir_all(root.join(".venv")).unwrap();
        std::fs::write(root.join("src/lib.rs"), "fn a() {}\n").unwrap();
        std::fs::write(root.join("target/junk"), "junk").unwrap();
        std::fs::write(root.join(".venv/junk"), "junk").unwrap();
        let snap = snapshot(&root);
        assert_eq!(snap.keys().collect::<Vec<_>>(), vec!["src/lib.rs"]);
        let _ = std::fs::remove_dir_all(&root);
    }
}
