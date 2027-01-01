//! What is checked, and recorded, when a job is submitted.
//!
//! Jobs that run code wait for each other, so a job may start long after it was submitted. Two
//! things that would end it are known at once and are answered here, before a row exists: a
//! workspace that has already moved past the revision the job pins (`409 revision_conflict`), and
//! a source without the file its profile needs (`400 profile_marker_missing`). So is a build
//! selection that this deployment's runner does not have, or that names no package of the tree.
//!
//! A job that only reads its workspace runs on the revision it was submitted with: revisions are
//! immutable, so an edit made while the job waits cannot change or fail it. A job that returns
//! changes, or delivers the tree, stays tied to the workspace as it is when the job starts.

use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use serde_json::{Map, Value, json};
use sqlx::PgConnection;

use crate::dependency_cache::WORKSPACE_REF_SQL;
use crate::domain::{JobInput, JobKind, Profile, Source};
use crate::error::AppError;
use crate::workspace::{EditOp, SYMLINK_MODE, op_paths};
use crate::workspace_git::state::DEFAULT_BRANCH;
use crate::workspace_store;

/// How many landmarks of an uploaded archive are recorded. An archive with more is not checked.
const MAX_LANDMARKS: usize = 5000;
/// How many directories a refusal proposes as `root`.
const MAX_CANDIDATE_ROOTS: usize = 10;

const CARGO_MANIFEST: &str = "Cargo.toml";

const PROFILES: [Profile; 7] = [
    Profile::Rust,
    Profile::Python,
    Profile::Js,
    Profile::Go,
    Profile::C,
    Profile::Java,
    Profile::CSharp,
];

/// What is stored with an admitted job.
#[derive(Debug, Default)]
pub struct Admission {
    /// `{workspace id: revision}`: the revisions the job runs on whatever happens to the
    /// workspaces while it waits. Empty for a job tied to its workspace's state at the start.
    pub revisions: Map<String, Value>,
    /// The dependency-cache ref of the one workspace source, at that revision.
    pub workspace_ref: Option<String>,
}

/// A source's landmarks: the marker files of any profile, and the symlinks. A path behind a symlink
/// cannot be judged from names alone.
struct Landmarks {
    markers: BTreeSet<String>,
    symlinks: BTreeSet<String>,
}

/// One workspace as the submission sees it.
struct WorkspaceNow {
    revision: i64,
    reference: Option<String>,
    landmarks: Option<Landmarks>,
    /// The contents of every `Cargo.toml`, when the job names packages.
    manifests: Option<Vec<Vec<u8>>>,
}

/// Revision, state, dependency-cache ref, landmark paths and Cargo manifests.
type WorkspaceRow = (
    i64,
    String,
    Option<String>,
    Option<Vec<String>>,
    Option<Vec<Vec<u8>>>,
);

/// One plan of the job: a source, the profile it runs under and the directory it runs in.
struct Unit<'a> {
    name: Option<&'a str>,
    profile: Profile,
    root: Option<&'a str>,
    source: &'a Source,
}

fn file_name(path: &str) -> &str {
    path.rsplit_once('/').map_or(path, |(_, name)| name)
}

fn directory(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(directory, _)| directory)
}

/// Whether a file of this name marks a tree as `profile`'s: [`Profile::has_marker`] by name.
fn marks(profile: Profile, name: &str) -> bool {
    profile
        .marker_files()
        .iter()
        .any(|marker| match marker.strip_prefix('.') {
            Some(extension) => std::path::Path::new(name)
                .extension()
                .is_some_and(|found| found.eq_ignore_ascii_case(extension)),
            None => name == *marker,
        })
}

/// Whether `path` is a marker file of any profile, in any directory.
#[must_use]
pub fn is_marker_path(path: &str) -> bool {
    let name = file_name(path);
    PROFILES.iter().any(|profile| marks(*profile, name))
}

/// The landmarks to store with an upload, or `None` when there are too many to keep.
#[must_use]
pub fn recordable(landmarks: Vec<String>) -> Option<Vec<String>> {
    (landmarks.len() <= MAX_LANDMARKS).then_some(landmarks)
}

impl Landmarks {
    /// An uploaded archive's list does not say which entries are symlinks: a name that is no marker
    /// is one, and a marker may be one, which changes nothing for the check.
    fn of(paths: impl IntoIterator<Item = String>) -> Self {
        let (markers, symlinks) = paths.into_iter().partition(|path| is_marker_path(path));
        Self { markers, symlinks }
    }

    fn has(&self, profile: Profile, root: &str) -> bool {
        self.markers
            .iter()
            .any(|path| directory(path) == root && marks(profile, file_name(path)))
    }

    /// Whether `root` lies at or under a symlink.
    fn behind_symlink(&self, root: &str) -> bool {
        self.symlinks.iter().any(|link| {
            root.strip_prefix(link.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
    }

    /// The directories that do carry the profile's marker, the shallowest first.
    fn candidates(&self, profile: Profile) -> Vec<&str> {
        let mut found: Vec<&str> = self
            .markers
            .iter()
            .filter(|path| marks(profile, file_name(path)))
            .map(|path| directory(path))
            .filter(|directory| !directory.is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        found.sort_by_key(|directory| (directory.matches('/').count(), *directory));
        found.truncate(MAX_CANDIDATE_ROOTS);
        found
    }
}

/// Whether the job's result is meant for its workspace as it is then: it returns changed files, or
/// delivers the tree. Such a job never runs on an older revision.
fn follows_workspace(kind: JobKind, input: &JobInput) -> bool {
    match kind {
        JobKind::Format | JobKind::Lock | JobKind::GithubOp => true,
        JobKind::Command => input.command.as_ref().is_some_and(|spec| spec.mutates),
        JobKind::DependencyUpgrade => input.upgrade.as_ref().is_some_and(|spec| spec.apply),
        _ => false,
    }
}

/// The revisions the job pins, per workspace.
fn pins(input: &JobInput) -> Vec<(&str, i64)> {
    let sources = input
        .source
        .iter()
        .chain(input.sources.iter().map(|named| &named.source));
    let mut pins: Vec<(&str, i64)> = sources
        .filter_map(|source| match source {
            Source::Workspace {
                id,
                revision: Some(revision),
            } => Some((id.as_str(), *revision)),
            _ => None,
        })
        .collect();
    if let Some(spec) = &input.evaluate
        && let Some(expected) = spec.expected_revision
    {
        // The evaluated workspace: the only source, or the slice that takes the changes.
        let target = input.source.as_ref().or_else(|| {
            let name = spec.target.as_deref().unwrap_or("target");
            input
                .sources
                .iter()
                .find(|named| named.name == name || input.sources.len() == 1)
                .map(|named| &named.source)
        });
        if let Some(Source::Workspace { id, .. }) = target {
            pins.push((id, expected));
        }
    }
    pins
}

/// The plans whose profile marker must be there. Empty for a kind that needs none, and for an
/// evaluation that detects its profile from the tree.
fn marked_units(kind: JobKind, input: &JobInput) -> Vec<Unit<'_>> {
    if !matches!(
        kind,
        JobKind::Test | JobKind::Lint | JobKind::Check | JobKind::Build | JobKind::Evaluate
    ) {
        return Vec::new();
    }
    if let Some(source) = &input.source {
        let profile = if kind == JobKind::Evaluate {
            input.evaluate.as_ref().and_then(|spec| spec.profile)
        } else {
            Some(input.profile)
        };
        return profile
            .map(|profile| Unit {
                name: None,
                profile,
                root: None,
                source,
            })
            .into_iter()
            .collect();
    }
    input
        .sources
        .iter()
        .map(|named| Unit {
            name: Some(&named.name),
            profile: named.profile,
            root: named.root.as_deref(),
            source: &named.source,
        })
        .collect()
}

/// Whether trial changes may add or remove the marker of `profile` in `root`.
fn changes_reach(changes: &[EditOp], profile: Profile, root: &str) -> bool {
    changes.iter().flat_map(op_paths).any(|path| {
        (directory(path) == root && marks(profile, file_name(path)))
            || root
                .strip_prefix(path)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

fn marker_missing(unit: &Unit<'_>, root: &str, landmarks: &Landmarks) -> AppError {
    let expected: Vec<String> = unit
        .profile
        .marker_files()
        .iter()
        .map(|marker| {
            if marker.starts_with('.') {
                format!("*{marker}")
            } else {
                (*marker).to_owned()
            }
        })
        .collect();
    let matching: Vec<&str> = PROFILES
        .iter()
        .filter(|profile| landmarks.has(**profile, root))
        .map(|profile| profile.as_str())
        .collect();
    let candidates = landmarks.candidates(unit.profile);
    let place = match (unit.name, root) {
        (None, _) => "the root of the source".to_owned(),
        (Some(name), "") => format!("the root of source {name:?}"),
        (Some(name), root) => format!("directory {root:?} of source {name:?}"),
    };
    let mut message = format!(
        "profile {} expects {} at {place}; it is not there",
        unit.profile.as_str(),
        expected.join(" or ")
    );
    if !matching.is_empty() {
        message.push_str("; profiles that match there: ");
        message.push_str(&matching.join(", "));
    }
    if !root.is_empty() && landmarks.has(unit.profile, "") {
        message.push_str("; the top of the tree has it: leave root out");
    }
    if !candidates.is_empty() {
        message.push_str("; directories that have it, to use as root: ");
        message.push_str(&candidates.join(", "));
    }
    AppError::coded(StatusCode::BAD_REQUEST, "profile_marker_missing", message).with_details(
        json!({
            "profile": unit.profile.as_str(),
            "source": unit.name,
            "root": unit.root,
            "expected_files": expected,
            "matching_profiles": matching,
            "candidate_roots": candidates,
        }),
    )
}

/// Read one workspace's revision, and what belongs to that revision, in one statement: an edit
/// between two statements would pair one revision with another's files.
async fn workspace_now(
    db: &mut PgConnection,
    tenant: &str,
    id: &str,
    with_landmarks: bool,
    with_manifests: bool,
) -> Result<WorkspaceNow, AppError> {
    let mut names = Vec::new();
    let mut suffixes = Vec::new();
    for marker in PROFILES.iter().flat_map(|profile| profile.marker_files()) {
        if marker.starts_with('.') {
            suffixes.push(format!("%{marker}"));
        } else {
            names.push((*marker).to_owned());
        }
    }
    let sql = format!(
        r"
        SELECT w.revision, w.state, {WORKSPACE_REF_SQL},
               CASE WHEN $4 THEN ARRAY(
                   SELECT f.path FROM workspace_files f
                   WHERE f.tenant_id = w.tenant_id AND f.workspace_id = w.id
                     AND (f.mode = $5 OR substring(f.path FROM '[^/]*$') = ANY($6)
                          OR lower(f.path) LIKE ANY($7))
               ) END,
               CASE WHEN $8 THEN ARRAY(
                   SELECT b.bytes FROM workspace_files f
                   JOIN workspace_blobs b ON b.tenant_id = f.tenant_id AND b.sha256 = f.sha256
                   WHERE f.tenant_id = w.tenant_id AND f.workspace_id = w.id
                     AND f.mode <> $5 AND substring(f.path FROM '[^/]*$') = $9
               ) END
        FROM workspaces w
        WHERE w.tenant_id = $1 AND w.id = $2::uuid
        "
    );
    let row: Option<WorkspaceRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant)
        .bind(id)
        .bind(DEFAULT_BRANCH)
        .bind(with_landmarks)
        .bind(SYMLINK_MODE)
        .bind(names)
        .bind(suffixes)
        .bind(with_manifests)
        .bind(CARGO_MANIFEST)
        .fetch_optional(db)
        .await
        .map_err(|error| workspace_store::map_uuid(error, "workspace", id))?;
    let Some((revision, state, reference, landmarks, manifests)) = row else {
        return Err(workspace_store::workspace_not_found(id));
    };
    if state != "ready" {
        return Err(workspace_store::workspace_not_ready(id, &state));
    }
    Ok(WorkspaceNow {
        revision,
        reference,
        landmarks: landmarks.map(Landmarks::of),
        manifests,
    })
}

/// Refuse a build selection this deployment cannot run, instead of when its turn comes.
fn selection_supported(input: &JobInput, enabled: bool) -> Result<(), AppError> {
    if enabled || !input.options.selects_build() {
        return Ok(());
    }
    Err(AppError::coded(
        StatusCode::BAD_REQUEST,
        "sandbox_not_configured",
        format!(
            "this deployment does not run input.options.packages, features or test_targets yet; \
             submit the job without them (the operator sets {}=1 on the API and the worker, with \
             a runner image that has them)",
            crate::sandbox::BUILD_SELECTION_ENV
        ),
    ))
}

/// Refuse packages that no `Cargo.toml` of the tree defines, such as the name of a dependency.
///
/// Which of the tree's packages are workspace members only cargo can say, so the runner checks
/// that. A tree with a manifest that cannot be read here is left to the runner as well.
fn packages_exist<'a>(
    wanted: &[String],
    manifests: impl IntoIterator<Item = &'a [u8]>,
) -> Result<(), AppError> {
    let mut known = BTreeSet::new();
    for manifest in manifests {
        let parsed = std::str::from_utf8(manifest)
            .ok()
            .and_then(|text| toml::from_str::<toml::Value>(text).ok());
        let Some(manifest) = parsed else {
            return Ok(());
        };
        let Some(package) = manifest.get("package") else {
            continue;
        };
        let Some(name) = package.get("name").and_then(toml::Value::as_str) else {
            return Ok(());
        };
        known.insert(name.to_owned());
    }
    let unknown: Vec<&str> = wanted
        .iter()
        .map(String::as_str)
        .filter(|name| !known.contains(*name))
        .collect();
    if unknown.is_empty() {
        return Ok(());
    }
    let names: Vec<&str> = known.iter().map(String::as_str).collect();
    Err(AppError::coded(
        StatusCode::BAD_REQUEST,
        "unknown_package",
        format!(
            "input.options.packages must name packages of this workspace, not dependencies; no \
             Cargo.toml of the source defines {}",
            crate::runner::selection::describe(&unknown, &names)
        ),
    )
    .with_details(json!({"unknown_packages": unknown})))
}

/// Check a new job against its sources as they are now, and say what to store with it.
///
/// # Errors
///
/// `sandbox_not_configured` (400) for a build selection while [`crate::sandbox::BUILD_SELECTION_ENV`]
/// is off in this process, and the errors of [`admit_with`].
pub async fn admit(
    db: &mut PgConnection,
    tenant: &str,
    kind: JobKind,
    input: &JobInput,
) -> Result<Admission, AppError> {
    let enabled = crate::sandbox::build_selection_enabled();
    admit_with(db, tenant, kind, input, enabled).await
}

/// [`admit`] with the deployment's setting for build selections.
///
/// # Errors
///
/// `unknown_package` (400) when a workspace or inline source defines no such package,
/// `revision_conflict` (409) with `details.current_revision` when a pinned workspace has moved,
/// `profile_marker_missing` (400) when a source that can be looked into has no marker file for its
/// profile, `workspace_not_found` (404), `workspace_not_ready` (409), and `AppError::Database`.
// reason: one linear run over the checks, all on what was read once.
#[allow(clippy::too_many_lines)]
pub async fn admit_with(
    db: &mut PgConnection,
    tenant: &str,
    kind: JobKind,
    input: &JobInput,
    build_selection: bool,
) -> Result<Admission, AppError> {
    selection_supported(input, build_selection)?;
    let units = marked_units(kind, input);
    let packages = &input.options.packages;
    let mut workspaces: BTreeMap<&str, WorkspaceNow> = BTreeMap::new();
    for id in input.workspace_source_ids() {
        if !workspaces.contains_key(id) {
            let now = workspace_now(
                &mut *db,
                tenant,
                id,
                !units.is_empty(),
                !packages.is_empty(),
            )
            .await?;
            workspaces.insert(id, now);
        }
    }

    for (id, pinned) in pins(input) {
        let Some(now) = workspaces.get(id) else {
            continue;
        };
        if now.revision != pinned {
            return Err(AppError::coded(
                StatusCode::CONFLICT,
                "revision_conflict",
                format!(
                    "workspace {id} is at revision {}, not the expected {pinned}",
                    now.revision
                ),
            )
            .with_details(json!({"current_revision": now.revision})));
        }
    }

    let changes = input
        .evaluate
        .as_ref()
        .map_or(&[] as &[EditOp], |spec| spec.changes.as_slice());
    for unit in &units {
        let stored;
        let landmarks = match unit.source {
            Source::Workspace { id, .. } => workspaces
                .get(id.as_str())
                .and_then(|now| now.landmarks.as_ref()),
            Source::Inline { files } => {
                stored = Landmarks::of(files.iter().map(|file| file.path.clone()));
                Some(&stored)
            }
            Source::Upload { id, .. } => {
                let recorded: Option<Option<Vec<String>>> = sqlx::query_scalar(
                    "SELECT landmarks FROM sources WHERE tenant_id = $1 AND id = $2::uuid",
                )
                .bind(tenant)
                .bind(id)
                .fetch_optional(&mut *db)
                .await
                .map_err(|error| workspace_store::map_uuid(error, "source", id))?;
                match recorded.flatten() {
                    Some(paths) => {
                        stored = Landmarks::of(paths);
                        Some(&stored)
                    }
                    None => None,
                }
            }
            // The tree is not known before the clone; the runner checks it.
            Source::Git { .. } => None,
        };
        let Some(landmarks) = landmarks else {
            continue;
        };
        let root = unit.root.unwrap_or_default();
        if !landmarks.has(unit.profile, root)
            && !landmarks.behind_symlink(root)
            && !changes_reach(changes, unit.profile, root)
        {
            return Err(marker_missing(unit, root, landmarks));
        }
        // Trial changes may add a package, and a symlink may lead to one.
        let adds_manifest = changes
            .iter()
            .flat_map(op_paths)
            .any(|path| file_name(path) == CARGO_MANIFEST);
        if packages.is_empty() || adds_manifest || !landmarks.symlinks.is_empty() {
            continue;
        }
        match unit.source {
            Source::Workspace { id, .. } => {
                if let Some(manifests) = workspaces
                    .get(id.as_str())
                    .and_then(|now| now.manifests.as_ref())
                {
                    packages_exist(packages, manifests.iter().map(Vec::as_slice))?;
                }
            }
            Source::Inline { files } => {
                let manifests = files
                    .iter()
                    .filter(|file| file_name(&file.path) == CARGO_MANIFEST)
                    .map(|file| file.text.as_bytes());
                packages_exist(packages, manifests)?;
            }
            // Only the names of an archive's files are stored; the runner reads the rest.
            Source::Upload { .. } | Source::Git { .. } => {}
        }
    }

    if follows_workspace(kind, input) {
        return Ok(Admission::default());
    }
    let workspace_ref = match &input.source {
        Some(Source::Workspace { id, .. }) => workspaces
            .get(id.as_str())
            .and_then(|now| now.reference.clone()),
        _ => None,
    };
    Ok(Admission {
        revisions: workspaces
            .iter()
            .map(|(id, now)| ((*id).to_owned(), json!(now.revision)))
            .collect(),
        workspace_ref,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packages(result: Result<(), AppError>) -> String {
        format!("{:?}", result.expect_err("refused"))
    }

    #[test]
    fn ps5_a_selection_is_refused_while_the_deployment_lacks_it() {
        let input = |options: Value| -> JobInput {
            serde_json::from_value(json!({
                "source": {"kind": "inline", "files": [{"path": "Cargo.toml", "text": ""}]},
                "options": options,
            }))
            .expect("input")
        };
        for options in [
            json!({"packages": ["alpha"]}),
            json!({"features": ["tls"]}),
            json!({"test_targets": ["smoke"]}),
        ] {
            let input = input(options);
            assert!(selection_supported(&input, true).is_ok());
            let error = packages(selection_supported(&input, false));
            assert!(error.contains("sandbox_not_configured"), "{error}");
            assert!(
                error.contains(crate::sandbox::BUILD_SELECTION_ENV),
                "{error}"
            );
        }
        let plain = input(json!({"skip_doc_tests": true}));
        assert!(selection_supported(&plain, false).is_ok());
    }

    #[test]
    fn ps2_only_names_of_the_trees_own_packages_pass() {
        let tree: [&[u8]; 3] = [
            b"[workspace]\nmembers = [\"alpha\"]\n[workspace.dependencies]\nserde = \"1\"\n",
            b"[package]\nname = \"alpha\"\n[dependencies]\nserde = \"1\"\n",
            b"[package]\nname = \"beta\"\n",
        ];
        let wanted = |names: &[&str]| -> Vec<String> {
            names.iter().map(|name| (*name).to_owned()).collect()
        };
        assert!(packages_exist(&wanted(&["alpha", "beta"]), tree).is_ok());
        let error = packages(packages_exist(&wanted(&["alpha", "serde", "bta"]), tree));
        assert!(error.contains("unknown_package"), "{error}");
        assert!(error.contains("serde"), "{error}");
        assert!(error.contains("close matches: beta"), "{error}");

        // A manifest that cannot be read may define the package: the runner decides.
        let unreadable: [&[u8]; 2] = [tree[1], b"[package\n"];
        assert!(packages_exist(&wanted(&["serde"]), unreadable).is_ok());
    }
}
