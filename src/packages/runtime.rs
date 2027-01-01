//! Package and system-dependency runtime over durable workspaces.
//!
//! Manifest inventory and edits are deterministic over the workspace tree and advance the
//! workspace through `workspace_store::apply` with an explicit `expected_revision`. Installs and
//! in-range lockfile upgrades reuse existing job kinds (`command` and `dependency_upgrade`).
//! Anything requiring registry or advisory data that is unavailable deterministically returns
//! `unavailable` with a reason.

use std::collections::BTreeSet;

use axum::http::StatusCode;
use serde_json::json;

use crate::AppState;
use crate::domain::{
    CommandSpec, InputError, Job, JobContext, JobInput, JobKind, Profile, Source, UpgradeEcosystem,
    UpgradeSpec,
};
use crate::error::AppError;
use crate::routes::packages::{
    CiSnippetResponse, DockerfileSnippetResponse, KnownSystemDependenciesResponse,
    PackageAddRequest, PackageInstallRequest, PackageInstallResponse, PackageManifestInfo,
    PackageMutationResponse, PackageRemoveRequest, PackageReplaceRequest, PackageStatusRequest,
    PackageStatusResponse, PackageUpgradeInRangeRequest, PackageUpgradeInRangeResponse,
    PackageUpgradeMajorRequest, SystemDetectResponse, SystemGenerateRequest, SystemScriptRequest,
    SystemScriptResponse,
};
use crate::store;
use crate::workspace::{self, EditOp, Tree};
use crate::workspace_store::{self, FileMeta};
use crate::workspace_view;

use super::manifest::{
    self, Ecosystem, PackageManager, ScannedFile, WorkspaceScan, normalized_name,
};
use super::system_deps;

const DEFAULT_PACKAGE_JOB_TIMEOUT: u32 = 900;
const MIN_PACKAGE_JOB_TIMEOUT: u32 = 10;
const MAX_PACKAGE_JOB_TIMEOUT: u32 = 1800;

fn input_error(error: InputError) -> AppError {
    AppError::coded(StatusCode::BAD_REQUEST, error.code, error.message)
}

fn revision_conflict(id: &str, current: i64, expected: i64) -> AppError {
    AppError::coded(
        StatusCode::CONFLICT,
        "revision_conflict",
        format!("workspace {id} is at revision {current}, not the expected {expected}"),
    )
    .with_details(json!({"current_revision": current}))
}

/// Load the workspace with the contents `reads` names; every other file is listed but unread.
async fn load_reads(
    state: &AppState,
    tenant: &str,
    workspace_id: &str,
    revision: Option<i64>,
    reads: fn(&[FileMeta]) -> BTreeSet<String>,
) -> Result<(i64, Tree), AppError> {
    let view =
        workspace_view::load_view(&state.pool, tenant, workspace_id, |files, _| reads(files))
            .await?;
    if let Some(pinned) = revision
        && pinned != view.revision
    {
        return Err(revision_conflict(workspace_id, view.revision, pinned));
    }
    Ok((view.revision, view.tree))
}

/// Load the workspace with its dependency manifests and lockfiles.
async fn load_workspace(
    state: &AppState,
    tenant: &str,
    workspace_id: &str,
    revision: Option<i64>,
) -> Result<(i64, Tree), AppError> {
    load_reads(state, tenant, workspace_id, revision, |files| {
        workspace_view::paths_where(files, manifest::may_read_manifest)
    })
    .await
}

/// Load the workspace with everything system-dependency detection reads.
async fn load_detection_sources(
    state: &AppState,
    tenant: &str,
    workspace_id: &str,
    revision: Option<i64>,
) -> Result<(i64, Tree), AppError> {
    load_reads(
        state,
        tenant,
        workspace_id,
        revision,
        system_deps::detection_reads,
    )
    .await
}

fn validate_job_timeout(timeout: Option<u32>) -> Result<u32, AppError> {
    let Some(seconds) = timeout else {
        return Ok(DEFAULT_PACKAGE_JOB_TIMEOUT);
    };
    if !(MIN_PACKAGE_JOB_TIMEOUT..=MAX_PACKAGE_JOB_TIMEOUT).contains(&seconds) {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "invalid_timeout",
            format!(
                "timeout_seconds must be between {MIN_PACKAGE_JOB_TIMEOUT} and \
                 {MAX_PACKAGE_JOB_TIMEOUT}"
            ),
        ));
    }
    Ok(seconds)
}

fn validate_edit_package_name(name: &str) -> Result<(), AppError> {
    if manifest::valid_package_name(name) {
        Ok(())
    } else {
        Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "invalid_package_name",
            format!("package name {name:?} is not a valid dependency name"),
        ))
    }
}

fn validate_upgrade_package_names(packages: &[String]) -> Result<(), AppError> {
    if packages.len() > 64 {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "invalid_package_name",
            "packages carries more than 64 names".to_owned(),
        ));
    }
    for name in packages {
        if !crate::domain::valid_upgrade_package_name(name) {
            return Err(AppError::coded(
                StatusCode::BAD_REQUEST,
                "invalid_package_name",
                format!(
                    "package name {name:?} must be 1..=128 characters of a package name, npm \
                     @scope/name or Go module path"
                ),
            ));
        }
    }
    Ok(())
}

fn validate_edit_constraint(constraint: &str) -> Result<(), AppError> {
    if manifest::valid_constraint(constraint) {
        Ok(())
    } else {
        Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "invalid_constraint",
            format!("constraint {constraint:?} is not valid"),
        ))
    }
}

fn validate_target_version(version: &str) -> Result<(), AppError> {
    let valid = !version.is_empty()
        && !version.starts_with('-')
        && version.len() <= 64
        && version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'+' | b'-'));
    if valid {
        Ok(())
    } else {
        Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "invalid_target_version",
            format!("target_version {version:?} must be 1..=64 characters of [A-Za-z0-9.+-]"),
        ))
    }
}

/// Submit one bounded job through the same rows-only tenant GitHub precheck every job-create path
/// uses (refusing an unallowlisted repository or missing installation before the row exists).
///
/// # Errors
///
/// `invalid_job_input` for a bad input, the shared tenant GitHub refusals, and database errors.
pub async fn submit_job(
    state: &AppState,
    tenant: &str,
    kind: JobKind,
    input: &JobInput,
    timeout_seconds: u32,
) -> Result<Job, AppError> {
    input.validate(kind).map_err(input_error)?;
    let legacy = crate::tenant_github::legacy_defaults_for_state(state);
    crate::tenant_github::precheck_job_input(&state.pool, tenant, kind, input, &legacy).await?;
    for id in input.workspace_source_ids() {
        match workspace_store::state(&state.pool, tenant, id).await? {
            Some(state) if state == "ready" => {}
            Some(state) => return Err(workspace_store::workspace_not_ready(id, &state)),
            None => return Err(workspace_store::workspace_not_found(id)),
        }
    }
    let input_value = serde_json::to_value(input).map_err(|error| {
        AppError::BadRequest(format!("job input could not be serialized: {error}"))
    })?;
    let workspace_id = match &input.source {
        Some(Source::Workspace { id, .. }) => Some(id.clone()),
        _ => None,
    };
    let request_hash = workspace::sha256_hex(
        format!("{}\n{}\n{}", kind.as_str(), input_value, timeout_seconds).as_bytes(),
    );
    let request = store::NewJob {
        kind,
        workspace_id: workspace_id.as_deref(),
        input: &input_value,
        context: &JobContext::default(),
        tier: None,
        idempotency_key: None,
        timeout_seconds,
        request_hash: &request_hash,
    };
    store::submit_job(&state.pool, tenant, &request, input).await
}

fn detected_managers(scan: &WorkspaceScan) -> BTreeSet<PackageManager> {
    scan.files
        .iter()
        .filter(|file| file.file_kind != "lockfile")
        .map(|file| file.manager)
        .collect()
}

fn manager_list(managers: &BTreeSet<PackageManager>) -> String {
    if managers.is_empty() {
        "none".to_owned()
    } else {
        managers
            .iter()
            .map(|manager| manager.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn manifest_dir_for(
    scan: &WorkspaceScan,
    manager: PackageManager,
) -> Result<Option<String>, String> {
    let mut dirs: BTreeSet<String> = BTreeSet::new();
    for file in &scan.files {
        if file.file_kind == "lockfile" || file.manager != manager {
            continue;
        }
        if file.file_kind == "requirements" && manager != PackageManager::Pip {
            continue;
        }
        let dir = file.path.rsplit_once('/').map_or("", |(parent, _)| parent);
        dirs.insert(dir.to_owned());
    }
    match dirs.len() {
        0 => Err(format!(
            "no manifest for manager {} was found in this workspace",
            manager.as_str()
        )),
        1 => {
            let dir = dirs.into_iter().next().unwrap_or_default();
            Ok((!dir.is_empty()).then_some(dir))
        }
        _ => Err(format!(
            "manager {} has manifests in several directories ({}); install targets one directory",
            manager.as_str(),
            dirs.into_iter().collect::<Vec<_>>().join(", ")
        )),
    }
}

/// The JavaScript lockfiles the runner image has a package manager for.
const JS_LOCKFILES: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
];

fn has_lockfile(tree: &Tree, dir: Option<&str>, name: &str) -> bool {
    let path = match dir {
        Some(dir) => format!("{dir}/{name}"),
        None => name.to_owned(),
    };
    tree.contains_key(&path) && !manifest::path_skipped(&path)
}

fn install_plan(
    manager: PackageManager,
    scan: &WorkspaceScan,
    tree: &Tree,
) -> Result<(Vec<String>, bool, Option<String>), String> {
    let argv = match manager {
        PackageManager::Cargo => {
            if !scan
                .files
                .iter()
                .any(|file| file.path.ends_with("Cargo.toml"))
            {
                return Err("no Cargo.toml was found in this workspace".to_owned());
            }
            vec!["cargo".to_owned(), "fetch".to_owned()]
        }
        PackageManager::Uv => {
            if !scan.files.iter().any(|file| {
                file.path.ends_with("pyproject.toml") || file.file_kind == "requirements"
            }) {
                return Err("no pyproject.toml or requirements file was found".to_owned());
            }
            vec!["uv".to_owned(), "sync".to_owned()]
        }
        PackageManager::Pip => {
            let requirements: Vec<&ScannedFile> = scan
                .files
                .iter()
                .filter(|file| file.file_kind == "requirements")
                .collect();
            let Some(file) = requirements.first() else {
                return Err("no requirements file was found in this workspace".to_owned());
            };
            let (cwd, filename) = match file.path.rsplit_once('/') {
                Some((dir, name)) => (Some(dir.to_owned()), name.to_owned()),
                None => (None, file.path.clone()),
            };
            let argv = vec![
                "uv".to_owned(),
                "pip".to_owned(),
                "install".to_owned(),
                "-r".to_owned(),
                filename,
            ];
            validate_plan_argv(&argv)?;
            return Ok((argv, false, cwd));
        }
        PackageManager::Npm => {
            let dir = manifest_dir_for(scan, manager)?;
            let argv = if has_lockfile(tree, dir.as_deref(), "package-lock.json") {
                vec!["npm".to_owned(), "ci".to_owned()]
            } else {
                vec!["npm".to_owned(), "install".to_owned()]
            };
            validate_plan_argv(&argv)?;
            return Ok((argv, true, dir));
        }
        PackageManager::Pnpm => {
            let dir = manifest_dir_for(scan, manager)?;
            let argv = if has_lockfile(tree, dir.as_deref(), "pnpm-lock.yaml") {
                vec![
                    "pnpm".to_owned(),
                    "install".to_owned(),
                    "--frozen-lockfile".to_owned(),
                ]
            } else {
                vec!["pnpm".to_owned(), "install".to_owned()]
            };
            validate_plan_argv(&argv)?;
            return Ok((argv, true, dir));
        }
        PackageManager::Bun => {
            let dir = manifest_dir_for(scan, manager)?;
            let argv = if has_lockfile(tree, dir.as_deref(), "bun.lock")
                || has_lockfile(tree, dir.as_deref(), "bun.lockb")
            {
                vec![
                    "bun".to_owned(),
                    "install".to_owned(),
                    "--frozen-lockfile".to_owned(),
                ]
            } else {
                vec!["bun".to_owned(), "install".to_owned()]
            };
            validate_plan_argv(&argv)?;
            return Ok((argv, true, dir));
        }
        PackageManager::Yarn => {
            return Err(
                "yarn is not on the runner command allowlist; no install command was submitted"
                    .to_owned(),
            );
        }
        PackageManager::Poetry => {
            return Err(
                "poetry is not supported by the runner command allowlist; use uv or pip".to_owned(),
            );
        }
    };
    validate_plan_argv(&argv)?;
    let dir = manifest_dir_for(scan, manager)?;
    Ok((argv, true, dir))
}

fn validate_plan_argv(argv: &[String]) -> Result<(), String> {
    crate::runner::command::validate_argv(argv)
}

fn manager_profile(manager: PackageManager) -> Profile {
    match manager {
        PackageManager::Cargo => Profile::Rust,
        PackageManager::Uv | PackageManager::Pip | PackageManager::Poetry => Profile::Python,
        PackageManager::Npm | PackageManager::Pnpm | PackageManager::Yarn | PackageManager::Bun => {
            Profile::Js
        }
    }
}

fn manager_ecosystem(manager: PackageManager) -> Ecosystem {
    match manager {
        PackageManager::Cargo => Ecosystem::Rust,
        PackageManager::Uv | PackageManager::Pip | PackageManager::Poetry => Ecosystem::Python,
        PackageManager::Npm | PackageManager::Pnpm | PackageManager::Yarn | PackageManager::Bun => {
            Ecosystem::JavaScript
        }
    }
}

const STATUS_NOTE: &str = "Deterministic manifest/lockfile inventory only: no registry freshness \
    or CVE database was queried, and this is not a statement that dependencies are current.";

/// Read a workspace's deterministic package inventory.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_conflict` (409), invalid ids (400) and database errors.
pub async fn status(
    state: &AppState,
    tenant: &str,
    req: &PackageStatusRequest,
) -> Result<PackageStatusResponse, AppError> {
    let (revision, tree) = load_workspace(state, tenant, &req.workspace_id, req.revision).await?;
    let scan = manifest::scan_workspace(&tree);
    let mut reasons = scan.reasons.clone();
    let mut truncated = scan.truncated;
    let mut manifests = Vec::with_capacity(scan.files.len());
    let mut packages = Vec::new();
    for file in &scan.files {
        manifests.push(PackageManifestInfo {
            path: file.path.clone(),
            ecosystem: file.ecosystem,
            manager: file.manager,
            kind: file.file_kind.clone(),
            dependencies: u32::try_from(file.entries.len()).unwrap_or(u32::MAX),
            lockfile: file.lockfile.clone(),
        });
        for entry in &file.entries {
            if packages.len() >= manifest::MAX_STATUS_PACKAGES {
                truncated = true;
                break;
            }
            packages.push(entry.clone());
        }
    }
    if truncated
        && !reasons
            .iter()
            .any(|reason| reason.contains("status package list"))
    {
        reasons.push(format!(
            "status package list truncated at {} entries",
            manifest::MAX_STATUS_PACKAGES
        ));
    }
    let status_state = if scan.files.is_empty() {
        if reasons.is_empty() {
            reasons.push(
                "no recognized Rust, Python or JavaScript manifest or lockfile was found; this \
                 is not a dependency-health verdict"
                    .to_owned(),
            );
        }
        "no_manifests"
    } else if reasons.is_empty() && !truncated {
        "ok"
    } else {
        "degraded"
    };
    Ok(PackageStatusResponse {
        workspace_id: req.workspace_id.clone(),
        revision,
        state: status_state.to_owned(),
        reasons,
        evidence: scan.inspected,
        manifests,
        packages,
        truncated,
        registry_checked: false,
        note: STATUS_NOTE.to_owned(),
    })
}

/// Plan and submit a bounded dependency install command job.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_conflict` (409), invalid timeout (400), job refusal
/// (400) and database errors.
#[allow(clippy::too_many_lines)] // reason: linear validate/plan/submit flow for one install mutation
pub async fn install(
    state: &AppState,
    tenant: &str,
    req: &PackageInstallRequest,
) -> Result<PackageInstallResponse, AppError> {
    let timeout = validate_job_timeout(req.timeout_seconds)?;
    let (revision, tree) = load_workspace(state, tenant, &req.workspace_id, req.revision).await?;
    let scan = manifest::scan_workspace(&tree);
    let mut detected = detected_managers(&scan);
    if detected.is_empty() && manifest::has_yarn_lock(&tree) {
        detected.insert(PackageManager::Yarn);
    }
    let manager = if let Some(requested) = req.manager {
        if !detected.contains(&requested) {
            return Ok(PackageInstallResponse {
                workspace_id: req.workspace_id.clone(),
                revision,
                state: "unavailable".to_owned(),
                reason: Some(format!(
                    "manager {} was requested but this workspace has manifests for: {}",
                    requested.as_str(),
                    manager_list(&detected)
                )),
                manager: Some(requested),
                argv: Vec::new(),
                mutates: false,
                job: None,
                note:
                    "No job was submitted; submission is not evidence dependencies were installed."
                        .to_owned(),
            });
        }
        requested
    } else {
        match detected.len() {
            0 => {
                return Ok(PackageInstallResponse {
                    workspace_id: req.workspace_id.clone(),
                    revision,
                    state: "unavailable".to_owned(),
                    reason: Some(
                        "no recognized manifest was found, so no install command was planned"
                            .to_owned(),
                    ),
                    manager: None,
                    argv: Vec::new(),
                    mutates: false,
                    job: None,
                    note: "No job was submitted; an empty workspace is not evidence that dependencies are installed."
                        .to_owned(),
                });
            }
            1 => *detected.iter().next().unwrap_or(&PackageManager::Cargo),
            _ => {
                return Ok(PackageInstallResponse {
                    workspace_id: req.workspace_id.clone(),
                    revision,
                    state: "unavailable".to_owned(),
                    reason: Some(format!(
                        "several package managers were detected ({}); name one with manager",
                        manager_list(&detected)
                    )),
                    manager: None,
                    argv: Vec::new(),
                    mutates: false,
                    job: None,
                    note: "No job was submitted because the manager was ambiguous.".to_owned(),
                });
            }
        }
    };
    let (argv, mutates, cwd) = match install_plan(manager, &scan, &tree) {
        Ok(plan) => plan,
        Err(reason) => {
            return Ok(PackageInstallResponse {
                workspace_id: req.workspace_id.clone(),
                revision,
                state: "unavailable".to_owned(),
                reason: Some(reason),
                manager: Some(manager),
                argv: Vec::new(),
                mutates: false,
                job: None,
                note: "No job was submitted for this manager.".to_owned(),
            });
        }
    };
    let ecosystem = manager_ecosystem(manager);
    let input = JobInput {
        profile: manager_profile(manager),
        source: Some(Source::Workspace {
            id: req.workspace_id.clone(),
            revision: Some(revision),
        }),
        command: Some(CommandSpec {
            argv: argv.clone(),
            cwd,
            mutates,
            services: None,
            timeout: Some(u64::from(timeout)),
        }),
        ..JobInput::default()
    };
    let job = submit_job(state, tenant, JobKind::Command, &input, timeout).await?;
    Ok(PackageInstallResponse {
        workspace_id: req.workspace_id.clone(),
        revision,
        state: "submitted".to_owned(),
        reason: None,
        manager: Some(manager),
        argv,
        mutates,
        job: Some(job),
        note: format!(
            "Install submitted as a bounded command job on the {} profile; submission is not \
             evidence packages were installed, and the Pod may require registry network access.",
            ecosystem.as_str()
        ),
    })
}

/// Submit an in-range lockfile upgrade through the existing `dependency_upgrade` job kind.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_conflict` (409), invalid names/timeout (400), job
/// refusal (400) and database errors.
#[allow(clippy::too_many_lines)] // reason: ecosystem resolution + request validation + job submit in one route flow.
pub async fn upgrade_in_range(
    state: &AppState,
    tenant: &str,
    req: &PackageUpgradeInRangeRequest,
) -> Result<PackageUpgradeInRangeResponse, AppError> {
    let timeout = validate_job_timeout(req.timeout_seconds)?;
    validate_upgrade_package_names(&req.packages)?;
    let (revision, tree) = load_workspace(
        state,
        tenant,
        &req.workspace_id,
        Some(req.expected_revision),
    )
    .await?;
    let has_rust = manifest::has_lockfile(&tree, "Cargo.lock");
    let has_python = manifest::has_lockfile(&tree, "uv.lock");
    let has_js = JS_LOCKFILES
        .iter()
        .any(|name| manifest::has_lockfile(&tree, name));
    let has_yarn = manifest::has_yarn_lock(&tree);
    let ecosystem = match req.ecosystem {
        Some(Ecosystem::Rust) if has_rust => Ecosystem::Rust,
        Some(Ecosystem::Rust) => {
            return Ok(unavailable_in_range(
                req,
                revision,
                "no Cargo.lock was found in this workspace; the in-range lockfile upgrade is unavailable (this is not an up-to-date verdict)"
                    .to_owned(),
            ));
        }
        Some(Ecosystem::Python) if has_python => Ecosystem::Python,
        Some(Ecosystem::Python) => {
            return Ok(unavailable_in_range(
                req,
                revision,
                "no uv.lock was found in this workspace; the in-range lockfile upgrade is unavailable (this is not an up-to-date verdict)"
                    .to_owned(),
            ));
        }
        Some(Ecosystem::JavaScript) if has_js => Ecosystem::JavaScript,
        Some(Ecosystem::JavaScript) => {
            let reason = if has_yarn {
                "only yarn.lock was found: yarn is not installed in the runner image (only npm, pnpm and bun lockfiles are supported)"
            } else {
                "no package-lock.json, pnpm-lock.yaml or bun.lock was found in this workspace; the in-range lockfile upgrade is unavailable (this is not an up-to-date verdict)"
            };
            return Ok(unavailable_in_range(req, revision, reason.to_owned()));
        }
        // Rust or Python is the default even beside a JavaScript lockfile (a `web/` directory, for
        // example); JavaScript is the default only when it is the one supported ecosystem.
        None => match (has_rust, has_python, has_js) {
            (true, false, _) => Ecosystem::Rust,
            (false, true, _) => Ecosystem::Python,
            (false, false, true) => Ecosystem::JavaScript,
            (true, true, _) => {
                return Ok(unavailable_in_range(
                    req,
                    revision,
                    "both Cargo.lock and uv.lock exist; name the target ecosystem".to_owned(),
                ));
            }
            (false, false, false) => {
                let reason = if has_yarn {
                    "only yarn.lock was found: yarn is not installed in the runner image (only npm, pnpm and bun lockfiles are supported)"
                } else {
                    "the dependency_upgrade runner supports Cargo.lock, uv.lock and JavaScript lockfiles (package-lock.json/pnpm-lock.yaml/bun.lock); no resolved lockfile was found, so the in-range upgrade is unavailable (this is not an up-to-date verdict)"
                };
                return Ok(unavailable_in_range(req, revision, reason.to_owned()));
            }
        },
    };
    let (profile, target, lockfiles): (_, _, &[&str]) = match ecosystem {
        Ecosystem::Rust => (Profile::Rust, UpgradeEcosystem::Rust, &["Cargo.lock"][..]),
        Ecosystem::Python => (Profile::Python, UpgradeEcosystem::Python, &["uv.lock"][..]),
        Ecosystem::JavaScript => (Profile::Js, UpgradeEcosystem::JavaScript, JS_LOCKFILES),
    };
    // The job upgrades the workspace root, so a lockfile further down cannot be served.
    if !lockfiles.iter().any(|name| has_lockfile(&tree, None, name)) {
        return Ok(unavailable_in_range(
            req,
            revision,
            format!(
                "the {} lockfile is only in a subdirectory and the in-range upgrade works on the workspace root; no upgrade was run (this is not an up-to-date verdict)",
                ecosystem.as_str()
            ),
        ));
    }
    let input = JobInput {
        profile,
        source: Some(Source::Workspace {
            id: req.workspace_id.clone(),
            revision: Some(revision),
        }),
        upgrade: Some(UpgradeSpec {
            apply: req.apply,
            packages: req.packages.clone(),
            // A runner from before `input.upgrade.ecosystem` refuses a spec that carries it.
            ecosystem: (req.ecosystem.is_some() || !is_sole_ecosystem(&tree, ecosystem))
                .then_some(target),
            ..UpgradeSpec::default()
        }),
        ..JobInput::default()
    };
    let job = submit_job(state, tenant, JobKind::DependencyUpgrade, &input, timeout).await?;
    Ok(PackageUpgradeInRangeResponse {
        workspace_id: req.workspace_id.clone(),
        revision,
        state: "submitted".to_owned(),
        reason: None,
        ecosystem: Some(ecosystem),
        packages: req.packages.clone(),
        apply: req.apply,
        job: Some(job),
        note: "Lockfile upgrade submitted as a dependency_upgrade job; submission is not proof the lockfile changed, and the runner supports Cargo.lock, uv.lock and JavaScript manager lockfiles (package-lock.json/pnpm-lock.yaml/bun.lock)."
            .to_owned(),
    })
}

/// Whether `ecosystem` is the only one this tree declares, so that the runner's own detection at
/// the workspace root reaches the same answer without being told.
fn is_sole_ecosystem(tree: &Tree, ecosystem: Ecosystem) -> bool {
    // Per ecosystem: the root files the runner detects it by, and its lockfiles at any depth.
    let declares = |candidate: Ecosystem| {
        let (markers, lockfiles): (&[&str], &[&str]) = match candidate {
            Ecosystem::Rust => (&["Cargo.toml"], &["Cargo.lock"]),
            Ecosystem::Python => (
                &[
                    "pyproject.toml",
                    "uv.lock",
                    "poetry.lock",
                    "Pipfile",
                    "Pipfile.lock",
                    "environment.yml",
                    "environment.yaml",
                ],
                &["uv.lock"],
            ),
            Ecosystem::JavaScript => (&["package.json", "tsconfig.json"], JS_LOCKFILES),
        };
        let at_root = markers.iter().any(|name| has_lockfile(tree, None, name));
        let anywhere = lockfiles
            .iter()
            .any(|name| manifest::has_lockfile(tree, name));
        (at_root, anywhere)
    };
    let others_absent = [Ecosystem::Rust, Ecosystem::Python, Ecosystem::JavaScript]
        .into_iter()
        .filter(|candidate| *candidate != ecosystem)
        .all(|candidate| declares(candidate) == (false, false));
    declares(ecosystem).0 && others_absent && !has_lockfile(tree, None, "go.mod")
}

fn unavailable_in_range(
    req: &PackageUpgradeInRangeRequest,
    revision: i64,
    reason: String,
) -> PackageUpgradeInRangeResponse {
    PackageUpgradeInRangeResponse {
        workspace_id: req.workspace_id.clone(),
        revision,
        state: "unavailable".to_owned(),
        reason: Some(reason),
        ecosystem: None,
        packages: req.packages.clone(),
        apply: req.apply,
        job: None,
        note: "No job was submitted and no claim about dependency freshness is made.".to_owned(),
    }
}

fn candidate_manifests<'a>(
    scan: &'a WorkspaceScan,
    requested_manifest: Option<&str>,
    requested_ecosystem: Option<Ecosystem>,
    include_requirements: bool,
) -> Result<Vec<&'a ScannedFile>, AppError> {
    if let Some(path) = requested_manifest {
        let Some(file) = scan
            .files
            .iter()
            .find(|file| file.path == path && file.file_kind != "lockfile")
        else {
            return Err(AppError::coded(
                StatusCode::NOT_FOUND,
                "manifest_not_found",
                format!("manifest {path:?} was not found in this workspace"),
            ));
        };
        if !include_requirements && file.file_kind == "requirements" {
            return Err(AppError::coded(
                StatusCode::BAD_REQUEST,
                "manifest_not_editable",
                format!("manifest {path:?} does not support constraint rewrites"),
            ));
        }
        if let Some(ecosystem) = requested_ecosystem
            && ecosystem != file.ecosystem
        {
            return Err(AppError::coded(
                StatusCode::BAD_REQUEST,
                "manifest_ecosystem_mismatch",
                format!(
                    "manifest {path:?} is {}, not {}",
                    file.ecosystem.as_str(),
                    ecosystem.as_str()
                ),
            ));
        }
        return Ok(vec![file]);
    }
    let candidates: Vec<&ScannedFile> = scan
        .files
        .iter()
        .filter(|file| file.file_kind != "lockfile")
        .filter(|file| include_requirements || file.file_kind != "requirements")
        .filter(|file| requested_ecosystem.is_none_or(|ecosystem| file.ecosystem == ecosystem))
        .collect();
    if candidates.is_empty() {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "manifest_not_found",
            "no matching editable manifest was found in this workspace".to_owned(),
        ));
    }
    Ok(candidates)
}

fn select_single_manifest<'a>(
    scan: &'a WorkspaceScan,
    requested_manifest: Option<&str>,
    requested_ecosystem: Option<Ecosystem>,
    include_requirements: bool,
) -> Result<&'a ScannedFile, AppError> {
    let candidates = candidate_manifests(
        scan,
        requested_manifest,
        requested_ecosystem,
        include_requirements,
    )?;
    if candidates.len() == 1 {
        return Ok(candidates[0]);
    }
    let paths: Vec<&str> = candidates.iter().map(|file| file.path.as_str()).collect();
    Err(AppError::coded(
        StatusCode::BAD_REQUEST,
        "manifest_ambiguous",
        format!(
            "several manifests match ({}); name one with manifest or narrow with ecosystem",
            paths.join(", ")
        ),
    ))
}

fn map_edit_error(error: &str, path: &str) -> AppError {
    if error.contains("already contains") {
        AppError::coded(
            StatusCode::CONFLICT,
            "package_already_present",
            format!("{path}: {error}"),
        )
    } else if error.contains("does not contain") {
        AppError::coded(
            StatusCode::NOT_FOUND,
            "package_not_found",
            format!("{path}: {error}"),
        )
    } else {
        AppError::coded(
            StatusCode::BAD_REQUEST,
            "manifest_edit_failed",
            format!("{path}: {error}"),
        )
    }
}

fn empty_mutation(
    workspace_id: &str,
    revision: i64,
    state: &str,
    reason: Option<String>,
    advisory_verified: Option<bool>,
    notes: Vec<String>,
) -> PackageMutationResponse {
    PackageMutationResponse {
        workspace_id: workspace_id.to_owned(),
        revision,
        state: state.to_owned(),
        reason,
        changed: false,
        changed_files: Vec::new(),
        results: Vec::new(),
        lockfile_updated: false,
        advisory_verified,
        notes,
    }
}

#[allow(clippy::too_many_arguments)] // reason: single internal helper carrying the manifest mutation context
async fn apply_manifest_write(
    state: &AppState,
    tenant: &str,
    workspace_id: &str,
    expected_revision: i64,
    path: &str,
    new_content: String,
    notes: Vec<String>,
    advisory_verified: Option<bool>,
) -> Result<PackageMutationResponse, AppError> {
    let ops = vec![EditOp::Write {
        path: path.to_owned(),
        text: Some(new_content),
        base64: None,
        encoding: None,
        executable: None,
    }];
    let (revision, results) = workspace_store::apply(
        &state.pool,
        tenant,
        workspace_id,
        Some(expected_revision),
        &ops,
    )
    .await?;
    let changed = revision != expected_revision;
    let changed_files: Vec<String> = results.iter().map(|result| result.path.clone()).collect();
    let mut all_notes = notes;
    all_notes.push(
        "Manifest entries were edited deterministically; lockfile_updated=false — resolve the \
         lockfile with the in-range upgrade job or an install job."
            .to_owned(),
    );
    Ok(PackageMutationResponse {
        workspace_id: workspace_id.to_owned(),
        revision,
        state: if changed { "applied" } else { "no_change" }.to_owned(),
        reason: (!changed)
            .then(|| "the rewritten manifest already matched the workspace".to_owned()),
        changed,
        changed_files,
        results,
        lockfile_updated: false,
        advisory_verified,
        notes: all_notes,
    })
}

#[allow(clippy::too_many_lines)] // reason: constraint rewrite and workspace apply kept in one flow
async fn apply_constraint_upgrade(
    state: &AppState,
    tenant: &str,
    req: &PackageUpgradeMajorRequest,
    advisory_verified: bool,
    cve: bool,
) -> Result<PackageMutationResponse, AppError> {
    let (revision, tree) = load_workspace(
        state,
        tenant,
        &req.workspace_id,
        Some(req.expected_revision),
    )
    .await?;
    let constraint_notes = if cve {
        vec![
            "Caller-supplied fix constraints were applied to manifest entries only; no advisory/CVE database was consulted, so this does not prove any CVE is remediated."
                .to_owned(),
        ]
    } else {
        vec![
            "No registry version lookup was performed; the target constraints came from the caller."
                .to_owned(),
        ]
    };
    let advisory_flag = cve.then_some(advisory_verified);
    if req.packages.is_empty() {
        return Ok(empty_mutation(
            &req.workspace_id,
            revision,
            "unavailable",
            Some(if cve {
                "no packages were named; no CVE advisory data is available from this service without network access".to_owned()
            } else {
                "packages must not be empty for a major upgrade".to_owned()
            }),
            advisory_flag,
            constraint_notes,
        ));
    }
    for name in &req.packages {
        validate_edit_package_name(name)?;
    }
    let constraint_spec = if let Some(constraint) = &req.new_constraint {
        validate_edit_constraint(constraint)?;
        Ok(constraint.clone())
    } else if let Some(target) = &req.target_version {
        validate_target_version(target)?;
        Err(target.clone())
    } else {
        return Ok(empty_mutation(
            &req.workspace_id,
            revision,
            "unavailable",
            Some(if cve {
                "no advisory/CVE database or registry lookup is available deterministically; supply new_constraint or target_version with packages, or use the in-range dependency_upgrade job. No package was changed and this is not a clean CVE verdict."
                    .to_owned()
            } else {
                "major upgrade requires an explicit new_constraint or target_version; registry version discovery is unavailable deterministically".to_owned()
            }),
            advisory_flag,
            constraint_notes,
        ));
    };
    let scan = manifest::scan_workspace(&tree);
    let candidates = candidate_manifests(&scan, req.manifest.as_deref(), req.ecosystem, false)?;
    let mut matched: BTreeSet<String> = BTreeSet::new();
    let mut ops = Vec::new();
    for file in &candidates {
        let Some(content) = manifest::manifest_text(&tree, &file.path) else {
            continue;
        };
        let constraint = match &constraint_spec {
            Ok(constraint) => constraint.clone(),
            Err(target) => manifest::derive_constraint(file.ecosystem, target),
        };
        let updates: Vec<(String, String)> = req
            .packages
            .iter()
            .map(|name| (name.clone(), constraint.clone()))
            .collect();
        // A package may live in another matching manifest; one found nowhere is refused below.
        let (new_content, found, _missing) =
            manifest::update_manifest_constraints(file.ecosystem, &file.path, content, &updates)
                .map_err(|error| map_edit_error(&error, &file.path))?;
        for name in found {
            matched.insert(normalized_name(&name));
        }
        if let Some(new_content) = new_content
            && new_content != content
        {
            ops.push(EditOp::Write {
                path: file.path.clone(),
                text: Some(new_content),
                base64: None,
                encoding: None,
                executable: None,
            });
        }
    }
    let missing_packages: Vec<String> = req
        .packages
        .iter()
        .filter(|name| !matched.contains(&normalized_name(name)))
        .cloned()
        .collect();
    if !missing_packages.is_empty() {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "package_not_found",
            format!(
                "package(s) {} were not found in the matching manifest(s)",
                missing_packages.join(", ")
            ),
        ));
    }
    if ops.is_empty() {
        return Ok(empty_mutation(
            &req.workspace_id,
            revision,
            "no_change",
            Some(
                "the requested constraints are already present in the matching manifest(s); no \
                 workspace revision changed"
                    .to_owned(),
            ),
            advisory_flag,
            constraint_notes,
        ));
    }
    let (new_revision, results) =
        workspace_store::apply(&state.pool, tenant, &req.workspace_id, Some(revision), &ops)
            .await?;
    let changed = new_revision != revision;
    let changed_files: Vec<String> = results.iter().map(|result| result.path.clone()).collect();
    let mut notes = constraint_notes;
    notes.push(
        "Manifest constraints were edited deterministically; lockfile_updated=false — resolve \
         the lockfile with the in-range upgrade job or an install job."
            .to_owned(),
    );
    Ok(PackageMutationResponse {
        workspace_id: req.workspace_id.clone(),
        revision: new_revision,
        state: if changed { "applied" } else { "no_change" }.to_owned(),
        reason: (!changed)
            .then(|| "the rewritten manifests already matched the workspace".to_owned()),
        changed,
        changed_files,
        results,
        lockfile_updated: false,
        advisory_verified: advisory_flag,
        notes,
    })
}

/// Apply explicit major-version constraints to workspace manifests.
///
/// # Errors
///
/// `workspace_not_found`/`manifest_not_found`/`package_not_found` (404), `revision_conflict`
/// (409), invalid input (400), caps (413) and database errors.
pub async fn upgrade_major(
    state: &AppState,
    tenant: &str,
    req: &PackageUpgradeMajorRequest,
) -> Result<PackageMutationResponse, AppError> {
    apply_constraint_upgrade(state, tenant, req, false, false).await
}

/// Apply caller-supplied CVE fix constraints to manifests, never claiming advisory verification.
///
/// # Errors
///
/// Same shape as [`upgrade_major`].
pub async fn upgrade_cve(
    state: &AppState,
    tenant: &str,
    req: &PackageUpgradeMajorRequest,
) -> Result<PackageMutationResponse, AppError> {
    apply_constraint_upgrade(state, tenant, req, false, true).await
}

/// Add one dependency to a workspace manifest.
///
/// # Errors
///
/// `workspace_not_found`/`manifest_not_found` (404), `revision_conflict`/`package_already_present`
/// (409), invalid input (400), caps (413) and database errors.
pub async fn add(
    state: &AppState,
    tenant: &str,
    req: &PackageAddRequest,
) -> Result<PackageMutationResponse, AppError> {
    validate_edit_package_name(&req.name)?;
    let constraint = req
        .constraint
        .as_deref()
        .or(req.version.as_deref())
        .unwrap_or("*");
    validate_edit_constraint(constraint)?;
    let (revision, tree) = load_workspace(
        state,
        tenant,
        &req.workspace_id,
        Some(req.expected_revision),
    )
    .await?;
    let scan = manifest::scan_workspace(&tree);
    let file = select_single_manifest(&scan, req.manifest.as_deref(), req.ecosystem, true)?;
    let Some(content) = manifest::manifest_text(&tree, &file.path) else {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "manifest_not_found",
            format!("manifest {:?} is not readable text", file.path),
        ));
    };
    let new_content = manifest::add_manifest_dependency(
        file.ecosystem,
        &file.path,
        content,
        &req.name,
        Some(constraint),
        req.dev,
    )
    .map_err(|error| map_edit_error(&error, &file.path))?;
    apply_manifest_write(
        state,
        tenant,
        &req.workspace_id,
        revision,
        &file.path,
        new_content,
        vec![format!(
            "Added {} to {} ({} manifest edit).",
            req.name,
            file.path,
            file.ecosystem.as_str()
        )],
        None,
    )
    .await
}

/// Remove one dependency from a workspace manifest.
///
/// # Errors
///
/// `workspace_not_found`/`manifest_not_found`/`package_not_found` (404),
/// `revision_conflict` (409), invalid input (400), caps (413) and database errors.
pub async fn remove(
    state: &AppState,
    tenant: &str,
    req: &PackageRemoveRequest,
) -> Result<PackageMutationResponse, AppError> {
    validate_edit_package_name(&req.name)?;
    let (revision, tree) = load_workspace(
        state,
        tenant,
        &req.workspace_id,
        Some(req.expected_revision),
    )
    .await?;
    let scan = manifest::scan_workspace(&tree);
    let file = select_single_manifest(&scan, req.manifest.as_deref(), req.ecosystem, true)?;
    let Some(content) = manifest::manifest_text(&tree, &file.path) else {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "manifest_not_found",
            format!("manifest {:?} is not readable text", file.path),
        ));
    };
    let new_content =
        manifest::remove_manifest_dependency(file.ecosystem, &file.path, content, &req.name)
            .map_err(|error| map_edit_error(&error, &file.path))?;
    apply_manifest_write(
        state,
        tenant,
        &req.workspace_id,
        revision,
        &file.path,
        new_content,
        vec![format!(
            "Removed {} from {} ({} manifest edit).",
            req.name,
            file.path,
            file.ecosystem.as_str()
        )],
        None,
    )
    .await
}

/// Atomically replace one dependency entry with another in a workspace manifest.
///
/// # Errors
///
/// `workspace_not_found`/`manifest_not_found`/`package_not_found` (404),
/// `revision_conflict`/`package_already_present` (409), invalid input (400), caps (413) and
/// database errors.
pub async fn replace(
    state: &AppState,
    tenant: &str,
    req: &PackageReplaceRequest,
) -> Result<PackageMutationResponse, AppError> {
    validate_edit_package_name(&req.old_name)?;
    validate_edit_package_name(&req.name)?;
    let (revision, tree) = load_workspace(
        state,
        tenant,
        &req.workspace_id,
        Some(req.expected_revision),
    )
    .await?;
    let scan = manifest::scan_workspace(&tree);
    let file = select_single_manifest(&scan, req.manifest.as_deref(), req.ecosystem, true)?;
    let Some(content) = manifest::manifest_text(&tree, &file.path) else {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "manifest_not_found",
            format!("manifest {:?} is not readable text", file.path),
        ));
    };
    let old_constraint = file
        .entries
        .iter()
        .find(|entry| {
            if file.ecosystem == Ecosystem::Python {
                normalized_name(&entry.name) == normalized_name(&req.old_name)
            } else {
                entry.name == req.old_name
            }
        })
        .and_then(|entry| entry.constraint.clone());
    let constraint = req
        .constraint
        .as_deref()
        .or(req.version.as_deref())
        .or(old_constraint.as_deref())
        .unwrap_or("*");
    validate_edit_constraint(constraint)?;
    let removed =
        manifest::remove_manifest_dependency(file.ecosystem, &file.path, content, &req.old_name)
            .map_err(|error| map_edit_error(&error, &file.path))?;
    // Checked on the original: removing its only hashed requirement would hide the pinning.
    manifest::refuse_unhashed_requirement(file.ecosystem, &file.path, content, &req.name)
        .map_err(|error| map_edit_error(&error, &file.path))?;
    let new_content = manifest::add_manifest_dependency(
        file.ecosystem,
        &file.path,
        &removed,
        &req.name,
        Some(constraint),
        req.dev,
    )
    .map_err(|error| map_edit_error(&error, &file.path))?;
    apply_manifest_write(
        state,
        tenant,
        &req.workspace_id,
        revision,
        &file.path,
        new_content,
        vec![format!(
            "Replaced {} with {} in {} ({} manifest edit).",
            req.old_name,
            req.name,
            file.path,
            file.ecosystem.as_str()
        )],
        None,
    )
    .await
}

/// Known system-dependency mapping table.
#[must_use]
pub fn system_known() -> KnownSystemDependenciesResponse {
    let dependencies = system_deps::known_dependencies();
    KnownSystemDependenciesResponse {
        package_manager: "apt-get".to_owned(),
        count: u32::try_from(dependencies.len()).unwrap_or(u32::MAX),
        dependencies,
        note: "Deterministic mapping table only; detection maps workspace evidence to these \
               packages and never installs or executes anything."
            .to_owned(),
    }
}

const SYSTEM_DETECT_NOTE: &str = "Heuristic detection over workspace manifest, import, include \
    and marker evidence only; the target image is not inspected and nothing was installed or \
    executed. No match is not proof that the image lacks system libraries.";

/// Detect system dependencies from workspace evidence.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_conflict` (409), invalid ids (400) and database errors.
pub async fn system_detect(
    state: &AppState,
    tenant: &str,
    req: &PackageStatusRequest,
) -> Result<SystemDetectResponse, AppError> {
    let (revision, tree) =
        load_detection_sources(state, tenant, &req.workspace_id, req.revision).await?;
    let result = system_deps::detect(&tree);
    let mut reasons = result.reasons;
    let detect_state = if result.detections.is_empty() {
        if result.scanned_files == 0 {
            reasons.push(
                "no recognizable manifest, import, include or marker files were scanned; \
                 detection is unavailable, not clean"
                    .to_owned(),
            );
            "unavailable"
        } else {
            reasons.push(
                "no known system-dependency mapping matched the scanned evidence; this is not \
                 proof the image lacks system libraries"
                    .to_owned(),
            );
            "no_known_matches"
        }
    } else if result.truncated || !reasons.is_empty() {
        "degraded"
    } else {
        "ok"
    };
    Ok(SystemDetectResponse {
        workspace_id: req.workspace_id.clone(),
        revision,
        state: detect_state.to_owned(),
        package_manager: "apt-get".to_owned(),
        apt_packages: result.apt_packages,
        detections: result.detections,
        scanned_files: result.scanned_files,
        reasons,
        truncated: result.truncated,
        note: SYSTEM_DETECT_NOTE.to_owned(),
    })
}

struct GenerationInput {
    packages: Vec<String>,
    detections: Vec<system_deps::DetectedSystemDependency>,
    scanned_files: u32,
    reasons: Vec<String>,
    state: String,
}

async fn resolve_generation(
    state: &AppState,
    tenant: &str,
    req: &SystemGenerateRequest,
) -> Result<GenerationInput, AppError> {
    if let Some(explicit) = &req.dependencies {
        let packages = system_deps::validate_apt_packages(explicit).map_err(|reason| {
            AppError::coded(StatusCode::BAD_REQUEST, "invalid_apt_packages", reason)
        })?;
        return Ok(GenerationInput {
            packages,
            detections: Vec::new(),
            scanned_files: 0,
            reasons: vec![
                "caller-supplied apt package list; workspace detection was not performed"
                    .to_owned(),
            ],
            state: "generated".to_owned(),
        });
    }
    let Some(workspace_id) = &req.workspace_id else {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_required",
            "supply workspace_id or an explicit dependencies list".to_owned(),
        ));
    };
    let (_revision, tree) =
        load_detection_sources(state, tenant, workspace_id, req.revision).await?;
    let result = system_deps::detect(&tree);
    let mut reasons = result.reasons;
    let packages = result.apt_packages;
    let generation_state = if packages.is_empty() {
        if result.scanned_files == 0 {
            reasons.push(
                "no recognizable manifest, import, include or marker files were scanned; \
                 no snippet was generated"
                    .to_owned(),
            );
            "unavailable"
        } else {
            reasons.push(
                "no known system-dependency mapping matched the scanned evidence; no snippet \
                 was generated and this is not proof the image lacks system libraries"
                    .to_owned(),
            );
            "no_known_matches"
        }
    } else if result.truncated || !reasons.is_empty() {
        "degraded"
    } else {
        "generated"
    };
    Ok(GenerationInput {
        packages,
        detections: result.detections,
        scanned_files: result.scanned_files,
        reasons,
        state: generation_state.to_owned(),
    })
}

/// Generate a deterministic Dockerfile `apt-get` snippet for explicit or detected packages.
///
/// # Errors
///
/// Invalid apt names or missing/foreign workspace (400/404), revision conflict (409), database
/// errors.
pub async fn system_dockerfile(
    state: &AppState,
    tenant: &str,
    req: &SystemGenerateRequest,
) -> Result<DockerfileSnippetResponse, AppError> {
    let input = resolve_generation(state, tenant, req).await?;
    Ok(DockerfileSnippetResponse {
        snippet: system_deps::dockerfile_snippet(&input.packages),
        state: input.state,
        packages: input.packages,
        reasons: input.reasons,
        detections: input.detections,
        scanned_files: input.scanned_files,
        note: "Deterministic Dockerfile text only; nothing was built, installed or executed."
            .to_owned(),
    })
}

/// Generate deterministic CI setup text for explicit or detected packages.
///
/// # Errors
///
/// Invalid apt names or missing/foreign workspace (400/404), revision conflict (409), database
/// errors.
pub async fn system_ci(
    state: &AppState,
    tenant: &str,
    req: &SystemGenerateRequest,
) -> Result<CiSnippetResponse, AppError> {
    let input = resolve_generation(state, tenant, req).await?;
    Ok(CiSnippetResponse {
        script: system_deps::ci_script(&input.packages),
        github_actions_step: system_deps::github_actions_step(&input.packages),
        state: input.state,
        packages: input.packages,
        reasons: input.reasons,
        detections: input.detections,
        scanned_files: input.scanned_files,
        note: "Deterministic CI setup text only; nothing was installed or executed.".to_owned(),
    })
}

/// Generate a deterministic shell install script for explicit packages or detected packages.
///
/// # Errors
///
/// Unsupported manager/format or unsafe package names (400), missing/foreign workspace
/// (400/404), revision conflict (409) and database errors.
#[allow(clippy::too_many_lines)] // reason: one linear request flow with per-branch honest error construction
pub async fn system_script(
    state: &AppState,
    tenant: &str,
    req: &SystemScriptRequest,
) -> Result<SystemScriptResponse, AppError> {
    let requested_format = req.format.as_deref().map_or("shell", str::trim);
    if !requested_format.is_empty() && !requested_format.eq_ignore_ascii_case("shell") {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "unsupported_format",
            format!(
                "script format {requested_format:?} is not supported; only \"shell\" is available"
            ),
        ));
    }
    let format = "shell";
    let requested_manager = req.manager.as_deref().unwrap_or("apt-get");
    let Some(manager) = system_deps::normalize_package_manager(requested_manager) else {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "unsupported_manager",
            format!(
                "package manager {requested_manager:?} is not supported; supported: {}",
                system_deps::SUPPORTED_PACKAGE_MANAGERS.join(", ")
            ),
        ));
    };

    let mut reasons = Vec::new();
    let (packages, detections, scanned_files, generation_state) =
        if let Some(explicit) = &req.packages {
            let packages = system_deps::validate_packages_for_manager(manager, explicit).map_err(
                |reason| AppError::coded(StatusCode::BAD_REQUEST, "invalid_packages", reason),
            )?;
            reasons.push(
                "caller-supplied package list; workspace detection was not performed".to_owned(),
            );
            (packages, Vec::new(), 0, "generated".to_owned())
        } else {
            let Some(workspace_id) = &req.workspace_id else {
                return Err(AppError::coded(
                    StatusCode::BAD_REQUEST,
                    "workspace_required",
                    "supply workspace_id or an explicit packages list".to_owned(),
                ));
            };
            let (_revision, tree) =
                load_detection_sources(state, tenant, workspace_id, req.revision).await?;
            let result = system_deps::detect(&tree);
            let packages = system_deps::packages_for_manager(&result, manager);
            reasons.extend(result.reasons);
            let generation_state = if system_deps::manager_mapping_key(manager).is_none() {
                reasons.push(format!(
                    "the known system-dependency mapping table has no {manager} package names; \
                     supply explicit packages with manager {manager} or use apt-get, apk, brew, \
                     yum or dnf"
                ));
                "unavailable"
            } else if packages.is_empty() {
                if result.scanned_files == 0 {
                    reasons.push(
                        "no recognizable manifest, import, include or marker files were scanned; \
                         no script was generated"
                            .to_owned(),
                    );
                    "unavailable"
                } else {
                    reasons.push(
                        "no known system-dependency mapping matched the scanned evidence; no \
                         script was generated and this is not proof the image lacks system \
                         libraries"
                            .to_owned(),
                    );
                    "no_known_matches"
                }
            } else if result.truncated || !reasons.is_empty() {
                "degraded"
            } else {
                "generated"
            };
            (
                packages,
                result.detections,
                result.scanned_files,
                generation_state.to_owned(),
            )
        };

    let script_content = system_deps::install_script(manager, &packages)
        .map_err(|reason| AppError::coded(StatusCode::BAD_REQUEST, "invalid_packages", reason))?;
    Ok(SystemScriptResponse {
        state: generation_state,
        package_manager: manager.to_owned(),
        format: format.to_owned(),
        script_content,
        dependencies_count: u32::try_from(packages.len()).unwrap_or(u32::MAX),
        packages,
        reasons,
        detections,
        scanned_files,
        note: "Deterministic shell script text only; nothing was installed, written or executed. \
               Commands are proposals to review; package availability on the target is \
               unverified."
            .to_owned(),
    })
}
