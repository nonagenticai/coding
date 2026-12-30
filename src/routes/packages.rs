//! Package and system-dependency routes.
//!
//! Every route is a static-path `POST` under `/api/packages/` with the workspace id in the JSON
//! body and the tenant from `X-Tenant-Id`. Manifest inventory and manifest edits are
//! deterministic over the workspace tree; installs and lockfile upgrades are submitted as
//! existing bounded jobs (`command`, `dependency_upgrade`). Registry freshness and CVE
//! remediation are reported `unavailable` with a reason, never as "up to date" or "clean".

#[path = "../packages.rs"]
pub mod engine;

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::AppState;
use crate::domain::Job;
use crate::error::AppError;
use crate::tenant::{TenantHeader, TenantId};

pub use engine::manifest::{Ecosystem, PackageEntry, PackageManager};
pub use engine::system_deps::{DetectedSystemDependency, DetectionEvidence, KnownSystemDependency};

fn parse_body<T>(payload: Result<Json<T>, JsonRejection>) -> Result<T, AppError> {
    match payload {
        Ok(Json(value)) => Ok(value),
        Err(rejection) => Err(AppError::BadRequest(rejection.body_text())),
    }
}

fn default_true() -> bool {
    true
}

/// Read a workspace's deterministic package inventory.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PackageStatusRequest {
    /// Workspace id; tenant-scoped.
    pub workspace_id: String,
    /// Optional revision pin; refused with `revision_conflict` when the workspace moved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
}

/// One manifest or lockfile found in a workspace.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PackageManifestInfo {
    /// Workspace-relative path.
    pub path: String,
    /// Ecosystem.
    pub ecosystem: Ecosystem,
    /// Manager implied by the sibling manifest/lockfiles.
    pub manager: PackageManager,
    /// `manifest`, `requirements` or `lockfile`.
    pub kind: String,
    /// Parsed dependency entry count (bounded).
    pub dependencies: u32,
    /// Sibling lockfile path, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lockfile: Option<String>,
}

/// Deterministic package inventory response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PackageStatusResponse {
    /// Workspace id.
    pub workspace_id: String,
    /// Workspace revision read.
    pub revision: i64,
    /// `ok`, `degraded` or `no_manifests`.
    pub state: String,
    /// Degraded/unavailable reasons.
    pub reasons: Vec<String>,
    /// Files inspected.
    pub evidence: Vec<String>,
    /// Recognized manifests and lockfiles.
    pub manifests: Vec<PackageManifestInfo>,
    /// Parsed dependency entries (bounded).
    pub packages: Vec<PackageEntry>,
    /// Whether output was truncated at a cap.
    pub truncated: bool,
    /// Always false: no registry freshness query was performed.
    pub registry_checked: bool,
    /// What this inventory does and does not prove.
    pub note: String,
}

/// Request installing a workspace's dependencies as a bounded command job.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PackageInstallRequest {
    /// Workspace id; tenant-scoped.
    pub workspace_id: String,
    /// Manager to use; omitted requires exactly one detected manager.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manager: Option<PackageManager>,
    /// Optional revision pin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    /// Job timeout in seconds (default 900, 10..=1800).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u32>,
}

/// Install submission result.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PackageInstallResponse {
    /// Workspace id.
    pub workspace_id: String,
    /// Workspace revision pinned into the job.
    pub revision: i64,
    /// `submitted` or `unavailable`.
    pub state: String,
    /// Why no job was submitted / degraded notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Chosen manager.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manager: Option<PackageManager>,
    /// Bounded allowlisted command argv.
    pub argv: Vec<String>,
    /// Whether the job may return changed files.
    pub mutates: bool,
    /// Submitted job, when accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<Job>,
    /// What submission does and does not prove.
    pub note: String,
}

/// Request an in-range lockfile upgrade via the existing `dependency_upgrade` job.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PackageUpgradeInRangeRequest {
    /// Workspace id; tenant-scoped.
    pub workspace_id: String,
    /// Revision the upgrade is pinned to; refused with `revision_conflict` when moved.
    pub expected_revision: i64,
    /// Restrict to these direct packages; empty means every outdated package.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<String>,
    /// Apply the lockfile rewrite (default true).
    #[serde(default = "default_true")]
    pub apply: bool,
    /// Ecosystem to target. Omitted: Rust or Python, whichever has a lockfile, also beside a
    /// JavaScript lockfile; JavaScript when it is the only one. Required when both `Cargo.lock`
    /// and `uv.lock` exist. Only this ecosystem is upgraded; the response is `unavailable` when
    /// its lockfile is not at the workspace root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<Ecosystem>,
    /// Job timeout in seconds (default 900, 10..=1800).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u32>,
}

/// In-range upgrade submission result.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PackageUpgradeInRangeResponse {
    /// Workspace id.
    pub workspace_id: String,
    /// Pinned workspace revision.
    pub revision: i64,
    /// `submitted` or `unavailable`.
    pub state: String,
    /// Why no job was submitted / degraded notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Target ecosystem, when resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<Ecosystem>,
    /// Requested package list.
    pub packages: Vec<String>,
    /// Whether the lockfile rewrite was requested.
    pub apply: bool,
    /// Submitted job, when accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<Job>,
    /// What submission does and does not prove.
    pub note: String,
}

/// Request a major-version or caller-specified CVE manifest constraint upgrade.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PackageUpgradeMajorRequest {
    /// Workspace id; tenant-scoped.
    pub workspace_id: String,
    /// Revision these edits are based on.
    pub expected_revision: i64,
    /// Packages to upgrade in matching manifests.
    pub packages: Vec<String>,
    /// New constraint to write (e.g. `>=3,<4` or `^3.0.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_constraint: Option<String>,
    /// Target version; a deterministic constraint is derived when `new_constraint` is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_version: Option<String>,
    /// Restrict to one ecosystem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<Ecosystem>,
    /// Restrict to one manifest path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<String>,
}

/// Request adding one dependency to a workspace manifest.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PackageAddRequest {
    /// Workspace id; tenant-scoped.
    pub workspace_id: String,
    /// Revision these edits are based on.
    pub expected_revision: i64,
    /// Package name.
    pub name: String,
    /// Optional exact version (used as the constraint when `constraint` is absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Optional constraint/specifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constraint: Option<String>,
    /// Restrict to one ecosystem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<Ecosystem>,
    /// Restrict to one manifest path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<String>,
    /// Add to dev dependencies.
    #[serde(default)]
    pub dev: bool,
}

/// Request removing one dependency from a workspace manifest.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PackageRemoveRequest {
    /// Workspace id; tenant-scoped.
    pub workspace_id: String,
    /// Revision these edits are based on.
    pub expected_revision: i64,
    /// Package name to remove.
    pub name: String,
    /// Restrict to one ecosystem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<Ecosystem>,
    /// Restrict to one manifest path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<String>,
}

/// Request atomically replacing one dependency entry with another in a workspace manifest.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PackageReplaceRequest {
    /// Workspace id; tenant-scoped.
    pub workspace_id: String,
    /// Revision these edits are based on.
    pub expected_revision: i64,
    /// Existing package name to remove.
    pub old_name: String,
    /// New package name to add.
    pub name: String,
    /// Optional exact version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Optional constraint/specifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constraint: Option<String>,
    /// Restrict to one ecosystem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<Ecosystem>,
    /// Restrict to one manifest path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<String>,
    /// Add the replacement to dev dependencies.
    #[serde(default)]
    pub dev: bool,
}

/// Result of a deterministic manifest mutation.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PackageMutationResponse {
    /// Workspace id.
    pub workspace_id: String,
    /// Workspace revision after the call (unchanged when unavailable/no-op).
    pub revision: i64,
    /// `applied`, `no_change` or `unavailable`.
    pub state: String,
    /// Why nothing changed / degraded notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Whether the workspace revision advanced.
    pub changed: bool,
    /// Changed file paths.
    pub changed_files: Vec<String>,
    /// Per-operation outcomes from the workspace store.
    pub results: Vec<crate::workspace::OpOutcome>,
    /// Always false for deterministic manifest edits: lockfiles are not resolved here.
    pub lockfile_updated: bool,
    /// Present for CVE requests: always false (no advisory database was consulted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory_verified: Option<bool>,
    /// Notes about what this edit does and does not prove.
    pub notes: Vec<String>,
}

/// Request system-dependency detection/generation.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SystemGenerateRequest {
    /// Workspace id; required when `dependencies` is omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Optional revision pin for workspace detection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    /// Explicit apt package names; when present, workspace detection is not performed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependencies: Option<Vec<String>>,
}

/// Request a deterministic shell install script for system packages.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SystemScriptRequest {
    /// Workspace id; required when `packages` is omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Optional revision pin for workspace detection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    /// Explicit package names in the target manager's naming; when present, workspace
    /// detection is not performed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packages: Option<Vec<String>>,
    /// Target package manager (`apt-get`, `apk`, `dnf`, `yum`, `brew`, `pacman`, `zypper`);
    /// `apt` is accepted as an alias for `apt-get`. Defaults to `apt-get`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manager: Option<String>,
    /// Script format; only `shell` is supported. Defaults to `shell`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
}

/// Empty body for the known-table route.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SystemKnownRequest {}

/// Known system-dependency list.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct KnownSystemDependenciesResponse {
    /// Package manager the generated snippets use.
    pub package_manager: String,
    /// Number of known entries.
    pub count: u32,
    /// Known mapping table.
    pub dependencies: Vec<KnownSystemDependency>,
    /// What this table does and does not prove.
    pub note: String,
}

/// Detection response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SystemDetectResponse {
    /// Workspace id.
    pub workspace_id: String,
    /// Workspace revision read.
    pub revision: i64,
    /// `ok`, `degraded`, `no_known_matches` or `unavailable`.
    pub state: String,
    /// Snippet package manager.
    pub package_manager: String,
    /// Sorted deduplicated apt packages.
    pub apt_packages: Vec<String>,
    /// Detections with evidence.
    pub detections: Vec<DetectedSystemDependency>,
    /// Files scanned.
    pub scanned_files: u32,
    /// Degraded/unavailable reasons.
    pub reasons: Vec<String>,
    /// Whether a scan cap was hit.
    pub truncated: bool,
    /// What detection does and does not prove.
    pub note: String,
}

/// Dockerfile snippet response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DockerfileSnippetResponse {
    /// `generated`, `degraded`, `no_known_matches` or `unavailable`.
    pub state: String,
    /// Deterministic Dockerfile `RUN apt-get` text (empty when unavailable/no matches).
    pub snippet: String,
    /// Sorted apt packages included.
    pub packages: Vec<String>,
    /// Reasons for degraded/unavailable results.
    pub reasons: Vec<String>,
    /// Detections backing the package list.
    pub detections: Vec<DetectedSystemDependency>,
    /// Files scanned.
    pub scanned_files: u32,
    /// What this snippet does and does not prove.
    pub note: String,
}

/// CI setup script response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CiSnippetResponse {
    /// `generated`, `degraded`, `no_known_matches` or `unavailable`.
    pub state: String,
    /// Deterministic bash setup script.
    pub script: String,
    /// Deterministic GitHub Actions step.
    pub github_actions_step: String,
    /// Sorted apt packages included.
    pub packages: Vec<String>,
    /// Reasons for degraded/unavailable results.
    pub reasons: Vec<String>,
    /// Detections backing the package list.
    pub detections: Vec<DetectedSystemDependency>,
    /// Files scanned.
    pub scanned_files: u32,
    /// What this script does and does not prove.
    pub note: String,
}

/// Shell install script response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SystemScriptResponse {
    /// `generated`, `degraded`, `no_known_matches` or `unavailable`.
    pub state: String,
    /// Canonical package manager used (`apt-get`, `apk`, `dnf`, `yum`, `brew`, `pacman`,
    /// `zypper`).
    pub package_manager: String,
    /// Script format (`shell`).
    pub format: String,
    /// Deterministic bash install script (empty when unavailable/no matches).
    pub script_content: String,
    /// Sorted, deduplicated packages included.
    pub packages: Vec<String>,
    /// Number of packages included.
    pub dependencies_count: u32,
    /// Reasons for degraded/unavailable results.
    pub reasons: Vec<String>,
    /// Detections backing the package list.
    pub detections: Vec<DetectedSystemDependency>,
    /// Files scanned.
    pub scanned_files: u32,
    /// What this script does and does not prove.
    pub note: String,
}

/// Read deterministic package inventory.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_conflict` (409), invalid ids (400) and database errors.
#[utoipa::path(
    post,
    path = "/api/packages/status",
    tag = "packages",
    params(TenantHeader),
    request_body = PackageStatusRequest,
    responses(
        (status = 200, description = "Package inventory", body = PackageStatusResponse),
        (status = 404, description = "Workspace not found"),
        (status = 409, description = "Revision conflict")
    )
)]
pub async fn package_status(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<PackageStatusRequest>, JsonRejection>,
) -> Result<Json<PackageStatusResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::runtime::status(&state, tenant.as_str(), &req).await?,
    ))
}

/// Submit a bounded dependency install command job.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_conflict` (409), validation refusals (400) and
/// database errors.
#[utoipa::path(
    post,
    path = "/api/packages/install",
    tag = "packages",
    params(TenantHeader),
    request_body = PackageInstallRequest,
    responses(
        (status = 200, description = "Install unavailable with a reason", body = PackageInstallResponse),
        (status = 202, description = "Install command job submitted", body = PackageInstallResponse),
        (status = 404, description = "Workspace not found"),
        (status = 409, description = "Revision conflict")
    )
)]
pub async fn package_install(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<PackageInstallRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<PackageInstallResponse>), AppError> {
    let req = parse_body(payload)?;
    let response = engine::runtime::install(&state, tenant.as_str(), &req).await?;
    let status = if response.job.is_some() {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(response)))
}

/// Submit an in-range lockfile upgrade job.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_conflict` (409), validation refusals (400) and
/// database errors.
#[utoipa::path(
    post,
    path = "/api/packages/upgrade/in-range",
    tag = "packages",
    params(TenantHeader),
    request_body = PackageUpgradeInRangeRequest,
    responses(
        (status = 200, description = "Upgrade unavailable with a reason", body = PackageUpgradeInRangeResponse),
        (status = 202, description = "Dependency upgrade job submitted", body = PackageUpgradeInRangeResponse),
        (status = 404, description = "Workspace not found"),
        (status = 409, description = "Revision conflict")
    )
)]
pub async fn package_upgrade_in_range(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<PackageUpgradeInRangeRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<PackageUpgradeInRangeResponse>), AppError> {
    let req = parse_body(payload)?;
    let response = engine::runtime::upgrade_in_range(&state, tenant.as_str(), &req).await?;
    let status = if response.job.is_some() {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(response)))
}

/// Apply explicit major-version constraints to workspace manifests.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_conflict` (409), `package_not_found` (404),
/// `manifest_ambiguous` (400), invalid names/constraints (400), caps (413) and database errors.
#[utoipa::path(
    post,
    path = "/api/packages/upgrade/major",
    tag = "packages",
    params(TenantHeader),
    request_body = PackageUpgradeMajorRequest,
    responses(
        (status = 200, description = "Manifest edit applied, no change, or unavailable", body = PackageMutationResponse),
        (status = 400, description = "Invalid package, constraint or manifest selection"),
        (status = 404, description = "Workspace, manifest or package not found"),
        (status = 409, description = "Revision conflict"),
        (status = 413, description = "Workspace caps")
    )
)]
pub async fn package_upgrade_major(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<PackageUpgradeMajorRequest>, JsonRejection>,
) -> Result<Json<PackageMutationResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::runtime::upgrade_major(&state, tenant.as_str(), &req).await?,
    ))
}

/// Apply caller-supplied CVE fix constraints to workspace manifests, honestly reporting that no
/// advisory database was consulted.
///
/// # Errors
///
/// Same shape as `upgrade/major`.
#[utoipa::path(
    post,
    path = "/api/packages/upgrade/cve",
    tag = "packages",
    params(TenantHeader),
    request_body = PackageUpgradeMajorRequest,
    responses(
        (status = 200, description = "Manifest edit applied, no change, or unavailable", body = PackageMutationResponse),
        (status = 400, description = "Invalid package, constraint or manifest selection"),
        (status = 404, description = "Workspace, manifest or package not found"),
        (status = 409, description = "Revision conflict"),
        (status = 413, description = "Workspace caps")
    )
)]
pub async fn package_upgrade_cve(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<PackageUpgradeMajorRequest>, JsonRejection>,
) -> Result<Json<PackageMutationResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::runtime::upgrade_cve(&state, tenant.as_str(), &req).await?,
    ))
}

/// Add one dependency to a workspace manifest.
///
/// # Errors
///
/// `workspace_not_found` / `manifest_not_found` / `package_not_found` (404),
/// `revision_conflict`/`package_already_present` (409), invalid input (400) and caps (413).
#[utoipa::path(
    post,
    path = "/api/packages/add",
    tag = "packages",
    params(TenantHeader),
    request_body = PackageAddRequest,
    responses(
        (status = 200, description = "Manifest edited or unavailable", body = PackageMutationResponse),
        (status = 400, description = "Invalid package name, constraint or manifest selection"),
        (status = 404, description = "Workspace or manifest not found"),
        (status = 409, description = "Revision conflict or package already present"),
        (status = 413, description = "Workspace caps")
    )
)]
pub async fn package_add(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<PackageAddRequest>, JsonRejection>,
) -> Result<Json<PackageMutationResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::runtime::add(&state, tenant.as_str(), &req).await?,
    ))
}

/// Remove one dependency from a workspace manifest.
///
/// # Errors
///
/// `workspace_not_found` / `package_not_found` (404), `revision_conflict` (409), invalid input
/// (400) and caps (413).
#[utoipa::path(
    post,
    path = "/api/packages/remove",
    tag = "packages",
    params(TenantHeader),
    request_body = PackageRemoveRequest,
    responses(
        (status = 200, description = "Manifest edited or unavailable", body = PackageMutationResponse),
        (status = 400, description = "Invalid package name or manifest selection"),
        (status = 404, description = "Workspace, manifest or package not found"),
        (status = 409, description = "Revision conflict"),
        (status = 413, description = "Workspace caps")
    )
)]
pub async fn package_remove(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<PackageRemoveRequest>, JsonRejection>,
) -> Result<Json<PackageMutationResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::runtime::remove(&state, tenant.as_str(), &req).await?,
    ))
}

/// Atomically replace one dependency entry with another in a workspace manifest.
///
/// # Errors
///
/// `workspace_not_found` / `package_not_found` (404), `revision_conflict`/`package_already_present`
/// (409), invalid input (400) and caps (413).
#[utoipa::path(
    post,
    path = "/api/packages/replace",
    tag = "packages",
    params(TenantHeader),
    request_body = PackageReplaceRequest,
    responses(
        (status = 200, description = "Manifest edited or unavailable", body = PackageMutationResponse),
        (status = 400, description = "Invalid package name, constraint or manifest selection"),
        (status = 404, description = "Workspace, manifest or package not found"),
        (status = 409, description = "Revision conflict or package already present"),
        (status = 413, description = "Workspace caps")
    )
)]
pub async fn package_replace(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<PackageReplaceRequest>, JsonRejection>,
) -> Result<Json<PackageMutationResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::runtime::replace(&state, tenant.as_str(), &req).await?,
    ))
}

/// List the known system-dependency mapping table.
///
/// # Errors
///
/// Never returns a domain error; malformed request bodies are 400.
#[utoipa::path(
    post,
    path = "/api/packages/system/known",
    tag = "packages",
    params(TenantHeader),
    request_body = SystemKnownRequest,
    responses(
        (status = 200, description = "Known system dependencies", body = KnownSystemDependenciesResponse),
        (status = 400, description = "Invalid request body")
    )
)]
pub async fn system_known(
    State(_state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SystemKnownRequest>, JsonRejection>,
) -> Result<Json<KnownSystemDependenciesResponse>, AppError> {
    let _req = parse_body(payload)?;
    let _ = tenant;
    Ok(Json(engine::runtime::system_known()))
}

/// Detect system dependencies from workspace evidence.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_conflict` (409), invalid ids (400) and database errors.
#[utoipa::path(
    post,
    path = "/api/packages/system/detect",
    tag = "packages",
    params(TenantHeader),
    request_body = PackageStatusRequest,
    responses(
        (status = 200, description = "Detection result", body = SystemDetectResponse),
        (status = 404, description = "Workspace not found"),
        (status = 409, description = "Revision conflict")
    )
)]
pub async fn system_detect(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<PackageStatusRequest>, JsonRejection>,
) -> Result<Json<SystemDetectResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::runtime::system_detect(&state, tenant.as_str(), &req).await?,
    ))
}

/// Generate a deterministic Dockerfile `apt-get` snippet.
///
/// # Errors
///
/// Invalid apt names (400), missing workspace (400/404), revision conflict (409) and database errors.
#[utoipa::path(
    post,
    path = "/api/packages/system/dockerfile",
    tag = "packages",
    params(TenantHeader),
    request_body = SystemGenerateRequest,
    responses(
        (status = 200, description = "Dockerfile snippet result", body = DockerfileSnippetResponse),
        (status = 400, description = "Invalid request or apt package names"),
        (status = 404, description = "Workspace not found"),
        (status = 409, description = "Revision conflict")
    )
)]
pub async fn system_dockerfile(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SystemGenerateRequest>, JsonRejection>,
) -> Result<Json<DockerfileSnippetResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::runtime::system_dockerfile(&state, tenant.as_str(), &req).await?,
    ))
}

/// Generate a deterministic CI setup script for system dependencies.
///
/// # Errors
///
/// Invalid apt names (400), missing workspace (400/404), revision conflict (409) and database errors.
#[utoipa::path(
    post,
    path = "/api/packages/system/ci",
    tag = "packages",
    params(TenantHeader),
    request_body = SystemGenerateRequest,
    responses(
        (status = 200, description = "CI setup result", body = CiSnippetResponse),
        (status = 400, description = "Invalid request or apt package names"),
        (status = 404, description = "Workspace not found"),
        (status = 409, description = "Revision conflict")
    )
)]
pub async fn system_ci(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SystemGenerateRequest>, JsonRejection>,
) -> Result<Json<CiSnippetResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::runtime::system_ci(&state, tenant.as_str(), &req).await?,
    ))
}

/// Generate a deterministic shell install script for system packages.
///
/// # Errors
///
/// Unsupported manager/format or unsafe package names (400), missing workspace (400/404),
/// revision conflict (409) and database errors.
#[utoipa::path(
    post,
    path = "/api/packages/system/script",
    tag = "packages",
    params(TenantHeader),
    request_body = SystemScriptRequest,
    responses(
        (status = 200, description = "Shell install script result", body = SystemScriptResponse),
        (status = 400, description = "Invalid request, unsupported manager/format or unsafe package names"),
        (status = 404, description = "Workspace not found"),
        (status = 409, description = "Revision conflict")
    )
)]
pub async fn system_script(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SystemScriptRequest>, JsonRejection>,
) -> Result<Json<SystemScriptResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        engine::runtime::system_script(&state, tenant.as_str(), &req).await?,
    ))
}

/// Package routes.
#[must_use]
pub fn router() -> utoipa_axum::router::OpenApiRouter<AppState> {
    utoipa_axum::router::OpenApiRouter::new()
        .routes(utoipa_axum::routes!(package_status))
        .routes(utoipa_axum::routes!(package_install))
        .routes(utoipa_axum::routes!(package_upgrade_in_range))
        .routes(utoipa_axum::routes!(package_upgrade_major))
        .routes(utoipa_axum::routes!(package_upgrade_cve))
        .routes(utoipa_axum::routes!(package_add))
        .routes(utoipa_axum::routes!(package_remove))
        .routes(utoipa_axum::routes!(package_replace))
        .routes(utoipa_axum::routes!(system_known))
        .routes(utoipa_axum::routes!(system_detect))
        .routes(utoipa_axum::routes!(system_dockerfile))
        .routes(utoipa_axum::routes!(system_ci))
        .routes(utoipa_axum::routes!(system_script))
}
