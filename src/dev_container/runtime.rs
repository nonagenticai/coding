//! Dev-container lifecycle: open/status/close/reopen/sync/reap.
//!
//! One persistent Pod per workspace, bound to the workspace and its resolved dev-environment
//! spec. The Pod is created under Restricted-PSS/kata with no credentials; its git checkout is
//! materialised from the bounded server-side bare mirror; edits made in the checkout are read
//! back as changed files and can be applied as a workspace revision with `expected_revision`
//! and read-only-root protection. Teardown always deletes the Pod and verifies its absence.

#![allow(clippy::similar_names)] // reason: dev-env/container lifecycle names follow the API contract.

use std::collections::BTreeSet;
use std::io::Read as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::AppState;
use crate::dev_env::{
    self, DevEnvPolicy, DevEnvSpec, Provenance, ResolveInput, ResolvedEnv, Resources,
};
use crate::error::AppError;
use crate::routes::dev_containers::{
    CloseDevContainerResponse, DevContainerRefRequest, DevContainerView, DevSetupResult,
    OpenDevContainerRequest, ReapDevContainerItem, ReapDevContainersRequest,
    ReapDevContainersResponse, ReopenDevContainerRequest, SyncChangedFile, SyncDevContainerRequest,
    SyncDevContainerResponse,
};
use crate::routes::sessions::engine::kube::{
    PodPhase, SESSION_READY_TIMEOUT, SessionKube, SessionKubeError,
};
use crate::routes::sessions::engine::model::{TeardownReport, format_utc_timestamp};
use crate::routes::sessions::engine::runtime::teardown_pod;
use crate::sandbox::{
    DEV_CONTAINER_IDLE_SECONDS, DEV_CONTAINER_LABEL, DEV_CONTAINER_MAX_CPU,
    DEV_CONTAINER_MAX_DISK_GI, DEV_CONTAINER_MAX_LIFETIME_SECONDS, DEV_CONTAINER_MAX_MEMORY_MI,
    DevContainerPodInput, DevContainerPodSettings, dev_container_pod_manifest,
    dev_container_pod_name,
};
use crate::source_archive::{self, SkippedEntry};
use crate::tenant_github;
use crate::workspace::{self, EditOp, OpOutcome, Tree, TreeFile};
use crate::workspace_git;
use crate::workspace_store::{self, WorkspaceMeta};

use super::exec_plan;
use super::git_checkout::{self, MirrorData};
use super::protocol::{RunnerMeta, parse_last_json};
use super::store::{self, DevEnvRow, NewMirror};

/// Heartbeat interval for an asynchronous open while the row is `starting`.
const OPEN_HEARTBEAT_SECONDS: u64 = 5;
/// Timeout for materialising the checkout archive into the Pod.
const MATERIALIZE_TIMEOUT_SECONDS: u64 = 120;
/// Timeout for reading the container checkout back for sync.
const SYNC_TIMEOUT_SECONDS: u64 = 120;
/// Stdout cap for one sync read: 32 MiB compressed encodes to ~43 MiB of base64.
const SYNC_STDOUT_CAP: usize = 48 * 1024 * 1024;
/// Default per-command setup timeout in seconds when the spec omits `timeout`.
const DEFAULT_SETUP_TIMEOUT_SECONDS: u32 = 120;
/// Largest per-command setup timeout in seconds (mirrors the spec validation bound).
const MAX_SETUP_TIMEOUT_SECONDS: u32 = 3600;
/// Total wall-clock budget in seconds for all setup commands at one container start.
const SETUP_TOTAL_TIMEOUT_SECONDS: u64 = 600;
/// Bounded stdout stored per setup command.
const MAX_SETUP_STDOUT_BYTES: usize = 8 * 1024;
/// Bounded stderr stored per setup command.
const MAX_SETUP_STDERR_BYTES: usize = 4 * 1024;
/// Fixed argv that unpacks the checkout archive from stdin into `/workspace`.
const CHECKOUT_MATERIALIZE_ARGV: [&str; 5] = ["tar", "-xzf", "-", "-C", "/workspace"];
/// Fixed shell script that streams the checkout (without `.git`) as base64(gzip(tar)).
const SYNC_ARCHIVE_SCRIPT: &str =
    "cd /workspace && tar --exclude=./.git --exclude=.git -czf - . | base64 | tr -d '\\n'";
/// Skip reason for a changed path skipped because a workspace cap was reached.
pub const SKIP_REASON_CAP: &str = "cap_exceeded";
/// Skip reason for a changed symlink (the workspace apply API carries regular files only).
pub const SKIP_REASON_SYMLINK: &str = "symlink_unsupported";
/// Default and maximum reap batch sizes.
const DEFAULT_REAP_LIMIT: u32 = 50;
const MAX_REAP_LIMIT: u32 = 100;

#[derive(Debug, Clone, Copy, Default)]
struct ViewFlags {
    reconstructed: bool,
    in_memory_state_lost: bool,
    reused: bool,
}

/// A workspace's dev container whose Pod was just observed `Running`.
pub(crate) struct RunningContainer {
    pub row: DevEnvRow,
    pub spec: DevEnvSpec,
    pub pod_name: String,
    pub kube: SessionKube,
}

/// Load a tenant-scoped dev environment and prove its container Pod is running.
///
/// # Errors
///
/// `dev_env_target_required`/`dev_env_target_invalid` (400), `dev_env_not_found` (404),
/// `dev_container_not_running` (409), `dev_container_expired` (410),
/// `dev_container_runtime_unavailable` (503) and Kubernetes read failures (502).
pub(crate) async fn require_running_container(
    state: &AppState,
    tenant: &str,
    id: Option<&str>,
    workspace_id: Option<&str>,
) -> Result<RunningContainer, AppError> {
    let row = require_target_row(state, tenant, id, workspace_id).await?;
    if matches!(row.state.as_str(), "starting" | "running")
        && row
            .expires_at_epoch
            .is_some_and(|epoch| row.now_epoch >= epoch)
    {
        expire_row(state, row.clone()).await?;
        return Err(AppError::coded(
            StatusCode::GONE,
            "dev_container_expired",
            format!("dev environment {} has expired and was reaped", row.id),
        ));
    }
    if row.state != "running" {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "dev_container_not_running",
            format!("dev environment {} is {}; open it first", row.id, row.state),
        )
        .with_details(json!({ "state": row.state })));
    }
    let Some(pod_name) = row.pod_name.clone() else {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "dev_container_not_running",
            "dev container has no Pod".to_owned(),
        ));
    };
    let kube = kube_from_env()?;
    let phase = kube.phase(&pod_name).await.map_err(map_kube_error)?;
    if phase != PodPhase::Running {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "dev_container_not_running",
            format!("dev container Pod is {}", phase.as_str()),
        )
        .with_details(json!({ "pod_phase": phase.as_str(), "pod_name": pod_name })));
    }
    let spec = row.spec()?;
    Ok(RunningContainer {
        row,
        spec,
        pod_name,
        kube,
    })
}

pub(crate) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}

fn unix_now_u64() -> u64 {
    u64::try_from(unix_now()).unwrap_or(0)
}

fn validate_uuid_field(value: &str, field: &str) -> Result<(), AppError> {
    crate::domain::validate_uuid(value, field).map_err(|error| AppError::BadRequest(error.message))
}

fn revision_conflict(workspace_id: &str, current: i64, expected: i64) -> AppError {
    AppError::coded(
        StatusCode::CONFLICT,
        "revision_conflict",
        format!("workspace {workspace_id} is at revision {current}, not the expected {expected}"),
    )
    .with_details(json!({"current_revision": current}))
}

fn dev_env_not_found() -> AppError {
    AppError::coded(
        StatusCode::NOT_FOUND,
        "dev_env_not_found",
        "dev environment not found",
    )
}

pub(crate) fn map_kube_error(error: SessionKubeError) -> AppError {
    match error {
        SessionKubeError::Config(message) => AppError::coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "dev_container_runtime_unavailable",
            format!("dev container sandbox runtime is unavailable: {message}"),
        ),
        SessionKubeError::NotFound(name) => AppError::coded(
            StatusCode::NOT_FOUND,
            "dev_container_pod_not_found",
            format!("dev container pod {name:?} does not exist"),
        ),
        SessionKubeError::ForeignPod {
            name,
            expected,
            found,
        } => AppError::coded(
            StatusCode::CONFLICT,
            "dev_container_pod_conflict",
            format!("pod {name:?} belongs to {found:?}, not dev environment {expected:?}"),
        ),
        SessionKubeError::Manifest(message) => AppError::coded(
            StatusCode::INTERNAL_SERVER_ERROR,
            "dev_container_runtime_error",
            message,
        ),
        SessionKubeError::Protocol(message) => AppError::coded_retryable(
            StatusCode::BAD_GATEWAY,
            "dev_container_exec_failed",
            format!("dev container exec protocol error: {message}"),
        ),
        SessionKubeError::Transport(message) => AppError::coded_retryable(
            StatusCode::BAD_GATEWAY,
            "dev_container_kubernetes_error",
            format!("kubernetes API: {message}"),
        ),
        SessionKubeError::Api { status, body } => AppError::coded_retryable(
            StatusCode::BAD_GATEWAY,
            "dev_container_kubernetes_error",
            format!("kubernetes API returned {status}: {body}"),
        ),
    }
}

pub(crate) fn kube_from_env() -> Result<SessionKube, AppError> {
    SessionKube::from_env_dev().map_err(map_kube_error)
}

fn pod_unavailable(message: impl Into<String>, pod_phase: &str) -> AppError {
    AppError::coded_retryable(
        StatusCode::SERVICE_UNAVAILABLE,
        "dev_container_unavailable",
        message,
    )
    .with_details(json!({"pod_phase": pod_phase}))
}

fn teardown_failed(pod_name: &str, report: &TeardownReport) -> AppError {
    let details = serde_json::to_value(report).unwrap_or_else(|_| json!({}));
    AppError::coded(
        StatusCode::BAD_GATEWAY,
        "dev_container_teardown_failed",
        format!(
            "pod {pod_name} deletion could not be verified: {}",
            report
                .error
                .clone()
                .unwrap_or_else(|| "still present".to_owned())
        ),
    )
    .with_details(details)
}

fn absent_report() -> TeardownReport {
    TeardownReport {
        deleted: false,
        verified_absent: true,
        pod_phase: "gone".to_owned(),
        error: None,
    }
}

fn env_proxy(primary: &str, fallback: &str, fallback_lower: &str) -> Option<String> {
    for key in [primary, fallback, fallback_lower] {
        let Ok(raw) = std::env::var(key) else {
            continue;
        };
        let value = raw.trim();
        if value.is_empty()
            || value.len() > 512
            || value.chars().any(char::is_control)
            || !(value.starts_with("http://") || value.starts_with("https://"))
        {
            continue;
        }
        return Some(value.to_owned());
    }
    None
}

fn env_no_proxy() -> Option<String> {
    for key in ["CODING_DEV_ENV_NO_PROXY", "NO_PROXY", "no_proxy"] {
        let Ok(raw) = std::env::var(key) else {
            continue;
        };
        let value = raw.trim();
        if value.is_empty() || value.len() > 512 || value.chars().any(char::is_control) {
            continue;
        }
        return Some(value.to_owned());
    }
    None
}

fn pod_settings(kube: &SessionKube) -> DevContainerPodSettings {
    DevContainerPodSettings {
        namespace: kube.namespace().to_owned(),
        runtime_class: kube.runtime_class().to_owned(),
        pull_secret: kube.pull_secret().map(str::to_owned),
        http_proxy: env_proxy("CODING_DEV_ENV_HTTP_PROXY", "HTTP_PROXY", "http_proxy"),
        https_proxy: env_proxy("CODING_DEV_ENV_HTTPS_PROXY", "HTTPS_PROXY", "https_proxy"),
        no_proxy: env_no_proxy(),
    }
}

fn resource_ceiling(field: &str, requested: u32, ceiling: u32) -> AppError {
    AppError::coded(
        StatusCode::UNPROCESSABLE_ENTITY,
        "dev_env_resource_ceiling",
        format!(
            "dev-env resources.{field} requests {requested}, over the deployment ceiling of {ceiling}"
        ),
    )
    .with_details(json!({
        "field": format!("resources.{field}"),
        "requested": requested,
        "ceiling": ceiling,
    }))
}

fn check_resource_ceiling(resources: Resources) -> Result<(), AppError> {
    if resources.cpu > DEV_CONTAINER_MAX_CPU {
        return Err(resource_ceiling(
            "cpu",
            resources.cpu,
            DEV_CONTAINER_MAX_CPU,
        ));
    }
    if resources.memory_mi > DEV_CONTAINER_MAX_MEMORY_MI {
        return Err(resource_ceiling(
            "memory_mi",
            resources.memory_mi,
            DEV_CONTAINER_MAX_MEMORY_MI,
        ));
    }
    if resources.disk_gi > DEV_CONTAINER_MAX_DISK_GI {
        return Err(resource_ceiling(
            "disk_gi",
            resources.disk_gi,
            DEV_CONTAINER_MAX_DISK_GI,
        ));
    }
    Ok(())
}

fn build_view(
    row: &DevEnvRow,
    spec: &DevEnvSpec,
    phase: PodPhase,
    pod_error: Option<String>,
    flags: ViewFlags,
) -> DevContainerView {
    let active = matches!(row.state.as_str(), "starting" | "running");
    let idle_exp = row
        .last_used_epoch
        .map(|epoch| epoch.saturating_add(DEV_CONTAINER_IDLE_SECONDS));
    let max_exp = row
        .started_at_epoch
        .map(|epoch| epoch.saturating_add(DEV_CONTAINER_MAX_LIFETIME_SECONDS));
    let remaining = |expires: Option<i64>| -> i64 {
        if active {
            expires.map_or(0, |epoch| epoch.saturating_sub(row.now_epoch).max(0))
        } else {
            0
        }
    };
    let pod_ref = match (&row.pod_namespace, &row.pod_name) {
        (Some(namespace), Some(name)) => Some(format!("{namespace}/{name}")),
        _ => None,
    };
    let revision = row.container_revision.unwrap_or(row.revision);
    DevContainerView {
        id: row.id.clone(),
        workspace_id: row.workspace_id.clone(),
        state: row.state.clone(),
        expired: active
            && row
                .expires_at_epoch
                .is_some_and(|epoch| row.now_epoch >= epoch),
        pod_name: row.pod_name.clone(),
        pod_namespace: row.pod_namespace.clone(),
        pod_ref,
        pod_phase: phase.as_str().to_owned(),
        pod_error,
        build_state: spec.build.as_ref().and_then(|build| build.state.clone()),
        build_error: spec.build.as_ref().and_then(|build| build.error.clone()),
        image: spec.image.clone().or_else(|| row.image.clone()),
        image_digest: spec
            .image_digest
            .clone()
            .or_else(|| row.image_digest.clone()),
        provenance: row.provenance.clone(),
        revision,
        spec_revision: row.revision,
        synced_revision: row.synced_revision.unwrap_or(revision),
        resources: spec.resources,
        workdir: spec.workdir.clone(),
        toolchains: spec.toolchains.clone(),
        created_at: row.created_at.clone(),
        updated_at: row.updated_at.clone(),
        started_at: row.started_at.clone(),
        last_used_at: row.last_used_at.clone(),
        expires_at: row.expires_at.clone(),
        idle_expires_at: idle_exp.map(format_utc_timestamp),
        max_expires_at: max_exp.map(format_utc_timestamp),
        remaining_idle_seconds: remaining(idle_exp),
        remaining_max_seconds: remaining(max_exp),
        teardown: row.teardown_report().ok().flatten(),
        teardown_verified: row.teardown_verified,
        close_reason: row.close_reason.clone(),
        last_error: row.last_error.clone(),
        reconstructed: flags.reconstructed,
        in_memory_state_lost: flags.in_memory_state_lost,
        reused: flags.reused,
        setup_state: row.setup_state.clone(),
        setup_results: row.setup_results().unwrap_or_default(),
    }
}

/// Return a building view or typed failure when the resolved spec's build is not completed.
fn build_gate_view(
    row: &DevEnvRow,
    resolved: &ResolvedEnv,
) -> Result<Option<DevContainerView>, AppError> {
    let Some(build) = resolved.spec.build.as_ref() else {
        return Ok(None);
    };
    match build.state.as_deref() {
        Some("completed") if resolved.spec.image.is_some() => Ok(None),
        Some("pending" | "building") => Ok(Some(building_view(row, &resolved.spec))),
        Some("failed") => Err(dev_env::dev_env_build_failed(
            &build.content_hash,
            build.error.as_deref().unwrap_or("build failed"),
        )),
        _ => Err(dev_env::dev_env_build_failed(
            &build.content_hash,
            "no completed build record exists for this content",
        )),
    }
}

/// A failed build is not a terminal cache entry: `open` and `reopen` both retry it through
/// [`dev_env::ensure_resolved_build`], which applies the retry cap and cooldown unless `retry`
/// asks for one explicit fresh attempt. A throttled retry leaves the resolved spec failed and
/// the build gate reports the cached typed failure.
async fn retry_failed_build(
    state: &AppState,
    tenant: &str,
    workspace_id: &str,
    resolved: &mut ResolvedEnv,
    retry: bool,
) -> Result<(), AppError> {
    if resolved
        .spec
        .build
        .as_ref()
        .is_some_and(|build| build.state.as_deref() == Some("failed"))
    {
        dev_env::ensure_resolved_build(&state.pool, tenant, workspace_id, resolved, retry).await?;
    }
    Ok(())
}

fn building_view(row: &DevEnvRow, spec: &DevEnvSpec) -> DevContainerView {
    let mut view = build_view(row, spec, PodPhase::Unknown, None, ViewFlags::default());
    "building".clone_into(&mut view.state);
    view.image = None;
    view.image_digest = None;
    view
}

fn validate_target(id: Option<&str>, workspace_id: Option<&str>) -> Result<(), AppError> {
    if id.is_none() && workspace_id.is_none() {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "dev_env_target_required",
            "supply id or workspace_id".to_owned(),
        ));
    }
    if let Some(id) = id {
        validate_uuid_field(id, "dev environment id")?;
    }
    if let Some(workspace_id) = workspace_id {
        validate_uuid_field(workspace_id, "workspace id")?;
    }
    Ok(())
}

fn target_invalid() -> AppError {
    AppError::coded(
        StatusCode::BAD_REQUEST,
        "dev_env_target_invalid",
        "id and workspace_id name different dev environments".to_owned(),
    )
}

pub(crate) async fn require_target_row(
    state: &AppState,
    tenant: &str,
    id: Option<&str>,
    workspace_id: Option<&str>,
) -> Result<DevEnvRow, AppError> {
    validate_target(id, workspace_id)?;
    let row = match (id, workspace_id) {
        (Some(id), Some(workspace_id)) => match store::find_by_id(&state.pool, tenant, id).await? {
            Some(row) if row.workspace_id == workspace_id => Some(row),
            Some(_) => return Err(target_invalid()),
            None => None,
        },
        (Some(id), None) => store::find_by_id(&state.pool, tenant, id).await?,
        (None, Some(workspace_id)) => {
            store::find_by_workspace(&state.pool, tenant, workspace_id).await?
        }
        (None, None) => return Err(dev_env_not_found()),
    };
    row.ok_or_else(dev_env_not_found)
}

fn resolve_input_for_row(row: &DevEnvRow, revision: i64) -> Option<ResolveInput<'_>> {
    if row.provenance == "caller" {
        // Rows created before U17 did not persist the caller definition; there is nothing to
        // re-resolve against, so the stored spec stays authoritative for them.
        let definition = row.definition.clone()?;
        let override_enabled = row.override_reason.is_some();
        Some(ResolveInput {
            workspace_id: &row.workspace_id,
            revision: Some(revision),
            definition: Some(definition),
            override_enabled,
            reason: row.override_reason.as_deref(),
            workdir: None,
        })
    } else {
        // A detected row re-runs ecosystem detection; the workdir it was detected in is part of
        // the stored spec and must be the directory re-detection inspects. Repository manifests
        // are read from the root manifest and ignore the hint.
        let workdir = if row.provenance == "detected" {
            row.spec.get("workdir").and_then(Value::as_str)
        } else {
            None
        };
        Some(ResolveInput {
            workspace_id: &row.workspace_id,
            revision: Some(revision),
            definition: None,
            override_enabled: false,
            reason: None,
            workdir,
        })
    }
}

/// Re-resolve the row's definition at the workspace's current revision.
///
/// Repository manifests are parsed from the workspace tree at `revision` and ecosystem
/// detection is re-run when that was the source; a caller-supplied definition is re-resolved
/// from the definition persisted on the row.
async fn resolve_for_row(
    state: &AppState,
    tenant: &str,
    row: &DevEnvRow,
    revision: i64,
    policy: &DevEnvPolicy,
) -> Result<ResolvedEnv, AppError> {
    let Some(input) = resolve_input_for_row(row, revision) else {
        let spec = row.spec()?;
        let provenance = Provenance::parse(&row.provenance).ok_or_else(|| {
            AppError::Unavailable(format!(
                "stored dev-env provenance {:?} is unknown",
                row.provenance
            ))
        })?;
        return Ok(ResolvedEnv::from_stored(
            row.revision,
            spec,
            provenance,
            row.manifest_path.clone(),
            row.manifest_hash.clone(),
            row.override_reason.clone(),
            row.definition.clone(),
        ));
    };
    dev_env::resolve_preview(&state.pool, tenant, input, policy).await
}

async fn create_row(
    state: &AppState,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
    policy: &DevEnvPolicy,
    retry: bool,
) -> Result<(DevEnvRow, ResolvedEnv), AppError> {
    let input = ResolveInput {
        workspace_id,
        revision: Some(revision),
        definition: None,
        override_enabled: false,
        reason: None,
        workdir: None,
    };
    let resolved = dev_env::resolve_preview(&state.pool, tenant, input, policy).await?;
    let _ = dev_env::persist_resolved(&state.pool, tenant, workspace_id, &resolved, retry).await?;
    let row = store::find_by_workspace(&state.pool, tenant, workspace_id)
        .await?
        .ok_or_else(|| {
            AppError::Unavailable("resolved dev-environment row is missing".to_owned())
        })?;
    let resolved = resolve_for_row(state, tenant, &row, revision, policy).await?;
    Ok((row, resolved))
}

async fn load_tree_at(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
) -> Result<Tree, AppError> {
    let files = workspace_store::list_revision_files(pool, tenant, workspace_id, revision).await?;
    let shas: BTreeSet<String> = files.iter().map(|file| file.sha256.clone()).collect();
    let blobs = workspace_store::load_blobs(pool, tenant, &shas).await?;
    workspace_store::tree_from_files(workspace_id, files, blobs)
}

fn base_branch_of(meta: &WorkspaceMeta) -> String {
    let candidate = meta
        .base_ref
        .as_deref()
        .map_or("main", |value| {
            value.strip_prefix("refs/heads/").unwrap_or(value)
        })
        .trim();
    if workspace_git::state::validate_branch_name(candidate).is_ok() {
        candidate.to_owned()
    } else {
        "main".to_owned()
    }
}

async fn mirror_base_tree(
    state: &AppState,
    tenant: &str,
    meta: &WorkspaceMeta,
    stored_base_tree: Tree,
) -> Result<(Tree, Option<String>), AppError> {
    let Some(repo) = meta.base_repo.as_deref() else {
        return Ok((stored_base_tree, meta.base_commit.clone()));
    };
    if meta.base_kind != "git" {
        return Ok((stored_base_tree, meta.base_commit.clone()));
    }
    let legacy = tenant_github::legacy_defaults_for_state(state);
    let resolved = tenant_github::resolve(&state.pool, tenant, &legacy).await?;
    if !crate::allowlist::repo_allowed(&resolved.allowlists.source_repos, repo) {
        let error = AppError::coded(
            StatusCode::FORBIDDEN,
            tenant_github::SOURCE_REPO_NOT_ALLOWED_CODE,
            format!(
                "{repo} is not on the tenant source allowlist; mirror refresh is refused before \
                 any GitHub call"
            ),
        );
        tenant_github::audit_denial(&state.pool, tenant, "mirror_fetch", repo, &error).await;
        return Err(error);
    }
    let Some(app) = resolved.app() else {
        // No active installation: materialise the checkout from the stored workspace tree; no
        // GitHub call and no credential is used.
        return Ok((stored_base_tree, meta.base_commit.clone()));
    };
    let git_ref = meta.base_ref.as_deref().unwrap_or("main");
    match workspace_git::fetch_tree(Some(app), &resolved.allowlists.source_repos, repo, git_ref)
        .await
    {
        Ok(fetched) => {
            tenant_github::record_audit(
                &state.pool,
                tenant,
                "mirror_fetch",
                repo,
                tenant_github::AuditOutcome::Allowed,
                None,
            )
            .await;
            tenant_github::trace_audit(
                tenant,
                "mirror_fetch",
                repo,
                tenant_github::AuditOutcome::Allowed,
                None,
            );
            Ok((fetched.tree, Some(fetched.commit)))
        }
        Err(error) => {
            tenant_github::audit_denial(&state.pool, tenant, "mirror_fetch", repo, &error).await;
            Err(error)
        }
    }
}

async fn store_mirror(
    state: &AppState,
    tenant: &str,
    meta: &WorkspaceMeta,
    source_key: &str,
    mirror: &MirrorData,
    commit_ref: Option<&str>,
) -> Result<(), AppError> {
    let entries = i32::try_from(mirror.entries).unwrap_or(i32::MAX);
    let size_bytes = i64::try_from(mirror.size_bytes).unwrap_or(i64::MAX);
    let base_ref = meta.base_ref.as_deref().unwrap_or(mirror.branch.as_str());
    store::upsert_mirror(
        &state.pool,
        tenant,
        &meta.id,
        &NewMirror {
            source_key,
            repo: meta.base_repo.as_deref(),
            base_ref,
            base_commit_meta: commit_ref,
            branch: &mirror.branch,
            base_commit: &mirror.base_commit,
            tree_sha: &mirror.tree_sha,
            entries,
            size_bytes,
            archive: &mirror.archive,
        },
    )
    .await?;
    Ok(())
}

async fn ensure_mirror(
    state: &AppState,
    tenant: &str,
    meta: &WorkspaceMeta,
) -> Result<MirrorData, AppError> {
    let base_repo = meta.base_repo.as_deref().unwrap_or("");
    let base_ref_name = meta.base_ref.as_deref().unwrap_or("");
    let base_commit_meta = meta.base_commit.as_deref().unwrap_or("");
    let base_kind = meta.base_kind.as_str();
    let source_key = format!("{base_kind}|{base_repo}|{base_ref_name}|{base_commit_meta}");
    if let Some(existing) = store::get_mirror(&state.pool, tenant, &meta.id).await?
        && existing.source_key == source_key
    {
        return Ok(MirrorData {
            branch: existing.branch,
            base_commit: existing.base_commit,
            tree_sha: existing.tree_sha,
            archive: existing.archive,
            entries: usize::try_from(existing.entries).unwrap_or(0),
            size_bytes: u64::try_from(existing.size_bytes).unwrap_or(0),
        });
    }
    let branch = base_branch_of(meta);
    if base_kind == "git"
        && let Some(repo) = meta.base_repo.as_deref()
    {
        let legacy = tenant_github::legacy_defaults_for_state(state);
        let resolved = tenant_github::resolve(&state.pool, tenant, &legacy).await?;
        if let Some(app) = resolved.app()
            && crate::allowlist::repo_allowed(&resolved.allowlists.source_repos, repo)
        {
            let git_ref = meta.base_ref.as_deref().unwrap_or("main");
            match workspace_git::fetch_history(
                Some(app),
                &resolved.allowlists.source_repos,
                repo,
                git_ref,
                meta.base_commit.as_deref(),
            )
            .await
            {
                Ok(history) => {
                    let mirror = git_checkout::build_mirror_from_history(
                        &branch,
                        &history.commit,
                        &history.tree_sha,
                        &history.objects,
                        &history.shallow,
                    )?;
                    store_mirror(
                        state,
                        tenant,
                        meta,
                        &source_key,
                        &mirror,
                        Some(&history.commit),
                    )
                    .await?;
                    return Ok(mirror);
                }
                Err(error) => {
                    tracing::warn!(
                        workspace = %meta.id,
                        repo,
                        error = %error,
                        "dev container: base history fetch failed; using the synthetic base mirror"
                    );
                }
            }
        }
    }
    let stored_base = load_tree_at(&state.pool, tenant, &meta.id, 0).await?;
    let (base_tree, fetched_commit) = mirror_base_tree(state, tenant, meta, stored_base).await?;
    let commit_ref = fetched_commit.as_deref().or(meta.base_commit.as_deref());
    let source_label = match (
        meta.base_repo.as_deref(),
        meta.base_ref.as_deref(),
        commit_ref,
    ) {
        (Some(repo), Some(git_ref), Some(commit)) => format!("{repo}@{git_ref} ({commit})"),
        (Some(repo), _, _) => repo.to_owned(),
        _ => format!("workspace {}", meta.id),
    };
    let mirror = git_checkout::build_mirror(&branch, &base_tree, &source_label, unix_now_u64())?;
    store_mirror(state, tenant, meta, &source_key, &mirror, commit_ref).await?;
    Ok(mirror)
}

async fn materialize_checkout(
    kube: &SessionKube,
    pod_name: &str,
    archive: &[u8],
) -> Result<(), AppError> {
    let argv: Vec<String> = CHECKOUT_MATERIALIZE_ARGV
        .iter()
        .map(|item| (*item).to_owned())
        .collect();
    let outcome = kube
        .exec(
            pod_name,
            &argv,
            Some(archive),
            Duration::from_secs(MATERIALIZE_TIMEOUT_SECONDS),
        )
        .await
        .map_err(map_kube_error)?;
    if outcome.success {
        return Ok(());
    }
    let reason = outcome.reason.clone().unwrap_or_else(|| {
        outcome.exit_code.map_or_else(
            || "materialisation failed".to_owned(),
            |code| format!("materialisation exited {code}"),
        )
    });
    Err(AppError::coded_retryable(
        StatusCode::BAD_GATEWAY,
        "dev_container_materialize_failed",
        format!("checkout materialisation failed in pod {pod_name}: {reason}"),
    )
    .with_details(json!({
        "stdout": outcome.stdout,
        "stderr": outcome.stderr,
        "exit_code": outcome.exit_code,
    })))
}

/// Start (or restart) the container for one workspace and return the `starting` view at once.
///
/// Any previous Pod is torn down and verified absent before the new Pod is recorded. The
/// checkout preparation, Pod create, readiness wait (up to `SESSION_READY_TIMEOUT` — a cold
/// runner-image pull on a kata node measured 3m32s on mf1, 2026-12-25) and checkout
/// materialisation then run in a detached task, because HTTP callers have far shorter budgets
/// (Envoy route timeouts, Cloudflare's first-byte cap, Claude Code's MCP tool-call limit).
/// Callers poll [`status`] until `state` reads `running` or `failed`.
///
/// # Errors
///
/// `dev_container_runtime_unavailable` (503), `dev_container_teardown_failed` (502) when a
/// previous Pod could not be verified absent, and database failures.
async fn start_container_open(
    state: &AppState,
    tenant: &str,
    meta: WorkspaceMeta,
    row: &DevEnvRow,
    resolved: &ResolvedEnv,
    flags: ViewFlags,
    retry: bool,
) -> Result<DevContainerView, AppError> {
    let kube = kube_from_env()?;
    if let Some(pod_name) = row.pod_name.as_deref() {
        let report = teardown_pod(&kube, pod_name).await;
        if !report.verified_absent {
            let _ = store::record_teardown(
                &state.pool,
                tenant,
                &row.id,
                &row.state,
                "reopen_teardown_failed",
                &report,
            )
            .await;
            return Err(teardown_failed(pod_name, &report));
        }
    }
    let pod_name = dev_container_pod_name(&row.id);
    dev_env::record_build_cache(&state.pool, tenant, &row.workspace_id, resolved, retry).await?;
    let started = store::set_starting(
        &state.pool,
        tenant,
        &row.id,
        meta.revision,
        &pod_name,
        kube.namespace(),
        resolved,
    )
    .await?;
    let created_at = unix_now_u64();
    let max_expires_at = started
        .started_at_epoch
        .unwrap_or(started.now_epoch)
        .saturating_add(DEV_CONTAINER_MAX_LIFETIME_SECONDS);
    let spec = resolved.spec.clone();
    let task = OpenCompletion {
        state: state.clone(),
        kube,
        tenant: tenant.to_owned(),
        meta,
        spec: spec.clone(),
        row_id: row.id.clone(),
        pod_name: pod_name.clone(),
        created_at,
        max_expires_at,
    };
    tokio::spawn(async move {
        if let Err(error) = complete_open(task).await {
            tracing::warn!(error = %error, "dev container open completion failed");
        }
    });
    Ok(build_view(&started, &spec, PodPhase::Unknown, None, flags))
}

/// Everything the detached open completion needs; owned so it can move into the task.
struct OpenCompletion {
    state: AppState,
    kube: SessionKube,
    tenant: String,
    meta: WorkspaceMeta,
    spec: DevEnvSpec,
    row_id: String,
    pod_name: String,
    created_at: u64,
    max_expires_at: i64,
}

/// Finish an asynchronous dev-container open: prepare the checkout, create the Pod, wait for it
/// to run, materialise the checkout and mark the row `running`. While this runs a heartbeat
/// refreshes the row's `updated_at` so the reaper only treats a silent `starting` row as
/// abandoned. Any failure tears the Pod down and records the row failed — except when the row
/// was closed or reaped meanwhile, which [`store::mark_failed`] leaves untouched.
async fn complete_open(task: OpenCompletion) -> Result<(), AppError> {
    let OpenCompletion {
        state,
        kube,
        tenant,
        meta,
        spec,
        row_id,
        pod_name,
        created_at,
        max_expires_at,
    } = task;
    let heartbeat = {
        let pool = state.pool.clone();
        let tenant = tenant.clone();
        let id = row_id.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(OPEN_HEARTBEAT_SECONDS));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                match store::heartbeat_starting(&pool, &tenant, &id).await {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(error) => {
                        tracing::warn!(dev_env = %id, error = %error, "dev container open heartbeat failed");
                    }
                }
            }
        })
    };
    let outcome = finish_open(
        &state,
        &kube,
        &tenant,
        &meta,
        &spec,
        &row_id,
        &pod_name,
        created_at,
        max_expires_at,
    )
    .await;
    heartbeat.abort();
    match outcome {
        Ok(()) => Ok(()),
        Err(failure) => {
            let report = teardown_pod(&kube, &pod_name).await;
            let _ = store::mark_failed(
                &state.pool,
                &tenant,
                &row_id,
                &failure.detail,
                Some(&report),
                report.verified_absent,
                failure.setup_results.as_deref(),
            )
            .await;
            Err(*failure.error)
        }
    }
}

/// One detached-open failure: what gets recorded as `last_error`, the surfaced error and, for a
/// failed setup run, the per-command outcomes recorded on the row.
struct OpenFailure {
    detail: String,
    error: Box<AppError>,
    setup_results: Option<Vec<DevSetupResult>>,
}

impl OpenFailure {
    fn plain(reason: &'static str, error: AppError) -> Self {
        Self {
            detail: reason.to_owned(),
            error: Box::new(error),
            setup_results: None,
        }
    }

    fn setup(detail: String, results: Vec<DevSetupResult>, error: AppError) -> Self {
        Self {
            detail,
            error: Box::new(error),
            setup_results: Some(results),
        }
    }
}

/// The checkout-prepare + Pod-start + materialise + setup + mark-running sequence.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // reason: mirrors the open request's pinned inputs; one linear start sequence.
async fn finish_open(
    state: &AppState,
    kube: &SessionKube,
    tenant: &str,
    meta: &WorkspaceMeta,
    spec: &DevEnvSpec,
    row_id: &str,
    pod_name: &str,
    created_at: u64,
    max_expires_at: i64,
) -> Result<(), OpenFailure> {
    let tree = load_tree_at(&state.pool, tenant, &meta.id, meta.revision)
        .await
        .map_err(|error| OpenFailure::plain("tree_load_failed", error))?;
    let mirror = ensure_mirror(state, tenant, meta)
        .await
        .map_err(|error| OpenFailure::plain("mirror_failed", error))?;
    let commits = workspace_git::state::checkout_commits(&state.pool, tenant, meta)
        .await
        .map_err(|error| OpenFailure::plain("checkout_commits_failed", error))?;
    let checkout = git_checkout::build_checkout_archive(
        &mirror,
        &tree,
        &commits,
        meta.revision,
        unix_now_u64(),
    )
    .map_err(|error| OpenFailure::plain("checkout_archive_failed", error))?;
    let still_starting = store::find_by_id(&state.pool, tenant, row_id)
        .await
        .map_err(|error| OpenFailure::plain("open_state_check_failed", error))?
        .is_some_and(|row| row.state == "starting");
    if !still_starting {
        // Closed or reaped while the checkout was being prepared; nothing to start.
        return Ok(());
    }
    let settings = pod_settings(kube);
    let Some(image) = spec.image.as_deref() else {
        return Err(OpenFailure::plain(
            "image_missing",
            dev_env::dev_env_build_failed(
                "unknown",
                "dev-env image reference is not present on the resolved spec",
            ),
        ));
    };
    let input = DevContainerPodInput {
        dev_env_id: row_id,
        tenant,
        workspace_id: &meta.id,
        revision: meta.revision,
        image,
        cpu: spec.resources.cpu,
        memory_mi: spec.resources.memory_mi,
        disk_gi: spec.resources.disk_gi,
        env: &spec.env,
        created_at,
        max_expires_at,
    };
    let manifest = dev_container_pod_manifest(&settings, &input);
    if let Err(error) = kube
        .create_labelled_pod(DEV_CONTAINER_LABEL, row_id, &manifest)
        .await
    {
        return Err(OpenFailure::plain(
            "pod_create_failed",
            pod_unavailable(
                format!("dev container Pod could not be created: {error}"),
                "unknown",
            ),
        ));
    }
    let phase = kube
        .wait_running(pod_name, SESSION_READY_TIMEOUT)
        .await
        .map_err(|error| {
            OpenFailure::plain(
                "pod_wait_failed",
                pod_unavailable(
                    format!("dev container Pod did not start: {error}"),
                    "unknown",
                ),
            )
        })?;
    if phase != PodPhase::Running {
        let phase_name = phase.as_str();
        return Err(OpenFailure::plain(
            "pod_not_running",
            pod_unavailable(
                format!("dev container Pod did not reach Running (phase {phase_name})"),
                phase_name,
            ),
        ));
    }
    materialize_checkout(kube, pod_name, &checkout)
        .await
        .map_err(|error| OpenFailure::plain("checkout_materialize_failed", error))?;
    let setup = run_setup(kube, pod_name, spec).await;
    if let Some(detail) = setup.failure {
        let error = AppError::coded(
            StatusCode::UNPROCESSABLE_ENTITY,
            "dev_env_setup_failed",
            detail.clone(),
        )
        .with_details(json!({
            "failure": detail,
            "setup_results": &setup.results,
        }));
        return Err(OpenFailure::setup(detail, setup.results, error));
    }
    store::record_setup_completed(&state.pool, tenant, row_id, &setup.results)
        .await
        .map_err(|error| OpenFailure::plain("setup_record_failed", error))?;
    let updated = store::mark_running(&state.pool, tenant, row_id)
        .await
        .map_err(|error| OpenFailure::plain("open_record_failed", error))?;
    if updated.state != "running" {
        tracing::info!(
            dev_env = %row_id,
            state = %updated.state,
            "dev container open superseded before running"
        );
    }
    Ok(())
}

struct SetupRun {
    results: Vec<DevSetupResult>,
    failure: Option<String>,
}

fn setup_workdir(cwd: Option<&str>) -> String {
    exec_plan::absolute_workdir(cwd.map_or(".", str::trim))
}

fn setup_failure_detail(result: &DevSetupResult) -> String {
    let command = result.argv.join(" ");
    let index = result.index;
    if result.timed_out {
        format!("setup[{index}] ({command}) timed out")
    } else if let Some(signal) = &result.signal {
        format!("setup[{index}] ({command}) terminated by {signal}")
    } else if let Some(code) = result.exit_code {
        format!("setup[{index}] ({command}) exited {code}")
    } else {
        let detail = result.stderr.trim();
        if detail.is_empty() {
            format!("setup[{index}] ({command}) failed without a result line")
        } else {
            format!("setup[{index}] ({command}) failed: {detail}")
        }
    }
}

async fn execute_setup_command(
    kube: &SessionKube,
    pod_name: &str,
    index: usize,
    command: &dev_env::SetupCommand,
    workdir: &str,
    timeout_seconds: u32,
) -> Result<DevSetupResult, SessionKubeError> {
    let run_dir = format!("{}/setup-{index}", exec_plan::RUNS_DIR);
    let timeout_ms = u64::from(timeout_seconds).saturating_mul(1000);
    let supervisor = exec_plan::foreground_argv(&run_dir, timeout_ms, workdir, &[], &command.argv);
    let client_timeout = Duration::from_secs(
        u64::from(timeout_seconds).saturating_add(exec_plan::EXEC_TIMEOUT_GRACE_SECONDS),
    );
    let outcome = kube
        .exec_with_cap(
            pod_name,
            &supervisor,
            None,
            client_timeout,
            exec_plan::SUPERVISOR_STDOUT_CAP,
            exec_plan::SUPERVISOR_STDERR_CAP,
        )
        .await?;
    if outcome.timed_out {
        let _ = kube
            .exec(
                pod_name,
                &exec_plan::stop_argv(&run_dir),
                None,
                Duration::from_secs(exec_plan::STOP_TIMEOUT_SECONDS),
            )
            .await;
    }
    let parsed = parse_last_json::<RunnerMeta>(&outcome.stdout);
    let result_line_missing = parsed.is_none();
    let meta = parsed.unwrap_or_default();
    let collect = exec_plan::collect_argv(&run_dir, MAX_SETUP_STDOUT_BYTES, MAX_SETUP_STDERR_BYTES);
    let collected = kube
        .exec_with_cap(
            pod_name,
            &collect,
            None,
            Duration::from_secs(exec_plan::COLLECT_TIMEOUT_SECONDS),
            MAX_SETUP_STDOUT_BYTES.saturating_add(1),
            MAX_SETUP_STDERR_BYTES.saturating_add(1),
        )
        .await?;
    let (stdout, stdout_truncated) =
        exec_plan::bounded_tail(&collected.stdout, meta.stdout_bytes, MAX_SETUP_STDOUT_BYTES);
    let (mut stderr, mut stderr_truncated) =
        exec_plan::bounded_tail(&collected.stderr, meta.stderr_bytes, MAX_SETUP_STDERR_BYTES);
    if let Some(error) = meta.error.as_deref() {
        if error == "cwd_unavailable" {
            stderr = format!("working directory {workdir} does not exist");
            stderr_truncated = false;
        } else if stderr.is_empty() {
            stderr = format!("runner error: {error}");
        }
    } else if result_line_missing && stderr.is_empty() {
        "setup command produced no result line".clone_into(&mut stderr);
    }
    let timed_out = meta.timed_out || outcome.timed_out;
    let passed = meta.status == "done"
        && meta.exit_code == Some(0)
        && meta.signal.is_none()
        && !timed_out
        && !meta.cancelled;
    let status = if passed { "passed" } else { "failed" };
    let signal = meta.signal.clone();
    Ok(DevSetupResult {
        index,
        argv: command.argv.clone(),
        cwd: workdir.to_owned(),
        status: status.to_owned(),
        exit_code: meta.exit_code,
        signal,
        timed_out,
        duration_ms: outcome.duration_ms,
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
    })
}

async fn run_setup(kube: &SessionKube, pod_name: &str, spec: &DevEnvSpec) -> SetupRun {
    let mut results = Vec::with_capacity(spec.setup.len());
    let deadline = Instant::now() + Duration::from_secs(SETUP_TOTAL_TIMEOUT_SECONDS);
    for (index, command) in spec.setup.iter().enumerate() {
        let workdir = setup_workdir(command.cwd.as_deref());
        let configured = command
            .timeout
            .unwrap_or(DEFAULT_SETUP_TIMEOUT_SECONDS)
            .clamp(1, MAX_SETUP_TIMEOUT_SECONDS);
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let result = DevSetupResult {
                index,
                argv: command.argv.clone(),
                cwd: workdir,
                status: "failed".to_owned(),
                exit_code: None,
                signal: None,
                timed_out: true,
                duration_ms: 0,
                stdout: String::new(),
                stderr: "setup total timeout exceeded".to_owned(),
                stdout_truncated: false,
                stderr_truncated: false,
            };
            let detail = setup_failure_detail(&result);
            results.push(result);
            return SetupRun {
                results,
                failure: Some(detail),
            };
        }
        let remaining_seconds = u32::try_from(remaining.as_secs().max(1))
            .unwrap_or(MAX_SETUP_TIMEOUT_SECONDS)
            .min(configured);
        let result = match execute_setup_command(
            kube,
            pod_name,
            index,
            command,
            &workdir,
            remaining_seconds,
        )
        .await
        {
            Ok(result) => result,
            Err(error) => DevSetupResult {
                index,
                argv: command.argv.clone(),
                cwd: workdir,
                status: "failed".to_owned(),
                exit_code: None,
                signal: None,
                timed_out: false,
                duration_ms: 0,
                stdout: String::new(),
                stderr: format!("setup exec failed: {error}"),
                stdout_truncated: false,
                stderr_truncated: false,
            },
        };
        let failed = result.status != "passed";
        let detail = failed.then(|| setup_failure_detail(&result));
        results.push(result);
        if let Some(detail) = detail {
            return SetupRun {
                results,
                failure: Some(detail),
            };
        }
    }
    SetupRun {
        results,
        failure: None,
    }
}

/// Open or reuse the workspace's dev container at the current workspace revision.
///
/// A container that is already `running` with a live Pod is reused (or reconstructed if the Pod
/// is gone); otherwise the open is **asynchronous**: the row moves to `starting` and the
/// response returns that view at once. Poll [`status`] until `state` reads `running` or
/// `failed`. Calling `open` again while a start is in flight returns the current `starting`
/// view without starting a second Pod. A `failed` build is not replayed as a terminal failure:
/// open enqueues a fresh builder attempt and returns the building view.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_conflict` (409), `dev_env_not_defined`/`dev_env_invalid`
/// (400), `dev_env_resource_ceiling` (422), `dev_container_runtime_unavailable` (503) and
/// `dev_container_teardown_failed` (502) when a previous Pod could not be verified absent.
#[allow(clippy::too_many_lines)] // reason: one linear open protocol over reuse and start paths.
pub async fn open(
    state: &AppState,
    tenant: &str,
    req: &OpenDevContainerRequest,
) -> Result<DevContainerView, AppError> {
    validate_uuid_field(&req.workspace_id, "workspace id")?;
    let meta = workspace_store::get(&state.pool, tenant, &req.workspace_id).await?;
    if meta.state != "ready" {
        return Err(workspace_store::workspace_not_ready(&meta.id, &meta.state));
    }
    if let Some(expected) = req.expected_revision
        && expected != meta.revision
    {
        return Err(revision_conflict(&meta.id, meta.revision, expected));
    }
    // The mirror materialises from the tenant's rows and fetch uses its allowlist: refuse an
    // unallowlisted base repository synchronously, before any Pod or GitHub call.
    if meta.base_kind == "git"
        && let Some(repo) = meta.base_repo.as_deref()
    {
        let legacy = tenant_github::legacy_defaults_for_state(state);
        let resolved = tenant_github::resolve(&state.pool, tenant, &legacy).await?;
        if !crate::allowlist::repo_allowed(&resolved.allowlists.source_repos, repo) {
            let error = AppError::coded(
                StatusCode::FORBIDDEN,
                tenant_github::SOURCE_REPO_NOT_ALLOWED_CODE,
                format!(
                    "{repo} is not on the tenant source allowlist; mirror refresh is refused \
                     before any GitHub call"
                ),
            );
            tenant_github::audit_denial(&state.pool, tenant, "mirror_fetch", repo, &error).await;
            return Err(error);
        }
    }
    let policy = DevEnvPolicy::from_env();
    let (row, mut resolved) = match store::find_by_workspace(&state.pool, tenant, &meta.id).await? {
        Some(row) => {
            let resolved = resolve_for_row(state, tenant, &row, meta.revision, &policy).await?;
            (row, resolved)
        }
        None => create_row(state, tenant, &meta.id, meta.revision, &policy, req.retry).await?,
    };
    retry_failed_build(state, tenant, &meta.id, &mut resolved, req.retry).await?;
    if let Some(view) = build_gate_view(&row, &resolved)? {
        return Ok(view);
    }
    check_resource_ceiling(resolved.spec.resources)?;
    let stored_spec = row.spec()?;
    let spec = resolved.spec.clone();
    let active = matches!(row.state.as_str(), "starting" | "running")
        && row
            .expires_at_epoch
            .is_some_and(|epoch| row.now_epoch < epoch);
    if active && resolved.spec != stored_spec {
        return Err(dev_env::spec_changed_error(
            &stored_spec,
            &resolved.spec,
            row.revision,
            row.container_revision,
            meta.revision,
        ));
    }
    if active
        && row.state == "running"
        && let Some(pod_name) = row.pod_name.as_deref()
    {
        let kube = kube_from_env()?;
        let phase = kube.phase(pod_name).await.map_err(map_kube_error)?;
        if matches!(
            phase,
            PodPhase::Running | PodPhase::Pending | PodPhase::Unknown
        ) {
            let touched = store::touch(&state.pool, tenant, &row.id).await?;
            return Ok(build_view(
                &touched,
                &spec,
                phase,
                None,
                ViewFlags {
                    reused: true,
                    ..ViewFlags::default()
                },
            ));
        }
        return start_container_open(
            state,
            tenant,
            meta,
            &row,
            &resolved,
            ViewFlags {
                reconstructed: true,
                in_memory_state_lost: true,
                reused: false,
            },
            req.retry,
        )
        .await;
    }
    if active && row.state == "starting" {
        // An open is already in flight; callers poll status.
        return Ok(build_view(
            &row,
            &spec,
            PodPhase::Unknown,
            None,
            ViewFlags::default(),
        ));
    }
    let had_container = matches!(row.state.as_str(), "closed" | "reaped" | "failed")
        || row.container_revision.is_some();
    start_container_open(
        state,
        tenant,
        meta,
        &row,
        &resolved,
        ViewFlags {
            reconstructed: had_container,
            in_memory_state_lost: had_container,
            reused: false,
        },
        req.retry,
    )
    .await
}

fn reap_reason(row: &DevEnvRow) -> &'static str {
    if row.state == "starting" {
        "opening_timeout"
    } else if row.started_at_epoch.is_some_and(|started| {
        row.now_epoch >= started.saturating_add(DEV_CONTAINER_MAX_LIFETIME_SECONDS)
    }) {
        "max_lifetime"
    } else {
        "idle_timeout"
    }
}

pub(crate) async fn expire_row(state: &AppState, row: DevEnvRow) -> Result<DevEnvRow, AppError> {
    let report = match row.pod_name.as_deref() {
        Some(pod_name) => match SessionKube::from_env_dev() {
            Ok(kube) => teardown_pod(&kube, pod_name).await,
            Err(error) => TeardownReport {
                deleted: false,
                verified_absent: false,
                pod_phase: "unknown".to_owned(),
                error: Some(error.to_string()),
            },
        },
        None => absent_report(),
    };
    let reason = reap_reason(&row);
    let next_state = if report.verified_absent {
        "reaped"
    } else {
        row.state.as_str()
    };
    let updated = store::record_teardown(
        &state.pool,
        &row.tenant_id,
        &row.id,
        next_state,
        reason,
        &report,
    )
    .await?;
    if report.verified_absent
        && let Err(error) =
            store::mark_runtime_stopped(&state.pool, &row.tenant_id, &row.id, "container_expired")
                .await
    {
        tracing::warn!(dev_env = %row.id, error = %error, "dev container: runtime records were not marked stopped");
    }
    Ok(updated)
}

/// Read dev-container status, lazily tearing down an expired container.
///
/// # Errors
///
/// `dev_env_not_found` (404), `dev_env_target_required`/`dev_env_target_invalid` (400) and
/// database failures.
pub async fn status(
    state: &AppState,
    tenant: &str,
    req: &DevContainerRefRequest,
) -> Result<DevContainerView, AppError> {
    let row = require_target_row(
        state,
        tenant,
        req.id.as_deref(),
        req.workspace_id.as_deref(),
    )
    .await?;
    let spec = row.spec()?;
    if matches!(row.state.as_str(), "starting" | "running")
        && row
            .expires_at_epoch
            .is_some_and(|epoch| row.now_epoch >= epoch)
    {
        let updated = expire_row(state, row).await?;
        let phase = if updated.teardown_verified {
            PodPhase::Gone
        } else {
            PodPhase::Unknown
        };
        let pod_error = updated.teardown_report()?.and_then(|report| report.error);
        return Ok(build_view(
            &updated,
            &spec,
            phase,
            pod_error,
            ViewFlags::default(),
        ));
    }
    if matches!(row.state.as_str(), "starting" | "running") {
        let (phase, pod_error) = match row.pod_name.as_deref() {
            Some(pod_name) => match SessionKube::from_env_dev() {
                Ok(kube) => match kube.phase(pod_name).await {
                    Ok(phase) => (phase, None),
                    Err(error) => (PodPhase::Unknown, Some(error.to_string())),
                },
                Err(error) => (PodPhase::Unknown, Some(error.to_string())),
            },
            None => (PodPhase::Gone, None),
        };
        return Ok(build_view(
            &row,
            &spec,
            phase,
            pod_error,
            ViewFlags::default(),
        ));
    }
    let phase = if row.teardown_verified {
        PodPhase::Gone
    } else {
        PodPhase::Unknown
    };
    let pod_error = row.teardown_report()?.and_then(|report| report.error);
    Ok(build_view(
        &row,
        &spec,
        phase,
        pod_error,
        ViewFlags::default(),
    ))
}

/// Close a dev container: delete its Pod and verify its absence.
///
/// # Errors
///
/// `dev_env_not_found` (404), `dev_container_runtime_unavailable` (503) and
/// `dev_container_teardown_failed` (502) with the teardown report in `details`.
pub async fn close(
    state: &AppState,
    tenant: &str,
    req: &DevContainerRefRequest,
) -> Result<CloseDevContainerResponse, AppError> {
    let row = require_target_row(
        state,
        tenant,
        req.id.as_deref(),
        req.workspace_id.as_deref(),
    )
    .await?;
    if row.state == "closed"
        || (matches!(row.state.as_str(), "reaped" | "failed") && row.teardown_verified)
    {
        let mut report = row.teardown_report()?.unwrap_or_default();
        if report.pod_phase.is_empty() {
            "gone".clone_into(&mut report.pod_phase);
        }
        return Ok(CloseDevContainerResponse {
            id: row.id,
            workspace_id: row.workspace_id,
            state: row.state,
            closed: true,
            deleted: report.deleted,
            verified_absent: report.verified_absent,
            pod_name: row.pod_name,
            pod_namespace: row.pod_namespace,
            teardown: report,
        });
    }
    let report = match row.pod_name.as_deref() {
        Some(pod_name) => {
            let kube = kube_from_env()?;
            teardown_pod(&kube, pod_name).await
        }
        None => absent_report(),
    };
    if !report.verified_absent {
        let _ = store::record_teardown(
            &state.pool,
            tenant,
            &row.id,
            &row.state,
            "close_failed",
            &report,
        )
        .await;
        return Err(teardown_failed(
            row.pod_name.as_deref().unwrap_or(""),
            &report,
        ));
    }
    let updated =
        store::record_teardown(&state.pool, tenant, &row.id, "closed", "client", &report).await?;
    let updated = match store::mark_runtime_stopped(
        &state.pool,
        tenant,
        &updated.id,
        "container_closed",
    )
    .await
    {
        Ok(row) => row,
        Err(error) => {
            tracing::warn!(dev_env = %row.id, error = %error, "dev container: runtime records were not marked stopped");
            updated
        }
    };
    Ok(CloseDevContainerResponse {
        id: updated.id.clone(),
        workspace_id: updated.workspace_id.clone(),
        state: updated.state.clone(),
        closed: true,
        deleted: report.deleted,
        verified_absent: report.verified_absent,
        pod_name: updated.pod_name.clone(),
        pod_namespace: updated.pod_namespace.clone(),
        teardown: report,
    })
}

async fn resolve_reopen_target(
    state: &AppState,
    tenant: &str,
    id: Option<&str>,
    workspace_id: Option<&str>,
) -> Result<(WorkspaceMeta, DevEnvRow, ResolvedEnv), AppError> {
    validate_target(id, workspace_id)?;
    let workspace_id = if let Some(id) = id {
        let row = store::find_by_id(&state.pool, tenant, id)
            .await?
            .ok_or_else(dev_env_not_found)?;
        if let Some(workspace_id) = workspace_id
            && workspace_id != row.workspace_id
        {
            return Err(target_invalid());
        }
        row.workspace_id
    } else {
        workspace_id.unwrap_or_default().to_owned()
    };
    let meta = workspace_store::get(&state.pool, tenant, &workspace_id).await?;
    let policy = DevEnvPolicy::from_env();
    let (row, resolved) = match store::find_by_workspace(&state.pool, tenant, &workspace_id).await?
    {
        Some(row) => {
            let resolved = resolve_for_row(state, tenant, &row, meta.revision, &policy).await?;
            (row, resolved)
        }
        None => create_row(state, tenant, &workspace_id, meta.revision, &policy, false).await?,
    };
    Ok((meta, row, resolved))
}

/// Reconstruct the dev container from the current workspace tree and re-resolved spec; the
/// previous container's in-memory state is lost and reported.
///
/// Unlike `open` on a live container, `reopen` always replaces the Pod, so a spec change at a
/// newer workspace revision is applied to the new Pod and recorded on the row atomically with
/// the `starting` transition (after the old Pod is verified absent). While a start is already in
/// flight (`starting`), a changed spec is refused with `409 dev_env_spec_changed` instead of
/// racing the detached completion.
///
/// # Errors
///
/// `dev_env_not_found`/`workspace_not_found` (404), `revision_conflict`/`dev_env_spec_changed`
/// (409), `dev_env_resource_ceiling` (422), `dev_container_runtime_unavailable` (503), retryable
/// Pod start failures (`503`) and `dev_container_teardown_failed` (502).
pub async fn reopen(
    state: &AppState,
    tenant: &str,
    req: &ReopenDevContainerRequest,
) -> Result<DevContainerView, AppError> {
    let (meta, row, mut resolved) = resolve_reopen_target(
        state,
        tenant,
        req.id.as_deref(),
        req.workspace_id.as_deref(),
    )
    .await?;
    if let Some(expected) = req.expected_revision
        && expected != meta.revision
    {
        return Err(revision_conflict(&meta.id, meta.revision, expected));
    }
    retry_failed_build(state, tenant, &meta.id, &mut resolved, req.retry).await?;
    if let Some(view) = build_gate_view(&row, &resolved)? {
        return Ok(view);
    }
    check_resource_ceiling(resolved.spec.resources)?;
    let spec = resolved.spec.clone();
    let flags = ViewFlags {
        reconstructed: true,
        in_memory_state_lost: true,
        reused: false,
    };
    let active = matches!(row.state.as_str(), "starting" | "running")
        && row
            .expires_at_epoch
            .is_some_and(|epoch| row.now_epoch < epoch);
    if active && row.state == "starting" {
        let stored_spec = row.spec()?;
        if resolved.spec != stored_spec {
            return Err(dev_env::spec_changed_error(
                &stored_spec,
                &resolved.spec,
                row.revision,
                row.container_revision,
                meta.revision,
            ));
        }
        return Ok(build_view(&row, &spec, PodPhase::Unknown, None, flags));
    }
    start_container_open(state, tenant, meta, &row, &resolved, flags, req.retry).await
}

struct WorktreeArchive {
    tree: Tree,
    skipped: Vec<SkippedEntry>,
    truncated: bool,
}

struct LimitReader<R> {
    inner: R,
    remaining: u64,
    exceeded: Arc<AtomicBool>,
}

impl<R: std::io::Read> std::io::Read for LimitReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            let mut probe = [0u8; 1];
            let read = self.inner.read(&mut probe)?;
            if read == 0 {
                return Ok(0);
            }
            self.exceeded.store(true, Ordering::Relaxed);
            return Ok(0);
        }
        let wanted = self
            .remaining
            .min(u64::try_from(buf.len()).unwrap_or(u64::MAX));
        let limit = usize::try_from(wanted).unwrap_or(buf.len());
        let read = self.inner.read(&mut buf[..limit])?;
        self.remaining = self
            .remaining
            .saturating_sub(u64::try_from(read).unwrap_or(0));
        Ok(read)
    }
}

fn normalize_archive_path(raw: &str) -> String {
    let mut text = raw.trim_end_matches('/');
    while let Some(rest) = text.strip_prefix("./") {
        text = rest;
    }
    text.to_owned()
}

fn sync_parse_error(message: impl Into<String>) -> AppError {
    AppError::coded_retryable(
        StatusCode::BAD_GATEWAY,
        "dev_container_sync_failed",
        message,
    )
}

#[allow(clippy::too_many_lines)] // reason: one streaming pass over the checkout tar with per-entry caps.
fn parse_worktree_archive(blob: &[u8]) -> Result<WorktreeArchive, AppError> {
    let exceeded = Arc::new(AtomicBool::new(false));
    let decoder = flate2::read::GzDecoder::new(blob);
    let reader = LimitReader {
        inner: decoder,
        remaining: crate::limits::MAX_UNCOMPRESSED_BYTES,
        exceeded: Arc::clone(&exceeded),
    };
    let mut archive = tar::Archive::new(reader);
    let mut tree = Tree::new();
    let mut skipped: Vec<SkippedEntry> = Vec::new();
    let mut truncated = false;
    let mut entries_seen: usize = 0;
    let mut total_bytes: u64 = 0;
    {
        let entries = archive
            .entries()
            .map_err(|error| sync_parse_error(format!("not a tar stream: {error}")))?;
        for entry in entries {
            let mut entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    if exceeded.load(Ordering::Relaxed) {
                        truncated = true;
                        break;
                    }
                    return Err(sync_parse_error(format!(
                        "corrupt checkout archive: {error}"
                    )));
                }
            };
            let kind = entry.header().entry_type();
            if kind.is_pax_global_extensions()
                || kind.is_pax_local_extensions()
                || kind.is_gnu_longname()
                || kind.is_gnu_longlink()
            {
                continue;
            }
            if entries_seen >= crate::limits::MAX_ENTRIES {
                truncated = true;
                break;
            }
            entries_seen += 1;
            let raw_path = entry
                .path()
                .ok()
                .and_then(|path| path.to_str().map(str::to_owned));
            let Some(raw_path) = raw_path else {
                skipped.push(SkippedEntry {
                    path: "<non-utf8>".to_owned(),
                    reason: "path_invalid".to_owned(),
                    size: 0,
                });
                continue;
            };
            let path = normalize_archive_path(&raw_path);
            if path.is_empty() || path == "." {
                continue;
            }
            if path == ".git" || path.starts_with(".git/") {
                continue;
            }
            if workspace::validate_path(&path).is_err() {
                skipped.push(SkippedEntry {
                    path,
                    reason: "path_invalid".to_owned(),
                    size: 0,
                });
                continue;
            }
            if kind.is_dir() {
                continue;
            }
            if kind.is_file() {
                let size = entry.header().size().unwrap_or(0);
                if !crate::limits::file_fits(size) {
                    skipped.push(SkippedEntry {
                        path,
                        reason: source_archive::REASON_TOO_LARGE.to_owned(),
                        size,
                    });
                    continue;
                }
                if tree.contains_key(&path) {
                    skipped.push(SkippedEntry {
                        path,
                        reason: "duplicate_path".to_owned(),
                        size,
                    });
                    continue;
                }
                let executable = entry.header().mode().unwrap_or(0o644) & 0o111 != 0;
                let mut data = Vec::new();
                if let Err(error) = entry.read_to_end(&mut data) {
                    if exceeded.load(Ordering::Relaxed) {
                        truncated = true;
                        break;
                    }
                    return Err(sync_parse_error(format!(
                        "corrupt tar entry {path:?}: {error}"
                    )));
                }
                total_bytes =
                    total_bytes.saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
                if !crate::limits::workspace_fits(total_bytes) {
                    truncated = true;
                    break;
                }
                tree.insert(path, TreeFile::regular(data, executable));
                continue;
            }
            if kind.is_symlink() {
                let target = match entry.link_name() {
                    Ok(Some(target)) => target.to_str().map(str::to_owned),
                    _ => None,
                };
                let Some(target) = target else {
                    skipped.push(SkippedEntry {
                        path,
                        reason: source_archive::REASON_UNSAFE_SYMLINK.to_owned(),
                        size: 0,
                    });
                    continue;
                };
                let size = u64::try_from(target.len()).unwrap_or(u64::MAX);
                if !workspace::safe_symlink_target(&path, &target) {
                    skipped.push(SkippedEntry {
                        path,
                        reason: source_archive::REASON_UNSAFE_SYMLINK.to_owned(),
                        size,
                    });
                    continue;
                }
                total_bytes = total_bytes.saturating_add(size);
                if !crate::limits::workspace_fits(total_bytes) {
                    truncated = true;
                    break;
                }
                if tree.contains_key(&path) {
                    skipped.push(SkippedEntry {
                        path,
                        reason: "duplicate_path".to_owned(),
                        size,
                    });
                    continue;
                }
                tree.insert(path, TreeFile::link(target.into_bytes()));
                continue;
            }
            let size = entry.header().size().unwrap_or(0);
            skipped.push(SkippedEntry {
                path,
                reason: source_archive::REASON_UNSUPPORTED_TYPE.to_owned(),
                size,
            });
        }
    }
    if exceeded.load(Ordering::Relaxed) {
        truncated = true;
    }
    Ok(WorktreeArchive {
        tree,
        skipped,
        truncated,
    })
}

async fn read_container_tree(
    kube: &SessionKube,
    pod_name: &str,
) -> Result<WorktreeArchive, AppError> {
    let script = vec![
        "sh".to_owned(),
        "-c".to_owned(),
        SYNC_ARCHIVE_SCRIPT.to_owned(),
    ];
    let outcome = kube
        .exec_with_cap(
            pod_name,
            &script,
            None,
            Duration::from_secs(SYNC_TIMEOUT_SECONDS),
            SYNC_STDOUT_CAP,
            16 * 1024,
        )
        .await
        .map_err(map_kube_error)?;
    if outcome.timed_out {
        return Err(sync_parse_error("checkout archive read timed out"));
    }
    if outcome.stdout_truncated {
        return Err(AppError::coded(
            StatusCode::PAYLOAD_TOO_LARGE,
            "workspace_too_large",
            "container worktree archive exceeds the sync output cap".to_owned(),
        ));
    }
    if !outcome.success {
        let reason = outcome
            .reason
            .clone()
            .unwrap_or_else(|| "command failed".to_owned());
        return Err(sync_parse_error(format!(
            "checkout archive read failed: {reason}"
        )));
    }
    let compressed = workspace::base64_decode(outcome.stdout.trim())
        .map_err(|_| sync_parse_error("checkout archive output is not valid base64"))?;
    if !crate::limits::compressed_fits(compressed.len()) {
        let size = compressed.len();
        let cap = crate::limits::MAX_COMPRESSED_BYTES;
        return Err(AppError::coded(
            StatusCode::PAYLOAD_TOO_LARGE,
            "workspace_too_large",
            format!(
                "container worktree archive is {size} bytes, over the {cap}-byte compressed cap"
            ),
        ));
    }
    parse_worktree_archive(&compressed)
}

/// Return the container checkout's changed/added/deleted files in the bounded gzip+base64
/// transport and optionally apply them as one workspace revision.
///
/// # Errors
///
/// `dev_env_not_found` (404), `workspace_not_ready` (409) when the workspace is not ready,
/// `revision_conflict` (409) without writing when the workspace moved,
/// `dev_container_not_running` (409), `dev_container_expired` (410), `workspace_too_large` (413)
/// and `dev_container_sync_failed` (502).
#[allow(clippy::too_many_lines)] // reason: diff, cap accounting and optional apply read as one flow.
pub async fn sync(
    state: &AppState,
    tenant: &str,
    req: &SyncDevContainerRequest,
) -> Result<SyncDevContainerResponse, AppError> {
    let row = require_target_row(
        state,
        tenant,
        req.id.as_deref(),
        req.workspace_id.as_deref(),
    )
    .await?;
    workspace_store::ensure_ready(&state.pool, tenant, &row.workspace_id).await?;
    let meta = workspace_store::get(&state.pool, tenant, &row.workspace_id).await?;
    let current_revision = meta.revision;
    let expected = match req.expected_revision {
        Some(expected) => {
            if expected != current_revision {
                return Err(revision_conflict(
                    &row.workspace_id,
                    current_revision,
                    expected,
                ));
            }
            Some(expected)
        }
        None if req.apply => {
            let fallback = row.synced_revision.unwrap_or(current_revision);
            if fallback != current_revision {
                return Err(revision_conflict(
                    &row.workspace_id,
                    current_revision,
                    fallback,
                ));
            }
            Some(fallback)
        }
        None => None,
    };
    if matches!(row.state.as_str(), "starting" | "running")
        && row
            .expires_at_epoch
            .is_some_and(|epoch| row.now_epoch >= epoch)
    {
        expire_row(state, row.clone()).await?;
        return Err(AppError::coded(
            StatusCode::GONE,
            "dev_container_expired",
            format!("dev environment {} has expired and was reaped", row.id),
        ));
    }
    if row.state != "running" {
        let id = &row.id;
        let state = &row.state;
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "dev_container_not_running",
            format!("dev environment {id} is {state}; open it before syncing"),
        )
        .with_details(json!({"state": row.state})));
    }
    let pod_name = row.pod_name.clone().ok_or_else(|| {
        AppError::coded(
            StatusCode::CONFLICT,
            "dev_container_not_running",
            "dev container has no Pod".to_owned(),
        )
    })?;
    let kube = kube_from_env()?;
    let phase = kube.phase(&pod_name).await.map_err(map_kube_error)?;
    if phase != PodPhase::Running {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "dev_container_not_running",
            format!("dev container Pod is {}", phase.as_str()),
        )
        .with_details(json!({"pod_phase": phase.as_str(), "pod_name": pod_name})));
    }
    let read = read_container_tree(&kube, &pod_name).await?;
    let base_revision = row
        .container_revision
        .unwrap_or(row.synced_revision.unwrap_or(row.revision));
    let base_tree = load_tree_at(&state.pool, tenant, &row.workspace_id, base_revision).await?;
    let roots = workspace_store::roots(&state.pool, tenant, &row.workspace_id).await?;
    let WorktreeArchive {
        tree: container_tree,
        skipped,
        mut truncated,
    } = read;
    let mut skipped: Vec<SkippedEntry> = skipped
        .into_iter()
        .filter(|entry| workspace_store::protected_root(&roots, &entry.path).is_none())
        .collect();
    let archive_truncated = truncated;
    let mut cap_truncated = archive_truncated;
    let parser_skipped: BTreeSet<String> = skipped.iter().map(|entry| entry.path.clone()).collect();
    let mut added: Vec<String> = Vec::new();
    let mut modified: Vec<String> = Vec::new();
    let mut deleted: Vec<String> = Vec::new();
    let mut files: Vec<SyncChangedFile> = Vec::new();
    let mut changed_paths: Vec<(String, &'static str)> = Vec::new();
    for (path, file) in &container_tree {
        if workspace_store::protected_root(&roots, path).is_some() {
            // Read-only roots are never returned or applied, in any result field.
            continue;
        }
        let status: Option<&'static str> = match base_tree.get(path) {
            None => Some("added"),
            Some(base)
                if base.data != file.data
                    || base.executable != file.executable
                    || base.symlink != file.symlink =>
            {
                Some("modified")
            }
            Some(_) => None,
        };
        if let Some(status) = status {
            if file.symlink {
                skipped.push(SkippedEntry {
                    path: path.clone(),
                    reason: SKIP_REASON_SYMLINK.to_owned(),
                    size: u64::try_from(file.data.len()).unwrap_or(u64::MAX),
                });
                continue;
            }
            changed_paths.push((path.clone(), status));
        }
    }
    if !archive_truncated {
        for path in base_tree.keys() {
            if parser_skipped.contains(path) {
                continue;
            }
            if workspace_store::protected_root(&roots, path).is_some() {
                continue;
            }
            if !container_tree.contains_key(path) {
                deleted.push(path.clone());
            }
        }
    }
    let encoded_cap = (crate::limits::MAX_COMPRESSED_BYTES / 3)
        .saturating_mul(4)
        .saturating_add(1024);
    let mut total_uncompressed: u64 = 0;
    let mut total_encoded: usize = 0;
    for (path, status) in changed_paths {
        let Some(file) = container_tree.get(&path) else {
            continue;
        };
        let size = u64::try_from(file.data.len()).unwrap_or(u64::MAX);
        let over_bytes =
            total_uncompressed.saturating_add(size) > crate::limits::MAX_WORKSPACE_BYTES;
        if over_bytes || files.len() >= crate::workspace::MAX_WORKSPACE_FILES {
            skipped.push(SkippedEntry {
                path,
                reason: SKIP_REASON_CAP.to_owned(),
                size,
            });
            truncated = true;
            cap_truncated = true;
            continue;
        }
        let encoded = git_checkout::encode_gzip_base64(&file.data)?;
        if total_encoded.saturating_add(encoded.len()) > encoded_cap {
            skipped.push(SkippedEntry {
                path,
                reason: SKIP_REASON_CAP.to_owned(),
                size,
            });
            truncated = true;
            cap_truncated = true;
            continue;
        }
        total_uncompressed = total_uncompressed.saturating_add(size);
        total_encoded = total_encoded.saturating_add(encoded.len());
        if status == "added" {
            added.push(path.clone());
        } else {
            modified.push(path.clone());
        }
        files.push(SyncChangedFile {
            path,
            status: status.to_owned(),
            encoding: "gzip+base64".to_owned(),
            data: encoded,
            sha256: workspace::sha256_hex(&file.data),
            size,
            executable: file.executable,
            symlink: false,
        });
    }
    let mut applied = false;
    let mut advanced = false;
    let mut revision = current_revision;
    let mut results: Vec<OpOutcome> = Vec::new();
    if req.apply {
        if cap_truncated {
            return Err(AppError::coded(
                StatusCode::PAYLOAD_TOO_LARGE,
                "workspace_too_large",
                "sync result was truncated by the workspace caps; nothing was applied".to_owned(),
            )
            .with_details(json!({"skipped": skipped})));
        }
        let expected_value = expected.unwrap_or(current_revision);
        let mut ops: Vec<EditOp> = Vec::with_capacity(files.len() + deleted.len());
        for file in &files {
            ops.push(EditOp::Write {
                path: file.path.clone(),
                text: None,
                base64: Some(file.data.clone()),
                encoding: Some("gzip+base64".to_owned()),
                executable: Some(file.executable),
            });
        }
        for path in &deleted {
            ops.push(EditOp::Delete { path: path.clone() });
        }
        if ops.is_empty() {
            applied = true;
            store::touch(&state.pool, tenant, &row.id).await?;
        } else {
            let (new_revision, outcomes) = workspace_store::apply(
                &state.pool,
                tenant,
                &row.workspace_id,
                Some(expected_value),
                &ops,
            )
            .await?;
            let updated = store::mark_synced(&state.pool, tenant, &row.id, new_revision).await?;
            revision = updated.synced_revision.unwrap_or(new_revision);
            advanced = new_revision != current_revision;
            applied = true;
            results = outcomes;
        }
    } else {
        store::touch(&state.pool, tenant, &row.id).await?;
    }
    // Refresh the container checkout when the workspace revision moved and the container holds
    // no unsynced edits (or its edits were just applied): the checkout history then matches the
    // workspace commit graph on the next sync (ARCHITECTURE.md §8.6).
    let container_clean = added.is_empty() && modified.is_empty() && deleted.is_empty();
    if revision != base_revision && (container_clean || applied) {
        let refresh_meta = WorkspaceMeta {
            revision,
            ..meta.clone()
        };
        let tree = load_tree_at(&state.pool, tenant, &row.workspace_id, revision).await?;
        let mirror = ensure_mirror(state, tenant, &refresh_meta).await?;
        let commits =
            workspace_git::state::checkout_commits(&state.pool, tenant, &refresh_meta).await?;
        let archive = git_checkout::build_checkout_archive(
            &mirror,
            &tree,
            &commits,
            revision,
            unix_now_u64(),
        )?;
        materialize_checkout(&kube, &pod_name, &archive).await?;
        let updated = store::mark_synced(&state.pool, tenant, &row.id, revision).await?;
        revision = updated.synced_revision.unwrap_or(revision);
    }
    Ok(SyncDevContainerResponse {
        id: row.id.clone(),
        workspace_id: row.workspace_id.clone(),
        expected_revision: expected,
        revision,
        applied,
        advanced,
        base_revision,
        added,
        modified,
        deleted,
        files,
        skipped,
        truncated,
        results,
    })
}

fn validate_reap_limit(limit: Option<u32>) -> Result<u32, AppError> {
    let Some(value) = limit else {
        return Ok(DEFAULT_REAP_LIMIT);
    };
    if value == 0 || value > MAX_REAP_LIMIT {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "dev_container_reap_limit_invalid",
            format!("limit must be between 1 and {MAX_REAP_LIMIT}"),
        ));
    }
    Ok(value)
}

/// Reap containers past their idle or maximum lifetime for one tenant.
///
/// # Errors
///
/// `dev_container_reap_limit_invalid` (400), `dev_container_runtime_unavailable` (503) when due
/// Pods exist and Kubernetes is not configured, and database failures.
pub async fn reap(
    state: &AppState,
    tenant: &str,
    req: &ReapDevContainersRequest,
) -> Result<ReapDevContainersResponse, AppError> {
    let limit = validate_reap_limit(req.limit)?;
    let rows = store::due_for_reap(&state.pool, Some(tenant), limit).await?;
    if rows.is_empty() {
        return Ok(ReapDevContainersResponse {
            reaped: 0,
            verified_absent: 0,
            failed: 0,
            containers: Vec::new(),
        });
    }
    let kube = kube_from_env()?;
    process_reap_rows(&state.pool, &kube, rows).await
}

/// Reap due dev containers across every tenant: expired containers, abandoned `starting` rows
/// and rows whose Pod teardown was never verified. This is the hook the worker loop calls with
/// its configured [`SessionKube`]; the HTTP route is tenant-scoped.
///
/// # Errors
///
/// `AppError::Database` on a query/update failure.
pub async fn reap_all(
    pool: &PgPool,
    kube: &SessionKube,
    limit: u32,
) -> Result<ReapDevContainersResponse, AppError> {
    let rows = store::due_for_reap(pool, None, limit).await?;
    process_reap_rows(pool, kube, rows).await
}

async fn process_reap_rows(
    pool: &PgPool,
    kube: &SessionKube,
    rows: Vec<DevEnvRow>,
) -> Result<ReapDevContainersResponse, AppError> {
    let mut items = Vec::with_capacity(rows.len());
    let mut verified_absent: u32 = 0;
    let mut failed: u32 = 0;
    for row in rows {
        let report = match row.pod_name.as_deref() {
            Some(pod_name) => teardown_pod(kube, pod_name).await,
            None => absent_report(),
        };
        let reason = reap_reason(&row);
        let next_state = if report.verified_absent {
            "reaped"
        } else {
            row.state.as_str()
        };
        let updated =
            store::record_teardown(pool, &row.tenant_id, &row.id, next_state, reason, &report)
                .await?;
        if report.verified_absent
            && let Err(error) =
                store::mark_runtime_stopped(pool, &row.tenant_id, &row.id, "container_reaped").await
        {
            tracing::warn!(dev_env = %row.id, error = %error, "dev container: runtime records were not marked stopped");
        }
        if report.verified_absent {
            verified_absent = verified_absent.saturating_add(1);
        } else {
            failed = failed.saturating_add(1);
        }
        items.push(ReapDevContainerItem {
            id: row.id.clone(),
            workspace_id: row.workspace_id.clone(),
            previous_state: row.state.clone(),
            state: updated.state,
            deleted: report.deleted,
            verified_absent: report.verified_absent,
            error: report.error,
        });
    }
    Ok(ReapDevContainersResponse {
        reaped: u32::try_from(items.len()).unwrap_or(u32::MAX),
        verified_absent,
        failed,
        containers: items,
    })
}

/// Best-effort teardown of a workspace's dev container before the workspace is deleted or
/// restored.
///
/// The workspace delete path deletes the row with the workspace, so the Pod must be deleted
/// first; the restore path keeps the row and marks it `closed`. `reason` names the caller
/// (`workspace_deleted` / `workspace_restored`); a teardown failure is logged and recorded for
/// the row with `<reason>_failed`, leaving the reaper to retry the verified teardown.
pub async fn teardown_for_workspace(
    state: &AppState,
    tenant: &str,
    workspace_id: &str,
    reason: &'static str,
) {
    let Ok(Some(row)) = store::find_by_workspace(&state.pool, tenant, workspace_id).await else {
        return;
    };
    if matches!(row.state.as_str(), "closed" | "reaped") && row.teardown_verified {
        return;
    }
    let Some(pod_name) = row.pod_name.as_deref() else {
        if matches!(row.state.as_str(), "starting" | "running") {
            let report = absent_report();
            let _ = store::record_teardown(&state.pool, tenant, &row.id, "closed", reason, &report)
                .await;
            let _ = store::mark_runtime_stopped(&state.pool, tenant, &row.id, reason).await;
        }
        return;
    };
    let Ok(kube) = SessionKube::from_env_dev() else {
        tracing::warn!(
            dev_env = %row.id,
            "dev container: kubernetes runtime unavailable during workspace teardown"
        );
        return;
    };
    let report = teardown_pod(&kube, pod_name).await;
    if report.verified_absent {
        let _ =
            store::record_teardown(&state.pool, tenant, &row.id, "closed", reason, &report).await;
        let _ = store::mark_runtime_stopped(&state.pool, tenant, &row.id, reason).await;
    } else {
        tracing::warn!(
            dev_env = %row.id,
            pod = %pod_name,
            error = ?report.error,
            "dev container: pod teardown was not verified during workspace teardown"
        );
        let failed_reason = format!("{reason}_failed");
        let _ = store::record_teardown(
            &state.pool,
            tenant,
            &row.id,
            &row.state,
            &failed_reason,
            &report,
        )
        .await;
    }
}
