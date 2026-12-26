//! Containerfile builds for dev-environment specs (U16).
//!
//! A dev-environment definition with `build` is content-addressed by its base image, Containerfile,
//! bounded build context and build arguments. The coding service enqueues one sandboxed
//! `dev_env_build` job (`JobKind::DevEnvBuild`) which runs the published builder image (rootless
//! `BuildKit`) in a kata Pod with **no registry, GitHub or tenant credential**. The Pod builds an OCI
//! archive and uploads it to the coding API with its per-job capability token. The service then:
//!
//! 1. validates the archive (safe layout paths, digest/size/layer caps, declared base digest);
//! 2. pushes it through the Registry v2 HTTP API to `coding-dev-env/<tenant>/<content-hash>` using
//!    the service-held registry credential (never placed in a Pod);
//! 3. reads back the manifest digest and records the completed build row keyed by
//!    `(tenant_id, content_hash)`.
//!
//! A resolve or open with no completed build returns a typed pending/building state and never a
//! fabricated `sha256:<content-hash>` image reference.

#![allow(clippy::module_name_repetitions)] // reason: the contract names these types after the dev-env build pipeline.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read as _};
use std::time::Duration;

use axum::http::StatusCode;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, LOCATION};
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::domain::{DevEnvBuildSpec, JobKind};
use crate::error::AppError;
use crate::source_archive::{self, PackFile};
use crate::store;
use crate::workspace::{self, Tree, path_under_root, sha256_hex};

/// `CODING_BUILDER_IMAGE`: the digest-pinned builder image (rootless `BuildKit` + `coding-builder`).
pub const BUILDER_IMAGE_ENV: &str = "CODING_BUILDER_IMAGE";
/// `CODING_DEV_ENV_REGISTRY_URL`: deployment registry base URL (required; set by the
/// deployment).
pub const REGISTRY_URL_ENV: &str = "CODING_DEV_ENV_REGISTRY_URL";
/// `CODING_DEV_ENV_REGISTRY_USERNAME`: service-held push credential user.
pub const REGISTRY_USERNAME_ENV: &str = "CODING_DEV_ENV_REGISTRY_USERNAME";
/// `CODING_DEV_ENV_REGISTRY_PASSWORD`: service-held push credential password.
pub const REGISTRY_PASSWORD_ENV: &str = "CODING_DEV_ENV_REGISTRY_PASSWORD";
/// `CODING_DEV_ENV_REGISTRY_CA_PATH`: PEM CA bundle for a self-signed deployment registry.
pub const REGISTRY_CA_PATH_ENV: &str = "CODING_DEV_ENV_REGISTRY_CA_PATH";
/// Repository prefix under which built dev-env images live.
pub const REGISTRY_PATH_PREFIX: &str = "coding-dev-env";
/// Timeout of one builder job, in seconds.
pub const DEV_ENV_BUILD_TIMEOUT_SECONDS: u32 = 1800;
/// Largest accepted OCI archive, in bytes.
pub const MAX_OCI_ARCHIVE_BYTES: usize = 512 * 1024 * 1024;
/// Largest accepted single OCI blob (config or layer), in bytes.
pub const MAX_OCI_BLOB_BYTES: usize = 512 * 1024 * 1024;
/// Maximum number of OCI layers in one built image.
pub const MAX_OCI_LAYERS: usize = 64;
/// Maximum number of tar entries in one OCI layout archive.
pub const MAX_OCI_ENTRIES: usize = 2048;
/// OCI manifest media type.
pub const OCI_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
/// OCI image index media type.
pub const OCI_INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";
/// OCI image config media type.
pub const OCI_CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.image.config.v1+json";
/// Docker v2 image manifest media type.
pub const DOCKER_MANIFEST_MEDIA_TYPE: &str = "application/vnd.docker.distribution.manifest.v2+json";
/// Docker v2 image config media type.
pub const DOCKER_CONFIG_MEDIA_TYPE: &str = "application/vnd.docker.container.image.v1+json";
/// OCI annotation carrying the declared base image digest.
pub const BASE_DIGEST_ANNOTATION: &str = "org.opencontainers.image.base.digest";
/// OCI annotation carrying the declared base image reference.
pub const BASE_NAME_ANNOTATION: &str = "org.opencontainers.image.base.name";
/// How many times the builder attempts its build-context fetch. A kata Pod is `Running` before
/// its guest network is, so the first connect can be refused outright (measured live 2026-12-25
/// on the deployed build, and the same race the runner solves in `src/runner/exec.rs`).
pub const BUILDER_FETCH_ATTEMPTS: u32 = 6;
/// The first wait between builder fetch attempts; each later wait doubles.
pub const BUILDER_FETCH_BACKOFF: Duration = Duration::from_millis(500);

/// Arguments for `rootlesskit` when the builder starts rootless `BuildKit` (U31).
///
/// The kata guest carries neither `/dev/net/tun` nor an `ip` binary, so rootlesskit's
/// `slirp4netns` network driver cannot create its tap (`nsenter: failed to execute ip`); the
/// Pod's own network namespace, bounded by the `coding-dev` `NetworkPolicy`, is used instead.
/// `buildkitd` v0.35.2 accepts `--addr` and `--root` but no `--state` flag.
#[must_use]
pub fn rootlesskit_buildkit_args(addr: &str, root: &str) -> Vec<String> {
    vec![
        "--copy-up=/etc".to_owned(),
        "--copy-up=/run".to_owned(),
        "--net=host".to_owned(),
        "/usr/local/bin/buildkitd".to_owned(),
        "--addr".to_owned(),
        addr.to_owned(),
        "--root".to_owned(),
        root.to_owned(),
        "--oci-worker-no-process-sandbox".to_owned(),
    ]
}

/// Arguments for a direct `buildkitd` launch when no `rootlesskit` exists (unit tests only).
#[must_use]
pub fn rootless_buildkitd_args(addr: &str, root: &str) -> Vec<String> {
    vec![
        "--rootless".to_owned(),
        "--addr".to_owned(),
        addr.to_owned(),
        "--root".to_owned(),
        root.to_owned(),
    ]
}

/// `buildctl --output` specification for the builder's OCI layout archive (U33).
///
/// `BuildKit` v0.35.2 parses the `oci` exporter attributes as `key=value` pairs; the bare `tar`
/// attribute the builder passed before failed with `error: invalid value tar`. The exporter
/// already writes a tar archive when `dest` is set.
#[must_use]
pub fn oci_output_spec(dest: &std::path::Path) -> String {
    format!("type=oci,dest={}", dest.display())
}

/// One failed build-context fetch attempt: what happened and whether another attempt can help.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchAttemptError {
    /// Bounded description of the failure (no token or URL credentials).
    pub message: String,
    /// `true` for transport failures, read failures, 5xx and 429; `false` for other responses.
    pub retryable: bool,
}

/// Attempt the builder's build-context fetch until it succeeds or fails non-retryably: at most
/// `attempts` attempts, `backoff` doubling between attempts, never sleeping past `deadline`.
/// The error text names how many attempts were made.
///
/// # Errors
///
/// The last attempt's message with the attempt count when no attempt succeeds.
pub async fn fetch_build_context_with_retry<T, F, Fut>(
    attempts: u32,
    backoff: Duration,
    deadline: tokio::time::Instant,
    mut attempt: F,
) -> Result<T, String>
where
    F: FnMut(u32) -> Fut,
    Fut: std::future::Future<Output = Result<T, FetchAttemptError>>,
{
    let attempts = attempts.max(1);
    let mut made = 0u32;
    let mut wait = backoff;
    loop {
        made += 1;
        match attempt(made).await {
            Ok(value) => return Ok(value),
            Err(error) if error.retryable && made < attempts => {
                if tokio::time::Instant::now() + wait >= deadline {
                    return Err(format!("{} (after {made} attempts)", error.message));
                }
                tokio::time::sleep(wait).await;
                wait = wait.saturating_mul(2);
            }
            Err(error) => return Err(format!("{} (after {made} attempts)", error.message)),
        }
    }
}

const MANIFEST_ACCEPT: &str = "application/vnd.oci.image.manifest.v1+json, \
    application/vnd.oci.image.index.v1+json, \
    application/vnd.docker.distribution.manifest.v2+json, \
    application/vnd.docker.distribution.manifest.list.v2+json";

/// One bounded Containerfile build request for a workspace revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildRequest {
    /// Content hash of the base image, Containerfile, context and args.
    pub content_hash: String,
    /// Digest-pinned base image reference.
    pub base_image: String,
    /// Workspace-relative Containerfile path.
    pub containerfile: String,
    /// Workspace-relative build context directory (`"."` for the root).
    pub context: String,
    /// Build arguments.
    pub args: Vec<crate::dev_env::BuildArg>,
}

/// The tracked state of one content-addressed build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildStatus {
    /// A builder job was enqueued and has not been claimed yet.
    Pending {
        /// The builder job id.
        job_id: String,
    },
    /// A worker claimed the builder job and the builder Pod is running.
    Building {
        /// The builder job id.
        job_id: String,
    },
    /// The image is pushed and pullable at `image`.
    Completed {
        /// Pullable digest-pinned image reference.
        image: String,
        /// Manifest digest (`sha256:<64 hex>`).
        image_digest: String,
    },
    /// The build failed; the message is the typed reason.
    Failed {
        /// Why the build failed.
        error: String,
    },
}

impl BuildStatus {
    /// Stable wire spelling for the build state.
    #[must_use]
    pub fn state(&self) -> &'static str {
        match self {
            Self::Pending { .. } => "pending",
            Self::Building { .. } => "building",
            Self::Completed { .. } => "completed",
            Self::Failed { .. } => "failed",
        }
    }
}

/// Why an OCI archive was refused or could not be produced.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BuildError {
    /// The archive breaks a structural or digest rule.
    #[error("{0}")]
    Invalid(String),
    /// The archive or one blob exceeds a size/layer/entry cap.
    #[error("{0}")]
    TooLarge(String),
    /// Reading or writing the tar layout failed.
    #[error("{0}")]
    Io(String),
}

fn invalid(message: impl Into<String>) -> BuildError {
    BuildError::Invalid(message.into())
}

/// One OCI blob (config or layer) with its bytes.
#[derive(Debug, Clone)]
pub struct OciBlob {
    /// Media type declared by the manifest descriptor.
    pub media_type: String,
    /// Content digest (`sha256:<64 hex>`).
    pub digest: String,
    /// Exact byte size.
    pub size: u64,
    /// Blob bytes.
    pub data: Vec<u8>,
}

/// A validated OCI image layout archive.
#[derive(Debug, Clone)]
pub struct OciImage {
    /// Parsed manifest JSON.
    pub manifest: Value,
    /// Exact manifest bytes whose digest is [`Self::manifest_digest`].
    pub manifest_bytes: Vec<u8>,
    /// Manifest digest (`sha256:<64 hex>`).
    pub manifest_digest: String,
    /// Manifest media type.
    pub manifest_media_type: String,
    /// Parsed image config JSON.
    pub config: Value,
    /// Exact config bytes.
    pub config_bytes: Vec<u8>,
    /// Layer descriptors and bytes in manifest order.
    pub layers: Vec<OciBlob>,
    /// Every blob a registry push needs (config plus layers).
    pub blobs: Vec<OciBlob>,
}

/// Deployment registry configuration and service-held credential.
#[derive(Debug, Clone)]
pub struct RegistryPolicy {
    /// Registry base URL from [`REGISTRY_URL_ENV`].
    pub url: String,
    /// Service-held registry username, when configured.
    pub username: Option<String>,
    /// Service-held registry password, when configured.
    pub password: Option<String>,
    /// Optional PEM CA bundle for a self-signed registry.
    pub ca_pem: Option<Vec<u8>>,
}

impl RegistryPolicy {
    /// Read the registry URL, credential and optional CA path from the process environment.
    ///
    /// # Errors
    ///
    /// `dev_env_registry_unavailable` when `CODING_DEV_ENV_REGISTRY_CA_PATH` is set but cannot be
    /// read, or when the HTTP client cannot be built.
    pub fn from_env() -> Result<Self, AppError> {
        let url = non_empty_env(REGISTRY_URL_ENV).ok_or_else(|| {
            AppError::coded(
                StatusCode::SERVICE_UNAVAILABLE,
                "dev_env_registry_unavailable",
                format!("{REGISTRY_URL_ENV} is not set"),
            )
        })?;
        let username = non_empty_env(REGISTRY_USERNAME_ENV);
        let password = non_empty_env(REGISTRY_PASSWORD_ENV);
        let ca_pem = match non_empty_env(REGISTRY_CA_PATH_ENV) {
            Some(path) => Some(std::fs::read(&path).map_err(|error| {
                AppError::coded(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "dev_env_registry_unavailable",
                    format!("dev-env registry CA {path:?} could not be read: {error}"),
                )
            })?),
            None => None,
        };
        Ok(Self {
            url: url.trim_end_matches('/').to_owned(),
            username,
            password,
            ca_pem,
        })
    }

    /// The registry host (`host[:port]`) named by [`Self::url`].
    #[must_use]
    pub fn host(&self) -> String {
        host_from_url(&self.url)
    }

    /// The registry base URL without a trailing slash.
    #[must_use]
    pub fn base_url(&self) -> &str {
        self.url.trim_end_matches('/')
    }

    /// `Authorization: Basic …` header value when both credential parts are configured.
    #[must_use]
    pub fn auth_header(&self) -> Option<String> {
        let (username, password) = (self.username.as_deref()?, self.password.as_deref()?);
        let encoded = workspace::base64_encode(format!("{username}:{password}").as_bytes());
        Some(format!("Basic {encoded}"))
    }

    /// Build the HTTP client used for registry calls (connecting timeout, total timeout, CA).
    ///
    /// # Errors
    ///
    /// `dev_env_registry_unavailable` when the configured CA PEM or client builder is invalid.
    pub fn client(&self) -> Result<reqwest::Client, AppError> {
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(120));
        if let Some(pem) = &self.ca_pem {
            let certificate = reqwest::Certificate::from_pem(pem).map_err(|error| {
                AppError::coded(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "dev_env_registry_unavailable",
                    format!("dev-env registry CA is not a valid PEM certificate: {error}"),
                )
            })?;
            builder = builder.add_root_certificate(certificate);
        }
        builder.build().map_err(|error| {
            AppError::coded(
                StatusCode::SERVICE_UNAVAILABLE,
                "dev_env_registry_unavailable",
                format!("could not build the dev-env registry client: {error}"),
            )
        })
    }
}

/// Host (`host[:port]`) parsed from an `http(s)://` URL.
#[must_use]
pub fn host_from_url(url: &str) -> String {
    let trimmed = url.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = without_scheme.split('/').next().unwrap_or(without_scheme);
    authority.to_ascii_lowercase()
}

/// The configured deployment registry host, read without touching the filesystem.
#[must_use]
pub fn configured_registry_host() -> Option<String> {
    non_empty_env(REGISTRY_URL_ENV).map(|url| host_from_url(&url))
}

/// The tenant-scoped repository path for one content-addressed build.
#[must_use]
pub fn repository_for(tenant: &str, content_hash: &str) -> String {
    format!("{REGISTRY_PATH_PREFIX}/{tenant}/{content_hash}")
}

/// Digest-pinned image reference for a pushed build.
#[must_use]
pub fn image_reference(
    policy: &RegistryPolicy,
    tenant: &str,
    content_hash: &str,
    digest: &str,
) -> String {
    format!(
        "{}/{}@{digest}",
        policy.host(),
        repository_for(tenant, content_hash)
    )
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

// ─────────────────────────────────────────────────────────────────────────────
// Build context and build state (Postgres)
// ─────────────────────────────────────────────────────────────────────────────

/// Pack the bounded build context and Containerfile into a gzip tar for the builder Pod.
///
/// Layout: `Containerfile` carries the Containerfile bytes; every workspace file under `context`
/// sits under `context/<relative path>`. The archive obeys the shared source archive caps.
///
/// # Errors
///
/// `dev_env_invalid` naming `build.context` when the context is missing or cannot be packed.
pub fn pack_build_context(
    tree: &Tree,
    containerfile_path: &str,
    context: &str,
) -> Result<(Vec<u8>, usize), AppError> {
    let Some(containerfile) = tree.get(containerfile_path) else {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "dev_env_invalid",
            "dev_env field build.containerfile: Containerfile is not present in the workspace tree"
                .to_owned(),
        ));
    };
    let mut files = vec![PackFile {
        path: "Containerfile".to_owned(),
        data: containerfile.data.clone(),
        executable: false,
        symlink: false,
    }];
    let prefix = if context == "." {
        None
    } else {
        Some(format!("{context}/"))
    };
    for (path, file) in tree {
        let relative = match &prefix {
            Some(prefix) => match path.strip_prefix(prefix) {
                Some(rest) => rest.to_owned(),
                None => continue,
            },
            None => path.clone(),
        };
        if !path_under_root(path, context) && context != "." {
            continue;
        }
        files.push(PackFile {
            path: format!("context/{relative}"),
            data: file.data.clone(),
            executable: file.executable,
            symlink: file.symlink,
        });
    }
    let count = files.len();
    let blob = source_archive::pack(&files).map_err(|error| {
        AppError::coded(
            StatusCode::BAD_REQUEST,
            "dev_env_invalid",
            format!("dev_env field build.context: {error}"),
        )
    })?;
    Ok((blob, count))
}

#[derive(Debug, sqlx::FromRow)]
struct BuildRow {
    state: String,
    image: Option<String>,
    image_digest: Option<String>,
    job_id: Option<String>,
    last_error: Option<String>,
    builds: i32,
    updated_at: i64,
}

#[derive(Debug, sqlx::FromRow)]
struct JobOutcomeRow {
    status: String,
    error: Option<Value>,
    result: Option<Value>,
}

fn build_row_status(tenant: &str, content_hash: &str, row: &BuildRow) -> BuildStatus {
    match row.state.as_str() {
        "completed" => match (row.image.as_deref(), row.image_digest.as_deref()) {
            (Some(image), Some(digest)) => BuildStatus::Completed {
                image: image.to_owned(),
                image_digest: digest.to_owned(),
            },
            _ => BuildStatus::Failed {
                error: "completed dev-env build has no image reference".to_owned(),
            },
        },
        "failed" => BuildStatus::Failed {
            error: row
                .last_error
                .clone()
                .unwrap_or_else(|| format!("dev-env build for {tenant}/{content_hash} failed")),
        },
        _ => {
            let job_id = row.job_id.clone().unwrap_or_default();
            if row.state == "building" {
                BuildStatus::Building { job_id }
            } else {
                BuildStatus::Pending { job_id }
            }
        }
    }
}

/// Read and reconcile one build row against its builder job's current state.
///
/// # Errors
///
/// Database failures.
pub async fn refresh_status(
    pool: &PgPool,
    tenant: &str,
    content_hash: &str,
) -> Result<Option<BuildStatus>, AppError> {
    Ok(refresh_status_with_builds(pool, tenant, content_hash)
        .await?
        .map(|snapshot| snapshot.status))
}

/// The status of one build row plus the retry accounting read from the same snapshot:
/// `builds` (enqueued attempts: 1 for the first build, 2 for the first retry, ...) and
/// `failed_at` (Unix seconds of the recorded failure, used for the retry cooldown).
struct BuildSnapshot {
    status: BuildStatus,
    builds: i32,
    failed_at: i64,
}

fn unix_now_seconds() -> i64 {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    i64::try_from(seconds).unwrap_or(i64::MAX)
}

/// Read and reconcile one build row, also returning its `builds` attempt counter and failure
/// timestamp from the same row snapshot.
async fn refresh_status_with_builds(
    pool: &PgPool,
    tenant: &str,
    content_hash: &str,
) -> Result<Option<BuildSnapshot>, AppError> {
    let row: Option<BuildRow> = sqlx::query_as(
        r"
        SELECT state, image, image_digest, job_id::text AS job_id, last_error, builds,
               EXTRACT(EPOCH FROM updated_at)::bigint AS updated_at
        FROM dev_env_image_builds
        WHERE tenant_id = $1 AND content_hash = $2
        ",
    )
    .bind(tenant)
    .bind(content_hash)
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let builds = row.builds;
    let failed_at = row.updated_at;
    let snapshot = |status: BuildStatus, failed_at: i64| BuildSnapshot {
        status,
        builds,
        failed_at,
    };
    if row.state == "completed" || row.state == "failed" {
        return Ok(Some(snapshot(
            build_row_status(tenant, content_hash, &row),
            failed_at,
        )));
    }
    let Some(job_id) = row.job_id.as_deref().filter(|id| !id.is_empty()) else {
        return Ok(Some(snapshot(
            build_row_status(tenant, content_hash, &row),
            failed_at,
        )));
    };
    let job: Option<JobOutcomeRow> = sqlx::query_as(
        r"
        SELECT status, error, result FROM jobs
        WHERE id = $2::uuid AND tenant_id = $1 AND kind = 'dev_env_build'
        ",
    )
    .bind(tenant)
    .bind(job_id)
    .fetch_optional(pool)
    .await?;
    let Some(job) = job else {
        let message = "builder job record is missing".to_owned();
        mark_job_failed(pool, tenant, job_id, &message).await?;
        return Ok(Some(snapshot(
            BuildStatus::Failed { error: message },
            unix_now_seconds(),
        )));
    };
    match job.status.as_str() {
        "queued" => Ok(Some(snapshot(
            BuildStatus::Pending {
                job_id: job_id.to_owned(),
            },
            failed_at,
        ))),
        "running" => {
            if row.state != "building" {
                sqlx::query(
                    "UPDATE dev_env_image_builds SET state = 'building', updated_at = now() \
                     WHERE tenant_id = $1 AND content_hash = $2 AND state IN ('pending', 'building')",
                )
                .bind(tenant)
                .bind(content_hash)
                .execute(pool)
                .await?;
            }
            Ok(Some(snapshot(
                BuildStatus::Building {
                    job_id: job_id.to_owned(),
                },
                failed_at,
            )))
        }
        "succeeded" => {
            let message = "builder job finished without an accepted archive".to_owned();
            mark_job_failed(pool, tenant, job_id, &message).await?;
            Ok(Some(snapshot(
                BuildStatus::Failed { error: message },
                unix_now_seconds(),
            )))
        }
        status => {
            let message = job_failure_message(&job, status);
            mark_job_failed(pool, tenant, job_id, &message).await?;
            Ok(Some(snapshot(
                BuildStatus::Failed { error: message },
                unix_now_seconds(),
            )))
        }
    }
}

fn job_failure_message(job: &JobOutcomeRow, status: &str) -> String {
    if let Some(message) = job
        .error
        .as_ref()
        .and_then(|error| error.get("message"))
        .and_then(Value::as_str)
        .filter(|message| !message.trim().is_empty())
    {
        return message.to_owned();
    }
    if let Some(summary) = job
        .result
        .as_ref()
        .and_then(|result| result.get("summary"))
        .and_then(Value::as_str)
        .filter(|summary| !summary.trim().is_empty())
    {
        return summary.to_owned();
    }
    format!("builder job ended {status}")
}

async fn touch_last_used(pool: &PgPool, tenant: &str, content_hash: &str) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE dev_env_image_builds SET last_used_at = now() \
         WHERE tenant_id = $1 AND content_hash = $2",
    )
    .bind(tenant)
    .bind(content_hash)
    .execute(pool)
    .await?;
    Ok(())
}

/// Mark the build belonging to `job_id` failed unless it already completed.
///
/// # Errors
///
/// Database failures.
pub async fn mark_job_failed(
    pool: &PgPool,
    tenant: &str,
    job_id: &str,
    message: &str,
) -> Result<(), AppError> {
    let truncated: String = message.chars().take(2000).collect();
    sqlx::query(
        r"
        UPDATE dev_env_image_builds
        SET state = 'failed', last_error = $3, updated_at = now()
        WHERE tenant_id = $1 AND job_id = $2::uuid AND state <> 'completed'
        ",
    )
    .bind(tenant)
    .bind(job_id)
    .bind(&truncated)
    .execute(pool)
    .await?;
    Ok(())
}

/// A builder job succeeded but no accepted archive was uploaded for it.
///
/// # Errors
///
/// Database failures.
pub async fn mark_job_succeeded_without_archive(
    pool: &PgPool,
    tenant: &str,
    job_id: &str,
) -> Result<(), AppError> {
    mark_job_failed(
        pool,
        tenant,
        job_id,
        "builder job succeeded without an accepted archive",
    )
    .await
}

/// A packed bounded build context ready to become a capability-token source.
#[derive(Debug, Clone)]
pub struct PackedBuildContext {
    /// Gzip tar bytes produced by [`pack_build_context`].
    pub blob: Vec<u8>,
    /// Number of entries packed (regular files and safe symlinks).
    pub files: usize,
}

/// Pack the bounded build context for one resolved build request.
///
/// # Errors
///
/// `dev_env_invalid` naming `build.context` when the context cannot be packed.
pub fn pack_context_for_request(
    tree: &Tree,
    request: &BuildRequest,
) -> Result<PackedBuildContext, AppError> {
    let (blob, files) = pack_build_context(tree, &request.containerfile, &request.context)?;
    Ok(PackedBuildContext { blob, files })
}

/// Ensure a build is enqueued for a request, packing its context from `tree` when needed.
///
/// # Errors
///
/// Database, job-creation and context-packing failures.
pub async fn ensure_build(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    tree: &Tree,
    request: &BuildRequest,
    retry: bool,
) -> Result<BuildStatus, AppError> {
    let context = pack_context_for_request(tree, request)?;
    ensure_build_with_context(pool, tenant, workspace_id, request, &context, retry).await
}

/// Automatic retries of a failed dev-env image build stop after this many failed attempts per
/// `(tenant_id, content_hash)`; a caller may still bypass the cap with `retry = true`.
pub const DEV_ENV_BUILD_MAX_ATTEMPTS: i32 = 3;

/// Wait after the first failed attempt before the next automatic retry; doubles per failed
/// attempt.
pub const DEV_ENV_BUILD_RETRY_COOLDOWN_BASE_SECONDS: i64 = 30;

/// Upper bound on the automatic retry cooldown.
pub const DEV_ENV_BUILD_RETRY_COOLDOWN_MAX_SECONDS: i64 = 600;

/// Seconds to wait after the `attempts`-th failed attempt before the next automatic retry:
/// `30 s * 2^(attempts - 1)`, capped at 10 minutes.
fn retry_cooldown_seconds(attempts: i32) -> i64 {
    let exponent = u32::try_from(attempts.saturating_sub(1))
        .unwrap_or(0)
        .min(16);
    DEV_ENV_BUILD_RETRY_COOLDOWN_BASE_SECONDS
        .saturating_mul(1_i64 << exponent)
        .min(DEV_ENV_BUILD_RETRY_COOLDOWN_MAX_SECONDS)
}

/// The builder job idempotency key for one attempt of a content-addressed build.
///
/// Attempt 1 keeps the historical `dev-env-build:<content_hash>` key unchanged. Every retry
/// carries its attempt number so it cannot collide with an earlier attempt's job (the `jobs`
/// idempotency lookup counts `queued`, `running` and `succeeded` jobs: a builder job that ended
/// `succeeded` without an accepted archive is still visible to the lookup and reusing its key
/// would return it and replay the failure).
fn builder_attempt_key(content_hash: &str, attempt: i32) -> String {
    if attempt <= 1 {
        format!("dev-env-build:{content_hash}")
    } else {
        format!("dev-env-build:{content_hash}#{attempt}")
    }
}

/// Ensure a build is enqueued or return its current completed/pending/building/failed state.
///
/// A completed row is reused without creating a job (cache hit). A failed row is not a terminal
/// cache entry: it is retried as a fresh attempt (new builder job, row back to `pending`, error
/// cleared, `builds` incremented), as is a pending/building row with no live builder job.
/// Automatic retries of a failed row are throttled: no automatic retry once `builds` reaches
/// [`DEV_ENV_BUILD_MAX_ATTEMPTS`], and none inside the per-attempt cooldown
/// ([`retry_cooldown_seconds`]) — the cached `Failed` status is returned in both cases. `retry`
/// (an explicit caller retry) bypasses the cap and the cooldown for exactly one fresh attempt.
/// A pending/building row with a live builder job is returned as-is, and concurrent callers for
/// the same attempt share one builder job via the attempt-keyed idempotency key. The bounded
/// build context rides the ordinary capability-token source transport.
///
/// # Errors
///
/// Database, job-creation and context-packing failures.
#[allow(clippy::too_many_lines)] // reason: one linear cache-or-enqueue state machine.
pub async fn ensure_build_with_context(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    request: &BuildRequest,
    context: &PackedBuildContext,
    retry: bool,
) -> Result<BuildStatus, AppError> {
    let mut attempt: i32 = 1;
    if let Some(snapshot) = refresh_status_with_builds(pool, tenant, &request.content_hash).await? {
        match &snapshot.status {
            BuildStatus::Completed { .. } => {
                touch_last_used(pool, tenant, &request.content_hash).await?;
                return Ok(snapshot.status);
            }
            BuildStatus::Pending { job_id } | BuildStatus::Building { job_id }
                if !job_id.is_empty() =>
            {
                return Ok(snapshot.status);
            }
            BuildStatus::Failed { .. } => {
                let capped = snapshot.builds >= DEV_ENV_BUILD_MAX_ATTEMPTS;
                let cooling = unix_now_seconds().saturating_sub(snapshot.failed_at)
                    < retry_cooldown_seconds(snapshot.builds);
                if !retry && (capped || cooling) {
                    return Ok(snapshot.status);
                }
                attempt = snapshot.builds.saturating_add(1);
            }
            BuildStatus::Pending { .. } | BuildStatus::Building { .. } => {
                attempt = snapshot.builds.saturating_add(1);
            }
        }
    }

    let blob = &context.blob;
    let sha256 = source_archive::sha256_hex(blob);
    let bytes = i64::try_from(blob.len()).unwrap_or(i64::MAX);
    let files = i32::try_from(context.files).unwrap_or(i32::MAX);
    let source_id = store::create_source(pool, tenant, &sha256, bytes, files, blob).await?;
    let spec = DevEnvBuildSpec {
        content_hash: request.content_hash.clone(),
        base_image: request.base_image.clone(),
        containerfile: request.containerfile.clone(),
        context: request.context.clone(),
        args: request.args.clone(),
    };
    let spec_value = serde_json::to_value(&spec).map_err(|error| {
        AppError::Unavailable(format!(
            "dev-env build spec could not be serialised: {error}"
        ))
    })?;
    let input = json!({
        "source": {"kind": "upload", "id": source_id},
        "dev_env_build": spec_value,
    });
    // Attempt 1 keeps the input-based request hash of the original build path. A retry derives
    // its request hash from the content hash alone: the content hash identifies the build (base
    // image, Containerfile, context and args), and each concurrent caller for the same attempt
    // creates its own source row, so hashing the input would turn the idempotent replay into an
    // `idempotency_conflict` instead of returning the one shared retry job.
    let request_hash = if attempt <= 1 {
        sha256_hex(
            format!(
                "{}\n{}\n{}",
                JobKind::DevEnvBuild.as_str(),
                input,
                DEV_ENV_BUILD_TIMEOUT_SECONDS
            )
            .as_bytes(),
        )
    } else {
        sha256_hex(
            format!(
                "{}\n{}\n{}",
                JobKind::DevEnvBuild.as_str(),
                request.content_hash,
                DEV_ENV_BUILD_TIMEOUT_SECONDS
            )
            .as_bytes(),
        )
    };
    let idempotency_key = builder_attempt_key(&request.content_hash, attempt);
    let job = store::create_job(
        pool,
        tenant,
        JobKind::DevEnvBuild,
        Some(workspace_id),
        &input,
        Some(&idempotency_key),
        DEV_ENV_BUILD_TIMEOUT_SECONDS,
        &request_hash,
    )
    .await?;
    // Compare-and-set from the row state this call read: the transition is applied only while
    // the row is still at the older attempt (`builds < EXCLUDED.builds`) and not completed. A
    // stale caller therefore cannot overwrite a newer attempt's job or a completed build; the
    // retry also clears the legacy `image`/`image_digest` columns left by an earlier build.
    let updated: Option<(String,)> = sqlx::query_as(
        r"
        INSERT INTO dev_env_image_builds
            (tenant_id, content_hash, image_digest, base_image, containerfile, builds,
             state, job_id, updated_at)
        VALUES ($1, $2, NULL, $3, $4, $5, 'pending', $6::uuid, now())
        ON CONFLICT (tenant_id, content_hash) DO UPDATE SET
            base_image = EXCLUDED.base_image,
            containerfile = EXCLUDED.containerfile,
            image = NULL,
            image_digest = NULL,
            state = 'pending',
            job_id = EXCLUDED.job_id,
            builds = EXCLUDED.builds,
            last_error = NULL,
            updated_at = now()
        WHERE dev_env_image_builds.state <> 'completed'
          AND dev_env_image_builds.builds < EXCLUDED.builds
        RETURNING state
        ",
    )
    .bind(tenant)
    .bind(&request.content_hash)
    .bind(&request.base_image)
    .bind(&request.containerfile)
    .bind(attempt)
    .bind(&job.id)
    .fetch_optional(pool)
    .await?;
    if updated.is_some() {
        return Ok(BuildStatus::Pending { job_id: job.id });
    }
    // The row moved on while this call was creating its attempt: report the row's current
    // state instead of our job. Cancel our job unless the row already points at it (a
    // concurrent caller for the same attempt shares it via the idempotency key).
    if let Some(status) = refresh_status(pool, tenant, &request.content_hash).await? {
        let current_job = match &status {
            BuildStatus::Pending { job_id } | BuildStatus::Building { job_id } => {
                Some(job_id.as_str())
            }
            BuildStatus::Completed { .. } | BuildStatus::Failed { .. } => None,
        };
        if current_job != Some(job.id.as_str()) {
            let _ = store::cancel_job(pool, tenant, &job.id).await;
        }
        if matches!(status, BuildStatus::Completed { .. }) {
            touch_last_used(pool, tenant, &request.content_hash).await?;
        }
        return Ok(status);
    }
    Ok(BuildStatus::Pending { job_id: job.id })
}

/// Record a completed, pushed build row keyed by `(tenant_id, content_hash)`.
///
/// # Errors
///
/// Database failures.
pub async fn record_completed(
    pool: &PgPool,
    tenant: &str,
    content_hash: &str,
    base_image: &str,
    containerfile: &str,
    image: &str,
    image_digest: &str,
) -> Result<(), AppError> {
    sqlx::query(
        r"
        INSERT INTO dev_env_image_builds
            (tenant_id, content_hash, image_digest, base_image, containerfile, builds,
             image, state, last_error, updated_at, last_used_at)
        VALUES ($1, $2, $3, $4, $5, 1, $6, 'completed', NULL, now(), now())
        ON CONFLICT (tenant_id, content_hash) DO UPDATE SET
            image_digest = EXCLUDED.image_digest,
            base_image = EXCLUDED.base_image,
            containerfile = EXCLUDED.containerfile,
            image = EXCLUDED.image,
            state = 'completed',
            last_error = NULL,
            updated_at = now(),
            last_used_at = now()
        ",
    )
    .bind(tenant)
    .bind(content_hash)
    .bind(image_digest)
    .bind(base_image)
    .bind(containerfile)
    .bind(image)
    .execute(pool)
    .await?;
    Ok(())
}

/// Apply a build state onto a resolved spec (image, digest and build state fields).
pub fn apply_status(spec: &mut crate::dev_env::DevEnvSpec, status: &BuildStatus) {
    if let Some(build) = spec.build.as_mut() {
        build.state = Some(status.state().to_owned());
        build.job_id = match status {
            BuildStatus::Pending { job_id } | BuildStatus::Building { job_id }
                if !job_id.is_empty() =>
            {
                Some(job_id.clone())
            }
            _ => None,
        };
        build.error = match status {
            BuildStatus::Failed { error } => Some(error.clone()),
            _ => None,
        };
    }
    match status {
        BuildStatus::Completed {
            image,
            image_digest,
        } => {
            spec.image = Some(image.clone());
            spec.image_digest = Some(image_digest.clone());
        }
        BuildStatus::Pending { .. } | BuildStatus::Building { .. } | BuildStatus::Failed { .. } => {
            spec.image = None;
            spec.image_digest = None;
        }
    }
}

/// Load the `dev_env_build` spec of one builder job (token-scoped transport).
///
/// # Errors
///
/// `dev_env_build_invalid` when the job input cannot be decoded, and database failures.
pub async fn build_job_spec(
    pool: &PgPool,
    tenant: &str,
    job_id: &str,
) -> Result<Option<DevEnvBuildSpec>, AppError> {
    let row: Option<(Value,)> = sqlx::query_as(
        r"
        SELECT input FROM jobs
        WHERE id = $2::uuid AND tenant_id = $1 AND kind = 'dev_env_build'
        ",
    )
    .bind(tenant)
    .bind(job_id)
    .fetch_optional(pool)
    .await?;
    let Some((input,)) = row else {
        return Ok(None);
    };
    let value = input.get("dev_env_build").cloned().ok_or_else(|| {
        AppError::coded(
            StatusCode::BAD_REQUEST,
            "dev_env_build_invalid",
            "builder job has no dev_env_build spec".to_owned(),
        )
    })?;
    let spec: DevEnvBuildSpec = serde_json::from_value(value).map_err(|error| {
        AppError::coded(
            StatusCode::BAD_REQUEST,
            "dev_env_build_invalid",
            format!("builder job dev_env_build spec is invalid: {error}"),
        )
    })?;
    Ok(Some(spec))
}

/// Update one workspace dev-env row so its spec and image columns carry the completed build.
///
/// # Errors
///
/// Database failures.
pub async fn store_completed_spec(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    spec: &crate::dev_env::DevEnvSpec,
) -> Result<(), AppError> {
    let spec_json = serde_json::to_value(spec).map_err(|error| {
        AppError::Unavailable(format!("dev-env spec could not be serialised: {error}"))
    })?;
    sqlx::query(
        r"
        UPDATE workspace_dev_envs
        SET spec = $3::jsonb, image = $4, image_digest = $5, updated_at = now()
        WHERE tenant_id = $1 AND workspace_id = $2::uuid
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(spec_json)
    .bind(spec.image.as_deref())
    .bind(spec.image_digest.as_deref())
    .execute(pool)
    .await?;
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// OCI archive validation / finalisation
// ─────────────────────────────────────────────────────────────────────────────

/// Normalise a digest string to `sha256:<64 lowercase hex>`.
fn parse_digest(value: &str) -> Option<String> {
    let hex = value.strip_prefix("sha256:")?;
    let ok = hex.len() == 64
        && hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    ok.then(|| format!("sha256:{hex}"))
}

fn safe_layout_path(raw: &str) -> Option<String> {
    let mut path = raw;
    while let Some(rest) = path.strip_prefix("./") {
        path = rest;
    }
    if path.is_empty() || path.starts_with('/') || path.contains('\\') || path.contains('\0') {
        return None;
    }
    for component in path.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return None;
        }
    }
    Some(path.to_owned())
}

fn blob_hex(path: &str) -> Option<&str> {
    let hex = path.strip_prefix("blobs/sha256/")?;
    let ok = hex.len() == 64
        && hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    ok.then_some(hex)
}

fn allowed_layout_path(path: &str) -> bool {
    path == "oci-layout" || path == "index.json" || blob_hex(path).is_some()
}

/// Read an OCI layout tar into a path→bytes map, enforcing safe paths and size caps.
fn read_layout_tar(bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, BuildError> {
    if bytes.len() > MAX_OCI_ARCHIVE_BYTES {
        return Err(BuildError::TooLarge(format!(
            "OCI archive is {} bytes, over the {MAX_OCI_ARCHIVE_BYTES}-byte cap",
            bytes.len()
        )));
    }
    let mut archive = tar::Archive::new(Cursor::new(bytes));
    let entries = archive
        .entries()
        .map_err(|error| BuildError::Io(format!("cannot read OCI archive: {error}")))?;
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut entry_count = 0usize;
    let mut total_bytes = 0usize;
    for entry in entries {
        let entry =
            entry.map_err(|error| BuildError::Io(format!("malformed tar entry: {error}")))?;
        entry_count += 1;
        if entry_count > MAX_OCI_ENTRIES {
            return Err(BuildError::TooLarge(format!(
                "OCI archive carries more than {MAX_OCI_ENTRIES} entries"
            )));
        }
        let raw_path = entry
            .path()
            .map_err(|error| BuildError::Invalid(format!("invalid tar entry path: {error}")))?
            .to_string_lossy()
            .into_owned();
        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() {
            let Some(dir) = safe_layout_path(raw_path.trim_end_matches('/')) else {
                return Err(BuildError::Invalid(format!(
                    "OCI archive entry {raw_path:?} is not a safe relative path"
                )));
            };
            if dir != "blobs" && dir != "blobs/sha256" {
                return Err(BuildError::Invalid(format!(
                    "OCI archive entry {raw_path:?} is outside the OCI layout"
                )));
            }
            continue;
        }
        let Some(path) = safe_layout_path(&raw_path) else {
            return Err(BuildError::Invalid(format!(
                "OCI archive entry {raw_path:?} is not a safe relative path"
            )));
        };
        if !entry_type.is_file() {
            return Err(BuildError::Invalid(format!(
                "OCI archive entry {path:?} is not a regular file"
            )));
        }
        if !allowed_layout_path(&path) {
            return Err(BuildError::Invalid(format!(
                "OCI archive entry {path:?} is outside the OCI layout"
            )));
        }
        let size = entry
            .header()
            .size()
            .map_err(|error| BuildError::Invalid(format!("entry {path:?} has no size: {error}")))?;
        let size_usize = usize::try_from(size).map_err(|_| {
            BuildError::TooLarge(format!("OCI archive entry {path:?} is too large"))
        })?;
        if size_usize > MAX_OCI_BLOB_BYTES {
            return Err(BuildError::TooLarge(format!(
                "OCI archive entry {path:?} is {size_usize} bytes, over the {MAX_OCI_BLOB_BYTES}-byte blob cap"
            )));
        }
        total_bytes = total_bytes.saturating_add(size_usize);
        if total_bytes > MAX_OCI_ARCHIVE_BYTES {
            return Err(BuildError::TooLarge(format!(
                "OCI archive entries total {total_bytes} bytes, over the {MAX_OCI_ARCHIVE_BYTES}-byte cap"
            )));
        }
        let mut data = Vec::with_capacity(size_usize.min(1024 * 1024));
        let limit = u64::try_from(MAX_OCI_BLOB_BYTES + 1).unwrap_or(u64::MAX);
        entry
            .take(limit)
            .read_to_end(&mut data)
            .map_err(|error| BuildError::Io(format!("cannot read {path:?}: {error}")))?;
        if u64::try_from(data.len()).unwrap_or(u64::MAX) != size {
            return Err(BuildError::Invalid(format!(
                "OCI archive entry {path:?} is truncated"
            )));
        }
        if files.insert(path.clone(), data).is_some() {
            return Err(BuildError::Invalid(format!(
                "OCI archive repeats entry {path:?}"
            )));
        }
    }
    Ok(files)
}

fn manifest_media_type_ok(media_type: &str) -> bool {
    matches!(
        media_type,
        OCI_MANIFEST_MEDIA_TYPE | DOCKER_MANIFEST_MEDIA_TYPE
    )
}

fn config_media_type_ok(media_type: &str) -> bool {
    matches!(media_type, OCI_CONFIG_MEDIA_TYPE | DOCKER_CONFIG_MEDIA_TYPE)
}

fn layer_media_type_ok(media_type: &str) -> bool {
    media_type.starts_with("application/vnd.oci.image.layer.v1.tar")
        || media_type.starts_with("application/vnd.oci.image.layer.nondistributable.v1.tar")
        || media_type.starts_with("application/vnd.docker.image.rootfs.diff.tar")
}

fn descriptor_blob(
    files: &BTreeMap<String, Vec<u8>>,
    descriptor: &Value,
    label: &str,
) -> Result<OciBlob, BuildError> {
    let digest = descriptor
        .get("digest")
        .and_then(Value::as_str)
        .ok_or_else(|| BuildError::Invalid(format!("{label} descriptor has no digest")))?;
    let digest = parse_digest(digest)
        .ok_or_else(|| BuildError::Invalid(format!("{label} digest must be sha256:<64 hex>")))?;
    let hex = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| BuildError::Invalid(format!("{label} digest must be sha256")))?;
    let size = descriptor
        .get("size")
        .and_then(Value::as_u64)
        .ok_or_else(|| BuildError::Invalid(format!("{label} descriptor has no size")))?;
    let media_type = descriptor
        .get("mediaType")
        .and_then(Value::as_str)
        .ok_or_else(|| BuildError::Invalid(format!("{label} descriptor has no mediaType")))?;
    let blob_path = format!("blobs/sha256/{hex}");
    let data = files
        .get(&blob_path)
        .ok_or_else(|| BuildError::Invalid(format!("{label} blob {digest} is missing")))?;
    if u64::try_from(data.len()).unwrap_or(u64::MAX) != size {
        return Err(BuildError::Invalid(format!(
            "{label} blob {digest} is {} bytes, descriptor says {size}",
            data.len()
        )));
    }
    if sha256_hex(data) != hex {
        return Err(BuildError::Invalid(format!(
            "{label} blob content does not match digest {digest}"
        )));
    }
    if data.len() > MAX_OCI_BLOB_BYTES {
        return Err(BuildError::TooLarge(format!(
            "{label} blob is {} bytes, over the {MAX_OCI_BLOB_BYTES}-byte cap",
            data.len()
        )));
    }
    Ok(OciBlob {
        media_type: media_type.to_owned(),
        digest,
        size,
        data: data.clone(),
    })
}

/// Validate one uploaded OCI layout archive and parse its manifest, config and layers.
///
/// Enforces safe layout paths, digest/size/layer/entry caps, manifest/config/layer media types,
/// exact blob sizes and digests, and — when `expected_base_digest` is supplied — that the image
/// config or manifest annotations reference that declared base digest.
///
/// # Errors
///
/// `BuildError::Invalid` for structural/digest/base-reference violations and
/// `BuildError::TooLarge` for cap violations.
#[allow(clippy::too_many_lines)] // reason: one linear OCI layout validation sequence.
pub fn parse_oci_archive(
    bytes: &[u8],
    expected_base_digest: Option<&str>,
) -> Result<OciImage, BuildError> {
    let expected = expected_base_digest
        .map(|digest| {
            parse_digest(digest).ok_or_else(|| {
                BuildError::Invalid("declared base image digest must be sha256:<64 hex>".to_owned())
            })
        })
        .transpose()?;
    let files = read_layout_tar(bytes)?;
    let layout_bytes = files
        .get("oci-layout")
        .ok_or_else(|| invalid("OCI archive has no oci-layout"))?;
    let layout: Value = serde_json::from_slice(layout_bytes)
        .map_err(|error| invalid(format!("oci-layout is not JSON: {error}")))?;
    if layout.get("imageLayoutVersion").and_then(Value::as_str) != Some("1.0.0") {
        return Err(invalid("oci-layout imageLayoutVersion must be 1.0.0"));
    }
    let index_bytes = files
        .get("index.json")
        .ok_or_else(|| invalid("OCI archive has no index.json"))?;
    let index: Value = serde_json::from_slice(index_bytes)
        .map_err(|error| invalid(format!("index.json is not JSON: {error}")))?;
    let manifests = index
        .get("manifests")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("index.json has no manifests list"))?;
    let descriptor = manifests
        .iter()
        .find(|descriptor| {
            descriptor
                .get("mediaType")
                .and_then(Value::as_str)
                .is_some_and(manifest_media_type_ok)
        })
        .or_else(|| manifests.first())
        .ok_or_else(|| invalid("index.json carries no manifest descriptor"))?;
    let manifest_blob = descriptor_blob(&files, descriptor, "manifest")?;
    if !manifest_media_type_ok(&manifest_blob.media_type) {
        return Err(invalid(format!(
            "manifest mediaType {:?} is not an OCI or Docker v2 image manifest",
            manifest_blob.media_type
        )));
    }
    let manifest: Value = serde_json::from_slice(&manifest_blob.data)
        .map_err(|error| invalid(format!("manifest is not JSON: {error}")))?;
    if manifest.get("schemaVersion").and_then(Value::as_u64) != Some(2) {
        return Err(invalid("manifest schemaVersion must be 2"));
    }
    let config_descriptor = manifest
        .get("config")
        .ok_or_else(|| invalid("manifest has no config descriptor"))?;
    let config_blob = descriptor_blob(&files, config_descriptor, "config")?;
    if !config_media_type_ok(&config_blob.media_type) {
        return Err(invalid(format!(
            "config mediaType {:?} is not an OCI or Docker image config",
            config_blob.media_type
        )));
    }
    let config: Value = serde_json::from_slice(&config_blob.data)
        .map_err(|error| invalid(format!("image config is not JSON: {error}")))?;
    let layer_descriptors = manifest
        .get("layers")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("manifest has no layers list"))?;
    if layer_descriptors.len() > MAX_OCI_LAYERS {
        return Err(BuildError::TooLarge(format!(
            "image carries {} layers, over the {MAX_OCI_LAYERS}-layer cap",
            layer_descriptors.len()
        )));
    }
    let mut layers = Vec::with_capacity(layer_descriptors.len());
    for (position, layer_descriptor) in layer_descriptors.iter().enumerate() {
        let blob = descriptor_blob(&files, layer_descriptor, &format!("layer[{position}]"))?;
        if !layer_media_type_ok(&blob.media_type) {
            return Err(invalid(format!(
                "layer[{position}] mediaType {:?} is not an OCI/Docker layer",
                blob.media_type
            )));
        }
        layers.push(blob);
    }
    if let Some(expected) = expected.as_deref() {
        let annotation = manifest
            .get("annotations")
            .and_then(|annotations| annotations.get(BASE_DIGEST_ANNOTATION))
            .and_then(Value::as_str);
        let label = config
            .pointer("/config/Labels")
            .and_then(|labels| labels.get(BASE_DIGEST_ANNOTATION))
            .and_then(Value::as_str);
        let mut referenced = false;
        if let Some(value) = annotation {
            if value != expected {
                return Err(invalid(format!(
                    "manifest base digest {value:?} does not match the declared {expected}"
                )));
            }
            referenced = true;
        }
        if let Some(value) = label {
            if value != expected {
                return Err(invalid(format!(
                    "image config base digest {value:?} does not match the declared {expected}"
                )));
            }
            referenced = true;
        }
        if !referenced {
            return Err(invalid(
                "OCI archive config/layers do not reference the declared base digest",
            ));
        }
    }
    let manifest_bytes = manifest_blob.data.clone();
    let manifest_digest = manifest_blob.digest.clone();
    let manifest_media_type = manifest_blob.media_type.clone();
    let config_bytes = config_blob.data.clone();
    let mut blobs = Vec::with_capacity(1 + layers.len());
    blobs.push(config_blob);
    blobs.extend(layers.iter().cloned());
    Ok(OciImage {
        manifest,
        manifest_bytes,
        manifest_digest,
        manifest_media_type,
        config,
        config_bytes,
        layers,
        blobs,
    })
}

/// Inject the declared base image reference/digest into an OCI layout and repack it as a bounded
/// deterministic tar archive.
///
/// The builder image runs this after `BuildKit` writes the OCI layout: the manifest annotations and
/// the image config labels carry `org.opencontainers.image.base.digest`/`.name`, and the config,
/// manifest and index digests/sizes are recomputed before repacking.
///
/// # Errors
///
/// `BuildError::Invalid` when the input layout is malformed, and `BuildError::TooLarge` when a
/// cap is exceeded.
#[allow(clippy::too_many_lines)] // reason: one linear layout rewrite with recomputed digests.
pub fn finalize_oci_archive(
    raw: &[u8],
    base_image: &str,
    base_digest: &str,
) -> Result<Vec<u8>, BuildError> {
    let expected_digest = parse_digest(base_digest)
        .ok_or_else(|| invalid("declared base image digest must be sha256:<64 hex>"))?;
    let mut files = read_layout_tar(raw)?;
    let index_bytes = files
        .get("index.json")
        .cloned()
        .ok_or_else(|| invalid("OCI layout has no index.json"))?;
    let mut index: Value = serde_json::from_slice(&index_bytes)
        .map_err(|error| invalid(format!("index.json is not JSON: {error}")))?;
    let manifests = index
        .get_mut("manifests")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| invalid("index.json has no manifests list"))?;
    let position = manifests
        .iter()
        .position(|descriptor| {
            descriptor
                .get("mediaType")
                .and_then(Value::as_str)
                .is_some_and(manifest_media_type_ok)
        })
        .or(if manifests.is_empty() { None } else { Some(0) })
        .ok_or_else(|| invalid("index.json carries no manifest descriptor"))?;
    let old_manifest_descriptor = manifests[position].clone();
    let old_manifest_blob = descriptor_blob(&files, &old_manifest_descriptor, "manifest")?;
    let mut manifest: Value = serde_json::from_slice(&old_manifest_blob.data)
        .map_err(|error| invalid(format!("manifest is not JSON: {error}")))?;
    let old_config_descriptor = manifest
        .get("config")
        .cloned()
        .ok_or_else(|| invalid("manifest has no config descriptor"))?;
    let old_config_blob = descriptor_blob(&files, &old_config_descriptor, "config")?;
    let mut config: Value = serde_json::from_slice(&old_config_blob.data)
        .map_err(|error| invalid(format!("image config is not JSON: {error}")))?;

    let manifest_object = manifest
        .as_object_mut()
        .ok_or_else(|| invalid("manifest must be a JSON object"))?;
    let media_type = manifest_object
        .get("mediaType")
        .and_then(Value::as_str)
        .map_or_else(|| OCI_MANIFEST_MEDIA_TYPE.to_owned(), str::to_owned);
    manifest_object.insert("mediaType".to_owned(), Value::String(media_type.clone()));
    let annotations = manifest_object
        .entry("annotations")
        .or_insert_with(|| json!({}));
    let annotations = annotations
        .as_object_mut()
        .ok_or_else(|| invalid("manifest annotations must be an object"))?;
    annotations.insert(
        BASE_DIGEST_ANNOTATION.to_owned(),
        Value::String(expected_digest.clone()),
    );
    annotations.insert(
        BASE_NAME_ANNOTATION.to_owned(),
        Value::String(base_image.to_owned()),
    );

    let config_object = config
        .as_object_mut()
        .ok_or_else(|| invalid("image config must be a JSON object"))?;
    let inner_config = config_object.entry("config").or_insert_with(|| json!({}));
    let inner_config = inner_config
        .as_object_mut()
        .ok_or_else(|| invalid("image config.config must be an object"))?;
    let labels = inner_config.entry("Labels").or_insert_with(|| json!({}));
    let labels = labels
        .as_object_mut()
        .ok_or_else(|| invalid("image config Labels must be an object"))?;
    labels.insert(
        BASE_NAME_ANNOTATION.to_owned(),
        Value::String(base_image.to_owned()),
    );
    labels.insert(
        BASE_DIGEST_ANNOTATION.to_owned(),
        Value::String(expected_digest),
    );

    let config_bytes = serde_json::to_vec(&config)
        .map_err(|error| invalid(format!("image config could not be serialised: {error}")))?;
    let config_hex = sha256_hex(&config_bytes);
    let config_digest = format!("sha256:{config_hex}");
    let manifest_object = manifest
        .as_object_mut()
        .ok_or_else(|| invalid("manifest must be a JSON object"))?;
    let config_entry = manifest_object.entry("config").or_insert_with(|| json!({}));
    let config_entry = config_entry
        .as_object_mut()
        .ok_or_else(|| invalid("manifest config descriptor must be an object"))?;
    config_entry.insert("digest".to_owned(), Value::String(config_digest));
    config_entry.insert(
        "size".to_owned(),
        json!(u64::try_from(config_bytes.len()).unwrap_or(u64::MAX)),
    );
    let manifest_bytes = serde_json::to_vec(&manifest)
        .map_err(|error| invalid(format!("manifest could not be serialised: {error}")))?;
    let manifest_hex = sha256_hex(&manifest_bytes);
    let manifest_digest = format!("sha256:{manifest_hex}");
    let index_manifests = index
        .get_mut("manifests")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| invalid("index.json has no manifests list"))?;
    let descriptor = index_manifests
        .get_mut(position)
        .ok_or_else(|| invalid("index.json manifest descriptor vanished"))?;
    let descriptor_object = descriptor
        .as_object_mut()
        .ok_or_else(|| invalid("index.json manifest descriptor must be an object"))?;
    descriptor_object.insert("digest".to_owned(), Value::String(manifest_digest));
    descriptor_object.insert(
        "size".to_owned(),
        json!(u64::try_from(manifest_bytes.len()).unwrap_or(u64::MAX)),
    );
    descriptor_object.insert("mediaType".to_owned(), Value::String(media_type));

    let old_config_hex = old_config_blob
        .digest
        .strip_prefix("sha256:")
        .unwrap_or_default()
        .to_owned();
    let old_manifest_hex = old_manifest_blob
        .digest
        .strip_prefix("sha256:")
        .unwrap_or_default()
        .to_owned();
    files.remove(&format!("blobs/sha256/{old_config_hex}"));
    files.remove(&format!("blobs/sha256/{old_manifest_hex}"));
    files.insert(format!("blobs/sha256/{config_hex}"), config_bytes);
    files.insert(format!("blobs/sha256/{manifest_hex}"), manifest_bytes);
    let index_bytes = serde_json::to_vec(&index)
        .map_err(|error| invalid(format!("index.json could not be serialised: {error}")))?;
    files.insert("index.json".to_owned(), index_bytes);

    repack_layout(&files)
}

fn repack_layout(files: &BTreeMap<String, Vec<u8>>) -> Result<Vec<u8>, BuildError> {
    let layout = files
        .get("oci-layout")
        .ok_or_else(|| invalid("OCI layout has no oci-layout"))?
        .clone();
    let index = files
        .get("index.json")
        .ok_or_else(|| invalid("OCI layout has no index.json"))?
        .clone();
    let mut builder = tar::Builder::new(Vec::new());
    let mut entries: Vec<(&str, &[u8])> = vec![
        ("oci-layout", layout.as_slice()),
        ("index.json", index.as_slice()),
    ];
    let mut blob_paths: Vec<&String> = files
        .keys()
        .filter(|path| path.starts_with("blobs/"))
        .collect();
    blob_paths.sort();
    for path in blob_paths {
        if let Some(data) = files.get(path) {
            entries.push((path.as_str(), data.as_slice()));
        }
    }
    for (path, data) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(u64::try_from(data.len()).unwrap_or(u64::MAX));
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        builder
            .append_data(&mut header, path, data)
            .map_err(|error| BuildError::Io(format!("cannot pack {path:?}: {error}")))?;
    }
    let blob = builder
        .into_inner()
        .map_err(|error| BuildError::Io(format!("cannot finish the OCI archive: {error}")))?;
    if blob.len() > MAX_OCI_ARCHIVE_BYTES {
        return Err(BuildError::TooLarge(format!(
            "packed OCI archive is {} bytes, over the {MAX_OCI_ARCHIVE_BYTES}-byte cap",
            blob.len()
        )));
    }
    Ok(blob)
}

// ─────────────────────────────────────────────────────────────────────────────
// Registry v2 HTTP client (service-side push, tag resolution)
// ─────────────────────────────────────────────────────────────────────────────

fn registry_transport(action: &str, error: &reqwest::Error) -> AppError {
    AppError::coded_retryable(
        StatusCode::BAD_GATEWAY,
        "dev_env_registry_unavailable",
        format!("dev-env registry {action} failed: {error}"),
    )
}

fn registry_protocol(message: impl Into<String>) -> AppError {
    AppError::coded(
        StatusCode::BAD_GATEWAY,
        "dev_env_registry_error",
        message.into(),
    )
}

async fn response_summary(response: reqwest::Response) -> String {
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    let trimmed: String = body.chars().take(512).collect();
    format!("registry answered {status}: {trimmed}")
}

fn join_location(base: &str, location: &str) -> Result<reqwest::Url, AppError> {
    let raw = if location.starts_with("http://") || location.starts_with("https://") {
        location.to_owned()
    } else if location.starts_with('/') {
        format!("{base}{location}")
    } else {
        format!("{base}/{location}")
    };
    reqwest::Url::parse(&raw).map_err(|error| {
        registry_protocol(format!("registry returned an invalid Location: {error}"))
    })
}

fn with_auth(request: reqwest::RequestBuilder, auth: Option<&str>) -> reqwest::RequestBuilder {
    match auth {
        Some(value) => request.header(AUTHORIZATION, value),
        None => request,
    }
}

/// Push a validated OCI image to `repository` and return the manifest digest read back from the
/// registry.
///
/// # Errors
///
/// `dev_env_registry_unavailable` for transport/client failures and `dev_env_registry_error`
/// when the registry refuses a blob/manifest or does not confirm the manifest digest.
pub async fn push_oci_image(
    policy: &RegistryPolicy,
    repository: &str,
    image: &OciImage,
) -> Result<String, AppError> {
    let client = policy.client()?;
    let base = policy.base_url();
    let auth = policy.auth_header();
    let auth_ref = auth.as_deref();
    let mut uploaded: BTreeSet<&str> = BTreeSet::new();
    for blob in &image.blobs {
        if !uploaded.insert(blob.digest.as_str()) {
            continue;
        }
        let upload_url = format!("{base}/v2/{repository}/blobs/uploads/");
        let request = with_auth(client.post(&upload_url), auth_ref);
        let response = request
            .send()
            .await
            .map_err(|error| registry_transport("start blob upload", &error))?;
        if !response.status().is_success() {
            return Err(registry_protocol(response_summary(response).await));
        }
        let location = response
            .headers()
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
            .ok_or_else(|| registry_protocol("blob upload response has no Location header"))?;
        let mut url = join_location(base, &location)?;
        url.query_pairs_mut().append_pair("digest", &blob.digest);
        let request = with_auth(
            client
                .put(url)
                .header(CONTENT_TYPE, "application/octet-stream")
                .body(blob.data.clone()),
            auth_ref,
        );
        let response = request
            .send()
            .await
            .map_err(|error| registry_transport("upload blob", &error))?;
        if !response.status().is_success() {
            return Err(registry_protocol(response_summary(response).await));
        }
    }
    let manifest_url = format!("{base}/v2/{repository}/manifests/{}", image.manifest_digest);
    let request = with_auth(
        client
            .put(&manifest_url)
            .header(CONTENT_TYPE, image.manifest_media_type.as_str())
            .header(ACCEPT, image.manifest_media_type.as_str())
            .body(image.manifest_bytes.clone()),
        auth_ref,
    );
    let response = request
        .send()
        .await
        .map_err(|error| registry_transport("put manifest", &error))?;
    if !response.status().is_success() {
        return Err(registry_protocol(response_summary(response).await));
    }
    let header_digest = response
        .headers()
        .get("docker-content-digest")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    if let Some(digest) = header_digest {
        if digest != image.manifest_digest {
            return Err(registry_protocol(format!(
                "registry reported digest {digest}, expected {}",
                image.manifest_digest
            )));
        }
        return Ok(digest);
    }
    // Some registries omit the header on PUT; confirm by reading the manifest back.
    let request = with_auth(
        client
            .head(&manifest_url)
            .header(ACCEPT, image.manifest_media_type.as_str()),
        auth_ref,
    );
    let response = request
        .send()
        .await
        .map_err(|error| registry_transport("read back manifest", &error))?;
    if !response.status().is_success() {
        return Err(registry_protocol(response_summary(response).await));
    }
    let digest = response
        .headers()
        .get("docker-content-digest")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .ok_or_else(|| registry_protocol("registry manifest read-back carried no digest header"))?;
    if digest != image.manifest_digest {
        return Err(registry_protocol(format!(
            "registry read-back digest {digest} does not match {}",
            image.manifest_digest
        )));
    }
    Ok(digest)
}

/// Resolve one image tag to its manifest digest through the Registry v2 API.
///
/// Uses the service-held registry credential only when the registry host is the configured
/// deployment registry, so an internal credential is never sent to a public registry.
///
/// # Errors
///
/// `dev_env_image_resolve_failed` when the tag cannot be resolved.
pub async fn resolve_tag_digest(
    policy: &RegistryPolicy,
    registry: &str,
    repository: &str,
    tag: &str,
) -> Result<String, AppError> {
    let configured = registry.eq_ignore_ascii_case(&policy.host());
    let base = if configured {
        policy.base_url().to_owned()
    } else if matches!(
        registry.to_ascii_lowercase().as_str(),
        "docker.io" | "index.docker.io" | "registry-1.docker.io"
    ) {
        "https://registry-1.docker.io".to_owned()
    } else {
        format!("https://{registry}")
    };
    let client = policy.client()?;
    let url = format!("{base}/v2/{repository}/manifests/{tag}");
    let auth = if configured {
        policy.auth_header()
    } else {
        None
    };
    let request = with_auth(
        client.head(&url).header(ACCEPT, MANIFEST_ACCEPT),
        auth.as_deref(),
    );
    let response = request.send().await.map_err(|error| {
        AppError::coded_retryable(
            StatusCode::BAD_GATEWAY,
            "dev_env_image_resolve_failed",
            format!("could not resolve image tag {registry}/{repository}:{tag}: {error}"),
        )
    })?;
    let status = response.status();
    if !status.is_success() {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "dev_env_image_resolve_failed",
            format!(
                "registry {registry} answered {status} resolving {repository}:{tag}; pin the image by digest"
            ),
        ));
    }
    let digest = response
        .headers()
        .get("docker-content-digest")
        .and_then(|value| value.to_str().ok())
        .and_then(parse_digest)
        .ok_or_else(|| {
            AppError::coded(
                StatusCode::BAD_GATEWAY,
                "dev_env_image_resolve_failed",
                format!(
                    "registry {registry} returned no sha256 Docker-Content-Digest for {repository}:{tag}"
                ),
            )
        })?;
    Ok(digest)
}
