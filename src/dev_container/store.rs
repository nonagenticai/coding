//! Postgres access for the dev-container lifecycle (`workspace_dev_envs`) and the bounded
//! server-side bare mirror (`workspace_dev_mirrors`).
//!
//! Every query is tenant-scoped and uses runtime SQL with bound parameters, like the rest of the
//! service. One `workspace_dev_envs` row exists per workspace (created by U9 resolution); U10
//! owns the lifecycle columns.

#![allow(clippy::similar_names)] // reason: command and service records mirror the wire contract side by side.

use axum::http::StatusCode;
use serde_json::Value;
use sqlx::{PgPool, Postgres};

use crate::dev_env::{DevEnvSpec, ResolvedEnv};
use crate::error::AppError;
use crate::routes::dev_containers::{DevBackgroundCommand, DevService, DevSetupResult};
use crate::routes::sessions::engine::model::{TeardownReport, format_utc_timestamp};

const DEV_ENV_COLUMNS: &str = r#"
    id::text AS id,
    tenant_id,
    workspace_id::text AS workspace_id,
    revision,
    spec,
    provenance,
    manifest_path,
    manifest_hash,
    override_reason,
    definition,
    setup_state,
    setup_result,
    image,
    image_digest,
    state,
    pod_name,
    pod_namespace,
    last_error,
    to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
    to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at,
    to_char(last_used AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS last_used_at,
    extract(epoch from last_used)::bigint AS last_used_epoch,
    to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS expires_at,
    extract(epoch from expires_at)::bigint AS expires_at_epoch,
    to_char(started_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS started_at,
    extract(epoch from started_at)::bigint AS started_at_epoch,
    extract(epoch from created_at)::bigint AS created_at_epoch,
    extract(epoch from now())::bigint AS now_epoch,
    container_revision,
    synced_revision,
    to_char(closed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS closed_at,
    teardown,
    teardown_verified,
    close_reason,
    runtime_commands AS commands,
    runtime_services AS services
"#;

/// One `workspace_dev_envs` row with the lifecycle columns.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DevEnvRow {
    pub id: String,
    pub tenant_id: String,
    pub workspace_id: String,
    /// Workspace revision the resolved spec was recorded at.
    pub revision: i64,
    pub spec: Value,
    pub provenance: String,
    pub manifest_path: Option<String>,
    pub manifest_hash: Option<String>,
    pub override_reason: Option<String>,
    /// Caller-supplied definition JSON when provenance is `caller`.
    pub definition: Option<Value>,
    /// Setup execution state (`pending`, `completed`, `failed`).
    pub setup_state: String,
    /// Recorded setup command outcomes, when a start ran setup.
    pub setup_result: Option<Value>,
    /// Effective digest-pinned image; absent while a build is pending/building/failed.
    pub image: Option<String>,
    /// Effective image digest; absent while a build is pending/building/failed.
    pub image_digest: Option<String>,
    pub state: String,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
    pub last_error: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub last_used_at: Option<String>,
    pub last_used_epoch: Option<i64>,
    pub expires_at: Option<String>,
    pub expires_at_epoch: Option<i64>,
    pub started_at: Option<String>,
    pub started_at_epoch: Option<i64>,
    pub created_at_epoch: i64,
    pub now_epoch: i64,
    pub container_revision: Option<i64>,
    pub synced_revision: Option<i64>,
    pub closed_at: Option<String>,
    pub teardown: Option<Value>,
    pub teardown_verified: bool,
    pub close_reason: Option<String>,
    /// Bounded background command records (`cmd-1`, ...) for the current Pod.
    pub commands: Value,
    /// Bounded service records for the current Pod.
    pub services: Value,
}

impl DevEnvRow {
    /// Decode the stored resolved `coding.dev_env_spec/1` document.
    ///
    /// # Errors
    ///
    /// `AppError::Unavailable` when the stored spec jsonb does not match the spec shape.
    pub fn spec(&self) -> Result<DevEnvSpec, AppError> {
        serde_json::from_value(self.spec.clone()).map_err(|error| {
            let id = &self.id;
            AppError::Unavailable(format!(
                "dev environment {id} stored spec is corrupt: {error}"
            ))
        })
    }

    /// Decode the last recorded teardown report, when present.
    ///
    /// # Errors
    ///
    /// `AppError::Unavailable` when the stored teardown jsonb does not match the report shape.
    pub fn teardown_report(&self) -> Result<Option<TeardownReport>, AppError> {
        self.teardown
            .clone()
            .map(serde_json::from_value)
            .transpose()
            .map_err(|error| {
                let id = &self.id;
                AppError::Unavailable(format!("dev environment {id} teardown is corrupt: {error}"))
            })
    }

    /// Decode the stored background command records.
    ///
    /// # Errors
    ///
    /// `AppError::Unavailable` when the stored jsonb does not match the record list.
    pub fn commands_list(&self) -> Result<Vec<DevBackgroundCommand>, AppError> {
        serde_json::from_value(self.commands.clone()).map_err(|error| {
            let id = &self.id;
            AppError::Unavailable(format!(
                "dev environment {id} commands state is corrupt: {error}"
            ))
        })
    }

    /// Decode the stored service records.
    ///
    /// # Errors
    ///
    /// `AppError::Unavailable` when the stored jsonb does not match the record list.
    pub fn services_list(&self) -> Result<Vec<DevService>, AppError> {
        serde_json::from_value(self.services.clone()).map_err(|error| {
            let id = &self.id;
            AppError::Unavailable(format!(
                "dev environment {id} services state is corrupt: {error}"
            ))
        })
    }

    /// Decode the recorded setup command outcomes (empty before the first start).
    ///
    /// # Errors
    ///
    /// `AppError::Unavailable` when the stored setup jsonb does not match the result list.
    pub fn setup_results(&self) -> Result<Vec<DevSetupResult>, AppError> {
        let Some(value) = self.setup_result.clone() else {
            return Ok(Vec::new());
        };
        serde_json::from_value::<Vec<DevSetupResult>>(value).map_err(|error| {
            let id = &self.id;
            AppError::Unavailable(format!(
                "dev environment {id} setup results are corrupt: {error}"
            ))
        })
    }
}

/// One stored bare mirror row.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct MirrorRow {
    pub source_key: String,
    pub repo: Option<String>,
    pub base_ref: String,
    pub base_commit_meta: Option<String>,
    pub branch: String,
    pub base_commit: String,
    pub tree_sha: String,
    pub entries: i32,
    pub size_bytes: i64,
    pub archive: Vec<u8>,
}

/// The values written when a mirror is created or refreshed.
pub struct NewMirror<'a> {
    pub source_key: &'a str,
    pub repo: Option<&'a str>,
    pub base_ref: &'a str,
    pub base_commit_meta: Option<&'a str>,
    pub branch: &'a str,
    pub base_commit: &'a str,
    pub tree_sha: &'a str,
    pub entries: i32,
    pub size_bytes: i64,
    pub archive: &'a [u8],
}

fn map_uuid(error: sqlx::Error, what: &str, id: &str) -> AppError {
    match error {
        sqlx::Error::Database(ref db) if db.code().as_deref() == Some("22P02") => {
            AppError::BadRequest(format!("invalid {what} id: {id}"))
        }
        other => AppError::Database(other),
    }
}

fn dev_env_not_found(id: &str) -> AppError {
    AppError::coded(
        StatusCode::NOT_FOUND,
        "dev_env_not_found",
        format!("dev environment {id}"),
    )
}

fn teardown_json(teardown: &TeardownReport) -> Result<Value, AppError> {
    serde_json::to_value(teardown).map_err(|error| {
        AppError::Unavailable(format!("teardown could not be serialised: {error}"))
    })
}

/// Find the dev-environment row for one workspace (tenant-scoped).
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed workspace id and `AppError::Database` on failure.
pub async fn find_by_workspace(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
) -> Result<Option<DevEnvRow>, AppError> {
    let sql = format!(
        "SELECT {DEV_ENV_COLUMNS} FROM workspace_dev_envs WHERE tenant_id = $1 AND workspace_id = $2::uuid"
    );
    let row: Option<DevEnvRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant)
        .bind(workspace_id)
        .fetch_optional(pool)
        .await
        .map_err(|error| map_uuid(error, "workspace", workspace_id))?;
    Ok(row)
}

/// Find one dev-environment row by its id (tenant-scoped).
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed dev-environment id and `AppError::Database` on failure.
pub async fn find_by_id(
    pool: &PgPool,
    tenant: &str,
    id: &str,
) -> Result<Option<DevEnvRow>, AppError> {
    let sql = format!(
        "SELECT {DEV_ENV_COLUMNS} FROM workspace_dev_envs WHERE tenant_id = $1 AND id = $2::uuid"
    );
    let row: Option<DevEnvRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant)
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|error| map_uuid(error, "dev environment", id))?;
    Ok(row)
}

async fn row_by_id(pool: &PgPool, tenant: &str, id: &str) -> Result<DevEnvRow, AppError> {
    find_by_id(pool, tenant, id)
        .await?
        .ok_or_else(|| dev_env_not_found(id))
}

/// Record that a container Pod is starting for `revision` and write the resolved spec it runs.
///
/// The spec columns and the `starting` transition happen in one statement, after any previous
/// Pod has been verified absent, so the row spec and the running Pod can never disagree. Setup
/// state resets to `pending` with no results: a new Pod starts a fresh setup run.
///
/// # Errors
///
/// `dev_env_not_found` (404), `AppError::BadRequest` for a malformed id,
/// `AppError::Unavailable` for an unserialisable spec and `AppError::Database` on failure.
pub async fn set_starting(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    revision: i64,
    pod_name: &str,
    pod_namespace: &str,
    resolved: &ResolvedEnv,
) -> Result<DevEnvRow, AppError> {
    let spec_json = resolved.spec_json()?;
    let resource_profile = resolved.resource_profile_json()?;
    sqlx::query(
        r"
        UPDATE workspace_dev_envs
        SET state = 'starting',
            revision = $6,
            spec = $7::jsonb,
            provenance = $8,
            manifest_path = $9,
            manifest_hash = $10,
            override_reason = $11,
            definition = $12::jsonb,
            image = $13,
            image_digest = $14,
            resource_profile = $15::jsonb,
            setup_state = 'pending',
            setup_result = NULL,
            container_revision = $3,
            synced_revision = $3,
            pod_name = $4,
            pod_namespace = $5,
            started_at = now(),
            last_used = now(),
            expires_at = LEAST(now() + interval '24 hours', now() + interval '7 days'),
            closed_at = NULL,
            close_reason = NULL,
            last_error = NULL,
            teardown = NULL,
            teardown_verified = false,
            runtime_commands = '[]'::jsonb,
            runtime_services = '[]'::jsonb,
            updated_at = now()
        WHERE tenant_id = $1 AND id = $2::uuid
        ",
    )
    .bind(tenant)
    .bind(id)
    .bind(revision)
    .bind(pod_name)
    .bind(pod_namespace)
    .bind(resolved.revision)
    .bind(spec_json)
    .bind(resolved.provenance_str())
    .bind(resolved.manifest_path.as_deref())
    .bind(resolved.manifest_hash.as_deref())
    .bind(resolved.override_reason.as_deref())
    .bind(resolved.definition.clone())
    .bind(resolved.spec.image.as_deref())
    .bind(resolved.spec.image_digest.as_deref())
    .bind(resource_profile)
    .execute(pool)
    .await
    .map_err(|error| map_uuid(error, "dev environment", id))?;
    row_by_id(pool, tenant, id).await
}

/// Transition a starting container row to `running`.
///
/// # Errors
///
/// `dev_env_not_found` (404) and `AppError::Database` on failure.
pub async fn mark_running(pool: &PgPool, tenant: &str, id: &str) -> Result<DevEnvRow, AppError> {
    sqlx::query(
        r"
        UPDATE workspace_dev_envs
        SET state = 'running',
            last_error = NULL,
            last_used = now(),
            expires_at = LEAST(
                now() + interval '24 hours',
                COALESCE(started_at, now()) + interval '7 days'
            ),
            updated_at = now()
        WHERE tenant_id = $1 AND id = $2::uuid AND state = 'starting'
        ",
    )
    .bind(tenant)
    .bind(id)
    .execute(pool)
    .await
    .map_err(|error| map_uuid(error, "dev environment", id))?;
    row_by_id(pool, tenant, id).await
}

/// Refresh the activity clock of a running/starting container (open reuse, sync).
///
/// # Errors
///
/// `dev_env_not_found` (404) and `AppError::Database` on failure.
pub async fn touch(pool: &PgPool, tenant: &str, id: &str) -> Result<DevEnvRow, AppError> {
    sqlx::query(
        r"
        UPDATE workspace_dev_envs
        SET last_used = now(),
            expires_at = LEAST(
                now() + interval '24 hours',
                COALESCE(started_at, now()) + interval '7 days'
            ),
            updated_at = now()
        WHERE tenant_id = $1 AND id = $2::uuid AND state IN ('starting', 'running')
        ",
    )
    .bind(tenant)
    .bind(id)
    .execute(pool)
    .await
    .map_err(|error| map_uuid(error, "dev environment", id))?;
    row_by_id(pool, tenant, id).await
}

/// Refresh the heartbeat (`updated_at`) of a `starting` row. Returns `true` while the row is
/// still starting, `false` once it moved on (opened, closed, reaped or failed) — the detached
/// open completion stops its heartbeat and abandons the start.
///
/// # Errors
///
/// `dev_env_not_found` (404), `AppError::BadRequest` for a malformed id and
/// `AppError::Database` on failure.
pub async fn heartbeat_starting(pool: &PgPool, tenant: &str, id: &str) -> Result<bool, AppError> {
    let result = sqlx::query(
        r"
        UPDATE workspace_dev_envs
        SET updated_at = now()
        WHERE tenant_id = $1 AND id = $2::uuid AND state = 'starting'
        ",
    )
    .bind(tenant)
    .bind(id)
    .execute(pool)
    .await
    .map_err(|error| map_uuid(error, "dev environment", id))?;
    Ok(result.rows_affected() == 1)
}

/// Record the successful setup command outcomes for a container that just started.
///
/// # Errors
///
/// `dev_env_not_found` (404), and serialisation/database failures.
pub async fn record_setup_completed(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    results: &[DevSetupResult],
) -> Result<DevEnvRow, AppError> {
    let value = serde_json::to_value(results).map_err(|error| {
        AppError::Unavailable(format!("setup results could not be serialised: {error}"))
    })?;
    sqlx::query(
        r"
        UPDATE workspace_dev_envs
        SET setup_state = 'completed',
            setup_result = $3::jsonb,
            updated_at = now()
        WHERE tenant_id = $1 AND id = $2::uuid AND state = 'starting'
        ",
    )
    .bind(tenant)
    .bind(id)
    .bind(value)
    .execute(pool)
    .await
    .map_err(|error| map_uuid(error, "dev environment", id))?;
    row_by_id(pool, tenant, id).await
}

/// Mark a container `failed` with an error, optional teardown report and setup outcomes.
///
/// # Errors
///
/// `dev_env_not_found` (404), and serialisation/database failures.
pub async fn mark_failed(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    error: &str,
    teardown: Option<&TeardownReport>,
    verified: bool,
    setup_results: Option<&[DevSetupResult]>,
) -> Result<DevEnvRow, AppError> {
    let teardown_value = teardown.map(teardown_json).transpose()?;
    let setup_value = setup_results
        .map(serde_json::to_value)
        .transpose()
        .map_err(|error| {
            AppError::Unavailable(format!("setup results could not be serialised: {error}"))
        })?;
    sqlx::query(
        r"
        UPDATE workspace_dev_envs
        SET state = 'failed',
            last_error = $3,
            teardown = $4::jsonb,
            teardown_verified = $5,
            setup_state = CASE WHEN $6::jsonb IS NOT NULL THEN 'failed' ELSE setup_state END,
            setup_result = COALESCE($6::jsonb, setup_result),
            closed_at = COALESCE(closed_at, now()),
            updated_at = now()
        WHERE tenant_id = $1 AND id = $2::uuid AND state IN ('starting', 'running')
        ",
    )
    .bind(tenant)
    .bind(id)
    .bind(error)
    .bind(teardown_value)
    .bind(verified)
    .bind(setup_value)
    .execute(pool)
    .await
    .map_err(|error| map_uuid(error, "dev environment", id))?;
    row_by_id(pool, tenant, id).await
}

/// Record a teardown outcome and the resulting state (`closed`, `reaped`, `failed` or the
/// unchanged state when verification failed).
///
/// # Errors
///
/// `dev_env_not_found` (404), and serialisation/database failures.
pub async fn record_teardown(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    state: &str,
    close_reason: &str,
    teardown: &TeardownReport,
) -> Result<DevEnvRow, AppError> {
    let teardown_value = teardown_json(teardown)?;
    sqlx::query(
        r"
        UPDATE workspace_dev_envs
        SET state = $3,
            close_reason = $4,
            teardown = $5::jsonb,
            teardown_verified = $6,
            last_error = CASE WHEN $6 THEN NULL ELSE COALESCE(last_error, $4) END,
            closed_at = CASE
                WHEN $3 IN ('closed', 'reaped', 'failed') THEN COALESCE(closed_at, now())
                ELSE closed_at
            END,
            updated_at = now()
        WHERE tenant_id = $1 AND id = $2::uuid
        ",
    )
    .bind(tenant)
    .bind(id)
    .bind(state)
    .bind(close_reason)
    .bind(teardown_value)
    .bind(teardown.verified_absent)
    .execute(pool)
    .await
    .map_err(|error| map_uuid(error, "dev environment", id))?;
    row_by_id(pool, tenant, id).await
}

/// Advance the container's pinned and synced workspace revision after an applied sync.
///
/// # Errors
///
/// `dev_env_not_found` (404) and `AppError::Database` on failure.
pub async fn mark_synced(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    revision: i64,
) -> Result<DevEnvRow, AppError> {
    sqlx::query(
        r"
        UPDATE workspace_dev_envs
        SET container_revision = $3,
            synced_revision = $3,
            last_used = now(),
            expires_at = LEAST(
                now() + interval '24 hours',
                COALESCE(started_at, now()) + interval '7 days'
            ),
            updated_at = now()
        WHERE tenant_id = $1 AND id = $2::uuid
        ",
    )
    .bind(tenant)
    .bind(id)
    .bind(revision)
    .execute(pool)
    .await
    .map_err(|error| map_uuid(error, "dev environment", id))?;
    row_by_id(pool, tenant, id).await
}

/// Rows due for reaping: an active container past its idle/max expiry, or a closed/reaped/failed
/// row whose Pod teardown was never verified.
///
/// # Errors
///
/// `AppError::Database` when the query fails.
pub async fn due_for_reap(
    pool: &PgPool,
    tenant: Option<&str>,
    limit: u32,
) -> Result<Vec<DevEnvRow>, AppError> {
    let sql = format!(
        r"
        SELECT {DEV_ENV_COLUMNS}
        FROM workspace_dev_envs
        WHERE ($1::text IS NULL OR tenant_id = $1)
          AND (
              (state IN ('starting', 'running') AND expires_at IS NOT NULL AND expires_at <= now())
              -- A `starting` row whose 5 s heartbeat has been silent for 120 s is an abandoned
              -- open (the API replica died mid-start): reap it like a session's `opening` row.
              OR (state = 'starting' AND updated_at <= now() - interval '120 seconds')
              OR (state IN ('closed', 'reaped', 'failed')
                  AND teardown_verified = false
                  AND pod_name IS NOT NULL)
          )
        ORDER BY COALESCE(expires_at, updated_at) ASC
        LIMIT $2
        "
    );
    let rows: Vec<DevEnvRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant)
        .bind(i64::from(limit))
        .fetch_all(pool)
        .await?;
    Ok(rows)
}

/// Read the workspace's stored bare mirror, tenant-scoped.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed workspace id and `AppError::Database` on failure.
pub async fn get_mirror(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
) -> Result<Option<MirrorRow>, AppError> {
    let row: Option<MirrorRow> = sqlx::query_as(
        r"
        SELECT source_key, repo, base_ref, base_commit_meta, branch, base_commit, tree_sha,
               entries, size_bytes, archive
        FROM workspace_dev_mirrors
        WHERE tenant_id = $1 AND workspace_id = $2::uuid
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| map_uuid(error, "workspace", workspace_id))?;
    Ok(row)
}

/// Insert or replace the workspace's bare mirror row.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed workspace id and `AppError::Database` on failure.
pub async fn upsert_mirror(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    mirror: &NewMirror<'_>,
) -> Result<(), AppError> {
    sqlx::query(
        r"
        INSERT INTO workspace_dev_mirrors
            (tenant_id, workspace_id, source_key, repo, base_ref, base_commit_meta, branch,
             base_commit, tree_sha, entries, size_bytes, archive)
        VALUES ($1, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
        ON CONFLICT (tenant_id, workspace_id) DO UPDATE SET
            source_key = EXCLUDED.source_key,
            repo = EXCLUDED.repo,
            base_ref = EXCLUDED.base_ref,
            base_commit_meta = EXCLUDED.base_commit_meta,
            branch = EXCLUDED.branch,
            base_commit = EXCLUDED.base_commit,
            tree_sha = EXCLUDED.tree_sha,
            entries = EXCLUDED.entries,
            size_bytes = EXCLUDED.size_bytes,
            archive = EXCLUDED.archive,
            updated_at = now()
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(mirror.source_key)
    .bind(mirror.repo)
    .bind(mirror.base_ref)
    .bind(mirror.base_commit_meta)
    .bind(mirror.branch)
    .bind(mirror.base_commit)
    .bind(mirror.tree_sha)
    .bind(mirror.entries)
    .bind(mirror.size_bytes)
    .bind(mirror.archive)
    .execute(pool)
    .await
    .map_err(|error| map_uuid(error, "workspace", workspace_id))?;
    Ok(())
}

/// Most service records one dev container keeps (custom spec services plus built-ins).
const MAX_RUNTIME_SERVICES: usize = 16;

#[derive(Debug, sqlx::FromRow)]
struct RuntimeStateRow {
    commands: Value,
    services: Value,
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}

fn runtime_json<T: serde::Serialize>(value: &[T], what: &str) -> Result<Value, AppError> {
    serde_json::to_value(value).map_err(|error| {
        AppError::Unavailable(format!("{what} state could not be serialised: {error}"))
    })
}

async fn lock_runtime_state(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    tenant: &str,
    id: &str,
) -> Result<(Vec<DevBackgroundCommand>, Vec<DevService>), AppError> {
    let row: Option<RuntimeStateRow> = sqlx::query_as(
        r"
        SELECT runtime_commands AS commands, runtime_services AS services
        FROM workspace_dev_envs
        WHERE tenant_id = $1 AND id = $2::uuid
        FOR UPDATE
        ",
    )
    .bind(tenant)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| map_uuid(error, "dev environment", id))?;
    let Some(row) = row else {
        return Err(dev_env_not_found(id));
    };
    let commands: Vec<DevBackgroundCommand> = serde_json::from_value(row.commands)
        .map_err(|error| AppError::Unavailable(format!("command state is corrupt: {error}")))?;
    let services: Vec<DevService> = serde_json::from_value(row.services)
        .map_err(|error| AppError::Unavailable(format!("service state is corrupt: {error}")))?;
    Ok((commands, services))
}

async fn write_runtime_state(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    tenant: &str,
    id: &str,
    commands: &[DevBackgroundCommand],
    services: &[DevService],
) -> Result<(), AppError> {
    let commands_value = runtime_json(commands, "command")?;
    let services_value = runtime_json(services, "service")?;
    sqlx::query(
        r"
        UPDATE workspace_dev_envs
        SET runtime_commands = $3::jsonb,
            runtime_services = $4::jsonb,
            updated_at = now()
        WHERE tenant_id = $1 AND id = $2::uuid
        ",
    )
    .bind(tenant)
    .bind(id)
    .bind(commands_value)
    .bind(services_value)
    .execute(&mut **tx)
    .await
    .map_err(|error| map_uuid(error, "dev environment", id))?;
    Ok(())
}

/// Insert or replace one background command record under the dev-env row lock.
///
/// # Errors
///
/// `dev_env_not_found` (404), `dev_command_limit` (409) when the bounded record list is full, and
/// serialisation/database failures.
pub async fn upsert_command(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    command: &DevBackgroundCommand,
) -> Result<DevEnvRow, AppError> {
    let mut tx = pool.begin().await?;
    let (mut commands, services) = lock_runtime_state(&mut tx, tenant, id).await?;
    if let Some(index) = commands
        .iter()
        .position(|existing| existing.id == command.id)
    {
        commands[index] = command.clone();
    } else {
        if commands.len() >= crate::dev_container::exec_plan::MAX_DEV_COMMANDS {
            return Err(AppError::coded(
                StatusCode::CONFLICT,
                "dev_command_limit",
                format!(
                    "a dev container may record at most {} background commands",
                    crate::dev_container::exec_plan::MAX_DEV_COMMANDS
                ),
            ));
        }
        commands.push(command.clone());
    }
    write_runtime_state(&mut tx, tenant, id, &commands, &services).await?;
    tx.commit().await?;
    row_by_id(pool, tenant, id).await
}

/// Insert or replace one service record under the dev-env row lock.
///
/// # Errors
///
/// `dev_env_not_found` (404), `dev_service_limit` (409) when the bounded record list is full, and
/// serialisation/database failures.
pub async fn upsert_service(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    service: &DevService,
) -> Result<DevEnvRow, AppError> {
    let mut tx = pool.begin().await?;
    let (commands, mut services) = lock_runtime_state(&mut tx, tenant, id).await?;
    if let Some(index) = services
        .iter()
        .position(|existing| existing.name == service.name)
    {
        services[index] = service.clone();
    } else {
        if services.len() >= MAX_RUNTIME_SERVICES {
            return Err(AppError::coded(
                StatusCode::CONFLICT,
                "dev_service_limit",
                format!("a dev container may record at most {MAX_RUNTIME_SERVICES} services"),
            ));
        }
        services.push(service.clone());
    }
    write_runtime_state(&mut tx, tenant, id, &commands, &services).await?;
    tx.commit().await?;
    row_by_id(pool, tenant, id).await
}

/// Mark active background commands and services as stopped after the container Pod is torn down.
///
/// # Errors
///
/// `dev_env_not_found` (404) and serialisation/database failures.
pub async fn mark_runtime_stopped(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    reason: &str,
) -> Result<DevEnvRow, AppError> {
    let mut tx = pool.begin().await?;
    let (mut commands, mut services) = lock_runtime_state(&mut tx, tenant, id).await?;
    let ended_at = format_utc_timestamp(unix_now());
    for command in &mut commands {
        if matches!(command.state.as_str(), "starting" | "running") {
            "stopped".clone_into(&mut command.state);
            command.ended_at = Some(ended_at.clone());
            if command.failure_reason.is_none() {
                command.failure_reason = Some(reason.to_owned());
            }
        }
    }
    for service in &mut services {
        if matches!(service.state.as_str(), "starting" | "running") {
            "stopped".clone_into(&mut service.state);
            service.ended_at = Some(ended_at.clone());
            if service.failure_reason.is_none() {
                service.failure_reason = Some(reason.to_owned());
            }
        }
    }
    write_runtime_state(&mut tx, tenant, id, &commands, &services).await?;
    tx.commit().await?;
    row_by_id(pool, tenant, id).await
}
