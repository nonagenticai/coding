//! Postgres access for `workspace_sessions`.
//!
//! Every query is a static SQL literal with bound parameters and tenant-scoped where a tenant is
//! involved. Runtime queries only, like the rest of the service.

use axum::http::StatusCode;
use serde_json::Value;
use sqlx::PgPool;

use crate::error::AppError;

use super::exec_plan::validate_service_slot;
use super::model::{OPENING_STALE_SECONDS, SessionRow, SessionService, TeardownReport};

fn map_uuid(error: sqlx::Error, id: &str) -> AppError {
    match error {
        sqlx::Error::Database(ref db) if db.code().as_deref() == Some("22P02") => {
            AppError::BadRequest(format!("invalid session id: {id}"))
        }
        sqlx::Error::Database(ref db) if db.code().as_deref() == Some("23503") => AppError::coded(
            StatusCode::NOT_FOUND,
            "workspace_not_found",
            "the workspace for this session does not exist".to_owned(),
        ),
        other => AppError::Database(other),
    }
}

fn session_not_found(id: &str) -> AppError {
    AppError::coded(
        StatusCode::NOT_FOUND,
        "session_not_found",
        format!("session {id}"),
    )
}

fn service_json(services: Option<&[SessionService]>) -> Result<Option<Value>, AppError> {
    services
        .map(serde_json::to_value)
        .transpose()
        .map_err(|error| {
            AppError::Unavailable(format!("services could not be serialised: {error}"))
        })
}

fn teardown_json(teardown: &TeardownReport) -> Result<Value, AppError> {
    serde_json::to_value(teardown).map_err(|error| {
        AppError::Unavailable(format!("teardown could not be serialised: {error}"))
    })
}

/// Insert a new session row in `opening` state, returning the generated row (status still
/// `opening`, pod name stored so a crash-window reaper can delete the Pod).
///
/// # Errors
///
/// `AppError::Database` on a query failure, mapped to `workspace_not_found` for a missing
/// workspace foreign key and `AppError::BadRequest` for a malformed workspace id.
#[allow(clippy::too_many_arguments)] // reason: one insert of every column of the row.
pub async fn create_opening(
    pool: &PgPool,
    id: &str,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
    pod_name: &str,
    pod_namespace: &str,
    ttl_seconds: u32,
    created_by: Option<&str>,
) -> Result<SessionRow, AppError> {
    let ttl = i32::try_from(ttl_seconds)
        .map_err(|_| AppError::BadRequest("ttl_seconds is out of range".to_owned()))?;
    let row: SessionRow = sqlx::query_as(
        r#"
        INSERT INTO workspace_sessions
            (id, tenant_id, workspace_id, revision, synced_revision, status, pod_name,
             pod_namespace, ttl_seconds, expires_at, created_by)
        VALUES ($1::uuid, $2, $3::uuid, $4, $4, 'opening', $5, $6, $7,
                now() + ($7::bigint * interval '1 second'), $8)
        RETURNING id::text AS id,
                  tenant_id,
                  workspace_id::text AS workspace_id,
                  revision,
                  synced_revision,
                  status,
                  pod_name,
                  pod_namespace,
                  ttl_seconds,
                  to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS expires_at,
                  extract(epoch from expires_at)::bigint AS expires_at_epoch,
                  extract(epoch from now())::bigint AS now_epoch,
                  created_by,
                  services,
                  teardown,
                  teardown_verified,
                  close_reason,
                  to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
                  to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at,
                  to_char(closed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS closed_at
        "#,
    )
    .bind(id)
    .bind(tenant)
    .bind(workspace_id)
    .bind(revision)
    .bind(pod_name)
    .bind(pod_namespace)
    .bind(ttl)
    .bind(created_by)
    .fetch_one(pool)
    .await
    .map_err(|error| map_uuid(error, workspace_id))?;
    Ok(row)
}

/// Read one session row, tenant-scoped.
///
/// # Errors
///
/// `session_not_found` (404) for a missing or foreign row, `AppError::BadRequest` for a malformed
/// id, and `AppError::Database` on a query failure.
pub async fn get(pool: &PgPool, tenant: &str, id: &str) -> Result<SessionRow, AppError> {
    let row: Option<SessionRow> = sqlx::query_as(
        r#"
        SELECT id::text AS id,
               tenant_id,
               workspace_id::text AS workspace_id,
               revision,
               synced_revision,
               status,
               pod_name,
               pod_namespace,
               ttl_seconds,
               to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS expires_at,
               extract(epoch from expires_at)::bigint AS expires_at_epoch,
               extract(epoch from now())::bigint AS now_epoch,
               created_by,
               services,
               teardown,
               teardown_verified,
               close_reason,
               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
               to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at,
               to_char(closed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS closed_at
        FROM workspace_sessions
        WHERE id = $2::uuid AND tenant_id = $1
        "#,
    )
    .bind(tenant)
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|error| map_uuid(error, id))?;
    row.ok_or_else(|| session_not_found(id))
}

/// Transition an `opening` row to `open`. The TTL clock starts now: the full requested TTL is
/// available from the moment the session becomes usable, however long a cold Pod start took.
///
/// # Errors
///
/// `session_state_conflict` (409) when the row is no longer opening, `session_not_found` (404),
/// and `AppError::Database` on failure.
pub async fn mark_open(pool: &PgPool, tenant: &str, id: &str) -> Result<SessionRow, AppError> {
    let row: Option<SessionRow> = sqlx::query_as(
        r#"
        UPDATE workspace_sessions
        SET status = 'open',
            expires_at = now() + (ttl_seconds::bigint * interval '1 second'),
            updated_at = now()
        WHERE tenant_id = $1 AND id = $2::uuid AND status = 'opening'
        RETURNING id::text AS id,
                  tenant_id,
                  workspace_id::text AS workspace_id,
                  revision,
                  synced_revision,
                  status,
                  pod_name,
                  pod_namespace,
                  ttl_seconds,
                  to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS expires_at,
                  extract(epoch from expires_at)::bigint AS expires_at_epoch,
                  extract(epoch from now())::bigint AS now_epoch,
                  created_by,
                  services,
                  teardown,
                  teardown_verified,
                  close_reason,
                  to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
                  to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at,
                  to_char(closed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS closed_at
        "#,
    )
    .bind(tenant)
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|error| map_uuid(error, id))?;
    row.ok_or_else(|| {
        AppError::coded(
            StatusCode::CONFLICT,
            "session_state_conflict",
            format!("session {id} is not opening"),
        )
    })
}

/// Mark a session failed, optionally recording a teardown report and services list. Only an
/// `opening` or `open` row is changed: a session already `closed` or `expired` keeps its
/// terminal state (a late failure from a detached open task never overwrites a close), and the
/// current row is returned unchanged.
///
/// # Errors
///
/// `session_not_found` (404) and `AppError::Database` on failure.
pub async fn mark_failed(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    reason: &str,
    teardown: Option<&TeardownReport>,
    services: Option<&[SessionService]>,
) -> Result<SessionRow, AppError> {
    let teardown_value = teardown.map(teardown_json).transpose()?;
    let services_value = service_json(services)?;
    let verified = teardown.is_some_and(|report| report.verified_absent);
    let row: Option<SessionRow> = sqlx::query_as(
        r#"
        UPDATE workspace_sessions
        SET status = 'failed',
            close_reason = $3,
            teardown = $4::jsonb,
            teardown_verified = $5,
            services = COALESCE($6::jsonb, services),
            closed_at = COALESCE(closed_at, now()),
            updated_at = now()
        WHERE tenant_id = $1 AND id = $2::uuid AND status IN ('opening', 'open')
        RETURNING id::text AS id,
                  tenant_id,
                  workspace_id::text AS workspace_id,
                  revision,
                  synced_revision,
                  status,
                  pod_name,
                  pod_namespace,
                  ttl_seconds,
                  to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS expires_at,
                  extract(epoch from expires_at)::bigint AS expires_at_epoch,
                  extract(epoch from now())::bigint AS now_epoch,
                  created_by,
                  services,
                  teardown,
                  teardown_verified,
                  close_reason,
                  to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
                  to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at,
                  to_char(closed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS closed_at
        "#,
    )
    .bind(tenant)
    .bind(id)
    .bind(reason)
    .bind(teardown_value)
    .bind(verified)
    .bind(services_value)
    .fetch_optional(pool)
    .await
    .map_err(|error| map_uuid(error, id))?;
    if let Some(row) = row {
        return Ok(row);
    }
    get(pool, tenant, id).await
}

/// Refresh the `updated_at` heartbeat of an `opening` row. Returns `true` while the row is
/// still opening, `false` once it moved on (opened, closed, expired or failed).
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed id and `AppError::Database` on failure.
pub async fn touch_opening(pool: &PgPool, tenant: &str, id: &str) -> Result<bool, AppError> {
    let result = sqlx::query(
        "UPDATE workspace_sessions SET updated_at = now() \
         WHERE tenant_id = $1 AND id = $2::uuid AND status = 'opening'",
    )
    .bind(tenant)
    .bind(id)
    .execute(pool)
    .await
    .map_err(|error| map_uuid(error, id))?;
    Ok(result.rows_affected() > 0)
}

/// Record a teardown attempt and its resulting status (`closed`, `expired`, `failed` or an
/// unchanged non-terminal status for a failed close), optionally replacing the services list.
///
/// # Errors
///
/// `session_not_found` (404) and `AppError::Database` on failure.
pub async fn record_teardown(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    status: &str,
    close_reason: &str,
    teardown: &TeardownReport,
    services: Option<&[SessionService]>,
) -> Result<SessionRow, AppError> {
    let teardown_value = teardown_json(teardown)?;
    let services_value = service_json(services)?;
    let row: Option<SessionRow> = sqlx::query_as(
        r#"
        UPDATE workspace_sessions
        SET status = $3,
            close_reason = $4,
            teardown = $5::jsonb,
            teardown_verified = $6,
            services = COALESCE($7::jsonb, services),
            closed_at = CASE
                WHEN $3 IN ('closed', 'expired', 'failed') THEN COALESCE(closed_at, now())
                ELSE closed_at
            END,
            updated_at = now()
        WHERE tenant_id = $1 AND id = $2::uuid
        RETURNING id::text AS id,
                  tenant_id,
                  workspace_id::text AS workspace_id,
                  revision,
                  synced_revision,
                  status,
                  pod_name,
                  pod_namespace,
                  ttl_seconds,
                  to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS expires_at,
                  extract(epoch from expires_at)::bigint AS expires_at_epoch,
                  extract(epoch from now())::bigint AS now_epoch,
                  created_by,
                  services,
                  teardown,
                  teardown_verified,
                  close_reason,
                  to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
                  to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at,
                  to_char(closed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS closed_at
        "#,
    )
    .bind(tenant)
    .bind(id)
    .bind(status)
    .bind(close_reason)
    .bind(teardown_value)
    .bind(teardown.verified_absent)
    .bind(services_value)
    .fetch_optional(pool)
    .await
    .map_err(|error| map_uuid(error, id))?;
    row.ok_or_else(|| session_not_found(id))
}

/// Advance the session's `synced_revision` after a workspace sync.
///
/// # Errors
///
/// `session_not_found` (404) and `AppError::Database` on failure.
pub async fn update_synced_revision(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    synced_revision: i64,
) -> Result<SessionRow, AppError> {
    let row: Option<SessionRow> = sqlx::query_as(
        r#"
        UPDATE workspace_sessions
        SET synced_revision = $3, updated_at = now()
        WHERE tenant_id = $1 AND id = $2::uuid
        RETURNING id::text AS id,
                  tenant_id,
                  workspace_id::text AS workspace_id,
                  revision,
                  synced_revision,
                  status,
                  pod_name,
                  pod_namespace,
                  ttl_seconds,
                  to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS expires_at,
                  extract(epoch from expires_at)::bigint AS expires_at_epoch,
                  extract(epoch from now())::bigint AS now_epoch,
                  created_by,
                  services,
                  teardown,
                  teardown_verified,
                  close_reason,
                  to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
                  to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at,
                  to_char(closed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS closed_at
        "#,
    )
    .bind(tenant)
    .bind(id)
    .bind(synced_revision)
    .fetch_optional(pool)
    .await
    .map_err(|error| map_uuid(error, id))?;
    row.ok_or_else(|| session_not_found(id))
}

/// Append one service to a session row under its row lock, enforcing the service cap and
/// active-port uniqueness.
///
/// # Errors
///
/// `session_not_found` (404), `session_service_limit` (409), `session_service_port_in_use` (409)
/// and `AppError::Database` on failure.
pub async fn append_service(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    service: &SessionService,
) -> Result<SessionRow, AppError> {
    let mut tx = pool.begin().await?;
    let row: Option<SessionRow> = sqlx::query_as(
        r#"
        SELECT id::text AS id,
               tenant_id,
               workspace_id::text AS workspace_id,
               revision,
               synced_revision,
               status,
               pod_name,
               pod_namespace,
               ttl_seconds,
               to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS expires_at,
               extract(epoch from expires_at)::bigint AS expires_at_epoch,
               extract(epoch from now())::bigint AS now_epoch,
               created_by,
               services,
               teardown,
               teardown_verified,
               close_reason,
               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
               to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at,
               to_char(closed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS closed_at
        FROM workspace_sessions
        WHERE id = $2::uuid AND tenant_id = $1
        FOR UPDATE
        "#,
    )
    .bind(tenant)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| map_uuid(error, id))?;
    let Some(row) = row else {
        return Err(session_not_found(id));
    };
    let mut services = row.services_list()?;
    validate_service_slot(&services, service.port)?;
    if services.iter().any(|existing| existing.id == service.id) {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "session_service_id_conflict",
            format!("service id {:?} already exists", service.id),
        ));
    }
    services.push(service.clone());
    let value = service_json(Some(&services))?;
    let updated: SessionRow = sqlx::query_as(
        r#"
        UPDATE workspace_sessions
        SET services = $3::jsonb, updated_at = now()
        WHERE tenant_id = $1 AND id = $2::uuid
        RETURNING id::text AS id,
                  tenant_id,
                  workspace_id::text AS workspace_id,
                  revision,
                  synced_revision,
                  status,
                  pod_name,
                  pod_namespace,
                  ttl_seconds,
                  to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS expires_at,
                  extract(epoch from expires_at)::bigint AS expires_at_epoch,
                  extract(epoch from now())::bigint AS now_epoch,
                  created_by,
                  services,
                  teardown,
                  teardown_verified,
                  close_reason,
                  to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
                  to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at,
                  to_char(closed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS closed_at
        "#,
    )
    .bind(tenant)
    .bind(id)
    .bind(value)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(updated)
}

/// Replace one registered service's record under the session row lock.
///
/// # Errors
///
/// `session_not_found` (404), `session_service_not_found` (404) and `AppError::Database`.
pub async fn replace_service(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    service: &SessionService,
) -> Result<SessionRow, AppError> {
    let mut tx = pool.begin().await?;
    let row: Option<SessionRow> = sqlx::query_as(
        r#"
        SELECT id::text AS id,
               tenant_id,
               workspace_id::text AS workspace_id,
               revision,
               synced_revision,
               status,
               pod_name,
               pod_namespace,
               ttl_seconds,
               to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS expires_at,
               extract(epoch from expires_at)::bigint AS expires_at_epoch,
               extract(epoch from now())::bigint AS now_epoch,
               created_by,
               services,
               teardown,
               teardown_verified,
               close_reason,
               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
               to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at,
               to_char(closed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS closed_at
        FROM workspace_sessions
        WHERE id = $2::uuid AND tenant_id = $1
        FOR UPDATE
        "#,
    )
    .bind(tenant)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| map_uuid(error, id))?;
    let Some(row) = row else {
        return Err(session_not_found(id));
    };
    let mut services = row.services_list()?;
    let Some(slot) = services
        .iter_mut()
        .find(|existing| existing.id == service.id)
    else {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "session_service_not_found",
            format!("service {} is not registered in this session", service.id),
        ));
    };
    *slot = service.clone();
    let value = service_json(Some(&services))?;
    let updated: SessionRow = sqlx::query_as(
        r#"
        UPDATE workspace_sessions
        SET services = $3::jsonb, updated_at = now()
        WHERE tenant_id = $1 AND id = $2::uuid
        RETURNING id::text AS id,
                  tenant_id,
                  workspace_id::text AS workspace_id,
                  revision,
                  synced_revision,
                  status,
                  pod_name,
                  pod_namespace,
                  ttl_seconds,
                  to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS expires_at,
                  extract(epoch from expires_at)::bigint AS expires_at_epoch,
                  extract(epoch from now())::bigint AS now_epoch,
                  created_by,
                  services,
                  teardown,
                  teardown_verified,
                  close_reason,
                  to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
                  to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at,
                  to_char(closed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS closed_at
        "#,
    )
    .bind(tenant)
    .bind(id)
    .bind(value)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(updated)
}

/// Rows the reaper should tear down: expired `open` sessions, `opening` rows whose heartbeat is
/// stale (an abandoned start — a live open refreshes `updated_at`), and `expired`/`failed` rows
/// whose Pod teardown was never verified. `tenant = None` sweeps every tenant (the worker-side
/// reaper); a route passes its own tenant.
///
/// # Errors
///
/// `AppError::Database` when the query fails.
pub async fn due_for_reap(
    pool: &PgPool,
    tenant: Option<&str>,
    limit: u32,
) -> Result<Vec<SessionRow>, AppError> {
    let stale = OPENING_STALE_SECONDS;
    let rows: Vec<SessionRow> = sqlx::query_as(
        r#"
        SELECT id::text AS id,
               tenant_id,
               workspace_id::text AS workspace_id,
               revision,
               synced_revision,
               status,
               pod_name,
               pod_namespace,
               ttl_seconds,
               to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS expires_at,
               extract(epoch from expires_at)::bigint AS expires_at_epoch,
               extract(epoch from now())::bigint AS now_epoch,
               created_by,
               services,
               teardown,
               teardown_verified,
               close_reason,
               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
               to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at,
               to_char(closed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS closed_at
        FROM workspace_sessions
        WHERE ($1::text IS NULL OR tenant_id = $1)
          AND (
              (status = 'open' AND expires_at <= now())
              OR (status = 'opening'
                  AND updated_at <= now() - ($3::bigint * interval '1 second'))
              OR (status = 'expired' AND teardown_verified = false)
              OR (status = 'failed' AND teardown_verified = false)
          )
        ORDER BY expires_at ASC
        LIMIT $2
        "#,
    )
    .bind(tenant)
    .bind(i64::from(limit))
    .bind(stale)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}
