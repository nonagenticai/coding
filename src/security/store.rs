//! Tenant-scoped Postgres storage for async security scan tasks and stored scan results.
//!
//! All SQL literals are static; every query is tenant-scoped. A task row is inserted as `queued`,
//! claimed atomically by a background worker (`queued` → `running`), and completed in one
//! transaction that also writes the stored result. Polling returns a tenant-scoped record and
//! reports expiry explicitly.

use axum::http::StatusCode;
use serde_json::Value;
use sqlx::PgPool;

use super::scan::ScanResult;
use crate::error::AppError;

/// How long a scan task/result stays readable (24 hours).
pub const SCAN_TASK_TTL_SECONDS: i64 = 86_400;

fn map_uuid(error: sqlx::Error, what: &str) -> AppError {
    match error {
        sqlx::Error::Database(ref db) if db.code().as_deref() == Some("22P02") => {
            AppError::BadRequest(format!("invalid {what} id"))
        }
        other => AppError::Database(other),
    }
}

/// A newly inserted async task.
#[derive(Debug, Clone)]
pub struct TaskInsert {
    /// Task identifier (UUID text).
    pub task_id: String,
    /// Creation time (RFC 3339 UTC).
    pub created_at: String,
    /// Expiry time (RFC 3339 UTC).
    pub expires_at: String,
}

#[derive(sqlx::FromRow)]
struct TaskInsertRow {
    task_id: String,
    created_at: String,
    expires_at: String,
}

/// Insert a queued scan task.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed workspace id and `AppError::Database` when the insert
/// fails.
pub async fn insert_task(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    scan_type: &str,
    request: &Value,
) -> Result<TaskInsert, AppError> {
    let row: TaskInsertRow = sqlx::query_as(
        r#"
        INSERT INTO security_scan_tasks (tenant_id, workspace_id, scan_type, request, expires_at)
        VALUES ($1, $2::uuid, $3, $4, now() + make_interval(secs => $5))
        RETURNING task_id::text AS task_id,
                  to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
                  to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS expires_at
        "#,
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(scan_type)
    .bind(request)
    .bind(SCAN_TASK_TTL_SECONDS)
    .fetch_one(pool)
    .await
    .map_err(|error| map_uuid(error, "workspace"))?;
    Ok(TaskInsert {
        task_id: row.task_id,
        created_at: row.created_at,
        expires_at: row.expires_at,
    })
}

/// Atomically claim a queued task (tenant-scoped). Returns `true` when this caller moved it from
/// `queued` to `running`.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed task id and `AppError::Database` when the update fails.
pub async fn claim_task(pool: &PgPool, tenant: &str, task_id: &str) -> Result<bool, AppError> {
    let row: Option<(String,)> = sqlx::query_as(
        r"
        UPDATE security_scan_tasks
        SET status = 'running', started_at = now()
        WHERE task_id = $2::uuid AND tenant_id = $1 AND status = 'queued'
        RETURNING task_id::text
        ",
    )
    .bind(tenant)
    .bind(task_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| map_uuid(error, "task"))?;
    Ok(row.is_some())
}

/// Mark a task completed and store its result in one transaction.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed id and `AppError::Database` when either write fails.
pub async fn complete_task(
    pool: &PgPool,
    tenant: &str,
    task_id: &str,
    workspace_id: &str,
    scan_type: &str,
    result: &ScanResult,
) -> Result<Option<String>, AppError> {
    let value = serde_json::to_value(result).map_err(|error| {
        AppError::BadRequest(format!("scan result is not serializable: {error}"))
    })?;
    let mut tx = pool.begin().await?;
    let updated: Option<(String,)> = sqlx::query_as(
        r"
        UPDATE security_scan_tasks
        SET status = 'completed', result = $3, completed_at = now()
        WHERE task_id = $2::uuid AND tenant_id = $1 AND status IN ('queued', 'running')
        RETURNING task_id::text
        ",
    )
    .bind(tenant)
    .bind(task_id)
    .bind(&value)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| map_uuid(error, "task"))?;
    if updated.is_none() {
        tx.rollback().await?;
        return Ok(None);
    }
    let inserted: (String,) = sqlx::query_as(
        r"
        INSERT INTO security_scan_results
            (tenant_id, workspace_id, task_id, scan_type, status, result, expires_at)
        VALUES ($1, $2::uuid, $3::uuid, $4, $5, $6, now() + make_interval(secs => $7))
        RETURNING id::text
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(task_id)
    .bind(scan_type)
    .bind(&result.status)
    .bind(&value)
    .bind(SCAN_TASK_TTL_SECONDS)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| map_uuid(error, "workspace"))?;
    tx.commit().await?;
    Ok(Some(inserted.0))
}

/// Mark a task failed with an error message.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed id and `AppError::Database` when the update fails.
pub async fn fail_task(
    pool: &PgPool,
    tenant: &str,
    task_id: &str,
    error: &str,
) -> Result<(), AppError> {
    let bounded: String = error.chars().take(2_000).collect();
    sqlx::query(
        r"
        UPDATE security_scan_tasks
        SET status = 'failed', error = $3, completed_at = now()
        WHERE task_id = $2::uuid AND tenant_id = $1 AND status IN ('queued', 'running')
        ",
    )
    .bind(tenant)
    .bind(task_id)
    .bind(bounded)
    .execute(pool)
    .await
    .map_err(|error| map_uuid(error, "task"))?;
    Ok(())
}

/// Metadata of a stored synchronous scan result.
#[derive(Debug, Clone)]
pub struct StoredResultMeta {
    /// Result id.
    pub id: String,
    /// Creation time (RFC 3339 UTC).
    pub created_at: String,
    /// Expiry time (RFC 3339 UTC).
    pub expires_at: String,
}

#[derive(sqlx::FromRow)]
struct StoredMetaRow {
    id: String,
    created_at: String,
    expires_at: String,
}

/// Store a synchronous scan/quick/report result.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed workspace id and `AppError::Database` when the insert
/// fails.
pub async fn insert_result(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    task_id: Option<&str>,
    scan_type: &str,
    result: &ScanResult,
) -> Result<StoredResultMeta, AppError> {
    let value = serde_json::to_value(result).map_err(|error| {
        AppError::BadRequest(format!("scan result is not serializable: {error}"))
    })?;
    let row: StoredMetaRow = sqlx::query_as(
        r#"
        INSERT INTO security_scan_results
            (tenant_id, workspace_id, task_id, scan_type, status, result, expires_at)
        VALUES ($1, $2::uuid, $3::uuid, $4, $5, $6, now() + make_interval(secs => $7))
        RETURNING id::text AS id,
                  to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
                  to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS expires_at
        "#,
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(task_id)
    .bind(scan_type)
    .bind(&result.status)
    .bind(&value)
    .bind(SCAN_TASK_TTL_SECONDS)
    .fetch_one(pool)
    .await
    .map_err(|error| map_uuid(error, "workspace"))?;
    Ok(StoredResultMeta {
        id: row.id,
        created_at: row.created_at,
        expires_at: row.expires_at,
    })
}

/// One async task row as read for polling.
#[derive(Debug, Clone)]
pub struct TaskRecord {
    /// Task id.
    pub task_id: String,
    /// Workspace id.
    pub workspace_id: Option<String>,
    /// Stored state (`queued`, `running`, `completed`, `failed`, `expired`).
    pub status: String,
    /// Stored result JSON when completed.
    pub result: Option<Value>,
    /// Error text when failed.
    pub error: Option<String>,
    /// Creation time.
    pub created_at: String,
    /// Start time.
    pub started_at: Option<String>,
    /// Completion time.
    pub completed_at: Option<String>,
    /// Expiry time.
    pub expires_at: String,
    /// True when the TTL has elapsed or status is `expired`.
    pub expired: bool,
}

/// Result of polling a task id.
#[allow(clippy::large_enum_variant)] // reason: one poll result carries the full task record.
#[derive(Debug, Clone)]
pub enum TaskPoll {
    /// No row exists for this task id for this tenant (unknown or owned by another tenant).
    Unknown,
    /// The tenant's task row.
    Found(TaskRecord),
}

#[derive(sqlx::FromRow)]
struct TaskRow {
    task_id: String,
    workspace_id: Option<String>,
    status: String,
    result: Option<Value>,
    error: Option<String>,
    created_at: String,
    started_at: Option<String>,
    completed_at: Option<String>,
    expires_at: String,
    expired: bool,
}

/// Poll one async scan task by id, tenant-scoped in SQL. A task owned by another tenant and an
/// unknown id both answer [`TaskPoll::Unknown`], so the id cannot act as an existence oracle.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed task id and `AppError::Database` when the read fails.
pub async fn poll_task(pool: &PgPool, tenant: &str, task_id: &str) -> Result<TaskPoll, AppError> {
    let row: Option<TaskRow> = sqlx::query_as(
        r#"
        SELECT task_id::text AS task_id,
               workspace_id::text AS workspace_id,
               status,
               result,
               error,
               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
               to_char(started_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS started_at,
               to_char(completed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS completed_at,
               to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS expires_at,
               (expires_at <= now() OR status = 'expired') AS expired
        FROM security_scan_tasks
        WHERE task_id = $2::uuid AND tenant_id = $1
        "#,
    )
    .bind(tenant)
    .bind(task_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| map_uuid(error, "task"))?;
    let Some(row) = row else {
        return Ok(TaskPoll::Unknown);
    };
    Ok(TaskPoll::Found(TaskRecord {
        task_id: row.task_id,
        workspace_id: row.workspace_id,
        status: row.status,
        result: row.result,
        error: row.error,
        created_at: row.created_at,
        started_at: row.started_at,
        completed_at: row.completed_at,
        expires_at: row.expires_at,
        expired: row.expired,
    }))
}

/// A stored scan result read by id.
#[derive(Debug, Clone)]
pub struct StoredResultRecord {
    /// Result id.
    pub id: String,
    /// Workspace id.
    pub workspace_id: Option<String>,
    /// Scan type (`full`, `quick`, `targeted`, `report`).
    pub scan_type: String,
    /// Stored status (`success`, `degraded`).
    pub status: String,
    /// Stored scan result JSON.
    pub result: Value,
    /// Creation time.
    pub created_at: String,
    /// Expiry time.
    pub expires_at: String,
    /// True when the stored result has expired.
    pub expired: bool,
}

#[derive(sqlx::FromRow)]
struct StoredRow {
    id: String,
    workspace_id: Option<String>,
    scan_type: String,
    status: String,
    result: Value,
    created_at: String,
    expires_at: String,
    expired: bool,
}

/// Read a stored scan result by id, tenant-scoped.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed result id and `AppError::Database` when the read fails.
pub async fn get_stored_result(
    pool: &PgPool,
    tenant: &str,
    result_id: &str,
) -> Result<Option<StoredResultRecord>, AppError> {
    let row: Option<StoredRow> = sqlx::query_as(
        r#"
        SELECT id::text AS id,
               workspace_id::text AS workspace_id,
               scan_type,
               status,
               result,
               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
               to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS expires_at,
               (expires_at IS NOT NULL AND expires_at <= now()) AS expired
        FROM security_scan_results
        WHERE id = $2::uuid AND tenant_id = $1
        "#,
    )
    .bind(tenant)
    .bind(result_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| map_uuid(error, "result"))?;
    Ok(row.map(|row| StoredResultRecord {
        id: row.id,
        workspace_id: row.workspace_id,
        scan_type: row.scan_type,
        status: row.status,
        result: row.result,
        created_at: row.created_at,
        expires_at: row.expires_at,
        expired: row.expired,
    }))
}

/// Parse a stored result JSON value into a [`ScanResult`].
///
/// # Errors
///
/// `AppError::Unavailable` when the stored JSON cannot be decoded as a scan result.
pub fn decode_result(value: Value) -> Result<ScanResult, AppError> {
    serde_json::from_value(value).map_err(|error| {
        AppError::Unavailable(format!("stored scan result is unreadable: {error}"))
    })
}

/// Build the tenant-scoped not-found error for a task id.
#[must_use]
pub fn task_not_found(task_id: &str) -> AppError {
    AppError::coded(
        StatusCode::NOT_FOUND,
        "task_not_found",
        format!("scan task {task_id}"),
    )
}

/// Build the tenant-scoped not-found error for a stored result id.
#[must_use]
pub fn result_not_found(result_id: &str) -> AppError {
    AppError::coded(
        StatusCode::NOT_FOUND,
        "result_not_found",
        format!("stored scan result {result_id}"),
    )
}
