//! Postgres access. Runtime queries only (never the compile-time macros), so the build needs no
//! database and `--locked` stays valid.
//!
//! Every read is tenant-scoped: a job created by tenant A is `404` to tenant B, never `403`
//! (existence is not leaked across tenants).

use serde_json::{Value, json};
use sqlx::PgPool;

use crate::domain::{Job, JobContext, JobError, JobInput, JobKind, JobStatus, Timings};
use crate::error::AppError;
use crate::job_tier::JobTier;
use crate::submission::Admission;

/// One row of `jobs` in wire shape. Timestamps arrive as RFC 3339 text from Postgres.
#[derive(Debug, sqlx::FromRow)]
pub struct JobRow {
    pub id: String,
    pub kind: String,
    pub status: String,
    pub cancel_requested: bool,
    pub workspace_id: Option<String>,
    pub result: Option<Value>,
    pub error: Option<Value>,
    pub context: Value,
    pub tier: Option<String>,
    pub escalation: Option<Value>,
    pub queued_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub duration_ms: Option<i64>,
}

impl TryFrom<JobRow> for Job {
    type Error = AppError;

    fn try_from(row: JobRow) -> Result<Self, Self::Error> {
        let kind = JobKind::parse(&row.kind)
            .ok_or_else(|| AppError::Unavailable(format!("unknown job kind {:?}", row.kind)))?;
        let status = JobStatus::parse(&row.status)
            .ok_or_else(|| AppError::Unavailable(format!("unknown job status {:?}", row.status)))?;
        let error = row
            .error
            .map(serde_json::from_value::<JobError>)
            .transpose()
            .map_err(|e| AppError::Unavailable(format!("corrupt job error payload: {e}")))?;
        let context: JobContext = if row.context.is_null() {
            JobContext::default()
        } else {
            serde_json::from_value(row.context)
                .map_err(|e| AppError::Unavailable(format!("corrupt job context payload: {e}")))?
        };
        Ok(Job {
            id: row.id,
            kind,
            status,
            cancel_requested: row.cancel_requested,
            workspace_id: row.workspace_id,
            result: row.result,
            error,
            context: (!context.is_empty()).then_some(context),
            tier: row.tier.as_deref().map(|tier| JobTier::from_db(Some(tier))),
            escalation: row.escalation,
            timings: Timings {
                queued_at: row.queued_at,
                started_at: row.started_at,
                finished_at: row.finished_at,
                duration_ms: row.duration_ms,
            },
        })
    }
}

/// The select list every read shares; `$1` is always the tenant.
const JOB_COLUMNS: &str = r#"
    id::text AS id,
    kind,
    status,
    cancel_requested,
    workspace_id::text AS workspace_id,
    result,
    error,
    context,
    tier,
    escalation,
    to_char(queued_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS queued_at,
    to_char(started_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS started_at,
    to_char(finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS finished_at,
    CASE
        WHEN started_at IS NOT NULL AND finished_at IS NOT NULL
        THEN (EXTRACT(EPOCH FROM (finished_at - started_at)) * 1000)::bigint
    END AS duration_ms
"#;

/// The select list the jobs list route uses: the same columns as `JOB_COLUMNS` with the result
/// payload replaced by `NULL::jsonb`. List rows are summaries and never read or serialize the
/// full result; full results stay available through [`get_job`] (`POST /api/jobs/status`,
/// `GET /api/jobs/{id}`) and the artifact routes. `NULL::jsonb` keeps [`JobRow`] unchanged, and
/// `Job.result` skips `None` on the wire, so list rows omit the field entirely.
const JOB_SUMMARY_COLUMNS: &str = r#"
    id::text AS id,
    kind,
    status,
    cancel_requested,
    workspace_id::text AS workspace_id,
    NULL::jsonb AS result,
    error,
    context,
    tier,
    escalation,
    to_char(queued_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS queued_at,
    to_char(started_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS started_at,
    to_char(finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS finished_at,
    CASE
        WHEN started_at IS NOT NULL AND finished_at IS NOT NULL
        THEN (EXTRACT(EPOCH FROM (finished_at - started_at)) * 1000)::bigint
    END AS duration_ms
"#;

/// Create a job. A repeated `idempotency_key` for the same tenant returns the original job.
///
/// # Errors
///
/// `AppError::NotFound` when `workspace_id` is not owned by the tenant, `AppError::Conflict`
/// when the insert conflicts but no `idempotency_key` was supplied, `AppError::Unavailable`
/// when the stored row cannot be decoded, and `AppError::Database` when Postgres fails.
#[allow(clippy::too_many_arguments)] // reason: one insert contract; callers pass the job fields.
pub async fn create_job(
    pool: &PgPool,
    tenant: &str,
    kind: JobKind,
    workspace_id: Option<&str>,
    input: &Value,
    idempotency_key: Option<&str>,
    timeout_seconds: u32,
    request_hash: &str,
) -> Result<Job, AppError> {
    let request = NewJob {
        kind,
        workspace_id,
        input,
        context: &JobContext::default(),
        tier: None,
        idempotency_key,
        timeout_seconds,
        request_hash,
    };
    insert_job(pool, tenant, &request, None).await
}

/// One job to store. `context` is bounded and display-only: it is echoed on every job read and never
/// takes part in idempotency checks, so a replay returns the original job with its own context.
#[derive(Debug, Clone, Copy)]
pub struct NewJob<'a> {
    pub kind: JobKind,
    pub workspace_id: Option<&'a str>,
    pub input: &'a Value,
    pub context: &'a JobContext,
    /// The tier the caller asked for, if any. It may only be heavier than the job's own.
    pub tier: Option<JobTier>,
    pub idempotency_key: Option<&'a str>,
    pub timeout_seconds: u32,
    pub request_hash: &'a str,
}

/// Create a job a caller submits: [`create_job`], and in the same transaction the checks of
/// [`crate::submission::admit`] on `typed`, the parsed form of `request.input`. A replay of an
/// idempotency key returns the original job without them: what they look at may have changed since.
///
/// # Errors
///
/// The errors of [`create_job`] and of [`crate::submission::admit`], and `invalid_job_input` (400) for
/// a `request.tier` the job may not have; no job exists then.
pub async fn submit_job(
    pool: &PgPool,
    tenant: &str,
    request: &NewJob<'_>,
    typed: &JobInput,
) -> Result<Job, AppError> {
    insert_job(pool, tenant, request, Some(typed)).await
}

/// The tier a new job gets, or the refusal of the one its caller asked for.
fn admitted_tier(request: &NewJob<'_>) -> Result<JobTier, AppError> {
    JobTier::resolve(request.kind, request.input, request.tier).map_err(|error| {
        AppError::coded(
            axum::http::StatusCode::BAD_REQUEST,
            error.code,
            error.message,
        )
    })
}

/// The job's tier is classified here, from the kind and the input that are stored, so no route can
/// create a job without one.
async fn insert_job(
    pool: &PgPool,
    tenant: &str,
    request: &NewJob<'_>,
    admit: Option<&JobInput>,
) -> Result<Job, AppError> {
    let NewJob {
        kind,
        workspace_id,
        input,
        context,
        tier: _,
        idempotency_key,
        timeout_seconds,
        request_hash,
    } = *request;
    let tier = admitted_tier(request)?;
    if let Some(ws) = workspace_id {
        let owned: Option<(String,)> = sqlx::query_as(
            "SELECT id::text FROM workspaces WHERE id = $1::uuid AND tenant_id = $2",
        )
        .bind(ws)
        .bind(tenant)
        .fetch_optional(pool)
        .await?;
        if owned.is_none() {
            return Err(AppError::NotFound(format!("workspace {ws}")));
        }
    }

    let mut tx = pool.begin().await?;
    if let Some(key) = idempotency_key {
        // Serialise concurrent creates with the same tenant+key in this transaction.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1)::bigint)")
            .bind(format!("{tenant}:{key}"))
            .execute(&mut *tx)
            .await?;
        let existing: Option<(String, Option<String>)> = sqlx::query_as(
            r"
            SELECT id::text, request_hash FROM jobs
            WHERE tenant_id = $1 AND idempotency_key = $2
              AND status IN ('queued', 'running', 'succeeded')
            ORDER BY queued_at DESC
            LIMIT 1
            ",
        )
        .bind(tenant)
        .bind(key)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some((id, stored_hash)) = existing {
            if let Some(stored) = stored_hash
                && stored != request_hash
            {
                return Err(AppError::coded(
                    axum::http::StatusCode::CONFLICT,
                    "idempotency_conflict",
                    format!("idempotency_key {key:?} was already used for a different request"),
                ));
            }
            let sql =
                format!("SELECT {JOB_COLUMNS} FROM jobs WHERE id = $2::uuid AND tenant_id = $1");
            let row: JobRow = sqlx::query_as(sqlx::AssertSqlSafe(sql))
                .bind(tenant)
                .bind(&id)
                .fetch_one(&mut *tx)
                .await?;
            tx.commit().await?;
            return Job::try_from(row);
        }
    }

    let admission = match admit {
        Some(typed) => crate::submission::admit(&mut tx, tenant, kind, typed).await?,
        None => Admission::default(),
    };
    let context = serde_json::to_value(context)
        .map_err(|e| AppError::Unavailable(format!("cannot serialize job context: {e}")))?;
    let sql = format!(
        r"
        INSERT INTO jobs
            (tenant_id, kind, workspace_id, input, context, idempotency_key, request_hash,
             timeout_seconds, workspace_revisions, workspace_ref, tier)
        VALUES ($1, $2, $3::uuid, $4, $5, $6, $7, $8, $9, $10, $11)
        RETURNING {JOB_COLUMNS}
        "
    );
    let row: JobRow = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant)
        .bind(kind.as_str())
        .bind(workspace_id)
        .bind(input)
        .bind(&context)
        .bind(idempotency_key)
        .bind(request_hash)
        .bind(i64::from(timeout_seconds))
        .bind(Value::Object(admission.revisions))
        .bind(admission.workspace_ref)
        .bind(tier.as_str())
        .fetch_one(&mut *tx)
        .await?;
    append_event_on(&mut tx, &row.id, "queued", &json!({})).await?;
    tx.commit().await?;
    Job::try_from(row)
}

/// Clear idempotency keys on terminal jobs older than the retention window, so a key is reused
/// after retention without a unique-index conflict.
///
/// # Errors
///
/// `AppError::Database` when the update fails.
pub async fn expire_idempotency_keys(
    pool: &PgPool,
    older_than_seconds: i64,
) -> Result<u64, AppError> {
    let outcome = sqlx::query(
        r"
        UPDATE jobs SET idempotency_key = NULL, request_hash = NULL
        WHERE idempotency_key IS NOT NULL
          AND status NOT IN ('queued', 'running')
          AND finished_at IS NOT NULL
          AND finished_at < now() - make_interval(secs => $1)
        ",
    )
    .bind(older_than_seconds)
    .execute(pool)
    .await?;
    Ok(outcome.rows_affected())
}

/// Read one job, tenant-scoped.
///
/// # Errors
///
/// `AppError::BadRequest` for an id that is not a UUID, `AppError::NotFound` when the tenant
/// does not own the job, `AppError::Unavailable` when the row cannot be decoded, and
/// `AppError::Database` when the query fails.
pub async fn get_job(pool: &PgPool, tenant: &str, id: &str) -> Result<Job, AppError> {
    let sql = format!("SELECT {JOB_COLUMNS} FROM jobs WHERE id = $2::uuid AND tenant_id = $1");
    let row = sqlx::query_as::<_, JobRow>(sqlx::AssertSqlSafe(sql))
        .bind(tenant)
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(ref db) if db.code().as_deref() == Some("22P02") => {
                AppError::BadRequest(format!("invalid job id: {id}"))
            }
            other => AppError::Database(other),
        })?
        .ok_or_else(|| AppError::NotFound(format!("job {id}")))?;
    Job::try_from(row)
}

/// List jobs for a tenant, newest first, with optional kind/status, context and workspace filters.
/// The cursor is the id of the last job already read; jobs queued later never shift a page.
/// `workspace_id` matches a job whose source, or one of whose sources, is that workspace.
/// `project_id` and `action_id` match `context->>'project_id'` / `context->>'action_id'`; jobs
/// without context never match a context filter.
///
/// Rows are summaries: each returned [`Job`] carries `result: None`, which is omitted on the
/// wire. The result column is not read, so a page stays small even when individual results are
/// large; use [`get_job`] for the full result.
///
/// # Errors
///
/// `AppError::BadRequest` for an `after` that is not one of the tenant's jobs, `AppError::Unavailable` when a stored row
/// cannot be decoded, and `AppError::Database` when the query fails.
#[allow(clippy::too_many_arguments)] // reason: one list contract; every filter is its own bind.
pub async fn list_jobs(
    pool: &PgPool,
    tenant: &str,
    limit: u32,
    after: Option<&str>,
    kind: Option<JobKind>,
    status: Option<JobStatus>,
    project_id: Option<&str>,
    action_id: Option<&str>,
    workspace_id: Option<&str>,
) -> Result<(Vec<Job>, bool), AppError> {
    if let Some(cursor) = after {
        // Without this an unknown cursor would compare as NULL and read as an empty last page.
        let known: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM jobs WHERE tenant_id = $1 AND id::text = lower($2))",
        )
        .bind(tenant)
        .bind(cursor)
        .fetch_one(pool)
        .await?;
        if !known {
            return Err(AppError::BadRequest(format!(
                "invalid job cursor: {cursor}"
            )));
        }
    }
    // The sort names the table: a bare `queued_at` is the output column, which is text rounded to
    // seconds, while the cursor compares the exact time.
    let sql = format!(
        r"
        SELECT {JOB_SUMMARY_COLUMNS} FROM jobs
        WHERE tenant_id = $1
          AND ($3::uuid IS NULL OR (queued_at, id) < (
              SELECT cursor.queued_at, cursor.id FROM jobs cursor WHERE cursor.id = $3::uuid
          ))
          AND ($4::text IS NULL OR kind = $4)
          AND ($5::text IS NULL OR status = $5)
          AND ($6::text IS NULL OR context->>'project_id' = $6)
          AND ($7::text IS NULL OR context->>'action_id' = $7)
          AND ($8::text IS NULL OR workspace_id::text = $8 OR input->'source'->>'id' = $8
               OR input->'sources' @> jsonb_build_array(
                   jsonb_build_object('source', jsonb_build_object('id', $8::text))))
        ORDER BY jobs.queued_at DESC, jobs.id DESC
        LIMIT $2
        "
    );
    let rows: Vec<JobRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant)
        .bind(i64::from(limit) + 1)
        .bind(after)
        .bind(kind.map(JobKind::as_str))
        .bind(status.map(JobStatus::as_str))
        .bind(project_id)
        .bind(action_id)
        .bind(workspace_id)
        .fetch_all(pool)
        .await?;
    let has_more = rows.len() > limit as usize;
    let jobs: Vec<Job> = rows
        .into_iter()
        .take(limit as usize)
        .map(Job::try_from)
        .collect::<Result<_, _>>()?;
    Ok((jobs, has_more))
}

/// Ask a queued job to stop. Terminal jobs are returned unchanged.
///
/// A job the reaper put back in the queue may still have a running Pod. It becomes a `running` row
/// with a lapsed lease again, so it keeps its place under the heavy cap until the worker's reaper
/// has deleted that Pod and ended the job.
///
/// # Errors
///
/// `AppError::BadRequest` for an id that is not a UUID, `AppError::Database` when the update
/// fails, plus every error [`get_job`] returns for a job that is already terminal or unknown.
pub async fn cancel_job(pool: &PgPool, tenant: &str, id: &str) -> Result<Job, AppError> {
    let sql = format!(
        r"
        UPDATE jobs
        SET cancel_requested = true,
            status = CASE WHEN status <> 'queued' THEN status
                          WHEN {LEASE_LAPSED} THEN 'running' ELSE 'cancelled' END,
            lease_expires_at = CASE WHEN status = 'queued' AND {LEASE_LAPSED} THEN now()
                                    ELSE lease_expires_at END,
            finished_at = CASE WHEN status = 'queued' AND NOT {LEASE_LAPSED} THEN now()
                               ELSE finished_at END
        WHERE id = $2::uuid AND tenant_id = $1 AND status IN ('queued', 'running')
        RETURNING {JOB_COLUMNS}
        "
    );
    let mut tx = pool.begin().await?;
    let updated: Option<JobRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| map_job_id_error(error, id))?;
    let Some(row) = updated else {
        // Already terminal or unknown: return the current state, still tenant-scoped.
        tx.rollback().await?;
        return get_job(pool, tenant, id).await;
    };
    let job = Job::try_from(row)?;
    // A queued job becomes terminal here; a running job stays `running` until the worker
    // confirms. Only the terminal transition writes a lifecycle event.
    if job.status == JobStatus::Cancelled {
        append_event_on(
            &mut tx,
            &job.id,
            "cancelled",
            &terminal_payload(JobStatus::Cancelled.as_str()),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(job)
}

/// The fencing token for one claim: `<worker_id>/<uuid>`, minted by [`claim_job`].
///
/// A newtype rather than a bare `String`, so a call site that still passes the process
/// `worker_id` — identical across every slot and every retry — does not compile. Every lease
/// mutation is scoped to exactly one claim, and a stale slot can never write through a token
/// that a re-lease has already replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseOwner(String);

impl LeaseOwner {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for LeaseOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A claimed job, everything the worker needs to start.
#[derive(Debug, Clone)]
pub struct JobClaim {
    pub id: String,
    pub tenant_id: String,
    pub kind: JobKind,
    pub workspace_id: Option<String>,
    pub input: Value,
    pub timeout_seconds: i64,
    pub attempts: i32,
    /// How often a worker that was told to stop left this job; those claims used no attempt.
    pub shutdowns: i32,
    pub tier: JobTier,
    /// This is the one heavy retry of a light job that ran out of memory.
    pub escalated: bool,
    /// The fencing token for this claim; every lease mutation presents it.
    pub lease_owner: LeaseOwner,
}

impl JobClaim {
    /// Whether an earlier claim may have done part of the work, or left a Pod.
    #[must_use]
    pub fn ran_before(&self) -> bool {
        self.attempts > 1 || self.shutdowns > 0
    }
}

/// Row shape of the claim statement, before the kind is validated.
#[derive(Debug, sqlx::FromRow)]
struct ClaimRow {
    id: String,
    tenant_id: String,
    kind: String,
    workspace_id: Option<String>,
    input: Value,
    /// The column is `integer`; the claim casts it to `bigint`, because sqlx rejects a decode
    /// whose Rust type widens the SQL column type.
    timeout_seconds: i64,
    attempts: i32,
    shutdowns: i32,
    tier: Option<String>,
    escalated: bool,
    lease_owner: String,
}

/// SQL: this queued row lost its lease, so its Pod may still run. The reaper leaves `not_before`
/// NULL, while a retry ([`requeue_job`]) always sets it, after its Pod is gone.
const LEASE_LAPSED: &str = "(attempts > 0 AND not_before IS NULL)";

/// SQL: this row may run in a light slot. `$7` is [`Slot::light_kinds`].
const LIGHT: &str = "(tier = 'light' AND ($7::text[] IS NULL OR kind = ANY($7)))";
/// SQL: this row counts under the heavy cap. A tier this build does not know counts too, and with
/// [`Slot::light_kinds`] so does everything that is not [`LIGHT`].
const HEAVY: &str = "(COALESCE(tier, 'heavy') NOT IN ('light', 'wait')
     OR ($7::text[] IS NOT NULL AND (tier = 'wait' OR kind <> ALL($7))))";

/// How many worker shutdowns may leave one job without using an attempt. Later ones do use one, so
/// repeated deployments cannot keep a job in the queue for ever.
pub const MAX_FREE_SHUTDOWNS: i32 = 10;

/// Advisory lock that serialises the claims of all general slots, in every worker.
const HEAVY_CLAIM_LOCK: i64 = 4_204_171_003;

/// Which light jobs a worker slot may claim.
#[derive(Debug, Clone, Copy)]
pub enum LightJobs<'a> {
    None,
    Only(&'a [JobKind]),
    Except(&'a [JobKind]),
    All,
}

/// Which jobs a worker slot may claim, by the tier on the job row.
#[derive(Debug, Clone, Copy)]
pub struct Slot<'a> {
    pub light: LightJobs<'a>,
    /// Jobs that only wait (`ci_wait`).
    pub wait: bool,
    /// A heavy job is claimed only while fewer than this many heavy jobs run in all workers
    /// together. Zero: this slot takes no heavy job.
    pub heavy_cap: usize,
    /// Set on every slot of a worker that has no memory floor: only light jobs of these kinds are
    /// light. All others count as heavy, `ci_wait` too, and a job stored as light that is claimed
    /// as heavy is stored as heavy from then on, because it runs in a large Pod.
    pub light_kinds: Option<&'a [JobKind]>,
}

fn kind_names(kinds: &[JobKind]) -> Vec<&'static str> {
    kinds.iter().map(|kind| kind.as_str()).collect()
}

/// Claim one queued job of any kind, with no cap on heavy jobs; a worker uses [`claim_job_of`].
/// The lock is released on commit, so the lease (not the row lock) is what keeps two workers off
/// the same job.
///
/// The owner is minted in the same statement — `worker_id/gen_random_uuid()` — so two claims by
/// the same process never share a fencing token, and a stale slot cannot heartbeat, complete,
/// fail or cancel a job after the reaper has handed it to a new claim.
///
/// # Errors
///
/// `AppError::Database` when the claim query fails, and `AppError::Unavailable` when the
/// claimed row carries a job kind this build does not know.
pub async fn claim_job(
    pool: &PgPool,
    worker_id: &str,
    lease_seconds: i64,
) -> Result<Option<JobClaim>, AppError> {
    let slot = Slot {
        light: LightJobs::All,
        wait: true,
        heavy_cap: usize::MAX,
        light_kinds: None,
    };
    claim_job_of(pool, worker_id, lease_seconds, slot).await
}

/// [`claim_job`] for one worker slot. Every slot uses the same statement, so two claims can never
/// take the same row.
///
/// A heavy job holds its place under the cap from its claim until its row is terminal or waits for
/// a retry: while it is `running`, with a valid or a lapsed lease, and while it is queued again
/// after its lease lapsed, because its Pod may still run. Such a requeued job is claimed first, so
/// that its Pod is adopted, and no other heavy job can take its place. Light jobs are not held up.
///
/// # Errors
///
/// As [`claim_job`].
pub async fn claim_job_of(
    pool: &PgPool,
    worker_id: &str,
    lease_seconds: i64,
    slot: Slot<'_>,
) -> Result<Option<JobClaim>, AppError> {
    let heavy_cap = i64::try_from(slot.heavy_cap).unwrap_or(i64::MAX);
    // The listed kinds, and whether they are the ones to take or the ones to leave.
    let (listed, take_listed) = match slot.light {
        LightJobs::None => (Vec::new(), true),
        LightJobs::Only(kinds) => (kind_names(kinds), true),
        LightJobs::Except(kinds) => (kind_names(kinds), false),
        LightJobs::All => (Vec::new(), false),
    };
    let mut tx = pool.begin().await?;
    if heavy_cap > 0 {
        // Taken in its own statement: the claim below then sees every claim committed before it.
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(HEAVY_CLAIM_LOCK)
            .execute(&mut *tx)
            .await?;
    }
    let sql = format!(
        r"
        WITH heavy AS (
            SELECT count(*) FILTER (WHERE status = 'running') AS running, count(*) AS held
            FROM jobs
            WHERE {HEAVY}
              AND (status = 'running'
                   OR (status = 'queued' AND cancel_requested = false AND {LEASE_LAPSED}))
        )
        UPDATE jobs
        SET status = 'running',
            lease_owner = $1 || '/' || gen_random_uuid()::text,
            lease_expires_at = now() + make_interval(secs => $2),
            started_at = COALESCE(started_at, now()),
            not_before = NULL,
            attempts = attempts + CASE WHEN interrupted THEN 0 ELSE 1 END,
            interrupted = false,
            tier = CASE WHEN tier = 'light' AND kind <> ALL($7) THEN 'heavy' ELSE tier END
        WHERE id = (
            SELECT id FROM jobs, heavy
            WHERE status = 'queued' AND cancel_requested = false
              AND (not_before IS NULL OR not_before <= now())
              AND (({LIGHT} AND (kind = ANY($3)) = $4)
                   OR (tier = 'wait' AND $5)
                   OR ({HEAVY}
                       AND CASE WHEN {LEASE_LAPSED} THEN heavy.running ELSE heavy.held END < $6))
            ORDER BY ({HEAVY} AND {LEASE_LAPSED}) DESC, queued_at
            LIMIT 1
            FOR UPDATE OF jobs SKIP LOCKED
        )
        RETURNING id::text, tenant_id, kind, workspace_id::text, input, timeout_seconds::bigint,
                  attempts, shutdowns, tier, escalation IS NOT NULL AS escalated, lease_owner
        "
    );
    let row: Option<ClaimRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(worker_id)
        .bind(lease_seconds)
        .bind(listed)
        .bind(take_listed)
        .bind(slot.wait && slot.light_kinds.is_none())
        .bind(heavy_cap)
        .bind(slot.light_kinds.map(kind_names))
        .fetch_optional(&mut *tx)
        .await?;
    tx.commit().await?;

    row.map(
        |ClaimRow {
             id,
             tenant_id,
             kind,
             workspace_id,
             input,
             timeout_seconds,
             attempts,
             shutdowns,
             tier,
             escalated,
             lease_owner,
         }| {
            let kind = JobKind::parse(&kind)
                .ok_or_else(|| AppError::Unavailable(format!("unknown job kind {kind:?}")))?;
            Ok(JobClaim {
                id,
                tenant_id,
                kind,
                workspace_id,
                input,
                timeout_seconds,
                attempts,
                shutdowns,
                tier: JobTier::from_db(tier.as_deref()),
                escalated,
                lease_owner: LeaseOwner::new(lease_owner),
            })
        },
    )
    .transpose()
}

/// Extend the lease. Returns false when this claim no longer owns the job.
///
/// # Errors
///
/// `AppError::Database` when the update fails.
pub async fn heartbeat(
    pool: &PgPool,
    owner: &LeaseOwner,
    id: &str,
    lease_seconds: i64,
) -> Result<bool, AppError> {
    let result = sqlx::query(
        r"
        UPDATE jobs SET lease_expires_at = now() + make_interval(secs => $3)
        WHERE id = $1::uuid AND lease_owner = $2 AND status = 'running'
        ",
    )
    .bind(id)
    .bind(owner.as_str())
    .bind(lease_seconds)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// The job status a runner result maps to.
///
/// The runner always writes its verdict as `result.status`; the job row's `status` is the
/// column every consumer keys on, so the two must not be allowed to disagree. Anything this
/// function does not recognise maps to `failed`: a result without a readable verdict is not
/// evidence that the job passed.
#[must_use]
pub fn completed_status(result: &Value) -> &'static str {
    match result.get("status").and_then(Value::as_str) {
        Some("succeeded") => "succeeded",
        Some("cancelled") => "cancelled",
        Some("unsupported") => "unsupported",
        Some("timeout") => "timed_out",
        _ => "failed",
    }
}

/// Mark a claimed job finished, with the status its own result declares. Only its current owner
/// may do so.
///
/// # Errors
///
/// `AppError::Database` when the update fails.
pub async fn complete_job(
    pool: &PgPool,
    owner: &LeaseOwner,
    id: &str,
    result: &Value,
) -> Result<bool, AppError> {
    let status = completed_status(result);
    let mut tx = pool.begin().await?;
    let outcome = sqlx::query(
        r"
        UPDATE jobs
        SET status = $4, error = NULL,
            result = CASE WHEN escalation IS NULL THEN $3
                          ELSE $3 || jsonb_build_object('escalation', escalation) END,
            finished_at = now(), lease_owner = NULL, lease_expires_at = NULL
        WHERE id = $1::uuid AND lease_owner = $2 AND status = 'running'
        ",
    )
    .bind(id)
    .bind(owner.as_str())
    .bind(result)
    .bind(status)
    .execute(&mut *tx)
    .await?;
    let completed = outcome.rows_affected() == 1;
    if completed {
        append_event_on(
            &mut tx,
            id,
            terminal_event_kind(status),
            &terminal_payload(status),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(completed)
}

/// Mark a claimed job failed.
///
/// # Errors
///
/// `AppError::Unavailable` when the error payload cannot be serialized, and
/// `AppError::Database` when the update fails.
pub async fn fail_job(
    pool: &PgPool,
    owner: &LeaseOwner,
    id: &str,
    error: &JobError,
) -> Result<bool, AppError> {
    let payload = serde_json::to_value(error)
        .map_err(|e| AppError::Unavailable(format!("cannot serialize job error: {e}")))?;
    // A Pod that outlived the job deadline is a timeout, not an ordinary failure. It is still a
    // terminal non-pass, but the distinct status is what lets a consumer tell "the work never
    // finished" from "the work finished and said no".
    let status = if error.code == "timeout" {
        "timed_out"
    } else {
        "failed"
    };
    let mut tx = pool.begin().await?;
    let outcome = sqlx::query(
        r"
        UPDATE jobs
        SET status = $4, error = $3,
            finished_at = now(), lease_owner = NULL, lease_expires_at = NULL
        WHERE id = $1::uuid AND lease_owner = $2 AND status = 'running'
        ",
    )
    .bind(id)
    .bind(owner.as_str())
    .bind(&payload)
    .bind(status)
    .execute(&mut *tx)
    .await?;
    let failed = outcome.rows_affected() == 1;
    if failed {
        append_event_on(
            &mut tx,
            id,
            terminal_event_kind(status),
            &terminal_payload(status),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(failed)
}

/// How long a job waits after its first failed attempt.
const RETRY_DELAY_SECONDS: f64 = 5.0;
/// The longest a job waits between two attempts.
const MAX_RETRY_DELAY_SECONDS: f64 = 60.0;

/// Put a claimed job back in the queue after a retryable failure, if its attempt budget has room.
///
/// Returns `false` when the budget is spent (`attempts >= max_attempts`), when the job was asked
/// to cancel, or when this claim no longer owns the row — the caller then records the terminal
/// failure (or the lease-lost path). A job whose worker was told to stop ([`mark_interrupted`])
/// keeps that mark here: a failure while the worker stops is put down to the deployment, so the next
/// claim uses no attempt. That claim clears the mark, so a crash after it does use one. The error is
/// kept on the queued row so a reader sees why the job is being retried; a later `complete_job`
/// clears it.
///
/// The job waits before it can be claimed again, so a short outage does not spend every attempt:
/// [`RETRY_DELAY_SECONDS`] after the first attempt and four times longer after each next one, or
/// the error's `details.retry_after_seconds` when that is longer, up to
/// [`MAX_RETRY_DELAY_SECONDS`]. The `retrying` event says how long.
///
/// # Errors
///
/// `AppError::Unavailable` when the error payload cannot be serialized, and
/// `AppError::Database` when the update fails.
pub async fn requeue_job(
    pool: &PgPool,
    owner: &LeaseOwner,
    id: &str,
    error: &JobError,
) -> Result<bool, AppError> {
    let payload = serde_json::to_value(error)
        .map_err(|e| AppError::Unavailable(format!("cannot serialize job error: {e}")))?;
    let retry_after = error
        .details
        .as_ref()
        .and_then(|details| details["retry_after_seconds"].as_f64())
        .unwrap_or(0.0);
    let mut tx = pool.begin().await?;
    let requeued: Option<(i64, bool)> = sqlx::query_as(
        r"
        UPDATE jobs
        SET status = 'queued', lease_owner = NULL, lease_expires_at = NULL, error = $3,
            not_before = now() + make_interval(secs => LEAST(
                GREATEST($4 * power(4.0::float8, LEAST(attempts - 1, 10)), $5), $6))
        WHERE id = $1::uuid AND lease_owner = $2 AND status = 'running'
          AND (attempts < max_attempts OR interrupted) AND cancel_requested = false
        RETURNING extract(epoch FROM not_before - now())::bigint, interrupted
        ",
    )
    .bind(id)
    .bind(owner.as_str())
    .bind(&payload)
    .bind(RETRY_DELAY_SECONDS)
    .bind(retry_after)
    .bind(MAX_RETRY_DELAY_SECONDS)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some((delay, interrupted)) = requeued {
        append_event_on(
            &mut tx,
            id,
            "retrying",
            &json!({
                "code": error.code,
                "message": error.message,
                "retryable": true,
                "retry_in_seconds": delay,
                "worker_stopping": interrupted,
            }),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(requeued.is_some())
}

/// Put a light job that ran out of memory back in the queue as a heavy job, once.
///
/// The change of tier is recorded on the row (`escalation`), in the `retrying` event, and by
/// [`complete_job`] in the result. Returns `false`, changing nothing, when the job is not light or
/// was escalated before, when its attempts are spent, when it was asked to cancel, or when this
/// claim no longer owns it. The caller deletes the light Pod first.
///
/// # Errors
///
/// `AppError::Unavailable` when the error payload cannot be serialized, and
/// `AppError::Database` when the update fails.
pub async fn escalate_job(
    pool: &PgPool,
    owner: &LeaseOwner,
    id: &str,
    error: &JobError,
) -> Result<bool, AppError> {
    let payload = serde_json::to_value(error)
        .map_err(|e| AppError::Unavailable(format!("cannot serialize job error: {e}")))?;
    let mut tx = pool.begin().await?;
    let escalation: Option<Value> = sqlx::query_scalar(
        r"
        UPDATE jobs
        SET status = 'queued', lease_owner = NULL, lease_expires_at = NULL, error = $3,
            interrupted = false, not_before = now(), tier = 'heavy',
            escalation = jsonb_build_object(
                'from', 'light', 'to', 'heavy', 'reason', $4::text, 'attempt', attempts)
        WHERE id = $1::uuid AND lease_owner = $2 AND status = 'running'
          AND tier = 'light' AND escalation IS NULL
          AND attempts < max_attempts AND cancel_requested = false
        RETURNING escalation
        ",
    )
    .bind(id)
    .bind(owner.as_str())
    .bind(&payload)
    .bind(&error.code)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(escalation) = &escalation {
        append_event_on(
            &mut tx,
            id,
            "retrying",
            &json!({
                "code": error.code,
                "message": error.message,
                "retryable": true,
                "retry_in_seconds": 0,
                "escalation": escalation,
            }),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(escalation.is_some())
}

/// Record that this worker was told to stop, on every job it still runs. The next claim of such a
/// job uses no attempt, and the reaper does not end it, at most [`MAX_FREE_SHUTDOWNS`] times.
/// A worker that dies without this call leaves no mark, so its jobs do use an attempt.
///
/// Returns how many jobs were marked; a job that is marked already is not counted again.
///
/// # Errors
///
/// `AppError::Database` when the update fails.
pub async fn mark_interrupted(pool: &PgPool, worker_id: &str) -> Result<u64, AppError> {
    let outcome = sqlx::query(
        r"
        UPDATE jobs SET interrupted = true, shutdowns = shutdowns + 1
        WHERE status = 'running' AND starts_with(lease_owner, $1 || '/')
          AND NOT interrupted AND shutdowns < $2
        ",
    )
    .bind(worker_id)
    .bind(MAX_FREE_SHUTDOWNS)
    .execute(pool)
    .await?;
    Ok(outcome.rows_affected())
}

/// Whether this job used up its one retry for an error with this `code`. A failure while its worker
/// stops, now or earlier, does not count: see [`requeue_job`].
///
/// # Errors
///
/// `AppError::Database` when the read fails.
pub async fn was_retried_for(pool: &PgPool, id: &str, code: &str) -> Result<bool, AppError> {
    Ok(sqlx::query_scalar(
        r"
        SELECT NOT EXISTS (SELECT 1 FROM jobs WHERE id = $1::uuid AND interrupted)
           AND EXISTS (
            SELECT 1 FROM job_events
            WHERE job_id = $1::uuid AND kind = 'retrying' AND payload ->> 'code' = $2
              AND payload ->> 'worker_stopping' IS DISTINCT FROM 'true'
        )
        ",
    )
    .bind(id)
    .bind(code)
    .fetch_one(pool)
    .await?)
}

/// Has this claim been asked to cancel? Losing the lease reads as `false`: the completion call
/// is rejected anyway, so the answer cannot decide an outcome by itself.
///
/// # Errors
///
/// `AppError::Database` when the read fails.
pub async fn cancel_requested(
    pool: &PgPool,
    owner: &LeaseOwner,
    id: &str,
) -> Result<bool, AppError> {
    let row: Option<(bool,)> = sqlx::query_as(
        r"
        SELECT cancel_requested FROM jobs
        WHERE id = $1::uuid AND lease_owner = $2 AND status = 'running'
        ",
    )
    .bind(id)
    .bind(owner.as_str())
    .fetch_optional(pool)
    .await?;
    Ok(row.is_some_and(|(flag,)| flag))
}

/// Finish a claimed job as `cancelled`. Only its current owner may do so.
///
/// # Errors
///
/// `AppError::Database` when the update fails.
pub async fn cancel_claimed(pool: &PgPool, owner: &LeaseOwner, id: &str) -> Result<bool, AppError> {
    let mut tx = pool.begin().await?;
    let outcome = sqlx::query(
        r"
        UPDATE jobs
        SET status = 'cancelled', finished_at = now(),
            lease_owner = NULL, lease_expires_at = NULL
        WHERE id = $1::uuid AND lease_owner = $2 AND status = 'running'
        ",
    )
    .bind(id)
    .bind(owner.as_str())
    .execute(&mut *tx)
    .await?;
    let cancelled = outcome.rows_affected() == 1;
    if cancelled {
        append_event_on(
            &mut tx,
            id,
            terminal_event_kind("cancelled"),
            &terminal_payload("cancelled"),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(cancelled)
}

/// The jobs with a lapsed lease that [`reap_cancelled`] and [`reap_expired`] would end instead of
/// requeue, as `(id, kind)`. The worker deletes their Pods first.
///
/// # Errors
///
/// `AppError::Database` when the read fails.
pub async fn lapsed_to_end(pool: &PgPool) -> Result<Vec<(String, String)>, AppError> {
    Ok(sqlx::query_as(
        r"
        SELECT id::text, kind FROM jobs
        WHERE status = 'running' AND lease_expires_at < now()
          AND (cancel_requested = true OR (attempts >= max_attempts AND NOT interrupted))
        ",
    )
    .fetch_all(pool)
    .await?)
}

/// Requeue jobs whose lease expired with attempts left, or whose worker was shut down; fail
/// the rest. Returns (requeued, failed).
///
/// With `pod_gone`, only the jobs it names are failed: the others stay `running`, and count under
/// the heavy cap, until their Pod is deleted.
///
/// # Errors
///
/// `AppError::Database` when either update fails.
pub async fn reap_expired(
    pool: &PgPool,
    pod_gone: Option<&[String]>,
) -> Result<(u64, u64), AppError> {
    let mut tx = pool.begin().await?;
    let requeued = sqlx::query(
        r"
        UPDATE jobs
        SET status = 'queued', lease_owner = NULL, lease_expires_at = NULL
        WHERE status = 'running' AND lease_expires_at < now()
          AND (attempts < max_attempts OR interrupted)
          AND cancel_requested = false
        ",
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();

    let failed_ids: Vec<String> = sqlx::query_scalar(
        r"
        UPDATE jobs
        SET status = 'failed', finished_at = now(), lease_owner = NULL, lease_expires_at = NULL,
            error = jsonb_build_object(
                'code', 'lease_expired',
                'message', 'the worker stopped heartbeating and the attempt budget is spent',
                'retryable', false)
        WHERE status = 'running' AND lease_expires_at < now()
          AND attempts >= max_attempts AND NOT interrupted
          AND cancel_requested = false
          AND ($1::text[] IS NULL OR id::text = ANY($1))
        RETURNING id::text
        ",
    )
    .bind(pod_gone)
    .fetch_all(&mut *tx)
    .await?;
    for id in &failed_ids {
        append_event_on(
            &mut tx,
            id,
            terminal_event_kind("failed"),
            &terminal_payload("failed"),
        )
        .await?;
    }
    tx.commit().await?;

    Ok((
        requeued,
        u64::try_from(failed_ids.len()).unwrap_or(u64::MAX),
    ))
}

/// Turn cancel-requested jobs that can no longer run into terminal `cancelled` rows.
///
/// Run this BEFORE [`reap_expired`]. Otherwise the requeue would put such a job back to
/// `queued`, and [`claim_job`] skips `cancel_requested` rows forever — the job would never be
/// claimed and never reach a terminal state. `reap_expired` now refuses to touch a
/// cancel-requested row at all, but a row requeued by an older build can already be sitting in
/// `queued` with the flag set; the `queued` arm heals those.
///
/// With `pod_gone`, only the `running` jobs it names are ended, as in [`reap_expired`].
///
/// # Errors
///
/// `AppError::Database` when the update fails.
pub async fn reap_cancelled(pool: &PgPool, pod_gone: Option<&[String]>) -> Result<u64, AppError> {
    let mut tx = pool.begin().await?;
    let cancelled_ids: Vec<String> = sqlx::query_scalar(
        r"
        UPDATE jobs
        SET status = 'cancelled', finished_at = now(),
            lease_owner = NULL, lease_expires_at = NULL
        WHERE cancel_requested = true
          AND (status = 'queued'
               OR (status = 'running' AND lease_expires_at < now()
                   AND ($1::text[] IS NULL OR id::text = ANY($1))))
        RETURNING id::text
        ",
    )
    .bind(pod_gone)
    .fetch_all(&mut *tx)
    .await?;
    for id in &cancelled_ids {
        append_event_on(
            &mut tx,
            id,
            terminal_event_kind("cancelled"),
            &terminal_payload("cancelled"),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(u64::try_from(cancelled_ids.len()).unwrap_or(u64::MAX))
}

/// Fail the queued jobs that return changes for a workspace which has moved past the revision they
/// pin. Such a job can only end in `revision_conflict`; it need not wait for its turn to say so.
/// A job an earlier attempt already ran on that revision is left alone. Returns how many ended.
///
/// # Errors
///
/// `AppError::Database` when the update fails.
pub async fn fail_moved_pins(pool: &PgPool) -> Result<u64, AppError> {
    let mut tx = pool.begin().await?;
    let failed_ids: Vec<String> = sqlx::query_scalar(
        r#"
        WITH pinned AS (
            SELECT j.id, j.tenant_id, s.source ->> 'id' AS workspace_id,
                   (s.source ->> 'revision')::bigint AS revision
            FROM jobs j
            CROSS JOIN LATERAL (
                SELECT j.input -> 'source' AS source
                UNION ALL
                SELECT named -> 'source'
                FROM jsonb_array_elements(COALESCE(j.input -> 'sources', '[]'::jsonb)) named
            ) s
            WHERE j.status = 'queued' AND j.cancel_requested = false
              AND j.workspace_revisions = '{}'::jsonb
              AND (j.kind IN ('format', 'lock', 'github_op')
                   OR (j.kind = 'command' AND j.input @> '{"command": {"mutates": true}}')
                   OR (j.kind = 'dependency_upgrade'
                       AND j.input @> '{"upgrade": {"apply": true}}'))
              AND s.source ->> 'kind' = 'workspace'
              AND s.source ->> 'revision' IS NOT NULL
        ), moved AS (
            SELECT DISTINCT ON (p.id) p.id, p.workspace_id, p.revision,
                   w.revision AS current_revision
            FROM pinned p
            JOIN workspaces w ON w.tenant_id = p.tenant_id AND w.id = p.workspace_id::uuid
            WHERE w.revision <> p.revision
            ORDER BY p.id, p.workspace_id
        )
        UPDATE jobs j
        SET status = 'failed', finished_at = now(),
            error = jsonb_build_object(
                'code', 'revision_conflict',
                'message', format('workspace %s is at revision %s, not the expected %s',
                                  m.workspace_id, m.current_revision, m.revision),
                'details', jsonb_build_object('current_revision', m.current_revision),
                'retryable', false)
        FROM moved m
        WHERE j.id = m.id AND j.status = 'queued'
        RETURNING j.id::text
        "#,
    )
    .fetch_all(&mut *tx)
    .await?;
    for id in &failed_ids {
        append_event_on(
            &mut tx,
            id,
            terminal_event_kind("failed"),
            &terminal_payload("failed"),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(u64::try_from(failed_ids.len()).unwrap_or(u64::MAX))
}

/// The lifecycle event kind written when a job reaches a terminal status.
///
/// `succeeded` ends as `finished`; `failed`, `unsupported` and `timed_out` are all non-passes
/// and share `failed`; `cancelled` keeps its own kind.
#[must_use]
pub fn terminal_event_kind(status: &str) -> &'static str {
    match status {
        "succeeded" => "finished",
        "cancelled" => "cancelled",
        _ => "failed",
    }
}

/// The payload every terminal event carries: the status the job ended in.
fn terminal_payload(status: &str) -> Value {
    json!({ "status": status })
}

/// Append one event using an open connection or transaction.
async fn append_event_on(
    conn: &mut sqlx::PgConnection,
    job_id: &str,
    kind: &str,
    payload: &Value,
) -> Result<(), AppError> {
    sqlx::query(
        r"
        INSERT INTO job_events (job_id, seq, kind, payload)
        VALUES (
            $1::uuid,
            COALESCE((SELECT max(seq) + 1 FROM job_events WHERE job_id = $1::uuid), 0),
            $2, $3)
        ",
    )
    .bind(job_id)
    .bind(kind)
    .bind(payload)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Append an event. `seq` is allocated per job; the SSE reader tails by `seq`.
///
/// # Errors
///
/// `AppError::Database` when the insert fails.
pub async fn append_event(
    pool: &PgPool,
    job_id: &str,
    kind: &str,
    payload: &Value,
) -> Result<(), AppError> {
    let mut conn = pool.acquire().await?;
    append_event_on(&mut conn, job_id, kind, payload).await
}

/// The kind of the events [`record_progress`] writes.
pub const PROGRESS_EVENT: &str = "progress";
/// How many progress events one job keeps; older ones are deleted.
const PROGRESS_EVENTS_KEPT: i64 = 20;

/// Append a progress event for a job this claim still runs, and drop its oldest ones.
///
/// Returns `false`, writing nothing, when the claim lost the job or the job has ended, so progress
/// never follows a terminal event. A new event always has the highest `seq`, so a reader's cursor
/// stays valid when older ones are deleted.
///
/// # Errors
///
/// `AppError::Database` when a statement fails.
pub async fn record_progress(
    pool: &PgPool,
    owner: &LeaseOwner,
    job_id: &str,
    payload: &Value,
) -> Result<bool, AppError> {
    let mut tx = pool.begin().await?;
    // The row lock keeps a concurrent cancel or completion from allocating the same `seq`.
    let held: Option<i32> = sqlx::query_scalar(
        r"
        SELECT 1 FROM jobs
        WHERE id = $1::uuid AND lease_owner = $2 AND status = 'running'
        FOR UPDATE
        ",
    )
    .bind(job_id)
    .bind(owner.as_str())
    .fetch_optional(&mut *tx)
    .await?;
    if held.is_none() {
        return Ok(false);
    }
    append_event_on(&mut tx, job_id, PROGRESS_EVENT, payload).await?;
    sqlx::query(
        r"
        DELETE FROM job_events
        WHERE job_id = $1::uuid AND kind = $2 AND seq NOT IN (
            SELECT seq FROM job_events
            WHERE job_id = $1::uuid AND kind = $2
            ORDER BY seq DESC
            LIMIT $3
        )
        ",
    )
    .bind(job_id)
    .bind(PROGRESS_EVENT)
    .bind(PROGRESS_EVENTS_KEPT)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Events after `after_seq`, oldest first, tenant-scoped through the job.
///
/// Each row is `(seq, kind, at, payload)` where `at` is the UTC timestamp the event was recorded.
///
/// # Errors
///
/// `AppError::Database` when the read fails.
pub async fn events_since(
    pool: &PgPool,
    tenant: &str,
    job_id: &str,
    after_seq: i64,
    limit: i64,
) -> Result<Vec<(i64, String, String, Value)>, AppError> {
    let rows: Vec<(i64, String, String, Value)> = sqlx::query_as(
        r#"
        SELECT e.seq,
               e.kind,
               to_char(e.at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS at,
               e.payload
        FROM job_events e
        JOIN jobs j ON j.id = e.job_id
        WHERE e.job_id = $2::uuid AND j.tenant_id = $1 AND e.seq > $3
        ORDER BY e.seq
        LIMIT $4
        "#,
    )
    .bind(tenant)
    .bind(job_id)
    .bind(after_seq)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Store one uploaded source archive. Returns its id.
///
/// # Errors
///
/// `AppError::Database` when the insert fails.
pub async fn create_source(
    pool: &PgPool,
    tenant: &str,
    sha256: &str,
    bytes: i64,
    files: i32,
    blob: &[u8],
) -> Result<String, AppError> {
    let source = UploadedSource {
        sha256,
        bytes,
        files,
        landmarks: None,
    };
    create_uploaded_source(pool, tenant, &source, blob).await
}

/// What is known about an archive when it is stored.
#[derive(Debug, Clone)]
pub struct UploadedSource<'a> {
    pub sha256: &'a str,
    pub bytes: i64,
    pub files: i32,
    /// The archive's marker files and symlinks (`source_archive::validate_with_landmarks`), or
    /// `None` when they are not known. A job is then not checked against them.
    pub landmarks: Option<Vec<String>>,
}

/// Store one source archive with what is known about its tree. Returns its id.
///
/// # Errors
///
/// `AppError::Database` when the insert fails.
pub async fn create_uploaded_source(
    pool: &PgPool,
    tenant: &str,
    source: &UploadedSource<'_>,
    blob: &[u8],
) -> Result<String, AppError> {
    let (id,): (String,) = sqlx::query_as(
        r"
        INSERT INTO sources (tenant_id, sha256, bytes, files, blob, landmarks)
        VALUES ($1, $2, $3, $4, $5, $6)
        RETURNING id::text
        ",
    )
    .bind(tenant)
    .bind(source.sha256)
    .bind(source.bytes)
    .bind(source.files)
    .bind(blob)
    .bind(&source.landmarks)
    .fetch_one(pool)
    .await?;
    Ok(id)
}

/// Does this tenant own this source? A job may only name a source its own tenant uploaded.
///
/// # Errors
///
/// `AppError::BadRequest` for an id that is not a UUID, and `AppError::Database` when the
/// query fails.
pub async fn owns_source(pool: &PgPool, tenant: &str, id: &str) -> Result<bool, AppError> {
    let row: Option<(i32,)> =
        sqlx::query_as("SELECT 1 FROM sources WHERE id = $2::uuid AND tenant_id = $1")
            .bind(tenant)
            .bind(id)
            .fetch_optional(pool)
            .await
            .map_err(|e| match e {
                sqlx::Error::Database(ref db) if db.code().as_deref() == Some("22P02") => {
                    AppError::BadRequest(format!("invalid source id: {id}"))
                }
                other => AppError::Database(other),
            })?;
    Ok(row.is_some())
}

/// The stored archive of a source the tenant uploaded, for the workspace importer.
///
/// Unlike [`source_blob`] this is tenant-scoped rather than token-scoped: the API process is
/// reading a source its own tenant owns, not a Pod presenting a capability.
///
/// # Errors
///
/// `AppError::BadRequest` for an id that is not a UUID, and `AppError::Database` when the
/// query fails.
pub async fn source_archive_for_tenant(
    pool: &PgPool,
    tenant: &str,
    id: &str,
) -> Result<Option<Vec<u8>>, AppError> {
    let row: Option<(Vec<u8>,)> =
        sqlx::query_as("SELECT blob FROM sources WHERE id = $2::uuid AND tenant_id = $1")
            .bind(tenant)
            .bind(id)
            .fetch_optional(pool)
            .await
            .map_err(|e| match e {
                sqlx::Error::Database(ref db) if db.code().as_deref() == Some("22P02") => {
                    AppError::BadRequest(format!("invalid source id: {id}"))
                }
                other => AppError::Database(other),
            })?;
    Ok(row.map(|(blob,)| blob))
}

/// Mint a capability token for one job's download of one source.
///
/// The token is generated by Postgres (two v4 UUIDs = 244 bits). The mint is **idempotent per
/// job**: a live token already bound to this job is handed back unchanged, because a worker that
/// re-encounters its own Pod (409 reattach) must give that Pod the token it is holding, not a
/// fresh one. Returns `None` when the source is gone, and `(token, sha256-of-the-archive)` when it
/// is not — the Pod verifies the archive it downloads against that hash.
///
/// # Errors
///
/// `AppError::Database` when the mint fails.
pub async fn mint_source_token(
    pool: &PgPool,
    tenant: &str,
    job_id: &str,
    source_id: &str,
) -> Result<Option<(String, String)>, AppError> {
    let row: Option<(String, String)> = sqlx::query_as(
        r"
        WITH fresh AS (
            SELECT replace(gen_random_uuid()::text, '-', '')
                || replace(gen_random_uuid()::text, '-', '') AS raw
        ), live AS (
            SELECT token, token_expires_at > now() AND token_job_id = $1::uuid AS reusable
            FROM sources WHERE id = $3::uuid AND tenant_id = $2
        )
        UPDATE sources s
        SET token = CASE WHEN l.reusable THEN s.token ELSE (SELECT raw FROM fresh) END,
            token_expires_at = CASE
                WHEN l.reusable THEN s.token_expires_at
                ELSE now() + interval '30 minutes'
            END,
            token_job_id = $1::uuid
        FROM live l
        WHERE s.id = $3::uuid AND s.tenant_id = $2
        RETURNING s.token, s.sha256
        ",
    )
    .bind(job_id)
    .bind(tenant)
    .bind(source_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// The archive behind a live token, or `None` when the id, the token or the window is wrong.
///
/// A wrong token and an unknown source answer identically on purpose: the id alone must not be
/// an oracle for what exists.
///
/// # Errors
///
/// `AppError::BadRequest` for an id that is not a UUID, and `AppError::Database` when the
/// query fails.
pub async fn source_blob(
    pool: &PgPool,
    id: &str,
    token: &str,
) -> Result<Option<Vec<u8>>, AppError> {
    let row: Option<(Vec<u8>,)> = sqlx::query_as(
        r"
        SELECT blob FROM sources
        WHERE id = $1::uuid AND token = $2 AND token_expires_at > now()
        ",
    )
    .bind(id)
    .bind(token)
    .fetch_optional(pool)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db) if db.code().as_deref() == Some("22P02") => {
            AppError::BadRequest(format!("invalid source id: {id}"))
        }
        other => AppError::Database(other),
    })?;
    Ok(row.map(|(blob,)| blob))
}

/// Delete uploads older than `older_than_seconds` that no queued or running job references.
///
/// This is the only deletion path: deleting on a job's terminal state would race both the
/// 409-reattach retry and a lost create response, so a blob lives until it is neither old nor
/// wanted. The caller's period is what bounds the window in practice.
///
/// # Errors
///
/// `AppError::Database` when the delete fails.
pub async fn reap_sources(pool: &PgPool, older_than_seconds: i64) -> Result<u64, AppError> {
    let outcome = sqlx::query(
        r"
        DELETE FROM sources s
        WHERE s.created_at < now() - make_interval(secs => $1::int)
          AND NOT EXISTS (
              SELECT 1 FROM jobs j
              WHERE j.status IN ('queued', 'running')
                AND (
                    -- The single-source form.
                    j.input->'source'->>'id' = s.id::text
                    -- The multi-source form: every entry's own source object.
                    OR EXISTS (
                        SELECT 1
                        FROM jsonb_array_elements(
                                 COALESCE(j.input->'sources', '[]'::jsonb)
                             ) AS entry
                        WHERE entry->'source'->>'id' = s.id::text
                    )
                )
          )
        ",
    )
    .bind(older_than_seconds)
    .execute(pool)
    .await?;
    Ok(outcome.rows_affected())
}

/// Map a `uuid` cast error to a client error naming the job id.
fn map_job_id_error(error: sqlx::Error, job_id: &str) -> AppError {
    match error {
        sqlx::Error::Database(ref db) if db.code().as_deref() == Some("22P02") => {
            AppError::BadRequest(format!("invalid job id: {job_id}"))
        }
        other => AppError::Database(other),
    }
}

/// One changed file ready to store in the job artifact transport.
#[derive(Debug, Clone)]
pub struct NewJobFile {
    pub path: String,
    pub sha256: String,
    pub size: i64,
    pub encoding: String,
    pub data: String,
}

/// Mint the capability token one job's Pod presents to upload changed files.
///
/// The token is idempotent per job while live, so a worker reattaching to its own Pod gives it
/// the same credential. Returns `None` when the job row does not exist for this tenant.
///
/// # Errors
///
/// `AppError::BadRequest` for an id that is not a UUID, and `AppError::Database` when the mint
/// fails.
pub async fn mint_job_files_token(
    pool: &PgPool,
    tenant: &str,
    job_id: &str,
    ttl_seconds: i64,
) -> Result<Option<String>, AppError> {
    let ttl = i32::try_from(ttl_seconds.clamp(60, 90_000)).unwrap_or(90_000);
    let row: Option<(String,)> = sqlx::query_as(
        r"
        WITH fresh AS (
            SELECT replace(gen_random_uuid()::text, '-', '')
                || replace(gen_random_uuid()::text, '-', '') AS raw
        )
        INSERT INTO job_file_tokens (job_id, tenant_id, token, expires_at)
        SELECT j.id, $1, (SELECT raw FROM fresh), now() + make_interval(secs => $3::int)
        FROM jobs j
        WHERE j.id = $2::uuid AND j.tenant_id = $1
        ON CONFLICT (job_id) DO UPDATE
        SET token = CASE WHEN job_file_tokens.expires_at > now()
                         THEN job_file_tokens.token ELSE EXCLUDED.token END,
            expires_at = CASE WHEN job_file_tokens.expires_at > now()
                              THEN job_file_tokens.expires_at ELSE EXCLUDED.expires_at END,
            tenant_id = EXCLUDED.tenant_id
        RETURNING token
        ",
    )
    .bind(tenant)
    .bind(job_id)
    .bind(ttl)
    .fetch_optional(pool)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db) if db.code().as_deref() == Some("22P02") => {
            AppError::BadRequest(format!("invalid job id: {job_id}"))
        }
        other => AppError::Database(other),
    })?;
    Ok(row.map(|(token,)| token))
}

/// Resolve a live job-file upload token to `(job_id, tenant_id)`.
///
/// # Errors
///
/// `AppError::Database` when the lookup fails.
pub async fn job_files_token(
    pool: &PgPool,
    token: &str,
) -> Result<Option<(String, String)>, AppError> {
    let row: Option<(String, String)> = sqlx::query_as(
        r"
        SELECT job_id::text, tenant_id FROM job_file_tokens
        WHERE token = $1 AND expires_at > now()
        ",
    )
    .bind(token)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Replace the stored changed files of one job atomically.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed job id, and `AppError::Database` when the transaction
/// fails.
pub async fn replace_job_files(
    pool: &PgPool,
    job_id: &str,
    tenant: &str,
    files: &[NewJobFile],
) -> Result<(), AppError> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM job_files WHERE job_id = $1::uuid AND tenant_id = $2")
        .bind(job_id)
        .bind(tenant)
        .execute(&mut *tx)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(ref db) if db.code().as_deref() == Some("22P02") => {
                AppError::BadRequest(format!("invalid job id: {job_id}"))
            }
            other => AppError::Database(other),
        })?;
    for (index, file) in files.iter().enumerate() {
        let ordinal = i32::try_from(index + 1).unwrap_or(i32::MAX);
        sqlx::query(
            r"
            INSERT INTO job_files (tenant_id, job_id, ordinal, path, sha256, size, encoding, data)
            VALUES ($1, $2::uuid, $3, $4, $5, $6, $7, $8)
            ",
        )
        .bind(tenant)
        .bind(job_id)
        .bind(ordinal)
        .bind(&file.path)
        .bind(&file.sha256)
        .bind(file.size)
        .bind(&file.encoding)
        .bind(&file.data)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Read one page of a job's stored changed files after `after` (exclusive), in upload order.
///
/// Returns the rows (`ordinal, path, sha256, size, encoding, data`), whether another row follows
/// the page, and the job's total file count.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed job id, and `AppError::Database` when a query fails.
pub async fn job_files_page(
    pool: &PgPool,
    tenant: &str,
    job_id: &str,
    after: i64,
    limit: u32,
) -> Result<(Vec<(i64, String, String, i64, String, String)>, bool, i64), AppError> {
    let fetch = i64::from(limit) + 1;
    let mut rows: Vec<(i64, String, String, i64, String, String)> = sqlx::query_as(
        r"
        SELECT ordinal::bigint, path, sha256, size, encoding, data
        FROM job_files
        WHERE job_id = $2::uuid AND tenant_id = $1 AND ordinal > $3
        ORDER BY ordinal
        LIMIT $4
        ",
    )
    .bind(tenant)
    .bind(job_id)
    .bind(after)
    .bind(fetch)
    .fetch_all(pool)
    .await
    .map_err(|error| map_job_id_error(error, job_id))?;
    let has_more = i64::try_from(rows.len()).unwrap_or(i64::MAX) > i64::from(limit);
    if has_more {
        rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    }
    let (total,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM job_files WHERE job_id = $2::uuid AND tenant_id = $1")
            .bind(tenant)
            .bind(job_id)
            .fetch_one(pool)
            .await
            .map_err(|error| map_job_id_error(error, job_id))?;
    Ok((rows, has_more, total))
}

/// One complete report artifact ready to store in the job artifact transport.
#[derive(Debug, Clone)]
pub struct NewJobArtifact {
    pub kind: String,
    pub source_key: String,
    pub format: String,
    pub encoding: String,
    pub sha256: String,
    pub bytes: i64,
    pub compressed_bytes: i64,
    pub data: String,
}

/// One stored complete report artifact row.
#[derive(Debug, Clone)]
pub struct StoredJobArtifact {
    pub format: String,
    pub encoding: String,
    pub sha256: String,
    pub bytes: i64,
    pub compressed_bytes: i64,
    pub data: String,
}

/// Mint the capability token one job's Pod presents to upload a complete report artifact.
///
/// Idempotent per job while live, so a worker reattaching to its own Pod gives it the same
/// credential. Returns `None` when the job row does not exist for this tenant.
///
/// # Errors
///
/// `AppError::BadRequest` for an id that is not a UUID, and `AppError::Database` when the mint
/// fails.
pub async fn mint_job_artifact_token(
    pool: &PgPool,
    tenant: &str,
    job_id: &str,
    ttl_seconds: i64,
) -> Result<Option<String>, AppError> {
    let ttl = i32::try_from(ttl_seconds.clamp(60, 90_000)).unwrap_or(90_000);
    let row: Option<(String,)> = sqlx::query_as(
        r"
        WITH fresh AS (
            SELECT replace(gen_random_uuid()::text, '-', '')
                || replace(gen_random_uuid()::text, '-', '') AS raw
        )
        INSERT INTO job_artifact_tokens (job_id, tenant_id, token, expires_at)
        SELECT j.id, $1, (SELECT raw FROM fresh), now() + make_interval(secs => $3::int)
        FROM jobs j
        WHERE j.id = $2::uuid AND j.tenant_id = $1
        ON CONFLICT (job_id) DO UPDATE
        SET token = CASE WHEN job_artifact_tokens.expires_at > now()
                         THEN job_artifact_tokens.token ELSE EXCLUDED.token END,
            expires_at = CASE WHEN job_artifact_tokens.expires_at > now()
                              THEN job_artifact_tokens.expires_at ELSE EXCLUDED.expires_at END,
            tenant_id = EXCLUDED.tenant_id
        RETURNING token
        ",
    )
    .bind(tenant)
    .bind(job_id)
    .bind(ttl)
    .fetch_optional(pool)
    .await
    .map_err(|error| map_job_id_error(error, job_id))?;
    Ok(row.map(|(token,)| token))
}

/// Resolve a live job-artifact upload token to `(job_id, tenant_id)`.
///
/// # Errors
///
/// `AppError::Database` when the lookup fails.
pub async fn job_artifact_token(
    pool: &PgPool,
    token: &str,
) -> Result<Option<(String, String)>, AppError> {
    let row: Option<(String, String)> = sqlx::query_as(
        r"
        SELECT job_id::text, tenant_id FROM job_artifact_tokens
        WHERE token = $1 AND expires_at > now()
        ",
    )
    .bind(token)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Mint the capability token one builder Pod presents to upload its OCI archive.
///
/// Idempotent per job while live, so a worker reattaching to its own Pod gives it the same
/// credential. Returns `None` when the job row does not exist for this tenant.
///
/// # Errors
///
/// `AppError::BadRequest` for an id that is not a UUID, and `AppError::Database` when the mint
/// fails.
pub async fn mint_dev_env_build_token(
    pool: &PgPool,
    tenant: &str,
    job_id: &str,
    ttl_seconds: i64,
) -> Result<Option<String>, AppError> {
    let ttl = i32::try_from(ttl_seconds.clamp(60, 90_000)).unwrap_or(90_000);
    let row: Option<(String,)> = sqlx::query_as(
        r"
        WITH fresh AS (
            SELECT replace(gen_random_uuid()::text, '-', '')
                || replace(gen_random_uuid()::text, '-', '') AS raw
        )
        INSERT INTO dev_env_build_tokens (job_id, tenant_id, token, expires_at)
        SELECT j.id, $1, (SELECT raw FROM fresh), now() + make_interval(secs => $3::int)
        FROM jobs j
        WHERE j.id = $2::uuid AND j.tenant_id = $1
        ON CONFLICT (job_id) DO UPDATE
        SET token = CASE WHEN dev_env_build_tokens.expires_at > now()
                         THEN dev_env_build_tokens.token ELSE EXCLUDED.token END,
            expires_at = CASE WHEN dev_env_build_tokens.expires_at > now()
                              THEN dev_env_build_tokens.expires_at ELSE EXCLUDED.expires_at END,
            tenant_id = EXCLUDED.tenant_id
        RETURNING token
        ",
    )
    .bind(tenant)
    .bind(job_id)
    .bind(ttl)
    .fetch_optional(pool)
    .await
    .map_err(|error| map_job_id_error(error, job_id))?;
    Ok(row.map(|(token,)| token))
}

/// Resolve a live dev-env build upload token to `(job_id, tenant_id)`.
///
/// # Errors
///
/// `AppError::Database` when the lookup fails.
pub async fn dev_env_build_token(
    pool: &PgPool,
    token: &str,
) -> Result<Option<(String, String)>, AppError> {
    let row: Option<(String, String)> = sqlx::query_as(
        r"
        SELECT job_id::text, tenant_id FROM dev_env_build_tokens
        WHERE token = $1 AND expires_at > now()
        ",
    )
    .bind(token)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Store or replace one complete report artifact for a job (deterministic report upsert).
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed job id, and `AppError::Database` when the write fails.
pub async fn upsert_job_artifact(
    pool: &PgPool,
    job_id: &str,
    tenant: &str,
    artifact: &NewJobArtifact,
) -> Result<(), AppError> {
    sqlx::query(
        r"
        INSERT INTO job_artifacts
            (tenant_id, job_id, kind, source_key, format, encoding, sha256, bytes,
             compressed_bytes, data)
        VALUES ($1, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10)
        ON CONFLICT (job_id, kind, source_key) DO UPDATE
        SET tenant_id = EXCLUDED.tenant_id,
            format = EXCLUDED.format,
            encoding = EXCLUDED.encoding,
            sha256 = EXCLUDED.sha256,
            bytes = EXCLUDED.bytes,
            compressed_bytes = EXCLUDED.compressed_bytes,
            data = EXCLUDED.data,
            created_at = now()
        ",
    )
    .bind(tenant)
    .bind(job_id)
    .bind(&artifact.kind)
    .bind(&artifact.source_key)
    .bind(&artifact.format)
    .bind(&artifact.encoding)
    .bind(&artifact.sha256)
    .bind(artifact.bytes)
    .bind(artifact.compressed_bytes)
    .bind(&artifact.data)
    .execute(pool)
    .await
    .map_err(|error| map_job_id_error(error, job_id))?;
    Ok(())
}

/// Drop the content of at most `limit` `runner_log` artifacts older than `retention_seconds`,
/// oldest first. The rows stay with empty data, so a read can say that the log expired; no other
/// artifact kind is touched.
///
/// # Errors
///
/// `AppError::Database` when the update fails.
pub async fn expire_runner_logs(
    pool: &PgPool,
    retention_seconds: i64,
    limit: i64,
) -> Result<u64, AppError> {
    let result = sqlx::query(
        r"
        UPDATE job_artifacts SET data = '', compressed_bytes = 0
        WHERE (job_id, kind, source_key) IN (
            SELECT job_id, kind, source_key FROM job_artifacts
            WHERE kind = 'runner_log' AND data <> ''
              AND created_at < now() - make_interval(secs => $1)
            ORDER BY created_at
            LIMIT $2
            FOR UPDATE SKIP LOCKED
        )
        ",
    )
    .bind(retention_seconds)
    .bind(limit)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

/// The revision of `workspace_id` that the first attempt of a job ran on.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed job id, and `AppError::Database` when the read fails.
pub async fn job_workspace_revision(
    pool: &PgPool,
    job_id: &str,
    workspace_id: &str,
) -> Result<Option<i64>, AppError> {
    let revision: Option<Option<i64>> = sqlx::query_scalar(
        "SELECT (workspace_revisions ->> $2::text)::bigint FROM jobs WHERE id = $1::uuid",
    )
    .bind(job_id)
    .bind(workspace_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| map_job_id_error(error, job_id))?;
    Ok(revision.flatten())
}

/// Record the revision of `workspace_id` a job runs on, unless an earlier attempt already did.
/// Returns the recorded one, or `None` when the job does not exist.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed job id, and `AppError::Database` when the write fails.
pub async fn keep_job_workspace_revision(
    pool: &PgPool,
    job_id: &str,
    workspace_id: &str,
    revision: i64,
) -> Result<Option<i64>, AppError> {
    sqlx::query_scalar(
        r"
        UPDATE jobs
        SET workspace_revisions = jsonb_build_object($2::text, $3::bigint) || workspace_revisions
        WHERE id = $1::uuid
        RETURNING (workspace_revisions ->> $2::text)::bigint
        ",
    )
    .bind(job_id)
    .bind(workspace_id)
    .bind(revision)
    .fetch_optional(pool)
    .await
    .map_err(|error| map_job_id_error(error, job_id))
}

/// Fetch one stored complete report artifact for a tenant-owned job.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed job id, and `AppError::Database` when the lookup fails.
pub async fn get_job_artifact(
    pool: &PgPool,
    tenant: &str,
    job_id: &str,
    kind: &str,
    source_key: &str,
) -> Result<Option<StoredJobArtifact>, AppError> {
    let row: Option<(String, String, String, i64, i64, String)> = sqlx::query_as(
        r"
        SELECT format, encoding, sha256, bytes, compressed_bytes, data
        FROM job_artifacts
        WHERE tenant_id = $1 AND job_id = $2::uuid AND kind = $3 AND source_key = $4
        ",
    )
    .bind(tenant)
    .bind(job_id)
    .bind(kind)
    .bind(source_key)
    .fetch_optional(pool)
    .await
    .map_err(|error| map_job_id_error(error, job_id))?;
    Ok(row.map(
        |(format, encoding, sha256, bytes, compressed_bytes, data)| StoredJobArtifact {
            format,
            encoding,
            sha256,
            bytes,
            compressed_bytes,
            data,
        },
    ))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{JobRow, completed_status, terminal_event_kind};
    use crate::domain::{Job, JobStatus};

    #[test]
    fn a_result_status_maps_to_an_honest_job_status() {
        assert_eq!(
            completed_status(&json!({"status": "succeeded"})),
            "succeeded"
        );
        assert_eq!(completed_status(&json!({"status": "failed"})), "failed");
        assert_eq!(
            completed_status(&json!({"status": "cancelled"})),
            "cancelled"
        );
        assert_eq!(
            completed_status(&json!({"status": "unsupported"})),
            "unsupported"
        );
        assert_eq!(completed_status(&json!({"status": "timeout"})), "timed_out");
    }

    #[test]
    fn terminal_statuses_map_to_lifecycle_event_kinds() {
        assert_eq!(terminal_event_kind("succeeded"), "finished");
        assert_eq!(terminal_event_kind("failed"), "failed");
        assert_eq!(terminal_event_kind("unsupported"), "failed");
        assert_eq!(terminal_event_kind("timed_out"), "failed");
        assert_eq!(terminal_event_kind("cancelled"), "cancelled");
    }

    #[test]
    fn a_job_row_carries_the_cancel_requested_flag() {
        let row = |cancel_requested| JobRow {
            id: "11111111-1111-4111-8111-111111111111".to_owned(),
            kind: "test".to_owned(),
            status: "running".to_owned(),
            cancel_requested,
            workspace_id: None,
            result: None,
            error: None,
            context: json!({}),
            tier: None,
            escalation: None,
            queued_at: "2026-12-17T10:00:00Z".to_owned(),
            started_at: None,
            finished_at: None,
            duration_ms: None,
        };
        let job = Job::try_from(row(true)).expect("decodes");
        assert!(job.cancel_requested);
        assert_eq!(job.status, JobStatus::Running);
        let job = Job::try_from(row(false)).expect("decodes");
        assert!(!job.cancel_requested);
    }

    #[test]
    fn a_result_without_a_verdict_is_never_succeeded() {
        // A result payload is not evidence of a pass by itself: only an explicit `succeeded`
        // verdict is. Every unknown shape — including the old `{"ok": true}` payloads — fails.
        for result in [
            json!({}),
            json!({"ok": true}),
            json!({"status": "invalid_spec"}),
            json!({"status": "something_new"}),
            json!({"status": 3}),
            json!(null),
        ] {
            assert_eq!(completed_status(&result), "failed", "{result}");
        }
    }
}
