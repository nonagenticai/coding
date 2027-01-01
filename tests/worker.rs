//! Worker integration tests against a real Postgres 18.
//!
//! `TEST_DATABASE_URL` is REQUIRED. These tests fail, never skip, when it is absent. Each test
//! creates its own schema and points its pool's `search_path` at it, so the suite can run in
//! parallel against one database without one test reaping another's leases.

use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use tokio::sync::Notify;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use coding::db;
use coding::domain::{JobError, JobKind, JobStatus};
use coding::error::AppError;
use coding::store::{self, JobClaim, LeaseOwner, LightJobs, Slot};
use coding::worker::{self, ExecutorFuture, JobExecutor, WorkerSettings};
use coding::workspace::{Tree, TreeFile};
use coding::workspace_store::{self, NewWorkspaceBase};

mod support;

use support::{StubInner, sandbox_for, stub};

const TENANT: &str = "worker-test";

const LIGHT_SLOT: Slot<'static> = Slot {
    light: LightJobs::All,
    wait: false,
    heavy_cap: 0,
    light_kinds: None,
};

/// The lease tests only need an executor that fails without a cluster; M1's production
/// executor is the sandbox and is tested separately.
fn failing_executor() -> Box<JobExecutor> {
    Box::new(|_claim: JobClaim| -> ExecutorFuture {
        Box::pin(async {
            Err(JobError {
                code: "not_implemented".to_owned(),
                message: "lease tests run without a sandbox".to_owned(),
                details: None,
                retryable: false,
            })
        })
    })
}

type WorkerHandle = JoinHandle<Result<(), AppError>>;

/// Sets its flag when the worker-side executor future is dropped (a cancel).
struct Guard(Arc<std::sync::atomic::AtomicBool>);

impl Drop for Guard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// One test's private schema in the shared test database.
struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

// The clock is not fine-grained enough on every OS for two tests starting in parallel to get
// distinct nanos, so add a process-local sequence as well.
static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must point at a real Postgres 18: worker tests never skip");
        let options = PgConnectOptions::from_str(&url).expect("parse TEST_DATABASE_URL");
        let admin = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(options.clone())
            .await
            .expect("connect TEST_DATABASE_URL");
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let seq = SCHEMA_SEQ.fetch_add(1, Ordering::Relaxed);
        let schema = format!("worker_{}_{nanos}_{seq}", std::process::id());
        sqlx::query(AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
            .execute(&admin)
            .await
            .expect("create test schema");
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect_with(options.options([("search_path", schema.clone())]))
            .await
            .expect("connect test schema");
        db::migrate(&pool).await.expect("migrate test schema");
        Self {
            pool,
            admin,
            schema,
        }
    }

    async fn finish(self) {
        let Self {
            pool,
            admin,
            schema,
        } = self;
        pool.close().await;
        sqlx::query(AssertSqlSafe(format!("DROP SCHEMA \"{schema}\" CASCADE")))
            .execute(&admin)
            .await
            .expect("drop test schema");
        admin.close().await;
    }
}

fn fast_settings() -> WorkerSettings {
    WorkerSettings {
        lease_seconds: 60,
        heartbeat_interval: Duration::from_secs(15),
        poll_interval: Duration::from_millis(10),
        reap_interval: Duration::from_secs(30),
        pod_deadline_seconds: 900,
        concurrency: 4,
        light_concurrency: 0,
        memory_floor: None,
    }
}

async fn enqueue(pool: &PgPool, count: usize) -> Vec<String> {
    enqueue_kind(pool, JobKind::Test, count).await
}

async fn enqueue_kind(pool: &PgPool, kind: JobKind, count: usize) -> Vec<String> {
    let mut ids = Vec::with_capacity(count);
    for index in 0..count {
        let job = store::create_job(
            pool,
            TENANT,
            kind,
            None,
            &json!({ "index": index }),
            None,
            900,
            "test-hash",
        )
        .await
        .expect("enqueue job");
        ids.push(job.id);
    }
    ids
}

/// Spawn a worker that stops when the returned sender fires.
fn spawn_worker(
    pool: &PgPool,
    worker_id: &str,
    settings: WorkerSettings,
    executor: Box<worker::JobExecutor>,
) -> (WorkerHandle, oneshot::Sender<()>) {
    let (stop, stopped) = oneshot::channel::<()>();
    let handle = tokio::spawn(worker::run_with(
        pool.clone(),
        worker_id.to_owned(),
        async move {
            let _ = stopped.await;
        },
        settings,
        executor,
    ));
    (handle, stop)
}

async fn wait_terminal(pool: &PgPool, ids: &[String], timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let terminal: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM jobs
             WHERE id::text = ANY($1)
               AND status IN ('succeeded', 'failed', 'cancelled', 'unsupported', 'timed_out')",
        )
        .bind(ids.to_vec())
        .fetch_one(pool)
        .await
        .expect("count terminal jobs");
        if terminal == i64::try_from(ids.len()).expect("id count") {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "only {terminal}/{} jobs reached a terminal state; states: {}",
            ids.len(),
            job_summary(pool, ids).await
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// `status:attempts` per job, for a failure message that says what actually happened.
async fn job_summary(pool: &PgPool, ids: &[String]) -> String {
    sqlx::query_scalar(
        "SELECT COALESCE(string_agg(status || ':' || attempts, ',' ORDER BY queued_at), 'none')
         FROM jobs WHERE id::text = ANY($1)",
    )
    .bind(ids.to_vec())
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| format!("<summary failed: {e}>"))
}

/// Block until the job's lease has lapsed (robust against a slow test machine).
async fn wait_lease_expired(pool: &PgPool, id: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let expired: Option<bool> = sqlx::query_scalar(
            "SELECT lease_expires_at IS NOT NULL AND lease_expires_at < now()
             FROM jobs WHERE id = $1::uuid",
        )
        .bind(id)
        .fetch_optional(pool)
        .await
        .expect("read lease");
        if expired == Some(true) {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the lease never expired"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn twenty_five_jobs_complete_exactly_once() {
    let db = TestDb::new().await;
    let ids = enqueue(&db.pool, 25).await;
    let (mut handle, stop) = spawn_worker(&db.pool, "w25", fast_settings(), failing_executor());

    tokio::select! {
        result = &mut handle => panic!("worker exited before finishing the jobs: {result:?}"),
        () = wait_terminal(&db.pool, &ids, Duration::from_secs(30)) => {}
    }
    let _ = stop.send(());
    handle.await.expect("worker task").expect("worker loop");

    let failed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE id::text = ANY($1) AND status = 'failed'",
    )
    .bind(ids.clone())
    .fetch_one(&db.pool)
    .await
    .expect("count failed");
    assert_eq!(
        failed, 25,
        "M0 has no executor: every job must end failed, never succeeded"
    );

    let once: i64 =
        sqlx::query_scalar("SELECT count(*) FROM jobs WHERE id::text = ANY($1) AND attempts = 1")
            .bind(ids.clone())
            .fetch_one(&db.pool)
            .await
            .expect("count attempts");
    assert_eq!(once, 25, "a job was executed more than once");

    let started: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM job_events WHERE kind = 'started' AND job_id::text = ANY($1)",
    )
    .bind(ids.clone())
    .fetch_one(&db.pool)
    .await
    .expect("count started events");
    assert_eq!(started, 25, "a job got more than one started event");

    let not_executed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs
         WHERE id::text = ANY($1)
           AND error ->> 'code' = 'not_implemented'
           AND error ->> 'retryable' = 'false'",
    )
    .bind(ids)
    .fetch_one(&db.pool)
    .await
    .expect("count placeholder outcomes");
    assert_eq!(
        not_executed, 25,
        "M0 must report not_implemented, never a fake success"
    );

    db.finish().await;
}

#[tokio::test]
async fn a_killed_worker_lease_is_reaped_and_the_job_completes_on_the_second_attempt() {
    let db = TestDb::new().await;
    let ids = enqueue(&db.pool, 1).await;
    let id = ids[0].clone();

    // An executor that reports it started and then never resolves: dropping the worker future
    // below is exactly a worker dying mid-flight.
    let started = Arc::new(Notify::new());
    let executor: Box<worker::JobExecutor> = {
        let started = Arc::clone(&started);
        Box::new(move |_claim: JobClaim| -> ExecutorFuture {
            let started = Arc::clone(&started);
            Box::pin(async move {
                started.notify_one();
                std::future::pending::<Result<Value, JobError>>().await
            })
        })
    };
    let settings = WorkerSettings {
        lease_seconds: 1,
        heartbeat_interval: Duration::from_secs(60),
        poll_interval: Duration::from_millis(10),
        reap_interval: Duration::from_secs(60),
        pod_deadline_seconds: 900,
        concurrency: 1,
        light_concurrency: 0,
        memory_floor: None,
    };

    let mut worker_fut = Box::pin(worker::run_with(
        db.pool.clone(),
        "w-killed",
        std::future::pending::<()>(),
        settings,
        executor,
    ));
    tokio::select! {
        biased;
        () = started.notified() => {}
        result = &mut worker_fut => panic!("worker finished before it could be killed: {result:?}"),
    }
    drop(worker_fut);

    let mid_flight: (String, i32) =
        sqlx::query_as("SELECT status, attempts FROM jobs WHERE id = $1::uuid")
            .bind(&id)
            .fetch_one(&db.pool)
            .await
            .expect("read mid-flight job");
    assert_eq!(mid_flight, ("running".to_owned(), 1));

    wait_lease_expired(&db.pool, &id).await;
    let (requeued, failed) = store::reap_expired(&db.pool, None).await.expect("reap");
    assert_eq!(
        (requeued, failed),
        (1, 0),
        "an abandoned lease with attempts left must be requeued"
    );

    let reclaimed: (String, Option<String>, i32) =
        sqlx::query_as("SELECT status, lease_owner, attempts FROM jobs WHERE id = $1::uuid")
            .bind(&id)
            .fetch_one(&db.pool)
            .await
            .expect("read reclaimed job");
    assert_eq!(reclaimed.0, "queued");
    assert_eq!(reclaimed.1, None);
    assert_eq!(reclaimed.2, 1, "the first attempt stays counted");

    let (handle, stop) = spawn_worker(&db.pool, "w-second", fast_settings(), failing_executor());
    wait_terminal(&db.pool, &ids, Duration::from_secs(30)).await;
    let _ = stop.send(());
    handle.await.expect("worker task").expect("worker loop");

    let finished: (String, i32) =
        sqlx::query_as("SELECT status, attempts FROM jobs WHERE id = $1::uuid")
            .bind(&id)
            .fetch_one(&db.pool)
            .await
            .expect("read finished job");
    assert_eq!(
        finished,
        ("failed".to_owned(), 2),
        "the reclaimed job was attempted a second time and reached a terminal state"
    );

    db.finish().await;
}

#[tokio::test]
async fn attempts_never_exceed_max_attempts_and_an_exhausted_job_fails_as_lease_expired() {
    let db = TestDb::new().await;
    let ids = enqueue(&db.pool, 1).await;

    // One attempt is the whole budget for this job.
    sqlx::query("UPDATE jobs SET max_attempts = 1 WHERE id = $1::uuid")
        .bind(&ids[0])
        .execute(&db.pool)
        .await
        .expect("lower the attempt budget");

    let claim = store::claim_job(&db.pool, "w-dead", 1)
        .await
        .expect("claim")
        .expect("one job is queued");
    assert_eq!(claim.attempts, 1);

    wait_lease_expired(&db.pool, &ids[0]).await;
    let (requeued, failed) = store::reap_expired(&db.pool, None).await.expect("reap");
    assert_eq!(
        (requeued, failed),
        (0, 1),
        "an exhausted lease must fail, not requeue"
    );

    let row: (String, i32, i32, Option<String>) = sqlx::query_as(
        "SELECT status, attempts, max_attempts, error ->> 'code'
         FROM jobs WHERE id = $1::uuid",
    )
    .bind(&ids[0])
    .fetch_one(&db.pool)
    .await
    .expect("read exhausted job");
    assert_eq!(row.0, "failed");
    assert_eq!(row.1, 1);
    assert_eq!(row.2, 1);
    assert_eq!(row.3.as_deref(), Some("lease_expired"));

    let over: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs WHERE attempts > max_attempts")
        .fetch_one(&db.pool)
        .await
        .expect("count over-budget jobs");
    assert_eq!(over, 0, "an attempt budget was exceeded");

    // A worker must not pick an exhausted job up again.
    let (handle, stop) = spawn_worker(&db.pool, "w-after", fast_settings(), failing_executor());
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = stop.send(());
    handle.await.expect("worker task").expect("worker loop");
    let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM jobs WHERE id = $1::uuid")
        .bind(&ids[0])
        .fetch_one(&db.pool)
        .await
        .expect("read attempts");
    assert_eq!(attempts, 1, "a failed job was claimed again");

    db.finish().await;
}

#[tokio::test]
async fn a_job_cancelled_while_queued_never_runs() {
    let db = TestDb::new().await;
    let ids = enqueue(&db.pool, 1).await;
    let cancelled = store::cancel_job(&db.pool, TENANT, &ids[0])
        .await
        .expect("cancel queued job");
    assert_eq!(cancelled.status, JobStatus::Cancelled);

    let (handle, stop) = spawn_worker(&db.pool, "w-cancel", fast_settings(), failing_executor());
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = stop.send(());
    handle.await.expect("worker task").expect("worker loop");

    let row: (String, i32, Option<Value>) =
        sqlx::query_as("SELECT status, attempts, result FROM jobs WHERE id = $1::uuid")
            .bind(&ids[0])
            .fetch_one(&db.pool)
            .await
            .expect("read cancelled job");
    assert_eq!(row.0, "cancelled");
    assert_eq!(row.1, 0, "a cancelled queued job must never be claimed");
    assert!(row.2.is_none(), "a cancelled job has no result");

    let started: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM job_events WHERE job_id = $1::uuid AND kind = 'started'",
    )
    .bind(&ids[0])
    .fetch_one(&db.pool)
    .await
    .expect("count started events");
    assert_eq!(started, 0, "a cancelled queued job must never start");

    db.finish().await;
}

#[tokio::test]
async fn a_job_cancelled_while_running_ends_cancelled_and_discards_its_result() {
    let db = TestDb::new().await;
    let ids = enqueue(&db.pool, 1).await;
    let id = ids[0].clone();

    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let executor: Box<worker::JobExecutor> = {
        let started = Arc::clone(&started);
        let release = Arc::clone(&release);
        Box::new(move |_claim: JobClaim| -> ExecutorFuture {
            let started = Arc::clone(&started);
            let release = Arc::clone(&release);
            Box::pin(async move {
                started.notify_one();
                release.notified().await;
                // If the worker recorded this, the cancellation check would be broken.
                Ok(json!({"executed": true, "must_be": "discarded"}))
            })
        })
    };

    let (handle, stop) = spawn_worker(&db.pool, "w-run-cancel", fast_settings(), executor);
    started.notified().await;

    let running = store::cancel_job(&db.pool, TENANT, &id)
        .await
        .expect("cancel running job");
    assert_eq!(running.status, JobStatus::Running, "cancel is a request");
    release.notify_one();

    wait_terminal(&db.pool, &ids, Duration::from_secs(10)).await;
    let _ = stop.send(());
    handle.await.expect("worker task").expect("worker loop");

    let row: (String, Option<Value>) =
        sqlx::query_as("SELECT status, result FROM jobs WHERE id = $1::uuid")
            .bind(&id)
            .fetch_one(&db.pool)
            .await
            .expect("read cancelled job");
    assert_eq!(row.0, "cancelled");
    assert!(
        row.1.is_none(),
        "a job cancelled while running must not record its result"
    );

    db.finish().await;
}

#[tokio::test]
async fn cancel_stops_worker_side_job() {
    let db = TestDb::new().await;
    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = Arc::clone(&dropped);
    let started_flag = Arc::clone(&started);
    let executor: Box<JobExecutor> = Box::new(move |_claim: JobClaim| -> ExecutorFuture {
        let flag = Arc::clone(&flag);
        let started_flag = Arc::clone(&started_flag);
        Box::pin(async move {
            let _guard = Guard(flag);
            started_flag.store(true, Ordering::SeqCst);
            std::future::pending::<Result<Value, JobError>>().await
        })
    });
    let job = store::create_job(
        &db.pool,
        TENANT,
        JobKind::GithubOp,
        None,
        &json!({"probe": true}),
        None,
        60,
        "test-hash",
    )
    .await
    .expect("enqueue worker-side job");
    let (handle, stop) = spawn_worker(&db.pool, "w-side-cancel", fast_settings(), executor);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let row = job_summary(&db.pool, std::slice::from_ref(&job.id)).await;
        if row.contains("running") && started.load(Ordering::SeqCst) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the worker never claimed the job: {row}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let requested = store::cancel_job(&db.pool, TENANT, &job.id)
        .await
        .expect("cancel the running job");
    assert_eq!(requested.status, JobStatus::Running);
    wait_terminal(
        &db.pool,
        std::slice::from_ref(&job.id),
        Duration::from_secs(15),
    )
    .await;
    let _ = stop.send(());
    handle.await.expect("worker task").expect("worker loop");
    let row: (String, Option<Value>) =
        sqlx::query_as("SELECT status, result FROM jobs WHERE id = $1::uuid")
            .bind(&job.id)
            .fetch_one(&db.pool)
            .await
            .expect("read cancelled job");
    assert_eq!(row.0, "cancelled");
    assert!(row.1.is_none(), "a cancelled job has no result");
    assert!(
        dropped.load(Ordering::SeqCst),
        "the worker-side executor future must be dropped on cancel"
    );
    db.finish().await;
}

/// MCPT.9: every worker-side kind (github + intelligence) converges a cancel request to
/// cancelled, the job view reports `cancel_requested`, and lifecycle events carry timestamps.
#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one cancel journey for every worker-side kind.
async fn cancel_stops_every_worker_side_kind() {
    let db = TestDb::new().await;
    let started = Arc::new(AtomicU64::new(0));
    let started_flag = Arc::clone(&started);
    let executor: Box<JobExecutor> = Box::new(move |_claim: JobClaim| -> ExecutorFuture {
        let flag = Arc::clone(&started_flag);
        Box::pin(async move {
            flag.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<Result<Value, JobError>>().await
        })
    });
    let (handle, stop) = spawn_worker(&db.pool, "w-side-cancel-kinds", fast_settings(), executor);
    let kinds = [
        JobKind::GithubOp,
        JobKind::Github,
        JobKind::RepoTree,
        JobKind::RepoFile,
        JobKind::RepoCreate,
        JobKind::Graph,
        JobKind::Diagram,
        JobKind::Architecture,
        JobKind::Traceability,
        JobKind::Impact,
        JobKind::Redundancy,
    ];
    for kind in kinds {
        let baseline = started.load(Ordering::SeqCst);
        let job = store::create_job(
            &db.pool,
            TENANT,
            kind,
            None,
            &json!({}),
            None,
            60,
            "test-hash",
        )
        .await
        .expect("enqueue worker-side job");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let row = job_summary(&db.pool, std::slice::from_ref(&job.id)).await;
            if row.contains("running") && started.load(Ordering::SeqCst) > baseline {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the worker never started {kind:?}: {row}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let requested = store::cancel_job(&db.pool, TENANT, &job.id)
            .await
            .expect("cancel the running job");
        assert_eq!(requested.status, JobStatus::Running, "{kind:?}");
        assert!(
            requested.cancel_requested,
            "cancel_requested not reported for {kind:?}"
        );
        wait_terminal(
            &db.pool,
            std::slice::from_ref(&job.id),
            Duration::from_secs(15),
        )
        .await;
        let row: (String, Option<Value>) =
            sqlx::query_as("SELECT status, result FROM jobs WHERE id = $1::uuid")
                .bind(&job.id)
                .fetch_one(&db.pool)
                .await
                .expect("read cancelled job");
        assert_eq!(row.0, "cancelled", "{kind:?}");
        assert!(row.1.is_none(), "a cancelled job has no result: {kind:?}");
        let events: Vec<(String, bool)> = sqlx::query_as(
            "SELECT kind, at IS NOT NULL FROM job_events WHERE job_id = $1::uuid ORDER BY seq",
        )
        .bind(&job.id)
        .fetch_all(&db.pool)
        .await
        .expect("read job events");
        for expected in ["queued", "started", "cancelled"] {
            assert!(
                events
                    .iter()
                    .any(|(event_kind, has_at)| event_kind.as_str() == expected && *has_at),
                "{kind:?}: missing timestamped {expected} event in {events:?}"
            );
        }
    }
    let _ = stop.send(());
    handle.await.expect("worker task").expect("worker loop");
    db.finish().await;
}

/// The single end-to-end proof that a cancel deletes the Pod of the job it runs: the real sandbox
/// executor talks to the fake Kubernetes API, the worker loop runs against a real Postgres row,
/// and the DELETE the sandbox issues is what this test reads. Replaces the composition argument
/// that a cancel "must" delete the Pod because each half is tested alone.
#[tokio::test]
async fn cancel_deletes_the_running_pods_pod() {
    let db = TestDb::new().await;
    let ids = enqueue(&db.pool, 1).await;
    let id = ids[0].clone();

    // The Pod is running and never finishes on its own: only the cancel can end this job.
    let stub = stub(StubInner {
        pod: Some(json!({
            "metadata": { "name": "coding-run-running" },
            "status": { "phase": "Running" },
        })),
        ..Default::default()
    });
    let executor = worker::sandbox_executor(sandbox_for(&stub).await, db.pool.clone(), None, None);
    let (handle, stop) = spawn_worker(&db.pool, "w-pod-cancel", fast_settings(), executor);

    // Wait for the create rather than a sleep: a Pod that exists is what makes the cancel a
    // deletion of a running Pod instead of a cancellation before anything started.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let pod = loop {
        let created = {
            let inner = stub.inner.lock().expect("stub lock");
            inner
                .created
                .first()
                .and_then(|manifest| manifest["metadata"]["name"].as_str().map(str::to_owned))
        };
        if let Some(pod) = created {
            break pod;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the worker never created a runner Pod"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

    let requested = store::cancel_job(&db.pool, TENANT, &id)
        .await
        .expect("cancel the running job");
    assert_eq!(requested.status, JobStatus::Running, "cancel is a request");

    wait_terminal(&db.pool, &ids, Duration::from_secs(15)).await;
    let _ = stop.send(());
    handle.await.expect("worker task").expect("worker loop");

    let row: (String, Option<Value>) =
        sqlx::query_as("SELECT status, result FROM jobs WHERE id = $1::uuid")
            .bind(&id)
            .fetch_one(&db.pool)
            .await
            .expect("read cancelled job");
    assert_eq!(row.0, "cancelled");
    assert!(row.1.is_none(), "a cancelled job has no result");

    let deletes = stub.inner.lock().expect("stub lock").deletes.clone();
    assert!(
        deletes.contains(&pod),
        "the running Pod {pod:?} must be deleted; the stub saw {deletes:?}"
    );

    db.finish().await;
}

/// An executor whose `test` jobs block until `release` is signalled and whose other jobs finish at
/// once. `peak` records the most `test` jobs that ever ran together.
fn blocking_test_executor(
    release: &Arc<tokio::sync::Semaphore>,
    peak: &Arc<AtomicUsize>,
) -> Box<worker::JobExecutor> {
    let release = Arc::clone(release);
    let peak = Arc::clone(peak);
    let running = Arc::new(AtomicUsize::new(0));
    Box::new(move |claim: JobClaim| -> ExecutorFuture {
        let release = Arc::clone(&release);
        let peak = Arc::clone(&peak);
        let running = Arc::clone(&running);
        Box::pin(async move {
            if claim.kind == JobKind::Test {
                peak.fetch_max(running.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                let _permit = release.acquire().await.expect("release stays open");
                running.fetch_sub(1, Ordering::SeqCst);
            }
            Ok(json!({"status": "succeeded"}))
        })
    })
}

/// The reported fault: with one slot, a format job waited 34-52 minutes behind a long test.
#[tokio::test]
async fn a_light_job_finishes_while_a_long_test_holds_the_only_general_slot() {
    let db = TestDb::new().await;
    let tests = enqueue(&db.pool, 2).await;
    let formats = enqueue_kind(&db.pool, JobKind::Format, 3).await;
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let mut settings = fast_settings();
    settings.concurrency = 1;
    settings.light_concurrency = 1;
    let (mut handle, stop) = spawn_worker(
        &db.pool,
        "w-light",
        settings,
        blocking_test_executor(&release, &peak),
    );

    tokio::select! {
        result = &mut handle => panic!("worker exited early: {result:?}"),
        () = wait_terminal(&db.pool, &formats, Duration::from_secs(20)) => {}
    }
    let unfinished: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE id::text = ANY($1) AND status IN ('queued', 'running')",
    )
    .bind(tests.clone())
    .fetch_one(&db.pool)
    .await
    .expect("count unfinished tests");
    assert_eq!(unfinished, 2, "both tests are still waiting or blocked");

    release.add_permits(2);
    tokio::select! {
        result = &mut handle => panic!("worker exited early: {result:?}"),
        () = wait_terminal(&db.pool, &tests, Duration::from_secs(20)) => {}
    }
    let _ = stop.send(());
    handle.await.expect("worker task").expect("worker loop");

    assert_eq!(
        peak.load(Ordering::SeqCst),
        1,
        "the light slot must never run a heavy job"
    );
    let attempts: Vec<i32> =
        sqlx::query_scalar("SELECT attempts FROM jobs WHERE id::text = ANY($1)")
            .bind([tests, formats].concat())
            .fetch_all(&db.pool)
            .await
            .expect("read attempts");
    assert_eq!(attempts, vec![1; 5], "every job was claimed exactly once");
    db.finish().await;
}

/// With the light slots turned off the worker is the strict queue it was.
#[tokio::test]
async fn without_light_slots_a_format_job_waits_for_the_test_ahead_of_it() {
    let db = TestDb::new().await;
    let tests = enqueue(&db.pool, 1).await;
    let formats = enqueue_kind(&db.pool, JobKind::Format, 1).await;
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let mut settings = fast_settings();
    settings.concurrency = 1;
    settings.light_concurrency = 0;
    let (handle, stop) = spawn_worker(
        &db.pool,
        "w-strict",
        settings,
        blocking_test_executor(&release, &peak),
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while peak.load(Ordering::SeqCst) == 0 {
        assert!(tokio::time::Instant::now() < deadline, "the test never ran");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(job_summary(&db.pool, &formats).await, "queued:0");

    release.add_permits(1);
    wait_terminal(
        &db.pool,
        &[tests, formats].concat(),
        Duration::from_secs(20),
    )
    .await;
    let _ = stop.send(());
    handle.await.expect("worker task").expect("worker loop");
    db.finish().await;
}

#[tokio::test]
async fn a_restricted_claim_skips_other_kinds_and_never_takes_a_row_twice() {
    let db = TestDb::new().await;
    let tests = enqueue(&db.pool, 1).await;
    let formats = enqueue_kind(&db.pool, JobKind::Format, 1).await;

    let (light, any) = tokio::join!(
        store::claim_job_of(&db.pool, "w-a", 60, LIGHT_SLOT),
        store::claim_job(&db.pool, "w-b", 60),
    );
    let light = light.expect("light claim");
    let any = any.expect("general claim").expect("a general job");
    assert_eq!(any.id, tests[0], "a general slot takes the oldest job");
    assert_eq!(light.expect("a light job").id, formats[0]);

    let more = enqueue(&db.pool, 1).await;
    let none = store::claim_job_of(&db.pool, "w-a", 60, LIGHT_SLOT)
        .await
        .expect("light claim");
    assert!(none.is_none(), "a light slot must leave {more:?} queued");
    db.finish().await;
}

/// What a general slot of a worker without light slots claims; `heavy_cap` is its
/// `CODING_WORKER_CONCURRENCY`.
async fn general_claim(pool: &PgPool, worker_id: &str, heavy_cap: usize) -> Option<String> {
    let slot = Slot {
        heavy_cap,
        ..LIGHT_SLOT
    };
    store::claim_job_of(pool, worker_id, 60, slot)
        .await
        .expect("general claim")
        .map(|claim| claim.id)
}

/// The worker that holds this job is dead: nobody renews the lease, and it has lapsed.
async fn lapse_lease(pool: &PgPool, id: &str) {
    sqlx::query(
        "UPDATE jobs SET lease_expires_at = now() - interval '1 second' WHERE id = $1::uuid",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("lapse the lease");
}

/// The Pod of a dead worker's job still compiles, so another worker may start nothing heavy until
/// it has taken that job over. The other heavy job is older, so queue order would pick it.
#[tokio::test]
async fn a_dead_workers_heavy_job_keeps_its_place_until_it_is_claimed_again() {
    let db = TestDb::new().await;
    let held = enqueue(&db.pool, 1).await.remove(0);
    assert_eq!(general_claim(&db.pool, "w-a", 1).await, Some(held.clone()));
    let other = enqueue(&db.pool, 1).await.remove(0);
    sqlx::query("UPDATE jobs SET queued_at = now() - interval '1 hour' WHERE id = $1::uuid")
        .bind(&other)
        .execute(&db.pool)
        .await
        .expect("age the other job");

    assert_eq!(general_claim(&db.pool, "w-b", 1).await, None, "valid lease");
    lapse_lease(&db.pool, &held).await;
    assert_eq!(
        general_claim(&db.pool, "w-b", 1).await,
        None,
        "lapsed lease, before the reaper ran"
    );
    let format = enqueue_kind(&db.pool, JobKind::Format, 1).await.remove(0);
    assert_eq!(
        general_claim(&db.pool, "w-b", 1).await,
        Some(format),
        "the cap does not hold up a light job"
    );

    assert_eq!(
        store::reap_expired(&db.pool, None).await.expect("reap"),
        (1, 0)
    );
    assert_eq!(general_claim(&db.pool, "w-b", 1).await, Some(held.clone()));
    assert_eq!(general_claim(&db.pool, "w-b", 1).await, None);

    sqlx::query("UPDATE jobs SET status = 'succeeded' WHERE id = $1::uuid")
        .bind(&held)
        .execute(&db.pool)
        .await
        .expect("finish the first job");
    assert_eq!(general_claim(&db.pool, "w-b", 1).await, Some(other));
    db.finish().await;
}

/// With a cap of two, a requeued job reserves its place while another heavy job runs.
#[tokio::test]
async fn a_requeued_heavy_job_is_not_overtaken_with_a_larger_cap() {
    let db = TestDb::new().await;
    let first = enqueue(&db.pool, 3).await;
    let a = general_claim(&db.pool, "w-a", 2).await.expect("first");
    let b = general_claim(&db.pool, "w-a", 2).await.expect("second");
    assert_eq!(general_claim(&db.pool, "w-a", 2).await, None);
    lapse_lease(&db.pool, &b).await;
    store::reap_expired(&db.pool, None).await.expect("reap");

    // Another transaction holds the requeued row, so the claim has to skip it: it must not take
    // the third job in its place.
    let mut tx = db.pool.begin().await.expect("begin");
    sqlx::query("SELECT 1 FROM jobs WHERE id = $1::uuid FOR UPDATE")
        .bind(&b)
        .execute(&mut *tx)
        .await
        .expect("lock the requeued row");
    assert_eq!(general_claim(&db.pool, "w-b", 2).await, None);
    tx.rollback().await.expect("rollback");

    assert_eq!(general_claim(&db.pool, "w-b", 2).await, Some(b));
    assert!(first.contains(&a));
    db.finish().await;
}

#[tokio::test]
async fn workers_that_claim_at_the_same_moment_start_one_heavy_job() {
    let db = TestDb::new().await;
    for round in 0..20 {
        enqueue(&db.pool, 4).await;
        let claims = tokio::join!(
            general_claim(&db.pool, "w-a", 1),
            general_claim(&db.pool, "w-b", 1),
            general_claim(&db.pool, "w-c", 1),
            general_claim(&db.pool, "w-d", 1),
        );
        let started = [claims.0, claims.1, claims.2, claims.3]
            .into_iter()
            .flatten()
            .count();
        assert_eq!(started, 1, "round {round}");
        sqlx::query("DELETE FROM jobs")
            .execute(&db.pool)
            .await
            .expect("clear the queue");
    }
    db.finish().await;
}

/// A kind this build does not know may be anything, so it counts as heavy, running or queued.
#[tokio::test]
async fn an_unknown_kind_counts_as_heavy() {
    let db = TestDb::new().await;
    let ids = enqueue(&db.pool, 2).await;
    sqlx::query("UPDATE jobs SET kind = 'from_a_newer_build' WHERE id = $1::uuid")
        .bind(&ids[0])
        .execute(&db.pool)
        .await
        .expect("make the first kind unknown");
    let slot = Slot {
        heavy_cap: 1,
        ..LIGHT_SLOT
    };
    let refused = store::claim_job_of(&db.pool, "w-a", 60, slot).await;
    assert!(
        matches!(refused, Err(AppError::Unavailable(_))),
        "{refused:?}"
    );
    assert_eq!(job_summary(&db.pool, &ids).await, "running:1,queued:0");
    assert_eq!(
        general_claim(&db.pool, "w-b", 1).await,
        None,
        "the running job of an unknown kind takes the only heavy place"
    );

    sqlx::query("UPDATE jobs SET status = 'queued', attempts = 0 WHERE id = $1::uuid")
        .bind(&ids[0])
        .execute(&db.pool)
        .await
        .expect("queue the unknown kind");
    sqlx::query("UPDATE jobs SET status = 'running' WHERE id = $1::uuid")
        .bind(&ids[1])
        .execute(&db.pool)
        .await
        .expect("run the known kind");
    assert_eq!(
        general_claim(&db.pool, "w-b", 1).await,
        None,
        "a queued job of an unknown kind waits for a heavy place"
    );

    // The same for a stored tier of a newer build, and for a row without one, on a kind that is
    // light by itself.
    sqlx::query("ALTER TABLE jobs DROP CONSTRAINT jobs_tier_check")
        .execute(&db.pool)
        .await
        .expect("allow a newer tier");
    for tier in [Some("from_a_newer_build"), None] {
        sqlx::query(
            "UPDATE jobs SET kind = 'format', tier = $2, status = 'queued', attempts = 0
             WHERE id = $1::uuid",
        )
        .bind(&ids[0])
        .bind(tier)
        .execute(&db.pool)
        .await
        .expect("store an unknown tier");
        for light_kinds in [None, Some(coding::job_tier::LIGHT_KINDS)] {
            let light = Slot {
                light_kinds,
                ..LIGHT_SLOT
            };
            let general = Slot {
                heavy_cap: 1,
                ..light
            };
            for slot in [light, general] {
                let claimed = store::claim_job_of(&db.pool, "w-c", 60, slot)
                    .await
                    .expect("claim");
                assert!(claimed.is_none(), "{tier:?} {slot:?}: {claimed:?}");
            }
        }
    }
    sqlx::query("UPDATE jobs SET status = 'succeeded' WHERE id = $1::uuid")
        .bind(&ids[1])
        .execute(&db.pool)
        .await
        .expect("free the heavy place");
    let claimed = store::claim_job_of(&db.pool, "w-c", 60, slot)
        .await
        .expect("claim")
        .expect("the heavy place is free");
    assert_eq!(claimed.id, ids[0]);
    assert_eq!(claimed.tier, coding::job_tier::JobTier::Heavy);
    db.finish().await;
}

/// Nobody will adopt the Pod of a job that ends with its worker, so the job keeps its place until
/// that Pod is deleted.
#[tokio::test]
async fn an_abandoned_job_ends_only_after_its_pod_is_gone() {
    let db = TestDb::new().await;
    for cancelled in [false, true] {
        let held = enqueue(&db.pool, 1).await.remove(0);
        assert_eq!(general_claim(&db.pool, "w-a", 1).await, Some(held.clone()));
        let other = enqueue(&db.pool, 1).await.remove(0);
        sqlx::query(
            "UPDATE jobs SET cancel_requested = $2,
                 max_attempts = CASE WHEN $2 THEN max_attempts ELSE attempts END
             WHERE id = $1::uuid",
        )
        .bind(&held)
        .bind(cancelled)
        .execute(&db.pool)
        .await
        .expect("leave the job nothing to retry");
        lapse_lease(&db.pool, &held).await;

        // A deleted Pod keeps running through its grace period.
        let stub = stub(StubInner {
            pod: Some(json!({ "status": { "phase": "Running" } })),
            ..Default::default()
        });
        let sandbox = sandbox_for(&stub).await;
        worker::reap_leases(&db.pool, Some(&sandbox)).await;
        let status = job_summary(&db.pool, std::slice::from_ref(&held)).await;
        assert_eq!(status, "running:1", "the pod still runs");
        assert_eq!(general_claim(&db.pool, "w-b", 1).await, None);

        stub.inner.lock().expect("stub lock").gone_after_reads = Some(0);
        worker::reap_leases(&db.pool, Some(&sandbox)).await;
        let ended = if cancelled { "cancelled:1" } else { "failed:1" };
        let status = job_summary(&db.pool, std::slice::from_ref(&held)).await;
        assert_eq!(status, ended);
        let pod = coding::sandbox::Sandbox::pod_name(&held);
        assert_eq!(
            stub.inner.lock().expect("stub lock").deletes,
            [pod.clone(), pod]
        );
        assert_eq!(general_claim(&db.pool, "w-b", 1).await, Some(other));
        sqlx::query("DELETE FROM jobs")
            .execute(&db.pool)
            .await
            .expect("clear the queue");
    }
    db.finish().await;
}

/// A cancel between the requeue and the next claim must not free the place of a Pod that runs.
#[tokio::test]
async fn a_requeued_job_that_is_cancelled_keeps_its_place_until_the_reaper_ends_it() {
    let db = TestDb::new().await;
    let held = enqueue(&db.pool, 1).await.remove(0);
    assert_eq!(general_claim(&db.pool, "w-a", 1).await, Some(held.clone()));
    let other = enqueue(&db.pool, 1).await.remove(0);
    lapse_lease(&db.pool, &held).await;
    store::reap_expired(&db.pool, None).await.expect("reap");

    let job = store::cancel_job(&db.pool, TENANT, &held)
        .await
        .expect("cancel");
    assert_eq!(job.status, JobStatus::Running, "its pod may still run");
    assert_eq!(general_claim(&db.pool, "w-b", 1).await, None);

    assert_eq!(
        store::reap_cancelled(&db.pool, None).await.expect("reap"),
        1
    );
    assert_eq!(general_claim(&db.pool, "w-b", 1).await, Some(other));
    db.finish().await;
}

/// A job whose create failed gives up its place, so the Pod it may have must be deleted first.
#[tokio::test]
async fn a_job_that_could_not_start_its_pod_deletes_what_may_exist() {
    let db = TestDb::new().await;
    let ids = enqueue(&db.pool, 1).await;
    sqlx::query("UPDATE jobs SET max_attempts = 1 WHERE id = $1::uuid")
        .bind(&ids[0])
        .execute(&db.pool)
        .await
        .expect("one attempt");
    let stub = stub(StubInner {
        create_status: 500,
        create_body: Some(json!({ "message": "the answer was lost" })),
        ..Default::default()
    });
    let executor = worker::sandbox_executor(sandbox_for(&stub).await, db.pool.clone(), None, None);
    let (handle, stop) = spawn_worker(&db.pool, "w-no-start", fast_settings(), executor);
    wait_terminal(&db.pool, &ids, Duration::from_secs(15)).await;
    let _ = stop.send(());
    handle.await.expect("worker task").expect("worker loop");

    assert_eq!(job_summary(&db.pool, &ids).await, "failed:1");
    assert_eq!(
        stub.inner.lock().expect("stub lock").deletes,
        [coding::sandbox::Sandbox::pod_name(&ids[0])]
    );
    db.finish().await;
}

#[tokio::test]
async fn jobs_overlap_up_to_the_concurrency_limit() {
    let db = TestDb::new().await;
    let ids = enqueue(&db.pool, 4).await;

    // Four jobs, two slots: the jobs must arrive in pairs. A barrier of two makes the limit
    // observable without timing: with one slot the lone waiter times out, with four slots all
    // four are in flight and the maximum reaches four.
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let executor: Box<worker::JobExecutor> = {
        let barrier = Arc::clone(&barrier);
        let in_flight = Arc::clone(&in_flight);
        let peak = Arc::clone(&peak);
        Box::new(move |_claim: JobClaim| -> ExecutorFuture {
            let barrier = Arc::clone(&barrier);
            let in_flight = Arc::clone(&in_flight);
            let peak = Arc::clone(&peak);
            Box::pin(async move {
                peak.fetch_max(
                    in_flight.fetch_add(1, Ordering::SeqCst) + 1,
                    Ordering::SeqCst,
                );
                let paired = tokio::time::timeout(Duration::from_secs(5), barrier.wait()).await;
                in_flight.fetch_sub(1, Ordering::SeqCst);
                paired.map_err(|_| JobError {
                    code: "no_overlap".to_owned(),
                    message: "a second slot never arrived".to_owned(),
                    details: None,
                    retryable: false,
                })?;
                // A runner result always carries its verdict; complete_job maps it onto the row.
                Ok(json!({"status": "succeeded", "ok": true}))
            })
        })
    };

    let mut settings = fast_settings();
    settings.concurrency = 2;
    let (mut handle, stop) = spawn_worker(&db.pool, "w-overlap", settings, executor);

    tokio::select! {
        result = &mut handle => panic!("worker exited before finishing the jobs: {result:?}"),
        () = wait_terminal(&db.pool, &ids, Duration::from_secs(20)) => {}
    }
    let _ = stop.send(());
    handle.await.expect("worker task").expect("worker loop");

    assert_eq!(
        peak.load(Ordering::SeqCst),
        2,
        "the concurrency limit is exactly two (one = serial, four = the limit was ignored)"
    );
    let succeeded: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE id::text = ANY($1) AND status = 'succeeded'",
    )
    .bind(ids)
    .fetch_one(&db.pool)
    .await
    .expect("count succeeded jobs");
    assert_eq!(
        succeeded, 4,
        "all four jobs must pass through the barrier in pairs"
    );

    db.finish().await;
}

#[tokio::test]
async fn a_stale_lease_token_cannot_finish_a_reclaimed_job() {
    let db = TestDb::new().await;
    let ids = enqueue(&db.pool, 1).await;
    let id = ids[0].clone();

    let first = store::claim_job(&db.pool, "w-fence", 60)
        .await
        .expect("claim")
        .expect("one job is queued");
    sqlx::query(
        "UPDATE jobs SET lease_expires_at = now() - interval '1 second' WHERE id = $1::uuid",
    )
    .bind(&id)
    .execute(&db.pool)
    .await
    .expect("expire the lease");
    assert_eq!(
        store::reap_expired(&db.pool, None).await.expect("reap"),
        (1, 0),
        "the abandoned lease is requeued"
    );

    let second = store::claim_job(&db.pool, "w-fence", 60)
        .await
        .expect("re-claim")
        .expect("the requeued job is claimable");
    assert_ne!(
        first.lease_owner, second.lease_owner,
        "each claim mints its own fencing token"
    );

    assert!(
        !store::heartbeat(&db.pool, &first.lease_owner, &id, 60)
            .await
            .expect("stale heartbeat"),
        "a stale token must not renew the new claim's lease"
    );
    assert!(
        !store::complete_job(&db.pool, &first.lease_owner, &id, &json!({"stale": true}))
            .await
            .expect("stale complete"),
        "a stale slot must not complete a job it no longer owns"
    );
    let result = json!({"status": "succeeded", "ok": true});
    assert!(
        store::complete_job(&db.pool, &second.lease_owner, &id, &result)
            .await
            .expect("owner complete"),
        "the current owner completes the job"
    );

    let row: (String, Option<Value>) =
        sqlx::query_as("SELECT status, result FROM jobs WHERE id = $1::uuid")
            .bind(&id)
            .fetch_one(&db.pool)
            .await
            .expect("read finished job");
    assert_eq!(row.0, "succeeded");
    assert_eq!(row.1, Some(result));

    db.finish().await;
}

#[tokio::test]
async fn a_panicking_slot_stops_its_heartbeat_and_the_job_is_reclaimed() {
    let db = TestDb::new().await;
    let ids = enqueue(&db.pool, 1).await;
    let id = ids[0].clone();

    let executor: Box<worker::JobExecutor> = Box::new(|_claim: JobClaim| -> ExecutorFuture {
        Box::pin(async { panic!("the executor died mid-run") })
    });
    let settings = WorkerSettings {
        lease_seconds: 1,
        // Faster than the lease on purpose: a detached heartbeat would renew it forever.
        heartbeat_interval: Duration::from_millis(200),
        poll_interval: Duration::from_millis(10),
        reap_interval: Duration::from_secs(60),
        pod_deadline_seconds: 900,
        concurrency: 1,
        light_concurrency: 0,
        memory_floor: None,
    };
    let (handle, stop) = spawn_worker(&db.pool, "w-panic", settings, executor);

    // The slot panics after the claim. The loop must survive it and the lease must lapse.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !handle.is_finished(),
        "a panicked slot must not stop the worker loop"
    );

    wait_lease_expired(&db.pool, &id).await;
    let (requeued, failed) = store::reap_expired(&db.pool, None).await.expect("reap");
    assert_eq!(
        (requeued, failed),
        (1, 0),
        "the panicked slot's job must be requeued, not left running forever"
    );

    let _ = stop.send(());
    handle.await.expect("worker task").expect("worker loop");
    db.finish().await;
}

/// A worker whose lease is short enough to observe a theft in a test.
fn quick_lease_settings() -> WorkerSettings {
    WorkerSettings {
        lease_seconds: 2,
        heartbeat_interval: Duration::from_millis(100),
        poll_interval: Duration::from_millis(10),
        reap_interval: Duration::from_secs(60),
        pod_deadline_seconds: 900,
        concurrency: 1,
        light_concurrency: 0,
        memory_floor: None,
    }
}

#[tokio::test]
async fn a_lost_lease_drops_the_executor_and_records_no_result() {
    let db = TestDb::new().await;
    let ids = enqueue(&db.pool, 1).await;
    let id = ids[0].clone();

    let started = Arc::new(Notify::new());
    let dropped = Arc::new(Notify::new());
    let executor: Box<worker::JobExecutor> = {
        let started = Arc::clone(&started);
        let dropped = Arc::clone(&dropped);
        Box::new(move |_claim: JobClaim| -> ExecutorFuture {
            let started = Arc::clone(&started);
            let dropped = Arc::clone(&dropped);
            Box::pin(async move {
                // A Drop guard: the future is not completing, so only cancellation can drop it.
                struct OnDrop(Arc<Notify>);
                impl Drop for OnDrop {
                    fn drop(&mut self) {
                        self.0.notify_one();
                    }
                }
                let _guard = OnDrop(dropped);
                started.notify_one();
                // Never resolves: only dropping the future can end this executor.
                std::future::pending::<Result<Value, JobError>>().await
            })
        })
    };

    let (handle, stop) = spawn_worker(&db.pool, "w-lease", quick_lease_settings(), executor);
    started.notified().await;

    // Someone else now owns the row; the next heartbeat must notice and stop this executor.
    sqlx::query("UPDATE jobs SET lease_owner = 'thief/1' WHERE id = $1::uuid")
        .bind(&id)
        .execute(&db.pool)
        .await
        .expect("steal the lease");

    tokio::time::timeout(Duration::from_secs(5), dropped.notified())
        .await
        .expect("the executor was not dropped after the lease was lost");

    let row: (String, String, Option<Value>) =
        sqlx::query_as("SELECT status, lease_owner, result FROM jobs WHERE id = $1::uuid")
            .bind(&id)
            .fetch_one(&db.pool)
            .await
            .expect("read stolen job");
    assert_eq!(
        row.0, "running",
        "the old worker must not finish a job it lost"
    );
    assert_eq!(row.1, "thief/1");
    assert!(row.2.is_none());

    let _ = stop.send(());
    handle.await.expect("worker task").expect("worker loop");
    db.finish().await;
}

#[tokio::test]
async fn reap_expired_never_requeues_a_cancel_requested_row() {
    let db = TestDb::new().await;
    let ids = enqueue(&db.pool, 1).await;
    let id = ids[0].clone();

    // A running claim whose lease lapsed and whose cancel arrived at the same moment.
    sqlx::query(
        "UPDATE jobs SET status = 'running', lease_owner = 'w/1', attempts = 1,
             lease_expires_at = now() - interval '1 second', cancel_requested = true
         WHERE id = $1::uuid",
    )
    .bind(&id)
    .execute(&db.pool)
    .await
    .expect("stage a cancelled, expired claim");

    let (requeued, failed) = store::reap_expired(&db.pool, None)
        .await
        .expect("reap leases");
    assert_eq!(
        (requeued, failed),
        (0, 0),
        "the lease sweep must leave a cancel-requested row to the cancel sweep"
    );
    let (status,): (String,) = sqlx::query_as("SELECT status FROM jobs WHERE id = $1::uuid")
        .bind(&id)
        .fetch_one(&db.pool)
        .await
        .expect("read staged job");
    assert_eq!(status, "running");

    let cancelled = store::reap_cancelled(&db.pool, None)
        .await
        .expect("reap cancels");
    assert_eq!(cancelled, 1);
    let claim = store::claim_job(&db.pool, "w-2", 60)
        .await
        .expect("claim a cancelled row");
    assert!(claim.is_none(), "a cancelled row must never be claimed");

    db.finish().await;
}

#[tokio::test]
async fn a_queued_cancel_requested_row_is_healed_to_cancelled() {
    let db = TestDb::new().await;
    let ids = enqueue(&db.pool, 1).await;
    let id = ids[0].clone();

    // The state an older build could leave behind: requeued with the cancel flag still set.
    // `claim_job` skips it forever, so only the cancel sweep can end it.
    sqlx::query("UPDATE jobs SET cancel_requested = true WHERE id = $1::uuid")
        .bind(&id)
        .execute(&db.pool)
        .await
        .expect("strand a queued cancelled job");

    let cancelled = store::reap_cancelled(&db.pool, None)
        .await
        .expect("reap cancels");
    assert_eq!(cancelled, 1);
    let claim = store::claim_job(&db.pool, "w-2", 60)
        .await
        .expect("claim a cancelled row");
    assert!(claim.is_none());

    db.finish().await;
}

/// A runner verdict is the job row's status, not a footnote inside `result`.
#[tokio::test]
async fn complete_job_maps_unsupported() {
    let db = TestDb::new().await;
    let ids = enqueue(&db.pool, 1).await;
    let claim = store::claim_job(&db.pool, "w-map", 60)
        .await
        .expect("claim")
        .expect("the queued job is claimable");
    assert!(
        store::complete_job(
            &db.pool,
            &claim.lease_owner,
            &ids[0],
            &json!({"status": "unsupported", "summary": "kind scan is not implemented"}),
        )
        .await
        .expect("complete")
    );
    let row: (String,) = sqlx::query_as("SELECT status FROM jobs WHERE id = $1::uuid")
        .bind(&ids[0])
        .fetch_one(&db.pool)
        .await
        .expect("read finished job");
    assert_eq!(row.0, "unsupported", "nothing ran, so the job is not green");
    db.finish().await;
}

/// The runner's own deadline is `timeout`; the row must say `timed_out`.
#[tokio::test]
async fn complete_job_maps_timeout() {
    let db = TestDb::new().await;
    let ids = enqueue(&db.pool, 1).await;
    let claim = store::claim_job(&db.pool, "w-map", 60)
        .await
        .expect("claim")
        .expect("the queued job is claimable");
    assert!(
        store::complete_job(
            &db.pool,
            &claim.lease_owner,
            &ids[0],
            &json!({"status": "timeout", "summary": "the job deadline was exceeded"}),
        )
        .await
        .expect("complete")
    );
    let row: (String,) = sqlx::query_as("SELECT status FROM jobs WHERE id = $1::uuid")
        .bind(&ids[0])
        .fetch_one(&db.pool)
        .await
        .expect("read finished job");
    assert_eq!(row.0, "timed_out", "a timed-out job is not green");
    db.finish().await;
}

/// A Pod that outlived the job deadline is `timed_out`, not a plain failure.
#[tokio::test]
async fn fail_job_maps_a_timeout_to_timed_out() {
    let db = TestDb::new().await;
    let ids = enqueue(&db.pool, 1).await;
    let claim = store::claim_job(&db.pool, "w-map", 60)
        .await
        .expect("claim")
        .expect("the queued job is claimable");
    let error = JobError {
        code: "timeout".to_owned(),
        message: "the runner pod did not finish within 60s".to_owned(),
        details: None,
        retryable: true,
    };
    assert!(
        store::fail_job(&db.pool, &claim.lease_owner, &ids[0], &error)
            .await
            .expect("fail")
    );
    let row: (String,) = sqlx::query_as("SELECT status FROM jobs WHERE id = $1::uuid")
        .bind(&ids[0])
        .fetch_one(&db.pool)
        .await
        .expect("read finished job");
    assert_eq!(row.0, "timed_out");
    db.finish().await;
}

/// A retryable infrastructure failure is requeued and retried within `max_attempts`; the second
/// attempt's success completes the job.
#[tokio::test]
async fn a_retryable_failure_is_requeued_and_retried() {
    let db = TestDb::new().await;
    let ids = enqueue(&db.pool, 1).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let executor: Box<worker::JobExecutor> = {
        let calls = Arc::clone(&calls);
        Box::new(move |_claim: JobClaim| -> ExecutorFuture {
            let calls = Arc::clone(&calls);
            Box::pin(async move {
                let attempt = calls.fetch_add(1, Ordering::SeqCst) + 1;
                if attempt == 1 {
                    Err(JobError {
                        code: "runner_infrastructure".to_owned(),
                        message: "kata shim died (exit 255)".to_owned(),
                        details: None,
                        retryable: true,
                    })
                } else {
                    Ok(json!({"status": "succeeded", "summary": "ok"}))
                }
            })
        })
    };
    let (mut handle, stop) = spawn_worker(&db.pool, "w-retry", fast_settings(), executor);
    tokio::select! {
        result = &mut handle => panic!("worker exited before finishing: {result:?}"),
        () = wait_terminal(&db.pool, &ids, Duration::from_secs(30)) => {}
    }
    let _ = stop.send(());
    handle.await.expect("worker task").expect("worker loop");

    let row: (String, i32) =
        sqlx::query_as("SELECT status, attempts FROM jobs WHERE id = $1::uuid")
            .bind(&ids[0])
            .fetch_one(&db.pool)
            .await
            .expect("read job");
    assert_eq!(
        row,
        ("succeeded".to_owned(), 2),
        "the retry ran once and succeeded"
    );
    let delays: Vec<i64> = sqlx::query_scalar(
        "SELECT (payload ->> 'retry_in_seconds')::bigint FROM job_events
         WHERE job_id = $1::uuid AND kind = 'retrying'",
    )
    .bind(&ids[0])
    .fetch_all(&db.pool)
    .await
    .expect("read retrying events");
    assert_eq!(delays, [5], "one retry was recorded, after the first delay");
    db.finish().await;
}

/// The attempt budget bounds retries: a retryable failure that keeps failing ends `failed` once
/// `max_attempts` is spent.
#[tokio::test]
async fn a_retryable_failure_stops_at_the_attempt_budget() {
    let db = TestDb::new().await;
    let ids = enqueue(&db.pool, 1).await;
    sqlx::query("UPDATE jobs SET max_attempts = 2 WHERE id = $1::uuid")
        .bind(&ids[0])
        .execute(&db.pool)
        .await
        .expect("lower the attempt budget");
    let executor: Box<worker::JobExecutor> = Box::new(|_claim: JobClaim| -> ExecutorFuture {
        Box::pin(async {
            Err(JobError {
                code: "runner_infrastructure".to_owned(),
                message: "kata shim died (exit 255)".to_owned(),
                details: None,
                retryable: true,
            })
        })
    });
    let (mut handle, stop) = spawn_worker(&db.pool, "w-budget", fast_settings(), executor);
    tokio::select! {
        result = &mut handle => panic!("worker exited before finishing: {result:?}"),
        () = wait_terminal(&db.pool, &ids, Duration::from_secs(30)) => {}
    }
    let _ = stop.send(());
    handle.await.expect("worker task").expect("worker loop");

    let row: (String, i32, Option<String>) =
        sqlx::query_as("SELECT status, attempts, error ->> 'code' FROM jobs WHERE id = $1::uuid")
            .bind(&ids[0])
            .fetch_one(&db.pool)
            .await
            .expect("read job");
    assert_eq!(row.0, "failed");
    assert_eq!(row.1, 2, "two attempts were spent");
    assert_eq!(row.2.as_deref(), Some("runner_infrastructure"));
    db.finish().await;
}

/// A short outage must not spend every attempt within seconds: each retry waits longer than the
/// last, a longer `Retry-After` is respected up to a minute, and other jobs are not held up.
#[tokio::test]
async fn a_requeued_job_waits_longer_after_each_attempt() {
    let db = TestDb::new().await;
    let ids = enqueue(&db.pool, 1).await;
    sqlx::query("UPDATE jobs SET max_attempts = 5 WHERE id = $1::uuid")
        .bind(&ids[0])
        .execute(&db.pool)
        .await
        .expect("raise the attempt budget");

    for retry_after in [Some(45), None, Some(3600)] {
        let claim = store::claim_job(&db.pool, "w-delay", 60)
            .await
            .expect("claim")
            .expect("the job is due");
        assert_eq!(claim.id, ids[0]);
        let error = JobError {
            code: "workspace_git_unavailable".to_owned(),
            message: "GitHub is unavailable".to_owned(),
            details: retry_after.map(|seconds| json!({ "retry_after_seconds": seconds })),
            retryable: true,
        };
        assert!(
            store::requeue_job(&db.pool, &claim.lease_owner, &claim.id, &error)
                .await
                .expect("requeue")
        );
        assert!(
            store::claim_job(&db.pool, "w-delay", 60)
                .await
                .expect("early claim")
                .is_none(),
            "a requeued job is not claimable before its delay has passed"
        );
        // Let the delay pass without sleeping through it.
        sqlx::query("UPDATE jobs SET not_before = now() WHERE id = $1::uuid")
            .bind(&ids[0])
            .execute(&db.pool)
            .await
            .expect("end the delay");
    }

    let delays: Vec<i64> = sqlx::query_scalar(
        "SELECT (payload ->> 'retry_in_seconds')::bigint FROM job_events
         WHERE job_id = $1::uuid AND kind = 'retrying' ORDER BY seq",
    )
    .bind(&ids[0])
    .fetch_all(&db.pool)
    .await
    .expect("read the delays");
    assert_eq!(
        delays,
        [45, 20, 60],
        "a longer Retry-After wins over the 5 s step, then the 20 s step, then the one-minute cap"
    );

    sqlx::query("UPDATE jobs SET not_before = now() + interval '1 hour' WHERE id = $1::uuid")
        .bind(&ids[0])
        .execute(&db.pool)
        .await
        .expect("delay the first job");
    let other = enqueue(&db.pool, 1).await;
    let claim = store::claim_job(&db.pool, "w-delay", 60)
        .await
        .expect("claim another job")
        .expect("a waiting job does not hold up the queue");
    assert_eq!(claim.id, other[0]);
    db.finish().await;
}

/// A timeout keeps its terminal `timed_out` status and is never requeued.
#[tokio::test]
async fn a_timeout_is_not_requeued() {
    let db = TestDb::new().await;
    let ids = enqueue(&db.pool, 1).await;
    let executor: Box<worker::JobExecutor> = Box::new(|_claim: JobClaim| -> ExecutorFuture {
        Box::pin(async {
            Err(JobError {
                code: "timeout".to_owned(),
                message: "the runner pod did not finish within 60s".to_owned(),
                details: None,
                retryable: true,
            })
        })
    });
    let (mut handle, stop) = spawn_worker(&db.pool, "w-timeout", fast_settings(), executor);
    tokio::select! {
        result = &mut handle => panic!("worker exited before finishing: {result:?}"),
        () = wait_terminal(&db.pool, &ids, Duration::from_secs(30)) => {}
    }
    let _ = stop.send(());
    handle.await.expect("worker task").expect("worker loop");
    let row: (String, i32) =
        sqlx::query_as("SELECT status, attempts FROM jobs WHERE id = $1::uuid")
            .bind(&ids[0])
            .fetch_one(&db.pool)
            .await
            .expect("read job");
    assert_eq!(row, ("timed_out".to_owned(), 1));
    db.finish().await;
}

fn analyze_claim(workspace_id: &str, base_revision: i64) -> JobClaim {
    JobClaim {
        id: "00000000-0000-4000-8000-000000000250".to_owned(),
        tenant_id: TENANT.to_owned(),
        kind: JobKind::Analyze,
        workspace_id: None,
        input: json!({
            "source": {"kind": "workspace", "id": workspace_id},
            "analyze": {
                "families": ["structure"],
                "changed": {"base_revision": base_revision.to_string()}
            }
        }),
        timeout_seconds: 60,
        attempts: 1,
        shutdowns: 0,
        tier: coding::job_tier::JobTier::Heavy,
        escalated: false,
        lease_owner: LeaseOwner::new("test-worker/unit"),
    }
}

/// A workspace whose base revision contains two byte-identical files sharing one
/// content-addressed blob.
async fn create_shared_blob_workspace(pool: &PgPool) -> (String, i64) {
    let mut tree = Tree::new();
    for (path, text) in [
        ("fixtures/procedure_published.json", "{\"id\":1}\n"),
        ("fixtures/procedure_version.json", "{\"id\":1}\n"),
        ("README.md", "# demo\n"),
    ] {
        tree.insert(
            path.to_owned(),
            TreeFile::regular(text.as_bytes().to_vec(), false),
        );
    }
    let meta = workspace_store::create(
        pool,
        TENANT,
        Some("shared-blob"),
        NewWorkspaceBase {
            kind: "empty",
            repo: None,
            git_ref: None,
            commit: None,
        },
        &tree,
    )
    .await
    .expect("create workspace");
    (meta.id, meta.revision)
}

fn succeeded_pod() -> StubInner {
    StubInner {
        pod: Some(json!({"status": {"phase": "Succeeded"}})),
        log: "{\"coding_result\":{\"status\":\"succeeded\"}}\n".to_owned(),
        ..Default::default()
    }
}

/// Two byte-identical files share one content-addressed workspace blob. The analyze base
/// snapshot must carry both paths; consuming the shared blob for the first path used to drop
/// every later duplicate silently.
#[tokio::test]
async fn analyze_base_snapshot_keeps_duplicate_files_sharing_one_blob() {
    let db = TestDb::new().await;
    let (workspace_id, revision) = create_shared_blob_workspace(&db.pool).await;
    let stub = stub(succeeded_pod());
    let sandbox = sandbox_for(&stub).await;

    let result = worker::execute_sandbox(
        &sandbox,
        &db.pool,
        Some("http://coding.example.test:8687"),
        None,
        analyze_claim(&workspace_id, revision),
    )
    .await
    .expect("analyze job succeeds");
    assert_eq!(result["status"], "succeeded", "{result}");

    let created = stub.inner.lock().expect("stub lock").created.clone();
    assert_eq!(created.len(), 1, "one Pod created");
    let spec_text = created[0]["spec"]["containers"][0]["env"][0]["value"]
        .as_str()
        .expect("CODING_JOB_SPEC value");
    let spec: Value = serde_json::from_str(spec_text).expect("job spec json");
    let base = &spec["input"]["analyze"]["base_snapshot"];
    assert_eq!(base["kind"], "upload", "base snapshot prepared: {base}");
    let source_id = base["id"].as_str().expect("base snapshot source id");
    let blob: Vec<u8> =
        sqlx::query_scalar("SELECT blob FROM sources WHERE id = $1::uuid AND tenant_id = $2")
            .bind(source_id)
            .bind(TENANT)
            .fetch_one(&db.pool)
            .await
            .expect("base snapshot source blob");

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("worker-shared-blob-{}-{nanos}", std::process::id()));
    coding::source_archive::unpack(&blob, &dir).expect("unpack base snapshot");
    for path in [
        "fixtures/procedure_published.json",
        "fixtures/procedure_version.json",
    ] {
        assert_eq!(
            std::fs::read_to_string(dir.join(path)).expect("duplicate-content file present"),
            "{\"id\":1}\n",
            "{path}"
        );
    }
    std::fs::remove_dir_all(&dir).expect("remove temp snapshot");
    db.finish().await;
}

/// A missing base-revision blob fails the job instead of silently producing a snapshot with
/// files omitted. The workspace advances to a second revision that no longer references the
/// deleted blob, so only `prepare_analyze_base_snapshot` — not the current-source load — can
/// detect it.
#[tokio::test]
async fn analyze_base_snapshot_errors_on_missing_blob_instead_of_skipping_files() {
    let db = TestDb::new().await;
    let (workspace_id, base_revision) = create_shared_blob_workspace(&db.pool).await;
    let ops = [
        coding::workspace::EditOp::Write {
            path: "fixtures/procedure_published.json".to_owned(),
            text: Some("{\"id\":2}\n".to_owned()),
            base64: None,
            encoding: None,
            executable: None,
        },
        coding::workspace::EditOp::Write {
            path: "fixtures/procedure_version.json".to_owned(),
            text: Some("{\"id\":3}\n".to_owned()),
            base64: None,
            encoding: None,
            executable: None,
        },
    ];
    let (current_revision, _) =
        workspace_store::apply(&db.pool, TENANT, &workspace_id, Some(base_revision), &ops)
            .await
            .expect("advance workspace past the shared blob");
    assert_eq!(current_revision, base_revision + 1);

    let sha = coding::workspace::sha256_hex(b"{\"id\":1}\n");
    // Simulate a corrupt workspace blob store: the revision manifests (0 and 1) keep referencing
    // the old sha while its blob row is gone. The real schema guards that with
    // workspace_revision_files -> workspace_blobs, so drop the FK in this test's private schema.
    sqlx::query(
        "ALTER TABLE workspace_revision_files \
         DROP CONSTRAINT workspace_revision_files_tenant_id_sha256_fkey",
    )
    .execute(&db.pool)
    .await
    .expect("drop revision-blob FK in test schema");
    let deleted = sqlx::query("DELETE FROM workspace_blobs WHERE tenant_id = $1 AND sha256 = $2")
        .bind(TENANT)
        .bind(&sha)
        .execute(&db.pool)
        .await
        .expect("delete shared blob");
    assert_eq!(deleted.rows_affected(), 1);

    let stub = stub(succeeded_pod());
    let sandbox = sandbox_for(&stub).await;
    let error = worker::execute_sandbox(
        &sandbox,
        &db.pool,
        Some("http://coding.example.test:8687"),
        None,
        analyze_claim(&workspace_id, base_revision),
    )
    .await
    .expect_err("a missing base blob must fail the job");
    assert_eq!(error.code, "workspace_blob_missing", "{error:?}");
    assert!(
        !error.retryable,
        "a missing blob is deterministic and must not be retried: {error:?}"
    );
    assert!(error.message.contains("is missing"), "{}", error.message);
    assert!(
        stub.inner.lock().expect("stub lock").created.is_empty(),
        "no Pod is created for an incomplete base snapshot"
    );
    let sources: i64 = sqlx::query_scalar("SELECT count(*) FROM sources WHERE tenant_id = $1")
        .bind(TENANT)
        .fetch_one(&db.pool)
        .await
        .expect("count sources");
    assert_eq!(sources, 0, "no base-snapshot upload is created");
    db.finish().await;
}

/// `repo_tree`/`repo_file` read executor against a stub GitHub API. No database, no Pod. The stub
/// records every request, so the tests assert what was asked, not only what came back.
mod read_executor {
    use std::sync::{Arc, Mutex};

    use axum::Json;
    use axum::Router;
    use axum::extract::{Request, State};
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Response};
    use serde_json::{Value, json};

    use coding::github_app::GitHubApp;
    use coding::read::execute_with_allowlist;
    use coding::source_archive::sha256_hex;
    use coding::store::{JobClaim, LeaseOwner};

    const REPO: &str = "fixture/read";
    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
    const FILE_TEXT: &str = "[package]\nname = \"x\"\n";

    #[derive(Clone, Default)]
    struct Stub {
        seen: Arc<Mutex<Vec<String>>>,
    }

    async fn serve(stub: Stub) -> String {
        let app = Router::new().fallback(api).with_state(stub);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub");
        let address = listener.local_addr().expect("stub address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{address}")
    }

    async fn api(State(stub): State<Stub>, request: Request) -> Response {
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        let query = request.uri().query().unwrap_or_default().to_owned();
        stub.seen
            .lock()
            .expect("stub lock")
            .push(format!("{method} {path}?{query}"));

        if path.starts_with("/app/installations/") {
            return Json(json!({"token": "ghs_read"})).into_response();
        }
        match path.as_str() {
            p if p == format!("/repos/{REPO}/commits/main") => {
                Json(json!({"sha": "tree-commit"})).into_response()
            }
            p if p == format!("/repos/{REPO}/commits/{COMMIT}") => {
                Json(json!({"sha": COMMIT})).into_response()
            }
            p if p == format!("/repos/{REPO}/git/commits/tree-commit") => {
                Json(json!({"tree": {"sha": "tree-sha"}})).into_response()
            }
            p if p == format!("/repos/{REPO}/git/trees/tree-sha") => Json(json!({
                // Deliberately out of order, with a directory entry that must be filtered out.
                "tree": [
                    {"path": "src/b.rs", "type": "blob", "sha": "blob-b"},
                    {"path": "src/a.rs", "type": "blob", "sha": "blob-a"},
                    {"path": "Cargo.toml", "type": "blob", "sha": "blob-cargo"},
                    {"path": "src", "type": "tree", "sha": "tree-src"},
                ],
                "truncated": false,
            }))
            .into_response(),
            p if p == format!("/repos/{REPO}/contents/Cargo.toml") => Json(json!({
                "type": "file",
                "sha": "blob-cargo",
                "size": FILE_TEXT.len(),
                "encoding": "base64",
                "content": b64(FILE_TEXT.as_bytes()),
            }))
            .into_response(),
            p if p == format!("/repos/{REPO}/contents/too-big.txt") => Json(json!({
                "type": "file",
                "sha": "blob-big",
                "size": 600_000,
                "encoding": "base64",
                "content": b64(b"x"),
            }))
            .into_response(),
            p if p == format!("/repos/{REPO}/contents/binary.bin") => Json(json!({
                "type": "file",
                "sha": "blob-bin",
                "size": 2,
                "encoding": "base64",
                "content": b64(&[0xff, 0xfe]),
            }))
            .into_response(),
            p if p == format!("/repos/{REPO}/contents/forbidden.txt") => {
                StatusCode::FORBIDDEN.into_response()
            }
            p if p == format!("/repos/{REPO}/contents/throttled.txt") => (
                StatusCode::FORBIDDEN,
                Json(json!({"message": "You have exceeded a secondary rate limit."})),
            )
                .into_response(),
            p if p == format!("/repos/{REPO}/commits/unknown") => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({"message": "No commit found for SHA: unknown"})),
            )
                .into_response(),
            _ => (StatusCode::NOT_FOUND, format!("unexpected {method} {path}")).into_response(),
        }
    }

    fn b64(data: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
        for chunk in data.chunks(3) {
            let first = u32::from(chunk[0]);
            let second = chunk.get(1).map_or(0, |byte| u32::from(*byte));
            let third = chunk.get(2).map_or(0, |byte| u32::from(*byte));
            let triple = (first << 16) | (second << 8) | third;
            out.push(char::from(ALPHABET[slot(triple >> 18)]));
            out.push(char::from(ALPHABET[slot(triple >> 12)]));
            out.push(if chunk.len() > 1 {
                char::from(ALPHABET[slot(triple >> 6)])
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                char::from(ALPHABET[slot(triple)])
            } else {
                '='
            });
        }
        out
    }

    fn slot(triple_shifted: u32) -> usize {
        usize::try_from(triple_shifted & 0x3f).expect("a 6-bit slot")
    }

    fn claim(kind: coding::domain::JobKind, read: &Value) -> JobClaim {
        JobClaim {
            id: "00000000-0000-0000-0000-000000000053".to_owned(),
            tenant_id: "read-test".to_owned(),
            kind,
            workspace_id: None,
            input: json!({ "read": read }),
            timeout_seconds: 60,
            attempts: 1,
            shutdowns: 0,
            tier: coding::job_tier::JobTier::Heavy,
            escalated: false,
            lease_owner: LeaseOwner::new("test-worker/read"),
        }
    }

    async fn run(
        api: &str,
        kind: coding::domain::JobKind,
        read: &Value,
    ) -> Result<Value, coding::domain::JobError> {
        let app = GitHubApp::with_signer("1", "2", api, |_| Ok(vec![1u8; 256]));
        execute_with_allowlist(Some(&app), claim(kind, read), &[REPO.to_owned()]).await
    }

    fn repo_requests(stub: &Stub) -> Vec<String> {
        stub.seen
            .lock()
            .expect("stub lock")
            .iter()
            .filter(|line| line.contains("/repos/"))
            .cloned()
            .collect()
    }

    /// @verify=RJS.1 — a `repo_tree` result declares status succeeded so the job is not failed.
    #[tokio::test]
    async fn repo_tree_result_is_succeeded() {
        let stub = Stub::default();
        let api = serve(stub.clone()).await;
        let result = run(
            &api,
            coding::domain::JobKind::RepoTree,
            &json!({"repo": REPO, "ref": "main", "limit": 2}),
        )
        .await
        .expect("tree read");
        assert_eq!(result["status"], "succeeded", "{result}");
        assert!(
            result["summary"].as_str().is_some_and(|s| !s.is_empty()),
            "{result}"
        );
        assert_eq!(
            coding::store::completed_status(&result),
            "succeeded",
            "{result}"
        );
    }

    /// @verify=RJS.2 — a `repo_file` result declares status succeeded so the job is not failed.
    #[tokio::test]
    async fn repo_file_result_is_succeeded() {
        let stub = Stub::default();
        let api = serve(stub.clone()).await;
        let result = run(
            &api,
            coding::domain::JobKind::RepoFile,
            &json!({"repo": REPO, "ref": COMMIT, "path": "Cargo.toml"}),
        )
        .await
        .expect("file read");
        assert_eq!(result["status"], "succeeded", "{result}");
        assert!(
            result["summary"].as_str().is_some_and(|s| !s.is_empty()),
            "{result}"
        );
        assert_eq!(
            coding::store::completed_status(&result),
            "succeeded",
            "{result}"
        );
    }

    #[tokio::test]
    async fn tree_is_pinned_sorted_and_capped() {
        let stub = Stub::default();
        let api = serve(stub.clone()).await;
        let result = run(
            &api,
            coding::domain::JobKind::RepoTree,
            &json!({"repo": REPO, "ref": "main", "limit": 2}),
        )
        .await
        .expect("the tree read succeeds");

        // The commit the branch pinned, not the branch name.
        assert_eq!(result["commit"], "tree-commit", "{result}");
        // Sorted, capped at the limit, with the directory entry filtered out.
        assert_eq!(
            result["entries"].as_array().map(Vec::len),
            Some(2),
            "{result}"
        );
        assert_eq!(result["entries"][0]["path"], "Cargo.toml", "{result}");
        assert_eq!(result["entries"][0]["blob_sha"], "blob-cargo", "{result}");
        assert_eq!(result["entries"][1]["path"], "src/a.rs", "{result}");
        assert_eq!(result["total"], 3, "{result}");
        assert_eq!(
            result["truncated"], true,
            "the cap must name the truncation"
        );

        // The stub saw exactly the three requests the design names, in order.
        assert_eq!(
            repo_requests(&stub),
            vec![
                format!("GET /repos/{REPO}/commits/main?"),
                format!("GET /repos/{REPO}/git/commits/tree-commit?"),
                format!("GET /repos/{REPO}/git/trees/tree-sha?recursive=1"),
            ]
        );

        // A prefix filters the entries to the subtree.
        let prefixed = run(
            &api,
            coding::domain::JobKind::RepoTree,
            &json!({"repo": REPO, "ref": "main", "prefix": "src"}),
        )
        .await
        .expect("the prefixed tree read succeeds");
        let paths: Vec<&str> = prefixed["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .filter_map(|entry| entry["path"].as_str())
            .collect();
        assert_eq!(paths, vec!["src/a.rs", "src/b.rs"], "{prefixed}");
        assert_eq!(prefixed["total"], 2, "{prefixed}");
    }

    #[tokio::test]
    async fn file_read_resolves_a_branch_ref_to_its_commit() {
        let stub = Stub::default();
        let api = serve(stub.clone()).await;
        let result = run(
            &api,
            coding::domain::JobKind::RepoFile,
            &json!({"repo": REPO, "ref": "main", "path": "Cargo.toml"}),
        )
        .await
        .expect("the branch file read succeeds");
        // The response pins the resolved commit and reads the file at that immutable commit.
        assert_eq!(result["commit"], "tree-commit", "{result}");
        assert_eq!(result["content"], FILE_TEXT, "{result}");
        assert_eq!(
            repo_requests(&stub),
            vec![
                format!("GET /repos/{REPO}/commits/main?"),
                format!("GET /repos/{REPO}/contents/Cargo.toml?ref=tree-commit"),
            ]
        );
    }

    #[tokio::test]
    async fn file_read_is_exact_and_bounded() {
        let stub = Stub::default();
        let api = serve(stub.clone()).await;

        let result = run(
            &api,
            coding::domain::JobKind::RepoFile,
            &json!({"repo": REPO, "ref": COMMIT, "path": "Cargo.toml"}),
        )
        .await
        .expect("the file read succeeds");
        assert_eq!(result["commit"], COMMIT, "{result}");
        assert_eq!(result["path"], "Cargo.toml", "{result}");
        assert_eq!(result["blob_sha"], "blob-cargo", "{result}");
        assert_eq!(result["content"], FILE_TEXT, "{result}");
        assert_eq!(
            result["content_sha256"],
            sha256_hex(FILE_TEXT.as_bytes()),
            "{result}"
        );
        assert_eq!(
            result["bytes"],
            u64::try_from(FILE_TEXT.len()).expect("length"),
            "{result}"
        );
        assert_eq!(
            repo_requests(&stub),
            vec![
                format!("GET /repos/{REPO}/commits/{COMMIT}?"),
                format!("GET /repos/{REPO}/contents/Cargo.toml?ref={COMMIT}"),
            ]
        );

        // A file over the 512 KiB cap is refused before it is decoded.
        let error = run(
            &api,
            coding::domain::JobKind::RepoFile,
            &json!({"repo": REPO, "ref": COMMIT, "path": "too-big.txt"}),
        )
        .await
        .expect_err("an oversize file is refused");
        assert_eq!(error.code, "read_too_large", "{}", error.message);

        // A file that is not UTF-8 is refused.
        let error = run(
            &api,
            coding::domain::JobKind::RepoFile,
            &json!({"repo": REPO, "ref": COMMIT, "path": "binary.bin"}),
        )
        .await
        .expect_err("a non-UTF-8 file is refused");
        assert_eq!(error.code, "read_not_utf8", "{}", error.message);

        // A 403 is the App missing Contents: read, a typed refusal, not an empty answer.
        let error = run(
            &api,
            coding::domain::JobKind::RepoFile,
            &json!({"repo": REPO, "ref": COMMIT, "path": "forbidden.txt"}),
        )
        .await
        .expect_err("a 403 is a typed refusal");
        assert_eq!(error.code, "github_permission_denied", "{}", error.message);
        assert!(!error.retryable, "{}", error.message);

        // A 403 that is a rate limit says nothing about access: retry later.
        let error = run(
            &api,
            coding::domain::JobKind::RepoFile,
            &json!({"repo": REPO, "ref": COMMIT, "path": "throttled.txt"}),
        )
        .await
        .expect_err("a rate limit fails the read");
        assert_eq!(error.code, "github_api_error", "{}", error.message);
        assert!(error.retryable, "{}", error.message);

        // GitHub answers 422, not 404, for a ref it does not know.
        let error = run(
            &api,
            coding::domain::JobKind::RepoTree,
            &json!({"repo": REPO, "ref": "unknown"}),
        )
        .await
        .expect_err("an unknown ref is a typed refusal");
        assert_eq!(error.code, "read_not_found", "{}", error.message);
    }
}
