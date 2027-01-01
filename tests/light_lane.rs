//! The light lane: which jobs run beside a heavy one, when, and what a worker shutdown costs them.
//! `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip. Each test gets its own
//! schema.

#![allow(clippy::too_many_lines)] // reason: scenario tests read as one linear flow.

use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use tokio::sync::{Semaphore, oneshot};
use tokio::task::JoinHandle;
use tower::ServiceExt;

use coding::domain::{JobError, JobKind, JobStatus};
use coding::error::AppError;
use coding::job_tier::JobTier;
use coding::node_memory::{MemoryFloor, MemoryGate};
use coding::runner::command::{ALLOWED_PROGRAMS, validate_spec};
use coding::sandbox::{PodShape, Sandbox};
use coding::store::{self, JobClaim, LightJobs, MAX_FREE_SHUTDOWNS, Slot};
use coding::worker::{self, ExecutorFuture, JobExecutor, WorkerSettings};
use coding::{AppState, app, db};

mod support;

use support::{Stub, StubInner, sandbox_for, stub};

const TENANT: &str = "light-lane";
const LIGHT_SLOT: Slot<'static> = Slot {
    light: LightJobs::All,
    wait: false,
    heavy_cap: 0,
    light_kinds: None,
};
/// The only general slot of a worker that also has light slots.
const GENERAL_SLOT: Slot<'static> = Slot {
    light: LightJobs::None,
    wait: false,
    heavy_cap: 1,
    light_kinds: None,
};

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must point at a real Postgres: these tests never skip");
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
        let schema = format!("light_{}_{nanos}_{seq}", std::process::id());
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
        self.pool.close().await;
        sqlx::query(AssertSqlSafe(format!(
            "DROP SCHEMA \"{}\" CASCADE",
            self.schema
        )))
        .execute(&self.admin)
        .await
        .expect("drop test schema");
        self.admin.close().await;
    }
}

fn state_for(pool: &PgPool) -> AppState {
    AppState {
        pool: pool.clone(),
        default_tenant: None,
        source_repos: Vec::new(),
        output_repos: Vec::new(),
        github_app: None,
        create_orgs: Vec::new(),
        github_admin_repos: Vec::new(),
        mcp_http: None,
        github_key_root: None,
        admitted_tenants: coding::tenant::AdmittedTenants::Unrestricted,
    }
}

async fn post_job(pool: &PgPool, body: &Value) -> (StatusCode, Value) {
    let response = app(state_for(pool))
        .oneshot(
            Request::post("/api/jobs")
                .header("content-type", "application/json")
                .header("x-tenant-id", TENANT)
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    (status, serde_json::from_slice(&bytes).expect("json body"))
}

/// An inline tree with the marker files of the profiles used here, and `extra` merged into the input.
fn input(extra: &Value) -> Value {
    let mut input = json!({
        "source": { "kind": "inline", "files": [
            { "path": "scripts/ci/x.py", "text": "x = 1\n" },
            { "path": "Cargo.toml", "text": "[package]\nname = \"alpha\"\n" },
            { "path": "pyproject.toml", "text": "" },
            { "path": "package.json", "text": "{}" },
            { "path": "go.mod", "text": "module x\n" },
        ] },
    });
    for (key, value) in extra.as_object().expect("an object") {
        input[key] = value.clone();
    }
    input
}

/// Create a job over HTTP and return its id and tier.
async fn created(pool: &PgPool, kind: &str, extra: &Value) -> (String, String) {
    let (status, job) = post_job(pool, &json!({ "kind": kind, "input": input(extra) })).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{kind} {extra}: {job}");
    let text = |field: &str| job[field].as_str().expect("a string").to_owned();
    (text("id"), text("tier"))
}

async fn enqueue(pool: &PgPool, kind: JobKind, input: &Value) -> String {
    store::create_job(pool, TENANT, kind, None, input, None, 60, "test-hash")
        .await
        .expect("enqueue job")
        .id
}

async fn claim(pool: &PgPool, slot: Slot<'_>) -> Option<JobClaim> {
    store::claim_job_of(pool, "w-claim", 60, slot)
        .await
        .expect("claim")
}

async fn claimed_id(pool: &PgPool, slot: Slot<'_>) -> Option<String> {
    claim(pool, slot).await.map(|claim| claim.id)
}

async fn status_of(pool: &PgPool, id: &str) -> JobStatus {
    store::get_job(pool, TENANT, id).await.expect("job").status
}

async fn tier_of(pool: &PgPool, id: &str) -> Option<JobTier> {
    store::get_job(pool, TENANT, id).await.expect("job").tier
}

async fn wait_status(pool: &PgPool, id: &str, wanted: JobStatus) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let status = status_of(pool, id).await;
        if status == wanted {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "job {id} is {status:?}, never {wanted:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// One heavy and one light slot, and no memory floor: the slots claim as before there were tiers.
fn settings() -> WorkerSettings {
    WorkerSettings {
        lease_seconds: 60,
        heartbeat_interval: Duration::from_secs(15),
        poll_interval: Duration::from_millis(10),
        reap_interval: Duration::from_secs(60),
        pod_deadline_seconds: 900,
        concurrency: 1,
        light_concurrency: 1,
        memory_floor: None,
    }
}

/// [`settings`] with a memory floor, which turns the lanes per tier on, and a node with room.
async fn laned() -> WorkerSettings {
    let metrics = Metrics::default();
    *metrics.node.lock().expect("metrics lock") = Some((20_000, 0));
    WorkerSettings {
        memory_floor: Some(floor_for(&metrics).await),
        ..settings()
    }
}

async fn floor_for(metrics: &Metrics) -> MemoryFloor {
    MemoryFloor {
        url: metrics.serve().await,
        instance: "node-a".to_owned(),
        min_memory_mib: 4096,
        min_shm_mib: 1536,
        settle: Duration::from_secs(60),
        refresh: Duration::from_millis(20),
        max_age: Duration::from_secs(2),
    }
}

type WorkerHandle = JoinHandle<Result<(), AppError>>;

fn spawn_worker(
    pool: &PgPool,
    worker_id: &str,
    settings: WorkerSettings,
    executor: Box<JobExecutor>,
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

/// Succeeds at once, except for the kinds in `held`, which wait for a permit of `release`.
fn executor(held: &'static [JobKind], release: &Arc<Semaphore>) -> Box<JobExecutor> {
    let release = Arc::clone(release);
    Box::new(move |claim: JobClaim| -> ExecutorFuture {
        let release = Arc::clone(&release);
        Box::pin(async move {
            if held.contains(&claim.kind) {
                let _permit = release.acquire().await.expect("release stays open");
            }
            Ok(json!({ "status": "succeeded" }))
        })
    })
}

#[tokio::test]
async fn tier_classification_is_persisted_and_claimed() {
    let db = TestDb::new().await;
    let (light, tier) = created(&db.pool, "test", &json!({ "profile": "python" })).await;
    assert_eq!(tier, "light");
    let (heavy, tier) = created(&db.pool, "test", &json!({})).await;
    assert_eq!(tier, "heavy", "an omitted profile is Rust");

    let mut promote = json!({
        "kind": "test", "tier": "heavy", "idempotency_key": "promote",
        "input": input(&json!({ "profile": "python" })),
    });
    let (status, job) = post_job(&db.pool, &promote).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{job}");
    assert_eq!(job["tier"], "heavy");
    let promoted = job["id"].as_str().expect("id").to_owned();
    let stored: Vec<(String, String)> =
        sqlx::query_as("SELECT id::text, tier FROM jobs ORDER BY queued_at")
            .fetch_all(&db.pool)
            .await
            .expect("read tiers");
    assert_eq!(
        stored,
        [
            (light.clone(), "light".to_owned()),
            (heavy.clone(), "heavy".to_owned()),
            (promoted.clone(), "heavy".to_owned()),
        ]
    );
    promote.as_object_mut().expect("object").remove("tier");
    let (status, conflict) = post_job(&db.pool, &promote).await;
    assert_eq!(status, StatusCode::CONFLICT, "another request: {conflict}");

    for (kind, extra, asked, classified) in [
        ("test", json!({}), "light", "classified as heavy"),
        (
            "build",
            json!({ "profile": "go" }),
            "light",
            "classified as heavy",
        ),
        ("format", json!({}), "wait", "classified as light"),
    ] {
        let body = json!({ "kind": kind, "tier": asked, "input": input(&extra) });
        let (status, refused) = post_job(&db.pool, &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
        assert_eq!(refused["error"]["code"], "invalid_job_input");
        let message = refused["error"]["message"].as_str().expect("message");
        assert!(message.contains(classified), "{message}");
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs")
        .fetch_one(&db.pool)
        .await
        .expect("count jobs");
    assert_eq!(count, 3, "a refused request creates no job");

    assert_eq!(claimed_id(&db.pool, LIGHT_SLOT).await, Some(light));
    assert_eq!(claimed_id(&db.pool, LIGHT_SLOT).await, None);
    let (waiting, _) = created(&db.pool, "format", &json!({})).await;
    assert_eq!(
        claimed_id(&db.pool, GENERAL_SLOT).await,
        Some(heavy.clone())
    );
    assert_eq!(
        claimed_id(&db.pool, GENERAL_SLOT).await,
        None,
        "the heavy cap is reached, and a light job is not for this slot"
    );
    sqlx::query("UPDATE jobs SET status = 'succeeded' WHERE id = $1::uuid")
        .bind(&heavy)
        .execute(&db.pool)
        .await
        .expect("finish the heavy job");
    assert_eq!(claimed_id(&db.pool, GENERAL_SLOT).await, Some(promoted));
    assert_eq!(claimed_id(&db.pool, LIGHT_SLOT).await, Some(waiting));
    db.finish().await;
}

#[tokio::test]
async fn light_lane_routes_non_rust_kinds_and_keeps_rust_compile_heavy() {
    let db = TestDb::new().await;
    let sandbox = sandbox_for(&stub(StubInner::default())).await;
    let command = |argv: &[&str]| json!({ "profile": "python", "command": { "argv": argv } });
    let script = json!({ "argv": ["python", "scripts/ci/x.py"] });
    let scope = json!({ "path_prefix": "scripts/ci" });
    let light = [
        ("test", json!({ "profile": "python" })),
        ("lint", json!({ "profile": "js" })),
        ("check", json!({ "profile": "go" })),
        ("command", json!({ "profile": "python", "command": script })),
        (
            "analyze",
            json!({ "analyze": { "scope": scope, "families": ["structure", "complexity"] } }),
        ),
        (
            "analyze",
            json!({ "profile": "python", "analyze": { "scope": scope } }),
        ),
    ];
    let heavy = [
        ("test", json!({})),
        ("test", json!({ "profile": "rust" })),
        ("lint", json!({})),
        ("check", json!({})),
        ("command", json!({ "command": script })),
        // What compiles Rust, or runs the project's own commands, under another profile's name.
        ("command", command(&["rustc", "x.rs"])),
        ("command", command(&["sqlx", "prepare"])),
        ("command", command(&["bash", "scripts/ci/x.sh"])),
        ("command", command(&["make", "all"])),
        (
            "command",
            json!({ "profile": "python", "command": { "argv": ["cargo", "check"] } }),
        ),
        ("build", json!({})),
        ("build", json!({ "profile": "go" })),
        ("analyze", json!({})),
        ("analyze", json!({ "profile": "python" })),
        // These families run clippy over the whole workspace; the scope does not narrow it.
        ("analyze", json!({ "analyze": { "scope": scope } })),
        (
            "analyze",
            json!({ "analyze": { "scope": scope, "families": ["quality"] } }),
        ),
    ];
    for (jobs, tier, slot, other, class, memory) in [
        (
            &light[..],
            "light",
            LIGHT_SLOT,
            GENERAL_SLOT,
            "coding-kata",
            "2048Mi",
        ),
        (
            &heavy[..],
            "heavy",
            GENERAL_SLOT,
            LIGHT_SLOT,
            "coding-kata-large",
            "19456Mi",
        ),
    ] {
        for (kind, extra) in jobs {
            let (id, stored) = created(&db.pool, kind, extra).await;
            assert_eq!(stored, tier, "{kind} {extra}");
            assert_eq!(claimed_id(&db.pool, other).await, None, "{kind} {extra}");
            let claim = claim(&db.pool, slot).await.expect("a claim");
            assert_eq!(claim.id, id);
            let shape = PodShape {
                kind: claim.kind,
                tier: claim.tier,
            };
            let pod = sandbox
                .pod_manifest(&id, TENANT, shape, &json!({}))
                .expect("manifest");
            assert_eq!(pod["spec"]["runtimeClassName"], class, "{kind} {extra}");
            assert_eq!(
                pod["spec"]["containers"][0]["resources"]["limits"]["memory"],
                memory
            );
            sqlx::query("DELETE FROM jobs")
                .execute(&db.pool)
                .await
                .expect("clear the queue");
        }
    }
    // Every program a command may name.
    let commands: &[(&[&str], JobTier)] = &[
        (&["cargo", "fmt"], JobTier::Heavy),
        (&["rustc", "x.rs"], JobTier::Heavy),
        (&["sqlx", "prepare"], JobTier::Heavy),
        (&["bash", "scripts/ci/x.sh"], JobTier::Heavy),
        (&["make"], JobTier::Heavy),
        (&["cmake", "--build", "out"], JobTier::Heavy),
        (&["ctest"], JobTier::Heavy),
        (&["mvn", "compile"], JobTier::Heavy),
        (&["gradle", "build"], JobTier::Heavy),
        (&["dotnet", "build"], JobTier::Heavy),
        (&["go", "generate", "./..."], JobTier::Heavy),
        (&["npm", "run", "build"], JobTier::Heavy),
        (&["npm", "test"], JobTier::Heavy),
        (&["pnpm", "build"], JobTier::Heavy),
        (&["pnpm", "run-script", "x"], JobTier::Heavy),
        (&["bun", "run", "x"], JobTier::Heavy),
        (&["uv", "run", "cargo", "build"], JobTier::Heavy),
        (&["uv", "run", "--frozen", "make"], JobTier::Heavy),
        (&["uv", "run", "maturin", "develop"], JobTier::Heavy),
        (&["uv", "run", "bash", "x.sh"], JobTier::Heavy),
        (&["uv", "run", "scripts/ci/x.sh"], JobTier::Heavy),
        (&["uv", "run", "/usr/bin/make"], JobTier::Heavy),
        (&["uv", "run", "pytest"], JobTier::Light),
        (&["uv", "sync"], JobTier::Light),
        (&["ruff", "check"], JobTier::Light),
        (&["python", "scripts/ci/x.py"], JobTier::Light),
        (&["python3", "scripts/ci/x.py"], JobTier::Light),
        (&["pytest"], JobTier::Light),
        (&["node", "x.mjs"], JobTier::Light),
        (&["npm", "ci"], JobTier::Light),
        (&["pnpm", "install"], JobTier::Light),
        (&["bun", "test"], JobTier::Light),
        (&["bun", "build", "x.ts"], JobTier::Light),
        (&["go", "vet", "./..."], JobTier::Light),
        (&["go", "test", "./..."], JobTier::Light),
        (&["java", "--version"], JobTier::Light),
        (&["rustfmt", "x.rs"], JobTier::Light),
        (&["clang-format", "x.c"], JobTier::Light),
        (&["sqlx", "migrate", "run"], JobTier::Light),
        (&["sqlx", "database", "create"], JobTier::Light),
        (&["npm", "ls"], JobTier::Light),
        (&["go", "mod", "tidy"], JobTier::Light),
    ];
    for &(argv, tier) in commands {
        let spec = serde_json::from_value(json!({ "argv": argv })).expect("a command");
        validate_spec(&spec).expect("a command the service accepts");
        assert_eq!(
            JobTier::classify(JobKind::Command, &command(argv)),
            tier,
            "{argv:?}"
        );
    }
    for program in ALLOWED_PROGRAMS {
        assert!(
            commands.iter().any(|(argv, _)| argv[0] == *program),
            "{program}: decide its tier in job_tier.rs and add it here"
        );
    }

    // Building only some packages is still a Rust compile. Not over HTTP: there a selection needs a
    // setting of the process.
    for (kind, options) in [
        (JobKind::Test, json!({ "packages": ["alpha"] })),
        (JobKind::Test, json!({ "test_targets": ["smoke"] })),
        (JobKind::Lint, json!({ "packages": ["alpha"] })),
        (JobKind::Check, json!({ "packages": ["alpha"] })),
        (JobKind::Check, json!({ "features": ["tls"] })),
        (JobKind::Build, json!({ "packages": ["alpha"] })),
    ] {
        let input = input(&json!({ "options": options }));
        assert!(
            JobTier::resolve(kind, &input, Some(JobTier::Light)).is_err(),
            "{kind:?} {options}"
        );
        let id = enqueue(&db.pool, kind, &input).await;
        assert_eq!(
            claimed_id(&db.pool, LIGHT_SLOT).await,
            None,
            "{kind:?} {options}"
        );
        let claim = claim(&db.pool, GENERAL_SLOT).await.expect("a claim");
        assert_eq!((claim.id, claim.tier), (id, JobTier::Heavy));
        sqlx::query("DELETE FROM jobs")
            .execute(&db.pool)
            .await
            .expect("clear the queue");
    }
    // One Rust tree among several makes the whole job heavy.
    let sources =
        |second: &str| json!({ "sources": [{ "profile": "python" }, { "profile": second }] });
    assert_eq!(
        JobTier::classify(JobKind::Check, &sources("js")),
        JobTier::Light
    );
    assert_eq!(
        JobTier::classify(JobKind::Check, &sources("rust")),
        JobTier::Heavy
    );
    db.finish().await;
}

#[tokio::test]
async fn ci_wait_does_not_hold_the_heavy_permit() {
    let db = TestDb::new().await;
    let waits = [
        enqueue(&db.pool, JobKind::CiWait, &json!({})).await,
        enqueue(&db.pool, JobKind::CiWait, &json!({})).await,
    ];
    assert_eq!(claimed_id(&db.pool, GENERAL_SLOT).await, None);
    assert_eq!(claimed_id(&db.pool, LIGHT_SLOT).await, None);

    let release = Arc::new(Semaphore::new(0));
    let (handle, stop) = spawn_worker(
        &db.pool,
        "w-wait",
        laned().await,
        executor(&[JobKind::CiWait], &release),
    );
    for id in &waits {
        wait_status(&db.pool, id, JobStatus::Running).await;
    }
    let test = enqueue(&db.pool, JobKind::Test, &json!({})).await;
    let format = enqueue(&db.pool, JobKind::Format, &json!({})).await;
    wait_status(&db.pool, &test, JobStatus::Succeeded).await;
    wait_status(&db.pool, &format, JobStatus::Succeeded).await;
    for id in &waits {
        assert_eq!(status_of(&db.pool, id).await, JobStatus::Running);
    }
    release.add_permits(waits.len());
    for id in &waits {
        wait_status(&db.pool, id, JobStatus::Succeeded).await;
    }
    let _ = stop.send(());
    handle.await.expect("worker task").expect("worker loop");
    db.finish().await;
}

#[tokio::test]
async fn a_github_job_starts_beside_a_long_light_pod_job() {
    let db = TestDb::new().await;
    let release = Arc::new(Semaphore::new(0));
    let (handle, stop) = spawn_worker(
        &db.pool,
        "w-calls",
        laned().await,
        executor(&[JobKind::Format, JobKind::Test], &release),
    );
    let format = enqueue(&db.pool, JobKind::Format, &json!({})).await;
    let test = enqueue(&db.pool, JobKind::Test, &json!({})).await;
    wait_status(&db.pool, &format, JobStatus::Running).await;
    wait_status(&db.pool, &test, JobStatus::Running).await;

    // Both the light and the heavy slot are taken now.
    let scan = enqueue(&db.pool, JobKind::Scan, &json!({})).await;
    for kind in [
        JobKind::Github,
        JobKind::GithubOp,
        JobKind::RepoFile,
        JobKind::RepoTree,
        JobKind::RepoCreate,
    ] {
        let id = enqueue(&db.pool, kind, &json!({})).await;
        wait_status(&db.pool, &id, JobStatus::Succeeded).await;
    }
    assert_eq!(status_of(&db.pool, &scan).await, JobStatus::Queued);
    assert_eq!(status_of(&db.pool, &format).await, JobStatus::Running);
    release.add_permits(2);
    wait_status(&db.pool, &scan, JobStatus::Succeeded).await;
    let _ = stop.send(());
    handle.await.expect("worker task").expect("worker loop");
    db.finish().await;
}

#[tokio::test]
async fn without_a_memory_floor_nothing_new_runs_beside_a_heavy_job() {
    let db = TestDb::new().await;
    let release = Arc::new(Semaphore::new(0));
    let (handle, stop) = spawn_worker(
        &db.pool,
        "w-before",
        settings(),
        executor(&[JobKind::Build], &release),
    );
    let build = enqueue(&db.pool, JobKind::Build, &json!({})).await;
    wait_status(&db.pool, &build, JobStatus::Running).await;
    let python = json!({ "profile": "python" });
    let script = json!({ "profile": "python", "command": { "argv": ["ruff", "check"] } });
    let scoped = json!({
        "profile": "python", "analyze": { "scope": { "path_prefix": "scripts/ci" } },
    });
    let mut waiting = Vec::new();
    for (kind, input, tier) in [
        (JobKind::Test, &python, JobTier::Light),
        (JobKind::Lint, &python, JobTier::Light),
        (JobKind::Check, &python, JobTier::Light),
        (JobKind::Command, &script, JobTier::Light),
        (JobKind::Analyze, &scoped, JobTier::Light),
        (JobKind::CiWait, &json!({}), JobTier::Wait),
    ] {
        let id = enqueue(&db.pool, kind, input).await;
        assert_eq!(tier_of(&db.pool, &id).await, Some(tier), "{kind:?}");
        waiting.push((kind, id));
    }
    // The light slot passes them over for the kinds that were light before.
    for kind in [JobKind::Format, JobKind::Github] {
        let id = enqueue(&db.pool, kind, &json!({})).await;
        wait_status(&db.pool, &id, JobStatus::Succeeded).await;
        assert_eq!(tier_of(&db.pool, &id).await, Some(JobTier::Light));
    }
    for (kind, id) in &waiting {
        assert_eq!(status_of(&db.pool, id).await, JobStatus::Queued, "{kind:?}");
    }
    release.add_permits(1);
    for (kind, id) in &waiting {
        wait_status(&db.pool, id, JobStatus::Succeeded).await;
        let ran_as = if *kind == JobKind::CiWait {
            JobTier::Wait
        } else {
            JobTier::Heavy
        };
        assert_eq!(tier_of(&db.pool, id).await, Some(ran_as), "{kind:?}");
    }
    let _ = stop.send(());
    handle.await.expect("worker task").expect("worker loop");

    // The Pods keep their size too.
    let (stub, handle, stop) = pod_worker(
        &db.pool,
        settings(),
        json!({ "status": { "phase": "Succeeded" } }),
        "{\"coding_result\":{\"status\":\"succeeded\"}}\n",
    )
    .await;
    for (kind, class) in [
        (JobKind::Lint, "coding-kata-large"),
        (JobKind::Format, "coding-kata"),
    ] {
        let id = enqueue(&db.pool, kind, &input(&python)).await;
        wait_status(&db.pool, &id, JobStatus::Succeeded).await;
        let pod = stub.inner.lock().expect("stub lock").created.pop();
        let pod = pod.expect("a pod");
        assert_eq!(pod["spec"]["runtimeClassName"], class, "{kind:?}");
    }
    let _ = stop.send(());
    handle.await.expect("worker task").expect("worker loop");
    db.finish().await;
}

/// A worker whose Pods all end the way `pod` and `log` say.
async fn pod_worker(
    pool: &PgPool,
    settings: WorkerSettings,
    pod: Value,
    log: &str,
) -> (Stub, WorkerHandle, oneshot::Sender<()>) {
    let stub = stub(StubInner {
        pod_on_create: Some(pod),
        gone_after_reads: Some(0),
        log: log.to_owned(),
        ..Default::default()
    });
    let executor = worker::sandbox_executor(sandbox_for(&stub).await, pool.clone(), None, None);
    let (handle, stop) = spawn_worker(pool, "w-pod", settings, executor);
    (stub, handle, stop)
}

#[tokio::test]
async fn light_oom_reports_out_of_memory_and_escalates_once() {
    let db = TestDb::new().await;
    let killed = json!({ "status": { "phase": "Failed", "containerStatuses": [{
        "state": { "terminated": { "reason": "OOMKilled", "exitCode": 137 } }
    }] } });
    let verdict = json!({ "coding_result": {
        "status": "failed", "summary": "the job ran out of memory during ruff",
        "error": "the kernel OOM-killed a process during ruff", "error_code": "out_of_memory",
    } });
    // The kernel kills the container, or only the tool in it and the runner reports that.
    for (pod, log) in [
        (killed, String::new()),
        (
            json!({ "status": { "phase": "Succeeded" } }),
            format!("{verdict}\n"),
        ),
    ] {
        let id = enqueue(
            &db.pool,
            JobKind::Lint,
            &input(&json!({ "profile": "python" })),
        )
        .await;
        let (stub, handle, stop) = pod_worker(&db.pool, laned().await, pod, &log).await;
        wait_status(&db.pool, &id, JobStatus::Failed).await;
        let _ = stop.send(());
        handle.await.expect("worker task").expect("worker loop");

        let job = store::get_job(&db.pool, TENANT, &id).await.expect("job");
        let error = job.error.expect("an error");
        assert_eq!(error.code, "out_of_memory");
        assert!(error.message.contains("ran out of memory"), "{error:?}");
        assert!(!error.retryable);
        assert_eq!(job.tier, Some(JobTier::Heavy));
        let escalation = json!({
            "from": "light", "to": "heavy", "reason": "out_of_memory", "attempt": 1,
        });
        assert_eq!(job.escalation, Some(escalation.clone()));

        let created = stub.inner.lock().expect("stub lock").created.clone();
        let classes: Vec<&Value> = created
            .iter()
            .map(|pod| &pod["spec"]["runtimeClassName"])
            .collect();
        assert_eq!(classes, ["coding-kata", "coding-kata-large"], "one retry");
        let retries: Vec<Value> = sqlx::query_scalar(
            "SELECT payload FROM job_events WHERE job_id = $1::uuid AND kind = 'retrying'",
        )
        .bind(&id)
        .fetch_all(&db.pool)
        .await
        .expect("read events");
        assert_eq!(retries.len(), 1);
        assert_eq!(retries[0]["escalation"], escalation);
        assert_eq!(retries[0]["code"], "out_of_memory");
    }

    // The result of a retry that succeeds says that it was one.
    let id = enqueue(&db.pool, JobKind::Format, &json!({})).await;
    let error = JobError {
        code: "out_of_memory".to_owned(),
        message: "the format job ran out of memory".to_owned(),
        details: None,
        retryable: true,
    };
    let light = claim(&db.pool, LIGHT_SLOT).await.expect("light claim");
    assert!(
        store::escalate_job(&db.pool, &light.lease_owner, &id, &error)
            .await
            .expect("escalate")
    );
    assert_eq!(claimed_id(&db.pool, LIGHT_SLOT).await, None);
    let heavy = claim(&db.pool, GENERAL_SLOT).await.expect("heavy claim");
    assert!(heavy.escalated);
    assert!(
        !store::escalate_job(&db.pool, &heavy.lease_owner, &id, &error)
            .await
            .expect("escalate again"),
        "at most once"
    );
    let result = json!({ "status": "succeeded" });
    assert!(
        store::complete_job(&db.pool, &heavy.lease_owner, &id, &result)
            .await
            .expect("complete")
    );
    let job = store::get_job(&db.pool, TENANT, &id).await.expect("job");
    assert_eq!(job.status, JobStatus::Succeeded);
    let result = job.result.expect("a result");
    assert_eq!(result["escalation"]["reason"], "out_of_memory");
    assert_eq!(result["escalation"]["to"], "heavy");
    db.finish().await;
}

/// A metrics server with one node of 32,028 MiB, so 16,014 MiB of `/dev/shm`.
#[derive(Clone, Default)]
struct Metrics {
    /// Available memory and shared memory in MiB; `None` answers an error.
    node: Arc<Mutex<Option<(u64, u64)>>>,
    /// Take the request and never answer.
    hangs: Arc<AtomicBool>,
    reads: Arc<AtomicUsize>,
}

impl Metrics {
    async fn serve(&self) -> String {
        async fn query(State(metrics): State<Metrics>, request: Request<Body>) -> Response {
            let query = request.uri().query().unwrap_or_default().to_owned();
            assert!(query.contains("node-a"), "{query}");
            let node = *metrics.node.lock().expect("metrics lock");
            metrics.reads.fetch_add(1, Ordering::SeqCst);
            if metrics.hangs.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            let Some((available, shmem)) = node else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            let series = |name: &str, mib: u64| {
                json!({
                    "metric": { "__name__": format!("node_memory_{name}_bytes") },
                    "values": [[1.0, (mib * 1024 * 1024).to_string()]],
                })
            };
            Json(
                json!({ "status": "success", "data": { "resultType": "matrix", "result": [
                series("MemTotal", 32_028),
                series("MemAvailable", available),
                series("Shmem", shmem),
            ] } }),
            )
            .into_response()
        }
        let router = Router::new()
            .route("/api/v1/query", get(query))
            .with_state(self.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind metrics");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        format!("http://{address}")
    }

    /// Change the node, and wait until a reading of the new state is complete: the first request
    /// counted here may still have the old one, and the third starts after the second has ended.
    async fn set(&self, node: Option<(u64, u64)>) {
        *self.node.lock().expect("metrics lock") = node;
        let seen = self.reads.load(Ordering::SeqCst) + 3;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while self.reads.load(Ordering::SeqCst) < seen {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the node is not read"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

#[tokio::test]
async fn light_job_does_not_start_below_free_memory_floor() {
    let db = TestDb::new().await;
    let metrics = Metrics::default();
    let floor = floor_for(&metrics).await;
    let format = enqueue(&db.pool, JobKind::Format, &json!({})).await;
    let mut limited = settings();
    limited.memory_floor = Some(floor.clone());
    let release = Arc::new(Semaphore::new(0));
    let (handle, stop) = spawn_worker(&db.pool, "w-floor", limited, executor(&[], &release));

    for (node, why) in [
        (None, "the node cannot be read"),
        (Some((4095, 0)), "too little free memory"),
        (Some((8000, 14_479)), "too little free /dev/shm"),
    ] {
        metrics.set(node).await;
        // What starts no light Pod does not wait for the node; when it has run, the worker has also
        // passed over the light job.
        for kind in [JobKind::Test, JobKind::RepoFile] {
            let id = enqueue(&db.pool, kind, &json!({})).await;
            wait_status(&db.pool, &id, JobStatus::Succeeded).await;
        }
        assert_eq!(
            status_of(&db.pool, &format).await,
            JobStatus::Queued,
            "{why}"
        );
    }
    *metrics.node.lock().expect("metrics lock") = Some((4096, 14_478));
    wait_status(&db.pool, &format, JobStatus::Succeeded).await;

    // The server hangs: the last reading, a good one, soon counts as none. The claims of other jobs
    // and the stop do not wait for the server.
    metrics.hangs.store(true, Ordering::SeqCst);
    tokio::time::sleep(floor.max_age + Duration::from_millis(500)).await;
    let format = enqueue(&db.pool, JobKind::Format, &json!({})).await;
    let test = enqueue(&db.pool, JobKind::Test, &json!({})).await;
    wait_status(&db.pool, &test, JobStatus::Succeeded).await;
    assert_eq!(status_of(&db.pool, &format).await, JobStatus::Queued);
    let _ = stop.send(());
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("the stop does not wait for the metrics server")
        .expect("worker task")
        .expect("worker loop");

    // A Pod that just started is not in the metrics yet, so no second one starts beside it.
    metrics.hangs.store(false, Ordering::SeqCst);
    let mut gate = MemoryGate::start(MemoryFloor {
        max_age: Duration::from_secs(60),
        ..floor
    });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !gate.open(true) {
        assert!(tokio::time::Instant::now() < deadline, "never open");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    gate.started();
    assert!(!gate.open(true));
    assert!(gate.open(false), "the first one has ended");
    db.finish().await;
}

#[tokio::test]
async fn light_jobs_keep_small_tier_and_coding_kata() {
    let db = TestDb::new().await;
    let (stub, handle, stop) = pod_worker(
        &db.pool,
        laned().await,
        json!({ "status": { "phase": "Succeeded" } }),
        "{\"coding_result\":{\"status\":\"succeeded\"}}\n",
    )
    .await;
    let python = json!({ "profile": "python" });
    let command =
        json!({ "profile": "python", "command": { "argv": ["python", "scripts/ci/x.py"] } });
    let jobs = [
        (JobKind::Format, json!({})),
        (JobKind::Lint, python.clone()),
        (JobKind::Test, python),
        (JobKind::Command, command),
    ];
    for (kind, extra) in &jobs {
        let id = enqueue(&db.pool, *kind, &input(extra)).await;
        wait_status(&db.pool, &id, JobStatus::Succeeded).await;
        let pod = stub
            .inner
            .lock()
            .expect("stub lock")
            .created
            .pop()
            .expect("a pod");
        assert_eq!(pod["metadata"]["name"], Sandbox::pod_name(&id));
        assert_eq!(pod["spec"]["runtimeClassName"], "coding-kata", "{kind:?}");
        assert_eq!(
            pod["spec"]["containers"][0]["resources"],
            json!({
                "requests": { "cpu": "500m", "memory": "1Gi" },
                "limits": { "cpu": "1", "memory": "2048Mi" },
            }),
            "{kind:?}"
        );
    }
    let _ = stop.send(());
    handle.await.expect("worker task").expect("worker loop");
    db.finish().await;
}

async fn attempts_of(pool: &PgPool, id: &str) -> i32 {
    sqlx::query_scalar("SELECT attempts FROM jobs WHERE id = $1::uuid")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("attempts")
}

/// The worker of this job is gone: its lease lapses and the reaper finds it.
async fn lapse_and_reap(pool: &PgPool, id: &str) -> (u64, u64) {
    sqlx::query(
        "UPDATE jobs SET lease_expires_at = now() - interval '1 second' WHERE id = $1::uuid",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("lapse the lease");
    store::reap_expired(pool, None).await.expect("reap")
}

#[tokio::test]
async fn a_worker_shutdown_does_not_use_an_attempt() {
    let db = TestDb::new().await;
    let never = Arc::new(Semaphore::new(0));

    // A deployment: the worker is told to stop, and is killed while the job still runs. The job is
    // on its last attempt, so the old rule would end it.
    let id = enqueue(&db.pool, JobKind::Test, &json!({})).await;
    sqlx::query("UPDATE jobs SET attempts = max_attempts - 1 WHERE id = $1::uuid")
        .bind(&id)
        .execute(&db.pool)
        .await
        .expect("use up the attempts");
    let (handle, stop) = spawn_worker(
        &db.pool,
        "w-stopped",
        settings(),
        executor(&[JobKind::Test], &never),
    );
    wait_status(&db.pool, &id, JobStatus::Running).await;
    assert_eq!(attempts_of(&db.pool, &id).await, 3);
    stop.send(()).expect("the worker runs");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !sqlx::query_scalar::<_, bool>("SELECT interrupted FROM jobs WHERE id = $1::uuid")
        .bind(&id)
        .fetch_one(&db.pool)
        .await
        .expect("read the mark")
    {
        assert!(tokio::time::Instant::now() < deadline, "never marked");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!handle.is_finished(), "the worker waits for its job");
    handle.abort();
    let _ = handle.await;

    assert_eq!(lapse_and_reap(&db.pool, &id).await, (1, 0));
    let next = claim(&db.pool, GENERAL_SLOT)
        .await
        .expect("the next worker");
    assert_eq!((next.id.as_str(), next.attempts), (id.as_str(), 3));
    assert!(next.ran_before(), "it looks for the Pod that still runs");

    // This time the worker dies without a signal: the attempts are spent.
    assert_eq!(lapse_and_reap(&db.pool, &id).await, (0, 1));
    let job = store::get_job(&db.pool, TENANT, &id).await.expect("job");
    assert_eq!(job.error.expect("an error").code, "lease_expired");

    // A crash uses an attempt.
    let id = enqueue(&db.pool, JobKind::Test, &json!({})).await;
    let first = claim(&db.pool, GENERAL_SLOT).await.expect("first claim");
    assert_eq!(first.attempts, 1);
    assert_eq!(
        store::mark_interrupted(&db.pool, "w").await.expect("mark"),
        0,
        "the shutdown of another worker is not this one's"
    );
    assert_eq!(lapse_and_reap(&db.pool, &id).await, (1, 0));
    let second = claim(&db.pool, GENERAL_SLOT).await.expect("second claim");
    assert_eq!(second.attempts, 2);
    assert!(
        store::cancel_claimed(&db.pool, &second.lease_owner, &id)
            .await
            .expect("end it")
    );

    // The same deployment also makes the job fail while its worker stops. The job is on its last
    // attempt and has had its one retry for this error; neither ends it.
    let id = enqueue(&db.pool, JobKind::Test, &json!({})).await;
    let unavailable = JobError {
        code: "source_unavailable".to_owned(),
        message: "the archive could not be fetched".to_owned(),
        details: None,
        retryable: true,
    };
    let ready = async || {
        sqlx::query("UPDATE jobs SET not_before = now() WHERE id = $1::uuid AND status = 'queued'")
            .bind(&id)
            .execute(&db.pool)
            .await
            .expect("skip the retry delay");
    };
    let requeue = async |held: &JobClaim| {
        store::requeue_job(&db.pool, &held.lease_owner, &id, &unavailable)
            .await
            .expect("requeue")
    };
    let retried = async || {
        store::was_retried_for(&db.pool, &id, "source_unavailable")
            .await
            .expect("read the retries")
    };
    let held = claim(&db.pool, GENERAL_SLOT).await.expect("a claim");
    store::mark_interrupted(&db.pool, "w-claim")
        .await
        .expect("mark");
    assert!(requeue(&held).await);
    ready().await;
    let held = claim(&db.pool, GENERAL_SLOT).await.expect("a free claim");
    assert_eq!(held.attempts, 1);
    assert!(!retried().await, "the job still has its one retry");
    // A later failure without a shutdown is an ordinary one, and so is a crash after it.
    assert!(requeue(&held).await);
    assert!(retried().await);
    ready().await;
    let held = claim(&db.pool, GENERAL_SLOT)
        .await
        .expect("a second attempt");
    assert_eq!(held.attempts, 2);
    assert_eq!(lapse_and_reap(&db.pool, &id).await, (1, 0));
    let held = claim(&db.pool, GENERAL_SLOT)
        .await
        .expect("a third attempt");
    assert_eq!(held.attempts, 3, "a crash is not free");
    assert!(!requeue(&held).await, "the attempts are spent");
    store::mark_interrupted(&db.pool, "w-claim")
        .await
        .expect("mark");
    assert!(!retried().await, "the deployment is to blame");
    assert!(requeue(&held).await);
    ready().await;
    let held = claim(&db.pool, GENERAL_SLOT).await.expect("a free claim");
    assert_eq!(held.attempts, 3);
    assert_eq!(
        lapse_and_reap(&db.pool, &id).await,
        (0, 1),
        "a crash after the free claim ends the job"
    );

    // Every worker of this job is shut down: it ends after a bounded number of claims.
    let id = enqueue(&db.pool, JobKind::Test, &json!({})).await;
    let mut claims = 0;
    loop {
        claims += 1;
        assert!(claims < 100, "the job never ends");
        let held = claim(&db.pool, GENERAL_SLOT).await.expect("a claim");
        assert_eq!(held.id, id);
        for _ in 0..2 {
            store::mark_interrupted(&db.pool, "w-claim")
                .await
                .expect("mark; a second mark of one claim changes nothing");
        }
        if lapse_and_reap(&db.pool, &id).await == (0, 1) {
            break;
        }
    }
    assert_eq!(claims, MAX_FREE_SHUTDOWNS + 3);
    db.finish().await;
}
