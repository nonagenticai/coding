//! HTTP/integration test for the typed `contracts` field on a contract job result.
//!
//! A `contract` job is created through `POST /api/jobs`, the runner result is produced by the
//! real in-process runner over an inline source, the worker stores it through the stub
//! Kubernetes sandbox, and the result is read back over `GET /api/jobs/{id}` and
//! `POST /api/jobs/status`. `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never
//! skip; each test gets its own schema in the shared database.

use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tower::ServiceExt;

use coding::contracts::{ContractMode, ContractSpec};
use coding::domain::{InlineFile, JobInput, JobKind, Source};
use coding::error::AppError;
use coding::runner::exec::{self, Cancellation};
use coding::runner::spec::RunnerSpec;
use coding::worker::{self, WorkerSettings};
use coding::{AppState, db};

mod support;

use support::{StubInner, sandbox_for, stub};

const TENANT: &str = "contract-http-test";
const CLIENT: &str = include_str!("fixtures/contracts/backend/client.py");
const SCHEMAS: &str = include_str!("fixtures/contracts/backend/schemas.py");
const ROUTES: &str = include_str!("fixtures/contracts/backend/routes.py");

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL").expect(
            "TEST_DATABASE_URL must point at a real Postgres: contract HTTP tests never skip",
        );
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
        let schema = format!("contracts_{}_{nanos}_{seq}", std::process::id());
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

fn app_state(pool: &PgPool) -> AppState {
    AppState {
        pool: pool.clone(),
        default_tenant: None,
        source_repos: Vec::new(),
        output_repos: Vec::new(),
        github_app: None,
        create_orgs: Vec::new(),
        github_admin_repos: Vec::new(),
        mcp_http: None,
    }
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    serde_json::from_slice(&bytes).expect("json body")
}

async fn post_json(state: &AppState, path: &str, body: Value) -> (StatusCode, Value) {
    let response = coding::app(state.clone())
        .oneshot(
            Request::post(path)
                .header("content-type", "application/json")
                .header("x-tenant-id", TENANT)
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("route");
    let status = response.status();
    (status, body_json(response).await)
}

async fn get_json(state: &AppState, path: &str) -> (StatusCode, Value) {
    let response = coding::app(state.clone())
        .oneshot(
            Request::get(path)
                .header("x-tenant-id", TENANT)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("route");
    let status = response.status();
    (status, body_json(response).await)
}

fn inline_files() -> Vec<InlineFile> {
    vec![
        InlineFile {
            path: "backend/client.py".to_owned(),
            text: CLIENT.to_owned(),
        },
        InlineFile {
            path: "backend/schemas.py".to_owned(),
            text: SCHEMAS.to_owned(),
        },
        InlineFile {
            path: "backend/routes.py".to_owned(),
            text: ROUTES.to_owned(),
        },
    ]
}

fn inline_source_value() -> Value {
    json!({
        "kind": "inline",
        "files": inline_files()
            .into_iter()
            .map(|file| json!({ "path": file.path, "text": file.text }))
            .collect::<Vec<_>>(),
    })
}

/// Run the real runner in-process over the same inline contract source and return the
/// `{"coding_result": …}` log line the Pod would write.
async fn runner_log_line(job_id: &str, work_dir: &Path) -> String {
    let spec = RunnerSpec {
        job_id: job_id.to_owned(),
        tenant_id: TENANT.to_owned(),
        kind: JobKind::Contract,
        attempt: 1,
        workspace_id: None,
        deadline_seconds: 60,
        input: JobInput {
            source: Some(Source::Inline {
                files: inline_files(),
            }),
            contract: Some(ContractSpec {
                mode: ContractMode::Check,
                paths: Vec::new(),
            }),
            ..JobInput::default()
        },
        files_upload: None,
        artifact_upload: None,
    };
    let mut cancel = Cancellation::new().expect("signal handler");
    let result = exec::run_in(&spec, &mut cancel, work_dir).await;
    let value = serde_json::to_value(&result).expect("serialize runner result");
    assert_eq!(
        value["contracts"]["schema"], "coding.contracts/1",
        "the runner result must carry the typed contract report: {value}"
    );
    format!("{}\n", json!({ "coding_result": value }))
}

fn fast_settings() -> WorkerSettings {
    WorkerSettings {
        lease_seconds: 60,
        heartbeat_interval: Duration::from_secs(15),
        poll_interval: Duration::from_millis(10),
        reap_interval: Duration::from_secs(30),
        pod_deadline_seconds: 900,
        concurrency: 1,
    }
}

async fn wait_terminal(pool: &PgPool, id: &str, timeout: Duration) -> String {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1::uuid")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("read job status");
        if matches!(
            status.as_str(),
            "succeeded" | "failed" | "cancelled" | "unsupported" | "timed_out"
        ) {
            return status;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "contract job never reached a terminal state (last {status})"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn spawn_worker(
    pool: &PgPool,
    executor: Box<worker::JobExecutor>,
) -> (JoinHandle<Result<(), AppError>>, oneshot::Sender<()>) {
    let (stop, stopped) = oneshot::channel::<()>();
    let handle = tokio::spawn(worker::run_with(
        pool.clone(),
        "w-contracts-http".to_owned(),
        async move {
            let _ = stopped.await;
        },
        fast_settings(),
        executor,
    ));
    (handle, stop)
}

#[tokio::test]
async fn a_contract_job_result_exposes_the_typed_contracts_report_over_http() {
    let db = TestDb::new().await;
    let state = app_state(&db.pool);

    // 1. Create the contract job through the HTTP API.
    let (status, created) = post_json(
        &state,
        "/api/jobs",
        json!({
            "kind": "contract",
            "input": {
                "source": inline_source_value(),
                "contract": { "mode": "check" },
            },
            "timeout_seconds": 60,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{created}");
    let job_id = created["id"].as_str().expect("job id").to_owned();
    assert_eq!(created["kind"], "contract");
    assert!(
        created.get("result").is_none(),
        "a queued job has no result"
    );

    // 2. Produce the runner result with the real in-process runner and hand the worker the
    //    `coding_result` line a Pod would write.
    let work_dir =
        std::env::temp_dir().join(format!("contract-http-{}-{}", std::process::id(), job_id));
    let _ = std::fs::remove_dir_all(&work_dir);
    let log = runner_log_line(&job_id, &work_dir).await;
    let _ = std::fs::remove_dir_all(&work_dir);

    let stub = stub(StubInner {
        pod: Some(json!({
            "metadata": { "name": "coding-run-contract" },
            "status": {
                "phase": "Succeeded",
                "containerStatuses": [{ "state": { "terminated": { "exitCode": 0 } } }]
            }
        })),
        log,
        ..Default::default()
    });
    let sandbox = sandbox_for(&stub).await;
    let executor = worker::sandbox_executor(sandbox, db.pool.clone(), None, None);
    let (handle, stop) = spawn_worker(&db.pool, executor);
    let terminal = wait_terminal(&db.pool, &job_id, Duration::from_secs(15)).await;
    let _ = stop.send(());
    handle.await.expect("worker").expect("worker loop");

    // A contract with a failing finding ends the job failed, never succeeded.
    assert_eq!(terminal, "failed");

    // 3. Read the job over both HTTP routes and assert the typed report is on the result.
    let (status, job) = get_json(&state, &format!("/api/jobs/{job_id}")).await;
    assert_eq!(status, StatusCode::OK, "{job}");
    assert_eq!(job["status"], "failed");
    assert_eq!(job["kind"], "contract");
    let result = &job["result"];
    assert_eq!(result["status"], "failed");
    let contracts = &result["contracts"];
    assert_eq!(contracts["schema"], "coding.contracts/1");
    assert_eq!(contracts["mode"], "check");
    assert_eq!(contracts["status"], "failed");
    assert!(
        contracts["summary"]["client_calls"]
            .as_u64()
            .is_some_and(|count| count >= 1),
        "{contracts}"
    );
    assert!(
        contracts["violations"]
            .as_array()
            .is_some_and(|items| !items.is_empty()),
        "{contracts}"
    );
    let check = &result["checks"][0];
    assert_eq!(check["name"], "contract.check");
    assert_eq!(check["status"], "failed");
    // Backwards compatibility: the check's output_tail still carries the bounded report JSON.
    let tail = check["output_tail"]
        .as_str()
        .expect("report json in output_tail");
    let tail_report: Value = serde_json::from_str(tail).expect("valid report json");
    assert_eq!(tail_report["schema"], "coding.contracts/1");

    let (status, polled) = post_json(&state, "/api/jobs/status", json!({ "id": job_id })).await;
    assert_eq!(status, StatusCode::OK, "{polled}");
    assert_eq!(
        polled["result"]["contracts"]["schema"],
        "coding.contracts/1"
    );
    assert_eq!(polled["result"]["contracts"]["mode"], "check");
    assert_eq!(polled["result"]["contracts"]["status"], "failed");

    // The OpenAPI document documents the contract report schema type.
    let (status, spec) = get_json(&state, "/api/openapi.json").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        spec["components"]["schemas"]["ContractReport"].is_object(),
        "OpenAPI must document ContractReport: {}",
        spec["components"]["schemas"]
            .as_object()
            .map_or_default(|schemas| schemas.keys().cloned().collect::<Vec<_>>().join(", "))
    );

    db.finish().await;
}
