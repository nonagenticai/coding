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

use support::{StubInner, sandbox_for, sandbox_with, stub};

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
        github_key_root: None,
        admitted_tenants: coding::tenant::AdmittedTenants::Unrestricted,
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
        build_upload: None,
        dependency_cache: None,
        no_cache: false,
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
        light_concurrency: 0,
        memory_floor: None,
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

// ─────────────────────────────────────────────────────────────────────────────
// POST /api/contracts/scan and POST /api/contracts/capabilities
// ─────────────────────────────────────────────────────────────────────────────

async fn post_without_tenant(state: &AppState, path: &str, body: Value) -> StatusCode {
    coding::app(state.clone())
        .oneshot(
            Request::post(path)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("route")
        .status()
}

fn scan_request(mode: &str, paths: &[&str]) -> Value {
    json!({
        "source": inline_source_value(),
        "mode": mode,
        "paths": paths,
        "timeout_seconds": 120,
    })
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one test walks the full route contract: success, replay, workspace, errors, tenant.
async fn contract_scan_route_submits_a_contract_job_through_the_job_store() {
    let db = TestDb::new().await;
    let state = app_state(&db.pool);

    // 1. Inline source: accepted as a queued contract job.
    let mut body = scan_request("graphql", &["backend"]);
    body["idempotency_key"] = json!("contract-scan-one");
    let (status, created) = post_json(&state, "/api/contracts/scan", body.clone()).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{created}");
    let job_id = created["id"].as_str().expect("job id").to_owned();
    assert_eq!(created["kind"], "contract");
    assert_eq!(created["status"], "queued");

    // The stored input is the closed contract job input the runner expects.
    let input: Value = sqlx::query_scalar("SELECT input FROM jobs WHERE id = $1::uuid")
        .bind(&job_id)
        .fetch_one(&db.pool)
        .await
        .expect("read stored input");
    assert_eq!(input["contract"]["mode"], "graphql");
    assert_eq!(input["contract"]["paths"], json!(["backend"]));
    assert_eq!(input["source"]["kind"], "inline");
    assert!(
        input.get("correlation").is_none(),
        "input must stay the closed JobInput shape: {input}"
    );

    // Replay with the same idempotency key returns the original job.
    let (status, replay) = post_json(&state, "/api/contracts/scan", body).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{replay}");
    assert_eq!(replay["id"], job_id);

    // 2. A workspace source is checked for tenant ownership and stored.
    let mut tree = coding::workspace::Tree::new();
    tree.insert(
        "backend/routes.py".to_owned(),
        coding::workspace::TreeFile::regular(ROUTES.as_bytes().to_vec(), false),
    );
    let workspace = coding::workspace_store::create(
        &db.pool,
        TENANT,
        None,
        coding::workspace_store::NewWorkspaceBase {
            kind: "empty",
            repo: None,
            git_ref: None,
            commit: None,
        },
        &tree,
    )
    .await
    .expect("create workspace");
    let (status, workspace_job) = post_json(
        &state,
        "/api/contracts/scan",
        json!({
            "source": {"kind": "workspace", "id": workspace.id},
            "mode": "dead_surface",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{workspace_job}");
    let workspace_job_id = workspace_job["id"].as_str().expect("job id");
    let workspace_input: Value = sqlx::query_scalar("SELECT input FROM jobs WHERE id = $1::uuid")
        .bind(workspace_job_id)
        .fetch_one(&db.pool)
        .await
        .expect("read stored workspace input");
    assert_eq!(workspace_input["source"]["kind"], "workspace");
    assert_eq!(
        workspace_input["source"]["id"],
        Value::String(workspace.id.clone())
    );
    assert_eq!(workspace_input["contract"]["mode"], "dead_surface");

    // 3. A missing or foreign workspace is 404 workspace_not_found before a row exists.
    let (status, error) = post_json(
        &state,
        "/api/contracts/scan",
        json!({
            "source": {"kind": "workspace", "id": "00000000-0000-0000-0000-000000000000"},
            "mode": "check",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{error}");
    assert_eq!(error["error"]["code"], "workspace_not_found");

    // 4. Invalid contract specs, modes and missing sources are 400 invalid_job_input.
    let (status, error) = post_json(
        &state,
        "/api/contracts/scan",
        scan_request("check", &["../escape"]),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(error["error"]["code"], "invalid_job_input");

    let (status, error) = post_json(&state, "/api/contracts/scan", json!({"mode": "check"})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(error["error"]["code"], "invalid_job_input");

    let (status, error) = post_json(
        &state,
        "/api/contracts/scan",
        json!({"source": inline_source_value(), "mode": "nope"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(error["error"]["code"], "invalid_job_input");

    let (status, error) = post_json(
        &state,
        "/api/contracts/scan",
        json!({"source": inline_source_value(), "mode": "check", "timeout_seconds": 0}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(
        error["error"]["code"], "invalid_request",
        "timeout bounds use the shared POST /api/jobs validation"
    );

    // 5. The route is tenant-scoped: no header is 401.
    assert_eq!(
        post_without_tenant(
            &state,
            "/api/contracts/scan",
            json!({"source": inline_source_value(), "mode": "check"}),
        )
        .await,
        StatusCode::UNAUTHORIZED
    );

    db.finish().await;
}

#[tokio::test]
async fn contract_capabilities_route_and_capabilities_document_expose_modes_and_schema() {
    let db = TestDb::new().await;
    let state = app_state(&db.pool);

    let (status, body) = post_json(&state, "/api/contracts/capabilities", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let modes: Vec<&str> = body["modes"]
        .as_array()
        .expect("modes array")
        .iter()
        .map(|mode| mode["name"].as_str().expect("mode name"))
        .collect();
    assert_eq!(modes, vec!["check", "dead_surface", "flow", "graphql"]);
    assert_eq!(body["output_schema"], "coding.contracts/1");
    for mode in body["modes"].as_array().expect("modes array") {
        assert_eq!(mode["output_schema"], "coding.contracts/1");
        assert!(
            mode["description"]
                .as_str()
                .is_some_and(|description| !description.is_empty())
        );
    }
    let input = &body["input"];
    assert_eq!(input["requires_source"], true);
    assert_eq!(
        input["source_kinds"],
        json!(["inline", "upload", "workspace", "git"])
    );
    assert_eq!(input["mode_required"], true);
    assert_eq!(input["paths_max"], 100);
    assert_eq!(input["path_max_bytes"], 512);
    assert_eq!(input["default_timeout_seconds"], 900);
    assert_eq!(input["max_timeout_seconds"], 86_400);
    assert_eq!(input["idempotency_key"], true);

    // Typed body: an unknown field is 400, and the tenant header is required.
    let (status, error) =
        post_json(&state, "/api/contracts/capabilities", json!({"nope": true})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(error["error"]["code"], "invalid_request");
    assert_eq!(
        post_without_tenant(&state, "/api/contracts/capabilities", json!({})).await,
        StatusCode::UNAUTHORIZED
    );

    // GET /api/capabilities carries the same modes additively on the existing document.
    let (status, caps) = get_json(&state, "/api/capabilities").await;
    assert_eq!(status, StatusCode::OK, "{caps}");
    let capability_modes: Vec<&str> = caps["contract_modes"]
        .as_array()
        .expect("contract_modes array")
        .iter()
        .map(|mode| mode["name"].as_str().expect("mode name"))
        .collect();
    assert_eq!(
        capability_modes,
        vec!["check", "dead_surface", "flow", "graphql"]
    );
    assert!(
        caps["contract_modes"]
            .as_array()
            .expect("contract_modes array")
            .iter()
            .all(|mode| mode["output_schema"] == "coding.contracts/1")
    );
    assert_eq!(caps["runner_capabilities"]["contract"], true);
    assert_eq!(
        caps["github_gateway_features"],
        json!(["commits_create_file_changes.expected_head_sha"])
    );
    assert!(
        caps["schemas"]
            .as_array()
            .is_some_and(|schemas| schemas.contains(&json!("coding.contracts/1")))
    );
    let contract_kind = caps["job_kinds"]
        .as_array()
        .expect("job kinds")
        .iter()
        .find(|kind| kind["name"] == "contract")
        .expect("contract job kind");
    assert_eq!(contract_kind["execution"], "pod");
    assert_eq!(contract_kind["requires_source"], true);

    // Both routes and their schemas are in the OpenAPI document.
    let spec = serde_json::to_value(coding::openapi()).unwrap();
    assert!(
        spec["paths"]["/api/contracts/scan"]["post"].is_object(),
        "POST /api/contracts/scan must be in OpenAPI"
    );
    assert!(
        spec["paths"]["/api/contracts/capabilities"]["post"].is_object(),
        "POST /api/contracts/capabilities must be in OpenAPI"
    );
    assert!(spec["components"]["schemas"]["ContractScanRequest"].is_object());
    assert!(spec["components"]["schemas"]["ContractCapabilities"].is_object());

    db.finish().await;
}

#[tokio::test]
async fn contract_job_is_refused_before_any_pod_when_the_runner_image_lacks_the_contract_kind() {
    let spec = json!({
        "input": {
            "source": {"kind": "git", "url": "https://github.com/fixture/repo"},
            "contract": {"mode": "check"}
        }
    });
    let refused_stub = stub(StubInner::default());
    let refused = sandbox_with(&refused_stub, |config| config.contract = false).await;
    let error = refused
        .create_run("job-1", "tenant-a", JobKind::Contract, &spec)
        .await
        .expect_err("an image without the contract kind must refuse before a Pod");
    assert!(
        matches!(error, coding::sandbox::SandboxError::ContractNotEnabled),
        "unexpected refusal: {error:?}"
    );
    assert!(
        error.to_string().contains(coding::sandbox::CONTRACT_ENV),
        "the refusal must name the flag: {error}"
    );
    assert!(
        refused_stub
            .inner
            .lock()
            .expect("stub lock")
            .created
            .is_empty(),
        "no Pod may be created before the refusal"
    );

    // With the flag on (the test default) the same spec creates a Pod.
    let created_stub = stub(StubInner::default());
    let sandbox = sandbox_for(&created_stub).await;
    sandbox
        .create_run("job-2", "tenant-a", JobKind::Contract, &spec)
        .await
        .expect("contract kind with the flag on must create a Pod");
    assert_eq!(
        created_stub.inner.lock().expect("stub lock").created.len(),
        1
    );
}
