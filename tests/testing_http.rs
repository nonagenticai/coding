//! Testing and quality HTTP tests against a real Postgres. `TEST_DATABASE_URL` is REQUIRED:
//! these tests fail closed, never skip. Each test gets its own schema.

#![allow(clippy::too_many_lines, clippy::similar_names, clippy::assert_is_empty)] // reason: end-to-end HTTP scenario tests read as one linear flow.

use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use tower::ServiceExt;

use coding::domain::JobKind;
use coding::{AppState, app, db, store};

const TENANT: &str = "testing-http";
const OTHER_TENANT: &str = "testing-http-other";

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must point at a real Postgres 19: testing tests never skip");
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
        let schema = format!("testing_{}_{nanos}_{seq}", std::process::id());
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

async fn body_json(resp: Response) -> Value {
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    serde_json::from_slice(&bytes).expect("json body")
}

async fn post_json(state: &AppState, tenant: &str, path: &str, body: Value) -> Response {
    app(state.clone())
        .oneshot(
            Request::post(path)
                .header("content-type", "application/json")
                .header("x-tenant-id", tenant)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn post_ok(state: &AppState, path: &str, body: Value) -> Value {
    let resp = post_json(state, TENANT, path, body).await;
    let status = resp.status();
    let value = body_json(resp).await;
    assert!(status.is_success(), "{path} failed with {status}: {value}");
    value
}

async fn get_json(state: &AppState, tenant: &str, path: &str) -> (StatusCode, Value) {
    let resp = app(state.clone())
        .oneshot(
            Request::get(path)
                .header("x-tenant-id", tenant)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    (status, body_json(resp).await)
}

async fn create_workspace(state: &AppState, files: &[(&str, &str)]) -> String {
    let resp = post_json(
        state,
        TENANT,
        "/api/workspaces",
        json!({"from": {"kind": "empty"}}),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let id = body["id"].as_str().expect("workspace id").to_owned();
    if !files.is_empty() {
        let ops: Vec<Value> = files
            .iter()
            .map(|(path, text)| json!({"op": "write", "path": path, "text": text}))
            .collect();
        post_ok(
            state,
            "/api/workspaces/apply",
            json!({"id": id, "ops": ops}),
        )
        .await;
    }
    id
}

async fn job_input(pool: &PgPool, job_id: &str) -> Value {
    let input: Value = sqlx::query_scalar("SELECT input FROM jobs WHERE id = $1::uuid")
        .bind(job_id)
        .fetch_one(pool)
        .await
        .expect("job input");
    input
}

async fn set_job_state(pool: &PgPool, job_id: &str, status: &str, result: Value) {
    sqlx::query(
        "UPDATE jobs SET status = $2, result = $3, started_at = now(), finished_at = now() WHERE id = $1::uuid",
    )
    .bind(job_id)
    .bind(status)
    .bind(result)
    .execute(pool)
    .await
    .expect("update job state");
}

async fn insert_finished_job(
    pool: &PgPool,
    tenant: &str,
    kind: JobKind,
    workspace_id: &str,
    result: Value,
) -> String {
    let job = store::create_job(
        pool,
        tenant,
        kind,
        Some(workspace_id),
        &json!({"source": {"kind": "workspace", "id": workspace_id}}),
        None,
        900,
        "testing-http-hash",
    )
    .await
    .expect("create job");
    set_job_state(pool, &job.id, "succeeded", result).await;
    job.id
}

#[tokio::test]
async fn discovery_execution_batch_and_parsers() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let workspace = create_workspace(
        &state,
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
            ),
            ("src/lib.rs", "pub fn leaf() -> i32 { 1 }\n"),
            (
                "tests/test_flow.rs",
                "#[test]\nfn test_flow() { assert_eq!(demo::leaf(), 1); }\n",
            ),
            (
                "specs/flow.feature",
                "Feature: flow\n  @verify=FLOW.1\n  Scenario: works\n    Given a\n    Then b\n",
            ),
        ],
    )
    .await;

    let discovered = post_ok(
        &state,
        "/api/testing/discover",
        json!({"workspace_id": workspace}),
    )
    .await;
    assert_eq!(discovered["schema"], "coding.testing.discovery/1");
    assert_eq!(discovered["primary_profile"], "rust");
    assert_eq!(discovered["primary_detected"], true);
    assert!(
        discovered["languages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["language"] == "Rust")
    );
    let test_types = discovered["test_types"].as_array().unwrap();
    assert!(
        test_types
            .iter()
            .any(|row| row["kind"] == "integration" && row["detected"] == true)
    );
    assert!(
        test_types
            .iter()
            .any(|row| row["kind"] == "bdd" && row["detected"] == true)
    );

    // Direct test run creates a queued test job with the workspace source.
    let resp = post_json(
        &state,
        TENANT,
        "/api/testing/tests/run",
        json!({
            "kind": "test",
            "input": {"source": {"kind": "workspace", "id": workspace}},
            "timeout_seconds": 900
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let job = body_json(resp).await;
    assert_eq!(job["kind"], "test");
    assert_eq!(job["status"], "queued");
    assert_eq!(job["workspace_id"], workspace);

    // Wrong kind is refused.
    let resp = post_json(
        &state,
        TENANT,
        "/api/testing/tests/run",
        json!({
            "kind": "lint",
            "input": {"source": {"kind": "workspace", "id": workspace}}
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Coverage and list-tests routes force their option.
    let coverage_job = post_ok(
        &state,
        "/api/testing/coverage/run",
        json!({
            "kind": "test",
            "input": {"source": {"kind": "workspace", "id": workspace}},
            "timeout_seconds": 900
        }),
    )
    .await;
    assert_eq!(
        job_input(&db.pool, coverage_job["id"].as_str().unwrap()).await["options"]["coverage"],
        true
    );
    let list_job = post_ok(
        &state,
        "/api/testing/tests/list",
        json!({
            "kind": "test",
            "input": {"source": {"kind": "workspace", "id": workspace}},
            "timeout_seconds": 900
        }),
    )
    .await;
    assert_eq!(
        job_input(&db.pool, list_job["id"].as_str().unwrap()).await["options"]["list_tests"],
        true
    );

    // Batch creates one job per filter.
    let batch = post_ok(
        &state,
        "/api/testing/tests/batch",
        json!({
            "source": {"kind": "workspace", "id": workspace},
            "filters": ["flow", "leaf"],
            "timeout_seconds": 900
        }),
    )
    .await;
    assert_eq!(batch["jobs"].as_array().unwrap().len(), 2);
    let filter = job_input(&db.pool, batch["jobs"][0]["id"].as_str().unwrap()).await
        ["options"]["test_filter"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(filter, "flow");
    let resp = post_json(
        &state,
        TENANT,
        "/api/testing/tests/batch",
        json!({"source": {"kind": "workspace", "id": workspace}, "filters": []}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Failure-log parsing.
    let parsed = post_ok(
        &state,
        "/api/testing/parse/failures",
        json!({
            "log": "test foo ... FAILED\nFAILED tests/test_x.py::test_y - AssertionError: bad\n--- FAIL: TestBar (0.00s)\n● Suite test\n",
            "limit": 10
        }),
    )
    .await;
    assert_eq!(parsed["failures"].as_array().unwrap().len(), 4);
    assert_eq!(parsed["failures"][0]["kind"], "rust_test_failure");
    assert_eq!(parsed["failures"][1]["test"], "tests/test_x.py::test_y");

    // JUnit parsing reuses the runner parser.
    let report = post_ok(
        &state,
        "/api/testing/parse/junit",
        json!({
            "report": "<testsuite name=\"s\" tests=\"2\"><testcase classname=\"m\" name=\"ok\"/><testcase classname=\"m\" name=\"bad\"><failure message=\"boom\">trace</failure></testcase></testsuite>",
            "check": "nextest"
        }),
    )
    .await;
    assert_eq!(report["total"], 2);
    assert_eq!(report["passed"], 1);
    assert_eq!(report["failed"], 1);
    assert_eq!(report["failures"][0]["name"], "m::bad");

    // Coverage parsing reuses the runner lcov parser.
    let coverage = post_ok(
        &state,
        "/api/testing/parse/coverage",
        json!({
            "format": "lcov",
            "report": "SF:src/lib.rs\nDA:1,1\nDA:2,0\nLF:2\nLH:1\nend_of_record\n"
        }),
    )
    .await;
    assert_eq!(coverage["computed"], true);
    assert_eq!(coverage["totals"]["lines"]["percent"], 50.0);

    // Tenancy: another tenant cannot discover the workspace.
    let resp = post_json(
        &state,
        OTHER_TENANT,
        "/api/testing/discover",
        json!({"workspace_id": workspace}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    db.finish().await;
}

#[tokio::test]
async fn suite_dag_execute_advance_and_failure_paths() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let workspace = create_workspace(
        &state,
        &[
            ("Cargo.toml", "[package]\nname = \"demo\"\n"),
            ("src/lib.rs", "pub fn v() -> i32 { 1 }\n"),
        ],
    )
    .await;

    let suite = post_ok(
        &state,
        "/api/testing/suites/create",
        json!({"name": "gate", "workspace_id": workspace}),
    )
    .await;
    let suite_id = suite["id"].as_str().unwrap().to_owned();
    let add = |step: Value| {
        let state = state.clone();
        let suite_id = suite_id.clone();
        async move {
            let mut body = step;
            body["suite_id"] = json!(suite_id);
            post_ok(&state, "/api/testing/suites/steps/add", body).await
        }
    };
    let lint = add(json!({"id": "lint", "kind": "lint", "depends_on": []})).await;
    assert_eq!(lint["steps"].as_array().unwrap().len(), 1);
    let test_step = add(json!({"id": "test", "kind": "test", "depends_on": ["lint"]})).await;
    assert_eq!(test_step["steps"].as_array().unwrap().len(), 2);

    // Unknown dependency is refused.
    let resp = post_json(
        &state,
        TENANT,
        "/api/testing/suites/steps/add",
        json!({"suite_id": suite_id, "id": "bad", "kind": "test", "depends_on": ["missing"]}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Removing a depended-on step is 409.
    let resp = post_json(
        &state,
        TENANT,
        "/api/testing/suites/steps/remove",
        json!({"suite_id": suite_id, "id": "lint"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);

    // Updating lint to depend on test creates a cycle.
    let resp = post_json(
        &state,
        TENANT,
        "/api/testing/suites/steps/update",
        json!({"suite_id": suite_id, "id": "lint", "kind": "lint", "depends_on": ["test"]}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Execute enqueues only the root step.
    let resp = post_json(
        &state,
        TENANT,
        "/api/testing/suites/execute",
        json!({"id": suite_id}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let run = body_json(resp).await;
    let run_id = run["id"].as_str().unwrap().to_owned();
    assert_eq!(run["status"], "running");
    let steps = run["steps"].as_array().unwrap();
    let lint_step = steps.iter().find(|s| s["step_id"] == "lint").unwrap();
    let test_view = steps.iter().find(|s| s["step_id"] == "test").unwrap();
    assert_eq!(lint_step["status"], "queued");
    let lint_job = lint_step["job_id"].as_str().unwrap().to_owned();
    assert_eq!(test_view["status"], "pending");
    assert!(test_view["job_id"].is_null());

    // Advancing while the root job is queued changes nothing and does not enqueue the child.
    let advanced = post_ok(
        &state,
        "/api/testing/suites/runs/advance",
        json!({"run_id": run_id}),
    )
    .await;
    assert_eq!(advanced["status"], "running");
    assert_eq!(advanced["steps"][1]["status"], "pending");
    let test_jobs: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs WHERE kind = 'test'")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(test_jobs, 0);

    // Root job succeeds -> advance enqueues the child.
    set_job_state(
        &db.pool,
        &lint_job,
        "succeeded",
        json!({"status": "succeeded"}),
    )
    .await;
    let advanced = post_ok(
        &state,
        "/api/testing/suites/runs/advance",
        json!({"run_id": run_id}),
    )
    .await;
    assert_eq!(advanced["status"], "running");
    let lint_view = advanced["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["step_id"] == "lint")
        .unwrap();
    let test_view = advanced["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["step_id"] == "test")
        .unwrap();
    assert_eq!(lint_view["status"], "succeeded");
    assert_eq!(test_view["status"], "queued");
    let test_job = test_view["job_id"].as_str().unwrap().to_owned();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM jobs WHERE kind = 'test'")
            .fetch_one(&db.pool)
            .await
            .unwrap(),
        1
    );

    // Child succeeds -> run succeeded only now.
    set_job_state(
        &db.pool,
        &test_job,
        "succeeded",
        json!({"status": "succeeded"}),
    )
    .await;
    let advanced = post_ok(
        &state,
        "/api/testing/suites/runs/advance",
        json!({"run_id": run_id}),
    )
    .await;
    assert_eq!(advanced["status"], "succeeded");
    assert!(advanced["finished_at"].is_string());
    assert!(
        advanced["steps"]
            .as_array()
            .unwrap()
            .iter()
            .all(|step| step["status"] == "succeeded")
    );

    let history = post_ok(
        &state,
        "/api/testing/suites/history",
        json!({"suite_id": suite_id}),
    )
    .await;
    assert_eq!(history["runs"].as_array().unwrap().len(), 1);
    assert_eq!(history["runs"][0]["succeeded_steps"], 2);
    let metrics = post_ok(
        &state,
        "/api/testing/suites/metrics",
        json!({"suite_id": suite_id}),
    )
    .await;
    assert_eq!(metrics["runs"], 1);
    assert_eq!(metrics["succeeded_runs"], 1);
    assert_eq!(metrics["success_rate"], 100.0);

    // Failure path: a failed root blocks the child and fails the run.
    let suite2 = post_ok(
        &state,
        "/api/testing/suites/create",
        json!({"name": "gate-fail", "workspace_id": workspace}),
    )
    .await;
    let suite2_id = suite2["id"].as_str().unwrap().to_owned();
    for (id, kind, deps) in [
        ("lint", "lint", json!([])),
        ("test", "test", json!(["lint"])),
    ] {
        post_ok(
            &state,
            "/api/testing/suites/steps/add",
            json!({"suite_id": suite2_id, "id": id, "kind": kind, "depends_on": deps}),
        )
        .await;
    }
    let run2 = post_ok(
        &state,
        "/api/testing/suites/execute",
        json!({"id": suite2_id}),
    )
    .await;
    let run2_id = run2["id"].as_str().unwrap().to_owned();
    let root_job = run2["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["step_id"] == "lint")
        .unwrap()["job_id"]
        .as_str()
        .unwrap()
        .to_owned();
    set_job_state(&db.pool, &root_job, "failed", json!({"status": "failed"})).await;
    let failed = post_ok(
        &state,
        "/api/testing/suites/runs/advance",
        json!({"run_id": run2_id}),
    )
    .await;
    assert_eq!(failed["status"], "failed");
    let child = failed["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["step_id"] == "test")
        .unwrap();
    assert_eq!(child["status"], "blocked");
    assert!(child["error"].as_str().unwrap().contains("lint"));
    let test_jobs: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs WHERE kind = 'test'")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(test_jobs, 1, "the blocked child must never be enqueued");

    // Delete removes the suite and its runs.
    let deleted = post_ok(
        &state,
        "/api/testing/suites/delete",
        json!({"id": suite_id}),
    )
    .await;
    assert_eq!(deleted["deleted"], true);
    let resp = post_json(
        &state,
        TENANT,
        "/api/testing/suites/get",
        json!({"id": suite_id}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    db.finish().await;
}

#[tokio::test]
async fn history_ingest_metrics_flaky_selection_and_recommendations() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let workspace = create_workspace(
        &state,
        &[
            (
                "src/lib.rs",
                "pub fn leaf() -> i32 { 1 }\npub fn middle() -> i32 { leaf() }\npub fn handler() -> i32 { middle() }\n",
            ),
            (
                "tests/test_flow.rs",
                "#[test]\nfn test_flow() { assert_eq!(middle(), 1); }\n",
            ),
        ],
    )
    .await;

    // Record four explicit runs; test_flow changes status so it is flaky.
    let statuses = ["passed", "passed", "failed", "failed"];
    for status in statuses {
        let other = "passed";
        post_ok(
            &state,
            "/api/testing/history/record",
            json!({
                "workspace_id": workspace,
                "label": "ci",
                "duration_ms": 1000,
                "cases": [
                    {"name": "test_flow", "status": status, "duration_ms": 100},
                    {"name": "other", "status": other, "duration_ms": 50}
                ]
            }),
        )
        .await;
    }
    let list = post_ok(
        &state,
        "/api/testing/history/list",
        json!({"workspace_id": workspace, "limit": 10}),
    )
    .await;
    assert_eq!(list["runs"].as_array().unwrap().len(), 4);
    let run_id = list["runs"][0]["id"].as_str().unwrap().to_owned();
    let detail = post_ok(
        &state,
        "/api/testing/history/get",
        json!({"run_id": run_id}),
    )
    .await;
    assert_eq!(detail["cases"].as_array().unwrap().len(), 2);
    assert_eq!(detail["cases_complete"], true);

    let metrics = post_ok(
        &state,
        "/api/testing/metrics",
        json!({"workspace_id": workspace}),
    )
    .await;
    assert_eq!(metrics["runs"], 4);
    assert_eq!(metrics["passed_runs"], 2);
    assert_eq!(metrics["failed_runs"], 2);
    assert_eq!(metrics["pass_rate"], 50.0);

    let trends = post_ok(
        &state,
        "/api/testing/trends",
        json!({"workspace_id": workspace}),
    )
    .await;
    assert_eq!(trends["points"].as_array().unwrap().len(), 4);
    assert_eq!(trends["points"][3]["status"], "failed");

    let flaky = post_ok(
        &state,
        "/api/testing/flaky",
        json!({"workspace_id": workspace, "min_runs": 3}),
    )
    .await;
    let flaky_tests = flaky["tests"].as_array().unwrap();
    assert_eq!(flaky_tests.len(), 1);
    assert_eq!(flaky_tests[0]["name"], "test_flow");
    assert_eq!(flaky_tests[0]["passed"], 2);
    assert_eq!(flaky_tests[0]["failed"], 2);
    assert_eq!(flaky_tests[0]["evidence"].as_array().unwrap().len(), 4);

    let impact = post_ok(
        &state,
        "/api/testing/impact",
        json!({"workspace_id": workspace, "changed_files": ["src/lib.rs"]}),
    )
    .await;
    assert_eq!(impact["impact"]["schema"], "coding.impact/1");
    assert!(
        impact["impacted_tests"]
            .as_array()
            .unwrap()
            .iter()
            .any(|test| test["name"] == "test_flow")
    );

    let selected = post_ok(
        &state,
        "/api/testing/select",
        json!({"workspace_id": workspace, "changed_files": ["src/lib.rs"], "limit": 10}),
    )
    .await;
    let chosen = selected["selected"].as_array().unwrap();
    let flow = chosen
        .iter()
        .find(|test| test["name"] == "test_flow")
        .expect("test_flow selected");
    assert_eq!(flow["history"]["failed"], 2);
    assert_eq!(flow["history"]["flaky"], true);
    assert!(flow["reasons"].as_array().unwrap().len() >= 2);

    let recommendations = post_ok(
        &state,
        "/api/testing/recommendations",
        json!({"workspace_id": workspace}),
    )
    .await;
    let rules: Vec<&str> = recommendations["recommendations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|rec| rec["rule"].as_str().unwrap())
        .collect();
    assert!(rules.contains(&"latest_run_failed"), "{rules:?}");
    assert!(rules.contains(&"repeated_failures"), "{rules:?}");
    assert!(rules.contains(&"flaky_tests"), "{rules:?}");
    assert!(rules.contains(&"low_pass_rate"), "{rules:?}");

    // Ingest a terminal job result.
    let job = store::create_job(
        &db.pool,
        TENANT,
        JobKind::Test,
        Some(&workspace),
        &json!({"source": {"kind": "workspace", "id": workspace}}),
        None,
        900,
        "job-hash",
    )
    .await
    .expect("create test job");
    // Queued job is refused as not terminal.
    let resp = post_json(
        &state,
        TENANT,
        "/api/testing/history/ingest",
        json!({"workspace_id": workspace, "job_id": job.id}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    set_job_state(
        &db.pool,
        &job.id,
        "failed",
        json!({
            "status": "failed",
            "tests": [{
                "check": "nextest",
                "total": 3,
                "passed": 2,
                "failed": 1,
                "skipped": 0,
                "failures": [{"name": "mod::broken", "message": "assertion failed"}],
                "truncated": false
            }],
            "coverage": {
                "computed": true,
                "totals": {"lines": {"covered": 8, "total": 10, "percent": 80.0}},
                "files": [],
                "files_clipped": false
            }
        }),
    )
    .await;
    let ingested = post_ok(
        &state,
        "/api/testing/history/ingest",
        json!({"workspace_id": workspace, "job_id": job.id}),
    )
    .await;
    assert_eq!(ingested["source"], "job");
    assert_eq!(ingested["total"], 3);
    assert_eq!(ingested["failed"], 1);
    assert_eq!(ingested["cases_complete"], false);
    assert_eq!(ingested["coverage_percent"], 80.0);
    assert_eq!(ingested["cases"][0]["name"], "mod::broken");
    // Idempotent: second ingest returns the same run.
    let again = post_ok(
        &state,
        "/api/testing/history/ingest",
        json!({"workspace_id": workspace, "job_id": job.id}),
    )
    .await;
    assert_eq!(again["id"], ingested["id"]);

    // A terminal job with no tests reports no_test_report.
    let empty_job = store::create_job(
        &db.pool,
        TENANT,
        JobKind::Test,
        Some(&workspace),
        &json!({"source": {"kind": "workspace", "id": workspace}}),
        None,
        900,
        "job-hash-2",
    )
    .await
    .expect("create test job");
    set_job_state(
        &db.pool,
        &empty_job.id,
        "succeeded",
        json!({"status": "succeeded"}),
    )
    .await;
    let resp = post_json(
        &state,
        TENANT,
        "/api/testing/history/ingest",
        json!({"workspace_id": workspace, "job_id": empty_job.id}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(resp).await["error"]["code"], "no_test_report");

    db.finish().await;
}

#[tokio::test]
async fn quality_check_combines_signals_and_persists_trends() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let workspace = create_workspace(
        &state,
        &[
            ("Cargo.toml", "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n"),
            (
                "src/lib.rs",
                "pub fn dup_a(x: i32) -> i32 {\n    if x > 0 { x + 1 } else { x - 1 }\n}\npub fn dup_b(x: i32) -> i32 {\n    if x > 0 { x + 1 } else { x - 1 }\n}\n",
            ),
        ],
    )
    .await;

    // No jobs yet: complexity and duplication are computed; lint and coverage are missing.
    let first = post_ok(
        &state,
        "/api/quality/check",
        json!({"workspace_id": workspace}),
    )
    .await;
    assert_eq!(first["schema"], "coding.quality/1");
    assert!(first["score"].is_number(), "{first}");
    let missing: Vec<&str> = first["missing_signals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    assert_eq!(missing, vec!["lint", "coverage"]);
    assert_eq!(first["trend"]["direction"], "insufficient_history");
    let complexity = first["signals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["signal"] == "complexity")
        .unwrap();
    assert_eq!(complexity["available"], true);
    assert_eq!(complexity["evidence"]["functions"], 2);

    // An analyze job with a quality findings count lowers the lint score.
    let analyze_job = insert_finished_job(
        &db.pool,
        TENANT,
        JobKind::Analyze,
        &workspace,
        json!({
            "status": "succeeded",
            "analysis": [{
                "ecosystem": "rust",
                "families": [{
                    "family": "quality",
                    "status": "ran",
                    "findings": {"count": 2, "truncated": false, "items": []},
                    "duration_ms": 5
                }]
            }]
        }),
    )
    .await;
    let coverage_job = insert_finished_job(
        &db.pool,
        TENANT,
        JobKind::Test,
        &workspace,
        json!({
            "status": "succeeded",
            "coverage": {
                "computed": true,
                "totals": {"lines": {"covered": 8, "total": 10, "percent": 80.0}},
                "files": [],
                "files_clipped": false
            }
        }),
    )
    .await;
    let second = post_ok(
        &state,
        "/api/quality/check",
        json!({
            "workspace_id": workspace,
            "analyze_job_id": analyze_job,
            "coverage_job_id": coverage_job
        }),
    )
    .await;
    assert!(second["missing_signals"].as_array().unwrap().is_empty());
    let lint = second["signals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["signal"] == "lint")
        .unwrap();
    assert_eq!(lint["score"], 90.0);
    assert_eq!(lint["evidence"]["findings_count"], 2);
    let coverage = second["signals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["signal"] == "coverage")
        .unwrap();
    assert_eq!(coverage["score"], 80.0);
    assert!(second["score"].is_number());

    // Coverage requested but not computed is missing, never perfect.
    let failed_coverage_job = insert_finished_job(
        &db.pool,
        TENANT,
        JobKind::Test,
        &workspace,
        json!({
            "status": "succeeded",
            "coverage": {"computed": false, "error": "tool missing", "files": [], "files_clipped": false}
        }),
    )
    .await;
    let third = post_ok(
        &state,
        "/api/quality/check",
        json!({
            "workspace_id": workspace,
            "weight_lint": 0,
            "weight_complexity": 0,
            "weight_duplication": 0,
            "weight_coverage": 100,
            "coverage_job_id": failed_coverage_job
        }),
    )
    .await;
    assert!(third["score"].is_null(), "{third}");
    assert_eq!(third["grade"], "insufficient_data");
    assert_eq!(third["missing_signals"][0], "coverage");
    assert!(
        third["signals"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["signal"] == "coverage")
            .unwrap()["reason"]
            .as_str()
            .unwrap()
            .contains("coverage not computed")
    );

    // Invalid weights are refused.
    let resp = post_json(
        &state,
        TENANT,
        "/api/quality/check",
        json!({"workspace_id": workspace, "weight_lint": -1}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let resp = post_json(
        &state,
        TENANT,
        "/api/quality/check",
        json!({
            "workspace_id": workspace,
            "weight_lint": 0,
            "weight_complexity": 0,
            "weight_duplication": 0,
            "weight_coverage": 0
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // History and trends contain every persisted check, chronological in trends.
    let history = post_ok(
        &state,
        "/api/quality/history",
        json!({"workspace_id": workspace}),
    )
    .await;
    assert_eq!(history["scores"].as_array().unwrap().len(), 3);
    let trends = post_ok(
        &state,
        "/api/quality/trends",
        json!({"workspace_id": workspace}),
    )
    .await;
    let points = trends["points"].as_array().unwrap();
    assert_eq!(points.len(), 3);
    assert!(points[0]["score"].is_number());
    assert!(points[2]["score"].is_null());
    assert_eq!(trends["trend"]["samples"], 2);

    // Tenancy isolation on quality history.
    let resp = post_json(
        &state,
        OTHER_TENANT,
        "/api/quality/check",
        json!({"workspace_id": workspace}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    db.finish().await;
}

#[tokio::test]
async fn testing_execution_job_context_round_trips_and_invalid_context_is_refused() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let workspace = create_workspace(
        &state,
        &[
            ("Cargo.toml", "[package]\nname = \"demo\"\n"),
            ("src/lib.rs", "pub fn v() -> i32 { 1 }\n"),
        ],
    )
    .await;

    let routes = [
        ("/api/testing/tests/run", "testing.run"),
        ("/api/testing/coverage/run", "testing.coverage"),
        ("/api/testing/tests/list", "testing.list_tests"),
    ];
    let mut created_ids = Vec::new();
    for (path, action_id) in routes {
        let context = json!({
            "project_id": "project-ctx",
            "project_name": "Billing",
            "repo": "acme/billing",
            "action_id": action_id,
            "workspace_id": workspace,
        });
        let job = post_ok(
            &state,
            path,
            json!({
                "kind": "test",
                "input": {"source": {"kind": "workspace", "id": workspace}},
                "timeout_seconds": 900,
                "context": context,
            }),
        )
        .await;
        assert_eq!(job["context"], context, "{path}: {job}");
        let id = job["id"].as_str().expect("job id").to_owned();
        let (status, detail) = get_json(&state, TENANT, &format!("/api/jobs/{id}")).await;
        assert_eq!(status, StatusCode::OK, "{path}: {detail}");
        assert_eq!(detail["context"], context, "{path} detail: {detail}");
        created_ids.push(id);
    }

    // The list endpoint echoes the persisted context and filters by project/action.
    let listed = post_ok(
        &state,
        "/api/jobs/list",
        json!({"project_id": "project-ctx"}),
    )
    .await;
    let jobs = listed["jobs"].as_array().expect("jobs array");
    assert_eq!(jobs.len(), 3, "{listed}");
    for job in jobs {
        let id = job["id"].as_str().expect("listed id");
        assert!(created_ids.iter().any(|created| created == id), "{listed}");
        assert_eq!(job["context"]["project_id"], "project-ctx", "{listed}");
        assert_eq!(job["context"]["repo"], "acme/billing", "{listed}");
        assert_eq!(job["context"]["workspace_id"], workspace, "{listed}");
    }
    let filtered = post_ok(
        &state,
        "/api/jobs/list",
        json!({"action_id": "testing.coverage"}),
    )
    .await;
    let filtered_jobs = filtered["jobs"].as_array().expect("filtered jobs");
    assert_eq!(filtered_jobs.len(), 1, "{filtered}");
    assert_eq!(filtered_jobs[0]["context"]["action_id"], "testing.coverage");

    // Invalid and oversized context is refused with the same 400 code as POST /api/jobs.
    let bad_contexts = [
        (
            json!({"project_name": "bad\nname"}),
            "context.project_name",
            "control",
        ),
        (json!({"repo": "a".repeat(201)}), "context.repo", "200"),
    ];
    for (path, _) in routes {
        for (context, field, needle) in &bad_contexts {
            let resp = post_json(
                &state,
                TENANT,
                path,
                json!({
                    "kind": "test",
                    "input": {"source": {"kind": "workspace", "id": workspace}},
                    "timeout_seconds": 900,
                    "context": context,
                }),
            )
            .await;
            let status = resp.status();
            let body = body_json(resp).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
            assert_eq!(body["error"]["code"], "invalid_job_input", "{path}: {body}");
            let message = body["error"]["message"].as_str().unwrap_or_default();
            assert!(message.contains(*field), "{path}: {message}");
            assert!(message.contains(*needle), "{path}: {message}");
        }
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs")
        .fetch_one(&db.pool)
        .await
        .expect("job count");
    assert_eq!(count, 3, "refused requests must not create jobs");

    db.finish().await;
}

#[tokio::test]
async fn recorded_run_rejects_duplicate_job_and_workspace_mismatch() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let workspace = create_workspace(&state, &[("src/lib.rs", "pub fn f() -> i32 { 1 }\n")]).await;
    let other_workspace =
        create_workspace(&state, &[("src/lib.rs", "pub fn g() -> i32 { 2 }\n")]).await;
    let job = store::create_job(
        &db.pool,
        TENANT,
        JobKind::Test,
        Some(&workspace),
        &json!({"source": {"kind": "workspace", "id": workspace}}),
        None,
        900,
        "testing-http-record-hash",
    )
    .await
    .expect("create test job");

    let body = json!({
        "workspace_id": workspace,
        "job_id": job.id,
        "cases": [{"name": "t1", "status": "passed"}]
    });
    let recorded = post_ok(&state, "/api/testing/history/record", body.clone()).await;
    assert_eq!(recorded["job_id"], job.id);
    assert_eq!(recorded["source"], "recorded");

    // The same job cannot be attached to a second recorded run: 409, not a 500.
    let duplicate = post_json(&state, TENANT, "/api/testing/history/record", body).await;
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);
    let duplicate_body = body_json(duplicate).await;
    assert_eq!(duplicate_body["error"]["code"], "conflict");
    assert!(
        duplicate_body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("already recorded"))
    );

    // A job owned by another workspace in the same tenant is refused as a bad request.
    let mismatch = post_json(
        &state,
        TENANT,
        "/api/testing/history/record",
        json!({
            "workspace_id": other_workspace,
            "job_id": job.id,
            "cases": [{"name": "t1", "status": "passed"}]
        }),
    )
    .await;
    assert_eq!(mismatch.status(), StatusCode::BAD_REQUEST);
    let mismatch_body = body_json(mismatch).await;
    assert_eq!(mismatch_body["error"]["code"], "invalid_request");
    assert!(
        mismatch_body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("belongs to workspace"))
    );

    db.finish().await;
}

#[tokio::test]
async fn test_history_never_treats_zero_executed_tests_as_passed() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let workspace = create_workspace(
        &state,
        &[
            ("Cargo.toml", "[package]\nname = \"demo\"\n"),
            ("src/lib.rs", "pub fn v() -> i32 { 1 }\n"),
        ],
    )
    .await;

    // An explicitly recorded run whose only case is skipped executed nothing: it is not_run.
    let recorded = post_ok(
        &state,
        "/api/testing/history/record",
        json!({
            "workspace_id": workspace,
            "label": "skipped-only",
            "cases": [{"name": "suite::skipped", "status": "skipped"}]
        }),
    )
    .await;
    assert_eq!(recorded["status"], "not_run");
    assert_eq!(recorded["passed"], 0);
    assert_eq!(recorded["failed"], 0);
    assert_eq!(recorded["skipped"], 1);

    // Claiming `passed` for the same cases is refused.
    let resp = post_json(
        &state,
        TENANT,
        "/api/testing/history/record",
        json!({
            "workspace_id": workspace,
            "status": "passed",
            "cases": [{"name": "suite::skipped", "status": "skipped"}]
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // A succeeded job whose structured report claims total 0/executed 0 is not_run, not passed.
    let empty_report_job = store::create_job(
        &db.pool,
        TENANT,
        JobKind::Test,
        Some(&workspace),
        &json!({"source": {"kind": "workspace", "id": workspace}}),
        None,
        900,
        "job-zero-tests",
    )
    .await
    .expect("create test job");
    set_job_state(
        &db.pool,
        &empty_report_job.id,
        "succeeded",
        json!({
            "status": "succeeded",
            "tests": [{
                "check": "nextest",
                "total": 0,
                "passed": 0,
                "failed": 0,
                "skipped": 0,
                "failures": [],
                "truncated": false
            }]
        }),
    )
    .await;
    let ingested = post_ok(
        &state,
        "/api/testing/history/ingest",
        json!({"workspace_id": workspace, "job_id": empty_report_job.id}),
    )
    .await;
    assert_eq!(ingested["status"], "not_run");
    assert_eq!(ingested["passed"], 0);

    // All-skipped report also executed nothing.
    let skipped_report_job = store::create_job(
        &db.pool,
        TENANT,
        JobKind::Test,
        Some(&workspace),
        &json!({"source": {"kind": "workspace", "id": workspace}}),
        None,
        900,
        "job-all-skipped",
    )
    .await
    .expect("create test job");
    set_job_state(
        &db.pool,
        &skipped_report_job.id,
        "succeeded",
        json!({
            "status": "succeeded",
            "tests": [{
                "check": "pytest",
                "total": 2,
                "passed": 0,
                "failed": 0,
                "skipped": 2,
                "failures": [],
                "truncated": false
            }]
        }),
    )
    .await;
    let skipped = post_ok(
        &state,
        "/api/testing/history/ingest",
        json!({"workspace_id": workspace, "job_id": skipped_report_job.id}),
    )
    .await;
    assert_eq!(skipped["status"], "not_run");

    // Metrics keep not_run separate and never count it as a pass or a pass-rate sample.
    let metrics = post_ok(
        &state,
        "/api/testing/metrics",
        json!({"workspace_id": workspace}),
    )
    .await;
    assert_eq!(metrics["runs"], 3);
    assert_eq!(metrics["passed_runs"], 0);
    assert_eq!(metrics["failed_runs"], 0);
    assert_eq!(metrics["not_run_runs"], 3);
    assert!(metrics["pass_rate"].is_null(), "{metrics}");

    let recommendations = post_ok(
        &state,
        "/api/testing/recommendations",
        json!({"workspace_id": workspace}),
    )
    .await;
    assert!(
        recommendations["recommendations"]
            .as_array()
            .expect("recommendations")
            .iter()
            .any(|rec| rec["rule"] == "latest_run_not_run"),
        "{recommendations}"
    );

    db.finish().await;
}

/// A run limited to one package is stored as that, and its numbers never pass for the project's.
#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one package run and one full run through every reader.
async fn ps3_history_and_quality_do_not_take_a_package_run_for_a_full_one() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let workspace = create_workspace(
        &state,
        &[(
            "Cargo.toml",
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        )],
    )
    .await;
    let scope = json!({"packages": ["demo"], "partial": true, "note": "only this selection"});
    let result = |percent: f64, scope: Option<&Value>| {
        let mut result = json!({
            "status": "succeeded",
            "checks": [{"name": "cargo clippy", "status": "passed", "exit_code": 0, "duration_ms": 1}],
            "tests": [{
                "check": "nextest", "total": 1, "passed": 1, "failed": 0, "skipped": 0,
                "failures": [], "truncated": false
            }],
            "coverage": {
                "computed": true,
                "totals": {"lines": {"covered": 1, "total": 1, "percent": percent}},
                "files": [], "files_clipped": false
            }
        });
        if let Some(scope) = scope {
            result["build_scope"] = scope.clone();
        }
        result
    };
    let signal = |document: &Value, name: &str| -> Value {
        document["signals"]
            .as_array()
            .expect("signals")
            .iter()
            .find(|signal| signal["signal"] == name)
            .expect("signal")
            .clone()
    };
    let partial = |kind| {
        insert_finished_job(
            &db.pool,
            TENANT,
            kind,
            &workspace,
            result(99.0, Some(&scope)),
        )
    };
    let test_job = partial(JobKind::Test).await;
    let lint_job = partial(JobKind::Lint).await;

    let ingested = post_ok(
        &state,
        "/api/testing/history/ingest",
        json!({"workspace_id": workspace, "job_id": test_job}),
    )
    .await;
    assert_eq!(ingested["status"], "passed");
    assert_eq!(ingested["partial"], true, "{ingested}");
    assert_eq!(ingested["build_scope"], scope, "{ingested}");

    let check = post_ok(
        &state,
        "/api/quality/check",
        json!({"workspace_id": workspace}),
    )
    .await;
    for name in ["lint", "coverage"] {
        assert_eq!(signal(&check, name)["available"], false, "{check}");
    }
    let pinned = post_ok(
        &state,
        "/api/quality/check",
        json!({
            "workspace_id": workspace, "lint_job_id": lint_job, "coverage_job_id": test_job
        }),
    )
    .await;
    for name in ["lint", "coverage"] {
        let signal = signal(&pinned, name);
        assert_eq!(signal["available"], true, "{signal}");
        assert_eq!(signal["evidence"]["partial"], true, "{signal}");
        assert_eq!(signal["evidence"]["build_scope"], scope, "{signal}");
    }

    let full_job = insert_finished_job(
        &db.pool,
        TENANT,
        JobKind::Test,
        &workspace,
        result(60.0, None),
    )
    .await;
    let full = post_ok(
        &state,
        "/api/testing/history/ingest",
        json!({"workspace_id": workspace, "job_id": full_job}),
    )
    .await;
    assert_eq!(full["partial"], false, "{full}");
    assert!(full.get("build_scope").is_none(), "{full}");
    // The package run finishes last and still does not replace the full one.
    let newer_test = partial(JobKind::Test).await;
    let full_lint = insert_finished_job(
        &db.pool,
        TENANT,
        JobKind::Lint,
        &workspace,
        result(60.0, None),
    )
    .await;
    let newer_lint = partial(JobKind::Lint).await;
    // A refused job ran no check: it gives no score, but the evidence names it.
    let unchecked_lint = insert_finished_job(
        &db.pool,
        TENANT,
        JobKind::Lint,
        &workspace,
        json!({"status": "invalid_spec", "checks": []}),
    )
    .await;
    let check = post_ok(
        &state,
        "/api/quality/check",
        json!({"workspace_id": workspace}),
    )
    .await;
    for (name, used, skipped) in [
        ("coverage", &full_job, &newer_test),
        ("lint", &full_lint, &newer_lint),
    ] {
        let evidence = &signal(&check, name)["evidence"];
        assert_eq!(evidence["job_id"], *used, "{check}");
        assert_eq!(evidence["skipped_partial"]["job_id"], *skipped, "{check}");
    }
    assert_eq!(
        signal(&check, "lint")["evidence"]["skipped_unchecked"]["job_id"],
        unchecked_lint,
        "{check}"
    );
    let metrics = post_ok(
        &state,
        "/api/testing/metrics",
        json!({"workspace_id": workspace}),
    )
    .await;
    assert_eq!(metrics["runs"], 2, "{metrics}");
    assert_eq!(metrics["partial_runs"], 1, "{metrics}");
    assert_eq!(metrics["avg_coverage_percent"], 60.0, "{metrics}");
    db.finish().await;
}
