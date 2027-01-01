//! Job context metadata: bounded display-only provenance (project, repository, action) stored
//! on submit, echoed on every job read, persisted across worker status updates and filterable
//! through `POST /api/jobs/list`.
//!
//! Unit tests need no database. The Postgres tests require `TEST_DATABASE_URL` and fail closed,
//! never skip; each test runs in its own schema.

#![allow(clippy::too_many_lines)] // reason: end-to-end scenario tests read as one linear flow.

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

use coding::domain::{
    CreateJobRequest, Job, JobContext, JobError, JobKind, JobStatus, MAX_JOB_CONTEXT_FIELD_CHARS,
    Timings,
};
use coding::{AppState, app, db, store};

const TENANT: &str = "jobs-context";
const OTHER_TENANT: &str = "jobs-context-other";

const CONTEXT_FIELDS: [&str; 5] = [
    "project_id",
    "project_name",
    "repo",
    "action_id",
    "workspace_id",
];

fn sample_job(context: Option<JobContext>) -> Job {
    Job {
        id: "11111111-1111-4111-8111-111111111111".to_owned(),
        kind: JobKind::Test,
        status: JobStatus::Queued,
        cancel_requested: false,
        workspace_id: None,
        result: None,
        error: None,
        context,
        tier: None,
        escalation: None,
        timings: Timings {
            queued_at: "2026-12-17T10:00:00Z".to_owned(),
            started_at: None,
            finished_at: None,
            duration_ms: None,
        },
    }
}

#[test]
fn job_context_validates_length_and_control_characters() {
    let max = "a".repeat(MAX_JOB_CONTEXT_FIELD_CHARS);
    let over = "a".repeat(MAX_JOB_CONTEXT_FIELD_CHARS + 1);
    assert!(JobContext::validate_field("project_id", &max).is_ok());
    let error = JobContext::validate_field("project_id", &over).expect_err("over the cap");
    assert_eq!(error.code, "invalid_job_input");
    assert!(error.message.contains("project_id"), "{}", error.message);
    assert!(error.message.contains("200"), "{}", error.message);

    // Characters, not bytes: a 200-character multibyte value is accepted.
    let multibyte = "é".repeat(MAX_JOB_CONTEXT_FIELD_CHARS);
    assert!(JobContext::validate_field("project_name", &multibyte).is_ok());

    for bad in ["a\nb", "a\u{0000}b", "a\u{001f}b", "a\u{007f}b"] {
        let error = JobContext::validate_field("repo", bad).expect_err("control character");
        assert_eq!(error.code, "invalid_job_input");
        assert!(error.message.contains("control"), "{}", error.message);
    }

    for field in CONTEXT_FIELDS {
        let mut context = JobContext::default();
        let error = {
            let slot = match field {
                "project_id" => &mut context.project_id,
                "project_name" => &mut context.project_name,
                "repo" => &mut context.repo,
                "action_id" => &mut context.action_id,
                _ => &mut context.workspace_id,
            };
            *slot = Some(over.clone());
            context.validate().expect_err("oversized field")
        };
        assert_eq!(error.code, "invalid_job_input");
        assert!(
            error.message.contains(&format!("context.{field}")),
            "{field}: {}",
            error.message
        );
    }

    let valid = JobContext {
        project_id: Some(max.clone()),
        project_name: Some("Billing".to_owned()),
        repo: Some("acme/billing".to_owned()),
        action_id: Some("test.run".to_owned()),
        workspace_id: Some("00000000-0000-4000-8000-000000000001".to_owned()),
    };
    assert!(valid.validate().is_ok());
}

#[test]
fn job_context_serializes_only_present_fields_and_rejects_unknown_keys() {
    let empty = JobContext::default();
    assert!(empty.is_empty());
    assert_eq!(serde_json::to_value(&empty).expect("empty"), json!({}));

    let context = JobContext {
        project_id: Some("p1".to_owned()),
        project_name: None,
        repo: Some("acme/billing".to_owned()),
        action_id: None,
        workspace_id: None,
    };
    assert!(!context.is_empty());
    let wire = serde_json::to_value(&context).expect("context");
    assert_eq!(wire, json!({"project_id": "p1", "repo": "acme/billing"}));

    let decoded: JobContext = serde_json::from_value(wire).expect("decodes");
    assert_eq!(decoded, context);

    let partial: JobContext =
        serde_json::from_value(json!({"action_id": "lint.run"})).expect("partial decodes");
    assert_eq!(partial.action_id.as_deref(), Some("lint.run"));
    assert_eq!(partial.project_id, None);

    let error = serde_json::from_value::<JobContext>(json!({"project_id": "p1", "bogus": 1}))
        .expect_err("unknown key rejected");
    assert!(error.to_string().contains("bogus"), "{error}");

    // An explicitly empty string carries no display value.
    let blank = JobContext {
        project_id: Some(String::new()),
        ..JobContext::default()
    };
    assert!(blank.is_empty());
}

#[test]
fn job_response_omits_context_when_absent_and_decodes_legacy_bodies() {
    let bare = sample_job(None);
    let wire = serde_json::to_value(&bare).expect("serializes");
    assert!(
        wire.get("context").is_none(),
        "jobs without context must not gain a field: {wire}"
    );
    let legacy: Job = serde_json::from_value(wire.clone()).expect("legacy body decodes");
    assert_eq!(legacy.context, None);

    let context = JobContext {
        project_id: Some("p1".to_owned()),
        project_name: Some("Billing".to_owned()),
        repo: Some("acme/billing".to_owned()),
        action_id: Some("test.run".to_owned()),
        workspace_id: None,
    };
    let with_context = sample_job(Some(context.clone()));
    let wire = serde_json::to_value(&with_context).expect("serializes");
    assert_eq!(
        wire["context"],
        json!({
            "project_id": "p1",
            "project_name": "Billing",
            "repo": "acme/billing",
            "action_id": "test.run"
        })
    );
    let decoded: Job = serde_json::from_value(wire).expect("decodes");
    assert_eq!(decoded.context, Some(context));
}

#[test]
fn create_job_request_context_is_optional() {
    let without: CreateJobRequest =
        serde_json::from_value(json!({"kind": "test"})).expect("request without context parses");
    assert!(without.context.is_none());

    let with: CreateJobRequest = serde_json::from_value(json!({
        "kind": "test",
        "context": {"project_id": "p1", "repo": "acme/billing"}
    }))
    .expect("request with context parses");
    let context = with.context.expect("context");
    assert_eq!(context.project_id.as_deref(), Some("p1"));
    assert_eq!(context.repo.as_deref(), Some("acme/billing"));

    // Unknown keys inside context are rejected by deserialization (400 at the route).
    assert!(
        serde_json::from_value::<CreateJobRequest>(json!({
            "kind": "test",
            "context": {"bogus": "x"}
        }))
        .is_err()
    );
}

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL").expect(
            "TEST_DATABASE_URL must point at a real Postgres: jobs context tests never skip",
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
        let schema = format!("jobs_context_{}_{nanos}_{seq}", std::process::id());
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
                .expect("request"),
        )
        .await
        .expect("response")
}

async fn get_json(state: &AppState, tenant: &str, path: &str) -> (StatusCode, Value) {
    let resp = app(state.clone())
        .oneshot(
            Request::get(path)
                .header("x-tenant-id", tenant)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let status = resp.status();
    (status, body_json(resp).await)
}

fn single_field(key: &str, value: Value) -> Value {
    Value::Object(serde_json::Map::from_iter([(key.to_owned(), value)]))
}

fn job_body(context: Option<Value>) -> Value {
    let mut body = json!({
        "kind": "test",
        "input": {"source": {"kind": "inline", "files": [{"path": "Cargo.toml", "text": "x"}]}}
    });
    if let Some(context) = context {
        body["context"] = context;
    }
    body
}

async fn create_job_ok(state: &AppState, tenant: &str, context: Option<Value>) -> Value {
    let resp = post_json(state, tenant, "/api/jobs", job_body(context)).await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    body
}

#[tokio::test]
async fn context_round_trips_through_submit_detail_status_and_list() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let context = json!({
        "project_id": "proj-1",
        "project_name": "Billing",
        "repo": "acme/billing",
        "action_id": "test.run",
        "workspace_id": "00000000-0000-4000-8000-000000000001"
    });

    let created = create_job_ok(&state, TENANT, Some(context.clone())).await;
    assert_eq!(created["context"], context, "{created}");
    let id = created["id"].as_str().expect("id").to_owned();

    let (status, detail) = get_json(&state, TENANT, &format!("/api/jobs/{id}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["id"], id);
    assert_eq!(detail["context"], context, "{detail}");

    let resp = post_json(&state, TENANT, "/api/jobs/status", json!({ "id": id })).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let status_body = body_json(resp).await;
    assert_eq!(status_body["context"], context, "{status_body}");

    let resp = post_json(
        &state,
        TENANT,
        "/api/jobs/list",
        json!({ "project_id": "proj-1" }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let listed = body_json(resp).await;
    let jobs = listed["jobs"].as_array().expect("jobs");
    assert_eq!(jobs.len(), 1, "{listed}");
    assert_eq!(jobs[0]["id"], id);
    assert_eq!(jobs[0]["context"], context, "{listed}");

    let stored: Value = sqlx::query_scalar("SELECT context FROM jobs WHERE id = $1::uuid")
        .bind(&id)
        .fetch_one(&db.pool)
        .await
        .expect("stored context");
    assert_eq!(stored, context);

    db.finish().await;
}

#[tokio::test]
async fn job_without_context_keeps_existing_response_shape() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);

    let created = create_job_ok(&state, TENANT, None).await;
    assert!(
        created.get("context").is_none(),
        "context must be omitted when absent: {created}"
    );
    let id = created["id"].as_str().expect("id").to_owned();
    let stored: Value = sqlx::query_scalar("SELECT context FROM jobs WHERE id = $1::uuid")
        .bind(&id)
        .fetch_one(&db.pool)
        .await
        .expect("stored context");
    assert_eq!(stored, json!({}));

    let (status, detail) = get_json(&state, TENANT, &format!("/api/jobs/{id}")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(detail.get("context").is_none(), "{detail}");

    let resp = post_json(&state, TENANT, "/api/jobs/status", json!({ "id": id })).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_json(resp).await.get("context").is_none());

    // An explicitly empty context object is the same as no context.
    let empty_created = create_job_ok(&state, TENANT, Some(json!({}))).await;
    assert!(empty_created.get("context").is_none(), "{empty_created}");

    // The store's original entry point still creates context-free jobs.
    let direct = store::create_job(
        &db.pool,
        TENANT,
        JobKind::Lint,
        None,
        &json!({"source": {"kind": "inline", "files": [{"path": "a.txt", "text": "x"}]}}),
        None,
        900,
        "hash",
    )
    .await
    .expect("direct store create");
    assert_eq!(direct.context, None);

    let resp = post_json(&state, TENANT, "/api/jobs/list", json!({})).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let listed = body_json(resp).await;
    let jobs = listed["jobs"].as_array().expect("jobs");
    assert_eq!(jobs.len(), 3, "{listed}");
    for job in jobs {
        assert!(job.get("context").is_none(), "unexpected context: {job}");
    }

    db.finish().await;
}

#[tokio::test]
async fn context_persists_across_worker_status_updates() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let context = json!({"project_id": "proj-2", "action_id": "lint.run"});

    let created = create_job_ok(&state, TENANT, Some(context.clone())).await;
    let id = created["id"].as_str().expect("id").to_owned();
    assert_eq!(created["status"], "queued");

    let claim = store::claim_job(&db.pool, "jobs-context-worker", 60)
        .await
        .expect("claim")
        .expect("one queued job");
    assert_eq!(claim.id, id);
    assert!(
        store::complete_job(
            &db.pool,
            &claim.lease_owner,
            &id,
            &json!({"status": "succeeded"})
        )
        .await
        .expect("complete")
    );

    let (status, detail) = get_json(&state, TENANT, &format!("/api/jobs/{id}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["status"], "succeeded", "{detail}");
    assert_eq!(detail["context"], context, "{detail}");
    let fetched = store::get_job(&db.pool, TENANT, &id).await.expect("get");
    assert_eq!(
        fetched.context,
        Some(JobContext {
            project_id: Some("proj-2".to_owned()),
            action_id: Some("lint.run".to_owned()),
            ..JobContext::default()
        })
    );

    // The failure path preserves context too.
    let second = create_job_ok(&state, TENANT, Some(context.clone())).await;
    let second_id = second["id"].as_str().expect("id").to_owned();
    let claim = store::claim_job(&db.pool, "jobs-context-worker", 60)
        .await
        .expect("claim")
        .expect("second queued job");
    assert_eq!(claim.id, second_id);
    let failed = store::fail_job(
        &db.pool,
        &claim.lease_owner,
        &second_id,
        &JobError {
            code: "runner_error".to_owned(),
            message: "boom".to_owned(),
            details: None,
            retryable: false,
        },
    )
    .await
    .expect("fail");
    assert!(failed);
    let (status, detail) = get_json(&state, TENANT, &format!("/api/jobs/{second_id}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["status"], "failed", "{detail}");
    assert_eq!(detail["context"], context, "{detail}");

    db.finish().await;
}

#[tokio::test]
async fn list_filters_by_project_id_and_action_id() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);

    let a = create_job_ok(
        &state,
        TENANT,
        Some(json!({"project_id": "p1", "action_id": "a1", "project_name": "Alpha"})),
    )
    .await;
    let b = create_job_ok(
        &state,
        TENANT,
        Some(json!({"project_id": "p1", "action_id": "a2"})),
    )
    .await;
    let c = create_job_ok(
        &state,
        TENANT,
        Some(json!({"project_id": "p2", "action_id": "a1"})),
    )
    .await;
    let d = create_job_ok(&state, TENANT, None).await;
    // Another tenant's job with the same project id must never leak into our filtered list.
    create_job_ok(
        &state,
        OTHER_TENANT,
        Some(json!({"project_id": "p1", "action_id": "a1"})),
    )
    .await;

    let id = |job: &Value| job["id"].as_str().expect("id").to_owned();
    let (a, b, c, d) = (id(&a), id(&b), id(&c), id(&d));

    let list = |filters: Value| {
        let state = state.clone();
        async move {
            let resp = post_json(&state, TENANT, "/api/jobs/list", filters).await;
            assert_eq!(resp.status(), StatusCode::OK);
            body_json(resp).await
        }
    };

    let all = list(json!({})).await;
    let jobs = all["jobs"].as_array().expect("jobs");
    assert_eq!(jobs.len(), 4, "{all}");
    assert!(
        jobs.iter()
            .any(|job| job["id"] == d && job.get("context").is_none()),
        "the context-free job is listed without context: {all}"
    );

    let by_project = list(json!({"project_id": "p1"})).await;
    let jobs = by_project["jobs"].as_array().expect("jobs");
    assert_eq!(jobs.len(), 2, "{by_project}");
    for job in jobs {
        assert_eq!(job["context"]["project_id"], "p1", "{job}");
    }
    assert!(jobs.iter().any(|job| job["id"] == a), "{by_project}");
    assert!(jobs.iter().any(|job| job["id"] == b), "{by_project}");

    let by_action = list(json!({"action_id": "a1"})).await;
    let jobs = by_action["jobs"].as_array().expect("jobs");
    assert_eq!(jobs.len(), 2, "{by_action}");
    assert!(jobs.iter().any(|job| job["id"] == a), "{by_action}");
    assert!(jobs.iter().any(|job| job["id"] == c), "{by_action}");

    let by_both = list(json!({"project_id": "p1", "action_id": "a1"})).await;
    let jobs = by_both["jobs"].as_array().expect("jobs");
    assert_eq!(jobs.len(), 1, "{by_both}");
    assert_eq!(jobs[0]["id"], a);
    assert_eq!(jobs[0]["context"]["project_name"], "Alpha");

    let none = list(json!({"project_id": "missing"})).await;
    assert_eq!(none["jobs"].as_array().expect("jobs").len(), 0, "{none}");
    assert!(none.get("next").is_none(), "{none}");

    // Combined with the existing status filter.
    let queued = list(json!({"project_id": "p1", "status": "queued"})).await;
    assert_eq!(
        queued["jobs"].as_array().expect("jobs").len(),
        2,
        "{queued}"
    );

    let other_resp = post_json(
        &state,
        OTHER_TENANT,
        "/api/jobs/list",
        json!({"project_id": "p1"}),
    )
    .await;
    let other = body_json(other_resp).await;
    assert_eq!(other["jobs"].as_array().expect("jobs").len(), 1, "{other}");

    db.finish().await;
}

#[tokio::test]
async fn invalid_or_oversized_context_is_rejected_400() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let over = "a".repeat(MAX_JOB_CONTEXT_FIELD_CHARS + 1);

    for field in CONTEXT_FIELDS {
        let resp = post_json(
            &state,
            TENANT,
            "/api/jobs",
            job_body(Some(single_field(field, json!(over)))),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{field}");
        let body = body_json(resp).await;
        assert_eq!(
            body["error"]["code"], "invalid_job_input",
            "{field}: {body}"
        );
        assert_eq!(body["error"]["retryable"], false, "{field}: {body}");
        assert!(
            body["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains(&format!("context.{field}"))),
            "{field}: {body}"
        );
    }

    for field in CONTEXT_FIELDS {
        let resp = post_json(
            &state,
            TENANT,
            "/api/jobs",
            job_body(Some(single_field(field, json!("bad\nvalue")))),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{field}");
        let body = body_json(resp).await;
        assert_eq!(
            body["error"]["code"], "invalid_job_input",
            "{field}: {body}"
        );
        assert!(
            body["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("control")),
            "{field}: {body}"
        );
    }

    for context in [
        json!({"project_id": "p1", "bogus": "x"}),
        json!("not-an-object"),
        json!({"project_id": 7}),
    ] {
        let resp = post_json(&state, TENANT, "/api/jobs", job_body(Some(context.clone()))).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{context}");
        let body = body_json(resp).await;
        assert_eq!(
            body["error"]["code"], "invalid_job_input",
            "{context}: {body}"
        );
    }

    // No rejected request created a job row.
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs WHERE tenant_id = $1")
        .bind(TENANT)
        .fetch_one(&db.pool)
        .await
        .expect("count jobs");
    assert_eq!(count, 0, "invalid context must not create a job");

    // List filters share the same bounds.
    for (filter, value) in [
        ("project_id", over.clone()),
        ("action_id", "bad\u{0001}value".to_owned()),
    ] {
        let resp = post_json(
            &state,
            TENANT,
            "/api/jobs/list",
            single_field(filter, json!(value)),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{filter}");
        let body = body_json(resp).await;
        assert_eq!(
            body["error"]["code"], "invalid_job_input",
            "{filter}: {body}"
        );
    }

    db.finish().await;
}

#[tokio::test]
async fn context_is_display_metadata_only_and_cannot_widen_tenant_access() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);

    // A context workspace_id that does not exist as a workspace is accepted: context is not a
    // resource reference or an authorization grant.
    let created = create_job_ok(
        &state,
        TENANT,
        Some(json!({
            "project_id": "p1",
            "workspace_id": "00000000-0000-4000-8000-000000000999"
        })),
    )
    .await;
    let id = created["id"].as_str().expect("id").to_owned();

    // Another tenant still sees nothing: detail/status are 404 and list is empty.
    let (status, body) = get_json(&state, OTHER_TENANT, &format!("/api/jobs/{id}")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let resp = post_json(
        &state,
        OTHER_TENANT,
        "/api/jobs/status",
        json!({ "id": id }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let resp = post_json(
        &state,
        OTHER_TENANT,
        "/api/jobs/list",
        json!({"project_id": "p1"}),
    )
    .await;
    let listed = body_json(resp).await;
    assert_eq!(
        listed["jobs"].as_array().expect("jobs").len(),
        0,
        "{listed}"
    );

    db.finish().await;
}
