//! Session lifecycle HTTP test with a local Kubernetes API stub and a real Postgres.
//!
//! One sequential test owns the process environment (`SANDBOX_API_URL` etc.) because the session
//! runtime reads its cluster configuration from the same environment as the worker sandbox.
//! `TEST_DATABASE_URL` is required.

#![allow(clippy::too_many_lines)] // reason: one end-to-end lifecycle scenario reads as a linear flow.

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use tower::ServiceExt;

use coding::workspace::Tree;
use coding::workspace_store::{self, NewWorkspaceBase};
use coding::{AppState, app, db};

const TENANT: &str = "sessions-lifecycle";
const OTHER_TENANT: &str = "sessions-other";
const IMAGE: &str = "example.com/coding/runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must point at a real Postgres: lifecycle tests never skip");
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
        let schema = format!("sessions_life_{}_{nanos}_{seq}", std::process::id());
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

#[derive(Clone, Default)]
struct KubeStub {
    inner: Arc<Mutex<StubState>>,
}

#[derive(Default)]
struct StubState {
    phase: String,
    pods: HashMap<String, Value>,
    deletes: Vec<String>,
}

impl KubeStub {
    fn set_phase(&self, phase: &str) {
        self.inner.lock().expect("stub lock").phase = phase.to_owned();
    }
    fn deletes(&self) -> Vec<String> {
        self.inner.lock().expect("stub lock").deletes.clone()
    }
}

async fn create_pod(State(stub): State<KubeStub>, Json(manifest): Json<Value>) -> Response {
    let mut inner = stub.inner.lock().expect("stub lock");
    let name = manifest["metadata"]["name"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let phase = if inner.phase.is_empty() {
        "Running".to_owned()
    } else {
        inner.phase.clone()
    };
    let mut pod = manifest;
    pod["status"] = json!({"phase": phase});
    inner.pods.insert(name.clone(), pod);
    (
        StatusCode::CREATED,
        Json(json!({"metadata": {"name": name}})),
    )
        .into_response()
}

async fn get_pod(
    State(stub): State<KubeStub>,
    Path((_ns, name)): Path<(String, String)>,
) -> Response {
    let inner = stub.inner.lock().expect("stub lock");
    match inner.pods.get(&name) {
        Some(pod) => {
            let phase = if inner.phase.is_empty() {
                "Running"
            } else {
                inner.phase.as_str()
            };
            let mut current = pod.clone();
            current["status"] = json!({"phase": phase});
            (StatusCode::OK, Json(current)).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn delete_pod(
    State(stub): State<KubeStub>,
    Path((_ns, name)): Path<(String, String)>,
) -> Response {
    let mut inner = stub.inner.lock().expect("stub lock");
    if inner.pods.remove(&name).is_some() {
        inner.deletes.push(name);
        (StatusCode::OK, Json(json!({}))).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn spawn_stub() -> (KubeStub, String) {
    let stub = KubeStub::default();
    let app = Router::new()
        .route("/api/v1/namespaces/{ns}/pods", post(create_pod))
        .route(
            "/api/v1/namespaces/{ns}/pods/{name}",
            get(get_pod).delete(delete_pod),
        )
        .with_state(stub.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (stub, format!("http://{addr}"))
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

/// Poll `session.status` until the detached open completes (or fails), returning the open view.
async fn wait_open(state: &AppState, tenant: &str, id: &str) -> Value {
    for _ in 0..500 {
        let resp = post_json(state, tenant, "/api/sessions/status", json!({"id": id})).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_json(resp).await;
        match body["status"].as_str() {
            Some("open") => return body,
            Some("opening") => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
            other => panic!("session did not open: status {other:?}"),
        }
    }
    panic!("session did not open in time");
}

#[tokio::test]
async fn open_status_sync_close_and_reap_against_a_kube_stub() {
    // Own the process environment for this single test binary.
    // reason: the session runtime reads the same environment as the worker sandbox.
    unsafe {
        std::env::set_var("CODING_RUNS_NAMESPACE", "coding-runs");
        std::env::set_var("CODING_RUNNER_IMAGE", IMAGE);
        std::env::set_var("CODING_RUNS_PULL_SECRET", "none");
        std::env::set_var("SANDBOX_TOKEN", "test-token");
        std::env::remove_var("SANDBOX_CA_PATH");
    }
    let (stub, api_url) = spawn_stub().await;
    // reason: the session runtime reads SANDBOX_API_URL from the process environment.
    unsafe {
        std::env::set_var("SANDBOX_API_URL", &api_url);
    }

    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let meta = workspace_store::create(
        &db.pool,
        TENANT,
        Some("session-life"),
        NewWorkspaceBase {
            kind: "empty",
            repo: None,
            git_ref: None,
            commit: None,
        },
        &Tree::new(),
    )
    .await
    .expect("workspace");
    let workspace_id = meta.id.clone();
    let revision = meta.revision;

    // Open: an oversized TTL is clamped to 3600 and reported. The response is the row in
    // `opening` state; the detached completion task marks it open.
    let opened = post_json(
        &state,
        TENANT,
        "/api/sessions/open",
        json!({
            "workspace_id": workspace_id,
            "opt_in": true,
            "ttl_seconds": 99999,
            "created_by": "agent-1"
        }),
    )
    .await;
    assert_eq!(opened.status(), StatusCode::CREATED);
    let opening_body = body_json(opened).await;
    let session_id = opening_body["id"].as_str().expect("session id").to_owned();
    assert_eq!(opening_body["status"], "opening");
    assert_eq!(opening_body["ttl_seconds"], 3600);
    assert_eq!(opening_body["ttl_clamped"], true);
    assert_eq!(opening_body["workspace_id"], workspace_id);
    assert_eq!(opening_body["revision"], revision);
    assert_eq!(opening_body["created_by"], "agent-1");
    assert_eq!(opening_body["remaining_ttl_seconds"], 3600);
    assert!(
        opening_body["pod_name"]
            .as_str()
            .unwrap()
            .starts_with("coding-session-")
    );

    let open_body = wait_open(&state, TENANT, &session_id).await;
    assert_eq!(open_body["status"], "open");
    assert_eq!(open_body["expired"], false);
    assert_eq!(open_body["ttl_seconds"], 3600);
    assert_eq!(open_body["pod_phase"], "running");
    assert_eq!(open_body["workspace_id"], workspace_id);
    assert_eq!(open_body["revision"], revision);
    assert_eq!(open_body["synced_revision"], revision);
    assert_eq!(open_body["created_by"], "agent-1");
    assert!(open_body["remaining_ttl_seconds"].as_i64().unwrap() > 3500);
    assert!(
        open_body["pod_name"]
            .as_str()
            .unwrap()
            .starts_with("coding-session-")
    );

    // Pod status reflects the stub phase and never fabricates running.
    stub.set_phase("Pending");
    let pending = post_json(
        &state,
        TENANT,
        "/api/sessions/status",
        json!({"id": session_id}),
    )
    .await;
    assert_eq!(pending.status(), StatusCode::OK);
    assert_eq!(body_json(pending).await["pod_phase"], "pending");
    stub.set_phase("Running");

    // Foreign tenant sees 404.
    let foreign = post_json(
        &state,
        OTHER_TENANT,
        "/api/sessions/status",
        json!({"id": session_id}),
    )
    .await;
    assert_eq!(foreign.status(), StatusCode::NOT_FOUND);

    // Sync applies edits to the workspace as a new revision with no hidden overwrite.
    let sync = post_json(
        &state,
        TENANT,
        "/api/sessions/sync",
        json!({
            "id": session_id,
            "expected_revision": revision,
            "changes": [{"op": "write", "path": "notes.txt", "text": "hello from session\n"}]
        }),
    )
    .await;
    assert_eq!(sync.status(), StatusCode::OK);
    let sync_body = body_json(sync).await;
    assert_eq!(sync_body["changed"], true);
    assert_eq!(sync_body["revision"], revision + 1);
    assert_eq!(sync_body["changed_files"], json!(["notes.txt"]));
    let after_sync = post_json(
        &state,
        TENANT,
        "/api/sessions/status",
        json!({"id": session_id}),
    )
    .await;
    assert_eq!(body_json(after_sync).await["synced_revision"], revision + 1);

    let stale_sync = post_json(
        &state,
        TENANT,
        "/api/sessions/sync",
        json!({
            "id": session_id,
            "expected_revision": revision,
            "changes": [{"op": "write", "path": "notes.txt", "text": "stale overwrite\n"}]
        }),
    )
    .await;
    assert_eq!(stale_sync.status(), StatusCode::CONFLICT);
    assert_eq!(
        body_json(stale_sync).await["error"]["code"],
        "revision_conflict"
    );

    // Close deletes the Pod and verifies absence.
    let pod_name = open_body["pod_name"].as_str().unwrap().to_owned();
    let close = post_json(
        &state,
        TENANT,
        "/api/sessions/close",
        json!({"id": session_id}),
    )
    .await;
    assert_eq!(close.status(), StatusCode::OK);
    let close_body = body_json(close).await;
    assert_eq!(close_body["closed"], true);
    assert_eq!(close_body["deleted"], true);
    assert_eq!(close_body["verified_absent"], true);
    assert_eq!(close_body["status"], "closed");
    assert!(stub.deletes().contains(&pod_name), "{:?}", stub.deletes());

    let after_close = post_json(
        &state,
        TENANT,
        "/api/sessions/status",
        json!({"id": session_id}),
    )
    .await;
    assert_eq!(after_close.status(), StatusCode::OK);
    let after_close_body = body_json(after_close).await;
    assert_eq!(after_close_body["status"], "closed");
    assert_eq!(after_close_body["pod_phase"], "gone");
    assert_eq!(after_close_body["teardown_verified"], true);

    // Close is idempotent.
    let close_again = post_json(
        &state,
        TENANT,
        "/api/sessions/close",
        json!({"id": session_id}),
    )
    .await;
    assert_eq!(close_again.status(), StatusCode::OK);
    assert_eq!(body_json(close_again).await["verified_absent"], true);

    // Exec on a closed session is refused.
    let exec_closed = post_json(
        &state,
        TENANT,
        "/api/sessions/exec",
        json!({"id": session_id, "argv": ["cargo", "test"]}),
    )
    .await;
    assert_eq!(exec_closed.status(), StatusCode::CONFLICT);
    assert_eq!(
        body_json(exec_closed).await["error"]["code"],
        "session_closed"
    );

    // Stale revision pin refuses a new session.
    let stale_open = post_json(
        &state,
        TENANT,
        "/api/sessions/open",
        json!({
            "workspace_id": workspace_id,
            "opt_in": true,
            "revision": revision
        }),
    )
    .await;
    assert_eq!(stale_open.status(), StatusCode::CONFLICT);

    // Expired session is reported expired and reaped with verified absence. This opens on a
    // fresh empty workspace so the open path needs no materialisation exec (the REST-only stub
    // has no WebSocket exec endpoint).
    let expiry_meta = workspace_store::create(
        &db.pool,
        TENANT,
        Some("session-expiry"),
        NewWorkspaceBase {
            kind: "empty",
            repo: None,
            git_ref: None,
            commit: None,
        },
        &Tree::new(),
    )
    .await
    .expect("expiry workspace");
    let second = post_json(
        &state,
        TENANT,
        "/api/sessions/open",
        json!({"workspace_id": expiry_meta.id, "opt_in": true, "ttl_seconds": 60}),
    )
    .await;
    let second_status = second.status();
    let second_body = body_json(second).await;
    assert_eq!(second_status, StatusCode::CREATED, "{second_body}");
    let second_id = second_body["id"].as_str().unwrap().to_owned();
    let second_pod = second_body["pod_name"].as_str().unwrap().to_owned();
    assert_eq!(second_body["status"], "opening");
    wait_open(&state, TENANT, &second_id).await;
    sqlx::query("UPDATE workspace_sessions SET expires_at = now() - interval '2 seconds' WHERE id = $1::uuid")
        .bind(&second_id)
        .execute(&db.pool)
        .await
        .expect("expire session");

    let foreign_reap = post_json(&state, OTHER_TENANT, "/api/sessions/reap", json!({})).await;
    assert_eq!(foreign_reap.status(), StatusCode::OK);
    assert_eq!(body_json(foreign_reap).await["reaped"], 0);

    let reap = post_json(&state, TENANT, "/api/sessions/reap", json!({})).await;
    assert_eq!(reap.status(), StatusCode::OK);
    let reap_body = body_json(reap).await;
    assert_eq!(reap_body["reaped"], 1);
    assert_eq!(reap_body["verified_absent"], 1);
    assert_eq!(reap_body["failed"], 0);
    assert_eq!(reap_body["sessions"][0]["id"], second_id);
    assert_eq!(reap_body["sessions"][0]["status"], "expired");
    assert_eq!(reap_body["sessions"][0]["verified_absent"], true);
    assert!(stub.deletes().contains(&second_pod));

    let expired_status = post_json(
        &state,
        TENANT,
        "/api/sessions/status",
        json!({"id": second_id}),
    )
    .await;
    assert_eq!(expired_status.status(), StatusCode::OK);
    let expired_body = body_json(expired_status).await;
    assert_eq!(expired_body["status"], "expired");
    assert_eq!(expired_body["expired"], true);
    assert_eq!(expired_body["remaining_ttl_seconds"], 0);
    assert_eq!(expired_body["pod_phase"], "gone");

    let reap_again = post_json(&state, TENANT, "/api/sessions/reap", json!({})).await;
    assert_eq!(body_json(reap_again).await["reaped"], 0);

    let exec_expired = post_json(
        &state,
        TENANT,
        "/api/sessions/exec",
        json!({"id": second_id, "argv": ["cargo", "test"]}),
    )
    .await;
    assert_eq!(exec_expired.status(), StatusCode::GONE);
    assert_eq!(
        body_json(exec_expired).await["error"]["code"],
        "session_expired"
    );

    db.finish().await;
}
