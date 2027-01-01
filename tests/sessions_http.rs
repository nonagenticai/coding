//! Session HTTP validation and tenant-scoped error tests against a real Postgres
//! (schema-isolated per test). `TEST_DATABASE_URL` is required.

#![allow(clippy::too_many_lines, clippy::similar_names)] // reason: end-to-end HTTP scenario tests read as linear flows.

use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use tower::ServiceExt;

use coding::workspace::Tree;
use coding::workspace_store::{self, NewWorkspaceBase};
use coding::{AppState, app, db};

const TENANT: &str = "sessions-test";
const OTHER_TENANT: &str = "sessions-other";
const MISSING_SESSION: &str = "11111111-1111-4111-8111-111111111111";

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must point at a real Postgres: session tests never skip");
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
        let schema = format!("sessions_{}_{nanos}_{seq}", std::process::id());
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

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    serde_json::from_slice(&bytes).expect("json body")
}

async fn post_json(
    state: &AppState,
    tenant: Option<&str>,
    path: &str,
    body: Value,
) -> axum::response::Response {
    let mut request = Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    if let Some(tenant) = tenant {
        request
            .headers_mut()
            .insert("x-tenant-id", tenant.parse().unwrap());
    }
    app(state.clone()).oneshot(request).await.unwrap()
}

async fn create_empty_workspace(pool: &PgPool, tenant: &str) -> (String, i64) {
    let meta = workspace_store::create(
        pool,
        tenant,
        Some("session-test"),
        NewWorkspaceBase {
            kind: "empty",
            repo: None,
            git_ref: None,
            commit: None,
        },
        &Tree::new(),
    )
    .await
    .expect("create workspace");
    (meta.id, meta.revision)
}

#[tokio::test]
async fn open_requires_opt_in_valid_ttl_and_owned_workspace() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision) = create_empty_workspace(&db.pool, TENANT).await;

    // Missing opt-in.
    let no_opt_in = post_json(
        &state,
        Some(TENANT),
        "/api/sessions/open",
        json!({"workspace_id": workspace_id, "opt_in": false}),
    )
    .await;
    assert_eq!(no_opt_in.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(no_opt_in).await["error"]["code"],
        "session_opt_in_required"
    );

    // Missing tenant header.
    let no_tenant = post_json(
        &state,
        None,
        "/api/sessions/open",
        json!({"workspace_id": workspace_id, "opt_in": true}),
    )
    .await;
    assert_eq!(no_tenant.status(), StatusCode::UNAUTHORIZED);

    // TTL bounds.
    for ttl in [0u32, 29] {
        let bad_ttl = post_json(
            &state,
            Some(TENANT),
            "/api/sessions/open",
            json!({"workspace_id": workspace_id, "opt_in": true, "ttl_seconds": ttl}),
        )
        .await;
        assert_eq!(bad_ttl.status(), StatusCode::BAD_REQUEST, "ttl {ttl}");
        assert_eq!(
            body_json(bad_ttl).await["error"]["code"],
            "session_ttl_invalid"
        );
    }

    // Oversized created_by label.
    let long_label = "x".repeat(200);
    let bad_label = post_json(
        &state,
        Some(TENANT),
        "/api/sessions/open",
        json!({"workspace_id": workspace_id, "opt_in": true, "created_by": long_label}),
    )
    .await;
    assert_eq!(bad_label.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(bad_label).await["error"]["code"],
        "session_invalid"
    );

    // Missing and foreign workspaces both answer 404.
    let missing = post_json(
        &state,
        Some(TENANT),
        "/api/sessions/open",
        json!({"workspace_id": MISSING_SESSION, "opt_in": true}),
    )
    .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    let foreign = post_json(
        &state,
        Some(OTHER_TENANT),
        "/api/sessions/open",
        json!({"workspace_id": workspace_id, "opt_in": true}),
    )
    .await;
    assert_eq!(foreign.status(), StatusCode::NOT_FOUND);
    let foreign_body = body_json(foreign).await;
    assert_eq!(foreign_body["error"]["code"], "workspace_not_found");

    // Stale revision pin refuses before creating a Pod.
    let stale = post_json(
        &state,
        Some(TENANT),
        "/api/sessions/open",
        json!({
            "workspace_id": workspace_id,
            "opt_in": true,
            "revision": revision + 1
        }),
    )
    .await;
    assert_eq!(stale.status(), StatusCode::CONFLICT);
    let stale_body = body_json(stale).await;
    assert_eq!(stale_body["error"]["code"], "revision_conflict");
    assert_eq!(stale_body["error"]["details"]["current_revision"], revision);

    // No session row was created by any refused open.
    let count: (i64,) = sqlx::query_as("SELECT count(*)::bigint FROM workspace_sessions")
        .fetch_one(&db.pool)
        .await
        .expect("count");
    assert_eq!(count.0, 0);

    db.finish().await;
}

#[tokio::test]
async fn session_routes_validate_ids_argv_ports_and_tenancy() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);

    // Malformed ids are 400; missing/foreign ids are 404.
    for (path, body) in [
        ("/api/sessions/status", json!({"id": "not-a-uuid"})),
        ("/api/sessions/close", json!({"id": "not-a-uuid"})),
    ] {
        let response = post_json(&state, Some(TENANT), path, body).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(
            body_json(response).await["error"]["code"],
            "invalid_request"
        );
    }
    let missing = post_json(
        &state,
        Some(TENANT),
        "/api/sessions/status",
        json!({"id": MISSING_SESSION}),
    )
    .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        body_json(missing).await["error"]["code"],
        "session_not_found"
    );

    let missing_close = post_json(
        &state,
        Some(OTHER_TENANT),
        "/api/sessions/close",
        json!({"id": MISSING_SESSION}),
    )
    .await;
    assert_eq!(missing_close.status(), StatusCode::NOT_FOUND);

    // Exec argv is validated against the compiled-in allowlist before any session read.
    let shell = post_json(
        &state,
        Some(TENANT),
        "/api/sessions/exec",
        json!({"id": MISSING_SESSION, "argv": ["sh", "-c", "id"]}),
    )
    .await;
    assert_eq!(shell.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(shell).await["error"]["code"],
        "session_command_refused"
    );

    let escape = post_json(
        &state,
        Some(TENANT),
        "/api/sessions/exec",
        json!({"id": MISSING_SESSION, "argv": ["cargo", "test"], "cwd": "../escape"}),
    )
    .await;
    assert_eq!(escape.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(escape).await["error"]["code"],
        "session_cwd_invalid"
    );

    let bad_timeout = post_json(
        &state,
        Some(TENANT),
        "/api/sessions/exec",
        json!({"id": MISSING_SESSION, "argv": ["cargo", "test"], "timeout_seconds": 999}),
    )
    .await;
    assert_eq!(bad_timeout.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(bad_timeout).await["error"]["code"],
        "session_timeout_invalid"
    );

    // Service start validation: shell refused, privileged/8000 ports refused, bounds enforced.
    let service_shell = post_json(
        &state,
        Some(TENANT),
        "/api/sessions/services/start",
        json!({"id": MISSING_SESSION, "argv": ["sh", "-c", "sleep 9"], "port": 18080}),
    )
    .await;
    assert_eq!(service_shell.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(service_shell).await["error"]["code"],
        "session_command_refused"
    );

    for (port, code) in [
        (80u16, "session_port_invalid"),
        (8000, "session_port_forbidden"),
    ] {
        let response = post_json(
            &state,
            Some(TENANT),
            "/api/sessions/services/start",
            json!({"id": MISSING_SESSION, "argv": ["node", "server.js"], "port": port}),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "port {port}");
        assert_eq!(body_json(response).await["error"]["code"], code);
    }

    let bad_ready = post_json(
        &state,
        Some(TENANT),
        "/api/sessions/services/start",
        json!({
            "id": MISSING_SESSION,
            "argv": ["node", "server.js"],
            "port": 18080,
            "ready_timeout_seconds": 999
        }),
    )
    .await;
    assert_eq!(bad_ready.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(bad_ready).await["error"]["code"],
        "session_timeout_invalid"
    );

    // Probe path validation happens before session lookup.
    let bad_probe_path = post_json(
        &state,
        Some(TENANT),
        "/api/sessions/services/probe",
        json!({"id": MISSING_SESSION, "port": 18080, "path": "no-slash"}),
    )
    .await;
    assert_eq!(bad_probe_path.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(bad_probe_path).await["error"]["code"],
        "session_probe_path_invalid"
    );

    // Stop validates service id.
    let bad_service_id = post_json(
        &state,
        Some(TENANT),
        "/api/sessions/services/stop",
        json!({"id": MISSING_SESSION, "service_id": "bad/id"}),
    )
    .await;
    assert_eq!(bad_service_id.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(bad_service_id).await["error"]["code"],
        "session_service_id_invalid"
    );

    // Sync and list reject malformed ids; reap limit is bounded.
    let sync_bad = post_json(
        &state,
        Some(TENANT),
        "/api/sessions/sync",
        json!({"id": "bad", "changes": []}),
    )
    .await;
    assert_eq!(sync_bad.status(), StatusCode::BAD_REQUEST);
    let list_missing = post_json(
        &state,
        Some(TENANT),
        "/api/sessions/services/list",
        json!({"id": MISSING_SESSION}),
    )
    .await;
    assert_eq!(list_missing.status(), StatusCode::NOT_FOUND);
    let reap_bad = post_json(
        &state,
        Some(TENANT),
        "/api/sessions/reap",
        json!({"limit": 0}),
    )
    .await;
    assert_eq!(reap_bad.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(reap_bad).await["error"]["code"],
        "session_reap_limit_invalid"
    );

    // A clean reap with no due sessions succeeds without touching Kubernetes.
    let reap_empty = post_json(&state, Some(TENANT), "/api/sessions/reap", json!({})).await;
    assert_eq!(reap_empty.status(), StatusCode::OK);
    let reap_body = body_json(reap_empty).await;
    assert_eq!(reap_body["reaped"], 0);
    assert_eq!(reap_body["sessions"], json!([]));

    // Unknown body fields are refused.
    let unknown = post_json(
        &state,
        Some(TENANT),
        "/api/sessions/status",
        json!({"id": MISSING_SESSION, "extra": true}),
    )
    .await;
    assert_eq!(unknown.status(), StatusCode::BAD_REQUEST);

    db.finish().await;
}
