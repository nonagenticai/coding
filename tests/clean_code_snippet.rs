//! Acceptance tests for U1 (context-aware snippet validation): `path` and `mode` on
//! `/api/validation/snippet` and `/api/validation/snippets`, language inference, relative import
//! resolution against the workspace tree, contract id `coding.snippet_check/1`, invalid-path and
//! file-mode refusals, per-item batch context and the existing size caps.
//!
//! Workspace-backed scenarios use a schema-isolated real Postgres (`TEST_DATABASE_URL` is
//! REQUIRED and fails closed, like `tests/http_workspaces.rs`). Path-less and refusal scenarios
//! use an unreachable lazy pool, proving no workspace is read.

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

use coding::{AppState, app, db};

const TENANT: &str = "clean-code-snippet-test";

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must point at a real Postgres 19: snippet tests never skip");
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
        let schema = format!("snippet_{}_{nanos}_{seq}", std::process::id());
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
    }
}

/// A state whose pool cannot connect: any workspace read fails, so a 200 proves none was tried.
fn unreachable_state() -> AppState {
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
        .expect("lazy pool");
    state_for(&pool)
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    serde_json::from_slice(&bytes).expect("json body")
}

async fn post_json(state: &AppState, path: &str, body: Value) -> axum::response::Response {
    app(state.clone())
        .oneshot(
            Request::post(path)
                .header("content-type", "application/json")
                .header("x-tenant-id", TENANT)
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response")
}

async fn create_workspace_with(state: &AppState, files: &[(&str, &str)]) -> String {
    let resp = post_json(state, "/api/workspaces", json!({"from": {"kind": "empty"}})).await;
    let status = resp.status();
    let created = body_json(resp).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().expect("workspace id").to_owned();
    let ops: Vec<Value> = files
        .iter()
        .map(|(path, text)| json!({"op": "write", "path": path, "text": text}))
        .collect();
    let resp = post_json(
        state,
        "/api/workspaces/apply",
        json!({"id": id, "ops": ops}),
    )
    .await;
    let status = resp.status();
    let applied = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    id
}

#[tokio::test]
async fn snippet_path_resolves_relative_import() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_workspace_with(
        &state,
        &[
            ("app/__init__.py", ""),
            ("app/domain/__init__.py", ""),
            ("app/domain/booking.py", "def reserve():\n    return True\n"),
        ],
    )
    .await;

    let resp = post_json(
        &state,
        "/api/validation/snippet",
        json!({
            "id": id,
            "path": "app/domain/service.py",
            "language": "python",
            "code": "from .booking import reserve\n",
        }),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["schema"], "coding.snippet_check/1");
    assert_eq!(body["file"], "app/domain/service.py");
    assert_eq!(body["language"], "python");
    let imports = body["imports"].as_array().expect("imports array");
    let booking = imports
        .iter()
        .find(|check| check["module"] == ".booking")
        .expect("relative booking import");
    assert_ne!(booking["status"], "unverifiable", "{booking}");
    assert_eq!(booking["status"], "repo", "{booking}");
    assert_eq!(booking["symbol_status"], "found", "{booking}");
    assert_eq!(body["verdict"], "valid");
    assert!(body.get("unresolved_imports").is_none(), "{body}");
    db.finish().await;
}

#[tokio::test]
async fn snippet_language_inferred_from_path() {
    let state = unreachable_state();
    let valid = post_json(
        &state,
        "/api/validation/snippet",
        json!({
            "path": "app/domain/service.py",
            "code": "def ok():\n    return 1\n",
        }),
    )
    .await;
    let status = valid.status();
    let body = body_json(valid).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["language"], "python");
    assert_eq!(body["parsed"], true);
    assert_eq!(body["valid"], true);
    assert_eq!(body["status"], "valid");
    let checks = body["checks"].as_array().expect("checks array");
    let syntax = checks
        .iter()
        .find(|check| check["id"] == "syntax")
        .expect("syntax check");
    assert_eq!(syntax["status"], "computed");

    let broken = post_json(
        &state,
        "/api/validation/snippet",
        json!({
            "path": "app/domain/service.py",
            "code": "def broken(:\n    pass\n",
        }),
    )
    .await;
    let status = broken.status();
    let body = body_json(broken).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["language"], "python");
    assert_eq!(body["valid"], false);
    assert_eq!(body["status"], "parse_error");
}

#[tokio::test]
async fn snippet_without_path_keeps_contract() {
    let state = unreachable_state();
    let code = "def add(a, b):\n    return a + b\n";
    let resp = post_json(
        &state,
        "/api/validation/snippet",
        json!({"language": "python", "code": code}),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["schema"], "coding.snippet_check/1");
    assert_eq!(
        body["schema"],
        coding::intelligence::validation::SNIPPET_SCHEMA
    );
    assert_eq!(body["parsed"], true);
    assert_eq!(body["valid"], true);
    assert_eq!(body["status"], "valid");
    assert_eq!(body["language"], "python");
    assert_eq!(body["start_line"], 1);
    assert_eq!(body["end_line"], 2);
    assert_eq!(
        body["bytes_checked"],
        u64::try_from(code.len()).expect("length fits u64")
    );
    assert_eq!(body["issues"], json!([]));
    assert_eq!(body["issues_truncated"], false);
    assert_eq!(body["truncated"], false);
    assert!(body.get("file").is_none(), "{body}");
    assert!(
        body["checks"]
            .as_array()
            .is_some_and(|checks| !checks.is_empty()),
        "{body}"
    );
    assert!(body["verdict"].is_string(), "{body}");
}

#[tokio::test]
async fn snippet_invalid_path_is_rejected() {
    let state = unreachable_state();
    for path in ["../etc/passwd", "/etc/passwd"] {
        let resp = post_json(
            &state,
            "/api/validation/snippet",
            json!({
                "id": "missing-workspace",
                "language": "python",
                "path": path,
                "code": "x = 1\n",
            }),
        )
        .await;
        let status = resp.status();
        let body = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        assert_eq!(body["error"]["code"], "path_invalid", "{body}");
        let message = body["error"]["message"].as_str().expect("error message");
        assert!(message.contains(path), "{path}: {message}");
    }
}

#[tokio::test]
async fn snippet_file_mode_requires_path_and_id() {
    let state = unreachable_state();
    let no_path = post_json(
        &state,
        "/api/validation/snippet",
        json!({
            "id": "ws-1",
            "mode": "file",
            "language": "python",
            "code": "x = 1\n",
        }),
    )
    .await;
    let status = no_path.status();
    let body = body_json(no_path).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("path")),
        "{body}"
    );

    let no_id = post_json(
        &state,
        "/api/validation/snippet",
        json!({
            "path": "app/domain/service.py",
            "mode": "file",
            "language": "python",
            "code": "x = 1\n",
        }),
    )
    .await;
    let status = no_id.status();
    let body = body_json(no_id).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("id")),
        "{body}"
    );
}

#[tokio::test]
async fn snippet_batch_items_use_their_own_path() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_workspace_with(
        &state,
        &[
            ("app/__init__.py", ""),
            ("app/domain/__init__.py", ""),
            ("app/domain/booking.py", "def reserve():\n    return True\n"),
        ],
    )
    .await;

    let resp = post_json(
        &state,
        "/api/validation/snippets",
        json!({
            "id": id,
            "snippets": [
                {
                    "name": "python",
                    "path": "app/domain/service.py",
                    "code": "from .booking import reserve\n",
                },
                {
                    "name": "rust",
                    "path": "src/lib.rs",
                    "code": "pub fn ok() -> i32 { 1 }\n",
                },
            ],
        }),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["schema"], "coding.snippet_check_batch/1");
    let results = body["results"].as_array().expect("results array");
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["name"], "python");
    assert_eq!(results[0]["report"]["language"], "python");
    let imports = results[0]["report"]["imports"]
        .as_array()
        .expect("python imports");
    let booking = imports
        .iter()
        .find(|check| check["module"] == ".booking")
        .expect("relative booking import");
    assert_eq!(booking["status"], "repo", "{booking}");
    assert_eq!(booking["symbol_status"], "found", "{booking}");
    assert_eq!(results[1]["name"], "rust");
    assert_eq!(results[1]["report"]["language"], "rust");
    assert_eq!(results[1]["report"]["valid"], true);
    assert_eq!(results[1]["report"]["status"], "valid");
    db.finish().await;
}

#[tokio::test]
async fn snippet_caps_are_enforced() {
    let state = unreachable_state();

    let oversized = "x = 1\n".repeat(44_000);
    assert!(oversized.len() > coding::intelligence::validation::MAX_SNIPPET_BYTES);
    let resp = post_json(
        &state,
        "/api/validation/snippet",
        json!({"language": "python", "code": oversized}),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let message = body["error"]["message"].as_str().expect("error message");
    assert!(
        message.contains("cap") && message.contains("262144"),
        "{message}"
    );

    let too_many: Vec<Value> = (0..=coding::intelligence::validation::MAX_SNIPPETS)
        .map(|_| json!({"language": "python", "code": "x = 1\n"}))
        .collect();
    let resp = post_json(
        &state,
        "/api/validation/snippets",
        json!({"snippets": too_many}),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let message = body["error"]["message"].as_str().expect("error message");
    assert!(
        message.contains("cap") && message.contains("32"),
        "{message}"
    );

    let heavy = "x = 1\n".repeat(3400);
    let too_big: Vec<Value> = (0..coding::intelligence::validation::MAX_SNIPPETS)
        .map(|_| json!({"language": "python", "code": heavy.clone()}))
        .collect();
    let resp = post_json(
        &state,
        "/api/validation/snippets",
        json!({"snippets": too_big}),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let message = body["error"]["message"].as_str().expect("error message");
    assert!(
        message.contains("cap") && message.contains("524288"),
        "{message}"
    );
}
