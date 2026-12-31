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
        github_key_root: None,
        admitted_tenants: coding::tenant::AdmittedTenants::Unrestricted,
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

/// Create a workspace from many files, applying at most 200 writes per revision.
async fn create_workspace_with_many(state: &AppState, files: &[(String, String)]) -> String {
    let resp = post_json(state, "/api/workspaces", json!({"from": {"kind": "empty"}})).await;
    let status = resp.status();
    let created = body_json(resp).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().expect("workspace id").to_owned();
    for chunk in files.chunks(200) {
        let ops: Vec<Value> = chunk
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
    }
    id
}

/// @verify=CC-U1-01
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

/// @verify=CC-U1-02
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

/// @verify=CC-U1-03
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

/// @verify=CC-U1-05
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

/// @verify=CC-U1-06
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

/// @verify=CC-U1-07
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

/// @verify=CC-U1-08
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

/// @verify=CC-U2-01
#[tokio::test]
async fn snippet_unresolved_reference_reports_suggestion() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_workspace_with(
        &state,
        &[
            ("app/__init__.py", ""),
            ("app/domain/__init__.py", ""),
            (
                "app/domain/booking.py",
                "def reserve_booking(client_id, slot_id):\n    return client_id\n",
            ),
        ],
    )
    .await;

    let code = "from .booking import reserve_booking\n\ndef handle(client_id, slot_id):\n    return reserve_bookingg(client_id, slot_id)\n";
    let resp = post_json(
        &state,
        "/api/validation/snippet",
        json!({"id": id, "path": "app/domain/service.py", "language": "python", "code": code}),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["verdict"], "issues", "{body}");
    let issues = body["issues"].as_array().expect("issues array");
    let issue = issues
        .iter()
        .find(|issue| {
            issue["rule"] == "unresolved_reference" && issue["name"] == "reserve_bookingg"
        })
        .unwrap_or_else(|| panic!("missing unresolved_reference issue: {body}"));
    assert_eq!(issue["line"], 4, "{issue}");
    assert_eq!(issue["column"], 12, "{issue}");
    assert_eq!(issue["severity"], "warning", "{issue}");
    assert_eq!(issue["reference_kind"], "call", "{issue}");
    assert_eq!(issue["path"], "app/domain/service.py", "{issue}");
    assert_eq!(issue["suggestion"], "reserve_booking", "{issue}");
    let suggestions = issue["suggestions"].as_array().expect("suggestions");
    assert_eq!(
        suggestions.first(),
        Some(&json!("reserve_booking")),
        "{issue}"
    );
    let checks = body["checks"].as_array().expect("checks");
    let references = checks
        .iter()
        .find(|check| check["id"] == "references")
        .expect("references check");
    assert_eq!(references["status"], "computed", "{references}");
    db.finish().await;
}

/// @verify=CC-U2-02
#[tokio::test]
async fn snippet_clean_is_valid() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_workspace_with(
        &state,
        &[
            ("app/__init__.py", ""),
            ("app/domain/__init__.py", ""),
            (
                "app/domain/booking.py",
                "def reserve_booking(client_id, slot_id):\n    return client_id\n",
            ),
        ],
    )
    .await;

    let code = "from .booking import reserve_booking\n\ndef handle(client_id, slot_id):\n    return reserve_booking(client_id, slot_id)\n";
    let resp = post_json(
        &state,
        "/api/validation/snippet",
        json!({"id": id, "path": "app/domain/service.py", "language": "python", "code": code}),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["verdict"], "valid", "{body}");
    assert_eq!(body["issues"], json!([]), "{body}");
    db.finish().await;
}

/// @verify=CC-U2-03
#[tokio::test]
async fn snippet_unverifiable_context_is_not_clean() {
    let state = unreachable_state();
    let rust = post_json(
        &state,
        "/api/validation/snippet",
        json!({
            "language": "rust",
            "path": "src/lib.rs",
            "code": "pub fn ok() -> i32 { 1 }\n",
        }),
    )
    .await;
    let status = rust.status();
    let body = body_json(rust).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_ne!(body["verdict"], "valid", "{body}");
    let checks = body["checks"].as_array().expect("checks");
    let references = checks
        .iter()
        .find(|check| check["id"] == "references")
        .expect("references check");
    assert_eq!(references["status"], "not_computed", "{references}");
    assert!(
        references["reason"]
            .as_str()
            .is_some_and(|reason| !reason.is_empty()),
        "{references}"
    );

    let python = post_json(
        &state,
        "/api/validation/snippet",
        json!({
            "language": "python",
            "path": "app/domain/service.py",
            "code": "def ok():\n    return 1\n",
        }),
    )
    .await;
    let status = python.status();
    let body = body_json(python).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_ne!(body["verdict"], "valid", "{body}");
    let checks = body["checks"].as_array().expect("checks");
    let references = checks
        .iter()
        .find(|check| check["id"] == "references")
        .expect("references check");
    assert_eq!(references["status"], "unverified", "{references}");
    assert!(
        references["reason"]
            .as_str()
            .is_some_and(|reason| !reason.is_empty()),
        "{references}"
    );
}

/// @verify=CC-U2-04
#[tokio::test]
async fn snippet_locals_self_builtins_and_imports_do_not_fire() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_workspace_with(
        &state,
        &[
            ("app/__init__.py", ""),
            ("app/domain/__init__.py", ""),
            (
                "app/domain/booking.py",
                "def reserve_booking(client_id, slot_id):\n    return client_id\n",
            ),
        ],
    )
    .await;

    let code = "from .booking import reserve_booking\n\nclass Service:\n    def __init__(self, items):\n        self.items = items\n\n    def run(self, limit):\n        total = 0\n        values = [item for item in self.items if len(item) > 0]\n        for item in values:\n            total += 1\n        if limit:\n            reserve_booking(total, len(values))\n        return total\n";
    let resp = post_json(
        &state,
        "/api/validation/snippet",
        json!({"id": id, "path": "app/domain/service.py", "language": "python", "code": code}),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let unresolved: Vec<&Value> = body["issues"]
        .as_array()
        .expect("issues array")
        .iter()
        .filter(|issue| issue["rule"] == "unresolved_reference")
        .collect();
    assert!(unresolved.is_empty(), "{unresolved:?}");
    assert_eq!(body["verdict"], "valid", "{body}");
    db.finish().await;
}

/// @verify=CC-U2-05
#[tokio::test]
async fn snippet_suggestions_are_bounded_and_deterministic() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_workspace_with(
        &state,
        &[
            ("app/__init__.py", ""),
            ("app/domain/__init__.py", ""),
            (
                "app/domain/booking.py",
                "def compute_total():\n    return 1\n",
            ),
            (
                "app/domain/zeta.py",
                "def compute_totall():\n    return 1\n",
            ),
            (
                "app/domain/util.py",
                "def compute_totals():\n    return 1\n",
            ),
            ("lib/__init__.py", ""),
            ("lib/calc.py", "def compute_totl():\n    return 1\n"),
        ],
    )
    .await;

    let request = json!({
        "id": id,
        "path": "app/domain/service.py",
        "language": "python",
        "code": "def run():\n    return compute_total()\n",
    });
    let first = post_json(&state, "/api/validation/snippet", request.clone()).await;
    let first_status = first.status();
    let first_body = body_json(first).await;
    assert_eq!(first_status, StatusCode::OK, "{first_body}");
    let second = post_json(&state, "/api/validation/snippet", request).await;
    let second_status = second.status();
    let second_body = body_json(second).await;
    assert_eq!(second_status, StatusCode::OK, "{second_body}");
    assert_eq!(first_body, second_body);

    let issue = first_body["issues"]
        .as_array()
        .expect("issues")
        .iter()
        .find(|issue| issue["rule"] == "unresolved_reference" && issue["name"] == "compute_total")
        .unwrap_or_else(|| panic!("missing unresolved reference: {first_body}"));
    let suggestions: Vec<&str> = issue["suggestions"]
        .as_array()
        .expect("suggestions")
        .iter()
        .map(|value| value.as_str().expect("suggestion string"))
        .collect();
    assert_eq!(
        suggestions,
        vec!["compute_total", "compute_totall", "compute_totals"],
        "{issue}"
    );
    assert!(suggestions.len() <= 3, "{suggestions:?}");
    assert_eq!(issue["suggestion"], "compute_total", "{issue}");
    db.finish().await;
}

/// @verify=CC-U2-06
#[tokio::test]
async fn snippet_non_python_reference_check_not_computed() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_workspace_with(&state, &[("src/lib.rs", "pub fn existing() {}\n")]).await;

    let resp = post_json(
        &state,
        "/api/validation/snippet",
        json!({
            "id": id,
            "path": "src/lib.rs",
            "language": "rust",
            "code": "pub fn ok() -> i32 { 1 }\n",
        }),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["language"], "rust", "{body}");
    let checks = body["checks"].as_array().expect("checks");
    let syntax = checks
        .iter()
        .find(|check| check["id"] == "syntax")
        .expect("syntax check");
    assert_eq!(syntax["status"], "computed", "{syntax}");
    let references = checks
        .iter()
        .find(|check| check["id"] == "references")
        .expect("references check");
    assert_eq!(references["status"], "not_computed", "{references}");
    assert_eq!(
        references["reason"], "no reference resolver for rust",
        "{references}"
    );
    assert_ne!(body["verdict"], "valid", "{body}");
    assert!(
        body["verdict"] == "not_computed" || body["verdict"] == "unverified",
        "{body}"
    );
    db.finish().await;
}

const LONG_BOOKING_SIGNATURE: &str = "def reserve_booking(client_id, slot_id, booking_reference_identifier, customer_identifier, service_code, location_identifier, start_timestamp, end_timestamp, departure_booking_reference, additional_booking_requirement_note):\n    return client_id\n";

/// @verify=CC-U3-01
#[tokio::test]
async fn snippet_file_symbol_diff_reports_signature_change() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_workspace_with(
        &state,
        &[
            ("app/__init__.py", ""),
            ("app/domain/__init__.py", ""),
            (
                "app/domain/booking.py",
                "def reserve_booking(client_id, slot_id):\n    return client_id\n\n\ndef fmt():\n    return \"ok\"\n",
            ),
        ],
    )
    .await;

    let code = "def reserve_booking(client_id, slot_id, note):\n    return client_id\n";
    let resp = post_json(
        &state,
        "/api/validation/snippet",
        json!({
            "id": id,
            "path": "app/domain/booking.py",
            "mode": "file",
            "language": "python",
            "code": code,
        }),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let changed = body["symbol_diff"]["changed"]
        .as_array()
        .expect("changed array");
    let changed_entry = changed
        .iter()
        .find(|entry| entry["name"] == "reserve_booking")
        .unwrap_or_else(|| panic!("reserve_booking not changed: {body}"));
    assert_eq!(changed_entry["signature_changed"], true, "{changed_entry}");
    assert_eq!(
        changed_entry["signature_status"], "changed",
        "{changed_entry}"
    );
    let removed = body["symbol_diff"]["removed"]
        .as_array()
        .expect("removed array");
    let removed_names: Vec<&str> = removed
        .iter()
        .map(|entry| entry["name"].as_str().expect("symbol name"))
        .collect();
    assert!(removed_names.contains(&"fmt"), "{removed_names:?}");
    assert_eq!(body["symbol_diff"]["added"], json!([]), "{body}");
    db.finish().await;
}

/// @verify=CC-U3-02
#[tokio::test]
async fn snippet_file_lists_breaking_call_sites() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_workspace_with(
        &state,
        &[
            ("app/__init__.py", ""),
            ("app/domain/__init__.py", ""),
            (
                "app/domain/booking.py",
                "def reserve_booking(client_id, slot_id):\n    return client_id\n\n\ndef fmt():\n    return \"ok\"\n",
            ),
            (
                "app/domain/service.py",
                "from app.domain.booking import fmt\n\ndef render():\n    return fmt()\n",
            ),
        ],
    )
    .await;

    let code = "def reserve_booking(client_id, slot_id):\n    return client_id\n";
    let resp = post_json(
        &state,
        "/api/validation/snippet",
        json!({
            "id": id,
            "path": "app/domain/booking.py",
            "mode": "file",
            "language": "python",
            "code": code,
        }),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let issues = body["issues"].as_array().expect("issues array");
    let site = issues
        .iter()
        .find(|issue| issue["rule"] == "breaking_call_site")
        .unwrap_or_else(|| panic!("missing breaking_call_site issue: {body}"));
    assert_eq!(site["path"], "app/domain/service.py", "{site}");
    assert_eq!(site["line"], 4, "{site}");
    assert_eq!(site["symbol"], "fmt", "{site}");
    assert_eq!(site["reason"], "removed", "{site}");
    assert_eq!(site["confidence"], "resolved", "{site}");
    assert_eq!(body["verdict"], "issues", "{body}");
    db.finish().await;
}

/// @verify=CC-U3-03
#[tokio::test]
async fn snippet_file_is_read_only_and_points_to_evaluate() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let original = "def reserve_booking(client_id, slot_id):\n    return client_id\n";
    let id = create_workspace_with(
        &state,
        &[
            ("app/__init__.py", ""),
            ("app/domain/__init__.py", ""),
            ("app/domain/booking.py", original),
        ],
    )
    .await;

    let before_status = post_json(&state, "/api/workspaces/status", json!({"id": id})).await;
    let before_status_code = before_status.status();
    let before_meta = body_json(before_status).await;
    assert_eq!(before_status_code, StatusCode::OK, "{before_meta}");
    let before_revision = before_meta["revision"].clone();
    let before_diff = post_json(&state, "/api/workspaces/diff", json!({"id": id})).await;
    let before_diff_code = before_diff.status();
    let before_diff_body = body_json(before_diff).await;
    assert_eq!(before_diff_code, StatusCode::OK, "{before_diff_body}");

    let resp = post_json(
        &state,
        "/api/validation/snippet",
        json!({
            "id": id,
            "path": "app/domain/booking.py",
            "mode": "file",
            "language": "python",
            "code": original,
        }),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let hint = &body["test_execution"];
    assert_eq!(hint["job_kind"], "evaluate", "{hint}");
    assert_eq!(hint["kind"], "test", "{hint}");
    assert_eq!(hint["changes"], "evaluate.changes", "{hint}");
    let note = hint["note"].as_str().expect("note");
    assert!(
        note.contains("evaluate") && note.contains("changes") && note.contains("test"),
        "{note}"
    );

    let after_status = post_json(&state, "/api/workspaces/status", json!({"id": id})).await;
    let after_status_code = after_status.status();
    let after_meta = body_json(after_status).await;
    assert_eq!(after_status_code, StatusCode::OK, "{after_meta}");
    assert_eq!(after_meta["revision"], before_revision, "{after_meta}");
    let after_diff = post_json(&state, "/api/workspaces/diff", json!({"id": id})).await;
    let after_diff_code = after_diff.status();
    let after_diff_body = body_json(after_diff).await;
    assert_eq!(after_diff_code, StatusCode::OK, "{after_diff_body}");
    assert_eq!(after_diff_body, before_diff_body);
    db.finish().await;
}

/// @verify=CC-U3-04
#[tokio::test]
async fn snippet_file_unchanged_has_no_breaking_sites() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let original = "def reserve_booking(client_id, slot_id):\n    return client_id\n\n\ndef fmt():\n    return \"ok\"\n";
    let id = create_workspace_with(
        &state,
        &[
            ("app/__init__.py", ""),
            ("app/domain/__init__.py", ""),
            ("app/domain/booking.py", original),
        ],
    )
    .await;

    let resp = post_json(
        &state,
        "/api/validation/snippet",
        json!({
            "id": id,
            "path": "app/domain/booking.py",
            "mode": "file",
            "language": "python",
            "code": original,
        }),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let diff = &body["symbol_diff"];
    assert_eq!(diff["added"], json!([]), "{diff}");
    assert_eq!(diff["removed"], json!([]), "{diff}");
    assert_eq!(diff["changed"], json!([]), "{diff}");
    assert_eq!(diff["unchanged"], 2, "{diff}");
    let breaking: Vec<&Value> = body["issues"]
        .as_array()
        .expect("issues array")
        .iter()
        .filter(|issue| issue["rule"] == "breaking_call_site")
        .collect();
    assert!(breaking.is_empty(), "{breaking:?}");
    db.finish().await;
}

/// @verify=CC-U3-05
#[tokio::test]
async fn snippet_file_dynamic_caller_is_unverified() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_workspace_with(
        &state,
        &[
            ("app/__init__.py", ""),
            ("app/domain/__init__.py", ""),
            (
                "app/domain/booking.py",
                "def reserve_booking(client_id, slot_id):\n    return client_id\n\n\ndef fmt():\n    return \"ok\"\n",
            ),
            (
                "app/domain/service.py",
                "import app.domain.booking as booking\n\n\ndef resolve():\n    return getattr(booking, \"fmt\")()\n",
            ),
        ],
    )
    .await;

    let code = "def reserve_booking(client_id, slot_id):\n    return client_id\n";
    let resp = post_json(
        &state,
        "/api/validation/snippet",
        json!({
            "id": id,
            "path": "app/domain/booking.py",
            "mode": "file",
            "language": "python",
            "code": code,
        }),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let checks = body["checks"].as_array().expect("checks array");
    let breaking = checks
        .iter()
        .find(|check| check["id"] == "breaking_call_sites")
        .unwrap_or_else(|| panic!("missing breaking_call_sites check: {body}"));
    assert_eq!(breaking["status"], "unverified", "{breaking}");
    assert!(
        breaking["reason"]
            .as_str()
            .is_some_and(|reason| !reason.is_empty()),
        "{breaking}"
    );
    assert_ne!(body["verdict"], "valid", "{body}");
    db.finish().await;
}

/// @verify=CC-U3-06
#[tokio::test]
async fn snippet_file_compares_parameters_beyond_signature_truncation() {
    let original_signature = LONG_BOOKING_SIGNATURE
        .lines()
        .next()
        .expect("signature line");
    assert!(original_signature.len() > coding::symbols::MAX_SIGNATURE_BYTES);
    let changed_signature = original_signature.replace(
        "additional_booking_requirement_note",
        "additional_booking_requirement_notes",
    );
    assert!(
        changed_signature.find("notes").expect("changed token") > 200,
        "{changed_signature}"
    );

    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_workspace_with(
        &state,
        &[
            ("app/__init__.py", ""),
            ("app/domain/__init__.py", ""),
            ("app/domain/booking.py", LONG_BOOKING_SIGNATURE),
        ],
    )
    .await;

    let identical = post_json(
        &state,
        "/api/validation/snippet",
        json!({
            "id": id,
            "path": "app/domain/booking.py",
            "mode": "file",
            "language": "python",
            "code": LONG_BOOKING_SIGNATURE,
        }),
    )
    .await;
    let identical_status = identical.status();
    let identical_body = body_json(identical).await;
    assert_eq!(identical_status, StatusCode::OK, "{identical_body}");
    assert_eq!(
        identical_body["symbol_diff"]["changed"],
        json!([]),
        "{identical_body}"
    );
    assert_eq!(
        identical_body["symbol_diff"]["unchanged"], 1,
        "{identical_body}"
    );

    let differing_code = format!("{changed_signature}\n    return client_id\n");
    let differing = post_json(
        &state,
        "/api/validation/snippet",
        json!({
            "id": id,
            "path": "app/domain/booking.py",
            "mode": "file",
            "language": "python",
            "code": differing_code,
        }),
    )
    .await;
    let differing_status = differing.status();
    let differing_body = body_json(differing).await;
    assert_eq!(differing_status, StatusCode::OK, "{differing_body}");
    let changed = differing_body["symbol_diff"]["changed"]
        .as_array()
        .expect("changed array");
    let entry = changed
        .iter()
        .find(|entry| entry["name"] == "reserve_booking")
        .unwrap_or_else(|| panic!("signature change not detected: {differing_body}"));
    assert_eq!(entry["signature_changed"], true, "{entry}");
    assert_eq!(entry["signature_status"], "changed", "{entry}");
    assert!(
        entry["after_signature"]
            .as_str()
            .is_some_and(|signature| signature.contains("additional_booking_requirement_notes")),
        "{entry}"
    );
    db.finish().await;
}

/// @verify=CC-U24-01
#[tokio::test]
async fn file_mode_missing_path_is_typed_error() {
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
            "path": "app/domain/missing.py",
            "mode": "file",
            "language": "python",
            "code": "def reserve():\n    return True\n",
        }),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"]["code"], "file_not_found", "{body}");
    let message = body["error"]["message"].as_str().expect("error message");
    assert!(message.contains("app/domain/missing.py"), "{message}");
    assert!(body.get("symbol_diff").is_none(), "{body}");
    assert!(body.get("issues").is_none(), "{body}");
    db.finish().await;
}

/// @verify=CC-U24-02
#[tokio::test]
async fn file_mode_non_python_identical_file_not_changed() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let original = "pub fn existing() -> i32 {\n    1\n}\n\npub fn helper(value: i32) -> i32 {\n    value + 1\n}\n";
    let id = create_workspace_with(&state, &[("src/lib.rs", original)]).await;

    let resp = post_json(
        &state,
        "/api/validation/snippet",
        json!({
            "id": id,
            "path": "src/lib.rs",
            "mode": "file",
            "language": "rust",
            "code": original,
        }),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let diff = &body["symbol_diff"];
    assert_eq!(diff["added"], json!([]), "{diff}");
    assert_eq!(diff["removed"], json!([]), "{diff}");
    assert_eq!(diff["changed"], json!([]), "{diff}");
    assert_eq!(diff["unchanged"], 2, "{diff}");
    let checks = body["checks"].as_array().expect("checks array");
    let symbol_diff = checks
        .iter()
        .find(|check| check["id"] == "symbol_diff")
        .expect("symbol_diff check");
    assert_eq!(symbol_diff["status"], "computed", "{symbol_diff}");
    let breaking: Vec<&Value> = body["issues"]
        .as_array()
        .expect("issues array")
        .iter()
        .filter(|issue| issue["rule"] == "breaking_call_site")
        .collect();
    assert!(breaking.is_empty(), "{breaking:?}");
    db.finish().await;
}

const MULTILINE_BOOKING_SIGNATURE: &str = "def reserve_booking(\n    client_id,\n    slot_id,\n    booking_reference_identifier,\n    customer_identifier,\n    service_code,\n    location_identifier,\n    start_timestamp,\n    end_timestamp,\n    departure_booking_reference,\n    additional_booking_requirement_note,\n):\n    return client_id\n";

/// @verify=CC-U24-03
#[tokio::test]
async fn file_mode_multiline_signature_change_detected() {
    assert!(
        MULTILINE_BOOKING_SIGNATURE.len() > coding::symbols::MAX_SIGNATURE_BYTES,
        "multi-line signature must exceed the outline signature cap"
    );
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_workspace_with(
        &state,
        &[
            ("app/__init__.py", ""),
            ("app/domain/__init__.py", ""),
            ("app/domain/booking.py", MULTILINE_BOOKING_SIGNATURE),
        ],
    )
    .await;

    let identical = post_json(
        &state,
        "/api/validation/snippet",
        json!({
            "id": id,
            "path": "app/domain/booking.py",
            "mode": "file",
            "language": "python",
            "code": MULTILINE_BOOKING_SIGNATURE,
        }),
    )
    .await;
    let identical_status = identical.status();
    let identical_body = body_json(identical).await;
    assert_eq!(identical_status, StatusCode::OK, "{identical_body}");
    assert_eq!(
        identical_body["symbol_diff"]["changed"],
        json!([]),
        "{identical_body}"
    );
    assert_eq!(
        identical_body["symbol_diff"]["unchanged"], 1,
        "{identical_body}"
    );

    let changed_code = MULTILINE_BOOKING_SIGNATURE.replace(
        "additional_booking_requirement_note,",
        "additional_booking_requirement_notes,",
    );
    let resp = post_json(
        &state,
        "/api/validation/snippet",
        json!({
            "id": id,
            "path": "app/domain/booking.py",
            "mode": "file",
            "language": "python",
            "code": changed_code,
        }),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let changed = body["symbol_diff"]["changed"]
        .as_array()
        .expect("changed array");
    let entry = changed
        .iter()
        .find(|entry| entry["name"] == "reserve_booking")
        .unwrap_or_else(|| panic!("multi-line signature change not detected: {body}"));
    assert_eq!(entry["signature_changed"], true, "{entry}");
    assert_eq!(entry["signature_status"], "changed", "{entry}");
    assert!(
        entry["after_signature"]
            .as_str()
            .is_some_and(|signature| signature.contains("additional_booking_requirement_notes")),
        "{entry}"
    );
    let checks = body["checks"].as_array().expect("checks array");
    let symbol_diff = checks
        .iter()
        .find(|check| check["id"] == "symbol_diff")
        .expect("symbol_diff check");
    assert_eq!(symbol_diff["status"], "computed", "{symbol_diff}");
    db.finish().await;
}

/// @verify=CC-U24-04
#[tokio::test]
async fn snippet_index_truncation_is_unverified() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let mut files: Vec<(String, String)> =
        Vec::with_capacity(coding::intelligence::MAX_INTELLIGENCE_FILES + 1);
    files.push((
        "aaa/target.py".to_owned(),
        "def reserve():\n    return True\n".to_owned(),
    ));
    for index in 0..coding::intelligence::MAX_INTELLIGENCE_FILES {
        files.push((
            format!("aaa/modules/mod_{index:05}.py"),
            format!("VALUE = {index}\n"),
        ));
    }
    assert_eq!(
        files.len(),
        coding::intelligence::MAX_INTELLIGENCE_FILES + 1,
        "workspace must exceed the reference index cap"
    );
    let id = create_workspace_with_many(&state, &files).await;

    let resp = post_json(
        &state,
        "/api/validation/snippet",
        json!({
            "id": id,
            "path": "app/domain/service.py",
            "language": "python",
            "code": "def run():\n    return 1\n",
        }),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let checks = body["checks"].as_array().expect("checks array");
    let references = checks
        .iter()
        .find(|check| check["id"] == "references")
        .expect("references check");
    assert_eq!(references["status"], "unverified", "{references}");
    assert_eq!(references["truncated"], true, "{references}");
    assert!(
        references["reason"]
            .as_str()
            .is_some_and(|reason| !reason.is_empty()),
        "{references}"
    );
    assert_eq!(body["truncated"], true, "{body}");
    assert_ne!(body["verdict"], "valid", "{body}");

    let file_resp = post_json(
        &state,
        "/api/validation/snippet",
        json!({
            "id": id,
            "path": "aaa/target.py",
            "mode": "file",
            "language": "python",
            "code": "def reserve():\n    return False\n",
        }),
    )
    .await;
    let file_status = file_resp.status();
    let file_body = body_json(file_resp).await;
    assert_eq!(file_status, StatusCode::OK, "{file_body}");
    let file_checks = file_body["checks"].as_array().expect("checks array");
    let breaking = file_checks
        .iter()
        .find(|check| check["id"] == "breaking_call_sites")
        .expect("breaking_call_sites check");
    assert_eq!(breaking["status"], "unverified", "{breaking}");
    assert_eq!(breaking["truncated"], true, "{breaking}");
    assert!(
        breaking["reason"]
            .as_str()
            .is_some_and(|reason| !reason.is_empty()),
        "{breaking}"
    );
    assert_eq!(file_body["truncated"], true, "{file_body}");
    db.finish().await;
}

/// @verify=CC-U24-05
#[tokio::test]
async fn snippet_attribute_on_inscope_class_resolves() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_workspace_with(
        &state,
        &[("app/__init__.py", ""), ("app/domain/__init__.py", "")],
    )
    .await;

    let code = "class Booking:\n    def reserve(self):\n        return True\n\ndef run():\n    booking = Booking()\n    return booking.reserve()\n";
    let resp = post_json(
        &state,
        "/api/validation/snippet",
        json!({
            "id": id,
            "path": "app/domain/service.py",
            "language": "python",
            "code": code,
        }),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let unresolved: Vec<&Value> = body["issues"]
        .as_array()
        .expect("issues array")
        .iter()
        .filter(|issue| issue["rule"] == "unresolved_reference")
        .collect();
    assert!(unresolved.is_empty(), "{unresolved:?}");
    let checks = body["checks"].as_array().expect("checks array");
    let references = checks
        .iter()
        .find(|check| check["id"] == "references")
        .expect("references check");
    assert_eq!(references["status"], "computed", "{references}");
    db.finish().await;
}
