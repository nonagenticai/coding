//! Dev-environment definition and resolution tests against a real Postgres (schema-isolated per
//! test). `TEST_DATABASE_URL` is required: these tests never skip.
//!
//! Each test exercises `POST /api/dev-envs/resolve` through the served router, so validation,
//! provenance, recording in `workspace_dev_envs` and the content-addressed build cache in
//! `dev_env_image_builds` are proven end to end.

#![allow(clippy::too_many_lines, clippy::similar_names)] // reason: end-to-end resolution scenarios read as linear flows over HTTP and SQL.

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

use coding::dev_env::MANIFEST_PATH;
use coding::workspace::{Tree, TreeFile, sha256_hex};
use coding::workspace_store::{self, NewWorkspaceBase};
use coding::{AppState, app, db};

const TENANT: &str = "dev-env-test";
const DIGEST_A: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const IMAGE_A: &str =
    "ghcr.io/example/dev-a@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const DIGEST_B: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const IMAGE_B: &str =
    "ghcr.io/example/dev-b@sha256:1111111111111111111111111111111111111111111111111111111111111111";
const IMAGE_UNALLOWED: &str =
    "evil.example/team/dev@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must point at a real Postgres: dev-env tests never skip");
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
        let schema = format!("dev_env_{}_{nanos}_{seq}", std::process::id());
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

async fn body_json(resp: Response) -> Value {
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    serde_json::from_slice(&bytes).expect("json body")
}

async fn post_json(state: &AppState, path: &str, body: Value) -> Response {
    let request = Request::post(path)
        .header("content-type", "application/json")
        .header("x-tenant-id", TENANT)
        .body(Body::from(body.to_string()))
        .expect("request");
    app(state.clone()).oneshot(request).await.expect("response")
}

async fn resolve(state: &AppState, body: Value) -> Response {
    post_json(state, "/api/dev-envs/resolve", body).await
}

fn error_code(body: &Value) -> &str {
    body["error"]["code"].as_str().unwrap_or_default()
}

fn error_field(body: &Value) -> &str {
    body["error"]["details"]["field"]
        .as_str()
        .unwrap_or_default()
}

fn tree(files: &[(&str, &str)]) -> Tree {
    let mut tree = Tree::new();
    for (path, text) in files {
        tree.insert(
            (*path).to_owned(),
            TreeFile::regular(text.as_bytes().to_vec(), false),
        );
    }
    tree
}

async fn create_workspace(pool: &PgPool, files: &[(&str, &str)]) -> (String, i64) {
    let meta = workspace_store::create(
        pool,
        TENANT,
        Some("dev-env-test"),
        NewWorkspaceBase {
            kind: "empty",
            repo: None,
            git_ref: None,
            commit: None,
        },
        &tree(files),
    )
    .await
    .expect("create workspace");
    (meta.id, meta.revision)
}

async fn dev_env_rows(pool: &PgPool, workspace_id: &str) -> i64 {
    let row: (i64,) = sqlx::query_as(
        "SELECT count(*) FROM workspace_dev_envs WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(TENANT)
    .bind(workspace_id)
    .fetch_one(pool)
    .await
    .expect("count dev-env rows");
    row.0
}

async fn build_rows(pool: &PgPool) -> i64 {
    let row: (i64,) =
        sqlx::query_as("SELECT count(*) FROM dev_env_image_builds WHERE tenant_id = $1")
            .bind(TENANT)
            .fetch_one(pool)
            .await
            .expect("count build rows");
    row.0
}

// @verify=CC-U9-01
#[tokio::test]
async fn dev_env_manifest_resolves_and_records_provenance() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let manifest = json!({
        "image": IMAGE_A,
        "toolchains": ["python"],
        "setup": [
            {"argv": ["uv", "sync", "--frozen"]},
            {"argv": ["sh", "-c", "true"], "cwd": "scripts", "timeout": 30}
        ],
        "env": [{"name": "RUST_LOG", "value": "info"}],
        "resources": {"cpu": 2, "memory_mi": 4096, "disk_gi": 20},
        "workdir": ".",
        "ports": [8080]
    })
    .to_string();
    let expected_hash = format!("sha256:{}", sha256_hex(manifest.as_bytes()));
    let (workspace_id, revision) = create_workspace(
        &db.pool,
        &[
            (MANIFEST_PATH, manifest.as_str()),
            ("README.md", "# demo\n"),
        ],
    )
    .await;

    let response = resolve(
        &state,
        json!({"workspace_id": workspace_id, "revision": revision}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["contract"], "coding.dev_env_spec/1");
    assert_eq!(body["workspace_id"], workspace_id.as_str());
    assert_eq!(body["revision"], revision);
    assert_eq!(body["provenance"], "repository");
    assert_eq!(body["manifest_path"], MANIFEST_PATH);
    assert_eq!(body["manifest_hash"], expected_hash.as_str());
    assert_eq!(body["image"], IMAGE_A);
    assert_eq!(body["image_digest"], DIGEST_A);
    assert_eq!(body["state"], "stopped");
    assert_eq!(body["setup"].as_array().map(Vec::len), Some(2));
    assert_eq!(body["setup"][0]["argv"], json!(["uv", "sync", "--frozen"]));
    assert_eq!(body["setup"][1]["cwd"], "scripts");
    assert_eq!(body["toolchains"], json!(["python"]));
    assert_eq!(body["resources"]["cpu"], 2);
    assert_eq!(body["ports"], json!([8080]));

    let row: (String, String, String, String, String, Value) = sqlx::query_as(
        r#"
        SELECT provenance, manifest_path, manifest_hash, image_digest, state, spec
        FROM workspace_dev_envs
        WHERE tenant_id = $1 AND workspace_id = $2::uuid
        "#,
    )
    .bind(TENANT)
    .bind(&workspace_id)
    .fetch_one(&db.pool)
    .await
    .expect("recorded dev-env row");
    assert_eq!(row.0, "repository");
    assert_eq!(row.1, MANIFEST_PATH);
    assert_eq!(row.2, expected_hash);
    assert_eq!(row.3, DIGEST_A);
    assert_eq!(row.4, "stopped");
    assert_eq!(row.5["contract"], "coding.dev_env_spec/1");
    assert_eq!(row.5["setup"].as_array().map(Vec::len), Some(2));
    assert_eq!(row.5["workdir"], ".");

    db.finish().await;
}

// @verify=CC-U9-02
#[tokio::test]
async fn dev_env_containerfile_build_is_cached_by_content_digest() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let manifest = json!({
        "image": IMAGE_A,
        "build": {
            "containerfile": "Dockerfile",
            "context": ".",
            "args": [{"name": "MODE", "value": "dev"}]
        }
    })
    .to_string();
    let containerfile = format!("FROM {IMAGE_A}\nRUN echo one\n");
    let (workspace_id, revision) = create_workspace(
        &db.pool,
        &[
            (MANIFEST_PATH, manifest.as_str()),
            ("Dockerfile", containerfile.as_str()),
        ],
    )
    .await;

    let first = resolve(
        &state,
        json!({"workspace_id": workspace_id, "revision": revision}),
    )
    .await;
    assert_eq!(first.status(), StatusCode::OK);
    let first_body = body_json(first).await;
    let digest = first_body["image_digest"]
        .as_str()
        .expect("image_digest")
        .to_owned();
    assert!(digest.starts_with("sha256:"), "{digest}");
    assert_eq!(digest.len(), 7 + 64, "{digest}");
    assert_eq!(first_body["base_image"], IMAGE_A);
    assert_eq!(first_body["provenance"], "repository");
    assert!(
        first_body["image"]
            .as_str()
            .expect("image")
            .ends_with(digest.as_str())
    );
    let content_hash = first_body["build"]["content_hash"]
        .as_str()
        .expect("content_hash")
        .to_owned();
    assert_eq!(first_body["build"]["containerfile"], "Dockerfile");
    assert_eq!(first_body["build"]["context"], ".");

    let (builds, cached_digest): (i32, String) = sqlx::query_as(
        "SELECT builds, image_digest FROM dev_env_image_builds \
         WHERE tenant_id = $1 AND content_hash = $2",
    )
    .bind(TENANT)
    .bind(&content_hash)
    .fetch_one(&db.pool)
    .await
    .expect("first build cache row");
    assert_eq!(builds, 1);
    assert_eq!(cached_digest, digest);

    let second = resolve(
        &state,
        json!({"workspace_id": workspace_id, "revision": revision}),
    )
    .await;
    assert_eq!(second.status(), StatusCode::OK);
    let second_body = body_json(second).await;
    assert_eq!(second_body["image_digest"], digest.as_str());
    assert_eq!(second_body["build"]["content_hash"], content_hash.as_str());

    let (builds_after, cache_rows): (i32, i64) = sqlx::query_as(
        "SELECT builds, (SELECT count(*) FROM dev_env_image_builds WHERE tenant_id = $1) \
         FROM dev_env_image_builds WHERE tenant_id = $1 AND content_hash = $2",
    )
    .bind(TENANT)
    .bind(&content_hash)
    .fetch_one(&db.pool)
    .await
    .expect("cache row after second resolution");
    assert_eq!(builds_after, 1, "second resolution must not rebuild");
    assert_eq!(cache_rows, 1);

    // Different Containerfile content is content-addressed to a different digest and cache row.
    let changed_containerfile = format!("FROM {IMAGE_A}\nRUN echo two\n");
    let (changed_workspace, changed_revision) = create_workspace(
        &db.pool,
        &[
            (MANIFEST_PATH, manifest.as_str()),
            ("Dockerfile", changed_containerfile.as_str()),
        ],
    )
    .await;
    let changed = resolve(
        &state,
        json!({"workspace_id": changed_workspace, "revision": changed_revision}),
    )
    .await;
    assert_eq!(changed.status(), StatusCode::OK);
    let changed_body = body_json(changed).await;
    let changed_digest = changed_body["image_digest"]
        .as_str()
        .expect("changed digest");
    assert_ne!(changed_digest, digest.as_str());
    assert_eq!(build_rows(&db.pool).await, 2);

    db.finish().await;
}

// @verify=CC-U9-03
#[tokio::test]
async fn dev_env_caller_definition_used_without_repository_manifest() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, _revision) =
        create_workspace(&db.pool, &[("README.md", "# no manifest here\n")]).await;

    let response = resolve(
        &state,
        json!({
            "workspace_id": workspace_id,
            "image": IMAGE_B,
            "setup": [{"argv": ["true"]}],
            "workdir": "."
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["contract"], "coding.dev_env_spec/1");
    assert_eq!(body["provenance"], "caller");
    assert_eq!(body["image"], IMAGE_B);
    assert_eq!(body["image_digest"], DIGEST_B);
    assert!(body.get("manifest_path").is_none());
    assert!(body.get("manifest_hash").is_none());
    assert!(body.get("override_reason").is_none());
    assert_eq!(body["setup"].as_array().map(Vec::len), Some(1));

    let row: (String, Option<String>, Option<String>, String) = sqlx::query_as(
        "SELECT provenance, manifest_path, override_reason, image_digest \
         FROM workspace_dev_envs WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(TENANT)
    .bind(&workspace_id)
    .fetch_one(&db.pool)
    .await
    .expect("recorded caller row");
    assert_eq!(row.0, "caller");
    assert!(row.1.is_none());
    assert!(row.2.is_none());
    assert_eq!(row.3, DIGEST_B);

    db.finish().await;
}

// @verify=CC-U9-04
#[tokio::test]
async fn dev_env_detection_selects_profile_and_refuses_unknown() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (python_workspace, python_revision) = create_workspace(
        &db.pool,
        &[
            ("pyproject.toml", "[project]\nname = \"demo\"\n"),
            ("uv.lock", "version = 1\n"),
        ],
    )
    .await;
    let response = resolve(
        &state,
        json!({"workspace_id": python_workspace, "revision": python_revision}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["contract"], "coding.dev_env_spec/1");
    assert_eq!(body["provenance"], "detected");
    assert_eq!(body["profile"], "python");
    assert_eq!(body["toolchains"], json!(["python"]));
    let digest = body["image_digest"].as_str().expect("detected digest");
    assert!(digest.starts_with("sha256:"), "{digest}");
    assert_eq!(digest.len(), 7 + 64, "{digest}");
    assert_eq!(body["revision"], python_revision);

    let (unknown_workspace, _unknown_revision) = create_workspace(
        &db.pool,
        &[("README.md", "# unknown\n"), ("notes.txt", "hi\n")],
    )
    .await;
    let unknown = resolve(&state, json!({"workspace_id": unknown_workspace})).await;
    assert_eq!(unknown.status(), StatusCode::BAD_REQUEST);
    let unknown_body = body_json(unknown).await;
    assert_eq!(error_code(&unknown_body), "dev_env_not_defined");
    assert_eq!(dev_env_rows(&db.pool, &unknown_workspace).await, 0);

    db.finish().await;
}

// @verify=CC-U9-05
#[tokio::test]
async fn dev_env_override_requires_flag_and_reason() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let manifest = json!({"image": IMAGE_A}).to_string();
    let (workspace_id, revision) = create_workspace(
        &db.pool,
        &[
            (MANIFEST_PATH, manifest.as_str()),
            ("README.md", "# demo\n"),
        ],
    )
    .await;

    let without_override = resolve(
        &state,
        json!({"workspace_id": workspace_id, "revision": revision, "image": IMAGE_B}),
    )
    .await;
    assert_eq!(without_override.status(), StatusCode::BAD_REQUEST);
    let body = body_json(without_override).await;
    assert_eq!(error_code(&body), "dev_env_override_required");
    assert_eq!(dev_env_rows(&db.pool, &workspace_id).await, 0);

    let without_reason = resolve(
        &state,
        json!({
            "workspace_id": workspace_id,
            "revision": revision,
            "image": IMAGE_B,
            "override": true
        }),
    )
    .await;
    assert_eq!(without_reason.status(), StatusCode::BAD_REQUEST);
    let body = body_json(without_reason).await;
    assert_eq!(error_code(&body), "dev_env_override_required");
    assert_eq!(dev_env_rows(&db.pool, &workspace_id).await, 0);

    let reason = "manifest pins an outdated image";
    let with_override = resolve(
        &state,
        json!({
            "workspace_id": workspace_id,
            "revision": revision,
            "image": IMAGE_B,
            "override": true,
            "reason": reason
        }),
    )
    .await;
    assert_eq!(with_override.status(), StatusCode::OK);
    let body = body_json(with_override).await;
    assert_eq!(body["provenance"], "caller");
    assert_eq!(body["image"], IMAGE_B);
    assert_eq!(body["image_digest"], DIGEST_B);
    assert_eq!(body["override_reason"], reason);
    assert_eq!(body["manifest_path"], MANIFEST_PATH);

    let row: (String, Option<String>, String) = sqlx::query_as(
        "SELECT provenance, override_reason, image_digest FROM workspace_dev_envs \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(TENANT)
    .bind(&workspace_id)
    .fetch_one(&db.pool)
    .await
    .expect("override row");
    assert_eq!(row.0, "caller");
    assert_eq!(row.1.as_deref(), Some(reason));
    assert_eq!(row.2, DIGEST_B);

    db.finish().await;
}

// @verify=CC-U9-06
#[tokio::test]
async fn dev_env_invalid_and_over_cap_refused_before_pod() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);

    let setup_21: Vec<Value> = (0..21)
        .map(|index| json!({"argv": ["true", format!("{index}")]}))
        .collect();
    let services_9: Vec<Value> = (0..9)
        .map(|index| json!({"name": format!("svc-{index}"), "argv": ["serve"]}))
        .collect();
    let env_33: Vec<Value> = (0..33)
        .map(|index| json!({"name": format!("VAR_{index}"), "value": "x"}))
        .collect();
    let cases: Vec<(&str, String, &str)> = vec![
        (
            "unknown field",
            json!({"image": IMAGE_A, "unexpected": true}).to_string(),
            "unexpected",
        ),
        (
            "21 setup commands",
            json!({"image": IMAGE_A, "setup": setup_21}).to_string(),
            "setup",
        ),
        (
            "port 8000",
            json!({"image": IMAGE_A, "ports": [8000]}).to_string(),
            "port",
        ),
        (
            "service port 8000",
            json!({"image": IMAGE_A, "services": [{"name": "web", "argv": ["serve"], "port": 8000}]})
                .to_string(),
            "services[0].port",
        ),
        (
            "secret env name",
            json!({"image": IMAGE_A, "env": [{"name": "API_TOKEN", "value": "x"}]}).to_string(),
            "env[0].name",
        ),
        (
            "9 services",
            json!({"image": IMAGE_A, "services": services_9}).to_string(),
            "services",
        ),
        (
            "33 env entries",
            json!({"image": IMAGE_A, "env": env_33}).to_string(),
            "env",
        ),
        (
            "over-cap resources",
            json!({"image": IMAGE_A, "resources": {"cpu": 1000, "memory_mi": 4096, "disk_gi": 20}})
                .to_string(),
            "resources.cpu",
        ),
        (
            "escaping workdir",
            json!({"image": IMAGE_A, "workdir": "../escape"}).to_string(),
            "workdir",
        ),
        (
            "escaping containerfile",
            json!({"image": IMAGE_A, "build": {"containerfile": "../Dockerfile"}}).to_string(),
            "build.containerfile",
        ),
        ("malformed JSON", "{not json".to_owned(), MANIFEST_PATH),
    ];

    for (label, manifest, expected_field) in cases {
        let (workspace_id, _revision) =
            create_workspace(&db.pool, &[(MANIFEST_PATH, manifest.as_str())]).await;
        let response = resolve(&state, json!({"workspace_id": workspace_id})).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{label}");
        let body = body_json(response).await;
        assert_eq!(error_code(&body), "dev_env_invalid", "{label}: {body}");
        let message = body["error"]["message"].as_str().unwrap_or_default();
        let field = error_field(&body);
        assert!(
            message.contains(expected_field) || field.contains(expected_field),
            "{label}: message={message:?} field={field:?}"
        );
        assert_eq!(
            dev_env_rows(&db.pool, &workspace_id).await,
            0,
            "{label}: no dev-env record is created"
        );
    }

    assert_eq!(build_rows(&db.pool).await, 0, "no builder cache row exists");
    db.finish().await;
}

// @verify=CC-U9-07
#[tokio::test]
async fn dev_env_unallowlisted_image_refused() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let manifest = json!({
        "image": IMAGE_UNALLOWED,
        "build": {"containerfile": "Dockerfile"}
    })
    .to_string();
    let (workspace_id, _revision) = create_workspace(
        &db.pool,
        &[
            (MANIFEST_PATH, manifest.as_str()),
            ("Dockerfile", "FROM scratch\n"),
        ],
    )
    .await;

    let response = resolve(&state, json!({"workspace_id": workspace_id})).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(error_code(&body), "dev_env_image_not_allowed");
    assert_eq!(body["error"]["details"]["registry"], "evil.example");
    assert_eq!(dev_env_rows(&db.pool, &workspace_id).await, 0);
    assert_eq!(build_rows(&db.pool).await, 0, "no image is pulled or built");

    db.finish().await;
}
