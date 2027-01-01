//! Dev-environment definition and resolution tests against a real Postgres (schema-isolated per
//! test). `TEST_DATABASE_URL` is required: these tests never skip.
//!
//! Each test exercises `POST /api/dev-envs/resolve` through the served router, so validation,
//! provenance, recording in `workspace_dev_envs` and the content-addressed build cache in
//! `dev_env_image_builds` are proven end to end.

#![allow(clippy::too_many_lines, clippy::similar_names)] // reason: end-to-end resolution scenarios read as linear flows over HTTP and SQL.

use std::io::Read as _;
use std::process::Command;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::State as AxumState;
use axum::http::{Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use tower::ServiceExt;

use coding::dev_env::MANIFEST_PATH;
use coding::source_archive::{self, PackFile};
use coding::workspace::{EditOp, Tree, TreeFile, sha256_hex};
use coding::workspace_store::{self, NewWorkspaceBase};
use coding::{AppState, app, db};

#[path = "support/dev_env_builder.rs"]
mod dev_env_builder;
#[path = "support/dev_kube.rs"]
mod dev_kube;
#[path = "support/git_fake.rs"]
mod git_fake;
mod support;

#[path = "support/tenant_seed.rs"]
mod tenant_seed;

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
        github_key_root: None,
        admitted_tenants: coding::tenant::AdmittedTenants::Unrestricted,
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
        r"
        SELECT provenance, manifest_path, manifest_hash, image_digest, state, spec
        FROM workspace_dev_envs
        WHERE tenant_id = $1 AND workspace_id = $2::uuid
        ",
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
    let _guard = CONTAINER_ENV_LOCK.lock().await;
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
    assert_eq!(first_body["build"]["state"], "pending");
    assert!(
        first_body.get("image").is_none(),
        "an unbuilt spec never carries an image reference: {first_body}"
    );
    assert_eq!(first_body["base_image"], IMAGE_A);
    assert_eq!(first_body["provenance"], "repository");
    let content_hash = first_body["build"]["content_hash"]
        .as_str()
        .expect("content_hash")
        .to_owned();
    assert_eq!(first_body["build"]["containerfile"], "Dockerfile");
    assert_eq!(first_body["build"]["context"], ".");

    // Simulate the builder Pod upload + service push completing for this content.
    let digest = format!("sha256:{}", "ab".repeat(32));
    let image =
        format!("registry.example.test:5000/coding-dev-env/{TENANT}/{content_hash}@{digest}");
    coding::dev_env_build::record_completed(
        &db.pool,
        TENANT,
        &content_hash,
        IMAGE_A,
        "Dockerfile",
        &image,
        &digest,
    )
    .await
    .expect("record a completed build");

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
    assert_eq!(second_body["image"], image.as_str());
    assert_eq!(second_body["image_digest"], digest.as_str());
    assert_eq!(second_body["build"]["state"], "completed");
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

    // Different Containerfile content is content-addressed to a different content hash and
    // starts its own pending build row.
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
    let changed_hash = changed_body["build"]["content_hash"]
        .as_str()
        .expect("changed content hash");
    assert_ne!(changed_hash, content_hash.as_str());
    assert_eq!(changed_body["build"]["state"], "pending");
    assert!(changed_body.get("image").is_none());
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
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    // reason: detection resolves the configured built-in profile image from the process env.
    unsafe {
        std::env::set_var("CODING_DEV_ENV_IMAGE", IMAGE_B);
        std::env::remove_var("CODING_RUNNER_IMAGE");
    }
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
    assert_eq!(body["image"], IMAGE_B);
    assert_eq!(body["image_digest"], DIGEST_B);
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

    // Detection without any configured built-in image fails closed instead of naming an image
    // that does not exist.
    unsafe {
        std::env::remove_var("CODING_DEV_ENV_IMAGE");
    }
    let (unconfigured_workspace, unconfigured_revision) = create_workspace(
        &db.pool,
        &[
            ("pyproject.toml", "[project]\nname = \"demo\"\n"),
            ("uv.lock", "version = 1\n"),
        ],
    )
    .await;
    let unconfigured = resolve(
        &state,
        json!({"workspace_id": unconfigured_workspace, "revision": unconfigured_revision}),
    )
    .await;
    assert_eq!(unconfigured.status(), StatusCode::BAD_REQUEST);
    let unconfigured_body = body_json(unconfigured).await;
    assert_eq!(error_code(&unconfigured_body), "dev_env_not_defined");
    assert_eq!(dev_env_rows(&db.pool, &unconfigured_workspace).await, 0);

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

// ─────────────────────────────────────────────────────────────────────────────
// U10 — workspace-bound persistent dev container (mock Kubernetes API + real Postgres)
// ─────────────────────────────────────────────────────────────────────────────

const OTHER_TENANT: &str = "dev-env-foreign";
const KUBE_RUNNER_IMAGE: &str = "example.com/coding/runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const GIT_BASE_COMMIT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SECRET_ENV_MARKERS: &[&str] = &[
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "KEY",
    "AWS_",
    "GITHUB",
    "GOOGLE",
    "AZURE",
];
static CONTAINER_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn configure_kube_env(api_url: &str) {
    // reason: the dev-container runtime reads the same process environment as the worker
    // sandbox; CONTAINER_ENV_LOCK serializes the tests in this binary so no request reads while
    // it is written.
    unsafe {
        std::env::set_var("CODING_RUNS_NAMESPACE", "coding-runs");
        std::env::set_var("CODING_RUNNER_IMAGE", KUBE_RUNNER_IMAGE);
        std::env::set_var("CODING_RUNS_PULL_SECRET", "registry-pull-secret");
        std::env::set_var("CODING_KATA_RUNTIME_CLASS", "coding-kata");
        std::env::set_var("SANDBOX_TOKEN", "test-token");
        std::env::remove_var("SANDBOX_CA_PATH");
        std::env::set_var("SANDBOX_API_URL", api_url);
        std::env::remove_var("CODING_DEV_ENV_HTTP_PROXY");
        std::env::remove_var("CODING_DEV_ENV_HTTPS_PROXY");
        std::env::remove_var("CODING_DEV_ENV_NO_PROXY");
    }
}

async fn post_as(state: &AppState, tenant: &str, path: &str, body: Value) -> Response {
    let request = Request::post(path)
        .header("content-type", "application/json")
        .header("x-tenant-id", tenant)
        .body(Body::from(body.to_string()))
        .expect("request");
    app(state.clone()).oneshot(request).await.expect("response")
}

fn manifest_for(resources: &Value) -> String {
    json!({"image": IMAGE_A, "resources": resources}).to_string()
}

async fn create_manifest_workspace(
    pool: &PgPool,
    files: &[(&str, &str)],
    resources: Value,
) -> (String, i64) {
    let manifest = manifest_for(&resources);
    let mut all: Vec<(&str, &str)> = vec![(MANIFEST_PATH, manifest.as_str())];
    all.extend_from_slice(files);
    create_workspace(pool, &all).await
}

async fn apply_write(
    pool: &PgPool,
    workspace_id: &str,
    expected: i64,
    path: &str,
    text: &str,
) -> i64 {
    let op = EditOp::Write {
        path: path.to_owned(),
        text: Some(text.to_owned()),
        base64: None,
        encoding: None,
        executable: None,
    };
    let (revision, _) = workspace_store::apply(pool, TENANT, workspace_id, Some(expected), &[op])
        .await
        .expect("apply workspace write");
    revision
}

async fn workspace_revision(state: &AppState, workspace_id: &str) -> i64 {
    let response = post_json(state, "/api/workspaces/status", json!({"id": workspace_id})).await;
    assert_eq!(response.status(), StatusCode::OK);
    body_json(response).await["revision"]
        .as_i64()
        .expect("workspace revision")
}

/// Poll `dev-env status` until the detached open completes (or fails), returning the view.
async fn wait_container_running(state: &AppState, id: &str) -> Value {
    for _ in 0..1000 {
        let resp = post_json(state, "/api/dev-envs/status", json!({"id": id})).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_json(resp).await;
        match body["state"].as_str() {
            Some("running") => return body,
            Some("starting") => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
            other => panic!("dev container did not open: state {other:?} {body}"),
        }
    }
    panic!("dev container did not open in time");
}

/// Open the workspace's dev container and wait for the asynchronous start to finish. A reused
/// running container answers `running` at once; a fresh start answers `starting` and is polled.
async fn open_container(state: &AppState, workspace_id: &str) -> Value {
    let response = post_json(
        state,
        "/api/dev-envs/open",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    let status = response.status();
    let body = body_json(response).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    if body["state"] == "running" {
        return body;
    }
    assert_eq!(body["state"], "starting", "{body}");
    let id = body["id"].as_str().expect("dev env id").to_owned();
    let mut view = wait_container_running(state, &id).await;
    view["reconstructed"] = body["reconstructed"].clone();
    view["in_memory_state_lost"] = body["in_memory_state_lost"].clone();
    view["reused"] = body["reused"].clone();
    view
}

/// Poll `dev-env status` until the detached open reaches `running` or `failed`.
async fn wait_container_terminal(state: &AppState, id: &str) -> Value {
    for _ in 0..1000 {
        let resp = post_json(state, "/api/dev-envs/status", json!({"id": id})).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_json(resp).await;
        match body["state"].as_str() {
            Some("running" | "failed") => return body,
            Some("starting") => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
            other => panic!("dev container reached unexpected state {other:?} {body}"),
        }
    }
    panic!("dev container did not reach a terminal open state in time");
}

fn tar_base64(files: &[(&str, &str)]) -> String {
    let pack: Vec<PackFile> = files
        .iter()
        .map(|(path, text)| PackFile {
            path: (*path).to_owned(),
            data: text.as_bytes().to_vec(),
            executable: false,
            symlink: false,
        })
        .collect();
    let blob = source_archive::pack(&pack).expect("pack tar");
    coding::workspace::base64_encode(&blob)
}

fn decode_sync_file(encoded: &str) -> String {
    let compressed = coding::workspace::base64_decode(encoded).expect("base64 payload");
    let mut decoder = flate2::read::GzDecoder::new(compressed.as_slice());
    let mut out = Vec::new();
    decoder.read_to_end(&mut out).expect("gunzip payload");
    String::from_utf8(out).expect("utf-8 sync file")
}

fn assert_no_secret_env(manifest: &Value) {
    let env = manifest["spec"]["containers"][0]["env"]
        .as_array()
        .expect("container env");
    for entry in env {
        let name = entry["name"].as_str().expect("env name");
        let upper = name.to_ascii_uppercase();
        for marker in SECRET_ENV_MARKERS {
            assert!(
                !upper.contains(marker),
                "pod env {name} matches secret marker {marker}"
            );
        }
        assert!(
            entry.get("valueFrom").is_none(),
            "env {name} uses valueFrom"
        );
    }
}

fn assert_no_credentials_in_manifest(manifest: &Value) {
    let serialized = manifest.to_string();
    for forbidden in [
        "test-token",
        "GITHUB",
        "ghp_",
        "ghs_",
        "x-access-token",
        "AWS_",
        "GOOGLE_",
        "AZURE_",
        "-----BEGIN",
        "secretKeyRef",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "pod manifest contains forbidden credential marker {forbidden}"
        );
    }
    assert_no_secret_env(manifest);
}

/// The container environment entries of one dev-container Pod manifest, in manifest order
/// (duplicates preserved so a test can prove a variable appears exactly once).
fn manifest_env_entries(manifest: &Value) -> Vec<(String, String)> {
    manifest["spec"]["containers"][0]["env"]
        .as_array()
        .expect("container env")
        .iter()
        .filter_map(|entry| {
            Some((
                entry["name"].as_str()?.to_owned(),
                entry["value"].as_str().unwrap_or_default().to_owned(),
            ))
        })
        .collect()
}

fn run_git(dir: &std::path::Path, args: &[&str]) -> (bool, String) {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("HOME", dir)
        .output()
        .expect("run git");
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    (output.status.success(), text)
}

fn git_ok(dir: &std::path::Path, args: &[&str]) -> String {
    let (ok, output) = run_git(dir, args);
    assert!(ok, "git {args:?} failed: {output}");
    output
}

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let pid = std::process::id();
    std::env::temp_dir().join(format!("dev-env-{tag}-{pid}-{nanos}"))
}

// @verify=CC-U10-01
#[tokio::test]
async fn dev_container_open_binds_workspace_and_persists() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (mock, url) = dev_kube::MockKube::spawn().await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision) = create_manifest_workspace(
        &db.pool,
        &[("README.md", "# demo\n"), ("notes.txt", "one\n")],
        json!({}),
    )
    .await;
    assert_eq!(revision, 1);
    let revision = apply_write(
        &db.pool,
        &workspace_id,
        revision,
        "README.md",
        "# demo\nv2\n",
    )
    .await;
    let revision = apply_write(&db.pool, &workspace_id, revision, "notes.txt", "two\n").await;
    assert_eq!(revision, 3);

    let resolved = resolve(
        &state,
        json!({"workspace_id": workspace_id, "revision": revision}),
    )
    .await;
    assert_eq!(resolved.status(), StatusCode::OK);
    assert_eq!(body_json(resolved).await["revision"], 3);

    let opened = open_container(&state, &workspace_id).await;
    let id = opened["id"].as_str().expect("dev env id").to_owned();
    let pod_name = opened["pod_name"].as_str().expect("pod name").to_owned();
    assert_eq!(pod_name, format!("coding-dev-{id}"));
    assert_eq!(opened["state"], "running");
    assert_eq!(opened["revision"], 3);
    assert_eq!(opened["spec_revision"], 3);
    assert_eq!(opened["synced_revision"], 3);
    assert_eq!(opened["image"], IMAGE_A);
    assert_eq!(opened["image_digest"], DIGEST_A);
    assert_eq!(opened["pod_namespace"], "coding-runs");
    assert_eq!(opened["pod_ref"], format!("coding-runs/{pod_name}"));
    assert_eq!(opened["pod_phase"], "running");
    assert_eq!(opened["reconstructed"], false);
    assert_eq!(opened["in_memory_state_lost"], false);
    assert_eq!(opened["reused"], false);
    assert_eq!(opened["resources"]["cpu"], 2);
    assert_eq!(opened["resources"]["memory_mi"], 4096);
    assert_eq!(opened["resources"]["disk_gi"], 20);
    assert_eq!(opened["workdir"], ".");
    assert!(
        opened["started_at"]
            .as_str()
            .is_some_and(|value| value.ends_with('Z'))
    );
    assert!(
        opened["last_used_at"]
            .as_str()
            .is_some_and(|value| value.ends_with('Z'))
    );
    assert!(
        opened["created_at"]
            .as_str()
            .is_some_and(|value| value.ends_with('Z'))
    );
    let remaining_idle = opened["remaining_idle_seconds"].as_i64().expect("idle");
    let remaining_max = opened["remaining_max_seconds"].as_i64().expect("max");
    assert!((1..=86_400).contains(&remaining_idle), "{remaining_idle}");
    assert!((1..=604_800).contains(&remaining_max), "{remaining_max}");
    assert_eq!(mock.manifests().len(), 1);
    let manifest = &mock.manifests()[0];
    assert_eq!(manifest["metadata"]["name"], pod_name.as_str());
    assert_eq!(
        manifest["metadata"]["annotations"]["coding.io/tenant"],
        TENANT
    );
    assert_eq!(
        manifest["metadata"]["annotations"]["coding.io/workspace"],
        workspace_id.as_str()
    );
    assert_eq!(
        manifest["metadata"]["annotations"]["coding.io/revision"],
        "3"
    );
    assert_eq!(manifest["spec"]["containers"][0]["image"], IMAGE_A);
    assert_eq!(
        mock.stdins().len(),
        1,
        "checkout materialisation archive sent"
    );

    let status = post_json(&state, "/api/dev-envs/status", json!({"id": id})).await;
    assert_eq!(status.status(), StatusCode::OK);
    let status_body = body_json(status).await;
    assert_eq!(status_body["id"], id.as_str());
    assert_eq!(status_body["state"], "running");
    assert_eq!(status_body["revision"], 3);
    assert_eq!(status_body["image_digest"], DIGEST_A);
    assert_eq!(status_body["pod_ref"], format!("coding-runs/{pod_name}"));
    assert_eq!(status_body["started_at"], opened["started_at"]);
    assert!(
        status_body["remaining_idle_seconds"]
            .as_i64()
            .is_some_and(|value| value <= remaining_idle && value > 0)
    );

    let reopened = open_container(&state, &workspace_id).await;
    assert_eq!(reopened["id"], id.as_str());
    assert_eq!(reopened["reused"], true);
    assert_eq!(reopened["reconstructed"], false);
    assert_eq!(reopened["in_memory_state_lost"], false);
    assert_eq!(
        mock.manifests().len(),
        1,
        "open reused the running container"
    );

    db.finish().await;
}

/// Two files with identical content share one content-addressed blob. Opening the dev container
/// must materialise both; consuming the shared blob for the first file left the second file
/// looking for a missing blob (`tree_load_failed` — live 2026-12-25 on care-bus-agents, whose
/// `web/src/lib/api/fixtures/procedure_published.json` and `procedure_version.json` are identical).
#[tokio::test]
async fn dev_container_open_handles_files_sharing_one_blob() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (mock, url) = dev_kube::MockKube::spawn().await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, _revision) = create_manifest_workspace(
        &db.pool,
        &[
            ("fixtures/procedure_published.json", "{\"id\":1}\n"),
            ("fixtures/procedure_version.json", "{\"id\":1}\n"),
            ("README.md", "# demo\n"),
        ],
        json!({}),
    )
    .await;

    let opened = open_container(&state, &workspace_id).await;
    assert_eq!(opened["state"], "running", "{opened}");
    assert_eq!(opened["last_error"], Value::Null, "{opened}");

    let archives = mock.stdins();
    assert_eq!(archives.len(), 1, "checkout materialisation archive sent");
    let dir = unique_temp_dir("shared-blob");
    source_archive::unpack(&archives[0], &dir).expect("unpack checkout archive");
    for path in [
        "fixtures/procedure_published.json",
        "fixtures/procedure_version.json",
    ] {
        assert_eq!(
            std::fs::read_to_string(dir.join(path)).expect("duplicate-content file materialised"),
            "{\"id\":1}\n",
            "{path}"
        );
    }
    std::fs::remove_dir_all(&dir).expect("remove temp checkout");
    db.finish().await;
}

/// `resolve` at an explicit historical revision loads that revision's tree; files sharing one
/// blob must all be present there too.
#[tokio::test]
async fn dev_env_resolve_historical_revision_handles_shared_blob() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision) = create_manifest_workspace(
        &db.pool,
        &[("fixtures/a.json", "same\n"), ("fixtures/b.json", "same\n")],
        json!({}),
    )
    .await;
    assert_eq!(revision, 1);
    let revision = apply_write(&db.pool, &workspace_id, revision, "README.md", "v2\n").await;
    assert_eq!(revision, 2);

    let resolved = resolve(&state, json!({"workspace_id": workspace_id, "revision": 1})).await;
    assert_eq!(resolved.status(), StatusCode::OK);
    let body = body_json(resolved).await;
    assert_eq!(body["revision"], 1);
    assert_eq!(body["image"], IMAGE_A);

    db.finish().await;
}

/// `dev_env.sync` archives everything under `/workspace` except `.git`, so build caches written
/// into the checkout by default show up as added files: in a repository without `.gitignore`, a
/// `cargo check` in a dev container reported 15 `target/` files (probe 2026-12-25). The Pod
/// environment keeps cargo's target directory and Python bytecode caches on the `/tmp` scratch
/// volume instead.
// @verify=CC-DEVENV-SYNC-01
#[tokio::test]
async fn dev_container_pod_manifest_defaults_build_outputs_outside_workspace() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (mock, url) = dev_kube::MockKube::spawn().await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, _revision) =
        create_manifest_workspace(&db.pool, &[("README.md", "# demo\n")], json!({})).await;

    let opened = open_container(&state, &workspace_id).await;
    assert_eq!(opened["state"], "running", "{opened}");
    let manifest = &mock.manifests()[0];
    assert_no_credentials_in_manifest(manifest);
    let env = manifest_env_entries(manifest);
    let cargo_target: Vec<&str> = env
        .iter()
        .filter(|(name, _)| name == "CARGO_TARGET_DIR")
        .map(|(_, value)| value.as_str())
        .collect();
    assert_eq!(cargo_target, vec!["/tmp/cargo-target"], "{env:?}");
    assert!(
        !cargo_target[0].starts_with("/workspace"),
        "cargo target dir stays out of the checkout: {env:?}"
    );
    let bytecode: Vec<&str> = env
        .iter()
        .filter(|(name, _)| name == "PYTHONDONTWRITEBYTECODE")
        .map(|(_, value)| value.as_str())
        .collect();
    assert_eq!(bytecode, vec!["1"], "{env:?}");
    // The scratch volume that holds /tmp/cargo-target follows the workspace disk_gi (default 20),
    // so a large cargo target cannot outgrow the cap and get the Pod (and unsynced edits) evicted.
    let volumes = manifest["spec"]["volumes"].as_array().expect("volumes");
    assert_eq!(volumes[0]["name"], "workspace");
    assert_eq!(volumes[0]["emptyDir"]["sizeLimit"], "20Gi");
    assert_eq!(volumes[1]["name"], "scratch");
    assert_eq!(volumes[1]["emptyDir"]["sizeLimit"], "20Gi");

    db.finish().await;
}

/// An explicit spec `env` entry wins over the build-output defaults: the variable appears exactly
/// once, with the spec's value.
// @verify=CC-DEVENV-SYNC-02
#[tokio::test]
async fn dev_container_pod_manifest_keeps_explicit_spec_env() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (mock, url) = dev_kube::MockKube::spawn().await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let manifest = json!({
        "image": IMAGE_A,
        "env": [
            {"name": "CARGO_TARGET_DIR", "value": "/tmp/spec-target"},
            {"name": "PYTHONDONTWRITEBYTECODE", "value": "0"}
        ]
    })
    .to_string();
    let (workspace_id, _revision) = create_workspace(
        &db.pool,
        &[
            (MANIFEST_PATH, manifest.as_str()),
            ("README.md", "# demo\n"),
        ],
    )
    .await;

    let opened = open_container(&state, &workspace_id).await;
    assert_eq!(opened["state"], "running", "{opened}");
    let pod = &mock.manifests()[0];
    assert_no_credentials_in_manifest(pod);
    let env = manifest_env_entries(pod);
    for (name, value) in [
        ("CARGO_TARGET_DIR", "/tmp/spec-target"),
        ("PYTHONDONTWRITEBYTECODE", "0"),
    ] {
        let entries: Vec<&str> = env
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, val)| val.as_str())
            .collect();
        assert_eq!(
            entries,
            vec![value],
            "{name} appears once with the spec value: {env:?}"
        );
    }

    db.finish().await;
}

/// A workspace file whose blob is absent from `workspace_blobs` is a deterministic error: the
/// loaders (`load_snapshot`, `load_workspace_tree`, `load_tree_at`, all through
/// `workspace_store::tree_from_files`) must answer a coded non-retryable error, not 503
/// `unavailable` (which the MCP adapter classifies `infra_transient`, retryable: true).
// @verify=CC-DEVENV-BLOB-01
#[tokio::test]
async fn dev_env_resolve_missing_blob_returns_deterministic_error() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, _revision) =
        create_manifest_workspace(&db.pool, &[("README.md", "# demo\n")], json!({})).await;
    // `workspace_files` carries no blob foreign key (the revision manifest does), so a metadata
    // row whose content-addressed blob is gone models a genuinely missing blob.
    sqlx::query(
        "INSERT INTO workspace_files (tenant_id, workspace_id, path, sha256, size, mode, is_binary) \
         VALUES ($1, $2::uuid, 'ghost.txt', $3, 0, 420, false)",
    )
    .bind(TENANT)
    .bind(&workspace_id)
    .bind("0".repeat(64))
    .execute(&db.pool)
    .await
    .expect("insert dangling workspace_files row");

    let resolved = resolve(&state, json!({"workspace_id": workspace_id})).await;
    assert_eq!(
        resolved.status(),
        StatusCode::CONFLICT,
        "a missing blob is a deterministic conflict, not 503"
    );
    let body = body_json(resolved).await;
    assert_eq!(error_code(&body), "workspace_blob_missing", "{body}");
    assert_eq!(body["error"]["retryable"], false, "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("ghost.txt"),
        "{body}"
    );

    let opened = post_json(
        &state,
        "/api/dev-envs/open",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(
        opened.status(),
        StatusCode::CONFLICT,
        "open answers the same deterministic error"
    );
    let opened_body = body_json(opened).await;
    assert_eq!(
        error_code(&opened_body),
        "workspace_blob_missing",
        "{opened_body}"
    );
    assert_eq!(opened_body["error"]["retryable"], false, "{opened_body}");

    db.finish().await;
}

/// A blob referenced only by a historical revision (deleted from `workspace_blobs` while the
/// current tree is intact) fails the same deterministic way when `resolve` asks for that
/// revision: `load_workspace_tree`'s revision branch (and `load_tree_at`) report
/// `workspace_blob_missing`, 409, non-retryable.
// @verify=CC-DEVENV-BLOB-02
#[tokio::test]
async fn dev_env_resolve_historical_revision_missing_blob_returns_deterministic_error() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision) =
        create_manifest_workspace(&db.pool, &[("notes.txt", "v1 content\n")], json!({})).await;
    assert_eq!(revision, 1);
    let revision = apply_write(
        &db.pool,
        &workspace_id,
        revision,
        "notes.txt",
        "v2 content\n",
    )
    .await;
    assert_eq!(revision, 2);

    // The revision manifest holds a foreign key to workspace_blobs; drop it in this isolated test
    // schema so the revision-1 blob can be deleted while revision 1's file row still references
    // it.
    let constraint: String = sqlx::query_scalar(
        "SELECT conname FROM pg_constraint \
         WHERE conrelid = 'workspace_revision_files'::regclass AND contype = 'f' \
           AND confrelid = 'workspace_blobs'::regclass",
    )
    .fetch_one(&db.pool)
    .await
    .expect("revision-file blob foreign key");
    sqlx::query(AssertSqlSafe(format!(
        "ALTER TABLE workspace_revision_files DROP CONSTRAINT \"{constraint}\""
    )))
    .execute(&db.pool)
    .await
    .expect("drop blob foreign key");
    let old_sha = sha256_hex(b"v1 content\n");
    let deleted = sqlx::query("DELETE FROM workspace_blobs WHERE tenant_id = $1 AND sha256 = $2")
        .bind(TENANT)
        .bind(&old_sha)
        .execute(&db.pool)
        .await
        .expect("delete revision-1 blob");
    assert_eq!(deleted.rows_affected(), 1, "revision-1 blob deleted");

    let resolved = resolve(&state, json!({"workspace_id": workspace_id, "revision": 1})).await;
    assert_eq!(
        resolved.status(),
        StatusCode::CONFLICT,
        "a missing historical blob is a deterministic conflict, not 503"
    );
    let body = body_json(resolved).await;
    assert_eq!(error_code(&body), "workspace_blob_missing", "{body}");
    assert_eq!(body["error"]["retryable"], false, "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("notes.txt"),
        "{body}"
    );

    // The current revision is intact and still resolves.
    let current = resolve(&state, json!({"workspace_id": workspace_id})).await;
    assert_eq!(current.status(), StatusCode::OK);

    db.finish().await;
}

/// A spec `workdir` in a subdirectory must not become the container `workingDir`: `/workspace` is
/// an empty `emptyDir` at container start (the checkout is materialised after the Pod is
/// `Running`), so `workingDir=/workspace/<subdir>` makes the kata shim refuse to start the
/// container (ENOENT). The container starts in `/workspace` and every exec resolves the spec
/// workdir per command once the checkout exists.
// @verify=CC-DEVENV-WORKDIR-01
#[tokio::test]
async fn dev_container_subdir_workdir_starts_in_workspace_and_execs_there() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let root = u11_local_root("workdir-subdir");
    let path_env = u11_path_env(&root);
    let (mock, url) = dev_kube::MockKube::spawn_local(&root, &[("PATH", path_env.as_str())]).await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let workspace_id = u11_workspace(
        &db.pool,
        &[
            (
                "fixtures/rust-app/Cargo.toml",
                "[package]\nname = \"demo\"\n",
            ),
            ("fixtures/rust-app/src/lib.rs", "pub fn demo() {}\n"),
        ],
        json!({"workdir": "fixtures/rust-app"}),
    )
    .await;

    let opened = open_container(&state, &workspace_id).await;
    assert_eq!(opened["state"], "running", "{opened}");
    assert_eq!(opened["workdir"], "fixtures/rust-app");
    let id = opened["id"].as_str().expect("dev env id").to_owned();
    let manifest = &mock.manifests()[0];
    let container = &manifest["spec"]["containers"][0];
    assert_eq!(
        container["workingDir"], "/workspace",
        "the container starts in the existing mount root, not the not-yet-materialised subdir: \
         {container}"
    );

    let response = post_json(
        &state,
        "/api/dev-envs/exec",
        json!({"id": id, "command": "pwd"}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["exit_code"], 0, "{body}");
    assert_eq!(body["cwd"], "fixtures/rust-app");
    let stdout = body["stdout"].as_str().expect("stdout");
    assert!(
        stdout.trim_end().ends_with("workspace/fixtures/rust-app"),
        "exec without a cwd runs in the spec workdir: {stdout:?}"
    );

    db.finish().await;
}

/// Ecosystem detection inspects the markers under the requested `workdir`, not only the tree
/// root, and records the inspected directory as the spec `workdir`.
// @verify=CC-DEVENV-WORKDIR-02
#[tokio::test]
async fn dev_env_detection_uses_workdir_markers() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    // reason: detection resolves the configured built-in profile image from the process env.
    unsafe {
        std::env::set_var("CODING_DEV_ENV_IMAGE", IMAGE_B);
        std::env::remove_var("CODING_RUNNER_IMAGE");
    }
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision) = create_workspace(
        &db.pool,
        &[
            (
                "fixtures/rust-app/Cargo.toml",
                "[package]\nname = \"demo\"\n",
            ),
            ("fixtures/rust-app/Cargo.lock", "version = 4\n"),
            ("README.md", "# monorepo\n"),
        ],
    )
    .await;

    // No root markers and no workdir hint: not defined (unchanged behaviour).
    let root_only = resolve(
        &state,
        json!({"workspace_id": workspace_id, "revision": revision}),
    )
    .await;
    assert_eq!(root_only.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        error_code(&body_json(root_only).await),
        "dev_env_not_defined"
    );

    // A lone workdir names the directory detection inspects.
    let detected = resolve(
        &state,
        json!({
            "workspace_id": workspace_id,
            "revision": revision,
            "workdir": "fixtures/rust-app"
        }),
    )
    .await;
    assert_eq!(detected.status(), StatusCode::OK);
    let body = body_json(detected).await;
    assert_eq!(body["contract"], "coding.dev_env_spec/1");
    assert_eq!(body["provenance"], "detected");
    assert_eq!(body["profile"], "rust");
    assert_eq!(body["toolchains"], json!(["rust"]));
    assert_eq!(body["workdir"], "fixtures/rust-app");
    assert_eq!(body["image"], IMAGE_B);
    assert_eq!(body["image_digest"], DIGEST_B);

    // A workdir without markers is not defined either.
    let empty = resolve(
        &state,
        json!({
            "workspace_id": workspace_id,
            "revision": revision,
            "workdir": "fixtures/nothing-here"
        }),
    )
    .await;
    assert_eq!(empty.status(), StatusCode::BAD_REQUEST);
    let empty_body = body_json(empty).await;
    assert_eq!(error_code(&empty_body), "dev_env_not_defined");
    assert_eq!(
        empty_body["error"]["details"]["workdir"],
        "fixtures/nothing-here"
    );

    db.finish().await;
}

/// The workdir of a detected spec survives the open-time re-resolution (which re-runs detection)
/// and the Pod starts with `workingDir` `/workspace`.
// @verify=CC-DEVENV-WORKDIR-03
#[tokio::test]
async fn dev_env_detection_workdir_persists_through_open() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (mock, url) = dev_kube::MockKube::spawn().await;
    configure_kube_env(&url);
    unsafe {
        std::env::set_var("CODING_DEV_ENV_IMAGE", IMAGE_B);
    }
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision) = create_workspace(
        &db.pool,
        &[
            (
                "fixtures/rust-app/Cargo.toml",
                "[package]\nname = \"demo\"\n",
            ),
            ("fixtures/rust-app/Cargo.lock", "version = 4\n"),
        ],
    )
    .await;
    let resolved = resolve(
        &state,
        json!({
            "workspace_id": workspace_id,
            "revision": revision,
            "workdir": "fixtures/rust-app"
        }),
    )
    .await;
    assert_eq!(resolved.status(), StatusCode::OK);
    assert_eq!(body_json(resolved).await["workdir"], "fixtures/rust-app");

    let opened = open_container(&state, &workspace_id).await;
    assert_eq!(opened["state"], "running", "{opened}");
    assert_eq!(opened["provenance"], "detected");
    assert_eq!(opened["workdir"], "fixtures/rust-app");
    let manifest = &mock.manifests()[0];
    let container = &manifest["spec"]["containers"][0];
    assert_eq!(container["workingDir"], "/workspace", "{container}");

    unsafe {
        std::env::remove_var("CODING_DEV_ENV_IMAGE");
    }
    db.finish().await;
}

/// A workdir hint is validated like any spec workdir, and root detection stays the default when
/// no workdir is given or the workdir is ".".
// @verify=CC-DEVENV-WORKDIR-04
#[tokio::test]
async fn dev_env_detection_workdir_hint_is_validated() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    // reason: detection resolves the configured built-in profile image from the process env.
    unsafe {
        std::env::set_var("CODING_DEV_ENV_IMAGE", IMAGE_B);
        std::env::remove_var("CODING_RUNNER_IMAGE");
    }
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision) = create_workspace(
        &db.pool,
        &[
            ("pyproject.toml", "[project]\nname = \"demo\"\n"),
            ("uv.lock", "version = 1\n"),
        ],
    )
    .await;

    for body in [
        json!({"workspace_id": workspace_id, "revision": revision}),
        json!({"workspace_id": workspace_id, "revision": revision, "workdir": "."}),
    ] {
        let response = resolve(&state, body).await;
        assert_eq!(response.status(), StatusCode::OK);
        let resolved = body_json(response).await;
        assert_eq!(resolved["provenance"], "detected");
        assert_eq!(resolved["profile"], "python");
        assert_eq!(resolved["workdir"], ".");
    }

    let escaping = resolve(
        &state,
        json!({"workspace_id": workspace_id, "revision": revision, "workdir": "../escape"}),
    )
    .await;
    assert_eq!(escaping.status(), StatusCode::BAD_REQUEST);
    let body = body_json(escaping).await;
    assert_eq!(error_code(&body), "dev_env_invalid");
    let message = body["error"]["message"].as_str().unwrap_or_default();
    let field = error_field(&body);
    assert!(
        message.contains("workdir") || field.contains("workdir"),
        "message={message:?} field={field:?}"
    );

    db.finish().await;
}

/// A caller definition that names an image and a subdirectory workdir is still a caller
/// definition (provenance caller), not a detection hint.
// @verify=CC-DEVENV-WORKDIR-05
#[tokio::test]
async fn dev_env_caller_definition_with_subdir_workdir_unchanged() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, _revision) = create_workspace(
        &db.pool,
        &[(
            "fixtures/rust-app/Cargo.toml",
            "[package]\nname = \"demo\"\n",
        )],
    )
    .await;

    let response = resolve(
        &state,
        json!({
            "workspace_id": workspace_id,
            "image": IMAGE_B,
            "workdir": "fixtures/rust-app"
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["provenance"], "caller");
    assert_eq!(body["image"], IMAGE_B);
    assert_eq!(body["image_digest"], DIGEST_B);
    assert_eq!(body["workdir"], "fixtures/rust-app");

    db.finish().await;
}

// @verify=CC-U10-02
#[tokio::test]
async fn dev_container_close_delete_and_reap_teardown() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (mock, url) = dev_kube::MockKube::spawn().await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, _revision) =
        create_manifest_workspace(&db.pool, &[("README.md", "# demo\n")], json!({})).await;

    let opened = open_container(&state, &workspace_id).await;
    let id = opened["id"].as_str().expect("dev env id").to_owned();
    let pod_name = opened["pod_name"].as_str().expect("pod name").to_owned();
    assert!(mock.pod_exists(&pod_name));

    let closed = post_json(&state, "/api/dev-envs/close", json!({"id": id})).await;
    assert_eq!(closed.status(), StatusCode::OK);
    let closed_body = body_json(closed).await;
    assert_eq!(closed_body["state"], "closed");
    assert_eq!(closed_body["closed"], true);
    assert_eq!(closed_body["verified_absent"], true);
    assert!(!mock.pod_exists(&pod_name), "close deleted the Pod");
    assert!(mock.deleted().iter().any(|name| name == &pod_name));

    let status = post_json(&state, "/api/dev-envs/status", json!({"id": id})).await;
    assert_eq!(status.status(), StatusCode::OK);
    let status_body = body_json(status).await;
    assert_eq!(status_body["state"], "closed");
    assert_eq!(status_body["pod_phase"], "gone");

    let reconstructed = open_container(&state, &workspace_id).await;
    assert_eq!(reconstructed["state"], "running");
    assert_eq!(reconstructed["reconstructed"], true);
    assert_eq!(reconstructed["in_memory_state_lost"], true);
    assert_eq!(reconstructed["reused"], false);
    assert_eq!(reconstructed["id"], id.as_str());
    assert!(mock.pod_exists(&pod_name));
    assert_eq!(mock.manifests().len(), 2);
    assert_eq!(mock.stdins().len(), 2, "checkout materialised again");

    let reopened = post_json(
        &state,
        "/api/dev-envs/reopen",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(reopened.status(), StatusCode::OK);
    let reopened_body = body_json(reopened).await;
    assert_eq!(reopened_body["state"], "starting");
    assert_eq!(reopened_body["reconstructed"], true);
    assert_eq!(reopened_body["in_memory_state_lost"], true);
    let reopened_body = wait_container_running(&state, id.as_str()).await;
    assert_eq!(reopened_body["state"], "running");
    assert_eq!(mock.manifests().len(), 3);
    assert!(mock.pod_exists(&pod_name));

    // Move the activity and start clocks back 25 hours: past the 24 h idle bound, inside the 7 d
    // maximum, so the reaper tears the container down and records `reaped`.
    sqlx::query(
        "UPDATE workspace_dev_envs \
         SET started_at = started_at - interval '25 hours', \
             last_used = last_used - interval '25 hours', \
             expires_at = expires_at - interval '25 hours' \
         WHERE tenant_id = $1 AND id = $2::uuid",
    )
    .bind(TENANT)
    .bind(&id)
    .execute(&db.pool)
    .await
    .expect("age dev container");
    let reaped = post_json(&state, "/api/dev-envs/reap", json!({})).await;
    assert_eq!(reaped.status(), StatusCode::OK);
    let reaped_body = body_json(reaped).await;
    assert_eq!(reaped_body["reaped"], 1);
    assert_eq!(reaped_body["verified_absent"], 1);
    assert_eq!(reaped_body["failed"], 0);
    assert_eq!(reaped_body["containers"][0]["id"], id.as_str());
    assert_eq!(reaped_body["containers"][0]["previous_state"], "running");
    assert_eq!(reaped_body["containers"][0]["state"], "reaped");
    assert!(!mock.pod_exists(&pod_name), "reaper deleted the Pod");
    let (state_row, reason): (String, Option<String>) = sqlx::query_as(
        "SELECT state, close_reason FROM workspace_dev_envs \
         WHERE tenant_id = $1 AND id = $2::uuid",
    )
    .bind(TENANT)
    .bind(&id)
    .fetch_one(&db.pool)
    .await
    .expect("reaped row");
    assert_eq!(state_row, "reaped");
    assert_eq!(reason.as_deref(), Some("idle_timeout"));

    let after_reap = open_container(&state, &workspace_id).await;
    assert_eq!(after_reap["state"], "running");
    assert_eq!(after_reap["reconstructed"], true);
    assert_eq!(after_reap["in_memory_state_lost"], true);
    assert!(mock.pod_exists(&pod_name));

    // Deleting the workspace tears the dev container down with it and removes its row.
    let deleted = post_json(
        &state,
        "/api/workspaces/delete",
        json!({"id": workspace_id}),
    )
    .await;
    assert_eq!(deleted.status(), StatusCode::OK);
    assert_eq!(body_json(deleted).await["deleted"], true);
    assert!(
        !mock.pod_exists(&pod_name),
        "workspace delete tore the dev container Pod down"
    );
    assert_eq!(dev_env_rows(&db.pool, &workspace_id).await, 0);
    let gone = post_json(&state, "/api/dev-envs/status", json!({"id": id})).await;
    assert_eq!(gone.status(), StatusCode::NOT_FOUND);
    assert_eq!(error_code(&body_json(gone).await), "dev_env_not_found");

    db.finish().await;
}

// @verify=CC-U10-03
#[tokio::test]
async fn dev_container_sync_returns_and_applies_changes() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (mock, url) = dev_kube::MockKube::spawn().await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let manifest = manifest_for(&json!({}));
    let (workspace_id, revision) = create_manifest_workspace(
        &db.pool,
        &[("README.md", "# demo\n"), ("old.txt", "old\n")],
        json!({}),
    )
    .await;
    assert_eq!(revision, 1);

    let opened = open_container(&state, &workspace_id).await;
    let id = opened["id"].as_str().expect("dev env id").to_owned();
    assert_eq!(opened["revision"], 1);

    mock.push_exec(dev_kube::ExecReply::success(tar_base64(&[
        (MANIFEST_PATH, manifest.as_str()),
        ("README.md", "# demo\nedited in container\n"),
        ("new.txt", "created in container\n"),
    ])));
    let synced = post_json(
        &state,
        "/api/dev-envs/sync",
        json!({"id": id, "expected_revision": 1, "apply": true}),
    )
    .await;
    assert_eq!(synced.status(), StatusCode::OK);
    let body = body_json(synced).await;
    assert_eq!(body["applied"], true);
    assert_eq!(body["advanced"], true);
    assert_eq!(body["expected_revision"], 1);
    assert_eq!(body["revision"], 2);
    assert_eq!(body["base_revision"], 1);
    assert_eq!(body["added"], json!(["new.txt"]));
    assert_eq!(body["modified"], json!(["README.md"]));
    assert_eq!(body["deleted"], json!(["old.txt"]));
    assert_eq!(body["truncated"], false);
    let files = body["files"].as_array().expect("files");
    assert_eq!(files.len(), 2);
    let readme = files
        .iter()
        .find(|file| file["path"] == "README.md")
        .expect("modified file entry");
    assert_eq!(readme["status"], "modified");
    assert_eq!(readme["encoding"], "gzip+base64");
    assert_eq!(
        decode_sync_file(readme["data"].as_str().expect("readme data")),
        "# demo\nedited in container\n"
    );
    let added = files
        .iter()
        .find(|file| file["path"] == "new.txt")
        .expect("added file entry");
    assert_eq!(added["status"], "added");
    assert_eq!(
        decode_sync_file(added["data"].as_str().expect("new data")),
        "created in container\n"
    );

    let status = post_json(&state, "/api/dev-envs/status", json!({"id": id})).await;
    assert_eq!(status.status(), StatusCode::OK);
    let status_body = body_json(status).await;
    assert_eq!(status_body["revision"], 2);
    assert_eq!(status_body["synced_revision"], 2);
    let (meta, tree) = workspace_store::load_snapshot(&db.pool, TENANT, &workspace_id)
        .await
        .expect("workspace snapshot");
    assert_eq!(meta.revision, 2);
    assert_eq!(
        tree.get("README.md").map(|file| file.data.as_slice()),
        Some(b"# demo\nedited in container\n".as_slice())
    );
    assert_eq!(
        tree.get("new.txt").map(|file| file.data.as_slice()),
        Some(b"created in container\n".as_slice())
    );
    assert!(!tree.contains_key("old.txt"));

    // A second sync against the advanced base finds no further changes.
    mock.push_exec(dev_kube::ExecReply::success(tar_base64(&[
        (MANIFEST_PATH, manifest.as_str()),
        ("README.md", "# demo\nedited in container\n"),
        ("new.txt", "created in container\n"),
    ])));
    let again = post_json(
        &state,
        "/api/dev-envs/sync",
        json!({"id": id, "expected_revision": 2, "apply": true}),
    )
    .await;
    assert_eq!(again.status(), StatusCode::OK);
    let again_body = body_json(again).await;
    assert_eq!(again_body["applied"], true);
    assert_eq!(again_body["advanced"], false);
    assert_eq!(again_body["revision"], 2);
    assert_eq!(again_body["added"], json!([]));
    assert_eq!(again_body["modified"], json!([]));
    assert_eq!(again_body["deleted"], json!([]));

    db.finish().await;
}

// @verify=CC-U10-04
#[tokio::test]
async fn dev_container_sync_guards_revision_and_read_only_roots() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (mock, url) = dev_kube::MockKube::spawn().await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let manifest = manifest_for(&json!({}));
    let (workspace_id, revision) = create_manifest_workspace(
        &db.pool,
        &[
            ("README.md", "# demo\n"),
            ("protected/app.py", "original\n"),
        ],
        json!({}),
    )
    .await;
    sqlx::query(
        "INSERT INTO workspace_roots (tenant_id, workspace_id, root, origin_kind, read_only) \
         VALUES ($1, $2::uuid, 'protected', 'upload', true)",
    )
    .bind(TENANT)
    .bind(&workspace_id)
    .execute(&db.pool)
    .await
    .expect("insert read-only root");

    let opened = open_container(&state, &workspace_id).await;
    let id = opened["id"].as_str().expect("dev env id").to_owned();
    assert_eq!(opened["revision"], revision);
    let exec_after_open = mock.exec_count();

    let moved = apply_write(
        &db.pool,
        &workspace_id,
        revision,
        "README.md",
        "# demo\nmoved\n",
    )
    .await;
    assert_eq!(moved, revision + 1);

    let stale = post_json(
        &state,
        "/api/dev-envs/sync",
        json!({"id": id, "expected_revision": revision, "apply": true}),
    )
    .await;
    assert_eq!(stale.status(), StatusCode::CONFLICT);
    assert_eq!(error_code(&body_json(stale).await), "revision_conflict");
    assert_eq!(workspace_revision(&state, &workspace_id).await, moved);
    assert_eq!(
        mock.exec_count(),
        exec_after_open,
        "stale sync never read the container"
    );

    let container_files = [
        (MANIFEST_PATH, manifest.as_str()),
        ("README.md", "# demo\ncontainer edit\n"),
        ("protected/app.py", "protected changed content\n"),
    ];
    mock.push_exec(dev_kube::ExecReply::success(tar_base64(&container_files)));
    let dry = post_json(
        &state,
        "/api/dev-envs/sync",
        json!({"id": id, "expected_revision": moved, "apply": false}),
    )
    .await;
    assert_eq!(dry.status(), StatusCode::OK);
    let dry_body = body_json(dry).await;
    assert_eq!(dry_body["applied"], false);
    assert_eq!(dry_body["revision"], moved);
    assert_eq!(dry_body["modified"], json!(["README.md"]));
    assert_eq!(dry_body["added"], json!([]));
    assert_eq!(dry_body["deleted"], json!([]));
    let files = dry_body["files"].as_array().expect("files");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["path"], "README.md");
    let serialized = dry_body.to_string();
    assert!(!serialized.contains("protected/app.py"), "{serialized}");
    assert!(!serialized.contains("protected changed content"));
    assert!(!files.iter().any(|file| file["path"] == "protected/app.py"));

    mock.push_exec(dev_kube::ExecReply::success(tar_base64(&container_files)));
    let applied = post_json(
        &state,
        "/api/dev-envs/sync",
        json!({"id": id, "expected_revision": moved, "apply": true}),
    )
    .await;
    assert_eq!(applied.status(), StatusCode::OK);
    let applied_body = body_json(applied).await;
    assert_eq!(applied_body["applied"], true);
    assert_eq!(applied_body["advanced"], true);
    assert_eq!(applied_body["revision"], moved + 1);
    let (_, tree) = workspace_store::load_snapshot(&db.pool, TENANT, &workspace_id)
        .await
        .expect("workspace snapshot");
    assert_eq!(
        tree.get("README.md").map(|file| file.data.as_slice()),
        Some(b"# demo\ncontainer edit\n".as_slice())
    );
    assert_eq!(
        tree.get("protected/app.py")
            .map(|file| file.data.as_slice()),
        Some(b"original\n".as_slice()),
        "read-only file is never applied"
    );

    db.finish().await;
}

// @verify=CC-U10-05
#[tokio::test]
async fn dev_container_git_history_and_no_credentials_in_pod() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (mock, url) = dev_kube::MockKube::spawn().await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    // The workspace base repository must be on the tenant's allowlist rows; no App row is needed
    // to materialise the checkout from the stored tree (zero GitHub calls, no credential).
    tenant_seed::seed_tenant_allowlists(&db.pool, TENANT, &["fixture/repo"], &[], None, &[]).await;
    let manifest = manifest_for(&json!({}));
    let mut tree = Tree::new();
    for (path, text) in [
        (MANIFEST_PATH, manifest.as_str()),
        ("README.md", "# base\n"),
        ("src/main.py", "print('base')\n"),
    ] {
        tree.insert(
            path.to_owned(),
            TreeFile::regular(text.as_bytes().to_vec(), false),
        );
    }
    let meta = workspace_store::create(
        &db.pool,
        TENANT,
        Some("dev-container-git"),
        NewWorkspaceBase {
            kind: "git",
            repo: Some("fixture/repo"),
            git_ref: Some("main"),
            commit: Some(GIT_BASE_COMMIT),
        },
        &tree,
    )
    .await
    .expect("create git workspace");
    let workspace_id = meta.id;
    let revision = apply_write(
        &db.pool,
        &workspace_id,
        meta.revision,
        "README.md",
        "# base\nworkspace edit\n",
    )
    .await;
    assert_eq!(revision, 2);

    let opened = open_container(&state, &workspace_id).await;
    assert_eq!(opened["state"], "running");
    assert_eq!(opened["revision"], 2);

    let manifests = mock.manifests();
    assert_eq!(manifests.len(), 1);
    let pod = &manifests[0];
    assert_no_credentials_in_manifest(pod);
    assert_eq!(pod["spec"]["automountServiceAccountToken"], false);
    assert_eq!(
        pod["spec"]["containers"][0]["volumeMounts"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );

    let (mirror_rows,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM workspace_dev_mirrors WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(TENANT)
    .bind(&workspace_id)
    .fetch_one(&db.pool)
    .await
    .expect("mirror row count");
    assert_eq!(mirror_rows, 1, "bounded bare mirror recorded server-side");

    let archives = mock.stdins();
    assert_eq!(archives.len(), 1);
    let dir = unique_temp_dir("checkout");
    source_archive::unpack(&archives[0], &dir).expect("unpack checkout archive");
    assert_eq!(
        std::fs::read_to_string(dir.join("README.md")).expect("README"),
        "# base\nworkspace edit\n"
    );
    let config = std::fs::read_to_string(dir.join(".git/config")).expect(".git config");
    assert!(config.contains("/workspace/.git/mirror.git"), "{config}");
    assert!(!config.contains("github.com"), "{config}");
    assert!(!config.to_ascii_lowercase().contains("token"), "{config}");

    assert_eq!(git_ok(&dir, &["status", "--porcelain"]).trim(), "");
    let log = git_ok(&dir, &["log", "-1", "--format=%s"]);
    assert!(log.contains("workspace revision 2"), "{log}");
    assert_eq!(git_ok(&dir, &["diff"]).trim(), "");
    let merge_base = git_ok(&dir, &["merge-base", "HEAD", "origin/main"])
        .trim()
        .to_owned();
    assert_eq!(merge_base.len(), 40, "{merge_base}");
    let origin_main = git_ok(&dir, &["rev-parse", "origin/main"])
        .trim()
        .to_owned();
    assert_eq!(merge_base, origin_main);
    let head = git_ok(&dir, &["rev-parse", "HEAD"]).trim().to_owned();
    assert_ne!(
        head, merge_base,
        "workspace revision commit descends from base"
    );
    let show = git_ok(&dir, &["show", "--stat", "--format=", "origin/main"]);
    assert!(show.contains("README.md"), "{show}");
    assert!(show.contains("src/main.py"), "{show}");

    std::fs::write(dir.join("README.md"), "# base\nworkspace edit\ndirty\n")
        .expect("edit checkout");
    let diff = git_ok(&dir, &["diff", "--", "README.md"]);
    assert!(diff.contains("dirty"), "{diff}");
    assert!(
        git_ok(&dir, &["status", "--porcelain"]).contains("README.md"),
        "git status sees the edit"
    );

    std::fs::remove_dir_all(&dir).expect("remove temp checkout");
    db.finish().await;
}

// @verify=CC-U10-06
#[tokio::test]
async fn dev_container_sandbox_and_resource_ceiling() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (mock, url) = dev_kube::MockKube::spawn().await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);

    let (over_workspace, _over_revision) = create_manifest_workspace(
        &db.pool,
        &[("README.md", "# over ceiling\n")],
        json!({"cpu": 2, "memory_mi": 16_384, "disk_gi": 20}),
    )
    .await;
    let refused = post_json(
        &state,
        "/api/dev-envs/open",
        json!({"workspace_id": over_workspace}),
    )
    .await;
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let refused_body = body_json(refused).await;
    assert_eq!(error_code(&refused_body), "dev_env_resource_ceiling");
    assert_eq!(
        refused_body["error"]["details"]["field"],
        "resources.memory_mi"
    );
    assert_eq!(refused_body["error"]["details"]["requested"], 16_384);
    assert_eq!(refused_body["error"]["details"]["ceiling"], 12_288);
    assert!(
        mock.manifests().is_empty(),
        "over-ceiling open created no Pod"
    );
    let (state_row, pod_name): (String, Option<String>) = sqlx::query_as(
        "SELECT state, pod_name FROM workspace_dev_envs \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(TENANT)
    .bind(&over_workspace)
    .fetch_one(&db.pool)
    .await
    .expect("refused row");
    assert_eq!(state_row, "stopped");
    assert!(pod_name.is_none());

    let (workspace_id, _revision) = create_manifest_workspace(
        &db.pool,
        &[("README.md", "# within ceiling\n")],
        json!({"cpu": 2, "memory_mi": 4096, "disk_gi": 20}),
    )
    .await;
    let opened = open_container(&state, &workspace_id).await;
    assert_eq!(opened["state"], "running");
    let manifests = mock.manifests();
    assert_eq!(manifests.len(), 1);
    let manifest = &manifests[0];
    let pod_spec = &manifest["spec"];
    assert_eq!(pod_spec["runtimeClassName"], "coding-kata");
    assert_eq!(pod_spec["restartPolicy"], "Never");
    assert_eq!(pod_spec["terminationGracePeriodSeconds"], 10);
    assert_eq!(pod_spec["automountServiceAccountToken"], false);
    assert_eq!(pod_spec["enableServiceLinks"], false);
    assert_eq!(
        pod_spec["imagePullSecrets"],
        json!([{"name": "registry-pull-secret"}])
    );
    assert!(pod_spec.get("hostNetwork").is_none());
    assert!(pod_spec.get("hostPID").is_none());
    assert!(pod_spec.get("hostIPC").is_none());
    assert!(pod_spec.get("serviceAccountName").is_none());
    let pod_security = &pod_spec["securityContext"];
    assert_eq!(pod_security["runAsNonRoot"], true);
    assert_eq!(pod_security["runAsUser"], 65_532);
    assert_eq!(pod_security["runAsGroup"], 65_532);
    assert_eq!(pod_security["fsGroup"], 65_532);
    assert_eq!(pod_security["seccompProfile"]["type"], "RuntimeDefault");
    let container = &pod_spec["containers"][0];
    assert_eq!(container["name"], "dev");
    assert_eq!(container["image"], IMAGE_A);
    assert_eq!(container["workingDir"], "/workspace");
    assert_eq!(container["command"][0], "/bin/sh");
    assert_eq!(container["command"][1], "-c");
    let keepalive = container["command"][2].as_str().expect("keepalive script");
    assert!(
        keepalive.contains("dockerd-rootless.sh"),
        "rootless Docker init is present"
    );
    assert!(
        keepalive.contains("/usr/local/libexec/coding-proc-unmask")
            && keepalive.find("coding-proc-unmask") < keepalive.find("dockerd-rootless.sh"),
        "the proc-unmask helper runs before the rootless daemons start"
    );
    assert!(
        keepalive.contains("/tmp/run/docker/libnetwork"),
        "the libnetwork runtime directory is pre-created"
    );
    assert!(
        keepalive.contains("export PATH=%s"),
        "login shells re-export the image toolchain PATH"
    );
    assert!(
        keepalive.contains("[safe]") && keepalive.contains("directory = /workspace"),
        "git trusts the root-owned /workspace mount"
    );
    let security = &container["securityContext"];
    assert_eq!(security["runAsNonRoot"], true);
    assert_eq!(security["runAsUser"], 65_532);
    assert_eq!(security["allowPrivilegeEscalation"], true);
    assert_eq!(security["readOnlyRootFilesystem"], true);
    assert_eq!(security["capabilities"]["drop"], json!(["ALL"]));
    assert_eq!(
        security["capabilities"]["add"],
        json!(["SETUID", "SETGID", "DAC_OVERRIDE", "SYS_ADMIN"])
    );
    assert_eq!(security["seccompProfile"]["type"], "RuntimeDefault");
    assert_ne!(container["privileged"], true);
    let env = container["env"].as_array().expect("container env");
    let env_map: std::collections::BTreeMap<&str, &str> = env
        .iter()
        .filter_map(|entry| {
            Some((
                entry["name"].as_str()?,
                entry["value"].as_str().unwrap_or_default(),
            ))
        })
        .collect();
    assert_eq!(env_map.get("HOME"), Some(&"/tmp"));
    assert_eq!(
        env_map.get("DOCKER_HOST"),
        Some(&"unix:///tmp/run/docker.sock")
    );
    assert_eq!(env_map.get("CODING_ROOTLESS_DOCKER"), Some(&"1"));
    assert_eq!(env_map.get("CODING_WORKSPACE_ROOT"), Some(&"/workspace"));
    assert_no_secret_env(manifest);
    assert!(
        !env_map.keys().any(|name| name.starts_with("KUBERNETES_")),
        "no Kubernetes API env exists in the Pod"
    );
    assert_eq!(container["resources"]["requests"]["cpu"], "2");
    assert_eq!(container["resources"]["requests"]["memory"], "4096Mi");
    assert_eq!(container["resources"]["limits"]["cpu"], "2");
    assert_eq!(container["resources"]["limits"]["memory"], "4096Mi");
    let volumes = pod_spec["volumes"].as_array().expect("volumes");
    assert_eq!(volumes.len(), 2, "only bounded emptyDir volumes");
    for volume in volumes {
        assert!(volume.get("hostPath").is_none(), "no host mounts");
        assert!(volume["emptyDir"].is_object(), "volume is emptyDir");
    }
    assert_eq!(volumes[0]["name"], "workspace");
    assert_eq!(volumes[0]["emptyDir"]["sizeLimit"], "20Gi");
    assert_eq!(volumes[1]["name"], "scratch");
    // The scratch cap follows the workspace disk_gi (4 GiB floor): a cargo target dir under
    // /tmp/cargo-target can exceed 4 GiB, and an evicted emptyDir would also drop unsynced edits.
    assert_eq!(volumes[1]["emptyDir"]["sizeLimit"], "20Gi");
    let mounts = container["volumeMounts"].as_array().expect("mounts");
    assert_eq!(mounts.len(), 2);
    assert_eq!(mounts[0]["mountPath"], "/workspace");
    assert_eq!(mounts[1]["mountPath"], "/tmp");

    db.finish().await;
}

// @verify=CC-U10-07
#[tokio::test]
async fn dev_container_is_tenant_scoped() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (mock, url) = dev_kube::MockKube::spawn().await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, _revision) =
        create_manifest_workspace(&db.pool, &[("README.md", "# demo\n")], json!({})).await;

    let opened = open_container(&state, &workspace_id).await;
    let id = opened["id"].as_str().expect("dev env id").to_owned();
    let pod_name = opened["pod_name"].as_str().expect("pod name").to_owned();
    let forbidden = [IMAGE_A, pod_name.as_str(), "running", "coding-dev-"];

    let foreign_open = post_as(
        &state,
        OTHER_TENANT,
        "/api/dev-envs/open",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(foreign_open.status(), StatusCode::NOT_FOUND);
    let foreign_open_body = body_json(foreign_open).await;
    assert_eq!(error_code(&foreign_open_body), "workspace_not_found");
    let text = foreign_open_body.to_string();
    for needle in forbidden {
        assert!(!text.contains(needle), "{needle} leaked: {text}");
    }

    for (path, body, expected_code) in [
        (
            "/api/dev-envs/status",
            json!({"id": id}),
            "dev_env_not_found",
        ),
        (
            "/api/dev-envs/status",
            json!({"workspace_id": workspace_id}),
            "dev_env_not_found",
        ),
        (
            "/api/dev-envs/sync",
            json!({"id": id, "apply": false}),
            "dev_env_not_found",
        ),
        (
            "/api/dev-envs/sync",
            json!({"workspace_id": workspace_id}),
            "dev_env_not_found",
        ),
        (
            "/api/dev-envs/close",
            json!({"id": id}),
            "dev_env_not_found",
        ),
        (
            "/api/dev-envs/reopen",
            json!({"id": id}),
            "dev_env_not_found",
        ),
        (
            "/api/dev-envs/reopen",
            json!({"workspace_id": workspace_id}),
            "workspace_not_found",
        ),
    ] {
        let response = post_as(&state, OTHER_TENANT, path, body).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        let body = body_json(response).await;
        assert_eq!(error_code(&body), expected_code, "{path}: {body}");
        let text = body.to_string();
        for needle in forbidden {
            assert!(!text.contains(needle), "{path} leaked {needle}: {text}");
        }
    }
    assert!(
        mock.pod_exists(&pod_name),
        "foreign close never deleted the Pod"
    );

    let still = post_json(&state, "/api/dev-envs/status", json!({"id": id})).await;
    assert_eq!(still.status(), StatusCode::OK);
    let still_body = body_json(still).await;
    assert_eq!(still_body["state"], "running");
    assert_eq!(still_body["pod_name"], pod_name.as_str());
    assert_eq!(still_body["image"], IMAGE_A);

    db.finish().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// U13 — fast-gate recipes in the dev container and gateway facts (mock Kubernetes + stub GitHub)
// ─────────────────────────────────────────────────────────────────────────────

async fn create_gate_workspace(pool: &PgPool, gates: Value, files: &[(&str, &str)]) -> String {
    let manifest = json!({"image": IMAGE_A, "gates": gates}).to_string();
    let mut all: Vec<(&str, &str)> = vec![(MANIFEST_PATH, manifest.as_str())];
    all.extend_from_slice(files);
    let (workspace_id, _revision) = create_workspace(pool, &all).await;
    workspace_id
}

#[derive(Clone)]
struct CiFactStubState {
    requests: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

async fn ci_fact_stub(
    axum::extract::State(stub): axum::extract::State<CiFactStubState>,
    request: axum::extract::Request,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    let path = request.uri().path().to_owned();
    stub.requests.lock().expect("stub").push(path.clone());
    if path.starts_with("/app/installations/") {
        return axum::Json(json!({"token": "ghs_dev_env_stub"})).into_response();
    }
    if path == "/repos/acme/app/actions/runs/99" {
        return axum::Json(json!({
            "id": 99,
            "name": "CI",
            "workflow_id": 1,
            "run_number": 4,
            "event": "push",
            "status": "completed",
            "conclusion": "failure",
            "head_sha": "0123456789abcdef0123456789abcdef01234567",
            "html_url": "https://example.test/run/99"
        }))
        .into_response();
    }
    if path == "/repos/acme/app/actions/runs/99/jobs" {
        return axum::Json(json!({
            "total_count": 2,
            "jobs": [
                {
                    "id": 501,
                    "name": "unit",
                    "status": "completed",
                    "conclusion": "failure",
                    "steps": [
                        {"number": 1, "name": "checkout", "status": "completed", "conclusion": "success"},
                        {"number": 2, "name": "cargo test", "status": "completed", "conclusion": "failure"}
                    ]
                },
                {
                    "id": 502,
                    "name": "lint",
                    "status": "completed",
                    "conclusion": "success",
                    "steps": []
                }
            ]
        }))
        .into_response();
    }
    (
        StatusCode::NOT_FOUND,
        axum::Json(json!({"message": "not found"})),
    )
        .into_response()
}

async fn spawn_ci_fact_stub() -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let stub = CiFactStubState {
        requests: std::sync::Arc::clone(&requests),
    };
    let router = axum::Router::new().fallback(ci_fact_stub).with_state(stub);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub");
    let address = listener.local_addr().expect("stub address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{address}"), requests)
}

// @verify=CC-U13-01
#[tokio::test]
async fn fast_gate_recipe_returns_structured_result() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (mock, url) = dev_kube::MockKube::spawn().await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let workspace_id = create_gate_workspace(
        &db.pool,
        json!({"fast": [{"name": "unit", "argv": ["bash", "scripts/ci/fast.sh"]}]}),
        &[("scripts/ci/fast.sh", "#!/usr/bin/env bash\necho ok\n")],
    )
    .await;

    let resolved = resolve(&state, json!({"workspace_id": workspace_id})).await;
    assert_eq!(resolved.status(), StatusCode::OK);
    let resolved_body = body_json(resolved).await;
    assert_eq!(resolved_body["gates"]["fast"][0]["name"], "unit");

    let opened = open_container(&state, &workspace_id).await;
    assert_eq!(opened["state"], "running");

    mock.push_exec(dev_kube::ExecReply::success("unit tests passed\n"));
    let response = post_json(
        &state,
        "/api/dev-envs/gates",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["contract"], "coding.gate_run/1");
    assert_eq!(body["advisory"], true);
    assert_eq!(body["fast"], true);
    assert_eq!(body["status"], "pass");
    let gates = body["gates"].as_array().expect("gates");
    assert_eq!(gates.len(), 1);
    let gate = &gates[0];
    assert_eq!(gate["name"], "unit");
    assert_eq!(gate["argv"], json!(["bash", "scripts/ci/fast.sh"]));
    assert_eq!(gate["exit_code"], 0);
    assert!(gate.get("signal").is_some(), "signal field is present");
    assert!(gate["signal"].is_null());
    assert!(gate["duration_ms"].as_u64().is_some());
    assert_eq!(gate["output_tail"], "unit tests passed\n");
    assert_eq!(gate["truncated"], false);
    assert_eq!(gate["fast"], true);
    assert_eq!(gate["status"], "pass");

    let big = format!("{}TAIL-MARKER\n", "x".repeat(20_000));
    mock.push_exec(dev_kube::ExecReply {
        stdout: big,
        stderr: "boom\n".to_owned(),
        status: Some(
            r#"{"status":"Failure","reason":"NonZeroExitCode","details":{"causes":[{"reason":"ExitCode","message":"3"}]}}"#
                .to_owned(),
        ),
    });
    let failed = post_json(
        &state,
        "/api/dev-envs/gates",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(failed.status(), StatusCode::OK);
    let failed_body = body_json(failed).await;
    let gate = &failed_body["gates"][0];
    assert_eq!(gate["status"], "fail");
    assert_eq!(gate["exit_code"], 3);
    assert_eq!(gate["truncated"], true);
    let tail = gate["output_tail"].as_str().expect("tail");
    assert!(tail.len() <= coding::ci_bridge::MAX_GATE_OUTPUT_TAIL_BYTES);
    assert!(tail.contains("TAIL-MARKER"));
    assert!(tail.ends_with("boom\n"));
    assert_eq!(failed_body["status"], "fail");
    assert_eq!(failed_body["contract"], "coding.gate_run/1");
    assert_eq!(failed_body["advisory"], true);

    db.finish().await;
}

// @verify=CC-U13-02
#[tokio::test]
async fn fast_gate_is_advisory_not_ci_verdict() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (mock, url) = dev_kube::MockKube::spawn().await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let workspace_id = create_gate_workspace(
        &db.pool,
        json!({"fast": [{"name": "unit", "argv": ["bash", "scripts/ci/fast.sh"]}]}),
        &[("scripts/ci/fast.sh", "#!/usr/bin/env bash\necho ok\n")],
    )
    .await;
    let opened = open_container(&state, &workspace_id).await;
    assert_eq!(opened["state"], "running");

    mock.push_exec(dev_kube::ExecReply::success("all fast gates passed\n"));
    let response = post_json(
        &state,
        "/api/dev-envs/gates",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["contract"], "coding.gate_run/1");
    assert_eq!(body["status"], "pass");
    assert_eq!(body["advisory"], true);
    assert_eq!(body["fast"], true);
    let gate = &body["gates"][0];
    assert_eq!(gate["status"], "pass");
    assert_eq!(gate["fast"], true);
    for key in ["check_verdict", "ci_verdict", "verdict", "checks"] {
        assert!(
            body.get(key).is_none(),
            "fast-gate response must not carry {key}"
        );
        assert!(
            gate.get(key).is_none(),
            "fast-gate entry must not carry {key}"
        );
    }

    db.finish().await;
}

// @verify=CC-U13-06
#[tokio::test]
async fn gh_script_not_runnable_facts_via_gateway() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (mock, url) = dev_kube::MockKube::spawn().await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let mut state = state_for(&db.pool);
    let (stub_url, stub_requests) = spawn_ci_fact_stub().await;
    state.github_app = Some(std::sync::Arc::new(
        coding::github_app::GitHubApp::with_signer("1", "2", &stub_url, |_| Ok(vec![1u8; 256])),
    ));
    let root = tenant_seed::seed_tenant(
        &db.pool,
        TENANT,
        "1",
        "2",
        &["acme/app"],
        &["acme/app"],
        Some(&["acme/app"]),
        &[],
    )
    .await;
    state.github_key_root = Some(root.path().to_path_buf());

    let script = "#!/usr/bin/env bash\nset -eu\ngh api repos/acme/app/check-runs\n";
    let workspace_id = create_gate_workspace(
        &db.pool,
        json!({"fast": [{"name": "gh-fact", "argv": ["bash", "scripts/ci/gh.sh"]}]}),
        &[("scripts/ci/gh.sh", script)],
    )
    .await;
    let opened = open_container(&state, &workspace_id).await;
    assert_eq!(opened["state"], "running");

    let manifests = mock.manifests();
    assert_eq!(manifests.len(), 1);
    assert_no_credentials_in_manifest(&manifests[0]);
    let env = manifests[0]["spec"]["containers"][0]["env"]
        .as_array()
        .expect("container env");
    for entry in env {
        let name = entry["name"].as_str().unwrap_or_default();
        assert!(
            !name.contains("TOKEN") && !name.contains("GH_") && !name.contains("GITHUB"),
            "no gh/GitHub token in the container environment: {name}"
        );
    }

    // The container image has no `gh`: the script exits non-zero with `gh` not found.
    mock.push_exec(dev_kube::ExecReply {
        stdout: String::new(),
        stderr: "bash: line 1: gh: command not found\n".to_owned(),
        status: Some(
            r#"{"status":"Failure","reason":"NonZeroExitCode","details":{"causes":[{"reason":"ExitCode","message":"127"}]}}"#
                .to_owned(),
        ),
    });
    let gates = post_json(
        &state,
        "/api/dev-envs/gates",
        json!({"workspace_id": workspace_id, "name": "gh-fact"}),
    )
    .await;
    assert_eq!(gates.status(), StatusCode::OK);
    let gates_body = body_json(gates).await;
    assert_eq!(gates_body["gates"][0]["status"], "fail");
    assert_eq!(gates_body["gates"][0]["exit_code"], 127);
    let tail = gates_body["gates"][0]["output_tail"]
        .as_str()
        .expect("output tail");
    assert!(tail.contains("gh: command not found"), "{tail}");
    assert!(
        !tail.contains("ghs_dev_env_stub"),
        "no token is injected into the container"
    );
    assert_eq!(gates_body["advisory"], true);
    assert!(gates_body.get("check_verdict").is_none());

    // The same fact is available through the gateway op `actions_runs_get`.
    let fact = post_json(
        &state,
        "/api/github",
        json!({"op": "actions_runs_get", "repo": "acme/app", "run_id": 99}),
    )
    .await;
    assert_eq!(fact.status(), StatusCode::OK);
    let fact = body_json(fact).await;
    assert_eq!(fact["id"], 99);
    assert_eq!(fact["jobs_total_count"], 2);
    assert_eq!(fact["jobs"][0]["name"], "unit");
    assert_eq!(fact["jobs"][0]["steps"][1]["name"], "cargo test");
    let requests = stub_requests.lock().expect("stub").clone();
    assert!(
        requests
            .iter()
            .any(|path| path == "/repos/acme/app/actions/runs/99")
    );
    assert!(
        requests
            .iter()
            .any(|path| path == "/repos/acme/app/actions/runs/99/jobs")
    );

    db.finish().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// U11 — dev-container commands, services and logs (local mock Kubernetes exec + real Postgres)
// ─────────────────────────────────────────────────────────────────────────────

fn u11_local_root(tag: &str) -> std::path::PathBuf {
    let dir = unique_temp_dir(tag);
    std::fs::create_dir_all(dir.join("workspace")).expect("workspace dir");
    std::fs::create_dir_all(dir.join("tmp").join("coding-dev").join("runs")).expect("runtime dir");
    std::fs::create_dir_all(dir.join("bin")).expect("bin dir");
    dir
}

fn u11_path_env(root: &std::path::Path) -> String {
    let base = std::env::var("PATH").unwrap_or_default();
    let bin = root.join("bin");
    let bin = bin.display();
    format!("{bin}:{base}")
}

fn u11_write_tool(root: &std::path::Path, name: &str, script: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    let path = root.join("bin").join(name);
    std::fs::write(&path, script).expect("write tool");
    let mut permissions = std::fs::metadata(&path)
        .expect("tool metadata")
        .permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&path, permissions).expect("chmod tool");
}

async fn u11_workspace(pool: &PgPool, files: &[(&str, &str)], extra_manifest: Value) -> String {
    let mut manifest = json!({"image": IMAGE_A});
    if let Value::Object(extra) = extra_manifest
        && let Value::Object(target) = &mut manifest
    {
        for (key, value) in extra {
            target.insert(key, value);
        }
    }
    let manifest_text = manifest.to_string();
    let mut all: Vec<(&str, &str)> = vec![(MANIFEST_PATH, manifest_text.as_str())];
    all.extend_from_slice(files);
    let (workspace_id, _revision) = create_workspace(pool, &all).await;
    workspace_id
}

async fn u11_wait_for<F>(mut check: F, timeout: std::time::Duration) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if check() {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// State and group of one `/proc` stat file: `None` when it is gone, an empty state when it exists
/// but cannot be read or parsed.
fn u11_stat(path: &std::path::Path) -> Option<(String, i32)> {
    let unknown = (String::new(), 0);
    let Ok(text) = std::fs::read_to_string(path) else {
        return path.exists().then_some(unknown);
    };
    // After the name in brackets: state, parent, group.
    let mut fields = text
        .rsplit_once(") ")
        .map_or("", |(_, rest)| rest)
        .split(' ');
    let state = fields.next().unwrap_or_default().to_owned();
    let group = fields.nth(1).and_then(|group| group.parse().ok());
    Some(group.map_or(unknown, |group| (state, group)))
}

/// Whether every process that `keep` accepts, given its pid and group, is dead: PID 1 of a job Pod
/// does not reap orphans, and a zombie still answers `kill -0`. The stat of a process shows its main
/// thread only, so each thread must be dead. `false` in doubt and without `/proc`.
fn u11_only_zombies(keep: impl Fn(i32, i32) -> bool) -> bool {
    let dead = |state: &str| matches!(state, "Z" | "X");
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return false;
    };
    let mut found = false;
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse().ok())
        else {
            continue;
        };
        let stat = entry.path().join("stat");
        let Some((state, group)) = u11_stat(&stat) else {
            continue;
        };
        if state.is_empty() {
            return false;
        }
        if !keep(pid, group) {
            continue;
        }
        if !dead(&state) {
            return false;
        }
        let Ok(threads) = std::fs::read_dir(entry.path().join("task")) else {
            if stat.exists() {
                return false;
            }
            continue;
        };
        for thread in threads.flatten() {
            let thread = u11_stat(&thread.path().join("stat"));
            if !thread.map_or_else(|| !stat.exists(), |(state, _)| dead(&state)) {
                return false;
            }
        }
        found = true;
    }
    found
}

fn u11_pid_alive(pid: i32) -> bool {
    let script = format!("kill -0 {pid} 2>/dev/null");
    Command::new("/bin/bash")
        .args(["-c", script.as_str()])
        .status()
        .is_ok_and(|status| status.success())
        && !u11_only_zombies(|other, _| other == pid)
}

fn u11_group_alive(pgid: i32) -> bool {
    let script = format!("kill -0 -- -{pgid} 2>/dev/null");
    Command::new("/bin/bash")
        .args(["-c", script.as_str()])
        .status()
        .is_ok_and(|status| status.success())
        && !u11_only_zombies(|_, group| group == pgid)
}

async fn u11_tcp_open(port: u16) -> bool {
    tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .is_ok()
}

async fn u11_wait_port(port: u16, open: bool, timeout: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let connected = u11_tcp_open(port).await;
        if connected == open {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

async fn u11_http_get(port: u16, path: &str) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let Ok(mut stream) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await else {
        return String::new();
    };
    let request = format!("GET {path} HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    let _ = stream.write_all(request.as_bytes()).await;
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response).await;
    String::from_utf8_lossy(&response).into_owned()
}

struct U11RunCleanup {
    run_dirs: Vec<std::path::PathBuf>,
}

impl U11RunCleanup {
    fn new(run_dirs: Vec<std::path::PathBuf>) -> Self {
        Self { run_dirs }
    }
}

impl Drop for U11RunCleanup {
    fn drop(&mut self) {
        for dir in &self.run_dirs {
            let Ok(text) = std::fs::read_to_string(dir.join("pid")) else {
                continue;
            };
            let Ok(pid) = text.trim().parse::<i32>() else {
                continue;
            };
            let script =
                format!("kill -KILL -- -{pid} 2>/dev/null; kill -KILL {pid} 2>/dev/null; true");
            let _ = Command::new("/bin/bash").args(["-c", &script]).status();
        }
    }
}

// @verify=CC-U11-01
#[tokio::test]
async fn dev_exec_shell_returns_exit_code_and_bounded_output() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let root = u11_local_root("u11-exec");
    let path_env = u11_path_env(&root);
    let (mock, url) = dev_kube::MockKube::spawn_local(&root, &[("PATH", path_env.as_str())]).await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let script = r#"python3 -c 'import sys; sys.stdout.write("x"*40960 + "TAIL\n")'
echo 'stderr-marker' >&2
exit 3
"#;
    let workspace_id = u11_workspace(&db.pool, &[("scripts/check.sh", script)], json!({})).await;
    let opened = open_container(&state, &workspace_id).await;
    let id = opened["id"].as_str().expect("dev env id").to_owned();
    let pod_name = opened["pod_name"].as_str().expect("pod name").to_owned();

    let response = post_json(
        &state,
        "/api/dev-envs/exec",
        json!({"id": id, "command": "bash scripts/check.sh", "timeout_seconds": 30}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["contract"], "coding.dev_exec/1");
    assert_eq!(body["exit_code"], 3);
    assert_eq!(body["success"], false);
    assert_eq!(body["mode"], "shell");
    assert_eq!(body["command"], "bash scripts/check.sh");
    assert_eq!(body["cwd"], ".");
    assert_eq!(body["timeout_seconds"], 30);
    assert_eq!(body["timed_out"], false);
    assert_eq!(body["cancelled"], false);
    assert!(body["signal"].is_null());
    assert!(body["duration_ms"].is_u64());
    assert_eq!(body["stdout_truncated"], true);
    let stdout = body["stdout"].as_str().expect("stdout");
    assert_eq!(stdout.len(), 32 * 1024);
    assert!(
        stdout.ends_with("TAIL\n"),
        "tail keeps the end of the output"
    );
    assert_eq!(body["stderr_truncated"], false);
    assert!(
        body["stderr"]
            .as_str()
            .expect("stderr")
            .contains("stderr-marker")
    );
    assert!(mock.pod_exists(&pod_name), "container stays running");

    // Direct argv mode with cwd inside the workspace and a bounded env addition.
    let second = post_json(
        &state,
        "/api/dev-envs/exec",
        json!({
            "id": id,
            "argv": ["bash", "-lc", "pwd; printf 'GREETING=%s\\n' \"$GREETING\""],
            "cwd": "scripts",
            "env": {"GREETING": "hello"}
        }),
    )
    .await;
    assert_eq!(second.status(), StatusCode::OK);
    let second_body = body_json(second).await;
    assert_eq!(second_body["exit_code"], 0);
    assert_eq!(second_body["success"], true);
    assert_eq!(second_body["mode"], "argv");
    assert_eq!(second_body["cwd"], "scripts");
    assert_eq!(second_body["env_keys"], json!(["GREETING"]));
    let second_stdout = second_body["stdout"].as_str().expect("argv stdout");
    assert!(
        second_stdout.contains("workspace/scripts"),
        "{second_stdout}"
    );
    assert!(second_stdout.contains("GREETING=hello"), "{second_stdout}");
    assert_eq!(second_body["stdout_truncated"], false);
    assert_eq!(second_body["stderr_truncated"], false);
    assert!(mock.pod_exists(&pod_name));

    db.finish().await;
}

// @verify=CC-U11-02
#[tokio::test]
async fn dev_exec_cancel_kills_process_group_only() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let root = u11_local_root("u11-cancel");
    let path_env = u11_path_env(&root);
    let (mock, url) = dev_kube::MockKube::spawn_local(&root, &[("PATH", path_env.as_str())]).await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let workspace_id = u11_workspace(&db.pool, &[("README.md", "# demo\n")], json!({})).await;
    let opened = open_container(&state, &workspace_id).await;
    let id = opened["id"].as_str().expect("dev env id").to_owned();
    let pod_name = opened["pod_name"].as_str().expect("pod name").to_owned();
    let run_dir = root.join("tmp/coding-dev/runs/exec-cancel-me");
    let _cleanup = U11RunCleanup::new(vec![run_dir.clone()]);

    let state_clone = state.clone();
    let id_clone = id.clone();
    let exec_task = tokio::spawn(async move {
        post_json(
            &state_clone,
            "/api/dev-envs/exec",
            json!({
                "id": id_clone,
                "command": "sleep 300 & echo $! > /tmp/coding-dev/runs/exec-cancel-me/child.pid; wait",
                "exec_id": "cancel-me",
                "timeout_seconds": 120
            }),
        )
        .await
    });
    let child_pid_path = run_dir.join("child.pid");
    let appeared = u11_wait_for(
        || std::fs::read_to_string(&child_pid_path).is_ok_and(|text| !text.trim().is_empty()),
        std::time::Duration::from_secs(5),
    )
    .await;
    assert!(appeared, "child pid file appeared");
    let child_pid: i32 = std::fs::read_to_string(&child_pid_path)
        .expect("child pid")
        .trim()
        .parse()
        .expect("parse child pid");
    let group_pid: i32 = std::fs::read_to_string(run_dir.join("pid"))
        .expect("group pid")
        .trim()
        .parse()
        .expect("parse group pid");

    let cancel = post_json(
        &state,
        "/api/dev-envs/exec/cancel",
        json!({"id": id, "exec_id": "cancel-me"}),
    )
    .await;
    assert_eq!(cancel.status(), StatusCode::OK);
    let cancel_body = body_json(cancel).await;
    assert_eq!(cancel_body["exec_id"], "cancel-me");
    assert_eq!(cancel_body["cancelled"], true);
    assert_eq!(cancel_body["process_group_gone"], true);

    let response = exec_task.await.expect("exec task");
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["contract"], "coding.dev_exec/1");
    assert_eq!(body["cancelled"], true);
    assert_eq!(body["timed_out"], false);
    assert_eq!(body["success"], false);
    assert!(body["exit_code"].is_null());
    let signal = body["signal"].as_str().expect("signal");
    assert!(signal == "SIGTERM" || signal == "SIGKILL", "{signal}");
    assert!(body["duration_ms"].is_u64());
    assert!(!u11_pid_alive(child_pid), "child process is gone");
    assert!(!u11_group_alive(group_pid), "process group is gone");

    // A following exec in the same container succeeds; the Pod was never recreated.
    let after = post_json(
        &state,
        "/api/dev-envs/exec",
        json!({"id": id, "command": "echo still-alive"}),
    )
    .await;
    assert_eq!(after.status(), StatusCode::OK);
    let after_body = body_json(after).await;
    assert_eq!(after_body["exit_code"], 0);
    assert!(
        after_body["stdout"]
            .as_str()
            .expect("after stdout")
            .contains("still-alive")
    );
    assert!(mock.pod_exists(&pod_name));
    assert_eq!(mock.manifests().len(), 1, "container was not recreated");

    db.finish().await;
}

// @verify=CC-U11-03
#[tokio::test]
async fn dev_background_command_start_log_and_stop() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let root = u11_local_root("u11-background");
    let path_env = u11_path_env(&root);
    let (_mock, url) = dev_kube::MockKube::spawn_local(&root, &[("PATH", path_env.as_str())]).await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let workspace_id = u11_workspace(&db.pool, &[("README.md", "# demo\n")], json!({})).await;
    let opened = open_container(&state, &workspace_id).await;
    let id = opened["id"].as_str().expect("dev env id").to_owned();
    let run_dir = root.join("tmp/coding-dev/runs/command-cmd-1");
    let _cleanup = U11RunCleanup::new(vec![run_dir.clone()]);

    let started = post_json(
        &state,
        "/api/dev-envs/commands",
        json!({"id": id, "command": "python3 -m http.server 9123"}),
    )
    .await;
    assert_eq!(started.status(), StatusCode::OK);
    let started_body = body_json(started).await;
    assert_eq!(started_body["id"], id.as_str());
    assert_eq!(started_body["command"]["id"], "cmd-1");
    assert_eq!(started_body["command"]["state"], "running");
    assert_eq!(started_body["command"]["mode"], "shell");
    assert_eq!(started_body["command"]["cwd"], ".");
    assert!(started_body["command"]["pid"].is_i64());
    assert!(
        u11_wait_port(9123, true, std::time::Duration::from_secs(5)).await,
        "background server listens on 9123"
    );

    let response = u11_http_get(9123, "/").await;
    assert!(response.contains("200"), "{response}");
    let log_path = run_dir.join("output.log");
    let logged = u11_wait_for(
        || std::fs::read_to_string(&log_path).is_ok_and(|text| text.contains("GET / HTTP")),
        std::time::Duration::from_secs(5),
    )
    .await;
    assert!(
        logged,
        "http.server wrote its request line to the combined log"
    );

    let listed = post_json(&state, "/api/dev-envs/commands/list", json!({"id": id})).await;
    assert_eq!(listed.status(), StatusCode::OK);
    let listed_body = body_json(listed).await;
    let commands = listed_body["commands"].as_array().expect("commands");
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0]["id"], "cmd-1");
    assert_eq!(commands[0]["state"], "running");

    let log = post_json(
        &state,
        "/api/dev-envs/commands/log",
        json!({"id": id, "command_id": "cmd-1"}),
    )
    .await;
    assert_eq!(log.status(), StatusCode::OK);
    let log_body = body_json(log).await;
    assert_eq!(log_body["command_id"], "cmd-1");
    assert_eq!(log_body["state"], "running");
    assert_eq!(log_body["truncated"], false);
    assert!(
        log_body["log"]
            .as_str()
            .expect("log text")
            .contains("GET / HTTP")
    );
    assert!(log_body["size_bytes"].as_u64().expect("size") > 0);

    let bounded = post_json(
        &state,
        "/api/dev-envs/commands/log",
        json!({"id": id, "command_id": "cmd-1", "tail_bytes": 16}),
    )
    .await;
    assert_eq!(bounded.status(), StatusCode::OK);
    let bounded_body = body_json(bounded).await;
    assert_eq!(bounded_body["truncated"], true);
    assert_eq!(
        bounded_body["log"].as_str().expect("tail").len(),
        16,
        "tail is bounded to the requested size"
    );

    let stopped = post_json(
        &state,
        "/api/dev-envs/commands/stop",
        json!({"id": id, "command_id": "cmd-1"}),
    )
    .await;
    assert_eq!(stopped.status(), StatusCode::OK);
    let stopped_body = body_json(stopped).await;
    assert_eq!(stopped_body["stopped"], true);
    assert_eq!(stopped_body["process_group_gone"], true);
    assert_eq!(stopped_body["command"]["state"], "stopped");
    let pid: i32 = std::fs::read_to_string(run_dir.join("pid"))
        .expect("group pid")
        .trim()
        .parse()
        .expect("parse group pid");
    assert!(!u11_group_alive(pid), "background process group ended");
    assert!(
        u11_wait_port(9123, false, std::time::Duration::from_secs(3)).await,
        "port 9123 is free after stop"
    );

    let after = post_json(
        &state,
        "/api/dev-envs/commands/log",
        json!({"id": id, "command_id": "cmd-1"}),
    )
    .await;
    assert_eq!(after.status(), StatusCode::OK);
    let after_body = body_json(after).await;
    assert_eq!(after_body["state"], "stopped");
    assert!(
        after_body["log"]
            .as_str()
            .expect("log after exit")
            .contains("GET / HTTP"),
        "logs remain readable after exit"
    );
    db.finish().await;
}

// @verify=CC-U11-04
#[tokio::test]
async fn dev_services_postgres_and_redis_export_dsns() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let root = u11_local_root("u11-builtins");
    // CONTRACT-ONLY: this fake `psql` and the mock's built-in postgres/redis start answers
    // (tests/support/dev_kube.rs) prove the dev-container DSN wiring and script contract, not
    // that the image ships PostgreSQL 19 / Redis. Real-image evidence is the image definition
    // and smoke in `real_dev_image_tooling` plus `.github/workflows/dev-env-image.yml`; live
    // kata proof is recorded as a follow-up in the U17 PR.
    u11_write_tool(
        &root,
        "psql",
        "#!/bin/bash\ncase \"$*\" in\n  *--version*) printf 'psql (PostgreSQL) 19.0\\n' ;;\n  *) printf 'psql %s\\n' \"$*\" ;;\nesac\n",
    );
    let path_env = u11_path_env(&root);
    let (mock, url) = dev_kube::MockKube::spawn_local(&root, &[("PATH", path_env.as_str())]).await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let workspace_id = u11_workspace(&db.pool, &[("README.md", "# demo\n")], json!({})).await;
    let opened = open_container(&state, &workspace_id).await;
    let id = opened["id"].as_str().expect("dev env id").to_owned();

    let command = r#"printf 'db=%s\ntdb=%s\nredis=%s\ntredis=%s\n' "$DATABASE_URL" "$TEST_DATABASE_URL" "$REDIS_URL" "$TEST_REDIS_URL"; psql "$DATABASE_URL" --version"#;
    let response = post_json(
        &state,
        "/api/dev-envs/exec",
        json!({
            "id": id,
            "command": command,
            "services": {"postgres": true, "redis": true}
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["exit_code"], 0);
    assert_eq!(body["success"], true);
    assert_eq!(body["services"], json!(["postgres", "redis"]));
    assert_eq!(
        body["env_keys"],
        json!([
            "DATABASE_URL",
            "TEST_DATABASE_URL",
            "REDIS_URL",
            "TEST_REDIS_URL"
        ])
    );
    let stdout = body["stdout"].as_str().expect("stdout");
    assert!(stdout.contains("psql (PostgreSQL) 19.0"), "{stdout}");
    assert!(
        stdout.contains("db=postgres://postgres:postgres@127.0.0.1:5432/postgres"),
        "{stdout}"
    );
    assert!(
        stdout.contains("tdb=postgres://postgres:postgres@127.0.0.1:5432/postgres"),
        "{stdout}"
    );
    assert!(stdout.contains("redis=redis://127.0.0.1:6379/"), "{stdout}");
    assert!(
        stdout.contains("tredis=redis://127.0.0.1:6379/"),
        "{stdout}"
    );
    let exec_commands = mock.exec_commands();
    assert!(
        exec_commands.iter().any(|argv| argv.iter().any(|arg| {
            arg.contains("coding-dev-builtin:postgres")
                && arg.contains("/usr/lib/postgresql/19/bin")
        })),
        "the PostgreSQL 19 throwaway start script was sent"
    );
    assert!(
        exec_commands.iter().any(|argv| argv
            .iter()
            .any(|arg| arg.contains("coding-dev-builtin:redis"))),
        "the Redis start script was sent"
    );

    // Another command that does not request the built-ins sees neither DSN.
    let second = post_json(
        &state,
        "/api/dev-envs/exec",
        json!({
            "id": id,
            "command": "printf 'db=%s redis=%s\\n' \"$DATABASE_URL\" \"$REDIS_URL\""
        }),
    )
    .await;
    assert_eq!(second.status(), StatusCode::OK);
    let second_body = body_json(second).await;
    assert_eq!(second_body["exit_code"], 0);
    let second_stdout = second_body["stdout"].as_str().expect("second stdout");
    assert!(second_stdout.contains("db= redis="), "{second_stdout}");
    assert!(!second_stdout.contains("postgres://"), "{second_stdout}");
    assert!(!second_stdout.contains("redis://"), "{second_stdout}");

    // Dev-env status and the service list never expose the DSN values.
    let status = post_json(&state, "/api/dev-envs/status", json!({"id": id})).await;
    assert_eq!(status.status(), StatusCode::OK);
    let status_text = body_json(status).await.to_string();
    for forbidden in ["postgres://", "redis://", "postgres:postgres"] {
        assert!(
            !status_text.contains(forbidden),
            "{forbidden} in {status_text}"
        );
    }
    let listed = post_json(&state, "/api/dev-envs/services/list", json!({"id": id})).await;
    assert_eq!(listed.status(), StatusCode::OK);
    let listed_body = body_json(listed).await;
    let services = listed_body["services"].as_array().expect("services");
    assert_eq!(services.len(), 2);
    assert!(services.iter().any(|service| service["name"] == "postgres"
        && service["kind"] == "postgres"
        && service["state"] == "running"
        && service["port"] == 5432));
    assert!(services.iter().any(|service| service["name"] == "redis"
        && service["kind"] == "redis"
        && service["state"] == "running"
        && service["port"] == 6379));
    let listed_text = listed_body.to_string();
    for forbidden in ["postgres://", "redis://", "postgres:postgres"] {
        assert!(
            !listed_text.contains(forbidden),
            "{forbidden} in {listed_text}"
        );
    }

    db.finish().await;
}

// @verify=CC-U11-05
#[tokio::test]
async fn dev_service_custom_start_probe_stop() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let root = u11_local_root("u11-service");
    let path_env = u11_path_env(&root);
    let (_mock, url) = dev_kube::MockKube::spawn_local(&root, &[("PATH", path_env.as_str())]).await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let manifest = json!({
        "services": [{
            "name": "web",
            "argv": ["python3", "-m", "http.server", "9124", "--bind", "127.0.0.1"],
            "port": 9124,
            "ready_path": "/",
            "max_lifetime": 120
        }]
    });
    let workspace_id =
        u11_workspace(&db.pool, &[("index.html", "service-body-ok\n")], manifest).await;
    let opened = open_container(&state, &workspace_id).await;
    let id = opened["id"].as_str().expect("dev env id").to_owned();
    let run_dir = root.join("tmp/coding-dev/runs/service-web");
    let _cleanup = U11RunCleanup::new(vec![run_dir.clone()]);

    let started = post_json(&state, "/api/dev-envs/services", json!({"id": id})).await;
    assert_eq!(started.status(), StatusCode::OK);
    let started_body = body_json(started).await;
    assert_eq!(started_body["result"], "ready");
    assert_eq!(started_body["ready"], true);
    assert!(started_body.get("reason").is_none());
    let services = started_body["services"].as_array().expect("services");
    assert_eq!(services.len(), 1);
    let service = &services[0];
    assert_eq!(service["name"], "web");
    assert_eq!(service["kind"], "custom");
    assert_eq!(service["state"], "running");
    assert_eq!(service["port"], 9124);
    assert_eq!(service["url"], "http://127.0.0.1:9124");
    assert_eq!(service["max_lifetime_seconds"], 120);
    assert!(service["pid"].is_i64());
    assert!(service.get("failure_reason").is_none());

    let probed = post_json(
        &state,
        "/api/dev-envs/services/probe",
        json!({"id": id, "name": "web", "path": "/"}),
    )
    .await;
    assert_eq!(probed.status(), StatusCode::OK);
    let probed_body = body_json(probed).await;
    assert_eq!(probed_body["name"], "web");
    assert_eq!(probed_body["port"], 9124);
    assert_eq!(probed_body["path"], "/");
    assert_eq!(probed_body["reachable"], true);
    assert_eq!(probed_body["status"], 200);
    assert_eq!(probed_body["body_truncated"], false);
    assert!(
        probed_body["body"]
            .as_str()
            .expect("probe body")
            .contains("service-body-ok"),
        "{probed_body}"
    );
    assert!(probed_body.get("error").is_none());

    let listed = post_json(&state, "/api/dev-envs/services/list", json!({"id": id})).await;
    assert_eq!(listed.status(), StatusCode::OK);
    let listed_body = body_json(listed).await;
    let listed_services = listed_body["services"].as_array().expect("services");
    assert_eq!(listed_services.len(), 1);
    assert_eq!(listed_services[0]["state"], "running");

    let log_path = run_dir.join("output.log");
    let logged = u11_wait_for(
        || std::fs::read_to_string(&log_path).is_ok_and(|text| text.contains("GET / HTTP")),
        std::time::Duration::from_secs(5),
    )
    .await;
    assert!(logged, "service request line reached its log");
    let log = post_json(
        &state,
        "/api/dev-envs/services/log",
        json!({"id": id, "name": "web", "tail_bytes": 4096}),
    )
    .await;
    assert_eq!(log.status(), StatusCode::OK);
    let log_body = body_json(log).await;
    assert_eq!(log_body["state"], "running");
    assert!(
        log_body["log"]
            .as_str()
            .expect("service log")
            .contains("GET / HTTP")
    );

    let stopped = post_json(
        &state,
        "/api/dev-envs/services/stop",
        json!({"id": id, "name": "web"}),
    )
    .await;
    assert_eq!(stopped.status(), StatusCode::OK);
    let stopped_body = body_json(stopped).await;
    assert_eq!(stopped_body["stopped"], true);
    assert_eq!(stopped_body["process_group_gone"], true);
    assert_eq!(stopped_body["service"]["state"], "stopped");
    let pid: i32 = std::fs::read_to_string(run_dir.join("pid"))
        .expect("service pid")
        .trim()
        .parse()
        .expect("parse service pid");
    assert!(!u11_group_alive(pid), "service process group ended");
    assert!(
        u11_wait_port(9124, false, std::time::Duration::from_secs(3)).await,
        "port 9124 is free after stop"
    );
    db.finish().await;
}

// @verify=CC-U11-06
#[tokio::test]
async fn dev_service_non_loopback_refused() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let root = u11_local_root("u11-nonloop");
    let path_env = u11_path_env(&root);
    let (_mock, url) = dev_kube::MockKube::spawn_local(&root, &[("PATH", path_env.as_str())]).await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let manifest = json!({
        "services": [{
            "name": "wide",
            "argv": ["python3", "-m", "http.server", "9125", "--bind", "0.0.0.0"],
            "port": 9125,
            "ready_path": "/"
        }]
    });
    let workspace_id = u11_workspace(&db.pool, &[("README.md", "# demo\n")], manifest).await;
    let opened = open_container(&state, &workspace_id).await;
    let id = opened["id"].as_str().expect("dev env id").to_owned();
    let run_dir = root.join("tmp/coding-dev/runs/service-wide");
    let _cleanup = U11RunCleanup::new(vec![run_dir.clone()]);

    let started = post_json(&state, "/api/dev-envs/services", json!({"id": id})).await;
    assert_eq!(started.status(), StatusCode::OK);
    let body = body_json(started).await;
    assert_eq!(body["result"], "failed");
    assert_eq!(body["ready"], false);
    assert_eq!(body["reason"], "not_loopback");
    let service = &body["services"][0];
    assert_eq!(service["name"], "wide");
    assert_eq!(service["state"], "failed");
    assert_eq!(service["failure_reason"], "not_loopback");
    assert_eq!(service["cancelled"], true);

    assert!(
        u11_wait_port(9125, false, std::time::Duration::from_secs(3)).await,
        "the non-loopback process is stopped and never left listening"
    );
    if let Ok(text) = std::fs::read_to_string(run_dir.join("pid"))
        && let Ok(pid) = text.trim().parse::<i32>()
    {
        assert!(
            !u11_group_alive(pid),
            "non-loopback service process group ended"
        );
    }
    let listed = post_json(&state, "/api/dev-envs/services/list", json!({"id": id})).await;
    assert_eq!(listed.status(), StatusCode::OK);
    let listed_body = body_json(listed).await;
    assert_eq!(listed_body["services"][0]["state"], "failed");
    assert_eq!(listed_body["services"][0]["failure_reason"], "not_loopback");
    db.finish().await;
}

// @verify=CC-U11-07
#[tokio::test]
async fn dev_docker_build_without_credentials() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let root = u11_local_root("u11-docker");
    // CONTRACT-ONLY: this fake `docker` CLI proves the exec route passes no registry credential
    // and the Pod env points at the rootless socket/config. Real-image evidence (rootless
    // Docker/buildkit in the dev-env image) is the image definition and smoke asserted by
    // `real_dev_image_tooling`; the live kata proof is recorded as a follow-up in the U17 PR.
    let docker_script = r#"#!/bin/bash
printf '%s\n' "$(env)" >> "$DOCKER_LOG"
if [ "$1" = "build" ]; then
  mkdir -p "$DOCKER_IMAGES"
  printf 'image:%s\n' "$*" >> "$DOCKER_IMAGES/built.txt"
  printf 'Successfully built local/test\n'
  exit 0
fi
if [ "$1" = "image" ]; then
  printf 'REPOSITORY TAG IMAGE ID CREATED SIZE\n'
  printf 'local/test latest abc123 1 second ago 1MB\n'
  exit 0
fi
exit 0
"#;
    u11_write_tool(&root, "docker", docker_script);
    let env_log = root.join("tmp/docker-env.log");
    let images = root.join("tmp/docker-images");
    let path_env = u11_path_env(&root);
    let env_log_text = env_log.to_string_lossy().into_owned();
    let images_text = images.to_string_lossy().into_owned();
    let (mock, url) = dev_kube::MockKube::spawn_local(
        &root,
        &[
            ("PATH", path_env.as_str()),
            ("DOCKER_LOG", env_log_text.as_str()),
            ("DOCKER_IMAGES", images_text.as_str()),
        ],
    )
    .await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let workspace_id = u11_workspace(
        &db.pool,
        &[
            ("Dockerfile", "FROM scratch\nCOPY hello.txt /hello\n"),
            ("hello.txt", "hi\n"),
        ],
        json!({}),
    )
    .await;
    let opened = open_container(&state, &workspace_id).await;
    let id = opened["id"].as_str().expect("dev env id").to_owned();

    let manifest = &mock.manifests()[0];
    assert_no_credentials_in_manifest(manifest);
    let env = manifest["spec"]["containers"][0]["env"]
        .as_array()
        .expect("container env");
    let env_map: std::collections::BTreeMap<&str, &str> = env
        .iter()
        .filter_map(|entry| {
            Some((
                entry["name"].as_str()?,
                entry["value"].as_str().unwrap_or_default(),
            ))
        })
        .collect();
    assert_eq!(
        env_map.get("DOCKER_HOST"),
        Some(&"unix:///tmp/run/docker.sock")
    );
    assert_eq!(env_map.get("DOCKER_CONFIG"), Some(&"/tmp/.docker"));
    assert_eq!(env_map.get("CODING_ROOTLESS_DOCKER"), Some(&"1"));
    assert!(root.join("workspace/Dockerfile").is_file());
    assert!(root.join("workspace/hello.txt").is_file());

    let built = post_json(
        &state,
        "/api/dev-envs/exec",
        json!({"id": id, "command": "docker build -t local/test ."}),
    )
    .await;
    assert_eq!(built.status(), StatusCode::OK);
    let built_body = body_json(built).await;
    assert_eq!(built_body["exit_code"], 0, "{built_body}");
    assert_eq!(built_body["success"], true);
    assert!(
        built_body["stdout"]
            .as_str()
            .expect("build stdout")
            .contains("Successfully built local/test")
    );
    let recorded = std::fs::read_to_string(&env_log).expect("docker env log");
    for forbidden in [
        "DOCKER_AUTH_CONFIG",
        "REGISTRY_PASSWORD",
        "REGISTRY_USERNAME",
        "REGISTRY_AUTH",
        "GITHUB_TOKEN",
        "ghp_",
        "ghs_",
        "Rg7vNx2",
    ] {
        assert!(!recorded.contains(forbidden), "{forbidden} in docker env");
    }

    let listed = post_json(
        &state,
        "/api/dev-envs/exec",
        json!({"id": id, "command": "docker image ls"}),
    )
    .await;
    assert_eq!(listed.status(), StatusCode::OK);
    let listed_body = body_json(listed).await;
    assert_eq!(listed_body["exit_code"], 0);
    assert!(
        listed_body["stdout"]
            .as_str()
            .expect("image ls stdout")
            .contains("local/test"),
        "{listed_body}"
    );
    assert!(images.join("built.txt").is_file());

    db.finish().await;
}

// @verify=CC-U11-08
#[tokio::test]
async fn dev_exec_and_service_limits_are_typed() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let root = u11_local_root("u11-limits");
    let path_env = u11_path_env(&root);
    let (mock, url) = dev_kube::MockKube::spawn_local(&root, &[("PATH", path_env.as_str())]).await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let workspace_id = u11_workspace(&db.pool, &[("README.md", "# demo\n")], json!({})).await;
    let opened = open_container(&state, &workspace_id).await;
    let id = opened["id"].as_str().expect("dev env id").to_owned();
    mock.clear_logs();

    let mut env = serde_json::Map::new();
    for index in 0..33 {
        env.insert(format!("VAR_{index}"), json!("value"));
    }
    let cases = [
        (
            "/api/dev-envs/exec",
            json!({"id": id, "command": "echo hi", "timeout_seconds": 90_000}),
            "dev_exec_timeout_invalid",
            "timeout_seconds",
        ),
        (
            "/api/dev-envs/exec",
            json!({"id": id, "command": "echo hi", "cwd": "../outside"}),
            "dev_exec_cwd_invalid",
            "cwd",
        ),
        (
            "/api/dev-envs/services/probe",
            json!({"id": id, "port": 8000}),
            "dev_service_port_forbidden",
            "port",
        ),
        (
            "/api/dev-envs/exec",
            json!({"id": id, "command": "echo hi", "env": env}),
            "dev_exec_env_too_many",
            "env",
        ),
    ];
    for (path, body, code, field) in cases {
        let response = post_json(&state, path, body).await;
        let status = response.status();
        assert!(
            status == StatusCode::BAD_REQUEST || status == StatusCode::UNPROCESSABLE_ENTITY,
            "{path} status {status}"
        );
        let parsed = body_json(response).await;
        assert_eq!(error_code(&parsed), code, "{path}: {parsed}");
        assert_eq!(error_field(&parsed), field, "{path}: {parsed}");
    }

    let secret = post_json(
        &state,
        "/api/dev-envs/exec",
        json!({
            "id": id,
            "command": "echo hi",
            "env": {"DATABASE_PASSWORD": "hunter2"}
        }),
    )
    .await;
    assert_eq!(secret.status(), StatusCode::BAD_REQUEST);
    let secret_body = body_json(secret).await;
    assert_eq!(error_code(&secret_body), "dev_exec_env_invalid");
    assert_eq!(error_field(&secret_body), "env.DATABASE_PASSWORD");
    assert!(!secret_body.to_string().contains("hunter2"));

    assert_eq!(
        mock.exec_commands().len(),
        0,
        "no process was started for a refused request"
    );

    db.finish().await;
}

// An abandoned `starting` row (its 5 s heartbeat silent past the 120 s stale bound) is reaped as
// `opening_timeout` by the same sweep the worker runs every tick.
#[tokio::test]
async fn dev_container_reap_reaps_abandoned_starting_row() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (mock, url) = dev_kube::MockKube::spawn().await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, _revision) =
        create_manifest_workspace(&db.pool, &[("README.md", "# demo\n")], json!({})).await;

    let opened = open_container(&state, &workspace_id).await;
    let id = opened["id"].as_str().expect("dev env id").to_owned();
    let pod_name = opened["pod_name"].as_str().expect("pod name").to_owned();
    assert!(mock.pod_exists(&pod_name));

    // Simulate an API replica that died mid-start: the row is `starting` and its heartbeat is
    // older than the 120 s stale bound.
    sqlx::query(
        "UPDATE workspace_dev_envs \
         SET state = 'starting', updated_at = now() - interval '10 minutes' \
         WHERE tenant_id = $1 AND id = $2::uuid",
    )
    .bind(TENANT)
    .bind(&id)
    .execute(&db.pool)
    .await
    .expect("age starting row");

    let reaped = post_json(&state, "/api/dev-envs/reap", json!({})).await;
    assert_eq!(reaped.status(), StatusCode::OK);
    let reaped_body = body_json(reaped).await;
    assert_eq!(reaped_body["reaped"], 1);
    assert_eq!(reaped_body["verified_absent"], 1);
    assert_eq!(reaped_body["containers"][0]["previous_state"], "starting");
    assert_eq!(reaped_body["containers"][0]["state"], "reaped");
    assert!(
        !mock.pod_exists(&pod_name),
        "reaper deleted the abandoned Pod"
    );
    let (state_row, reason): (String, Option<String>) = sqlx::query_as(
        "SELECT state, close_reason FROM workspace_dev_envs \
         WHERE tenant_id = $1 AND id = $2::uuid",
    )
    .bind(TENANT)
    .bind(&id)
    .fetch_one(&db.pool)
    .await
    .expect("reaped row");
    assert_eq!(state_row, "reaped");
    assert_eq!(reason.as_deref(), Some("opening_timeout"));

    db.finish().await;
}

// @verify=CC-U18-01
#[tokio::test]
async fn dev_container_checkout_has_real_base_history() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (mock, url) = dev_kube::MockKube::spawn().await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let mut state = state_for(&db.pool);
    let fixture = git_fake::FixtureRepo::linear(3);
    let base_sha = fixture.head();
    let stub_url = serve_history_stub(&base_sha, fixture.pack()).await;
    state.github_app = Some(std::sync::Arc::new(
        coding::github_app::GitHubApp::with_signer("1", "2", &stub_url, |_| Ok(vec![1u8; 256])),
    ));
    let root = tenant_seed::seed_tenant(
        &db.pool,
        TENANT,
        "1",
        "2",
        &["fixture/repo"],
        &[],
        None,
        &[],
    )
    .await;
    state.github_key_root = Some(root.path().to_path_buf());

    let manifest = manifest_for(&json!({}));
    let mut tree = Tree::new();
    for (path, text) in fixture.head_files() {
        tree.insert(path, TreeFile::regular(text.into_bytes(), false));
    }
    tree.insert(
        MANIFEST_PATH.to_owned(),
        TreeFile::regular(manifest.into_bytes(), false),
    );
    let meta = workspace_store::create(
        &db.pool,
        TENANT,
        Some("dev-container-real-history"),
        NewWorkspaceBase {
            kind: "git",
            repo: Some("fixture/repo"),
            git_ref: Some("main"),
            commit: Some(base_sha.as_str()),
        },
        &tree,
    )
    .await
    .expect("create git workspace");
    let workspace_id = meta.id;
    let revision = apply_write(
        &db.pool,
        &workspace_id,
        meta.revision,
        "README.md",
        "# base\nworkspace edit\n",
    )
    .await;

    let opened = open_container(&state, &workspace_id).await;
    assert_eq!(opened["state"], "running");
    assert_eq!(opened["revision"], revision);

    let (mirror_base, mirror_tree): (String, String) = sqlx::query_as(
        "SELECT base_commit, tree_sha FROM workspace_dev_mirrors \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(TENANT)
    .bind(&workspace_id)
    .fetch_one(&db.pool)
    .await
    .expect("mirror row");
    assert_eq!(
        mirror_base, base_sha,
        "mirror records the real base commit SHA"
    );
    assert_eq!(mirror_tree.len(), 40, "{mirror_tree}");
    assert_ne!(mirror_base, GIT_BASE_COMMIT);

    let archives = mock.stdins();
    assert_eq!(archives.len(), 1);
    let dir = unique_temp_dir("real-history");
    source_archive::unpack(&archives[0], &dir).expect("unpack checkout archive");
    let origin_main = git_ok(&dir, &["rev-parse", "origin/main"])
        .trim()
        .to_owned();
    assert_eq!(
        origin_main, base_sha,
        "origin/main is the real GitHub base commit SHA"
    );
    let head = git_ok(&dir, &["rev-parse", "HEAD"]).trim().to_owned();
    assert_ne!(head, origin_main, "the workspace edit is a child commit");
    let merge_base = git_ok(&dir, &["merge-base", "HEAD", "origin/main"])
        .trim()
        .to_owned();
    assert_eq!(
        merge_base, base_sha,
        "HEAD descends from the real base commit"
    );
    let log = git_ok(&dir, &["log", "--format=%H", "origin/main"]);
    for ancestor in &fixture.commits {
        assert!(
            log.contains(ancestor.as_str()),
            "log missing ancestor {ancestor}: {log}"
        );
    }
    assert_eq!(fixture.commits.len(), 3);
    let show = git_ok(&dir, &["show", "--stat", "--format=%s", "origin/main"]);
    assert!(show.contains("fixture commit 2"), "{show}");
    assert!(show.contains("src/main.py"), "{show}");
    let ancestor_type = git_ok(&dir, &["cat-file", "-t", &fixture.commits[0]])
        .trim()
        .to_owned();
    assert_eq!(ancestor_type, "commit");
    assert_eq!(
        git_ok(&dir, &["show", "origin/main:src/main.py"]),
        "print(2)\n"
    );
    std::fs::remove_dir_all(&dir).expect("remove temp checkout");
    db.finish().await;
}

#[derive(Clone)]
struct HistoryStub {
    pack: Vec<u8>,
    want: String,
}

async fn history_stub_api(
    AxumState(stub): AxumState<HistoryStub>,
    request: Request<Body>,
) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let body = request
        .into_body()
        .collect()
        .await
        .map_or_else(|_| Vec::new(), |collected| collected.to_bytes().to_vec());
    if path.starts_with("/app/installations/") {
        return Json(json!({"token": "ghs_history_stub"})).into_response();
    }
    if method == Method::POST && path.ends_with(".git/git-upload-pack") {
        let text = String::from_utf8_lossy(&body);
        if !text.contains(&format!("want {}", stub.want)) || !text.contains("deepen 50") {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"message": "missing want or deepen in fetch request"})),
            )
                .into_response();
        }
        return (
            StatusCode::OK,
            [("content-type", "application/x-git-upload-pack-result")],
            git_fake::upload_pack_response(&stub.pack),
        )
            .into_response();
    }
    (
        StatusCode::NOT_FOUND,
        Json(json!({"message": "unexpected history stub path"})),
    )
        .into_response()
}

async fn serve_history_stub(want: &str, pack: Vec<u8>) -> String {
    let router = Router::new()
        .fallback(history_stub_api)
        .with_state(HistoryStub {
            pack,
            want: want.to_owned(),
        });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind history stub");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{address}")
}

// ─────────────────────────────────────────────────────────────────────────────
// U17 — dev-env runtime truth: setup, spec freshness, restore teardown, image definition
// ─────────────────────────────────────────────────────────────────────────────

// @verify=CC-U17-01
#[tokio::test]
async fn setup_runs_once_and_failure_surfaces() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let root = u11_local_root("u17-setup");
    let path_env = u11_path_env(&root);
    let (mock, url) = dev_kube::MockKube::spawn_local(&root, &[("PATH", path_env.as_str())]).await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);

    // Passing setup: two commands run in order at the first successful start, their exit codes
    // and bounded output are recorded, and a later open reuses the container without re-running.
    let passing_manifest = json!({
        "image": IMAGE_A,
        "setup": [
            {"argv": ["sh", "-c", "echo setup-one"], "cwd": "."},
            {"argv": ["sh", "-c", "echo setup-two"], "timeout": 30}
        ]
    })
    .to_string();
    let (passing_workspace, _) = create_workspace(
        &db.pool,
        &[
            (MANIFEST_PATH, passing_manifest.as_str()),
            ("README.md", "# setup passes\n"),
        ],
    )
    .await;
    let opened = open_container(&state, &passing_workspace).await;
    assert_eq!(opened["state"], "running");
    assert_eq!(opened["setup_state"], "completed");
    let results = opened["setup_results"].as_array().expect("setup results");
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["index"], 0);
    assert_eq!(results[0]["status"], "passed");
    assert_eq!(results[0]["exit_code"], 0);
    assert_eq!(results[0]["cwd"], "/workspace");
    assert!(
        results[0]["stdout"]
            .as_str()
            .expect("setup stdout")
            .contains("setup-one")
    );
    assert_eq!(results[1]["index"], 1);
    assert_eq!(results[1]["status"], "passed");
    assert_eq!(results[1]["exit_code"], 0);
    assert!(
        results[1]["stdout"]
            .as_str()
            .expect("setup stdout")
            .contains("setup-two")
    );
    let passing_id = opened["id"].as_str().expect("dev env id").to_owned();
    let exec_after_open = mock.exec_count();
    let reopened = post_json(
        &state,
        "/api/dev-envs/open",
        json!({"workspace_id": passing_workspace}),
    )
    .await;
    assert_eq!(reopened.status(), StatusCode::OK);
    let reopened_body = body_json(reopened).await;
    assert_eq!(reopened_body["state"], "running");
    assert_eq!(reopened_body["reused"], true);
    assert_eq!(reopened_body["id"], passing_id.as_str());
    assert_eq!(reopened_body["setup_state"], "completed");
    assert_eq!(
        mock.exec_count(),
        exec_after_open,
        "re-open of a running container did not re-run completed setup"
    );
    let (db_state, db_setup_state): (String, String) = sqlx::query_as(
        "SELECT state, setup_state FROM workspace_dev_envs \
         WHERE tenant_id = $1 AND id = $2::uuid",
    )
    .bind(TENANT)
    .bind(&passing_id)
    .fetch_one(&db.pool)
    .await
    .expect("passing setup row");
    assert_eq!(db_state, "running");
    assert_eq!(db_setup_state, "completed");

    // Failing setup: the first command passes, the second exits 7; the container is marked
    // failed with the failing command and exit code, its Pod is torn down, and both outcomes
    // are recorded.
    let failing_manifest = json!({
        "image": IMAGE_A,
        "setup": [
            {"argv": ["sh", "-c", "echo first-ok"]},
            {"argv": ["sh", "-c", "echo fail-marker >&2; exit 7"]}
        ]
    })
    .to_string();
    let (failing_workspace, _) = create_workspace(
        &db.pool,
        &[
            (MANIFEST_PATH, failing_manifest.as_str()),
            ("README.md", "# setup fails\n"),
        ],
    )
    .await;
    let started = post_json(
        &state,
        "/api/dev-envs/open",
        json!({"workspace_id": failing_workspace}),
    )
    .await;
    assert_eq!(started.status(), StatusCode::OK);
    let started_body = body_json(started).await;
    let failing_id = started_body["id"].as_str().expect("failing id").to_owned();
    let failing_pod = started_body["pod_name"]
        .as_str()
        .expect("failing pod name")
        .to_owned();
    let failed = wait_container_terminal(&state, &failing_id).await;
    assert_eq!(failed["state"], "failed");
    assert_eq!(failed["setup_state"], "failed");
    let last_error = failed["last_error"].as_str().expect("last_error");
    assert!(last_error.contains("setup[1]"), "{last_error}");
    assert!(last_error.contains("exited 7"), "{last_error}");
    assert!(last_error.contains("fail-marker"), "{last_error}");
    let failed_results = failed["setup_results"]
        .as_array()
        .expect("failed setup results");
    assert_eq!(failed_results.len(), 2);
    assert_eq!(failed_results[0]["status"], "passed");
    assert_eq!(failed_results[0]["exit_code"], 0);
    assert_eq!(failed_results[1]["status"], "failed");
    assert_eq!(failed_results[1]["exit_code"], 7);
    assert!(
        failed_results[1]["stderr"]
            .as_str()
            .expect("failing stderr")
            .contains("fail-marker")
    );
    assert!(
        !mock.pod_exists(&failing_pod),
        "failed setup tore the Pod down"
    );
    assert!(mock.deleted().iter().any(|name| name == &failing_pod));

    db.finish().await;
}

// @verify=CC-U17-02
#[tokio::test]
async fn manifest_change_detected_on_open() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (mock, url) = dev_kube::MockKube::spawn().await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, initial_revision) = create_manifest_workspace(
        &db.pool,
        &[("README.md", "# demo\n"), ("notes.txt", "one\n")],
        json!({}),
    )
    .await;
    let opened = open_container(&state, &workspace_id).await;
    assert_eq!(opened["state"], "running");
    assert_eq!(opened["image"], IMAGE_A);
    let id = opened["id"].as_str().expect("dev env id").to_owned();
    let pod_name = opened["pod_name"].as_str().expect("pod name").to_owned();
    assert!(mock.pod_exists(&pod_name));

    let changed_manifest = json!({"image": IMAGE_B}).to_string();
    let changed_revision = apply_write(
        &db.pool,
        &workspace_id,
        initial_revision,
        MANIFEST_PATH,
        &changed_manifest,
    )
    .await;
    assert!(changed_revision > initial_revision);

    // `open` re-resolves the manifest at the workspace revision and refuses divergence under a
    // running container with a typed error; row and Pod still agree on the old spec.
    let refused = post_json(
        &state,
        "/api/dev-envs/open",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    let refused_body = body_json(refused).await;
    assert_eq!(error_code(&refused_body), "dev_env_spec_changed");
    assert_eq!(
        refused_body["error"]["details"]["workspace_revision"],
        changed_revision
    );
    assert_eq!(
        refused_body["error"]["details"]["spec_revision"],
        initial_revision
    );
    let changed = refused_body["error"]["details"]["changed"]
        .as_array()
        .expect("changed fields");
    assert!(
        changed.iter().any(|field| field == "image"),
        "{refused_body}"
    );
    let status = post_json(&state, "/api/dev-envs/status", json!({"id": id})).await;
    assert_eq!(status.status(), StatusCode::OK);
    let status_body = body_json(status).await;
    assert_eq!(status_body["state"], "running");
    assert_eq!(status_body["image"], IMAGE_A);
    assert_eq!(status_body["image_digest"], DIGEST_A);
    assert_eq!(status_body["pod_phase"], "running");
    assert!(mock.pod_exists(&pod_name));
    assert_eq!(
        mock.manifests().last().expect("manifest")["spec"]["containers"][0]["image"],
        IMAGE_A
    );

    // `reopen` reconstructs the Pod under the re-resolved spec; the row and Pod move together.
    let reopened = post_json(
        &state,
        "/api/dev-envs/reopen",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(reopened.status(), StatusCode::OK);
    let reopened_body = body_json(reopened).await;
    assert_eq!(reopened_body["state"], "starting");
    assert_eq!(reopened_body["image"], IMAGE_B);
    let running = wait_container_running(&state, &id).await;
    assert_eq!(running["state"], "running");
    assert_eq!(running["image"], IMAGE_B);
    assert_eq!(running["image_digest"], DIGEST_B);
    assert_eq!(running["spec_revision"], changed_revision);
    assert_eq!(mock.manifests().len(), 2);
    assert_eq!(
        mock.manifests()[1]["spec"]["containers"][0]["image"],
        IMAGE_B
    );
    assert_eq!(
        mock.manifests()[1]["spec"]["containers"][0]["env"][0]["name"],
        "HOME"
    );
    let (row_image, row_spec, row_revision): (String, Value, i64) = sqlx::query_as(
        "SELECT image, spec, revision FROM workspace_dev_envs \
         WHERE tenant_id = $1 AND id = $2::uuid",
    )
    .bind(TENANT)
    .bind(&id)
    .fetch_one(&db.pool)
    .await
    .expect("updated dev-env row");
    assert_eq!(row_image, IMAGE_B);
    assert_eq!(row_spec["image"], IMAGE_B);
    assert_eq!(row_image, running["image"].as_str().expect("view image"));
    assert_eq!(row_revision, changed_revision);

    // A later open resolves to the same spec and reuses the running container.
    let after = post_json(
        &state,
        "/api/dev-envs/open",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(after.status(), StatusCode::OK);
    let after_body = body_json(after).await;
    assert_eq!(after_body["state"], "running");
    assert_eq!(after_body["reused"], true);
    assert_eq!(after_body["image"], IMAGE_B);

    db.finish().await;
}

// @verify=CC-U17-03
#[tokio::test]
async fn workspace_restore_closes_dev_container() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (mock, url) = dev_kube::MockKube::spawn().await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision) = create_manifest_workspace(
        &db.pool,
        &[("README.md", "# demo\n"), ("notes.txt", "one\n")],
        json!({}),
    )
    .await;
    let opened = open_container(&state, &workspace_id).await;
    assert_eq!(opened["state"], "running");
    let id = opened["id"].as_str().expect("dev env id").to_owned();
    let pod_name = opened["pod_name"].as_str().expect("pod name").to_owned();
    assert!(mock.pod_exists(&pod_name));

    // Advance the workspace so restoring the creation snapshot changes the tree.
    let changed_revision =
        apply_write(&db.pool, &workspace_id, revision, "notes.txt", "two\n").await;
    assert!(changed_revision > revision);

    let restored = post_json(
        &state,
        "/api/workspaces/restore",
        json!({"id": workspace_id}),
    )
    .await;
    assert_eq!(restored.status(), StatusCode::OK);
    let restored_body = body_json(restored).await;
    assert_eq!(restored_body["changed"], true);
    assert!(
        !mock.pod_exists(&pod_name),
        "restore deleted the dev-container Pod"
    );
    assert!(mock.deleted().iter().any(|name| name == &pod_name));

    let status = post_json(&state, "/api/dev-envs/status", json!({"id": id})).await;
    assert_eq!(status.status(), StatusCode::OK);
    let status_body = body_json(status).await;
    assert_eq!(status_body["state"], "closed");
    assert_eq!(status_body["pod_phase"], "gone");
    assert_eq!(status_body["teardown_verified"], true);
    let (state_row, reason, verified): (String, Option<String>, bool) = sqlx::query_as(
        "SELECT state, close_reason, teardown_verified FROM workspace_dev_envs \
         WHERE tenant_id = $1 AND id = $2::uuid",
    )
    .bind(TENANT)
    .bind(&id)
    .fetch_one(&db.pool)
    .await
    .expect("restored dev-env row");
    assert_eq!(state_row, "closed");
    assert_eq!(reason.as_deref(), Some("workspace_restored"));
    assert!(verified, "Pod absence was verified");

    db.finish().await;
}

fn repo_file(relative: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

// @verify=CC-U17-04
//
// IMAGE-DEFINITION + CONTRACT-ONLY in GitHub-hosted CI. The dev-env image is published by
// `.github/workflows/dev-env-image.yml`, which builds and smokes the real image (toolchain,
// unprivileged PostgreSQL 19 + Redis start on a read-only root). Rootless Docker/buildkit under
// the cluster's kata RuntimeClass needs the live cluster, so that proof is recorded as a
// follow-up in the U17 PR; the fake `docker`/`psql` test stand-ins are marked CONTRACT-ONLY.
#[test]
fn real_dev_image_tooling() {
    let dockerfile = repo_file("images/dev-env/Dockerfile");
    let base_line = dockerfile
        .lines()
        .find(|line| {
            line.trim_start().starts_with(
                "ARG RUNNER_BASE_IMAGE=ghcr.io/nonagenticai/coding-runner-base@sha256:",
            )
        })
        .expect("dev-env Dockerfile pins the runner base image by digest");
    let digest = base_line
        .rsplit("sha256:")
        .next()
        .expect("runner base image digest")
        .trim();
    assert_eq!(
        digest.len(),
        64,
        "base digest is sha256:<64 hex>: {base_line}"
    );
    assert!(
        digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "{base_line}"
    );
    assert!(dockerfile.contains("FROM ${RUNNER_BASE_IMAGE}"));
    assert!(
        !dockerfile.contains("/usr/local/bin/coding-runner"),
        "the dev-env image carries no coding-runner binary"
    );

    // The runner toolchain base image carries PostgreSQL 19 and Redis; the thin runner image
    // only adds the coding-runner binary on top of that base.
    let base_dockerfile = repo_file("images/runner-base/Dockerfile");
    assert!(base_dockerfile.contains("FROM postgres:19@sha256:"));
    assert!(base_dockerfile.contains("redis-server"));

    // Rootless Docker, buildx, compose plugin and BuildKit are installed and on PATH.
    for package in [
        "docker.io",
        "docker-cli",
        "docker-buildx",
        "docker-compose",
        "rootlesskit",
        "slirp4netns",
        "fuse-overlayfs",
        "uidmap",
    ] {
        assert!(
            dockerfile.contains(package),
            "dev-env Dockerfile installs {package}"
        );
    }
    for tool in [
        "/usr/local/bin/dockerd-rootless.sh",
        "/usr/local/bin/buildkitd-rootless",
        "/usr/local/bin/buildkitd",
        "--net=host",
        "--oci-worker-no-process-sandbox",
        "--storage-driver=vfs",
        "coding-proc-unmask",
        "chmod 4755",
        "/etc/subuid",
        "/etc/subgid",
        "docker buildx version",
        "docker compose version",
        "initdb --version",
        "psql --version",
        "redis-server --version",
        "/usr/lib/postgresql/19/bin/postgres",
    ] {
        assert!(
            dockerfile.contains(tool),
            "dev-env Dockerfile provides/checks {tool}"
        );
    }
    let last_user = dockerfile
        .lines()
        .rev()
        .find(|line| line.trim_start().starts_with("USER "))
        .expect("USER instruction");
    assert_eq!(
        last_user.trim(),
        "USER 65532:65532",
        "the image stays non-root"
    );

    // The publishing workflow builds the Dockerfile on PRs, smokes toolchain + PG19 + Redis,
    // and pushes a digest-pinned image on main.
    let workflow = repo_file(".github/workflows/dev-env-image.yml");
    for needle in [
        "images/dev-env/Dockerfile",
        "docker/setup-buildx-action",
        "docker buildx build",
        "ghcr.io/${{ github.repository }}-dev-env-image",
        "docker push",
        "pull_request:",
        "PostgreSQL 19",
        "redis-server",
        "id -u",
    ] {
        assert!(
            workflow.contains(needle),
            "dev-env-image workflow contains {needle}"
        );
    }

    // Detection resolves the published dev-env image from CODING_DEV_ENV_IMAGE (ghcr.io is on
    // the default registry allowlist), while the built-in services contract points at PG19 and
    // Redis at the fixed loopback ports.
    assert_eq!(coding::dev_env::DEV_ENV_IMAGE_ENV, "CODING_DEV_ENV_IMAGE");
    let dev_image = format!("ghcr.io/nonagenticai/coding-dev-env-image@{DIGEST_B}");
    let policy =
        coding::dev_env::DevEnvPolicy::default_policy().with_builtin_image(Some(dev_image.clone()));
    assert_eq!(policy.builtin_image(), Some(dev_image.as_str()));
    assert!(policy.allows("ghcr.io"));
    assert!(
        coding::dev_container::exec_plan::POSTGRES_DSN.contains(":5432")
            && coding::dev_container::exec_plan::REDIS_DSN.contains(":6379")
    );
}
// ─────────────────────────────────────────────────────────────────────────────
// U16 — real Containerfile build (builder job → service validation/push → cached digest)
// ─────────────────────────────────────────────────────────────────────────────

const U16_BUILDER_IMAGE: &str = "ghcr.io/example/coding-builder@sha256:2222222222222222222222222222222222222222222222222222222222222222";
const U16_REGISTRY_USER: &str = "registry";
const U16_REGISTRY_PASSWORD: &str = "test-registry-password";

fn configure_u16_env(registry_url: &str) {
    // reason: the worker sandbox and the dev-env resolver read process env; CONTAINER_ENV_LOCK
    // serialises the dev-env tests that mutate it.
    unsafe {
        std::env::set_var("CODING_BUILDER_IMAGE", U16_BUILDER_IMAGE);
        std::env::set_var("CODING_DEV_ENV_REGISTRY_URL", registry_url);
        std::env::set_var("CODING_DEV_ENV_REGISTRY_USERNAME", U16_REGISTRY_USER);
        std::env::set_var("CODING_DEV_ENV_REGISTRY_PASSWORD", U16_REGISTRY_PASSWORD);
        std::env::remove_var("CODING_DEV_ENV_REGISTRY_CA_PATH");
        std::env::remove_var("CODING_DEV_ENV_REGISTRIES");
        std::env::remove_var("CODING_DEV_ENV_IMAGE");
        std::env::set_var("CODING_RUNS_NAMESPACE", "coding-runs");
        std::env::set_var("CODING_RUNNER_IMAGE", KUBE_RUNNER_IMAGE);
        std::env::set_var("CODING_RUNS_PULL_SECRET", "registry-pull-secret");
        std::env::set_var("CODING_KATA_RUNTIME_CLASS", "coding-kata");
        std::env::set_var("CODING_KATA_RUNTIME_CLASS_LARGE", "coding-kata-large");
        std::env::set_var("SANDBOX_TOKEN", "test-token");
        std::env::remove_var("SANDBOX_CA_PATH");
    }
}

fn builder_sandbox(kube_url: &str) -> coding::sandbox::Sandbox {
    let mut config = support::config(kube_url);
    config.builder_image = Some(U16_BUILDER_IMAGE.to_owned());
    coding::sandbox::Sandbox::new(config).expect("builder sandbox client")
}

async fn spawn_api(state: &AppState) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind api");
    let address = listener.local_addr().expect("api address");
    let router = coding::sandbox_listener::router(state.pool.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{address}")
}

fn u16_manifest() -> String {
    json!({
        "image": IMAGE_A,
        "build": {
            "containerfile": "Dockerfile",
            "context": "app",
            "args": [{"name": "MODE", "value": "dev"}]
        }
    })
    .to_string()
}

async fn u16_build_workspace(pool: &PgPool) -> (String, i64) {
    let manifest = u16_manifest();
    let containerfile = format!("FROM {IMAGE_A}\nCOPY hello.txt /hello.txt\n");
    create_workspace(
        pool,
        &[
            (MANIFEST_PATH, manifest.as_str()),
            ("Dockerfile", containerfile.as_str()),
            ("app/hello.txt", "hello world\n"),
        ],
    )
    .await
}

async fn u16_claim_builder_job(pool: &PgPool) -> coding::store::JobClaim {
    coding::store::claim_job(pool, "u16-test-worker", 120)
        .await
        .expect("claim query")
        .expect("a queued builder job")
}

async fn u16_execute_claimed_job(
    pool: &PgPool,
    sandbox: &coding::sandbox::Sandbox,
    api_url: Option<&str>,
    claim: coding::store::JobClaim,
) -> Result<Value, coding::domain::JobError> {
    let outcome =
        coding::worker::execute_sandbox(sandbox, pool, api_url, None, claim.clone()).await;
    match &outcome {
        Ok(result) => {
            coding::store::complete_job(pool, &claim.lease_owner, &claim.id, result)
                .await
                .expect("complete job");
        }
        Err(error) => {
            coding::store::fail_job(pool, &claim.lease_owner, &claim.id, error)
                .await
                .expect("fail job");
        }
    }
    outcome
}

async fn u16_build_jobs(pool: &PgPool) -> i64 {
    let row: (i64,) =
        sqlx::query_as("SELECT count(*) FROM jobs WHERE tenant_id = $1 AND kind = 'dev_env_build'")
            .bind(TENANT)
            .fetch_one(pool)
            .await
            .expect("count build jobs");
    row.0
}

async fn u16_build_row(
    pool: &PgPool,
    content_hash: &str,
) -> (String, Option<String>, Option<String>, Option<String>) {
    sqlx::query_as(
        "SELECT state, image, image_digest, last_error FROM dev_env_image_builds \
         WHERE tenant_id = $1 AND content_hash = $2",
    )
    .bind(TENANT)
    .bind(content_hash)
    .fetch_one(pool)
    .await
    .expect("build row")
}

// @verify=CC-U16-01
#[tokio::test]
async fn builder_job_produces_oci_archive_without_credentials() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (registry, registry_url) =
        dev_env_builder::MockRegistry::spawn(U16_REGISTRY_USER, U16_REGISTRY_PASSWORD).await;
    configure_u16_env(&registry_url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision) = u16_build_workspace(&db.pool).await;

    let resolved = resolve(
        &state,
        json!({"workspace_id": workspace_id, "revision": revision}),
    )
    .await;
    assert_eq!(resolved.status(), StatusCode::OK);
    let resolved_body = body_json(resolved).await;
    assert_eq!(resolved_body["build"]["state"], "pending");
    assert!(resolved_body.get("image").is_none());
    let content_hash = resolved_body["build"]["content_hash"]
        .as_str()
        .expect("content hash")
        .to_owned();

    let (kube, kube_url) =
        dev_env_builder::BuilderKube::spawn(dev_env_builder::BuilderMode::Success).await;
    let sandbox = builder_sandbox(&kube_url);
    let api_url = spawn_api(&state).await;
    let claim = u16_claim_builder_job(&db.pool).await;
    assert_eq!(claim.kind, coding::domain::JobKind::DevEnvBuild);
    let result = u16_execute_claimed_job(&db.pool, &sandbox, Some(&api_url), claim)
        .await
        .expect("builder job succeeds");
    assert_eq!(result["status"], "succeeded");
    assert!(
        kube.wait_terminal(std::time::Duration::from_secs(5)).await,
        "simulated builder reached a terminal phase"
    );
    let simulation = kube.simulation().expect("simulated builder ran");
    assert_eq!(
        simulation.upload_status, 200,
        "upload body: {}",
        simulation.upload_body
    );

    // Pod spec: digest-pinned published builder image, non-root, read-only root, no credential;
    // SETUID/SETGID are added inside the kata VM so rootlesskit's newuidmap can map the
    // image's subordinate ID range.
    let manifest = kube.manifest().expect("builder Pod manifest");
    let spec = &manifest["spec"];
    let container = &spec["containers"][0];
    assert_eq!(container["name"], "builder");
    assert_eq!(container["image"], U16_BUILDER_IMAGE);
    assert_eq!(spec["automountServiceAccountToken"], false);
    assert_eq!(spec["securityContext"]["runAsNonRoot"], true);
    assert_eq!(spec["securityContext"]["runAsUser"], 65532);
    assert_eq!(container["securityContext"]["readOnlyRootFilesystem"], true);
    assert_eq!(
        container["securityContext"]["allowPrivilegeEscalation"],
        true
    );
    assert_eq!(
        container["securityContext"]["capabilities"]["drop"],
        json!(["ALL"])
    );
    assert_eq!(
        container["securityContext"]["capabilities"]["add"],
        json!(["SETUID", "SETGID", "DAC_OVERRIDE", "SYS_ADMIN"])
    );
    assert!(
        spec.get("imagePullSecrets").is_none(),
        "builder Pod must carry no pull secret: {manifest}"
    );
    let manifest_text = manifest.to_string();
    for forbidden in [
        U16_REGISTRY_PASSWORD,
        "imagePullSecrets",
        "secretKeyRef",
        "registry-pull-secret",
        "SCCACHE",
        "ghs_",
        "x-access-token",
        "-----BEGIN",
    ] {
        assert!(
            !manifest_text.contains(forbidden),
            "builder Pod manifest carries forbidden credential marker {forbidden}"
        );
    }
    let env = container["env"].as_array().expect("container env");
    assert_eq!(
        env.len(),
        1,
        "builder Pod env only carries CODING_JOB_SPEC: {env:?}"
    );
    assert_eq!(env[0]["name"], "CODING_JOB_SPEC");
    let job_spec: Value =
        serde_json::from_str(env[0]["value"].as_str().expect("job spec")).expect("spec JSON");
    assert_eq!(job_spec["kind"], "dev_env_build");
    assert_eq!(
        job_spec["input"]["dev_env_build"]["content_hash"],
        content_hash.as_str()
    );
    assert_eq!(job_spec["input"]["dev_env_build"]["base_image"], IMAGE_A);
    assert_eq!(job_spec["input"]["source"]["kind"], "upload");
    assert!(
        job_spec["input"]["source"]["url"]
            .as_str()
            .is_some_and(|url| url.contains("/api/sources/"))
    );
    assert!(
        job_spec["build_upload"]["url"]
            .as_str()
            .is_some_and(|url| url.ends_with("/api/jobs/dev-env-build/upload"))
    );
    assert!(!job_spec.to_string().contains(U16_REGISTRY_PASSWORD));
    assert!(!job_spec.to_string().contains(&registry_url));

    // Produced OCI archive: bounded, base-digest annotated, layers carry the added file.
    assert!(
        simulation
            .source_files
            .iter()
            .any(|path| path == "Containerfile")
    );
    assert!(
        simulation
            .source_files
            .iter()
            .any(|path| path == "context/hello.txt")
    );
    assert!(simulation.archive.len() <= coding::dev_env_build::MAX_OCI_ARCHIVE_BYTES);
    let parsed = coding::dev_env_build::parse_oci_archive(&simulation.archive, Some(DIGEST_A))
        .expect("valid OCI archive");
    assert!(parsed.layers.len() <= coding::dev_env_build::MAX_OCI_LAYERS);
    assert_eq!(
        parsed.manifest["annotations"][coding::dev_env_build::BASE_DIGEST_ANNOTATION],
        DIGEST_A
    );
    assert_eq!(
        parsed.config["config"]["Labels"][coding::dev_env_build::BASE_DIGEST_ANNOTATION],
        DIGEST_A
    );
    assert_eq!(parsed.layers.len(), 1);
    let layer_tar = parsed.layers[0].data.clone();
    let mut archive = tar::Archive::new(std::io::Cursor::new(layer_tar));
    let mut found = false;
    for entry in archive.entries().expect("layer entries") {
        let mut entry = entry.expect("layer entry");
        if entry.path().expect("entry path").to_string_lossy() == "hello.txt" {
            let mut content = String::new();
            std::io::Read::read_to_string(&mut entry, &mut content).expect("layer file");
            assert_eq!(content, "hello world\n");
            found = true;
        }
    }
    assert!(found, "layer must carry the added file");

    // Completed build row records the registry digest, not a content-hash fabrication.
    let upload_response: Value =
        serde_json::from_str(&simulation.upload_body).expect("upload JSON");
    assert_eq!(upload_response["content_hash"], content_hash.as_str());
    let image = upload_response["image"].as_str().expect("image");
    assert!(image.contains(&format!("/coding-dev-env/{TENANT}/{content_hash}@sha256:")));
    assert_eq!(
        upload_response["image_digest"],
        upload_response["manifest_digest"]
    );
    let (state_col, row_image, row_digest, row_error) =
        u16_build_row(&db.pool, &content_hash).await;
    assert_eq!(state_col, "completed");
    assert_eq!(row_image.as_deref(), Some(image));
    assert_eq!(
        row_digest.as_deref(),
        upload_response["image_digest"].as_str()
    );
    assert!(row_error.is_none());
    assert!(
        !kube.deleted().is_empty(),
        "builder Pod is deleted after the job"
    );
    let _ = registry;
    db.finish().await;
}

// @verify=CC-U16-02
#[tokio::test]
async fn build_pushed_under_tenant_path_and_cached() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (registry, registry_url) =
        dev_env_builder::MockRegistry::spawn(U16_REGISTRY_USER, U16_REGISTRY_PASSWORD).await;
    configure_u16_env(&registry_url);
    let registry_host = registry_url.trim_start_matches("http://").to_owned();
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision) = u16_build_workspace(&db.pool).await;
    let resolved = resolve(
        &state,
        json!({"workspace_id": workspace_id, "revision": revision}),
    )
    .await;
    assert_eq!(resolved.status(), StatusCode::OK);
    let resolved_body = body_json(resolved).await;
    let content_hash = resolved_body["build"]["content_hash"]
        .as_str()
        .expect("content hash")
        .to_owned();
    assert_eq!(u16_build_jobs(&db.pool).await, 1);

    let (kube, kube_url) =
        dev_env_builder::BuilderKube::spawn(dev_env_builder::BuilderMode::Success).await;
    let sandbox = builder_sandbox(&kube_url);
    let api_url = spawn_api(&state).await;
    let claim = u16_claim_builder_job(&db.pool).await;
    let result = u16_execute_claimed_job(&db.pool, &sandbox, Some(&api_url), claim)
        .await
        .expect("builder job succeeds");
    assert_eq!(result["status"], "succeeded");
    let simulation = kube.simulation().expect("simulated builder");
    assert_eq!(
        simulation.upload_status, 200,
        "upload body: {}",
        simulation.upload_body
    );
    let upload: Value = serde_json::from_str(&simulation.upload_body).expect("upload JSON");
    let image = upload["image"].as_str().expect("image").to_owned();
    let image_digest = upload["image_digest"].as_str().expect("digest").to_owned();
    let repository = format!("coding-dev-env/{TENANT}/{content_hash}");
    assert_eq!(
        image,
        format!("{registry_host}/{repository}@{image_digest}")
    );
    assert_eq!(upload["manifest_digest"], image_digest.as_str());

    // The registry holds the manifest and every blob at the tenant-scoped path.
    let (media_type, manifest_bytes) = registry
        .manifest(&repository, &image_digest)
        .expect("pushed manifest");
    assert!(media_type.contains("manifest"));
    let manifest: Value = serde_json::from_slice(&manifest_bytes).expect("manifest JSON");
    let config_digest = manifest["config"]["digest"]
        .as_str()
        .expect("config digest");
    assert!(
        registry.blob(&repository, config_digest).is_some(),
        "config blob stored"
    );
    for layer in manifest["layers"].as_array().expect("layers") {
        let digest = layer["digest"].as_str().expect("layer digest");
        assert!(
            registry.blob(&repository, digest).is_some(),
            "layer blob stored"
        );
    }
    assert!(
        registry.requests().iter().all(|request| request.authorized),
        "every push request used the service credential"
    );
    assert!(
        registry
            .requests()
            .iter()
            .any(|request| request.path.contains(&repository)),
        "push path is tenant-scoped"
    );
    // Pullable through the Registry v2 HTTP API with the service credential.
    let client = reqwest::Client::new();
    let pull = client
        .get(format!(
            "{registry_url}/v2/{repository}/manifests/{image_digest}"
        ))
        .basic_auth(U16_REGISTRY_USER, Some(U16_REGISTRY_PASSWORD))
        .send()
        .await
        .expect("pull manifest");
    assert_eq!(pull.status().as_u16(), 200);
    assert_eq!(
        pull.headers()
            .get("docker-content-digest")
            .and_then(|value| value.to_str().ok()),
        Some(image_digest.as_str())
    );
    let _ = pull.bytes().await.expect("manifest body");

    // A second resolve with the same content hits the cache: same digest, no second build job.
    let requests_before = registry.requests().len();
    let second = resolve(
        &state,
        json!({"workspace_id": workspace_id, "revision": revision}),
    )
    .await;
    assert_eq!(second.status(), StatusCode::OK);
    let second_body = body_json(second).await;
    assert_eq!(second_body["image"], image.as_str());
    assert_eq!(second_body["image_digest"], image_digest.as_str());
    assert_eq!(second_body["build"]["state"], "completed");
    assert_eq!(
        u16_build_jobs(&db.pool).await,
        1,
        "cache hit must not enqueue another build"
    );
    assert_eq!(
        registry.requests().len(),
        requests_before,
        "cache hit must not push again"
    );
    let (builds,): (i32,) = sqlx::query_as(
        "SELECT builds FROM dev_env_image_builds WHERE tenant_id = $1 AND content_hash = $2",
    )
    .bind(TENANT)
    .bind(&content_hash)
    .fetch_one(&db.pool)
    .await
    .expect("build row counters");
    assert_eq!(builds, 1);
    db.finish().await;
}

// @verify=CC-U16-03
#[tokio::test]
async fn build_spec_never_yields_fabricated_digest() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (registry, registry_url) =
        dev_env_builder::MockRegistry::spawn(U16_REGISTRY_USER, U16_REGISTRY_PASSWORD).await;
    configure_u16_env(&registry_url);
    let registry_host = registry_url.trim_start_matches("http://").to_owned();
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision) = u16_build_workspace(&db.pool).await;

    let resolved = resolve(
        &state,
        json!({"workspace_id": workspace_id, "revision": revision}),
    )
    .await;
    assert_eq!(resolved.status(), StatusCode::OK);
    let resolved_body = body_json(resolved).await;
    let content_hash = resolved_body["build"]["content_hash"]
        .as_str()
        .expect("content hash")
        .to_owned();
    let first_job_id = resolved_body["build"]["job_id"]
        .as_str()
        .expect("first build job id")
        .to_owned();
    assert_eq!(resolved_body["build"]["state"], "pending");
    assert!(
        resolved_body.get("image").is_none(),
        "resolve must not return a fabricated image: {resolved_body}"
    );
    assert!(
        resolved_body.get("image_digest").is_none(),
        "resolve must not return a fabricated digest: {resolved_body}"
    );
    let fabricated = format!("sha256:{content_hash}");
    assert_ne!(resolved_body["image_digest"], json!(fabricated.as_str()));
    assert!(
        !resolved_body.to_string().contains(&fabricated),
        "no fabricated content-hash digest anywhere: {resolved_body}"
    );
    assert_eq!(
        u16_build_jobs(&db.pool).await,
        1,
        "resolve enqueues exactly one builder job"
    );

    // Opening while queued reports the build in progress and creates no container Pod.
    let opened = post_json(
        &state,
        "/api/dev-envs/open",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(opened.status(), StatusCode::OK);
    let opened_body = body_json(opened).await;
    assert_eq!(opened_body["state"], "building", "{opened_body}");
    assert_eq!(opened_body["build_state"], "pending");
    assert!(opened_body.get("image").is_none());
    assert!(opened_body.get("image_digest").is_none());

    // A builder that fails records the typed failure on the build row.
    let (kube, kube_url) = dev_env_builder::BuilderKube::spawn(dev_env_builder::BuilderMode::Fail(
        "buildkit failed: synthetic builder error".to_owned(),
    ))
    .await;
    let sandbox = builder_sandbox(&kube_url);
    let claim = u16_claim_builder_job(&db.pool).await;
    let failure = u16_execute_claimed_job(&db.pool, &sandbox, Some("http://127.0.0.1:9"), claim)
        .await
        .expect_err("a failed builder pod fails the job");
    assert_eq!(failure.code, "runner_failed");
    let (state_col, row_image, row_digest, row_error) =
        u16_build_row(&db.pool, &content_hash).await;
    assert_eq!(state_col, "failed");
    assert!(row_image.is_none());
    assert!(row_digest.is_none());
    assert!(row_error.is_some());
    u38_elapse_cooldown(&db.pool, &content_hash, 300).await;

    // A later resolve for the same content queues a fresh attempt (U38) and still never
    // fabricates a digest; opening while that retry is pending reports the build in progress
    // and creates no dev-container Pod.
    let resolved_again = resolve(
        &state,
        json!({"workspace_id": workspace_id, "revision": revision}),
    )
    .await;
    assert_eq!(resolved_again.status(), StatusCode::OK);
    let resolved_again_body = body_json(resolved_again).await;
    assert_eq!(resolved_again_body["build"]["state"], "pending");
    assert!(
        resolved_again_body.get("image").is_none(),
        "a retried build still carries no image: {resolved_again_body}"
    );
    assert!(resolved_again_body.get("image_digest").is_none());
    assert!(
        !resolved_again_body.to_string().contains(&fabricated),
        "no fabricated content-hash digest anywhere: {resolved_again_body}"
    );
    let retry_job_id = resolved_again_body["build"]["job_id"]
        .as_str()
        .expect("retry builder job id")
        .to_owned();
    assert_ne!(retry_job_id, first_job_id);
    assert_eq!(
        u16_build_jobs(&db.pool).await,
        2,
        "a failed build is retried as a fresh builder job"
    );
    let opened_retry = post_json(
        &state,
        "/api/dev-envs/open",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(opened_retry.status(), StatusCode::OK);
    let opened_retry_body = body_json(opened_retry).await;
    assert_eq!(opened_retry_body["state"], "building");
    assert_eq!(opened_retry_body["build_state"], "pending");
    assert_eq!(
        kube.created_count(),
        1,
        "open created no new Pod while the retry build is pending"
    );

    // An image tag resolves to a digest once at resolve time via the service credential.
    let tag_digest = format!("sha256:{}", "22".repeat(32));
    registry.set_tag("example/dev", "tag", &tag_digest);
    let tag_manifest = json!({"image": format!("{registry_host}/example/dev:tag")}).to_string();
    let (tag_workspace, tag_revision) =
        create_workspace(&db.pool, &[(MANIFEST_PATH, tag_manifest.as_str())]).await;
    let tag_resolved = resolve(
        &state,
        json!({"workspace_id": tag_workspace, "revision": tag_revision}),
    )
    .await;
    assert_eq!(tag_resolved.status(), StatusCode::OK);
    let tag_body = body_json(tag_resolved).await;
    assert_eq!(
        tag_body["image"],
        format!("{registry_host}/example/dev@{tag_digest}").as_str()
    );
    assert_eq!(tag_body["image_digest"], tag_digest.as_str());
    assert_eq!(registry.count("HEAD", "/v2/example/dev/manifests/tag"), 1);
    assert!(
        registry
            .requests()
            .iter()
            .filter(|request| request.path.contains("/v2/example/dev/manifests/tag"))
            .all(|request| request.authorized)
    );
    db.finish().await;
}

// @verify=CC-U16-04
#[test]
fn builder_deployment_prerequisites() {
    let workflow = include_str!("../.github/workflows/builder-image.yml");
    for needle in [
        "images/builder/Dockerfile",
        "ghcr.io/${{ github.repository }}-builder",
        "docker buildx build",
        "docker push",
        "RepoDigests",
        "sha256",
    ] {
        assert!(
            workflow.contains(needle),
            "builder workflow must contain {needle:?}"
        );
    }
    let dockerfile = include_str!("../images/builder/Dockerfile");
    for needle in [
        "BUILDKIT_VERSION",
        "BUILDKIT_SHA256",
        "moby/buildkit:v${BUILDKIT_VERSION}-rootless@sha256:${BUILDKIT_SHA256}",
        "rootlesskit",
        "coding-builder --version",
        "USER 65532:65532",
        "ENTRYPOINT [\"/usr/local/bin/coding-builder\"]",
        "read-only",
    ] {
        assert!(
            dockerfile.contains(needle),
            "builder Dockerfile must contain {needle:?}"
        );
    }
    let prerequisites = include_str!("../deploy/dev-env-builder-prerequisites.yaml");
    for needle in [
        "coding-dev-env-registry-egress",
        "namespace: coding",
        "203.0.113.10/32",
        "port: 5000",
        "coding-runs-dev-env-builder-egress",
        "internal-ca",
        "/etc/coding-ca/ca.crt",
        "coding-dev-env-registry",
        "CODING_DEV_ENV_REGISTRY_URL",
        "CODING_DEV_ENV_REGISTRY_USERNAME",
        "CODING_DEV_ENV_REGISTRY_PASSWORD",
        "CODING_DEV_ENV_REGISTRY_CA_PATH",
        "CODING_BUILDER_IMAGE",
        "mounted ONLY in the coding and coding-worker containers",
    ] {
        assert!(
            prerequisites.contains(needle),
            "deployment prerequisites must record {needle:?}"
        );
    }

    // The worker refuses a tag-only builder image and emits a builder Pod with no credential.
    let env_pairs = [
        ("CODING_RUNS_NAMESPACE", "coding-runs"),
        ("CODING_RUNNER_IMAGE", KUBE_RUNNER_IMAGE),
        ("SANDBOX_API_URL", "http://127.0.0.1:1"),
        ("SANDBOX_TOKEN", "test-token"),
    ];
    let tag_only = coding::sandbox::SandboxConfig::from_lookup(
        |key| {
            if key == "CODING_BUILDER_IMAGE" {
                Some("ghcr.io/nonagenticai/coding-builder:latest".to_owned())
            } else {
                env_pairs
                    .iter()
                    .find(|(name, _)| *name == key)
                    .map(|(_, value)| (*value).to_owned())
            }
        },
        |_| None,
    );
    assert!(matches!(
        tag_only,
        Err(coding::sandbox::SandboxError::Invalid {
            name: "CODING_BUILDER_IMAGE",
            ..
        })
    ));
    let config = coding::sandbox::SandboxConfig::from_lookup(
        |key| {
            if key == "CODING_BUILDER_IMAGE" {
                Some(U16_BUILDER_IMAGE.to_owned())
            } else {
                env_pairs
                    .iter()
                    .find(|(name, _)| *name == key)
                    .map(|(_, value)| (*value).to_owned())
            }
        },
        |_| None,
    )
    .expect("valid builder sandbox config");
    assert_eq!(config.builder_image.as_deref(), Some(U16_BUILDER_IMAGE));
    let sandbox = coding::sandbox::Sandbox::new(config).expect("sandbox client");
    let manifest = sandbox
        .pod_manifest(
            "job-builder",
            "tenant-a",
            coding::domain::JobKind::DevEnvBuild,
            &json!({"kind": "dev_env_build"}),
        )
        .expect("builder manifest");
    assert_eq!(
        manifest["spec"]["containers"][0]["image"],
        U16_BUILDER_IMAGE
    );
    assert_eq!(manifest["spec"]["containers"][0]["name"], "builder");
    assert!(manifest["spec"].get("imagePullSecrets").is_none());
    assert_eq!(manifest["spec"]["automountServiceAccountToken"], false);
    assert!(!manifest.to_string().contains("secretKeyRef"));
    assert!(!manifest.to_string().contains("SCCACHE"));
}

// ─────────────────────────────────────────────────────────────────────────────
// U38 — a failed dev-env image build is not a terminal cache hit
// ─────────────────────────────────────────────────────────────────────────────

/// Number of concurrent resolves in the U38 retry-deduplication test.
const U38_CONCURRENT_RESOLVERS: usize = 4;

#[derive(Debug, sqlx::FromRow)]
struct U38BuildRow {
    state: String,
    image: Option<String>,
    image_digest: Option<String>,
    job_id: Option<String>,
    last_error: Option<String>,
    builds: i32,
}

async fn u38_build_row(pool: &PgPool, content_hash: &str) -> U38BuildRow {
    let row: U38BuildRow = sqlx::query_as(
        "SELECT state, image, image_digest, job_id::text AS job_id, last_error, builds \
         FROM dev_env_image_builds WHERE tenant_id = $1 AND content_hash = $2",
    )
    .bind(TENANT)
    .bind(content_hash)
    .fetch_one(pool)
    .await
    .expect("build row");
    row
}

/// Resolve the workspace's build spec once and return `(content_hash, first_job_id)`.
async fn u38_first_resolve(
    state: &AppState,
    workspace_id: &str,
    revision: i64,
) -> (String, String) {
    let resolved = resolve(
        state,
        json!({"workspace_id": workspace_id, "revision": revision}),
    )
    .await;
    assert_eq!(resolved.status(), StatusCode::OK);
    let body = body_json(resolved).await;
    assert_eq!(body["build"]["state"], "pending", "{body}");
    let content_hash = body["build"]["content_hash"]
        .as_str()
        .expect("content hash")
        .to_owned();
    let job_id = body["build"]["job_id"]
        .as_str()
        .expect("first build job id")
        .to_owned();
    (content_hash, job_id)
}

/// Claim the currently queued builder job and run it against a simulated failing builder Pod.
async fn u38_fail_queued_build(pool: &PgPool, message: &str) {
    let (kube, kube_url) =
        dev_env_builder::BuilderKube::spawn(dev_env_builder::BuilderMode::Fail(message.to_owned()))
            .await;
    let sandbox = builder_sandbox(&kube_url);
    let claim = u16_claim_builder_job(pool).await;
    assert_eq!(claim.kind, coding::domain::JobKind::DevEnvBuild);
    let failure = u16_execute_claimed_job(pool, &sandbox, Some("http://127.0.0.1:9"), claim)
        .await
        .expect_err("a failed builder pod fails the job");
    assert_eq!(failure.code, "runner_failed");
    assert_eq!(
        kube.created_count(),
        1,
        "the failing builder Pod was created once"
    );
}

/// Backdate a failed build row's timestamp so the automatic retry cooldown has elapsed.
async fn u38_elapse_cooldown(pool: &PgPool, content_hash: &str, seconds: i64) {
    sqlx::query(
        "UPDATE dev_env_image_builds SET updated_at = now() - ($3::bigint * interval '1 second') \
         WHERE tenant_id = $1 AND content_hash = $2",
    )
    .bind(TENANT)
    .bind(content_hash)
    .bind(seconds)
    .execute(pool)
    .await
    .expect("backdate failed build timestamp");
}

// @verify=CC-U38-1
#[tokio::test]
async fn cc_u38_1_failed_build_is_retried_on_resolve() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (_registry, registry_url) =
        dev_env_builder::MockRegistry::spawn(U16_REGISTRY_USER, U16_REGISTRY_PASSWORD).await;
    configure_u16_env(&registry_url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision) = u16_build_workspace(&db.pool).await;
    let (content_hash, first_job_id) = u38_first_resolve(&state, &workspace_id, revision).await;
    assert_eq!(u16_build_jobs(&db.pool).await, 1);

    u38_fail_queued_build(&db.pool, "buildkit failed: synthetic builder error").await;
    let failed = u38_build_row(&db.pool, &content_hash).await;
    assert_eq!(failed.state, "failed");
    assert!(failed.image.is_none());
    assert!(failed.image_digest.is_none());
    assert!(
        failed
            .last_error
            .as_deref()
            .is_some_and(|error| !error.is_empty())
    );
    assert_eq!(failed.job_id.as_deref(), Some(first_job_id.as_str()));
    assert_eq!(failed.builds, 1);
    u38_elapse_cooldown(&db.pool, &content_hash, 300).await;

    // Resolving the same content again after the cooldown queues a fresh attempt instead of
    // replaying the failure.
    let retried = resolve(
        &state,
        json!({"workspace_id": workspace_id, "revision": revision}),
    )
    .await;
    assert_eq!(retried.status(), StatusCode::OK);
    let retried_body = body_json(retried).await;
    assert_eq!(retried_body["build"]["state"], "pending", "{retried_body}");
    assert_eq!(retried_body["build"]["content_hash"], content_hash.as_str());
    assert!(retried_body.get("image").is_none());
    assert!(retried_body.get("image_digest").is_none());
    assert!(
        retried_body["build"].get("error").is_none(),
        "the retried build clears the previous error: {retried_body}"
    );
    let retry_job_id = retried_body["build"]["job_id"]
        .as_str()
        .expect("retry builder job id")
        .to_owned();
    assert_ne!(retry_job_id, first_job_id);
    assert_eq!(
        u16_build_jobs(&db.pool).await,
        2,
        "a failed build is retried as one fresh builder job"
    );

    let row = u38_build_row(&db.pool, &content_hash).await;
    assert_eq!(row.state, "pending");
    assert_eq!(row.job_id.as_deref(), Some(retry_job_id.as_str()));
    assert!(row.image.is_none());
    assert!(row.image_digest.is_none());
    assert!(
        row.last_error.is_none(),
        "a retried build row does not carry the previous failure"
    );
    assert_eq!(row.builds, 2);
    db.finish().await;
}

// @verify=CC-U38-2
#[tokio::test]
async fn cc_u38_2_retried_build_success_is_reported_and_cached() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (_registry, registry_url) =
        dev_env_builder::MockRegistry::spawn(U16_REGISTRY_USER, U16_REGISTRY_PASSWORD).await;
    configure_u16_env(&registry_url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision) = u16_build_workspace(&db.pool).await;
    let (content_hash, first_job_id) = u38_first_resolve(&state, &workspace_id, revision).await;

    u38_fail_queued_build(&db.pool, "buildkit failed: synthetic builder error").await;
    let failed = u38_build_row(&db.pool, &content_hash).await;
    assert_eq!(failed.state, "failed");
    u38_elapse_cooldown(&db.pool, &content_hash, 300).await;

    let retried = resolve(
        &state,
        json!({"workspace_id": workspace_id, "revision": revision}),
    )
    .await;
    assert_eq!(retried.status(), StatusCode::OK);
    let retried_body = body_json(retried).await;
    assert_eq!(retried_body["build"]["state"], "pending");
    let retry_job_id = retried_body["build"]["job_id"]
        .as_str()
        .expect("retry builder job id")
        .to_owned();
    assert_ne!(retry_job_id, first_job_id);
    assert_eq!(u16_build_jobs(&db.pool).await, 2);

    // The retried builder job succeeds and uploads a valid OCI archive to the service.
    let (kube, kube_url) =
        dev_env_builder::BuilderKube::spawn(dev_env_builder::BuilderMode::Success).await;
    let sandbox = builder_sandbox(&kube_url);
    let api_url = spawn_api(&state).await;
    let claim = u16_claim_builder_job(&db.pool).await;
    assert_eq!(claim.id, retry_job_id);
    let result = u16_execute_claimed_job(&db.pool, &sandbox, Some(&api_url), claim)
        .await
        .expect("the retried builder job succeeds");
    assert_eq!(result["status"], "succeeded");
    let simulation = kube.simulation().expect("simulated retried builder ran");
    assert_eq!(
        simulation.upload_status, 200,
        "upload body: {}",
        simulation.upload_body
    );
    let upload: Value = serde_json::from_str(&simulation.upload_body).expect("upload JSON");
    assert_eq!(upload["content_hash"], content_hash.as_str());
    let image = upload["image"].as_str().expect("image").to_owned();
    let image_digest = upload["image_digest"]
        .as_str()
        .expect("image digest")
        .to_owned();

    let completed = u38_build_row(&db.pool, &content_hash).await;
    assert_eq!(completed.state, "completed");
    assert_eq!(completed.image.as_deref(), Some(image.as_str()));
    assert_eq!(
        completed.image_digest.as_deref(),
        Some(image_digest.as_str())
    );
    assert_eq!(completed.job_id.as_deref(), Some(retry_job_id.as_str()));
    assert!(completed.last_error.is_none());
    assert_eq!(completed.builds, 2);

    // A further resolve reports the new completed digest and is a cache hit: no new job.
    let cached = resolve(
        &state,
        json!({"workspace_id": workspace_id, "revision": revision}),
    )
    .await;
    assert_eq!(cached.status(), StatusCode::OK);
    let cached_body = body_json(cached).await;
    assert_eq!(cached_body["image"], image.as_str());
    assert_eq!(cached_body["image_digest"], image_digest.as_str());
    assert_eq!(cached_body["build"]["state"], "completed");
    assert_eq!(cached_body["build"]["content_hash"], content_hash.as_str());
    assert_eq!(
        u16_build_jobs(&db.pool).await,
        2,
        "a completed build is a cache hit: no new builder job"
    );
    let after = u38_build_row(&db.pool, &content_hash).await;
    assert_eq!(after.builds, 2);
    assert_eq!(after.image_digest.as_deref(), Some(image_digest.as_str()));
    db.finish().await;
}

// @verify=CC-U38-3
#[tokio::test]
async fn cc_u38_3_open_after_failed_build_queues_fresh_attempt() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (_registry, registry_url) =
        dev_env_builder::MockRegistry::spawn(U16_REGISTRY_USER, U16_REGISTRY_PASSWORD).await;
    configure_u16_env(&registry_url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision) = u16_build_workspace(&db.pool).await;
    let (content_hash, first_job_id) = u38_first_resolve(&state, &workspace_id, revision).await;

    let (kube, kube_url) = dev_env_builder::BuilderKube::spawn(dev_env_builder::BuilderMode::Fail(
        "buildkit failed: synthetic builder error".to_owned(),
    ))
    .await;
    let sandbox = builder_sandbox(&kube_url);
    let claim = u16_claim_builder_job(&db.pool).await;
    let failure = u16_execute_claimed_job(&db.pool, &sandbox, Some("http://127.0.0.1:9"), claim)
        .await
        .expect_err("a failed builder pod fails the job");
    assert_eq!(failure.code, "runner_failed");
    let failed = u38_build_row(&db.pool, &content_hash).await;
    assert_eq!(failed.state, "failed");
    assert_eq!(u16_build_jobs(&db.pool).await, 1);
    assert_eq!(kube.created_count(), 1);
    u38_elapse_cooldown(&db.pool, &content_hash, 300).await;

    // Opening after the failure (cooldown elapsed) queues a fresh attempt and reports the build
    // in progress.
    let opened = post_json(
        &state,
        "/api/dev-envs/open",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(opened.status(), StatusCode::OK);
    let opened_body = body_json(opened).await;
    assert_eq!(opened_body["state"], "building", "{opened_body}");
    assert_eq!(opened_body["build_state"], "pending");
    assert!(opened_body.get("build_error").is_none(), "{opened_body}");
    assert!(opened_body.get("image").is_none());
    assert!(opened_body.get("image_digest").is_none());
    assert_eq!(
        u16_build_jobs(&db.pool).await,
        2,
        "open queues one fresh builder job after a failed build"
    );
    let row = u38_build_row(&db.pool, &content_hash).await;
    assert_eq!(row.state, "pending");
    let retry_job_id = row.job_id.clone().expect("retry builder job id");
    assert_ne!(retry_job_id, first_job_id);
    assert!(row.last_error.is_none());
    assert_eq!(row.builds, 2);
    assert_eq!(
        kube.created_count(),
        1,
        "open created no dev-container Pod while the retry build is pending"
    );
    db.finish().await;
}

// @verify=CC-U38-4
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cc_u38_4_concurrent_resolves_enqueue_one_retry() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (_registry, registry_url) =
        dev_env_builder::MockRegistry::spawn(U16_REGISTRY_USER, U16_REGISTRY_PASSWORD).await;
    configure_u16_env(&registry_url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision) = u16_build_workspace(&db.pool).await;
    let (content_hash, first_job_id) = u38_first_resolve(&state, &workspace_id, revision).await;

    u38_fail_queued_build(&db.pool, "buildkit failed: synthetic builder error").await;
    let failed = u38_build_row(&db.pool, &content_hash).await;
    assert_eq!(failed.state, "failed");
    u38_elapse_cooldown(&db.pool, &content_hash, 300).await;

    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(U38_CONCURRENT_RESOLVERS));
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..U38_CONCURRENT_RESOLVERS {
        let state = state.clone();
        let workspace_id = workspace_id.clone();
        let barrier = std::sync::Arc::clone(&barrier);
        tasks.spawn(async move {
            barrier.wait().await;
            let response = resolve(
                &state,
                json!({"workspace_id": workspace_id, "revision": revision}),
            )
            .await;
            let status = response.status();
            let body = body_json(response).await;
            (status, body)
        });
    }
    let mut job_ids = std::collections::BTreeSet::new();
    while let Some(joined) = tasks.join_next().await {
        let (status, body) = joined.expect("concurrent resolve task");
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["build"]["state"], "pending", "{body}");
        job_ids.insert(
            body["build"]["job_id"]
                .as_str()
                .expect("retry builder job id")
                .to_owned(),
        );
    }
    assert_eq!(
        job_ids.len(),
        1,
        "every concurrent resolve reports the same retry job"
    );
    let retry_job_id = job_ids.into_iter().next().expect("retry builder job id");
    assert_ne!(retry_job_id, first_job_id);
    assert_eq!(
        u16_build_jobs(&db.pool).await,
        2,
        "concurrent resolves enqueue exactly one retry builder job"
    );
    let row = u38_build_row(&db.pool, &content_hash).await;
    assert_eq!(row.state, "pending");
    assert_eq!(row.job_id.as_deref(), Some(retry_job_id.as_str()));
    assert_eq!(row.builds, 2);
    db.finish().await;
}

// @verify=CC-U38-5
#[tokio::test]
async fn cc_u38_5_completed_build_stays_cached() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (_registry, registry_url) =
        dev_env_builder::MockRegistry::spawn(U16_REGISTRY_USER, U16_REGISTRY_PASSWORD).await;
    configure_u16_env(&registry_url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision) = u16_build_workspace(&db.pool).await;
    let (content_hash, first_job_id) = u38_first_resolve(&state, &workspace_id, revision).await;
    assert_eq!(u16_build_jobs(&db.pool).await, 1);

    let digest = format!("sha256:{}", "cd".repeat(32));
    let image =
        format!("registry.example.test:5000/coding-dev-env/{TENANT}/{content_hash}@{digest}");
    coding::dev_env_build::record_completed(
        &db.pool,
        TENANT,
        &content_hash,
        IMAGE_A,
        "Dockerfile",
        &image,
        &digest,
    )
    .await
    .expect("record a completed build");

    let second = resolve(
        &state,
        json!({"workspace_id": workspace_id, "revision": revision}),
    )
    .await;
    assert_eq!(second.status(), StatusCode::OK);
    let second_body = body_json(second).await;
    assert_eq!(second_body["image"], image.as_str());
    assert_eq!(second_body["image_digest"], digest.as_str());
    assert_eq!(second_body["build"]["state"], "completed");
    assert_eq!(second_body["build"]["content_hash"], content_hash.as_str());
    assert_eq!(
        u16_build_jobs(&db.pool).await,
        1,
        "a completed build is a cache hit: no new builder job"
    );
    let row = u38_build_row(&db.pool, &content_hash).await;
    assert_eq!(row.state, "completed");
    assert_eq!(row.job_id.as_deref(), Some(first_job_id.as_str()));
    assert_eq!(
        row.builds, 1,
        "the builds counter is unchanged on a cache hit"
    );
    assert_eq!(row.image_digest.as_deref(), Some(digest.as_str()));
    db.finish().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// U39 — throttled, bounded retry of a failed dev-env image build
// ─────────────────────────────────────────────────────────────────────────────

async fn u39_failed_workspace(
    state: &AppState,
    pool: &PgPool,
    message: &str,
) -> (String, i64, String, String) {
    let (workspace_id, revision) = u16_build_workspace(pool).await;
    let (content_hash, first_job_id) = u38_first_resolve(state, &workspace_id, revision).await;
    u38_fail_queued_build(pool, message).await;
    let row = u38_build_row(pool, &content_hash).await;
    assert_eq!(row.state, "failed");
    assert_eq!(row.builds, 1);
    (workspace_id, revision, content_hash, first_job_id)
}

/// Run an automatic resolve for the workspace's build content and return `(status, body)`.
async fn u39_resolve(state: &AppState, workspace_id: &str, revision: i64) -> (StatusCode, Value) {
    let response = resolve(
        state,
        json!({"workspace_id": workspace_id, "revision": revision}),
    )
    .await;
    let status = response.status();
    (status, body_json(response).await)
}

// @verify=CC-U39-1
#[tokio::test]
async fn cc_u39_1_reopen_after_failed_build_queues_fresh_attempt() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (_registry, registry_url) =
        dev_env_builder::MockRegistry::spawn(U16_REGISTRY_USER, U16_REGISTRY_PASSWORD).await;
    configure_u16_env(&registry_url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, _revision, content_hash, first_job_id) = u39_failed_workspace(
        &state,
        &db.pool,
        "buildkit failed: reopen synthetic builder error",
    )
    .await;
    u38_elapse_cooldown(&db.pool, &content_hash, 300).await;

    let reopened = post_json(
        &state,
        "/api/dev-envs/reopen",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(reopened.status(), StatusCode::OK);
    let body = body_json(reopened).await;
    assert_eq!(body["state"], "building", "{body}");
    assert_eq!(body["build_state"], "pending", "{body}");
    assert!(body.get("build_error").is_none(), "{body}");
    assert!(body.get("image").is_none(), "{body}");
    assert!(body.get("image_digest").is_none(), "{body}");
    assert_eq!(
        u16_build_jobs(&db.pool).await,
        2,
        "reopen queues one fresh builder job after a failed build"
    );
    let row = u38_build_row(&db.pool, &content_hash).await;
    assert_eq!(row.state, "pending");
    assert_eq!(row.builds, 2);
    assert!(row.last_error.is_none());
    let retry_job_id = row.job_id.clone().expect("retry builder job id");
    assert_ne!(retry_job_id, first_job_id);
    db.finish().await;
}

// @verify=CC-U39-2
#[tokio::test]
async fn cc_u39_2_resolve_inside_cooldown_replays_failure_without_job() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (_registry, registry_url) =
        dev_env_builder::MockRegistry::spawn(U16_REGISTRY_USER, U16_REGISTRY_PASSWORD).await;
    configure_u16_env(&registry_url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision, content_hash, _first_job_id) = u39_failed_workspace(
        &state,
        &db.pool,
        "buildkit failed: cooldown synthetic builder error",
    )
    .await;

    // The failure was just recorded: the automatic retry cooldown (30 s after attempt 1) holds.
    let (status, body) = u39_resolve(&state, &workspace_id, revision).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["build"]["state"], "failed", "{body}");
    let error = body["build"]["error"]
        .as_str()
        .expect("cached build error")
        .to_owned();
    assert!(!error.trim().is_empty(), "cached build error is non-empty");
    assert!(body.get("image").is_none(), "{body}");
    assert!(body.get("image_digest").is_none(), "{body}");
    assert_eq!(
        u16_build_jobs(&db.pool).await,
        1,
        "a resolve inside the cooldown enqueues no new builder job"
    );
    let row = u38_build_row(&db.pool, &content_hash).await;
    assert_eq!(row.state, "failed");
    assert_eq!(row.builds, 1);
    assert_eq!(
        row.last_error.as_deref(),
        Some(error.as_str()),
        "the throttled resolve replays the cached failure error"
    );
    db.finish().await;
}

// @verify=CC-U39-3
#[tokio::test]
async fn cc_u39_3_resolve_after_cooldown_enqueues_next_attempt() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (_registry, registry_url) =
        dev_env_builder::MockRegistry::spawn(U16_REGISTRY_USER, U16_REGISTRY_PASSWORD).await;
    configure_u16_env(&registry_url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision, content_hash, first_job_id) = u39_failed_workspace(
        &state,
        &db.pool,
        "buildkit failed: elapsed-cooldown synthetic builder error",
    )
    .await;

    // 10 s after the failure is still inside the 30 s cooldown after the first attempt.
    u38_elapse_cooldown(&db.pool, &content_hash, 10).await;
    let (status, body) = u39_resolve(&state, &workspace_id, revision).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["build"]["state"], "failed", "{body}");
    assert_eq!(
        u16_build_jobs(&db.pool).await,
        1,
        "10 s into a 30 s cooldown enqueues no new builder job"
    );

    // 31 s after the failure the cooldown has elapsed: attempt 2 is enqueued.
    u38_elapse_cooldown(&db.pool, &content_hash, 31).await;
    let (status, body) = u39_resolve(&state, &workspace_id, revision).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["build"]["state"], "pending", "{body}");
    let retry_job_id = body["build"]["job_id"]
        .as_str()
        .expect("retry builder job id")
        .to_owned();
    assert_ne!(retry_job_id, first_job_id);
    assert_eq!(u16_build_jobs(&db.pool).await, 2);
    let row = u38_build_row(&db.pool, &content_hash).await;
    assert_eq!(row.state, "pending");
    assert_eq!(row.builds, 2);
    assert_eq!(row.job_id.as_deref(), Some(retry_job_id.as_str()));
    assert!(row.last_error.is_none());
    db.finish().await;
}

// @verify=CC-U39-4
#[tokio::test]
async fn cc_u39_4_retries_stop_at_cap() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (_registry, registry_url) =
        dev_env_builder::MockRegistry::spawn(U16_REGISTRY_USER, U16_REGISTRY_PASSWORD).await;
    configure_u16_env(&registry_url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision, content_hash, _first_job_id) = u39_failed_workspace(
        &state,
        &db.pool,
        "buildkit failed: capped synthetic builder error",
    )
    .await;

    // Fail attempts 2 and 3, each after its cooldown elapsed.
    for attempt in 2..=3_i32 {
        u38_elapse_cooldown(&db.pool, &content_hash, 3600).await;
        let (status, body) = u39_resolve(&state, &workspace_id, revision).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["build"]["state"], "pending", "{body}");
        assert_eq!(u16_build_jobs(&db.pool).await, i64::from(attempt));
        u38_fail_queued_build(&db.pool, "buildkit failed: capped synthetic builder error").await;
        let row = u38_build_row(&db.pool, &content_hash).await;
        assert_eq!(row.state, "failed");
        assert_eq!(row.builds, attempt);
    }

    // Three failed attempts reached the cap: even with the cooldown long elapsed no automatic
    // retry is enqueued.
    u38_elapse_cooldown(&db.pool, &content_hash, 3600).await;
    let (status, body) = u39_resolve(&state, &workspace_id, revision).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["build"]["state"], "failed", "{body}");
    assert_eq!(
        u16_build_jobs(&db.pool).await,
        3,
        "automatic retries stop at the third failed attempt"
    );
    let row = u38_build_row(&db.pool, &content_hash).await;
    assert_eq!(row.state, "failed");
    assert_eq!(row.builds, 3);
    db.finish().await;
}

// @verify=CC-U39-5
#[tokio::test]
async fn cc_u39_5_explicit_retry_bypasses_cap_and_cooldown_once() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (_registry, registry_url) =
        dev_env_builder::MockRegistry::spawn(U16_REGISTRY_USER, U16_REGISTRY_PASSWORD).await;
    configure_u16_env(&registry_url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision, content_hash, _first_job_id) = u39_failed_workspace(
        &state,
        &db.pool,
        "buildkit failed: explicit-retry synthetic builder error",
    )
    .await;

    // Drive the automatic attempts to the cap (3 failures).
    for attempt in 2..=3_i32 {
        u38_elapse_cooldown(&db.pool, &content_hash, 3600).await;
        let (status, body) = u39_resolve(&state, &workspace_id, revision).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["build"]["state"], "pending", "{body}");
        assert_eq!(u16_build_jobs(&db.pool).await, i64::from(attempt));
        u38_fail_queued_build(
            &db.pool,
            "buildkit failed: explicit-retry synthetic builder error",
        )
        .await;
    }
    let capped = u38_build_row(&db.pool, &content_hash).await;
    assert_eq!(capped.state, "failed");
    assert_eq!(capped.builds, 3);

    // Within the cooldown and at the cap an automatic resolve is throttled.
    let (status, body) = u39_resolve(&state, &workspace_id, revision).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["build"]["state"], "failed", "{body}");
    assert_eq!(u16_build_jobs(&db.pool).await, 3);

    // An explicit retry on resolve bypasses both the cap and the cooldown for one attempt.
    let retried = resolve(
        &state,
        json!({"workspace_id": workspace_id, "revision": revision, "retry": true}),
    )
    .await;
    assert_eq!(retried.status(), StatusCode::OK);
    let retried_body = body_json(retried).await;
    assert_eq!(retried_body["build"]["state"], "pending", "{retried_body}");
    assert_ne!(
        retried_body["build"]["job_id"].as_str(),
        capped.job_id.as_deref()
    );
    assert_eq!(
        u16_build_jobs(&db.pool).await,
        4,
        "retry true enqueues exactly one fresh builder job"
    );
    let row = u38_build_row(&db.pool, &content_hash).await;
    assert_eq!(row.state, "pending");
    assert_eq!(row.builds, 4);
    assert!(row.last_error.is_none());

    // Fail the explicit attempt; the automatic path is throttled again (still at the cap).
    u38_fail_queued_build(
        &db.pool,
        "buildkit failed: explicit-retry synthetic builder error",
    )
    .await;
    let failed = u38_build_row(&db.pool, &content_hash).await;
    assert_eq!(failed.state, "failed");
    assert_eq!(failed.builds, 4);
    u38_elapse_cooldown(&db.pool, &content_hash, 3600).await;
    let (status, body) = u39_resolve(&state, &workspace_id, revision).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["build"]["state"], "failed", "{body}");
    assert_eq!(
        u16_build_jobs(&db.pool).await,
        4,
        "after an explicit retry the automatic path is capped again"
    );

    // open with retry true is the same escape hatch for the container path.
    let opened = post_json(
        &state,
        "/api/dev-envs/open",
        json!({"workspace_id": workspace_id, "retry": true}),
    )
    .await;
    assert_eq!(opened.status(), StatusCode::OK);
    let opened_body = body_json(opened).await;
    assert_eq!(opened_body["state"], "building", "{opened_body}");
    assert_eq!(opened_body["build_state"], "pending", "{opened_body}");
    assert_eq!(u16_build_jobs(&db.pool).await, 5);
    let row = u38_build_row(&db.pool, &content_hash).await;
    assert_eq!(row.state, "pending");
    assert_eq!(row.builds, 5);
    db.finish().await;
}

// @verify=CC-U39-6
#[tokio::test]
async fn cc_u39_6_stale_retry_cannot_overwrite_newer_attempt() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (_registry, registry_url) =
        dev_env_builder::MockRegistry::spawn(U16_REGISTRY_USER, U16_REGISTRY_PASSWORD).await;
    configure_u16_env(&registry_url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);

    // Phase 1: a stale retry cannot overwrite a row that completed while it was in flight.
    let (workspace_id, revision, content_hash, first_job_id) = u39_failed_workspace(
        &state,
        &db.pool,
        "buildkit failed: stale-race synthetic builder error",
    )
    .await;
    u38_elapse_cooldown(&db.pool, &content_hash, 3600).await;
    let base_jobs = u16_build_jobs(&db.pool).await;
    let mut lock = db.pool.begin().await.expect("lock transaction");
    sqlx::query(
        "SELECT 1 FROM dev_env_image_builds \
         WHERE tenant_id = $1 AND content_hash = $2 FOR UPDATE",
    )
    .bind(TENANT)
    .bind(&content_hash)
    .execute(&mut *lock)
    .await
    .expect("lock build row");
    let state_a = state.clone();
    let workspace_a = workspace_id.clone();
    let stale = tokio::spawn(async move { u39_resolve(&state_a, &workspace_a, revision).await });
    // The stale caller read the failed snapshot and created its attempt-2 job; it is now
    // blocked on the upsert behind the row lock.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while u16_build_jobs(&db.pool).await <= base_jobs {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the stale retry never created its builder job"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let digest = format!("sha256:{}", "ef".repeat(32));
    let image =
        format!("registry.example.test:5000/coding-dev-env/{TENANT}/{content_hash}@{digest}");
    sqlx::query(
        "UPDATE dev_env_image_builds \
         SET state = 'completed', builds = 2, image = $3, image_digest = $4, last_error = NULL, \
             updated_at = now() \
         WHERE tenant_id = $1 AND content_hash = $2",
    )
    .bind(TENANT)
    .bind(&content_hash)
    .bind(&image)
    .bind(&digest)
    .execute(&mut *lock)
    .await
    .expect("simulate a concurrent completion");
    lock.commit().await.expect("commit lock transaction");

    let (status, body) = stale.await.expect("stale resolve task");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["build"]["state"], "completed", "{body}");
    assert_eq!(body["image_digest"], digest.as_str(), "{body}");
    let row = u38_build_row(&db.pool, &content_hash).await;
    assert_eq!(row.state, "completed");
    assert_eq!(row.builds, 2);
    assert_eq!(row.image_digest.as_deref(), Some(digest.as_str()));
    assert_eq!(
        row.job_id.as_deref(),
        Some(first_job_id.as_str()),
        "the stale retry did not replace the row's job id"
    );
    let stale_job: (String,) = sqlx::query_as(
        "SELECT status FROM jobs WHERE tenant_id = $1 AND kind = 'dev_env_build' \
         AND idempotency_key = $2",
    )
    .bind(TENANT)
    .bind(format!("dev-env-build:{content_hash}#2"))
    .fetch_one(&db.pool)
    .await
    .expect("stale attempt-2 job");
    assert_eq!(
        stale_job.0, "cancelled",
        "the stale caller's builder job is cancelled instead of left queued"
    );

    // Phase 2: a stale retry cannot overwrite a newer failed attempt either. The Containerfile
    // differs from phase 1 so this workspace has its own content hash (phase 1 completed that
    // content and a completed build is a cache hit).
    let manifest = u16_manifest();
    let containerfile =
        format!("FROM {IMAGE_A}\n# U39 stale-race phase 2\nCOPY hello.txt /hello.txt\n");
    let (workspace_id, revision) = create_workspace(
        &db.pool,
        &[
            (MANIFEST_PATH, manifest.as_str()),
            ("Dockerfile", containerfile.as_str()),
            ("app/hello.txt", "hello world\n"),
        ],
    )
    .await;
    let (content_hash, _first) = u38_first_resolve(&state, &workspace_id, revision).await;
    u38_fail_queued_build(&db.pool, "buildkit failed: stale-race newer-attempt error").await;
    let failed = u38_build_row(&db.pool, &content_hash).await;
    assert_eq!(failed.state, "failed");
    assert_eq!(failed.builds, 1);
    u38_elapse_cooldown(&db.pool, &content_hash, 3600).await;
    let base_jobs = u16_build_jobs(&db.pool).await;
    let mut lock = db.pool.begin().await.expect("lock transaction");
    sqlx::query(
        "SELECT 1 FROM dev_env_image_builds \
         WHERE tenant_id = $1 AND content_hash = $2 FOR UPDATE",
    )
    .bind(TENANT)
    .bind(&content_hash)
    .execute(&mut *lock)
    .await
    .expect("lock build row");
    let state_a = state.clone();
    let workspace_a = workspace_id.clone();
    let stale = tokio::spawn(async move { u39_resolve(&state_a, &workspace_a, revision).await });
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while u16_build_jobs(&db.pool).await <= base_jobs {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the stale retry never created its builder job"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    sqlx::query(
        "UPDATE dev_env_image_builds \
         SET state = 'failed', builds = 2, last_error = 'attempt 2 failed with a newer error', \
             updated_at = now() \
         WHERE tenant_id = $1 AND content_hash = $2",
    )
    .bind(TENANT)
    .bind(&content_hash)
    .execute(&mut *lock)
    .await
    .expect("simulate a newer failed attempt");
    lock.commit().await.expect("commit lock transaction");

    let (status, body) = stale.await.expect("stale resolve task");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["build"]["state"], "failed", "{body}");
    assert_eq!(
        body["build"]["error"], "attempt 2 failed with a newer error",
        "{body}"
    );
    let row = u38_build_row(&db.pool, &content_hash).await;
    assert_eq!(row.state, "failed");
    assert_eq!(row.builds, 2);
    assert_eq!(
        row.last_error.as_deref(),
        Some("attempt 2 failed with a newer error")
    );
    let stale_job: (String,) = sqlx::query_as(
        "SELECT status FROM jobs WHERE tenant_id = $1 AND kind = 'dev_env_build' \
         AND idempotency_key = $2",
    )
    .bind(TENANT)
    .bind(format!("dev-env-build:{content_hash}#2"))
    .fetch_one(&db.pool)
    .await
    .expect("stale attempt-2 job");
    assert_eq!(
        stale_job.0, "cancelled",
        "the stale caller's builder job is cancelled instead of left queued"
    );
    db.finish().await;
}

// @verify=CC-U39-7
#[tokio::test]
async fn cc_u39_7_retry_clears_legacy_image_columns() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (_registry, registry_url) =
        dev_env_builder::MockRegistry::spawn(U16_REGISTRY_USER, U16_REGISTRY_PASSWORD).await;
    configure_u16_env(&registry_url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision, content_hash, _first_job_id) = u39_failed_workspace(
        &state,
        &db.pool,
        "buildkit failed: legacy-columns synthetic builder error",
    )
    .await;
    sqlx::query(
        "UPDATE dev_env_image_builds SET image = $3, image_digest = $4 \
         WHERE tenant_id = $1 AND content_hash = $2",
    )
    .bind(TENANT)
    .bind(&content_hash)
    .bind("legacy.example.test/dev-env:latest")
    .bind(DIGEST_A)
    .execute(&db.pool)
    .await
    .expect("seed legacy image columns");
    let seeded = u38_build_row(&db.pool, &content_hash).await;
    assert_eq!(
        seeded.image.as_deref(),
        Some("legacy.example.test/dev-env:latest")
    );
    assert_eq!(seeded.image_digest.as_deref(), Some(DIGEST_A));

    u38_elapse_cooldown(&db.pool, &content_hash, 3600).await;
    let (status, body) = u39_resolve(&state, &workspace_id, revision).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["build"]["state"], "pending", "{body}");
    let row = u38_build_row(&db.pool, &content_hash).await;
    assert_eq!(row.state, "pending");
    assert_eq!(row.builds, 2);
    assert!(row.image.is_none(), "retry clears the legacy image column");
    assert!(
        row.image_digest.is_none(),
        "retry clears the legacy image_digest column"
    );
    db.finish().await;
}

// @verify=CC-U39-8
#[tokio::test]
async fn cc_u39_8_capped_failure_reported_through_start_path() {
    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (_registry, registry_url) =
        dev_env_builder::MockRegistry::spawn(U16_REGISTRY_USER, U16_REGISTRY_PASSWORD).await;
    configure_u16_env(&registry_url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision, content_hash, _first_job_id) = u39_failed_workspace(
        &state,
        &db.pool,
        "buildkit failed: start-path synthetic builder error",
    )
    .await;
    sqlx::query(
        "UPDATE dev_env_image_builds SET builds = 3 \
         WHERE tenant_id = $1 AND content_hash = $2",
    )
    .bind(TENANT)
    .bind(&content_hash)
    .execute(&db.pool)
    .await
    .expect("simulate three failed attempts");
    let policy = coding::dev_env::DevEnvPolicy::from_env();
    let resolved = coding::dev_env::resolve_preview(
        &db.pool,
        TENANT,
        coding::dev_env::ResolveInput {
            workspace_id: &workspace_id,
            revision: Some(revision),
            definition: None,
            override_enabled: false,
            reason: None,
            workdir: None,
        },
        &policy,
    )
    .await
    .expect("resolve preview");
    let error =
        coding::dev_env::record_build_cache(&db.pool, TENANT, &workspace_id, &resolved, false)
            .await
            .expect_err("a capped failure is reported, not retried");
    let response = error.into_response();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = body_json(response).await;
    assert_eq!(error_code(&body), "dev_env_build_failed", "{body}");
    let row = u38_build_row(&db.pool, &content_hash).await;
    let cached_error = row.last_error.as_deref().expect("cached failure error");
    assert!(
        !cached_error.trim().is_empty(),
        "cached failure error is non-empty"
    );
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains(cached_error)),
        "the start path reports the cached failure error: {body}"
    );
    assert_eq!(
        u16_build_jobs(&db.pool).await,
        1,
        "a capped failure through the start path creates no new builder job"
    );
    assert_eq!(row.state, "failed");
    assert_eq!(row.builds, 3);
    db.finish().await;
}

// @verify=CC-U39-9
#[tokio::test]
async fn cc_u39_9_retry_flag_accepted_and_defaults_off() {
    use coding::routes::dev_containers::{OpenDevContainerRequest, ReopenDevContainerRequest};
    use coding::routes::dev_envs::ResolveDevEnvRequest;

    // The three request bodies default retry to off and omit it when serialized off.
    let resolve_req: ResolveDevEnvRequest =
        serde_json::from_value(json!({"workspace_id": "w"})).expect("resolve request");
    assert!(!resolve_req.retry);
    assert!(
        serde_json::to_value(&resolve_req)
            .expect("serialize resolve request")
            .get("retry")
            .is_none(),
        "retry false is omitted from the serialized request"
    );
    let open_req: OpenDevContainerRequest =
        serde_json::from_value(json!({"workspace_id": "w"})).expect("open request");
    assert!(!open_req.retry);
    assert!(
        serde_json::to_value(&open_req)
            .expect("serialize open request")
            .get("retry")
            .is_none()
    );
    let reopen_req: ReopenDevContainerRequest =
        serde_json::from_value(json!({"workspace_id": "w"})).expect("reopen request");
    assert!(!reopen_req.retry);
    assert!(
        serde_json::to_value(&reopen_req)
            .expect("serialize reopen request")
            .get("retry")
            .is_none()
    );
    let retry_on: ResolveDevEnvRequest =
        serde_json::from_value(json!({"workspace_id": "w", "retry": true}))
            .expect("resolve request with retry");
    assert!(retry_on.retry);

    let _guard = CONTAINER_ENV_LOCK.lock().await;
    let (_registry, registry_url) =
        dev_env_builder::MockRegistry::spawn(U16_REGISTRY_USER, U16_REGISTRY_PASSWORD).await;
    configure_u16_env(&registry_url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision) = u16_build_workspace(&db.pool).await;

    let resolved = resolve(
        &state,
        json!({"workspace_id": workspace_id, "revision": revision}),
    )
    .await;
    assert_eq!(resolved.status(), StatusCode::OK);
    assert_eq!(u16_build_jobs(&db.pool).await, 1);
    let resolved_false = resolve(
        &state,
        json!({"workspace_id": workspace_id, "revision": revision, "retry": false}),
    )
    .await;
    assert_eq!(resolved_false.status(), StatusCode::OK);
    for body in [
        json!({"workspace_id": workspace_id}),
        json!({"workspace_id": workspace_id, "retry": false}),
    ] {
        let opened = post_json(&state, "/api/dev-envs/open", body).await;
        assert_eq!(opened.status(), StatusCode::OK);
        let opened_body = body_json(opened).await;
        assert_eq!(opened_body["state"], "building", "{opened_body}");
    }
    for body in [
        json!({"workspace_id": workspace_id}),
        json!({"workspace_id": workspace_id, "retry": false}),
    ] {
        let reopened = post_json(&state, "/api/dev-envs/reopen", body).await;
        assert_eq!(reopened.status(), StatusCode::OK);
        let reopened_body = body_json(reopened).await;
        assert_eq!(reopened_body["state"], "building", "{reopened_body}");
    }
    assert_eq!(
        u16_build_jobs(&db.pool).await,
        1,
        "retry omitted or false enqueues no extra builder job"
    );
    let bad_resolve = resolve(
        &state,
        json!({"workspace_id": workspace_id, "retry_bogus": true}),
    )
    .await;
    assert_eq!(bad_resolve.status(), StatusCode::BAD_REQUEST);
    let bad_open = post_json(
        &state,
        "/api/dev-envs/open",
        json!({"workspace_id": workspace_id, "retry_bogus": true}),
    )
    .await;
    assert_eq!(bad_open.status(), StatusCode::BAD_REQUEST);
    let bad_reopen = post_json(
        &state,
        "/api/dev-envs/reopen",
        json!({"workspace_id": workspace_id, "retry_bogus": true}),
    )
    .await;
    assert_eq!(bad_reopen.status(), StatusCode::BAD_REQUEST);
    db.finish().await;
}
