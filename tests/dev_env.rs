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
use axum::http::{Request, StatusCode};
use axum::response::Response;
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

#[path = "support/dev_kube.rs"]
mod dev_kube;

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

fn manifest_for(resources: Value) -> String {
    json!({"image": IMAGE_A, "resources": resources}).to_string()
}

async fn create_manifest_workspace(
    pool: &PgPool,
    files: &[(&str, &str)],
    resources: Value,
) -> (String, i64) {
    let manifest = manifest_for(resources);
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
    body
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
    assert_eq!(reopened_body["state"], "running");
    assert_eq!(reopened_body["reconstructed"], true);
    assert_eq!(reopened_body["in_memory_state_lost"], true);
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
    let manifest = manifest_for(json!({}));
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
    let manifest = manifest_for(json!({}));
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
    let manifest = manifest_for(json!({}));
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

    assert!(git_ok(&dir, &["status", "--porcelain"]).trim().is_empty());
    let log = git_ok(&dir, &["log", "-1", "--format=%s"]);
    assert!(log.contains("workspace revision 2"), "{log}");
    assert!(git_ok(&dir, &["diff"]).trim().is_empty());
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
    assert!(
        container["command"][2]
            .as_str()
            .expect("keepalive script")
            .contains("dockerd-rootless.sh"),
        "rootless Docker init is present"
    );
    let security = &container["securityContext"];
    assert_eq!(security["runAsNonRoot"], true);
    assert_eq!(security["runAsUser"], 65_532);
    assert_eq!(security["allowPrivilegeEscalation"], false);
    assert_eq!(security["readOnlyRootFilesystem"], true);
    assert_eq!(security["capabilities"]["drop"], json!(["ALL"]));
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
    assert_eq!(volumes[1]["emptyDir"]["sizeLimit"], "4Gi");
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
    state.source_repos = vec!["acme/app".to_owned()];
    state.output_repos = vec!["acme/app".to_owned()];
    state.github_admin_repos = vec!["acme/app".to_owned()];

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
