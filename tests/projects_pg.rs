//! Postgres-backed HTTP tests for tenant-scoped projects and their combined views.
//!
//! `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip. Each test runs in its
//! own schema.

#![allow(clippy::too_many_lines)] // reason: end-to-end lifecycle and combined-view scenarios.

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

use coding::source_archive::{self, PackFile};
use coding::{AppState, app, db, store};

const TENANT: &str = "projects-http";
const OTHER_TENANT: &str = "projects-http-other";

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must point at a real Postgres: project tests never skip");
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
        let schema = format!("projects_{}_{nanos}_{seq}", std::process::id());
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

async fn post_ok(state: &AppState, tenant: &str, path: &str, body: Value) -> Value {
    let resp = post_json(state, tenant, path, body).await;
    let status = resp.status();
    let value = body_json(resp).await;
    assert!(status.is_success(), "{path} failed with {status}: {value}");
    value
}

async fn post_status(
    state: &AppState,
    tenant: &str,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    let resp = post_json(state, tenant, path, body).await;
    let status = resp.status();
    (status, body_json(resp).await)
}

/// Upload `files` as a source archive and create a workspace from it over HTTP.
async fn upload_workspace(
    state: &AppState,
    tenant: &str,
    name: &str,
    files: &[(&str, &str)],
) -> String {
    let packed: Vec<PackFile> = files
        .iter()
        .map(|(path, text)| PackFile {
            path: (*path).to_owned(),
            data: text.as_bytes().to_vec(),
            executable: false,
            symlink: false,
        })
        .collect();
    let blob = source_archive::pack(&packed).expect("pack");
    let sha = source_archive::sha256_hex(&blob);
    let source_id = store::create_source(
        &state.pool,
        tenant,
        &sha,
        i64::try_from(blob.len()).expect("archive size"),
        i32::try_from(files.len()).expect("file count"),
        &blob,
    )
    .await
    .expect("store source");
    let created = post_ok(
        state,
        tenant,
        "/api/workspaces",
        json!({"name": name, "from": {"kind": "upload", "id": source_id}}),
    )
    .await;
    assert_eq!(created["base_kind"], "upload", "{created}");
    assert_eq!(
        created["files"].as_u64(),
        Some(u64::try_from(files.len()).expect("file count")),
        "{created}"
    );
    created["id"].as_str().expect("workspace id").to_owned()
}

#[tokio::test]
async fn project_lifecycle_conflicts_and_tenant_isolation() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);

    // Create/list/get.
    let (status, created) = post_status(
        &state,
        TENANT,
        "/api/projects",
        json!({"name": "  billing  "}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["name"], "billing");
    assert!(created["created_at"].is_string());
    assert_eq!(created["repos"].as_array().map(Vec::len), Some(0));
    let project_id = created["id"].as_str().expect("project id").to_owned();

    let (status, _) = post_status(&state, TENANT, "/api/projects", json!({"name": "   "})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let listed = post_ok(&state, TENANT, "/api/projects/list", json!({"limit": 10})).await;
    let projects = listed["projects"].as_array().expect("projects");
    assert_eq!(projects.len(), 1, "{listed}");
    assert_eq!(projects[0]["id"], project_id);

    let fetched = post_ok(
        &state,
        TENANT,
        "/api/projects/get",
        json!({"id": project_id}),
    )
    .await;
    assert_eq!(fetched["name"], "billing");
    assert_eq!(fetched["repos"].as_array().map(Vec::len), Some(0));

    let rust_id = upload_workspace(
        &state,
        TENANT,
        "rust-service",
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"rust-service\"\nversion = \"0.1.0\"\n",
            ),
            (
                "src/lib.rs",
                "pub fn helper() -> i32 { 1 }\npub fn entry() -> i32 { helper() }\n",
            ),
        ],
    )
    .await;
    let python_id = upload_workspace(
        &state,
        TENANT,
        "python-worker",
        &[("app.py", "def handler(value):\n    return value + 1\n")],
    )
    .await;

    // Attach repositories, with both duplicate rejections.
    let added = post_ok(
        &state,
        TENANT,
        "/api/projects/add_repo",
        json!({"id": project_id, "workspace_id": rust_id, "name": "api"}),
    )
    .await;
    let repos = added["repos"].as_array().expect("repos");
    assert_eq!(repos.len(), 1);
    assert_eq!(repos[0]["workspace_id"], rust_id.as_str());
    assert_eq!(repos[0]["name"], "api");
    assert_eq!(repos[0]["base_kind"], "upload");
    assert_eq!(repos[0]["files"], 2);

    let (status, error) = post_status(
        &state,
        TENANT,
        "/api/projects/add_repo",
        json!({"id": project_id, "workspace_id": rust_id, "name": "other"}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["error"]["code"], "conflict");
    let (status, error) = post_status(
        &state,
        TENANT,
        "/api/projects/add_repo",
        json!({"id": project_id, "workspace_id": python_id, "name": "api"}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["error"]["code"], "conflict");

    let added = post_ok(
        &state,
        TENANT,
        "/api/projects/add_repo",
        json!({"id": project_id, "workspace_id": python_id, "name": "worker"}),
    )
    .await;
    let names: Vec<&str> = added["repos"]
        .as_array()
        .expect("repos")
        .iter()
        .filter_map(|repo| repo["name"].as_str())
        .collect();
    assert_eq!(names, vec!["api", "worker"]);

    // Tenant B cannot list, get, mutate or delete tenant A's project.
    let listed_b = post_ok(
        &state,
        OTHER_TENANT,
        "/api/projects/list",
        json!({"limit": 50}),
    )
    .await;
    assert!(
        listed_b["projects"]
            .as_array()
            .expect("projects")
            .iter()
            .all(|project| project["id"] != project_id),
        "{listed_b}"
    );
    for (path, body) in [
        ("/api/projects/get", json!({"id": project_id})),
        (
            "/api/projects/add_repo",
            json!({"id": project_id, "workspace_id": rust_id, "name": "stolen"}),
        ),
        (
            "/api/projects/remove_repo",
            json!({"id": project_id, "workspace_id": rust_id}),
        ),
        ("/api/projects/delete", json!({"id": project_id})),
    ] {
        let (status, error) = post_status(&state, OTHER_TENANT, path, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {error}");
        assert_eq!(
            error["error"]["code"], "project_not_found",
            "{path}: {error}"
        );
    }
    // Tenant B cannot attach tenant A's workspace to its own project either.
    let (status, project_b) = post_status(
        &state,
        OTHER_TENANT,
        "/api/projects",
        json!({"name": "tenant-b"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{project_b}");
    let (status, error) = post_status(
        &state,
        OTHER_TENANT,
        "/api/projects/add_repo",
        json!({"id": project_b["id"], "workspace_id": rust_id, "name": "foreign"}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{error}");
    assert_eq!(error["error"]["code"], "workspace_not_found");

    let still_there = post_ok(
        &state,
        TENANT,
        "/api/projects/get",
        json!({"id": project_id}),
    )
    .await;
    assert_eq!(still_there["repos"].as_array().map(Vec::len), Some(2));

    // Detach a repository: the project shrinks, the workspace survives.
    let detached = post_ok(
        &state,
        TENANT,
        "/api/projects/remove_repo",
        json!({"id": project_id, "workspace_id": python_id}),
    )
    .await;
    let remaining = detached["repos"].as_array().expect("repos");
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0]["workspace_id"], rust_id.as_str());
    let (status, error) = post_status(
        &state,
        TENANT,
        "/api/projects/remove_repo",
        json!({"id": project_id, "workspace_id": python_id}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{error}");
    assert_eq!(error["error"]["code"], "project_repo_not_found");
    let survives = post_ok(
        &state,
        TENANT,
        "/api/workspaces/status",
        json!({"id": python_id}),
    )
    .await;
    assert_eq!(survives["id"], python_id.as_str());

    // Delete the project: only the grouping goes, both workspaces stay.
    let deleted = post_ok(
        &state,
        TENANT,
        "/api/projects/delete",
        json!({"id": project_id}),
    )
    .await;
    assert_eq!(deleted["deleted"], true);
    let (status, error) = post_status(
        &state,
        TENANT,
        "/api/projects/get",
        json!({"id": project_id}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{error}");
    assert_eq!(error["error"]["code"], "project_not_found");
    for workspace_id in [&rust_id, &python_id] {
        let survives = post_ok(
            &state,
            TENANT,
            "/api/workspaces/status",
            json!({"id": workspace_id}),
        )
        .await;
        assert_eq!(survives["id"], workspace_id.as_str());
    }

    db.finish().await;
}

#[tokio::test]
async fn project_graph_stats_and_architecture_combine_two_uploaded_repos() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let rust_id = upload_workspace(
        &state,
        TENANT,
        "rust-service",
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"rust-service\"\nversion = \"0.1.0\"\n",
            ),
            (
                "src/lib.rs",
                "pub fn helper() -> i32 { 1 }\npub fn entry() -> i32 { helper() }\n",
            ),
        ],
    )
    .await;
    let python_id = upload_workspace(
        &state,
        TENANT,
        "python-worker",
        &[("app.py", "def handler(value):\n    return value + 1\n")],
    )
    .await;

    let (status, project) =
        post_status(&state, TENANT, "/api/projects", json!({"name": "combined"})).await;
    assert_eq!(status, StatusCode::CREATED, "{project}");
    let project_id = project["id"].as_str().expect("project id").to_owned();
    for (index, (workspace_id, name)) in [(&rust_id, "rust-repo"), (&python_id, "python-repo")]
        .into_iter()
        .enumerate()
    {
        let added = post_ok(
            &state,
            TENANT,
            "/api/projects/add_repo",
            json!({"id": project_id, "workspace_id": workspace_id, "name": name}),
        )
        .await;
        assert_eq!(added["repos"].as_array().map(Vec::len), Some(index + 1));
    }

    // Combined graph namespaces each repo's nodes and includes both.
    let graph = post_ok(
        &state,
        TENANT,
        "/api/projects/graph",
        json!({"id": project_id}),
    )
    .await;
    assert_eq!(graph["schema"], "coding.project_graph/1");
    assert_eq!(graph["errors"].as_array().map(Vec::len), Some(0));
    let graph_repos: Vec<&str> = graph["repos"]
        .as_array()
        .expect("graph repos")
        .iter()
        .filter_map(|repo| repo["repo"].as_str())
        .collect();
    assert_eq!(graph_repos, vec!["rust-repo", "python-repo"]);
    let nodes = graph["graph"]["nodes"].as_array().expect("nodes");
    assert!(
        nodes
            .iter()
            .any(|node| node["attrs"]["repo"] == "rust-repo")
    );
    assert!(
        nodes
            .iter()
            .any(|node| node["attrs"]["repo"] == "python-repo")
    );
    assert!(nodes.iter().any(|node| {
        node["id"]
            .as_str()
            .is_some_and(|id| id.starts_with("rust-repo:"))
    }));
    assert!(nodes.iter().any(|node| {
        node["id"]
            .as_str()
            .is_some_and(|id| id.starts_with("python-repo:"))
    }));

    // Combined stats sum files and keep the language split.
    let stats_body = post_ok(
        &state,
        TENANT,
        "/api/projects/stats",
        json!({"id": project_id}),
    )
    .await;
    assert_eq!(stats_body["schema"], "coding.project_stats/1");
    assert_eq!(stats_body["errors"].as_array().map(Vec::len), Some(0));
    let stats_repos: Vec<&str> = stats_body["repos"]
        .as_array()
        .expect("stats repos")
        .iter()
        .filter_map(|repo| repo["repo"].as_str())
        .collect();
    assert_eq!(stats_repos, vec!["rust-repo", "python-repo"]);
    assert_eq!(stats_body["combined"]["files"], 3, "{stats_body}");
    assert!(
        stats_body["combined"]["bytes"]
            .as_u64()
            .is_some_and(|bytes| bytes > 0)
    );
    assert_eq!(
        stats_body["combined"]["languages"]["Rust"]["files"], 1,
        "{stats_body}"
    );
    assert_eq!(
        stats_body["combined"]["languages"]["Python"]["files"], 1,
        "{stats_body}"
    );
    assert!(
        stats_body["combined"]["nodes"]
            .as_u64()
            .is_some_and(|nodes| nodes > 0)
    );

    // Architecture bundles are returned per repository.
    let architecture = post_ok(
        &state,
        TENANT,
        "/api/projects/architecture",
        json!({"id": project_id}),
    )
    .await;
    assert_eq!(architecture["schema"], "coding.project_architecture/1");
    assert_eq!(architecture["errors"].as_array().map(Vec::len), Some(0));
    let bundles = architecture["repos"]
        .as_array()
        .expect("architecture repos");
    assert_eq!(bundles.len(), 2);
    let bundle_repos: Vec<&str> = bundles
        .iter()
        .filter_map(|bundle| bundle["repo"].as_str())
        .collect();
    assert_eq!(bundle_repos, vec!["rust-repo", "python-repo"]);
    for bundle in bundles {
        assert_eq!(bundle["architecture"]["schema"], "coding.architecture/1");
        assert!(bundle["architecture"]["components"].is_array());
    }

    // Another tenant cannot read the combined views either.
    for path in [
        "/api/projects/graph",
        "/api/projects/stats",
        "/api/projects/architecture",
    ] {
        let (status, error) =
            post_status(&state, OTHER_TENANT, path, json!({"id": project_id})).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {error}");
        assert_eq!(error["error"]["code"], "project_not_found");
    }

    db.finish().await;
}
