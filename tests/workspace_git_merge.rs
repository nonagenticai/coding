//! Workspace git parity (U15): merge, rebase, conflict report with markers + continue/abort,
//! signed-off commits, workspace branch delete and typed push refusals against a real Postgres.
//!
//! `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip. Each test gets its own
//! schema in the shared Postgres 19.

#![allow(clippy::too_many_lines)] // reason: end-to-end scenario tests read as linear flows.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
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

use coding::github_app::GitHubApp;
use coding::workspace::{Tree, TreeFile};
use coding::workspace_store::{self, NewWorkspaceBase};
use coding::{AppState, app, db};

#[path = "support/tenant_seed.rs"]
mod tenant_seed;

type Requests = Arc<Mutex<Vec<String>>>;
type Bodies = Arc<Mutex<Vec<Value>>>;
type RemoteRefs = Arc<Mutex<BTreeMap<String, String>>>;

const TENANT: &str = "git-merge-test";
const FETCHED_COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const BASE_COMMIT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL").expect(
            "TEST_DATABASE_URL must point at a real Postgres 19: git merge tests never skip",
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
        let schema = format!("wsgitmerge_{}_{nanos}_{seq}", std::process::id());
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
    }
}

async fn body_json(resp: Response) -> Value {
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    serde_json::from_slice(&bytes).expect("json body")
}

async fn post_json_at(
    state: &AppState,
    tenant: &str,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    let resp = app(state.clone())
        .oneshot(
            Request::post(path)
                .header("content-type", "application/json")
                .header("x-tenant-id", tenant)
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    let status = resp.status();
    (status, body_json(resp).await)
}

async fn seed_workspace(pool: &PgPool, tenant: &str, files: &[(&str, &str)]) -> String {
    let mut tree = Tree::new();
    for (path, text) in files {
        tree.insert(
            (*path).to_owned(),
            TreeFile::regular(text.as_bytes().to_vec(), false),
        );
    }
    let meta = workspace_store::create(
        pool,
        tenant,
        Some("git-merge-test"),
        NewWorkspaceBase {
            kind: "empty",
            repo: None,
            git_ref: None,
            commit: None,
        },
        &tree,
    )
    .await
    .expect("create workspace");
    meta.id
}

async fn read_file(state: &AppState, workspace_id: &str, path: &str) -> String {
    let (status, body) = post_json_at(
        state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": workspace_id, "path": path}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "read {path}: {body}");
    body["files"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("no text for {path}: {body}"))
        .to_owned()
}

async fn apply_write(
    state: &AppState,
    workspace_id: &str,
    expected_revision: i64,
    path: &str,
    text: &str,
) -> i64 {
    let (status, applied) = post_json_at(
        state,
        TENANT,
        "/api/workspaces/apply",
        json!({
            "id": workspace_id,
            "expected_revision": expected_revision,
            "ops": [{"op": "write", "path": path, "text": text}]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "apply {path}: {applied}");
    applied["revision"].as_i64().expect("apply revision")
}

async fn commit_branch(
    state: &AppState,
    workspace_id: &str,
    branch: &str,
    message: &str,
    expected_revision: i64,
) -> String {
    let (status, committed) = post_json_at(
        state,
        TENANT,
        "/api/git/commit",
        json!({
            "workspace_id": workspace_id,
            "branch": branch,
            "message": message,
            "author": "tester",
            "expected_revision": expected_revision
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "commit: {committed}");
    committed["commit"]["commit_id"]
        .as_str()
        .expect("commit id")
        .to_owned()
}

// ─────────────────────────────────────────────────────────────────────────────
// GitHub stub for fetch (tarball) and push (refs/blobs/trees/commits)
// ─────────────────────────────────────────────────────────────────────────────

fn add_tar_file<W: std::io::Write>(builder: &mut tar::Builder<W>, path: &str, data: &[u8]) {
    let mut header = tar::Header::new_gnu();
    header.set_size(u64::try_from(data.len()).expect("size"));
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, path, data)
        .expect("append tar entry");
}

fn tarball(files: &[(&str, &str)]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    let mut bytes = Vec::new();
    {
        let encoder = GzEncoder::new(&mut bytes, Compression::default());
        let mut builder = tar::Builder::new(encoder);
        let root = format!("read-repo-{FETCHED_COMMIT}");
        for (path, text) in files {
            add_tar_file(&mut builder, &format!("{root}/{path}"), text.as_bytes());
        }
        builder.finish().expect("finish tar");
    }
    bytes
}

#[derive(Clone)]
struct FetchStub {
    requests: Arc<Mutex<Vec<String>>>,
    tarball: Vec<u8>,
}

async fn fetch_stub_api(AxumState(stub): AxumState<FetchStub>, request: Request<Body>) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    stub.requests
        .lock()
        .expect("stub")
        .push(format!("{method} {path}"));
    if path.starts_with("/app/installations/") {
        return Json(json!({"token": "ghs_fetch_stub"})).into_response();
    }
    if method == Method::GET && path == "/repos/read/repo/commits/main" {
        return Json(json!({"sha": FETCHED_COMMIT})).into_response();
    }
    if method == Method::GET && path == format!("/repos/read/repo/tarball/{FETCHED_COMMIT}") {
        return (
            StatusCode::OK,
            [("content-type", "application/gzip")],
            stub.tarball.clone(),
        )
            .into_response();
    }
    (
        StatusCode::NOT_FOUND,
        Json(json!({"message": "unexpected fetch stub path"})),
    )
        .into_response()
}

async fn serve_fetch_stub(files: &[(&str, &str)]) -> (String, Arc<Mutex<Vec<String>>>) {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let tarball = tarball(files);
    let router = Router::new()
        .fallback(fetch_stub_api)
        .with_state(FetchStub {
            requests: Arc::clone(&requests),
            tarball,
        });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fetch stub");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{address}"), requests)
}

#[derive(Clone)]
struct PushStub {
    requests: Arc<Mutex<Vec<String>>>,
    bodies: Arc<Mutex<Vec<Value>>>,
    remote_refs: Arc<Mutex<BTreeMap<String, String>>>,
    commit_sha: String,
}

async fn push_stub_api(AxumState(stub): AxumState<PushStub>, request: Request<Body>) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let body_value = match request.into_body().collect().await {
        Ok(collected) => serde_json::from_slice::<Value>(&collected.to_bytes()).ok(),
        Err(_) => None,
    };
    stub.requests
        .lock()
        .expect("stub")
        .push(format!("{method} {path}"));
    if let Some(body) = &body_value {
        stub.bodies.lock().expect("bodies").push(body.clone());
    }
    if path.starts_with("/app/installations/") {
        return Json(json!({"token": "ghs_push_stub"})).into_response();
    }
    if method == Method::GET && path == "/repos/write/repo" {
        return Json(json!({"private": false, "default_branch": "main"})).into_response();
    }
    if method == Method::GET
        && let Some(branch) = path.strip_prefix("/repos/write/repo/git/ref/heads/")
    {
        let refs = stub.remote_refs.lock().expect("refs");
        return match refs.get(branch) {
            Some(sha) => Json(json!({"object": {"sha": sha}})).into_response(),
            None => (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"}))).into_response(),
        };
    }
    if method == Method::GET
        && let Some(sha) = path.strip_prefix("/repos/write/repo/git/commits/")
    {
        return Json(json!({"tree": {"sha": format!("tree-{sha}")}})).into_response();
    }
    if method == Method::GET && path.starts_with("/repos/write/repo/git/trees/") {
        return Json(json!({
            "truncated": false,
            "tree": [{"path": "old.txt", "mode": "100644", "type": "blob", "sha": "oldblob"}]
        }))
        .into_response();
    }
    if method == Method::POST && path == "/repos/write/repo/git/blobs" {
        return Json(json!({"sha": "blobnew"})).into_response();
    }
    if method == Method::POST && path == "/repos/write/repo/git/trees" {
        return Json(json!({"sha": "treenew"})).into_response();
    }
    if method == Method::POST && path == "/repos/write/repo/git/commits" {
        return Json(json!({"sha": stub.commit_sha})).into_response();
    }
    if method == Method::POST && path == "/repos/write/repo/git/refs" {
        return Json(json!({"ref": "refs/heads/feature/x"})).into_response();
    }
    if method == Method::PATCH && path.starts_with("/repos/write/repo/git/refs/heads/") {
        return Json(json!({"ref": "refs/heads/feature/x"})).into_response();
    }
    (
        StatusCode::NOT_FOUND,
        Json(json!({"message": "unexpected push stub path"})),
    )
        .into_response()
}

async fn serve_push_stub() -> (String, Requests, Bodies, RemoteRefs) {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let remote_refs = Arc::new(Mutex::new(BTreeMap::from([(
        "main".to_owned(),
        BASE_COMMIT.to_owned(),
    )])));
    let router = Router::new().fallback(push_stub_api).with_state(PushStub {
        requests: Arc::clone(&requests),
        bodies: Arc::clone(&bodies),
        remote_refs: Arc::clone(&remote_refs),
        commit_sha: "commitnew".to_owned(),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind push stub");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{address}"), requests, bodies, remote_refs)
}

fn app_for(api: &str) -> Arc<GitHubApp> {
    Arc::new(GitHubApp::with_signer("1", "2", api, |_| {
        Ok(vec![1u8; 256])
    }))
}

// ─────────────────────────────────────────────────────────────────────────────
// CC-U15-01
// ─────────────────────────────────────────────────────────────────────────────

/// @verify=CC-U15-01
#[tokio::test]
async fn merge_base_fast_forward_and_merge_commit() {
    let db = TestDb::new().await;
    let pool = db.pool.clone();
    let workspace_id = seed_workspace(
        &pool,
        TENANT,
        &[("src/lib.rs", "pub fn base() -> u32 { 0 }\n")],
    )
    .await;
    let fetch_files = [
        ("src/lib.rs", "pub fn base() -> u32 { 0 }\n"),
        ("src/a.txt", "a\n"),
        ("src/b.txt", "b-from-remote\n"),
    ];
    let (api, requests) = serve_fetch_stub(&fetch_files).await;
    let mut state = state_for(&pool);
    let root =
        tenant_seed::seed_tenant(&pool, TENANT, "1", "2", &["read/repo"], &[], None, &[]).await;
    state.github_key_root = Some(root.path().to_path_buf());
    state.github_app = Some(app_for(&api));

    // Branch at commit A: main is the workspace branch with commit A.
    let revision = apply_write(&state, &workspace_id, 1, "src/a.txt", "a\n").await;
    let commit_ours = commit_branch(&state, &workspace_id, "main", "add a", revision).await;
    let (status, created) = post_json_at(
        &state,
        TENANT,
        "/api/git/branch",
        json!({
            "workspace_id": workspace_id,
            "operation": "create",
            "name": "feature",
            "from": commit_ours
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "branch feature: {created}");
    let (status, switched) = post_json_at(
        &state,
        TENANT,
        "/api/git/branch",
        json!({"workspace_id": workspace_id, "operation": "switch", "name": "feature"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "switch feature: {switched}");
    let (status, created_base) = post_json_at(
        &state,
        TENANT,
        "/api/git/branch",
        json!({
            "workspace_id": workspace_id,
            "operation": "create",
            "name": "base",
            "from": commit_ours
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "branch base: {created_base}");

    // Fetch the moved base B onto branch `base` without moving the working tree.
    let (status, fetched) = post_json_at(
        &state,
        TENANT,
        "/api/git/fetch",
        json!({
            "workspace_id": workspace_id,
            "repo": "read/repo",
            "ref": "main",
            "branch": "base"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "fetch: {fetched}");
    assert_eq!(fetched["fetched_commit"], FETCHED_COMMIT);
    let commit_fetched = fetched["status"]["head"]["commit_id"]
        .as_str()
        .expect("base head commit")
        .to_owned();
    assert_ne!(commit_fetched, commit_ours);
    let tarball_request = format!("GET /repos/read/repo/tarball/{FETCHED_COMMIT}");
    assert!(
        requests
            .lock()
            .expect("requests")
            .iter()
            .any(|line| line == &tarball_request),
        "{FETCHED_COMMIT} tarball was not requested"
    );

    let (_, before) = post_json_at(
        &state,
        TENANT,
        "/api/git/status",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    let before_revision = before["revision"].as_i64().expect("before revision");

    // A is an ancestor of B: merging base into feature fast-forwards.
    let (status, merged) = post_json_at(
        &state,
        TENANT,
        "/api/git/merge",
        json!({"workspace_id": workspace_id, "from": "base"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "merge ff: {merged}");
    assert_eq!(merged["strategy"], "fast_forward");
    assert_eq!(merged["commit"]["commit_id"], commit_fetched);
    assert_eq!(merged["parents"], json!([commit_ours.clone()]));
    assert!(
        merged["revision"].as_i64().expect("merge revision") > before_revision,
        "workspace revision advances: {merged}"
    );
    assert_eq!(merged["status"]["dirty"], false);
    assert_eq!(merged["status"]["branch"]["head_commit"], commit_fetched);
    assert_eq!(
        read_file(&state, &workspace_id, "src/b.txt").await,
        "b-from-remote\n"
    );

    // Diverged histories (no common ancestor): a two-parent merge commit.
    let workspace_two = seed_workspace(
        &pool,
        TENANT,
        &[("src/lib.rs", "pub fn base() -> u32 { 0 }\n")],
    )
    .await;
    let (api_two, _) = serve_fetch_stub(&[
        ("src/lib.rs", "pub fn base() -> u32 { 0 }\n"),
        ("src/theirs.txt", "theirs\n"),
    ])
    .await;
    let mut state_two = state_for(&pool);
    state_two.github_key_root = Some(root.path().to_path_buf());
    state_two.github_app = Some(app_for(&api_two));
    let revision = apply_write(&state_two, &workspace_two, 1, "src/ours.txt", "ours\n").await;
    let commit_ours_two =
        commit_branch(&state_two, &workspace_two, "main", "add ours", revision).await;
    let (status, created) = post_json_at(
        &state_two,
        TENANT,
        "/api/git/branch",
        json!({
            "workspace_id": workspace_two,
            "operation": "create",
            "name": "feature",
            "from": commit_ours_two
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "branch feature2: {created}");
    let (status, switched) = post_json_at(
        &state_two,
        TENANT,
        "/api/git/branch",
        json!({"workspace_id": workspace_two, "operation": "switch", "name": "feature"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "switch feature2: {switched}");
    let (status, fetched) = post_json_at(
        &state_two,
        TENANT,
        "/api/git/fetch",
        json!({
            "workspace_id": workspace_two,
            "repo": "read/repo",
            "ref": "main",
            "branch": "upstream"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "fetch upstream: {fetched}");
    let commit_fetched_two = fetched["status"]["head"]["commit_id"]
        .as_str()
        .expect("upstream head commit")
        .to_owned();
    let (_, before) = post_json_at(
        &state_two,
        TENANT,
        "/api/git/status",
        json!({"workspace_id": workspace_two}),
    )
    .await;
    let before_revision = before["revision"].as_i64().expect("before revision");
    let (status, merged) = post_json_at(
        &state_two,
        TENANT,
        "/api/git/merge",
        json!({"workspace_id": workspace_two, "from": "upstream"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "merge commit: {merged}");
    assert_eq!(merged["strategy"], "merge_commit");
    assert_eq!(
        merged["parents"],
        json!([commit_ours_two.clone(), commit_fetched_two.clone()])
    );
    assert_eq!(
        merged["commit"]["parents"],
        json!([commit_ours_two.clone(), commit_fetched_two.clone()])
    );
    assert!(
        merged["revision"].as_i64().expect("merge revision") > before_revision,
        "workspace revision advances: {merged}"
    );
    assert_eq!(merged["status"]["dirty"], false);
    assert_eq!(
        merged["status"]["branch"]["head_commit"],
        merged["commit"]["commit_id"]
    );
    assert_eq!(
        read_file(&state_two, &workspace_two, "src/ours.txt").await,
        "ours\n"
    );
    assert_eq!(
        read_file(&state_two, &workspace_two, "src/theirs.txt").await,
        "theirs\n"
    );

    db.finish().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// CC-U15-02
// ─────────────────────────────────────────────────────────────────────────────

async fn conflict_workspace(pool: &PgPool, state: &AppState) -> (String, String, String) {
    let workspace_id = seed_workspace(
        pool,
        TENANT,
        &[("src/lib.rs", "line one\nline two\nline three\n")],
    )
    .await;
    let revision = apply_write(
        state,
        &workspace_id,
        1,
        "src/lib.rs",
        "line one\nline two ours\nline three\n",
    )
    .await;
    let commit_ours = commit_branch(state, &workspace_id, "main", "ours", revision).await;
    let (status, created) = post_json_at(
        state,
        TENANT,
        "/api/git/branch",
        json!({
            "workspace_id": workspace_id,
            "operation": "create",
            "name": "feature",
            "from": commit_ours
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "branch: {created}");
    let (status, switched) = post_json_at(
        state,
        TENANT,
        "/api/git/branch",
        json!({"workspace_id": workspace_id, "operation": "switch", "name": "feature"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "switch: {switched}");
    let (status, fetched) = post_json_at(
        state,
        TENANT,
        "/api/git/fetch",
        json!({
            "workspace_id": workspace_id,
            "repo": "read/repo",
            "ref": "main",
            "branch": "upstream"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "fetch: {fetched}");
    let commit_fetched = fetched["status"]["head"]["commit_id"]
        .as_str()
        .expect("upstream head")
        .to_owned();
    (workspace_id, commit_ours, commit_fetched)
}

/// @verify=CC-U15-02
#[tokio::test]
async fn conflicting_merge_report_continue_abort() {
    let db = TestDb::new().await;
    let pool = db.pool.clone();
    let (api, _) =
        serve_fetch_stub(&[("src/lib.rs", "line one\nline two theirs\nline three\n")]).await;
    let mut state = state_for(&pool);
    let root =
        tenant_seed::seed_tenant(&pool, TENANT, "1", "2", &["read/repo"], &[], None, &[]).await;
    state.github_key_root = Some(root.path().to_path_buf());
    state.github_app = Some(app_for(&api));

    // First flow: conflict -> resolve with edit ops -> continue.
    let (workspace_id, commit_ours, commit_fetched) = conflict_workspace(&pool, &state).await;
    let (status, conflict) = post_json_at(
        &state,
        TENANT,
        "/api/git/merge",
        json!({"workspace_id": workspace_id, "from": "upstream"}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "conflict: {conflict}");
    assert_eq!(conflict["error"]["code"], "merge_conflict");
    let details = &conflict["error"]["details"];
    assert_eq!(details["operation"], "merge");
    assert_eq!(details["branch"], "feature");
    let conflicts = details["conflicts"].as_array().expect("conflicts");
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0]["path"], "src/lib.rs");
    let hunks = conflicts[0]["hunks"].as_array().expect("hunks");
    assert!(!hunks.is_empty(), "hunk required: {conflict}");
    let hunk_lines = hunks[0]["lines"].as_array().expect("hunk lines");
    let hunk_text = hunk_lines
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(hunk_text.contains("<<<<<<<"), "{hunk_text}");
    assert!(hunk_text.contains("line two ours"), "{hunk_text}");
    assert!(hunk_text.contains("======="), "{hunk_text}");
    assert!(hunk_text.contains("line two theirs"), "{hunk_text}");
    assert!(hunk_text.contains(">>>>>>>"), "{hunk_text}");
    let conflict_revision = details["revision"].as_i64().expect("conflict revision");

    let materialised = read_file(&state, &workspace_id, "src/lib.rs").await;
    assert!(materialised.contains("<<<<<<<"), "{materialised}");
    assert!(materialised.contains("line two ours"), "{materialised}");
    assert!(materialised.contains("line two theirs"), "{materialised}");
    assert!(materialised.contains(">>>>>>>"), "{materialised}");

    let resolved_text = "line one\nline two resolved\nline three\n";
    let resolved_revision = apply_write(
        &state,
        &workspace_id,
        conflict_revision,
        "src/lib.rs",
        resolved_text,
    )
    .await;
    let (status, continued) = post_json_at(
        &state,
        TENANT,
        "/api/git/continue",
        json!({"workspace_id": workspace_id, "expected_revision": resolved_revision}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "continue: {continued}");
    assert_eq!(continued["strategy"], "merge_commit");
    assert_eq!(
        continued["parents"],
        json!([commit_ours.clone(), commit_fetched.clone()])
    );
    assert_eq!(continued["status"]["dirty"], false);
    assert!(continued["status"]["operation"].is_null());
    assert_eq!(
        continued["status"]["branch"]["head_commit"],
        continued["commit"]["commit_id"]
    );
    assert_eq!(
        continued["commit"]["parents"],
        json!([commit_ours.clone(), commit_fetched.clone()])
    );
    assert_eq!(
        read_file(&state, &workspace_id, "src/lib.rs").await,
        resolved_text
    );

    // Second flow: conflict -> abort restores the pre-merge tree and clears the operation.
    let (workspace_two, commit_ours_two, _commit_fetched_two) =
        conflict_workspace(&pool, &state).await;
    let (status, conflict) = post_json_at(
        &state,
        TENANT,
        "/api/git/merge",
        json!({"workspace_id": workspace_two, "from": "upstream"}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "conflict two: {conflict}");
    let conflict_revision = conflict["error"]["details"]["revision"]
        .as_i64()
        .expect("conflict revision");
    let (status, aborted) = post_json_at(
        &state,
        TENANT,
        "/api/git/abort",
        json!({"workspace_id": workspace_two, "expected_revision": conflict_revision}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "abort: {aborted}");
    assert_eq!(aborted["aborted"], true);
    assert_eq!(aborted["operation"], "merge");
    assert!(aborted["status"]["operation"].is_null());
    assert_eq!(aborted["status"]["dirty"], false);
    assert_eq!(aborted["status"]["branch"]["head_commit"], commit_ours_two);
    assert!(
        aborted["revision"].as_i64().expect("abort revision") > conflict_revision,
        "abort advances the restored revision: {aborted}"
    );
    assert_eq!(
        read_file(&state, &workspace_two, "src/lib.rs").await,
        "line one\nline two ours\nline three\n"
    );
    // The merge state is cleared: starting the merge again conflicts again (not in_progress).
    let (status, again) = post_json_at(
        &state,
        TENANT,
        "/api/git/merge",
        json!({"workspace_id": workspace_two, "from": "upstream"}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "merge again: {again}");
    assert_eq!(again["error"]["code"], "merge_conflict");

    db.finish().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// CC-U15-03
// ─────────────────────────────────────────────────────────────────────────────

/// @verify=CC-U15-03
#[tokio::test]
async fn rebase_and_non_fast_forward_recovery() {
    let db = TestDb::new().await;
    let pool = db.pool.clone();
    let workspace_id = seed_workspace(&pool, TENANT, &[("src/lib.rs", "base\n")]).await;
    let (fetch_api, _fetch_requests) = serve_fetch_stub(&[
        ("src/lib.rs", "base\n"),
        ("src/base.txt", "base\n"),
        ("src/upstream.txt", "upstream\n"),
    ])
    .await;
    let mut fetch_state = state_for(&pool);
    let root = tenant_seed::seed_tenant(
        &pool,
        TENANT,
        "1",
        "2",
        &["read/repo"],
        &["write/repo"],
        None,
        &[],
    )
    .await;
    fetch_state.github_key_root = Some(root.path().to_path_buf());
    fetch_state.github_app = Some(app_for(&fetch_api));
    let (push_api, push_requests, push_bodies, remote_refs) = serve_push_stub().await;
    let mut push_state = state_for(&pool);
    push_state.github_key_root = Some(root.path().to_path_buf());
    push_state.github_app = Some(app_for(&push_api));

    // Common base commit C on main.
    let revision = apply_write(&fetch_state, &workspace_id, 1, "src/base.txt", "base\n").await;
    let commit_base =
        commit_branch(&fetch_state, &workspace_id, "main", "base commit", revision).await;

    // feature: C -> A (one unique commit).
    let (status, created) = post_json_at(
        &fetch_state,
        TENANT,
        "/api/git/branch",
        json!({
            "workspace_id": workspace_id,
            "operation": "create",
            "name": "feature",
            "from": commit_base
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "branch feature: {created}");
    let (status, switched) = post_json_at(
        &fetch_state,
        TENANT,
        "/api/git/branch",
        json!({"workspace_id": workspace_id, "operation": "switch", "name": "feature"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "switch feature: {switched}");
    let revision = apply_write(
        &fetch_state,
        &workspace_id,
        revision,
        "src/feature.txt",
        "feature\n",
    )
    .await;
    let commit_ours = commit_branch(
        &fetch_state,
        &workspace_id,
        "feature",
        "feature commit",
        revision,
    )
    .await;

    // Fetch onto main (C -> B) without moving the working tree.
    let (status, fetched) = post_json_at(
        &fetch_state,
        TENANT,
        "/api/git/fetch",
        json!({
            "workspace_id": workspace_id,
            "repo": "read/repo",
            "ref": "main",
            "branch": "main"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "fetch: {fetched}");
    assert_eq!(fetched["status"]["base"]["repo"], "read/repo");
    assert_eq!(fetched["status"]["base"]["ref"], "main");
    assert_eq!(fetched["status"]["base"]["commit"], FETCHED_COMMIT);
    let commit_fetched = fetched["status"]["head"]["commit_id"]
        .as_str()
        .expect("main head")
        .to_owned();
    assert_ne!(commit_fetched, commit_base);
    assert_ne!(commit_fetched, commit_ours);

    // Rebase feature (C -> A) onto fetched main (C -> B): linear history C -> B -> R.
    let (status, rebased) = post_json_at(
        &fetch_state,
        TENANT,
        "/api/git/rebase",
        json!({"workspace_id": workspace_id, "onto": "main"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "rebase: {rebased}");
    assert_eq!(rebased["strategy"], "rebase");
    assert_eq!(rebased["rewritten"], 1);
    assert_eq!(rebased["linear_history"], true);
    assert_eq!(rebased["parents"], json!([commit_fetched.clone()]));
    assert_eq!(
        rebased["commit"]["parents"],
        json!([commit_fetched.clone()])
    );
    assert_eq!(rebased["status"]["dirty"], false);
    assert!(rebased["status"]["operation"].is_null());
    let rebased_head = rebased["commit"]["commit_id"]
        .as_str()
        .expect("rebased head")
        .to_owned();
    assert_eq!(rebased["status"]["branch"]["head_commit"], rebased_head);
    let history = rebased["status"]["commits"].as_array().expect("commits");
    assert_eq!(history.len(), 3, "linear C -> B -> R: {rebased}");
    assert_eq!(history[0]["commit_id"], rebased_head);
    assert_eq!(history[1]["commit_id"], commit_fetched);
    assert_eq!(history[2]["commit_id"], commit_base);
    assert!(
        history.iter().all(|commit| commit["parents"]
            .as_array()
            .is_some_and(|parents| parents.len() <= 1)),
        "history must be linear: {rebased}"
    );
    assert_eq!(
        read_file(&fetch_state, &workspace_id, "src/feature.txt").await,
        "feature\n"
    );
    assert_eq!(
        read_file(&fetch_state, &workspace_id, "src/upstream.txt").await,
        "upstream\n"
    );

    // Push the rebased branch: succeeds with a single-parent remote commit.
    let (status, pushed) = post_json_at(
        &push_state,
        TENANT,
        "/api/git/push",
        json!({
            "workspace_id": workspace_id,
            "branch": "feature",
            "repo": "write/repo",
            "remote_branch": "feature/x",
            "base": "main"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "push: {pushed}");
    assert_eq!(pushed["commit"], "commitnew");
    assert_eq!(pushed["branch_created"], true);
    {
        let requests = push_requests.lock().expect("requests");
        assert!(
            requests
                .iter()
                .any(|line| line == "POST /repos/write/repo/git/commits"),
            "{requests:?}"
        );
        assert!(
            requests
                .iter()
                .any(|line| line == "POST /repos/write/repo/git/refs"),
            "{requests:?}"
        );
    }
    {
        let bodies = push_bodies.lock().expect("bodies");
        let commit_body = bodies
            .iter()
            .rev()
            .find(|body| body.get("parents").is_some())
            .expect("remote commit body");
        assert_eq!(
            commit_body["parents"].as_array().map(Vec::len),
            Some(1),
            "linear remote history: {commit_body}"
        );
    }

    // A new local commit, then the remote branch moves: the push is refused as non-FF.
    let revision = rebased["revision"].as_i64().expect("rebased revision");
    let revision = apply_write(
        &push_state,
        &workspace_id,
        revision,
        "src/later.txt",
        "later\n",
    )
    .await;
    let _later = commit_branch(&push_state, &workspace_id, "feature", "later", revision).await;
    let moved = "9999999999999999999999999999999999999999";
    remote_refs
        .lock()
        .expect("refs")
        .insert("feature/x".to_owned(), moved.to_owned());
    let (status, refused) = post_json_at(
        &push_state,
        TENANT,
        "/api/git/push",
        json!({
            "workspace_id": workspace_id,
            "branch": "feature",
            "repo": "write/repo",
            "remote_branch": "feature/x",
            "base": "main"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "non-ff: {refused}");
    assert_eq!(refused["error"]["code"], "non_fast_forward");
    let details = &refused["error"]["details"];
    assert_eq!(details["reason"], "non_fast_forward");
    assert_eq!(details["remote_head"], moved);
    assert_eq!(details["recorded_base"], "commitnew");
    let recovery = details["recovery"].as_array().expect("recovery");
    for step in ["fetch", "merge", "rebase", "push"] {
        assert!(
            recovery.iter().any(|value| value == step),
            "recovery names {step}: {refused}"
        );
    }
    let message = refused["error"]["message"].as_str().expect("message");
    assert!(message.contains("fetch"), "{message}");
    assert!(message.contains("merge"), "{message}");
    assert!(message.contains("rebase"), "{message}");

    db.finish().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// CC-U15-04
// ─────────────────────────────────────────────────────────────────────────────

/// @verify=CC-U15-04
#[tokio::test]
async fn protected_branch_push_refused() {
    let db = TestDb::new().await;
    let pool = db.pool.clone();
    let workspace_id = seed_workspace(&pool, TENANT, &[("src/lib.rs", "base\n")]).await;
    let (api, requests, _bodies, _refs) = serve_push_stub().await;
    let mut state = state_for(&pool);
    let root =
        tenant_seed::seed_tenant(&pool, TENANT, "1", "2", &[], &["write/repo"], None, &[]).await;
    state.github_key_root = Some(root.path().to_path_buf());
    state.github_app = Some(app_for(&api));

    let revision = apply_write(&state, &workspace_id, 1, "src/file.txt", "x\n").await;
    let _commit = commit_branch(&state, &workspace_id, "main", "work", revision).await;

    let (status, refused) = post_json_at(
        &state,
        TENANT,
        "/api/git/push",
        json!({
            "workspace_id": workspace_id,
            "branch": "main",
            "repo": "write/repo"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "protected: {refused}");
    assert_eq!(refused["error"]["code"], "protected_branch");
    assert_eq!(refused["error"]["details"]["reason"], "protected_branch");
    assert_eq!(refused["error"]["details"]["branch"], "main");
    assert_eq!(
        requests.lock().expect("requests").len(),
        0,
        "GitHub must not be called for a protected branch push: {refused}"
    );

    db.finish().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// CC-U15-05
// ─────────────────────────────────────────────────────────────────────────────

/// @verify=CC-U15-05
#[tokio::test]
async fn commit_trailers_and_branch_delete() {
    let db = TestDb::new().await;
    let pool = db.pool.clone();
    let state = state_for(&pool);
    let workspace_id = seed_workspace(&pool, TENANT, &[("src/lib.rs", "base\n")]).await;
    let revision = apply_write(
        &state,
        &workspace_id,
        1,
        "src/extra.rs",
        "pub fn extra() {}\n",
    )
    .await;
    let trailer = "Signed-off-by: Alice <alice@example.com>";
    let (status, committed) = post_json_at(
        &state,
        TENANT,
        "/api/git/commit",
        json!({
            "workspace_id": workspace_id,
            "message": "add extra",
            "author": "Alice <alice@example.com>",
            "committer": "Bob <bob@example.com>",
            "trailers": [trailer],
            "expected_revision": revision
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "commit: {committed}");
    let commit_id = committed["commit"]["commit_id"]
        .as_str()
        .expect("commit id")
        .to_owned();
    let message = committed["commit"]["message"].as_str().expect("message");
    assert!(
        message.ends_with(trailer),
        "message must end with the trailer: {message:?}"
    );
    assert_eq!(
        message,
        "add extra\n\nSigned-off-by: Alice <alice@example.com>"
    );
    assert_eq!(committed["commit"]["trailers"], json!([trailer]));
    assert_eq!(committed["commit"]["author"], "Alice <alice@example.com>");
    assert_eq!(committed["commit"]["committer"], "Bob <bob@example.com>");
    assert!(committed["commit"]["parent_commit"].is_null());
    assert_eq!(committed["commit"]["parents"], json!([]));

    // Reading the commit through status returns the same commit object (what the dev-container
    // checkout materialises after sync once U10's sync lands).
    let (status, read_status) = post_json_at(
        &state,
        TENANT,
        "/api/git/status",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "status: {read_status}");
    assert_eq!(read_status["head"]["commit_id"], commit_id);
    assert_eq!(read_status["head"]["message"], message);
    assert_eq!(read_status["head"]["trailers"], json!([trailer]));
    assert_eq!(read_status["head"]["committer"], "Bob <bob@example.com>");
    assert_eq!(read_status["commits"][0]["commit_id"], commit_id);
    assert_eq!(read_status["commits"][0]["message"], message);

    // Create and delete a second branch.
    let (status, created) = post_json_at(
        &state,
        TENANT,
        "/api/git/branch",
        json!({
            "workspace_id": workspace_id,
            "operation": "create",
            "name": "scratch",
            "from": commit_id
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "create scratch: {created}");
    let (_, listed) = post_json_at(
        &state,
        TENANT,
        "/api/git/branch",
        json!({"workspace_id": workspace_id, "operation": "list"}),
    )
    .await;
    let names: Vec<String> = listed["branches"]
        .as_array()
        .expect("branches")
        .iter()
        .filter_map(|branch| branch["name"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(names, vec!["main".to_owned(), "scratch".to_owned()]);
    let (status, deleted) = post_json_at(
        &state,
        TENANT,
        "/api/git/branch",
        json!({
            "workspace_id": workspace_id,
            "operation": "delete",
            "name": "scratch"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "delete: {deleted}");
    assert_eq!(deleted["deleted"], "scratch");
    let (_, listed) = post_json_at(
        &state,
        TENANT,
        "/api/git/branch",
        json!({"workspace_id": workspace_id, "operation": "list"}),
    )
    .await;
    let names: Vec<String> = listed["branches"]
        .as_array()
        .expect("branches")
        .iter()
        .filter_map(|branch| branch["name"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(names, vec!["main".to_owned()]);
    // The current branch cannot be deleted.
    let (status, refused) = post_json_at(
        &state,
        TENANT,
        "/api/git/branch",
        json!({
            "workspace_id": workspace_id,
            "operation": "delete",
            "name": "main"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "delete main: {refused}");
    assert_eq!(refused["error"]["code"], "branch_is_current");

    db.finish().await;
}
