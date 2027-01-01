//! Workspace git parity (U15): merge, rebase, conflict report with markers + continue/abort,
//! signed-off commits, workspace branch delete and typed push refusals against a real Postgres.
//!
//! `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip. Each test gets its own
//! schema in the shared Postgres 19.

#![allow(clippy::too_many_lines)] // reason: end-to-end scenario tests read as linear flows.

use std::collections::BTreeMap;
use std::process::Command;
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

use coding::dev_env::MANIFEST_PATH;
use coding::github_app::GitHubApp;
use coding::source_archive;
use coding::workspace::{Tree, TreeFile};
use coding::workspace_store::{self, NewWorkspaceBase};
use coding::{AppState, app, db};

#[path = "support/dev_kube.rs"]
mod dev_kube;
#[path = "support/git_fake.rs"]
mod git_fake;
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
        admitted_tenants: coding::tenant::AdmittedTenants::Unrestricted,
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
    /// The real parents GitHub reports for the fetched commit.
    parents: Arc<Mutex<Vec<String>>>,
    tarball: Vec<u8>,
    /// The tree of the fetched commit.
    tree: String,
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
        let parents: Vec<Value> = stub
            .parents
            .lock()
            .expect("parents")
            .iter()
            .map(|sha| json!({"sha": sha}))
            .collect();
        return Json(json!({"sha": FETCHED_COMMIT, "parents": parents})).into_response();
    }
    if method == Method::GET && path == format!("/repos/read/repo/git/commits/{FETCHED_COMMIT}") {
        return Json(json!({"sha": FETCHED_COMMIT, "tree": {"sha": stub.tree}})).into_response();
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
    let (api, requests, _parents) = serve_fetch_history(files).await;
    (api, requests)
}

/// [`serve_fetch_stub`] with a handle on the parents of the fetched commit, for a commit that was
/// built on workspace history.
async fn serve_fetch_history(files: &[(&str, &str)]) -> (String, Requests, Requests) {
    let parents = Arc::new(Mutex::new(Vec::new()));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let tarball = tarball(files);
    let router = Router::new()
        .fallback(fetch_stub_api)
        .with_state(FetchStub {
            requests: Arc::clone(&requests),
            parents: Arc::clone(&parents),
            tarball,
            tree: tree_sha_for_files(files),
        });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fetch stub");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{address}"), requests, parents)
}

async fn serve_push_remote(base_files: &[(&str, &str)]) -> (git_fake::PushRemote, String) {
    let refs = BTreeMap::from([("main".to_owned(), BASE_COMMIT.to_owned())]);
    git_fake::PushRemote::spawn_with_base("write/repo", refs, base_files).await
}

async fn serve_push_stub(
    base_files: &[(&str, &str)],
) -> (
    String,
    Requests,
    Bodies,
    RemoteRefs,
    Arc<Mutex<Option<u16>>>,
) {
    let (remote, api) = serve_push_remote(base_files).await;
    (
        api,
        Arc::clone(&remote.requests),
        Arc::clone(&remote.bodies),
        Arc::clone(&remote.refs),
        Arc::clone(&remote.patch_status),
    )
}

fn tree_sha_for_files(files: &[(&str, &str)]) -> String {
    let entries: Vec<(String, String, String)> = files
        .iter()
        .map(|(path, text)| {
            (
                (*path).to_owned(),
                "100644".to_owned(),
                git_fake::blob_sha(text.as_bytes()),
            )
        })
        .collect();
    git_fake::tree_sha(&entries)
}

async fn apply_ops(
    state: &AppState,
    workspace_id: &str,
    expected_revision: i64,
    ops: Value,
) -> i64 {
    let (status, applied) = post_json_at(
        state,
        TENANT,
        "/api/workspaces/apply",
        json!({
            "id": workspace_id,
            "expected_revision": expected_revision,
            "ops": ops
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "apply ops: {applied}");
    applied["revision"].as_i64().expect("apply revision")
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
    let (api, requests, upstream_parents) = serve_fetch_history(&fetch_files).await;
    let mut state = state_for(&pool);
    let root =
        tenant_seed::seed_tenant(&pool, TENANT, "1", "2", &["read/repo"], &[], None, &[]).await;
    state.github_key_root = Some(root.path().to_path_buf());
    state.github_app = Some(app_for(&api));

    // Branch at commit A: main is the workspace branch with commit A.
    let revision = apply_write(&state, &workspace_id, 1, "src/a.txt", "a\n").await;
    let commit_ours = commit_branch(&state, &workspace_id, "main", "add a", revision).await;
    // B was built on A upstream.
    *upstream_parents.lock().expect("parents") = vec![commit_ours.clone()];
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
    let (fetch_api, _fetch_requests, upstream_parents) = serve_fetch_history(&[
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
    // The workspace started from the files of the repository it pushes to.
    let (remote, push_api) = serve_push_remote(&[("src/lib.rs", "base\n")]).await;
    let (push_requests, push_bodies) = (&remote.requests, &remote.bodies);
    let mut push_state = state_for(&pool);
    push_state.github_key_root = Some(root.path().to_path_buf());
    push_state.github_app = Some(app_for(&push_api));

    // Common base commit C on main.
    let revision = apply_write(&fetch_state, &workspace_id, 1, "src/base.txt", "base\n").await;
    let commit_base =
        commit_branch(&fetch_state, &workspace_id, "main", "base commit", revision).await;
    // Upstream B was built on C.
    *upstream_parents.lock().expect("parents") = vec![commit_base.clone()];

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
    // `write/repo` does not hold B, so B is recreated there and R gets another id on top of it.
    let pushed_head = pushed["commit"].as_str().expect("pushed head").to_owned();
    assert_ne!(pushed_head, rebased_head);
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
    let moved = remote.seed_commit("someone else", &[("theirs.txt", "x\n")], &[&pushed_head]);
    remote.set_ref("feature/x", &moved);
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
    assert_eq!(details["remote_head"], moved.as_str());
    assert_eq!(details["recorded_base"], pushed_head.as_str());
    let recovery = details["recovery"].as_array().expect("recovery");
    for step in ["fetch", "merge", "push"] {
        assert!(
            recovery.iter().any(|value| value == step),
            "recovery names {step}: {refused}"
        );
    }
    let message = refused["error"]["message"].as_str().expect("message");
    assert!(message.contains("fetch"), "{message}");
    assert!(message.contains("merge"), "{message}");
    assert!(message.contains("do not rebase"), "{message}");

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
    let (api, requests, _bodies, _refs, _patch_status) =
        serve_push_stub(&[("README.md", "# base\n")]).await;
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

// ─────────────────────────────────────────────────────────────────────────────
// U18 — real git history in the dev container and faithful push
// ─────────────────────────────────────────────────────────────────────────────

const IMAGE_A: &str =
    "ghcr.io/example/dev-a@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const KUBE_RUNNER_IMAGE: &str = "example.com/coding/runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static DEV_CONTAINER_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn configure_kube_env(api_url: &str) {
    // reason: the dev-container runtime reads process environment; DEV_CONTAINER_LOCK serializes
    // the tests in this binary while it is written.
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

fn manifest_for(resources: &Value) -> String {
    json!({"image": IMAGE_A, "resources": resources}).to_string()
}

fn tar_base64(files: &[(&str, &str)]) -> String {
    let pack: Vec<source_archive::PackFile> = files
        .iter()
        .map(|(path, text)| source_archive::PackFile {
            path: (*path).to_owned(),
            data: text.as_bytes().to_vec(),
            executable: false,
            symlink: false,
        })
        .collect();
    let blob = source_archive::pack(&pack).expect("pack tar");
    coding::workspace::base64_encode(&blob)
}

async fn open_dev_container(state: &AppState, workspace_id: &str) -> Value {
    let (status, body) = post_json_at(
        state,
        TENANT,
        "/api/dev-envs/open",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    if body["state"] == "running" {
        return body;
    }
    assert_eq!(body["state"], "starting", "{body}");
    let id = body["id"].as_str().expect("dev env id").to_owned();
    for _ in 0..1000 {
        let (status, view) =
            post_json_at(state, TENANT, "/api/dev-envs/status", json!({"id": id})).await;
        assert_eq!(status, StatusCode::OK, "{view}");
        match view["state"].as_str() {
            Some("running") => return view,
            Some("starting") => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
            other => panic!("dev container did not open: state {other:?} {view}"),
        }
    }
    panic!("dev container did not open in time");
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
    std::env::temp_dir().join(format!("git-merge-{tag}-{pid}-{nanos}"))
}

/// @verify=CC-U18-02
#[tokio::test]
async fn dev_container_git_log_shows_workspace_commits() {
    let _guard = DEV_CONTAINER_LOCK.lock().await;
    let (mock, url) = dev_kube::MockKube::spawn().await;
    configure_kube_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let manifest = manifest_for(&json!({}));
    let workspace_id = seed_workspace(
        &db.pool,
        TENANT,
        &[
            (MANIFEST_PATH, manifest.as_str()),
            ("README.md", "# base\n"),
            ("src/main.py", "print('base')\n"),
        ],
    )
    .await;

    let revision = apply_write(&state, &workspace_id, 1, "src/first.txt", "first\n").await;
    let (status, first) = post_json_at(
        &state,
        TENANT,
        "/api/git/commit",
        json!({
            "workspace_id": workspace_id,
            "message": "first workspace commit",
            "author": "Alice <alice@example.com>",
            "expected_revision": revision
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "first commit: {first}");
    let c1 = first["commit"]["commit_id"]
        .as_str()
        .expect("first commit id")
        .to_owned();
    assert_eq!(c1.len(), 40, "workspace commit carries a git SHA-1: {c1}");

    let opened = open_dev_container(&state, &workspace_id).await;
    let id = opened["id"].as_str().expect("dev env id").to_owned();
    assert_eq!(opened["state"], "running");
    let opened_revision = opened["revision"].as_i64().expect("opened revision");

    let revision = apply_write(
        &state,
        &workspace_id,
        opened_revision,
        "src/second.txt",
        "second\n",
    )
    .await;
    let trailer = "Signed-off-by: Alice <alice@example.com>";
    let (status, second) = post_json_at(
        &state,
        TENANT,
        "/api/git/commit",
        json!({
            "workspace_id": workspace_id,
            "message": "second workspace commit",
            "author": "Alice <alice@example.com>",
            "committer": "Bob <bob@example.com>",
            "trailers": [trailer],
            "expected_revision": revision
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "second commit: {second}");
    let c2 = second["commit"]["commit_id"]
        .as_str()
        .expect("second commit id")
        .to_owned();
    assert_eq!(second["commit"]["parents"], json!([c1.clone()]));
    let workspace_revision = second["revision"].as_i64().expect("workspace revision");

    // The container holds the revision at open; sync refreshes its checkout from the moved
    // workspace revision and materialises the new commit chain.
    mock.push_exec(dev_kube::ExecReply::success(tar_base64(&[
        (MANIFEST_PATH, manifest.as_str()),
        ("README.md", "# base\n"),
        ("src/main.py", "print('base')\n"),
        ("src/first.txt", "first\n"),
    ])));
    let (status, synced) =
        post_json_at(&state, TENANT, "/api/dev-envs/sync", json!({"id": id})).await;
    assert_eq!(status, StatusCode::OK, "sync: {synced}");
    assert_eq!(synced["revision"], workspace_revision);
    assert_eq!(synced["added"], json!([]));
    assert_eq!(synced["modified"], json!([]));
    assert_eq!(synced["deleted"], json!([]));

    let archives = mock.stdins();
    assert_eq!(
        archives.len(),
        2,
        "open and sync both materialise the checkout archive"
    );
    let dir = unique_temp_dir("checkout-u18-02");
    source_archive::unpack(&archives[1], &dir).expect("unpack refreshed checkout");
    assert_eq!(git_ok(&dir, &["rev-parse", "HEAD"]).trim(), c2.as_str());
    assert_eq!(
        git_ok(&dir, &["log", "-1", "--format=%P"]).trim(),
        c1.as_str()
    );
    let log = git_ok(&dir, &["log", "--format=%H %s"]);
    assert!(
        log.contains(&format!("{c2} second workspace commit")),
        "{log}"
    );
    assert!(
        log.contains(&format!("{c1} first workspace commit")),
        "{log}"
    );
    assert_eq!(
        git_ok(&dir, &["log", "-1", "--format=%an <%ae>"]).trim(),
        "Alice <alice@example.com>"
    );
    assert_eq!(
        git_ok(&dir, &["log", "-1", "--format=%cn <%ce>"]).trim(),
        "Bob <bob@example.com>"
    );
    let message = git_ok(&dir, &["log", "-1", "--format=%B"]);
    assert!(message.contains(trailer), "trailer missing: {message}");
    std::fs::remove_dir_all(&dir).expect("remove temp checkout");
    db.finish().await;
}

/// @verify=CC-U18-03
#[tokio::test]
async fn push_preserves_commit_chain() {
    let db = TestDb::new().await;
    let pool = db.pool.clone();
    let workspace_id = seed_workspace(&pool, TENANT, &[("README.md", "# base\n")]).await;
    let (api, _requests, bodies, refs, _patch_status) =
        serve_push_stub(&[("README.md", "# base\n")]).await;
    let mut state = state_for(&pool);
    let root =
        tenant_seed::seed_tenant(&pool, TENANT, "1", "2", &[], &["write/repo"], None, &[]).await;
    state.github_key_root = Some(root.path().to_path_buf());
    state.github_app = Some(app_for(&api));

    let revision = apply_write(&state, &workspace_id, 1, "src/one.txt", "one\n").await;
    let (status, first) = post_json_at(
        &state,
        TENANT,
        "/api/git/commit",
        json!({
            "workspace_id": workspace_id,
            "message": "first change",
            "author": "Alice <alice@example.com>",
            "committer": "Bob <bob@example.com>",
            "expected_revision": revision
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "commit 1: {first}");
    let c1 = first["commit"]["commit_id"]
        .as_str()
        .expect("first commit id")
        .to_owned();
    let revision = first["revision"].as_i64().expect("revision 1");

    let revision = apply_write(&state, &workspace_id, revision, "src/two.txt", "two\n").await;
    let trailer = "Signed-off-by: Carol <carol@example.com>";
    let (status, second) = post_json_at(
        &state,
        TENANT,
        "/api/git/commit",
        json!({
            "workspace_id": workspace_id,
            "message": "second change",
            "author": "Carol <carol@example.com>",
            "committer": "Dave <dave@example.com>",
            "trailers": [trailer],
            "expected_revision": revision
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "commit 2: {second}");
    let c2 = second["commit"]["commit_id"]
        .as_str()
        .expect("second commit id")
        .to_owned();
    assert_eq!(second["commit"]["parents"], json!([c1.clone()]));
    let revision = second["revision"].as_i64().expect("revision 2");

    let (status, pushed) = post_json_at(
        &state,
        TENANT,
        "/api/git/push",
        json!({
            "workspace_id": workspace_id,
            "branch": "main",
            "repo": "write/repo",
            "remote_branch": "feature/chain"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "push: {pushed}");
    assert_eq!(pushed["commit"], c2.as_str());
    assert_eq!(pushed["branch_created"], true);
    assert_eq!(pushed["unchanged"], false);
    assert_eq!(pushed["pushed_revision"], revision);
    assert!(pushed["files_written"].as_u64().unwrap_or(0) >= 2);
    assert_eq!(
        refs.lock()
            .expect("refs")
            .get("feature/chain")
            .map(String::as_str),
        Some(c2.as_str()),
        "remote head equals the workspace head commit"
    );

    let recorded = bodies.lock().expect("bodies").clone();
    let commits: Vec<&Value> = recorded
        .iter()
        .filter(|body| body.get("parents").is_some() && body.get("tree").is_some())
        .collect();
    assert_eq!(
        commits.len(),
        2,
        "both workspace commits on the remote: {recorded:?}"
    );
    assert_eq!(commits[0]["parents"], json!([]));
    assert_eq!(commits[0]["message"], "first change\n");
    assert_eq!(commits[0]["author"]["name"], "Alice");
    assert_eq!(commits[0]["author"]["email"], "alice@example.com");
    assert_eq!(commits[0]["committer"]["name"], "Bob");
    assert_eq!(commits[0]["committer"]["email"], "bob@example.com");
    assert_eq!(commits[1]["parents"], json!([c1.clone()]));
    let second_message = commits[1]["message"].as_str().unwrap_or_default();
    assert!(second_message.contains(trailer), "{second_message}");
    assert_eq!(commits[1]["author"]["name"], "Carol");
    assert_eq!(commits[1]["author"]["email"], "carol@example.com");
    assert_eq!(commits[1]["committer"]["name"], "Dave");
    assert_eq!(commits[1]["committer"]["email"], "dave@example.com");
    assert!(
        commits[0]["author"]["date"]
            .as_str()
            .is_some_and(|d| d.ends_with('Z'))
    );

    db.finish().await;
}

/// @verify=CC-U18-04
#[tokio::test]
async fn ref_race_maps_to_non_fast_forward() {
    let db = TestDb::new().await;
    let pool = db.pool.clone();
    let workspace_id = seed_workspace(&pool, TENANT, &[("README.md", "# base\n")]).await;
    let (api, requests, _bodies, refs, patch_status) =
        serve_push_stub(&[("README.md", "# base\n")]).await;
    let mut state = state_for(&pool);
    let root =
        tenant_seed::seed_tenant(&pool, TENANT, "1", "2", &[], &["write/repo"], None, &[]).await;
    state.github_key_root = Some(root.path().to_path_buf());
    state.github_app = Some(app_for(&api));

    let revision = apply_write(&state, &workspace_id, 1, "src/one.txt", "one\n").await;
    let (status, first) = post_json_at(
        &state,
        TENANT,
        "/api/git/commit",
        json!({
            "workspace_id": workspace_id,
            "message": "first change",
            "author": "Alice <alice@example.com>",
            "expected_revision": revision
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "commit 1: {first}");
    let c1 = first["commit"]["commit_id"]
        .as_str()
        .expect("first commit id")
        .to_owned();
    let revision = first["revision"].as_i64().expect("revision 1");

    let (status, pushed) = post_json_at(
        &state,
        TENANT,
        "/api/git/push",
        json!({
            "workspace_id": workspace_id,
            "branch": "main",
            "repo": "write/repo",
            "remote_branch": "feature/race"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "first push: {pushed}");
    assert_eq!(pushed["commit"], c1.as_str());
    assert_eq!(
        refs.lock()
            .expect("refs")
            .get("feature/race")
            .map(String::as_str),
        Some(c1.as_str())
    );

    let revision = apply_write(&state, &workspace_id, revision, "src/two.txt", "two\n").await;
    let (status, second) = post_json_at(
        &state,
        TENANT,
        "/api/git/commit",
        json!({
            "workspace_id": workspace_id,
            "message": "second change",
            "author": "Alice <alice@example.com>",
            "expected_revision": revision
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "commit 2: {second}");
    let c2 = second["commit"]["commit_id"]
        .as_str()
        .expect("second commit id")
        .to_owned();
    assert_ne!(c2, c1);

    // GitHub answers 422 on the ref update because the branch moved between read and update.
    *patch_status.lock().expect("patch status") = Some(422);
    let (status, refused) = post_json_at(
        &state,
        TENANT,
        "/api/git/push",
        json!({
            "workspace_id": workspace_id,
            "branch": "main",
            "repo": "write/repo",
            "remote_branch": "feature/race"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "ref race: {refused}");
    assert_eq!(refused["error"]["code"], "non_fast_forward");
    let details = &refused["error"]["details"];
    assert_eq!(details["reason"], "non_fast_forward");
    assert_eq!(details["branch"], "feature/race");
    let recovery = details["recovery"].as_array().expect("recovery");
    for step in ["fetch", "merge", "push"] {
        assert!(
            recovery.iter().any(|value| value == step),
            "recovery names {step}: {refused}"
        );
    }
    let hint = details["recovery_hint"].as_str().unwrap_or_default();
    assert!(hint.contains("POST /api/git/fetch"), "{hint}");
    let message = refused["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("fetch") && message.contains("merge") && message.contains("do not rebase"),
        "{message}"
    );
    assert_eq!(
        refs.lock()
            .expect("refs")
            .get("feature/race")
            .map(String::as_str),
        Some(c1.as_str()),
        "remote ref is unchanged after the refused update"
    );
    let recorded = requests.lock().expect("requests").clone();
    assert!(
        recorded
            .iter()
            .any(|line| line.starts_with("PATCH /repos/write/repo/git/refs/heads/feature/race")),
        "{recorded:?}"
    );

    db.finish().await;
}

const DELTA_BASE_FILES: &[(&str, &str)] = &[
    ("README.md", "# base\n"),
    ("src/keep.txt", "keep\n"),
    ("src/change.txt", "before\n"),
    ("src/remove.txt", "remove me\n"),
];
const CHAIN_BASE_FILES: &[(&str, &str)] = &[("README.md", "# base\n"), ("src/keep.txt", "keep\n")];

/// @verify=CC-U18-05
#[tokio::test]
async fn push_tree_delta_against_remote_base() {
    let db = TestDb::new().await;
    let pool = db.pool.clone();
    let workspace_id = seed_workspace(&pool, TENANT, DELTA_BASE_FILES).await;
    let (remote, api) = serve_push_remote(DELTA_BASE_FILES).await;
    let mut state = state_for(&pool);
    let root =
        tenant_seed::seed_tenant(&pool, TENANT, "1", "2", &[], &["write/repo"], None, &[]).await;
    state.github_key_root = Some(root.path().to_path_buf());
    state.github_app = Some(app_for(&api));

    // One modified file and one deleted file; README.md and src/keep.txt stay unchanged.
    let revision = apply_ops(
        &state,
        &workspace_id,
        1,
        json!([
            {"op": "write", "path": "src/change.txt", "text": "after\n"},
            {"op": "delete", "path": "src/remove.txt"}
        ]),
    )
    .await;
    let commit = commit_branch(&state, &workspace_id, "main", "delta change", revision).await;

    let (status, pushed) = post_json_at(
        &state,
        TENANT,
        "/api/git/push",
        json!({
            "workspace_id": workspace_id,
            "branch": "main",
            "repo": "write/repo",
            "remote_branch": "feature/delta"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "push: {pushed}");
    assert_eq!(pushed["commit"], commit.as_str());
    assert_eq!(pushed["branch_created"], true);

    let base_tree_sha = tree_sha_for_files(DELTA_BASE_FILES);
    let expected_tree_sha = tree_sha_for_files(&[
        ("README.md", "# base\n"),
        ("src/keep.txt", "keep\n"),
        ("src/change.txt", "after\n"),
    ]);

    let recorded = remote.bodies.lock().expect("bodies").clone();
    let tree_bodies: Vec<&Value> = recorded
        .iter()
        .filter(|body| body["tree"].is_array())
        .collect();
    assert_eq!(
        tree_bodies.len(),
        1,
        "a single commit creates one delta tree: {recorded:?}"
    );
    let delta_body = tree_bodies[0];
    assert_eq!(
        delta_body["base_tree"],
        base_tree_sha.as_str(),
        "delta tree names the remote base tree: {delta_body}"
    );
    let posted = delta_body["tree"].as_array().expect("posted entries");
    assert_eq!(
        posted.len(),
        2,
        "only the changed and deleted entries are posted: {delta_body}"
    );
    let changed = posted
        .iter()
        .find(|entry| entry["path"] == "src/change.txt")
        .unwrap_or_else(|| panic!("missing changed entry: {delta_body}"));
    assert_eq!(changed["mode"], "100644");
    assert_eq!(changed["type"], "blob");
    assert_eq!(
        changed["sha"],
        git_fake::blob_sha(b"after\n").as_str(),
        "changed entry carries the new blob sha"
    );
    let removed = posted
        .iter()
        .find(|entry| entry["path"] == "src/remove.txt")
        .unwrap_or_else(|| panic!("missing deletion entry: {delta_body}"));
    assert!(
        removed["sha"].is_null(),
        "deletion entry carries sha null: {removed}"
    );
    assert!(
        !posted
            .iter()
            .any(|entry| entry["path"] == "README.md" || entry["path"] == "src/keep.txt"),
        "unchanged base files must not be posted: {delta_body}"
    );

    let commit_body = recorded
        .iter()
        .find(|body| body.get("parents").is_some() && body["tree"].is_string())
        .expect("remote commit body");
    assert_eq!(commit_body["tree"], expected_tree_sha.as_str());
    assert_eq!(
        remote.commit_tree(commit.as_str()).as_deref(),
        Some(expected_tree_sha.as_str()),
        "fake stored the merged tree for the created commit"
    );
    let merged = remote.tree(&expected_tree_sha).expect("stored merged tree");
    assert_eq!(
        merged.len(),
        3,
        "merged tree keeps the unchanged base files: {merged:?}"
    );
    assert_eq!(
        merged.get("README.md"),
        Some(&(
            "100644".to_owned(),
            "blob".to_owned(),
            git_fake::blob_sha(b"# base\n")
        ))
    );
    assert_eq!(
        merged.get("src/keep.txt"),
        Some(&(
            "100644".to_owned(),
            "blob".to_owned(),
            git_fake::blob_sha(b"keep\n")
        ))
    );
    assert_eq!(
        merged.get("src/change.txt"),
        Some(&(
            "100644".to_owned(),
            "blob".to_owned(),
            git_fake::blob_sha(b"after\n")
        ))
    );
    assert!(
        !merged.contains_key("src/remove.txt"),
        "deleted path removed from the merged tree: {merged:?}"
    );
    assert_eq!(
        remote
            .refs
            .lock()
            .expect("refs")
            .get("feature/delta")
            .map(String::as_str),
        Some(commit.as_str())
    );

    db.finish().await;
}

/// @verify=CC-U18-06
#[tokio::test]
async fn push_chain_deltas_against_previous_tree() {
    let db = TestDb::new().await;
    let pool = db.pool.clone();
    let workspace_id = seed_workspace(&pool, TENANT, CHAIN_BASE_FILES).await;
    let (remote, api) = serve_push_remote(CHAIN_BASE_FILES).await;
    let mut state = state_for(&pool);
    let root =
        tenant_seed::seed_tenant(&pool, TENANT, "1", "2", &[], &["write/repo"], None, &[]).await;
    state.github_key_root = Some(root.path().to_path_buf());
    state.github_app = Some(app_for(&api));

    let revision = apply_write(&state, &workspace_id, 1, "src/first.txt", "first\n").await;
    let (status, first) = post_json_at(
        &state,
        TENANT,
        "/api/git/commit",
        json!({
            "workspace_id": workspace_id,
            "message": "first change",
            "author": "Alice <alice@example.com>",
            "expected_revision": revision
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "commit 1: {first}");
    let c1 = first["commit"]["commit_id"]
        .as_str()
        .expect("first commit id")
        .to_owned();
    let revision = first["revision"].as_i64().expect("revision 1");

    let revision = apply_write(
        &state,
        &workspace_id,
        revision,
        "src/second.txt",
        "second\n",
    )
    .await;
    let (status, second) = post_json_at(
        &state,
        TENANT,
        "/api/git/commit",
        json!({
            "workspace_id": workspace_id,
            "message": "second change",
            "author": "Alice <alice@example.com>",
            "expected_revision": revision
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "commit 2: {second}");
    let c2 = second["commit"]["commit_id"]
        .as_str()
        .expect("second commit id")
        .to_owned();
    assert_eq!(second["commit"]["parents"], json!([c1.clone()]));

    let (status, pushed) = post_json_at(
        &state,
        TENANT,
        "/api/git/push",
        json!({
            "workspace_id": workspace_id,
            "branch": "main",
            "repo": "write/repo",
            "remote_branch": "feature/chain-delta"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "push: {pushed}");
    assert_eq!(pushed["commit"], c2.as_str());

    let base_tree_sha = tree_sha_for_files(CHAIN_BASE_FILES);
    let first_tree_sha = tree_sha_for_files(&[
        ("README.md", "# base\n"),
        ("src/keep.txt", "keep\n"),
        ("src/first.txt", "first\n"),
    ]);
    let second_tree_sha = tree_sha_for_files(&[
        ("README.md", "# base\n"),
        ("src/keep.txt", "keep\n"),
        ("src/first.txt", "first\n"),
        ("src/second.txt", "second\n"),
    ]);

    let recorded = remote.bodies.lock().expect("bodies").clone();
    let tree_bodies: Vec<&Value> = recorded
        .iter()
        .filter(|body| body["tree"].is_array())
        .collect();
    assert_eq!(
        tree_bodies.len(),
        2,
        "one delta tree POST per commit: {recorded:?}"
    );
    assert_eq!(
        tree_bodies[0]["base_tree"],
        base_tree_sha.as_str(),
        "first commit bases its delta on the remote base tree: {tree_bodies:?}"
    );
    assert_eq!(
        tree_bodies[1]["base_tree"],
        first_tree_sha.as_str(),
        "second commit chains on the tree created for the first: {tree_bodies:?}"
    );
    let first_posted = tree_bodies[0]["tree"]
        .as_array()
        .expect("first delta entries");
    assert_eq!(
        first_posted.len(),
        1,
        "first delta carries only the added file: {tree_bodies:?}"
    );
    assert_eq!(first_posted[0]["path"], "src/first.txt");
    assert_eq!(
        first_posted[0]["sha"],
        git_fake::blob_sha(b"first\n").as_str()
    );
    let second_posted = tree_bodies[1]["tree"]
        .as_array()
        .expect("second delta entries");
    assert_eq!(
        second_posted.len(),
        1,
        "second delta carries only its added file: {tree_bodies:?}"
    );
    assert_eq!(second_posted[0]["path"], "src/second.txt");
    assert_eq!(
        second_posted[0]["sha"],
        git_fake::blob_sha(b"second\n").as_str()
    );

    let commits: Vec<&Value> = recorded
        .iter()
        .filter(|body| body.get("parents").is_some() && body["tree"].is_string())
        .collect();
    assert_eq!(commits.len(), 2, "{recorded:?}");
    assert_eq!(commits[0]["tree"], first_tree_sha.as_str());
    assert_eq!(commits[1]["tree"], second_tree_sha.as_str());
    assert_eq!(commits[0]["parents"], json!([]));
    assert_eq!(commits[1]["parents"], json!([c1.clone()]));
    assert_eq!(
        remote.commit_tree(c2.as_str()).as_deref(),
        Some(second_tree_sha.as_str())
    );
    let merged = remote.tree(&second_tree_sha).expect("stored second tree");
    assert_eq!(merged.len(), 4, "{merged:?}");
    for path in [
        "README.md",
        "src/keep.txt",
        "src/first.txt",
        "src/second.txt",
    ] {
        assert!(
            merged.contains_key(path),
            "merged tree keeps {path}: {merged:?}"
        );
    }

    db.finish().await;
}

/// @verify=CC-U18-07
#[tokio::test]
async fn commit_tree_sha_uses_the_stored_git_blob_sha1() {
    let db = TestDb::new().await;
    let pool = db.pool.clone();
    let workspace_id = seed_workspace(&pool, TENANT, &[("a.txt", "hello\n")]).await;
    let state = state_for(&pool);
    // A deliberately wrong 40-hex git blob sha on the stored blob. If tree metadata recomputed
    // the sha from the bytes, the commit would carry the canonical tree; if it honours the
    // stored value, the commit object carries a tree built from this sha.
    let stored_blob = "1".repeat(40);
    let updated = sqlx::query(
        "UPDATE workspace_blobs SET git_sha1 = $3 \
         WHERE tenant_id = $1 AND sha256 = ( \
           SELECT sha256 FROM workspace_files \
           WHERE tenant_id = $1 AND workspace_id = $2::uuid AND path = 'a.txt')",
    )
    .bind(TENANT)
    .bind(&workspace_id)
    .bind(&stored_blob)
    .execute(&pool)
    .await
    .expect("set stored git_sha1");
    assert_eq!(updated.rows_affected(), 1);

    let commit_id = commit_branch(&state, &workspace_id, "main", "proof", 1).await;

    let (message, author, committer, created_at_epoch, parents): (
        String,
        Option<String>,
        Option<String>,
        i64,
        Value,
    ) = sqlx::query_as(
        "SELECT message, author, committer, \
                floor(extract(epoch from created_at))::bigint, parents \
         FROM workspace_git_commits \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND commit_id = $3",
    )
    .bind(TENANT)
    .bind(&workspace_id)
    .bind(&commit_id)
    .fetch_one(&pool)
    .await
    .expect("commit row");
    let parents: Vec<String> = serde_json::from_value(parents).expect("parents");
    let stored_tree = git_fake::tree_sha(&[("a.txt".to_owned(), "100644".to_owned(), stored_blob)]);
    let canonical_tree = git_fake::tree_sha(&[(
        "a.txt".to_owned(),
        "100644".to_owned(),
        git_fake::blob_sha(b"hello\n"),
    )]);
    assert_ne!(stored_tree, canonical_tree);
    let built_from_stored = coding::dev_container::git_checkout::build_commit(
        &stored_tree,
        &parents,
        &message,
        author.as_deref(),
        committer.as_deref(),
        created_at_epoch,
    )
    .expect("build commit from stored tree")
    .sha;
    let built_from_canonical = coding::dev_container::git_checkout::build_commit(
        &canonical_tree,
        &parents,
        &message,
        author.as_deref(),
        committer.as_deref(),
        created_at_epoch,
    )
    .expect("build commit from canonical tree")
    .sha;
    assert_eq!(
        commit_id, built_from_stored,
        "the commit must use the stored git_sha1, not re-hash the blob"
    );
    assert_ne!(commit_id, built_from_canonical);

    db.finish().await;
}
