//! Workspace git metadata (status/commit/branch/diff/restore), PR validation and webhook storage
//! against a real Postgres.
//!
//! `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip. Each test gets its own
//! schema in the shared Postgres 19.

#![allow(clippy::too_many_lines)] // reason: end-to-end scenario tests read as linear flows.

use std::fmt::Write as _;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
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

#[path = "support/git_fake.rs"]
mod git_fake;
#[path = "support/tenant_seed.rs"]
mod tenant_seed;

const TENANT: &str = "git-workspace-test";
const OTHER_TENANT: &str = "git-workspace-other";
const WEBHOOK_SECRET: &str = "coding-webhook-secret";

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL").expect(
            "TEST_DATABASE_URL must point at a real Postgres 19: git workspace tests never skip",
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
        let schema = format!("wsgit_{}_{nanos}_{seq}", std::process::id());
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

async fn seed_workspace(pool: &PgPool, tenant: &str) -> String {
    let mut tree = Tree::new();
    tree.insert(
        "src/lib.rs".to_owned(),
        TreeFile::regular(b"pub fn one() -> u32 { 1 }\n".to_vec(), false),
    );
    let meta = workspace_store::create(
        pool,
        tenant,
        Some("git-test"),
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

#[tokio::test]
async fn workspace_git_status_commit_branch_diff_restore_flow() {
    let db = TestDb::new().await;
    let pool = db.pool.clone();
    let state = state_for(&pool);
    let workspace_id = seed_workspace(&pool, TENANT).await;

    // Initial status: main branch, revision 1, working tree matches base snapshot.
    let (status, body) = post_json_at(
        &state,
        TENANT,
        "/api/git/status",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "status: {body}");
    assert_eq!(body["current_branch"], "main");
    assert_eq!(body["dirty"], false);
    assert_eq!(body["head"], Value::Null);
    assert_eq!(body["revision"], 1);

    // Mutate the workspace through the existing apply route, then commit at expected_revision.
    let (status, applied) = post_json_at(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({
            "id": workspace_id,
            "expected_revision": 1,
            "ops": [
                {"op": "write", "path": "src/extra.rs", "text": "pub fn two() -> u32 { 2 }\n"}
            ]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "apply: {applied}");
    let revision = applied["revision"].as_i64().expect("revision");
    assert_eq!(revision, 2);

    let (status, diff) = post_json_at(
        &state,
        TENANT,
        "/api/git/diff",
        json!({"workspace_id": workspace_id, "mode": "working"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "diff: {diff}");
    assert_eq!(diff["summary"]["added"], json!(["src/extra.rs"]));

    // A stale expected_revision is refused with 409.
    let (status, conflict) = post_json_at(
        &state,
        TENANT,
        "/api/git/commit",
        json!({
            "workspace_id": workspace_id,
            "message": "add extra",
            "expected_revision": 1
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "conflict: {conflict}");
    assert_eq!(conflict["error"]["code"], "revision_conflict");

    // Commit maps to the current revision, advances main and clears dirtiness.
    let (status, committed) = post_json_at(
        &state,
        TENANT,
        "/api/git/commit",
        json!({
            "workspace_id": workspace_id,
            "message": "add extra",
            "author": "tester",
            "expected_revision": 2
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "commit: {committed}");
    let commit_id = committed["commit"]["commit_id"]
        .as_str()
        .expect("commit id")
        .to_owned();
    assert_eq!(commit_id.len(), 40);
    assert!(
        commit_id.bytes().all(|b| b.is_ascii_hexdigit()),
        "{commit_id}"
    );
    assert_eq!(committed["commit"]["revision"], 2);
    assert_eq!(committed["status"]["dirty"], false);
    assert_eq!(committed["status"]["branch"]["head_commit"], commit_id);
    assert_eq!(committed["status"]["branch"]["needs_push"], true);

    // Create and switch a branch from the local commit id, then switch back.
    let (status, created) = post_json_at(
        &state,
        TENANT,
        "/api/git/branch",
        json!({
            "workspace_id": workspace_id,
            "operation": "create",
            "name": "feature/x",
            "from": commit_id
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "branch create: {created}");
    assert_eq!(created["branch"]["name"], "feature/x");
    assert_eq!(created["branch"]["head_commit"], commit_id);

    let (status, switched) = post_json_at(
        &state,
        TENANT,
        "/api/git/branch",
        json!({
            "workspace_id": workspace_id,
            "operation": "switch",
            "name": "feature/x"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "switch: {switched}");
    assert_eq!(switched["current_branch"], "feature/x");

    let (status, listed) = post_json_at(
        &state,
        TENANT,
        "/api/git/branch",
        json!({"workspace_id": workspace_id, "operation": "list"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "list: {listed}");
    let names: Vec<&str> = listed["branches"]
        .as_array()
        .expect("branches")
        .iter()
        .filter_map(|branch| branch["name"].as_str())
        .collect();
    assert_eq!(names, vec!["feature/x", "main"]);

    // Restore revision 1 (without extra.rs) inside feature/x; the branch head stays at revision 2
    // and status becomes dirty.
    let (status, restored) = post_json_at(
        &state,
        TENANT,
        "/api/git/restore",
        json!({"workspace_id": workspace_id, "revision": 1, "expected_revision": 2}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "restore: {restored}");
    assert_eq!(restored["result"]["changed"], true);
    assert_eq!(restored["status"]["dirty"], true);
    assert!(
        restored["status"]["working_tree"]["removed"]
            .as_array()
            .is_some_and(|removed| removed.iter().any(|path| path == "src/extra.rs"))
    );

    // Tenancy: another tenant sees workspace_not_found on every git read and mutation.
    for (path, body) in [
        ("/api/git/status", json!({"workspace_id": workspace_id})),
        (
            "/api/git/commit",
            json!({"workspace_id": workspace_id, "message": "x"}),
        ),
        (
            "/api/git/branch",
            json!({"workspace_id": workspace_id, "operation": "list"}),
        ),
    ] {
        let (status, error) = post_json_at(&state, OTHER_TENANT, path, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {error}");
        assert_eq!(error["error"]["code"], "workspace_not_found");
    }

    // PR validation bundle over revision 1 and the working tree (which matches revision 1 now).
    let (status, bundle) = post_json_at(
        &state,
        TENANT,
        "/api/validation/pr",
        json!({"workspace_id": workspace_id, "base_revision": 1, "head_revision": 2}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "validation: {bundle}");
    assert_eq!(bundle["schema"], "coding.pr_validation/1");
    assert_eq!(bundle["semantic_review"]["performed"], false);
    assert_eq!(bundle["base_revision"], 1);
    assert_eq!(bundle["head_revision"], 2);
    assert!(bundle["ast_diff"].is_object());
    assert!(bundle["breaking_changes"].is_array());
    assert!(bundle["test_coverage"].is_object());
    assert!(bundle["documentation_sync"].is_object());
    assert!(bundle["analyzers"].is_object());
    assert!(
        bundle["changed_files"]["added"]
            .as_array()
            .is_some_and(|added| added.iter().any(|path| path == "src/extra.rs"))
    );
    assert!(bundle["digest"].as_str().is_some_and(|d| d.len() == 64));

    db.finish().await;
}

#[tokio::test]
async fn pr_validation_flags_breaking_changes_and_logic_risk() {
    let db = TestDb::new().await;
    let pool = db.pool.clone();
    let state = state_for(&pool);
    let workspace_id = seed_workspace(&pool, TENANT).await;

    let base_source = "pub fn check(user: &User) -> bool {\n    authenticate(user);\n    user.age > 18 && user.active\n}\n";
    let (status, applied) = post_json_at(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({
            "id": workspace_id,
            "expected_revision": 1,
            "ops": [{"op": "write", "path": "src/lib.rs", "text": base_source}]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "apply base: {applied}");
    assert_eq!(applied["revision"], 2);

    let head_source = "pub fn check(user: &User) -> bool {\n    user.age > 18 || user.active\n}\n";
    let (status, applied) = post_json_at(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({
            "id": workspace_id,
            "expected_revision": 2,
            "ops": [{"op": "write", "path": "src/lib.rs", "text": head_source}]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "apply head: {applied}");
    assert_eq!(applied["revision"], 3);

    let (status, bundle) = post_json_at(
        &state,
        TENANT,
        "/api/validation/pr",
        json!({"workspace_id": workspace_id, "base_revision": 2, "head_revision": 3}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "validation: {bundle}");
    let rules: Vec<&str> = bundle["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter_map(|finding| finding["rule"].as_str())
        .collect();
    assert!(rules.contains(&"logic_operator_inversion"), "{rules:?}");
    assert!(rules.contains(&"security_control_removed"), "{rules:?}");
    assert_eq!(bundle["semantic_review"]["performed"], false);
    assert!(
        bundle["analyzers"]["security"]["method"]
            .as_str()
            .is_some_and(|method| method.contains("deterministic"))
    );

    db.finish().await;
}

#[tokio::test]
async fn git_commit_returns_the_revision_it_recorded() {
    let db = TestDb::new().await;
    let pool = db.pool.clone();
    let state = state_for(&pool);
    let workspace_id = seed_workspace(&pool, TENANT).await;
    let (status, applied) = post_json_at(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({
            "id": workspace_id,
            "expected_revision": 1,
            "ops": [
                {"op": "write", "path": "src/extra.rs", "text": "pub fn two() -> u32 { 2 }\n"}
            ]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "apply: {applied}");
    assert_eq!(applied["revision"], 2);

    // Pin the commit to revision 1 even though the workspace is at revision 2; the response must
    // report the recorded revision, not the current one.
    let (status, committed) = post_json_at(
        &state,
        TENANT,
        "/api/git/commit",
        json!({
            "workspace_id": workspace_id,
            "message": "pin base revision",
            "revision": 1
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "commit: {committed}");
    assert_eq!(committed["revision"], 1, "response: {committed}");
    assert_eq!(committed["commit"]["revision"], 1);
    assert_eq!(committed["status"]["dirty"], true);

    db.finish().await;
}

static WEBHOOK_ENV_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

#[tokio::test]
async fn webhook_signature_storage_is_idempotent_and_tenant_listed() {
    let db = TestDb::new().await;
    let pool = db.pool.clone();
    let state = state_for(&pool);

    let _guard = WEBHOOK_ENV_LOCK
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await;
    // SAFETY: single-threaded section guarded by WEBHOOK_ENV_LOCK in this test binary; no other
    // test in this binary reads the webhook secret concurrently.
    #[allow(unsafe_code)]
    unsafe {
        std::env::set_var("CODING_GITHUB_WEBHOOK_SECRET", WEBHOOK_SECRET);
    }

    let payload = br#"{"zen":"keep it logically awesome","action":"opened"}"#;
    let body = std::str::from_utf8(payload).expect("utf8");
    // openssl dgst -sha256 -hmac 'coding-webhook-secret' over the payload above.
    let signature = {
        let key =
            aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, WEBHOOK_SECRET.as_bytes());
        let tag = aws_lc_rs::hmac::sign(&key, payload);
        let mut hex = String::new();
        for byte in tag.as_ref() {
            write!(hex, "{byte:02x}").expect("write hex");
        }
        format!("sha256={hex}")
    };

    let send = |delivery: &'static str, signature: String| {
        let state = state.clone();
        async move {
            let resp = app(state)
                .oneshot(
                    Request::post("/api/webhooks/github")
                        .header("content-type", "application/json")
                        .header("x-tenant-id", TENANT)
                        .header("x-github-event", "push")
                        .header("x-github-delivery", delivery)
                        .header("x-hub-signature-256", signature)
                        .body(Body::from(body.to_owned()))
                        .expect("request"),
                )
                .await
                .expect("response");
            (resp.status(), body_json(resp).await)
        }
    };

    let (status, first) = send("delivery-1", signature.clone()).await;
    assert_eq!(status, StatusCode::ACCEPTED, "first: {first}");
    assert_eq!(first["duplicate"], false);
    assert_eq!(first["stored"], true);

    let (status, second) = send("delivery-1", signature.clone()).await;
    assert_eq!(status, StatusCode::OK, "duplicate: {second}");
    assert_eq!(second["duplicate"], true);
    assert_eq!(second["stored"], false);

    let (status, bad) = send("delivery-2", format!("sha256={}", "0".repeat(64))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "bad signature: {bad}");
    assert_eq!(bad["error"]["code"], "webhook_signature_invalid");

    let (status, listed) = post_json_at(
        &state,
        TENANT,
        "/api/webhooks/list",
        json!({"event": "push"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "list: {listed}");
    let events = listed["events"].as_array().expect("events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["delivery_id"], "delivery-1");
    assert_eq!(events[0]["action"], "opened");
    assert_eq!(events[0]["payload"]["zen"], "keep it logically awesome");

    let (status, other) = post_json_at(&state, OTHER_TENANT, "/api/webhooks/list", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(other["events"], json!([]), "events are tenant-scoped");

    db.finish().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// Fetch (source allowlist + App tarball) and explicit push (output allowlist)
// ─────────────────────────────────────────────────────────────────────────────

const FETCHED_COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const BASE_COMMIT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[derive(Clone)]
struct GitStub {
    requests: Arc<Mutex<Vec<String>>>,
}

fn add_tar_file<W: std::io::Write>(builder: &mut tar::Builder<W>, path: &str, data: &[u8]) {
    let mut header = tar::Header::new_gnu();
    header.set_size(u64::try_from(data.len()).expect("size"));
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, path, data)
        .expect("append tar entry");
}

const FETCHED_FILES: [(&str, &str); 2] = [
    (
        "src/lib.rs",
        "pub fn one() -> u32 { 1 }\npub fn fetched() -> u32 { 42 }\n",
    ),
    ("README.md", "# fetched\n"),
];

fn repo_tarball() -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    let mut bytes = Vec::new();
    {
        let encoder = GzEncoder::new(&mut bytes, Compression::default());
        let mut builder = tar::Builder::new(encoder);
        let root = format!("read-repo-{FETCHED_COMMIT}");
        for (path, text) in FETCHED_FILES {
            add_tar_file(&mut builder, &format!("{root}/{path}"), text.as_bytes());
        }
        builder.finish().expect("finish tar");
    }
    bytes
}

async fn git_stub_api(AxumState(stub): AxumState<GitStub>, request: Request<Body>) -> Response {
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
    if path.starts_with("/app/installations/") {
        return Json(json!({"token": "ghs_git_stub"})).into_response();
    }
    if method == Method::GET && path == "/repos/read/repo/commits/main" {
        return Json(json!({"sha": FETCHED_COMMIT})).into_response();
    }
    if method == Method::GET && path == format!("/repos/read/repo/tarball/{FETCHED_COMMIT}") {
        return (
            StatusCode::OK,
            [("content-type", "application/gzip")],
            repo_tarball(),
        )
            .into_response();
    }
    if method == Method::GET && path == format!("/repos/read/repo/git/commits/{FETCHED_COMMIT}") {
        let entries: Vec<(String, String, String)> = FETCHED_FILES
            .iter()
            .map(|(path, text)| {
                (
                    (*path).to_owned(),
                    "100644".to_owned(),
                    git_fake::blob_sha(text.as_bytes()),
                )
            })
            .collect();
        return Json(json!({"tree": {"sha": git_fake::tree_sha(&entries)}})).into_response();
    }
    if method == Method::GET && path == "/repos/write/repo" {
        return Json(json!({"private": false, "default_branch": "main"})).into_response();
    }
    if method == Method::GET && path == "/repos/write/repo/git/ref/heads/main" {
        return Json(json!({"object": {"sha": BASE_COMMIT}})).into_response();
    }
    if method == Method::GET && path == "/repos/write/repo/git/ref/heads/feature/x" {
        return (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"}))).into_response();
    }
    if method == Method::GET && path == format!("/repos/write/repo/git/commits/{BASE_COMMIT}") {
        return Json(json!({"tree": {"sha": "treebase"}})).into_response();
    }
    if method == Method::GET && path == "/repos/write/repo/git/trees/treebase" {
        return Json(json!({
            "truncated": false,
            "tree": [{"path": "old.txt", "mode": "100644", "type": "blob", "sha": "oldblob"}]
        }))
        .into_response();
    }
    if method == Method::POST && path == "/repos/write/repo/git/blobs" {
        let content = body_value
            .as_ref()
            .and_then(|body| body["content"].as_str())
            .unwrap_or_default();
        let cleaned: String = content.chars().filter(|ch| !ch.is_whitespace()).collect();
        let data = coding::workspace::base64_decode(&cleaned).unwrap_or_default();
        return Json(json!({"sha": git_fake::blob_sha(&data)})).into_response();
    }
    if method == Method::POST && path == "/repos/write/repo/git/trees" {
        let items = body_value
            .as_ref()
            .and_then(|body| body["tree"].as_array())
            .cloned()
            .unwrap_or_default();
        let entries: Vec<(String, String, String)> = items
            .iter()
            .filter_map(|item| {
                Some((
                    item["path"].as_str()?.to_owned(),
                    item["mode"].as_str().unwrap_or("100644").to_owned(),
                    item["sha"].as_str()?.to_owned(),
                ))
            })
            .collect();
        return Json(json!({"sha": git_fake::tree_sha(&entries)})).into_response();
    }
    if method == Method::POST && path == "/repos/write/repo/git/commits" {
        let Some(body) = body_value.as_ref() else {
            return (StatusCode::BAD_REQUEST, Json(json!({"message": "no body"}))).into_response();
        };
        let parents: Vec<String> = body["parents"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter_map(|value| value.as_str().map(str::to_owned))
            .collect();
        let author = &body["author"];
        let committer = &body["committer"];
        let sha = git_fake::commit_sha(
            body["message"].as_str().unwrap_or_default(),
            body["tree"].as_str().unwrap_or_default(),
            &parents,
            author["name"].as_str().unwrap_or("coding"),
            author["email"]
                .as_str()
                .unwrap_or("coding@nonagenticai.local"),
            author["date"].as_str().unwrap_or("1970-01-01T00:00:00Z"),
            committer["name"].as_str().unwrap_or("coding"),
            committer["email"]
                .as_str()
                .unwrap_or("coding@nonagenticai.local"),
            committer["date"].as_str().unwrap_or("1970-01-01T00:00:00Z"),
        );
        return Json(json!({"sha": sha})).into_response();
    }
    if method == Method::POST && path == "/repos/write/repo/git/refs" {
        return Json(json!({"ref": "refs/heads/feature/x"})).into_response();
    }
    (
        StatusCode::NOT_FOUND,
        Json(json!({"message": "unexpected stub path"})),
    )
        .into_response()
}

async fn serve_git_stub() -> (String, Arc<Mutex<Vec<String>>>) {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let router = Router::new().fallback(git_stub_api).with_state(GitStub {
        requests: Arc::clone(&requests),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind git stub");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{address}"), requests)
}

#[tokio::test]
async fn fetch_imports_allowlisted_tree_and_explicit_push_writes_to_output_repo() {
    let db = TestDb::new().await;
    let pool = db.pool.clone();
    let (api, requests) = serve_git_stub().await;
    let mut state = state_for(&pool);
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
    state.github_key_root = Some(root.path().to_path_buf());
    state.github_app = Some(Arc::new(GitHubApp::with_signer("1", "2", &api, |_| {
        Ok(vec![1u8; 256])
    })));
    let workspace_id = seed_workspace(&pool, TENANT).await;

    // Fetch imports the allowlisted ref and records remote base metadata on the branch.
    let (status, fetched) = post_json_at(
        &state,
        TENANT,
        "/api/git/fetch",
        json!({
            "workspace_id": workspace_id,
            "repo": "read/repo",
            "ref": "main",
            "branch": "feature/x",
            "switch": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "fetch: {fetched}");
    assert_eq!(fetched["fetched_commit"], FETCHED_COMMIT);
    assert_eq!(fetched["branch"], "feature/x");
    assert_eq!(fetched["switched"], true);
    assert!(fetched["imported"].as_u64().unwrap_or(0) >= 1);
    let revision = fetched["revision"].as_i64().expect("revision");
    assert_eq!(fetched["status"]["current_branch"], "feature/x");
    assert_eq!(fetched["status"]["dirty"], false);
    assert_eq!(fetched["status"]["base"]["repo"], "read/repo");
    assert_eq!(fetched["status"]["base"]["ref"], "main");
    assert_eq!(fetched["status"]["base"]["commit"], FETCHED_COMMIT);
    assert!(fetched["status"]["head"]["commit_id"].as_str().is_some());

    // Source allowlist refusal happens before any GitHub call for the repo.
    let before = requests.lock().expect("requests").len();
    let (status, refused) = post_json_at(
        &state,
        TENANT,
        "/api/git/fetch",
        json!({"workspace_id": workspace_id, "repo": "other/repo", "ref": "main"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "refusal: {refused}");
    assert_eq!(refused["error"]["code"], "source_repo_not_allowed");
    assert_eq!(requests.lock().expect("requests").len(), before);

    // Explicit push to the allowlisted public output repo creates the remote branch.
    let (status, pushed) = post_json_at(
        &state,
        TENANT,
        "/api/git/push",
        json!({
            "workspace_id": workspace_id,
            "branch": "feature/x",
            "repo": "write/repo",
            "remote_branch": "feature/x",
            "base": "main",
            "expected_revision": revision
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "push: {pushed}");
    // The branch head is the real upstream commit; the other repository does not hold it, so the
    // push recreates its tree there under a new id.
    assert_eq!(fetched["status"]["head"]["commit_id"], FETCHED_COMMIT);
    let pushed_head = pushed["commit"].as_str().expect("pushed head").to_owned();
    assert_ne!(pushed_head, FETCHED_COMMIT);
    assert_eq!(pushed["pushed_revision"], revision);
    assert_eq!(pushed["unchanged"], false);
    assert_eq!(pushed["branch_created"], true);
    assert!(pushed["files_written"].as_u64().unwrap_or(0) >= 1);
    assert!(pushed["files_deleted"].as_u64().unwrap_or(0) >= 1);
    let paths = requests.lock().expect("requests").clone();
    assert!(
        paths
            .iter()
            .any(|line| line == "POST /repos/write/repo/git/refs")
    );
    assert!(
        paths
            .iter()
            .any(|line| line == "POST /repos/write/repo/git/commits")
    );

    let (status, after) = post_json_at(
        &state,
        TENANT,
        "/api/git/status",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "status: {after}");
    assert_eq!(after["branch"]["pushed"], true);
    assert_eq!(after["branch"]["pushed_commit"], pushed_head.as_str());
    assert_eq!(after["branch"]["pushed_revision"], revision);
    assert_eq!(after["branch"]["needs_push"], false);

    // Protected branch and off-allowlist targets are refused.
    let (status, protected) = post_json_at(
        &state,
        TENANT,
        "/api/git/push",
        json!({
            "workspace_id": workspace_id,
            "branch": "feature/x",
            "repo": "write/repo",
            "remote_branch": "main"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "protected: {protected}");
    assert_eq!(protected["error"]["code"], "protected_branch");
    assert_eq!(protected["error"]["details"]["reason"], "protected_branch");
    let before = requests.lock().expect("requests").len();
    let (status, not_allowed) = post_json_at(
        &state,
        TENANT,
        "/api/git/push",
        json!({
            "workspace_id": workspace_id,
            "branch": "feature/x",
            "repo": "other/repo"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "allowlist: {not_allowed}");
    assert_eq!(not_allowed["error"]["code"], "output_repo_not_allowed");
    assert_eq!(requests.lock().expect("requests").len(), before);

    db.finish().await;
}
