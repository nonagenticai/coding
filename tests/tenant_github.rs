//! Per-tenant GitHub App configuration, tenant-scoped allowlists, private-repo flows, fail-closed
//! refusals and tenant isolation/audit (U14, `@verify=CC-U14-01..04`).
//!
//! `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip. Each test gets its own
//! schema in the shared Postgres, and a local stub GitHub API stands in for github.com so no
//! token ever leaves the process.

#![allow(clippy::too_many_lines, clippy::similar_names)] // reason: end-to-end scenario flows read as linear journeys.

use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use tower::ServiceExt;

use coding::domain::JobKind;
use coding::github_app::GitHubApp;
use coding::workspace::{Tree, TreeFile};
use coding::workspace_store::{self, NewWorkspaceBase};
use coding::{AppState, app, db, store};

#[path = "support/git_fake.rs"]
mod git_fake;

const TENANT_A: &str = "tenant-a";
const TENANT_B: &str = "tenant-b";
const FETCHED_COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const INSTALLATION_ID: &str = "131797507";
const SESSION_ID: &str = "22222222-2222-4222-8222-222222222222";

// ─────────────────────────────────────────────────────────────────────────────
// A private schema in the shared test database
// ─────────────────────────────────────────────────────────────────────────────

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL").expect(
            "TEST_DATABASE_URL must point at a real Postgres: tenant GitHub tests never skip",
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
        let schema = format!("tenant_github_{}_{nanos}_{seq}", std::process::id());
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

// ─────────────────────────────────────────────────────────────────────────────
// HTTP and state helpers
// ─────────────────────────────────────────────────────────────────────────────

fn state_with_app(pool: &PgPool, github_app: Option<Arc<GitHubApp>>, key_root: &Path) -> AppState {
    AppState {
        pool: pool.clone(),
        default_tenant: None,
        source_repos: Vec::new(),
        output_repos: Vec::new(),
        github_app,
        create_orgs: Vec::new(),
        github_admin_repos: Vec::new(),
        mcp_http: None,
        github_key_root: Some(key_root.to_path_buf()),
    }
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    serde_json::from_slice(&bytes).expect("json body")
}

async fn post_json(state: &AppState, tenant: Option<&str>, path: &str, body: Value) -> Response {
    let mut request = Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("request");
    if let Some(tenant) = tenant {
        request
            .headers_mut()
            .insert("x-tenant-id", tenant.parse().expect("valid header"));
    }
    app(state.clone()).oneshot(request).await.expect("response")
}

/// A private directory standing in for `CODING_GITHUB_TENANT_KEY_ROOT`, removed on drop.
struct TestKeyRoot(PathBuf);

impl TestKeyRoot {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("coding-u14-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create key root");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestKeyRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Generate a fresh RSA-2048 key in PKCS#8 PEM form under `<root>/<tenant>/<file>`, so the tenant
/// configuration can reference a resolvable key without committing key material. Returns the
/// tenant-relative reference the API expects.
fn write_test_key(root: &Path, tenant: &str, file: &str) -> String {
    let key = aws_lc_rs::signature::RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048)
        .expect("generate an RSA test key");
    let der: Pkcs8V1Der<'static> = key.as_der().expect("pkcs8 der");
    let bytes: &[u8] = AsRef::<[u8]>::as_ref(&*der);
    let body = coding::workspace::base64_encode(bytes);
    let marker = "PRIVATE KEY";
    let pem = format!("-----BEGIN {marker}-----\n{body}\n-----END {marker}-----\n");
    let path = root.join(tenant).join(file);
    std::fs::create_dir_all(path.parent().expect("key parent")).expect("create tenant key dir");
    std::fs::write(&path, pem).expect("write test key");
    file.to_owned()
}

async fn save_tenant_config(
    state: &AppState,
    tenant: &str,
    key_path: &str,
    config_state: &str,
    source_repos: &[&str],
    output_repos: &[&str],
) -> Value {
    let source: Vec<&str> = source_repos.to_vec();
    let output: Vec<&str> = output_repos.to_vec();
    let resp = post_json(
        state,
        Some(tenant),
        "/api/github/config/save",
        json!({
            "app_id": "2333879",
            "installation_id": INSTALLATION_ID,
            "private_key_ref": key_path,
            "state": config_state,
            "source_repos": source,
            "output_repos": output,
            "admin_repos": Vec::<&str>::new(),
            "create_orgs": vec!["tenant-a"],
        }),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "save config: {body}");
    body
}

// ─────────────────────────────────────────────────────────────────────────────
// Stub GitHub API
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Default)]
struct GhStub {
    inner: Arc<Mutex<GhInner>>,
}

#[derive(Default)]
struct GhInner {
    /// Installation ids passed to `POST /app/installations/{id}/access_tokens`, in order.
    mints: Vec<String>,
    /// Every request: `(method, path, authorization header)`.
    requests: Vec<(String, String, Option<String>)>,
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

fn repo_tarball() -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    let mut bytes = Vec::new();
    {
        let encoder = GzEncoder::new(&mut bytes, Compression::default());
        let mut builder = tar::Builder::new(encoder);
        let root = format!("private-{FETCHED_COMMIT}");
        add_tar_file(
            &mut builder,
            &format!("{root}/src/lib.rs"),
            b"pub fn one() -> u32 { 1 }\npub fn two() -> u32 { 2 }\n",
        );
        add_tar_file(&mut builder, &format!("{root}/README.md"), b"# private\n");
        builder.finish().expect("finish tar");
    }
    bytes
}

async fn gh_handler(State(stub): State<GhStub>, request: Request) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let auth = request
        .headers()
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let body_value = match request.into_body().collect().await {
        Ok(collected) => serde_json::from_slice::<Value>(&collected.to_bytes()).ok(),
        Err(_) => None,
    };
    stub.inner
        .lock()
        .expect("stub lock")
        .requests
        .push((method.to_string(), path.clone(), auth));
    if method == Method::POST
        && path.starts_with("/app/installations/")
        && path.ends_with("/access_tokens")
    {
        let id = path.split('/').nth(3).unwrap_or("0").to_owned();
        stub.inner.lock().expect("stub lock").mints.push(id);
        return Json(json!({"token": "ghs_tenant_installation"})).into_response();
    }
    if method == Method::GET && path == "/repos/tenant-a/private/commits/main" {
        return Json(json!({"sha": FETCHED_COMMIT})).into_response();
    }
    if method == Method::GET && path.starts_with("/repos/tenant-a/private/tarball/") {
        return (
            StatusCode::OK,
            [("content-type", "application/gzip")],
            repo_tarball(),
        )
            .into_response();
    }
    if method == Method::GET && path == "/repos/tenant-a/private" {
        return Json(json!({"private": true, "default_branch": "main"})).into_response();
    }
    if method == Method::GET && path == "/repos/tenant-a/private/git/ref/heads/feature/u14" {
        return (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"}))).into_response();
    }
    if method == Method::GET
        && path == format!("/repos/tenant-a/private/git/commits/{FETCHED_COMMIT}")
    {
        return Json(json!({"tree": {"sha": "treebase"}})).into_response();
    }
    if method == Method::GET && path == "/repos/tenant-a/private/git/trees/treebase" {
        return Json(json!({
            "truncated": false,
            "tree": [{"path": "old.txt", "mode": "100644", "type": "blob", "sha": "oldblob"}]
        }))
        .into_response();
    }
    if method == Method::POST && path == "/repos/tenant-a/private/git/blobs" {
        let content = body_value
            .as_ref()
            .and_then(|body| body["content"].as_str())
            .unwrap_or_default();
        let cleaned: String = content.chars().filter(|ch| !ch.is_whitespace()).collect();
        let data = coding::workspace::base64_decode(&cleaned).unwrap_or_default();
        return Json(json!({"sha": git_fake::blob_sha(&data)})).into_response();
    }
    if method == Method::POST && path == "/repos/tenant-a/private/git/trees" {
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
    if method == Method::POST && path == "/repos/tenant-a/private/git/commits" {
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
    if method == Method::POST && path == "/repos/tenant-a/private/git/refs" {
        return Json(json!({"ref": "refs/heads/feature/u14"})).into_response();
    }
    if method == Method::POST && path == "/repos/tenant-a/private/pulls" {
        return (
            StatusCode::CREATED,
            Json(json!({
                "number": 7,
                "state": "open",
                "title": "U14 private repo",
                "html_url": "https://github.com/tenant-a/private/pull/7",
                "head": {"ref": "feature/u14"},
                "base": {"ref": "main"}
            })),
        )
            .into_response();
    }
    (
        StatusCode::NOT_FOUND,
        Json(json!({"message": "unexpected stub path"})),
    )
        .into_response()
}

async fn serve_gh_stub(stub: GhStub) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub");
    let address = listener.local_addr().expect("stub address");
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            Router::new().fallback(gh_handler).with_state(stub),
        )
        .await;
    });
    format!("http://{address}")
}

// ─────────────────────────────────────────────────────────────────────────────
// @verify=CC-U14-01 — tenant App configuration and allowlists without secrets
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn tenant_app_config_round_trip_without_secret() {
    let db = TestDb::new().await;
    let key_root = TestKeyRoot::new("roundtrip");
    let state = state_with_app(&db.pool, None, key_root.path());
    let key_path = write_test_key(key_root.path(), TENANT_A, "private-key.pem");
    let bad_key = write_test_key(key_root.path(), "tenant-bad", "private-key.pem");
    let key_body = std::fs::read_to_string(key_root.path().join(TENANT_A).join(&key_path))
        .expect("read generated key");
    let leak_probe: String = key_body
        .lines()
        .nth(1)
        .expect("key body line")
        .chars()
        .take(48)
        .collect();

    let saved = save_tenant_config(
        &state,
        TENANT_A,
        &key_path,
        "active",
        &["tenant-a/*", "tenant-a/private"],
        &["tenant-a/private"],
    )
    .await;
    assert_eq!(saved["tenant_id"], TENANT_A);
    assert_eq!(saved["app_id"], "2333879");
    assert_eq!(saved["installation_id"], INSTALLATION_ID);
    assert_eq!(saved["private_key_ref"], key_path.as_str());
    assert_eq!(saved["state"], "active");
    assert_eq!(
        saved["source_repos"],
        json!(["tenant-a/*", "tenant-a/private"])
    );
    assert_eq!(saved["output_repos"], json!(["tenant-a/private"]));
    assert_eq!(saved["admin_repos"], json!([]));
    assert_eq!(saved["create_orgs"], json!(["tenant-a"]));
    let saved_text = saved.to_string();
    assert!(!saved_text.contains(&leak_probe));
    assert!(!saved_text.contains("BEGIN"));

    // Read back through the API for the owning tenant: identical, still without key material.
    let resp = post_json(&state, Some(TENANT_A), "/api/github/config/get", json!({})).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let fetched = body_json(resp).await;
    assert_eq!(fetched, saved);
    assert!(!fetched.to_string().contains(&leak_probe));

    // Another tenant cannot read tenant A's configuration.
    let other = post_json(&state, Some(TENANT_B), "/api/github/config/get", json!({})).await;
    assert_eq!(other.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        body_json(other).await["error"]["code"],
        "github_app_config_not_found"
    );

    // Invalid configurations are refused before anything is stored.
    for (field, value) in [
        ("app_id", json!("not-numeric")),
        ("installation_id", json!("12x")),
        ("state", json!("enabled")),
        ("private_key_ref", json!("/definitely/missing/key.pem")),
        ("source_repos", json!(["not a repo"])),
    ] {
        let mut body = json!({
            "app_id": "2333879",
            "installation_id": INSTALLATION_ID,
            "private_key_ref": bad_key,
            "state": "active",
            "source_repos": ["tenant-a/private"],
            "output_repos": ["tenant-a/private"],
            "admin_repos": [],
            "create_orgs": ["tenant-a"],
        });
        if let Some(object) = body.as_object_mut() {
            object.insert(field.to_owned(), value);
        }
        let resp = post_json(&state, Some("tenant-bad"), "/api/github/config/save", body).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{field}");
        assert_eq!(
            body_json(resp).await["error"]["code"],
            "github_app_config_invalid",
            "{field}"
        );
    }
    let still_missing = post_json(
        &state,
        Some("tenant-bad"),
        "/api/github/config/get",
        json!({}),
    )
    .await;
    assert_eq!(still_missing.status(), StatusCode::NOT_FOUND);

    // Key material is never stored: the row holds only the reference.
    let stored_ref: (String,) =
        sqlx::query_as("SELECT private_key_ref FROM tenant_github_apps WHERE tenant_id = $1")
            .bind(TENANT_A)
            .fetch_one(&db.pool)
            .await
            .expect("stored reference");
    assert_eq!(stored_ref.0, key_path);
    let leaked: (i64,) = sqlx::query_as(
        "SELECT count(*)::bigint FROM tenant_github_apps \
         WHERE private_key_ref LIKE '%BEGIN%' OR private_key_ref LIKE '%PRIVATE KEY%'",
    )
    .fetch_one(&db.pool)
    .await
    .expect("leak count");
    assert_eq!(leaked.0, 0);

    db.finish().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// @verify=CC-U14-02 — a tenant's private repository works through import, push and PR
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn tenant_app_imports_private_repo() {
    let db = TestDb::new().await;
    let stub = GhStub::default();
    let api = serve_gh_stub(stub.clone()).await;
    let legacy = Arc::new(GitHubApp::with_signer("1111", "2222", &api, |_| {
        Ok(vec![1u8; 256])
    }));
    let key_root = TestKeyRoot::new("private-repo");
    let state = state_with_app(&db.pool, Some(legacy), key_root.path());
    let key_path = write_test_key(key_root.path(), TENANT_A, "private-key.pem");
    save_tenant_config(
        &state,
        TENANT_A,
        &key_path,
        "active",
        &["tenant-a/private"],
        &["tenant-a/private"],
    )
    .await;
    let token = "ghs_tenant_installation";

    // Import the private repository into a workspace with tenant A's App.
    let resp = post_json(
        &state,
        Some(TENANT_A),
        "/api/workspaces",
        json!({"from": {"kind": "git", "repo": "tenant-a/private", "ref": "main"}}),
    )
    .await;
    let status = resp.status();
    let created = body_json(resp).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["base_repo"], "tenant-a/private");
    assert_eq!(created["base_commit"], FETCHED_COMMIT);
    assert!(!created.to_string().contains(token), "{created}");
    let workspace_id = created["id"].as_str().expect("workspace id").to_owned();
    let revision = created["revision"].as_i64().expect("revision");

    // Commit a branch head to push.
    let resp = post_json(
        &state,
        Some(TENANT_A),
        "/api/git/commit",
        json!({
            "workspace_id": workspace_id,
            "message": "u14 tenant branch",
            "expected_revision": revision
        }),
    )
    .await;
    let status = resp.status();
    let committed = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    assert!(!committed.to_string().contains(token), "{committed}");

    // Push the branch to the allowlisted output repository with tenant A's App.
    let resp = post_json(
        &state,
        Some(TENANT_A),
        "/api/git/push",
        json!({
            "workspace_id": workspace_id,
            "repo": "tenant-a/private",
            "remote_branch": "feature/u14",
            "base": "main"
        }),
    )
    .await;
    let status = resp.status();
    let pushed = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{pushed}");
    assert_eq!(pushed["commit"], committed["commit"]["commit_id"]);
    assert!(!pushed.to_string().contains(token), "{pushed}");

    // Open a pull request through the gateway.
    let resp = post_json(
        &state,
        Some(TENANT_A),
        "/api/github",
        json!({
            "op": "pulls_create",
            "repo": "tenant-a/private",
            "title": "U14 private repo",
            "head": "feature/u14",
            "base": "main"
        }),
    )
    .await;
    let status = resp.status();
    let pr = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{pr}");
    assert_eq!(pr["number"], 7);
    assert!(!pr.to_string().contains(token), "{pr}");

    // The installation token was minted service-side exactly once (cached across the three
    // flows), every GitHub API call carried it in the Authorization header, and it never
    // appears in a response or the audit rows. None of these flows creates a Pod.
    let expected_auth = format!("Bearer {token}");
    {
        let inner = stub.inner.lock().expect("stub lock");
        assert_eq!(inner.mints, vec![INSTALLATION_ID.to_owned()]);
        let api_requests: Vec<&(String, String, Option<String>)> = inner
            .requests
            .iter()
            .filter(|(_, path, _)| !path.starts_with("/app/installations/"))
            .collect();
        assert!(!api_requests.is_empty(), "API calls were made");
        for (method, path, auth) in api_requests {
            assert_eq!(
                auth.as_deref(),
                Some(expected_auth.as_str()),
                "{method} {path} must carry the tenant installation token"
            );
        }
    }
    let audit_leaks: (i64,) = sqlx::query_as(
        "SELECT count(*)::bigint FROM github_access_audit \
         WHERE op LIKE '%ghs_%' OR repo LIKE '%ghs_%' OR code LIKE '%ghs_%'",
    )
    .fetch_one(&db.pool)
    .await
    .expect("audit leak count");
    assert_eq!(audit_leaks.0, 0);

    db.finish().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// @verify=CC-U14-03 — missing installation or unallowlisted repository fails closed
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn missing_installation_and_unallowlisted_fail_closed() {
    let db = TestDb::new().await;
    let stub = GhStub::default();
    let api = serve_gh_stub(stub.clone()).await;
    let legacy = Arc::new(GitHubApp::with_signer("1111", "2222", &api, |_| {
        Ok(vec![1u8; 256])
    }));
    let key_root = TestKeyRoot::new("fail-closed");
    let state = state_with_app(&db.pool, Some(legacy), key_root.path());
    let key_path = write_test_key(key_root.path(), TENANT_A, "private-key.pem");
    save_tenant_config(
        &state,
        TENANT_A,
        &key_path,
        "active",
        &["tenant-a/private"],
        &["tenant-a/private"],
    )
    .await;

    // Tenant B has no App installation: importing tenant A's private repository is refused with
    // a typed 403 before any GitHub call, never falling back to tenant A's or the legacy App.
    let resp = post_json(
        &state,
        Some(TENANT_B),
        "/api/workspaces",
        json!({"from": {"kind": "git", "repo": "tenant-a/private", "ref": "main"}}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "github_app_not_installed", "{body}");

    // Tenant A importing a repository outside its allowlist is refused with a typed 403 before
    // any GitHub call.
    let resp = post_json(
        &state,
        Some(TENANT_A),
        "/api/workspaces",
        json!({"from": {"kind": "git", "repo": "tenant-a/unlisted", "ref": "main"}}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "source_repo_not_allowed", "{body}");

    // A disabled installation fails closed as well, even when the allowlist permits the repo.
    let disabled_key = write_test_key(key_root.path(), "tenant-c", "private-key.pem");
    save_tenant_config(
        &state,
        "tenant-c",
        &disabled_key,
        "disabled",
        &["tenant-a/private"],
        &["tenant-a/private"],
    )
    .await;
    let resp = post_json(
        &state,
        Some("tenant-c"),
        "/api/workspaces",
        json!({"from": {"kind": "git", "repo": "tenant-a/private", "ref": "main"}}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "github_app_not_installed", "{body}");

    // No token was minted and no GitHub request was made for any refusal.
    {
        let inner = stub.inner.lock().expect("stub lock");
        assert!(inner.mints.is_empty(), "minted: {:?}", inner.mints);
        assert!(inner.requests.is_empty(), "requests: {:?}", inner.requests);
    }

    // The refusals are audited with the tenant, operation and repository.
    let audited: (i64,) = sqlx::query_as(
        "SELECT count(*)::bigint FROM github_access_audit \
         WHERE outcome = 'denied' AND tenant_id IN ($1, $2, $3)",
    )
    .bind(TENANT_A)
    .bind(TENANT_B)
    .bind("tenant-c")
    .fetch_one(&db.pool)
    .await
    .expect("audit count");
    assert!(
        audited.0 >= 3,
        "expected audited refusals, got {}",
        audited.0
    );

    db.finish().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// @verify=CC-U14-04 — tenant isolation and audit
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn tenant_isolation_and_audit() {
    let db = TestDb::new().await;
    let key_root = TestKeyRoot::new("isolation");
    let state = state_with_app(&db.pool, None, key_root.path());
    let key_path = write_test_key(key_root.path(), TENANT_A, "private-key.pem");
    save_tenant_config(
        &state,
        TENANT_A,
        &key_path,
        "active",
        &["tenant-a/private"],
        &["tenant-a/private"],
    )
    .await;

    // Tenant A owns an imported repository, a dev environment (the workspace session resource
    // on this baseline) and a running job.
    let mut tree = Tree::new();
    tree.insert(
        "src/lib.rs".to_owned(),
        TreeFile::regular(b"pub fn a() {}\n".to_vec(), false),
    );
    let workspace = workspace_store::create(
        &db.pool,
        TENANT_A,
        Some("private-repo"),
        NewWorkspaceBase {
            kind: "git",
            repo: Some("tenant-a/private"),
            git_ref: Some("main"),
            commit: Some(FETCHED_COMMIT),
        },
        &tree,
    )
    .await
    .expect("create tenant A workspace");

    let job = store::create_job(
        &db.pool,
        TENANT_A,
        JobKind::Check,
        Some(workspace.id.as_str()),
        &json!({"source": {"kind": "workspace", "id": workspace.id}}),
        None,
        60,
        "u14-isolation-hash",
    )
    .await
    .expect("create tenant A job");
    sqlx::query(
        "UPDATE jobs SET status = 'running', started_at = now() WHERE id = $1::uuid AND tenant_id = $2",
    )
    .bind(&job.id)
    .bind(TENANT_A)
    .execute(&db.pool)
    .await
    .expect("mark job running");

    coding::routes::sessions::engine::store::create_opening(
        &db.pool,
        SESSION_ID,
        TENANT_A,
        &workspace.id,
        workspace.revision,
        "pod-a",
        "coding-runs",
        900,
        None,
    )
    .await
    .expect("create tenant A dev environment session");
    sqlx::query(
        "UPDATE workspace_sessions SET status = 'open' WHERE id = $1::uuid AND tenant_id = $2",
    )
    .bind(SESSION_ID)
    .bind(TENANT_A)
    .execute(&db.pool)
    .await
    .expect("mark session open");

    // Tenant B asking for tenant A's ids gets 404 and learns nothing about the state.
    let resp = post_json(
        &state,
        Some(TENANT_B),
        "/api/workspaces/status",
        json!({"id": workspace.id}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "workspace_not_found");
    assert!(!body.to_string().contains("private-repo"));

    let resp = post_json(
        &state,
        Some(TENANT_B),
        "/api/jobs/status",
        json!({"id": job.id}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "not_found");
    assert!(body.get("kind").is_none());
    assert!(body.get("input").is_none());
    assert!(body.get("status").is_none());

    let resp = post_json(
        &state,
        Some(TENANT_B),
        "/api/sessions/status",
        json!({"id": SESSION_ID}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "session_not_found");
    assert!(!body.to_string().contains("tenant-a"));

    // The owning tenant still reads its own workspace and job (isolation, not blanket denial).
    let resp = post_json(
        &state,
        Some(TENANT_A),
        "/api/workspaces/status",
        json!({"id": workspace.id}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = post_json(
        &state,
        Some(TENANT_A),
        "/api/jobs/status",
        json!({"id": job.id}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Tenant B cannot reach tenant A's repository through the gateway: 403, audited.
    let resp = post_json(
        &state,
        Some(TENANT_B),
        "/api/github",
        json!({"op": "repos_get", "repo": "tenant-a/private"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "github_app_not_installed", "{body}");

    // The audit record names tenant B, the operation and the denied repository.
    let rows: Vec<(String, String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT tenant_id, op, repo, outcome, code FROM github_access_audit \
         WHERE tenant_id = $1 ORDER BY id",
    )
    .bind(TENANT_B)
    .fetch_all(&db.pool)
    .await
    .expect("audit rows");
    assert!(!rows.is_empty(), "a denial was audited");
    let (tenant_id, op, repo, outcome, code) = &rows[rows.len() - 1];
    assert_eq!(tenant_id.as_str(), TENANT_B);
    assert_eq!(op.as_str(), "repos_get");
    assert_eq!(repo.as_str(), "tenant-a/private");
    assert_eq!(outcome.as_str(), "denied");
    assert_eq!(code.as_deref(), Some("github_app_not_installed"));

    db.finish().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// CodeQL alert 21 — tenant key references are confined to the tenant's own directory
// ─────────────────────────────────────────────────────────────────────────────

async fn post_save_config(
    state: &AppState,
    tenant: &str,
    private_key_ref: &str,
) -> (StatusCode, Value) {
    let resp = post_json(
        state,
        Some(tenant),
        "/api/github/config/save",
        json!({
            "app_id": "2333879",
            "installation_id": INSTALLATION_ID,
            "private_key_ref": private_key_ref,
            "state": "active",
            "source_repos": ["tenant-a/private"],
            "output_repos": ["tenant-a/private"],
            "admin_repos": [],
            "create_orgs": ["tenant-a"],
        }),
    )
    .await;
    let status = resp.status();
    (status, body_json(resp).await)
}

#[tokio::test]
async fn tenant_key_reference_is_confined_to_the_tenant_key_directory() {
    let db = TestDb::new().await;
    let key_root = TestKeyRoot::new("confine");
    let state = state_with_app(&db.pool, None, key_root.path());
    let key_a = write_test_key(key_root.path(), TENANT_A, "private-key.pem");
    let key_b = write_test_key(key_root.path(), TENANT_B, "private-key.pem");
    let tenant_a_abs = key_root.path().join(TENANT_A).join(&key_a);
    let tenant_b_abs = key_root.path().join(TENANT_B).join(&key_b);

    // The owner reads its own relative reference.
    let (status, body) = post_save_config(&state, TENANT_A, &key_a).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["private_key_ref"], key_a.as_str());

    // Every attempt by tenant B to name a file outside its own directory is refused: traversal,
    // absolute paths (even to its own file), another tenant's key, foreign env variables, `file:`
    // traversal, missing files and a symlink escape. Nothing is stored for tenant B.
    let mut hostile: Vec<String> = vec![
        "../tenant-a/private-key.pem".to_owned(),
        tenant_a_abs.to_string_lossy().into_owned(),
        tenant_b_abs.to_string_lossy().into_owned(),
        "/etc/passwd".to_owned(),
        "file:../tenant-a/private-key.pem".to_owned(),
        "env:CODING_GITHUB_APP_PRIVATE_KEY_PATH".to_owned(),
        "env:CODING_TENANT_GITHUB_KEY_TENANT_DA".to_owned(),
        // Tenant A's real derived variable name: a foreign env name, not an unset one.
        "env:CODING_TENANT_GITHUB_KEY_74656E616E742D61".to_owned(),
        "missing.pem".to_owned(),
    ];
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            &tenant_a_abs,
            key_root.path().join(TENANT_B).join("escape.pem"),
        )
        .expect("symlink to tenant a key");
        hostile.push("escape.pem".to_owned());
    }
    for reference in &hostile {
        let (status, body) = post_save_config(&state, TENANT_B, reference).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "tenant B must not resolve {reference:?}: {body}"
        );
        assert_eq!(
            body["error"]["code"], "github_app_config_invalid",
            "{reference:?}: {body}"
        );
        if reference.starts_with("env:") {
            let message = body["error"]["message"].as_str().unwrap_or("");
            assert!(
                message.contains("is not permitted"),
                "{reference:?} must be refused as foreign, not as unset: {body}"
            );
        }
    }
    let missing = post_json(&state, Some(TENANT_B), "/api/github/config/get", json!({})).await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    // A relative reference with a `file:` prefix inside the tenant's own directory is accepted.
    let with_prefix = format!("file:{key_a}");
    let (status, body) = post_save_config(&state, TENANT_A, &with_prefix).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["private_key_ref"], with_prefix.as_str());

    db.finish().await;
}
