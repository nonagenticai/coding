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

use coding::cache_sts::StsConfig;
use coding::domain::{JobInput, JobKind, Source};
use coding::github_app::GitHubApp;
use coding::sandbox::{CacheConfig, DEFAULT_SCCACHE_REGION};
use coding::store::{JobClaim, LeaseOwner};
use coding::workspace::{Tree, TreeFile};
use coding::workspace_store::{self, NewWorkspaceBase};
use coding::{AppState, app, db, store};

#[path = "support/git_fake.rs"]
mod git_fake;
mod support;

const TENANT_A: &str = "tenant-a";
const TENANT_B: &str = "tenant-b";
const FETCHED_COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const INSTALLATION_ID: &str = "131797507";
const SESSION_ID: &str = "22222222-2222-4222-8222-222222222222";
/// Serialises the tests that set `CODING_GITHUB_TENANT_KEY_ROOT` for `worker::execute_sandbox`.
static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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
        admitted_tenants: coding::tenant::AdmittedTenants::Unrestricted,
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
    /// Scripted token responses, indexed by mint number; the default token when exhausted.
    mint_bodies: Vec<Value>,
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

const REPO_FILES: [(&str, &str); 2] = [
    (
        "src/lib.rs",
        "pub fn one() -> u32 { 1 }\npub fn two() -> u32 { 2 }\n",
    ),
    ("README.md", "# private\n"),
];

/// The tree of the fetched commit, as the git API lists it.
fn repo_entries() -> Vec<(String, String, String)> {
    REPO_FILES
        .iter()
        .map(|(path, text)| {
            (
                (*path).to_owned(),
                "100644".to_owned(),
                git_fake::blob_sha(text.as_bytes()),
            )
        })
        .collect()
}

fn repo_tarball() -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    let mut bytes = Vec::new();
    {
        let encoder = GzEncoder::new(&mut bytes, Compression::default());
        let mut builder = tar::Builder::new(encoder);
        let root = format!("private-{FETCHED_COMMIT}");
        for (path, text) in REPO_FILES {
            add_tar_file(&mut builder, &format!("{root}/{path}"), text.as_bytes());
        }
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
        let body = {
            let mut inner = stub.inner.lock().expect("stub lock");
            let id = path.split('/').nth(3).unwrap_or("0").to_owned();
            inner.mints.push(id);
            let index = inner.mints.len().saturating_sub(1);
            inner
                .mint_bodies
                .get(index)
                .cloned()
                .unwrap_or_else(|| json!({"token": "ghs_tenant_installation"}))
        };
        return Json(body).into_response();
    }
    if method == Method::GET
        && (path == "/repos/tenant-a/private/commits/main"
            || path == "/repos/tenant-a/private/commits/feature")
    {
        return Json(json!({"sha": FETCHED_COMMIT})).into_response();
    }
    if method == Method::GET && path == "/repos/tenant-a/admin" {
        return Json(json!({"private": true, "default_branch": "main"})).into_response();
    }
    if method == Method::PUT && path == "/repos/tenant-a/admin/pulls/1/merge" {
        return Json(json!({
            "sha": FETCHED_COMMIT,
            "merged": true,
            "message": "Pull Request successfully merged"
        }))
        .into_response();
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
        return Json(json!({"tree": {"sha": git_fake::tree_sha(&repo_entries())}})).into_response();
    }
    if method == Method::GET
        && path
            == format!(
                "/repos/tenant-a/private/git/trees/{}",
                git_fake::tree_sha(&repo_entries())
            )
    {
        let tree: Vec<Value> = repo_entries()
            .iter()
            .map(
                |(path, mode, sha)| json!({"path": path, "mode": mode, "type": "blob", "sha": sha}),
            )
            .collect();
        return Json(json!({"truncated": false, "tree": tree})).into_response();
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
    let mut ready = created;
    for _ in 0..400 {
        if ready["state"] == "ready" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        let resp = post_json(
            &state,
            Some(TENANT_A),
            "/api/workspaces/status",
            json!({"id": workspace_id}),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        ready = body_json(resp).await;
    }
    assert_eq!(ready["state"], "ready", "{ready}");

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

// ─────────────────────────────────────────────────────────────────────────────
// U21 helpers — strict rows-only resolution (CC-U21-01..05)
// ─────────────────────────────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)] // reason: one flat test fixture row seed.
async fn seed_rows(
    pool: &PgPool,
    tenant: &str,
    app_id: &str,
    installation_id: &str,
    key_ref: &str,
    source: &[&str],
    output: &[&str],
    admin: Option<&[&str]>,
    create_orgs: &[&str],
) {
    sqlx::query(
        r"
        INSERT INTO tenant_github_apps
            (tenant_id, app_id, installation_id, private_key_ref, user_token_ref, state)
        VALUES ($1, $2, $3, $4, NULL, 'active')
        ON CONFLICT (tenant_id) DO UPDATE SET
            app_id = EXCLUDED.app_id,
            installation_id = EXCLUDED.installation_id,
            private_key_ref = EXCLUDED.private_key_ref,
            user_token_ref = NULL,
            state = 'active',
            updated_at = now()
        ",
    )
    .bind(tenant)
    .bind(app_id)
    .bind(installation_id)
    .bind(key_ref)
    .execute(pool)
    .await
    .expect("seed tenant app row");
    let source: Vec<String> = source.iter().map(|value| (*value).to_owned()).collect();
    let output: Vec<String> = output.iter().map(|value| (*value).to_owned()).collect();
    let admin: Option<Vec<String>> = admin.map(|entries| {
        entries
            .iter()
            .map(|value| (*value).to_owned())
            .collect::<Vec<_>>()
    });
    let create_orgs: Vec<String> = create_orgs
        .iter()
        .map(|value| (*value).to_owned())
        .collect();
    sqlx::query(
        r"
        INSERT INTO tenant_github_allowlists
            (tenant_id, source_repos, output_repos, admin_repos, create_orgs)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (tenant_id) DO UPDATE SET
            source_repos = EXCLUDED.source_repos,
            output_repos = EXCLUDED.output_repos,
            admin_repos = EXCLUDED.admin_repos,
            create_orgs = EXCLUDED.create_orgs,
            updated_at = now()
        ",
    )
    .bind(tenant)
    .bind(&source)
    .bind(&output)
    .bind(admin)
    .bind(&create_orgs)
    .execute(pool)
    .await
    .expect("seed tenant allowlist row");
}

struct TestKeyPair {
    pem: String,
    public_der: Vec<u8>,
}

fn generate_test_key() -> TestKeyPair {
    use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
    use aws_lc_rs::signature::KeyPair as _;
    let key = aws_lc_rs::signature::RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048)
        .expect("generate RSA key");
    let der: Pkcs8V1Der<'static> = key.as_der().expect("pkcs8 der");
    let body = coding::workspace::base64_encode(AsRef::<[u8]>::as_ref(&*der));
    let marker = "PRIVATE KEY";
    let pem = format!("-----BEGIN {marker}-----\n{body}\n-----END {marker}-----\n");
    let public_der = key.public_key().as_ref().to_vec();
    TestKeyPair { pem, public_der }
}

fn decode_b64url(segment: &str) -> Vec<u8> {
    let mut values = Vec::with_capacity(segment.len());
    for byte in segment.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            b'=' => continue,
            _ => panic!("invalid base64url"),
        };
        values.push(value);
    }
    let mut out = Vec::with_capacity(values.len() * 3 / 4);
    for chunk in values.chunks(4) {
        let mut n = 0u32;
        for (index, value) in chunk.iter().enumerate() {
            n |= u32::from(*value) << (18 - 6 * index);
        }
        let [_, high, middle, low] = n.to_be_bytes();
        out.push(high);
        if chunk.len() > 2 {
            out.push(middle);
        }
        if chunk.len() > 3 {
            out.push(low);
        }
    }
    out
}

fn jwt_verifies_with(jwt: &str, public_der: &[u8]) -> bool {
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let signature = decode_b64url(parts[2]);
    let key = aws_lc_rs::signature::UnparsedPublicKey::new(
        &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256,
        public_der,
    );
    key.verify(signing_input.as_bytes(), &signature).is_ok()
}

fn job_claim(id: &str, tenant: &str, kind: JobKind, input: Value) -> JobClaim {
    JobClaim {
        id: id.to_owned(),
        tenant_id: tenant.to_owned(),
        kind,
        workspace_id: None,
        input,
        timeout_seconds: 60,
        attempts: 1,
        shutdowns: 0,
        tier: coding::job_tier::JobTier::Heavy,
        escalated: false,
        lease_owner: LeaseOwner::new("test-worker/unit"),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// @verify=CC-U21-01 — a tenant without rows fails closed; default resolves from materialised rows
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn tenant_without_rows_fails_closed() {
    let db = TestDb::new().await;
    let stub = GhStub::default();
    let api = serve_gh_stub(stub.clone()).await;
    let legacy = Arc::new(GitHubApp::with_signer("1111", "2222", &api, |_| {
        Ok(vec![1u8; 256])
    }));
    let key_root = TestKeyRoot::new("u21-no-rows");
    let mut state = state_with_app(&db.pool, Some(legacy), key_root.path());
    state.source_repos = vec!["tenant-a/private".to_owned()];
    state.output_repos = vec!["tenant-a/private".to_owned()];
    state.create_orgs = vec!["tenant-a".to_owned()];

    // The bootstrap materialises the deployment env App + allowlists as the default tenant rows.
    let defaults = coding::tenant_github::bootstrap_defaults_for_state(&state);
    assert_eq!(
        coding::tenant_github::bootstrap_deployment_tenants(&db.pool, &defaults)
            .await
            .expect("bootstrap default tenant"),
        vec!["default".to_owned()]
    );
    assert!(
        coding::tenant_github::bootstrap_deployment_tenants(&db.pool, &defaults)
            .await
            .expect("idempotent bootstrap")
            .is_empty(),
        "a second bootstrap must not overwrite existing rows"
    );
    let row: (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT app_id, installation_id, private_key_ref, user_token_ref \
         FROM tenant_github_apps WHERE tenant_id = 'default'",
    )
    .fetch_one(&db.pool)
    .await
    .expect("default app row");
    assert_eq!(
        row,
        (
            Some("1111".to_owned()),
            Some("2222".to_owned()),
            Some("legacy:".to_owned()),
            None
        )
    );
    let lists: (Vec<String>, Vec<String>, Option<Vec<String>>, Vec<String>) = sqlx::query_as(
        "SELECT source_repos, output_repos, admin_repos, create_orgs \
         FROM tenant_github_allowlists WHERE tenant_id = 'default'",
    )
    .fetch_one(&db.pool)
    .await
    .expect("default allowlist row");
    assert!(lists.0.contains(&"tenant-a/private".to_owned()));
    assert!(lists.1.contains(&"tenant-a/private".to_owned()));
    assert!(lists.2.is_none(), "unset admin inherits output");
    assert!(lists.3.contains(&"tenant-a".to_owned()));

    // A tenant with NO rows never falls back to the configured legacy env App or allowlists.
    let resp = post_json(
        &state,
        Some("tenant-ghost"),
        "/api/github",
        json!({"op": "repos_get", "repo": "tenant-a/private"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "github_app_not_installed"
    );
    let resp = post_json(
        &state,
        Some("tenant-ghost"),
        "/api/jobs",
        json!({
            "kind": "repo_tree",
            "input": {"read": {"repo": "tenant-a/private", "ref": "main"}}
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "github_app_not_installed"
    );
    let resp = post_json(
        &state,
        Some("tenant-ghost"),
        "/api/workspaces",
        json!({"from": {"kind": "git", "repo": "tenant-a/private", "ref": "main"}}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "github_app_not_installed"
    );
    {
        let inner = stub.inner.lock().expect("stub lock");
        assert!(
            inner.requests.is_empty(),
            "no GitHub call: {:?}",
            inner.requests
        );
        assert!(inner.mints.is_empty(), "no token mint: {:?}", inner.mints);
    }

    // The default tenant resolves from its materialised rows and reaches GitHub.
    let resp = post_json(
        &state,
        Some("default"),
        "/api/github",
        json!({"op": "repos_get", "repo": "tenant-a/private"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK, "{}", body_json(resp).await);
    {
        let inner = stub.inner.lock().expect("stub lock");
        assert_eq!(inner.mints, vec!["2222".to_owned()]);
        assert!(inner.requests.iter().any(|(method, path, auth)| {
            method == "GET"
                && path == "/repos/tenant-a/private"
                && auth.as_deref() == Some("Bearer ghs_tenant_installation")
        }));
    }

    db.finish().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// @verify=CC-U26-01..04 — deployment env GitHub credential bootstrap for configured tenants
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn bootstrap_tenant_list_parses_and_defaults() {
    let default = vec!["default".to_owned()];
    assert_eq!(coding::tenant_github::parse_bootstrap_tenants(""), default);
    assert_eq!(
        coding::tenant_github::parse_bootstrap_tenants(" , "),
        default
    );
    assert_eq!(
        coding::tenant_github::parse_bootstrap_tenants(
            "default, conveyor 8ab28c8e-6fe6-49e4-905a-164c122e9640"
        ),
        vec![
            "default".to_owned(),
            "conveyor".to_owned(),
            "8ab28c8e-6fe6-49e4-905a-164c122e9640".to_owned(),
        ]
    );
    assert_eq!(
        coding::tenant_github::parse_bootstrap_tenants("bad/tenant,ok,ok"),
        vec!["ok".to_owned()]
    );
    assert_eq!(
        coding::tenant_github::parse_bootstrap_tenants("bad/tenant"),
        default
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: linear fixture + row assertions.
async fn bootstrap_materialises_configured_tenants() {
    let db = TestDb::new().await;
    let stub = GhStub::default();
    let api = serve_gh_stub(stub).await;
    let legacy = Arc::new(GitHubApp::with_signer("1111", "2222", &api, |_| {
        Ok(vec![1u8; 256])
    }));
    let key_root = TestKeyRoot::new("u26-multi");
    let mut state = state_with_app(&db.pool, Some(legacy), key_root.path());
    state.source_repos = vec!["tenant-a/private".to_owned()];
    state.output_repos = vec!["tenant-a/private".to_owned()];
    state.create_orgs = vec!["tenant-a".to_owned()];

    let defaults = coding::tenant_github::bootstrap_defaults_for_state(&state);
    let tenants = vec!["default".to_owned(), TENANT_A.to_owned()];
    assert_eq!(
        coding::tenant_github::bootstrap_tenants_for(&db.pool, &defaults, &tenants)
            .await
            .expect("bootstrap configured tenants"),
        tenants
    );
    for tenant in &tenants {
        let row: (
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        ) = sqlx::query_as(
            "SELECT app_id, installation_id, private_key_ref, user_token_ref \
             FROM tenant_github_apps WHERE tenant_id = $1",
        )
        .bind(tenant)
        .fetch_one(&db.pool)
        .await
        .expect("bootstrapped app row");
        assert_eq!(
            row,
            (
                Some("1111".to_owned()),
                Some("2222".to_owned()),
                Some("legacy:".to_owned()),
                None
            ),
            "tenant {tenant}"
        );
        let lists: (Vec<String>, Vec<String>, Option<Vec<String>>, Vec<String>) = sqlx::query_as(
            "SELECT source_repos, output_repos, admin_repos, create_orgs \
             FROM tenant_github_allowlists WHERE tenant_id = $1",
        )
        .bind(tenant)
        .fetch_one(&db.pool)
        .await
        .expect("bootstrapped allowlist row");
        assert!(lists.0.contains(&"tenant-a/private".to_owned()));
        assert!(lists.1.contains(&"tenant-a/private".to_owned()));
        assert!(lists.2.is_none(), "unset admin inherits output");
        assert!(lists.3.contains(&"tenant-a".to_owned()));
    }
    assert!(
        coding::tenant_github::bootstrap_tenants_for(&db.pool, &defaults, &tenants)
            .await
            .expect("repeat bootstrap")
            .is_empty(),
        "a second bootstrap inserts nothing"
    );

    db.finish().await;
}

#[tokio::test]
async fn bootstrapped_non_default_tenant_resolves_legacy_credential() {
    let db = TestDb::new().await;
    let stub = GhStub::default();
    let api = serve_gh_stub(stub.clone()).await;
    let legacy = Arc::new(GitHubApp::with_signer("1111", "2222", &api, |_| {
        Ok(vec![1u8; 256])
    }));
    let key_root = TestKeyRoot::new("u26-non-default");
    let mut state = state_with_app(&db.pool, Some(legacy), key_root.path());
    state.source_repos = vec!["tenant-a/private".to_owned()];
    state.output_repos = vec!["tenant-a/private".to_owned()];
    state.create_orgs = vec!["tenant-a".to_owned()];

    let defaults = coding::tenant_github::bootstrap_defaults_for_state(&state);
    assert_eq!(
        coding::tenant_github::bootstrap_tenants_for(&db.pool, &defaults, &[TENANT_A.to_owned()])
            .await
            .expect("bootstrap tenant-a"),
        vec![TENANT_A.to_owned()]
    );
    let default_rows: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM tenant_github_apps WHERE tenant_id = 'default') \
              + (SELECT count(*) FROM tenant_github_allowlists WHERE tenant_id = 'default')",
    )
    .fetch_one(&db.pool)
    .await
    .expect("default row count");
    assert_eq!(
        default_rows, 0,
        "only the configured tenant is bootstrapped"
    );

    let resp = post_json(
        &state,
        Some(TENANT_A),
        "/api/github",
        json!({"op": "repos_get", "repo": "tenant-a/private"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK, "{}", body_json(resp).await);
    {
        let inner = stub.inner.lock().expect("stub lock");
        assert_eq!(inner.mints, vec!["2222".to_owned()]);
        assert!(inner.requests.iter().any(|(method, path, auth)| {
            method == "GET"
                && path == "/repos/tenant-a/private"
                && auth.as_deref() == Some("Bearer ghs_tenant_installation")
        }));
    }

    // The bootstrapped tenant still obeys its allowlist.
    let before = stub.inner.lock().expect("stub lock").requests.len();
    let resp = post_json(
        &state,
        Some(TENANT_A),
        "/api/github",
        json!({"op": "repos_get", "repo": "tenant-b/private"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "github_permission_denied");
    assert_eq!(
        stub.inner.lock().expect("stub lock").requests.len(),
        before,
        "no GitHub call for an unallowlisted repository"
    );

    db.finish().await;
}

#[tokio::test]
async fn unlisted_tenant_fails_closed_and_api_refuses_legacy() {
    let db = TestDb::new().await;
    let stub = GhStub::default();
    let api = serve_gh_stub(stub.clone()).await;
    let legacy = Arc::new(GitHubApp::with_signer("1111", "2222", &api, |_| {
        Ok(vec![1u8; 256])
    }));
    let key_root = TestKeyRoot::new("u26-unlisted");
    let mut state = state_with_app(&db.pool, Some(legacy), key_root.path());
    state.source_repos = vec!["tenant-a/private".to_owned()];
    state.output_repos = vec!["tenant-a/private".to_owned()];
    let defaults = coding::tenant_github::bootstrap_defaults_for_state(&state);
    assert_eq!(
        coding::tenant_github::bootstrap_tenants_for(&db.pool, &defaults, &[TENANT_A.to_owned()])
            .await
            .expect("bootstrap tenant-a"),
        vec![TENANT_A.to_owned()]
    );

    let resp = post_json(
        &state,
        Some("tenant-ghost"),
        "/api/github",
        json!({"op": "repos_get", "repo": "tenant-a/private"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "github_app_not_installed"
    );
    {
        let inner = stub.inner.lock().expect("stub lock");
        assert!(
            inner.requests.is_empty(),
            "no GitHub call: {:?}",
            inner.requests
        );
        assert!(inner.mints.is_empty(), "no token mint: {:?}", inner.mints);
    }

    let resp = post_json(
        &state,
        Some("tenant-ghost"),
        "/api/github/config/save",
        json!({
            "app_id": "2333879",
            "installation_id": INSTALLATION_ID,
            "private_key_ref": "legacy:",
            "state": "active",
            "source_repos": ["tenant-a/private"],
            "output_repos": ["tenant-a/private"]
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "github_app_config_invalid"
    );
    let resp = post_json(
        &state,
        Some("tenant-ghost"),
        "/api/github/config/save",
        json!({"user_token_ref": "legacy:", "state": "active"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "github_app_config_invalid"
    );

    db.finish().await;
}

#[tokio::test]
async fn bootstrap_is_idempotent_and_keeps_saved_rows() {
    let db = TestDb::new().await;
    let stub = GhStub::default();
    let api = serve_gh_stub(stub).await;
    let legacy = Arc::new(GitHubApp::with_signer("1111", "2222", &api, |_| {
        Ok(vec![1u8; 256])
    }));
    let key_root = TestKeyRoot::new("u26-keep");
    let mut state = state_with_app(&db.pool, Some(legacy), key_root.path());
    state.source_repos = vec!["tenant-a/private".to_owned()];
    state.output_repos = vec!["tenant-a/private".to_owned()];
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

    let defaults = coding::tenant_github::bootstrap_defaults_for_state(&state);
    let tenants = vec!["default".to_owned(), TENANT_A.to_owned()];
    assert_eq!(
        coding::tenant_github::bootstrap_tenants_for(&db.pool, &defaults, &tenants)
            .await
            .expect("bootstrap around saved rows"),
        vec!["default".to_owned()],
        "a tenant with API-saved rows is never given a legacy row"
    );
    let row: (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT app_id, installation_id, private_key_ref, user_token_ref \
         FROM tenant_github_apps WHERE tenant_id = $1",
    )
    .bind(TENANT_A)
    .fetch_one(&db.pool)
    .await
    .expect("saved app row");
    assert_eq!(
        row,
        (
            Some("2333879".to_owned()),
            Some(INSTALLATION_ID.to_owned()),
            Some(key_path),
            None
        ),
        "API-saved row is preserved"
    );
    let default_ref: Option<String> = sqlx::query_scalar(
        "SELECT private_key_ref FROM tenant_github_apps WHERE tenant_id = 'default'",
    )
    .fetch_one(&db.pool)
    .await
    .expect("default row");
    assert_eq!(default_ref.as_deref(), Some("legacy:"));
    assert_eq!(
        coding::tenant_github::bootstrap_tenants_for(&db.pool, &defaults, &tenants)
            .await
            .expect("repeat bootstrap"),
        Vec::<String>::new(),
        "a repeat bootstrap inserts nothing"
    );

    db.finish().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// @verify=CC-U21-02 — every GitHub-touching path uses the one tenant resolver
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one linear inventory over every GitHub-touching path.
async fn all_paths_use_tenant_allowlist() {
    let db = TestDb::new().await;
    let stub = GhStub::default();
    let api = serve_gh_stub(stub.clone()).await;
    let legacy = Arc::new(GitHubApp::with_signer("1", "2", &api, |_| {
        Ok(vec![1u8; 256])
    }));
    let key_root = TestKeyRoot::new("u21-all-paths");
    let mut state = state_with_app(&db.pool, Some(legacy.clone()), key_root.path());
    let key_ref = write_test_key(key_root.path(), TENANT_A, "private-key.pem");
    seed_rows(
        &db.pool,
        TENANT_A,
        "1",
        "2",
        &key_ref,
        &["tenant-a/allowed"],
        &["tenant-a/allowed"],
        Some(&["tenant-a/allowed"]),
        &["tenant-a"],
    )
    .await;
    state.github_key_root = Some(key_root.path().to_path_buf());
    let denied_repo = "tenant-a/private";

    // 1. Gateway.
    let resp = post_json(
        &state,
        Some(TENANT_A),
        "/api/github",
        json!({"op": "repos_get", "repo": denied_repo}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "github_permission_denied"
    );

    // 2. Git push / fetch.
    let workspace_id = "00000000-0000-4000-8000-000000000001";
    let resp = post_json(
        &state,
        Some(TENANT_A),
        "/api/git/push",
        json!({"workspace_id": workspace_id, "repo": denied_repo, "branch": "feature/x"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "output_repo_not_allowed"
    );
    let resp = post_json(
        &state,
        Some(TENANT_A),
        "/api/git/fetch",
        json!({"workspace_id": workspace_id, "repo": denied_repo, "ref": "main", "branch": "x"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "source_repo_not_allowed"
    );

    // 3. Workspace import.
    let resp = post_json(
        &state,
        Some(TENANT_A),
        "/api/workspaces",
        json!({"from": {"kind": "git", "repo": denied_repo, "ref": "main"}}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "source_repo_not_allowed"
    );

    // 4. Job create across every GitHub-touching kind.
    let git_url = format!("https://github.com/{denied_repo}.git");
    for (kind, input) in [
        (
            "test",
            json!({"source": {"kind": "git", "url": git_url, "ref": "main"}}),
        ),
        (
            "repo_tree",
            json!({"read": {"repo": denied_repo, "ref": "main"}}),
        ),
        (
            "hunt",
            json!({"source": {"kind": "git", "url": git_url, "ref": "main"}, "hunt": {}}),
        ),
        (
            "closure_audit",
            json!({
                "source": {"kind": "git", "url": git_url, "ref": "main"},
                "closure_audit": {}
            }),
        ),
        (
            "graph",
            json!({"source": {"kind": "git", "url": git_url, "ref": "main"}}),
        ),
        (
            "ci_wait",
            json!({"ci_wait": {"repo": denied_repo, "pr": 1}}),
        ),
    ] {
        let resp = post_json(
            &state,
            Some(TENANT_A),
            "/api/jobs",
            json!({"kind": kind, "input": input}),
        )
        .await;
        let status = resp.status();
        let body = body_json(resp).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{kind}: {body}");
        assert_eq!(
            body["error"]["code"], "source_repo_not_allowed",
            "{kind}: {body}"
        );
    }
    // github_op's output allowlist refusal is checked through the output code specifically.
    let resp = post_json(
        &state,
        Some(TENANT_A),
        "/api/jobs",
        json!({
            "kind": "github_op",
            "input": {
                "source": {"kind": "workspace", "id": workspace_id},
                "output": {"repo": denied_repo, "title": "nope"}
            }
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "output_repo_not_allowed"
    );

    // 5. Testing job create.
    let resp = post_json(
        &state,
        Some(TENANT_A),
        "/api/testing/tests/run",
        json!({
            "kind": "test",
            "input": {"source": {"kind": "git", "url": git_url, "ref": "main"}},
            "timeout_seconds": 60
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "source_repo_not_allowed"
    );

    // 6. packages/runtime submit path uses the same resolver.
    let package_input = JobInput {
        source: Some(Source::Git {
            url: git_url.clone(),
            git_ref: "main".to_owned(),
            depth: 1,
            token: None,
        }),
        ..JobInput::default()
    };
    let package_error = coding::routes::packages::engine::runtime::submit_job(
        &state,
        TENANT_A,
        JobKind::Test,
        &package_input,
        60,
    )
    .await
    .expect_err("packages runtime refuses an unallowlisted repository");
    match package_error {
        coding::error::AppError::Coded { code, .. } => {
            assert_eq!(code, "source_repo_not_allowed");
        }
        other => panic!("unexpected packages error: {other:?}"),
    }

    // 7. Worker-side hunt / closure_audit / intelligence paths resolve the tenant allowlist.
    let hunt_claim = job_claim(
        "00000000-0000-4000-8000-000000000011",
        TENANT_A,
        JobKind::Hunt,
        json!({"source": {"kind": "git", "url": git_url, "ref": "main"}, "hunt": {}}),
    );
    let error = coding::hunt::execute(&db.pool, Some(legacy.as_ref()), hunt_claim)
        .await
        .expect_err("hunt refuses the unallowlisted repository");
    assert_eq!(error.code, "source_repo_not_allowed");

    let closure_claim = job_claim(
        "00000000-0000-4000-8000-000000000012",
        TENANT_A,
        JobKind::ClosureAudit,
        json!({
            "source": {"kind": "git", "url": git_url, "ref": "main"},
            "closure_audit": {}
        }),
    );
    let error = coding::closure_audit::execute(&db.pool, Some(legacy.as_ref()), closure_claim)
        .await
        .expect_err("closure_audit refuses the unallowlisted repository");
    assert_eq!(error.code, "source_repo_not_allowed");

    let graph_claim = job_claim(
        "00000000-0000-4000-8000-000000000013",
        TENANT_A,
        JobKind::Graph,
        json!({"source": {"kind": "git", "url": git_url, "ref": "main"}}),
    );
    let error = coding::intelligence_jobs::execute(&db.pool, Some(legacy.as_ref()), graph_claim)
        .await
        .expect_err("intelligence refuses the unallowlisted repository");
    assert_eq!(error.code, "source_repo_not_allowed");

    // 8. Worker sandbox git source: refused before any Pod or GitHub call.
    {
        let _env_guard = ENV_LOCK.lock().await;
        // SAFETY: serialised by ENV_LOCK in this test binary; no other test reads this variable
        // concurrently.
        unsafe {
            std::env::set_var("CODING_GITHUB_TENANT_KEY_ROOT", key_root.path());
        }
        let k8s = support::stub(support::StubInner::default());
        let sandbox = support::sandbox_for(&k8s).await;
        let sandbox_claim = job_claim(
            "00000000-0000-4000-8000-000000000014",
            TENANT_A,
            JobKind::Test,
            json!({"source": {"kind": "git", "url": git_url, "ref": "main"}}),
        );
        let error = coding::worker::execute_sandbox(
            &sandbox,
            &db.pool,
            Some("http://coding.example.test:8687"),
            Some(legacy.as_ref()),
            sandbox_claim,
        )
        .await
        .expect_err("worker git source refuses the unallowlisted repository");
        assert_eq!(error.code, "source_repo_not_allowed");
        assert!(
            k8s.inner.lock().expect("k8s stub").created.is_empty(),
            "no Pod is created for a refused source"
        );
    }

    // 9. Mirror fetch (dev container open) refuses an unallowlisted base repository.
    let mut tree = Tree::new();
    tree.insert(
        "README.md".to_owned(),
        TreeFile::regular(b"# base\n".to_vec(), false),
    );
    let workspace = workspace_store::create(
        &db.pool,
        TENANT_A,
        Some("private-mirror"),
        NewWorkspaceBase {
            kind: "git",
            repo: Some(denied_repo),
            git_ref: Some("main"),
            commit: Some(FETCHED_COMMIT),
        },
        &tree,
    )
    .await
    .expect("create workspace with unallowlisted base");
    let resp = post_json(
        &state,
        Some(TENANT_A),
        "/api/dev-envs/open",
        json!({"workspace_id": workspace.id}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "source_repo_not_allowed"
    );

    // Every path refused before any GitHub call.
    {
        let inner = stub.inner.lock().expect("stub lock");
        assert!(
            inner.requests.is_empty(),
            "GitHub calls: {:?}",
            inner.requests
        );
        assert!(inner.mints.is_empty(), "token mints: {:?}", inner.mints);
    }

    db.finish().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// @verify=CC-U21-03 — explicit empty admin_repos denies admin ops; unset inherits output
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn empty_admin_allowlist_denies_admin_ops() {
    let db = TestDb::new().await;
    let stub = GhStub::default();
    let api = serve_gh_stub(stub.clone()).await;
    let legacy = Arc::new(GitHubApp::with_signer("1", "2", &api, |_| {
        Ok(vec![1u8; 256])
    }));
    let key_root = TestKeyRoot::new("u21-admin");
    let mut state = state_with_app(&db.pool, Some(legacy), key_root.path());
    state.github_key_root = Some(key_root.path().to_path_buf());

    // Explicitly empty admin_repos denies elevated writes, even though output_repos contains it.
    let key_empty = write_test_key(key_root.path(), "tenant-empty-admin", "private-key.pem");
    seed_rows(
        &db.pool,
        "tenant-empty-admin",
        "1",
        "2",
        &key_empty,
        &["tenant-a/admin"],
        &["tenant-a/admin"],
        Some(&[]),
        &[],
    )
    .await;
    let resp = post_json(
        &state,
        Some("tenant-empty-admin"),
        "/api/github",
        json!({"op": "pulls_merge", "repo": "tenant-a/admin", "pull_number": 1}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "github_permission_denied", "{body}");
    assert!(
        stub.inner.lock().expect("stub lock").requests.is_empty(),
        "no GitHub call for a denied elevated write"
    );

    // Populated admin_repos allows the same admin operation.
    let key_admin = write_test_key(key_root.path(), "tenant-admin", "private-key.pem");
    seed_rows(
        &db.pool,
        "tenant-admin",
        "1",
        "2",
        &key_admin,
        &["tenant-a/admin"],
        &["tenant-a/admin"],
        Some(&["tenant-a/admin"]),
        &[],
    )
    .await;
    let resp = post_json(
        &state,
        Some("tenant-admin"),
        "/api/github",
        json!({"op": "pulls_merge", "repo": "tenant-a/admin", "pull_number": 1}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK, "{}", body_json(resp).await);

    // Unset (absent) admin_repos inherits output_repos: the same op is allowed.
    let key_unset = write_test_key(key_root.path(), "tenant-unset-admin", "private-key.pem");
    seed_rows(
        &db.pool,
        "tenant-unset-admin",
        "1",
        "2",
        &key_unset,
        &["tenant-a/admin"],
        &["tenant-a/admin"],
        None,
        &[],
    )
    .await;
    let resp = post_json(
        &state,
        Some("tenant-unset-admin"),
        "/api/github",
        json!({"op": "pulls_merge", "repo": "tenant-a/admin", "pull_number": 1}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK, "{}", body_json(resp).await);

    let put_count = stub
        .inner
        .lock()
        .expect("stub lock")
        .requests
        .iter()
        .filter(|(method, path, _)| {
            method == "PUT" && path == "/repos/tenant-a/admin/pulls/1/merge"
        })
        .count();
    assert_eq!(put_count, 2, "two allowed merges reached the stub");

    db.finish().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// @verify=CC-U21-04 — no installation token in a job Pod; success and denial both audited
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Default)]
struct TraceCapture {
    events: Arc<Mutex<Vec<Value>>>,
}

struct TraceFields(serde_json::Map<String, Value>);

impl tracing::field::Visit for TraceFields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0
            .insert(field.name().to_owned(), Value::String(format!("{value:?}")));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0
            .insert(field.name().to_owned(), Value::String(value.to_owned()));
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.0.insert(field.name().to_owned(), json!(value));
    }

    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        self.0.insert(field.name().to_owned(), json!(value));
    }

    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.0.insert(field.name().to_owned(), json!(value));
    }
}

impl<S: tracing::Subscriber + 'static> tracing_subscriber::Layer<S> for TraceCapture {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _context: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if event.metadata().target() != "github_audit" {
            return;
        }
        let mut visitor = TraceFields(serde_json::Map::new());
        event.record(&mut visitor);
        self.events
            .lock()
            .expect("trace lock")
            .push(Value::Object(visitor.0));
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one worker job plus one denial traced end to end.
async fn no_token_in_pod_and_full_audit() {
    use tracing_subscriber::layer::SubscriberExt as _;

    let db = TestDb::new().await;
    let stub = GhStub::default();
    let api = serve_gh_stub(stub.clone()).await;
    let legacy = Arc::new(GitHubApp::with_signer("1", "2", &api, |_| {
        Ok(vec![1u8; 256])
    }));
    let key_root = TestKeyRoot::new("u21-no-token");
    let mut state = state_with_app(&db.pool, Some(legacy.clone()), key_root.path());
    let key_ref = write_test_key(key_root.path(), TENANT_A, "private-key.pem");
    seed_rows(
        &db.pool,
        TENANT_A,
        "1",
        "2",
        &key_ref,
        &["tenant-a/private"],
        &["tenant-a/private"],
        None,
        &[],
    )
    .await;
    state.github_key_root = Some(key_root.path().to_path_buf());

    let capture = TraceCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());
    let _guard = tracing::subscriber::set_default(subscriber);

    let k8s = support::stub(support::StubInner {
        pod: Some(json!({"status": {"phase": "Succeeded"}})),
        log: "{\"coding_result\":{\"status\":\"succeeded\"}}\n".to_owned(),
        ..Default::default()
    });
    let sandbox = support::sandbox_for(&k8s).await;
    {
        let _env_guard = ENV_LOCK.lock().await;
        // SAFETY: serialised by ENV_LOCK in this test binary.
        unsafe {
            std::env::set_var("CODING_GITHUB_TENANT_KEY_ROOT", key_root.path());
        }
        let claim = job_claim(
            "33333333-3333-4333-8333-333333333333",
            TENANT_A,
            JobKind::Test,
            json!({"source": {
                "kind": "git",
                "url": "https://github.com/tenant-a/private.git",
                "ref": "main"
            }}),
        );
        coding::worker::execute_sandbox(
            &sandbox,
            &db.pool,
            Some("http://coding.example.test:8687"),
            Some(legacy.as_ref()),
            claim,
        )
        .await
        .expect("the private repo job succeeds");
    }

    // The Pod spec carries no installation token and no github.com git source: the tree was
    // fetched server-side and handed over as an upload capability.
    let created = k8s.inner.lock().expect("k8s stub").created.clone();
    assert_eq!(created.len(), 1, "one Pod created");
    let spec_text = created[0]["spec"]["containers"][0]["env"][0]["value"]
        .as_str()
        .expect("CODING_JOB_SPEC value");
    let spec: Value = serde_json::from_str(spec_text).expect("job spec json");
    assert!(
        !spec_text.contains("ghs_tenant_installation"),
        "no installation token in the Pod spec: {spec_text}"
    );
    assert!(
        !spec_text.contains("x-access-token"),
        "no git authorization header in the Pod spec: {spec_text}"
    );
    assert!(
        !spec_text.contains("github.com/tenant-a/private"),
        "the private repo is fetched server-side, not cloned in the Pod: {spec_text}"
    );
    let source = &spec["input"]["source"];
    assert_eq!(source["kind"], "upload", "{source}");
    let url = source["url"].as_str().expect("upload url");
    assert!(
        url.starts_with("http://coding.example.test:8687/api/sources/"),
        "the Pod fetches the prepared archive from this service: {url}"
    );

    // Second request: a denial through the gateway on an unallowlisted repository.
    let resp = post_json(
        &state,
        Some(TENANT_A),
        "/api/github",
        json!({"op": "repos_get", "repo": "tenant-a/unlisted"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "github_permission_denied"
    );

    // Audit rows exist for both the worker success and the denial, with tenant, op, repo and
    // result, and no secret payload.
    let allowed: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM github_access_audit \
         WHERE tenant_id = $1 AND op = 'test' AND repo = 'tenant-a/private' AND outcome = 'allowed'",
    )
    .bind(TENANT_A)
    .fetch_one(&db.pool)
    .await
    .expect("allowed audit row count");
    assert!(allowed >= 1, "worker success is audited");
    let denied: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM github_access_audit \
         WHERE tenant_id = $1 AND op = 'repos_get' AND repo = 'tenant-a/unlisted' \
           AND outcome = 'denied' AND code = 'github_permission_denied'",
    )
    .bind(TENANT_A)
    .fetch_one(&db.pool)
    .await
    .expect("denied audit row count");
    assert!(denied >= 1, "the denial is audited");
    let token_leaks: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM github_access_audit \
         WHERE op LIKE '%ghs_%' OR repo LIKE '%ghs_%' OR code LIKE '%ghs_%'",
    )
    .fetch_one(&db.pool)
    .await
    .expect("audit leak count");
    assert_eq!(token_leaks, 0, "audit rows carry no token");

    let events = capture.events.lock().expect("trace lock").clone();
    assert!(
        events.iter().any(|event| {
            event["tenant"] == TENANT_A
                && event["op"] == "test"
                && event["repo"] == "tenant-a/private"
                && event["outcome"] == "allowed"
        }),
        "worker success trace event present: {events:?}"
    );
    assert!(
        events.iter().any(|event| {
            event["tenant"] == TENANT_A
                && event["repo"] == "tenant-a/unlisted"
                && !event["outcome"].is_null()
        }),
        "denial trace event present: {events:?}"
    );

    db.finish().await;
}

/// @verify=U1.3: a GitHub git source is fetched server-side and reaches the Pod as an upload
/// carrying the worker-set origin, so the worker-fixed cache scope keeps the repository
/// main/branch prefixes instead of isolating every job under `uploads/`.
#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: two jobs through prepare, fetch, publish and manifest.
async fn github_source_cache_scope_uses_worker_origin_for_main_and_branch() {
    let db = TestDb::new().await;
    let stub = GhStub::default();
    let api = serve_gh_stub(stub.clone()).await;
    let legacy = Arc::new(GitHubApp::with_signer("1", "2", &api, |_| {
        Ok(vec![1u8; 256])
    }));
    let key_root = TestKeyRoot::new("u1-cache-scope");
    let key_ref = write_test_key(key_root.path(), TENANT_A, "private-key.pem");
    seed_rows(
        &db.pool,
        TENANT_A,
        "1",
        "2",
        &key_ref,
        &["tenant-a/private"],
        &["tenant-a/private"],
        None,
        &[],
    )
    .await;
    let k8s = support::stub(support::StubInner {
        pod: Some(json!({"status": {"phase": "Succeeded"}})),
        log: "{\"coding_result\":{\"status\":\"succeeded\"}}\n".to_owned(),
        ..Default::default()
    });
    let sts = support::sts_success_mock(
        "stsa-access-sentinel",
        "stsa-secret-sentinel",
        "stsa-token-sentinel",
    )
    .await;
    let sts_endpoint = sts.endpoint.clone();
    let cache = CacheConfig {
        bucket: "test-bucket".to_owned(),
        endpoint: "http://127.0.0.1:9000".to_owned(),
        region: DEFAULT_SCCACHE_REGION.to_owned(),
        use_ssl: false,
        key_prefix: "coding/".to_owned(),
        sts: Some(
            StsConfig::new(
                &sts_endpoint,
                "us-east-1",
                "arn:aws:iam::000000000000:role/coding-cache-proxy",
                "parent-access-sentinel",
                "parent-secret-sentinel",
            )
            .expect("test STS config"),
        ),
        write_repos: vec!["https://github.com/tenant-a/private".to_owned()],
        default_branch: "main".to_owned(),
        max_object_bytes: coding::cache_proxy::DEFAULT_MAX_OBJECT_BYTES,
    };
    let cache_for_pod = cache.clone();
    let sandbox = support::sandbox_with(&k8s, move |cfg| {
        cfg.cache = Some(cache_for_pod);
    })
    .await;
    let jobs = [
        ("44444444-4444-8444-8444-444444444441", "main"),
        ("44444444-4444-8444-8444-444444444442", "feature"),
    ];
    {
        let _env_guard = ENV_LOCK.lock().await;
        // SAFETY: serialised by ENV_LOCK in this test binary; no other test reads this variable
        // concurrently.
        unsafe {
            std::env::set_var("CODING_GITHUB_TENANT_KEY_ROOT", key_root.path());
        }
        for (job_id, git_ref) in jobs {
            let claim = job_claim(
                job_id,
                TENANT_A,
                JobKind::Test,
                json!({"source": {
                    "kind": "git",
                    "url": "https://github.com/tenant-a/private.git",
                    "ref": git_ref
                }}),
            );
            coding::worker::execute_sandbox(
                &sandbox,
                &db.pool,
                Some("http://coding.example.test:8687"),
                Some(legacy.as_ref()),
                claim,
            )
            .await
            .expect("the allowlisted repository job succeeds");
        }
    }
    let created = k8s.inner.lock().expect("k8s stub").created.clone();
    assert_eq!(created.len(), 2, "two Pods created");
    let env_value = |container: &Value, name: &str| -> Option<String> {
        container["env"]
            .as_array()?
            .iter()
            .find(|entry| entry["name"] == name)
            .and_then(|entry| entry["value"].as_str())
            .map(str::to_owned)
    };
    let mut scopes = Vec::new();
    for (index, (job_id, git_ref)) in jobs.iter().copied().enumerate() {
        let pod = &created[index];
        let runner = &pod["spec"]["containers"][0];
        assert_eq!(runner["name"], "runner");
        let proxy = pod["spec"]["initContainers"]
            .as_array()
            .expect("initContainers")
            .iter()
            .find(|container| container["name"] == "cache-proxy")
            .expect("cache-proxy sidecar");
        let spec_text = runner["env"][0]["value"]
            .as_str()
            .expect("CODING_JOB_SPEC value");
        let spec: Value = serde_json::from_str(spec_text).expect("job spec json");
        let source = &spec["input"]["source"];
        assert_eq!(source["kind"], "upload", "{source}");
        assert_eq!(
            source["origin"],
            json!({"kind": "git", "repo": "tenant-a/private", "ref": git_ref})
        );
        assert!(
            !spec_text.contains("github.com/tenant-a/private"),
            "the GitHub URL and installation token stay out of the Pod spec: {spec_text}"
        );
        assert!(!spec_text.contains("ghs_tenant_installation"));
        assert_eq!(
            env_value(proxy, "CODING_CACHE_PROXY_ACCESS_KEY_ID").as_deref(),
            Some("stsa-access-sentinel"),
            "the sidecar carries the minted session credential"
        );
        assert_eq!(
            env_value(proxy, "CODING_CACHE_PROXY_SESSION_TOKEN").as_deref(),
            Some("stsa-token-sentinel")
        );
        let pod_json = serde_json::to_string(pod).expect("pod json");
        assert!(!pod_json.contains("secretKeyRef"));
        assert!(!pod_json.contains("parent-access-sentinel"));
        assert!(!pod_json.contains("parent-secret-sentinel"));
        let write_prefix =
            env_value(runner, "SCCACHE_S3_KEY_PREFIX").expect("runner cache write prefix");
        assert_eq!(
            env_value(proxy, "CODING_CACHE_PROXY_WRITE_PREFIX"),
            Some(write_prefix.clone()),
            "the sidecar writes where the runner points: {write_prefix}"
        );
        let read_prefixes = env_value(proxy, "CODING_CACHE_PROXY_READ_PREFIXES")
            .expect("sidecar read prefixes")
            .split(',')
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert_eq!(
            cache.scope_for(TENANT_A, job_id, &spec).write_prefix,
            write_prefix,
            "the manifest prefixes come from scope_for on the prepared spec"
        );
        scopes.push((git_ref.to_owned(), write_prefix, read_prefixes));
    }
    let (_, main_prefix, main_reads) = &scopes[0];
    assert!(main_prefix.starts_with("coding/tenant-a/"));
    assert!(main_prefix.ends_with("/main/"));
    assert_eq!(main_reads.len(), 1, "main reads only the main prefix");
    assert_eq!(&main_reads[0], main_prefix);
    let (_, branch_prefix, branch_reads) = &scopes[1];
    assert!(branch_prefix.contains("/branches/"));
    assert_ne!(branch_prefix, main_prefix);
    assert_eq!(
        branch_reads.len(),
        2,
        "a branch reads its own prefix then the main fallback"
    );
    assert_eq!(&branch_reads[0], branch_prefix);
    assert_eq!(&branch_reads[1], main_prefix);
    assert!(
        !branch_prefix.starts_with(main_prefix),
        "a branch never writes the main prefix"
    );
    let repo_base = main_prefix
        .strip_suffix("main/")
        .expect("main prefix suffix");
    assert!(
        branch_prefix.starts_with(repo_base),
        "main and branch scopes share the repository base"
    );
    db.finish().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// @verify=CC-U21-05 — key rotation, token expiry and the per-tenant user-token option
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one key-rotation, expiry and user-token journey.
async fn key_rotation_expiry_and_user_token() {
    let db = TestDb::new().await;
    let stub = GhStub::default();
    let api = serve_gh_stub(stub.clone()).await;
    let legacy = Arc::new(GitHubApp::with_signer("1", "2", &api, |_| {
        Ok(vec![1u8; 256])
    }));
    let key_root = TestKeyRoot::new("u21-key-lifecycle");
    let mut state = state_with_app(&db.pool, Some(legacy), key_root.path());
    state.github_key_root = Some(key_root.path().to_path_buf());

    let tenant = "tenant-rotate";
    let key_a = generate_test_key();
    let key_a_path = key_root.path().join(tenant).join("private-key.pem");
    std::fs::create_dir_all(key_a_path.parent().expect("key dir")).expect("create key dir");
    std::fs::write(&key_a_path, &key_a.pem).expect("write key A");
    seed_rows(
        &db.pool,
        tenant,
        "1",
        "2",
        "private-key.pem",
        &["tenant-a/private"],
        &[],
        None,
        &[],
    )
    .await;
    {
        let mut inner = stub.inner.lock().expect("stub lock");
        inner.mint_bodies = vec![
            json!({"token": "ghs_expired", "expires_at": "2020-01-01T00:00:00Z"}),
            json!({"token": "ghs_fresh", "expires_at": "2099-01-01T00:00:00Z"}),
        ];
    }

    // First call: mint #1 with key A, but GitHub reports the token already expired.
    let resp = post_json(
        &state,
        Some(tenant),
        "/api/github",
        json!({"op": "repos_get", "repo": "tenant-a/private"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK, "{}", body_json(resp).await);
    {
        let inner = stub.inner.lock().expect("stub lock");
        assert_eq!(inner.mints.len(), 1);
        let last_api_auth = inner
            .requests
            .iter()
            .rev()
            .find(|(_, path, _)| path == "/repos/tenant-a/private")
            .and_then(|(_, _, auth)| auth.clone());
        assert_eq!(last_api_auth.as_deref(), Some("Bearer ghs_expired"));
    }

    // Rotate the key file to key B: no restart.
    let key_b = generate_test_key();
    std::fs::write(&key_a_path, &key_b.pem).expect("rotate key file to B");

    // Next call: the expired token is not reused, the new key material is read, and a fresh
    // token is minted with the rotated key.
    let resp = post_json(
        &state,
        Some(tenant),
        "/api/github",
        json!({"op": "repos_get", "repo": "tenant-a/private"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK, "{}", body_json(resp).await);
    {
        let inner = stub.inner.lock().expect("stub lock");
        assert_eq!(inner.mints.len(), 2, "expired token triggered a fresh mint");
        let last_api_auth = inner
            .requests
            .iter()
            .rev()
            .find(|(_, path, _)| path == "/repos/tenant-a/private")
            .and_then(|(_, _, auth)| auth.clone());
        assert_eq!(last_api_auth.as_deref(), Some("Bearer ghs_fresh"));
        let mint_jwts: Vec<String> = inner
            .requests
            .iter()
            .filter(|(_, path, _)| path.starts_with("/app/installations/"))
            .filter_map(|(_, _, auth)| {
                auth.as_deref()
                    .and_then(|value| value.strip_prefix("Bearer "))
            })
            .map(str::to_owned)
            .collect();
        assert_eq!(mint_jwts.len(), 2);
        assert!(
            jwt_verifies_with(&mint_jwts[0], &key_a.public_der),
            "first mint signed by key A"
        );
        assert!(
            jwt_verifies_with(&mint_jwts[1], &key_b.public_der),
            "second mint signed by the rotated key B"
        );
        assert!(
            !jwt_verifies_with(&mint_jwts[1], &key_a.public_der),
            "rotated key material replaced key A"
        );
    }

    // The fresh token is cached until its expires_at: no third mint.
    let resp = post_json(
        &state,
        Some(tenant),
        "/api/github",
        json!({"op": "repos_get", "repo": "tenant-a/private"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        stub.inner.lock().expect("stub lock").mints.len(),
        2,
        "a token with a future expires_at is reused"
    );

    // A tenant with a user-scoped token (no App installation) completes a gateway read; only the
    // reference is stored or returned, never the token.
    let user_tenant = "tenant-user";
    let token_value = "ghp_user_scoped_token";
    let token_file = key_root.path().join(user_tenant).join("token.txt");
    std::fs::create_dir_all(token_file.parent().expect("token dir")).expect("create token dir");
    std::fs::write(&token_file, format!("{token_value}\n")).expect("write user token");
    let resp = post_json(
        &state,
        Some(user_tenant),
        "/api/github/config/save",
        json!({
            "user_token_ref": "token.txt",
            "state": "active",
            "source_repos": ["tenant-a/private"],
            "output_repos": [],
            "create_orgs": []
        }),
    )
    .await;
    let status = resp.status();
    let saved = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert!(
        !saved.to_string().contains(token_value),
        "the response never carries the token"
    );
    assert_eq!(saved["user_token_ref"], "token.txt");
    assert!(saved["app_id"].is_null());
    let stored: (Option<String>, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT app_id, user_token_ref, private_key_ref FROM tenant_github_apps WHERE tenant_id = $1",
    )
    .bind(user_tenant)
    .fetch_one(&db.pool)
    .await
    .expect("user token row");
    assert_eq!(
        stored,
        (None, Some("token.txt".to_owned()), None),
        "only the reference is stored"
    );
    let plaintext_rows: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM tenant_github_apps \
         WHERE tenant_id = $1 AND (user_token_ref = $2 OR private_key_ref = $2)",
    )
    .bind(user_tenant)
    .bind(token_value)
    .fetch_one(&db.pool)
    .await
    .expect("plaintext probe");
    assert_eq!(plaintext_rows, 0, "no plaintext token stored");

    let resp = post_json(
        &state,
        Some(user_tenant),
        "/api/github",
        json!({"op": "repos_get", "repo": "tenant-a/private"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK, "{}", body_json(resp).await);
    {
        let inner = stub.inner.lock().expect("stub lock");
        let user_auth = inner
            .requests
            .iter()
            .rev()
            .find(|(_, path, _)| path == "/repos/tenant-a/private")
            .and_then(|(_, _, auth)| auth.clone());
        let expected_user_auth = format!("Bearer {token_value}");
        assert_eq!(user_auth.as_deref(), Some(expected_user_auth.as_str()));
    }
    let audit_leaks: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM github_access_audit \
         WHERE op LIKE '%ghp_%' OR repo LIKE '%ghp_%' OR code LIKE '%ghp_%'",
    )
    .fetch_one(&db.pool)
    .await
    .expect("audit leak probe");
    assert_eq!(audit_leaks, 0);

    db.finish().await;
}
