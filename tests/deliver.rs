//! Worker-side `github_op` delivery: concurrency, retry and idempotency, against a stub GitHub
//! API and a real Postgres 18.
//!
//! `TEST_DATABASE_URL` is REQUIRED, exactly as in `tests/worker.rs`: these tests fail, never skip.
//! Each test gets its own schema so the suite can run in parallel against one database.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};

use coding::db;
use coding::deliver::execute_with_allowlist;
use coding::domain::JobKind;
use coding::github_app::GitHubApp;
use coding::source_archive::{self, PackFile};
use coding::store::{self, JobClaim, LeaseOwner};
use coding::workspace::{EditOp, Tree as WorkspaceTree, TreeFile};
use coding::workspace_store::{self, NewWorkspaceBase};

const TENANT: &str = "deliver-test";
const REPO: &str = "fixture/deliver";
const FILES: usize = 24;
/// The worker always claims a UUID job id; `mint_source_token` casts it to `uuid`.
const JOB_ID: &str = "00000000-0000-0000-0000-000000000001";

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
            "TEST_DATABASE_URL must point at a real Postgres 18: delivery tests never skip",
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
        let schema = format!("deliver_{}_{nanos}_{seq}", std::process::id());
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
// The stub GitHub API
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Default)]
struct Stub {
    inner: Arc<Mutex<StubInner>>,
}

#[derive(Default)]
struct StubInner {
    /// Every blob request, including the one the stub refuses.
    blob_requests: usize,
    blob_successes: usize,
    blobs_in_flight: usize,
    max_blobs_in_flight: usize,
    /// Refuse the first blob with a 503 and `Retry-After: 0`, once.
    fail_first_blob: bool,
    failed_once: bool,
    /// Whether a delivery created a branch.
    ref_exists: bool,
    /// Head commit by `owner/name/branch`.
    heads: BTreeMap<String, String>,
    /// Tree and parents of every created commit.
    commits: BTreeMap<String, (String, Vec<Value>)>,
    /// Full listing of every created tree.
    trees: BTreeMap<String, Vec<Value>>,
    /// The git id of the content behind each `blob-<n>`.
    blob_ids: BTreeMap<String, String>,
    ref_updates: usize,
    pull_number: Option<u64>,
    pull_gets: usize,
    pull_posts: usize,
    pull_patches: usize,
    graphql_calls: usize,
    /// Every request the stub saw, so "no write is made" is provable.
    requests: usize,
    /// Every tree POST body, so the overlay (`base_tree` + changed entries) is provable.
    tree_bodies: Vec<Value>,
    /// Every tree POST body with the repository it targeted (multi-output deliveries).
    tree_requests: Vec<(String, Value)>,
    /// Every blob POST body, so a symlink's target-text content is provable.
    blob_bodies: Vec<Value>,
    /// The base tree listing returned for a workspace delivery's full-tree sync.
    base_tree_listing: Vec<Value>,
    /// The moved base tip's tree listing returned when the base ref sha moved.
    moved_tree_listing: Vec<Value>,
    /// Every commit POST body and pull POST body.
    commit_bodies: Vec<Value>,
    pull_bodies: Vec<Value>,
    /// Override the sha the base ref resolves to (a moved base).
    base_ref_sha: Option<String>,
    /// `draft` value on a reused open PR list entry.
    pull_draft: Option<bool>,
}

fn repo_of(path: &str) -> Option<String> {
    let rest = path.strip_prefix("/repos/")?;
    let mut parts = rest.split('/');
    let owner = parts.next()?;
    let name = parts.next()?;
    Some(format!("{owner}/{name}"))
}

async fn serve(stub: Stub) -> String {
    let app = Router::new().fallback(api).with_state(stub);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub");
    let address = listener.local_addr().expect("stub address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{address}")
}

#[allow(clippy::too_many_lines)] // reason: one stub router over every delivery endpoint.
async fn api(State(stub): State<Stub>, request: Request) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    stub.inner.lock().expect("stub lock").requests += 1;

    if path.starts_with("/app/installations/") {
        return Json(json!({"token": "ghs_delivery"})).into_response();
    }
    if method == Method::POST && path == "/graphql" {
        stub.inner.lock().expect("stub lock").graphql_calls += 1;
        return Json(json!({"data": {"markPullRequestReadyForReview": {"pullRequest": {"id": "PR_node", "isDraft": false}}}})).into_response();
    }
    let Some(repo) = repo_of(&path) else {
        return (StatusCode::NOT_FOUND, format!("unexpected {method} {path}")).into_response();
    };
    let base = format!("/repos/{repo}");
    if method == Method::GET && path == base {
        return Json(json!({})).into_response();
    }
    if method == Method::GET && path == format!("{base}/git/ref/heads/main") {
        let sha = stub
            .inner
            .lock()
            .expect("stub lock")
            .base_ref_sha
            .clone()
            .unwrap_or_else(|| "base-sha".to_owned());
        return Json(json!({"object": {"sha": sha}})).into_response();
    }
    if method == Method::GET && path.starts_with(&format!("{base}/git/commits/")) {
        let sha = path.rsplit('/').next().unwrap_or("base-sha");
        if let Some((tree, parents)) = stub.inner.lock().expect("stub lock").commits.get(sha) {
            let parents: Vec<Value> = parents.iter().map(|sha| json!({"sha": sha})).collect();
            return Json(json!({"sha": sha, "tree": {"sha": tree}, "parents": parents}))
                .into_response();
        }
        let tree = if sha == "base-sha" {
            "base-tree-sha".to_owned()
        } else {
            format!("{sha}-tree")
        };
        return Json(json!({"sha": sha, "tree": {"sha": tree}})).into_response();
    }
    if method == Method::POST && path == format!("{base}/git/blobs") {
        return blob(&stub, request).await;
    }
    if method == Method::GET && path.starts_with(&format!("{base}/git/trees/")) {
        let inner = stub.inner.lock().expect("stub lock");
        let tree_sha = path.rsplit('/').next().unwrap_or("base-tree-sha");
        let tree = if let Some(listing) = inner.trees.get(tree_sha) {
            listing
        } else if tree_sha == "base-tree-sha" {
            &inner.base_tree_listing
        } else {
            &inner.moved_tree_listing
        };
        return Json(json!({
            "sha": tree_sha,
            "tree": tree,
            "truncated": false,
        }))
        .into_response();
    }
    if method == Method::POST && path == format!("{base}/git/trees") {
        let bytes = axum::body::to_bytes(request.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap_or_default();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        let mut inner = stub.inner.lock().expect("stub lock");
        inner.tree_requests.push((repo.clone(), body.clone()));
        let sha = overlay(&mut inner, &body);
        inner.tree_bodies.push(body);
        return Json(json!({"sha": sha})).into_response();
    }
    if method == Method::POST && path == format!("{base}/git/commits") {
        let bytes = axum::body::to_bytes(request.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap_or_default();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        let mut inner = stub.inner.lock().expect("stub lock");
        let tree = body["tree"].as_str().unwrap_or_default().to_owned();
        let parents = body["parents"].as_array().cloned().unwrap_or_default();
        inner.commit_bodies.push(body);
        let sha = format!("head-sha-{}", inner.commit_bodies.len());
        inner.commits.insert(sha.clone(), (tree, parents));
        return Json(json!({"sha": sha})).into_response();
    }
    if method == Method::POST && path == format!("{base}/git/refs") {
        let body = json_body(request).await;
        let branch = body["ref"].as_str().unwrap_or_default();
        let branch = branch.trim_start_matches("refs/heads/");
        let head = body["sha"].as_str().unwrap_or_default().to_owned();
        let mut inner = stub.inner.lock().expect("stub lock");
        let key = format!("{repo}/{branch}");
        if inner.heads.contains_key(&key) {
            return (StatusCode::UNPROCESSABLE_ENTITY, "reference already exists").into_response();
        }
        inner.heads.insert(key, head);
        inner.ref_exists = true;
        return (StatusCode::CREATED, Json(json!({"ref": "refs/heads/…"}))).into_response();
    }
    if method == Method::GET
        && let Some(branch) = path.strip_prefix(&format!("{base}/git/ref/heads/"))
    {
        let inner = stub.inner.lock().expect("stub lock");
        return match inner.heads.get(&format!("{repo}/{branch}")) {
            Some(sha) => Json(json!({"object": {"sha": sha}})).into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    if method == Method::PATCH
        && let Some(branch) = path.strip_prefix(&format!("{base}/git/refs/heads/"))
    {
        let body = json_body(request).await;
        assert_eq!(body["force"], false, "a delivery must never force a ref");
        let head = body["sha"].as_str().unwrap_or_default().to_owned();
        let mut inner = stub.inner.lock().expect("stub lock");
        inner.ref_updates += 1;
        inner.heads.insert(format!("{repo}/{branch}"), head.clone());
        return Json(json!({"object": {"sha": head}})).into_response();
    }
    if path == format!("{base}/pulls") {
        let bytes = axum::body::to_bytes(request.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap_or_default();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        let mut inner = stub.inner.lock().expect("stub lock");
        if method == Method::GET {
            inner.pull_gets += 1;
            return Json(match inner.pull_number {
                Some(number) => {
                    let mut pr = json!({ "number": number, "html_url": pr_url(number) });
                    if let Some(draft) = inner.pull_draft {
                        pr["draft"] = json!(draft);
                    }
                    json!([pr])
                }
                None => json!([]),
            })
            .into_response();
        }
        inner.pull_posts += 1;
        inner.pull_bodies.push(body);
        inner.pull_number = Some(7);
        return (
            StatusCode::CREATED,
            Json(json!({"number": 7, "html_url": pr_url(7), "node_id": "PR_node", "draft": true})),
        )
            .into_response();
    }
    if method == Method::PATCH && path.starts_with(&format!("{base}/pulls/")) {
        stub.inner.lock().expect("stub lock").pull_patches += 1;
        return Json(json!({"number": 7, "html_url": pr_url(7)})).into_response();
    }
    if method == Method::GET && path == format!("{base}/pulls/7") {
        let draft = stub
            .inner
            .lock()
            .expect("stub lock")
            .pull_draft
            .unwrap_or(true);
        return Json(
            json!({"number": 7, "html_url": pr_url(7), "node_id": "PR_node", "draft": draft}),
        )
        .into_response();
    }
    (StatusCode::NOT_FOUND, format!("unexpected {method} {path}")).into_response()
}

async fn json_body(request: Request) -> Value {
    let bytes = axum::body::to_bytes(request.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap_or_default();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

/// Put a tree POST's entries over its `base_tree` and keep the listing. The id depends only on
/// the content, as in git.
fn overlay(inner: &mut StubInner, body: &Value) -> String {
    let base = body["base_tree"].as_str().unwrap_or_default();
    let listing = match inner.trees.get(base) {
        Some(listing) => listing,
        None if base == "base-tree-sha" => &inner.base_tree_listing,
        None => &inner.moved_tree_listing,
    };
    let mut files: BTreeMap<String, Value> = listing
        .iter()
        .map(|entry| {
            let path = entry["path"].as_str().unwrap_or_default();
            (path.to_owned(), entry.clone())
        })
        .collect();
    for entry in body["tree"].as_array().into_iter().flatten() {
        let path = entry["path"].as_str().unwrap_or_default().to_owned();
        let Some(blob) = entry["sha"].as_str() else {
            files.remove(&path);
            continue;
        };
        let mut entry = entry.clone();
        entry["sha"] = json!(inner.blob_ids.get(blob).map_or(blob, String::as_str));
        files.insert(path, entry);
    }
    let listing: Vec<Value> = files.into_values().collect();
    let id = coding::deliver::git_blob_sha1(json!(listing).to_string().as_bytes());
    let sha = format!("tree-{id}");
    inner.trees.insert(sha.clone(), listing);
    sha
}

fn pr_url(number: u64) -> String {
    format!("https://example.test/{REPO}/pull/{number}")
}

async fn blob(stub: &Stub, request: Request) -> Response {
    enum Step {
        Fail,
        Respond(usize),
    }
    let bytes = axum::body::to_bytes(request.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap_or_default();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let content = body["content"].as_str().unwrap_or_default();
    let id = coding::deliver::git_blob_sha1(
        &coding::workspace::base64_decode(content).unwrap_or_default(),
    );
    stub.inner.lock().expect("stub lock").blob_bodies.push(body);
    let step = {
        let mut inner = stub.inner.lock().expect("stub lock");
        inner.blob_requests += 1;
        if inner.fail_first_blob && !inner.failed_once {
            inner.failed_once = true;
            Step::Fail
        } else {
            inner.blobs_in_flight += 1;
            inner.max_blobs_in_flight = inner.max_blobs_in_flight.max(inner.blobs_in_flight);
            Step::Respond(inner.blob_requests)
        }
    };
    match step {
        Step::Fail => {
            // Retry-After: 0 keeps the test fast; the retry path is what is under test.
            (
                StatusCode::SERVICE_UNAVAILABLE,
                [("retry-after", "0")],
                "later",
            )
                .into_response()
        }
        Step::Respond(number) => {
            // Hold the request so several uploads are genuinely in flight together.
            tokio::time::sleep(Duration::from_millis(30)).await;
            let mut inner = stub.inner.lock().expect("stub lock");
            inner.blobs_in_flight -= 1;
            inner.blob_successes += 1;
            let sha = format!("blob-{number}");
            inner.blob_ids.insert(sha.clone(), id);
            Json(json!({"sha": sha})).into_response()
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// The test
// ─────────────────────────────────────────────────────────────────────────────

fn claim_with(source: &Value) -> JobClaim {
    JobClaim {
        id: JOB_ID.to_owned(),
        tenant_id: TENANT.to_owned(),
        kind: JobKind::GithubOp,
        workspace_id: None,
        input: json!({
            "source": source,
            "output": {
                "repo": REPO,
                "base": "main",
                "branch_prefix": "coding/deliver",
                "title": "Deliver the tree",
                "body": "Body",
            },
        }),
        timeout_seconds: 60,
        attempts: 1,
        shutdowns: 0,
        tier: coding::job_tier::JobTier::Heavy,
        escalated: false,
        lease_owner: LeaseOwner::new("test-worker/unit"),
    }
}

fn claim(source_id: &str) -> JobClaim {
    claim_with(&json!({"kind": "upload", "id": source_id}))
}

fn claim_inline(files: &Value) -> JobClaim {
    claim_with(&json!({"kind": "inline", "files": files}))
}

async fn source(db: &TestDb) -> String {
    let files: Vec<PackFile> = (0..FILES)
        .map(|index| PackFile {
            path: format!("f{index:02}.txt"),
            data: format!("contents {index}").into_bytes(),
            executable: false,
            symlink: false,
        })
        .collect();
    let blob = source_archive::pack(&files).expect("pack");
    let sha = source_archive::sha256_hex(&blob);
    let bytes = i64::try_from(blob.len()).expect("archive length");
    let count = i32::try_from(files.len()).expect("file count");
    store::create_source(&db.pool, TENANT, &sha, bytes, count, &blob)
        .await
        .expect("store the source archive")
}

#[tokio::test]
async fn delivery_is_concurrent_retried_and_idempotent() {
    let db = TestDb::new().await;
    let stub = Stub::default();
    stub.inner.lock().expect("stub lock").fail_first_blob = true;
    let api = serve(stub.clone()).await;
    let app = GitHubApp::with_signer("1", "2", &api, |_| Ok(vec![1u8; 256]));
    let allow = vec![REPO.to_owned()];
    let source_id = source(&db).await;
    let claim = claim(&source_id);

    let first = execute_with_allowlist(&db.pool, Some(&app), claim.clone(), &allow)
        .await
        .expect("the first delivery succeeds");
    assert_eq!(first["pr_number"], 7);
    assert_eq!(first["branch"], format!("coding/deliver/{JOB_ID}"));
    let after_first = {
        let inner = stub.inner.lock().expect("stub lock");
        (
            inner.blob_successes,
            inner.blob_requests,
            inner.max_blobs_in_flight,
            inner.pull_posts,
        )
    };
    assert_eq!(after_first.0, FILES, "every file is one blob");
    assert_eq!(
        after_first.1,
        FILES + 1,
        "the refused blob was retried exactly once"
    );
    assert!(
        after_first.2 > 1,
        "blobs must upload concurrently, saw at most {}",
        after_first.2
    );
    assert!(
        after_first.2 <= 8,
        "concurrency is bounded, saw {}",
        after_first.2
    );
    assert_eq!(after_first.3, 1);

    // The same claim again is a lease retry: the branch already carries this content, so it stays
    // where it is and the open PR is reused instead of opening a twin.
    let second = execute_with_allowlist(&db.pool, Some(&app), claim, &allow)
        .await
        .expect("the retried delivery reuses the branch and PR");
    assert_eq!(second["pr_number"], 7);
    assert_eq!(second["branch"], first["branch"]);
    let after_second = {
        let inner = stub.inner.lock().expect("stub lock");
        (inner.ref_updates, inner.pull_posts, inner.pull_gets)
    };
    assert_eq!(second["head_sha"], first["head_sha"]);
    assert_eq!(second["branch_updated"], false);
    assert_eq!(after_second.0, 0, "the branch already has this content");
    assert_eq!(after_second.1, 1, "a retry must not open a second PR");
    assert_eq!(after_second.2, 2, "each attempt looked first");

    db.finish().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// DL.2–DL.4 — the overlay, both source kinds, and the allowlist refusal
// ─────────────────────────────────────────────────────────────────────────────

/// DL.2: an inline delivery names `base_tree` and only the file it changed.
#[tokio::test]
async fn the_tree_post_carries_the_base_tree() {
    let db = TestDb::new().await;
    let stub = Stub::default();
    let api = serve(stub.clone()).await;
    let app = GitHubApp::with_signer("1", "2", &api, |_| Ok(vec![1u8; 256]));
    let allow = vec![REPO.to_owned()];
    let claim = claim_inline(&json!([{"path": "changed.txt", "text": "new contents"}]));

    let result = execute_with_allowlist(&db.pool, Some(&app), claim, &allow)
        .await
        .expect("an inline delivery succeeds");
    assert_eq!(result["pr_number"], 7);
    assert_eq!(result["files"], 1);

    let tree_bodies = stub.inner.lock().expect("stub lock").tree_bodies.clone();
    let body = tree_bodies.last().expect("one tree POST");
    assert_eq!(
        body["base_tree"], "base-tree-sha",
        "the entries must overlay the base commit's tree"
    );
    let paths: Vec<&str> = body["tree"]
        .as_array()
        .expect("tree entries")
        .iter()
        .map(|entry| entry["path"].as_str().expect("entry path"))
        .collect();
    assert_eq!(paths, vec!["changed.txt"], "only the changed file is named");

    db.finish().await;
}

/// DL.3: an upload source still delivers, and also overlays the base tree.
#[tokio::test]
async fn an_upload_source_still_delivers() {
    let db = TestDb::new().await;
    let stub = Stub::default();
    let api = serve(stub.clone()).await;
    let app = GitHubApp::with_signer("1", "2", &api, |_| Ok(vec![1u8; 256]));
    let allow = vec![REPO.to_owned()];
    let source_id = source(&db).await;

    execute_with_allowlist(&db.pool, Some(&app), claim(&source_id), &allow)
        .await
        .expect("an upload delivery succeeds");

    let tree_bodies = stub.inner.lock().expect("stub lock").tree_bodies.clone();
    let body = tree_bodies.last().expect("one tree POST");
    assert_eq!(body["base_tree"], "base-tree-sha");
    assert_eq!(
        body["tree"].as_array().expect("tree entries").len(),
        FILES,
        "every uploaded file is a tree entry"
    );

    db.finish().await;
}

/// DL.4: a repository off the allowlist is refused before any GitHub request.
#[tokio::test]
async fn an_off_allowlist_repo_writes_nothing() {
    let db = TestDb::new().await;
    let stub = Stub::default();
    let api = serve(stub.clone()).await;
    let app = GitHubApp::with_signer("1", "2", &api, |_| Ok(vec![1u8; 256]));
    let allow = vec!["fixture/other".to_owned()];
    let claim = claim_inline(&json!([{"path": "a.txt", "text": "x"}]));

    let error = execute_with_allowlist(&db.pool, Some(&app), claim, &allow)
        .await
        .expect_err("the repository is not allowlisted");
    assert_eq!(error.code, "output_repo_not_allowed");
    let requests = stub.inner.lock().expect("stub lock").requests;
    assert_eq!(requests, 0, "no GitHub request may precede the refusal");

    db.finish().await;
}

fn workspace_claim(workspace_id: &str) -> JobClaim {
    JobClaim {
        id: JOB_ID.to_owned(),
        tenant_id: TENANT.to_owned(),
        kind: JobKind::GithubOp,
        workspace_id: Some(workspace_id.to_owned()),
        input: json!({
            "source": {"kind": "workspace", "id": workspace_id},
            "output": {
                "repo": REPO,
                "base": "main",
                "branch_prefix": "coding/deliver",
                "branch": "coding/deliver/lane-1",
                "title": "Deliver the workspace",
                "body": "Body",
                "commit_message": "sync the workspace",
                "draft": true,
                "prune": true,
            },
        }),
        timeout_seconds: 60,
        attempts: 1,
        shutdowns: 0,
        tier: coding::job_tier::JobTier::Heavy,
        escalated: false,
        lease_owner: LeaseOwner::new("test-worker/unit"),
    }
}

/// DL.5: a workspace delivery is a full-tree sync against the target base — unchanged files are
/// not re-uploaded, vanished paths become `sha: null` deletions — and an explicit branch is
/// reused across deliveries (one branch, one PR).
#[allow(clippy::too_many_lines)] // reason: one end-to-end delivery journey over two attempts.
#[tokio::test]
async fn a_workspace_delivery_syncs_deletions_and_reuses_an_explicit_branch() {
    let db = TestDb::new().await;
    let stub = Stub::default();
    stub.inner.lock().expect("stub lock").base_tree_listing = vec![
        json!({"path": "keep.txt", "sha": coding::deliver::git_blob_sha1(b"keep\n"), "mode": "100644", "type": "blob"}),
        json!({"path": "old.txt", "sha": coding::deliver::git_blob_sha1(b"old\n"), "mode": "100644", "type": "blob"}),
        json!({"path": "upstream.txt", "sha": coding::deliver::git_blob_sha1(b"upstream\n"), "mode": "100644", "type": "blob"}),
    ];
    let api = serve(stub.clone()).await;
    let app = GitHubApp::with_signer("1", "2", &api, |_| Ok(vec![1u8; 256]));
    let allow = vec![REPO.to_owned()];

    let tree: WorkspaceTree = [
        (
            "keep.txt".to_owned(),
            TreeFile {
                data: b"keep\n".to_vec(),
                executable: false,
                symlink: false,
            },
        ),
        (
            "old.txt".to_owned(),
            TreeFile {
                data: b"old\n".to_vec(),
                executable: false,
                symlink: false,
            },
        ),
    ]
    .into_iter()
    .collect();
    let workspace = workspace_store::create(
        &db.pool,
        TENANT,
        None,
        NewWorkspaceBase {
            kind: "empty",
            repo: None,
            git_ref: None,
            commit: None,
        },
        &WorkspaceTree::new(),
    )
    .await
    .expect("create workspace");
    // A filtered import: `upstream.txt` was not asked for.
    let entries: Vec<String> = tree.keys().cloned().collect();
    workspace_store::import(
        &db.pool,
        TENANT,
        &workspace.id,
        None,
        &tree,
        false,
        Some(&workspace_store::ImportBase {
            repo: REPO,
            git_ref: Some("main"),
            commit: "base-sha",
            root: "",
            entries: &entries,
        }),
    )
    .await
    .expect("import a part of the repository");
    workspace_store::apply(
        &db.pool,
        TENANT,
        &workspace.id,
        Some(2),
        &[
            EditOp::Delete {
                path: "old.txt".to_owned(),
            },
            EditOp::Write {
                path: "new.txt".to_owned(),
                text: Some("v1\n".to_owned()),
                base64: None,
                encoding: None,
                executable: None,
            },
        ],
    )
    .await
    .expect("edit workspace");

    let claim = workspace_claim(&workspace.id);
    let first = execute_with_allowlist(&db.pool, Some(&app), claim.clone(), &allow)
        .await
        .expect("the first workspace delivery succeeds");
    assert_eq!(first["pr_number"], 7);
    assert_eq!(first["branch"], "coding/deliver/lane-1");
    assert_eq!(first["workspaces"][0]["revision"], 3);

    {
        let inner = stub.inner.lock().expect("stub lock");
        let body = inner.tree_bodies.first().expect("one tree POST");
        assert_eq!(body["base_tree"], "base-tree-sha");
        let entries = body["tree"].as_array().expect("entries");
        let paths: Vec<&str> = entries
            .iter()
            .map(|entry| entry["path"].as_str().unwrap())
            .collect();
        assert_eq!(paths, vec!["old.txt", "new.txt"], "keep.txt is unchanged");
        assert!(
            !paths.contains(&"upstream.txt"),
            "a path never imported from the base is not deleted: {paths:?}"
        );
        let deletion = entries
            .iter()
            .find(|entry| entry["path"] == "old.txt")
            .unwrap();
        assert!(deletion["sha"].is_null(), "{deletion}");
        let added = entries
            .iter()
            .find(|entry| entry["path"] == "new.txt")
            .unwrap();
        assert!(added["sha"].as_str().unwrap().starts_with("blob-"));
        assert_eq!(inner.commit_bodies[0]["message"], "sync the workspace");
        assert_eq!(inner.pull_bodies[0]["draft"], true);
        assert_eq!(inner.pull_bodies[0]["head"], "coding/deliver/lane-1");
    }

    // A second delivery on the same explicit branch after an edit reuses the branch and PR.
    workspace_store::apply(
        &db.pool,
        TENANT,
        &workspace.id,
        Some(3),
        &[EditOp::Write {
            path: "new.txt".to_owned(),
            text: Some("v2\n".to_owned()),
            base64: None,
            encoding: None,
            executable: None,
        }],
    )
    .await
    .expect("edit workspace");
    let second = execute_with_allowlist(&db.pool, Some(&app), claim, &allow)
        .await
        .expect("the second workspace delivery succeeds");
    assert_eq!(second["pr_number"], 7);
    assert_eq!(second["workspaces"][0]["revision"], 4);
    {
        let inner = stub.inner.lock().expect("stub lock");
        assert_eq!(inner.ref_updates, 1, "the existing branch was moved");
        assert_eq!(
            inner.commit_bodies[1]["parents"],
            json!([first["head_sha"]]),
            "the second delivery builds on the first"
        );
        assert_eq!(inner.pull_posts, 1, "no second PR was opened");
        assert_eq!(inner.tree_bodies.len(), 2);
    }

    db.finish().await;
}

#[tokio::test]
async fn a_workspace_symlink_is_delivered_as_git_mode_120000_with_target_text() {
    let db = TestDb::new().await;
    let stub = Stub::default();
    let api = serve(stub.clone()).await;
    let app = GitHubApp::with_signer("1", "2", &api, |_| Ok(vec![1u8; 256]));
    let allow = vec![REPO.to_owned()];
    let tree: WorkspaceTree = [
        (
            "target.txt".to_owned(),
            TreeFile {
                data: b"target content\n".to_vec(),
                executable: false,
                symlink: false,
            },
        ),
        (
            "link.txt".to_owned(),
            TreeFile {
                data: b"target.txt".to_vec(),
                executable: false,
                symlink: true,
            },
        ),
    ]
    .into_iter()
    .collect();
    let workspace = workspace_store::create(
        &db.pool,
        TENANT,
        None,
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
    // The workspace has no recorded git base, so this delivery is overlay-only (no prune).
    let mut claim = workspace_claim(&workspace.id);
    claim.input["output"]["prune"] = json!(false);
    let result = execute_with_allowlist(&db.pool, Some(&app), claim, &allow)
        .await
        .expect("symlink delivery succeeds");
    assert_eq!(result["pr_number"], 7);

    {
        let inner = stub.inner.lock().expect("stub lock");
        let entries = inner.tree_bodies[0]["tree"].as_array().expect("entries");
        let link = entries
            .iter()
            .find(|entry| entry["path"] == "link.txt")
            .expect("link entry");
        assert_eq!(link["mode"], "120000", "{link}");
        let target = entries
            .iter()
            .find(|entry| entry["path"] == "target.txt")
            .expect("target entry");
        assert_eq!(target["mode"], "100644", "{target}");
        let decoded_blobs: Vec<Vec<u8>> = inner
            .blob_bodies
            .iter()
            .map(|body| {
                let encoded = body["content"].as_str().expect("blob content");
                coding::workspace::base64_decode(encoded).expect("base64 blob")
            })
            .collect();
        assert_eq!(decoded_blobs.len(), 2, "{decoded_blobs:?}");
        assert!(
            decoded_blobs
                .iter()
                .any(|bytes| bytes.as_slice() == b"target.txt"),
            "the symlink blob carries its target text: {decoded_blobs:?}"
        );
        assert!(
            decoded_blobs
                .iter()
                .any(|bytes| bytes.as_slice() == b"target content\n"),
            "the regular file blob carries its bytes: {decoded_blobs:?}"
        );
    }
    db.finish().await;
}

#[tokio::test]
async fn delivery_filters_paths_and_marks_a_draft_ready() {
    let db = TestDb::new().await;
    let stub = Stub::default();
    let api = serve(stub.clone()).await;
    let app = GitHubApp::with_signer("1", "2", &api, |_| Ok(vec![1u8; 256]));
    let allow = vec![REPO.to_owned()];
    let mut claim = claim_inline(&json!([
        {"path": "target/src/main.rs", "text": "fn main() {}\n"},
        {"path": "sources/billing/app.py", "text": "x = 1\n"}
    ]));
    claim.input["output"]["exclude"] = json!(["sources/**"]);
    claim.input["output"]["draft"] = json!(true);
    claim.input["output"]["mark_ready"] = json!(true);
    let result = execute_with_allowlist(&db.pool, Some(&app), claim, &allow)
        .await
        .expect("filtered delivery succeeds");
    assert_eq!(result["pr_number"], 7);
    {
        let inner = stub.inner.lock().expect("stub lock");
        let entries = inner.tree_bodies[0]["tree"].as_array().expect("entries");
        let paths: Vec<&str> = entries
            .iter()
            .map(|entry| entry["path"].as_str().unwrap())
            .collect();
        assert!(paths.contains(&"target/src/main.rs"), "{paths:?}");
        assert!(
            !paths.iter().any(|p| p.starts_with("sources/")),
            "{paths:?}"
        );
        assert_eq!(inner.graphql_calls, 1, "mark_ready called GraphQL once");
    }
    db.finish().await;
}

/// L1.1: a workspace created from commit A refuses to deliver when the base branch moved to B.
#[tokio::test]
async fn moved_base_refuses() {
    let db = TestDb::new().await;
    let stub = Stub::default();
    stub.inner.lock().expect("stub lock").base_ref_sha = Some("moved-sha".to_owned());
    let api = serve(stub.clone()).await;
    let app = GitHubApp::with_signer("1", "2", &api, |_| Ok(vec![1u8; 256]));
    let allow = vec![REPO.to_owned()];
    let tree: WorkspaceTree = [(
        "a.txt".to_owned(),
        TreeFile {
            data: b"a\n".to_vec(),
            executable: false,

            symlink: false,
        },
    )]
    .into_iter()
    .collect();
    let workspace = workspace_store::create(
        &db.pool,
        TENANT,
        None,
        NewWorkspaceBase {
            kind: "git",
            repo: Some(REPO),
            git_ref: Some("main"),
            commit: Some("base-sha"),
        },
        &tree,
    )
    .await
    .expect("create workspace");

    let error =
        execute_with_allowlist(&db.pool, Some(&app), workspace_claim(&workspace.id), &allow)
            .await
            .expect_err("a moved base must be refused");
    assert_eq!(error.code, "workspace_base_stale");
    {
        let inner = stub.inner.lock().expect("stub lock");
        assert!(inner.tree_bodies.is_empty(), "no tree was written");
        assert!(inner.commit_bodies.is_empty(), "no commit was written");
        assert!(!inner.ref_exists, "no branch was created");
    }
    db.finish().await;
}

/// L1.2: a workspace with no recorded base refuses a prune instead of deleting upstream files.
#[tokio::test]
async fn workspace_without_base_refuses() {
    let db = TestDb::new().await;
    let stub = Stub::default();
    let api = serve(stub.clone()).await;
    let app = GitHubApp::with_signer("1", "2", &api, |_| Ok(vec![1u8; 256]));
    let allow = vec![REPO.to_owned()];
    let workspace = workspace_store::create(
        &db.pool,
        TENANT,
        None,
        NewWorkspaceBase {
            kind: "empty",
            repo: None,
            git_ref: None,
            commit: None,
        },
        &WorkspaceTree::new(),
    )
    .await
    .expect("create workspace");
    let error =
        execute_with_allowlist(&db.pool, Some(&app), workspace_claim(&workspace.id), &allow)
            .await
            .expect_err("prune without a base must be refused");
    assert_eq!(error.code, "workspace_base_missing");
    {
        let inner = stub.inner.lock().expect("stub lock");
        assert!(inner.tree_bodies.is_empty(), "no tree was written");
        assert!(inner.commit_bodies.is_empty(), "no commit was written");
    }
    db.finish().await;
}

/// L1.3: prune deletes only paths imported from the workspace's recorded base.
#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one delivery journey over a partial import.
async fn prune_deletes_only_base_paths() {
    let db = TestDb::new().await;
    let stub = Stub::default();
    stub.inner.lock().expect("stub lock").base_tree_listing = vec![
        json!({"path": "keep.txt", "sha": coding::deliver::git_blob_sha1(b"keep\n"), "mode": "100644", "type": "blob"}),
        json!({"path": "tracked.txt", "sha": coding::deliver::git_blob_sha1(b"tracked\n"), "mode": "100644", "type": "blob"}),
        json!({"path": "upstream.txt", "sha": coding::deliver::git_blob_sha1(b"upstream\n"), "mode": "100644", "type": "blob"}),
    ];
    let api = serve(stub.clone()).await;
    let app = GitHubApp::with_signer("1", "2", &api, |_| Ok(vec![1u8; 256]));
    let allow = vec![REPO.to_owned()];
    let tree: WorkspaceTree = [
        (
            "tracked.txt".to_owned(),
            TreeFile {
                data: b"tracked\n".to_vec(),
                executable: false,

                symlink: false,
            },
        ),
        (
            "keep.txt".to_owned(),
            TreeFile {
                data: b"keep\n".to_vec(),
                executable: false,

                symlink: false,
            },
        ),
    ]
    .into_iter()
    .collect();
    let workspace = workspace_store::create(
        &db.pool,
        TENANT,
        None,
        NewWorkspaceBase {
            kind: "empty",
            repo: None,
            git_ref: None,
            commit: None,
        },
        &WorkspaceTree::new(),
    )
    .await
    .expect("create workspace");
    // A filtered import: `upstream.txt` was not asked for.
    let entries: Vec<String> = tree.keys().cloned().collect();
    workspace_store::import(
        &db.pool,
        TENANT,
        &workspace.id,
        None,
        &tree,
        false,
        Some(&workspace_store::ImportBase {
            repo: REPO,
            git_ref: Some("main"),
            commit: "base-sha",
            root: "",
            entries: &entries,
        }),
    )
    .await
    .expect("import a part of the repository");
    workspace_store::apply(
        &db.pool,
        TENANT,
        &workspace.id,
        Some(2),
        &[EditOp::Delete {
            path: "tracked.txt".to_owned(),
        }],
    )
    .await
    .expect("delete the tracked file");
    workspace_store::apply(
        &db.pool,
        TENANT,
        &workspace.id,
        Some(3),
        &[EditOp::Write {
            path: "added.txt".to_owned(),
            text: Some("added\n".to_owned()),
            base64: None,
            encoding: None,
            executable: None,
        }],
    )
    .await
    .expect("add a file");

    execute_with_allowlist(&db.pool, Some(&app), workspace_claim(&workspace.id), &allow)
        .await
        .expect("the pruned delivery succeeds");
    {
        let inner = stub.inner.lock().expect("stub lock");
        let entries = inner.tree_bodies[0]["tree"].as_array().expect("entries");
        let paths: Vec<&str> = entries
            .iter()
            .map(|entry| entry["path"].as_str().unwrap())
            .collect();
        assert!(paths.contains(&"tracked.txt"), "{paths:?}");
        assert!(paths.contains(&"added.txt"), "{paths:?}");
        assert!(
            !paths.contains(&"upstream.txt"),
            "an upstream path outside the recorded base is not deleted: {paths:?}"
        );
        let tracked = entries
            .iter()
            .find(|entry| entry["path"] == "tracked.txt")
            .unwrap();
        assert!(tracked["sha"].is_null(), "{tracked}");
    }
    db.finish().await;
}

/// L1.4: one combined workspace delivers each imported root to its own repository.
#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one combined-workspace multi-output scenario.
async fn multi_root_outputs_deliver_per_repo() {
    const REPO_A: &str = "fixture/second";
    const REPO_B: &str = "fixture/third";
    let db = TestDb::new().await;
    let stub = Stub::default();
    stub.inner.lock().expect("stub lock").base_tree_listing = ["a.py", "b.py"]
        .map(|path| json!({"path": path, "sha": coding::deliver::git_blob_sha1(b"x = 1\n"), "mode": "100644", "type": "blob"}))
        .to_vec();
    let api = serve(stub.clone()).await;
    let app = GitHubApp::with_signer("1", "2", &api, |_| Ok(vec![1u8; 256]));
    let allow = vec![REPO_A.to_owned(), REPO_B.to_owned()];

    let root_tree: WorkspaceTree = [(
        "Cargo.toml".to_owned(),
        TreeFile {
            data: b"[package]\nname = \"target\"\n".to_vec(),
            executable: false,

            symlink: false,
        },
    )]
    .into_iter()
    .collect();
    let workspace = workspace_store::create(
        &db.pool,
        TENANT,
        None,
        NewWorkspaceBase {
            kind: "empty",
            repo: None,
            git_ref: None,
            commit: None,
        },
        &root_tree,
    )
    .await
    .expect("create workspace");
    for (root, file) in [("sources/a", "a.py"), ("sources/b", "b.py")] {
        let tree: WorkspaceTree = [(
            format!("{root}/{file}"),
            TreeFile {
                data: b"x = 1\n".to_vec(),
                executable: false,

                symlink: false,
            },
        )]
        .into_iter()
        .collect();
        let entries = vec![file.to_owned()];
        workspace_store::import(
            &db.pool,
            TENANT,
            &workspace.id,
            None,
            &tree,
            false,
            Some(&workspace_store::ImportBase {
                repo: if root == "sources/a" { REPO_A } else { REPO_B },
                git_ref: Some("main"),
                commit: "base-sha",
                root,
                entries: &entries,
            }),
        )
        .await
        .expect("import root");
        let edit = EditOp::Write {
            path: format!("{root}/{file}"),
            text: Some("x = 2\n".to_owned()),
            base64: None,
            encoding: None,
            executable: None,
        };
        workspace_store::apply(&db.pool, TENANT, &workspace.id, None, &[edit])
            .await
            .expect("edit the imported file");
    }

    let claim = JobClaim {
        id: JOB_ID.to_owned(),
        tenant_id: TENANT.to_owned(),
        kind: JobKind::GithubOp,
        workspace_id: Some(workspace.id.clone()),
        input: json!({
            "source": {"kind": "workspace", "id": workspace.id},
            "outputs": [
                {"repo": REPO_A, "base": "main", "branch_prefix": "coding/deliver",
                 "title": "A", "root": "sources/a", "commit_message": "deliver a"},
                {"repo": REPO_B, "base": "main", "branch_prefix": "coding/deliver",
                 "title": "B", "root": "sources/b", "commit_message": "deliver b"}
            ],
        }),
        timeout_seconds: 60,
        attempts: 1,
        shutdowns: 0,
        tier: coding::job_tier::JobTier::Heavy,
        escalated: false,
        lease_owner: LeaseOwner::new("test-worker/unit"),
    };
    let result = execute_with_allowlist(&db.pool, Some(&app), claim, &allow)
        .await
        .expect("multi-root delivery succeeds");
    let outputs = result["outputs"].as_array().expect("outputs");
    assert_eq!(outputs.len(), 2);
    assert_eq!(outputs[0]["repo"], REPO_A);
    assert_eq!(outputs[1]["repo"], REPO_B);
    {
        let inner = stub.inner.lock().expect("stub lock");
        for (repo, expected) in [(REPO_A, "a.py"), (REPO_B, "b.py")] {
            let (_, body) = inner
                .tree_requests
                .iter()
                .find(|(target, _)| target == repo)
                .expect("one tree per repository");
            let paths: Vec<&str> = body["tree"]
                .as_array()
                .expect("entries")
                .iter()
                .map(|entry| entry["path"].as_str().unwrap())
                .collect();
            assert_eq!(paths, vec![expected], "{repo}: {paths:?}");
        }
    }
    db.finish().await;
}

/// #103 MRD.1–MRD.3: a delivery selects files by owning root (longest matching root prefix);
/// protected descendant roots are excluded from a writable root's delivery, while delivering a
/// protected root itself is refused before any GitHub call.
#[allow(clippy::too_many_lines)] // reason: three scenarios over the same workspace fixtures.
#[tokio::test]
async fn delivery_selection_by_owning_root() {
    let db = TestDb::new().await;
    let stub = Stub::default();
    stub.inner.lock().expect("stub lock").base_tree_listing = vec![
        json!({"path": "Cargo.toml", "sha": coding::deliver::git_blob_sha1(b"[package]\nname = \"target\"\n"), "mode": "100644", "type": "blob"}),
        json!({"path": "src/main.rs", "sha": coding::deliver::git_blob_sha1(b"fn main() {}\n"), "mode": "100644", "type": "blob"}),
    ];
    let api = serve(stub.clone()).await;
    let app = GitHubApp::with_signer("1", "2", &api, |_| Ok(vec![1u8; 256]));
    let allow = vec![REPO.to_owned()];

    // MRD.1: writable root "" (target repo) + two protected source roots under sources/*.
    let workspace = workspace_store::create(
        &db.pool,
        TENANT,
        None,
        NewWorkspaceBase {
            kind: "git",
            repo: Some(REPO),
            git_ref: Some("main"),
            commit: Some("base-sha"),
        },
        &[
            (
                "Cargo.toml".to_owned(),
                TreeFile {
                    data: b"[package]\nname = \"target\"\n".to_vec(),
                    executable: false,
                    symlink: false,
                },
            ),
            (
                "src/main.rs".to_owned(),
                TreeFile {
                    data: b"fn main() {}\n".to_vec(),
                    executable: false,
                    symlink: false,
                },
            ),
        ]
        .into_iter()
        .collect(),
    )
    .await
    .expect("create target workspace");
    for (root, file) in [("sources/a", "a"), ("sources/b", "b")] {
        let path = format!("{root}/{file}.py");
        let source_repo = format!("source/{file}");
        let tree: WorkspaceTree = [(
            path.clone(),
            TreeFile {
                data: format!("x = '{file}'\n").into_bytes(),
                executable: false,
                symlink: false,
            },
        )]
        .into_iter()
        .collect();
        let entries = vec![format!("{file}.py")];
        workspace_store::import_with_root(
            &db.pool,
            TENANT,
            &workspace.id,
            None,
            &tree,
            false,
            Some(&workspace_store::ImportBase {
                repo: &source_repo,
                git_ref: Some("main"),
                commit: "src-sha",
                root,
                entries: &entries,
            }),
            Some(&workspace_store::ImportRoot {
                root,
                origin_kind: "git",
                repo: Some(&source_repo),
                git_ref: Some("main"),
                commit: Some("src-sha"),
                read_only: true,
            }),
        )
        .await
        .expect("import protected source root");
    }
    workspace_store::apply(
        &db.pool,
        TENANT,
        &workspace.id,
        None,
        &[EditOp::Write {
            path: "src/lib.rs".to_owned(),
            text: Some("pub fn written() {}\n".to_owned()),
            base64: None,
            encoding: None,
            executable: None,
        }],
    )
    .await
    .expect("edit target");

    let claim = workspace_claim(&workspace.id);
    let result = execute_with_allowlist(&db.pool, Some(&app), claim.clone(), &allow)
        .await
        .expect("writable-root delivery succeeds");
    assert_eq!(result["pr_number"], 7);
    {
        let inner = stub.inner.lock().expect("stub lock");
        let body = inner.tree_bodies.last().expect("tree post");
        let paths: Vec<&str> = body["tree"]
            .as_array()
            .expect("entries")
            .iter()
            .map(|entry| entry["path"].as_str().unwrap_or(""))
            .collect();
        assert_eq!(
            paths,
            vec!["src/lib.rs"],
            "only the writable root's change: {paths:?}"
        );
        assert!(
            !paths.iter().any(|path| path.starts_with("sources/")),
            "no protected source file is committed: {paths:?}"
        );
    }

    // MRD.2: delivering a protected root (or a path inside it) is refused before any GitHub call.
    let requests_before = stub.inner.lock().expect("stub lock").requests;
    for output_root in ["sources/a", "sources/a/a.py"] {
        let mut protected_claim = claim.clone();
        protected_claim.input = json!({
            "source": {"kind": "workspace", "id": workspace.id},
            "output": {
                "repo": REPO,
                "base": "main",
                "branch_prefix": "coding/deliver",
                "title": "Deliver protected",
                "body": "Body",
                "root": output_root,
            },
        });
        let error = execute_with_allowlist(&db.pool, Some(&app), protected_claim, &allow)
            .await
            .expect_err("a protected delivery root is refused");
        assert_eq!(
            error.code, "path_protected",
            "root {output_root:?}: {error:?}"
        );
    }
    assert_eq!(
        stub.inner.lock().expect("stub lock").requests,
        requests_before,
        "no GitHub call is made for a refused delivery"
    );

    // MRD.3: protected root sources/a beside a writable root target; output.root target selects
    // only target's own files and pins/prunes at the target root.
    let scoped = workspace_store::create(
        &db.pool,
        TENANT,
        None,
        NewWorkspaceBase {
            kind: "empty",
            repo: None,
            git_ref: None,
            commit: None,
        },
        &WorkspaceTree::new(),
    )
    .await
    .expect("create scoped workspace");
    let target_tree: WorkspaceTree = [(
        "target/Cargo.toml".to_owned(),
        TreeFile {
            data: b"[package]\nname = \"target\"\n".to_vec(),
            executable: false,
            symlink: false,
        },
    )]
    .into_iter()
    .collect();
    let target_entries = vec!["Cargo.toml".to_owned()];
    workspace_store::import_with_root(
        &db.pool,
        TENANT,
        &scoped.id,
        None,
        &target_tree,
        false,
        Some(&workspace_store::ImportBase {
            repo: REPO,
            git_ref: Some("main"),
            commit: "base-sha",
            root: "target",
            entries: &target_entries,
        }),
        Some(&workspace_store::ImportRoot {
            root: "target",
            origin_kind: "git",
            repo: Some(REPO),
            git_ref: Some("main"),
            commit: Some("base-sha"),
            read_only: false,
        }),
    )
    .await
    .expect("import writable target root");
    let source_tree: WorkspaceTree = [(
        "sources/a/a.py".to_owned(),
        TreeFile {
            data: b"x = 'a'\n".to_vec(),
            executable: false,
            symlink: false,
        },
    )]
    .into_iter()
    .collect();
    let source_entries = vec!["a.py".to_owned()];
    workspace_store::import_with_root(
        &db.pool,
        TENANT,
        &scoped.id,
        None,
        &source_tree,
        false,
        Some(&workspace_store::ImportBase {
            repo: "source/a",
            git_ref: Some("main"),
            commit: "src-sha",
            root: "sources/a",
            entries: &source_entries,
        }),
        Some(&workspace_store::ImportRoot {
            root: "sources/a",
            origin_kind: "git",
            repo: Some("source/a"),
            git_ref: Some("main"),
            commit: Some("src-sha"),
            read_only: true,
        }),
    )
    .await
    .expect("import protected source root");
    workspace_store::apply(
        &db.pool,
        TENANT,
        &scoped.id,
        None,
        &[EditOp::Write {
            path: "target/src/lib.rs".to_owned(),
            text: Some("pub fn scoped() {}\n".to_owned()),
            base64: None,
            encoding: None,
            executable: None,
        }],
    )
    .await
    .expect("edit target root");
    let scoped_claim = JobClaim {
        id: "00000000-0000-0000-0000-000000000002".to_owned(),
        tenant_id: TENANT.to_owned(),
        kind: JobKind::GithubOp,
        workspace_id: Some(scoped.id.clone()),
        input: json!({
            "source": {"kind": "workspace", "id": scoped.id},
            "output": {
                "repo": REPO,
                "base": "main",
                "branch_prefix": "coding/deliver",
                "branch": "coding/deliver/lane-2",
                "title": "Deliver target",
                "body": "Body",
                "root": "target",
                "prune": true,
            },
        }),
        timeout_seconds: 60,
        attempts: 1,
        shutdowns: 0,
        tier: coding::job_tier::JobTier::Heavy,
        escalated: false,
        lease_owner: LeaseOwner::new("test-worker/unit"),
    };
    execute_with_allowlist(&db.pool, Some(&app), scoped_claim, &allow)
        .await
        .expect("scoped target delivery succeeds");
    {
        let inner = stub.inner.lock().expect("stub lock");
        let body = inner.tree_bodies.last().expect("tree post");
        let paths: Vec<&str> = body["tree"]
            .as_array()
            .expect("entries")
            .iter()
            .map(|entry| entry["path"].as_str().unwrap_or(""))
            .collect();
        assert_eq!(
            paths,
            vec!["src/lib.rs"],
            "target root change only: {paths:?}"
        );
    }

    db.finish().await;
}

/// COD.DELIVER.ROOT: the delivery contract accepts `root` (confining the delivered paths) and
/// `prune` (deleting base-recorded paths absent from the delivered tree); an escaping root is
/// refused before any GitHub request, and prune is overlay-only for a non-workspace source.
#[tokio::test]
async fn delivery_root_and_prune_contract_is_validated_and_confines_output() {
    let db = TestDb::new().await;
    let stub = Stub::default();
    let api = serve(stub.clone()).await;
    let app = GitHubApp::with_signer("1", "2", &api, |_| Ok(vec![1u8; 256]));
    let allow = vec![REPO.to_owned()];

    let mut bad_claim = claim_inline(&json!([
        {"path": "sub/keep.txt", "text": "keep\n"}
    ]));
    bad_claim.input["output"]["root"] = json!("../escape");
    let error = execute_with_allowlist(&db.pool, Some(&app), bad_claim, &allow)
        .await
        .expect_err("an escaping output root is refused");
    assert_eq!(error.code, "invalid_job_spec");
    assert!(error.message.contains("output.root"), "{}", error.message);
    assert_eq!(stub.inner.lock().expect("stub lock").requests, 0);

    let mut claim = claim_inline(&json!([
        {"path": "sub/keep.txt", "text": "keep\n"},
        {"path": "outside.txt", "text": "outside\n"}
    ]));
    claim.input["output"]["root"] = json!("sub");
    claim.input["output"]["prune"] = json!(true);
    execute_with_allowlist(&db.pool, Some(&app), claim, &allow)
        .await
        .expect("a rooted inline delivery succeeds");
    {
        let inner = stub.inner.lock().expect("stub lock");
        let body = inner.tree_bodies.last().expect("one tree POST");
        let entries = body["tree"].as_array().expect("tree entries");
        let paths: Vec<&str> = entries
            .iter()
            .map(|entry| entry["path"].as_str().expect("entry path"))
            .collect();
        assert_eq!(
            paths,
            vec!["keep.txt"],
            "root confines the delivered paths: {paths:?}"
        );
        assert!(
            entries.iter().all(|entry| !entry["sha"].is_null()),
            "an inline delivery is overlay-only; prune never deletes for a non-workspace source"
        );
    }
    db.finish().await;
}

/// L1.5: a reused PR that is already ready triggers no mark-ready mutation.
#[tokio::test]
async fn mark_ready_already_ready_noop() {
    let db = TestDb::new().await;
    let stub = Stub::default();
    {
        let mut inner = stub.inner.lock().expect("stub lock");
        inner.pull_number = Some(7);
        inner.pull_draft = Some(false);
    }
    let api = serve(stub.clone()).await;
    let app = GitHubApp::with_signer("1", "2", &api, |_| Ok(vec![1u8; 256]));
    let allow = vec![REPO.to_owned()];
    let mut claim = claim_inline(&json!([{"path": "a.txt", "text": "a\n"}]));
    claim.input["output"]["mark_ready"] = json!(true);
    let result = execute_with_allowlist(&db.pool, Some(&app), claim, &allow)
        .await
        .expect("an already-ready PR delivery succeeds");
    assert_eq!(result["pr_number"], 7);
    {
        let inner = stub.inner.lock().expect("stub lock");
        assert_eq!(inner.graphql_calls, 0, "mark_ready must not be called");
        assert_eq!(inner.pull_posts, 0, "the existing PR was reused");
    }
    db.finish().await;
}

/// L1.6a: opt-in delivery across a moved base succeeds when the delivered paths are disjoint
/// from what changed upstream; the commit parents the new tip and preserves upstream files.
#[tokio::test]
async fn moved_base_allowed_when_paths_are_disjoint() {
    let db = TestDb::new().await;
    let stub = Stub::default();
    {
        let mut inner = stub.inner.lock().expect("stub lock");
        inner.base_ref_sha = Some("moved-sha".to_owned());
        inner.base_tree_listing = vec![
            json!({"path": "a.txt", "sha": coding::deliver::git_blob_sha1(b"a\n"), "mode": "100644", "type": "blob"}),
            json!({"path": "up.txt", "sha": coding::deliver::git_blob_sha1(b"up-v1\n"), "mode": "100644", "type": "blob"}),
        ];
        inner.moved_tree_listing = vec![
            json!({"path": "a.txt", "sha": coding::deliver::git_blob_sha1(b"a\n"), "mode": "100644", "type": "blob"}),
            json!({"path": "up.txt", "sha": coding::deliver::git_blob_sha1(b"up-v2\n"), "mode": "100644", "type": "blob"}),
            json!({"path": "extra.txt", "sha": coding::deliver::git_blob_sha1(b"extra\n"), "mode": "100644", "type": "blob"}),
        ];
    }
    let api = serve(stub.clone()).await;
    let app = GitHubApp::with_signer("1", "2", &api, |_| Ok(vec![1u8; 256]));
    let allow = vec![REPO.to_owned()];
    let tree: WorkspaceTree = [("a.txt", "a\n"), ("up.txt", "up-v1\n")]
        .map(|(path, text)| {
            let file = TreeFile {
                data: text.as_bytes().to_vec(),
                executable: false,
                symlink: false,
            };
            (path.to_owned(), file)
        })
        .into_iter()
        .collect();
    let workspace = workspace_store::create(
        &db.pool,
        TENANT,
        None,
        NewWorkspaceBase {
            kind: "git",
            repo: Some(REPO),
            git_ref: Some("main"),
            commit: Some("base-sha"),
        },
        &tree,
    )
    .await
    .expect("create workspace");
    workspace_store::apply(
        &db.pool,
        TENANT,
        &workspace.id,
        Some(1),
        &[EditOp::Write {
            path: "new.txt".to_owned(),
            text: Some("new\n".to_owned()),
            base64: None,
            encoding: None,
            executable: None,
        }],
    )
    .await
    .expect("add a disjoint file");
    let mut claim = workspace_claim(&workspace.id);
    claim.input["output"]["allow_moved_base"] = json!(true);
    let result = execute_with_allowlist(&db.pool, Some(&app), claim, &allow)
        .await
        .expect("a disjoint moved-base delivery succeeds");
    assert_eq!(result["pr_number"], 7);
    {
        let inner = stub.inner.lock().expect("stub lock");
        let body = inner.tree_bodies.first().expect("one tree POST");
        assert_eq!(body["base_tree"], "moved-sha-tree");
        let paths: Vec<&str> = body["tree"]
            .as_array()
            .expect("entries")
            .iter()
            .map(|entry| entry["path"].as_str().unwrap())
            .collect();
        assert_eq!(
            paths,
            vec!["new.txt"],
            "only the changed file is named: {paths:?}"
        );
        assert_eq!(inner.commit_bodies[0]["parents"], json!(["moved-sha"]));
    }
    let base = workspace_store::base_for(&db.pool, TENANT, &workspace.id, REPO, "")
        .await
        .expect("read base")
        .expect("recorded base");
    assert_eq!(
        base.commit, "base-sha",
        "the recorded workspace base is not moved"
    );
    db.finish().await;
}

/// L1.6b: opt-in delivery across a moved base refuses when a delivered path changed upstream.
#[tokio::test]
async fn moved_base_allowed_refuses_overlapping_upstream_change() {
    let db = TestDb::new().await;
    let stub = Stub::default();
    {
        let mut inner = stub.inner.lock().expect("stub lock");
        inner.base_ref_sha = Some("moved-sha".to_owned());
        inner.base_tree_listing = vec![
            json!({"path": "a.txt", "sha": coding::deliver::git_blob_sha1(b"a\n"), "mode": "100644", "type": "blob"}),
            json!({"path": "b.txt", "sha": coding::deliver::git_blob_sha1(b"b-v1\n"), "mode": "100644", "type": "blob"}),
        ];
        inner.moved_tree_listing = vec![
            json!({"path": "a.txt", "sha": coding::deliver::git_blob_sha1(b"a\n"), "mode": "100644", "type": "blob"}),
            json!({"path": "b.txt", "sha": coding::deliver::git_blob_sha1(b"b-v2\n"), "mode": "100644", "type": "blob"}),
        ];
    }
    let api = serve(stub.clone()).await;
    let app = GitHubApp::with_signer("1", "2", &api, |_| Ok(vec![1u8; 256]));
    let allow = vec![REPO.to_owned()];
    let tree: WorkspaceTree = [
        (
            "a.txt".to_owned(),
            TreeFile {
                data: b"a\n".to_vec(),
                executable: false,
                symlink: false,
            },
        ),
        (
            "b.txt".to_owned(),
            TreeFile {
                data: b"b-v1\n".to_vec(),
                executable: false,
                symlink: false,
            },
        ),
    ]
    .into_iter()
    .collect();
    let workspace = workspace_store::create(
        &db.pool,
        TENANT,
        None,
        NewWorkspaceBase {
            kind: "git",
            repo: Some(REPO),
            git_ref: Some("main"),
            commit: Some("base-sha"),
        },
        &tree,
    )
    .await
    .expect("create workspace");
    workspace_store::apply(
        &db.pool,
        TENANT,
        &workspace.id,
        Some(1),
        &[EditOp::Write {
            path: "b.txt".to_owned(),
            text: Some("workspace b\n".to_owned()),
            base64: None,
            encoding: None,
            executable: None,
        }],
    )
    .await
    .expect("edit the conflicting file");
    let mut claim = workspace_claim(&workspace.id);
    claim.input["output"]["allow_moved_base"] = json!(true);
    let error = execute_with_allowlist(&db.pool, Some(&app), claim, &allow)
        .await
        .expect_err("an overlapping moved-base delivery must be refused");
    assert_eq!(error.code, "workspace_base_stale");
    let details = error.details.as_ref().expect("conflict details");
    assert_eq!(details["workspace_base"], "base-sha");
    assert_eq!(details["remote_base"], "moved-sha");
    assert_eq!(details["conflict_paths"], json!(["b.txt"]));
    {
        let inner = stub.inner.lock().expect("stub lock");
        assert_eq!(inner.blob_requests, 0, "no blob was uploaded");
        assert!(inner.tree_bodies.is_empty(), "no tree was written");
        assert!(inner.commit_bodies.is_empty(), "no commit was written");
        assert!(!inner.ref_exists, "no branch was created");
    }
    db.finish().await;
}

/// L1.6c: `allow_moved_base: false` keeps refusing a moved base before any write.
#[tokio::test]
async fn moved_base_refused_when_allow_moved_base_is_false() {
    let db = TestDb::new().await;
    let stub = Stub::default();
    stub.inner.lock().expect("stub lock").base_ref_sha = Some("moved-sha".to_owned());
    let api = serve(stub.clone()).await;
    let app = GitHubApp::with_signer("1", "2", &api, |_| Ok(vec![1u8; 256]));
    let allow = vec![REPO.to_owned()];
    let tree: WorkspaceTree = [(
        "a.txt".to_owned(),
        TreeFile {
            data: b"a\n".to_vec(),
            executable: false,
            symlink: false,
        },
    )]
    .into_iter()
    .collect();
    let workspace = workspace_store::create(
        &db.pool,
        TENANT,
        None,
        NewWorkspaceBase {
            kind: "git",
            repo: Some(REPO),
            git_ref: Some("main"),
            commit: Some("base-sha"),
        },
        &tree,
    )
    .await
    .expect("create workspace");
    let mut claim = workspace_claim(&workspace.id);
    claim.input["output"]["allow_moved_base"] = json!(false);
    let error = execute_with_allowlist(&db.pool, Some(&app), claim, &allow)
        .await
        .expect_err("a moved base is refused when allow_moved_base is false");
    assert_eq!(error.code, "workspace_base_stale");
    let details = error.details.as_ref().expect("stale details");
    assert_eq!(details["workspace_base"], "base-sha");
    assert_eq!(details["remote_base"], "moved-sha");
    assert!(
        details.get("conflict_paths").is_none(),
        "a default refusal carries no conflict_paths: {details}"
    );
    {
        let inner = stub.inner.lock().expect("stub lock");
        assert!(inner.tree_bodies.is_empty(), "no tree was written");
        assert!(inner.commit_bodies.is_empty(), "no commit was written");
        assert!(!inner.ref_exists, "no branch was created");
    }
    db.finish().await;
}

/// L1.6d: opt-in moved-base delivery refuses a prune that deletes a path changed upstream.
#[tokio::test]
async fn moved_base_allowed_refuses_prune_over_upstream_change() {
    let db = TestDb::new().await;
    let stub = Stub::default();
    {
        let mut inner = stub.inner.lock().expect("stub lock");
        inner.base_ref_sha = Some("moved-sha".to_owned());
        inner.base_tree_listing = vec![
            json!({"path": "keep.txt", "sha": coding::deliver::git_blob_sha1(b"keep\n"), "mode": "100644", "type": "blob"}),
            json!({"path": "gone.txt", "sha": coding::deliver::git_blob_sha1(b"gone-v1\n"), "mode": "100644", "type": "blob"}),
        ];
        inner.moved_tree_listing = vec![
            json!({"path": "keep.txt", "sha": coding::deliver::git_blob_sha1(b"keep\n"), "mode": "100644", "type": "blob"}),
            json!({"path": "gone.txt", "sha": coding::deliver::git_blob_sha1(b"gone-v2\n"), "mode": "100644", "type": "blob"}),
        ];
    }
    let api = serve(stub.clone()).await;
    let app = GitHubApp::with_signer("1", "2", &api, |_| Ok(vec![1u8; 256]));
    let allow = vec![REPO.to_owned()];
    let tree: WorkspaceTree = [
        (
            "keep.txt".to_owned(),
            TreeFile {
                data: b"keep\n".to_vec(),
                executable: false,
                symlink: false,
            },
        ),
        (
            "gone.txt".to_owned(),
            TreeFile {
                data: b"gone-v1\n".to_vec(),
                executable: false,
                symlink: false,
            },
        ),
    ]
    .into_iter()
    .collect();
    let workspace = workspace_store::create(
        &db.pool,
        TENANT,
        None,
        NewWorkspaceBase {
            kind: "git",
            repo: Some(REPO),
            git_ref: Some("main"),
            commit: Some("base-sha"),
        },
        &tree,
    )
    .await
    .expect("create workspace");
    workspace_store::apply(
        &db.pool,
        TENANT,
        &workspace.id,
        Some(1),
        &[EditOp::Delete {
            path: "gone.txt".to_owned(),
        }],
    )
    .await
    .expect("delete the upstream-changed file");
    let mut claim = workspace_claim(&workspace.id);
    claim.input["output"]["allow_moved_base"] = json!(true);
    let error = execute_with_allowlist(&db.pool, Some(&app), claim, &allow)
        .await
        .expect_err("a prune over an upstream-changed path must be refused");
    assert_eq!(error.code, "workspace_base_stale");
    let details = error.details.as_ref().expect("conflict details");
    assert_eq!(details["workspace_base"], "base-sha");
    assert_eq!(details["remote_base"], "moved-sha");
    assert_eq!(details["conflict_paths"], json!(["gone.txt"]));
    {
        let inner = stub.inner.lock().expect("stub lock");
        assert_eq!(inner.blob_requests, 0, "no blob was uploaded");
        assert!(inner.tree_bodies.is_empty(), "no tree was written");
        assert!(inner.commit_bodies.is_empty(), "no commit was written");
        assert!(!inner.ref_exists, "no branch was created");
    }
    db.finish().await;
}
