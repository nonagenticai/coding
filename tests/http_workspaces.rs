//! Workspace HTTP tests: create, read, search, apply, diff, caps and tenancy against a real
//! Postgres (schema-isolated per test, like `tests/deliver.rs`). `TEST_DATABASE_URL` is REQUIRED:
//! these tests fail closed, never skip.

use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use tower::ServiceExt;

use coding::github_app::GitHubApp;
use coding::source_archive::{self, PackFile};
use coding::{AppState, app, db, store};

#[path = "support/tenant_seed.rs"]
mod tenant_seed;

const TENANT: &str = "workspace-test";
const OTHER_TENANT: &str = "workspace-other";

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL").expect(
            "TEST_DATABASE_URL must point at a real Postgres 19: workspace tests never skip",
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
        let schema = format!("workspace_{}_{nanos}_{seq}", std::process::id());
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
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn post_json_headers(
    state: &AppState,
    tenant: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Value,
) -> Response {
    let mut request = Request::post(path)
        .header("content-type", "application/json")
        .header("x-tenant-id", tenant);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    app(state.clone())
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap()
}

async fn upload_source(pool: &PgPool, tenant: &str, files: &[(&str, &[u8])]) -> String {
    let packed: Vec<PackFile> = files
        .iter()
        .map(|(path, data)| PackFile {
            path: (*path).to_owned(),
            data: data.to_vec(),
            executable: false,
            symlink: false,
        })
        .collect();
    let blob = source_archive::pack(&packed).expect("pack");
    let sha = source_archive::sha256_hex(&blob);
    store::create_source(
        pool,
        tenant,
        &sha,
        i64::try_from(blob.len()).unwrap(),
        i32::try_from(files.len()).unwrap(),
        &blob,
    )
    .await
    .expect("store source")
}

/// One hand-built tar entry for archive fixtures `pack` would refuse (oversize, hardlink, unsafe
/// symlink).
struct RawEntry<'a> {
    path: &'a str,
    kind: tar::EntryType,
    link: Option<&'a str>,
    data: &'a [u8],
}

fn raw_gzip_archive(entries: &[RawEntry<'_>]) -> Vec<u8> {
    use std::io::Write;
    let mut builder = tar::Builder::new(Vec::new());
    for entry in entries {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(entry.kind);
        header.set_size(u64::try_from(entry.data.len()).expect("fits"));
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        {
            let gnu = header.as_gnu_mut().expect("gnu header");
            let name = entry.path.as_bytes();
            assert!(name.len() < 100, "fixture path must fit a gnu name");
            gnu.name[..name.len()].copy_from_slice(name);
            if let Some(link) = entry.link {
                let link = link.as_bytes();
                assert!(link.len() < 100, "fixture link must fit a gnu name");
                gnu.linkname[..link.len()].copy_from_slice(link);
            }
        }
        header.set_cksum();
        builder
            .append(&header, entry.data)
            .expect("append raw entry");
    }
    let raw = builder.into_inner().expect("tar");
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&raw).expect("gzip raw tar");
    encoder.finish().expect("finish gzip")
}

async fn post_upload_archive(state: &AppState, tenant: &str, archive: Vec<u8>) -> Response {
    app(state.clone())
        .oneshot(
            Request::post("/api/sources")
                .header("content-type", "application/gzip")
                .header("x-tenant-id", tenant)
                .body(Body::from(archive))
                .unwrap(),
        )
        .await
        .unwrap()
}

/// Poll a workspace's status until it is ready or failed (bounded).
async fn wait_workspace_settled(state: &AppState, id: &str) -> Value {
    for _ in 0..400 {
        let resp = post_json(state, TENANT, "/api/workspaces/status", json!({"id": id})).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let status = body_json(resp).await;
        match status["state"].as_str() {
            Some("ready" | "failed") => return status,
            Some("creating") => tokio::time::sleep(std::time::Duration::from_millis(25)).await,
            other => panic!("workspace {id} is {other:?}: {status}"),
        }
    }
    panic!("workspace {id} did not settle in time");
}

/// Poll a workspace's status until it is ready (bounded).
async fn wait_workspace_ready(state: &AppState, id: &str) -> Value {
    let status = wait_workspace_settled(state, id).await;
    assert_eq!(status["state"], "ready", "{status}");
    status
}

async fn create_empty(state: &AppState) -> String {
    let resp = post_json(
        state,
        TENANT,
        "/api/workspaces",
        json!({"from": {"kind": "empty"}}),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["revision"], 1);
    assert_eq!(body["files"], 0);
    body["id"].as_str().expect("id").to_owned()
}

#[allow(clippy::too_many_lines)] // reason: one end-to-end HTTP journey over every workspace route.
#[tokio::test]
async fn lifecycle_apply_read_tree_search_diff_and_conflicts() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state).await;

    // Write two files in one atomic batch.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({
            "id": id,
            "ops": [
                {"op": "write", "path": "src/lib.rs", "text": "pub fn needle() -> i32 {\n    1\n}\n"},
                {"op": "write", "path": "notes.txt", "text": "alpha\nbeta\n"}
            ]
        }),
    )
    .await;
    let status = resp.status();
    let applied = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    assert_eq!(applied["revision"], 2);
    assert_eq!(applied["results"].as_array().unwrap().len(), 2);

    // Read one file and a line range.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "src/lib.rs"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let read = body_json(resp).await;
    assert_eq!(
        read["files"][0]["text"],
        "pub fn needle() -> i32 {\n    1\n}\n"
    );
    assert_eq!(read["files"][0]["line_count"], 3);

    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "notes.txt", "start_line": 2, "end_line": 2}),
    )
    .await;
    let range = body_json(resp).await;
    assert_eq!(range["files"][0]["text"], "beta\n");
    assert_eq!(range["files"][0]["end_line"], 2);

    // Edit, patch, move in one batch.
    let patch = "--- a/notes.txt\n+++ b/notes.txt\n@@ -1,2 +1,3 @@\n alpha\n beta\n+gamma\n";
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({
            "id": id,
            "expected_revision": 2,
            "ops": [
                {"op": "edit", "path": "src/lib.rs", "old_text": "1", "new_text": "42"},
                {"op": "patch", "path": "notes.txt", "diff": patch},
                {"op": "move", "from": "notes.txt", "to": "docs/notes.txt"}
            ]
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["revision"], 3);

    // A stale revision is a 409 that names the current revision, and nothing is applied.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({
            "id": id,
            "expected_revision": 2,
            "ops": [{"op": "write", "path": "stale.txt", "text": "no"}]
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let conflict = body_json(resp).await;
    assert_eq!(conflict["error"]["code"], "revision_conflict");
    assert_eq!(conflict["error"]["details"]["current_revision"], 3);

    // An ambiguous edit is a 409 edit_conflict and the whole batch is rolled back.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({
            "id": id,
            "ops": [
                {"op": "write", "path": "rolled-back.txt", "text": "x"},
                {"op": "edit", "path": "docs/notes.txt", "old_text": "a", "new_text": "z"}
            ]
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(resp).await["error"]["code"], "edit_conflict");

    // Tree shows the rolled-back file is absent and the moved file is present.
    let resp = post_json(&state, TENANT, "/api/workspaces/tree", json!({"id": id})).await;
    let tree = body_json(resp).await;
    let paths: Vec<&str> = tree["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["path"].as_str().unwrap())
        .collect();
    assert_eq!(paths, vec!["docs/notes.txt", "src/lib.rs"]);

    // Search finds a literal and a regex hit.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/search",
        json!({"id": id, "pattern": "needle"}),
    )
    .await;
    let found = body_json(resp).await;
    assert_eq!(found["hits"].as_array().unwrap().len(), 1);
    assert_eq!(found["hits"][0]["path"], "src/lib.rs");
    assert_eq!(found["hits"][0]["line"], 1);

    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/search",
        json!({"id": id, "pattern": "gamma$", "regex": true}),
    )
    .await;
    let found = body_json(resp).await;
    assert_eq!(found["hits"][0]["line"], 3);
    assert_eq!(found["hits"][0]["path"], "docs/notes.txt");

    // Diff against the base snapshot (empty) lists both files.
    let resp = post_json(&state, TENANT, "/api/workspaces/diff", json!({"id": id})).await;
    let diff = body_json(resp).await;
    assert_eq!(diff["files_changed"], 2);
    assert_eq!(diff["added"].as_array().unwrap().len(), 2);
    assert!(diff["diff"].as_str().unwrap().contains("+    42"));

    // A path that escapes the tree is refused.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({"id": id, "ops": [{"op": "write", "path": "../escape", "text": "x"}]}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(resp).await["error"]["code"], "path_invalid");

    // Another tenant sees 404, not 403.
    let resp = post_json(
        &state,
        OTHER_TENANT,
        "/api/workspaces/status",
        json!({"id": id}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "workspace_not_found"
    );

    db.finish().await;
}

/// The route reads the files a test imports, also outside the test support directories, and
/// answers without a job.
///
/// @verify=VT-05
#[tokio::test]
async fn validation_code_judges_the_tests_of_a_workspace_file() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state).await;
    let imports = "from shop.checks import equals\n\ndef test_total():\n    equals(add(1, 2), 3)\n";
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({
            "id": id,
            "ops": [
                {"op": "write", "path": "tests/test_total.py", "text": imports},
                {"op": "write", "path": "src/shop/checks.py",
                 "text": "def equals(left, right):\n    assert left == right\n"},
                {"op": "write", "path": "tests/test_empty.py", "text": "def test_empty():\n    pass\n"},
                {"op": "write", "path": "tests/empty.test.ts", "text": "test('empty', () => {});\n"},
                {"op": "write", "path": "tests/empty.rs", "text": "#[test]\nfn empty() {}\n"}
            ]
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    for (path, expected) in [
        ("tests/test_total.py", "valid"),
        ("tests/test_empty.py", "invalid"),
        ("tests/empty.test.ts", "invalid"),
        ("tests/empty.rs", "invalid"),
    ] {
        let resp = post_json(
            &state,
            TENANT,
            "/api/validation/code",
            json!({"id": id, "file_path": path, "validation_type": "tests"}),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let report = body_json(resp).await;
        assert_eq!(report["status"], expected, "{path}: {report}");
        assert_eq!(report["results"]["tests"]["note"], "tests found: 1");
        if expected == "invalid" {
            let issue = report["results"]["tests"]["issues"][0].as_str();
            assert!(
                issue.is_some_and(|issue| issue.starts_with("warning empty_test: ")),
                "{report}"
            );
        }
    }
    let jobs: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs")
        .fetch_one(&db.pool)
        .await
        .expect("count jobs");
    assert_eq!(jobs, 0);
    db.finish().await;
}

/// A feature file is judged by the file that defines its steps, wherever that file is, in a
/// workspace with more sources than the route reads.
#[tokio::test]
async fn validation_code_judges_a_feature_file_beyond_the_file_cap() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state).await;
    let mut ops: Vec<Value> = (0..250)
        .map(|number| {
            json!({"op": "write", "path": format!("e2e/steps/s{number}.ts"),
                   "text": format!("export const n{number} = {number};\n")})
        })
        .collect();
    ops.push(json!({"op": "write", "path": "e2e/cart.feature",
        "text": "Feature: cart\n  Scenario: total\n    Then I see the total\n"}));
    ops.push(json!({"op": "write", "path": "zz/total.ts",
        "text": "import { Then } from './bdd';\nimport { sum } from './sum';\n\
                 Then('I see the total', async ({ page }) => { await sum(page); });\n"}));
    ops.push(json!({"op": "write", "path": "zz/sum.ts",
        "text": "export async function sum(page) {\n  await expect(page).toHaveText('3');\n}\n"}));
    for ops in ops.chunks(150) {
        let resp = post_json(
            &state,
            TENANT,
            "/api/workspaces/apply",
            json!({"id": id, "ops": ops}),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
    }
    let judge = async || {
        let resp = post_json(
            &state,
            TENANT,
            "/api/validation/code",
            json!({"id": id, "file_path": "e2e/cart.feature", "validation_type": "tests"}),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        body_json(resp).await
    };
    let report = judge().await;
    assert_eq!(report["status"], "valid", "{report}");
    assert_eq!(report["results"]["tests"]["note"], "scenarios found: 1");

    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({"id": id, "ops": [{"op": "write", "path": "zz/sum.ts",
            "text": "export async function sum(page) {\n  await page.click('#sum');\n}\n"}]}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let report = judge().await;
    assert_eq!(report["status"], "invalid", "{report}");
    db.finish().await;
}

#[tokio::test]
async fn upload_workspace_preserves_binary_and_batches_reads() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let files = vec![
        PackFile {
            path: "a.txt".to_owned(),
            data: b"hello\nworld\n".to_vec(),
            executable: false,
            symlink: false,
        },
        PackFile {
            path: "b.txt".to_owned(),
            data: b"second\n".to_vec(),
            executable: true,
            symlink: false,
        },
        PackFile {
            path: "bin.dat".to_owned(),
            data: vec![0, 1, 2, 3],
            executable: false,
            symlink: false,
        },
    ];
    let blob = source_archive::pack(&files).expect("pack");
    let sha = source_archive::sha256_hex(&blob);
    let source_id = store::create_source(
        &db.pool,
        TENANT,
        &sha,
        i64::try_from(blob.len()).unwrap(),
        3,
        &blob,
    )
    .await
    .expect("store source");

    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces",
        json!({"name": "from-upload", "from": {"kind": "upload", "id": source_id}}),
    )
    .await;
    let status = resp.status();
    let created = body_json(resp).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["base_kind"], "upload");
    assert_eq!(created["files"], 3);
    let id = created["id"].as_str().unwrap().to_owned();

    // Binary metadata on read; batch read returns text files.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "paths": ["a.txt", "bin.dat"]}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let read = body_json(resp).await;
    assert_eq!(read["files"][0]["text"], "hello\nworld\n");
    assert_eq!(read["files"][0]["encoding"], "utf-8");
    assert_eq!(read["files"][1]["binary"], true);
    assert!(read["files"][1]["text"].is_null());
    assert_eq!(read["files"][1]["encoding"], "base64");
    assert_eq!(read["files"][1]["data"], "AAECAw==");
    assert_eq!(read["files"][1]["truncated"], false);
    assert_eq!(
        read["files"][1]["sha256"],
        coding::workspace::sha256_hex(&[0, 1, 2, 3])
    );
    assert_eq!(read["files"][1]["symlink"], false);

    // Search skips the binary file.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/search",
        json!({"id": id, "pattern": "second"}),
    )
    .await;
    let found = body_json(resp).await;
    assert_eq!(found["hits"].as_array().unwrap().len(), 1);
    assert_eq!(found["hits"][0]["path"], "b.txt");

    // Tree records the executable bit.
    let resp = post_json(&state, TENANT, "/api/workspaces/tree", json!({"id": id})).await;
    let tree = body_json(resp).await;
    let b = tree["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["path"] == "b.txt")
        .expect("b.txt");
    assert_eq!(b["executable"], true);

    db.finish().await;
}

/// Decode a downloaded gzip tar into `path -> (bytes, mode, symlink target)`. A symlink entry
/// has empty bytes and its target in the third slot.
fn decode_archive(
    bytes: &[u8],
) -> std::collections::BTreeMap<String, (Vec<u8>, u32, Option<String>)> {
    let mut out = std::collections::BTreeMap::new();
    let decoder = flate2::read::GzDecoder::new(bytes);
    let mut archive = tar::Archive::new(decoder);
    for entry in archive.entries().expect("tar entries") {
        let mut entry = entry.expect("tar entry");
        let path = entry
            .path()
            .expect("entry path")
            .to_string_lossy()
            .into_owned();
        let mode = entry.header().mode().expect("entry mode");
        let link = if entry.header().entry_type().is_symlink() {
            entry
                .link_name()
                .expect("link name")
                .map(|name| name.to_string_lossy().into_owned())
        } else {
            None
        };
        let mut data = Vec::new();
        if link.is_none() {
            std::io::Read::read_to_end(&mut entry, &mut data).expect("entry bytes");
        }
        out.insert(path, (data, mode, link));
    }
    out
}

// ─────────────────────────────────────────────────────────────────────────────
// Git import through a stub GitHub API
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Default)]
struct GitStub {
    base: Arc<Mutex<String>>,
    tarball: Arc<Mutex<Vec<u8>>>,
    /// While set, the commit lookup is rate limited with this `Retry-After`.
    throttled: Arc<Mutex<Option<&'static str>>>,
}

async fn serve_git_stub(stub: GitStub) -> String {
    async fn token() -> Json<Value> {
        Json(json!({"token": "installation-token"}))
    }
    async fn commit(State(stub): State<GitStub>) -> Response {
        if let Some(seconds) = *stub.throttled.lock().unwrap() {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [("retry-after", seconds)],
                Json(json!({"message": "API rate limit exceeded"})),
            )
                .into_response();
        }
        Json(json!({"sha": "0123456789abcdef0123456789abcdef01234567"})).into_response()
    }
    async fn tarball(State(stub): State<GitStub>) -> Response {
        let base = stub.base.lock().unwrap().clone();
        let location = format!("{base}/codeload/repo.tar.gz");
        (StatusCode::FOUND, [("location", location)]).into_response()
    }
    async fn codeload(State(stub): State<GitStub>) -> Response {
        let bytes = stub.tarball.lock().unwrap().clone();
        let mut response = bytes.into_response();
        response.headers_mut().insert(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("application/x-gzip"),
        );
        response
    }
    let stub_clone = stub.clone();
    let app = Router::new()
        .route("/app/installations/{id}/access_tokens", post(token))
        .route("/repos/{owner}/{repo}/commits/{ref}", get(commit))
        .route("/repos/{owner}/{repo}/tarball/{sha}", get(tarball))
        .route("/codeload/repo.tar.gz", get(codeload))
        .with_state(stub_clone);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base = format!("http://{addr}");
    *stub.base.lock().unwrap() = base.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    base
}

fn tarball_fixture() -> Vec<u8> {
    let files = vec![
        PackFile {
            path: "repo-0123456/Cargo.toml".to_owned(),
            data: b"[package]\nname = \"fixture\"\n".to_vec(),
            executable: false,
            symlink: false,
        },
        PackFile {
            path: "repo-0123456/src/main.rs".to_owned(),
            data: b"fn main() {}\n".to_vec(),
            executable: false,
            symlink: false,
        },
    ];
    source_archive::pack(&files).expect("pack fixture")
}

#[tokio::test]
async fn git_import_snapshots_an_allowlisted_repository() {
    let db = TestDb::new().await;
    let stub = GitStub::default();
    *stub.tarball.lock().unwrap() = tarball_fixture();
    let api = serve_git_stub(stub).await;
    let github_app = Arc::new(GitHubApp::with_signer("1", "2", &api, |_| {
        Ok(vec![1u8; 256])
    }));
    let mut state = state_for(&db.pool);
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
    state.github_app = Some(github_app);

    // Not allowlisted: refused before any GitHub call.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces",
        json!({"from": {"kind": "git", "repo": "evil/repo", "ref": "main"}}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "source_repo_not_allowed"
    );

    // Allowlisted: the tree is imported with the tarball's root directory stripped.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces",
        json!({"from": {"kind": "git", "repo": "fixture/repo", "ref": "main"}}),
    )
    .await;
    let status = resp.status();
    let created = body_json(resp).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["state"], "creating", "{created}");
    assert_eq!(created["base_kind"], "git");
    assert_eq!(created["base_repo"], "fixture/repo");
    assert_eq!(
        created["base_commit"],
        "0123456789abcdef0123456789abcdef01234567"
    );
    assert_eq!(created["files"], 0);
    let id = created["id"].as_str().unwrap().to_owned();
    let ready = wait_workspace_ready(&state, &id).await;
    assert_eq!(ready["files"], 2, "{ready}");
    assert_eq!(ready["revision"], 1, "{ready}");

    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "src/main.rs"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["files"][0]["text"], "fn main() {}\n");

    db.finish().await;
}

/// A rate limited GitHub is not a missing branch: the create answers retryable with GitHub's
/// `Retry-After`, and the same create succeeds once GitHub answers again.
#[tokio::test]
async fn git_import_under_a_github_rate_limit_is_retryable_not_not_found() {
    let db = TestDb::new().await;
    let stub = GitStub::default();
    *stub.tarball.lock().unwrap() = tarball_fixture();
    *stub.throttled.lock().unwrap() = Some("42");
    let api = serve_git_stub(stub.clone()).await;
    let mut state = state_for(&db.pool);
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
    state.github_app = Some(Arc::new(GitHubApp::with_signer("1", "2", &api, |_| {
        Ok(vec![1u8; 256])
    })));
    let create = json!({"from": {"kind": "git", "repo": "fixture/repo", "ref": "main"}});

    let resp = post_json(&state, TENANT, "/api/workspaces", create.clone()).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(resp.headers()["retry-after"], "42");
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "workspace_git_unavailable", "{body}");
    assert_eq!(body["error"]["retryable"], true, "{body}");
    assert_eq!(body["error"]["details"]["retry_after_seconds"], 42);

    *stub.throttled.lock().unwrap() = None;
    let resp = post_json(&state, TENANT, "/api/workspaces", create).await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let id = body["id"].as_str().expect("workspace id").to_owned();
    let ready = wait_workspace_ready(&state, &id).await;
    assert_eq!(ready["files"], 2, "{ready}");

    db.finish().await;
}

#[test]
fn openapi_documents_the_workspace_surface() {
    let spec = serde_json::to_value(coding::openapi()).expect("openapi");
    for path in [
        "/api/workspaces",
        "/api/workspaces/status",
        "/api/workspaces/tree",
        "/api/workspaces/read",
        "/api/workspaces/blob",
        "/api/workspaces/archive",
        "/api/workspaces/search",
        "/api/workspaces/apply",
        "/api/workspaces/import",
        "/api/workspaces/diff",
        "/api/workspaces/symbols",
        "/api/workspaces/list",
        "/api/workspaces/delete",
        "/api/workspaces/restore",
        "/api/workspaces/revisions",
        "/api/workspaces/checkpoint",
        "/api/workspaces/graph",
        "/api/workspaces/architecture",
        "/api/workspaces/diagrams",
        "/api/workspaces/traceability",
        "/api/workspaces/impact",
        "/api/workspaces/redundancy",
    ] {
        assert!(
            spec["paths"][path]["post"].is_object(),
            "{path} is missing from the OpenAPI document"
        );
    }
    let document = serde_json::to_string(&spec).expect("openapi text");
    for field in ["encoding", "symlink", "existing_skipped", "next_offset"] {
        assert!(
            document.contains(field),
            "{field} missing from the OpenAPI document"
        );
    }
}

#[tokio::test]
async fn git_import_without_an_app_fails_closed() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    // Allowlist rows alone, no App installation row: strict rows-only resolution refuses with the
    // typed installation error before any GitHub call.
    tenant_seed::seed_tenant_allowlists(&db.pool, TENANT, &["fixture/repo"], &[], None, &[]).await;
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces",
        json!({"from": {"kind": "git", "repo": "fixture/repo", "ref": "main"}}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "github_app_not_installed"
    );
    db.finish().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// Import, idempotency, allowlist split
// ─────────────────────────────────────────────────────────────────────────────

#[allow(clippy::too_many_lines)] // reason: one end-to-end HTTP journey over import.
#[tokio::test]
async fn import_merges_sources_with_prefix_filters_replace_and_conflicts() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state).await;

    let first = upload_source(
        &db.pool,
        TENANT,
        &[("a.txt", b"one\n"), ("sub/b.txt", b"bee\n")],
    )
    .await;
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/import",
        json!({"id": id, "from": {"kind": "upload", "id": first}, "prefix": "svc"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_json(resp).await;
    assert_eq!(body["imported"], 2, "{body}");
    assert_eq!(body["existing_skipped"], 0, "{body}");
    assert_eq!(body["skipped"].as_array().unwrap().len(), 0, "{body}");
    assert_eq!(body["revision"], 2, "{body}");
    assert_eq!(body["files"], 2, "{body}");

    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "svc/a.txt"}),
    )
    .await;
    assert_eq!(body_json(resp).await["files"][0]["text"], "one\n");

    // A second import of the same tree without `replace` skips collisions and does not move
    // the revision.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/import",
        json!({"id": id, "from": {"kind": "upload", "id": first}, "prefix": "svc"}),
    )
    .await;
    let body = body_json(resp).await;
    assert_eq!(body["imported"], 0, "{body}");
    assert_eq!(body["existing_skipped"], 2, "{body}");
    assert_eq!(body["skipped"].as_array().unwrap().len(), 0, "{body}");
    assert_eq!(body["revision"], 2, "{body}");

    // A changed tree with `replace` overwrites the collision and adds the new file.
    let second = upload_source(
        &db.pool,
        TENANT,
        &[("a.txt", b"two\n"), ("c.txt", b"three\n")],
    )
    .await;
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/import",
        json!({
            "id": id,
            "from": {"kind": "upload", "id": second},
            "prefix": "svc",
            "replace": true,
            "expected_revision": 2
        }),
    )
    .await;
    let body = body_json(resp).await;
    assert_eq!(body["imported"], 1, "{body}");
    assert_eq!(body["replaced"], 1, "{body}");
    assert_eq!(body["existing_skipped"], 0, "{body}");
    assert_eq!(body["skipped"].as_array().unwrap().len(), 0, "{body}");
    assert_eq!(body["revision"], 3, "{body}");
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "svc/a.txt"}),
    )
    .await;
    assert_eq!(body_json(resp).await["files"][0]["text"], "two\n");

    // Include filter: only the named source path is imported.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/import",
        json!({
            "id": id,
            "from": {"kind": "upload", "id": first},
            "prefix": "only",
            "include": ["a.txt"]
        }),
    )
    .await;
    let body = body_json(resp).await;
    assert_eq!(body["imported"], 1, "{body}");
    let resp = post_json(&state, TENANT, "/api/workspaces/tree", json!({"id": id})).await;
    let tree = body_json(resp).await;
    let paths: Vec<&str> = tree["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["path"].as_str().unwrap())
        .collect();
    assert_eq!(
        paths,
        vec!["only/a.txt", "svc/a.txt", "svc/c.txt", "svc/sub/b.txt"]
    );

    // A stale expected_revision is a 409; another tenant cannot see the upload (404) and an
    // unknown workspace is 404 workspace_not_found.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/import",
        json!({"id": id, "from": {"kind": "upload", "id": first}, "expected_revision": 1}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(resp).await["error"]["code"], "revision_conflict");
    let resp = post_json(
        &state,
        OTHER_TENANT,
        "/api/workspaces/import",
        json!({"id": id, "from": {"kind": "upload", "id": first}}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(body_json(resp).await["error"]["code"], "source_not_found");
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/import",
        json!({
            "id": "00000000-0000-0000-0000-000000000000",
            "from": {"kind": "upload", "id": first}
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "workspace_not_found"
    );

    db.finish().await;
}

#[tokio::test]
async fn workspace_writes_replay_on_idempotency_key() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let create_body = json!({"name": "idem", "from": {"kind": "empty"}});
    let resp = post_json_headers(
        &state,
        TENANT,
        "/api/workspaces",
        &[("idempotency-key", "create-1")],
        create_body.clone(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let first = body_json(resp).await;

    let resp = post_json_headers(
        &state,
        TENANT,
        "/api/workspaces",
        &[("idempotency-key", "create-1")],
        create_body.clone(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    assert_eq!(body_json(resp).await["id"], first["id"]);

    // Same key, different body is a conflict, not a second workspace.
    let resp = post_json_headers(
        &state,
        TENANT,
        "/api/workspaces",
        &[("idempotency-key", "create-1")],
        json!({"name": "other", "from": {"kind": "empty"}}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "idempotency_conflict"
    );

    let id = first["id"].as_str().unwrap().to_owned();
    let apply_body = json!({
        "id": id,
        "ops": [{"op": "write", "path": "a.txt", "text": "hello\n"}]
    });
    let resp = post_json_headers(
        &state,
        TENANT,
        "/api/workspaces/apply",
        &[("idempotency-key", "apply-1")],
        apply_body.clone(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let applied = body_json(resp).await;
    assert_eq!(applied["revision"], 2);

    // Replay returns the same response and does not apply a second time.
    let resp = post_json_headers(
        &state,
        TENANT,
        "/api/workspaces/apply",
        &[("idempotency-key", "apply-1")],
        apply_body,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await, applied);

    // A malformed key is refused before anything runs.
    let resp = post_json_headers(
        &state,
        TENANT,
        "/api/workspaces/apply",
        &[("idempotency-key", "has space")],
        json!({"id": id, "ops": []}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "idempotency_key_invalid"
    );

    db.finish().await;
}

/// Wait until the claim row for `key` exists in this test schema.
async fn wait_for_claim(pool: &PgPool, key: &str) {
    for _ in 0..200 {
        let (count,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM workspace_idempotency WHERE tenant_id = $1 AND key = $2",
        )
        .bind(TENANT)
        .bind(key)
        .fetch_one(pool)
        .await
        .expect("count claims");
        if count == 1 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("the handler never claimed the Idempotency-Key {key}");
}

fn keyed_request(path: &str, key: &str, body: &Value) -> Request<Body> {
    Request::post(path)
        .header("content-type", "application/json")
        .header("x-tenant-id", TENANT)
        .header("idempotency-key", key)
        .body(Body::from(body.to_string()))
        .expect("request")
}

/// A client that disconnects while a keyed mutation is still running must not leave the key in
/// flight: the work finishes in its own task, its answer is stored under the key, and the retry
/// replays that answer instead of answering `409 idempotency_in_flight` or running the work again.
#[tokio::test]
async fn disconnected_keyed_request_finishes_and_replays() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state).await;

    // Hold the workspace row so the keyed apply blocks inside its transaction.
    let mut blocker = db.pool.begin().await.expect("begin blocker");
    sqlx::query(
        "SELECT revision FROM workspaces WHERE id = $2::uuid AND tenant_id = $1 FOR UPDATE",
    )
    .bind(TENANT)
    .bind(&id)
    .fetch_one(&mut *blocker)
    .await
    .expect("lock the workspace row");

    let apply_body = json!({
        "id": id,
        "ops": [{"op": "write", "path": "a.txt", "text": "after reconnect\n"}]
    });
    let in_flight = tokio::spawn(app(state.clone()).oneshot(keyed_request(
        "/api/workspaces/apply",
        "disconnect-1",
        &apply_body,
    )));
    wait_for_claim(&db.pool, "disconnect-1").await;

    // The client goes away: the handler future is dropped mid-request.
    in_flight.abort();
    let _ = in_flight.await;
    blocker.rollback().await.expect("release the blocker");

    // The detached task finishes the work and stores the answer under the key.
    let mut stored = false;
    for _ in 0..200 {
        let (body,): (Option<Value>,) = sqlx::query_as(
            "SELECT body FROM workspace_idempotency WHERE tenant_id = $1 AND key = $2",
        )
        .bind(TENANT)
        .bind("disconnect-1")
        .fetch_one(&db.pool)
        .await
        .expect("read claim");
        if body.is_some() {
            stored = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        stored,
        "the dropped request still finishes and stores its answer under the key"
    );

    // A retry with the same key replays the stored answer; the work exists once.
    let resp = post_json_headers(
        &state,
        TENANT,
        "/api/workspaces/apply",
        &[("idempotency-key", "disconnect-1")],
        apply_body,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["revision"], 2);
    let (revision,): (i64,) = sqlx::query_as("SELECT revision FROM workspaces WHERE id = $1::uuid")
        .bind(&id)
        .fetch_one(&db.pool)
        .await
        .expect("revision");
    assert_eq!(
        revision, 2,
        "the retry must not apply the edit a second time"
    );
    db.finish().await;
}

/// A repeat that arrives while the first request runs is told to wait and send the same again.
///
/// @verify=BD-5
#[tokio::test]
async fn a_repeat_of_a_running_request_may_be_retried() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state).await;
    let mut blocker = db.pool.begin().await.expect("begin blocker");
    sqlx::query("SELECT revision FROM workspaces WHERE id = $1::uuid FOR UPDATE")
        .bind(&id)
        .fetch_one(&mut *blocker)
        .await
        .expect("lock the workspace row");

    let write =
        |text: &str| json!({"id": id, "ops": [{"op": "write", "path": "a.txt", "text": text}]});
    let send = |body: Value| {
        let request = keyed_request("/api/workspaces/apply", "repeat-1", &body);
        app(state.clone()).oneshot(request)
    };
    let first = tokio::spawn(send(write("a\n")));
    wait_for_claim(&db.pool, "repeat-1").await;

    let repeat = send(write("a\n")).await.expect("response");
    assert_eq!(repeat.status(), StatusCode::CONFLICT);
    assert_eq!(repeat.headers()["retry-after"], "10");
    let error = body_json(repeat).await["error"].clone();
    assert_eq!(error["code"], "idempotency_in_flight");
    assert_eq!(error["retryable"], true);
    assert_eq!(error["details"]["retry_after_seconds"], 10);
    let message = error["message"].as_str().expect("message");
    assert!(message.contains("send the same request"), "{message}");

    // Another request under the same key is a mistake that waiting does not solve.
    let other = send(write("b\n")).await.expect("response");
    assert_eq!(other.status(), StatusCode::CONFLICT);
    let error = body_json(other).await["error"].clone();
    assert_eq!(error["code"], "idempotency_conflict");
    assert_eq!(error["retryable"], false);

    blocker.rollback().await.expect("release the blocker");
    let first = first.await.expect("join").expect("response");
    assert_eq!(first.status(), StatusCode::OK);
    let answer = body_json(first).await;
    let replay = send(write("a\n")).await.expect("response");
    assert_eq!(replay.status(), StatusCode::OK);
    assert_eq!(body_json(replay).await, answer);
    db.finish().await;
}

/// Disconnect in the instant the claim is committed: the handler is polled by hand and dropped
/// at the first sight of the claim row, before it can react to its own commit. The work must
/// still run and settle the claim; otherwise the edit is lost and the key answers
/// `idempotency_in_flight` until the claim goes stale.
#[tokio::test]
async fn disconnect_as_soon_as_the_claim_commits_still_settles_it() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state).await;
    let mut request = Box::pin(app(state.clone()).oneshot(keyed_request(
        "/api/workspaces/apply",
        "disconnect-claim",
        &json!({"id": id, "ops": [{"op": "write", "path": "a.txt", "text": "a\n"}]}),
    )));
    let mut claimed = false;
    for _ in 0..1000 {
        let polled =
            std::future::poll_fn(|cx| std::task::Poll::Ready(request.as_mut().poll(cx).is_ready()))
                .await;
        // The row is looked for after every single poll, so the request never runs on past it.
        let (count,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM workspace_idempotency WHERE tenant_id = $1 AND key = $2",
        )
        .bind(TENANT)
        .bind("disconnect-claim")
        .fetch_one(&db.pool)
        .await
        .expect("count claims");
        if count == 1 {
            claimed = true;
            break;
        }
        assert!(!polled, "the request ended without a claim");
    }
    assert!(claimed, "the request never claimed its key");
    drop(request);

    let mut stored = false;
    for _ in 0..200 {
        let (body,): (Option<Value>,) = sqlx::query_as(
            "SELECT body FROM workspace_idempotency WHERE tenant_id = $1 AND key = $2",
        )
        .bind(TENANT)
        .bind("disconnect-claim")
        .fetch_one(&db.pool)
        .await
        .expect("read claim");
        if body.is_some() {
            stored = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(stored, "a claim whose client left is still settled");
    db.finish().await;
}

/// Disconnect after the work committed but before the answer was stored under the key: the
/// detached task still stores the answer, so the retry replays it and the work exists once.
#[tokio::test]
async fn disconnect_after_commit_before_the_answer_is_stored_keeps_the_work_once() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state).await;

    // Block the work on the workspace row, then block the answer write on the claim row, so
    // the disconnect lands after the commit and before the stored answer.
    let mut workspace_blocker = db.pool.begin().await.expect("begin workspace blocker");
    sqlx::query(
        "SELECT revision FROM workspaces WHERE id = $2::uuid AND tenant_id = $1 FOR UPDATE",
    )
    .bind(TENANT)
    .bind(&id)
    .fetch_one(&mut *workspace_blocker)
    .await
    .expect("lock the workspace row");

    let apply_body = json!({
        "id": id,
        "ops": [{"op": "write", "path": "a.txt", "text": "once\n"}]
    });
    let in_flight = tokio::spawn(app(state.clone()).oneshot(keyed_request(
        "/api/workspaces/apply",
        "disconnect-after-commit-1",
        &apply_body,
    )));
    wait_for_claim(&db.pool, "disconnect-after-commit-1").await;
    let mut claim_blocker = db.pool.begin().await.expect("begin claim blocker");
    sqlx::query(
        "SELECT key FROM workspace_idempotency WHERE tenant_id = $1 AND key = $2 FOR UPDATE",
    )
    .bind(TENANT)
    .bind("disconnect-after-commit-1")
    .fetch_one(&mut *claim_blocker)
    .await
    .expect("lock the claim row");

    // Let the work commit; its answer write now waits on the claim row.
    workspace_blocker
        .rollback()
        .await
        .expect("release the workspace row");
    let mut committed = false;
    for _ in 0..200 {
        let (revision,): (i64,) =
            sqlx::query_as("SELECT revision FROM workspaces WHERE id = $1::uuid")
                .bind(&id)
                .fetch_one(&db.pool)
                .await
                .expect("revision");
        if revision == 2 {
            committed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(committed, "the work commits while the answer is blocked");

    // The client disconnects in exactly that window.
    in_flight.abort();
    let _ = in_flight.await;
    claim_blocker
        .rollback()
        .await
        .expect("release the claim row");

    // The detached task still stores the answer.
    let mut stored = false;
    for _ in 0..200 {
        let (body,): (Option<Value>,) = sqlx::query_as(
            "SELECT body FROM workspace_idempotency WHERE tenant_id = $1 AND key = $2",
        )
        .bind(TENANT)
        .bind("disconnect-after-commit-1")
        .fetch_one(&db.pool)
        .await
        .expect("read claim");
        if body.is_some() {
            stored = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        stored,
        "the answer is stored under the key even though the client disconnected after the commit"
    );

    // The retry replays the stored answer and the work exists once.
    let resp = post_json_headers(
        &state,
        TENANT,
        "/api/workspaces/apply",
        &[("idempotency-key", "disconnect-after-commit-1")],
        apply_body,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["revision"], 2);
    let (revision,): (i64,) = sqlx::query_as("SELECT revision FROM workspaces WHERE id = $1::uuid")
        .bind(&id)
        .fetch_one(&db.pool)
        .await
        .expect("revision");
    assert_eq!(
        revision, 2,
        "the retry must not apply the work a second time"
    );
    db.finish().await;
}

#[tokio::test]
async fn workspace_git_import_uses_the_read_allowlist_only() {
    let db = TestDb::new().await;
    let stub = GitStub::default();
    *stub.tarball.lock().unwrap() = tarball_fixture();
    let api = serve_git_stub(stub).await;
    let github_app = Arc::new(GitHubApp::with_signer("1", "2", &api, |_| {
        Ok(vec![1u8; 256])
    }));
    let mut state = state_for(&db.pool);
    let root = tenant_seed::seed_tenant(
        &db.pool,
        TENANT,
        "1",
        "2",
        &[],
        &["fixture/repo"],
        None,
        &[],
    )
    .await;
    state.github_key_root = Some(root.path().to_path_buf());
    state.github_app = Some(github_app);

    // A repository on the delivery (write) allowlist is still refused for import.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces",
        json!({"from": {"kind": "git", "repo": "fixture/repo", "ref": "main"}}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "source_repo_not_allowed"
    );

    // An organisation pattern grants the import.
    tenant_seed::seed_tenant_allowlists(
        &db.pool,
        TENANT,
        &["fixture/*"],
        &["fixture/repo"],
        None,
        &[],
    )
    .await;
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces",
        json!({"from": {"kind": "git", "repo": "fixture/repo", "ref": "main"}}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    db.finish().await;
}

#[tokio::test]
async fn jobs_accept_a_workspace_source_and_reject_foreign_or_stub_kinds() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state).await;
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({"id": id, "ops": [{"op": "write", "path": "Cargo.toml", "text": "[package]\n"}]}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // A workspace-below job is accepted, and the workspace id mirrors into jobs.workspace_id.
    let resp = post_json(
        &state,
        TENANT,
        "/api/jobs",
        json!({
            "kind": "check",
            "input": {"source": {"kind": "workspace", "id": id}},
            "idempotency_key": "ws-job-1"
        }),
    )
    .await;
    let status = resp.status();
    let job = body_json(resp).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{job}");
    assert_eq!(job["workspace_id"], id);

    // The same workspace id is 404 to another tenant before any row exists.
    let resp = post_json(
        &state,
        OTHER_TENANT,
        "/api/jobs",
        json!({"kind": "check", "input": {"source": {"kind": "workspace", "id": id}}}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "workspace_not_found"
    );

    // Evaluate requires a workspace source and an evaluate object.
    let resp = post_json(
        &state,
        TENANT,
        "/api/jobs",
        json!({
            "kind": "evaluate",
            "input": {"source": {"kind": "workspace", "id": id}, "evaluate": {}}
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    let resp = post_json(
        &state,
        TENANT,
        "/api/jobs",
        json!({
            "kind": "evaluate",
            "input": {
                "source": {"kind": "inline", "files": [{"path": "a.txt", "text": "x"}]},
                "evaluate": {}
            }
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(resp).await["error"]["code"], "invalid_job_input");

    // `parity_perf` stays refused at create; the schema/behaviour kinds validate their contract.
    let resp = post_json(
        &state,
        TENANT,
        "/api/jobs",
        json!({"kind": "parity_perf", "input": {"sources": []}}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "unsupported_job_kind"
    );
    for kind in ["parity_schema", "parity_behaviour"] {
        let resp = post_json(
            &state,
            TENANT,
            "/api/jobs",
            json!({"kind": kind, "input": {"sources": []}}),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{kind}");
        assert_eq!(
            body_json(resp).await["error"]["code"],
            "invalid_job_input",
            "{kind}"
        );
    }
    db.finish().await;
}

#[allow(clippy::too_many_lines)] // reason: one end-to-end fixture over upload, import report and symlink read.
#[tokio::test]
async fn import_skips_oversize_and_unsupported_entries_and_rejects_malformed() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let big = vec![0u8; usize::try_from(coding::limits::MAX_FILE_BYTES).unwrap() + 1];
    let archive = raw_gzip_archive(&[
        RawEntry {
            path: "ok.txt",
            kind: tar::EntryType::Regular,
            link: None,
            data: b"ok\n",
        },
        RawEntry {
            path: "big.bin",
            kind: tar::EntryType::Regular,
            link: None,
            data: &big,
        },
        RawEntry {
            path: "hard.txt",
            kind: tar::EntryType::Link,
            link: Some("ok.txt"),
            data: b"",
        },
        RawEntry {
            path: "link.txt",
            kind: tar::EntryType::Symlink,
            link: Some("ok.txt"),
            data: b"",
        },
        RawEntry {
            path: "escape",
            kind: tar::EntryType::Symlink,
            link: Some("../outside"),
            data: b"",
        },
    ]);
    let resp = post_upload_archive(&state, TENANT, archive).await;
    let status = resp.status();
    let created = body_json(resp).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["files"], 2, "ok.txt and link.txt land: {created}");
    let source_id = created["id"].as_str().expect("source id").to_owned();

    let id = create_empty(&state).await;
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/import",
        json!({
            "id": id,
            "from": {"kind": "upload", "id": source_id},
            "prefix": "repo"
        }),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["imported"], 2, "{body}");
    let skipped = body["skipped"].as_array().expect("skipped array");
    assert_eq!(skipped.len(), 3, "{body}");
    assert_eq!(skipped[0]["path"], "repo/big.bin");
    assert_eq!(skipped[0]["reason"], "too_large");
    assert_eq!(
        skipped[0]["size"].as_u64(),
        Some(coding::limits::MAX_FILE_BYTES + 1)
    );
    assert_eq!(skipped[1]["path"], "repo/escape");
    assert_eq!(skipped[1]["reason"], "unsafe_symlink");
    assert_eq!(
        skipped[1]["size"].as_u64(),
        Some(u64::try_from("../outside".len()).unwrap())
    );
    assert_eq!(skipped[2]["path"], "repo/hard.txt");
    assert_eq!(skipped[2]["reason"], "unsupported_type");

    // The safe relative symlink is stored and read as its target text.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "repo/link.txt"}),
    )
    .await;
    let status = resp.status();
    let read = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["files"][0]["symlink"], true);
    assert_eq!(read["files"][0]["binary"], false);
    assert_eq!(read["files"][0]["text"], "ok.txt");
    assert_eq!(read["files"][0]["encoding"], "utf-8");

    let resp = post_json(&state, TENANT, "/api/workspaces/tree", json!({"id": id})).await;
    let tree = body_json(resp).await;
    let link = tree["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["path"] == "repo/link.txt")
        .expect("link entry");
    assert_eq!(link["symlink"], true);
    assert_eq!(link["mode"], "120000");
    let ok = tree["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["path"] == "repo/ok.txt")
        .expect("ok entry");
    assert_eq!(ok["mode"], "100644");

    // A malformed archive fails the whole import and leaves the workspace unchanged.
    let malformed = store::create_source(
        &db.pool,
        TENANT,
        &coding::workspace::sha256_hex(b"not a gzip archive"),
        18,
        1,
        b"not a gzip archive",
    )
    .await
    .expect("store malformed source");
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/import",
        json!({"id": id, "from": {"kind": "upload", "id": malformed}}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let status = post_json(&state, TENANT, "/api/workspaces/status", json!({"id": id})).await;
    let meta = body_json(status).await;
    assert_eq!(meta["revision"], 2, "{meta}");
    assert_eq!(meta["files"], 2, "{meta}");
    db.finish().await;
}

#[allow(clippy::too_many_lines)] // reason: one end-to-end git tarball fixture with symlinks and skips.
#[tokio::test]
async fn git_import_records_safe_symlinks_skips_unsafe_and_keeps_the_job_marker() {
    let db = TestDb::new().await;
    let archive = raw_gzip_archive(&[
        RawEntry {
            path: "repo-abc/ok.txt",
            kind: tar::EntryType::Regular,
            link: None,
            data: b"ok\n",
        },
        RawEntry {
            path: "repo-abc/dir/link.txt",
            kind: tar::EntryType::Symlink,
            link: Some("../ok.txt"),
            data: b"",
        },
        RawEntry {
            path: "repo-abc/escape",
            kind: tar::EntryType::Symlink,
            link: Some("../outside"),
            data: b"",
        },
        RawEntry {
            path: "repo-abc/hard",
            kind: tar::EntryType::Link,
            link: Some("ok.txt"),
            data: b"",
        },
    ]);
    let stub = GitStub::default();
    *stub.tarball.lock().unwrap() = archive;
    let api = serve_git_stub(stub.clone()).await;
    let github_app = Arc::new(GitHubApp::with_signer("1", "2", &api, |_| {
        Ok(vec![1u8; 256])
    }));
    let mut state = state_for(&db.pool);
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
    state.github_app = Some(github_app);
    let id = create_empty(&state).await;

    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/import",
        json!({"id": id, "from": {"kind": "git", "repo": "fixture/repo", "ref": "main"}}),
    )
    .await;
    let status = resp.status();
    let accepted = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{accepted}");
    assert_eq!(accepted["state"], "creating", "{accepted}");
    let ready = wait_workspace_ready(&state, &id).await;
    assert_eq!(ready["files"], 2, "{ready}");
    let skipped = ready["ingest"]["skipped"]
        .as_array()
        .expect("ingest skipped");
    assert_eq!(skipped.len(), 2, "{ready}");
    let escape = skipped
        .iter()
        .find(|entry| entry["path"] == "escape")
        .expect("escape skipped");
    assert_eq!(escape["reason"], "unsafe_symlink", "{ready}");
    let hard = skipped
        .iter()
        .find(|entry| entry["path"] == "hard")
        .expect("hard skipped");
    assert_eq!(hard["reason"], "unsupported_type", "{ready}");

    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "dir/link.txt"}),
    )
    .await;
    let read = body_json(resp).await;
    assert_eq!(read["files"][0]["text"], "../ok.txt");
    assert_eq!(read["files"][0]["symlink"], true);

    let resp = post_json(&state, TENANT, "/api/workspaces/diff", json!({"id": id})).await;
    let diff = body_json(resp).await;
    let added: Vec<&str> = diff["added"]
        .as_array()
        .unwrap()
        .iter()
        .map(|path| path.as_str().unwrap())
        .collect();
    assert_eq!(added, vec!["dir/link.txt", "ok.txt"]);
    assert!(
        diff["diff"].as_str().unwrap().contains("../ok.txt"),
        "{diff}"
    );

    // Malformed git tarball fails whole; the workspace keeps its tree and revision.
    *stub.tarball.lock().unwrap() = b"not a gzip archive".to_vec();
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/import",
        json!({"id": id, "from": {"kind": "git", "repo": "fixture/repo", "ref": "main"}}),
    )
    .await;
    let status = resp.status();
    let accepted = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{accepted}");
    assert_eq!(accepted["state"], "creating", "{accepted}");
    let settled = wait_workspace_settled(&state, &id).await;
    assert_eq!(settled["state"], "ready", "{settled}");
    assert_eq!(settled["ingest"]["state"], "failed", "{settled}");
    assert_eq!(settled["revision"], 2, "{settled}");
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "ok.txt"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["files"][0]["text"], "ok\n");
    db.finish().await;
}

/// A repository tarball with `files` distinct good entries followed by a repeated path: the
/// archive is refused whole, after the first blob batch was already inserted into the
/// transaction.
fn duplicate_path_tarball(files: usize) -> Vec<u8> {
    use std::io::Write;
    let mut builder = tar::Builder::new(Vec::new());
    for index in 0..files {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        let data = format!("ok {index}\n");
        header.set_size(u64::try_from(data.len()).expect("fits"));
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        builder
            .append_data(
                &mut header,
                format!("repo-bad/file{index}.txt"),
                data.as_bytes(),
            )
            .expect("append");
    }
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(4);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    builder
        .append_data(&mut header, "repo-bad/file0.txt", &b"dup\n"[..])
        .expect("append duplicate");
    let raw = builder.into_inner().expect("tar");
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&raw).expect("gzip raw tar");
    encoder.finish().expect("finish gzip")
}

#[allow(clippy::too_many_lines)] // reason: one streamed multi-file import plus one rollback assertion.
#[tokio::test]
async fn git_import_streams_a_multi_file_tree_and_rolls_back_a_broken_one() {
    let db = TestDb::new().await;
    let stub = GitStub::default();
    let files: Vec<PackFile> = (0..700)
        .map(|index| PackFile {
            path: format!("repo-big/dir{}/file{index}.txt", index % 10),
            data: format!("file {index}\n").repeat(300).into_bytes(),
            executable: index == 0,
            symlink: false,
        })
        .collect();
    let expected_bytes: i64 = files
        .iter()
        .map(|file| i64::try_from(file.data.len()).unwrap_or(0))
        .sum();
    *stub.tarball.lock().unwrap() = source_archive::pack(&files).expect("pack large fixture");
    let api = serve_git_stub(stub.clone()).await;
    let github_app = Arc::new(GitHubApp::with_signer("1", "2", &api, |_| {
        Ok(vec![1u8; 256])
    }));
    let mut state = state_for(&db.pool);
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
    state.github_app = Some(github_app);

    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces",
        json!({"from": {"kind": "git", "repo": "fixture/repo", "ref": "main"}}),
    )
    .await;
    let status = resp.status();
    let created = body_json(resp).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["state"], "creating", "{created}");
    let id = created["id"].as_str().expect("workspace id").to_owned();
    let ready = wait_workspace_ready(&state, &id).await;
    assert_eq!(ready["files"], 700, "{ready}");
    assert_eq!(ready["bytes"], expected_bytes, "{ready}");

    // Contents arrive intact across the streamed blob batches.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "dir3/file3.txt"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        body_json(resp).await["files"][0]["text"],
        "file 3\n".repeat(300)
    );

    // Every distinct blob landed once and every file row was written.
    let blobs: (i64,) = sqlx::query_as("SELECT count(*) FROM workspace_blobs WHERE tenant_id = $1")
        .bind(TENANT)
        .fetch_one(&db.pool)
        .await
        .expect("blob count");
    assert_eq!(blobs.0, 700);
    let rows: (i64,) = sqlx::query_as(
        "SELECT count(*) FROM workspace_files WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(TENANT)
    .bind(&id)
    .fetch_one(&db.pool)
    .await
    .expect("file count");
    assert_eq!(rows.0, 700);

    // A tarball valid until a repeated path fails the whole ingest after a blob batch (512
    // files) was already staged: the workspace ends failed and exposes no partial tree.
    *stub.tarball.lock().unwrap() = duplicate_path_tarball(600);
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces",
        json!({"from": {"kind": "git", "repo": "fixture/repo", "ref": "main"}}),
    )
    .await;
    let status = resp.status();
    let failed = body_json(resp).await;
    assert_eq!(status, StatusCode::CREATED, "{failed}");
    assert_eq!(failed["state"], "creating", "{failed}");
    let failed_id = failed["id"].as_str().expect("workspace id").to_owned();
    let settled = wait_workspace_settled(&state, &failed_id).await;
    assert_eq!(settled["state"], "failed", "{settled}");
    assert_eq!(settled["error_code"], "workspace_invalid", "{settled}");
    let failed_rows: (i64,) = sqlx::query_as(
        "SELECT count(*) FROM workspace_files WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(TENANT)
    .bind(&failed_id)
    .fetch_one(&db.pool)
    .await
    .expect("failed file count");
    assert_eq!(failed_rows.0, 0, "the failed ingest must expose no files");
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": failed_id, "path": "dir0/file0.txt"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    db.finish().await;
}

#[allow(clippy::too_many_lines)] // reason: one sequence over inline-read base64 and chunked blob access.
#[tokio::test]
async fn binary_read_and_blob_chunks() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state).await;
    let big_len = coding::workspace::MAX_READ_FILE_BYTES + 100;
    let big: Vec<u8> = (0..big_len)
        .map(|index| u8::try_from(index % 251).expect("fits in u8"))
        .collect();
    let big_sha = coding::workspace::sha256_hex(&big);
    let big_b64 = coding::workspace::base64_encode(&big);
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({"id": id, "ops": [
            {"op": "write", "path": "small.bin", "base64": "AAECAw=="},
            {"op": "write", "path": "big.bin", "base64": big_b64}
        ]}),
    )
    .await;
    let status = resp.status();
    let applied = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{applied}");

    // Inline read: binary <= 512 KiB is full base64; larger is the capped prefix with truncated.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "big.bin"}),
    )
    .await;
    let status = resp.status();
    let read = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    let file = &read["files"][0];
    assert_eq!(file["binary"], true);
    assert_eq!(file["encoding"], "base64");
    assert_eq!(file["truncated"], true);
    assert_eq!(file["size"].as_u64(), Some(u64::try_from(big_len).unwrap()));
    assert_eq!(file["sha256"].as_str(), Some(big_sha.as_str()));
    let prefix = coding::workspace::base64_decode(file["data"].as_str().unwrap()).unwrap();
    assert_eq!(prefix, &big[..coding::workspace::MAX_READ_FILE_BYTES]);

    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "small.bin"}),
    )
    .await;
    let read = body_json(resp).await;
    assert_eq!(read["files"][0]["encoding"], "base64");
    assert_eq!(read["files"][0]["data"], "AAECAw==");
    assert_eq!(read["files"][0]["truncated"], false);

    // Without a length a blob read stays small and says how to continue.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/blob",
        json!({"id": id, "path": "big.bin"}),
    )
    .await;
    let head = body_json(resp).await;
    assert_eq!(head["length"], 65_536);
    assert_eq!(head["truncated"], true);
    assert_eq!(head["next_offset"], 65_536);

    // Blob route: offset/length chunks with base64 and next_offset.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/blob",
        json!({"id": id, "path": "big.bin", "offset": 0, "length": 300_000}),
    )
    .await;
    let status = resp.status();
    let first = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["encoding"], "base64");
    assert_eq!(first["offset"], 0);
    assert_eq!(first["length"], 300_000);
    assert_eq!(first["truncated"], true);
    assert_eq!(first["next_offset"], 300_000);
    let first_bytes = coding::workspace::base64_decode(first["data"].as_str().unwrap()).unwrap();
    assert_eq!(first_bytes, &big[..300_000]);

    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/blob",
        json!({"id": id, "path": "big.bin", "offset": 300_000, "length": 300_000}),
    )
    .await;
    let last = body_json(resp).await;
    assert_eq!(last["truncated"], false);
    assert!(last["next_offset"].is_null());
    let last_bytes = coding::workspace::base64_decode(last["data"].as_str().unwrap()).unwrap();
    assert_eq!(last_bytes, &big[300_000..]);

    // Small file chunking and boundary errors.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/blob",
        json!({"id": id, "path": "small.bin", "offset": 0, "length": 2}),
    )
    .await;
    let chunk = body_json(resp).await;
    assert_eq!(chunk["data"], "AAE=");
    assert_eq!(chunk["truncated"], true);
    assert_eq!(chunk["next_offset"], 2);
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/blob",
        json!({"id": id, "path": "small.bin", "offset": 2, "length": 2}),
    )
    .await;
    let chunk = body_json(resp).await;
    assert_eq!(chunk["data"], "AgM=");
    assert_eq!(chunk["truncated"], false);

    for bad in [
        json!({"id": id, "path": "small.bin", "offset": 5, "length": 1}),
        json!({"id": id, "path": "small.bin", "offset": 0, "length": 0}),
        json!({"id": id, "path": "small.bin", "offset": 0, "length": coding::workspace::MAX_WORKSPACE_FILE_BYTES + 1}),
    ] {
        let resp = post_json(&state, TENANT, "/api/workspaces/blob", bad.clone()).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(body_json(resp).await["error"]["code"], "workspace_invalid");
    }
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/blob",
        json!({"id": id, "path": "missing.bin"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(body_json(resp).await["error"]["code"], "file_not_found");
    db.finish().await;
}

#[allow(clippy::too_many_lines)] // reason: one end-to-end sequence over historical read, blob and refusal shapes.
#[tokio::test]
async fn historical_revision_read_and_blob() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state).await;

    // r2: text, unchanged, soon-deleted, binary and executable files.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({"id": id, "ops": [
            {"op": "write", "path": "a.txt", "text": "v1\n"},
            {"op": "write", "path": "unchanged.txt", "text": "same\n"},
            {"op": "write", "path": "gone.txt", "text": "old-gone\n"},
            {"op": "write", "path": "bin.dat", "base64": "AAECAw=="},
            {"op": "write", "path": "run.sh", "text": "#!/bin/sh\necho v1\n", "executable": true}
        ]}),
    )
    .await;
    let status = resp.status();
    let applied = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    assert_eq!(applied["revision"], 2);

    // r3: change a.txt and bin.dat, delete gone.txt, add later.txt.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({"id": id, "ops": [
            {"op": "write", "path": "a.txt", "text": "v2\n"},
            {"op": "write", "path": "bin.dat", "base64": "BAUGBw=="},
            {"op": "delete", "path": "gone.txt"},
            {"op": "write", "path": "later.txt", "text": "new\n"}
        ]}),
    )
    .await;
    let status = resp.status();
    let applied = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    assert_eq!(applied["revision"], 3);

    // A changed file reads old bytes at r2 and new bytes at the current tree.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "a.txt", "revision": 2}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let old = body_json(resp).await;
    assert_eq!(old["files"][0]["text"], "v1\n", "{old}");
    assert_eq!(
        old["files"][0]["sha256"],
        coding::workspace::sha256_hex(b"v1\n")
    );
    let current = body_json(
        post_json(
            &state,
            TENANT,
            "/api/workspaces/read",
            json!({"id": id, "path": "a.txt"}),
        )
        .await,
    )
    .await;
    assert_eq!(current["files"][0]["text"], "v2\n");

    // Line ranges and the executable bit apply to the historical bytes.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "run.sh", "revision": 2, "start_line": 2}),
    )
    .await;
    let run = body_json(resp).await;
    assert_eq!(run["files"][0]["text"], "echo v1\n", "{run}");
    assert_eq!(run["files"][0]["executable"], true);

    // An unchanged file returns the same bytes at both revisions.
    for request in [
        json!({"id": id, "path": "unchanged.txt", "revision": 2}),
        json!({"id": id, "path": "unchanged.txt", "revision": 3}),
    ] {
        let resp = post_json(&state, TENANT, "/api/workspaces/read", request).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_json(resp).await["files"][0]["text"], "same\n");
    }

    // A file deleted in r3 is still readable (and blob-readable) at r2, and gone now.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "gone.txt", "revision": 2}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["files"][0]["text"], "old-gone\n");
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/blob",
        json!({"id": id, "path": "gone.txt", "revision": 2}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let gone_blob = body_json(resp).await;
    assert_eq!(
        coding::workspace::base64_decode(gone_blob["data"].as_str().unwrap()).unwrap(),
        b"old-gone\n"
    );
    for route in ["/api/workspaces/read", "/api/workspaces/blob"] {
        let resp = post_json(&state, TENANT, route, json!({"id": id, "path": "gone.txt"})).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{route}");
        assert_eq!(body_json(resp).await["error"]["code"], "file_not_found");
    }

    // A file added in r3 does not exist at r2; revision 0 is the empty base snapshot.
    for revision in [2, 0] {
        let resp = post_json(
            &state,
            TENANT,
            "/api/workspaces/read",
            json!({"id": id, "path": "later.txt", "revision": revision}),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "revision {revision}");
        assert_eq!(body_json(resp).await["error"]["code"], "file_not_found");
    }
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "a.txt", "revision": 0}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(body_json(resp).await["error"]["code"], "file_not_found");

    // Batch reads resolve every path at the requested revision.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "paths": ["a.txt", "gone.txt"], "revision": 2}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let batch = body_json(resp).await;
    let files = batch["files"].as_array().expect("files");
    assert_eq!(files.len(), 2, "{batch}");
    assert_eq!(files[0]["path"], "a.txt");
    assert_eq!(files[0]["text"], "v1\n");
    assert_eq!(files[1]["path"], "gone.txt");
    assert_eq!(files[1]["text"], "old-gone\n");

    // Binary inline read and paged blob chunks keep base64 at the historical revision.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "bin.dat", "revision": 2}),
    )
    .await;
    let read = body_json(resp).await;
    assert_eq!(read["files"][0]["binary"], true, "{read}");
    assert_eq!(read["files"][0]["encoding"], "base64");
    assert_eq!(read["files"][0]["data"], "AAECAw==");
    assert_eq!(read["files"][0]["truncated"], false);
    assert_eq!(
        read["files"][0]["sha256"],
        coding::workspace::sha256_hex(&[0_u8, 1, 2, 3])
    );

    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/blob",
        json!({"id": id, "path": "bin.dat", "revision": 2, "offset": 1, "length": 2}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let chunk = body_json(resp).await;
    assert_eq!(chunk["encoding"], "base64");
    assert_eq!(chunk["data"], "AQI=", "{chunk}");
    assert_eq!(chunk["offset"], 1);
    assert_eq!(chunk["length"], 2);
    assert_eq!(chunk["size"], 4);
    assert_eq!(chunk["truncated"], true);
    assert_eq!(chunk["next_offset"], 3);
    assert_eq!(
        chunk["sha256"],
        coding::workspace::sha256_hex(&[0_u8, 1, 2, 3])
    );
    // The current tree still serves the newer bytes.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/blob",
        json!({"id": id, "path": "bin.dat", "offset": 0, "length": 4}),
    )
    .await;
    assert_eq!(body_json(resp).await["data"], "BAUGBw==");

    // Missing revision: typed 404 on both routes.
    for route in ["/api/workspaces/read", "/api/workspaces/blob"] {
        let resp = post_json(
            &state,
            TENANT,
            route,
            json!({"id": id, "path": "a.txt", "revision": 99}),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{route}");
        assert_eq!(
            body_json(resp).await["error"]["code"],
            "revision_not_found",
            "{route}"
        );
    }
    // Negative revision: typed 400.
    for route in ["/api/workspaces/read", "/api/workspaces/blob"] {
        let resp = post_json(
            &state,
            TENANT,
            route,
            json!({"id": id, "path": "a.txt", "revision": -1}),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{route}");
        assert_eq!(
            body_json(resp).await["error"]["code"],
            "workspace_invalid",
            "{route}"
        );
    }
    // Tenant isolation: another tenant sees workspace_not_found even with a valid revision.
    for route in ["/api/workspaces/read", "/api/workspaces/blob"] {
        let resp = post_json(
            &state,
            OTHER_TENANT,
            route,
            json!({"id": id, "path": "a.txt", "revision": 2}),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{route}");
        assert_eq!(
            body_json(resp).await["error"]["code"],
            "workspace_not_found",
            "{route}"
        );
    }
    // Missing path at an existing revision.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/blob",
        json!({"id": id, "path": "missing.txt", "revision": 2}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(body_json(resp).await["error"]["code"], "file_not_found");

    db.finish().await;
}

#[allow(clippy::too_many_lines)] // reason: one end-to-end sequence over historical symlink, executable, binary and blob fixtures.
#[tokio::test]
async fn historical_read_preserves_binary_executable_and_symlink() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let mut tree = coding::workspace::Tree::new();
    tree.insert(
        "target.txt".to_owned(),
        coding::workspace::TreeFile::regular(b"target\n".to_vec(), false),
    );
    tree.insert(
        "link.txt".to_owned(),
        coding::workspace::TreeFile::link("target.txt"),
    );
    tree.insert(
        "run.sh".to_owned(),
        coding::workspace::TreeFile::regular(b"#!/bin/sh\n".to_vec(), true),
    );
    tree.insert(
        "bin.dat".to_owned(),
        coding::workspace::TreeFile::regular(vec![0, 1, 2, 3], false),
    );
    let workspace = coding::workspace_store::create(
        &db.pool,
        TENANT,
        None,
        coding::workspace_store::NewWorkspaceBase {
            kind: "empty",
            repo: None,
            git_ref: None,
            commit: None,
        },
        &tree,
    )
    .await
    .expect("create workspace");
    let id = workspace.id;

    // Revision 0 (base) and revision 1 (create) hold the same tree.
    for revision in [0, 1] {
        let resp = post_json(
            &state,
            TENANT,
            "/api/workspaces/read",
            json!({"id": id, "path": "link.txt", "revision": revision}),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "revision {revision}");
        let link = body_json(resp).await;
        assert_eq!(link["files"][0]["symlink"], true, "{link}");
        assert_eq!(link["files"][0]["binary"], false);
        assert_eq!(link["files"][0]["executable"], false);
        assert_eq!(link["files"][0]["encoding"], "utf-8");
        assert_eq!(link["files"][0]["text"], "target.txt");

        let resp = post_json(
            &state,
            TENANT,
            "/api/workspaces/read",
            json!({"id": id, "path": "run.sh", "revision": revision}),
        )
        .await;
        let run = body_json(resp).await;
        assert_eq!(run["files"][0]["executable"], true, "{run}");
        assert_eq!(run["files"][0]["symlink"], false);
        assert_eq!(run["files"][0]["text"], "#!/bin/sh\n");

        let resp = post_json(
            &state,
            TENANT,
            "/api/workspaces/read",
            json!({"id": id, "path": "bin.dat", "revision": revision}),
        )
        .await;
        let bin = body_json(resp).await;
        assert_eq!(bin["files"][0]["binary"], true, "{bin}");
        assert_eq!(bin["files"][0]["encoding"], "base64");
        assert_eq!(bin["files"][0]["data"], "AAECAw==");
        assert_eq!(bin["files"][0]["symlink"], false);
        assert_eq!(bin["files"][0]["executable"], false);

        let resp = post_json(
            &state,
            TENANT,
            "/api/workspaces/blob",
            json!({"id": id, "path": "bin.dat", "revision": revision, "offset": 0, "length": 4}),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let chunk = body_json(resp).await;
        assert_eq!(chunk["data"], "AAECAw==", "{chunk}");
        assert_eq!(chunk["truncated"], false);
    }

    // Deleting the target in r2 leaves the historical symlink readable at r0/r1.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({"id": id, "ops": [{"op": "delete", "path": "target.txt"}]}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["revision"], 2);
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "target.txt", "revision": 0}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["files"][0]["text"], "target\n");
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "target.txt"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    db.finish().await;
}

#[tokio::test]
async fn symbols_outline_lists_definitions_for_a_workspace() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state).await;
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({
            "id": id,
            "ops": [
                {"op": "write", "path": "src/lib.rs", "text": "use std::fmt;\npub struct Foo {\n    x: i32,\n}\nimpl Foo {\n    pub fn new() -> Self { Self { x: 1 } }\n}\n"},
                {"op": "write", "path": "app.py", "text": "class Greeter:\n    def hello(self):\n        return 1\n"},
                {"op": "write", "path": "README.md", "text": "# ignored\n"}
            ]
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = post_json(&state, TENANT, "/api/workspaces/symbols", json!({"id": id})).await;
    let status = resp.status();
    let outline = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{outline}");
    let names: Vec<(&str, &str)> = outline["symbols"]
        .as_array()
        .unwrap()
        .iter()
        .map(|symbol| {
            (
                symbol["name"].as_str().unwrap(),
                symbol["kind"].as_str().unwrap(),
            )
        })
        .collect();
    assert!(names.contains(&("Foo", "struct")), "{names:?}");
    assert!(names.contains(&("new", "method")), "{names:?}");
    assert!(names.contains(&("Greeter", "class")), "{names:?}");
    assert!(names.contains(&("hello", "method")), "{names:?}");
    assert_eq!(outline["files_parsed"], 2);
    db.finish().await;
}

#[allow(clippy::too_many_lines)] // reason: one end-to-end lifecycle journey over the new routes.
#[tokio::test]
async fn workspace_list_restore_delete_and_static_job_control() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let first = create_empty(&state).await;
    let second = create_empty(&state).await;
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({"id": first, "ops": [
            {"op": "write", "path": "a.txt", "text": "one\n"},
            {"op": "write", "path": "b.txt", "text": "two\n"}
        ]}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let page1 =
        body_json(post_json(&state, TENANT, "/api/workspaces/list", json!({"limit": 1})).await)
            .await;
    assert_eq!(page1["workspaces"].as_array().unwrap().len(), 1);
    let cursor = page1["next"].as_str().expect("next cursor").to_owned();
    let page2 = body_json(
        post_json(
            &state,
            TENANT,
            "/api/workspaces/list",
            json!({"limit": 1, "after": cursor}),
        )
        .await,
    )
    .await;
    assert_eq!(page2["workspaces"].as_array().unwrap().len(), 1);
    let ids: Vec<&str> = [&page1, &page2]
        .iter()
        .map(|page| page["workspaces"][0]["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&first.as_str()) && ids.contains(&second.as_str()));

    // A foreign tenant cannot see or delete the workspace.
    let resp = post_json(
        &state,
        OTHER_TENANT,
        "/api/workspaces/delete",
        json!({"id": first}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Partial restore deletes a path that was absent from the empty base snapshot.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/restore",
        json!({"id": first, "paths": ["a.txt"], "expected_revision": 2}),
    )
    .await;
    let status = resp.status();
    let restored = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    assert_eq!(restored["restored"], 0);
    assert_eq!(restored["deleted"], 1);
    assert_eq!(restored["revision"], 3);

    // A stale expected_revision is a 409.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/restore",
        json!({"id": first, "expected_revision": 1}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(resp).await["error"]["code"], "revision_conflict");

    // Restore-all drops the remaining file; delete then makes the workspace 404.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/restore",
        json!({"id": first}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/delete",
        json!({"id": first}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["deleted"], true);
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/status",
        json!({"id": first}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // A job created with the static cancel/events routes is tenant-scoped and readable.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({"id": second, "ops": [{"op": "write", "path": "Cargo.toml", "text": "[package]\n"}]}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = post_json(
        &state,
        TENANT,
        "/api/jobs",
        json!({"kind": "check", "input": {"source": {"kind": "workspace", "id": second}}}),
    )
    .await;
    let status = resp.status();
    let job = body_json(resp).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{job}");
    let id = job["id"].as_str().unwrap().to_owned();
    let events = post_json(
        &state,
        TENANT,
        "/api/jobs/events",
        json!({"id": id, "after": 0, "limit": 10}),
    )
    .await;
    assert_eq!(events.status(), StatusCode::OK);
    let cancelled = post_json(&state, TENANT, "/api/jobs/cancel", json!({"id": id})).await;
    assert_eq!(cancelled.status(), StatusCode::OK);
    let foreign = post_json(&state, OTHER_TENANT, "/api/jobs/events", json!({"id": id}));
    assert_eq!(foreign.await.status(), StatusCode::NOT_FOUND);

    // A root that leaves the tree is refused at create.
    let resp = post_json(
        &state,
        TENANT,
        "/api/jobs",
        json!({
            "kind": "check",
            "input": {"sources": [{
                "name": "one", "profile": "rust", "root": "../escape",
                "source": {"kind": "inline", "files": [{"path": "a", "text": "x"}]}
            }]}
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(resp).await["error"]["code"], "invalid_job_input");
    db.finish().await;
}

#[tokio::test]
async fn job_cancel_with_malformed_id_is_a_400() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    for (path, body) in [
        ("/api/jobs/cancel", json!({"id": "not-a-uuid"})),
        ("/api/jobs/not-a-uuid/cancel", json!({})),
    ] {
        let resp = post_json(&state, TENANT, path, body).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{path}");
        let value = body_json(resp).await;
        assert_eq!(value["error"]["code"], "invalid_request", "{path}: {value}");
        assert!(
            value["error"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("invalid job id")),
            "{path}: {value}"
        );
    }
    db.finish().await;
}

#[tokio::test]
async fn job_submit_rejects_invalid_ci_wait_and_hunt_specs() {
    let db = TestDb::new().await;
    let mut state = state_for(&db.pool);
    // A valid ci_wait submit needs the tenant's active installation and its source allowlist.
    let root = tenant_seed::seed_tenant(&db.pool, TENANT, "1", "2", &["o/r"], &[], None, &[]).await;
    state.github_key_root = Some(root.path().to_path_buf());
    let inline = json!({"kind": "inline", "files": [{"path": "src/a.rs", "text": "fn f() {}\n"}]});
    for (label, body) in [
        (
            "ci_wait bad repo",
            json!({"kind": "ci_wait", "input": {"ci_wait": {"repo": "not-a-repo", "pr": 1}}}),
        ),
        (
            "ci_wait pr and commit",
            json!({"kind": "ci_wait", "input": {"ci_wait": {
                "repo": "o/r", "pr": 1, "commit": "0123456789abcdef0123456789abcdef01234567"
            }}}),
        ),
        (
            "ci_wait neither pr nor commit",
            json!({"kind": "ci_wait", "input": {"ci_wait": {"repo": "o/r"}}}),
        ),
        (
            "ci_wait zero pr",
            json!({"kind": "ci_wait", "input": {"ci_wait": {"repo": "o/r", "pr": 0}}}),
        ),
        (
            "hunt unknown mode",
            json!({"kind": "hunt", "input": {
                "source": inline.clone(), "hunt": {"mode": "bogus"}
            }}),
        ),
        (
            "hunt recheck without baseline",
            json!({"kind": "hunt", "input": {
                "source": inline.clone(), "hunt": {"mode": "recheck"}
            }}),
        ),
        (
            "hunt hunt with baseline",
            json!({"kind": "hunt", "input": {
                "source": inline.clone(),
                "hunt": {"mode": "hunt", "baseline_job_id": "00000000-0000-4000-8000-000000000001"}
            }}),
        ),
        (
            "hunt unknown profile",
            json!({"kind": "hunt", "input": {
                "source": inline.clone(), "hunt": {"profile": "cobol"}
            }}),
        ),
        (
            "hunt multiple sources rejected",
            json!({"kind": "hunt", "input": {
                "sources": [{"name": "one", "profile": "rust", "source": inline.clone()}],
                "hunt": {"profile": "rust"}
            }}),
        ),
    ] {
        let resp = post_json(&state, TENANT, "/api/jobs", body).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{label}");
        let value = body_json(resp).await;
        assert_eq!(
            value["error"]["code"], "invalid_job_input",
            "{label}: {value}"
        );
    }

    // Valid submit-time specs are still accepted.
    let hunt = post_json(
        &state,
        TENANT,
        "/api/jobs",
        json!({"kind": "hunt", "input": {"source": inline.clone(), "hunt": {"profile": "rust"}}}),
    )
    .await;
    assert_eq!(hunt.status(), StatusCode::ACCEPTED);
    let hunt_body = body_json(hunt).await;
    assert_eq!(hunt_body["kind"], "hunt", "{hunt_body}");
    let ci_wait = post_json(
        &state,
        TENANT,
        "/api/jobs",
        json!({"kind": "ci_wait", "input": {"ci_wait": {"repo": "o/r", "pr": 7}}}),
    )
    .await;
    assert_eq!(ci_wait.status(), StatusCode::ACCEPTED);
    let ci_wait_body = body_json(ci_wait).await;
    assert_eq!(ci_wait_body["kind"], "ci_wait", "{ci_wait_body}");

    db.finish().await;
}

#[allow(clippy::too_many_lines)] // reason: one end-to-end journey over history, checkpoint and restore.
#[tokio::test]
async fn workspace_history_checkpoint_and_restore_to_revision() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let upload = upload_source(&db.pool, TENANT, &[("base.txt", b"base\n")]).await;
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces",
        json!({"from": {"kind": "upload", "id": upload}}),
    )
    .await;
    let status = resp.status();
    let created = body_json(resp).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().expect("id").to_owned();
    assert_eq!(created["revision"], 1);

    // Revision 0 is the immutable creation/base snapshot; revision 1 is the initial tree.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/revisions",
        json!({"id": id}),
    )
    .await;
    let status = resp.status();
    let history = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{history}");
    let revisions = history["revisions"].as_array().expect("revisions");
    assert_eq!(revisions.len(), 2, "{history}");
    assert_eq!(revisions[0]["revision"], 0);
    assert_eq!(revisions[0]["cause"], "base");
    assert_eq!(revisions[0]["files"], 1);
    assert_eq!(revisions[0]["bytes"], 5);
    assert_eq!(revisions[1]["revision"], 1);
    assert_eq!(revisions[1]["cause"], "create");
    assert!(
        revisions[0]["created_at"]
            .as_str()
            .expect("created_at")
            .ends_with('Z')
    );

    // Apply twice: revision 2 edits base.txt, revision 3 adds extra.txt.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({"id": id, "ops": [{"op": "write", "path": "base.txt", "text": "two\n"}]}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["revision"], 2);
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({"id": id, "ops": [{"op": "write", "path": "extra.txt", "text": "extra\n"}]}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["revision"], 3);

    // Checkpoint the current revision with `label`; it does not move the workspace revision.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/checkpoint",
        json!({"id": id, "label": "good-state"}),
    )
    .await;
    let status = resp.status();
    let checkpoint = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{checkpoint}");
    assert_eq!(checkpoint["revision"], 3);
    assert_eq!(checkpoint["label"], "good-state");
    assert_eq!(checkpoint["cause"], "apply");
    let status_body =
        body_json(post_json(&state, TENANT, "/api/workspaces/status", json!({"id": id})).await)
            .await;
    assert_eq!(status_body["revision"], 3);

    // The `name` alias labels an explicit earlier revision the same way.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/checkpoint",
        json!({"id": id, "revision": 2, "name": "two"}),
    )
    .await;
    let status = resp.status();
    let named = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{named}");
    assert_eq!(named["revision"], 2);
    assert_eq!(named["label"], "two");

    // Cursor paging: limit 2 returns revisions 0,1 then 2,3 with no next on the last page.
    let page1 = body_json(
        post_json(
            &state,
            TENANT,
            "/api/workspaces/revisions",
            json!({"id": id, "limit": 2}),
        )
        .await,
    )
    .await;
    let first_revs = page1["revisions"].as_array().expect("revisions");
    assert_eq!(first_revs.len(), 2, "{page1}");
    assert_eq!(first_revs[0]["revision"], 0);
    assert_eq!(first_revs[1]["revision"], 1);
    let cursor = page1["next"].as_i64().expect("next cursor");
    assert_eq!(cursor, 1);
    let page2 = body_json(
        post_json(
            &state,
            TENANT,
            "/api/workspaces/revisions",
            json!({"id": id, "limit": 2, "after": cursor}),
        )
        .await,
    )
    .await;
    let second_revs = page2["revisions"].as_array().expect("revisions");
    assert_eq!(second_revs.len(), 2, "{page2}");
    assert_eq!(second_revs[0]["revision"], 2);
    assert_eq!(second_revs[0]["label"], "two");
    assert_eq!(second_revs[1]["revision"], 3);
    assert_eq!(second_revs[1]["label"], "good-state");
    assert!(page2.get("next").is_none(), "{page2}");

    // Restore to revision 2: extra.txt (added in 3) is deleted; new manifest revision 4.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/restore",
        json!({"id": id, "revision": 2, "expected_revision": 3}),
    )
    .await;
    let status = resp.status();
    let restored = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    assert_eq!(restored["revision"], 4);
    assert_eq!(restored["restored"], 0);
    assert_eq!(restored["deleted"], 1);
    assert_eq!(restored["changed"], true);
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "base.txt"}),
    )
    .await;
    assert_eq!(
        body_json(resp).await["files"][0]["text"],
        "two\n",
        "base.txt matches revision 2"
    );
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "extra.txt"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Repeating the same restore is a no-op: no revision bump, changed=false.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/restore",
        json!({"id": id, "revision": 2, "expected_revision": 4}),
    )
    .await;
    let noop = body_json(resp).await;
    assert_eq!(noop["revision"], 4, "{noop}");
    assert_eq!(noop["restored"], 0);
    assert_eq!(noop["deleted"], 0);
    assert_eq!(noop["changed"], false);

    // Restoring only base.txt to revision 1 leaves other paths alone; new revision 5.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/restore",
        json!({
            "id": id,
            "revision": 1,
            "paths": ["base.txt"],
            "expected_revision": 4
        }),
    )
    .await;
    let partial = body_json(resp).await;
    assert_eq!(partial["revision"], 5, "{partial}");
    assert_eq!(partial["restored"], 1);
    assert_eq!(partial["deleted"], 0);
    assert_eq!(partial["changed"], true);
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "base.txt"}),
    )
    .await;
    assert_eq!(body_json(resp).await["files"][0]["text"], "base\n");

    // Restore to revision 3 brings back both files, then revision 0 restores the base snapshot.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/restore",
        json!({"id": id, "revision": 3}),
    )
    .await;
    let back = body_json(resp).await;
    assert_eq!(back["revision"], 6, "{back}");
    assert_eq!(back["restored"], 2);
    assert_eq!(back["deleted"], 0);
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/restore",
        json!({"id": id, "revision": 0}),
    )
    .await;
    let base = body_json(resp).await;
    assert_eq!(base["revision"], 7, "{base}");
    assert_eq!(base["restored"], 1);
    assert_eq!(base["deleted"], 1);
    assert_eq!(base["changed"], true);
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "base.txt"}),
    )
    .await;
    assert_eq!(body_json(resp).await["files"][0]["text"], "base\n");
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "extra.txt"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Every restore recorded its manifest with cause restore and no stray label.
    let history = body_json(
        post_json(
            &state,
            TENANT,
            "/api/workspaces/revisions",
            json!({"id": id}),
        )
        .await,
    )
    .await;
    let revisions = history["revisions"].as_array().expect("revisions");
    let latest = revisions.last().expect("latest");
    assert_eq!(latest["revision"], 7);
    assert_eq!(latest["cause"], "restore");
    assert!(latest.get("label").is_none(), "{latest}");

    // Typed refusals: unknown revision, blank/missing label, foreign tenant, bad cursor.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/restore",
        json!({"id": id, "revision": 99}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(body_json(resp).await["error"]["code"], "revision_not_found");
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/checkpoint",
        json!({"id": id, "revision": 99, "label": "x"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(body_json(resp).await["error"]["code"], "revision_not_found");
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/checkpoint",
        json!({"id": id, "label": "   "}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(resp).await["error"]["code"], "workspace_invalid");
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/checkpoint",
        json!({"id": id}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let resp = post_json(
        &state,
        OTHER_TENANT,
        "/api/workspaces/revisions",
        json!({"id": id}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "workspace_not_found"
    );
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/revisions",
        json!({"id": id, "after": -1}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // A stale expected_revision on restore is still 409 and writes nothing.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/restore",
        json!({"id": id, "revision": 3, "expected_revision": 1}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(resp).await["error"]["code"], "revision_conflict");

    db.finish().await;
}

#[tokio::test]
async fn import_keeps_dist_and_include_overrides_defaults() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state).await;
    let source_id = upload_source(&db.pool, TENANT, &[("dist/app.js", b"needle\n")]).await;
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/import",
        json!({"id": id, "from": {"kind": "upload", "id": source_id}}),
    )
    .await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["imported"], 1, "a committed dist/ file must import");
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/search",
        json!({"id": id, "pattern": "needle", "include": ["dist/**"]}),
    )
    .await;
    let found = body_json(resp).await;
    assert_eq!(found["hits"].as_array().unwrap().len(), 1, "{found}");
    assert_eq!(found["hits"][0]["path"], "dist/app.js");
    db.finish().await;
}

#[tokio::test]
async fn noop_apply_and_restore_keep_revision() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state).await;
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({"id": id, "ops": [{"op": "write", "path": "a.txt", "text": "same\n"}]}),
    )
    .await;
    let body = body_json(resp).await;
    assert_eq!(body["revision"], 2, "{body}");
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({"id": id, "ops": [{"op": "write", "path": "a.txt", "text": "same\n"}]}),
    )
    .await;
    let body = body_json(resp).await;
    assert_eq!(
        body["revision"], 2,
        "a no-op apply keeps the revision: {body}"
    );

    let source_id = upload_source(&db.pool, TENANT, &[("b.txt", b"base\n")]).await;
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces",
        json!({"from": {"kind": "upload", "id": source_id}}),
    )
    .await;
    let workspace = body_json(resp).await;
    let upload_id = workspace["id"].as_str().unwrap();
    assert_eq!(workspace["revision"], 1, "{workspace}");
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/restore",
        json!({"id": upload_id}),
    )
    .await;
    let body = body_json(resp).await;
    assert_eq!(
        body["revision"], 1,
        "a no-op restore keeps the revision: {body}"
    );
    assert_eq!(body["restored"], 0);
    assert_eq!(body["deleted"], 0);
    db.finish().await;
}

#[tokio::test]
async fn list_exact_last_page_has_no_next() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let _id = create_empty(&state).await;
    let page =
        body_json(post_json(&state, TENANT, "/api/workspaces/list", json!({"limit": 1})).await)
            .await;
    assert_eq!(page["workspaces"].as_array().unwrap().len(), 1, "{page}");
    assert!(
        page.get("next").is_none(),
        "last exact page has no next: {page}"
    );
    db.finish().await;
}

#[tokio::test]
async fn snapshot_matches_revision_under_apply() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state).await;
    let writer_pool = db.pool.clone();
    let writer_id = id.clone();
    let writer = tokio::spawn(async move {
        for i in 0..25u32 {
            let resp = post_json(
                &state_for(&writer_pool),
                TENANT,
                "/api/workspaces/apply",
                json!({"id": writer_id, "ops": [
                    {"op": "write", "path": "rev.txt", "text": format!("rev-{}\n", i + 2)}
                ]}),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
        }
    });
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader_done = std::sync::Arc::clone(&done);
    let reader_pool = db.pool.clone();
    let reader_id = id.clone();
    let reader = tokio::spawn(async move {
        while !reader_done.load(Ordering::Relaxed) {
            if let Ok((meta, tree)) =
                coding::workspace_store::load_snapshot(&reader_pool, TENANT, &reader_id).await
                && let Some(file) = tree.get("rev.txt")
            {
                assert_eq!(
                    String::from_utf8_lossy(&file.data),
                    format!("rev-{}\n", meta.revision),
                    "snapshot tree and revision must come from one locked revision"
                );
            }
        }
    });
    writer.await.expect("writer");
    done.store(true, Ordering::Relaxed);
    reader.await.expect("reader");
    db.finish().await;
}

#[tokio::test]
async fn gc_keeps_concurrently_referenced_blobs() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let a = create_empty(&state).await;
    let source_id = upload_source(&db.pool, TENANT, &[("shared.txt", b"shared\n")]).await;
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces",
        json!({"from": {"kind": "upload", "id": source_id}}),
    )
    .await;
    let b = body_json(resp).await["id"].as_str().unwrap().to_owned();
    let sha = coding::workspace::sha256_hex(b"shared\n");
    let bytes = b"shared\n".to_vec();
    let mut tx = db.pool.begin().await.expect("begin");
    sqlx::query("SELECT pg_advisory_xact_lock_shared($1)")
        .bind(4_204_171_001i64)
        .execute(&mut *tx)
        .await
        .expect("shared blob lock");
    sqlx::query("INSERT INTO workspace_blobs (tenant_id, sha256, bytes) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
        .bind(TENANT)
        .bind(&sha)
        .bind(&bytes)
        .execute(&mut *tx)
        .await
        .expect("insert blob");
    sqlx::query("INSERT INTO workspace_files (tenant_id, workspace_id, path, sha256, size, mode, is_binary) VALUES ($1, $2::uuid, 'shared.txt', $3, $4, 420, false)")
        .bind(TENANT)
        .bind(&a)
        .bind(&sha)
        .bind(i64::try_from(bytes.len()).unwrap())
        .execute(&mut *tx)
        .await
        .expect("insert uncommitted file ref");
    let delete_pool = db.pool.clone();
    let delete_id = b.clone();
    let deleter = tokio::spawn(async move {
        coding::workspace_store::delete(&delete_pool, TENANT, &delete_id).await
    });
    // The delete never waits for the mutation holding the shared blob lock: it removes the
    // workspace at once and skips the blob collection for this pass (the reaper collects the
    // orphan later).
    let removed = tokio::time::timeout(std::time::Duration::from_secs(2), deleter)
        .await
        .expect("delete must not wait for a mutation holding the shared blob lock")
        .expect("join")
        .expect("delete");
    assert!(removed);
    tx.commit().await.expect("commit mutation");
    // The mutation referenced the blob, so the reaper's collection pass keeps it.
    coding::workspace_store::reap_expired(&db.pool, 60)
        .await
        .expect("reap");
    let (_, tree) = coding::workspace_store::load_snapshot(&db.pool, TENANT, &a)
        .await
        .expect("the surviving workspace's blob is readable");
    assert_eq!(tree.get("shared.txt").expect("file").data, bytes);
    db.finish().await;
}

#[tokio::test]
async fn stale_idempotency_claim_runs_once() {
    let db = TestDb::new().await;
    let key = "stale-key-1";
    let first = coding::workspace_store::idempotency_begin(
        &db.pool,
        TENANT,
        key,
        "workspace.apply",
        "hash-1",
    )
    .await
    .expect("begin");
    assert!(matches!(
        first,
        coding::workspace_store::IdempotencyState::Fresh
    ));
    sqlx::query("UPDATE workspace_idempotency SET created_at = now() - interval '5 minutes' WHERE tenant_id = $1 AND key = $2")
        .bind(TENANT)
        .bind(key)
        .execute(&db.pool)
        .await
        .expect("age claim");
    let pool_a = db.pool.clone();
    let pool_b = db.pool.clone();
    let key_a = key.to_owned();
    let key_b = key.to_owned();
    let (a, b) = tokio::join!(
        async move {
            coding::workspace_store::idempotency_begin(
                &pool_a,
                TENANT,
                &key_a,
                "workspace.apply",
                "hash-1",
            )
            .await
        },
        async move {
            coding::workspace_store::idempotency_begin(
                &pool_b,
                TENANT,
                &key_b,
                "workspace.apply",
                "hash-1",
            )
            .await
        }
    );
    let states = [a.expect("a"), b.expect("b")];
    let fresh = states
        .iter()
        .filter(|s| matches!(s, coding::workspace_store::IdempotencyState::Fresh))
        .count();
    let inflight = states
        .iter()
        .filter(|s| matches!(s, coding::workspace_store::IdempotencyState::InFlight))
        .count();
    assert_eq!(fresh, 1, "exactly one request may reclaim the stale key");
    assert_eq!(
        inflight, 1,
        "the other sees the reclaimed request in flight"
    );

    // A live request touching its claim keeps it from being reclaimed as stale.
    let live_key = "live-key-1";
    let live = coding::workspace_store::idempotency_begin(
        &db.pool,
        TENANT,
        live_key,
        "workspace.apply",
        "hash-2",
    )
    .await
    .expect("begin live");
    assert!(matches!(
        live,
        coding::workspace_store::IdempotencyState::Fresh
    ));
    sqlx::query("UPDATE workspace_idempotency SET created_at = now() - interval '5 minutes' WHERE tenant_id = $1 AND key = $2")
        .bind(TENANT)
        .bind(live_key)
        .execute(&db.pool)
        .await
        .expect("age live claim");
    coding::workspace_store::idempotency_touch(&db.pool, TENANT, live_key, "hash-2")
        .await
        .expect("touch");
    let again = coding::workspace_store::idempotency_begin(
        &db.pool,
        TENANT,
        live_key,
        "workspace.apply",
        "hash-2",
    )
    .await
    .expect("begin again");
    assert!(matches!(
        again,
        coding::workspace_store::IdempotencyState::InFlight
    ));
    db.finish().await;
}

#[tokio::test]
async fn symbols_outline_js_ts_go_c() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state).await;
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({
            "id": id,
            "ops": [
                {"op": "write", "path": "web/app.js", "text": "import x from './x';\nexport function greet(name) { return name; }\nclass Box { get() { return 1; } }\n"},
                {"op": "write", "path": "web/app.ts", "text": "import { A } from './a';\nexport class Circle { area(): number { return 1; } }\n"},
                {"op": "write", "path": "cmd/main.go", "text": "package main\nimport \"fmt\"\nfunc main() { fmt.Println(1) }\n"},
                {"op": "write", "path": "src/math.c", "text": "#include <stdio.h>\nint add(int a, int b) { return a + b; }\n"},
                {"op": "write", "path": "src/greet.cpp", "text": "class Greeter { public: int greet(int x) { return x; } };\nint helper(int x) { return x + 1; }\n"}
            ]
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = post_json(&state, TENANT, "/api/workspaces/symbols", json!({"id": id})).await;
    let status = resp.status();
    let outline = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{outline}");
    let symbols: Vec<(&str, &str, &str)> = outline["symbols"]
        .as_array()
        .unwrap()
        .iter()
        .map(|symbol| {
            (
                symbol["path"].as_str().unwrap(),
                symbol["name"].as_str().unwrap(),
                symbol["kind"].as_str().unwrap(),
            )
        })
        .collect();
    assert!(
        symbols.contains(&("web/app.js", "greet", "function")),
        "{symbols:?}"
    );
    assert!(
        symbols.contains(&("web/app.js", "Box", "class")),
        "{symbols:?}"
    );
    assert!(
        symbols.contains(&("web/app.js", "get", "method")),
        "{symbols:?}"
    );
    assert!(
        symbols.contains(&("web/app.ts", "Circle", "class")),
        "{symbols:?}"
    );
    assert!(
        symbols.contains(&("web/app.ts", "area", "method")),
        "{symbols:?}"
    );
    assert!(
        symbols.contains(&("cmd/main.go", "main", "function")),
        "{symbols:?}"
    );
    assert!(
        symbols.contains(&("src/math.c", "add", "function")),
        "{symbols:?}"
    );
    assert!(
        symbols.contains(&("src/greet.cpp", "Greeter", "class")),
        "{symbols:?}"
    );
    assert!(
        symbols.contains(&("src/greet.cpp", "helper", "function")),
        "{symbols:?}"
    );
    let imports = outline["imports"].as_array().expect("imports");
    let import_paths: Vec<&str> = imports
        .iter()
        .map(|entry| entry["path"].as_str().unwrap())
        .collect();
    assert!(import_paths.contains(&"web/app.js"), "{import_paths:?}");
    assert!(import_paths.contains(&"web/app.ts"), "{import_paths:?}");
    assert!(import_paths.contains(&"cmd/main.go"), "{import_paths:?}");
    assert!(import_paths.contains(&"src/math.c"), "{import_paths:?}");
    assert_eq!(outline["files_parsed"], 5, "{outline}");
    db.finish().await;
}

#[tokio::test]
async fn symbols_aggregate_caps() {
    use coding::symbols::{MAX_IMPORTS, MAX_SYMBOLS, MAX_SYMBOLS_PER_FILE};
    use std::fmt::Write as _;
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state).await;
    let mut text = String::new();
    for _ in 0..MAX_IMPORTS {
        text.push_str("import x from './x';\n");
    }
    for index in 0..MAX_SYMBOLS_PER_FILE {
        let _ = writeln!(text, "function f{index}() {{}}");
    }
    let second = text.clone();
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({"id": id, "ops": [
            {"op": "write", "path": "big.js", "text": text},
            {"op": "write", "path": "big2.js", "text": second},
            {"op": "write", "path": "extra.js", "text": "import y from './y';\nfunction extra() {}\n"}
        ]}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = post_json(&state, TENANT, "/api/workspaces/symbols", json!({"id": id})).await;
    let status = resp.status();
    let outline = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{outline}");
    let symbols = outline["symbols"].as_array().unwrap();
    let imports: usize = outline["imports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["imports"].as_array().unwrap().len())
        .sum();
    assert_eq!(symbols.len(), MAX_SYMBOLS, "aggregate symbol cap");
    assert!(imports <= MAX_IMPORTS, "aggregate import cap: {imports}");
    assert_eq!(outline["truncated"], true, "{outline}");
    db.finish().await;
}

#[tokio::test]
async fn symbols_names_unsupported_language() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state).await;
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({"id": id, "ops": [
            {"op": "write", "path": "README.md", "text": "# docs\n"},
            {"op": "write", "path": "app.rb", "text": "def greet; end\n"}
        ]}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/symbols",
        json!({"id": id, "path": "README.md"}),
    )
    .await;
    let status = resp.status();
    let outline = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{outline}");
    assert_eq!(outline["files_parsed"], 0, "{outline}");
    assert_eq!(outline["files_skipped"], 1, "{outline}");
    assert_eq!(outline["unsupported"][0]["path"], "README.md", "{outline}");
    assert_eq!(
        outline["unsupported"][0]["language"], "Markdown",
        "{outline}"
    );

    let resp = post_json(&state, TENANT, "/api/workspaces/symbols", json!({"id": id})).await;
    let outline = body_json(resp).await;
    let languages: Vec<&str> = outline["unsupported"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["language"].as_str().unwrap())
        .collect();
    assert!(languages.contains(&"Markdown"), "{languages:?}");
    assert!(languages.contains(&"Ruby"), "{languages:?}");
    db.finish().await;
}

/// Cross-lane: symlinks survive revision history and restore-to-revision (migration 0010 mode
/// 120000 is accepted by the `workspace_revision_files` manifest constraint).
#[tokio::test]
async fn symlink_revision_round_trip_preserves_mode_and_target() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let mut tree = coding::workspace::Tree::new();
    tree.insert(
        "target.txt".to_owned(),
        coding::workspace::TreeFile::regular(b"hello\n".to_vec(), false),
    );
    tree.insert(
        "link.txt".to_owned(),
        coding::workspace::TreeFile::link("target.txt"),
    );
    let workspace = coding::workspace_store::create(
        &db.pool,
        TENANT,
        None,
        coding::workspace_store::NewWorkspaceBase {
            kind: "empty",
            repo: None,
            git_ref: None,
            commit: None,
        },
        &tree,
    )
    .await
    .expect("create workspace");
    let id = workspace.id;
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({"id": id, "ops": [{"op": "delete", "path": "target.txt"}]}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/restore",
        json!({"id": id, "revision": 0}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let restored = body_json(resp).await;
    assert_eq!(restored["changed"], true, "{restored}");
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "paths": ["target.txt", "link.txt"]}),
    )
    .await;
    let body = body_json(resp).await;
    let link = body["files"]
        .as_array()
        .expect("files")
        .iter()
        .find(|file| file["path"] == "link.txt")
        .expect("link.txt read");
    assert_eq!(link["symlink"], true, "{body}");
    assert_eq!(link["text"], "target.txt", "{body}");
    db.finish().await;
}

#[tokio::test]
async fn apply_supports_mkdir_and_directory_move_and_delete() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state).await;
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({
            "id": id,
            "ops": [
                {"op": "write", "path": "src/a.rs", "text": "a\n"},
                {"op": "write", "path": "src/nested/b.rs", "text": "b\n"},
                {"op": "write", "path": "keep.txt", "text": "keep\n"}
            ]
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["revision"], 2);

    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({
            "id": id,
            "expected_revision": 2,
            "ops": [
                {"op": "mkdir", "path": "empty/dir"},
                {"op": "move", "from": "src/nested", "to": "lib/nested"},
                {"op": "delete", "path": "src/a.rs"}
            ]
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let applied = body_json(resp).await;
    assert_eq!(applied["revision"], 3, "{applied}");
    assert_eq!(applied["results"][0]["op"], "mkdir");
    assert_eq!(applied["results"][1]["op"], "move");
    assert_eq!(applied["results"][1]["from"], "src/nested");
    assert_eq!(applied["results"][1]["path"], "lib/nested");
    assert_eq!(applied["results"][2]["op"], "delete");

    let resp = post_json(&state, TENANT, "/api/workspaces/tree", json!({"id": id})).await;
    let tree = body_json(resp).await;
    let paths: Vec<&str> = tree["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .map(|entry| entry["path"].as_str().expect("path"))
        .collect();
    assert_eq!(paths, vec!["keep.txt", "lib/nested/b.rs"]);

    // Directory delete removes every file beneath the prefix and bumps the revision.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({"id": id, "ops": [{"op": "delete", "path": "lib"}]}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["revision"], 4);
    let resp = post_json(&state, TENANT, "/api/workspaces/tree", json!({"id": id})).await;
    let tree = body_json(resp).await;
    let paths: Vec<&str> = tree["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .map(|entry| entry["path"].as_str().expect("path"))
        .collect();
    assert_eq!(paths, vec!["keep.txt"]);

    // mkdir on an existing file is an edit conflict; an escaping path is path_invalid.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({"id": id, "ops": [{"op": "mkdir", "path": "keep.txt"}]}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(resp).await["error"]["code"], "edit_conflict");
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({"id": id, "ops": [{"op": "mkdir", "path": "../escape"}]}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(resp).await["error"]["code"], "path_invalid");

    db.finish().await;
}

fn gzip_base64(data: &[u8]) -> String {
    use std::io::Write as _;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).expect("gzip");
    coding::workspace::base64_encode(&encoder.finish().expect("finish gzip"))
}

/// A succeeded job that ran on revision `revision` of `workspace`, with its stored files.
async fn job_with_files(
    pool: &PgPool,
    workspace: &str,
    revision: i64,
    files: &[(String, String)],
    deleted: &[&str],
) -> String {
    let job = store::create_job(
        pool,
        TENANT,
        coding::domain::JobKind::Command,
        None,
        &json!({}),
        None,
        60,
        "test-hash",
    )
    .await
    .expect("job");
    let rows: Vec<store::NewJobFile> = files
        .iter()
        .map(|(path, text)| store::NewJobFile {
            path: path.clone(),
            sha256: coding::workspace::sha256_hex(text.as_bytes()),
            size: i64::try_from(text.len()).expect("size"),
            encoding: "gzip+base64".to_owned(),
            data: gzip_base64(text.as_bytes()),
        })
        .collect();
    store::replace_job_files(pool, &job.id, TENANT, &rows)
        .await
        .expect("store files");
    let sha256 = coding::change_set::digest(rows.iter().map(|row| {
        (
            row.path.as_str(),
            row.sha256.as_str(),
            u64::try_from(row.size).expect("size"),
        )
    }));
    let total: usize = files.iter().map(|(_, text)| text.len()).sum();
    let result = json!({
        "status": "succeeded",
        "files_artifact": {"count": files.len(), "total_bytes": total, "sha256": sha256},
        "deleted_files": deleted,
        "workspaces": [{"id": workspace, "revision": revision}]
    });
    sqlx::query("UPDATE jobs SET status = 'succeeded', result = $2 WHERE id = $1::uuid")
        .bind(&job.id)
        .bind(&result)
        .execute(pool)
        .await
        .expect("finish the job");
    job.id
}

async fn apply_job(state: &AppState, tenant: &str, body: Value) -> (StatusCode, Value) {
    let resp = post_json(state, tenant, "/api/workspaces/apply", body).await;
    let status = resp.status();
    (status, body_json(resp).await)
}

/// The revision and the sorted paths of a workspace.
async fn head_of(pool: &PgPool, id: &str) -> (i64, Vec<String>) {
    let revision = sqlx::query_scalar("SELECT revision FROM workspaces WHERE id = $1::uuid")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("revision");
    let paths = sqlx::query_scalar(
        r#"SELECT path FROM workspace_files WHERE workspace_id = $1::uuid ORDER BY path COLLATE "C""#,
    )
    .bind(id)
    .fetch_all(pool)
    .await
    .expect("paths");
    (revision, paths)
}

/// A workspace at revision 2 with `old.txt` and `keep.txt`.
async fn small_workspace(state: &AppState) -> String {
    let id = create_empty(state).await;
    let (status, body) = apply_job(
        state,
        TENANT,
        json!({"id": id, "ops": [
            {"op": "write", "path": "old.txt", "text": "old\n"},
            {"op": "write", "path": "keep.txt", "text": "keep\n"}
        ]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    id
}

#[tokio::test]
async fn a_large_job_change_set_with_deletions_is_one_revision() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = small_workspace(&state).await;
    // More files than one ops batch takes.
    let files: Vec<(String, String)> = (0..300)
        .map(|index| (format!("gen/f{index:03}.txt"), format!("{index}\n")))
        .collect();
    let job = job_with_files(&db.pool, &id, 2, &files, &["old.txt"]).await;
    let (status, body) = apply_job(
        &state,
        TENANT,
        json!({"id": id, "expected_revision": 2, "job": job}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["revision"], 3, "{body}");
    let (revision, paths) = head_of(&db.pool, &id).await;
    assert_eq!(revision, 3);
    assert_eq!(paths.len(), 301);
    assert_eq!(paths[0], "gen/f000.txt");
    assert_eq!(paths[300], "keep.txt");
    db.finish().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one table of refusals over the same workspace.
async fn a_job_change_set_is_applied_whole_or_not_at_all() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = small_workspace(&state).await;
    let other = small_workspace(&state).await;
    let before = head_of(&db.pool, &id).await;
    let good = [
        ("a.txt".to_owned(), "a\n".to_owned()),
        ("b.txt".to_owned(), "b\n".to_owned()),
    ];
    let request = |job: &str| json!({"id": id, "expected_revision": 2, "job": job});
    let one = |path: &str| [good[0].clone(), (path.to_owned(), "x\n".to_owned())];

    // Refusals by what the job is.
    let foreign = job_with_files(&db.pool, &other, 2, &good, &[]).await;
    let outdated = job_with_files(&db.pool, &id, 1, &good, &[]).await;
    let failed = job_with_files(&db.pool, &id, 2, &good, &[]).await;
    sqlx::query("UPDATE jobs SET status = 'failed' WHERE id = $1::uuid")
        .bind(&failed)
        .execute(&db.pool)
        .await
        .expect("fail the job");
    // Refusals by what is stored: altered bytes, a missing row, an altered path.
    let mut altered = Vec::new();
    for change in [
        "UPDATE job_files SET data = $2 WHERE job_id = $1::uuid AND ordinal = 2",
        "DELETE FROM job_files WHERE job_id = $1::uuid AND ordinal = 2 AND $2 <> ''",
        "UPDATE job_files SET path = 'c.txt' WHERE job_id = $1::uuid AND ordinal = 2 AND $2 <> ''",
    ] {
        let job = job_with_files(&db.pool, &id, 2, &good, &[]).await;
        sqlx::query(change)
            .bind(&job)
            .bind(gzip_base64(b"z\n"))
            .execute(&db.pool)
            .await
            .expect("alter the stored set");
        altered.push(job);
    }
    // Refusals inside the transaction, after a good file.
    let missing = job_with_files(&db.pool, &id, 2, &good, &["nope.txt"]).await;
    let escape = job_with_files(&db.pool, &id, 2, &one("../x"), &[]).await;
    let under_file = job_with_files(&db.pool, &id, 2, &one("keep.txt/x"), &[]).await;
    let mut refused = vec![
        ("another workspace", foreign),
        ("another revision", outdated),
        ("a failed job", failed),
        ("a missing deletion", missing),
        ("an escaping path", escape),
        ("a file as directory", under_file),
    ];
    refused.extend(altered.into_iter().map(|job| ("an altered set", job)));
    for (case, job) in &refused {
        let (status, body) = apply_job(&state, TENANT, request(job)).await;
        assert!(status.is_client_error(), "{case}: {status} {body}");
        assert_eq!(head_of(&db.pool, &id).await, before, "{case}");
    }

    let job = job_with_files(&db.pool, &id, 2, &good, &["old.txt"]).await;
    let (status, _) = apply_job(&state, OTHER_TENANT, request(&job)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "another tenant");
    for body in [
        json!({"id": id, "job": job}),
        json!({"id": id, "expected_revision": 2, "job": job,
               "ops": [{"op": "write", "path": "x", "text": "x"}]}),
    ] {
        let (status, answer) = apply_job(&state, TENANT, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    }
    assert_eq!(head_of(&db.pool, &id).await, before);

    // The same set applies once; the second time the workspace has moved on.
    let (status, body) = apply_job(&state, TENANT, request(&job)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = apply_job(&state, TENANT, request(&job)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (revision, paths) = head_of(&db.pool, &id).await;
    assert_eq!(revision, 3);
    assert_eq!(paths, ["a.txt", "b.txt", "keep.txt"]);
    db.finish().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// Bulk archive download
// ─────────────────────────────────────────────────────────────────────────────

/// @verify=CC-WS-ARCHIVE-01
#[allow(clippy::too_many_lines)] // reason: one fixture checks tar bytes, tree metadata and blob bytes.
#[tokio::test]
async fn archive_download_matches_tree_checksums_and_blob_contents() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let mut tree = coding::workspace::Tree::new();
    tree.insert(
        "a.txt".to_owned(),
        coding::workspace::TreeFile::regular(b"alpha\n".to_vec(), false),
    );
    tree.insert(
        "bin.dat".to_owned(),
        coding::workspace::TreeFile::regular(vec![0, 1, 2, 3], false),
    );
    tree.insert(
        "bin/tool".to_owned(),
        coding::workspace::TreeFile::regular(b"#!/bin/sh\n".to_vec(), true),
    );
    tree.insert(
        "dup-one.txt".to_owned(),
        coding::workspace::TreeFile::regular(b"same\n".to_vec(), false),
    );
    tree.insert(
        "dup-two.txt".to_owned(),
        coding::workspace::TreeFile::regular(b"same\n".to_vec(), false),
    );
    tree.insert(
        "link.txt".to_owned(),
        coding::workspace::TreeFile::link("a.txt"),
    );
    let workspace = coding::workspace_store::create(
        &db.pool,
        TENANT,
        None,
        coding::workspace_store::NewWorkspaceBase {
            kind: "empty",
            repo: None,
            git_ref: None,
            commit: None,
        },
        &tree,
    )
    .await
    .expect("create workspace");
    let id = workspace.id;

    let resp = post_json(&state, TENANT, "/api/workspaces/archive", json!({"id": id})).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("application/gzip")
    );
    assert_eq!(
        resp.headers()
            .get("x-workspace-revision")
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );
    assert_eq!(
        resp.headers()
            .get("x-workspace-files")
            .and_then(|value| value.to_str().ok()),
        Some("6")
    );
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("archive body")
        .to_bytes()
        .to_vec();
    let entries = decode_archive(&bytes);
    assert_eq!(
        entries.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "a.txt",
            "bin.dat",
            "bin/tool",
            "dup-one.txt",
            "dup-two.txt",
            "link.txt"
        ]
    );
    assert_eq!(entries["a.txt"].0, b"alpha\n".to_vec());
    assert_eq!(entries["bin.dat"].0, vec![0, 1, 2, 3]);
    assert_eq!(entries["bin/tool"].0, b"#!/bin/sh\n".to_vec());
    assert_eq!(entries["bin/tool"].1 & 0o111, 0o111);
    assert_eq!(entries["a.txt"].1 & 0o111, 0);
    assert_eq!(entries["dup-one.txt"].0, b"same\n".to_vec());
    assert_eq!(entries["dup-two.txt"].0, b"same\n".to_vec());
    assert_eq!(entries["link.txt"].2.as_deref(), Some("a.txt"));

    // Tree metadata (path, bytes, sha256, mode) matches the archive entries.
    let resp = post_json(&state, TENANT, "/api/workspaces/tree", json!({"id": id})).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let tree_json = body_json(resp).await;
    let tree_entries = tree_json["entries"].as_array().expect("tree entries");
    assert_eq!(tree_entries.len(), 6);
    for meta in tree_entries {
        let path = meta["path"].as_str().expect("path");
        let (data, mode, link) = &entries[path];
        let content: &[u8] = match link {
            Some(target) => target.as_bytes(),
            None => data.as_slice(),
        };
        let expected_sha = coding::workspace::sha256_hex(content);
        assert_eq!(
            meta["sha256"].as_str(),
            Some(expected_sha.as_str()),
            "{path}"
        );
        assert_eq!(
            meta["bytes"].as_i64(),
            Some(i64::try_from(content.len()).expect("len fits")),
            "{path}"
        );
        let expected_mode = if link.is_some() {
            "120000"
        } else if mode & 0o111 != 0 {
            "100755"
        } else {
            "100644"
        };
        assert_eq!(meta["mode"].as_str(), Some(expected_mode), "{path}");

        // Every file's bytes agree with the per-file blob route.
        let resp = post_json(
            &state,
            TENANT,
            "/api/workspaces/blob",
            json!({"id": id, "path": path}),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
        let blob = body_json(resp).await;
        let blob_bytes =
            coding::workspace::base64_decode(blob["data"].as_str().expect("data")).expect("base64");
        assert_eq!(blob_bytes, content, "{path}");
    }

    // The download is byte-identical to `source_archive::pack` over the same tree.
    let expected_pack: Vec<PackFile> = tree
        .iter()
        .map(|(path, file)| PackFile {
            path: path.clone(),
            data: file.data.clone(),
            executable: file.executable,
            symlink: file.symlink,
        })
        .collect();
    let expected = source_archive::pack(&expected_pack).expect("pack");
    assert_eq!(bytes, expected, "the archive matches source_archive::pack");
    db.finish().await;
}

/// @verify=CC-WS-ARCHIVE-02
#[allow(clippy::too_many_lines)] // reason: one fixture walks two revisions and the refusal cases.
#[tokio::test]
async fn archive_honours_revision_and_validates_it() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state).await;

    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({"id": id, "ops": [
            {"op": "write", "path": "a.txt", "text": "v1\n"},
            {"op": "write", "path": "keep.txt", "text": "same\n"},
            {"op": "write", "path": "run.sh", "text": "#!/bin/sh\necho v1\n", "executable": true},
            {"op": "write", "path": "bin.dat", "base64": "AAECAw=="}
        ]}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["revision"], 2);

    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({"id": id, "ops": [
            {"op": "write", "path": "a.txt", "text": "v2\n"},
            {"op": "delete", "path": "keep.txt"},
            {"op": "write", "path": "later.txt", "text": "new\n"},
            {"op": "write", "path": "bin.dat", "base64": "BAUGBw=="}
        ]}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["revision"], 3);

    // Revision 2 archives the old tree.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/archive",
        json!({"id": id, "revision": 2}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("x-workspace-revision")
            .and_then(|value| value.to_str().ok()),
        Some("2")
    );
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("archive body")
        .to_bytes()
        .to_vec();
    let entries = decode_archive(&bytes);
    assert_eq!(
        entries.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["a.txt", "bin.dat", "keep.txt", "run.sh"]
    );
    assert_eq!(entries["a.txt"].0, b"v1\n".to_vec());
    assert_eq!(entries["bin.dat"].0, vec![0, 1, 2, 3]);
    assert_eq!(entries["keep.txt"].0, b"same\n".to_vec());
    assert_eq!(entries["run.sh"].0, b"#!/bin/sh\necho v1\n".to_vec());
    assert_eq!(entries["run.sh"].1 & 0o111, 0o111);

    // Omitting revision archives the current tree (r3).
    let resp = post_json(&state, TENANT, "/api/workspaces/archive", json!({"id": id})).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("x-workspace-revision")
            .and_then(|value| value.to_str().ok()),
        Some("3")
    );
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("archive body")
        .to_bytes()
        .to_vec();
    let entries = decode_archive(&bytes);
    assert_eq!(
        entries.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["a.txt", "bin.dat", "later.txt", "run.sh"]
    );
    assert_eq!(entries["a.txt"].0, b"v2\n".to_vec());
    assert_eq!(entries["bin.dat"].0, vec![4, 5, 6, 7]);
    assert_eq!(entries["later.txt"].0, b"new\n".to_vec());

    // Unknown and negative revisions are typed refusals, never an archive.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/archive",
        json!({"id": id, "revision": 99}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(body_json(resp).await["error"]["code"], "revision_not_found");
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/archive",
        json!({"id": id, "revision": -1}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(resp).await["error"]["code"], "workspace_invalid");

    db.finish().await;
}

/// @verify=CC-WS-ARCHIVE-03
#[tokio::test]
async fn archive_is_tenant_scoped_and_requires_a_ready_workspace() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state).await;

    let resp = post_json(
        &state,
        OTHER_TENANT,
        "/api/workspaces/archive",
        json!({"id": id}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "workspace_not_found"
    );

    sqlx::query("UPDATE workspaces SET state = 'creating' WHERE id = $1::uuid")
        .bind(&id)
        .execute(&db.pool)
        .await
        .expect("mark creating");
    let resp = post_json(&state, TENANT, "/api/workspaces/archive", json!({"id": id})).await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "workspace_not_ready", "{body}");
    assert_eq!(body["error"]["retryable"], true);
    db.finish().await;
}

/// @verify=CC-WS-ARCHIVE-04
#[tokio::test]
async fn archive_missing_blob_is_a_deterministic_409() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state).await;
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces/apply",
        json!({"id": id, "ops": [
            {"op": "write", "path": "gone.txt", "text": "hello\n"}
        ]}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let sha = coding::workspace::sha256_hex(b"hello\n");
    // Simulate a corrupt blob store: the revision manifest keeps referencing the hash while its
    // blob row is gone (drop the FK in this test's private schema, as tests/worker.rs does).
    sqlx::query(
        "ALTER TABLE workspace_revision_files \
         DROP CONSTRAINT workspace_revision_files_tenant_id_sha256_fkey",
    )
    .execute(&db.pool)
    .await
    .expect("drop revision-blob FK");
    let deleted = sqlx::query("DELETE FROM workspace_blobs WHERE tenant_id = $1 AND sha256 = $2")
        .bind(TENANT)
        .bind(&sha)
        .execute(&db.pool)
        .await
        .expect("delete blob");
    assert_eq!(deleted.rows_affected(), 1);

    let resp = post_json(&state, TENANT, "/api/workspaces/archive", json!({"id": id})).await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "workspace_blob_missing", "{body}");
    let message = body["error"]["message"].as_str().expect("message");
    assert!(message.contains(&sha), "{message}");
    assert!(message.contains("gone.txt"), "{message}");
    db.finish().await;
}
