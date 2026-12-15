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

// ─────────────────────────────────────────────────────────────────────────────
// Git import through a stub GitHub API
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Default)]
struct GitStub {
    base: Arc<Mutex<String>>,
    tarball: Arc<Mutex<Vec<u8>>>,
}

async fn serve_git_stub(stub: GitStub) -> String {
    async fn token() -> Json<Value> {
        Json(json!({"token": "installation-token"}))
    }
    async fn commit() -> Json<Value> {
        Json(json!({"sha": "0123456789abcdef0123456789abcdef01234567"}))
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
    state.source_repos = vec!["fixture/repo".to_owned()];
    state.github_app = Some(github_app);

    // Not allowlisted: refused before any GitHub call.
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces",
        json!({"from": {"kind": "git", "repo": "evil/repo", "ref": "main"}}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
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
    assert_eq!(created["base_kind"], "git");
    assert_eq!(created["base_repo"], "fixture/repo");
    assert_eq!(
        created["base_commit"],
        "0123456789abcdef0123456789abcdef01234567"
    );
    assert_eq!(created["files"], 2);
    let id = created["id"].as_str().unwrap().to_owned();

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

#[test]
fn openapi_documents_the_workspace_surface() {
    let spec = serde_json::to_value(coding::openapi()).expect("openapi");
    for path in [
        "/api/workspaces",
        "/api/workspaces/status",
        "/api/workspaces/tree",
        "/api/workspaces/read",
        "/api/workspaces/blob",
        "/api/workspaces/search",
        "/api/workspaces/apply",
        "/api/workspaces/import",
        "/api/workspaces/diff",
        "/api/workspaces/symbols",
        "/api/workspaces/list",
        "/api/workspaces/delete",
        "/api/workspaces/restore",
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
async fn git_import_without_an_app_is_a_typed_unavailable() {
    let db = TestDb::new().await;
    let mut state = state_for(&db.pool);
    state.source_repos = vec!["fixture/repo".to_owned()];
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces",
        json!({"from": {"kind": "git", "repo": "fixture/repo", "ref": "main"}}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "workspace_git_not_configured"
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
    state.github_app = Some(github_app);

    // A repository on the delivery (write) allowlist is still refused for import.
    state.output_repos = vec!["fixture/repo".to_owned()];
    let resp = post_json(
        &state,
        TENANT,
        "/api/workspaces",
        json!({"from": {"kind": "git", "repo": "fixture/repo", "ref": "main"}}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "source_repo_not_allowed"
    );

    // An organisation pattern grants the import.
    state.source_repos = vec!["fixture/*".to_owned()];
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

    // The three unimplemented parity kinds are refused at create, not accepted as unsupported jobs.
    for kind in ["parity_schema", "parity_behaviour", "parity_perf"] {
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
            "unsupported_job_kind",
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
    state.source_repos = vec!["fixture/repo".to_owned()];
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
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["imported"], 2, "{body}");
    let skipped = body["skipped"].as_array().expect("skipped");
    assert_eq!(skipped.len(), 2, "{body}");
    assert_eq!(skipped[0]["path"], "escape");
    assert_eq!(skipped[0]["reason"], "unsafe_symlink");
    assert_eq!(skipped[1]["path"], "hard");
    assert_eq!(skipped[1]["reason"], "unsupported_type");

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
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let status = post_json(&state, TENANT, "/api/workspaces/status", json!({"id": id})).await;
    assert_eq!(body_json(status).await["revision"], 2);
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
