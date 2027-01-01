//! Protected / read-only workspace roots and origin provenance.
//!
//! `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip. Each test gets its own
//! schema in the shared Postgres 19.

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

use coding::deliver::execute_with_allowlist;
use coding::domain::JobKind;
use coding::github_app::GitHubApp;
use coding::source_archive::{self, PackFile};
use coding::store::{self, JobClaim, LeaseOwner};
use coding::workspace_store::{self, NewWorkspaceBase};
use coding::{AppState, app, db};

const TENANT: &str = "workspace-roots-test";
const JOB_ID: &str = "00000000-0000-0000-0000-000000000042";

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL").expect(
            "TEST_DATABASE_URL must point at a real Postgres 19: workspace roots tests never skip",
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
        let schema = format!("wsroots_{}_{nanos}_{seq}", std::process::id());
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

async fn post_json(state: &AppState, path: &str, body: Value) -> Response {
    app(state.clone())
        .oneshot(
            Request::post(path)
                .header("content-type", "application/json")
                .header("x-tenant-id", TENANT)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn upload_source(pool: &PgPool, files: &[(&str, &[u8])]) -> String {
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
        TENANT,
        &sha,
        i64::try_from(blob.len()).unwrap(),
        i32::try_from(files.len()).unwrap(),
        &blob,
    )
    .await
    .expect("store source")
}

async fn create_empty(state: &AppState) -> String {
    let resp = post_json(state, "/api/workspaces", json!({"from": {"kind": "empty"}})).await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["id"].as_str().expect("id").to_owned()
}

async fn status(state: &AppState, id: &str) -> Value {
    let resp = post_json(state, "/api/workspaces/status", json!({"id": id})).await;
    assert_eq!(resp.status(), StatusCode::OK);
    body_json(resp).await
}

async fn import_upload(
    state: &AppState,
    id: &str,
    source: &str,
    prefix: &str,
    read_only: bool,
) -> Response {
    post_json(
        state,
        "/api/workspaces/import",
        json!({
            "id": id,
            "from": {"kind": "upload", "id": source},
            "prefix": prefix,
            "read_only": read_only,
        }),
    )
    .await
}

/// Two read-only Python source roots and a writable Rust target root in one workspace.
async fn protected_workspace(db: &TestDb, state: &AppState) -> String {
    let id = create_empty(state).await;
    let a = upload_source(&db.pool, &[("app.py", b"print('a')\n")]).await;
    let b = upload_source(&db.pool, &[("app.py", b"print('b')\n")]).await;
    let t = upload_source(&db.pool, &[("Cargo.toml", b"[package]\nname = \"t\"\n")]).await;
    for (source, prefix, read_only) in [
        (&a, "sources/a", true),
        (&b, "sources/b", true),
        (&t, "target", false),
    ] {
        let resp = import_upload(state, &id, source, prefix, read_only).await;
        assert_eq!(resp.status(), StatusCode::OK, "{}", body_json(resp).await);
    }
    id
}

#[tokio::test]
async fn roots_are_recorded_and_returned_by_status() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = protected_workspace(&db, &state).await;

    let body = status(&state, &id).await;
    let roots = body["roots"].as_array().expect("roots array");
    let by_root = |prefix: &str| {
        roots
            .iter()
            .find(|root| root["root"] == prefix)
            .unwrap_or_else(|| panic!("root {prefix} missing from {body}"))
    };
    for prefix in ["sources/a", "sources/b"] {
        let root = by_root(prefix);
        assert_eq!(root["origin_kind"], "upload");
        assert_eq!(root["read_only"], true);
    }
    let target = by_root("target");
    assert_eq!(target["origin_kind"], "upload");
    assert_eq!(target["read_only"], false);

    db.finish().await;
}

#[tokio::test]
async fn git_workspace_creation_records_read_only_origin() {
    let db = TestDb::new().await;
    let mut tree = coding::workspace::Tree::new();
    tree.insert(
        "src/lib.rs".to_owned(),
        coding::workspace::TreeFile {
            data: b"pub fn f() {}\n".to_vec(),
            executable: false,
            symlink: false,
        },
    );
    let meta = workspace_store::create_with_read_only(
        &db.pool,
        TENANT,
        Some("git-ro"),
        NewWorkspaceBase {
            kind: "git",
            repo: Some("nonagenticai/coding"),
            git_ref: Some("main"),
            commit: Some("0123456789abcdef0123456789abcdef01234567"),
        },
        &tree,
        true,
    )
    .await
    .expect("create read-only git workspace");
    assert_eq!(meta.roots.len(), 1, "{:?}", meta.roots);
    let root = &meta.roots[0];
    assert_eq!(root.root, "");
    assert_eq!(root.origin_kind, "git");
    assert_eq!(root.origin_repo.as_deref(), Some("nonagenticai/coding"));
    assert_eq!(root.origin_ref.as_deref(), Some("main"));
    assert_eq!(
        root.origin_commit.as_deref(),
        Some("0123456789abcdef0123456789abcdef01234567")
    );
    assert!(root.read_only);

    let state = state_for(&db.pool);
    let body = status(&state, &meta.id).await;
    assert_eq!(body["roots"][0]["read_only"], true);
    assert_eq!(body["roots"][0]["origin_kind"], "git");

    db.finish().await;
}

#[tokio::test]
async fn protected_root_mutation_is_refused() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = protected_workspace(&db, &state).await;
    let initial = status(&state, &id).await;
    let before = initial["revision"].as_i64().expect("revision");
    let before_files = initial["files"].as_i64().expect("files");

    for op in [
        json!({"op": "write", "path": "sources/a/app.py", "text": "changed\n"}),
        json!({"op": "edit", "path": "sources/a/app.py", "old_text": "a", "new_text": "b"}),
        json!({"op": "delete", "path": "sources/b/app.py"}),
        json!({"op": "move", "from": "sources/a/app.py", "to": "target/app.py"}),
        json!({"op": "move", "from": "target/Cargo.toml", "to": "sources/a/Cargo.toml"}),
        // Directory operations that would delete, move or create beneath a protected root.
        json!({"op": "delete", "path": "sources/a"}),
        json!({"op": "delete", "path": "sources"}),
        json!({"op": "move", "from": "sources", "to": "moved"}),
        json!({"op": "mkdir", "path": "sources/a/newdir"}),
    ] {
        let resp = post_json(
            &state,
            "/api/workspaces/apply",
            json!({"id": id, "ops": [op.clone()]}),
        )
        .await;
        let code = resp.status();
        let body = body_json(resp).await;
        assert_eq!(code, StatusCode::CONFLICT, "op {op} -> {body}");
        assert_eq!(body["error"]["code"], "path_protected", "op {op} -> {body}");
    }
    let after = status(&state, &id).await;
    assert_eq!(
        after["revision"].as_i64(),
        Some(before),
        "no revision bump on refusal"
    );
    assert_eq!(
        after["files"].as_i64(),
        Some(before_files),
        "no file moved on refusal"
    );

    // The writable target root is still mutable.
    let resp = post_json(
        &state,
        "/api/workspaces/apply",
        json!({
            "id": id,
            "ops": [{"op": "write", "path": "target/src/lib.rs", "text": "pub fn f() {}\n"}]
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    db.finish().await;
}

#[tokio::test]
async fn delivery_and_import_refuse_protected_roots() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = protected_workspace(&db, &state).await;

    // Importing into a protected root is refused with path_protected.
    let extra = upload_source(&db.pool, &[("app.py", b"print('x')\n")]).await;
    let resp = post_json(
        &state,
        "/api/workspaces/import",
        json!({
            "id": id,
            "from": {"kind": "upload", "id": extra},
            "prefix": "sources/a",
            "replace": true
        }),
    )
    .await;
    let code = resp.status();
    let body = body_json(resp).await;
    assert_eq!(code, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "path_protected");

    // Delivering a subtree that is protected is refused before any GitHub call.
    let app = GitHubApp::with_signer("1", "2", "http://127.0.0.1:1", |_| Ok(vec![1u8; 256]));
    let claim = |output_root: Option<&str>| JobClaim {
        id: JOB_ID.to_owned(),
        tenant_id: TENANT.to_owned(),
        kind: JobKind::GithubOp,
        workspace_id: None,
        input: json!({
            "source": {"kind": "workspace", "id": id},
            "output": {
                "repo": "fixture/deliver",
                "base": "main",
                "branch_prefix": "coding/deliver",
                "title": "Deliver",
                "body": "Body",
                "root": output_root,
            }
        }),
        timeout_seconds: 60,
        attempts: 1,
        shutdowns: 0,
        tier: coding::job_tier::JobTier::Heavy,
        escalated: false,
        lease_owner: LeaseOwner::new("test-worker/unit"),
    };
    for output_root in [Some("sources/a"), Some("sources/a/app.py")] {
        let error = execute_with_allowlist(
            &db.pool,
            Some(&app),
            claim(output_root),
            &["fixture/deliver".to_owned()],
        )
        .await
        .expect_err("a protected delivery root is refused");
        assert_eq!(
            error.code, "path_protected",
            "root {output_root:?}: {error:?}"
        );
    }

    db.finish().await;
}

#[tokio::test]
async fn checkpoint_and_restore_keep_protection() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = protected_workspace(&db, &state).await;

    let resp = post_json(
        &state,
        "/api/workspaces/checkpoint",
        json!({"id": id, "label": "before-target-edit"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let pinned = status(&state, &id).await["revision"]
        .as_i64()
        .expect("revision");

    let resp = post_json(
        &state,
        "/api/workspaces/apply",
        json!({
            "id": id,
            "ops": [{"op": "write", "path": "target/src/lib.rs", "text": "pub fn f() {}\n"}]
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = post_json(
        &state,
        "/api/workspaces/restore",
        json!({"id": id, "revision": pinned}),
    )
    .await;
    let code = resp.status();
    let body = body_json(resp).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert_eq!(body["changed"], true, "{body}");

    let body = status(&state, &id).await;
    let roots = body["roots"].as_array().expect("roots array");
    assert!(
        roots
            .iter()
            .any(|root| root["root"] == "sources/a" && root["read_only"] == true)
    );
    assert!(
        roots
            .iter()
            .any(|root| root["root"] == "target" && root["read_only"] == false)
    );

    let resp = post_json(
        &state,
        "/api/workspaces/apply",
        json!({"id": id, "ops": [{"op": "delete", "path": "sources/b/app.py"}]}),
    )
    .await;
    let code = resp.status();
    let body = body_json(resp).await;
    assert_eq!(code, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "path_protected");

    db.finish().await;
}
