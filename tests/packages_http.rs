//! Package and system-dependency HTTP tests against a real Postgres (schema-isolated per test).
//! `TEST_DATABASE_URL` is required: these tests fail closed, never skip.

#![allow(clippy::too_many_lines, clippy::similar_names, clippy::assert_is_empty)] // reason: end-to-end HTTP scenario tests read as linear flows.

use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use tower::ServiceExt;

use coding::workspace::{Tree, TreeFile};
use coding::workspace_store::{self, NewWorkspaceBase};
use coding::{AppState, app, db};

const TENANT: &str = "packages-test";
const OTHER_TENANT: &str = "packages-other";

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must point at a real Postgres: package tests never skip");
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
        let schema = format!("packages_{}_{nanos}_{seq}", std::process::id());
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

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    serde_json::from_slice(&bytes).expect("json body")
}

async fn post_json(
    state: &AppState,
    tenant: &str,
    path: &str,
    body: Value,
) -> axum::response::Response {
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

async fn create_workspace(pool: &PgPool, tenant: &str, files: &[(&str, &str)]) -> (String, i64) {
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
        Some("pkg-test"),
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
    (meta.id, meta.revision)
}

async fn read_workspace_file(pool: &PgPool, tenant: &str, id: &str, path: &str) -> String {
    let (_meta, tree) = workspace_store::load_snapshot(pool, tenant, id)
        .await
        .expect("snapshot");
    let file = tree
        .get(path)
        .unwrap_or_else(|| panic!("missing workspace file {path}"));
    String::from_utf8(file.data.clone()).expect("utf8")
}

const CARGO_TOML: &str = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1\"\ntokio = { version = \"1\", features = [\"full\"] }\n";
const CARGO_LOCK: &str = "version = 4\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\n";
const PYPROJECT: &str =
    "[project]\nname = \"demo\"\nversion = \"0.1.0\"\ndependencies = [\"requests>=2.0\"]\n";
const UV_LOCK: &str = "version = 1\n\n[[package]]\nname = \"requests\"\nversion = \"2.32.0\"\n";
const PACKAGE_JSON: &str =
    "{\n  \"name\": \"web\",\n  \"dependencies\": {\n    \"react\": \"^19.0.0\"\n  }\n}\n";
const PACKAGE_LOCK: &str = "{\"name\":\"web\",\"lockfileVersion\":3,\"packages\":{\"\":{\"name\":\"web\"},\"node_modules/react\":{\"version\":\"19.0.0\"}}}";

#[tokio::test]
async fn status_install_and_in_range_upgrade_are_honest() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision) = create_workspace(
        &db.pool,
        TENANT,
        &[
            ("Cargo.toml", CARGO_TOML),
            ("Cargo.lock", CARGO_LOCK),
            ("pyproject.toml", PYPROJECT),
            ("uv.lock", UV_LOCK),
            ("web/package.json", PACKAGE_JSON),
            ("web/package-lock.json", PACKAGE_LOCK),
        ],
    )
    .await;

    let status = post_json(
        &state,
        TENANT,
        "/api/packages/status",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(status.status(), StatusCode::OK);
    let body = body_json(status).await;
    assert_eq!(body["state"], "ok");
    assert_eq!(body["registry_checked"], false);
    assert_eq!(body["revision"], revision);
    assert!(
        body["note"]
            .as_str()
            .unwrap()
            .contains("no registry freshness"),
        "{body}"
    );
    let manifests: Vec<&str> = body["manifests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["path"].as_str().unwrap())
        .collect();
    assert!(manifests.contains(&"Cargo.lock"));
    assert!(manifests.contains(&"uv.lock"));
    assert!(manifests.contains(&"web/package.json"));
    let packages: Vec<&str> = body["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert!(packages.contains(&"serde"));
    assert!(packages.contains(&"requests"));
    assert!(packages.contains(&"react"));

    // Another tenant cannot read the workspace.
    let foreign = post_json(
        &state,
        OTHER_TENANT,
        "/api/packages/status",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(foreign.status(), StatusCode::NOT_FOUND);

    // Empty workspace: no manifests is not a health verdict.
    let (empty_id, _) = create_workspace(&db.pool, TENANT, &[]).await;
    let empty = post_json(
        &state,
        TENANT,
        "/api/packages/status",
        json!({"workspace_id": empty_id}),
    )
    .await;
    assert_eq!(empty.status(), StatusCode::OK);
    let empty_body = body_json(empty).await;
    assert_eq!(empty_body["state"], "no_manifests");
    assert!(empty_body["reasons"].as_array().unwrap().iter().any(|r| {
        r.as_str()
            .unwrap()
            .contains("not a dependency-health verdict")
    }));

    // Install: several managers detected, no manager named -> unavailable with a reason.
    let ambiguous = post_json(
        &state,
        TENANT,
        "/api/packages/install",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(ambiguous.status(), StatusCode::OK);
    let ambiguous_body = body_json(ambiguous).await;
    assert_eq!(ambiguous_body["state"], "unavailable");
    assert!(
        ambiguous_body["reason"]
            .as_str()
            .unwrap()
            .contains("several package managers")
    );
    assert!(ambiguous_body["job"].is_null());

    // Install with explicit manager submits a bounded command job.
    let install = post_json(
        &state,
        TENANT,
        "/api/packages/install",
        json!({"workspace_id": workspace_id, "manager": "cargo", "timeout_seconds": 300}),
    )
    .await;
    assert_eq!(install.status(), StatusCode::ACCEPTED);
    let install_body = body_json(install).await;
    assert_eq!(install_body["state"], "submitted");
    assert_eq!(install_body["manager"], "cargo");
    assert_eq!(install_body["argv"], json!(["cargo", "fetch"]));
    assert_eq!(install_body["mutates"], true);
    assert_eq!(install_body["job"]["kind"], "command");
    assert_eq!(install_body["job"]["status"], "queued");
    assert_eq!(install_body["job"]["workspace_id"], workspace_id);

    // In-range upgrade reuses dependency_upgrade; ambiguous ecosystems must be named.
    let ambiguous_upgrade = post_json(
        &state,
        TENANT,
        "/api/packages/upgrade/in-range",
        json!({"workspace_id": workspace_id, "expected_revision": revision, "packages": ["serde"]}),
    )
    .await;
    assert_eq!(ambiguous_upgrade.status(), StatusCode::OK);
    let ambiguous_upgrade_body = body_json(ambiguous_upgrade).await;
    assert_eq!(ambiguous_upgrade_body["state"], "unavailable");
    assert!(
        ambiguous_upgrade_body["reason"]
            .as_str()
            .unwrap()
            .contains("name the target ecosystem")
    );

    let upgrade = post_json(
        &state,
        TENANT,
        "/api/packages/upgrade/in-range",
        json!({
            "workspace_id": workspace_id,
            "expected_revision": revision,
            "packages": ["serde"],
            "apply": true,
            "ecosystem": "rust",
            "timeout_seconds": 600
        }),
    )
    .await;
    assert_eq!(upgrade.status(), StatusCode::ACCEPTED);
    let upgrade_body = body_json(upgrade).await;
    assert_eq!(upgrade_body["state"], "submitted");
    assert_eq!(upgrade_body["ecosystem"], "rust");
    assert_eq!(upgrade_body["job"]["kind"], "dependency_upgrade");
    assert_eq!(upgrade_body["job"]["status"], "queued");

    // Stale revision pin refuses before submitting.
    let stale = post_json(
        &state,
        TENANT,
        "/api/packages/upgrade/in-range",
        json!({
            "workspace_id": workspace_id,
            "expected_revision": revision + 5,
            "packages": ["serde"],
            "ecosystem": "rust"
        }),
    )
    .await;
    assert_eq!(stale.status(), StatusCode::CONFLICT);
    let stale_body = body_json(stale).await;
    assert_eq!(stale_body["error"]["code"], "revision_conflict");
    assert_eq!(stale_body["error"]["details"]["current_revision"], revision);

    // JavaScript-only workspace: in-range upgrade submits dependency_upgrade for the js profile.
    let (js_id, js_rev) = create_workspace(
        &db.pool,
        TENANT,
        &[
            ("package.json", PACKAGE_JSON),
            ("package-lock.json", PACKAGE_LOCK),
        ],
    )
    .await;
    let js_upgrade = post_json(
        &state,
        TENANT,
        "/api/packages/upgrade/in-range",
        json!({"workspace_id": js_id, "expected_revision": js_rev}),
    )
    .await;
    assert_eq!(js_upgrade.status(), StatusCode::ACCEPTED);
    let js_body = body_json(js_upgrade).await;
    assert_eq!(js_body["state"], "submitted");
    assert_eq!(js_body["ecosystem"], "javascript");
    assert_eq!(js_body["job"]["kind"], "dependency_upgrade");
    assert_eq!(js_body["job"]["status"], "queued");

    // A Yarn lockfile only: unavailable with an honest reason, not "up to date".
    let (js_yarn_id, js_yarn_rev) = create_workspace(
        &db.pool,
        TENANT,
        &[
            ("package.json", PACKAGE_JSON),
            ("yarn.lock", "# yarn lockfile v1\n"),
        ],
    )
    .await;
    let js_yarn = post_json(
        &state,
        TENANT,
        "/api/packages/upgrade/in-range",
        json!({"workspace_id": js_yarn_id, "expected_revision": js_yarn_rev}),
    )
    .await;
    assert_eq!(js_yarn.status(), StatusCode::OK);
    let js_yarn_body = body_json(js_yarn).await;
    assert_eq!(js_yarn_body["state"], "unavailable");
    assert!(js_yarn_body["reason"].as_str().unwrap().contains("yarn"));

    // Yarn is recognised but not on the command allowlist: unavailable with a reason.
    let (yarn_id, _) = create_workspace(
        &db.pool,
        TENANT,
        &[
            ("package.json", PACKAGE_JSON),
            ("yarn.lock", "# yarn lockfile v1\n"),
        ],
    )
    .await;
    let yarn_install = post_json(
        &state,
        TENANT,
        "/api/packages/install",
        json!({"workspace_id": yarn_id}),
    )
    .await;
    assert_eq!(yarn_install.status(), StatusCode::OK);
    let yarn_body = body_json(yarn_install).await;
    assert_eq!(yarn_body["state"], "unavailable");
    assert!(yarn_body["reason"].as_str().unwrap().contains("yarn"));

    db.finish().await;
}

#[tokio::test]
async fn in_range_upgrade_defaults_to_rust_or_python_beside_a_javascript_lockfile() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let web = [
        ("web/package.json", PACKAGE_JSON),
        ("web/package-lock.json", PACKAGE_LOCK),
    ];
    for (native, expected) in [
        (
            [("Cargo.toml", CARGO_TOML), ("Cargo.lock", CARGO_LOCK)],
            "rust",
        ),
        (
            [("pyproject.toml", PYPROJECT), ("uv.lock", UV_LOCK)],
            "python",
        ),
    ] {
        let files = [native, web].concat();
        let (workspace_id, revision) = create_workspace(&db.pool, TENANT, &files).await;
        let response = post_json(
            &state,
            TENANT,
            "/api/packages/upgrade/in-range",
            json!({"workspace_id": workspace_id, "expected_revision": revision}),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED, "{expected}");
        let body = body_json(response).await;
        assert_eq!(body["state"], "submitted", "{body}");
        assert_eq!(body["ecosystem"], expected, "{body}");
        assert_eq!(body["job"]["kind"], "dependency_upgrade", "{body}");
        assert_eq!(submitted_upgrade_ecosystem(&db.pool, &body).await, expected);
    }
    db.finish().await;
}

/// The ecosystem the submitted job tells the runner to upgrade.
async fn submitted_upgrade_ecosystem(pool: &PgPool, body: &Value) -> Value {
    let input: Value = sqlx::query_scalar("SELECT input FROM jobs WHERE id = $1::uuid")
        .bind(body["job"]["id"].as_str().expect("job id"))
        .fetch_one(pool)
        .await
        .expect("job input");
    input["upgrade"]["ecosystem"].clone()
}

/// A runner from before `input.upgrade.ecosystem` refuses the field, so an ordinary call for a
/// workspace with one ecosystem does not carry it.
#[tokio::test]
async fn in_range_upgrade_sends_the_ecosystem_only_when_it_is_needed() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let rust = [("Cargo.toml", CARGO_TOML), ("Cargo.lock", CARGO_LOCK)];
    let python = [("pyproject.toml", PYPROJECT), ("uv.lock", UV_LOCK)];
    let javascript = [
        ("package.json", PACKAGE_JSON),
        ("package-lock.json", PACKAGE_LOCK),
    ];
    let go = [("go.mod", "module example.com/x\n\ngo 1.23\n")];
    for (files, requested, served, sent) in [
        (rust.to_vec(), None, "rust", false),
        (python.to_vec(), None, "python", false),
        (javascript.to_vec(), None, "javascript", false),
        (rust.to_vec(), Some("rust"), "rust", true),
        ([rust, javascript].concat(), None, "rust", true),
        ([&rust[..], &go[..]].concat(), None, "rust", true),
    ] {
        let (workspace_id, revision) = create_workspace(&db.pool, TENANT, &files).await;
        let mut request = json!({"workspace_id": workspace_id, "expected_revision": revision});
        if let Some(requested) = requested {
            request["ecosystem"] = json!(requested);
        }
        let response = post_json(&state, TENANT, "/api/packages/upgrade/in-range", request).await;
        let status = response.status();
        let body = body_json(response).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        assert_eq!(body["ecosystem"], served, "{body}");
        let expected = if sent { json!(served) } else { Value::Null };
        assert_eq!(
            submitted_upgrade_ecosystem(&db.pool, &body).await,
            expected,
            "{files:?} {requested:?}"
        );
    }
    db.finish().await;
}

#[tokio::test]
async fn package_routes_refuse_a_name_that_reads_as_an_option() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision) = create_workspace(
        &db.pool,
        TENANT,
        &[
            ("package.json", PACKAGE_JSON),
            ("package-lock.json", PACKAGE_LOCK),
        ],
    )
    .await;
    for (path, extra) in [
        (
            "/api/packages/upgrade/in-range",
            json!({"packages": ["--latest"]}),
        ),
        (
            "/api/packages/add",
            json!({"name": "--latest", "constraint": "1.0.0"}),
        ),
        ("/api/packages/remove", json!({"name": "--latest"})),
        (
            "/api/packages/replace",
            json!({"old_name": "ms", "name": "--latest", "constraint": "1.0.0"}),
        ),
    ] {
        let mut request = extra;
        request["workspace_id"] = json!(workspace_id);
        request["expected_revision"] = json!(revision);
        let response = post_json(&state, TENANT, path, request).await;
        let status = response.status();
        let body = body_json(response).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
    }
    db.finish().await;
}

#[tokio::test]
async fn in_range_upgrade_serves_only_the_named_ecosystem() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    for (package, lock, served) in [
        ("package.json", "package-lock.json", true),
        ("web/package.json", "web/package-lock.json", false),
    ] {
        let (workspace_id, revision) = create_workspace(
            &db.pool,
            TENANT,
            &[
                ("Cargo.toml", CARGO_TOML),
                ("Cargo.lock", CARGO_LOCK),
                (package, PACKAGE_JSON),
                (lock, PACKAGE_LOCK),
            ],
        )
        .await;
        let response = post_json(
            &state,
            TENANT,
            "/api/packages/upgrade/in-range",
            json!({
                "workspace_id": workspace_id,
                "expected_revision": revision,
                "ecosystem": "javascript"
            }),
        )
        .await;
        let status = response.status();
        let body = body_json(response).await;
        if served {
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            assert_eq!(body["ecosystem"], "javascript", "{body}");
            assert_eq!(
                submitted_upgrade_ecosystem(&db.pool, &body).await,
                "javascript"
            );
        } else {
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["state"], "unavailable", "{body}");
            assert!(body["job"].is_null(), "{body}");
            let reason = body["reason"].as_str().expect("reason");
            assert!(reason.contains("only in a subdirectory"), "{reason}");
        }
    }
    db.finish().await;
}

/// Every `ecosystem` choice on a root `Cargo.toml` beside a root JavaScript lockfile.
#[tokio::test]
async fn in_range_upgrade_resolves_each_ecosystem_choice_beside_a_root_javascript_lockfile() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let locked = [
        ("Cargo.toml", CARGO_TOML),
        ("Cargo.lock", CARGO_LOCK),
        ("package.json", PACKAGE_JSON),
        ("package-lock.json", PACKAGE_LOCK),
    ];
    let unlocked = [locked[0], locked[2], locked[3]];
    for (files, requested, expected) in [
        (&locked[..], None, Some("rust")),
        (&locked[..], Some("rust"), Some("rust")),
        (&locked[..], Some("javascript"), Some("javascript")),
        (&locked[..], Some("python"), None),
        // Without a Cargo.lock there is nothing to upgrade for Rust, and it is not the default.
        (&unlocked[..], None, Some("javascript")),
        (&unlocked[..], Some("rust"), None),
    ] {
        let case = format!("{} files, {requested:?}", files.len());
        let (workspace_id, revision) = create_workspace(&db.pool, TENANT, files).await;
        let mut request = json!({"workspace_id": workspace_id, "expected_revision": revision});
        if let Some(requested) = requested {
            request["ecosystem"] = json!(requested);
        }
        let response = post_json(&state, TENANT, "/api/packages/upgrade/in-range", request).await;
        let status = response.status();
        let body = body_json(response).await;
        if let Some(expected) = expected {
            assert_eq!(status, StatusCode::ACCEPTED, "{case}: {body}");
            assert_eq!(body["ecosystem"], expected, "{case}: {body}");
            assert_eq!(
                submitted_upgrade_ecosystem(&db.pool, &body).await,
                expected,
                "{case}"
            );
        } else {
            assert_eq!(status, StatusCode::OK, "{case}: {body}");
            assert_eq!(body["state"], "unavailable", "{case}: {body}");
            assert!(body["job"].is_null(), "{case}: {body}");
        }
    }
    db.finish().await;
}

#[tokio::test]
async fn removing_a_hash_pinned_requirement_leaves_no_orphaned_hashes() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let requirements = "bar==1.0 \\\n    --hash=sha256:cccc\nfoo==1.0 \\\n    --hash=sha256:aaaa \\\n    --hash=sha256:bbbb\n";
    let (workspace_id, revision) =
        create_workspace(&db.pool, TENANT, &[("requirements.txt", requirements)]).await;
    let response = post_json(
        &state,
        TENANT,
        "/api/packages/remove",
        json!({"workspace_id": workspace_id, "expected_revision": revision, "name": "foo"}),
    )
    .await;
    let status = response.status();
    let body = body_json(response).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "applied", "{body}");
    let after = read_workspace_file(&db.pool, TENANT, &workspace_id, "requirements.txt").await;
    assert_eq!(after, "bar==1.0 \\\n    --hash=sha256:cccc\n");
    db.finish().await;
}

#[tokio::test]
async fn adding_or_replacing_in_a_hash_pinned_requirements_file_is_refused() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    // Its one requirement is the hashed one: a replace must not drop the pinning silently.
    let requirements = "foo==1.0 \\\n    --hash=sha256:aaaa\n";
    let (workspace_id, revision) =
        create_workspace(&db.pool, TENANT, &[("requirements.txt", requirements)]).await;
    for (path, extra) in [
        ("/api/packages/add", json!({"name": "new"})),
        (
            "/api/packages/replace",
            json!({"old_name": "foo", "name": "new"}),
        ),
    ] {
        let mut request = extra;
        request["workspace_id"] = json!(workspace_id);
        request["expected_revision"] = json!(revision);
        request["constraint"] = json!("==2.0");
        let response = post_json(&state, TENANT, path, request).await;
        let status = response.status();
        let body = body_json(response).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        assert_eq!(body["error"]["code"], "manifest_edit_failed", "{body}");
        let after = read_workspace_file(&db.pool, TENANT, &workspace_id, "requirements.txt").await;
        assert_eq!(after, requirements, "{path}");
    }
    db.finish().await;
}

#[tokio::test]
async fn major_upgrade_edits_packages_that_live_in_different_manifests() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision) = create_workspace(
        &db.pool,
        TENANT,
        &[
            ("a/Cargo.toml", "[dependencies]\nserde = \"1\"\n"),
            ("b/Cargo.toml", "[dependencies]\ntokio = \"1\"\n"),
        ],
    )
    .await;
    let response = post_json(
        &state,
        TENANT,
        "/api/packages/upgrade/major",
        json!({
            "workspace_id": workspace_id,
            "expected_revision": revision,
            "packages": ["serde", "tokio"],
            "new_constraint": "2"
        }),
    )
    .await;
    let status = response.status();
    let body = body_json(response).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "applied", "{body}");
    for (path, line) in [
        ("a/Cargo.toml", "serde = \"2\""),
        ("b/Cargo.toml", "tokio = \"2\""),
    ] {
        let text = read_workspace_file(&db.pool, TENANT, &workspace_id, path).await;
        assert!(text.contains(line), "{text}");
    }
    db.finish().await;
}

#[tokio::test]
async fn manifest_edits_major_cve_add_remove_replace() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision) = create_workspace(
        &db.pool,
        TENANT,
        &[
            ("Cargo.toml", CARGO_TOML),
            ("Cargo.lock", CARGO_LOCK),
            ("pyproject.toml", PYPROJECT),
            ("uv.lock", UV_LOCK),
            ("web/package.json", PACKAGE_JSON),
            ("web/package-lock.json", PACKAGE_LOCK),
        ],
    )
    .await;

    // Major upgrade without evidence is unavailable, never "up to date".
    let no_target = post_json(
        &state,
        TENANT,
        "/api/packages/upgrade/major",
        json!({
            "workspace_id": workspace_id,
            "expected_revision": revision,
            "packages": ["serde"]
        }),
    )
    .await;
    assert_eq!(no_target.status(), StatusCode::OK);
    let no_target_body = body_json(no_target).await;
    assert_eq!(no_target_body["state"], "unavailable");
    assert!(
        no_target_body["reason"]
            .as_str()
            .unwrap()
            .contains("unavailable deterministically")
    );
    assert_eq!(no_target_body["revision"], revision);

    // Explicit constraint rewrites the matching manifest and advances the revision.
    let major = post_json(
        &state,
        TENANT,
        "/api/packages/upgrade/major",
        json!({
            "workspace_id": workspace_id,
            "expected_revision": revision,
            "packages": ["serde"],
            "new_constraint": ">=2,<3"
        }),
    )
    .await;
    assert_eq!(major.status(), StatusCode::OK);
    let major_body = body_json(major).await;
    assert_eq!(major_body["state"], "applied");
    assert_eq!(major_body["changed"], true);
    assert_eq!(major_body["changed_files"], json!(["Cargo.toml"]));
    assert_eq!(major_body["lockfile_updated"], false);
    let rev2 = major_body["revision"].as_i64().unwrap();
    assert_eq!(rev2, revision + 1);
    let cargo = read_workspace_file(&db.pool, TENANT, &workspace_id, "Cargo.toml").await;
    assert!(cargo.contains("serde = \">=2,<3\""), "{cargo}");
    let lock = read_workspace_file(&db.pool, TENANT, &workspace_id, "Cargo.lock").await;
    assert_eq!(lock, CARGO_LOCK);

    // Same constraint again: no_change with the same revision.
    let repeat = post_json(
        &state,
        TENANT,
        "/api/packages/upgrade/major",
        json!({
            "workspace_id": workspace_id,
            "expected_revision": rev2,
            "packages": ["serde"],
            "new_constraint": ">=2,<3"
        }),
    )
    .await;
    assert_eq!(repeat.status(), StatusCode::OK);
    let repeat_body = body_json(repeat).await;
    assert_eq!(repeat_body["state"], "no_change");
    assert_eq!(repeat_body["changed"], false);
    assert_eq!(repeat_body["revision"], rev2);

    // Unknown package is a 404 and changes nothing.
    let missing = post_json(
        &state,
        TENANT,
        "/api/packages/upgrade/major",
        json!({
            "workspace_id": workspace_id,
            "expected_revision": rev2,
            "packages": ["nope"],
            "new_constraint": ">=1"
        }),
    )
    .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        body_json(missing).await["error"]["code"],
        "package_not_found"
    );

    // CVE without explicit fix/fix data: unavailable, advisory_verified false, no clean claim.
    let cve_unavailable = post_json(
        &state,
        TENANT,
        "/api/packages/upgrade/cve",
        json!({
            "workspace_id": workspace_id,
            "expected_revision": rev2,
            "packages": ["serde"]
        }),
    )
    .await;
    assert_eq!(cve_unavailable.status(), StatusCode::OK);
    let cve_unavailable_body = body_json(cve_unavailable).await;
    assert_eq!(cve_unavailable_body["state"], "unavailable");
    assert_eq!(cve_unavailable_body["advisory_verified"], false);
    assert!(
        cve_unavailable_body["reason"]
            .as_str()
            .unwrap()
            .contains("not a clean CVE verdict")
    );

    // CVE with explicit target rewrites the manifest but never claims verified advisories.
    let cve = post_json(
        &state,
        TENANT,
        "/api/packages/upgrade/cve",
        json!({
            "workspace_id": workspace_id,
            "expected_revision": rev2,
            "packages": ["serde"],
            "target_version": "3.0.0"
        }),
    )
    .await;
    assert_eq!(cve.status(), StatusCode::OK);
    let cve_body = body_json(cve).await;
    assert_eq!(cve_body["state"], "applied");
    assert_eq!(cve_body["advisory_verified"], false);
    assert!(cve_body["notes"].as_array().unwrap().iter().any(|note| {
        note.as_str()
            .unwrap()
            .contains("does not prove any CVE is remediated")
    }));
    let rev3 = cve_body["revision"].as_i64().unwrap();
    let cargo = read_workspace_file(&db.pool, TENANT, &workspace_id, "Cargo.toml").await;
    assert!(cargo.contains("serde = \"^3.0.0\""), "{cargo}");

    // Add without narrowing is ambiguous across three manifests.
    let ambiguous = post_json(
        &state,
        TENANT,
        "/api/packages/add",
        json!({
            "workspace_id": workspace_id,
            "expected_revision": rev3,
            "name": "anyhow",
            "version": "1"
        }),
    )
    .await;
    assert_eq!(ambiguous.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(ambiguous).await["error"]["code"],
        "manifest_ambiguous"
    );

    // Add with ecosystem selects Cargo.toml.
    let add = post_json(
        &state,
        TENANT,
        "/api/packages/add",
        json!({
            "workspace_id": workspace_id,
            "expected_revision": rev3,
            "name": "anyhow",
            "version": "1",
            "ecosystem": "rust"
        }),
    )
    .await;
    assert_eq!(add.status(), StatusCode::OK);
    let add_body = body_json(add).await;
    assert_eq!(add_body["state"], "applied");
    assert_eq!(add_body["changed_files"], json!(["Cargo.toml"]));
    let rev4 = add_body["revision"].as_i64().unwrap();
    let cargo = read_workspace_file(&db.pool, TENANT, &workspace_id, "Cargo.toml").await;
    assert!(cargo.contains("anyhow = \"1\""), "{cargo}");

    // Adding it again is a conflict, not a silent duplicate.
    let duplicate = post_json(
        &state,
        TENANT,
        "/api/packages/add",
        json!({
            "workspace_id": workspace_id,
            "expected_revision": rev4,
            "name": "anyhow",
            "version": "1",
            "ecosystem": "rust"
        }),
    )
    .await;
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);
    assert_eq!(
        body_json(duplicate).await["error"]["code"],
        "package_already_present"
    );

    // Replace preserves the old constraint by default.
    let replace = post_json(
        &state,
        TENANT,
        "/api/packages/replace",
        json!({
            "workspace_id": workspace_id,
            "expected_revision": rev4,
            "old_name": "anyhow",
            "name": "thiserror",
            "ecosystem": "rust"
        }),
    )
    .await;
    assert_eq!(replace.status(), StatusCode::OK);
    let replace_body = body_json(replace).await;
    assert_eq!(replace_body["state"], "applied");
    let rev5 = replace_body["revision"].as_i64().unwrap();
    let cargo = read_workspace_file(&db.pool, TENANT, &workspace_id, "Cargo.toml").await;
    assert!(cargo.contains("thiserror = \"1\""), "{cargo}");
    assert!(!cargo.contains("anyhow"), "{cargo}");

    // Stale expected_revision refuses the mutation.
    let stale = post_json(
        &state,
        TENANT,
        "/api/packages/remove",
        json!({
            "workspace_id": workspace_id,
            "expected_revision": rev4,
            "name": "thiserror",
            "ecosystem": "rust"
        }),
    )
    .await;
    assert_eq!(stale.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(stale).await["error"]["code"], "revision_conflict");

    // Remove advances the revision and deletes the manifest entry.
    let remove = post_json(
        &state,
        TENANT,
        "/api/packages/remove",
        json!({
            "workspace_id": workspace_id,
            "expected_revision": rev5,
            "name": "thiserror",
            "ecosystem": "rust"
        }),
    )
    .await;
    assert_eq!(remove.status(), StatusCode::OK);
    let remove_body = body_json(remove).await;
    assert_eq!(remove_body["state"], "applied");
    let cargo = read_workspace_file(&db.pool, TENANT, &workspace_id, "Cargo.toml").await;
    assert!(!cargo.contains("thiserror"), "{cargo}");

    // Removing a package that isn't there is 404.
    let remove_missing = post_json(
        &state,
        TENANT,
        "/api/packages/remove",
        json!({
            "workspace_id": workspace_id,
            "expected_revision": remove_body["revision"],
            "name": "absent",
            "ecosystem": "rust"
        }),
    )
    .await;
    assert_eq!(remove_missing.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        body_json(remove_missing).await["error"]["code"],
        "package_not_found"
    );

    db.finish().await;
}

#[tokio::test]
async fn system_dependency_endpoints_generate_deterministic_text() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, _) = create_workspace(
        &db.pool,
        TENANT,
        &[
            (
                "pyproject.toml",
                "[project]\nname = \"demo\"\ndependencies = [\"lxml>=5\"]\n",
            ),
            ("app/main.py", "import PIL\nprint('ok')\n"),
            (
                "native/main.c",
                "#include <openssl/ssl.h>\nint main(void){return 0;}\n",
            ),
            ("CMakeLists.txt", "cmake_minimum_required(VERSION 3.20)\n"),
            (
                "web/package.json",
                "{\"dependencies\":{\"sharp\":\"^0.33.0\"}}",
            ),
        ],
    )
    .await;

    let known = post_json(&state, TENANT, "/api/packages/system/known", json!({})).await;
    assert_eq!(known.status(), StatusCode::OK);
    let known_body = body_json(known).await;
    assert_eq!(known_body["package_manager"], "apt-get");
    assert!(known_body["count"].as_u64().unwrap() >= 20);
    assert!(
        known_body["dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["name"] == "lxml")
    );

    let detect = post_json(
        &state,
        TENANT,
        "/api/packages/system/detect",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(detect.status(), StatusCode::OK);
    let detect_body = body_json(detect).await;
    assert_eq!(detect_body["state"], "ok");
    assert_eq!(detect_body["package_manager"], "apt-get");
    let apt: Vec<&str> = detect_body["apt_packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap())
        .collect();
    assert!(apt.contains(&"libxml2-dev"));
    assert!(apt.contains(&"libxslt1-dev"));
    assert!(apt.contains(&"libssl-dev"));
    assert!(apt.contains(&"cmake"));
    assert!(apt.contains(&"libjpeg-dev"));
    assert!(apt.contains(&"libvips-dev"));
    let lxml = detect_body["detections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == "lxml")
        .expect("lxml");
    assert!(
        lxml["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["source"] == "manifest" && e["path"] == "pyproject.toml")
    );

    let dockerfile = post_json(
        &state,
        TENANT,
        "/api/packages/system/dockerfile",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(dockerfile.status(), StatusCode::OK);
    let dockerfile_body = body_json(dockerfile).await;
    assert_eq!(dockerfile_body["state"], "generated");
    let snippet = dockerfile_body["snippet"].as_str().unwrap();
    assert!(snippet.contains("apt-get update"), "{snippet}");
    assert!(snippet.contains("libssl-dev"), "{snippet}");
    assert!(snippet.contains("rm -rf /var/lib/apt/lists/*"), "{snippet}");
    assert!(dockerfile_body["detections"].as_array().unwrap().len() >= 5);

    // Explicit packages skip detection; unsafe names are refused.
    let explicit = post_json(
        &state,
        TENANT,
        "/api/packages/system/dockerfile",
        json!({"dependencies": ["pkg-config", "libssl-dev"]}),
    )
    .await;
    assert_eq!(explicit.status(), StatusCode::OK);
    let explicit_body = body_json(explicit).await;
    assert_eq!(
        explicit_body["packages"],
        json!(["libssl-dev", "pkg-config"])
    );
    assert!(
        explicit_body["snippet"]
            .as_str()
            .unwrap()
            .contains("pkg-config")
    );
    let bad = post_json(
        &state,
        TENANT,
        "/api/packages/system/ci",
        json!({"dependencies": ["libssl-dev; rm -rf /"]}),
    )
    .await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(bad).await["error"]["code"],
        "invalid_apt_packages"
    );

    let ci = post_json(
        &state,
        TENANT,
        "/api/packages/system/ci",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(ci.status(), StatusCode::OK);
    let ci_body = body_json(ci).await;
    assert_eq!(ci_body["state"], "generated");
    assert!(
        ci_body["script"]
            .as_str()
            .unwrap()
            .starts_with("#!/usr/bin/env bash")
    );
    assert!(
        ci_body["github_actions_step"]
            .as_str()
            .unwrap()
            .contains("- name: Install system dependencies")
    );

    // Empty workspace: unavailable, never clean.
    let (empty_id, _) = create_workspace(&db.pool, TENANT, &[]).await;
    let empty_detect = post_json(
        &state,
        TENANT,
        "/api/packages/system/detect",
        json!({"workspace_id": empty_id}),
    )
    .await;
    assert_eq!(empty_detect.status(), StatusCode::OK);
    let empty_detect_body = body_json(empty_detect).await;
    assert_eq!(empty_detect_body["state"], "unavailable");
    assert_eq!(empty_detect_body["apt_packages"], json!([]));
    let empty_dockerfile = post_json(
        &state,
        TENANT,
        "/api/packages/system/dockerfile",
        json!({"workspace_id": empty_id}),
    )
    .await;
    assert_eq!(empty_dockerfile.status(), StatusCode::OK);
    let empty_dockerfile_body = body_json(empty_dockerfile).await;
    assert_eq!(empty_dockerfile_body["state"], "unavailable");
    assert_eq!(empty_dockerfile_body["snippet"], "");
    assert!(
        !empty_dockerfile_body["reasons"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Missing workspace argument and empty explicit list are 400.
    let missing = post_json(&state, TENANT, "/api/packages/system/ci", json!({})).await;
    assert_eq!(missing.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(missing).await["error"]["code"],
        "workspace_required"
    );
    let empty_explicit = post_json(
        &state,
        TENANT,
        "/api/packages/system/dockerfile",
        json!({"dependencies": []}),
    )
    .await;
    assert_eq!(empty_explicit.status(), StatusCode::BAD_REQUEST);

    // Other tenant sees 404 for detection.
    let foreign = post_json(
        &state,
        OTHER_TENANT,
        "/api/packages/system/detect",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(foreign.status(), StatusCode::NOT_FOUND);

    db.finish().await;
}

#[tokio::test]
async fn system_script_generates_install_scripts_per_manager_with_honest_errors() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, _) = create_workspace(
        &db.pool,
        TENANT,
        &[
            (
                "pyproject.toml",
                "[project]\nname = \"demo\"\ndependencies = [\"lxml>=5\"]\n",
            ),
            (
                "native/main.c",
                "#include <openssl/ssl.h>\nint main(void){return 0;}\n",
            ),
        ],
    )
    .await;

    // Default manager is apt-get and detection drives the package list.
    let detected = post_json(
        &state,
        TENANT,
        "/api/packages/system/script",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(detected.status(), StatusCode::OK);
    let detected_body = body_json(detected).await;
    assert_eq!(detected_body["state"], "generated");
    assert_eq!(detected_body["package_manager"], "apt-get");
    assert_eq!(detected_body["format"], "shell");
    let script = detected_body["script_content"].as_str().unwrap();
    assert!(
        script.starts_with("#!/usr/bin/env bash\nset -euo pipefail\n"),
        "{script}"
    );
    assert!(
        script.contains(
            "# System dependency install script (deterministic generation; not executed)"
        ),
        "{script}"
    );
    assert!(script.contains("sudo apt-get update"), "{script}");
    assert!(
        script
            .contains("DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends"),
        "{script}"
    );
    assert!(script.contains("libssl-dev"), "{script}");
    assert!(script.contains("libxml2-dev"), "{script}");
    let packages = detected_body["packages"].as_array().unwrap();
    assert!(!packages.is_empty());
    assert_eq!(
        detected_body["dependencies_count"].as_u64().unwrap(),
        u64::try_from(packages.len()).unwrap()
    );

    // Explicit list with manager apk: sorted, deduped, no workspace needed.
    let explicit = post_json(
        &state,
        TENANT,
        "/api/packages/system/script",
        json!({
            "packages": ["zlib-dev", "libssl-dev", "zlib-dev"],
            "manager": "apk",
            "format": "shell"
        }),
    )
    .await;
    assert_eq!(explicit.status(), StatusCode::OK);
    let explicit_body = body_json(explicit).await;
    assert_eq!(explicit_body["state"], "generated");
    assert_eq!(explicit_body["package_manager"], "apk");
    assert_eq!(explicit_body["packages"], json!(["libssl-dev", "zlib-dev"]));
    assert_eq!(explicit_body["dependencies_count"], 2);
    assert!(explicit_body["detections"].as_array().unwrap().is_empty());
    let apk_script = explicit_body["script_content"].as_str().unwrap();
    assert!(apk_script.contains("sudo apk update"), "{apk_script}");
    assert!(
        apk_script.contains("sudo apk add --no-cache libssl-dev zlib-dev"),
        "{apk_script}"
    );

    // Brew accepts formula names with `@`; pacman detection is honestly unavailable.
    let brew = post_json(
        &state,
        TENANT,
        "/api/packages/system/script",
        json!({"packages": ["openssl@3"], "manager": "brew"}),
    )
    .await;
    assert_eq!(brew.status(), StatusCode::OK);
    let brew_body = body_json(brew).await;
    assert_eq!(brew_body["package_manager"], "brew");
    assert!(
        brew_body["script_content"]
            .as_str()
            .unwrap()
            .contains("brew install openssl@3")
    );
    let dnf = post_json(
        &state,
        TENANT,
        "/api/packages/system/script",
        json!({"workspace_id": workspace_id, "manager": "dnf"}),
    )
    .await;
    assert_eq!(dnf.status(), StatusCode::OK);
    let dnf_body = body_json(dnf).await;
    assert_eq!(dnf_body["state"], "generated");
    assert_eq!(dnf_body["package_manager"], "dnf");
    assert!(
        dnf_body["script_content"]
            .as_str()
            .unwrap()
            .contains("sudo dnf install -y")
    );
    assert!(
        dnf_body["packages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|pkg| pkg == "openssl-devel")
    );
    let pacman = post_json(
        &state,
        TENANT,
        "/api/packages/system/script",
        json!({"workspace_id": workspace_id, "manager": "pacman"}),
    )
    .await;
    assert_eq!(pacman.status(), StatusCode::OK);
    let pacman_body = body_json(pacman).await;
    assert_eq!(pacman_body["state"], "unavailable");
    assert_eq!(pacman_body["script_content"], "");
    assert_eq!(pacman_body["dependencies_count"], 0);
    assert!(
        pacman_body["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|reason| reason.as_str().unwrap().contains("pacman"))
    );
    let pacman_explicit = post_json(
        &state,
        TENANT,
        "/api/packages/system/script",
        json!({"packages": ["openssl"], "manager": "pacman"}),
    )
    .await;
    assert_eq!(pacman_explicit.status(), StatusCode::OK);
    assert!(
        body_json(pacman_explicit).await["script_content"]
            .as_str()
            .unwrap()
            .contains("sudo pacman -S --noconfirm --needed openssl")
    );

    // Unsafe names, unsupported manager/format and empty lists are honest 400s.
    let unsafe_name = post_json(
        &state,
        TENANT,
        "/api/packages/system/script",
        json!({"packages": ["libssl-dev; rm -rf /"], "manager": "apk"}),
    )
    .await;
    assert_eq!(unsafe_name.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(unsafe_name).await["error"]["code"],
        "invalid_packages"
    );
    let option_injection = post_json(
        &state,
        TENANT,
        "/api/packages/system/script",
        json!({"packages": ["-oDebug"], "manager": "brew"}),
    )
    .await;
    assert_eq!(option_injection.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(option_injection).await["error"]["code"],
        "invalid_packages"
    );
    let bad_manager = post_json(
        &state,
        TENANT,
        "/api/packages/system/script",
        json!({"packages": ["git"], "manager": "choco"}),
    )
    .await;
    assert_eq!(bad_manager.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(bad_manager).await["error"]["code"],
        "unsupported_manager"
    );
    let bad_format = post_json(
        &state,
        TENANT,
        "/api/packages/system/script",
        json!({"packages": ["git"], "format": "powershell"}),
    )
    .await;
    assert_eq!(bad_format.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(bad_format).await["error"]["code"],
        "unsupported_format"
    );
    let empty_explicit = post_json(
        &state,
        TENANT,
        "/api/packages/system/script",
        json!({"packages": []}),
    )
    .await;
    assert_eq!(empty_explicit.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(empty_explicit).await["error"]["code"],
        "invalid_packages"
    );
    let missing = post_json(&state, TENANT, "/api/packages/system/script", json!({})).await;
    assert_eq!(missing.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(missing).await["error"]["code"],
        "workspace_required"
    );

    // Empty workspace: unavailable, never a clean/empty success script.
    let (empty_id, _) = create_workspace(&db.pool, TENANT, &[]).await;
    let empty_workspace = post_json(
        &state,
        TENANT,
        "/api/packages/system/script",
        json!({"workspace_id": empty_id}),
    )
    .await;
    assert_eq!(empty_workspace.status(), StatusCode::OK);
    let empty_body = body_json(empty_workspace).await;
    assert_eq!(empty_body["state"], "unavailable");
    assert_eq!(empty_body["script_content"], "");
    assert!(!empty_body["reasons"].as_array().unwrap().is_empty());

    // Tenant scoping: another tenant cannot detect packages from this workspace.
    let foreign = post_json(
        &state,
        OTHER_TENANT,
        "/api/packages/system/script",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(foreign.status(), StatusCode::NOT_FOUND);

    // The action catalog entry is served.
    let actions = app(state.clone())
        .oneshot(
            Request::get("/api/actions")
                .header("x-tenant-id", TENANT)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(actions.status(), StatusCode::OK);
    let actions_body = body_json(actions).await;
    let script_entry = actions_body["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == "packages.system_script")
        .expect("packages.system_script catalog entry");
    assert_eq!(
        script_entry["endpoint"]["path"],
        "/api/packages/system/script"
    );

    db.finish().await;
}
