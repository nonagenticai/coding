//! One tenant with a repository on the fake GitHub, driven through the HTTP routes and the
//! delivery executor.

#![allow(dead_code)] // reason: shared test helpers; not every helper is used in each binary.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use tower::ServiceExt;

use coding::deliver::execute_with_allowlist;
use coding::domain::{JobError, JobKind};
use coding::github_app::GitHubApp;
use coding::store::{JobClaim, LeaseOwner};
use coding::{AppState, app, db};

#[path = "git_fake.rs"]
pub mod git_fake;
#[path = "tenant_seed.rs"]
mod tenant_seed;

use git_fake::PushRemote;

pub const TENANT: &str = "git-sync-test";
pub const REPO: &str = "acme/app";

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

/// One tenant with an allowlisted repository on the fake GitHub.
pub struct Bench {
    pub state: AppState,
    pub remote: PushRemote,
    admin: PgPool,
    schema: String,
    _keys: tenant_seed::SeedKeyRoot,
}

impl Bench {
    pub async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL").expect(
            "TEST_DATABASE_URL must point at a real Postgres 19: git sync tests never skip",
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
        let schema = format!("gitsync_{}_{nanos}_{seq}", std::process::id());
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
        let keys =
            tenant_seed::seed_tenant(&pool, TENANT, "1", "2", &[REPO], &[REPO], None, &[]).await;
        let (remote, api) = PushRemote::spawn_with_base(REPO, BTreeMap::new(), &[]).await;
        let github = GitHubApp::with_signer("1", "2", &api, |_| Ok(vec![1u8; 256]));
        let state = AppState {
            pool,
            default_tenant: None,
            source_repos: Vec::new(),
            output_repos: Vec::new(),
            github_app: Some(Arc::new(github)),
            create_orgs: Vec::new(),
            github_admin_repos: Vec::new(),
            mcp_http: None,
            github_key_root: Some(keys.path().to_path_buf()),
            admitted_tenants: coding::tenant::AdmittedTenants::Unrestricted,
        };
        Self {
            state,
            remote,
            admin,
            schema,
            _keys: keys,
        }
    }

    pub async fn finish(self) {
        self.state.pool.close().await;
        sqlx::query(AssertSqlSafe(format!(
            "DROP SCHEMA \"{}\" CASCADE",
            self.schema
        )))
        .execute(&self.admin)
        .await
        .expect("drop test schema");
        self.admin.close().await;
    }

    pub async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let response = app(self.state.clone())
            .oneshot(
                Request::post(path)
                    .header("content-type", "application/json")
                    .header("x-tenant-id", TENANT)
                    .body(Body::from(body.to_string()))
                    .expect("request"),
            )
            .await
            .expect("response");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        (status, serde_json::from_slice(&bytes).expect("json body"))
    }

    pub async fn ok(&self, path: &str, body: Value) -> Value {
        let (status, value) = self.post(path, body).await;
        assert!(status.is_success(), "{path}: {status} {value}");
        value
    }

    /// Call an action the way an MCP client does: through its catalog entry.
    pub async fn act(&self, id: &str, values: Value) -> (StatusCode, Value) {
        let entry = coding::action_catalog::find(id).unwrap_or_else(|| panic!("no action {id}"));
        let request = entry
            .build_request(values.as_object().expect("action values"))
            .unwrap_or_else(|error| panic!("{id}: {error:?}"));
        self.post(request.path, request.body).await
    }

    /// Poll a workspace's status until it is ready or failed (bounded).
    pub async fn wait_ready(&self, workspace: &str) -> Value {
        for _ in 0..2400 {
            let status = self
                .ok("/api/workspaces/status", json!({"id": workspace}))
                .await;
            match status["state"].as_str() {
                Some("ready" | "failed") => return status,
                Some("creating") => {
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
                other => panic!("workspace {workspace} is {other:?}: {status}"),
            }
        }
        panic!("workspace {workspace} did not settle in time");
    }

    /// Open a workspace on a branch of the repository and wait until its ingest finishes.
    pub async fn open(&self, git_ref: &str) -> String {
        let meta = self
            .ok(
                "/api/workspaces",
                json!({"name": "sync", "from": {"kind": "git", "repo": REPO, "ref": git_ref}}),
            )
            .await;
        let id = meta["id"].as_str().expect("workspace id").to_owned();
        self.wait_ready(&id).await;
        id
    }

    /// POST with extra headers (e.g. an `Idempotency-Key`).
    pub async fn post_headers(
        &self,
        path: &str,
        headers: &[(&str, &str)],
        body: Value,
    ) -> (StatusCode, Value) {
        let mut request = Request::post(path)
            .header("content-type", "application/json")
            .header("x-tenant-id", TENANT);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = app(self.state.clone())
            .oneshot(request.body(Body::from(body.to_string())).expect("request"))
            .await
            .expect("response");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        (status, serde_json::from_slice(&bytes).expect("json body"))
    }

    pub async fn status(&self, workspace: &str) -> Value {
        self.ok("/api/git/status", json!({"workspace_id": workspace}))
            .await
    }

    pub async fn apply(&self, workspace: &str, ops: Value) {
        let revision = self.status(workspace).await["revision"].clone();
        self.ok(
            "/api/workspaces/apply",
            json!({"id": workspace, "expected_revision": revision, "ops": ops}),
        )
        .await;
    }

    pub async fn write(&self, workspace: &str, path: &str, text: &str) {
        self.apply(
            workspace,
            json!([{"op": "write", "path": path, "text": text}]),
        )
        .await;
    }

    pub async fn commit(&self, workspace: &str, message: &str) -> String {
        let committed = self
            .ok(
                "/api/git/commit",
                json!({
                    "workspace_id": workspace,
                    "message": message,
                    "author": "Agent <agent@example.com>",
                }),
            )
            .await;
        committed["commit"]["commit_id"]
            .as_str()
            .expect("commit id")
            .to_owned()
    }

    pub async fn fetch(&self, workspace: &str, git_ref: &str, branch: Option<&str>) -> Value {
        self.ok(
            "/api/git/fetch",
            json!({"workspace_id": workspace, "repo": REPO, "ref": git_ref, "branch": branch}),
        )
        .await
    }

    pub async fn push(&self, workspace: &str, remote_branch: &str) -> (StatusCode, Value) {
        self.post(
            "/api/git/push",
            json!({"workspace_id": workspace, "repo": REPO, "remote_branch": remote_branch}),
        )
        .await
    }

    /// The text of a workspace file, or `None` when it does not exist.
    pub async fn read(&self, workspace: &str, path: &str) -> Option<String> {
        let row: Option<(Vec<u8>,)> = sqlx::query_as(
            "SELECT b.bytes FROM workspace_files f \
             JOIN workspace_blobs b ON b.tenant_id = f.tenant_id AND b.sha256 = f.sha256 \
             WHERE f.tenant_id = $1 AND f.workspace_id = $2::uuid AND f.path = $3",
        )
        .bind(TENANT)
        .bind(workspace)
        .bind(path)
        .fetch_optional(&self.state.pool)
        .await
        .expect("read workspace file");
        row.map(|(bytes,)| String::from_utf8(bytes).expect("utf-8"))
    }

    /// Run one `github_op` job from `source` to `branch`, with extra output options.
    pub async fn deliver(
        &self,
        source: Value,
        branch: &str,
        extra: Value,
    ) -> Result<Value, JobError> {
        let mut output = json!({
            "repo": REPO,
            "base": "main",
            "branch_prefix": "lane",
            "branch": branch,
            "title": "Deliver the unit",
            "commit_message": "deliver",
        });
        for (key, value) in extra.as_object().expect("options") {
            output[key] = value.clone();
        }
        let claim = JobClaim {
            id: "00000000-0000-0000-0000-000000000001".to_owned(),
            tenant_id: TENANT.to_owned(),
            kind: JobKind::GithubOp,
            workspace_id: source["id"].as_str().map(str::to_owned),
            input: json!({"source": source, "output": output}),
            timeout_seconds: 60,
            attempts: 1,
            shutdowns: 0,
            tier: coding::job_tier::JobTier::Heavy,
            escalated: false,
            lease_owner: LeaseOwner::new("test-worker/unit"),
        };
        let github = self.state.github_app.as_deref();
        execute_with_allowlist(&self.state.pool, github, claim, &[REPO.to_owned()]).await
    }
}
