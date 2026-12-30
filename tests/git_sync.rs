//! Keeping a workspace branch in sync with GitHub: a fetched commit keeps its real SHA and
//! parents, merges and rebases build on it, and a push is a true fast-forward.
//!
//! The fake GitHub holds a real commit graph with canonical object ids. It refuses a
//! non-fast-forward ref update and an unknown blob, as GitHub does.
//!
//! `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip. Each test gets its own
//! schema in the shared Postgres 19.

#![allow(clippy::too_many_lines)] // reason: end-to-end scenario tests read as linear flows.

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

use coding::github_app::GitHubApp;
use coding::{AppState, app, db};

#[path = "support/git_fake.rs"]
mod git_fake;
#[path = "support/tenant_seed.rs"]
mod tenant_seed;

use git_fake::PushRemote;

const TENANT: &str = "git-sync-test";
const REPO: &str = "acme/app";

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

/// One tenant with an allowlisted repository on the fake GitHub.
struct Bench {
    state: AppState,
    remote: PushRemote,
    admin: PgPool,
    schema: String,
    _keys: tenant_seed::SeedKeyRoot,
}

impl Bench {
    async fn new() -> Self {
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
        };
        Self {
            state,
            remote,
            admin,
            schema,
            _keys: keys,
        }
    }

    async fn finish(self) {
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

    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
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

    async fn ok(&self, path: &str, body: Value) -> Value {
        let (status, value) = self.post(path, body).await;
        assert!(status.is_success(), "{path}: {status} {value}");
        value
    }

    /// Call an action the way an MCP client does: through its catalog entry.
    async fn act(&self, id: &str, values: Value) -> (StatusCode, Value) {
        let entry = coding::action_catalog::find(id).unwrap_or_else(|| panic!("no action {id}"));
        let request = entry
            .build_request(values.as_object().expect("action values"))
            .unwrap_or_else(|error| panic!("{id}: {error:?}"));
        self.post(request.path, request.body).await
    }

    /// Open a workspace on a branch of the repository.
    async fn open(&self, git_ref: &str) -> String {
        let meta = self
            .ok(
                "/api/workspaces",
                json!({"name": "sync", "from": {"kind": "git", "repo": REPO, "ref": git_ref}}),
            )
            .await;
        meta["id"].as_str().expect("workspace id").to_owned()
    }

    async fn status(&self, workspace: &str) -> Value {
        self.ok("/api/git/status", json!({"workspace_id": workspace}))
            .await
    }

    async fn apply(&self, workspace: &str, ops: Value) {
        let revision = self.status(workspace).await["revision"].clone();
        self.ok(
            "/api/workspaces/apply",
            json!({"id": workspace, "expected_revision": revision, "ops": ops}),
        )
        .await;
    }

    async fn write(&self, workspace: &str, path: &str, text: &str) {
        self.apply(
            workspace,
            json!([{"op": "write", "path": path, "text": text}]),
        )
        .await;
    }

    async fn commit(&self, workspace: &str, message: &str) -> String {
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

    async fn fetch(&self, workspace: &str, git_ref: &str, branch: Option<&str>) -> Value {
        self.ok(
            "/api/git/fetch",
            json!({"workspace_id": workspace, "repo": REPO, "ref": git_ref, "branch": branch}),
        )
        .await
    }

    async fn push(&self, workspace: &str, remote_branch: &str) -> (StatusCode, Value) {
        self.post(
            "/api/git/push",
            json!({"workspace_id": workspace, "repo": REPO, "remote_branch": remote_branch}),
        )
        .await
    }

    /// The text of a workspace file, or `None` when it does not exist.
    async fn read(&self, workspace: &str, path: &str) -> Option<String> {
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
}

fn head(status: &Value) -> &str {
    status["branch"]["head_commit"].as_str().unwrap_or("")
}

/// The claim flow: the lane branch gets a marker commit after the workspace was opened.
#[tokio::test]
async fn a_push_after_merging_the_moved_branch_keeps_its_history() {
    let bench = Bench::new().await;
    let remote = &bench.remote;
    let base = remote.seed_commit("base", &[("a.txt", "a\n")], &[]);
    remote.set_ref("main", &base);
    let workspace = bench.open("main").await;
    let marker = remote.seed_commit("claim", &[("a.txt", "a\n")], &[&base]);
    remote.set_ref("lane", &marker);

    bench.write(&workspace, "b.txt", "b\n").await;
    let ours = bench.commit(&workspace, "add b").await;
    let (status, refused) = bench.push(&workspace, "lane").await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"]["code"], "non_fast_forward");
    assert_eq!(remote.head("lane").as_deref(), Some(marker.as_str()));

    let fetched = bench.fetch(&workspace, "lane", Some("upstream")).await;
    assert_eq!(fetched["fetched_commit"], marker.as_str());
    let tracked = &fetched["status"]["head"];
    assert_eq!(tracked["commit_id"], marker.as_str(), "{fetched}");
    assert_eq!(tracked["parents"], json!([base]));
    assert_eq!(tracked["message"], "claim");
    assert_eq!(tracked["upstream_repo"], REPO);

    let merged = bench
        .ok(
            "/api/git/merge",
            json!({"workspace_id": workspace, "from": "upstream"}),
        )
        .await;
    assert_eq!(merged["strategy"], "merge_commit", "{merged}");
    assert_eq!(merged["parents"], json!([ours, marker]));
    let merge_id = merged["commit"]["commit_id"].as_str().expect("merge id");

    let (status, pushed) = bench.push(&workspace, "lane").await;
    assert_eq!(status, StatusCode::OK, "{pushed}");
    assert_eq!(pushed["commit"], merge_id);
    assert_eq!(remote.head("lane").as_deref(), Some(merge_id));
    let history = remote.history(merge_id);
    for commit in [&marker, &ours, &base] {
        assert!(history.contains(commit), "{commit} left the lane history");
    }
    assert!(!remote.forced(), "a push must never force a ref");
    bench.finish().await;
}

#[tokio::test]
async fn a_diverged_fetch_leaves_the_branch_alone_and_merges_against_the_real_base() {
    let bench = Bench::new().await;
    let remote = &bench.remote;
    let base = remote.seed_commit("base", &[("a.txt", "a\n"), ("gone.txt", "x\n")], &[]);
    remote.set_ref("main", &base);
    let workspace = bench.open("main").await;
    bench.write(&workspace, "ours.txt", "ours\n").await;
    let ours = bench.commit(&workspace, "ours").await;

    // `main` moves by two commits, so its tip does not name the shared commit as a parent.
    let middle = remote.seed_commit("two", &[("a.txt", "a2\n"), ("gone.txt", "x\n")], &[&base]);
    let tip = remote.seed_commit("three", &[("a.txt", "a3\n")], &[&middle]);
    remote.set_ref("main", &tip);

    let fetched = bench.fetch(&workspace, "main", None).await;
    assert_eq!(fetched["relation"], "diverged", "{fetched}");
    assert_eq!(fetched["merge_required"], true);
    assert_eq!(fetched["head_updated"], false);
    let status = bench.status(&workspace).await;
    assert_eq!(head(&status), ours);
    assert_eq!(status["dirty"], false);
    assert_eq!(
        bench.read(&workspace, "a.txt").await.as_deref(),
        Some("a\n")
    );

    let merge = json!({"workspace_id": workspace, "from": tip});
    let merged = bench.ok("/api/git/merge", merge.clone()).await;
    assert_eq!(merged["strategy"], "merge_commit", "{merged}");
    assert_eq!(merged["parents"], json!([ours, tip]));
    assert_eq!(
        bench.read(&workspace, "a.txt").await.as_deref(),
        Some("a3\n")
    );
    assert_eq!(bench.read(&workspace, "gone.txt").await, None);
    assert_eq!(
        bench.read(&workspace, "ours.txt").await.as_deref(),
        Some("ours\n")
    );
    let again = bench.ok("/api/git/merge", merge).await;
    assert_eq!(again["strategy"], "up_to_date", "{again}");
    let refetched = bench.fetch(&workspace, "main", None).await;
    assert_eq!(refetched["relation"], "up_to_date", "{refetched}");

    let (status, pushed) = bench.push(&workspace, "feature").await;
    assert_eq!(status, StatusCode::OK, "{pushed}");
    let pushed_id = pushed["commit"].as_str().expect("pushed commit");
    assert_eq!(remote.head("feature").as_deref(), Some(pushed_id));
    assert!(remote.history(pushed_id).contains(&tip));
    assert!(remote.history(pushed_id).contains(&middle));
    bench.finish().await;
}

#[tokio::test]
async fn a_fetch_fast_forwards_a_clean_branch_and_refuses_a_dirty_one() {
    let bench = Bench::new().await;
    let remote = &bench.remote;
    let base = remote.seed_commit("base", &[("a.txt", "a\n")], &[]);
    remote.set_ref("main", &base);
    let workspace = bench.open("main").await;
    let middle = remote.seed_commit("two", &[("a.txt", "a2\n")], &[&base]);
    let tip = remote.seed_commit("three", &[("a.txt", "a3\n")], &[&middle]);
    remote.set_ref("main", &tip);

    bench.write(&workspace, "a.txt", "unsaved\n").await;
    let (status, refused) = bench
        .post(
            "/api/git/fetch",
            json!({"workspace_id": workspace, "repo": REPO, "ref": "main"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"]["code"], "workspace_git_dirty");
    assert_eq!(
        bench.read(&workspace, "a.txt").await.as_deref(),
        Some("unsaved\n")
    );

    bench.write(&workspace, "a.txt", "a\n").await;
    let fetched = bench.fetch(&workspace, "main", None).await;
    assert_eq!(fetched["relation"], "fast_forward", "{fetched}");
    assert_eq!(fetched["status"]["head"]["commit_id"], tip.as_str());
    assert_eq!(fetched["status"]["dirty"], false);
    assert_eq!(fetched["revision"], fetched["workspace_revision"]);
    assert_eq!(
        bench.read(&workspace, "a.txt").await.as_deref(),
        Some("a3\n")
    );

    // A commit on top pushes to a new branch, whose history is the upstream one.
    bench.write(&workspace, "b.txt", "b\n").await;
    let ours = bench.commit(&workspace, "add b").await;
    let (status, pushed) = bench.push(&workspace, "feature").await;
    assert_eq!(status, StatusCode::OK, "{pushed}");
    assert_eq!(pushed["commit"], ours.as_str());
    assert_eq!(remote.history(&ours), [ours.clone(), tip, middle, base]);
    bench.finish().await;
}

/// The lane forked before the commit the workspace was opened at, so the shared commit is one the
/// workspace never had. Without its tree a merge would undo the newer upstream change.
#[tokio::test]
async fn a_merge_uses_a_shared_commit_the_workspace_did_not_have() {
    let bench = Bench::new().await;
    let remote = &bench.remote;
    let fork = remote.seed_commit("fork", &[("a.txt", "old\n")], &[]);
    let newer = remote.seed_commit("newer", &[("a.txt", "new\n")], &[&fork]);
    remote.set_ref("main", &newer);
    let lane = remote.seed_commit(
        "lane",
        &[("a.txt", "old\n"), ("lane.txt", "lane\n")],
        &[&fork],
    );
    remote.set_ref("lane", &lane);
    let workspace = bench.open("main").await;

    let fetched = bench.fetch(&workspace, "lane", Some("upstream")).await;
    assert_eq!(fetched["relation"], "created", "{fetched}");
    let merged = bench
        .ok(
            "/api/git/merge",
            json!({"workspace_id": workspace, "from": "upstream"}),
        )
        .await;
    assert_eq!(merged["parents"], json!([newer, lane]), "{merged}");
    assert_eq!(
        bench.read(&workspace, "a.txt").await.as_deref(),
        Some("new\n")
    );
    assert_eq!(
        bench.read(&workspace, "lane.txt").await.as_deref(),
        Some("lane\n")
    );
    let (status, pushed) = bench.push(&workspace, "lane").await;
    assert_eq!(status, StatusCode::OK, "{pushed}");
    assert!(!remote.forced());
    bench.finish().await;
}

#[tokio::test]
async fn a_rebase_onto_the_fetched_tip_builds_on_the_real_commit() {
    let bench = Bench::new().await;
    let remote = &bench.remote;
    let base = remote.seed_commit("base", &[("a.txt", "a\n")], &[]);
    remote.set_ref("main", &base);
    let workspace = bench.open("main").await;
    bench.write(&workspace, "ours.txt", "ours\n").await;
    bench.commit(&workspace, "ours").await;
    let tip = remote.seed_commit("two", &[("a.txt", "a2\n")], &[&base]);
    remote.set_ref("main", &tip);

    bench.fetch(&workspace, "main", Some("upstream")).await;
    let rebased = bench
        .ok(
            "/api/git/rebase",
            json!({"workspace_id": workspace, "onto": "upstream"}),
        )
        .await;
    assert_eq!(rebased["rewritten"], 1, "{rebased}");
    assert_eq!(rebased["parents"], json!([tip]));
    let (status, pushed) = bench.push(&workspace, "feature").await;
    assert_eq!(status, StatusCode::OK, "{pushed}");
    let pushed_id = pushed["commit"].as_str().expect("pushed commit");
    assert_eq!(rebased["commit"]["commit_id"], pushed_id);
    assert_eq!(remote.history(pushed_id), [pushed_id.to_owned(), tip, base]);
    bench.finish().await;
}

fn conflict_paths(body: &Value) -> Vec<&str> {
    body["error"]["details"]["conflicts"]
        .as_array()
        .unwrap_or_else(|| panic!("no conflicts in {body}"))
        .iter()
        .filter_map(|conflict| conflict["path"].as_str())
        .collect()
}

/// The whole loop with catalog actions only: fetch, merge, resolve, continue, push.
#[tokio::test]
async fn actions_resolve_a_conflicting_merge_and_push_it() {
    let bench = Bench::new().await;
    let remote = &bench.remote;
    let base = remote.seed_commit("base", &[("a.txt", "a\n")], &[]);
    remote.set_ref("main", &base);
    let workspace = bench.open("main").await;
    bench.write(&workspace, "a.txt", "ours\n").await;
    let ours = bench.commit(&workspace, "ours").await;
    let tip = remote.seed_commit("theirs", &[("a.txt", "theirs\n")], &[&base]);
    remote.set_ref("main", &tip);

    let (status, fetched) = bench
        .act(
            "git.fetch",
            json!({"workspace_id": workspace, "repo": REPO, "ref": "main", "branch": "origin-main"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{fetched}");
    let merge = json!({"workspace_id": workspace, "from": "origin-main"});
    let (status, conflict) = bench.act("git.merge", merge.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict_paths(&conflict), ["a.txt"]);

    // Abort restores the files and the branch.
    let operation = json!({"workspace_id": workspace});
    let (status, aborted) = bench.act("git.abort", operation.clone()).await;
    assert_eq!(status, StatusCode::OK, "{aborted}");
    assert_eq!(
        bench.read(&workspace, "a.txt").await.as_deref(),
        Some("ours\n")
    );

    let (status, _) = bench.act("git.merge", merge).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, unresolved) = bench.act("git.continue", operation.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{unresolved}");
    bench.write(&workspace, "a.txt", "both\n").await;
    let (status, done) = bench.act("git.continue", operation).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(done["parents"], json!([ours, tip]), "{done}");

    let (status, pushed) = bench
        .act(
            "git.push",
            json!({"workspace_id": workspace, "repo": REPO, "remote_branch": "feature"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{pushed}");
    let head = remote.head("feature").expect("pushed branch");
    assert!(remote.history(&head).contains(&tip));
    assert!(!remote.forced());
    bench.finish().await;
}

#[tokio::test]
async fn an_action_rebases_onto_the_fetched_branch() {
    let bench = Bench::new().await;
    let remote = &bench.remote;
    let base = remote.seed_commit("base", &[("a.txt", "a\n")], &[]);
    remote.set_ref("main", &base);
    let workspace = bench.open("main").await;
    bench.write(&workspace, "ours.txt", "ours\n").await;
    bench.commit(&workspace, "ours").await;
    let tip = remote.seed_commit("two", &[("a.txt", "a2\n")], &[&base]);
    remote.set_ref("main", &tip);
    bench.fetch(&workspace, "main", Some("origin-main")).await;
    let (status, rebased) = bench
        .act(
            "git.rebase",
            json!({"workspace_id": workspace, "onto": "origin-main"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rebased}");
    assert_eq!(rebased["parents"], json!([tip]));
    bench.finish().await;
}

#[tokio::test]
async fn the_commit_action_signs_off_and_names_the_committer() {
    let bench = Bench::new().await;
    let base = bench.remote.seed_commit("base", &[("a.txt", "a\n")], &[]);
    bench.remote.set_ref("main", &base);
    let workspace = bench.open("main").await;
    bench.write(&workspace, "a.txt", "a2\n").await;
    let sign_off = "Signed-off-by: Agent <agent@example.com>";
    let (status, committed) = bench
        .act(
            "git.commit",
            json!({
                "workspace_id": workspace,
                "message": "change a",
                "author": "Agent <agent@example.com>",
                "committer": "Robot <robot@example.com>",
                "trailers": [sign_off],
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let commit = &committed["commit"];
    assert_eq!(commit["message"], format!("change a\n\n{sign_off}"));
    assert_eq!(commit["committer"], "Robot <robot@example.com>");
    bench.finish().await;
}

/// A diff must not read files that did not change: with their content gone it still answers.
#[tokio::test]
async fn a_diff_loads_only_changed_files() {
    let bench = Bench::new().await;
    let base = bench.remote.seed_commit(
        "base",
        &[("a.txt", "a\n"), ("b.txt", "b\n"), ("same.txt", "same\n")],
        &[],
    );
    bench.remote.set_ref("main", &base);
    let workspace = bench.open("main").await;
    bench.write(&workspace, "a.txt", "a2\n").await;
    bench.write(&workspace, "b.txt", "b2\n").await;

    let constraints: Vec<(String, String)> = sqlx::query_as(
        "SELECT conrelid::regclass::text, conname::text FROM pg_constraint \
         WHERE contype = 'f' AND confrelid = 'workspace_blobs'::regclass",
    )
    .fetch_all(&bench.state.pool)
    .await
    .expect("list blob references");
    for (table, constraint) in constraints {
        sqlx::query(AssertSqlSafe(format!(
            "ALTER TABLE {table} DROP CONSTRAINT \"{constraint}\""
        )))
        .execute(&bench.state.pool)
        .await
        .expect("drop blob reference");
    }
    let forget = async |text: &str| {
        let gone = sqlx::query("DELETE FROM workspace_blobs WHERE tenant_id = $1 AND bytes = $2")
            .bind(TENANT)
            .bind(text.as_bytes())
            .execute(&bench.state.pool)
            .await
            .expect("delete blob");
        assert_eq!(gone.rows_affected(), 1, "{text:?}");
    };
    forget("same\n").await;
    let all = bench
        .ok("/api/git/diff", json!({"workspace_id": workspace}))
        .await;
    assert_eq!(all["summary"]["modified"], json!(["a.txt", "b.txt"]));

    // With a path filter, a changed file outside the filter is not read either.
    forget("b2\n").await;
    let (status, one) = bench
        .act(
            "git.diff",
            json!({"workspace_id": workspace, "paths": ["a.txt"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{one}");
    assert_eq!(one["summary"]["files_changed"], 1);
    assert_eq!(one["summary"]["insertions"], 1);
    assert_eq!(one["summary"]["deletions"], 1);
    let diff = one["summary"]["diff"].as_str().expect("diff text");
    assert!(diff.contains("-a\n+a2\n"), "{diff}");
    bench.finish().await;
}
