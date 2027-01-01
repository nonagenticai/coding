//! `github_op` onto a branch that already exists: its history stays, commits of others are not
//! undone, a repeat changes nothing and concurrent movement is refused.
//!
//! The fake GitHub holds a real commit graph and refuses a non-fast-forward ref update.
//!
//! `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip. Each test gets its own
//! schema in the shared Postgres 19.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};

use coding::db;
use coding::deliver::execute_with_allowlist;
use coding::domain::{JobError, JobKind};
use coding::github_app::GitHubApp;
use coding::store::{JobClaim, LeaseOwner};
use coding::workspace::{EditOp, Tree, TreeFile};
use coding::workspace_store::{self, NewWorkspaceBase};

#[path = "support/git_fake.rs"]
mod git_fake;

use git_fake::{PushRemote, blob_sha};

const TENANT: &str = "deliver-branch-test";
const REPO: &str = "acme/app";
const LANE: &str = "lane/unit";
const JOB_ID: &str = "00000000-0000-0000-0000-000000000001";

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

struct Bench {
    pool: PgPool,
    remote: PushRemote,
    github: GitHubApp,
    admin: PgPool,
    schema: String,
    base: String,
}

impl Bench {
    /// A repository whose `main` holds `a.txt`, `b.txt` and `c.txt`.
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must point at a real Postgres 19: these tests never skip");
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
        let schema = format!("deliverbranch_{}_{nanos}_{seq}", std::process::id());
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
        let (remote, api) = PushRemote::spawn_with_base(REPO, BTreeMap::new(), &[]).await;
        let github = GitHubApp::with_signer("1", "2", &api, |_| Ok(vec![1u8; 256]));
        let base = remote.seed_commit("base", &BASE_FILES, &[]);
        remote.set_ref("main", &base);
        Self {
            pool,
            remote,
            github,
            admin,
            schema,
            base,
        }
    }

    async fn finish(self) {
        assert!(!self.remote.forced(), "a delivery must never force a ref");
        self.pool.close().await;
        sqlx::query(AssertSqlSafe(format!(
            "DROP SCHEMA \"{}\" CASCADE",
            self.schema
        )))
        .execute(&self.admin)
        .await
        .expect("drop test schema");
        self.admin.close().await;
    }

    /// A workspace imported from `main`.
    async fn workspace(&self) -> String {
        let tree: Tree = BASE_FILES
            .iter()
            .map(|(path, text)| {
                (
                    (*path).to_owned(),
                    TreeFile {
                        data: text.as_bytes().to_vec(),
                        executable: false,
                        symlink: false,
                    },
                )
            })
            .collect();
        workspace_store::create(
            &self.pool,
            TENANT,
            None,
            NewWorkspaceBase {
                kind: "git",
                repo: Some(REPO),
                git_ref: Some("main"),
                commit: Some(&self.base),
            },
            &tree,
        )
        .await
        .expect("create workspace")
        .id
    }

    async fn edit(&self, workspace: &str, op: EditOp) {
        workspace_store::apply(&self.pool, TENANT, workspace, None, &[op])
            .await
            .expect("edit workspace");
    }

    async fn write(&self, workspace: &str, path: &str, text: &str) {
        let op = EditOp::Write {
            path: path.to_owned(),
            text: Some(text.to_owned()),
            base64: None,
            encoding: None,
            executable: None,
        };
        self.edit(workspace, op).await;
    }

    /// Deliver the workspace to the lane branch with extra output options.
    async fn deliver(&self, workspace: &str, extra: Value) -> Result<Value, JobError> {
        let mut output = json!({
            "repo": REPO,
            "base": "main",
            "branch_prefix": "lane",
            "branch": LANE,
            "title": "Deliver the unit",
            "commit_message": "deliver",
        });
        for (key, value) in extra.as_object().expect("options") {
            output[key] = value.clone();
        }
        let claim = JobClaim {
            id: JOB_ID.to_owned(),
            tenant_id: TENANT.to_owned(),
            kind: JobKind::GithubOp,
            workspace_id: Some(workspace.to_owned()),
            input: json!({
                "source": {"kind": "workspace", "id": workspace},
                "output": output,
            }),
            timeout_seconds: 60,
            attempts: 1,
            shutdowns: 0,
            tier: coding::job_tier::JobTier::Heavy,
            escalated: false,
            lease_owner: LeaseOwner::new("test-worker/unit"),
        };
        execute_with_allowlist(&self.pool, Some(&self.github), claim, &[REPO.to_owned()]).await
    }

    fn lane(&self) -> String {
        self.remote.head(LANE).expect("lane branch")
    }

    /// The lane's files as path to blob id.
    fn files(&self) -> BTreeMap<String, String> {
        let tree = self.remote.commit_tree(&self.lane()).expect("lane tree");
        self.remote
            .tree(&tree)
            .expect("tree entries")
            .into_iter()
            .map(|(path, (_, _, sha))| (path, sha))
            .collect()
    }
}

const BASE_FILES: [(&str, &str); 3] = [("a.txt", "a\n"), ("b.txt", "b\n"), ("c.txt", "c\n")];

fn files(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
    entries
        .iter()
        .map(|(path, text)| ((*path).to_owned(), blob_sha(text.as_bytes())))
        .collect()
}

#[tokio::test]
async fn a_delivery_keeps_the_claim_marker_and_is_idempotent() {
    let bench = Bench::new().await;
    let marker = bench
        .remote
        .seed_commit("lane: start", &BASE_FILES, &[&bench.base]);
    bench.remote.set_ref(LANE, &marker);
    let workspace = bench.workspace().await;
    bench.write(&workspace, "a.txt", "a2\n").await;

    let first = bench
        .deliver(&workspace, json!({}))
        .await
        .expect("deliver onto the claimed branch");
    let one = bench.lane();
    assert_eq!(first["head_sha"], one.as_str());
    assert_eq!(first["previous_head"], marker.as_str());
    assert_eq!(
        bench.remote.history(&one),
        [one.clone(), marker.clone(), bench.base.clone()]
    );

    // The same delivery again, as after a lost lease: nothing moves.
    let again = bench
        .deliver(&workspace, json!({}))
        .await
        .expect("repeat the delivery");
    assert_eq!(again["head_sha"], one.as_str());
    assert_eq!(again["branch_updated"], false);
    assert_eq!(again["pr_number"], first["pr_number"]);
    assert_eq!(bench.lane(), one);

    // The next delivery builds on the first, a deleted addition included.
    bench.write(&workspace, "a.txt", "a3\n").await;
    bench.write(&workspace, "new.txt", "new\n").await;
    bench
        .deliver(&workspace, json!({}))
        .await
        .expect("second delivery");
    let two = bench.lane();
    let op = EditOp::Delete {
        path: "new.txt".to_owned(),
    };
    bench.edit(&workspace, op).await;
    bench.write(&workspace, "a.txt", "a\n").await;
    bench.write(&workspace, "b.txt", "b2\n").await;
    bench
        .deliver(&workspace, json!({}))
        .await
        .expect("third delivery");
    let three = bench.lane();
    assert_eq!(
        bench.remote.history(&three),
        [three.clone(), two, one, marker, bench.base.clone()]
    );
    assert_eq!(
        bench.files(),
        files(&[("a.txt", "a\n"), ("b.txt", "b2\n"), ("c.txt", "c\n")]),
        "a reverted edit and a deleted addition reach the branch"
    );
    bench.finish().await;
}

#[tokio::test]
async fn a_commit_of_someone_else_is_kept_or_refused_but_never_undone() {
    let bench = Bench::new().await;
    let other = bench.remote.seed_commit(
        "other session",
        &[("a.txt", "a\n"), ("b.txt", "theirs\n"), ("c.txt", "c\n")],
        &[&bench.base],
    );
    bench.remote.set_ref(LANE, &other);
    let workspace = bench.workspace().await;
    bench.write(&workspace, "a.txt", "ours\n").await;
    let result = bench
        .deliver(&workspace, json!({}))
        .await
        .expect("changes to different files combine");
    assert_eq!(result["branch_changes_kept"], json!(["b.txt"]));
    let head = bench.lane();
    let combined = files(&[("a.txt", "ours\n"), ("b.txt", "theirs\n"), ("c.txt", "c\n")]);
    assert_eq!(bench.files(), combined);

    // Both sides change the same file: refused, with the way out in the error.
    bench.write(&workspace, "b.txt", "ours\n").await;
    let refused = bench
        .deliver(&workspace, json!({}))
        .await
        .expect_err("both sides changed b.txt");
    assert_eq!(refused.code, "output_branch_conflict");
    let details = refused.details.expect("details");
    assert_eq!(details["conflict_paths"], json!(["b.txt"]));
    assert_eq!(details["branch_head"], head.as_str());
    assert_eq!(bench.lane(), head);

    let result = bench
        .deliver(&workspace, json!({"expected_head": head}))
        .await
        .expect("the caller has seen the head");
    assert_eq!(result["previous_head"], head.as_str());
    assert!(bench.remote.history(&bench.lane()).contains(&other));
    assert_eq!(
        bench.files(),
        files(&[("a.txt", "ours\n"), ("b.txt", "ours\n"), ("c.txt", "c\n")])
    );

    // A retry of that delivery still names the old head and changes nothing.
    let landed = bench.lane();
    let retried = bench
        .deliver(&workspace, json!({"expected_head": head}))
        .await
        .expect("a retry finds its own commit");
    assert_eq!(retried["head_sha"], landed.as_str());
    assert_eq!(bench.lane(), landed);
    bench.finish().await;
}

#[tokio::test]
async fn an_unexpected_or_moving_head_is_refused() {
    let bench = Bench::new().await;
    let marker = bench
        .remote
        .seed_commit("lane: start", &BASE_FILES, &[&bench.base]);
    let workspace = bench.workspace().await;
    bench.write(&workspace, "a.txt", "ours\n").await;

    let missing = bench
        .deliver(&workspace, json!({"expected_head": marker}))
        .await
        .expect_err("the branch does not exist");
    assert_eq!(missing.code, "output_branch_moved");
    assert_eq!(bench.remote.head(LANE), None);

    bench.remote.set_ref(LANE, &marker);
    let wrong = bench
        .deliver(&workspace, json!({"expected_head": bench.base}))
        .await
        .expect_err("the branch is one commit further");
    assert_eq!(wrong.code, "output_branch_moved");
    assert_eq!(bench.lane(), marker);

    // Someone pushes between the read of the head and the ref update.
    let rival = bench.remote.seed_commit(
        "rival",
        &[("a.txt", "a\n"), ("b.txt", "rival\n"), ("c.txt", "c\n")],
        &[&marker],
    );
    bench.remote.race(LANE, &rival);
    let raced = bench
        .deliver(&workspace, json!({}))
        .await
        .expect_err("the branch moved during the delivery");
    assert_eq!(raced.code, "output_branch_moved");
    assert_eq!(raced.details.expect("details")["actual_head"], rival);
    assert_eq!(bench.lane(), rival);

    // Delivering again goes on top of the rival commit.
    bench
        .deliver(&workspace, json!({}))
        .await
        .expect("deliver again");
    assert!(bench.remote.history(&bench.lane()).contains(&rival));
    assert_eq!(bench.files()["b.txt"], blob_sha(b"rival\n"));
    bench.finish().await;
}

/// The deliver action offers `allow_moved_base`, off by default. With it, a file only upstream
/// changed stays at the upstream version instead of blocking the delivery.
#[tokio::test]
async fn the_deliver_action_can_allow_a_moved_base() {
    let build = |extra: Value| {
        let mut values = json!({
            "source": {"kind": "workspace", "id": JOB_ID},
            "repo": REPO,
            "title": "Deliver",
        });
        for (key, value) in extra.as_object().expect("options") {
            values[key] = value.clone();
        }
        let entry = coding::action_catalog::find("job.github_op").expect("deliver action");
        let request = entry
            .build_request(values.as_object().expect("values"))
            .expect("build the deliver request");
        request.body["input"]["output"].clone()
    };
    assert_eq!(build(json!({}))["allow_moved_base"], false);
    assert_eq!(
        build(json!({"allow_moved_base": true}))["allow_moved_base"],
        true
    );
    let head = "0123456789abcdef0123456789abcdef01234567";
    assert_eq!(build(json!({"expected_head": head}))["expected_head"], head);

    let bench = Bench::new().await;
    let workspace = bench.workspace().await;
    bench.write(&workspace, "a.txt", "ours\n").await;
    let tip = bench.remote.seed_commit(
        "upstream",
        &[("a.txt", "a\n"), ("b.txt", "upstream\n"), ("c.txt", "c\n")],
        &[&bench.base],
    );
    bench.remote.set_ref("main", &tip);
    let stale = bench
        .deliver(&workspace, json!({}))
        .await
        .expect_err("the default refuses a moved base");
    assert_eq!(stale.code, "workspace_base_stale");
    bench
        .deliver(&workspace, json!({"allow_moved_base": true}))
        .await
        .expect("no path changed on both sides");
    assert_eq!(
        bench.files(),
        files(&[
            ("a.txt", "ours\n"),
            ("b.txt", "upstream\n"),
            ("c.txt", "c\n")
        ])
    );
    assert!(bench.remote.history(&bench.lane()).contains(&tip));
    bench.finish().await;
}
