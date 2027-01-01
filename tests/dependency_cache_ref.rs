//! The ref half of a dependency cache key, against real workspace rows: a workspace whose tree
//! came from another ref must not share an archive with the one before.
//!
//! `TEST_DATABASE_URL` is REQUIRED: this test fails closed, never skips. It uses its own schema.

use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};

use coding::db;
use coding::dependency_cache::workspace_ref;
use coding::domain::JobKind;
use coding::store::{JobClaim, LeaseOwner};
use coding::workspace::{Tree, TreeFile};
use coding::workspace_store::{self, ImportBase, NewWorkspaceBase};

const TENANT: &str = "dependency-cache-ref-test";

fn tree(text: &str) -> Tree {
    let mut tree = Tree::new();
    tree.insert(
        "Cargo.toml".to_owned(),
        TreeFile::regular(text.as_bytes().to_vec(), false),
    );
    tree
}

fn claim(tenant: &str, input: Value) -> JobClaim {
    JobClaim {
        id: "00000000-0000-0000-0000-0000000000d1".to_owned(),
        tenant_id: tenant.to_owned(),
        kind: JobKind::Lint,
        workspace_id: None,
        input,
        timeout_seconds: 900,
        attempts: 1,
        shutdowns: 0,
        tier: coding::job_tier::JobTier::Heavy,
        escalated: false,
        lease_owner: LeaseOwner::new("test-worker/deps"),
    }
}

/// The ref a job of this workspace gets at the revision the workspace has now.
async fn current(pool: &PgPool, id: &str) -> String {
    let meta = workspace_store::get(pool, TENANT, id)
        .await
        .expect("a workspace");
    let job = claim(TENANT, json!({"source": {"kind": "workspace", "id": id}}));
    workspace_ref(pool, &job, &[json!({"id": id, "revision": meta.revision})])
        .await
        .expect("a query")
        .expect("a ref")
}

/// A pool on a new, migrated schema; the admin pool and the name are for dropping it.
async fn schema_pool() -> (PgPool, PgPool, String) {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point at a real Postgres: this test never skips");
    let options = PgConnectOptions::from_str(&url).expect("parse TEST_DATABASE_URL");
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone())
        .await
        .expect("connect");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let schema = format!("depsref_{}_{nanos}", std::process::id());
    sqlx::query(AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
        .execute(&admin)
        .await
        .expect("create schema");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(options.options([("search_path", schema.clone())]))
        .await
        .expect("connect schema");
    db::migrate(&pool).await.expect("migrate");
    (pool, admin, schema)
}

#[tokio::test]
async fn a_workspace_ref_follows_the_tree_and_not_only_the_branch_label() {
    let (pool, admin, schema) = schema_pool().await;
    let base = NewWorkspaceBase {
        kind: "git",
        repo: Some("o/r"),
        git_ref: Some("main"),
        commit: Some("c1"),
    };
    let id = workspace_store::create(&pool, TENANT, None, base, &tree("one"))
        .await
        .expect("create")
        .id;
    let main = current(&pool, &id).await;
    let first = workspace_store::get(&pool, TENANT, &id)
        .await
        .expect("a workspace")
        .revision;

    // A new commit of the same ref keeps the archive: that is the warm case.
    let import = async |repo: &str, git_ref: &str, commit: &str, text: &str| {
        let entries = ["Cargo.toml".to_owned()];
        let base = ImportBase {
            repo,
            git_ref: Some(git_ref),
            commit,
            root: "",
            entries: &entries,
        };
        workspace_store::import(&pool, TENANT, &id, None, &tree(text), true, Some(&base))
            .await
            .expect("import");
    };
    import("o/r", "main", "c2", "two").await;
    assert_eq!(current(&pool, &id).await, main);

    // Another ref fetched into the same branch is another archive.
    import("o/r", "untrusted", "c3", "three").await;
    let untrusted = current(&pool, &id).await;
    assert_ne!(untrusted, main);

    // A fork is another archive, and going back to `main` does not return to the fork's.
    import("fork/r", "main", "c4", "four").await;
    let fork = current(&pool, &id).await;
    assert_ne!(fork, main);
    import("o/r", "main", "c5", "five").await;
    let back = current(&pool, &id).await;
    assert_ne!(back, fork);

    // So is another branch of the workspace.
    sqlx::query(
        "INSERT INTO workspace_git_state (tenant_id, workspace_id, current_branch) \
         VALUES ($1, $2::uuid, 'feature')",
    )
    .bind(TENANT)
    .bind(&id)
    .execute(&pool)
    .await
    .expect("switch");
    assert_ne!(current(&pool, &id).await, back);

    // No cache: a workspace that moved since it was packed, another tenant, another source.
    let job = |tenant| claim(tenant, json!({"source": {"kind": "workspace", "id": id}}));
    let packed = [json!({"id": id, "revision": first})];
    let moved = workspace_ref(&pool, &job(TENANT), &packed).await;
    assert_eq!(moved.expect("a query"), None);
    let now = workspace_store::get(&pool, TENANT, &id)
        .await
        .expect("a workspace")
        .revision;
    let packed = [json!({"id": id, "revision": now})];
    let foreign = workspace_ref(&pool, &job("someone-else"), &packed).await;
    assert_eq!(foreign.expect("a query"), None);
    let upload = claim(TENANT, json!({"source": {"kind": "upload", "id": id}}));
    let upload = workspace_ref(&pool, &upload, &packed).await;
    assert_eq!(upload.expect("a query"), None);

    pool.close().await;
    sqlx::query(AssertSqlSafe(format!("DROP SCHEMA \"{schema}\" CASCADE")))
        .execute(&admin)
        .await
        .expect("drop schema");
}
