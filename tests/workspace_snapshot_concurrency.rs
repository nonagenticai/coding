//! Concurrent workspace snapshot reads (U37).
//!
//! The console's project Insights page fans out many read-only requests for one workspace at
//! once. `workspace_store::load_snapshot` must serve them concurrently without deadlocking on
//! the workspace row, must still touch `updated_at` for the reaper, and must stay a consistent
//! (revision, tree) pair against a concurrent `apply`.
//!
//! `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip. Each test gets its own
//! schema in the shared Postgres 19.

use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use tokio::sync::Barrier;

use coding::db;
use coding::workspace::{EditOp, Tree, TreeFile};
use coding::workspace_store::{self, NewWorkspaceBase};

const TENANT: &str = "workspace-snapshot-concurrency-test";
const SNAPSHOT_READERS: usize = 8;
const SNAPSHOT_ROUNDS: usize = 8;

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL").expect(
            "TEST_DATABASE_URL must point at a real Postgres 19: snapshot concurrency tests never skip",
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
        let schema = format!("wssnap_{}_{nanos}_{seq}", std::process::id());
        sqlx::query(AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
            .execute(&admin)
            .await
            .expect("create test schema");
        // 8 concurrent snapshots plus headroom for the apply/reader overlap test.
        let pool = PgPoolOptions::new()
            .max_connections(16)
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

fn tree_of(files: &[(&str, &str)]) -> Tree {
    let mut tree = Tree::new();
    for (path, text) in files {
        tree.insert(
            (*path).to_owned(),
            TreeFile::regular(text.as_bytes().to_vec(), false),
        );
    }
    tree
}

async fn create_workspace(pool: &PgPool, files: &[(&str, &str)]) -> String {
    let meta = workspace_store::create(
        pool,
        TENANT,
        Some("u37-snapshot"),
        NewWorkspaceBase {
            kind: "empty",
            repo: None,
            git_ref: None,
            commit: None,
        },
        &tree_of(files),
    )
    .await
    .expect("create workspace");
    assert_eq!(meta.revision, 1);
    meta.id
}

fn write_op(path: &str, text: &str) -> EditOp {
    EditOp::Write {
        path: path.to_owned(),
        text: Some(text.to_owned()),
        base64: None,
        encoding: None,
        executable: None,
    }
}

fn text_of(tree: &Tree, path: &str) -> String {
    let file = tree.get(path).expect("file in snapshot tree");
    String::from_utf8(file.data.clone()).expect("utf-8 file")
}

/// @verify=CC-U37-1 — concurrent snapshots of one workspace all succeed.
#[tokio::test]
async fn cc_u37_1_concurrent_snapshots_do_not_deadlock() {
    let db = TestDb::new().await;
    let id = create_workspace(
        &db.pool,
        &[
            ("src/lib.rs", "pub fn a() -> u32 { 1 }\n"),
            ("pkg/util.py", "def load(x):\n    return x\n"),
            ("README.md", "# Fixture\n"),
        ],
    )
    .await;

    for round in 0..SNAPSHOT_ROUNDS {
        let barrier = Arc::new(Barrier::new(SNAPSHOT_READERS));
        let mut handles = Vec::with_capacity(SNAPSHOT_READERS);
        for _ in 0..SNAPSHOT_READERS {
            let pool = db.pool.clone();
            let id = id.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                workspace_store::load_snapshot(&pool, TENANT, &id)
                    .await
                    .map_err(|error| format!("round {round}: {error:?}"))
            }));
        }
        for handle in handles {
            let (meta, tree) = handle
                .await
                .expect("snapshot task joins")
                .unwrap_or_else(|message| panic!("concurrent snapshot failed: {message}"));
            assert_eq!(meta.id, id);
            assert_eq!(meta.revision, 1, "round {round}: revision must stay 1");
            assert_eq!(meta.files, 3);
            assert_eq!(text_of(&tree, "src/lib.rs"), "pub fn a() -> u32 { 1 }\n");
            assert_eq!(text_of(&tree, "README.md"), "# Fixture\n");
        }
    }
    db.finish().await;
}

/// @verify=CC-U37-2 — the reaper touch still advances `updated_at`.
#[tokio::test]
async fn cc_u37_2_snapshot_touch_advances_updated_at() {
    let db = TestDb::new().await;
    let id = create_workspace(&db.pool, &[("a.txt", "v1\n")]).await;
    // Age the row so the touch is observable regardless of clock granularity.
    sqlx::query("UPDATE workspaces SET updated_at = now() - interval '1 day' WHERE id = $1::uuid")
        .bind(&id)
        .execute(&db.pool)
        .await
        .expect("age updated_at");
    let recent_before: bool = sqlx::query_scalar(
        "SELECT updated_at > now() - interval '1 hour' FROM workspaces WHERE id = $1::uuid",
    )
    .bind(&id)
    .fetch_one(&db.pool)
    .await
    .expect("read stale updated_at state");
    assert!(!recent_before, "the aged row must not look freshly touched");

    let (meta, tree) = workspace_store::load_snapshot(&db.pool, TENANT, &id)
        .await
        .expect("snapshot");
    assert_eq!(meta.revision, 1);
    assert_eq!(meta.files, 1);
    assert_eq!(text_of(&tree, "a.txt"), "v1\n");

    let recent_after: bool = sqlx::query_scalar(
        "SELECT updated_at > now() - interval '1 hour' FROM workspaces WHERE id = $1::uuid",
    )
    .bind(&id)
    .fetch_one(&db.pool)
    .await
    .expect("read fresh updated_at state");
    assert!(
        recent_after,
        "load_snapshot must touch updated_at so the reaper does not reap an active workspace"
    );
    db.finish().await;
}

/// @verify=CC-U37-3 — a snapshot stays one consistent (revision, tree) pair against a writer.
#[tokio::test]
async fn cc_u37_3_snapshot_consistent_with_concurrent_writer() {
    let db = TestDb::new().await;
    let id = create_workspace(&db.pool, &[("a.txt", "v1\n")]).await;
    let readers = SNAPSHOT_READERS;
    let barrier = Arc::new(Barrier::new(readers + 1));

    let mut handles = Vec::with_capacity(readers);
    for _ in 0..readers {
        let pool = db.pool.clone();
        let id = id.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            workspace_store::load_snapshot(&pool, TENANT, &id)
                .await
                .map_err(|error| format!("{error:?}"))
        }));
    }
    let writer_pool = db.pool.clone();
    let writer_id = id.clone();
    let writer_barrier = Arc::clone(&barrier);
    let writer = tokio::spawn(async move {
        writer_barrier.wait().await;
        workspace_store::apply(
            &writer_pool,
            TENANT,
            &writer_id,
            Some(1),
            &[write_op("a.txt", "v2\n")],
        )
        .await
        .map_err(|error| format!("{error:?}"))
    });

    let (revision, _outcomes) = writer
        .await
        .expect("writer joins")
        .unwrap_or_else(|message| panic!("apply failed: {message}"));
    assert_eq!(revision, 2);

    for handle in handles {
        let (meta, tree) = handle
            .await
            .expect("reader joins")
            .unwrap_or_else(|message| panic!("snapshot failed: {message}"));
        let text = text_of(&tree, "a.txt");
        match meta.revision {
            1 => assert_eq!(text, "v1\n", "rev 1 must pair with the rev-1 tree"),
            2 => assert_eq!(text, "v2\n", "rev 2 must pair with the rev-2 tree"),
            other => panic!("unexpected snapshot revision {other}"),
        }
    }

    let (meta, tree) = workspace_store::load_snapshot(&db.pool, TENANT, &id)
        .await
        .expect("final snapshot");
    assert_eq!(meta.revision, 2);
    assert_eq!(text_of(&tree, "a.txt"), "v2\n");
    db.finish().await;
}
