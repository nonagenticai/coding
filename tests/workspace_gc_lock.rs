//! Blob-GC lock: the reaper and `delete` must never wait on the shared blob lock.
//!
//! The collector reads the orphan-blob candidates without the lock and takes the exclusive lock
//! with `pg_try_advisory_xact_lock`; while a reader or writer holds the shared lock it skips the
//! collection for that pass instead of queueing. Waiting would put the collector ahead of every
//! later shared request in the advisory-lock queue (PostgreSQL grants locks in request order),
//! so one long snapshot read or streamed import stalled every workspace write behind the waiting
//! collector.
//!
//! `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip. Each test gets its own
//! schema in the shared Postgres 19.

use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};

use coding::db;
use coding::workspace::{Tree, TreeFile};
use coding::workspace_store::{self, NewWorkspaceBase};

const TENANT: &str = "workspace-gc-lock-test";
/// The blob-GC advisory-lock key (`workspace_store::BLOB_GC_LOCK`).
const BLOB_GC_LOCK: i64 = 4_204_171_001;
/// A shared holder that blocks the collector for the whole test would make a waiting collector
/// hang here; the bound turns that into a fast, legible failure.
const PROMPT: Duration = Duration::from_secs(2);

/// The skipped-pass counter is process-global; tests that read or drive it run one at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must point at a real Postgres 19: GC lock tests never skip");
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
        let schema = format!("wsgc_{}_{nanos}_{seq}", std::process::id());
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
        Some("gc-lock"),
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
    meta.id
}

async fn age_workspace(pool: &PgPool, id: &str) {
    sqlx::query(
        "UPDATE workspaces SET updated_at = now() - interval '30 days' WHERE id = $1::uuid",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("age workspace");
}

async fn blob_count(pool: &PgPool) -> i64 {
    let (count,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM workspace_blobs WHERE tenant_id = $1")
            .bind(TENANT)
            .fetch_one(pool)
            .await
            .expect("count blobs");
    count
}

async fn insert_blob(pool: &PgPool, sha: &str, bytes: &[u8]) {
    sqlx::query("INSERT INTO workspace_blobs (tenant_id, sha256, bytes) VALUES ($1, $2, $3)")
        .bind(TENANT)
        .bind(sha)
        .bind(bytes)
        .execute(pool)
        .await
        .expect("insert blob");
}

/// A transaction holding the shared blob lock, as every snapshot read and workspace mutation
/// does for its lifetime.
async fn hold_shared(pool: &PgPool) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut tx = pool.begin().await.expect("begin holder");
    sqlx::query("SELECT pg_advisory_xact_lock_shared($1)")
        .bind(BLOB_GC_LOCK)
        .execute(&mut *tx)
        .await
        .expect("shared blob lock");
    tx
}

/// Another nextest process may hold the shared blob lock at the same moment — the advisory lock
/// is database-wide, not schema-scoped — so a pass can legitimately skip. Retry until the
/// collection gets its turn and the blob count reaches `expected`.
async fn collect_until_blob_count(pool: &PgPool, expected: i64) {
    for _ in 0..200 {
        workspace_store::reset_blob_gc_skipped_passes_for_test();
        let _ = workspace_store::reap_expired(pool, 60).await.expect("reap");
        if blob_count(pool).await == expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        blob_count(pool).await,
        expected,
        "the collection never got its turn"
    );
}

/// Retry `delete_orphan_candidates` until it deletes `expected` blobs (another test process may
/// hold the shared blob lock on a pass).
async fn collect_candidates_until(
    pool: &PgPool,
    candidates: &[(String, String)],
    expected: u64,
) -> u64 {
    for _ in 0..200 {
        workspace_store::reset_blob_gc_skipped_passes_for_test();
        let deleted = workspace_store::delete_orphan_candidates(pool, candidates)
            .await
            .expect("collect candidates");
        if deleted == expected {
            return deleted;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    0
}

#[tokio::test]
async fn reap_expired_does_not_wait_for_a_shared_lock_holder() {
    let _serial = SERIAL.lock().await;
    let db = TestDb::new().await;
    let meta = create_workspace(&db.pool, &[("a.txt", "alpha\n")]).await;
    age_workspace(&db.pool, &meta).await;

    let holder = hold_shared(&db.pool).await;

    let deleted = tokio::time::timeout(PROMPT, workspace_store::reap_expired(&db.pool, 60))
        .await
        .expect("reap_expired must not wait for a reader or writer holding the shared blob lock")
        .expect("reap");
    assert_eq!(
        deleted, 1,
        "the expired workspace is deleted without waiting"
    );
    assert!(
        !workspace_store::exists(&db.pool, TENANT, &meta)
            .await
            .expect("exists"),
        "the expired workspace row is gone"
    );
    assert_eq!(
        blob_count(&db.pool).await,
        1,
        "the blob collection is skipped while the shared lock is held"
    );

    holder.commit().await.expect("commit holder");
    let again = workspace_store::reap_expired(&db.pool, 60)
        .await
        .expect("reap after the holder released");
    assert_eq!(again, 0, "no workspace is left to expire");
    collect_until_blob_count(&db.pool, 0).await;
    db.finish().await;
}

#[tokio::test]
async fn a_shared_lock_is_not_blocked_behind_the_reaper() {
    let _serial = SERIAL.lock().await;
    let db = TestDb::new().await;
    let meta = create_workspace(&db.pool, &[("a.txt", "alpha\n")]).await;
    age_workspace(&db.pool, &meta).await;

    let holder = hold_shared(&db.pool).await;

    let reap_pool = db.pool.clone();
    let reaper = tokio::spawn(async move { workspace_store::reap_expired(&reap_pool, 60).await });
    tokio::time::sleep(Duration::from_millis(200)).await;

    // A later reader or writer must still get the shared lock promptly: a waiting exclusive
    // request from the reaper would be queued ahead of it and hold it off.
    let mut next = db.pool.begin().await.expect("begin next reader");
    let locked = tokio::time::timeout(PROMPT, async {
        sqlx::query("SELECT pg_advisory_xact_lock_shared($1)")
            .bind(BLOB_GC_LOCK)
            .execute(&mut *next)
            .await
    })
    .await;
    assert!(
        locked.is_ok(),
        "a shared lock request queued behind the reaper's exclusive wait"
    );
    next.rollback().await.expect("rollback next reader");

    holder.commit().await.expect("commit holder");
    let deleted = tokio::time::timeout(Duration::from_secs(5), reaper)
        .await
        .expect("the reaper finishes once the holder released")
        .expect("join")
        .expect("reap");
    assert_eq!(deleted, 1);
    db.finish().await;
}

#[tokio::test]
async fn delete_does_not_wait_for_a_shared_lock_holder() {
    let _serial = SERIAL.lock().await;
    let db = TestDb::new().await;
    let keep = create_workspace(&db.pool, &[("keep.txt", "keep\n")]).await;
    let doomed = create_workspace(&db.pool, &[("gone.txt", "gone\n")]).await;

    let holder = hold_shared(&db.pool).await;

    let removed = tokio::time::timeout(PROMPT, workspace_store::delete(&db.pool, TENANT, &doomed))
        .await
        .expect("delete must not wait for a reader or writer holding the shared blob lock")
        .expect("delete");
    assert!(
        removed,
        "the workspace is deleted while the shared lock is held"
    );
    assert!(
        !workspace_store::exists(&db.pool, TENANT, &doomed)
            .await
            .expect("exists"),
        "the deleted workspace row is gone"
    );
    assert_eq!(
        blob_count(&db.pool).await,
        2,
        "the collection is skipped, so both blobs remain for now"
    );

    holder.commit().await.expect("commit holder");
    collect_until_blob_count(&db.pool, 1).await;
    let (_, tree) = workspace_store::load_snapshot(&db.pool, TENANT, &keep)
        .await
        .expect("the surviving workspace still loads");
    assert_eq!(
        tree.get("keep.txt").expect("file").data,
        b"keep\n".to_vec(),
        "the surviving workspace's blob is intact"
    );
    db.finish().await;
}

#[tokio::test]
async fn gc_never_deletes_a_blob_a_concurrent_mutation_references() {
    let _serial = SERIAL.lock().await;
    let db = TestDb::new().await;
    let keep = create_workspace(&db.pool, &[("keep.txt", "keep\n")]).await;
    let doomed = create_workspace(&db.pool, &[("gone.txt", "gone\n")]).await;
    let sha = coding::workspace::sha256_hex(b"referenced\n");
    let bytes = b"referenced\n".to_vec();

    // A mutation holds the shared lock while it inserts a blob and an uncommitted file row that
    // references it — exactly the window the collector must not delete into.
    let mut mutation = hold_shared(&db.pool).await;
    sqlx::query(
        "INSERT INTO workspace_blobs (tenant_id, sha256, bytes) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(TENANT)
    .bind(&sha)
    .bind(&bytes)
    .execute(&mut *mutation)
    .await
    .expect("insert blob");
    sqlx::query(
        "INSERT INTO workspace_files (tenant_id, workspace_id, path, sha256, size, mode, is_binary) \
         VALUES ($1, $2::uuid, 'referenced.txt', $3, $4, 420, false)",
    )
    .bind(TENANT)
    .bind(&keep)
    .bind(&sha)
    .bind(i64::try_from(bytes.len()).expect("fits"))
    .execute(&mut *mutation)
    .await
    .expect("insert uncommitted file ref");

    let removed = tokio::time::timeout(PROMPT, workspace_store::delete(&db.pool, TENANT, &doomed))
        .await
        .expect("delete must not wait for the mutation holding the shared blob lock")
        .expect("delete");
    assert!(removed);

    mutation.commit().await.expect("commit mutation");
    collect_until_blob_count(&db.pool, 2).await;
    let (_, tree) = workspace_store::load_snapshot(&db.pool, TENANT, &keep)
        .await
        .expect("the surviving workspace still loads");
    assert_eq!(
        tree.get("referenced.txt").expect("file").data,
        bytes,
        "a blob referenced by a committed mutation survives every collection pass"
    );
    assert_eq!(
        blob_count(&db.pool).await,
        2,
        "the kept workspace's blob and the referenced blob both remain; the doomed workspace's blob is gone"
    );
    db.finish().await;
}

#[tokio::test]
async fn stale_candidate_referenced_after_the_scan_is_kept() {
    let _serial = SERIAL.lock().await;
    let db = TestDb::new().await;
    let keep = create_workspace(&db.pool, &[("keep.txt", "keep\n")]).await;
    let reused = coding::workspace::sha256_hex(b"reused\n");
    let orphan = coding::workspace::sha256_hex(b"orphan\n");
    for (sha, bytes) in [
        (reused.as_str(), b"reused\n".as_slice()),
        (orphan.as_str(), b"orphan\n".as_slice()),
    ] {
        sqlx::query("INSERT INTO workspace_blobs (tenant_id, sha256, bytes) VALUES ($1, $2, $3)")
            .bind(TENANT)
            .bind(sha)
            .bind(bytes)
            .execute(&db.pool)
            .await
            .expect("insert blob");
    }

    // The scan saw both blobs as candidates; before the under-lock delete runs, a mutation
    // commits a reference to `reused` (its transaction holds the shared lock, as every writer
    // does). The stale candidate list handed to the collector must not delete it.
    let mut mutation = hold_shared(&db.pool).await;
    sqlx::query(
        "INSERT INTO workspace_files (tenant_id, workspace_id, path, sha256, size, mode, is_binary) \
         VALUES ($1, $2::uuid, 'reused.txt', $3, $4, 420, false)",
    )
    .bind(TENANT)
    .bind(&keep)
    .bind(&reused)
    .bind(i64::try_from(b"reused\n".len()).expect("fits"))
    .execute(&mut *mutation)
    .await
    .expect("insert file ref");
    mutation.commit().await.expect("commit mutation");

    let candidates = vec![
        (TENANT.to_owned(), reused.clone()),
        (TENANT.to_owned(), orphan.clone()),
    ];
    let deleted = collect_candidates_until(&db.pool, &candidates, 1).await;
    assert_eq!(
        deleted, 1,
        "only the still-unreferenced candidate is deleted"
    );
    let (reused_rows,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM workspace_blobs WHERE tenant_id = $1 AND sha256 = $2")
            .bind(TENANT)
            .bind(&reused)
            .fetch_one(&db.pool)
            .await
            .expect("count reused");
    assert_eq!(reused_rows, 1, "a blob referenced after the scan is kept");
    let (orphan_rows,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM workspace_blobs WHERE tenant_id = $1 AND sha256 = $2")
            .bind(TENANT)
            .bind(&orphan)
            .fetch_one(&db.pool)
            .await
            .expect("count orphan");
    assert_eq!(orphan_rows, 0, "the orphan candidate is collected");
    db.finish().await;
}

#[tokio::test]
async fn deferred_collection_gets_its_turn_after_a_busy_stretch() {
    let _serial = SERIAL.lock().await;
    let db = TestDb::new().await;
    let keep = create_workspace(&db.pool, &[("keep.txt", "keep\n")]).await;
    let doomed = create_workspace(&db.pool, &[("gone.txt", "gone\n")]).await;
    age_workspace(&db.pool, &doomed).await;

    // A busy stretch: a reader or writer holds the shared lock across several reaper passes.
    // Every pass deletes what it can without waiting and skips the blob collection.
    let holder = hold_shared(&db.pool).await;
    let first = tokio::time::timeout(PROMPT, workspace_store::reap_expired(&db.pool, 60))
        .await
        .expect("reap does not wait while the app is busy")
        .expect("reap");
    assert_eq!(
        first, 1,
        "the expired workspace is deleted on the first busy pass"
    );
    for _ in 0..2 {
        let again = tokio::time::timeout(PROMPT, workspace_store::reap_expired(&db.pool, 60))
            .await
            .expect("a busy pass never waits")
            .expect("reap");
        assert_eq!(again, 0);
    }
    assert_eq!(
        blob_count(&db.pool).await,
        2,
        "no collection ran during the busy stretch and no orphan was lost"
    );

    // As soon as the load stops, the next pass collects the deferred orphan.
    holder.commit().await.expect("commit holder");
    collect_until_blob_count(&db.pool, 1).await;
    let (_, tree) = workspace_store::load_snapshot(&db.pool, TENANT, &keep)
        .await
        .expect("the kept workspace still loads");
    assert_eq!(tree.get("keep.txt").expect("file").data, b"keep\n".to_vec());
    db.finish().await;
}

#[tokio::test]
async fn skipped_passes_are_counted_and_a_bounded_attempt_follows_the_limit() {
    let _serial = SERIAL.lock().await;
    let db = TestDb::new().await;
    workspace_store::reset_blob_gc_skipped_passes_for_test();
    let orphan = coding::workspace::sha256_hex(b"orphan\n");
    insert_blob(&db.pool, &orphan, b"orphan\n").await;
    let candidates = vec![(TENANT.to_owned(), orphan.clone())];
    let holder = hold_shared(&db.pool).await;

    for expected in 1..workspace_store::BLOB_GC_SKIP_LIMIT {
        let deleted = workspace_store::delete_orphan_candidates(&db.pool, &candidates)
            .await
            .expect("skipped pass");
        assert_eq!(deleted, 0);
        assert_eq!(
            workspace_store::blob_gc_skipped_passes(),
            expected,
            "each skipped pass is counted"
        );
    }

    // The next pass is the bounded attempt: with the holder still active it waits at most the
    // timeout and gives up instead of blocking forever.
    let started = std::time::Instant::now();
    let deleted = workspace_store::delete_orphan_candidates(&db.pool, &candidates)
        .await
        .expect("bounded attempt");
    let elapsed = started.elapsed();
    assert_eq!(
        deleted, 0,
        "the bounded attempt gives up while the holder stays active"
    );
    assert!(
        elapsed
            >= Duration::from_millis(workspace_store::BLOB_GC_LOCK_TIMEOUT_MS.saturating_sub(100)),
        "the bounded attempt waits for the lock (elapsed {elapsed:?})"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "the bounded attempt is short (elapsed {elapsed:?})"
    );
    assert_eq!(
        workspace_store::blob_gc_skipped_passes(),
        0,
        "the skip run restarts after the bounded attempt"
    );
    holder.commit().await.expect("commit holder");
    db.finish().await;
}

#[tokio::test]
async fn bounded_attempt_collects_when_the_holder_releases_within_the_timeout() {
    let _serial = SERIAL.lock().await;
    let db = TestDb::new().await;
    workspace_store::reset_blob_gc_skipped_passes_for_test();
    let orphan = coding::workspace::sha256_hex(b"orphan\n");
    insert_blob(&db.pool, &orphan, b"orphan\n").await;
    let candidates = vec![(TENANT.to_owned(), orphan.clone())];
    let mut collected = 0u64;
    for _ in 0..20 {
        let holder = hold_shared(&db.pool).await;
        workspace_store::reset_blob_gc_skipped_passes_for_test();
        for _ in 1..workspace_store::BLOB_GC_SKIP_LIMIT {
            assert_eq!(
                workspace_store::delete_orphan_candidates(&db.pool, &candidates)
                    .await
                    .expect("skipped pass"),
                0
            );
        }

        let pool = db.pool.clone();
        let handed = candidates.clone();
        let attempt =
            tokio::spawn(
                async move { workspace_store::delete_orphan_candidates(&pool, &handed).await },
            );
        tokio::time::sleep(Duration::from_millis(100)).await;
        holder.commit().await.expect("commit holder");
        collected = tokio::time::timeout(Duration::from_secs(3), attempt)
            .await
            .expect("the bounded attempt finishes once the holder released")
            .expect("join")
            .expect("collect");
        if collected == 1 {
            break;
        }
        // Another test process held the shared blob lock through the whole attempt (the
        // advisory lock is database-wide); try again with a fresh holder.
    }
    assert_eq!(
        collected, 1,
        "the bounded attempt collects once the holder releases within the timeout"
    );
    db.finish().await;
}
