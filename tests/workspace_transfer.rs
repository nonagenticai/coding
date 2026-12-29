//! The worker's workspace transfer: the blob cache in front of Postgres, the revision pin that
//! replaces the blob-GC lock, and the relay that keeps a packed archive out of Postgres.
//!
//! `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip. Each test gets its own
//! schema in the shared Postgres 19.

use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};

use coding::blob_cache::BlobCache;
use coding::source_relay::Relay;
use coding::workspace::{EditOp, Tree, TreeFile, sha256_hex};
use coding::workspace_store::{self, NewWorkspaceBase};
use coding::workspace_transfer::{PackedArchive, PinnedRevision, Published, Transfer};
use coding::{AppState, db};

const TENANT: &str = "workspace-transfer-test";
const JOB: &str = "11111111-1111-4111-8111-111111111111";

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
    cache_dir: PathBuf,
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL").expect(
            "TEST_DATABASE_URL must point at a real Postgres 19: transfer tests never skip",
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
        let schema = format!("wsxfer_{}_{nanos}_{seq}", std::process::id());
        sqlx::query(AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
            .execute(&admin)
            .await
            .expect("create test schema");
        // The application name tells this test's sessions apart from other tests' in `pg_locks`.
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect_with(
                options
                    .application_name(&schema)
                    .options([("search_path", schema.clone())]),
            )
            .await
            .expect("connect test schema");
        db::migrate(&pool).await.expect("migrate test schema");
        let cache_dir = std::env::temp_dir().join(format!("coding-{schema}"));
        Self {
            pool,
            admin,
            schema,
            cache_dir,
        }
    }

    fn cached(&self) -> Transfer {
        let cache = BlobCache::open(&self.cache_dir, 64 * 1024 * 1024).expect("open cache");
        Transfer::new(Some(Arc::new(cache)), None)
    }

    async fn finish(self) {
        let Self {
            pool,
            admin,
            schema,
            cache_dir,
        } = self;
        let _ = std::fs::remove_dir_all(cache_dir);
        pool.close().await;
        sqlx::query(AssertSqlSafe(format!("DROP SCHEMA \"{schema}\" CASCADE")))
            .execute(&admin)
            .await
            .expect("drop test schema");
        admin.close().await;
    }
}

async fn workspace(pool: &PgPool, tenant: &str, files: &[(&str, &str)]) -> String {
    let mut tree = Tree::new();
    for (path, text) in files {
        tree.insert(
            (*path).to_owned(),
            TreeFile::regular(text.as_bytes().to_vec(), false),
        );
    }
    let base = NewWorkspaceBase {
        kind: "empty",
        repo: None,
        git_ref: None,
        commit: None,
    };
    workspace_store::create(pool, tenant, None, base, &tree)
        .await
        .expect("create workspace")
        .id
}

async fn write(pool: &PgPool, id: &str, path: &str, text: &str) {
    workspace_store::apply(
        pool,
        TENANT,
        id,
        None,
        &[EditOp::Write {
            path: path.to_owned(),
            text: Some(text.to_owned()),
            base64: None,
            encoding: None,
            executable: None,
        }],
    )
    .await
    .expect("apply");
}

fn shas(pinned: &PinnedRevision) -> Vec<String> {
    pinned
        .files
        .iter()
        .map(|file| file.sha256.clone())
        .collect()
}

/// Read every blob of the current revision; returns `(from the cache, from Postgres)`.
async fn read_all(transfer: &Transfer, pool: &PgPool, tenant: &str, id: &str) -> (usize, usize) {
    let mut pinned = transfer.open(pool, tenant, id).await.expect("open");
    let wanted = shas(&pinned);
    let blobs = pinned.load_blobs(&wanted).await.expect("load");
    for sha in &wanted {
        assert_eq!(&sha256_hex(&blobs[sha]), sha);
    }
    let counts = pinned.counts();
    pinned.finish().await.expect("finish");
    counts
}

#[tokio::test]
async fn a_small_edit_fetches_only_the_changed_blob() {
    let db = TestDb::new().await;
    let transfer = db.cached();
    let files = [("a.txt", "alpha"), ("b.txt", "beta"), ("c.txt", "gamma")];
    let id = workspace(&db.pool, TENANT, &files).await;

    assert_eq!(read_all(&transfer, &db.pool, TENANT, &id).await, (0, 3));
    assert_eq!(read_all(&transfer, &db.pool, TENANT, &id).await, (3, 0));
    write(&db.pool, &id, "b.txt", "beta 2").await;
    assert_eq!(read_all(&transfer, &db.pool, TENANT, &id).await, (2, 1));

    let (revision, tree) = transfer
        .load_tree(&db.pool, TENANT, &id)
        .await
        .expect("load tree");
    let (meta, expected) = workspace_store::load_snapshot(&db.pool, TENANT, &id)
        .await
        .expect("load snapshot");
    assert_eq!(revision, meta.revision);
    let contents = |tree: &Tree| -> Vec<(String, Vec<u8>)> {
        tree.iter()
            .map(|(path, file)| (path.clone(), file.data.clone()))
            .collect()
    };
    assert_eq!(contents(&tree), contents(&expected));
    db.finish().await;
}

#[tokio::test]
async fn a_tenant_reaches_neither_the_cache_nor_the_workspace_of_another() {
    let db = TestDb::new().await;
    let transfer = db.cached();
    let id = workspace(&db.pool, TENANT, &[("secret.txt", "secret")]).await;
    assert_eq!(read_all(&transfer, &db.pool, TENANT, &id).await, (0, 1));

    let error = transfer
        .open(&db.pool, "other", &id)
        .await
        .err()
        .expect("a foreign workspace is refused");
    assert!(error.to_string().contains(&id), "{error}");

    // The hash is cached and stored, but this tenant's revision does not list it.
    let own = workspace(&db.pool, "other", &[("own.txt", "own")]).await;
    let mut pinned = transfer
        .open(&db.pool, "other", &own)
        .await
        .expect("open own workspace");
    let foreign = vec![sha256_hex(b"secret")];
    assert!(pinned.load_blobs(&foreign).await.expect("load").is_empty());
    assert_eq!(pinned.counts(), (0, 0));
    pinned.finish().await.expect("finish");

    // The same content in this tenant's own workspace is read from its own rows.
    let same = workspace(&db.pool, "other", &[("copy.txt", "secret")]).await;
    assert_eq!(read_all(&transfer, &db.pool, "other", &same).await, (0, 1));
    db.finish().await;
}

#[tokio::test]
async fn a_pinned_revision_blocks_no_edit_and_holds_no_advisory_lock() {
    let db = TestDb::new().await;
    let id = workspace(&db.pool, TENANT, &[("a.txt", "one")]).await;
    let mut pinned = Transfer::default()
        .open(&db.pool, TENANT, &id)
        .await
        .expect("open");

    let advisory: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid \
         WHERE l.locktype = 'advisory' AND a.application_name = $1",
    )
    .bind(&db.schema)
    .fetch_one(&db.pool)
    .await
    .expect("pg_locks");
    assert_eq!(advisory, 0);

    tokio::time::timeout(
        Duration::from_secs(10),
        write(&db.pool, &id, "a.txt", "two"),
    )
    .await
    .expect("an edit does not wait for the reader");

    // The pinned revision still reads its own content.
    let wanted = shas(&pinned);
    let blobs = pinned.load_blobs(&wanted).await.expect("load");
    assert_eq!(blobs[&wanted[0]], b"one");
    pinned.finish().await.expect("finish");
    db.finish().await;
}

#[tokio::test]
async fn a_delete_waits_until_the_pinned_revision_is_read() {
    let db = TestDb::new().await;
    let id = workspace(&db.pool, TENANT, &[("a.txt", "one"), ("b.txt", "two")]).await;
    let mut pinned = Transfer::default()
        .open(&db.pool, TENANT, &id)
        .await
        .expect("open");

    let (pool, target) = (db.pool.clone(), id.clone());
    let delete = tokio::spawn(async move { workspace_store::delete(&pool, TENANT, &target).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!delete.is_finished(), "the delete must wait for the reader");

    let wanted = shas(&pinned);
    assert_eq!(pinned.load_blobs(&wanted).await.expect("load").len(), 2);
    pinned.finish().await.expect("finish");
    let deleted = tokio::time::timeout(Duration::from_secs(30), delete)
        .await
        .expect("the delete continues after the reader")
        .expect("join")
        .expect("delete");
    assert!(deleted);
    let error = Transfer::default()
        .open(&db.pool, TENANT, &id)
        .await
        .err()
        .expect("the workspace is gone");
    assert!(error.to_string().contains(&id), "{error}");
    db.finish().await;
}

/// Serve the real API on a loopback port.
async fn serve_api(pool: &PgPool) -> String {
    let state = AppState {
        pool: pool.clone(),
        default_tenant: None,
        source_repos: Vec::new(),
        output_repos: Vec::new(),
        github_app: None,
        create_orgs: Vec::new(),
        github_admin_repos: Vec::new(),
        mcp_http: None,
        github_key_root: None,
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, coding::app(state)).await });
    format!("http://{addr}")
}

fn archive<'a>(sha256: &'a str, data: &[u8]) -> PackedArchive<'a> {
    PackedArchive {
        tenant: TENANT,
        job_id: JOB,
        sha256,
        files: 1,
        data: data.to_vec(),
    }
}

async fn stored_sources(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM sources")
        .fetch_one(pool)
        .await
        .expect("count sources")
}

#[tokio::test]
async fn a_relayed_archive_reaches_the_runner_without_a_sources_row() {
    let db = TestDb::new().await;
    let api = serve_api(&db.pool).await;
    let relay = Arc::new(Relay::start(&api, 1024).await.expect("relay"));
    let transfer = Transfer::new(None, Some(Arc::clone(&relay)));
    let data = vec![7_u8; 1000];
    let sha = sha256_hex(&data);

    let held = transfer.hold(JOB);
    let published = transfer
        .publish(&db.pool, Some(&api), archive(&sha, &data))
        .await
        .expect("publish");
    let Published::Relayed(source) = published else {
        panic!("the archive was stored, not relayed");
    };
    assert_eq!(source["kind"], "upload");
    assert_eq!(source["sha256"], sha);
    assert_eq!(stored_sources(&db.pool).await, 0);

    let http = reqwest::Client::new();
    let url = source["url"].as_str().expect("url");
    let get = |token: String| http.get(url).header("x-source-token", token).send();
    let token = source["token"].as_str().expect("token").to_owned();
    let response = get(token.clone()).await.expect("fetch");
    assert_eq!(response.status(), 200);
    assert_eq!(response.bytes().await.expect("body"), data);
    let refused = get("0".repeat(64)).await.expect("fetch");
    assert_eq!(refused.status(), 404);

    // An archive over the limit is stored; an identical one shares the held buffer.
    let other = vec![8_u8; 1000];
    let other_sha = sha256_hex(&other);
    let published = transfer
        .publish(&db.pool, Some(&api), archive(&other_sha, &other))
        .await
        .expect("publish");
    assert!(matches!(published, Published::Stored(_)));
    let published = transfer
        .publish(&db.pool, Some(&api), archive(&sha, &data))
        .await
        .expect("publish");
    assert!(matches!(published, Published::Relayed(_)));
    assert_eq!(relay.held_bytes(), data.len());

    // The end of the job releases the archives, and a runner is told to try again, not "gone".
    drop(held);
    assert_eq!(relay.held_bytes(), 0);
    assert_eq!(get(token).await.expect("fetch").status(), 503);
    db.finish().await;
}

/// Publish `data` for [`JOB`] through a new relay, as a worker that just started does.
async fn relayed(db: &TestDb, api: &str, data: &[u8]) -> (Transfer, serde_json::Value) {
    let relay = Relay::start(api, 1024).await.expect("relay");
    let transfer = Transfer::new(None, Some(Arc::new(relay)));
    let published = transfer
        .publish(&db.pool, Some(api), archive(&sha256_hex(data), data))
        .await
        .expect("publish");
    let Published::Relayed(source) = published else {
        panic!("the archive was stored, not relayed");
    };
    (transfer, source)
}

async fn fetch(source: &serde_json::Value) -> reqwest::Response {
    reqwest::Client::new()
        .get(source["url"].as_str().expect("url"))
        .header("x-source-token", source["token"].as_str().expect("token"))
        .send()
        .await
        .expect("fetch")
}

#[tokio::test]
async fn a_restarted_worker_serves_the_same_archive_under_the_same_address() {
    let db = TestDb::new().await;
    let api = serve_api(&db.pool).await;
    let data = vec![7_u8; 1000];
    let (first, source) = relayed(&db, &api, &data).await;
    drop(first.hold(JOB));
    drop(first);
    // Nothing listens at the address of a worker that is gone.
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.local_addr().expect("addr").to_string()
    };
    sqlx::query("UPDATE source_relays SET worker_addr = $1")
        .bind(&closed)
        .execute(&db.pool)
        .await
        .expect("update");
    let refused = fetch(&source).await;
    assert_eq!(refused.status(), 503);
    let text = refused.text().await.expect("body");
    assert!(text.contains("not available"), "{text}");
    for detail in ["127.0.0.1", "relay", closed.as_str()] {
        assert!(!text.contains(detail), "{detail} in {text}");
    }

    let (_second, again) = relayed(&db, &api, &data).await;
    assert_eq!(again, source);
    let response = fetch(&source).await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.bytes().await.expect("body"), data);

    // An edited tree is another archive: the old address must not serve it.
    let (_third, edited) = relayed(&db, &api, b"edited").await;
    assert_ne!(edited["id"], source["id"]);
    assert_eq!(fetch(&source).await.bytes().await.expect("body"), data);
    db.finish().await;
}

#[tokio::test]
async fn an_expired_relay_token_is_refused_and_never_revived() {
    let db = TestDb::new().await;
    let api = serve_api(&db.pool).await;
    let data = vec![7_u8; 1000];
    let (_first, source) = relayed(&db, &api, &data).await;
    sqlx::query("UPDATE source_relays SET expires_at = now() - interval '1 second'")
        .execute(&db.pool)
        .await
        .expect("expire");
    assert_eq!(fetch(&source).await.status(), 404);

    let (_second, renewed) = relayed(&db, &api, &data).await;
    assert_ne!(renewed["token"], source["token"]);
    assert_eq!(fetch(&renewed).await.status(), 200);
    assert_eq!(fetch(&source).await.status(), 404);
    db.finish().await;
}

#[tokio::test]
async fn an_archive_the_api_cannot_relay_is_stored_and_an_identical_one_copied() {
    let db = TestDb::new().await;
    // A port nothing listens on: the check through the API fails.
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        format!("http://{}", listener.local_addr().expect("addr"))
    };
    let relay = Arc::new(Relay::start(&closed, 1024).await.expect("relay"));
    let transfer = Transfer::new(None, Some(Arc::clone(&relay)));
    let data = b"archive".to_vec();
    let sha = sha256_hex(&data);

    let mut ids = Vec::new();
    for _ in 0..2 {
        let published = transfer
            .publish(&db.pool, Some(&closed), archive(&sha, &data))
            .await
            .expect("publish");
        let Published::Stored(id) = published else {
            panic!("the archive cannot be relayed");
        };
        ids.push(id);
    }
    assert_eq!(relay.held_bytes(), 0);
    // Two rows: each carries the token of one job.
    assert_ne!(ids[0], ids[1]);
    assert_eq!(stored_sources(&db.pool).await, 2);
    for id in &ids {
        let stored = coding::store::source_archive_for_tenant(&db.pool, TENANT, id)
            .await
            .expect("read");
        assert_eq!(stored.as_deref(), Some(data.as_slice()));
    }
    db.finish().await;
}
