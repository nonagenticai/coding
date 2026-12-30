//! A workspace write sends Postgres only the file contents it does not have yet.
//!
//! `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip. Each test gets its own
//! schema in the shared Postgres 19.

use std::time::Duration;

use serde_json::json;
use sqlx::PgPool;

use coding::workspace::{Tree, TreeFile, sha256_hex};
use coding::workspace_store::{self, NewWorkspaceBase, StreamItem};

#[path = "support/blob_offers.rs"]
mod blob_offers;
#[path = "support/git_bench.rs"]
mod git_bench;

use git_bench::{Bench, REPO, TENANT};

const EMPTY_BASE: NewWorkspaceBase<'static> = NewWorkspaceBase {
    kind: "empty",
    repo: None,
    git_ref: None,
    commit: None,
};

async fn create(pool: &PgPool, files: &[(&str, &str)]) -> String {
    let tree: Tree = files
        .iter()
        .map(|(path, text)| {
            let file = TreeFile::regular(text.as_bytes().to_vec(), false);
            ((*path).to_owned(), file)
        })
        .collect();
    workspace_store::create(pool, TENANT, None, EMPTY_BASE, &tree)
        .await
        .expect("create workspace")
        .id
}

async fn store_unreferenced(pool: &PgPool, text: &str) {
    sqlx::query(
        "INSERT INTO workspace_blobs (tenant_id, sha256, bytes) VALUES ($1, $2, $3) \
         ON CONFLICT (tenant_id, sha256) DO NOTHING",
    )
    .bind(TENANT)
    .bind(sha256_hex(text.as_bytes()))
    .bind(text.as_bytes())
    .execute(pool)
    .await
    .expect("store a content");
}

async fn stored(pool: &PgPool, text: &str) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM workspace_blobs WHERE tenant_id = $1 AND sha256 = $2)",
    )
    .bind(TENANT)
    .bind(sha256_hex(text.as_bytes()))
    .fetch_one(pool)
    .await
    .expect("look a content up")
}

/// @verify=BD-1
#[tokio::test]
async fn the_same_tree_again_sends_no_content() {
    let bench = Bench::new().await;
    let pool = &bench.state.pool;
    let files = [("a.txt", "a\n"), ("dir/b.txt", "b\n"), ("copy.txt", "a\n")];
    let commit = bench.remote.seed_commit("base", &files, &[]);
    bench.remote.set_ref("main", &commit);

    blob_offers::watch(pool).await;
    bench.open("main").await;
    assert_eq!(blob_offers::take(pool).await, ["a\n", "b\n"]);
    // The instrument also sees a known content that the statement then drops.
    store_unreferenced(pool, "a\n").await;
    assert_eq!(blob_offers::take(pool).await, ["a\n"]);

    let streamed = bench.open("main").await;
    let uploaded = create(pool, &files).await;
    assert_eq!(blob_offers::take(pool).await, [] as [String; 0]);
    for workspace in [streamed, uploaded] {
        for (path, text) in files {
            assert_eq!(bench.read(&workspace, path).await.as_deref(), Some(text));
        }
    }
    bench.finish().await;
}

/// @verify=BD-2
#[tokio::test]
async fn only_missing_contents_are_sent() {
    let bench = Bench::new().await;
    let pool = &bench.state.pool;
    let base = bench
        .remote
        .seed_commit("base", &[("a.txt", "a\n"), ("b.txt", "b\n")], &[]);
    bench.remote.set_ref("main", &base);
    bench.open("main").await;
    blob_offers::watch(pool).await;

    let workspace = create(pool, &[("a.txt", "a\n"), ("c.txt", "c\n")]).await;
    assert_eq!(blob_offers::take(pool).await, ["c\n"]);

    bench
        .apply(
            &workspace,
            json!([
                {"op": "write", "path": "known.txt", "text": "b\n"},
                {"op": "write", "path": "d.txt", "text": "d\n"}
            ]),
        )
        .await;
    assert_eq!(blob_offers::take(pool).await, ["d\n"]);

    let next = bench.remote.seed_commit(
        "next",
        &[("a.txt", "a\n"), ("b.txt", "b2\n"), ("e.txt", "e\n")],
        &[&base],
    );
    bench.remote.set_ref("main", &next);
    let imported = bench
        .ok(
            "/api/workspaces/import",
            json!({
                "id": workspace,
                "from": {"kind": "git", "repo": REPO, "ref": "main"},
                "replace": true
            }),
        )
        .await;
    assert_eq!(imported["state"], "creating", "{imported}");
    bench.wait_ready(&workspace).await;
    assert_eq!(blob_offers::take(pool).await, ["b2\n", "e\n"]);
    for (path, text) in [
        ("a.txt", "a\n"),
        ("b.txt", "b2\n"),
        ("c.txt", "c\n"),
        ("d.txt", "d\n"),
        ("e.txt", "e\n"),
        ("known.txt", "b\n"),
    ] {
        assert_eq!(bench.read(&workspace, path).await.as_deref(), Some(text));
    }
    bench.finish().await;
}

/// A create finds a stored content that nothing refers to yet, so it does not send it. The
/// collector must not delete that content before the create commits.
///
/// @verify=BD-4
#[tokio::test]
async fn the_collector_keeps_a_content_a_create_relies_on() {
    /// Files of one blob batch (`workspace_store::BLOB_BATCH_FILES`).
    const BATCH: usize = 512;

    let bench = Bench::new().await;
    let pool = &bench.state.pool;
    store_unreferenced(pool, "relied on\n").await;
    blob_offers::watch(pool).await;

    let (sender, stream) = tokio::sync::mpsc::channel(1);
    let task_pool = pool.clone();
    let creating = tokio::spawn(async move {
        workspace_store::create_from_stream(&task_pool, TENANT, None, EMPTY_BASE, false, stream)
            .await
    });
    let file = |path: String, text: String| {
        Ok(StreamItem::File {
            path,
            data: text.into_bytes(),
            executable: false,
            symlink: false,
        })
    };
    let first = file("relied-on.txt".to_owned(), "relied on\n".to_owned());
    sender.send(first).await.expect("send");
    // The channel holds one file. When the second file after the batch fits, the first one was
    // taken out, which happens only after the batch was asked for and stored.
    for index in 0..=BATCH {
        let next = file(format!("{index}.txt"), format!("{index}\n"));
        sender.send(next).await.expect("send");
    }
    assert!(!creating.is_finished(), "the create is still open");

    // Enough passes to reach the collector's bounded wait for the lock as well.
    for _ in 0..=workspace_store::BLOB_GC_SKIP_LIMIT {
        workspace_store::reap_expired(pool, 3600)
            .await
            .expect("reap");
    }
    assert!(stored(pool, "relied on\n").await);

    let end = StreamItem::Finished {
        skipped: Vec::new(),
        entries: Vec::new(),
    };
    sender.send(Ok(end)).await.expect("send");
    let (meta, _) = creating.await.expect("join").expect("create");
    let offered = blob_offers::take(pool).await;
    assert_eq!(offered.len(), BATCH + 1);
    assert!(!offered.contains(&"relied on\n".to_owned()));
    assert_eq!(
        bench.read(&meta.id, "relied-on.txt").await.as_deref(),
        Some("relied on\n")
    );
    bench.finish().await;
}

/// A content the collector deleted before the question is simply sent again.
///
/// @verify=BD-4
#[tokio::test]
async fn a_collected_content_is_sent_again() {
    let bench = Bench::new().await;
    let pool = &bench.state.pool;
    store_unreferenced(pool, "collected\n").await;
    // The blob lock is shared by the whole database, so a pass may skip while another test runs.
    for _ in 0..200 {
        workspace_store::reap_expired(pool, 3600)
            .await
            .expect("reap");
        if !stored(pool, "collected\n").await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(!stored(pool, "collected\n").await);

    blob_offers::watch(pool).await;
    let workspace = create(pool, &[("a.txt", "collected\n")]).await;
    assert_eq!(blob_offers::take(pool).await, ["collected\n"]);
    assert_eq!(
        bench.read(&workspace, "a.txt").await.as_deref(),
        Some("collected\n")
    );
    bench.finish().await;
}
