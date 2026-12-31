//! `git_fetch` on a large workspace: the already-recorded ref is a fast no-op (GF-1), a moved
//! ref commits a bounded delta of only the changed files and rows (GF-2), and a failed or
//! cancelled fetch leaves no partial branch, head or revision state (GF-3). Sparse revision
//! manifests resolve through every reader (status, diff, restore, list, view, transfer, evidence,
//! delivery and blob GC).
//!
//! `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip. Each test gets its own
//! schema in the shared Postgres 19.

#![allow(clippy::too_many_lines)] // reason: end-to-end scenario tests read as linear flows.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::Request;
use serde_json::{Value, json};
use tower::ServiceExt;

use coding::workspace_store;
use coding::workspace_transfer::Transfer;
use coding::workspace_view;

#[path = "support/blob_offers.rs"]
mod blob_offers;
#[path = "support/git_bench.rs"]
mod git_bench;

use git_bench::git_fake::blob_sha;
use git_bench::{Bench, REPO, TENANT};

/// The file count of the large fixture tree.
const LARGE_FILES: usize = 30_000;

fn large_tree() -> Vec<(String, String)> {
    (0..LARGE_FILES)
        .map(|index| (format!("dir/{index:05}.txt"), format!("content {index}\n")))
        .collect()
}

/// Wait until the workspace's creation import check has settled exact, so the base revision is
/// verified to be its commit's tree before a delta fetch.
async fn wait_exact(bench: &Bench, workspace: &str) {
    for _ in 0..2400 {
        let status = bench
            .ok("/api/workspaces/status", json!({"id": workspace}))
            .await;
        if status["import_check"].is_null() && status["ingest"]["state"] == "done" {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("workspace {workspace} import check did not settle");
}

async fn revision_count(bench: &Bench, workspace: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM workspace_revisions \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(TENANT)
    .bind(workspace)
    .fetch_one(&bench.state.pool)
    .await
    .expect("revision count")
}

async fn commit_ids(bench: &Bench, workspace: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT commit_id FROM workspace_git_commits \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid ORDER BY commit_id",
    )
    .bind(TENANT)
    .bind(workspace)
    .fetch_all(&bench.state.pool)
    .await
    .expect("commit ids")
}

async fn working_rows(bench: &Bench, workspace: &str) -> BTreeMap<String, (String, i64, i32)> {
    let rows: Vec<(String, String, i64, i32)> = sqlx::query_as(
        "SELECT path, sha256, size, mode FROM workspace_files \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(TENANT)
    .bind(workspace)
    .fetch_all(&bench.state.pool)
    .await
    .expect("working rows");
    rows.into_iter()
        .map(|(path, sha256, size, mode)| (path, (sha256, size, mode)))
        .collect()
}

async fn physical_rows(bench: &Bench, workspace: &str, revision: i64) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT path FROM workspace_revision_files \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision = $3 ORDER BY path",
    )
    .bind(TENANT)
    .bind(workspace)
    .bind(revision)
    .fetch_all(&bench.state.pool)
    .await
    .expect("revision overlay rows")
}

async fn removed_rows(bench: &Bench, workspace: &str, revision: i64) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT path FROM workspace_revision_removed \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision = $3 ORDER BY path",
    )
    .bind(TENANT)
    .bind(workspace)
    .bind(revision)
    .fetch_all(&bench.state.pool)
    .await
    .expect("revision removed rows")
}

async fn base_revision_of(bench: &Bench, workspace: &str, revision: i64) -> Option<i64> {
    sqlx::query_scalar(
        "SELECT base_revision FROM workspace_revisions \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision = $3",
    )
    .bind(TENANT)
    .bind(workspace)
    .bind(revision)
    .fetch_one(&bench.state.pool)
    .await
    .expect("revision base")
}

fn head_commit(status: &Value) -> Option<String> {
    status["branch"]["head_commit"].as_str().map(str::to_owned)
}

/// Install a trigger that fails any insert into `workspace_git_commits`, so the recording
/// transaction of a fetch raises after it has already written earlier rows.
async fn install_failing_commit_trigger(bench: &Bench) {
    sqlx::raw_sql(
        r"
        CREATE FUNCTION fail_commit_insert() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'injected fetch failure';
        END
        $$;
        CREATE TRIGGER fail_commit_insert BEFORE INSERT ON workspace_git_commits
            FOR EACH ROW EXECUTE FUNCTION fail_commit_insert();
        ",
    )
    .execute(&bench.state.pool)
    .await
    .expect("install failure trigger");
}

/// @verify=GF-1
/// Fetching the already-recorded base ref of a 30k-file tree is a fast no-op: `up_to_date`, the
/// workspace revision and its revision rows do not move, and no tarball, tree, blob or compare
/// request is sent.
#[tokio::test]
async fn gf_1_fetching_the_recorded_base_ref_is_a_noop() {
    let bench = Bench::new().await;
    let base = bench.remote.seed_files("base", &large_tree(), &[]);
    bench.remote.set_ref("main", &base);
    let workspace = bench.open("main").await;
    wait_exact(&bench, &workspace).await;
    let before_revision = bench
        .ok("/api/workspaces/status", json!({"id": workspace}))
        .await["revision"]
        .as_i64()
        .expect("revision");
    let before_revisions = revision_count(&bench, &workspace).await;
    assert_eq!(working_rows(&bench, &workspace).await.len(), LARGE_FILES);

    bench.remote.requests.lock().expect("requests").clear();
    let started = Instant::now();
    let fetched = bench
        .ok(
            "/api/git/fetch",
            json!({"workspace_id": workspace, "repo": REPO, "ref": "main"}),
        )
        .await;
    let elapsed = started.elapsed();

    assert_eq!(fetched["relation"], "up_to_date", "{fetched}");
    assert_eq!(fetched["fetched_commit"], base.as_str(), "{fetched}");
    assert_eq!(fetched["head_updated"], false, "{fetched}");
    assert_eq!(fetched["workspace_revision"], before_revision, "{fetched}");
    assert_eq!(
        bench.status(&workspace).await["revision"],
        before_revision,
        "the workspace revision must not move"
    );
    assert_eq!(revision_count(&bench, &workspace).await, before_revisions);
    assert_eq!(working_rows(&bench, &workspace).await.len(), LARGE_FILES);
    let requests = bench.remote.requests.lock().expect("requests").clone();
    for request in &requests {
        for banned in ["/tarball/", "/git/trees/", "/git/blobs/", "/compare/"] {
            assert!(
                !request.contains(banned),
                "a no-op fetch requested {request}"
            );
        }
    }
    assert!(
        elapsed < Duration::from_secs(10),
        "the no-op fetch took {elapsed:?}"
    );
    bench.finish().await;
}

/// @verify=GF-2
/// Fetching a moved main of a 30k-file tree writes only the changed paths: no tarball, only the
/// changed blobs, only the changed working rows, and one sparse revision over the previous one.
#[tokio::test]
async fn gf_2_fetching_a_moved_ref_writes_only_changed_rows() {
    let bench = Bench::new().await;
    let mut tip_files = large_tree();
    let base = bench.remote.seed_files("base", &tip_files, &[]);
    bench.remote.set_ref("main", &base);
    let workspace = bench.open("main").await;
    wait_exact(&bench, &workspace).await;
    let before_revision = bench.status(&workspace).await["revision"]
        .as_i64()
        .expect("revision");
    let before_rows = working_rows(&bench, &workspace).await;
    assert_eq!(before_rows.len(), LARGE_FILES);

    // Modify dir/00000.txt, delete dir/00001.txt, rename dir/00002.txt, add dir/new.txt.
    tip_files[0].1 = "modified 0\n".to_owned();
    tip_files.remove(1);
    let renamed = tip_files.remove(1);
    assert_eq!(renamed.0, "dir/00002.txt");
    tip_files.push(("dir/renamed.txt".to_owned(), renamed.1));
    tip_files.push(("dir/new.txt".to_owned(), "added\n".to_owned()));
    let tip = bench.remote.seed_files("moved", &tip_files, &[&base]);
    bench.remote.set_ref("main", &tip);

    blob_offers::watch(&bench.state.pool).await;
    bench.remote.requests.lock().expect("requests").clear();
    let started = Instant::now();
    let fetched = bench.fetch(&workspace, "main", None).await;
    let elapsed = started.elapsed();
    assert_eq!(fetched["relation"], "fast_forward", "{fetched}");
    assert_eq!(fetched["fetched_commit"], tip.as_str(), "{fetched}");
    assert_eq!(fetched["head_updated"], true, "{fetched}");

    let requests = bench.remote.requests.lock().expect("requests").clone();
    assert!(
        requests
            .iter()
            .all(|request| !request.contains("/tarball/")),
        "the delta path requested a tarball: {requests:?}"
    );
    assert!(
        requests.iter().any(|request| request.contains("/compare/")),
        "the delta path did not use compare: {requests:?}"
    );
    assert!(
        requests
            .iter()
            .any(|request| request.contains("/git/trees/")),
        "the delta path did not read the target tree: {requests:?}"
    );
    let blob_requests: Vec<&String> = requests
        .iter()
        .filter(|request| request.contains("/git/blobs/"))
        .collect();
    assert_eq!(
        blob_requests.len(),
        2,
        "only the two changed blobs are fetched: {blob_requests:?}"
    );
    let expected_blobs = [blob_sha(b"modified 0\n"), blob_sha(b"added\n")];
    for request in &blob_requests {
        assert!(
            expected_blobs.iter().any(|sha| request.ends_with(sha)),
            "unexpected blob request {request}"
        );
    }
    assert_eq!(
        blob_offers::take(&bench.state.pool).await,
        ["added\n", "modified 0\n"]
    );
    assert!(
        elapsed < Duration::from_secs(30),
        "the delta fetch took {elapsed:?}"
    );

    let status = bench.status(&workspace).await;
    assert_eq!(status["branch"]["head_commit"], tip.as_str(), "{status}");
    assert_eq!(status["dirty"], false, "{status}");
    assert_eq!(status["working_tree"]["files_changed"], 0, "{status}");
    let new_revision = status["revision"].as_i64().expect("revision");
    assert_eq!(new_revision, before_revision + 1);

    // Only the changed working rows changed; the tree keeps its size.
    let after_rows = working_rows(&bench, &workspace).await;
    assert_eq!(after_rows.len(), LARGE_FILES);
    let mut changed: Vec<String> = before_rows
        .keys()
        .chain(after_rows.keys())
        .filter(|path| before_rows.get(*path) != after_rows.get(*path))
        .cloned()
        .collect();
    changed.sort();
    changed.dedup();
    assert_eq!(
        changed,
        vec![
            "dir/00000.txt".to_owned(),
            "dir/00001.txt".to_owned(),
            "dir/00002.txt".to_owned(),
            "dir/new.txt".to_owned(),
            "dir/renamed.txt".to_owned(),
        ],
        "only changed workspace rows may change"
    );

    // The new revision's physical overlay holds exactly the changed paths, over the previous one.
    assert_eq!(
        physical_rows(&bench, &workspace, new_revision).await,
        vec![
            "dir/00000.txt".to_owned(),
            "dir/new.txt".to_owned(),
            "dir/renamed.txt".to_owned(),
        ]
    );
    assert_eq!(
        removed_rows(&bench, &workspace, new_revision).await,
        vec!["dir/00001.txt".to_owned(), "dir/00002.txt".to_owned()]
    );
    assert_eq!(
        base_revision_of(&bench, &workspace, new_revision).await,
        Some(before_revision)
    );

    // The base's recorded deletion-candidate set follows the added and removed paths.
    let (base_commit, base_entries, has_renamed, has_new, has_removed): (
        String,
        i64,
        bool,
        bool,
        bool,
    ) = sqlx::query_as(
        r"
        SELECT
            (SELECT b.commit FROM workspace_bases b
             WHERE b.tenant_id = $1 AND b.workspace_id = $2::uuid AND b.repo = $3 AND b.root = ''),
            (SELECT count(*) FROM workspace_base_entries e
             WHERE e.tenant_id = $1 AND e.workspace_id = $2::uuid AND e.repo = $3 AND e.root = ''),
            EXISTS (SELECT 1 FROM workspace_base_entries e
             WHERE e.tenant_id = $1 AND e.workspace_id = $2::uuid AND e.repo = $3
               AND e.root = '' AND e.path = 'dir/renamed.txt'),
            EXISTS (SELECT 1 FROM workspace_base_entries e
             WHERE e.tenant_id = $1 AND e.workspace_id = $2::uuid AND e.repo = $3
               AND e.root = '' AND e.path = 'dir/new.txt'),
            EXISTS (SELECT 1 FROM workspace_base_entries e
             WHERE e.tenant_id = $1 AND e.workspace_id = $2::uuid AND e.repo = $3
               AND e.root = '' AND e.path = 'dir/00001.txt')
        ",
    )
    .bind(TENANT)
    .bind(&workspace)
    .bind(REPO)
    .fetch_one(&bench.state.pool)
    .await
    .expect("base entries");
    assert_eq!(base_commit, tip);
    assert_eq!(i64::try_from(LARGE_FILES).expect("count"), base_entries);
    assert!(
        has_renamed && has_new && !has_removed,
        "base entries follow the delta"
    );

    assert_eq!(
        bench.read(&workspace, "dir/00000.txt").await.as_deref(),
        Some("modified 0\n")
    );
    assert_eq!(
        bench.read(&workspace, "dir/renamed.txt").await.as_deref(),
        Some("content 2\n")
    );
    assert_eq!(
        bench.read(&workspace, "dir/new.txt").await.as_deref(),
        Some("added\n")
    );
    assert_eq!(bench.read(&workspace, "dir/00001.txt").await, None);
    assert_eq!(bench.read(&workspace, "dir/00002.txt").await, None);
    assert_eq!(
        bench.read(&workspace, "dir/00003.txt").await.as_deref(),
        Some("content 3\n")
    );
    bench.finish().await;
}

/// @verify=GF-2
/// When GitHub returns no usable changed-file list, the fetch falls back to the tarball path and
/// still lands the moved commit's files.
#[tokio::test]
async fn gf_2_a_truncated_compare_falls_back_to_the_tarball() {
    let bench = Bench::new().await;
    let base = bench
        .remote
        .seed_commit("base", &[("a.txt", "a\n"), ("b.txt", "b\n")], &[]);
    bench.remote.set_ref("main", &base);
    let workspace = bench.open("main").await;
    wait_exact(&bench, &workspace).await;
    let tip = bench
        .remote
        .seed_commit("moved", &[("a.txt", "a2\n"), ("b.txt", "b\n")], &[&base]);
    bench.remote.set_ref("main", &tip);

    bench.remote.set_compare_truncated(true);
    bench.remote.requests.lock().expect("requests").clear();
    let fetched = bench.fetch(&workspace, "main", None).await;
    bench.remote.set_compare_truncated(false);
    assert_eq!(fetched["relation"], "fast_forward", "{fetched}");
    assert_eq!(fetched["fetched_commit"], tip.as_str(), "{fetched}");
    let requests = bench.remote.requests.lock().expect("requests").clone();
    assert!(
        requests
            .iter()
            .any(|request| request.starts_with("GET /repos/acme/app/tarball/")),
        "the fallback did not use the tarball: {requests:?}"
    );
    assert_eq!(
        bench.read(&workspace, "a.txt").await.as_deref(),
        Some("a2\n")
    );
    assert_eq!(
        head_commit(&bench.status(&workspace).await).as_deref(),
        Some(tip.as_str())
    );
    bench.finish().await;
}

/// @verify=GF-2
/// A change larger than the delta bound falls back to the tarball path and still works.
#[tokio::test]
async fn gf_2_a_large_change_falls_back_to_the_tarball() {
    let bench = Bench::new().await;
    let base_files: Vec<(String, String)> = (0..300)
        .map(|index| (format!("f/{index:03}.txt"), format!("base {index}\n")))
        .collect();
    let base = bench.remote.seed_files("base", &base_files, &[]);
    bench.remote.set_ref("main", &base);
    let workspace = bench.open("main").await;
    wait_exact(&bench, &workspace).await;
    let mut tip_files = base_files.clone();
    for (path, text) in tip_files.iter_mut().take(210) {
        *text = format!("changed {path}\n");
    }
    let tip = bench.remote.seed_files("big", &tip_files, &[&base]);
    bench.remote.set_ref("main", &tip);

    bench.remote.requests.lock().expect("requests").clear();
    let fetched = bench.fetch(&workspace, "main", None).await;
    assert_eq!(fetched["relation"], "fast_forward", "{fetched}");
    let requests = bench.remote.requests.lock().expect("requests").clone();
    assert!(
        requests
            .iter()
            .any(|request| request.starts_with("GET /repos/acme/app/tarball/")),
        "the fallback did not use the tarball: {requests:?}"
    );
    assert_eq!(
        bench.read(&workspace, "f/000.txt").await.as_deref(),
        Some("changed f/000.txt\n")
    );
    assert_eq!(
        bench.read(&workspace, "f/299.txt").await.as_deref(),
        Some("base 299\n")
    );
    bench.finish().await;
}

/// @verify=GF-3
/// A failure inside the recording transaction rolls everything back: branches, head commit,
/// workspace revision, revision rows, commit rows, remote heads and working files stay as before.
#[tokio::test]
async fn gf_3_a_failed_fetch_leaves_branch_and_head_unchanged() {
    let bench = Bench::new().await;
    let c0 = bench
        .remote
        .seed_commit("base", &[("a.txt", "a\n"), ("b.txt", "b\n")], &[]);
    bench.remote.set_ref("main", &c0);
    let workspace = bench.open("main").await;
    wait_exact(&bench, &workspace).await;
    let c1 = bench
        .remote
        .seed_commit("one", &[("a.txt", "a2\n"), ("b.txt", "b\n")], &[&c0]);
    bench.remote.set_ref("main", &c1);
    let first = bench.fetch(&workspace, "main", None).await;
    assert_eq!(first["relation"], "fast_forward", "{first}");

    let before = bench.status(&workspace).await;
    assert_eq!(
        head_commit(&before).as_deref(),
        Some(c1.as_str()),
        "{before}"
    );
    let before_revision = before["revision"].as_i64().expect("revision");
    let before_branches = before["branches"].clone();
    let before_revisions = revision_count(&bench, &workspace).await;
    let before_commits = commit_ids(&bench, &workspace).await;
    let before_working = working_rows(&bench, &workspace).await;
    let before_remote_head: String = sqlx::query_scalar(
        "SELECT commit_id FROM workspace_git_remotes \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND lower(repo) = $3 AND branch = 'main'",
    )
    .bind(TENANT)
    .bind(&workspace)
    .bind(REPO.to_ascii_lowercase())
    .fetch_one(&bench.state.pool)
    .await
    .expect("remote head");
    assert_eq!(before_remote_head, c1);

    let c2 = bench
        .remote
        .seed_commit("two", &[("a.txt", "a2\n"), ("b.txt", "b2\n")], &[&c1]);
    bench.remote.set_ref("main", &c2);
    install_failing_commit_trigger(&bench).await;
    let (status, failed) = bench
        .post(
            "/api/git/fetch",
            json!({"workspace_id": workspace, "repo": REPO, "ref": "main"}),
        )
        .await;
    assert!(
        !status.is_success(),
        "the injected failure must fail: {failed}"
    );

    let after = bench.status(&workspace).await;
    assert_eq!(
        head_commit(&after).as_deref(),
        Some(c1.as_str()),
        "head_commit must be unchanged: {after}"
    );
    assert_eq!(after["revision"], before_revision, "{after}");
    assert_eq!(after["branches"], before_branches, "{after}");
    assert_eq!(revision_count(&bench, &workspace).await, before_revisions);
    assert_eq!(commit_ids(&bench, &workspace).await, before_commits);
    assert_eq!(working_rows(&bench, &workspace).await, before_working);
    let remote_head: String = sqlx::query_scalar(
        "SELECT commit_id FROM workspace_git_remotes \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND lower(repo) = $3 AND branch = 'main'",
    )
    .bind(TENANT)
    .bind(&workspace)
    .bind(REPO.to_ascii_lowercase())
    .fetch_one(&bench.state.pool)
    .await
    .expect("remote head after");
    assert_eq!(remote_head, c1, "the remote-head fact must not move");
    bench.finish().await;
}

/// @verify=GF-3
/// A diverged fetch that fails inside its transaction leaves no merge-base snapshot, commit row
/// or branch behind.
#[tokio::test]
async fn gf_3_a_failed_diverged_fetch_leaves_no_merge_base_snapshot() {
    let bench = Bench::new().await;
    let fork = bench.remote.seed_commit("fork", &[("a.txt", "old\n")], &[]);
    let newer = bench
        .remote
        .seed_commit("newer", &[("a.txt", "new\n")], &[&fork]);
    bench.remote.set_ref("main", &newer);
    let lane = bench.remote.seed_commit(
        "lane",
        &[("a.txt", "old\n"), ("lane.txt", "lane\n")],
        &[&fork],
    );
    bench.remote.set_ref("lane", &lane);
    let workspace = bench.open("main").await;
    wait_exact(&bench, &workspace).await;

    let before = bench.status(&workspace).await;
    let before_revision = before["revision"].as_i64().expect("revision");
    let before_branches = before["branches"].clone();
    let before_revisions = revision_count(&bench, &workspace).await;
    let before_working = working_rows(&bench, &workspace).await;
    let before_remotes: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT repo, branch, commit_id FROM workspace_git_remotes \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid ORDER BY repo, branch",
    )
    .bind(TENANT)
    .bind(&workspace)
    .fetch_all(&bench.state.pool)
    .await
    .expect("remote heads before");
    assert_eq!(commit_ids(&bench, &workspace).await, Vec::<String>::new());

    install_failing_commit_trigger(&bench).await;
    let (status, failed) = bench
        .post(
            "/api/git/fetch",
            json!({
                "workspace_id": workspace,
                "repo": REPO,
                "ref": "lane",
                "branch": "upstream"
            }),
        )
        .await;
    assert!(
        !status.is_success(),
        "the injected failure must fail: {failed}"
    );

    let after = bench.status(&workspace).await;
    assert_eq!(after["revision"], before_revision, "{after}");
    assert_eq!(after["branches"], before_branches, "{after}");
    assert_eq!(revision_count(&bench, &workspace).await, before_revisions);
    assert!(
        commit_ids(&bench, &workspace).await.is_empty(),
        "no merge-base or fetched commit row may survive"
    );
    assert_eq!(working_rows(&bench, &workspace).await, before_working);
    let after_remotes: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT repo, branch, commit_id FROM workspace_git_remotes \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid ORDER BY repo, branch",
    )
    .bind(TENANT)
    .bind(&workspace)
    .fetch_all(&bench.state.pool)
    .await
    .expect("remote heads after");
    assert_eq!(
        after_remotes, before_remotes,
        "no remote-head fact may survive or change"
    );
    bench.finish().await;
}

/// @verify=GF-3
/// Aborting a fetch while it waits on GitHub writes nothing: branches, head, revision, working
/// files and commit rows are unchanged.
#[tokio::test]
async fn gf_3_a_cancelled_fetch_leaves_no_partial_state() {
    let bench = Bench::new().await;
    let c0 = bench
        .remote
        .seed_commit("base", &[("a.txt", "a\n"), ("b.txt", "b\n")], &[]);
    bench.remote.set_ref("main", &c0);
    let workspace = bench.open("main").await;
    wait_exact(&bench, &workspace).await;
    let c1 = bench
        .remote
        .seed_commit("one", &[("a.txt", "a2\n"), ("b.txt", "b\n")], &[&c0]);
    bench.remote.set_ref("main", &c1);

    let before = bench.status(&workspace).await;
    let before_revision = before["revision"].as_i64().expect("revision");
    let before_head = head_commit(&before);
    let before_branches = before["branches"].clone();
    let before_revisions = revision_count(&bench, &workspace).await;
    let before_commits = commit_ids(&bench, &workspace).await;
    let before_working = working_rows(&bench, &workspace).await;

    // The moved ref is fetched through the tarball path, held open while the request is cancelled.
    bench.remote.set_compare_truncated(true);
    let hold = bench.remote.hold_downloads();
    let state = bench.state.clone();
    let body = json!({"workspace_id": workspace, "repo": REPO, "ref": "main"}).to_string();
    let task = tokio::spawn(async move {
        let response = coding::app(state)
            .oneshot(
                Request::post("/api/git/fetch")
                    .header("content-type", "application/json")
                    .header("x-tenant-id", TENANT)
                    .body(Body::from(body))
                    .expect("request"),
            )
            .await
            .expect("response");
        response.status()
    });
    let entered = tokio::time::timeout(Duration::from_secs(30), hold.entered.acquire())
        .await
        .expect("the tarball download never started")
        .expect("permit");
    drop(entered);
    task.abort();
    let _ = task.await;
    hold.release.add_permits(1);
    bench.remote.clear_download_hold();
    bench.remote.set_compare_truncated(false);
    tokio::task::yield_now().await;

    let after = bench.status(&workspace).await;
    assert_eq!(after["revision"], before_revision, "{after}");
    assert_eq!(head_commit(&after), before_head, "{after}");
    assert_eq!(after["branches"], before_branches, "{after}");
    assert_eq!(revision_count(&bench, &workspace).await, before_revisions);
    assert_eq!(commit_ids(&bench, &workspace).await, before_commits);
    assert_eq!(working_rows(&bench, &workspace).await, before_working);
    bench.finish().await;
}

/// @verify=GF-2
/// Fetching a moved ref onto another branch without checking it out keeps the working files as
/// they are: the branch's commit takes a sparse revision over its tip and the workspace revision
/// advances by a zero-row alias of the unchanged tree.
#[tokio::test]
async fn gf_2_fetching_a_moved_ref_into_another_branch_keeps_working_rows() {
    let bench = Bench::new().await;
    let base = bench
        .remote
        .seed_commit("base", &[("a.txt", "a\n"), ("b.txt", "b\n")], &[]);
    bench.remote.set_ref("main", &base);
    let workspace = bench.open("main").await;
    wait_exact(&bench, &workspace).await;
    let before_working = working_rows(&bench, &workspace).await;

    // Record the branch at the base while main still points there (no tree is downloaded).
    let first = bench.fetch(&workspace, "main", Some("origin-main")).await;
    assert_eq!(first["relation"], "created", "{first}");
    assert_eq!(first["head_updated"], true, "{first}");
    let tip = bench
        .remote
        .seed_commit("moved", &[("a.txt", "a2\n"), ("c.txt", "c\n")], &[&base]);
    bench.remote.set_ref("main", &tip);

    bench.remote.requests.lock().expect("requests").clear();
    let fetched = bench.fetch(&workspace, "main", Some("origin-main")).await;
    assert_eq!(fetched["relation"], "fast_forward", "{fetched}");
    assert_eq!(fetched["fetched_commit"], tip.as_str(), "{fetched}");
    assert_eq!(fetched["head_updated"], true, "{fetched}");
    let requests = bench.remote.requests.lock().expect("requests").clone();
    assert!(
        requests
            .iter()
            .all(|request| !request.contains("/tarball/")),
        "the branch delta requested a tarball: {requests:?}"
    );

    let status = bench.status(&workspace).await;
    assert_eq!(status["current_branch"], "main", "{status}");
    assert_eq!(status["branch"]["name"], "main", "{status}");
    assert_eq!(status["dirty"], false, "{status}");
    assert_eq!(
        working_rows(&bench, &workspace).await,
        before_working,
        "the working files stay unchanged"
    );
    assert_eq!(
        bench.read(&workspace, "a.txt").await.as_deref(),
        Some("a\n")
    );
    let tree_revision = fetched["revision"].as_i64().expect("tree revision");
    let alias_revision = fetched["workspace_revision"]
        .as_i64()
        .expect("workspace revision");
    assert_eq!(alias_revision, tree_revision + 1);
    assert_eq!(
        physical_rows(&bench, &workspace, tree_revision).await,
        vec!["a.txt".to_owned(), "c.txt".to_owned()]
    );
    assert!(
        physical_rows(&bench, &workspace, alias_revision)
            .await
            .is_empty(),
        "the alias revision carries no rows"
    );
    // The branch tree is a sparse revision over the tip's revision (0, the base snapshot); the
    // alias continues the previous workspace revision (1).
    assert_eq!(
        base_revision_of(&bench, &workspace, tree_revision).await,
        Some(0)
    );
    assert_eq!(
        base_revision_of(&bench, &workspace, alias_revision).await,
        Some(tree_revision - 1),
        "the alias continues the previous workspace revision"
    );
    // The inserted branch now points at the moved commit, with the fetched tree resolved.
    let asked = bench
        .ok(
            "/api/git/status",
            json!({"workspace_id": workspace, "branch": "origin-main"}),
        )
        .await;
    assert_eq!(
        asked["branch"]["head_commit"],
        tip.as_str(),
        "the fetched branch head: {asked}"
    );
    let listed =
        workspace_store::list_revision_files(&bench.state.pool, TENANT, &workspace, tree_revision)
            .await
            .expect("branch tree revision");
    let listed_paths: Vec<&str> = listed.iter().map(|file| file.path.as_str()).collect();
    assert_eq!(listed_paths, ["a.txt", "c.txt"]);
    bench.finish().await;
}

/// Sparse revision manifests resolve through every reader: list, view, transfer, evidence
/// bundle, delivery, restore, diff and blob GC.
#[tokio::test]
async fn sparse_revisions_resolve_across_readers() {
    let bench = Bench::new().await;
    let base = bench.remote.seed_commit(
        "base",
        &[
            ("README.md", "readme\n"),
            ("src/lib.rs", "pub fn base() {}\n"),
            ("src/removed.txt", "gone\n"),
        ],
        &[],
    );
    bench.remote.set_ref("main", &base);
    let workspace = bench.open("main").await;
    wait_exact(&bench, &workspace).await;
    let before_revision = bench.status(&workspace).await["revision"]
        .as_i64()
        .expect("revision");

    let tip = bench.remote.seed_commit(
        "moved",
        &[
            ("README.md", "readme\n"),
            ("src/lib.rs", "pub fn changed() {}\n"),
            ("src/new.txt", "new\n"),
        ],
        &[&base],
    );
    bench.remote.set_ref("feature", &tip);
    bench.remote.requests.lock().expect("requests").clear();
    let fetched = bench.fetch(&workspace, "feature", None).await;
    assert_eq!(fetched["relation"], "fast_forward", "{fetched}");
    assert_eq!(fetched["branch"], "main", "{fetched}");
    let requests = bench.remote.requests.lock().expect("requests").clone();
    assert!(
        requests
            .iter()
            .all(|request| !request.contains("/tarball/")),
        "the sparse fixture must use the delta path: {requests:?}"
    );
    let new_revision = bench.status(&workspace).await["revision"]
        .as_i64()
        .expect("revision");
    assert_eq!(new_revision, before_revision + 1);
    assert_eq!(
        base_revision_of(&bench, &workspace, new_revision).await,
        Some(before_revision)
    );
    assert_eq!(
        physical_rows(&bench, &workspace, new_revision).await,
        vec!["src/lib.rs".to_owned(), "src/new.txt".to_owned()]
    );
    assert_eq!(
        removed_rows(&bench, &workspace, new_revision).await,
        vec!["src/removed.txt".to_owned()]
    );

    // The revision list reports the effective tree, not the sparse overlay count.
    let revisions =
        workspace_store::list_revisions(&bench.state.pool, TENANT, &workspace, 50, None)
            .await
            .expect("revision list");
    let sparse = revisions
        .iter()
        .find(|revision| revision.revision == new_revision)
        .expect("sparse revision listed");
    assert_eq!(sparse.files, 3, "effective file count");
    assert_eq!(
        sparse.bytes,
        i64::try_from("readme\n".len() + "pub fn changed() {}\n".len() + "new\n".len())
            .expect("bytes"),
        "effective byte count"
    );

    // list_revision_files resolves the full tree.
    let listed =
        workspace_store::list_revision_files(&bench.state.pool, TENANT, &workspace, new_revision)
            .await
            .expect("list revision files");
    let listed_paths: Vec<&str> = listed.iter().map(|file| file.path.as_str()).collect();
    assert_eq!(listed_paths, ["README.md", "src/lib.rs", "src/new.txt"]);

    // The workspace view at the revision lists unchanged and changed paths, not removed ones.
    let wanted = vec![
        "README.md".to_owned(),
        "src/lib.rs".to_owned(),
        "src/removed.txt".to_owned(),
    ];
    let viewed = workspace_view::files_at(
        &bench.state.pool,
        TENANT,
        &workspace,
        Some(new_revision),
        &wanted,
    )
    .await
    .expect("files_at");
    let mut viewed_paths: Vec<&str> = viewed.iter().map(|file| file.path.as_str()).collect();
    viewed_paths.sort_unstable();
    assert_eq!(viewed_paths, ["README.md", "src/lib.rs"]);

    // The transfer tree holds the full effective tree with its contents.
    let transfer = Transfer::new(None, None);
    let (loaded_revision, tree) = transfer
        .load_tree(&bench.state.pool, TENANT, &workspace, Some(new_revision))
        .await
        .expect("transfer tree");
    assert_eq!(loaded_revision, new_revision);
    assert_eq!(tree.len(), 3);
    assert_eq!(
        tree.get("src/lib.rs").map(|file| file.data.as_slice()),
        Some(b"pub fn changed() {}\n".as_slice())
    );
    assert_eq!(
        tree.get("src/new.txt").map(|file| file.data.as_slice()),
        Some(b"new\n".as_slice())
    );
    assert!(!tree.contains_key("src/removed.txt"));

    // The evidence bundle pinned to the sparse revision loads its tree.
    let hunt = bench
        .ok(
            "/api/evidence/bug_hunt",
            json!({"workspace_id": workspace, "revision": new_revision}),
        )
        .await;
    assert_eq!(hunt["bundle"], "bug_hunt", "{hunt}");
    assert_eq!(hunt["revision"], new_revision, "{hunt}");

    // Blob GC keeps every blob referenced by the sparse chain (base or overlay) and deletes only
    // a true orphan.
    let contents = [
        "readme\n",
        "pub fn base() {}\n",
        "gone\n",
        "pub fn changed() {}\n",
        "new\n",
    ];
    let orphan_content = "orphan\n";
    let orphan_sha = coding::workspace::sha256_hex(orphan_content.as_bytes());
    sqlx::query(
        "INSERT INTO workspace_blobs (tenant_id, sha256, bytes, git_sha1) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(TENANT)
    .bind(&orphan_sha)
    .bind(orphan_content.as_bytes().to_vec())
    .bind(coding::dev_container::git_checkout::object_sha_hex(
        "blob",
        orphan_content.as_bytes(),
    ))
    .execute(&bench.state.pool)
    .await
    .expect("insert orphan blob");
    let candidates: Vec<(String, String)> =
        sqlx::query_as("SELECT tenant_id, sha256 FROM workspace_blobs WHERE tenant_id = $1")
            .bind(TENANT)
            .fetch_all(&bench.state.pool)
            .await
            .expect("blob candidates");
    assert!(candidates.iter().any(|(_, sha)| sha == &orphan_sha));
    let deleted = {
        // A GC pass skips while any transaction in the shared test database holds the blob
        // lock; retry until one pass runs.
        let mut deleted = 0;
        for _ in 0..400 {
            deleted = workspace_store::delete_orphan_candidates(&bench.state.pool, &candidates)
                .await
                .expect("gc pass");
            if deleted > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        deleted
    };
    assert_eq!(deleted, 1, "only the orphan blob is collected");
    for content in contents {
        let sha = coding::workspace::sha256_hex(content.as_bytes());
        let present: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM workspace_blobs WHERE tenant_id = $1 AND sha256 = $2)",
        )
        .bind(TENANT)
        .bind(&sha)
        .fetch_one(&bench.state.pool)
        .await
        .expect("blob present");
        assert!(
            present,
            "blob {content:?} referenced by a revision was collected"
        );
    }
    let orphan_present: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM workspace_blobs WHERE tenant_id = $1 AND sha256 = $2)",
    )
    .bind(TENANT)
    .bind(&orphan_sha)
    .fetch_one(&bench.state.pool)
    .await
    .expect("orphan absent");
    assert!(!orphan_present, "the orphan blob was not collected");

    // Delivery from the sparse revision builds and pushes the full tree.
    let delivered = bench
        .deliver(
            json!({"kind": "workspace", "id": workspace}),
            "lane/out",
            json!({"prune": true}),
        )
        .await
        .expect("deliver from a sparse revision");
    assert!(
        delivered["head_sha"].as_str().is_some(),
        "deliver result: {delivered}"
    );
    let delivered_head = bench
        .remote
        .head("lane/out")
        .expect("delivered remote branch");
    let delivered_tree = bench
        .remote
        .commit_tree(&delivered_head)
        .expect("delivered commit tree");
    let entries = bench.remote.tree(&delivered_tree).expect("delivered tree");
    assert_eq!(
        entries.get("src/new.txt").map(|(_, _, sha)| sha.as_str()),
        Some(blob_sha(b"new\n").as_str())
    );
    assert!(entries.contains_key("src/lib.rs") && entries.contains_key("README.md"));
    assert!(!entries.contains_key("src/removed.txt"));

    // A diff between the previous revision and the sparse one reports only the change.
    let diff = bench
        .ok(
            "/api/git/diff",
            json!({
                "workspace_id": workspace,
                "mode": "revisions",
                "from_revision": before_revision,
                "to_revision": new_revision
            }),
        )
        .await;
    assert_eq!(diff["summary"]["modified"], json!(["src/lib.rs"]), "{diff}");
    assert_eq!(diff["summary"]["added"], json!(["src/new.txt"]), "{diff}");
    assert_eq!(
        diff["summary"]["removed"],
        json!(["src/removed.txt"]),
        "{diff}"
    );

    // Restoring to the older revision and back resolves both trees.
    bench
        .ok(
            "/api/git/restore",
            json!({"workspace_id": workspace, "revision": before_revision}),
        )
        .await;
    assert_eq!(
        bench.read(&workspace, "src/removed.txt").await.as_deref(),
        Some("gone\n")
    );
    assert_eq!(
        bench.read(&workspace, "src/lib.rs").await.as_deref(),
        Some("pub fn base() {}\n")
    );
    assert_eq!(bench.read(&workspace, "src/new.txt").await, None);
    bench
        .ok(
            "/api/git/restore",
            json!({"workspace_id": workspace, "revision": new_revision}),
        )
        .await;
    assert_eq!(
        bench.read(&workspace, "src/lib.rs").await.as_deref(),
        Some("pub fn changed() {}\n")
    );
    assert_eq!(
        bench.read(&workspace, "src/new.txt").await.as_deref(),
        Some("new\n")
    );
    assert_eq!(bench.read(&workspace, "src/removed.txt").await, None);
    assert_eq!(bench.status(&workspace).await["dirty"], false);
    bench.finish().await;
}
