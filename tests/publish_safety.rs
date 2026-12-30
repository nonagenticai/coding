//! A push or delivery never undoes a commit the workspace did not take in, never publishes a
//! half-finished merge or an inexact import, and does not get in the way of ordinary work.
//!
//! The fake GitHub holds a real commit graph with canonical object ids and refuses what GitHub
//! refuses.
//!
//! `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip. Each test gets its own
//! schema in the shared Postgres 19.

#![allow(clippy::too_many_lines)] // reason: end-to-end scenario tests read as linear flows.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};

#[path = "support/git_bench.rs"]
mod git_bench;

use git_bench::git_fake::{SeedFile, blob_sha};
use git_bench::{Bench, REPO, TENANT};

const LANE: &str = "lane/unit";

fn workspace_source(workspace: &str) -> Value {
    json!({"kind": "workspace", "id": workspace})
}

fn inline_source(path: &str, text: &str) -> Value {
    json!({"kind": "inline", "files": [{"path": path, "text": text}]})
}

/// The file of a remote branch has exactly this text; `None` = the file must be absent.
fn assert_remote(bench: &Bench, branch: &str, path: &str, text: Option<&str>) {
    let head = bench.remote.head(branch).expect("remote branch");
    let tree = bench.remote.commit_tree(&head).expect("commit tree");
    let entries = bench.remote.tree(&tree).expect("tree");
    let stored = entries.get(path).map(|(_, _, sha)| sha.clone());
    let wanted = text.map(|text| blob_sha(text.as_bytes()));
    assert_eq!(stored, wanted, "{path} on {branch}");
}

fn code(body: &Value) -> &str {
    body["error"]["code"].as_str().unwrap_or("")
}

/// `main` with `a.txt` and `b.txt`, and a lane claimed by a marker commit. Returns both heads.
fn claimed_lane(bench: &Bench) -> (String, String) {
    let files = [("a.txt", "a\n"), ("b.txt", "b\n")];
    let base = bench.remote.seed_commit("base", &files, &[]);
    bench.remote.set_ref("main", &base);
    let marker = bench
        .remote
        .seed_commit("lane: start", &files, &[base.as_str()]);
    bench.remote.set_ref(LANE, &marker);
    (base, marker)
}

async fn push_ok(bench: &Bench, workspace: &str) -> Value {
    let (status, pushed) = bench.push(workspace, LANE).await;
    assert_eq!(status, StatusCode::OK, "{pushed}");
    pushed
}

async fn deliver_ok(bench: &Bench, workspace: &str) -> Value {
    bench
        .deliver(workspace_source(workspace), LANE, json!({}))
        .await
        .expect("deliver without an override")
}

async fn merge(bench: &Bench, workspace: &str, from: &str) -> (StatusCode, Value) {
    bench
        .post(
            "/api/git/merge",
            json!({"workspace_id": workspace, "from": from}),
        )
        .await
}

// ─────────────────────────────────────────────────────────────────────────────
// Ordinary work passes without an override
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn one_writer_pushes_and_delivers_without_an_override() {
    let bench = Bench::new().await;
    let (base, marker) = claimed_lane(&bench);
    let workspace = bench.open(LANE).await;

    bench.write(&workspace, "a.txt", "a2\n").await;
    bench.commit(&workspace, "one").await;
    push_ok(&bench, &workspace).await;
    bench.write(&workspace, "b.txt", "b2\n").await;
    bench.commit(&workspace, "two").await;
    push_ok(&bench, &workspace).await;
    deliver_ok(&bench, &workspace).await;
    bench.write(&workspace, "c.txt", "c\n").await;
    deliver_ok(&bench, &workspace).await;
    bench.write(&workspace, "c.txt", "c2\n").await;
    deliver_ok(&bench, &workspace).await;

    assert_remote(&bench, LANE, "a.txt", Some("a2\n"));
    assert_remote(&bench, LANE, "b.txt", Some("b2\n"));
    assert_remote(&bench, LANE, "c.txt", Some("c2\n"));
    let history = bench
        .remote
        .history(&bench.remote.head(LANE).expect("lane"));
    assert!(history.contains(&marker) && history.contains(&base));
    assert!(!bench.remote.forced());
    bench.finish().await;
}

#[tokio::test]
async fn main_moves_and_the_lane_merges_it_without_an_override() {
    let bench = Bench::new().await;
    let (base, marker) = claimed_lane(&bench);
    let workspace = bench.open(LANE).await;
    bench.write(&workspace, "a.txt", "a2\n").await;
    bench.commit(&workspace, "one").await;
    push_ok(&bench, &workspace).await;

    let tip = bench.remote.seed_commit(
        "main moved",
        &[("a.txt", "a\n"), ("b.txt", "main\n"), ("m.txt", "m\n")],
        &[base.as_str()],
    );
    bench.remote.set_ref("main", &tip);
    bench.fetch(&workspace, "main", Some("origin-main")).await;
    let (status, merged) = merge(&bench, &workspace, "origin-main").await;
    assert_eq!(status, StatusCode::OK, "{merged}");
    push_ok(&bench, &workspace).await;
    bench.write(&workspace, "a.txt", "a3\n").await;
    deliver_ok(&bench, &workspace).await;

    assert_remote(&bench, LANE, "a.txt", Some("a3\n"));
    assert_remote(&bench, LANE, "b.txt", Some("main\n"));
    assert_remote(&bench, LANE, "m.txt", Some("m\n"));
    let history = bench
        .remote
        .history(&bench.remote.head(LANE).expect("lane"));
    assert!(history.contains(&marker) && history.contains(&tip));
    bench.finish().await;
}

/// A source without a base may update the branch as long as its head is the last delivery.
#[tokio::test]
async fn a_repeated_upload_reaches_its_own_branch_and_no_other() {
    let bench = Bench::new().await;
    let (_, marker) = claimed_lane(&bench);
    let branch = "lane/upload";
    for text in ["one\n", "two\n"] {
        bench
            .deliver(inline_source("a.txt", text), branch, json!({}))
            .await
            .expect("deliver onto its own branch");
        assert_remote(&bench, branch, "a.txt", Some(text));
    }

    // Someone else commits on it: the next upload does not know that commit.
    let own = bench.remote.head(branch).expect("own head");
    let files = [("a.txt", "theirs\n"), ("b.txt", "b\n")];
    let other = bench
        .remote
        .seed_commit("someone else", &files, &[own.as_str()]);
    bench.remote.set_ref(branch, &other);
    let refused = bench
        .deliver(inline_source("a.txt", "three\n"), branch, json!({}))
        .await
        .expect_err("the head is not the last delivery");
    assert_eq!(refused.code, "output_branch_conflict");
    assert!(
        refused.message.contains("expected_head") && refused.message.contains("workspace"),
        "{}",
        refused.message
    );
    assert_eq!(bench.remote.head(branch).as_deref(), Some(other.as_str()));

    // The same on a branch this service never delivered to, until the caller names the head.
    let upload = inline_source("a.txt", "three\n");
    let refused = bench
        .deliver(upload.clone(), LANE, json!({}))
        .await
        .expect_err("nobody delivered here before");
    assert_eq!(refused.code, "output_branch_conflict");
    assert_eq!(bench.remote.head(LANE).as_deref(), Some(marker.as_str()));
    bench
        .deliver(upload, LANE, json!({"expected_head": marker}))
        .await
        .expect("the caller has seen the head");
    assert_remote(&bench, LANE, "a.txt", Some("three\n"));
    bench.finish().await;
}

/// The head moves between the read of the own delivery and the ref update.
#[tokio::test]
async fn an_upload_does_not_win_a_race_for_its_own_branch() {
    let bench = Bench::new().await;
    claimed_lane(&bench);
    let branch = "lane/upload";
    bench
        .deliver(inline_source("a.txt", "one\n"), branch, json!({}))
        .await
        .expect("first delivery");
    let own = bench.remote.head(branch).expect("own head");
    let files = [("a.txt", "rival\n"), ("b.txt", "b\n")];
    let rival = bench.remote.seed_commit("rival", &files, &[own.as_str()]);
    bench.remote.race(branch, &rival);
    let raced = bench
        .deliver(inline_source("a.txt", "two\n"), branch, json!({}))
        .await
        .expect_err("the branch moved during the delivery");
    assert_eq!(raced.code, "output_branch_moved");
    assert_eq!(bench.remote.head(branch).as_deref(), Some(rival.as_str()));
    bench.finish().await;
}

#[tokio::test]
async fn another_writer_is_refused_until_merged() {
    let bench = Bench::new().await;
    let lines = |first: &str, last: &str| format!("{first}\n2\n3\n4\n5\n6\n7\n8\n{last}\n");
    let start = lines("1", "9");
    let base = bench.remote.seed_commit("base", &[("a.txt", &start)], &[]);
    bench.remote.set_ref("main", &base);
    bench.remote.set_ref(LANE, &base);
    let workspace = bench.open(LANE).await;
    bench.write(&workspace, "a.txt", &lines("one", "9")).await;
    let first = bench.commit(&workspace, "one").await;
    push_ok(&bench, &workspace).await;

    let theirs = lines("one", "nine");
    let rival = bench
        .remote
        .seed_commit("rival", &[("a.txt", &theirs)], &[first.as_str()]);
    bench.remote.set_ref(LANE, &rival);
    bench.write(&workspace, "a.txt", &lines("uno", "9")).await;
    bench.commit(&workspace, "two").await;
    let (status, refused) = bench.push(&workspace, LANE).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(code(&refused), "non_fast_forward");
    let refused = bench
        .deliver(workspace_source(&workspace), LANE, json!({}))
        .await
        .expect_err("both sides changed a.txt");
    assert_eq!(refused.code, "output_branch_conflict");
    assert_eq!(bench.remote.head(LANE).as_deref(), Some(rival.as_str()));

    bench.fetch(&workspace, LANE, Some("upstream")).await;
    let (status, merged) = merge(&bench, &workspace, "upstream").await;
    assert_eq!(status, StatusCode::OK, "{merged}");
    push_ok(&bench, &workspace).await;
    assert_remote(&bench, LANE, "a.txt", Some(&lines("uno", "nine")));
    bench.write(&workspace, "a.txt", &lines("uno", "IX")).await;
    deliver_ok(&bench, &workspace).await;
    assert_remote(&bench, LANE, "a.txt", Some(&lines("uno", "IX")));
    let history = bench
        .remote
        .history(&bench.remote.head(LANE).expect("lane"));
    assert!(history.contains(&rival));
    bench.finish().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// Only what the files took in counts as taken in
// ─────────────────────────────────────────────────────────────────────────────

/// Another session's lane commit: `b.txt` changed and `theirs.txt` added.
fn other_session(bench: &Bench, parent: &str) -> String {
    let files = [
        ("a.txt", "a\n"),
        ("b.txt", "theirs\n"),
        ("theirs.txt", "new\n"),
    ];
    let other = bench.remote.seed_commit("other session", &files, &[parent]);
    bench.remote.set_ref(LANE, &other);
    other
}

#[tokio::test]
async fn switching_to_a_fetched_branch_checks_its_files_out() {
    let bench = Bench::new().await;
    let (_, marker) = claimed_lane(&bench);
    let workspace = bench.open("main").await;
    let other = other_session(&bench, &marker);
    bench.fetch(&workspace, LANE, Some("upstream")).await;
    let switch = json!({"workspace_id": workspace, "operation": "switch", "name": "upstream"});

    // Uncommitted work is not overwritten by the checkout.
    bench.write(&workspace, "a.txt", "ours\n").await;
    let (status, dirty) = bench.post("/api/git/branch", switch.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{dirty}");
    assert_eq!(code(&dirty), "workspace_git_dirty");
    bench.write(&workspace, "a.txt", "a\n").await;

    bench.ok("/api/git/branch", switch).await;
    for (path, text) in [("b.txt", "theirs\n"), ("theirs.txt", "new\n")] {
        let read = bench.read(&workspace, path).await;
        assert_eq!(read.as_deref(), Some(text), "{path}");
    }
    bench.write(&workspace, "a.txt", "ours\n").await;
    deliver_ok(&bench, &workspace).await;
    assert_remote(&bench, LANE, "a.txt", Some("ours\n"));
    assert_remote(&bench, LANE, "b.txt", Some("theirs\n"));
    assert_remote(&bench, LANE, "theirs.txt", Some("new\n"));
    let history = bench
        .remote
        .history(&bench.remote.head(LANE).expect("lane"));
    assert!(history.contains(&other));
    bench.finish().await;
}

#[tokio::test]
async fn a_restore_does_not_publish_the_removal_of_merged_work() {
    let bench = Bench::new().await;
    let (_, marker) = claimed_lane(&bench);
    let workspace = bench.open("main").await;
    let before = bench.status(&workspace).await["revision"].clone();
    other_session(&bench, &marker);
    bench.fetch(&workspace, LANE, Some("upstream")).await;
    let (status, merged) = merge(&bench, &workspace, "upstream").await;
    assert_eq!(status, StatusCode::OK, "{merged}");
    bench
        .ok(
            "/api/git/restore",
            json!({"workspace_id": workspace, "revision": before}),
        )
        .await;
    assert_eq!(bench.read(&workspace, "theirs.txt").await, None);
    bench.write(&workspace, "a.txt", "ours\n").await;

    let commit = json!({"workspace_id": workspace, "message": "on old files"});
    let (status, refused) = bench.post("/api/git/commit", commit).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(code(&refused), "commit_undoes_upstream");
    // Either refused, or delivered with the other session's files kept.
    if let Err(error) = bench
        .deliver(workspace_source(&workspace), LANE, json!({}))
        .await
    {
        assert_eq!(error.code, "workspace_base_not_in_files");
    }
    assert_remote(&bench, LANE, "b.txt", Some("theirs\n"));
    assert_remote(&bench, LANE, "theirs.txt", Some("new\n"));
    bench.finish().await;
}

#[tokio::test]
async fn nothing_is_published_during_a_merge() {
    let bench = Bench::new().await;
    let (_, marker) = claimed_lane(&bench);
    let workspace = bench.open(LANE).await;
    bench.write(&workspace, "b.txt", "ours\n").await;
    bench.commit(&workspace, "ours").await;
    let other = other_session(&bench, &marker);
    bench.fetch(&workspace, LANE, Some("upstream")).await;
    let (status, conflict) = merge(&bench, &workspace, "upstream").await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");

    let commit = json!({"workspace_id": workspace, "message": "half merged"});
    let (status, refused) = bench.post("/api/git/commit", commit).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(code(&refused), "operation_in_progress");
    let (status, refused) = bench.push(&workspace, "lane/elsewhere").await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(code(&refused), "operation_in_progress");
    for branch in [LANE, "lane/elsewhere"] {
        let refused = bench
            .deliver(workspace_source(&workspace), branch, json!({}))
            .await
            .expect_err("conflict markers must not be delivered");
        assert_eq!(refused.code, "operation_in_progress");
    }
    assert_eq!(bench.remote.head(LANE).as_deref(), Some(other.as_str()));
    assert_eq!(bench.remote.head("lane/elsewhere"), None);
    bench.finish().await;
}

/// Merge or rebase `upstream`, which must stop at a conflict. Returns the conflicted revision.
async fn stop_at_conflict(bench: &Bench, workspace: &str, path: &str) -> i64 {
    let source = if path.ends_with("merge") {
        "from"
    } else {
        "onto"
    };
    let mut request = json!({"workspace_id": workspace});
    request[source] = json!("upstream");
    let (status, conflict) = bench.post(path, request).await;
    assert_eq!(status, StatusCode::CONFLICT, "{path}: {conflict}");
    revision(bench, workspace).await
}

async fn revision(bench: &Bench, workspace: &str) -> i64 {
    bench.status(workspace).await["revision"]
        .as_i64()
        .expect("revision")
}

/// Our commit and another session's both changed `b.txt`; theirs is fetched as `upstream`.
async fn conflicting_lane(bench: &Bench) -> (String, String) {
    let (_, marker) = claimed_lane(bench);
    let workspace = bench.open(LANE).await;
    bench.write(&workspace, "b.txt", "ours\n").await;
    bench.commit(&workspace, "ours").await;
    let other = other_session(bench, &marker);
    bench.fetch(&workspace, LANE, Some("upstream")).await;
    (workspace, other)
}

async fn resolve(bench: &Bench, workspace: &str) {
    bench.write(workspace, "b.txt", "both\n").await;
    bench
        .ok("/api/git/continue", json!({"workspace_id": workspace}))
        .await;
}

/// Commit, conflict, restore the files from before it, continue, push: the push would publish our
/// old files as the merge of theirs.
#[tokio::test]
async fn a_restore_does_not_replace_the_files_of_a_merge_in_progress() {
    for path in ["/api/git/merge", "/api/git/rebase"] {
        let bench = Bench::new().await;
        let (workspace, other) = conflicting_lane(&bench).await;
        let before = revision(&bench, &workspace).await;
        stop_at_conflict(&bench, &workspace, path).await;

        let git = json!({"workspace_id": workspace, "revision": before});
        let all = json!({"id": workspace, "revision": before});
        let some = json!({"id": workspace, "revision": before, "paths": ["b.txt"]});
        for (route, request) in [
            ("/api/git/restore", git.clone()),
            ("/api/workspaces/restore", all),
            ("/api/workspaces/restore", some),
        ] {
            let (status, refused) = bench.post(route, request).await;
            assert_eq!(status, StatusCode::CONFLICT, "{route}: {refused}");
            assert_eq!(code(&refused), "operation_in_progress", "{route}");
        }

        // Were the files replaced all the same, the merge does not finish with them.
        for step in [
            "CREATE TABLE aside AS SELECT * FROM workspace_git_operations",
            "DELETE FROM workspace_git_operations",
        ] {
            sqlx::query(step)
                .execute(&bench.state.pool)
                .await
                .expect("set the operation aside");
        }
        bench.ok("/api/git/restore", git).await;
        sqlx::query("INSERT INTO workspace_git_operations SELECT * FROM aside")
            .execute(&bench.state.pool)
            .await
            .expect("put the operation back");
        let operation = json!({"workspace_id": workspace});
        let (status, refused) = bench.post("/api/git/continue", operation.clone()).await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}: {refused}");
        assert_eq!(code(&refused), "conflict_files_replaced", "{path}");
        let (status, refused) = bench.push(&workspace, LANE).await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}: {refused}");
        assert_eq!(bench.remote.head(LANE).as_deref(), Some(other.as_str()));

        // The way out works.
        bench.ok("/api/git/abort", operation).await;
        stop_at_conflict(&bench, &workspace, path).await;
        resolve(&bench, &workspace).await;
        push_ok(&bench, &workspace).await;
        assert_remote(&bench, LANE, "b.txt", Some("both\n"));
        assert_remote(&bench, LANE, "theirs.txt", Some("new\n"));
        bench.finish().await;
    }
}

#[tokio::test]
async fn conflict_markers_are_not_committed_after_an_abort() {
    let bench = Bench::new().await;
    let (workspace, other) = conflicting_lane(&bench).await;
    let before = revision(&bench, &workspace).await;
    let conflicted = stop_at_conflict(&bench, &workspace, "/api/git/merge").await;
    bench
        .ok("/api/git/abort", json!({"workspace_id": workspace}))
        .await;

    let at =
        |revision: i64| json!({"workspace_id": workspace, "revision": revision, "message": "m"});
    let (status, refused) = bench.post("/api/git/commit", at(conflicted)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(code(&refused), "unresolved_conflict");

    // The same files, brought back by a restore.
    let restore = |revision: i64| json!({"id": workspace, "revision": revision});
    bench
        .ok("/api/workspaces/restore", restore(conflicted))
        .await;
    let commit = json!({"workspace_id": workspace, "message": "m"});
    let (status, refused) = bench.post("/api/git/commit", commit).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(code(&refused), "unresolved_conflict");
    let refused = bench
        .deliver(workspace_source(&workspace), "lane/other", json!({}))
        .await
        .expect_err("conflict markers must not be delivered");
    assert_eq!(refused.code, "unresolved_conflict");
    assert_eq!(bench.remote.head(LANE).as_deref(), Some(other.as_str()));

    // After a finished merge, work goes on; the revision with the markers stays refused.
    bench.ok("/api/workspaces/restore", restore(before)).await;
    let conflicted = stop_at_conflict(&bench, &workspace, "/api/git/merge").await;
    resolve(&bench, &workspace).await;
    let (status, refused) = bench.post("/api/git/commit", at(conflicted)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(code(&refused), "unresolved_conflict");
    bench.write(&workspace, "a.txt", "ours\n").await;
    bench.commit(&workspace, "next").await;
    push_ok(&bench, &workspace).await;
    deliver_ok(&bench, &workspace).await;
    assert_remote(&bench, LANE, "b.txt", Some("both\n"));
    bench.finish().await;
}

/// The workspace only opened or fetched the lane head; it never pushed there.
#[tokio::test]
async fn a_delivery_does_not_bring_back_commits_it_was_opened_on() {
    for way in ["open", "open by id", "fetch by id"] {
        let bench = Bench::new().await;
        let (_, marker) = claimed_lane(&bench);
        let leaked = other_session(&bench, &marker);
        let workspace = match way {
            "open" => bench.open(LANE).await,
            "open by id" => bench.open(&leaked).await,
            _ => {
                let workspace = bench.open("main").await;
                bench.fetch(&workspace, &leaked, Some("upstream")).await;
                let (status, merged) = merge(&bench, &workspace, "upstream").await;
                assert_eq!(status, StatusCode::OK, "{merged}");
                workspace
            }
        };
        bench.write(&workspace, "a.txt", "ours\n").await;

        bench.remote.set_ref(LANE, &marker);
        let refused = bench
            .deliver(workspace_source(&workspace), LANE, json!({}))
            .await
            .expect_err("the files still hold the removed commit");
        assert_eq!(refused.code, "output_branch_rewound", "{way}");
        assert_eq!(bench.remote.head(LANE).as_deref(), Some(marker.as_str()));

        bench.remote.delete_ref(LANE);
        let refused = bench
            .deliver(workspace_source(&workspace), LANE, json!({}))
            .await
            .expect_err("the branch was deleted");
        assert_eq!(refused.code, "output_branch_rewound", "{way}");
        assert_eq!(bench.remote.head(LANE), None, "{way}");
        bench.finish().await;
    }
}

/// An import that cannot be placed in the branch's history changes nothing, and the head of the one
/// that succeeds is on record.
#[tokio::test]
async fn an_import_is_not_applied_without_its_branch_record() {
    let bench = Bench::new().await;
    let (_, marker) = claimed_lane(&bench);
    let workspace = bench.open(LANE).await;
    other_session(&bench, &marker);
    let before = revision(&bench, &workspace).await;
    let import = json!({
        "id": workspace,
        "from": {"kind": "git", "repo": REPO, "ref": LANE},
        "replace": true,
    });
    bench.remote.set_compare_down(true);
    let (status, accepted) = bench.post("/api/workspaces/import", import.clone()).await;
    assert!(status.is_success(), "{accepted}");
    assert_eq!(accepted["state"], "creating", "{accepted}");
    let settled = bench.wait_ready(&workspace).await;
    assert_eq!(settled["state"], "ready", "{settled}");
    assert_eq!(settled["ingest"]["state"], "failed", "{settled}");
    assert_eq!(revision(&bench, &workspace).await, before);
    assert_eq!(bench.read(&workspace, "theirs.txt").await, None);

    bench.remote.set_compare_down(false);
    bench.ok("/api/workspaces/import", import).await;
    let ready = bench.wait_ready(&workspace).await;
    assert_eq!(ready["ingest"]["state"], "done", "{ready}");
    assert_eq!(
        bench.read(&workspace, "theirs.txt").await.as_deref(),
        Some("new\n")
    );
    bench.remote.set_ref(LANE, &marker);
    let refused = bench
        .deliver(workspace_source(&workspace), LANE, json!({}))
        .await
        .expect_err("the files still hold the removed commit");
    assert_eq!(refused.code, "output_branch_rewound");
    bench.finish().await;
}

/// The fetched commit names its parent, so only the check of the branch record asks for a compare.
#[tokio::test]
async fn a_fetch_is_not_applied_without_its_branch_record() {
    let bench = Bench::new().await;
    let (_, marker) = claimed_lane(&bench);
    let workspace = bench.open(LANE).await;
    let other = other_session(&bench, &marker);
    let before = bench.status(&workspace).await;
    let fetch = json!({"workspace_id": workspace, "repo": REPO, "ref": LANE});
    bench.remote.set_compare_down(true);
    let (status, failed) = bench.post("/api/git/fetch", fetch.clone()).await;
    assert!(!status.is_success(), "{failed}");
    let after = bench.status(&workspace).await;
    assert_eq!(after["revision"], before["revision"], "{after}");
    assert_eq!(after["branch"], before["branch"], "{after}");
    assert_eq!(bench.read(&workspace, "theirs.txt").await, None);

    bench.remote.set_compare_down(false);
    let fetched = bench.ok("/api/git/fetch", fetch).await;
    assert_eq!(fetched["fetched_commit"], other.as_str(), "{fetched}");
    assert_eq!(fetched["head_updated"], true, "{fetched}");
    assert_eq!(
        bench.read(&workspace, "theirs.txt").await.as_deref(),
        Some("new\n")
    );
    bench.finish().await;
}

#[tokio::test]
async fn a_deleted_branch_is_not_recreated_with_its_old_content() {
    let bench = Bench::new().await;
    let (base, _) = claimed_lane(&bench);
    let workspace = bench.open(LANE).await;
    bench.write(&workspace, "a.txt", "ours\n").await;
    let pushed = bench.commit(&workspace, "ours").await;
    push_ok(&bench, &workspace).await;
    bench.remote.delete_ref(LANE);
    bench.write(&workspace, "c.txt", "c\n").await;
    let source = workspace_source(&workspace);
    let refused = bench
        .deliver(source.clone(), LANE, json!({}))
        .await
        .expect_err("the branch was deleted");
    assert_eq!(refused.code, "output_branch_rewound");
    assert!(
        refused.message.contains("branches_create") && refused.message.contains("expected_head"),
        "{}",
        refused.message
    );
    assert_eq!(bench.remote.head(LANE), None);

    // Deleted after its commits were merged: nothing removed can come back.
    bench.remote.set_ref("main", &pushed);
    deliver_ok(&bench, &workspace).await;
    assert_remote(&bench, LANE, "c.txt", Some("c\n"));

    // Deleted again, and started anew by the caller as the refusal says.
    bench.remote.delete_ref(LANE);
    let refused = bench
        .deliver(source.clone(), LANE, json!({}))
        .await
        .expect_err("the delivered commit was removed");
    assert_eq!(refused.code, "output_branch_rewound");
    bench.remote.set_ref(LANE, &base);
    bench
        .deliver(source, LANE, json!({"expected_head": base}))
        .await
        .expect("the caller chose the start of the branch");
    bench.finish().await;
}

#[tokio::test]
async fn removed_remote_commits_do_not_come_back() {
    let bench = Bench::new().await;
    let (_, marker) = claimed_lane(&bench);
    let workspace = bench.open(LANE).await;
    bench.write(&workspace, "secret.txt", "secret\n").await;
    bench.commit(&workspace, "leak").await;
    push_ok(&bench, &workspace).await;
    // A person resets the branch to take the commit out.
    bench.remote.set_ref(LANE, &marker);
    bench.write(&workspace, "a.txt", "ours\n").await;
    bench.commit(&workspace, "next").await;

    let (status, refused) = bench.push(&workspace, LANE).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(code(&refused), "remote_branch_rewound");
    let refused = bench
        .deliver(workspace_source(&workspace), LANE, json!({}))
        .await
        .expect_err("the delivery still has the removed file");
    assert_eq!(refused.code, "output_branch_rewound");
    assert_eq!(bench.remote.head(LANE).as_deref(), Some(marker.as_str()));
    bench.finish().await;
}

/// A workspace that pushed `ours.txt` to the lane, and that commit.
async fn pushed_lane(bench: &Bench) -> (String, String) {
    claimed_lane(bench);
    let workspace = bench.open(LANE).await;
    bench.write(&workspace, "ours.txt", "ours\n").await;
    let ours = bench.commit(&workspace, "ours").await;
    push_ok(bench, &workspace).await;
    (workspace, ours)
}

/// The lane is reset behind the commit this workspace pushed; a push must not publish it again.
async fn assert_push_refused_after_reset(bench: &Bench, workspace: &str, ours: &str) {
    let start = bench.remote.history(ours)[1].clone();
    bench.remote.set_ref(LANE, &start);
    let (status, refused) = bench.push(workspace, LANE).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(code(&refused), "remote_branch_rewound", "{refused}");
    let refused = bench
        .deliver(workspace_source(workspace), LANE, json!({}))
        .await
        .expect_err("the workspace still has the removed commit");
    assert_eq!(refused.code, "output_branch_rewound");
    assert_eq!(bench.remote.head(LANE).as_deref(), Some(start.as_str()));
}

/// The fetch records the head it saw and then fails, so the workspace never stores that commit.
#[tokio::test]
async fn a_failed_fetch_does_not_let_removed_commits_back() {
    let bench = Bench::new().await;
    let (workspace, ours) = pushed_lane(&bench).await;
    other_session(&bench, &ours);
    bench.remote.set_download_down(true);
    let fetch = json!({
        "workspace_id": workspace, "repo": REPO, "ref": LANE, "branch": "upstream",
    });
    let (status, failed) = bench.post("/api/git/fetch", fetch).await;
    assert!(!status.is_success(), "{failed}");
    bench.remote.set_download_down(false);
    assert_push_refused_after_reset(&bench, &workspace, &ours).await;
    bench.finish().await;
}

/// An import stores the files of a commit and nothing about its history.
#[tokio::test]
async fn an_import_does_not_let_removed_commits_back() {
    let bench = Bench::new().await;
    let (workspace, ours) = pushed_lane(&bench).await;
    other_session(&bench, &ours);
    let import = json!({
        "id": workspace,
        "from": {"kind": "git", "repo": REPO, "ref": LANE},
        "replace": true,
    });
    bench.ok("/api/workspaces/import", import).await;
    bench.wait_ready(&workspace).await;
    bench.commit(&workspace, "imported").await;
    assert_push_refused_after_reset(&bench, &workspace, &ours).await;
    bench.finish().await;
}

/// The workspace does not store the commit a delivery makes, nor another session's commit under it.
#[tokio::test]
async fn a_delivery_does_not_let_removed_commits_back() {
    for pinned in [false, true] {
        let bench = Bench::new().await;
        let (workspace, ours) = pushed_lane(&bench).await;
        let extra = if pinned {
            json!({"expected_head": other_session(&bench, &ours)})
        } else {
            json!({})
        };
        bench.write(&workspace, "c.txt", "c\n").await;
        bench.commit(&workspace, "next").await;
        bench
            .deliver(workspace_source(&workspace), LANE, extra)
            .await
            .expect("deliver on the lane");
        assert_push_refused_after_reset(&bench, &workspace, &ours).await;
        bench.finish().await;
    }
}

/// Fetching and merging another session's work is ordinary, also after a fetch that failed, and so
/// is pushing the same work to a second branch.
#[tokio::test]
async fn work_continues_after_a_failed_fetch() {
    let bench = Bench::new().await;
    let (workspace, ours) = pushed_lane(&bench).await;
    let other = other_session(&bench, &ours);
    bench.write(&workspace, "c.txt", "c\n").await;
    bench.commit(&workspace, "next").await;
    bench.remote.set_download_down(true);
    let fetch = json!({
        "workspace_id": workspace, "repo": REPO, "ref": LANE, "branch": "upstream",
    });
    let (status, failed) = bench.post("/api/git/fetch", fetch).await;
    assert!(!status.is_success(), "{failed}");
    bench.remote.set_download_down(false);

    bench.fetch(&workspace, LANE, Some("upstream")).await;
    let (status, merged) = merge(&bench, &workspace, "upstream").await;
    assert_eq!(status, StatusCode::OK, "{merged}");
    push_ok(&bench, &workspace).await;
    assert_remote(&bench, LANE, "b.txt", Some("theirs\n"));
    assert_remote(&bench, LANE, "c.txt", Some("c\n"));
    let history = bench
        .remote
        .history(&bench.remote.head(LANE).expect("lane"));
    assert!(history.contains(&ours) && history.contains(&other));

    let (status, second) = bench.push(&workspace, "lane/second").await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(bench.remote.head("lane/second"), bench.remote.head(LANE));
    assert!(!bench.remote.forced());
    bench.finish().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// Concurrent work on one workspace
// ─────────────────────────────────────────────────────────────────────────────

/// Run `request` while a transaction holds the row that `lock` selects, and apply `change` to it
/// once the request waits for that row. Both statements take the workspace id.
async fn overtaken(
    bench: &Bench,
    workspace: &str,
    lock: &'static str,
    change: &'static str,
    request: impl Future<Output = (StatusCode, Value)>,
) -> (StatusCode, Value) {
    let mut tx = bench.state.pool.begin().await.expect("begin");
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .expect("backend pid");
    sqlx::query(lock)
        .bind(workspace)
        .execute(&mut *tx)
        .await
        .expect("lock the row");
    let overtake = async {
        let mut waiting = false;
        for _ in 0..500 {
            waiting = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                 WHERE $1 = ANY (pg_blocking_pids(pid)))",
            )
            .bind(pid)
            .fetch_one(&bench.state.pool)
            .await
            .expect("blocked backends");
            if waiting {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(waiting, "the request never waited for the row");
        sqlx::query(change)
            .bind(workspace)
            .execute(&mut *tx)
            .await
            .expect("change the row");
        tx.commit().await.expect("commit");
    };
    let (answer, ()) = tokio::join!(request, overtake);
    answer
}

#[tokio::test]
async fn a_concurrent_commit_stays_on_the_branch() {
    let bench = Bench::new().await;
    let (_, marker) = claimed_lane(&bench);
    let workspace = bench.open(LANE).await;
    bench.write(&workspace, "a.txt", "ours\n").await;
    bench.commit(&workspace, "ours").await;
    other_session(&bench, &marker);
    bench.fetch(&workspace, LANE, Some("upstream")).await;

    let (status, refused) = overtaken(
        &bench,
        &workspace,
        "SELECT 1 FROM workspace_git_branches \
         WHERE workspace_id = $1::uuid AND name = 'main' FOR UPDATE",
        "UPDATE workspace_git_branches SET head_commit = repeat('c', 40) \
         WHERE workspace_id = $1::uuid AND name = 'main'",
        merge(&bench, &workspace, "upstream"),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(code(&refused), "branch_moved");
    let head: Option<String> = sqlx::query_scalar(
        "SELECT head_commit FROM workspace_git_branches \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = 'main'",
    )
    .bind(TENANT)
    .bind(&workspace)
    .fetch_one(&bench.state.pool)
    .await
    .expect("branch head");
    assert_eq!(head, Some("c".repeat(40)), "the other commit stays");
    assert_eq!(bench.read(&workspace, "theirs.txt").await, None);
    bench.finish().await;
}

#[tokio::test]
async fn a_rebase_does_not_overwrite_a_concurrent_edit() {
    let bench = Bench::new().await;
    let (_, marker) = claimed_lane(&bench);
    let workspace = bench.open(LANE).await;
    bench.write(&workspace, "a.txt", "ours\n").await;
    let ours = bench.commit(&workspace, "ours").await;
    other_session(&bench, &marker);
    bench.fetch(&workspace, LANE, Some("upstream")).await;

    let rebase = json!({"workspace_id": workspace, "onto": "upstream"});
    let (status, refused) = overtaken(
        &bench,
        &workspace,
        "SELECT 1 FROM workspaces WHERE id = $1::uuid FOR UPDATE",
        "UPDATE workspaces SET revision = revision + 1 WHERE id = $1::uuid",
        bench.post("/api/git/rebase", rebase),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(code(&refused), "revision_conflict");
    assert_eq!(bench.read(&workspace, "theirs.txt").await, None);
    let head: Option<String> = sqlx::query_scalar(
        "SELECT head_commit FROM workspace_git_branches \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND name = 'main'",
    )
    .bind(TENANT)
    .bind(&workspace)
    .fetch_one(&bench.state.pool)
    .await
    .expect("branch head");
    assert_eq!(head, Some(ours));
    bench.finish().await;
}

#[tokio::test]
async fn a_merge_or_rebase_needs_its_branch_checked_out() {
    let bench = Bench::new().await;
    let (_, marker) = claimed_lane(&bench);
    let workspace = bench.open(LANE).await;
    bench.write(&workspace, "a.txt", "ours\n").await;
    let ours = bench.commit(&workspace, "ours").await;
    other_session(&bench, &marker);
    bench.fetch(&workspace, LANE, Some("upstream")).await;
    let create = json!({
        "workspace_id": workspace, "operation": "create", "name": "side", "from": ours,
    });
    bench.ok("/api/git/branch", create).await;
    for (path, source) in [("/api/git/merge", "from"), ("/api/git/rebase", "onto")] {
        let mut request = json!({"workspace_id": workspace, "branch": "side"});
        request[source] = json!("upstream");
        let (status, refused) = bench.post(path, request).await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}: {refused}");
        assert_eq!(code(&refused), "branch_not_checked_out", "{path}");
    }
    assert_eq!(bench.read(&workspace, "theirs.txt").await, None);
    bench.finish().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// Where a delivery may go, and from which files
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_delivery_never_writes_the_default_branch() {
    let bench = Bench::new().await;
    let (_, marker) = claimed_lane(&bench);
    bench.remote.set_default_branch(LANE);
    let workspace = bench.open(LANE).await;
    bench.write(&workspace, "a.txt", "ours\n").await;
    let expected = json!({"expected_head": marker});
    for source in [workspace_source(&workspace), inline_source("a.txt", "x\n")] {
        let refused = bench
            .deliver(source, LANE, expected.clone())
            .await
            .expect_err("the default branch takes no delivery");
        assert_eq!(refused.code, "output_branch_protected");
    }
    let main = bench.remote.head("main");
    let protected = json!({"branch_prefix": "refs/heads"});
    bench
        .deliver(workspace_source(&workspace), "refs/heads/main", protected)
        .await
        .expect_err("a protected branch takes no delivery");
    assert_eq!(bench.remote.head(LANE).as_deref(), Some(marker.as_str()));
    assert_eq!(bench.remote.head("main"), main);
    bench.finish().await;
}

/// A URL turns `./main` into `main`, so such a name must not get past the protected-branch check.
#[tokio::test]
async fn a_dotted_name_does_not_reach_the_default_branch() {
    let bench = Bench::new().await;
    claimed_lane(&bench);
    let main = bench.remote.head("main").expect("main");
    let workspace = bench.open(LANE).await;
    bench.write(&workspace, "a.txt", "ours\n").await;
    bench.commit(&workspace, "ours").await;

    for (branch, prefix) in [
        ("./main", "."),
        ("lane/../main", "lane"),
        ("lane/./x", "lane"),
    ] {
        let options = json!({"branch_prefix": prefix, "expected_head": main});
        let refused = bench
            .deliver(workspace_source(&workspace), branch, options)
            .await
            .expect_err("not a valid branch name");
        assert!(refused.message.contains("output.branch"), "{refused:?}");
    }
    for branch in ["./main", "refs/heads/./main", "%2e/main"] {
        let (status, refused) = bench.push(&workspace, branch).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{branch}: {refused}");
        assert_eq!(code(&refused), "git_invalid", "{branch}");
        let delete = json!({"op": "branches_delete", "repo": REPO, "branch": branch});
        let (status, refused) = bench.post("/api/github", delete).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{branch}: {refused}");
    }
    assert_eq!(bench.remote.head("main"), Some(main));
    bench.finish().await;
}

/// The tarball can lack or rewrite files of the commit. Such a workspace says so when it is
/// opened, and publishes nothing.
#[tokio::test]
async fn an_inexact_import_is_reported_and_not_published() {
    let bench = Bench::new().await;
    let submodule = "a".repeat(40);
    let cases: [(&str, Vec<SeedFile<'_>>, bool); 4] = [
        (
            "docs/note.md",
            vec![
                (".gitattributes", "100644", b"docs export-ignore\n"),
                ("docs/note.md", "100644", b"note\n"),
            ],
            false,
        ),
        (
            "version.txt",
            vec![
                (".gitattributes", "100644", b"version.txt export-subst\n"),
                ("version.txt", "100644", b"$Format:%H$\n"),
            ],
            false,
        ),
        (
            "vendor/lib",
            vec![("vendor/lib", "160000", submodule.as_bytes())],
            false,
        ),
        ("passwd", vec![("passwd", "120000", b"/etc/passwd")], true),
    ];
    for (path, mut files, listed_as_skipped) in cases {
        files.push(("a.txt", "100644", b"a\n"));
        let head = bench.remote.seed_entries("base", &files, &[]);
        bench.remote.set_ref("main", &head);
        let created = bench
            .ok(
                "/api/workspaces",
                json!({"from": {"kind": "git", "repo": REPO, "ref": "main"}}),
            )
            .await;
        let workspace = created["id"].as_str().expect("workspace id").to_owned();
        assert_eq!(created["state"], "creating", "{created}");
        let mut status = bench.wait_ready(&workspace).await;
        for _ in 0..400 {
            if status["import_check"]["state"] == "incomplete" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            status = bench
                .ok("/api/workspaces/status", json!({"id": workspace}))
                .await;
        }
        assert_eq!(status["import_check"]["state"], "incomplete", "{status}");
        assert_eq!(status["import_check"]["paths"], json!([path]), "{status}");
        assert_eq!(created["skipped"], json!([]), "{created}");
        let skipped = status["ingest"]["skipped"]
            .as_array()
            .expect("ingest skipped");
        assert_eq!(
            skipped.iter().any(|entry| entry["path"] == path),
            listed_as_skipped,
            "{status}"
        );
        if listed_as_skipped {
            assert_eq!(bench.read(&workspace, path).await, None, "{path}");
        }

        // Work inside the workspace goes on.
        bench.write(&workspace, "a.txt", "ours\n").await;
        bench.commit(&workspace, "ours").await;
        let (status, refused) = bench.push(&workspace, LANE).await;
        assert_eq!(status, StatusCode::CONFLICT, "{refused}");
        assert_eq!(code(&refused), "workspace_import_incomplete");
        assert_eq!(refused["error"]["details"]["paths"], json!([path]));
        let refused = bench
            .deliver(workspace_source(&workspace), LANE, json!({}))
            .await
            .expect_err("an inexact import is not delivered");
        assert_eq!(refused.code, "workspace_import_incomplete");
        assert!(refused.message.contains(path), "{}", refused.message);
        assert_eq!(bench.remote.head(LANE), None);
    }
    bench.finish().await;
}

#[tokio::test]
async fn an_exact_import_has_nothing_to_report() {
    let bench = Bench::new().await;
    let files: [SeedFile<'_>; 4] = [
        ("empty.txt", "100644", b""),
        ("bin/run", "100755", b"#!/bin/sh\n"),
        ("bin/link", "120000", b"run"),
        ("a.txt", "100644", b"a\n"),
    ];
    let head = bench.remote.seed_entries("base", &files, &[]);
    bench.remote.set_ref("main", &head);
    let created = bench
        .ok(
            "/api/workspaces",
            json!({"from": {"kind": "git", "repo": REPO, "ref": "main"}}),
        )
        .await;
    assert_eq!(created["state"], "creating", "{created}");
    assert_eq!(created["skipped"], json!([]), "{created}");
    let workspace = created["id"].as_str().expect("workspace id").to_owned();
    let mut ready = bench.wait_ready(&workspace).await;
    assert_eq!(ready["state"], "ready", "{ready}");
    for _ in 0..400 {
        if ready["import_check"].is_null() && ready["ingest"]["state"] == "done" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        ready = bench
            .ok("/api/workspaces/status", json!({"id": workspace}))
            .await;
    }
    assert_eq!(ready["import_check"], Value::Null, "{ready}");
    assert_eq!(ready["ingest"]["state"], "done", "{ready}");
    bench.write(&workspace, "a.txt", "ours\n").await;
    bench.commit(&workspace, "ours").await;
    push_ok(&bench, &workspace).await;
    let tree = bench
        .remote
        .commit_tree(&bench.remote.head(LANE).expect("lane"))
        .and_then(|tree| bench.remote.tree(&tree))
        .expect("pushed tree");
    assert_eq!(tree["bin/run"].0, "100755");
    assert_eq!(tree["bin/link"].0, "120000");
    bench.finish().await;
}
