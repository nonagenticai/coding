//! Keeping a workspace branch in sync with GitHub: a fetched commit keeps its real SHA and
//! parents, merges and rebases build on it, and a push is a true fast-forward.
//!
//! The fake GitHub holds a real commit graph with canonical object ids and refuses what GitHub
//! refuses.
//!
//! `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip. Each test gets its own
//! schema in the shared Postgres 19.

#![allow(clippy::too_many_lines)] // reason: end-to-end scenario tests read as linear flows.

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::AssertSqlSafe;

#[path = "support/blob_offers.rs"]
mod blob_offers;
#[path = "support/git_bench.rs"]
mod git_bench;

use git_bench::{Bench, REPO, TENANT};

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
async fn a_heading_underline_is_not_an_unresolved_conflict() {
    let bench = Bench::new().await;
    let remote = &bench.remote;
    let base = remote.seed_commit("base", &[("a.md", "a\n")], &[]);
    remote.set_ref("main", &base);
    let workspace = bench.open("main").await;
    bench.write(&workspace, "a.md", "ours\n").await;
    bench.commit(&workspace, "ours").await;
    let tip = remote.seed_commit("theirs", &[("a.md", "theirs\n")], &[&base]);
    remote.set_ref("main", &tip);
    bench.fetch(&workspace, "main", Some("origin-main")).await;
    let merge = json!({"workspace_id": workspace, "from": "origin-main"});
    let (status, _) = bench.act("git.merge", merge).await;
    assert_eq!(status, StatusCode::CONFLICT);
    bench
        .write(&workspace, "a.md", "Heading\n=======\n\nboth\n")
        .await;
    let operation = json!({"workspace_id": workspace});
    let (status, done) = bench.act("git.continue", operation).await;
    assert_eq!(status, StatusCode::OK, "{done}");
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

/// @verify=BD-3
#[tokio::test]
async fn a_fetch_sends_only_the_changed_contents() {
    let bench = Bench::new().await;
    let (remote, pool) = (&bench.remote, &bench.state.pool);
    let base = remote.seed_commit("base", &[("a.txt", "a\n"), ("b.txt", "b\n")], &[]);
    remote.set_ref("main", &base);
    let workspace = bench.open("main").await;
    let tip = remote.seed_commit("two", &[("a.txt", "a2\n"), ("b.txt", "b\n")], &[&base]);
    remote.set_ref("main", &tip);

    blob_offers::watch(pool).await;
    let fetched = bench.fetch(&workspace, "main", None).await;
    assert_eq!(fetched["relation"], "fast_forward", "{fetched}");
    assert_eq!(blob_offers::take(pool).await, ["a2\n"]);
    assert_eq!(
        bench.read(&workspace, "a.txt").await.as_deref(),
        Some("a2\n")
    );
    bench.finish().await;
}

/// The files belong to the checked-out branch, so a fetch into another one leaves them clean.
///
/// @verify=BD-7
#[tokio::test]
async fn a_fetch_into_another_branch_reports_the_checked_out_files() {
    let bench = Bench::new().await;
    let remote = &bench.remote;
    let base = remote.seed_commit("base", &[("a.txt", "a\n"), ("b.txt", "b\n")], &[]);
    remote.set_ref("main", &base);
    let workspace = bench.open("main").await;
    let tip = remote.seed_commit("two", &[("a.txt", "a2\n"), ("b.txt", "b2\n")], &[&base]);
    remote.set_ref("main", &tip);

    let fetched = bench.fetch(&workspace, "main", Some("origin-main")).await;
    let status = &fetched["status"];
    assert_eq!(status["current_branch"], "main", "{fetched}");
    assert_eq!(status["branch"]["name"], "origin-main");
    assert_eq!(head(status), tip);
    assert_eq!(status["dirty"], false);
    assert_eq!(status["branch"]["dirty"], false);
    assert_eq!(status["working_tree"]["files_changed"], 0);

    // A real edit shows, but as a change of the checked-out branch.
    bench.write(&workspace, "a.txt", "mine\n").await;
    let asked = bench
        .ok(
            "/api/git/status",
            json!({"workspace_id": workspace, "branch": "origin-main"}),
        )
        .await;
    assert_eq!(asked["dirty"], true);
    assert_eq!(asked["branch"]["dirty"], false);
    assert_eq!(asked["working_tree"]["files_changed"], 1);
    let list = bench
        .ok(
            "/api/git/branch",
            json!({"workspace_id": workspace, "operation": "list"}),
        )
        .await;
    for branch in list["branches"].as_array().expect("branches") {
        assert_eq!(branch["dirty"], branch["name"] == "main", "{list}");
    }
    bench.finish().await;
}

/// @verify=BD-6
#[tokio::test]
async fn only_reading_a_commit_returns_its_whole_message() {
    let bench = Bench::new().await;
    let remote = &bench.remote;
    let base = remote.seed_commit("base", &[("a.txt", "a\n")], &[]);
    remote.set_ref("main", &base);
    let workspace = bench.open("main").await;
    let long = format!("two\n\n{}", "the reason, at length\n".repeat(200));
    let tip = remote.seed_commit(&long, &[("a.txt", "a2\n")], &[&base]);
    remote.set_ref("main", &tip);

    let fetched = bench.fetch(&workspace, "main", None).await;
    for commit in [&fetched["status"]["head"], &fetched["status"]["commits"][0]] {
        assert_eq!(commit["commit_id"], tip.as_str());
        assert_eq!(commit["message_truncated"], true);
        assert!(long.starts_with(commit["message"].as_str().expect("message")));
    }
    let status = bench.status(&workspace).await;
    // A fetched upstream message is stored trimmed (src/git/fetch.rs clean()).
    assert_eq!(status["head"]["message"], long.trim_end());
    assert!(status["head"]["message_truncated"].is_null());
    assert_eq!(status["commits"][0]["message_truncated"], true);

    bench.write(&workspace, "a.txt", "a3\n").await;
    let committed = bench
        .ok(
            "/api/git/commit",
            json!({"workspace_id": workspace, "message": long}),
        )
        .await;
    assert_eq!(committed["commit"]["message_truncated"], true);
    assert!(committed.to_string().len() < 8 * 1024, "{committed}");
    bench.finish().await;
}

/// A fetched upstream commit message longer than the 10,000-character storage cap is clipped
/// to fit `workspace_git_commits`' CHECK constraint and ends with the ellipsis; fetching it
/// succeeds instead of failing the database insert.
#[tokio::test]
async fn fetch_clips_a_message_longer_than_the_storage_cap() {
    let bench = Bench::new().await;
    let remote = &bench.remote;
    let base = remote.seed_commit("base", &[("a.txt", "a\n")], &[]);
    remote.set_ref("main", &base);
    let workspace = bench.open("main").await;
    let long = "x".repeat(12_000);
    let tip = remote.seed_commit(&long, &[("a.txt", "a2\n")], &[&base]);
    remote.set_ref("main", &tip);

    let fetched = bench.fetch(&workspace, "main", None).await;
    assert_eq!(fetched["fetched_commit"], tip.as_str(), "{fetched}");
    let stored: String = sqlx::query_scalar(
        "SELECT message FROM workspace_git_commits \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND commit_id = $3",
    )
    .bind(TENANT)
    .bind(&workspace)
    .bind(&tip)
    .fetch_one(&bench.state.pool)
    .await
    .expect("stored fetched commit");
    assert_eq!(
        stored.chars().count(),
        10_000,
        "clipped message fits the cap"
    );
    assert!(
        stored.ends_with('…'),
        "clipped message ends with an ellipsis"
    );
    bench.finish().await;
}
