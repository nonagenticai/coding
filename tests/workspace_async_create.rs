//! Git-sourced workspace create and import are accepted promptly and ingested in the background.
//!
//! `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip. Each test gets its own
//! schema in the shared Postgres 19.

#![allow(clippy::too_many_lines)] // reason: end-to-end HTTP journeys over create and import.

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;

use coding::domain::{JobInput, JobKind, Source};
use coding::routes::workspaces::run_ingest;
use coding::workspace_store;

#[path = "support/git_bench.rs"]
mod git_bench;

use git_bench::{Bench, REPO, TENANT};

async fn count_ingests(pool: &PgPool, workspace: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM workspace_ingests \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(TENANT)
    .bind(workspace)
    .fetch_one(pool)
    .await
    .expect("count ingests")
}

fn create_source(commit: &str) -> workspace_store::IngestSource {
    workspace_store::IngestSource {
        repo: REPO.to_owned(),
        git_ref: "main".to_owned(),
        commit: commit.to_owned(),
        read_only: false,
        prefix: String::new(),
        include: Vec::new(),
        exclude: Vec::new(),
        replace: false,
        expected_revision: None,
    }
}

/// A git create answers 201 immediately with state creating, and the background ingest finishes
/// with the tree readable at revision 1 and the base commit set.
///
/// @verify=BD-8
#[tokio::test]
async fn git_create_accepts_then_ingests_in_the_background() {
    let bench = Bench::new().await;
    let commit = bench
        .remote
        .seed_commit("base", &[("a.txt", "a\n"), ("dir/b.txt", "b\n")], &[]);
    bench.remote.set_ref("main", &commit);
    let (status, created) = bench
        .post(
            "/api/workspaces",
            json!({"name": "async", "from": {"kind": "git", "repo": REPO, "ref": "main"}}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["state"], "creating", "{created}");
    assert_eq!(created["files"], 0, "{created}");
    assert_eq!(created["bytes"], 0, "{created}");
    assert_eq!(created["base_commit"], commit.as_str());
    let id = created["id"].as_str().expect("workspace id").to_owned();
    let ready = bench.wait_ready(&id).await;
    assert_eq!(ready["state"], "ready", "{ready}");
    assert_eq!(ready["files"], 2, "{ready}");
    assert_eq!(ready["revision"], 1, "{ready}");
    assert_eq!(ready["base_commit"], commit.as_str());
    assert_eq!(bench.read(&id, "a.txt").await.as_deref(), Some("a\n"));
    assert_eq!(bench.read(&id, "dir/b.txt").await.as_deref(), Some("b\n"));
    bench.finish().await;
}

/// Status reports monotonic ingest progress while creating; every operation except status,
/// list and delete refuses with 409 `workspace_not_ready` until finalize.
///
/// @verify=BD-9
#[tokio::test]
async fn status_reports_monotonic_progress_and_refuses_operations_until_ready() {
    let bench = Bench::new().await;
    let pool = &bench.state.pool;
    let commit = bench.remote.seed_commit(
        "base",
        &[("a.txt", "alpha\n"), ("b.txt", "bravo-bravo\n")],
        &[],
    );
    bench.remote.set_ref("main", &commit);
    let accepted =
        workspace_store::accept_git_create(pool, TENANT, None, &create_source(&commit), None)
            .await
            .expect("accept");
    let id = accepted.workspace_id;
    let status = bench.ok("/api/workspaces/status", json!({"id": id})).await;
    assert_eq!(status["state"], "creating", "{status}");
    assert_eq!(status["ingest"]["kind"], "create", "{status}");
    assert_eq!(status["ingest"]["files_done"], 0, "{status}");

    let (code, body) = bench
        .post("/api/workspaces/read", json!({"id": id, "path": "a.txt"}))
        .await;
    assert_eq!(code, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "workspace_not_ready", "{body}");
    assert_eq!(body["error"]["retryable"], true, "{body}");
    assert_eq!(body["error"]["details"]["retry_after_seconds"], 5, "{body}");
    let (apply_code, apply_body) = bench
        .post(
            "/api/workspaces/apply",
            json!({"id": id, "ops": [{"op": "write", "path": "x.txt", "text": "x\n"}]}),
        )
        .await;
    assert_eq!(apply_code, StatusCode::CONFLICT, "{apply_body}");
    assert_eq!(
        apply_body["error"]["code"], "workspace_not_ready",
        "{apply_body}"
    );

    let claimed = workspace_store::claim_ingest(pool, TENANT, &accepted.ingest_id)
        .await
        .expect("claim")
        .expect("claimed");
    assert_eq!(claimed.state, "running");
    let stage = |path: &str, text: &[u8]| workspace_store::IngestFile {
        path: path.to_owned(),
        data: text.to_vec(),
        executable: false,
        symlink: false,
    };
    let active = workspace_store::stage_files(
        pool,
        TENANT,
        &accepted.ingest_id,
        claimed.attempts,
        vec![stage("a.txt", b"alpha\n")],
    )
    .await
    .expect("stage first");
    assert!(active);
    let first = bench.ok("/api/workspaces/status", json!({"id": id})).await;
    assert_eq!(first["state"], "creating", "{first}");
    let first_files = first["ingest"]["files_done"].as_i64().expect("files_done");
    let first_bytes = first["ingest"]["bytes_done"].as_i64().expect("bytes_done");
    assert_eq!(first_files, 1);
    assert_eq!(first_bytes, 6);

    let active = workspace_store::stage_files(
        pool,
        TENANT,
        &accepted.ingest_id,
        claimed.attempts,
        vec![stage("b.txt", b"bravo-bravo\n")],
    )
    .await
    .expect("stage second");
    assert!(active);
    let second = bench.ok("/api/workspaces/status", json!({"id": id})).await;
    assert_eq!(second["state"], "creating", "{second}");
    assert!(second["ingest"]["files_done"].as_i64().unwrap() > first_files);
    assert!(second["ingest"]["bytes_done"].as_i64().unwrap() > first_bytes);

    // Expire the lease so the runner re-claims idempotently, re-streams and finalizes.
    sqlx::query(
        "UPDATE workspace_ingests SET lease_until = now() - interval '1 minute' WHERE id = $1::uuid",
    )
    .bind(&accepted.ingest_id)
    .execute(pool)
    .await
    .expect("expire lease");
    run_ingest(&bench.state, TENANT, &accepted.ingest_id)
        .await
        .expect("run ingest");
    let ready = bench.wait_ready(&id).await;
    assert_eq!(ready["state"], "ready", "{ready}");
    assert_eq!(ready["files"], 2, "{ready}");
    assert_eq!(ready["ingest"]["state"], "done", "{ready}");
    assert_eq!(bench.read(&id, "a.txt").await.as_deref(), Some("alpha\n"));
    bench.finish().await;
}

/// Repeating a git create with the same Idempotency-Key replays the same workspace id and starts
/// no second ingest.
///
/// @verify=BD-10
#[tokio::test]
async fn idempotency_key_replays_the_accepted_create_without_a_second_ingest() {
    let bench = Bench::new().await;
    let pool = &bench.state.pool;
    let commit = bench.remote.seed_commit("base", &[("a.txt", "a\n")], &[]);
    bench.remote.set_ref("main", &commit);
    let body = json!({"name": "idem-async", "from": {"kind": "git", "repo": REPO, "ref": "main"}});
    let (status, first) = bench
        .post_headers(
            "/api/workspaces",
            &[("idempotency-key", "key-async-1")],
            body.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let (replay_status, replay) = bench
        .post_headers(
            "/api/workspaces",
            &[("idempotency-key", "key-async-1")],
            body,
        )
        .await;
    assert_eq!(replay_status, StatusCode::CREATED, "{replay}");
    assert_eq!(replay["id"], first["id"]);
    let id = first["id"].as_str().expect("workspace id").to_owned();
    assert_eq!(count_ingests(pool, &id).await, 1);
    bench.wait_ready(&id).await;
    bench.finish().await;
}

/// A failed git ingest marks the workspace failed with an error and refuses operations; delete
/// removes it; a stale-lease reclaim completes a later ingest.
///
/// @verify=BD-11
#[tokio::test]
async fn a_failed_ingest_marks_the_workspace_failed_and_a_stale_lease_can_be_reclaimed() {
    let bench = Bench::new().await;
    let pool = &bench.state.pool;
    let commit = bench.remote.seed_commit("base", &[("a.txt", "a\n")], &[]);
    bench.remote.set_ref("main", &commit);
    let source = create_source(&commit);
    bench.remote.set_download_down(true);
    let accepted = workspace_store::accept_git_create(pool, TENANT, None, &source, None)
        .await
        .expect("accept");
    let id = accepted.workspace_id;
    run_ingest(&bench.state, TENANT, &accepted.ingest_id)
        .await
        .expect("run ingest");
    let failed = bench.ok("/api/workspaces/status", json!({"id": id})).await;
    assert_eq!(failed["state"], "failed", "{failed}");
    assert!(failed["error_code"].as_str().is_some(), "{failed}");
    assert!(failed["error_message"].as_str().is_some(), "{failed}");
    assert_eq!(failed["ingest"]["state"], "failed", "{failed}");
    let (code, body) = bench
        .post("/api/workspaces/read", json!({"id": id, "path": "a.txt"}))
        .await;
    assert_eq!(code, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "workspace_not_ready", "{body}");
    let deleted = bench.ok("/api/workspaces/delete", json!({"id": id})).await;
    assert_eq!(deleted["deleted"], true, "{deleted}");
    let (code, _) = bench
        .post("/api/workspaces/status", json!({"id": id}))
        .await;
    assert_eq!(code, StatusCode::NOT_FOUND);

    bench.remote.set_download_down(false);
    let recovered = workspace_store::accept_git_create(pool, TENANT, None, &source, None)
        .await
        .expect("accept recovery");
    let rid = recovered.workspace_id;
    sqlx::query(
        "UPDATE workspace_ingests SET state = 'running', attempts = 1, \
         lease_until = now() - interval '1 minute' WHERE id = $1::uuid",
    )
    .bind(&recovered.ingest_id)
    .execute(pool)
    .await
    .expect("stale lease");
    let due = workspace_store::due_ingests(pool).await.expect("due");
    assert!(due.iter().any(|row| row.id == recovered.ingest_id));
    run_ingest(&bench.state, TENANT, &recovered.ingest_id)
        .await
        .expect("run recovery");
    let ready = bench.wait_ready(&rid).await;
    assert_eq!(ready["state"], "ready", "{ready}");
    assert_eq!(ready["files"], 1, "{ready}");
    assert_eq!(bench.read(&rid, "a.txt").await.as_deref(), Some("a\n"));
    bench.finish().await;
}

/// A git import on a ready workspace accepts with state creating, refuses operations while
/// creating, applies the new files and bumps the revision, and keeps the old tree intact when the
/// ingest fails.
///
/// @verify=BD-12
#[tokio::test]
async fn git_import_accepts_then_applies_new_files_and_keeps_the_old_tree_on_failure() {
    let bench = Bench::new().await;
    let pool = &bench.state.pool;
    let base = bench
        .remote
        .seed_commit("base", &[("a.txt", "one\n"), ("sub/b.txt", "bee\n")], &[]);
    bench.remote.set_ref("main", &base);
    let workspace = bench
        .ok("/api/workspaces", json!({"from": {"kind": "empty"}}))
        .await["id"]
        .as_str()
        .expect("workspace id")
        .to_owned();
    bench.write(&workspace, "keep.txt", "keep\n").await;
    let revision_before = bench.status(&workspace).await["revision"]
        .as_i64()
        .expect("revision");

    let imported = bench
        .ok(
            "/api/workspaces/import",
            json!({
                "id": workspace,
                "from": {"kind": "git", "repo": REPO, "ref": "main"},
                "prefix": "src",
                "replace": true
            }),
        )
        .await;
    assert_eq!(imported["state"], "creating", "{imported}");
    assert_eq!(imported["revision"], revision_before, "{imported}");
    let ready = bench.wait_ready(&workspace).await;
    assert_eq!(ready["revision"], revision_before + 1, "{ready}");
    assert_eq!(
        bench.read(&workspace, "src/a.txt").await.as_deref(),
        Some("one\n")
    );
    assert_eq!(
        bench.read(&workspace, "src/sub/b.txt").await.as_deref(),
        Some("bee\n")
    );
    assert_eq!(
        bench.read(&workspace, "keep.txt").await.as_deref(),
        Some("keep\n")
    );

    // Accept directly (no background task) to observe the creating state deterministically.
    let next =
        bench
            .remote
            .seed_commit("next", &[("a.txt", "two\n"), ("c.txt", "sea\n")], &[&base]);
    bench.remote.set_ref("main", &next);
    let source = workspace_store::IngestSource {
        repo: REPO.to_owned(),
        git_ref: "main".to_owned(),
        commit: next.clone(),
        read_only: false,
        prefix: "extra".to_owned(),
        include: Vec::new(),
        exclude: Vec::new(),
        replace: false,
        expected_revision: None,
    };
    let accepted = workspace_store::accept_git_import(pool, TENANT, &workspace, &source, None)
        .await
        .expect("accept import");
    let ingest_id = accepted.ingest_id;
    let revision = accepted.revision;
    let (code, body) = bench
        .post(
            "/api/workspaces/read",
            json!({"id": workspace, "path": "keep.txt"}),
        )
        .await;
    assert_eq!(code, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "workspace_not_ready", "{body}");
    run_ingest(&bench.state, TENANT, &ingest_id)
        .await
        .expect("run import");
    let ready = bench.wait_ready(&workspace).await;
    assert_eq!(ready["revision"], revision + 1, "{ready}");
    assert_eq!(
        bench.read(&workspace, "extra/c.txt").await.as_deref(),
        Some("sea\n")
    );
    assert_eq!(
        bench.read(&workspace, "extra/a.txt").await.as_deref(),
        Some("two\n")
    );
    assert_eq!(
        bench.read(&workspace, "keep.txt").await.as_deref(),
        Some("keep\n")
    );

    let broken = bench
        .remote
        .seed_commit("broken", &[("a.txt", "three\n")], &[&next]);
    bench.remote.set_ref("main", &broken);
    let revision_before_failure = bench.status(&workspace).await["revision"]
        .as_i64()
        .expect("revision");
    let failed_source = workspace_store::IngestSource {
        commit: broken.clone(),
        ..source
    };
    bench.remote.set_download_down(true);
    let failed_ingest =
        workspace_store::accept_git_import(pool, TENANT, &workspace, &failed_source, None)
            .await
            .expect("accept failed import")
            .ingest_id;
    run_ingest(&bench.state, TENANT, &failed_ingest)
        .await
        .expect("run failed import");
    let status: Value = bench
        .ok("/api/workspaces/status", json!({"id": workspace}))
        .await;
    assert_eq!(status["state"], "ready", "{status}");
    assert_eq!(status["revision"], revision_before_failure, "{status}");
    assert_eq!(status["ingest"]["state"], "failed", "{status}");
    assert!(
        status["ingest"]["error_code"].as_str().is_some(),
        "{status}"
    );
    assert_eq!(
        bench.read(&workspace, "extra/a.txt").await.as_deref(),
        Some("two\n")
    );
    assert_eq!(
        bench.read(&workspace, "keep.txt").await.as_deref(),
        Some("keep\n")
    );
    bench.finish().await;
}

/// A live lease is claimed by one worker only; a second claim returns None and cannot run.
#[tokio::test]
async fn a_live_lease_claim_is_single_worker() {
    let bench = Bench::new().await;
    let pool = &bench.state.pool;
    let commit = bench.remote.seed_commit("base", &[("a.txt", "a\n")], &[]);
    bench.remote.set_ref("main", &commit);
    let accepted =
        workspace_store::accept_git_create(pool, TENANT, None, &create_source(&commit), None)
            .await
            .expect("accept");
    let first = workspace_store::claim_ingest(pool, TENANT, &accepted.ingest_id)
        .await
        .expect("claim");
    assert!(first.is_some());
    let second = workspace_store::claim_ingest(pool, TENANT, &accepted.ingest_id)
        .await
        .expect("claim again");
    assert!(second.is_none(), "a live lease must not be claimed twice");
    run_ingest(&bench.state, TENANT, &accepted.ingest_id)
        .await
        .expect("run");
    let status = bench
        .ok(
            "/api/workspaces/status",
            json!({"id": accepted.workspace_id}),
        )
        .await;
    assert_eq!(status["state"], "creating", "{status}");
    assert_eq!(status["ingest"]["state"], "running", "{status}");
    bench.finish().await;
}

/// Blob GC keeps a blob referenced only by an active ingest's staging rows.
#[tokio::test]
async fn gc_keeps_a_blob_referenced_only_by_an_active_ingest() {
    let bench = Bench::new().await;
    let pool = &bench.state.pool;
    let commit = bench.remote.seed_commit("base", &[("a.txt", "a\n")], &[]);
    bench.remote.set_ref("main", &commit);
    let accepted =
        workspace_store::accept_git_create(pool, TENANT, None, &create_source(&commit), None)
            .await
            .expect("accept");
    let claimed = workspace_store::claim_ingest(pool, TENANT, &accepted.ingest_id)
        .await
        .expect("claim")
        .expect("claimed");
    let text = b"kept-only-by-ingest\n";
    let active = workspace_store::stage_files(
        pool,
        TENANT,
        &accepted.ingest_id,
        claimed.attempts,
        vec![workspace_store::IngestFile {
            path: "only.txt".to_owned(),
            data: text.to_vec(),
            executable: false,
            symlink: false,
        }],
    )
    .await
    .expect("stage");
    assert!(active);
    let sha = coding::workspace::sha256_hex(text);
    for _ in 0..20 {
        workspace_store::reap_expired(pool, 3600)
            .await
            .expect("reap");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let kept: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM workspace_blobs WHERE tenant_id = $1 AND sha256 = $2)",
    )
    .bind(TENANT)
    .bind(&sha)
    .fetch_one(pool)
    .await
    .expect("blob exists");
    assert!(kept, "an active ingest's blob must survive GC");
    bench.finish().await;
}

/// Status, list and delete stay allowed while a workspace is creating.
#[tokio::test]
async fn status_list_and_delete_stay_allowed_while_creating() {
    let bench = Bench::new().await;
    let pool = &bench.state.pool;
    let commit = bench.remote.seed_commit("base", &[("a.txt", "a\n")], &[]);
    bench.remote.set_ref("main", &commit);
    let accepted =
        workspace_store::accept_git_create(pool, TENANT, None, &create_source(&commit), None)
            .await
            .expect("accept");
    let status = bench
        .ok(
            "/api/workspaces/status",
            json!({"id": accepted.workspace_id}),
        )
        .await;
    assert_eq!(status["state"], "creating", "{status}");
    let list = bench.ok("/api/workspaces/list", json!({})).await;
    let ids: Vec<&str> = list["workspaces"]
        .as_array()
        .expect("workspaces")
        .iter()
        .map(|entry| entry["id"].as_str().expect("id"))
        .collect();
    assert!(ids.contains(&accepted.workspace_id.as_str()), "{list}");
    let deleted = bench
        .ok(
            "/api/workspaces/delete",
            json!({"id": accepted.workspace_id}),
        )
        .await;
    assert_eq!(deleted["deleted"], true, "{deleted}");
    let (code, _) = bench
        .post(
            "/api/workspaces/status",
            json!({"id": accepted.workspace_id}),
        )
        .await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    bench.finish().await;
}

/// The claim-attempt cap fails an ingest and the orphan sweeper fails a creating workspace whose
/// ingest row is gone.
#[tokio::test]
async fn ingest_attempt_cap_fails_and_orphan_sweeper_fails_creating_workspaces() {
    let bench = Bench::new().await;
    let pool = &bench.state.pool;
    let commit = bench.remote.seed_commit("base", &[("a.txt", "a\n")], &[]);
    bench.remote.set_ref("main", &commit);
    let capped =
        workspace_store::accept_git_create(pool, TENANT, None, &create_source(&commit), None)
            .await
            .expect("accept");
    sqlx::query("UPDATE workspace_ingests SET attempts = $2 WHERE id = $1::uuid")
        .bind(&capped.ingest_id)
        .bind(workspace_store::MAX_INGEST_ATTEMPTS)
        .execute(pool)
        .await
        .expect("set attempts");
    run_ingest(&bench.state, TENANT, &capped.ingest_id)
        .await
        .expect("run capped");
    let failed = bench
        .ok("/api/workspaces/status", json!({"id": capped.workspace_id}))
        .await;
    assert_eq!(failed["state"], "failed", "{failed}");
    assert_eq!(failed["error_code"], "workspace_ingest_failed", "{failed}");
    assert_eq!(failed["ingest"]["state"], "failed", "{failed}");

    let orphan =
        workspace_store::accept_git_create(pool, TENANT, None, &create_source(&commit), None)
            .await
            .expect("accept");
    sqlx::query("DELETE FROM workspace_ingests WHERE workspace_id = $1::uuid")
        .bind(&orphan.workspace_id)
        .execute(pool)
        .await
        .expect("delete ingest");
    let swept = workspace_store::fail_orphaned_creating_workspaces(pool)
        .await
        .expect("sweep");
    assert!(swept >= 1);
    let status = bench
        .ok("/api/workspaces/status", json!({"id": orphan.workspace_id}))
        .await;
    assert_eq!(status["state"], "failed", "{status}");
    assert_eq!(status["error_code"], "workspace_ingest_lost", "{status}");
    bench.finish().await;
}

/// The store's snapshot and apply primitives refuse a creating workspace; a job cannot name one.
#[tokio::test]
async fn store_primitives_and_job_sources_refuse_a_creating_workspace() {
    let bench = Bench::new().await;
    let pool = &bench.state.pool;
    let commit = bench.remote.seed_commit("base", &[("a.txt", "a\n")], &[]);
    bench.remote.set_ref("main", &commit);
    let accepted =
        workspace_store::accept_git_create(pool, TENANT, None, &create_source(&commit), None)
            .await
            .expect("accept");
    let Err(snapshot) =
        workspace_store::SnapshotStream::open(pool, TENANT, &accepted.workspace_id).await
    else {
        panic!("creating snapshot");
    };
    assert_eq!(snapshot.code(), "workspace_not_ready");
    let apply = workspace_store::apply(pool, TENANT, &accepted.workspace_id, None, &[])
        .await
        .expect_err("creating apply");
    assert_eq!(apply.code(), "workspace_not_ready");
    let (code, body) = bench
        .post(
            "/api/jobs",
            json!({
                "kind": "check",
                "input": {"source": {"kind": "workspace", "id": accepted.workspace_id}}
            }),
        )
        .await;
    assert_eq!(code, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "workspace_not_ready", "{body}");
    assert_eq!(body["error"]["retryable"], true, "{body}");
    let (scan_code, scan_body) = bench
        .post(
            "/api/security/scan",
            json!({"workspace_id": accepted.workspace_id}),
        )
        .await;
    assert_eq!(scan_code, StatusCode::CONFLICT, "{scan_body}");
    assert_eq!(
        scan_body["error"]["code"], "workspace_not_ready",
        "{scan_body}"
    );
    let transfer = coding::workspace_transfer::Transfer::new(None, None);
    let Err(transfer_error) = transfer
        .open(pool, TENANT, &accepted.workspace_id, None)
        .await
    else {
        panic!("creating transfer");
    };
    assert_eq!(transfer_error.code(), "workspace_not_ready");
    let package_input = JobInput {
        source: Some(Source::Workspace {
            id: accepted.workspace_id.clone(),
            revision: None,
        }),
        ..JobInput::default()
    };
    let package_error = coding::routes::packages::engine::runtime::submit_job(
        &bench.state,
        TENANT,
        JobKind::Check,
        &package_input,
        60,
    )
    .await
    .expect_err("packages runtime refuses a creating workspace");
    assert_eq!(package_error.code(), "workspace_not_ready");
    bench.finish().await;
}

/// An import's skipped entries carry its prefix and include/exclude filters.
#[tokio::test]
async fn import_skipped_entries_carry_prefix_and_filter() {
    let bench = Bench::new().await;
    let commit = bench.remote.seed_entries(
        "base",
        &[
            ("escape", "120000", b"../outside"),
            ("ok.txt", "100644", b"ok\n"),
        ],
        &[],
    );
    bench.remote.set_ref("main", &commit);
    let workspace = bench
        .ok("/api/workspaces", json!({"from": {"kind": "empty"}}))
        .await["id"]
        .as_str()
        .expect("workspace id")
        .to_owned();
    let imported = bench
        .ok(
            "/api/workspaces/import",
            json!({
                "id": workspace,
                "from": {"kind": "git", "repo": REPO, "ref": "main"},
                "prefix": "src",
                "include": ["escape"]
            }),
        )
        .await;
    assert_eq!(imported["state"], "creating", "{imported}");
    let ready = bench.wait_ready(&workspace).await;
    assert_eq!(ready["files"], 0, "{ready}");
    let skipped = ready["ingest"]["skipped"]
        .as_array()
        .expect("ingest skipped");
    assert_eq!(skipped.len(), 1, "{ready}");
    assert_eq!(skipped[0]["path"], "src/escape", "{ready}");
    assert_eq!(skipped[0]["reason"], "unsafe_symlink", "{ready}");
    bench.finish().await;
}
