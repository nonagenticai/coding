//! Audit follow-ups to #324: workspace readiness is enforced on every synchronous boundary,
//! the idempotency crash window reuses the accepted workspace/ingest, and the orphan sweeper
//! restores a creating import instead of failing it.
//!
//! `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip. Each test gets its own
//! schema in the shared Postgres 19.

#![allow(clippy::too_many_lines)] // reason: end-to-end HTTP journeys over the audit follow-ups.

use axum::http::StatusCode;
use serde_json::json;

use coding::dev_container::runtime::sync as sync_dev_container;
use coding::domain::JobKind;
use coding::routes::dev_containers::SyncDevContainerRequest;
use coding::store::{JobClaim, LeaseOwner};
use coding::workspace::{Tree, TreeFile};
use coding::workspace_store;

#[path = "support/git_bench.rs"]
mod git_bench;
mod support;

use git_bench::{Bench, REPO, TENANT};
use support::{StubInner, sandbox_for, stub};

fn ingest_source(commit: &str) -> workspace_store::IngestSource {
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

async fn creating_workspace(bench: &Bench, files: &[(&str, &str)]) -> String {
    let commit = bench.remote.seed_commit("base", files, &[]);
    bench.remote.set_ref("main", &commit);
    workspace_store::accept_git_create(
        &bench.state.pool,
        TENANT,
        Some("creating"),
        &ingest_source(&commit),
        None,
    )
    .await
    .expect("accept git create")
    .workspace_id
}

/// @verify=AF-1
/// A synchronous upload import and a restore both refuse a creating workspace inside their
/// transaction, leaving the tree and revision unchanged.
#[tokio::test]
async fn sync_upload_import_and_restore_refuse_a_creating_workspace() {
    let bench = Bench::new().await;
    let pool = &bench.state.pool;
    let workspace = bench
        .ok("/api/workspaces", json!({"from": {"kind": "empty"}}))
        .await["id"]
        .as_str()
        .expect("workspace id")
        .to_owned();
    bench.write(&workspace, "keep.txt", "old\n").await;
    let before = bench
        .ok("/api/workspaces/status", json!({"id": workspace}))
        .await;
    let revision_before = before["revision"].as_i64().expect("revision");

    let commit = bench.remote.seed_commit("base", &[("a.txt", "a\n")], &[]);
    bench.remote.set_ref("main", &commit);
    workspace_store::accept_git_import(pool, TENANT, &workspace, &ingest_source(&commit), None)
        .await
        .expect("accept creating import");

    let Err(restore_error) =
        workspace_store::restore(pool, TENANT, &workspace, None, None, None).await
    else {
        panic!("restore on a creating workspace unexpectedly succeeded");
    };
    assert_eq!(restore_error.code(), "workspace_not_ready");

    let mut tree = Tree::new();
    tree.insert(
        "new.txt".to_owned(),
        TreeFile::regular(b"new\n".to_vec(), false),
    );
    let Err(import_error) =
        workspace_store::import_with_root(pool, TENANT, &workspace, None, &tree, false, None, None)
            .await
    else {
        panic!("upload import on a creating workspace unexpectedly succeeded");
    };
    assert_eq!(import_error.code(), "workspace_not_ready");

    let (sender, receiver) = tokio::sync::mpsc::channel(2);
    sender
        .send(Ok(workspace_store::StreamItem::File {
            path: "stream.txt".to_owned(),
            data: b"stream\n".to_vec(),
            executable: false,
            symlink: false,
        }))
        .await
        .expect("send file");
    sender
        .send(Ok(workspace_store::StreamItem::Finished {
            skipped: Vec::new(),
            entries: vec!["stream.txt".to_owned()],
        }))
        .await
        .expect("send finish");
    drop(sender);
    let Err(stream_error) = workspace_store::import_from_stream(
        pool, TENANT, &workspace, None, false, None, None, receiver,
    )
    .await
    else {
        panic!("streaming upload import on a creating workspace unexpectedly succeeded");
    };
    assert_eq!(stream_error.code(), "workspace_not_ready");

    let after = bench
        .ok("/api/workspaces/status", json!({"id": workspace}))
        .await;
    assert_eq!(after["state"], "creating", "{after}");
    assert_eq!(after["revision"], revision_before, "{after}");
    assert_eq!(after["files"], 1, "{after}");
    assert_eq!(
        bench.read(&workspace, "keep.txt").await.as_deref(),
        Some("old\n")
    );
    assert_eq!(bench.read(&workspace, "new.txt").await, None);
    assert_eq!(bench.read(&workspace, "stream.txt").await, None);
    bench.finish().await;
}

/// @verify=AF-2
/// Testing execution job creation refuses creating and failed workspaces with
/// `workspace_not_ready` and stores no job.
#[tokio::test]
async fn testing_execution_jobs_refuse_a_creating_workspace_without_storing_a_job() {
    let bench = Bench::new().await;
    let pool = &bench.state.pool;
    let workspace = creating_workspace(&bench, &[("a.txt", "a\n")]).await;

    for path in [
        "/api/testing/tests/run",
        "/api/testing/coverage/run",
        "/api/testing/tests/list",
    ] {
        let (status, body) = bench
            .post(
                path,
                json!({
                    "kind": "test",
                    "input": {"source": {"kind": "workspace", "id": workspace}}
                }),
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}: {body}");
        assert_eq!(
            body["error"]["code"], "workspace_not_ready",
            "{path}: {body}"
        );
        assert_eq!(body["error"]["retryable"], true, "{path}: {body}");
    }
    let (batch_status, batch_body) = bench
        .post(
            "/api/testing/tests/batch",
            json!({
                "source": {"kind": "workspace", "id": workspace},
                "filters": ["unit"]
            }),
        )
        .await;
    assert_eq!(batch_status, StatusCode::CONFLICT, "{batch_body}");
    assert_eq!(
        batch_body["error"]["code"], "workspace_not_ready",
        "{batch_body}"
    );

    // A failed workspace is refused the same way.
    sqlx::query(
        "UPDATE workspaces SET state = 'failed', error_code = 'workspace_ingest_lost', \
         error_message = 'lost' WHERE id = $1::uuid",
    )
    .bind(&workspace)
    .execute(pool)
    .await
    .expect("mark workspace failed");
    let (failed_status, failed_body) = bench
        .post(
            "/api/testing/tests/run",
            json!({
                "kind": "test",
                "input": {"source": {"kind": "workspace", "id": workspace}}
            }),
        )
        .await;
    assert_eq!(failed_status, StatusCode::CONFLICT, "{failed_body}");
    assert_eq!(
        failed_body["error"]["code"], "workspace_not_ready",
        "{failed_body}"
    );

    // Suite execution also refuses to store a job for any step naming the workspace.
    let suite = bench
        .ok(
            "/api/testing/suites/create",
            json!({"name": "refuses-creating", "workspace_id": workspace}),
        )
        .await;
    let suite_id = suite["id"].as_str().expect("suite id").to_owned();
    bench
        .ok(
            "/api/testing/suites/steps/add",
            json!({"suite_id": suite_id.clone(), "id": "step-1", "kind": "test"}),
        )
        .await;
    let (run_status, run) = bench
        .post("/api/testing/suites/execute", json!({"id": suite_id}))
        .await;
    assert_eq!(run_status, StatusCode::ACCEPTED, "{run}");
    let step = &run["steps"][0];
    assert_eq!(step["status"], "failed", "{run}");
    assert!(
        step["error"]
            .as_str()
            .is_some_and(|error| !error.is_empty()),
        "{run}"
    );

    let jobs: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs WHERE tenant_id = $1")
        .bind(TENANT)
        .fetch_one(pool)
        .await
        .expect("count jobs");
    assert_eq!(jobs, 0, "no execution job row may be stored");
    bench.finish().await;
}

/// @verify=AF-3
/// Pinned-revision readers (annotations bundle, analyze base snapshot) and dev-container sync
/// answer `workspace_not_ready` for a creating workspace.
#[tokio::test]
async fn pinned_revision_readers_and_dev_container_sync_refuse_a_creating_workspace() {
    let bench = Bench::new().await;
    let pool = &bench.state.pool;
    let commit = bench.remote.seed_commit("base", &[("a.txt", "a\n")], &[]);
    bench.remote.set_ref("main", &commit);
    let accepted =
        workspace_store::accept_git_create(pool, TENANT, None, &ingest_source(&commit), None)
            .await
            .expect("accept git create");
    let workspace = accepted.workspace_id;

    // Annotations bundle pinned-revision read.
    let (status, body) = bench
        .post(
            "/api/evidence/bug_hunt",
            json!({"workspace_id": workspace, "revision": 1}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "workspace_not_ready", "{body}");

    // Analyze base snapshot for a pinned base_revision.
    let stub = stub(StubInner {
        pod: Some(json!({"status": {"phase": "Succeeded"}})),
        log: "{\"coding_result\":{\"status\":\"succeeded\"}}\n".to_owned(),
        ..Default::default()
    });
    let sandbox = sandbox_for(&stub).await;
    let claim = JobClaim {
        id: "00000000-0000-4000-8000-000000000251".to_owned(),
        tenant_id: TENANT.to_owned(),
        kind: JobKind::Analyze,
        workspace_id: Some(workspace.clone()),
        input: json!({
            "source": {"kind": "workspace", "id": workspace},
            "analyze": {
                "families": ["structure"],
                "changed": {"base_revision": "1"}
            }
        }),
        timeout_seconds: 60,
        attempts: 1,
        shutdowns: 0,
        tier: coding::job_tier::JobTier::Heavy,
        escalated: false,
        lease_owner: LeaseOwner::new("test-worker/unit"),
    };
    let error = coding::worker::execute_sandbox(
        &sandbox,
        pool,
        Some("http://coding.example.test:8687"),
        None,
        claim,
    )
    .await
    .expect_err("analyze base snapshot refuses a creating workspace");
    assert_eq!(error.code, "workspace_not_ready", "{error:?}");
    assert!(error.retryable, "{error:?}");
    assert!(
        stub.inner.lock().expect("stub lock").created.is_empty(),
        "no Pod is created for a creating workspace"
    );

    // Dev-container sync refuses before touching the cluster.
    let dev_id: String = sqlx::query_scalar(
        r"
        INSERT INTO workspace_dev_envs
            (tenant_id, workspace_id, revision, spec, provenance, image, image_digest,
             state, pod_name, pod_namespace, expires_at)
        VALUES ($1, $2::uuid, 1, '{}'::jsonb, 'caller', 'img', 'sha256:abc', 'running',
                'pod-sync', 'ns', now() + interval '1 hour')
        RETURNING id::text
        ",
    )
    .bind(TENANT)
    .bind(&workspace)
    .fetch_one(pool)
    .await
    .expect("insert dev environment row");
    let sync_error = sync_dev_container(
        &bench.state,
        TENANT,
        &SyncDevContainerRequest {
            id: Some(dev_id),
            workspace_id: None,
            expected_revision: None,
            apply: false,
        },
    )
    .await
    .expect_err("dev-container sync refuses a creating workspace");
    assert_eq!(sync_error.code(), "workspace_not_ready");
    bench.finish().await;
}

/// @verify=AF-4
/// A retry after an idempotency crash returns the same workspace and ingest and creates no
/// second workspace or ingest; a keyed git import replays even while the workspace is creating.
#[tokio::test]
async fn retry_after_an_idempotency_crash_reuses_the_accepted_workspace_and_ingest() {
    let bench = Bench::new().await;
    let pool = &bench.state.pool;
    let commit = bench.remote.seed_commit("base", &[("a.txt", "a\n")], &[]);
    bench.remote.set_ref("main", &commit);
    let body = json!({
        "name": "idem-crash",
        "from": {"kind": "git", "repo": REPO, "ref": "main"}
    });
    let (status, first) = bench
        .post_headers(
            "/api/workspaces",
            &[("idempotency-key", "crash-key-1")],
            body.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let first_id = first["id"].as_str().expect("workspace id").to_owned();

    // Simulate a crash between acceptance and storing the idempotent response.
    sqlx::query("DELETE FROM workspace_idempotency WHERE tenant_id = $1 AND key = $2")
        .bind(TENANT)
        .bind("crash-key-1")
        .execute(pool)
        .await
        .expect("drop stored idempotent response");

    let (replay_status, replay) = bench
        .post_headers(
            "/api/workspaces",
            &[("idempotency-key", "crash-key-1")],
            body,
        )
        .await;
    assert_eq!(replay_status, StatusCode::CREATED, "{replay}");
    assert_eq!(replay["id"], first_id, "{replay}");
    let workspaces: i64 =
        sqlx::query_scalar("SELECT count(*) FROM workspaces WHERE tenant_id = $1")
            .bind(TENANT)
            .fetch_one(pool)
            .await
            .expect("count workspaces");
    assert_eq!(workspaces, 1, "no second workspace may be created");
    let ingests: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workspace_ingests \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(TENANT)
    .bind(&first_id)
    .fetch_one(pool)
    .await
    .expect("count ingests");
    assert_eq!(ingests, 1, "no second ingest may be created");
    bench.wait_ready(&first_id).await;

    // A keyed git import replayed after acceptance returns the same ingest even while the
    // workspace is already creating.
    let workspace = bench
        .ok("/api/workspaces", json!({"from": {"kind": "empty"}}))
        .await["id"]
        .as_str()
        .expect("workspace id")
        .to_owned();
    let source = ingest_source(&commit);
    let accepted = workspace_store::accept_git_import(
        pool,
        TENANT,
        &workspace,
        &source,
        Some("import-crash-key"),
    )
    .await
    .expect("accept keyed import");
    assert!(accepted.created);
    let replayed = workspace_store::accept_git_import(
        pool,
        TENANT,
        &workspace,
        &source,
        Some("import-crash-key"),
    )
    .await
    .expect("replay keyed import");
    assert!(!replayed.created);
    assert_eq!(replayed.ingest_id, accepted.ingest_id);
    assert_eq!(replayed.revision, accepted.revision);
    let keyed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workspace_ingests WHERE tenant_id = $1 AND idempotency_key = $2",
    )
    .bind(TENANT)
    .bind("import-crash-key")
    .fetch_one(pool)
    .await
    .expect("count keyed ingests");
    assert_eq!(keyed, 1, "no second import ingest may be created");

    // The HTTP import route plumbs the request Idempotency-Key into the accept: dropping the
    // stored response (the crash window) and retrying with the same key returns the same
    // workspace and keeps a single ingest.
    let workspace_http = bench
        .ok("/api/workspaces", json!({"from": {"kind": "empty"}}))
        .await["id"]
        .as_str()
        .expect("workspace id")
        .to_owned();
    let import_body = json!({
        "id": workspace_http,
        "from": {"kind": "git", "repo": REPO, "ref": "main"}
    });
    let (import_status, import_first) = bench
        .post_headers(
            "/api/workspaces/import",
            &[("idempotency-key", "import-http-key")],
            import_body.clone(),
        )
        .await;
    assert_eq!(import_status, StatusCode::OK, "{import_first}");
    assert_eq!(import_first["id"], workspace_http, "{import_first}");
    assert_eq!(import_first["state"], "creating", "{import_first}");
    sqlx::query("DELETE FROM workspace_idempotency WHERE tenant_id = $1 AND key = $2")
        .bind(TENANT)
        .bind("import-http-key")
        .execute(pool)
        .await
        .expect("drop stored import response");
    let (import_replay_status, import_replay) = bench
        .post_headers(
            "/api/workspaces/import",
            &[("idempotency-key", "import-http-key")],
            import_body,
        )
        .await;
    assert_eq!(import_replay_status, StatusCode::OK, "{import_replay}");
    assert_eq!(import_replay["id"], workspace_http, "{import_replay}");
    let http_keyed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workspace_ingests \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND idempotency_key = $3",
    )
    .bind(TENANT)
    .bind(&workspace_http)
    .bind("import-http-key")
    .fetch_one(pool)
    .await
    .expect("count http keyed ingests");
    assert_eq!(
        http_keyed, 1,
        "no second import ingest may be created through the HTTP route"
    );
    bench.wait_ready(&workspace_http).await;
    bench.finish().await;
}

/// @verify=AF-5
/// The orphan sweeper restores a creating import (old tree intact) to ready and marks a
/// creating create without an ingest row failed.
#[tokio::test]
async fn orphan_sweeper_restores_a_creating_import_and_fails_a_creating_create() {
    let bench = Bench::new().await;
    let pool = &bench.state.pool;
    let commit = bench.remote.seed_commit("base", &[("a.txt", "a\n")], &[]);
    bench.remote.set_ref("main", &commit);

    // Creating import whose ingest row is gone: the old tree is intact, so it is ready again.
    let workspace = bench
        .ok("/api/workspaces", json!({"from": {"kind": "empty"}}))
        .await["id"]
        .as_str()
        .expect("workspace id")
        .to_owned();
    bench.write(&workspace, "old.txt", "old\n").await;
    let revision_before = bench
        .ok("/api/workspaces/status", json!({"id": workspace}))
        .await["revision"]
        .as_i64()
        .expect("revision");
    workspace_store::accept_git_import(pool, TENANT, &workspace, &ingest_source(&commit), None)
        .await
        .expect("accept import");
    sqlx::query("DELETE FROM workspace_ingests WHERE workspace_id = $1::uuid")
        .bind(&workspace)
        .execute(pool)
        .await
        .expect("delete import ingest row");
    let swept = workspace_store::fail_orphaned_creating_workspaces(pool)
        .await
        .expect("sweep import");
    assert!(swept >= 1);
    let status = bench
        .ok("/api/workspaces/status", json!({"id": workspace}))
        .await;
    assert_eq!(status["state"], "ready", "{status}");
    assert!(status.get("error_code").is_none(), "{status}");
    assert!(status.get("error_message").is_none(), "{status}");
    assert_eq!(status["revision"], revision_before, "{status}");
    assert_eq!(
        bench.read(&workspace, "old.txt").await.as_deref(),
        Some("old\n")
    );
    assert_eq!(bench.read(&workspace, "a.txt").await, None);

    // Creating create without an ingest row is marked failed.
    let orphan =
        workspace_store::accept_git_create(pool, TENANT, None, &ingest_source(&commit), None)
            .await
            .expect("accept create");
    sqlx::query("DELETE FROM workspace_ingests WHERE workspace_id = $1::uuid")
        .bind(&orphan.workspace_id)
        .execute(pool)
        .await
        .expect("delete ingest row");
    let swept = workspace_store::fail_orphaned_creating_workspaces(pool)
        .await
        .expect("sweep create");
    assert!(swept >= 1);
    let status = bench
        .ok("/api/workspaces/status", json!({"id": orphan.workspace_id}))
        .await;
    assert_eq!(status["state"], "failed", "{status}");
    assert_eq!(status["error_code"], "workspace_ingest_lost", "{status}");
    assert!(status["error_message"].as_str().is_some(), "{status}");
    bench.finish().await;
}
