//! Workspace-backed jobs: the worker snapshots a workspace into the upload transport, runs the
//! Pod, and reports the revision; `evaluate` trials edits without mutating the workspace.
//!
//! `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip. Each test gets its own
//! schema in the shared database, and a stub Kubernetes API stands in for the cluster.

use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use coding::db;
use coding::domain::JobKind;
use coding::error::AppError;
use coding::store;
use coding::worker::{self, WorkerSettings};
use coding::workspace::{EditOp, Tree, TreeFile};
use coding::workspace_store::{self, NewWorkspaceBase};

mod support;

use support::{StubInner, sandbox_for, stub};

const TENANT: &str = "workspace-jobs-test";

type WorkerHandle = JoinHandle<Result<(), AppError>>;

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL").expect(
            "TEST_DATABASE_URL must point at a real Postgres 19: workspace job tests never skip",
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
        let schema = format!("wsjobs_{}_{nanos}_{seq}", std::process::id());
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

fn fast_settings() -> WorkerSettings {
    WorkerSettings {
        lease_seconds: 60,
        heartbeat_interval: Duration::from_secs(15),
        poll_interval: Duration::from_millis(10),
        reap_interval: Duration::from_secs(30),
        pod_deadline_seconds: 900,
        concurrency: 1,
    }
}

async fn enqueue(pool: &PgPool, kind: JobKind, input: Value) -> String {
    store::create_job(pool, TENANT, kind, None, &input, None, 60, "test-hash")
        .await
        .expect("enqueue job")
        .id
}

async fn wait_terminal(pool: &PgPool, id: &str, timeout: Duration) -> (String, Option<Value>) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let row: (String, Option<Value>) =
            sqlx::query_as("SELECT status, result FROM jobs WHERE id = $1::uuid")
                .bind(id)
                .fetch_one(pool)
                .await
                .expect("read job");
        if matches!(
            row.0.as_str(),
            "succeeded" | "failed" | "cancelled" | "unsupported" | "timed_out"
        ) {
            return row;
        }
        assert!(tokio::time::Instant::now() < deadline, "job never finished");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn spawn_worker(
    pool: &PgPool,
    executor: Box<worker::JobExecutor>,
) -> (WorkerHandle, oneshot::Sender<()>) {
    let (stop, stopped) = oneshot::channel::<()>();
    let handle = tokio::spawn(worker::run_with(
        pool.clone(),
        "w-workspace".to_owned(),
        async move {
            let _ = stopped.await;
        },
        fast_settings(),
        executor,
    ));
    (handle, stop)
}

fn tree(files: &[(&str, &str)]) -> Tree {
    files
        .iter()
        .map(|(path, text)| {
            (
                (*path).to_owned(),
                TreeFile {
                    data: text.as_bytes().to_vec(),
                    executable: false,
                    symlink: false,
                },
            )
        })
        .collect()
}

fn succeeded_stub() -> support::Stub {
    stub(StubInner {
        pod: Some(json!({
            "metadata": { "name": "coding-run-test" },
            "status": {
                "phase": "Succeeded",
                "containerStatuses": [{ "state": { "terminated": { "exitCode": 0 } } }]
            }
        })),
        log: "{\"coding_result\": {\"status\": \"succeeded\", \"summary\": \"ok\"}}\n".to_owned(),
        ..Default::default()
    })
}

/// The `CODING_JOB_SPEC` JSON of the first Pod the stub saw.
fn first_pod_spec(stub: &support::Stub) -> Value {
    let created = {
        let inner = stub.inner.lock().expect("stub lock");
        inner.created.first().cloned().expect("a Pod was created")
    };
    let env = created["spec"]["containers"][0]["env"]
        .as_array()
        .expect("env array");
    let raw = env
        .iter()
        .find(|entry| entry["name"] == "CODING_JOB_SPEC")
        .and_then(|entry| entry["value"].as_str())
        .expect("CODING_JOB_SPEC");
    serde_json::from_str(raw).expect("spec JSON")
}

#[tokio::test]
async fn a_workspace_source_is_snapshotted_into_the_upload_transport() {
    let db = TestDb::new().await;
    let ws_tree = tree(&[
        ("Cargo.toml", "[package]\nname = \"x\"\n"),
        ("src/lib.rs", "pub fn f() {}\n"),
    ]);
    let base = workspace_store::NewWorkspaceBase {
        kind: "empty",
        repo: None,
        git_ref: None,
        commit: None,
    };
    let workspace = workspace_store::create(&db.pool, TENANT, None, base, &ws_tree)
        .await
        .expect("create workspace");
    // Advance the revision to prove the worker reports the revision it snapshotted.
    let (_, _) = workspace_store::apply(
        &db.pool,
        TENANT,
        &workspace.id,
        Some(1),
        &[EditOp::Write {
            path: "src/lib.rs".to_owned(),
            text: Some("pub fn f() -> i32 { 7 }\n".to_owned()),
            base64: None,
            encoding: None,
            executable: None,
        }],
    )
    .await
    .expect("apply");

    let stub = succeeded_stub();
    let sandbox = sandbox_for(&stub).await;
    let executor = worker::sandbox_executor(
        sandbox,
        db.pool.clone(),
        Some("http://api.test".to_owned()),
        None,
    );
    let id = enqueue(
        &db.pool,
        JobKind::Check,
        json!({"source": {"kind": "workspace", "id": workspace.id}}),
    )
    .await;
    let (handle, stop) = spawn_worker(&db.pool, executor);
    let (status, result) = wait_terminal(&db.pool, &id, Duration::from_secs(15)).await;
    let _ = stop.send(());
    handle.await.expect("worker").expect("loop");

    assert_eq!(status, "succeeded", "{result:?}");
    let result = result.expect("result");
    assert_eq!(result["workspaces"][0]["id"], workspace.id);
    assert_eq!(result["workspaces"][0]["revision"], 2);

    let spec = first_pod_spec(&stub);
    assert_eq!(spec["kind"], "check");
    assert_eq!(spec["input"]["source"]["kind"], "upload", "{spec}");
    let source_id = spec["input"]["source"]["id"].as_str().expect("source id");
    assert_eq!(
        spec["input"]["source"]["token"].as_str().map(str::len),
        Some(64)
    );
    let blob = store::source_blob(
        &db.pool,
        source_id,
        spec["input"]["source"]["token"].as_str().unwrap(),
    )
    .await
    .expect("read stored snapshot")
    .expect("snapshot exists");
    let entries = coding::source_archive::read_entries(&blob).expect("valid snapshot");
    let paths: Vec<&str> = entries.iter().map(|entry| entry.path.as_str()).collect();
    assert_eq!(paths, vec!["Cargo.toml", "src/lib.rs"]);
    let lib = entries
        .iter()
        .find(|entry| entry.path == "src/lib.rs")
        .expect("lib.rs");
    assert_eq!(lib.data, b"pub fn f() -> i32 { 7 }\n");

    db.finish().await;
}

#[tokio::test]
async fn evaluate_trials_edits_without_mutating_the_workspace() {
    let db = TestDb::new().await;
    let ws_tree = tree(&[
        ("Cargo.toml", "[package]\nname = \"x\"\n"),
        ("src/lib.rs", "pub fn f() -> i32 { 1 }\n"),
    ]);
    let base = NewWorkspaceBase {
        kind: "empty",
        repo: None,
        git_ref: None,
        commit: None,
    };
    let workspace = workspace_store::create(&db.pool, TENANT, None, base, &ws_tree)
        .await
        .expect("create workspace");

    let stub = succeeded_stub();
    let sandbox = sandbox_for(&stub).await;
    let executor = worker::sandbox_executor(
        sandbox,
        db.pool.clone(),
        Some("http://api.test".to_owned()),
        None,
    );
    let id = enqueue(
        &db.pool,
        JobKind::Evaluate,
        json!({
            "source": {"kind": "workspace", "id": workspace.id},
            "evaluate": {
                "expected_revision": 1,
                "profile": "rust",
                "changes": [{
                    "op": "edit",
                    "path": "src/lib.rs",
                    "old_text": "1",
                    "new_text": "2"
                }]
            }
        }),
    )
    .await;
    let (handle, stop) = spawn_worker(&db.pool, executor);
    let (status, result) = wait_terminal(&db.pool, &id, Duration::from_secs(15)).await;
    let _ = stop.send(());
    handle.await.expect("worker").expect("loop");

    assert_eq!(status, "succeeded", "{result:?}");
    let result = result.expect("result");
    assert_eq!(result["workspaces"][0]["revision"], 1);
    assert_eq!(result["diff"]["files_changed"], 1);
    assert_eq!(result["diff"]["modified"][0], "src/lib.rs");
    assert!(
        result["diff"]["diff"]
            .as_str()
            .unwrap()
            .contains("+pub fn f() -> i32 { 2 }")
    );
    assert_eq!(result["changes"][0]["op"], "edit");

    // The Pod received an ordinary check spec: no evaluate object, no workspace source.
    let spec = first_pod_spec(&stub);
    assert_eq!(spec["kind"], "check");
    assert!(spec["input"].get("evaluate").is_none(), "{spec}");
    assert_eq!(spec["input"]["source"]["kind"], "upload");
    assert!(spec["input"].get("profile").is_none(), "{spec}");

    // The workspace itself is untouched.
    let (meta, current) = workspace_store::load_snapshot(&db.pool, TENANT, &workspace.id)
        .await
        .expect("snapshot");
    assert_eq!(meta.revision, 1);
    assert_eq!(current["src/lib.rs"].data, b"pub fn f() -> i32 { 1 }\n");

    // A stale expected_revision fails the job without a diff.
    let stale_id = enqueue(
        &db.pool,
        JobKind::Evaluate,
        json!({
            "source": {"kind": "workspace", "id": workspace.id},
            "evaluate": {"expected_revision": 9, "changes": []}
        }),
    )
    .await;
    let (handle2, stop2) = spawn_worker(&db.pool, {
        let stub2 = succeeded_stub();
        let sandbox = sandbox_for(&stub2).await;
        worker::sandbox_executor(
            sandbox,
            db.pool.clone(),
            Some("http://api.test".to_owned()),
            None,
        )
    });
    let (status, result) = wait_terminal(&db.pool, &stale_id, Duration::from_secs(15)).await;
    let _ = stop2.send(());
    handle2.await.expect("worker").expect("loop");
    assert_eq!(status, "failed", "{result:?}");
    let error: (Option<Value>,) = sqlx::query_as("SELECT error FROM jobs WHERE id = $1::uuid")
        .bind(&stale_id)
        .fetch_one(&db.pool)
        .await
        .expect("read error");
    assert_eq!(error.0.unwrap()["code"], "revision_conflict");

    db.finish().await;
}

#[test]
fn git_blob_sha_matches_git_for_an_empty_and_a_known_file() {
    // sha1("blob 0\0") = e69de29bb2d1d6434b8b29ae775ad8c2e48c5391 (git's empty blob).
    // These values are the same helper deliver.rs uses; keeping the formula pinned here stops a
    // dependency bump from silently changing which files look "unchanged".
    assert_eq!(
        coding::deliver::git_blob_sha1(b""),
        "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
    );
    assert_eq!(
        coding::deliver::git_blob_sha1(b"hello\n"),
        "ce013625030ba8dba906f756967f9e9ca394464a"
    );
}

#[tokio::test]
async fn evaluate_multi_slice_runs_the_selected_kind_without_mutating() {
    let db = TestDb::new().await;
    let ws_tree = tree(&[
        ("Cargo.toml", "[package]\nname = \"x\"\n"),
        ("src/lib.rs", "pub fn f() -> i32 { 1 }\n"),
        (
            "sources/billing/pyproject.toml",
            "[project]\nname = \"billing\"\n",
        ),
        (
            "sources/billing/app.py",
            "def test_ok():\n    assert True\n",
        ),
    ]);
    let base = NewWorkspaceBase {
        kind: "empty",
        repo: None,
        git_ref: None,
        commit: None,
    };
    let workspace = workspace_store::create(&db.pool, TENANT, None, base, &ws_tree)
        .await
        .expect("create workspace");
    let stub = succeeded_stub();
    let sandbox = sandbox_for(&stub).await;
    let executor = worker::sandbox_executor(
        sandbox,
        db.pool.clone(),
        Some("http://api.test".to_owned()),
        None,
    );
    let id = enqueue(
        &db.pool,
        JobKind::Evaluate,
        json!({
            "sources": [
                {"name": "target", "profile": "rust", "source": {"kind": "workspace", "id": workspace.id}},
                {"name": "billing", "profile": "python", "root": "sources/billing", "source": {"kind": "workspace", "id": workspace.id}}
            ],
            "evaluate": {
                "target": "target",
                "kind": "test",
                "expected_revision": 1,
                "changes": [{
                    "op": "edit",
                    "path": "src/lib.rs",
                    "old_text": "1",
                    "new_text": "2"
                }]
            }
        }),
    )
    .await;
    let (handle, stop) = spawn_worker(&db.pool, executor);
    let (status, result) = wait_terminal(&db.pool, &id, Duration::from_secs(15)).await;
    let _ = stop.send(());
    handle.await.expect("worker").expect("loop");
    assert_eq!(status, "succeeded", "{result:?}");
    let result = result.expect("result");
    assert_eq!(result["diff"]["files_changed"], 1);
    assert_eq!(result["workspaces"].as_array().unwrap().len(), 1);
    let spec = first_pod_spec(&stub);
    assert_eq!(spec["kind"], "test");
    let sources = spec["input"]["sources"].as_array().expect("sources");
    assert_eq!(sources.len(), 2);
    assert_eq!(sources[0]["source"]["kind"], "upload");
    assert_eq!(sources[1]["source"]["kind"], "upload");
    assert_eq!(sources[0]["source"]["id"], sources[1]["source"]["id"]);
    assert_eq!(sources[1]["root"], "sources/billing");
    assert!(spec["input"].get("evaluate").is_none(), "{spec}");
    let (meta, current) = workspace_store::load_snapshot(&db.pool, TENANT, &workspace.id)
        .await
        .expect("snapshot");
    assert_eq!(meta.revision, 1);
    assert_eq!(current["src/lib.rs"].data, b"pub fn f() -> i32 { 1 }\n");
    db.finish().await;
}

#[allow(clippy::too_many_lines)] // reason: one multi-slice workspace fixture over the two evaluate shapes.
#[tokio::test]
async fn multi_slice_evaluate_edits_only_the_target() {
    let db = TestDb::new().await;
    let ws_tree = tree(&[
        ("Cargo.toml", "[package]\nname = \"x\"\n"),
        ("src/lib.rs", "pub fn f() -> i32 { 1 }\n"),
    ]);
    let base = NewWorkspaceBase {
        kind: "empty",
        repo: None,
        git_ref: None,
        commit: None,
    };
    let workspace = workspace_store::create(&db.pool, TENANT, None, base, &ws_tree)
        .await
        .expect("create workspace");
    let protected_tree = tree(&[
        (
            "sources/billing/pyproject.toml",
            "[project]\nname = \"billing\"\n",
        ),
        (
            "sources/billing/app.py",
            "def test_ok():\n    assert True\n",
        ),
    ]);
    workspace_store::import_with_root(
        &db.pool,
        TENANT,
        &workspace.id,
        Some(1),
        &protected_tree,
        false,
        None,
        Some(&workspace_store::ImportRoot {
            root: "sources/billing",
            origin_kind: "upload",
            repo: None,
            git_ref: None,
            commit: None,
            read_only: true,
        }),
    )
    .await
    .expect("import protected source root");

    let stub = succeeded_stub();
    let sandbox = sandbox_for(&stub).await;
    let executor = worker::sandbox_executor(
        sandbox,
        db.pool.clone(),
        Some("http://api.test".to_owned()),
        None,
    );
    let evaluate = |changes: Value| {
        json!({
            "sources": [
                {"name": "target", "profile": "rust", "source": {"kind": "workspace", "id": workspace.id}},
                {"name": "billing", "profile": "python", "root": "sources/billing", "source": {"kind": "workspace", "id": workspace.id}}
            ],
            "evaluate": {
                "target": "target",
                "kind": "test",
                "changes": changes
            }
        })
    };
    let id = enqueue(
        &db.pool,
        JobKind::Evaluate,
        evaluate(json!([{
            "op": "edit",
            "path": "src/lib.rs",
            "old_text": "1",
            "new_text": "2"
        }])),
    )
    .await;
    let (handle, stop) = spawn_worker(&db.pool, executor);
    let (status, result) = wait_terminal(&db.pool, &id, Duration::from_secs(15)).await;
    let _ = stop.send(());
    handle.await.expect("worker").expect("loop");
    assert_eq!(status, "succeeded", "{result:?}");
    let result = result.expect("result");
    assert_eq!(result["diff"]["files_changed"], 1);
    let spec = first_pod_spec(&stub);
    let sources = spec["input"]["sources"].as_array().expect("sources");
    assert_eq!(sources.len(), 2);
    assert_eq!(sources[1]["root"], "sources/billing");
    let (meta, current) = workspace_store::load_snapshot(&db.pool, TENANT, &workspace.id)
        .await
        .expect("snapshot");
    assert_eq!(meta.revision, 2);
    assert_eq!(
        current["sources/billing/app.py"].data,
        b"def test_ok():\n    assert True\n"
    );

    // A trial edit under the read-only root fails before any Pod is created.
    let pods_before = stub.inner.lock().expect("stub").created.len();
    let bad = enqueue(
        &db.pool,
        JobKind::Evaluate,
        evaluate(json!([{
            "op": "write",
            "path": "sources/billing/app.py",
            "text": "broken\n"
        }])),
    )
    .await;
    let sandbox = sandbox_for(&stub).await;
    let executor = worker::sandbox_executor(
        sandbox,
        db.pool.clone(),
        Some("http://api.test".to_owned()),
        None,
    );
    let (handle, stop) = spawn_worker(&db.pool, executor);
    let (status, result) = wait_terminal(&db.pool, &bad, Duration::from_secs(15)).await;
    let _ = stop.send(());
    handle.await.expect("worker").expect("loop");
    assert_eq!(status, "failed", "{result:?}");
    let error: (Option<Value>,) = sqlx::query_as("SELECT error FROM jobs WHERE id = $1::uuid")
        .bind(&bad)
        .fetch_one(&db.pool)
        .await
        .expect("read error");
    let error = error.0.expect("error");
    assert_eq!(error["code"], "path_protected", "{error}");
    assert_eq!(stub.inner.lock().expect("stub").created.len(), pods_before);
    db.finish().await;
}

#[tokio::test]
async fn l7_evaluate_detects_new_profiles() {
    let db = TestDb::new().await;
    for (expected, files) in [
        (
            "js",
            &[
                ("package.json", "{\"name\":\"x\"}\n"),
                ("app.js", "export const x = 1;\n"),
            ][..],
        ),
        (
            "go",
            &[
                ("go.mod", "module example/p\n"),
                ("main.go", "package main\n"),
            ][..],
        ),
        (
            "c",
            &[
                ("CMakeLists.txt", "project(x C)\n"),
                ("main.c", "int main(void) { return 0; }\n"),
            ][..],
        ),
        (
            "java",
            &[
                ("pom.xml", "<project/>\n"),
                ("src/main/java/App.java", "public class App {}\n"),
            ][..],
        ),
        (
            "csharp",
            &[
                ("App.csproj", "<Project/>\n"),
                ("Program.cs", "class Program {}\n"),
            ][..],
        ),
    ] {
        let ws_tree = tree(files);
        let base = NewWorkspaceBase {
            kind: "empty",
            repo: None,
            git_ref: None,
            commit: None,
        };
        let workspace = workspace_store::create(&db.pool, TENANT, None, base, &ws_tree)
            .await
            .expect("create workspace");
        let stub = succeeded_stub();
        let sandbox = sandbox_for(&stub).await;
        let executor = worker::sandbox_executor(
            sandbox,
            db.pool.clone(),
            Some("http://api.test".to_owned()),
            None,
        );
        let id = enqueue(
            &db.pool,
            JobKind::Evaluate,
            json!({
                "source": {"kind": "workspace", "id": workspace.id},
                "evaluate": {"changes": []}
            }),
        )
        .await;
        let (handle, stop) = spawn_worker(&db.pool, executor);
        let (status, result) = wait_terminal(&db.pool, &id, Duration::from_secs(15)).await;
        let _ = stop.send(());
        handle.await.expect("worker").expect("loop");
        assert_eq!(status, "succeeded", "{expected}: {result:?}");
        let spec = first_pod_spec(&stub);
        assert_eq!(spec["kind"], "check");
        assert_eq!(
            spec["input"]["profile"], expected,
            "evaluate must detect {expected}: {spec}"
        );
    }
    db.finish().await;
}

#[allow(clippy::too_many_lines)] // reason: one end-to-end revision pin journey.
#[tokio::test]
async fn workspace_source_revision_pin_accepts_current_and_refuses_stale() {
    let db = TestDb::new().await;
    let ws_tree = tree(&[
        ("Cargo.toml", "[package]\nname = \"x\"\n"),
        ("src/lib.rs", "pub fn f() -> i32 { 1 }\n"),
    ]);
    let base = NewWorkspaceBase {
        kind: "empty",
        repo: None,
        git_ref: None,
        commit: None,
    };
    let workspace = workspace_store::create(&db.pool, TENANT, None, base, &ws_tree)
        .await
        .expect("create workspace");
    let (_, _) = workspace_store::apply(
        &db.pool,
        TENANT,
        &workspace.id,
        Some(1),
        &[EditOp::Write {
            path: "src/lib.rs".to_owned(),
            text: Some("pub fn f() -> i32 { 7 }\n".to_owned()),
            base64: None,
            encoding: None,
            executable: None,
        }],
    )
    .await
    .expect("apply");
    // The workspace is now at revision 2.

    // A check pinned to the current revision succeeds and snapshots exactly revision 2.
    let stub_ok = succeeded_stub();
    let sandbox = sandbox_for(&stub_ok).await;
    let executor = worker::sandbox_executor(
        sandbox,
        db.pool.clone(),
        Some("http://api.test".to_owned()),
        None,
    );
    let ok_id = enqueue(
        &db.pool,
        JobKind::Check,
        json!({"source": {"kind": "workspace", "id": workspace.id, "revision": 2}}),
    )
    .await;
    let (handle, stop) = spawn_worker(&db.pool, executor);
    let (status, result) = wait_terminal(&db.pool, &ok_id, Duration::from_secs(15)).await;
    let _ = stop.send(());
    handle.await.expect("worker").expect("loop");
    assert_eq!(status, "succeeded", "{result:?}");
    let result = result.expect("result");
    assert_eq!(result["workspaces"][0]["id"], workspace.id);
    assert_eq!(result["workspaces"][0]["revision"], 2);
    let spec = first_pod_spec(&stub_ok);
    let source_id = spec["input"]["source"]["id"].as_str().expect("source id");
    let blob = store::source_blob(
        &db.pool,
        source_id,
        spec["input"]["source"]["token"]
            .as_str()
            .expect("source token"),
    )
    .await
    .expect("read snapshot")
    .expect("snapshot exists");
    let entries = coding::source_archive::read_entries(&blob).expect("valid snapshot");
    let lib = entries
        .iter()
        .find(|entry| entry.path == "src/lib.rs")
        .expect("lib.rs");
    assert_eq!(lib.data, b"pub fn f() -> i32 { 7 }\n");

    // A stale check pin fails with revision_conflict and creates no Pod.
    let stub_stale = succeeded_stub();
    let sandbox = sandbox_for(&stub_stale).await;
    let executor = worker::sandbox_executor(
        sandbox,
        db.pool.clone(),
        Some("http://api.test".to_owned()),
        None,
    );
    let stale_id = enqueue(
        &db.pool,
        JobKind::Check,
        json!({"source": {"kind": "workspace", "id": workspace.id, "revision": 1}}),
    )
    .await;
    let (handle, stop) = spawn_worker(&db.pool, executor);
    let (status, result) = wait_terminal(&db.pool, &stale_id, Duration::from_secs(15)).await;
    let _ = stop.send(());
    handle.await.expect("worker").expect("loop");
    assert_eq!(status, "failed", "{result:?}");
    let error: (Option<Value>,) = sqlx::query_as("SELECT error FROM jobs WHERE id = $1::uuid")
        .bind(&stale_id)
        .fetch_one(&db.pool)
        .await
        .expect("read error");
    let error = error.0.expect("error");
    assert_eq!(error["code"], "revision_conflict");
    assert_eq!(error["details"]["current_revision"], 2);
    let created = {
        let inner = stub_stale.inner.lock().expect("stub lock");
        inner.created.len()
    };
    assert_eq!(created, 0, "a stale pin must not create a Pod");

    // A stale single-source evaluate pin fails before any Pod too.
    let stub_eval_stale = succeeded_stub();
    let sandbox = sandbox_for(&stub_eval_stale).await;
    let executor = worker::sandbox_executor(
        sandbox,
        db.pool.clone(),
        Some("http://api.test".to_owned()),
        None,
    );
    let eval_stale_id = enqueue(
        &db.pool,
        JobKind::Evaluate,
        json!({
            "source": {"kind": "workspace", "id": workspace.id, "revision": 1},
            "evaluate": {"changes": []}
        }),
    )
    .await;
    let (handle, stop) = spawn_worker(&db.pool, executor);
    let (status, result) = wait_terminal(&db.pool, &eval_stale_id, Duration::from_secs(15)).await;
    let _ = stop.send(());
    handle.await.expect("worker").expect("loop");
    assert_eq!(status, "failed", "{result:?}");
    let error: (Option<Value>,) = sqlx::query_as("SELECT error FROM jobs WHERE id = $1::uuid")
        .bind(&eval_stale_id)
        .fetch_one(&db.pool)
        .await
        .expect("read error");
    assert_eq!(error.0.expect("error")["code"], "revision_conflict");
    let created = {
        let inner = stub_eval_stale.inner.lock().expect("stub lock");
        inner.created.len()
    };
    assert_eq!(created, 0, "a stale evaluate pin must not create a Pod");

    // Multi-slice evaluate: every workspace slice's revision pin is checked.
    let stub_multi_stale = succeeded_stub();
    let sandbox = sandbox_for(&stub_multi_stale).await;
    let executor = worker::sandbox_executor(
        sandbox,
        db.pool.clone(),
        Some("http://api.test".to_owned()),
        None,
    );
    let multi_stale_id = enqueue(
        &db.pool,
        JobKind::Evaluate,
        json!({
            "sources": [
                {"name": "target", "profile": "rust", "source": {"kind": "workspace", "id": workspace.id, "revision": 1}},
                {"name": "billing", "profile": "python", "root": "sources/billing", "source": {"kind": "workspace", "id": workspace.id, "revision": 1}}
            ],
            "evaluate": {"target": "target", "changes": []}
        }),
    )
    .await;
    let (handle, stop) = spawn_worker(&db.pool, executor);
    let (status, result) = wait_terminal(&db.pool, &multi_stale_id, Duration::from_secs(15)).await;
    let _ = stop.send(());
    handle.await.expect("worker").expect("loop");
    assert_eq!(status, "failed", "{result:?}");
    let error: (Option<Value>,) = sqlx::query_as("SELECT error FROM jobs WHERE id = $1::uuid")
        .bind(&multi_stale_id)
        .fetch_one(&db.pool)
        .await
        .expect("read error");
    assert_eq!(error.0.expect("error")["code"], "revision_conflict");
    let created = {
        let inner = stub_multi_stale.inner.lock().expect("stub lock");
        inner.created.len()
    };
    assert_eq!(created, 0, "a stale slice pin must not create a Pod");

    let stub_multi_ok = succeeded_stub();
    let sandbox = sandbox_for(&stub_multi_ok).await;
    let executor = worker::sandbox_executor(
        sandbox,
        db.pool.clone(),
        Some("http://api.test".to_owned()),
        None,
    );
    let multi_ok_id = enqueue(
        &db.pool,
        JobKind::Evaluate,
        json!({
            "sources": [
                {"name": "target", "profile": "rust", "source": {"kind": "workspace", "id": workspace.id, "revision": 2}},
                {"name": "billing", "profile": "python", "root": "sources/billing", "source": {"kind": "workspace", "id": workspace.id, "revision": 2}}
            ],
            "evaluate": {"target": "target", "changes": []}
        }),
    )
    .await;
    let (handle, stop) = spawn_worker(&db.pool, executor);
    let (status, result) = wait_terminal(&db.pool, &multi_ok_id, Duration::from_secs(15)).await;
    let _ = stop.send(());
    handle.await.expect("worker").expect("loop");
    assert_eq!(status, "succeeded", "{result:?}");
    let result = result.expect("result");
    assert_eq!(result["workspaces"][0]["id"], workspace.id);
    assert_eq!(result["workspaces"][0]["revision"], 2);
    let spec = first_pod_spec(&stub_multi_ok);
    let sources = spec["input"]["sources"].as_array().expect("sources");
    assert_eq!(sources.len(), 2);
    assert_eq!(sources[0]["source"]["kind"], "upload");
    assert_eq!(sources[1]["source"]["kind"], "upload");

    db.finish().await;
}

#[tokio::test]
async fn reaper_keeps_multi_source_workspace_refs() {
    let db = TestDb::new().await;
    let workspace = workspace_store::create(
        &db.pool,
        TENANT,
        None,
        NewWorkspaceBase {
            kind: "empty",
            repo: None,
            git_ref: None,
            commit: None,
        },
        &Tree::new(),
    )
    .await
    .expect("create workspace");
    let input = json!({
        "sources": [{
            "name": "target",
            "profile": "rust",
            "source": {"kind": "workspace", "id": workspace.id}
        }]
    });
    enqueue(&db.pool, JobKind::Test, input).await;
    sqlx::query(
        "UPDATE workspaces SET updated_at = now() - interval '30 days' WHERE id = $1::uuid",
    )
    .bind(&workspace.id)
    .execute(&db.pool)
    .await
    .expect("age workspace");
    let deleted = workspace_store::reap_expired(&db.pool, 60)
        .await
        .expect("reap");
    assert_eq!(deleted, 0, "a queued multi-source job keeps its workspace");
    assert!(
        workspace_store::exists(&db.pool, TENANT, &workspace.id)
            .await
            .expect("exists")
    );
    db.finish().await;
}
