//! Workspace-backed jobs: the worker snapshots a workspace into the upload transport, runs the
//! Pod, and reports the revision; `evaluate` trials edits without mutating the workspace.
//!
//! `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip. Each test gets its own
//! schema in the shared database, and a stub Kubernetes API stands in for the cluster.

use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tower::ServiceExt;

use coding::blob_cache::BlobCache;
use coding::domain::JobKind;
use coding::error::AppError;
use coding::source_archive::{self, PackFile};
use coding::source_relay::Relay;
use coding::store;
use coding::worker::{self, WorkerSettings};
use coding::workspace::{EditOp, Tree, TreeFile};
use coding::workspace_store::{self, NewWorkspaceBase};
use coding::workspace_transfer::Transfer;
use coding::{AppState, db};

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
        light_concurrency: 0,
        memory_floor: None,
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

fn app_state(pool: &PgPool) -> AppState {
    AppState {
        pool: pool.clone(),
        default_tenant: None,
        source_repos: Vec::new(),
        output_repos: Vec::new(),
        github_app: None,
        create_orgs: Vec::new(),
        github_admin_repos: Vec::new(),
        mcp_http: None,
        github_key_root: None,
        admitted_tenants: coding::tenant::AdmittedTenants::Unrestricted,
    }
}

async fn post_route(state: &AppState, path: &str, body: Value) -> (StatusCode, Value) {
    let response = coding::app(state.clone())
        .oneshot(
            Request::post(path)
                .header("content-type", "application/json")
                .header("x-tenant-id", TENANT)
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("route");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let document = serde_json::from_slice(&bytes).expect("json body");
    (status, document)
}

/// A small multi-language fixture: Rust routes, Python, Gherkin `@verify`, a test and SQL.
const INTELLIGENCE_FIXTURE: &[(&str, &str)] = &[
    (
        "crates/svc/Cargo.toml",
        "[package]\nname = \"svc\"\n\n[dependencies]\nserde = \"1\"\naxum = \"0.8\"\n",
    ),
    (
        "crates/svc/src/lib.rs",
        "pub fn run() {\n    helper();\n}\n\nfn helper() {}\n",
    ),
    (
        "crates/svc/src/routes.rs",
        "pub fn router() -> axum::Router {\n    axum::Router::new().route(\"/api/items\", get(list_items))\n}\n\npub fn list_items() {}\n",
    ),
    (
        "py/svc/pyproject.toml",
        "[project]\nname = \"py-svc\"\ndependencies = [\"fastapi>=0.1\"]\n",
    ),
    (
        "py/svc/app.py",
        "import os\nfrom app import helper\n\n@app.get(\"/health\")\ndef health():\n    return helper()\n\ndef helper():\n    return {\"ok\": True}\n",
    ),
    (
        "specs/verify.feature",
        "Feature: sample\n\n  @verify=CI1.1\n  Scenario: graph works\n    Given a tree\n    When graph runs\n    Then nodes exist\n",
    ),
    (
        "tests/test_graph.py",
        "def test_ci11_graph():\n    assert True\n",
    ),
    (
        "migrations/0001.sql",
        "CREATE TABLE items (\n  id uuid PRIMARY KEY,\n  name text NOT NULL\n);\n",
    ),
];

fn job_document(mut result: Value) -> Value {
    let object = result.as_object_mut().expect("job result object");
    object.remove("status");
    object.remove("workspaces");
    result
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

    let (_, expected_tree) = workspace_store::load_snapshot(&db.pool, TENANT, &workspace.id)
        .await
        .expect("load snapshot");
    let expected_files: Vec<PackFile> = expected_tree
        .iter()
        .map(|(path, file)| PackFile {
            path: path.clone(),
            data: file.data.clone(),
            executable: file.executable,
            symlink: file.symlink,
        })
        .collect();
    let expected = source_archive::pack(&expected_files).expect("pack");
    assert_eq!(
        blob, expected,
        "the streamed archive must match the in-memory pack byte-for-byte"
    );

    db.finish().await;
}

#[tokio::test]
async fn a_workspace_source_larger_than_one_batch_streams_byte_identically() {
    let db = TestDb::new().await;
    let mut ws_tree = Tree::new();
    for index in 0..300 {
        ws_tree.insert(
            format!("many/file-{index:03}.txt"),
            TreeFile::regular(format!("content {index}\n").into_bytes(), false),
        );
    }
    // Three files whose total is over the 8 MiB batch byte budget, alongside the 256-file count
    // bound the 300 tiny files already cross: the snapshot must stream in several batches.
    for (index, fill) in (*b"abc").into_iter().enumerate() {
        ws_tree.insert(
            format!("large/blob-{index}.bin"),
            TreeFile::regular(vec![fill; 3 * 1024 * 1024], false),
        );
    }
    let base = workspace_store::NewWorkspaceBase {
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
        JobKind::Check,
        json!({"source": {"kind": "workspace", "id": workspace.id}}),
    )
    .await;
    let (handle, stop) = spawn_worker(&db.pool, executor);
    let (status, result) = wait_terminal(&db.pool, &id, Duration::from_secs(30)).await;
    let _ = stop.send(());
    handle.await.expect("worker").expect("loop");

    assert_eq!(status, "succeeded", "{result:?}");
    let result = result.expect("result");
    assert_eq!(result["workspaces"][0]["revision"], 1);

    let spec = first_pod_spec(&stub);
    let source_id = spec["input"]["source"]["id"].as_str().expect("source id");
    let blob = store::source_blob(
        &db.pool,
        source_id,
        spec["input"]["source"]["token"].as_str().unwrap(),
    )
    .await
    .expect("read stored snapshot")
    .expect("snapshot exists");
    let entries = source_archive::read_entries(&blob).expect("valid snapshot");
    assert_eq!(entries.len(), 303);

    let (_, expected_tree) = workspace_store::load_snapshot(&db.pool, TENANT, &workspace.id)
        .await
        .expect("load snapshot");
    let expected_files: Vec<PackFile> = expected_tree
        .iter()
        .map(|(path, file)| PackFile {
            path: path.clone(),
            data: file.data.clone(),
            executable: file.executable,
            symlink: file.symlink,
        })
        .collect();
    let expected = source_archive::pack(&expected_files).expect("pack");
    assert_eq!(
        blob, expected,
        "a multi-batch streamed archive must match the in-memory pack byte-for-byte"
    );

    db.finish().await;
}

/// The archive the worker stored for the `index`th Pod the stub saw.
async fn archive_of_pod(db: &TestDb, stub: &support::Stub, index: usize) -> Vec<u8> {
    let manifest = {
        let inner = stub.inner.lock().expect("stub lock");
        inner.created[index].clone()
    };
    let raw = manifest["spec"]["containers"][0]["env"]
        .as_array()
        .expect("env array")
        .iter()
        .find(|entry| entry["name"] == "CODING_JOB_SPEC")
        .and_then(|entry| entry["value"].as_str())
        .expect("CODING_JOB_SPEC")
        .to_owned();
    let spec: Value = serde_json::from_str(&raw).expect("spec JSON");
    let source = &spec["input"]["source"];
    store::source_blob(
        &db.pool,
        source["id"].as_str().expect("source id"),
        source["token"].as_str().expect("token"),
    )
    .await
    .expect("read stored snapshot")
    .expect("snapshot exists")
}

#[tokio::test]
async fn a_job_served_from_the_blob_cache_packs_the_edited_tree() {
    let db = TestDb::new().await;
    let base = NewWorkspaceBase {
        kind: "empty",
        repo: None,
        git_ref: None,
        commit: None,
    };
    let files = tree(&[("Cargo.toml", "[package]\n"), ("src/lib.rs", "fn a() {}\n")]);
    let workspace = workspace_store::create(&db.pool, TENANT, None, base, &files)
        .await
        .expect("create workspace");
    let cache_dir = std::env::temp_dir().join(format!("coding-{}", db.schema));
    let cache = Arc::new(BlobCache::open(&cache_dir, 1 << 20).expect("open cache"));

    let stub = succeeded_stub();
    let executor = worker::sandbox_executor_with(
        sandbox_for(&stub).await,
        db.pool.clone(),
        Some("http://api.test".to_owned()),
        None,
        Transfer::new(Some(Arc::clone(&cache)), None),
    );
    let (handle, stop) = spawn_worker(&db.pool, executor);
    for (round, kind) in [JobKind::Check, JobKind::Check, JobKind::Evaluate]
        .into_iter()
        .enumerate()
    {
        let input = json!({"source": {"kind": "workspace", "id": workspace.id}});
        let id = enqueue(&db.pool, kind, input).await;
        let (status, result) = wait_terminal(&db.pool, &id, Duration::from_secs(15)).await;
        assert_eq!(status, "succeeded", "{result:?}");
        // The first job fills the cache; each edit adds exactly its own blob.
        assert_eq!(cache.len(), 2 + round);

        let (_, current) = workspace_store::load_snapshot(&db.pool, TENANT, &workspace.id)
            .await
            .expect("load snapshot");
        let expected: Vec<PackFile> = current
            .iter()
            .map(|(path, file)| PackFile {
                path: path.clone(),
                data: file.data.clone(),
                executable: file.executable,
                symlink: file.symlink,
            })
            .collect();
        assert_eq!(
            archive_of_pod(&db, &stub, round).await,
            source_archive::pack(&expected).expect("pack")
        );
        workspace_store::apply(
            &db.pool,
            TENANT,
            &workspace.id,
            None,
            &[EditOp::Write {
                path: "src/lib.rs".to_owned(),
                text: Some(format!("fn edit_{round}() {{}}\n")),
                base64: None,
                encoding: None,
                executable: None,
            }],
        )
        .await
        .expect("apply");
    }
    let _ = stop.send(());
    handle.await.expect("worker").expect("loop");
    let _ = std::fs::remove_dir_all(cache_dir);
    db.finish().await;
}

/// The real API on a loopback port, and a workspace of about 8 MiB that does not compress, so its
/// archive is still on its way while a test acts.
async fn served_workspace(db: &TestDb) -> (String, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let api = format!("http://{}", listener.local_addr().expect("addr"));
    let app = coding::app(app_state(&db.pool));
    tokio::spawn(async move { axum::serve(listener, app).await });

    let mut state = 1_u64;
    let files: Tree = (0..4)
        .map(|index| {
            let mut data = Vec::with_capacity(2 << 20);
            while data.len() < 2 << 20 {
                // xorshift64
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                data.extend_from_slice(&state.to_le_bytes());
            }
            (format!("data-{index}.bin"), TreeFile::regular(data, false))
        })
        .collect();
    let base = NewWorkspaceBase {
        kind: "empty",
        repo: None,
        git_ref: None,
        commit: None,
    };
    let workspace = workspace_store::create(&db.pool, TENANT, None, base, &files)
        .await
        .expect("create workspace");
    (api, workspace.id)
}

/// A worker with its own relay, as after a restart.
async fn relay_worker(
    db: &TestDb,
    stub: &support::Stub,
    api: &str,
) -> (WorkerHandle, oneshot::Sender<()>, Arc<Relay>) {
    let relay = Arc::new(Relay::start(api, 64 << 20).await.expect("relay"));
    let executor = worker::sandbox_executor_with(
        sandbox_for(stub).await,
        db.pool.clone(),
        Some(api.to_owned()),
        None,
        Transfer::new(None, Some(Arc::clone(&relay))),
    );
    let (handle, stop) = spawn_worker(&db.pool, executor);
    (handle, stop, relay)
}

async fn wait_for_pod(stub: &support::Stub) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while stub.inner.lock().expect("stub lock").created.is_empty() {
        assert!(tokio::time::Instant::now() < deadline, "no Pod was created");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    first_pod_spec(stub)["input"]["source"].clone()
}

/// Fetch the archive the way the runner of the Pod does.
async fn fetch(source: &Value) -> reqwest::Response {
    reqwest::Client::new()
        .get(source["url"].as_str().expect("url"))
        .header("x-source-token", source["token"].as_str().expect("token"))
        .send()
        .await
        .expect("fetch")
}

fn pod_in(phase: &str, job_id: &str) -> Value {
    json!({
        "metadata": { "name": "coding-run-test", "labels": { "coding.io/job": job_id } },
        "status": { "phase": phase }
    })
}

#[tokio::test]
async fn a_pod_that_is_still_starting_survives_a_worker_restart() {
    old_pod_fetches_from_the_new_worker("Pending").await;
}

/// `Running` only says that the container started: its runner may not have fetched the source yet.
#[tokio::test]
async fn a_running_pod_that_has_not_fetched_its_source_survives_a_worker_restart() {
    old_pod_fetches_from_the_new_worker("Running").await;
}

/// Edit the workspace, which makes a new revision with another archive.
async fn edit_workspace(pool: &PgPool, id: &str) -> i64 {
    let ops = [EditOp::Write {
        path: "added.txt".to_owned(),
        text: Some("later\n".to_owned()),
        base64: None,
        encoding: None,
        executable: None,
    }];
    workspace_store::apply(pool, TENANT, id, None, &ops)
        .await
        .expect("edit the workspace")
        .0
}

/// The worker dies before the Pod in `phase` fetched its source, and the workspace is edited
/// meanwhile. The Pod must still get the archive it was created for, from the next worker.
async fn old_pod_fetches_from_the_new_worker(phase: &str) {
    let db = TestDb::new().await;
    let (api, workspace) = served_workspace(&db).await;
    let input = json!({"source": {"kind": "workspace", "id": workspace}});
    let id = enqueue(&db.pool, JobKind::Check, input).await;
    let stub = stub(StubInner {
        pod_on_create: Some(pod_in(phase, &id)),
        ..Default::default()
    });

    let (first, _stop, relay) = relay_worker(&db, &stub, &api).await;
    let source = wait_for_pod(&stub).await;
    // The worker dies: its job is not finished and its memory is gone.
    first.abort();
    let _ = first.await;
    drop(relay);
    assert_eq!(fetch(&source).await.status(), 503);
    assert_eq!(edit_workspace(&db.pool, &workspace).await, 2);
    sqlx::query("UPDATE jobs SET lease_expires_at = now() - interval '1 second'")
        .execute(&db.pool)
        .await
        .expect("expire the lease");
    assert_eq!(
        store::reap_expired(&db.pool, None).await.expect("reap"),
        (1, 0),
        "the job goes back to the queue"
    );

    let (second, stop, _relay) = relay_worker(&db, &stub, &api).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let archive = loop {
        let response = fetch(&source).await;
        if response.status() == 200 {
            break response.bytes().await.expect("body");
        }
        assert_eq!(response.status(), 503);
        assert!(
            tokio::time::Instant::now() < deadline,
            "the new worker never served the archive of the old Pod"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(source_archive::sha256_hex(&archive), source["sha256"]);
    {
        let mut inner = stub.inner.lock().expect("stub lock");
        inner.log =
            "{\"coding_result\": {\"status\": \"succeeded\", \"summary\": \"ok\"}}\n".to_owned();
        inner.pod = Some(pod_in("Succeeded", &id));
    }
    let (status, result) = wait_terminal(&db.pool, &id, Duration::from_secs(30)).await;
    assert_eq!(status, "succeeded", "{result:?}");
    assert_eq!(result.expect("result")["workspaces"][0]["revision"], 1);
    assert_eq!(
        stub.inner.lock().expect("stub lock").created.len(),
        1,
        "the first Pod did the job"
    );
    let _ = stop.send(());
    second.await.expect("worker").expect("loop");
    db.finish().await;
}

/// The number of `sources` rows: every archive publish leaves one behind (a relayed publish
/// leaves none), so a retry that publishes again increases the count.
async fn source_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM sources")
        .fetch_one(pool)
        .await
        .expect("count sources")
}

/// Mark the stub's Pod Succeeded with a success log, keeping its metadata annotations.
fn finish_pod(stub: &support::Stub) {
    let mut inner = stub.inner.lock().expect("stub lock");
    inner.log =
        "{\"coding_result\": {\"status\": \"succeeded\", \"summary\": \"ok\"}}\n".to_owned();
    if let Some(pod) = inner.pod.as_mut() {
        pod["status"] = json!({
            "phase": "Succeeded",
            "containerStatuses": [{ "state": { "terminated": { "exitCode": 0 } } }]
        });
    }
}

/// Expire the job's lease and run the reaper, returning the job to the queue for a retry.
async fn requeue_after_worker_death(pool: &PgPool) {
    sqlx::query("UPDATE jobs SET lease_expires_at = now() - interval '1 second'")
        .execute(pool)
        .await
        .expect("expire the lease");
    assert_eq!(
        store::reap_expired(pool, None).await.expect("reap"),
        (1, 0),
        "the job goes back to the queue"
    );
}

#[tokio::test]
async fn a_retry_adopts_a_started_pod_without_republishing_the_archive() {
    let db = TestDb::new().await;
    let (api, workspace) = served_workspace(&db).await;
    let input = json!({"source": {"kind": "workspace", "id": workspace}});
    let id = enqueue(&db.pool, JobKind::Check, input).await;
    let stub = stub(StubInner {
        pod_on_create: Some(pod_in("Running", &id)),
        ..Default::default()
    });

    let first_executor = worker::sandbox_executor(
        sandbox_for(&stub).await,
        db.pool.clone(),
        Some(api.clone()),
        None,
    );
    let (first, _stop) = spawn_worker(&db.pool, first_executor);
    let _source = wait_for_pod(&stub).await;
    assert_eq!(
        source_count(&db.pool).await,
        1,
        "attempt 1 published the archive"
    );
    // The worker dies mid-job: its lease lapses and the reaper requeues the job while the
    // runner Pod has started.
    first.abort();
    let _ = first.await;
    requeue_after_worker_death(&db.pool).await;
    finish_pod(&stub);

    let second_executor = worker::sandbox_executor(
        sandbox_for(&stub).await,
        db.pool.clone(),
        Some(api.clone()),
        None,
    );
    let (second, stop) = spawn_worker(&db.pool, second_executor);
    let (status, result) = wait_terminal(&db.pool, &id, Duration::from_secs(30)).await;
    assert_eq!(status, "succeeded", "{result:?}");
    let result = result.expect("result");
    assert_eq!(result["workspaces"][0]["revision"], 1);
    assert_eq!(
        source_count(&db.pool).await,
        1,
        "the retry must not re-publish the archive for the Pod it adopts"
    );
    assert_eq!(
        stub.inner.lock().expect("stub lock").created.len(),
        1,
        "the adopted Pod is the only Pod the job ever created"
    );
    let _ = stop.send(());
    second.await.expect("worker").expect("loop");
    db.finish().await;
}

/// The Pod of attempt 1 checked revision 1. A retry that adopts it after an edit must report that
/// revision, not the one the workspace has by then.
#[tokio::test]
async fn a_retry_reports_the_revision_its_pod_really_checked() {
    let db = TestDb::new().await;
    let (api, workspace) = served_workspace(&db).await;
    let input = json!({"source": {"kind": "workspace", "id": workspace}});
    let id = enqueue(&db.pool, JobKind::Check, input).await;
    let stub = stub(StubInner {
        pod_on_create: Some(pod_in("Running", &id)),
        ..Default::default()
    });
    let executor = || async {
        worker::sandbox_executor(
            sandbox_for(&stub).await,
            db.pool.clone(),
            Some(api.clone()),
            None,
        )
    };
    let (first, _stop) = spawn_worker(&db.pool, executor().await);
    let _source = wait_for_pod(&stub).await;
    first.abort();
    let _ = first.await;
    assert_eq!(edit_workspace(&db.pool, &workspace).await, 2);
    requeue_after_worker_death(&db.pool).await;
    finish_pod(&stub);

    let (second, stop) = spawn_worker(&db.pool, executor().await);
    let (status, result) = wait_terminal(&db.pool, &id, Duration::from_secs(30)).await;
    let _ = stop.send(());
    second.await.expect("worker").expect("loop");
    assert_eq!(status, "succeeded", "{result:?}");
    assert_eq!(result.expect("result")["workspaces"][0]["revision"], 1);
    assert_eq!(
        stub.inner.lock().expect("stub lock").created.len(),
        1,
        "the Pod is adopted: its spec did not change with the edit"
    );

    // The first recorded revision stays, and other jobs are not affected.
    let kept = store::keep_job_workspace_revision(&db.pool, &id, &workspace, 2)
        .await
        .expect("keep");
    assert_eq!(kept, Some(1));
    let other = enqueue(&db.pool, JobKind::Check, json!({})).await;
    let none = store::job_workspace_revision(&db.pool, &other, &workspace)
        .await
        .expect("read");
    assert_eq!(none, None);
    db.finish().await;
}

/// The stored `runner_log` of a job, decoded.
async fn stored_log(pool: &PgPool, id: &str) -> Option<Value> {
    use std::io::Read as _;
    let compressed: Vec<u8> = sqlx::query_scalar(
        "SELECT decode(data, 'base64') FROM job_artifacts
         WHERE job_id = $1::uuid AND kind = 'runner_log'",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .expect("read artifact")?;
    let mut text = String::new();
    flate2::read::GzDecoder::new(compressed.as_slice())
        .read_to_string(&mut text)
        .expect("gunzip");
    Some(serde_json::from_str(&text).expect("artifact json"))
}

/// The payloads of a job's progress events, oldest first.
async fn progress_events(pool: &PgPool, id: &str) -> Vec<Value> {
    sqlx::query_scalar(
        "SELECT payload FROM job_events
         WHERE job_id = $1::uuid AND kind = 'progress' ORDER BY seq",
    )
    .bind(id)
    .fetch_all(pool)
    .await
    .expect("read progress events")
}

const CHATTY_LOG: &str = "== step: cargo fmt\n== step: cargo nextest\n\
    TEST_DATABASE_URL=postgres://app:hunter2pass@127.0.0.1:5433/db\nPASS a::b\n";

/// A sandbox worker over `stub` with one running job.
async fn running_job(db: &TestDb, stub: &support::Stub) -> (String, WorkerHandle, StopSender) {
    let input =
        json!({"source": {"kind": "inline", "files": [{"path": "Cargo.toml", "text": "x"}]}});
    let id = enqueue(&db.pool, JobKind::Check, input).await;
    let executor = worker::sandbox_executor(sandbox_for(stub).await, db.pool.clone(), None, None);
    let (handle, stop) = spawn_worker(&db.pool, executor);
    wait_for_pod(stub).await;
    (id, handle, stop)
}

type StopSender = oneshot::Sender<()>;

#[tokio::test]
async fn a_running_job_reports_its_phase_and_a_passing_job_keeps_its_log() {
    let db = TestDb::new().await;
    let stub = stub(StubInner {
        pod_on_create: Some(json!({ "status": { "phase": "Running" } })),
        log: CHATTY_LOG.to_owned(),
        ..Default::default()
    });
    let (id, handle, stop) = running_job(&db, &stub).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let progress = loop {
        let events = progress_events(&db.pool, &id).await;
        if let Some(event) = events.first() {
            break event.clone();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "a running job reported nothing"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(progress["phase"], "cargo nextest");
    let tail = progress["log_tail"].as_str().expect("tail");
    assert!(tail.contains("PASS a::b"), "{tail}");
    assert!(!tail.contains("hunter2pass"), "{tail}");

    {
        let mut inner = stub.inner.lock().expect("stub lock");
        inner.log = format!(
            "{CHATTY_LOG}{{\"coding_result\": {{\"status\": \"succeeded\", \"summary\": \"ok\"}}}}\n"
        );
        inner.pod.as_mut().expect("pod")["status"] = json!({ "phase": "Succeeded" });
    }
    let (status, result) = wait_terminal(&db.pool, &id, Duration::from_secs(30)).await;
    let _ = stop.send(());
    handle.await.expect("worker").expect("loop");
    assert_eq!(status, "succeeded", "{result:?}");
    let result = result.expect("result");
    assert_eq!(result["log"]["artifact"]["kind"], "runner_log");
    assert_eq!(
        result["log"]["truncated"],
        Value::Null,
        "the log lacks its start line, as after a rotation: not provably complete"
    );
    let log = stored_log(&db.pool, &id)
        .await
        .expect("a passing job keeps its log");
    let text = log["log"].as_str().expect("log text");
    assert!(text.contains("PASS a::b"), "{text}");
    assert!(!text.contains("hunter2pass"), "{text}");
    db.finish().await;
}

#[tokio::test]
async fn a_cancelled_job_keeps_the_log_it_had() {
    let db = TestDb::new().await;
    let stub = stub(StubInner {
        pod_on_create: Some(json!({ "status": { "phase": "Running" } })),
        log: CHATTY_LOG.to_owned(),
        ..Default::default()
    });
    let (id, handle, stop) = running_job(&db, &stub).await;
    sqlx::query("UPDATE jobs SET cancel_requested = true WHERE id = $1::uuid")
        .bind(&id)
        .execute(&db.pool)
        .await
        .expect("request the cancel");
    let (status, _) = wait_terminal(&db.pool, &id, Duration::from_secs(30)).await;
    let _ = stop.send(());
    handle.await.expect("worker").expect("loop");
    assert_eq!(status, "cancelled");
    let log = stored_log(&db.pool, &id).await.expect("the log was saved");
    assert!(log["log"].as_str().expect("text").contains("PASS a::b"));
    assert!(
        !stub.inner.lock().expect("stub lock").deletes.is_empty(),
        "the Pod is deleted all the same"
    );
    db.finish().await;
}

#[tokio::test]
async fn progress_is_bounded_and_only_the_owner_of_a_running_job_writes_it() {
    let db = TestDb::new().await;
    let id = enqueue(&db.pool, JobKind::Check, json!({})).await;
    let claim = store::claim_job(&db.pool, "w-progress", 60)
        .await
        .expect("claim")
        .expect("a job");
    for step in 0..25 {
        assert!(
            store::record_progress(&db.pool, &claim.lease_owner, &id, &json!({"step": step}))
                .await
                .expect("progress")
        );
    }
    let events = progress_events(&db.pool, &id).await;
    assert_eq!(events.len(), 20, "old progress is dropped");
    assert_eq!(events[0]["step"], 5);
    assert_eq!(events[19]["step"], 24);
    let queued: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM job_events WHERE job_id = $1::uuid AND kind = 'queued'",
    )
    .bind(&id)
    .fetch_one(&db.pool)
    .await
    .expect("count queued events");
    assert_eq!(queued, 1, "only progress events are dropped");

    let stranger = store::LeaseOwner::new("someone-else");
    assert!(
        !store::record_progress(&db.pool, &stranger, &id, &json!({}))
            .await
            .expect("progress")
    );
    store::complete_job(
        &db.pool,
        &claim.lease_owner,
        &id,
        &json!({"status": "succeeded"}),
    )
    .await
    .expect("complete");
    assert!(
        !store::record_progress(&db.pool, &claim.lease_owner, &id, &json!({}))
            .await
            .expect("progress"),
        "nothing follows the terminal event"
    );
    assert_eq!(progress_events(&db.pool, &id).await.len(), 20);
    db.finish().await;
}

/// Poll `count` until it reaches two; panics with `missing` after 30 seconds.
async fn wait_for_two<F: Future<Output = i64>>(count: impl Fn() -> F, missing: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while count().await < 2 {
        assert!(tokio::time::Instant::now() < deadline, "{missing}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// What a rollout does to a long job: the worker is replaced twice while the Pod runs, first by one
/// whose Pods carried no fingerprint, then by one with another runner image. The Pod keeps running
/// and the job ends once.
#[tokio::test]
async fn a_running_pod_survives_worker_rollouts_and_is_reported_once() {
    let db = TestDb::new().await;
    let (api, workspace) = served_workspace(&db).await;
    let input = json!({"source": {"kind": "workspace", "id": workspace}});
    let id = enqueue(&db.pool, JobKind::Check, input).await;
    let stub = stub(StubInner {
        pod_on_create: Some(pod_in("Running", &id)),
        gone_after_reads: Some(1),
        ..Default::default()
    });
    let executor = || async {
        worker::sandbox_executor(
            sandbox_for(&stub).await,
            db.pool.clone(),
            Some(api.clone()),
            None,
        )
    };
    let started_events = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM job_events WHERE job_id = $1::uuid AND kind = 'started'",
        )
        .bind(&id)
        .fetch_one(&db.pool)
        .await
        .expect("count started events")
    };

    let (first, _stop) = spawn_worker(&db.pool, executor().await);
    let _source = wait_for_pod(&stub).await;
    first.abort();
    let _ = first.await;
    {
        let mut inner = stub.inner.lock().expect("stub lock");
        let pod = inner.pod.as_mut().expect("existing pod");
        let annotations = pod["metadata"]["annotations"]
            .as_object_mut()
            .expect("annotations");
        annotations.remove(coding::sandbox::SPEC_FINGERPRINT_ANNOTATION);
        annotations.remove(coding::sandbox::IMAGE_ANNOTATION);
    }
    requeue_after_worker_death(&db.pool).await;

    let (second, _stop) = spawn_worker(&db.pool, executor().await);
    wait_for_two(started_events, "the second worker never claimed the job").await;
    // The Pod still runs, so its archive is stored again before the Pod is adopted. That takes as
    // long as the machine needs to pack and store it.
    let sources = || source_count(&db.pool);
    wait_for_two(sources, "the second worker never published the archive").await;
    // Several polls of the Pod: long enough for a worker that replaces it to have deleted it.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        stub.inner.lock().expect("stub lock").deletes.is_empty(),
        "a running Pod without a fingerprint must not be deleted"
    );
    second.abort();
    let _ = second.await;
    {
        // The Pod as a stamping worker with an older runner image created it.
        let mut inner = stub.inner.lock().expect("stub lock");
        let stamped = inner.created[0]["metadata"]["annotations"].clone();
        let pod = inner.pod.as_mut().expect("existing pod");
        pod["metadata"]["annotations"] = stamped;
        pod["metadata"]["annotations"][coding::sandbox::IMAGE_ANNOTATION] =
            json!("registry.example.com:5000/coding-runner@sha256:old");
    }
    requeue_after_worker_death(&db.pool).await;
    finish_pod(&stub);

    let (third, stop) = spawn_worker(&db.pool, executor().await);
    let (status, result) = wait_terminal(&db.pool, &id, Duration::from_secs(30)).await;
    let _ = stop.send(());
    third.await.expect("worker").expect("loop");
    assert_eq!(status, "succeeded", "{result:?}");
    assert_eq!(
        stub.inner.lock().expect("stub lock").created.len(),
        1,
        "the first Pod did the whole job"
    );
    assert_eq!(
        source_count(&db.pool).await,
        2,
        "published again while the Pod could still need it, not once it had finished"
    );
    let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM jobs WHERE id = $1::uuid")
        .bind(&id)
        .fetch_one(&db.pool)
        .await
        .expect("read attempts");
    assert_eq!(attempts, 3, "each worker's claim is one attempt");
    let terminal: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM job_events
         WHERE job_id = $1::uuid AND kind IN ('finished', 'failed', 'cancelled')",
    )
    .bind(&id)
    .fetch_one(&db.pool)
    .await
    .expect("count terminal events");
    assert_eq!(terminal, 1, "the job is reported once");
    db.finish().await;
}

/// A Pod of an older image that has not started is replaced, and the archive the retry published is
/// the one the new Pod is told to fetch.
#[tokio::test]
async fn a_pending_pod_of_an_older_image_is_replaced_with_the_new_archive() {
    let db = TestDb::new().await;
    let (api, workspace) = served_workspace(&db).await;
    let input = json!({"source": {"kind": "workspace", "id": workspace}});
    let id = enqueue(&db.pool, JobKind::Check, input).await;
    let stub = stub(StubInner {
        pod_on_create: Some(pod_in("Pending", &id)),
        gone_after_reads: Some(1),
        ..Default::default()
    });
    let first_executor = worker::sandbox_executor(
        sandbox_for(&stub).await,
        db.pool.clone(),
        Some(api.clone()),
        None,
    );
    let (first, _stop) = spawn_worker(&db.pool, first_executor);
    let old_source = wait_for_pod(&stub).await;
    first.abort();
    let _ = first.await;
    {
        let mut inner = stub.inner.lock().expect("stub lock");
        let pod = inner.pod.as_mut().expect("existing pod");
        pod["metadata"]["annotations"][coding::sandbox::IMAGE_ANNOTATION] =
            json!("registry.example.com:5000/coding-runner@sha256:old");
    }
    requeue_after_worker_death(&db.pool).await;

    let second_executor = worker::sandbox_executor(
        sandbox_for(&stub).await,
        db.pool.clone(),
        Some(api.clone()),
        None,
    );
    let (second, stop) = spawn_worker(&db.pool, second_executor);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let new_source = loop {
        let created = stub.inner.lock().expect("stub lock").created.clone();
        if created.len() == 2 {
            let spec = created[1]["spec"]["containers"][0]["env"][0]["value"]
                .as_str()
                .expect("spec env")
                .to_owned();
            let spec: Value = serde_json::from_str(&spec).expect("spec json");
            break spec["input"]["source"].clone();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the outdated Pod was never replaced"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_ne!(new_source["id"], old_source["id"]);
    let response = fetch(&new_source).await;
    assert_eq!(response.status(), 200, "the new Pod can fetch its archive");
    finish_pod(&stub);
    let (status, result) = wait_terminal(&db.pool, &id, Duration::from_secs(30)).await;
    let _ = stop.send(());
    second.await.expect("worker").expect("loop");
    assert_eq!(status, "succeeded", "{result:?}");
    db.finish().await;
}

#[tokio::test]
async fn a_retry_with_a_mismatched_pod_publishes_and_recreates() {
    let db = TestDb::new().await;
    let (api, workspace) = served_workspace(&db).await;
    let input = json!({"source": {"kind": "workspace", "id": workspace}});
    let id = enqueue(&db.pool, JobKind::Check, input).await;
    let stub = stub(StubInner {
        pod_on_create: Some(pod_in("Running", &id)),
        gone_after_reads: Some(1),
        ..Default::default()
    });
    let first_executor = worker::sandbox_executor(
        sandbox_for(&stub).await,
        db.pool.clone(),
        Some(api.clone()),
        None,
    );
    let (first, _stop) = spawn_worker(&db.pool, first_executor);
    let _source = wait_for_pod(&stub).await;
    first.abort();
    let _ = first.await;
    // The orphaned Pod carries a different spec fingerprint.
    {
        let mut inner = stub.inner.lock().expect("stub lock");
        let pod = inner.pod.as_mut().expect("existing pod");
        pod["metadata"]["annotations"][coding::sandbox::SPEC_FINGERPRINT_ANNOTATION] =
            json!("0000000000000000");
    }
    requeue_after_worker_death(&db.pool).await;

    let second_executor = worker::sandbox_executor(
        sandbox_for(&stub).await,
        db.pool.clone(),
        Some(api.clone()),
        None,
    );
    let (second, stop) = spawn_worker(&db.pool, second_executor);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if stub.inner.lock().expect("stub lock").created.len() == 2 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the mismatched Pod was never replaced"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        source_count(&db.pool).await,
        2,
        "a retry against a mismatched Pod still publishes the archive"
    );
    finish_pod(&stub);
    let (status, result) = wait_terminal(&db.pool, &id, Duration::from_secs(30)).await;
    assert_eq!(status, "succeeded", "{result:?}");
    {
        let inner = stub.inner.lock().expect("stub lock");
        assert!(
            !inner.deletes.is_empty(),
            "the mismatched Pod was deleted before the recreate"
        );
        assert_eq!(inner.created.len(), 2);
    }
    let _ = stop.send(());
    second.await.expect("worker").expect("loop");
    db.finish().await;
}

#[tokio::test]
async fn a_retry_with_no_existing_pod_publishes_and_creates() {
    let db = TestDb::new().await;
    let (api, workspace) = served_workspace(&db).await;
    let input = json!({"source": {"kind": "workspace", "id": workspace}});
    let id = enqueue(&db.pool, JobKind::Check, input).await;
    let stub = stub(StubInner {
        pod_on_create: Some(pod_in("Running", &id)),
        ..Default::default()
    });
    let first_executor = worker::sandbox_executor(
        sandbox_for(&stub).await,
        db.pool.clone(),
        Some(api.clone()),
        None,
    );
    let (first, _stop) = spawn_worker(&db.pool, first_executor);
    let _source = wait_for_pod(&stub).await;
    first.abort();
    let _ = first.await;
    // The Pod is gone before the retry starts.
    stub.inner.lock().expect("stub lock").pod = None;
    requeue_after_worker_death(&db.pool).await;

    let second_executor = worker::sandbox_executor(
        sandbox_for(&stub).await,
        db.pool.clone(),
        Some(api.clone()),
        None,
    );
    let (second, stop) = spawn_worker(&db.pool, second_executor);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if stub.inner.lock().expect("stub lock").created.len() == 2 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the retry never created a new Pod"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        source_count(&db.pool).await,
        2,
        "a retry with no existing Pod still publishes the archive"
    );
    finish_pod(&stub);
    let (status, result) = wait_terminal(&db.pool, &id, Duration::from_secs(30)).await;
    assert_eq!(status, "succeeded", "{result:?}");
    assert_eq!(stub.inner.lock().expect("stub lock").created.len(), 2);
    let _ = stop.send(());
    second.await.expect("worker").expect("loop");
    db.finish().await;
}

#[tokio::test]
async fn a_source_that_cannot_be_fetched_is_retried_once_with_a_new_pod() {
    let db = TestDb::new().await;
    let id = enqueue(
        &db.pool,
        JobKind::Check,
        json!({"source": {"kind": "inline", "files": [{"path": "Cargo.toml", "text": "x"}]}}),
    )
    .await;
    // The deleted Pod answers two more reads. A create before it is gone is a 409, and attaching
    // to it would read its old result instead of creating the second Pod.
    let stub = stub(StubInner {
        pod_on_create: Some(pod_in("Succeeded", &id)),
        gone_after_reads: Some(2),
        log: "{\"coding_result\": {\"status\": \"failed\", \"summary\": \"no source\", \
              \"error\": \"no source\", \"error_code\": \"source_unavailable\"}}\n"
            .to_owned(),
        ..Default::default()
    });
    let executor = worker::sandbox_executor(sandbox_for(&stub).await, db.pool.clone(), None, None);
    let (handle, stop) = spawn_worker(&db.pool, executor);
    let (status, result) = wait_terminal(&db.pool, &id, Duration::from_secs(30)).await;
    let _ = stop.send(());
    handle.await.expect("worker").expect("loop");

    assert_eq!(status, "failed");
    assert!(result.is_none(), "no verdict about the code: {result:?}");
    let (attempts, error): (i32, Value) =
        sqlx::query_as("SELECT attempts, error FROM jobs WHERE id = $1::uuid")
            .bind(&id)
            .fetch_one(&db.pool)
            .await
            .expect("read job");
    // Three attempts are allowed, but this error is retried only once.
    assert_eq!(attempts, 2);
    assert_eq!(error["code"], "source_unavailable");
    assert_eq!(error["message"], "no source");
    assert_eq!(stub.inner.lock().expect("stub lock").created.len(), 2);
    db.finish().await;
}

#[tokio::test]
async fn a_cancel_during_the_transfer_ends_the_job_and_frees_the_archive() {
    let db = TestDb::new().await;
    let (api, workspace) = served_workspace(&db).await;
    let input = json!({"source": {"kind": "workspace", "id": workspace}});
    let id = enqueue(&db.pool, JobKind::Check, input).await;
    let stub = stub(StubInner {
        pod_on_create: Some(pod_in("Running", &id)),
        ..Default::default()
    });
    let (handle, stop, relay) = relay_worker(&db, &stub, &api).await;
    let source = wait_for_pod(&stub).await;
    assert!(relay.held_bytes() > 0);

    let mut transfer = fetch(&source).await;
    assert_eq!(transfer.status(), 200);
    let first = transfer.chunk().await.expect("read").expect("a first part");
    store::cancel_job(&db.pool, TENANT, &id)
        .await
        .expect("cancel");
    let (status, result) = wait_terminal(&db.pool, &id, Duration::from_secs(30)).await;
    assert_eq!(status, "cancelled");
    assert!(result.is_none());
    assert_eq!(relay.held_bytes(), 0);
    assert_eq!(stub.inner.lock().expect("stub lock").deletes.len(), 1);

    // What was already on its way is whole, never a cut archive that looks complete.
    let mut archive = first.to_vec();
    while let Some(chunk) = transfer.chunk().await.expect("read") {
        archive.extend_from_slice(&chunk);
    }
    assert_eq!(source_archive::sha256_hex(&archive), source["sha256"]);
    // A new fetch gets nothing.
    assert_eq!(fetch(&source).await.status(), 503);
    let _ = stop.send(());
    handle.await.expect("worker").expect("loop");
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

/// The six code-intelligence batch kinds run worker-side with no Pod and return the same
/// JSON document (schema, caps, deterministic digest) as the matching workspace route for the
/// same tree. Inline and uploaded sources yield the same graph document too.
#[allow(clippy::too_many_lines)] // reason: one equivalence journey across all five kinds and source forms.
#[tokio::test]
async fn intelligence_batch_jobs_match_the_workspace_routes() {
    let db = TestDb::new().await;
    let ws_tree = tree(INTELLIGENCE_FIXTURE);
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
        &ws_tree,
    )
    .await
    .expect("create workspace");
    let state = app_state(&db.pool);

    let graph_options = json!({
        "analyses": ["cycles", "coupling", "routes", "dead_code", "boundaries"]
    });
    let cases = vec![
        (
            JobKind::Graph,
            "/api/workspaces/graph",
            graph_options,
            "coding.graph/1",
        ),
        (
            JobKind::Architecture,
            "/api/workspaces/architecture",
            json!({}),
            "coding.architecture/1",
        ),
        (
            JobKind::Diagram,
            "/api/workspaces/diagrams",
            json!({
                "diagrams": [
                    {"kind": "class"},
                    {"kind": "component", "formats": ["mermaid", "dot"]},
                    {"kind": "er"},
                    {"kind": "sequence"},
                    {"kind": "package"},
                    {"kind": "use_case"}
                ]
            }),
            "coding.diagram/1",
        ),
        (
            JobKind::Traceability,
            "/api/workspaces/traceability",
            json!({
                "anchors": [{
                    "id": "A1",
                    "kind": "archimate",
                    "symbols": ["run"],
                    "routes": ["GET /api/items"],
                    "verify": ["CI1.1"]
                }]
            }),
            "coding.traceability/1",
        ),
        (
            JobKind::Impact,
            "/api/workspaces/impact",
            json!({
                "paths": ["crates/svc/src/lib.rs"],
                "include_workspace_diff": false
            }),
            "coding.impact/1",
        ),
        (
            JobKind::Redundancy,
            "/api/workspaces/redundancy",
            json!({}),
            "coding.redundancy/1",
        ),
    ];

    let mut expected: Vec<(JobKind, Value, &str, String)> = Vec::new();
    let mut graph_route: Option<Value> = None;
    for (kind, route, options, schema) in cases {
        let mut body = options.clone();
        body["id"] = json!(workspace.id);
        let (status, route_doc) = post_route(&state, route, body).await;
        assert_eq!(status, StatusCode::OK, "{kind:?}: {route_doc}");
        if kind == JobKind::Graph {
            graph_route = Some(route_doc.clone());
        }
        let job_id = enqueue(
            &db.pool,
            kind,
            json!({
                "source": {"kind": "workspace", "id": workspace.id},
                "intelligence": options,
            }),
        )
        .await;
        expected.push((kind, route_doc, schema, job_id));
    }

    // The same fixture through an inline source and an uploaded archive gives the same graph.
    let inline_files: Vec<Value> = INTELLIGENCE_FIXTURE
        .iter()
        .map(|(path, text)| json!({"path": path, "text": text}))
        .collect();
    let inline_id = enqueue(
        &db.pool,
        JobKind::Graph,
        json!({
            "source": {"kind": "inline", "files": inline_files},
            "intelligence": {
                "analyses": ["cycles", "coupling", "routes", "dead_code", "boundaries"]
            },
        }),
    )
    .await;
    let packed: Vec<PackFile> = ws_tree
        .iter()
        .map(|(path, file)| PackFile {
            path: path.clone(),
            data: file.data.clone(),
            executable: file.executable,
            symlink: file.symlink,
        })
        .collect();
    let blob = source_archive::pack(&packed).expect("pack fixture");
    let sha = source_archive::sha256_hex(&blob);
    let upload_id = store::create_source(
        &db.pool,
        TENANT,
        &sha,
        i64::try_from(blob.len()).expect("blob length"),
        i32::try_from(packed.len()).expect("file count"),
        &blob,
    )
    .await
    .expect("store upload source");
    let upload_job = enqueue(
        &db.pool,
        JobKind::Graph,
        json!({
            "source": {"kind": "upload", "id": upload_id},
            "intelligence": {
                "analyses": ["cycles", "coupling", "routes", "dead_code", "boundaries"]
            },
        }),
    )
    .await;

    let stub = stub(StubInner::default());
    let sandbox = sandbox_for(&stub).await;
    let executor = worker::sandbox_executor(
        sandbox,
        db.pool.clone(),
        Some("http://api.test".to_owned()),
        None,
    );
    let (handle, stop) = spawn_worker(&db.pool, executor);
    for (kind, route_doc, schema, job_id) in &expected {
        let (status, result) = wait_terminal(&db.pool, job_id, Duration::from_secs(15)).await;
        assert_eq!(status, "succeeded", "{kind:?}: {result:?}");
        let result = result.expect("result");
        assert_eq!(result["status"], "succeeded", "{kind:?}");
        assert_eq!(result["workspaces"][0]["id"], workspace.id, "{kind:?}");
        assert_eq!(result["workspaces"][0]["revision"], 1, "{kind:?}");
        let document = job_document(result);
        assert_eq!(
            &document, route_doc,
            "{kind:?} job document differs from its workspace route"
        );
        if *kind == JobKind::Graph {
            assert_eq!(document["graph"]["schema"], *schema);
            assert!(
                !document["graph"]["digest"]
                    .as_str()
                    .unwrap_or_default()
                    .is_empty(),
                "{document}"
            );
            assert!(document["analyses"].is_object(), "{document}");
        } else {
            assert_eq!(document["schema"], *schema);
            assert!(
                !document["digest"].as_str().unwrap_or_default().is_empty(),
                "{document}"
            );
        }
    }
    let graph_route = graph_route.expect("graph route response");
    for job_id in [inline_id, upload_job] {
        let (status, result) = wait_terminal(&db.pool, &job_id, Duration::from_secs(15)).await;
        assert_eq!(status, "succeeded", "{result:?}");
        let result = result.expect("result");
        assert!(result.get("workspaces").is_none(), "{result}");
        assert_eq!(job_document(result), graph_route);
    }
    let _ = stop.send(());
    handle.await.expect("worker").expect("loop");
    assert!(
        stub.inner.lock().expect("stub lock").created.is_empty(),
        "code-intelligence batch kinds must never create a Pod"
    );
    db.finish().await;
}

#[tokio::test]
async fn evaluate_passes_test_options_through_to_the_pod_spec() {
    let db = TestDb::new().await;
    for (files, expected_profile, options) in [
        (
            &[
                ("Cargo.toml", "[package]\nname = \"x\"\n"),
                ("src/lib.rs", "pub fn f() {}\n"),
            ][..],
            None,
            json!({"coverage": true}),
        ),
        (
            &[
                ("go.mod", "module example/p\n"),
                ("main.go", "package main\n"),
            ][..],
            Some("go"),
            json!({"coverage": true, "race": true}),
        ),
        (
            &[
                ("package.json", "{\"name\":\"x\"}\n"),
                ("app.test.js", "test('needle', () => {});\n"),
            ][..],
            Some("js"),
            json!({"test_filter": "needle"}),
        ),
    ] {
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
            &tree(files),
        )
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
                "evaluate": {"kind": "test", "changes": []},
                "options": options,
            }),
        )
        .await;
        let (handle, stop) = spawn_worker(&db.pool, executor);
        let (status, result) = wait_terminal(&db.pool, &id, Duration::from_secs(15)).await;
        let _ = stop.send(());
        handle.await.expect("worker").expect("loop");
        assert_eq!(status, "succeeded", "{result:?}");
        let spec = first_pod_spec(&stub);
        assert_eq!(spec["kind"], "test", "{spec}");
        match expected_profile {
            Some(profile) => assert_eq!(spec["input"]["profile"], profile, "{spec}"),
            None => assert!(spec["input"].get("profile").is_none(), "{spec}"),
        }
        for (key, value) in options.as_object().expect("options object") {
            assert_eq!(
                &spec["input"]["options"][key.as_str()],
                value,
                "option {key} must reach the Pod: {spec}"
            );
        }
        let (meta, _) = workspace_store::load_snapshot(&db.pool, TENANT, &workspace.id)
            .await
            .expect("snapshot");
        assert_eq!(meta.revision, 1, "evaluate never mutates the workspace");
    }
    db.finish().await;
}

/// The repository's pinned toolchain channel; the synthetic fixture bumps to it so the bumped
/// workspace matches the toolchain a real check job uses.
fn repo_toolchain_channel() -> String {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("rust-toolchain.toml"),
    )
    .expect("read rust-toolchain.toml");
    text.lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("channel")
                .and_then(|rest| rest.trim().strip_prefix('='))
                .map(|value| value.trim().trim_matches('"').to_owned())
        })
        .expect("rust-toolchain.toml names a channel")
}

/// A synthetic Rust workspace with `rust-toolchain.toml`, Dockerfiles carrying
/// `ARG RUST_TOOLCHAIN`, README and test-fixture references is bumped through the workspace edit
/// API, checked by a queued `check` job, and a `dependency_upgrade` latest job is accepted.
#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one end-to-end API/jobs journey over edits, check and upgrade submit.
async fn toolchain_bump_through_workspace_edits_is_checked_by_jobs() {
    let db = TestDb::new().await;
    let state = app_state(&db.pool);
    let channel = repo_toolchain_channel();
    let old = "1.99.0";
    let toolchain = format!(
        "[toolchain]\nchannel = \"{old}\"\ncomponents = [\"rustfmt\", \"clippy\"]\nprofile = \"minimal\"\n"
    );
    let dockerfile = format!("ARG RUST_TOOLCHAIN={old}\nFROM debian:13-slim\n");
    let runner_dockerfile = format!("ARG RUST_TOOLCHAIN={old}\n");
    let fixture = format!("const FIXTURE_TOOLCHAIN: &str = \"{old}\";\n");
    let readme = format!("Rust {old} is pinned in rust-toolchain.toml.\n");
    let ws_tree = tree(&[
        ("rust-toolchain.toml", toolchain.as_str()),
        ("Dockerfile", dockerfile.as_str()),
        ("images/runner-base/Dockerfile", runner_dockerfile.as_str()),
        ("tests/fixtures/toolchain.txt", fixture.as_str()),
        ("README.md", readme.as_str()),
        (
            "Cargo.toml",
            "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        (
            "Cargo.lock",
            "version = 4\n\n[[package]]\nname = \"sample\"\nversion = \"0.1.0\"\n",
        ),
        (
            "src/lib.rs",
            "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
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

    let new_toolchain = toolchain.replace(old, channel.as_str());
    let new_dockerfile = dockerfile.replace(old, channel.as_str());
    let new_runner_dockerfile = runner_dockerfile.replace(old, channel.as_str());
    let new_fixture = fixture.replace(old, channel.as_str());
    let new_readme = readme.replace(old, channel.as_str());
    let (status, applied) = post_route(
        &state,
        "/api/workspaces/apply",
        json!({
            "id": workspace.id,
            "expected_revision": 1,
            "ops": [
                {"op": "edit", "path": "rust-toolchain.toml", "old_text": format!("channel = \"{old}\""), "new_text": format!("channel = \"{channel}\"")},
                {"op": "edit", "path": "Dockerfile", "old_text": format!("ARG RUST_TOOLCHAIN={old}"), "new_text": format!("ARG RUST_TOOLCHAIN={channel}")},
                {"op": "edit", "path": "images/runner-base/Dockerfile", "old_text": format!("ARG RUST_TOOLCHAIN={old}"), "new_text": format!("ARG RUST_TOOLCHAIN={channel}")},
                {"op": "edit", "path": "tests/fixtures/toolchain.txt", "old_text": format!("\"{old}\""), "new_text": format!("\"{channel}\"")},
                {"op": "edit", "path": "README.md", "old_text": old, "new_text": channel, "replace_all": true}
            ]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    assert_eq!(applied["revision"], 2, "{applied}");
    let outcomes = applied["results"].as_array().expect("op results");
    assert_eq!(outcomes.len(), 5, "{applied}");
    let (meta, snapshot) = workspace_store::load_snapshot(&db.pool, TENANT, &workspace.id)
        .await
        .expect("snapshot");
    assert_eq!(meta.revision, 2);
    assert_eq!(
        snapshot["rust-toolchain.toml"].data.as_slice(),
        new_toolchain.as_bytes()
    );
    assert_eq!(
        snapshot["Dockerfile"].data.as_slice(),
        new_dockerfile.as_bytes()
    );
    assert_eq!(
        snapshot["images/runner-base/Dockerfile"].data.as_slice(),
        new_runner_dockerfile.as_bytes()
    );
    assert_eq!(
        snapshot["tests/fixtures/toolchain.txt"].data.as_slice(),
        new_fixture.as_bytes()
    );
    assert_eq!(snapshot["README.md"].data.as_slice(), new_readme.as_bytes());

    let (status, created) = post_route(
        &state,
        "/api/jobs",
        json!({
            "kind": "check",
            "input": {
                "source": {"kind": "workspace", "id": workspace.id, "revision": 2},
                "profile": "rust"
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{created}");
    let check_id = created["id"].as_str().expect("check job id").to_owned();

    let stub = succeeded_stub();
    let sandbox = sandbox_for(&stub).await;
    let executor = worker::sandbox_executor(
        sandbox,
        db.pool.clone(),
        Some("http://api.test".to_owned()),
        None,
    );
    let (handle, stop) = spawn_worker(&db.pool, executor);
    let (status, result) = wait_terminal(&db.pool, &check_id, Duration::from_secs(15)).await;
    let _ = stop.send(());
    handle.await.expect("worker").expect("loop");
    assert_eq!(status, "succeeded", "{result:?}");
    let spec = first_pod_spec(&stub);
    assert_eq!(spec["kind"], "check");
    // `rust` is the default profile: `JobInput.profile` is omitted from the wire and the Pod
    // spec for Rust (`skip_serializing_if = "Profile::is_rust"`, the mixed-rollout contract),
    // and the runner parses the absent key back as Rust.
    assert!(
        spec["input"].get("profile").is_none(),
        "the default rust profile is omitted from the wire: {spec}"
    );
    let parsed = coding::runner::spec::RunnerSpec::from_json(&spec.to_string())
        .expect("the Pod spec parses as a runner spec");
    assert_eq!(parsed.input.profile, coding::domain::Profile::Rust);
    let source_id = spec["input"]["source"]["id"].as_str().expect("source id");
    let token = spec["input"]["source"]["token"]
        .as_str()
        .expect("source token");
    let blob = store::source_blob(&db.pool, source_id, token)
        .await
        .expect("read snapshot")
        .expect("snapshot exists");
    let entries = source_archive::read_entries(&blob).expect("valid snapshot");
    let toolchain_entry = entries
        .iter()
        .find(|entry| entry.path == "rust-toolchain.toml")
        .expect("toolchain in snapshot");
    assert_eq!(toolchain_entry.data.as_slice(), new_toolchain.as_bytes());
    let dockerfile_entry = entries
        .iter()
        .find(|entry| entry.path == "Dockerfile")
        .expect("Dockerfile in snapshot");
    assert_eq!(dockerfile_entry.data.as_slice(), new_dockerfile.as_bytes());

    // The job API accepts the extended input: apply with mode latest.
    let (status, created) = post_route(
        &state,
        "/api/jobs",
        json!({
            "kind": "dependency_upgrade",
            "input": {
                "source": {"kind": "workspace", "id": workspace.id, "revision": 2},
                "profile": "rust",
                "upgrade": {"apply": true, "mode": "latest"}
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{created}");
    let upgrade_id = created["id"].as_str().expect("upgrade job id");
    let input: Value = sqlx::query_scalar("SELECT input FROM jobs WHERE id = $1::uuid")
        .bind(upgrade_id)
        .fetch_one(&db.pool)
        .await
        .expect("read stored input");
    assert_eq!(input["upgrade"]["apply"], true);
    assert_eq!(input["upgrade"]["mode"], "latest");

    // An unknown mode is refused at job creation with the input-error envelope.
    let (status, rejected) = post_route(
        &state,
        "/api/jobs",
        json!({
            "kind": "dependency_upgrade",
            "input": {
                "source": {"kind": "inline", "files": [{"path": "Cargo.toml", "text": "[package]\nname = \"x\"\n"}]},
                "upgrade": {"apply": true, "mode": "publish"}
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
    assert_eq!(rejected["error"]["code"], "invalid_job_input");

    db.finish().await;
}

/// Run one job whose Pod printed `log` before its result line, and return the job's result.
async fn result_with_log(log: impl Fn(&str) -> String) -> Value {
    let db = TestDb::new().await;
    let stub = stub(StubInner {
        pod_on_create: Some(json!({ "status": { "phase": "Running" } })),
        ..Default::default()
    });
    let (id, handle, stop) = running_job(&db, &stub).await;
    {
        let mut inner = stub.inner.lock().expect("stub lock");
        inner.log = format!(
            "{}{{\"coding_result\": {{\"status\": \"succeeded\", \"summary\": \"ok\"}}}}\n",
            log(&id)
        );
        inner.pod.as_mut().expect("pod")["status"] = json!({ "phase": "Succeeded" });
    }
    let (status, result) = wait_terminal(&db.pool, &id, Duration::from_secs(30)).await;
    let _ = stop.send(());
    handle.await.expect("worker").expect("loop");
    assert_eq!(status, "succeeded", "{result:?}");
    db.finish().await;
    result.expect("result")
}

#[tokio::test]
async fn a_log_is_called_complete_only_when_it_shows_its_beginning() {
    let whole = result_with_log(|id| format!("== coding job {id}\nPASS a::b\n")).await;
    assert_eq!(whole["log"]["truncated"], false, "{whole}");
    let rotated = result_with_log(|_| "PASS a::b\n".to_owned()).await;
    assert_eq!(rotated["log"]["truncated"], Value::Null, "{rotated}");
    let cut =
        result_with_log(|id| format!("== coding job {id}\n{}", "PASS a::b\n".repeat(2 << 20)))
            .await;
    assert_eq!(cut["log"]["truncated"], true, "the log is over every cap");
}

/// The upload capability in the Pod spec of a `command` job.
async fn command_files_upload(mutates: bool) -> Value {
    let db = TestDb::new().await;
    let (api, workspace) = served_workspace(&db).await;
    let input = json!({
        "source": {"kind": "workspace", "id": workspace},
        "command": {"argv": ["bash", "gen.sh"], "mutates": mutates},
    });
    enqueue(&db.pool, JobKind::Command, input).await;
    let stub = succeeded_stub();
    let executor =
        worker::sandbox_executor(sandbox_for(&stub).await, db.pool.clone(), Some(api), None);
    let (handle, stop) = spawn_worker(&db.pool, executor);
    let _source = wait_for_pod(&stub).await;
    let _ = stop.send(());
    handle.await.expect("worker").expect("loop");
    let upload = first_pod_spec(&stub)["files_upload"].clone();
    db.finish().await;
    upload
}

#[tokio::test]
async fn a_mutating_command_job_can_upload_a_large_change_set() {
    assert!(command_files_upload(true).await.is_object());
    assert!(command_files_upload(false).await.is_null());
}

#[tokio::test]
async fn only_old_runner_logs_expire_and_a_read_says_so() {
    let db = TestDb::new().await;
    let artifact = |kind: &str| store::NewJobArtifact {
        kind: kind.to_owned(),
        source_key: String::new(),
        format: "coding.log/1".to_owned(),
        encoding: "gzip+base64".to_owned(),
        sha256: "0".repeat(64),
        bytes: 3,
        compressed_bytes: 3,
        data: "eHl6".to_owned(),
    };
    let mut jobs = Vec::new();
    for age_days in [40, 35, 31, 1] {
        let id = enqueue(&db.pool, JobKind::Check, json!({})).await;
        for kind in ["runner_log", "duplication_report"] {
            store::upsert_job_artifact(&db.pool, &id, TENANT, &artifact(kind))
                .await
                .expect("store artifact");
        }
        sqlx::query(
            "UPDATE job_artifacts SET created_at = now() - make_interval(days => $2)
             WHERE job_id = $1::uuid",
        )
        .bind(&id)
        .bind(age_days)
        .execute(&db.pool)
        .await
        .expect("age the artifacts");
        jobs.push(id);
    }
    let data = |id: String, kind: &'static str| {
        let pool = db.pool.clone();
        async move {
            store::get_job_artifact(&pool, TENANT, &id, kind, "")
                .await
                .expect("read")
                .expect("the row stays")
                .data
        }
    };
    let month = 30 * 24 * 60 * 60;
    // Oldest first and bounded, then the rest, then nothing.
    for expected in [2, 1, 0] {
        let expired = store::expire_runner_logs(&db.pool, month, 2)
            .await
            .expect("expire");
        assert_eq!(expired, expected);
        if expected == 2 {
            assert_eq!(data(jobs[2].clone(), "runner_log").await, "eHl6");
        }
    }
    for (index, id) in jobs.iter().enumerate() {
        let log = data(id.clone(), "runner_log").await;
        assert_eq!(log.is_empty(), index < 3, "job {index}");
        assert_eq!(data(id.clone(), "duplication_report").await, "eHl6");
    }

    let (status, body) = post_route(
        &app_state(&db.pool),
        "/api/jobs/artifacts",
        json!({"id": jobs[0], "kind": "runner_log"}),
    )
    .await;
    assert_eq!(status, StatusCode::GONE, "{body}");
    assert!(body.to_string().contains("artifact_expired"), "{body}");
    db.finish().await;
}

// ── What is checked and recorded when a job is submitted ──────────────────────────────────

/// A workspace with these files, at revision 1.
async fn workspace_with(pool: &PgPool, files: &[(&str, &str)]) -> String {
    let base = NewWorkspaceBase {
        kind: "empty",
        repo: None,
        git_ref: None,
        commit: None,
    };
    workspace_store::create(pool, TENANT, None, base, &tree(files))
        .await
        .expect("create workspace")
        .id
}

const CRATE: &[(&str, &str)] = &[
    ("Cargo.toml", "[package]\nname = \"x\"\n"),
    ("src/lib.rs", "pub fn f() {}\n"),
];

async fn submit(state: &AppState, kind: &str, input: Value) -> (StatusCode, Value) {
    post_route(state, "/api/jobs", json!({"kind": kind, "input": input})).await
}

async fn job_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM jobs")
        .fetch_one(pool)
        .await
        .expect("count jobs")
}

async fn upload(pool: &PgPool, files: &[(&str, &str)], recorded: bool) -> String {
    let packed: Vec<PackFile> = files
        .iter()
        .map(|(path, text)| PackFile {
            path: (*path).to_owned(),
            data: text.as_bytes().to_vec(),
            executable: false,
            symlink: false,
        })
        .collect();
    let blob = source_archive::pack(&packed).expect("pack");
    let (manifest, landmarks) =
        source_archive::validate_with_landmarks(&blob).expect("a valid archive");
    let source = store::UploadedSource {
        sha256: &source_archive::sha256_hex(&blob),
        bytes: i64::try_from(blob.len()).expect("size"),
        files: i32::try_from(manifest.files).expect("files"),
        landmarks: recorded.then_some(landmarks),
    };
    store::create_uploaded_source(pool, TENANT, &source, &blob)
        .await
        .expect("store the upload")
}

#[tokio::test]
async fn ps6_a_missing_marker_is_refused_for_every_known_source() {
    let db = TestDb::new().await;
    let state = app_state(&db.pool);
    let files: &[(&str, &str)] = &[
        ("pyproject.toml", "[project]\n"),
        ("crates/deep/inner/Cargo.toml", "[package]\n"),
        ("crates/alpha/Cargo.toml", "[package]\n"),
    ];
    let inline: Vec<Value> = files
        .iter()
        .map(|(path, text)| json!({"path": path, "text": text}))
        .collect();
    let sources = [
        json!({"kind": "workspace", "id": workspace_with(&db.pool, files).await}),
        json!({"kind": "inline", "files": inline}),
        json!({"kind": "upload", "id": upload(&db.pool, files, true).await}),
    ];
    for source in &sources {
        for kind in ["test", "lint", "check", "build"] {
            let (status, body) = submit(&state, kind, json!({"source": source})).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{kind} {source}: {body}");
            let error = &body["error"];
            assert_eq!(error["code"], "profile_marker_missing", "{body}");
            let details = &error["details"];
            assert_eq!(details["expected_files"], json!(["Cargo.toml"]), "{body}");
            assert_eq!(details["matching_profiles"], json!(["python"]), "{body}");
            assert_eq!(
                details["candidate_roots"],
                json!(["crates/alpha", "crates/deep/inner"]),
                "{body}"
            );
            let message = error["message"].as_str().expect("message");
            for part in ["Cargo.toml", "python", "crates/alpha"] {
                assert!(message.contains(part), "{part}: {message}");
            }
        }
        // The profile that matches, and the directory that was proposed, are accepted.
        let (status, body) = submit(
            &state,
            "lint",
            json!({"source": source, "profile": "python"}),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        let rooted = |root: &str| {
            json!({"sources": [
                {"name": "target", "profile": "rust", "source": source, "root": root}
            ]})
        };
        let (status, body) = submit(&state, "lint", rooted("crates/alpha")).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        let (status, body) = submit(&state, "lint", rooted("crates")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["details"]["root"], "crates", "{body}");
    }
    assert_eq!(
        job_count(&db.pool).await,
        6,
        "a refused submission stores no job"
    );
    db.finish().await;
}

#[tokio::test]
async fn ps6_an_uploaded_archive_records_its_marker_files() {
    let db = TestDb::new().await;
    let state = app_state(&db.pool);
    let blob = source_archive::pack(&[PackFile {
        path: "sub/go.mod".to_owned(),
        data: b"module x\n".to_vec(),
        executable: false,
        symlink: false,
    }])
    .expect("pack");
    let response = coding::app(state.clone())
        .oneshot(
            Request::post("/api/sources")
                .header("content-type", "application/gzip")
                .header("x-tenant-id", TENANT)
                .body(Body::from(blob))
                .expect("request"),
        )
        .await
        .expect("route");
    assert_eq!(response.status(), StatusCode::CREATED);
    let id: String = sqlx::query_scalar("SELECT id::text FROM sources WHERE landmarks = $1")
        .bind(vec!["sub/go.mod".to_owned()])
        .fetch_one(&db.pool)
        .await
        .expect("the recorded marker");
    let (status, body) = submit(
        &state,
        "test",
        json!({"source": {"kind": "upload", "id": id}, "profile": "go"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["details"]["candidate_roots"], json!(["sub"]));
    db.finish().await;
}

#[tokio::test]
async fn ps6_an_evaluation_is_checked_unless_its_changes_or_detection_decide() {
    let db = TestDb::new().await;
    let state = app_state(&db.pool);
    let id = workspace_with(&db.pool, &[("README.md", "x\n")]).await;
    let evaluate =
        |spec: Value| json!({"source": {"kind": "workspace", "id": id}, "evaluate": spec});
    let write = |path: &str| json!([{"op": "write", "path": path, "text": "x"}]);
    let (status, body) = submit(
        &state,
        "evaluate",
        evaluate(json!({"profile": "rust", "changes": write("src/lib.rs")})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "profile_marker_missing", "{body}");
    for spec in [
        json!({"profile": "rust", "changes": write("Cargo.toml")}),
        json!({"changes": write("src/lib.rs")}),
    ] {
        let (status, body) = submit(&state, "evaluate", evaluate(spec)).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    }
    db.finish().await;
}

#[tokio::test]
async fn ps5_a_build_selection_is_refused_at_submission_while_it_is_off() {
    let db = TestDb::new().await;
    let state = app_state(&db.pool);
    let id = workspace_with(&db.pool, CRATE).await;
    let source = json!({"kind": "workspace", "id": id});
    let (status, body) = submit(
        &state,
        "test",
        json!({"source": source, "options": {"packages": ["x"]}}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "sandbox_not_configured", "{body}");
    assert_eq!(body["error"]["retryable"], false, "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains(coding::sandbox::BUILD_SELECTION_ENV)),
        "{body}"
    );
    assert_eq!(job_count(&db.pool).await, 0);
    let (status, body) = submit(&state, "test", json!({"source": source})).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    db.finish().await;
}

#[tokio::test]
async fn ps2_a_package_the_tree_does_not_define_is_refused_at_submission() {
    let db = TestDb::new().await;
    let files: &[(&str, &str)] = &[
        ("Cargo.toml", "[workspace]\nmembers = [\"alpha\"]\n"),
        (
            "alpha/Cargo.toml",
            "[package]\nname = \"alpha\"\n[dependencies]\nserde = \"1\"\n",
        ),
    ];
    let inline: Vec<Value> = files
        .iter()
        .map(|(path, text)| json!({"path": path, "text": text}))
        .collect();
    let stored = json!({"kind": "workspace", "id": workspace_with(&db.pool, files).await});
    let uploaded = json!({"kind": "upload", "id": upload(&db.pool, files, true).await});
    let mut connection = db.pool.acquire().await.expect("connection");
    // (source, package, whether the submission can tell that it does not exist)
    for (source, package, refused) in [
        (&stored, "alpha", false),
        (&stored, "serde", true),
        (&json!({"kind": "inline", "files": inline}), "alhpa", true),
        (&uploaded, "serde", false),
    ] {
        let input: coding::domain::JobInput = serde_json::from_value(json!({
            "source": source, "options": {"packages": [package]}
        }))
        .expect("input");
        let admitted =
            coding::submission::admit_with(&mut connection, TENANT, JobKind::Build, &input, true)
                .await;
        match admitted {
            Ok(_) => assert!(!refused, "{package} in {source}"),
            Err(error) => {
                assert!(refused, "{package} in {source}: {error}");
                let text = error.to_string();
                assert!(text.contains(package), "{text}");
            }
        }
    }
    drop(connection);
    db.finish().await;
}

#[tokio::test]
async fn ps7_a_source_that_cannot_be_looked_into_is_still_accepted() {
    let db = TestDb::new().await;
    let state = app_state(&db.pool);
    let unknown = upload(&db.pool, &[("README.md", "x\n")], false).await;
    let (status, body) = submit(
        &state,
        "test",
        json!({"source": {"kind": "upload", "id": unknown}}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");

    // A git source needs a tenant with an allowlisted repository, so this one goes past the route.
    let input: coding::domain::JobInput = serde_json::from_value(json!({
        "source": {"kind": "git", "url": "https://github.com/o/r", "ref": "main"}
    }))
    .expect("input");
    let mut db_connection = db.pool.acquire().await.expect("connection");
    coding::submission::admit(&mut db_connection, TENANT, JobKind::Test, &input)
        .await
        .expect("a git tree is not known at submission");
    drop(db_connection);

    // A root behind a symlink cannot be judged from the file names.
    let mut linked = tree(&[("packages/a/Cargo.toml", "[package]\n")]);
    linked.insert(
        "crates".to_owned(),
        TreeFile {
            data: b"packages".to_vec(),
            executable: false,
            symlink: true,
        },
    );
    let base = NewWorkspaceBase {
        kind: "empty",
        repo: None,
        git_ref: None,
        commit: None,
    };
    let id = workspace_store::create(&db.pool, TENANT, None, base, &linked)
        .await
        .expect("create workspace")
        .id;
    let (status, body) = submit(
        &state,
        "lint",
        json!({"sources": [{
            "name": "target", "profile": "rust", "root": "crates/a",
            "source": {"kind": "workspace", "id": id}
        }]}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    db.finish().await;
}

/// Run one queued job on a worker with a stub cluster; returns its result and the archive its Pod
/// was given.
async fn run_queued(db: &TestDb, id: &str) -> (Value, Vec<PackFile>) {
    let stub = succeeded_stub();
    let sandbox = sandbox_for(&stub).await;
    let executor = worker::sandbox_executor(
        sandbox,
        db.pool.clone(),
        Some("http://api.test".to_owned()),
        None,
    );
    let (handle, stop) = spawn_worker(&db.pool, executor);
    let (status, result) = wait_terminal(&db.pool, id, Duration::from_secs(15)).await;
    let _ = stop.send(());
    handle.await.expect("worker").expect("loop");
    assert_eq!(status, "succeeded", "{result:?}");
    let blob = archive_of_pod(db, &stub, 0).await;
    let entries = source_archive::read_entries(&blob).expect("a valid archive");
    (result.expect("result"), entries)
}

#[tokio::test]
async fn ps8_a_reading_job_runs_the_revision_it_was_submitted_with() {
    let db = TestDb::new().await;
    let state = app_state(&db.pool);
    for (kind, pin) in [("test", None), ("lint", Some(1)), ("evaluate", None)] {
        let workspace = workspace_with(&db.pool, CRATE).await;
        let mut input = json!({"source": {"kind": "workspace", "id": workspace}});
        if let Some(pin) = pin {
            input["source"]["revision"] = json!(pin);
        }
        if kind == "evaluate" {
            input["evaluate"] = json!({"expected_revision": 1});
        }
        let (status, job) = submit(&state, kind, input).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{job}");
        assert_eq!(edit_workspace(&db.pool, &workspace).await, 2);

        let (result, entries) = run_queued(&db, job["id"].as_str().expect("id")).await;
        assert_eq!(result["workspaces"][0]["revision"], 1, "{kind}: {result}");
        let paths: Vec<&str> = entries.iter().map(|entry| entry.path.as_str()).collect();
        assert_eq!(paths, ["Cargo.toml", "src/lib.rs"], "{kind}");
    }
    db.finish().await;
}

#[tokio::test]
async fn ps8_a_job_without_a_pod_runs_the_submitted_revision_too() {
    let db = TestDb::new().await;
    let state = app_state(&db.pool);
    let workspace = workspace_with(&db.pool, CRATE).await;
    let source = json!({"kind": "workspace", "id": workspace, "revision": 1});
    let (status, graph) = submit(&state, "graph", json!({"source": source})).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{graph}");
    let (status, hunt) = submit(
        &state,
        "hunt",
        json!({"source": source, "hunt": {"profile": "rust"}}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{hunt}");
    edit_workspace(&db.pool, &workspace).await;

    let stub = succeeded_stub();
    let sandbox = sandbox_for(&stub).await;
    let executor = worker::sandbox_executor(sandbox, db.pool.clone(), None, None);
    let (handle, stop) = spawn_worker(&db.pool, executor);
    for job in [&graph, &hunt] {
        let id = job["id"].as_str().expect("id");
        let (status, result) = wait_terminal(&db.pool, id, Duration::from_secs(15)).await;
        assert_eq!(status, "succeeded", "{job}: {result:?}");
        assert_eq!(
            result.expect("result")["workspaces"][0]["revision"],
            1,
            "{job}"
        );
    }
    let _ = stop.send(());
    handle.await.expect("worker").expect("loop");
    db.finish().await;
}

#[tokio::test]
async fn ps8_the_dependency_cache_ref_is_the_one_of_the_submitted_revision() {
    let db = TestDb::new().await;
    let state = app_state(&db.pool);
    let workspace = workspace_with(&db.pool, CRATE).await;
    let source = json!({"kind": "workspace", "id": workspace});
    let (_, job) = submit(&state, "test", json!({"source": source})).await;
    let claim = store::JobClaim {
        id: job["id"].as_str().expect("id").to_owned(),
        tenant_id: TENANT.to_owned(),
        kind: JobKind::Test,
        workspace_id: None,
        input: json!({"source": source}),
        timeout_seconds: 900,
        attempts: 1,
        shutdowns: 0,
        tier: coding::job_tier::JobTier::Heavy,
        escalated: false,
        lease_owner: store::LeaseOwner::new("w/cache"),
    };
    let prepared = [json!({"id": workspace, "revision": 1})];
    let ref_now = async || {
        coding::dependency_cache::workspace_ref(&db.pool, &claim, &prepared)
            .await
            .expect("query")
    };
    let before = ref_now().await;
    assert!(before.is_some());
    edit_workspace(&db.pool, &workspace).await;
    assert_eq!(ref_now().await, before);
    db.finish().await;
}

#[tokio::test]
async fn ps8_a_revision_that_does_not_exist_is_not_an_empty_tree() {
    let db = TestDb::new().await;
    let workspace = workspace_with(&db.pool, CRATE).await;
    let Err(error) = Transfer::new(None, None)
        .load_tree(&db.pool, TENANT, &workspace, Some(7))
        .await
    else {
        panic!("revision 7 does not exist");
    };
    assert_eq!(error.code(), "revision_not_found");
    db.finish().await;
}

#[tokio::test]
async fn ps9_a_pin_that_is_already_stale_is_refused_at_submission() {
    let db = TestDb::new().await;
    let state = app_state(&db.pool);
    let workspace = workspace_with(&db.pool, CRATE).await;
    let pinned = json!({"kind": "workspace", "id": workspace, "revision": 1});
    let request = json!({
        "kind": "test",
        "input": {"source": pinned},
        "idempotency_key": "ps9"
    });
    let (status, first) = post_route(&state, "/api/jobs", request.clone()).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{first}");
    edit_workspace(&db.pool, &workspace).await;

    let unpinned = json!({"kind": "workspace", "id": workspace});
    let slices = json!([
        {"name": "target", "profile": "rust", "source": unpinned},
        {"name": "other", "profile": "rust", "source": unpinned}
    ]);
    for (kind, input) in [
        ("test", json!({"source": pinned})),
        ("format", json!({"source": pinned})),
        ("graph", json!({"source": pinned})),
        (
            "evaluate",
            json!({"source": unpinned, "evaluate": {"expected_revision": 1}}),
        ),
        (
            "evaluate",
            json!({"sources": slices, "evaluate": {"expected_revision": 1}}),
        ),
    ] {
        let (status, body) = submit(&state, kind, input).await;
        assert_eq!(status, StatusCode::CONFLICT, "{kind}: {body}");
        assert_eq!(body["error"]["code"], "revision_conflict", "{kind}: {body}");
        assert_eq!(body["error"]["details"]["current_revision"], 2, "{body}");
    }
    assert_eq!(job_count(&db.pool).await, 1);

    let (status, replay) = post_route(&state, "/api/jobs", request).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{replay}");
    assert_eq!(replay["id"], first["id"]);
    db.finish().await;
}

/// The status and error of a job.
async fn job_state(pool: &PgPool, id: &str) -> (String, Option<Value>) {
    sqlx::query_as("SELECT status, error FROM jobs WHERE id = $1::uuid")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read job")
}

#[allow(clippy::too_many_lines)] // reason: one queue journey over every writing kind.
#[tokio::test]
async fn ps10_a_pinned_writing_job_fails_while_it_still_waits() {
    let db = TestDb::new().await;
    let state = app_state(&db.pool);
    let workspace = workspace_with(&db.pool, CRATE).await;
    // One job holds the only slot for as long as this test runs.
    let blocker = submit(
        &state,
        "test",
        json!({"source": {"kind": "workspace", "id": workspace}}),
    )
    .await
    .1;
    let started = Arc::new(tokio::sync::Notify::new());
    let executor: Box<worker::JobExecutor> = {
        let started = Arc::clone(&started);
        Box::new(move |_claim: store::JobClaim| -> worker::ExecutorFuture {
            started.notify_one();
            Box::pin(std::future::pending())
        })
    };
    let worker = tokio::spawn(worker::run_with(
        db.pool.clone(),
        "w-pins".to_owned(),
        std::future::pending(),
        WorkerSettings {
            reap_interval: Duration::from_millis(50),
            ..fast_settings()
        },
        executor,
    ));
    started.notified().await;

    let pinned = json!({"kind": "workspace", "id": workspace, "revision": 1});
    let mut writing = Vec::new();
    for (kind, input) in [
        ("format", json!({"source": pinned})),
        ("lock", json!({"source": pinned})),
        (
            "dependency_upgrade",
            json!({"source": pinned, "upgrade": {"apply": true}}),
        ),
        (
            "command",
            json!({"source": pinned, "command": {"argv": ["cargo", "metadata"], "mutates": true}}),
        ),
    ] {
        let (status, job) = submit(&state, kind, input).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{kind}: {job}");
        writing.push(job["id"].as_str().expect("id").to_owned());
    }
    let kept = [
        (
            "format",
            json!({"source": {"kind": "workspace", "id": workspace}}),
        ),
        ("lint", json!({"source": pinned})),
    ];
    let mut unaffected = Vec::new();
    for (kind, input) in kept {
        let (status, job) = submit(&state, kind, input).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{kind}: {job}");
        unaffected.push(job["id"].as_str().expect("id").to_owned());
    }
    // Let a sweep pass: nothing has moved, so nothing may fail.
    tokio::time::sleep(Duration::from_millis(200)).await;
    for id in &writing {
        assert_eq!(job_state(&db.pool, id).await.0, "queued");
    }

    edit_workspace(&db.pool, &workspace).await;
    for id in &writing {
        wait_terminal(&db.pool, id, Duration::from_secs(10)).await;
        let (status, error) = job_state(&db.pool, id).await;
        assert_eq!(status, "failed");
        let error = error.expect("an error");
        assert_eq!(error["code"], "revision_conflict", "{error}");
        assert_eq!(error["details"]["current_revision"], 2, "{error}");
        assert_eq!(error["retryable"], false, "{error}");
        let (status, job) = {
            let body = json!({"id": id});
            post_route(&state, "/api/jobs/status", body).await
        };
        assert_eq!(status, StatusCode::OK, "{job}");
        assert_eq!(job["error"]["code"], "revision_conflict", "{job}");
    }
    for id in &unaffected {
        assert_eq!(job_state(&db.pool, id).await.0, "queued");
    }
    let blocker = blocker["id"].as_str().expect("id").to_owned();
    assert_eq!(job_state(&db.pool, &blocker).await.0, "running");
    worker.abort();
    let _ = worker.await;
    db.finish().await;
}

#[tokio::test]
async fn ps10_an_unpinned_writing_job_runs_on_the_workspace_as_it_is() {
    let db = TestDb::new().await;
    let state = app_state(&db.pool);
    let workspace = workspace_with(&db.pool, CRATE).await;
    let (status, job) = submit(
        &state,
        "format",
        json!({"source": {"kind": "workspace", "id": workspace}}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{job}");
    edit_workspace(&db.pool, &workspace).await;
    let (result, entries) = run_queued(&db, job["id"].as_str().expect("id")).await;
    assert_eq!(result["workspaces"][0]["revision"], 2, "{result}");
    assert!(entries.iter().any(|entry| entry.path == "added.txt"));
    db.finish().await;
}

#[tokio::test]
async fn ps10_a_delivery_with_a_moved_pin_ends_and_an_attempted_job_does_not() {
    let db = TestDb::new().await;
    let workspace = workspace_with(&db.pool, CRATE).await;
    let pinned = json!({"kind": "workspace", "id": workspace, "revision": 1});
    let delivery = enqueue(
        &db.pool,
        JobKind::GithubOp,
        json!({"source": pinned, "output": {"repo": "o/r", "title": "t"}}),
    )
    .await;
    let attempted = enqueue(&db.pool, JobKind::Format, json!({"source": pinned})).await;
    store::keep_job_workspace_revision(&db.pool, &attempted, &workspace, 1)
        .await
        .expect("record the first attempt");
    assert_eq!(store::fail_moved_pins(&db.pool).await.expect("sweep"), 0);
    edit_workspace(&db.pool, &workspace).await;
    assert_eq!(store::fail_moved_pins(&db.pool).await.expect("sweep"), 1);
    assert_eq!(job_state(&db.pool, &delivery).await.0, "failed");
    assert_eq!(job_state(&db.pool, &attempted).await.0, "queued");
    db.finish().await;
}
