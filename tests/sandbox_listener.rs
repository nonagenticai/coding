//! The listener for job Pods: only its four routes, each bound to one job by its token.
//!
//! `TEST_DATABASE_URL` is REQUIRED for the token tests: they fail closed, never skip.

use std::path::{Path, PathBuf};

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::response::Response;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;

use coding::domain::JobKind;
use coding::runner::exec::{self, Cancellation};
use coding::runner::result::Status;
use coding::runner::spec::RunnerSpec;
use coding::workspace::sha256_hex;
use coding::{sandbox_listener, store};

const SOURCE: &str = "/api/sources/{id}/blob";
const FILES: &str = "/api/jobs/files/upload";
const ARTIFACT: &str = "/api/jobs/artifacts/upload";
const BUILD: &str = "/api/jobs/dev-env-build/upload";
const SOME_ID: &str = "11111111-1111-4111-8111-111111111111";

/// A pool that never connects: a request that reaches a handler's query fails with a 500.
fn detached_pool() -> PgPool {
    PgPoolOptions::new()
        .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
        .expect("lazy pool")
}

async fn database() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point at a real Postgres: these tests never skip");
    let pool = coding::db::connect(&url).await.expect("connect");
    coding::db::migrate(&pool).await.expect("migrate");
    pool
}

async fn body(response: Response) -> Vec<u8> {
    let collected = response.into_body().collect().await.expect("body");
    collected.to_bytes().to_vec()
}

#[tokio::test]
async fn every_other_api_route_is_unknown_with_and_without_a_tenant() {
    let router = sandbox_listener::router(detached_pool());
    let spec = serde_json::to_value(coding::openapi()).expect("openapi");
    let mut unknown: Vec<(Method, String)> = vec![
        (Method::POST, "/mcp".to_owned()),
        (Method::GET, "/api/openapi.json".to_owned()),
        (Method::GET, "/docs/openapi.json".to_owned()),
    ];
    let mut served = 0;
    for (path, item) in spec["paths"].as_object().expect("paths") {
        if [SOURCE, FILES, ARTIFACT, BUILD].contains(&path.as_str()) {
            served += 1;
            continue;
        }
        for method in item.as_object().expect("path item").keys() {
            if let Ok(method) = method.to_uppercase().parse::<Method>()
                && [
                    Method::GET,
                    Method::POST,
                    Method::PUT,
                    Method::PATCH,
                    Method::DELETE,
                ]
                .contains(&method)
            {
                unknown.push((method, path.replace("{id}", SOME_ID)));
            }
        }
    }
    assert_eq!(served, 4, "the API documents every route of this listener");
    assert!(unknown.len() > 100, "only {} routes checked", unknown.len());

    for (method, path) in unknown {
        for tenant in [None, Some("conveyor")] {
            let mut request = Request::builder()
                .method(method.clone())
                .uri(&path)
                .header("content-type", "application/json");
            if let Some(tenant) = tenant {
                request = request.header("x-tenant-id", tenant);
            }
            let request = request.body(Body::from("{}")).expect("request");
            let response = router.clone().oneshot(request).await.expect("response");
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
            // A handler's own 404 has a JSON body; the router's has none.
            assert_eq!(body(response).await, b"", "{method} {path}");
        }
    }
}

/// One job with a live token of each kind.
struct Job {
    tenant: String,
    id: String,
    source: String,
    archive: Vec<u8>,
    source_token: String,
    files_token: String,
    artifact_token: String,
    build_token: String,
}

fn unique(prefix: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    format!("{prefix}-{}-{nanos}", std::process::id())
}

/// A gzip tar with a small crate; `name` makes its bytes unique.
fn crate_archive(name: &str) -> Vec<u8> {
    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut builder = tar::Builder::new(encoder);
    let manifest =
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
    for (path, text) in [
        ("Cargo.toml", manifest.as_str()),
        (
            "src/lib.rs",
            "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
        ),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(u64::try_from(text.len()).expect("size"));
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, path, text.as_bytes())
            .expect("append");
    }
    let encoder = builder.into_inner().expect("tar");
    encoder.finish().expect("gzip")
}

async fn job(pool: &PgPool, tenant: &str, name: &str, kind: JobKind) -> Job {
    let archive = crate_archive(name);
    let bytes = i64::try_from(archive.len()).expect("size");
    let source = store::create_source(pool, tenant, &sha256_hex(&archive), bytes, 2, &archive)
        .await
        .expect("source");
    let input = json!({"source": {"kind": "upload", "id": source}});
    let id = store::create_job(pool, tenant, kind, None, &input, None, 900, name)
        .await
        .expect("job")
        .id;
    let (source_token, _) = store::mint_source_token(pool, tenant, &id, &source)
        .await
        .expect("mint")
        .expect("source row");
    let files_token = store::mint_job_files_token(pool, tenant, &id, 300).await;
    let artifact_token = store::mint_job_artifact_token(pool, tenant, &id, 300).await;
    let build_token = store::mint_dev_env_build_token(pool, tenant, &id, 300).await;
    Job {
        tenant: tenant.to_owned(),
        id,
        source,
        archive,
        source_token,
        files_token: files_token.expect("mint").expect("job row"),
        artifact_token: artifact_token.expect("mint").expect("job row"),
        build_token: build_token.expect("mint").expect("job row"),
    }
}

/// Send one request that also names `tenant` in the header the API trusts.
async fn send(
    router: &Router,
    method: Method,
    path: &str,
    token: Option<(&str, &str)>,
    tenant: &str,
    payload: &Value,
) -> (StatusCode, Vec<u8>) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .header("x-tenant-id", tenant);
    if let Some((name, value)) = token {
        request = request.header(name, value);
    }
    let request = request
        .body(Body::from(payload.to_string()))
        .expect("request");
    let response = router.clone().oneshot(request).await.expect("response");
    (response.status(), body(response).await)
}

async fn fetch(router: &Router, source: &str, token: &str, tenant: &str) -> (StatusCode, Vec<u8>) {
    let path = SOURCE.replace("{id}", source);
    let token = Some(("x-source-token", token));
    send(router, Method::GET, &path, token, tenant, &Value::Null).await
}

fn changed_files(text: &str) -> Value {
    json!({"files": [{
        "path": "src/lib.rs",
        "sha256": sha256_hex(text.as_bytes()),
        "size": text.len(),
        "encoding": "gzip+base64",
        "data": coding::runner::mutate::encode_gzip_base64(text.as_bytes()),
    }]})
}

fn report() -> Value {
    let report = json!({"format": "coding.duplication/6", "clusters": []}).to_string();
    json!({
        "kind": "duplication_report",
        "format": "coding.duplication/6",
        "encoding": "gzip+json",
        "sha256": sha256_hex(report.as_bytes()),
        "data": coding::runner::mutate::encode_gzip_base64(report.as_bytes()),
    })
}

async fn stored_files(pool: &PgPool, job: &Job) -> usize {
    let page = store::job_files_page(pool, &job.tenant, &job.id, 0, 100).await;
    page.expect("files").0.len()
}

async fn has_report(pool: &PgPool, job: &Job) -> bool {
    store::get_job_artifact(pool, &job.tenant, &job.id, "duplication_report", "")
        .await
        .expect("artifact")
        .is_some()
}

async fn cleanup(pool: &PgPool, tenants: &[&str]) {
    for tenant in tenants {
        for statement in [
            "DELETE FROM jobs WHERE tenant_id = $1",
            "DELETE FROM sources WHERE tenant_id = $1",
        ] {
            sqlx::query(statement)
                .bind(tenant)
                .execute(pool)
                .await
                .expect("cleanup");
        }
    }
}

#[tokio::test]
async fn a_token_reaches_only_its_own_job() {
    let pool = database().await;
    let router = sandbox_listener::router(pool.clone());
    let (tenant, foreign) = (unique("pods-a"), unique("pods-b"));
    let own = job(&pool, &tenant, "own", JobKind::Format).await;
    let sibling = job(&pool, &tenant, "sibling", JobKind::Format).await;
    let other = job(&pool, &foreign, "other", JobKind::Format).await;

    // The archive: only with the token minted for it, whatever tenant the header names.
    for target in [&sibling, &other] {
        let (status, _) = fetch(&router, &target.source, &own.source_token, &target.tenant).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    let (status, archive) = fetch(&router, &own.source, &own.source_token, &foreign).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(archive, own.archive);

    // Uploads land on the token's job, even when the header names another tenant.
    let token = Some(("x-files-token", own.files_token.as_str()));
    let files = changed_files("pub fn own() {}\n");
    let artifact = report();
    let (status, _) = send(&router, Method::POST, FILES, token, &foreign, &files).await;
    assert_eq!(status, StatusCode::OK);
    let token = Some(("x-artifact-token", own.artifact_token.as_str()));
    let (status, _) = send(&router, Method::POST, ARTIFACT, token, &foreign, &artifact).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(stored_files(&pool, &own).await, 1);
    assert!(has_report(&pool, &own).await);
    for target in [&sibling, &other] {
        assert_eq!(stored_files(&pool, target).await, 0);
        assert!(!has_report(&pool, target).await);
    }

    // A token opens one route only, and a build token only a builder job.
    for (path, header, token) in [
        (FILES, "x-files-token", &own.artifact_token),
        (ARTIFACT, "x-artifact-token", &own.files_token),
        (BUILD, "x-build-token", &own.files_token),
        (BUILD, "x-build-token", &own.build_token),
    ] {
        let token = Some((header, token.as_str()));
        let payload = if path == FILES { &files } else { &artifact };
        let (status, _) = send(&router, Method::POST, path, token, &tenant, payload).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path} {header}");
    }

    cleanup(&pool, &[&tenant, &foreign]).await;
    pool.close().await;
}

#[tokio::test]
async fn a_missing_or_expired_token_is_refused() {
    let pool = database().await;
    let router = sandbox_listener::router(pool.clone());
    let tenant = unique("pods-expired");
    let job = job(&pool, &tenant, "expired", JobKind::DevEnvBuild).await;
    let files = changed_files("pub fn late() {}\n");
    let artifact = report();
    let source = SOURCE.replace("{id}", &job.source);
    let requests = [
        (Method::GET, source.as_str(), &Value::Null),
        (Method::POST, FILES, &files),
        (Method::POST, ARTIFACT, &artifact),
        (Method::POST, BUILD, &Value::Null),
    ];

    for (method, path, payload) in &requests {
        let (status, _) = send(&router, method.clone(), path, None, &tenant, payload).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path} without a token");
    }

    for statement in [
        "UPDATE sources SET token_expires_at = now() - interval '1 second' WHERE tenant_id = $1",
        "UPDATE job_file_tokens SET expires_at = now() - interval '1 second' WHERE tenant_id = $1",
        "UPDATE job_artifact_tokens SET expires_at = now() - interval '1 second' \
         WHERE tenant_id = $1",
        "UPDATE dev_env_build_tokens SET expires_at = now() - interval '1 second' \
         WHERE tenant_id = $1",
    ] {
        let expired = sqlx::query(statement)
            .bind(&tenant)
            .execute(&pool)
            .await
            .expect("expire");
        assert_eq!(expired.rows_affected(), 1, "{statement}");
    }
    let tokens = [
        ("x-source-token", job.source_token.as_str()),
        ("x-files-token", job.files_token.as_str()),
        ("x-artifact-token", job.artifact_token.as_str()),
        ("x-build-token", job.build_token.as_str()),
    ];
    for ((method, path, payload), token) in requests.iter().zip(tokens) {
        let token = Some(token);
        let (status, _) = send(&router, method.clone(), path, token, &tenant, payload).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "{path} with an expired token"
        );
    }
    assert_eq!(stored_files(&pool, &job).await, 0);

    cleanup(&pool, &[&tenant]).await;
    pool.close().await;
}

struct WorkDir(PathBuf);

impl WorkDir {
    fn new(name: &str) -> Self {
        Self(std::env::temp_dir().join(unique(name)))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
        let _ = std::fs::remove_dir_all(format!("{}.target", self.0.display()));
    }
}

/// The runner's source download and report upload, over TCP against the real listener.
#[tokio::test]
async fn an_analyze_job_runs_from_source_to_stored_report() {
    let pool = database().await;
    let tenant = unique("pods-e2e");
    let job = job(&pool, &tenant, "analyzed", JobKind::Analyze).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("address"));
    let router = sandbox_listener::router(pool.clone());
    tokio::spawn(async move { axum::serve(listener, router).await });

    // The spec the worker writes for this job, with `CODING_API_URL` set to this listener.
    let spec = json!({
        "job_id": job.id,
        "tenant_id": tenant,
        "kind": "analyze",
        "attempt": 1,
        "deadline_seconds": 120,
        "input": {
            "source": {
                "kind": "upload",
                "id": job.source,
                "url": format!("{base}/api/sources/{}/blob", job.source),
                "token": job.source_token,
                "sha256": sha256_hex(&job.archive),
            },
            "analyze": {"families": ["duplication"], "duplication": {"report": "artifact"}},
        },
        "artifact_upload": {"url": format!("{base}{ARTIFACT}"), "token": job.artifact_token},
    });
    let spec = RunnerSpec::from_json(&spec.to_string()).expect("a valid runner spec");
    let work = WorkDir::new("coding-pods");
    let mut cancel = Cancellation::new().expect("signal handler");
    let result = exec::run_in(&spec, &mut cancel, work.path()).await;
    assert_eq!(result.status, Status::Succeeded, "{result:?}");
    assert!(has_report(&pool, &job).await, "{result:?}");

    cleanup(&pool, &[&tenant]).await;
    pool.close().await;
}
