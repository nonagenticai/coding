//! A local stand-in for the Kubernetes API, shared by the integration tests.
//!
//! The stub speaks the five calls the sandbox client makes (`create`, `state`, `logs`, `delete`,
//! `reap`). Nothing here needs `kube`, a service account, or a running Pod. Each integration test
//! is its own crate and includes this module with `mod support;`, so an item only one test uses
//! must not warn the other crate into a clippy failure.

// Each test crate uses a different subset of this module.
#![allow(dead_code)]

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};

use coding::sandbox::{Sandbox, SandboxConfig};

/// A digest-pinned image; the tag itself is irrelevant, the `@sha256:` is not.
pub const IMAGE: &str = "example.com/coding/runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
/// A digest-pinned builder image (rootless `BuildKit` + `coding-builder`).
pub const BUILDER_IMAGE: &str = "example.com/coding/builder@sha256:1111111111111111111111111111111111111111111111111111111111111111";

#[derive(Clone, Default)]
pub struct Stub {
    pub(crate) inner: Arc<Mutex<StubInner>>,
}

#[derive(Default)]
pub struct StubInner {
    /// `0` means `201 Created`; any other value is used for a canned response body.
    pub create_status: u16,
    pub create_body: Option<Value>,
    /// The Pod `GET .../pods/{name}` returns; `None` is `404`.
    pub pod: Option<Value>,
    /// The Pods `GET .../pods` lists, for the reaper.
    pub pods: Vec<Value>,
    pub log: String,
    /// Status the log endpoint answers; `0` means `200 OK` with `log`.
    pub log_status: u16,
    pub deletes: Vec<String>,
    /// How many reads a deleted Pod still answers before it is gone; `None` keeps it for ever.
    pub gone_after_reads: Option<u32>,
    /// The remaining reads of a Pod that is being deleted.
    pub terminating: Option<u32>,
    /// The Pod a create brings into being. While any Pod exists, a create is then a `409`.
    pub pod_on_create: Option<Value>,
    /// Every Pod manifest the client created, in order — what the worker actually sent.
    pub created: Vec<Value>,
    /// The query string of every log read, in order.
    pub log_queries: Vec<String>,
}

pub fn stub(inner: StubInner) -> Stub {
    Stub {
        inner: Arc::new(Mutex::new(inner)),
    }
}

pub fn stub_app(stub: Stub) -> Router {
    Router::new()
        .route(
            "/api/v1/namespaces/{namespace}/pods",
            post(create_pod).get(list_pods),
        )
        .route(
            "/api/v1/namespaces/{namespace}/pods/{name}",
            get(get_pod).delete(delete_pod),
        )
        .route(
            "/api/v1/namespaces/{namespace}/pods/{name}/log",
            get(get_log),
        )
        .with_state(stub)
}

/// The Pod a create brings into being: the manifest the client actually sent (name, labels,
/// annotations) plus the configured status. Keeping the manifest's metadata means a later read
/// returns the annotations the client stamped, as the real API does.
fn created_pod(manifest: &Value, template: &Value) -> Value {
    let mut pod = manifest.clone();
    if let (Some(pod), Some(template)) = (pod.as_object_mut(), template.as_object()) {
        for (key, value) in template {
            if key != "metadata" {
                pod.insert(key.clone(), value.clone());
            }
        }
    }
    pod
}

async fn create_pod(State(stub): State<Stub>, Json(manifest): Json<Value>) -> Response {
    let inner = stub.inner.lock().expect("stub lock");
    let name_taken = inner.pod_on_create.is_some() && inner.pod.is_some();
    if name_taken || inner.create_status == StatusCode::CONFLICT.as_u16() {
        return (StatusCode::CONFLICT, "already exists").into_response();
    }
    if let Some(body) = &inner.create_body {
        let status = StatusCode::from_u16(inner.create_status).unwrap_or(StatusCode::OK);
        return (status, Json(body.clone())).into_response();
    }
    let name = manifest["metadata"]["name"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let mut inner = inner;
    if let Some(template) = inner.pod_on_create.clone() {
        inner.pod = Some(created_pod(&manifest, &template));
        inner.terminating = None;
    }
    inner.created.push(manifest);
    (
        StatusCode::CREATED,
        Json(json!({ "metadata": { "name": name } })),
    )
        .into_response()
}

async fn list_pods(State(stub): State<Stub>) -> Response {
    let inner = stub.inner.lock().expect("stub lock");
    (StatusCode::OK, Json(json!({ "items": inner.pods }))).into_response()
}

async fn get_pod(
    State(stub): State<Stub>,
    Path((_namespace, _name)): Path<(String, String)>,
) -> Response {
    let mut inner = stub.inner.lock().expect("stub lock");
    match inner.terminating {
        Some(0) => inner.pod = None,
        Some(reads) => inner.terminating = Some(reads - 1),
        None => {}
    }
    match &inner.pod {
        Some(pod) => (StatusCode::OK, Json(pod.clone())).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn get_log(
    State(stub): State<Stub>,
    Path((_namespace, _name)): Path<(String, String)>,
    uri: axum::http::Uri,
) -> Response {
    let mut inner = stub.inner.lock().expect("stub lock");
    inner
        .log_queries
        .push(uri.query().unwrap_or_default().to_owned());
    if inner.log_status != 0 {
        let status =
            StatusCode::from_u16(inner.log_status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        return (status, "log unavailable").into_response();
    }
    (StatusCode::OK, inner.log.clone()).into_response()
}

async fn delete_pod(
    State(stub): State<Stub>,
    Path((_namespace, name)): Path<(String, String)>,
) -> Response {
    let mut inner = stub.inner.lock().expect("stub lock");
    inner.deletes.push(name);
    if inner.terminating.is_none() {
        inner.terminating = inner.gone_after_reads;
    }
    drop(inner);
    StatusCode::OK.into_response()
}

/// A sandbox client bound to this stub, with every capability flag on.
pub async fn sandbox_for(stub: &Stub) -> Sandbox {
    sandbox_with(stub, |_| {}).await
}

/// [`sandbox_for`] with the client configuration edited first: the integration tests turn one
/// capability off to observe the pre-Pod refusal.
pub async fn sandbox_with(stub: &Stub, edit: impl FnOnce(&mut SandboxConfig)) -> Sandbox {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub");
    let address = listener.local_addr().expect("stub address");
    let app = stub_app(stub.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let mut config = config(&format!("http://{address}"));
    edit(&mut config);
    Sandbox::new(config).expect("sandbox client")
}

/// The test configuration: a plaintext stub endpoint and every image capability enabled.
pub fn config(api_url: &str) -> SandboxConfig {
    SandboxConfig {
        namespace: "coding-runs".to_owned(),
        dev_namespace: "coding-runs".to_owned(),
        runner_image: IMAGE.to_owned(),
        builder_image: Some(BUILDER_IMAGE.to_owned()),
        profiles: vec![
            coding::domain::Profile::Rust,
            coding::domain::Profile::Python,
            coding::domain::Profile::Js,
            coding::domain::Profile::Go,
            coding::domain::Profile::C,
            coding::domain::Profile::Java,
            coding::domain::Profile::CSharp,
        ],
        multi_source: true,
        nextest: true,
        scan: true,
        analyze: true,
        contract: true,
        analyze_options: true,
        analyze_blocks: true,
        crate_map: true,
        dependency_upgrade: true,
        sbom: true,
        image_scan: true,
        mutate: true,
        command: true,
        test_filter: true,
        test_run_options: true,
        build_selection: true,
        options: true,
        roots: true,
        js: true,
        go: true,
        c: true,
        java: true,
        csharp: true,
        runtime_class: "coding-kata".to_owned(),
        runtime_class_large: Some("coding-kata-large".to_owned()),
        api_url: api_url.to_owned(),
        token: "test-token".to_owned(),
        ca_pem: None,
        pull_secret: Some("registry-pull-secret".to_owned()),
        cache: None,
        sccache_disabled_tenants: coding::config::SccacheDisabledTenants::Unset,
        cargo_jobs: None,
    }
}

/// One request captured by the local storage `STS` stand-in.
#[derive(Clone, Debug)]
pub struct StsRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// A local storage `STS` endpoint that records requests and answers a canned status and body.
#[derive(Clone)]
pub struct StsMock {
    pub endpoint: String,
    pub requests: Arc<Mutex<Vec<StsRequest>>>,
}

/// The `AssumeRole` XML response carrying a test session credential.
#[must_use]
pub fn sts_success_xml(access_key: &str, secret_key: &str, session_token: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <AssumeRoleResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">\
         <AssumeRoleResult><Credentials>\
         <AccessKeyId>{access_key}</AccessKeyId>\
         <SecretAccessKey>{secret_key}</SecretAccessKey>\
         <Expiration>2027-01-01T01:00:00Z</Expiration>\
         <SessionToken>{session_token}</SessionToken>\
         </Credentials></AssumeRoleResult>\
         <ResponseMetadata><RequestId>test-request</RequestId></ResponseMetadata>\
         </AssumeRoleResponse>"
    )
}

type StsState = (u16, String, Arc<Mutex<Vec<StsRequest>>>);

async fn sts_handler(State(state): State<StsState>, request: Request<Body>) -> Response {
    let (status, body, requests) = state;
    let method = request.method().as_str().to_owned();
    let path = request.uri().path().to_owned();
    let headers = request
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                value.to_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    let bytes = axum::body::to_bytes(request.into_body(), 1_048_576)
        .await
        .unwrap_or_default();
    requests
        .lock()
        .expect("sts requests lock")
        .push(StsRequest {
            method,
            path,
            headers,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        });
    let mut response = Response::new(Body::from(body));
    *response.status_mut() =
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    response
}

/// Start a local storage `STS` stand-in that answers `status` with `response`.
pub async fn sts_mock(status: u16, response: String) -> StsMock {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind sts stub");
    let address = listener.local_addr().expect("sts stub address");
    let app = Router::new()
        .fallback(sts_handler)
        .with_state((status, response, requests.clone()));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    StsMock {
        endpoint: format!("http://{address}"),
        requests,
    }
}

/// Start a local storage `STS` stand-in that answers one valid session credential.
pub async fn sts_success_mock(access_key: &str, secret_key: &str, session_token: &str) -> StsMock {
    sts_mock(200, sts_success_xml(access_key, secret_key, session_token)).await
}
