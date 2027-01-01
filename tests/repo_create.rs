//! `repo_create`: organisation allowlist, GitHub create call, and the HTTP refusal.
//!
//! The executor tests use a stub GitHub API (no database); the route test uses a real Postgres
//! because tenant GitHub resolution reads the tenant allowlist store before refusing.

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use coding::domain::JobKind;
use coding::github_app::GitHubApp;
use coding::repo_create::execute_with_allowlist;
use coding::store::{JobClaim, LeaseOwner};
use coding::{AppState, app};

#[path = "support/tenant_seed.rs"]
mod tenant_seed;

const REPO: &str = "acme/new-rs";

#[derive(Clone, Default)]
struct Stub {
    inner: Arc<Mutex<StubInner>>,
}

#[derive(Default)]
struct StubInner {
    requests: Vec<(String, String)>,
    create_body: Option<Value>,
    commit_sha: String,
    commit_status: u16,
}

async fn serve(stub: Stub) -> String {
    serve_for(stub, "acme", "new-rs").await
}

async fn serve_for(stub: Stub, org: &'static str, name: &'static str) -> String {
    async fn api(
        State((stub, org, name)): State<(Stub, &'static str, &'static str)>,
        request: Request,
    ) -> Response {
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        stub.inner
            .lock()
            .expect("stub lock")
            .requests
            .push((method.to_string(), path.clone()));
        let repo = format!("{org}/{name}");
        if path.starts_with("/app/installations/") {
            return Json(json!({"token": format!("ghs_{org}")})).into_response();
        }
        if method == Method::POST && path == format!("/orgs/{org}/repos") {
            let bytes = axum::body::to_bytes(request.into_body(), 1024 * 1024)
                .await
                .unwrap_or_default();
            let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            stub.inner.lock().expect("stub lock").create_body = Some(body);
            let html_url = format!("https://github.com/{repo}");
            return (
                StatusCode::CREATED,
                Json(json!({
                    "full_name": repo,
                    "html_url": html_url,
                    "default_branch": "main",
                    "private": true
                })),
            )
                .into_response();
        }
        if method == Method::GET && path == format!("/repos/{repo}/commits/main") {
            let inner = stub.inner.lock().expect("stub lock");
            let status = StatusCode::from_u16(inner.commit_status)
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            if inner.commit_status != 0 && !status.is_success() {
                return (status, "no commit yet").into_response();
            }
            return Json(json!({"sha": inner.commit_sha})).into_response();
        }
        (StatusCode::NOT_FOUND, format!("unexpected {method} {path}")).into_response()
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            Router::new().fallback(api).with_state((stub, org, name)),
        )
        .await;
    });
    format!("http://{address}")
}

fn claim() -> JobClaim {
    JobClaim {
        id: "00000000-0000-0000-0000-000000000002".to_owned(),
        tenant_id: "repo-create-test".to_owned(),
        kind: JobKind::RepoCreate,
        workspace_id: None,
        input: json!({
            "repo_create": {"repo": REPO, "description": "the rust port"}
        }),
        timeout_seconds: 60,
        attempts: 1,
        shutdowns: 0,
        tier: coding::job_tier::JobTier::Heavy,
        escalated: false,
        lease_owner: LeaseOwner::new("test-worker/unit"),
    }
}

#[tokio::test]
async fn creates_the_repository_with_auto_init_and_returns_the_commit() {
    let stub = Stub::default();
    {
        let mut inner = stub.inner.lock().unwrap();
        inner.commit_sha = "0123456789abcdef0123456789abcdef01234567".to_owned();
    }
    let api = serve(stub.clone()).await;
    let github_app = GitHubApp::with_signer("1", "2", &api, |_| Ok(vec![1u8; 256]));
    let result = execute_with_allowlist(Some(&github_app), claim(), &["acme".to_owned()])
        .await
        .expect("creates the repository");

    assert_eq!(result["status"], "succeeded");
    assert_eq!(result["repo"], REPO);
    assert_eq!(result["url"], "https://github.com/acme/new-rs");
    assert_eq!(result["default_branch"], "main");
    assert_eq!(result["commit"], "0123456789abcdef0123456789abcdef01234567");
    let body = stub
        .inner
        .lock()
        .unwrap()
        .create_body
        .clone()
        .expect("create body");
    assert_eq!(body["name"], "new-rs");
    assert_eq!(body["private"], true, "private is the default");
    assert_eq!(
        body["auto_init"], true,
        "so a base branch exists for delivery"
    );
    assert_eq!(body["description"], "the rust port");
}

#[tokio::test]
async fn a_non_allowlisted_org_is_refused_before_any_github_call() {
    let stub = Stub::default();
    let api = serve(stub.clone()).await;
    let github_app = GitHubApp::with_signer("1", "2", &api, |_| Ok(vec![1u8; 256]));
    let error = execute_with_allowlist(Some(&github_app), claim(), &["other".to_owned()])
        .await
        .expect_err("not allowlisted");
    assert_eq!(error.code, "create_org_not_allowed");
    assert_eq!(stub.inner.lock().unwrap().requests.len(), 0);
}

#[tokio::test]
async fn a_missing_app_is_a_typed_refusal() {
    let error = execute_with_allowlist(None, claim(), &["acme".to_owned()])
        .await
        .expect_err("no app");
    assert_eq!(error.code, "repo_create_not_configured");
}

#[tokio::test]
async fn a_sandbox_org_repo_is_created_with_the_public_app_token() {
    let primary = Stub::default();
    let public = Stub::default();
    {
        let mut inner = public.inner.lock().unwrap();
        inner.commit_sha = "89abcdef0123456789abcdef0123456789abcdef".to_owned();
    }
    let primary_api = serve_for(primary.clone(), "nonagenticai", "unused").await;
    let public_api = serve_for(public.clone(), "conveyor-coding", "new-rs").await;
    let github_app =
        GitHubApp::with_signer("2333879", "131797507", &primary_api, |_| Ok(vec![1u8; 256]))
            .with_public_signer(
                &["conveyor-coding"],
                "5029921",
                "170529260",
                &public_api,
                |_| Ok(vec![1u8; 256]),
            );
    let sandbox_claim = JobClaim {
        input: json!({"repo_create": {"repo": "conveyor-coding/new-rs"}}),
        ..claim()
    };
    let result = execute_with_allowlist(
        Some(&github_app),
        sandbox_claim,
        &["conveyor-coding".to_owned()],
    )
    .await
    .expect("creates the repository");
    assert_eq!(result["status"], "succeeded");
    assert_eq!(result["repo"], "conveyor-coding/new-rs");
    let public_requests = public.inner.lock().unwrap().requests.clone();
    assert!(
        public_requests
            .iter()
            .any(|(_, path)| path == "/app/installations/170529260/access_tokens"),
        "the public App installation mints for conveyor-coding: {public_requests:?}"
    );
    assert!(
        primary.inner.lock().unwrap().requests.is_empty(),
        "the primary App must not be used for a sandbox repository"
    );
}

#[tokio::test]
async fn the_route_refuses_a_non_allowlisted_org() {
    let url = std::env::var("TEST_DATABASE_URL").expect(
        "TEST_DATABASE_URL must point at a real Postgres: the repo_create route test never skips",
    );
    let pool = coding::db::connect(&url)
        .await
        .expect("connect TEST_DATABASE_URL");
    coding::db::migrate(&pool)
        .await
        .expect("migrate TEST_DATABASE_URL");
    let tenant = format!("repo-create-route-{}", std::process::id());
    let root =
        tenant_seed::seed_tenant(&pool, &tenant, "1", "2", &[], &[], None, &["allowed"]).await;
    let state = AppState {
        pool: pool.clone(),
        default_tenant: None,
        source_repos: Vec::new(),
        output_repos: Vec::new(),
        github_app: None,
        create_orgs: Vec::new(),
        github_admin_repos: Vec::new(),
        mcp_http: None,
        github_key_root: Some(root.path().to_path_buf()),
        admitted_tenants: coding::tenant::AdmittedTenants::Unrestricted,
    };
    let body = json!({"kind": "repo_create", "input": {"repo_create": {"repo": REPO}}});
    let resp = app(state)
        .oneshot(
            Request::post("/api/jobs")
                .header("content-type", "application/json")
                .header("x-tenant-id", tenant.as_str())
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["error"]["code"], "create_org_not_allowed");
    tenant_seed::cleanup_config(&pool, &tenant).await;
    pool.close().await;
}

#[test]
fn repo_create_requires_its_own_input_and_no_source() {
    use coding::domain::{InlineFile, JobInput, JobOptions, Profile, RepoCreateSpec, Source};
    let ok = JobInput {
        profile: Profile::Rust,
        options: JobOptions::default(),
        repo_create: Some(RepoCreateSpec {
            repo: REPO.to_owned(),
            private: true,
            description: None,
        }),
        ..JobInput::default()
    };
    assert!(ok.validate(JobKind::RepoCreate).is_ok());
    let with_source = JobInput {
        source: Some(Source::Inline {
            files: vec![InlineFile {
                path: "a.txt".to_owned(),
                text: "x".to_owned(),
            }],
        }),
        ..ok.clone()
    };
    assert!(with_source.validate(JobKind::RepoCreate).is_err());
    assert!(
        ok.validate(JobKind::Test).is_err(),
        "only repo_create may set it"
    );
    let bad_shape = JobInput {
        repo_create: Some(RepoCreateSpec {
            repo: "not a repo".to_owned(),
            private: true,
            description: None,
        }),
        ..JobInput::default()
    };
    assert!(bad_shape.validate(JobKind::RepoCreate).is_err());
}
