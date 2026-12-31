//! Gateway operations against a local fake GitHub HTTP API.
//!
//! Verifies every `POST /api/github` operation not already covered by the unit tests in
//! `src/github_gateway.rs` and `tests/github_feedback.rs`: the exact HTTP method, path/query,
//! headers and JSON body the gateway sends, response parsing and projections, and the mapping of
//! GitHub error statuses into the service envelope.

#![allow(clippy::too_many_lines, clippy::similar_names)] // reason: flat operation tables over a mock HTTP API.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use coding::error::AppError;
use coding::github_app::GitHubApp;
use coding::github_gateway::{self, GithubAllowlists, GithubRequest};
use coding::workspace::base64_encode;

#[path = "support/stored_zip.rs"]
mod stored_zip;

const REPO: &str = "acme/app";
const TOKEN: &str = "ghs_gateway";
const SHA40: &str = "0123456789abcdef0123456789abcdef01234567";

// ─────────────────────────────────────────────────────────────────────────────
// Fake GitHub API
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    path: String,
    query: Option<String>,
    headers: HashMap<String, String>,
    body: Option<Value>,
    raw_body: Vec<u8>,
}

impl RecordedRequest {
    fn target(&self) -> String {
        match &self.query {
            Some(query) => format!("{}?{query}", self.path),
            None => self.path.clone(),
        }
    }
}

#[derive(Clone)]
struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Reply {
    #[allow(clippy::needless_pass_by_value)] // reason: callers pass json! literals for readability
    fn json(status: u16, value: Value) -> Self {
        Self {
            status,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: value.to_string().into_bytes(),
        }
    }

    fn bytes(status: u16, content_type: &str, body: Vec<u8>) -> Self {
        Self {
            status,
            headers: vec![("content-type".to_owned(), content_type.to_owned())],
            body,
        }
    }

    fn empty(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }
}

#[derive(Clone)]
struct Mock {
    inner: Arc<Mutex<Inner>>,
}

struct Inner {
    routes: HashMap<(String, String), Reply>,
    requests: Vec<RecordedRequest>,
    unexpected: usize,
}

impl Mock {
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                routes: HashMap::new(),
                requests: Vec::new(),
                unexpected: 0,
            })),
        }
    }

    fn route(&self, method: &str, path: &str, reply: Reply) {
        self.inner
            .lock()
            .expect("mock lock")
            .routes
            .insert((method.to_owned(), path.to_owned()), reply);
    }

    fn unexpected(&self) -> usize {
        self.inner.lock().expect("mock lock").unexpected
    }

    fn take_requests(&self) -> Vec<RecordedRequest> {
        std::mem::take(&mut self.inner.lock().expect("mock lock").requests)
    }

    fn take_api_requests(&self) -> Vec<RecordedRequest> {
        self.take_requests()
            .into_iter()
            .filter(|request| !request.path.starts_with("/app/installations/"))
            .collect()
    }
}

async fn handler(State(mock): State<Mock>, request: Request) -> Response {
    let method = request.method().as_str().to_owned();
    let uri = request.uri().clone();
    let mut headers = HashMap::new();
    for (name, value) in request.headers() {
        if let Ok(text) = value.to_str() {
            headers.insert(name.as_str().to_ascii_lowercase(), text.to_owned());
        }
    }
    let raw_body = to_bytes(request.into_body(), 4 * 1024 * 1024)
        .await
        .map_or_default(|bytes| bytes.to_vec());
    let body = if raw_body.is_empty() {
        None
    } else {
        serde_json::from_slice::<Value>(&raw_body).ok()
    };
    let path = uri.path().to_owned();
    let query = uri.query().map(str::to_owned);
    let reply = {
        let mut inner = mock.inner.lock().expect("mock lock");
        inner.requests.push(RecordedRequest {
            method: method.clone(),
            path: path.clone(),
            query,
            headers,
            body,
            raw_body,
        });
        if let Some(reply) = inner.routes.get(&(method.clone(), path.clone())) {
            reply.clone()
        } else if method == "POST" && path.starts_with("/app/installations/") {
            Reply::json(200, json!({"token": TOKEN}))
        } else {
            inner.unexpected += 1;
            Reply::json(
                500,
                json!({"message": format!("unexpected {method} {path}")}),
            )
        }
    };
    let status = StatusCode::from_u16(reply.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = Response::builder().status(status);
    for (name, value) in &reply.headers {
        builder = builder.header(name, value);
    }
    builder
        .body(Body::from(reply.body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn serve(mock: Mock) -> String {
    let app = Router::new().fallback(handler).with_state(mock);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock github");
    let address = listener.local_addr().expect("mock github address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{address}")
}

async fn invoke(_mock: &Mock, base: &str, body: Value) -> Result<Value, AppError> {
    let app = GitHubApp::with_signer("1", "2", base, |_| Ok(vec![1u8; 256]));
    let source = vec![REPO.to_owned()];
    let output = vec![REPO.to_owned()];
    let admin = vec![REPO.to_owned()];
    let lists = GithubAllowlists {
        source: &source,
        output: &output,
        admin: Some(&admin),
    };
    let request: GithubRequest = serde_json::from_value(body).expect("gateway request parses");
    github_gateway::execute(Some(&app), &lists, &request).await
}

async fn run_ok(mock: &Mock, base: &str, body: Value) -> (Value, Vec<RecordedRequest>) {
    let result = invoke(mock, base, body).await;
    let requests = mock.take_api_requests();
    let value = result.unwrap_or_else(|error| panic!("gateway op failed: {error:?}"));
    (value, requests)
}

fn assert_common_headers(request: &RecordedRequest) {
    let target = request.target();
    assert_eq!(
        request.headers.get("authorization").map(String::as_str),
        Some("Bearer ghs_gateway"),
        "authorization for {} {target}",
        request.method
    );
    assert_eq!(
        request.headers.get("accept").map(String::as_str),
        Some("application/vnd.github+json"),
        "accept for {target}"
    );
    assert_eq!(
        request
            .headers
            .get("x-github-api-version")
            .map(String::as_str),
        Some("2022-11-28"),
        "api version for {target}"
    );
    assert_eq!(
        request.headers.get("user-agent").map(String::as_str),
        Some("coding-github-gateway"),
        "user agent for {target}"
    );
    if !request.raw_body.is_empty() {
        assert_eq!(
            request.headers.get("content-type").map(String::as_str),
            Some("application/json"),
            "content type for {target}"
        );
    }
}

fn assert_request(request: &RecordedRequest, method: &str, target: &str) {
    assert_eq!(request.method, method, "method for {target}");
    assert_eq!(request.target(), target, "target");
    assert_common_headers(request);
}

fn assert_no_body(request: &RecordedRequest) {
    assert!(
        request.body.is_none() && request.raw_body.is_empty(),
        "unexpected body on {} {}",
        request.method,
        request.target()
    );
}

#[allow(clippy::needless_pass_by_value)] // reason: callers pass json! literals for readability
fn assert_body(request: &RecordedRequest, expected: Value) {
    assert_eq!(
        request.body.as_ref().expect("json body"),
        &expected,
        "body for {} {}",
        request.method,
        request.target()
    );
}

fn assert_coded(error: AppError, status: StatusCode, code: &str, retryable: bool) {
    match error {
        AppError::Coded {
            status: actual,
            code: actual_code,
            retryable: actual_retryable,
            ..
        } => {
            assert_eq!(actual, status, "status");
            assert_eq!(actual_code, code, "code");
            assert_eq!(actual_retryable, retryable, "retryable");
        }
        other => panic!("expected coded error, got {other:?}"),
    }
}

fn repo_meta() -> Value {
    json!({"full_name": REPO, "private": true, "default_branch": "main"})
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn token_mint_and_common_headers_are_exact() {
    let mock = Mock::new();
    mock.route(
        "GET",
        "/repos/acme/app/issues/1",
        Reply::json(200, json!({"number": 1, "title": "hello"})),
    );
    let base = serve(mock.clone()).await;
    let value = invoke(
        &mock,
        &base,
        json!({"op": "issues_get", "repo": REPO, "issue_number": 1}),
    )
    .await
    .expect("issue read");
    assert_eq!(value["number"], 1);
    assert_eq!(mock.unexpected(), 0);
    let requests = mock.take_requests();
    assert_eq!(requests.len(), 2);
    let mint = &requests[0];
    assert_eq!(mint.method, "POST");
    assert_eq!(mint.path, "/app/installations/2/access_tokens");
    assert_eq!(
        mint.headers.get("user-agent").map(String::as_str),
        Some("coding-worker")
    );
    assert_eq!(
        mint.headers.get("accept").map(String::as_str),
        Some("application/vnd.github+json")
    );
    assert_eq!(
        mint.headers.get("x-github-api-version").map(String::as_str),
        Some("2022-11-28")
    );
    let jwt = mint
        .headers
        .get("authorization")
        .expect("jwt")
        .strip_prefix("Bearer ")
        .expect("bearer jwt");
    assert_eq!(jwt.split('.').count(), 3, "RS256 JWT shape");
    assert_eq!(mint.raw_body.as_slice(), b"");
    let api = &requests[1];
    assert_request(api, "GET", "/repos/acme/app/issues/1");
    assert_no_body(api);
}

#[tokio::test]
async fn issue_operations_build_and_parse_requests() {
    let mock = Mock::new();
    mock.route("GET", "/repos/acme/app", Reply::json(200, repo_meta()));
    mock.route(
        "POST",
        "/repos/acme/app/issues",
        Reply::json(201, json!({"number": 5, "title": "Bug", "state": "open"})),
    );
    mock.route(
        "GET",
        "/repos/acme/app/issues",
        Reply::json(
            200,
            json!([
                {"number": 1, "title": "issue"},
                {"number": 2, "title": "pr", "pull_request": {"url": "u"}}
            ]),
        ),
    );
    mock.route(
        "GET",
        "/repos/acme/app/issues/9",
        Reply::json(
            200,
            json!({"number": 9, "title": "PR", "pull_request": {"url": "u"}}),
        ),
    );
    mock.route(
        "PATCH",
        "/repos/acme/app/issues/5",
        Reply::json(
            200,
            json!({"number": 5, "state": "closed", "title": "Fixed"}),
        ),
    );
    mock.route(
        "POST",
        "/repos/acme/app/issues/5/comments",
        Reply::json(201, json!({"id": 100, "body": "hello"})),
    );
    mock.route(
        "POST",
        "/repos/acme/app/issues/5/labels",
        Reply::json(200, json!([{"name": "bug"}])),
    );
    mock.route(
        "DELETE",
        "/repos/acme/app/issues/5/labels/bug",
        Reply::json(200, json!([])),
    );
    mock.route(
        "DELETE",
        "/repos/acme/app/issues/5/labels/docs",
        Reply::json(200, json!([])),
    );
    mock.route(
        "GET",
        "/repos/acme/app/issues/5",
        Reply::json(
            200,
            json!({
                "number": 5,
                "title": "Issue",
                "labels": [{"name": "bug"}],
                "assignees": [{"login": "octo"}]
            }),
        ),
    );
    mock.route(
        "POST",
        "/repos/acme/app/issues/5/assignees",
        Reply::json(201, json!({"number": 5})),
    );
    mock.route(
        "DELETE",
        "/repos/acme/app/issues/5/assignees",
        Reply::json(200, json!({"number": 5})),
    );
    mock.route(
        "GET",
        "/repos/acme/app/milestones",
        Reply::json(200, json!([{"number": 3, "title": "v1"}])),
    );
    mock.route(
        "POST",
        "/repos/acme/app/milestones",
        Reply::json(201, json!({"number": 4, "title": "v2"})),
    );
    let base = serve(mock.clone()).await;

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "issues_create",
            "repo": REPO,
            "title": "Bug",
            "body": "details",
            "labels": ["bug", "docs"],
            "assignees": ["octo"],
            "milestone_number": 3
        }),
    )
    .await;
    assert_eq!(value["number"], 5);
    assert_eq!(requests.len(), 2);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_no_body(&requests[0]);
    assert_request(&requests[1], "POST", "/repos/acme/app/issues");
    assert_body(
        &requests[1],
        json!({
            "title": "Bug",
            "body": "details",
            "labels": ["bug", "docs"],
            "assignees": ["octo"],
            "milestone": 3
        }),
    );

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "issues_list",
            "repo": REPO,
            "state": "open",
            "labels": ["bug", "urgent"],
            "assignee": "octo",
            "milestone_number": 3,
            "page": 2,
            "per_page": 50
        }),
    )
    .await;
    let items = value.as_array().expect("issues array");
    assert_eq!(items.len(), 1, "pull requests stripped: {value}");
    assert_eq!(items[0]["number"], 1);
    assert_eq!(requests.len(), 1);
    assert_request(
        &requests[0],
        "GET",
        "/repos/acme/app/issues?state=open&labels=bug%2Curgent&assignee=octo\
         &milestone=3&page=2&per_page=50",
    );

    let error = invoke(
        &mock,
        &base,
        json!({"op": "issues_get", "repo": REPO, "issue_number": 9}),
    )
    .await
    .expect_err("a pull request number is refused by issues_get");
    match error {
        AppError::BadRequest(message) => assert!(message.contains("pull request"), "{message}"),
        other => panic!("expected BadRequest, got {other:?}"),
    }
    let requests = mock.take_api_requests();
    assert_eq!(requests.len(), 1);
    assert_request(&requests[0], "GET", "/repos/acme/app/issues/9");

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "issues_update",
            "repo": REPO,
            "issue_number": 5,
            "title": "Fixed",
            "body": "done",
            "state": "closed",
            "labels": ["done"],
            "assignees": ["octo"],
            "clear_milestone": true
        }),
    )
    .await;
    assert_eq!(value["state"], "closed");
    assert_eq!(requests.len(), 2);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(&requests[1], "PATCH", "/repos/acme/app/issues/5");
    assert_body(
        &requests[1],
        json!({
            "title": "Fixed",
            "body": "done",
            "state": "closed",
            "labels": ["done"],
            "assignees": ["octo"],
            "milestone": null
        }),
    );

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({"op": "issues_comment", "repo": REPO, "issue_number": 5, "body": "hello"}),
    )
    .await;
    assert_eq!(value["id"], 100);
    assert_eq!(requests.len(), 2);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(&requests[1], "POST", "/repos/acme/app/issues/5/comments");
    assert_body(&requests[1], json!({"body": "hello"}));

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "issues_close",
            "repo": REPO,
            "issue_number": 5,
            "body": "closing"
        }),
    )
    .await;
    assert_eq!(value["state"], "closed");
    assert_eq!(requests.len(), 3);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(&requests[1], "POST", "/repos/acme/app/issues/5/comments");
    assert_body(&requests[1], json!({"body": "closing"}));
    assert_request(&requests[2], "PATCH", "/repos/acme/app/issues/5");
    assert_body(&requests[2], json!({"state": "closed"}));

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "issues_labels_add",
            "repo": REPO,
            "issue_number": 5,
            "labels": ["bug"]
        }),
    )
    .await;
    assert_eq!(value["number"], 5);
    assert_eq!(requests.len(), 3);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(&requests[1], "POST", "/repos/acme/app/issues/5/labels");
    assert_body(&requests[1], json!({"labels": ["bug"]}));
    assert_request(&requests[2], "GET", "/repos/acme/app/issues/5");

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "issues_labels_remove",
            "repo": REPO,
            "issue_number": 5,
            "labels": ["bug", "docs"]
        }),
    )
    .await;
    assert_eq!(value["number"], 5);
    assert_eq!(requests.len(), 4);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(
        &requests[1],
        "DELETE",
        "/repos/acme/app/issues/5/labels/bug",
    );
    assert_no_body(&requests[1]);
    assert_request(
        &requests[2],
        "DELETE",
        "/repos/acme/app/issues/5/labels/docs",
    );
    assert_request(&requests[3], "GET", "/repos/acme/app/issues/5");

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "issues_assignees_add",
            "repo": REPO,
            "issue_number": 5,
            "assignees": ["octo"]
        }),
    )
    .await;
    assert_eq!(value["number"], 5);
    assert_eq!(requests.len(), 3);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(&requests[1], "POST", "/repos/acme/app/issues/5/assignees");
    assert_body(&requests[1], json!({"assignees": ["octo"]}));
    assert_request(&requests[2], "GET", "/repos/acme/app/issues/5");

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "issues_assignees_remove",
            "repo": REPO,
            "issue_number": 5,
            "assignees": ["octo"]
        }),
    )
    .await;
    assert_eq!(value["number"], 5);
    assert_eq!(requests.len(), 3);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(&requests[1], "DELETE", "/repos/acme/app/issues/5/assignees");
    assert_body(&requests[1], json!({"assignees": ["octo"]}));
    assert_request(&requests[2], "GET", "/repos/acme/app/issues/5");

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "issues_milestones_list",
            "repo": REPO,
            "state": "open",
            "page": 2,
            "per_page": 10
        }),
    )
    .await;
    assert_eq!(value[0]["number"], 3);
    assert_eq!(requests.len(), 1);
    assert_request(
        &requests[0],
        "GET",
        "/repos/acme/app/milestones?state=open&page=2&per_page=10",
    );

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "issues_milestones_create",
            "repo": REPO,
            "title": "v2",
            "state": "open",
            "description": "second",
            "due_on": "2026-12-31T00:00:00Z"
        }),
    )
    .await;
    assert_eq!(value["number"], 4);
    assert_eq!(requests.len(), 2);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(&requests[1], "POST", "/repos/acme/app/milestones");
    assert_body(
        &requests[1],
        json!({
            "title": "v2",
            "state": "open",
            "description": "second",
            "due_on": "2026-12-31T00:00:00Z"
        }),
    );
    assert_eq!(mock.unexpected(), 0);
}

#[tokio::test]
async fn branch_and_commit_operations_build_and_parse_requests() {
    let mock = Mock::new();
    mock.route("GET", "/repos/acme/app", Reply::json(200, repo_meta()));
    mock.route(
        "GET",
        "/repos/acme/app/branches",
        Reply::json(200, json!([{"name": "main"}])),
    );
    mock.route(
        "GET",
        "/repos/acme/app/branches/feature/x",
        Reply::json(
            200,
            json!({"name": "feature/x", "commit": {"sha": "abc123"}}),
        ),
    );
    mock.route(
        "GET",
        "/repos/acme/app/git/ref/heads/main",
        Reply::json(
            200,
            json!({"ref": "refs/heads/main", "object": {"sha": "base-sha"}}),
        ),
    );
    mock.route(
        "POST",
        "/repos/acme/app/git/refs",
        Reply::json(
            201,
            json!({"ref": "refs/heads/feature/new", "object": {"sha": "base-sha"}}),
        ),
    );
    mock.route(
        "DELETE",
        "/repos/acme/app/git/refs/heads/feature/new",
        Reply::empty(204),
    );
    mock.route(
        "GET",
        "/repos/acme/app/commits/abc123",
        Reply::json(200, json!({"sha": "abc123", "commit": {"message": "m"}})),
    );
    mock.route(
        "GET",
        "/repos/acme/app/git/ref/heads/feature/x",
        Reply::json(200, json!({"object": {"sha": "head1"}})),
    );
    mock.route(
        "GET",
        "/repos/acme/app/git/commits/head1",
        Reply::json(200, json!({"tree": {"sha": "tree0"}})),
    );
    mock.route(
        "POST",
        "/repos/acme/app/git/blobs",
        Reply::json(201, json!({"sha": "blob1"})),
    );
    mock.route(
        "POST",
        "/repos/acme/app/git/trees",
        Reply::json(201, json!({"sha": "tree1"})),
    );
    mock.route(
        "POST",
        "/repos/acme/app/git/commits",
        Reply::json(
            201,
            json!({"sha": "newcommit", "message": "Create new.txt"}),
        ),
    );
    mock.route(
        "PATCH",
        "/repos/acme/app/git/refs/heads/feature/x",
        Reply::json(
            200,
            json!({"ref": "refs/heads/feature/x", "object": {"sha": "newcommit"}}),
        ),
    );
    mock.route(
        "GET",
        "/repos/acme/app/commits/abc123/check-runs",
        Reply::json(
            200,
            json!({
                "total_count": 1,
                "check_runs": [{
                    "id": 1,
                    "name": "ci",
                    "status": "completed",
                    "conclusion": "success",
                    "started_at": "2026-12-15T00:00:00Z",
                    "completed_at": "2026-12-15T00:01:00Z",
                    "html_url": "https://example.test/check/1"
                }]
            }),
        ),
    );
    mock.route(
        "GET",
        "/repos/acme/app/commits/abc123/status",
        Reply::json(
            200,
            json!({"state": "success", "statuses": [{"state": "success"}]}),
        ),
    );
    let base = serve(mock.clone()).await;

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({"op": "branches_list", "repo": REPO, "page": 2, "per_page": 15}),
    )
    .await;
    assert_eq!(value[0]["name"], "main");
    assert_eq!(requests.len(), 1);
    assert_request(
        &requests[0],
        "GET",
        "/repos/acme/app/branches?page=2&per_page=15",
    );

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "branches_get",
            "repo": REPO,
            "branch": "refs/heads/feature/x"
        }),
    )
    .await;
    assert_eq!(value["name"], "feature/x");
    assert_eq!(requests.len(), 1);
    assert_request(&requests[0], "GET", "/repos/acme/app/branches/feature/x");

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "branches_create",
            "repo": REPO,
            "branch": "feature/new",
            "base": "main"
        }),
    )
    .await;
    assert_eq!(value["ref"], "refs/heads/feature/new");
    assert_eq!(requests.len(), 3);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(&requests[1], "GET", "/repos/acme/app/git/ref/heads/main");
    assert_request(&requests[2], "POST", "/repos/acme/app/git/refs");
    assert_body(
        &requests[2],
        json!({"ref": "refs/heads/feature/new", "sha": "base-sha"}),
    );

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({"op": "branches_delete", "repo": REPO, "branch": "feature/new"}),
    )
    .await;
    assert_eq!(
        value,
        json!({"deleted": true, "repo": REPO, "branch": "feature/new"})
    );
    assert_eq!(requests.len(), 2);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(
        &requests[1],
        "DELETE",
        "/repos/acme/app/git/refs/heads/feature/new",
    );
    assert_no_body(&requests[1]);

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({"op": "commits_get", "repo": REPO, "sha": "abc123"}),
    )
    .await;
    assert_eq!(value["sha"], "abc123");
    assert_eq!(requests.len(), 1);
    assert_request(&requests[0], "GET", "/repos/acme/app/commits/abc123");

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "commits_create_file_changes",
            "repo": REPO,
            "branch": "refs/heads/feature/x",
            "message": "Create new.txt",
            "changes": [
                {"path": "new.txt", "content": "hello\n"},
                {"path": "old.txt", "delete": true}
            ]
        }),
    )
    .await;
    assert_eq!(value["branch"], "feature/x");
    assert_eq!(value["expected_head_sha"], Value::Null);
    assert_eq!(value["commit"]["sha"], "newcommit");
    assert_eq!(value["ref"]["object"]["sha"], "newcommit");
    assert_eq!(requests.len(), 7);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(
        &requests[1],
        "GET",
        "/repos/acme/app/git/ref/heads/feature/x",
    );
    assert_request(&requests[2], "GET", "/repos/acme/app/git/commits/head1");
    assert_request(&requests[3], "POST", "/repos/acme/app/git/blobs");
    assert_body(
        &requests[3],
        json!({"content": "hello\n", "encoding": "utf-8"}),
    );
    assert_request(&requests[4], "POST", "/repos/acme/app/git/trees");
    assert_body(
        &requests[4],
        json!({
            "base_tree": "tree0",
            "tree": [
                {"path": "new.txt", "mode": "100644", "type": "blob", "sha": "blob1"},
                {"path": "old.txt", "mode": "100644", "type": "blob", "sha": null}
            ]
        }),
    );
    assert_request(&requests[5], "POST", "/repos/acme/app/git/commits");
    assert_body(
        &requests[5],
        json!({"message": "Create new.txt", "tree": "tree1", "parents": ["head1"]}),
    );
    assert_request(
        &requests[6],
        "PATCH",
        "/repos/acme/app/git/refs/heads/feature/x",
    );
    assert_body(&requests[6], json!({"sha": "newcommit", "force": false}));

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "commits_checks",
            "repo": REPO,
            "sha": "abc123",
            "expected_checks": 1,
            "required_checks": ["ci"]
        }),
    )
    .await;
    assert_eq!(value["verdict"], "passed");
    assert_eq!(value["repo"], REPO);
    assert_eq!(value["sha"], "abc123");
    assert_eq!(value["checks"].as_array().map(Vec::len), Some(1));
    assert_eq!(value["checks"][0]["name"], "ci");
    assert_eq!(value["combined_status"]["state"], "success");
    assert_eq!(requests.len(), 2);
    assert_request(
        &requests[0],
        "GET",
        "/repos/acme/app/commits/abc123/check-runs?per_page=100&page=1",
    );
    assert_request(&requests[1], "GET", "/repos/acme/app/commits/abc123/status");
    assert_eq!(mock.unexpected(), 0);
}

#[tokio::test]
async fn pull_request_operations_build_and_parse_requests() {
    let mock = Mock::new();
    mock.route("GET", "/repos/acme/app", Reply::json(200, repo_meta()));
    mock.route(
        "POST",
        "/repos/acme/app/pulls",
        Reply::json(201, json!({"number": 7, "title": "New PR", "draft": true})),
    );
    mock.route(
        "GET",
        "/repos/acme/app/pulls",
        Reply::json(200, json!([{"number": 7}])),
    );
    mock.route(
        "GET",
        "/repos/acme/app/pulls/7",
        Reply::json(
            200,
            json!({
                "number": 7,
                "state": "open",
                "draft": false,
                "merged": false,
                "mergeable": true,
                "title": "PR",
                "head": {"ref": "feature/x", "sha": "abc123"},
                "base": {"ref": "main"}
            }),
        ),
    );
    mock.route(
        "PATCH",
        "/repos/acme/app/pulls/7",
        Reply::json(200, json!({"number": 7, "state": "closed", "draft": false})),
    );
    mock.route(
        "POST",
        "/repos/acme/app/pulls/7/reviews",
        Reply::json(200, json!({"id": 55, "state": "CHANGES_REQUESTED"})),
    );
    mock.route(
        "POST",
        "/repos/acme/app/issues/7/comments",
        Reply::json(201, json!({"id": 66, "body": "note"})),
    );
    mock.route(
        "GET",
        "/repos/acme/app/commits/abc123/check-runs",
        Reply::json(
            200,
            json!({
                "total_count": 1,
                "check_runs": [{
                    "id": 1,
                    "name": "ci",
                    "status": "completed",
                    "conclusion": "success"
                }]
            }),
        ),
    );
    mock.route(
        "GET",
        "/repos/acme/app/commits/abc123/status",
        Reply::json(200, json!({"state": "success", "statuses": []})),
    );
    mock.route(
        "PUT",
        "/repos/acme/app/pulls/7/merge",
        Reply::json(200, json!({"merged": true, "sha": "merge-sha"})),
    );
    mock.route(
        "POST",
        "/graphql",
        Reply::json(
            200,
            json!({
                "data": {
                    "repository": {"pullRequest": {"id": "PR_kwDO"}},
                    "markPullRequestReadyForReview": {
                        "pullRequest": {"id": "PR_kwDO", "isDraft": false}
                    }
                }
            }),
        ),
    );
    let base = serve(mock.clone()).await;

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "pulls_create",
            "repo": REPO,
            "title": "New PR",
            "head": "feature/x",
            "body": "Body",
            "draft": true
        }),
    )
    .await;
    assert_eq!(value["number"], 7);
    assert_eq!(requests.len(), 2);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(&requests[1], "POST", "/repos/acme/app/pulls");
    assert_body(
        &requests[1],
        json!({
            "title": "New PR",
            "head": "feature/x",
            "base": "main",
            "body": "Body",
            "draft": true
        }),
    );

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({"op": "pulls_get", "repo": REPO, "pull_number": 7}),
    )
    .await;
    assert_eq!(value["number"], 7);
    assert_eq!(requests.len(), 1);
    assert_request(&requests[0], "GET", "/repos/acme/app/pulls/7");

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "pulls_list",
            "repo": REPO,
            "state": "open",
            "head": "acme:feature",
            "base": "refs/heads/main",
            "page": 1,
            "per_page": 5
        }),
    )
    .await;
    assert_eq!(value[0]["number"], 7);
    assert_eq!(requests.len(), 1);
    assert_request(
        &requests[0],
        "GET",
        "/repos/acme/app/pulls?state=open&head=acme%3Afeature&base=main&page=1&per_page=5",
    );

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "pulls_update",
            "repo": REPO,
            "pull_number": 7,
            "title": "Updated",
            "body": "new",
            "state": "closed",
            "base": "feature/x"
        }),
    )
    .await;
    assert_eq!(value["state"], "closed");
    assert_eq!(requests.len(), 2);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(&requests[1], "PATCH", "/repos/acme/app/pulls/7");
    assert_body(
        &requests[1],
        json!({
            "title": "Updated",
            "body": "new",
            "state": "closed",
            "base": "feature/x"
        }),
    );

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "pulls_review",
            "repo": REPO,
            "pull_number": 7,
            "review_event": "request_changes",
            "body": "fix",
            "sha": SHA40
        }),
    )
    .await;
    assert_eq!(value["id"], 55);
    assert_eq!(requests.len(), 2);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(&requests[1], "POST", "/repos/acme/app/pulls/7/reviews");
    assert_body(
        &requests[1],
        json!({
            "event": "REQUEST_CHANGES",
            "body": "fix",
            "commit_id": SHA40
        }),
    );

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "pulls_comment",
            "repo": REPO,
            "pull_number": 7,
            "body": "note"
        }),
    )
    .await;
    assert_eq!(value["id"], 66);
    assert_eq!(requests.len(), 2);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(&requests[1], "POST", "/repos/acme/app/issues/7/comments");
    assert_body(&requests[1], json!({"body": "note"}));

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "pulls_checks",
            "repo": REPO,
            "pull_number": 7,
            "expected_checks": 1,
            "required_checks": ["ci"]
        }),
    )
    .await;
    assert_eq!(value["verdict"], "passed");
    assert_eq!(value["pr_number"], 7);
    assert_eq!(value["head_sha"], "abc123");
    assert_eq!(value["checks"].as_array().map(Vec::len), Some(1));
    assert_eq!(value["combined_status"]["state"], "success");
    assert_eq!(requests.len(), 3);
    assert_request(&requests[0], "GET", "/repos/acme/app/pulls/7");
    assert_request(
        &requests[1],
        "GET",
        "/repos/acme/app/commits/abc123/check-runs?per_page=100&page=1",
    );
    assert_request(&requests[2], "GET", "/repos/acme/app/commits/abc123/status");

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "pulls_merge",
            "repo": REPO,
            "pull_number": 7,
            "merge_method": "squash",
            "commit_title": "t",
            "commit_message": "m",
            "sha": "abc123"
        }),
    )
    .await;
    assert_eq!(value["merged"], true);
    assert_eq!(requests.len(), 2);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(&requests[1], "PUT", "/repos/acme/app/pulls/7/merge");
    assert_body(
        &requests[1],
        json!({
            "merge_method": "squash",
            "commit_title": "t",
            "commit_message": "m",
            "sha": "abc123"
        }),
    );

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({"op": "pulls_mark_ready", "repo": REPO, "pull_number": 7}),
    )
    .await;
    assert_eq!(value["draft"], false);
    assert_eq!(requests.len(), 4);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(&requests[1], "POST", "/graphql");
    assert_request(&requests[2], "POST", "/graphql");
    assert!(
        requests[2].body.as_ref().expect("body")["query"]
            .as_str()
            .expect("query")
            .contains("markPullRequestReadyForReview")
    );
    assert_eq!(
        requests[2].body.as_ref().expect("body")["variables"]["pullRequestId"],
        "PR_kwDO"
    );
    assert_request(&requests[3], "GET", "/repos/acme/app/pulls/7");
    assert_eq!(mock.unexpected(), 0);
}

#[tokio::test]
async fn actions_workflow_and_repo_reads_build_and_parse_requests() {
    let mock = Mock::new();
    mock.route("GET", "/repos/acme/app", Reply::json(200, repo_meta()));
    mock.route(
        "GET",
        "/repos/acme/app/actions/runs",
        Reply::json(
            200,
            json!({"total_count": 1, "workflow_runs": [{"id": 99}]}),
        ),
    );
    mock.route(
        "GET",
        "/repos/acme/app/actions/runs/99",
        Reply::json(
            200,
            json!({"id": 99, "status": "completed", "conclusion": "success"}),
        ),
    );
    mock.route(
        "GET",
        "/repos/acme/app/actions/runs/99/jobs",
        Reply::json(
            200,
            json!({"total_count": 1, "jobs": [{"id": 1, "name": "build"}]}),
        ),
    );
    let log_bytes = b"PK\x03\x04log".to_vec();
    mock.route(
        "GET",
        "/repos/acme/app/actions/runs/99/logs",
        Reply::bytes(200, "application/zip", log_bytes.clone()),
    );
    mock.route(
        "POST",
        "/repos/acme/app/actions/runs/99/rerun",
        Reply::empty(204),
    );
    mock.route(
        "POST",
        "/repos/acme/app/actions/runs/99/cancel",
        Reply::empty(202),
    );
    mock.route(
        "GET",
        "/repos/acme/app/actions/workflows",
        Reply::json(
            200,
            json!({"total_count": 1, "workflows": [{"id": 1, "name": "CI"}]}),
        ),
    );
    mock.route(
        "POST",
        "/repos/acme/app/actions/workflows/ci.yml/dispatches",
        Reply::empty(204),
    );
    mock.route(
        "PUT",
        "/repos/acme/app/actions/workflows/ci.yml/enable",
        Reply::empty(204),
    );
    mock.route(
        "PUT",
        "/repos/acme/app/actions/workflows/ci.yml/disable",
        Reply::empty(204),
    );
    mock.route(
        "GET",
        "/repos/acme/app/git/trees/feature/x",
        Reply::json(
            200,
            json!({
                "sha": "tree-sha",
                "tree": [
                    {"path": "src/lib.rs", "mode": "100644", "type": "blob", "size": 10, "sha": "abc"},
                    {"path": "README.md", "mode": "100644", "type": "blob", "size": 5, "sha": "def"}
                ],
                "truncated": false
            }),
        ),
    );
    mock.route(
        "GET",
        "/repos/acme/app/contents",
        Reply::json(
            200,
            json!([{"name": "src", "path": "src", "type": "dir", "size": 0, "sha": "root"}]),
        ),
    );
    mock.route(
        "GET",
        "/repos/acme/app/contents/src",
        Reply::json(
            200,
            json!([{"name": "lib.rs", "path": "src/lib.rs", "type": "file", "size": 10, "sha": "abc"}]),
        ),
    );
    mock.route(
        "GET",
        "/repos/acme/app/contents/src/lib.rs",
        Reply::json(
            200,
            json!({
                "name": "lib.rs",
                "path": "src/lib.rs",
                "type": "file",
                "size": 5,
                "sha": "abc",
                "encoding": "base64",
                "content": "aGVs\nbG8=\n"
            }),
        ),
    );
    mock.route(
        "GET",
        "/search/code",
        Reply::json(
            200,
            json!({
                "total_count": 2,
                "items": [
                    {
                        "path": "src/lib.rs",
                        "name": "lib.rs",
                        "sha": "abc",
                        "repository": {"full_name": "acme/app"},
                        "html_url": "https://example/1",
                        "text_matches": [{"fragment": "fn main"}]
                    },
                    {
                        "path": "other.rs",
                        "name": "other.rs",
                        "sha": "def",
                        "repository": {"full_name": "other/repo"},
                        "html_url": "https://example/2"
                    }
                ]
            }),
        ),
    );
    let base = serve(mock.clone()).await;

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "actions_runs_list",
            "repo": REPO,
            "branch": "feature/x",
            "status": "completed",
            "event": "push",
            "head_sha": "abc123",
            "page": 2,
            "per_page": 20
        }),
    )
    .await;
    assert_eq!(value["total_count"], 1);
    assert_eq!(requests.len(), 1);
    assert_request(
        &requests[0],
        "GET",
        "/repos/acme/app/actions/runs?branch=feature%2Fx&status=completed&event=push\
         &head_sha=abc123&page=2&per_page=20",
    );

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({"op": "actions_runs_get", "repo": REPO, "run_id": 99}),
    )
    .await;
    assert_eq!(value["id"], 99);
    assert_eq!(value["status"], "completed");
    assert_eq!(value["jobs_total_count"], 1);
    assert_eq!(value["jobs"].as_array().map(Vec::len), Some(1));
    assert_eq!(value["jobs"][0]["name"], "build");
    assert_eq!(requests.len(), 2);
    assert_request(&requests[0], "GET", "/repos/acme/app/actions/runs/99");
    assert_request(
        &requests[1],
        "GET",
        "/repos/acme/app/actions/runs/99/jobs?per_page=100&page=1",
    );

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({"op": "actions_runs_logs", "repo": REPO, "run_id": 99}),
    )
    .await;
    assert_eq!(value["encoding"], "base64");
    assert_eq!(value["content_type"], "application/zip");
    assert_eq!(value["bytes"], log_bytes.len());
    assert_eq!(value["content"], base64_encode(&log_bytes));
    assert_eq!(requests.len(), 1);
    assert_request(&requests[0], "GET", "/repos/acme/app/actions/runs/99/logs");
    assert_no_body(&requests[0]);

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "actions_runs_rerun",
            "repo": REPO,
            "run_id": 99,
            "enable_debug_logging": true
        }),
    )
    .await;
    // `failed_only` tells this answer from the one of `actions_runs_rerun_failed`.
    assert_eq!(
        value,
        json!({"rerun": true, "repo": REPO, "run_id": 99, "failed_only": false})
    );
    assert_eq!(requests.len(), 2);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(
        &requests[1],
        "POST",
        "/repos/acme/app/actions/runs/99/rerun",
    );
    assert_body(&requests[1], json!({"enable_debug_logging": true}));

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({"op": "actions_runs_rerun", "repo": REPO, "run_id": 99}),
    )
    .await;
    assert_eq!(value["rerun"], true);
    assert_eq!(requests.len(), 2);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(
        &requests[1],
        "POST",
        "/repos/acme/app/actions/runs/99/rerun",
    );
    assert_no_body(&requests[1]);

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({"op": "actions_runs_cancel", "repo": REPO, "run_id": 99}),
    )
    .await;
    assert_eq!(
        value,
        json!({"cancelled": true, "repo": REPO, "run_id": 99})
    );
    assert_eq!(requests.len(), 2);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(
        &requests[1],
        "POST",
        "/repos/acme/app/actions/runs/99/cancel",
    );
    assert_no_body(&requests[1]);

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({"op": "workflows_list", "repo": REPO, "page": 2, "per_page": 5}),
    )
    .await;
    assert_eq!(value["workflows"][0]["name"], "CI");
    assert_eq!(requests.len(), 1);
    assert_request(
        &requests[0],
        "GET",
        "/repos/acme/app/actions/workflows?page=2&per_page=5",
    );

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "workflows_dispatch",
            "repo": REPO,
            "workflow_id": "ci.yml",
            "ref": "main",
            "inputs": {"target": "x"}
        }),
    )
    .await;
    assert_eq!(
        value,
        json!({"dispatched": true, "repo": REPO, "workflow_id": "ci.yml", "ref": "main"})
    );
    assert_eq!(requests.len(), 2);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(
        &requests[1],
        "POST",
        "/repos/acme/app/actions/workflows/ci.yml/dispatches",
    );
    assert_body(
        &requests[1],
        json!({"ref": "main", "inputs": {"target": "x"}}),
    );

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({"op": "workflows_enable", "repo": REPO, "workflow_id": "ci.yml"}),
    )
    .await;
    assert_eq!(
        value,
        json!({"enabled": true, "repo": REPO, "workflow_id": "ci.yml"})
    );
    assert_eq!(requests.len(), 2);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(
        &requests[1],
        "PUT",
        "/repos/acme/app/actions/workflows/ci.yml/enable",
    );
    assert_no_body(&requests[1]);

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({"op": "workflows_disable", "repo": REPO, "workflow_id": "ci.yml"}),
    )
    .await;
    assert_eq!(
        value,
        json!({"disabled": true, "repo": REPO, "workflow_id": "ci.yml"})
    );
    assert_eq!(requests.len(), 2);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(
        &requests[1],
        "PUT",
        "/repos/acme/app/actions/workflows/ci.yml/disable",
    );
    assert_no_body(&requests[1]);

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({"op": "repo_tree", "repo": REPO, "ref": "feature/x"}),
    )
    .await;
    assert_eq!(value["repo"], REPO);
    assert_eq!(value["target"], "feature/x");
    assert_eq!(value["tree_sha"], "tree-sha");
    assert_eq!(value["total_entries"], 2);
    assert_eq!(value["entries"].as_array().map(Vec::len), Some(2));
    assert_eq!(value["entries"][0]["path"], "src/lib.rs");
    assert_eq!(value["entries"][1]["sha"], "def");
    assert_eq!(value["truncated"], false);
    assert_eq!(requests.len(), 1);
    assert_request(
        &requests[0],
        "GET",
        "/repos/acme/app/git/trees/feature/x?recursive=1",
    );

    let (value, requests) =
        run_ok(&mock, &base, json!({"op": "repo_contents", "repo": REPO})).await;
    assert_eq!(value["kind"], "directory");
    assert_eq!(value["path"], "");
    assert_eq!(value["entries"][0]["name"], "src");
    assert_eq!(requests.len(), 1);
    assert_request(&requests[0], "GET", "/repos/acme/app/contents");

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({"op": "repo_contents", "repo": REPO, "path": "src", "ref": "main"}),
    )
    .await;
    assert_eq!(value["kind"], "directory");
    assert_eq!(value["path"], "src");
    assert_eq!(value["total_entries"], 1);
    assert_eq!(value["entries"][0]["name"], "lib.rs");
    assert_eq!(value["truncated"], false);
    assert_eq!(requests.len(), 1);
    assert_request(&requests[0], "GET", "/repos/acme/app/contents/src?ref=main");

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "repo_contents",
            "repo": REPO,
            "path": "src/lib.rs",
            "ref": "main"
        }),
    )
    .await;
    assert_eq!(value["kind"], "file");
    assert_eq!(value["name"], "lib.rs");
    assert_eq!(value["path"], "src/lib.rs");
    assert_eq!(value["encoding"], "base64");
    assert_eq!(value["content"], "aGVsbG8=");
    assert_eq!(value["size"], 5);
    assert_eq!(value["truncated"], false);
    assert_eq!(requests.len(), 1);
    assert_request(
        &requests[0],
        "GET",
        "/repos/acme/app/contents/src/lib.rs?ref=main",
    );

    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "code_search",
            "repo": REPO,
            "query": "fn main",
            "per_page": 50,
            "page": 2
        }),
    )
    .await;
    assert_eq!(value["repo"], REPO);
    assert_eq!(value["query"], "fn main");
    assert_eq!(value["total_count"], Value::Null);
    assert_eq!(value["page"], 2);
    assert_eq!(value["per_page"], 50);
    let items = value["items"].as_array().expect("search items");
    assert_eq!(items.len(), 1, "foreign repository filtered: {value}");
    assert_eq!(items[0]["path"], "src/lib.rs");
    assert_eq!(items[0]["text_matches"][0]["fragment"], "fn main");
    assert_eq!(value["truncated"], false);
    assert_eq!(requests.len(), 1);
    assert_request(
        &requests[0],
        "GET",
        "/search/code?q=repo%3Aacme%2Fapp%20fn%20main&per_page=50&page=2",
    );
    assert_eq!(mock.unexpected(), 0);
}

type ErrorCase = (
    u16,
    &'static str,
    StatusCode,
    bool,
    Option<(&'static str, &'static str)>,
);

#[tokio::test]
async fn github_error_statuses_map_to_service_envelopes() {
    let cases: [ErrorCase; 7] = [
        (401, "Unauthorized", StatusCode::FORBIDDEN, false, None),
        (403, "Forbidden", StatusCode::FORBIDDEN, false, None),
        (
            403,
            "rate limited",
            StatusCode::SERVICE_UNAVAILABLE,
            true,
            Some(("x-ratelimit-remaining", "0")),
        ),
        (404, "Not Found", StatusCode::NOT_FOUND, false, None),
        (
            429,
            "Too Many Requests",
            StatusCode::TOO_MANY_REQUESTS,
            true,
            None,
        ),
        (
            500,
            "Internal Server Error",
            StatusCode::BAD_GATEWAY,
            true,
            None,
        ),
        (
            422,
            "Unprocessable Entity",
            StatusCode::UNPROCESSABLE_ENTITY,
            false,
            None,
        ),
    ];
    for (status, message, expected_status, retryable, header) in cases {
        let mock = Mock::new();
        let mut reply = Reply::json(
            status,
            json!({"message": message, "documentation_url": "https://docs.example"}),
        );
        if let Some((name, value)) = header {
            reply = reply.header(name, value);
        }
        mock.route("GET", "/repos/acme/app/issues", reply);
        let base = serve(mock.clone()).await;
        let error = invoke(&mock, &base, json!({"op": "issues_list", "repo": REPO}))
            .await
            .expect_err("error status must fail");
        let expected_code = match status {
            404 => "github_not_found",
            401 | 403 if !retryable => "github_permission_denied",
            _ => "github_api_error",
        };
        assert_coded(error, expected_status, expected_code, retryable);
        let requests = mock.take_api_requests();
        assert_eq!(requests.len(), 1);
        assert_request(&requests[0], "GET", "/repos/acme/app/issues");
        assert_eq!(mock.unexpected(), 0);
    }

    // A token mint failure is a retryable 502 naming the installation-token failure.
    let mock = Mock::new();
    mock.route(
        "POST",
        "/app/installations/2/access_tokens",
        Reply::json(500, json!({"message": "app down"})),
    );
    let base = serve(mock.clone()).await;
    let error = invoke(&mock, &base, json!({"op": "issues_list", "repo": REPO}))
        .await
        .expect_err("token failure must fail");
    assert_coded(error, StatusCode::BAD_GATEWAY, "github_api_error", true);
    let requests = mock.take_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method, "POST");
    assert_eq!(requests[0].path, "/app/installations/2/access_tokens");

    // A write refused at the metadata read never reaches a mutation.
    let mock = Mock::new();
    mock.route(
        "GET",
        "/repos/acme/app",
        Reply::json(404, json!({"message": "Not Found"})),
    );
    let base = serve(mock.clone()).await;
    let error = invoke(
        &mock,
        &base,
        json!({"op": "issues_create", "repo": REPO, "title": "hello"}),
    )
    .await
    .expect_err("missing repo metadata must fail");
    assert_coded(error, StatusCode::NOT_FOUND, "github_not_found", false);
    let requests = mock.take_api_requests();
    assert_eq!(requests.len(), 1);
    assert_request(&requests[0], "GET", "/repos/acme/app");

    // A log download error maps through the same status table.
    let mock = Mock::new();
    mock.route(
        "GET",
        "/repos/acme/app/actions/runs/99/logs",
        Reply::json(404, json!({"message": "Not Found"})),
    );
    let base = serve(mock.clone()).await;
    let error = invoke(
        &mock,
        &base,
        json!({"op": "actions_runs_logs", "repo": REPO, "run_id": 99}),
    )
    .await
    .expect_err("missing log archive must fail");
    assert_coded(error, StatusCode::NOT_FOUND, "github_not_found", false);
    let requests = mock.take_api_requests();
    assert_eq!(requests.len(), 1);
    assert_request(&requests[0], "GET", "/repos/acme/app/actions/runs/99/logs");
}

// ─────────────────────────────────────────────────────────────────────────────
// Reading CI without `gh`
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn job_logs_come_back_as_filtered_redacted_text() {
    let mock = Mock::new();
    let base = serve(mock.clone()).await;
    // GitHub answers with a redirect to a pre-signed URL.
    mock.route(
        "GET",
        "/repos/acme/app/actions/jobs/77/logs",
        Reply::empty(302).header("location", "/signed/job-77.txt"),
    );
    let log = format!(
        "2026-12-30T10:00:00.0000000Z compiling\n\
         2026-12-30T10:00:01.0000000Z error[E0308]: mismatched types\n\
         2026-12-30T10:00:02.0000000Z   --> src/lib.rs:4:5\n\
         2026-12-30T10:00:03.0000000Z using {TOKEN} for upload\n"
    );
    mock.route(
        "GET",
        "/signed/job-77.txt",
        Reply::bytes(200, "text/plain", log.into_bytes()),
    );

    let (value, _) = run_ok(
        &mock,
        &base,
        json!({
            "op": "actions_job_logs", "repo": REPO, "job_id": 77,
            "pattern": "error[", "context_lines": 1
        }),
    )
    .await;
    assert_eq!(
        value["content"],
        "1-compiling\n2:error[E0308]: mismatched types\n3-  --> src/lib.rs:4:5\n"
    );
    assert_eq!(value["job_id"], 77);
    assert_eq!(value["matches"], 1);
    assert_eq!(value["total_lines"], 4);
    assert_eq!(value["truncated"], false);
    assert_eq!(value["scan_truncated"], false);

    let (value, _) = run_ok(
        &mock,
        &base,
        json!({"op": "actions_job_logs", "repo": REPO, "job_id": 77, "tail_lines": 1}),
    )
    .await;
    assert_eq!(value["content"], "4:using [redacted] for upload\n");
    assert_eq!(value["redactions"], 1);
    assert_eq!(value["omitted_lines"], 3);
    assert_eq!(value["truncated"], true);

    // A credential cannot be probed for with a pattern.
    let (value, _) = run_ok(
        &mock,
        &base,
        json!({"op": "actions_job_logs", "repo": REPO, "job_id": 77, "pattern": TOKEN}),
    )
    .await;
    assert_eq!(value["matches"], 0);

    mock.route(
        "GET",
        "/repos/acme/app/actions/jobs/78/logs",
        Reply::json(404, json!({"message": "Not Found"})),
    );
    let error = invoke(
        &mock,
        &base,
        json!({"op": "actions_job_logs", "repo": REPO, "job_id": 78}),
    )
    .await
    .expect_err("a job without a log is an error, not an empty log");
    assert_coded(error, StatusCode::NOT_FOUND, "github_not_found", false);

    mock.take_requests();
    let error = invoke(
        &mock,
        &base,
        json!({"op": "actions_job_logs", "repo": "other/repo", "job_id": 77}),
    )
    .await
    .expect_err("a repository off the source allowlist is refused");
    assert_coded(
        error,
        StatusCode::FORBIDDEN,
        "github_permission_denied",
        false,
    );
    assert!(mock.take_requests().is_empty(), "refused before any call");
}

const ARTIFACT_ZIP: &str = "/repos/acme/app/actions/artifacts/77/zip";

#[tokio::test]
async fn an_artifact_is_downloaded_in_parts() {
    let mock = Mock::new();
    let base = serve(mock.clone()).await;
    mock.route(
        "GET",
        ARTIFACT_ZIP,
        Reply::bytes(206, "application/zip", b"cdef".to_vec())
            .header("content-range", "bytes 2-5/10"),
    );
    let part = |offset: u64| {
        json!({
            "op": "actions_artifact_download", "repo": REPO, "artifact_id": 77,
            "offset": offset, "max_bytes": 4
        })
    };
    let (value, requests) = run_ok(&mock, &base, part(2)).await;
    let sent = requests
        .iter()
        .find(|request| request.path == ARTIFACT_ZIP)
        .expect("download request");
    assert_eq!(sent.headers["range"], "bytes=2-5");
    assert_eq!(value["content"], base64_encode(b"cdef"));
    assert_eq!(value["offset"], 2);
    assert_eq!(value["next_offset"], 6);
    assert_eq!(value["total_bytes"], 10);
    assert_eq!(value["truncated"], true);

    // A different range than asked for is never returned as if it were the right one.
    let error = invoke(&mock, &base, part(4))
        .await
        .expect_err("a mismatched range is refused");
    assert_coded(error, StatusCode::BAD_GATEWAY, "github_api_error", true);

    // A storage host that ignores ranges sends everything; the offset still holds.
    mock.route(
        "GET",
        ARTIFACT_ZIP,
        Reply::bytes(200, "application/zip", b"abcdefghij".to_vec()),
    );
    let (value, _) = run_ok(&mock, &base, part(8)).await;
    assert_eq!(value["content"], base64_encode(b"ij"));
    assert_eq!(value["next_offset"], Value::Null);
    assert_eq!(value["truncated"], false);

    let past_the_end = [
        Reply::bytes(200, "application/zip", b"abc".to_vec()),
        Reply::empty(416),
    ];
    for reply in past_the_end {
        mock.route("GET", ARTIFACT_ZIP, reply);
        let error = invoke(&mock, &base, part(8))
            .await
            .expect_err("an offset past the end is refused");
        assert!(
            matches!(&error, AppError::BadRequest(message) if message.contains("past the end")),
            "{error:?}"
        );
    }
}

#[tokio::test]
async fn an_artifact_lists_its_files_and_returns_one() {
    let mock = Mock::new();
    let base = serve(mock.clone()).await;
    let archive = stored_zip::stored_zip(&[
        ("reports/junit.xml", b"<testsuite/>"),
        ("core.bin", &[0xff, 0x00, 0xfe]),
    ]);
    mock.route(
        "GET",
        ARTIFACT_ZIP,
        Reply::bytes(200, "application/zip", archive),
    );
    let read = |extra: &Value| {
        let mut body = json!({
            "op": "actions_artifact_file_get", "repo": REPO, "artifact_id": 77
        });
        for (key, value) in extra.as_object().expect("object") {
            body[key] = value.clone();
        }
        body
    };

    let (value, _) = run_ok(&mock, &base, read(&json!({}))).await;
    assert_eq!(
        value["files"],
        json!([
            {"path": "reports/junit.xml", "bytes": 12},
            {"path": "core.bin", "bytes": 3}
        ])
    );
    let (value, _) = run_ok(
        &mock,
        &base,
        read(&json!({"path": "reports/junit.xml", "offset": 1, "max_bytes": 4})),
    )
    .await;
    assert_eq!(value["content"], "test");
    assert_eq!(value["encoding"], "utf-8");
    assert_eq!(value["next_offset"], 5);
    assert_eq!(value["total_bytes"], 12);
    assert_eq!(value["truncated"], true);
    let (value, _) = run_ok(&mock, &base, read(&json!({"path": "core.bin"}))).await;
    assert_eq!(value["encoding"], "base64");
    assert_eq!(value["content"], base64_encode(&[0xff, 0x00, 0xfe]));
    assert_eq!(value["truncated"], false);

    let error = invoke(&mock, &base, read(&json!({"path": "absent"})))
        .await
        .expect_err("a missing file is an error");
    assert_coded(
        error,
        StatusCode::NOT_FOUND,
        "artifact_file_not_found",
        false,
    );
    mock.take_requests();
    let error = invoke(&mock, &base, read(&json!({"path": "../secret"})))
        .await
        .expect_err("a traversal path is refused");
    assert!(matches!(error, AppError::BadRequest(_)), "{error:?}");
    assert!(mock.take_requests().is_empty(), "refused before any call");
}

#[tokio::test]
async fn only_the_failed_jobs_are_rerun() {
    let mock = Mock::new();
    let base = serve(mock.clone()).await;
    mock.route("GET", "/repos/acme/app", Reply::json(200, repo_meta()));
    // The whole-run endpoint is not mocked: calling it would fail the test.
    mock.route(
        "POST",
        "/repos/acme/app/actions/runs/9/rerun-failed-jobs",
        Reply::empty(201),
    );
    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "actions_runs_rerun_failed", "repo": REPO, "run_id": 9,
            "enable_debug_logging": true
        }),
    )
    .await;
    assert_eq!(value["failed_only"], true);
    assert_eq!(value["run_id"], 9);
    let sent = requests.last().expect("rerun request");
    assert_request(
        sent,
        "POST",
        "/repos/acme/app/actions/runs/9/rerun-failed-jobs",
    );
    assert_body(sent, json!({"enable_debug_logging": true}));
}

// ─────────────────────────────────────────────────────────────────────────────
// Sub-issues
// ─────────────────────────────────────────────────────────────────────────────

fn issue(number: u32, repo: &str) -> Value {
    json!({
        "id": 9_000 + number, "number": number, "title": format!("Issue {number}"),
        "state": "open", "state_reason": null,
        "repository_url": format!("https://api.github.com/repos/{repo}"),
        "html_url": format!("https://github.com/{repo}/issues/{number}")
    })
}

#[tokio::test]
async fn sub_issues_are_listed_linked_and_unlinked_by_number() {
    let mock = Mock::new();
    let base = serve(mock.clone()).await;
    mock.route("GET", "/repos/acme/app", Reply::json(200, repo_meta()));
    mock.route(
        "GET",
        "/repos/acme/app/issues/1/sub_issues",
        Reply::json(200, json!([issue(2, REPO), issue(8, "other/secret")])),
    );
    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "issues_sub_issues_list", "repo": REPO, "issue_number": 1,
            "page": 2, "per_page": 50
        }),
    )
    .await;
    assert_eq!(value["count"], 1);
    assert_eq!(value["sub_issues"][0]["number"], 2);
    assert_eq!(value["sub_issues"][0]["repo"], REPO);
    assert!(!value.to_string().contains("other/secret"));
    assert_request(
        requests.last().expect("list request"),
        "GET",
        "/repos/acme/app/issues/1/sub_issues?page=2&per_page=50",
    );

    mock.route(
        "GET",
        "/repos/acme/app/issues/2",
        Reply::json(200, issue(2, REPO)),
    );
    for (op, method, path, linked) in [
        (
            "issues_sub_issues_add",
            "POST",
            "/repos/acme/app/issues/1/sub_issues",
            true,
        ),
        (
            "issues_sub_issues_remove",
            "DELETE",
            "/repos/acme/app/issues/1/sub_issue",
            false,
        ),
    ] {
        mock.route(method, path, Reply::json(200, issue(1, REPO)));
        let (value, requests) = run_ok(
            &mock,
            &base,
            json!({"op": op, "repo": REPO, "issue_number": 1, "sub_issue_number": 2}),
        )
        .await;
        assert_eq!(value["linked"], linked);
        assert_eq!(value["sub_issue"]["number"], 2);
        let sent = requests.last().expect("link request");
        assert_request(sent, method, path);
        // GitHub links by database id, not by number.
        assert_body(sent, json!({"sub_issue_id": 9_002}));
    }
}

#[tokio::test]
async fn a_sub_issue_link_stays_inside_the_repository() {
    let mock = Mock::new();
    let base = serve(mock.clone()).await;
    mock.route("GET", "/repos/acme/app", Reply::json(200, repo_meta()));
    let mut pull = issue(3, REPO);
    pull["pull_request"] = json!({"url": "https://example.test"});
    mock.route("GET", "/repos/acme/app/issues/3", Reply::json(200, pull));
    // A transferred issue answers from its new home.
    mock.route(
        "GET",
        "/repos/acme/app/issues/4",
        Reply::json(200, issue(4, "other/repo")),
    );
    for (child, expected) in [
        (1, "own sub-issue"),
        (0, "sub_issue_number"),
        (3, "pull request"),
        (4, "not an issue of"),
    ] {
        mock.take_requests();
        let error = invoke(
            &mock,
            &base,
            json!({
                "op": "issues_sub_issues_add", "repo": REPO,
                "issue_number": 1, "sub_issue_number": child
            }),
        )
        .await
        .expect_err("an unusable child is refused");
        assert!(
            matches!(&error, AppError::BadRequest(message) if message.contains(expected)),
            "{child}: {error:?}"
        );
        assert!(
            mock.take_api_requests()
                .iter()
                .all(|request| request.method == "GET"),
            "nothing is linked for {child}"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Search
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_transferred_issue_is_not_followed() {
    let mock = Mock::new();
    let base = serve(mock.clone()).await;
    mock.route("GET", "/repos/acme/app", Reply::json(200, repo_meta()));
    // GitHub answers for a transferred issue with its new home, by repository id.
    let moved = "/repositories/99/issues/5";
    for method in ["GET", "POST", "PATCH", "DELETE"] {
        mock.route(method, moved, Reply::json(200, issue(5, "other/secret")));
        for tail in ["", "/comments", "/labels", "/sub_issues", "/sub_issue"] {
            mock.route(
                method,
                &format!("/repos/acme/app/issues/4{tail}"),
                Reply::json(307, json!({"url": moved})).header("location", moved),
            );
        }
    }
    mock.route(
        "GET",
        "/repos/acme/app/issues/2",
        Reply::json(200, issue(2, REPO)),
    );
    for body in [
        json!({"op": "issues_get", "issue_number": 4}),
        json!({"op": "issues_update", "issue_number": 4, "title": "x"}),
        json!({"op": "issues_comment", "issue_number": 4, "body": "x"}),
        json!({"op": "issues_close", "issue_number": 4}),
        json!({"op": "issues_labels_add", "issue_number": 4, "labels": ["x"]}),
        json!({"op": "issues_sub_issues_list", "issue_number": 4}),
        json!({"op": "issues_comments_list", "issue_number": 4}),
        json!({"op": "issues_sub_issues_add", "issue_number": 4, "sub_issue_number": 2}),
        json!({"op": "issues_sub_issues_remove", "issue_number": 4, "sub_issue_number": 2}),
        json!({"op": "issues_sub_issues_add", "issue_number": 2, "sub_issue_number": 4}),
    ] {
        let mut request = body.clone();
        request["repo"] = json!(REPO);
        mock.take_requests();
        let error = invoke(&mock, &base, request)
            .await
            .expect_err("a transferred issue is refused");
        assert!(!format!("{error:?}").contains("repositories/99"), "{body}");
        assert_coded(error, StatusCode::NOT_FOUND, "github_not_found", false);
        assert!(
            mock.take_requests()
                .iter()
                .all(|request| request.path != moved),
            "{body} reached the new repository"
        );
    }
}

/// An object as large as the ones GitHub nests in each row, under the names GitHub uses.
fn bulky(name: &str) -> Value {
    let mut object = json!({"full_name": name, "html_url": format!("https://github.com/{name}")});
    for index in 0..45 {
        object[format!("field_{index}_url")] = json!(format!(
            "https://api.github.com/repos/{name}/field_{index}{{/id}}"
        ));
    }
    object
}

/// @verify=BD-6
#[tokio::test]
async fn list_answers_stay_small_enough_for_an_agent() {
    const ROWS: usize = 30;
    const FORTY_KIB: usize = 40 * 1024;

    let mock = Mock::new();
    let base = serve(mock.clone()).await;
    let message = "why this change was made, at length\n".repeat(200);
    let repo = bulky(REPO);
    let pull = json!({
        "number": 7,
        "head": {"sha": SHA40, "ref": "topic", "repo": repo},
        "base": {"sha": SHA40, "ref": "main", "repo": repo}
    });
    let time = "2026-12-30T11:00:31Z";
    let run = json!({
        "id": 9, "name": "ci", "display_title": message, "event": "push", "status": "completed",
        "conclusion": "success", "head_sha": SHA40, "head_branch": "topic", "run_attempt": 2,
        "run_number": 5, "workflow_id": 3, "html_url": "https://github.com/acme/app/actions/runs/9",
        "created_at": time, "updated_at": time, "run_started_at": time,
        "actor": bulky("someone"), "triggering_actor": bulky("someone"),
        "head_commit": {"id": SHA40, "message": message},
        "repository": repo, "head_repository": repo, "pull_requests": vec![pull.clone(); 10]
    });
    let check = json!({
        "id": 4, "name": "ci", "status": "completed", "conclusion": "success",
        "html_url": "https://github.com/acme/app/runs/4", "started_at": time, "completed_at": time,
        "output": {"summary": message}, "app": bulky("app"), "pull_requests": [pull]
    });
    let commit = json!({
        "sha": SHA40, "commit": {"message": message, "author": {"name": "A", "date": time}},
        "author": bulky("someone"), "parents": [{"sha": SHA40}],
        "html_url": "https://github.com/acme/app/commit/1"
    });
    for (path, reply) in [
        (
            "/actions/runs".to_owned(),
            json!({"total_count": 900, "workflow_runs": vec![run.clone(); ROWS]}),
        ),
        ("/pulls".to_owned(), json!(vec![pull.clone(); ROWS])),
        ("/pulls/7".to_owned(), pull.clone()),
        ("/pulls/7/commits".to_owned(), json!(vec![commit; ROWS])),
        (
            format!("/commits/{SHA40}/check-runs"),
            json!({"total_count": ROWS, "check_runs": vec![check; ROWS]}),
        ),
        (
            format!("/commits/{SHA40}/status"),
            json!({
                "state": "success", "repository": repo,
                "statuses": [{"context": "lint", "state": "success", "creator": bulky("bot")}]
            }),
        ),
    ] {
        let path = format!("/repos/acme/app{path}");
        mock.route("GET", &path, Reply::json(200, reply));
    }
    let call = async |op: &str, extra: Value| {
        let mut body = extra;
        body["op"] = json!(op);
        body["repo"] = json!(REPO);
        let (value, _) = run_ok(&mock, &base, body).await;
        let size = value.to_string().len();
        assert!(size < FORTY_KIB, "{op} answered {size} bytes");
        value
    };

    let runs = call("actions_runs_list", json!({})).await;
    assert_eq!(runs["total_count"], 900);
    assert_eq!(runs["workflow_runs"].as_array().map(Vec::len), Some(ROWS));
    let row = &runs["workflow_runs"][0];
    for field in [
        "id",
        "name",
        "event",
        "status",
        "conclusion",
        "head_sha",
        "head_branch",
        "run_attempt",
        "run_number",
        "workflow_id",
        "html_url",
        "created_at",
        "updated_at",
        "run_started_at",
    ] {
        assert_eq!(row[field], run[field], "{field}");
    }

    let number = json!({"pull_number": 7});
    let checks = call("pulls_checks", number.clone()).await;
    assert_eq!(checks["verdict"], "passed");
    assert_eq!(checks["checks"].as_array().map(Vec::len), Some(ROWS));
    assert_eq!(
        checks["checks"][0],
        json!({
            "id": 4, "name": "ci", "status": "completed", "conclusion": "success",
            "started_at": time, "completed_at": time, "url": "https://github.com/acme/app/runs/4"
        })
    );
    assert_eq!(checks["combined_status"]["state"], "success");
    assert_eq!(checks["combined_status"]["statuses"][0]["context"], "lint");
    call("commits_checks", json!({"sha": SHA40})).await;

    let pulls = call("pulls_list", json!({})).await;
    assert_eq!(pulls[0]["head"]["repo"], json!({"full_name": REPO}));
    let commits = call("pulls_commits_list", number).await;
    let short = commits["commits"][0]["message"].as_str().expect("message");
    assert!(message.starts_with(short));
    assert_eq!(commits["commits"][0]["message_truncated"], true);
}

#[tokio::test]
async fn a_fork_outside_the_allowlist_is_not_described() {
    let mock = Mock::new();
    let base = serve(mock.clone()).await;
    let full = |name: &str| json!({"full_name": name, "private": true, "description": "about"});
    let short = |name: &str| json!({"id": 1, "name": "app", "url": format!("https://api.github.com/repos/{name}")});
    for (home, fork, kept) in [
        (full(REPO), short(REPO), true),
        (full("octo/secret"), short("octo/secret"), false),
        // GitHub sends null for a deleted fork.
        (Value::Null, Value::Null, true),
    ] {
        let pull = |head: &Value, base: &Value| {
            json!({
                "number": 7,
                "head": {"sha": SHA40, "ref": "topic", "repo": head},
                "base": {"sha": SHA40, "ref": "main", "repo": base}
            })
        };
        let given = pull(&home, &full(REPO));
        let run = json!({
            "id": 9, "head_sha": SHA40, "head_repository": home,
            "pull_requests": [pull(&fork, &short(REPO))]
        });
        let check = json!({
            "name": "ci", "status": "completed", "conclusion": "success",
            "pull_requests": [pull(&fork, &short(REPO))]
        });
        for (path, reply) in [
            ("/pulls/7", given.clone()),
            ("/pulls", json!([given])),
            (
                "/actions/runs",
                json!({"total_count": 1, "workflow_runs": [run]}),
            ),
            ("/actions/runs/9", run.clone()),
            (
                "/actions/runs/9/jobs",
                json!({"total_count": 0, "jobs": []}),
            ),
        ] {
            mock.route(
                "GET",
                &format!("/repos/acme/app{path}"),
                Reply::json(200, reply),
            );
        }
        let commit = format!("/repos/acme/app/commits/{SHA40}");
        mock.route(
            "GET",
            &format!("{commit}/check-runs"),
            Reply::json(200, json!({"total_count": 1, "check_runs": [check]})),
        );
        mock.route(
            "GET",
            &format!("{commit}/status"),
            Reply::json(200, json!({"state": "success", "statuses": []})),
        );

        let shown = |repository: &Value| {
            if kept {
                repository.clone()
            } else {
                Value::Null
            }
        };
        let expected = pull(&shown(&home), &full(REPO));
        let named = |repository: Value| {
            repository["full_name"]
                .as_str()
                .map_or(Value::Null, |name| json!({"full_name": name}))
        };
        let listed = pull(&named(shown(&home)), &named(full(REPO)));
        let embedded = pull(&shown(&fork), &short(REPO));
        let call = async |op: &str, extra: Value| {
            let mut body = extra;
            body["op"] = json!(op);
            body["repo"] = json!(REPO);
            let (value, _) = run_ok(&mock, &base, body).await;
            assert!(!value.to_string().contains("octo/secret"), "{op}: {value}");
            value
        };
        assert_eq!(call("pulls_get", json!({"pull_number": 7})).await, expected);
        assert_eq!(call("pulls_list", json!({})).await, json!([listed]));
        let list = call("actions_runs_list", json!({})).await;
        let one = call("actions_runs_get", json!({"run_id": 9})).await;
        assert_eq!(list["workflow_runs"][0]["head_sha"], SHA40);
        assert_eq!(one["head_sha"], SHA40);
        assert_eq!(one["head_repository"], shown(&home));
        assert_eq!(one["pull_requests"], json!([embedded]));
        let checks = call("pulls_checks", json!({"pull_number": 7})).await;
        assert_eq!(checks["head_sha"], SHA40);
        assert_eq!(checks["checks"][0]["name"], "ci");
    }
}

#[tokio::test]
async fn an_issue_document_names_no_other_repository() {
    let mock = Mock::new();
    let base = serve(mock.clone()).await;
    for (parent, kept) in [(REPO, true), ("other/secret", false)] {
        let mut document = issue(2, REPO);
        document["parent_issue_url"] =
            json!(format!("https://api.github.com/repos/{parent}/issues/1"));
        document["sub_issues_summary"] = json!({"total": 3, "completed": 1});
        mock.route(
            "GET",
            "/repos/acme/app/issues/2",
            Reply::json(200, document.clone()),
        );
        mock.route(
            "GET",
            "/repos/acme/app/issues",
            Reply::json(200, json!([document])),
        );
        let get = json!({"op": "issues_get", "repo": REPO, "issue_number": 2});
        let (one, _) = run_ok(&mock, &base, get).await;
        let (list, _) = run_ok(&mock, &base, json!({"op": "issues_list", "repo": REPO})).await;
        for answer in [&one, &list[0]] {
            assert_eq!(answer["number"], 2);
            assert_eq!(answer.get("parent_issue_url").is_some(), kept, "{answer}");
            assert!(answer.get("sub_issues_summary").is_none(), "{answer}");
        }
    }
}

#[tokio::test]
async fn code_search_reveals_nothing_about_another_repository() {
    let mock = Mock::new();
    let base = serve(mock.clone()).await;
    let hit = |repo: &str| json!({"path": "a.rs", "repository": {"full_name": repo}});
    let search = json!({"op": "code_search", "repo": REPO, "query": "path:src token"});
    for (items, count, total, truncated) in [
        (json!([hit(REPO)]), 1, json!(7), true),
        (
            json!([hit(REPO), hit("other/secret")]),
            1,
            Value::Null,
            false,
        ),
        (json!([hit("other/secret")]), 0, Value::Null, false),
        (json!([{"path": "unnamed.rs"}]), 0, Value::Null, false),
        // Beyond the last page, or a scope GitHub resolved to a repository of another name.
        (json!([]), 0, Value::Null, false),
    ] {
        mock.route(
            "GET",
            "/search/code",
            Reply::json(200, json!({"total_count": 7, "items": items})),
        );
        let (value, _) = run_ok(&mock, &base, search.clone()).await;
        assert_eq!(value["items"].as_array().map(Vec::len), Some(count));
        assert_eq!(value["total_count"], total, "{value}");
        assert_eq!(value["truncated"], truncated, "{value}");
        let text = value.to_string();
        assert!(!text.contains("other/secret") && !text.contains("unnamed.rs"));
    }

    mock.take_requests();
    for query in [
        "token repo:other/secret",
        "token REPO:other/secret",
        "-repo:acme/app token",
        "org:other token",
        "user:other token",
        "fork:true token",
        "x OR token",
        "NOT token",
        "(token)",
        "language:\"rust\"repo:other/secret",
        "\"open",
    ] {
        let error = invoke(
            &mock,
            &base,
            json!({"op": "code_search", "repo": REPO, "query": query}),
        )
        .await
        .expect_err("a query that could leave the repository is refused");
        assert!(
            matches!(error, AppError::BadRequest(_)),
            "{query}: {error:?}"
        );
    }
    assert!(mock.take_requests().is_empty(), "refused before any call");
}

#[tokio::test]
async fn issue_and_pull_search_stay_inside_the_repository() {
    let mock = Mock::new();
    let base = serve(mock.clone()).await;
    mock.route(
        "GET",
        "/search/issues",
        Reply::json(
            200,
            json!({"total_count": 1, "incomplete_results": false, "items": [issue(2, REPO)]}),
        ),
    );
    for (op, kind) in [("issues_search", "issue"), ("pulls_search", "pull-request")] {
        let (value, requests) = run_ok(
            &mock,
            &base,
            json!({"op": op, "repo": REPO, "query": "flaky is:open", "per_page": 5}),
        )
        .await;
        assert_eq!(value["count"], 1);
        assert_eq!(value["total_count"], 1);
        assert_eq!(value["items"][0]["number"], 2);
        assert_request(
            requests.last().expect("search request"),
            "GET",
            &format!(
                "/search/issues?q=repo%3Aacme%2Fapp%20is%3A{kind}%20flaky%20is%3Aopen&per_page=5"
            ),
        );
    }

    // Whatever GitHub answers, another repository's item and its count are withheld.
    mock.route(
        "GET",
        "/search/issues",
        Reply::json(
            200,
            json!({
                "total_count": 7, "incomplete_results": false,
                "items": [issue(2, REPO), issue(3, "other/secret"), {"number": 4}]
            }),
        ),
    );
    let (value, _) = run_ok(
        &mock,
        &base,
        json!({"op": "issues_search", "repo": REPO, "query": "flaky"}),
    )
    .await;
    assert_eq!(value["count"], 1);
    assert_eq!(value["total_count"], Value::Null);
    assert!(!value.to_string().contains("other/secret"));
    mock.route(
        "GET",
        "/search/issues",
        Reply::json(200, json!({"total_count": 7, "items": []})),
    );
    let (value, _) = run_ok(
        &mock,
        &base,
        json!({"op": "issues_search", "repo": REPO, "query": "flaky"}),
    )
    .await;
    assert_eq!(value["count"], 0);
    assert_eq!(value["total_count"], Value::Null);

    mock.take_requests();
    for query in [
        "repo:other/secret",
        "x org:other",
        "-user:acme",
        "x) OR (y",
        "\"open",
    ] {
        let error = invoke(
            &mock,
            &base,
            json!({"op": "issues_search", "repo": REPO, "query": query}),
        )
        .await
        .expect_err("a query that could leave the repository is refused");
        assert!(
            matches!(error, AppError::BadRequest(_)),
            "{query}: {error:?}"
        );
    }
    assert!(mock.take_requests().is_empty(), "refused before any call");
}

// ─────────────────────────────────────────────────────────────────────────────
// Projects v2
// ─────────────────────────────────────────────────────────────────────────────

fn project_item(number: u32, repo: &str, status: &str) -> Value {
    json!({
        "isArchived": false,
        "content": {
            "__typename": "Issue", "number": number, "title": "T", "state": "OPEN",
            "url": "https://example.test", "repository": {"nameWithOwner": repo},
            "labels": {"nodes": [{"name": "unit"}]}
        },
        "fieldValues": {"nodes": [{}, {"name": status, "field": {"name": "Status"}}]}
    })
}

fn project_answer(project: &Value) -> Reply {
    Reply::json(
        200,
        json!({"data": {"repositoryOwner": {"projectV2": project}}}),
    )
}

#[tokio::test]
async fn project_items_of_other_repositories_are_not_listed() {
    let mock = Mock::new();
    let base = serve(mock.clone()).await;
    mock.route(
        "POST",
        "/graphql",
        project_answer(&json!({
            "title": "Board",
            "items": {
                "pageInfo": {"hasNextPage": true, "endCursor": "next"},
                "nodes": [
                    project_item(1, REPO, "Ready"),
                    project_item(2, "other/secret", "Ready"),
                    project_item(3, REPO, "Done"),
                    {"isArchived": false, "content": null, "fieldValues": {"nodes": []}}
                ]
            }
        })),
    );
    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "projects_items_list", "repo": REPO, "project_number": 2,
            "project_field": "Status", "project_value": "Ready", "cursor": "here"
        }),
    )
    .await;
    assert_eq!(value["count"], 1);
    assert_eq!(value["items"][0]["number"], 1);
    assert_eq!(value["items"][0]["fields"], json!({"Status": "Ready"}));
    assert_eq!(value["items"][0]["labels"], json!(["unit"]));
    assert_eq!(value["next_cursor"], "next");
    assert_eq!(value["truncated"], true);
    let sent = requests.last().and_then(|request| request.body.as_ref());
    assert_eq!(
        sent.expect("graphql body")["variables"],
        json!({
            "owner": "acme", "number": 2, "first": 50, "after": "here",
            "filter": "repo:acme/app status:\"Ready\""
        })
    );

    // A hidden project and a refused one both name the permission to grant.
    let forbidden = json!({"errors": [{
        "type": "FORBIDDEN", "message": "Resource not accessible by integration"
    }]});
    for (reply, status, code) in [
        (
            project_answer(&Value::Null),
            StatusCode::NOT_FOUND,
            "github_not_found",
        ),
        (
            Reply::json(200, forbidden),
            StatusCode::FORBIDDEN,
            "github_permission_denied",
        ),
    ] {
        mock.route("POST", "/graphql", reply);
        let error = invoke(
            &mock,
            &base,
            json!({"op": "projects_items_list", "repo": REPO, "project_number": 2}),
        )
        .await
        .expect_err("an unusable project is an error");
        assert!(
            error
                .to_string()
                .contains("organization permission \"Projects\" (read)"),
            "{error}"
        );
        assert_coded(error, status, code, false);
    }
}

#[tokio::test]
async fn a_project_field_is_set_only_to_a_known_option_of_an_item_on_the_project() {
    let mock = Mock::new();
    let base = serve(mock.clone()).await;
    mock.route("GET", "/repos/acme/app", Reply::json(200, repo_meta()));
    // One reply serves the lookup and the mutation: each reads only its own part.
    let answer = |home: &str, typename: &str, project: &str, stored: &str| {
        Reply::json(
            200,
            json!({"data": {
                "repositoryOwner": {"projectV2": {
                    "id": "P", "title": "Board",
                    "field": {"id": "F", "name": "Status", "options": [
                        {"id": "o1", "name": "Ready"}, {"id": "o2", "name": "In Progress"}
                    ]}
                }},
                "repository": {"issueOrPullRequest": {
                    "__typename": typename,
                    "repository": {"nameWithOwner": home},
                    "projectItems": {"nodes": [{
                        "id": "I", "project": {"id": project},
                        "fieldValueByName": {"name": "Ready"}
                    }]}
                }},
                "updateProjectV2ItemFieldValue": {"projectV2Item": {
                    "fieldValueByName": {"name": stored}
                }}
            }}),
        )
    };
    let set = |value: &str| {
        json!({
            "op": "projects_item_field_set", "repo": REPO, "project_number": 2,
            "issue_number": 5, "project_field": "Status", "project_value": value
        })
    };
    let mutations = |requests: &[RecordedRequest]| {
        requests
            .iter()
            .filter_map(|request| request.body.as_ref())
            .filter(|body| {
                body["query"]
                    .as_str()
                    .is_some_and(|query| query.trim_start().starts_with("mutation"))
            })
            .cloned()
            .collect::<Vec<_>>()
    };

    mock.route(
        "POST",
        "/graphql",
        answer(REPO, "Issue", "P", "In Progress"),
    );
    let (value, requests) = run_ok(&mock, &base, set("In Progress")).await;
    assert_eq!(value["previous"], "Ready");
    assert_eq!(value["value"], "In Progress");
    assert_eq!(value["changed"], true);
    let sent = mutations(&requests);
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0]["variables"],
        json!({"project": "P", "item": "I", "fieldId": "F", "option": "o2", "field": "Status"})
    );

    let (value, requests) = run_ok(&mock, &base, set("Ready")).await;
    assert_eq!(value["changed"], false);
    assert!(mutations(&requests).is_empty(), "already set");

    let error = invoke(&mock, &base, set("Shipped"))
        .await
        .expect_err("an unknown option is refused");
    assert!(error.to_string().contains("Ready, In Progress"), "{error}");

    for reply in [
        answer(REPO, "Issue", "another project", "In Progress"),
        answer("other/secret", "Issue", "P", "In Progress"),
        answer(REPO, "PullRequest", "P", "In Progress"),
    ] {
        mock.route("POST", "/graphql", reply);
        let error = invoke(&mock, &base, set("In Progress"))
            .await
            .expect_err("an item that is not on the project is refused");
        assert_coded(error, StatusCode::NOT_FOUND, "github_not_found", false);
    }
    assert!(
        mutations(&mock.take_requests()).is_empty(),
        "nothing is written"
    );

    // A write GitHub accepts but does not apply is an error.
    mock.route("POST", "/graphql", answer(REPO, "Issue", "P", "Ready"));
    let error = invoke(&mock, &base, set("In Progress"))
        .await
        .expect_err("an unapplied change is an error");
    assert_coded(error, StatusCode::BAD_GATEWAY, "github_api_error", false);
}

// ─────────────────────────────────────────────────────────────────────────────
// Own comments
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn conversation_comments_are_listed_by_page() {
    const COMMENTS: &str = "/repos/acme/app/issues/7/comments";
    let mock = Mock::new();
    let base = serve(mock.clone()).await;
    let comment = |id: u32, body: Value| {
        json!({
            "id": id, "body": body, "user": {"login": "octo", "type": "User"},
            "author_association": "MEMBER", "created_at": "2026-12-30T10:00:00Z",
            "updated_at": "2026-12-30T11:00:00Z", "html_url": format!("https://example.test/{id}")
        })
    };
    mock.route(
        "GET",
        COMMENTS,
        Reply::json(
            200,
            json!([comment(1, json!("claimed")), comment(2, Value::Null)]),
        ),
    );
    let list = |page: u32, per_page: u32| {
        json!({
            "op": "issues_comments_list", "repo": REPO, "issue_number": 7,
            "page": page, "per_page": per_page
        })
    };
    let (value, requests) = run_ok(&mock, &base, list(3, 2)).await;
    assert_eq!(requests.len(), 1);
    assert_request(
        &requests[0],
        "GET",
        "/repos/acme/app/issues/7/comments?page=3&per_page=2",
    );
    assert_eq!(value["count"], 2);
    assert_eq!(value["next"], 4, "a full page can have a successor");
    assert_eq!(
        value["comments"][0],
        json!({
            "id": 1, "author": "octo", "author_type": "User", "author_association": "MEMBER",
            "created_at": "2026-12-30T10:00:00Z", "updated_at": "2026-12-30T11:00:00Z",
            "url": "https://example.test/1", "body": "claimed", "body_bytes": 7,
            "body_truncated": false
        })
    );
    assert_eq!(value["comments"][1]["body"], "");
    let (value, _) = run_ok(&mock, &base, list(1, 3)).await;
    assert_eq!(value["next"], Value::Null);
    let plain = json!({"op": "issues_comments_list", "repo": REPO, "issue_number": 7});
    let (_, requests) = run_ok(&mock, &base, plain).await;
    assert_eq!(requests[0].query.as_deref(), Some("page=1&per_page=30"));

    // The longest comment GitHub stores comes back whole; what follows it is marked.
    let longest = "\u{1F980}".repeat(65_536);
    mock.route(
        "GET",
        COMMENTS,
        Reply::json(
            200,
            json!([comment(1, json!(longest)), comment(2, json!("next"))]),
        ),
    );
    let (value, _) = run_ok(&mock, &base, list(1, 2)).await;
    assert_eq!(value["comments"][0]["body"], json!(longest));
    assert_eq!(value["comments"][0]["body_truncated"], false);
    assert_eq!(value["comments"][1]["body"], "");
    assert_eq!(value["comments"][1]["body_bytes"], 4);
    assert_eq!(value["comments"][1]["body_truncated"], true);
    assert_eq!(value["shortened_bodies"], 1);

    mock.take_requests();
    for (body, coded) in [
        (
            json!({"op": "issues_comments_list", "repo": "other/repo", "issue_number": 7}),
            true,
        ),
        (json!({"op": "issues_comments_list", "repo": REPO}), false),
        (list(0, 1), false),
        (list(1, 101), false),
    ] {
        let error = invoke(&mock, &base, body.clone())
            .await
            .expect_err("an unusable listing is refused");
        if coded {
            assert_coded(
                error,
                StatusCode::FORBIDDEN,
                "github_permission_denied",
                false,
            );
        } else {
            assert!(
                matches!(error, AppError::BadRequest(_)),
                "{body}: {error:?}"
            );
        }
    }
    assert!(mock.take_requests().is_empty(), "refused before any call");
}

#[tokio::test]
async fn only_the_apps_own_comments_can_be_edited_or_deleted() {
    const COMMENT: &str = "/repos/acme/app/issues/comments/50";
    let mock = Mock::new();
    let base = serve(mock.clone()).await;
    mock.route("GET", "/repos/acme/app", Reply::json(200, repo_meta()));
    mock.route(
        "POST",
        "/graphql",
        Reply::json(200, json!({"data": {"viewer": {"login": "our-app[bot]"}}})),
    );
    mock.route(
        "PATCH",
        COMMENT,
        Reply::json(200, json!({"html_url": "https://example.test/c"})),
    );
    mock.route("DELETE", COMMENT, Reply::empty(204));
    let edit = json!({
        "op": "issues_comment_edit", "repo": REPO, "comment_id": 50, "body": "corrected"
    });
    let delete = json!({"op": "issues_comment_delete", "repo": REPO, "comment_id": 50});

    mock.route(
        "GET",
        COMMENT,
        Reply::json(
            200,
            json!({"user": {"login": "our-app[bot]", "type": "Bot"}}),
        ),
    );
    let (value, requests) = run_ok(&mock, &base, edit.clone()).await;
    assert_eq!(value["edited"], true);
    let sent = requests.last().expect("edit request");
    assert_request(sent, "PATCH", COMMENT);
    assert_body(sent, json!({"body": "corrected"}));
    let (value, requests) = run_ok(&mock, &base, delete.clone()).await;
    assert_eq!(value["deleted"], true);
    assert_request(requests.last().expect("delete request"), "DELETE", COMMENT);

    // A person, another bot, a person with a look-alike name and a deleted account.
    for author in [
        json!({"login": "octo", "type": "User"}),
        json!({"login": "other-app[bot]", "type": "Bot"}),
        json!({"login": "our-app[bot]", "type": "User"}),
        Value::Null,
    ] {
        mock.route("GET", COMMENT, Reply::json(200, json!({"user": author})));
        for body in [&edit, &delete] {
            mock.take_requests();
            let error = invoke(&mock, &base, body.clone())
                .await
                .expect_err("another author's comment is refused");
            assert_coded(
                error,
                StatusCode::FORBIDDEN,
                "github_permission_denied",
                false,
            );
            assert!(
                mock.take_requests()
                    .iter()
                    .all(|request| request.method != "PATCH" && request.method != "DELETE"),
                "nothing is written"
            );
        }
    }
}

#[tokio::test]
async fn commits_create_file_changes_with_matching_expected_head_sha_echoes_it() {
    const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";
    let mock = Mock::new();
    mock.route("GET", "/repos/acme/app", Reply::json(200, repo_meta()));
    mock.route(
        "GET",
        "/repos/acme/app/git/ref/heads/feature/x",
        Reply::json(
            200,
            json!({"ref": "refs/heads/feature/x", "object": {"sha": HEAD}}),
        ),
    );
    mock.route(
        "GET",
        &format!("/repos/acme/app/git/commits/{HEAD}"),
        Reply::json(200, json!({"sha": HEAD, "tree": {"sha": "tree0"}})),
    );
    mock.route(
        "POST",
        "/repos/acme/app/git/blobs",
        Reply::json(201, json!({"sha": "blob1"})),
    );
    mock.route(
        "POST",
        "/repos/acme/app/git/trees",
        Reply::json(201, json!({"sha": "tree1"})),
    );
    mock.route(
        "POST",
        "/repos/acme/app/git/commits",
        Reply::json(201, json!({"sha": "newcommit", "message": "update"})),
    );
    mock.route(
        "PATCH",
        "/repos/acme/app/git/refs/heads/feature/x",
        Reply::json(
            200,
            json!({"ref": "refs/heads/feature/x", "object": {"sha": "newcommit"}}),
        ),
    );
    let base = serve(mock.clone()).await;
    let (value, requests) = run_ok(
        &mock,
        &base,
        json!({
            "op": "commits_create_file_changes",
            "repo": REPO,
            "branch": "feature/x",
            "message": "update",
            "expected_head_sha": HEAD,
            "changes": [{"path": "a.txt", "content": "hi"}]
        }),
    )
    .await;
    assert_eq!(value["expected_head_sha"], HEAD);
    assert_eq!(value["commit"]["sha"], "newcommit");
    assert_eq!(requests.len(), 7);
    assert_request(
        &requests[1],
        "GET",
        "/repos/acme/app/git/ref/heads/feature/x",
    );
    assert_request(&requests[5], "POST", "/repos/acme/app/git/commits");
    assert_body(
        &requests[5],
        json!({"message": "update", "tree": "tree1", "parents": [HEAD]}),
    );
    assert_request(
        &requests[6],
        "PATCH",
        "/repos/acme/app/git/refs/heads/feature/x",
    );
    assert_body(&requests[6], json!({"sha": "newcommit", "force": false}));
    assert_eq!(mock.unexpected(), 0);
}

#[tokio::test]
async fn commits_create_file_changes_mismatched_expected_head_sha_is_a_409_without_writes() {
    const EXPECTED: &str = "0123456789abcdef0123456789abcdef01234567";
    const CURRENT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let mock = Mock::new();
    mock.route("GET", "/repos/acme/app", Reply::json(200, repo_meta()));
    mock.route(
        "GET",
        "/repos/acme/app/git/ref/heads/feature/x",
        Reply::json(
            200,
            json!({"ref": "refs/heads/feature/x", "object": {"sha": CURRENT}}),
        ),
    );
    let base = serve(mock.clone()).await;
    let error = invoke(
        &mock,
        &base,
        json!({
            "op": "commits_create_file_changes",
            "repo": REPO,
            "branch": "feature/x",
            "message": "update",
            "expected_head_sha": EXPECTED,
            "changes": [{"path": "a.txt", "content": "hi"}]
        }),
    )
    .await
    .expect_err("a moved head must be refused");
    match error {
        AppError::Coded {
            status,
            code,
            details,
            retryable,
            ..
        } => {
            assert_eq!(status, StatusCode::CONFLICT, "status");
            assert_eq!(code, "head_moved", "code");
            assert!(!retryable, "not retryable");
            let details = details.expect("details");
            assert_eq!(details["repo"], REPO);
            assert_eq!(details["branch"], "feature/x");
            assert_eq!(details["expected_head_sha"], EXPECTED);
            assert_eq!(details["head_sha"], CURRENT);
        }
        other => panic!("expected coded error, got {other:?}"),
    }
    let requests = mock.take_api_requests();
    assert_eq!(requests.len(), 2);
    assert_request(&requests[0], "GET", "/repos/acme/app");
    assert_request(
        &requests[1],
        "GET",
        "/repos/acme/app/git/ref/heads/feature/x",
    );
    assert!(
        requests.iter().all(|request| request.method == "GET"),
        "a precondition mismatch writes nothing"
    );
    assert_eq!(mock.unexpected(), 0);
}
