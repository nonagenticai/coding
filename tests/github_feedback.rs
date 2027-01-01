//! `github` worker-side feedback job against a stub GitHub API and no database.

use std::sync::{Arc, Mutex};

use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::{Value, json};

use coding::domain::JobKind;
use coding::github::execute_with_allowlist;
use coding::github_app::GitHubApp;
use coding::github_gateway::{
    self, GithubAllowlists, GithubRequest, MAX_COMMIT_SUMMARY_BYTES, MAX_DIFF_FILES,
    MAX_PATCH_BYTES,
};
use coding::store::{JobClaim, LeaseOwner};

const READ: &str = "read/repo";
const WRITE: &str = "write/repo";
const JOB_ID: &str = "00000000-0000-0000-0000-000000000099";

#[derive(Clone, Default)]
struct Stub {
    inner: Arc<Mutex<Inner>>,
}

#[derive(Default)]
struct Inner {
    requests: usize,
    comment_posts: usize,
    comments: Vec<Value>,
    paths: Vec<String>,
}

async fn serve(stub: Stub) -> String {
    let app = Router::new().fallback(api).with_state(stub);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{address}")
}

#[allow(clippy::too_many_lines)] // reason: one stub router over every GitHub read/comment endpoint.
async fn api(State(stub): State<Stub>, request: Request) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    {
        let mut inner = stub.inner.lock().expect("stub");
        inner.requests += 1;
        inner.paths.push(path.clone());
    }
    if path.starts_with("/app/installations/") {
        return Json(json!({"token": "ghs_feedback"})).into_response();
    }
    if path == "/repos/conveyor-coding/repo/pulls/7" {
        return Json(json!({
            "number": 7, "state": "open", "draft": false, "merged": false, "mergeable": true,
            "title": "A sandbox PR", "body": "PR body", "html_url": "https://example.test/pr/7",
            "user": {"login": "octo"}, "head": {"ref": "feature", "sha": "abc"},
            "base": {"ref": "main", "sha": "def"}, "created_at": "2026-12-15T00:00:00Z",
            "updated_at": "2026-12-15T00:00:00Z"
        }))
        .into_response();
    }
    if path == "/repos/read/repo/pulls/7" {
        return Json(json!({
            "number": 7, "state": "open", "draft": false, "merged": false, "mergeable": true,
            "title": "A PR", "body": "PR body", "html_url": "https://example.test/pr/7",
            "user": {"login": "octo"}, "head": {"ref": "feature", "sha": "abc"},
            "base": {"ref": "main", "sha": "def"}, "created_at": "2026-12-15T00:00:00Z",
            "updated_at": "2026-12-15T00:00:00Z"
        }))
        .into_response();
    }
    if path == "/repos/read/repo/commits/abc/check-runs" {
        return Json(json!([{
            "id": 1, "name": "ci", "status": "completed", "conclusion": "success",
            "started_at": "2026-12-15T00:00:00Z", "completed_at": "2026-12-15T00:01:00Z",
            "html_url": "https://example.test/check/1", "output": {"title": "ok", "summary": "all good"}
        }]))
        .into_response();
    }
    if path == "/repos/read/repo/commits/abc/status" {
        return Json(json!({"state": "success", "statuses": [{
            "context": "ci/unit", "state": "success", "description": "passed"
        }]}))
        .into_response();
    }
    if path == "/repos/read/repo/pulls/7/files" {
        return Json(json!([
            {"filename": "a.rs", "status": "modified", "additions": 2, "deletions": 1,
             "changes": 3, "patch": "@@ -1 +1 @@"},
            {"filename": "b.rs", "status": "added", "additions": 4, "deletions": 0,
             "changes": 4, "patch": "@@ -0,0 +1,4 @@"}
        ]))
        .into_response();
    }
    if path == "/repos/read/repo/issues/7/comments" {
        return Json(
            json!([{"id": 11, "user": {"login": "rev"}, "body": "looks good",
                            "html_url": "https://example.test/comment/11",
                            "created_at": "2026-12-15T00:02:00Z"}]),
        )
        .into_response();
    }
    if path == "/repos/read/repo/pulls/7/comments" {
        return Json(
            json!([{"id": 12, "path": "a.rs", "line": 2, "user": {"login": "rev"},
                            "body": "nit", "html_url": "https://example.test/review/12"}]),
        )
        .into_response();
    }
    if path == "/repos/read/repo/issues/8" {
        return Json(
            json!({"number": 8, "state": "open", "title": "Bug", "body": "details",
                           "html_url": "https://example.test/issue/8", "user": {"login": "u"},
                           "labels": [{"name": "bug"}], "comments": 1,
                           "created_at": "2026-12-15T00:00:00Z", "closed_at": null}),
        )
        .into_response();
    }
    if path == "/repos/read/repo/issues/8/comments" {
        return Json(json!([{"id": 13, "user": {"login": "u"}, "body": "more",
                            "html_url": "https://example.test/comment/13",
                            "created_at": "2026-12-15T00:03:00Z"}]))
        .into_response();
    }
    if path == "/repos/read/repo/git/ref/heads/main" {
        return Json(json!({"object": {"sha": "abc"}})).into_response();
    }
    if path == "/repos/read/repo/compare/main...feature" {
        return Json(json!({
            "status": "ahead", "ahead_by": 1, "behind_by": 0, "total_commits": 1,
            "commits": [{"sha": "abc", "commit": {"message": "feat: x", "author": {"name": "A"}}}],
            "files": [{"filename": "a.rs", "status": "modified", "additions": 2, "deletions": 1}]
        }))
        .into_response();
    }
    if path == "/repos/write/repo/issues/7/comments" {
        if method == Method::GET {
            let comments = stub.inner.lock().expect("stub").comments.clone();
            return Json(Value::Array(comments)).into_response();
        }
        let bytes = axum::body::to_bytes(request.into_body(), 1024 * 1024)
            .await
            .unwrap_or_default();
        let body = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
        let mut inner = stub.inner.lock().expect("stub");
        inner.comment_posts += 1;
        let comment = json!({
            "id": 99, "html_url": "https://example.test/comment/99", "body": body["body"]
        });
        inner.comments.push(comment.clone());
        return (StatusCode::CREATED, Json(comment)).into_response();
    }
    (StatusCode::NOT_FOUND, format!("unexpected {method} {path}")).into_response()
}

fn claim(spec: Value) -> JobClaim {
    JobClaim {
        id: JOB_ID.to_owned(),
        tenant_id: "github-test".to_owned(),
        kind: JobKind::Github,
        workspace_id: None,
        input: Value::Object([("github".to_owned(), spec)].into_iter().collect()),
        timeout_seconds: 60,
        attempts: 1,
        shutdowns: 0,
        tier: coding::job_tier::JobTier::Heavy,
        escalated: false,
        lease_owner: LeaseOwner::new("test-worker/unit"),
    }
}

async fn run(stub: &Stub, spec: Value) -> Result<Value, coding::domain::JobError> {
    let api = serve(stub.clone()).await;
    let app = GitHubApp::with_signer("1", "2", &api, |_| Ok(vec![1u8; 256]));
    execute_with_allowlist(
        Some(&app),
        claim(spec),
        &[READ.to_owned()],
        &[WRITE.to_owned()],
    )
    .await
}

#[tokio::test]
async fn reads_pr_state_checks_files_and_comments() {
    let stub = Stub::default();
    let state = run(
        &stub,
        json!({"operation": "pr_state", "repo": READ, "number": 7}),
    )
    .await
    .expect("pr_state");
    assert_eq!(state["data"]["title"], "A PR");
    assert_eq!(state["data"]["head_sha"], "abc");

    let checks = run(
        &stub,
        json!({"operation": "pr_checks", "repo": READ, "number": 7}),
    )
    .await
    .expect("pr_checks");
    assert_eq!(checks["data"]["head_sha"], "abc");
    assert_eq!(checks["data"]["check_runs"][0]["name"], "ci");
    assert_eq!(checks["data"]["combined_state"], "success");

    let files = run(
        &stub,
        json!({"operation": "pr_files", "repo": READ, "number": 7, "per_page": 2}),
    )
    .await
    .expect("pr_files");
    assert_eq!(files["data"]["files"].as_array().unwrap().len(), 2);
    assert_eq!(files["data"]["next"], 2, "a full page names the next page");

    let comments = run(
        &stub,
        json!({"operation": "pr_comments", "repo": READ, "number": 7}),
    )
    .await
    .expect("pr_comments");
    assert_eq!(comments["data"]["issue_comments"][0]["id"], 11);
    assert_eq!(comments["data"]["review_comments"][0]["path"], "a.rs");
}

#[tokio::test]
async fn reads_branch_and_compare() {
    let stub = Stub::default();
    let branch = run(
        &stub,
        json!({"operation": "branch", "repo": READ, "ref": "main"}),
    )
    .await
    .expect("branch");
    assert_eq!(branch["data"]["commit"], "abc");
    let compare = run(
        &stub,
        json!({"operation": "compare", "repo": READ, "base": "main", "ref": "feature"}),
    )
    .await
    .expect("compare");
    assert_eq!(compare["data"]["ahead_by"], 1);
    assert_eq!(compare["data"]["files"][0]["filename"], "a.rs");
    let issue = run(
        &stub,
        json!({"operation": "issue", "repo": READ, "number": 8}),
    )
    .await
    .expect("issue");
    assert_eq!(issue["data"]["labels"][0], "bug");
}

#[tokio::test]
async fn allowlists_separate_reads_and_comments() {
    let stub = Stub::default();
    let error = run(
        &stub,
        json!({"operation": "pr_state", "repo": WRITE, "number": 7}),
    )
    .await
    .expect_err("read on the write repo");
    assert_eq!(error.code, "source_repo_not_allowed");
    assert_eq!(stub.inner.lock().expect("stub").requests, 0);

    let error = run(
        &stub,
        json!({"operation": "pr_comment", "repo": READ, "number": 7, "body": "hi"}),
    )
    .await
    .expect_err("comment on the read repo");
    assert_eq!(error.code, "output_repo_not_allowed");
    assert_eq!(stub.inner.lock().expect("stub").requests, 0);
}

#[tokio::test]
async fn comment_is_idempotent_on_retry() {
    let stub = Stub::default();
    let spec = json!({"operation": "pr_comment", "repo": WRITE, "number": 7, "body": "hello"});
    let first = run(&stub, spec.clone()).await.expect("first comment");
    assert_eq!(first["data"]["deduplicated"], false);
    assert_eq!(first["data"]["comment_id"], 99);
    let second = run(&stub, spec).await.expect("retried comment");
    assert_eq!(second["data"]["deduplicated"], true);
    let inner = stub.inner.lock().expect("stub");
    assert_eq!(inner.comment_posts, 1, "the retry must not post twice");
    assert!(
        inner.comments[0]["body"]
            .as_str()
            .unwrap()
            .contains("coding-job")
    );
}

#[tokio::test]
async fn a_sandbox_owner_read_uses_the_public_app_token() {
    let primary = Stub::default();
    let public = Stub::default();
    let primary_api = serve(primary.clone()).await;
    let public_api = serve(public.clone()).await;
    let app = GitHubApp::with_signer("1", "2", &primary_api, |_| Ok(vec![1u8; 256]))
        .with_public_signer(
            &["conveyor-coding"],
            "5029921",
            "170529260",
            &public_api,
            |_| Ok(vec![1u8; 256]),
        );
    let out = execute_with_allowlist(
        Some(&app),
        claim(json!({
            "operation": "pr_state",
            "repo": "conveyor-coding/repo",
            "number": 7
        })),
        &["conveyor-coding/repo".to_owned()],
        &["conveyor-coding/repo".to_owned()],
    )
    .await
    .expect("sandbox-owner read routes to the public App");
    assert_eq!(out["data"]["title"], "A sandbox PR");
    assert_eq!(
        primary.inner.lock().expect("stub").requests,
        0,
        "the primary App must not be used for a sandbox repository"
    );
    let paths = public.inner.lock().expect("stub").paths.clone();
    assert!(
        paths
            .iter()
            .any(|path| path == "/app/installations/170529260/access_tokens"),
        "the public App installation mints the token: {paths:?}"
    );
}

#[derive(Clone, Default)]
struct GatewayStub {
    inner: Arc<Mutex<GatewayInner>>,
}

#[derive(Default)]
struct GatewayInner {
    requests: Vec<String>,
}

async fn serve_gateway(stub: GatewayStub) -> String {
    let app = Router::new().fallback(gateway_api).with_state(stub);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind gateway stub");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{address}")
}

#[allow(clippy::needless_pass_by_value)]
fn gateway_file(index: usize, patch: String) -> Value {
    json!({
        "filename": format!("src/file{index}.rs"),
        "status": "modified",
        "additions": 1,
        "deletions": 1,
        "changes": 2,
        "patch": patch,
    })
}

#[allow(clippy::needless_pass_by_value)]
fn gateway_commit(sha: &str, message: String, author: &str, login: Option<&str>) -> Value {
    json!({
        "sha": sha,
        "commit": {
            "message": message,
            "author": {"name": author, "date": "2026-12-15T00:00:00Z"}
        },
        "author": login.map(|login| json!({"login": login})),
        "parents": [{"sha": "p0"}],
        "html_url": format!("https://example.test/commit/{sha}"),
    })
}

async fn gateway_api(State(stub): State<GatewayStub>, request: Request) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let target = request
        .uri()
        .path_and_query()
        .map_or_else(|| path.clone(), |value| value.as_str().to_owned());
    stub.inner
        .lock()
        .expect("gateway stub")
        .requests
        .push(format!("{method} {target}"));
    if path.starts_with("/app/installations/") {
        return Json(json!({"token": "ghs_gateway"})).into_response();
    }
    let page_two = request
        .uri()
        .query()
        .is_some_and(|query| query.split('&').any(|pair| pair == "page=2"));
    match path.as_str() {
        "/repos/gateway/repo/commits/abc" => {
            let mut files = vec![gateway_file(0, "x".repeat(MAX_PATCH_BYTES + 64))];
            for index in 1..=MAX_DIFF_FILES {
                files.push(gateway_file(index, "@@ -1 +1 @@".to_owned()));
            }
            Json(json!({"sha": "abc123", "files": files})).into_response()
        }
        "/repos/gateway/repo/pulls/7/files" => {
            if page_two {
                return Json(json!([gateway_file(999, "@@ -2 +2 @@".to_owned())])).into_response();
            }
            let mut files = vec![gateway_file(0, "x".repeat(MAX_PATCH_BYTES + 64))];
            for index in 1..MAX_DIFF_FILES {
                files.push(gateway_file(index, "@@ -1 +1 @@".to_owned()));
            }
            Json(Value::Array(files)).into_response()
        }
        "/repos/gateway/repo/pulls/7/commits" => Json(json!([
            gateway_commit(
                "c1",
                "x".repeat(MAX_COMMIT_SUMMARY_BYTES + 16),
                "Ann",
                Some("ann")
            ),
            gateway_commit("c2", "second".to_owned(), "Bob", None),
        ]))
        .into_response(),
        "/repos/gateway/repo/compare/main...feature" => {
            let mut files = vec![gateway_file(0, "y".repeat(MAX_PATCH_BYTES + 32))];
            for index in 1..=MAX_DIFF_FILES {
                files.push(gateway_file(index, "@@ -1 +1 @@".to_owned()));
            }
            Json(json!({
                "status": "ahead",
                "ahead_by": 2,
                "behind_by": 0,
                "total_commits": 2,
                "commits": [
                    gateway_commit("c1", "one".to_owned(), "Ann", Some("ann")),
                    gateway_commit("c2", "two".to_owned(), "Bob", None),
                ],
                "files": files,
            }))
            .into_response()
        }
        _ => (StatusCode::NOT_FOUND, format!("unexpected {method} {path}")).into_response(),
    }
}

async fn run_gateway(
    base: &str,
    source: &[String],
    output: &[String],
    body: Value,
) -> Result<Value, coding::error::AppError> {
    let app = GitHubApp::with_signer("1", "2", base, |_| Ok(vec![1u8; 256]));
    let admin: Vec<String> = Vec::new();
    let lists = GithubAllowlists {
        source,
        output,
        admin: Some(&admin),
    };
    let req: GithubRequest = serde_json::from_value(body).expect("gateway request parses");
    github_gateway::execute(Some(&app), &lists, &req).await
}

fn assert_gateway_denied(error: coding::error::AppError) {
    match error {
        coding::error::AppError::Coded { status, code, .. } => {
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(code, "github_permission_denied");
        }
        other => panic!("expected github_permission_denied, got {other:?}"),
    }
}

#[tokio::test]
async fn gateway_commits_files_bounds_files_and_patches() {
    let stub = GatewayStub::default();
    let base = serve_gateway(stub.clone()).await;
    let value = run_gateway(
        &base,
        &["gateway/repo".to_owned()],
        &[],
        json!({"op": "commits_files", "repo": "gateway/repo", "sha": "abc"}),
    )
    .await
    .expect("commits_files read");
    assert_eq!(value["sha"], "abc123");
    assert_eq!(value["total_files"], MAX_DIFF_FILES + 1);
    assert_eq!(
        value["files"].as_array().expect("files").len(),
        MAX_DIFF_FILES
    );
    assert_eq!(value["truncated"], true);
    let first = &value["files"][0];
    assert_eq!(first["patch_truncated"], true);
    assert!(first["patch"].as_str().expect("patch").len() <= MAX_PATCH_BYTES);
    let requests = stub.inner.lock().expect("gateway stub").requests.clone();
    assert!(
        requests
            .iter()
            .any(|request| request == "GET /repos/gateway/repo/commits/abc"),
        "{requests:?}"
    );
}

#[tokio::test]
async fn gateway_pulls_files_and_commits_are_bounded() {
    let stub = GatewayStub::default();
    let base = serve_gateway(stub.clone()).await;
    let files = run_gateway(
        &base,
        &["gateway/repo".to_owned()],
        &[],
        json!({"op": "pulls_files", "repo": "gateway/repo", "pull_number": 7}),
    )
    .await
    .expect("pulls_files read");
    assert_eq!(
        files["files"].as_array().expect("files").len(),
        MAX_DIFF_FILES
    );
    assert_eq!(files["truncated"], true);
    assert_eq!(files["files"][0]["patch_truncated"], true);
    assert!(files["files"][0]["patch"].as_str().expect("patch").len() <= MAX_PATCH_BYTES);

    let commits = run_gateway(
        &base,
        &["gateway/repo".to_owned()],
        &[],
        json!({
            "op": "pulls_commits_list",
            "repo": "gateway/repo",
            "pull_number": 7,
            "page": 1,
            "per_page": 2
        }),
    )
    .await
    .expect("pulls_commits_list read");
    assert_eq!(commits["commits"].as_array().expect("commits").len(), 2);
    assert_eq!(commits["commits"][0]["sha"], "c1");
    assert_eq!(commits["commits"][0]["author"], "Ann");
    assert_eq!(commits["commits"][0]["author_login"], "ann");
    assert_eq!(commits["commits"][0]["parents"], json!(["p0"]));
    assert!(
        commits["commits"][0]["message"]
            .as_str()
            .expect("message")
            .len()
            <= MAX_COMMIT_SUMMARY_BYTES
    );
    assert_eq!(commits["commits"][0]["message_truncated"], true);
    assert!(commits["commits"][1]["message_truncated"].is_null());
    assert_eq!(commits["truncated"], false, "every commit is listed");
    assert_eq!(commits["next"], 2);
    assert!(commits["commits"][1]["author_login"].is_null());

    let requests = stub.inner.lock().expect("gateway stub").requests.clone();
    assert!(
        requests
            .iter()
            .any(|request| request == "GET /repos/gateway/repo/pulls/7/files?per_page=100&page=2"),
        "pulls_files probes the next page for truncation: {requests:?}"
    );
    assert!(
        requests
            .iter()
            .any(|request| request == "GET /repos/gateway/repo/pulls/7/commits?per_page=2&page=1"),
        "{requests:?}"
    );
}

#[tokio::test]
async fn gateway_commits_compare_bounds_files_and_patches() {
    let stub = GatewayStub::default();
    let base = serve_gateway(stub.clone()).await;
    let value = run_gateway(
        &base,
        &["gateway/repo".to_owned()],
        &[],
        json!({
            "op": "commits_compare",
            "repo": "gateway/repo",
            "base": "main",
            "head": "feature"
        }),
    )
    .await
    .expect("commits_compare read");
    assert_eq!(value["status"], "ahead");
    assert_eq!(value["ahead_by"], 2);
    assert_eq!(value["behind_by"], 0);
    assert_eq!(value["total_commits"], 2);
    assert_eq!(
        value["files"].as_array().expect("files").len(),
        MAX_DIFF_FILES
    );
    assert_eq!(value["truncated"], true);
    assert_eq!(value["files"][0]["patch_truncated"], true);
    assert!(value["files"][0]["patch"].as_str().expect("patch").len() <= MAX_PATCH_BYTES);
    assert_eq!(value["commits"][0]["sha"], "c1");
    assert_eq!(value["commits"][1]["message"], "two");
}

#[tokio::test]
async fn gateway_diff_reads_refuse_off_allowlist_and_missing_fields() {
    let stub = GatewayStub::default();
    let base = serve_gateway(stub.clone()).await;
    // The output list contains the repo, but a read must be authorised by CODING_SOURCE_REPOS.
    let source = vec!["other/repo".to_owned()];
    let output = vec!["gateway/repo".to_owned()];
    for body in [
        json!({"op": "commits_files", "repo": "gateway/repo", "sha": "abc"}),
        json!({"op": "pulls_files", "repo": "gateway/repo", "pull_number": 7}),
        json!({"op": "pulls_commits_list", "repo": "gateway/repo", "pull_number": 7}),
        json!({
            "op": "commits_compare",
            "repo": "gateway/repo",
            "base": "main",
            "head": "feature"
        }),
    ] {
        let error = run_gateway(&base, &source, &output, body)
            .await
            .expect_err("off-allowlist diff read");
        assert_gateway_denied(error);
    }
    assert!(
        stub.inner.lock().expect("gateway stub").requests.is_empty(),
        "allowlist refusal runs before the App or any GitHub call"
    );

    for (body, needle) in [
        (
            json!({"op": "commits_files", "repo": "gateway/repo"}),
            "sha",
        ),
        (
            json!({"op": "pulls_files", "repo": "gateway/repo"}),
            "pull_number",
        ),
        (
            json!({"op": "pulls_commits_list", "repo": "gateway/repo"}),
            "pull_number",
        ),
        (
            json!({
                "op": "commits_compare",
                "repo": "gateway/repo",
                "base": "main"
            }),
            "head",
        ),
    ] {
        let req: GithubRequest = serde_json::from_value(body).expect("gateway request parses");
        let error = req.validate().expect_err("missing required field");
        match error {
            coding::error::AppError::BadRequest(message) => {
                assert!(message.contains(needle), "{message} should name {needle}");
            }
            other => panic!("expected a bad request, got {other:?}"),
        }
    }
    assert!(
        stub.inner.lock().expect("gateway stub").requests.is_empty(),
        "validation refusal runs before any GitHub call"
    );
}
