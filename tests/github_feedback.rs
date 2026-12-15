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
