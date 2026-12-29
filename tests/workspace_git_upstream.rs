//! What a workspace import reports when GitHub does not return the commit: "does not exist" only
//! when GitHub says so, a retryable error when GitHub is throttling or down, and a separate error
//! for a refused access. A caller deletes or pushes on the first and waits on the second.

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};

use coding::error::AppError;
use coding::github_app::GitHubApp;
use coding::workspace_git::{fetch_tree, fetch_tree_with_paths};

const REPO: &str = "fixture/repo";
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
/// Part of every stubbed error body: it must never reach an error message.
const BODY_MARKER: &str = "upstream-body-marker";
const TOKEN: &str = "installation-token-value";

/// One stubbed GitHub answer.
#[derive(Clone)]
struct Answer {
    status: StatusCode,
    headers: Vec<(&'static str, &'static str)>,
    message: &'static str,
}

impl Answer {
    fn new(status: u16, message: &'static str) -> Self {
        Self {
            status: StatusCode::from_u16(status).expect("status"),
            headers: Vec::new(),
            message,
        }
    }

    fn header(mut self, name: &'static str, value: &'static str) -> Self {
        self.headers.push((name, value));
        self
    }

    fn respond(&self) -> Response {
        let body = json!({"message": self.message, "documentation_url": BODY_MARKER});
        let mut response = (self.status, Json(body)).into_response();
        for (name, value) in &self.headers {
            response
                .headers_mut()
                .insert(*name, value.parse().expect("header value"));
        }
        response
    }
}

#[derive(Clone)]
struct Stub {
    /// The commit lookup's answer; `None` resolves the ref.
    commit: Option<Answer>,
    /// The answer of every request after the commit is resolved.
    content: Answer,
}

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    base
}

async fn token() -> Json<Value> {
    Json(json!({"token": TOKEN}))
}

async fn serve_stub(stub: Stub) -> String {
    async fn commit(State(stub): State<Arc<Stub>>) -> Response {
        match &stub.commit {
            Some(answer) => answer.respond(),
            None => Json(json!({"sha": COMMIT})).into_response(),
        }
    }
    async fn content(State(stub): State<Arc<Stub>>) -> Response {
        stub.content.respond()
    }
    serve(
        Router::new()
            .route("/app/installations/{id}/access_tokens", post(token))
            .route("/repos/{owner}/{repo}/commits/{ref}", get(commit))
            .route("/repos/{owner}/{repo}/tarball/{sha}", get(content))
            .route("/repos/{owner}/{repo}/git/trees/{sha}", get(content))
            .with_state(Arc::new(stub)),
    )
    .await
}

/// The parts of a coded error a caller branches on.
#[derive(Debug)]
struct Refused {
    status: u16,
    code: &'static str,
    message: String,
    retryable: bool,
    retry_after: Option<u64>,
}

fn refused(error: AppError) -> Refused {
    let AppError::Coded {
        status,
        code,
        message,
        details,
        retryable,
    } = error
    else {
        panic!("expected a coded error, got {error:?}");
    };
    assert!(!message.contains(TOKEN), "token in {message}");
    assert!(!message.contains(BODY_MARKER), "GitHub body in {message}");
    let details_text = details.as_ref().map_or_default(Value::to_string);
    assert!(!details_text.contains(BODY_MARKER), "{details_text}");
    Refused {
        status: status.as_u16(),
        code,
        message,
        retryable,
        retry_after: details.and_then(|value| value["retry_after_seconds"].as_u64()),
    }
}

async fn import_from(base: &str) -> Refused {
    let app = GitHubApp::with_signer("1", "2", base, |_| Ok(vec![1u8; 256]));
    let error = fetch_tree(Some(&app), &[REPO.to_owned()], REPO, "feature")
        .await
        .err()
        .expect("the import must fail");
    refused(error)
}

/// Import while the commit lookup answers `answer`.
async fn commit_answers(answer: Answer) -> Refused {
    let base = serve_stub(Stub {
        commit: Some(answer),
        content: Answer::new(500, "unused"),
    })
    .await;
    import_from(&base).await
}

#[tokio::test]
async fn an_unknown_repository_or_ref_is_not_found() {
    for answer in [
        Answer::new(404, "Not Found"),
        // GitHub's real answer for a ref it does not know.
        Answer::new(422, "No commit found for SHA: feature"),
    ] {
        let error = commit_answers(answer).await;
        assert_eq!(error.status, 404, "{error:?}");
        assert_eq!(error.code, "workspace_git_not_found", "{error:?}");
        assert!(!error.retryable, "{error:?}");
    }
}

#[tokio::test]
async fn another_422_does_not_claim_the_ref_is_missing() {
    let error = commit_answers(Answer::new(
        422,
        "Validation failed, or the endpoint has been spammed.",
    ))
    .await;
    assert_eq!(error.status, 502, "{error:?}");
    assert_eq!(error.code, "workspace_git_unavailable", "{error:?}");
}

#[tokio::test]
async fn a_429_is_retryable_and_passes_retry_after_on() {
    let error =
        commit_answers(Answer::new(429, "Too Many Requests").header("retry-after", "42")).await;
    assert_eq!(error.status, 429, "{error:?}");
    assert_eq!(error.code, "workspace_git_unavailable", "{error:?}");
    assert!(error.retryable, "{error:?}");
    assert_eq!(error.retry_after, Some(42), "{error:?}");

    let bare = commit_answers(Answer::new(429, "Too Many Requests")).await;
    assert!(bare.retryable, "{bare:?}");
    assert_eq!(bare.retry_after, None, "{bare:?}");
}

#[tokio::test]
async fn a_rate_limited_403_is_retryable() {
    for (answer, retry_after) in [
        // The primary limit: the counter is at zero.
        (
            Answer::new(403, "Forbidden").header("x-ratelimit-remaining", "0"),
            None,
        ),
        // The secondary limit with a wait.
        (
            Answer::new(403, "Forbidden").header("retry-after", "60"),
            Some(60),
        ),
        // The secondary limit that only its message names.
        (
            Answer::new(403, "You have exceeded a secondary rate limit.")
                .header("x-ratelimit-remaining", "4999"),
            None,
        ),
    ] {
        let error = commit_answers(answer).await;
        assert_eq!(error.status, 503, "{error:?}");
        assert_eq!(error.code, "workspace_git_unavailable", "{error:?}");
        assert!(error.retryable, "{error:?}");
        assert_eq!(error.retry_after, retry_after, "{error:?}");
    }
}

#[tokio::test]
async fn a_refused_access_has_its_own_error() {
    for answer in [
        Answer::new(403, "Resource not accessible by integration")
            .header("x-ratelimit-remaining", "4999"),
        Answer::new(401, "Bad credentials"),
    ] {
        let error = commit_answers(answer).await;
        assert_eq!(error.status, 403, "{error:?}");
        assert_eq!(error.code, "github_permission_denied", "{error:?}");
        assert!(!error.retryable, "{error:?}");
        assert!(error.message.contains(REPO), "{error:?}");
    }
}

#[tokio::test]
async fn a_github_5xx_is_retryable() {
    for status in [500, 502, 503, 504] {
        let error = commit_answers(Answer::new(status, "Server Error")).await;
        assert_eq!(error.status, 502, "{error:?}");
        assert_eq!(error.code, "workspace_git_unavailable", "{error:?}");
        assert!(error.retryable, "{error:?}");
    }
    let error =
        commit_answers(Answer::new(503, "Service Unavailable").header("retry-after", "7")).await;
    assert_eq!(error.retry_after, Some(7), "{error:?}");
}

/// Import while the installation token request answers `answer`.
async fn token_answers(answer: Answer) -> Refused {
    async fn refuse(State(answer): State<Answer>) -> Response {
        answer.respond()
    }
    let base = serve(
        Router::new()
            .route("/app/installations/{id}/access_tokens", post(refuse))
            .with_state(answer),
    )
    .await;
    import_from(&base).await
}

#[tokio::test]
async fn an_outage_at_the_token_request_is_the_same_retryable_error() {
    for (answer, status, retry_after) in [
        (Answer::new(503, "Unavailable"), 502, None),
        (
            Answer::new(429, "Slow down").header("retry-after", "42"),
            429,
            Some(42),
        ),
        (
            Answer::new(403, "Forbidden").header("x-ratelimit-remaining", "0"),
            503,
            None,
        ),
    ] {
        let error = token_answers(answer).await;
        assert_eq!(error.status, status, "{error:?}");
        assert_eq!(error.code, "workspace_git_unavailable", "{error:?}");
        assert!(error.retryable, "{error:?}");
        assert_eq!(error.retry_after, retry_after, "{error:?}");
    }
    // Nothing listens here: the token request itself cannot be sent.
    let error = import_from("http://127.0.0.1:1").await;
    assert_eq!(error.status, 502, "{error:?}");
    assert_eq!(error.code, "workspace_git_unavailable", "{error:?}");
    assert!(error.retryable, "{error:?}");
}

#[tokio::test]
async fn a_refused_app_is_not_retryable() {
    for status in [401, 403, 404] {
        let error = token_answers(Answer::new(status, "Not for you")).await;
        assert_eq!(error.status, 502, "{error:?}");
        assert_eq!(error.code, "github_app_error", "{error:?}");
        assert!(!error.retryable, "{error:?}");
    }
}

#[tokio::test]
async fn a_job_error_keeps_the_token_outage_retryable() {
    async fn throttled() -> Response {
        Answer::new(429, "Slow down")
            .header("retry-after", "42")
            .respond()
    }
    let base =
        serve(Router::new().route("/app/installations/{id}/access_tokens", post(throttled))).await;
    let app = GitHubApp::with_signer("1", "2", &base, |_| Ok(vec![1u8; 256]));
    let error = app.token_and_api_for(REPO).await.expect_err("no token");
    let error = coding::domain::JobError::from(error);
    assert_eq!(error.code, "github_app_error");
    assert!(error.retryable, "{error:?}");
    assert_eq!(error.details, Some(json!({"retry_after_seconds": 42})));
    assert!(!error.message.contains(BODY_MARKER), "{error:?}");
}

/// The stub records the raw request path: a decoded one would hide a missing encoding.
#[tokio::test]
async fn the_ref_is_encoded_in_the_commit_lookup() {
    type Seen = Arc<std::sync::Mutex<Vec<String>>>;
    async fn missing(State(seen): State<Seen>, uri: axum::http::Uri) -> Response {
        seen.lock().expect("lock").push(uri.to_string());
        Answer::new(404, "Not Found").respond()
    }
    let seen = Seen::default();
    let base = serve(
        Router::new()
            .route("/app/installations/{id}/access_tokens", post(token))
            .fallback(missing)
            .with_state(Arc::clone(&seen)),
    )
    .await;
    let app = GitHubApp::with_signer("1", "2", &base, |_| Ok(vec![1u8; 256]));
    for git_ref in ["feature/plain", "fix/#12-50%-off"] {
        let result = fetch_tree(Some(&app), &[REPO.to_owned()], REPO, git_ref).await;
        assert!(result.is_err(), "the stub knows no ref");
    }
    assert_eq!(
        *seen.lock().expect("lock"),
        [
            "/repos/fixture/repo/commits/feature/plain",
            "/repos/fixture/repo/commits/fix/%2312-50%25-off",
        ]
    );
}

#[tokio::test]
async fn a_dropped_connection_is_retryable() {
    async fn dropped() -> Response {
        // Unwinding the connection task closes the socket without an HTTP answer.
        panic!("stub: drop the connection");
    }
    let base = serve(
        Router::new()
            .route("/app/installations/{id}/access_tokens", post(token))
            .route("/repos/{owner}/{repo}/commits/{ref}", get(dropped)),
    )
    .await;
    let error = import_from(&base).await;
    assert_eq!(error.status, 502, "{error:?}");
    assert_eq!(error.code, "workspace_git_unavailable", "{error:?}");
    assert!(error.retryable, "{error:?}");
}

#[tokio::test]
async fn the_tarball_and_tree_reads_follow_the_same_rule() {
    let throttled = Answer::new(429, "Too Many Requests").header("retry-after", "5");
    let base = serve_stub(Stub {
        commit: None,
        content: throttled,
    })
    .await;
    let tarball = import_from(&base).await;
    let app = GitHubApp::with_signer("1", "2", &base, |_| Ok(vec![1u8; 256]));
    let tree = refused(
        fetch_tree_with_paths(Some(&app), &[REPO.to_owned()], REPO, "feature", &[])
            .await
            .err()
            .expect("the tree listing must fail"),
    );
    for error in [tarball, tree] {
        assert_eq!(error.status, 429, "{error:?}");
        assert!(error.retryable, "{error:?}");
        assert_eq!(error.retry_after, Some(5), "{error:?}");
    }
}
