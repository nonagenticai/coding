//! GitHub lifecycle gateway operations (U12) against a stateful fake GitHub API.
//!
//! Proves the review thread, PR metadata, merge control, closure, CI details, release/tag and
//! ruleset operations: HTTP method/path/body, read-back state, bounds and allowlist refusals.

#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::needless_pass_by_value
)] // reason: flat scenario tests over one fake API.

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request as AxumRequest, State};
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use tower::ServiceExt;
use tracing::Subscriber;
use tracing::field::{Field, Visit};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt as _};

use coding::error::AppError;
use coding::github_app::GitHubApp;
use coding::github_gateway::{self, GithubAccess, GithubAllowlists, GithubOp, GithubRequest};
use coding::workspace::base64_encode;
use coding::{AppState, app};

#[path = "support/tenant_seed.rs"]
mod tenant_seed;

const REPO: &str = "acme/app";
const NO_AUTO_REPO: &str = "acme/no-automerge";
const TENANT: &str = "tenant-a";
const TOKEN: &str = "ghs_gateway";
const SHA40: &str = "0123456789abcdef0123456789abcdef01234567";
const SHA_BASE: &str = "1111111111111111111111111111111111111111";
const SHA_MAIN: &str = "2222222222222222222222222222222222222222";
const SHA_NEW: &str = "3333333333333333333333333333333333333333";
const SHA_COMMIT_NEW: &str = "4444444444444444444444444444444444444444";
const SHA_RACE: &str = "5555555555555555555555555555555555555555";

// ─────────────────────────────────────────────────────────────────────────────
// Stateful fake GitHub API
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
struct Recorded {
    method: String,
    path: String,
    query: Option<String>,
    headers: HashMap<String, String>,
    body: Option<Value>,
}

impl Recorded {
    fn target(&self) -> String {
        match &self.query {
            Some(query) => format!("{}?{query}", self.path),
            None => self.path.clone(),
        }
    }
}

#[allow(clippy::struct_excessive_bools)] // reason: independent fake-GitHub state flags.
struct FakeState {
    requests: Vec<Recorded>,
    unexpected: usize,
    pr_state: String,
    draft: bool,
    merged: bool,
    mergeable: bool,
    head_ref: String,
    head_sha: String,
    base_ref: String,
    base_sha: String,
    requested_reviewers: Vec<Value>,
    assignees: Vec<Value>,
    labels: Vec<Value>,
    reviews: Vec<Value>,
    review_comments: Vec<Value>,
    threads: Vec<Value>,
    auto_merge_enabled: bool,
    auto_merge_method: Option<String>,
    merge_queue_entry: Option<Value>,
    check_runs: Vec<Value>,
    annotations: HashMap<u64, Vec<Value>>,
    jobs: Vec<Value>,
    artifacts: Vec<Value>,
    artifact_zip: Vec<u8>,
    tags: Vec<Value>,
    refs: HashMap<String, Value>,
    releases: Vec<Value>,
    rulesets: Vec<Value>,
    ruleset_details: HashMap<u64, Value>,
    branch_protection: Value,
    repo_meta: Value,
    no_auto_repo_meta: Value,
    update_branch_conflict: bool,
    graphql_rate_limit: bool,
    git_blobs: Vec<Value>,
    git_trees: Vec<Value>,
    git_commits: HashMap<String, Value>,
    git_ref_updates: Vec<Value>,
    race_push: Option<(String, String)>,
}

impl Default for FakeState {
    fn default() -> Self {
        Self {
            requests: Vec::new(),
            unexpected: 0,
            pr_state: "open".to_owned(),
            draft: false,
            merged: false,
            mergeable: true,
            head_ref: "feature/x".to_owned(),
            head_sha: SHA_BASE.to_owned(),
            base_ref: "main".to_owned(),
            base_sha: SHA_MAIN.to_owned(),
            requested_reviewers: Vec::new(),
            assignees: Vec::new(),
            labels: Vec::new(),
            reviews: Vec::new(),
            review_comments: Vec::new(),
            threads: Vec::new(),
            auto_merge_enabled: false,
            auto_merge_method: None,
            merge_queue_entry: None,
            check_runs: Vec::new(),
            annotations: HashMap::new(),
            jobs: Vec::new(),
            artifacts: Vec::new(),
            artifact_zip: Vec::new(),
            tags: Vec::new(),
            refs: HashMap::new(),
            releases: Vec::new(),
            rulesets: Vec::new(),
            ruleset_details: HashMap::new(),
            branch_protection: Value::Null,
            repo_meta: repo_meta(),
            no_auto_repo_meta: no_auto_repo_meta(),
            update_branch_conflict: false,
            graphql_rate_limit: false,
            git_blobs: Vec::new(),
            git_trees: Vec::new(),
            git_commits: HashMap::new(),
            git_ref_updates: Vec::new(),
            race_push: None,
        }
    }
}

#[derive(Clone, Default)]
struct Fake {
    inner: Arc<Mutex<FakeState>>,
}

impl Fake {
    fn new() -> Self {
        Self::default()
    }

    fn with<R>(&self, update: impl FnOnce(&mut FakeState) -> R) -> R {
        let mut guard = self.inner.lock().expect("fake state");
        update(&mut guard)
    }

    fn take_requests(&self) -> Vec<Recorded> {
        self.with(|state| std::mem::take(&mut state.requests))
    }

    fn unexpected(&self) -> usize {
        self.with(|state| state.unexpected)
    }
}

fn repo_meta() -> Value {
    json!({
        "full_name": REPO,
        "private": true,
        "default_branch": "main",
        "allow_merge_commit": true,
        "allow_squash_merge": true,
        "allow_rebase_merge": false,
        "allow_auto_merge": true,
    })
}

fn no_auto_repo_meta() -> Value {
    json!({
        "full_name": NO_AUTO_REPO,
        "private": true,
        "default_branch": "main",
        "allow_merge_commit": true,
        "allow_squash_merge": false,
        "allow_rebase_merge": false,
        "allow_auto_merge": false,
    })
}

async fn serve(fake: Fake) -> String {
    let app = Router::new().fallback(api).with_state(fake);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake GitHub");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{address}")
}

fn json_reply(status: u16, value: Value) -> Response {
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (code, Json(value)).into_response()
}

async fn api(State(fake): State<Fake>, request: AxumRequest) -> Response {
    let method = request.method().as_str().to_owned();
    let uri = request.uri().clone();
    let path = uri.path().to_owned();
    let query = uri.query().map(str::to_owned);
    let headers: HashMap<String, String> = request
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|text| (name.as_str().to_owned(), text.to_owned()))
        })
        .collect();
    let raw_body = to_bytes(request.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap_or_default()
        .to_vec();
    let body = if raw_body.is_empty() {
        None
    } else {
        Some(serde_json::from_slice::<Value>(&raw_body).unwrap_or(Value::Null))
    };
    let mut state = fake.inner.lock().expect("fake state");
    state.requests.push(Recorded {
        method: method.clone(),
        path: path.clone(),
        query: query.clone(),
        headers,
        body: body.clone(),
    });
    let empty = Value::Null;
    let body_ref = body.as_ref().unwrap_or(&empty);
    handle(&method, &path, query.as_deref(), body_ref, &mut state)
}

fn query_param(query: Option<&str>, name: &str) -> Option<String> {
    query?.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == name).then(|| value.to_owned())
    })
}

/// Serve one page of `items` like GitHub's `per_page`/`page` query parameters.
fn page_items<T: Clone>(items: &[T], query: Option<&str>) -> Vec<T> {
    let per_page = query_param(query, "per_page")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(100)
        .clamp(1, 100);
    let page = query_param(query, "page")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1);
    let start = page.saturating_sub(1).saturating_mul(per_page);
    if start >= items.len() {
        return Vec::new();
    }
    let end = start.saturating_add(per_page).min(items.len());
    items[start..end].to_vec()
}

/// Every thread node GitHub returns carries its pull request scope; a thread stored without one
/// in the fixture belongs to the pull request under test.
fn thread_for_node(thread: &Value, default_number: u64) -> Value {
    let mut node = thread.clone();
    if node.get("pullRequest").is_none() {
        node["pullRequest"] = json!({
            "number": default_number,
            "repository": {"nameWithOwner": REPO},
        });
    }
    node
}

fn pull_json(state: &FakeState) -> Value {
    json!({
        "number": 7,
        "state": state.pr_state.clone(),
        "draft": state.draft,
        "merged": state.merged,
        "mergeable": state.mergeable,
        "mergeable_state": if state.mergeable { "clean" } else { "dirty" },
        "merge_commit_sha": Value::Null,
        "auto_merge": if state.auto_merge_enabled {
            json!({"merge_method": state.auto_merge_method.clone().unwrap_or_else(|| "merge".to_owned())})
        } else {
            Value::Null
        },
        "title": "A PR",
        "head": {"ref": state.head_ref.clone(), "sha": state.head_sha.clone()},
        "base": {"ref": state.base_ref.clone(), "sha": state.base_sha.clone()},
        "requested_reviewers": state.requested_reviewers.clone(),
        "assignees": state.assignees.clone(),
        "labels": state.labels.clone(),
    })
}

fn auto_merge_gql(state: &FakeState) -> Value {
    if state.auto_merge_enabled {
        json!({
            "enabledAt": "2026-12-24T00:00:00Z",
            "mergeMethod": state.auto_merge_method.clone().unwrap_or_else(|| "MERGE".to_owned()),
        })
    } else {
        Value::Null
    }
}

fn handle_graphql(state: &mut FakeState, body: &Value) -> Value {
    let query = body
        .get("query")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let variables = body.get("variables").cloned().unwrap_or(Value::Null);
    if query.contains("convertPullRequestToDraft") {
        state.draft = true;
        return json!({"data": {"convertPullRequestToDraft": {
            "pullRequest": {"id": "PR_kwDO", "isDraft": true},
        }}});
    }
    if query.contains("markPullRequestReadyForReview") {
        state.draft = false;
        return json!({"data": {"markPullRequestReadyForReview": {
            "pullRequest": {"id": "PR_kwDO", "isDraft": false},
        }}});
    }
    if query.contains("unresolveReviewThread") {
        let thread_id = variables
            .get("threadId")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if let Some(thread) = state
            .threads
            .iter_mut()
            .find(|thread| thread.get("id").and_then(Value::as_str) == Some(thread_id))
        {
            thread["isResolved"] = Value::Bool(false);
            let node = thread_for_node(thread, 7);
            return json!({"data": {"unresolveReviewThread": {"thread": node}}});
        }
        return json!({"errors": [{"type": "NOT_FOUND", "message": "review thread not found"}]});
    }
    if query.contains("resolveReviewThread") {
        let thread_id = variables
            .get("threadId")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if let Some(thread) = state
            .threads
            .iter_mut()
            .find(|thread| thread.get("id").and_then(Value::as_str) == Some(thread_id))
        {
            thread["isResolved"] = Value::Bool(true);
            let node = thread_for_node(thread, 7);
            return json!({"data": {"resolveReviewThread": {"thread": node}}});
        }
        return json!({"errors": [{"type": "NOT_FOUND", "message": "review thread not found"}]});
    }
    if query.contains("enablePullRequestAutoMerge") {
        let pull_id = variables
            .get("pullRequestId")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if pull_id == "PR_no-automerge" {
            return json!({"errors": [{"type": "UNPROCESSABLE", "message": "Pull request is not enabled for auto-merge"}]});
        }
        state.auto_merge_enabled = true;
        state.auto_merge_method = variables
            .get("mergeMethod")
            .and_then(Value::as_str)
            .map(str::to_owned);
        return json!({"data": {"enablePullRequestAutoMerge": {"pullRequest": {
            "number": 7,
            "autoMergeRequest": auto_merge_gql(state),
        }}}});
    }
    if query.contains("disablePullRequestAutoMerge") {
        state.auto_merge_enabled = false;
        state.auto_merge_method = None;
        return json!({"data": {"disablePullRequestAutoMerge": {"pullRequest": {
            "number": 7,
            "autoMergeRequest": Value::Null,
        }}}});
    }
    if query.contains("enqueuePullRequest") {
        state.merge_queue_entry = Some(json!({
            "id": "MQE_1",
            "position": 1,
            "state": "AWAITING_CHECKS",
        }));
        return json!({"data": {"enqueuePullRequest": {
            "mergeQueueEntry": state.merge_queue_entry.clone(),
        }}});
    }
    if query.contains("dequeuePullRequest") {
        state.merge_queue_entry = None;
        return json!({"data": {"dequeuePullRequest": {"mergeQueueEntry": null}}});
    }
    if query.contains("autoMergeRequest") || query.contains("mergeQueueEntry") {
        let number = variables.get("number").and_then(Value::as_u64).unwrap_or(7);
        return json!({"data": {"repository": {"pullRequest": {
            "id": "PR_kwDO",
            "number": number,
            "state": state.pr_state.clone(),
            "autoMergeRequest": auto_merge_gql(state),
            "mergeQueueEntry": state.merge_queue_entry.clone().unwrap_or(Value::Null),
        }}}});
    }
    if query.contains("reviewThreads") {
        let owner = variables
            .get("owner")
            .and_then(Value::as_str)
            .unwrap_or("acme");
        let name = variables
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("app");
        let number = variables.get("number").and_then(Value::as_u64).unwrap_or(7);
        let repo_name = format!("{owner}/{name}");
        let matching: Vec<&Value> = state
            .threads
            .iter()
            .filter(|thread| match thread.get("pullRequest") {
                Some(pull) => {
                    let pr_number = pull.get("number").and_then(Value::as_u64);
                    let pr_repo = pull
                        .pointer("/repository/nameWithOwner")
                        .and_then(Value::as_str);
                    pr_number == Some(number)
                        && pr_repo.is_some_and(|value| value.eq_ignore_ascii_case(&repo_name))
                }
                None => true,
            })
            .collect();
        let after = variables
            .get("after")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let offset = after.parse::<usize>().unwrap_or(0);
        let end = offset.saturating_add(100).min(matching.len());
        let nodes: Vec<Value> = matching
            .get(offset.min(matching.len())..end)
            .unwrap_or(&[])
            .iter()
            .map(|thread| thread_for_node(thread, number))
            .collect();
        let has_next = end < matching.len();
        let end_cursor = if has_next {
            Value::String(end.to_string())
        } else {
            Value::Null
        };
        return json!({"data": {"repository": {"pullRequest": {"reviewThreads": {
            "pageInfo": {"hasNextPage": has_next, "endCursor": end_cursor},
            "nodes": nodes,
        }}}}});
    }
    if query.contains("PullRequestReviewThread") {
        let id = variables
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let node = state
            .threads
            .iter()
            .find(|thread| thread.get("id").and_then(Value::as_str) == Some(id))
            .map_or(Value::Null, |thread| thread_for_node(thread, 7));
        return json!({"data": {"node": node}});
    }
    if query.contains("pullRequest(number") {
        let name = variables
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("app");
        let id = if name == "no-automerge" {
            "PR_no-automerge"
        } else {
            "PR_kwDO"
        };
        return json!({"data": {"repository": {"pullRequest": {"id": id}}}});
    }
    json!({"errors": [{"type": "BAD_REQUEST", "message": "unexpected GraphQL query"}]})
}

fn handle(
    method: &str,
    path: &str,
    query: Option<&str>,
    body: &Value,
    state: &mut FakeState,
) -> Response {
    if method == "POST" && path.starts_with("/app/installations/") {
        return json_reply(200, json!({"token": TOKEN}));
    }
    if method == "POST" && path == "/graphql" {
        if state.graphql_rate_limit {
            return json_reply(
                403,
                json!({
                    "message": "You have exceeded a secondary rate limit. Please wait a few minutes before you try again.",
                    "documentation_url": "https://docs.github.com/rest/overview/resources-in-the-rest-api#secondary-rate-limits"
                }),
            );
        }
        let reply = handle_graphql(state, body);
        return json_reply(200, reply);
    }
    if method == "GET" && path.starts_with("/orgs/") && path.ends_with("/repos") {
        return json_reply(
            200,
            json!([
                {"full_name": "acme/app", "private": true},
                {"full_name": "elsewhere/secret", "private": true}
            ]),
        );
    }
    if method == "GET" && path.starts_with("/repos/") && path.matches('/').count() == 3 {
        let meta = if path.ends_with("/no-automerge") {
            state.no_auto_repo_meta.clone()
        } else {
            state.repo_meta.clone()
        };
        return json_reply(200, meta);
    }
    let pull_path = format!("/repos/{REPO}/pulls/7");
    if path == pull_path {
        match method {
            "GET" => return json_reply(200, pull_json(state)),
            "PATCH" => {
                if body.get("draft").is_some() {
                    // GitHub ignores the REST draft field; only the GraphQL mutations toggle it.
                    return json_reply(
                        422,
                        json!({"message": "draft is not accepted through REST PATCH"}),
                    );
                }
                if let Some(value) = body.get("state").and_then(Value::as_str) {
                    state.pr_state = value.to_owned();
                }
                if let Some(value) = body.get("base").and_then(Value::as_str) {
                    state.base_ref = value.to_owned();
                }
                return json_reply(200, pull_json(state));
            }
            _ => {}
        }
    }
    if method == "GET" && path == format!("/repos/{REPO}/pulls/7/reviews") {
        return json_reply(200, Value::Array(state.reviews.clone()));
    }
    if method == "GET" && path == format!("/repos/{REPO}/pulls/7/comments") {
        return json_reply(200, Value::Array(state.review_comments.clone()));
    }
    if method == "POST" && path == format!("/repos/{REPO}/pulls/7/requested_reviewers") {
        if let Some(reviewers) = body.get("reviewers").and_then(Value::as_array) {
            for reviewer in reviewers {
                if let Some(login) = reviewer.as_str() {
                    state.requested_reviewers.push(json!({"login": login}));
                }
            }
        }
        return json_reply(200, pull_json(state));
    }
    if path == format!("/repos/{REPO}/issues/7/assignees") {
        let names: Vec<String> =
            body.get("assignees")
                .and_then(Value::as_array)
                .map_or_else(Vec::new, |items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                });
        match method {
            "POST" => {
                for name in names {
                    state.assignees.push(json!({"login": name}));
                }
                return json_reply(200, pull_json(state));
            }
            "DELETE" => {
                state.assignees.retain(|assignee| {
                    !assignee
                        .get("login")
                        .and_then(Value::as_str)
                        .is_some_and(|login| names.iter().any(|name| name == login))
                });
                return json_reply(200, pull_json(state));
            }
            _ => {}
        }
    }
    if method == "POST" && path == format!("/repos/{REPO}/issues/7/labels") {
        if let Some(labels) = body.get("labels").and_then(Value::as_array) {
            for label in labels {
                if let Some(name) = label.as_str() {
                    state.labels.push(json!({"name": name}));
                }
            }
        }
        return json_reply(200, Value::Array(state.labels.clone()));
    }
    let label_prefix = format!("/repos/{REPO}/issues/7/labels/");
    if method == "DELETE"
        && let Some(label) = path.strip_prefix(label_prefix.as_str())
    {
        state
            .labels
            .retain(|item| item.get("name").and_then(Value::as_str) != Some(label));
        return json_reply(200, Value::Array(state.labels.clone()));
    }
    let reply_prefix = format!("/repos/{REPO}/pulls/7/comments/");
    if method == "POST" && path.starts_with(&reply_prefix) && path.ends_with("/replies") {
        let segments: Vec<&str> = path.split('/').collect();
        let comment_id = segments
            .get(7)
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        let text = body.get("body").and_then(Value::as_str).unwrap_or_default();
        for thread in &mut state.threads {
            let contains = thread
                .pointer("/comments/nodes")
                .and_then(Value::as_array)
                .is_some_and(|comments| {
                    comments.iter().any(|comment| {
                        comment.get("databaseId").and_then(Value::as_u64) == Some(comment_id)
                    })
                });
            if contains
                && let Some(nodes) = thread
                    .pointer_mut("/comments/nodes")
                    .and_then(Value::as_array_mut)
            {
                nodes.push(json!({
                    "databaseId": 900,
                    "author": {"login": "me"},
                    "body": text,
                    "createdAt": "2026-12-24T00:01:00Z",
                    "path": "src/lib.rs",
                    "line": 19,
                    "state": "COMMENTED",
                    "url": "https://example.test/reply/900",
                }));
            }
        }
        return json_reply(
            201,
            json!({
                "id": 900,
                "user": {"login": "me"},
                "body": text,
                "path": "src/lib.rs",
                "line": 19,
                "created_at": "2026-12-24T00:01:00Z",
                "html_url": "https://example.test/reply/900",
            }),
        );
    }
    if method == "PUT" && path == format!("/repos/{REPO}/pulls/7/update-branch") {
        if state.update_branch_conflict {
            return json_reply(
                422,
                json!({
                    "message": "Validation Failed",
                    "errors": [{"resource": "PullRequest", "field": "head_ref", "code": "merge_conflict"}]
                }),
            );
        }
        state.head_sha = SHA_NEW.to_owned();
        return json_reply(
            202,
            json!({"message": "Updating pull request branch.", "url": "https://example.test/update/7"}),
        );
    }
    if method == "PATCH" && path == format!("/repos/{REPO}/issues/12") {
        let next_state = body.get("state").and_then(Value::as_str).unwrap_or("open");
        return json_reply(200, json!({"number": 12, "state": next_state}));
    }
    let check_run_prefix = format!("/repos/{REPO}/check-runs/");
    if method == "GET"
        && let Some(rest) = path.strip_prefix(&check_run_prefix)
        && let Some(id_text) = rest.strip_suffix("/annotations")
        && let Ok(run_id) = id_text.parse::<u64>()
    {
        let items = state.annotations.get(&run_id).cloned().unwrap_or_default();
        return json_reply(200, Value::Array(page_items(&items, query)));
    }
    let commit_prefix = format!("/repos/{REPO}/commits/");
    if method == "GET"
        && let Some(rest) = path.strip_prefix(&commit_prefix)
        && let Some(sha) = rest.strip_suffix("/check-runs")
        && !sha.contains('/')
    {
        let runs = page_items(&state.check_runs, query);
        return json_reply(
            200,
            json!({"total_count": state.check_runs.len(), "check_runs": runs}),
        );
    }
    if method == "GET" && path == format!("/repos/{REPO}/actions/runs/99/jobs") {
        return json_reply(
            200,
            json!({"total_count": state.jobs.len(), "jobs": state.jobs.clone()}),
        );
    }
    if method == "GET"
        && (path == format!("/repos/{REPO}/actions/runs/99/artifacts")
            || path == format!("/repos/{REPO}/actions/artifacts"))
    {
        let artifacts = page_items(&state.artifacts, query);
        return json_reply(
            200,
            json!({"total_count": state.artifacts.len(), "artifacts": artifacts}),
        );
    }
    if method == "GET" && path == format!("/repos/{REPO}/actions/artifacts/77/zip") {
        return (
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/zip")],
            state.artifact_zip.clone(),
        )
            .into_response();
    }
    if method == "GET" && path == format!("/repos/{REPO}/tags") {
        return json_reply(200, Value::Array(page_items(&state.tags, query)));
    }
    if method == "POST" && path == format!("/repos/{REPO}/git/refs") {
        let reference = body
            .get("ref")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let sha = body
            .get("sha")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let object = json!({
            "ref": reference,
            "object": {"sha": sha, "type": "commit"},
        });
        state.refs.insert(reference, object.clone());
        return json_reply(201, object);
    }
    let ref_read_prefix = format!("/repos/{REPO}/git/ref/");
    if method == "GET"
        && let Some(rest) = path.strip_prefix(ref_read_prefix.as_str())
    {
        let reference = format!("refs/{rest}");
        if let Some(object) = state.refs.get(&reference) {
            return json_reply(200, object.clone());
        }
        return json_reply(404, json!({"message": "Not Found"}));
    }
    if method == "GET" && path == format!("/repos/{REPO}/releases") {
        return json_reply(200, Value::Array(state.releases.clone()));
    }
    if method == "POST" && path == format!("/repos/{REPO}/releases") {
        let release = json!({
            "id": 301,
            "tag_name": body.get("tag_name").cloned().unwrap_or(Value::Null),
            "name": body.get("name").cloned().unwrap_or(Value::Null),
            "draft": body.get("draft").cloned().unwrap_or(json!(false)),
            "prerelease": body.get("prerelease").cloned().unwrap_or(json!(false)),
            "body": body.get("body").cloned().unwrap_or(Value::Null),
            "created_at": "2026-12-24T00:00:00Z",
            "published_at": "2026-12-24T00:00:00Z",
            "html_url": "https://example.test/releases/301",
            "author": {"login": "octo"},
        });
        state.releases.push(release.clone());
        return json_reply(201, release);
    }
    let release_prefix = format!("/repos/{REPO}/releases/");
    if method == "GET"
        && let Some(rest) = path.strip_prefix(release_prefix.as_str())
    {
        let id = rest.parse::<u64>().ok();
        if let Some(release) = state
            .releases
            .iter()
            .find(|release| release.get("id").and_then(Value::as_u64) == id)
        {
            return json_reply(200, release.clone());
        }
        return json_reply(404, json!({"message": "Not Found"}));
    }
    if method == "GET" && path == format!("/repos/{REPO}/rulesets") {
        return json_reply(200, Value::Array(page_items(&state.rulesets, query)));
    }
    let ruleset_prefix = format!("/repos/{REPO}/rulesets/");
    if method == "GET"
        && let Some(rest) = path.strip_prefix(ruleset_prefix.as_str())
    {
        let id = rest.parse::<u64>().ok();
        if let Some(ruleset) = id.and_then(|ruleset_id| state.ruleset_details.get(&ruleset_id)) {
            return json_reply(200, ruleset.clone());
        }
        return json_reply(404, json!({"message": "Not Found"}));
    }
    if method == "GET" && path == format!("/repos/{REPO}/branches/main/protection") {
        return json_reply(200, state.branch_protection.clone());
    }
    if method == "POST" && path == format!("/repos/{REPO}/git/blobs") {
        state.git_blobs.push(body.clone());
        return json_reply(
            201,
            json!({"sha": format!("blob{}", state.git_blobs.len())}),
        );
    }
    if method == "POST" && path == format!("/repos/{REPO}/git/trees") {
        state.git_trees.push(body.clone());
        return json_reply(
            201,
            json!({"sha": format!("tree{}", state.git_trees.len())}),
        );
    }
    let git_commit_read_prefix = format!("/repos/{REPO}/git/commits/");
    if method == "GET"
        && let Some(sha) = path.strip_prefix(git_commit_read_prefix.as_str())
        && !sha.contains('/')
    {
        if let Some(commit) = state.git_commits.get(sha) {
            return json_reply(200, commit.clone());
        }
        return json_reply(404, json!({"message": "Not Found"}));
    }
    if method == "POST" && path == format!("/repos/{REPO}/git/commits") {
        let commit = json!({
            "sha": SHA_COMMIT_NEW,
            "message": body.get("message").cloned().unwrap_or(Value::Null),
            "tree": {"sha": body.get("tree").cloned().unwrap_or(Value::Null)},
            "parents": body.get("parents").cloned().unwrap_or(json!([])),
        });
        state
            .git_commits
            .insert(SHA_COMMIT_NEW.to_owned(), commit.clone());
        return json_reply(201, commit);
    }
    let refs_update_prefix = format!("/repos/{REPO}/git/refs/heads/");
    if method == "PATCH"
        && let Some(branch) = path.strip_prefix(refs_update_prefix.as_str())
    {
        let reference = format!("refs/heads/{branch}");
        if let Some((race_ref, race_sha)) = state.race_push.clone()
            && race_ref == reference
        {
            state.race_push = None;
            state.refs.insert(
                reference.clone(),
                json!({
                    "ref": reference,
                    "object": {"sha": race_sha, "type": "commit"},
                }),
            );
        }
        let new_sha = body
            .get("sha")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let force = body.get("force").and_then(Value::as_bool).unwrap_or(false);
        let current = state
            .refs
            .get(&reference)
            .and_then(|object| object.pointer("/object/sha"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let fast_forward = current.as_deref().is_some_and(|head| {
            force
                || state
                    .git_commits
                    .get(&new_sha)
                    .and_then(|commit| commit.get("parents"))
                    .and_then(Value::as_array)
                    .is_some_and(|parents| {
                        parents.iter().any(|parent| parent.as_str() == Some(head))
                    })
        });
        if !fast_forward {
            return json_reply(
                422,
                json!({
                    "message": "Reference does not match",
                    "errors": [{"resource": "Reference", "field": "sha", "code": "fast_forward"}],
                }),
            );
        }
        let object = json!({
            "ref": reference,
            "object": {"sha": new_sha, "type": "commit"},
        });
        state.refs.insert(reference, object.clone());
        state.git_ref_updates.push(body.clone());
        return json_reply(200, object);
    }
    state.unexpected += 1;
    json_reply(404, json!({"message": "Not Found"}))
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

fn app_for(base: &str) -> GitHubApp {
    GitHubApp::with_signer("1", "2", base, |_| Ok(vec![1u8; 256]))
}

async fn invoke_lists(base: &str, body: Value, repos: &[&str]) -> Result<Value, AppError> {
    let github_app = app_for(base);
    let allowed: Vec<String> = repos.iter().copied().map(str::to_owned).collect();
    let lists = GithubAllowlists {
        source: &allowed,
        output: &allowed,
        admin: Some(&allowed),
    };
    let request: GithubRequest = serde_json::from_value(body).expect("gateway request parses");
    github_gateway::execute(Some(&github_app), &lists, &request).await
}

async fn invoke(base: &str, body: Value) -> Result<Value, AppError> {
    invoke_lists(base, body, &[REPO, NO_AUTO_REPO]).await
}

async fn run_ok(fake: &Fake, base: &str, body: Value) -> (Value, Vec<Recorded>) {
    let result = invoke(base, body).await;
    let requests = fake.take_requests();
    let value = result.unwrap_or_else(|error| panic!("gateway op failed: {error:?}"));
    (value, requests)
}

fn api_requests(requests: &[Recorded]) -> Vec<Recorded> {
    requests
        .iter()
        .filter(|request| !request.path.starts_with("/app/installations/"))
        .cloned()
        .collect()
}

fn assert_request(request: &Recorded, method: &str, target: &str) {
    assert_eq!(request.method, method, "method for {target}");
    assert_eq!(request.target(), target, "target");
    assert_eq!(
        request.headers.get("authorization").map(String::as_str),
        Some("Bearer ghs_gateway"),
        "authorization for {target}"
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
}

fn assert_body(request: &Recorded, expected: Value) {
    assert_eq!(
        request.body.as_ref().expect("json body"),
        &expected,
        "body for {} {}",
        request.method,
        request.target()
    );
}

fn assert_coded(error: AppError, status: StatusCode, code: &str) {
    match error {
        AppError::Coded {
            status: actual,
            code: actual_code,
            retryable,
            ..
        } => {
            assert_eq!(actual, status, "status");
            assert_eq!(actual_code, code, "code");
            assert!(!retryable, "retryable");
        }
        other => panic!("expected coded error, got {other:?}"),
    }
}

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must point at a real Postgres");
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
        let schema = format!("github_gateway_{}_{nanos}_{seq}", std::process::id());
        sqlx::query(AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
            .execute(&admin)
            .await
            .expect("create test schema");
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect_with(options.options([("search_path", schema.clone())]))
            .await
            .expect("connect test schema");
        coding::db::migrate(&pool)
            .await
            .expect("migrate test schema");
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

async fn post_route(base: &str, pool: &PgPool, body: Value) -> (StatusCode, Value) {
    let allowed = vec![REPO.to_owned(), NO_AUTO_REPO.to_owned()];
    // Strict rows-only tenant resolution: seed the tenant's authoritative App + allowlists rows.
    let root = tenant_seed::SeedKeyRoot::new("github-gateway");
    let key_ref = tenant_seed::write_test_key(root.path(), TENANT, "private-key.pem");
    tenant_seed::seed_tenant_app(pool, TENANT, "1", "2", &key_ref).await;
    tenant_seed::seed_tenant_allowlists(
        pool,
        TENANT,
        &[REPO, NO_AUTO_REPO],
        &[REPO, NO_AUTO_REPO],
        Some(&[REPO, NO_AUTO_REPO]),
        &[],
    )
    .await;
    let state = AppState {
        pool: pool.clone(),
        default_tenant: None,
        source_repos: allowed.clone(),
        output_repos: allowed.clone(),
        github_app: Some(Arc::new(app_for(base))),
        create_orgs: Vec::new(),
        github_admin_repos: allowed,
        mcp_http: None,
        github_key_root: Some(root.path().to_path_buf()),
        admitted_tenants: coding::tenant::AdmittedTenants::Unrestricted,
    };
    let request = Request::builder()
        .method("POST")
        .uri("/api/github")
        .header("content-type", "application/json")
        .header("x-tenant-id", TENANT)
        .body(Body::from(body.to_string()))
        .expect("request");
    let response = app(state).oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body bytes");
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

async fn post_gateway_as(state: &AppState, tenant: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("POST")
        .uri("/api/github")
        .header("content-type", "application/json")
        .header("x-tenant-id", tenant)
        .body(Body::from(body.to_string()))
        .expect("request");
    let response = app(state.clone()).oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body bytes");
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

#[derive(Clone, Default)]
struct AuditCapture {
    events: Arc<Mutex<Vec<Value>>>,
}

impl AuditCapture {
    fn events(&self) -> Vec<Value> {
        self.events.lock().expect("audit capture").clone()
    }
}

#[derive(Default)]
struct AuditFields {
    fields: serde_json::Map<String, Value>,
}

impl Visit for AuditFields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.fields
            .insert(field.name().to_owned(), Value::String(format!("{value:?}")));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .insert(field.name().to_owned(), Value::String(value.to_owned()));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields.insert(field.name().to_owned(), json!(value));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.fields.insert(field.name().to_owned(), json!(value));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields.insert(field.name().to_owned(), json!(value));
    }
}

impl<S: Subscriber + 'static> Layer<S> for AuditCapture {
    fn on_event(&self, event: &tracing::Event<'_>, _context: Context<'_, S>) {
        if event.metadata().target() != "github_audit" {
            return;
        }
        let mut visitor = AuditFields::default();
        event.record(&mut visitor);
        self.events
            .lock()
            .expect("audit capture")
            .push(Value::Object(visitor.fields));
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Scenarios
// ─────────────────────────────────────────────────────────────────────────────

/// @verify=CC-U12-01
/// Scenario: review threads are listed with their resolved state
#[tokio::test]
async fn review_threads_are_listed_with_resolved_state() {
    let fake = Fake::new();
    fake.with(|state| {
        state.threads = vec![
            json!({
                "id": "PRRT_resolved",
                "isResolved": true,
                "isOutdated": false,
                "path": "src/lib.rs",
                "line": 10,
                "originalLine": 10,
                "startLine": Value::Null,
                "comments": {"nodes": [{
                    "databaseId": 501,
                    "author": {"login": "alice"},
                    "body": "older comment",
                    "createdAt": "2026-12-24T00:00:00Z",
                    "path": "src/lib.rs",
                    "line": 10,
                    "state": "COMMENTED",
                    "url": "https://example.test/thread/1"
                }]}
            }),
            json!({
                "id": "PRRT_open",
                "isResolved": false,
                "isOutdated": false,
                "path": "src/lib.rs",
                "line": 19,
                "originalLine": 19,
                "startLine": Value::Null,
                "comments": {"nodes": [{
                    "databaseId": 502,
                    "author": {"login": "bob"},
                    "body": "please fix this",
                    "createdAt": "2026-12-24T00:00:00Z",
                    "path": "src/lib.rs",
                    "line": 19,
                    "state": "COMMENTED",
                    "url": "https://example.test/thread/2"
                }]}
            }),
        ];
        state.reviews = vec![json!({
            "id": 70,
            "user": {"login": "alice"},
            "state": "COMMENTED",
            "body": "review body",
            "commit_id": SHA40,
            "submitted_at": "2026-12-24T00:00:00Z",
            "html_url": "https://example.test/review/70"
        })];
        state.review_comments = vec![json!({
            "id": 501,
            "user": {"login": "alice"},
            "body": "older comment",
            "path": "src/lib.rs",
            "line": 10,
            "original_line": 10,
            "state": "COMMENTED",
            "created_at": "2026-12-24T00:00:00Z",
            "html_url": "https://example.test/comment/501"
        })];
    });
    let base = serve(fake.clone()).await;

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "pulls_review_threads_list", "repo": REPO, "pull_number": 7}),
    )
    .await;
    assert_eq!(value["threads"].as_array().map(Vec::len), Some(2));
    assert_eq!(value["threads"][0]["resolved"], true);
    assert_eq!(value["threads"][0]["path"], "src/lib.rs");
    assert_eq!(value["threads"][0]["line"], 10);
    assert_eq!(value["threads"][0]["comments"][0]["id"], 501);
    assert_eq!(value["threads"][0]["comments"][0]["body"], "older comment");
    assert_eq!(value["threads"][1]["resolved"], false);
    assert_eq!(value["threads"][1]["line"], 19);
    assert_eq!(
        value["threads"][1]["comments"][0]["body"],
        "please fix this"
    );
    let api = api_requests(&requests);
    assert_eq!(api.len(), 1);
    assert_request(&api[0], "POST", "/graphql");
    let graphql_body = api[0].body.as_ref().expect("graphql body");
    assert!(
        graphql_body["query"]
            .as_str()
            .expect("query")
            .contains("reviewThreads")
    );
    assert_eq!(graphql_body["variables"]["owner"], "acme");
    assert_eq!(graphql_body["variables"]["name"], "app");
    assert_eq!(graphql_body["variables"]["number"], 7);

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "pulls_reviews_list", "repo": REPO, "pull_number": 7}),
    )
    .await;
    assert_eq!(value["reviews"][0]["state"], "COMMENTED");
    let api = api_requests(&requests);
    assert_eq!(api.len(), 1);
    assert_request(&api[0], "GET", "/repos/acme/app/pulls/7/reviews");

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "pulls_review_comments_list", "repo": REPO, "pull_number": 7}),
    )
    .await;
    assert_eq!(value["comments"][0]["id"], 501);
    let api = api_requests(&requests);
    assert_eq!(api.len(), 1);
    assert_request(&api[0], "GET", "/repos/acme/app/pulls/7/comments");
    assert_eq!(fake.unexpected(), 0);
}

/// @verify=CC-U12-02
/// Scenario: a review comment is replied to and its thread resolved and unresolved
#[tokio::test]
async fn review_thread_reply_resolve_unresolve_round_trip() {
    let fake = Fake::new();
    fake.with(|state| {
        state.threads = vec![json!({
            "id": "PRRT_open",
            "isResolved": false,
            "isOutdated": false,
            "path": "src/lib.rs",
            "line": 19,
            "originalLine": 19,
            "startLine": Value::Null,
            "comments": {"nodes": [{
                "databaseId": 501,
                "author": {"login": "bob"},
                "body": "please fix this",
                "createdAt": "2026-12-24T00:00:00Z",
                "path": "src/lib.rs",
                "line": 19,
                "state": "COMMENTED",
                "url": "https://example.test/thread/2"
            }]}
        })];
    });
    let base = serve(fake.clone()).await;

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({
            "op": "pulls_review_thread_reply",
            "repo": REPO,
            "pull_number": 7,
            "thread_id": "PRRT_open",
            "body": "Done in abc123"
        }),
    )
    .await;
    assert_eq!(value["resolved"], false);
    assert_eq!(value["id"], "PRRT_open");
    assert_eq!(value["reply"]["id"], 900);
    assert_eq!(value["reply"]["body"], "Done in abc123");
    assert_eq!(value["comments"].as_array().map(Vec::len), Some(2));
    assert_eq!(value["comments"][1]["body"], "Done in abc123");
    let api = api_requests(&requests);
    assert_eq!(api.len(), 4);
    assert_request(&api[0], "GET", "/repos/acme/app");
    assert_request(&api[1], "POST", "/graphql");
    assert!(
        api[1].body.as_ref().expect("node query")["query"]
            .as_str()
            .expect("query")
            .contains("PullRequestReviewThread")
    );
    assert_eq!(
        api[1].body.as_ref().expect("node query")["variables"]["id"],
        "PRRT_open"
    );
    assert_request(
        &api[2],
        "POST",
        "/repos/acme/app/pulls/7/comments/501/replies",
    );
    assert_body(&api[2], json!({"body": "Done in abc123"}));
    assert_request(&api[3], "POST", "/graphql");

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({
            "op": "pulls_review_thread_resolve",
            "repo": REPO,
            "pull_number": 7,
            "thread_id": "PRRT_open"
        }),
    )
    .await;
    assert_eq!(value["resolved"], true);
    let api = api_requests(&requests);
    assert_eq!(api.len(), 4);
    assert_request(&api[0], "GET", "/repos/acme/app");
    assert_request(&api[1], "POST", "/graphql");
    assert!(
        api[1].body.as_ref().expect("scope query")["query"]
            .as_str()
            .expect("query")
            .contains("PullRequestReviewThread")
    );
    assert_request(&api[2], "POST", "/graphql");
    assert!(
        api[2].body.as_ref().expect("mutation")["query"]
            .as_str()
            .expect("query")
            .contains("resolveReviewThread")
    );
    assert_eq!(
        api[2].body.as_ref().expect("mutation")["variables"]["threadId"],
        "PRRT_open"
    );
    assert_request(&api[3], "POST", "/graphql");

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({
            "op": "pulls_review_thread_unresolve",
            "repo": REPO,
            "pull_number": 7,
            "thread_id": "PRRT_open"
        }),
    )
    .await;
    assert_eq!(value["resolved"], false);
    let api = api_requests(&requests);
    assert_eq!(api.len(), 4);
    assert!(
        api[2].body.as_ref().expect("mutation")["query"]
            .as_str()
            .expect("query")
            .contains("unresolveReviewThread")
    );
    assert_eq!(fake.unexpected(), 0);
}

/// @verify=CC-U12-03
/// Scenario: reviewers, assignees, labels and draft state are set on a pull request
#[tokio::test]
async fn pr_metadata_and_draft_toggle() {
    let fake = Fake::new();
    let base = serve(fake.clone()).await;

    let error = invoke(
        &base,
        json!({
            "op": "pulls_reviewers_request",
            "repo": REPO,
            "pull_number": 7,
            "reviewers": ["bad login"]
        }),
    )
    .await
    .expect_err("invalid reviewer login is refused");
    assert!(matches!(error, AppError::BadRequest(_)), "typed 400");
    assert!(
        fake.take_requests().is_empty(),
        "no GitHub call for invalid login"
    );

    let error = invoke(
        &base,
        json!({
            "op": "pulls_labels_add",
            "repo": REPO,
            "pull_number": 7,
            "labels": ["bad\nlabel"]
        }),
    )
    .await
    .expect_err("invalid label is refused");
    assert!(matches!(error, AppError::BadRequest(_)), "typed 400");
    assert!(
        fake.take_requests().is_empty(),
        "no GitHub call for invalid label"
    );

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({
            "op": "pulls_reviewers_request",
            "repo": REPO,
            "pull_number": 7,
            "reviewers": ["octocat"]
        }),
    )
    .await;
    assert_eq!(value["requested_reviewers"][0]["login"], "octocat");
    let api = api_requests(&requests);
    assert_eq!(api.len(), 3);
    assert_request(&api[0], "GET", "/repos/acme/app");
    assert_request(
        &api[1],
        "POST",
        "/repos/acme/app/pulls/7/requested_reviewers",
    );
    assert_body(&api[1], json!({"reviewers": ["octocat"]}));
    assert_request(&api[2], "GET", "/repos/acme/app/pulls/7");

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({
            "op": "pulls_assignees_add",
            "repo": REPO,
            "pull_number": 7,
            "assignees": ["alice"]
        }),
    )
    .await;
    assert_eq!(value["assignees"][0]["login"], "alice");
    let api = api_requests(&requests);
    assert_eq!(api.len(), 3);
    assert_request(&api[1], "POST", "/repos/acme/app/issues/7/assignees");
    assert_body(&api[1], json!({"assignees": ["alice"]}));

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({
            "op": "pulls_labels_add",
            "repo": REPO,
            "pull_number": 7,
            "labels": ["bug"]
        }),
    )
    .await;
    assert_eq!(value["labels"][0]["name"], "bug");
    let api = api_requests(&requests);
    assert_eq!(api.len(), 3);
    assert_request(&api[1], "POST", "/repos/acme/app/issues/7/labels");
    assert_body(&api[1], json!({"labels": ["bug"]}));

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "pulls_convert_draft", "repo": REPO, "pull_number": 7}),
    )
    .await;
    assert_eq!(value["draft"], true);
    let api = api_requests(&requests);
    assert_eq!(api.len(), 4);
    assert_request(&api[0], "GET", "/repos/acme/app");
    assert_request(&api[1], "POST", "/graphql");
    assert!(
        api[1].body.as_ref().expect("node id query")["query"]
            .as_str()
            .expect("query")
            .contains("pullRequest(number")
    );
    assert_request(&api[2], "POST", "/graphql");
    assert!(
        api[2].body.as_ref().expect("draft mutation")["query"]
            .as_str()
            .expect("query")
            .contains("convertPullRequestToDraft")
    );
    assert_eq!(
        api[2].body.as_ref().expect("draft mutation")["variables"]["pullRequestId"],
        "PR_kwDO"
    );
    assert_request(&api[3], "GET", "/repos/acme/app/pulls/7");

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "pulls_mark_ready", "repo": REPO, "pull_number": 7}),
    )
    .await;
    assert_eq!(value["draft"], false);
    let api = api_requests(&requests);
    assert_eq!(api.len(), 4);
    assert_request(&api[0], "GET", "/repos/acme/app");
    assert_request(&api[1], "POST", "/graphql");
    assert_request(&api[2], "POST", "/graphql");
    assert!(
        api[2].body.as_ref().expect("ready mutation")["query"]
            .as_str()
            .expect("query")
            .contains("markPullRequestReadyForReview")
    );
    assert_eq!(
        api[2].body.as_ref().expect("ready mutation")["variables"]["pullRequestId"],
        "PR_kwDO"
    );
    assert_request(&api[3], "GET", "/repos/acme/app/pulls/7");

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({
            "op": "pulls_labels_remove",
            "repo": REPO,
            "pull_number": 7,
            "labels": ["bug"]
        }),
    )
    .await;
    assert_eq!(value["labels"].as_array().map(Vec::len), Some(0));
    let api = api_requests(&requests);
    assert_eq!(api.len(), 3);
    assert_request(&api[1], "DELETE", "/repos/acme/app/issues/7/labels/bug");
    assert_request(&api[2], "GET", "/repos/acme/app/pulls/7");

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({
            "op": "pulls_assignees_remove",
            "repo": REPO,
            "pull_number": 7,
            "assignees": ["alice"]
        }),
    )
    .await;
    assert_eq!(value["assignees"].as_array().map(Vec::len), Some(0));
    let api = api_requests(&requests);
    assert_eq!(api.len(), 3);
    assert_request(&api[1], "DELETE", "/repos/acme/app/issues/7/assignees");
    assert_body(&api[1], json!({"assignees": ["alice"]}));
    assert_eq!(fake.unexpected(), 0);
}

/// @verify=CC-U12-04
/// Scenario: auto-merge and the merge queue can be armed and disarmed
#[tokio::test]
async fn auto_merge_and_queue_arm_disarm() {
    let db = TestDb::new().await;
    let fake = Fake::new();
    let base = serve(fake.clone()).await;
    let capture = AuditCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());
    let _guard = tracing::subscriber::set_default(subscriber);

    let (status, value) = post_route(
        &base,
        &db.pool,
        json!({
            "op": "pulls_auto_merge_enable",
            "repo": REPO,
            "pull_number": 7,
            "merge_method": "squash"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["auto_merge_enabled"], true);
    assert_eq!(value["auto_merge"]["merge_method"], "SQUASH");
    assert_eq!(value["action"], "auto_merge_enabled");

    let (status, value) = post_route(
        &base,
        &db.pool,
        json!({
            "op": "pulls_auto_merge_disable",
            "repo": REPO,
            "pull_number": 7
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["auto_merge_enabled"], false);
    assert_eq!(value["auto_merge"], Value::Null);
    assert_eq!(value["action"], "auto_merge_disabled");

    let (status, value) = post_route(
        &base,
        &db.pool,
        json!({
            "op": "pulls_merge_queue_enqueue",
            "repo": REPO,
            "pull_number": 7
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["merge_queue_enqueued"], true);
    assert_eq!(value["merge_queue_entry"]["id"], "MQE_1");
    assert_eq!(value["merge_queue_entry"]["position"], 1);
    assert_eq!(value["action"], "merge_queue_enqueued");

    let (status, value) = post_route(
        &base,
        &db.pool,
        json!({
            "op": "pulls_merge_queue_dequeue",
            "repo": REPO,
            "pull_number": 7
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["merge_queue_enqueued"], false);
    assert_eq!(value["merge_queue_entry"], Value::Null);
    assert_eq!(value["action"], "merge_queue_dequeued");

    let (status, value) = post_route(
        &base,
        &db.pool,
        json!({
            "op": "pulls_auto_merge_enable",
            "repo": NO_AUTO_REPO,
            "pull_number": 8,
            "merge_method": "merge"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(value["error"]["code"], "github_auto_merge_unavailable");

    let events = capture.events();
    assert_eq!(events.len(), 5, "every gateway call is audited: {events:?}");
    assert_eq!(events[0]["op"], "pulls_auto_merge_enable");
    assert_eq!(events[0]["repo"], REPO);
    assert_eq!(events[0]["number"], 7);
    assert_eq!(events[0]["tenant"], TENANT);
    assert_eq!(events[0]["outcome"], "ok");
    assert_eq!(events[1]["op"], "pulls_auto_merge_disable");
    assert_eq!(events[1]["outcome"], "ok");
    assert_eq!(events[2]["op"], "pulls_merge_queue_enqueue");
    assert_eq!(events[2]["outcome"], "ok");
    assert_eq!(events[3]["op"], "pulls_merge_queue_dequeue");
    assert_eq!(events[3]["outcome"], "ok");
    assert_eq!(events[4]["op"], "pulls_auto_merge_enable");
    assert_eq!(events[4]["repo"], NO_AUTO_REPO);
    assert_eq!(events[4]["number"], 8);
    assert_eq!(events[4]["tenant"], TENANT);
    assert_eq!(events[4]["outcome"], "error");
    assert_eq!(events[4]["error_code"], "github_auto_merge_unavailable");
    let _ = fake.take_requests();

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "pulls_merge_state", "repo": REPO, "pull_number": 7}),
    )
    .await;
    assert_eq!(value["mergeable"], true);
    assert_eq!(value["mergeable_state"], "clean");
    assert_eq!(value["merged"], false);
    let api = api_requests(&requests);
    assert_eq!(api.len(), 1);
    assert_request(&api[0], "GET", "/repos/acme/app/pulls/7");
    assert_eq!(fake.unexpected(), 0);
    db.finish().await;
}

/// @verify=CC-U12-05
/// Scenario: update branch and close/reopen work without merging
#[tokio::test]
async fn update_branch_and_close_reopen() {
    let fake = Fake::new();
    let base = serve(fake.clone()).await;

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({
            "op": "pulls_update_branch",
            "repo": REPO,
            "pull_number": 7,
            "expected_head_sha": SHA40
        }),
    )
    .await;
    assert_eq!(value["head_sha"], SHA_NEW);
    assert_eq!(value["head_ref"], "feature/x");
    assert_eq!(value["state"], "open");
    assert_eq!(value["merged"], false);
    let api = api_requests(&requests);
    assert_eq!(api.len(), 3);
    assert_request(&api[0], "GET", "/repos/acme/app");
    assert_request(&api[1], "PUT", "/repos/acme/app/pulls/7/update-branch");
    assert_body(&api[1], json!({"expected_head_sha": SHA40}));
    assert_request(&api[2], "GET", "/repos/acme/app/pulls/7");

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "pulls_close", "repo": REPO, "pull_number": 7}),
    )
    .await;
    assert_eq!(value["state"], "closed");
    assert_eq!(value["merged"], false);
    let api = api_requests(&requests);
    assert_eq!(api.len(), 2);
    assert_request(&api[0], "GET", "/repos/acme/app");
    assert_request(&api[1], "PATCH", "/repos/acme/app/pulls/7");
    assert_body(&api[1], json!({"state": "closed"}));

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "pulls_reopen", "repo": REPO, "pull_number": 7}),
    )
    .await;
    assert_eq!(value["state"], "open");
    let api = api_requests(&requests);
    assert_eq!(api.len(), 2);
    assert_request(&api[1], "PATCH", "/repos/acme/app/pulls/7");
    assert_body(&api[1], json!({"state": "open"}));
    assert!(
        requests
            .iter()
            .all(|request| !request.path.ends_with("/merge")),
        "close/reopen never merges"
    );

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "issues_reopen", "repo": REPO, "issue_number": 12}),
    )
    .await;
    assert_eq!(value["number"], 12);
    assert_eq!(value["state"], "open");
    let api = api_requests(&requests);
    assert_eq!(api.len(), 2);
    assert_request(&api[0], "GET", "/repos/acme/app");
    assert_request(&api[1], "PATCH", "/repos/acme/app/issues/12");
    assert_body(&api[1], json!({"state": "open"}));
    assert_eq!(fake.unexpected(), 0);
}

/// @verify=CC-U12-06
/// Scenario: check annotations, workflow jobs and artifacts are readable bounded
#[tokio::test]
async fn checks_jobs_artifacts_reads_bounded() {
    let fake = Fake::new();
    let payload = b"0123456789abcdefghijklmnopqrstuvwxyzABCD".to_vec();
    fake.with(|state| {
        state.annotations.insert(
            42,
            vec![json!({
                "path": "src/lib.rs",
                "start_line": 10,
                "end_line": 10,
                "start_column": 1,
                "end_column": 5,
                "annotation_level": "failure",
                "message": "mismatched types",
                "title": "E0308",
                "raw_details": "expected u32, found String",
                "blob_href": "https://example.test/blob/src/lib.rs"
            })],
        );
        state.check_runs = vec![json!({"id": 42, "name": "ci"})];
        state.jobs = vec![json!({
            "id": 501,
            "name": "checks",
            "status": "completed",
            "conclusion": "failure",
            "started_at": "2026-12-24T00:00:00Z",
            "completed_at": "2026-12-24T00:05:00Z",
            "html_url": "https://example.test/run/99/job/501",
            "steps": [
                {"name": "checkout", "number": 1, "status": "completed", "conclusion": "success"},
                {"name": "cargo clippy", "number": 2, "status": "completed", "conclusion": "failure"},
                {"name": "upload", "number": 3, "status": "completed", "conclusion": "skipped"}
            ]
        })];
        state.artifacts = vec![json!({
            "id": 77,
            "name": "coverage",
            "size_in_bytes": 40,
            "expired": false,
            "created_at": "2026-12-24T00:00:00Z",
            "expires_at": "2027-01-24T00:00:00Z",
            "updated_at": "2026-12-24T00:00:00Z",
            "archive_download_url": "https://example.test/artifacts/77.zip"
        })];
        state.artifact_zip = payload.clone();
    });
    let base = serve(fake.clone()).await;

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({
            "op": "checks_annotations_list",
            "repo": REPO,
            "check_run_id": 42
        }),
    )
    .await;
    assert_eq!(value["check_run_id"], 42);
    assert_eq!(value["annotations"][0]["path"], "src/lib.rs");
    assert_eq!(value["annotations"][0]["start_line"], 10);
    assert_eq!(value["annotations"][0]["message"], "mismatched types");
    assert_eq!(value["annotations"][0]["annotation_level"], "failure");
    let api = api_requests(&requests);
    assert_eq!(api.len(), 1);
    assert_request(
        &api[0],
        "GET",
        "/repos/acme/app/check-runs/42/annotations?per_page=100&page=1",
    );

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({
            "op": "checks_annotations_list",
            "repo": REPO,
            "sha": "abc123"
        }),
    )
    .await;
    assert_eq!(value["annotations"][0]["check_run_name"], "ci");
    let api = api_requests(&requests);
    assert_eq!(api.len(), 2);
    assert_request(
        &api[0],
        "GET",
        "/repos/acme/app/commits/abc123/check-runs?per_page=100&page=1",
    );
    assert_request(
        &api[1],
        "GET",
        "/repos/acme/app/check-runs/42/annotations?per_page=100&page=1",
    );

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "actions_runs_jobs_get", "repo": REPO, "run_id": 99}),
    )
    .await;
    assert_eq!(value["jobs"][0]["name"], "checks");
    let steps = value["jobs"][0]["steps"].as_array().expect("steps");
    assert_eq!(steps.len(), 3);
    let failing: Vec<&Value> = steps
        .iter()
        .filter(|step| step["conclusion"] == "failure")
        .collect();
    assert_eq!(failing.len(), 1);
    assert_eq!(failing[0]["name"], "cargo clippy");
    assert_eq!(failing[0]["number"], 2);
    let api = api_requests(&requests);
    assert_eq!(api.len(), 1);
    assert_request(
        &api[0],
        "GET",
        "/repos/acme/app/actions/runs/99/jobs?per_page=100&page=1",
    );

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "actions_artifacts_list", "repo": REPO, "run_id": 99}),
    )
    .await;
    assert_eq!(value["artifacts"][0]["id"], 77);
    assert_eq!(value["artifacts"][0]["name"], "coverage");
    let api = api_requests(&requests);
    assert_eq!(api.len(), 1);
    assert_request(
        &api[0],
        "GET",
        "/repos/acme/app/actions/runs/99/artifacts?per_page=100&page=1",
    );

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({
            "op": "actions_artifact_download",
            "repo": REPO,
            "artifact_id": 77,
            "max_bytes": 16
        }),
    )
    .await;
    assert_eq!(value["bytes"], 16);
    assert_eq!(value["truncated"], true);
    assert_eq!(value["content"], base64_encode(&payload[..16]));
    assert_eq!(value["content_type"], "application/zip");
    let api = api_requests(&requests);
    assert_eq!(api.len(), 1);
    assert_request(&api[0], "GET", "/repos/acme/app/actions/artifacts/77/zip");

    let (value, _requests) = run_ok(
        &fake,
        &base,
        json!({
            "op": "actions_artifact_download",
            "repo": REPO,
            "artifact_id": 77
        }),
    )
    .await;
    assert_eq!(value["bytes"], payload.len());
    assert_eq!(value["truncated"], false);
    assert_eq!(value["content"], base64_encode(&payload));
    assert_eq!(fake.unexpected(), 0);
}

/// @verify=CC-U12-07
/// Scenario: releases/tags and ruleset reads are classified and allowlist-checked
#[tokio::test]
async fn releases_and_ruleset_reads() {
    let fake = Fake::new();
    fake.with(|state| {
        state.tags = vec![
            json!({"name": "v1.0.0", "commit": {"sha": SHA40}}),
            json!({"name": "v0.9.0", "commit": {"sha": SHA_BASE}}),
        ];
        state.releases = vec![json!({
            "id": 300,
            "tag_name": "v1.0.0",
            "name": "First",
            "draft": false,
            "prerelease": false,
            "created_at": "2026-12-24T00:00:00Z",
            "published_at": "2026-12-24T00:00:00Z",
            "html_url": "https://example.test/releases/300",
            "author": {"login": "octo"},
            "body": "release notes"
        })];
        state.rulesets = vec![json!({
            "id": 12,
            "name": "protect main",
            "target": "branch",
            "source_type": "Repository",
            "source": REPO,
            "enforcement": "active"
        })];
        state.ruleset_details.insert(
            12,
            json!({
                "id": 12,
                "name": "protect main",
                "target": "branch",
                "source_type": "Repository",
                "source": REPO,
                "enforcement": "active",
                "rules": [
                    {
                        "type": "required_status_checks",
                        "parameters": {
                            "required_status_checks": [
                                {"context": "ci"},
                                {"context": "codeql"}
                            ],
                            "strict_required_status_checks_policy": true
                        }
                    },
                    {
                        "type": "pull_request",
                        "parameters": {
                            "required_approving_review_count": 2,
                            "allowed_merge_methods": ["merge", "squash"]
                        }
                    }
                ]
            }),
        );
        state.branch_protection = json!({
            "required_status_checks": {
                "strict": true,
                "contexts": ["ci"],
                "checks": [
                    {"context": "ci", "app_id": 1},
                    {"context": "codeql", "app_id": 1}
                ]
            },
            "required_pull_request_reviews": {"required_approving_review_count": 2},
            "enforce_admins": {"enabled": true},
            "required_linear_history": {"enabled": false}
        });
    });
    let base = serve(fake.clone()).await;

    let (value, requests) = run_ok(&fake, &base, json!({"op": "tags_list", "repo": REPO})).await;
    assert_eq!(value["tags"][0]["name"], "v1.0.0");
    assert_eq!(value["tags"][0]["sha"], SHA40);
    let api = api_requests(&requests);
    assert_eq!(api.len(), 1);
    assert_request(&api[0], "GET", "/repos/acme/app/tags?per_page=100&page=1");

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({
            "op": "tags_create",
            "repo": REPO,
            "tag": "v1.2.0",
            "sha": SHA40
        }),
    )
    .await;
    assert_eq!(value["tag"], "v1.2.0");
    assert_eq!(value["created"], true);
    assert_eq!(value["sha"], SHA40);
    let api = api_requests(&requests);
    assert_eq!(api.len(), 3);
    assert_request(&api[0], "GET", "/repos/acme/app");
    assert_request(&api[1], "POST", "/repos/acme/app/git/refs");
    assert_body(&api[1], json!({"ref": "refs/tags/v1.2.0", "sha": SHA40}));
    assert_request(&api[2], "GET", "/repos/acme/app/git/ref/tags/v1.2.0");

    let (value, requests) =
        run_ok(&fake, &base, json!({"op": "releases_list", "repo": REPO})).await;
    assert_eq!(value["releases"][0]["tag_name"], "v1.0.0");
    let api = api_requests(&requests);
    assert_eq!(api.len(), 1);
    assert_request(&api[0], "GET", "/repos/acme/app/releases");

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({
            "op": "releases_create",
            "repo": REPO,
            "tag": "v1.2.0",
            "title": "Release 1.2",
            "body": "notes",
            "draft": false,
            "prerelease": true
        }),
    )
    .await;
    assert_eq!(value["id"], 301);
    assert_eq!(value["tag_name"], "v1.2.0");
    assert_eq!(value["name"], "Release 1.2");
    assert_eq!(value["created"], true);
    assert_eq!(value["body"], "notes");
    let api = api_requests(&requests);
    assert_eq!(api.len(), 3);
    assert_request(&api[0], "GET", "/repos/acme/app");
    assert_request(&api[1], "POST", "/repos/acme/app/releases");
    assert_body(
        &api[1],
        json!({
            "tag_name": "v1.2.0",
            "name": "Release 1.2",
            "body": "notes",
            "draft": false,
            "prerelease": true
        }),
    );
    assert_request(&api[2], "GET", "/repos/acme/app/releases/301");

    let (value, requests) =
        run_ok(&fake, &base, json!({"op": "rulesets_list", "repo": REPO})).await;
    assert_eq!(value["rulesets"][0]["id"], 12);
    assert_eq!(value["rulesets"][0]["enforcement"], "active");
    let api = api_requests(&requests);
    assert_eq!(api.len(), 1);
    assert_request(
        &api[0],
        "GET",
        "/repos/acme/app/rulesets?per_page=100&page=1",
    );

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "rulesets_get", "repo": REPO, "ruleset_id": 12}),
    )
    .await;
    assert_eq!(value["ruleset"]["id"], 12);
    assert_eq!(value["required_checks"], json!(["ci", "codeql"]));
    assert_eq!(value["required_approvals"], 2);
    assert_eq!(value["allowed_merge_methods"], json!(["merge", "squash"]));
    assert_eq!(value["auto_merge_enabled"], true);
    let api = api_requests(&requests);
    assert_eq!(api.len(), 2);
    assert_request(&api[0], "GET", "/repos/acme/app/rulesets/12");
    assert_request(&api[1], "GET", "/repos/acme/app");

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "branch_protection_get", "repo": REPO, "branch": "main"}),
    )
    .await;
    assert_eq!(value["protected"], true);
    assert_eq!(value["required_checks"], json!(["ci", "codeql"]));
    assert_eq!(value["required_approvals"], 2);
    assert_eq!(value["allowed_merge_methods"], json!(["merge", "squash"]));
    assert_eq!(value["auto_merge_enabled"], true);
    assert_eq!(value["enforce_admins"], true);
    let api = api_requests(&requests);
    assert_eq!(api.len(), 2);
    assert_request(&api[0], "GET", "/repos/acme/app/branches/main/protection");
    assert_request(&api[1], "GET", "/repos/acme/app");

    assert_eq!(
        GithubOp::parse("tags_list").map(GithubOp::access),
        Some(GithubAccess::Read)
    );
    assert_eq!(
        GithubOp::parse("releases_list").map(GithubOp::access),
        Some(GithubAccess::Read)
    );
    assert_eq!(
        GithubOp::parse("rulesets_get").map(GithubOp::access),
        Some(GithubAccess::Read)
    );
    assert_eq!(
        GithubOp::parse("branch_protection_get").map(GithubOp::access),
        Some(GithubAccess::Read)
    );
    assert_eq!(
        GithubOp::parse("tags_create").map(GithubOp::access),
        Some(GithubAccess::Write)
    );
    assert_eq!(
        GithubOp::parse("releases_create").map(GithubOp::access),
        Some(GithubAccess::Write)
    );
    assert_eq!(
        GithubOp::parse("pulls_merge").map(GithubOp::access),
        Some(GithubAccess::Admin)
    );
    assert_eq!(
        GithubOp::parse("pulls_auto_merge_enable").map(GithubOp::access),
        Some(GithubAccess::Admin)
    );
    assert_eq!(
        GithubOp::parse("pulls_merge_queue_enqueue").map(GithubOp::access),
        Some(GithubAccess::Admin)
    );
    assert_eq!(coding::github_gateway::ALL_OPS.len(), 94);

    let error = invoke_lists(
        &base,
        json!({"op": "tags_list", "repo": "other/repo"}),
        &[REPO],
    )
    .await
    .expect_err("off-allowlist read is refused");
    assert_coded(error, StatusCode::FORBIDDEN, "github_permission_denied");
    assert!(
        fake.take_requests().is_empty(),
        "refused before any GitHub call"
    );

    let error = invoke_lists(
        &base,
        json!({
            "op": "tags_create",
            "repo": "other/repo",
            "tag": "v1.0.0",
            "sha": SHA40
        }),
        &[REPO],
    )
    .await
    .expect_err("off-allowlist write is refused");
    assert_coded(error, StatusCode::FORBIDDEN, "github_permission_denied");
    assert!(
        fake.take_requests().is_empty(),
        "refused before any GitHub call"
    );
    assert_eq!(fake.unexpected(), 0);
}

/// @verify=CC-U29-01
/// @verify=CC-U29-02
/// Scenario: the merge-queue mutations ask only for fields the payload types expose
#[tokio::test]
async fn merge_queue_mutations_match_the_payload_schema() {
    let fake = Fake::new();
    let base = serve(fake.clone()).await;
    let graphql_queries = |requests: &[Recorded]| -> Vec<String> {
        api_requests(requests)
            .into_iter()
            .filter(|request| request.path == "/graphql")
            .filter_map(|request| {
                request
                    .body
                    .as_ref()
                    .and_then(|body| body["query"].as_str())
                    .map(str::to_owned)
            })
            .collect()
    };

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "pulls_merge_queue_enqueue", "repo": REPO, "pull_number": 7}),
    )
    .await;
    assert_eq!(value["merge_queue_enqueued"], true);
    assert_eq!(value["merge_queue_entry"]["id"], "MQE_1");
    let queries = graphql_queries(&requests);
    let enqueue: Vec<&String> = queries
        .iter()
        .filter(|query| query.contains("enqueuePullRequest"))
        .collect();
    assert_eq!(enqueue.len(), 1, "enqueue mutation sent: {queries:?}");
    assert!(
        enqueue[0].contains("mergeQueueEntry { id position state }"),
        "enqueue selects mergeQueueEntry: {queries:?}"
    );
    assert!(
        !enqueue[0].contains("pullRequest {"),
        "EnqueuePullRequestPayload has no pullRequest field: {queries:?}"
    );

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "pulls_merge_queue_dequeue", "repo": REPO, "pull_number": 7}),
    )
    .await;
    assert_eq!(value["merge_queue_enqueued"], false);
    let queries = graphql_queries(&requests);
    let dequeue: Vec<&String> = queries
        .iter()
        .filter(|query| query.contains("dequeuePullRequest"))
        .collect();
    assert_eq!(dequeue.len(), 1, "dequeue mutation sent: {queries:?}");
    assert!(
        !dequeue[0].contains("pullRequest"),
        "DequeuePullRequestPayload has no pullRequest field: {queries:?}"
    );
    assert_eq!(fake.unexpected(), 0);
}

/// @verify=CC-U19-01
/// Scenario: converting to draft and marking ready send the GraphQL mutations and a round trip
/// succeeds
#[tokio::test]
async fn draft_toggle_uses_graphql_mutations() {
    let fake = Fake::new();
    let base = serve(fake.clone()).await;
    let pull_path = format!("/repos/{REPO}/pulls/7");

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "pulls_convert_draft", "repo": REPO, "pull_number": 7}),
    )
    .await;
    assert_eq!(value["draft"], true);
    let api = api_requests(&requests);
    assert!(
        api.iter()
            .all(|request| !(request.method == "PATCH" && request.path == pull_path)),
        "the draft toggle never sends the ignored REST PATCH: {api:?}"
    );
    let queries: Vec<String> = api
        .iter()
        .filter(|request| request.path == "/graphql")
        .filter_map(|request| {
            request
                .body
                .as_ref()
                .and_then(|body| body["query"].as_str())
                .map(str::to_owned)
        })
        .collect();
    assert!(
        queries
            .iter()
            .any(|query| query.contains("convertPullRequestToDraft")),
        "convert uses the GraphQL mutation: {queries:?}"
    );

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "pulls_mark_ready", "repo": REPO, "pull_number": 7}),
    )
    .await;
    assert_eq!(value["draft"], false);
    let api = api_requests(&requests);
    assert!(
        api.iter()
            .all(|request| !(request.method == "PATCH" && request.path == pull_path)),
        "mark-ready never sends the ignored REST PATCH: {api:?}"
    );
    let queries: Vec<String> = api
        .iter()
        .filter(|request| request.path == "/graphql")
        .filter_map(|request| {
            request
                .body
                .as_ref()
                .and_then(|body| body["query"].as_str())
                .map(str::to_owned)
        })
        .collect();
    assert!(
        queries
            .iter()
            .any(|query| query.contains("markPullRequestReadyForReview")),
        "mark-ready uses the GraphQL mutation: {queries:?}"
    );

    // Draft -> ready -> draft round trip succeeds.
    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "pulls_convert_draft", "repo": REPO, "pull_number": 7}),
    )
    .await;
    assert_eq!(value["draft"], true);
    let api = api_requests(&requests);
    assert!(
        api.iter()
            .all(|request| !(request.method == "PATCH" && request.path == pull_path)),
        "the round trip never sends a REST draft PATCH"
    );
    assert_eq!(fake.unexpected(), 0);
}

/// @verify=CC-U19-02
/// Scenario: a thread belonging to another repository or PR is refused and a thread beyond the
/// first 200 is found
#[tokio::test]
async fn thread_mutations_are_repo_pr_scoped() {
    let fake = Fake::new();
    fake.with(|state| {
        state.threads = vec![json!({
            "id": "PRRT_foreign",
            "isResolved": false,
            "isOutdated": false,
            "path": "src/lib.rs",
            "line": 1,
            "originalLine": 1,
            "startLine": Value::Null,
            "pullRequest": {"number": 1, "repository": {"nameWithOwner": "other/repo"}},
            "comments": {"nodes": [{
                "databaseId": 700,
                "author": {"login": "eve"},
                "body": "foreign finding",
                "createdAt": "2026-12-24T00:00:00Z",
                "path": "src/lib.rs",
                "line": 1,
                "state": "COMMENTED",
                "url": "https://example.test/thread/foreign"
            }]}
        })];
    });
    let base = serve(fake.clone()).await;

    let error = invoke(
        &base,
        json!({
            "op": "pulls_review_thread_resolve",
            "repo": REPO,
            "pull_number": 7,
            "thread_id": "PRRT_foreign"
        }),
    )
    .await
    .expect_err("a foreign thread cannot be resolved through this repo/PR");
    assert_coded(error, StatusCode::FORBIDDEN, "github_permission_denied");
    let api = api_requests(&fake.take_requests());
    assert!(
        api.iter()
            .filter(|request| request.path == "/graphql")
            .all(|request| {
                !request
                    .body
                    .as_ref()
                    .and_then(|body| body["query"].as_str())
                    .is_some_and(|query| query.contains("resolveReviewThread"))
            }),
        "no resolve mutation is sent for a foreign thread"
    );

    let error = invoke(
        &base,
        json!({
            "op": "pulls_review_thread_unresolve",
            "repo": REPO,
            "pull_number": 7,
            "thread_id": "PRRT_foreign"
        }),
    )
    .await
    .expect_err("a foreign thread cannot be unresolved through this repo/PR");
    assert_coded(error, StatusCode::FORBIDDEN, "github_permission_denied");
    let api = api_requests(&fake.take_requests());
    assert!(
        api.iter()
            .filter(|request| request.path == "/graphql")
            .all(|request| {
                !request
                    .body
                    .as_ref()
                    .and_then(|body| body["query"].as_str())
                    .is_some_and(|query| query.contains("unresolveReviewThread"))
            }),
        "no unresolve mutation is sent for a foreign thread"
    );

    let error = invoke(
        &base,
        json!({
            "op": "pulls_review_thread_reply",
            "repo": REPO,
            "pull_number": 7,
            "thread_id": "PRRT_foreign",
            "body": "nope"
        }),
    )
    .await
    .expect_err("a foreign thread cannot be replied to through this repo/PR");
    assert_coded(error, StatusCode::FORBIDDEN, "github_permission_denied");
    let api = api_requests(&fake.take_requests());
    assert!(
        api.iter()
            .all(|request| !request.path.ends_with("/replies")),
        "no reply is posted to a foreign thread"
    );

    let error = invoke(
        &base,
        json!({
            "op": "pulls_review_thread_reply",
            "repo": REPO,
            "pull_number": 7,
            "comment_id": 700,
            "body": "nope"
        }),
    )
    .await
    .expect_err("the foreign comment is not on the caller's pull request");
    assert_coded(error, StatusCode::NOT_FOUND, "github_not_found");
    let _ = fake.take_requests();

    // 250 threads on the caller's PR: the 250th is found past the 200-thread list cap.
    fake.with(|state| {
        state.threads = (1..=250)
            .map(|index| {
                json!({
                    "id": format!("PRRT_own_{index}"),
                    "isResolved": false,
                    "isOutdated": false,
                    "path": "src/lib.rs",
                    "line": index,
                    "originalLine": index,
                    "startLine": Value::Null,
                    "comments": {"nodes": [{
                        "databaseId": 1000 + index,
                        "author": {"login": "bob"},
                        "body": format!("thread {index}"),
                        "createdAt": "2026-12-24T00:00:00Z",
                        "path": "src/lib.rs",
                        "line": index,
                        "state": "COMMENTED",
                        "url": format!("https://example.test/thread/{index}")
                    }]}
                })
            })
            .collect();
    });

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({
            "op": "pulls_review_thread_reply",
            "repo": REPO,
            "pull_number": 7,
            "comment_id": 1250,
            "body": "reply on the 250th thread"
        }),
    )
    .await;
    assert_eq!(value["id"], "PRRT_own_250");
    assert_eq!(value["reply"]["body"], "reply on the 250th thread");
    assert_eq!(value["comments"].as_array().map(Vec::len), Some(2));
    let api = api_requests(&requests);
    let listings = api
        .iter()
        .filter(|request| {
            request.path == "/graphql"
                && request
                    .body
                    .as_ref()
                    .and_then(|body| body["query"].as_str())
                    .is_some_and(|query| query.contains("reviewThreads"))
        })
        .count();
    assert_eq!(
        listings, 3,
        "thread lookup paged through all 250 threads: {api:?}"
    );
    assert!(
        api.iter()
            .any(|request| request.path == format!("/repos/{REPO}/pulls/7/comments/1250/replies")),
        "the reply went to the 250th thread's comment"
    );
    assert_eq!(fake.unexpected(), 0);
}

/// @verify=CC-U19-03
/// Scenario: paginated and truncated lists report every item or an explicit truncation flag
#[tokio::test]
async fn pagination_and_truncation_flags_are_honest() {
    let fake = Fake::new();
    fake.with(|state| {
        // 120 annotations on one check run: two pages, every item returned.
        state.annotations.insert(
            42,
            (0..120)
                .map(|index| {
                    json!({
                        "path": "src/lib.rs",
                        "start_line": index + 1,
                        "end_line": index + 1,
                        "annotation_level": "failure",
                        "message": format!("annotation {index}"),
                        "title": "T",
                        "raw_details": "",
                        "blob_href": "https://example.test/blob/src/lib.rs"
                    })
                })
                .collect(),
        );
        // 105 check runs on a sha: the second page is read and the 20-run cap is honest.
        state.check_runs = (0..105)
            .map(|index| json!({"id": 2000 + index, "name": format!("ci-{index}")}))
            .collect();
        // Five tags and five rulesets: all pages read with a smaller per_page.
        state.tags = (0..5)
            .map(|index| json!({"name": format!("v{index}"), "commit": {"sha": SHA40}}))
            .collect();
        state.rulesets = (0..5)
            .map(|index| {
                json!({
                    "id": 100 + index,
                    "name": format!("ruleset {index}"),
                    "target": "branch",
                    "source_type": "Repository",
                    "source": REPO,
                    "enforcement": "active"
                })
            })
            .collect();
        // Five artifacts: all pages read with per_page 2.
        state.artifacts = (0..5)
            .map(|index| {
                json!({
                    "id": 300 + index,
                    "name": format!("artifact-{index}"),
                    "size_in_bytes": 10,
                    "expired": false
                })
            })
            .collect();
    });
    let base = serve(fake.clone()).await;

    // Annotations by check-run id: every page is read, no truncation.
    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "checks_annotations_list", "repo": REPO, "check_run_id": 42}),
    )
    .await;
    assert_eq!(value["annotations"].as_array().map(Vec::len), Some(120));
    assert_eq!(value["truncated"], false);
    let api = api_requests(&requests);
    assert_eq!(api.len(), 2);
    assert_request(
        &api[0],
        "GET",
        "/repos/acme/app/check-runs/42/annotations?per_page=100&page=1",
    );
    assert_request(
        &api[1],
        "GET",
        "/repos/acme/app/check-runs/42/annotations?per_page=100&page=2",
    );

    // Sha mode: every check-run page is read; more than 20 runs reports truncated honestly.
    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "checks_annotations_list", "repo": REPO, "sha": "abc123"}),
    )
    .await;
    assert_eq!(value["check_runs_total"], 105);
    assert_eq!(value["truncated"], true);
    let api = api_requests(&requests);
    assert_eq!(
        api.iter()
            .filter(|request| request.path == "/repos/acme/app/commits/abc123/check-runs")
            .count(),
        2,
        "both check-run pages were read"
    );
    assert_request(
        &api[0],
        "GET",
        "/repos/acme/app/commits/abc123/check-runs?per_page=100&page=1",
    );
    assert_request(
        &api[1],
        "GET",
        "/repos/acme/app/commits/abc123/check-runs?per_page=100&page=2",
    );

    // Artifacts: a smaller per_page reads every page; a total beyond the cap is flagged.
    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "actions_artifacts_list", "repo": REPO, "run_id": 99, "per_page": 2}),
    )
    .await;
    assert_eq!(value["artifacts"].as_array().map(Vec::len), Some(5));
    assert_eq!(value["total_count"], 5);
    assert_eq!(value["truncated"], false);
    let api = api_requests(&requests);
    assert_eq!(api.len(), 3);
    assert_request(
        &api[0],
        "GET",
        "/repos/acme/app/actions/runs/99/artifacts?per_page=2&page=1",
    );
    assert_request(
        &api[1],
        "GET",
        "/repos/acme/app/actions/runs/99/artifacts?per_page=2&page=2",
    );
    assert_request(
        &api[2],
        "GET",
        "/repos/acme/app/actions/runs/99/artifacts?per_page=2&page=3",
    );

    fake.with(|state| {
        state.artifacts = (0..130)
            .map(|index| json!({"id": 400 + index, "name": format!("artifact-{index}")}))
            .collect();
    });
    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "actions_artifacts_list", "repo": REPO, "run_id": 99}),
    )
    .await;
    assert_eq!(value["artifacts"].as_array().map(Vec::len), Some(100));
    assert_eq!(value["total_count"], 130);
    assert_eq!(value["truncated"], true);
    assert_eq!(api_requests(&requests).len(), 1);

    // Tags: every page is read with a smaller per_page; beyond the cap is flagged.
    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "tags_list", "repo": REPO, "per_page": 2}),
    )
    .await;
    assert_eq!(value["tags"].as_array().map(Vec::len), Some(5));
    assert_eq!(value["truncated"], false);
    let api = api_requests(&requests);
    assert_eq!(api.len(), 3);
    assert_request(&api[0], "GET", "/repos/acme/app/tags?per_page=2&page=1");
    assert_request(&api[1], "GET", "/repos/acme/app/tags?per_page=2&page=2");
    assert_request(&api[2], "GET", "/repos/acme/app/tags?per_page=2&page=3");

    fake.with(|state| {
        state.tags = (0..130)
            .map(|index| json!({"name": format!("v{index}"), "commit": {"sha": SHA40}}))
            .collect();
    });
    let (value, _requests) = run_ok(&fake, &base, json!({"op": "tags_list", "repo": REPO})).await;
    assert_eq!(value["tags"].as_array().map(Vec::len), Some(100));
    assert_eq!(value["truncated"], true);

    // Rulesets: every page is read with a smaller per_page; beyond the cap is flagged.
    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({"op": "rulesets_list", "repo": REPO, "per_page": 2}),
    )
    .await;
    assert_eq!(value["rulesets"].as_array().map(Vec::len), Some(5));
    assert_eq!(value["truncated"], false);
    let api = api_requests(&requests);
    assert_eq!(api.len(), 3);
    assert_request(&api[0], "GET", "/repos/acme/app/rulesets?per_page=2&page=1");
    assert_request(&api[1], "GET", "/repos/acme/app/rulesets?per_page=2&page=2");
    assert_request(&api[2], "GET", "/repos/acme/app/rulesets?per_page=2&page=3");

    fake.with(|state| {
        state.rulesets = (0..130)
            .map(|index| json!({"id": 500 + index, "name": format!("ruleset {index}")}))
            .collect();
    });
    let (value, _requests) =
        run_ok(&fake, &base, json!({"op": "rulesets_list", "repo": REPO})).await;
    assert_eq!(value["rulesets"].as_array().map(Vec::len), Some(100));
    assert_eq!(value["truncated"], true);
    assert_eq!(fake.unexpected(), 0);
}

/// @verify=CC-U19-04
/// Scenario: update-branch returns GitHub's outcome and a GraphQL secondary limit is retryable
#[tokio::test]
async fn update_branch_and_rate_limit_honesty() {
    let fake = Fake::new();
    fake.with(|state| state.update_branch_conflict = true);
    let base = serve(fake.clone()).await;

    let (value, requests) = run_ok(
        &fake,
        &base,
        json!({
            "op": "pulls_update_branch",
            "repo": REPO,
            "pull_number": 7,
            "expected_head_sha": SHA40
        }),
    )
    .await;
    assert_eq!(value["updated"], false);
    assert_eq!(value["conflict"], true);
    assert_eq!(value["message"], "Validation Failed");
    assert_eq!(value["merged"], false);
    assert_eq!(value["state"], "open");
    let api = api_requests(&requests);
    assert_eq!(api.len(), 3);
    assert_request(&api[0], "GET", "/repos/acme/app");
    assert_request(&api[1], "PUT", "/repos/acme/app/pulls/7/update-branch");
    assert_body(&api[1], json!({"expected_head_sha": SHA40}));
    assert_request(&api[2], "GET", "/repos/acme/app/pulls/7");

    fake.with(|state| state.update_branch_conflict = false);
    let (value, _requests) = run_ok(
        &fake,
        &base,
        json!({
            "op": "pulls_update_branch",
            "repo": REPO,
            "pull_number": 7,
            "expected_head_sha": SHA40
        }),
    )
    .await;
    assert_eq!(value["updated"], true);
    assert_eq!(value["conflict"], false);
    assert_eq!(value["message"], "Updating pull request branch.");
    assert_eq!(value["head_sha"], SHA_NEW);

    fake.with(|state| state.graphql_rate_limit = true);
    let error = invoke(
        &base,
        json!({"op": "pulls_review_threads_list", "repo": REPO, "pull_number": 7}),
    )
    .await
    .expect_err("a GraphQL 403 secondary rate limit is an error");
    match error {
        AppError::Coded {
            status,
            code,
            retryable,
            ..
        } => {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(code, "github_api_error");
            assert!(retryable, "a secondary rate limit is retryable");
        }
        other => panic!("expected coded rate-limit error, got {other:?}"),
    }
    let _ = fake.take_requests();
    assert_eq!(fake.unexpected(), 0);
}

/// @verify=CC-U12-05
/// Scenario: `repos_list` honours the global wildcard for its own tenant only
#[tokio::test]
async fn repos_list_global_wildcard_is_tenant_scoped_and_keeps_filtering() {
    let db = TestDb::new().await;
    let fake = Fake::new();
    let base = serve(fake.clone()).await;
    let root = tenant_seed::SeedKeyRoot::new("github-gateway-wildcard");
    let key_a = tenant_seed::write_test_key(root.path(), TENANT, "private-key.pem");
    tenant_seed::seed_tenant_app(&db.pool, TENANT, "1", "2", &key_a).await;
    tenant_seed::seed_tenant_allowlists(&db.pool, TENANT, &["*/*"], &["*/*"], Some(&["*/*"]), &[])
        .await;
    let other_tenant = "tenant-b";
    let key_b = tenant_seed::write_test_key(root.path(), other_tenant, "private-key.pem");
    tenant_seed::seed_tenant_app(&db.pool, other_tenant, "3", "4", &key_b).await;
    tenant_seed::seed_tenant_allowlists(
        &db.pool,
        other_tenant,
        &["tenant-b/*"],
        &["tenant-b/*"],
        Some(&["tenant-b/*"]),
        &[],
    )
    .await;
    let state = AppState {
        pool: db.pool.clone(),
        default_tenant: None,
        source_repos: vec!["*/*".to_owned()],
        output_repos: vec!["*/*".to_owned()],
        github_app: Some(Arc::new(app_for(&base))),
        create_orgs: Vec::new(),
        github_admin_repos: vec!["*/*".to_owned()],
        mcp_http: None,
        github_key_root: Some(root.path().to_path_buf()),
        admitted_tenants: coding::tenant::AdmittedTenants::Unrestricted,
    };

    // The `*/*` tenant may list any organisation; the returned repositories still pass
    // `repo_allowed` (under `*/*` that admits every repository the credential can access).
    let (status, value) =
        post_gateway_as(&state, TENANT, json!({"op": "repos_list", "owner": "acme"})).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let listed = value.as_array().expect("array");
    assert_eq!(listed.len(), 2, "{listed:?}");

    // Another tenant's allowlist is unaffected: `tenant-b/*` refuses the acme owner.
    let (status, value) = post_gateway_as(
        &state,
        other_tenant,
        json!({"op": "repos_list", "owner": "acme"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "github_permission_denied");

    // Its own owner listing still filters out repositories outside `tenant-b/*`.
    let (status, value) = post_gateway_as(
        &state,
        other_tenant,
        json!({"op": "repos_list", "owner": "tenant-b"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value.as_array().map(Vec::len), Some(0), "{value}");

    // A write stays governed by the tenant's output allowlist, not by the listing wildcard.
    let (status, value) = post_gateway_as(
        &state,
        other_tenant,
        json!({"op": "issues_create", "repo": "acme/app", "title": "x"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "github_permission_denied");

    let _ = fake.take_requests();
    assert_eq!(fake.unexpected(), 0);
}

#[tokio::test]
async fn commits_create_file_changes_expected_head_sha_matches_and_moves_ref() {
    let fake = Fake::new();
    fake.with(|state| {
        state.git_commits.insert(
            SHA_BASE.to_owned(),
            json!({"sha": SHA_BASE, "tree": {"sha": "tree0"}, "parents": []}),
        );
        state.refs.insert(
            "refs/heads/feature/x".to_owned(),
            json!({
                "ref": "refs/heads/feature/x",
                "object": {"sha": SHA_BASE, "type": "commit"},
            }),
        );
    });
    let base = serve(fake.clone()).await;
    let value = invoke(
        &base,
        json!({
            "op": "commits_create_file_changes",
            "repo": REPO,
            "branch": "feature/x",
            "message": "update a.txt",
            "expected_head_sha": SHA_BASE,
            "changes": [{"path": "a.txt", "content": "hello\n"}]
        }),
    )
    .await
    .expect("matching expected head commits");
    let requests = api_requests(&fake.take_requests());
    assert_eq!(value["expected_head_sha"], SHA_BASE);
    assert_eq!(value["commit"]["sha"], SHA_COMMIT_NEW);
    assert_eq!(value["ref"]["object"]["sha"], SHA_COMMIT_NEW);
    assert_eq!(requests.len(), 7);
    assert_request(
        &requests[1],
        "GET",
        &format!("/repos/{REPO}/git/ref/heads/feature/x"),
    );
    assert_request(&requests[5], "POST", &format!("/repos/{REPO}/git/commits"));
    assert_body(
        &requests[5],
        json!({"message": "update a.txt", "tree": "tree1", "parents": [SHA_BASE]}),
    );
    assert_request(
        &requests[6],
        "PATCH",
        &format!("/repos/{REPO}/git/refs/heads/feature/x"),
    );
    assert_body(&requests[6], json!({"sha": SHA_COMMIT_NEW, "force": false}));
    fake.with(|state| {
        assert_eq!(state.git_ref_updates.len(), 1);
        assert_eq!(
            state
                .refs
                .get("refs/heads/feature/x")
                .and_then(|object| object.pointer("/object/sha"))
                .and_then(Value::as_str),
            Some(SHA_COMMIT_NEW)
        );
    });
    assert_eq!(fake.unexpected(), 0);
}

#[tokio::test]
async fn commits_create_file_changes_ref_update_race_is_a_409_and_keeps_the_other_push() {
    let fake = Fake::new();
    fake.with(|state| {
        state.git_commits.insert(
            SHA_BASE.to_owned(),
            json!({"sha": SHA_BASE, "tree": {"sha": "tree0"}, "parents": []}),
        );
        state.git_commits.insert(
            SHA_RACE.to_owned(),
            json!({"sha": SHA_RACE, "tree": {"sha": "tree0"}, "parents": [SHA_BASE]}),
        );
        state.refs.insert(
            "refs/heads/feature/x".to_owned(),
            json!({
                "ref": "refs/heads/feature/x",
                "object": {"sha": SHA_BASE, "type": "commit"},
            }),
        );
        state.race_push = Some(("refs/heads/feature/x".to_owned(), SHA_RACE.to_owned()));
    });
    let base = serve(fake.clone()).await;
    let error = invoke(
        &base,
        json!({
            "op": "commits_create_file_changes",
            "repo": REPO,
            "branch": "feature/x",
            "message": "update a.txt",
            "expected_head_sha": SHA_BASE,
            "changes": [{"path": "a.txt", "content": "ours"}]
        }),
    )
    .await
    .expect_err("a ref that moved before the update is refused");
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
            assert_eq!(details["expected_head_sha"], SHA_BASE);
            assert_eq!(details["head_sha"], SHA_RACE);
        }
        other => panic!("expected coded error, got {other:?}"),
    }
    let requests = api_requests(&fake.take_requests());
    let patch = requests
        .iter()
        .find(|request| request.method == "PATCH")
        .expect("ref update attempt");
    assert_eq!(
        patch.body.as_ref().and_then(|body| body.get("sha")),
        Some(&json!(SHA_COMMIT_NEW))
    );
    assert_eq!(
        patch.body.as_ref().and_then(|body| body.get("force")),
        Some(&json!(false))
    );
    let last = requests.last().expect("last request");
    assert_request(
        last,
        "GET",
        &format!("/repos/{REPO}/git/ref/heads/feature/x"),
    );
    fake.with(|state| {
        assert!(state.race_push.is_none(), "the racing push was applied");
        assert_eq!(state.git_ref_updates.len(), 0, "our ref move was refused");
        let head = state
            .refs
            .get("refs/heads/feature/x")
            .and_then(|object| object.pointer("/object/sha"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        assert_eq!(head.as_deref(), Some(SHA_RACE), "other push intact");
        let parents = state
            .git_commits
            .get(SHA_COMMIT_NEW)
            .and_then(|commit| commit.get("parents"))
            .cloned();
        assert_eq!(
            parents,
            Some(json!([SHA_BASE])),
            "commit built on the expected head, not the racing push"
        );
        assert_eq!(state.git_blobs.len(), 1);
        assert_eq!(state.git_trees.len(), 1);
    });
    assert_eq!(fake.unexpected(), 0);
}
