//! `ci_wait` worker job against a stub GitHub API, with no database and no network.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::{Value, json};

use coding::ci_wait::{CiWaitPacing, execute_with_allowlist, execute_with_allowlist_and_pacing};
use coding::domain::JobKind;
use coding::github_app::GitHubApp;
use coding::store::{JobClaim, LeaseOwner};

const REPO: &str = "read/repo";

#[derive(Clone)]
struct Stub {
    scenario: &'static str,
    requests: Arc<Mutex<Vec<String>>>,
}

async fn serve(scenario: &'static str) -> (String, Arc<Mutex<Vec<String>>>) {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let stub = Stub {
        scenario,
        requests: Arc::clone(&requests),
    };
    let app = Router::new().fallback(api).with_state(stub);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{address}"), requests)
}

async fn api(State(stub): State<Stub>, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    stub.requests.lock().expect("stub").push(path.clone());
    if path.starts_with("/app/installations/") {
        return Json(json!({"token": "ghs_ci_wait"})).into_response();
    }
    if path == "/repos/read/repo/pulls/7" {
        return Json(json!({
            "number": 7, "state": "open", "draft": false, "merged": false, "mergeable": true,
            "title": "CI", "head": {"ref": "feature", "sha": "0123456789abcdef0123456789abcdef01234567"},
            "base": {"ref": "main", "sha": "1111111111111111111111111111111111111111"}
        }))
        .into_response();
    }
    if path.contains("/check-runs") {
        let (runs, total) = match stub.scenario {
            "success" => (
                json!([
                    {"id": 1, "name": "unit", "status": "completed", "conclusion": "success",
                     "html_url": "https://example.test/1"},
                    {"id": 2, "name": "lint", "status": "completed", "conclusion": "neutral",
                     "html_url": "https://example.test/2"}
                ]),
                2,
            ),
            "failure" => (
                json!([
                    {"id": 3, "name": "unit", "status": "completed", "conclusion": "failure",
                     "html_url": "https://example.test/3"}
                ]),
                1,
            ),
            "cancelled" => (
                json!([
                    {"id": 4, "name": "unit", "status": "completed", "conclusion": "cancelled",
                     "html_url": "https://example.test/4"}
                ]),
                1,
            ),
            _ => (json!([]), 0),
        };
        return Json(json!({"total_count": total, "check_runs": runs})).into_response();
    }
    if path.contains("/status") {
        let state = match stub.scenario {
            "success" => "success",
            "failure" => "failure",
            _ => "pending",
        };
        let statuses = match stub.scenario {
            "empty" => json!([]),
            _ => json!([{"context": "legacy", "state": state}]),
        };
        return Json(json!({"state": state, "statuses": statuses})).into_response();
    }
    if path.contains("/actions/runs") {
        let runs = match stub.scenario {
            "success" => json!([{
                "id": 10, "name": "CI", "workflow_id": 1, "run_number": 2, "event": "pull_request",
                "status": "completed", "conclusion": "success",
                "head_sha": "0123456789abcdef0123456789abcdef01234567",
                "html_url": "https://example.test/run/10"
            }]),
            "failure" => json!([{
                "id": 11, "name": "CI", "status": "completed", "conclusion": "failure",
                "head_sha": "0123456789abcdef0123456789abcdef01234567"
            }]),
            _ => json!([]),
        };
        return Json(json!({"total_count": runs.as_array().map_or(0, Vec::len), "runs": runs}))
            .into_response();
    }
    (StatusCode::NOT_FOUND, Json(json!({"message": "not found"}))).into_response()
}

fn claim(spec: Value, timeout_seconds: i64) -> JobClaim {
    JobClaim {
        id: "00000000-0000-0000-0000-000000000099".to_owned(),
        tenant_id: "ci-wait-test".to_owned(),
        kind: JobKind::CiWait,
        workspace_id: None,
        input: Value::Object([("ci_wait".to_owned(), spec)].into_iter().collect()),
        timeout_seconds,
        attempts: 1,
        shutdowns: 0,
        tier: coding::job_tier::JobTier::Heavy,
        escalated: false,
        lease_owner: LeaseOwner::new("test-worker/ci_wait"),
    }
}

fn app_for(api: &str) -> GitHubApp {
    GitHubApp::with_signer("1", "2", api, |_| Ok(vec![1u8; 256]))
}

async fn run(
    scenario: &'static str,
    spec: Value,
    timeout_seconds: i64,
) -> (Result<Value, coding::domain::JobError>, Vec<String>) {
    let (api, requests) = serve(scenario).await;
    let app = app_for(&api);
    let result =
        execute_with_allowlist(Some(&app), claim(spec, timeout_seconds), &[REPO.to_owned()]).await;
    let paths = requests.lock().expect("requests").clone();
    (result, paths)
}

#[tokio::test]
async fn pull_request_success_reports_checks_and_actions() {
    let (result, paths) = run(
        "success",
        json!({"repo": REPO, "pr": 7, "timeout_seconds": 30}),
        30,
    )
    .await;
    let value = result.expect("ci_wait result");
    assert_eq!(value["status"], "succeeded");
    assert_eq!(value["state"], "success");
    assert_eq!(value["terminal"], true);
    assert_eq!(
        value["head_sha"],
        "0123456789abcdef0123456789abcdef01234567"
    );
    let names = value["check_names"].as_array().expect("check names");
    assert!(names.iter().any(|name| name == "unit"));
    assert!(names.iter().any(|name| name == "lint"));
    let conclusions = value["check_conclusions"].as_array().expect("conclusions");
    assert!(
        conclusions
            .iter()
            .any(|entry| entry["conclusion"] == "success")
    );
    assert!(paths.iter().any(|path| path == "/repos/read/repo/pulls/7"));
    assert!(
        paths
            .iter()
            .any(|path| path
                .contains("/commits/0123456789abcdef0123456789abcdef01234567/check-runs"))
    );
    assert!(paths.iter().any(|path| path.contains("/actions/runs")));
}

#[tokio::test]
async fn failing_ci_is_a_failed_terminal_result_not_a_job_error() {
    let (result, _) = run(
        "failure",
        json!({"repo": REPO, "pr": 7, "timeout_seconds": 30}),
        30,
    )
    .await;
    let value = result.expect("ci_wait result");
    assert_eq!(value["status"], "failed");
    assert_eq!(value["state"], "failure");
    assert_eq!(value["terminal"], true);
    assert_eq!(value["checks"]["verdict"], "failed");
}

#[tokio::test]
async fn cancelled_ci_has_its_own_terminal_state() {
    let (result, _) = run(
        "cancelled",
        json!({"repo": REPO, "pr": 7, "timeout_seconds": 30}),
        30,
    )
    .await;
    let value = result.expect("ci_wait result");
    assert_eq!(value["status"], "failed");
    assert_eq!(value["state"], "cancelled");
    assert_eq!(value["terminal"], true);
}

#[tokio::test]
async fn a_commit_target_reads_checks_without_a_pull_request_lookup() {
    let (result, paths) = run(
        "success",
        json!({"repo": REPO, "commit": "0123456789abcdef0123456789abcdef01234567"}),
        30,
    )
    .await;
    let value = result.expect("ci_wait result");
    assert_eq!(value["state"], "success");
    assert!(
        !paths.iter().any(|path| path.contains("/pulls/")),
        "commit target must not read a PR"
    );
}

#[tokio::test]
async fn missing_checks_time_out_and_never_report_success() {
    let (api, _) = serve("empty").await;
    let app = app_for(&api);
    let pacing = CiWaitPacing {
        initial: Duration::from_millis(10),
        max: Duration::from_millis(20),
    };
    let result = execute_with_allowlist_and_pacing(
        Some(&app),
        claim(json!({"repo": REPO, "pr": 7, "timeout_seconds": 1}), 30),
        &[REPO.to_owned()],
        pacing,
    )
    .await
    .expect("timeout is a result, not an error");
    assert_eq!(result["status"], "timeout");
    assert_eq!(result["state"], "timed_out");
    assert_eq!(result["timed_out"], true);
    assert_eq!(result["check_names"], json!([]));
    assert_eq!(result["checks_present"], 0);
    assert_eq!(result["missing_checks_are_not_success"], true);
    assert!(result["polls"].as_u64().unwrap_or(0) >= 1);
}

#[tokio::test]
async fn allowlist_and_invalid_spec_are_refused_before_any_github_call() {
    let (api, requests) = serve("success").await;
    let app = app_for(&api);
    let result = execute_with_allowlist(
        Some(&app),
        claim(json!({"repo": "other/repo", "pr": 7}), 30),
        &[REPO.to_owned()],
    )
    .await
    .expect_err("off-allowlist repo");
    assert_eq!(result.code, "source_repo_not_allowed");
    assert!(
        requests.lock().expect("requests").is_empty(),
        "no GitHub call may be made for a refused repository"
    );

    let bad = execute_with_allowlist(
        Some(&app),
        claim(json!({"repo": REPO, "pr": 7, "commit": "abc"}), 30),
        &[REPO.to_owned()],
    )
    .await
    .expect_err("both targets are invalid");
    assert_eq!(bad.code, "invalid_job_spec");

    let bad_commit = execute_with_allowlist(
        Some(&app),
        claim(json!({"repo": REPO, "commit": "not-hex"}), 30),
        &[REPO.to_owned()],
    )
    .await
    .expect_err("non-hex commit is invalid");
    assert_eq!(bad_commit.code, "invalid_job_spec");
}

#[tokio::test]
async fn missing_app_and_source_are_refused() {
    let no_app = execute_with_allowlist(
        None,
        claim(json!({"repo": REPO, "pr": 7}), 30),
        &[REPO.to_owned()],
    )
    .await
    .expect_err("app missing");
    assert_eq!(no_app.code, "github_app_error");

    // A source on ci_wait is rejected by the domain input contract.
    let (api, _) = serve("success").await;
    let app = app_for(&api);
    let mut bad_claim = claim(json!({"repo": REPO, "pr": 7}), 30);
    bad_claim.input["source"] = json!({"kind": "inline", "files": []});
    let rejected = execute_with_allowlist(Some(&app), bad_claim, &[REPO.to_owned()])
        .await
        .expect_err("ci_wait takes no source");
    assert_eq!(rejected.code, "invalid_job_spec");
}
