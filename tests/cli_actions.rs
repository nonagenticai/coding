//! Catalog-driven CLI integration tests against a local fake HTTP server: `coding actions
//! list`, `coding actions show`, `coding action` invocation (including a job-target action
//! polled to completion with `--wait`), destructive confirmation and build-error propagation.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use tokio::io::AsyncWriteExt as _;

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::{Value, json};

// ─────────────────────────────────────────────────────────────────────────────
// Mock coding API
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Default)]
struct Mock {
    inner: Arc<Mutex<Inner>>,
}

#[derive(Default)]
struct Inner {
    requests: Vec<Recorded>,
    job_polls: usize,
}

#[derive(Clone)]
struct Recorded {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Value,
}

impl Mock {
    fn requests(&self, method: &str, path: &str) -> Vec<Recorded> {
        self.inner
            .lock()
            .expect("mock lock")
            .requests
            .iter()
            .filter(|request| request.method == method && request.path == path)
            .cloned()
            .collect()
    }
}

fn catalog() -> Value {
    json!({
        "version": "1",
        "actions": [
            {
                "id": "job.test",
                "group": "execution",
                "title": "Run tests",
                "description": "Run the repository's test suite and return normalized results.",
                "target": "job",
                "binding": {"surface": "job", "operation": "test"},
                "requires_repo": false,
                "requires_source": true,
                "destructive": false,
                "endpoint": {"method": "POST", "path": "/api/jobs"},
                "fields": [
                    {
                        "name": "source",
                        "title": "Source",
                        "description": "Where the code comes from.",
                        "kind": "source",
                        "required": true
                    },
                    {
                        "name": "profile",
                        "title": "Profile",
                        "description": "Toolchain family; omitted detects from the source tree.",
                        "kind": "enum",
                        "enum_values": ["rust", "python"],
                        "required": false,
                        "default": "rust"
                    },
                    {
                        "name": "skip_doc_tests",
                        "title": "Skip doc tests",
                        "description": "Rust check/test only: omit the doctest step.",
                        "kind": "boolean",
                        "required": false
                    },
                    {
                        "name": "timeout_seconds",
                        "title": "Timeout",
                        "description": "Job timeout in seconds.",
                        "kind": "integer",
                        "required": false,
                        "default": 900,
                        "limits": {"min": 1, "max": 86400}
                    }
                ]
            },
            {
                "id": "workspace.delete",
                "group": "workspace",
                "title": "Delete workspace",
                "description": "Delete a durable workspace.",
                "target": "workspace",
                "binding": {"surface": "workspace", "operation": "delete"},
                "requires_repo": false,
                "requires_source": false,
                "destructive": true,
                "endpoint": {"method": "POST", "path": "/api/workspaces/delete"},
                "fields": [
                    {
                        "name": "id",
                        "title": "Workspace",
                        "description": "Workspace id.",
                        "kind": "string",
                        "required": true
                    }
                ]
            },
            {
                "id": "workspace.status",
                "group": "workspace",
                "title": "Workspace status",
                "description": "Read a durable workspace's status.",
                "target": "workspace",
                "binding": {"surface": "workspace", "operation": "status"},
                "requires_repo": false,
                "requires_source": false,
                "destructive": false,
                "endpoint": {"method": "POST", "path": "/api/workspaces/status"},
                "fields": [
                    {
                        "name": "id",
                        "title": "Workspace",
                        "description": "Workspace id.",
                        "kind": "string",
                        "required": true
                    }
                ]
            }
        ]
    })
}

fn build_response(body: &Value) -> (StatusCode, Value) {
    let action_id = body["action_id"].as_str().unwrap_or("");
    let fields = body["fields"].as_object().cloned().unwrap_or_default();
    match action_id {
        "job.test" => {
            let Some(source) = fields.get("source").cloned() else {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({"error": {
                        "code": "invalid_action_fields",
                        "message": "source: is required",
                        "details": null,
                        "retryable": false
                    }}),
                );
            };
            let mut input = json!({"source": source});
            if let Some(skip) = fields.get("skip_doc_tests") {
                input["options"] = json!({"skip_doc_tests": skip});
            }
            if let Some(profile) = fields.get("profile") {
                input["profile"] = profile.clone();
            }
            let timeout = fields
                .get("timeout_seconds")
                .cloned()
                .unwrap_or_else(|| json!(900));
            (
                StatusCode::OK,
                json!({
                    "method": "POST",
                    "path": "/api/jobs",
                    "body": {"kind": "test", "input": input, "timeout_seconds": timeout}
                }),
            )
        }
        "workspace.delete" => (
            StatusCode::OK,
            json!({
                "method": "POST",
                "path": "/api/workspaces/delete",
                "body": {"id": fields.get("id").cloned().unwrap_or(Value::Null)}
            }),
        ),
        "workspace.status" => (
            StatusCode::OK,
            json!({
                "method": "POST",
                "path": "/api/workspaces/status",
                "body": {"id": fields.get("id").cloned().unwrap_or(Value::Null)}
            }),
        ),
        _ => (
            StatusCode::BAD_REQUEST,
            json!({"error": {
                "code": "invalid_action",
                "message": format!("unknown action id {action_id:?}"),
                "details": null,
                "retryable": false
            }}),
        ),
    }
}

async fn handle(State(mock): State<Mock>, request: Request) -> Response {
    let method = request.method().as_str().to_owned();
    let path = request.uri().path().to_owned();
    let headers = request
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_owned(), value.to_owned()))
        })
        .collect();
    let bytes = axum::body::to_bytes(request.into_body(), 1024 * 1024)
        .await
        .unwrap_or_default();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);

    let (status, value) = {
        let mut inner = mock.inner.lock().expect("mock lock");
        inner.requests.push(Recorded {
            method: method.clone(),
            path: path.clone(),
            headers,
            body: body.clone(),
        });
        if method == "GET" && path == "/api/actions" {
            (StatusCode::OK, catalog())
        } else if method == "POST" && path == "/api/actions/build" {
            build_response(&body)
        } else if method == "POST" && path == "/api/jobs" {
            (
                StatusCode::ACCEPTED,
                json!({"id": "job-1", "kind": "test", "status": "queued", "timings": {}}),
            )
        } else if method == "GET" && path == "/api/jobs/job-1" {
            inner.job_polls += 1;
            if inner.job_polls == 1 {
                (
                    StatusCode::OK,
                    json!({"id": "job-1", "kind": "test", "status": "running", "timings": {}}),
                )
            } else {
                (
                    StatusCode::OK,
                    json!({
                        "id": "job-1",
                        "kind": "test",
                        "status": "succeeded",
                        "result": {
                            "status": "succeeded",
                            "checks": [{
                                "name": "cargo test",
                                "status": "passed",
                                "exit_code": 0,
                                "duration_ms": 10
                            }],
                            "summary": "all checks passed"
                        },
                        "timings": {}
                    }),
                )
            }
        } else if method == "POST" && path == "/api/workspaces/delete" {
            (StatusCode::OK, json!({"id": body["id"], "deleted": true}))
        } else if method == "POST" && path == "/api/workspaces/status" {
            (StatusCode::OK, json!({"id": body["id"], "state": "ready"}))
        } else {
            (
                StatusCode::NOT_FOUND,
                json!({"error": {
                    "code": "not_found",
                    "message": format!("no mock route for {method} {path}"),
                    "retryable": false
                }}),
            )
        }
    };
    (status, Json(value)).into_response()
}

async fn spawn_mock() -> (Mock, String) {
    let mock = Mock::default();
    let app = Router::new().fallback(handle).with_state(mock.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock");
    let address = listener.local_addr().expect("mock address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (mock, format!("http://{address}"))
}

// ─────────────────────────────────────────────────────────────────────────────
// CLI helpers
// ─────────────────────────────────────────────────────────────────────────────

struct Outcome {
    code: i32,
    stdout: String,
    stderr: String,
}

async fn run_cli(args: &[&str]) -> Outcome {
    run_cli_env(args, &[]).await
}

async fn run_cli_env(args: &[&str], envs: &[(&str, &str)]) -> Outcome {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_coding"));
    command
        .args(args)
        .env_remove("CODING_URL")
        .env_remove("CODING_TOKEN")
        .env_remove("CODING_GATE_TOKEN")
        .env_remove("CODING_TENANT")
        .current_dir(std::env::temp_dir());
    for (name, value) in envs {
        command.env(name, value);
    }
    let output = command.output().await.expect("run coding CLI");
    Outcome {
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn temp_input(label: &str, contents: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "coding-cli-actions-{}-{label}.json",
        std::process::id()
    ));
    std::fs::write(&path, contents).expect("write input file");
    path
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn actions_list_renders_table_and_filtered_json_with_auth() {
    let (mock, url) = spawn_mock().await;
    let out = run_cli(&[
        "actions",
        "list",
        "--url",
        url.as_str(),
        "--tenant",
        "t1",
        "--token",
        "tok",
    ])
    .await;
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    assert!(out.stdout.contains("ID"), "{}", out.stdout);
    assert!(out.stdout.contains("job.test"), "{}", out.stdout);
    assert!(out.stdout.contains("workspace.delete"), "{}", out.stdout);
    assert!(out.stdout.contains("yes"), "{}", out.stdout);
    let gets = mock.requests("GET", "/api/actions");
    assert_eq!(gets.len(), 1);
    assert_eq!(
        gets[0].headers.get("authorization").map(String::as_str),
        Some("Bearer tok")
    );
    assert_eq!(
        gets[0].headers.get("x-tenant-id").map(String::as_str),
        Some("t1")
    );

    let out = run_cli(&[
        "actions",
        "list",
        "--group",
        "execution",
        "--target",
        "job",
        "--json",
        "--url",
        url.as_str(),
        "--tenant",
        "t1",
        "--token",
        "tok",
    ])
    .await;
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let doc: Value = serde_json::from_str(out.stdout.trim()).expect("pure JSON stdout");
    assert_eq!(doc["version"], "1");
    let actions = doc["actions"].as_array().expect("actions array");
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0]["id"], "job.test");

    let out = run_cli(&[
        "actions",
        "list",
        "--group",
        "nope",
        "--url",
        url.as_str(),
        "--token",
        "tok",
    ])
    .await;
    assert_eq!(out.code, 2);
    assert!(out.stderr.contains("unknown group"), "{}", out.stderr);
}

#[tokio::test]
async fn actions_show_and_action_help_print_the_catalog_entry() {
    let (mock, url) = spawn_mock().await;
    let out = run_cli(&[
        "actions",
        "show",
        "job.test",
        "--url",
        url.as_str(),
        "--token",
        "tok",
    ])
    .await;
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    for needle in [
        "Run tests",
        "Run the repository's test suite and return normalized results.",
        "source (source, required)",
        "profile (enum, optional)",
        "values: rust, python",
        "timeout_seconds (integer, optional)",
    ] {
        assert!(
            out.stdout.contains(needle),
            "missing {needle:?} in {}",
            out.stdout
        );
    }

    let out = run_cli(&[
        "action",
        "job.test",
        "--help",
        "--url",
        url.as_str(),
        "--token",
        "tok",
    ])
    .await;
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    assert!(
        out.stdout.contains("source (source, required)"),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout.contains("Where the code comes from."),
        "{}",
        out.stdout
    );
    assert!(mock.requests("POST", "/api/actions/build").is_empty());

    let out = run_cli(&[
        "actions",
        "show",
        "nope",
        "--url",
        url.as_str(),
        "--token",
        "tok",
    ])
    .await;
    assert_eq!(out.code, 2);
    assert!(out.stderr.contains("unknown action id"), "{}", out.stderr);
}

#[tokio::test]
async fn action_invokes_and_waits_for_a_job_target_to_terminal() {
    let (mock, url) = spawn_mock().await;
    let input = temp_input("job", r#"{"source":{"kind":"workspace","id":"ws-1"}}"#);
    let out = run_cli(&[
        "action",
        "job.test",
        "--input",
        input.to_str().expect("utf8 path"),
        "--skip-doc-tests",
        "--timeout_seconds",
        "60",
        "--wait",
        "--json",
        "--url",
        url.as_str(),
        "--tenant",
        "t1",
        "--token",
        "tok",
    ])
    .await;
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let job: Value = serde_json::from_str(out.stdout.trim()).expect("pure JSON stdout");
    assert_eq!(job["id"], "job-1");
    assert_eq!(job["status"], "succeeded");
    assert_eq!(job["result"]["checks"][0]["name"], "cargo test");

    let builds = mock.requests("POST", "/api/actions/build");
    assert_eq!(builds.len(), 1);
    assert_eq!(builds[0].body["action_id"], "job.test");
    assert_eq!(builds[0].body["fields"]["source"]["id"], "ws-1");
    assert_eq!(builds[0].body["fields"]["skip_doc_tests"], json!(true));
    assert_eq!(builds[0].body["fields"]["timeout_seconds"], json!(60));

    let jobs = mock.requests("POST", "/api/jobs");
    assert_eq!(jobs.len(), 1);
    assert_eq!(
        jobs[0].headers.get("authorization").map(String::as_str),
        Some("Bearer tok")
    );
    assert_eq!(
        jobs[0].headers.get("x-tenant-id").map(String::as_str),
        Some("t1")
    );
    assert_eq!(jobs[0].body["kind"], "test");
    assert_eq!(jobs[0].body["timeout_seconds"], json!(60));
    assert_eq!(
        jobs[0].body["input"]["options"]["skip_doc_tests"],
        json!(true)
    );
    assert_eq!(mock.requests("GET", "/api/jobs/job-1").len(), 2);
    let _ = std::fs::remove_file(&input);
}

#[tokio::test]
async fn destructive_action_refuses_without_confirm_and_runs_with_it() {
    let (mock, url) = spawn_mock().await;
    let out = run_cli(&[
        "action",
        "workspace.delete",
        "--id",
        "ws-1",
        "--url",
        url.as_str(),
        "--token",
        "tok",
    ])
    .await;
    assert_eq!(out.code, 2, "stderr: {}", out.stderr);
    assert!(out.stderr.contains("--confirm"), "{}", out.stderr);
    assert!(mock.requests("POST", "/api/actions/build").is_empty());
    assert!(mock.requests("POST", "/api/workspaces/delete").is_empty());

    let out = run_cli(&[
        "action",
        "workspace.delete",
        "--id",
        "ws-1",
        "--confirm",
        "--url",
        url.as_str(),
        "--token",
        "tok",
    ])
    .await;
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    assert!(out.stdout.contains("deleted: true"), "{}", out.stdout);
    let deletes = mock.requests("POST", "/api/workspaces/delete");
    assert_eq!(deletes.len(), 1);
    assert_eq!(deletes[0].body["id"], "ws-1");

    let out = run_cli(&[
        "action",
        "workspace.status",
        "--id",
        "ws-1",
        "--json",
        "--url",
        url.as_str(),
        "--token",
        "tok",
    ])
    .await;
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let status: Value = serde_json::from_str(out.stdout.trim()).expect("JSON output");
    assert_eq!(status["state"], "ready");
}

#[tokio::test]
async fn env_tokens_authenticate_list_and_action() {
    let (mock, url) = spawn_mock().await;
    let out = run_cli_env(
        &["actions", "list", "--url", url.as_str(), "--tenant", "t1"],
        &[("CODING_GATE_TOKEN", "gate-tok")],
    )
    .await;
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let gets = mock.requests("GET", "/api/actions");
    assert_eq!(
        gets.last()
            .and_then(|request| request.headers.get("authorization").map(String::as_str)),
        Some("Bearer gate-tok")
    );

    let out = run_cli_env(
        &[
            "action",
            "workspace.status",
            "--id",
            "ws-1",
            "--url",
            url.as_str(),
            "--tenant",
            "t1",
        ],
        &[("CODING_GATE_TOKEN", "gate-tok")],
    )
    .await;
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let statuses = mock.requests("POST", "/api/workspaces/status");
    assert_eq!(statuses.len(), 1);
    assert_eq!(
        statuses[0].headers.get("authorization").map(String::as_str),
        Some("Bearer gate-tok")
    );

    let out = run_cli_env(
        &[
            "action",
            "workspace.status",
            "--id",
            "ws-1",
            "--url",
            url.as_str(),
            "--tenant",
            "t1",
        ],
        &[("CODING_TOKEN", "token-env")],
    )
    .await;
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    let statuses = mock.requests("POST", "/api/workspaces/status");
    assert_eq!(
        statuses[1].headers.get("authorization").map(String::as_str),
        Some("Bearer token-env")
    );
}

#[tokio::test]
async fn build_errors_and_client_usage_errors_exit_with_usage_code() {
    let (mock, url) = spawn_mock().await;
    let out = run_cli(&[
        "action",
        "job.test",
        "--url",
        url.as_str(),
        "--token",
        "tok",
    ])
    .await;
    assert_eq!(out.code, 2, "stderr: {}", out.stderr);
    assert!(out.stderr.contains("build job.test"), "{}", out.stderr);
    assert!(out.stderr.contains("source: is required"), "{}", out.stderr);
    assert!(mock.requests("POST", "/api/jobs").is_empty());

    let out = run_cli(&[
        "action",
        "job.test",
        "--source",
        "{}",
        "--url",
        url.as_str(),
        "--token",
        "tok",
    ])
    .await;
    assert_eq!(out.code, 2);
    assert!(out.stderr.contains("--input"), "{}", out.stderr);
    assert_eq!(mock.requests("POST", "/api/actions/build").len(), 1);

    let out = run_cli(&[
        "action",
        "workspace.status",
        "--id",
        "ws-1",
        "--wait",
        "--url",
        url.as_str(),
        "--token",
        "tok",
    ])
    .await;
    assert_eq!(out.code, 2);
    assert!(out.stderr.contains("--wait only applies"), "{}", out.stderr);
}

#[tokio::test]
async fn input_dash_reads_the_field_object_from_stdin() {
    let (mock, url) = spawn_mock().await;
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_coding"))
        .args([
            "action",
            "workspace.status",
            "--input",
            "-",
            "--json",
            "--url",
            url.as_str(),
            "--token",
            "tok",
        ])
        .env_remove("CODING_URL")
        .env_remove("CODING_TOKEN")
        .env_remove("CODING_GATE_TOKEN")
        .env_remove("CODING_TENANT")
        .current_dir(std::env::temp_dir())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn coding CLI");
    child
        .stdin
        .take()
        .expect("stdin pipe")
        .write_all(br#"{"id":"ws-from-stdin"}"#)
        .await
        .expect("write stdin");
    let output = child.wait_with_output().await.expect("wait for CLI");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let status: Value =
        serde_json::from_slice(&output.stdout).expect("JSON stdout from stdin invocation");
    assert_eq!(status["id"], "ws-from-stdin");
    let builds = mock.requests("POST", "/api/actions/build");
    assert_eq!(builds.len(), 1);
    assert_eq!(builds[0].body["fields"]["id"], "ws-from-stdin");
}
