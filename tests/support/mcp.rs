//! Shared stdio MCP client harness and mock coding HTTP server for the MCP adapter tests.
//!
//! Each MCP test crate includes this module with
//! `#[path = "support/mcp.rs"] mod mcp;` so the harness and mock are compiled into both
//! `tests/mcp_adapter.rs` and `tests/mcp_tasks.rs` without duplicating them.
#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

pub(crate) const WS: &str = "11111111-1111-4111-8111-111111111111";
pub(crate) const TASK_EXTENSION: &str = "io.modelcontextprotocol/tasks";
pub(crate) const TASK_PROTOCOL_VERSION: &str = "2026-07-28";

// ─────────────────────────────────────────────────────────────────────────────
// Mock coding HTTP server
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
struct Reply {
    status: u16,
    body: Value,
}

#[derive(Clone, Debug)]
pub(crate) struct Recorded {
    pub(crate) path: String,
    pub(crate) headers: BTreeMap<String, String>,
    pub(crate) body: Value,
    pub(crate) raw: Vec<u8>,
}

#[derive(Default)]
struct MockInner {
    replies: HashMap<String, VecDeque<Reply>>,
    last: HashMap<String, Reply>,
    requests: Vec<Recorded>,
}

#[derive(Clone)]
pub(crate) struct Mock {
    inner: Arc<Mutex<MockInner>>,
}

impl Mock {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(MockInner::default())),
        }
    }

    pub(crate) fn push(&self, path: &str, status: u16, body: Value) {
        self.inner
            .lock()
            .expect("mock lock")
            .replies
            .entry(path.to_owned())
            .or_default()
            .push_back(Reply { status, body });
    }

    #[must_use]
    pub(crate) fn requests(&self, path: &str) -> Vec<Recorded> {
        self.inner
            .lock()
            .expect("mock lock")
            .requests
            .iter()
            .filter(|request| request.path == path)
            .cloned()
            .collect()
    }

    #[must_use]
    pub(crate) fn all_requests(&self) -> Vec<Recorded> {
        self.inner.lock().expect("mock lock").requests.clone()
    }
}

async fn mock_handler(State(mock): State<Mock>, request: Request) -> Response {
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
        .collect::<BTreeMap<_, _>>();
    let bytes = axum::body::to_bytes(request.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap_or_default();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let raw = bytes.to_vec();
    let reply = {
        let mut inner = mock.inner.lock().expect("mock lock");
        inner.requests.push(Recorded {
            path: path.clone(),
            headers,
            body,
            raw,
        });
        let reply = inner
            .replies
            .get_mut(&path)
            .and_then(VecDeque::pop_front)
            .or_else(|| inner.last.get(&path).cloned())
            .unwrap_or_else(|| Reply {
                status: 404,
                body: json!({"error": {"code": "not_found", "message": "no mock reply", "retryable": false}}),
            });
        inner.last.insert(path, reply.clone());
        reply
    };
    let status = StatusCode::from_u16(reply.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, axum::Json(reply.body)).into_response()
}

pub(crate) async fn spawn_mock() -> (Mock, String) {
    let mock = Mock::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock");
    let address = listener.local_addr().expect("mock address");
    let app = Router::new()
        .fallback(mock_handler)
        .with_state(mock.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (mock, format!("http://{address}"))
}

static JOURNAL_SEQ: AtomicU64 = AtomicU64::new(0);

#[must_use]
pub(crate) fn temp_journal(label: &str) -> PathBuf {
    let seq = JOURNAL_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "coding-mcp-test-{}-{seq}-{label}.ndjson",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    path
}

// ─────────────────────────────────────────────────────────────────────────────
// MCP stdio client harness
// ─────────────────────────────────────────────────────────────────────────────

pub(crate) struct Harness {
    _child: Child,
    stdin: Option<ChildStdin>,
    reader: Lines<BufReader<ChildStdout>>,
    next_id: u64,
    buffered: BTreeMap<String, Value>,
}

impl Harness {
    #[must_use]
    pub(crate) fn spawn(url: &str, journal: &Path, token: Option<&str>) -> Self {
        Self::spawn_in(url, journal, token, None)
    }

    #[must_use]
    pub(crate) fn spawn_in(
        url: &str,
        journal: &Path,
        token: Option<&str>,
        cwd: Option<&Path>,
    ) -> Self {
        Self::spawn_with_env(url, journal, token, cwd, &[])
    }

    #[must_use]
    pub(crate) fn spawn_with_env(
        url: &str,
        journal: &Path,
        token: Option<&str>,
        cwd: Option<&Path>,
        envs: &[(&str, &str)],
    ) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_coding-mcp"));
        command
            .env("CODING_URL", url)
            .env("CODING_TENANT", "test-tenant")
            .env("CODING_MCP_JOURNAL", journal)
            .env("CODING_MCP_POLL_MS", "10")
            .env_remove("CODING_TOKEN")
            .env_remove("CODING_MCP_TASKS")
            .env_remove("CODING_MCP_TASK_TTL_MS")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        for &(key, value) in envs {
            command.env(key, value);
        }
        if let Some(cwd) = cwd {
            command.current_dir(cwd);
        }
        if let Some(token) = token {
            command.env("CODING_TOKEN", token);
        }
        let mut child = command.spawn().expect("spawn coding-mcp");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = child.stdout.take().expect("stdout");
        Self {
            _child: child,
            stdin: Some(stdin),
            reader: BufReader::new(stdout).lines(),
            next_id: 1,
            buffered: BTreeMap::new(),
        }
    }

    pub(crate) async fn write_line(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().expect("stdin still open");
        stdin.write_all(line.as_bytes()).await.expect("write line");
        stdin.write_all(b"\n").await.expect("write newline");
        stdin.flush().await.expect("flush stdin");
    }

    pub(crate) async fn read_line(&mut self) -> Value {
        let line = tokio::time::timeout(Duration::from_secs(10), self.reader.next_line())
            .await
            .expect("response timeout")
            .expect("read line")
            .expect("stdout closed");
        serde_json::from_str(&line).expect("response JSON")
    }

    pub(crate) async fn raw(&mut self, line: &str) -> Value {
        self.write_line(line).await;
        self.read_line().await
    }

    pub(crate) async fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.send_request(method, params).await;
        self.read_response(id).await
    }

    /// Write one request and return its numeric id without waiting for the response.
    pub(crate) async fn send_request(&mut self, method: &str, params: Value) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        self.write_line(&message.to_string()).await;
        id
    }

    /// Read the response with `id`, buffering any other valid JSON-RPC response for later.
    pub(crate) async fn read_response(&mut self, id: u64) -> Value {
        let key = json!(id).to_string();
        if let Some(response) = self.buffered.remove(&key) {
            return response;
        }
        loop {
            let response = self.read_line().await;
            assert_eq!(
                response["jsonrpc"], "2.0",
                "stdout line is not JSON-RPC 2.0: {response}"
            );
            assert!(
                response.get("id").is_some(),
                "JSON-RPC response has no id: {response}"
            );
            let response_key = response["id"].to_string();
            if response_key == key {
                return response;
            }
            self.buffered.insert(response_key, response);
        }
    }

    pub(crate) async fn notify(&mut self, method: &str, params: Value) {
        let message = json!({"jsonrpc": "2.0", "method": method, "params": params});
        self.write_line(&message.to_string()).await;
    }

    pub(crate) async fn call(&mut self, tool: &str, arguments: Value) -> Value {
        let response = self
            .request("tools/call", json!({"name": tool, "arguments": arguments}))
            .await;
        assert!(
            response.get("result").is_some(),
            "tools/call failed at protocol level: {response}"
        );
        response["result"].clone()
    }

    /// Call a tool with an optional MCP `task` request parameter.
    pub(crate) async fn call_task(
        &mut self,
        tool: &str,
        arguments: Value,
        task: Option<Value>,
    ) -> Value {
        let mut params = json!({"name": tool, "arguments": arguments});
        if let Some(task) = task {
            params["task"] = task;
        }
        let response = self.request("tools/call", params).await;
        assert!(
            response.get("result").is_some(),
            "tools/call failed at protocol level: {response}"
        );
        response["result"].clone()
    }

    pub(crate) async fn ok(&mut self, tool: &str, arguments: Value) -> Value {
        let result = self.call(tool, arguments).await;
        assert_eq!(result["isError"], json!(false), "tool error: {result}");
        result["structuredContent"].clone()
    }

    pub(crate) async fn err(&mut self, tool: &str, arguments: Value) -> Value {
        let result = self.call(tool, arguments).await;
        assert_eq!(
            result["isError"],
            json!(true),
            "expected tool error: {result}"
        );
        result["structuredContent"]["error"].clone()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Shared fixtures
// ─────────────────────────────────────────────────────────────────────────────

#[must_use]
pub(crate) fn meta(id: &str, name: Option<&str>, revision: i64) -> Value {
    let mut value = json!({
        "id": id,
        "base_kind": "empty",
        "revision": revision,
        "files": 0,
        "bytes": 0,
        "created_at": "2026-12-15T00:00:00Z",
        "updated_at": "2026-12-15T00:00:00Z"
    });
    if let Some(name) = name {
        value["name"] = json!(name);
    }
    value
}

#[must_use]
pub(crate) fn job(id: &str, kind: &str, status: &str, result: Option<Value>) -> Value {
    let mut value = json!({
        "id": id,
        "kind": kind,
        "status": status,
        "timings": {"queued_at": "2026-12-15T00:00:00Z"}
    });
    if let Some(result) = result {
        value["result"] = result;
    }
    value
}

#[must_use]
pub(crate) fn error_reply(status: u16, code: &str) -> (u16, Value) {
    (
        status,
        json!({"error": {"code": code, "message": format!("mock {code}"), "retryable": false}}),
    )
}
