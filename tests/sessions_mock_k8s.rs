//! Session Pod lifecycle against a local mock Kubernetes API over HTTP and WebSocket exec.
//!
//! The mock speaks the four endpoints the session runtime calls (`create`, `get`, `delete`,
//! `exec`) and answers the `v5.channel.k8s.io` WebSocket upgrade with real frame framing, so the
//! production client in `src/sessions/kube.rs` is exercised end to end: Pod manifest shape,
//! readiness polling, workspace materialisation over stdin, bounded exec, service start/list/
//! probe/stop, teardown verification and error mapping.
//!
//! One test at a time owns the process environment (`SANDBOX_API_URL` etc.) because the session
//! runtime reads its cluster configuration from the same environment as the worker sandbox.
//! `TEST_DATABASE_URL` is required.

#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::struct_excessive_bools
)] // reason: end-to-end HTTP/WebSocket scenario tests read as linear flows.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex as AsyncMutex;
use tower::ServiceExt;

use coding::routes::sessions::engine::exec_plan;
use coding::routes::sessions::engine::kube::exec_query;
use coding::workspace::{Tree, TreeFile};
use coding::workspace_store::{self, NewWorkspaceBase};
use coding::{AppState, app, db};

const TENANT: &str = "sessions-mock-k8s";
const IMAGE: &str = "example.com/coding/runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SUCCESS_STATUS: &str = r#"{"status":"Success"}"#;

static ENV_LOCK: AsyncMutex<()> = AsyncMutex::const_new(());
static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

// ─────────────────────────────────────────────────────────────────────────────
// Postgres schema isolation and HTTP helpers (same pattern as sessions_lifecycle.rs)
// ─────────────────────────────────────────────────────────────────────────────

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must point at a real Postgres: session tests never skip");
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
        let schema = format!("sessions_mock_{}_{nanos}_{seq}", std::process::id());
        sqlx::query(AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
            .execute(&admin)
            .await
            .expect("create test schema");
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect_with(options.options([("search_path", schema.clone())]))
            .await
            .expect("connect test schema");
        db::migrate(&pool).await.expect("migrate test schema");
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

fn configure_env(api_url: &str) {
    // reason: the session runtime reads the same process environment as the worker sandbox;
    // ENV_LOCK serializes the tests in this binary so no request reads while it is written.
    unsafe {
        std::env::set_var("CODING_RUNS_NAMESPACE", "coding-runs");
        std::env::set_var("CODING_RUNNER_IMAGE", IMAGE);
        std::env::set_var("CODING_RUNS_PULL_SECRET", "registry-pull-secret");
        std::env::set_var("CODING_KATA_RUNTIME_CLASS", "coding-kata");
        std::env::set_var("SANDBOX_TOKEN", "test-token");
        std::env::remove_var("SANDBOX_CA_PATH");
        std::env::set_var("SANDBOX_API_URL", api_url);
    }
}

fn state_for(pool: &PgPool) -> AppState {
    AppState {
        pool: pool.clone(),
        default_tenant: None,
        source_repos: Vec::new(),
        output_repos: Vec::new(),
        github_app: None,
        create_orgs: Vec::new(),
        github_admin_repos: Vec::new(),
        mcp_http: None,
        github_key_root: None,
        admitted_tenants: coding::tenant::AdmittedTenants::Unrestricted,
    }
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    serde_json::from_slice(&bytes).expect("json body")
}

async fn post_json(state: &AppState, path: &str, body: Value) -> axum::response::Response {
    app(state.clone())
        .oneshot(
            Request::post(path)
                .header("content-type", "application/json")
                .header("x-tenant-id", TENANT)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn create_workspace(pool: &PgPool, files: &[(&str, &str)]) -> (String, i64) {
    let mut tree = Tree::new();
    for (path, text) in files {
        tree.insert(
            (*path).to_owned(),
            TreeFile::regular(text.as_bytes().to_vec(), false),
        );
    }
    let meta = workspace_store::create(
        pool,
        TENANT,
        Some("session-mock-k8s"),
        NewWorkspaceBase {
            kind: "empty",
            repo: None,
            git_ref: None,
            commit: None,
        },
        &tree,
    )
    .await
    .expect("create workspace");
    (meta.id, meta.revision)
}

async fn open_session(state: &AppState, workspace_id: &str) -> (String, Value) {
    let opened = post_json(
        state,
        "/api/sessions/open",
        json!({"workspace_id": workspace_id, "opt_in": true, "created_by": "agent-1"}),
    )
    .await;
    let status = opened.status();
    let body = body_json(opened).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["status"], "opening");
    let id = body["id"].as_str().expect("session id").to_owned();
    let open_body = wait_open(state, &id).await;
    (id, open_body)
}

/// Poll `session.status` until the detached open finishes and the row reads `open`.
async fn wait_open(state: &AppState, session_id: &str) -> Value {
    for _ in 0..500 {
        let resp = post_json(state, "/api/sessions/status", json!({"id": session_id})).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_json(resp).await;
        match body["status"].as_str() {
            Some("open") => return body,
            Some("opening") => tokio::time::sleep(Duration::from_millis(10)).await,
            other => panic!("session did not open: status {other:?}"),
        }
    }
    panic!("session did not open in time");
}

/// Poll `session.status` until the detached open records a terminal failure.
async fn wait_failed(state: &AppState, session_id: &str) -> Value {
    for _ in 0..500 {
        let resp = post_json(state, "/api/sessions/status", json!({"id": session_id})).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_json(resp).await;
        match body["status"].as_str() {
            Some("failed") => return body,
            Some("opening") => tokio::time::sleep(Duration::from_millis(10)).await,
            other => panic!("session did not fail: status {other:?}"),
        }
    }
    panic!("session did not fail in time");
}

// ─────────────────────────────────────────────────────────────────────────────
// Mock Kubernetes API server (raw HTTP/1.1 + WebSocket frames over TCP)
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
struct ProbeReply {
    ok: bool,
    reachable: bool,
    pid_alive: Option<bool>,
    status: Option<u16>,
    body: String,
    error: Option<String>,
    duration_ms: u64,
}

impl Default for ProbeReply {
    fn default() -> Self {
        Self {
            ok: true,
            reachable: true,
            pid_alive: Some(true),
            status: Some(200),
            body: "ok".to_owned(),
            error: None,
            duration_ms: 1,
        }
    }
}

impl ProbeReply {
    fn json_line(&self) -> String {
        json!({
            "ok": self.ok,
            "reachable": self.reachable,
            "pid_alive": self.pid_alive,
            "status": self.status,
            "body": self.body,
            "body_truncated": false,
            "duration_ms": self.duration_ms,
            "error": self.error,
        })
        .to_string()
    }
}

#[derive(Clone, Debug)]
enum ExecBehaviour {
    Output {
        stdout: String,
        stderr: String,
        status: Option<String>,
    },
    Hang,
    Refuse {
        status: u16,
        body: String,
    },
    WrongProtocol,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum DeleteMode {
    #[default]
    Remove,
    LeavePresent,
    /// The delete sets a `deletionTimestamp` and the Pod answers this many reads as
    /// terminating before it disappears (a real kata Pod's kubelet teardown).
    TerminateAfter(u32),
    Status(u16),
}

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl RecordedRequest {
    fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or("")
    }

    fn query(&self) -> Option<&str> {
        self.target.split_once('?').map(|(_, query)| query)
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("json request body")
    }
}

struct MockState {
    namespace: String,
    token: String,
    pods: HashMap<String, Value>,
    phase: String,
    phase_script: VecDeque<String>,
    /// Sticky waiting reason (e.g. `ImagePullBackOff`) once a scripted fatal phase fired, so
    /// every reader — status polls and the open completion alike — sees the same Failed Pod.
    waiting_reason: Option<String>,
    create_override: Option<(u16, String)>,
    get_error: Option<(u16, String)>,
    get_override_pod: Option<Value>,
    delete_mode: DeleteMode,
    terminate_countdown: Option<u32>,
    exec_queue: VecDeque<ExecBehaviour>,
    probe: ProbeReply,
    requests: Vec<RecordedRequest>,
    stdin: Vec<Vec<u8>>,
}

impl Default for MockState {
    fn default() -> Self {
        Self {
            namespace: "coding-runs".to_owned(),
            token: "test-token".to_owned(),
            pods: HashMap::new(),
            phase: "Running".to_owned(),
            phase_script: VecDeque::new(),
            waiting_reason: None,
            create_override: None,
            get_error: None,
            get_override_pod: None,
            delete_mode: DeleteMode::Remove,
            terminate_countdown: None,
            exec_queue: VecDeque::new(),
            probe: ProbeReply::default(),
            requests: Vec::new(),
            stdin: Vec::new(),
        }
    }
}

#[derive(Clone)]
struct MockServer {
    state: Arc<Mutex<MockState>>,
}

impl MockServer {
    async fn spawn() -> (Self, String) {
        let state = Arc::new(Mutex::new(MockState::default()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock kube");
        let address = listener.local_addr().expect("mock kube address");
        let serve_state = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let state = Arc::clone(&serve_state);
                tokio::spawn(async move {
                    let _ = handle_connection(stream, state).await;
                });
            }
        });
        (Self { state }, format!("http://{address}"))
    }

    fn set_phase(&self, phase: &str) {
        let mut state = self.state.lock().expect("mock state lock");
        state.phase = phase.to_owned();
        state.phase_script.clear();
        state.waiting_reason = None;
    }

    fn script_phases(&self, phases: &[&str]) {
        let mut state = self.state.lock().expect("mock state lock");
        state.phase_script = phases.iter().map(|phase| (*phase).to_owned()).collect();
        state.waiting_reason = None;
    }

    fn set_create_override(&self, status: u16, body: &str) {
        self.state.lock().expect("mock state lock").create_override =
            Some((status, body.to_owned()));
    }

    fn set_get_error(&self, status: u16, body: &str) {
        self.state.lock().expect("mock state lock").get_error = Some((status, body.to_owned()));
    }

    fn set_get_override_pod(&self, pod: Value) {
        self.state.lock().expect("mock state lock").get_override_pod = Some(pod);
    }

    fn set_delete_mode(&self, mode: DeleteMode) {
        self.state.lock().expect("mock state lock").delete_mode = mode;
    }

    fn push_exec(&self, behaviour: ExecBehaviour) {
        self.state
            .lock()
            .expect("mock state lock")
            .exec_queue
            .push_back(behaviour);
    }

    fn set_probe(&self, probe: ProbeReply) {
        self.state.lock().expect("mock state lock").probe = probe;
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.state.lock().expect("mock state lock").requests.clone()
    }

    fn clear_requests(&self) {
        self.state.lock().expect("mock state lock").requests.clear();
    }

    fn exec_requests(&self) -> Vec<RecordedRequest> {
        self.requests()
            .into_iter()
            .filter(|request| request.path().ends_with("/exec"))
            .collect()
    }

    fn stdins(&self) -> Vec<Vec<u8>> {
        self.state.lock().expect("mock state lock").stdin.clone()
    }
}

enum Action {
    Http(Vec<u8>),
    Upgrade(Vec<u8>, WsPlan),
    /// Write a 101 response and close the connection without speaking WebSocket.
    Close(Vec<u8>),
}

struct WsPlan {
    behaviour: ExecBehaviour,
    read_stdin: bool,
}

async fn handle_connection(mut stream: TcpStream, state: Arc<Mutex<MockState>>) -> io::Result<()> {
    let mut buffer: Vec<u8> = Vec::new();
    loop {
        let header_end = loop {
            if let Some(position) = find_bytes(&buffer, b"\r\n\r\n") {
                break position;
            }
            let mut chunk = [0u8; 4096];
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                return Ok(());
            }
            buffer.extend_from_slice(&chunk[..read]);
        };
        let head = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
        let mut lines = head.split("\r\n");
        let request_line = lines.next().unwrap_or_default();
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or_default().to_owned();
        let target = parts.next().unwrap_or_default().to_owned();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
            }
        }
        let content_length = headers
            .get("content-length")
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(0);
        let body_start = header_end + 4;
        while buffer.len() < body_start + content_length {
            let mut chunk = [0u8; 4096];
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                return Ok(());
            }
            buffer.extend_from_slice(&chunk[..read]);
        }
        let body_end = body_start + content_length;
        let body = buffer[body_start..body_end].to_vec();
        buffer.drain(..body_end);

        let action = {
            let mut guard = state.lock().expect("mock state lock");
            guard.requests.push(RecordedRequest {
                method: method.clone(),
                target: target.clone(),
                headers: headers.clone(),
                body: body.clone(),
            });
            dispatch(&mut guard, &method, &target, &headers, &body)
        };
        match action {
            Action::Http(bytes) => {
                stream.write_all(&bytes).await?;
                stream.flush().await?;
                if headers
                    .get("connection")
                    .is_some_and(|value| value.eq_ignore_ascii_case("close"))
                {
                    return Ok(());
                }
            }
            Action::Upgrade(bytes, plan) => {
                stream.write_all(&bytes).await?;
                stream.flush().await?;
                ws_session(&mut stream, Arc::clone(&state), plan).await?;
                return Ok(());
            }
            Action::Close(bytes) => {
                stream.write_all(&bytes).await?;
                stream.flush().await?;
                return Ok(());
            }
        }
    }
}

fn dispatch(
    state: &mut MockState,
    method: &str,
    target: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
) -> Action {
    let expected_auth = format!("Bearer {}", state.token);
    if headers.get("authorization").map(String::as_str) != Some(expected_auth.as_str()) {
        return Action::Http(text_response(401, "missing or wrong bearer token"));
    }
    let (path, query) = target
        .split_once('?')
        .map_or((target, None), |(path, query)| (path, Some(query)));
    let segments: Vec<&str> = path
        .trim_matches('/')
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    let is_pods_base = segments.len() == 5
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "namespaces"
        && segments[4] == "pods"
        && segments[3] == state.namespace;
    if is_pods_base && method == "POST" {
        return create_pod(state, body);
    }
    let is_pod = segments.len() == 6
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "namespaces"
        && segments[3] == state.namespace
        && segments[4] == "pods";
    if is_pod {
        let name = segments[5];
        return match method {
            "GET" => get_pod(state, name),
            "DELETE" => delete_pod(state, name),
            _ => Action::Http(json_response(
                405,
                &json!({"message": format!("unsupported {method} {path}")}),
            )),
        };
    }
    let is_exec = segments.len() == 7
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "namespaces"
        && segments[3] == state.namespace
        && segments[4] == "pods"
        && segments[6] == "exec";
    // The connect subresource accepts GET and POST; the API's WebSocket handshake is a GET.
    if is_exec && (method == "GET" || method == "POST") {
        return exec_pod(state, query, headers);
    }
    Action::Http(json_response(
        404,
        &json!({"message": format!("unknown {method} {path}")}),
    ))
}

fn create_pod(state: &mut MockState, body: &[u8]) -> Action {
    if let Some((status, text)) = state.create_override.take() {
        return Action::Http(text_response(status, &text));
    }
    let Ok(manifest) = serde_json::from_slice::<Value>(body) else {
        return Action::Http(json_response(400, &json!({"message": "bad json"})));
    };
    let Some(name) = manifest["metadata"]["name"].as_str() else {
        return Action::Http(json_response(400, &json!({"message": "missing pod name"})));
    };
    let name = name.to_owned();
    state.pods.insert(name.clone(), manifest);
    Action::Http(json_response(201, &json!({"metadata": {"name": name}})))
}

fn get_pod(state: &mut MockState, name: &str) -> Action {
    if let Some((status, text)) = state.get_error.take() {
        return Action::Http(text_response(status, &text));
    }
    if let Some(pod) = state.get_override_pod.take() {
        return Action::Http(json_response(200, &pod));
    }
    if let Some(remaining) = state.terminate_countdown {
        if remaining == 0 {
            state.terminate_countdown = None;
            state.pods.remove(name);
        } else {
            state.terminate_countdown = Some(remaining - 1);
        }
    }
    let Some(mut pod) = state.pods.get(name).cloned() else {
        return Action::Http(json_response(
            404,
            &json!({"kind": "Status", "reason": "NotFound", "message": format!("pods {name:?} not found")}),
        ));
    };
    if let Some(next) = state.phase_script.pop_front() {
        match next.as_str() {
            "NoStatus" => {
                if let Some(object) = pod.as_object_mut() {
                    object.remove("status");
                }
                return Action::Http(json_response(200, &pod));
            }
            "ImagePullBackOff" => {
                state.phase = "Pending".to_owned();
                state.waiting_reason = Some("ImagePullBackOff".to_owned());
                pod["status"] = json!({
                    "phase": "Pending",
                    "containerStatuses": [{
                        "name": "session",
                        "state": {"waiting": {"reason": "ImagePullBackOff"}}
                    }]
                });
            }
            phase => {
                state.phase = phase.to_owned();
                pod["status"] = json!({"phase": phase});
            }
        }
    } else if let Some(reason) = &state.waiting_reason {
        pod["status"] = json!({
            "phase": state.phase,
            "containerStatuses": [{
                "name": "session",
                "state": {"waiting": {"reason": reason}}
            }]
        });
    } else {
        pod["status"] = json!({"phase": state.phase});
    }
    Action::Http(json_response(200, &pod))
}

fn delete_pod(state: &mut MockState, name: &str) -> Action {
    match state.delete_mode {
        DeleteMode::Remove => {
            if state.pods.remove(name).is_some() {
                Action::Http(json_response(200, &json!({"status": "Success"})))
            } else {
                Action::Http(json_response(404, &json!({"message": "not found"})))
            }
        }
        DeleteMode::LeavePresent => {
            if state.pods.contains_key(name) {
                Action::Http(json_response(200, &json!({"status": "Success"})))
            } else {
                Action::Http(json_response(404, &json!({"message": "not found"})))
            }
        }
        DeleteMode::TerminateAfter(polls) => {
            if let Some(pod) = state.pods.get_mut(name) {
                pod["metadata"]["deletionTimestamp"] = json!("2026-12-24T00:00:00Z");
                state.terminate_countdown = Some(polls);
                Action::Http(json_response(200, &json!({"status": "Success"})))
            } else {
                Action::Http(json_response(404, &json!({"message": "not found"})))
            }
        }
        DeleteMode::Status(code) => Action::Http(text_response(code, "delete refused")),
    }
}

fn exec_pod(
    state: &mut MockState,
    query: Option<&str>,
    headers: &HashMap<String, String>,
) -> Action {
    let pairs: Vec<(&str, String)> = query
        .unwrap_or_default()
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(name, value)| (name, percent_decode(value)))
        .collect();
    let commands: Vec<String> = pairs
        .iter()
        .filter(|(name, _)| *name == "command")
        .map(|(_, value)| value.clone())
        .collect();
    let read_stdin = pairs
        .iter()
        .any(|(name, value)| *name == "stdin" && value == "true");
    let behaviour = state
        .exec_queue
        .pop_front()
        .unwrap_or_else(|| default_exec_behaviour(&commands, &state.probe));
    match behaviour {
        ExecBehaviour::Refuse { status, body } => Action::Http(text_response(status, &body)),
        ExecBehaviour::WrongProtocol => {
            let key = headers
                .get("sec-websocket-key")
                .cloned()
                .unwrap_or_default();
            Action::Close(upgrade_response(&key, "v4.channel.k8s.io"))
        }
        other => {
            let key = headers
                .get("sec-websocket-key")
                .cloned()
                .unwrap_or_default();
            Action::Upgrade(
                upgrade_response(&key, "v5.channel.k8s.io"),
                WsPlan {
                    behaviour: other,
                    read_stdin,
                },
            )
        }
    }
}

fn default_exec_behaviour(commands: &[String], probe: &ProbeReply) -> ExecBehaviour {
    let joined = commands.join(" ");
    if joined.contains("http.client.HTTPConnection") {
        ExecBehaviour::Output {
            stdout: format!("{}\n", probe.json_line()),
            stderr: String::new(),
            status: Some(SUCCESS_STATUS.to_owned()),
        }
    } else if joined.contains("subprocess.Popen") {
        ExecBehaviour::Output {
            stdout: "{\"ok\": true, \"pid\": 4242}\n".to_owned(),
            stderr: String::new(),
            status: Some(SUCCESS_STATUS.to_owned()),
        }
    } else if joined.contains("os.killpg") {
        ExecBehaviour::Output {
            stdout: "{\"ok\": true, \"stopped\": true, \"forced\": false}\n".to_owned(),
            stderr: String::new(),
            status: Some(SUCCESS_STATUS.to_owned()),
        }
    } else {
        ExecBehaviour::Output {
            stdout: String::new(),
            stderr: String::new(),
            status: Some(SUCCESS_STATUS.to_owned()),
        }
    }
}

fn upgrade_response(key: &str, protocol: &str) -> Vec<u8> {
    let accept = websocket_accept(key);
    format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\
         Sec-WebSocket-Protocol: {protocol}\r\n\r\n"
    )
    .into_bytes()
}

fn websocket_accept(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let digest = hasher.finalize();
    coding::workspace::base64_encode(&digest[..])
}

async fn ws_session(
    stream: &mut TcpStream,
    state: Arc<Mutex<MockState>>,
    plan: WsPlan,
) -> io::Result<()> {
    if plan.read_stdin {
        let mut stdin = Vec::new();
        loop {
            let (_fin, opcode, payload) = read_client_frame(stream).await?;
            if opcode == 0x8 {
                break;
            }
            if matches!(opcode, 0x0 | 0x2) {
                match payload.as_slice() {
                    // v5 stream-close signal for the stdin channel: EOF.
                    [255, 0] => break,
                    [0, ..] => stdin.extend_from_slice(&payload[1..]),
                    _ => {}
                }
            }
        }
        state.lock().expect("mock state lock").stdin.push(stdin);
    }
    match plan.behaviour {
        ExecBehaviour::Output {
            stdout,
            stderr,
            status,
        } => {
            if !stdout.is_empty() {
                write_server_frame(stream, 0x2, &channel_payload(1, stdout.as_bytes())).await?;
            }
            if !stderr.is_empty() {
                write_server_frame(stream, 0x2, &channel_payload(2, stderr.as_bytes())).await?;
            }
            if let Some(status) = status {
                write_server_frame(stream, 0x2, &channel_payload(3, status.as_bytes())).await?;
            }
            write_server_frame(stream, 0x8, &[]).await?;
        }
        ExecBehaviour::Hang => {
            let mut byte = [0u8; 1];
            let _ = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut byte)).await;
        }
        ExecBehaviour::Refuse { .. } | ExecBehaviour::WrongProtocol => {}
    }
    Ok(())
}

fn channel_payload(channel: u8, data: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(1 + data.len());
    payload.push(channel);
    payload.extend_from_slice(data);
    payload
}

async fn read_client_frame<R: AsyncReadExt + Unpin>(
    reader: &mut R,
) -> io::Result<(bool, u8, Vec<u8>)> {
    let mut header = [0u8; 2];
    reader.read_exact(&mut header).await?;
    let fin = header[0] & 0x80 != 0;
    let opcode = header[0] & 0x0f;
    let masked = header[1] & 0x80 != 0;
    let short_len = header[1] & 0x7f;
    let len: usize = match short_len {
        126 => {
            let mut bytes = [0u8; 2];
            reader.read_exact(&mut bytes).await?;
            usize::from(u16::from_be_bytes(bytes))
        }
        127 => {
            let mut bytes = [0u8; 8];
            reader.read_exact(&mut bytes).await?;
            usize::try_from(u64::from_be_bytes(bytes)).unwrap_or(usize::MAX)
        }
        other => usize::from(other),
    };
    let mut mask = [0u8; 4];
    if masked {
        reader.read_exact(&mut mask).await?;
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    if masked {
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
    }
    Ok((fin, opcode, payload))
}

async fn write_server_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
) -> io::Result<()> {
    let mut encoded = Vec::with_capacity(10 + payload.len());
    encoded.push(0x80 | opcode);
    let len = payload.len();
    if len < 126 {
        encoded.push(u8::try_from(len).unwrap_or(0));
    } else if let Ok(short) = u16::try_from(len) {
        encoded.push(126);
        encoded.extend_from_slice(&short.to_be_bytes());
    } else {
        encoded.push(127);
        encoded.extend_from_slice(&u64::try_from(len).unwrap_or(u64::MAX).to_be_bytes());
    }
    encoded.extend_from_slice(payload);
    writer.write_all(&encoded).await?;
    writer.flush().await
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) = (
                char::from(bytes[index + 1]).to_digit(16),
                char::from(bytes[index + 2]).to_digit(16),
            )
            && let Ok(byte) = u8::try_from(high * 16 + low)
        {
            out.push(byte);
            index += 3;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        422 => "Unprocessable Entity",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

fn json_response(status: u16, body: &Value) -> Vec<u8> {
    let text = body.to_string();
    format!(
        "HTTP/1.1 {status} {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: keep-alive\r\n\r\n{text}",
        reason_phrase(status),
        text.len()
    )
    .into_bytes()
}

fn text_response(status: u16, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status} {}\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: keep-alive\r\n\r\n{body}",
        reason_phrase(status),
        body.len()
    )
    .into_bytes()
}

fn assert_pod_manifest(
    manifest: &Value,
    session_id: &str,
    workspace_id: &str,
    revision: i64,
    pod_name: &str,
) {
    assert_eq!(manifest["apiVersion"], "v1");
    assert_eq!(manifest["kind"], "Pod");
    assert_eq!(manifest["metadata"]["name"], pod_name);
    assert_eq!(manifest["metadata"]["namespace"], "coding-runs");
    assert_eq!(
        manifest["metadata"]["labels"]["coding.io/session"],
        session_id
    );
    assert_eq!(manifest["metadata"]["labels"]["coding.io/role"], "session");
    let annotations = &manifest["metadata"]["annotations"];
    assert_eq!(annotations["coding.io/tenant"], TENANT);
    assert_eq!(annotations["coding.io/workspace"], workspace_id);
    assert_eq!(
        annotations["coding.io/revision"],
        json!(revision.to_string())
    );
    assert_eq!(annotations["coding.io/kind"], "session");
    assert!(
        annotations["coding.io/reap-at"]
            .as_str()
            .is_some_and(|value| value.parse::<i64>().is_ok_and(|epoch| epoch > 0))
    );
    assert!(
        annotations["coding.io/created-at"]
            .as_str()
            .is_some_and(|value| value.parse::<i64>().is_ok_and(|epoch| epoch > 0))
    );
    let spec = &manifest["spec"];
    assert_eq!(spec["runtimeClassName"], "coding-kata");
    assert_eq!(spec["restartPolicy"], "Never");
    assert_eq!(spec["terminationGracePeriodSeconds"], 10);
    assert_eq!(spec["automountServiceAccountToken"], false);
    assert_eq!(spec["enableServiceLinks"], false);
    assert_eq!(
        spec["imagePullSecrets"],
        json!([{"name": "registry-pull-secret"}])
    );
    assert_eq!(spec["securityContext"]["runAsNonRoot"], true);
    assert_eq!(spec["securityContext"]["runAsUser"], 65532);
    assert_eq!(spec["securityContext"]["runAsGroup"], 65532);
    assert_eq!(spec["securityContext"]["fsGroup"], 65532);
    assert_eq!(
        spec["securityContext"]["seccompProfile"]["type"],
        "RuntimeDefault"
    );
    let container = &spec["containers"][0];
    assert_eq!(container["name"], "session");
    assert_eq!(container["image"], IMAGE);
    assert_eq!(container["workingDir"], "/workspace");
    assert_eq!(container["command"][0], "/bin/sh");
    assert_eq!(container["command"][1], "-c");
    assert!(
        container["command"][2]
            .as_str()
            .expect("keepalive script")
            .contains("trap 'exit 0' TERM INT")
    );
    assert_eq!(container["securityContext"]["runAsNonRoot"], true);
    assert_eq!(container["securityContext"]["readOnlyRootFilesystem"], true);
    assert_eq!(
        container["securityContext"]["allowPrivilegeEscalation"],
        false
    );
    assert_eq!(
        container["securityContext"]["capabilities"]["drop"],
        json!(["ALL"])
    );
    assert_eq!(
        container["securityContext"]["seccompProfile"]["type"],
        "RuntimeDefault"
    );
    let env_names: Vec<&str> = container["env"]
        .as_array()
        .expect("env array")
        .iter()
        .filter_map(|item| item["name"].as_str())
        .collect();
    assert_eq!(
        env_names,
        vec!["HOME", "CODING_SESSION_ID", "CODING_WORKSPACE_ROOT"]
    );
    assert_eq!(container["env"][1]["value"], session_id);
    assert_eq!(container["env"][2]["value"], "/workspace");
    assert_eq!(container["resources"]["requests"]["cpu"], "500m");
    assert_eq!(container["resources"]["requests"]["memory"], "1Gi");
    assert_eq!(container["resources"]["limits"]["cpu"], "2");
    assert_eq!(container["resources"]["limits"]["memory"], "4Gi");
    assert_eq!(container["volumeMounts"].as_array().map(Vec::len), Some(2));
    assert_eq!(spec["volumes"].as_array().map(Vec::len), Some(2));
    assert_eq!(spec["volumes"][0]["name"], "workspace");
    assert_eq!(spec["volumes"][0]["emptyDir"]["sizeLimit"], "8Gi");
    assert_eq!(spec["volumes"][1]["name"], "scratch");
    assert_eq!(spec["volumes"][1]["emptyDir"]["sizeLimit"], "4Gi");
}

// ─────────────────────────────────────────────────────────────────────────────
// Scenario tests
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn open_materializes_over_websocket_exec_and_close_verifies_deletion() {
    let _guard = ENV_LOCK.lock().await;
    let (mock, url) = MockServer::spawn().await;
    configure_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, revision) =
        create_workspace(&db.pool, &[("notes.txt", "hello from workspace\n")]).await;

    let opened = post_json(
        &state,
        "/api/sessions/open",
        json!({
            "workspace_id": workspace_id,
            "opt_in": true,
            "created_by": "agent-1"
        }),
    )
    .await;
    assert_eq!(opened.status(), StatusCode::CREATED);
    let opening_body = body_json(opened).await;
    let session_id = opening_body["id"].as_str().expect("session id").to_owned();
    let pod_name = opening_body["pod_name"]
        .as_str()
        .expect("pod name")
        .to_owned();
    assert_eq!(opening_body["status"], "opening");
    assert_eq!(opening_body["ttl_seconds"], 900);
    assert_eq!(opening_body["ttl_clamped"], false);
    assert_eq!(opening_body["created_by"], "agent-1");
    assert_eq!(opening_body["workspace_id"], workspace_id);
    assert_eq!(opening_body["revision"], revision);
    assert_eq!(opening_body["synced_revision"], revision);
    assert_eq!(pod_name, format!("coding-session-{session_id}"));

    // The open is asynchronous: a background task waits for the Pod, materialises the tree
    // and marks the row open; status polling observes it.
    let open_body = wait_open(&state, &session_id).await;
    assert_eq!(open_body["status"], "open");
    assert_eq!(open_body["pod_phase"], "running");
    assert_eq!(open_body["ttl_seconds"], 900);
    assert_eq!(open_body["created_by"], "agent-1");
    assert_eq!(open_body["workspace_id"], workspace_id);
    assert_eq!(open_body["revision"], revision);
    assert_eq!(open_body["synced_revision"], revision);
    assert_eq!(pod_name, format!("coding-session-{session_id}"));

    let requests = mock.requests();
    let create = requests
        .iter()
        .find(|request| {
            request.method == "POST" && request.path() == "/api/v1/namespaces/coding-runs/pods"
        })
        .expect("pod create request");
    assert_eq!(create.header("authorization"), Some("Bearer test-token"));
    assert_eq!(create.header("content-type"), Some("application/json"));
    let manifest = create.json();
    assert_pod_manifest(&manifest, &session_id, &workspace_id, revision, &pod_name);

    let execs = mock.exec_requests();
    assert_eq!(execs.len(), 1, "workspace materialisation used exec");
    let materialize = &execs[0];
    // A POST carrying the upgrade headers is 405 `bad method` on k3s; the handshake is a GET.
    assert_eq!(materialize.method, "GET");
    assert_eq!(
        materialize.path(),
        format!("/api/v1/namespaces/coding-runs/pods/{pod_name}/exec")
    );
    assert_eq!(
        materialize.query(),
        Some(exec_query(&exec_plan::materialize_argv(), true).as_str())
    );
    assert_eq!(materialize.header("upgrade"), Some("websocket"));
    assert_eq!(materialize.header("connection"), Some("upgrade"));
    assert_eq!(materialize.header("sec-websocket-version"), Some("13"));
    assert_eq!(
        materialize.header("sec-websocket-protocol"),
        Some("v5.channel.k8s.io")
    );
    assert!(
        materialize
            .header("sec-websocket-key")
            .is_some_and(|key| !key.is_empty())
    );
    assert_eq!(
        materialize.header("authorization"),
        Some("Bearer test-token")
    );
    let stdins = mock.stdins();
    assert_eq!(stdins.len(), 1);
    let archive = &stdins[0];
    assert!(
        archive.len() > 2 && archive[0] == 0x1f && archive[1] == 0x8b,
        "materialisation stream starts with gzip magic"
    );
    let unpacked = coding::source_archive::read_tree(archive).expect("archive parses");
    assert_eq!(unpacked.files.len(), 1);
    assert_eq!(unpacked.files[0].path, "notes.txt");
    assert_eq!(unpacked.files[0].data, b"hello from workspace\n");

    // Bound exec succeeds with stdout/stderr and the exact planned argv query.
    mock.clear_requests();
    mock.push_exec(ExecBehaviour::Output {
        stdout: "ok\n".to_owned(),
        stderr: "warn\n".to_owned(),
        status: Some(SUCCESS_STATUS.to_owned()),
    });
    let exec_resp = post_json(
        &state,
        "/api/sessions/exec",
        json!({
            "id": session_id,
            "argv": ["cargo", "test"],
            "cwd": "sources/a",
            "timeout_seconds": 30
        }),
    )
    .await;
    assert_eq!(exec_resp.status(), StatusCode::OK);
    let exec_body = body_json(exec_resp).await;
    assert_eq!(exec_body["success"], true);
    assert_eq!(exec_body["exit_code"], 0);
    assert_eq!(exec_body["stdout"], "ok\n");
    assert_eq!(exec_body["stderr"], "warn\n");
    assert_eq!(exec_body["stdout_truncated"], false);
    assert_eq!(exec_body["stderr_truncated"], false);
    assert_eq!(exec_body["timed_out"], false);
    assert_eq!(exec_body["argv"], json!(["cargo", "test"]));
    assert_eq!(exec_body["cwd"], "sources/a");
    let execs = mock.exec_requests();
    assert_eq!(execs.len(), 1);
    let planned =
        exec_plan::build_exec_argv(&["cargo".to_owned(), "test".to_owned()], Some("sources/a"));
    assert_eq!(execs[0].query(), Some(exec_query(&planned, false).as_str()));
    // cwd wrapper is positional: /bin/sh -c <wrapper> sh /workspace/sources/a cargo test
    let query = execs[0].query().expect("exec query");
    let commands: Vec<String> = query
        .split('&')
        .filter_map(|pair| pair.strip_prefix("command="))
        .map(percent_decode)
        .collect();
    assert_eq!(&commands[..5], &planned[..5]);
    assert_eq!(commands[4], "/workspace/sources/a");
    assert_eq!(&commands[5..], &["cargo", "test"]);

    // Non-zero exit is reported from the channel-3 status frame.
    mock.push_exec(ExecBehaviour::Output {
        stdout: "partial".to_owned(),
        stderr: "boom".to_owned(),
        status: Some(
            r#"{"status":"Failure","reason":"NonZeroExitCode","details":{"causes":[{"reason":"ExitCode","message":"7"}]}}"#
                .to_owned(),
        ),
    });
    let failed_exec = post_json(
        &state,
        "/api/sessions/exec",
        json!({"id": session_id, "argv": ["cargo", "test"]}),
    )
    .await;
    assert_eq!(failed_exec.status(), StatusCode::OK);
    let failed_body = body_json(failed_exec).await;
    assert_eq!(failed_body["success"], false);
    assert_eq!(failed_body["exit_code"], 7);
    assert_eq!(failed_body["stdout"], "partial");
    assert_eq!(failed_body["stderr"], "boom");
    assert_eq!(failed_body["reason"], "NonZeroExitCode");

    // A stream that ends without a status frame is a failure, never a success.
    mock.push_exec(ExecBehaviour::Output {
        stdout: "only stdout".to_owned(),
        stderr: String::new(),
        status: None,
    });
    let no_status = post_json(
        &state,
        "/api/sessions/exec",
        json!({"id": session_id, "argv": ["cargo", "test"]}),
    )
    .await;
    let no_status_body = body_json(no_status).await;
    assert_eq!(no_status_body["success"], false);
    assert_eq!(no_status_body["stdout"], "only stdout");
    assert_eq!(
        no_status_body["reason"],
        "exec stream ended without a status frame"
    );

    // Client timeout bounds a hanging stream.
    mock.push_exec(ExecBehaviour::Hang);
    let started = Instant::now();
    let timed_out = post_json(
        &state,
        "/api/sessions/exec",
        json!({"id": session_id, "argv": ["cargo", "test"], "timeout_seconds": 1}),
    )
    .await;
    assert_eq!(timed_out.status(), StatusCode::OK);
    let timed_out_body = body_json(timed_out).await;
    assert_eq!(timed_out_body["timed_out"], true);
    assert_eq!(timed_out_body["success"], false);
    assert_eq!(timed_out_body["reason"], "timeout");
    assert!(started.elapsed() >= Duration::from_millis(900));

    // Refused upgrade and wrong subprotocol map to retryable 502s.
    mock.push_exec(ExecBehaviour::Refuse {
        status: 500,
        body: "exec boom".to_owned(),
    });
    let refused = post_json(
        &state,
        "/api/sessions/exec",
        json!({"id": session_id, "argv": ["cargo", "test"]}),
    )
    .await;
    assert_eq!(refused.status(), StatusCode::BAD_GATEWAY);
    let refused_body = body_json(refused).await;
    assert_eq!(refused_body["error"]["code"], "session_kubernetes_error");
    assert_eq!(refused_body["error"]["retryable"], true);
    assert!(
        refused_body["error"]["message"]
            .as_str()
            .expect("message")
            .contains("500")
    );

    mock.push_exec(ExecBehaviour::WrongProtocol);
    let wrong_protocol = post_json(
        &state,
        "/api/sessions/exec",
        json!({"id": session_id, "argv": ["cargo", "test"]}),
    )
    .await;
    assert_eq!(wrong_protocol.status(), StatusCode::BAD_GATEWAY);
    let wrong_protocol_body = body_json(wrong_protocol).await;
    assert_eq!(wrong_protocol_body["error"]["code"], "session_exec_failed");
    assert_eq!(wrong_protocol_body["error"]["retryable"], true);

    // Exec answered 404 reports the Pod as missing.
    mock.push_exec(ExecBehaviour::Refuse {
        status: 404,
        body: "pod gone".to_owned(),
    });
    let missing = post_json(
        &state,
        "/api/sessions/exec",
        json!({"id": session_id, "argv": ["cargo", "test"]}),
    )
    .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        body_json(missing).await["error"]["code"],
        "session_pod_not_found"
    );

    // Close deletes the Pod and verifies absence with a follow-up read.
    mock.clear_requests();
    let close = post_json(&state, "/api/sessions/close", json!({"id": session_id})).await;
    assert_eq!(close.status(), StatusCode::OK);
    let close_body = body_json(close).await;
    assert_eq!(close_body["closed"], true);
    assert_eq!(close_body["deleted"], true);
    assert_eq!(close_body["verified_absent"], true);
    assert_eq!(close_body["status"], "closed");
    assert_eq!(close_body["pod_name"], pod_name);
    assert_eq!(close_body["teardown"]["pod_phase"], "gone");
    assert_eq!(close_body["teardown"]["deleted"], true);
    assert_eq!(close_body["teardown"]["verified_absent"], true);
    let requests = mock.requests();
    let pod_path = format!("/api/v1/namespaces/coding-runs/pods/{pod_name}");
    let gets = requests
        .iter()
        .filter(|request| request.method == "GET" && request.path() == pod_path)
        .count();
    assert_eq!(gets, 2, "one phase read before delete and one absence read");
    let delete = requests
        .iter()
        .find(|request| request.method == "DELETE")
        .expect("pod delete");
    assert_eq!(delete.path(), pod_path);
    assert_eq!(delete.header("authorization"), Some("Bearer test-token"));

    let closed_status = post_json(&state, "/api/sessions/status", json!({"id": session_id})).await;
    assert_eq!(closed_status.status(), StatusCode::OK);
    let closed_body = body_json(closed_status).await;
    assert_eq!(closed_body["status"], "closed");
    assert_eq!(closed_body["pod_phase"], "gone");
    assert_eq!(closed_body["teardown_verified"], true);

    db.finish().await;
}

#[tokio::test]
async fn service_lifecycle_start_list_probe_stop_and_failures() {
    let _guard = ENV_LOCK.lock().await;
    let (mock, url) = MockServer::spawn().await;
    configure_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, _) = create_workspace(&db.pool, &[]).await;
    let (session_id, open_body) = open_session(&state, &workspace_id).await;
    let pod_name = open_body["pod_name"].as_str().expect("pod name").to_owned();
    mock.clear_requests();

    let started = post_json(
        &state,
        "/api/sessions/services/start",
        json!({
            "id": session_id,
            "argv": ["node", "server.js"],
            "port": 18080,
            "workdir": "app",
            "name": "web",
            "readiness_path": "/health",
            "ready_timeout_seconds": 5,
            "max_lifetime_seconds": 120
        }),
    )
    .await;
    assert_eq!(started.status(), StatusCode::OK);
    let started_body = body_json(started).await;
    assert_eq!(started_body["session_id"], session_id);
    assert_eq!(started_body["ready"], true);
    assert_eq!(started_body["result"], "ready");
    assert_eq!(started_body["url"], "http://127.0.0.1:18080");
    assert!(started_body.get("reason").is_none());
    let service = &started_body["service"];
    assert_eq!(service["id"], "svc-1");
    assert_eq!(service["name"], "web");
    assert_eq!(service["argv"], json!(["node", "server.js"]));
    assert_eq!(service["port"], 18080);
    assert_eq!(service["workdir"], "app");
    assert_eq!(service["state"], "running");
    assert_eq!(service["pid"], 4242);
    assert_eq!(service["max_lifetime_seconds"], 120);
    assert!(service["started_at"].as_str().is_some());
    assert!(service.get("ended_at").is_none());
    assert!(service.get("failure_reason").is_none());

    let execs = mock.exec_requests();
    assert_eq!(execs.len(), 2, "start script then readiness probe");
    let planned_start = exec_plan::start_service_argv(
        "svc-1",
        Some("app"),
        &["node".to_owned(), "server.js".to_owned()],
    );
    assert_eq!(
        execs[0].path(),
        format!("/api/v1/namespaces/coding-runs/pods/{pod_name}/exec")
    );
    assert_eq!(
        execs[0].query(),
        Some(exec_query(&planned_start, false).as_str())
    );
    let planned_probe = exec_plan::probe_argv(18080, "/health", 2, Some(4242));
    assert_eq!(
        execs[1].query(),
        Some(exec_query(&planned_probe, false).as_str())
    );

    // A second service on a held port is refused before any Pod exec.
    mock.clear_requests();
    let duplicate = post_json(
        &state,
        "/api/sessions/services/start",
        json!({"id": session_id, "argv": ["node", "server.js"], "port": 18080}),
    )
    .await;
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);
    assert_eq!(
        body_json(duplicate).await["error"]["code"],
        "session_service_port_in_use"
    );
    assert!(mock.exec_requests().is_empty());

    let listed = post_json(
        &state,
        "/api/sessions/services/list",
        json!({"id": session_id}),
    )
    .await;
    assert_eq!(listed.status(), StatusCode::OK);
    let listed_body = body_json(listed).await;
    assert_eq!(listed_body["session_id"], session_id);
    assert_eq!(listed_body["services"].as_array().map(Vec::len), Some(1));
    assert_eq!(listed_body["services"][0]["id"], "svc-1");
    assert_eq!(listed_body["services"][0]["state"], "running");

    // Probe by service id resolves the service port and uses the probe argv.
    mock.set_probe(ProbeReply {
        reachable: true,
        status: Some(201),
        body: "woot".to_owned(),
        duration_ms: 9,
        ..ProbeReply::default()
    });
    mock.clear_requests();
    let probed = post_json(
        &state,
        "/api/sessions/services/probe",
        json!({"id": session_id, "service_id": "svc-1", "path": "/health"}),
    )
    .await;
    assert_eq!(probed.status(), StatusCode::OK);
    let probed_body = body_json(probed).await;
    assert_eq!(probed_body["reachable"], true);
    assert_eq!(probed_body["port"], 18080);
    assert_eq!(probed_body["path"], "/health");
    assert_eq!(probed_body["status"], 201);
    assert_eq!(probed_body["body"], "woot");
    assert_eq!(probed_body["body_truncated"], false);
    assert_eq!(probed_body["duration_ms"], 9);
    assert!(probed_body.get("error").is_none());
    let execs = mock.exec_requests();
    assert_eq!(execs.len(), 1);
    let planned = exec_plan::probe_argv(18080, "/health", 10, None);
    assert_eq!(execs[0].query(), Some(exec_query(&planned, false).as_str()));

    // Explicit port probe reports reachability failure with the probe error.
    mock.set_probe(ProbeReply {
        reachable: false,
        pid_alive: Some(true),
        error: Some("connection refused".to_owned()),
        ..ProbeReply::default()
    });
    mock.clear_requests();
    let unreachable = post_json(
        &state,
        "/api/sessions/services/probe",
        json!({"id": session_id, "port": 18081, "timeout_seconds": 3}),
    )
    .await;
    assert_eq!(unreachable.status(), StatusCode::OK);
    let unreachable_body = body_json(unreachable).await;
    assert_eq!(unreachable_body["reachable"], false);
    assert_eq!(unreachable_body["port"], 18081);
    assert_eq!(unreachable_body["path"], "/");
    assert_eq!(unreachable_body["error"], "connection refused");
    let execs = mock.exec_requests();
    assert_eq!(execs.len(), 1);
    let planned = exec_plan::probe_argv(18081, "/", 3, None);
    assert_eq!(execs[0].query(), Some(exec_query(&planned, false).as_str()));

    // Unparseable probe output is a 502, never a silent unreachable.
    mock.push_exec(ExecBehaviour::Output {
        stdout: "not json".to_owned(),
        stderr: String::new(),
        status: Some(SUCCESS_STATUS.to_owned()),
    });
    let bad_probe = post_json(
        &state,
        "/api/sessions/services/probe",
        json!({"id": session_id, "port": 18082}),
    )
    .await;
    assert_eq!(bad_probe.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(
        body_json(bad_probe).await["error"]["code"],
        "session_probe_failed"
    );

    // Stop runs the stop script, records the stopped state, and is idempotent.
    mock.clear_requests();
    let stopped = post_json(
        &state,
        "/api/sessions/services/stop",
        json!({"id": session_id, "service_id": "svc-1"}),
    )
    .await;
    assert_eq!(stopped.status(), StatusCode::OK);
    let stopped_body = body_json(stopped).await;
    assert_eq!(stopped_body["stopped"], true);
    assert_eq!(stopped_body["forced"], false);
    assert_eq!(stopped_body["service"]["state"], "stopped");
    assert!(stopped_body["service"]["ended_at"].as_str().is_some());
    let execs = mock.exec_requests();
    assert_eq!(execs.len(), 1);
    let planned = exec_plan::stop_service_argv("svc-1");
    assert_eq!(execs[0].query(), Some(exec_query(&planned, false).as_str()));
    mock.clear_requests();
    let stopped_again = post_json(
        &state,
        "/api/sessions/services/stop",
        json!({"id": session_id, "service_id": "svc-1"}),
    )
    .await;
    assert_eq!(stopped_again.status(), StatusCode::OK);
    assert_eq!(body_json(stopped_again).await["stopped"], true);
    assert!(mock.exec_requests().is_empty());

    // Readiness failure: a process that exits before listening is stopped and recorded failed.
    mock.set_probe(ProbeReply {
        reachable: false,
        pid_alive: Some(false),
        error: Some("process_exited".to_owned()),
        ..ProbeReply::default()
    });
    mock.clear_requests();
    let failed_start = post_json(
        &state,
        "/api/sessions/services/start",
        json!({
            "id": session_id,
            "argv": ["node", "server.js"],
            "port": 18083,
            "ready_timeout_seconds": 5
        }),
    )
    .await;
    assert_eq!(failed_start.status(), StatusCode::OK);
    let failed_body = body_json(failed_start).await;
    assert_eq!(failed_body["ready"], false);
    assert_eq!(failed_body["result"], "failed");
    assert_eq!(failed_body["reason"], "process_exited");
    assert_eq!(failed_body["service"]["id"], "svc-2");
    assert_eq!(failed_body["service"]["state"], "failed");
    assert_eq!(failed_body["service"]["failure_reason"], "process_exited");
    assert!(failed_body["service"]["ended_at"].as_str().is_some());
    assert!(failed_body.get("url").is_none());
    let execs = mock.exec_requests();
    assert_eq!(execs.len(), 3, "start, probe, then stop");
    let planned_stop = exec_plan::stop_service_argv("svc-2");
    assert_eq!(
        execs[2].query(),
        Some(exec_query(&planned_stop, false).as_str())
    );

    // Readiness timeout is bounded by ready_timeout_seconds and also stops the process.
    mock.set_probe(ProbeReply {
        reachable: false,
        pid_alive: Some(true),
        error: Some("connection refused".to_owned()),
        ..ProbeReply::default()
    });
    let timed_start = post_json(
        &state,
        "/api/sessions/services/start",
        json!({
            "id": session_id,
            "argv": ["node", "server.js"],
            "port": 18084,
            "ready_timeout_seconds": 1
        }),
    )
    .await;
    assert_eq!(timed_start.status(), StatusCode::OK);
    let timed_body = body_json(timed_start).await;
    assert_eq!(timed_body["ready"], false);
    assert_eq!(timed_body["result"], "failed");
    let reason = timed_body["reason"].as_str().expect("reason");
    assert!(reason.starts_with("ready_timeout"), "{reason}");
    assert!(reason.contains("connection refused"), "{reason}");
    assert_eq!(timed_body["service"]["id"], "svc-3");
    assert_eq!(timed_body["service"]["state"], "failed");

    let listed = post_json(
        &state,
        "/api/sessions/services/list",
        json!({"id": session_id}),
    )
    .await;
    let listed_body = body_json(listed).await;
    let services = listed_body["services"].as_array().expect("services");
    assert_eq!(services.len(), 3);
    assert_eq!(services[0]["state"], "stopped");
    assert_eq!(services[1]["state"], "failed");
    assert_eq!(services[2]["state"], "failed");

    db.finish().await;
}

#[tokio::test]
async fn open_status_teardown_and_reap_error_paths_against_mock_kube() {
    let _guard = ENV_LOCK.lock().await;
    let (mock, url) = MockServer::spawn().await;
    configure_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, _) = create_workspace(&db.pool, &[]).await;

    // Pending -> Running: the open stays `opening` while the Pod is pending and completes only
    // once the detached completion observes Running.
    mock.script_phases(&["Pending", "Pending", "Running"]);
    mock.clear_requests();
    let opened = post_json(
        &state,
        "/api/sessions/open",
        json!({"workspace_id": workspace_id, "opt_in": true}),
    )
    .await;
    assert_eq!(opened.status(), StatusCode::CREATED);
    let opening_body = body_json(opened).await;
    assert_eq!(opening_body["status"], "opening");
    let session1 = opening_body["id"].as_str().expect("id").to_owned();
    let pod1 = opening_body["pod_name"].as_str().expect("pod").to_owned();
    let first_status = post_json(&state, "/api/sessions/status", json!({"id": session1})).await;
    let first_status_body = body_json(first_status).await;
    assert_eq!(first_status_body["status"], "opening");
    assert_eq!(first_status_body["pod_phase"], "pending");
    let open_body = wait_open(&state, &session1).await;
    assert_eq!(open_body["pod_phase"], "running");
    let pod_path1 = format!("/api/v1/namespaces/coding-runs/pods/{pod1}");
    let gets = mock
        .requests()
        .iter()
        .filter(|request| request.method == "GET" && request.path() == pod_path1)
        .count();
    assert!(
        gets >= 2,
        "wait_running polled pending then running ({gets})"
    );

    // Pod API errors surface as pod_phase unknown with pod_error, never fabricated running.
    mock.set_get_error(500, "api down");
    let status_resp = post_json(&state, "/api/sessions/status", json!({"id": session1})).await;
    assert_eq!(status_resp.status(), StatusCode::OK);
    let status_body = body_json(status_resp).await;
    assert_eq!(status_body["status"], "open");
    assert_eq!(status_body["pod_phase"], "unknown");
    assert!(
        status_body["pod_error"]
            .as_str()
            .expect("pod_error")
            .contains("500")
    );

    // A Pod that reports Failed after open transitions the session to failed.
    mock.set_phase("Failed");
    let failed_status = post_json(&state, "/api/sessions/status", json!({"id": session1})).await;
    assert_eq!(failed_status.status(), StatusCode::OK);
    let failed_status_body = body_json(failed_status).await;
    assert_eq!(failed_status_body["status"], "failed");
    assert_eq!(failed_status_body["pod_phase"], "failed");
    assert_eq!(failed_status_body["close_reason"], "pod_failed");
    let exec_failed = post_json(
        &state,
        "/api/sessions/exec",
        json!({"id": session1, "argv": ["cargo", "test"]}),
    )
    .await;
    assert_eq!(exec_failed.status(), StatusCode::CONFLICT);
    assert_eq!(
        body_json(exec_failed).await["error"]["code"],
        "session_failed"
    );

    // Unverifiable deletion is a 502 that leaves the row open, and a retry can finish it.
    mock.set_phase("Running");
    let (session2, open2) = open_session(&state, &workspace_id).await;
    let pod2 = open2["pod_name"].as_str().expect("pod").to_owned();
    mock.set_delete_mode(DeleteMode::LeavePresent);
    let close_failed = post_json(&state, "/api/sessions/close", json!({"id": session2})).await;
    assert_eq!(close_failed.status(), StatusCode::BAD_GATEWAY);
    let close_failed_body = body_json(close_failed).await;
    assert_eq!(
        close_failed_body["error"]["code"],
        "session_teardown_failed"
    );
    assert_eq!(close_failed_body["error"]["retryable"], false);
    let details = &close_failed_body["error"]["details"];
    assert_eq!(details["deleted"], true);
    assert_eq!(details["verified_absent"], false);
    assert_eq!(details["pod_phase"], "terminating");
    assert!(
        details["error"]
            .as_str()
            .expect("teardown error")
            .contains("still present")
    );
    let row: (String, bool) = sqlx::query_as(
        "SELECT status, teardown_verified FROM workspace_sessions WHERE id = $1::uuid",
    )
    .bind(&session2)
    .fetch_one(&db.pool)
    .await
    .expect("row");
    assert_eq!(row, ("open".to_owned(), false));

    mock.set_delete_mode(DeleteMode::Remove);
    let close_ok = post_json(&state, "/api/sessions/close", json!({"id": session2})).await;
    assert_eq!(close_ok.status(), StatusCode::OK);
    let close_ok_body = body_json(close_ok).await;
    assert_eq!(close_ok_body["deleted"], true);
    assert_eq!(close_ok_body["verified_absent"], true);
    assert_eq!(close_ok_body["status"], "closed");
    assert_eq!(
        close_ok_body["teardown"]["pod_phase"], "gone",
        "pod2 {pod2}"
    );

    // A Pod that takes a few reads to disappear after the delete (a terminating kata Pod: the
    // delete sets a deletionTimestamp and the kubelet tears the VM down seconds later) is waited
    // for, not reported as a teardown failure — the old ~1 s check failed every healthy close.
    let (session2b, _) = open_session(&state, &workspace_id).await;
    mock.set_delete_mode(DeleteMode::TerminateAfter(6));
    let close_terminating =
        post_json(&state, "/api/sessions/close", json!({"id": session2b})).await;
    assert_eq!(close_terminating.status(), StatusCode::OK);
    let close_terminating_body = body_json(close_terminating).await;
    assert_eq!(close_terminating_body["deleted"], true);
    assert_eq!(close_terminating_body["verified_absent"], true);
    assert_eq!(close_terminating_body["status"], "closed");
    assert_eq!(close_terminating_body["teardown"]["pod_phase"], "gone");

    // A Kubernetes delete error is reported as an unverified teardown, never as closed.
    let (session3, _) = open_session(&state, &workspace_id).await;
    mock.set_delete_mode(DeleteMode::Status(500));
    let delete_failed = post_json(&state, "/api/sessions/close", json!({"id": session3})).await;
    assert_eq!(delete_failed.status(), StatusCode::BAD_GATEWAY);
    let delete_failed_body = body_json(delete_failed).await;
    assert_eq!(
        delete_failed_body["error"]["code"],
        "session_teardown_failed"
    );
    let delete_details = &delete_failed_body["error"]["details"];
    assert_eq!(delete_details["deleted"], false);
    assert_eq!(delete_details["verified_absent"], false);
    assert!(
        delete_details["error"]
            .as_str()
            .expect("delete error")
            .contains("500")
    );
    mock.set_delete_mode(DeleteMode::Remove);

    // Pod create failure is recorded as a failed row and reported as a retryable 502.
    mock.set_phase("Running");
    mock.set_create_override(500, "create boom");
    mock.clear_requests();
    let create_failed = post_json(
        &state,
        "/api/sessions/open",
        json!({"workspace_id": workspace_id, "opt_in": true}),
    )
    .await;
    assert_eq!(create_failed.status(), StatusCode::BAD_GATEWAY);
    let create_failed_body = body_json(create_failed).await;
    assert_eq!(
        create_failed_body["error"]["code"],
        "session_kubernetes_error"
    );
    assert_eq!(create_failed_body["error"]["retryable"], true);
    let message = create_failed_body["error"]["message"]
        .as_str()
        .expect("message");
    assert!(message.contains("500"), "{message}");
    assert!(message.contains("create boom"), "{message}");
    let rows: Vec<(String, String, bool)> = sqlx::query_as(
        "SELECT status, close_reason, teardown_verified FROM workspace_sessions \
         WHERE tenant_id = $1 AND close_reason = 'pod_create_failed'",
    )
    .bind(TENANT)
    .fetch_all(&db.pool)
    .await
    .expect("failed rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "failed");
    assert_eq!(rows[0].1, "pod_create_failed");
    assert!(!rows[0].2);

    // Fatal waiting reason turns a Pending Pod into Failed; the detached open completion tears
    // it down, records the row failed and status reports that failure.
    mock.script_phases(&["ImagePullBackOff"]);
    let fatal = post_json(
        &state,
        "/api/sessions/open",
        json!({"workspace_id": workspace_id, "opt_in": true}),
    )
    .await;
    assert_eq!(fatal.status(), StatusCode::CREATED);
    let fatal_opening = body_json(fatal).await;
    assert_eq!(fatal_opening["status"], "opening");
    let fatal_id = fatal_opening["id"].as_str().expect("id").to_owned();
    let fatal_body = wait_failed(&state, &fatal_id).await;
    assert_eq!(fatal_body["status"], "failed");
    assert_eq!(fatal_body["close_reason"], "pod_not_running");
    assert_eq!(fatal_body["teardown"]["verified_absent"], true);
    let fatal_row: (String, String, bool) = sqlx::query_as(
        "SELECT status, close_reason, teardown_verified FROM workspace_sessions \
         WHERE tenant_id = $1 AND close_reason = 'pod_not_running'",
    )
    .bind(TENANT)
    .fetch_one(&db.pool)
    .await
    .expect("fatal row");
    assert_eq!(fatal_row.0, "failed");
    assert_eq!(fatal_row.1, "pod_not_running");
    assert!(fatal_row.2);

    // A 409 reattach whose Pod belongs to another session is refused.
    mock.set_phase("Running");
    mock.set_get_override_pod(json!({
        "metadata": {
            "name": "coding-session-someone-else",
            "labels": {"coding.io/session": "other-session"}
        },
        "status": {"phase": "Running"}
    }));
    mock.set_create_override(409, "already exists");
    let conflict = post_json(
        &state,
        "/api/sessions/open",
        json!({"workspace_id": workspace_id, "opt_in": true}),
    )
    .await;
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    assert_eq!(
        body_json(conflict).await["error"]["code"],
        "session_pod_conflict"
    );

    // Reap retries every failed/expired row whose teardown was never verified.
    mock.clear_requests();
    let reap = post_json(&state, "/api/sessions/reap", json!({})).await;
    assert_eq!(reap.status(), StatusCode::OK);
    let reap_body = body_json(reap).await;
    assert_eq!(reap_body["failed"], 0, "{reap_body}");
    assert_eq!(reap_body["reaped"], 3, "{reap_body}");
    assert_eq!(reap_body["verified_absent"], 3, "{reap_body}");
    for item in reap_body["sessions"].as_array().expect("sessions") {
        assert_eq!(item["verified_absent"], true, "{item}");
    }
    // The still-existing pod1 was deleted; the two never-created pods were observed absent.
    let delete_count = mock
        .requests()
        .iter()
        .filter(|request| request.method == "DELETE")
        .count();
    assert_eq!(delete_count, 1);
    let remaining_unverified: (i64,) = sqlx::query_as(
        "SELECT count(*)::bigint FROM workspace_sessions WHERE status = 'failed' AND teardown_verified = false",
    )
    .fetch_one(&db.pool)
    .await
    .expect("count");
    assert_eq!(remaining_unverified.0, 0);

    db.finish().await;
}

#[tokio::test]
async fn open_waits_while_pod_status_is_not_yet_populated() {
    let _guard = ENV_LOCK.lock().await;
    let (mock, url) = MockServer::spawn().await;
    configure_env(&url);
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let (workspace_id, _) = create_workspace(&db.pool, &[]).await;
    // A freshly created Pod can answer one GET without a status block before Pending appears.
    mock.script_phases(&["NoStatus", "Running"]);
    let opened = post_json(
        &state,
        "/api/sessions/open",
        json!({"workspace_id": workspace_id, "opt_in": true}),
    )
    .await;
    let status = opened.status();
    let body = body_json(opened).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["status"], "opening");
    let session_id = body["id"].as_str().expect("id").to_owned();
    let open_body = wait_open(&state, &session_id).await;
    assert_eq!(open_body["pod_phase"], "running");
    let gets = mock
        .requests()
        .iter()
        .filter(|request| {
            request.method == "GET" && request.path().contains("/pods/coding-session-")
        })
        .count();
    assert!(
        gets >= 2,
        "wait_running polled until the phase was populated ({gets})"
    );
    db.finish().await;
}
